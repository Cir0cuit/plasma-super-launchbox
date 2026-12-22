// SPDX-License-Identifier: GPL-2.0-or-later
//
// See safetychecker.h. The user-side, advisory checks before a launch.
//
// Findings use these argument encodings: who values with names ("user:alice", "group:wheel",
// "acl-user:bob", "acl-group:staff", "others"; "#<id>" without a name), reasons for S06
// (inode/size/mtime/ctime/race), "dropped"/"allowed" + comma-joined names for S12, fingerprints as
// ten groups of four hex digits for S11.
//
// Implementation choices:
//  * The item file is argv[itemArgIndex] (the root argv uses canonicalPath or the adopted copy);
//    without an argv it is canonicalPath. The path checks look at it; for a .desktop item the
//    launcher file itself is checked as well (the helper only sees the Exec program).
//  * The approval checks (approved path, then command digest, then pinned file) use SafetyInput's
//    approval fields (approvedPath, approvedDigest, commandDigest, commandChanges); evaluate() is
//    pure. check() fills the fields a caller left empty from TrustStore on the GUI thread (approved
//    path, stored digest and command object; the current digest with in.desktopAction; the changed
//    field names against the stored object, Settings::rootCommandInput). The digest comparison needs
//    both digests; an empty one counts as "unknown".
//  * Adopted copies: an item whose canonical path lies in the adopt directory is an adopted copy;
//    S41 when checkRunnerPath(copy, 0, 0) refuses; S40 (Info, readopt) when in.adopted names the
//    original and its size or mtime differs from the values recorded at adopt time.
//  * The names the helper would drop are exactly buildRootEnv()'s `dropped` list (dangerous names,
//    the fixed names no request can set, bad locale values), so S12 Info lists what really happens.
//  * The runner check of root items does what the helper does: a runner, an interpreter or env's
//    program that is a script itself is read for its own "#!" line, level by level (five at most),
//    so that S04 and S17 show before the password is asked for. User items stop at the item's own
//    line.
//  * The path checks do not raise S17 for user items: FileClassifier already reports a missing
//    interpreter (S17); a second finding would show the same text twice.
//  * Reports are cached per item key; acknowledge() updates the cached confirmCodes at once.
//  * mergeHelperChecks() accepts helper CHECK results already turned into Findings (refuse → Block,
//    warn → Warning; the Launcher does that); unknown codes are logged and kept (shown as "Unknown
//    security check").

#include "safetychecker.h"

#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QPointer>
#include <QSet>
#include <QtConcurrentRun>

#include <algorithm>
#include <chrono>
#include <fcntl.h>
#include <grp.h>
#include <map>
#include <mutex>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "envfilter.h"
#include "runoptions.h"
#include "settingsresolver.h"
#include "slbglobal.h"
#include "textcheck.h"
#include "truststore.h"
#include "unituser.h"

namespace SLB
{
namespace
{
struct Approval {
    bool pathMatches = true; // approval path == canonicalPath
    bool digestMismatch = false; // approved and current command digest differ
    QStringList changedFields;
};

const QSet<QString> kGuiRootRefusers = {QStringLiteral("konsole"), QStringLiteral("dolphin"), QStringLiteral("kate"),
                                        QStringLiteral("kwrite"), QStringLiteral("okular"), QStringLiteral("gwenview"),
                                        QStringLiteral("systemsettings")};

QString adoptDir()
{
    return Paths::adoptDirectory();
}

bool knownCode(const QString &code)
{
    if (code.size() != 3 || code[0] != QLatin1Char('S')) {
        return false;
    }
    bool ok = false;
    const int n = code.mid(1).toInt(&ok);
    return ok && n >= 1 && n <= 46 && n != 27; // 27 is reserved for classification
}

QString userName(uint uid)
{
    std::vector<char> buf(16384);
    struct passwd pw{};
    struct passwd *res = nullptr;
    if (getpwuid_r(uid, &pw, buf.data(), buf.size(), &res) == 0 && res && res->pw_name) {
        return QString::fromLocal8Bit(res->pw_name);
    }
    return QStringLiteral("#") + QString::number(uid);
}

QString groupName(uint gid)
{
    std::vector<char> buf(16384);
    struct group gr{};
    struct group *res = nullptr;
    if (getgrgid_r(gid, &gr, buf.data(), buf.size(), &res) == 0 && res && res->gr_name) {
        return QString::fromLocal8Bit(res->gr_name);
    }
    return QStringLiteral("#") + QString::number(gid);
}

// "user:1001" → "user:alice"; reasons and "others" pass through.
QString whoArg(const std::string &detail)
{
    const QString d = QString::fromStdString(detail);
    const qsizetype colon = d.indexOf(QLatin1Char(':'));
    if (colon < 0) {
        return d;
    }
    const QString kind = d.left(colon);
    bool ok = false;
    const uint id = d.mid(colon + 1).toUInt(&ok);
    if (!ok) {
        return d;
    }
    if (kind == QLatin1String("user") || kind == QLatin1String("acl-user")) {
        return kind + QLatin1Char(':') + userName(id);
    }
    if (kind == QLatin1String("group") || kind == QLatin1String("acl-group")) {
        return kind + QLatin1Char(':') + groupName(id);
    }
    return d;
}

QString groupedFingerprint(const QString &fp)
{
    QString out;
    for (qsizetype i = 0; i < fp.size(); i += 4) {
        if (!out.isEmpty()) {
            out += QLatin1Char(' ');
        }
        out += fp.mid(i, 4);
    }
    return out;
}

QString severityId(Severity s)
{
    switch (s) {
    case Severity::Info:
        return QStringLiteral("info");
    case Severity::Warning:
        return QStringLiteral("warning");
    case Severity::Error:
        return QStringLiteral("error");
    case Severity::Block:
        return QStringLiteral("block");
    }
    return {};
}

int rank(Severity s)
{
    switch (s) {
    case Severity::Block:
        return 0;
    case Severity::Error:
        return 1;
    case Severity::Warning:
        return 2;
    case Severity::Info:
        return 3;
    }
    return 4;
}

void addUnique(QStringList &list, const QString &value)
{
    if (!value.isEmpty() && !list.contains(value)) {
        list.append(value);
    }
}

// S10 (user items), S11, S15 (user items): confirmed at every launch.
bool neverAcknowledged(const QString &code, bool root)
{
    if (code == QLatin1String("S11") || code == QLatin1String("S06")) {
        return true;
    }
    return !root && (code == QLatin1String("S10") || code == QLatin1String("S15"));
}

QStringList elevatorsInOrder()
{
    return {QStringLiteral("pkexec"), QStringLiteral("run0"), QStringLiteral("kdesu"), QStringLiteral("sudo")};
}

/// The approval inputs from the SafetyInput fields.
Approval approvalOf(const SafetyInput &in)
{
    Approval a;
    // The approval pins the item file of the root argv (argv[itemArgIndex]): the script or
    // program itself, or the Exec program of a Desktop item.
    const QString itemFile = in.argv.isEmpty() ? QString() : in.argv.value(std::clamp(in.itemArgIndex, 0, int(in.argv.size() - 1)));
    a.pathMatches = in.approvedPath.isEmpty() || in.approvedPath == in.item.canonicalPath || (!itemFile.isEmpty() && in.approvedPath == itemFile);
    a.digestMismatch = !in.approvedDigest.isEmpty() && !in.commandDigest.isEmpty() && in.approvedDigest != in.commandDigest;
    a.changedFields = in.commandChanges;
    return a;
}

class Evaluator
{
public:
    Evaluator(const SafetyInput &in, const Approval &approval, const slbsafety::FsOps &ops, unsigned uid, unsigned gid,
              const std::function<bool(const QString &)> &)
        : m_in(in)
        , m_approval(approval)
        , m_ops(ops)
        , m_uid(uid)
        , m_gid(gid)
        , m_root(in.settings.runAsRoot)
    {
        m_itemFile = in.argv.isEmpty() ? (in.item.canonicalPath.isEmpty() ? in.item.path : in.item.canonicalPath)
                                       : in.argv.value(std::clamp(in.itemArgIndex, 0, int(in.argv.size() - 1)));
        m_program = in.argv.isEmpty() ? m_itemFile : in.argv.first();
    }

    SafetyReport run();

private:
    void add(const QString &code, Severity sev, const QStringList &args, const QStringList &actions = {})
    {
        Finding f{code, sev, args};
        if (!m_report.findings.contains(f)) {
            m_report.findings.append(f);
        }
        for (const QString &a : actions) {
            addUnique(m_report.actions, a);
        }
    }

    bool ownedByUser(const QString &path) const
    {
        struct stat st{};
        return m_ops.lstat(path.toStdString(), &st) == 0 && st.st_uid == m_uid;
    }

    bool readable(const QString &path) const
    {
        struct stat st{};
        if (m_ops.stat(path.toStdString(), &st) != 0) {
            return false;
        }
        return (st.st_uid == m_uid && (st.st_mode & S_IRUSR)) || (st.st_mode & S_IROTH) || (st.st_mode & S_IRGRP);
    }

    QStringList issueArgs(const slbsafety::Issue &is, const QString &itemPath) const
    {
        const QString path = QString::fromStdString(is.path);
        const QString who = whoArg(is.detail);
        if (is.code == "S01" || is.code == "S23") {
            return {path, who};
        }
        if (is.code == "S02") {
            return {itemPath, path, who};
        }
        if (is.code == "S03") {
            return {itemPath, path};
        }
        if (is.code == "S04") {
            return {path, itemPath, who};
        }
        if (is.code == "S05") {
            return {path};
        }
        return {path, QString::fromStdString(is.detail)};
    }

    QStringList actionsFor(const slbsafety::Issue &is, bool rootItem) const
    {
        const QString path = QString::fromStdString(is.path);
        const bool modeCause = is.detail == "others" || is.detail.rfind("group:", 0) == 0;
        QStringList a;
        const std::string &c = is.code;
        if ((c == "S01" || c == "S02" || c == "S04") && modeCause && ownedByUser(path)) {
            a << QStringLiteral("chmod-go-w");
        }
        if (c == "S23" && ownedByUser(path)) {
            a << QStringLiteral("copy-command");
        }
        if (rootItem) {
            const bool adoptable = (c == "S03" || c == "S05" || c == "S08") || ((c == "S01" || c == "S02") && readable(m_itemFile));
            if (adoptable && !m_adoptedCopy) {
                a << QStringLiteral("adopt");
            }
        }
        if (c == "S04") {
            a << QStringLiteral("edit-item");
        }
        if (c != "S05" && c != "S04") {
            a << QStringLiteral("open-folder");
        }
        return a;
    }

    // The issues of the path checks as findings; root and user items get different severities.
    void mapIssues(const std::vector<slbsafety::Issue> &issues, bool runner)
    {
        for (const slbsafety::Issue &is : issues) {
            if (is.detail == "cannot-check:EACCES") {
                continue; // a root-only directory; the helper decides
            }
            const QString code = QString::fromStdString(is.code);
            std::optional<Severity> sev;
            if (m_root) {
                if (is.verdict == slbsafety::Verdict::Refuse) {
                    sev = Severity::Block;
                } else {
                    sev = Severity::Warning; // S03 S05 S08 S22
                }
            } else {
                // severities for user items
                if (code == QLatin1String("S01") || code == QLatin1String("S02") || code == QLatin1String("S04") || code == QLatin1String("S23")) {
                    sev = Severity::Warning;
                } else if (code == QLatin1String("S07")) {
                    sev = m_in.itemArgIndex == 0 && !runner ? Severity::Error : Severity::Info;
                } else if (code == QLatin1String("S08") || code == QLatin1String("S22")) {
                    sev = Severity::Info;
                }
            }
            if (!sev) {
                continue; // S03/S05 for user items
            }
            add(code, *sev, issueArgs(is, m_itemFile), actionsFor(is, m_root));
        }
    }

    void checkShebang()
    {
        const std::string searchPath = m_root ? m_in.tools.rootPath.toStdString() : qEnvironmentVariable("PATH").toStdString();
        // What the helper reads besides the item for a "#!" line of its own: the runner, and
        // the interpreter and env's program of every such line.
        std::vector<std::string> runners;
        if (m_in.itemArgIndex > 0 && !m_in.argv.isEmpty()) {
            runners.push_back(m_program.toStdString());
        }
        const int fd = ::open(QFile::encodeName(m_itemFile).constData(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        struct stat st{};
        if (fd >= 0 && ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) { // else the path checks report a missing or odd file
            checkTarget(slbsafety::shebangTarget(fd, searchPath, m_ops), runners);
        }
        if (fd >= 0) {
            ::close(fd);
        }
        if (!m_root) {
            return;
        }
        // A runner that is a script itself is started through the interpreter of its own "#!" line,
        // which runs as root too: the same check, level by level as far as the kernel follows such
        // lines, each file once (as the helper refuses them, after the password).
        constexpr int kMaxScriptLevels = 5;
        std::vector<std::string> seen;
        std::size_t levelEnd = runners.size();
        int level = 0;
        for (std::size_t k = 0; k < runners.size() && level < kMaxScriptLevels; ++k) {
            const std::string real = !runners[k].empty() && runners[k][0] == '/' ? m_ops.realpath(runners[k]) : std::string();
            struct stat rst{};
            if (!real.empty() && std::find(seen.begin(), seen.end(), real) == seen.end() && m_ops.stat(real, &rst) == 0 && S_ISREG(rst.st_mode)) {
                seen.push_back(real);
                const int rfd = m_ops.openRead ? m_ops.openRead(real) : ::open(real.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
                if (rfd >= 0) {
                    checkTarget(slbsafety::shebangTarget(rfd, searchPath, m_ops), runners);
                    ::close(rfd);
                }
            }
            if (k + 1 == levelEnd) {
                levelEnd = runners.size();
                ++level;
            }
        }
    }

    /// The interpreter and env's program of one "#!" line: the runner checks, S17 for a program
    /// root's PATH does not have; both are added to `runners`.
    void checkTarget(const std::optional<slbsafety::ShebangTarget> &sb, std::vector<std::string> &runners)
    {
        if (!sb || sb->interpreter.empty()) {
            return;
        }
        mapIssues(slbsafety::checkRunnerPath(sb->interpreter, m_uid, m_gid, m_ops), true);
        runners.push_back(sb->interpreter);
        if (!sb->programFound) {
            if (m_root) {
                add(QStringLiteral("S17"), Severity::Block, {QString::fromStdString(sb->program.empty() ? sb->interpreter : sb->program)},
                    {QStringLiteral("edit-item")});
            }
        } else if (!sb->program.empty()) {
            mapIssues(slbsafety::checkRunnerPath(sb->program, m_uid, m_gid, m_ops), true);
            runners.push_back(sb->program);
        }
    }

    void rootRows();

    const SafetyInput &m_in;
    const Approval &m_approval;
    const slbsafety::FsOps &m_ops;
    unsigned m_uid, m_gid;
    bool m_root;
    bool m_adoptedCopy = false;
    QString m_itemFile, m_program;
    SafetyReport m_report;
};

void Evaluator::rootRows()
{
    const QString method = m_in.settings.elevationMethod;
    // The elevation method must be available
    QString reason;
    if (!m_in.tools.elevationAvailable(method, &reason)) {
        QStringList actions;
        if (reason == QLatin1String("S21")) {
            actions << QStringLiteral("install-helper");
        } else {
            for (const QString &m : elevatorsInOrder()) {
                if (m != method && m_in.tools.elevationAvailable(m)) {
                    actions << QStringLiteral("use-method:") + m;
                    break;
                }
            }
            if (reason == QLatin1String("S20") && method == QLatin1String("kdesu")) {
                actions << QStringLiteral("install:kdesu");
            }
        }
        QStringList args;
        if (reason == QLatin1String("S20") || reason.isEmpty()) {
            args = {method};
        } // S43: no arguments; its text points to Security → Passwordless sudo, never to a rule to copy
        add(reason.isEmpty() ? QStringLiteral("S20") : reason, Severity::Block, args, actions);
    }
    // An adopted copy must still be root-owned and protected
    const QString dir = adoptDir();
    m_adoptedCopy = !dir.isEmpty() && m_in.item.canonicalPath.startsWith(dir + QLatin1Char('/'));
    if (m_adoptedCopy) {
        bool broken = false;
        for (const slbsafety::Issue &is : slbsafety::checkRunnerPath(m_in.item.canonicalPath.toStdString(), 0, 0, m_ops)) {
            broken = broken || is.verdict == slbsafety::Verdict::Refuse;
        }
        if (broken) {
            add(QStringLiteral("S41"), Severity::Block, {m_in.item.canonicalPath}, {QStringLiteral("readopt"), QStringLiteral("unadopt")});
        } else if (m_in.adopted && !m_in.adopted->original.isEmpty()) {
            // S40: the original changed since the copy was made
            struct stat st{};
            if (m_ops.stat(m_in.adopted->original.toStdString(), &st) == 0) {
                const qint64 mt = qint64(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
                if (qint64(st.st_size) != m_in.adopted->srcSize || mt != m_in.adopted->srcMtimeNs) {
                    add(QStringLiteral("S40"), Severity::Info, {m_in.adopted->original, m_in.item.canonicalPath}, {QStringLiteral("readopt")});
                }
            }
        }
    }
    // Approved path, command digest, pinned file: only the first that applies
    if (!m_in.pin || !m_approval.pathMatches) {
        add(QStringLiteral("S14"), Severity::Block, {m_itemFile}, {QStringLiteral("approve")});
    } else if (m_approval.digestMismatch) {
        add(QStringLiteral("S38"), Severity::Block, {m_itemFile, m_approval.changedFields.join(QLatin1Char(','))}, {QStringLiteral("reapprove")});
    } else {
        struct stat st{};
        if (m_ops.stat(m_itemFile.toStdString(), &st) == 0) {
            const RootItemSpec::Pin &p = *m_in.pin;
            const qint64 mt = qint64(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
            const qint64 ct = qint64(st.st_ctim.tv_sec) * 1000000000LL + st.st_ctim.tv_nsec;
            QString why;
            // not the device number: it is assigned when the file system is mounted and may differ
            // after a reboot or replug although nothing changed (the helper checks the content)
            if (quint64(st.st_ino) != p.ino) {
                why = QStringLiteral("inode");
            } else if (qint64(st.st_size) != p.size) {
                why = QStringLiteral("size");
            } else if (mt != p.mtimeNs) {
                why = QStringLiteral("mtime");
            } else if (ct != p.ctimeNs) {
                why = QStringLiteral("ctime");
            }
            if (!why.isEmpty()) {
                add(QStringLiteral("S06"), Severity::Block, {m_itemFile, why}, {QStringLiteral("reapprove")});
            }
        }
    }
    // Variables the helper drops, and dangerous ones the item allows
    std::vector<std::string> requested;
    for (auto it = m_in.settings.env.constBegin(); it != m_in.settings.env.constEnd(); ++it) {
        if (it.value()) {
            requested.push_back((it.key() + QLatin1Char('=') + *it.value()).toStdString());
        }
    }
    std::vector<std::string> dropped;
    (void)slbsafety::buildRootEnv(requested, m_in.settings.allowDangerousEnv, {}, {}, {}, {}, &dropped);
    if (!dropped.empty()) {
        QStringList names;
        for (const std::string &n : dropped) {
            names << QString::fromStdString(n);
        }
        add(QStringLiteral("S12"), Severity::Info, {QStringLiteral("dropped"), names.join(QLatin1Char(','))}, {QStringLiteral("edit-item")});
    }
    if (m_in.settings.allowDangerousEnv) {
        QStringList names;
        for (auto it = m_in.settings.env.constBegin(); it != m_in.settings.env.constEnd(); ++it) {
            const std::string n = it.key().toStdString();
            if (it.value() && slbsafety::isDangerousEntry(n, it.value()->toStdString()) && std::find(dropped.begin(), dropped.end(), n) == dropped.end()) {
                names << it.key();
            }
        }
        if (!names.isEmpty()) {
            add(QStringLiteral("S12"), Severity::Warning, {QStringLiteral("allowed"), names.join(QLatin1Char(','))}, {QStringLiteral("edit-item")});
        }
    }
    // A display that needs xhost
    if (m_in.display.needsXhost && m_in.tools.xhost.isEmpty()) {
        add(QStringLiteral("S31"), Severity::Warning, {}, {QStringLiteral("install:xhost")});
    }
    // kdesu that may use su
    if (method == QLatin1String("kdesu") && m_in.tools.kdesuMaySu) {
        add(QStringLiteral("S13"), Severity::Info, {}, m_in.tools.elevationAvailable(QStringLiteral("pkexec")) ? QStringList{QStringLiteral("use-method:pkexec")}
                                                                                                                 : QStringList{});
    }
    // Graphical programs that refuse to run as root
    if (m_in.display.enabled) {
        for (const QString &p : {m_program, m_itemFile}) {
            const QString base = QFileInfo(p).fileName();
            if (kGuiRootRefusers.contains(base)) {
                add(QStringLiteral("S33"), Severity::Info, {base});
                break;
            }
        }
    }
}

SafetyReport Evaluator::run()
{
    m_report.itemKey = m_in.item.key;
    if (m_root) {
        rootRows();
    }
    // The item file (and a launcher file)
    mapIssues(slbsafety::checkExecutablePath(m_itemFile.toStdString(), m_uid, m_gid, m_ops), false);
    if (m_in.item.kind == Kind::Desktop && !m_in.item.canonicalPath.isEmpty() && m_in.item.canonicalPath != m_itemFile) {
        mapIssues(slbsafety::checkExecutablePath(m_in.item.canonicalPath.toStdString(), m_uid, m_gid, m_ops), false);
    }
    // The runner and the shebang target
    if (m_in.itemArgIndex > 0 && !m_in.argv.isEmpty()) {
        mapIssues(slbsafety::checkRunnerPath(m_program.toStdString(), m_uid, m_gid, m_ops), true);
    }
    checkShebang();
    // A program or item file whose name breaks or reorders the line it is shown in (the password
    // dialog, the log) is refused by the helper with every method; said before the password
    if (m_root) {
        for (const QString &p : m_in.itemArgIndex > 0 ? QStringList{m_program, m_itemFile} : QStringList{m_program}) {
            if (slbsafety::breaksOrReordersLine(p.toStdString())) {
                add(QStringLiteral("S01"), Severity::Block, {p, QStringLiteral("hidden-text")}, {QStringLiteral("open-folder")});
            }
        }
    }
    // AppImage signature: bad, or made with another key than the known one
    if (m_in.item.kind == Kind::AppImage) {
        const QString path = m_in.item.canonicalPath.isEmpty() ? m_in.item.path : m_in.item.canonicalPath;
        if (m_in.signature.status == SignatureState::Status::Bad) {
            add(QStringLiteral("S10"), m_root ? Severity::Block : Severity::Warning, {path}, {QStringLiteral("open-folder")});
        } else if (m_in.signature.status == SignatureState::Status::Valid && !m_in.knownSigner.isEmpty()
                   && m_in.knownSigner.compare(m_in.signature.fingerprint, Qt::CaseInsensitive) != 0) {
            add(QStringLiteral("S11"), Severity::Warning, {path, groupedFingerprint(m_in.signature.fingerprint), groupedFingerprint(m_in.knownSigner)},
                {QStringLiteral("trust-new-key")});
        }
        // Pending, Unsigned and CannotVerify are no finding
    }
    // The watched folder
    if (!m_in.folderRoot.isEmpty()) {
        for (const slbsafety::Issue &is : slbsafety::checkFolder(m_in.folderRoot.toStdString(), m_ops)) {
            QStringList actions;
            if (ownedByUser(m_in.folderRoot)) {
                actions << QStringLiteral("chmod-go-w");
            }
            actions << QStringLiteral("open-folder");
            add(QString::fromStdString(is.code), m_root ? Severity::Warning : Severity::Info, {m_in.folderRoot}, actions);
        }
    }
    // Classification findings, with their actions
    for (const Finding &f : m_in.item.findings) {
        QStringList actions;
        const QString &c = f.code;
        if ((c == QLatin1String("S15") || c == QLatin1String("S39")) && ownedByUser(m_in.item.canonicalPath)) {
            actions << QStringLiteral("make-executable");
        } else if (c == QLatin1String("S16") || c == QLatin1String("S19")) {
            actions << QStringLiteral("open-folder");
        } else if (c == QLatin1String("S17")) {
            actions << QStringLiteral("edit-item");
        } else if (c == QLatin1String("S24")) {
            actions << QStringLiteral("install:libfuse2");
        } else if (c == QLatin1String("S25")) {
            actions << QStringLiteral("install:java");
        } else if ((c == QLatin1String("S28") && f.args.value(0) == QLatin1String("root")) || c == QLatin1String("S37")) {
            actions << QStringLiteral("enable-root");
        } else if (c == QLatin1String("S30")) {
            actions << QStringLiteral("choose-terminal");
        }
        add(f.code, f.severity, f.args, actions);
    }
    // The working directory must exist
    if (!m_in.settings.workingDir.isEmpty()) {
        struct stat st{};
        if (m_ops.stat(m_in.settings.workingDir.toStdString(), &st) != 0 || !S_ISDIR(st.st_mode)) {
            add(QStringLiteral("S34"), Severity::Block, {m_in.settings.workingDir}, {QStringLiteral("edit-item")});
        }
    }
    return m_report;
}

// Sorting, blocked and confirmCodes.
void finalize(SafetyReport &r, bool root, const std::function<bool(const QString &)> &ack)
{
    QList<Finding> unique;
    for (const Finding &f : std::as_const(r.findings)) {
        if (!unique.contains(f)) {
            unique.append(f);
        }
    }
    std::stable_sort(unique.begin(), unique.end(), [](const Finding &a, const Finding &b) {
        if (rank(a.severity) != rank(b.severity)) {
            return rank(a.severity) < rank(b.severity);
        }
        return a.code < b.code;
    });
    r.findings = unique;
    r.blocked = false;
    r.confirmCodes.clear();
    for (const Finding &f : std::as_const(r.findings)) {
        if (f.severity == Severity::Block) {
            r.blocked = true;
            continue;
        }
        if (f.severity == Severity::Warning || f.severity == Severity::Error) {
            if (neverAcknowledged(f.code, root) || !(ack && ack(f.code))) {
                addUnique(r.confirmCodes, f.code);
            }
        }
    }
}

unsigned trustedGidForUser(unsigned uid)
{
    std::vector<char> buf(16384);
    struct passwd pw{};
    struct passwd *res = nullptr;
    if (getpwuid_r(uid, &pw, buf.data(), buf.size(), &res) != 0 || !res) {
        return static_cast<unsigned>(-1);
    }
    // as the helper decides it: named like the user, and nobody else in the group
    return SafetyChecker::trustedGid(uid, res->pw_gid);
}

/// How long one answer of SafetyChecker::trustedGid() is used again. Long enough for the checks of
/// one scan to share a single walk through the accounts, short against the life of the reports
/// made with it, which stay until the next check of the item.
constexpr std::chrono::seconds kTrustedGidReuse{10};

SafetyReport evaluateWith(const SafetyInput &in, const Approval &approval, const slbsafety::FsOps &ops, unsigned uid, unsigned gid,
                          const std::function<bool(const QString &)> &acknowledged)
{
    SafetyReport r = Evaluator(in, approval, ops, uid, gid, acknowledged).run();
    finalize(r, in.settings.runAsRoot, acknowledged);
    return r;
}
}

struct SafetyChecker::Private {
    SafetyChecker *q = nullptr;
    QPointer<TrustStore> trust;
    QHash<QString, SafetyReport> cache;
    QHash<QString, QString> folderOf; // item key → folder id (S09 acknowledgements)
    QHash<QString, bool> rootOf;
    RunOptions *options = nullptr;
#if defined(SLB_TESTING)
    std::optional<slbsafety::FsOps> testOps; // setFsOpsForTesting()
#endif

    bool acknowledgedFor(const QString &key, const QString &code) const
    {
        if (!trust) {
            return false;
        }
        if (code == QLatin1String("S09")) {
            return trust->warningAcknowledged(QStringLiteral("folder:") + folderOf.value(key), code);
        }
        return trust->warningAcknowledged(key, code);
    }
};

SafetyChecker::SafetyChecker(TrustStore *trust, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->trust = trust;
}

SafetyChecker::~SafetyChecker() = default;

bool SafetyChecker::available() const
{
    return true;
}

QString SafetyChecker::errorText() const
{
    return {};
}

void SafetyChecker::check(const SafetyInput &in, std::function<void(SafetyReport)> done)
{
    const QString key = in.item.key;
    d->folderOf.insert(key, in.item.folderId);
    d->rootOf.insert(key, in.settings.runAsRoot);
    // TrustStore is read on the GUI thread; the worker gets plain values (the SafetyInput fields
    // that the caller left empty).
    SafetyInput filled = in;
    if (in.settings.runAsRoot && d->trust) {
        const QJsonObject entry = d->trust->rootEntries().value(key).toObject();
        if (!entry.isEmpty()) {
            if (filled.approvedPath.isEmpty()) {
                filled.approvedPath = entry.value(QStringLiteral("path")).toString();
            }
            if (filled.approvedDigest.isEmpty()) {
                filled.approvedDigest = d->trust->rootCommandDigest(key);
                if (filled.approvedDigest.isEmpty()) {
                    filled.approvedDigest = entry.value(QStringLiteral("commandDigest")).toString();
                }
            }
            const QJsonObject now = Settings::rootCommandInput(in.settings, in.item, in.desktopAction);
            if (filled.commandDigest.isEmpty()) {
                filled.commandDigest = Settings::rootCommandDigest(in.settings, in.item, in.desktopAction);
            }
            const QJsonObject old = entry.value(QStringLiteral("command")).toObject();
            if (filled.commandChanges.isEmpty() && filled.approvedDigest != filled.commandDigest && !old.isEmpty()) {
                QStringList keys = now.keys();
                for (const QString &k : old.keys()) {
                    addUnique(keys, k);
                }
                std::sort(keys.begin(), keys.end());
                for (const QString &k : std::as_const(keys)) {
                    if (k != QLatin1String("v") && old.value(k) != now.value(k)) {
                        filled.commandChanges << k;
                    }
                }
            }
        }
    }
    const Approval approval = approvalOf(filled);
    QSet<QString> acked;
    for (int n = 1; n <= 41; ++n) {
        const QString code = QStringLiteral("S%1").arg(n, 2, 10, QLatin1Char('0'));
        if (d->acknowledgedFor(key, code)) {
            acked.insert(code);
        }
    }
    const unsigned uid = ::getuid();
    slbsafety::FsOps ops = slbsafety::FsOps::real();
#if defined(SLB_TESTING)
    if (d->testOps) {
        ops = *d->testOps;
    }
#endif
    auto *watcher = new QFutureWatcher<SafetyReport>(this);
    connect(watcher, &QFutureWatcher<SafetyReport>::finished, this, [this, watcher, key, done]() {
        const SafetyReport report = watcher->result();
        watcher->deleteLater();
        d->cache.insert(key, report);
        Q_EMIT reportReady(key);
        if (done) {
            done(report);
        }
    });
    watcher->setFuture(QtConcurrent::run(SLB::workerPool(), [filled, approval, acked, uid, ops]() {
        const unsigned gid = trustedGidForUser(uid);
        const std::function<bool(const QString &)> ack = [&acked](const QString &code) {
            return acked.contains(code);
        };
        return evaluateWith(filled, approval, ops, uid, gid, ack);
    }));
}

#if defined(SLB_TESTING)
void SafetyChecker::setFsOpsForTesting(const slbsafety::FsOps &ops)
{
    d->testOps = ops;
}
#endif

unsigned SafetyChecker::trustedGid(unsigned uid, unsigned gid)
{
    struct Answer {
        unsigned group = static_cast<unsigned>(-1);
        std::chrono::steady_clock::time_point at;
    };
    static std::mutex mutex;
    static std::map<std::pair<unsigned, unsigned>, Answer> answers;
    // held while the accounts are read: callers that come meanwhile wait for that answer
    const std::lock_guard<std::mutex> lock(mutex);
    const auto key = std::make_pair(uid, gid);
    const auto it = answers.find(key);
    if (it != answers.end() && std::chrono::steady_clock::now() - it->second.at < kTrustedGidReuse) {
        return it->second.group;
    }
    Answer answer;
    std::vector<char> buf(16384);
    struct passwd pw{};
    struct passwd *res = nullptr;
    if (getpwuid_r(uid, &pw, buf.data(), buf.size(), &res) == 0 && res && res->pw_name) {
        answer.group = slbsafety::privateGroup(res->pw_name, uid, gid);
    }
    answer.at = std::chrono::steady_clock::now();
    answers[key] = answer;
    return answer.group;
}

SafetyReport SafetyChecker::evaluate(const SafetyInput &in, const slbsafety::FsOps &ops, unsigned uid, unsigned gid,
                                     const std::function<bool(const QString &code)> &acknowledged)
{
    return evaluateWith(in, approvalOf(in), ops, uid, gid, acknowledged);
}

void SafetyChecker::checkFolder(const QString &folderId, const QString &path)
{
    auto *watcher = new QFutureWatcher<QVariantList>(this);
    connect(watcher, &QFutureWatcher<QVariantList>::finished, this, [this, watcher, folderId]() {
        const QVariantList list = watcher->result();
        watcher->deleteLater();
        Q_EMIT folderChecked(folderId, list);
    });
    watcher->setFuture(QtConcurrent::run(SLB::workerPool(), [path]() {
        QVariantList out;
        for (const slbsafety::Issue &is : slbsafety::checkFolder(path.toStdString(), slbsafety::FsOps::real())) {
            RunOptions options;
            out.append(QVariantMap{{QStringLiteral("code"), QString::fromStdString(is.code)},
                                   {QStringLiteral("severity"), QStringLiteral("warning")},
                                   {QStringLiteral("args"), QStringList{path}},
                                   {QStringLiteral("text"), options.findingText(QString::fromStdString(is.code), {path})}});
        }
        return out;
    }));
}

QVariantList SafetyChecker::findings(const QString &itemKey) const
{
    QVariantList out;
    const auto it = d->cache.constFind(itemKey);
    if (it == d->cache.constEnd()) {
        return out;
    }
    if (!d->options) {
        d->options = new RunOptions(const_cast<SafetyChecker *>(this));
    }
    for (const Finding &f : it->findings) {
        out.append(QVariantMap{{QStringLiteral("code"), f.code},
                               {QStringLiteral("severity"), severityId(f.severity)},
                               {QStringLiteral("args"), f.args},
                               {QStringLiteral("text"), d->options->findingText(f.code, f.args)}});
    }
    return out;
}

QStringList SafetyChecker::actions(const QString &itemKey) const
{
    return d->cache.value(itemKey).actions;
}

void SafetyChecker::acknowledge(const QString &itemKey, const QStringList &codes)
{
    const bool root = d->rootOf.value(itemKey);
    for (const QString &code : codes) {
        if (neverAcknowledged(code, root)) {
            continue; // confirmed at every launch
        }
        if (d->trust) {
            if (code == QLatin1String("S09")) {
                d->trust->acknowledgeWarning(QStringLiteral("folder:") + d->folderOf.value(itemKey), code);
            } else {
                d->trust->acknowledgeWarning(itemKey, code);
            }
        }
    }
    auto it = d->cache.find(itemKey);
    if (it == d->cache.end()) {
        return;
    }
    for (const QString &code : codes) {
        bool block = false;
        for (const Finding &f : std::as_const(it->findings)) {
            block = block || (f.code == code && f.severity == Severity::Block);
        }
        if (!neverAcknowledged(code, root) && !block) {
            it->confirmCodes.removeAll(code);
        }
    }
    Q_EMIT reportReady(itemKey);
}

void SafetyChecker::refresh()
{
    d->cache.clear();
}

void SafetyChecker::mergeHelperChecks(const QString &itemKey, const QList<Finding> &checks)
{
    SafetyReport r = d->cache.value(itemKey);
    r.itemKey = itemKey;
    for (const Finding &f : checks) {
        if (!knownCode(f.code)) {
            qCWarning(SLB_LOG) << "unknown safety check from the root helper:" << f.code;
        }
        if (!r.findings.contains(f)) {
            r.findings.append(f);
        }
        // actions of the helper codes; ownership is not known here
        const QString &c = f.code;
        if (c == QLatin1String("S06")) {
            addUnique(r.actions, QStringLiteral("reapprove"));
        } else if (c == QLatin1String("S14")) {
            addUnique(r.actions, QStringLiteral("approve"));
        } else if (c == QLatin1String("S12") || c == QLatin1String("S17") || c == QLatin1String("S34") || c == QLatin1String("S04")) {
            addUnique(r.actions, QStringLiteral("edit-item"));
        } else if (c == QLatin1String("S31")) {
            addUnique(r.actions, QStringLiteral("install:xhost"));
        }
        if (c == QLatin1String("S01") || c == QLatin1String("S02") || c == QLatin1String("S03") || c == QLatin1String("S05") || c == QLatin1String("S08")) {
            addUnique(r.actions, QStringLiteral("adopt"));
        }
        if (!f.args.isEmpty() && f.args.first().startsWith(QLatin1Char('/'))) {
            addUnique(r.actions, QStringLiteral("open-folder"));
        }
    }
    const QString key = itemKey;
    finalize(r, true, [this, key](const QString &code) {
        return d->acknowledgedFor(key, code);
    });
    d->cache.insert(itemKey, r);
    Q_EMIT reportReady(itemKey);
}

std::optional<SafetyReport> SafetyChecker::report(const QString &itemKey) const
{
    const auto it = d->cache.constFind(itemKey);
    if (it == d->cache.constEnd()) {
        return std::nullopt;
    }
    return *it;
}
}
