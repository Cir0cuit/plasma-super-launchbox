// SPDX-License-Identifier: GPL-2.0-or-later
//
// See sudoerssetup.h. pkexec runs asynchronously (QProcess, no timeout: the password dialog waits
// for the user); its output (pkexec's and the tool's, merged, first 4 KiB) is the detail of a
// failure. A status file counts only when it is a JSON object of the expected kind and uid. The
// mode and approvals files count only when they and their directory belong to root (the test user
// in test builds) and nobody else may write them (slbsudoers::readProtectedFile). The find's output
// (standard output only, at most 64 KiB) counts only as exactly one JSON object, and each reported
// rule only with every field in its fixed set of values.

#include "sudoerssetup.h"

#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>

#include <KLocalizedString>
#include <KShell>

#include <algorithm>

#include <cerrno>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <vector>

#include "commandbuilder.h"
#include "envfilter.h"
#include "pathcheck.h"
#include "paths.h"
#include "slbglobal.h"
#include "sudoers.h"
#include "testguard.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
std::optional<slbsudoers::Kind> kindOf(const QString &kind)
{
    return slbsudoers::kindFromName(kind.toStdString());
}

QString toolPath()
{
#if defined(SLB_TESTING)
    const QString libexec = qEnvironmentVariable("SLB_TEST_LIBEXEC");
    if (!libexec.isEmpty()) {
        return libexec + u"/slb-sudoers"_s;
    }
#endif
    return kSudoersToolPath;
}

/// slb-sudoers-find: the program of the password-free find action.
QString findToolPath()
{
#if defined(SLB_TESTING)
    const QString libexec = qEnvironmentVariable("SLB_TEST_LIBEXEC");
    if (!libexec.isEmpty()) {
        return libexec + u"/slb-sudoers-find"_s;
    }
#endif
    return kSudoersFindPath;
}

/// Where the system's files lie: "" (the real file system), in test builds the tool's scratch root.
QString systemRoot()
{
#if defined(SLB_TESTING)
    QString root = qEnvironmentVariable("SLB_TEST_SUDOERS_ROOT");
    if (root.isEmpty()) {
        root = TestGuard::fixedPathRoot();
    }
    return root;
#else
    return {};
#endif
}

QString stateDir()
{
    return systemRoot() + QString::fromLatin1(slbsudoers::kStateDir);
}

/// The installed sudoers policy, which must name the find action before the page may look.
QString policyFile()
{
#if defined(SLB_TESTING)
    const QString file = qEnvironmentVariable("SLB_TEST_SUDOERS_POLICY_FILE");
    if (!file.isEmpty() || qEnvironmentVariable("SLB_BUILD_DIR").isEmpty()) {
        return file;
    }
    return qEnvironmentVariable("SLB_BUILD_DIR") + u"/data/io.github.cir0cuit.superlaunchbox.sudoers.policy"_s;
#else
    return kSudoersPolicyFile;
#endif
}

/// The stop rule's path as the tool writes it into its status file (the real one in tests too).
QString stopRuleFile()
{
    return QString::fromLatin1(slbsudoers::kPolkitRulesDir) + QLatin1Char('/') + QString::fromLatin1(slbsudoers::kStopRuleFileName);
}

/// installed / known from the status file, else from the folder when this user may search it,
/// else from the last find (`found`).
QVariantMap readStopRule(std::optional<bool> found)
{
    QVariantMap out{{u"installed"_s, false}, {u"known"_s, false}, {u"file"_s, stopRuleFile()}, {u"installedMs"_s, 0.0}};
    QFile f(stateDir() + QLatin1Char('/') + QString::fromLatin1(slbsudoers::kStopRuleStatusName));
    double installedMs = 0.0;
    bool recorded = false;
    if (f.open(QIODevice::ReadOnly)) {
        const QJsonObject o = QJsonDocument::fromJson(f.read(64 * 1024)).object();
        recorded = o.value(u"kind"_s).toString() == QLatin1String("polkit-stop-rule") && o.value(u"file"_s).toString() == stopRuleFile();
        installedMs = recorded ? o.value(u"installed"_s).toDouble() * 1000.0 : 0.0;
    }
    const QByteArray folder = QFile::encodeName(systemRoot() + QString::fromLatin1(slbsudoers::kPolkitRulesDir));
    if (::access(folder.constData(), X_OK) == 0) {
        // the file itself tells (also when a status file outlived it)
        struct stat st{};
        const bool there = ::lstat(QFile::encodeName(systemRoot() + stopRuleFile()).constData(), &st) == 0 && S_ISREG(st.st_mode);
        out[u"known"_s] = true;
        out[u"installed"_s] = there;
        out[u"installedMs"_s] = there ? installedMs : 0.0;
    } else if (recorded) {
        out[u"known"_s] = true;
        out[u"installed"_s] = true;
        out[u"installedMs"_s] = installedMs;
    } else if (found) {
        out[u"known"_s] = true;
        out[u"installed"_s] = *found;
    }
    return out;
}

bool userNameFitsStopRule()
{
    std::vector<char> buf(16384);
    struct passwd pw{};
    struct passwd *found = nullptr;
    if (::getpwuid_r(::getuid(), &pw, buf.data(), buf.size(), &found) != 0 || !found || !found->pw_name) {
        return false;
    }
    static const QRegularExpression plain(u"^[a-z_][a-z0-9_]{0,31}$"_s);
    return plain.match(QString::fromLocal8Bit(found->pw_name)).hasMatch();
}

bool validOutsideName(const QString &name)
{
    static const QRegularExpression ascii(u"^[A-Za-z0-9_+-]{1,64}$"_s);
    return ascii.match(name).hasMatch() && slbsudoers::validOutsideName(name.toStdString());
}

/// The find's output: exactly one JSON object (whitespace after it only) with a "rules" array;
/// an entry counts only when every field holds one of its fixed values.
bool parseOutsideRules(const QByteArray &output, unsigned uid, QVariantList *rules, std::optional<bool> *stopRule)
{
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(output, &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject() || !doc.object().value(u"rules"_s).isArray()) {
        return false;
    }
    static const QStringList coversWords = {u"all"_s, u"main-helper"_s, u"helper"_s};
    static const QStringList reasons = {u"shape"_s, u"group"_s, u"main-file"_s, u"file"_s};
    static const QStringList access = {u"yes"_s, u"no"_s, u"unknown"_s};
    rules->clear();
    const QJsonObject top = doc.object();
    for (const QJsonValue &v : top.value(u"rules"_s).toArray()) {
        const QJsonObject o = v.toObject();
        const QString file = o.value(u"file"_s).toString();
        const QString name = o.value(u"name"_s).toString();
        const QString covers = o.value(u"covers"_s).toString();
        const QString reason = o.value(u"reason"_s).toString();
        const QString other = o.value(u"otherAccess"_s).toString();
        const QJsonValue removable = o.value(u"removable"_s);
        const QJsonValue ours = o.value(u"ours"_s);
        if (!v.isObject() || !o.value(u"file"_s).isString() || !o.value(u"name"_s).isString() || (!file.isEmpty() && !file.startsWith(QLatin1Char('/')))
            || !coversWords.contains(covers) || !removable.isBool() || !ours.isBool() || !o.value(u"reason"_s).isString() || !access.contains(other)) {
            continue;
        }
        if (removable.toBool() ? !reason.isEmpty() || file.isEmpty() : !reasons.contains(reason)) {
            continue;
        }
        if (ours.toBool()) {
            // a rule file of ours: its name is the one the tool writes for this uid and kind
            const auto kind = covers == QLatin1String("helper") ? slbsudoers::Kind::Helper : slbsudoers::Kind::Account;
            if (covers == QLatin1String("main-helper") || name != QString::fromStdString(slbsudoers::ruleFileName(kind, uid))) {
                continue;
            }
        } else if (removable.toBool() && !validOutsideName(name)) {
            continue;
        }
        *rules << QVariantMap{{u"file"_s, file},
                              {u"name"_s, name},
                              {u"covers"_s, covers},
                              {u"removable"_s, removable.toBool()},
                              {u"reason"_s, reason},
                              {u"ours"_s, ours.toBool()},
                              {u"otherAccess"_s, other}};
    }
    if (top.value(u"stopRule"_s).isBool()) {
        *stopRule = top.value(u"stopRule"_s).toBool();
    }
    return true;
}

QVariantMap readStatus(slbsudoers::Kind kind, unsigned uid)
{
    QVariantMap out{{u"setUp"_s, false}, {u"file"_s, QString()}, {u"rule"_s, QString()}, {u"installedMs"_s, 0.0}};
    QFile f(stateDir() + QLatin1Char('/') + QString::fromStdString(slbsudoers::statusFileName(kind, uid)));
    if (!f.open(QIODevice::ReadOnly)) {
        return out;
    }
    const QJsonObject o = QJsonDocument::fromJson(f.read(64 * 1024)).object();
    if (o.value(u"kind"_s).toString() != QLatin1String(slbsudoers::kindName(kind)) || o.value(u"uid"_s).toDouble(-1) != double(uid)
        || o.value(u"file"_s).toString().isEmpty()) {
        return out;
    }
    out[u"setUp"_s] = true;
    out[u"file"_s] = o.value(u"file"_s).toString();
    out[u"rule"_s] = o.value(u"rule"_s).toString();
    out[u"installedMs"_s] = o.value(u"installed"_s).toDouble() * 1000.0;
    return out;
}

unsigned stateOwner()
{
#if defined(SLB_TESTING)
    return unsigned(::getuid());
#else
    return 0;
#endif
}

QString findProgram(const QString &name)
{
    QString path = QStandardPaths::findExecutable(name);
#if !defined(SLB_TESTING)
    const QString fallback = u"/usr/bin/"_s + name;
    if (path.isEmpty() && QFileInfo(fallback).isExecutable()) {
        path = fallback; // plasmashell's PATH may be short
    }
#endif
    return path;
}

QVariantList readApprovalList(unsigned uid)
{
    std::vector<slbsudoers::Approval> list = slbsudoers::readApprovals(stateDir().toStdString(), uid, stateOwner());
    std::sort(list.begin(), list.end(), [](const slbsudoers::Approval &a, const slbsudoers::Approval &b) {
        return a.approvedSec > b.approvedSec;
    });
    QVariantList out;
    for (const slbsudoers::Approval &a : list) {
        QStringList argv;
        for (const std::string &w : a.argv) {
            argv << QString::fromStdString(w);
        }
        out << QVariantMap{{u"id"_s, QString::fromStdString(a.id)},
                           {u"key"_s, QString::fromStdString(a.key)},
                           {u"name"_s, QString::fromStdString(a.name)},
                           {u"file"_s, QString::fromStdString(a.file)},
                           {u"program"_s, QString::fromStdString(a.program)},
                           {u"commandLine"_s, KShell::joinArgs(argv)},
                           {u"approvedMs"_s, double(a.approvedSec) * 1000.0},
                           {u"gui"_s, a.gui},
                           {u"terminal"_s, a.terminal},
                           // the item runs its protected copy (the page says so instead of the copy's path)
                           {u"protectedCopy"_s, QString::fromStdString(a.file).startsWith(Paths::adoptDirectory() + QLatin1Char('/'))}};
    }
    return out;
}

bool inSudoGroup()
{
    const int n = ::getgroups(0, nullptr);
    if (n <= 0) {
        return false;
    }
    std::vector<gid_t> groups(static_cast<std::size_t>(n));
    const int got = ::getgroups(n, groups.data());
    for (int i = 0; i < got; ++i) {
        std::vector<char> buf(4096);
        struct group gr{};
        struct group *found = nullptr;
        if (::getgrgid_r(groups[static_cast<std::size_t>(i)], &gr, buf.data(), buf.size(), &found) == 0 && found) {
            const QByteArray name(found->gr_name);
            if (name == "wheel" || name == "sudo" || name == "admin") {
                return true;
            }
        }
    }
    return false;
}
}

struct SudoersSetup::Private {
    bool toolInstalled = false;
    bool likelySudoUser = false;
    QVariantMap helper, account;
    QString mode = u"approved"_s;
    QVariantList approvals;
    QPointer<QProcess> process;
    QString busyKind, busyAction, busyRequest;
    unsigned uid = unsigned(::getuid());
    // the stop rule and rules made outside Super Launchbox
    QVariantMap stopRule{{u"installed"_s, false}, {u"known"_s, false}, {u"file"_s, stopRuleFile()}, {u"installedMs"_s, 0.0}};
    bool stopRuleApplies = false;
    std::optional<bool> foundStopRule; // what the last find saw
    QVariantList outsideRules;
    QString outsideState;
    QPointer<QProcess> findProcess;
};

SudoersSetup::SudoersSetup(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->helper = d->account = {{u"setUp"_s, false}, {u"file"_s, QString()}, {u"rule"_s, QString()}, {u"installedMs"_s, 0.0}};
}

SudoersSetup::~SudoersSetup() = default; // a running pkexec ends with its QProcess (the engine is going away)

bool SudoersSetup::toolInstalled() const
{
    return d->toolInstalled;
}

bool SudoersSetup::busy() const
{
    return !d->busyKind.isEmpty();
}

QString SudoersSetup::busyRequest() const
{
    return d->busyKind.isEmpty() ? QString() : d->busyRequest;
}

QString SudoersSetup::helperMode() const
{
    return d->mode;
}

QVariantList SudoersSetup::approvals() const
{
    return d->approvals;
}

QVariantMap SudoersSetup::stopRule() const
{
    return d->stopRule;
}

bool SudoersSetup::stopRuleApplies() const
{
    return d->stopRuleApplies;
}

QVariantList SudoersSetup::outsideRules() const
{
    return d->outsideRules;
}

QString SudoersSetup::outsideState() const
{
    return d->outsideState;
}

QString SudoersSetup::backupDir() const
{
    return QString::fromLatin1(slbsudoers::kStateDir) + QLatin1Char('/') + QString::fromLatin1(slbsudoers::kBackupDirName);
}

QVariantList SudoersSetup::approvalsFor(const QString &key) const
{
    QVariantList out;
    for (const QVariant &v : std::as_const(d->approvals)) {
        if (v.toMap().value(u"key"_s).toString() == key) {
            out << v;
        }
    }
    return out;
}

bool SudoersSetup::passwordlessApprovalNeeded(const QString &key)
{
    const unsigned uid = unsigned(::getuid());
    if (slbsudoers::readMode(stateDir().toStdString(), uid, stateOwner()) != slbsudoers::SudoMode::Approved) {
        return false;
    }
    const std::string wanted = key.toStdString();
    for (const slbsudoers::Approval &a : slbsudoers::readApprovals(stateDir().toStdString(), uid, stateOwner())) {
        if (a.key == wanted) {
            return false;
        }
    }
    return true;
}

SudoersSetup::PasswordlessCheck SudoersSetup::checkPasswordless(const RootItemSpec &item, bool terminal, qint64 hashLimit)
{
    using State = PasswordlessCheck::State;
    PasswordlessCheck out;
    const unsigned uid = unsigned(::getuid());
    const std::string dir = stateDir().toStdString();
    if (slbsudoers::readMode(dir, uid, stateOwner()) == slbsudoers::SudoMode::Any) {
        out.state = State::AnyProgram;
        return out;
    }
    if (item.argv.isEmpty() || item.itemArgIndex < 0 || item.itemArgIndex >= item.argv.size()) {
        return out; // Unknown: nothing the helper would describe
    }
    // the list as the helper reads it (missing, foreign or not parsing: nothing is approved); one
    // this user may not read (0600 on a file system without ACLs) leaves the answer to the helper
    std::vector<slbsudoers::Approval> list;
    {
        const std::string name = slbsudoers::approvalsFileName(uid);
        bool missing = false;
        const auto text = slbsudoers::readProtectedFile(dir, name, stateOwner(), slbsudoers::kMaxApprovalsFile, &missing);
        if (text) {
            if (auto parsed = slbsudoers::parseApprovals(*text)) {
                list = std::move(*parsed);
            }
        } else if (!missing && ::access((dir + "/" + name).c_str(), R_OK) != 0 && errno == EACCES) {
            return out;
        }
    }
    // the record, as slbhelper::describeItem makes it
    const slbsafety::FsOps ops = slbsafety::FsOps::real();
    auto native = [](const QString &s) {
        return QFile::encodeName(s).toStdString();
    };
    slbsudoers::Approval now;
    for (const QString &a : item.argv) {
        now.argv.push_back(native(a));
    }
    now.itemArgIndex = item.itemArgIndex;
    const std::string itemPath = now.argv[static_cast<std::size_t>(item.itemArgIndex)];
    now.program = ops.realpath(now.argv[0]);
    now.file = ops.realpath(itemPath);
    const std::string cwd = native(item.cwd);
    const std::string realCwd = ops.realpath(cwd);
    now.cwd = realCwd.empty() ? cwd : realCwd;
    std::vector<std::string> requested;
    for (const QString &e : item.env) {
        requested.push_back(e.toStdString()); // as RootSession sends them (UTF-8)
    }
    now.env = slbsudoers::approvalEnv(requested, item.allowDangerousEnv);
    now.gui = item.display.enabled;
    now.dangerousEnv = item.allowDangerousEnv;
    now.terminal = terminal;
    for (const QString &l : CommandBuilder::approvalLimitWords(item)) {
        now.limits.push_back(l.toStdString());
    }
    // the content counts only when an approval names the same file: else it is new either way
    const bool candidate = std::any_of(list.begin(), list.end(), [&now, &itemPath](const slbsudoers::Approval &a) {
        return !now.file.empty() ? a.file == now.file : a.argv[static_cast<std::size_t>(a.itemArgIndex)] == itemPath;
    });
    bool readable = true;
    if (candidate) {
        constexpr qint64 kMaxHashed = 2LL * 1024 * 1024 * 1024; // slbhelper::kMaxHashedSize
        struct stat pre {};
        if (now.file.empty() || ::stat(now.file.c_str(), &pre) != 0 || !S_ISREG(pre.st_mode) || qint64(pre.st_size) > kMaxHashed) {
            readable = false; // the helper does not read it either
        } else if (qint64(pre.st_size) > hashLimit) {
            return out; // Unknown: too large to hash here
        } else {
            const int fd = ::open(now.file.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
            if (fd < 0 && errno == EACCES) {
                return out; // root may read it, this user may not: the helper decides
            }
            struct stat st {};
            if (fd < 0 || ::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || qint64(st.st_size) > kMaxHashed) {
                readable = false;
            } else {
                now.sha256 = slbsafety::sha256File(fd);
                if (const auto sb = slbsafety::shebangTarget(fd, slbsafety::kRootPath, ops); sb && !sb->interpreter.empty()) {
                    const std::string interp = ops.realpath(sb->interpreter);
                    now.runners.push_back(interp.empty() ? sb->interpreter : interp);
                    if (sb->unclear) {
                        readable = false; // not approvable, as the helper finds
                        const std::string prog = sb->program.empty() ? std::string() : ops.realpath(sb->program);
                        now.runners.push_back(!sb->program.empty() ? (prog.empty() ? sb->program : prog) : std::string("?"));
                    } else if (!sb->program.empty()) {
                        const std::string prog = ops.realpath(sb->program);
                        now.runners.push_back(prog.empty() ? sb->program : prog);
                    } else if (!sb->programFound) {
                        now.runners.push_back("?");
                    }
                }
            }
            if (fd >= 0) {
                ::close(fd);
            }
        }
        readable = readable && !now.sha256.empty();
    }
    const slbsudoers::ApprovalVerdict v = slbsudoers::matchApprovals(list, now, itemPath, readable);
    if (v.allowed) {
        out.state = State::Approved;
        return out;
    }
    out.state = v.code == "S45" ? State::Changed : State::NotApproved;
    out.code = QString::fromStdString(v.code);
    QStringList args;
    for (const std::string &a : v.args) {
        args << QString::fromStdString(a);
    }
    out.detail = args.join(QLatin1Char('\n'));
    return out;
}

QVariantMap SudoersSetup::helperRule() const
{
    return d->helper;
}

QVariantMap SudoersSetup::accountRule() const
{
    return d->account;
}

bool SudoersSetup::likelySudoUser() const
{
    return d->likelySudoUser;
}

void SudoersSetup::refresh()
{
    const QFileInfo tool(toolPath());
    d->toolInstalled = tool.isFile() && tool.isExecutable();
#if !defined(SLB_TESTING)
    d->toolInstalled = d->toolInstalled && QFileInfo::exists(kSudoersPolicyFile);
#endif
    d->helper = readStatus(slbsudoers::Kind::Helper, d->uid);
    d->account = readStatus(slbsudoers::Kind::Account, d->uid);
    d->likelySudoUser = inSudoGroup();
    d->mode = QString::fromLatin1(slbsudoers::modeWord(slbsudoers::readMode(stateDir().toStdString(), d->uid, stateOwner())));
    d->approvals = readApprovalList(d->uid);
    d->stopRule = readStopRule(d->foundStopRule);
    d->stopRuleApplies = userNameFitsStopRule();
    Q_EMIT changed();
}

QString SudoersSetup::ruleFile(const QString &kind) const
{
    const auto k = kindOf(kind);
    if (!k) {
        return {};
    }
    return QString::fromLatin1(slbsudoers::kSudoersDir) + QLatin1Char('/') + QString::fromStdString(slbsudoers::ruleFileName(*k, d->uid));
}

QString SudoersSetup::ruleText(const QString &kind) const
{
    const auto k = kindOf(kind);
    if (!k) {
        return {};
    }
    return QString::fromStdString(slbsudoers::ruleFileText(*k, d->uid, kHelperNoPasswdPath.toStdString()));
}

QString SudoersSetup::ruleLine(const QString &kind) const
{
    const auto k = kindOf(kind);
    if (!k) {
        return {};
    }
    return QString::fromStdString(slbsudoers::ruleLine(*k, d->uid, kHelperNoPasswdPath.toStdString()));
}

bool SudoersSetup::setUp(const QString &kind)
{
    return start(kind, u"install"_s);
}

bool SudoersSetup::remove(const QString &kind)
{
    return start(kind, u"remove"_s);
}

bool SudoersSetup::start(const QString &kind, const QString &action)
{
    if (busy() || !kindOf(kind)) {
        return false;
    }
    return startWord(kind, action, {action + QLatin1Char('-') + kind});
}

bool SudoersSetup::startWord(const QString &kind, const QString &action, const QStringList &words)
{
    const QString tool = toolPath();
    if (!QFileInfo(tool).isExecutable()) {
        Q_EMIT finished(kind, action, false, u"no-tool"_s, resultText(kind, action, u"no-tool"_s, {}));
        return false;
    }
    const QString pkexec = findProgram(u"pkexec"_s);
    if (pkexec.isEmpty()) {
        Q_EMIT finished(kind, action, false, u"no-pkexec"_s, resultText(kind, action, u"no-pkexec"_s, {}));
        return false;
    }
    return run(pkexec, QStringList{tool} + words, kind, action, words.first(), u"slb-sudoers: "_s);
}

bool SudoersSetup::setStopRule(bool on)
{
    if (busy()) {
        return false;
    }
    const QString action = on ? u"install"_s : u"remove"_s;
    return startWord(u"stop-rule"_s, action, {action + u"-stop-rule"_s});
}

bool SudoersSetup::removeOutsideRule(const QString &covers, const QString &name)
{
    if (busy() || !slbsudoers::coversFromName(covers.toStdString()) || !validOutsideName(name)) {
        return false;
    }
    const QString word = u"remove-outside-"_s + (covers == QLatin1String("all") ? u"account"_s : covers) + u"-rule"_s;
    return startWord(u"outside"_s, u"remove"_s, {word, name});
}

bool SudoersSetup::findOutsideRules(bool asked)
{
    if (d->findProcess || (!asked && d->outsideState == QLatin1String("refused"))) {
        return false;
    }
    const QString tool = findToolPath();
    const QString pkexec = findProgram(u"pkexec"_s);
    if (!QFileInfo(tool).isExecutable() || pkexec.isEmpty()) {
        return false;
    }
    // without the find action for slb-sudoers-find (a partial update, or a policy from before it),
    // pkexec would ask for the administrator password just because the page opened
    const QString policy = policyFile();
    QFile f(policy);
    const QByteArray policyText = !policy.isEmpty() && f.open(QIODevice::ReadOnly) ? f.read(1024 * 1024) : QByteArray();
    if (!policyText.contains("\"io.github.cir0cuit.superlaunchbox.sudoers-find-outside-rules\"")
        || !policyText.contains(">" + QFile::encodeName(kSudoersFindPath) + "</annotate>")) {
        qCWarning(SLB_LOG) << "passwordless sudo: the installed policy has no find action; not looking for rules made outside Super Launchbox";
        d->outsideState = u"failed"_s;
        d->outsideRules.clear();
        Q_EMIT changed();
        return false;
    }
    TestGuard::checkProgram(pkexec);
    auto *proc = new QProcess(this);
    d->findProcess = proc;
    proc->setProgram(pkexec);
    proc->setArguments({tool, u"find-outside-rules"_s});
    proc->setStandardInputFile(QProcess::nullDevice());
    proc->setStandardErrorFile(QProcess::nullDevice());
    auto done = std::make_shared<bool>(false);
    auto complete = [this, proc, done](int exitCode) {
        if (*done) {
            return;
        }
        *done = true;
        const QByteArray output = proc->readAllStandardOutput();
        proc->deleteLater();
        d->findProcess.clear();
        QVariantList rules;
        std::optional<bool> stop;
        if (exitCode == 126 || exitCode == 127) {
            d->outsideState = u"refused"_s; // dismissed or not allowed: not again by itself
        } else if (exitCode == 0 && output.size() <= 64 * 1024 && parseOutsideRules(output, d->uid, &rules, &stop)) {
            d->outsideState = u"done"_s;
        } else {
            qCWarning(SLB_LOG) << "passwordless sudo: looking for rules made outside Super Launchbox ended with" << exitCode;
            d->outsideState = u"failed"_s;
            rules.clear();
        }
        d->outsideRules = rules;
        if (stop) {
            d->foundStopRule = stop;
        }
        d->stopRule = readStopRule(d->foundStopRule);
        Q_EMIT changed();
    };
    connect(proc, &QProcess::finished, this, [complete](int exitCode, QProcess::ExitStatus status) {
        complete(status == QProcess::NormalExit ? exitCode : 255);
    });
    connect(proc, &QProcess::errorOccurred, this, [complete](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            complete(-1);
        }
    });
    d->outsideState = u"looking"_s;
    proc->start(QIODevice::ReadOnly);
    Q_EMIT changed();
    return true;
}

bool SudoersSetup::setMode(const QString &mode)
{
    if (busy() || (mode != QLatin1String("approved") && mode != QLatin1String("any"))) {
        return false;
    }
    const QString kind = u"mode"_s;
    const QString tool = toolPath();
    if (!QFileInfo(tool).isExecutable()) {
        Q_EMIT finished(kind, mode, false, u"no-tool"_s, resultText(kind, mode, u"no-tool"_s, {}));
        return false;
    }
    const QString pkexec = findProgram(u"pkexec"_s);
    if (pkexec.isEmpty()) {
        Q_EMIT finished(kind, mode, false, u"no-pkexec"_s, resultText(kind, mode, u"no-pkexec"_s, {}));
        return false;
    }
    const QString word = u"mode-"_s + mode;
    return run(pkexec, {tool, word}, kind, mode, word, u"slb-sudoers: "_s);
}

bool SudoersSetup::removeApproval(const QString &id)
{
    static const QRegularExpression valid(u"^([0-9a-f]{16}|all)$"_s);
    if (busy() || !valid.match(id).hasMatch()) {
        return false;
    }
    const QString kind = u"approval"_s;
    const QString action = id == QLatin1String("all") ? u"remove-all"_s : u"remove"_s;
    const QString sudo = findProgram(u"sudo"_s);
    if (sudo.isEmpty()) {
        Q_EMIT finished(kind, action, false, u"no-sudo"_s, resultText(kind, action, u"no-sudo"_s, {}));
        return false;
    }
    // without a password: removing an approval only takes rights away
    return run(sudo, {u"-n"_s, u"--"_s, Paths::fromEnvironment().helperNoPasswd, u"--unapprove"_s, id}, kind, action, u"unapprove"_s,
               u"slb-root-helper: "_s);
}

bool SudoersSetup::run(const QString &program, const QStringList &arguments, const QString &kind, const QString &action, const QString &busyRequest,
                       const QString &detailPrefix)
{
    TestGuard::checkProgram(program);
    auto *proc = new QProcess(this);
    d->process = proc;
    d->busyKind = kind;
    d->busyAction = action;
    d->busyRequest = busyRequest;
    proc->setProgram(program);
    proc->setArguments(arguments);
    proc->setProcessChannelMode(QProcess::MergedChannels);
    proc->setStandardInputFile(QProcess::nullDevice());
    auto done = std::make_shared<bool>(false);
    auto complete = [this, proc, kind, action, done, detailPrefix](int exitCode) {
        if (*done) {
            return;
        }
        *done = true;
        const QString output = QString::fromUtf8(proc->readAll().left(4096)).trimmed();
        proc->deleteLater();
        d->busyKind.clear();
        d->busyAction.clear();
        d->busyRequest.clear();
        // the tool's own line, without its prefix and the noise of pkexec or sudo
        QString detail;
        for (const QString &line : output.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            if (line.startsWith(detailPrefix)) {
                detail = line.mid(detailPrefix.size());
            }
        }
        QString code;
        if (kind == QLatin1String("approval")) {
            code = exitCode < 0 ? u"no-sudo"_s : exitCode == 0 ? QString() : exitCode == 1 ? u"not-allowed"_s : u"failed"_s;
        } else {
            code = exitCode < 0 ? u"no-pkexec"_s : codeForExit(exitCode);
        }
        if (!code.isEmpty()) {
            qCWarning(SLB_LOG) << "passwordless sudo:" << action << kind << "ended with" << exitCode << output.left(400);
        }
        if (kind == QLatin1String("stop-rule") && code.isEmpty()) {
            // the last find no longer tells: when this user cannot search the rules folder
            // (Fedora, Arch: 0750 root:polkitd), a removal would otherwise still read as allowed
            d->foundStopRule = action == QLatin1String("install");
        }
        refresh();
        Q_EMIT finished(kind, action, code.isEmpty(), code, resultText(kind, action, code, detail, helperMode()));
        if (kind == QLatin1String("outside")) {
            findOutsideRules(true); // what is in place now
        }
    };
    connect(proc, &QProcess::finished, this, [complete](int exitCode, QProcess::ExitStatus status) {
        complete(status == QProcess::NormalExit ? exitCode : 255);
    });
    connect(proc, &QProcess::errorOccurred, this, [complete](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            complete(-1);
        }
    });
    proc->start(QIODevice::ReadOnly);
    Q_EMIT changed();
    return true;
}

QString SudoersSetup::codeForExit(int exitCode)
{
    switch (exitCode) {
    case slbsudoers::kExitOk:
        return {};
    case 126:
        return u"cancelled"_s; // pkexec: the dialog was dismissed
    case 127:
        return u"not-authorized"_s; // pkexec: not authorised, or authentication failed
    case slbsudoers::kExitInvoker:
        return u"invoker"_s;
    case slbsudoers::kExitNoIncludeDir:
        return u"no-includedir"_s;
    case slbsudoers::kExitNoVisudo:
        return u"no-visudo"_s;
    case slbsudoers::kExitInvalid:
        return u"invalid"_s;
    case slbsudoers::kExitForeign:
        return u"foreign"_s;
    case slbsudoers::kExitNoSudoers:
        return u"no-sudo"_s;
    case slbsudoers::kExitUnsafeHelper:
        return u"unsafe-helper"_s;
    case slbsudoers::kExitNotRecognised:
        return u"not-recognised"_s;
    case slbsudoers::kExitRestored:
        return u"restored"_s;
    case slbsudoers::kExitSudoBroken:
        return u"sudo-broken"_s;
    case slbsudoers::kExitNoPolkit:
        return u"no-polkit"_s;
    case slbsudoers::kExitPolkitUnsafe:
        return u"polkit-unsafe"_s;
    }
    return u"failed"_s;
}

QString SudoersSetup::resultText(const QString &kind, const QString &action, const QString &code, const QString &detail, const QString &mode)
{
    if (kind == QLatin1String("approval")) {
        const bool all = action == QLatin1String("remove-all");
        if (code.isEmpty()) {
            return all ? i18nc("@info passwordless approvals removed",
                               "Removed. No program starts without a password any more until you approve it again.")
                       : i18nc("@info passwordless approval removed",
                               "Removed. The program asks for your password once again the next time it starts as administrator.");
        }
        if (code == QLatin1String("no-sudo")) {
            return i18nc("@info passwordless approvals", "sudo is not installed, so nothing was removed.");
        }
        if (code == QLatin1String("not-allowed")) {
            return i18nc("@info passwordless approvals",
                         "sudo did not allow Super Launchbox to change the list without a password, so nothing was removed. Without a working "
                         "rule for Super Launchbox the approvals have no effect; removing passwordless sudo for Super Launchbox clears them.");
        }
        const QString text = i18nc("@info passwordless approvals", "Something went wrong, so the approval may not be removed. The list above shows what is in place now.");
        return detail.isEmpty() ? text : i18nc("@info sentence, then the tool's own message", "%1 Details: %2", text, detail);
    }
    const bool outside = kind == QLatin1String("outside");
    const bool stop = kind == QLatin1String("stop-rule");
    if (outside && code.isEmpty()) {
        return i18nc("@info a sudo rule file was removed; %1 is a folder", "Removed. A copy of the file is kept in %1, which only the administrator can read.",
                     QString::fromLatin1(slbsudoers::kStateDir) + QLatin1Char('/') + QString::fromLatin1(slbsudoers::kBackupDirName));
    }
    if (stop && code.isEmpty()) {
        return i18nc("@info stopping without a password allowed or removed", "Done.");
    }
    if (kind == QLatin1String("mode") && code.isEmpty()) {
        return action == QLatin1String("any")
            ? i18nc("@info passwordless mode set", "Done. Super Launchbox can now start any program as administrator without a password.")
            : i18nc("@info passwordless mode set", "Done. Only programs you approved start without a password.");
    }
    const bool helper = kind == QLatin1String("helper") || kind == QLatin1String("mode");
    const bool install = action == QLatin1String("install");
    if (code.isEmpty()) {
        if (install) {
            if (!helper) {
                return i18nc("@info passwordless sudo set up", "Done. sudo no longer asks for your password.");
            }
            // only programs set to "sudo without a password" (the dialog's box may make it the default)
            return mode == QLatin1String("any")
                ? i18nc("@info passwordless sudo set up", "Done. Programs set to \"sudo without a password\" now start without asking for a password.")
                : i18nc("@info passwordless sudo set up",
                        "Done. Programs set to \"sudo without a password\" now start without asking for a password, each one after you "
                        "approved it once with your password.");
        }
        // the other rule of Super Launchbox, or one made outside it, may still be in place
        return helper ? i18nc("@info passwordless sudo removed",
                              "Removed. Super Launchbox can no longer start programs as administrator without a password, unless another rule "
                              "still allows it.")
                      : i18nc("@info passwordless sudo removed", "Removed. sudo asks for your password again, unless another rule still allows it.");
    }
    QString text;
    if (code == QLatin1String("cancelled")) {
        text = i18nc("@info passwordless sudo", "The password dialog was closed. Nothing was changed.");
    } else if (code == QLatin1String("not-authorized")) {
        text = i18nc("@info passwordless sudo",
                     "The change was not allowed: the password was not accepted, or this account may not make administrator changes. Nothing was changed.");
    } else if (code == QLatin1String("no-pkexec")) {
        text = i18nc("@info passwordless sudo",
                     "The program that asks for the administrator password (pkexec) is not installed, so Super Launchbox cannot ask for it. Nothing "
                     "was changed.");
    } else if (code == QLatin1String("no-tool")) {
        text = i18nc("@info passwordless sudo", "The setup tool of Super Launchbox is not installed. Install Super Launchbox again, then try again.");
    } else if (code == QLatin1String("invoker")) {
        text = i18nc("@info passwordless sudo", "The setup tool could not tell which user account to set up. Nothing was changed.");
    } else if (code == QLatin1String("no-includedir")) {
        text = i18nc("@info passwordless sudo", "sudo on this computer is set up in a way Super Launchbox cannot add rules to, so nothing was changed.");
    } else if (code == QLatin1String("no-visudo")) {
        text = outside ? i18nc("@info removing a sudo rule file",
                               "The program sudo uses to check its settings is not installed, so the file could not be removed safely and was left "
                               "alone. Nothing was changed.")
                       : i18nc("@info passwordless sudo",
                               "The program sudo uses to check its rules is not installed, so the rule could not be checked and was not added. "
                               "Nothing was changed.");
    } else if (code == QLatin1String("invalid")) {
        text = i18nc("@info passwordless sudo", "sudo's own check did not accept the rule, so it was not added. Nothing was changed.");
    } else if (code == QLatin1String("foreign")) {
        text = stop ? i18nc("@info stopping without a password",
                            "A file with the same name in this computer's permission settings was not created by Super Launchbox, so it was left "
                            "alone. Nothing was changed.")
                    : i18nc("@info passwordless sudo",
                            "A file with the same name in /etc/sudoers.d was not created by Super Launchbox, so it was left alone. Nothing was changed.");
    } else if (code == QLatin1String("not-recognised")) {
        text = i18nc("@info removing a sudo rule file",
                     "The file is no longer one that Super Launchbox can recognise (it holds more than the one rule, or it changed), so it was "
                     "left alone. Nothing was changed.");
    } else if (code == QLatin1String("restored")) {
        text = i18nc("@info removing a sudo rule file", "sudo's own check found a problem without this file, so it was put back. Nothing was changed.");
    } else if (code == QLatin1String("sudo-broken")) {
        text = i18nc("@info removing a sudo rule file", "sudo's settings already contain an error, so Super Launchbox did not change them. Nothing was changed.");
    } else if (code == QLatin1String("no-polkit")) {
        text = i18nc("@info stopping without a password",
                     "This computer's permission settings could not be found, so the permission could not be added. Nothing was changed.");
    } else if (code == QLatin1String("polkit-unsafe")) {
        text = i18nc("@info stopping without a password",
                     "The folder for this computer's permission settings can be changed by other users, so Super Launchbox did not add the "
                     "permission. Nothing was changed.");
    } else if (code == QLatin1String("no-sudo")) {
        text = i18nc("@info passwordless sudo", "sudo is not installed, or its settings file was not found. Nothing was changed.");
    } else if (code == QLatin1String("unsafe-helper")) {
        text = i18nc("@info passwordless sudo",
                     "The administrator helper of Super Launchbox is missing, or it is installed where users other than the administrator can "
                     "change it. A passwordless rule for it would then let them become administrator, so it was not added. Nothing was changed. "
                     "Install Super Launchbox again with the standard locations.");
    } else {
        text = i18nc("@info passwordless sudo", "Something went wrong, so the change may not be complete. The status above shows what is in place now.");
    }
    const bool withDetail = !detail.isEmpty()
        && (code == QLatin1String("invalid") || code == QLatin1String("foreign") || code == QLatin1String("failed") || code == QLatin1String("invoker")
            || code == QLatin1String("unsafe-helper") || code == QLatin1String("restored") || code == QLatin1String("sudo-broken")
            || code == QLatin1String("polkit-unsafe"));
    return withDetail ? i18nc("@info sentence, then the tool's own message", "%1 Details: %2", text, detail) : text;
}
}
