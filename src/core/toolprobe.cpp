// SPDX-License-Identifier: GPL-2.0-or-later
//
// See toolprobe.h. What the host offers.
//
// A probe has three parts, none of which blocks the GUI thread:
//  1. a job on SLB::workerPool() that searches PATH (QStandardPaths::findExecutable over the
//     process's own PATH, which inside plasmashell is plasmashell's) and the fixed candidate paths,
//     and reads small files: /etc/os-release, kdeglobals/kdesurc (KConfig), /proc/self/mountinfo,
//     /proc/self/cgroup and the user manager's cgroup.controllers, Steam/Proton/JVM directories;
//  2. asynchronous QProcess runs of trusted system tools for versions only: `systemctl --version`,
//     `run0 --version`, `sudo -V`, `wine --version` (5 s each, LC_ALL=C, killed on timeout), plus
//     `flatpak list --app --columns=application` (refreshFlatpakApps, its own signal), and
//     `sudo -n -l <helper>` and `sudo -n -l` once probeSudoNoPasswd() asked for it (they only
//     list, never run the helper, never prompt; they are not run before, because sudo may log or
//     mail a list request of a user without sudo rights);
//  3. SystemdClient (InstanceRegistry::shared()->systemd()): systemdUser = the user manager is on
//     the session bus, graphicalSessionActive = graphical-session.target is active (unknown → true).
//     The target is reached only after plasmashell has started, so a probe at login finds it
//     inactive: it is watched, and `changed` is emitted when it becomes active.
// `available` turns true when 1–3 are done; every later probe only emits `changed`.
//
// Test builds (SLB_TESTING): every fixed path (kdesu candidates, /etc/os-release, /sys/fs/cgroup,
// /dev/fuse, library directories, the polkit policy, JVM and wine directories) is prefixed with
// TestGuard::fixedPathRoot(); every program start passes TestGuard::checkProgram; the helper counts
// as installed when it is owned by root or by the test user (the test libexec link cannot be
// root-owned); the D-Bus query is skipped for the real DBusSystemdClient outside a private test bus.
//
// Implementation choices:
//  * The terminal table (ids, binaries, names, tested flags) is kept here so detection does not
//    depend on Terminals. defaultTerminalId: kdeglobals TerminalApplication mapped to a built-in
//    id when installed; an unknown binary that exists → "custom-kde"; otherwise konsole, then the
//    first installed terminal, then "".
//  * pkexec --version is not run: no snapshot field uses the polkit version.
//  * systemdUser falls back to "$XDG_RUNTIME_DIR/systemd/private exists" when no SystemdClient exists.
//  * userCgroupControllers stays empty (= unknown) when the cgroup cannot be read.
//  * Proton entries: id "proton:<directory name>", path = the directory holding the `proton`
//    script, version = the second word of its `version` file, else the directory name.
//  * sudoNoPasswd: exit 0 of `sudo -n -l <helper>` → "available"; any other end (a password is
//    required, no rule, sudo-rs' "interactive authentication is required", timeout) →
//    "needs-password". With listpw=any (sudo's default) a listing needs no password as soon as one
//    rule of the user is NOPASSWD, so "available" can be wrong for a user with an unrelated NOPASSWD
//    rule; the run then ends "not authorized" with the hint (RootSession), never with a prompt.
//  * helperRule / accountRule: the plain listing `sudo -n -l` read by slbsudoers::parseSudoList
//    (COLUMNS=4096 keeps sudo from wrapping it): "yes" when a NOPASSWD entry running as root covers
//    the helper (its path or ALL) / ALL, "no" when it covers none or the listing was refused (with
//    listpw=any a refusal means no NOPASSWD rule at all), "" when not asked or not readable. The
//    Security page tells rules made outside Super Launchbox by them.

#include "toolprobe.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMutex>
#include <QPointer>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>

#include <KConfig>
#include <KConfigGroup>
#include <KShell>

#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <functional>

#include "dbussystemdclient.h"
#include "fileclassifier.h"
#include "sudoers.h"
#include "instanceregistry.h"
#include "paths.h"
#include "slbglobal.h"
#include "systemdclient.h"
#include "testguard.h"
#include "unituser.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
ToolProbe *s_shared = nullptr;

struct TerminalRow {
    const char *id;
    const char *name;
    bool tested;
};

const QList<TerminalRow> &terminalRows()
{
    static const QList<TerminalRow> rows = {
        {"konsole", "Konsole", true},
        {"xterm", "XTerm", true},
        {"kitty", "kitty", false},
        {"alacritty", "Alacritty", false},
        {"foot", "foot", false},
        {"wezterm", "WezTerm", false},
        {"gnome-terminal", "GNOME Terminal", false},
        {"kgx", "Console (kgx)", false},
        {"ptyxis", "Ptyxis", false},
        {"xdg-terminal-exec", "xdg-terminal-exec", false},
    };
    return rows;
}

QString root(const QString &fixedPath)
{
    return TestGuard::fixedPathRoot() + fixedPath;
}

bool isExecutableFile(const QString &path)
{
    const QFileInfo fi(path);
    return fi.isFile() && fi.isExecutable();
}

QString findTool(const QString &name, const QStringList &fixedCandidates = {})
{
    const QString found = QStandardPaths::findExecutable(name);
    if (!found.isEmpty()) {
        return found;
    }
    for (const QString &candidate : fixedCandidates) {
        const QString path = root(candidate);
        if (isExecutableFile(path)) {
            return path;
        }
    }
    return {};
}

QHash<QString, QString> readOsRelease()
{
    QHash<QString, QString> values;
    for (const QString &candidate : {u"/etc/os-release"_s, u"/usr/lib/os-release"_s}) {
        QFile file(root(candidate));
        if (!file.open(QIODevice::ReadOnly)) {
            continue;
        }
        const QList<QByteArray> lines = file.read(64 * 1024).split('\n');
        for (const QByteArray &raw : lines) {
            const QString line = QString::fromUtf8(raw).trimmed();
            const qsizetype eq = line.indexOf(QLatin1Char('='));
            if (line.startsWith(QLatin1Char('#')) || eq <= 0) {
                continue;
            }
            QString value = line.mid(eq + 1).trimmed();
            if (value.size() >= 2 && (value.startsWith(QLatin1Char('"')) || value.startsWith(QLatin1Char('\''))) && value.endsWith(value.at(0))) {
                value = value.mid(1, value.size() - 2);
            }
            values.insert(line.left(eq), value);
        }
        break;
    }
    return values;
}

/// Mount options of the mount holding `path` (longest mount point prefix), from /proc/self/mountinfo.
bool mountedNoexec(const QString &path)
{
    QFile file(u"/proc/self/mountinfo"_s);
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QString target = QFileInfo(path).canonicalFilePath().isEmpty() ? QDir::cleanPath(path) : QFileInfo(path).canonicalFilePath();
    QString best;
    bool noexec = false;
    const QList<QByteArray> lines = file.readAll().split('\n');
    for (const QByteArray &line : lines) {
        const QList<QByteArray> f = line.split(' ');
        if (f.size() < 6) {
            continue;
        }
        QString mountPoint = QString::fromUtf8(f.at(4));
        mountPoint.replace(u"\\040"_s, u" "_s).replace(u"\\011"_s, u"\t"_s).replace(u"\\012"_s, u"\n"_s).replace(u"\\134"_s, u"\\"_s);
        const bool inside = target == mountPoint || mountPoint == QLatin1String("/") || target.startsWith(mountPoint + QLatin1Char('/'));
        if (inside && mountPoint.size() >= best.size()) {
            best = mountPoint;
            noexec = f.at(5).split(',').contains("noexec");
        }
    }
    return noexec;
}

QSet<QString> userControllers(uint uid)
{
    QFile cgroup(u"/proc/self/cgroup"_s);
    if (!cgroup.open(QIODevice::ReadOnly)) {
        return {};
    }
    const QString marker = u"/user@"_s + QString::number(uid) + u".service"_s;
    const QList<QByteArray> lines = cgroup.readAll().split('\n');
    for (const QByteArray &raw : lines) {
        const QString line = QString::fromUtf8(raw);
        if (!line.startsWith(QLatin1String("0::"))) {
            continue;
        }
        const QString path = line.mid(3);
        const qsizetype at = path.indexOf(marker);
        if (at < 0) {
            continue;
        }
        QFile controllers(root(u"/sys/fs/cgroup"_s + path.left(at + marker.size()) + u"/cgroup.controllers"_s));
        if (!controllers.open(QIODevice::ReadOnly)) {
            return {};
        }
        QSet<QString> out;
        const QStringList words = QString::fromUtf8(controllers.readAll()).split(QRegularExpression(u"\\s+"_s), Qt::SkipEmptyParts);
        for (const QString &w : words) {
            out.insert(w);
        }
        return out;
    }
    return {};
}

bool helperInstalled(const QString &helper)
{
    struct stat st;
    if (::stat(QFile::encodeName(helper).constData(), &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return false;
    }
#if defined(SLB_TESTING)
    if (st.st_uid == ::getuid()) {
        return true; // the test libexec link points into the build tree
    }
#endif
    return st.st_uid == 0;
}

QString kdesuBackendSu(const QString &distroId)
{
    // An explicit super-user-command wins over the distribution default.
    for (const QString &file : {u"kdesurc"_s, u"kdeglobals"_s}) {
        KConfig config(file, KConfig::NoGlobals);
        const QString cmd = config.group(u"super-user-command"_s).readEntry("super-user-command", QString());
        if (!cmd.isEmpty()) {
            return cmd;
        }
    }
    return distroId == QLatin1String("arch") ? u"su"_s : QString();
}

void addJava(QList<JavaInfo> &out, QSet<QString> &seen, const QString &candidate)
{
    if (candidate.isEmpty() || !isExecutableFile(candidate)) {
        return;
    }
    const QString canonical = QFileInfo(candidate).canonicalFilePath();
    const QString key = canonical.isEmpty() ? candidate : canonical;
    if (seen.contains(key)) {
        return;
    }
    seen.insert(key);
    JavaInfo j;
    j.path = candidate;
    j.home = QFileInfo(QFileInfo(key).absolutePath()).absolutePath(); // <home>/bin/java
    j.gui = FileClassifier::javaHasGui(j.home);
    out.append(j);
}

QStringList steamRoots(const QString &home)
{
    return {home + u"/.local/share/Steam"_s, home + u"/.steam/steam"_s, home + u"/.steam/root"_s,
            home + u"/.var/app/com.valvesoftware.Steam/.local/share/Steam"_s, home + u"/snap/steam/common/.local/share/Steam"_s};
}

void addProtonDirs(QList<WineRunnerInfo> &out, QSet<QString> &seen, const QString &dir, const QStringList &nameFilters)
{
    const QDir base(dir);
    const QFileInfoList entries = base.entryInfoList(nameFilters, QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QFileInfo &entry : entries) {
        const QString script = entry.absoluteFilePath() + u"/proton"_s;
        if (!QFileInfo(script).isFile()) {
            continue;
        }
        const QString canonical = entry.canonicalFilePath();
        if (seen.contains(canonical)) {
            continue;
        }
        seen.insert(canonical);
        WineRunnerInfo w;
        w.kind = u"proton"_s;
        w.id = u"proton:"_s + entry.fileName();
        w.name = entry.fileName();
        w.path = entry.absoluteFilePath();
        QFile version(entry.absoluteFilePath() + u"/version"_s);
        if (version.open(QIODevice::ReadOnly)) {
            const QStringList words = QString::fromUtf8(version.readLine(256)).split(QLatin1Char(' '), Qt::SkipEmptyParts);
            w.version = words.size() >= 2 ? words.at(1).trimmed() : QString();
        }
        if (w.version.isEmpty()) {
            w.version = entry.fileName();
        }
        out.append(w);
    }
}

QStringList libraryFolders(const QString &steamRoot)
{
    QStringList out = {steamRoot};
    QFile vdf(steamRoot + u"/steamapps/libraryfolders.vdf"_s);
    if (vdf.open(QIODevice::ReadOnly)) {
        static const QRegularExpression re(u"\"path\"\\s+\"([^\"]+)\""_s);
        const QString text = QString::fromUtf8(vdf.read(1024 * 1024));
        auto it = re.globalMatch(text);
        while (it.hasNext()) {
            const QString p = it.next().captured(1).replace(u"\\\\"_s, u"\\"_s);
            if (!out.contains(p)) {
                out.append(p);
            }
        }
    }
    return out;
}

/// A user name or command path as one sudoers word: the characters sudoers(5) gives a meaning
/// (and white space) are escaped with a backslash.
QString sudoersWord(const QString &word)
{
    QString out;
    for (const QChar c : word) {
        if (c.isSpace() || QStringView(u"\\,:=()!#").contains(c)) {
            out += QLatin1Char('\\');
        }
        out += c;
    }
    return out;
}

/// Part 1 of a probe: everything that needs no process. Runs on SLB::workerPool().
ToolSnapshot gatherStatic()
{
    ToolSnapshot t;
    t.uid = uint(::getuid());
    {
        struct passwd pw;
        struct passwd *result = nullptr;
        char buf[4096];
        if (::getpwuid_r(::getuid(), &pw, buf, sizeof buf, &result) == 0 && result) {
            t.userName = QString::fromLocal8Bit(result->pw_name);
        } else {
            t.userName = qEnvironmentVariable("USER");
        }
    }
    t.homeDir = QDir::homePath();
    t.unitUser = QString::fromStdString(slbsafety::unitUser(t.userName.toStdString(), t.uid));
    t.waylandDisplay = qEnvironmentVariable("WAYLAND_DISPLAY");
    t.display = qEnvironmentVariable("DISPLAY");
    t.xauthority = qEnvironmentVariable("XAUTHORITY");
    t.xdgRuntimeDir = qEnvironmentVariable("XDG_RUNTIME_DIR");

    const QHash<QString, QString> os = readOsRelease();
    t.distroId = os.value(u"ID"_s);
    t.distroIdLike = os.value(u"ID_LIKE"_s).split(QLatin1Char(' '), Qt::SkipEmptyParts);

    t.systemdRun = findTool(u"systemd-run"_s);
    t.systemctl = findTool(u"systemctl"_s);
    t.journalctl = findTool(u"journalctl"_s);
    t.sh = isExecutableFile(u"/bin/sh"_s) ? u"/bin/sh"_s : findTool(u"sh"_s);
    t.bash = findTool(u"bash"_s);
    t.stdbuf = findTool(u"stdbuf"_s);
    t.sleep = findTool(u"sleep"_s);

    for (const TerminalRow &row : terminalRows()) {
        const QString path = findTool(QString::fromLatin1(row.id));
        if (!path.isEmpty()) {
            t.terminals.append(TerminalInfo{QString::fromLatin1(row.id), QString::fromLatin1(row.name), path, row.tested});
        }
    }
    {
        KConfig globals(u"kdeglobals"_s, KConfig::NoGlobals);
        t.kdeTerminalApplication = globals.group(u"General"_s).readEntry("TerminalApplication", QString()).trimmed();
    }
    auto installed = [&t](const QString &id) {
        return std::any_of(t.terminals.cbegin(), t.terminals.cend(), [&id](const TerminalInfo &i) {
            return i.id == id;
        });
    };
    // A command line; Terminals::argv splits it the same way.
    KShell::Errors kdeError = KShell::NoError;
    const QStringList kdeWords = KShell::splitArgs(t.kdeTerminalApplication, KShell::AbortOnMeta | KShell::TildeExpand, &kdeError);
    const bool kdeUsable = kdeError == KShell::NoError && !kdeWords.isEmpty();
    const QString kdeProgram = kdeUsable ? kdeWords.first() : t.kdeTerminalApplication.split(QLatin1Char(' '), Qt::SkipEmptyParts).value(0);
    const QString kdeBinary = QFileInfo(kdeProgram).fileName();
    const bool known = std::any_of(terminalRows().cbegin(), terminalRows().cend(), [&kdeBinary](const TerminalRow &r) {
        return kdeBinary == QLatin1String(r.id);
    });
    if (!kdeBinary.isEmpty() && known && installed(kdeBinary)) {
        t.defaultTerminalId = kdeBinary;
    } else if (!kdeBinary.isEmpty() && !known && kdeUsable && !findTool(kdeProgram).isEmpty()) {
        t.defaultTerminalId = u"custom-kde"_s;
    } else if (installed(u"konsole"_s)) {
        t.defaultTerminalId = u"konsole"_s;
    } else if (!t.terminals.isEmpty()) {
        t.defaultTerminalId = t.terminals.constFirst().id;
    }

    t.pkexec = findTool(u"pkexec"_s, {u"/usr/bin/pkexec"_s});
    if (!t.pkexec.isEmpty()) {
        struct stat st;
        t.pkexecSetuid = ::stat(QFile::encodeName(t.pkexec).constData(), &st) == 0 && (st.st_mode & S_ISUID);
    }
    t.sudo = findTool(u"sudo"_s);
    QStringList kdesuCandidates = {u"/usr/libexec/kf6/kdesu"_s, u"/usr/lib/kf6/kdesu"_s, u"/usr/lib64/libexec/kf6/kdesu"_s};
    {
        const QDir lib(root(u"/usr/lib"_s));
        const QStringList multiarch = lib.entryList({u"*-linux-gnu*"_s}, QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
        for (const QString &arch : multiarch) {
            kdesuCandidates.append(u"/usr/lib/"_s + arch + u"/libexec/kf6/kdesu"_s);
        }
    }
    t.kdesu = findTool(u"kdesu"_s, kdesuCandidates);
    t.kdesuMaySu = !t.kdesu.isEmpty() && kdesuBackendSu(t.distroId) == QLatin1String("su");
    t.run0 = findTool(u"run0"_s); // kept only when its version is >= 257, see finishVersions()

    const Paths paths = Paths::fromEnvironment();
    // both files of the helper installation: the helper and its passwordless copy
    t.helperInstalled = helperInstalled(paths.helper) && helperInstalled(paths.helperNoPasswd);
    if (!t.userName.isEmpty() && !paths.helperNoPasswd.isEmpty()) {
        t.sudoersLine = sudoersWord(t.userName) + u" ALL=(root) NOPASSWD: "_s + sudoersWord(paths.helperNoPasswd);
    }
    t.policyInstalled = QFileInfo::exists(root(kPolicyFile));

    t.xvfbRun = findTool(u"xvfb-run"_s);
    t.xhost = findTool(u"xhost"_s);
    t.gpg = findTool(u"gpg"_s);
    if (t.gpg.isEmpty()) {
        t.gpg = findTool(u"gpg2"_s);
    }
    t.unsquashfs = findTool(u"unsquashfs"_s);
    t.flatpak = findTool(u"flatpak"_s);
    t.wine = findTool(u"wine"_s, {u"/opt/wine-stable/bin/wine"_s, u"/opt/wine-staging/bin/wine"_s, u"/opt/wine-devel/bin/wine"_s});
    t.umuRun = findTool(u"umu-run"_s);

    if (!t.wine.isEmpty()) {
        t.wineRunners.append(WineRunnerInfo{u"wine"_s, u"wine"_s, u"Wine"_s, t.wine, QString()});
    }
    QSet<QString> protonSeen;
    QSet<QString> steamSeen;
    for (const QString &candidate : steamRoots(t.homeDir)) {
        const QString canonical = QFileInfo(candidate).canonicalFilePath();
        if (canonical.isEmpty() || steamSeen.contains(canonical) || !QFileInfo(canonical).isDir()) {
            continue;
        }
        steamSeen.insert(canonical);
        if (t.steamRoot.isEmpty()) {
            t.steamRoot = canonical;
        }
        for (const QString &library : libraryFolders(canonical)) {
            addProtonDirs(t.wineRunners, protonSeen, library + u"/steamapps/common"_s, {u"Proton*"_s});
        }
        addProtonDirs(t.wineRunners, protonSeen, canonical + u"/compatibilitytools.d"_s, {});
    }
    addProtonDirs(t.wineRunners, protonSeen, root(u"/usr/share/steam/compatibilitytools.d"_s), {});
    addProtonDirs(t.wineRunners, protonSeen, root(u"/usr/local/share/steam/compatibilitytools.d"_s), {});
    if (!t.umuRun.isEmpty()) {
        t.wineRunners.append(WineRunnerInfo{u"umu"_s, u"umu"_s, u"umu-launcher"_s, t.umuRun, QString()});
    }

    QSet<QString> javaSeen;
    const QString javaHome = qEnvironmentVariable("JAVA_HOME");
    if (!javaHome.isEmpty()) {
        addJava(t.javas, javaSeen, javaHome + u"/bin/java"_s);
    }
    addJava(t.javas, javaSeen, QStandardPaths::findExecutable(u"java"_s));
    const QDir jvm(root(u"/usr/lib/jvm"_s));
    for (const QString &dir : jvm.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name)) {
        addJava(t.javas, javaSeen, jvm.absoluteFilePath(dir) + u"/bin/java"_s);
    }

    const bool fuseBinary = !findTool(u"fusermount3"_s).isEmpty() || !findTool(u"fusermount"_s).isEmpty();
    struct stat fuse;
    const QByteArray fusePath = QFile::encodeName(root(u"/dev/fuse"_s));
    t.fusermount = fuseBinary && ::stat(fusePath.constData(), &fuse) == 0 && S_ISCHR(fuse.st_mode) && ::access(fusePath.constData(), R_OK | W_OK) == 0;
    for (const QString &dir : {u"/usr/lib64"_s, u"/usr/lib"_s, u"/lib64"_s, u"/lib"_s, u"/usr/lib/x86_64-linux-gnu"_s, u"/lib/x86_64-linux-gnu"_s,
                               u"/usr/lib/aarch64-linux-gnu"_s, u"/lib/aarch64-linux-gnu"_s}) {
        if (QFileInfo::exists(root(dir) + u"/libfuse.so.2"_s)) {
            t.libfuse2 = true;
            break;
        }
    }
    const QString tmp = qEnvironmentVariable("TMPDIR");
    t.tmpNoexec = mountedNoexec(tmp.isEmpty() ? u"/tmp"_s : tmp);
    t.userCgroupControllers = userControllers(t.uid);
    return t;
}

int parseSystemdVersion(const QByteArray &output)
{
    static const QRegularExpression re(u"systemd\\s+(\\d+)"_s);
    const QRegularExpressionMatch m = re.match(QString::fromUtf8(output));
    return m.hasMatch() ? m.captured(1).toInt() : 0;
}

QVariantMap terminalMap(const TerminalInfo &t)
{
    return {{u"id"_s, t.id}, {u"name"_s, t.name}, {u"path"_s, t.path}, {u"tested"_s, t.tested}};
}

const QString kSessionTarget = u"graphical-session.target"_s;

bool isActive(const SystemdClient::UnitState &state)
{
    return state.activeState == QLatin1String("active") || state.activeState == QLatin1String("activating")
        || state.activeState == QLatin1String("reloading");
}
}

struct ToolProbe::Private {
    ToolProbe *q = nullptr;
    mutable QMutex mutex;
    ToolSnapshot snapshot;
    bool available = false;
    QString errorText;
    mutable bool started = false; // first use happened
    bool testSnapshot = false;
    bool running = false;
    bool rerun = false;
    int generation = 0;

    QPointer<SystemdClient> watchedClient; // its availableChanged starts a new probe, unitChanged: sessionTargetChanged()

    // state of the running probe
    ToolSnapshot pending;
    int waiting = 0;
    QByteArray systemctlOut, run0Out, sudoOut, wineOut, sudoListOut, sudoAllOut;
    bool sudoCheckWanted = false; // probeSudoNoPasswd() was called
    bool sudoListRan = false, sudoListOk = false;
    bool sudoAllRan = false, sudoAllOk = false; // the plain `sudo -n -l`
    QString helperRule, accountRule, mainHelperRule; // "yes" | "no" | "" of the last listing; under mutex

    void startProbe();
    void runTool(const QString &program, const QStringList &args, std::function<void(bool ok, const QByteArray &out)> done);
    void queryTool(const QString &program, const QStringList &args, QByteArray *out, bool *ok = nullptr);
    void querySystemd();
    void sessionTargetChanged(const SystemdClient::UnitState &state);
    void listFlatpaks(const QString &flatpak);
    void partDone();
    void finish();
};

void ToolProbe::Private::runTool(const QString &program, const QStringList &args, std::function<void(bool ok, const QByteArray &out)> done)
{
    TestGuard::checkProgram(program);
    auto *proc = new QProcess(q);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(u"LC_ALL"_s, u"C"_s);
    env.insert(u"COLUMNS"_s, u"4096"_s); // sudo -l wraps its lines at the terminal width otherwise
    proc->setProcessEnvironment(env);
    proc->setProcessChannelMode(QProcess::MergedChannels);
    proc->setStandardInputFile(QProcess::nullDevice());
    auto *timer = new QTimer(proc);
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, proc, [proc] {
        qCWarning(SLB_LOG) << "tool probe:" << proc->program() << "did not answer in time";
        proc->kill();
    });
    auto finished = std::make_shared<bool>(false);
    auto complete = [proc, done, finished](bool ok) {
        if (*finished) {
            return;
        }
        *finished = true;
        const QByteArray out = proc->readAll().left(64 * 1024);
        proc->deleteLater();
        done(ok, out);
    };
    QObject::connect(proc, &QProcess::finished, proc, [complete](int code, QProcess::ExitStatus status) {
        complete(status == QProcess::NormalExit && code == 0);
    });
    QObject::connect(proc, &QProcess::errorOccurred, proc, [complete](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            complete(false);
        }
    });
    timer->start(slbInterval(5000));
    proc->start(program, args, QIODevice::ReadOnly);
}

void ToolProbe::Private::queryTool(const QString &program, const QStringList &args, QByteArray *out, bool *ok)
{
    if (program.isEmpty()) {
        return;
    }
    ++waiting;
    const int gen = generation;
    runTool(program, args, [this, gen, out, ok](bool success, const QByteArray &output) {
        if (gen != generation) {
            return;
        }
        *out = output;
        if (ok) {
            *ok = success;
        }
        partDone();
    });
}

/// The watched graphical-session.target changed: once it is active, the snapshot says so.
void ToolProbe::Private::sessionTargetChanged(const SystemdClient::UnitState &state)
{
    if (testSnapshot || !isActive(state)) {
        return;
    }
    pending.graphicalSessionActive = true; // a probe that asked just before
    {
        QMutexLocker lock(&mutex);
        if (!available || snapshot.graphicalSessionActive) {
            return;
        }
        snapshot.graphicalSessionActive = true;
    }
    Q_EMIT q->changed();
}

void ToolProbe::Private::querySystemd()
{
    SystemdClient *client = InstanceRegistry::shared()->systemd();
#if defined(SLB_TESTING)
    if (qobject_cast<DBusSystemdClient *>(client) && qEnvironmentVariable("SLB_TEST_PRIVATE_BUS").isEmpty()) {
        client = nullptr; // never the real session bus from a non-DBUS test
    }
#endif
    if (!client) {
        pending.systemdUser = !pending.xdgRuntimeDir.isEmpty() && QFileInfo::exists(pending.xdgRuntimeDir + u"/systemd/private"_s);
        return;
    }
    if (watchedClient != client) {
        // The client learns about the user manager asynchronously; probe again when that changes.
        if (watchedClient) {
            QObject::disconnect(watchedClient, &SystemdClient::availableChanged, q, nullptr);
            QObject::disconnect(watchedClient, &SystemdClient::unitChanged, q, nullptr);
        }
        watchedClient = client;
        QObject::connect(client, &SystemdClient::availableChanged, q, [this] {
            if (!testSnapshot) {
                startProbe();
            }
        });
        QObject::connect(client, &SystemdClient::unitChanged, q, [this](SystemdClient::Bus bus, const SystemdClient::UnitState &state) {
            if (bus == SystemdClient::Bus::Session && state.name == kSessionTarget) {
                sessionTargetChanged(state);
            }
        });
    }
    pending.systemdUser = client->available(SystemdClient::Bus::Session);
    if (!pending.systemdUser) {
        return;
    }
    ++waiting;
    const int gen = generation;
    QPointer<ToolProbe> guard(q);
    client->watchUnit(SystemdClient::Bus::Session, kSessionTarget); // before the query: no change is missed
    client->getUnitState(SystemdClient::Bus::Session, kSessionTarget, [this, gen, guard](std::optional<SystemdClient::UnitState> state) {
        if (!guard || gen != generation) {
            return;
        }
        if (state && state->loaded) {
            pending.graphicalSessionActive = isActive(*state);
        }
        partDone();
    });
}

void ToolProbe::Private::startProbe()
{
    if (testSnapshot) {
        return;
    }
    if (running) {
        rerun = true;
        return;
    }
    running = true;
    rerun = false;
    const int gen = ++generation;
    QPointer<ToolProbe> guard(q);
    auto future = QtConcurrent::run(SLB::workerPool(), [] {
        return gatherStatic();
    });
    future.then(q, [this, gen, guard](const ToolSnapshot &t) {
        if (!guard || gen != generation || testSnapshot) {
            running = false;
            return;
        }
        pending = t;
        waiting = 1; // released at the end of this function
        systemctlOut.clear();
        run0Out.clear();
        sudoOut.clear();
        wineOut.clear();
        sudoListOut.clear();
        sudoListOk = false;
        sudoListRan = sudoCheckWanted && !pending.sudo.isEmpty() && pending.helperInstalled;
        queryTool(pending.systemctl, {u"--version"_s}, &systemctlOut);
        queryTool(pending.run0, {u"--version"_s}, &run0Out);
        queryTool(pending.sudo, {u"-V"_s}, &sudoOut);
        queryTool(pending.wine, {u"--version"_s}, &wineOut);
        if (sudoListRan) {
            // -n never prompts, -l lists the rule for the helper and runs nothing.
            // Known limits: "available" is also reported without a NOPASSWD rule for the helper
            // while a sudo timestamp of the user is still valid (sudo's credential cache) or, with
            // listpw=any, when any rule of the user is NOPASSWD. A run then fails closed: once no
            // timestamp covers it, `sudo -n` exits 1 instead of asking, and the run ends "not
            // authorized" with the hint (RootSession); nothing elevated starts, no prompt appears.
            queryTool(pending.sudo, {u"-n"_s, u"-l"_s, Paths::fromEnvironment().helperNoPasswd}, &sudoListOut, &sudoListOk);
        }
        sudoAllOut.clear();
        sudoAllOk = false;
        sudoAllRan = sudoCheckWanted && !pending.sudo.isEmpty();
        if (sudoAllRan) {
            // What the user's NOPASSWD rules cover, to tell rules made outside Super Launchbox
            queryTool(pending.sudo, {u"-n"_s, u"-l"_s}, &sudoAllOut, &sudoAllOk);
        }
        querySystemd();
        listFlatpaks(pending.flatpak);
        partDone();
    });
}

void ToolProbe::Private::partDone()
{
    if (--waiting == 0) {
        finish();
    }
}

void ToolProbe::Private::finish()
{
    pending.systemdVersion = parseSystemdVersion(systemctlOut);
    const int run0Version = parseSystemdVersion(run0Out);
    if (pending.systemdVersion == 0) {
        pending.systemdVersion = run0Version;
    }
    if (pending.run0.isEmpty() || run0Version < 257) {
        pending.run0.clear();
    }
    pending.sudoRs = sudoOut.contains("sudo-rs");
    if (sudoListRan) {
        pending.sudoNoPasswd = sudoListOk ? u"available"_s : u"needs-password"_s;
        if (!sudoListOk) {
            qCInfo(SLB_LOG) << "tool probe: sudo -n -l did not allow the root helper without a password:"
                            << QString::fromUtf8(sudoListOut).trimmed().left(200);
        }
    }
    QString helperRule, accountRule, mainHelperRule;
    if (sudoAllRan) {
        const Paths paths = Paths::fromEnvironment();
        const slbsudoers::ListedRules listed =
            slbsudoers::parseSudoList(sudoAllOut.toStdString(), paths.helperNoPasswd.toStdString(), paths.helper.toStdString());
        if (listed.parsed) {
            helperRule = listed.helper ? u"yes"_s : u"no"_s;
            accountRule = listed.account ? u"yes"_s : u"no"_s;
            mainHelperRule = listed.mainHelper ? u"yes"_s : u"no"_s;
        } else if (!sudoAllOk) {
            helperRule = accountRule = mainHelperRule = u"no"_s;
        }
    }
    const QString wineVersion = QString::fromUtf8(wineOut).trimmed().section(QLatin1Char('\n'), 0, 0).remove(QRegularExpression(u"^wine-"_s));
    for (WineRunnerInfo &w : pending.wineRunners) {
        if (w.kind == QLatin1String("wine")) {
            w.version = wineVersion;
        }
    }
    bool firstTime = false;
    {
        QMutexLocker lock(&mutex);
        pending.flatpakApps = snapshot.flatpakApps; // kept by refreshFlatpakApps
        snapshot = pending;
        this->helperRule = helperRule;
        this->accountRule = accountRule;
        this->mainHelperRule = mainHelperRule;
        firstTime = !available;
        available = true;
    }
    running = false;
    if (firstTime) {
        Q_EMIT q->availableChanged();
    }
    Q_EMIT q->changed();
    if (rerun) {
        startProbe();
    }
}

ToolProbe::ToolProbe(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
}

ToolProbe::~ToolProbe()
{
    if (s_shared == this) {
        s_shared = nullptr;
    }
    // A tool still running is detached and killed; it deletes itself when it has ended. Destroying
    // a running QProcess would wait for it (no blocking calls) and warn.
    const auto procs = findChildren<QProcess *>(Qt::FindDirectChildrenOnly);
    for (QProcess *proc : procs) {
        if (proc->state() == QProcess::NotRunning) {
            continue;
        }
        proc->disconnect();
        proc->setParent(nullptr);
        QObject::connect(proc, &QProcess::finished, proc, &QObject::deleteLater);
        proc->kill();
    }
}

ToolProbe *ToolProbe::shared()
{
    if (!s_shared) {
        s_shared = new ToolProbe(QCoreApplication::instance());
    }
    return s_shared;
}

void ToolProbe::setSharedForTesting(ToolProbe *probe)
{
    s_shared = probe;
}

void ToolProbe::setSnapshotForTesting(const ToolSnapshot &snapshot)
{
    bool firstTime = false;
    {
        QMutexLocker lock(&d->mutex);
        d->snapshot = snapshot;
        firstTime = !d->available;
        d->available = true;
        d->testSnapshot = true;
        d->started = true;
    }
    ++d->generation; // drop the results of a probe in flight
    if (firstTime) {
        Q_EMIT availableChanged();
    }
    Q_EMIT changed();
}

ToolSnapshot ToolProbe::snapshot() const
{
    QMutexLocker lock(&d->mutex);
    if (!d->started) {
        d->started = true;
        QTimer::singleShot(0, this, [this] {
            d->startProbe();
        });
    }
    return d->snapshot;
}

bool ToolProbe::available() const
{
    snapshot(); // first use starts the probe
    QMutexLocker lock(&d->mutex);
    return d->available;
}

QString ToolProbe::errorText() const
{
    return d->errorText;
}

QVariantList ToolProbe::terminals() const
{
    QVariantList out;
    for (const TerminalInfo &t : snapshot().terminals) {
        out.append(terminalMap(t));
    }
    return out;
}

QString ToolProbe::defaultTerminal() const
{
    return snapshot().defaultTerminalId;
}

QVariantList ToolProbe::elevators() const
{
    ToolSnapshot s = snapshot();
    s.sudoNoPasswdAllowed = true; // a listing: what the probe found; each widget applies its own setting
    QVariantList out;
    for (const QString &m : {u"pkexec"_s, u"sudo"_s, u"kdesu"_s, u"run0"_s, u"sudo-nopasswd"_s}) {
        QString reason;
        const bool ok = s.elevationAvailable(m, &reason);
        out.append(QVariantMap{{u"id"_s, m}, {u"available"_s, ok}, {u"reason"_s, reason}});
    }
    return out;
}

QVariantList ToolProbe::wineRunners() const
{
    QVariantList out;
    for (const WineRunnerInfo &w : snapshot().wineRunners) {
        out.append(QVariantMap{{u"id"_s, w.id}, {u"kind"_s, w.kind}, {u"name"_s, w.name}, {u"path"_s, w.path}, {u"version"_s, w.version}});
    }
    return out;
}

QVariantList ToolProbe::javaRuntimes() const
{
    QVariantList out;
    for (const JavaInfo &j : snapshot().javas) {
        out.append(QVariantMap{{u"path"_s, j.path}, {u"home"_s, j.home}, {u"gui"_s, j.gui}});
    }
    return out;
}

QVariantMap ToolProbe::toolsMap() const
{
    const ToolSnapshot s = snapshot();
    return {{u"xvfbRun"_s, !s.xvfbRun.isEmpty()},
            {u"xhost"_s, !s.xhost.isEmpty()},
            {u"gpg"_s, !s.gpg.isEmpty()},
            {u"unsquashfs"_s, !s.unsquashfs.isEmpty()},
            {u"flatpak"_s, !s.flatpak.isEmpty()},
            {u"stdbuf"_s, !s.stdbuf.isEmpty()},
            {u"systemdUser"_s, s.systemdUser},
            {u"graphicalSessionActive"_s, s.graphicalSessionActive},
            {u"helperInstalled"_s, s.helperInstalled},
            {u"policyInstalled"_s, s.policyInstalled}};
}

QVariantMap ToolProbe::sudoNoPasswdInfo() const
{
    const ToolSnapshot s = snapshot();
    bool wanted = false, running = false;
    QString helperRule, accountRule, mainHelperRule;
    {
        QMutexLocker lock(&d->mutex);
        wanted = d->sudoCheckWanted;
        running = d->running;
        helperRule = d->helperRule;
        accountRule = d->accountRule;
        mainHelperRule = d->mainHelperRule;
    }
    QString state;
    if (s.sudo.isEmpty()) {
        state = u"missing"_s;
    } else if (!s.helperInstalled || !s.policyInstalled) {
        state = u"no-helper"_s;
    } else if (wanted && (running || s.sudoNoPasswd.isEmpty())) {
        state = u"checking"_s;
    } else if (s.sudoNoPasswd.isEmpty()) {
        state = u"unknown"_s;
    } else {
        state = s.sudoNoPasswd;
    }
    if (state == QLatin1String("checking")) {
        helperRule.clear(); // the last listing may be out of date (a rule was just set up or removed)
        accountRule.clear();
        mainHelperRule.clear();
    }
    return {{u"state"_s, state},
            {u"sudoersLine"_s, s.sudoersLine},
            {u"sudoRs"_s, s.sudoRs},
            {u"helperRule"_s, helperRule},
            {u"accountRule"_s, accountRule},
            {u"mainHelperRule"_s, mainHelperRule}};
}

void ToolProbe::probeSudoNoPasswd()
{
    {
        QMutexLocker lock(&d->mutex);
        d->started = true;
        d->sudoCheckWanted = true;
    }
    d->startProbe();
    Q_EMIT changed(); // "checking"
}

void ToolProbe::refresh()
{
    {
        QMutexLocker lock(&d->mutex);
        d->started = true;
    }
    d->startProbe();
}

QString ToolProbe::installHint(const QString &toolId) const
{
    const ToolSnapshot s = snapshot();
    auto like = [&s](const QString &id) {
        return s.distroId == id || s.distroIdLike.contains(id);
    };
    int family = -1; // 0 Fedora, 1 Debian / Ubuntu, 2 Arch
    if (like(u"fedora"_s) || like(u"rhel"_s)) {
        family = 0;
    } else if (like(u"debian"_s) || like(u"ubuntu"_s)) {
        family = 1;
    } else if (like(u"arch"_s)) {
        family = 2;
    }
    if (family < 0) {
        return {};
    }
    static const QHash<QString, QStringList> packages = {
        {u"xvfb"_s, {u"xorg-x11-server-Xvfb"_s, u"xvfb"_s, u"xorg-server-xvfb"_s}},
        {u"xhost"_s, {u"xhost"_s, u"x11-xserver-utils"_s, u"xorg-xhost"_s}},
        {u"squashfs"_s, {u"squashfs-tools"_s, u"squashfs-tools"_s, u"squashfs-tools"_s}},
        {u"gpg"_s, {u"gnupg2"_s, u"gnupg"_s, u"gnupg"_s}},
        {u"wine"_s, {u"wine"_s, u"wine"_s, u"wine"_s}},
        {u"java"_s, {u"java-latest-openjdk"_s, u"default-jre"_s, u"jre-openjdk"_s}},
        {u"libfuse2"_s, {u"fuse-libs"_s, u"libfuse2t64"_s, u"fuse2"_s}},
        {u"kdesu"_s, {u"kdesu"_s, u"kde-cli-tools"_s, u"kde-cli-tools"_s}},
    };
    const auto it = packages.constFind(toolId);
    if (it == packages.constEnd()) {
        return {};
    }
    static const QStringList commands = {u"sudo dnf install %1"_s, u"sudo apt install %1"_s, u"sudo pacman -S %1"_s};
    return commands.at(family).arg(it->at(family));
}

void ToolProbe::refreshFlatpakApps()
{
    d->listFlatpaks(snapshot().flatpak);
}

void ToolProbe::Private::listFlatpaks(const QString &flatpak)
{
    if (flatpak.isEmpty()) {
        return;
    }
    QPointer<ToolProbe> guard(q);
    runTool(flatpak, {u"list"_s, u"--app"_s, u"--columns=application"_s}, [this, guard](bool ok, const QByteArray &out) {
        if (!guard || !ok) {
            return;
        }
        QSet<QString> apps;
        const QList<QByteArray> lines = out.split('\n');
        for (const QByteArray &line : lines) {
            const QString id = QString::fromUtf8(line).trimmed();
            if (!id.isEmpty() && !id.contains(QLatin1Char(' '))) {
                apps.insert(id);
            }
        }
        {
            QMutexLocker lock(&mutex);
            if (snapshot.flatpakApps == apps) {
                return;
            }
            snapshot.flatpakApps = apps;
        }
        Q_EMIT q->flatpakAppsChanged();
        Q_EMIT q->changed();
    });
}
}
