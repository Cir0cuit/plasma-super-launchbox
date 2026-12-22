// SPDX-License-Identifier: GPL-2.0-or-later
//
// See fileclassifier.h.
//
// Implementation notes:
//  * One open per classification: O_RDONLY|O_NONBLOCK|O_CLOEXEC, fstat S_ISREG, then a QFile on
//    that fd feeds the parsers (readElf, readPe, readJarManifest, inspectAppImage), which read only
//    the headers / central directory they need. Key files (.desktop, .flatpakref) are read by
//    DesktopEntry the same way. Nothing is executed and no process is started: tool presence
//    (interpreters, a GUI Java runtime, installed Flatpaks) is decided with stat-only lookups.
//  * "executable" = the execute bit that applies to this user (owner, group, other), not
//    access(X_OK), which also says "no" on noexec mounts (that is S07, SafetyChecker's job).
//  * Broken shebangs: the cleaned line (BOM stripped, CR removed, the whole over-long line) is
//    parsed again, so hints.interpreter/interpreterArg/interpreterProgram hold the intended
//    interpreter. "Has a shebang" ⇔ hints.interpreter is non-empty.
//  * hints.interpreterProgram is also filled for scripts without a shebang (the normalised program
//    of their extension row, `.sh` → KindConfig::shNoShebang), so the venv lookup (only for python)
//    and the icon choice work for them. ProgramResolver keys "no shebang" on an empty
//    hints.interpreter. When normaliseProgram returns "" the plain basename is used.
//  * Severities of the findings raised here are those for user items; SafetyChecker raises them to
//    the root severity for root items.
//  * A .flatpak bundle carries its ref ("app/<id>/<arch>/<branch>") in its GVariant header; the
//    classifier looks for it in the first 512 bytes only. Not found → flatpakAppId "" (E08 at
//    launch; "Install" still works with --bundle).
//  * S24 is not raised here, only hints.appImageNeedsLibfuse2 is set: with the default appImageMode
//    "auto" a dynamic runtime without libfuse2 runs extract-and-run (note N05) and S24 does not
//    apply. The classifier cannot see the item's appImageMode; ProgramResolver raises S24 for
//    appImageMode "fuse".
//  * A *.desktop file is a launcher also when it begins with "#!" (the Tor Browser's launcher is
//    made to be run from a shell too, and its [Desktop Entry] group starts after more than 512
//    bytes of comments). detectKind() sees only the head, so for such a file classify() asks
//    DesktopEntry::read(): with the group the file is a launcher and follows the "desktop" toggle
//    alone; without it (or when the key file is not read: over 1 MiB) it is the script its "#!"
//    line says. ELF, PE and jar content still come first.
//  * A PE file with the DLL flag is not an item. An ELF that readElf cannot parse, an ET_REL /
//    core file (type Other) and, unless showSharedLibs, a shared library are not items.

#include "fileclassifier.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QMutex>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QSysInfo>

#include <KConfig>
#include <KConfigGroup>
#include <KDesktopFile>

#include <cerrno>
#include <functional>
#include <fcntl.h>
#include <grp.h>
#include <sys/stat.h>
#include <unistd.h>

#include "appimage.h"
#include "desktopentry.h"
#include "elf.h"
#include "pe.h"
#include "shebang.h"
#include "slbglobal.h"
#include "testguard.h"
#include "unitnames.h"
#include "zipmanifest.h"

namespace SLB
{
namespace
{
constexpr qint64 kHeadBytes = 512;
constexpr int kToolCacheMs = 30000;

/// An fd opened with O_NONBLOCK (never blocks on a FIFO) and checked to be a regular file; closed on
/// destruction.
class OpenedFile
{
public:
    explicit OpenedFile(const QString &path)
    {
        m_fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (m_fd < 0) {
            return;
        }
        if (::fstat(m_fd, &m_st) != 0 || !S_ISREG(m_st.st_mode)) {
            ::close(m_fd);
            m_fd = -1;
            return;
        }
        if (!m_file.open(m_fd, QIODevice::ReadOnly, QFileDevice::DontCloseHandle)) {
            ::close(m_fd);
            m_fd = -1;
        }
    }
    ~OpenedFile()
    {
        m_file.close();
        if (m_fd >= 0) {
            ::close(m_fd);
        }
    }
    OpenedFile(const OpenedFile &) = delete;
    OpenedFile &operator=(const OpenedFile &) = delete;

    bool ok() const
    {
        return m_fd >= 0;
    }
    const struct stat &st() const
    {
        return m_st;
    }
    /// The device rewound to the start, for the next parser.
    QFile &device()
    {
        m_file.seek(0);
        return m_file;
    }
    QString procPath(const QString &fallback) const
    {
        const QString viaProc = QStringLiteral("/proc/self/fd/%1").arg(m_fd);
        return QFileInfo::exists(viaProc) ? viaProc : fallback;
    }

private:
    int m_fd = -1;
    struct stat m_st{};
    QFile m_file;
};

Finding finding(const char *code, Severity severity, const QStringList &args)
{
    return Finding{QString::fromLatin1(code), severity, args};
}

QString extensionOf(const QString &fileName)
{
    const qsizetype dot = fileName.lastIndexOf(QLatin1Char('.'));
    if (dot <= 0 || dot == fileName.size() - 1) {
        return {}; // ".bashrc" has no extension, "name." neither
    }
    const QString ext = fileName.mid(dot + 1).toLower();
    static const QRegularExpression valid(QStringLiteral("^[a-z0-9_+-]{1,16}$"));
    return valid.match(ext).hasMatch() ? ext : QString();
}

bool isShellProgram(const QString &program)
{
    static const QStringList shells{QStringLiteral("sh"),
                                    QStringLiteral("bash"),
                                    QStringLiteral("dash"),
                                    QStringLiteral("zsh"),
                                    QStringLiteral("ksh"),
                                    QStringLiteral("mksh"),
                                    QStringLiteral("csh"),
                                    QStringLiteral("tcsh"),
                                    QStringLiteral("fish")};
    return shells.contains(program);
}

QString normalised(const QString &program)
{
    if (program.isEmpty()) {
        return {};
    }
    const QString base = QFileInfo(program).fileName();
    const QString n = Formats::normaliseProgram(base);
    return n.isEmpty() ? base : n;
}

QString hostArch()
{
    const QString arch = QSysInfo::currentCpuArchitecture();
    if (arch == QLatin1String("arm64")) {
        return QStringLiteral("aarch64");
    }
    return arch;
}

bool executableForUser(const struct stat &st)
{
    const uid_t uid = ::geteuid();
    if (uid == 0) {
        return (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
    }
    if (st.st_uid == uid) {
        return (st.st_mode & S_IXUSR) != 0;
    }
    bool inGroup = st.st_gid == ::getegid();
    if (!inGroup) {
        gid_t groups[256];
        const int n = ::getgroups(256, groups);
        for (int i = 0; i < n && !inGroup; ++i) {
            inGroup = groups[i] == st.st_gid;
        }
    }
    return (st.st_mode & (inGroup ? S_IXGRP : S_IXOTH)) != 0;
}

/// Shebang facts for the hints; problem lines are parsed again in cleaned form.
struct ShebangFacts {
    bool present = false;
    QString interp, arg, rawProgram, program, problem;
};

void fillFromLine(ShebangFacts &f, QByteArray line)
{
    // Manual fallback for a cleaned line the parser refuses (an over-long line stays too long).
    line = line.trimmed();
    qsizetype ws = -1;
    for (qsizetype i = 0; i < line.size(); ++i) {
        if (line.at(i) == ' ' || line.at(i) == '\t') {
            ws = i;
            break;
        }
    }
    f.interp = QString::fromUtf8(ws < 0 ? line : line.left(ws));
    f.arg = ws < 0 ? QString() : QString::fromUtf8(line.mid(ws + 1).trimmed());
    f.rawProgram = QFileInfo(f.interp).fileName();
    if (f.rawProgram == QLatin1String("env") && !f.arg.isEmpty()) {
        QString rest = f.arg;
        if (rest.startsWith(QLatin1String("-S"))) {
            rest = rest.mid(2).trimmed();
        }
        const QStringList words = rest.split(QRegularExpression(QStringLiteral("[ \t]+")), Qt::SkipEmptyParts);
        f.rawProgram.clear();
        for (qsizetype i = 0; i < words.size(); ++i) {
            const QString &w = words.at(i);
            if (w == QLatin1String("-u") || w == QLatin1String("-C") || w == QLatin1String("--unset") || w == QLatin1String("--chdir")) {
                ++i;
                continue;
            }
            if (w.startsWith(QLatin1Char('-')) || (w.contains(QLatin1Char('=')) && !w.startsWith(QLatin1Char('/')))) {
                continue;
            }
            f.rawProgram = QFileInfo(w).fileName();
            break;
        }
    }
}

ShebangFacts shebangFacts(const QByteArray &head)
{
    ShebangFacts f;
    const std::optional<Formats::Shebang> sb = Formats::parseShebang(head);
    if (!sb) {
        return f;
    }
    f.present = true;
    f.problem = sb->problem;
    if (f.problem.isEmpty()) {
        f.interp = sb->interp;
        f.arg = sb->arg;
        f.rawProgram = sb->program;
    } else {
        QByteArray body = head;
        if (body.startsWith("\xEF\xBB\xBF")) {
            body = body.mid(3);
        }
        const qsizetype nl = body.indexOf('\n');
        QByteArray line = body.mid(2, nl < 0 ? -1 : nl - 2);
        line.replace('\r', QByteArray());
        const std::optional<Formats::Shebang> cleaned = Formats::parseShebang("#!" + line + "\n");
        if (cleaned && cleaned->problem.isEmpty() && !cleaned->interp.isEmpty()) {
            f.interp = cleaned->interp;
            f.arg = cleaned->arg;
            f.rawProgram = cleaned->program;
        } else {
            fillFromLine(f, line);
        }
    }
    f.program = normalised(f.rawProgram);
    return f;
}

bool programFound(const QString &program)
{
    if (program.isEmpty()) {
        return true; // nothing to look up (e.g. `.ts` picks its runner at launch)
    }
    if (program.contains(QLatin1Char('/'))) {
        const QFileInfo fi(program);
        return fi.isAbsolute() && fi.isFile() && fi.isExecutable();
    }
    return !QStandardPaths::findExecutable(program).isEmpty();
}

/// A cached stat-only fact (headless Java); keyed by the environment it reads.
struct CachedFact {
    QString key;
    bool value = false;
    QElapsedTimer age;
};

bool cachedFact(CachedFact &cache, QMutex &mutex, const QString &key, const std::function<bool()> &compute)
{
    QMutexLocker lock(&mutex);
    if (cache.age.isValid() && cache.key == key && cache.age.elapsed() < slbInterval(kToolCacheMs)) {
        return cache.value;
    }
    cache.value = compute();
    cache.key = key;
    cache.age.start();
    return cache.value;
}

/// S25: a Java runtime is installed, and none of them has the AWT X11 library.
bool onlyHeadlessJava()
{
    static CachedFact cache;
    static QMutex mutex;
    const QString root = TestGuard::fixedPathRoot();
    const QString key = qEnvironmentVariable("JAVA_HOME") + QLatin1Char('\n') + qEnvironmentVariable("PATH") + QLatin1Char('\n') + root;
    return cachedFact(cache, mutex, key, [&root] {
        QStringList javas;
        const QString javaHome = qEnvironmentVariable("JAVA_HOME");
        if (!javaHome.isEmpty()) {
            javas << javaHome + QLatin1String("/bin/java");
        }
        const QString onPath = QStandardPaths::findExecutable(QStringLiteral("java"));
        if (!onPath.isEmpty()) {
            javas << onPath;
        }
        const QDir jvm(root + QLatin1String("/usr/lib/jvm"));
        const QStringList homes = jvm.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
        for (const QString &home : homes) {
            javas << jvm.filePath(home) + QLatin1String("/bin/java");
        }
        bool anyRuntime = false;
        for (const QString &java : std::as_const(javas)) {
            const QFileInfo fi(java);
            if (!fi.isFile() || !fi.isExecutable()) {
                continue;
            }
            anyRuntime = true;
            const QString canonical = fi.canonicalFilePath();
            const QString home = QFileInfo(QFileInfo(canonical).absolutePath()).absolutePath();
            if (FileClassifier::javaHasGui(home)) {
                return false;
            }
        }
        return anyRuntime;
    });
}

bool flatpakAppInstalled(const QString &appId)
{
    if (appId.isEmpty()) {
        return false;
    }
    QStringList installations;
    const QString userDir = qEnvironmentVariable("FLATPAK_USER_DIR");
    installations << (userDir.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QLatin1String("/flatpak") : userDir);
    const QString systemDir = qEnvironmentVariable("FLATPAK_SYSTEM_DIR");
    installations << (systemDir.isEmpty() ? TestGuard::fixedPathRoot() + QLatin1String("/var/lib/flatpak") : systemDir);
    for (const QString &dir : std::as_const(installations)) {
        if (QFileInfo::exists(dir + QLatin1String("/app/") + appId + QLatin1String("/current"))) {
            return true;
        }
    }
    return false;
}

QString scriptIcon(const QString &program)
{
    if (program.startsWith(QLatin1String("python"))) {
        return QStringLiteral("text-x-python3");
    }
    if (program == QLatin1String("perl")) {
        return QStringLiteral("application-x-perl");
    }
    if (program == QLatin1String("ruby")) {
        return QStringLiteral("application-x-ruby");
    }
    if (program == QLatin1String("node") || program == QLatin1String("deno") || program == QLatin1String("bun")) {
        return QStringLiteral("application-javascript");
    }
    if (program == QLatin1String("lua")) {
        return QStringLiteral("text-x-lua");
    }
    if (program == QLatin1String("php")) {
        return QStringLiteral("application-x-php");
    }
    return QStringLiteral("text-x-script");
}

QString kindFallbackIcon(Kind kind)
{
    switch (kind) {
    case Kind::Elf:
        return QStringLiteral("application-x-executable");
    case Kind::AppImage:
        return QStringLiteral("application-vnd.appimage");
    case Kind::Shell:
        return QStringLiteral("application-x-shellscript");
    case Kind::Script:
        return QStringLiteral("text-x-script");
    case Kind::Desktop:
        return QStringLiteral("application-x-desktop");
    case Kind::Exe:
        return QStringLiteral("application-x-ms-dos-executable");
    case Kind::Jar:
        return QStringLiteral("application-x-java-archive");
    case Kind::FlatpakRef:
    case Kind::FlatpakBundle:
        return QStringLiteral("application-vnd.flatpak.ref");
    case Kind::Chain:
        return QStringLiteral("media-playlist-play");
    case Kind::Unknown:
        break;
    }
    return QStringLiteral("system-run");
}

QJsonObject extensionRow(const KindConfig &cfg, const QString &ext)
{
    return ext.isEmpty() ? QJsonObject() : cfg.extensions.value(ext);
}

bool rowEnabled(const QJsonObject &row)
{
    return !row.isEmpty() && row.value(QLatin1String("enabled")).toBool(true);
}

/// The interpreter program of an extension row (`.sh` without shebang and without a program the
/// user named → shNoShebang, where "bash" means bash only when installed, else sh).
QString rowProgram(const KindConfig &cfg, const QString &ext, const QJsonObject &row)
{
    if (row.value(QLatin1String("runner")).toString() == QLatin1String("custom")) {
        return {};
    }
    const QString own = row.value(QLatin1String("program")).toString();
    if (ext == QLatin1String("sh") && (own.isEmpty() || own == QLatin1String("sh"))) {
        const QString program = cfg.shNoShebang.isEmpty() ? QStringLiteral("sh") : cfg.shNoShebang;
        return program == QLatin1String("bash") && !programFound(program) ? QStringLiteral("sh") : program;
    }
    return own;
}

bool insideVenv(const QString &interp)
{
    // "/home/u/proj/.venv/bin/python" → /home/u/proj/.venv/pyvenv.cfg exists
    const QFileInfo fi(interp);
    if (!fi.isAbsolute()) {
        return false;
    }
    const QString binDir = fi.absolutePath();
    return QFileInfo(binDir).fileName() == QLatin1String("bin") && QFileInfo::exists(QFileInfo(binDir).absolutePath() + QLatin1String("/pyvenv.cfg"));
}

void classifyElf(ItemInfo &info, QFile &dev, bool &keep, const KindConfig &cfg)
{
    const Formats::ElfInfo elf = Formats::readElf(dev);
    if (!elf.valid || elf.type == Formats::ElfInfo::Type::Other) {
        keep = false;
        return;
    }
    if (elf.type == Formats::ElfInfo::Type::SharedLib && !cfg.showSharedLibs) {
        keep = false;
        return;
    }
    KindHints &h = info.hints;
    h.elfMachine = elf.machineName;
    h.foreignArch = !FileClassifier::archCompatible(elf.machineName, hostArch());
    h.elfGui = elf.gui;
    h.elfInterp = elf.interp;
    h.elfStatic = elf.interp.isEmpty();
    h.defaultMode = elf.gui ? QStringLiteral("detached") : QStringLiteral("terminal");
    info.fallbackIcon = elf.type == Formats::ElfInfo::Type::SharedLib ? QStringLiteral("application-x-sharedlib") : kindFallbackIcon(Kind::Elf);
    if (!info.executable && !h.elfInterp.isEmpty()) {
        info.findings << finding("S39", Severity::Info, {info.path, h.elfInterp});
    }
}

void classifyAppImage(ItemInfo &info, QFile &dev, const QByteArray &head)
{
    KindHints &h = info.hints;
    h.appImageType = head.size() > 10 ? int(head.at(10)) : 0;
    const Formats::ElfInfo elf = Formats::readElf(dev);
    if (elf.valid) {
        h.elfMachine = elf.machineName;
        h.foreignArch = !FileClassifier::archCompatible(elf.machineName, hostArch());
        h.elfGui = elf.gui;
        h.elfInterp = elf.interp;
        h.elfStatic = elf.interp.isEmpty();
    }
    const Formats::AppImageInfo ai = Formats::inspectAppImage(dev);
    if (ai.type > 0) {
        h.appImageType = ai.type;
    }
    h.appImageRuntime = ai.runtime;
    h.appImageTruncated = ai.truncated;
    h.appImageNeedsLibfuse2 = ai.needsLibfuse2;
    h.appImageUpdateInfo = ai.updateInfo;
    h.defaultMode = QStringLiteral("detached");
    if (h.appImageTruncated) {
        info.findings << finding("S19", Severity::Warning, {info.path});
    }
}

bool classifyExe(ItemInfo &info, QFile &dev, const QByteArray &head, const QJsonObject &row)
{
    KindHints &h = info.hints;
    const QString ext = h.extension;
    h.peExtensionRole = ext == QLatin1String("msi") ? QStringLiteral("msi")
        : (ext == QLatin1String("bat") || ext == QLatin1String("cmd")) ? QStringLiteral("bat")
                                                                         : QStringLiteral("exe");
    if (head.startsWith("MZ")) {
        const Formats::PeInfo pe = Formats::readPe(dev);
        if (pe.valid) {
            if (pe.dll) {
                return false;
            }
            h.peDotNet = pe.dotNet;
            h.peSubsystem = pe.subsystem == Formats::PeInfo::Subsystem::Gui ? QStringLiteral("gui")
                : pe.subsystem == Formats::PeInfo::Subsystem::Console     ? QStringLiteral("console")
                                                                          : QString();
        }
    }
    h.winePrefix = FileClassifier::winePrefixFor(info.path);
    const QString rowMode = row.value(QLatin1String("mode")).toString();
    if (!rowMode.isEmpty()) {
        h.defaultMode = rowMode;
    } else if (h.peSubsystem == QLatin1String("gui")) {
        h.defaultMode = QStringLiteral("detached");
    } else if (h.peSubsystem == QLatin1String("console")) {
        h.defaultMode = QStringLiteral("terminal");
    }
    return true;
}

bool classifyJar(ItemInfo &info, QFile &dev, const QJsonObject &row, const KindConfig &cfg)
{
    const Formats::JarManifest manifest = Formats::readJarManifest(dev);
    KindHints &h = info.hints;
    h.jarRunnable = manifest.valid && !manifest.mainClass.isEmpty();
    if (!h.jarRunnable && !cfg.showNonExecutable) {
        return false;
    }
    if (manifest.valid && !manifest.title.trimmed().isEmpty()) {
        info.scannedName = manifest.title.trimmed();
    }
    info.version = manifest.version.trimmed();
    const QString rowMode = row.value(QLatin1String("mode")).toString();
    h.defaultMode = rowMode.isEmpty() ? QStringLiteral("detached") : rowMode;
    if (h.jarRunnable && onlyHeadlessJava()) {
        info.findings << finding("S25", Severity::Warning, {});
    }
    return true;
}

bool classifyScript(ItemInfo &info, const QByteArray &head, const QJsonObject &row, const QString &folderRoot, const KindConfig &cfg)
{
    KindHints &h = info.hints;
    const ShebangFacts sb = shebangFacts(head);
    QString shownInterpreter; // the program a user would recognise, for S16/S17/S39
    if (sb.present) {
        h.interpreter = sb.interp;
        h.interpreterArg = sb.arg;
        h.interpreterProgram = sb.program;
        h.shebangProblem = sb.problem;
        shownInterpreter = (QFileInfo(sb.interp).fileName() == QLatin1String("env") || sb.interp.isEmpty()) ? sb.rawProgram : sb.interp;
    }
    const QString extProgram = rowProgram(cfg, h.extension, row);
    if (h.interpreterProgram.isEmpty() && !extProgram.isEmpty()) {
        h.interpreterProgram = normalised(extProgram);
    }
    if (shownInterpreter.isEmpty()) {
        shownInterpreter = extProgram;
    }

    if (!h.shebangProblem.isEmpty()) {
        const QString runsThrough = !sb.rawProgram.isEmpty() ? sb.rawProgram : extProgram;
        info.findings << finding("S16", Severity::Warning, {info.path, h.shebangProblem, runsThrough});
    }

    // S17: the interpreter the item would run through is not installed.
    QString missing;
    if (sb.present && !sb.interp.isEmpty()) {
        const bool viaEnv = QFileInfo(sb.interp).fileName() == QLatin1String("env");
        if (!h.shebangProblem.isEmpty()) {
            if (!programFound(sb.rawProgram)) {
                missing = sb.rawProgram;
            }
        } else if (!programFound(sb.interp)) {
            missing = sb.interp;
        } else if (viaEnv && !programFound(sb.rawProgram)) {
            missing = sb.rawProgram;
        }
    } else if (!programFound(extProgram)) {
        missing = extProgram;
    }
    if (!missing.isEmpty()) {
        info.findings << finding("S17", Severity::Error, {missing});
    }

    if (!info.executable) {
        info.findings << finding("S39", Severity::Info, {info.path, shownInterpreter});
    }

    if (h.interpreterProgram.startsWith(QLatin1String("python")) && !insideVenv(h.interpreter)) {
        h.venvPath = FileClassifier::venvFor(info.path, folderRoot);
    }
    const QString rowMode = row.value(QLatin1String("mode")).toString();
    h.defaultMode = rowMode.isEmpty() ? QStringLiteral("terminal") : rowMode;
    info.fallbackIcon = info.kind == Kind::Shell ? kindFallbackIcon(Kind::Shell) : scriptIcon(h.interpreterProgram);
    return true;
}

bool classifyDesktop(ItemInfo &info, OpenedFile &file)
{
    const DesktopEntry::Info de = DesktopEntry::read(info.path);
    if (!de.valid || (de.type != QLatin1String("Application") && de.type != QLatin1String("Link"))) {
        return false;
    }
    if (de.hidden || (de.type == QLatin1String("Application") && de.execProgram.isEmpty())) {
        return false; // deleted from the menu (Hidden=true), or nothing to start: no Exec=
    }
    KindHints &h = info.hints;
    if (!de.name.trimmed().isEmpty()) {
        info.scannedName = de.name.trimmed();
    }
    info.comment = de.comment;
    info.themeIcon = de.icon;
    h.desktopTerminal = de.terminal;
    h.desktopIsLink = de.type == QLatin1String("Link");
    h.desktopUrl = de.url;
    h.desktopUntrusted = !de.authorized;
    h.desktopSubstituteUid = de.substituteUid;
    h.desktopTryExecMissing = de.tryExecMissing;
    h.desktopActions = de.actions;
    h.defaultMode = de.terminal ? QStringLiteral("terminal") : QStringLiteral("detached");

    // Localised action names, the TryExec program and the user of X-KDE-SubstituteUID.
    const KDesktopFile df(file.procPath(info.path));
    for (const QString &action : std::as_const(h.desktopActions)) {
        const QString name = df.hasActionGroup(action) ? df.actionGroup(action).readEntry("Name", QString()) : QString();
        h.desktopActionNames << (name.isEmpty() ? action : name);
    }
    const KConfigGroup group = df.desktopGroup();
    if (h.desktopUntrusted) {
        info.findings << finding("S15", Severity::Warning, {info.path});
    }
    if (h.desktopTryExecMissing) {
        info.findings << finding("S26", Severity::Info, {group.readEntry("TryExec", QString())});
    }
    if (h.desktopSubstituteUid) {
        const QString user = group.readEntry("X-KDE-Username", QString()).trimmed();
        info.findings << finding("S28", Severity::Info, {user.isEmpty() ? QStringLiteral("root") : user});
    }
    return true;
}

bool classifyFlatpakRef(ItemInfo &info, OpenedFile &file)
{
    const DesktopEntry::Info ref = DesktopEntry::readFlatpakRef(info.path);
    if (!ref.valid || ref.type != QLatin1String("Application")) {
        return false; // runtimes are not launchable
    }
    const KConfig config(file.procPath(info.path), KConfig::SimpleConfig);
    KindHints &h = info.hints;
    h.flatpakAppId = ref.execProgram;
    h.flatpakBranch = config.group(QStringLiteral("Flatpak Ref")).readEntry("Branch", QString()).trimmed();
    h.flatpakInstalled = flatpakAppInstalled(h.flatpakAppId);
    info.scannedName = ref.name;
    info.comment = ref.comment;
    info.themeIcon = h.flatpakInstalled ? h.flatpakAppId : QString(); // Icon= is a URL: never fetched
    h.defaultMode = QStringLiteral("detached");
    return true;
}

/// The kind a "#!" line gives: shell or script. Unknown without such a line.
Kind shebangKind(const QByteArray &head, const QString &ext, const KindConfig &cfg)
{
    const ShebangFacts sb = shebangFacts(head);
    if (!sb.present) {
        return Kind::Unknown;
    }
    if (!sb.program.isEmpty()) {
        return isShellProgram(sb.program) ? Kind::Shell : Kind::Script;
    }
    // A broken line that names no program: the extension row decides the flavour.
    const QJsonObject row = extensionRow(cfg, ext);
    return row.value(QLatin1String("kind")).toString() == QLatin1String("shell") ? Kind::Shell : Kind::Script;
}

void classifyFlatpakBundle(ItemInfo &info, const QByteArray &head)
{
    static const QRegularExpression ref(QStringLiteral("app/([A-Za-z_][A-Za-z0-9_-]*(?:\\.[A-Za-z0-9_-]+)+)/([A-Za-z0-9_]+)/([A-Za-z0-9_.-]+)"));
    const QRegularExpressionMatch m = ref.match(QString::fromLatin1(head));
    KindHints &h = info.hints;
    if (m.hasMatch()) {
        h.flatpakAppId = m.captured(1);
        h.flatpakBranch = m.captured(3);
        h.flatpakInstalled = flatpakAppInstalled(h.flatpakAppId);
        if (h.flatpakInstalled) {
            info.themeIcon = h.flatpakAppId;
        }
    }
    h.defaultMode = QStringLiteral("detached");
}
}

Kind FileClassifier::detectKind(const QByteArray &head, const QString &fileName, const KindConfig &cfg)
{
    const QString ext = extensionOf(fileName);
    if (head.startsWith("\x7f"
                        "ELF")) {
        if (head.size() > 10 && head.at(8) == 'A' && head.at(9) == 'I' && (head.at(10) == 1 || head.at(10) == 2)) {
            return Kind::AppImage;
        }
        return Kind::Elf;
    }
    if (head.startsWith("MZ") && head.size() >= 0x40) {
        const quint32 lfanew = quint32(quint8(head.at(0x3c))) | quint32(quint8(head.at(0x3d))) << 8 | quint32(quint8(head.at(0x3e))) << 16
            | quint32(quint8(head.at(0x3f))) << 24;
        if (qint64(lfanew) + 4 <= head.size() && head.mid(lfanew, 4) == QByteArray("PE\0\0", 4)) {
            return Kind::Exe;
        }
    }
    if (head.startsWith("PK\x03\x04") && ext == QLatin1String("jar")) {
        return Kind::Jar;
    }
    if (ext == QLatin1String("desktop")) {
        // Before "#!": a launcher may begin with such a line (the Tor Browser's does). For that
        // head the answer is tentative, classify() reads the key file to decide.
        return Kind::Desktop;
    }
    if (const Kind byShebang = shebangKind(head, ext, cfg); byShebang != Kind::Unknown) {
        return byShebang;
    }
    if (ext == QLatin1String("flatpakref")) {
        return Kind::FlatpakRef;
    }
    if (ext == QLatin1String("flatpak")) {
        return Kind::FlatpakBundle;
    }
    const QJsonObject row = extensionRow(cfg, ext);
    if (!rowEnabled(row)) {
        return Kind::Unknown;
    }
    const QString kind = row.value(QLatin1String("kind")).toString();
    if (kind.isEmpty() || kind == QLatin1String("script")) {
        return Kind::Script;
    }
    if (kind == QLatin1String("shell")) {
        return Kind::Shell;
    }
    if (kind == QLatin1String("exe")) {
        return Kind::Exe;
    }
    if (kind == QLatin1String("jar")) {
        return head.startsWith("PK\x03\x04") ? Kind::Jar : Kind::Unknown;
    }
    return Kind::Unknown;
}

std::optional<ItemInfo> FileClassifier::classify(const QString &path, const QString &folderId, const QString &folderRoot, const KindConfig &cfg)
{
    if (path.isEmpty() || QDir::isRelativePath(path)) {
        return std::nullopt;
    }
    const QString cleanPath = QDir::cleanPath(path);
    OpenedFile file(cleanPath);
    if (!file.ok()) {
        return std::nullopt; // missing, not regular, unreadable, undecodable name
    }
    const QByteArray head = file.device().read(kHeadBytes);
    const QString fileName = QFileInfo(cleanPath).fileName();
    Kind kind = detectKind(head, fileName, cfg);
    if (kind == Kind::Desktop && shebangFacts(head).present && !DesktopEntry::read(cleanPath).valid) {
        // "#!" and no [Desktop Entry] group anywhere in the file (it may start beyond the head):
        // a script that only has the name of a launcher. It stays a script.
        kind = shebangKind(head, extensionOf(fileName), cfg);
    }
    if (kind == Kind::Unknown || !cfg.enabledKinds.contains(kindToggleId(kind))) {
        return std::nullopt;
    }

    ItemInfo info;
    info.path = cleanPath;
    info.canonicalPath = QFileInfo(cleanPath).canonicalFilePath();
    if (info.canonicalPath.isEmpty()) {
        return std::nullopt; // vanished meanwhile
    }
    info.key = info.canonicalPath;
    info.itemId = UnitNames::itemId(info.key);
    info.folderId = folderId;
    const QString root = folderRoot.isEmpty() ? QString() : QDir::cleanPath(folderRoot);
    if (folderId != QLatin1String("extra") && !root.isEmpty() && cleanPath.startsWith(root + QLatin1Char('/'))) {
        info.relPath = cleanPath.mid(root.size() + 1);
    }
    info.kind = kind;
    const struct stat &st = file.st();
    info.executable = executableForUser(st);
    info.hiddenFile = fileName.startsWith(QLatin1Char('.'));
    info.size = qint64(st.st_size);
    info.mtimeNs = qint64(st.st_mtim.tv_sec) * 1000000000LL + qint64(st.st_mtim.tv_nsec);
    info.inode = quint64(st.st_ino);
    info.dev = quint64(st.st_dev);
    info.scannedName = fileName;
    info.fallbackIcon = kindFallbackIcon(kind);
    info.hints.extension = extensionOf(fileName);

    const QJsonObject row = extensionRow(cfg, info.hints.extension);
    const bool needsExecBit = kind == Kind::Elf || kind == Kind::AppImage || kind == Kind::Shell || kind == Kind::Script;
    if (needsExecBit && !info.executable && !cfg.showNonExecutable) {
        return std::nullopt;
    }

    bool keep = true;
    switch (kind) {
    case Kind::Elf:
        classifyElf(info, file.device(), keep, cfg);
        break;
    case Kind::AppImage:
        classifyAppImage(info, file.device(), head);
        break;
    case Kind::Exe:
        keep = classifyExe(info, file.device(), head, row);
        break;
    case Kind::Jar:
        keep = classifyJar(info, file.device(), row, cfg);
        break;
    case Kind::Shell:
    case Kind::Script:
        keep = classifyScript(info, head, row, root, cfg);
        break;
    case Kind::Desktop:
        keep = classifyDesktop(info, file);
        break;
    case Kind::FlatpakRef:
        keep = classifyFlatpakRef(info, file);
        break;
    case Kind::FlatpakBundle:
        classifyFlatpakBundle(info, head);
        break;
    case Kind::Chain:
    case Kind::Unknown:
        keep = false;
        break;
    }
    if (!keep) {
        return std::nullopt;
    }
    if (info.hints.foreignArch) {
        info.findings << finding("S18", Severity::Warning, {info.path, info.hints.elfMachine, hostArch()});
    }
    return info;
}

QString FileClassifier::venvFor(const QString &scriptPath, const QString &stopAtDir)
{
    static const char *const names[] = {".venv", "venv", "env"};
    QString dir = QFileInfo(scriptPath).absolutePath();
    const QString stop = stopAtDir.isEmpty() ? QString() : QDir::cleanPath(stopAtDir);
    for (int guard = 0; guard < 64 && !dir.isEmpty(); ++guard) {
        for (const char *name : names) {
            const QString candidate = dir + QLatin1Char('/') + QLatin1String(name);
            if (QFileInfo(candidate + QLatin1String("/pyvenv.cfg")).isFile()) {
                return candidate;
            }
        }
        if (stop.isEmpty() || dir == stop || !dir.startsWith(stop + QLatin1Char('/'))) {
            break; // never above the watched folder
        }
        dir = QFileInfo(dir).absolutePath();
    }
    return {};
}

bool FileClassifier::javaHasGui(const QString &home)
{
    const QString library = QStringLiteral("/libawt_xawt.so");
    for (const QString &lib : {home + QLatin1String("/lib"), home + QLatin1String("/jre/lib")}) {
        if (QFileInfo::exists(lib + library)) {
            return true;
        }
        const QStringList dirs = QDir(lib).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
        for (const QString &dir : dirs) {
            if (QFileInfo::exists(lib + QLatin1Char('/') + dir + library)) {
                return true;
            }
        }
    }
    return false;
}

bool FileClassifier::archCompatible(const QString &fileArch, const QString &host)
{
    static const QStringList named{QStringLiteral("x86_64"),
                                   QStringLiteral("i386"),
                                   QStringLiteral("aarch64"),
                                   QStringLiteral("arm"),
                                   QStringLiteral("riscv64"),
                                   QStringLiteral("loongarch64")};
    if (fileArch.isEmpty() || fileArch == host || !named.contains(host)) {
        return true;
    }
    return (host == QLatin1String("x86_64") && fileArch == QLatin1String("i386")) // multilib
        || (host == QLatin1String("aarch64") && fileArch == QLatin1String("arm")); // 32-bit programs on a 64-bit kernel
}

QString FileClassifier::winePrefixFor(const QString &exePath)
{
    const QStringList parts = QDir::cleanPath(exePath).split(QLatin1Char('/'));
    for (qsizetype i = parts.size() - 2; i >= 1; --i) { // the last part is the file itself
        if (parts.at(i) == QLatin1String("drive_c")) {
            const QString prefix = parts.mid(0, i).join(QLatin1Char('/'));
            return prefix.isEmpty() ? QString() : prefix;
        }
    }
    return {};
}
}
