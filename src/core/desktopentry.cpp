// SPDX-License-Identifier: GPL-2.0-or-later
//
// See desktopentry.h.
//
// Implementation notes:
//  * read() and readFlatpakRef() never open the path with a plain open(2): the file is opened with
//    O_RDONLY|O_NONBLOCK|O_CLOEXEC, fstat must say S_ISREG, and KConfig then reads the already
//    opened file through /proc/self/fd/<n>. A FIFO swapped in for the file can therefore never
//    block the scan thread. Key files larger than 1 MiB are not read (a launcher is a few KiB; this
//    caps the work a hostile file can cause). Without /proc the path is used.
//  * isAuthorizedDesktopFile() and the TryExec lookup only stat files, so they take the real path.
//  * execArgv() uses KService(absPath) + setTerminal(false) (our run modes wrap the command
//    themselves) + KIO::DesktopExecParser. N18: when the Exec line has none of the URL field codes
//    %f %F %u %U, the URLs are not passed (KIO would otherwise append them). They are not passed
//    either when KIO would not hand them over as they are (urlsFit()): several URLs for %f or %u
//    (KIO starts the program once per URL; here one command runs), and an address the program
//    cannot open itself (KIO would mount it through KIOFuse, a blocking D-Bus call, or wrap the
//    command in kioexec). expandExec() records whether the line took the arguments
//    (LaunchInput::desktopArgsPassed), and ProgramResolver notes N18 when it did not. A
//    `[Desktop Action <id>]` is run by a copy of the service with the action's Exec.
//  * An argument that begins with "-" is an option, not a file or an address to open: as a path
//    below the working folder the program would be told to open a file that does not exist.
//    expandExec() leaves such words out and passes the others; when the line took those,
//    LaunchInput::desktopOptionsLeftOut says that something was left out (N28), otherwise N18
//    covers it. `./-name` or the full path passes a file whose name begins with "-".
//  * expandExec() also keeps the line expanded without the arguments (desktopPlainArgv), from the
//    same read of the file: the form an administrator approval covers. What starts and what was
//    checked then come from one state of the file, however often it is rewritten meanwhile.
//  * With X-KDE-SubstituteUID=true KIO inserts the user switch itself. Verified on KF 6.31
//    (tst_desktopentry, SubstituteUID fixture): the result is
//    `<libexec>/kf6/kdesu -u <user> -c "<the expanded command joined with KShell::joinArgs>"`
//    (with Terminal=true it would be `su`; setTerminal(false) avoids that). The prefix is removed
//    up to and including `-c` and the command string is split again with KShell::splitArgs; a
//    `--` separator (sudo/pkexec shapes) keeps the words after it. Any other shape → empty argv
//    and the error "cannot remove the user switch" (the Launcher reports E12). A launcher whose
//    own Exec program is an elevator is left alone.

#include "desktopentry.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>

#include <KConfig>
#include <KConfigGroup>
#include <KDesktopFile>
#include <KIO/DesktopExecParser>
#include <KLocalizedString>
#include <KService>
#include <KShell>

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "launchplan.h"
#include "slbglobal.h"

namespace SLB::DesktopEntry
{
namespace
{
constexpr qint64 kMaxKeyFileBytes = 1024 * 1024;

/// An fd opened with O_NONBLOCK and checked to be a regular file; closed on destruction.
class RegularFile
{
public:
    explicit RegularFile(const QString &path)
    {
        m_fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (m_fd < 0) {
            return;
        }
        struct stat st{};
        if (::fstat(m_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > kMaxKeyFileBytes) {
            ::close(m_fd);
            m_fd = -1;
        }
    }
    ~RegularFile()
    {
        if (m_fd >= 0) {
            ::close(m_fd);
        }
    }
    RegularFile(const RegularFile &) = delete;
    RegularFile &operator=(const RegularFile &) = delete;

    bool ok() const
    {
        return m_fd >= 0;
    }
    /// What KConfig should open: the fd through /proc, so the checked file is the one read.
    QString readPath(const QString &fallback) const
    {
        const QString viaProc = QStringLiteral("/proc/self/fd/%1").arg(m_fd);
        return QFileInfo::exists(viaProc) ? viaProc : fallback;
    }

private:
    int m_fd = -1;
};

const QStringList &elevatorNames()
{
    static const QStringList names{QStringLiteral("kdesu"), QStringLiteral("su"), QStringLiteral("sudo"), QStringLiteral("pkexec")};
    return names;
}

/// The Exec program as written, past an `env [options] [NAME=value…]` prefix.
QString programOfExec(const QString &exec)
{
    const QStringList words = KShell::splitArgs(exec);
    if (words.isEmpty()) {
        return {};
    }
    if (QFileInfo(words.first()).fileName() != QLatin1String("env")) {
        return words.first();
    }
    for (qsizetype i = 1; i < words.size(); ++i) {
        const QString &w = words.at(i);
        if (w == QLatin1String("-u") || w == QLatin1String("--unset") || w == QLatin1String("-C") || w == QLatin1String("--chdir")) {
            ++i;
            continue;
        }
        if (w.startsWith(QLatin1Char('-')) || (w.contains(QLatin1Char('=')) && !w.startsWith(QLatin1Char('/')))) {
            continue;
        }
        return w;
    }
    return words.first();
}

bool takesUrls(const QString &exec)
{
    // %f %F %u %U, not escaped as %%.
    static const QRegularExpression re(QStringLiteral("(?<!%)(?:%%)*%[fFuU]"));
    return re.match(exec).hasMatch();
}

/// Whether KIO passes these URLs to the Exec line unchanged (see the notes at the top).
bool urlsFit(const KService &service, const QString &exec, const QList<QUrl> &urls)
{
    if (urls.isEmpty() || !takesUrls(exec)) {
        return false;
    }
    static const QRegularExpression list(QStringLiteral("(?<!%)(?:%%)*%[FU]"));
    static const QRegularExpression address(QStringLiteral("(?<!%)(?:%%)*%[uU]"));
    if (urls.size() > 1 && !list.match(exec).hasMatch()) {
        return false;
    }
    const bool takesAddresses = address.match(exec).hasMatch();
    const QStringList protocols = takesAddresses ? KIO::DesktopExecParser::supportedProtocols(service) : QStringList();
    for (const QUrl &url : urls) {
        if (!url.isValid() || url.isEmpty()) {
            return false;
        }
        if (url.isLocalFile()) {
            continue;
        }
        if (!takesAddresses || !KIO::DesktopExecParser::isProtocolInSupportedList(url, protocols)) {
            return false;
        }
        if (!protocols.contains(QLatin1String("KIO")) && !url.userName().isEmpty() && url.password().isEmpty()) {
            return false;
        }
    }
    return true;
}

/// Removes the user switch KIO inserted. Returns false when the shape is unknown.
bool stripUserSwitch(QStringList &argv)
{
    qsizetype sep = -1;
    for (qsizetype i = 1; i < argv.size(); ++i) {
        if (argv.at(i) == QLatin1String("--") || argv.at(i) == QLatin1String("-c")) {
            sep = i;
            break;
        }
    }
    if (sep < 0) {
        return false;
    }
    if (argv.at(sep) == QLatin1String("--")) {
        argv = argv.mid(sep + 1);
        return !argv.isEmpty();
    }
    // "-c" takes exactly one word, the joined command.
    if (sep + 2 != argv.size()) {
        return false;
    }
    KShell::Errors err = KShell::NoError;
    const QStringList words = KShell::splitArgs(argv.at(sep + 1), KShell::NoOptions, &err);
    if (err != KShell::NoError || words.isEmpty()) {
        return false;
    }
    argv = words;
    return true;
}
}

Info read(const QString &absPath)
{
    Info info;
    if (absPath.isEmpty() || QDir::isRelativePath(absPath)) {
        return info; // a relative path is looked up as a resource name
    }
    const RegularFile file(absPath);
    if (!file.ok()) {
        return info;
    }
    KDesktopFile df(file.readPath(absPath));
    if (!df.hasGroup(QStringLiteral("Desktop Entry"))) {
        return info;
    }
    const KConfigGroup group = df.desktopGroup();
    info.type = df.readType();
    info.valid = !info.type.isEmpty();
    info.name = df.readName();
    info.comment = df.readComment();
    info.icon = df.readIcon();
    info.workDir = df.readPath();
    if (info.type == QLatin1String("Link")) {
        info.url = df.readUrl(); // URL=, an absolute path as a file: URL
    }
    info.terminal = group.readEntry("Terminal", false);
    info.noDisplay = df.noDisplay();
    info.hidden = group.readEntry("Hidden", false);
    info.authorized = KDesktopFile::isAuthorizedDesktopFile(absPath);
    info.tryExecMissing = !df.tryExec();
    info.substituteUid = group.readEntry("X-KDE-SubstituteUID", false);
    info.actions = df.readActions();
    info.execProgram = programOfExec(group.readEntry("Exec", QString()));
    return info;
}

namespace
{
/// The work of execArgv(). *plain: the same Exec line expanded without URLs, from the same read of
/// the file (what execArgv(absPath, {}, action) would return); *urlsPassed: the line took `urls`.
QStringList expand(const QString &absPath, const QList<QUrl> &urls, const QString &action, QString *error, QStringList *plain, bool *urlsPassed)
{
    auto fail = [error](const QString &message) {
        if (error) {
            *error = message;
        }
        return QStringList();
    };
    if (absPath.isEmpty() || QDir::isRelativePath(absPath)) {
        return fail(i18nc("@info", "The launcher path %1 is not absolute.", absPath));
    }
    if (!QFileInfo(absPath).isFile()) {
        return fail(i18nc("@info", "The launcher %1 does not exist.", absPath));
    }
    KService service(absPath);
    if (!action.isEmpty()) {
        const KDesktopFile df(absPath);
        if (!df.readActions().contains(action) || !df.hasActionGroup(action)) {
            return fail(i18nc("@info", "The launcher has no action %1.", action));
        }
        const QString actionExec = df.actionGroup(action).readEntry("Exec", QString());
        if (actionExec.isEmpty()) {
            return fail(i18nc("@info", "The action %1 of the launcher has no command.", action));
        }
        service.setExec(actionExec);
    }
    const QString exec = service.exec();
    if (exec.trimmed().isEmpty()) {
        return fail(i18nc("@info", "The launcher has no command (Exec= is empty)."));
    }
    service.setTerminal(false); // our run modes wrap the command
    const bool fit = urlsFit(service, exec, urls);
    const QString execProgram = QFileInfo(programOfExec(exec)).fileName();
    QString message;
    // one expansion of the line: empty with `message` when it cannot be used
    const auto words = [&service, &execProgram, &message](const QList<QUrl> &passed) {
        const KIO::DesktopExecParser parser(service, passed);
        QStringList argv = parser.resultingArguments();
        if (argv.isEmpty()) {
            message = parser.errorMessage();
            if (message.isEmpty()) {
                message = i18nc("@info", "Could not find the program of this launcher.");
            }
            return QStringList();
        }
        if (elevatorNames().contains(QFileInfo(argv.first()).fileName()) && !elevatorNames().contains(execProgram)) {
            if (!stripUserSwitch(argv)) {
                message = i18nc("@info", "The launcher asks to run as another user, and Super Launchbox cannot remove the user switch.");
                return QStringList();
            }
        }
        if (QDir::isRelativePath(argv.first())) {
            const QString resolved = QStandardPaths::findExecutable(argv.first());
            if (resolved.isEmpty()) {
                message = i18nc("@info", "Could not find the program '%1'", argv.first());
                return QStringList();
            }
            argv.first() = resolved;
        }
        return argv;
    };
    const QStringList argv = words(fit ? urls : QList<QUrl>());
    if (argv.isEmpty()) {
        return fail(message);
    }
    if (plain) {
        *plain = fit ? words({}) : argv;
        if (plain->isEmpty()) {
            return fail(message);
        }
    }
    if (urlsPassed) {
        *urlsPassed = fit;
    }
    if (error) {
        error->clear();
    }
    return argv;
}
}

QStringList execArgv(const QString &absPath, const QList<QUrl> &urls, const QString &action, QString *error)
{
    return expand(absPath, urls, action, error, nullptr, nullptr);
}

namespace
{
/// An option (`--private-window`, `-`): neither a file nor an address of an Exec line.
bool isOption(const QString &arg)
{
    return arg.startsWith(QLatin1Char('-'));
}
}

QList<QUrl> argUrls(const QStringList &args, const QString &workDir)
{
    QList<QUrl> urls;
    urls.reserve(args.size());
    for (const QString &arg : args) {
        // An option is never made a path below the working folder: it stays an empty URL, which
        // fits no Exec line. A file whose name begins with "-" is given as ./-name or by its full path.
        urls.append(isOption(arg) ? QUrl() : QUrl::fromUserInput(arg, workDir, QUrl::AssumeLocalFile));
    }
    return urls;
}

bool expandExec(LaunchInput &in, QString *error)
{
    if (in.item.kind != Kind::Desktop || in.item.hints.desktopIsLink) {
        return true;
    }
    const QString path = in.item.canonicalPath.isEmpty() ? in.item.path : in.item.canonicalPath;
    QString message;
    QStringList plain;
    bool passed = false;
    // options are left out, the files and addresses given with them are passed
    QStringList args = in.settings.args + in.extraArgs;
    const qsizetype given = args.size();
    args.removeIf(isOption);
    in.desktopArgv = expand(path, argUrls(args, in.settings.workingDir), in.desktopAction, &message, &plain, &passed);
    if (!message.isEmpty()) {
        in.desktopArgv.clear();
    }
    in.desktopPlainArgv = in.desktopArgv.isEmpty() ? QStringList() : plain;
    in.desktopArgsPassed = passed && !in.desktopArgv.isEmpty();
    in.desktopOptionsLeftOut = in.desktopArgsPassed && args.size() != given;
    if (error) {
        *error = message;
    }
    return !in.desktopArgv.isEmpty();
}

Info readFlatpakRef(const QString &absPath)
{
    Info info;
    if (absPath.isEmpty() || QDir::isRelativePath(absPath)) {
        return info;
    }
    const RegularFile file(absPath);
    if (!file.ok()) {
        return info;
    }
    const KConfig config(file.readPath(absPath), KConfig::SimpleConfig);
    if (!config.hasGroup(QStringLiteral("Flatpak Ref"))) {
        return info;
    }
    const KConfigGroup group = config.group(QStringLiteral("Flatpak Ref"));
    const QString appId = group.readEntry("Name", QString()).trimmed();
    if (appId.isEmpty()) {
        return info;
    }
    info.valid = true;
    info.type = group.readEntry("IsRuntime", false) ? QStringLiteral("Runtime") : QStringLiteral("Application");
    const QString title = group.readEntry("Title", QString()).trimmed();
    info.name = title.isEmpty() ? appId : title;
    info.comment = group.readEntry("Comment", QString());
    info.icon = group.readEntry("Icon", QString()); // usually a URL: never fetched
    info.url = group.readEntry("Url", QString());
    info.execProgram = appId;
    info.authorized = true;
    return info;
}
}
