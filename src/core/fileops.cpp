// SPDX-License-Identifier: GPL-2.0-or-later
//
// See fileops.h.
//
// Implementation notes:
//  * makeExecutable and removeWriteForOthers touch the disk in SLB::workerPool() (a path on a hung
//    network mount must not freeze plasmashell) and report back on the GUI thread. Every operation
//    ends with finished() exactly once per call, except makeExecutable, which reports once per path
//    (the header's "emits done per path").
//  * makeExecutable: chmod u+x, plus g+x / o+x where g+r / o+r is set (as Dolphin does). chmod
//    follows a symlink to its target, which is the item the user sees.
//  * removeWriteForOthers: open(O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK) — a symlink fails
//    with ELOOP and is never followed —, fstat, owner must be the user, only regular files and
//    directories, then fchmod without S_IWOTH and, unless the group is the user's private group,
//    without S_IWGRP. Never recursive, ACLs untouched.
//  * copyInto / moveInto: one KIO::copy / KIO::move job, registered with KIO::getJobTracker()
//    so Plasma shows its progress. Name clashes are renamed automatically ("name (1).sh"):
//    without a UI delegate KIO could only fail, and nothing must be overwritten silently.
//    finished() lists the destination paths. Local sources whose names are not valid UTF-8 are
//    refused before the job starts; sources that are in the folder already are left as they are
//    (the job would rename them, or add a second copy).
//  * openContainingFolder: KIO::highlightInFileManager (D-Bus FileManager1, else the folder is
//    opened with the default file manager). openUrl / openFile: KIO::OpenUrlJob; openFile forces
//    the text/plain handler so a log opens in the text editor. Executables are never run by
//    these jobs (setRunExecutables(false)).
//  * copyToClipboard: QGuiApplication::clipboard(); finished() follows queued.

#include "fileops.h"

#include <QClipboard>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QFutureWatcher>
#include <QPointer>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>

#include <KIO/CopyJob>
#include <KIO/Global>
#include <KIO/JobTracker>
#include <KIO/OpenFileManagerWindowJob>
#include <KIO/OpenUrlJob>
#include <KJobTrackerInterface>
#include <KLocalizedString>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "slbglobal.h"

namespace SLB
{
namespace
{
/// What a worker found; the text is made on the GUI thread (KI18n must not be first used from a
/// pool thread: it installs an event filter on the application object).
enum class Failure { None, Read, NotRegular, NotRegularOrDir, Chmod, Symlink, Open, NotOwner };

struct OpResult {
    QString path;
    Failure failure = Failure::None;
    int err = 0;
};

QString errnoText(int err)
{
    return QString::fromLocal8Bit(std::strerror(err));
}

QString failureText(const OpResult &r, const QString &op)
{
    switch (r.failure) {
    case Failure::None:
        return {};
    case Failure::Read:
        return i18nc("@info", "Cannot read %1: %2", r.path, errnoText(r.err));
    case Failure::NotRegular:
        return i18nc("@info", "%1 is not a regular file.", r.path);
    case Failure::NotRegularOrDir:
        return i18nc("@info", "%1 is not a regular file or a folder.", r.path);
    case Failure::Chmod:
        return op == QLatin1String("make-executable") ? i18nc("@info", "Cannot make %1 executable: %2", r.path, errnoText(r.err))
                                                      : i18nc("@info", "Cannot change the permissions of %1: %2", r.path, errnoText(r.err));
    case Failure::Symlink:
        return i18nc("@info", "%1 is a symbolic link; its permissions are not changed.", r.path);
    case Failure::Open:
        return i18nc("@info", "Cannot open %1: %2", r.path, errnoText(r.err));
    case Failure::NotOwner:
        return i18nc("@info", "Ask the owner of %1 or an administrator to remove write access for others.", r.path);
    }
    return {};
}

OpResult chmodExecutable(const QString &path)
{
    OpResult r{path, Failure::None, 0};
    const QByteArray enc = QFile::encodeName(path);
    struct stat st{};
    if (::stat(enc.constData(), &st) != 0) {
        r.failure = Failure::Read;
        r.err = errno;
        return r;
    }
    if (!S_ISREG(st.st_mode)) {
        r.failure = Failure::NotRegular;
        return r;
    }
    mode_t mode = st.st_mode & 07777;
    mode |= S_IXUSR;
    if (mode & S_IRGRP) {
        mode |= S_IXGRP;
    }
    if (mode & S_IROTH) {
        mode |= S_IXOTH;
    }
    if (mode != (st.st_mode & 07777) && ::chmod(enc.constData(), mode) != 0) {
        r.failure = Failure::Chmod;
        r.err = errno;
    }
    return r;
}

OpResult chmodGoW(const QString &path, uint privateGid)
{
    OpResult r{path, Failure::None, 0};
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        r.err = errno;
        r.failure = r.err == ELOOP ? Failure::Symlink : Failure::Open;
        return r;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        r.failure = Failure::Read;
        r.err = errno;
    } else if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) {
        r.failure = Failure::NotRegularOrDir;
    } else if (st.st_uid != ::getuid()) {
        r.failure = Failure::NotOwner;
    } else {
        mode_t mode = st.st_mode & 07777;
        mode &= ~mode_t(S_IWOTH);
        if (st.st_gid != gid_t(privateGid)) {
            mode &= ~mode_t(S_IWGRP);
        }
        if (mode != (st.st_mode & 07777) && ::fchmod(fd, mode) != 0) {
            r.failure = Failure::Chmod;
            r.err = errno;
        }
    }
    ::close(fd);
    return r;
}

/// A local file whose name is not valid UTF-8 cannot be handled by its decoded name.
bool undecodable(const QUrl &url)
{
    if (!url.isLocalFile()) {
        return false;
    }
    const QString path = url.toLocalFile();
    if (!QFileInfo(path).fileName().contains(QChar(QChar::ReplacementCharacter))) {
        return false;
    }
    struct stat st{};
    return ::lstat(QFile::encodeName(path).constData(), &st) != 0 && errno == ENOENT;
}

QString shown(const QUrl &url)
{
    return url.isLocalFile() ? url.toLocalFile() : url.toDisplayString();
}

/// "" for a job that worked, and for one the user cancelled: that is not an error to report.
QString jobErrorText(const KJob *job)
{
    return job->error() == 0 || job->error() == KIO::ERR_USER_CANCELED ? QString() : job->errorString();
}
}

struct FileOps::Private {
};

FileOps::FileOps(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
}

FileOps::~FileOps() = default;

/// Reports a worker result on the GUI thread (a QFutureWatcher also covers a job that ended
/// before the watcher was connected).
static void reportWhenDone(FileOps *ops, const QString &op, const QFuture<OpResult> &future)
{
    auto *watcher = new QFutureWatcher<OpResult>(ops);
    QObject::connect(watcher, &QFutureWatcher<OpResult>::finished, ops, [ops, op, watcher] {
        watcher->deleteLater();
        const OpResult r = watcher->result();
        Q_EMIT ops->finished(op, {r.path}, r.failure == Failure::None, failureText(r, op));
    });
    watcher->setFuture(future);
}

void FileOps::makeExecutable(const QStringList &paths)
{
    for (const QString &path : paths) {
        reportWhenDone(this, QStringLiteral("make-executable"), QtConcurrent::run(SLB::workerPool(), chmodExecutable, path));
    }
}

void FileOps::removeWriteForOthers(const QString &path, uint privateGid)
{
    reportWhenDone(this, QStringLiteral("chmod-go-w"), QtConcurrent::run(SLB::workerPool(), chmodGoW, path, privateGid));
}

static void startTransfer(FileOps *ops, const QString &op, const QList<QUrl> &sources, const QString &folder, bool move)
{
    QList<QUrl> accepted;
    QStringList refused;
    for (const QUrl &url : sources) {
        if (undecodable(url)) {
            refused << shown(url);
        } else if (url.isValid() && !url.isEmpty()) {
            accepted << url;
        }
    }
    const QPointer<FileOps> self(ops);
    // One finished() per operation (fileops.h): refused names are reported with the rest.
    const QString refusedText = refused.isEmpty() ? QString()
                                                  : i18ncp("@info",
                                                           "%1 file was not copied or moved because its name is not valid UTF-8",
                                                           "%1 files were not copied or moved because their names are not valid UTF-8",
                                                           refused.size());
    const auto finishLater = [ops, self, op](const QStringList &paths, const QString &error) {
        QTimer::singleShot(0, ops, [self, op, paths, error] {
            if (self) {
                Q_EMIT self->finished(op, paths, error.isEmpty(), error);
            }
        });
    };
    if (accepted.isEmpty()) {
        finishLater(refused, refused.isEmpty() ? i18nc("@info", "Nothing to copy or move.") : refusedText);
        return;
    }
    if (folder.isEmpty() || QDir::isRelativePath(folder) || !QFileInfo(folder).isDir()) {
        QStringList names;
        for (const QUrl &url : std::as_const(accepted)) {
            names << shown(url);
        }
        QStringList errors{i18nc("@info", "The folder %1 does not exist.", folder)};
        if (!refusedText.isEmpty()) {
            errors << refusedText;
        }
        finishLater(names + refused, errors.join(QLatin1Char('\n')));
        return;
    }
    // A file that is in the folder already stays as it is: with setAutoRename the job would make
    // it "name (1)", and its settings are kept by path.
    auto destinations = std::make_shared<QStringList>();
    const QString target = QFileInfo(folder).canonicalFilePath();
    accepted.removeIf([&target, &destinations](const QUrl &url) {
        if (!url.isLocalFile()) {
            return false;
        }
        const QString path = QDir::cleanPath(url.toLocalFile());
        if (QFileInfo(QFileInfo(path).path()).canonicalFilePath() != target) {
            return false;
        }
        destinations->append(path);
        return true;
    });
    if (accepted.isEmpty()) {
        finishLater(*destinations + refused, refusedText);
        return;
    }
    const QUrl dest = QUrl::fromLocalFile(QDir::cleanPath(folder));
    KIO::CopyJob *job = move ? KIO::move(accepted, dest) : KIO::copy(accepted, dest);
    job->setAutoRename(true);
    QObject::connect(job, &KIO::CopyJob::copyingDone, ops, [destinations](KIO::Job *, const QUrl &, const QUrl &to) {
        destinations->append(shown(to));
    });
    QObject::connect(job, &KIO::CopyJob::copyingLinkDone, ops, [destinations](KIO::Job *, const QUrl &, const QString &, const QUrl &to) {
        destinations->append(shown(to));
    });
    QObject::connect(job, &KJob::result, ops, [self, op, destinations, refusedText](KJob *j) {
        if (self) {
            QStringList errors{jobErrorText(j), refusedText};
            errors.removeAll(QString());
            Q_EMIT self->finished(op, *destinations, j->error() == 0 && refusedText.isEmpty(), errors.join(QLatin1Char('\n')));
        }
    });
    if (KJobTrackerInterface *tracker = KIO::getJobTracker()) {
        tracker->registerJob(job);
    }
    job->start();
}

void FileOps::copyInto(const QList<QUrl> &sources, const QString &folder)
{
    startTransfer(this, QStringLiteral("copy"), sources, folder, false);
}

void FileOps::moveInto(const QList<QUrl> &sources, const QString &folder)
{
    startTransfer(this, QStringLiteral("move"), sources, folder, true);
}

void FileOps::openContainingFolder(const QString &path)
{
    const QPointer<FileOps> self(this);
    KIO::OpenFileManagerWindowJob *job = KIO::highlightInFileManager({QUrl::fromLocalFile(path)});
    connect(job, &KJob::result, this, [self, path](KJob *j) {
        if (self) {
            Q_EMIT self->finished(QStringLiteral("open-folder"), {path}, j->error() == 0, jobErrorText(j));
        }
    });
}

static void startOpen(FileOps *ops, const QString &op, const QUrl &url, const QString &mimeType, const QString &shownPath)
{
    const QPointer<FileOps> self(ops);
    if (!url.isValid() || url.isEmpty()) {
        QTimer::singleShot(0, ops, [self, op, shownPath] {
            if (self) {
                Q_EMIT self->finished(op, {shownPath}, false, i18nc("@info", "%1 is not a valid address.", shownPath));
            }
        });
        return;
    }
    auto *job = mimeType.isEmpty() ? new KIO::OpenUrlJob(url) : new KIO::OpenUrlJob(url, mimeType);
    job->setRunExecutables(false);
    job->setShowOpenOrExecuteDialog(false);
    QObject::connect(job, &KJob::result, ops, [self, op, shownPath](KJob *j) {
        if (self) {
            Q_EMIT self->finished(op, {shownPath}, j->error() == 0, jobErrorText(j));
        }
    });
    job->start();
}

void FileOps::openUrl(const QString &url)
{
    startOpen(this, QStringLiteral("open-url"), QUrl(url, QUrl::StrictMode), QString(), url);
}

void FileOps::openFile(const QString &path)
{
    const QUrl url = (path.isEmpty() || QDir::isRelativePath(path)) ? QUrl() : QUrl::fromLocalFile(path);
    startOpen(this, QStringLiteral("open-file"), url, QStringLiteral("text/plain"), path);
}

void FileOps::copyToClipboard(const QString &text)
{
    bool ok = false;
    if (auto *app = qobject_cast<QGuiApplication *>(QCoreApplication::instance())) {
        if (QClipboard *clipboard = app->clipboard()) {
            clipboard->setText(text);
            ok = true;
        }
    }
    const QPointer<FileOps> self(this);
    QTimer::singleShot(0, this, [self, ok] {
        if (self) {
            Q_EMIT self->finished(QStringLiteral("copy-text"), {}, ok, ok ? QString() : i18nc("@info", "The clipboard is not available."));
        }
    });
}
}
