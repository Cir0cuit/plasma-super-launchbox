// SPDX-License-Identifier: GPL-2.0-or-later
//
// See logstore.h. Implementation notes:
//
//  * Directories stateBase, stateBase/<token>, logs and logs/<itemId> are created 0700; an
//    existing one must be a real directory owned by the user (never a symlink), a wider mode is
//    tightened. Log files are created 0600 with O_EXCL|O_NOFOLLOW.
//  * The header written by beginRun is plan.logHeader, re-checked here: every line starts with
//    "# ", C0 controls and DEL are shown as \n \t \r \xHH, and the "# ----" separator ends it (it
//    is added when missing; a header is rendered from the record when the plan has none).
//  * The root relay (append) queues bytes per file and writes at most 64 KiB per event-loop turn
//    through one O_APPEND fd that stays open until the footer. A file deleted under us (no links
//    left, ENOENT, ESTALE) is recreated once; after that the run's relay stops (logged).
//  * enforceCap truncates through its own O_RDWR|O_APPEND fd: header, marker, tail from a
//    line start. Every writer uses O_APPEND, so no NUL holes appear.
//  * prune runs in SLB::workerPool() on a snapshot (paths, limits, active set) and
//    posts the total back; one prune at a time, a request during a run repeats it once. Only
//    files named <yyyyMMdd-HHmmss>-<id>.log are ever deleted.
//
// Implementation choices: the total that prune compares with the cap counts every regular file
// below logs/ (so foreign files count towards the cap but are never deleted); lastLines() leaves
// out LogStore's own header, marker and footer lines; a pending relay queue is written out before
// the footer.

#include "logstore.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QPointer>
#include <QRegularExpression>
#include <QStringDecoder>
#include <QTimer>
#include <QtConcurrent>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstring>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "commandbuilder.h"
#include "slbglobal.h"
#include "unitnames.h"

namespace SLB
{
namespace
{
constexpr qint64 kMaxWriteChunk = 64 * 1024;
constexpr qint64 kCapCheckEvery = 256 * 1024; // cap check of the relay
constexpr qint64 kLastLinesBytes = 8 * 1024;
constexpr int kStartupPruneMs = 30000;
constexpr int kFinishedPruneMs = 10000; // debounce
constexpr int kTotalEmitMs = 5000;

const QString kSeparator = QStringLiteral("# ----");

QString errnoText(int err)
{
    return QString::fromLocal8Bit(std::strerror(err));
}

const QRegularExpression &logNamePattern()
{
    static const QRegularExpression re(QStringLiteral("^(\\d{8}-\\d{6})-([A-Za-z0-9][A-Za-z0-9-]*)\\.log$"));
    return re;
}

/// mkdir 0700, or accept an existing private directory (tightening a wider mode).
bool ensurePrivateDir(const QString &path, QString *error)
{
    const QByteArray p = QFile::encodeName(path);
    if (::mkdir(p.constData(), 0700) == 0) {
        ::chmod(p.constData(), 0700);
        return true;
    }
    const int err = errno;
    if (err != EEXIST) {
        *error = QStringLiteral("%1: %2").arg(path, errnoText(err));
        return false;
    }
    struct stat st;
    if (::lstat(p.constData(), &st) != 0) {
        *error = QStringLiteral("%1: %2").arg(path, errnoText(errno));
        return false;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != ::getuid()) {
        *error = QStringLiteral("%1: not a private directory").arg(path);
        return false;
    }
    if ((st.st_mode & 0077) != 0 && ::chmod(p.constData(), 0700) != 0) {
        *error = QStringLiteral("%1: %2").arg(path, errnoText(errno));
        return false;
    }
    return true;
}

bool writeAll(int fd, const QByteArray &data)
{
    qint64 done = 0;
    while (done < data.size()) {
        const ssize_t n = ::write(fd, data.constData() + done, size_t(std::min<qint64>(data.size() - done, kMaxWriteChunk)));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        done += n;
    }
    return true;
}

QByteArray preadAll(int fd, qint64 offset, qint64 length)
{
    QByteArray buf;
    if (length <= 0) {
        return buf;
    }
    buf.resize(length);
    qint64 got = 0;
    while (got < length) {
        const ssize_t n = ::pread(fd, buf.data() + got, size_t(length - got), off_t(offset + got));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        got += n;
    }
    buf.truncate(got);
    return buf;
}

/// C0 controls and DEL as \n \t \r \xHH.
QString escapeControls(const QString &text)
{
    QString out;
    out.reserve(text.size());
    for (const QChar c : text) {
        const ushort u = c.unicode();
        if (u == '\n') {
            out += QStringLiteral("\\n");
        } else if (u == '\t') {
            out += QStringLiteral("\\t");
        } else if (u == '\r') {
            out += QStringLiteral("\\r");
        } else if (u < 0x20 || u == 0x7f) {
            out += QStringLiteral("\\x%1").arg(u, 2, 16, QLatin1Char('0'));
        } else {
            out += c;
        }
    }
    return out;
}

/// The header as it is written: every line "# ", controls escaped, ends with the separator line.
QByteArray sanitizeHeader(const QByteArray &header)
{
    QStringList lines = QString::fromUtf8(header).split(QLatin1Char('\n'));
    while (!lines.isEmpty() && lines.constLast().isEmpty()) {
        lines.removeLast();
    }
    QStringList out;
    bool separator = false;
    for (const QString &raw : std::as_const(lines)) {
        QString line = escapeControls(raw);
        if (!line.startsWith(QLatin1String("# ")) && line != kSeparator) {
            line = QStringLiteral("# ") + line;
        }
        out.append(line);
        if (line == kSeparator) {
            separator = true;
            break; // nothing after the separator belongs to the header
        }
    }
    if (!separator) {
        out.append(kSeparator);
    }
    return (out.join(QLatin1Char('\n')) + QLatin1Char('\n')).toUtf8();
}

/// The header rendered from the plan/record when CommandBuilder gave no header.
QByteArray renderHeader(const LaunchPlan &plan, const RunRecord &record)
{
    const QDateTime started = QDateTime::fromMSecsSinceEpoch(record.startMs ? record.startMs : QDateTime::currentMSecsSinceEpoch()).toLocalTime();
    QString second = QStringLiteral("# run %1 · started %2 %3 · mode %4")
                         .arg(record.runId, started.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")), started.timeZoneAbbreviation(),
                              escapeControls(record.mode));
    if (record.root || plan.elevatedRun) {
        const QString via = record.method == QLatin1String("sudo-nopasswd") ? QStringLiteral("sudo -n") : record.method; // as CommandBuilder
        second += QStringLiteral(" · as root via %1").arg(escapeControls(via));
    }
    const QStringList argv = plan.displayArgv.isEmpty() ? record.displayArgv : plan.displayArgv;
    QString lines = QStringLiteral("# Super Launchbox · %1\n").arg(escapeControls(record.itemName.isEmpty() ? plan.itemName : record.itemName));
    lines += second + QLatin1Char('\n');
    // CommandBuilder's lossless join: KShell::joinArgs drops control characters
    lines += QStringLiteral("# command: %1\n").arg(escapeControls(QString::fromUtf8(CommandBuilder::shellQuoteJoin(argv))));
    lines += QStringLiteral("# working directory: %1\n").arg(escapeControls(plan.primary.workingDirectory));
    lines += kSeparator + QLatin1Char('\n');
    return lines.toUtf8();
}

/// The header block at the start of `head`: lines starting with "# " up to and including "# ----".
QByteArray headerOf(const QByteArray &head)
{
    qsizetype pos = 0;
    while (pos < head.size()) {
        const qsizetype nl = head.indexOf('\n', pos);
        if (nl < 0) {
            return {};
        }
        const QByteArray line = head.mid(pos, nl - pos);
        if (line == "# ----") {
            return head.left(nl + 1);
        }
        if (!line.startsWith("# ")) {
            return {};
        }
        pos = nl + 1;
    }
    return {};
}

QString stripAnsi(const QString &text)
{
    static const QRegularExpression re(QStringLiteral("\x1b\\[[0-?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b[@-Z\\\\-_]|\x1b."));
    QString out = text;
    out.remove(re);
    return out;
}

bool isOwnMetaLine(const QString &line)
{
    return line.startsWith(QLatin1String("# ---- ")) || line == kSeparator
        || line.startsWith(QStringLiteral("# [… older output removed by Super Launchbox"))
        || line == QLatin1String("# output after the widget restart was not recorded");
}

struct LogFile {
    QString path;
    QString stamp; // yyyyMMdd-HHmmss
    QString id;
    qint64 mtimeMs = 0;
    qint64 size = 0;
};

QList<LogFile> listLogs(const QString &dir)
{
    QList<LogFile> out;
    const QFileInfoList entries = QDir(dir).entryInfoList(QDir::Files | QDir::NoSymLinks | QDir::Hidden);
    for (const QFileInfo &fi : entries) {
        const QRegularExpressionMatch m = logNamePattern().match(fi.fileName());
        if (!m.hasMatch()) {
            continue; // foreign files are ignored and never deleted
        }
        LogFile f;
        f.path = fi.absoluteFilePath();
        f.stamp = m.captured(1);
        f.id = m.captured(2);
        f.mtimeMs = fi.lastModified().toMSecsSinceEpoch();
        f.size = fi.size();
        out.append(f);
    }
    // newest first: timestamp in the name, then mtime
    std::sort(out.begin(), out.end(), [](const LogFile &a, const LogFile &b) {
        if (a.stamp != b.stamp) {
            return a.stamp > b.stamp;
        }
        return a.mtimeMs > b.mtimeMs;
    });
    return out;
}

/// Retention for one item directory; returns true when something was deleted.
bool retainNewest(const QString &dir, int keepRuns, const QSet<QString> &active)
{
    const QList<LogFile> files = listLogs(dir);
    bool deleted = false;
    int kept = 0;
    for (const LogFile &f : files) {
        // the newest keepRuns files, plus every active path beyond them
        if (kept < keepRuns) {
            ++kept;
            continue;
        }
        if (active.contains(f.path)) {
            continue;
        }
        if (QFile::remove(f.path)) {
            deleted = true;
        }
    }
    return deleted;
}

struct PruneResult {
    qint64 total = 0;
    QStringList changedItems;
};

PruneResult pruneTree(const QString &logsRoot, int keepRuns, qint64 totalLimit, const QSet<QString> &active)
{
    PruneResult result;
    if (logsRoot.isEmpty() || !QFileInfo(logsRoot).isDir()) {
        return result;
    }
    const QFileInfoList itemDirs = QDir(logsRoot).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks | QDir::Hidden);
    QSet<QString> changed;
    for (const QFileInfo &di : itemDirs) {
        if (retainNewest(di.absoluteFilePath(), keepRuns, active)) {
            changed.insert(di.fileName());
        }
    }
    // Total over every file below logs/, oldest own non-active files deleted first
    qint64 total = 0;
    QList<std::pair<QString, LogFile>> candidates; // (itemId, file)
    for (const QFileInfo &di : itemDirs) {
        const QFileInfoList files = QDir(di.absoluteFilePath()).entryInfoList(QDir::Files | QDir::NoSymLinks | QDir::Hidden);
        for (const QFileInfo &fi : files) {
            total += fi.size();
        }
        const QList<LogFile> own = listLogs(di.absoluteFilePath());
        for (const LogFile &f : own) {
            if (!active.contains(f.path)) {
                candidates.append({di.fileName(), f});
            }
        }
    }
    if (total > totalLimit) {
        std::sort(candidates.begin(), candidates.end(), [](const auto &a, const auto &b) {
            if (a.second.stamp != b.second.stamp) {
                return a.second.stamp < b.second.stamp;
            }
            return a.second.mtimeMs < b.second.mtimeMs;
        });
        for (const auto &c : std::as_const(candidates)) {
            if (total <= totalLimit) {
                break;
            }
            if (QFile::remove(c.second.path)) {
                total -= c.second.size;
                changed.insert(c.first);
            }
        }
    }
    for (const QFileInfo &di : itemDirs) {
        QDir dir(di.absoluteFilePath());
        if (dir.isEmpty(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
            QDir(logsRoot).rmdir(di.fileName());
        }
    }
    result.total = std::max<qint64>(0, total);
    result.changedItems = QStringList(changed.cbegin(), changed.cend());
    result.changedItems.sort();
    return result;
}
} // namespace

struct LogStore::Private {
    LogStore *q = nullptr;
    Paths paths;
    QString token;
    Limits limits;
    QSet<QString> active;
    bool available = true;
    QString errorText;
    qint64 totalBytes = 0;
    qint64 lastTotalEmitMs = 0;
    bool totalEmitPending = false;
    QHash<QString, qint64> headerLen;

    struct Writer {
        int fd = -1;
        QByteArray queue;
        qint64 sinceCheck = 0;
        bool reopened = false;
        bool dead = false;
        bool closeAfterDrain = false;
        bool flushScheduled = false;
    };
    QHash<QString, Writer> writers;

    QTimer pruneTimer;
    bool pruneRunning = false;
    bool pruneAgain = false;

    ~Private()
    {
        for (const Writer &w : std::as_const(writers)) {
            if (w.fd >= 0) {
                ::close(w.fd);
            }
        }
    }

    QString logsRoot() const
    {
        if (paths.stateBase.isEmpty() || token.isEmpty()) {
            return {};
        }
        return paths.stateDir(token) + QStringLiteral("/logs");
    }

    void setAvailable(bool ok, const QString &error)
    {
        if (available != ok) {
            available = ok;
            Q_EMIT q->availableChanged();
        }
        if (errorText != error) {
            errorText = error;
            Q_EMIT q->errorTextChanged();
        }
    }

    bool ensureLogDir(const QString &dir, QString *error)
    {
        const QString root = logsRoot();
        if (root.isEmpty()) {
            *error = QStringLiteral("no state directory");
            return false;
        }
        if (!(QDir::cleanPath(dir) + QLatin1Char('/')).startsWith(root + QLatin1Char('/')) || QDir::cleanPath(QFileInfo(dir).path()) != root) {
            *error = QStringLiteral("%1: not a log directory of this widget").arg(dir);
            return false;
        }
        return ensurePrivateDir(paths.stateBase, error) && ensurePrivateDir(paths.stateDir(token), error) && ensurePrivateDir(root, error)
            && ensurePrivateDir(dir, error);
    }

    // ---- relay -------------------------------------------------------------------------------

    bool openWriter(const QString &path, Writer &w, bool create)
    {
        const QByteArray p = QFile::encodeName(path);
        int flags = O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW;
        if (create) {
            flags |= O_CREAT | O_EXCL;
        }
        w.fd = ::open(p.constData(), flags, 0600);
        if (w.fd >= 0 && create) {
            ::fchmod(w.fd, 0600);
        }
        return w.fd >= 0;
    }

    /// Opens (or reopens once after the file vanished) the relay fd.
    bool ensureWriter(const QString &path, Writer &w)
    {
        if (w.fd >= 0) {
            struct stat st;
            if (::fstat(w.fd, &st) == 0 && st.st_nlink > 0) {
                return true;
            }
            ::close(w.fd);
            w.fd = -1;
            return reopen(path, w);
        }
        if (openWriter(path, w, false)) {
            return true;
        }
        if (errno == ENOENT || errno == ESTALE) {
            return reopen(path, w);
        }
        stopRelay(path, w, errnoText(errno));
        return false;
    }

    bool reopen(const QString &path, Writer &w)
    {
        if (w.reopened) {
            stopRelay(path, w, QStringLiteral("deleted again"));
            return false;
        }
        w.reopened = true;
        if (openWriter(path, w, true) || openWriter(path, w, false)) {
            return true;
        }
        stopRelay(path, w, errnoText(errno));
        return false;
    }

    void stopRelay(const QString &path, Writer &w, const QString &why)
    {
        qCWarning(SLB_LOG) << "stopped relaying output to" << path << ":" << why;
        w.dead = true;
        w.queue.clear();
        if (w.fd >= 0) {
            ::close(w.fd);
            w.fd = -1;
        }
    }

    void flush(const QString &path)
    {
        auto it = writers.find(path);
        if (it == writers.end()) {
            return;
        }
        Writer &w = *it;
        w.flushScheduled = false;
        if (w.dead) {
            return; // stays in the map, so later output of this run is dropped too
        }
        if (!w.queue.isEmpty()) {
            if (!ensureWriter(path, w)) {
                return;
            }
            const qint64 chunk = std::min<qint64>(w.queue.size(), kMaxWriteChunk);
            ssize_t n = ::write(w.fd, w.queue.constData(), size_t(chunk));
            if (n < 0 && errno != EINTR && errno != EAGAIN) {
                if (errno == ESTALE || errno == ENOENT) {
                    ::close(w.fd);
                    w.fd = -1;
                    if (!reopen(path, w)) {
                        return;
                    }
                } else {
                    stopRelay(path, w, errnoText(errno));
                    return;
                }
                n = 0;
            }
            if (n > 0) {
                w.queue.remove(0, n);
                w.sinceCheck += n;
            }
            if (w.sinceCheck >= kCapCheckEvery) {
                w.sinceCheck = 0;
                q->enforceCap(path);
            }
        }
        if (!w.queue.isEmpty()) {
            scheduleFlush(path, w);
            return;
        }
        if (w.closeAfterDrain) {
            if (w.fd >= 0) {
                ::close(w.fd);
            }
            writers.erase(it);
        }
    }

    void scheduleFlush(const QString &path, Writer &w)
    {
        if (w.flushScheduled) {
            return;
        }
        w.flushScheduled = true;
        QPointer<LogStore> self(q);
        QTimer::singleShot(0, q, [self, path]() {
            if (self) {
                self->d->flush(path);
            }
        });
    }

    // ---- prune -------------------------------------------------------------------------------

    void schedulePrune(int ms)
    {
        const int interval = slbInterval(ms);
        if (pruneTimer.isActive() && pruneTimer.remainingTime() <= interval) {
            return;
        }
        pruneTimer.start(interval);
    }

    void runPrune()
    {
        if (pruneRunning) {
            pruneAgain = true;
            return;
        }
        const QString root = logsRoot();
        if (root.isEmpty()) {
            return;
        }
        pruneRunning = true;
        const int keep = std::max(1, limits.keepRuns);
        const qint64 limit = std::max<qint64>(0, limits.totalBytes);
        const QSet<QString> activeCopy = active;
        auto *watcher = new QFutureWatcher<PruneResult>(q);
        QObject::connect(watcher, &QFutureWatcher<PruneResult>::finished, q, [this, watcher]() {
            const PruneResult r = watcher->result();
            watcher->deleteLater();
            pruneRunning = false;
            setTotal(r.total);
            for (const QString &id : r.changedItems) {
                Q_EMIT q->logsChanged(id);
            }
            if (pruneAgain) {
                pruneAgain = false;
                runPrune();
            }
        });
        watcher->setFuture(QtConcurrent::run(SLB::workerPool(), [root, keep, limit, activeCopy]() {
            return pruneTree(root, keep, limit, activeCopy);
        }));
    }

    void setTotal(qint64 total)
    {
        if (total == totalBytes) {
            return;
        }
        totalBytes = total;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (now - lastTotalEmitMs >= kTotalEmitMs) {
            lastTotalEmitMs = now;
            Q_EMIT q->totalBytesChanged();
            return;
        }
        if (!totalEmitPending) {
            totalEmitPending = true;
            QPointer<LogStore> self(q);
            QTimer::singleShot(slbInterval(int(kTotalEmitMs - (now - lastTotalEmitMs))), q, [self]() {
                if (!self) {
                    return;
                }
                self->d->totalEmitPending = false;
                self->d->lastTotalEmitMs = QDateTime::currentMSecsSinceEpoch();
                Q_EMIT self->totalBytesChanged();
            });
        }
    }
};

LogStore::LogStore(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->pruneTimer.setSingleShot(true);
    connect(&d->pruneTimer, &QTimer::timeout, this, [this]() {
        d->runPrune();
    });
}

LogStore::~LogStore() = default;

bool LogStore::available() const
{
    return d->available;
}

QString LogStore::errorText() const
{
    return d->errorText;
}

qint64 LogStore::totalBytes() const
{
    return d->totalBytes;
}

void LogStore::setPaths(const Paths &paths)
{
    d->paths = paths;
}

void LogStore::setToken(const QString &token)
{
    d->token = token;
    if (token.isEmpty() || d->paths.stateBase.isEmpty()) {
        return;
    }
    // An existing state directory must be ours; it is created on the first log
    const QString dir = d->paths.stateDir(token);
    struct stat st;
    if (::lstat(QFile::encodeName(dir).constData(), &st) == 0) {
        if (!S_ISDIR(st.st_mode) || st.st_uid != ::getuid()) {
            d->setAvailable(false, QStringLiteral("%1: not a private directory").arg(dir));
            return;
        }
        if ((st.st_mode & 0077) != 0) {
            ::chmod(QFile::encodeName(dir).constData(), 0700);
        }
    }
    d->setAvailable(true, QString());
    d->schedulePrune(kStartupPruneMs);
}

void LogStore::setLimits(const Limits &limits)
{
    d->limits = limits;
}

void LogStore::setActivePaths(const QSet<QString> &paths)
{
    d->active = paths;
}

bool LogStore::beginRun(const LaunchPlan &plan, const RunRecord &record, QString *error)
{
    QString err;
    auto fail = [&](const QString &why) {
        err = why;
        if (error) {
            *error = err;
        }
        return false;
    };
    const QString path = plan.logPath;
    if (path.isEmpty()) {
        return fail(QStringLiteral("no log file"));
    }
    if (d->token.isEmpty() && !record.token.isEmpty()) {
        d->token = record.token;
    }
    const QString dir = QFileInfo(path).path();
    if (!d->ensureLogDir(dir, &err)) {
        d->setAvailable(false, err);
        return fail(err);
    }
    if (!logNamePattern().match(QFileInfo(path).fileName()).hasMatch()) {
        return fail(QStringLiteral("%1: not a log file name").arg(path));
    }
    const QByteArray header = sanitizeHeader(plan.logHeader.isEmpty() ? renderHeader(plan, record) : plan.logHeader);
    const QByteArray p = QFile::encodeName(path);
    const int fd = ::open(p.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        const int e = errno;
        if (e != EEXIST) {
            d->setAvailable(false, errnoText(e));
        }
        return fail(errnoText(e));
    }
    ::fchmod(fd, 0600);
    if (!writeAll(fd, header)) {
        const int e = errno;
        ::close(fd);
        ::unlink(p.constData());
        d->setAvailable(false, errnoText(e));
        return fail(errnoText(e));
    }
    ::close(fd);
    d->headerLen.insert(path, header.size());
    d->setAvailable(true, QString());
    QSet<QString> active = d->active;
    active.insert(path);
    retainNewest(dir, std::max(1, d->limits.keepRuns), active);
    Q_EMIT logsChanged(QFileInfo(dir).fileName());
    return true;
}

void LogStore::append(const QString &path, const QByteArray &bytes)
{
    if (path.isEmpty() || bytes.isEmpty()) {
        return;
    }
    Private::Writer &w = d->writers[path];
    if (w.dead) {
        return;
    }
    const bool idle = w.queue.isEmpty() && !w.flushScheduled;
    w.queue.append(bytes);
    if (idle) {
        d->flush(path);
    }
}

void LogStore::appendFooter(const QString &path, const QString &line)
{
    if (path.isEmpty()) {
        return;
    }
    QString footer = escapeControls(line);
    if (!footer.startsWith(QLatin1String("# "))) {
        footer.prepend(QStringLiteral("# "));
    }
    Private::Writer &w = d->writers[path];
    if (w.dead) {
        d->writers.remove(path); // the file was deleted twice: no footer either
        d->schedulePrune(kFinishedPruneMs);
        return;
    }
    // the footer starts on its own line
    bool needNewline = false;
    if (!w.queue.isEmpty()) {
        needNewline = !w.queue.endsWith('\n');
    } else {
        const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            struct stat st;
            if (::fstat(fd, &st) == 0 && st.st_size > 0) {
                needNewline = preadAll(fd, st.st_size - 1, 1) != "\n";
            }
            ::close(fd);
        }
    }
    w.queue.append((needNewline ? QByteArrayLiteral("\n") : QByteArray()) + footer.toUtf8() + '\n');
    w.closeAfterDrain = true;
    // drain now: the footer is the last write of a finished run
    while (d->writers.contains(path) && !d->writers.value(path).queue.isEmpty() && !d->writers.value(path).dead) {
        const qsizetype before = d->writers.value(path).queue.size();
        d->flush(path);
        if (d->writers.contains(path) && d->writers.value(path).queue.size() == before) {
            break; // no progress (error path handled inside flush)
        }
    }
    if (d->writers.contains(path)) {
        Private::Writer done = d->writers.take(path); // the run is over: close the relay fd
        if (done.fd >= 0) {
            ::close(done.fd);
        }
    }
    d->schedulePrune(kFinishedPruneMs);
}

void LogStore::enforceCap(const QString &path)
{
    if (path.isEmpty()) {
        return;
    }
    const qint64 maxBytes = std::max<qint64>(1, d->limits.maxRunBytes);
    const QByteArray p = QFile::encodeName(path);
    struct stat st;
    if (::lstat(p.constData(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= maxBytes) {
        return;
    }
    const int fd = ::open(p.constData(), O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return;
    }
    if (::fstat(fd, &st) != 0 || st.st_size <= maxBytes) {
        ::close(fd);
        return;
    }
    const qint64 size = st.st_size;
    const QByteArray header = headerOf(preadAll(fd, 0, std::min<qint64>(size, 64 * 1024)));
    const qint64 keep = std::clamp<qint64>(d->limits.keepTailBytes, 0, size);
    QByteArray tail = preadAll(fd, size - keep, keep);
    const qsizetype nl = tail.indexOf('\n');
    if (nl >= 0) {
        tail.remove(0, nl + 1);
    }
    const double mib = double(maxBytes) / (1024.0 * 1024.0);
    const QString limitText = std::fmod(mib, 1.0) == 0.0 ? QString::number(qint64(mib)) : QString::number(mib, 'f', 1);
    const QByteArray marker = QStringLiteral("# [… older output removed by Super Launchbox: limit %1 MiB …]\n").arg(limitText).toUtf8();
    if (::ftruncate(fd, 0) != 0) {
        ::close(fd);
        return;
    }
    // O_APPEND: these writes land at the new end, like every other writer's (no NUL holes)
    writeAll(fd, header);
    writeAll(fd, marker);
    writeAll(fd, tail);
    ::close(fd);
    if (!header.isEmpty()) {
        d->headerLen.insert(path, header.size());
    }
}

qint64 LogStore::bodySize(const QString &path) const
{
    const auto it = d->headerLen.constFind(path);
    if (it == d->headerLen.constEnd()) {
        return -1;
    }
    struct stat st;
    if (::stat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return std::max<qint64>(0, qint64(st.st_size) - *it);
}

QString LogStore::lastLines(const QString &path, int maxLines, int maxChars) const
{
    if (maxLines <= 0 || maxChars <= 0) {
        return {};
    }
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return {};
    }
    struct stat st;
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return {};
    }
    const qint64 size = st.st_size;
    const qint64 from = std::max<qint64>(0, size - kLastLinesBytes);
    QByteArray bytes = preadAll(fd, from, size - from);
    ::close(fd);
    if (from > 0) {
        const qsizetype nl = bytes.indexOf('\n');
        bytes = nl >= 0 ? bytes.mid(nl + 1) : QByteArray();
    }
    QStringDecoder decoder(QStringDecoder::Utf8);
    QString text = decoder.decode(bytes);
    text.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    text = stripAnsi(text);
    QStringList lines = text.split(QLatin1Char('\n'));
    // header block at the start (only when the whole file was read)
    if (from == 0) {
        const qsizetype sep = lines.indexOf(kSeparator);
        if (sep >= 0) {
            bool allMeta = true;
            for (qsizetype i = 0; i < sep; ++i) {
                if (!lines.at(i).startsWith(QLatin1String("# "))) {
                    allMeta = false;
                }
            }
            if (allMeta) {
                lines = lines.mid(sep + 1);
            }
        }
    }
    QStringList out;
    for (QString line : std::as_const(lines)) {
        const qsizetype cr = line.lastIndexOf(QLatin1Char('\r'));
        if (cr >= 0) {
            line = line.mid(cr + 1);
        }
        QString clean;
        for (const QChar c : std::as_const(line)) {
            if (c == QLatin1Char('\t') || c.unicode() >= 0x20) {
                clean += c;
            }
        }
        if (isOwnMetaLine(clean)) {
            continue;
        }
        out.append(clean);
    }
    while (!out.isEmpty() && out.constLast().trimmed().isEmpty()) {
        out.removeLast();
    }
    if (out.size() > maxLines) {
        out = out.mid(out.size() - maxLines);
    }
    QString result = out.join(QLatin1Char('\n'));
    if (result.size() > maxChars) {
        result = QStringLiteral("…") + result.right(maxChars - 1);
    }
    return result;
}

void LogStore::prune()
{
    d->pruneTimer.stop();
    d->runPrune();
}

QVariantList LogStore::logFiles(const QString &itemKey) const
{
    QVariantList out;
    const QString root = d->logsRoot();
    const QString itemId = UnitNames::itemId(itemKey);
    if (root.isEmpty() || itemId.isEmpty()) {
        return out;
    }
    const QList<LogFile> files = listLogs(d->paths.logDir(d->token, itemId));
    for (const LogFile &f : files) {
        const QDateTime started = QDateTime::fromString(f.stamp, QStringLiteral("yyyyMMdd-HHmmss"));
        out.append(QVariantMap{
            {QStringLiteral("path"), f.path},
            {QStringLiteral("runId"), f.id},
            {QStringLiteral("startMs"), started.isValid() ? started.toMSecsSinceEpoch() : f.mtimeMs},
            {QStringLiteral("size"), f.size},
            {QStringLiteral("active"), d->active.contains(f.path)},
        });
    }
    return out;
}

void LogStore::clearLogs(const QString &itemKey)
{
    const QString itemId = UnitNames::itemId(itemKey);
    if (d->logsRoot().isEmpty() || itemId.isEmpty()) {
        return;
    }
    const QString dir = d->paths.logDir(d->token, itemId);
    const QList<LogFile> files = listLogs(dir);
    bool deleted = false;
    for (const LogFile &f : files) {
        if (!d->active.contains(f.path) && QFile::remove(f.path)) {
            d->headerLen.remove(f.path);
            deleted = true;
        }
    }
    if (deleted) {
        QDir(d->logsRoot()).rmdir(itemId); // only when empty
        Q_EMIT logsChanged(itemId);
        d->schedulePrune(0);
    }
}

void LogStore::refresh()
{
    prune();
}
}
