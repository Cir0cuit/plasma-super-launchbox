// SPDX-License-Identifier: GPL-2.0-or-later
//
// See logtail.h. Implementation notes:
//
//  * Setting path, journalId, hideMeta or calling refresh() schedules one reload on the next
//    event-loop turn, so QML assigning several properties at creation opens the source once. The
//    constructor does no I/O.
//  * Text goes through one LineSplitter: a stateful UTF-8 decoder, CRLF → LF, a lone CR clears the
//    line (only the text after it stays), ANSI CSI / OSC / two-byte ESC sequences removed even
//    when split across reads, other C0 controls except TAB dropped.
//  * Rows are {text, meta}; the last line without a newline is a live row updated in place.
//    LogStore's own lines are "meta": the header up to "# ----" at the start of the file, the
//    truncation marker, the "output after the widget restart" note and footer lines from a
//    "# ---- " line on. hideMeta filters them at insertion; toggling it reloads.
//  * File source: O_RDONLY|O_CLOEXEC fd, start at max(0, size − 256 KiB) from a line start. While
//    following: QFileSystemWatcher (coalesced 200 ms) plus a 1 s poll; a smaller size or another
//    inode means truncation or replacement → reload + reset(). At most 1 MiB per wake; the rest
//    follows on the next turn. When following stops, the file is read to its end once more: what a
//    program printed just before it ended belongs to the view.
//  * Every row knows the byte offset of its line, so startOffset is always the start of the first row
//    in the buffer, also after the ring buffer dropped rows: loadEarlier() continues exactly there.
//    What it loads comes on top of maxLines (extraRows).
//  * clearView() empties the view for good: the view begins again at the line being written
//    (clearedBefore), and loadEarlier() never goes back beyond that, so "truncated" then only means
//    output that came after the clearing and was dropped by the ring buffer. A restart (another
//    source, hideMeta, refresh()) shows everything again, and so does a file that was cut or
//    replaced (every openFile(): the offset of the clearing means nothing in the new content).
//  * Journal source: async `journalctl --user --no-pager -o cat -n <maxLines>
//    SYSLOG_IDENTIFIER=<id>` (+ -f while following). The process is killed on a source change,
//    a moment after following stops (the last lines may still be on their way) and on destruction
//    (it is reparented away and deletes itself when it has exited, so no destructor waits for it).
//
// Implementation choices: journalctl is found on $PATH (QStandardPaths) rather than
// through ToolProbe, so a viewer never triggers a tool probe; follow defaults to false (read once).

#include "logtail.h"

#include <QFile>
#include <QFileInfo>
#include <QFileSystemWatcher>
#include <QPointer>
#include <QProcess>
#include <QStandardPaths>
#include <QStringDecoder>
#include <QTimer>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "slbglobal.h"
#include "testguard.h"

namespace SLB
{
namespace
{
constexpr qint64 kWindowBytes = 256 * 1024; // the first read and loadEarlier()
constexpr qint64 kMaxReadPerWake = 1024 * 1024;
constexpr int kCoalesceMs = 200;
constexpr int kPollMs = 1000;
constexpr int kJournalDrainMs = 1000; // journalctl lives on this long after following stopped

const QString kSeparator = QStringLiteral("# ----");

/// A completed line and the byte offset of its start (file source).
struct Line {
    QString text;
    qint64 start = 0;
};

/// Stateful text cleaner: bytes in, completed lines out, plus the current partial line.
class LineSplitter
{
public:
    /// `offset`: byte offset of the next bytes fed, which begin a line.
    void reset(qint64 offset = 0)
    {
        m_decoder = QStringDecoder(QStringDecoder::Utf8);
        m_offset = offset;
        m_start = offset;
        m_cur.clear();
        m_pendingCR = false;
        m_esc = Esc::None;
    }

    /// Appends completed lines to `out`.
    void feed(const QByteArray &bytes, QList<Line> *out)
    {
        const QString text = m_decoder.decode(bytes);
        qsizetype afterNewline = 0; // UTF-8 has a 0x0a byte for every '\n' and for nothing else
        for (const QChar c : text) {
            const char16_t u = c.unicode();
            if (u == '\n') {
                afterNewline = bytes.indexOf('\n', afterNewline) + 1;
            }
            switch (m_esc) {
            case Esc::Start:
                if (u == '[') {
                    m_esc = Esc::Csi;
                } else if (u == ']') {
                    m_esc = Esc::Osc;
                } else {
                    m_esc = Esc::None; // two-byte ESC x
                }
                continue;
            case Esc::Csi:
                if (u >= 0x40 && u <= 0x7e) {
                    m_esc = Esc::None;
                }
                continue;
            case Esc::Osc:
                if (u == 0x07) {
                    m_esc = Esc::None;
                } else if (u == 0x1b) {
                    m_esc = Esc::OscEsc;
                }
                continue;
            case Esc::OscEsc:
                m_esc = u == '\\' ? Esc::None : Esc::Osc;
                continue;
            case Esc::None:
                break;
            }
            if (m_pendingCR) {
                m_pendingCR = false;
                if (u == '\n') {
                    complete(out, m_offset + afterNewline);
                    continue;
                }
                m_cur.clear(); // a lone CR: only the text after it stays (progress bars)
            }
            if (u == 0x1b) {
                m_esc = Esc::Start;
            } else if (u == '\r') {
                m_pendingCR = true;
            } else if (u == '\n') {
                complete(out, m_offset + afterNewline);
            } else if (u == '\t' || (u >= 0x20 && u != 0x7f)) {
                m_cur += c;
            }
        }
        m_offset += bytes.size();
    }

    const QString &current() const
    {
        return m_cur;
    }

    /// Byte offset of the start of the current line.
    qint64 currentStart() const
    {
        return m_start;
    }

private:
    void complete(QList<Line> *out, qint64 nextStart)
    {
        out->append(Line{m_cur, m_start});
        m_cur.clear();
        m_start = nextStart;
    }

    enum class Esc { None, Start, Csi, Osc, OscEsc };
    QStringDecoder m_decoder{QStringDecoder::Utf8};
    QString m_cur;
    qint64 m_offset = 0; // of the next bytes
    qint64 m_start = 0; // of the current line
    bool m_pendingCR = false;
    Esc m_esc = Esc::None;
};

/// Classifies LogStore's own "# " lines.
class MetaClassifier
{
public:
    void reset(bool atFileStart)
    {
        m_inHeader = atFileStart;
        m_inFooter = false;
    }

    bool isMeta(const QString &line)
    {
        if (m_inHeader) {
            if (line == kSeparator) {
                m_inHeader = false;
                return true;
            }
            if (line.startsWith(QLatin1String("# "))) {
                return true;
            }
            m_inHeader = false;
        }
        if (line.startsWith(QLatin1String("# [… older output removed by Super Launchbox"))
            || line == QLatin1String("# output after the widget restart was not recorded")) {
            return true;
        }
        if (line.startsWith(QLatin1String("# ---- "))) {
            m_inFooter = true;
            return true;
        }
        if (m_inFooter) {
            if (line.startsWith(QLatin1String("# "))) {
                return true;
            }
            m_inFooter = false;
        }
        return false;
    }

private:
    bool m_inHeader = true;
    bool m_inFooter = false;
};

struct Row {
    QString text;
    bool meta = false;
    qint64 start = 0; // byte offset of the line (file source)
};
}

struct LogTail::Private {
    LogTail *q = nullptr;
    QString path, journalId;
    bool follow = false;
    int maxLines = 5000;
    bool hideMeta = false;
    bool available = false;
    QString errorText;
    bool truncated = false;
    qint64 fileSize = 0;

    QList<Row> rows;
    int extraRows = 0; // room beyond maxLines for what loadEarlier() brought back
    bool liveRow = false; // the last row is the partial line
    LineSplitter splitter;
    MetaClassifier meta;

    // file source
    int fd = -1;
    dev_t dev = 0;
    ino_t ino = 0;
    qint64 offset = 0;
    qint64 startOffset = 0; // of the first row in the buffer: everything before it is not shown
    qint64 clearedBefore = 0; // clearView(): a line start; nothing before it is loaded again
    bool skipToNewline = false;
    QFileSystemWatcher *watcher = nullptr;
    QTimer coalesce;
    QTimer poll;
    bool drainScheduled = false;
    bool restartScheduled = false;

    // journal source
    QPointer<QProcess> proc;
    QByteArray procStderr;

    ~Private()
    {
        stopJournal();
        closeFile();
    }

    void setAvailable(bool on, const QString &error)
    {
        if (available != on) {
            available = on;
            Q_EMIT q->availableChanged();
        }
        if (errorText != error) {
            errorText = error;
            Q_EMIT q->errorTextChanged();
        }
    }

    void setTruncated(bool on)
    {
        if (truncated != on) {
            truncated = on;
            Q_EMIT q->truncatedChanged();
        }
    }

    void setFileSize(qint64 size)
    {
        if (fileSize != size) {
            fileSize = size;
            Q_EMIT q->fileSizeChanged();
        }
    }

    void scheduleRestart()
    {
        if (restartScheduled) {
            return;
        }
        restartScheduled = true;
        QPointer<LogTail> self(q);
        QTimer::singleShot(0, q, [self]() {
            if (self) {
                self->d->restart();
            }
        });
    }

    void closeFile()
    {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
        if (watcher) {
            const QStringList files = watcher->files();
            if (!files.isEmpty()) {
                watcher->removePaths(files);
            }
        }
        coalesce.stop();
        poll.stop();
    }

    void stopJournal()
    {
        if (!proc) {
            return;
        }
        QProcess *p = proc.data();
        proc = nullptr;
        QObject::disconnect(p, nullptr, q, nullptr);
        p->setParent(nullptr);
        if (p->state() == QProcess::NotRunning) {
            p->deleteLater();
            return;
        }
        QObject::connect(p, &QProcess::finished, p, &QObject::deleteLater);
        p->kill();
    }

    void clearRows()
    {
        q->beginResetModel();
        rows.clear();
        extraRows = 0;
        liveRow = false;
        q->endResetModel();
        Q_EMIT q->countChanged();
    }

    void restart()
    {
        restartScheduled = false;
        stopJournal();
        closeFile();
        splitter.reset();
        clearRows();
        setTruncated(false);
        offset = 0;
        startOffset = 0;
        clearedBefore = 0;
        skipToNewline = false;
        if (!path.isEmpty()) {
            meta.reset(true);
            openFile();
        } else if (!journalId.isEmpty()) {
            meta.reset(false);
            startJournal();
        } else {
            setAvailable(false, QString());
            setFileSize(0);
        }
        Q_EMIT q->reset();
    }

    // ---- rows ----------------------------------------------------------------------------------

    /// Completed lines + the current partial line → rows (live row, hideMeta, ring buffer).
    void commit(const QList<Line> &completed)
    {
        QList<Row> fresh;
        int index = 0;
        if (liveRow && !completed.isEmpty()) {
            // the live row's line is complete now
            const QString text = completed.constFirst().text;
            const bool isMeta = meta.isMeta(text);
            liveRow = false;
            const int last = int(rows.size()) - 1;
            if (hideMeta && isMeta) {
                q->beginRemoveRows({}, last, last);
                rows.removeLast();
                q->endRemoveRows();
                Q_EMIT q->countChanged();
            } else {
                rows[last] = Row{text, isMeta, completed.constFirst().start};
                const QModelIndex idx = q->index(last);
                Q_EMIT q->dataChanged(idx, idx);
            }
            index = 1;
        }
        for (; index < completed.size(); ++index) {
            const QString &text = completed.at(index).text;
            const bool isMeta = meta.isMeta(text);
            if (hideMeta && isMeta) {
                continue;
            }
            fresh.append(Row{text, isMeta, completed.at(index).start});
        }
        const QString &partial = splitter.current();
        bool liveChanged = false;
        if (liveRow) {
            const int last = int(rows.size()) - 1;
            if (rows[last].text != partial) {
                rows[last].text = partial;
                liveChanged = true;
                const QModelIndex idx = q->index(last);
                Q_EMIT q->dataChanged(idx, idx);
            }
        } else if (!partial.isEmpty()) {
            fresh.append(Row{partial, false, splitter.currentStart()});
            liveRow = true;
        }
        Q_UNUSED(liveChanged)
        if (!fresh.isEmpty()) {
            const int first = int(rows.size());
            q->beginInsertRows({}, first, first + int(fresh.size()) - 1);
            rows.append(fresh);
            q->endInsertRows();
            Q_EMIT q->countChanged();
            Q_EMIT q->linesAppended(first, first + int(fresh.size()) - 1);
        }
        trimToMax();
    }

    void trimToMax()
    {
        const qsizetype limit = qsizetype(maxLines) + extraRows;
        if (rows.size() <= limit) {
            return;
        }
        const qsizetype block = std::max(1, maxLines / 10);
        const qsizetype over = rows.size() - limit;
        qsizetype remove = ((over + block - 1) / block) * block;
        remove = std::min(remove, rows.size());
        q->beginRemoveRows({}, 0, int(remove) - 1);
        rows.remove(0, remove);
        q->endRemoveRows();
        if (!path.isEmpty()) {
            startOffset = rows.isEmpty() ? splitter.currentStart() : rows.constFirst().start;
        }
        Q_EMIT q->countChanged();
        setTruncated(true);
    }

    // ---- file source ----------------------------------------------------------------------------

    void openFile()
    {
        const QByteArray p = QFile::encodeName(path);
        fd = ::open(p.constData(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            const int err = errno;
            if (err == ENOENT || err == ENOTDIR) {
                setAvailable(false, QStringLiteral("missing"));
            } else if (err == EACCES || err == EPERM) {
                setAvailable(false, QStringLiteral("permission"));
            } else {
                setAvailable(false, QString::fromLocal8Bit(std::strerror(err)));
            }
            setFileSize(0);
            if (follow) {
                poll.start(slbInterval(kPollMs)); // opens the file when it appears
            }
            return;
        }
        struct stat st;
        if (::fstat(fd, &st) != 0) {
            closeFile();
            setAvailable(false, QString::fromLocal8Bit(std::strerror(errno)));
            return;
        }
        dev = st.st_dev;
        ino = st.st_ino;
        startOffset = std::max<qint64>(0, qint64(st.st_size) - kWindowBytes);
        clearedBefore = 0; // an offset in the file as it was: a file cut or replaced since starts anew
        offset = startOffset;
        skipToNewline = startOffset > 0;
        meta.reset(startOffset == 0);
        setTruncated(startOffset > 0);
        setAvailable(true, QString());
        if (follow) {
            if (!watcher) {
                watcher = new QFileSystemWatcher(q);
                QObject::connect(watcher, &QFileSystemWatcher::fileChanged, q, [this](const QString &) {
                    if (!coalesce.isActive()) {
                        coalesce.start();
                    }
                });
            }
            watcher->addPath(path);
            poll.start(slbInterval(kPollMs));
        }
        readMore();
    }

    void wake()
    {
        if (path.isEmpty()) {
            return;
        }
        if (fd < 0) {
            if (follow) {
                openFile();
            }
            return;
        }
        if (watcher && follow && !watcher->files().contains(path)) {
            watcher->addPath(path); // inotify drops replaced files
        }
        readMore();
    }

    void reloadAfterChange()
    {
        // Truncated or replaced → reload from the last 256 KiB
        closeFile();
        splitter.reset();
        clearRows();
        openFile();
        Q_EMIT q->reset();
    }

    void readMore()
    {
        drainScheduled = false;
        if (fd < 0) {
            return;
        }
        struct stat st;
        if (::fstat(fd, &st) != 0) {
            return;
        }
        struct stat cur;
        if (follow) {
            const int r = ::stat(QFile::encodeName(path).constData(), &cur);
            if (r != 0 || cur.st_ino != ino || cur.st_dev != dev) {
                if (r == 0) {
                    reloadAfterChange();
                }
                return;
            }
        }
        const qint64 size = st.st_size;
        setFileSize(size);
        if (size < offset) {
            reloadAfterChange();
            return;
        }
        if (size == offset) {
            return;
        }
        const qint64 readFrom = offset;
        const qint64 want = std::min(size - offset, kMaxReadPerWake);
        QByteArray buf;
        buf.resize(want);
        qint64 got = 0;
        while (got < want) {
            const ssize_t n = ::pread(fd, buf.data() + got, size_t(want - got), off_t(offset + got));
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
        offset += got;
        if (skipToNewline) {
            const qsizetype nl = buf.indexOf('\n');
            if (nl < 0) {
                buf.clear();
                startOffset = offset;
            } else {
                buf.remove(0, nl + 1);
                startOffset = readFrom + nl + 1;
                splitter.reset(startOffset);
                skipToNewline = false;
            }
        }
        if (!buf.isEmpty()) {
            QList<Line> completed;
            splitter.feed(buf, &completed);
            commit(completed);
        }
        if (offset < size && !drainScheduled) {
            drainScheduled = true;
            QPointer<LogTail> self(q);
            QTimer::singleShot(0, q, [self]() {
                if (self) {
                    self->d->readMore();
                }
            });
        }
    }

    // ---- journal source -------------------------------------------------------------------------

    void startJournal()
    {
        const QString program = QStandardPaths::findExecutable(QStringLiteral("journalctl"));
        if (program.isEmpty()) {
            setAvailable(false, QStringLiteral("journalctl"));
            return;
        }
        TestGuard::checkProgram(program);
        QStringList args{QStringLiteral("--user"),
                         QStringLiteral("--no-pager"),
                         QStringLiteral("-o"),
                         QStringLiteral("cat"),
                         QStringLiteral("-n"),
                         QString::number(maxLines),
                         QStringLiteral("SYSLOG_IDENTIFIER=") + journalId};
        if (follow) {
            args.append(QStringLiteral("-f"));
        }
        auto *p = new QProcess(q);
        proc = p;
        procStderr.clear();
        p->setProgram(program);
        p->setArguments(args);
        p->setProcessChannelMode(QProcess::SeparateChannels);
        QObject::connect(p, &QProcess::readyReadStandardOutput, q, [this, p]() {
            QList<Line> completed;
            splitter.feed(p->readAllStandardOutput(), &completed);
            commit(completed);
        });
        QObject::connect(p, &QProcess::readyReadStandardError, q, [this, p]() {
            procStderr.append(p->readAllStandardError());
            if (procStderr.size() > 4096) {
                procStderr = procStderr.right(4096);
            }
        });
        QObject::connect(p, &QProcess::started, q, [this]() {
            setAvailable(true, QString());
        });
        QObject::connect(p, &QProcess::errorOccurred, q, [this, p](QProcess::ProcessError e) {
            if (e == QProcess::FailedToStart && proc == p) {
                setAvailable(false, QStringLiteral("journalctl"));
            }
        });
        QObject::connect(p, &QProcess::finished, q, [this, p](int exitCode, QProcess::ExitStatus status) {
            if (proc != p) {
                return;
            }
            QList<Line> completed;
            splitter.feed(p->readAllStandardOutput(), &completed);
            commit(completed);
            const QString err = QString::fromLocal8Bit(procStderr).trimmed();
            if ((exitCode != 0 || status != QProcess::NormalExit) && !err.isEmpty()) {
                setAvailable(false, err);
            }
            proc = nullptr;
            p->deleteLater();
        });
        p->start(QIODevice::ReadOnly);
    }
};

LogTail::LogTail(QObject *parent)
    : QAbstractListModel(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->coalesce.setSingleShot(true);
    d->coalesce.setInterval(slbInterval(kCoalesceMs));
    connect(&d->coalesce, &QTimer::timeout, this, [this]() {
        d->wake();
    });
    connect(&d->poll, &QTimer::timeout, this, [this]() {
        d->wake();
    });
}

LogTail::~LogTail() = default;

int LogTail::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : int(d->rows.size());
}

QVariant LogTail::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= d->rows.size()) {
        return {};
    }
    const Row &row = d->rows.at(index.row());
    switch (role) {
    case Qt::DisplayRole:
    case LineRole:
        return row.text;
    case MetaRole:
        return row.meta;
    default:
        return {};
    }
}

QHash<int, QByteArray> LogTail::roleNames() const
{
    return {{LineRole, "line"}, {MetaRole, "meta"}};
}

QString LogTail::path() const
{
    return d->path;
}

void LogTail::setPath(const QString &path)
{
    if (d->path == path) {
        return;
    }
    d->path = path;
    Q_EMIT pathChanged();
    d->scheduleRestart();
}

QString LogTail::journalId() const
{
    return d->journalId;
}

void LogTail::setJournalId(const QString &journalId)
{
    if (d->journalId == journalId) {
        return;
    }
    d->journalId = journalId;
    Q_EMIT journalIdChanged();
    if (d->path.isEmpty()) {
        d->scheduleRestart();
    }
}

bool LogTail::follow() const
{
    return d->follow;
}

void LogTail::setFollow(bool follow)
{
    if (d->follow == follow) {
        return;
    }
    d->follow = follow;
    Q_EMIT followChanged();
    if (d->restartScheduled) {
        return;
    }
    if (!d->path.isEmpty()) {
        if (follow) {
            if (d->fd < 0) {
                d->wake();
            } else {
                if (!d->watcher) {
                    d->watcher = new QFileSystemWatcher(this);
                    connect(d->watcher, &QFileSystemWatcher::fileChanged, this, [this](const QString &) {
                        if (!d->coalesce.isActive()) {
                            d->coalesce.start();
                        }
                    });
                }
                d->watcher->addPath(d->path);
                d->wake();
            }
            d->poll.start(slbInterval(kPollMs));
        } else {
            d->coalesce.stop();
            d->poll.stop();
            if (d->watcher && !d->watcher->files().isEmpty()) {
                d->watcher->removePaths(d->watcher->files());
            }
            d->readMore(); // what came since the last wake
        }
    } else if (!d->journalId.isEmpty()) {
        if (follow) {
            d->scheduleRestart();
        } else {
            // after a moment for the lines that are still on their way
            QTimer::singleShot(slbInterval(kJournalDrainMs), this, [this, p = d->proc]() {
                if (p && d->proc == p && !d->follow) {
                    d->stopJournal();
                }
            });
        }
    }
}

int LogTail::maxLines() const
{
    return d->maxLines;
}

void LogTail::setMaxLines(int maxLines)
{
    const int clamped = std::clamp(maxLines, 100, 100000);
    if (d->maxLines == clamped) {
        return;
    }
    d->maxLines = clamped;
    Q_EMIT maxLinesChanged();
    d->trimToMax();
}

bool LogTail::hideMeta() const
{
    return d->hideMeta;
}

void LogTail::setHideMeta(bool hideMeta)
{
    if (d->hideMeta == hideMeta) {
        return;
    }
    d->hideMeta = hideMeta;
    Q_EMIT hideMetaChanged();
    d->scheduleRestart();
}

bool LogTail::available() const
{
    return d->available;
}

QString LogTail::errorText() const
{
    return d->errorText;
}

bool LogTail::truncated() const
{
    return d->truncated;
}

qint64 LogTail::fileSize() const
{
    return d->fileSize;
}

QString LogTail::allText() const
{
    QStringList lines;
    lines.reserve(d->rows.size());
    for (const Row &row : std::as_const(d->rows)) {
        lines.append(row.text);
    }
    return lines.join(QLatin1Char('\n'));
}

void LogTail::loadEarlier()
{
    if (d->path.isEmpty() || d->fd < 0 || d->startOffset <= d->clearedBefore) {
        return;
    }
    const qint64 newStart = std::max<qint64>(d->clearedBefore, d->startOffset - kWindowBytes);
    QByteArray buf;
    buf.resize(d->startOffset - newStart);
    const ssize_t n = ::pread(d->fd, buf.data(), size_t(buf.size()), off_t(newStart));
    if (n <= 0) {
        return;
    }
    buf.truncate(n);
    qint64 realStart = newStart;
    if (newStart > d->clearedBefore) { // somewhere in a line (0 and clearedBefore are line starts)
        const qsizetype nl = buf.indexOf('\n');
        if (nl < 0) {
            return;
        }
        buf.remove(0, nl + 1);
        realStart = newStart + nl + 1;
    }
    LineSplitter splitter;
    splitter.reset(realStart);
    QList<Line> lines;
    splitter.feed(buf, &lines);
    if (!splitter.current().isEmpty()) {
        lines.append(Line{splitter.current(), splitter.currentStart()});
    }
    MetaClassifier classifier;
    classifier.reset(realStart == 0);
    QList<Row> earlier;
    for (const Line &line : std::as_const(lines)) {
        const bool isMeta = classifier.isMeta(line.text);
        if (d->hideMeta && isMeta) {
            continue;
        }
        earlier.append(Row{line.text, isMeta, line.start});
    }
    d->startOffset = realStart;
    if (!earlier.isEmpty()) {
        d->extraRows += int(earlier.size()); // the ring buffer must not drop them at once
        beginInsertRows({}, 0, int(earlier.size()) - 1);
        d->rows = earlier + d->rows;
        endInsertRows();
        Q_EMIT countChanged();
    }
    d->setTruncated(realStart > d->clearedBefore);
}

void LogTail::clearView()
{
    d->clearRows(); // the partial line (if any) reappears as a live row with its next bytes
    if (d->fd >= 0 && !d->skipToNewline) {
        // The view begins again here. What was cleared is not earlier output to load: Load
        // Earlier is offered again only for lines that come from now on and are dropped.
        d->startOffset = d->splitter.currentStart();
        d->clearedBefore = d->startOffset;
        d->setTruncated(false);
    }
}

void LogTail::refresh()
{
    d->scheduleRestart();
}
}
