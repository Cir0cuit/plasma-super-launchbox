// SPDX-License-Identifier: GPL-2.0-or-later
//
// See history.h. HistoryStore keeps the run history of one widget instance (history.jsonl) and the
// per-item statistics (stats.json); HistoryModel is the filtered, newest-first view for QML.
//
// Implementation notes:
//  * Appends are one write() of the whole line on an O_APPEND|O_NOFOLLOW descriptor;
//    the state directory chain is created 0700, a symlinked or foreign token directory makes the
//    store run without a file, a wider mode is tightened.
//  * Loading and every rewrite (compaction, clear) run in SLB::workerPool(). Appends that
//    arrive while a load runs are queued and applied after it; appends that arrive while a rewrite
//    runs are handed to the rewrite job, which writes them after its rename (shared, locked state),
//    so no line is lost even when the store is destroyed meanwhile. Rewrites never overlap: a second
//    request waits for the first and then rewrites from memory.
//  * Choices made here: a file larger than 64 MiB is read from its last 64 MiB (the
//    newest records); a stats.json older than the history is caught up from records that started
//    after the key's lastStartMs; records with outcome "cancelled" count nowhere, including
//    lastStartMs/lastOutcome; avgDurationMs is the average of the last 20 success-class records with
//    a duration (itemtypes.h), -1 when there is none; while history is disabled (setEnabled(false))
//    append() also keeps nothing in memory.
//  * Test builds (SLB_TESTING) read $SLB_TEST_NOW_MS as the clock of the usage score (tst_history
//    "usage score with a fixed clock").

#include "history.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMutex>
#include <QMutexLocker>
#include <QPointer>
#include <QSet>
#include <QTimer>
#include <QtConcurrent>

#include <KLocalizedString>

#include <algorithm>
#include <functional>
#include <utility>
#include <cerrno>
#include <cmath>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "jsonutil.h"
#include "runtracker.h"
#include "slbglobal.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
constexpr qint64 kMaxLoadBytes = 64LL * 1024 * 1024;
constexpr qsizetype kMaxLineBytes = 64 * 1024; // including the '\n'
constexpr int kStatsDebounceMs = 5000;
constexpr qint64 kUsageCacheMs = 60000; // recomputed at most every 60 s
constexpr double kHalfLifeDays = 30.0;
constexpr double kDayMs = 86400000.0;
constexpr int kAvgWindow = 20; // itemtypes.h: avg over the last 20 success-class runs
constexpr int kDefaultMaxRecords = 5000; // main.xml historyMaxRecords

qint64 nowMs()
{
#if defined(SLB_TESTING)
    bool ok = false;
    const qint64 fixed = qEnvironmentVariable("SLB_TEST_NOW_MS").toLongLong(&ok);
    if (ok && fixed > 0) {
        return fixed;
    }
#endif
    return QDateTime::currentMSecsSinceEpoch();
}

QString idOf(const QString &runId, const QString &parentRunId)
{
    return runId + QChar(0x1f) + parentRunId;
}

/// Create `dir` 0700 (its parent must exist), refuse a symlink, a non-directory or a foreign
/// owner, tighten a wider mode. Returns false with a reason when the directory cannot be used.
bool ensurePrivateDir(const QString &dir, QString *why)
{
    const QByteArray path = QFile::encodeName(dir);
    struct stat st;
    if (::lstat(path.constData(), &st) != 0) {
        if (errno != ENOENT) {
            *why = QString::fromLocal8Bit(strerror(errno));
            return false;
        }
        if (::mkdir(path.constData(), 0700) != 0 && errno != EEXIST) {
            *why = QString::fromLocal8Bit(strerror(errno));
            return false;
        }
        if (::lstat(path.constData(), &st) != 0) {
            *why = QString::fromLocal8Bit(strerror(errno));
            return false;
        }
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        *why = u"not a directory"_s;
        return false;
    }
    if (st.st_uid != ::getuid()) {
        *why = u"owned by another user"_s;
        return false;
    }
    if ((st.st_mode & 077) != 0 && ::chmod(path.constData(), 0700) != 0) {
        *why = QString::fromLocal8Bit(strerror(errno));
        return false;
    }
    return true;
}

/// One write() of the whole line on an O_APPEND descriptor; never follows a symlink.
bool appendLine(const QString &file, const QByteArray &line)
{
    const int fd = ::open(QFile::encodeName(file).constData(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (::fstat(fd, &st) == 0 && (st.st_mode & 077) != 0) {
        ::fchmod(fd, 0600);
    }
    ssize_t written;
    do {
        written = ::write(fd, line.constData(), size_t(line.size()));
    } while (written < 0 && errno == EINTR);
    ::close(fd);
    return written == line.size();
}

QString str(const QJsonObject &o, const QString &key)
{
    return o.value(key).toString();
}

QStringList strList(const QJsonValue &v)
{
    QStringList out;
    const QJsonArray array = v.toArray();
    out.reserve(array.size());
    for (const QJsonValue &item : array) {
        out.append(item.toString());
    }
    return out;
}

qint64 int64(const QJsonObject &o, const QString &key, qint64 fallback)
{
    const QJsonValue v = o.value(key);
    if (v.isDouble()) {
        return qint64(v.toDouble());
    }
    if (v.isString()) { // tolerated: decimal strings
        bool ok = false;
        const qint64 n = v.toString().toLongLong(&ok);
        return ok ? n : fallback;
    }
    return fallback;
}

const QStringList &knownKeys()
{
    static const QStringList keys = {
        u"v"_s,        u"runId"_s,      u"parentRunId"_s, u"key"_s,     u"itemId"_s,  u"name"_s,      u"itemKind"_s,      u"mode"_s,
        u"method"_s,   u"source"_s,     u"root"_s,        u"reattached"_s, u"startMs"_s, u"endMs"_s,    u"durationMs"_s,    u"outcome"_s,
        u"exitCode"_s, u"signal"_s,     u"detail"_s,      u"batchId"_s, u"chainId"_s, u"argv"_s,      u"extraArgs"_s,     u"logPath"_s,
        u"journalId"_s, u"argvTruncated"_s, u"desktopAction"_s,
    };
    return keys;
}

/// Compact JSON with "v":1 first (QJsonObject sorts its keys, so "v" is moved in front by hand).
QByteArray lineText(QJsonObject o)
{
    o.remove(u"v"_s);
    const QByteArray rest = QJsonDocument(o).toJson(QJsonDocument::Compact);
    QByteArray line = "{\"v\":1";
    if (rest.size() > 2) {
        line += ',';
        line += rest.mid(1);
    } else {
        line += '}';
    }
    line += '\n';
    return line;
}

/// One line ≤ 64 KiB; argv is cut from the end first ("argvTruncated":true), then the
/// prompted arguments, the detail text and unknown keys, so the bound always holds.
QByteArray serialize(HistoryRecord &rec, bool storeArgs)
{
    if (!storeArgs) {
        rec.argv.clear();
        rec.extraArgs.clear();
    }
    auto build = [&rec, storeArgs]() {
        QJsonObject o = rec.toJson();
        if (!storeArgs) {
            o.remove(u"argv"_s);
            o.remove(u"extraArgs"_s);
        }
        return lineText(o);
    };
    QByteArray line = build();
    while (line.size() > kMaxLineBytes && !rec.argv.isEmpty()) {
        qsizetype excess = line.size() - kMaxLineBytes;
        rec.argvTruncated = true;
        while (excess > 0 && !rec.argv.isEmpty()) {
            excess -= rec.argv.constLast().toUtf8().size() + 3;
            rec.argv.removeLast();
        }
        line = build();
    }
    if (line.size() > kMaxLineBytes) {
        rec.extraArgs.clear();
        line = build();
    }
    if (line.size() > kMaxLineBytes) {
        rec.detail.truncate(1000);
        rec.unknown = {};
        line = build();
    }
    if (line.size() > kMaxLineBytes) { // only absurd ids/paths are left; keep the record identifiable
        rec.name.truncate(200);
        rec.logPath.clear();
        rec.key.truncate(4096);
        line = build();
    }
    return line;
}

QJsonObject statsToJson(const ItemStats &s)
{
    QJsonObject o;
    o.insert(u"count"_s, s.count);
    o.insert(u"successCount"_s, s.successCount);
    o.insert(u"failureCount"_s, s.failureCount);
    o.insert(u"firstStartMs"_s, double(s.firstStartMs));
    o.insert(u"lastStartMs"_s, double(s.lastStartMs));
    o.insert(u"lastEndMs"_s, double(s.lastEndMs));
    o.insert(u"lastDurationMs"_s, double(s.lastDurationMs));
    o.insert(u"avgDurationMs"_s, double(s.avgDurationMs));
    o.insert(u"totalDurationMs"_s, double(s.totalDurationMs));
    o.insert(u"lastOutcome"_s, s.lastOutcome);
    o.insert(u"lastRunId"_s, s.lastRunId);
    o.insert(u"lastExitCode"_s, s.lastExitCode);
    o.insert(u"usageScore"_s, s.usageScore);
    o.insert(u"lastLogPath"_s, s.lastLogPath);
    return o;
}

ItemStats statsFromJson(const QJsonObject &o)
{
    ItemStats s;
    s.count = o.value(u"count"_s).toInt();
    s.successCount = o.value(u"successCount"_s).toInt();
    s.failureCount = o.value(u"failureCount"_s).toInt();
    s.firstStartMs = int64(o, u"firstStartMs"_s, 0);
    s.lastStartMs = int64(o, u"lastStartMs"_s, 0);
    s.lastEndMs = int64(o, u"lastEndMs"_s, 0);
    s.lastDurationMs = int64(o, u"lastDurationMs"_s, -1);
    s.avgDurationMs = int64(o, u"avgDurationMs"_s, -1);
    s.totalDurationMs = int64(o, u"totalDurationMs"_s, 0);
    s.lastOutcome = str(o, u"lastOutcome"_s);
    s.lastRunId = str(o, u"lastRunId"_s);
    s.lastExitCode = o.value(u"lastExitCode"_s).toInt(-1);
    s.usageScore = o.value(u"usageScore"_s).toDouble();
    s.lastLogPath = str(o, u"lastLogPath"_s);
    return s;
}

QVariantMap statsToMap(const ItemStats &s)
{
    return statsToJson(s).toVariantMap();
}

/// Adds one record to a key's aggregate. "cancelled" counts nowhere.
void foldRecord(ItemStats &s, const HistoryRecord &rec)
{
    if (rec.outcome == QLatin1String("cancelled")) {
        return;
    }
    ++s.count;
    const QString cls = Outcome::classOf(rec.outcome);
    if (cls == QLatin1String("success")) {
        ++s.successCount;
    } else if (cls == QLatin1String("failure")) {
        ++s.failureCount;
    }
    if (s.firstStartMs == 0 || (rec.startMs > 0 && rec.startMs < s.firstStartMs)) {
        s.firstStartMs = rec.startMs;
    }
    if (rec.durationMs >= 0) {
        s.totalDurationMs += rec.durationMs;
    }
    if (s.count == 1 || rec.startMs >= s.lastStartMs) {
        s.lastStartMs = rec.startMs;
        s.lastEndMs = rec.endMs;
        s.lastDurationMs = rec.durationMs;
        s.lastOutcome = rec.outcome;
        s.lastRunId = rec.runId;
        s.lastExitCode = rec.exitCode;
        s.lastLogPath = rec.logPath;
    }
}

bool countsForUsage(const QString &outcome)
{
    return outcome != QLatin1String("cancelled") && outcome != QLatin1String("denied") && outcome != QLatin1String("refused");
}

struct LoadResult {
    QList<HistoryRecord> records;
    int damaged = 0;
    bool statsValid = false;
    QHash<QString, ItemStats> stats;
};

LoadResult loadFiles(const QString &historyPath, const QString &statsPath)
{
    LoadResult result;
    QFile file(historyPath);
    if (file.open(QIODevice::ReadOnly)) {
        QByteArray data;
        const qint64 size = file.size();
        if (size > kMaxLoadBytes) {
            file.seek(size - kMaxLoadBytes);
            data = file.read(kMaxLoadBytes);
            const qsizetype nl = data.indexOf('\n');
            data = nl < 0 ? QByteArray() : data.mid(nl + 1); // drop the partial first line
        } else {
            data = file.read(kMaxLoadBytes);
        }
        QSet<QString> seen;
        qsizetype pos = 0;
        while (pos < data.size()) {
            qsizetype end = data.indexOf('\n', pos);
            if (end < 0) {
                end = data.size();
            }
            const QByteArray line = data.mid(pos, end - pos).trimmed();
            pos = end + 1;
            if (line.isEmpty()) {
                continue;
            }
            QJsonParseError error;
            const QJsonDocument doc = QJsonDocument::fromJson(line, &error);
            std::optional<HistoryRecord> rec;
            if (error.error == QJsonParseError::NoError && doc.isObject()) {
                rec = HistoryRecord::fromJson(doc.object());
            }
            if (!rec) {
                ++result.damaged;
                continue;
            }
            const QString id = idOf(rec->runId, rec->parentRunId);
            if (seen.contains(id)) {
                continue; // the first record of a pair wins
            }
            seen.insert(id);
            result.records.append(std::move(*rec));
        }
        std::stable_sort(result.records.begin(), result.records.end(), [](const HistoryRecord &a, const HistoryRecord &b) {
            return a.startMs < b.startMs;
        });
    }
    if (const auto doc = readJsonFile(statsPath, 16 * 1024 * 1024); doc && doc->isObject()) {
        const QJsonObject root = doc->object();
        if (root.value(u"v"_s).toInt() == 1 && root.value(u"items"_s).isObject()) {
            const QJsonObject items = root.value(u"items"_s).toObject();
            for (auto it = items.begin(); it != items.end(); ++it) {
                if (it.value().isObject()) {
                    result.stats.insert(it.key(), statsFromJson(it.value().toObject()));
                }
            }
            result.statsValid = true;
        }
    }
    return result;
}

/// Shared between the GUI thread and one rewrite job: lines appended while the job runs are
/// written by the job after its rename.
struct RewriteState {
    QMutex mutex;
    bool done = false;
    QList<QByteArray> late;
};

/// Serialises stats.json writes from workers and the destructor: an older snapshot never
/// overwrites a newer one.
struct StatsWriter {
    QMutex mutex;
    quint64 written = 0;
    void write(const QString &path, const QByteArray &data, quint64 seq)
    {
        QMutexLocker lock(&mutex);
        if (seq <= written) {
            return;
        }
        if (writeFileAtomic(path, data, 0600)) {
            written = seq;
        }
    }
};
}

// ---------------------------------------------------------------------------
// HistoryRecord
// ---------------------------------------------------------------------------

HistoryRecord HistoryRecord::fromRun(const RunRecord &rec, const QString &outcome, int exitCode, int signal, const QString &detail, qint64 endMs,
                                     bool reattached)
{
    HistoryRecord h;
    h.runId = rec.runId;
    h.parentRunId = rec.parentRunId;
    h.key = rec.itemKey;
    h.itemId = rec.itemId;
    h.name = rec.itemName;
    h.itemKind = rec.itemKind;
    h.mode = rec.mode;
    h.method = rec.method;
    h.source = rec.source;
    h.root = rec.root;
    h.reattached = reattached;
    h.startMs = rec.startMs;
    h.endMs = endMs;
    h.durationMs = (rec.startMs > 0 && endMs >= rec.startMs) ? endMs - rec.startMs : -1;
    h.outcome = outcome;
    h.exitCode = exitCode;
    h.signal = signal;
    h.detail = detail;
    h.batchId = rec.batchId;
    h.chainId = rec.chainId;
    h.argv = rec.displayArgv;
    h.extraArgs = rec.extraArgs;
    h.desktopAction = rec.desktopAction;
    h.logPath = rec.logPath;
    h.journalId = rec.journalIdentifier;
    return h;
}

QJsonObject HistoryRecord::toJson() const
{
    QJsonObject o = unknown;
    o.insert(u"v"_s, 1);
    o.insert(u"runId"_s, runId);
    o.insert(u"parentRunId"_s, parentRunId);
    o.insert(u"key"_s, key);
    o.insert(u"itemId"_s, itemId);
    o.insert(u"name"_s, name);
    o.insert(u"itemKind"_s, itemKind);
    o.insert(u"mode"_s, mode);
    o.insert(u"method"_s, method);
    o.insert(u"source"_s, source);
    o.insert(u"root"_s, root);
    o.insert(u"reattached"_s, reattached);
    o.insert(u"startMs"_s, double(startMs));
    o.insert(u"endMs"_s, double(endMs));
    o.insert(u"durationMs"_s, double(durationMs));
    o.insert(u"outcome"_s, outcome);
    o.insert(u"exitCode"_s, exitCode);
    o.insert(u"signal"_s, signal);
    o.insert(u"detail"_s, detail);
    o.insert(u"batchId"_s, batchId);
    o.insert(u"chainId"_s, chainId);
    o.insert(u"argv"_s, QJsonArray::fromStringList(argv));
    o.insert(u"extraArgs"_s, QJsonArray::fromStringList(extraArgs));
    o.insert(u"logPath"_s, logPath);
    o.insert(u"journalId"_s, journalId);
    if (!desktopAction.isEmpty()) {
        o.insert(u"desktopAction"_s, desktopAction);
    }
    if (argvTruncated) {
        o.insert(u"argvTruncated"_s, true);
    } else {
        o.remove(u"argvTruncated"_s);
    }
    return o;
}

std::optional<HistoryRecord> HistoryRecord::fromJson(const QJsonObject &o)
{
    const QJsonValue v = o.value(u"v"_s);
    if (!v.isDouble() || v.toDouble() != 1.0) {
        return std::nullopt; // missing, damaged or newer (v > 1 is skipped)
    }
    const QJsonValue runId = o.value(u"runId"_s);
    if (!runId.isString() || runId.toString().isEmpty()) {
        return std::nullopt;
    }
    HistoryRecord h;
    h.runId = runId.toString();
    h.parentRunId = str(o, u"parentRunId"_s);
    h.key = str(o, u"key"_s);
    h.itemId = str(o, u"itemId"_s);
    h.name = str(o, u"name"_s);
    h.itemKind = str(o, u"itemKind"_s);
    h.mode = str(o, u"mode"_s);
    h.method = str(o, u"method"_s);
    h.source = str(o, u"source"_s);
    h.root = o.value(u"root"_s).toBool();
    h.reattached = o.value(u"reattached"_s).toBool();
    h.startMs = int64(o, u"startMs"_s, 0);
    h.endMs = int64(o, u"endMs"_s, 0);
    h.durationMs = int64(o, u"durationMs"_s, -1);
    h.outcome = str(o, u"outcome"_s);
    h.exitCode = o.value(u"exitCode"_s).toInt(-1);
    h.signal = o.value(u"signal"_s).toInt(0);
    h.detail = str(o, u"detail"_s);
    h.batchId = str(o, u"batchId"_s);
    h.chainId = str(o, u"chainId"_s);
    h.argv = strList(o.value(u"argv"_s));
    h.extraArgs = strList(o.value(u"extraArgs"_s));
    h.desktopAction = str(o, u"desktopAction"_s);
    h.logPath = str(o, u"logPath"_s);
    h.journalId = str(o, u"journalId"_s);
    h.argvTruncated = o.value(u"argvTruncated"_s).toBool();
    for (auto it = o.begin(); it != o.end(); ++it) {
        if (!knownKeys().contains(it.key())) {
            h.unknown.insert(it.key(), it.value());
        }
    }
    return h;
}

// ---------------------------------------------------------------------------
// HistoryStore
// ---------------------------------------------------------------------------

struct HistoryStore::Private {
    HistoryStore *q = nullptr;
    Paths paths;
    bool pathsSet = false;
    QString token;
    int maxRecords = kDefaultMaxRecords;
    bool enabled = true;
    bool storeArgs = true;

    bool available = false;
    bool loading = false;
    quint64 generation = 0;
    bool stateUsable = false; // the token directory is private
    QString errorText;

    QList<HistoryRecord> records; // oldest first (by startMs)
    QSet<QString> ids; // idOf() of every record
    QHash<QString, ItemStats> agg; // aggregates, persisted in stats.json
    QList<std::function<void()>> pendingOps; // operations that arrived while loading

    // index key → record positions (lazily rebuilt)
    mutable QHash<QString, QList<int>> index;
    mutable bool indexDirty = true;

    // usage score cache
    mutable QHash<QString, double> usage;
    mutable qint64 usageComputedMs = 0;
    mutable bool usageDirty = true;

    // rewrites (compaction, clear)
    std::shared_ptr<RewriteState> rewrite;
    bool rewriteAgain = false;

    // stats.json
    QTimer statsTimer;
    bool statsDirty = false;
    quint64 statsSeq = 0;
    std::shared_ptr<StatsWriter> statsWriter = std::make_shared<StatsWriter>();

    QString historyPath() const
    {
        return paths.historyFile(token);
    }
    QString statsPath() const
    {
        return paths.statsFile(token);
    }
    bool hasTarget() const
    {
        return pathsSet && !token.isEmpty();
    }

    void setError(const QString &text)
    {
        if (errorText != text) {
            errorText = text;
            Q_EMIT q->errorTextChanged();
        }
    }

    bool prepareDirs()
    {
        if (!hasTarget() || paths.stateBase.isEmpty()) {
            return false;
        }
        QDir().mkpath(QFileInfo(paths.stateBase).absolutePath());
        QString why;
        if (!ensurePrivateDir(paths.stateBase, &why) || !ensurePrivateDir(paths.stateDir(token), &why)) {
            stateUsable = false;
            setError(i18n("Run history is unavailable: %1 cannot be used (%2).", paths.stateDir(token), why));
            return false;
        }
        stateUsable = true;
        return true;
    }

    void rebuildIndex() const
    {
        index.clear();
        for (int i = 0; i < records.size(); ++i) {
            index[records.at(i).key].append(i);
        }
        indexDirty = false;
    }

    const QList<int> &positions(const QString &key) const
    {
        if (indexDirty) {
            rebuildIndex();
        }
        static const QList<int> none;
        const auto it = index.constFind(key);
        return it == index.constEnd() ? none : it.value();
    }

    void computeUsage() const
    {
        const qint64 now = nowMs();
        if (!usageDirty && now - usageComputedMs < kUsageCacheMs && now >= usageComputedMs) {
            return;
        }
        usage.clear();
        for (const HistoryRecord &rec : records) {
            if (!countsForUsage(rec.outcome)) {
                continue;
            }
            const double ageDays = std::max<double>(0.0, double(now - rec.startMs) / kDayMs);
            usage[rec.key] += std::pow(0.5, ageDays / kHalfLifeDays);
        }
        usageComputedMs = now;
        usageDirty = false;
    }

    void insertRecord(const HistoryRecord &rec)
    {
        ids.insert(idOf(rec.runId, rec.parentRunId));
        if (records.isEmpty() || records.constLast().startMs <= rec.startMs) {
            records.append(rec);
            if (!indexDirty) {
                index[rec.key].append(int(records.size() - 1));
            }
        } else {
            const auto pos = std::upper_bound(records.begin(), records.end(), rec.startMs, [](qint64 ms, const HistoryRecord &r) {
                return ms < r.startMs;
            });
            records.insert(pos, rec);
            indexDirty = true;
        }
        usageDirty = true;
    }

    QByteArray serializeAll(const QList<HistoryRecord> &list) const
    {
        QByteArray data;
        for (HistoryRecord rec : list) {
            data += serialize(rec, true); // in-memory records already lack args when storeArgs was off
        }
        return data;
    }

    /// Writes the current in-memory records atomically. Appends during the job go to its late list.
    void startRewrite()
    {
        if (!hasTarget() || !stateUsable) {
            return;
        }
        if (rewrite) {
            rewriteAgain = true;
            return;
        }
        auto state = std::make_shared<RewriteState>();
        rewrite = state;
        const QString path = historyPath();
        const QByteArray data = serializeAll(records);
        QPointer<HistoryStore> guard(q);
        const quint64 gen = generation;
        (void)QtConcurrent::run(SLB::workerPool(), [path, data, state, guard, gen]() {
            const bool ok = writeFileAtomic(path, data, 0600);
            {
                QMutexLocker lock(&state->mutex);
                for (const QByteArray &line : std::as_const(state->late)) {
                    appendLine(path, line);
                }
                state->late.clear();
                state->done = true;
            }
            if (!ok) {
                qCWarning(SLB_LOG) << "HistoryStore: could not rewrite" << path;
            }
            QMetaObject::invokeMethod(
                QCoreApplication::instance(),
                [guard, state, gen]() {
                    if (!guard) {
                        return;
                    }
                    Private *d = guard->d.get();
                    if (d->rewrite == state) {
                        d->rewrite.reset();
                    }
                    if (d->rewriteAgain && d->generation == gen) {
                        d->rewriteAgain = false;
                        d->startRewrite();
                    }
                },
                Qt::QueuedConnection);
        });
    }

    void writeLine(const QByteArray &line)
    {
        if (!stateUsable) {
            return;
        }
        if (rewrite) {
            QMutexLocker lock(&rewrite->mutex);
            if (!rewrite->done) {
                rewrite->late.append(line);
                return;
            }
        }
        if (!appendLine(historyPath(), line)) {
            qCWarning(SLB_LOG) << "HistoryStore: could not append to" << historyPath();
        }
    }

    void maybeCompact()
    {
        const int limit = std::max(1, maxRecords);
        if (records.size() <= qsizetype(double(limit) * 1.2)) {
            return;
        }
        const qsizetype drop = records.size() - limit;
        for (qsizetype i = 0; i < drop; ++i) {
            ids.remove(idOf(records.at(i).runId, records.at(i).parentRunId));
        }
        records.remove(0, drop);
        indexDirty = true;
        usageDirty = true;
        startRewrite();
        Q_EMIT q->recordsChanged();
    }

    QByteArray statsData() const
    {
        QJsonObject items;
        for (auto it = agg.constBegin(); it != agg.constEnd(); ++it) {
            ItemStats s = it.value();
            s.usageScore = usage.value(it.key(), 0.0);
            items.insert(it.key(), statsToJson(s));
        }
        QJsonObject root;
        root.insert(u"v"_s, 1);
        root.insert(u"items"_s, items);
        return QJsonDocument(root).toJson(QJsonDocument::Compact);
    }

    void markStatsDirty()
    {
        statsDirty = true;
        if (!statsTimer.isActive()) {
            statsTimer.start(slbInterval(kStatsDebounceMs));
        }
    }

    void saveStats(bool synchronous)
    {
        statsTimer.stop();
        if (!statsDirty || !hasTarget() || !stateUsable) {
            return;
        }
        statsDirty = false;
        computeUsage();
        const QByteArray data = statsData();
        const QString path = statsPath();
        const quint64 seq = ++statsSeq;
        auto writer = statsWriter;
        if (synchronous) {
            writer->write(path, data, seq);
        } else {
            (void)QtConcurrent::run(SLB::workerPool(), [writer, path, data, seq]() {
                writer->write(path, data, seq);
            });
        }
    }

    void startLoad()
    {
        if (!hasTarget()) {
            return;
        }
        ++generation;
        loading = true;
        prepareDirs();
        const QString historyPath = this->historyPath();
        const QString statsPath = this->statsPath();
        const bool usable = stateUsable;
        QPointer<HistoryStore> guard(q);
        const quint64 gen = generation;
        (void)QtConcurrent::run(SLB::workerPool(), [historyPath, statsPath, usable, guard, gen]() {
            LoadResult result = usable ? loadFiles(historyPath, statsPath) : LoadResult();
            QMetaObject::invokeMethod(
                QCoreApplication::instance(),
                [guard, gen, result = std::move(result)]() mutable {
                    if (guard && guard->d->generation == gen) {
                        guard->d->finishLoad(std::move(result));
                    }
                },
                Qt::QueuedConnection);
        });
    }

    void finishLoad(LoadResult &&result)
    {
        loading = false;
        records = std::move(result.records);
        ids.clear();
        for (const HistoryRecord &rec : std::as_const(records)) {
            ids.insert(idOf(rec.runId, rec.parentRunId));
        }
        indexDirty = true;
        usageDirty = true;
        if (result.statsValid) {
            agg = std::move(result.stats);
            bool caughtUp = false;
            for (const HistoryRecord &rec : std::as_const(records)) {
                const auto it = agg.find(rec.key);
                if (it == agg.end() || rec.startMs > it->lastStartMs) {
                    foldRecord(agg[rec.key], rec); // appended after the last stats.json write
                    caughtUp = true;
                }
            }
            if (caughtUp) {
                markStatsDirty();
            }
        } else {
            agg.clear();
            for (const HistoryRecord &rec : std::as_const(records)) {
                foldRecord(agg[rec.key], rec);
            }
            if (!records.isEmpty()) {
                markStatsDirty();
            }
        }
        if (stateUsable) {
            setError(result.damaged > 0 ? i18np("%1 damaged line skipped", "%1 damaged lines skipped", result.damaged) : QString());
        }
        const bool wasAvailable = available;
        available = true;
        if (!wasAvailable) {
            Q_EMIT q->availableChanged();
        }
        Q_EMIT q->recordsChanged();
        Q_EMIT q->statsChanged({});
        const auto ops = std::exchange(pendingOps, {});
        for (const auto &op : ops) {
            op();
        }
        maybeCompact();
    }

    void doAppend(const HistoryRecord &in)
    {
        if (!enabled) {
            return;
        }
        if (ids.contains(idOf(in.runId, in.parentRunId))) {
            return; // recorded already
        }
        HistoryRecord rec = in;
        if (!storeArgs) {
            rec.argv.clear();
            rec.extraArgs.clear();
        }
        const QByteArray line = serialize(rec, storeArgs); // applies the size cuts to rec as well
        writeLine(line);
        insertRecord(rec);
        foldRecord(agg[rec.key], rec);
        markStatsDirty();
        Q_EMIT q->recordAdded(rec.runId, rec.key);
        Q_EMIT q->recordsChanged();
        Q_EMIT q->statsChanged({rec.key});
        maybeCompact();
    }

    void doClear(const QString &key)
    {
        const qsizetype before = records.size();
        records.removeIf([&key](const HistoryRecord &r) {
            return r.key == key;
        });
        const bool hadStats = agg.remove(key) > 0;
        if (records.size() == before && !hadStats) {
            return;
        }
        ids.clear();
        for (const HistoryRecord &rec : std::as_const(records)) {
            ids.insert(idOf(rec.runId, rec.parentRunId));
        }
        indexDirty = true;
        usageDirty = true;
        if (records.size() != before) {
            startRewrite();
        }
        markStatsDirty();
        Q_EMIT q->recordsChanged();
        Q_EMIT q->statsChanged({});
    }

    void doClearAll()
    {
        records.clear();
        ids.clear();
        agg.clear();
        indexDirty = true;
        usageDirty = true;
        statsDirty = false;
        statsTimer.stop();
        if (hasTarget() && stateUsable) {
            startRewrite(); // empty content = truncated file
            ++statsSeq;
            QFile::remove(statsPath()); // "Clear history" deletes both files
        }
        Q_EMIT q->recordsChanged();
        Q_EMIT q->statsChanged({});
    }
};

HistoryStore::HistoryStore(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->statsTimer.setSingleShot(true);
    connect(&d->statsTimer, &QTimer::timeout, this, [this]() {
        d->saveStats(false);
    });
}

HistoryStore::~HistoryStore()
{
    d->saveStats(true); // written at destruction
}

bool HistoryStore::available() const
{
    return d->available;
}

QString HistoryStore::errorText() const
{
    return d->errorText;
}

int HistoryStore::recordCount() const
{
    return int(d->records.size());
}

void HistoryStore::setPaths(const Paths &paths)
{
    const bool changed = !d->pathsSet || paths.stateBase != d->paths.stateBase;
    d->saveStats(true);
    d->paths = paths;
    d->pathsSet = true;
    if (changed && !d->token.isEmpty()) {
        d->startLoad();
    }
}

void HistoryStore::setToken(const QString &token)
{
    if (token == d->token) {
        return;
    }
    d->saveStats(true); // stats of the previous token
    d->token = token;
    d->records.clear();
    d->ids.clear();
    d->agg.clear();
    d->indexDirty = true;
    d->usageDirty = true;
    d->startLoad();
}

void HistoryStore::setMaxRecords(int n)
{
    d->maxRecords = n > 0 ? n : kDefaultMaxRecords;
    if (d->available && !d->loading) {
        d->maybeCompact();
    }
}

void HistoryStore::setEnabled(bool on)
{
    d->enabled = on;
}

void HistoryStore::setStoreArgs(bool on)
{
    d->storeArgs = on;
}

void HistoryStore::append(const HistoryRecord &rec)
{
    if (rec.runId.isEmpty()) {
        return;
    }
    if (d->loading || !d->available) {
        d->pendingOps.append([this, rec]() {
            d->doAppend(rec);
        });
        return;
    }
    d->doAppend(rec);
}

const QList<HistoryRecord> &HistoryStore::records() const
{
    return d->records;
}

ItemStats HistoryStore::statsFor(const QString &key) const
{
    ItemStats s = d->agg.value(key);
    const QList<int> &pos = d->positions(key);
    // lastDurationMs and avgDurationMs from the retained records
    int counted = 0;
    qint64 sum = 0;
    bool lastSeen = false;
    for (qsizetype i = pos.size() - 1; i >= 0; --i) {
        const HistoryRecord &rec = d->records.at(pos.at(i));
        if (rec.outcome == QLatin1String("cancelled")) {
            continue;
        }
        if (!lastSeen) {
            s.lastDurationMs = rec.durationMs;
            lastSeen = true;
        }
        if (counted < kAvgWindow && rec.durationMs >= 0 && Outcome::classOf(rec.outcome) == QLatin1String("success")) {
            sum += rec.durationMs;
            ++counted;
        }
    }
    if (!pos.isEmpty()) {
        s.avgDurationMs = counted > 0 ? qint64(std::llround(double(sum) / counted)) : -1;
    }
    s.usageScore = usageScore(key);
    return s;
}

double HistoryStore::usageScore(const QString &key) const
{
    d->computeUsage();
    return d->usage.value(key, 0.0);
}

QVariantMap HistoryStore::stats(const QString &key) const
{
    return statsToMap(statsFor(key));
}

QStringList HistoryStore::mostUsed(int n) const
{
    d->computeUsage();
    QSet<QString> keys;
    for (auto it = d->usage.constBegin(); it != d->usage.constEnd(); ++it) {
        if (it.value() > 0.0) {
            keys.insert(it.key());
        }
    }
    QStringList list(keys.begin(), keys.end());
    std::sort(list.begin(), list.end(), [this](const QString &a, const QString &b) {
        const double sa = d->usage.value(a), sb = d->usage.value(b);
        if (sa != sb) {
            return sa > sb;
        }
        const qint64 la = d->agg.value(a).lastStartMs, lb = d->agg.value(b).lastStartMs;
        if (la != lb) {
            return la > lb;
        }
        return a < b;
    });
    if (n >= 0 && list.size() > n) {
        list.resize(n);
    }
    return list;
}

QVariantMap HistoryStore::recordFor(const QString &runId) const
{
    const HistoryRecord *best = nullptr;
    for (qsizetype i = d->records.size() - 1; i >= 0; --i) {
        const HistoryRecord &rec = d->records.at(i);
        if (rec.runId == runId) {
            if (rec.parentRunId.isEmpty()) {
                return rec.toJson().toVariantMap();
            }
            if (!best) {
                best = &rec;
            }
        }
    }
    return best ? best->toJson().toVariantMap() : QVariantMap();
}

void HistoryStore::clear(const QString &key)
{
    if (d->loading || !d->available) {
        d->pendingOps.append([this, key]() {
            d->doClear(key);
        });
        return;
    }
    d->doClear(key);
}

void HistoryStore::clearAll()
{
    if (d->loading || !d->available) {
        d->pendingOps.append([this]() {
            d->doClearAll();
        });
        return;
    }
    d->doClearAll();
}

void HistoryStore::refresh()
{
    d->saveStats(true);
    d->startLoad();
}

// ---------------------------------------------------------------------------
// HistoryModel
// ---------------------------------------------------------------------------

struct HistoryModel::Private {
    QPointer<HistoryStore> store;
    QMetaObject::Connection added, changed, destroyed;
    QString itemKey;
    QString outcomeFilter = u"all"_s;
    std::optional<bool> includeSteps; // unset: follows itemKey
    int limit = 200;
    QList<HistoryRecord> rows; // newest first
    mutable QHash<int, bool> logExists; // per row, checked on first request
    std::function<void()> update;

    bool steps() const
    {
        return includeSteps.value_or(!itemKey.isEmpty());
    }

    bool accepts(const HistoryRecord &rec) const
    {
        const bool step = !rec.parentRunId.isEmpty();
        if (step && !steps()) {
            return false;
        }
        if (!itemKey.isEmpty()) {
            bool match = rec.key == itemKey;
            if (!match && step && itemKey.startsWith(QLatin1String("chain:"))) {
                match = rec.chainId == itemKey.mid(6); // the steps of this chain's runs
            }
            if (!match) {
                return false;
            }
        }
        if (outcomeFilter == QLatin1String("failure") || outcomeFilter == QLatin1String("success")) {
            return Outcome::classOf(rec.outcome) == outcomeFilter;
        }
        return true;
    }

    QList<HistoryRecord> compute() const
    {
        QList<HistoryRecord> out;
        if (!store) {
            return out;
        }
        const QList<HistoryRecord> &all = store->records();
        const int cap = limit > 0 ? limit : 200;
        for (qsizetype i = all.size() - 1; i >= 0 && out.size() < cap; --i) {
            if (accepts(all.at(i))) {
                out.append(all.at(i));
            }
        }
        return out;
    }
};

namespace
{
bool sameRow(const HistoryRecord &a, const HistoryRecord &b)
{
    return a.runId == b.runId && a.parentRunId == b.parentRunId;
}
}

HistoryModel::HistoryModel(QObject *parent)
    : QAbstractListModel(parent)
    , d(std::make_unique<Private>())
{
    // New records at the top are inserted (the oldest rows beyond the limit removed); any other
    // difference resets the model. An unchanged list emits nothing. (A lambda, because the header
    // has no private slot; it keeps the access rights of this member function.)
    d->update = [this]() {
        QList<HistoryRecord> next = d->compute();
        const QList<HistoryRecord> &cur = d->rows;
        const int oldCount = int(cur.size());
        bool same = next.size() == cur.size();
        for (qsizetype i = 0; same && i < next.size(); ++i) {
            same = sameRow(next.at(i), cur.at(i));
        }
        if (same) {
            d->rows = std::move(next); // field updates of the same runs (none expected); no signal
            return;
        }
        // prepend case: next = [new…] + prefix of cur
        qsizetype added = -1;
        if (!cur.isEmpty()) {
            for (qsizetype k = 0; k < next.size(); ++k) {
                if (sameRow(next.at(k), cur.constFirst())) {
                    added = k;
                    break;
                }
            }
        } else if (!next.isEmpty()) {
            added = next.size();
        }
        bool prepend = added > 0;
        if (prepend) {
            for (qsizetype i = added; i < next.size(); ++i) {
                if (i - added >= cur.size() || !sameRow(next.at(i), cur.at(i - added))) {
                    prepend = false;
                    break;
                }
            }
        }
        if (prepend) {
            const qsizetype kept = next.size() - added; // rows of cur that stay (a prefix)
            if (kept < cur.size()) {
                beginRemoveRows({}, int(kept), oldCount - 1);
                d->rows.resize(kept);
                endRemoveRows();
            }
            beginInsertRows({}, 0, int(added) - 1);
            d->rows = std::move(next);
            QHash<int, bool> shifted;
            for (auto it = d->logExists.constBegin(); it != d->logExists.constEnd(); ++it) {
                if (it.key() < kept) {
                    shifted.insert(it.key() + int(added), it.value());
                }
            }
            d->logExists = std::move(shifted);
            endInsertRows();
        } else {
            beginResetModel();
            d->rows = std::move(next);
            d->logExists.clear();
            endResetModel();
        }
        if (oldCount != d->rows.size()) {
            Q_EMIT countChanged();
        }
    };
}

HistoryModel::~HistoryModel() = default;

int HistoryModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : int(d->rows.size());
}

QVariant HistoryModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= d->rows.size()) {
        return {};
    }
    const HistoryRecord &r = d->rows.at(index.row());
    switch (role) {
    case RunIdRole:
        return r.runId;
    case KeyRole:
        return r.key;
    case NameRole:
        return r.name;
    case ItemKindRole:
        return r.itemKind;
    case ModeRole:
        return r.mode;
    case RootRole:
        return r.root;
    case MethodRole:
        return r.method;
    case StartMsRole:
        return double(r.startMs);
    case EndMsRole:
        return double(r.endMs);
    case DurationMsRole:
        return double(r.durationMs);
    case OutcomeRole:
        return r.outcome;
    case OutcomeClassRole:
        return Outcome::classOf(r.outcome);
    case ExitCodeRole:
        return r.exitCode;
    case SignalRole:
        return r.signal;
    case DetailRole:
        return r.detail;
    case ArgvRole:
        return r.argv;
    case ExtraArgsRole:
        return r.extraArgs;
    case DesktopActionRole:
        return r.desktopAction;
    case LogPathRole:
        return r.logPath;
    case LogExistsRole: {
        const auto it = d->logExists.constFind(index.row());
        if (it != d->logExists.constEnd()) {
            return it.value();
        }
        const bool exists = !r.logPath.isEmpty() && QFileInfo::exists(r.logPath);
        d->logExists.insert(index.row(), exists);
        return exists;
    }
    case JournalIdRole:
        return r.journalId;
    case BatchIdRole:
        return r.batchId;
    case ChainIdRole:
        return r.chainId;
    case ParentRunIdRole:
        return r.parentRunId;
    case ReattachedRole:
        return r.reattached;
    default:
        return {};
    }
}

QHash<int, QByteArray> HistoryModel::roleNames() const
{
    static const QHash<int, QByteArray> names = {
        {RunIdRole, "runId"},
        {KeyRole, "key"},
        {NameRole, "name"},
        {ItemKindRole, "itemKind"},
        {ModeRole, "mode"},
        {RootRole, "root"},
        {MethodRole, "method"},
        {StartMsRole, "startMs"},
        {EndMsRole, "endMs"},
        {DurationMsRole, "durationMs"},
        {OutcomeRole, "outcome"},
        {OutcomeClassRole, "outcomeClass"},
        {ExitCodeRole, "exitCode"},
        {SignalRole, "signal"},
        {DetailRole, "detail"},
        {ArgvRole, "argv"},
        {ExtraArgsRole, "extraArgs"},
        {LogPathRole, "logPath"},
        {LogExistsRole, "logExists"},
        {JournalIdRole, "journalId"},
        {BatchIdRole, "batchId"},
        {ChainIdRole, "chainId"},
        {ParentRunIdRole, "parentRunId"},
        {ReattachedRole, "reattached"},
        {DesktopActionRole, "desktopAction"},
    };
    return names;
}

HistoryStore *HistoryModel::store() const
{
    return d->store;
}

void HistoryModel::setStore(HistoryStore *store)
{
    if (d->store == store) {
        return;
    }
    if (d->store) {
        disconnect(d->added);
        disconnect(d->changed);
        disconnect(d->destroyed);
    }
    d->store = store;
    if (store) {
        d->added = connect(store, &HistoryStore::recordAdded, this, [this]() {
            d->update();
        });
        d->changed = connect(store, &HistoryStore::recordsChanged, this, [this]() {
            d->update();
        });
        d->destroyed = connect(store, &QObject::destroyed, this, [this]() {
            d->store.clear(); // never read a store that is being destroyed
            d->update();
            Q_EMIT storeChanged();
        });
    }
    d->update();
    Q_EMIT storeChanged();
}

QString HistoryModel::itemKey() const
{
    return d->itemKey;
}

void HistoryModel::setItemKey(const QString &itemKey)
{
    if (d->itemKey == itemKey) {
        return;
    }
    const bool stepsBefore = d->steps();
    d->itemKey = itemKey;
    d->update();
    Q_EMIT itemKeyChanged();
    if (stepsBefore != d->steps()) {
        Q_EMIT includeStepsChanged();
    }
}

QString HistoryModel::outcomeFilter() const
{
    return d->outcomeFilter;
}

void HistoryModel::setOutcomeFilter(const QString &outcomeFilter)
{
    const QString value = (outcomeFilter == QLatin1String("failure") || outcomeFilter == QLatin1String("success")) ? outcomeFilter : u"all"_s;
    if (d->outcomeFilter == value) {
        return;
    }
    d->outcomeFilter = value;
    d->update();
    Q_EMIT outcomeFilterChanged();
}

bool HistoryModel::includeSteps() const
{
    return d->steps();
}

void HistoryModel::setIncludeSteps(bool includeSteps)
{
    const bool before = d->steps();
    d->includeSteps = includeSteps;
    if (before != includeSteps) {
        d->update();
        Q_EMIT includeStepsChanged();
    }
}

int HistoryModel::limit() const
{
    return d->limit;
}

void HistoryModel::setLimit(int limit)
{
    const int value = limit > 0 ? limit : 200;
    if (d->limit == value) {
        return;
    }
    d->limit = value;
    d->update();
    Q_EMIT limitChanged();
}

QVariantMap HistoryModel::get(int row) const
{
    QVariantMap map;
    if (row < 0 || row >= d->rows.size()) {
        return map;
    }
    const QModelIndex idx = index(row);
    const auto names = roleNames();
    for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
        map.insert(QString::fromLatin1(it.value()), data(idx, it.key()));
    }
    return map;
}
}
