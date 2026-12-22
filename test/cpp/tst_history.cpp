// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_history — HistoryStore and HistoryModel: record JSON round trip with unknown keys, append as
// one O_APPEND line (0600 file, 0700 dirs, no symlink followed, a foreign appender's lines stay
// intact), de-duplication by (runId, parentRunId), appends queued before the load, damaged lines,
// compaction while appending (nothing lost, unknown keys kept), the 64 KiB line limit, history off
// / arguments off, statistics and their stats.json (field names, persistence across compaction,
// rebuild when missing or damaged), the usage score with a fixed clock ($SLB_TEST_NOW_MS),
// clear(key) including step records, clearAll, and the HistoryModel filters (item, steps, outcome
// class, limit, newest first, insert instead of reset, logExists).
//
// Outcome classes come from Outcome::classOf (RunTracker); most cases compute their expectations
// through it, statsClasses asserts the concrete success/failure numbers.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>

#include <cmath>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fixtures.h"
#include "history.h"
#include "paths.h"
#include "runtracker.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
constexpr qint64 kDay = 86400000;
constexpr qint64 kNow = 1792396800000; // fixed clock of the usage-score cases

int modeOf(const QString &path)
{
    struct stat st;
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

HistoryRecord rec(const QString &runId, const QString &key, qint64 startMs, const QString &outcome = u"success"_s, qint64 durationMs = 1000)
{
    HistoryRecord r;
    r.runId = runId;
    r.key = key;
    r.itemId = u"0123456789ab"_s;
    r.name = QFileInfo(key).fileName();
    r.itemKind = u"shell"_s;
    r.mode = u"detached"_s;
    r.source = u"ui"_s;
    r.startMs = startMs;
    r.durationMs = durationMs;
    r.endMs = durationMs >= 0 ? startMs + durationMs : 0;
    r.outcome = outcome;
    r.exitCode = outcome == QLatin1String("success") ? 0 : 1;
    r.argv = {key, u"--flag"_s};
    return r;
}

QList<QByteArray> fileLines(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    QList<QByteArray> lines = f.readAll().split('\n');
    if (!lines.isEmpty() && lines.constLast().isEmpty()) {
        lines.removeLast();
    }
    return lines;
}

QStringList fileRunIds(const QString &path)
{
    QStringList ids;
    for (const QByteArray &line : fileLines(path)) {
        ids.append(QJsonDocument::fromJson(line).object().value(u"runId"_s).toString());
    }
    return ids;
}

void writeFile(const QString &path, const QByteArray &data)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    f.write(data);
}

QByteArray line(const HistoryRecord &r)
{
    QJsonObject o = r.toJson();
    return QJsonDocument(o).toJson(QJsonDocument::Compact) + '\n';
}
}

class TestHistory : public QObject
{
    Q_OBJECT

    Paths m_paths;

    void open(HistoryStore &store, const QString &token)
    {
        store.setPaths(m_paths);
        store.setToken(token);
        QTRY_VERIFY(store.available());
    }

private Q_SLOTS:
    void initTestCase()
    {
        // Only under the ctest harness (scratch XDG dirs below the build tree): this test deletes stateBase.
        const QString build = qEnvironmentVariable("SLB_BUILD_DIR");
        if (build.isEmpty() || !qEnvironmentVariable("XDG_STATE_HOME").startsWith(build + u'/')) {
            qFatal("tst_history must run under ctest (scratch XDG_STATE_HOME below SLB_BUILD_DIR)");
        }
        qputenv("SLB_TEST_TIME_SCALE", "0.01"); // stats.json debounce 5 s → 50 ms
        m_paths = Test::scratchPaths();
        QVERIFY(m_paths.stateBase.startsWith(build + u'/'));
    }

    void init()
    {
        qunsetenv("SLB_TEST_NOW_MS");
        QDir(m_paths.stateBase).removeRecursively();
    }

    void recordRoundTrip()
    {
        RunRecord run;
        run.runId = u"0f3c9a1b2c3d4e5f"_s;
        run.itemKey = u"/home/u/bin/backup.sh"_s;
        run.itemId = u"6b1f0e2a9c44"_s;
        run.itemName = u"Backup"_s;
        run.itemKind = u"shell"_s;
        run.mode = u"terminal"_s;
        run.source = u"ui"_s;
        run.startMs = 1792396800000;
        run.displayArgv = {u"/home/u/bin/backup.sh"_s, u"--full"_s};
        run.extraArgs = {u"--full"_s};
        run.desktopAction = u"new-window"_s;
        run.logPath = u"/tmp/x.log"_s;
        run.journalIdentifier = u"slb-6b1f"_s;
        run.chainId = u"c1"_s;
        run.parentRunId = u"aaaaaaaaaaaaaaaa"_s;
        const HistoryRecord h = HistoryRecord::fromRun(run, u"failed"_s, 2, 0, u"exit 2"_s, 1792396861234, true);
        QCOMPARE(h.key, run.itemKey);
        QCOMPARE(h.name, u"Backup"_s);
        QCOMPARE(h.durationMs, 61234);
        QCOMPARE(h.exitCode, 2);
        QCOMPARE(h.reattached, true);
        QCOMPARE(h.argv, run.displayArgv);
        QCOMPARE(h.journalId, u"slb-6b1f"_s);
        QCOMPARE(h.parentRunId, run.parentRunId);

        QJsonObject o = h.toJson();
        QCOMPARE(o.value(u"v"_s).toInt(), 1);
        for (const char *key : {"runId", "parentRunId", "key", "itemId", "name", "itemKind", "mode", "method", "source", "root", "reattached",
                                "startMs", "endMs", "durationMs", "outcome", "exitCode", "signal", "detail", "batchId", "chainId", "argv",
                                "extraArgs", "logPath", "journalId"}) {
            QVERIFY2(o.contains(QLatin1String(key)), key);
        }
        QVERIFY(!o.contains(u"argvTruncated"_s));
        o.insert(u"futureKey"_s, u"kept"_s);
        const auto back = HistoryRecord::fromJson(o);
        QVERIFY(back);
        QCOMPARE(back->runId, h.runId);
        QCOMPARE(back->startMs, h.startMs);
        QCOMPARE(back->extraArgs, h.extraArgs);
        // the launcher action of the run ("Run Again" starts the same entry); no key without one
        QCOMPARE(h.desktopAction, u"new-window"_s);
        QCOMPARE(o.value(u"desktopAction"_s).toString(), u"new-window"_s);
        QCOMPARE(back->desktopAction, u"new-window"_s);
        QVERIFY(!back->unknown.contains(u"desktopAction"_s));
        run.desktopAction.clear();
        QVERIFY(!HistoryRecord::fromRun(run, u"failed"_s, 2, 0, u"exit 2"_s, 1792396861234, true).toJson().contains(u"desktopAction"_s));
        QCOMPARE(back->unknown.value(u"futureKey"_s).toString(), u"kept"_s);
        QCOMPARE(back->toJson().value(u"futureKey"_s).toString(), u"kept"_s);

        // newer or damaged lines are not records
        o.insert(u"v"_s, 2);
        QVERIFY(!HistoryRecord::fromJson(o));
        o.insert(u"v"_s, 1);
        o.insert(u"runId"_s, QString());
        QVERIFY(!HistoryRecord::fromJson(o));

        // no end → no duration
        const HistoryRecord open = HistoryRecord::fromRun(run, u"unknown"_s, -1, 0, {}, 0, false);
        QCOMPARE(open.durationMs, -1);
    }

    void appendOneLineWithModes()
    {
        HistoryStore store;
        open(store, u"hist0001"_s);
        QCOMPARE(store.recordCount(), 0);
        QSignalSpy added(&store, &HistoryStore::recordAdded);
        store.append(rec(u"r1"_s, u"/opt/a.sh"_s, 1000));
        QCOMPARE(added.count(), 1);
        QCOMPARE(added.at(0).at(0).toString(), u"r1"_s);
        QCOMPARE(added.at(0).at(1).toString(), u"/opt/a.sh"_s);

        const QString file = m_paths.historyFile(u"hist0001"_s);
        QCOMPARE(modeOf(file), 0600);
        QCOMPARE(modeOf(m_paths.stateDir(u"hist0001"_s)), 0700);
        QCOMPARE(modeOf(m_paths.stateBase), 0700);
        const QList<QByteArray> lines = fileLines(file);
        QCOMPARE(lines.size(), 1);
        QVERIFY2(lines.at(0).startsWith("{\"v\":1,"), lines.at(0).constData()); // "v":1 first
        QCOMPARE(QJsonDocument::fromJson(lines.at(0)).object().value(u"argv"_s).toArray().size(), 2);

        // a foreign appender between two of ours: every line stays whole (O_APPEND, one write per line)
        {
            const int fd = ::open(QFile::encodeName(file).constData(), O_WRONLY | O_APPEND);
            QVERIFY(fd >= 0);
            const QByteArray foreign = line(rec(u"foreign"_s, u"/opt/f.sh"_s, 1500));
            QCOMPARE(::write(fd, foreign.constData(), size_t(foreign.size())), ssize_t(foreign.size()));
            store.append(rec(u"r2"_s, u"/opt/a.sh"_s, 2000));
            QCOMPARE(::write(fd, foreign.constData(), size_t(foreign.size())), ssize_t(foreign.size()));
            ::close(fd);
        }
        const QList<QByteArray> all = fileLines(file);
        QCOMPARE(all.size(), 4);
        for (const QByteArray &l : all) {
            QJsonParseError error;
            QJsonDocument::fromJson(l, &error);
            QCOMPARE(error.error, QJsonParseError::NoError);
        }
    }

    void wideFileTightenedSymlinkNotFollowed()
    {
        const QString token = u"hist0002"_s;
        const QString file = m_paths.historyFile(token);
        writeFile(file, QByteArray());
        QFile::setPermissions(file, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadOther | QFileDevice::WriteOther);
        {
            HistoryStore store;
            open(store, token);
            store.append(rec(u"r1"_s, u"/opt/a.sh"_s, 1));
            QCOMPARE(modeOf(file), 0600);
        }
        // a symlinked history.jsonl is never followed
        Test::TempTree elsewhere;
        const QString target = elsewhere.write(u"target.jsonl"_s, QByteArray());
        QFile::remove(file);
        QVERIFY(QFile::link(target, file));
        HistoryStore store;
        open(store, token);
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"could not append"_s));
        store.append(rec(u"r2"_s, u"/opt/a.sh"_s, 2));
        QCOMPARE(QFileInfo(target).size(), 0);
    }

    void deduplicate()
    {
        HistoryStore store;
        open(store, u"hist0003"_s);
        store.append(rec(u"r1"_s, u"/opt/a.sh"_s, 1000));
        store.append(rec(u"r1"_s, u"/opt/a.sh"_s, 1000)); // re-finalisation
        HistoryRecord step = rec(u"r1"_s, u"/opt/b.sh"_s, 1100);
        step.parentRunId = u"chainrun"_s;
        store.append(step); // same runId, other parent: a different record
        QCOMPARE(store.recordCount(), 2);
        QCOMPARE(fileLines(m_paths.historyFile(u"hist0003"_s)).size(), 2);
        // after a reload too
        HistoryStore again;
        open(again, u"hist0003"_s);
        again.append(rec(u"r1"_s, u"/opt/a.sh"_s, 1000));
        QCOMPARE(again.recordCount(), 2);
    }

    void appendsQueuedBeforeLoad()
    {
        const QString token = u"hist0004"_s;
        writeFile(m_paths.historyFile(token), line(rec(u"old"_s, u"/opt/a.sh"_s, 500)));
        HistoryStore store;
        store.setPaths(m_paths);
        store.setToken(token);
        QVERIFY(!store.available());
        store.append(rec(u"old"_s, u"/opt/a.sh"_s, 500)); // already in the file → dropped after the load
        store.append(rec(u"new"_s, u"/opt/a.sh"_s, 900));
        QTRY_VERIFY(store.available());
        QTRY_COMPARE(store.recordCount(), 2);
        QCOMPARE(fileRunIds(m_paths.historyFile(token)), (QStringList{u"old"_s, u"new"_s}));
        QCOMPARE(store.records().at(0).runId, u"old"_s);
    }

    void damagedLinesSkippedAndSorted()
    {
        const QString token = u"hist0005"_s;
        QByteArray data;
        data += line(rec(u"b"_s, u"/opt/a.sh"_s, 2000));
        data += "this is not json\n";
        data += "{\"v\":2,\"runId\":\"future\"}\n";
        data += "{\"v\":1,\"runId\":\"\"}\n";
        data += "\n";
        data += line(rec(u"a"_s, u"/opt/a.sh"_s, 1000));
        data += "{\"v\":1,\"runId\":\"trunc"; // partial last line
        writeFile(m_paths.historyFile(token), data);
        HistoryStore store;
        QSignalSpy stats(&store, &HistoryStore::statsChanged);
        open(store, token);
        QCOMPARE(store.recordCount(), 2);
        QCOMPARE(store.records().at(0).runId, u"a"_s); // sorted by startMs
        QCOMPARE(store.records().at(1).runId, u"b"_s);
        QVERIFY2(store.errorText().contains(u'4'), qPrintable(store.errorText()));
        QVERIFY(!stats.isEmpty());
        QVERIFY(stats.constLast().at(0).toStringList().isEmpty()); // statsChanged({}) after the load
        QCOMPARE(store.statsFor(u"/opt/a.sh"_s).count, 2);
    }

    void missingFileIsEmptyHistory()
    {
        HistoryStore store;
        open(store, u"hist0006"_s);
        QCOMPARE(store.recordCount(), 0);
        QCOMPARE(store.errorText(), QString());
        QCOMPARE(store.statsFor(u"/nothing"_s), ItemStats());
        QVERIFY(store.stats(u"/nothing"_s).contains(u"count"_s));
    }

    void compactionWhileAppending()
    {
        const QString token = u"hist0007"_s;
        HistoryRecord future = rec(u"future"_s, u"/opt/a.sh"_s, 1);
        future.unknown.insert(u"futureKey"_s, 42);
        writeFile(m_paths.historyFile(token), line(future));
        HistoryStore store;
        store.setMaxRecords(100);
        open(store, token);
        for (int i = 0; i < 1000; ++i) {
            store.append(rec(u"r%1"_s.arg(i), u"/opt/k%1.sh"_s.arg(i % 7), 10 + i));
        }
        QVERIFY(store.recordCount() <= 120);
        QVERIFY(store.recordCount() >= 100);
        QStringList memory;
        for (const HistoryRecord &r : store.records()) {
            memory.append(r.runId);
        }
        QCOMPARE(memory.constLast(), u"r999"_s);
        // after every rewrite finished, the file holds exactly the records in memory, each once
        const QString file = m_paths.historyFile(token);
        auto fileSet = [&file]() {
            const QStringList ids = fileRunIds(file);
            return QSet<QString>(ids.cbegin(), ids.cend());
        };
        QTRY_COMPARE(fileSet(), QSet<QString>(memory.cbegin(), memory.cend()));
        QTRY_COMPARE(fileRunIds(file).size(), memory.size());
        // statistics are not lowered by compaction
        ItemStats sum;
        for (int k = 0; k < 7; ++k) {
            sum.count += store.statsFor(u"/opt/k%1.sh"_s.arg(k)).count;
        }
        QCOMPARE(sum.count, 1000);

        // unknown keys survive a rewrite: keep the old record by giving it a recent start
        const QString token2 = u"hist0008"_s;
        future.startMs = 1000000;
        writeFile(m_paths.historyFile(token2), line(future));
        HistoryStore other;
        other.setMaxRecords(5);
        open(other, token2);
        for (int i = 0; i < 6; ++i) {
            other.append(rec(u"s%1"_s.arg(i), u"/opt/a.sh"_s, i)); // older than "future"
        }
        QTRY_VERIFY(fileLines(m_paths.historyFile(token2)).size() == 5);
        bool found = false;
        for (const QByteArray &l : fileLines(m_paths.historyFile(token2))) {
            const QJsonObject o = QJsonDocument::fromJson(l).object();
            if (o.value(u"runId"_s).toString() == u"future"_s) {
                found = true;
                QCOMPARE(o.value(u"futureKey"_s).toInt(), 42);
                QVERIFY(l.startsWith("{\"v\":1,"));
            }
        }
        QVERIFY(found);
    }

    void longLineTruncatesArgv()
    {
        HistoryStore store;
        open(store, u"hist0009"_s);
        HistoryRecord r = rec(u"long"_s, u"/opt/a.sh"_s, 1);
        r.argv.clear();
        for (int i = 0; i < 2000; ++i) {
            r.argv.append(u"argument-%1-"_s.arg(i) + QString(80, u'x'));
        }
        store.append(r);
        const QList<QByteArray> lines = fileLines(m_paths.historyFile(u"hist0009"_s));
        QCOMPARE(lines.size(), 1);
        QVERIFY(lines.at(0).size() + 1 <= 64 * 1024);
        const QJsonObject o = QJsonDocument::fromJson(lines.at(0)).object();
        QCOMPARE(o.value(u"argvTruncated"_s).toBool(), true);
        const QJsonArray argv = o.value(u"argv"_s).toArray();
        QVERIFY(argv.size() > 100 && argv.size() < 2000);
        QCOMPARE(argv.at(0).toString(), r.argv.at(0)); // cut from the end
        QCOMPARE(store.records().constLast().argvTruncated, true);
        QCOMPARE(store.records().constLast().argv.size(), argv.size());
    }

    void disabledAndNoArgs()
    {
        HistoryStore store;
        open(store, u"hist0010"_s);
        store.setEnabled(false);
        store.append(rec(u"r1"_s, u"/opt/a.sh"_s, 1));
        QCOMPARE(store.recordCount(), 0);
        QVERIFY(!QFile::exists(m_paths.historyFile(u"hist0010"_s)));
        store.setEnabled(true);
        store.setStoreArgs(false);
        HistoryRecord r = rec(u"r2"_s, u"/opt/a.sh"_s, 2);
        r.extraArgs = {u"--secret"_s};
        store.append(r);
        const QList<QByteArray> lines = fileLines(m_paths.historyFile(u"hist0010"_s));
        QCOMPARE(lines.size(), 1);
        const QJsonObject o = QJsonDocument::fromJson(lines.at(0)).object();
        QVERIFY(!o.contains(u"argv"_s));
        QVERIFY(!o.contains(u"extraArgs"_s));
        QVERIFY(!lines.at(0).contains("--secret"));
        QVERIFY(store.records().constLast().argv.isEmpty());
    }

    void statsAggregate()
    {
        HistoryStore store;
        open(store, u"hist0011"_s);
        const QString key = u"/opt/a.sh"_s;
        QSignalSpy changed(&store, &HistoryStore::statsChanged);
        HistoryRecord r1 = rec(u"r1"_s, key, 1000, u"success"_s, 100);
        HistoryRecord r2 = rec(u"r2"_s, key, 2000, u"failed"_s, 300);
        r2.exitCode = 2;
        r2.logPath = u"/tmp/r2.log"_s;
        HistoryRecord r3 = rec(u"r3"_s, key, 3000, u"cancelled"_s, -1); // counts nowhere
        HistoryRecord r4 = rec(u"r4"_s, key, 1500, u"unknown"_s, -1); // older, appended late
        for (const HistoryRecord &r : {r1, r2, r3, r4}) {
            store.append(r);
        }
        QCOMPARE(changed.count(), 4);
        QCOMPARE(changed.constLast().at(0).toStringList(), QStringList{key});
        const ItemStats s = store.statsFor(key);
        QCOMPARE(s.count, 3);
        QCOMPARE(s.firstStartMs, 1000);
        QCOMPARE(s.lastStartMs, 2000);
        QCOMPARE(s.lastRunId, u"r2"_s);
        QCOMPARE(s.lastOutcome, u"failed"_s);
        QCOMPARE(s.lastExitCode, 2);
        QCOMPARE(s.lastLogPath, u"/tmp/r2.log"_s);
        QCOMPARE(s.lastDurationMs, 300);
        QCOMPARE(s.totalDurationMs, 400);
        int success = 0, failure = 0;
        for (const HistoryRecord &r : {r1, r2, r4}) {
            success += Outcome::classOf(r.outcome) == u"success"_s;
            failure += Outcome::classOf(r.outcome) == u"failure"_s;
        }
        QCOMPARE(s.successCount, success);
        QCOMPARE(s.failureCount, failure);
        QCOMPARE(s.avgDurationMs, success > 0 ? 100 : -1);
        const QVariantMap map = store.stats(key);
        for (const char *field : {"count", "successCount", "failureCount", "firstStartMs", "lastStartMs", "lastEndMs", "lastDurationMs",
                                  "avgDurationMs", "totalDurationMs", "lastOutcome", "lastRunId", "lastExitCode", "usageScore", "lastLogPath"}) {
            QVERIFY2(map.contains(QLatin1String(field)), field);
        }
        QCOMPARE(map.value(u"count"_s).toInt(), 3);
        QCOMPARE(store.recordFor(u"r2"_s).value(u"outcome"_s).toString(), u"failed"_s);
        QVERIFY(store.recordFor(u"nope"_s).isEmpty());
    }

    void statsClasses()
    {
        HistoryStore store;
        open(store, u"hist0012"_s);
        const QString key = u"/opt/a.sh"_s;
        qint64 t = 1000;
        for (int i = 0; i < 25; ++i) {
            store.append(rec(u"s%1"_s.arg(i), key, t += 10, u"success"_s, i < 5 ? 10000 : 100)); // the last 20 have 100 ms
        }
        store.append(rec(u"f1"_s, key, t += 10, u"failed"_s, 999999));
        store.append(rec(u"f2"_s, key, t += 10, u"signal"_s, 5));
        store.append(rec(u"n1"_s, key, t += 10, u"stopped"_s, 5));
        const ItemStats s = store.statsFor(key);
        QCOMPARE(s.count, 28);
        QCOMPARE(s.successCount, 25);
        QCOMPARE(s.failureCount, 2);
        QCOMPARE(s.avgDurationMs, 100); // last 20 success-class runs with a duration
    }

    void statsJsonPersistsAndRebuilds()
    {
        const QString token = u"hist0013"_s;
        const QString statsFile = m_paths.statsFile(token);
        {
            HistoryStore store;
            store.setMaxRecords(10);
            open(store, token);
            for (int i = 0; i < 30; ++i) {
                store.append(rec(u"r%1"_s.arg(i), u"/opt/a.sh"_s, 100 + i));
            }
            QCOMPARE(store.statsFor(u"/opt/a.sh"_s).count, 30);
            QTRY_VERIFY(QFile::exists(statsFile)); // debounced write (scaled)
        }
        QCOMPARE(modeOf(statsFile), 0600);
        QFile statsIn(statsFile);
        QVERIFY(statsIn.open(QIODevice::ReadOnly));
        const auto doc = QJsonDocument::fromJson(statsIn.readAll());
        QCOMPARE(doc.object().value(u"v"_s).toInt(), 1);
        const QJsonObject item = doc.object().value(u"items"_s).toObject().value(u"/opt/a.sh"_s).toObject();
        QCOMPARE(item.value(u"count"_s).toInt(), 30);
        QCOMPARE(item.value(u"lastRunId"_s).toString(), u"r29"_s);
        const QStringList fields = item.keys();
        QCOMPARE(QSet<QString>(fields.cbegin(), fields.cend()),
                 (QSet<QString>{u"count"_s, u"successCount"_s, u"failureCount"_s, u"firstStartMs"_s, u"lastStartMs"_s, u"lastEndMs"_s,
                                u"lastDurationMs"_s, u"avgDurationMs"_s, u"totalDurationMs"_s, u"lastOutcome"_s, u"lastRunId"_s,
                                u"lastExitCode"_s, u"usageScore"_s, u"lastLogPath"_s}));
        {
            HistoryStore store; // counts come from stats.json, not from the 10 retained records
            open(store, token);
            QVERIFY(store.recordCount() <= 12);
            QCOMPARE(store.statsFor(u"/opt/a.sh"_s).count, 30);
            store.append(rec(u"r30"_s, u"/opt/a.sh"_s, 500));
            QCOMPARE(store.statsFor(u"/opt/a.sh"_s).count, 31);
        } // written at destruction
        {
            HistoryStore store;
            open(store, token);
            QCOMPARE(store.statsFor(u"/opt/a.sh"_s).count, 31);
        }
        // a record appended after the last stats.json write is caught up
        {
            QFile f(m_paths.historyFile(token));
            QVERIFY(f.open(QIODevice::Append));
            f.write(line(rec(u"late"_s, u"/opt/a.sh"_s, 600)));
        }
        {
            HistoryStore store;
            open(store, token);
            QCOMPARE(store.statsFor(u"/opt/a.sh"_s).count, 32);
            QCOMPARE(store.statsFor(u"/opt/a.sh"_s).lastRunId, u"late"_s);
        }
        // damaged stats.json → rebuilt from the retained records
        writeFile(statsFile, "{broken");
        HistoryStore store;
        open(store, token);
        int retained = 0;
        for (const HistoryRecord &r : store.records()) {
            retained += r.key == u"/opt/a.sh"_s;
        }
        QCOMPARE(store.statsFor(u"/opt/a.sh"_s).count, retained);
        // missing → rebuilt as well
        QFile::remove(statsFile);
        store.refresh();
        QTRY_COMPARE(store.statsFor(u"/opt/a.sh"_s).count, retained);
    }

    void usageScoreFixedClock()
    {
        qputenv("SLB_TEST_NOW_MS", QByteArray::number(kNow));
        HistoryStore store;
        open(store, u"hist0014"_s);
        const QString a = u"/opt/a.sh"_s, b = u"/opt/b.sh"_s, c = u"/opt/c.sh"_s;
        store.append(rec(u"a1"_s, a, kNow));
        store.append(rec(u"a2"_s, a, kNow - 30 * kDay));
        store.append(rec(u"a3"_s, a, kNow - 60 * kDay, u"failed"_s));
        store.append(rec(u"a4"_s, a, kNow, u"denied"_s));
        store.append(rec(u"a5"_s, a, kNow, u"cancelled"_s));
        store.append(rec(u"a6"_s, a, kNow, u"refused"_s));
        store.append(rec(u"b1"_s, b, kNow - 30 * kDay));
        store.append(rec(u"b2"_s, b, kNow - 30 * kDay));
        store.append(rec(u"c1"_s, c, kNow - 60 * kDay));
        store.append(rec(u"c2"_s, c, kNow - 60 * kDay));
        store.append(rec(u"c3"_s, c, kNow - 60 * kDay));
        store.append(rec(u"c4"_s, c, kNow - 60 * kDay));
        QVERIFY(std::abs(store.usageScore(a) - 1.75) < 1e-9);
        QVERIFY(std::abs(store.usageScore(b) - 1.0) < 1e-9);
        QVERIFY(std::abs(store.usageScore(c) - 1.0) < 1e-9);
        QVERIFY(std::abs(store.statsFor(a).usageScore - 1.75) < 1e-9);
        // ties: lastStartMs desc (b started later than c)
        QCOMPARE(store.mostUsed(3), (QStringList{a, b, c}));
        QCOMPARE(store.mostUsed(1), QStringList{a});

        // chain step records count for the step's key, the chain run for chain:<id>
        HistoryRecord chainRun = rec(u"ch"_s, u"chain:5be0c1aa"_s, kNow);
        chainRun.itemKind = u"chain"_s;
        HistoryRecord step = rec(u"st"_s, c, kNow);
        step.parentRunId = u"ch"_s;
        step.chainId = u"5be0c1aa"_s;
        store.append(chainRun);
        store.append(step);
        QVERIFY(std::abs(store.usageScore(u"chain:5be0c1aa"_s) - 1.0) < 1e-9);
        QVERIFY(std::abs(store.usageScore(c) - 2.0) < 1e-9);
        QCOMPARE(store.mostUsed(1), QStringList{c});
    }

    void clearKeyIncludesSteps()
    {
        const QString token = u"hist0015"_s;
        HistoryStore store;
        open(store, token);
        const QString a = u"/opt/a.sh"_s, b = u"/opt/b.sh"_s;
        store.append(rec(u"a1"_s, a, 1));
        HistoryRecord chainRun = rec(u"ch"_s, u"chain:c1"_s, 2);
        chainRun.itemKind = u"chain"_s;
        store.append(chainRun);
        for (const QString &key : {a, b}) {
            HistoryRecord step = rec(u"ch"_s, key, 3);
            step.parentRunId = u"ch"_s;
            step.runId = u"st-"_s + QFileInfo(key).baseName();
            step.chainId = u"c1"_s;
            store.append(step);
        }
        store.append(rec(u"b1"_s, b, 4));
        QCOMPARE(store.recordCount(), 5);
        QSignalSpy changed(&store, &HistoryStore::statsChanged);
        store.clear(a);
        QCOMPARE(store.recordCount(), 3);
        for (const HistoryRecord &r : store.records()) {
            QVERIFY(r.key != a);
        }
        QCOMPARE(store.statsFor(a).count, 0);
        QCOMPARE(store.statsFor(b).count, 2);
        QVERIFY(changed.constLast().at(0).toStringList().isEmpty());
        QTRY_COMPARE(fileRunIds(m_paths.historyFile(token)), (QStringList{u"ch"_s, u"st-b"_s, u"b1"_s}));
        // a cleared run may be recorded again
        store.append(rec(u"a1"_s, a, 5));
        QCOMPARE(store.statsFor(a).count, 1);

        // clearAll empties the file and deletes stats.json; logs are never touched here
        const QString logFile = m_paths.logDir(token, u"0123456789ab"_s) + u"/x.log"_s;
        writeFile(logFile, "log");
        QTRY_VERIFY(QFile::exists(m_paths.statsFile(token)));
        store.clearAll();
        QCOMPARE(store.recordCount(), 0);
        QVERIFY(!QFile::exists(m_paths.statsFile(token)));
        QTRY_COMPARE(QFileInfo(m_paths.historyFile(token)).size(), 0);
        QVERIFY(QFile::exists(logFile));
        QCOMPARE(store.statsFor(b), ItemStats());
    }

    void clearBeforeLoadIsApplied()
    {
        const QString token = u"hist0016"_s;
        writeFile(m_paths.historyFile(token), line(rec(u"a1"_s, u"/opt/a.sh"_s, 1)) + line(rec(u"b1"_s, u"/opt/b.sh"_s, 2)));
        HistoryStore store;
        store.setPaths(m_paths);
        store.setToken(token);
        store.clear(u"/opt/a.sh"_s);
        QTRY_VERIFY(store.available());
        QTRY_COMPARE(store.recordCount(), 1);
        QTRY_COMPARE(fileRunIds(m_paths.historyFile(token)), QStringList{u"b1"_s});
    }

    void historyModelFilters()
    {
        HistoryStore store;
        open(store, u"hist0017"_s);
        const QString a = u"/opt/a.sh"_s, b = u"/opt/b.sh"_s;
        Test::TempTree tree;
        HistoryRecord a1 = rec(u"a1"_s, a, 1000);
        a1.logPath = tree.write(u"a1.log"_s, "x");
        store.append(a1);
        store.append(rec(u"a2"_s, a, 2000, u"failed"_s));
        store.append(rec(u"b1"_s, b, 3000));
        HistoryRecord chainRun = rec(u"ch"_s, u"chain:c1"_s, 4000);
        chainRun.itemKind = u"chain"_s;
        chainRun.chainId = u"c1"_s;
        store.append(chainRun);
        HistoryRecord stepA = rec(u"sa"_s, a, 4001);
        stepA.parentRunId = u"ch"_s;
        stepA.chainId = u"c1"_s;
        store.append(stepA);
        HistoryRecord stepB = rec(u"sb"_s, b, 4002, u"failed"_s);
        stepB.parentRunId = u"ch"_s;
        stepB.chainId = u"c1"_s;
        store.append(stepB);

        HistoryModel model;
        QCOMPARE(model.limit(), 200);
        QCOMPARE(model.outcomeFilter(), u"all"_s);
        QCOMPARE(model.includeSteps(), false);
        model.setStore(&store);
        auto ids = [&model]() {
            QStringList list;
            for (int i = 0; i < model.rowCount(); ++i) {
                list.append(model.data(model.index(i), HistoryModel::RunIdRole).toString());
            }
            return list;
        };
        QCOMPARE(ids(), (QStringList{u"ch"_s, u"b1"_s, u"a2"_s, u"a1"_s})); // newest first, no steps
        QCOMPARE(model.property("count").toInt(), 4);

        model.setItemKey(a);
        QCOMPARE(model.includeSteps(), true); // default follows itemKey
        QCOMPARE(ids(), (QStringList{u"sa"_s, u"a2"_s, u"a1"_s}));
        model.setIncludeSteps(false);
        QCOMPARE(ids(), (QStringList{u"a2"_s, u"a1"_s}));
        model.setIncludeSteps(true);

        model.setItemKey(u"chain:c1"_s);
        QCOMPARE(ids(), (QStringList{u"sb"_s, u"sa"_s, u"ch"_s}));

        model.setItemKey({});
        model.setIncludeSteps(true);
        QCOMPARE(ids().size(), 6);
        model.setLimit(2);
        QCOMPARE(ids(), (QStringList{u"sb"_s, u"sa"_s}));
        model.setLimit(200);

        // outcome filter by class (expectations through Outcome::classOf)
        model.setOutcomeFilter(u"failure"_s);
        QStringList expected;
        for (qsizetype i = store.records().size() - 1; i >= 0; --i) {
            if (Outcome::classOf(store.records().at(i).outcome) == u"failure"_s) {
                expected.append(store.records().at(i).runId);
            }
        }
        QCOMPARE(ids(), expected);
        model.setOutcomeFilter(u"bogus"_s);
        QCOMPARE(model.outcomeFilter(), u"all"_s);

        // roles
        model.setItemKey(a);
        model.setIncludeSteps(false);
        const int row = ids().indexOf(u"a1"_s);
        QCOMPARE(model.data(model.index(row), HistoryModel::LogExistsRole).toBool(), true);
        QCOMPARE(model.data(model.index(0), HistoryModel::LogExistsRole).toBool(), false);
        QCOMPARE(model.data(model.index(row), HistoryModel::OutcomeClassRole).toString(), Outcome::classOf(u"success"_s));
        const QVariantMap got = model.get(row);
        QCOMPARE(got.value(u"runId"_s).toString(), u"a1"_s);
        QCOMPARE(got.value(u"argv"_s).toStringList(), a1.argv);
        QCOMPARE(got.size(), model.roleNames().size());
        QVERIFY(model.get(99).isEmpty());

        // a new record is inserted at the top (no reset)
        QSignalSpy inserted(&model, &QAbstractItemModel::rowsInserted);
        QSignalSpy reset(&model, &QAbstractItemModel::modelReset);
        QSignalSpy count(&model, &HistoryModel::countChanged);
        store.append(rec(u"a3"_s, a, 5000));
        QCOMPARE(inserted.count(), 1);
        QCOMPARE(inserted.at(0).at(1).toInt(), 0);
        QCOMPARE(reset.count(), 0);
        QCOMPARE(count.count(), 1);
        QCOMPARE(ids().constFirst(), u"a3"_s);
        QCOMPARE(model.data(model.index(ids().indexOf(u"a1"_s)), HistoryModel::LogExistsRole).toBool(), true);
        // a record of another item changes nothing
        store.append(rec(u"b2"_s, b, 6000));
        QCOMPARE(inserted.count(), 1);
        QCOMPARE(reset.count(), 0);
        // clearing resets
        store.clear(a);
        QCOMPARE(model.rowCount(), 0);
        QVERIFY(reset.count() >= 1);

        // a destroyed store empties the model
        {
            auto gone = std::make_unique<HistoryStore>();
            open(*gone, u"hist0018"_s);
            gone->append(rec(u"g1"_s, a, 1));
            HistoryModel other;
            other.setStore(gone.get());
            QCOMPARE(other.rowCount(), 1);
            QSignalSpy storeChanged(&other, &HistoryModel::storeChanged);
            gone.reset();
            QCOMPARE(other.rowCount(), 0);
            QCOMPARE(other.store(), nullptr);
            QCOMPARE(storeChanged.count(), 1);
        }
    }
};

QTEST_GUILESS_MAIN(TestHistory)
#include "tst_history.moc"
