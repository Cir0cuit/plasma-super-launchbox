// SPDX-License-Identifier: GPL-2.0-or-later
//
// LogStore: directory and file modes, the header (sanitised, control characters escaped,
// separator), O_EXCL, the cap with a concurrent O_APPEND writer (no NUL bytes, header + marker +
// tail from a line start), retention per item with active paths, the total cap, the footer, the
// root relay (64 KiB chunks, recreated once after deletion), lastLines, foreign files never
// deleted, and a state directory that is not ours.

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSignalSpy>
#include <QRegularExpression>
#include <QTest>
#include <QTimeZone>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fixtures.h"
#include "logstore.h"

using namespace SLB;

namespace
{
const QString kToken = QStringLiteral("tok12345");
const QString kItem = QStringLiteral("aaaaaaaaaa01");

int modeOf(const QString &path)
{
    struct stat st;
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

QByteArray readFile(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return f.readAll();
}

QString runIdFor(int n)
{
    return QStringLiteral("%1").arg(n, 16, 16, QLatin1Char('0'));
}

struct Fixture {
    Paths paths = Test::scratchPaths();
    LogStore logs;

    Fixture()
    {
        logs.setPaths(paths);
        logs.setToken(kToken);
    }

    /// A plan/record pair whose log starts at `startUtc`.
    std::pair<LaunchPlan, RunRecord> run(int n, const QDateTime &startUtc, const QString &item = kItem, const QByteArray &header = {})
    {
        LaunchPlan plan;
        plan.runId = runIdFor(n);
        plan.itemId = item;
        plan.itemName = QStringLiteral("Backup");
        plan.logPath = paths.logFile(kToken, item, startUtc, plan.runId);
        plan.logHeader = header.isEmpty() ? QByteArray("# Super Launchbox · Backup\n# run " + plan.runId.toUtf8()
                                                       + " · started 2026-10-19 14:30:05 CEST · mode detached\n# command: /bin/true\n"
                                                         "# working directory: /tmp\n# ----\n")
                                          : header;
        plan.displayArgv = {QStringLiteral("/bin/true")};
        plan.mode = QStringLiteral("detached");
        RunRecord rec;
        rec.runId = plan.runId;
        rec.token = kToken;
        rec.itemId = item;
        rec.itemName = plan.itemName;
        rec.mode = plan.mode;
        rec.startMs = startUtc.toMSecsSinceEpoch();
        return {plan, rec};
    }

    QString begin(int n, const QDateTime &startUtc, const QString &item = kItem)
    {
        auto [plan, rec] = run(n, startUtc, item);
        QString error;
        if (!logs.beginRun(plan, rec, &error)) {
            qWarning() << "beginRun failed:" << error;
            return {};
        }
        return plan.logPath;
    }
};

QDateTime at(int minutes)
{
    return QDateTime(QDate(2026, 10, 19), QTime(10, 0), QTimeZone::UTC).addSecs(qint64(minutes) * 60);
}
}

class TestLogStore : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void init()
    {
        QDir(Test::scratchPaths().stateBase).removeRecursively();
    }

    void conventions()
    {
        SLB_REQUIRE_CONVENTIONS(LogStore::staticMetaObject);
    }

    void headerAndModes()
    {
        Fixture f;
        const QString path = f.begin(1, at(0));
        QVERIFY(!path.isEmpty());
        QCOMPARE(modeOf(f.paths.stateBase), 0700);
        QCOMPARE(modeOf(f.paths.stateDir(kToken)), 0700);
        QCOMPARE(modeOf(f.paths.stateDir(kToken) + QStringLiteral("/logs")), 0700);
        QCOMPARE(modeOf(f.paths.logDir(kToken, kItem)), 0700);
        QCOMPARE(modeOf(path), 0600);
        QVERIFY(QFileInfo(path).fileName().endsWith(QStringLiteral("-%1.log").arg(runIdFor(1))));
        const QByteArray content = readFile(path);
        QVERIFY(content.startsWith("# Super Launchbox · Backup\n# run "));
        QVERIFY(content.endsWith("# ----\n"));
        QCOMPARE(f.logs.bodySize(path), 0);
        QVERIFY(f.logs.available());
    }

    void exclusiveCreate()
    {
        Fixture f;
        auto [plan, rec] = f.run(1, at(0));
        QString error;
        QVERIFY(f.logs.beginRun(plan, rec, &error));
        QVERIFY(!f.logs.beginRun(plan, rec, &error)); // O_EXCL: an existing file is an error
        QVERIFY(!error.isEmpty());
    }

    void headerSanitised()
    {
        Fixture f;
        auto [plan, rec] = f.run(2, at(0), kItem, QByteArray("# Super Launchbox · evil\nname\twith\x01" "ctl\n# command: x\n"));
        QString error;
        QVERIFY(f.logs.beginRun(plan, rec, &error));
        const QList<QByteArray> lines = readFile(plan.logPath).split('\n');
        // every line of the header starts with "# ", the separator is added, controls are escaped
        QCOMPARE(lines.value(0), QByteArray("# Super Launchbox · evil"));
        QCOMPARE(lines.value(1), QByteArray("# name\\twith\\x01ctl"));
        QCOMPARE(lines.value(2), QByteArray("# command: x"));
        QCOMPARE(lines.value(3), QByteArray("# ----"));
        QCOMPARE(lines.size(), 5); // trailing ""
    }

    void headerRenderedWhenMissing()
    {
        Fixture f;
        auto [plan, rec] = f.run(3, at(0));
        plan.logHeader.clear();
        rec.itemName = QStringLiteral("Line\nbreak");
        plan.displayArgv = {QStringLiteral("/bin/echo"), QStringLiteral("a b")};
        plan.primary.workingDirectory = QStringLiteral("/tmp");
        QString error;
        QVERIFY(f.logs.beginRun(plan, rec, &error));
        const QByteArray content = readFile(plan.logPath);
        QVERIFY(content.startsWith("# Super Launchbox · Line\\nbreak\n# run " + runIdFor(3).toUtf8() + " · started "));
        QVERIFY(content.contains("# command: /bin/echo 'a b'\n"));
        QVERIFY(content.contains("# working directory: /tmp\n"));
        QVERIFY(content.endsWith("\n# ----\n"));
        for (const QByteArray &line : content.split('\n')) {
            QVERIFY(line.isEmpty() || line.startsWith("# "));
        }
    }

    void capWithAppendWriter()
    {
        Fixture f;
        LogStore::Limits limits;
        limits.maxRunBytes = 4096;
        limits.keepTailBytes = 1024;
        f.logs.setLimits(limits);
        const QString path = f.begin(4, at(0));
        const QByteArray header = readFile(path);
        // systemd's writer: an O_APPEND fd that stays open across the truncation
        const int fd = ::open(QFile::encodeName(path).constData(), O_WRONLY | O_APPEND | O_CLOEXEC);
        QVERIFY(fd >= 0);
        QByteArray body;
        for (int i = 0; i < 1000; ++i) {
            body += QByteArray("line ") + QByteArray::number(i) + '\n';
        }
        QVERIFY(::write(fd, body.constData(), size_t(body.size())) == body.size());
        f.logs.enforceCap(path);
        QByteArray after = readFile(path);
        QVERIFY(after.startsWith(header));
        QVERIFY2(after.mid(header.size()).startsWith("# [… older output removed by Super Launchbox: limit 0.0 MiB …]\n"), after.left(400).constData());
        const qsizetype markerEnd = after.indexOf('\n', header.size()) + 1;
        const QByteArray tail = after.mid(markerEnd);
        QVERIFY(tail.size() <= 1024);
        QVERIFY(tail.startsWith("line ")); // starts at a line start
        QVERIFY(tail.endsWith("line 999\n"));
        // the writer goes on: its writes land at the new end, no NUL holes
        const QByteArray more = "more output\n";
        QVERIFY(::write(fd, more.constData(), size_t(more.size())) == more.size());
        ::close(fd);
        after = readFile(path);
        QVERIFY(!after.contains('\0'));
        QVERIFY(after.endsWith("line 999\nmore output\n"));
        QCOMPARE(f.logs.bodySize(path), after.size() - header.size());
        // below the cap nothing changes
        const QByteArray before = readFile(path);
        f.logs.enforceCap(path);
        QCOMPARE(readFile(path), before);
    }

    void neverTruncatesBelowKeepTail()
    {
        Fixture f;
        LogStore::Limits limits;
        limits.maxRunBytes = 2000;
        limits.keepTailBytes = 1500;
        f.logs.setLimits(limits);
        const QString path = f.begin(5, at(0));
        QFile file(path);
        QVERIFY(file.open(QIODevice::Append));
        for (int i = 0; i < 300; ++i) {
            file.write(QByteArray("0123456789\n"));
        }
        file.close();
        f.logs.enforceCap(path);
        const QByteArray after = readFile(path);
        const qsizetype markerEnd = after.indexOf("…]\n") + int(qstrlen("…]\n"));
        QVERIFY(markerEnd > 0);
        QVERIFY(after.size() - markerEnd >= 1500 - 11); // only the partial first line of the tail is dropped
    }

    void retentionKeepsNewestAndActive()
    {
        Fixture f;
        LogStore::Limits limits;
        limits.keepRuns = 2;
        f.logs.setLimits(limits);
        const QString oldest = f.begin(10, at(0));
        const QString second = f.begin(11, at(1));
        // a foreign file in the item's directory is never touched
        const QString foreign = f.paths.logDir(kToken, kItem) + QStringLiteral("/notes.txt");
        QFile foreignFile(foreign);
        QVERIFY(foreignFile.open(QIODevice::WriteOnly));
        foreignFile.write("mine");
        foreignFile.close();
        f.logs.setActivePaths({oldest});
        const QString third = f.begin(12, at(2));
        const QString fourth = f.begin(13, at(3));
        QVERIFY(QFile::exists(oldest)); // active: kept beyond keepRuns
        QVERIFY(!QFile::exists(second));
        QVERIFY(QFile::exists(third));
        QVERIFY(QFile::exists(fourth));
        QVERIFY(QFile::exists(foreign));
        f.logs.setActivePaths({});
        f.begin(14, at(4));
        QVERIFY(!QFile::exists(oldest));
        QVERIFY(!QFile::exists(third));
        QVERIFY(QFile::exists(fourth));
    }

    void totalCap()
    {
        Fixture f;
        LogStore::Limits limits;
        limits.keepRuns = 10;
        limits.totalBytes = 3000;
        f.logs.setLimits(limits);
        QStringList paths;
        for (int i = 0; i < 4; ++i) {
            const QString p = f.begin(20 + i, at(i), i % 2 ? QStringLiteral("bbbbbbbbbb02") : kItem);
            QFile file(p);
            QVERIFY(file.open(QIODevice::Append));
            file.write(QByteArray(1000, 'x'));
            file.close();
            paths.append(p);
        }
        f.logs.setActivePaths({paths.at(0)}); // the oldest is active: never deleted
        QSignalSpy total(&f.logs, &LogStore::totalBytesChanged);
        f.logs.prune();
        QTRY_VERIFY(!QFile::exists(paths.at(1)));
        QTRY_VERIFY(f.logs.totalBytes() > 0);
        QVERIFY(f.logs.totalBytes() <= 3000);
        QVERIFY(QFile::exists(paths.at(0)));
        QVERIFY(QFile::exists(paths.at(3)));
        // an item directory that became empty is removed
        f.logs.setActivePaths({});
        limits.totalBytes = 0;
        f.logs.setLimits(limits);
        f.logs.refresh();
        QTRY_VERIFY(!QFileInfo::exists(f.paths.logDir(kToken, QStringLiteral("bbbbbbbbbb02"))));
        QTRY_VERIFY(!QFileInfo::exists(f.paths.logDir(kToken, kItem)));
    }

    void footer()
    {
        Fixture f;
        const QString path = f.begin(30, at(0));
        QFile file(path);
        QVERIFY(file.open(QIODevice::Append));
        file.write("partial line without newline");
        file.close();
        f.logs.appendFooter(path, QStringLiteral("# ---- 2026-10-19 12:00:00 · Failed with exit code 2 · after 3 seconds"));
        const QByteArray content = readFile(path);
        QVERIFY(content.endsWith("partial line without newline\n# ---- 2026-10-19 12:00:00 · Failed with exit code 2 · after 3 seconds\n"));
        // a footer never breaks into a line without "# "
        f.logs.appendFooter(path, QStringLiteral("bad\nfooter"));
        QVERIFY(readFile(path).endsWith("\n# bad\\nfooter\n"));
    }

    void relayInChunks()
    {
        Fixture f;
        const QString path = f.begin(40, at(0));
        const qint64 headerSize = readFile(path).size();
        QByteArray big;
        for (int i = 0; i < 20000; ++i) {
            big += QByteArray::number(i) + '\n';
        }
        QVERIFY(big.size() > 64 * 1024);
        f.logs.append(path, big);
        f.logs.append(path, "after\n");
        // the first chunk is written at once (≤ 64 KiB), the rest on later event-loop turns
        QVERIFY(QFileInfo(path).size() <= headerSize + 64 * 1024);
        QTRY_COMPARE(QFileInfo(path).size(), headerSize + big.size() + 6);
        QVERIFY(readFile(path).endsWith("19999\nafter\n"));
        QCOMPARE(f.logs.bodySize(path), big.size() + 6);
    }

    void relayRecreatesDeletedFileOnce()
    {
        Fixture f;
        const QString path = f.begin(41, at(0));
        f.logs.append(path, "one\n");
        QTRY_VERIFY(readFile(path).endsWith("one\n"));
        QVERIFY(QFile::remove(path));
        f.logs.append(path, "two\n");
        QTRY_COMPARE(readFile(path), QByteArray("two\n"));
        QCOMPARE(modeOf(path), 0600);
        QVERIFY(QFile::remove(path));
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(QStringLiteral("stopped relaying output")));
        f.logs.append(path, "three\n");
        QTest::qWait(50);
        QVERIFY(!QFile::exists(path)); // relaying stopped for this run
        f.logs.append(path, "four\n");
        QTest::qWait(20);
        QVERIFY(!QFile::exists(path));
    }

    void footerAfterPendingRelay()
    {
        Fixture f;
        const QString path = f.begin(42, at(0));
        const qsizetype headerSize = readFile(path).size();
        f.logs.append(path, QByteArray(200 * 1024, 'y'));
        f.logs.appendFooter(path, QStringLiteral("# ---- end"));
        const QByteArray content = readFile(path);
        QVERIFY(content.endsWith(QByteArray(10, 'y') + "\n# ---- end\n"));
        QCOMPARE(content.mid(headerSize).count('y'), 200 * 1024);
    }

    void lastLines()
    {
        Fixture f;
        const QString path = f.begin(50, at(0));
        QFile file(path);
        QVERIFY(file.open(QIODevice::Append));
        file.write("first\n\x1b[31mred\x1b[0m line\nprogress 10%\rprogress 100%\nlast\n");
        file.close();
        f.logs.appendFooter(path, QStringLiteral("# ---- 2026-10-19 12:00:00 · Finished · after 1 second"));
        QCOMPARE(f.logs.lastLines(path, 10, 1000), QStringLiteral("first\nred line\nprogress 100%\nlast"));
        QCOMPARE(f.logs.lastLines(path, 2, 1000), QStringLiteral("progress 100%\nlast"));
        QCOMPARE(f.logs.lastLines(path, 10, 5), QStringLiteral("…last"));
        // only a header: nothing to show
        const QString empty = f.begin(51, at(1));
        QCOMPARE(f.logs.lastLines(empty, 5, 100), QString());
    }

    void logFilesAndClear()
    {
        Fixture f;
        const QString key = QStringLiteral("/home/alice/bin/backup.sh");
        // the directory of the key's itemId (UnitNames::itemId)
        const QString itemId = QString::fromLatin1(QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
        const QString a = f.begin(60, at(0), itemId);
        const QString b = f.begin(61, at(5), itemId);
        f.logs.setActivePaths({b});
        const QVariantList files = f.logs.logFiles(key);
        QCOMPARE(files.size(), 2);
        QCOMPARE(files.at(0).toMap().value(QStringLiteral("path")).toString(), b); // newest first
        QCOMPARE(files.at(0).toMap().value(QStringLiteral("runId")).toString(), runIdFor(61));
        QCOMPARE(files.at(0).toMap().value(QStringLiteral("active")).toBool(), true);
        QCOMPARE(files.at(1).toMap().value(QStringLiteral("active")).toBool(), false);
        QSignalSpy changed(&f.logs, &LogStore::logsChanged);
        f.logs.clearLogs(key);
        QVERIFY(!QFile::exists(a));
        QVERIFY(QFile::exists(b)); // active logs are never deleted
        QCOMPARE(changed.size(), 1);
    }

    void stateDirNotOurs()
    {
        Test::TempTree tree;
        Paths paths = Test::scratchPaths();
        QDir().mkpath(paths.stateBase);
        ::chmod(QFile::encodeName(paths.stateBase).constData(), 0700);
        // stateBase/<token> is a symlink: the instance runs without logs
        QVERIFY(QFile::link(tree.mkdir(QStringLiteral("elsewhere"), 0700), paths.stateDir(kToken)));
        LogStore logs;
        logs.setPaths(paths);
        QSignalSpy avail(&logs, &LogStore::availableChanged);
        logs.setToken(kToken);
        QVERIFY(!logs.available());
        QVERIFY(!logs.errorText().isEmpty());
        LaunchPlan plan;
        plan.logPath = paths.logFile(kToken, kItem, at(0), runIdFor(70));
        RunRecord rec;
        rec.token = kToken;
        rec.itemId = kItem;
        rec.runId = runIdFor(70);
        QString error;
        QVERIFY(!logs.beginRun(plan, rec, &error));
        QVERIFY(!error.isEmpty());
        QVERIFY(QDir(tree.path(QStringLiteral("elsewhere"))).isEmpty());
    }

    void unwritableDirectoryFails()
    {
        Fixture f;
        const QString first = f.begin(80, at(0));
        QVERIFY(!first.isEmpty());
        const QString dir = f.paths.logDir(kToken, kItem);
        QVERIFY(::chmod(QFile::encodeName(dir).constData(), 0500) == 0);
        auto [plan, rec] = f.run(81, at(1));
        QString error;
        const bool ok = f.logs.beginRun(plan, rec, &error);
        ::chmod(QFile::encodeName(dir).constData(), 0700);
        QVERIFY(!ok); // R04 for the Launcher: a run never starts with a silently missing log
        QVERIFY(!error.isEmpty());
    }

    void logOutsideTheTokenIsRefused()
    {
        Fixture f;
        auto [plan, rec] = f.run(90, at(0));
        plan.logPath = f.paths.stateBase + QStringLiteral("/other/logs/x/20261019-100000-") + runIdFor(90) + QStringLiteral(".log");
        QString error;
        QVERIFY(!f.logs.beginRun(plan, rec, &error));
        QVERIFY(!QFileInfo::exists(plan.logPath));
    }
};

QTEST_GUILESS_MAIN(TestLogStore)
#include "tst_logstore.moc"
