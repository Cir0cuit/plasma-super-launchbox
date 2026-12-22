// SPDX-License-Identifier: GPL-2.0-or-later
//
// Opt-in integration test against the real systemd user manager: DBusSystemdClient + RunTracker +
// LogStore run a detached item with a file log, a headless item with prompted arguments and a
// failing exit code, and an item in service mode with limits and Restart=on-failure until the start
// limit, all with `/bin/sh -c` programs, and a terminal item with test/stubs/fake-term in `exec`
// mode and the real slb-run, checking the status protocol and the exact exit codes end to end.
//
// Registered only with -DSLB_INTEGRATION_TESTS=ON (label `integration`). Units are named
// app-superlaunchbox-zztest00_* (TestGuard allows only these on the real bus) and are stopped and
// reset at the end of every case; run directories and logs live under the test's scratch home,
// never in the real $XDG_RUNTIME_DIR. Afterwards
//   systemctl --user list-units 'app-superlaunchbox-zztest00*' --all
// must list nothing.

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>
#include <QTest>

#include "dbussystemdclient.h"
#include "fixtures.h"
#include "history.h"
#include "logstore.h"
#include "notifier.h"
#include "runtracker.h"

using namespace SLB;
using Bus = SystemdClient::Bus;
using UnitState = SystemdClient::UnitState;

namespace
{
const QString kToken = QStringLiteral("zztest00");
const QString kPattern = QStringLiteral("app-superlaunchbox-zztest00_*");

QString rid(int n)
{
    return QStringLiteral("%1%2").arg(QDateTime::currentMSecsSinceEpoch() % 0xffffff, 6, 16, QLatin1Char('0')).arg(n, 10, 16, QLatin1Char('0'));
}

QString iid(int n)
{
    return QStringLiteral("%1").arg(n, 12, 16, QLatin1Char('0'));
}

QString unitName(const QString &item, const QString &instance)
{
    return QStringLiteral("app-superlaunchbox-%1_%2@%3.service").arg(kToken, item, instance);
}

QByteArray readFile(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

QStringList baseEnvironment()
{
    QStringList env;
    for (const char *name : {"PATH", "LANG", "HOME"}) {
        const QByteArray value = qgetenv(name);
        if (!value.isEmpty()) {
            env.append(QString::fromLatin1(name) + QLatin1Char('=') + QString::fromLocal8Bit(value));
        }
    }
    return env;
}
}

class TestSystemdIntegration : public QObject
{
    Q_OBJECT

private:
    Paths m_paths;
    std::unique_ptr<DBusSystemdClient> m_systemd;
    std::unique_ptr<LogStore> m_logs;
    std::unique_ptr<HistoryStore> m_history;
    std::unique_ptr<Notifier> m_notifier;
    std::unique_ptr<RunTracker> m_runs;
    Test::TempTree m_tree;

    LaunchPlan plan(int n, const QStringList &argv, const QString &mode)
    {
        LaunchPlan p;
        p.kind = LaunchPlan::Kind::UserUnit;
        p.runId = rid(n);
        p.itemId = iid(n);
        p.itemKey = QStringLiteral("/tmp/zztest/item%1").arg(n);
        p.itemName = QStringLiteral("Integration %1").arg(n);
        p.primary.name = unitName(p.itemId, p.runId);
        p.primary.description = QStringLiteral("Super Launchbox: %1").arg(p.itemName);
        p.primary.slice = QStringLiteral("app-superlaunchbox.slice");
        p.primary.execArgv = argv;
        p.primary.workingDirectory = QDir::tempPath();
        p.primary.environment = baseEnvironment();
        p.primary.syslogIdentifier = QStringLiteral("slb-%1-%2").arg(p.itemId, p.runId);
        p.trackedUnit = p.primary.name;
        p.runDir = m_paths.runDir(kToken, p.runId);
        p.logPath = m_paths.logFile(kToken, p.itemId, QDateTime::currentDateTimeUtc(), p.runId);
        p.primary.outputMode = QStringLiteral("file");
        p.primary.outputFile = p.logPath;
        p.displayArgv = argv;
        p.mode = mode;
        p.stopTimeoutSec = 5;
        return p;
    }

    RunRecord record(const LaunchPlan &p, const QString &kind = QStringLiteral("unit"))
    {
        RunRecord r;
        r.runId = p.runId;
        r.token = kToken;
        r.itemKey = p.itemKey;
        r.itemId = p.itemId;
        r.itemName = p.itemName;
        r.kind = kind;
        r.mode = p.mode;
        r.primaryUnit = p.primary.name;
        r.trackedUnit = p.trackedUnit;
        r.logPath = p.logPath;
        r.startMs = QDateTime::currentMSecsSinceEpoch() - 5000; // never "handedOff"
        r.displayArgv = p.displayArgv;
        r.runDir = p.runDir;
        r.notify = QStringLiteral("never");
        r.stopTimeoutSec = 5;
        return r;
    }

    bool start(const LaunchPlan &p, const RunRecord &r)
    {
        bool called = false, ok = false;
        QString code;
        m_runs->start(p, r, [&](bool success, const QString &c, const QStringList &) {
            called = true;
            ok = success;
            code = c;
        });
        if (!QTest::qWaitFor([&called]() { return called; }, 20000)) {
            qWarning() << "start did not answer";
            return false;
        }
        if (!ok) {
            qWarning() << "start failed:" << code;
        }
        return ok;
    }

    QString field(const QString &runId, const char *name) const
    {
        return m_runs->run(runId).value(QString::fromLatin1(name)).toString();
    }

    /// Stops and resets every zztest00 unit; true when none is left.
    bool cleanUp()
    {
        bool listed = false;
        QList<UnitState> units;
        m_systemd->listUnits(Bus::Session, {kPattern}, [&](QList<UnitState> list) {
            units = list;
            listed = true;
        });
        if (!QTest::qWaitFor([&listed]() { return listed; }, 10000)) {
            return false;
        }
        int pending = 0;
        for (const UnitState &u : std::as_const(units)) {
            pending += 2;
            m_systemd->stopUnit(Bus::Session, u.name, [&pending](bool, const QString &, const QString &) { --pending; });
            m_systemd->resetFailedUnit(Bus::Session, u.name, [&pending](bool, const QString &, const QString &) { --pending; });
        }
        if (!QTest::qWaitFor([&pending]() { return pending == 0; }, 10000)) {
            return false;
        }
        QTest::qWait(500);
        listed = false;
        m_systemd->listUnits(Bus::Session, {kPattern}, [&](QList<UnitState> list) {
            units = list;
            listed = true;
        });
        if (!QTest::qWaitFor([&listed]() { return listed; }, 10000)) {
            return false;
        }
        return units.isEmpty();
    }

private Q_SLOTS:
    void initTestCase()
    {
        QCOMPARE(qEnvironmentVariableIntValue("SLB_TEST_INTEGRATION"), 1);
        m_paths = Test::scratchPaths();
        m_paths.runtimeBase = m_tree.mkdir(QStringLiteral("runtime"), 0700); // never the real $XDG_RUNTIME_DIR
        m_systemd = std::make_unique<DBusSystemdClient>();
        m_logs = std::make_unique<LogStore>();
        m_logs->setPaths(m_paths);
        m_logs->setToken(kToken);
        m_history = std::make_unique<HistoryStore>();
        m_notifier = std::make_unique<Notifier>();
        m_runs = std::make_unique<RunTracker>(m_systemd.get(), m_logs.get(), m_history.get(), m_notifier.get());
        m_runs->setPaths(m_paths);
        m_systemd->available(Bus::Session);
        if (!QTest::qWaitFor([this]() { return m_systemd->available(Bus::Session); }, 5000)) {
            QSKIP("no systemd user manager on the session bus");
        }
        m_runs->setToken(kToken);
        QTRY_VERIFY_WITH_TIMEOUT(m_runs->reattached(), 15000);
        QVERIFY(cleanUp());
    }

    void cleanup()
    {
        QVERIFY(cleanUp());
    }

    void cleanupTestCase()
    {
        if (m_systemd) {
            QVERIFY(cleanUp());
        }
    }

    void example1Detached()
    {
        const LaunchPlan p = plan(1, {QStringLiteral("/bin/sh"), QStringLiteral("-c"), QStringLiteral("echo hello from the unit; sleep 1")}, QStringLiteral("detached"));
        QVERIFY(start(p, record(p)));
        QTRY_COMPARE_WITH_TIMEOUT(field(p.runId, "state"), QStringLiteral("finished"), 20000);
        QCOMPARE(field(p.runId, "outcome"), QStringLiteral("success"));
        const QByteArray log = readFile(p.logPath);
        QVERIFY2(log.contains("hello from the unit\n"), log.constData());
        QVERIFY(log.contains("\n# ---- "));
    }

    void example3HeadlessWithArguments()
    {
        LaunchPlan p = plan(3, {QStringLiteral("/bin/sh"), QStringLiteral("-c"), QStringLiteral("echo \"$1\"; exit 3"), QStringLiteral("sh"),
                                QStringLiteral("--input=a b")},
                            QStringLiteral("headless"));
        p.primary.unsetEnvironment = {QStringLiteral("DISPLAY"), QStringLiteral("WAYLAND_DISPLAY")};
        QVERIFY(start(p, record(p)));
        QTRY_COMPARE_WITH_TIMEOUT(field(p.runId, "state"), QStringLiteral("finished"), 20000);
        QCOMPARE(field(p.runId, "outcome"), QStringLiteral("failed"));
        QCOMPARE(m_runs->run(p.runId).value(QStringLiteral("exitCode")).toInt(), 3);
        QVERIFY(readFile(p.logPath).contains("--input=a b\n"));
    }

    void example5ServiceWithRestart()
    {
        LaunchPlan p = plan(5, {QStringLiteral("/bin/sh"), QStringLiteral("-c"), QStringLiteral("echo attempt; exit 2")}, QStringLiteral("service"));
        p.primary.nice = 5;
        p.primary.ioClass = 3;
        p.primary.restart = QStringLiteral("on-failure");
        p.primary.restartUSec = 100'000;
        p.primary.startLimitIntervalUSec = 60'000'000;
        p.primary.startLimitBurst = 3;
        QVERIFY(start(p, record(p)));
        QTRY_COMPARE_WITH_TIMEOUT(field(p.runId, "state"), QStringLiteral("finished"), 30000);
        QCOMPARE(field(p.runId, "outcome"), QStringLiteral("failed"));
        QCOMPARE(m_runs->run(p.runId).value(QStringLiteral("exitCode")).toInt(), 2);
        QVERIFY(readFile(p.logPath).count("attempt\n") >= 2); // it restarted
    }

    void stopRunningUnit()
    {
        const LaunchPlan p = plan(6, {QStringLiteral("/bin/sh"), QStringLiteral("-c"), QStringLiteral("sleep 60")}, QStringLiteral("detached"));
        QVERIFY(start(p, record(p)));
        QTRY_COMPARE_WITH_TIMEOUT(field(p.runId, "state"), QStringLiteral("running"), 20000);
        m_runs->stop(p.runId);
        QTRY_COMPARE_WITH_TIMEOUT(field(p.runId, "state"), QStringLiteral("finished"), 20000);
        QCOMPARE(field(p.runId, "outcome"), QStringLiteral("stopped"));
    }

    void example2TerminalWithFakeTerm()
    {
        const QString fakeTerm = qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/fake-term");
        const QString slbRun = qEnvironmentVariable("SLB_SOURCE_DIR") + QStringLiteral("/src/scripts/slb-run");
        const QString systemdRun = QStandardPaths::findExecutable(QStringLiteral("systemd-run"));
        if (!QFileInfo::exists(fakeTerm) || !QFileInfo::exists(slbRun) || systemdRun.isEmpty()) {
            QSKIP("fake-term, slb-run or systemd-run missing");
        }
        LaunchPlan p = plan(2, {}, QStringLiteral("terminal"));
        p.kind = LaunchPlan::Kind::Terminal;
        const QString inner = p.primary.name;
        p.primary.name = QStringLiteral("app-superlaunchbox-%1_%2@%3-term.service").arg(kToken, p.itemId, p.runId);
        p.primary.execArgv = {fakeTerm, slbRun, p.runDir}; // fake-term execs its arguments as they are
        p.primary.remainAfterExit = false;
        p.primary.environment.append(QStringLiteral("SLB_STUB_FAKE_TERM=exec"));
        p.primary.environment.append(QStringLiteral("SLB_STUB_LOG=") + m_tree.path(QStringLiteral("stub.log")));
        p.primary.outputFile = p.runDir + QStringLiteral("/term.log");
        p.trackedUnit = inner;
        p.outerUnit = p.primary.name;
        p.logPath.clear();
        p.hold = QStringLiteral("never");
        const QByteArray launch = "#!/bin/sh\nexec " + systemdRun.toUtf8() + " --user --pty --quiet --expand-environment=no --unit=" + inner.toUtf8()
            + " --description='Super Launchbox: Integration 2' --slice=app-superlaunchbox.slice -p Type=exec -p ExitType=cgroup -- /bin/sh -c 'exit 4'\n";
        p.runDirFiles = {FileToWrite{QStringLiteral("launch.sh"), launch, 0700}, FileToWrite{QStringLiteral("hold"), "never\n", 0600},
                         FileToWrite{QStringLiteral("holdaction"), "prompt\n", 0600}};
        RunRecord r = record(p, QStringLiteral("terminal"));
        QVERIFY(start(p, r));
        QTRY_COMPARE_WITH_TIMEOUT(field(p.runId, "state"), QStringLiteral("finished"), 30000);
        QCOMPARE(field(p.runId, "outcome"), QStringLiteral("failed"));
        QCOMPARE(m_runs->run(p.runId).value(QStringLiteral("exitCode")).toInt(), 4);
        QCOMPARE(readFile(p.runDir + QStringLiteral("/status")).trimmed(), QByteArray("4")); // the status protocol of slb-run
        QVERIFY(QFileInfo::exists(p.runDir + QStringLiteral("/started")));
    }
};

QTEST_GUILESS_MAIN(TestSystemdIntegration)
#include "tst_systemd_integration.moc"
