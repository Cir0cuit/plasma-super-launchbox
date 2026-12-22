// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunTracker live tracking: state transitions, final.json and runFinished, the notification
// decision (final.json "notified"), acknowledgement of finished units, mainExited + processCount
// from a fake cgroup tree, auto-restart, terminal runs (starting → running → holding → finished,
// closed, R11, the 20 s start deadline, hand-off terminals, the status file fallback), chain step
// badges, chain step logs capped and kept active, the poll fallback after a missed signal,
// summaries, coalesced itemsRunStateChanged, dismissing and trimming, handedOff, the manager going
// away, and a token change.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>

#include <sys/stat.h>

#include "apicheck.h"
#include "fakesystemd.h"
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
// ---- shared run-side fixture (the same block is in every tst_runtracker_* file) --------------
const QString kToken = QStringLiteral("tok12345");

[[maybe_unused]] QString rid(int n)
{
    return QStringLiteral("%1").arg(n, 16, 16, QLatin1Char('0'));
}

[[maybe_unused]] QString iid(int n)
{
    return QStringLiteral("%1").arg(n, 12, 16, QLatin1Char('0'));
}

[[maybe_unused]] QString runUnit(const QString &item, const QString &inst)
{
    return QStringLiteral("app-superlaunchbox-%1_%2@%3.service").arg(kToken, item, inst);
}

[[maybe_unused]] QString outerUnit(const QString &item, const QString &inst)
{
    return QStringLiteral("app-superlaunchbox-%1_%2@%3-term.service").arg(kToken, item, inst);
}

[[maybe_unused]] quint64 nowUSec()
{
    return quint64(QDateTime::currentMSecsSinceEpoch()) * 1000;
}

[[maybe_unused]] UnitState unitState(const QString &name, const QString &active, const QString &sub, int code = 0, int status = 0,
                    const QString &result = QStringLiteral("success"))
{
    UnitState st;
    st.name = name;
    st.loaded = true;
    st.activeState = active;
    st.subState = sub;
    st.result = result;
    st.execMainCode = code;
    st.execMainStatus = status;
    st.activeEnterUSec = nowUSec() - 1000;
    if (active == QLatin1String("inactive") || active == QLatin1String("failed") || sub == QLatin1String("exited")) {
        st.inactiveEnterUSec = nowUSec();
    }
    if (active == QLatin1String("active") && sub == QLatin1String("running")) {
        st.mainPid = 4242;
    }
    return st;
}

[[maybe_unused]] UnitState running(const QString &name)
{
    return unitState(name, QStringLiteral("active"), QStringLiteral("running"));
}

[[maybe_unused]] UnitState exitedOk(const QString &name)
{
    return unitState(name, QStringLiteral("active"), QStringLiteral("exited"), 1, 0);
}

[[maybe_unused]] UnitState failedWith(const QString &name, int status)
{
    return unitState(name, QStringLiteral("failed"), QStringLiteral("failed"), 1, status, QStringLiteral("exit-code"));
}

[[maybe_unused]] LaunchPlan userPlan(const Paths &paths, int n, int item = 1, bool log = true)
{
    LaunchPlan p;
    p.kind = LaunchPlan::Kind::UserUnit;
    p.runId = rid(n);
    p.itemId = iid(item);
    p.itemKey = QStringLiteral("/home/alice/bin/item%1").arg(item);
    p.itemName = QStringLiteral("Item %1").arg(item);
    p.primary.name = runUnit(p.itemId, p.runId);
    p.primary.description = QStringLiteral("Super Launchbox: Item");
    p.primary.slice = QStringLiteral("app-superlaunchbox.slice");
    p.primary.execArgv = {QStringLiteral("/bin/true")};
    p.trackedUnit = p.primary.name;
    p.runDir = paths.runDir(kToken, p.runId);
    if (log) {
        p.logPath = paths.logFile(kToken, p.itemId, QDateTime::currentDateTimeUtc(), p.runId);
        p.primary.outputFile = p.logPath;
        p.logHeader = QByteArray("# Super Launchbox · Item\n# run ") + p.runId.toUtf8() + " · started x · mode detached\n# ----\n";
    } else {
        p.primary.outputMode = QStringLiteral("journal");
        p.journalIdentifier = QStringLiteral("slb-%1-%2").arg(p.itemId, p.runId);
        p.primary.syslogIdentifier = p.journalIdentifier;
    }
    p.displayArgv = {QStringLiteral("/bin/true")};
    p.mode = QStringLiteral("detached");
    return p;
}

[[maybe_unused]] LaunchPlan terminalPlan(const Paths &paths, int n, int item = 1)
{
    LaunchPlan p = userPlan(paths, n, item, false);
    p.kind = LaunchPlan::Kind::Terminal;
    p.primary.name = outerUnit(p.itemId, p.runId);
    p.primary.remainAfterExit = false;
    p.primary.outputMode = QStringLiteral("file");
    p.primary.outputFile = p.runDir + QStringLiteral("/term.log");
    p.trackedUnit = runUnit(p.itemId, p.runId);
    p.outerUnit = p.primary.name;
    p.journalIdentifier.clear();
    p.hold = QStringLiteral("onerror");
    p.mode = QStringLiteral("terminal");
    p.runDirFiles = {FileToWrite{QStringLiteral("launch.sh"), "#!/bin/sh\nexit 0\n", 0700}, FileToWrite{QStringLiteral("hold"), "onerror\n", 0600},
                     FileToWrite{QStringLiteral("holdaction"), "prompt\n", 0600}};
    return p;
}

[[maybe_unused]] RunRecord recordFor(const LaunchPlan &p)
{
    RunRecord r;
    r.runId = p.runId;
    r.token = kToken;
    r.itemKey = p.itemKey;
    r.itemId = p.itemId;
    r.itemName = p.itemName;
    r.kind = p.kind == LaunchPlan::Kind::Terminal ? QStringLiteral("terminal") : p.kind == LaunchPlan::Kind::Chain ? QStringLiteral("chain") : QStringLiteral("unit");
    r.mode = p.mode;
    r.primaryUnit = p.primary.name;
    r.trackedUnit = p.trackedUnit;
    r.logPath = p.logPath;
    r.journalIdentifier = p.journalIdentifier;
    r.startMs = QDateTime::currentMSecsSinceEpoch();
    r.displayArgv = p.displayArgv;
    r.itemKind = QStringLiteral("elf");
    r.iconName = QStringLiteral("application-x-executable");
    r.unitUser = QStringLiteral("alice");
    r.source = QStringLiteral("ui");
    r.runDir = p.runDir;
    r.notify = QStringLiteral("failure");
    r.stopTimeoutSec = 10;
    return r;
}

[[maybe_unused]] QJsonObject readJson(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QJsonDocument::fromJson(f.readAll()).object();
}

[[maybe_unused]] int modeOf(const QString &path)
{
    struct stat st;
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

struct StartResult {
    bool called = false;
    bool ok = false;
    QString code;
    QStringList args;
};

struct Env {
    Paths paths = Test::scratchPaths();
    Test::FakeSystemdClient sd;
    LogStore logs;
    HistoryStore history;
    Notifier notifier;
    std::unique_ptr<RunTracker> rt;

    explicit Env(bool attach = true)
    {
        QDir(paths.runtimeBase).removeRecursively();
        QDir(paths.stateBase).removeRecursively();
        logs.setPaths(paths);
        logs.setToken(kToken);
        history.setPaths(paths);
        history.setToken(kToken);
        rt = std::make_unique<RunTracker>(&sd, &logs, &history, &notifier);
        rt->setPaths(paths);
        if (attach) {
            rt->setToken(kToken);
        }
    }

    std::shared_ptr<StartResult> start(const LaunchPlan &plan, const RunRecord &rec)
    {
        auto result = std::make_shared<StartResult>();
        rt->start(plan, rec, [result](bool ok, const QString &code, const QStringList &args) {
            result->called = true;
            result->ok = ok;
            result->code = code;
            result->args = args;
        });
        return result;
    }

    QString state(const QString &runId) const
    {
        return rt->run(runId).value(QStringLiteral("state")).toString();
    }

    QVariant role(const QString &runId, const char *name) const
    {
        return rt->run(runId).value(QString::fromLatin1(name));
    }

    QStringList methods() const
    {
        QStringList out;
        for (const auto &c : sd.calls) {
            out.append(c.method + QLatin1Char(' ') + c.name);
        }
        return out;
    }
};
// ---- end of the shared fixture ---------------------------------------------------------------
[[maybe_unused]] void writeRunFile(const QString &runDir, const QString &name, const QByteArray &content)
{
    QFile f(runDir + QLatin1Char('/') + name);
    if (f.open(QIODevice::WriteOnly)) {
        f.write(content);
    }
}
}

class TestRunTrackerLive : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.01"); // 5 s poll → 50 ms, 20 s terminal deadline → 200 ms
    }

    void stateTransitionsAndFinal()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 1);
        env.sd.autoActivate = false;
        QSignalSpy states(env.rt.get(), &RunTracker::runStateChanged);
        QSignalSpy finished(env.rt.get(), &RunTracker::runFinished);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        const QString name = plan.primary.name;
        env.sd.setUnit(Bus::Session, unitState(name, QStringLiteral("activating"), QStringLiteral("start")));
        QCOMPARE(env.state(plan.runId), QStringLiteral("starting"));
        env.sd.setUnit(Bus::Session, running(name));
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QCOMPARE(env.rt->runningCount(), 1);
        env.sd.setUnit(Bus::Session, failedWith(name, 2));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "outcomeClass").toString(), QStringLiteral("failure"));
        QVERIFY(env.role(plan.runId, "outcomeText").toString().contains(QLatin1String("2")));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 2);
        QCOMPARE(env.role(plan.runId, "canStop").toBool(), false);
        QCOMPARE(env.role(plan.runId, "canDismiss").toBool(), true);
        QVERIFY(env.role(plan.runId, "endMs").toLongLong() > 0);
        QCOMPARE(env.rt->runningCount(), 0);
        QCOMPARE(env.rt->finishedCount(), 1);
        QCOMPARE(finished.size(), 1);
        QCOMPARE(finished.constFirst().at(2).toString(), QStringLiteral("failed"));
        QCOMPARE(finished.constFirst().at(3).toInt(), 2);
        QStringList seen;
        for (const auto &s : states) {
            seen.append(s.at(1).toString());
        }
        QCOMPARE(seen, QStringList({QStringLiteral("running"), QStringLiteral("finished")}));
        // final.json (once)
        const QJsonObject final = readJson(plan.runDir + QStringLiteral("/final.json"));
        QCOMPARE(final.value(QStringLiteral("v")).toInt(), 1);
        QCOMPARE(final.value(QStringLiteral("outcome")).toString(), QStringLiteral("failed"));
        QCOMPARE(final.value(QStringLiteral("exitCode")).toInt(), 2);
        QCOMPARE(final.value(QStringLiteral("signal")).toInt(), 0);
        QVERIFY(final.contains(QStringLiteral("endMs")));
        QVERIFY(final.contains(QStringLiteral("detail")));
        QVERIFY(final.contains(QStringLiteral("mainExited")));
        QCOMPARE(final.value(QStringLiteral("notified")).toBool(), true);
        // the footer
        QFile log(plan.logPath);
        QVERIFY(log.open(QIODevice::ReadOnly));
        const QByteArray content = log.readAll();
        QVERIFY2(content.contains("\n# ---- ") && content.contains("Failed (error code 2) · after "), content.constData());
        // the failed unit is reset and stopped, then unwatched
        QTRY_VERIFY(!env.sd.isWatched(Bus::Session, name));
        const QStringList calls = env.methods();
        QVERIFY(calls.indexOf(QStringLiteral("resetFailedUnit ") + name) >= 0);
        QVERIFY(calls.indexOf(QStringLiteral("stopUnit ") + name) > calls.indexOf(QStringLiteral("resetFailedUnit ") + name));
        // a second final state changes nothing (finalised once)
        env.sd.setUnit(Bus::Session, exitedOk(name));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(finished.size(), 1);
    }

    void notificationDecision_data()
    {
        QTest::addColumn<QString>("notify");
        QTest::addColumn<int>("status"); // 0 success, 2 failure, -15 stopped by the user
        QTest::addColumn<QString>("batchId");
        QTest::addColumn<int>("minDuration");
        QTest::addColumn<bool>("notified");
        QTest::newRow("failure/failed") << QStringLiteral("failure") << 2 << QString() << 0 << true;
        QTest::newRow("failure/success") << QStringLiteral("failure") << 0 << QString() << 0 << false;
        QTest::newRow("always/success") << QStringLiteral("always") << 0 << QString() << 0 << true;
        QTest::newRow("always/success too short") << QStringLiteral("always") << 0 << QString() << 3600 << false;
        QTest::newRow("always/failed short") << QStringLiteral("always") << 2 << QString() << 3600 << true;
        QTest::newRow("never/failed") << QStringLiteral("never") << 2 << QString() << 0 << false;
        QTest::newRow("empty = failure") << QString() << 2 << QString() << 0 << true;
        QTest::newRow("neutral (stopped)") << QStringLiteral("always") << -15 << QString() << 0 << false;
        QTest::newRow("batch member") << QStringLiteral("always") << 2 << QStringLiteral("b1") << 0 << false;
    }

    void notificationDecision()
    {
        QFETCH(QString, notify);
        QFETCH(int, status);
        QFETCH(QString, batchId);
        QFETCH(int, minDuration);
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 2, 2, false);
        RunRecord rec = recordFor(plan);
        rec.notify = notify;
        rec.batchId = batchId;
        rec.notifyMinDurationSec = minDuration;
        rec.startMs -= 5000; // not handedOff
        rec.stopRequested = status < 0; // the user pressed Stop
        auto r = env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        if (status < 0) {
            env.sd.setUnit(Bus::Session, unitState(plan.trackedUnit, QStringLiteral("failed"), QStringLiteral("failed"), 2, -status,
                                                   QStringLiteral("signal")));
        } else if (status == 0) {
            env.sd.setUnit(Bus::Session, exitedOk(plan.trackedUnit));
        } else {
            env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, status));
        }
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QTEST(readJson(plan.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), "notified");
    }

    void handedOff()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 3);
        auto r = env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.setUnit(Bus::Session, exitedOk(plan.trackedUnit)); // ended within 1 s, empty log body
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("handedOff"));
        // with output in the log it stays a plain success
        const LaunchPlan plan2 = userPlan(env.paths, 4, 3);
        auto r2 = env.start(plan2, recordFor(plan2));
        QTRY_COMPARE(env.state(plan2.runId), QStringLiteral("running"));
        QFile log(plan2.logPath);
        QVERIFY(log.open(QIODevice::Append));
        log.write("output\n");
        log.close();
        env.sd.setUnit(Bus::Session, exitedOk(plan2.trackedUnit));
        QCOMPARE(env.role(plan2.runId, "outcome").toString(), QStringLiteral("success"));
    }

    void mainExitedAndProcessCount()
    {
        Test::TempTree tree;
        tree.write(QStringLiteral("user.slice/app.slice/x.service/cgroup.procs"), "101\n102\n103\n");
        qputenv("SLB_TEST_CGROUP_ROOT", QFile::encodeName(tree.root()));
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 5);
        auto r = env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        UnitState st = running(plan.trackedUnit);
        st.mainPid = 0;
        st.execMainCode = 1;
        st.execMainStatus = 0;
        st.controlGroup = QStringLiteral("/user.slice/app.slice/x.service");
        env.sd.setUnit(Bus::Session, st);
        QCOMPARE(env.state(plan.runId), QStringLiteral("running")); // ExitType=cgroup: still running
        QCOMPARE(env.role(plan.runId, "mainExited").toBool(), true);
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 0);
        env.rt->refresh(); // the poll reads cgroup.procs
        QTRY_COMPARE(env.role(plan.runId, "processCount").toInt(), 3);
        qunsetenv("SLB_TEST_CGROUP_ROOT");
    }

    void autoRestart()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 6);
        auto r = env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.setUnit(Bus::Session, unitState(plan.trackedUnit, QStringLiteral("activating"), QStringLiteral("auto-restart"), 1, 1));
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QCOMPARE(env.role(plan.runId, "detail").toString(), QStringLiteral("restarting"));
        env.sd.setUnit(Bus::Session, running(plan.trackedUnit));
        QCOMPARE(env.role(plan.runId, "detail").toString(), QString());
    }

    // The end of the main process before a restart says nothing about the service that runs again.
    void restartClearsMainExited()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 37);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        UnitState ended = running(plan.trackedUnit);
        ended.mainPid = 0;
        ended.execMainCode = 1;
        ended.execMainStatus = 7;
        env.sd.setUnit(Bus::Session, ended);
        QCOMPARE(env.role(plan.runId, "mainExited").toBool(), true);
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 7);
        env.sd.setUnit(Bus::Session, running(plan.trackedUnit)); // started again; auto-restart itself was missed
        QCOMPARE(env.role(plan.runId, "mainExited").toBool(), false);
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), -1);
        env.sd.setUnit(Bus::Session, ended);
        QCOMPARE(env.role(plan.runId, "mainExited").toBool(), true);
        env.sd.setUnit(Bus::Session, unitState(plan.trackedUnit, QStringLiteral("activating"), QStringLiteral("auto-restart"), 1, 7));
        QCOMPARE(env.role(plan.runId, "mainExited").toBool(), false);
    }

    // The log size cap also applies to a run that ends before the first poll.
    void logCapWhenTheRunEnds()
    {
        Env env;
        LogStore::Limits limits;
        limits.maxRunBytes = 2048;
        limits.keepTailBytes = 512;
        env.logs.setLimits(limits);
        const LaunchPlan plan = userPlan(env.paths, 38);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QFile log(plan.logPath);
        QVERIFY(log.open(QIODevice::Append));
        for (int i = 0; i < 500; ++i) {
            log.write("output line\n");
        }
        log.close();
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 1));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QVERIFY(QFileInfo(plan.logPath).size() < 2048);
        QVERIFY(log.open(QIODevice::ReadOnly));
        const QByteArray content = log.readAll();
        QVERIFY(content.startsWith("# Super Launchbox"));
        QVERIFY(content.contains("older output removed"));
        QVERIFY(content.contains("Failed (error code 1)"));
    }

    void terminalHoldingThenClosed()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 7);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name)); // the window is open
        QCOMPARE(env.state(plan.runId), QStringLiteral("starting")); // inner not seen yet
        env.sd.setUnit(Bus::Session, running(plan.trackedUnit));
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QSignalSpy finished(env.rt.get(), &RunTracker::runFinished);
        // the program ends with 3 while the window holds
        env.sd.setUnit(Bus::Session, unitState(plan.trackedUnit, QStringLiteral("failed"), QStringLiteral("failed"), 1, 3, QStringLiteral("exit-code")));
        QCOMPARE(env.state(plan.runId), QStringLiteral("holding"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 3);
        QCOMPARE(finished.size(), 1); // finalised at the moment the program ended
        QVERIFY(QFileInfo::exists(plan.runDir + QStringLiteral("/final.json")));
        QVERIFY(env.sd.isWatched(Bus::Session, plan.primary.name)); // the window stays watched
        QCOMPARE(env.rt->runningCount(), 1); // holding is not finished
        env.sd.removeUnit(Bus::Session, plan.primary.name); // window closed
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(finished.size(), 1);
        // the msg.* files of the hold prompt are written for terminal runs (Terminals::holdMessageFiles)
    }

    void terminalClosedBeforeTheProgram()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 8);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        writeRunFile(plan.runDir, QStringLiteral("closed"), QByteArray());
        env.sd.setUnit(Bus::Session, unitState(plan.primary.name, QStringLiteral("inactive"), QStringLiteral("dead"), 1, 0));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("closed"));
    }

    void terminalCouldNotStartIsR11()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 9);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, failedWith(plan.primary.name, 203));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("startFailed"));
        QVERIFY(env.role(plan.runId, "errorText").toString().contains(QLatin1String("203")));
    }

    void terminalStartDeadline()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 10);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        // no started file, no inner unit: after 20 s (scaled) → startFailed and the window is stopped
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("startFailed"));
        QVERIFY(env.role(plan.runId, "errorText").toString().contains(QLatin1String("term.log")));
        QTRY_VERIFY(!env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty());
        bool stoppedOuter = false;
        for (const auto &c : env.sd.callsOf(QStringLiteral("stopUnit"))) {
            stoppedOuter = stoppedOuter || c.name == plan.primary.name;
        }
        QVERIFY(stoppedOuter);
    }

    void terminalStartedFileMeansRunning()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 11);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        writeRunFile(plan.runDir, QStringLiteral("started"), "1792396800 4242\n");
        env.rt->refresh();
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QTest::qWait(300); // past the start deadline: the started file keeps it alive
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
    }

    void handOffTerminal()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 12);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        // the terminal hands off to a server: the outer unit ends at once with 0
        env.sd.setUnit(Bus::Session, unitState(plan.primary.name, QStringLiteral("inactive"), QStringLiteral("dead"), 1, 0));
        env.sd.removeUnit(Bus::Session, plan.primary.name);
        QVERIFY(env.state(plan.runId) != QLatin1String("finished"));
        env.sd.setUnit(Bus::Session, running(plan.trackedUnit));
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QTest::qWait(300);
        QCOMPARE(env.state(plan.runId), QStringLiteral("running")); // the program runs on after the outer unit ended
        env.sd.setUnit(Bus::Session, unitState(plan.trackedUnit, QStringLiteral("inactive"), QStringLiteral("dead"), 1, 0));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished")); // no window to hold
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("success"));
    }

    void handOffWithoutProgramIsClosedAfterTheDeadline()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 13);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        env.sd.removeUnit(Bus::Session, plan.primary.name);
        QVERIFY(env.state(plan.runId) != QLatin1String("finished"));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("closed"));
    }

    void terminalStatusFileFallback()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 14);
        env.sd.autoActivate = false;
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        env.sd.setUnit(Bus::Session, running(plan.trackedUnit));
        writeRunFile(plan.runDir, QStringLiteral("status"), "5\n");
        env.sd.removeUnit(Bus::Session, plan.trackedUnit); // vanished without an exit status
        QCOMPARE(env.state(plan.runId), QStringLiteral("holding"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 5);
    }

    void pollFallbackAfterMissedSignal()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 15);
        auto r = env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.unwatchUnit(Bus::Session, plan.trackedUnit); // the fake stops signalling: a missed PropertiesChanged
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 4));
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished")); // the 5 s poll (scaled)
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 4);
        QVERIFY(!env.sd.callsOf(QStringLiteral("getUnitState")).isEmpty());
    }

    void pollTreatsAVanishedUnitAsRemoved()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 16);
        auto r = env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.unwatchUnit(Bus::Session, plan.trackedUnit);
        env.sd.removeUnit(Bus::Session, plan.trackedUnit); // silently gone
        env.rt->refresh();
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("unknown"));
    }

    // A query that fails (timeout, manager busy) says nothing about the unit.
    void pollWithoutAnAnswerChangesNothing()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 39);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        UnitState st = running(plan.trackedUnit);
        st.mainPid = 0;
        st.execMainCode = 2;
        st.execMainStatus = 11;
        env.sd.setUnit(Bus::Session, st);
        env.sd.failNext(QStringLiteral("getUnitState"), QStringLiteral("org.freedesktop.DBus.Error.NoReply"), QStringLiteral("timeout"));
        env.rt->refresh();
        QTest::qWait(1);
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QVERIFY(!QFileInfo::exists(plan.runDir + QStringLiteral("/final.json")));
        env.sd.removeUnit(Bus::Session, plan.trackedUnit); // the last known state still counts
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("signal"));
        QCOMPARE(env.role(plan.runId, "signal").toInt(), 11);
    }

    void removedUsesTheLastCachedState()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 17);
        auto r = env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        UnitState st = running(plan.trackedUnit);
        st.mainPid = 0;
        st.execMainCode = 2;
        st.execMainStatus = 11;
        env.sd.setUnit(Bus::Session, st);
        env.sd.removeUnit(Bus::Session, plan.trackedUnit);
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("signal"));
        QCOMPARE(env.role(plan.runId, "signal").toInt(), 11);
    }

    void summariesAndCoalescing()
    {
        Env env;
        QTRY_VERIFY(env.rt->reattached());
        QTest::qWait(30);
        QSignalSpy items(env.rt.get(), &RunTracker::itemsRunStateChanged);
        const LaunchPlan a = userPlan(env.paths, 18, 7);
        const LaunchPlan b = userPlan(env.paths, 19, 7);
        env.sd.autoActivate = false;
        env.start(a, recordFor(a));
        env.start(b, recordFor(b));
        QTRY_COMPARE(items.size(), 1); // coalesced (100 ms scaled)
        QCOMPARE(items.constFirst().constFirst().toStringList(), QStringList{a.itemKey});
        RunSummary s = env.rt->summary(a.itemKey);
        QCOMPARE(s.active, 2);
        QCOMPARE(s.state, QStringLiteral("starting"));
        QCOMPARE(s.newestRunId, b.runId); // same start ms or later: newest first
        env.sd.setUnit(Bus::Session, running(a.trackedUnit));
        QCOMPARE(env.rt->summary(a.itemKey).state, QStringLiteral("running"));
        QCOMPARE(env.rt->activeRunIds(a.itemKey).size(), 2);
        env.sd.setUnit(Bus::Session, failedWith(a.trackedUnit, 9));
        s = env.rt->summary(a.itemKey);
        QCOMPARE(s.active, 1);
        QCOMPARE(s.lastOutcome, QStringLiteral("failed"));
        QCOMPARE(s.lastExitCode, 9);
        const QVariantMap map = env.rt->stateFor(a.itemKey);
        QCOMPARE(map.value(QStringLiteral("active")).toInt(), 1);
        QCOMPARE(map.value(QStringLiteral("lastOutcome")).toString(), QStringLiteral("failed"));
        QVERIFY(map.contains(QStringLiteral("newestRunId")));
        QCOMPARE(env.rt->summary(QStringLiteral("/nothing")).active, 0);
        QCOMPARE(env.rt->summary(QStringLiteral("/nothing")).state, QString());
    }

    void dismissAndTrim()
    {
        Env env;
        QList<LaunchPlan> plans;
        for (int i = 0; i < 4; ++i) {
            plans.append(userPlan(env.paths, 20 + i, 8));
            env.start(plans.last(), recordFor(plans.last()));
        }
        for (const LaunchPlan &p : std::as_const(plans)) {
            QTRY_COMPARE(env.state(p.runId), QStringLiteral("running"));
        }
        env.rt->dismiss(plans.at(0).runId); // running: no-op
        QCOMPARE(env.rt->model()->rowCount(), 4);
        for (const LaunchPlan &p : std::as_const(plans)) {
            env.sd.setUnit(Bus::Session, exitedOk(p.trackedUnit));
            QTest::qWait(5);
        }
        QCOMPARE(env.rt->finishedCount(), 4);
        // row and run dir go, the log stays
        env.rt->dismiss(plans.at(0).runId);
        QCOMPARE(env.rt->model()->indexOfRun(plans.at(0).runId), -1);
        QVERIFY(!QFileInfo::exists(plans.at(0).runDir));
        QVERIFY(QFileInfo::exists(plans.at(0).logPath));
        // trimming: oldest by endMs first
        env.rt->setFinishedRunsKept(2);
        QCOMPARE(env.rt->finishedCount(), 2);
        QCOMPARE(env.rt->model()->indexOfRun(plans.at(1).runId), -1);
        QVERIFY(env.rt->model()->indexOfRun(plans.at(3).runId) >= 0);
        env.rt->dismissFinished(QStringLiteral("/other"));
        QCOMPARE(env.rt->finishedCount(), 2);
        env.rt->dismissFinished(plans.at(3).itemKey);
        QCOMPARE(env.rt->model()->rowCount(), 0);
    }

    void rowsNewestFirst()
    {
        Env env;
        const LaunchPlan a = userPlan(env.paths, 30, 9);
        const LaunchPlan b = userPlan(env.paths, 31, 9);
        RunRecord ra = recordFor(a);
        RunRecord rb = recordFor(b);
        ra.startMs = 1000;
        rb.startMs = 2000;
        env.start(a, ra);
        env.start(b, rb);
        QCOMPARE(env.rt->model()->indexOfRun(b.runId), 0);
        QCOMPARE(env.rt->model()->indexOfRun(a.runId), 1);
        const QVariantMap row = env.rt->model()->get(0);
        QCOMPARE(row.value(QStringLiteral("runId")).toString(), b.runId);
        QCOMPARE(row.value(QStringLiteral("itemKey")).toString(), b.itemKey);
        QCOMPARE(row.value(QStringLiteral("icon")).toString(), QStringLiteral("application-x-executable"));
        QCOMPARE(row.value(QStringLiteral("root")).toBool(), false);
        QCOMPARE(row.size(), 33);
    }

    void managerGoesAway()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 32);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QSignalSpy avail(env.rt.get(), &RunTracker::availableChanged);
        QSignalSpy err(env.rt.get(), &RunTracker::errorTextChanged);
        env.sd.setAvailable(Bus::Session, false);
        QCOMPARE(avail.size(), 1);
        QVERIFY(!env.rt->available());
        QVERIFY(!env.rt->errorText().isEmpty());
        QCOMPARE(env.state(plan.runId), QStringLiteral("running")); // rows keep their last state
        env.sd.setAvailable(Bus::Session, true);
        QCOMPARE(avail.size(), 2);
        QVERIFY(env.rt->errorText().isEmpty());
        QTest::qWait(50);
        QCOMPARE(env.rt->model()->rowCount(), 1); // not duplicated by the second re-attach
    }

    void pollGoesOnAfterTheManagerCameBack()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 47);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.setAvailable(Bus::Session, false);
        env.sd.calls.clear();
        env.sd.setAvailable(Bus::Session, true);
        QTRY_VERIFY(!env.sd.callsOf(QStringLiteral("getUnitState")).isEmpty()); // the one poll of the re-attach
        QTest::qWait(20);
        env.sd.calls.clear();
        QTRY_VERIFY(!env.sd.callsOf(QStringLiteral("getUnitState")).isEmpty()); // the timer runs again
    }

    void newTokenDropsRowsWithoutStopping()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 33);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt->setToken(QStringLiteral("other999"));
        QCOMPARE(env.rt->model()->rowCount(), 0);
        QVERIFY(env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty());
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        QVERIFY(!env.sd.isWatched(Bus::Session, plan.trackedUnit));
    }

    void destructorNeverStops()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 34);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        QVERIFY(env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty());
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        QVERIFY(!env.sd.isWatched(Bus::Session, plan.trackedUnit));
        QVERIFY(env.sd.unit(Bus::Session, plan.trackedUnit).has_value());
    }

    void runDirDeletedWhileRunning()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 35);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QVERIFY(QDir(plan.runDir).removeRecursively());
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(QStringLiteral("could not write final.json")));
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 6)); // tracking goes on from D-Bus
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 6);
        env.rt->dismiss(plan.runId);
        QCOMPARE(env.rt->model()->rowCount(), 0);
    }

    void terminalChainHoldsItsWindow()
    {
        Env env;
        LaunchPlan plan = terminalPlan(env.paths, 36, 36);
        plan.kind = LaunchPlan::Kind::Chain; // a chain in a terminal window: tracked = primary = the window
        plan.trackedUnit = plan.primary.name;
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        auto r = env.start(plan, rec);
        QTRY_VERIFY(r->called);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        writeRunFile(plan.runDir, QStringLiteral("status"), "2\n"); // chain.sh ended, the window holds
        env.rt->refresh();
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("holding"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 2);
        env.sd.removeUnit(Bus::Session, plan.primary.name);
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
    }

    void chainStepBadgesAndHistory()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 40, 60);
        plan.kind = LaunchPlan::Kind::Chain;
        plan.itemKey = QStringLiteral("chain:5c1e9a3f");
        plan.stepUnitPattern = {QStringLiteral("app-superlaunchbox-%1_*@%2-s*.service").arg(kToken, plan.runId)};
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        rec.chainId = QStringLiteral("5c1e9a3f");
        rec.stepKeys = {QStringLiteral("/home/alice/bin/a"), QStringLiteral("/home/alice/bin/b")};
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        const QStringList stepWatches = [&env, &plan]() {
            QStringList names;
            for (const auto &c : env.sd.callsOf(QStringLiteral("watchUnit"))) {
                if (c.name.contains(plan.runId + QStringLiteral("-s"))) {
                    names.append(c.name);
                }
            }
            return names;
        }();
        QCOMPARE(stepWatches.size(), 2);
        env.sd.setUnit(Bus::Session, running(stepWatches.at(0)));
        QCOMPARE(env.role(plan.runId, "step").toInt(), 1);
        QCOMPARE(env.role(plan.runId, "stepCount").toInt(), 2);
        QCOMPARE(env.rt->summary(rec.stepKeys.at(0)).active, 1); // badge on the step item
        QCOMPARE(env.rt->activeRunIds(rec.stepKeys.at(0)), QStringList{plan.runId});
        env.sd.setUnit(Bus::Session, failedWith(stepWatches.at(0), 3));
        QCOMPARE(env.rt->summary(rec.stepKeys.at(0)).active, 0);
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 3));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
    }

    // A chain step's own file log is capped every poll and stays active while the chain runs, so
    // retention never deletes it under the running step.
    void chainStepLogsCappedAndKept()
    {
        Env env;
        LogStore::Limits limits;
        limits.maxRunBytes = 2048;
        limits.keepTailBytes = 512;
        limits.keepRuns = 1;
        env.logs.setLimits(limits);
        LaunchPlan plan = userPlan(env.paths, 46, 64);
        plan.kind = LaunchPlan::Kind::Chain;
        plan.itemKey = QStringLiteral("chain:5c1e9a40");
        plan.stepUnitPattern = {QStringLiteral("app-superlaunchbox-%1_*@%2-s*.service").arg(kToken, plan.runId)};
        const QString stepLog = env.paths.logFile(kToken, iid(65), QDateTime::currentDateTimeUtc(), plan.runId + QStringLiteral("-s1"));
        plan.stepLogPaths = {stepLog};
        RunRecord rec = recordFor(plan); // stepLogPaths left empty: RunTracker takes them from the plan
        rec.kind = QStringLiteral("chain");
        rec.chainId = QStringLiteral("5c1e9a40");
        rec.stepKeys = {QStringLiteral("/home/alice/bin/item65")};
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("stepLogPaths")).toArray(), QJsonArray{stepLog});
        // what systemd's StandardOutput=append: does for the running step
        QDir().mkpath(QFileInfo(stepLog).absolutePath());
        QFile log(stepLog);
        QVERIFY(log.open(QIODevice::Append));
        for (int i = 0; i < 500; ++i) {
            log.write("step output line\n");
        }
        log.close();
        QTRY_VERIFY(QFileInfo(stepLog).size() < 2048); // capped on the 5 s poll
        // a run of the step's own item keeps only the newest log, but never an active one
        const LaunchPlan solo = userPlan(env.paths, 47, 65);
        const auto started = env.start(solo, recordFor(solo));
        QTRY_VERIFY(started->called);
        QVERIFY(started->ok);
        QTRY_COMPARE(env.state(solo.runId), QStringLiteral("running"));
        QVERIFY(QFileInfo::exists(solo.logPath));
        QVERIFY(QFileInfo::exists(stepLog));
    }

    void chainStepHistoryRecords()
    {
        Env env;
        QTest::qWait(50);
        LaunchPlan plan = userPlan(env.paths, 41, 61);
        plan.kind = LaunchPlan::Kind::Chain;
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        rec.chainId = QStringLiteral("abcd0001");
        rec.stepKeys = {QStringLiteral("/home/alice/bin/a")};
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QString step;
        for (const auto &c : env.sd.callsOf(QStringLiteral("watchUnit"))) {
            if (c.name.contains(plan.runId + QStringLiteral("-s1"))) {
                step = c.name;
            }
        }
        env.sd.setUnit(Bus::Session, running(step));
        env.sd.setUnit(Bus::Session, unitState(step, QStringLiteral("inactive"), QStringLiteral("dead"), 1, 0));
        env.sd.setUnit(Bus::Session, exitedOk(plan.trackedUnit));
        const QString stepRunId = plan.runId + QStringLiteral("-s1");
        QTRY_COMPARE(env.history.recordFor(stepRunId).value(QStringLiteral("parentRunId")).toString(), plan.runId);
        QCOMPARE(env.history.recordFor(stepRunId).value(QStringLiteral("key")).toString(), rec.stepKeys.at(0));
        QCOMPARE(env.history.recordFor(stepRunId).value(QStringLiteral("chainId")).toString(), rec.chainId);
        QCOMPARE(env.history.recordFor(plan.runId).value(QStringLiteral("outcome")).toString(), QStringLiteral("success"));
    }

    void historyRecordOnFinish()
    {
        Env env;
        QTest::qWait(50);
        const LaunchPlan plan = userPlan(env.paths, 42);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 2));
        QTRY_COMPARE(env.history.recordFor(plan.runId).value(QStringLiteral("outcome")).toString(), QStringLiteral("failed"));
        QCOMPARE(env.history.recordFor(plan.runId).value(QStringLiteral("exitCode")).toInt(), 2);
    }
};

QTEST_GUILESS_MAIN(TestRunTrackerLive)
#include "tst_runtracker_live.moc"
