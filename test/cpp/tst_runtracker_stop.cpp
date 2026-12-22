// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunTracker stop and kill: stopRequested persisted before the first stop call, StopUnit per kind
// (user, terminal with nohold, holding window, chain with the stop file and its step units),
// escalation to KillUnit all/9 after stopTimeoutSec, a second Stop acting as Kill, a failing stop
// (back to the previous state, R12, no escalation), Kill, sendSignal (allowed signals only),
// stopItem / stopAll, and system-bus stops of root rows whose helper session is gone: no
// escalation while the password is asked, a refused Force Stop.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSignalSpy>
#include <QTest>

#include <algorithm>
#include <csignal>
#include <sys/stat.h>

#include "apicheck.h"
#include "fakesystemd.h"
#include "fixtures.h"
#include "history.h"
#include "logstore.h"
#include "notifier.h"
#include "rootsession.h"
#include "runtracker.h"
#include "stubtools.h"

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
[[maybe_unused]] QList<Test::FakeSystemdClient::Call> callsFor(const Test::FakeSystemdClient &sd, const QString &method, const QString &name)
{
    QList<Test::FakeSystemdClient::Call> out;
    for (const auto &c : sd.callsOf(method)) {
        if (c.name == name) {
            out.append(c);
        }
    }
    return out;
}
}

class TestRunTrackerStop : public QObject
{
    Q_OBJECT

private:
    /// Starts `plan` as administrator and loses its helper: the run goes on in its scope on the system bus.
    RootSession *startLostRoot(Env &env, LaunchPlan &plan)
    {
        plan.kind = LaunchPlan::Kind::Elevated;
        plan.primary = UnitSpec();
        plan.trackedUnit.clear();
        ElevatedRequest req;
        req.method = QStringLiteral("pkexec");
        req.elevatorArgv = {qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/pkexec"), env.paths.helper}; // sleeps: never authenticates
        req.socketPath = env.paths.socketPath(plan.runId);
        RootItemSpec item;
        item.argv = {QStringLiteral("/opt/tool/run.sh")}; // RootSession refuses an item without argv
        req.items.append(item);
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("elevated");
        auto *session = new RootSession(req, env.paths, Test::fakeTools());
        env.rt->startElevated({plan}, {rec}, session, RootSession::RunPolicy::All, {});
        const QString scope = QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
        Q_EMIT session->authenticated(QStringLiteral("alice"));
        Q_EMIT session->itemStarted(0, scope, 779);
        env.sd.setUnit(Bus::System, running(scope));
        Q_EMIT session->itemExited(0, QStringLiteral("lost"), 0);
        return env.state(plan.runId) == QLatin1String("running") ? session : nullptr;
    }

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.02"); // stopTimeoutSec 10 → 200 ms
        Test::resetStubLog();
        // Root rows get a real RootSession; its elevator is the pkexec stub, which sleeps, so the
        // session stays in Authenticating and the test drives it through its signals.
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("sleep"));
    }

    void cleanup()
    {
        // A RootSession does not kill its elevator; end the sleeping stubs of the case.
        QTest::qWait(100);
        for (const Test::StubCall &call : Test::stubCalls(QStringLiteral("pkexec"))) {
            if (call.pid > 0) {
                ::kill(pid_t(call.pid), SIGKILL);
            }
        }
    }

    void cleanupTestCase()
    {
        Test::setStubMode(QStringLiteral("pkexec"), QString());
    }

    void stopUserRun()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 1);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        env.rt->stop(plan.runId);
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QCOMPARE(env.role(plan.runId, "stopRequested").toBool(), true);
        const QJsonObject json = readJson(plan.runDir + QStringLiteral("/run.json"));
        QCOMPARE(json.value(QStringLiteral("stopRequested")).toBool(), true); // before the stop call
        QVERIFY(json.value(QStringLiteral("stopRequestedMs")).toDouble() > 0);
        QCOMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), plan.trackedUnit).size(), 1);
        env.sd.deferReplies = false;
        env.sd.flush(); // the fake stops the unit (inactive, then removed)
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("stopped"));
        QTest::qWait(300);
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty()); // no escalation after the end
    }

    void escalationToKill()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 2);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true; // the stop "hangs"
        env.rt->stop(plan.runId);
        QTRY_COMPARE(env.sd.callsOf(QStringLiteral("killUnit")).size(), 1); // after stopTimeoutSec (scaled)
        const auto kill = env.sd.callsOf(QStringLiteral("killUnit")).constFirst();
        QCOMPARE(kill.name, plan.trackedUnit);
        QCOMPARE(kill.whom, QStringLiteral("all"));
        QCOMPARE(kill.signal, int(SIGKILL));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("killSent")).toBool(), true);
        env.sd.deferReplies = false;
        env.sd.flush();
        env.sd.setUnit(Bus::Session, unitState(plan.trackedUnit, QStringLiteral("failed"), QStringLiteral("failed"), 2, SIGKILL, QStringLiteral("signal")));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("killed"));
    }

    void secondStopActsAsKill()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 3);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        env.rt->stop(plan.runId);
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        env.rt->stop(plan.runId);
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).size(), 1);
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).constFirst().signal, int(SIGKILL));
        env.sd.deferReplies = false;
        env.sd.flush();
    }

    void failingStopGoesBack()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 4);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.failNext(QStringLiteral("stopUnit"), QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"), QStringLiteral("dismissed"));
        env.rt->stop(plan.runId);
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running")); // stopping → running
        QCOMPARE(env.role(plan.runId, "stopRequested").toBool(), false);
        QVERIFY(env.role(plan.runId, "errorText").toString().contains(QLatin1String("dismissed")));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("stopRequested")).toBool(), false);
        QTest::qWait(400);
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty()); // no timer
    }

    void killAtOnce()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 5);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt->kill(plan.runId);
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).size(), 1);
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).constFirst().whom, QStringLiteral("all"));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("killSent")).toBool(), true);
        env.sd.removeUnit(Bus::Session, plan.trackedUnit); // gone without a status
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("killed"));
    }

    // A killed service with Restart= is started again unless a stop job exists: Force Stop makes one,
    // before the signal.
    void forceStopAlsoStopsTheUnit()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 17);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        env.rt->kill(plan.runId);
        const QStringList calls = env.methods();
        const qsizetype stopAt = calls.indexOf(QStringLiteral("stopUnit ") + plan.trackedUnit);
        QVERIFY(stopAt >= 0);
        QVERIFY(calls.indexOf(QStringLiteral("killUnit ") + plan.trackedUnit) > stopAt);
        QCOMPARE(env.role(plan.runId, "stopRequested").toBool(), false);
        env.sd.setUnit(Bus::Session, unitState(plan.trackedUnit, QStringLiteral("failed"), QStringLiteral("failed"), 2, SIGKILL, QStringLiteral("signal")));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("killed"));
        env.sd.deferReplies = false;
        env.sd.flush();
    }

    void sendSignal()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 6);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        for (int sig : {SIGHUP, SIGINT, SIGUSR1, SIGUSR2}) {
            env.rt->sendSignal(plan.runId, sig);
        }
        env.rt->sendSignal(plan.runId, SIGTERM); // not allowed
        env.rt->sendSignal(plan.runId, SIGKILL); // not allowed
        const auto kills = env.sd.callsOf(QStringLiteral("killUnit"));
        QCOMPARE(kills.size(), 4);
        QCOMPARE(kills.at(0).signal, int(SIGHUP));
        QCOMPARE(kills.at(3).signal, int(SIGUSR2));
        QCOMPARE(kills.at(0).whom, QStringLiteral("all"));
        QCOMPARE(env.state(plan.runId), QStringLiteral("running")); // no state change
        QCOMPARE(env.role(plan.runId, "stopRequested").toBool(), false);
    }

    void terminalStopWritesNohold()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 7);
        env.sd.autoActivate = false;
        auto started = env.start(plan, recordFor(plan));
        QTRY_VERIFY(started->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        env.sd.setUnit(Bus::Session, running(plan.trackedUnit));
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        env.rt->stop(plan.runId);
        QVERIFY(QFileInfo::exists(plan.runDir + QStringLiteral("/nohold"))); // the window does not hold
        QCOMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), plan.trackedUnit).size(), 1);
        QVERIFY(callsFor(env.sd, QStringLiteral("stopUnit"), plan.primary.name).isEmpty());
        env.sd.deferReplies = false;
        env.sd.flush();
    }

    void holdingStopClosesTheWindow()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 8);
        env.sd.autoActivate = false;
        auto started = env.start(plan, recordFor(plan));
        QTRY_VERIFY(started->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        env.sd.setUnit(Bus::Session, running(plan.trackedUnit));
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 1));
        QCOMPARE(env.state(plan.runId), QStringLiteral("holding"));
        env.rt->stop(plan.runId);
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping")); // holding → stopping
        QCOMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), plan.primary.name).size(), 1);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished")); // the fake closes the window
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed")); // the program's outcome stays
    }

    void stopBeforeTheTerminalStarted()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 9);
        env.sd.autoActivate = false;
        auto started = env.start(plan, recordFor(plan));
        QTRY_VERIFY(started->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        QTRY_VERIFY(!env.sd.callsOf(QStringLiteral("startTransientUnit")).isEmpty());
        QTest::qWait(10);
        env.rt->stop(plan.runId);
        QCOMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), plan.primary.name).size(), 1); // no inner unit yet: close the window
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("stopped"));
    }

    void chainStop()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 10, 20);
        plan.kind = LaunchPlan::Kind::Chain;
        plan.stepUnitPattern = {QStringLiteral("app-superlaunchbox-%1_*@%2-s*.service").arg(kToken, plan.runId)};
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        const QString step1 = QStringLiteral("app-superlaunchbox-%1_%2@%3-s1.service").arg(kToken, iid(21), plan.runId);
        const QString step2 = QStringLiteral("app-superlaunchbox-%1_%2@%3-s2.service").arg(kToken, iid(22), plan.runId);
        env.sd.setUnit(Bus::Session, exitedOk(step1));
        env.sd.setUnit(Bus::Session, running(step2));
        // the listings of the step units alone: the tracker's listings of its start (other
        // patterns) may answer before or after the one of the stop
        auto stepListings = [&env, &plan]() {
            const QList<Test::FakeSystemdClient::Call> lists = env.sd.callsOf(QStringLiteral("listUnits"));
            return std::count_if(lists.cbegin(), lists.cend(), [&plan](const Test::FakeSystemdClient::Call &c) {
                return c.patterns == plan.stepUnitPattern;
            });
        };
        const auto listingsBefore = stepListings();
        env.rt->stop(plan.runId);
        QVERIFY(QFileInfo::exists(plan.runDir + QStringLiteral("/stop"))); // chain.sh starts no further step
        QCOMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), plan.trackedUnit).size(), 1);
        QTRY_COMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), step2).size(), 1); // its own unit
        QVERIFY(callsFor(env.sd, QStringLiteral("stopUnit"), step1).isEmpty()); // not active
        QCOMPARE(stepListings(), listingsBefore + 1);
    }

    void stopItemAndStopAll()
    {
        Env env;
        const LaunchPlan a = userPlan(env.paths, 11, 30);
        const LaunchPlan b = userPlan(env.paths, 12, 30);
        const LaunchPlan c = userPlan(env.paths, 13, 31);
        for (const LaunchPlan &p : {a, b, c}) {
            env.start(p, recordFor(p));
        }
        QTRY_COMPARE(env.state(c.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        env.rt->stopItem(a.itemKey);
        QCOMPARE(env.sd.callsOf(QStringLiteral("stopUnit")).size(), 2);
        QCOMPARE(env.state(c.runId), QStringLiteral("running"));
        env.rt->stopAll();
        QCOMPARE(env.sd.callsOf(QStringLiteral("stopUnit")).size(), 3);
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).size(), 2); // the second stop of a and b acts as kill
        env.sd.deferReplies = false;
        env.sd.flush();
    }

    void stopOfFinishedRowIsANoop()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 14);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.setUnit(Bus::Session, exitedOk(plan.trackedUnit));
        const qsizetype before = env.sd.calls.size();
        env.rt->stop(plan.runId);
        env.rt->kill(plan.runId);
        env.rt->stop(rid(999));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QTest::qWait(20);
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).size(), 0);
        QVERIFY(env.sd.calls.size() >= before);
    }

    void rootRowWithoutSessionStopsOnTheSystemBus()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 15, 40);
        plan.kind = LaunchPlan::Kind::Elevated;
        plan.primary = UnitSpec();
        plan.trackedUnit.clear();
        ElevatedRequest req;
        req.method = QStringLiteral("pkexec");
        req.elevatorArgv = {qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/pkexec"), env.paths.helper}; // sleeps: never authenticates
        req.socketPath = env.paths.socketPath(QStringLiteral("00000000000000aa"));
        RootItemSpec item;
        item.argv = {QStringLiteral("/opt/tool/run.sh")}; // RootSession refuses an item without argv
        req.items.append(item);
        plan.elevated = req;
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("elevated");
        rec.root = true;
        rec.method = QStringLiteral("pkexec");
        auto *session = new RootSession(req, env.paths, Test::fakeTools());
        bool done = false;
        env.rt->startElevated({plan}, {rec}, session, RootSession::RunPolicy::All, [&done](bool, const QString &, const QStringList &) {
            done = true;
        });
        QTRY_VERIFY(done);
        QCOMPARE(env.state(plan.runId), QStringLiteral("authorizing"));
        const QString scope = QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
        Q_EMIT session->authenticated(QStringLiteral("alice"));
        Q_EMIT session->itemStarted(0, scope, 777);
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.setUnit(Bus::System, running(scope));
        Q_EMIT session->itemExited(0, QStringLiteral("lost"), 0); // the helper channel is gone
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt->stop(plan.runId);
        const auto stops = env.sd.callsOf(QStringLiteral("stopUnit"));
        QCOMPARE(stops.size(), 1);
        QCOMPARE(stops.constFirst().bus, Bus::System); // system StopUnit on the scope
        QCOMPARE(stops.constFirst().name, scope);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("stopped"));
    }

    void rootStopErrorIsR12()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 16, 41);
        plan.kind = LaunchPlan::Kind::Elevated;
        plan.primary = UnitSpec();
        plan.trackedUnit.clear();
        ElevatedRequest req;
        req.method = QStringLiteral("pkexec");
        req.elevatorArgv = {qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/pkexec"), env.paths.helper}; // sleeps: never authenticates
        req.socketPath = env.paths.socketPath(QStringLiteral("00000000000000ab"));
        RootItemSpec item;
        item.argv = {QStringLiteral("/opt/tool/run.sh")}; // RootSession refuses an item without argv
        req.items.append(item);
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("elevated");
        auto *session = new RootSession(req, env.paths, Test::fakeTools());
        env.rt->startElevated({plan}, {rec}, session, RootSession::RunPolicy::All, {});
        const QString scope = QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
        Q_EMIT session->authenticated(QStringLiteral("alice"));
        Q_EMIT session->itemStarted(0, scope, 778);
        env.sd.setUnit(Bus::System, running(scope));
        Q_EMIT session->itemExited(0, QStringLiteral("lost"), 0);
        env.sd.failNext(QStringLiteral("stopUnit"), QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"), QStringLiteral("polkit said no"));
        env.rt->stop(plan.runId);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QVERIFY(env.role(plan.runId, "errorText").toString().contains(QLatin1String("polkit said no")));
    }

    // The reply to StopUnit comes when the user has answered the password dialog: no second dialog
    // for SIGKILL before that, and the stop timeout only counts from there.
    void rootEscalationWaitsForThePassword()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 18, 42);
        RootSession *session = startLostRoot(env, plan);
        QVERIFY(session);
        const QString scope = QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
        env.sd.deferReplies = true; // the dialog is open
        env.rt->stop(plan.runId);
        QCOMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), scope).size(), 1);
        QTest::qWait(500); // stopTimeoutSec is 200 ms here
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        env.sd.unwatchUnit(Bus::System, scope); // the program ignores the stop: nothing is signalled
        env.sd.flush();
        env.sd.setUnit(Bus::System, running(scope));
        env.sd.deferReplies = false;
        QTRY_COMPARE(callsFor(env.sd, QStringLiteral("killUnit"), scope).size(), 1);
        QCOMPARE(callsFor(env.sd, QStringLiteral("killUnit"), scope).constFirst().bus, Bus::System);
        QVERIFY(!callsFor(env.sd, QStringLiteral("killUnit"), scope).constFirst().mayAsk); // nobody clicked for it
        env.sd.removeUnit(Bus::System, scope); // the poll sees that it is gone
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("killed"));
    }

    // Only what the user does may open the password dialog. The SIGKILL that follows a Stop by
    // itself is sent without interactive authorisation; with "Allow Without Password…" set up
    // (which covers the stop, not the kill) the manager refuses it. The stop that was accepted
    // then goes on: the row stays "stopping" and says so, nothing is reported as failed, and
    // Force Stop, which the user presses, may ask.
    void refusedAutomaticEscalationKeepsStopping_data()
    {
        QTest::addColumn<bool>("forceStop");
        QTest::newRow("then Force Stop") << true;
        QTest::newRow("then it ends by itself") << false;
    }

    void refusedAutomaticEscalationKeepsStopping()
    {
        QFETCH(bool, forceStop);
        Env env;
        LaunchPlan plan = userPlan(env.paths, forceStop ? 20 : 21, forceStop ? 44 : 45);
        RootSession *session = startLostRoot(env, plan);
        QVERIFY(session);
        const QString scope = QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
        env.sd.deferReplies = true;
        env.rt->stop(plan.runId);
        QCOMPARE(callsFor(env.sd, QStringLiteral("stopUnit"), scope).size(), 1);
        env.sd.unwatchUnit(Bus::System, scope); // the program takes its time: nothing is signalled
        env.sd.flush(); // the stop was accepted without a password
        env.sd.setUnit(Bus::System, running(scope));
        env.sd.deferReplies = false;
        env.sd.failNext(QStringLiteral("killUnit"), QStringLiteral("org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"),
                        QStringLiteral("Interactive authentication required."));
        QTRY_COMPARE(callsFor(env.sd, QStringLiteral("killUnit"), scope).size(), 1);
        QVERIFY2(!callsFor(env.sd, QStringLiteral("killUnit"), scope).constFirst().mayAsk, "the automatic SIGKILL must not open a password dialog");
        QTRY_VERIFY(!env.role(plan.runId, "errorText").toString().isEmpty());
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        const QString note = env.role(plan.runId, "errorText").toString();
        QVERIFY2(note.contains(QLatin1String("still ending")) && note.contains(QLatin1String("Force Stop")), qPrintable(note));
        QVERIFY2(!note.contains(QLatin1String("Could not stop")) && !note.contains(QLatin1String("Interactive")), qPrintable(note));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("killSent")).toBool(), false);
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("stopRequested")).toBool(), true);
        QTest::qWait(500); // more than the time to stop: it is not tried again by itself
        QCOMPARE(callsFor(env.sd, QStringLiteral("killUnit"), scope).size(), 1);
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        if (forceStop) {
            env.rt->kill(plan.runId);
            QCOMPARE(callsFor(env.sd, QStringLiteral("killUnit"), scope).size(), 2);
            QVERIFY(callsFor(env.sd, QStringLiteral("killUnit"), scope).constLast().mayAsk); // the user's own action
            QCOMPARE(env.role(plan.runId, "errorText").toString(), QString());
        }
        env.sd.removeUnit(Bus::System, scope); // the poll sees that it is gone
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), forceStop ? QStringLiteral("killed") : QStringLiteral("stopped"));
        QCOMPARE(env.role(plan.runId, "errorText").toString(), QString()); // not "still ending" on a row that ended
    }

    // "Still ending" is the message for one case: the automatic SIGKILL was refused because nobody
    // may be asked for the password. Any other error of that call is shown as it is, for an
    // ordinary program (whose units are the user's own: nothing to authorise) and for an
    // administrator program alike.
    void otherErrorOfTheAutomaticEscalationIsShown_data()
    {
        QTest::addColumn<bool>("root");
        QTest::newRow("ordinary program") << false;
        QTest::newRow("administrator program") << true;
    }

    void otherErrorOfTheAutomaticEscalationIsShown()
    {
        QFETCH(bool, root);
        Env env;
        LaunchPlan plan = userPlan(env.paths, root ? 23 : 22, root ? 47 : 46);
        QString unit = plan.trackedUnit;
        env.sd.deferReplies = true;
        if (root) {
            QVERIFY(startLostRoot(env, plan));
            unit = QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
            env.rt->stop(plan.runId);
            env.sd.unwatchUnit(Bus::System, unit); // the program takes its time: nothing is signalled
            env.sd.flush(); // the stop was accepted
            env.sd.setUnit(Bus::System, running(unit));
        } else {
            env.sd.deferReplies = false;
            env.start(plan, recordFor(plan));
            QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
            env.sd.deferReplies = true; // the stop "hangs"
            env.rt->stop(plan.runId);
        }
        env.sd.deferReplies = false;
        env.sd.failNext(QStringLiteral("killUnit"), QStringLiteral("org.freedesktop.DBus.Error.NoReply"), QStringLiteral("no reply in time"));
        QTRY_COMPARE(callsFor(env.sd, QStringLiteral("killUnit"), unit).size(), 1); // after the time to stop
        QCOMPARE(callsFor(env.sd, QStringLiteral("killUnit"), unit).constFirst().bus, root ? Bus::System : Bus::Session);
        QTRY_VERIFY(!env.role(plan.runId, "errorText").toString().isEmpty());
        const QString shown = env.role(plan.runId, "errorText").toString();
        QVERIFY2(shown.contains(QLatin1String("Could not stop")) && shown.contains(QLatin1String("no reply in time")), qPrintable(shown));
        QVERIFY2(!shown.contains(QLatin1String("still ending")), qPrintable(shown));
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("killSent")).toBool(), false);
        // Force Stop can be tried again
        env.rt->kill(plan.runId);
        QCOMPARE(callsFor(env.sd, QStringLiteral("killUnit"), unit).size(), 2);
        env.sd.flush();
    }

    void refusedForceStopGoesBack()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 19, 43);
        RootSession *session = startLostRoot(env, plan);
        QVERIFY(session);
        const QString scope = QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
        env.sd.failNext(QStringLiteral("killUnit"), QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"), QStringLiteral("dialog closed"));
        env.rt->kill(plan.runId);
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).constLast().mayAsk); // Force Stop is the user's: it may ask
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        QVERIFY(env.role(plan.runId, "errorText").toString().contains(QLatin1String("dialog closed")));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("killSent")).toBool(), false);
        env.sd.removeUnit(Bus::System, scope); // it ends on its own later: not "forced to stop"
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("unknown"));
    }
};

QTEST_GUILESS_MAIN(TestRunTrackerStop)
#include "tst_runtracker_stop.moc"
