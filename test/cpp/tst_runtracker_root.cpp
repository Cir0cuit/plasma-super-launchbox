// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunTracker with root runs: a real RootSession object that is never authenticated (the pkexec
// stub in sleep mode is its elevator; the test emits the session's signals itself). Covered:
// authorizing → starting → running → finished, run.json rootScope, the system-bus scope watch,
// OUT relayed into the log, CHECK refuse/warn, pre-HELLO end reasons, `lost` → R18 and the
// system-bus fallback, Stop through the session (TERM, then KILL), aborting while authorizing,
// R03 aborting the whole session, ElevatedTerminal (listenOnly, the outer unit, the tty code), a
// refusal S44/S45 the Launcher shows as the approval (it sends no notification and closes its
// terminal: nohold, the outer unit stopped), sessionFor() after the end.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSignalSpy>
#include <QTest>

#include <csignal>
#include <sys/stat.h>
#include <sys/types.h>

#include "apicheck.h"
#include "fakesystemd.h"
#include "fixtures.h"
#include "history.h"
#include "logstore.h"
#include "notifier.h"
#include "rootsession.h"
#include "runtracker.h"
#include "stubtools.h"
#include "unitnames.h"
#include "xhostguard.h"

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

[[maybe_unused]] QString scopeFor(const LaunchPlan &plan)
{
    return QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, plan.itemId, plan.runId);
}

struct RootRun {
    QList<LaunchPlan> plans;
    QList<RunRecord> records;
    ElevatedRequest request;
};

/// n root items in one session; background (pkexec, or `method`) or one sudo-in-terminal item.
[[maybe_unused]] RootRun rootRun(const Paths &paths, int first, int count, bool tty = false, const QString &method = QString())
{
    RootRun r;
    r.request.method = !method.isEmpty() ? method : tty ? QStringLiteral("sudo") : QStringLiteral("pkexec");
    r.request.tty = tty;
    r.request.socketPath = paths.socketPath(QStringLiteral("%1").arg(first, 16, 16, QLatin1Char('a')));
    r.request.elevatorArgv = {qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/pkexec"), paths.helper};
    for (int i = 0; i < count; ++i) {
        LaunchPlan p = userPlan(paths, first + i, first + i);
        p.kind = tty ? LaunchPlan::Kind::ElevatedTerminal : LaunchPlan::Kind::Elevated;
        p.elevatedRun = true;
        p.trackedUnit.clear();
        if (tty) {
            p.logPath.clear();
            p.primary.name = outerUnit(p.itemId, p.runId);
            p.primary.remainAfterExit = false;
            p.primary.outputFile = p.runDir + QStringLiteral("/term.log");
            p.outerUnit = p.primary.name;
            p.runDirFiles = {FileToWrite{QStringLiteral("launch.sh"), "#!/bin/sh\nexit 0\n", 0700}, FileToWrite{QStringLiteral("hold"), "never\n", 0600}};
        } else {
            p.primary = UnitSpec();
        }
        RootItemSpec item;
        item.argv = {QStringLiteral("/usr/local/sbin/fix")};
        item.unitSuffix = QStringLiteral("%1_%2-%3").arg(kToken, p.itemId, p.runId);
        item.runId = p.runId;
        item.itemKey = p.itemKey;
        r.request.items.append(item);
        RunRecord rec = recordFor(p);
        rec.kind = tty ? QStringLiteral("elevatedTerminal") : QStringLiteral("elevated");
        rec.method = r.request.method;
        rec.root = true;
        rec.trackedUnit.clear();
        r.plans.append(p);
        r.records.append(rec);
    }
    for (LaunchPlan &p : r.plans) {
        p.elevated = r.request;
    }
    return r;
}
}

class TestRunTrackerRoot : public QObject
{
    Q_OBJECT

private:
    struct Started {
        RootSession *session = nullptr;
        std::shared_ptr<StartResult> result;
    };

    Started startRoot(Env &env, const RootRun &run, RootSession::RunPolicy policy = RootSession::RunPolicy::All)
    {
        Started s;
        s.session = new RootSession(run.request, env.paths, Test::fakeTools());
        s.result = std::make_shared<StartResult>();
        auto result = s.result;
        env.rt->startElevated(run.plans, run.records, s.session, policy, [result](bool ok, const QString &code, const QStringList &args) {
            result->called = true;
            result->ok = ok;
            result->code = code;
            result->args = args;
        });
        return s;
    }

    /// RootSession really runs the pkexec stub (`exec sleep`, same pid) and its destructor never kills
    /// it; a queued session may start its elevator while the previous one is destroyed. So after each
    /// case the test kills every elevator the stub recorded.
    static void killElevators()
    {
        QTest::qWait(100);
        for (const Test::StubCall &call : Test::stubCalls(QStringLiteral("pkexec"))) {
            if (call.pid > 0) {
                ::kill(pid_t(call.pid), SIGKILL);
            }
        }
    }

private Q_SLOTS:
    void initTestCase()
    {
        Test::resetStubLog();
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("sleep")); // never authenticates
        qputenv("SLB_TEST_TIME_SCALE", "0.02");
    }

    void cleanup()
    {
        killElevators(); // the test's Env (and its sessions) is gone by now
    }

    void cleanupTestCase()
    {
        Test::setStubMode(QStringLiteral("pkexec"), QString());
        killElevators();
    }

    void lifecycle()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 1, 1);
        Started s = startRoot(env, run);
        const QString runId = run.plans.at(0).runId;
        QTRY_VERIFY(s.result->called);
        QVERIFY(s.result->ok);
        QCOMPARE(env.state(runId), QStringLiteral("authorizing"));
        QCOMPARE(env.role(runId, "root").toBool(), true);
        QCOMPARE(env.role(runId, "method").toString(), QStringLiteral("pkexec"));
        QCOMPARE(env.rt->sessionFor(runId), s.session);
        QCOMPARE(s.session->parent(), env.rt.get()); // owned by RunTracker
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        QCOMPARE(env.state(runId), QStringLiteral("starting"));
        const QString scope = scopeFor(run.plans.at(0));
        Q_EMIT s.session->itemStarted(0, scope, 4321);
        QCOMPARE(env.state(runId), QStringLiteral("running"));
        QCOMPARE(env.role(runId, "unit").toString(), scope);
        QCOMPARE(env.role(runId, "mainPid").toUInt(), 4321u);
        QCOMPARE(readJson(run.plans.at(0).runDir + QStringLiteral("/run.json")).value(QStringLiteral("rootScope")).toString(), scope);
        QVERIFY(env.sd.isWatched(Bus::System, scope)); // secondary source
        // OUT → the log (both streams into one file)
        Q_EMIT s.session->itemOutput(0, 1, QByteArray("hello from root\n"));
        Q_EMIT s.session->itemOutput(0, 2, QByteArray("warning\n"));
        QTRY_VERIFY(QFile(run.plans.at(0).logPath).size() > 0);
        // a system-bus change while the session lives does not end the run (EXIT is authoritative)
        env.sd.setUnit(Bus::System, unitState(scope, QStringLiteral("inactive"), QStringLiteral("dead")));
        QCOMPARE(env.state(runId), QStringLiteral("running"));
        Q_EMIT s.session->itemExited(0, QStringLiteral("exited"), 3);
        QCOMPARE(env.state(runId), QStringLiteral("finished"));
        QCOMPARE(env.role(runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(runId, "exitCode").toInt(), 3);
        QFile log(run.plans.at(0).logPath);
        QVERIFY(log.open(QIODevice::ReadOnly));
        const QByteArray content = log.readAll();
        QVERIFY2(content.contains("hello from root\nwarning\n# ---- "), content.constData());
        QVERIFY(!env.sd.isWatched(Bus::System, scope)); // scopes are collected by systemd: no acknowledgement
        QVERIFY(env.sd.callsOf(QStringLiteral("resetFailedUnit")).isEmpty());
        Q_EMIT s.session->finished(RootSession::EndReason::Completed, QString());
        QCOMPARE(env.rt->sessionFor(runId), nullptr);
    }

    void refuseAndWarn()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 2, 2);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        Q_EMIT s.session->checkResult(0, QStringLiteral("refuse"), QStringLiteral("S03"), QStringLiteral("group-writable"));
        Q_EMIT s.session->checkResult(1, QStringLiteral("warn"), QStringLiteral("S12"), QString());
        Q_EMIT s.session->checkResult(1, QStringLiteral("ok"), QStringLiteral("S01"), QString());
        const QString first = run.plans.at(0).runId;
        const QString second = run.plans.at(1).runId;
        QCOMPARE(env.state(first), QStringLiteral("finished"));
        QCOMPARE(env.role(first, "outcome").toString(), QStringLiteral("refused"));
        QCOMPARE(env.role(first, "detail").toString(), QStringLiteral("S03"));
        QCOMPARE(readJson(run.plans.at(0).runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), true); // safetyRefused
        QCOMPARE(env.state(second), QStringLiteral("starting")); // the run continues
        QCOMPARE(env.role(second, "detail").toString(), QStringLiteral("S12"));
        // a later EXIT refused for the same item changes nothing
        Q_EMIT s.session->itemExited(0, QStringLiteral("refused"), 0);
        QCOMPARE(env.role(first, "outcome").toString(), QStringLiteral("refused"));
    }

    void preHelloEndReasons_data()
    {
        QTest::addColumn<int>("reason");
        QTest::addColumn<QString>("outcome");
        QTest::addColumn<bool>("errorText");
        QTest::newRow("cancelled") << int(RootSession::EndReason::Cancelled) << QStringLiteral("cancelled") << false;
        QTest::newRow("aborted") << int(RootSession::EndReason::Aborted) << QStringLiteral("cancelled") << false;
        QTest::newRow("denied") << int(RootSession::EndReason::Denied) << QStringLiteral("denied") << true;
        QTest::newRow("elevator failed") << int(RootSession::EndReason::ElevatorFailed) << QStringLiteral("startFailed") << true;
        QTest::newRow("helper error") << int(RootSession::EndReason::HelperError) << QStringLiteral("startFailed") << true;
        QTest::newRow("protocol error") << int(RootSession::EndReason::ProtocolError) << QStringLiteral("startFailed") << true;
    }

    void preHelloEndReasons()
    {
        QFETCH(int, reason);
        QFETCH(QString, outcome);
        QFETCH(bool, errorText);
        Env env;
        const RootRun run = rootRun(env.paths, 3, 2);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        const QString longDetail = QString(300, QLatin1Char('d'));
        Q_EMIT s.session->finished(RootSession::EndReason(reason), longDetail);
        for (const LaunchPlan &p : run.plans) {
            QCOMPARE(env.state(p.runId), QStringLiteral("finished"));
            QCOMPARE(env.role(p.runId, "outcome").toString(), outcome);
            QCOMPARE(env.rt->sessionFor(p.runId), nullptr);
            QCOMPARE(!env.role(p.runId, "errorText").toString().isEmpty(), errorText);
            if (outcome == QLatin1String("startFailed")) {
                QCOMPARE(env.role(p.runId, "detail").toString().size(), 200); // first 200 characters
            }
            // the text names what happened, never the enum's internal name (R08)
            const QString text = env.role(p.runId, "errorText").toString();
            QVERIFY2(!text.contains(QLatin1String("HelperError")) && !text.contains(QLatin1String("ProtocolError")), qPrintable(text));
            if (reason == int(RootSession::EndReason::HelperError) || reason == int(RootSession::EndReason::ProtocolError)) {
                QCOMPARE(text, RootSession::endReasonText(RootSession::EndReason(reason), longDetail.left(200)));
            }
        }
        const bool notified = readJson(run.plans.at(0).runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool();
        QCOMPARE(notified, outcome != QLatin1String("cancelled")); // no notification for cancelled
    }

    // a refused `sudo -n` says what to do, with sudo's own line, and never names the method id
    // ("sudo-nopasswd could not authorise the run (…)"); other methods name the program (R07)
    void deniedTextNamesNoMethodId_data()
    {
        QTest::addColumn<QString>("method");
        QTest::addColumn<int>("reason");
        QTest::addColumn<QString>("detail");
        QTest::addColumn<QString>("expected");
        const QString hint = QStringLiteral("sudo did not allow Super Launchbox to start this without a password. Set up passwordless sudo again in "
                                            "the settings under Security → Passwordless sudo, or choose another way to ask for the password. sudo "
                                            "said: sudo: a password is required");
        QTest::newRow("sudo-nopasswd denied") << QStringLiteral("sudo-nopasswd") << int(RootSession::EndReason::Denied) << hint << hint;
        QTest::newRow("sudo-nopasswd failed") << QStringLiteral("sudo-nopasswd") << int(RootSession::EndReason::ElevatorFailed) << QStringLiteral("exit code 3")
                                              << QStringLiteral("Could not get administrator rights with passwordless sudo (exit code 3).");
        QTest::newRow("pkexec denied") << QStringLiteral("pkexec") << int(RootSession::EndReason::Denied) << QString()
                                       << QStringLiteral("Could not get administrator rights with pkexec.");
    }

    void deniedTextNamesNoMethodId()
    {
        QFETCH(QString, method);
        QFETCH(int, reason);
        QFETCH(QString, detail);
        QFETCH(QString, expected);
        Env env;
        const RootRun run = rootRun(env.paths, 7, 1, false, method);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        Q_EMIT s.session->finished(RootSession::EndReason(reason), detail);
        const QString runId = run.plans.at(0).runId;
        QCOMPARE(env.state(runId), QStringLiteral("finished"));
        const QString text = env.role(runId, "errorText").toString();
        QCOMPARE(text, expected);
        QVERIFY2(!text.contains(QLatin1String("sudo-nopasswd")), qPrintable(text));
    }

    void lostFallsBackToTheSystemBus()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 5, 1);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        const QString runId = run.plans.at(0).runId;
        const QString scope = scopeFor(run.plans.at(0));
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        Q_EMIT s.session->itemStarted(0, scope, 99);
        env.sd.setUnit(Bus::System, unitState(scope, QStringLiteral("active"), QStringLiteral("running")));
        Q_EMIT s.session->itemExited(0, QStringLiteral("lost"), 0); // an event, not an outcome
        QCOMPARE(env.state(runId), QStringLiteral("running"));
        QVERIFY(!env.role(runId, "errorText").toString().isEmpty()); // R18
        Q_EMIT s.session->finished(RootSession::EndReason::HelperError, QStringLiteral("root helper ended unexpectedly"));
        QCOMPARE(env.state(runId), QStringLiteral("running"));
        QCOMPARE(env.rt->sessionFor(runId), nullptr);
        // the scope on the system bus decides now
        env.sd.removeUnit(Bus::System, scope);
        QCOMPARE(env.state(runId), QStringLiteral("finished"));
        QCOMPARE(env.role(runId, "outcome").toString(), QStringLiteral("unknown"));
    }

    void lostBeforeStartedFinishes()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 6, 1);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        Q_EMIT s.session->itemExited(0, QStringLiteral("lost"), 0);
        QCOMPARE(env.state(run.plans.at(0).runId), QStringLiteral("finished"));
        QCOMPARE(env.role(run.plans.at(0).runId, "outcome").toString(), QStringLiteral("unknown"));
    }

    void stopThroughTheSession()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 7, 1);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        const QString runId = run.plans.at(0).runId;
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        Q_EMIT s.session->itemStarted(0, scopeFor(run.plans.at(0)), 100);
        env.rt->stop(runId);
        QCOMPARE(env.state(runId), QStringLiteral("stopping"));
        QVERIFY(readJson(run.plans.at(0).runDir + QStringLiteral("/run.json")).value(QStringLiteral("stopRequested")).toBool());
        QVERIFY(env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty()); // STOP i TERM goes over the channel
        QTRY_VERIFY(readJson(run.plans.at(0).runDir + QStringLiteral("/run.json")).value(QStringLiteral("killSent")).toBool()); // escalation: STOP i KILL
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        Q_EMIT s.session->itemExited(0, QStringLiteral("killed"), SIGKILL);
        QCOMPARE(env.role(runId, "outcome").toString(), QStringLiteral("killed"));
    }

    void stopWhileAuthorizingAborts()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 8, 1);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        const QString runId = run.plans.at(0).runId;
        QCOMPARE(env.state(runId), QStringLiteral("authorizing"));
        env.rt->stop(runId); // session->abort()
        QCOMPARE(env.state(runId), QStringLiteral("stopping"));
        // the session reports the abort; emitted here in case it has not done so yet
        if (env.rt->sessionFor(runId)) {
            Q_EMIT s.session->finished(RootSession::EndReason::Aborted, QString());
        }
        QTRY_COMPARE(env.state(runId), QStringLiteral("finished"));
        QCOMPARE(env.role(runId, "outcome").toString(), QStringLiteral("cancelled"));
    }

    void runDirFailureAbortsTheWholeSession()
    {
        Env env;
        RootRun run = rootRun(env.paths, 9, 2);
        QDir().mkpath(run.plans.at(1).runDir); // the second run dir exists already → R03
        Started s = startRoot(env, run);
        QPointer<RootSession> guard(s.session);
        QTRY_VERIFY(s.result->called);
        QVERIFY(!s.result->ok);
        QCOMPARE(s.result->code, QStringLiteral("R03"));
        QCOMPARE(env.rt->model()->rowCount(), 0); // every row removed
        QVERIFY(!QFileInfo::exists(run.plans.at(0).runDir));
        QTRY_VERIFY(guard.isNull()); // the session is gone
    }

    void unavailableIsR01()
    {
        Env env;
        env.sd.setAvailable(Bus::Session, false);
        const RootRun run = rootRun(env.paths, 11, 1);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        QCOMPARE(s.result->code, QStringLiteral("R01"));
        QVERIFY(!QFileInfo::exists(run.plans.at(0).runDir));
    }

    void elevatedTerminal()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 12, 1, true);
        env.sd.autoActivate = false;
        Started s = startRoot(env, run);
        const LaunchPlan &plan = run.plans.at(0);
        // the outer terminal unit is watched before it starts
        const QStringList calls = env.methods();
        const qsizetype startAt = calls.indexOf(QStringLiteral("startTransientUnit ") + plan.primary.name);
        QVERIFY(startAt >= 0);
        QVERIFY(calls.indexOf(QStringLiteral("watchUnit ") + plan.primary.name) < startAt);
        QTRY_VERIFY(s.result->called);
        QVERIFY(s.result->ok);
        QVERIFY(QFileInfo::exists(plan.runDir + QStringLiteral("/hold")));
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        QCOMPARE(env.state(plan.runId), QStringLiteral("authorizing")); // the user types the sudo password
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        Q_EMIT s.session->itemStarted(0, scopeFor(plan), 55);
        Q_EMIT s.session->itemExited(0, QStringLiteral("exited"), 0);
        QCOMPARE(env.state(plan.runId), QStringLiteral("holding")); // the window is still open
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("success"));
        env.sd.removeUnit(Bus::Session, plan.primary.name);
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
    }

    // Only the held window is left: Stop and Force Stop close it on the session bus, at once and
    // without asking for a password for a scope that has ended.
    void holdingWindowIsStoppedWithoutThePassword_data()
    {
        QTest::addColumn<bool>("force");
        QTest::newRow("stop") << false;
        QTest::newRow("force stop") << true;
    }

    void holdingWindowIsStoppedWithoutThePassword()
    {
        QFETCH(bool, force);
        Env env;
        const RootRun run = rootRun(env.paths, 17, 1, true);
        env.sd.autoActivate = false;
        Started s = startRoot(env, run);
        const LaunchPlan &plan = run.plans.at(0);
        QTRY_VERIFY(s.result->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        Q_EMIT s.session->itemStarted(0, scopeFor(plan), 55);
        Q_EMIT s.session->itemExited(0, QStringLiteral("exited"), 0);
        Q_EMIT s.session->finished(RootSession::EndReason::Completed, QString());
        QCOMPARE(env.state(plan.runId), QStringLiteral("holding"));
        env.sd.calls.clear();
        if (force) {
            env.rt->kill(plan.runId);
            env.sd.removeUnit(Bus::Session, plan.primary.name);
        } else {
            env.rt->stop(plan.runId);
            QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
            QVERIFY(QFileInfo::exists(plan.runDir + QStringLiteral("/nohold")));
            QCOMPARE(env.methods(), QStringList{QStringLiteral("stopUnit ") + plan.primary.name});
        }
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished")); // the fake closes the window
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("success")); // the program's outcome stays
        for (const auto &c : env.sd.callsOf(QStringLiteral("stopUnit")) + env.sd.callsOf(QStringLiteral("killUnit"))) {
            QCOMPARE(c.bus, Bus::Session);
        }
    }

    void approvalRefusalIsOneMessage_data()
    {
        QTest::addColumn<bool>("tty");
        QTest::addColumn<bool>("offers");
        QTest::addColumn<QString>("code");
        QTest::addColumn<bool>("quiet");
        QTest::newRow("terminal, not approved") << true << true << QStringLiteral("S44") << true;
        QTest::newRow("terminal, changed") << true << true << QStringLiteral("S45") << true;
        QTest::newRow("background, not approved") << false << true << QStringLiteral("S44") << true;
        QTest::newRow("terminal, other refusal") << true << true << QStringLiteral("S03") << false;
        QTest::newRow("batch: no approval offered") << true << false << QStringLiteral("S44") << false;
    }

    void approvalRefusalIsOneMessage()
    {
        // when the Launcher opens the approval for a refusal S44/S45
        // (RunRecord::offersApproval), that dialog is the one message: no notification, and a
        // terminal that shows the refusal does not wait for Enter (nohold) and is closed. Other
        // refusals, and a batch (which offers no approval), are told as before.
        QFETCH(bool, tty);
        QFETCH(bool, offers);
        QFETCH(QString, code);
        QFETCH(bool, quiet);
        Env env;
        RootRun run = rootRun(env.paths, 15, 1, tty, QStringLiteral("sudo-nopasswd"));
        run.records[0].offersApproval = offers;
        env.sd.autoActivate = false;
        Started s = startRoot(env, run);
        const LaunchPlan &plan = run.plans.at(0);
        QTRY_VERIFY(s.result->called);
        QVERIFY(s.result->ok);
        if (tty) {
            env.sd.setUnit(Bus::Session, running(plan.primary.name));
        }
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        const QStringList before = env.notifier.sentForTesting();
        Q_EMIT s.session->checkResult(0, QStringLiteral("refuse"), code, QStringLiteral("/usr/local/sbin/fix"));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("refused"));
        // not counted as unseen (the "finished while away" summary): the user was told either way
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), true);
        const QStringList sent = env.notifier.sentForTesting().mid(before.size());
        bool stopped = false;
        for (const auto &c : env.sd.callsOf(QStringLiteral("stopUnit"))) {
            stopped = stopped || c.name == plan.primary.name;
        }
        if (quiet) {
            QVERIFY2(sent.isEmpty(), qPrintable(sent.join(u'|')));
            QCOMPARE(QFileInfo::exists(plan.runDir + QStringLiteral("/nohold")), tty);
            QCOMPARE(stopped, tty); // the window closes even when it already holds
        } else {
            QCOMPARE(sent.size(), 1);
            QVERIFY(sent.first().startsWith(QStringLiteral("safetyWarning: ")));
            QVERIFY(!QFileInfo::exists(plan.runDir + QStringLiteral("/nohold")));
            QVERIFY(!stopped);
        }
    }

    void elevatedTerminalClosedBeforeHello()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 13, 1, true);
        env.sd.autoActivate = false;
        Started s = startRoot(env, run);
        const LaunchPlan &plan = run.plans.at(0);
        QTRY_VERIFY(s.result->called);
        env.sd.setUnit(Bus::Session, running(plan.primary.name));
        writeRunFile(plan.runDir, QStringLiteral("status"), "1\n"); // sudo: wrong password three times / window closed
        env.sd.setUnit(Bus::Session, unitState(plan.primary.name, QStringLiteral("inactive"), QStringLiteral("dead"), 1, 0));
        // RunTracker passed the code to externalElevatorFinished(); the session maps it and reports
        if (env.rt->sessionFor(plan.runId)) {
            Q_EMIT s.session->finished(RootSession::EndReason::Cancelled, QString());
        }
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("cancelled"));
    }

    void elevatedTerminalOuterStartError()
    {
        Env env;
        const RootRun run = rootRun(env.paths, 14, 1, true);
        env.sd.failNext(QStringLiteral("startTransientUnit"), QStringLiteral("org.freedesktop.systemd1.Bad"), QStringLiteral("no terminal"));
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        QVERIFY(!s.result->ok);
        QCOMPARE(s.result->code, QStringLiteral("R02"));
        const QString runId = run.plans.at(0).runId;
        QCOMPARE(env.state(runId), QStringLiteral("finished"));
        QCOMPARE(env.role(runId, "outcome").toString(), QStringLiteral("startFailed"));
    }

    void xhostReleasedWhenTheRunEnds_data()
    {
        QTest::addColumn<bool>("single");
        QTest::newRow("run") << false;
        QTest::newRow("single instance") << true; // acquired as instance "single"
    }

    void xhostReleasedWhenTheRunEnds()
    {
        // the Launcher acquires the grant under the root scope name; RunTracker releases that same
        // name when the run ends. xhost is a small emulator of the access list.
        QFETCH(bool, single);
        const QString xhost = Test::writeStubScript(QStringLiteral("xhost-list"),
                                                    "f=\"$(dirname \"$HOME\")/xhost-state\"\ntouch \"$f\"\n"
                                                    "case $1 in\n"
                                                    "'') echo 'access control enabled'; cat \"$f\" ;;\n"
                                                    "+si:localuser:root) grep -qx 'SI:localuser:root' \"$f\" || echo 'SI:localuser:root' >>\"$f\" ;;\n"
                                                    "-si:localuser:root) grep -vx 'SI:localuser:root' \"$f\" >\"$f.tmp\"; mv \"$f.tmp\" \"$f\" ;;\n"
                                                    "esac\n");
        Test::setStubMode(QStringLiteral("xhost"), QStringLiteral("script:") + xhost);
        Env env;
        RootRun run = rootRun(env.paths, single ? 16 : 15, 1);
        run.records[0].xhost = true;
        run.records[0].singleInstance = single ? QStringLiteral("single") : QString();
        XhostGuard guard;
        env.rt->setXhostGuard(&guard);
        const QString acquiredAs = UnitNames::rootScope(run.records[0].unitUser.isEmpty() ? QStringLiteral("alice") : run.records[0].unitUser,
                                                        UnitNames::rootSuffix(kToken, run.plans.at(0).itemId, single ? QStringLiteral("single") : run.plans.at(0).runId));
        bool granted = false;
        guard.acquire(acquiredAs, [&granted](bool ok, const QString &) {
            granted = ok;
        });
        QTRY_VERIFY(granted);
        QCOMPARE(guard.holders(), 1);
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        Q_EMIT s.session->authenticated(QStringLiteral("alice"));
        Q_EMIT s.session->itemStarted(0, scopeFor(run.plans.at(0)), 1);
        Q_EMIT s.session->itemExited(0, QStringLiteral("exited"), 0);
        QTRY_COMPARE(guard.holders(), 0);
        Test::setStubMode(QStringLiteral("xhost"), QString());
    }

    // A refused start registers no run, so no run's end would give the grant back: the refusal
    // itself does, for every member of the session.
    void xhostReleasedWhenTheStartIsRefused()
    {
        const QString xhost = Test::writeStubScript(QStringLiteral("xhost-list-refused"),
                                                    "f=\"$(dirname \"$HOME\")/xhost-state\"\ntouch \"$f\"\n"
                                                    "case $1 in\n"
                                                    "'') echo 'access control enabled'; cat \"$f\" ;;\n"
                                                    "+si:localuser:root) grep -qx 'SI:localuser:root' \"$f\" || echo 'SI:localuser:root' >>\"$f\" ;;\n"
                                                    "-si:localuser:root) grep -vx 'SI:localuser:root' \"$f\" >\"$f.tmp\"; mv \"$f.tmp\" \"$f\" ;;\n"
                                                    "esac\n");
        Test::setStubMode(QStringLiteral("xhost"), QStringLiteral("script:") + xhost);
        Env env;
        RootRun run = rootRun(env.paths, 17, 2);
        run.records[0].xhost = true;
        run.records[1].xhost = true;
        run.records[1].singleInstance = QStringLiteral("single");
        XhostGuard guard;
        env.rt->setXhostGuard(&guard);
        const QString user = run.records[0].unitUser.isEmpty() ? QStringLiteral("alice") : run.records[0].unitUser;
        const QStringList scopes = {UnitNames::rootScope(user, UnitNames::rootSuffix(kToken, run.plans.at(0).itemId, run.plans.at(0).runId)),
                                    UnitNames::rootScope(user, UnitNames::rootSuffix(kToken, run.plans.at(1).itemId, QStringLiteral("single")))};
        int granted = 0;
        for (const QString &scope : scopes) {
            guard.acquire(scope, [&granted](bool ok, const QString &) {
                granted += ok ? 1 : 0;
            });
        }
        QTRY_COMPARE(granted, 2);
        QCOMPARE(guard.holders(), 2);
        QDir().mkpath(run.plans.at(1).runDir); // the second run dir exists already → R03
        Started s = startRoot(env, run);
        QTRY_VERIFY(s.result->called);
        QVERIFY(!s.result->ok);
        QCOMPARE(s.result->code, QStringLiteral("R03"));
        QTRY_COMPARE(guard.holders(), 0);
        QTRY_VERIFY(!guard.granted());
        Test::setStubMode(QStringLiteral("xhost"), QString());
    }
};

QTEST_GUILESS_MAIN(TestRunTrackerRoot)
#include "tst_runtracker_root.moc"
