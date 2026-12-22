// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunTracker start rules: R01/R15 refusals without touching the filesystem, run directory and file
// modes, run.json content, the log header before the start, the row before the D-Bus call,
// watch-before-start order, a start error row (R02), UnitExists for a single instance (finished
// leftover → acknowledged + one retry; live → R05), R03/R04, a Stop while the start is pending, and
// recordInstant.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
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
}

class TestRunTrackerStart : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void conventions()
    {
        SLB_REQUIRE_CONVENTIONS(RunTracker::staticMetaObject);
        RunTracker rt(nullptr, nullptr, nullptr, nullptr);
        QVERIFY(rt.model());
        QCOMPARE(rt.model()->rowCount(), 0);
        QCOMPARE(rt.model()->roleNames().size(), 33);
        QCOMPARE(rt.model()->get(0), QVariantMap());
        QCOMPARE(rt.model()->indexOfRun(rid(1)), -1);
    }

    void refusesWhenUnavailable()
    {
        Env env;
        env.sd.setAvailable(Bus::Session, false);
        QVERIFY(!env.rt->available());
        QVERIFY(!env.rt->errorText().isEmpty());
        const LaunchPlan plan = userPlan(env.paths, 1);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        QVERIFY(!r->ok);
        QCOMPARE(r->code, QStringLiteral("R01"));
        QVERIFY(!QFileInfo::exists(plan.runDir)); // no filesystem change
        QVERIFY(!QFileInfo::exists(plan.logPath));
        QVERIFY(env.sd.callsOf(QStringLiteral("startTransientUnit")).isEmpty());
        QCOMPARE(env.rt->model()->rowCount(), 0);
    }

    void refusesAt64Active()
    {
        Env env;
        for (int i = 1; i <= 64; ++i) {
            const LaunchPlan plan = userPlan(env.paths, i, i, false);
            env.start(plan, recordFor(plan));
        }
        QTRY_COMPARE(env.rt->runningCount(), 64);
        const LaunchPlan extra = userPlan(env.paths, 65, 65);
        auto r = env.start(extra, recordFor(extra));
        QTRY_VERIFY(r->called);
        QCOMPARE(r->code, QStringLiteral("R15"));
        QCOMPARE(r->args, QStringList{QStringLiteral("64")});
        QVERIFY(!QFileInfo::exists(extra.runDir));
        QVERIFY(!QFileInfo::exists(extra.logPath));
        QCOMPARE(env.rt->model()->rowCount(), 64);
    }

    void runDirFilesAndRunJson()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 2);
        RunRecord rec = recordFor(plan);
        rec.extraArgs = {QStringLiteral("--full")};
        rec.desktopAction = QStringLiteral("new-window");
        QSignalSpy added(env.rt.get(), &RunTracker::runAdded);
        auto r = env.start(plan, rec);
        // the row (and runAdded) before the D-Bus reply
        QCOMPARE(added.size(), 1);
        QCOMPARE(added.constFirst().at(0).toString(), plan.runId);
        QCOMPARE(env.state(plan.runId), QStringLiteral("starting"));
        QVERIFY(!r->called);
        // directories 0700, files with their modes, run.json 0600
        QCOMPARE(modeOf(env.paths.runtimeBase), 0700);
        QCOMPARE(modeOf(env.paths.runtimeBase + QStringLiteral("/") + kToken), 0700);
        QCOMPARE(modeOf(env.paths.runsDir(kToken)), 0700);
        QCOMPARE(modeOf(plan.runDir), 0700);
        QCOMPARE(modeOf(plan.runDir + QStringLiteral("/launch.sh")), 0700);
        QCOMPARE(modeOf(plan.runDir + QStringLiteral("/hold")), 0600);
        QCOMPARE(modeOf(plan.runDir + QStringLiteral("/holdaction")), 0600);
        QCOMPARE(modeOf(plan.runDir + QStringLiteral("/run.json")), 0600);
        QFile hold(plan.runDir + QStringLiteral("/hold"));
        QVERIFY(hold.open(QIODevice::ReadOnly));
        QCOMPARE(hold.readAll(), QByteArray("onerror\n"));
        const QJsonObject json = readJson(plan.runDir + QStringLiteral("/run.json"));
        QCOMPARE(json.value(QStringLiteral("v")).toInt(), 1);
        QCOMPARE(json.value(QStringLiteral("runId")).toString(), plan.runId);
        QCOMPARE(json.value(QStringLiteral("token")).toString(), kToken);
        QCOMPARE(json.value(QStringLiteral("kind")).toString(), QStringLiteral("terminal"));
        QCOMPARE(json.value(QStringLiteral("primaryUnit")).toString(), plan.primary.name);
        QCOMPARE(json.value(QStringLiteral("trackedUnit")).toString(), plan.trackedUnit);
        QCOMPARE(json.value(QStringLiteral("runDir")).toString(), plan.runDir);
        QCOMPARE(json.value(QStringLiteral("extraArgs")).toArray().first().toString(), QStringLiteral("--full"));
        QCOMPARE(json.value(QStringLiteral("desktopAction")).toString(), QStringLiteral("new-window"));
        QCOMPARE(json.value(QStringLiteral("stopRequested")).toBool(), false);
        QCOMPARE(json.value(QStringLiteral("killSent")).toBool(), false);
        // every RunRecord field is a key
        for (const char *key : {"itemKey", "itemId", "itemName", "mode", "method", "root", "rootScope", "chainUnitPattern", "logPath",
                                "journalIdentifier", "startMs", "batchId", "chainId", "stopRequestedMs", "displayArgv", "xhost", "itemKind", "iconName",
                                "unitUser", "source", "stepKeys", "parentRunId", "singleInstance", "stopTimeoutSec", "notify",
                                "notifyMinDurationSec"}) {
            QVERIFY2(json.contains(QLatin1String(key)), key);
        }
        // every unit is watched before the start
        const QStringList calls = env.methods();
        const qsizetype startAt = calls.indexOf(QStringLiteral("startTransientUnit ") + plan.primary.name);
        QVERIFY(startAt > 0);
        QVERIFY(calls.indexOf(QStringLiteral("watchUnit ") + plan.primary.name) < startAt);
        QVERIFY(calls.indexOf(QStringLiteral("watchUnit ") + plan.trackedUnit) < startAt);
        QVERIFY(calls.indexOf(QStringLiteral("watchUnit ") + plan.primary.name) >= 0);
        QVERIFY(calls.indexOf(QStringLiteral("watchUnit ") + plan.trackedUnit) >= 0);
        QTRY_VERIFY(r->called);
        QVERIFY(r->ok);
        // starting until a unit state says otherwise
        QCOMPARE(env.state(plan.runId), QStringLiteral("starting"));
    }

    void logHeaderBeforeStart()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 3);
        env.sd.deferReplies = true;
        auto r = env.start(plan, recordFor(plan));
        // the log exists with its header when the start is sent
        QVERIFY(QFileInfo::exists(plan.logPath));
        QCOMPARE(modeOf(plan.logPath), 0600);
        QFile log(plan.logPath);
        QVERIFY(log.open(QIODevice::ReadOnly));
        QVERIFY(log.readAll().startsWith("# Super Launchbox · Item\n"));
        QCOMPARE(env.sd.callsOf(QStringLiteral("startTransientUnit")).size(), 1);
        QCOMPARE(env.sd.callsOf(QStringLiteral("startTransientUnit")).constFirst().spec, plan.primary);
        env.sd.flush();
        QTRY_VERIFY(r->called);
        QVERIFY(r->ok);
        env.sd.deferReplies = false;
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running")); // autoActivate → active/running
        QCOMPARE(env.role(plan.runId, "mainPid").toUInt(), 4242u);
        QCOMPARE(env.role(plan.runId, "unit").toString(), plan.trackedUnit);
    }

    void startErrorRowStays()
    {
        Env env;
        env.sd.failNext(QStringLiteral("startTransientUnit"), QStringLiteral("org.freedesktop.systemd1.SomethingFailed"), QStringLiteral("boom"));
        const LaunchPlan plan = userPlan(env.paths, 4);
        QSignalSpy finished(env.rt.get(), &RunTracker::runFinished);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        QVERIFY(!r->ok);
        QCOMPARE(r->code, QStringLiteral("R02"));
        QCOMPARE(r->args, QStringList({QStringLiteral("org.freedesktop.systemd1.SomethingFailed"), QStringLiteral("boom")}));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("startFailed"));
        QVERIFY(env.role(plan.runId, "errorText").toString().contains(QLatin1String("boom")));
        QCOMPARE(finished.size(), 1);
        const QJsonObject final = readJson(plan.runDir + QStringLiteral("/final.json"));
        QCOMPARE(final.value(QStringLiteral("outcome")).toString(), QStringLiteral("startFailed"));
        QCOMPARE(final.value(QStringLiteral("notified")).toBool(), true); // failure class, notify "failure"
    }

    void unitExistsLeftoverIsAcknowledged()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 5);
        plan.primary.name = runUnit(plan.itemId, QStringLiteral("single"));
        plan.trackedUnit = plan.primary.name;
        RunRecord rec = recordFor(plan);
        rec.singleInstance = QStringLiteral("single");
        // a finished leftover of an earlier run (RemainAfterExit) that no row owns
        env.sd.setUnit(Bus::Session, exitedOk(plan.primary.name));
        auto r = env.start(plan, rec);
        QTRY_VERIFY(r->called);
        QVERIFY2(r->ok, qPrintable(r->code));
        const QStringList calls = env.methods();
        const QString name = plan.primary.name;
        const qsizetype first = calls.indexOf(QStringLiteral("startTransientUnit ") + name);
        const qsizetype reset = calls.indexOf(QStringLiteral("resetFailedUnit ") + name);
        const qsizetype stop = calls.indexOf(QStringLiteral("stopUnit ") + name);
        const qsizetype second = calls.lastIndexOf(QStringLiteral("startTransientUnit ") + name);
        QVERIFY(first >= 0 && reset > first && stop > reset && second > stop);
        QCOMPARE(env.sd.callsOf(QStringLiteral("startTransientUnit")).size(), 2); // one retry only
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running")); // the leftover's stop did not end the new run
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QString());
    }

    void unitExistsLiveIsR05()
    {
        Env env;
        LaunchPlan first = userPlan(env.paths, 6);
        first.primary.name = runUnit(first.itemId, QStringLiteral("single"));
        first.trackedUnit = first.primary.name;
        RunRecord rec1 = recordFor(first);
        rec1.singleInstance = QStringLiteral("single");
        auto r1 = env.start(first, rec1);
        QTRY_COMPARE(env.state(first.runId), QStringLiteral("running"));
        LaunchPlan second = userPlan(env.paths, 7);
        second.primary.name = first.primary.name;
        second.trackedUnit = first.primary.name;
        RunRecord rec2 = recordFor(second);
        rec2.singleInstance = QStringLiteral("single");
        auto r2 = env.start(second, rec2);
        QTRY_VERIFY(r2->called);
        QVERIFY(!r2->ok);
        QCOMPARE(r2->code, QStringLiteral("R05"));
        QCOMPARE(r2->args, QStringList{second.itemName});
        QCOMPARE(env.rt->model()->indexOfRun(second.runId), -1); // row removed
        QVERIFY(!QFileInfo::exists(second.runDir)); // run dir removed
        QCOMPARE(env.state(first.runId), QStringLiteral("running"));
        QVERIFY(env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty());
    }

    void runDirFailureIsR03()
    {
        Env env;
        QDir().mkpath(env.paths.runtimeBase + QStringLiteral("/") + kToken);
        QFile blocker(env.paths.runsDir(kToken)); // a file where the runs directory belongs
        QVERIFY(blocker.open(QIODevice::WriteOnly));
        blocker.close();
        const LaunchPlan plan = userPlan(env.paths, 8);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        QCOMPARE(r->code, QStringLiteral("R03"));
        QCOMPARE(r->args.value(0), plan.runDir);
        QVERIFY(env.sd.callsOf(QStringLiteral("startTransientUnit")).isEmpty());
        QCOMPARE(env.rt->model()->rowCount(), 0);
        QVERIFY(!QFileInfo::exists(plan.logPath));
    }

    void neededFoldersAreCreated()
    {
        // the Proton prefix: Proton opens a lock file in it and does not create it
        Env env;
        Test::TempTree tree;
        const QString prefix = tree.path(QStringLiteral("prefixes/proton-default"));
        LaunchPlan plan = userPlan(env.paths, 18);
        plan.neededDirs = {prefix};
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        QVERIFY(r->ok);
        for (const QString &dir : {prefix, QFileInfo(prefix).absolutePath()}) {
            QVERIFY(QFileInfo(dir).isDir());
            QCOMPARE(QFileInfo(dir).permissions() & QFileDevice::Permissions(0x077), QFileDevice::Permissions());
        }
        // a folder that cannot be created is named, and nothing starts
        const int starts = env.sd.callsOf(QStringLiteral("startTransientUnit")).size();
        LaunchPlan bad = userPlan(env.paths, 19, 2);
        bad.neededDirs = {tree.write(QStringLiteral("file"), "x") + QStringLiteral("/prefix")};
        r = env.start(bad, recordFor(bad));
        QTRY_VERIFY(r->called);
        QVERIFY(!r->ok);
        QCOMPARE(r->code, QStringLiteral("R22")); // a folder the program needs, not the folder of the run's files (R03)
        QCOMPARE(r->args.value(0), bad.neededDirs.first());
        QVERIFY(!r->args.value(1).isEmpty());
        QCOMPARE(env.sd.callsOf(QStringLiteral("startTransientUnit")).size(), starts);
        QVERIFY(!QFileInfo::exists(bad.runDir));
    }

    void logFailureIsR04()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 9);
        plan.logPath = env.paths.stateBase + QStringLiteral("/elsewhere/x/20261019-100000-") + plan.runId + QStringLiteral(".log");
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        QCOMPARE(r->code, QStringLiteral("R04"));
        QCOMPARE(r->args.value(0), plan.logPath);
        QVERIFY(!QFileInfo::exists(plan.runDir)); // run dir removed again
        QVERIFY(env.sd.callsOf(QStringLiteral("startTransientUnit")).isEmpty());
        QCOMPARE(env.rt->model()->rowCount(), 0);
    }

    void stopDuringPendingStart()
    {
        Env env;
        env.sd.deferReplies = true;
        const LaunchPlan plan = userPlan(env.paths, 10);
        auto r = env.start(plan, recordFor(plan));
        env.rt->stop(plan.runId);
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QVERIFY(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("stopRequested")).toBool());
        QVERIFY(env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty()); // sent when the start reply arrives
        env.sd.deferReplies = false;
        env.sd.flush();
        QTRY_VERIFY(r->called);
        QVERIFY(r->ok);
        QTRY_COMPARE(env.sd.callsOf(QStringLiteral("stopUnit")).size(), 1);
        QCOMPARE(env.sd.callsOf(QStringLiteral("stopUnit")).constFirst().name, plan.trackedUnit);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("stopped"));
    }

    void defaultsFilledFromThePlan()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 11);
        RunRecord rec;
        rec.itemKey = plan.itemKey;
        rec.itemId = plan.itemId;
        rec.itemName = plan.itemName;
        rec.runId = plan.runId;
        auto r = env.start(plan, rec);
        QTRY_VERIFY(r->called);
        const auto stored = env.rt->record(plan.runId);
        QVERIFY(stored);
        QCOMPARE(stored->token, kToken);
        QCOMPARE(stored->runDir, plan.runDir);
        QCOMPARE(stored->primaryUnit, plan.primary.name);
        QCOMPARE(stored->trackedUnit, plan.trackedUnit);
        QCOMPARE(stored->logPath, plan.logPath);
        QCOMPARE(stored->kind, QStringLiteral("unit"));
        QVERIFY(stored->startMs > 0);
        QVERIFY(!env.rt->record(rid(999)).has_value());
    }

    void journalRunHasNoLogFile()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 12, 1, false);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        QVERIFY(r->ok);
        QCOMPARE(env.role(plan.runId, "journalId").toString(), plan.journalIdentifier);
        QCOMPARE(env.role(plan.runId, "logPath").toString(), QString());
        QVERIFY(!QFileInfo::exists(env.paths.logDir(kToken, plan.itemId)));
    }

    void recordInstantNeedsNoRow()
    {
        Env env;
        RunRecord rec;
        rec.runId = rid(13);
        rec.itemKey = QStringLiteral("/home/alice/Desktop/site.desktop");
        rec.kind = QStringLiteral("openUrl");
        env.rt->recordInstant(rec, QStringLiteral("opened"));
        QCOMPARE(env.rt->model()->rowCount(), 0);
        QVERIFY(env.sd.calls.size() <= 2); // nothing but the re-attach listing
    }

    void recordInstantWritesHistory()
    {
        Env env;
        QTest::qWait(50); // history load
        RunRecord rec;
        rec.runId = rid(14);
        rec.token = kToken;
        rec.itemKey = QStringLiteral("/home/alice/Desktop/site.desktop");
        rec.kind = QStringLiteral("openUrl");
        rec.startMs = QDateTime::currentMSecsSinceEpoch();
        env.rt->recordInstant(rec, QStringLiteral("opened"));
        QTRY_COMPARE(env.history.recordFor(rec.runId).value(QStringLiteral("outcome")).toString(), QStringLiteral("opened"));
    }

    void chainStepUnitsWatchedBeforeStart()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 15, 50);
        plan.kind = LaunchPlan::Kind::Chain;
        plan.stepUnitPattern = {QStringLiteral("app-superlaunchbox-%1_*@%2-s*.service").arg(kToken, plan.runId)};
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        rec.stepKeys = {QStringLiteral("/home/alice/bin/a"), QStringLiteral("/home/alice/bin/b")};
        auto r = env.start(plan, rec);
        QTRY_VERIFY(r->called);
        const QStringList calls = env.methods();
        const qsizetype startAt = calls.indexOf(QStringLiteral("startTransientUnit ") + plan.primary.name);
        int stepWatches = 0;
        for (qsizetype i = 0; i < startAt; ++i) {
            if (calls.at(i).startsWith(QLatin1String("watchUnit ")) && calls.at(i).contains(plan.runId + QStringLiteral("-s"))) {
                ++stepWatches;
            }
        }
        QCOMPARE(stepWatches, 2);
        QCOMPARE(env.role(plan.runId, "stepCount").toInt(), 2);
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/run.json")).value(QStringLiteral("chainUnitPattern")).toString(), plan.stepUnitPattern.constFirst());
    }
};

QTEST_GUILESS_MAIN(TestRunTrackerStart)
#include "tst_runtracker_start.moc"
