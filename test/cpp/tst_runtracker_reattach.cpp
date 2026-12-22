// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunTracker re-attach after a plasmashell restart: the restart is simulated by destroying and
// re-creating RunTracker over the same runtime directory and FakeSystemdClient table. Covered: rows
// from final.json (+ acknowledgement of loaded units), active rows (watched, live afterwards), runs
// that ended while away (from the unit, the terminal status file, the chain steps file, unknown),
// one finishedWhileAway decision, orphans (active and finished), login units ignored, an overdue
// stop killed at once, a stop still within its timeout, a re-attached batch member that fails later
// and notifies, root records (empty rootScope → cancelled at once / when the sudo terminal ends;
// scope gone → unknown; scope alive → system-bus tracking), foreign and stale run directories, the
// log cap on re-attach (also of a chain's step logs), the reattached flag, the system bus used for
// the first time or away, a manager that does not answer the listing, and `notify` = never.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTest>

#include <csignal>
#include <sys/stat.h>
#include <sys/time.h>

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

/// run.json written by hand (records the test cannot start through a plan, e.g. root runs).
[[maybe_unused]] void writeRecord(const RunRecord &r)
{
    QDir().mkpath(r.runDir);
    QJsonObject o;
    o.insert(QStringLiteral("v"), 1);
    o.insert(QStringLiteral("runId"), r.runId);
    o.insert(QStringLiteral("token"), r.token);
    o.insert(QStringLiteral("itemKey"), r.itemKey);
    o.insert(QStringLiteral("itemId"), r.itemId);
    o.insert(QStringLiteral("itemName"), r.itemName);
    o.insert(QStringLiteral("kind"), r.kind);
    o.insert(QStringLiteral("mode"), r.mode);
    o.insert(QStringLiteral("method"), r.method);
    o.insert(QStringLiteral("root"), r.root);
    o.insert(QStringLiteral("primaryUnit"), r.primaryUnit);
    o.insert(QStringLiteral("trackedUnit"), r.trackedUnit);
    o.insert(QStringLiteral("rootScope"), r.rootScope);
    o.insert(QStringLiteral("logPath"), r.logPath);
    o.insert(QStringLiteral("startMs"), r.startMs);
    o.insert(QStringLiteral("batchId"), r.batchId);
    o.insert(QStringLiteral("stopRequested"), r.stopRequested);
    o.insert(QStringLiteral("stopRequestedMs"), r.stopRequestedMs);
    o.insert(QStringLiteral("unitUser"), r.unitUser);
    o.insert(QStringLiteral("runDir"), r.runDir);
    o.insert(QStringLiteral("stepKeys"), QJsonArray::fromStringList(r.stepKeys));
    o.insert(QStringLiteral("notify"), r.notify);
    o.insert(QStringLiteral("stopTimeoutSec"), r.stopTimeoutSec);
    o.insert(QStringLiteral("killSent"), r.killSent);
    QFile f(r.runDir + QStringLiteral("/run.json"));
    if (f.open(QIODevice::WriteOnly)) {
        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
    }
}

[[maybe_unused]] void patchRunJson(const QString &runDir, const QString &key, const QJsonValue &value)
{
    QJsonObject o = readJson(runDir + QStringLiteral("/run.json"));
    o.insert(key, value);
    QFile f(runDir + QStringLiteral("/run.json"));
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
    }
}

/// Destroys the tracker (as a plasmashell exit would) and creates a new one over the same state.
[[maybe_unused]] void restart(Env &env, RunTracker::KeyForItemId keys = {})
{
    env.rt.reset();
    env.rt = std::make_unique<RunTracker>(&env.sd, &env.logs, &env.history, &env.notifier);
    env.rt->setPaths(env.paths);
    if (keys) {
        env.rt->setKeyForItemId(keys);
    }
    env.rt->setToken(kToken);
}

[[maybe_unused]] QString rootScope(const QString &item, const QString &runId)
{
    return QStringLiteral("superlaunchbox-alice-%1_%2-%3.scope").arg(kToken, item, runId);
}

[[maybe_unused]] RunRecord rootRecord(const Paths &paths, int n, int item, const QString &kind)
{
    RunRecord r;
    r.runId = rid(n);
    r.token = kToken;
    r.itemId = iid(item);
    r.itemKey = QStringLiteral("/usr/local/sbin/fix%1").arg(item);
    r.itemName = QStringLiteral("Fix");
    r.kind = kind;
    r.mode = kind == QLatin1String("elevatedTerminal") ? QStringLiteral("terminal") : QStringLiteral("detached");
    r.method = kind == QLatin1String("elevatedTerminal") ? QStringLiteral("sudo") : QStringLiteral("pkexec");
    r.root = true;
    r.unitUser = QStringLiteral("alice");
    r.runDir = paths.runDir(kToken, r.runId);
    r.startMs = QDateTime::currentMSecsSinceEpoch() - 60000;
    r.notify = QStringLiteral("failure");
    if (kind == QLatin1String("elevatedTerminal")) {
        r.primaryUnit = outerUnit(r.itemId, r.runId);
    }
    return r;
}
}

class TestRunTrackerReattach : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.02");
    }

    void reattachedFlagAndSignals()
    {
        Env env(false);
        QSignalSpy flag(env.rt.get(), &RunTracker::reattachedChanged);
        QSignalSpy items(env.rt.get(), &RunTracker::itemsRunStateChanged);
        QVERIFY(!env.rt->reattached());
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(flag.size(), 1);
        QTRY_VERIFY(!items.isEmpty());
        QCOMPARE(items.constFirst().constFirst().toStringList(), QStringList()); // {} = every item
    }

    void finishedRowsFromFinalJson()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 1);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 2));
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        env.rt.reset();
        // the unit is loaded again (failed) when the widget comes back
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 2));
        env.sd.calls.clear();
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 2);
        QCOMPARE(env.role(plan.runId, "reattached").toBool(), true);
        // still-loaded units are acknowledged; no second footer, no new final.json
        QTRY_VERIFY(!env.sd.callsOf(QStringLiteral("resetFailedUnit")).isEmpty());
        QCOMPARE(env.sd.callsOf(QStringLiteral("resetFailedUnit")).constFirst().name, plan.trackedUnit);
        QFile log(plan.logPath);
        QVERIFY(log.open(QIODevice::ReadOnly));
        QCOMPARE(log.readAll().count("\n# ---- "), 1);
    }

    void activeRowsAreFollowed()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 2);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QCOMPARE(env.role(plan.runId, "reattached").toBool(), true);
        QVERIFY(env.sd.isWatched(Bus::Session, plan.trackedUnit));
        QCOMPARE(env.rt->runningCount(), 1);
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 7));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), true); // live end: own notification
    }

    void endedWhileAwayFromTheUnit()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 3);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 9)); // nobody watches
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 9);
        QCOMPARE(env.role(plan.runId, "reattached").toBool(), true);
        const QJsonObject final = readJson(plan.runDir + QStringLiteral("/final.json"));
        QCOMPARE(final.value(QStringLiteral("outcome")).toString(), QStringLiteral("failed"));
        QCOMPARE(final.value(QStringLiteral("notified")).toBool(), true); // covered by the one finishedWhileAway
        QFile log(plan.logPath);
        QVERIFY(log.open(QIODevice::ReadOnly));
        QVERIFY(log.readAll().contains("Failed (error code 9)"));
        QTRY_VERIFY(!env.sd.callsOf(QStringLiteral("resetFailedUnit")).isEmpty()); // acknowledged
    }

    void oneAwayNotificationOnlyWithAFailure()
    {
        Env env;
        const LaunchPlan ok = userPlan(env.paths, 4, 4);
        const LaunchPlan bad = userPlan(env.paths, 5, 5);
        RunRecord recOk = recordFor(ok);
        recOk.startMs -= 10000;
        env.start(ok, recOk);
        env.start(bad, recordFor(bad));
        QTRY_COMPARE(env.state(bad.runId), QStringLiteral("running"));
        env.rt.reset();
        env.sd.setUnit(Bus::Session, exitedOk(ok.trackedUnit));
        env.sd.removeUnit(Bus::Session, bad.trackedUnit); // no unit, no status: unknown (neutral)
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.role(ok.runId, "outcome").toString(), QStringLiteral("success"));
        QCOMPARE(env.role(bad.runId, "outcome").toString(), QStringLiteral("unknown"));
        QCOMPARE(readJson(ok.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), false);
        QCOMPARE(readJson(bad.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), false);
    }

    // An item that never notifies is not part of the finishedWhileAway notification either.
    void neverNotifyIsLeftOutOfTheAwayNotification()
    {
        for (const bool other : {false, true}) {
            Env env;
            const LaunchPlan quiet = userPlan(env.paths, 30, 30);
            const LaunchPlan loud = userPlan(env.paths, 31, 31);
            RunRecord rec = recordFor(quiet);
            rec.notify = QStringLiteral("never");
            env.start(quiet, rec);
            env.start(loud, recordFor(loud));
            QTRY_COMPARE(env.state(loud.runId), QStringLiteral("running"));
            env.rt.reset();
            env.sd.setUnit(Bus::Session, failedWith(quiet.trackedUnit, 9));
            if (other) {
                env.sd.setUnit(Bus::Session, failedWith(loud.trackedUnit, 9));
            }
            const qsizetype before = env.notifier.sentForTesting().size();
            restart(env);
            QTRY_VERIFY(env.rt->reattached());
            QCOMPARE(env.role(quiet.runId, "outcome").toString(), QStringLiteral("failed"));
            QCOMPARE(readJson(quiet.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), false);
            const QStringList sent = env.notifier.sentForTesting().mid(before);
            QCOMPARE(sent.size(), other ? 1 : 0);
            if (other) {
                QVERIFY2(sent.constFirst().contains(QLatin1String("1 item finished")), qPrintable(sent.constFirst()));
            }
        }
    }

    void terminalFromTheStatusFile()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 6);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.rt.reset();
        env.sd.removeUnit(Bus::Session, plan.primary.name);
        env.sd.removeUnit(Bus::Session, plan.trackedUnit);
        writeRunFile(plan.runDir, QStringLiteral("status"), "3\n");
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 3);
    }

    void terminalHoldingWindowStaysWatched()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 7);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.rt.reset();
        env.sd.setUnit(Bus::Session, running(plan.primary.name)); // the window still holds
        env.sd.removeUnit(Bus::Session, plan.trackedUnit);
        writeRunFile(plan.runDir, QStringLiteral("status"), "0\n");
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("holding"));
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("success"));
        env.sd.removeUnit(Bus::Session, plan.primary.name);
        QCOMPARE(env.state(plan.runId), QStringLiteral("finished"));
    }

    void terminalClosedWhileAway()
    {
        Env env;
        const LaunchPlan plan = terminalPlan(env.paths, 8);
        auto r = env.start(plan, recordFor(plan));
        QTRY_VERIFY(r->called);
        env.rt.reset();
        env.sd.removeUnit(Bus::Session, plan.primary.name);
        env.sd.removeUnit(Bus::Session, plan.trackedUnit);
        writeRunFile(plan.runDir, QStringLiteral("closed"), QByteArray());
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("closed"));
    }

    void chainFromTheStepsFile()
    {
        Env env;
        LaunchPlan plan = userPlan(env.paths, 9, 9);
        plan.kind = LaunchPlan::Kind::Chain;
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        rec.stepKeys = {QStringLiteral("/home/alice/bin/a"), QStringLiteral("/home/alice/bin/b")};
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        env.sd.removeUnit(Bus::Session, plan.trackedUnit);
        writeRunFile(plan.runDir, QStringLiteral("steps"), "1 0 1792396800 1792396805\n2 4\n");
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("failed"));
        QCOMPARE(env.role(plan.runId, "exitCode").toInt(), 4);
    }

    void chainStepRecordsFromTheStepsFile()
    {
        Env env;
        QTest::qWait(50);
        LaunchPlan plan = userPlan(env.paths, 10, 10);
        plan.kind = LaunchPlan::Kind::Chain;
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        rec.stepKeys = {QStringLiteral("/home/alice/bin/a"), QStringLiteral("/home/alice/bin/b")};
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        env.sd.removeUnit(Bus::Session, plan.trackedUnit);
        writeRunFile(plan.runDir, QStringLiteral("steps"), "1 0 1792396800 1792396805\n2 0\n");
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("success"));
        const QString step1 = plan.runId + QStringLiteral("-s1");
        QTRY_COMPARE(env.history.recordFor(step1).value(QStringLiteral("startMs")).toLongLong(), 1792396800000LL);
        QCOMPARE(env.history.recordFor(step1).value(QStringLiteral("endMs")).toLongLong(), 1792396805000LL);
        QCOMPARE(env.history.recordFor(plan.runId + QStringLiteral("-s2")).value(QStringLiteral("startMs")).toLongLong(), -1LL);
        QCOMPARE(env.history.recordFor(plan.runId).value(QStringLiteral("reattached")).toBool(), true);
    }

    void orphans()
    {
        Env env;
        QTRY_VERIFY(env.rt->reattached());
        const QString activeName = runUnit(iid(11), rid(11));
        const QString failedName = runUnit(iid(12), rid(12));
        const QString loginName = QStringLiteral("app-superlaunchbox-%1_%2.service").arg(kToken, iid(13));
        const QString loginInner = QStringLiteral("app-superlaunchbox-%1_%2@login.service").arg(kToken, iid(13));
        const QString loginStep = QStringLiteral("app-superlaunchbox-%1_%2@login-s1.service").arg(kToken, iid(15));
        const QString foreign = QStringLiteral("app-superlaunchbox-zzzzzzzz_%1@%2.service").arg(iid(14), rid(14));
        UnitState active = running(activeName);
        active.description = QStringLiteral("Super Launchbox: Eleven"); // the row is named by it
        env.sd.setUnit(Bus::Session, active);
        env.sd.setUnit(Bus::Session, failedWith(failedName, 1));
        env.sd.setUnit(Bus::Session, running(loginName));
        env.sd.setUnit(Bus::Session, running(loginInner));
        env.sd.setUnit(Bus::Session, running(loginStep));
        env.sd.setUnit(Bus::Session, running(foreign));
        restart(env, [](const QString &itemId) {
            return itemId == iid(11) ? QStringLiteral("/home/alice/bin/eleven") : QString();
        });
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.rt->model()->rowCount(), 2); // the login units (and their inner/step units) and the other token's unit are not ours
        QCOMPARE(env.state(rid(11)), QStringLiteral("running"));
        QCOMPARE(env.role(rid(11), "itemKey").toString(), QStringLiteral("/home/alice/bin/eleven"));
        QCOMPARE(env.role(rid(11), "itemId").toString(), iid(11));
        QCOMPARE(env.role(rid(11), "mode").toString(), QStringLiteral("unknown"));
        QCOMPARE(env.role(rid(11), "reattached").toBool(), true);
        QCOMPARE(env.role(rid(11), "itemName").toString(), QStringLiteral("Eleven"));
        QCOMPARE(env.role(rid(12), "itemName").toString(), failedName); // no Description: the unit name
        QCOMPARE(env.state(rid(12)), QStringLiteral("finished"));
        QCOMPARE(env.role(rid(12), "outcome").toString(), QStringLiteral("failed"));
        QTRY_VERIFY(!env.sd.callsOf(QStringLiteral("resetFailedUnit")).isEmpty()); // finished orphans are acknowledged
        // active orphans are stoppable by unit name
        env.rt->stop(rid(11));
        bool stopped = false;
        for (const auto &c : env.sd.callsOf(QStringLiteral("stopUnit"))) {
            stopped = stopped || c.name == activeName;
        }
        QVERIFY(stopped);
        QTRY_COMPARE(env.state(rid(11)), QStringLiteral("finished"));
        QCOMPARE(env.role(rid(11), "outcome").toString(), QStringLiteral("stopped"));
    }

    void overdueStopIsKilled()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 15);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        env.rt->stop(plan.runId);
        env.rt.reset();
        env.sd.deferReplies = false;
        env.sd.calls.clear();
        patchRunJson(plan.runDir, QStringLiteral("stopRequestedMs"), double(QDateTime::currentMSecsSinceEpoch() - 60000));
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).size(), 1); // at once
        QCOMPARE(env.sd.callsOf(QStringLiteral("killUnit")).constFirst().signal, int(SIGKILL));
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
    }

    void stopWithinItsTimeoutEscalatesLater()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 16);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        env.rt->stop(plan.runId);
        env.rt.reset();
        env.sd.deferReplies = false;
        env.sd.calls.clear();
        patchRunJson(plan.runDir, QStringLiteral("stopRequestedMs"), double(QDateTime::currentMSecsSinceEpoch()));
        patchRunJson(plan.runDir, QStringLiteral("stopTimeoutSec"), 600);
        qputenv("SLB_TEST_TIME_SCALE", "0.0005"); // 600 s → 300 ms
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("stopping"));
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        QTRY_COMPARE(env.sd.callsOf(QStringLiteral("killUnit")).size(), 1);
        qputenv("SLB_TEST_TIME_SCALE", "0.02");
    }

    // An administrator run whose Stop was pending when the widget went away: going on with the
    // stop would ask for the password for a SIGKILL nobody asked for now. Nothing is sent, the
    // run shows as running, and Stop works again as a normal stop.
    void pendingStopOfARootRunIsNotEscalated_data()
    {
        QTest::addColumn<int>("n");
        QTest::addColumn<bool>("overdue");
        QTest::addColumn<bool>("killSent");
        QTest::newRow("overdue") << 40 << true << false;
        QTest::newRow("within its timeout") << 41 << false << false;
        QTest::newRow("kill was sent before") << 42 << true << true;
    }

    void pendingStopOfARootRunIsNotEscalated()
    {
        QFETCH(int, n);
        QFETCH(bool, overdue);
        QFETCH(bool, killSent);
        Env env(false);
        RunRecord rec = rootRecord(env.paths, n, n, QStringLiteral("elevated"));
        rec.rootScope = rootScope(rec.itemId, rec.runId);
        rec.stopRequested = true;
        rec.stopRequestedMs = QDateTime::currentMSecsSinceEpoch() - (overdue ? 60000 : 0);
        rec.stopTimeoutSec = overdue ? 10 : 600;
        rec.killSent = killSent;
        writeRecord(rec);
        env.sd.setUnit(Bus::System, running(rec.rootScope));
        qputenv("SLB_TEST_TIME_SCALE", "0.0005"); // 600 s → 300 ms
        const auto restore = qScopeGuard([] {
            qputenv("SLB_TEST_TIME_SCALE", "0.02");
        });
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(rec.runId), QStringLiteral("running"));
        QTest::qWait(500); // past the stop timeout
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        QVERIFY(env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty());
        QCOMPARE(env.state(rec.runId), QStringLiteral("running"));
        // the record no longer says a stop is pending: the next start of the widget finds nothing to go on with
        const QJsonObject saved = readJson(rec.runDir + QStringLiteral("/run.json"));
        QCOMPARE(saved.value(QStringLiteral("stopRequested")).toBool(), false);
        QCOMPARE(saved.value(QStringLiteral("killSent")).toBool(), false);
        // Stop is a normal stop again, on the system bus, and Force Stop only after it
        env.rt->stop(rec.runId);
        QCOMPARE(env.state(rec.runId), QStringLiteral("stopping"));
        const auto stops = env.sd.callsOf(QStringLiteral("stopUnit"));
        QCOMPARE(stops.size(), 1);
        QCOMPARE(stops.first().bus, Bus::System);
        QCOMPARE(stops.first().name, rec.rootScope);
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
    }

    // The scope of such a run is ending already: the run keeps counting as stopped by the user,
    // and still nothing is sent on its behalf.
    void pendingStopOfAnEndingRootRunKeepsItsOutcome()
    {
        Env env(false);
        RunRecord rec = rootRecord(env.paths, 43, 43, QStringLiteral("elevated"));
        rec.rootScope = rootScope(rec.itemId, rec.runId);
        rec.stopRequested = true;
        rec.stopRequestedMs = QDateTime::currentMSecsSinceEpoch() - 60000;
        rec.stopTimeoutSec = 10;
        writeRecord(rec);
        env.sd.setUnit(Bus::System, unitState(rec.rootScope, QStringLiteral("deactivating"), QStringLiteral("stop-sigterm")));
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(rec.runId), QStringLiteral("stopping"));
        QTest::qWait(100);
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
        QVERIFY(env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty());
        env.sd.removeUnit(Bus::System, rec.rootScope);
        QCOMPARE(env.state(rec.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(rec.runId, "outcome").toString(), QStringLiteral("stopped"));
    }

    void reattachedBatchMemberNotifiesLater()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 17);
        RunRecord rec = recordFor(plan);
        rec.batchId = QStringLiteral("batch01");
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        env.sd.setUnit(Bus::Session, failedWith(plan.trackedUnit, 1));
        // no BatchRunner knows the batch any more: the member notifies on its own
        QCOMPARE(readJson(plan.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), true);
    }

    void rootBeforeStartBackgroundIsCancelled()
    {
        Env env(false);
        const RunRecord rec = rootRecord(env.paths, 18, 18, QStringLiteral("elevated"));
        writeRecord(rec);
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(rec.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(rec.runId, "outcome").toString(), QStringLiteral("cancelled"));
        QCOMPARE(env.role(rec.runId, "detail").toString(), QStringLiteral("widget-restarted-before-start"));
        QCOMPARE(readJson(rec.runDir + QStringLiteral("/final.json")).value(QStringLiteral("notified")).toBool(), false);
    }

    void rootBeforeStartSudoTerminalWaitsForTheWindow()
    {
        Env env(false);
        const RunRecord rec = rootRecord(env.paths, 19, 19, QStringLiteral("elevatedTerminal"));
        writeRecord(rec);
        env.sd.setUnit(Bus::Session, running(rec.primaryUnit)); // the user may still be typing the password
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(rec.runId), QStringLiteral("authorizing"));
        writeRunFile(rec.runDir, QStringLiteral("status"), "4\n"); // the helper could not connect
        env.sd.setUnit(Bus::Session, unitState(rec.primaryUnit, QStringLiteral("inactive"), QStringLiteral("dead"), 1, 0));
        QCOMPARE(env.state(rec.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(rec.runId, "outcome").toString(), QStringLiteral("cancelled")); // status 4 is not "failed"
        QCOMPARE(env.role(rec.runId, "detail").toString(), QStringLiteral("widget-restarted-before-start"));
    }

    void rootScopeGoneIsUnknown()
    {
        Env env(false);
        RunRecord rec = rootRecord(env.paths, 20, 20, QStringLiteral("elevated"));
        rec.rootScope = rootScope(rec.itemId, rec.runId);
        writeRecord(rec);
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.role(rec.runId, "outcome").toString(), QStringLiteral("unknown"));
        QCOMPARE(env.role(rec.runId, "detail").toString(), QStringLiteral("root-ended-while-away"));
    }

    void rootScopeAliveIsTrackedOnTheSystemBus()
    {
        Env env(false);
        RunRecord rec = rootRecord(env.paths, 21, 21, QStringLiteral("elevated"));
        rec.rootScope = rootScope(rec.itemId, rec.runId);
        rec.logPath = env.paths.logFile(kToken, rec.itemId, QDateTime::currentDateTimeUtc(), rec.runId);
        QDir().mkpath(QFileInfo(rec.logPath).path());
        QFile log(rec.logPath);
        QVERIFY(log.open(QIODevice::WriteOnly));
        log.write("# Super Launchbox · Fix\n# ----\nroot output\n");
        log.close();
        writeRecord(rec);
        env.sd.setUnit(Bus::System, unitState(rec.rootScope, QStringLiteral("active"), QStringLiteral("running")));
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(rec.runId), QStringLiteral("running"));
        QVERIFY(env.sd.isWatched(Bus::System, rec.rootScope));
        bool listedSystem = false;
        for (const auto &c : env.sd.callsOf(QStringLiteral("listUnits"))) {
            listedSystem = listedSystem || (c.bus == Bus::System && !c.patterns.isEmpty());
        }
        QVERIFY(listedSystem);
        env.sd.removeUnit(Bus::System, rec.rootScope); // scopes are collected
        QCOMPARE(env.state(rec.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(rec.runId, "outcome").toString(), QStringLiteral("unknown"));
        QVERIFY(log.open(QIODevice::ReadOnly));
        QVERIFY(log.readAll().contains("\n# output after the widget restart was not recorded\n"));
    }

    // The re-attach is the first use of the system bus: available() does not know the manager yet.
    void rootRunsAreFoundOnTheFirstUseOfTheSystemBus()
    {
        Env env(false);
        env.sd.lateSystemBus = true;
        RunRecord alive = rootRecord(env.paths, 32, 32, QStringLiteral("elevated"));
        alive.rootScope = rootScope(alive.itemId, alive.runId);
        writeRecord(alive);
        env.sd.setUnit(Bus::System, running(alive.rootScope));
        RunRecord ended = rootRecord(env.paths, 33, 33, QStringLiteral("elevated"));
        ended.rootScope = rootScope(ended.itemId, ended.runId);
        writeRecord(ended);
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(alive.runId), QStringLiteral("running"));
        QVERIFY(env.sd.isWatched(Bus::System, alive.rootScope));
        QCOMPARE(env.state(ended.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(ended.runId, "detail").toString(), QStringLiteral("root-ended-while-away"));
    }

    // Not looked up is not "ended": the run stays, and the poll settles it when the bus answers.
    void systemBusAwayLeavesRootRunsRunning()
    {
        Env env(false);
        env.sd.setAvailable(Bus::System, false);
        RunRecord rec = rootRecord(env.paths, 34, 34, QStringLiteral("elevated"));
        rec.rootScope = rootScope(rec.itemId, rec.runId);
        writeRecord(rec);
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QTest::qWait(250); // two polls
        QCOMPARE(env.state(rec.runId), QStringLiteral("running"));
        QVERIFY(!QFileInfo::exists(rec.runDir + QStringLiteral("/final.json")));
        env.sd.setAvailable(Bus::System, true); // the scope does not exist
        QTRY_COMPARE(env.state(rec.runId), QStringLiteral("finished"));
        QCOMPARE(env.role(rec.runId, "outcome").toString(), QStringLiteral("unknown"));
        QCOMPARE(env.role(rec.runId, "detail").toString(), QStringLiteral("root-ended-while-away"));
    }

    // A manager that does not answer the listing (timeout, re-executing) ends nothing: asked again.
    void failedListingIsRepeated()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 35);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.calls.clear();
        env.sd.failNext(QStringLiteral("listUnits"), QStringLiteral("org.freedesktop.DBus.Error.NoReply"), QStringLiteral("timeout"));
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        int sessionLists = 0;
        for (const auto &c : env.sd.callsOf(QStringLiteral("listUnits"))) {
            sessionLists += c.bus == Bus::Session ? 1 : 0;
        }
        QCOMPARE(sessionLists, 2);
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QVERIFY(!QFileInfo::exists(plan.runDir + QStringLiteral("/final.json")));
    }

    // The same when the answer takes longer than the re-attach waits for the other listing.
    void lateListingIsWaitedFor()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 36);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.sd.deferReplies = true;
        restart(env);
        QTest::qWait(500); // kReattachTimeoutMs is 200 ms here
        QVERIFY(!env.rt->reattached());
        QVERIFY(!QFileInfo::exists(plan.runDir + QStringLiteral("/final.json")));
        env.sd.deferReplies = false;
        env.sd.flush();
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
    }

    void stopOfAWaitingSudoTerminalClosesIt()
    {
        Env env(false);
        const RunRecord rec = rootRecord(env.paths, 37, 37, QStringLiteral("elevatedTerminal"));
        writeRecord(rec);
        env.sd.setUnit(Bus::Session, running(rec.primaryUnit));
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(rec.runId), QStringLiteral("authorizing"));
        env.rt->stop(rec.runId);
        QVERIFY(QFileInfo::exists(rec.runDir + QStringLiteral("/nohold")));
        QVERIFY(!env.sd.callsOf(QStringLiteral("stopUnit")).isEmpty());
        QCOMPARE(env.sd.callsOf(QStringLiteral("stopUnit")).constFirst().name, rec.primaryUnit);
        QTRY_COMPARE(env.state(rec.runId), QStringLiteral("finished"));
        QVERIFY(env.sd.callsOf(QStringLiteral("killUnit")).isEmpty());
    }

    void foreignAndStaleDirectories()
    {
        Env env(false);
        // another token's record: ignored
        RunRecord other = rootRecord(env.paths, 22, 22, QStringLiteral("elevated"));
        other.token = QStringLiteral("other999");
        writeRecord(other);
        // no readable run.json: removed when older than 24 h, kept otherwise
        const QString stale = env.paths.runDir(kToken, rid(23));
        const QString fresh = env.paths.runDir(kToken, rid(24));
        QDir().mkpath(stale);
        QDir().mkpath(fresh);
        writeRunFile(stale, QStringLiteral("run.json"), "{broken");
        struct timeval times[2];
        times[0].tv_sec = time(nullptr) - 3 * 86400;
        times[0].tv_usec = 0;
        times[1] = times[0];
        QVERIFY(::utimes(QFile::encodeName(stale).constData(), times) == 0);
        env.rt->setToken(kToken);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.rt->model()->rowCount(), 0);
        QVERIFY(!QFileInfo::exists(stale));
        QVERIFY(QFileInfo::exists(fresh));
        QVERIFY(QFileInfo::exists(other.runDir));
    }

    void logCapOnReattach()
    {
        Env env;
        LogStore::Limits limits;
        limits.maxRunBytes = 2048;
        limits.keepTailBytes = 512;
        env.logs.setLimits(limits);
        const LaunchPlan plan = userPlan(env.paths, 25);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        QFile log(plan.logPath);
        QVERIFY(log.open(QIODevice::Append));
        for (int i = 0; i < 500; ++i) {
            log.write("output line\n");
        }
        log.close();
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QVERIFY(QFileInfo(plan.logPath).size() < 2048); // enforced once
    }

    // The log size cap on re-attach also covers a chain's step logs (run.json keeps stepLogPaths).
    void stepLogCapOnReattach()
    {
        Env env;
        LogStore::Limits limits;
        limits.maxRunBytes = 2048;
        limits.keepTailBytes = 512;
        env.logs.setLimits(limits);
        LaunchPlan plan = userPlan(env.paths, 28, 66);
        plan.kind = LaunchPlan::Kind::Chain;
        plan.itemKey = QStringLiteral("chain:5c1e9a41");
        plan.stepUnitPattern = {QStringLiteral("app-superlaunchbox-%1_*@%2-s*.service").arg(kToken, plan.runId)};
        const QString stepLog = env.paths.logFile(kToken, iid(67), QDateTime::currentDateTimeUtc(), plan.runId + QStringLiteral("-s1"));
        plan.stepLogPaths = {stepLog};
        RunRecord rec = recordFor(plan);
        rec.kind = QStringLiteral("chain");
        rec.chainId = QStringLiteral("5c1e9a41");
        rec.stepKeys = {QStringLiteral("/home/alice/bin/item67")};
        env.start(plan, rec);
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        QDir().mkpath(QFileInfo(stepLog).absolutePath());
        QFile log(stepLog);
        QVERIFY(log.open(QIODevice::Append));
        for (int i = 0; i < 500; ++i) {
            log.write("step output line\n");
        }
        log.close();
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
        QVERIFY(QFileInfo(stepLog).size() < 2048); // enforced once
    }

    void managerUnavailableAtStartWaits()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 27);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        env.sd.setAvailable(Bus::Session, false);
        restart(env);
        QTest::qWait(100);
        QVERIFY(!env.rt->reattached());
        QCOMPARE(env.rt->model()->rowCount(), 0);
        QVERIFY(!QFileInfo::exists(plan.runDir + QStringLiteral("/final.json"))); // nothing finalised blindly
        env.sd.setAvailable(Bus::Session, true); // the re-attach runs again
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.state(plan.runId), QStringLiteral("running"));
    }

    void noUnitIsUnknown()
    {
        Env env;
        const LaunchPlan plan = userPlan(env.paths, 26);
        env.start(plan, recordFor(plan));
        QTRY_COMPARE(env.state(plan.runId), QStringLiteral("running"));
        env.rt.reset();
        env.sd.removeUnit(Bus::Session, plan.trackedUnit);
        restart(env);
        QTRY_VERIFY(env.rt->reattached());
        QCOMPARE(env.role(plan.runId, "outcome").toString(), QStringLiteral("unknown"));
    }
};

QTEST_GUILESS_MAIN(TestRunTrackerReattach)
#include "tst_runtracker_reattach.moc"
