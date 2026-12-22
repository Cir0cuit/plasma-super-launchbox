// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_batchrunner — BatchRunner: batches, chains and their root sessions.
//
// Same rig as tst_launcher: a real Launcher and BatchRunner over a FakeSystemdClient, injected
// lookup and input builder, everything under the scratch test home. Covered besides the drivers:
// the member limit (R13), chain members (R16), unknown chains (R10), missing members,
// saveAsChain's refusal of chains and the leftover batch file of the memory driver (R19).

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QSet>
#include <QSignalSpy>
#include <QTest>

#include <csignal>

#include <pwd.h>
#include <unistd.h>

#include "apicheck.h"
#include "batchrunner.h"
#include "configmigration.h"
#include "fakesystemd.h"
#include "fileops.h"
#include "fixtures.h"
#include "history.h"
#include "itemstore.h"
#include "jsonutil.h"
#include "launcher.h"
#include "logstore.h"
#include "notifier.h"
#include "rootsession.h"
#include "runtracker.h"
#include "safetychecker.h"
#include "settingsresolver.h"
#include "stubtools.h"
#include "toolprobe.h"
#include "unituser.h"
#include "truststore.h"
#include "unitnames.h"
#include "xhostguard.h"

using namespace SLB;

namespace
{
ToolSnapshot testTools()
{
    ToolSnapshot t = Test::fakeTools();
    const QString stubs = qEnvironmentVariable("SLB_TEST_STUBS");
    t.pkexec = stubs + QStringLiteral("/pkexec");
    t.sudo = stubs + QStringLiteral("/sudo");
    t.kdesu = stubs + QStringLiteral("/kdesu");
    t.run0 = stubs + QStringLiteral("/run0");
    t.systemdRun = stubs + QStringLiteral("/systemd-run");
    t.systemctl = stubs + QStringLiteral("/systemctl");
    t.xhost = stubs + QStringLiteral("/xhost");
    t.terminals = {TerminalInfo{QStringLiteral("konsole"), QStringLiteral("Konsole"), stubs + QStringLiteral("/konsole"), true}};
    t.uid = uint(getuid());
    t.homeDir = QDir::homePath();
    const struct passwd *pw = getpwuid(getuid());
    t.userName = pw ? QString::fromLocal8Bit(pw->pw_name) : QStringLiteral("alice");
    t.unitUser = QString::fromStdString(slbsafety::unitUser(t.userName.toStdString(), t.uid)); // what the helper reports in HELLO
    t.xdgRuntimeDir = qEnvironmentVariable("XDG_RUNTIME_DIR");
    t.display.clear();
    t.waylandDisplay.clear();
    t.xauthority.clear();
    return t;
}

struct Rig {
    explicit Rig(int n)
        : token(QStringLiteral("tstbat%1").arg(n, 2, 10, QLatin1Char('0')))
        , paths(Test::scratchPaths())
        , trust(paths.trustFile(token))
        , safety(&trust)
        , runs(&systemd, &logs, &history, &notifier)
        , launcher(&runs, &store, &trust, &safety, &xhost, &fileOps)
        , batch(&launcher, &runs, &store, &notifier)
    {
        QDir().mkpath(paths.stateDir(token));
        tools = testTools();
        logs.setPaths(paths);
        logs.setToken(token);
        history.setPaths(paths);
        history.setToken(token);
        runs.setPaths(paths);
        runs.setXhostGuard(&xhost);
        runs.setToken(token);
        launcher.setPaths(paths);
        launcher.setToken(token);
        launcher.setBatchRunner(&batch);
        auto lookup = [this](const QString &key) -> std::optional<ItemInfo> {
            if (!items.contains(key)) {
                return std::nullopt;
            }
            return items.value(key);
        };
        launcher.setItemLookup(lookup);
        batch.setItemLookup(lookup);
        batch.setFileOps(&fileOps);
        launcher.setInputBuilder([this](const QString &key, const QJsonObject &adhoc, QString *err) -> std::optional<LaunchInput> {
            if (!items.contains(key)) {
                *err = QStringLiteral("R10");
                return std::nullopt;
            }
            LaunchInput in;
            in.item = items.value(key);
            in.settings = Settings::resolve(global, {}, layers.value(key), adhoc, in.item, tools);
            if (in.settings.runAsRoot) {
                in.pin = trust.rootPin(key);
            }
            return in;
        });
    }

    void start()
    {
        batch.setToken(token);
    }

    QString addElf(const QString &name, const QJsonObject &layer = {})
    {
        const QString path = tree.write(QStringLiteral("bin/") + name, Test::elf({}), 0755);
        ItemInfo info = Test::item(path, Kind::Elf);
        info.hints.elfMachine = QStringLiteral("x86_64");
        info.hints.elfInterp = QStringLiteral("/lib64/ld-linux-x86-64.so.2");
        info.hints.defaultMode = QStringLiteral("detached");
        items.insert(path, info);
        QJsonObject l = layer;
        if (!l.contains(QStringLiteral("runMode"))) {
            l.insert(QStringLiteral("runMode"), QStringLiteral("detached"));
        }
        layers.insert(path, l);
        return path;
    }

    QString addChainItem(const QString &id)
    {
        ItemInfo chain;
        chain.key = QStringLiteral("chain:") + id;
        chain.kind = Kind::Chain;
        chain.scannedName = QStringLiteral("Chain ") + id;
        items.insert(chain.key, chain);
        return chain.key;
    }

    /// Ends a started user unit with the given exit status (FakeSystemdClient table + unitChanged).
    void finishUnit(const QString &name, int status)
    {
        SystemdClient::UnitState st;
        st.name = name;
        st.loaded = true;
        st.activeState = status == 0 ? QStringLiteral("inactive") : QStringLiteral("failed");
        st.subState = status == 0 ? QStringLiteral("dead") : QStringLiteral("failed");
        st.result = status == 0 ? QStringLiteral("success") : QStringLiteral("exit-code");
        st.execMainCode = 1;
        st.execMainStatus = status;
        systemd.setUnit(SystemdClient::Bus::Session, st);
    }

    QString token;
    Paths paths;
    Test::TempTree tree;
    ToolSnapshot tools;
    QHash<QString, ItemInfo> items;
    QHash<QString, QJsonObject> layers;
    QJsonObject global;
    Test::FakeSystemdClient systemd;
    LogStore logs;
    HistoryStore history;
    Notifier notifier;
    ItemStore store;
    TrustStore trust;
    SafetyChecker safety;
    XhostGuard xhost;
    FileOps fileOps;
    RunTracker runs;
    Launcher launcher;
    BatchRunner batch;
};

struct Interaction {
    QString id, type;
    QVariantMap data;
    bool valid() const
    {
        return !id.isEmpty();
    }
};

Interaction waitInteraction(QSignalSpy &spy, const QString &type, int timeoutMs = 5000)
{
    QElapsedTimer t;
    t.start();
    int seen = 0;
    while (t.elapsed() < timeoutMs) {
        for (; seen < spy.size(); ++seen) {
            const QList<QVariant> args = spy.at(seen);
            if (args.at(1).toString() == type) {
                Interaction i{args.at(0).toString(), args.at(1).toString(), args.at(2).toMap()};
                spy.removeAt(seen);
                return i;
            }
        }
        spy.wait(50);
    }
    return {};
}
}

class TestBatchRunner : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.02");
        auto *probe = new ToolProbe(this);
        probe->setSnapshotForTesting(testTools());
        ToolProbe::setSharedForTesting(probe);
    }

    // ---- runs with the stubs ----

    void memberLimit()
    {
        // 1–64 members, R13 beyond (and for an empty selection)
        Rig rig(1);
        rig.start();
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        QStringList keys;
        for (int i = 0; i < 65; ++i) {
            keys << QStringLiteral("/k/%1").arg(i);
        }
        const QString id = rig.batch.runBatch(keys, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        QVERIFY(!id.isEmpty());
        QCOMPARE(failed.size(), 0); // after the id was returned
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QCOMPARE(failed.at(0).at(1).toString(), QStringLiteral("R13"));
        QVERIFY(failed.at(0).at(2).toString().contains(QStringLiteral("64")));
        rig.batch.runBatch({}, {});
        QTRY_COMPARE(failed.size(), 2);
        QCOMPARE(failed.at(1).at(1).toString(), QStringLiteral("R13"));
        QVERIFY(rig.batch.batches().isEmpty());
    }

    void allMembersBlockedFailsWithTheFirstCode()
    {
        // Missing members (R10) and chain members (R16) are blocked; all blocked → batchFailed
        Rig rig(2);
        rig.start();
        const QString chain = rig.addChainItem(QStringLiteral("abcd0001"));
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        QSignalSpy changed(&rig.batch, &BatchRunner::batchesChanged);
        const QString id = rig.batch.runBatch({QStringLiteral("/gone/one"), chain}, {{QStringLiteral("mode"), QStringLiteral("sequential")}});
        QCOMPARE(rig.batch.batches().size(), 1);
        const QVariantMap entry = rig.batch.batches().first().toMap();
        QCOMPARE(entry.value(QStringLiteral("batchId")).toString(), id);
        QCOMPARE(entry.value(QStringLiteral("state")).toString(), QStringLiteral("preparing"));
        QCOMPARE(entry.value(QStringLiteral("total")).toInt(), 2);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QCOMPARE(failed.at(0).at(1).toString(), QStringLiteral("R10"));
        QCOMPARE(started.size(), 0);
        QVERIFY(rig.batch.batches().isEmpty());
        QVERIFY(changed.size() >= 2);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0); // nothing started

        rig.batch.runBatch({chain}, {});
        QTRY_COMPARE(failed.size(), 2);
        QCOMPARE(failed.at(1).at(1).toString(), QStringLiteral("R16"));
        QVERIFY(failed.at(1).at(2).toString().contains(QStringLiteral("Chain abcd0001")));
    }

    void unknownChainIsR10()
    {
        Rig rig(3);
        rig.start();
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        QCOMPARE(rig.batch.runChain(QStringLiteral("feedf00d")), QString());
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(1).toString(), QStringLiteral("R10"));
    }

    void saveAsChainRefusesChains()
    {
        // Chain keys cannot be steps (R16); "" is returned and errorText says why
        Rig rig(4);
        rig.start();
        const QString chain = rig.addChainItem(QStringLiteral("abcd0002"));
        QSignalSpy err(&rig.batch, &BatchRunner::errorTextChanged);
        QCOMPARE(rig.batch.saveAsChain({QStringLiteral("/k/a"), chain}, QStringLiteral("Mine"), QStringLiteral("sequential"), true), QString());
        QCOMPARE(err.size(), 1);
        QVERIFY(rig.batch.errorText().contains(QStringLiteral("Chain abcd0002")));
        QCOMPARE(rig.batch.saveAsChain({QStringLiteral("chain:other")}, QStringLiteral("Mine"), QStringLiteral("sequential"), true), QString());
    }

    void leftoverBatchFileIsReportedAndRemoved()
    {
        // Memory driver: a batch file left by a restart produces one summary (R19) and is deleted
        Rig rig(5);
        const QString dir = rig.paths.runtimeBase + QLatin1Char('/') + rig.token + QStringLiteral("/batches");
        QVERIFY(QDir().mkpath(dir));
        const QJsonObject o{{QStringLiteral("v"), 1},
                            {QStringLiteral("name"), QStringLiteral("Batch of 3 items")},
                            {QStringLiteral("total"), 3},
                            {QStringLiteral("keys"), QJsonArray{QStringLiteral("/a"), QStringLiteral("/b"), QStringLiteral("/c")}},
                            {QStringLiteral("started"), QJsonArray{QStringLiteral("0123456789abcdef")}}};
        const QString file = dir + QStringLiteral("/feedfacecafebeef.json");
        QVERIFY(writeFileAtomic(file, QJsonDocument(o).toJson(), 0600));
        QVERIFY(writeFileAtomic(dir + QStringLiteral("/broken.json"), "{", 0600));
        rig.start();
        QVERIFY(!QFileInfo::exists(file));
        QVERIFY(!QFileInfo::exists(dir + QStringLiteral("/broken.json")));
    }

    void stopBeforeStartEndsQuietly()
    {
        Rig rig(6);
        rig.start();
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        const QString id = rig.batch.runBatch({QStringLiteral("/gone/x")}, {});
        rig.batch.stopBatch(id);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QVERIFY(failed.at(0).at(1).toString().isEmpty()); // cancelled: no error text
        QVERIFY(rig.batch.batches().isEmpty());
    }

    // ---- with the run-side units ----

    void parallelStartsEveryMemberWithTheBatchId()
    {
        Rig rig(10);
        rig.start();
        const QString a = rig.addElf(QStringLiteral("pa"));
        const QString b = rig.addElf(QStringLiteral("pb"));
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        QSignalSpy finished(&rig.batch, &BatchRunner::batchFinished);
        const QString id = rig.batch.runBatch({a, b}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        QTRY_COMPARE(started.size(), 1);
        QTRY_COMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 2);
        const auto starts = rig.systemd.callsOf(QStringLiteral("startTransientUnit"));
        QStringList runIds;
        for (const auto &c : starts) {
            const auto parsed = UnitNames::parse(c.spec.name);
            QVERIFY(parsed.has_value());
            runIds << parsed->instance;
        }
        for (const QString &runId : std::as_const(runIds)) {
            const auto rec = rig.runs.record(runId);
            QVERIFY(rec.has_value());
            QCOMPARE(rec->batchId, id);
            QCOMPARE(rec->source, QStringLiteral("batch"));
        }
        QCOMPARE(rig.batch.batches().size(), 1);
        rig.finishUnit(starts.at(0).spec.name, 0);
        rig.finishUnit(starts.at(1).spec.name, 3);
        QTRY_COMPARE_WITH_TIMEOUT(finished.size(), 1, 5000);
        QCOMPARE(finished.at(0).at(0).toString(), id);
        QCOMPARE(finished.at(0).at(1).toInt(), 2);
        QCOMPARE(finished.at(0).at(2).toInt(), 1);
        QVERIFY(rig.batch.batches().isEmpty());
    }

    void sequentialUserBatchIsOneChainUnit()
    {
        Rig rig(11);
        rig.start();
        const QString a = rig.addElf(QStringLiteral("sa"));
        const QString b = rig.addElf(QStringLiteral("sb"));
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        const QString id = rig.batch.runBatch({a, b}, {{QStringLiteral("mode"), QStringLiteral("sequential")}, {QStringLiteral("stopOnFailure"), true}});
        QTRY_COMPARE(started.size(), 1);
        QTRY_COMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 1);
        const QVariantMap entry = rig.batch.batches().first().toMap();
        QCOMPARE(entry.value(QStringLiteral("driver")).toString(), QStringLiteral("unit"));
        const auto spec = rig.systemd.callsOf(QStringLiteral("startTransientUnit")).first().spec;
        const auto parsed = UnitNames::parse(spec.name);
        QVERIFY(parsed.has_value());
        const auto rec = rig.runs.record(parsed->instance);
        QVERIFY(rec.has_value());
        QCOMPARE(rec->kind, QStringLiteral("chain"));
        QCOMPARE(rec->batchId, id);
        QCOMPARE(rec->stepKeys, (QStringList{a, b}));
        QVERIFY(QFileInfo::exists(rec->runDir + QStringLiteral("/chain.sh")));
        rig.batch.stopBatch(id); // the chain run is stopped
        QTRY_VERIFY(!rig.systemd.callsOf(QStringLiteral("stopUnit")).isEmpty());
    }

    void confirmOnceForTheBatch()
    {
        // One batchConfirm for the whole batch; individual confirms never appear
        Rig rig(12);
        rig.start();
        const QString a = rig.addElf(QStringLiteral("ca"), {{QStringLiteral("confirmBeforeRun"), true}});
        const QString b = rig.addElf(QStringLiteral("cb"), {{QStringLiteral("confirmBeforeRun"), true}});
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        const QString id = rig.batch.runBatch({a, b}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction c = waitInteraction(asked, QStringLiteral("batchConfirm"));
        QVERIFY(c.valid());
        QCOMPARE(c.data.value(QStringLiteral("members")).toList().size(), 2);
        QCOMPARE(c.data.value(QStringLiteral("mode")).toString(), QStringLiteral("parallel"));
        QVERIFY(!waitInteraction(asked, QStringLiteral("confirm"), 100).valid());
        rig.launcher.cancel(c.id);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
    }

    void promptsComeOneAfterAnotherAndCancelEndsTheBatch()
    {
        Rig rig(13);
        rig.start();
        const QString a = rig.addElf(QStringLiteral("qa"), {{QStringLiteral("promptArgs"), true}});
        const QString b = rig.addElf(QStringLiteral("qb"), {{QStringLiteral("promptArgs"), true}});
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        rig.batch.runBatch({a, b}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction first = waitInteraction(asked, QStringLiteral("args"));
        QVERIFY(first.valid());
        QCOMPARE(first.data.value(QStringLiteral("key")).toString(), a);
        QCOMPARE(rig.launcher.pending().size(), 1); // one at a time, in member order
        rig.launcher.respond(first.id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("-x")}});
        const Interaction second = waitInteraction(asked, QStringLiteral("args"));
        QVERIFY(second.valid());
        QCOMPARE(second.data.value(QStringLiteral("key")).toString(), b);
        rig.launcher.cancel(second.id);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
    }

    // A launcher member takes the arguments asked for in its Exec line. One whose Exec line is
    // rewritten while its prompt is open is checked again: as administrator it needs a new approval
    // (S38) and is blocked, instead of starting with a command nobody checked or approved.
    void launcherMemberRewrittenWhileItsPromptIsOpen()
    {
        qputenv("SLB_STUB_PKEXEC", "exit:126");
        const auto unset = qScopeGuard([] {
            qunsetenv("SLB_STUB_PKEXEC");
        });
        Test::resetStubLog();
        const auto launcherFile = [](const char *option) {
            return QByteArray("[Desktop Entry]\nType=Application\nName=Tool\nExec=/usr/bin/true ") + option + " %f\n";
        };
        const auto addLauncher = [&launcherFile](Rig &rig, const QString &name, const char *option, bool root) {
            const QString key = rig.tree.write(QStringLiteral("apps/") + name, launcherFile(option), 0755);
            ItemInfo info = Test::item(key, Kind::Desktop);
            info.hints.defaultMode = QStringLiteral("detached");
            rig.items.insert(key, info);
            rig.layers.insert(key, QJsonObject{{QStringLiteral("runMode"), QStringLiteral("detached")}, {QStringLiteral("promptArgs"), true}, {QStringLiteral("runAsRoot"), root}});
            return key;
        };
        {
            Rig rig(24);
            rig.start();
            const QString plain = addLauncher(rig, QStringLiteral("plain.desktop"), "--plain", false);
            const QString other = rig.addElf(QStringLiteral("other"));
            QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
            rig.batch.runBatch({plain, other}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
            const Interaction prompt = waitInteraction(asked, QStringLiteral("args"));
            QVERIFY(prompt.valid());
            rig.launcher.respond(prompt.id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("/tmp/in.txt")}});
            QTRY_COMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 2);
            bool taken = false;
            for (const auto &call : rig.systemd.callsOf(QStringLiteral("startTransientUnit"))) {
                if (call.spec.execArgv.contains(QStringLiteral("--plain"))) {
                    taken = call.spec.execArgv.contains(QStringLiteral("/tmp/in.txt"));
                }
            }
            QVERIFY2(taken, "the argument asked for is in the member's command");
        }
        Rig rig(25);
        rig.start();
        const QString root = addLauncher(rig, QStringLiteral("root.desktop"), "--checked", true);
        const QString other = rig.addElf(QStringLiteral("other"));
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        // approved on its own first: the approval covers the Exec line as it is now
        const QString single = rig.launcher.launch(root);
        QVERIFY(waitInteraction(asked, QStringLiteral("safety")).valid());
        rig.launcher.respond(single, QStringLiteral("approve"));
        QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
        QVERIFY(approved.at(0).at(1).toBool());
        QVERIFY(waitInteraction(asked, QStringLiteral("args")).valid());
        rig.launcher.cancel(single);
        QVERIFY(rig.launcher.pending().isEmpty());

        const QString id = rig.batch.runBatch({root, other}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction prompt = waitInteraction(asked, QStringLiteral("args"));
        QVERIFY(prompt.valid());
        QCOMPARE(prompt.data.value(QStringLiteral("key")).toString(), root);
        rig.tree.write(QStringLiteral("apps/root.desktop"), launcherFile("--other"), 0755);
        rig.launcher.respond(prompt.id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("/tmp/in.txt")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"));
        QVERIFY(s.valid());
        QVariantMap entry;
        for (const QVariant &m : s.data.value(QStringLiteral("members")).toList()) {
            if (m.toMap().value(QStringLiteral("key")).toString() == root) {
                entry = m.toMap();
            }
        }
        QCOMPARE(entry.value(QStringLiteral("blocked")).toBool(), true);
        QStringList codes;
        for (const QVariant &f : entry.value(QStringLiteral("findings")).toList()) {
            codes << f.toMap().value(QStringLiteral("code")).toString();
        }
        QVERIFY2(codes.contains(QStringLiteral("S38")), qPrintable(codes.join(u' ')));
        QVERIFY(entry.value(QStringLiteral("actions")).toStringList().contains(QStringLiteral("reapprove")));
        QCOMPARE(started.size(), 0);
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty()); // no administrator session for it
        rig.batch.stopBatch(id);
        QVERIFY(rig.batch.batches().isEmpty());
    }

    void stopBatchCancelsAnOpenPrompt()
    {
        // stopBatch while a member's argument prompt is open cancels it; the batch ends at once
        Rig rig(18);
        rig.start();
        const QString a = rig.addElf(QStringLiteral("sa"), {{QStringLiteral("promptArgs"), true}});
        const QString b = rig.addElf(QStringLiteral("sb"));
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy closed(&rig.launcher, &Launcher::interactionClosed);
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        const QString id = rig.batch.runBatch({a, b}, {{QStringLiteral("mode"), QStringLiteral("sequential")}});
        const Interaction prompt = waitInteraction(asked, QStringLiteral("args"));
        QVERIFY(prompt.valid());
        rig.batch.stopBatch(id);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QCOMPARE(failed.at(0).at(1).toString(), QString()); // cancelled by the user
        bool promptClosed = false;
        for (const QList<QVariant> &args : std::as_const(closed)) {
            promptClosed = promptClosed || args.at(0).toString() == prompt.id;
        }
        QVERIFY(promptClosed);
        QVERIFY(rig.launcher.pending().isEmpty());
        QVERIFY(rig.batch.batches().isEmpty());
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
    }

    void blockedMembersAreListedAndSkipped()
    {
        // One batchSafety for every member; runRest skips the blocked ones
        Rig rig(14);
        rig.start();
        const QString ok = rig.addElf(QStringLiteral("fine"));
        const QString root = rig.addElf(QStringLiteral("needsroot"), {{QStringLiteral("runAsRoot"), true}}); // S14: not approved
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy finished(&rig.batch, &BatchRunner::batchFinished);
        rig.batch.runBatch({ok, root, QStringLiteral("/gone")}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"));
        QVERIFY(s.valid());
        QCOMPARE(s.data.value(QStringLiteral("canRunRest")).toBool(), true);
        const QVariantList members = s.data.value(QStringLiteral("members")).toList();
        QStringList keys;
        QVariantMap rootEntry;
        for (const QVariant &m : members) {
            keys << m.toMap().value(QStringLiteral("key")).toString();
            if (m.toMap().value(QStringLiteral("key")).toString() == root) {
                rootEntry = m.toMap();
            }
        }
        QVERIFY(keys.contains(root));
        QVERIFY(keys.contains(QStringLiteral("/gone")));
        QVERIFY(!keys.contains(ok));
        QCOMPARE(rootEntry.value(QStringLiteral("blocked")).toBool(), true);
        QVERIFY(rootEntry.value(QStringLiteral("actions")).toStringList().contains(QStringLiteral("approve"))); // per member, never bulk
        rig.launcher.respond(s.id, QStringLiteral("runRest"));
        QTRY_COMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 1);
        rig.finishUnit(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).first().spec.name, 0);
        QTRY_COMPARE_WITH_TIMEOUT(finished.size(), 1, 5000);
        QCOMPARE(finished.at(0).at(1).toInt(), 3);
        QCOMPARE(finished.at(0).at(2).toInt(), 0);
    }

    void perMemberApprovalFromBatchSafety()
    {
        // batchSafety offers "approve" per member; the answer re-prepares that member with its
        // own root confirmation (never a bulk approval), and after it the member runs.
        qputenv("SLB_STUB_PKEXEC", "sleep");
        Test::resetStubLog();
        Rig rig(20);
        rig.start();
        const QString ok = rig.addElf(QStringLiteral("fine"));
        const QString root = rig.addElf(QStringLiteral("needsroot"), {{QStringLiteral("runAsRoot"), true}}); // S14
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        const QString id = rig.batch.runBatch({ok, root}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"));
        QVERIFY(s.valid());
        rig.launcher.respond(s.id, QStringLiteral("approve"), {{QStringLiteral("key"), root}});
        const Interaction rt1 = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(rt1.valid());
        QCOMPARE(rt1.data.value(QStringLiteral("key")).toString(), root);
        QCOMPARE(rt1.data.value(QStringLiteral("variant")).toString(), QStringLiteral("rootApproval"));
        QVERIFY(rt1.data.value(QStringLiteral("canApprove")).toBool());
        rig.launcher.respond(rt1.id, QStringLiteral("approve"));
        QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
        QVERIFY(approved.at(0).at(1).toBool());
        QCOMPARE(approved.at(0).at(0).toString(), root);
        QVERIFY(rig.trust.rootPin(root).has_value());
        // remaining warnings (if any) are shown once more; the approved member is no longer blocked
        const Interaction again = waitInteraction(asked, QStringLiteral("batchSafety"), 2000);
        if (again.valid()) {
            for (const QVariant &m : again.data.value(QStringLiteral("members")).toList()) {
                if (m.toMap().value(QStringLiteral("key")).toString() == root) {
                    QVERIFY(!m.toMap().value(QStringLiteral("blocked")).toBool());
                }
            }
            rig.launcher.respond(again.id, QStringLiteral("runRest"));
        }
        QTRY_COMPARE_WITH_TIMEOUT(started.size(), 1, 10000);
        QTRY_COMPARE_WITH_TIMEOUT(Test::stubCalls(QStringLiteral("pkexec")).size(), 1, 5000); // the root member's session
        rig.batch.stopBatch(id);
        qunsetenv("SLB_STUB_PKEXEC");
        QTest::qWait(100);
        for (const Test::StubCall &call : Test::stubCalls(QStringLiteral("pkexec"))) {
            if (call.pid > 0) {
                ::kill(pid_t(call.pid), SIGKILL); // the sleeping elevator stub
            }
        }
    }

    void noElevationMethodListsRootMembersWithTheReasonCode()
    {
        // Global sudo, and none of pkexec, run0, kdesu available. The member alone is valid (sudo in
        // a terminal), but a batch never uses sudo, so the member is listed in batchSafety, blocked
        // with the reason code (S20 + method) and its text
        auto *probe = new ToolProbe(this);
        ToolSnapshot noElevator = testTools();
        noElevator.pkexec.clear();
        noElevator.run0.clear();
        noElevator.kdesu.clear();
        probe->setSnapshotForTesting(noElevator);
        ToolProbe *previous = ToolProbe::shared();
        ToolProbe::setSharedForTesting(probe);
        auto restore = qScopeGuard([previous, probe]() {
            ToolProbe::setSharedForTesting(previous);
            delete probe;
        });
        Rig rig(19);
        rig.tools = noElevator;
        rig.start();
        rig.global = QJsonObject{{QStringLiteral("elevationMethod"), QStringLiteral("sudo")}};
        const QString ok = rig.addElf(QStringLiteral("fine"));
        const QString root = rig.addElf(QStringLiteral("rootonly"), {{QStringLiteral("runAsRoot"), true}, {QStringLiteral("runMode"), QStringLiteral("terminal")}});
        QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
        const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(root), {}, rig.items.value(root), rig.tools);
        rig.trust.approveRoot(root, root, Settings::rootCommandDigest(eff, rig.items.value(root), QString()), {});
        QTRY_COMPARE(approved.size(), 1);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        rig.batch.runBatch({ok, root}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"));
        QVERIFY(s.valid());
        QVariantMap rootEntry;
        for (const QVariant &m : s.data.value(QStringLiteral("members")).toList()) {
            if (m.toMap().value(QStringLiteral("key")).toString() == root) {
                rootEntry = m.toMap();
            }
        }
        QCOMPARE(rootEntry.value(QStringLiteral("blocked")).toBool(), true);
        QVariantMap f; // listed next to any warnings of the member (S05 and the like)
        QStringList codes;
        for (const QVariant &v : rootEntry.value(QStringLiteral("findings")).toList()) {
            codes << v.toMap().value(QStringLiteral("code")).toString();
            if (codes.last() == QLatin1String("S20")) {
                f = v.toMap();
            }
        }
        QVERIFY2(!codes.contains(QStringLiteral("E10")), qPrintable(codes.join(u' ')));
        QCOMPARE(f.value(QStringLiteral("code")).toString(), QStringLiteral("S20"));
        QCOMPARE(f.value(QStringLiteral("severity")).toString(), QStringLiteral("block"));
        QCOMPARE(f.value(QStringLiteral("args")).toStringList(), QStringList{QStringLiteral("pkexec")});
        QCOMPARE(f.value(QStringLiteral("text")).toString(), rig.launcher.codeText(QStringLiteral("S20"), {QStringLiteral("pkexec")}));
        QVERIFY(f.value(QStringLiteral("text")).toString().contains(QStringLiteral("pkexec")));
        rig.batch.stopBatch(rig.batch.batches().first().toMap().value(QStringLiteral("batchId")).toString());
    }

    void memoryDriverStopsOnFailureAndKeepsABatchFile()
    {
        // Memory driver (a Link member forces it), stop on failure, Link members, the batch file
        Rig rig(16);
        rig.start();
        const QString cfg = qEnvironmentVariable("XDG_CONFIG_HOME");
        const QString apps = qEnvironmentVariable("XDG_DATA_HOME") + QStringLiteral("/applications");
        QDir().mkpath(cfg);
        QDir().mkpath(apps);
        writeFileAtomic(apps + QStringLiteral("/slb-fake-open.desktop"),
                        QStringLiteral("[Desktop Entry]\nType=Application\nName=fake-open\nExec=%1/fake-open %u\nMimeType=x-scheme-handler/https;\n")
                            .arg(qEnvironmentVariable("SLB_TEST_STUBS"))
                            .toUtf8(),
                        0644);
        writeFileAtomic(cfg + QStringLiteral("/mimeapps.list"), "[Default Applications]\nx-scheme-handler/https=slb-fake-open.desktop\n", 0644);
        const QString a = rig.addElf(QStringLiteral("ma"));
        const QString linkPath = rig.tree.write(QStringLiteral("apps/l.desktop"),
                                                Test::desktopFile({{QStringLiteral("Type"), QStringLiteral("Link")},
                                                                   {QStringLiteral("Name"), QStringLiteral("L")},
                                                                   {QStringLiteral("URL"), QStringLiteral("https://example.invalid/")}}),
                                                0644);
        ItemInfo link = Test::item(linkPath, Kind::Desktop);
        link.hints.desktopIsLink = true;
        link.hints.desktopUrl = QStringLiteral("https://example.invalid/");
        rig.items.insert(linkPath, link);
        const QString b = rig.addElf(QStringLiteral("mb"));
        QSignalSpy finished(&rig.batch, &BatchRunner::batchFinished);
        const QString id = rig.batch.runBatch({a, linkPath, b}, {{QStringLiteral("mode"), QStringLiteral("sequential")}, {QStringLiteral("stopOnFailure"), true}});
        QTRY_COMPARE_WITH_TIMEOUT(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 1, 5000);
        QCOMPARE(rig.batch.batches().first().toMap().value(QStringLiteral("driver")).toString(), QStringLiteral("memory"));
        QCOMPARE(rig.batch.batches().first().toMap().value(QStringLiteral("currentKey")).toString(), a);
        const QString file = rig.paths.runtimeBase + QLatin1Char('/') + rig.token + QStringLiteral("/batches/") + id + QStringLiteral(".json");
        QVERIFY(QFileInfo::exists(file));
        const auto doc = readJsonFile(file);
        QVERIFY(doc.has_value());
        QCOMPARE(doc->object().value(QStringLiteral("total")).toInt(), 3);
        rig.finishUnit(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).first().spec.name, 3); // fails
        QTRY_COMPARE_WITH_TIMEOUT(finished.size(), 1, 5000);
        QCOMPARE(finished.at(0).at(1).toInt(), 3);
        QCOMPARE(finished.at(0).at(2).toInt(), 1);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 1); // b never started
        QVERIFY(!QFileInfo::exists(file));
    }

    void rootSessionsAreSplitAtThirtyTwo()
    {
        // 33 root members → two sessions of at most 32 items, opened before anything runs
        qputenv("SLB_STUB_PKEXEC", "sleep");
        Rig rig(17);
        rig.start();
        QStringList keys;
        for (int i = 0; i < 33; ++i) {
            const QString key = rig.addElf(QStringLiteral("r%1").arg(i), {{QStringLiteral("runAsRoot"), true}});
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, rig.items.value(key), QString()), {});
            QTRY_COMPARE(approved.size(), 1);
            keys << key;
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        const QString id = rig.batch.runBatch(keys, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"), 3000);
        if (s.valid()) {
            rig.launcher.respond(s.id, QStringLiteral("runRest"));
        }
        QTRY_COMPARE_WITH_TIMEOUT(started.size(), 1, 10000);
        QSet<RootSession *> sessions;
        const QVariantMap entry = rig.batch.batches().first().toMap();
        for (const QString &runId : entry.value(QStringLiteral("runIds")).toStringList()) {
            if (RootSession *session = rig.runs.sessionFor(runId)) {
                QVERIFY(session->request().items.size() <= 32);
                sessions.insert(session);
            }
        }
        QCOMPARE(sessions.size(), 2);
        rig.batch.stopBatch(id);
        qunsetenv("SLB_STUB_PKEXEC");
    }

    void noPasswdBatchIsOneQuietSession_data()
    {
        QTest::addColumn<bool>("allowed");
        QTest::newRow("allowed") << true;
        QTest::newRow("turned off") << false;
    }
    void noPasswdBatchIsOneQuietSession()
    {
        // Root members that all use sudo-nopasswd share one `sudo -n` session (no prompt, no
        // terminal, no substitute method needed); with the widget's setting off they resolve to the
        // first available of pkexec, run0 and kdesu (N27) and the batch uses that method
        QFETCH(bool, allowed);
        qputenv("SLB_STUB_SUDO", "sleep");
        qputenv("SLB_STUB_PKEXEC", "sleep");
        auto *probe = new ToolProbe(this);
        ToolSnapshot quiet = testTools();
        quiet.sudoNoPasswd = QStringLiteral("available");
        probe->setSnapshotForTesting(quiet);
        ToolProbe *previous = ToolProbe::shared();
        ToolProbe::setSharedForTesting(probe);
        auto restore = qScopeGuard([previous, probe]() {
            ToolProbe::setSharedForTesting(previous);
            delete probe;
            qunsetenv("SLB_STUB_SUDO");
            qunsetenv("SLB_STUB_PKEXEC");
        });
        Rig rig(allowed ? 20 : 21);
        rig.tools = quiet;
        rig.tools.sudoNoPasswdAllowed = allowed;
        rig.launcher.setSudoNoPasswdAllowed(allowed);
        QCOMPARE(rig.launcher.tools().sudoNoPasswdAllowed, allowed);
        rig.start();
        rig.global = QJsonObject{{QStringLiteral("elevationMethod"), QStringLiteral("pkexec")}};
        const QJsonObject quietRoot{{QStringLiteral("runAsRoot"), true}, {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}};
        QJsonObject terminalRoot = quietRoot;
        terminalRoot.insert(QStringLiteral("runMode"), QStringLiteral("terminal"));
        const QString r1 = rig.addElf(QStringLiteral("q1"), terminalRoot);
        const QString r2 = rig.addElf(QStringLiteral("q2"), quietRoot);
        for (const QString &key : {r1, r2}) {
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            QCOMPARE(eff.elevationMethod, allowed ? QStringLiteral("sudo-nopasswd") : QStringLiteral("pkexec"));
            QCOMPARE(eff.notes.contains(QStringLiteral("N27")), !allowed);
            rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, rig.items.value(key), QString()), {});
            QTRY_COMPARE(approved.size(), 1);
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        const QString id = rig.batch.runBatch({r1, r2}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"), 1000);
        if (s.valid()) {
            rig.launcher.respond(s.id, QStringLiteral("runRest"));
        }
        QTRY_COMPARE_WITH_TIMEOUT(started.size(), 1, 5000);
        QSet<RootSession *> sessions;
        for (const QString &runId : rig.batch.batches().first().toMap().value(QStringLiteral("runIds")).toStringList()) {
            if (RootSession *session = rig.runs.sessionFor(runId)) {
                sessions.insert(session);
            }
            const auto rec = rig.runs.record(runId);
            QVERIFY(rec.has_value());
            QCOMPARE(rec->mode, QStringLiteral("detached")); // one background session for the batch
        }
        QCOMPARE(sessions.size(), 1);
        const ElevatedRequest &req = (*sessions.begin())->request();
        QCOMPARE(req.items.size(), 2);
        QVERIFY(!req.tty);
        if (allowed) {
            QCOMPARE(req.method, QStringLiteral("sudo-nopasswd"));
            QCOMPARE(req.elevatorArgv.mid(0, 3), (QStringList{quiet.sudo, QStringLiteral("-n"), QStringLiteral("--")}));
        } else {
            QCOMPARE(req.method, QStringLiteral("pkexec"));
            QVERIFY(!req.elevatorArgv.contains(quiet.sudo));
        }
        rig.batch.stopBatch(id);
    }

    // A root member's "ask before running" is left to the elevator's dialog. With sudo without a
    // password there is no such dialog, so the batch asks before anything starts as root.
    void noPasswdRootMemberWithConfirmAsks()
    {
        qputenv("SLB_STUB_SUDO", "sleep");
        qputenv("SLB_STUB_PKEXEC", "sleep");
        Test::resetStubLog();
        auto *probe = new ToolProbe(this);
        ToolSnapshot quiet = testTools();
        quiet.sudoNoPasswd = QStringLiteral("available");
        probe->setSnapshotForTesting(quiet);
        ToolProbe *previous = ToolProbe::shared();
        ToolProbe::setSharedForTesting(probe);
        auto restore = qScopeGuard([previous, probe]() {
            ToolProbe::setSharedForTesting(previous);
            delete probe;
            qunsetenv("SLB_STUB_SUDO");
            qunsetenv("SLB_STUB_PKEXEC");
        });
        Rig rig(22);
        rig.tools = quiet;
        rig.tools.sudoNoPasswdAllowed = true;
        rig.launcher.setSudoNoPasswdAllowed(true);
        rig.start();
        const QJsonObject quietRoot{{QStringLiteral("runAsRoot"), true}, {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}};
        QJsonObject asking = quietRoot;
        asking.insert(QStringLiteral("confirmBeforeRun"), true);
        const QString r1 = rig.addElf(QStringLiteral("wipe"), asking);
        const QString r2 = rig.addElf(QStringLiteral("plain"), quietRoot);
        for (const QString &key : {r1, r2}) {
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            QCOMPARE(eff.elevationMethod, QStringLiteral("sudo-nopasswd"));
            rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, rig.items.value(key), QString()), {});
            QTRY_COMPARE(approved.size(), 1);
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        const QString id = rig.batch.runBatch({r1, r2}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"), 1000);
        if (s.valid()) { // warnings such as S05 (the files belong to the user) are listed once
            rig.launcher.respond(s.id, QStringLiteral("runRest"));
        }
        const Interaction c = waitInteraction(asked, QStringLiteral("batchConfirm"));
        QVERIFY2(c.valid(), "a root member set to ask is asked for when no elevator dialog will appear");
        QCOMPARE(c.data.value(QStringLiteral("method")).toString(), QStringLiteral("sudo-nopasswd"));
        QCOMPARE(c.data.value(QStringLiteral("members")).toList().size(), 2);
        QCOMPARE(started.size(), 0);
        QVERIFY(Test::stubCalls(QStringLiteral("sudo")).isEmpty()); // nothing ran as root yet
        // "no" starts nothing
        rig.launcher.cancel(c.id);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QTest::qWait(100);
        QVERIFY(Test::stubCalls(QStringLiteral("sudo")).isEmpty());
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());
    }

    // A chain's own "ask before running" (its item settings) asks once for the chain, whatever its
    // steps are set to; a chain without it starts at once.
    void chainSetToAskAsksOnce()
    {
        Rig rig(23);
        rig.start();
        rig.store.loadConfig({}, ConfigMigration::kCurrent);
        const QString a = rig.addElf(QStringLiteral("ka"));
        const QString b = rig.addElf(QStringLiteral("kb"));
        const QString chain = rig.store.addChain(QStringLiteral("Morning"), {a, b}, QStringLiteral("sequential"), true);
        const QString plain = rig.store.addChain(QStringLiteral("Evening"), {a, b}, QStringLiteral("sequential"), true);
        QVERIFY(!chain.isEmpty() && !plain.isEmpty());
        rig.store.setOverrideField(QStringLiteral("chain:") + chain, QStringLiteral("settings.confirmBeforeRun"), true);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        QSignalSpy failed(&rig.batch, &BatchRunner::batchFailed);
        // set on the chain: one question, nothing starts before the answer
        const QString id = rig.batch.runChain(chain);
        QVERIFY(!id.isEmpty());
        const Interaction c = waitInteraction(asked, QStringLiteral("batchConfirm"));
        QVERIFY2(c.valid(), "the chain's own setting asks");
        QCOMPARE(c.data.value(QStringLiteral("members")).toList().size(), 2);
        QCOMPARE(started.size(), 0);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
        rig.launcher.cancel(c.id);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
        // not set: no question
        const QString quiet = rig.batch.runChain(plain);
        QVERIFY(!quiet.isEmpty());
        QTRY_COMPARE(started.size(), 1);
        QVERIFY(!waitInteraction(asked, QStringLiteral("batchConfirm"), 100).valid());
        rig.batch.stopBatch(quiet);
        QTRY_VERIFY(!rig.systemd.callsOf(QStringLiteral("stopUnit")).isEmpty());
    }

    // "Ask before running" and the minimum duration of a chain are the chain's own settings: the
    // widget defaults for them do not reach a chain (as the chain editor shows). And the minimum
    // duration only keeps back the summary of a complete success, never one that reports a failed
    // step or steps that were left out.
    void chainAsksAndWaitsOnlyByItsOwnSettings()
    {
        Rig rig(26);
        rig.start();
        rig.store.loadConfig({{QStringLiteral("runDefaults"), QStringLiteral(R"({"confirmBeforeRun":true,"notify":"always","notifyMinDurationSec":3600})")}},
                             ConfigMigration::kCurrent);
        const QString a = rig.addElf(QStringLiteral("oa"));
        const QString b = rig.addElf(QStringLiteral("ob"));
        const QString chain = rig.store.addChain(QStringLiteral("Morning"), {a, b}, QStringLiteral("parallel"), true);
        const QString holed = rig.store.addChain(QStringLiteral("Evening"), {a, QStringLiteral("/gone")}, QStringLiteral("parallel"), true);
        QVERIFY(!chain.isEmpty() && !holed.isEmpty());
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy finished(&rig.batch, &BatchRunner::batchFinished);
        const auto summaries = [&rig]() {
            return rig.notifier.sentForTesting().filter(QStringLiteral("batchFinished: "));
        };
        // runs the chain to its end with these exit codes, one per started step
        const auto runTo = [&rig, &finished](const QString &id, const QList<int> &codes) {
            const qsizetype before = rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size();
            const qsizetype done = finished.size();
            QVERIFY(!rig.batch.runChain(id).isEmpty());
            QTRY_COMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), before + codes.size());
            const auto starts = rig.systemd.callsOf(QStringLiteral("startTransientUnit"));
            for (qsizetype i = 0; i < codes.size(); ++i) {
                rig.finishUnit(starts.at(before + i).spec.name, codes.at(i));
            }
            QTRY_COMPARE_WITH_TIMEOUT(finished.size(), done + 1, 5000);
        };

        // the widget defaults ask and set an hour: the chain neither asks nor keeps its summary back
        runTo(chain, {0, 0});
        if (QTest::currentTestFailed()) {
            return;
        }
        for (const QList<QVariant> &args : std::as_const(asked)) {
            QVERIFY2(args.at(1).toString() != QLatin1String("batchConfirm"), "a widget default does not make a chain ask");
        }
        QCOMPARE(summaries().size(), 1); // "Notify when it ends: Always" is inherited
        QVERIFY2(summaries().last().contains(QStringLiteral("2 of 2 succeeded")), qPrintable(summaries().last()));

        // the chain's own minimum: a complete success that is shorter is not announced
        rig.store.setOverrideField(QStringLiteral("chain:") + chain, QStringLiteral("settings.notifyMinDurationSec"), 3600);
        runTo(chain, {0, 0});
        if (QTest::currentTestFailed()) {
            return;
        }
        QCOMPARE(summaries().size(), 1);
        // a failed step is announced however short the chain was
        runTo(chain, {0, 3});
        if (QTest::currentTestFailed()) {
            return;
        }
        QCOMPARE(summaries().size(), 2);
        QVERIFY2(summaries().last().contains(QStringLiteral("1 of 2 succeeded")), qPrintable(summaries().last()));

        // and so is a chain that left a step out ("Run the rest")
        rig.store.setOverrideField(QStringLiteral("chain:") + holed, QStringLiteral("settings.notifyMinDurationSec"), 3600);
        const qsizetype before = rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size();
        QVERIFY(!rig.batch.runChain(holed).isEmpty());
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"));
        QVERIFY(s.valid());
        rig.launcher.respond(s.id, QStringLiteral("runRest"));
        QTRY_COMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), before + 1);
        rig.finishUnit(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).last().spec.name, 0);
        QTRY_COMPARE_WITH_TIMEOUT(finished.size(), 4, 5000);
        QCOMPARE(summaries().size(), 3);
        QVERIFY2(summaries().last().contains(QStringLiteral("1 skipped")), qPrintable(summaries().last()));
    }

    void rootMembersShareOneRequestWithOneMethod()
    {
        // One session for every root member, method = first non-sudo available, terminal → background
        qputenv("SLB_STUB_PKEXEC", "exit:126");
        Rig rig(15);
        rig.start();
        rig.global = QJsonObject{{QStringLiteral("elevationMethod"), QStringLiteral("sudo")}};
        const QString r1 = rig.addElf(QStringLiteral("r1"), {{QStringLiteral("runAsRoot"), true}, {QStringLiteral("runMode"), QStringLiteral("terminal")}});
        // a root member's confirmBeforeRun asks nothing (the elevator's dialog confirms it)
        const QString r2 = rig.addElf(QStringLiteral("r2"), {{QStringLiteral("runAsRoot"), true}, {QStringLiteral("confirmBeforeRun"), true}});
        for (const QString &key : {r1, r2}) { // approved, so nothing blocks
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, rig.items.value(key), QString()), {});
            QTRY_COMPARE(approved.size(), 1);
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy started(&rig.batch, &BatchRunner::batchStarted);
        rig.batch.runBatch({r1, r2}, {{QStringLiteral("mode"), QStringLiteral("parallel")}});
        const Interaction s = waitInteraction(asked, QStringLiteral("batchSafety"), 1000);
        if (s.valid()) { // warnings such as S05 (the files belong to the user) are listed once
            QCOMPARE(s.data.value(QStringLiteral("canRunRest")).toBool(), true);
            rig.launcher.respond(s.id, QStringLiteral("runRest"));
        }
        QTRY_COMPARE_WITH_TIMEOUT(started.size(), 1, 5000);
        for (const QList<QVariant> &args : std::as_const(asked)) {
            QVERIFY2(args.at(1).toString() != QLatin1String("batchConfirm"), "root members need no batchConfirm");
        }
        QStringList rootRecords;
        QTRY_VERIFY_WITH_TIMEOUT(rig.runs.runningCount() + rig.runs.finishedCount() >= 2, 5000);
        const QVariantMap entry = rig.batch.batches().isEmpty() ? QVariantMap() : rig.batch.batches().first().toMap();
        for (const QString &runId : entry.value(QStringLiteral("runIds")).toStringList()) {
            const auto rec = rig.runs.record(runId);
            QVERIFY(rec.has_value());
            QCOMPARE(rec->method, QStringLiteral("pkexec")); // global sudo → pkexec
            QCOMPARE(rec->mode, QStringLiteral("detached")); // terminal → background
            rootRecords << runId;
        }
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0); // no outer terminal unit
        qunsetenv("SLB_STUB_PKEXEC");
    }
};

QTEST_GUILESS_MAIN(TestBatchRunner)
#include "tst_batchrunner.moc"
