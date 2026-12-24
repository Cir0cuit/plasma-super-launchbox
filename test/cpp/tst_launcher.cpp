// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_launcher — Launcher.
//
// The rig wires a real Launcher to the other units: a FakeSystemdClient under RunTracker, a scratch
// TrustStore, ItemStore, SafetyChecker, XhostGuard, FileOps and a BatchRunner; items come from an
// injected ItemLookup and every LaunchInput from an injected InputBuilder that resolves the test's
// layers with Settings::resolve. Covered: lookup, chain hand-off, pending limit, reopen, the
// interaction protocol, code texts, lastargs.json, preview's argument errors, and the whole user
// and root pipelines. A passwordless start that is not approved yet opens `approveNoPasswd` (with
// the protected copy it makes), "approve" runs one approval session through the pkexec stub and the
// test helper, records the copy (the `adopted` override and the approval pinned to it), and the
// start is repeated without asking; the next start needs no approval. The first passwordless start
// of an item never approved as administrator asks ONE question (`approveNoPasswd` with rootApproval
// on the launch's own request, no `safety` before it), records the root approval with the
// passwordless one, says a blocker at once, approves nothing when the password dialog is closed,
// and leaves mode "Any program" with the root approval alone. An item already approved as
// administrator but not (or no longer) approved to start without a password asks BEFORE anything
// starts (the list read by the widget): no start, no notification; approved → it starts without a
// dialog; changed → asked again; a list the user cannot read → the old way (the helper's refusal
// opens the approval, no notification).
//
// Timers are shortened with SLB_TEST_TIME_SCALE. No elevator, terminal or systemd is ever
// started: tools point at test/stubs, systemd is the fake, and root runs use the pkexec stub with
// "exit:126" (cancelled before HELLO).

#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTest>

#include <csignal>
#include <functional>
#include <pwd.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "apicheck.h"
#include "approvals.h"
#include "batchrunner.h"
#include "configmigration.h"
#include "fakefs.h"
#include "fakesystemd.h"
#include "fileclassifier.h"
#include "fileops.h"
#include "fixtures.h"
#include "history.h"
#include "itemstore.h"
#include "jsonutil.h"
#include "launcher.h"
#include "logstore.h"
#include "notifier.h"
#include "runoptions.h"
#include "runtracker.h"
#include "safetychecker.h"
#include "settingsresolver.h"
#include "stubtools.h"
#include "sudoerssetup.h"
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
    t.pkexec = stubs + QStringLiteral("/pkexec"); // never the real elevators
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

QString tokenFor(int n)
{
    return QStringLiteral("tstlau%1").arg(n, 2, 10, QLatin1Char('0'));
}

/// The collaborators of one Launcher, declared in dependency order (destroyed in reverse).
struct Rig {
    explicit Rig(int n)
        : token(tokenFor(n))
        , paths(Test::scratchPaths())
        , trust(paths.trustFile(token))
        , safety(&trust)
        , runs(&systemd, &logs, &history, &notifier)
        , launcher(&runs, &store, &trust, &safety, &xhost, &fileOps)
        , batch(&launcher, &runs, &store, &notifier)
    {
        QDir().mkpath(paths.stateDir(token));
        QFile::setPermissions(paths.stateDir(token), QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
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
        launcher.setItemLookup([this](const QString &key) -> std::optional<ItemInfo> {
            if (!items.contains(key)) {
                return std::nullopt;
            }
            return items.value(key);
        });
        launcher.setInputBuilder([this](const QString &key, const QJsonObject &adhoc, QString *err) -> std::optional<LaunchInput> {
            if (!items.contains(key)) {
                *err = QStringLiteral("R10");
                return std::nullopt;
            }
            LaunchInput in;
            in.item = items.value(key);
            in.settings = Settings::resolve(global, {}, layers.value(key), adhoc, in.item, tools);
            if (in.settings.runAsRoot) {
                // as LaunchboxInstance::buildInput: a root run uses the protected copy
                const QString adopted = store.overrideObject(key).value(QStringLiteral("adopted")).toObject().value(QStringLiteral("path")).toString();
                if (!adopted.isEmpty()) {
                    in.item.path = adopted;
                    in.item.canonicalPath = adopted;
                }
                in.pin = trust.rootPin(key);
            }
            return in;
        });
        batch.setItemLookup([this](const QString &key) -> std::optional<ItemInfo> {
            if (!items.contains(key)) {
                return std::nullopt;
            }
            return items.value(key);
        });
        batch.setToken(token);
    }

    /// An executable ELF in a fresh tree; layer = the item's settings layer.
    QString addElf(const QString &name, const QJsonObject &layer = {}, int mode = 0755)
    {
        const QString path = tree.write(QStringLiteral("bin/") + name, Test::elf({}), mode);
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

/// Waits for the next interactionRequested of `type`; returns {requestId, data} or {} on timeout.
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

QStringList codesOf(const QVariantList &findings)
{
    QStringList codes;
    for (const QVariant &f : findings) {
        codes << f.toMap().value(QStringLiteral("code")).toString();
    }
    return codes;
}
}

class TestLauncher : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.02"); // 5 s → 100 ms, 15 s → 300 ms
        auto *probe = new ToolProbe(this);
        probe->setSnapshotForTesting(testTools());
        ToolProbe::setSharedForTesting(probe);
    }

    // ---- runs with the stubs ----

    void launchReturnsTheIdBeforeAnySignal()
    {
        Rig rig(1);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        const QString id = rig.launcher.launch(QStringLiteral("/nowhere/x"));
        QVERIFY(!id.isEmpty());
        QCOMPARE(failed.size(), 0);
        QCOMPARE(asked.size(), 0);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
    }

    void unknownItemFailsWithR10()
    {
        Rig rig(2);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        const QString id = rig.launcher.launch(QStringLiteral("/nowhere/tool"), {{QStringLiteral("source"), QStringLiteral("krunner")}});
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(0).toString(), id);
        QCOMPARE(failed.at(0).at(1).toString(), QStringLiteral("/nowhere/tool"));
        QCOMPARE(failed.at(0).at(2).toString(), QStringLiteral("R10"));
        QVERIFY(failed.at(0).at(3).toString().contains(QStringLiteral("/nowhere/tool")));
        QVERIFY(rig.launcher.pending().isEmpty());
    }

    void chainKeyIsHandedToBatchRunner()
    {
        // kind Chain → BatchRunner::runChain, the request ends and BatchRunner reports: an
        // unknown chain is one batchFailed R10, no launchFailed
        Rig rig(3);
        ItemInfo chain;
        chain.key = QStringLiteral("chain:0badc0de");
        chain.kind = Kind::Chain;
        chain.scannedName = QStringLiteral("Morning");
        rig.items.insert(chain.key, chain);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        QSignalSpy batchFailed(&rig.batch, &BatchRunner::batchFailed);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        rig.launcher.launch(chain.key);
        QTRY_COMPARE(batchFailed.size(), 1);
        QCOMPARE(batchFailed.at(0).at(1).toString(), QStringLiteral("R10"));
        QTest::qWait(50);
        QCOMPARE(failed.size(), 0); // reported once
        QCOMPARE(batchFailed.size(), 1);
        QVERIFY(rig.launcher.pending().isEmpty());
        QCOMPARE(asked.size(), 0); // no flyout of the Launcher's own pipeline
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
    }

    void secondLaunchOfTheSameKeyReopens()
    {
        Rig rig(4);
        const QString key = rig.addElf(QStringLiteral("same"), {{QStringLiteral("promptArgs"), true}});
        const QString a = rig.launcher.launch(key);
        const QString b = rig.launcher.launch(key);
        QCOMPARE(b, a); // R14 is not shown; the flyout comes back instead
        rig.launcher.cancel(a);
    }

    void atMostEightPendingRequests()
    {
        // a 9th launch fails with R14 (requests wait for the tools or for their argument prompt)
        Rig rig(5);
        QStringList ids;
        for (int i = 0; i < 8; ++i) {
            const QString key = rig.addElf(QStringLiteral("p%1").arg(i), {{QStringLiteral("promptArgs"), true}});
            ids << rig.launcher.launch(key);
        }
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        const QString ninth = rig.addElf(QStringLiteral("p9"), {{QStringLiteral("promptArgs"), true}});
        const QString id9 = rig.launcher.launch(ninth);
        QVERIFY(!ids.contains(id9));
        QTRY_VERIFY(!failed.isEmpty());
        QCOMPARE(failed.at(0).at(0).toString(), id9);
        QCOMPARE(failed.at(0).at(2).toString(), QStringLiteral("R14"));
        QCOMPARE(failed.at(0).at(3).toString(), QStringLiteral("Too many programs are waiting for an answer. Answer or cancel one of them first."));
        for (const QString &id : std::as_const(ids)) {
            rig.launcher.cancel(id);
        }
    }

    void toolCheckWaitsThenR17()
    {
        // While the first ToolProbe snapshot is missing the request waits up to 5 s, then R17.
        // A fresh probe may finish probing during the wait; then the request must not fail with R17.
        auto *fresh = new ToolProbe(this);
        ToolProbe *previous = ToolProbe::shared();
        ToolProbe::setSharedForTesting(fresh);
        {
            Rig rig(6);
            const QString key = rig.addElf(QStringLiteral("wait"), {{QStringLiteral("promptArgs"), true}});
            QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
            QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
            const QString id = rig.launcher.launch(key);
            QTest::qWait(400); // 5 s × 0.02 = 100 ms
            if (!ToolProbe::shared()->available()) {
                QCOMPARE(failed.size(), 1);
                QCOMPARE(failed.at(0).at(2).toString(), QStringLiteral("R17"));
            } else {
                for (const auto &f : std::as_const(failed)) {
                    QVERIFY(f.at(2).toString() != QLatin1String("R17"));
                }
                rig.launcher.cancel(id);
            }
        }
        ToolProbe::setSharedForTesting(previous);
        delete fresh;
    }

    void requestInteractionRoundTrip()
    {
        Rig rig(7);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy closed(&rig.launcher, &Launcher::interactionClosed);
        QSignalSpy pendingChanged(&rig.launcher, &Launcher::pendingChanged);
        QString gotAnswer;
        QVariantMap gotData;
        int calls = 0;
        const QString id = rig.launcher.requestInteraction(QStringLiteral("batchConfirm"),
                                                           {{QStringLiteral("name"), QStringLiteral("Batch")}, {QStringLiteral("members"), QVariantList()}},
                                                           [&](const QString &answer, const QVariantMap &data) {
                                                               ++calls;
                                                               gotAnswer = answer;
                                                               gotData = data;
                                                           });
        QVERIFY(!id.isEmpty());
        QCOMPARE(asked.size(), 1);
        QCOMPARE(asked.at(0).at(0).toString(), id);
        QCOMPARE(asked.at(0).at(1).toString(), QStringLiteral("batchConfirm"));
        const QVariantMap data = asked.at(0).at(2).toMap();
        QCOMPARE(data.value(QStringLiteral("requestId")).toString(), id);
        QCOMPARE(data.value(QStringLiteral("type")).toString(), QStringLiteral("batchConfirm"));
        QCOMPARE(data.value(QStringLiteral("name")).toString(), QStringLiteral("Batch"));
        QVERIFY(data.contains(QStringLiteral("icon")));
        QVERIFY(!pendingChanged.isEmpty());
        QCOMPARE(rig.launcher.pending().size(), 1);
        const QVariantMap entry = rig.launcher.pending().first().toMap();
        QCOMPARE(entry.value(QStringLiteral("requestId")).toString(), id);
        QCOMPARE(entry.value(QStringLiteral("type")).toString(), QStringLiteral("batchConfirm"));
        QCOMPARE(entry.value(QStringLiteral("foreign")).toBool(), true); // not a question launch(key) brings back

        rig.launcher.reopen(id); // the flyout was closed: same request, same data
        QCOMPARE(asked.size(), 2);
        QCOMPARE(asked.at(1).at(0).toString(), id);
        QCOMPARE(asked.at(1).at(2).toMap(), data);

        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("x"), 1}});
        QCOMPARE(calls, 1);
        QCOMPARE(gotAnswer, QStringLiteral("run"));
        QCOMPARE(gotData.value(QStringLiteral("x")).toInt(), 1);
        QCOMPARE(closed.size(), 1);
        QCOMPARE(closed.at(0).at(0).toString(), id);
        QVERIFY(rig.launcher.pending().isEmpty());

        rig.launcher.respond(id, QStringLiteral("run")); // answered already: ignored
        rig.launcher.respond(QStringLiteral("0123456789abcdef"), QStringLiteral("run"));
        QCOMPARE(calls, 1);
    }

    void cancelAnswersCancel()
    {
        Rig rig(8);
        QSignalSpy closed(&rig.launcher, &Launcher::interactionClosed);
        QString got;
        const QString id = rig.launcher.requestInteraction(QStringLiteral("batchSafety"), {}, [&](const QString &answer, const QVariantMap &) {
            got = answer;
        });
        rig.launcher.cancel(id);
        QCOMPARE(got, QStringLiteral("cancel"));
        QCOMPARE(closed.size(), 1);
        rig.launcher.cancel(id); // twice: nothing
        QCOMPARE(closed.size(), 1);
    }

    void codeTexts()
    {
        Rig rig(9);
        const Launcher &l = rig.launcher;
        QVERIFY(l.codeText(QStringLiteral("R05"), {QStringLiteral("Backup")}).contains(QStringLiteral("Backup")));
        QVERIFY(l.codeText(QStringLiteral("R13"), {QStringLiteral("64")}).contains(QStringLiteral("64")));
        // R08 without arguments is a whole sentence, not "…an error: " with nothing after it
        QCOMPARE(l.codeText(QStringLiteral("R08"), {}), QStringLiteral("The part of Super Launchbox that runs programs as administrator reported an error."));
        QVERIFY(l.codeText(QStringLiteral("R10"), {QStringLiteral("/a/b")}).contains(QStringLiteral("/a/b")));
        QVERIFY(l.codeText(QStringLiteral("E07"), {QStringLiteral("/work")}).contains(QStringLiteral("/work")));
        QVERIFY(l.codeText(QStringLiteral("E12"), {QStringLiteral("parser says no")}).contains(QStringLiteral("parser says no")));
        RunOptions texts;
        // one sentence per code: every E code is the editor's text, word for word, and what it names
        // (a folder, a program) follows as a sentence of its own
        for (int i = 1; i <= 18; ++i) {
            const QString code = QStringLiteral("E%1").arg(i, 2, 10, QLatin1Char('0'));
            QCOMPARE(l.codeText(code, {}), texts.noteText(code));
            QVERIFY2(l.codeText(code, {QStringLiteral("/named/thing")}).startsWith(texts.noteText(code)), qPrintable(code));
        }
        // R22 names the folder as one the program needs, not as the folder of the run's own files
        QCOMPARE(l.codeText(QStringLiteral("R22"), {QStringLiteral("/mnt/games/prefix"), QStringLiteral("Permission denied")}),
                 QStringLiteral("Could not create the folder /mnt/games/prefix, which the program needs: Permission denied"));
        QVERIFY(l.codeText(QStringLiteral("R03"), {QStringLiteral("/run/x"), QStringLiteral("e")}).contains(QStringLiteral("this run's files")));
        for (int i = 1; i <= 22; ++i) {
            const QString code = QStringLiteral("R%1").arg(i, 2, 10, QLatin1Char('0'));
            QVERIFY2(l.codeText(code, {QStringLiteral("a"), QStringLiteral("b")}) != code, qPrintable(code));
        }
        for (int i = 1; i <= 18; ++i) {
            const QString code = QStringLiteral("E%1").arg(i, 2, 10, QLatin1Char('0'));
            QVERIFY2(l.codeText(code, {QStringLiteral("a")}) != code, qPrintable(code));
        }
        QCOMPARE(l.codeText(QStringLiteral("X99"), {}), QStringLiteral("X99"));
        // E10 carries its reason (errorArgs = {reason code}) into the text
        const QString e10 = l.codeText(QStringLiteral("E10"), {});
        for (const QString &reason : {QStringLiteral("H2"), QStringLiteral("S20")}) {
            const QString t = l.codeText(QStringLiteral("E10"), {reason});
            QVERIFY2(t.startsWith(e10) && t.size() > e10.size(), qPrintable(t));
        }
    }

    void e10TextShowsTheElevationReason()
    {
        // the S20/S21/S29 reason of E10 is shown with the text of that code
        Rig rig(26);
        const Launcher &l = rig.launcher;
        const QString e10 = l.codeText(QStringLiteral("E10"), {});
        for (const QString &code : {QStringLiteral("S21"), QStringLiteral("S29")}) {
            const QString t = l.codeText(QStringLiteral("E10"), {code});
            QVERIFY2(t.startsWith(e10) && t.contains(l.codeText(code, {})), qPrintable(t));
        }
        QVERIFY(l.codeText(QStringLiteral("E10"), {QStringLiteral("S20"), QStringLiteral("run0")}).contains(QStringLiteral("run0")));
    }

    void lastArgsFileIsReadAndForgotten()
    {
        Rig rig(10);
        const QString file = rig.paths.lastArgsFile(rig.token);
        const QJsonObject doc{{QStringLiteral("v"), 1},
                              {QStringLiteral("items"),
                               QJsonObject{{QStringLiteral("/k/a"),
                                            QJsonObject{{QStringLiteral("usedMs"), 1000.0},
                                                        {QStringLiteral("recent"), QJsonArray{QJsonArray{QStringLiteral("--full")}, QJsonArray{QStringLiteral("-v")}}}}},
                                           {QStringLiteral("/k/b"),
                                            QJsonObject{{QStringLiteral("usedMs"), 2000.0}, {QStringLiteral("recent"), QJsonArray{QJsonArray{QStringLiteral("x y")}}}}}}}};
        QVERIFY(writeFileAtomic(file, QJsonDocument(doc).toJson(), 0600));
        rig.launcher.setToken(rig.token); // loads Paths::lastArgsFile(token)
        QCOMPARE(rig.launcher.lastArgs(QStringLiteral("/k/a")), QStringList{QStringLiteral("--full")}); // recent[0]
        QCOMPARE(rig.launcher.lastArgs(QStringLiteral("/k/b")), QStringList{QStringLiteral("x y")});
        QVERIFY(rig.launcher.lastArgs(QStringLiteral("/k/none")).isEmpty());

        rig.launcher.forgetLastArgs({QStringLiteral("/k/a")}); // ItemStore::itemsForgotten
        QVERIFY(rig.launcher.lastArgs(QStringLiteral("/k/a")).isEmpty());
        const auto after = readJsonFile(file);
        QVERIFY(after.has_value());
        const QJsonObject items = after->object().value(QStringLiteral("items")).toObject();
        QVERIFY(!items.contains(QStringLiteral("/k/a")));
        QVERIFY(items.contains(QStringLiteral("/k/b")));
        QCOMPARE(after->object().value(QStringLiteral("v")).toInt(), 1);
        QCOMPARE(QFileInfo(file).permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther | QFileDevice::WriteGroup | QFileDevice::WriteOther),
                 QFileDevice::Permissions());

        // a damaged file is ignored
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("{not json");
        f.close();
        rig.launcher.setToken(rig.token);
        QVERIFY(rig.launcher.lastArgs(QStringLiteral("/k/b")).isEmpty());
    }

    void rememberPromptedArgsOffDeletesTheFile()
    {
        Rig rig(11);
        const QString file = rig.paths.lastArgsFile(rig.token);
        QVERIFY(writeFileAtomic(file, R"({"v":1,"items":{"/k/a":{"usedMs":1,"recent":[["a"]]}}})", 0600));
        rig.launcher.setToken(rig.token);
        QCOMPARE(rig.launcher.lastArgs(QStringLiteral("/k/a")), QStringList{QStringLiteral("a")});
        rig.launcher.setRememberPromptedArgs(false);
        QVERIFY(!QFileInfo::exists(file));
        QVERIFY(rig.launcher.lastArgs(QStringLiteral("/k/a")).isEmpty());
        rig.launcher.forgetLastArgs({QStringLiteral("/k/a")});
        QVERIFY(!QFileInfo::exists(file)); // never written while off

        // off before the token is known (the instance's startup order): a file left from an
        // earlier session is deleted once setToken makes the path known
        QVERIFY(writeFileAtomic(file, R"({"v":1,"items":{"/k/a":{"usedMs":1,"recent":[["a"]]}}})", 0600));
        Launcher fresh(&rig.runs, &rig.store, &rig.trust, &rig.safety, &rig.xhost, &rig.fileOps);
        fresh.setPaths(rig.paths);
        fresh.setRememberPromptedArgs(false);
        QVERIFY(QFileInfo::exists(file));
        fresh.setToken(rig.token);
        QVERIFY(!QFileInfo::exists(file));
        QVERIFY(fresh.lastArgs(QStringLiteral("/k/a")).isEmpty());
    }

    void previewReportsArgumentErrorsAndWritesNothing()
    {
        Rig rig(12);
        const QString key = rig.addElf(QStringLiteral("prev"));
        const QStringList before = QDir(rig.paths.stateDir(rig.token)).entryList(QDir::AllEntries | QDir::NoDotAndDotDot);
        const QVariantMap missing = rig.launcher.preview(QStringLiteral("/no/such"));
        QCOMPARE(missing.value(QStringLiteral("error")).toString(), QStringLiteral("R10"));
        QCOMPARE(rig.launcher.preview(key, {{QStringLiteral("argsText"), QStringLiteral("'open")}}).value(QStringLiteral("argsError")).toString(),
                 QStringLiteral("quoting"));
        QCOMPARE(rig.launcher.preview(key, {{QStringLiteral("argsText"), QStringLiteral("a | b")}}).value(QStringLiteral("argsError")).toString(),
                 QStringLiteral("meta"));
        QCOMPARE(rig.launcher.preview(key, {{QStringLiteral("argsText"), QStringLiteral("'$HOME' \"*.txt\"")}}).value(QStringLiteral("argsError")).toString(),
                 QString());
        // a NAME=value first word is an argument, not meta
        QCOMPARE(rig.launcher.preview(key, {{QStringLiteral("argsText"), QStringLiteral("CC=clang -O2")}}).value(QStringLiteral("argsError")).toString(),
                 QString());
        QCOMPARE(QDir(rig.paths.stateDir(rig.token)).entryList(QDir::AllEntries | QDir::NoDotAndDotDot), before);
        QVERIFY(!QFileInfo::exists(rig.paths.runsDir(rig.token)));
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
    }

    // ---- full pipeline (the other units real) ----

    void previewShowsTheCommand()
    {
        Rig rig(13);
        const QString key = rig.addElf(QStringLiteral("show"), {{QStringLiteral("args"), QJsonArray{QStringLiteral("--fixed")}}});
        const QVariantMap p = rig.launcher.preview(key, {{QStringLiteral("argsText"), QStringLiteral("CC=clang 'a b'")}});
        const QStringList argv = p.value(QStringLiteral("argv")).toStringList();
        QVERIFY2(argv.size() >= 4, qPrintable(argv.join(QLatin1Char(' '))));
        QCOMPARE(argv.mid(argv.size() - 3), (QStringList{QStringLiteral("--fixed"), QStringLiteral("CC=clang"), QStringLiteral("a b")}));
        QVERIFY(p.value(QStringLiteral("commandLine")).toString().contains(QStringLiteral("'a b'")));
        QCOMPARE(p.value(QStringLiteral("mode")).toString(), QStringLiteral("detached"));
        QCOMPARE(p.value(QStringLiteral("root")).toBool(), false);
        QVERIFY(p.value(QStringLiteral("error")).toString().isEmpty());
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0); // nothing started
    }

    void previewNamesWhatIsWrong()
    {
        // The arguments of an error reach the preview, so CommandPreview can fill them in.
        Rig rig(41);
        const QString key = rig.addElf(QStringLiteral("nointerp"), {{QStringLiteral("runner"), QStringLiteral("custom")},
                                                                    {QStringLiteral("customCommand"), QStringLiteral("slb-no-such-runner {file}")}});
        const QVariantMap p = rig.launcher.preview(key);
        QCOMPARE(p.value(QStringLiteral("error")).toString(), QStringLiteral("E05"));
        QCOMPARE(p.value(QStringLiteral("errorArgs")).toStringList().value(0), QStringLiteral("slb-no-such-runner"));
        QCOMPARE(rig.launcher.codeText(QStringLiteral("E05"), p.value(QStringLiteral("errorArgs")).toStringList()), p.value(QStringLiteral("errorText")).toString());
        const QVariantMap fine = rig.launcher.preview(rig.addElf(QStringLiteral("fine")));
        QVERIFY(fine.contains(QStringLiteral("errorArgs")) && fine.value(QStringLiteral("errorArgs")).toStringList().isEmpty());
        QCOMPARE(rig.launcher.preview(QStringLiteral("/no/such")).value(QStringLiteral("errorArgs")).toStringList(), QStringList{QStringLiteral("/no/such")});
    }

    void warningsNameTheItem()
    {
        // A plan's warnings are bare codes; their texts take the names from the item's findings.
        Rig rig(42);
        const QString key = rig.addElf(QStringLiteral("armtool"));
        ItemInfo &info = rig.items[key];
        info.hints.foreignArch = true;
        info.findings << Finding{QStringLiteral("S18"), Severity::Warning, {key, QStringLiteral("aarch64"), QStringLiteral("x86_64")}};
        auto textOf = [](const QVariantList &warnings, const QString &code) {
            for (const QVariant &w : warnings) {
                if (w.toMap().value(QStringLiteral("code")).toString() == code) {
                    return w.toMap().value(QStringLiteral("text")).toString();
                }
            }
            return QString();
        };
        QCOMPARE(textOf(rig.launcher.preview(key).value(QStringLiteral("warnings")).toList(), QStringLiteral("S18")),
                 QStringLiteral("%1 is built for aarch64, not for this computer (x86_64).").arg(key));
        // a code whose names are unknown is left out instead of shown with holes; N-codes need none
        info.findings.clear();
        QCOMPARE(textOf(rig.launcher.preview(key).value(QStringLiteral("warnings")).toList(), QStringLiteral("S18")), QString());
        const QVariantList list = rig.launcher.warningsData({QStringLiteral("S18"), QStringLiteral("N22")}, info);
        QCOMPARE(codesOf(list), QStringList{QStringLiteral("N22")});
        QVERIFY(!textOf(list, QStringLiteral("N22")).isEmpty());

        // S24 comes from the item's setting, not from the scan: the confirmation names the file
        rig.tools.libfuse2 = false;
        rig.tools.fusermount = false;
        ToolProbe::shared()->setSnapshotForTesting(rig.tools);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
        });
        const QString app = rig.addElf(QStringLiteral("X.AppImage"), {{QStringLiteral("appImageMode"), QStringLiteral("fuse")}, {QStringLiteral("confirmBeforeRun"), true}});
        ItemInfo &image = rig.items[app];
        image.kind = Kind::AppImage;
        image.hints.appImageType = 2;
        image.hints.appImageRuntime = QStringLiteral("dynamic");
        image.hints.appImageNeedsLibfuse2 = true;
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        const QString id = rig.launcher.launch(app);
        const Interaction confirm = waitInteraction(asked, QStringLiteral("confirm"), 15000);
        QVERIFY(confirm.valid());
        QCOMPARE(textOf(confirm.data.value(QStringLiteral("warnings")).toList(), QStringLiteral("S24")),
                 QStringLiteral("%1 needs the system library libfuse2 to start, and it is not installed.").arg(app));
        QCOMPARE(confirm.data.value(QStringLiteral("workingDir")).toString(), QFileInfo(app).absolutePath());
        rig.launcher.cancel(id);
    }

    void workingFolderIsTheOneThatIsUsed()
    {
        // without a folder of its own a passwordless start runs in "/" instead of the home folder
        Rig rig(43);
        ToolSnapshot tools = testTools();
        tools.sudoNoPasswd = QStringLiteral("available");
        ToolProbe::shared()->setSnapshotForTesting(tools);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
        });
        tools.sudoNoPasswdAllowed = true;
        rig.tools = tools;
        rig.launcher.setSudoNoPasswdAllowed(true);
        const QString key = rig.tree.write(QStringLiteral("app.desktop"), "[Desktop Entry]\nType=Application\nName=True\nExec=/usr/bin/true\n", 0755);
        ItemInfo info = Test::item(key, Kind::Desktop);
        info.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(key, info);
        QJsonObject layer{{QStringLiteral("runMode"), QStringLiteral("detached")}, {QStringLiteral("runAsRoot"), true},
                          {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}};
        rig.layers.insert(key, layer);
        QVariantMap p = rig.launcher.preview(key);
        QVERIFY2(p.value(QStringLiteral("error")).toString().isEmpty(), qPrintable(p.value(QStringLiteral("errorText")).toString()));
        QCOMPARE(p.value(QStringLiteral("method")).toString(), QStringLiteral("sudo-nopasswd"));
        QCOMPARE(p.value(QStringLiteral("workingDir")).toString(), QStringLiteral("/"));
        layer.remove(QStringLiteral("runAsRoot"));
        rig.layers.insert(key, layer);
        QCOMPARE(rig.launcher.preview(key).value(QStringLiteral("workingDir")).toString(), QDir::homePath());
    }

    void userRunRecordFields()
    {
        Rig rig(14);
        const QString key = rig.addElf(QStringLiteral("rec"), {{QStringLiteral("notify"), QStringLiteral("always")}, {QStringLiteral("stopTimeoutSec"), 7}});
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        const QString id = rig.launcher.launch(key,
                                               {{QStringLiteral("source"), QStringLiteral("krunner")},
                                                {QStringLiteral("args"), QStringList{QStringLiteral("--x")}},
                                                {QStringLiteral("activationToken"), QStringLiteral("tok-123")}});
        QTRY_VERIFY_WITH_TIMEOUT(!launched.isEmpty() || !failed.isEmpty(), 5000);
        QVERIFY2(failed.isEmpty(), failed.isEmpty() ? "" : qPrintable(failed.at(0).at(2).toString() + QLatin1Char(' ') + failed.at(0).at(3).toString()));
        QCOMPARE(launched.at(0).at(0).toString(), id);
        QCOMPARE(launched.at(0).at(1).toString(), key);
        const QStringList runIds = launched.at(0).at(2).toStringList();
        QCOMPARE(runIds.size(), 1);
        const auto rec = rig.runs.record(runIds.first());
        QVERIFY(rec.has_value());
        QCOMPARE(rec->runId, runIds.first());
        QCOMPARE(rec->token, rig.token);
        QCOMPARE(rec->itemKey, key);
        QCOMPARE(rec->itemId, UnitNames::itemId(key));
        QCOMPARE(rec->kind, QStringLiteral("unit"));
        QCOMPARE(rec->mode, QStringLiteral("detached"));
        QCOMPARE(rec->method, QString());
        QCOMPARE(rec->root, false);
        QCOMPARE(rec->source, QStringLiteral("krunner"));
        QCOMPARE(rec->extraArgs, QStringList{QStringLiteral("--x")});
        QCOMPARE(rec->itemKind, QStringLiteral("elf"));
        QCOMPARE(rec->iconName, QStringLiteral("application-x-executable"));
        QCOMPARE(rec->unitUser, rig.tools.unitUser);
        QCOMPARE(rec->stopTimeoutSec, 7);
        QCOMPARE(rec->notify, QStringLiteral("always"));
        QCOMPARE(rec->singleInstance, QString());
        QVERIFY(rec->startMs > 0);
        QCOMPARE(rec->runDir, rig.paths.runDir(rig.token, rec->runId));
        QVERIFY(rec->displayArgv.contains(QStringLiteral("--x")));
        const auto starts = rig.systemd.callsOf(QStringLiteral("startTransientUnit"));
        QCOMPARE(starts.size(), 1);
        QCOMPARE(starts.first().spec.name, rec->primaryUnit);
        QVERIFY(starts.first().spec.name.startsWith(QStringLiteral("app-superlaunchbox-") + rig.token + QLatin1Char('_')));
        QVERIFY(starts.first().spec.environment.contains(QStringLiteral("XDG_ACTIVATION_TOKEN=tok-123")));
        // explicit args (Run again) never touch lastargs.json
        QVERIFY(!QFileInfo::exists(rig.paths.lastArgsFile(rig.token)));
    }

    void promptedArgsRepromptOnQuotingErrorAndSkipConfirm()
    {
        Rig rig(15);
        const QString key = rig.addElf(QStringLiteral("args"), {{QStringLiteral("promptArgs"), true}, {QStringLiteral("confirmBeforeRun"), true}});
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const QString id = rig.launcher.launch(key);
        Interaction args = waitInteraction(asked, QStringLiteral("args"));
        QVERIFY(args.valid());
        QCOMPARE(args.id, id);
        QCOMPARE(args.data.value(QStringLiteral("key")).toString(), key);
        QVERIFY(args.data.contains(QStringLiteral("preview")));
        // the question of a launch: launch(key) brings it back, so it is not marked as foreign,
        // unlike the same question asked for a batch member (prepare)
        QCOMPARE(rig.launcher.pending().size(), 1);
        QCOMPARE(rig.launcher.pending().first().toMap().value(QStringLiteral("foreign")).toBool(), false);
        bool prepared = false;
        rig.launcher.prepare(key, {{QStringLiteral("_requestId"), QStringLiteral("member0000000001")}}, [&prepared](const PreparedLaunch &) {
            prepared = true;
        });
        const Interaction member = waitInteraction(asked, QStringLiteral("args"));
        QVERIFY(member.valid());
        QCOMPARE(member.id, QStringLiteral("member0000000001"));
        QCOMPARE(rig.launcher.pending().size(), 2);
        QCOMPARE(rig.launcher.pending().last().toMap().value(QStringLiteral("foreign")).toBool(), true);
        rig.launcher.cancel(member.id);
        QVERIFY(prepared);
        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("--full 'open")}});
        Interaction again = waitInteraction(asked, QStringLiteral("args"));
        QVERIFY(again.valid());
        QCOMPARE(again.id, id); // the same request, re-emitted
        QCOMPARE(again.data.value(QStringLiteral("error")).toString(), QStringLiteral("quoting"));
        QCOMPARE(again.data.value(QStringLiteral("lastText")).toString(), QStringLiteral("--full 'open"));
        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("a | b")}});
        again = waitInteraction(asked, QStringLiteral("args"));
        QCOMPARE(again.data.value(QStringLiteral("error")).toString(), QStringLiteral("meta"));
        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("CC=clang 'a b'")}});
        QTRY_COMPARE(launched.size(), 1);
        // the args flyout counts as the confirmation
        QVERIFY(!waitInteraction(asked, QStringLiteral("confirm"), 200).valid());
        const auto rec = rig.runs.record(launched.at(0).at(2).toStringList().first());
        QVERIFY(rec.has_value());
        QCOMPARE(rec->extraArgs, (QStringList{QStringLiteral("CC=clang"), QStringLiteral("a b")}));
        QCOMPARE(rig.launcher.lastArgs(key), (QStringList{QStringLiteral("CC=clang"), QStringLiteral("a b")}));
        const auto doc = readJsonFile(rig.paths.lastArgsFile(rig.token));
        QVERIFY(doc.has_value());
        QCOMPARE(doc->object().value(QStringLiteral("v")).toInt(), 1);
    }

    void lastArgsKeepsTenRecentEntries()
    {
        Rig rig(16);
        const QString key = rig.addElf(QStringLiteral("lru"), {{QStringLiteral("promptArgs"), true}});
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        for (int i = 0; i < 12; ++i) {
            const QString id = rig.launcher.launch(key);
            const Interaction a = waitInteraction(asked, QStringLiteral("args"));
            QVERIFY(a.valid());
            if (i == 3) {
                QCOMPARE(a.data.value(QStringLiteral("lastArgs")).toStringList(), QStringList{QStringLiteral("n2")}); // prefilled with recent[0]
            }
            rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("n%1").arg(i)}});
            QTRY_COMPARE(launched.size(), i + 1);
        }
        const auto doc = readJsonFile(rig.paths.lastArgsFile(rig.token));
        QVERIFY(doc.has_value());
        const QJsonArray recent = doc->object().value(QStringLiteral("items")).toObject().value(key).toObject().value(QStringLiteral("recent")).toArray();
        QCOMPARE(recent.size(), 10);
        QCOMPARE(recent.first().toArray().first().toString(), QStringLiteral("n11"));
        QCOMPARE(recent.last().toArray().first().toString(), QStringLiteral("n2"));
    }

    void confirmBeforeRun()
    {
        Rig rig(17);
        const QString key = rig.addElf(QStringLiteral("conf"), {{QStringLiteral("confirmBeforeRun"), true}});
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        QSignalSpy closed(&rig.launcher, &Launcher::interactionClosed);
        // cancel: nothing starts, no failure signal
        QString id = rig.launcher.launch(key);
        Interaction c = waitInteraction(asked, QStringLiteral("confirm"));
        QVERIFY(c.valid());
        QVERIFY(c.data.value(QStringLiteral("commandLine")).toString().contains(QFileInfo(key).fileName()));
        QCOMPARE(c.data.value(QStringLiteral("mode")).toString(), QStringLiteral("detached"));
        QCOMPARE(c.data.value(QStringLiteral("root")).toBool(), false);
        QVERIFY(c.data.contains(QStringLiteral("workingDir")));
        QVERIFY(c.data.contains(QStringLiteral("warnings")));
        rig.launcher.cancel(id);
        QCOMPARE(closed.size(), 1);
        QTest::qWait(50);
        QCOMPARE(failed.size(), 0);
        QCOMPARE(launched.size(), 0);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
        // run
        id = rig.launcher.launch(key);
        c = waitInteraction(asked, QStringLiteral("confirm"));
        QVERIFY(c.valid());
        rig.launcher.respond(id, QStringLiteral("run"));
        QTRY_COMPARE(launched.size(), 1);
        // skipConfirm (LaunchFlow's own confirm step) starts without the interaction
        rig.launcher.launch(key, {{QStringLiteral("skipConfirm"), true}});
        QTRY_COMPARE(launched.size(), 2);
        QVERIFY(!waitInteraction(asked, QStringLiteral("confirm"), 100).valid());
    }

    void itemRescannedAwayWhileWaitingIsR10()
    {
        Rig rig(18);
        const QString key = rig.addElf(QStringLiteral("gone"), {{QStringLiteral("promptArgs"), true}});
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        const QString id = rig.launcher.launch(key);
        QVERIFY(waitInteraction(asked, QStringLiteral("args")).valid());
        rig.items.remove(key);
        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("text"), QString()}});
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.at(0).at(2).toString(), QStringLiteral("R10"));
        QVERIFY(rig.launcher.pending().isEmpty());
    }

    void workingDirectoryMissingNeverStarts()
    {
        // E07 right before the start; SafetyChecker may already block the item
        Rig rig(19);
        const QString wd = rig.tree.path(QStringLiteral("no-such-dir"));
        const QString key = rig.addElf(QStringLiteral("wd"), {{QStringLiteral("workingDir"), wd}});
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        const QString id = rig.launcher.launch(key);
        QTRY_VERIFY(!failed.isEmpty() || !asked.isEmpty() || !launched.isEmpty());
        if (!failed.isEmpty()) {
            QCOMPARE(failed.at(0).at(2).toString(), QStringLiteral("E07"));
        } else {
            QCOMPARE(launched.size(), 0);
            QCOMPARE(asked.at(0).at(1).toString(), QStringLiteral("safety"));
            QCOMPARE(asked.at(0).at(2).toMap().value(QStringLiteral("canRun")).toBool(), false);
            rig.launcher.respond(id, QStringLiteral("run")); // never accepted
            QTest::qWait(50);
            rig.launcher.cancel(id);
        }
        QCOMPARE(launched.size(), 0);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0);
    }

    void singleInstanceAsk()
    {
        Rig rig(20);
        const QString key = rig.addElf(QStringLiteral("one"), {{QStringLiteral("singleInstance"), true}, {QStringLiteral("singleInstanceAction"), QStringLiteral("ask")}});
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        rig.launcher.launch(key);
        QTRY_COMPARE(launched.size(), 1);
        const QString first = launched.at(0).at(2).toStringList().first();
        QTRY_VERIFY(rig.runs.activeRunIds(key).contains(first));
        const QString id = rig.launcher.launch(key);
        const Interaction si = waitInteraction(asked, QStringLiteral("singleInstance"));
        QVERIFY(si.valid());
        QCOMPARE(si.data.value(QStringLiteral("runId")).toString(), first);
        QVERIFY(si.data.contains(QStringLiteral("startMs")));
        rig.launcher.respond(id, QStringLiteral("showLog"));
        QTest::qWait(50);
        QCOMPARE(launched.size(), 1);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 1);
    }

    void singleInstanceRestart()
    {
        Rig rig(21);
        const QString key =
            rig.addElf(QStringLiteral("again"), {{QStringLiteral("singleInstance"), true}, {QStringLiteral("singleInstanceAction"), QStringLiteral("restart")}});
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        rig.launcher.launch(key);
        QTRY_COMPARE(launched.size(), 1);
        QTRY_VERIFY(!rig.runs.activeRunIds(key).isEmpty());
        rig.launcher.launch(key);
        QTRY_VERIFY_WITH_TIMEOUT(!rig.systemd.callsOf(QStringLiteral("stopUnit")).isEmpty(), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 2, 5000);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 2);
    }

    void singleInstanceNotify()
    {
        Rig rig(22);
        rig.launcher.setNotifier(&rig.notifier);
        const QString key =
            rig.addElf(QStringLiteral("note"), {{QStringLiteral("singleInstance"), true}, {QStringLiteral("singleInstanceAction"), QStringLiteral("notify")}});
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        rig.launcher.launch(key);
        QTRY_COMPARE(launched.size(), 1);
        QTRY_VERIFY(!rig.runs.activeRunIds(key).isEmpty());
        rig.launcher.launch(key);
        QTest::qWait(200);
        QCOMPARE(launched.size(), 1); // nothing started, no flyout, no error
        QCOMPARE(failed.size(), 0);
        QCOMPARE(asked.size(), 0);
        QVERIFY(rig.launcher.pending().isEmpty());
    }

    void warningIsShownOnceAcknowledgedAndReplacesConfirm()
    {
        // a SafetyFlyout with canRun replaces the confirmation; "do not warn again" acknowledges
        Rig rig(23);
        const QString key = rig.addElf(QStringLiteral("open"), {{QStringLiteral("confirmBeforeRun"), true}}, 0777); // o+w → S01 (user: warning)
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const QString id = rig.launcher.launch(key);
        const Interaction s = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(s.valid());
        QCOMPARE(s.data.value(QStringLiteral("canRun")).toBool(), true);
        QCOMPARE(s.data.value(QStringLiteral("variant")).toString(), QStringLiteral("launch"));
        QVERIFY(codesOf(s.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S01")));
        QVERIFY(!s.data.value(QStringLiteral("commandLine")).toString().isEmpty());
        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("acknowledge"), QStringList{QStringLiteral("S01")}}});
        QTRY_COMPARE(launched.size(), 1);
        QVERIFY(!waitInteraction(asked, QStringLiteral("confirm"), 100).valid());
        QVERIFY(rig.trust.warningAcknowledged(key, QStringLiteral("S01")));
        // next launch: no safety flyout for the acknowledged warning, the normal confirm instead
        rig.launcher.launch(key);
        QVERIFY(waitInteraction(asked, QStringLiteral("confirm")).valid());
        QVERIFY(!waitInteraction(asked, QStringLiteral("safety"), 100).valid());
    }

    void rootWithoutApprovalBlocksAndApproveOpensRt1()
    {
        // no "run" while canRun=false; approve passes the command object to TrustStore
        qputenv("SLB_STUB_PKEXEC", "exit:126"); // the elevator is cancelled at once
        Rig rig(24);
        const QString key = rig.addElf(QStringLiteral("root"), {{QStringLiteral("runAsRoot"), true}, {QStringLiteral("confirmBeforeRun"), true}}, 0755);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
        const QString id = rig.launcher.launch(key);
        const Interaction s = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(s.valid());
        QCOMPARE(s.data.value(QStringLiteral("canRun")).toBool(), false);
        QCOMPARE(s.data.value(QStringLiteral("root")).toBool(), true);
        QVERIFY(codesOf(s.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S14")));
        QVERIFY(s.data.value(QStringLiteral("actions")).toStringList().contains(QStringLiteral("approve")));
        QCOMPARE(s.data.value(QStringLiteral("variant")).toString(), QStringLiteral("rootApproval"));
        const QVariantMap command = s.data.value(QStringLiteral("command")).toMap();
        QCOMPARE(command.value(QStringLiteral("path")).toString(), key);
        QCOMPARE(command.value(QStringLiteral("kind")).toString(), QStringLiteral("elf"));
        QVERIFY(!s.data.value(QStringLiteral("commandLine")).toString().isEmpty());

        rig.launcher.respond(id, QStringLiteral("run"), {}); // refused
        QTest::qWait(100);
        QCOMPARE(launched.size(), 0);
        QCOMPARE(rig.launcher.pending().size(), 1);

        rig.launcher.respond(id, QStringLiteral("approve"));
        QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
        QCOMPARE(approved.at(0).at(1).toBool(), true);
        QVERIFY(rig.trust.rootPin(key).has_value());
        const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
        QCOMPARE(rig.trust.rootCommandDigest(key), Settings::rootCommandDigest(eff, rig.items.value(key), QString()));
        // the approval counts as the confirmation: no confirm flyout, the run starts
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 1, 5000);
        QVERIFY(!waitInteraction(asked, QStringLiteral("confirm"), 100).valid());
        const auto rec = rig.runs.record(launched.at(0).at(2).toStringList().first());
        QVERIFY(rec.has_value());
        QCOMPARE(rec->root, true);
        QCOMPARE(rec->kind, QStringLiteral("elevated"));
        QCOMPARE(rec->method, QStringLiteral("pkexec"));
        qunsetenv("SLB_STUB_PKEXEC");
    }

    // A refusal of the root helper carries its finding's arguments joined with '\n' (CHECK detail):
    // they are shown as separate arguments, like the widget's own findings, not as one run-on word.
    void helperRefusalArgumentsAreSplit()
    {
        qputenv("SLB_STUB_PKEXEC", "sleep");
        Test::resetStubLog();
        Rig rig(44);
        const QString key = rig.addElf(QStringLiteral("changed"), {{QStringLiteral("runAsRoot"), true}}, 0755);
        {
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, rig.items.value(key), QString()), {});
            QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const QString id = rig.launcher.launch(key);
        const Interaction warn = waitInteraction(asked, QStringLiteral("safety"), 2000);
        if (warn.valid()) { // the file belongs to the user (S05)
            rig.launcher.respond(id, QStringLiteral("run"));
        }
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 1, 5000);
        const QString runId = launched.at(0).at(2).toStringList().value(0);
        RootSession *session = rig.runs.sessionFor(runId);
        QVERIFY(session);
        // the helper found the file changed between the widget's check and the start
        Q_EMIT session->checkResult(0, QStringLiteral("refuse"), QStringLiteral("S06"), key + QStringLiteral("\nhash"));
        const Interaction refused = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(refused.valid());
        QCOMPARE(refused.data.value(QStringLiteral("canRun")).toBool(), false);
        bool found = false;
        for (const QVariant &v : refused.data.value(QStringLiteral("findings")).toList()) {
            const QVariantMap f = v.toMap();
            if (f.value(QStringLiteral("code")).toString() != QLatin1String("S06")) {
                continue;
            }
            found = true;
            QCOMPARE(f.value(QStringLiteral("args")).toStringList(), (QStringList{key, QStringLiteral("hash")}));
            QCOMPARE(f.value(QStringLiteral("text")).toString(), RunOptions().findingText(QStringLiteral("S06"), {key, QStringLiteral("hash")}));
            QVERIFY(!f.value(QStringLiteral("text")).toString().contains(QLatin1Char('\n')));
        }
        QVERIFY(found);
        // approving the changed file again is what is offered
        QVERIFY(refused.data.value(QStringLiteral("actions")).toStringList().contains(QStringLiteral("reapprove")));
        QCOMPARE(refused.data.value(QStringLiteral("variant")).toString(), QStringLiteral("rootApproval")); // the button reads "Approve and Run"
        // … and the button does both: the approval is recorded, then the item starts again
        QSignalSpy approvedAgain(&rig.trust, &TrustStore::rootApproved);
        rig.launcher.respond(refused.id, QStringLiteral("reapprove"));
        QTRY_COMPARE_WITH_TIMEOUT(approvedAgain.size(), 1, 5000);
        QCOMPARE(approvedAgain.at(0).at(1).toBool(), true);
        const Interaction warnAgain = waitInteraction(asked, QStringLiteral("safety"), 2000);
        if (warnAgain.valid()) { // the start passes the checks of any start (S05 was not acknowledged)
            QCOMPARE(warnAgain.data.value(QStringLiteral("canRun")).toBool(), true);
            rig.launcher.respond(warnAgain.id, QStringLiteral("run"));
        }
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 2, 5000);
        // an approval that fails comes back in the dialog and starts nothing
        RootSession *second = rig.runs.sessionFor(launched.at(1).at(2).toStringList().value(0));
        QVERIFY(second);
        Q_EMIT second->checkResult(0, QStringLiteral("refuse"), QStringLiteral("S06"), key + QStringLiteral("\nhash"));
        const Interaction refusedAgain = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(refusedAgain.valid());
        rig.trust.failNextRootApprovalForTesting(QStringLiteral("cannot read the file"));
        rig.launcher.respond(refusedAgain.id, QStringLiteral("reapprove"));
        const Interaction failedApproval = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(failedApproval.valid());
        QCOMPARE(failedApproval.data.value(QStringLiteral("error")).toString(), QStringLiteral("cannot read the file"));
        QCOMPARE(failedApproval.data.value(QStringLiteral("canRun")).toBool(), false);
        QTest::qWait(100);
        QCOMPARE(launched.size(), 2);
        rig.launcher.cancel(failedApproval.id);
        qunsetenv("SLB_STUB_PKEXEC");
        QTest::qWait(100);
        for (const Test::StubCall &call : Test::stubCalls(QStringLiteral("pkexec"))) {
            if (call.pid > 0) {
                ::kill(pid_t(call.pid), SIGKILL); // the sleeping elevator stub
            }
        }
    }

    // The grant for root's windows is acquired before the start. A start that is cancelled
    // while xhost still answers has no run that would give it back at its end.
    //
    // S40: the original of a protected copy has changed. The copy that would run as
    // administrator is the old version, so the start shows that first (a `safety` flyout with
    // canRun) and offers "Update the Protected Copy…" (readopt); nothing starts before the answer.
    // "run" starts the copy as it is. An unchanged original asks nothing.
    void changedOriginalOfAProtectedCopyIsShownBeforeTheStart()
    {
        qputenv("SLB_STUB_PKEXEC", "sleep"); // the elevator is reached and waits: the request stays open
        auto restore = qScopeGuard([] {
            qunsetenv("SLB_STUB_PKEXEC");
        });
        Test::resetStubLog();
        Rig rig(47);
        // A protected copy belongs to root, which a test cannot make: the checks see every file as
        // root's and not writable by others (the real file system otherwise).
        slbsafety::FsOps ops = slbsafety::FsOps::real();
        const auto asRoot = [](std::function<int(const std::string &, struct stat *)> real) {
            return [real](const std::string &path, struct stat *st) {
                const int rc = real(path, st);
                if (rc == 0) {
                    st->st_uid = 0;
                    st->st_gid = 0;
                    st->st_mode &= ~mode_t(S_IWGRP | S_IWOTH);
                }
                return rc;
            };
        };
        ops.stat = asRoot(ops.stat);
        ops.lstat = asRoot(ops.lstat);
        ops.aclAccess = [](const std::string &) {
            return std::vector<unsigned char>();
        };
        rig.safety.setFsOpsForTesting(ops);

        const QString key = rig.addElf(QStringLiteral("backup"), {{QStringLiteral("runAsRoot"), true}}); // the original
        const QString copyDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR") + QLatin1Char('/') + rig.tools.unitUser;
        QVERIFY(QDir().mkpath(copyDir));
        const QString copy = copyDir + QStringLiteral("/backup-") + rig.items.value(key).itemId;
        QFile::remove(copy);
        QVERIFY(QFile::copy(key, copy));
        struct stat src {};
        QCOMPARE(::stat(QFile::encodeName(key).constData(), &src), 0);
        const QJsonObject adopted{{QStringLiteral("path"), copy},
                                  {QStringLiteral("name"), QFileInfo(copy).fileName()},
                                  {QStringLiteral("srcSize"), QString::number(qint64(src.st_size))},
                                  {QStringLiteral("srcMtimeNs"), QString::number(qint64(src.st_mtim.tv_sec) * 1000000000LL + src.st_mtim.tv_nsec)},
                                  {QStringLiteral("adoptedMs"), 1}};
        rig.store.loadConfig({{QStringLiteral("itemOverrides"),
                               QString::fromUtf8(QJsonDocument(QJsonObject{{key, QJsonObject{{QStringLiteral("adopted"), adopted}}}}).toJson(QJsonDocument::Compact))}},
                             ConfigMigration::kCurrent);
        QCOMPARE(rig.store.overrideObject(key).value(QStringLiteral("adopted")).toObject().value(QStringLiteral("path")).toString(), copy);
        {
            // the approval belongs to the copy; the command as the rig's input builder makes it
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            ItemInfo copyInfo = rig.items.value(key);
            copyInfo.path = copy;
            copyInfo.canonicalPath = copy;
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            rig.trust.approveRoot(key, copy, Settings::rootCommandDigest(eff, copyInfo, QString()), Settings::rootCommandInput(eff, copyInfo, QString()));
            QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
            QVERIFY2(approved.at(0).at(1).toBool(), qPrintable(approved.at(0).at(2).toString()));
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const auto elevatorCalls = [] {
            return Test::stubCalls(QStringLiteral("pkexec")).size();
        };

        // the original is as it was when the copy was made: nothing to show, the copy starts
        const QString same = rig.launcher.launch(key);
        QTRY_VERIFY_WITH_TIMEOUT(elevatorCalls() == 1 || !failed.isEmpty() || !asked.isEmpty(), 10000);
        QVERIFY2(failed.isEmpty(), failed.isEmpty() ? "" : qPrintable(failed.at(0).at(2).toString() + u' ' + failed.at(0).at(3).toString()));
        QVERIFY2(asked.isEmpty(), asked.isEmpty() ? "" : qPrintable(asked.at(0).at(1).toString() + u' ' + codesOf(asked.at(0).at(2).toMap().value(QStringLiteral("findings")).toList()).join(u',')));
        QCOMPARE(elevatorCalls(), 1);
        QTRY_COMPARE(launched.size(), 1);
        QCOMPARE(launched.at(0).at(0).toString(), same);
        rig.runs.stopAll(); // the password dialog is closed: the next start gets its own
        QTRY_COMPARE_WITH_TIMEOUT(rig.runs.runningCount(), 0, 10000);

        // the original is edited: shown before anything starts, with the way to update the copy
        {
            QFile f(key);
            QVERIFY(f.open(QIODevice::Append));
            f.write("# changed\n");
        }
        const QString changed = rig.launcher.launch(key);
        const Interaction shown = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY2(shown.valid(), "the changed original is shown before the copy runs");
        QCOMPARE(shown.id, changed);
        QCOMPARE(shown.data.value(QStringLiteral("canRun")).toBool(), true);
        QCOMPARE(shown.data.value(QStringLiteral("canApprove")).toBool(), false);
        QVERIFY(shown.data.value(QStringLiteral("actions")).toStringList().contains(QStringLiteral("readopt")));
        bool listed = false;
        for (const QVariant &v : shown.data.value(QStringLiteral("findings")).toList()) {
            const QVariantMap f = v.toMap();
            if (f.value(QStringLiteral("code")).toString() == QLatin1String("S40")) {
                listed = true;
                QCOMPARE(f.value(QStringLiteral("severity")).toString(), QStringLiteral("info")); // never a reason to refuse
                QCOMPARE(f.value(QStringLiteral("args")).toStringList(), QStringList({key, copy}));
            }
        }
        QVERIFY(listed);
        QTest::qWait(100);
        QCOMPARE(elevatorCalls(), 1); // nothing started meanwhile
        // Cancel: nothing runs
        rig.launcher.cancel(changed);
        QTRY_VERIFY(rig.launcher.pending().isEmpty());
        QTest::qWait(100);
        QCOMPARE(elevatorCalls(), 1);

        // "Run Anyway": the copy as it is, asked once for this start
        const QString again = rig.launcher.launch(key);
        const Interaction second = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY2(second.valid(), "asked again at the next start: the copy is still the old version");
        rig.launcher.respond(again, QStringLiteral("run"));
        QTRY_VERIFY_WITH_TIMEOUT(launched.size() == 2 || !failed.isEmpty() || !asked.isEmpty(), 10000);
        QVERIFY2(failed.isEmpty(), failed.isEmpty() ? "" : qPrintable(failed.at(0).at(2).toString() + u' ' + failed.at(0).at(3).toString()));
        QVERIFY2(asked.isEmpty(), asked.isEmpty() ? "" : qPrintable(asked.at(0).at(1).toString())); // not asked a second time
        QCOMPARE(launched.at(1).at(0).toString(), again);
        QTRY_COMPARE_WITH_TIMEOUT(elevatorCalls(), 2, 10000);
        QVERIFY2(Test::stubCalls(QStringLiteral("pkexec")).constLast().argv.contains(rig.paths.helper), "the administrator start goes on");
        rig.runs.stopAll();
        QTRY_COMPARE_WITH_TIMEOUT(rig.runs.runningCount(), 0, 10000);
    }

    // S40 with "sudo without a password" (mode "Only programs I approve"): a root
    // approval that is due is normally one question with the passwordless approval, and that
    // dialog asks for the password. While the original of the protected copy has changed it is
    // not merged: the root approval's own flyout comes first, with "Update the Protected Copy…",
    // before any password. Updating the copy after the merged approval would undo it.
    void changedOriginalIsShownBeforeTheMergedApproval()
    {
        Test::resetStubLog();
        Rig rig(48);
        const QString sudoersRoot = rig.tree.mkdir(QStringLiteral("sudoers-root"));
        rig.tree.mkdir(QStringLiteral("sudoers-root/var/lib"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(sudoersRoot));
        ToolSnapshot tools = testTools();
        tools.sudoNoPasswd = QStringLiteral("available");
        ToolProbe::shared()->setSnapshotForTesting(tools);
        tools.sudoNoPasswdAllowed = true;
        rig.tools = tools;
        rig.launcher.setSudoNoPasswdAllowed(true);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
        });
        // a protected copy belongs to root, which a test cannot make (as in the test above)
        slbsafety::FsOps ops = slbsafety::FsOps::real();
        const auto asRoot = [](std::function<int(const std::string &, struct stat *)> real) {
            return [real](const std::string &path, struct stat *st) {
                const int rc = real(path, st);
                if (rc == 0) {
                    st->st_uid = 0;
                    st->st_gid = 0;
                    st->st_mode &= ~mode_t(S_IWGRP | S_IWOTH);
                }
                return rc;
            };
        };
        ops.stat = asRoot(ops.stat);
        ops.lstat = asRoot(ops.lstat);
        ops.aclAccess = [](const std::string &) {
            return std::vector<unsigned char>();
        };
        rig.safety.setFsOpsForTesting(ops);

        const QJsonObject layer{{QStringLiteral("runAsRoot"), true}, {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}};
        const QString key = rig.addElf(QStringLiteral("report"), layer); // the original
        const QString copyDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR") + QLatin1Char('/') + rig.tools.unitUser;
        QVERIFY(QDir().mkpath(copyDir));
        const QString copy = copyDir + QStringLiteral("/report-") + rig.items.value(key).itemId;
        QFile::remove(copy);
        QVERIFY(QFile::copy(key, copy));
        struct stat src {};
        QCOMPARE(::stat(QFile::encodeName(key).constData(), &src), 0);
        const QJsonObject adopted{{QStringLiteral("path"), copy},
                                  {QStringLiteral("name"), QFileInfo(copy).fileName()},
                                  {QStringLiteral("srcSize"), QString::number(qint64(src.st_size))},
                                  {QStringLiteral("srcMtimeNs"), QString::number(qint64(src.st_mtim.tv_sec) * 1000000000LL + src.st_mtim.tv_nsec)},
                                  {QStringLiteral("adoptedMs"), 1}};
        rig.store.loadConfig({{QStringLiteral("itemOverrides"),
                               QString::fromUtf8(QJsonDocument(QJsonObject{{key, QJsonObject{{QStringLiteral("adopted"), adopted}}}}).toJson(QJsonDocument::Compact))}},
                             ConfigMigration::kCurrent);
        {
            // approved to run as administrator, with the command as it was then
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            ItemInfo copyInfo = rig.items.value(key);
            copyInfo.path = copy;
            copyInfo.canonicalPath = copy;
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            rig.trust.approveRoot(key, copy, Settings::rootCommandDigest(eff, copyInfo, QString()), Settings::rootCommandInput(eff, copyInfo, QString()));
            QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
            QVERIFY2(approved.at(0).at(1).toBool(), qPrintable(approved.at(0).at(2).toString()));
        }
        // the fixed arguments are changed: the approval no longer covers the command (S38)
        QJsonObject withArgs = rig.layers.value(key);
        withArgs.insert(QStringLiteral("args"), QJsonArray{QStringLiteral("--all")});
        rig.layers.insert(key, withArgs);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        auto typesAsked = [&asked]() {
            QStringList types;
            for (const QList<QVariant> &args : std::as_const(asked)) {
                types << args.at(1).toString();
            }
            return types;
        };

        // the original as it was when the copy was made: the one merged question
        const QString mergedId = rig.launcher.launch(key);
        const Interaction merged = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY2(merged.valid(), qPrintable(typesAsked().join(u',')));
        QCOMPARE(merged.id, mergedId);
        QCOMPARE(merged.data.value(QStringLiteral("rootApproval")).toBool(), true);
        QVERIFY2(typesAsked().isEmpty(), qPrintable(typesAsked().join(u',')));
        rig.launcher.cancel(mergedId);
        QTRY_VERIFY(rig.launcher.pending().isEmpty());

        // the original is edited: the root approval's own flyout, with the way to update the copy
        {
            QFile f(key);
            QVERIFY(f.open(QIODevice::Append));
            f.write("# changed\n");
        }
        asked.clear();
        const QString changedId = rig.launcher.launch(key);
        QTRY_VERIFY_WITH_TIMEOUT(!asked.isEmpty(), 15000);
        QVERIFY2(typesAsked() == QStringList{QStringLiteral("safety")}, qPrintable(typesAsked().join(u',')));
        const Interaction shown = waitInteraction(asked, QStringLiteral("safety"));
        QCOMPARE(shown.id, changedId);
        QCOMPARE(shown.data.value(QStringLiteral("variant")).toString(), QStringLiteral("rootApproval"));
        QCOMPARE(shown.data.value(QStringLiteral("canRun")).toBool(), false); // the approval is still due
        const QStringList actions = shown.data.value(QStringLiteral("actions")).toStringList();
        QVERIFY2(actions.contains(QStringLiteral("readopt")) && actions.contains(QStringLiteral("reapprove")), qPrintable(actions.join(u',')));
        const QStringList codes = codesOf(shown.data.value(QStringLiteral("findings")).toList());
        QVERIFY2(codes.contains(QStringLiteral("S40")) && codes.contains(QStringLiteral("S38")), qPrintable(codes.join(u',')));
        QTest::qWait(300);
        QVERIFY2(typesAsked().isEmpty(), qPrintable(typesAsked().join(u','))); // no approval dialog behind it
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty()); // and no password asked for
        QCOMPARE(launched.size(), 0);
        rig.launcher.cancel(changedId);
        QTRY_VERIFY(rig.launcher.pending().isEmpty());
    }

    void xhostGrantGoesBackWhenTheStartIsCancelled()
    {
        const QString state = QFileInfo(qEnvironmentVariable("HOME")).absolutePath() + QStringLiteral("/xhost-state");
        QFile::remove(state);
        // the access list in a file; every call takes a moment, so the cancel arrives meanwhile
        const QString xhost = Test::writeStubScript(QStringLiteral("xhost-slow"),
                                                    "f=\"$(dirname \"$HOME\")/xhost-state\"\ntouch \"$f\"\nsleep 0.3\n"
                                                    "case $1 in\n"
                                                    "'') echo 'access control enabled'; cat \"$f\" ;;\n"
                                                    "+si:localuser:root) grep -qx 'SI:localuser:root' \"$f\" || echo 'SI:localuser:root' >>\"$f\" ;;\n"
                                                    "-si:localuser:root) grep -vx 'SI:localuser:root' \"$f\" >\"$f.tmp\"; mv \"$f.tmp\" \"$f\" ;;\n"
                                                    "esac\n");
        Test::setStubMode(QStringLiteral("xhost"), QStringLiteral("script:") + xhost);
        qputenv("SLB_STUB_PKEXEC", "sleep");
        qputenv("SLB_TEST_TIME_SCALE", "1"); // xhost's 5 s limit stays 5 s
        Test::resetStubLog();
        ToolSnapshot tools = testTools();
        tools.display = QStringLiteral(":77"); // an X display without a cookie file: the xhost fallback
        ToolProbe::shared()->setSnapshotForTesting(tools);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
            Test::setStubMode(QStringLiteral("xhost"), QString());
            qunsetenv("SLB_STUB_PKEXEC");
            qputenv("SLB_TEST_TIME_SCALE", "0.02");
        });
        Rig rig(45);
        rig.tools = tools;
        const QString key = rig.addElf(QStringLiteral("gui"), {{QStringLiteral("runAsRoot"), true}, {QStringLiteral("rootDisplay"), true}}, 0755);
        {
            QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
            const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, rig.items.value(key), rig.tools);
            rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, rig.items.value(key), QString()), {});
            QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const QString id = rig.launcher.launch(key);
        const Interaction warn = waitInteraction(asked, QStringLiteral("safety"), 2000);
        if (warn.valid()) { // the file belongs to the user (S05)
            rig.launcher.respond(id, QStringLiteral("run"));
        }
        QTRY_VERIFY_WITH_TIMEOUT(!Test::stubCalls(QStringLiteral("xhost")).isEmpty(), 5000); // the grant is being acquired
        rig.launcher.cancel(id);
        auto xhostArgs = [] {
            QStringList out;
            for (const Test::StubCall &c : Test::stubCalls(QStringLiteral("xhost"))) {
                out << c.argv.join(QLatin1Char(' '));
            }
            return out;
        };
        QTRY_VERIFY_WITH_TIMEOUT(xhostArgs().contains(QStringLiteral("+si:localuser:root")), 10000);
        // … and is taken back, although nothing started
        QTRY_VERIFY_WITH_TIMEOUT(xhostArgs().contains(QStringLiteral("-si:localuser:root")), 10000);
        QTRY_COMPARE_WITH_TIMEOUT(rig.xhost.holders(), 0, 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!rig.xhost.granted(), 5000);
        QFile list(state);
        QVERIFY(list.open(QIODevice::ReadOnly));
        QVERIFY(!list.readAll().contains("SI:localuser:root"));
        QCOMPARE(launched.size(), 0);
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());
    }

    void passwordlessApprovalFlow()
    {
        if (!Test::systemdBooted()) {
            QSKIP(Test::kNoSystemdSkip);
        }
        // the elevators: pkexec asks (here: does not) and sets PKEXEC_UID; sudo -n runs the
        // passwordless helper like a NOPASSWD rule would, with SUDO_UID
        const QString pkexec = Test::writeStubScript(QStringLiteral("pkexec-approves"), R"SH(#!/bin/sh
[ "$1" = "--disable-internal-agent" ] || exit 127
shift
PKEXEC_UID=$(id -u)
export PKEXEC_UID
exec "$@"
)SH");
        const QString sudo = Test::writeStubScript(QStringLiteral("sudo-nopasswd-rule"), R"SH(#!/bin/sh
[ "$1 $2" = "-n --" ] || exit 99
shift 2
SUDO_UID=$(id -u)
export SUDO_UID
exec "$@"
)SH");
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + pkexec);
        Test::setStubMode(QStringLiteral("sudo"), QStringLiteral("script:") + sudo);
        Test::setStubMode(QStringLiteral("systemd-run"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemd-run-emulator"), Test::systemdRunEmulator()));
        Test::setStubMode(QStringLiteral("systemctl"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemctl-emulator"), Test::systemctlEmulator()));
        Test::resetStubLog();
        Rig rig(31);
        const QString sudoersRoot = rig.tree.mkdir(QStringLiteral("sudoers-root"));
        rig.tree.mkdir(QStringLiteral("sudoers-root/var/lib"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(sudoersRoot));
        QDir(qEnvironmentVariable("SLB_TEST_ADOPT_DIR")).removeRecursively();
        ToolSnapshot tools = testTools();
        tools.sudoNoPasswd = QStringLiteral("available");
        ToolProbe::shared()->setSnapshotForTesting(tools);
        tools.sudoNoPasswdAllowed = true; // the widget's setting (the resolver of the rig's inputs sees it)
        rig.tools = tools;
        rig.launcher.setSudoNoPasswdAllowed(true);
        rig.store.loadConfig({}, ConfigMigration::kCurrent);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
            for (const char *tool : {"pkexec", "sudo", "systemd-run", "systemctl"}) {
                Test::setStubMode(QString::fromLatin1(tool), QString());
            }
        });
        // a script the user can change, set to "sudo without a password", approved to run as administrator
        const QString key = rig.tree.write(QStringLiteral("bin/backup"), "#!/bin/sh\necho backed-up\n", 0755);
        ItemInfo info = Test::item(key, Kind::Elf);
        info.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(key, info);
        rig.layers.insert(key, {{QStringLiteral("runMode"), QStringLiteral("detached")}, {QStringLiteral("runAsRoot"), true},
                                {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}});
        const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(key), {}, info, rig.tools);
        QSignalSpy trusted(&rig.trust, &TrustStore::rootApproved);
        rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, info, QString()), Settings::rootCommandInput(eff, info, QString()));
        QTRY_COMPARE_WITH_TIMEOUT(trusted.size(), 1, 5000);

        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const QString first = rig.launcher.launch(key);
        // the user owns the script: the usual warning (S05), answered with "run"
        const Interaction warn = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(warn.valid());
        QVERIFY(codesOf(warn.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S05")));
        QVERIFY(warn.data.value(QStringLiteral("warnings")).toList().isEmpty()); // no substitution: sudo -n is used
        rig.launcher.respond(first, QStringLiteral("run"));
        // not approved yet: the approval is offered before anything starts (the list says so)
        const Interaction a = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(a.valid());
        QCOMPARE(a.data.value(QStringLiteral("reason")).toString(), QStringLiteral("new"));
        QCOMPARE(a.data.value(QStringLiteral("key")).toString(), key);
        QCOMPARE(a.data.value(QStringLiteral("copy")).toBool(), true);
        QCOMPARE(a.data.value(QStringLiteral("copySource")).toString(), key);
        const QString copy = a.data.value(QStringLiteral("copyPath")).toString();
        QVERIFY2(copy.startsWith(qEnvironmentVariable("SLB_TEST_ADOPT_DIR") + QLatin1Char('/') + rig.tools.unitUser + QStringLiteral("/backup-")), qPrintable(copy));
        QCOMPARE(a.data.value(QStringLiteral("method")).toString(), QStringLiteral("pkexec"));
        QCOMPARE(a.data.value(QStringLiteral("blocker")).toString(), QString());
        QCOMPARE(a.data.value(QStringLiteral("error")).toString(), QString());
        QCOMPARE(a.data.value(QStringLiteral("program")).toString(), key);
        // what the approval will hold: the copy's folder (the folder of the file that runs), the
        // variables as the program gets them, no limits
        QCOMPARE(a.data.value(QStringLiteral("folder")).toString(), QFileInfo(copy).absolutePath());
        QVERIFY(a.data.contains(QStringLiteral("environment")));
        QVERIFY(a.data.value(QStringLiteral("userVariables")).toStringList().isEmpty());
        QVERIFY(a.data.value(QStringLiteral("limits")).toStringList().isEmpty());
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty()); // nothing asked yet

        // one password: the protected copy and the approval, then the same start again, now with
        // the copy (the test's copy belongs to the test user, so the repeated start stops at the
        // security check, S41, which a root-owned copy passes)
        rig.launcher.respond(a.id, QStringLiteral("approve"));
        const Interaction repeated = waitInteraction(asked, QStringLiteral("safety"), 15000);
        QVERIFY(repeated.valid());
        QCOMPARE(repeated.data.value(QStringLiteral("key")).toString(), key);
        QVERIFY(codesOf(repeated.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S41")));
        for (const QVariant &f : repeated.data.value(QStringLiteral("findings")).toList()) {
            if (f.toMap().value(QStringLiteral("code")).toString() == QLatin1String("S41")) {
                QCOMPARE(f.toMap().value(QStringLiteral("args")).toStringList().value(0), copy); // the copy is what starts now
            }
        }
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        const QStringList pk = Test::stubCalls(QStringLiteral("pkexec")).first().argv;
        QCOMPARE(pk.at(pk.indexOf(QStringLiteral("--approve")) + 1), key);
        QCOMPARE(pk.at(pk.indexOf(QStringLiteral("--adopt")) + 1), key);
        // never approved before: the content as it was when "approve" was answered, which is all
        // the helper copies
        {
            QFile original(key);
            QVERIFY(original.open(QIODevice::ReadOnly));
            QCOMPARE(pk.at(pk.indexOf(QStringLiteral("--sha256")) + 1),
                     QString::fromLatin1(QCryptographicHash::hash(original.readAll(), QCryptographicHash::Sha256).toHex()));
        }
        QCOMPARE(pk.last(), copy);
        QCOMPARE(rig.store.overrideObject(key).value(QStringLiteral("adopted")).toObject().value(QStringLiteral("path")).toString(), copy);
        QCOMPARE(rig.trust.rootEntries().value(key).toObject().value(QStringLiteral("path")).toString(), copy);
        QVERIFY(QFileInfo::exists(copy));
        QFile list(sudoersRoot + QStringLiteral("/var/lib/superlaunchbox/sudo-approved-") + QString::number(::getuid()));
        QVERIFY(list.open(QIODevice::ReadOnly));
        QCOMPARE(list.readAll().count("\nentry "), 1);
        {
            // the widget's own reading of the list (checked before every passwordless start) gives
            // what the helper recorded for this script, its shebang interpreter and content included
            const std::vector<slbsudoers::Approval> recorded =
                slbsudoers::readApprovals((sudoersRoot + QStringLiteral("/var/lib/superlaunchbox")).toStdString(), unsigned(::getuid()), unsigned(::getuid()));
            QCOMPARE(recorded.size(), std::size_t(1));
            const slbsudoers::Approval &r = recorded.front();
            QCOMPARE(QString::fromStdString(r.file), QFileInfo(copy).canonicalFilePath());
            QVERIFY(!r.runners.empty());
            RootItemSpec spec;
            for (const std::string &w : r.argv) {
                spec.argv << QString::fromStdString(w);
            }
            spec.itemArgIndex = r.itemArgIndex;
            spec.cwd = QString::fromStdString(r.cwd);
            for (const std::string &e : r.env) {
                spec.env << QString::fromStdString(e);
            }
            spec.display.enabled = r.gui;
            using State = SudoersSetup::PasswordlessCheck::State;
            QCOMPARE(int(SudoersSetup::checkPasswordless(spec, r.terminal, 1 << 20).state), int(State::Approved));
            spec.argv << QStringLiteral("--more");
            QCOMPARE(int(SudoersSetup::checkPasswordless(spec, r.terminal, 1 << 20).state), int(State::Changed));
        }

        // an item that needs no copy (a system program, already protected): approve once, it
        // starts at once, and the next start asks for nothing
        const QString prog = QStringLiteral("/usr/bin/true");
        if (!QFileInfo(prog).isExecutable() || QFileInfo(prog).ownerId() != 0) {
            QSKIP("no root-owned /usr/bin/true for the second half");
        }
        ItemInfo progInfo = Test::item(prog, Kind::Elf);
        progInfo.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(prog, progInfo);
        rig.layers.insert(prog, rig.layers.value(key));
        const EffectiveSettings progEff = Settings::resolve(rig.global, {}, rig.layers.value(prog), {}, progInfo, rig.tools);
        rig.trust.approveRoot(prog, prog, Settings::rootCommandDigest(progEff, progInfo, QString()), Settings::rootCommandInput(progEff, progInfo, QString()));
        QTRY_COMPARE_WITH_TIMEOUT(trusted.size(), 2, 5000);
        Test::resetStubLog();
        auto startAnswering = [&](const QString &k) {
            rig.launcher.launch(k);
            const Interaction w = waitInteraction(asked, QStringLiteral("safety"), 300); // none expected for a system program
            if (w.valid()) {
                rig.launcher.respond(w.id, QStringLiteral("run"));
            }
        };
        startAnswering(prog);
        const Interaction b = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(b.valid());
        QCOMPARE(b.data.value(QStringLiteral("copy")).toBool(), false);
        const int before = launched.size();
        rig.launcher.respond(b.id, QStringLiteral("approve"));
        QTRY_VERIFY_WITH_TIMEOUT(launched.size() > before, 15000); // the repeated start, no question
        QVERIFY(!waitInteraction(asked, QStringLiteral("approveNoPasswd"), 500).valid());
        const QStringList pk2 = Test::stubCalls(QStringLiteral("pkexec")).first().argv;
        QVERIFY(!pk2.contains(QStringLiteral("--adopt")));
        const auto rec = rig.runs.record(launched.last().at(2).toStringList().first());
        QVERIFY(rec.has_value());
        QCOMPARE(rec->method, QStringLiteral("sudo-nopasswd"));
        QCOMPARE(rec->itemKey, prog);
        Test::resetStubLog();
        const int again = launched.size();
        startAnswering(prog);
        QTRY_VERIFY_WITH_TIMEOUT(launched.size() > again, 15000);
        QVERIFY(!waitInteraction(asked, QStringLiteral("approveNoPasswd"), 500).valid());
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());
    }

    void passwordlessFirstStartAsksOnce()
    {
        // An item set to "sudo without a password" (mode "Only programs I approve") that
        // was never approved to run as administrator: ONE dialog (`approveNoPasswd` with
        // rootApproval) instead of the root approval followed by the passwordless approval; one
        // password; the root approval is recorded in the same step; the same request goes on.
        if (!Test::systemdBooted()) {
            QSKIP(Test::kNoSystemdSkip);
        }
        const QString pkexec = Test::writeStubScript(QStringLiteral("pkexec-approves"), R"SH(#!/bin/sh
[ "$1" = "--disable-internal-agent" ] || exit 127
shift
PKEXEC_UID=$(id -u)
export PKEXEC_UID
exec "$@"
)SH");
        const QString sudo = Test::writeStubScript(QStringLiteral("sudo-nopasswd-rule"), R"SH(#!/bin/sh
[ "$1 $2" = "-n --" ] || exit 99
shift 2
SUDO_UID=$(id -u)
export SUDO_UID
exec "$@"
)SH");
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + pkexec);
        Test::setStubMode(QStringLiteral("sudo"), QStringLiteral("script:") + sudo);
        Test::setStubMode(QStringLiteral("systemd-run"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemd-run-emulator"), Test::systemdRunEmulator()));
        Test::setStubMode(QStringLiteral("systemctl"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemctl-emulator"), Test::systemctlEmulator()));
        Test::resetStubLog();
        Rig rig(32);
        const QString sudoersRoot = rig.tree.mkdir(QStringLiteral("sudoers-root"));
        rig.tree.mkdir(QStringLiteral("sudoers-root/var/lib"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(sudoersRoot));
        QDir(qEnvironmentVariable("SLB_TEST_ADOPT_DIR")).removeRecursively();
        ToolSnapshot tools = testTools();
        tools.sudoNoPasswd = QStringLiteral("available");
        ToolProbe::shared()->setSnapshotForTesting(tools);
        tools.sudoNoPasswdAllowed = true;
        rig.tools = tools;
        rig.launcher.setSudoNoPasswdAllowed(true);
        rig.store.loadConfig({}, ConfigMigration::kCurrent);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
            for (const char *tool : {"pkexec", "sudo", "systemd-run", "systemctl"}) {
                Test::setStubMode(QString::fromLatin1(tool), QString());
            }
        });
        const QJsonObject noPasswd{{QStringLiteral("runMode"), QStringLiteral("detached")}, {QStringLiteral("runAsRoot"), true},
                                   {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}};
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy trusted(&rig.trust, &TrustStore::rootApproved);
        auto typesAsked = [&asked]() {
            QStringList types;
            for (const QList<QVariant> &args : std::as_const(asked)) {
                types << args.at(1).toString();
            }
            return types;
        };

        // 1. A script the user can change, never approved: one dialog, with the protected copy
        const QString key = rig.tree.write(QStringLiteral("bin/backup"), "#!/bin/sh\necho backed-up\n", 0755);
        ItemInfo info = Test::item(key, Kind::Elf);
        info.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(key, info);
        rig.layers.insert(key, noPasswd);
        const QString first = rig.launcher.launch(key);
        const Interaction a = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(a.valid());
        QCOMPARE(a.id, first); // the launch's own request, not a second one
        QVERIFY2(!typesAsked().contains(QStringLiteral("safety")), qPrintable(typesAsked().join(u',')));
        QCOMPARE(a.data.value(QStringLiteral("rootApproval")).toBool(), true);
        QCOMPARE(a.data.value(QStringLiteral("reason")).toString(), QStringLiteral("new"));
        QCOMPARE(a.data.value(QStringLiteral("copy")).toBool(), true);
        QCOMPARE(a.data.value(QStringLiteral("copySource")).toString(), key);
        const QString copy = a.data.value(QStringLiteral("copyPath")).toString();
        QVERIFY2(copy.startsWith(qEnvironmentVariable("SLB_TEST_ADOPT_DIR") + QLatin1Char('/')), qPrintable(copy));
        QCOMPARE(a.data.value(QStringLiteral("blocker")).toString(), QString());
        QCOMPARE(a.data.value(QStringLiteral("method")).toString(), QStringLiteral("pkexec"));
        QCOMPARE(a.data.value(QStringLiteral("folder")).toString(), QFileInfo(copy).absolutePath());
        // the root check's findings, without "not approved yet" (this is the approval) and without
        // "belongs to you" (the protected copy is what runs)
        const QStringList codes = codesOf(a.data.value(QStringLiteral("findings")).toList());
        QVERIFY2(!codes.contains(QStringLiteral("S14")), qPrintable(codes.join(u',')));
        QVERIFY2(!codes.contains(QStringLiteral("S05")), qPrintable(codes.join(u',')));
        QVERIFY(a.data.contains(QStringLiteral("warnings")));
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty()); // nothing asked yet
        QCOMPARE(rig.launcher.pending().size(), 1);
        // "run" is no answer here
        rig.launcher.respond(first, QStringLiteral("run"));
        QTest::qWait(100);
        QCOMPARE(launched.size(), 0);
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());

        // one password: the copy, the passwordless approval and the root approval of the copy; the
        // same request goes on with the copy (here the test user's, so the security check stops at
        // S41, which a root-owned copy passes) — never a second approval dialog
        rig.launcher.respond(first, QStringLiteral("approve"));
        const Interaction repeated = waitInteraction(asked, QStringLiteral("safety"), 15000);
        QVERIFY(repeated.valid());
        QCOMPARE(repeated.id, first);
        QVERIFY(codesOf(repeated.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S41")));
        QVERIFY(!waitInteraction(asked, QStringLiteral("approveNoPasswd"), 300).valid());
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        const QStringList pk = Test::stubCalls(QStringLiteral("pkexec")).first().argv;
        QCOMPARE(pk.at(pk.indexOf(QStringLiteral("--approve")) + 1), key);
        QCOMPARE(pk.at(pk.indexOf(QStringLiteral("--adopt")) + 1), key);
        QCOMPARE(rig.trust.rootEntries().value(key).toObject().value(QStringLiteral("path")).toString(), copy);
        QCOMPARE(rig.store.overrideObject(key).value(QStringLiteral("adopted")).toObject().value(QStringLiteral("path")).toString(), copy);
        rig.launcher.cancel(repeated.id);
        QTRY_COMPARE(rig.launcher.pending().size(), 0);

        const QString prog = QStringLiteral("/usr/bin/true");
        if (!QFileInfo(prog).isExecutable() || QFileInfo(prog).ownerId() != 0) {
            QSKIP("no root-owned /usr/bin/true for the rest");
        }
        ItemInfo progInfo = Test::item(prog, Kind::Elf);
        progInfo.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(prog, progInfo);

        // 2. A blocked approval says so at once, before anything is approved: a working folder
        // that programs running as the user can change
        QJsonObject blockedLayer = noPasswd;
        blockedLayer.insert(QStringLiteral("workingDir"), rig.tree.mkdir(QStringLiteral("userfolder")));
        rig.layers.insert(prog, blockedLayer);
        asked.clear();
        Test::resetStubLog();
        const QString blockedId = rig.launcher.launch(prog);
        const Interaction blocked = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(blocked.valid());
        QCOMPARE(blocked.id, blockedId);
        QVERIFY(!typesAsked().contains(QStringLiteral("safety")));
        QVERIFY(blocked.data.value(QStringLiteral("blocker")).toString().contains(QStringLiteral("working folder")));
        rig.launcher.respond(blockedId, QStringLiteral("approve")); // not offered: ignored
        QTest::qWait(200);
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());
        QVERIFY(!rig.trust.rootPin(prog).has_value());
        rig.launcher.cancel(blockedId);
        QTRY_COMPARE(rig.launcher.pending().size(), 0);

        // 3. The password dialog closed: nothing is approved, the request ends quietly
        rig.layers.insert(prog, noPasswd);
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("exit:126"));
        asked.clear();
        Test::resetStubLog();
        const QString closedId = rig.launcher.launch(prog);
        const Interaction closed = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(closed.valid());
        QCOMPARE(closed.data.value(QStringLiteral("copy")).toBool(), false);
        QSignalSpy closedSpy(&rig.launcher, &Launcher::interactionClosed);
        rig.launcher.respond(closedId, QStringLiteral("approve"));
        QTRY_COMPARE_WITH_TIMEOUT(Test::stubCalls(QStringLiteral("pkexec")).size(), 1, 15000);
        QVERIFY(!waitInteraction(asked, QStringLiteral("approveNoPasswd"), 1000).valid());
        QCOMPARE(rig.launcher.pending().size(), 0);
        // the request is gone: launching again starts a new one instead of reopening it
        QVERIFY(rig.launcher.launch(prog) != closedId);
        const Interaction reopened = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(reopened.valid());
        rig.launcher.cancel(reopened.id);
        QVERIFY(!rig.trust.rootPin(prog).has_value());
        QCOMPARE(launched.size(), 0);

        // 4. A system program, no copy: approve once, it starts at once and the root approval is
        // recorded with it; the next start asks nothing
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + pkexec);
        asked.clear();
        Test::resetStubLog();
        const int trustedBefore = trusted.size();
        const QString progId = rig.launcher.launch(prog);
        const Interaction b = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(b.valid());
        QCOMPARE(b.id, progId);
        QCOMPARE(b.data.value(QStringLiteral("rootApproval")).toBool(), true);
        QCOMPARE(b.data.value(QStringLiteral("copy")).toBool(), false);
        QCOMPARE(b.data.value(QStringLiteral("folder")).toString(), QFileInfo(prog).absolutePath()); // the folder of the file that runs
        rig.launcher.respond(progId, QStringLiteral("approve"));
        QTRY_VERIFY_WITH_TIMEOUT(!launched.isEmpty(), 15000);
        QCOMPARE(launched.last().at(0).toString(), progId);
        QVERIFY2(typesAsked().isEmpty(), qPrintable(typesAsked().join(u','))); // the one dialog only: no confirm, no second approval
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        QVERIFY(!Test::stubCalls(QStringLiteral("pkexec")).first().argv.contains(QStringLiteral("--adopt")));
        QVERIFY(trusted.size() > trustedBefore);
        QVERIFY(rig.trust.rootPin(prog).has_value());
        QCOMPARE(rig.trust.rootEntries().value(prog).toObject().value(QStringLiteral("path")).toString(), prog);
        const auto rec = rig.runs.record(launched.last().at(2).toStringList().first());
        QVERIFY(rec.has_value());
        QCOMPARE(rec->method, QStringLiteral("sudo-nopasswd"));
        asked.clear();
        Test::resetStubLog();
        const int again = launched.size();
        rig.launcher.launch(prog);
        QTRY_VERIFY_WITH_TIMEOUT(launched.size() > again, 15000);
        QVERIFY(asked.isEmpty());
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());

        // 5. "Any program": nothing to approve for passwordless sudo, so only the root approval asks
        const QString stateDir = sudoersRoot + QStringLiteral("/var/lib/superlaunchbox");
        QVERIFY(QFileInfo(stateDir).isDir());
        QVERIFY(writeFileAtomic(stateDir + QStringLiteral("/sudo-mode-") + QString::number(::getuid()), "any\n", 0644));
        const QString other = QStringLiteral("/usr/bin/false");
        if (!QFileInfo(other).isExecutable() || QFileInfo(other).ownerId() != 0) {
            QSKIP("no root-owned /usr/bin/false for the last part");
        }
        ItemInfo otherInfo = Test::item(other, Kind::Elf);
        otherInfo.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(other, otherInfo);
        rig.layers.insert(other, noPasswd);
        asked.clear();
        const QString anyId = rig.launcher.launch(other);
        const Interaction root = waitInteraction(asked, QStringLiteral("safety"), 15000);
        QVERIFY(root.valid());
        QCOMPARE(root.data.value(QStringLiteral("variant")).toString(), QStringLiteral("rootApproval"));
        QVERIFY(!typesAsked().contains(QStringLiteral("approveNoPasswd")));
        rig.launcher.cancel(anyId);
    }

    void passwordlessFirstStartRetriesAndArguments()
    {
        // The edges of the one dialog at the first start: a failed approval reopens the dialog
        // with the error; when only the root approval failed, "Try Again" records just that (no
        // second password); with "ask for arguments" the arguments come first and are what is
        // approved (no S45 at the start, no second dialog); a blocked item says so before the
        // arguments are asked for.
        if (!Test::systemdBooted()) {
            QSKIP(Test::kNoSystemdSkip);
        }
        const QString pkexec = Test::writeStubScript(QStringLiteral("pkexec-approves"), R"SH(#!/bin/sh
[ "$1" = "--disable-internal-agent" ] || exit 127
shift
PKEXEC_UID=$(id -u)
export PKEXEC_UID
exec "$@"
)SH");
        const QString sudo = Test::writeStubScript(QStringLiteral("sudo-nopasswd-rule"), R"SH(#!/bin/sh
[ "$1 $2" = "-n --" ] || exit 99
shift 2
SUDO_UID=$(id -u)
export SUDO_UID
exec "$@"
)SH");
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + pkexec);
        Test::setStubMode(QStringLiteral("sudo"), QStringLiteral("script:") + sudo);
        Test::setStubMode(QStringLiteral("systemd-run"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemd-run-emulator"), Test::systemdRunEmulator()));
        Test::setStubMode(QStringLiteral("systemctl"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemctl-emulator"), Test::systemctlEmulator()));
        Test::resetStubLog();
        Rig rig(33);
        const QString sudoersRoot = rig.tree.mkdir(QStringLiteral("sudoers-root"));
        rig.tree.mkdir(QStringLiteral("sudoers-root/var/lib"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(sudoersRoot));
        ToolSnapshot tools = testTools();
        tools.sudoNoPasswd = QStringLiteral("available");
        ToolProbe::shared()->setSnapshotForTesting(tools);
        tools.sudoNoPasswdAllowed = true;
        rig.tools = tools;
        rig.launcher.setSudoNoPasswdAllowed(true);
        rig.store.loadConfig({}, ConfigMigration::kCurrent);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
            for (const char *tool : {"pkexec", "sudo", "systemd-run", "systemctl"}) {
                Test::setStubMode(QString::fromLatin1(tool), QString());
            }
        });
        const QString prog = QStringLiteral("/usr/bin/true");
        const QString echo = QStringLiteral("/usr/bin/echo");
        for (const QString &p : {prog, echo}) {
            if (!QFileInfo(p).isExecutable() || QFileInfo(p).ownerId() != 0) {
                QSKIP("needs root-owned /usr/bin/true and /usr/bin/echo");
            }
        }
        const QJsonObject noPasswd{{QStringLiteral("runMode"), QStringLiteral("detached")}, {QStringLiteral("runAsRoot"), true},
                                   {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}};
        for (const QString &p : {prog, echo}) {
            ItemInfo info = Test::item(p, Kind::Elf);
            info.hints.defaultMode = QStringLiteral("detached");
            rig.items.insert(p, info);
            rig.layers.insert(p, noPasswd);
        }
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        auto typesAsked = [&asked]() {
            QStringList types;
            for (const QList<QVariant> &args : std::as_const(asked)) {
                types << args.at(1).toString();
            }
            return types;
        };

        // 1. The approval session fails (the password was refused): the same dialog again, with
        // the error, and nothing recorded
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("exit:127"));
        const QString id = rig.launcher.launch(prog);
        const Interaction a = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(a.valid());
        QCOMPARE(a.data.value(QStringLiteral("error")).toString(), QString());
        rig.launcher.respond(id, QStringLiteral("approve"));
        const Interaction failed = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(failed.valid());
        QCOMPARE(failed.id, id);
        QCOMPARE(failed.data.value(QStringLiteral("rootApproval")).toBool(), true);
        QVERIFY(!failed.data.value(QStringLiteral("error")).toString().isEmpty());
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        QVERIFY(!rig.trust.rootPin(prog).has_value());
        QVERIFY(SudoersSetup::passwordlessApprovalNeeded(prog));

        // 2. Try Again: the passwordless approval is recorded, the root approval fails (a file
        // that cannot be read): the dialog again, with that error
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + pkexec);
        Test::resetStubLog();
        rig.trust.failNextRootApprovalForTesting(QStringLiteral("cannot open /usr/bin/true: test"));
        rig.launcher.respond(id, QStringLiteral("approve"));
        const Interaction rootFailed = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(rootFailed.valid());
        QCOMPARE(rootFailed.id, id);
        QCOMPARE(rootFailed.data.value(QStringLiteral("error")).toString(), QStringLiteral("cannot open /usr/bin/true: test"));
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        QVERIFY(!SudoersSetup::passwordlessApprovalNeeded(prog));
        QVERIFY(!rig.trust.rootPin(prog).has_value());
        QCOMPARE(launched.size(), 0);
        // … and its Try Again records only the root approval: no second password, then it starts
        rig.launcher.respond(id, QStringLiteral("approve"));
        QTRY_VERIFY_WITH_TIMEOUT(!launched.isEmpty(), 15000);
        QCOMPARE(launched.last().at(0).toString(), id);
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        QVERIFY(rig.trust.rootPin(prog).has_value());
        QVERIFY2(typesAsked().isEmpty(), qPrintable(typesAsked().join(u',')));

        // 3. "Ask for arguments": the arguments first, then the one dialog; the approval records
        // the start with them, so it starts at once (no S45, no second dialog)
        QJsonObject withArgs = noPasswd;
        withArgs.insert(QStringLiteral("promptArgs"), true);
        rig.layers.insert(echo, withArgs);
        asked.clear();
        Test::resetStubLog();
        const int before = launched.size();
        const QString argsId = rig.launcher.launch(echo);
        const Interaction args = waitInteraction(asked, QStringLiteral("args"), 15000);
        QVERIFY(args.valid());
        QVERIFY(!typesAsked().contains(QStringLiteral("approveNoPasswd")));
        rig.launcher.respond(argsId, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("hello 'big world'")}});
        const Interaction merged = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(merged.valid());
        QCOMPARE(merged.id, argsId);
        QVERIFY2(merged.data.value(QStringLiteral("commandLine")).toString().contains(QStringLiteral("hello 'big world'")),
                 qPrintable(merged.data.value(QStringLiteral("commandLine")).toString()));
        rig.launcher.respond(argsId, QStringLiteral("approve"));
        QTRY_VERIFY_WITH_TIMEOUT(launched.size() > before, 15000);
        QCOMPARE(launched.last().at(0).toString(), argsId);
        QVERIFY2(typesAsked().isEmpty(), qPrintable(typesAsked().join(u','))); // no second dialog, no S45 refusal
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        const QStringList pk = Test::stubCalls(QStringLiteral("pkexec")).first().argv;
        QVERIFY(pk.mid(pk.size() - 3) == (QStringList{echo, QStringLiteral("hello"), QStringLiteral("big world")}));
        const auto rec = rig.runs.record(launched.last().at(2).toStringList().first());
        QVERIFY(rec.has_value());
        QCOMPARE(rec->method, QStringLiteral("sudo-nopasswd"));

        // 4. Blocked: said at once, before any arguments are typed
        QJsonObject blockedLayer = withArgs;
        blockedLayer.insert(QStringLiteral("workingDir"), rig.tree.mkdir(QStringLiteral("userfolder")));
        const QString blockedKey = QStringLiteral("/usr/bin/false");
        if (!QFileInfo(blockedKey).isExecutable() || QFileInfo(blockedKey).ownerId() != 0) {
            QSKIP("needs a root-owned /usr/bin/false for the last part");
        }
        ItemInfo blockedInfo = Test::item(blockedKey, Kind::Elf);
        blockedInfo.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(blockedKey, blockedInfo);
        rig.layers.insert(blockedKey, blockedLayer);
        asked.clear();
        const QString blockedId = rig.launcher.launch(blockedKey);
        const Interaction blocked = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(blocked.valid());
        QCOMPARE(blocked.id, blockedId);
        QVERIFY(blocked.data.value(QStringLiteral("blocker")).toString().contains(QStringLiteral("working folder")));
        QVERIFY2(!typesAsked().contains(QStringLiteral("args")), qPrintable(typesAsked().join(u',')));
        rig.launcher.cancel(blockedId);
        QTRY_COMPARE(rig.launcher.pending().size(), 0);
    }

    void passwordlessAsksBeforeStarting()
    {
        // An item already approved to run as administrator, set to "sudo without a password", mode
        // "Only programs I approve". The Launcher reads the list of approved programs before it
        // starts anything: not approved → the approval first, on the launch's own request, nothing
        // started, no notification; approved → it starts without a dialog; changed → the approval
        // again ("changed"); a list the user cannot read → the start goes ahead and the helper's
        // refusal opens the approval, still without a notification.
        if (!Test::systemdBooted()) {
            QSKIP(Test::kNoSystemdSkip);
        }
        const QString pkexec = Test::writeStubScript(QStringLiteral("pkexec-approves"), R"SH(#!/bin/sh
[ "$1" = "--disable-internal-agent" ] || exit 127
shift
PKEXEC_UID=$(id -u)
export PKEXEC_UID
exec "$@"
)SH");
        const QString sudo = Test::writeStubScript(QStringLiteral("sudo-nopasswd-rule"), R"SH(#!/bin/sh
[ "$1 $2" = "-n --" ] || exit 99
shift 2
SUDO_UID=$(id -u)
export SUDO_UID
exec "$@"
)SH");
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + pkexec);
        Test::setStubMode(QStringLiteral("sudo"), QStringLiteral("script:") + sudo);
        Test::setStubMode(QStringLiteral("systemd-run"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemd-run-emulator"), Test::systemdRunEmulator()));
        Test::setStubMode(QStringLiteral("systemctl"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemctl-emulator"), Test::systemctlEmulator()));
        Test::resetStubLog();
        Rig rig(34);
        const QString sudoersRoot = rig.tree.mkdir(QStringLiteral("sudoers-root"));
        rig.tree.mkdir(QStringLiteral("sudoers-root/var/lib"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(sudoersRoot));
        ToolSnapshot tools = testTools();
        tools.sudoNoPasswd = QStringLiteral("available");
        ToolProbe::shared()->setSnapshotForTesting(tools);
        tools.sudoNoPasswdAllowed = true;
        rig.tools = tools;
        rig.launcher.setSudoNoPasswdAllowed(true);
        rig.store.loadConfig({}, ConfigMigration::kCurrent);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
            for (const char *tool : {"pkexec", "sudo", "systemd-run", "systemctl"}) {
                Test::setStubMode(QString::fromLatin1(tool), QString());
            }
        });
        const QString prog = QStringLiteral("/usr/bin/true");
        if (!QFileInfo(prog).isExecutable() || QFileInfo(prog).ownerId() != 0) {
            QSKIP("needs a root-owned /usr/bin/true");
        }
        ItemInfo info = Test::item(prog, Kind::Elf);
        info.hints.defaultMode = QStringLiteral("detached");
        rig.items.insert(prog, info);
        rig.layers.insert(prog, {{QStringLiteral("runMode"), QStringLiteral("detached")}, {QStringLiteral("runAsRoot"), true},
                                 {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}});
        // approved to run as administrator already: only the passwordless approval is missing
        const EffectiveSettings eff = Settings::resolve(rig.global, {}, rig.layers.value(prog), {}, info, rig.tools);
        QSignalSpy trusted(&rig.trust, &TrustStore::rootApproved);
        rig.trust.approveRoot(prog, prog, Settings::rootCommandDigest(eff, info, QString()), Settings::rootCommandInput(eff, info, QString()));
        QTRY_COMPARE_WITH_TIMEOUT(trusted.size(), 1, 5000);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        auto typesAsked = [&asked]() {
            QStringList types;
            for (const QList<QVariant> &args : std::as_const(asked)) {
                types << args.at(1).toString();
            }
            return types;
        };
        auto safetyNotices = [&rig]() {
            QStringList out;
            for (const QString &n : rig.notifier.sentForTesting()) {
                if (n.startsWith(QLatin1String("safetyWarning"))) {
                    out << n;
                }
            }
            return out;
        };

        // 1. Not approved: the approval first, on the launch's own request; nothing started
        const QString first = rig.launcher.launch(prog);
        const Interaction a = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(a.valid());
        QCOMPARE(a.id, first);
        QVERIFY2(!typesAsked().contains(QStringLiteral("safety")), qPrintable(typesAsked().join(u',')));
        QCOMPARE(a.data.value(QStringLiteral("reason")).toString(), QStringLiteral("new"));
        QVERIFY(!a.data.value(QStringLiteral("rootApproval")).toBool()); // the root approval is there
        QCOMPARE(a.data.value(QStringLiteral("blocker")).toString(), QString());
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());
        QCOMPARE(rig.runs.model()->rowCount(), 0); // no start, so no refusal anywhere
        // "Cancel": nothing started, nothing said
        rig.launcher.respond(first, QStringLiteral("cancel"));
        QTRY_COMPARE(rig.launcher.pending().size(), 0);
        QTest::qWait(200);
        QCOMPARE(rig.runs.model()->rowCount(), 0);
        QCOMPARE(launched.size(), 0);
        QCOMPARE(failed.size(), 0);
        QVERIFY2(safetyNotices().isEmpty(), qPrintable(safetyNotices().join(u'|')));

        // 2. "Approve and Run": one password, then the same request starts, without a second
        // dialog and without a confirmation
        asked.clear();
        const QString second = rig.launcher.launch(prog);
        const Interaction b = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(b.valid());
        QCOMPARE(b.id, second);
        rig.launcher.respond(second, QStringLiteral("approve"));
        QTRY_VERIFY_WITH_TIMEOUT(!launched.isEmpty(), 15000);
        QCOMPARE(launched.last().at(0).toString(), second);
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        QCOMPARE(rig.runs.model()->rowCount(), 1); // the start itself
        QVERIFY(!waitInteraction(asked, QStringLiteral("approveNoPasswd"), 1000).valid()); // the helper agreed
        QVERIFY2(!typesAsked().contains(QStringLiteral("confirm")), qPrintable(typesAsked().join(u',')));
        const auto rec = rig.runs.record(launched.last().at(2).toStringList().first());
        QVERIFY(rec.has_value());
        QCOMPARE(rec->method, QStringLiteral("sudo-nopasswd"));
        QTRY_VERIFY_WITH_TIMEOUT(rig.runs.run(rec->runId).value(QStringLiteral("state")).toString() == QLatin1String("finished"), 15000);
        QCOMPARE(rig.runs.run(rec->runId).value(QStringLiteral("outcome")).toString(), QStringLiteral("success"));
        QVERIFY(safetyNotices().isEmpty());

        // 3. Approved: it starts at once, no dialog, no password
        asked.clear();
        Test::resetStubLog();
        const int before = launched.size();
        rig.launcher.launch(prog);
        QTRY_VERIFY_WITH_TIMEOUT(launched.size() > before, 15000);
        QVERIFY2(asked.isEmpty(), qPrintable(typesAsked().join(u',')));
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());

        // 4. Changed since (other arguments): the approval again, "changed", before anything starts
        Test::resetStubLog();
        const int startedBefore = launched.size();
        const QVariantMap withArgs{{QStringLiteral("args"), QStringList{QStringLiteral("--other")}}};
        const QString changedId = rig.launcher.launch(prog, withArgs);
        const Interaction c = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(c.valid());
        QCOMPARE(c.id, changedId);
        QCOMPARE(c.data.value(QStringLiteral("reason")).toString(), QStringLiteral("changed"));
        QVERIFY(!c.data.value(QStringLiteral("changed")).toString().isEmpty());
        QVERIFY(c.data.value(QStringLiteral("commandLine")).toString().contains(QStringLiteral("--other")));
        QTest::qWait(200);
        QCOMPARE(launched.size(), startedBefore); // nothing started
        rig.launcher.cancel(changedId);
        QTRY_COMPARE(rig.launcher.pending().size(), 0);

        // 5. A list this user cannot read: the start goes ahead as before; the helper (here the
        // test user, who cannot read it either) refuses, and the refusal opens the approval —
        // the one message, without a notification
        const QString list = sudoersRoot + QStringLiteral("/var/lib/superlaunchbox/sudo-approved-") + QString::number(::getuid());
        QVERIFY(QFileInfo::exists(list));
        if (::getuid() == 0) {
            QSKIP("root reads every file");
        }
        QVERIFY(QFile::setPermissions(list, QFileDevice::WriteOwner));
        auto readable = qScopeGuard([list] {
            QFile::setPermissions(list, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup);
        });
        asked.clear();
        Test::resetStubLog();
        const QString unreadableId = rig.launcher.launch(prog);
        const Interaction d = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(d.valid());
        QVERIFY(d.id != unreadableId); // opened by the refusal, after the start
        QTRY_VERIFY(std::any_of(launched.cbegin(), launched.cend(), [&unreadableId](const QList<QVariant> &l) {
            return l.at(0).toString() == unreadableId;
        }));
        QCOMPARE(d.data.value(QStringLiteral("reason")).toString(), QStringLiteral("new"));
        QTest::qWait(300);
        QVERIFY2(safetyNotices().isEmpty(), qPrintable(safetyNotices().join(u'|')));
        rig.launcher.cancel(d.id);
    }

    void passwordlessTerminalScript()
    {
        // A shell script that runs in a terminal, set to "sudo without a password", mode "Only
        // programs I approve". Not approved: the approval opens before anything starts, so no
        // terminal unit is started. Approved: the item as the Launcher itself builds it (terminal
        // flag, shebang interpreter, the protected copy's path) matches what the helper recorded,
        // so it starts without a dialog every time.
        if (!Test::systemdBooted()) {
            QSKIP(Test::kNoSystemdSkip);
        }
        const QString pkexec = Test::writeStubScript(QStringLiteral("pkexec-approves"), R"SH(#!/bin/sh
[ "$1" = "--disable-internal-agent" ] || exit 127
shift
PKEXEC_UID=$(id -u)
export PKEXEC_UID
exec "$@"
)SH");
        const QString sudo = Test::writeStubScript(QStringLiteral("sudo-nopasswd-rule"), R"SH(#!/bin/sh
[ "$1 $2" = "-n --" ] || exit 99
shift 2
SUDO_UID=$(id -u)
export SUDO_UID
exec "$@"
)SH");
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + pkexec);
        Test::setStubMode(QStringLiteral("sudo"), QStringLiteral("script:") + sudo);
        Test::setStubMode(QStringLiteral("systemd-run"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemd-run-emulator"), Test::systemdRunEmulator()));
        Test::setStubMode(QStringLiteral("systemctl"), QStringLiteral("script:") + Test::writeStubScript(QStringLiteral("systemctl-emulator"), Test::systemctlEmulator()));
        Test::resetStubLog();
        Rig rig(35);
        const QString sudoersRoot = rig.tree.mkdir(QStringLiteral("sudoers-root"));
        rig.tree.mkdir(QStringLiteral("sudoers-root/var/lib"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(sudoersRoot));
        QDir(qEnvironmentVariable("SLB_TEST_ADOPT_DIR")).removeRecursively();
        ToolSnapshot tools = testTools();
        tools.sudoNoPasswd = QStringLiteral("available");
        ToolProbe::shared()->setSnapshotForTesting(tools);
        tools.sudoNoPasswdAllowed = true;
        rig.tools = tools;
        rig.launcher.setSudoNoPasswdAllowed(true);
        rig.store.loadConfig({}, ConfigMigration::kCurrent);
        auto restore = qScopeGuard([] {
            ToolProbe::shared()->setSnapshotForTesting(testTools());
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
            for (const char *tool : {"pkexec", "sudo", "systemd-run", "systemctl"}) {
                Test::setStubMode(QString::fromLatin1(tool), QString());
            }
        });
        using State = SudoersSetup::PasswordlessCheck::State;
        const QJsonObject inTerminal{{QStringLiteral("runMode"), QStringLiteral("terminal")}, {QStringLiteral("runAsRoot"), true},
                                     {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")}};
        // the item as the widget's folder scan classifies it
        const KindConfig kinds = Settings::kindConfigFrom(Settings::builtinFileKinds());
        auto classified = [&kinds](const QString &path) {
            const std::optional<ItemInfo> info = FileClassifier::classify(path, QStringLiteral("extra"), QString(), kinds);
            return info ? *info : ItemInfo();
        };
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        auto typesAsked = [&asked]() {
            QStringList types;
            for (const QList<QVariant> &args : std::as_const(asked)) {
                types << args.at(1).toString();
            }
            return types;
        };
        auto unitsStarted = [&rig]() {
            return rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size();
        };

        // A. A script the user can change, never approved (one dialog): the approval makes the
        // protected copy; the Launcher's own item for the copy, in a terminal, is then approved
        const QString key = rig.tree.write(QStringLiteral("bin/whoami-root.sh"), "#!/bin/sh\nwhoami\n", 0755);
        const ItemInfo info = classified(key);
        QCOMPARE(info.key, key);
        rig.items.insert(key, info);
        rig.layers.insert(key, inTerminal);
        QCOMPARE(rig.launcher.passwordlessStateForTesting(key), int(State::NotApproved));
        const QString first = rig.launcher.launch(key);
        const Interaction a = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(a.valid());
        QCOMPARE(a.id, first);
        QCOMPARE(a.data.value(QStringLiteral("terminal")).toBool(), true);
        QCOMPARE(a.data.value(QStringLiteral("copy")).toBool(), true);
        const QString copy = a.data.value(QStringLiteral("copyPath")).toString();
        QCOMPARE(unitsStarted(), 0); // no terminal opened
        QVERIFY(Test::stubCalls(QStringLiteral("konsole")).isEmpty());
        QVERIFY(Test::stubCalls(QStringLiteral("sudo")).isEmpty());
        QCOMPARE(rig.runs.model()->rowCount(), 0);
        rig.launcher.respond(first, QStringLiteral("approve"));
        // the same request goes on with the copy (the test user's here: the security check
        // stops at S41, which a root-owned copy passes)
        const Interaction repeated = waitInteraction(asked, QStringLiteral("safety"), 15000);
        QVERIFY(repeated.valid());
        QVERIFY(codesOf(repeated.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S41")));
        rig.launcher.cancel(repeated.id);
        QTRY_COMPARE(rig.launcher.pending().size(), 0);
        QCOMPARE(unitsStarted(), 0);
        QCOMPARE(rig.store.overrideObject(key).value(QStringLiteral("adopted")).toObject().value(QStringLiteral("path")).toString(), copy);
        {
            const std::vector<slbsudoers::Approval> recorded =
                slbsudoers::readApprovals((sudoersRoot + QStringLiteral("/var/lib/superlaunchbox")).toStdString(), unsigned(::getuid()), unsigned(::getuid()));
            QCOMPARE(recorded.size(), std::size_t(1));
            QCOMPARE(QString::fromStdString(recorded.front().file), QFileInfo(copy).canonicalFilePath());
            QVERIFY(recorded.front().terminal);
            QVERIFY(!recorded.front().runners.empty()); // the shebang interpreter
        }
        // what the next double-click checks: the plan the Launcher builds (with the copy) matches
        QCOMPARE(rig.launcher.passwordlessStateForTesting(key), int(State::Approved));
        // … and the check is not blind: the same item outside a terminal is a different approval
        QJsonObject detached = inTerminal;
        detached.insert(QStringLiteral("runMode"), QStringLiteral("detached"));
        rig.layers.insert(key, detached);
        QCOMPARE(rig.launcher.passwordlessStateForTesting(key), int(State::Changed));
        rig.layers.insert(key, inTerminal);

        // B. A root-owned script (no copy, so it passes the security check here), approved to
        // run as administrator already: not approved → asked first, nothing started; approved →
        // it opens its terminal at once, now and on every later start
        QString script;
        for (const char *candidate : {"/usr/bin/zcat", "/usr/bin/gunzip", "/usr/bin/zgrep", "/usr/bin/ldd", "/usr/bin/xdg-open"}) {
            const QString path = QString::fromLatin1(candidate);
            QFile f(path);
            if (QFileInfo(path).isExecutable() && QFileInfo(path).ownerId() == 0 && QFileInfo(QFileInfo(path).canonicalFilePath()).ownerId() == 0
                && f.open(QIODevice::ReadOnly) && f.read(2) == "#!") {
                script = path;
                break;
            }
        }
        if (script.isEmpty()) {
            QSKIP("no root-owned shell script in /usr/bin for the second half");
        }
        const ItemInfo scriptInfo = classified(script);
        QCOMPARE(scriptInfo.key, script);
        rig.items.insert(script, scriptInfo);
        rig.layers.insert(script, inTerminal);
        const EffectiveSettings eff = Settings::resolve(rig.global, {}, inTerminal, {}, scriptInfo, rig.tools);
        QSignalSpy trusted(&rig.trust, &TrustStore::rootApproved);
        rig.trust.approveRoot(script, script, Settings::rootCommandDigest(eff, scriptInfo, QString()), Settings::rootCommandInput(eff, scriptInfo, QString()));
        QTRY_COMPARE_WITH_TIMEOUT(trusted.size(), 1, 5000);
        asked.clear();
        Test::resetStubLog();
        const QString notYet = rig.launcher.launch(script);
        const Interaction b = waitInteraction(asked, QStringLiteral("approveNoPasswd"), 15000);
        QVERIFY(b.valid());
        QCOMPARE(b.id, notYet);
        QCOMPARE(b.data.value(QStringLiteral("terminal")).toBool(), true);
        QCOMPARE(b.data.value(QStringLiteral("copy")).toBool(), false);
        QVERIFY2(!typesAsked().contains(QStringLiteral("safety")), qPrintable(typesAsked().join(u',')));
        QTest::qWait(200);
        QCOMPARE(unitsStarted(), 0); // no terminal with the helper's refusal
        QVERIFY(Test::stubCalls(QStringLiteral("konsole")).isEmpty());
        QVERIFY(Test::stubCalls(QStringLiteral("sudo")).isEmpty());
        QCOMPARE(launched.size(), 0);
        rig.launcher.respond(notYet, QStringLiteral("approve"));
        QTRY_VERIFY_WITH_TIMEOUT(!launched.isEmpty(), 15000);
        QCOMPARE(launched.last().at(0).toString(), notYet);
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        QVERIFY(unitsStarted() > 0); // the terminal opens only now
        QCOMPARE(rig.launcher.passwordlessStateForTesting(script), int(State::Approved));
        // the next start: no dialog, no password
        for (int i = 0; i < 2; ++i) {
            asked.clear();
            Test::resetStubLog();
            const int before = launched.size();
            const int unitsBefore = unitsStarted();
            rig.launcher.launch(script);
            QTRY_VERIFY_WITH_TIMEOUT(launched.size() > before, 15000);
            QVERIFY2(asked.isEmpty(), qPrintable(typesAsked().join(u',')));
            QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).isEmpty());
            QVERIFY(unitsStarted() > unitsBefore);
        }
    }

    void settingsEditedWhileWaitingAreCheckedAgain()
    {
        // The build step resolves the settings again, and settings that changed meanwhile go through
        // the elevation and safety steps again. Here an approved root item waits in its args flyout
        // while its environment changes: the run must not start; S38 asks for a new approval.
        qputenv("SLB_STUB_PKEXEC", "exit:126");
        Rig rig(26);
        const QString key = rig.addElf(QStringLiteral("rootargs"), {{QStringLiteral("runAsRoot"), true}, {QStringLiteral("promptArgs"), true}}, 0755);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
        const QString id = rig.launcher.launch(key);
        const Interaction first = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(first.valid());
        rig.launcher.respond(id, QStringLiteral("approve"));
        QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
        QVERIFY(waitInteraction(asked, QStringLiteral("args")).valid());
        QJsonObject layer = rig.layers.value(key);
        layer.insert(QStringLiteral("env"), QJsonObject{{QStringLiteral("EXTRA"), QStringLiteral("1")}});
        rig.layers.insert(key, layer);
        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("--go")}});
        const Interaction again = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(again.valid());
        QCOMPARE(again.data.value(QStringLiteral("canRun")).toBool(), false);
        QVERIFY(codesOf(again.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S38")));
        QVERIFY(again.data.value(QStringLiteral("actions")).toStringList().contains(QStringLiteral("reapprove")));
        // "What changed": one entry per changed variable, old value empty (it was not set)
        const QVariantList changes = again.data.value(QStringLiteral("changes")).toList();
        QCOMPARE(changes.size(), 1);
        QCOMPARE(changes.first().toMap().value(QStringLiteral("field")).toString(), QStringLiteral("settings.env.EXTRA"));
        QCOMPARE(changes.first().toMap().value(QStringLiteral("old")).toString(), QString());
        QCOMPARE(changes.first().toMap().value(QStringLiteral("new")).toString(), QStringLiteral("1"));
        QTest::qWait(100);
        QCOMPARE(launched.size(), 0);
        rig.launcher.cancel(id);
        qunsetenv("SLB_STUB_PKEXEC");
    }

    // An approved administrator launcher waits in a flyout while its Exec line is rewritten.
    // What starts must be the command that was checked and approved, so the new line goes through
    // the elevation and safety steps again (S38) and nothing starts. Typed arguments alone change
    // nothing.
    void launcherRewrittenWhileWaitingIsCheckedAgain_data()
    {
        QTest::addColumn<int>("n");
        QTest::addColumn<QString>("flyout"); // the flyout that is open meanwhile
        QTest::addColumn<bool>("rewrite");
        QTest::newRow("args flyout") << 48 << QStringLiteral("args") << true;
        QTest::newRow("safety flyout") << 49 << QStringLiteral("safety") << true;
        QTest::newRow("args flyout, launcher untouched") << 50 << QStringLiteral("args") << false;
    }

    void launcherRewrittenWhileWaitingIsCheckedAgain()
    {
        QFETCH(int, n);
        QFETCH(QString, flyout);
        QFETCH(bool, rewrite);
        qputenv("SLB_STUB_PKEXEC", "exit:126");
        const auto unset = qScopeGuard([] {
            qunsetenv("SLB_STUB_PKEXEC");
        });
        Rig rig(n);
        const auto launcherFile = [](const char *option) {
            return QByteArray("[Desktop Entry]\nType=Application\nName=Tool\nExec=/usr/bin/true ") + option + " %f\n";
        };
        const QString key = rig.tree.write(QStringLiteral("apps/tool.desktop"), launcherFile("--checked"), 0755);
        ItemInfo info = Test::item(key, Kind::Desktop);
        info.hints.defaultMode = QStringLiteral("detached");
        const bool args = flyout == QLatin1String("args");
        if (!args) {
            info.findings = {Finding{QStringLiteral("S28"), Severity::Warning, {QStringLiteral("root")}}}; // a warning to confirm at the start
        }
        rig.items.insert(key, info);
        rig.layers.insert(key, QJsonObject{{QStringLiteral("runAsRoot"), true}, {QStringLiteral("runMode"), QStringLiteral("detached")}, {QStringLiteral("promptArgs"), args}});
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
        const auto execOf = [](const Interaction &i) {
            return i.data.value(QStringLiteral("command")).toMap().value(QStringLiteral("desktopArgv")).toStringList();
        };

        // the first start asks for the approval, which records the Exec line without arguments
        QString id = rig.launcher.launch(key);
        const Interaction first = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(first.valid());
        QVERIFY(codesOf(first.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S14")));
        QCOMPARE(execOf(first), (QStringList{QStringLiteral("/usr/bin/true"), QStringLiteral("--checked")}));
        rig.launcher.respond(id, QStringLiteral("approve"));
        QTRY_COMPARE_WITH_TIMEOUT(approved.size(), 1, 5000);
        QCOMPARE(approved.at(0).at(1).toBool(), true);
        if (!args) {
            // the approval listed the warning: that start goes on; the next one asks about it
            QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 1, 5000);
            id = rig.launcher.launch(key);
        }
        const Interaction open = waitInteraction(asked, flyout);
        QVERIFY(open.valid());
        QCOMPARE(open.id, id);
        if (!args) {
            QCOMPARE(open.data.value(QStringLiteral("canRun")).toBool(), true);
        }
        const int startedBefore = int(launched.size());

        if (rewrite) {
            rig.tree.write(QStringLiteral("apps/tool.desktop"), launcherFile("--other"), 0755);
        }
        rig.launcher.respond(id, QStringLiteral("run"), args ? QVariantMap{{QStringLiteral("text"), QStringLiteral("/tmp/in.txt")}} : QVariantMap());
        if (!rewrite) {
            // the typed file reaches the Exec line, and the approval still holds
            QTRY_COMPARE_WITH_TIMEOUT(launched.size(), startedBefore + 1, 5000);
            const auto rec = rig.runs.record(launched.last().at(2).toStringList().first());
            QVERIFY(rec.has_value());
            QVERIFY2(rec->displayArgv.contains(QStringLiteral("--checked")) && rec->displayArgv.contains(QStringLiteral("/tmp/in.txt")),
                     qPrintable(rec->displayArgv.join(u' ')));
            QVERIFY(!waitInteraction(asked, QStringLiteral("safety"), 100).valid());
            return;
        }
        const Interaction again = waitInteraction(asked, QStringLiteral("safety"));
        QVERIFY(again.valid());
        QCOMPARE(again.id, id);
        QCOMPARE(again.data.value(QStringLiteral("canRun")).toBool(), false);
        QVERIFY(codesOf(again.data.value(QStringLiteral("findings")).toList()).contains(QStringLiteral("S38")));
        QVERIFY(again.data.value(QStringLiteral("actions")).toStringList().contains(QStringLiteral("reapprove")));
        QCOMPARE(execOf(again), (QStringList{QStringLiteral("/usr/bin/true"), QStringLiteral("--other")})); // what would be approved now
        QTest::qWait(100);
        QCOMPARE(launched.size(), startedBefore);
        // approving it again starts the new command
        rig.launcher.respond(id, QStringLiteral("reapprove"));
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), startedBefore + 1, 5000);
        const auto rec = rig.runs.record(launched.last().at(2).toStringList().first());
        QVERIFY(rec.has_value());
        QVERIFY2(rec->displayArgv.contains(QStringLiteral("--other")), qPrintable(rec->displayArgv.join(u' ')));
    }

    void confirmIsShownAgainForAChangedCommand()
    {
        // The args flyout counts as the confirmation of the command it previewed. Turning on
        // confirmBeforeRun and changing the arguments while it is open → the confirm flyout opens.
        Rig rig(27);
        const QString key = rig.addElf(QStringLiteral("userargs"), {{QStringLiteral("promptArgs"), true}, {QStringLiteral("confirmBeforeRun"), true}}, 0755);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const QString id = rig.launcher.launch(key);
        QVERIFY(waitInteraction(asked, QStringLiteral("args")).valid());
        QJsonObject layer = rig.layers.value(key);
        layer.insert(QStringLiteral("args"), QJsonArray{QStringLiteral("--fixed")});
        rig.layers.insert(key, layer);
        rig.launcher.respond(id, QStringLiteral("run"), {{QStringLiteral("text"), QStringLiteral("--go")}});
        const Interaction confirm = waitInteraction(asked, QStringLiteral("confirm"));
        QVERIFY(confirm.valid());
        QVERIFY(confirm.data.value(QStringLiteral("argv")).toStringList().contains(QStringLiteral("--fixed")));
        QCOMPARE(launched.size(), 0);
        rig.launcher.respond(id, QStringLiteral("run"));
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 1, 5000);
    }

    void linkLauncherOpensItsUrl()
    {
        Rig rig(25);
        // KIO opens nothing real: fake-open handles https in this test's config (tst_fileops does the same)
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
        // KService of KF 6.13 (Debian 13) finds desktop files only through an applications menu.
        QDir().mkpath(cfg + QStringLiteral("/menus"));
        writeFileAtomic(cfg + QStringLiteral("/menus/") + qEnvironmentVariable("XDG_MENU_PREFIX") + QStringLiteral("applications.menu"),
                        "<!DOCTYPE Menu PUBLIC \"-//freedesktop//DTD Menu 1.0//EN\"\n"
                        " \"http://www.freedesktop.org/standards/menu-spec/1.0/menu.dtd\">\n"
                        "<Menu>\n <Name>Applications</Name>\n <DefaultAppDirs/>\n <DefaultDirectoryDirs/>\n"
                        " <Include><All/></Include>\n</Menu>\n",
                        0644);
        const QString path = rig.tree.write(QStringLiteral("apps/site.desktop"),
                                            Test::desktopFile({{QStringLiteral("Type"), QStringLiteral("Link")},
                                                               {QStringLiteral("Name"), QStringLiteral("Site")},
                                                               {QStringLiteral("URL"), QStringLiteral("https://example.invalid/")}}),
                                            0644);
        ItemInfo info = Test::item(path, Kind::Desktop);
        info.hints.desktopIsLink = true;
        info.hints.desktopUrl = QStringLiteral("https://example.invalid/");
        rig.items.insert(path, info);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        rig.launcher.launch(path);
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 1, 5000);
        QCOMPARE(launched.at(0).at(2).toStringList().size(), 1);
        QCOMPARE(rig.systemd.callsOf(QStringLiteral("startTransientUnit")).size(), 0); // OpenUrl has no unit
        QTRY_VERIFY_WITH_TIMEOUT(!rig.history.records().isEmpty(), 5000);
        QCOMPARE(rig.history.records().last().outcome, QStringLiteral("opened"));
    }

    void linkLauncherThatCannotBeOpenedFails()
    {
        // Nothing opens the address: the launch fails with KIO's reason and is not recorded as
        // opened. (Real time here: the wait for KIO's answer must not run out before it comes.)
        Rig rig(46);
        qputenv("SLB_TEST_TIME_SCALE", "1");
        const auto restore = qScopeGuard([] {
            qputenv("SLB_TEST_TIME_SCALE", "0.02");
        });
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        int n = 0;
        for (const QString &url : {QStringLiteral("slb-no-such-scheme://nowhere/"), QStringLiteral("www.example.invalid"), QString()}) {
            const QString path = rig.tree.write(QStringLiteral("apps/broken%1.desktop").arg(++n),
                                                Test::desktopFile({{QStringLiteral("Type"), QStringLiteral("Link")},
                                                                   {QStringLiteral("Name"), QStringLiteral("Broken")},
                                                                   {QStringLiteral("URL"), url}}),
                                                0644);
            ItemInfo info = Test::item(path, Kind::Desktop);
            info.hints.desktopIsLink = true;
            info.hints.desktopUrl = url;
            rig.items.insert(path, info);
            const QString id = rig.launcher.launch(path);
            QTRY_COMPARE_WITH_TIMEOUT(failed.size(), n, 20000);
            QCOMPARE(failed.at(n - 1).at(0).toString(), id);
            QCOMPARE(failed.at(n - 1).at(2).toString(), QStringLiteral("R21"));
            QVERIFY2(failed.at(n - 1).at(3).toString().startsWith(QStringLiteral("Could not open the link")), qPrintable(failed.at(n - 1).at(3).toString()));
            QVERIFY(rig.launcher.pending().isEmpty()); // the item can be started again
        }
        QCOMPARE(launched.size(), 0);
        QTest::qWait(50);
        QVERIFY(rig.history.records().isEmpty());
    }

    void launcherTakesArgumentsAndRunsTheChosenAction()
    {
        // The arguments of a launcher go into its Exec line as files and addresses (they were
        // dropped), the action of the launch is the one asked for, else the item's default action,
        // and the run record names it ("Run Again").
        Rig rig(47);
        const QString path = rig.tree.write(QStringLiteral("apps/viewer.desktop"),
                                            "[Desktop Entry]\nType=Application\nName=Viewer\nExec=true --main %F\nActions=new;\n\n"
                                            "[Desktop Action new]\nName=New Window\nExec=true --new %u\n",
                                            0755);
        ItemInfo info = Test::item(path, Kind::Desktop);
        info.hints.defaultMode = QStringLiteral("detached");
        info.hints.desktopActions = {QStringLiteral("new")};
        rig.items.insert(path, info);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
        auto run = [&](const QVariantMap &options) -> std::optional<RunRecord> {
            const int before = launched.size();
            rig.launcher.launch(path, options);
            if (!QTest::qWaitFor([&] { return launched.size() > before || !failed.isEmpty(); }, 5000) || !failed.isEmpty()) {
                qWarning() << "launch failed:" << (failed.isEmpty() ? QStringLiteral("timeout") : failed.at(0).at(3).toString());
                return std::nullopt;
            }
            return rig.runs.record(launched.last().at(2).toStringList().value(0));
        };
        const QString work = rig.tools.homeDir;

        auto rec = run({{QStringLiteral("args"), QStringList{QStringLiteral("/tmp/a.txt"), QStringLiteral("notes b.txt")}}});
        QVERIFY(rec.has_value());
        const qsizetype at = rec->displayArgv.indexOf(QStringLiteral("--main"));
        QVERIFY2(at > 0, qPrintable(rec->displayArgv.join(u' ')));
        QCOMPARE(rec->displayArgv.mid(at + 1), QStringList({QStringLiteral("/tmp/a.txt"), work + QStringLiteral("/notes b.txt")}));
        QCOMPARE(rec->desktopAction, QString());
        const auto starts = rig.systemd.callsOf(QStringLiteral("startTransientUnit"));
        QCOMPARE(starts.size(), 1);
        QVERIFY2(starts.first().spec.execArgv.contains(QStringLiteral("/tmp/a.txt")), qPrintable(starts.first().spec.execArgv.join(u' ')));

        // Run With > an action, with one address for its %u
        rec = run({{QStringLiteral("desktopAction"), QStringLiteral("new")}, {QStringLiteral("args"), QStringList{QStringLiteral("https://example.org/")}}});
        QVERIFY(rec.has_value());
        QVERIFY2(rec->displayArgv.contains(QStringLiteral("--new")) && !rec->displayArgv.contains(QStringLiteral("--main")), qPrintable(rec->displayArgv.join(u' ')));
        QCOMPARE(rec->displayArgv.last(), QStringLiteral("https://example.org/"));
        QCOMPARE(rec->desktopAction, QStringLiteral("new"));

        // the item's default action, as LaunchboxInstance::buildInput resolves it
        rig.launcher.setInputBuilder([&rig](const QString &key, const QJsonObject &adhoc, QString *) -> std::optional<LaunchInput> {
            LaunchInput in;
            in.item = rig.items.value(key);
            in.settings = Settings::resolve(rig.global, {}, rig.layers.value(key), adhoc, in.item, rig.tools);
            in.desktopAction = QStringLiteral("new");
            return in;
        });
        rec = run({});
        QVERIFY(rec.has_value());
        QVERIFY2(rec->displayArgv.contains(QStringLiteral("--new")), qPrintable(rec->displayArgv.join(u' ')));
        QCOMPARE(rec->desktopAction, QStringLiteral("new"));
        QVERIFY(rig.launcher.preview(path, {}).value(QStringLiteral("argv")).toStringList().contains(QStringLiteral("--new")));
        // Run With > Main Entry, and "Run Again" of a run of the main entry
        rec = run({{QStringLiteral("desktopAction"), QString()}});
        QVERIFY(rec.has_value());
        QVERIFY2(rec->displayArgv.contains(QStringLiteral("--main")), qPrintable(rec->displayArgv.join(u' ')));
        QCOMPARE(rec->desktopAction, QString());
        QVERIFY(rig.launcher.preview(path, {{QStringLiteral("desktopAction"), QString()}}).value(QStringLiteral("argv")).toStringList().contains(QStringLiteral("--main")));
    }
};

QTEST_GUILESS_MAIN(TestLauncher)
#include "tst_launcher.moc"
