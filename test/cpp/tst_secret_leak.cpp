// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_secret_leak — secret environment values stay secret, end to end with fakes.
//
// An item carries the environment variable CANARY_SECRET=c4n4ry-<random> (SettingsResolver refuses
// SLB_* names in env). The canary must appear only where the value has to travel: the UnitSpec
// environment of a user run, the `-E` words of a terminal run's launch.sh (the file is 0600), the ENV
// data of a root run's helper request (what the channel's ENV message carries), and a login unit's
// Environment= line (file 0600). It must never appear in: the argv of any unit or stub, run.json,
// final.json, the log header, history.jsonl, the RunRecord that notifications are built from, or
// captured qDebug/qWarning output (every superlaunchbox logging category enabled).
//
// Every case runs the real run-side units; systemd is a FakeSystemdClient, the elevator is the
// pkexec stub, nothing real is started.

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QMutex>
#include <QRandomGenerator>
#include <QSignalSpy>
#include <QTest>

#include <pwd.h>
#include <unistd.h>

#include "apicheck.h"
#include "fakesystemd.h"
#include "fileops.h"
#include "fixtures.h"
#include "history.h"
#include "instanceregistry.h"
#include "itemstore.h"
#include "jsonutil.h"
#include "launchboxinstance.h"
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
QMutex g_logMutex;
QStringList g_log;
QtMessageHandler g_previous = nullptr;

void captureMessages(QtMsgType type, const QMessageLogContext &ctx, const QString &msg)
{
    {
        QMutexLocker lock(&g_logMutex);
        g_log << msg;
    }
    if (g_previous) {
        g_previous(type, ctx, msg);
    }
}

QString capturedLog()
{
    QMutexLocker lock(&g_logMutex);
    return g_log.join(QLatin1Char('\n'));
}

QByteArray readAll(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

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
        : token(QStringLiteral("tstsec%1").arg(n, 2, 10, QLatin1Char('0')))
        , paths(Test::scratchPaths())
        , trust(paths.trustFile(token))
        , safety(&trust)
        , runs(&systemd, &logs, &history, &notifier)
        , launcher(&runs, &store, &trust, &safety, &xhost, &fileOps)
    {
        QDir().mkpath(paths.stateDir(token));
        tools = testTools();
        logs.setPaths(paths);
        logs.setToken(token);
        history.setPaths(paths);
        history.setToken(token);
        notifier.setLogStore(&logs);
        runs.setPaths(paths);
        runs.setXhostGuard(&xhost);
        runs.setToken(token);
        launcher.setPaths(paths);
        launcher.setToken(token);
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
            in.settings = Settings::resolve({}, {}, layers.value(key), adhoc, in.item, tools);
            if (in.settings.runAsRoot) {
                in.pin = trust.rootPin(key);
            }
            return in;
        });
    }

    QString addElf(const QString &name, const QJsonObject &layer)
    {
        const QString path = tree.write(QStringLiteral("bin/") + name, Test::elf({}), 0755);
        ItemInfo info = Test::item(path, Kind::Elf);
        info.hints.elfMachine = QStringLiteral("x86_64");
        info.hints.elfInterp = QStringLiteral("/lib64/ld-linux-x86-64.so.2");
        items.insert(path, info);
        layers.insert(path, layer);
        return path;
    }

    QString token;
    Paths paths;
    Test::TempTree tree;
    ToolSnapshot tools;
    QHash<QString, ItemInfo> items;
    QHash<QString, QJsonObject> layers;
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
};

QJsonObject canaryLayer(const QString &canary, const QString &mode)
{
    return QJsonObject{{QStringLiteral("runMode"), mode},
                       {QStringLiteral("logOutput"), QStringLiteral("file")},
                       {QStringLiteral("env"), QJsonObject{{QStringLiteral("CANARY_SECRET"), canary}}}};
}

QString launchAndWait(Rig &rig, const QString &key)
{
    QSignalSpy launched(&rig.launcher, &Launcher::launched);
    QSignalSpy failed(&rig.launcher, &Launcher::launchFailed);
    rig.launcher.launch(key, {{QStringLiteral("skipConfirm"), true}});
    if (!QTest::qWaitFor([&]() {
            return !launched.isEmpty() || !failed.isEmpty();
        },
                         5000)) {
        return {};
    }
    if (!failed.isEmpty()) {
        qWarning() << "launch failed:" << failed.at(0).at(2).toString();
        return {};
    }
    return launched.at(0).at(2).toStringList().value(0);
}

/// Every stub call's argv (pkexec, systemd-run, terminals …): none may carry the value.
bool stubArgvClean(const QString &canary)
{
    const auto calls = Test::stubCalls();
    for (const auto &c : calls) {
        if (c.argv.join(QLatin1Char(' ')).contains(canary)) {
            return false;
        }
    }
    return true;
}
}

class TestSecretLeak : public QObject
{
    Q_OBJECT

    QString m_canary;

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.02");
        QLoggingCategory::setFilterRules(QStringLiteral("io.github.cir0cuit.superlaunchbox*.debug=true"));
        g_previous = qInstallMessageHandler(captureMessages);
        m_canary = QStringLiteral("c4n4ry-%1").arg(QRandomGenerator::system()->generate64(), 16, 16, QLatin1Char('0'));
        auto *probe = new ToolProbe(this);
        probe->setSnapshotForTesting(testTools());
        ToolProbe::setSharedForTesting(probe);
    }

    void cleanupTestCase()
    {
        qInstallMessageHandler(g_previous);
    }

    void userRun()
    {
        Test::resetStubLog();
        Rig rig(1);
        const QString key = rig.addElf(QStringLiteral("user"), canaryLayer(m_canary, QStringLiteral("detached")));
        const QString runId = launchAndWait(rig, key);
        QVERIFY(!runId.isEmpty());
        // where it must travel: the unit's environment
        const auto starts = rig.systemd.callsOf(QStringLiteral("startTransientUnit"));
        QCOMPARE(starts.size(), 1);
        const UnitSpec spec = starts.first().spec;
        QVERIFY(spec.environment.contains(QStringLiteral("CANARY_SECRET=") + m_canary));
        QVERIFY(!spec.execArgv.join(QLatin1Char(' ')).contains(m_canary));
        QVERIFY(!spec.description.contains(m_canary));
        // finish the run: final.json, history, log footer, notification decision
        QSignalSpy finished(&rig.runs, &RunTracker::runFinished);
        SystemdClient::UnitState st;
        st.name = spec.name;
        st.loaded = true;
        st.activeState = QStringLiteral("failed");
        st.subState = QStringLiteral("failed");
        st.result = QStringLiteral("exit-code");
        st.execMainCode = 1;
        st.execMainStatus = 1;
        rig.systemd.setUnit(SystemdClient::Bus::Session, st);
        QTRY_COMPARE_WITH_TIMEOUT(finished.size(), 1, 5000);
        const auto rec = rig.runs.record(runId);
        QVERIFY(rec.has_value());
        QVERIFY(!rec->displayArgv.join(QLatin1Char(' ')).contains(m_canary)); // what notifications are built from
        const QString runDir = rig.paths.runDir(rig.token, runId);
        QVERIFY(!readAll(runDir + QStringLiteral("/run.json")).contains(m_canary.toUtf8()));
        QTRY_VERIFY(QFileInfo::exists(runDir + QStringLiteral("/final.json")));
        QVERIFY(!readAll(runDir + QStringLiteral("/final.json")).contains(m_canary.toUtf8()));
        QVERIFY(!rec->logPath.isEmpty());
        QVERIFY(!readAll(rec->logPath).contains(m_canary.toUtf8())); // header and footer
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo::exists(rig.paths.historyFile(rig.token)), 5000);
        QVERIFY(!readAll(rig.paths.historyFile(rig.token)).contains(m_canary.toUtf8()));
        QVERIFY(stubArgvClean(m_canary));
        QVERIFY2(!capturedLog().contains(m_canary), "the canary reached the debug output");
    }

    void terminalRun()
    {
        Test::resetStubLog();
        Rig rig(2);
        const QString key = rig.addElf(QStringLiteral("term"), canaryLayer(m_canary, QStringLiteral("terminal")));
        const QString runId = launchAndWait(rig, key);
        QVERIFY(!runId.isEmpty());
        const QString runDir = rig.paths.runDir(rig.token, runId);
        const QString launchSh = runDir + QStringLiteral("/launch.sh");
        QVERIFY(QFileInfo::exists(launchSh));
        QVERIFY(readAll(launchSh).contains(QByteArray("CANARY_SECRET=") + m_canary.toUtf8())); // the -E words
        QCOMPARE(QFileInfo(launchSh).permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther), QFileDevice::Permissions());
        for (const auto &c : rig.systemd.callsOf(QStringLiteral("startTransientUnit"))) {
            QVERIFY(!c.spec.execArgv.join(QLatin1Char(' ')).contains(m_canary)); // the outer unit runs slb-run RUNDIR only
        }
        QVERIFY(!readAll(runDir + QStringLiteral("/run.json")).contains(m_canary.toUtf8()));
        QVERIFY(stubArgvClean(m_canary));
        QVERIFY(!capturedLog().contains(m_canary));
    }

    void rootRun()
    {
        Test::resetStubLog();
        qputenv("SLB_STUB_PKEXEC", "sleep");
        Rig rig(3);
        QJsonObject layer = canaryLayer(m_canary, QStringLiteral("detached"));
        layer.insert(QStringLiteral("runAsRoot"), true);
        const QString key = rig.addElf(QStringLiteral("root"), layer);
        QSignalSpy approved(&rig.trust, &TrustStore::rootApproved);
        const EffectiveSettings eff = Settings::resolve({}, {}, layer, {}, rig.items.value(key), rig.tools);
        rig.trust.approveRoot(key, key, Settings::rootCommandDigest(eff, rig.items.value(key), QString()), {});
        QTRY_COMPARE(approved.size(), 1);
        QSignalSpy asked(&rig.launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&rig.launcher, &Launcher::launched);
        const QString id = rig.launcher.launch(key, {{QStringLiteral("skipConfirm"), true}});
        // a warning such as S05 (the file belongs to the user) may be shown first
        QVERIFY(QTest::qWaitFor(
            [&]() {
                return !launched.isEmpty() || !asked.isEmpty();
            },
            5000));
        if (launched.isEmpty() && !asked.isEmpty() && asked.first().at(1).toString() == QLatin1String("safety")) {
            rig.launcher.respond(id, QStringLiteral("run"), {});
        }
        QTRY_COMPARE_WITH_TIMEOUT(launched.size(), 1, 5000);
        const QString runId = launched.at(0).at(2).toStringList().value(0);
        RootSession *session = rig.runs.sessionFor(runId);
        QVERIFY(session);
        const ElevatedRequest &request = session->request();
        QCOMPARE(request.items.size(), 1);
        QVERIFY(request.items.first().env.contains(QStringLiteral("CANARY_SECRET=") + m_canary)); // the channel's ENV message
        QVERIFY(!request.elevatorArgv.join(QLatin1Char(' ')).contains(m_canary)); // the authentication dialog
        QVERIFY(!request.elevatorEnv.join(QLatin1Char(' ')).contains(m_canary));
        QVERIFY(!request.items.first().argv.join(QLatin1Char(' ')).contains(m_canary));
        QVERIFY(!readAll(rig.paths.runDir(rig.token, runId) + QStringLiteral("/run.json")).contains(m_canary.toUtf8()));
        QVERIFY(stubArgvClean(m_canary));
        QVERIFY(!capturedLog().contains(m_canary));
        rig.runs.stop(runId);
        qunsetenv("SLB_STUB_PKEXEC");
    }

    void loginUnit()
    {
        const Paths paths = Test::scratchPaths();
        auto *fake = new Test::FakeSystemdClient(this);
        auto *registry = new InstanceRegistry(paths, qEnvironmentVariable("XDG_CONFIG_HOME"), this);
        registry->setSystemdForTesting(fake);
        InstanceRegistry::setSharedForTesting(registry);
        Test::TempTree tree;
        const QString path = tree.write(QStringLiteral("login.sh"), Test::script("#!/bin/sh"), 0755);
        const QJsonObject overrides{{path,
                                     QJsonObject{{QStringLiteral("settings"), canaryLayer(m_canary, QStringLiteral("detached"))},
                                                 {QStringLiteral("runAtLogin"),
                                                  QJsonObject{{QStringLiteral("enabled"), true},
                                                              {QStringLiteral("delaySec"), 0},
                                                              {QStringLiteral("restart"), QStringLiteral("no")},
                                                              {QStringLiteral("restartSec"), 5}}}}}};
        auto inst = std::make_unique<LaunchboxInstance>();
        inst->classBegin();
        inst->setInstanceToken(QStringLiteral("tstsec04"));
        inst->setKrunnerEnabled(false);
        inst->setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{path}).toJson(QJsonDocument::Compact)));
        inst->setCfgItemOverrides(QString::fromUtf8(QJsonDocument(overrides).toJson(QJsonDocument::Compact)));
        inst->componentComplete();
        const QString unitFile = paths.unitDir + QLatin1Char('/') + UnitNames::loginUnit(QStringLiteral("tstsec04"), UnitNames::itemId(path));
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo::exists(unitFile), 15000);
        const QByteArray text = readAll(unitFile);
        bool envLine = false;
        for (const QByteArray &line : text.split('\n')) {
            if (line.contains(m_canary.toUtf8())) {
                QVERIFY2(line.startsWith("Environment="), line.constData()); // only the Environment= line
                envLine = true;
            }
        }
        QVERIFY(envLine);
        QCOMPARE(QFileInfo(unitFile).permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther), QFileDevice::Permissions());
        QVERIFY(!capturedLog().contains(m_canary));
        inst.reset();
    }
};

QTEST_GUILESS_MAIN(TestSecretLeak)
#include "tst_secret_leak.moc"
