// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_paths_modes — every file and directory an instance creates has private modes (files 0600,
// directories 0700), and a pre-made symlink or a too-wide directory at those locations is not
// followed or is tightened. The files are created through the real units (TrustStore, HistoryStore,
// LogStore, RunTracker's run directory, LoginManager with FakeSystemdClient, the Launcher's
// lastargs.json, LaunchboxInstance's ui.json).

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonObject>
#include <QObject>
#include <QSignalSpy>
#include <QTest>

#include <sys/stat.h>

#include "apicheck.h"
#include "fakesystemd.h"
#include "fileops.h"
#include "fixtures.h"
#include "history.h"
#include "instanceregistry.h"
#include "itemstore.h"
#include "launchboxinstance.h"
#include "launcher.h"
#include "loginmanager.h"
#include "logstore.h"
#include "notifier.h"
#include "runtracker.h"
#include "safetychecker.h"
#include "settingsresolver.h"
#include "toolprobe.h"
#include "truststore.h"
#include "unitnames.h"
#include "xhostguard.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
int modeOf(const QString &path)
{
    struct stat st;
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

/// Every directory from `dir` up to (and including) `top` is 0700.
bool privateChain(const QString &dir, const QString &top)
{
    QString d = QDir::cleanPath(dir);
    const QString stop = QDir::cleanPath(top);
    while (true) {
        if (modeOf(d) != 0700) {
            qWarning() << "not 0700:" << d << Qt::oct << modeOf(d);
            return false;
        }
        if (d == stop || d.size() <= stop.size()) {
            return d == stop;
        }
        d = QFileInfo(d).absolutePath();
    }
}

EffectiveSettings settingsFor(const ItemInfo &info)
{
    return Settings::resolve(QJsonObject(), QJsonObject(), QJsonObject(), QJsonObject(), info, fakeTools());
}
}

class TestPathsModes : public QObject
{
    Q_OBJECT

private:
    Paths m_paths;
    QString m_token = u"pmtest01"_s;

private Q_SLOTS:
    void initTestCase()
    {
        m_paths = scratchPaths();
        qputenv("SLB_TEST_TIME_SCALE", "0.01"); // debounces of the writers
    }

    void trustStore()
    {
        const QString file = m_paths.trustFile(m_token);
        TrustStore trust(file);
        trust.acknowledgeWarning(u"/opt/tool"_s, u"S05"_s);
        QTRY_VERIFY(QFile::exists(file));
        QCOMPARE(modeOf(file), 0600);
        QVERIFY(privateChain(m_paths.stateDir(m_token), m_paths.stateBase));
    }

    void historyStore()
    {
        HistoryStore history;
        history.setPaths(m_paths);
        history.setToken(m_token);
        QTRY_VERIFY(history.available());
        HistoryRecord rec;
        rec.runId = u"0123456789abcdef"_s;
        rec.key = u"/opt/tool"_s;
        rec.startMs = 1;
        rec.outcome = u"success"_s;
        history.append(rec);
        const QString file = m_paths.historyFile(m_token);
        QTRY_VERIFY(QFile::exists(file));
        QCOMPARE(modeOf(file), 0600);
        QVERIFY(privateChain(m_paths.stateDir(m_token), m_paths.stateBase));
    }

    void logStore()
    {
        LogStore logs;
        logs.setPaths(m_paths);
        logs.setToken(m_token);
        LaunchPlan plan;
        plan.runId = u"89abcdef01234567"_s;
        plan.itemId = u"5d0c2e9a71b4"_s;
        plan.logPath = m_paths.logFile(m_token, plan.itemId, QDateTime::currentDateTimeUtc(), plan.runId);
        plan.logHeader = "# Super Launchbox · test\n# ----\n";
        RunRecord rec;
        rec.runId = plan.runId;
        rec.itemId = plan.itemId;
        QString error;
        QVERIFY2(logs.beginRun(plan, rec, &error), qPrintable(error));
        QCOMPARE(modeOf(plan.logPath), 0600);
        QVERIFY(privateChain(m_paths.logDir(m_token, plan.itemId), m_paths.stateBase));
    }

    void runDirectory()
    {
        FakeSystemdClient systemd;
        LogStore logs;
        HistoryStore history;
        Notifier notifier;
        logs.setPaths(m_paths);
        logs.setToken(m_token);
        history.setPaths(m_paths);
        history.setToken(m_token);
        RunTracker runs(&systemd, &logs, &history, &notifier);
        runs.setPaths(m_paths);
        runs.setToken(m_token);
        QTRY_VERIFY(runs.reattached());
        LaunchPlan plan;
        plan.kind = LaunchPlan::Kind::UserUnit;
        plan.runId = u"fedcba9876543210"_s;
        plan.itemKey = u"/opt/tool"_s;
        plan.itemId = UnitNames::itemId(plan.itemKey);
        plan.itemName = u"tool"_s;
        plan.primary.name = u"app-superlaunchbox-%1_%2@%3.service"_s.arg(m_token, plan.itemId, plan.runId);
        plan.primary.execArgv = {u"/opt/tool"_s};
        plan.trackedUnit = plan.primary.name;
        plan.runDir = m_paths.runDir(m_token, plan.runId);
        plan.runDirFiles = {FileToWrite{u"hold"_s, "never\n", 0600}};
        plan.mode = u"detached"_s;
        RunRecord rec;
        rec.runId = plan.runId;
        rec.token = m_token;
        rec.itemKey = plan.itemKey;
        rec.itemId = plan.itemId;
        rec.kind = u"unit"_s;
        rec.primaryUnit = plan.primary.name;
        rec.trackedUnit = plan.trackedUnit;
        rec.runDir = plan.runDir;
        bool done = false;
        bool ok = false;
        runs.start(plan, rec, [&](bool success, const QString &, const QStringList &) {
            done = true;
            ok = success;
        });
        QTRY_VERIFY(done);
        QVERIFY(ok);
        QCOMPARE(modeOf(plan.runDir + u"/run.json"_s), 0600);
        QCOMPARE(modeOf(plan.runDir + u"/hold"_s), 0600);
        QVERIFY(privateChain(plan.runDir, m_paths.runtimeBase));
    }

    void loginUnitFile()
    {
        ToolProbe::shared()->setSnapshotForTesting(fakeTools()); // systemd present (LoginManager reads the snapshot)
        TempTree tree;
        const QString exe = tree.write(u"bin/tool.sh"_s, script("#!/bin/sh"), 0755);
        ItemInfo info = item(exe, Kind::Shell);
        info.hints.interpreter = u"/bin/sh"_s; // what the classifier reports for this file
        info.hints.interpreterProgram = u"sh"_s;
        info.hints.extension = u"sh"_s;
        FakeSystemdClient systemd;
        LoginManager login;
        login.setContext(m_token, m_paths, &systemd, [info](const QString &) {
            LoginSource source;
            LaunchInput in;
            in.item = info;
            in.settings = settingsFor(info);
            source.item = in;
            return source;
        });
        LoginUnit::Options options;
        options.enabled = true;
        login.setRequests({LoginRequest{info.key, options}});
        const QString unit = m_paths.unitDir + u'/' + UnitNames::loginUnit(m_token, info.itemId);
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(unit), 15000);
        QCOMPARE(modeOf(unit), 0600); // Environment= lines may hold secrets
    }

    void lastArgs()
    {
        TempTree tree;
        const QString exe = tree.write(u"bin/tool.sh"_s, script("#!/bin/sh"), 0755);
        ItemInfo info = item(exe, Kind::Shell);
        info.hints.interpreter = u"/bin/sh"_s; // what the classifier reports for this file
        info.hints.interpreterProgram = u"sh"_s;
        info.hints.extension = u"sh"_s;
        ToolProbe::shared()->setSnapshotForTesting(fakeTools());
        FakeSystemdClient systemd;
        LogStore logs;
        HistoryStore history;
        Notifier notifier;
        RunTracker runs(&systemd, &logs, &history, &notifier);
        ItemStore store;
        TrustStore trust(m_paths.trustFile(m_token));
        SafetyChecker safety(&trust);
        FileOps fileOps;
        XhostGuard xhost;
        logs.setPaths(m_paths);
        logs.setToken(m_token);
        history.setPaths(m_paths);
        history.setToken(m_token);
        runs.setPaths(m_paths);
        runs.setToken(m_token);
        Launcher launcher(&runs, &store, &trust, &safety, &xhost, &fileOps);
        launcher.setPaths(m_paths);
        launcher.setToken(m_token);
        launcher.setRememberPromptedArgs(true);
        launcher.setItemLookup([info](const QString &key) -> std::optional<ItemInfo> {
            return key == info.key ? std::optional<ItemInfo>(info) : std::nullopt;
        });
        launcher.setInputBuilder([info](const QString &key, const QJsonObject &, QString *) -> std::optional<LaunchInput> {
            if (key != info.key) {
                return std::nullopt;
            }
            LaunchInput in;
            in.item = info;
            in.settings = settingsFor(info);
            in.settings.promptArgs = true;
            return in;
        });
        QSignalSpy interactions(&launcher, &Launcher::interactionRequested);
        QSignalSpy launched(&launcher, &Launcher::launched);
        launcher.launch(info.key, {{u"source"_s, u"ui"_s}, {u"forcePrompt"_s, true}});
        QTRY_VERIFY_WITH_TIMEOUT(!interactions.isEmpty(), 10000);
        const QString requestId = interactions.last().at(0).toString();
        QCOMPARE(interactions.last().at(1).toString(), u"args"_s);
        launcher.respond(requestId, u"run"_s, {{u"text"_s, u"--flag value"_s}});
        QTRY_VERIFY_WITH_TIMEOUT(!launched.isEmpty(), 10000);
        const QString file = m_paths.lastArgsFile(m_token);
        QTRY_VERIFY(QFile::exists(file));
        QCOMPARE(modeOf(file), 0600);
        QVERIFY(privateChain(m_paths.stateDir(m_token), m_paths.stateBase));
    }

    void uiState()
    {
        FakeSystemdClient systemd;
        InstanceRegistry registry(m_paths, qEnvironmentVariable("XDG_CONFIG_HOME"));
        registry.setSystemdForTesting(&systemd);
        InstanceRegistry::setSharedForTesting(&registry);
        {
            LaunchboxInstance instance;
            instance.setInstanceToken(u"pmtest02"_s);
            instance.classBegin();
            instance.componentComplete();
            QTRY_VERIFY(instance.ready());
            instance.setCurrentTab(u"all"_s);
            instance.setCurrentTab(u"chains"_s);
            const QString file = m_paths.uiStateFile(instance.instanceToken());
            QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(file), 10000);
            QCOMPARE(modeOf(file), 0600);
            QVERIFY(privateChain(m_paths.stateDir(instance.instanceToken()), m_paths.stateBase));
        }
        InstanceRegistry::setSharedForTesting(nullptr);
    }

    void symlinkedStateDirIsNotFollowed()
    {
        // stateBase/<token> must be a directory owned by the user, never a symlink.
        TempTree elsewhere;
        const QString token = u"pmtest03"_s;
        QDir().mkpath(m_paths.stateBase);
        QVERIFY(QFile::link(elsewhere.root(), m_paths.stateDir(token)));
        {
            TrustStore trust(m_paths.trustFile(token));
            trust.acknowledgeWarning(u"/opt/tool"_s, u"S05"_s);
            QTest::qWait(300);
        }
        QVERIFY2(!QFile::exists(elsewhere.path(u"trust.json"_s)), "a write followed the symlink");
    }

    void wideStateDirIsTightened()
    {
        const QString token = u"pmtest04"_s;
        const QString dir = m_paths.stateDir(token);
        QDir().mkpath(dir);
        QFile::setPermissions(dir, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner | QFileDevice::ReadGroup
                                       | QFileDevice::WriteGroup | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::WriteOther
                                       | QFileDevice::ExeOther);
        QCOMPARE(modeOf(dir), 0777);
        TrustStore trust(m_paths.trustFile(token));
        trust.acknowledgeWarning(u"/opt/tool"_s, u"S05"_s);
        QTRY_VERIFY(QFile::exists(m_paths.trustFile(token)));
        QCOMPARE(modeOf(dir), 0700); // a wider mode is tightened to 0700
    }
};

QTEST_GUILESS_MAIN(TestPathsModes)
#include "tst_paths_modes.moc"
