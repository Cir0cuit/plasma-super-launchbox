// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_common — the header-only shared code of src/common: kind ids, every Paths function against
// the expected directory tree (including the SLB_TEST_LIBEXEC redirection of test builds),
// jsonutil (atomic write with mode, size cap, deterministic compactJson, undefined variants),
// ToolSnapshot::elevationAvailable's reason codes, slbInterval scaling and the TestGuard path root.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QTemporaryDir>
#include <QTest>
#include <QTimeZone>

#include <sys/stat.h>

#include "apicheck.h"
#include "itemtypes.h"
#include "jsonutil.h"
#include "launchplan.h"
#include "paths.h"
#include "settingstypes.h"
#include "slbglobal.h"
#include "testguard.h"
#include "toolinfo.h"

using namespace Qt::StringLiterals;
using namespace SLB;


namespace
{
int modeOf(const QString &path)
{
    struct stat st;
    if (::stat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

ToolSnapshot allTools()
{
    ToolSnapshot t;
    t.pkexec = u"/usr/bin/pkexec"_s;
    t.pkexecSetuid = true;
    t.sudo = u"/usr/bin/sudo"_s;
    t.kdesu = u"/usr/lib64/libexec/kf6/kdesu"_s;
    t.run0 = u"/usr/bin/run0"_s;
    t.systemdVersion = 259;
    t.helperInstalled = true;
    t.policyInstalled = true;
    return t;
}
}

class TestCommon : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void kindIds()
    {
        const QList<QPair<Kind, QString>> table = {
            {Kind::Unknown, u"unknown"_s},   {Kind::Elf, u"elf"_s},         {Kind::AppImage, u"appimage"_s},
            {Kind::Shell, u"shell"_s},       {Kind::Script, u"script"_s},   {Kind::Desktop, u"desktop"_s},
            {Kind::Exe, u"exe"_s},           {Kind::Jar, u"jar"_s},         {Kind::FlatpakRef, u"flatpakref"_s},
            {Kind::FlatpakBundle, u"flatpak"_s}, {Kind::Chain, u"chain"_s},
        };
        for (const auto &[kind, id] : table) {
            QCOMPARE(kindId(kind), id);
            QCOMPARE(kindFromId(id), kind);
        }
        QCOMPARE(kindFromId(u"no-such-kind"), Kind::Unknown);
        QCOMPARE(kindFromId(u""), Kind::Unknown);
        QCOMPARE(kindFromId(u"ELF"), Kind::Unknown); // ids are case-sensitive
        QCOMPARE(kindToggleId(Kind::FlatpakRef), u"flatpak"_s);
        QCOMPARE(kindToggleId(Kind::FlatpakBundle), u"flatpak"_s);
        QCOMPARE(kindToggleId(Kind::Shell), u"shell"_s);
        QCOMPARE(kindToggleId(Kind::Chain), u"chain"_s);
    }

    void pathFunctions()
    {
        Paths p;
        p.runtimeBase = u"/run/user/1000/superlaunchbox"_s;
        p.stateBase = u"/home/alice/.local/state/superlaunchbox"_s;
        p.cacheBase = u"/home/alice/.cache/superlaunchbox"_s;
        p.unitDir = u"/home/alice/.config/systemd/user"_s;
        p.dataBase = u"/home/alice/.local/share/superlaunchbox"_s;
        const QString t = u"k3x9q2ma"_s;
        const QString s = p.stateBase + u"/k3x9q2ma"_s;
        QCOMPARE(p.stateDir(t), s);
        QCOMPARE(p.runsDir(t), u"/run/user/1000/superlaunchbox/k3x9q2ma/runs"_s);
        QCOMPARE(p.runDir(t, u"8f3a1c27d94e0b65"_s), u"/run/user/1000/superlaunchbox/k3x9q2ma/runs/8f3a1c27d94e0b65"_s);
        QCOMPARE(p.socketPath(u"0123456789abcdef"_s), u"/run/user/1000/superlaunchbox/root-0123456789abcdef.sock"_s);
        QCOMPARE(p.logDir(t, u"5d0c2e9a71b4"_s), s + u"/logs/5d0c2e9a71b4"_s);
        // 12:30:05 UTC is 14:30:05 CEST (the harness sets TZ).
        const QDateTime start(QDate(2026, 10, 19), QTime(12, 30, 5), QTimeZone::UTC);
        QCOMPARE(p.logFile(t, u"5d0c2e9a71b4"_s, start, u"8f3a1c27d94e0b65"_s), s + u"/logs/5d0c2e9a71b4/20261019-143005-8f3a1c27d94e0b65.log"_s);
        QCOMPARE(p.historyFile(t), s + u"/history.jsonl"_s);
        QCOMPARE(p.lastArgsFile(t), s + u"/lastargs.json"_s);
        QCOMPARE(p.statsFile(t), s + u"/stats.json"_s);
        QCOMPARE(p.uiStateFile(t), s + u"/ui.json"_s);
        QCOMPARE(p.configBackupDir(t), s + u"/config-backup"_s);
        QCOMPARE(p.prefixDir(u"games"_s), u"/home/alice/.local/share/superlaunchbox/prefixes/games"_s);
        QCOMPARE(p.trustFile(t), s + u"/trust.json"_s);
        QCOMPARE(p.loginDir(t, u"5d0c2e9a71b4"_s), s + u"/login/5d0c2e9a71b4"_s);
        QCOMPARE(p.instancesFile(), u"/home/alice/.local/state/superlaunchbox/instances.json"_s);
        QCOMPARE(p.iconCacheDir(), u"/home/alice/.cache/superlaunchbox/icons"_s);
        QCOMPARE(p.xhostMarker(), u"/run/user/1000/superlaunchbox/xhost-root.json"_s);
    }

    void pathsFromEnvironment()
    {
        const Paths p = Paths::fromEnvironment();
        QCOMPARE(p.runtimeBase, qEnvironmentVariable("XDG_RUNTIME_DIR") + u"/superlaunchbox"_s);
        QCOMPARE(p.stateBase, qEnvironmentVariable("XDG_STATE_HOME") + u"/superlaunchbox"_s);
        QCOMPARE(p.cacheBase, qEnvironmentVariable("XDG_CACHE_HOME") + u"/superlaunchbox"_s);
        QCOMPARE(p.unitDir, qEnvironmentVariable("XDG_CONFIG_HOME") + u"/systemd/user"_s);
        QCOMPARE(p.dataBase, qEnvironmentVariable("XDG_DATA_HOME") + u"/superlaunchbox"_s);
        // test builds honour SLB_TEST_LIBEXEC
        const QString libexec = qEnvironmentVariable("SLB_TEST_LIBEXEC");
        QVERIFY(!libexec.isEmpty());
        QCOMPARE(p.helper, libexec + u"/slb-root-helper"_s);
        QCOMPARE(p.runWrapper, libexec + u"/slb-run"_s);
        QCOMPARE(p.probe, libexec + u"/slb-probe"_s);
        // without it, the compiled-in paths
        const QByteArray saved = qgetenv("SLB_TEST_LIBEXEC");
        qunsetenv("SLB_TEST_LIBEXEC");
        const Paths q = Paths::fromEnvironment();
        qputenv("SLB_TEST_LIBEXEC", saved);
        QCOMPARE(q.helper, kHelperPath);
        QCOMPARE(q.runWrapper, kRunWrapper);
        QCOMPARE(q.probe, kProbePath);
        // socket paths stay far below the 108-byte limit
        QVERIFY(p.socketPath(u"0123456789abcdef"_s).toUtf8().size() < 108);
        // an unset XDG_RUNTIME_DIR gives an empty runtime base
        const QByteArray runtime = qgetenv("XDG_RUNTIME_DIR");
        qunsetenv("XDG_RUNTIME_DIR");
        const Paths r = Paths::fromEnvironment();
        qputenv("XDG_RUNTIME_DIR", runtime);
        QVERIFY(r.runtimeBase.isEmpty());
    }

    void constants()
    {
        QCOMPARE(kAppletId, u"io.github.cir0cuit.superlaunchbox"_s);
        QCOMPARE(kComponentName, kAppletId);
        QCOMPARE(kUnitPrefix, u"app-superlaunchbox-"_s);
        QCOMPARE(kRootPrefix, u"superlaunchbox-"_s);
        QCOMPARE(kApiVersion, SLB_API_VERSION);
        QVERIFY(kHelperPath.endsWith(u"/superlaunchbox/slb-root-helper"_s));
        QVERIFY(kRunWrapper.endsWith(u"/superlaunchbox/slb-run"_s));
        QVERIFY(kProbePath.endsWith(u"/superlaunchbox/slb-probe"_s));
        QVERIFY(kPolicyFile.endsWith(u"/polkit-1/actions/io.github.cir0cuit.superlaunchbox.policy"_s));
    }

    void writeFileAtomic()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString path = dir.filePath(u"state.json"_s);
        QVERIFY(SLB::writeFileAtomic(path, "{\"v\":1}", 0600));
        QCOMPARE(modeOf(path), 0600);
        QFile file(path);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), QByteArray("{\"v\":1}"));
        file.close();
        // rewriting replaces the content and applies the new mode
        QVERIFY(SLB::writeFileAtomic(path, "x", 0644));
        QCOMPARE(modeOf(path), 0644);
        QVERIFY(SLB::writeFileAtomic(path, "y", 0600));
        QCOMPARE(modeOf(path), 0600);
        // a missing directory is an error (the helper never creates directories)
        QVERIFY(!SLB::writeFileAtomic(dir.filePath(u"missing/state.json"_s), "x", 0600));
        // no temporary files are left behind
        QCOMPARE(QDir(dir.path()).entryList(QDir::Files | QDir::Hidden), QStringList{u"state.json"_s});
    }

    void readJsonFile()
    {
        QTemporaryDir dir;
        const QString good = dir.filePath(u"good.json"_s);
        QVERIFY(SLB::writeFileAtomic(good, "{\"a\":[1,2]}", 0600));
        const auto doc = SLB::readJsonFile(good);
        QVERIFY(doc.has_value());
        QCOMPARE(doc->object().value(u"a"_s).toArray().size(), 2);
        QVERIFY(!SLB::readJsonFile(good, 4).has_value()); // over the cap
        const QString bad = dir.filePath(u"bad.json"_s);
        QVERIFY(SLB::writeFileAtomic(bad, "{not json", 0600));
        QVERIFY(!SLB::readJsonFile(bad).has_value());
        QVERIFY(!SLB::readJsonFile(dir.filePath(u"missing.json"_s)).has_value());
    }

    void variants()
    {
        QCOMPARE(SLB::fromVariant(QVariant()).type(), QJsonValue::Undefined);
        QCOMPARE(SLB::fromVariant(QVariant(u"x"_s)).toString(), u"x"_s);
        QCOMPARE(SLB::fromVariant(QVariant(3)).toInt(), 3);
        QCOMPARE(SLB::toVariant(QJsonValue(true)).toBool(), true);
    }

    void compactJson()
    {
        QJsonObject a;
        a.insert(u"zeta"_s, 1);
        a.insert(u"alpha"_s, QJsonObject{{u"b"_s, 2}, {u"a"_s, 1}});
        QJsonObject b;
        b.insert(u"alpha"_s, QJsonObject{{u"a"_s, 1}, {u"b"_s, 2}});
        b.insert(u"zeta"_s, 1);
        QCOMPARE(SLB::compactJson(a), SLB::compactJson(b));
        QCOMPARE(SLB::compactJson(a), u"{\"alpha\":{\"a\":1,\"b\":2},\"zeta\":1}"_s);
        QCOMPARE(SLB::compactJson(QJsonObject()), u"{}"_s);
    }

    void elevationAvailable_data()
    {
        QTest::addColumn<QString>("method");
        QTest::addColumn<QString>("change");
        QTest::addColumn<bool>("ok");
        QTest::addColumn<QString>("reason");
        QTest::newRow("pkexec ok") << u"pkexec"_s << QString() << true << QString();
        QTest::newRow("sudo ok") << u"sudo"_s << QString() << true << QString();
        QTest::newRow("kdesu ok") << u"kdesu"_s << QString() << true << QString();
        QTest::newRow("run0 ok") << u"run0"_s << QString() << true << QString();
        QTest::newRow("unknown method") << u"doas"_s << QString() << false << u"S20"_s;
        QTest::newRow("empty method") << QString() << QString() << false << u"S20"_s;
        QTest::newRow("pkexec missing") << u"pkexec"_s << u"noPkexec"_s << false << u"S20"_s;
        QTest::newRow("sudo missing") << u"sudo"_s << u"noSudo"_s << false << u"S20"_s;
        QTest::newRow("kdesu missing") << u"kdesu"_s << u"noKdesu"_s << false << u"S20"_s;
        QTest::newRow("run0 missing") << u"run0"_s << u"noRun0"_s << false << u"S20"_s;
        QTest::newRow("run0 systemd 256") << u"run0"_s << u"systemd256"_s << false << u"S20"_s;
        QTest::newRow("run0 systemd 257") << u"run0"_s << u"systemd257"_s << true << QString();
        QTest::newRow("helper missing") << u"pkexec"_s << u"noHelper"_s << false << u"S21"_s;
        QTest::newRow("policy missing") << u"sudo"_s << u"noPolicy"_s << false << u"S21"_s;
        QTest::newRow("pkexec without setuid") << u"pkexec"_s << u"noSetuid"_s << false << u"S29"_s;
        QTest::newRow("sudo needs no setuid check") << u"sudo"_s << u"noSetuid"_s << true << QString();
        QTest::newRow("missing tool wins over helper") << u"pkexec"_s << u"noPkexec,noHelper"_s << false << u"S20"_s;
        QTest::newRow("helper wins over setuid") << u"pkexec"_s << u"noHelper,noSetuid"_s << false << u"S21"_s;
    }

    void elevationAvailable()
    {
        QFETCH(QString, method);
        QFETCH(QString, change);
        QFETCH(bool, ok);
        QFETCH(QString, reason);
        ToolSnapshot t = allTools();
        const QStringList changes = change.split(u',', Qt::SkipEmptyParts);
        for (const QString &c : changes) {
            if (c == u"noPkexec"_s) {
                t.pkexec.clear();
            } else if (c == u"noSudo"_s) {
                t.sudo.clear();
            } else if (c == u"noKdesu"_s) {
                t.kdesu.clear();
            } else if (c == u"noRun0"_s) {
                t.run0.clear();
            } else if (c == u"systemd256"_s) {
                t.systemdVersion = 256;
            } else if (c == u"systemd257"_s) {
                t.systemdVersion = 257;
            } else if (c == u"noHelper"_s) {
                t.helperInstalled = false;
            } else if (c == u"noPolicy"_s) {
                t.policyInstalled = false;
            } else if (c == u"noSetuid"_s) {
                t.pkexecSetuid = false;
            }
        }
        QString code = u"untouched"_s;
        QCOMPARE(t.elevationAvailable(method, &code), ok);
        QCOMPARE(code, reason);
        QCOMPARE(t.elevationAvailable(method), ok); // a null reason pointer is fine
    }

    void slbInterval()
    {
        const QByteArray saved = qgetenv("SLB_TEST_TIME_SCALE");
        qunsetenv("SLB_TEST_TIME_SCALE");
        QCOMPARE(SLB::slbInterval(30000), 30000);
        qputenv("SLB_TEST_TIME_SCALE", "0.01");
        QCOMPARE(SLB::slbInterval(30000), 300);
        QCOMPARE(SLB::slbInterval(10), 1); // minimum 1 ms
        QCOMPARE(SLB::slbInterval(0), 0); // zero timers stay zero timers
        qputenv("SLB_TEST_TIME_SCALE", "nonsense");
        QCOMPARE(SLB::slbInterval(500), 500);
        qputenv("SLB_TEST_TIME_SCALE", "-2");
        QCOMPARE(SLB::slbInterval(500), 500);
        if (saved.isNull()) {
            qunsetenv("SLB_TEST_TIME_SCALE");
        } else {
            qputenv("SLB_TEST_TIME_SCALE", saved);
        }
    }

    void testGuardRoot()
    {
        QCOMPARE(TestGuard::fixedPathRoot(), qEnvironmentVariable("SLB_TEST_ROOTFS"));
        QVERIFY(!TestGuard::fixedPathRoot().isEmpty());
    }
};

QTEST_GUILESS_MAIN(TestCommon)
#include "tst_common.moc"
