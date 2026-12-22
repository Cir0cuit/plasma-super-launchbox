// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_instanceregistry: InstanceRegistry with scratch Paths, a scratch config directory for
// *appletsrc files and a FakeSystemdClient.
//
//  * tokens: the wanted token when free; collisions in this process and through instances.json
//    with a live process (the test's parent process stands in for "another plasmashell"); a dead
//    pid or a foreign comm does not block a token;
//  * instances.json: entry fields, 0600, unknown keys kept, release / final removal;
//  * final removal: the state directory goes except login/ while login units remain, finished run
//    directories go, active ones stay; the login units left behind are reported at once;
//  * orphan sweep: appletsrc parsing (nested applet groups, other plugins, other hosts), orphan
//    tokens, orphanSinceMs, state directories kept 30 days unless removed, entries without
//    artifacts dropped, leftover login units, Keep and Remove.
//
// Fresh tokens (UnitNames::newToken) and login unit names (UnitNames::parse) are the real ones;
// loginElsewhere uses real LaunchboxInstance and ItemStore units. Timers run with
// SLB_TEST_TIME_SCALE=0.01.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QObject>
#include <QSignalSpy>
#include <QTest>

#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fakesystemd.h"
#include "fixtures.h"
#include "instanceregistry.h"
#include "itemstore.h"
#include "jsonutil.h"
#include "launchboxinstance.h"
#include "unitnames.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
constexpr qint64 kDayMs = 24LL * 60 * 60 * 1000;

int modeOf(const QString &path)
{
    struct stat st;
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

void writeFile(const QString &path, const QByteArray &bytes)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        f.write(bytes);
    }
}

QString commOf(qint64 pid)
{
    QFile f(u"/proc/%1/comm"_s.arg(pid));
    return f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll().trimmed()) : QString();
}
}

class TestInstanceRegistry : public QObject
{
    Q_OBJECT

    Paths m_paths;
    QString m_configDir;

    QJsonObject instancesJson() const
    {
        const std::optional<QJsonDocument> doc = readJsonFile(m_paths.instancesFile());
        return doc ? doc->object() : QJsonObject();
    }

    QJsonObject entry(const QString &token) const
    {
        return instancesJson().value(u"instances"_s).toObject().value(token).toObject();
    }

    void writeInstances(const QJsonObject &instances)
    {
        QDir().mkpath(m_paths.stateBase);
        QJsonObject root{{u"v"_s, 1}, {u"instances"_s, instances}};
        QVERIFY(writeFileAtomic(m_paths.instancesFile(), QJsonDocument(root).toJson(), 0600));
    }

    /// One appletsrc with our applet (token t1) nested in a panel, a foreign applet with a token-like
    /// value and a plasmawindowed file with token t2.
    void writeLayouts(const QString &t1, const QString &t2, const QString &foreignToken)
    {
        writeFile(m_configDir + u"/plasma-org.kde.plasma.desktop-appletsrc"_s,
                  "[ActionPlugins][0]\nRightButton;NoModifier=org.kde.contextmenu\n\n"
                  "[Containments][2][Applets][5]\nimmutability=1\nplugin=org.kde.plasma.systemtray\n\n"
                  "[Containments][2][Applets][5][Applets][9]\nplugin=io.github.cir0cuit.superlaunchbox\n\n"
                  "[Containments][2][Applets][5][Applets][9][Configuration][General]\ninstanceToken="
                  + t1.toUtf8()
                  + "\n\n"
                    "[Containments][3][Applets][7]\nplugin=org.kde.plasma.notes\n\n"
                    "[Containments][3][Applets][7][Configuration][General]\ninstanceToken="
                  + foreignToken.toUtf8() + "\n");
        writeFile(m_configDir + u"/plasmawindowed-appletsrc"_s,
                  "[Containments][1][Applets][1][Configuration][General]\ninstanceToken=" + t2.toUtf8()
                      + "\n\n[Containments][1][Applets][1]\nplugin=io.github.cir0cuit.superlaunchbox\n");
        writeFile(m_configDir + u"/kdeglobals"_s, "[Containments][1][Applets][1]\nplugin=io.github.cir0cuit.superlaunchbox\n");
    }

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.01");
        m_paths = Test::scratchPaths();
        m_configDir = QDir::homePath() + u"/layout-config"_s;
    }

    void init()
    {
        QDir(m_paths.stateBase).removeRecursively();
        QDir(m_paths.unitDir).removeRecursively();
        QDir(m_paths.runtimeBase).removeRecursively();
        QDir(m_configDir).removeRecursively();
        QDir().mkpath(m_configDir);
    }

    // Nothing touches the disk before a claim.
    void constructionDoesNoIo()
    {
        InstanceRegistry r(m_paths, m_configDir);
        QVERIFY(r.instances().isEmpty());
        QVERIFY(r.orphanTokens().isEmpty());
        QVERIFY(!QFileInfo::exists(m_paths.stateBase));
    }

    // The wanted token, entry fields, file mode, unknown keys kept.
    void claimWantedToken()
    {
        writeInstances({{u"keepme00"_s, QJsonObject{{u"custom"_s, u"x"_s}, {u"pid"_s, 999999999}, {u"host"_s, u"plasmashell"_s}}}});
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a;
        QSignalSpy changed(&r, &InstanceRegistry::instancesChanged);
        QCOMPARE(r.claimToken(&a, u"abcd1234"_s, 7), u"abcd1234"_s);
        QCOMPARE(changed.count(), 1);
        QCOMPARE(r.instance(u"abcd1234"_s), &a);
        QCOMPARE(r.instances(), QList<LaunchboxInstance *>{&a});
        QCOMPARE(r.claimToken(&a, u"zzzz0000"_s, 7), u"abcd1234"_s); // idempotent

        const QJsonObject e = entry(u"abcd1234"_s);
        QCOMPARE(e.value(u"host"_s).toString(), QCoreApplication::applicationName());
        QCOMPARE(e.value(u"pid"_s).toInteger(), qint64(::getpid()));
        QCOMPARE(e.value(u"plasmoidId"_s).toInt(), 7);
        QCOMPARE(e.value(u"removedMs"_s).toInteger(), 0);
        QCOMPARE(e.value(u"orphanSinceMs"_s).toInteger(), 0);
        QVERIFY(e.value(u"firstSeenMs"_s).toInteger() > 0);
        QVERIFY(e.value(u"lastSeenMs"_s).toInteger() > 0);
        QVERIFY(e.value(u"keptUnits"_s).isArray());
        QCOMPARE(instancesJson().value(u"v"_s).toInt(), 1);
        QCOMPARE(entry(u"keepme00"_s).value(u"custom"_s).toString(), u"x"_s); // unknown keys kept
        QCOMPARE(modeOf(m_paths.instancesFile()), 0600);
    }

    // A dead pid, a pid running something else, or our own pid never take a token.
    void staleEntriesDoNotTake()
    {
        writeInstances({
            {u"dead0001"_s, QJsonObject{{u"pid"_s, 999999999}, {u"host"_s, u"plasmashell"_s}, {u"plasmoidId"_s, 1}}},
            {u"comm0002"_s, QJsonObject{{u"pid"_s, qint64(::getppid())}, {u"host"_s, u"no-such-host-xyz"_s}, {u"plasmoidId"_s, 1}}},
            {u"self0003"_s, QJsonObject{{u"pid"_s, qint64(::getpid())}, {u"host"_s, QCoreApplication::applicationName()}, {u"plasmoidId"_s, 1}}},
        });
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a, b, c;
        QCOMPARE(r.claimToken(&a, u"dead0001"_s, 5), u"dead0001"_s);
        QCOMPARE(r.claimToken(&b, u"comm0002"_s, 5), u"comm0002"_s);
        QCOMPARE(r.claimToken(&c, u"self0003"_s, 5), u"self0003"_s);
    }

    // Collisions in this process and with another live process; invalid tokens.
    void collisions()
    {
        const qint64 parent = ::getppid();
        writeInstances({{u"live0001"_s, QJsonObject{{u"pid"_s, parent}, {u"host"_s, commOf(parent)}, {u"plasmoidId"_s, 99}}}});
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a, b, c, d;
        QCOMPARE(r.claimToken(&a, u"abcd1234"_s, 1), u"abcd1234"_s);
        const QString second = r.claimToken(&b, u"abcd1234"_s, 2); // a copied layout in this process
        QVERIFY(second != u"abcd1234"_s);
        QVERIFY(QRegularExpression(u"^[a-z0-9]{8}$"_s).match(second).hasMatch());
        const QString third = r.claimToken(&c, u"live0001"_s, 1); // used by another live process
        QVERIFY(third != u"live0001"_s);
        const QString fourth = r.claimToken(&d, u"Not-A-Token"_s, 4);
        QVERIFY(QRegularExpression(u"^[a-z0-9]{8}$"_s).match(fourth).hasMatch());
        QCOMPARE(r.instances().size(), 4);
    }

    // A held lock is retried by timer three times, then the update is skipped with a warning.
    void lockedFileIsSkipped()
    {
        QDir().mkpath(m_paths.stateBase);
        QLockFile lock(m_paths.instancesFile() + u".lock"_s);
        QVERIFY(lock.tryLock(0));
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a;
        QTest::ignoreMessage(QtWarningMsg, "instances.json is locked; update skipped");
        QCOMPARE(r.claimToken(&a, u"lock0001"_s, 1), u"lock0001"_s); // the file is advisory
        QTest::qWait(100);
        QVERIFY(!QFileInfo::exists(m_paths.instancesFile()));
        lock.unlock();
        r.release(&a, false);
        QVERIFY(QFileInfo::exists(m_paths.instancesFile()));
    }

    // release() updates the entry; a destroyed instance leaves the list.
    void release()
    {
        InstanceRegistry r(m_paths, m_configDir);
        auto a = std::make_unique<LaunchboxInstance>();
        LaunchboxInstance b;
        QCOMPARE(r.claimToken(a.get(), u"aaaa0001"_s, 1), u"aaaa0001"_s);
        QCOMPARE(r.claimToken(&b, u"bbbb0002"_s, 2), u"bbbb0002"_s);
        QCOMPARE(modeOf(m_paths.stateBase), 0700); // created by the registry
        QCOMPARE(modeOf(m_paths.instancesFile()), 0600);
        r.release(&b, false);
        QCOMPARE(r.instances(), QList<LaunchboxInstance *>{a.get()});
        QCOMPARE(r.instance(u"bbbb0002"_s), nullptr);
        QCOMPARE(entry(u"bbbb0002"_s).value(u"removedMs"_s).toInteger(), 0);
        QSignalSpy changed(&r, &InstanceRegistry::instancesChanged);
        a.reset();
        QCOMPARE(changed.count(), 1);
        QVERIFY(r.instances().isEmpty());
    }

    // With finalRemoval: state directory and finished run directories go; active runs stay.
    void finalRemoval()
    {
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a;
        const QString t = r.claimToken(&a, u"cccc0003"_s, 3);
        writeFile(m_paths.historyFile(t), "{}\n");
        writeFile(m_paths.runDir(t, u"1111111111111111"_s) + u"/final.json"_s, "{}");
        writeFile(m_paths.runDir(t, u"1111111111111111"_s) + u"/run.json"_s, "{}");
        writeFile(m_paths.runDir(t, u"2222222222222222"_s) + u"/run.json"_s, "{}");
        r.release(&a, true);
        QVERIFY(entry(t).value(u"removedMs"_s).toInteger() > 0);
        QTRY_VERIFY(!QFileInfo::exists(m_paths.stateDir(t)));
        QTRY_VERIFY(!QFileInfo::exists(m_paths.runDir(t, u"1111111111111111"_s)));
        QVERIFY(QFileInfo::exists(m_paths.runDir(t, u"2222222222222222"_s) + u"/run.json"_s));
    }

    // login/ stays while the token still has login units.
    void finalRemovalKeepsLogin()
    {
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a;
        const QString t = r.claimToken(&a, u"dddd0004"_s, 4);
        const QString itemId = u"0123456789ab"_s;
        writeFile(m_paths.unitDir + u'/' + UnitNames::loginUnit(t, itemId), "# Generated by Super Launchbox (widget dddd0004)\n");
        writeFile(m_paths.loginDir(t, itemId) + u"/output.log"_s, "x\n");
        writeFile(m_paths.historyFile(t), "{}\n");
        r.release(&a, true);
        QTRY_VERIFY(!QFileInfo::exists(m_paths.historyFile(t)));
        QVERIFY(QFileInfo::exists(m_paths.loginDir(t, itemId) + u"/output.log"_s));
    }

    // The last widget is removed. Its login units are reported at once (no other widget will
    // ever start a sweep), although Plasma has not written the layout without it yet.
    void finalRemovalReportsLoginUnits()
    {
        Test::FakeSystemdClient fake;
        InstanceRegistry r(m_paths, m_configDir);
        r.setSystemdForTesting(&fake);
        auto a = std::make_unique<LaunchboxInstance>();
        const QString t = r.claimToken(a.get(), u"last0001"_s, 1);
        QTest::qWait(700); // past the scaled automatic sweep: it does not come to the rescue
        writeLayouts(t, u"wind0002"_s, u"note0003"_s);
        const QString unit = UnitNames::loginUnit(t, u"0123456789ab"_s);
        writeFile(m_paths.unitDir + u'/' + unit, "# Generated by Super Launchbox (widget last0001)\n[Unit]\nDescription=Super Launchbox: Backup\n");
        QSignalSpy orphans(&r, &InstanceRegistry::orphansChanged);
        QSignalSpy requests(&r, &InstanceRegistry::loginRequestsChanged);
        r.release(a.get(), true);
        a.reset();
        QCOMPARE(requests.count(), 1);
        QTRY_COMPARE(orphans.count(), 1);
        QCOMPARE(r.orphanTokens(), QStringList{t});
        QCOMPARE(r.orphanLoginUnits().size(), 1);
        QCOMPARE(r.orphanLoginUnits().at(0).itemName, u"Backup"_s);
        QCOMPARE(fake.calls.size(), 0); // nothing goes without an answer
        // The answer "Remove" of the notification.
        r.removeOrphanLogin({t});
        QTRY_VERIFY(!QFileInfo::exists(m_paths.unitDir + u'/' + unit));
        QCOMPARE(fake.callsOf(u"disableUnitFiles"_s).size(), 1);
    }

    // Configured, live and orphan tokens; the 30-day rule.
    void sweepOrphans()
    {
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        writeLayouts(u"conf0001"_s, u"wind0002"_s, u"note0003"_s);
        for (const QString &t : {u"conf0001"_s, u"wind0002"_s, u"note0003"_s, u"gone0004"_s, u"old00005"_s, u"new00006"_s}) {
            QDir().mkpath(m_paths.stateDir(t));
        }
        QDir().mkpath(m_paths.stateBase + u"/not-a-token-dir"_s);
        writeInstances({
            {u"conf0001"_s, QJsonObject{{u"orphanSinceMs"_s, now - kDayMs}}},
            {u"gone0004"_s, QJsonObject{{u"removedMs"_s, now - 1000}}},
            {u"old00005"_s, QJsonObject{{u"orphanSinceMs"_s, now - 31 * kDayMs}}},
            {u"new00006"_s, QJsonObject{{u"orphanSinceMs"_s, now - kDayMs}}},
            {u"noart007"_s, QJsonObject{{u"pid"_s, 999999999}, {u"host"_s, u"plasmashell"_s}}},
            // A token of another live process (the test's parent stands in for plasmawindowed).
            {u"othr0009"_s, QJsonObject{{u"pid"_s, qint64(::getppid())}, {u"host"_s, commOf(::getppid())}}},
        });
        QDir().mkpath(m_paths.stateDir(u"othr0009"_s));
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance live;
        r.claimToken(&live, u"live0008"_s, 8);
        QSignalSpy orphans(&r, &InstanceRegistry::orphansChanged);
        r.sweepNow();
        QTRY_COMPARE(orphans.count(), 1);
        QCOMPARE(r.orphanTokens(), (QStringList{u"gone0004"_s, u"new00006"_s, u"noart007"_s, u"note0003"_s, u"old00005"_s}));
        QVERIFY(r.orphanLoginUnits().isEmpty());

        // Removed or unseen for 30 days → deleted; a recent orphan stays.
        QVERIFY(!QFileInfo::exists(m_paths.stateDir(u"gone0004"_s)));
        QVERIFY(!QFileInfo::exists(m_paths.stateDir(u"old00005"_s)));
        QVERIFY(QFileInfo::exists(m_paths.stateDir(u"new00006"_s)));
        QVERIFY(QFileInfo::exists(m_paths.stateDir(u"note0003"_s)));
        QVERIFY(QFileInfo::exists(m_paths.stateDir(u"conf0001"_s)));
        QVERIFY(QFileInfo::exists(m_paths.stateDir(u"wind0002"_s)));
        QVERIFY(QFileInfo::exists(m_paths.stateBase + u"/not-a-token-dir"_s));

        // orphanSinceMs set (removedMs or now), reset for configured tokens; entries without
        // artifacts dropped.
        QTRY_COMPARE(entry(u"conf0001"_s).value(u"orphanSinceMs"_s).toInteger(), 0);
        const qint64 noteSince = entry(u"note0003"_s).value(u"orphanSinceMs"_s).toInteger();
        QVERIFY(noteSince >= now);
        QCOMPARE(entry(u"gone0004"_s).value(u"orphanSinceMs"_s).toInteger(), 0); // dropped below
        QCOMPARE(entry(u"new00006"_s).value(u"orphanSinceMs"_s).toInteger(), now - kDayMs);
        const QJsonObject all = instancesJson().value(u"instances"_s).toObject();
        QVERIFY(!all.contains(u"noart007"_s));
        QVERIFY(!all.contains(u"gone0004"_s)); // its state directory went, so no artifact is left
        QVERIFY(!all.contains(u"old00005"_s));
        QVERIFY(all.contains(u"new00006"_s));
        QVERIFY(all.contains(u"live0008"_s));
        QVERIFY(all.contains(u"othr0009"_s));
        QVERIFY(QFileInfo::exists(m_paths.stateDir(u"othr0009"_s)));

        // The next sweep no longer sees the tokens whose artifacts are all gone; a third changes nothing.
        r.sweepNow();
        QTRY_COMPARE(orphans.count(), 2);
        QCOMPARE(r.orphanTokens(), (QStringList{u"new00006"_s, u"note0003"_s}));
        r.sweepNow();
        QTest::qWait(100);
        QCOMPARE(orphans.count(), 2);
    }

    // The automatic sweep 60 s (scaled) after the first claim.
    void automaticSweep()
    {
        QDir().mkpath(m_paths.stateDir(u"auto0001"_s));
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a;
        QSignalSpy orphans(&r, &InstanceRegistry::orphansChanged);
        r.claimToken(&a, u"live0001"_s, 1);
        QCOMPARE(orphans.count(), 0);
        QTRY_COMPARE(orphans.count(), 1);
        QCOMPARE(r.orphanTokens(), QStringList{u"auto0001"_s});
    }

    // Leftover login units, Keep and Remove.
    void orphanLoginUnits()
    {
        const QString t = u"left0001"_s;
        const QString unit = UnitNames::loginUnit(t, u"0123456789ab"_s);
        writeFile(m_paths.unitDir + u'/' + unit,
                  "# Generated by Super Launchbox (widget left0001) for /x. Edits are overwritten.\n[Unit]\nDescription=Super Launchbox: Backup %%1\n");
        writeFile(m_paths.loginDir(t, u"0123456789ab"_s) + u"/output.log"_s, "x\n");
        writeFile(m_paths.historyFile(t), "{}\n");
        writeInstances({{t, QJsonObject{{u"removedMs"_s, QDateTime::currentMSecsSinceEpoch()}}}});

        Test::FakeSystemdClient fake;
        InstanceRegistry r(m_paths, m_configDir);
        r.setSystemdForTesting(&fake);
        QCOMPARE(r.systemd(), &fake);
        QSignalSpy orphans(&r, &InstanceRegistry::orphansChanged);
        r.sweepNow();
        QTRY_COMPARE(orphans.count(), 1);
        QCOMPARE(r.orphanTokens(), QStringList{t});
        QCOMPARE(r.orphanLoginUnits().size(), 1);
        const OrphanLoginUnit u = r.orphanLoginUnits().at(0);
        QCOMPARE(u.token, t);
        QCOMPARE(u.unitName, unit);
        QCOMPARE(u.description, u"Super Launchbox: Backup %1"_s);
        QCOMPARE(u.itemName, u"Backup %1"_s);
        // The state directory goes, login/ stays while the unit exists.
        QVERIFY(!QFileInfo::exists(m_paths.historyFile(t)));
        QVERIFY(QFileInfo::exists(m_paths.loginDir(t, u"0123456789ab"_s) + u"/output.log"_s));
        QVERIFY(QFileInfo::exists(m_paths.unitDir + u'/' + unit)); // nothing deleted without an answer
        QCOMPARE(fake.calls.size(), 0);

        // Keep: stored, no longer listed, still an orphan token.
        r.keepOrphanLogin({t, u"live9999"_s});
        QCOMPARE(orphans.count(), 2);
        QVERIFY(r.orphanLoginUnits().isEmpty());
        QCOMPARE(entry(t).value(u"keptUnits"_s).toArray(), QJsonArray{unit});
        r.sweepNow();
        QTest::qWait(100);
        QVERIFY(r.orphanLoginUnits().isEmpty());
        QCOMPARE(r.orphanTokens(), QStringList{t});

        // Remove: disable → delete → reload, then the state directory and the entry.
        r.removeOrphanLogin({t});
        QTRY_VERIFY(!QFileInfo::exists(m_paths.unitDir + u'/' + unit));
        QCOMPARE(fake.callsOf(u"disableUnitFiles"_s).size(), 1);
        QCOMPARE(fake.callsOf(u"disableUnitFiles"_s).at(0).names, QStringList{unit});
        QTRY_VERIFY(!QFileInfo::exists(m_paths.stateDir(t)));
        QTRY_VERIFY(!instancesJson().value(u"instances"_s).toObject().contains(t));
        QTRY_VERIFY(r.orphanTokens().isEmpty());
        // Running transient units of orphan tokens are never stopped.
        QCOMPARE(fake.callsOf(u"stopUnit"_s).size(), 0);
        QCOMPARE(fake.callsOf(u"killUnit"_s).size(), 0);
    }

    // removeOrphanLogin / keepOrphanLogin act only on orphan tokens.
    void answersOnlyForOrphans()
    {
        InstanceRegistry r(m_paths, m_configDir);
        Test::FakeSystemdClient fake;
        r.setSystemdForTesting(&fake);
        LaunchboxInstance a;
        r.claimToken(&a, u"live0001"_s, 1);
        QDir().mkpath(m_paths.stateDir(u"live0001"_s));
        r.removeOrphanLogin({u"live0001"_s, u""_s, u"../../x"_s});
        r.keepOrphanLogin({u"live0001"_s});
        QTest::qWait(50);
        QCOMPARE(fake.calls.size(), 0);
        QVERIFY(QFileInfo::exists(m_paths.stateDir(u"live0001"_s)));
    }

    // Duplicate: another live instance with runAtLogin for the same key.
    void loginElsewhere()
    {
        InstanceRegistry r(m_paths, m_configDir);
        LaunchboxInstance a, b;
        r.claimToken(&a, u"aaaa0001"_s, 1);
        r.claimToken(&b, u"bbbb0002"_s, 2);
        QCOMPARE(r.loginElsewhere(u"/x/tool"_s, u"aaaa0001"_s), QStringList());

        QVERIFY(b.store());
        b.store()->loadConfig({{u"itemOverrides"_s, uR"({"/x/tool":{"runAtLogin":{"enabled":true}}})"_s}}, 0);
        QCOMPARE(r.loginElsewhere(u"/x/tool"_s, u"aaaa0001"_s), QStringList{u"bbbb0002"_s});
        QCOMPARE(r.loginElsewhere(u"/x/tool"_s, u"bbbb0002"_s), QStringList());
        QCOMPARE(r.loginElsewhere(u"/x/other"_s, u"aaaa0001"_s), QStringList());
    }

    // shared() / setSharedForTesting.
    void sharedAccessor()
    {
        InstanceRegistry r(m_paths, m_configDir);
        InstanceRegistry::setSharedForTesting(&r);
        QCOMPARE(InstanceRegistry::shared(), &r);
        InstanceRegistry::setSharedForTesting(nullptr);
        QVERIFY(InstanceRegistry::shared() != &r);
        QCOMPARE(InstanceRegistry::shared(), InstanceRegistry::shared());
    }
};

QTEST_GUILESS_MAIN(TestInstanceRegistry)
#include "tst_instanceregistry.moc"
