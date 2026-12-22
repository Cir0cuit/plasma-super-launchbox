// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_xhostguard: XhostGuard against the xhost stub in script mode, emulating the X access list
// with a state file in the test home. Covered: a pre-existing grant is left alone, grant + verify,
// reference counting by scope name, revoke + verify, revokeFailed, the marker file (content, mode,
// removal), xhost missing, the 5 s timeout (scaled), the sweep with FakeSystemdClient and the
// destructor, which keeps the grant while a holder still runs.

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QSignalSpy>
#include <QTest>

#include <sys/stat.h>

#include "fakesystemd.h"
#include "paths.h"
#include "stubtools.h"
#include "xhostguard.h"

using namespace SLB;
using SLB::Test::FakeSystemdClient;

namespace
{
const QString kScopeA = QStringLiteral("superlaunchbox-tester-k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f.scope");
const QString kScopeB = QStringLiteral("superlaunchbox-tester-k3m9x2qa_77aa00bb11cc-1111222233334444.scope");

QString stateFile()
{
    return QFileInfo(qEnvironmentVariable("HOME")).absolutePath() + QStringLiteral("/xhost-state");
}

// grantWorks/revokeWorks false: the call answers but the list does not change (verification fails)
QByteArray emulator(bool grantWorks = true, bool revokeWorks = true, const QByteArray &before = {})
{
    QByteArray s = "#!/bin/sh\n# SPDX-License-Identifier: GPL-2.0-or-later\n";
    s += "f=\"$(dirname \"$HOME\")/xhost-state\"\ntouch \"$f\"\n" + before + "\n";
    s += "case $1 in\n";
    s += "'') echo 'access control enabled, only authorized clients can connect'; cat \"$f\" ;;\n";
    s += "+si:localuser:root) ";
    s += grantWorks ? "grep -qx 'SI:localuser:root' \"$f\" || echo 'SI:localuser:root' >>\"$f\"; " : "";
    s += "echo 'localuser:root being added to access control list' ;;\n";
    s += "-si:localuser:root) ";
    s += revokeWorks ? "grep -vx 'SI:localuser:root' \"$f\" >\"$f.tmp\"; mv \"$f.tmp\" \"$f\"; " : "";
    s += "echo 'localuser:root being removed from access control list' ;;\n";
    s += "esac\n";
    return s;
}

struct Acquired {
    bool called = false;
    bool ok = false;
    QString code;
};

std::function<void(bool, const QString &)> into(Acquired &a)
{
    return [&a](bool ok, const QString &code) {
        a.called = true;
        a.ok = ok;
        a.code = code;
    };
}

QStringList xhostCalls()
{
    QStringList out;
    for (const auto &c : SLB::Test::stubCalls(QStringLiteral("xhost"))) {
        out << (c.argv.isEmpty() ? QStringLiteral("list") : c.argv.join(u' '));
    }
    return out;
}

QJsonObject marker()
{
    QFile f(Paths::fromEnvironment().xhostMarker());
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QJsonDocument::fromJson(f.readAll()).object();
}
}

class TestXhostGuard : public QObject
{
    Q_OBJECT

    void useEmulator(const QByteArray &script)
    {
        static int n = 0;
        const QString path = SLB::Test::writeStubScript(QStringLiteral("xhost-%1").arg(++n), script);
        SLB::Test::setStubMode(QStringLiteral("xhost"), QStringLiteral("script:") + path);
    }

    void setList(const QByteArray &content)
    {
        QFile f(stateFile());
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write(content);
    }

    QByteArray list()
    {
        QFile f(stateFile());
        return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
    }

private Q_SLOTS:
    void init()
    {
        SLB::Test::resetStubLog();
        QFile::remove(stateFile());
        QFile::remove(Paths::fromEnvironment().xhostMarker());
        useEmulator(emulator());
        qunsetenv("SLB_TEST_TIME_SCALE");
    }

    void preexistingGrant()
    {
        setList("SI:localuser:root\n");
        XhostGuard g;
        QSignalSpy changed(&g, &XhostGuard::grantChanged);
        Acquired a;
        g.acquire(kScopeA, into(a));
        QTRY_VERIFY(a.called);
        QVERIFY(a.ok);
        QCOMPARE(xhostCalls(), QStringList{QStringLiteral("list")});
        QVERIFY(!g.granted());
        QCOMPARE(g.holders(), 1);
        QCOMPARE(marker().value(QStringLiteral("ours")).toBool(), false);
        g.release(kScopeA);
        QTRY_COMPARE(g.holders(), 0);
        QTest::qWait(100);
        QCOMPARE(xhostCalls(), QStringList{QStringLiteral("list")}); // never revoked
        QCOMPARE(list(), QByteArray("SI:localuser:root\n"));
        QVERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
        QCOMPARE(changed.count(), 0);
    }

    void grantAndRevoke()
    {
        XhostGuard g;
        QSignalSpy changed(&g, &XhostGuard::grantChanged);
        Acquired a, b;
        g.acquire(kScopeA, into(a));
        g.acquire(kScopeB, into(b)); // queued behind the first
        QTRY_VERIFY(a.called && b.called);
        QVERIFY(a.ok && b.ok);
        QCOMPARE(xhostCalls(), (QStringList{QStringLiteral("list"), QStringLiteral("+si:localuser:root"), QStringLiteral("list")}));
        QVERIFY(g.granted());
        QCOMPARE(g.holders(), 2);
        QCOMPARE(changed.count(), 1);
        QCOMPARE(changed.at(0).at(0).toBool(), true);
        // the marker file
        const QJsonObject m = marker();
        QCOMPARE(m.value(QStringLiteral("v")).toInt(), 1);
        QCOMPARE(m.value(QStringLiteral("display")).toString(), qEnvironmentVariable("DISPLAY"));
        QCOMPARE(m.value(QStringLiteral("ours")).toBool(), true);
        QCOMPARE(m.value(QStringLiteral("holders")).toArray().toVariantList(), (QVariantList{kScopeA, kScopeB}));
        QVERIFY(m.value(QStringLiteral("since")).toDouble() > 0);
        struct stat st{};
        QCOMPARE(::stat(QFile::encodeName(Paths::fromEnvironment().xhostMarker()).constData(), &st), 0);
        QCOMPARE(st.st_mode & 07777, mode_t(0600));
        // the same holder again: no xhost call
        Acquired again;
        g.acquire(kScopeA, into(again));
        QTRY_VERIFY(again.called);
        QCOMPARE(g.holders(), 2);
        // first release keeps the grant
        g.release(kScopeA);
        QTRY_COMPARE(g.holders(), 1);
        QVERIFY(g.granted());
        QCOMPARE(marker().value(QStringLiteral("holders")).toArray().toVariantList(), QVariantList{kScopeB});
        // unknown names are ignored
        g.release(QStringLiteral("superlaunchbox-tester-unknown.scope"));
        QTest::qWait(50);
        QCOMPARE(g.holders(), 1);
        // last release revokes and verifies
        g.release(kScopeB);
        QTRY_VERIFY(!g.granted());
        QCOMPARE(g.holders(), 0);
        QCOMPARE(xhostCalls().mid(3), (QStringList{QStringLiteral("-si:localuser:root"), QStringLiteral("list")}));
        QVERIFY(!list().contains("SI:localuser:root"));
        QVERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
        QCOMPARE(changed.count(), 2);
    }

    void grantNotVerified()
    {
        useEmulator(emulator(false, true));
        XhostGuard g;
        Acquired a;
        g.acquire(kScopeA, into(a));
        QTRY_VERIFY(a.called);
        QVERIFY(!a.ok);
        QCOMPARE(a.code, QStringLiteral("S31"));
        QCOMPARE(g.holders(), 0);
        QVERIFY(!g.granted());
        QVERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
    }

    void revokeFails()
    {
        useEmulator(emulator(true, false));
        XhostGuard g;
        QSignalSpy failed(&g, &XhostGuard::revokeFailed);
        Acquired a;
        g.acquire(kScopeA, into(a));
        QTRY_VERIFY(a.called);
        g.release(kScopeA);
        QVERIFY(failed.wait(5000));
        QVERIFY(!failed.at(0).at(0).toString().isEmpty());
        QCOMPARE(marker().value(QStringLiteral("ours")).toBool(), true); // kept for a later sweep
    }

    // A revoke that failed leaves our own grant in the access list. The next run that needs it
    // must not take it for somebody else's: it stays ours and goes away with that run.
    void leftoverOfAFailedRevokeStaysOurs()
    {
        useEmulator(emulator(true, false));
        XhostGuard g;
        QSignalSpy failed(&g, &XhostGuard::revokeFailed);
        Acquired a;
        g.acquire(kScopeA, into(a));
        QTRY_VERIFY(a.called);
        g.release(kScopeA);
        QVERIFY(failed.wait(5000));
        QVERIFY(list().contains("SI:localuser:root"));
        QVERIFY(g.granted());
        // xhost works again; the entry is still listed when the next holder comes
        useEmulator(emulator());
        Acquired b;
        g.acquire(kScopeB, into(b));
        QTRY_VERIFY(b.called);
        QVERIFY(b.ok);
        QCOMPARE(g.holders(), 1);
        QVERIFY(g.granted());
        QCOMPARE(marker().value(QStringLiteral("ours")).toBool(), true);
        QCOMPARE(marker().value(QStringLiteral("holders")).toArray().toVariantList(), QVariantList{kScopeB});
        g.release(kScopeB);
        QTRY_VERIFY(!g.granted());
        QCOMPARE(g.holders(), 0);
        QVERIFY(!list().contains("SI:localuser:root"));
        QVERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
    }

    // The grant was sent but the list that should confirm it got no answer: the start is told S31,
    // and the grant is taken back at once instead of staying behind unrecorded.
    void unverifiedGrantIsTakenBack_data()
    {
        QTest::addColumn<bool>("revokeWorks");
        QTest::newRow("revoked") << true;
        QTest::newRow("revoke fails too") << false;
    }

    void unverifiedGrantIsTakenBack()
    {
        QFETCH(bool, revokeWorks);
        // the first list after the grant fails once
        const QByteArray failOnce = "case $1 in\n"
                                    "+si:localuser:root) touch \"$f.sent\" ;;\n"
                                    "'') if [ -e \"$f.sent\" ] && [ ! -e \"$f.failed\" ]; then touch \"$f.failed\"; exit 1; fi ;;\n"
                                    "esac\n";
        QFile::remove(stateFile() + QStringLiteral(".sent"));
        QFile::remove(stateFile() + QStringLiteral(".failed"));
        useEmulator(emulator(true, revokeWorks, failOnce));
        XhostGuard g;
        QSignalSpy failed(&g, &XhostGuard::revokeFailed);
        Acquired a;
        g.acquire(kScopeA, into(a));
        QTRY_VERIFY(a.called);
        QVERIFY(!a.ok);
        QCOMPARE(a.code, QStringLiteral("S31"));
        QCOMPARE(g.holders(), 0);
        QTRY_COMPARE(xhostCalls(), (QStringList{QStringLiteral("list"), QStringLiteral("+si:localuser:root"), QStringLiteral("list"),
                                                QStringLiteral("-si:localuser:root"), QStringLiteral("list")}));
        if (revokeWorks) {
            QTRY_VERIFY(!g.granted());
            QVERIFY(!list().contains("SI:localuser:root"));
            QVERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
            QCOMPARE(failed.count(), 0);
        } else {
            // still listed: recorded as ours, so the next release or the next start revokes it
            QTRY_COMPARE(failed.count(), 1);
            QVERIFY(list().contains("SI:localuser:root"));
            QVERIFY(g.granted());
            QCOMPARE(marker().value(QStringLiteral("ours")).toBool(), true);
            QVERIFY(marker().value(QStringLiteral("holders")).toArray().isEmpty());
        }
        QFile::remove(stateFile() + QStringLiteral(".sent"));
        QFile::remove(stateFile() + QStringLiteral(".failed"));
    }

    void xhostMissing()
    {
        const QByteArray path = qgetenv("PATH");
        qputenv("PATH", "/nonexistent");
        XhostGuard g;
        Acquired a;
        g.acquire(kScopeA, into(a));
        QVERIFY(!a.called); // answered later, never re-entrant
        QTRY_VERIFY(a.called);
        qputenv("PATH", path);
        QVERIFY(!a.ok);
        QCOMPARE(a.code, QStringLiteral("S31"));
        QVERIFY(SLB::Test::stubCalls().isEmpty());
    }

    void timeout()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.05"); // 5 s → 250 ms
        useEmulator(emulator(true, true, "sleep 10"));
        XhostGuard g;
        Acquired a;
        g.acquire(kScopeA, into(a));
        QTRY_VERIFY_WITH_TIMEOUT(a.called, 3000);
        QVERIFY(!a.ok);
        QCOMPARE(a.code, QStringLiteral("S31"));
        qunsetenv("SLB_TEST_TIME_SCALE");
    }

    // A guard destroyed while xhost still runs: its timeout must not call back into the gone guard,
    // and a hanging xhost is still stopped.
    void destroyedWhileXhostRuns()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.05"); // 5 s → 250 ms
        useEmulator(emulator(true, true, "sleep 10"));
        Acquired a;
        {
            XhostGuard g;
            g.acquire(kScopeA, into(a));
            QTRY_COMPARE(xhostCalls().size(), 1);
        }
        QTest::qWait(800); // well past the timeout
        QVERIFY(!a.called);
        qunsetenv("SLB_TEST_TIME_SCALE");
    }

    void sweepAdoptsActiveHolders()
    {
        setList("SI:localuser:root\n");
        QDir().mkpath(Paths::fromEnvironment().runtimeBase);
        QFile m(Paths::fromEnvironment().xhostMarker());
        QVERIFY(m.open(QIODevice::WriteOnly));
        m.write(QJsonDocument(QJsonObject{{QStringLiteral("v"), 1},
                                          {QStringLiteral("display"), qEnvironmentVariable("DISPLAY")},
                                          {QStringLiteral("ours"), true},
                                          {QStringLiteral("holders"), QJsonArray{kScopeA, kScopeB}},
                                          {QStringLiteral("since"), 1792396800000.0}})
                    .toJson());
        m.close();
        FakeSystemdClient fake;
        SystemdClient::UnitState a;
        a.name = kScopeA;
        a.loaded = true;
        a.activeState = QStringLiteral("active");
        a.subState = QStringLiteral("running");
        fake.setUnit(SystemdClient::Bus::System, a);
        XhostGuard g;
        g.setSystemdClient(&fake); // the sweep runs once afterwards
        QTRY_COMPARE(g.holders(), 1);
        QVERIFY(g.granted());
        const auto lists = fake.callsOf(QStringLiteral("listUnits"));
        QCOMPARE(lists.size(), 1);
        QCOMPARE(lists[0].bus, SystemdClient::Bus::System);
        QCOMPARE(lists[0].patterns, (QStringList{kScopeA, kScopeB}));
        QVERIFY(fake.isWatched(SystemdClient::Bus::System, kScopeA));
        QCOMPARE(marker().value(QStringLiteral("holders")).toArray().toVariantList(), QVariantList{kScopeA});
        QVERIFY(xhostCalls().isEmpty());
        // the adopted scope ends → released → revoked
        fake.removeUnit(SystemdClient::Bus::System, kScopeA);
        QTRY_VERIFY(!g.granted());
        QCOMPARE(g.holders(), 0);
        QCOMPARE(xhostCalls(), (QStringList{QStringLiteral("-si:localuser:root"), QStringLiteral("list")}));
        QVERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
        // sweep runs only once
        g.sweep();
        QTest::qWait(50);
        QCOMPARE(fake.callsOf(QStringLiteral("listUnits")).size(), 1);
    }

    void sweepRevokesLeftover()
    {
        setList("SI:localuser:root\n");
        QDir().mkpath(Paths::fromEnvironment().runtimeBase);
        QFile m(Paths::fromEnvironment().xhostMarker());
        QVERIFY(m.open(QIODevice::WriteOnly));
        m.write(QJsonDocument(QJsonObject{{QStringLiteral("v"), 1},
                                          {QStringLiteral("display"), qEnvironmentVariable("DISPLAY")},
                                          {QStringLiteral("ours"), true},
                                          {QStringLiteral("holders"), QJsonArray{kScopeA}},
                                          {QStringLiteral("since"), 1.0}})
                    .toJson());
        m.close();
        FakeSystemdClient fake; // nothing active
        XhostGuard g;
        g.setSystemdClient(&fake);
        QTRY_VERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
        QCOMPARE(xhostCalls(), (QStringList{QStringLiteral("-si:localuser:root"), QStringLiteral("list")}));
        QVERIFY(!list().contains("SI:localuser:root"));
    }

    void sweepOtherDisplay()
    {
        setList("SI:localuser:root\n");
        QDir().mkpath(Paths::fromEnvironment().runtimeBase);
        QFile m(Paths::fromEnvironment().xhostMarker());
        QVERIFY(m.open(QIODevice::WriteOnly));
        m.write(QJsonDocument(QJsonObject{{QStringLiteral("v"), 1},
                                          {QStringLiteral("display"), QStringLiteral(":77")},
                                          {QStringLiteral("ours"), true},
                                          {QStringLiteral("holders"), QJsonArray{kScopeA}},
                                          {QStringLiteral("since"), 1.0}})
                    .toJson());
        m.close();
        FakeSystemdClient fake;
        XhostGuard g;
        g.setSystemdClient(&fake);
        QTRY_VERIFY(!QFile::exists(Paths::fromEnvironment().xhostMarker()));
        QVERIFY(xhostCalls().isEmpty()); // another X server: nothing to revoke there
        QVERIFY(fake.callsOf(QStringLiteral("listUnits")).isEmpty());
        QCOMPARE(list(), QByteArray("SI:localuser:root\n"));
    }

    void destructorKeepsActiveGrant()
    {
        {
            XhostGuard g;
            Acquired a;
            g.acquire(kScopeA, into(a));
            QTRY_VERIFY(a.called);
            QVERIFY(g.granted());
        }
        // the root GUI item still runs; grant and marker stay
        QVERIFY(list().contains("SI:localuser:root"));
        QCOMPARE(marker().value(QStringLiteral("holders")).toArray().toVariantList(), QVariantList{kScopeA});
    }

    void sharedInstance()
    {
        XhostGuard local;
        XhostGuard::setSharedForTesting(&local);
        QCOMPARE(XhostGuard::shared(), &local);
        XhostGuard::setSharedForTesting(nullptr);
    }
};

QTEST_GUILESS_MAIN(TestXhostGuard)
#include "tst_xhostguard.moc"
