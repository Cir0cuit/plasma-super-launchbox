// SPDX-License-Identifier: GPL-2.0-or-later
//
// DBusSystemdClient against a fake org.freedesktop.systemd1 manager: the fake is a
// QDBusVirtualObject registered by the test on the private session bus of dbus-run-session, and on
// a second private dbus-daemon that the test starts and exports as the system bus. Covered:
// availability following the name, Subscribe once per bus, StartTransientUnit marshalling
// (ssa(sv)a(sa(sv)), the a(sasas) ExecStartEx, value types), unit object path escaping,
// PropertiesChanged merging, refresh on final-looking states, invalidated properties and
// JobRemoved, UnitRemoved, signals from other senders ignored, ListUnitsByPatterns + GetAll,
// GetUnit (NoSuchUnit → nullopt without touching the unit path), every other call with its
// arguments, errors, "no answer" kept apart from "gone", the password dialog allowed for StopUnit /
// KillUnit on the system bus only, and that no call blocks the event loop. Not covered: that those
// two calls outlast QtDBus's 25 s timeout.

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusVariant>
#include <QDBusVirtualObject>
#include <QElapsedTimer>
#include <QProcess>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>
#include <QTimer>

#include "dbussystemdclient.h"

using namespace SLB;
using Bus = SystemdClient::Bus;
using UnitState = SystemdClient::UnitState;

namespace TestDBus
{
struct UnitInfo {
    QString name, description, load, active, sub, following;
    QDBusObjectPath path;
    uint jobId = 0;
    QString jobType;
    QDBusObjectPath jobPath;
};

QDBusArgument &operator<<(QDBusArgument &arg, const UnitInfo &u)
{
    arg.beginStructure();
    arg << u.name << u.description << u.load << u.active << u.sub << u.following << u.path << u.jobId << u.jobType << u.jobPath;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, UnitInfo &u)
{
    arg.beginStructure();
    arg >> u.name >> u.description >> u.load >> u.active >> u.sub >> u.following >> u.path >> u.jobId >> u.jobType >> u.jobPath;
    arg.endStructure();
    return arg;
}
}
Q_DECLARE_METATYPE(TestDBus::UnitInfo)

namespace
{
const QString kService = QStringLiteral("org.freedesktop.systemd1");
const QString kRoot = QStringLiteral("/org/freedesktop/systemd1");
const QString kManager = QStringLiteral("org.freedesktop.systemd1.Manager");
const QString kProps = QStringLiteral("org.freedesktop.DBus.Properties");

/// systemd's bus-label escaping, written independently of the client.
QString unitPath(const QString &name)
{
    QString out;
    const QByteArray b = name.toUtf8();
    for (int i = 0; i < b.size(); ++i) {
        const char c = b.at(i);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
            out += QLatin1Char(c);
        } else {
            out += QLatin1Char('_') + QString::number(uchar(c), 16).rightJustified(2, QLatin1Char('0'));
        }
    }
    return kRoot + QStringLiteral("/unit/") + out;
}

struct FakeUnit {
    QString name;
    QString active = QStringLiteral("active"), sub = QStringLiteral("running"), load = QStringLiteral("loaded"), result = QStringLiteral("success");
    int code = 0, status = 0;
    uint mainPid = 0;
    qulonglong activeEnter = 0, inactiveEnter = 0;
    QString cgroup;
};

struct Received {
    QString member, path, interface, signature, sender;
    QVariantList args;
    bool interactive = false; // ALLOW_INTERACTIVE_AUTHORIZATION
};

struct Prop {
    QString name, signature;
    QVariant value;
};

class FakeManager : public QDBusVirtualObject
{
public:
    FakeManager(const QString &address, const QString &connectionName)
        : conn(QDBusConnection::connectToBus(address, connectionName))
    {
    }

    ~FakeManager() override
    {
        conn.unregisterObject(kRoot, QDBusConnection::UnregisterTree);
        QDBusConnection::disconnectFromBus(conn.name());
    }

    bool claim()
    {
        return conn.registerVirtualObject(kRoot, this, QDBusConnection::SubPath) && conn.registerService(kService);
    }

    QString introspect(const QString &) const override
    {
        return {};
    }

    bool handleMessage(const QDBusMessage &msg, const QDBusConnection &) override
    {
        received.append(Received{msg.member(), msg.path(), msg.interface(), msg.signature(), msg.service(), msg.arguments(), msg.isInteractiveAuthorizationAllowed()});
        const QString m = msg.member();
        const QVariantList a = msg.arguments();
        const QString failure = failures.value(m == QLatin1String("GetAll") ? m + QLatin1Char(' ') + a.value(0).toString() : m);
        if (!failure.isEmpty()) {
            error(msg, failure, QStringLiteral("no answer"));
            return true;
        }
        if (msg.interface() == kProps && m == QLatin1String("GetAll")) {
            const QString name = nameForPath(msg.path());
            if (!units.contains(name)) {
                error(msg, QStringLiteral("org.freedesktop.DBus.Error.UnknownObject"), QStringLiteral("no such object"));
                return true;
            }
            const FakeUnit &u = units[name];
            QVariantMap map;
            if (a.value(0).toString() == QLatin1String("org.freedesktop.systemd1.Unit")) {
                map = {{QStringLiteral("Id"), u.name},
                       {QStringLiteral("LoadState"), u.load},
                       {QStringLiteral("ActiveState"), u.active},
                       {QStringLiteral("SubState"), u.sub},
                       {QStringLiteral("ActiveEnterTimestamp"), QVariant::fromValue<qulonglong>(u.activeEnter)},
                       {QStringLiteral("InactiveEnterTimestamp"), QVariant::fromValue<qulonglong>(u.inactiveEnter)}};
            } else {
                map = {{QStringLiteral("Result"), u.result},
                       {QStringLiteral("ExecMainCode"), u.code},
                       {QStringLiteral("ExecMainStatus"), u.status},
                       {QStringLiteral("MainPID"), QVariant::fromValue<uint>(u.mainPid)},
                       {QStringLiteral("ControlGroup"), u.cgroup}};
            }
            reply(msg, {map});
            return true;
        }
        if (msg.path() != kRoot || msg.interface() != kManager) {
            return false;
        }
        if (m == QLatin1String("Subscribe") || m == QLatin1String("Reload")) {
            reply(msg, {});
        } else if (m == QLatin1String("StartTransientUnit")) {
            startProps.append(decodeProps(a.value(2)));
            const QString name = a.value(0).toString();
            if (units.contains(name)) {
                error(msg, QStringLiteral("org.freedesktop.systemd1.UnitExists"), QStringLiteral("Unit %1 was already loaded").arg(name));
                return true;
            }
            FakeUnit u;
            u.name = name;
            units.insert(name, u);
            reply(msg, {QVariant::fromValue(QDBusObjectPath(kRoot + QStringLiteral("/job/1")))});
        } else if (m == QLatin1String("StopUnit") || m == QLatin1String("KillUnit") || m == QLatin1String("ResetFailedUnit")
                   || m == QLatin1String("GetUnit")) {
            const QString name = a.value(0).toString();
            if (!units.contains(name)) {
                error(msg, QStringLiteral("org.freedesktop.systemd1.NoSuchUnit"), QStringLiteral("Unit %1 not loaded.").arg(name));
                return true;
            }
            if (m == QLatin1String("GetUnit")) {
                reply(msg, {QVariant::fromValue(QDBusObjectPath(unitPath(name)))});
            } else if (m == QLatin1String("StopUnit")) {
                reply(msg, {QVariant::fromValue(QDBusObjectPath(kRoot + QStringLiteral("/job/2")))});
            } else {
                reply(msg, {});
            }
        } else if (m == QLatin1String("ListUnitsByPatterns")) {
            const QStringList patterns = a.value(1).toStringList();
            QList<TestDBus::UnitInfo> list;
            for (const FakeUnit &u : std::as_const(units)) {
                bool match = patterns.isEmpty();
                for (const QString &p : patterns) {
                    match = match
                        || QRegularExpression(QRegularExpression::wildcardToRegularExpression(p, QRegularExpression::NonPathWildcardConversion))
                               .match(u.name)
                               .hasMatch();
                }
                if (match) {
                    list.append(TestDBus::UnitInfo{u.name, QStringLiteral("Super Launchbox: x"), u.load, u.active, u.sub, QString(),
                                                   QDBusObjectPath(unitPath(u.name)), 0, QString(), QDBusObjectPath(QStringLiteral("/"))});
                }
            }
            reply(msg, {QVariant::fromValue(list)});
        } else if (m == QLatin1String("EnableUnitFiles")) {
            reply(msg, {true});
        } else if (m == QLatin1String("DisableUnitFiles")) {
            reply(msg, {});
        } else if (m == QLatin1String("GetUnitFileState")) {
            const QString state = fileStates.value(a.value(0).toString());
            if (state.isEmpty()) {
                error(msg, QStringLiteral("org.freedesktop.DBus.Error.FileNotFound"), QStringLiteral("No such file"));
                return true;
            }
            reply(msg, {state});
        } else {
            error(msg, QStringLiteral("org.freedesktop.DBus.Error.UnknownMethod"), m);
        }
        return true;
    }

    QString nameForPath(const QString &path) const
    {
        for (const FakeUnit &u : std::as_const(units)) {
            if (unitPath(u.name) == path) {
                return u.name;
            }
        }
        return {};
    }

    void reply(const QDBusMessage &msg, const QVariantList &args)
    {
        QDBusMessage r = msg.createReply(args);
        if (replyDelayMs > 0) {
            QTimer::singleShot(replyDelayMs, [c = conn, r]() mutable {
                c.send(r);
            });
        } else {
            conn.send(r);
        }
    }

    void error(const QDBusMessage &msg, const QString &name, const QString &text)
    {
        conn.send(msg.createErrorReply(name, text));
    }

    void emitProperties(const QString &unit, const QString &iface, const QVariantMap &changed, const QStringList &invalidated = {})
    {
        QDBusMessage s = QDBusMessage::createSignal(unitPath(unit), kProps, QStringLiteral("PropertiesChanged"));
        s << iface << changed << invalidated;
        conn.send(s);
    }

    void emitManager(const QString &member, const QVariantList &args)
    {
        QDBusMessage s = QDBusMessage::createSignal(kRoot, kManager, member);
        s.setArguments(args);
        conn.send(s);
    }

    QList<Received> receivedOf(const QString &member) const
    {
        QList<Received> out;
        for (const Received &r : received) {
            if (r.member == member) {
                out.append(r);
            }
        }
        return out;
    }

    static QList<Prop> decodeProps(const QVariant &v)
    {
        QList<Prop> out;
        const QDBusArgument arg = v.value<QDBusArgument>();
        arg.beginArray();
        while (!arg.atEnd()) {
            Prop p;
            QDBusVariant value;
            arg.beginStructure();
            arg >> p.name >> value;
            arg.endStructure();
            p.value = value.variant();
            if (p.value.canConvert<QDBusArgument>()) {
                p.signature = p.value.value<QDBusArgument>().currentSignature();
            } else {
                p.signature = QString::fromLatin1(QDBusMetaType::typeToSignature(p.value.metaType()));
            }
            out.append(p);
        }
        arg.endArray();
        return out;
    }

    QDBusConnection conn;
    QMap<QString, FakeUnit> units;
    QList<Received> received;
    QList<QList<Prop>> startProps;
    QHash<QString, QString> fileStates;
    QHash<QString, QString> failures; // member (GetAll: "GetAll <interface>") → error name
    int replyDelayMs = 0;
};

UnitSpec spec(const QString &name)
{
    UnitSpec s;
    s.name = name;
    s.description = QStringLiteral("Super Launchbox: Inkview");
    s.slice = QStringLiteral("app-superlaunchbox.slice");
    s.execArgv = {QStringLiteral("/bin/sh"), QStringLiteral("-c"), QStringLiteral("exit 0")};
    s.environment = {QStringLiteral("A=1")};
    s.outputMode = QStringLiteral("journal");
    s.syslogIdentifier = QStringLiteral("slb-x");
    s.nice = 5;
    s.memoryMax = 1024;
    s.restart = QStringLiteral("on-failure");
    s.restartUSec = 1000000;
    s.startLimitBurst = 3;
    return s;
}

struct DoneResult {
    bool called = false, ok = false;
    QString error, message;
};

std::shared_ptr<DoneResult> track(SystemdClient::Done *done)
{
    auto r = std::make_shared<DoneResult>();
    *done = [r](bool ok, const QString &error, const QString &message) {
        r->called = true;
        r->ok = ok;
        r->error = error;
        r->message = message;
    };
    return r;
}
}

class TestDBusSystemdClient : public QObject
{
    Q_OBJECT

private:
    std::unique_ptr<FakeManager> m_session;
    std::unique_ptr<FakeManager> m_system;
    QProcess m_systemDaemon;
    bool m_haveSystem = false;

private Q_SLOTS:
    void initTestCase()
    {
        QVERIFY2(!qEnvironmentVariable("SLB_TEST_PRIVATE_BUS").isEmpty(), "runs under dbus-run-session (DBUS test)");
        qDBusRegisterMetaType<TestDBus::UnitInfo>();
        qDBusRegisterMetaType<QList<TestDBus::UnitInfo>>();
        // a second private bus plays the system bus (before anything touches QDBusConnection::systemBus())
        const QString config = qEnvironmentVariable("SLB_BUILD_DIR") + QStringLiteral("/test/private-session-bus.conf");
        m_systemDaemon.setProgram(QStringLiteral("dbus-daemon"));
        m_systemDaemon.setArguments({QStringLiteral("--config-file=") + config, QStringLiteral("--nofork"), QStringLiteral("--print-address")});
        m_systemDaemon.start();
        if (m_systemDaemon.waitForStarted(5000) && m_systemDaemon.waitForReadyRead(5000)) {
            const QByteArray address = m_systemDaemon.readLine().trimmed();
            qputenv("DBUS_SYSTEM_BUS_ADDRESS", address);
            qputenv("SLB_TEST_PRIVATE_SYSTEM_BUS", address);
            m_system = std::make_unique<FakeManager>(QString::fromUtf8(address), QStringLiteral("fake-system"));
            m_haveSystem = m_system->conn.isConnected() && m_system->claim();
        }
        m_session = std::make_unique<FakeManager>(qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("fake-session"));
        QVERIFY(m_session->conn.isConnected());
    }

    void cleanupTestCase()
    {
        m_session.reset();
        m_system.reset();
        if (m_systemDaemon.state() != QProcess::NotRunning) {
            m_systemDaemon.kill();
            m_systemDaemon.waitForFinished(5000);
        }
    }

    void availabilityFollowsTheName()
    {
        DBusSystemdClient client;
        QSignalSpy changed(&client, &SystemdClient::availableChanged);
        QVERIFY(!client.available(Bus::Session)); // first use: nothing owns the name yet
        QTest::qWait(100);
        QVERIFY(!client.available(Bus::Session));
        QVERIFY(m_session->claim());
        QTRY_VERIFY(client.available(Bus::Session));
        QVERIFY(changed.size() >= 1);
        QTRY_COMPARE(m_session->receivedOf(QStringLiteral("Subscribe")).size(), 1);
        // other calls do not subscribe again
        bool gotIt = false;
        client.getUnitState(Bus::Session, QStringLiteral("x.service"), [&gotIt](std::optional<UnitState>) {
            gotIt = true;
        });
        QTRY_VERIFY(gotIt);
        QCOMPARE(m_session->receivedOf(QStringLiteral("Subscribe")).size(), 1);
    }

    void subscribeOncePerClientAndBus()
    {
        const qsizetype before = m_session->receivedOf(QStringLiteral("Subscribe")).size();
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::Session));
        QTRY_COMPARE(m_session->receivedOf(QStringLiteral("Subscribe")).size(), before + 1);
        client.available(Bus::Session);
        QTest::qWait(50);
        QCOMPARE(m_session->receivedOf(QStringLiteral("Subscribe")).size(), before + 1);
    }

    void startTransientUnitMarshalling()
    {
        DBusSystemdClient client;
        m_session->startProps.clear();
        SystemdClient::Done done;
        auto r = track(&done);
        const QString name = QStringLiteral("app-superlaunchbox-tok12345_aaaaaaaaaaaa@0000000000000001.service");
        client.startTransientUnit(spec(name), done);
        QTRY_VERIFY(r->called);
        QVERIFY2(r->ok, qPrintable(r->error + QLatin1Char(' ') + r->message));
        const Received call = m_session->receivedOf(QStringLiteral("StartTransientUnit")).constLast();
        QCOMPARE(call.signature, QStringLiteral("ssa(sv)a(sa(sv))"));
        QCOMPARE(call.args.value(0).toString(), name);
        QCOMPARE(call.args.value(1).toString(), QStringLiteral("fail"));
        const QList<Prop> props = m_session->startProps.constLast();
        QStringList names;
        QHash<QString, Prop> byName;
        for (const Prop &p : props) {
            names.append(p.name);
            byName.insert(p.name, p);
        }
        QCOMPARE(names,
                 QStringList({QStringLiteral("Description"),
                              QStringLiteral("Slice"),
                              QStringLiteral("ExecStartEx"),
                              QStringLiteral("Type"),
                              QStringLiteral("ExitType"),
                              QStringLiteral("RemainAfterExit"),
                              QStringLiteral("Environment"),
                              QStringLiteral("StandardInput"),
                              QStringLiteral("StandardOutput"),
                              QStringLiteral("StandardError"),
                              QStringLiteral("SyslogIdentifier"),
                              QStringLiteral("TimeoutStopUSec"),
                              QStringLiteral("Nice"),
                              QStringLiteral("MemoryMax"),
                              QStringLiteral("Restart"),
                              QStringLiteral("RestartUSec"),
                              QStringLiteral("StartLimitBurst")}));
        QCOMPARE(byName.value(QStringLiteral("Description")).signature, QStringLiteral("s"));
        QCOMPARE(byName.value(QStringLiteral("RemainAfterExit")).signature, QStringLiteral("b"));
        QCOMPARE(byName.value(QStringLiteral("Environment")).signature, QStringLiteral("as"));
        QCOMPARE(byName.value(QStringLiteral("TimeoutStopUSec")).signature, QStringLiteral("t"));
        QCOMPARE(byName.value(QStringLiteral("Nice")).signature, QStringLiteral("i"));
        QCOMPARE(byName.value(QStringLiteral("MemoryMax")).signature, QStringLiteral("t"));
        QCOMPARE(byName.value(QStringLiteral("StartLimitBurst")).signature, QStringLiteral("u"));
        QCOMPARE(byName.value(QStringLiteral("ExecStartEx")).signature, QStringLiteral("a(sasas)"));
        // the command: (argv[0], argv, ["no-env-expand"])
        const QDBusArgument exec = byName.value(QStringLiteral("ExecStartEx")).value.value<QDBusArgument>();
        QString path;
        QStringList argv, flags;
        exec.beginArray();
        exec.beginStructure();
        exec >> path >> argv >> flags;
        exec.endStructure();
        QVERIFY(exec.atEnd());
        exec.endArray();
        QCOMPARE(path, QStringLiteral("/bin/sh"));
        QCOMPARE(argv, spec(name).execArgv);
        QCOMPARE(flags, QStringList{QStringLiteral("no-env-expand")});
        // the aux list is empty
        QCOMPARE(call.args.value(3).value<QDBusArgument>().currentSignature(), QStringLiteral("a(sa(sv))"));

        // UnitExists is reported with its D-Bus name
        SystemdClient::Done again;
        auto r2 = track(&again);
        client.startTransientUnit(spec(name), again);
        QTRY_VERIFY(r2->called);
        QVERIFY(!r2->ok);
        QCOMPARE(r2->error, QStringLiteral("org.freedesktop.systemd1.UnitExists"));
        QVERIFY(r2->message.contains(name));
    }

    void objectPathEscapingAndPropertiesChanged()
    {
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::Session));
        QSignalSpy changed(&client, &SystemdClient::unitChanged);
        const QString name = QStringLiteral("app-superlaunchbox-tok12345_aaaaaaaaaa02@0000000000000002.service");
        QCOMPARE(unitPath(name),
                 QStringLiteral("/org/freedesktop/systemd1/unit/app_2dsuperlaunchbox_2dtok12345_5faaaaaaaaaa02_400000000000000002_2eservice"));
        FakeUnit u;
        u.name = name;
        m_session->units.insert(name, u);
        client.watchUnit(Bus::Session, name);
        QTest::qWait(50); // AddMatch reaches the daemon
        m_session->emitProperties(name, QStringLiteral("org.freedesktop.systemd1.Unit"),
                                  {{QStringLiteral("ActiveState"), QStringLiteral("active")}, {QStringLiteral("SubState"), QStringLiteral("running")}});
        QTRY_COMPARE(changed.size(), 1);
        UnitState st = changed.constLast().at(1).value<UnitState>();
        QCOMPARE(st.name, name);
        QCOMPARE(st.activeState, QStringLiteral("active"));
        QCOMPARE(st.subState, QStringLiteral("running"));
        QCOMPARE(changed.constLast().at(0).value<Bus>(), Bus::Session);
        // the type interface merges into the same cached state
        m_session->emitProperties(name, QStringLiteral("org.freedesktop.systemd1.Service"),
                                  {{QStringLiteral("MainPID"), QVariant::fromValue<uint>(42)}, {QStringLiteral("ExecMainCode"), 0}});
        QTRY_COMPARE(changed.size(), 2);
        st = changed.constLast().at(1).value<UnitState>();
        QCOMPARE(st.mainPid, 42u);
        QCOMPARE(st.activeState, QStringLiteral("active"));
        // a digit first is escaped too
        QCOMPARE(unitPath(QStringLiteral("1x.service")), QStringLiteral("/org/freedesktop/systemd1/unit/_31x_2eservice"));
        const QString digit = QStringLiteral("1x.service");
        FakeUnit d;
        d.name = digit;
        m_session->units.insert(digit, d);
        client.watchUnit(Bus::Session, digit);
        QTest::qWait(50);
        m_session->emitProperties(digit, QStringLiteral("org.freedesktop.systemd1.Unit"), {{QStringLiteral("ActiveState"), QStringLiteral("activating")}});
        QTRY_COMPARE(changed.size(), 3);
        QCOMPARE(changed.constLast().at(1).value<UnitState>().name, digit);
        // unwatched units are quiet
        client.unwatchUnit(Bus::Session, digit);
        QTest::qWait(50);
        m_session->emitProperties(digit, QStringLiteral("org.freedesktop.systemd1.Unit"), {{QStringLiteral("ActiveState"), QStringLiteral("active")}});
        QTest::qWait(100);
        QCOMPARE(changed.size(), 3);
    }

    // One client serves every RunTracker and XhostGuard: a unit two of them watch stays watched
    // until both gave their watch back (the first unwatch must not cut off the other watcher).
    void watchesAreCountedPerUnit()
    {
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::Session));
        QSignalSpy changed(&client, &SystemdClient::unitChanged);
        QSignalSpy removed(&client, &SystemdClient::unitRemoved);
        const QString name = QStringLiteral("app-superlaunchbox-tok12345_aaaaaaaaaa09@0000000000000009.service");
        FakeUnit u;
        u.name = name;
        m_session->units.insert(name, u);
        client.watchUnit(Bus::Session, name); // one watcher
        client.watchUnit(Bus::Session, name); // another one
        QTest::qWait(50);
        client.unwatchUnit(Bus::Session, name); // the first is done with it
        QTest::qWait(50);
        m_session->emitProperties(name, QStringLiteral("org.freedesktop.systemd1.Unit"),
                                  {{QStringLiteral("ActiveState"), QStringLiteral("active")}, {QStringLiteral("SubState"), QStringLiteral("running")}});
        QTRY_COMPARE(changed.size(), 1);
        QCOMPARE(changed.constLast().at(1).value<UnitState>().name, name);
        m_session->emitManager(QStringLiteral("UnitRemoved"), {name, QVariant::fromValue(QDBusObjectPath(unitPath(name)))});
        QTRY_COMPARE(removed.size(), 1);
        // the last watcher gone: quiet, and one more unwatch than watches changes nothing
        client.unwatchUnit(Bus::Session, name);
        client.unwatchUnit(Bus::Session, name);
        QTest::qWait(50);
        m_session->emitProperties(name, QStringLiteral("org.freedesktop.systemd1.Unit"), {{QStringLiteral("ActiveState"), QStringLiteral("deactivating")}});
        m_session->emitManager(QStringLiteral("UnitRemoved"), {name, QVariant::fromValue(QDBusObjectPath(unitPath(name)))});
        QTest::qWait(100);
        QCOMPARE(changed.size(), 1);
        QCOMPARE(removed.size(), 1);
        // watched again after that: a fresh watch
        client.watchUnit(Bus::Session, name);
        QTest::qWait(50);
        m_session->emitProperties(name, QStringLiteral("org.freedesktop.systemd1.Unit"), {{QStringLiteral("ActiveState"), QStringLiteral("active")}});
        QTRY_COMPARE(changed.size(), 2);
        client.unwatchUnit(Bus::Session, name);
        m_session->units.remove(name);
    }

    void finalLookingStateIsRefreshed()
    {
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::Session));
        QSignalSpy changed(&client, &SystemdClient::unitChanged);
        const QString name = QStringLiteral("app-superlaunchbox-tok12345_aaaaaaaaaa03@0000000000000003.service");
        FakeUnit u;
        u.name = name;
        u.active = QStringLiteral("failed");
        u.sub = QStringLiteral("failed");
        u.result = QStringLiteral("exit-code");
        u.code = 1;
        u.status = 7;
        u.cgroup = QStringLiteral("/user.slice/x");
        m_session->units.insert(name, u);
        client.watchUnit(Bus::Session, name);
        QTest::qWait(50);
        m_session->received.clear();
        // the Unit interface says "failed" before the Service interface sent the exit status
        m_session->emitProperties(name, QStringLiteral("org.freedesktop.systemd1.Unit"),
                                  {{QStringLiteral("ActiveState"), QStringLiteral("failed")}, {QStringLiteral("SubState"), QStringLiteral("failed")}});
        QTRY_COMPARE(changed.size(), 1);
        const UnitState st = changed.constLast().at(1).value<UnitState>();
        QCOMPARE(st.execMainCode, 1);
        QCOMPARE(st.execMainStatus, 7);
        QCOMPARE(st.controlGroup, QStringLiteral("/user.slice/x"));
        QCOMPARE(st.result, QStringLiteral("exit-code"));
        QVERIFY(!m_session->receivedOf(QStringLiteral("GetUnit")).isEmpty());
        QCOMPARE(m_session->receivedOf(QStringLiteral("GetAll")).size(), 2); // Unit + Service
        // invalidated properties → fetched again
        m_session->emitProperties(name, QStringLiteral("org.freedesktop.systemd1.Unit"), {}, {QStringLiteral("ActiveState")});
        QTRY_COMPARE(changed.size(), 2);
        QCOMPARE(m_session->receivedOf(QStringLiteral("GetAll")).size(), 4);
        // JobRemoved of a watched unit → fetched again
        m_session->emitManager(QStringLiteral("JobRemoved"), {uint(7), QVariant::fromValue(QDBusObjectPath(kRoot + QStringLiteral("/job/7"))), name,
                                                                QStringLiteral("done")});
        QTRY_COMPARE(changed.size(), 3);
    }

    void unitRemovedAndForeignSenders()
    {
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::Session));
        QSignalSpy removed(&client, &SystemdClient::unitRemoved);
        QSignalSpy changed(&client, &SystemdClient::unitChanged);
        const QString name = QStringLiteral("app-superlaunchbox-tok12345_aaaaaaaaaa04@0000000000000004.service");
        const QString other = QStringLiteral("not-watched.service");
        client.watchUnit(Bus::Session, name);
        QTest::qWait(50);
        m_session->emitManager(QStringLiteral("UnitRemoved"), {other, QVariant::fromValue(QDBusObjectPath(unitPath(other)))});
        m_session->emitManager(QStringLiteral("UnitRemoved"), {name, QVariant::fromValue(QDBusObjectPath(unitPath(name)))});
        QTRY_COMPARE(removed.size(), 1);
        QCOMPARE(removed.constFirst().at(1).toString(), name);
        // somebody else on the bus cannot fake unit state
        QDBusConnection spoof = QDBusConnection::connectToBus(qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("spoof"));
        QDBusMessage s = QDBusMessage::createSignal(unitPath(name), kProps, QStringLiteral("PropertiesChanged"));
        s << QStringLiteral("org.freedesktop.systemd1.Unit") << QVariantMap{{QStringLiteral("ActiveState"), QStringLiteral("failed")}} << QStringList();
        spoof.send(s);
        QDBusMessage r = QDBusMessage::createSignal(kRoot, kManager, QStringLiteral("UnitRemoved"));
        r << name << QVariant::fromValue(QDBusObjectPath(unitPath(name)));
        spoof.send(r);
        QTest::qWait(200);
        QCOMPARE(changed.size(), 0);
        QCOMPARE(removed.size(), 1);
        QDBusConnection::disconnectFromBus(QStringLiteral("spoof"));
    }

    void listUnits()
    {
        DBusSystemdClient client;
        for (int i = 1; i <= 2; ++i) {
            FakeUnit u;
            u.name = QStringLiteral("app-superlaunchbox-list0000_aaaaaaaaaaa%1@000000000000000%1.service").arg(i);
            u.code = 1;
            u.status = i;
            u.active = QStringLiteral("failed");
            m_session->units.insert(u.name, u);
        }
        FakeUnit other;
        other.name = QStringLiteral("unrelated.service");
        m_session->units.insert(other.name, other);
        QList<UnitState> got;
        bool called = false;
        client.listUnits(Bus::Session, {QStringLiteral("app-superlaunchbox-list0000_*")}, [&](QList<UnitState> units) {
            got = units;
            called = true;
        });
        QTRY_VERIFY(called);
        QCOMPARE(got.size(), 2);
        QCOMPARE(got.at(0).execMainCode, 1); // from GetAll
        QCOMPARE(got.at(1).execMainStatus, 2);
        QCOMPARE(got.at(0).activeState, QStringLiteral("failed"));
        QVERIFY(got.at(0).loaded);
        const Received call = m_session->receivedOf(QStringLiteral("ListUnitsByPatterns")).constLast();
        QCOMPARE(call.signature, QStringLiteral("asas"));
        QCOMPARE(call.args.value(0).toStringList(), QStringList());
        QCOMPARE(call.args.value(1).toStringList(), QStringList{QStringLiteral("app-superlaunchbox-list0000_*")});
        bool emptyCalled = false;
        client.listUnits(Bus::Session, {QStringLiteral("nothing-matches-*")}, [&](QList<UnitState> units) {
            emptyCalled = units.isEmpty();
        });
        QTRY_VERIFY(emptyCalled);
    }

    void getUnitState()
    {
        DBusSystemdClient client;
        m_session->received.clear();
        std::optional<UnitState> got = UnitState();
        bool called = false;
        client.getUnitState(Bus::Session, QStringLiteral("absent.service"), [&](std::optional<UnitState> st) {
            got = st;
            called = true;
        });
        QTRY_VERIFY(called);
        QVERIFY(!got.has_value());
        QVERIFY(m_session->receivedOf(QStringLiteral("GetAll")).isEmpty()); // the unit path is never touched
        FakeUnit u;
        u.name = QStringLiteral("present.scope");
        u.cgroup = QStringLiteral("/system.slice/present.scope");
        u.activeEnter = 123;
        m_session->units.insert(u.name, u);
        called = false;
        client.getUnitState(Bus::Session, u.name, [&](std::optional<UnitState> st) {
            got = st;
            called = true;
        });
        QTRY_VERIFY(called);
        QVERIFY(got.has_value());
        QCOMPARE(got->name, u.name);
        QCOMPARE(got->controlGroup, u.cgroup);
        QCOMPARE(got->activeEnterUSec, 123u);
        QVERIFY(got->loaded);
        QCOMPARE(m_session->receivedOf(QStringLiteral("GetAll")).constLast().args.value(0).toString(), QStringLiteral("org.freedesktop.systemd1.Scope"));
    }

    // A failed query says nothing about the unit; only NoSuchUnit / UnknownObject mean "gone".
    void noAnswerIsNotGone()
    {
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::Session));
        FakeUnit u;
        u.name = QStringLiteral("app-superlaunchbox-noansw00_aaaaaaaaaaaa@0000000000000001.service");
        m_session->units.insert(u.name, u);
        client.watchUnit(Bus::Session, u.name);
        QSignalSpy changed(&client, &SystemdClient::unitChanged);
        QSignalSpy removed(&client, &SystemdClient::unitRemoved);
        const QString noReply = QStringLiteral("org.freedesktop.DBus.Error.NoReply");
        const QStringList queries{QStringLiteral("GetUnit"), QStringLiteral("GetAll org.freedesktop.systemd1.Unit"),
                                  QStringLiteral("GetAll org.freedesktop.systemd1.Service")};
        for (const QString &query : queries) {
            m_session->failures = {{query, noReply}};
            std::optional<UnitState> got;
            bool called = false;
            client.getUnitState(Bus::Session, u.name, [&](std::optional<UnitState> st) {
                got = st;
                called = true;
            });
            // a watched unit is fetched again after a job
            m_session->emitManager(QStringLiteral("JobRemoved"), {uint(1), QVariant::fromValue(QDBusObjectPath(kRoot + QStringLiteral("/job/1"))), u.name,
                                                                  QStringLiteral("done")});
            QTRY_VERIFY(called);
            QVERIFY2(got.has_value(), qPrintable(query));
            QVERIFY2(!got->answered, qPrintable(query));
            QCOMPARE(got->name, u.name);
            QTest::qWait(100);
            QCOMPARE(changed.size(), 0);
            QCOMPARE(removed.size(), 0);
        }
        // the listing: of one unit, and as a whole
        QList<UnitState> listed;
        bool called = false;
        auto list = [&]() {
            called = false;
            client.listUnits(Bus::Session, {QStringLiteral("app-superlaunchbox-noansw00_*")}, [&](QList<UnitState> units) {
                listed = units;
                called = true;
            });
        };
        list();
        QTRY_VERIFY(called);
        QCOMPARE(listed.size(), 1);
        QVERIFY(!listed.constFirst().answered);
        QCOMPARE(listed.constFirst().activeState, QStringLiteral("active")); // from the listing itself
        m_session->failures = {{QStringLiteral("ListUnitsByPatterns"), noReply}};
        list();
        QTRY_VERIFY(called);
        QCOMPARE(listed.size(), 1);
        QVERIFY(!listed.constFirst().answered);
        QVERIFY(listed.constFirst().name.isEmpty());
        // answers again: the unit is there, then gone
        m_session->failures.clear();
        list();
        QTRY_VERIFY(called);
        QCOMPARE(listed.size(), 1);
        QVERIFY(listed.constFirst().answered);
        m_session->units.remove(u.name);
        m_session->emitManager(QStringLiteral("JobRemoved"), {uint(2), QVariant::fromValue(QDBusObjectPath(kRoot + QStringLiteral("/job/2"))), u.name,
                                                              QStringLiteral("done")});
        QTRY_COMPARE(removed.size(), 1);
    }

    void otherCalls()
    {
        DBusSystemdClient client;
        FakeUnit u;
        u.name = QStringLiteral("calls.service");
        m_session->units.insert(u.name, u);
        m_session->fileStates.insert(QStringLiteral("login.service"), QStringLiteral("enabled"));
        m_session->received.clear();
        QList<std::shared_ptr<DoneResult>> results;
        SystemdClient::Done d1, d2, d3, d4, d5, d6, d7;
        results << track(&d1) << track(&d2) << track(&d3) << track(&d4) << track(&d5) << track(&d6) << track(&d7);
        client.stopUnit(Bus::Session, u.name, d1);
        client.killUnit(Bus::Session, u.name, QStringLiteral("all"), 9, d2);
        client.resetFailedUnit(Bus::Session, u.name, d3);
        client.reload(d4);
        client.enableUnitFiles({QStringLiteral("login.service")}, d5);
        client.disableUnitFiles({QStringLiteral("login.service")}, d6);
        client.stopUnit(Bus::Session, QStringLiteral("absent.service"), d7);
        QString fileState = QStringLiteral("unset");
        QString missingState = QStringLiteral("unset");
        client.getUnitFileState(QStringLiteral("login.service"), [&](QString s) {
            fileState = s;
        });
        client.getUnitFileState(QStringLiteral("missing.service"), [&](QString s) {
            missingState = s;
        });
        for (const auto &r : results) {
            QTRY_VERIFY(r->called);
        }
        QTRY_COMPARE(fileState, QStringLiteral("enabled"));
        QTRY_COMPARE(missingState, QString());
        for (int i = 0; i < 6; ++i) {
            QVERIFY2(results.at(i)->ok, qPrintable(QString::number(i) + results.at(i)->error));
        }
        QVERIFY(!results.at(6)->ok);
        QCOMPARE(results.at(6)->error, QStringLiteral("org.freedesktop.systemd1.NoSuchUnit"));
        const Received stop = m_session->receivedOf(QStringLiteral("StopUnit")).constFirst();
        QCOMPARE(stop.signature, QStringLiteral("ss"));
        QCOMPARE(stop.args, QVariantList({u.name, QStringLiteral("replace")}));
        QVERIFY(!stop.interactive); // the user's own manager needs no password
        const Received kill = m_session->receivedOf(QStringLiteral("KillUnit")).constFirst();
        QCOMPARE(kill.signature, QStringLiteral("ssi"));
        QCOMPARE(kill.args.value(2).toInt(), 9);
        QCOMPARE(m_session->receivedOf(QStringLiteral("ResetFailedUnit")).constFirst().signature, QStringLiteral("s"));
        QCOMPARE(m_session->receivedOf(QStringLiteral("Reload")).size(), 1);
        const Received enable = m_session->receivedOf(QStringLiteral("EnableUnitFiles")).constFirst();
        QCOMPARE(enable.signature, QStringLiteral("asbb"));
        QCOMPARE(enable.args.value(1).toBool(), false); // runtime
        QCOMPARE(enable.args.value(2).toBool(), true); // force
        const Received disable = m_session->receivedOf(QStringLiteral("DisableUnitFiles")).constFirst();
        QCOMPARE(disable.signature, QStringLiteral("asb"));
        QCOMPARE(disable.args.value(1).toBool(), false);
    }

    void noCallBlocks()
    {
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::Session));
        m_session->replyDelayMs = 400;
        int ticks = 0;
        QTimer ticker;
        connect(&ticker, &QTimer::timeout, this, [&ticks]() {
            ++ticks;
        });
        ticker.start(10);
        QElapsedTimer clock;
        clock.start();
        SystemdClient::Done done;
        auto r = track(&done);
        client.startTransientUnit(spec(QStringLiteral("slow.service")), done);
        bool listed = false;
        client.listUnits(Bus::Session, {QStringLiteral("slow*")}, [&listed](QList<UnitState>) {
            listed = true;
        });
        bool got = false;
        client.getUnitState(Bus::Session, QStringLiteral("slow.service"), [&got](std::optional<UnitState>) {
            got = true;
        });
        QVERIFY(clock.elapsed() < 100); // the calls return at once
        QVERIFY(!r->called);
        QTRY_VERIFY(r->called);
        QTRY_VERIFY(listed);
        QTRY_VERIFY(got);
        QVERIFY(ticks >= 20); // the event loop kept running while the replies were pending
        m_session->replyDelayMs = 0;
    }

    void systemBus()
    {
        if (!m_haveSystem) {
            QSKIP("dbus-daemon could not start a second private bus");
        }
        DBusSystemdClient client;
        QTRY_VERIFY(client.available(Bus::System));
        QTRY_COMPARE(m_system->receivedOf(QStringLiteral("Subscribe")).size(), 1); // once for this bus as well
        const QString scope = QStringLiteral("superlaunchbox-alice-tok12345_aaaaaaaaaa05-0000000000000005.scope");
        FakeUnit u;
        u.name = scope;
        m_system->units.insert(scope, u);
        SystemdClient::Done done;
        auto r = track(&done);
        const qsizetype sessionStops = m_session->receivedOf(QStringLiteral("StopUnit")).size();
        client.stopUnit(Bus::System, scope, done);
        QTRY_VERIFY(r->called);
        QVERIFY(r->ok);
        QCOMPARE(m_system->receivedOf(QStringLiteral("StopUnit")).constLast().args.value(0).toString(), scope);
        QCOMPARE(m_session->receivedOf(QStringLiteral("StopUnit")).size(), sessionStops);
        QVERIFY(m_system->receivedOf(QStringLiteral("StopUnit")).constLast().interactive); // polkit may ask for the password
        SystemdClient::Done killed;
        auto k = track(&killed);
        client.killUnit(Bus::System, scope, QStringLiteral("all"), 9, killed);
        QTRY_VERIFY(k->called);
        QVERIFY(k->ok);
        QVERIFY(m_system->receivedOf(QStringLiteral("KillUnit")).constLast().interactive);
        // a signal nobody asked for just now (the SIGKILL after the time to stop) must not ask
        SystemdClient::Done quiet;
        auto q = track(&quiet);
        client.killUnit(Bus::System, scope, QStringLiteral("all"), 9, quiet, false);
        QTRY_VERIFY(q->called);
        QVERIFY(!m_system->receivedOf(QStringLiteral("KillUnit")).constLast().interactive);
        client.getUnitState(Bus::System, scope, {});
        QTRY_VERIFY(!m_system->receivedOf(QStringLiteral("GetUnit")).isEmpty());
        QVERIFY(!m_system->receivedOf(QStringLiteral("GetUnit")).constLast().interactive); // a query never asks
        QSignalSpy changed(&client, &SystemdClient::unitChanged);
        client.watchUnit(Bus::System, scope);
        QTest::qWait(50);
        m_system->emitProperties(scope, QStringLiteral("org.freedesktop.systemd1.Unit"), {{QStringLiteral("ActiveState"), QStringLiteral("deactivating")}});
        QTRY_COMPARE(changed.size(), 1);
        QCOMPARE(changed.constFirst().at(0).value<Bus>(), Bus::System);
        QList<UnitState> listed;
        bool called = false;
        client.listUnits(Bus::System, {QStringLiteral("superlaunchbox-alice-tok12345_*")}, [&](QList<UnitState> units) {
            listed = units;
            called = true;
        });
        QTRY_VERIFY(called);
        QCOMPARE(listed.size(), 1);
    }
};

QTEST_GUILESS_MAIN(TestDBusSystemdClient)
#include "tst_dbussystemdclient.moc"
