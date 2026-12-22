// SPDX-License-Identifier: GPL-2.0-or-later
//
// See dbussystemdclient.h. Implementation notes:
//
//  * Each bus is set up on first use (any call, including available()): the shared connection,
//    a QDBusServiceWatcher on org.freedesktop.systemd1, an async GetNameOwner, the manager
//    signals UnitNew / UnitRemoved / JobRemoved and one async Subscribe per manager owner.
//  * Signal matches carry no sender name (QtDBus would otherwise resolve the owner with a
//    blocking call); every signal is checked against the manager's unique name instead, so no
//    other peer can fake unit state.
//  * Watched units: PropertiesChanged on the escaped unit object path is merged into a cached
//    UnitState and emitted as unitChanged. When a change looks final for a service whose exit
//    status has not arrived yet, or properties were only invalidated, or a job of the unit
//    finished, the state is fetched again (GetUnit + GetAll) before it is emitted. UnitRemoved of
//    a watched unit becomes unitRemoved.
//  * getUnitState: GetUnit first (NoSuchUnit → nullopt) so that no "not-found" unit is created
//    by touching an object path; then GetAll of org.freedesktop.systemd1.Unit and of the type
//    interface (Service, Scope). listUnits: ListUnitsByPatterns([], patterns) + GetAll per unit.
//    Only an error that says so (saysGone) means that a unit is gone; any other one is "no answer".
//  * StopUnit and KillUnit on the system bus allow polkit to ask for the password and wait for the
//    user without a timeout (the bus answers when the manager goes away). killUnit with mayAsk =
//    false does not: it is for a signal nobody asked for just now, and is refused instead.
//  * Every call is async (asyncCall + QDBusPendingCallWatcher); Done callbacks run once on the
//    GUI thread. In test builds every call passes TestGuard::checkBus first; available() never
//    trips it (it reports false for a bus the test may not use).
//
// Test builds may use the system bus only when the test exported SLB_TEST_PRIVATE_SYSTEM_BUS equal
// to DBUS_SYSTEM_BUS_ADDRESS inside a DBUS test (a private bus started by tst_dbussystemdclient);
// everything else on the system bus still aborts the test.

#include "dbussystemdclient.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusServiceWatcher>
#include <QDBusVariant>
#include <QPointer>
#include <QTimer>

#include <limits>
#include <memory>

#include "slbglobal.h"
#include "testguard.h"

namespace SLB::DBusDetail
{
struct ExecCommandEx {
    QString path;
    QStringList argv;
    QStringList flags;
};

struct Property {
    QString name;
    QDBusVariant value;
};

struct AuxUnit {
    QString name;
    QList<Property> properties;
};

struct UnitListEntry {
    QString name, description, loadState, activeState, subState, following;
    QDBusObjectPath path;
    uint jobId = 0;
    QString jobType;
    QDBusObjectPath jobPath;
};

QDBusArgument &operator<<(QDBusArgument &arg, const ExecCommandEx &c)
{
    arg.beginStructure();
    arg << c.path << c.argv << c.flags;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, ExecCommandEx &c)
{
    arg.beginStructure();
    arg >> c.path >> c.argv >> c.flags;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const Property &p)
{
    arg.beginStructure();
    arg << p.name << p.value;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, Property &p)
{
    arg.beginStructure();
    arg >> p.name >> p.value;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const AuxUnit &u)
{
    arg.beginStructure();
    arg << u.name << u.properties;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, AuxUnit &u)
{
    arg.beginStructure();
    arg >> u.name >> u.properties;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const UnitListEntry &e)
{
    arg.beginStructure();
    arg << e.name << e.description << e.loadState << e.activeState << e.subState << e.following << e.path << e.jobId << e.jobType << e.jobPath;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, UnitListEntry &e)
{
    arg.beginStructure();
    arg >> e.name >> e.description >> e.loadState >> e.activeState >> e.subState >> e.following >> e.path >> e.jobId >> e.jobType >> e.jobPath;
    arg.endStructure();
    return arg;
}
}

Q_DECLARE_METATYPE(SLB::DBusDetail::ExecCommandEx)
Q_DECLARE_METATYPE(SLB::DBusDetail::Property)
Q_DECLARE_METATYPE(SLB::DBusDetail::AuxUnit)
Q_DECLARE_METATYPE(SLB::DBusDetail::UnitListEntry)

namespace SLB
{
namespace
{
const QString kService = QStringLiteral("org.freedesktop.systemd1");
const QString kManagerPath = QStringLiteral("/org/freedesktop/systemd1");
const QString kManagerIface = QStringLiteral("org.freedesktop.systemd1.Manager");
const QString kUnitIface = QStringLiteral("org.freedesktop.systemd1.Unit");
const QString kPropertiesIface = QStringLiteral("org.freedesktop.DBus.Properties");
const QString kUnitPathPrefix = QStringLiteral("/org/freedesktop/systemd1/unit/");
const QString kDisconnected = QStringLiteral("org.freedesktop.DBus.Error.Disconnected");
const QString kNoSuchUnit = QStringLiteral("org.freedesktop.systemd1.NoSuchUnit");
const QString kUnknownObject = QStringLiteral("org.freedesktop.DBus.Error.UnknownObject");

constexpr int kDefaultTimeout = -1; // QtDBus's own, about 25 s
constexpr int kNoTimeout = std::numeric_limits<int>::max();

void registerTypes()
{
    static const bool once = []() {
        qDBusRegisterMetaType<DBusDetail::ExecCommandEx>();
        qDBusRegisterMetaType<QList<DBusDetail::ExecCommandEx>>();
        qDBusRegisterMetaType<DBusDetail::Property>();
        qDBusRegisterMetaType<QList<DBusDetail::Property>>();
        qDBusRegisterMetaType<DBusDetail::AuxUnit>();
        qDBusRegisterMetaType<QList<DBusDetail::AuxUnit>>();
        qDBusRegisterMetaType<DBusDetail::UnitListEntry>();
        qDBusRegisterMetaType<QList<DBusDetail::UnitListEntry>>();
        return true;
    }();
    Q_UNUSED(once)
}

/// systemd's bus-label escaping (sd_bus_path_encode / bus_label_escape).
QString unitObjectPath(const QString &unitName)
{
    const QByteArray utf8 = unitName.toUtf8();
    QString escaped;
    if (utf8.isEmpty()) {
        escaped = QStringLiteral("_");
    }
    for (qsizetype i = 0; i < utf8.size(); ++i) {
        const unsigned char c = uchar(utf8.at(i));
        const bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        const bool digit = c >= '0' && c <= '9';
        if (alpha || (digit && i > 0)) {
            escaped += QLatin1Char(char(c));
        } else {
            escaped += QStringLiteral("_%1").arg(uint(c), 2, 16, QLatin1Char('0'));
        }
    }
    return kUnitPathPrefix + escaped;
}

QString typeInterface(const QString &unitName)
{
    if (unitName.endsWith(QLatin1String(".service"))) {
        return QStringLiteral("org.freedesktop.systemd1.Service");
    }
    if (unitName.endsWith(QLatin1String(".scope"))) {
        return QStringLiteral("org.freedesktop.systemd1.Scope");
    }
    return {};
}

/// Merges D-Bus properties (Unit and Service/Scope interfaces) into a UnitState.
void mergeProperties(SystemdClient::UnitState &st, const QVariantMap &map)
{
    for (auto it = map.constBegin(); it != map.constEnd(); ++it) {
        const QString &key = it.key();
        const QVariant v = it.value().canConvert<QDBusVariant>() ? it.value().value<QDBusVariant>().variant() : it.value();
        if (key == QLatin1String("ActiveState")) {
            st.activeState = v.toString();
        } else if (key == QLatin1String("SubState")) {
            st.subState = v.toString();
        } else if (key == QLatin1String("LoadState")) {
            st.loaded = v.toString() == QLatin1String("loaded");
        } else if (key == QLatin1String("Result")) {
            st.result = v.toString();
        } else if (key == QLatin1String("ExecMainCode")) {
            st.execMainCode = v.toInt();
        } else if (key == QLatin1String("ExecMainStatus")) {
            st.execMainStatus = v.toInt();
        } else if (key == QLatin1String("MainPID")) {
            st.mainPid = v.toUInt();
        } else if (key == QLatin1String("ActiveEnterTimestamp")) {
            st.activeEnterUSec = v.toULongLong();
        } else if (key == QLatin1String("InactiveEnterTimestamp")) {
            st.inactiveEnterUSec = v.toULongLong();
        } else if (key == QLatin1String("ControlGroup")) {
            st.controlGroup = v.toString();
        } else if (key == QLatin1String("Description")) {
            st.description = v.toString();
        }
    }
}

QVariantMap mapFromArgument(const QVariant &v)
{
    if (v.canConvert<QDBusArgument>()) {
        return qdbus_cast<QVariantMap>(v.value<QDBusArgument>());
    }
    return v.toMap();
}

/// The QVariant a property needs on the wire for its signature (UnitProperties keep plain values).
QDBusVariant wireValue(const UnitProperties::Property &p)
{
    const QString &sig = p.signature;
    if (sig == QLatin1String("s")) {
        return QDBusVariant(p.value.toString());
    }
    if (sig == QLatin1String("b")) {
        return QDBusVariant(p.value.toBool());
    }
    if (sig == QLatin1String("as")) {
        return QDBusVariant(p.value.toStringList());
    }
    if (sig == QLatin1String("i")) {
        return QDBusVariant(QVariant::fromValue<int>(p.value.toInt()));
    }
    if (sig == QLatin1String("u")) {
        return QDBusVariant(QVariant::fromValue<uint>(p.value.toUInt()));
    }
    if (sig == QLatin1String("t")) {
        return QDBusVariant(QVariant::fromValue<qulonglong>(p.value.toULongLong()));
    }
    if (sig == QLatin1String("a(sasas)")) {
        QList<DBusDetail::ExecCommandEx> commands;
        const QVariantList list = p.value.toList();
        for (const QVariant &entry : list) {
            const QVariantList fields = entry.toList();
            commands.append(DBusDetail::ExecCommandEx{fields.value(0).toString(), fields.value(1).toStringList(), fields.value(2).toStringList()});
        }
        return QDBusVariant(QVariant::fromValue(commands));
    }
    return QDBusVariant(p.value);
}

/// The manager says that the unit does not exist; every other error leaves its state open.
bool saysGone(const QDBusMessage &reply)
{
    return reply.type() == QDBusMessage::ErrorMessage && (reply.errorName() == kNoSuchUnit || reply.errorName() == kUnknownObject);
}

SystemdClient::UnitState noAnswer(const QString &name)
{
    SystemdClient::UnitState st;
    st.name = name;
    st.answered = false;
    return st;
}

/// Test builds: may this process use `bus`? `fatal` → TestGuard aborts the test instead of answering false.
bool busAllowed(SystemdClient::Bus bus, const QString &unit, bool fatal)
{
#if defined(SLB_TESTING)
    if (bus == SystemdClient::Bus::System) {
        if (fatal) {
            TestGuard::checkBus(true, unit); // returns only for a test's private system bus
            return true;
        }
        return TestGuard::privateSystemBus();
    }
    if (fatal) {
        TestGuard::checkBus(false, unit);
        return true;
    }
    const QString privateBus = qEnvironmentVariable("SLB_TEST_PRIVATE_BUS");
    if (!privateBus.isEmpty() && qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS") == privateBus) {
        return true;
    }
    return qEnvironmentVariableIntValue("SLB_TEST_INTEGRATION") == 1;
#else
    Q_UNUSED(bus)
    Q_UNUSED(unit)
    Q_UNUSED(fatal)
    return true;
#endif
}
}

/// Receives the D-Bus signals of one bus (QtDBus needs a QObject slot) and hands them on.
class DBusSystemdSignals : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;
    std::function<void(const QDBusMessage &)> handler;

public Q_SLOTS:
    void handle(const QDBusMessage &message)
    {
        if (handler) {
            handler(message);
        }
    }
};

namespace UnitProperties
{
QList<Property> fromSpec(const UnitSpec &spec)
{
    QList<Property> out;
    auto add = [&out](const QString &name, const QString &sig, const QVariant &value) {
        out.append(Property{name, sig, value});
    };
    if (!spec.description.isEmpty()) {
        add(QStringLiteral("Description"), QStringLiteral("s"), spec.description);
    }
    if (!spec.slice.isEmpty()) {
        add(QStringLiteral("Slice"), QStringLiteral("s"), spec.slice);
    }
    if (!spec.execArgv.isEmpty()) {
        const QVariantList command{spec.execArgv.constFirst(), spec.execArgv, QStringList{QStringLiteral("no-env-expand")}};
        add(QStringLiteral("ExecStartEx"), QStringLiteral("a(sasas)"), QVariantList{QVariant(command)});
    }
    if (!spec.type.isEmpty()) {
        add(QStringLiteral("Type"), QStringLiteral("s"), spec.type);
    }
    if (!spec.exitType.isEmpty()) {
        add(QStringLiteral("ExitType"), QStringLiteral("s"), spec.exitType);
    }
    add(QStringLiteral("RemainAfterExit"), QStringLiteral("b"), spec.remainAfterExit); // always sent
    if (!spec.workingDirectory.isEmpty()) {
        add(QStringLiteral("WorkingDirectory"), QStringLiteral("s"), spec.workingDirectory);
    }
    if (!spec.environment.isEmpty()) {
        add(QStringLiteral("Environment"), QStringLiteral("as"), spec.environment);
    }
    if (!spec.unsetEnvironment.isEmpty()) {
        add(QStringLiteral("UnsetEnvironment"), QStringLiteral("as"), spec.unsetEnvironment);
    }
    if (!spec.standardInput.isEmpty()) {
        add(QStringLiteral("StandardInput"), QStringLiteral("s"), spec.standardInput);
    }
    if (spec.outputMode == QLatin1String("file")) {
        if (!spec.outputFile.isEmpty()) {
            add(QStringLiteral("StandardOutputFileToAppend"), QStringLiteral("s"), spec.outputFile);
            add(QStringLiteral("StandardErrorFileToAppend"), QStringLiteral("s"), spec.outputFile);
        }
    } else if (spec.outputMode == QLatin1String("journal")) {
        add(QStringLiteral("StandardOutput"), QStringLiteral("s"), QStringLiteral("journal"));
        add(QStringLiteral("StandardError"), QStringLiteral("s"), QStringLiteral("journal"));
    } else if (spec.outputMode == QLatin1String("null")) {
        add(QStringLiteral("StandardOutput"), QStringLiteral("s"), QStringLiteral("null"));
        add(QStringLiteral("StandardError"), QStringLiteral("s"), QStringLiteral("null"));
    }
    if (!spec.syslogIdentifier.isEmpty()) {
        add(QStringLiteral("SyslogIdentifier"), QStringLiteral("s"), spec.syslogIdentifier);
    }
    if (spec.timeoutStopUSec != 0) {
        add(QStringLiteral("TimeoutStopUSec"), QStringLiteral("t"), QVariant::fromValue<qulonglong>(spec.timeoutStopUSec));
    }
    if (spec.nice) {
        add(QStringLiteral("Nice"), QStringLiteral("i"), *spec.nice);
    }
    if (spec.ioClass) {
        add(QStringLiteral("IOSchedulingClass"), QStringLiteral("i"), *spec.ioClass);
    }
    if (spec.ioPriority) {
        add(QStringLiteral("IOSchedulingPriority"), QStringLiteral("i"), *spec.ioPriority);
    }
    if (spec.cpuQuotaPerSecUSec) {
        add(QStringLiteral("CPUQuotaPerSecUSec"), QStringLiteral("t"), QVariant::fromValue<qulonglong>(*spec.cpuQuotaPerSecUSec));
    }
    if (spec.memoryMax) {
        add(QStringLiteral("MemoryMax"), QStringLiteral("t"), QVariant::fromValue<qulonglong>(*spec.memoryMax));
    }
    if (spec.memoryHigh) {
        add(QStringLiteral("MemoryHigh"), QStringLiteral("t"), QVariant::fromValue<qulonglong>(*spec.memoryHigh));
    }
    if (spec.cpuWeight) {
        add(QStringLiteral("CPUWeight"), QStringLiteral("t"), QVariant::fromValue<qulonglong>(*spec.cpuWeight));
    }
    if (!spec.restart.isEmpty()) {
        add(QStringLiteral("Restart"), QStringLiteral("s"), spec.restart);
    }
    if (spec.restartUSec != 0) {
        add(QStringLiteral("RestartUSec"), QStringLiteral("t"), QVariant::fromValue<qulonglong>(spec.restartUSec));
    }
    if (spec.startLimitIntervalUSec) {
        add(QStringLiteral("StartLimitIntervalUSec"), QStringLiteral("t"), QVariant::fromValue<qulonglong>(*spec.startLimitIntervalUSec));
    }
    if (spec.startLimitBurst) {
        add(QStringLiteral("StartLimitBurst"), QStringLiteral("u"), QVariant::fromValue<uint>(*spec.startLimitBurst));
    }
    return out;
}
}

struct DBusSystemdClient::Private {
    struct BusState {
        Bus bus = Bus::Session;
        bool initialised = false;
        bool connected = false;
        bool available = false;
        QString owner; // unique name of the manager
        std::optional<QDBusConnection> conn;
        QDBusServiceWatcher *watcher = nullptr;
        DBusSystemdSignals *listener = nullptr;
        QHash<QString, UnitState> cache; // watched units
        QHash<QString, QString> pathToName; // watched unit object paths
        QHash<QString, int> watchCount; // by object path: one client serves several watchers of a unit
        QSet<QString> refreshing;
        QSet<QString> refreshAgain;
    };

    DBusSystemdClient *q = nullptr;
    BusState session, system;

    BusState &state(Bus bus)
    {
        return bus == Bus::Session ? session : system;
    }

    // ---- setup ---------------------------------------------------------------------------------

    bool ensure(Bus bus)
    {
        BusState &b = state(bus);
        if (b.initialised) {
            return b.connected;
        }
        b.initialised = true;
        b.bus = bus;
        registerTypes();
        b.conn = bus == Bus::Session ? QDBusConnection::sessionBus() : QDBusConnection::systemBus();
        b.connected = b.conn->isConnected();
        if (!b.connected) {
            qCDebug(SLB_LOG) << "systemd client: bus not connected" << (bus == Bus::Session ? "session" : "system");
            return false;
        }
        b.listener = new DBusSystemdSignals(q);
        b.listener->handler = [this, bus](const QDBusMessage &msg) {
            onSignal(bus, msg);
        };
        for (const char *member : {"UnitNew", "UnitRemoved", "JobRemoved"}) {
            b.conn->connect(QString(), kManagerPath, kManagerIface, QString::fromLatin1(member), b.listener, SLOT(handle(QDBusMessage)));
        }
        b.watcher = new QDBusServiceWatcher(kService, *b.conn, QDBusServiceWatcher::WatchForOwnerChange, q);
        QObject::connect(b.watcher, &QDBusServiceWatcher::serviceOwnerChanged, q, [this, bus](const QString &, const QString &, const QString &newOwner) {
            setOwner(bus, newOwner);
        });
        QDBusMessage msg = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
                                                          QStringLiteral("/org/freedesktop/DBus"),
                                                          QStringLiteral("org.freedesktop.DBus"),
                                                          QStringLiteral("GetNameOwner"));
        msg << kService;
        send(bus, msg, [this, bus](const QDBusMessage &reply) {
            if (reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty()) {
                setOwner(bus, reply.arguments().constFirst().toString());
            }
        });
        return true;
    }

    void setOwner(Bus bus, const QString &owner)
    {
        BusState &b = state(bus);
        const bool wasAvailable = b.available;
        const bool changedOwner = b.owner != owner;
        b.owner = owner;
        b.available = !owner.isEmpty();
        if (b.available && changedOwner) {
            QDBusMessage msg = QDBusMessage::createMethodCall(kService, kManagerPath, kManagerIface, QStringLiteral("Subscribe"));
            send(bus, msg, [](const QDBusMessage &) { }); // once per manager instance; errors (already subscribed) ignored
        }
        if (wasAvailable != b.available) {
            Q_EMIT q->availableChanged();
        }
    }

    /// asyncCall + QDBusPendingCallWatcher; `then` runs once on the GUI thread (not when the client is gone).
    void send(Bus bus, const QDBusMessage &msg, std::function<void(const QDBusMessage &)> then, int timeout = kDefaultTimeout)
    {
        BusState &b = state(bus);
        if (!b.connected || !b.conn) {
            QDBusMessage error = msg.createErrorReply(kDisconnected, QStringLiteral("not connected to the bus"));
            QTimer::singleShot(0, q, [then, error]() {
                then(error);
            });
            return;
        }
        QDBusPendingCall pending = b.conn->asyncCall(msg, timeout);
        auto *watcher = new QDBusPendingCallWatcher(pending, q);
        QObject::connect(watcher, &QDBusPendingCallWatcher::finished, q, [watcher, then]() {
            const QDBusMessage reply = watcher->reply();
            watcher->deleteLater();
            then(reply);
        });
    }

    /// `mayAsk`: the user asked for this; on the system bus polkit may show its password dialog.
    void managerCall(Bus bus, const QString &method, const QVariantList &args, Done done, bool mayAsk = false)
    {
        QDBusMessage msg = QDBusMessage::createMethodCall(kService, kManagerPath, kManagerIface, method);
        msg.setArguments(args);
        const bool interactive = mayAsk && bus == Bus::System;
        msg.setInteractiveAuthorizationAllowed(interactive);
        auto then = [done](const QDBusMessage &reply) {
            if (!done) {
                return;
            }
            if (reply.type() == QDBusMessage::ErrorMessage) {
                done(false, reply.errorName(), reply.errorMessage());
            } else {
                done(true, QString(), QString());
            }
        };
        send(bus, msg, then, interactive ? kNoTimeout : kDefaultTimeout);
    }

    // ---- state ---------------------------------------------------------------------------------

    /// GetAll of the Unit interface and of the type interface for an object path.
    void getAll(Bus bus, const QString &name, const QString &path, std::function<void(std::optional<UnitState>)> done)
    {
        QDBusMessage msg = QDBusMessage::createMethodCall(kService, path, kPropertiesIface, QStringLiteral("GetAll"));
        msg << kUnitIface;
        QPointer<DBusSystemdClient> self(q);
        send(bus, msg, [this, self, bus, name, path, done](const QDBusMessage &reply) {
            if (reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty()) {
                done(saysGone(reply) ? std::nullopt : std::optional(noAnswer(name)));
                return;
            }
            UnitState st;
            st.name = name;
            mergeProperties(st, mapFromArgument(reply.arguments().constFirst()));
            const QString typeIface = typeInterface(name);
            if (typeIface.isEmpty() || !self) {
                done(st);
                return;
            }
            QDBusMessage typeMsg = QDBusMessage::createMethodCall(kService, path, kPropertiesIface, QStringLiteral("GetAll"));
            typeMsg << typeIface;
            send(bus, typeMsg, [st, done](const QDBusMessage &typeReply) mutable {
                if (typeReply.type() == QDBusMessage::ReplyMessage && !typeReply.arguments().isEmpty()) {
                    mergeProperties(st, mapFromArgument(typeReply.arguments().constFirst()));
                } else if (!saysGone(typeReply)) {
                    st = noAnswer(st.name); // half a state would read as "ended without a status"
                }
                done(st);
            });
        });
    }

    void fetchState(Bus bus, const QString &name, std::function<void(std::optional<UnitState>)> done)
    {
        QDBusMessage msg = QDBusMessage::createMethodCall(kService, kManagerPath, kManagerIface, QStringLiteral("GetUnit"));
        msg << name;
        QPointer<DBusSystemdClient> self(q);
        send(bus, msg, [this, self, bus, name, done](const QDBusMessage &reply) {
            if (!self || reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty()) {
                done(self && saysGone(reply) ? std::nullopt : std::optional(noAnswer(name)));
                return;
            }
            const QString path = reply.arguments().constFirst().value<QDBusObjectPath>().path();
            getAll(bus, name, path.isEmpty() ? unitObjectPath(name) : path, done);
        });
    }

    /// Re-reads a watched unit and emits the result (unitChanged, or unitRemoved when it is gone;
    /// nothing when the manager did not answer).
    void refresh(Bus bus, const QString &name)
    {
        BusState &b = state(bus);
        if (b.refreshing.contains(name)) {
            b.refreshAgain.insert(name);
            return;
        }
        b.refreshing.insert(name);
        QPointer<DBusSystemdClient> self(q);
        fetchState(bus, name, [this, self, bus, name](std::optional<UnitState> st) {
            if (!self) {
                return;
            }
            BusState &b = state(bus);
            b.refreshing.remove(name);
            const bool again = b.refreshAgain.remove(name);
            if (!b.pathToName.contains(unitObjectPath(name))) {
                return; // unwatched meanwhile
            }
            if (!st) {
                Q_EMIT q->unitRemoved(bus, name);
            } else if (st->answered) {
                b.cache.insert(name, *st);
                Q_EMIT q->unitChanged(bus, *st);
            }
            if (again) {
                refresh(bus, name);
            }
        });
    }

    bool watched(Bus bus, const QString &name)
    {
        BusState &b = state(bus);
        return b.pathToName.contains(unitObjectPath(name));
    }

    void onSignal(Bus bus, const QDBusMessage &msg)
    {
        BusState &b = state(bus);
        if (b.owner.isEmpty() || msg.service() != b.owner) {
            return; // only the manager speaks for units
        }
        const QString member = msg.member();
        const QVariantList args = msg.arguments();
        if (member == QLatin1String("PropertiesChanged")) {
            const QString name = b.pathToName.value(msg.path());
            if (name.isEmpty() || args.size() < 2) {
                return;
            }
            UnitState &st = b.cache[name];
            st.name = name;
            mergeProperties(st, mapFromArgument(args.at(1)));
            const QStringList invalidated = args.size() > 2 ? args.at(2).toStringList() : QStringList();
            const bool looksFinal = st.activeState == QLatin1String("failed") || st.activeState == QLatin1String("inactive")
                || (st.activeState == QLatin1String("active") && st.subState == QLatin1String("exited"));
            if (!invalidated.isEmpty() || (looksFinal && st.execMainCode == 0 && name.endsWith(QLatin1String(".service")))) {
                refresh(bus, name);
                return;
            }
            Q_EMIT q->unitChanged(bus, st);
        } else if (member == QLatin1String("UnitRemoved")) {
            const QString name = args.value(0).toString();
            if (watched(bus, name)) {
                Q_EMIT q->unitRemoved(bus, name);
            }
        } else if (member == QLatin1String("JobRemoved") || member == QLatin1String("UnitNew")) {
            const QString name = member == QLatin1String("JobRemoved") ? args.value(2).toString() : args.value(0).toString();
            if (watched(bus, name)) {
                refresh(bus, name);
            }
        }
    }
};

DBusSystemdClient::DBusSystemdClient(QObject *parent)
    : SystemdClient(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->session.bus = Bus::Session;
    d->system.bus = Bus::System;
}

DBusSystemdClient::~DBusSystemdClient()
{
    for (Private::BusState *b : {&d->session, &d->system}) {
        if (b->conn && b->listener) {
            for (auto it = b->pathToName.constBegin(); it != b->pathToName.constEnd(); ++it) {
                b->conn->disconnect(QString(), it.key(), kPropertiesIface, QStringLiteral("PropertiesChanged"), b->listener, SLOT(handle(QDBusMessage)));
            }
            for (const char *member : {"UnitNew", "UnitRemoved", "JobRemoved"}) {
                b->conn->disconnect(QString(), kManagerPath, kManagerIface, QString::fromLatin1(member), b->listener, SLOT(handle(QDBusMessage)));
            }
        }
    }
}

bool DBusSystemdClient::available(Bus bus) const
{
    if (!busAllowed(bus, QString(), false)) {
        return false;
    }
    d->ensure(bus);
    return d->state(bus).available;
}

void DBusSystemdClient::startTransientUnit(const UnitSpec &spec, Done done)
{
    busAllowed(Bus::Session, spec.name, true);
    d->ensure(Bus::Session);
    QList<DBusDetail::Property> props;
    const QList<UnitProperties::Property> list = UnitProperties::fromSpec(spec);
    for (const UnitProperties::Property &p : list) {
        props.append(DBusDetail::Property{p.name, wireValue(p)});
    }
    d->managerCall(Bus::Session,
                   QStringLiteral("StartTransientUnit"),
                   {spec.name, QStringLiteral("fail"), QVariant::fromValue(props), QVariant::fromValue(QList<DBusDetail::AuxUnit>())},
                   std::move(done));
}

void DBusSystemdClient::stopUnit(Bus bus, const QString &name, Done done)
{
    busAllowed(bus, name, true);
    d->ensure(bus);
    d->managerCall(bus, QStringLiteral("StopUnit"), {name, QStringLiteral("replace")}, std::move(done), true);
}

void DBusSystemdClient::killUnit(Bus bus, const QString &name, const QString &whom, int signal, Done done, bool mayAsk)
{
    busAllowed(bus, name, true);
    d->ensure(bus);
    d->managerCall(bus, QStringLiteral("KillUnit"), {name, whom, QVariant::fromValue<int>(signal)}, std::move(done), mayAsk);
}

void DBusSystemdClient::resetFailedUnit(Bus bus, const QString &name, Done done)
{
    busAllowed(bus, name, true);
    d->ensure(bus);
    d->managerCall(bus, QStringLiteral("ResetFailedUnit"), {name}, std::move(done));
}

void DBusSystemdClient::listUnits(Bus bus, const QStringList &patterns, std::function<void(QList<UnitState>)> done)
{
    if (!busAllowed(bus, patterns.value(0), bus == Bus::Session)) {
        // RunTracker lists the system bus without asking available() first; a test build without a
        // private system bus gets the answer of a machine whose system bus is not there
        QTimer::singleShot(0, this, [done]() {
            if (done) {
                done({noAnswer(QString())});
            }
        });
        return;
    }
    d->ensure(bus);
    QDBusMessage msg = QDBusMessage::createMethodCall(kService, kManagerPath, kManagerIface, QStringLiteral("ListUnitsByPatterns"));
    msg << QStringList() << patterns;
    QPointer<DBusSystemdClient> self(this);
    d->send(bus, msg, [this, self, bus, done](const QDBusMessage &reply) {
        if (!done) {
            return;
        }
        if (!self || reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty()) {
            done({noAnswer(QString())});
            return;
        }
        const QList<DBusDetail::UnitListEntry> entries = qdbus_cast<QList<DBusDetail::UnitListEntry>>(reply.arguments().constFirst().value<QDBusArgument>());
        if (entries.isEmpty()) {
            done({});
            return;
        }
        auto results = std::make_shared<QList<UnitState>>();
        auto pending = std::make_shared<int>(int(entries.size()));
        for (const DBusDetail::UnitListEntry &e : entries) {
            UnitState basic;
            basic.name = e.name;
            basic.loaded = e.loadState == QLatin1String("loaded");
            basic.activeState = e.activeState;
            basic.subState = e.subState;
            basic.description = e.description;
            results->append(basic);
        }
        for (qsizetype i = 0; i < entries.size(); ++i) {
            const DBusDetail::UnitListEntry &e = entries.at(i);
            d->getAll(bus, e.name, e.path.path(), [results, pending, i, done](std::optional<UnitState> st) {
                if (st && st->answered) {
                    (*results)[i] = *st;
                } else if (st) {
                    (*results)[i].answered = false; // keeps what the listing said
                }
                if (--*pending == 0) {
                    done(*results);
                }
            });
        }
    });
}

void DBusSystemdClient::getUnitState(Bus bus, const QString &name, std::function<void(std::optional<UnitState>)> done)
{
    busAllowed(bus, name, true);
    d->ensure(bus);
    d->fetchState(bus, name, [done](std::optional<UnitState> st) {
        if (done) {
            done(st);
        }
    });
}

void DBusSystemdClient::watchUnit(Bus bus, const QString &name)
{
    busAllowed(bus, name, true);
    if (!d->ensure(bus) || name.isEmpty()) {
        return;
    }
    Private::BusState &b = d->state(bus);
    const QString path = unitObjectPath(name);
    if (b.pathToName.contains(path)) {
        ++b.watchCount[path]; // another watcher of the same unit (a RunTracker and XhostGuard, say)
        return;
    }
    b.pathToName.insert(path, name);
    b.watchCount.insert(path, 1);
    b.conn->connect(QString(), path, kPropertiesIface, QStringLiteral("PropertiesChanged"), b.listener, SLOT(handle(QDBusMessage)));
}

void DBusSystemdClient::unwatchUnit(Bus bus, const QString &name)
{
    Private::BusState &b = d->state(bus);
    const QString path = unitObjectPath(name);
    if (!b.pathToName.contains(path)) {
        return;
    }
    if (--b.watchCount[path] > 0) {
        return; // somebody else still watches it
    }
    b.watchCount.remove(path);
    b.pathToName.remove(path);
    b.cache.remove(name);
    if (b.conn && b.listener) {
        b.conn->disconnect(QString(), path, kPropertiesIface, QStringLiteral("PropertiesChanged"), b.listener, SLOT(handle(QDBusMessage)));
    }
}

void DBusSystemdClient::reload(Done done)
{
    busAllowed(Bus::Session, QString(), true);
    d->ensure(Bus::Session);
    d->managerCall(Bus::Session, QStringLiteral("Reload"), {}, std::move(done));
}

void DBusSystemdClient::enableUnitFiles(const QStringList &names, Done done)
{
    busAllowed(Bus::Session, names.value(0), true);
    d->ensure(Bus::Session);
    d->managerCall(Bus::Session, QStringLiteral("EnableUnitFiles"), {names, false, true}, std::move(done));
}

void DBusSystemdClient::disableUnitFiles(const QStringList &names, Done done)
{
    busAllowed(Bus::Session, names.value(0), true);
    d->ensure(Bus::Session);
    d->managerCall(Bus::Session, QStringLiteral("DisableUnitFiles"), {names, false}, std::move(done));
}

void DBusSystemdClient::getUnitFileState(const QString &name, std::function<void(QString)> done)
{
    busAllowed(Bus::Session, name, true);
    d->ensure(Bus::Session);
    QDBusMessage msg = QDBusMessage::createMethodCall(kService, kManagerPath, kManagerIface, QStringLiteral("GetUnitFileState"));
    msg << name;
    d->send(Bus::Session, msg, [done](const QDBusMessage &reply) {
        if (!done) {
            return;
        }
        if (reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty()) {
            done(reply.arguments().constFirst().toString());
        } else {
            done(QString());
        }
    });
}
}

#include "dbussystemdclient.moc"
