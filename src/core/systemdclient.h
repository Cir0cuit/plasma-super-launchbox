// SPDX-License-Identifier: GPL-2.0-or-later
//
// SystemdClient — the abstract seam over the systemd managers. DBusSystemdClient implements
// the interface and UnitProperties, FakeSystemdClient (test/cpp/fakesystemd.h) records calls for
// tests.
//
// Contract for implementations:
//  * Every call is asynchronous; Done callbacks run later on the GUI thread, exactly once.
//  * startTransientUnit always targets the session (user) manager with mode "fail"; stopUnit uses
//    mode "replace"; enable/disable use runtime=false, force=true.
//  * watchUnit makes PropertiesChanged of that unit arrive as unitChanged; a vanished unit gives
//    unitRemoved. availableChanged follows the manager's bus name.
//  * "Gone" and "no answer" differ: getUnitState gives nullopt only when the manager said that the
//    unit does not exist, and unitRemoved is never emitted for a failed query. When the manager did
//    not answer (timeout, bus or manager away) getUnitState gives a state with answered = false, and
//    listUnits a list with at least one entry with answered = false (a nameless one when the whole
//    listing failed).
//  * stopUnit and killUnit on the system bus may show the system's password dialog; their Done then
//    runs when the user has answered it. Only for something the user did just now: killUnit with
//    mayAsk = false is sent without interactive authorisation, and the manager refuses it (Done
//    with an error) where the dialog would have appeared.
//  * UnitProperties::fromSpec is the pure UnitSpec → D-Bus property list, in a fixed order with
//    unset fields omitted; it is implemented in dbussystemdclient.cpp and tested by tst_unitproperties.

#pragma once

#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariant>

#include <functional>
#include <optional>

#include "launchplan.h"

namespace SLB
{
class SystemdClient : public QObject
{
    Q_OBJECT
public:
    enum class Bus { Session, System };
    Q_ENUM(Bus)

    struct UnitState {
        QString name;
        bool loaded = false;
        QString activeState, subState, result; // "active"/"running", "failed", "inactive"/"dead", …
        int execMainCode = 0;
        int execMainStatus = 0; // 1 exited, 2 killed, 3 dumped
        quint32 mainPid = 0;
        quint64 activeEnterUSec = 0, inactiveEnterUSec = 0;
        QString controlGroup;
        QString description; // the unit's Description (orphan rows)
        bool answered = true; // false: the manager did not answer (see above); never in unitChanged
    };

    using Done = std::function<void(bool ok, const QString &errorName, const QString &errorMessage)>;

    using QObject::QObject;

    virtual bool available(Bus bus) const = 0;
    virtual void startTransientUnit(const UnitSpec &spec, Done done) = 0; // mode "fail"; Session bus
    virtual void stopUnit(Bus bus, const QString &name, Done done) = 0; // mode "replace"
    virtual void killUnit(Bus bus, const QString &name, const QString &whom, int signal, Done done, bool mayAsk = true) = 0;
    virtual void resetFailedUnit(Bus bus, const QString &name, Done done) = 0;
    virtual void listUnits(Bus bus, const QStringList &patterns, std::function<void(QList<UnitState>)> done) = 0; // ListUnitsByPatterns + GetAll
    virtual void getUnitState(Bus bus, const QString &name, std::function<void(std::optional<UnitState>)> done) = 0;
    virtual void watchUnit(Bus bus, const QString &name) = 0; // PropertiesChanged → unitChanged
    virtual void unwatchUnit(Bus bus, const QString &name) = 0;
    virtual void reload(Done done) = 0; // user manager daemon-reload
    virtual void enableUnitFiles(const QStringList &names, Done done) = 0; // runtime=false, force=true
    virtual void disableUnitFiles(const QStringList &names, Done done) = 0;
    virtual void getUnitFileState(const QString &name, std::function<void(QString)> done) = 0;

Q_SIGNALS:
    void unitChanged(SLB::SystemdClient::Bus bus, const SLB::SystemdClient::UnitState &state);
    void unitRemoved(SLB::SystemdClient::Bus bus, const QString &name);
    void availableChanged();
};

namespace UnitProperties
{
struct Property {
    QString name;
    QString signature; // signature = D-Bus type string
    QVariant value;
};
/// Properties in a fixed order, unset fields omitted. Pure; implemented in dbussystemdclient.cpp.
QList<Property> fromSpec(const UnitSpec &spec);
}
}
