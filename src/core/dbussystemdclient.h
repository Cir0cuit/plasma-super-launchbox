// SPDX-License-Identifier: GPL-2.0-or-later
//
// DBusSystemdClient — SystemdClient over org.freedesktop.systemd1 on the session and the system
// bus. One instance per process, created by InstanceRegistry::systemd() and shared by every
// RunTracker, LoginManager and XhostGuard.
//
// All calls are asynchronous (asyncCall + QDBusPendingCallWatcher; never a blocking call in
// plasmashell). Subscribe() once per bus; UnitNew / UnitRemoved / JobRemoved handled; the D-Bus
// structs (ExecCommandEx (sasas), Property (sv), AuxUnit (sa(sv))) are registered once; unit object
// paths use systemd's bus-label escaping. The last PropertiesChanged payload of every watched unit
// is cached (RunTracker uses it when a unit vanishes). Watches are counted per unit: the client is
// shared, so a unit stays watched until every watchUnit had its unwatchUnit (each caller pairs its
// own calls). UnitProperties::fromSpec (systemdclient.h) is implemented in this unit's .cpp. In
// test builds every call passes TestGuard::checkBus first. The constructor does not touch any bus.

#pragma once

#include <QObject>

#include <memory>

#include "systemdclient.h"

namespace SLB
{
class DBusSystemdClient : public SystemdClient
{
    Q_OBJECT
public:
    explicit DBusSystemdClient(QObject *parent = nullptr);
    ~DBusSystemdClient() override;

    bool available(Bus bus) const override;
    void startTransientUnit(const UnitSpec &spec, Done done) override;
    void stopUnit(Bus bus, const QString &name, Done done) override;
    void killUnit(Bus bus, const QString &name, const QString &whom, int signal, Done done, bool mayAsk = true) override;
    void resetFailedUnit(Bus bus, const QString &name, Done done) override;
    void listUnits(Bus bus, const QStringList &patterns, std::function<void(QList<UnitState>)> done) override;
    void getUnitState(Bus bus, const QString &name, std::function<void(std::optional<UnitState>)> done) override;
    void watchUnit(Bus bus, const QString &name) override;
    void unwatchUnit(Bus bus, const QString &name) override;
    void reload(Done done) override;
    void enableUnitFiles(const QStringList &names, Done done) override;
    void disableUnitFiles(const QStringList &names, Done done) override;
    void getUnitFileState(const QString &name, std::function<void(QString)> done) override;

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
