// SPDX-License-Identifier: GPL-2.0-or-later
//
// InstanceRegistry — process-wide: knows every live LaunchboxInstance, guarantees unique instance
// tokens, owns the shared SystemdClient, keeps instances.json and runs the orphan sweep.
//
//  * claimToken: `wanted` unless another live instance in this process, or a live process listed
//    in instances.json (pid alive with the recorded host), uses it; then a fresh token.
//  * release(inst, finalRemoval): with finalRemoval, the token's state directory is deleted in a
//    worker except login/ while login units remain, and only finished run directories. While
//    login units remain, a sweep follows at once, because no other widget may be left to run one.
//  * Orphan sweep once per process, 60 s after the first claimToken, and on sweepNow(): configured
//    tokens from every *appletsrc (parsed line by line, no KConfig writes), live tokens, artifacts
//    (login unit files, state dirs, instances.json); orphan state is deleted only when removed or
//    unseen for 30 days; orphan login units cause one notification per removed widget and process
//    (event orphanLoginItems, component Notifier::componentName()) and nothing is removed without an
//    answer.
//  * instances.json writes are atomic under a QLockFile (advisory only).
//  * systemd() creates the DBusSystemdClient on first use (tests inject a fake).
// shared() and the constructor do no I/O; work starts with claimToken / sweepNow.

#pragma once

#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>

#include <memory>

#include "paths.h"

namespace SLB
{
class LaunchboxInstance;
class SystemdClient;

struct OrphanLoginUnit {
    QString token;
    QString unitName;
    QString description;
    QString itemName;
};

class InstanceRegistry : public QObject
{
    Q_OBJECT
public:
    static InstanceRegistry *shared();
    InstanceRegistry(const Paths &paths, const QString &configDir, QObject *parent = nullptr); // configDir = GenericConfigLocation
    ~InstanceRegistry() override;
    static void setSharedForTesting(InstanceRegistry *r);

    /// Returns the token the instance must use: `wanted` if no other live instance (this process or
    /// another live process per instances.json) uses it, else a fresh UnitNames::newToken().
    QString claimToken(LaunchboxInstance *inst, const QString &wanted, int appletId);
    void release(LaunchboxInstance *inst, bool finalRemoval);
    LaunchboxInstance *instance(const QString &token) const; // live instance or nullptr
    QList<LaunchboxInstance *> instances() const; // registration order
    /// Live instances (other than exceptToken) whose override for itemKey has runAtLogin.enabled.
    QStringList loginElsewhere(const QString &itemKey, const QString &exceptToken) const;

    SystemdClient *systemd(); // DBusSystemdClient, created on first use
    void setSystemdForTesting(SystemdClient *client);

    // orphan sweep results
    QStringList orphanTokens() const;
    QList<OrphanLoginUnit> orphanLoginUnits() const; // units of orphan tokens not kept by the user
    void sweepNow(); // also run automatically once, 60 s after the first claimToken
    void removeOrphanLogin(const QStringList &tokens); // disable + delete their units and state dirs
    void keepOrphanLogin(const QStringList &tokens); // never ask again about the current units of these tokens

Q_SIGNALS:
    void instancesChanged();
    void orphansChanged();
    /// The items this widget starts at login changed, or it is gone: loginElsewhere() answers differently.
    void loginRequestsChanged(const QString &token);

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
