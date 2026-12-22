// SPDX-License-Identifier: GPL-2.0-or-later
//
// XhostGuard — the scoped X11 fallback "xhost +si:localuser:root" for root GUI items without a
// readable cookie file. One per process: every widget in plasmashell shares one X server.
//
//  * acquire(scopeName, done): the first holder lists the access list (a pre-existing grant is
//    left alone and never revoked, unless it is our own that a failed revoke left behind), else
//    grants and verifies; done(ok, "S31") when xhost is
//    missing or the grant cannot be verified. Holders are keyed by the root scope name
//    (UnitNames::rootScope) the run will use.
//  * release(scopeName): the last holder of our own grant revokes and verifies (revokeFailed when
//    the entry is still listed). RunTracker releases when the item's run finishes.
//  * The marker file Paths::xhostMarker() (0600, atomic, QLockFile) records display, ownership and
//    holders; sweep() runs once after setSystemdClient and adopts or revokes leftovers.
//  * Every xhost call is an async QProcess as the user with DISPLAY/XAUTHORITY of plasmashell
//    and a 5 s timeout. The destructor never blocks and leaves an active grant in place.
//
// shared() creates the guard lazily without I/O. The public constructor and setSharedForTesting()
// exist for tests.

#pragma once

#include <QObject>
#include <QString>

#include <functional>
#include <memory>

namespace SLB
{
class SystemdClient;

class XhostGuard : public QObject
{
    Q_OBJECT
public:
    explicit XhostGuard(QObject *parent = nullptr); // tests; production uses shared()
    ~XhostGuard() override;

    static XhostGuard *shared(); // process-wide; created on first use
    static void setSharedForTesting(XhostGuard *guard); // tests only
    void setSystemdClient(SystemdClient *client); // for the sweep (system bus); set by the first LaunchboxInstance
    /// Grants "+si:localuser:root" if this is the first holder and it was not already granted.
    /// done(ok, errorCode): ok=false with "S31" when xhost is missing or the grant could not be verified.
    void acquire(const QString &scopeName, std::function<void(bool ok, const QString &errorCode)> done);
    void release(const QString &scopeName); // unknown names are ignored; last holder → revoke
    void sweep(); // at startup
    int holders() const;
    bool granted() const; // we hold an active grant

Q_SIGNALS:
    void grantChanged(bool granted);
    void revokeFailed(const QString &detail); // Notifier shows event "safetyWarning"

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
