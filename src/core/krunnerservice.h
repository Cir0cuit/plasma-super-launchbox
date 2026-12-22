// SPDX-License-Identifier: GPL-2.0-or-later
//
// KRunnerService — process-wide D-Bus runner (org.kde.krunner1, X-Plasma-API=DBus2) serving every
// widget instance.
//
//  * Registration on the first addInstance: metatypes, registerObject(objectPath(), ExportAllSlots)
//    locally, then an ASYNC org.freedesktop.DBus.RequestName for serviceName() (never the blocking
//    registerService); released and unexported when the last instance goes.
//  * Served instances: ready, krunnerEnabled, not pendingRemoval, in registration order.
//  * Match answers from memory only (ItemModel::match, ≥ 2 folded letters, ≤ 15 results, ids
//    "<token>/<itemId>"); Run accepts only ids returned by Match within 10 minutes and launches
//    through LaunchboxInstance::requestLaunch (the QML launch flow; nothing is ever started
//    directly). SetActivationToken is handed to the next Run within 5 s. krunnerrc is never written.

#pragma once

#include <QByteArray>
#include <QDBusArgument>
#include <QList>
#include <QMetaType>
#include <QObject>
#include <QString>
#include <QVariantMap>

#include <memory>

namespace SLB
{
class LaunchboxInstance;

struct RemoteAction {
    QString id, text, iconName;
}; // (sss)

struct RemoteImage {
    int width = 0, height = 0, rowStride = 0;
    bool hasAlpha = true;
    int bitsPerSample = 8, channels = 4;
    QByteArray data;
}; // (iiibiiay)

struct RemoteMatch {
    QString id, text, iconName;
    int categoryRelevance = 0;
    double relevance = 0;
    QVariantMap properties;
}; // (sssida{sv})

using RemoteActions = QList<RemoteAction>;
using RemoteMatches = QList<RemoteMatch>;

// QDBusArgument operator<< / operator>> for the three structs (layout copied from KRunner's private dbusutils_p.h)
QDBusArgument &operator<<(QDBusArgument &argument, const RemoteAction &action);
const QDBusArgument &operator>>(const QDBusArgument &argument, RemoteAction &action);
QDBusArgument &operator<<(QDBusArgument &argument, const RemoteImage &image);
const QDBusArgument &operator>>(const QDBusArgument &argument, RemoteImage &image);
QDBusArgument &operator<<(QDBusArgument &argument, const RemoteMatch &match);
const QDBusArgument &operator>>(const QDBusArgument &argument, RemoteMatch &match);

class KRunnerService : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.kde.krunner1")
public:
    static KRunnerService *shared();
    explicit KRunnerService(QObject *parent = nullptr); // tests: does not touch the bus until addInstance
    ~KRunnerService() override;
    static void setSharedForTesting(KRunnerService *s);
    static QString serviceName(); // "io.github.cir0cuit.superlaunchbox.runner.pid<getpid()>"
    static QString objectPath(); // "/runner"
    void addInstance(LaunchboxInstance *inst); // idempotent
    void removeInstance(LaunchboxInstance *inst);
    bool registered() const; // name owned and object exported
    RemoteMatches matchesFor(const QString &query); // the pure part of Match, for tests

public Q_SLOTS: // exported with QDBusConnection::ExportAllSlots
    QVariantMap Config();
    SLB::RemoteActions Actions();
    SLB::RemoteMatches Match(const QString &query);
    void Run(const QString &matchId, const QString &actionId);
    void SetActivationToken(const QString &token);
    void Teardown();

Q_SIGNALS:
    void registeredChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}

Q_DECLARE_METATYPE(SLB::RemoteAction)
Q_DECLARE_METATYPE(SLB::RemoteImage)
Q_DECLARE_METATYPE(SLB::RemoteMatch)
