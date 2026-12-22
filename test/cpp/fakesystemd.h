// SPDX-License-Identifier: GPL-2.0-or-later
//
// FakeSystemdClient — an in-memory SystemdClient for tests.
//
// Every call is recorded in `calls` (method = the function name). State lives in one unit table
// per bus; answers come from it:
//  * startTransientUnit: fails with org.freedesktop.systemd1.UnitExists when the name is in the
//    session table; otherwise succeeds and, with autoActivate, inserts the unit as active/running
//    (and emits unitChanged when watched) right after the reply.
//  * stopUnit / killUnit / resetFailedUnit: org.freedesktop.systemd1.NoSuchUnit for an unknown unit.
//    A successful stop marks the unit inactive/dead (unitChanged), then removes it (unitRemoved).
//  * listUnits honours the glob patterns (empty list = every unit); getUnitState answers from the
//    table (nullopt when absent); enable/disable update unitFileStates; getUnitFileState reads it.
//  * failNext(method, errorName, message) makes the next call of that method fail; a failed
//    listUnits or getUnitState has "no answer" (UnitState::answered = false), and so has every
//    query on a bus made unavailable with setAvailable().
//  * lateSystemBus: the first available(System) starts the look-up and says false, the next one says
//    true, as with DBusSystemdClient; queries on that bus are answered from the start.
//  * Replies are delivered with QTimer::singleShot(0), or queued until flush() when deferReplies.
// Signals to watchers (setUnit, removeUnit, autoActivate) are emitted only for watched units.
// Watches are counted per unit as in DBusSystemdClient: a unit stays watched until every watchUnit
// had its unwatchUnit.

#pragma once

#include <QHash>
#include <QList>
#include <QPair>
#include <QSet>
#include <QString>
#include <QStringList>

#include <functional>

#include "systemdclient.h"

namespace SLB::Test
{
class FakeSystemdClient : public SystemdClient
{
    Q_OBJECT
public:
    struct Call {
        QString method;
        Bus bus = Bus::Session;
        QString name;
        UnitSpec spec;
        QStringList names;
        QString whom;
        int signal = 0;
        bool mayAsk = true; // killUnit: the password dialog was allowed
        QStringList patterns;
    };

    explicit FakeSystemdClient(QObject *parent = nullptr);
    ~FakeSystemdClient() override;

    QList<Call> calls; // every call in order
    bool autoActivate = true; // successful start → unit active/running, then unitChanged if watched
    bool deferReplies = false; // queue Done callbacks until flush()
    bool lateSystemBus = false; // available(System) is false the first time it is asked
    void flush();
    void setAvailable(Bus bus, bool available); // emits availableChanged
    void setUnit(Bus bus, const UnitState &state); // insert/replace in the table; unitChanged when watched
    void removeUnit(Bus bus, const QString &name); // unitRemoved
    void failNext(const QString &method, const QString &errorName, const QString &message);
    QHash<QString, QString> unitFileStates; // getUnitFileState answers; enable/disable update it

    /// Test helpers: the current table entry (nullopt when absent) and whether a unit is watched.
    std::optional<UnitState> unit(Bus bus, const QString &name) const;
    bool isWatched(Bus bus, const QString &name) const;
    /// Calls of one method, in order.
    QList<Call> callsOf(const QString &method) const;

    // SystemdClient overrides: record a Call, answer from the table (listUnits honours the glob patterns),
    // reply via QTimer::singleShot(0) unless deferReplies.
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
    void deliver(std::function<void()> reply);
    bool takeFailure(const QString &method, QString *errorName, QString *message);
    QHash<QString, UnitState> &table(Bus bus);
    bool answers(Bus bus) const;

    QHash<QString, UnitState> m_session, m_system;
    QHash<QPair<int, QString>, int> m_watched; // counted per unit, as DBusSystemdClient does
    bool m_sessionAvailable = true;
    bool m_systemAvailable = true;
    mutable bool m_systemAsked = false;
    QHash<QString, QPair<QString, QString>> m_failures;
    QList<std::function<void()>> m_pending;
};
}
