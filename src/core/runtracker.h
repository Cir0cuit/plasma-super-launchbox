// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunTracker + RunModel — the single owner of every run of one widget instance.
//
// RunTracker creates run directories (0700) and run.json, starts units through SystemdClient
// (watching every unit before it starts), follows them live (signals first, a 5 s poll as a
// safety net), re-attaches after a plasmashell restart, stops and kills (with escalation after
// stopTimeoutSec), finalises each run once (final.json, history, footer, notification decision,
// xhost release, acknowledgement, trimming) and exposes the list to QML as RunModel. Root runs
// arrive with their RootSession (startElevated takes ownership); its signals map to rows by item
// index. The destructor never stops runs.
//
// Run states: starting authorizing running stopping holding finished.
// Outcome ids: success opened handedOff failed signal coredump oom startFailed
// refused denied stopped killed cancelled closed unknown; Outcome::classOf gives
// "success" | "failure" | "neutral". Run-side error codes R01–R22 are texts of
// Launcher::codeText.
//
// RunModel rows are written by RunTracker only; RunTracker is a friend so its implementation
// (runtracker.cpp, the same owner) can reach RunModel's private data.

#pragma once

#include <QAbstractListModel>
#include <QHash>
#include <QObject>
#include <QQmlEngine>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <functional>
#include <memory>
#include <optional>

#include "launchplan.h"
#include "paths.h"
#include "rootsession.h"
#include "systemdclient.h"

namespace SLB
{
class LogStore;
class HistoryStore;
class Notifier;
class XhostGuard;
class RunTracker;

namespace Outcome
{
QString classOf(const QString &outcome); // unknown ids → "neutral"
bool isFailure(const QString &outcome);
const QStringList &all(); // the table order above
/// Maps a final unit state to an outcome (pure; unit-tested). stopRequested/killSent come from the RunRecord.
struct Mapped {
    QString outcome;
    int exitCode = -1;
    int signal = 0;
    QString detail;
};
Mapped fromUnit(const SystemdClient::UnitState &st, bool stopRequested, bool killSent);
Mapped fromHelperExit(const QString &how, int value, bool stopRequested, bool killSent); // the fields of the helper's EXIT message
Mapped fromStatusFile(int rc, bool stopRequested, bool killSent); // slb-run status: 0, code, 255
}

/// Live + recently finished runs. Rows sorted by startMs descending (newest first); a finished row
/// stays until dismissed or until more than finishedRunsKept finished rows exist (oldest dropped).
class RunModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("from RunTracker")

    /// STATE: number of rows.
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)

public:
    enum Role {
        RunIdRole = Qt::UserRole + 1,
        ItemKeyRole,
        ItemIdRole,
        ItemNameRole,
        IconRole,
        ItemKindRole,
        StateRole,
        ModeRole,
        RootRole,
        MethodRole,
        StartMsRole,
        EndMsRole,
        MainPidRole,
        MainExitedRole,
        ProcessCountRole,
        ExitCodeRole,
        SignalRole,
        OutcomeRole,
        OutcomeClassRole,
        OutcomeTextRole,
        DetailRole,
        LogPathRole,
        JournalIdRole,
        UnitRole,
        BatchIdRole,
        ChainIdRole,
        StepRole,
        StepCountRole,
        StopRequestedRole,
        ReattachedRole,
        CanStopRole,
        CanDismissRole,
        ErrorTextRole
    };
    Q_ENUM(Role)

    explicit RunModel(QObject *parent = nullptr);
    ~RunModel() override;

    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    // runId itemKey itemId itemName icon itemKind state mode root method startMs endMs mainPid mainExited
    // processCount exitCode signal outcome outcomeClass outcomeText detail logPath journalId unit batchId chainId
    // step stepCount stopRequested reattached canStop canDismiss errorText
    // unit = trackedUnit (rootScope for root runs once STARTED); step/stepCount = 0 outside chains;
    // canStop = state not finished; canDismiss = state finished; errorText = R-code text of the last run-side error
    Q_INVOKABLE QVariantMap get(int row) const; // all roles by name; {} when out of range
    Q_INVOKABLE int indexOfRun(const QString &runId) const; // -1 if absent

Q_SIGNALS:
    void countChanged();

private:
    friend class RunTracker;
    struct Private;
    std::unique_ptr<Private> d;
};

/// Per-item aggregate for ItemModel badges (no QML exposure needed beyond stateFor()).
struct RunSummary {
    int active = 0; // runs of this key not finished (chain steps count for their step key)
    QString state; // most significant active state: stopping > running > holding > authorizing > starting; "" if none
    QString lastOutcome; // outcome of the newest finished row in the model, "" if none
    int lastExitCode = -1;
    QString newestRunId;
};

class RunTracker : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: the session-bus systemd user manager is reachable (SystemdClient::available(Session)).
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: the run list (live and recently finished rows).
    Q_PROPERTY(SLB::RunModel *model READ model CONSTANT)
    /// STATE: rows whose state is not "finished".
    Q_PROPERTY(int runningCount READ runningCount NOTIFY runningCountChanged)
    /// STATE: rows whose state is "finished".
    Q_PROPERTY(int finishedCount READ finishedCount NOTIFY finishedCountChanged)
    /// STATE: true once the start-up re-attach finished.
    Q_PROPERTY(bool reattached READ reattached NOTIFY reattachedChanged)

public:
    RunTracker(SystemdClient *systemd, LogStore *logs, HistoryStore *history, Notifier *notifier, QObject *parent = nullptr);
    ~RunTracker() override; // never stops runs; stops timers, unwatches units

    bool available() const;
    QString errorText() const;
    RunModel *model() const;
    int runningCount() const;
    int finishedCount() const;
    bool reattached() const;

    // INPUTS from LaunchboxInstance
    void setPaths(const Paths &paths);
    void setToken(const QString &token); // first call (and every change) runs the re-attach
    void setXhostGuard(XhostGuard *guard); // XhostGuard::shared()
    void setFinishedRunsKept(int n);
    using KeyForItemId = std::function<QString(const QString &itemId)>; // ItemModel lookup, "" if unknown
    void setKeyForItemId(KeyForItemId fn);

    // C++ API for Launcher / BatchRunner
    using StartDone = std::function<void(bool ok, const QString &code, const QStringList &args)>;
    /// UserUnit, Terminal, Chain plans. Writes run dir + run.json, LogStore::beginRun, watches, starts.
    void start(const LaunchPlan &plan, const RunRecord &record, StartDone done);
    /// Root runs sharing one helper session (1 item for a single launch). plans[i] / records[i] belong to the
    /// session's item index i. Takes ownership of session and calls session->start(policy); for
    /// ElevatedTerminal (one item, request.tty) it calls session->listenOnly(policy), then starts plan.primary (the
    /// outer terminal unit) and calls session->externalElevatorFinished(exitCode) when that unit ends.
    void startElevated(const QList<LaunchPlan> &plans, const QList<RunRecord> &records, RootSession *session, RootSession::RunPolicy policy,
                       StartDone done);
    /// Records a run that has no unit (OpenUrl) straight into history; no row in the model.
    void recordInstant(const RunRecord &record, const QString &outcome);
    std::optional<RunRecord> record(const QString &runId) const;
    QStringList activeRunIds(const QString &itemKey) const; // includes chain-step activity for step keys
    RunSummary summary(const QString &itemKey) const;
    RootSession *sessionFor(const QString &runId) const; // nullptr after the session ended

    // QML API
    Q_INVOKABLE void stop(const QString &runId);
    Q_INVOKABLE void kill(const QString &runId);
    Q_INVOKABLE void sendSignal(const QString &runId, int signal); // SIGINT 2, SIGHUP 1, SIGUSR1 10, SIGUSR2 12 only
    Q_INVOKABLE void stopItem(const QString &itemKey); // stop every active run of the key
    Q_INVOKABLE void stopAll();
    Q_INVOKABLE void dismiss(const QString &runId); // finished rows only; no-op otherwise
    Q_INVOKABLE void dismissFinished(const QString &itemKey = {}); // "" = all finished rows
    Q_INVOKABLE QVariantMap run(const QString &runId) const; // same map as RunModel::get
    Q_INVOKABLE QVariantMap stateFor(const QString &itemKey) const; // RunSummary as {active,state,lastOutcome,lastExitCode,newestRunId}
    Q_INVOKABLE QString outcomeText(const QString &outcome, int exitCode, int signal, const QString &detail = {}) const;
    Q_INVOKABLE void refresh(); // re-poll every active run now

Q_SIGNALS:
    void runAdded(const QString &runId, const QString &itemKey);
    void runStateChanged(const QString &runId, const QString &state);
    void runFinished(const QString &runId, const QString &itemKey, const QString &outcome, int exitCode);
    void itemsRunStateChanged(const QStringList &itemKeys); // coalesced 100 ms; ItemModel refreshes badges
    void availableChanged();
    void errorTextChanged();
    void runningCountChanged();
    void finishedCountChanged();
    void reattachedChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
