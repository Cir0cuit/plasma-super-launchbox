// SPDX-License-Identifier: GPL-2.0-or-later
//
// Notifier — every desktop notification of one widget instance through KNotification with the
// widget's own component name, and the actions on them.
//
// Events (data/notifications/io.github.cir0cuit.superlaunchbox.notifyrc): itemFinished, itemFailed,
// batchFinished, finishedWhileAway, alreadyRunning, safetyWarning (orphanLoginItems is sent by
// InstanceRegistry, once per process). Without the installed notifyrc every message uses the
// fallback component "plasma_workspace" / event "notification" (available = false).
//
// Whether to send is decided by the callers (RunTracker, BatchRunner); Notifier formats, coalesces
// runFinished calls for 1.5 s (≥ 3 → one summary), never notifies a run the user is watching in an
// open LogFlyout (viewingRunId), and turns actions into signals that LaunchboxInstance wires.
// componentName() is static so InstanceRegistry can use it.

#pragma once

#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>

#include <functional>
#include <memory>

#include "itemtypes.h"
#include "launchplan.h"

namespace SLB
{
class LogStore;

struct BatchSummary {
    QString batchId, chainId, name, iconName;
    int total = 0, succeeded = 0, failed = 0, skipped = 0;
    QStringList failedNames; // "name (outcomeText)" for up to 5 failed members
    qint64 durationMs = -1;
    bool stoppedEarly = false;
    QString notify; // notify of the chain item / global layer
    QStringList runIds;
};

class Notifier : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: our notifyrc was found; false → fallback component "plasma_workspace"/event "notification".
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)

public:
    explicit Notifier(QObject *parent = nullptr);
    ~Notifier() override;

    bool available() const;
    QString errorText() const;

    /// kComponentName when our notifyrc is installed, else "plasma_workspace" (event "notification").
    /// InstanceRegistry uses it for the event "orphanLoginItems".
    static QString componentName();
    void setLogStore(LogStore *logs); // for the last output lines of failures
    void setOutcomeTexts(std::function<QString(const QString &, int, int, const QString &)> fn); // RunTracker::outcomeText
    void runFinished(const RunRecord &rec, const QString &outcome, int exitCode, int signal, const QString &detail, qint64 durationMs);
    void batchFinished(const BatchSummary &s);
    void finishedWhileAway(int total, int failed, const QStringList &runIds);
    void alreadyRunning(const QString &itemKey, const QString &name, const QString &runId); // singleInstanceAction "notify"
    void safetyRefused(const RunRecord &rec, const QString &code, const QString &detail);
    void safetyWarning(const QString &itemKey, const QString &name, const QList<Finding> &findings); // SafetyChecker background scan
    // The orphanLoginItems notification is sent once per process by InstanceRegistry, not here.
    /// "Needs your approval" with action "Review…" → reopenRequested(requestId).
    /// Called by LaunchFlow when neither the popup nor its fallback window could show a pending interaction.
    Q_INVOKABLE void interactionWaiting(const QString &requestId, const QString &itemKey, const QString &name);
    void closeFor(const QString &runId); // closes a still-shown notification of that run
    void setViewingRunId(const QString &runId); // from LaunchboxInstance.viewingRunId
    Q_INVOKABLE void refresh(); // re-locate the notifyrc
#if defined(SLB_TESTING)
    /// Tests only: "<eventId>: <text>" of the last 64 notifications. Built only into
    /// the test libraries, so plasmashell never keeps notification texts for it.
    QStringList sentForTesting() const;
#endif

Q_SIGNALS:
    void showLogRequested(const QString &runId);
    void showRunsRequested(); // open RunningFlyout
    void showHistoryRequested(const QString &itemKey);
    void runAgainRequested(const QString &itemKey, const QStringList &extraArgs, const QString &desktopAction);
    void stopRequested(const QString &runId);
    void reopenRequested(const QString &requestId); // → Launcher::reopen (LaunchboxInstance wiring)
    void availableChanged();
    void errorTextChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
