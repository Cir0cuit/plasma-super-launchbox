// SPDX-License-Identifier: GPL-2.0-or-later
//
// See notifier.h. Implementation notes:
//
//  * Every message is a heap KNotification (CloseOnTimeout unless stated, auto-delete) with the
//    component of componentName(); actions are connected with the Notifier as context, so a
//    click after the widget is gone does nothing (callbacks die with plasmashell, nothing is
//    persisted).
//  * The notifyrc is located lazily (first message, first read of `available`, refresh()), never in
//    the constructor. Without it every message uses component "plasma_workspace" and event
//    "notification"; the urgency of our event is then set on the notification itself, because the
//    fallback event has no per-event urgency.
//  * runFinished: the first call opens a 1.5 s window (it is not restarted by later calls, so no
//    message waits longer than 1.5 s); when it closes, three or more pending runs become one
//    summary, fewer are sent one by one. Runs shown in the open LogFlyout (viewingRunId) are
//    dropped both when they arrive and when the window closes.
//  * Texts: outcome texts come from RunTracker::outcomeText through setOutcomeTexts(); finding
//    texts from RunOptions::findingText. Body lines are HTML-escaped (the notification server
//    renders a markup subset); log lines never carry environment values (the log body is program
//    output, the header is not read).
//
// Implementation choices:
//  * interactionWaiting uses event safetyWarning (it is a safety interaction, urgency High); its
//    body click and its "Review…" action both emit reopenRequested.
//  * The coalesced summary and batch messages also get a default action (showRunsRequested).
//  * Without an outcome-text function the text is "Finished" / "Failed".
//  * viewingRunId applies to runFinished only (alreadyRunning answers a launch the user just made).

#include "notifier.h"

#include <KFormat>
#include <KLocalizedString>
#include <KNotification>

#include <QDir>
#include <QHash>
#include <QPointer>
#include <QStandardPaths>
#include <QTimer>

#include "logstore.h"
#include "runoptions.h"
#include "runtracker.h"
#include "slbglobal.h"

namespace SLB
{
namespace
{
const QString kFallbackComponent = QStringLiteral("plasma_workspace");
const QString kFallbackEvent = QStringLiteral("notification");
constexpr int kCoalesceWindowMs = 1500;
constexpr int kCoalesceThreshold = 3;
constexpr int kMaxTrackedRuns = 32;
constexpr int kMaxFindingLines = 3;
constexpr int kMaxFailedNames = 5;

bool notifyrcInstalled()
{
    return !QStandardPaths::locate(QStandardPaths::GenericDataLocation, QStringLiteral("knotifications6/") + kComponentName + QStringLiteral(".notifyrc"))
                .isEmpty();
}

/// The kind's fallback icon (theme names that exist in Breeze).
QString kindIcon(const QString &kind)
{
    static const QHash<QString, QString> icons = {
        {QStringLiteral("elf"), QStringLiteral("application-x-executable")},
        {QStringLiteral("appimage"), QStringLiteral("application-vnd.appimage")},
        {QStringLiteral("shell"), QStringLiteral("application-x-shellscript")},
        {QStringLiteral("script"), QStringLiteral("text-x-script")},
        {QStringLiteral("desktop"), QStringLiteral("application-x-desktop")},
        {QStringLiteral("exe"), QStringLiteral("application-x-ms-dos-executable")},
        {QStringLiteral("jar"), QStringLiteral("application-x-java-archive")},
        {QStringLiteral("flatpakref"), QStringLiteral("application-vnd.flatpak.ref")},
        {QStringLiteral("flatpak"), QStringLiteral("application-vnd.flatpak.ref")},
        {QStringLiteral("chain"), QStringLiteral("media-playlist-play")},
    };
    return icons.value(kind, QStringLiteral("application-x-executable"));
}

/// A theme icon name (not a path, not a URL); paths in app_icon are not relied on.
bool isThemeName(const QString &icon)
{
    return !icon.isEmpty() && !icon.contains(QLatin1Char('/')) && !icon.contains(QLatin1Char(':'));
}

KNotification::Urgency eventUrgency(const QString &eventId)
{
    if (eventId == QLatin1String("itemFinished") || eventId == QLatin1String("finishedWhileAway") || eventId == QLatin1String("alreadyRunning")) {
        return KNotification::LowUrgency;
    }
    if (eventId == QLatin1String("itemFailed")) {
        return KNotification::NormalUrgency;
    }
    if (eventId == QLatin1String("safetyWarning")) {
        return KNotification::HighUrgency;
    }
    return KNotification::DefaultUrgency;
}

QString escaped(const QString &text)
{
    return text.toHtmlEscaped();
}
}

struct Notifier::Private {
    struct Pending {
        RunRecord rec;
        QString outcome;
        int exitCode = -1;
        int signal = 0;
        QString detail;
        qint64 durationMs = -1;
    };

    Notifier *q = nullptr;
#if defined(SLB_TESTING)
    QStringList sentForTesting; // "<eventId>: <text>", for the tests only (sentForTesting())
#endif
    QPointer<LogStore> logs;
    std::function<QString(const QString &, int, int, const QString &)> outcomeTexts;
    QList<Pending> pending;
    QTimer window;
    QList<QPair<QString, QPointer<KNotification>>> shown; // runId → notification, oldest first
    QString viewingRunId;
    bool located = false;
    bool available = false;
    QString errorText;
    std::unique_ptr<RunOptions> runOptions; // created on the first finding text

    /// refresh(): look again and announce changes.
    void locate()
    {
        const bool wasLocated = located;
        const bool oldAvailable = available;
        const QString oldError = errorText;
        located = false;
        ensureLocated();
        if (!wasLocated || oldAvailable != available) {
            Q_EMIT q->availableChanged();
        }
        if (oldError != errorText) {
            Q_EMIT q->errorTextChanged();
        }
    }

    /// First use (a message or a property read): set the values silently; nobody has seen them yet.
    void ensureLocated()
    {
        if (located) {
            return;
        }
        located = true;
        available = notifyrcInstalled();
        errorText = available ? QString() : QStringLiteral("notifyrc missing");
    }

    KNotification *create(const QString &eventId, const QString &title, const QString &text, const QString &iconName,
                          KNotification::NotificationFlags flags = KNotification::CloseOnTimeout)
    {
        ensureLocated();
        auto *n = new KNotification(available ? eventId : kFallbackEvent, flags);
        n->setComponentName(available ? kComponentName : kFallbackComponent);
        if (!available) {
            const KNotification::Urgency urgency = eventUrgency(eventId);
            if (urgency != KNotification::DefaultUrgency) {
                n->setUrgency(urgency);
            }
        }
        n->setTitle(title);
        n->setText(text);
        n->setIconName(iconName.isEmpty() ? kComponentName : iconName);
#if defined(SLB_TESTING)
        sentForTesting << eventId + QStringLiteral(": ") + text;
        if (sentForTesting.size() > 64) {
            sentForTesting.removeFirst(); // kept short: only tests read it
        }
#endif
        return n;
    }

    template<typename F>
    void addAction(KNotification *n, const QString &label, F &&slot)
    {
        KNotificationAction *action = n->addAction(label);
        QObject::connect(action, &KNotificationAction::activated, q, std::forward<F>(slot));
    }

    template<typename F>
    void addDefaultAction(KNotification *n, F &&slot)
    {
        KNotificationAction *action = n->addDefaultAction(i18nc("@action default notification action", "Open"));
        QObject::connect(action, &KNotificationAction::activated, q, std::forward<F>(slot));
    }

    void track(const QString &runId, KNotification *n)
    {
        if (runId.isEmpty()) {
            return;
        }
        for (int i = shown.size() - 1; i >= 0; --i) {
            if (shown.at(i).first == runId || !shown.at(i).second) {
                shown.removeAt(i);
            }
        }
        shown.append({runId, QPointer<KNotification>(n)});
        while (shown.size() > kMaxTrackedRuns) {
            shown.removeFirst(); // forgotten, not closed
        }
    }

    QString outcomeText(const Pending &p) const
    {
        if (outcomeTexts) {
            const QString text = outcomeTexts(p.outcome, p.exitCode, p.signal, p.detail);
            if (!text.isEmpty()) {
                return text;
            }
        }
        return Outcome::isFailure(p.outcome) ? i18nc("@info notification", "Failed") : i18nc("@info notification", "Finished");
    }

    QString findingText(const QString &code, const QStringList &args)
    {
        if (!runOptions) {
            runOptions = std::make_unique<RunOptions>();
        }
        const QString text = runOptions->findingText(code, args);
        return text.isEmpty() ? code : text;
    }

    void sendRun(const Pending &p)
    {
        const RunRecord &rec = p.rec;
        const bool failure = Outcome::isFailure(p.outcome);
        QString line = outcomeText(p);
        if (p.durationMs >= 0) {
            line += QStringLiteral(" · ") + KFormat().formatSpelloutDuration(quint64(p.durationMs));
        }
        if (rec.root) {
            line += QStringLiteral(" · ") + i18nc("@info notification, the run had root rights", "as administrator");
        }
        QString body = escaped(line);
        if (failure && !rec.logPath.isEmpty() && logs) {
            const QString last = logs->lastLines(rec.logPath, 2, 200);
            if (!last.trimmed().isEmpty()) {
                body += QLatin1Char('\n') + escaped(last.trimmed());
            }
        }
        const QString icon = isThemeName(rec.iconName) ? rec.iconName : kindIcon(rec.itemKind);
        KNotification *n = create(failure ? QStringLiteral("itemFailed") : QStringLiteral("itemFinished"),
                                  rec.itemName.isEmpty() ? i18n("Super Launchbox") : rec.itemName, body, icon);
        const bool hasLog = !rec.logPath.isEmpty() || !rec.journalIdentifier.isEmpty();
        const QString runId = rec.runId;
        if (hasLog) {
            addAction(n, i18nc("@action:button notification", "Show Log"), [this, runId]() {
                Q_EMIT q->showLogRequested(runId);
            });
        }
        if (!rec.itemKey.isEmpty()) {
            const QString key = rec.itemKey;
            const QStringList extraArgs = rec.extraArgs;
            const QString desktopAction = rec.desktopAction;
            addAction(n, i18nc("@action:button notification", "Run Again"), [this, key, extraArgs, desktopAction]() {
                Q_EMIT q->runAgainRequested(key, extraArgs, desktopAction);
            });
        }
        addDefaultAction(n, [this, runId, hasLog]() {
            if (hasLog) {
                Q_EMIT q->showLogRequested(runId);
            } else {
                Q_EMIT q->showRunsRequested();
            }
        });
        track(runId, n);
        n->sendEvent();
    }

    void sendSummary(const QList<Pending> &runs)
    {
        int failed = 0;
        for (const Pending &p : runs) {
            if (Outcome::isFailure(p.outcome)) {
                ++failed;
            }
        }
        KNotification *n = create(failed > 0 ? QStringLiteral("itemFailed") : QStringLiteral("itemFinished"),
                                  i18n("Super Launchbox"),
                                  escaped(i18ncp("@info notification", "%1 item finished, %2 failed", "%1 items finished, %2 failed", runs.size(), failed)),
                                  kComponentName);
        addAction(n, i18nc("@action:button notification", "Show"), [this]() {
            Q_EMIT q->showRunsRequested();
        });
        addDefaultAction(n, [this]() {
            Q_EMIT q->showRunsRequested();
        });
        for (const Pending &p : runs) {
            track(p.rec.runId, n);
        }
        n->sendEvent();
    }

    void flush()
    {
        window.stop();
        QList<Pending> runs;
        runs.swap(pending);
        if (!viewingRunId.isEmpty()) {
            runs.removeIf([this](const Pending &p) {
                return p.rec.runId == viewingRunId;
            });
        }
        if (runs.size() >= kCoalesceThreshold) {
            sendSummary(runs);
            return;
        }
        for (const Pending &p : std::as_const(runs)) {
            sendRun(p);
        }
    }
};

Notifier::Notifier(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->window.setSingleShot(true);
    connect(&d->window, &QTimer::timeout, this, [this]() {
        d->flush();
    });
}

Notifier::~Notifier() = default;

bool Notifier::available() const
{
    d->ensureLocated();
    return d->available;
}

QString Notifier::errorText() const
{
    d->ensureLocated();
    return d->errorText;
}

QString Notifier::componentName()
{
    return notifyrcInstalled() ? kComponentName : kFallbackComponent;
}

void Notifier::setLogStore(LogStore *logs)
{
    d->logs = logs;
}

void Notifier::setOutcomeTexts(std::function<QString(const QString &, int, int, const QString &)> fn)
{
    d->outcomeTexts = std::move(fn);
}

void Notifier::runFinished(const RunRecord &rec, const QString &outcome, int exitCode, int signal, const QString &detail, qint64 durationMs)
{
    if (!rec.runId.isEmpty() && rec.runId == d->viewingRunId) {
        return; // the user is looking at this run's log
    }
    d->pending.append({rec, outcome, exitCode, signal, detail, durationMs});
    if (!d->window.isActive()) {
        d->window.start(slbInterval(kCoalesceWindowMs));
    }
}

void Notifier::batchFinished(const BatchSummary &s)
{
    if (s.notify == QLatin1String("never")) {
        return;
    }
    if (s.notify == QLatin1String("failure") && s.failed <= 0) {
        return;
    }
    QString text = i18nc("@info notification", "%1 of %2 succeeded", s.succeeded, s.total);
    if (s.stoppedEarly) {
        text += QStringLiteral(" · ") + i18nc("@info notification", "stopped after a failure");
    }
    if (s.skipped > 0) {
        text += QStringLiteral(" · ") + i18ncp("@info notification", "%1 skipped", "%1 skipped", s.skipped);
    }
    QString body = escaped(text);
    const QStringList failedNames = s.failedNames.mid(0, kMaxFailedNames);
    for (const QString &name : failedNames) {
        body += QLatin1Char('\n') + escaped(name);
    }
    const QString title = s.name.isEmpty() ? i18nc("@title notification, several items run together", "Batch") : s.name;
    const QString icon = isThemeName(s.iconName) ? s.iconName : (s.chainId.isEmpty() ? kComponentName : QStringLiteral("media-playlist-play"));
    KNotification *n = d->create(QStringLiteral("batchFinished"), title, body, icon);
    d->addAction(n, i18nc("@action:button notification", "Show"), [this]() {
        Q_EMIT showRunsRequested();
    });
    if (!s.chainId.isEmpty()) {
        const QString key = QStringLiteral("chain:") + s.chainId;
        d->addAction(n, i18nc("@action:button notification", "Run Again"), [this, key]() {
            Q_EMIT runAgainRequested(key, {}, QString());
        });
    }
    d->addDefaultAction(n, [this]() {
        Q_EMIT showRunsRequested();
    });
    for (const QString &runId : s.runIds) {
        d->track(runId, n);
    }
    n->sendEvent();
}

void Notifier::finishedWhileAway(int total, int failed, const QStringList &runIds)
{
    if (total <= 0) {
        return;
    }
    const QString text = i18ncp("@info notification",
                                "%1 item finished while the widget was not running; %2 failed",
                                "%1 items finished while the widget was not running; %2 failed",
                                total,
                                failed);
    KNotification *n = d->create(QStringLiteral("finishedWhileAway"), i18n("Super Launchbox"), escaped(text), kComponentName);
    d->addAction(n, i18nc("@action:button notification", "Show History"), [this]() {
        Q_EMIT showHistoryRequested(QString());
    });
    d->addDefaultAction(n, [this]() {
        Q_EMIT showHistoryRequested(QString());
    });
    for (const QString &runId : runIds) {
        d->track(runId, n);
    }
    n->sendEvent();
}

void Notifier::alreadyRunning(const QString &itemKey, const QString &name, const QString &runId)
{
    Q_UNUSED(itemKey)
    KNotification *n = d->create(QStringLiteral("alreadyRunning"),
                                 name,
                                 escaped(i18nc("@info notification", "%1 is already running", name)),
                                 kComponentName);
    d->addAction(n, i18nc("@action:button notification", "Show Log"), [this, runId]() {
        Q_EMIT showLogRequested(runId);
    });
    d->addAction(n, i18nc("@action:button notification", "Stop"), [this, runId]() {
        Q_EMIT stopRequested(runId);
    });
    d->addDefaultAction(n, [this, runId]() {
        Q_EMIT showLogRequested(runId);
    });
    n->sendEvent();
}

void Notifier::safetyRefused(const RunRecord &rec, const QString &code, const QString &detail)
{
    // the helper joins a finding's arguments with '\n'
    const QStringList args = detail.isEmpty() ? QStringList() : detail.split(QLatin1Char('\n'));
    const QString text = d->findingText(code, args);
    KNotification *n = d->create(QStringLiteral("safetyWarning"),
                                 rec.itemName.isEmpty() ? i18n("Super Launchbox") : rec.itemName,
                                 escaped(text),
                                 QStringLiteral("dialog-warning"));
    const QString key = rec.itemKey;
    d->addAction(n, i18nc("@action:button notification", "Show Details"), [this, key]() {
        Q_EMIT showHistoryRequested(key);
    });
    d->addDefaultAction(n, [this, key]() {
        Q_EMIT showHistoryRequested(key);
    });
    d->track(rec.runId, n);
    n->sendEvent();
}

void Notifier::safetyWarning(const QString &itemKey, const QString &name, const QList<Finding> &findings)
{
    Q_UNUSED(itemKey)
    if (findings.isEmpty()) {
        return;
    }
    QStringList lines;
    for (const Finding &f : findings) {
        if (lines.size() >= kMaxFindingLines) {
            break;
        }
        lines.append(escaped(d->findingText(f.code, f.args)));
    }
    KNotification *n = d->create(QStringLiteral("safetyWarning"),
                                 name.isEmpty() ? i18n("Super Launchbox") : name,
                                 lines.join(QLatin1Char('\n')),
                                 QStringLiteral("dialog-warning"));
    d->addAction(n, i18nc("@action:button notification", "Show Details"), [this]() {
        Q_EMIT showRunsRequested();
    });
    d->addDefaultAction(n, [this]() {
        Q_EMIT showRunsRequested();
    });
    n->sendEvent();
}

void Notifier::interactionWaiting(const QString &requestId, const QString &itemKey, const QString &name)
{
    Q_UNUSED(itemKey)
    KNotification *n = d->create(QStringLiteral("safetyWarning"),
                                 name.isEmpty() ? i18n("Super Launchbox") : name,
                                 escaped(i18nc("@info notification", "Needs your approval")),
                                 QStringLiteral("dialog-password"));
    d->addAction(n, i18nc("@action:button notification", "Review…"), [this, requestId]() {
        Q_EMIT reopenRequested(requestId);
    });
    d->addDefaultAction(n, [this, requestId]() {
        Q_EMIT reopenRequested(requestId);
    });
    n->sendEvent();
}

void Notifier::closeFor(const QString &runId)
{
    if (runId.isEmpty()) {
        return;
    }
    d->pending.removeIf([&runId](const Private::Pending &p) {
        return p.rec.runId == runId;
    });
    for (int i = d->shown.size() - 1; i >= 0; --i) {
        if (d->shown.at(i).first != runId) {
            continue;
        }
        const QPointer<KNotification> n = d->shown.at(i).second;
        d->shown.removeAt(i);
        if (n) {
            n->close();
        }
    }
}

void Notifier::setViewingRunId(const QString &runId)
{
    d->viewingRunId = runId;
}

#if defined(SLB_TESTING)
QStringList Notifier::sentForTesting() const
{
    return d->sentForTesting;
}
#endif

void Notifier::refresh()
{
    d->locate();
}
}
