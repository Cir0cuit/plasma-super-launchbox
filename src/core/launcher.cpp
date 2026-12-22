// SPDX-License-Identifier: GPL-2.0-or-later
//
// See launcher.h. Implementation notes:
//
//  * Every launch() or prepare() is one Request in d->requests, driven by a small state machine:
//    lookup → readiness → resolve → single instance → elevation → safety → desktop entries →
//    arguments → build (which resolves again, so the command that runs is the one built from the
//    current settings) → confirm → record and start. The pipeline starts on a zero timer, so
//    launch() always returns the requestId before any signal of that request is emitted.
//    Asynchronous steps (tool readiness, signature wait, SafetyChecker, root approval, restart of
//    a running instance, xhost) carry the request's epoch; a callback for a request that was
//    cancelled or moved on is dropped.
//  * One interaction per request at a time. respond() routes the answer to the handler of the
//    open interaction; answers the interaction type does not offer are ignored with a warning.
//    A `run` answer to a `safety` interaction shown with canRun=false is never accepted.
//    Every terminal path closes the open interaction (interactionClosed) and drops the request.
//  * The safety step also shows the `safety` flyout (canRun) for S40, an Info finding: the original
//    of the protected copy that is about to run as administrator has changed. The flyout offers
//    "Update the Protected Copy…" (its readopt action) and "Run Anyway" (the copy as it is); once
//    per request, at every such start until the copy is updated. prepare() does not (a batch has
//    no per-member dialog for it): there the existing copy runs. With S40 the root approval is
//    never merged with the passwordless one: its own flyout, which has the action, comes first and
//    counts as the one time.
//  * Every answer re-runs the lookup first: an item rescanned away while its request waited fails
//    with R10.
//  * prepare() (BatchRunner) runs the steps from lookup to arguments without the single-instance
//    prompt (R05 blocks), without the elevation-availability failure (the batch chooses one
//    method), without the confirmation, and reports Block and unacknowledged warnings instead of
//    showing them. The internal option "_approve" (the per-member "Approve…" of batchSafety) makes
//    it show the member's root confirmation (`safety`, variant rootApproval) instead of returning
//    blocked. A user cancel ends a prepare with blocked=true and an empty errorCode.
//  * lastargs.json is read in setToken and written atomically (0600) after a start with
//    prompted arguments; rememberPromptedArgs=false deletes it, also when it was set before the
//    token (the file goes as soon as setToken makes the path known).
//  * A Chain key is handed to BatchRunner::runChain and the request ends silently; BatchRunner
//    reports an unknown or oversized chain (batchFailed R10/R13), once.
//  * prepare() takes the internal option "_requestId" as its request id (BatchRunner's handle for
//    cancelling it in stopBatch).
//
// Implementation choices:
//  * `singleInstance` answer `showLog` ends the request silently; LaunchFlow opens the log with the
//    runId it received in the interaction data (the Launcher has no route to the log flyout).
//  * `notify` uses the Notifier given with setNotifier; without one the request fails with R05.
//  * The build step resolves the settings again. When the settings the elevation and safety steps
//    checked have changed since (the command object of Settings::rootCommandInput plus runAsRoot,
//    the method and the run mode), the request goes through those two steps again before it builds,
//    and an args or safety flyout shown for the old settings no longer counts as the confirmation.
//  * A helper refusal (RootSession::checkResult "refuse") is merged into SafetyChecker and shown
//    as a separate `safety` interaction (canRun=false) whose only effects are approve/reapprove.
//  * E07 (working directory missing) is checked with QFileInfo right before the start.
//  * A passwordless start the helper refused because the item is not approved (S44) or
//    changed since its approval (S45) opens the `approveNoPasswd` interaction instead. "approve"
//    builds the item again (with the protected copy's path when the item file is not protected:
//    the copy is made in the same session) and runs an approval session with the first method that
//    asks for a password (pkexec, run0, kdesu); after APPROVED the launch is repeated with the same
//    arguments and without a confirmation. A failure reopens the interaction with the error; a
//    closed password dialog ends it silently. The protected copy is recorded exactly as an adopt
//    records it (`adopted` override field, approval pinned to the copy).
//  * Before that refusal can happen (after the build, before the confirmation): a single
//    passwordless start in mode "approved" is compared with the list of approved programs the
//    helper reads (SudoersSetup::checkPasswordless, on a worker thread: it hashes the item file).
//    Not approved or changed → the request's own `approveNoPasswd` interaction; "approve" runs the
//    approval session, then the resolve, elevation and safety steps again and the start, without a
//    second check and without the confirmation. Nothing is started before that, so no terminal
//    shows the refusal and no notification is sent. A list the user cannot read leaves it to the
//    helper (the refusal path above); its refusal in a terminal closes that terminal (RunTracker,
//    RunRecord::offersApproval).
//  * The first passwordless start of an item never approved as administrator (the safety step
//    blocked only by S14/S38, method sudo-nopasswd really used, mode "approved" and no approval for
//    the key: SudoersSetup::passwordlessApprovalNeeded) shows ONE dialog: no `safety` flyout at the
//    safety step; after the build, with the plan (and so the arguments) known, the request's own
//    `approveNoPasswd` interaction with `rootApproval` (whether it reads "new" or "changed" is found
//    out on a worker thread; only the test in the safety step hashes on the GUI thread, item files
//    up to kSyncHashLimit, and only when an approval for the key exists). "approve" runs the same
//    approval session, then records the root approval (TrustStore::approveRoot of the file that
//    runs, or the pinned approval of the copy), accepts the warnings it listed, resolves again (the
//    copy runs now) and goes on with the elevation and safety steps; the dialog counts as the
//    confirmation. A closed password dialog ends the request; a failure reopens the dialog with the
//    error.

#include "launcher.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocale>
#include <QPointer>
#include <QProcessEnvironment>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSet>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>

#include <KLocalizedString>
#include <KShell>

#include <algorithm>
#include <fcntl.h>
#include <map>
#include <sys/stat.h>
#include <unistd.h>

#include "batchrunner.h"
#include "commandbuilder.h"
#include "desktopentry.h"
#include "envfilter.h"
#include "fileops.h"
#include "itemstore.h"
#include "jsonutil.h"
#include "notifier.h"
#include "pathcheck.h"
#include "rootsession.h"
#include "runoptions.h"
#include "runtracker.h"
#include "safetychecker.h"
#include "settingsresolver.h"
#include "signaturechecker.h"
#include "slbglobal.h"
#include "sudoerssetup.h"
#include "toolprobe.h"
#include "truststore.h"
#include "unitnames.h"
#include "xhostguard.h"

namespace SLB
{
namespace
{
constexpr int kMaxPending = 8;
constexpr int kToolWaitMs = 5000; // tool readiness
constexpr int kSignatureWaitMs = 15000; // safety step, root AppImage
constexpr int kRestartGraceMs = 5000; // restart of a running instance: stopTimeoutSec + 5 s
constexpr int kLinkOpenWaitMs = 15000; // KIO's answer for a Type=Link launcher
constexpr int kLastArgsPerItem = 10; // in lastargs.json
constexpr int kLastArgsItems = 1000;
constexpr qint64 kSyncHashLimit = 16 * 1024 * 1024; // item files hashed on the GUI thread in the safety step
const QString kDummyRunId = QStringLiteral("0000000000000000");

QString planKindId(LaunchPlan::Kind kind)
{
    switch (kind) {
    case LaunchPlan::Kind::UserUnit:
        return QStringLiteral("unit");
    case LaunchPlan::Kind::Terminal:
        return QStringLiteral("terminal");
    case LaunchPlan::Kind::Elevated:
        return QStringLiteral("elevated");
    case LaunchPlan::Kind::ElevatedTerminal:
        return QStringLiteral("elevatedTerminal");
    case LaunchPlan::Kind::Chain:
        return QStringLiteral("chain");
    case LaunchPlan::Kind::OpenUrl:
        return QStringLiteral("openUrl");
    case LaunchPlan::Kind::Invalid:
        break;
    }
    return QStringLiteral("invalid");
}

QString severityId(Severity s)
{
    switch (s) {
    case Severity::Info:
        return QStringLiteral("info");
    case Severity::Warning:
        return QStringLiteral("warning");
    case Severity::Error:
        return QStringLiteral("error");
    case Severity::Block:
        return QStringLiteral("block");
    }
    return QStringLiteral("info");
}

/// The fields of the command object (Settings::rootCommandInput) that differ, as
/// [{field, old, new}]; env variables one by one ("settings.env.<NAME>", null = unset), the item
/// path as "path", other fields as "settings.<name>". Values are display text.
QVariantList commandChanges(const QJsonObject &before, const QJsonObject &now)
{
    const auto text = [](const QJsonValue &v) -> QString {
        if (v.isUndefined() || v.isNull()) {
            return QString();
        }
        if (v.isString()) {
            return v.toString();
        }
        if (v.isBool()) {
            return v.toBool() ? QStringLiteral("true") : QStringLiteral("false");
        }
        if (v.isDouble()) {
            return QString::number(v.toDouble());
        }
        if (v.isArray()) {
            QStringList words;
            for (const QJsonValue &w : v.toArray()) {
                words << w.toString();
            }
            return QString::fromUtf8(CommandBuilder::shellQuoteJoin(words));
        }
        return QString::fromUtf8(QJsonDocument(v.toObject()).toJson(QJsonDocument::Compact));
    };
    QVariantList out;
    QStringList keys = now.keys();
    for (const QString &k : before.keys()) {
        if (!keys.contains(k)) {
            keys << k;
        }
    }
    std::sort(keys.begin(), keys.end());
    for (const QString &k : std::as_const(keys)) {
        if (k == QLatin1String("v") || before.value(k) == now.value(k)) {
            continue;
        }
        if (k == QLatin1String("env")) {
            const QJsonObject a = before.value(k).toObject();
            const QJsonObject b = now.value(k).toObject();
            QStringList names = b.keys();
            for (const QString &n : a.keys()) {
                if (!names.contains(n)) {
                    names << n;
                }
            }
            std::sort(names.begin(), names.end());
            for (const QString &n : std::as_const(names)) {
                if (a.value(n) != b.value(n)) {
                    out.append(QVariantMap{{QStringLiteral("field"), QStringLiteral("settings.env.") + n},
                                           {QStringLiteral("old"), text(a.value(n))},
                                           {QStringLiteral("new"), text(b.value(n))}});
                }
            }
            continue;
        }
        const QString field = (k == QLatin1String("path") || k == QLatin1String("kind")) ? k : QStringLiteral("settings.") + k;
        out.append(QVariantMap{{QStringLiteral("field"), field}, {QStringLiteral("old"), text(before.value(k))}, {QStringLiteral("new"), text(now.value(k))}});
    }
    return out;
}

bool isRootPlan(const LaunchPlan &plan)
{
    return plan.kind == LaunchPlan::Kind::Elevated || plan.kind == LaunchPlan::Kind::ElevatedTerminal;
}

/// Request ids: 16 lower-case hex, independent of UnitNames (run ids still come from UnitNames::newRunId).
QString newRequestId()
{
    static const char hex[] = "0123456789abcdef";
    QString id;
    id.reserve(16);
    for (int i = 0; i < 16; ++i) {
        id.append(QLatin1Char(hex[QRandomGenerator::system()->bounded(16)]));
    }
    return id;
}

/// KShell split (shell metacharacters are an error, ~ is expanded): "x " + text, first word
/// dropped. errorId "" | "quoting" | "meta".
QStringList splitPromptedArgs(const QString &text, QString *errorId)
{
    KShell::Errors err = KShell::NoError;
    QStringList words = KShell::splitArgs(QStringLiteral("x ") + text, KShell::AbortOnMeta | KShell::TildeExpand, &err);
    if (err == KShell::BadQuoting) {
        *errorId = QStringLiteral("quoting");
        return {};
    }
    if (err == KShell::FoundMeta) {
        *errorId = QStringLiteral("meta");
        return {};
    }
    errorId->clear();
    if (!words.isEmpty()) {
        words.removeFirst();
    }
    return words;
}
}

struct Launcher::Private {
    Launcher *q = nullptr;
    QPointer<RunTracker> runs;
    QPointer<ItemStore> store;
    QPointer<TrustStore> trust;
    QPointer<SafetyChecker> safety;
    QPointer<XhostGuard> xhost;
    QPointer<FileOps> fileOps;
    QPointer<BatchRunner> batch;
    QPointer<SignatureChecker> signatures;
    QPointer<Notifier> notifier;
    Paths paths;
    QString token;
    bool rememberArgs = true;
    bool sudoNoPasswdAllowed = false; // main.xml allowPasswordlessSudo
    ItemLookup lookup;
    InputBuilder inputBuilder;
    bool lastAvailable = false;
    std::unique_ptr<RunOptions> runOptions; // texts of S.. and N.. codes (created on first use)

    struct LastArgs {
        qint64 usedMs = 0;
        QList<QStringList> recent;
    };
    QHash<QString, LastArgs> lastArgs;

    struct Request {
        QString id, key, runId;
        QVariantMap options;
        bool prepareMode = false;
        bool approveMode = false; // prepare with "_approve"
        Prepared prepared;
        Answer external; // requestInteraction()
        std::optional<QString> openingLink; // openLink(): the address FileOps was asked to open
        int epoch = 0;
        ItemInfo info; // lookup result (name, icon)
        ToolSnapshot tools;
        LaunchInput input;
        bool haveInput = false;
        QString desktopAction;
        bool explicitArgs = false;
        bool prompted = false;
        bool argsShown = false, safetyShown = false, confirmShown = false;
        /// The safety step found the root approval missing (S14/S38 only) for a passwordless start that
        /// is not approved yet either: no `safety` flyout, one `approveNoPasswd` after the build.
        bool mergedApproval = false;
        /// The passwordless approval of that one decision is recorded; only the root approval is
        /// left (it failed): "Try Again" records just that, without a second password.
        bool passwordlessApproved = false;
        /// The passwordless approval was just given for this request: start without
        /// checking the list again (the helper still checks; a refusal opens the approval).
        bool passwordlessJustApproved = false;
        QStringList confirmedArgv;
        QByteArray checkedSettings; // what the elevation and safety steps last checked (safetyFingerprint)
        bool settingsChanged = false; // edited after an interaction that counted as the confirmation
        SafetyReport report;
        QList<Finding> shownFindings;
        QStringList acceptedCodes; // warnings shown with an approval: not asked again after it
        /// A `safety` flyout of this request listed S40 (the original of the protected copy has
        /// changed) with "Update the Protected Copy…": the request does not ask about it again.
        bool outdatedCopyShown = false;
        LaunchPlan plan;
        // open interaction
        QString interactionType;
        QVariantMap interactionData;
        std::function<void(const QString &, const QVariantMap &)> handler;
        // waits
        QList<QMetaObject::Connection> connections;
        QPointer<QTimer> timer;
    };
    using RequestPtr = std::shared_ptr<Request>;
    std::map<QString, RequestPtr> requests; // ordered by id creation is not needed; pending() sorts by insertion
    QStringList order; // request ids in creation order

    // ---- helpers ----
    RunOptions *texts()
    {
        if (!runOptions) {
            runOptions = std::make_unique<RunOptions>();
        }
        return runOptions.get();
    }

    RequestPtr find(const QString &id) const
    {
        auto it = requests.find(id);
        return it == requests.end() ? RequestPtr() : it->second;
    }

    QString displayName(const ItemInfo &info) const
    {
        if (store) {
            const QString name = store->overrideObject(info.key).value(QStringLiteral("name")).toString();
            if (!name.isEmpty()) {
                return name;
            }
        }
        if (!info.scannedName.isEmpty()) {
            return info.scannedName;
        }
        return QFileInfo(info.path).fileName();
    }

    static QString iconOf(const ItemInfo &info)
    {
        return info.themeIcon.isEmpty() ? info.fallbackIcon : info.themeIcon;
    }

    void clearWaits(const RequestPtr &r)
    {
        for (const auto &c : std::as_const(r->connections)) {
            QObject::disconnect(c);
        }
        r->connections.clear();
        if (r->timer) {
            r->timer->stop();
            r->timer->deleteLater();
        }
        r->timer = nullptr;
    }

    void closeInteraction(const RequestPtr &r)
    {
        if (r->interactionType.isEmpty()) {
            return;
        }
        r->interactionType.clear();
        r->interactionData.clear();
        r->handler = nullptr;
        Q_EMIT q->interactionClosed(r->id);
        Q_EMIT q->pendingChanged();
    }

    void openInteraction(const RequestPtr &r, const QString &type, QVariantMap data, std::function<void(const QString &, const QVariantMap &)> handler)
    {
        data.insert(QStringLiteral("requestId"), r->id);
        data.insert(QStringLiteral("type"), type);
        data.insert(QStringLiteral("key"), r->key);
        if (!data.contains(QStringLiteral("name"))) {
            data.insert(QStringLiteral("name"), displayName(r->info));
        }
        if (!data.contains(QStringLiteral("icon"))) {
            data.insert(QStringLiteral("icon"), iconOf(r->info));
        }
        const bool wasOpen = !r->interactionType.isEmpty();
        r->interactionType = type;
        r->interactionData = data;
        r->handler = std::move(handler);
        Q_EMIT q->interactionRequested(r->id, type, data);
        if (!wasOpen) {
            Q_EMIT q->pendingChanged();
        }
    }

    /// Drops the request; closes its interaction. No launched/launchFailed here.
    void drop(const RequestPtr &r)
    {
        clearWaits(r);
        ++r->epoch;
        closeInteraction(r);
        requests.erase(r->id);
        order.removeAll(r->id);
    }

    void endPrepared(const RequestPtr &r, bool blocked, const QString &code = {}, const QStringList &args = {})
    {
        PreparedLaunch p;
        p.key = r->key;
        p.info = r->haveInput ? r->input.item : r->info;
        p.settings = r->input.settings;
        p.input = r->input;
        p.findings = r->shownFindings;
        p.blocked = blocked;
        p.errorCode = code;
        p.errorArgs = args;
        if (p.info.key.isEmpty()) {
            p.info.key = r->key;
        }
        Prepared done = r->prepared;
        drop(r);
        if (done) {
            done(p);
        }
    }

    void fail(const RequestPtr &r, const QString &code, const QStringList &args = {})
    {
        if (r->prepareMode) {
            endPrepared(r, true, code, args);
            return;
        }
        const QString id = r->id, key = r->key;
        drop(r);
        qCDebug(SLB_LOG) << "launch" << id << "failed:" << code;
        Q_EMIT q->launchFailed(id, key, code, q->codeText(code, args));
    }

    /// The user cancelled (or the request ended without a launch): no signal.
    void endSilently(const RequestPtr &r)
    {
        if (r->prepareMode) {
            endPrepared(r, true);
            return;
        }
        drop(r);
    }

    void succeed(const RequestPtr &r, const QStringList &runIds)
    {
        const QString id = r->id, key = r->key;
        drop(r);
        Q_EMIT q->launched(id, key, runIds);
    }

    /// Runs `fn` later if the request is still alive at the same epoch.
    std::function<void()> guard(const RequestPtr &r, std::function<void(const RequestPtr &)> fn)
    {
        const QString id = r->id;
        const int epoch = r->epoch;
        QPointer<Launcher> self(q);
        return [self, this, id, epoch, fn]() {
            if (!self) {
                return;
            }
            RequestPtr cur = find(id);
            if (!cur || cur->epoch != epoch) {
                return;
            }
            fn(cur);
        };
    }

    /// The lookup again before acting on an answer: false (and R10) when the item disappeared.
    bool stillThere(const RequestPtr &r)
    {
        if (!lookup) {
            return true;
        }
        if (lookup(r->key).has_value()) {
            return true;
        }
        fail(r, QStringLiteral("R10"), {r->key});
        return false;
    }

    BuildContext contextFor(const RequestPtr &r, const QString &runId) const
    {
        BuildContext ctx = q->buildContext(runId);
        ctx.tools = r->tools;
        ctx.activationToken = r->options.value(QStringLiteral("activationToken")).toString();
        return ctx;
    }

    QVariantList findingsData(const QList<Finding> &findings)
    {
        QVariantList list;
        for (const Finding &f : findings) {
            QVariantMap m;
            m.insert(QStringLiteral("code"), f.code);
            m.insert(QStringLiteral("severity"), severityId(f.severity));
            m.insert(QStringLiteral("args"), f.args);
            m.insert(QStringLiteral("text"), texts()->findingText(f.code, f.args));
            list.append(m);
        }
        return list;
    }

    /// The folder the program runs in: a root item's own (CommandBuilder moves a passwordless start
    /// without a configured folder), else the setting.
    static QString workingDirOf(const LaunchPlan &plan, const EffectiveSettings &eff)
    {
        return plan.elevated && !plan.elevated->items.isEmpty() ? plan.elevated->items.first().cwd : eff.workingDir;
    }

    // ---- lastargs.json ----
    QString lastArgsPath() const
    {
        if (token.isEmpty() || paths.stateBase.isEmpty()) {
            return {};
        }
        return paths.lastArgsFile(token);
    }

    void loadLastArgs()
    {
        lastArgs.clear();
        const QString path = lastArgsPath();
        if (path.isEmpty()) {
            return;
        }
        if (!rememberArgs) {
            // Off → the file is deleted and never written. The setting may have been
            // turned off before the token (and so the path) was known: a file left from an
            // earlier session goes as soon as the path is.
            QFile::remove(path);
            return;
        }
        const auto doc = readJsonFile(path, 4 * 1024 * 1024);
        if (!doc || !doc->isObject() || doc->object().value(QStringLiteral("v")).toInt() != 1) {
            return;
        }
        const QJsonObject items = doc->object().value(QStringLiteral("items")).toObject();
        for (auto it = items.begin(); it != items.end(); ++it) {
            const QJsonObject e = it.value().toObject();
            LastArgs la;
            la.usedMs = qint64(e.value(QStringLiteral("usedMs")).toDouble());
            for (const QJsonValue &v : e.value(QStringLiteral("recent")).toArray()) {
                if (!v.isArray()) {
                    continue;
                }
                QStringList words;
                for (const QJsonValue &w : v.toArray()) {
                    words.append(w.toString());
                }
                la.recent.append(words);
                if (la.recent.size() >= kLastArgsPerItem) {
                    break;
                }
            }
            lastArgs.insert(it.key(), la);
        }
    }

    void saveLastArgs()
    {
        const QString path = lastArgsPath();
        if (path.isEmpty() || !rememberArgs) {
            return;
        }
        QJsonObject items;
        for (auto it = lastArgs.cbegin(); it != lastArgs.cend(); ++it) {
            QJsonArray recent;
            for (const QStringList &words : it.value().recent) {
                recent.append(QJsonArray::fromStringList(words));
            }
            items.insert(it.key(), QJsonObject{{QStringLiteral("usedMs"), double(it.value().usedMs)}, {QStringLiteral("recent"), recent}});
        }
        const QJsonObject root{{QStringLiteral("v"), 1}, {QStringLiteral("items"), items}};
        const QString dir = QFileInfo(path).absolutePath();
        if (!QFileInfo::exists(dir)) {
            QDir().mkpath(dir);
            QFile::setPermissions(dir, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        }
        if (!writeFileAtomic(path, QJsonDocument(root).toJson(QJsonDocument::Compact), 0600)) {
            qCWarning(SLB_LOG) << "could not write" << path;
        }
    }

    void rememberArgsFor(const QString &key, const QStringList &words)
    {
        if (!rememberArgs) {
            return;
        }
        LastArgs &la = lastArgs[key];
        la.usedMs = QDateTime::currentMSecsSinceEpoch();
        la.recent.removeAll(words);
        la.recent.prepend(words);
        while (la.recent.size() > kLastArgsPerItem) {
            la.recent.removeLast();
        }
        while (lastArgs.size() > kLastArgsItems) {
            auto oldest = lastArgs.begin();
            for (auto it = lastArgs.begin(); it != lastArgs.end(); ++it) {
                if (it.value().usedMs < oldest.value().usedMs) {
                    oldest = it;
                }
            }
            lastArgs.erase(oldest);
        }
        saveLastArgs();
    }

    // ---- pipeline ----
    void stepLookup(const RequestPtr &r);
    void stepReadiness(const RequestPtr &r);
    void stepResolve(const RequestPtr &r);
    void stepSingleInstance(const RequestPtr &r);
    void restartRunning(const RequestPtr &r);
    void stepElevation(const RequestPtr &r);
    void stepSafety(const RequestPtr &r);
    void runSafetyCheck(const RequestPtr &r, const SafetyInput &in);
    void onSafetyReport(const RequestPtr &r, const SafetyReport &report);
    void showSafety(const RequestPtr &r, bool canRun, const QString &error = {});
    void approve(const RequestPtr &r, const QString &answer);
    void stepDesktop(const RequestPtr &r);
    void openLink(const RequestPtr &r, const QString &url);
    void linkOpened(const RequestPtr &r);
    void stepArgs(const RequestPtr &r);
    void showArgs(const RequestPtr &r, const QString &text, const QString &error);
    void stepBuild(const RequestPtr &r);
    void stepPasswordless(const RequestPtr &r);
    /// The plan of the request as it starts (the root pin of the item, the request's tools).
    LaunchPlan buildPlan(const RequestPtr &r);
    /// A single item started through `sudo -n` (what the passwordless check before a start covers).
    static bool onePasswordlessItem(const LaunchPlan &plan);
    void stepConfirm(const RequestPtr &r);
    void stepStart(const RequestPtr &r);
    void startRoot(const RequestPtr &r, const RunRecord &record);
    void onStarted(const RequestPtr &r, bool ok, const QString &code, const QStringList &args);
    bool resolveInput(const RequestPtr &r);
    bool fillDesktopArgv(const RequestPtr &r);
    QString approvalPath(const RequestPtr &r) const;
    QByteArray safetyFingerprint(const RequestPtr &r) const;
    QJsonObject commandInput(const RequestPtr &r) const;
    QString commandDigest(const RequestPtr &r) const;
    void finishPrepared(const RequestPtr &r);
    SafetyInput safetyInput(const RequestPtr &r, const LaunchPlan &dry) const;
    RunRecord makeRecord(const RequestPtr &r, const LaunchPlan &plan) const;
    void watchHelperChecks(RootSession *session, const QList<LaunchInput> &inputs, const QVariantMap &options = {});
    void showHelperRefusal(const LaunchInput &input, const QString &pinPath, const QVariantMap &options, QVariantMap data, const QString &error);

    // approving a passwordless start
    struct CopyPlan {
        bool needed = false; // the item file is not protected: the approval makes a protected copy
        QString source, name, path; // the item's own file, the copy's name and path
        QString blocker; // why the item cannot be approved ("" when it can)
    };
    QList<QPointer<RootSession>> approvalSessions;
    static QString passwordMethod(const ToolSnapshot &tools);
    CopyPlan copyPlanFor(const LaunchInput &input, const RootItemSpec &spec, const ToolSnapshot &tools) const;
    /// The item as the approval records it (with the copy's path when one is made), or nullopt with
    /// *error; *tty: it runs in a terminal.
    std::optional<RootItemSpec> approvalSpec(const LaunchInput &input, const CopyPlan &copy, bool *tty, QString *error) const;
    /// Why `spec` cannot be approved apart from its files: a working folder that programs
    /// running as the user can change, or dangerous variables; "" when it can.
    static QString settingsBlocker(const RootItemSpec &spec);
    /// The `approveNoPasswd` data for `spec`; *possible: no blocker.
    QVariantMap approvalData(const LaunchInput &input, const RootItemSpec &spec, bool terminal, const QString &code, const QString &detail,
                             const QString &error, bool *possible = nullptr) const;
    void offerApproval(const LaunchInput &input, const RootItemSpec &spec, bool terminal, const QVariantMap &options, const QString &code,
                       const QString &detail, const QString &error);
    void startApproval(const LaunchInput &input, const RootItemSpec &spec, bool terminal, const QVariantMap &options, const QString &code,
                       const QString &detail);
    enum class ApprovalEnd { Approved, Cancelled, Failed, NotPossible };
    /// One approval session for `spec`, with the protected copy when the item file needs one;
    /// done(end, copied, error): `error` for Failed (a helper refusal as its finding text).
    using ApprovalDone = std::function<void(ApprovalEnd end, bool copied, const QString &error)>;
    /// knownSha: the copy's source as hashed when the user said yes (filled in by the function itself)
    void runApprovalSession(const LaunchInput &input, const RootItemSpec &spec, ApprovalDone done, const QString &knownSha = QString());
    // the first passwordless start of an item never approved as administrator: one dialog
    bool mergesRootApproval(const RequestPtr &r);
    void offerMergedApproval(const RequestPtr &r, const QString &error);
    void showMergedApproval(const RequestPtr &r, const SudoersSetup::PasswordlessCheck &check, const QString &error);
    void startMergedApproval(const RequestPtr &r);
    void recordMergedRootApproval(const RequestPtr &r);
    void continueAfterMergedApproval(const RequestPtr &r);
    // a start that is not approved (or changed since) asks before it starts
    void offerRequestApproval(const RequestPtr &r, const QString &code, const QString &detail, const QString &error);
    void startRequestApproval(const RequestPtr &r, const QString &code, const QString &detail);
    void recordAdoptedCopy(const LaunchInput &input, const CopyPlan &copy, qint64 srcSize, qint64 srcMtimeNs, const QString &path,
                           const RootItemSpec::Pin &pin);
};

// ---------------------------------------------------------------------------------------------
// Pipeline steps
// ---------------------------------------------------------------------------------------------

void Launcher::Private::stepLookup(const RequestPtr &r)
{
    std::optional<ItemInfo> info = lookup ? lookup(r->key) : std::nullopt;
    if (!info) {
        fail(r, QStringLiteral("R10"), {r->key});
        return;
    }
    r->info = *info;
    if (info->kind == Kind::Chain) {
        if (r->prepareMode) {
            fail(r, QStringLiteral("R16"), {displayName(*info)});
            return;
        }
        const QString chainId = r->key.startsWith(QLatin1String("chain:")) ? r->key.mid(6) : QString();
        QVariantMap options = r->options;
        options.remove(QStringLiteral("skipConfirm"));
        if (!batch || chainId.isEmpty()) {
            fail(r, QStringLiteral("R10"), {r->key});
            return;
        }
        drop(r);
        // The request ends; BatchRunner reports (batchStarted / batchFailed / batchFinished). An
        // unknown or oversized chain is reported once, by BatchRunner's batchFailed with the real
        // code (R10 / R13), not again here.
        batch->runChain(chainId, options);
        return;
    }
    stepReadiness(r);
}

void Launcher::Private::stepReadiness(const RequestPtr &r)
{
    ToolProbe *probe = ToolProbe::shared();
    if (!probe->available()) {
        if (r->timer) { // the wait already ran out
            clearWaits(r);
            fail(r, QStringLiteral("R17"));
            return;
        }
        auto again = guard(r, [this](const RequestPtr &cur) {
            clearWaits(cur);
            if (!ToolProbe::shared()->available()) {
                fail(cur, QStringLiteral("R17"));
                return;
            }
            stepReadiness(cur);
        });
        r->connections.append(QObject::connect(probe, &ToolProbe::availableChanged, q, again));
        r->timer = new QTimer(q);
        r->timer->setSingleShot(true);
        QObject::connect(r->timer, &QTimer::timeout, q, again);
        r->timer->start(slbInterval(kToolWaitMs));
        return;
    }
    clearWaits(r);
    if (!runs || !runs->available()) {
        fail(r, QStringLiteral("R01"));
        return;
    }
    r->tools = q->tools();
    stepResolve(r);
}

bool Launcher::Private::resolveInput(const RequestPtr &r)
{
    const QJsonObject adhoc = Settings::sanitize(QJsonObject::fromVariantMap(r->options.value(QStringLiteral("adhoc")).toMap()), Layer::Adhoc);
    QString err;
    std::optional<LaunchInput> input = inputBuilder ? inputBuilder(r->key, adhoc, &err) : std::nullopt;
    if (!input) {
        fail(r, err.isEmpty() ? QStringLiteral("R10") : err, {r->key});
        return false;
    }
    // an action chosen for this launch (Run With) wins over the item's default action,
    // which the builder resolved; "" asks for the main entry
    if (r->options.contains(QStringLiteral("desktopAction"))) {
        const QString chosen = r->options.value(QStringLiteral("desktopAction")).toString();
        if (chosen != input->desktopAction) {
            input->desktopAction = chosen;
            input->desktopArgv.clear(); // expanded from another Exec line
            input->desktopPlainArgv.clear();
            input->desktopArgsPassed = false;
            input->desktopOptionsLeftOut = false;
        }
    }
    r->desktopAction = input->desktopAction;
    // keep what the earlier steps decided
    if (r->haveInput) {
        input->extraArgs = r->input.extraArgs;
        if (!r->input.desktopArgv.isEmpty()) {
            input->desktopArgv = r->input.desktopArgv;
            input->desktopPlainArgv = r->input.desktopPlainArgv;
            input->desktopArgsPassed = r->input.desktopArgsPassed;
            input->desktopOptionsLeftOut = r->input.desktopOptionsLeftOut;
        }
    }
    r->input = *input;
    r->haveInput = true;
    const Validity v = Settings::validity(r->input.settings, r->input.item, r->tools);
    for (const Finding &f : v.problems) {
        if (f.severity == Severity::Block) {
            fail(r, f.code, f.args);
            return false;
        }
    }
    return true;
}

void Launcher::Private::stepResolve(const RequestPtr &r)
{
    if (!resolveInput(r)) {
        return;
    }
    stepSingleInstance(r);
}

void Launcher::Private::stepSingleInstance(const RequestPtr &r)
{
    const EffectiveSettings &eff = r->input.settings;
    const QStringList active = (eff.singleInstance && runs) ? runs->activeRunIds(r->key) : QStringList();
    if (active.isEmpty()) {
        stepElevation(r);
        return;
    }
    const QString name = displayName(r->info);
    if (r->prepareMode) {
        fail(r, QStringLiteral("R05"), {name});
        return;
    }
    const QString action = eff.singleInstanceAction;
    if (action == QLatin1String("restart")) {
        restartRunning(r);
        return;
    }
    if (action == QLatin1String("notify")) {
        if (!notifier) {
            fail(r, QStringLiteral("R05"), {name});
            return;
        }
        notifier->alreadyRunning(r->key, name, active.first());
        endSilently(r);
        return;
    }
    // "ask" (default)
    const QVariantMap run = runs->run(active.first());
    QVariantMap data;
    data.insert(QStringLiteral("runId"), active.first());
    data.insert(QStringLiteral("state"), run.value(QStringLiteral("state")));
    data.insert(QStringLiteral("startMs"), run.value(QStringLiteral("startMs")));
    openInteraction(r, QStringLiteral("singleInstance"), data, [this, r](const QString &answer, const QVariantMap &) {
        if (answer == QLatin1String("cancel") || answer == QLatin1String("showLog")) {
            endSilently(r); // showLog: LaunchFlow opens the log from the runId it has
            return;
        }
        if (answer == QLatin1String("restart")) {
            if (!stillThere(r)) {
                return;
            }
            closeInteraction(r);
            restartRunning(r);
            return;
        }
        qCWarning(SLB_LOG) << "singleInstance: unknown answer" << answer;
    });
}

void Launcher::Private::restartRunning(const RequestPtr &r)
{
    const QStringList active = runs ? runs->activeRunIds(r->key) : QStringList();
    if (active.isEmpty()) {
        stepElevation(r);
        return;
    }
    auto remaining = std::make_shared<QSet<QString>>(QSet<QString>(active.cbegin(), active.cend()));
    auto proceed = guard(r, [this](const RequestPtr &cur) {
        clearWaits(cur);
        stepElevation(cur);
    });
    const QString id = r->id;
    const int epoch = r->epoch;
    r->connections.append(QObject::connect(runs, &RunTracker::runFinished, q, [this, remaining, proceed, id, epoch](const QString &runId) {
        RequestPtr cur = find(id);
        if (!cur || cur->epoch != epoch) {
            return;
        }
        remaining->remove(runId);
        if (remaining->isEmpty()) {
            proceed();
        }
    }));
    r->timer = new QTimer(q);
    r->timer->setSingleShot(true);
    QObject::connect(r->timer, &QTimer::timeout, q, proceed); // continue; the UnitExists backstop gives R05 if it still runs
    r->timer->start(slbInterval(r->input.settings.stopTimeoutSec * 1000 + kRestartGraceMs));
    for (const QString &runId : active) {
        runs->stop(runId);
    }
}

void Launcher::Private::stepElevation(const RequestPtr &r)
{
    const EffectiveSettings &eff = r->input.settings;
    if (eff.runAsRoot) {
        QString reason;
        if (!r->prepareMode && !r->tools.elevationAvailable(eff.elevationMethod, &reason)) {
            fail(r, reason.isEmpty() ? QStringLiteral("S20") : reason, {eff.elevationMethod});
            return;
        }
        if (trust) {
            r->input.pin = trust->rootPin(r->key);
        }
    }
    stepSafety(r);
}

SafetyInput Launcher::Private::safetyInput(const RequestPtr &r, const LaunchPlan &dry) const
{
    SafetyInput in;
    in.item = r->input.item;
    in.settings = r->input.settings;
    in.argv = dry.displayArgv;
    in.pin = r->input.pin;
    in.tools = r->tools;
    if (dry.elevated && !dry.elevated->items.isEmpty()) {
        const RootItemSpec &spec = dry.elevated->items.first();
        in.argv = spec.argv;
        in.itemArgIndex = spec.itemArgIndex;
        in.display = spec.display;
    } else {
        // user runs: the item's position in the program argv (interpreted scripts: after the interpreter)
        qsizetype idx = in.argv.indexOf(in.item.canonicalPath);
        if (idx < 0) {
            idx = in.argv.indexOf(in.item.path);
        }
        in.itemArgIndex = idx < 0 ? 0 : int(idx);
    }
    if (trust) {
        in.knownSigner = trust->appImageSigner(r->key);
    }
    in.desktopAction = r->desktopAction;
    if (in.settings.runAsRoot && !r->input.desktopPlainArgv.isEmpty()) {
        in.commandDigest = commandDigest(r); // of the Exec line this request read, not of a later read
    }
    if (store) {
        // an adopted copy runs for root (LaunchboxInstance::buildInput); S40 compares the
        // original with the size and mtime recorded at adopt time
        const QJsonObject adopted = store->overrideObject(r->key).value(QStringLiteral("adopted")).toObject();
        const QString original = r->info.canonicalPath.isEmpty() ? r->info.path : r->info.canonicalPath;
        if (!adopted.isEmpty() && in.settings.runAsRoot && original != in.item.canonicalPath) {
            SafetyInput::Adopted a;
            a.original = original;
            a.srcSize = adopted.value(QStringLiteral("srcSize")).toString().toLongLong();
            a.srcMtimeNs = adopted.value(QStringLiteral("srcMtimeNs")).toString().toLongLong();
            in.adopted = a;
        }
    }
    if (store && !in.item.folderId.isEmpty()) {
        const auto folders = store->folderDefs();
        for (const FolderDef &f : folders) {
            if (f.id == in.item.folderId) {
                in.folderRoot = f.path;
                break;
            }
        }
    }
    return in;
}

/// The command object of the request (Settings::rootCommandInput). For a launcher it holds the Exec
/// line as fillDesktopArgv() last read it (without the user's arguments), not a new read of the file:
/// what is checked, shown, approved and compared is the line the request's argv was expanded from.
QJsonObject Launcher::Private::commandInput(const RequestPtr &r) const
{
    return Settings::rootCommandInput(r->input.settings, r->input.item, r->desktopAction, r->input.desktopPlainArgv);
}

QString Launcher::Private::commandDigest(const RequestPtr &r) const
{
    return Settings::rootCommandDigest(r->input.settings, r->input.item, r->desktopAction, r->input.desktopPlainArgv);
}

/// What the elevation and safety steps depend on: the command object, with the Exec line of a
/// launcher as it was read with the request's argv (typed arguments are not part of it, an edited
/// Exec= is), plus the elevation fields. The build step compares it with what was checked.
QByteArray Launcher::Private::safetyFingerprint(const RequestPtr &r) const
{
    const EffectiveSettings &eff = r->input.settings;
    QJsonObject o = commandInput(r);
    o.insert(QStringLiteral("runAsRoot"), eff.runAsRoot);
    o.insert(QStringLiteral("elevationMethod"), eff.runAsRoot ? eff.elevationMethod : QString());
    o.insert(QStringLiteral("runMode"), eff.runMode);
    return QJsonDocument(o).toJson(QJsonDocument::Compact);
}

/// Expands the Exec line of a launcher, also needed before the safety step: the root argv of a
/// Desktop item is its Exec program, which SafetyChecker checks and an approval pins. The Exec line
/// of the request's action takes the arguments known so far as its files and addresses (N18), so
/// the build step expands it again once they are all known. false = failed (E12).
bool Launcher::Private::fillDesktopArgv(const RequestPtr &r)
{
    QString err;
    if (!DesktopEntry::expandExec(r->input, &err)) {
        fail(r, QStringLiteral("E12"), {err});
        return false;
    }
    return true;
}

/// The file a root approval pins: the item file of the root argv (argv[itemArgIndex]: the script
/// or program, the Exec program of a Desktop item), else the canonical path.
QString Launcher::Private::approvalPath(const RequestPtr &r) const
{
    const LaunchPlan dry = CommandBuilder::build(r->input, contextFor(r, r->runId));
    if (dry.elevated && !dry.elevated->items.isEmpty()) {
        const RootItemSpec &spec = dry.elevated->items.first();
        if (spec.itemArgIndex >= 0 && spec.itemArgIndex < spec.argv.size()) {
            return spec.argv.at(spec.itemArgIndex);
        }
    }
    return r->input.item.canonicalPath;
}

void Launcher::Private::stepSafety(const RequestPtr &r)
{
    if (!fillDesktopArgv(r)) {
        return;
    }
    r->checkedSettings = safetyFingerprint(r);
    const LaunchPlan dry = CommandBuilder::build(r->input, contextFor(r, r->runId));
    SafetyInput in = safetyInput(r, dry);
    if (!safety) {
        stepDesktop(r);
        return;
    }
    const bool rootAppImage = r->input.settings.runAsRoot && r->input.item.kind == Kind::AppImage;
    if (rootAppImage && signatures) {
        const QString id = r->id;
        const int epoch = r->epoch;
        QPointer<Launcher> self(q);
        signatures->whenReady(r->key, slbInterval(kSignatureWaitMs), [self, this, id, epoch, in](SignatureState state) mutable {
            if (!self) {
                return;
            }
            RequestPtr cur = find(id);
            if (!cur || cur->epoch != epoch) {
                return;
            }
            in.signature = state;
            runSafetyCheck(cur, in);
        });
        return;
    }
    if (signatures) {
        in.signature = signatures->signature(r->key);
    }
    runSafetyCheck(r, in);
}

void Launcher::Private::runSafetyCheck(const RequestPtr &r, const SafetyInput &in)
{
    const QString id = r->id;
    const int epoch = r->epoch;
    QPointer<Launcher> self(q);
    safety->check(in, [self, this, id, epoch](SafetyReport report) {
        if (!self) {
            return;
        }
        RequestPtr cur = find(id);
        if (!cur || cur->epoch != epoch) {
            return;
        }
        onSafetyReport(cur, report);
    });
}

void Launcher::Private::onSafetyReport(const RequestPtr &r, const SafetyReport &report)
{
    r->report = report;
    r->shownFindings.clear();
    for (const Finding &f : report.findings) {
        if (f.severity == Severity::Block || report.confirmCodes.contains(f.code)) {
            r->shownFindings.append(f);
        }
    }
    const bool canApprove = report.actions.contains(QLatin1String("approve")) || report.actions.contains(QLatin1String("reapprove"));
    if (r->prepareMode) {
        if (report.blocked && r->approveMode && canApprove) {
            showSafety(r, false);
            return;
        }
        if (report.blocked) {
            QString code;
            QStringList args;
            for (const Finding &f : report.findings) {
                if (f.severity == Severity::Block) {
                    code = f.code;
                    args = f.args;
                    break;
                }
            }
            endPrepared(r, true, code, args);
            return;
        }
        stepDesktop(r);
        return;
    }
    r->mergedApproval = false;
    if (report.blocked) {
        if (mergesRootApproval(r)) {
            // the root approval and the passwordless approval are one decision, asked after the
            // build once the arguments are known (the approval records them); it counts as the
            // confirmation
            r->mergedApproval = true;
            stepDesktop(r);
            return;
        }
        showSafety(r, false);
        return;
    }
    QStringList ask = report.confirmCodes;
    for (const QString &code : std::as_const(r->acceptedCodes)) {
        ask.removeAll(code);
    }
    // S40: the original has changed since its protected copy was made, so what would run
    // as administrator is the old version. Nothing to refuse and nothing to acknowledge for good,
    // but it must not happen unseen: the flyout shows it before the start, with "Update the
    // Protected Copy…" (readopt, which asks for permission) next to running the copy as it is.
    // Once per request. A batch member (prepareMode, above) runs its copy without this.
    const bool outdatedCopy = !r->outdatedCopyShown && std::any_of(report.findings.cbegin(), report.findings.cend(), [](const Finding &f) {
        return f.code == QLatin1String("S40");
    });
    if (!ask.isEmpty() || outdatedCopy) {
        showSafety(r, true);
        return;
    }
    stepDesktop(r);
}

void Launcher::Private::showSafety(const RequestPtr &r, bool canRun, const QString &error)
{
    const SafetyReport &report = r->report;
    const bool canApprove = report.actions.contains(QLatin1String("approve")) || report.actions.contains(QLatin1String("reapprove"));
    const bool root = r->input.settings.runAsRoot;
    for (const Finding &f : report.findings) {
        r->outdatedCopyShown = r->outdatedCopyShown || f.code == QLatin1String("S40"); // every variant lists it with its fix
    }
    QVariantMap data;
    data.insert(QStringLiteral("findings"), findingsData(report.findings));
    data.insert(QStringLiteral("canRun"), canRun);
    data.insert(QStringLiteral("canApprove"), canApprove);
    data.insert(QStringLiteral("actions"), report.actions);
    data.insert(QStringLiteral("root"), root);
    data.insert(QStringLiteral("method"), root ? r->input.settings.elevationMethod : QString());
    data.insert(QStringLiteral("variant"), (root && canApprove) ? QStringLiteral("rootApproval") : QStringLiteral("launch"));
    if (!error.isEmpty()) {
        data.insert(QStringLiteral("error"), error);
    }
    if (canRun || (root && canApprove)) {
        // the command line exactly as it will run
        const LaunchPlan dry = CommandBuilder::build(r->input, contextFor(r, r->runId));
        data.insert(QStringLiteral("argv"), dry.displayArgv);
        data.insert(QStringLiteral("commandLine"), QString::fromUtf8(CommandBuilder::shellQuoteJoin(dry.displayArgv)));
        data.insert(QStringLiteral("warnings"), q->warningsData(dry.warnings, r->input.item));
    }
    if (root && canApprove) {
        // the file and the digest input that approve passes to TrustStore
        const QFileInfo fi(r->input.item.canonicalPath);
        QVariantMap file;
        file.insert(QStringLiteral("path"), r->input.item.canonicalPath);
        file.insert(QStringLiteral("link"), r->input.item.path != r->input.item.canonicalPath ? r->input.item.path : QString());
        file.insert(QStringLiteral("size"), r->input.item.size);
        file.insert(QStringLiteral("mtimeMs"), r->input.item.mtimeNs / 1000000);
        if (fi.exists()) {
            file.insert(QStringLiteral("owner"), fi.owner().isEmpty() ? QString::number(fi.ownerId()) : fi.owner());
            file.insert(QStringLiteral("ownerIsYou"), fi.ownerId() == uint(::getuid()));
        }
        data.insert(QStringLiteral("file"), file);
        const QJsonObject command = commandInput(r);
        data.insert(QStringLiteral("command"), command.toVariantMap());
        if (trust) {
            // "What changed": the fields that differ from the command approved last time
            const QJsonObject approved = trust->rootEntries().value(r->key).toObject().value(QStringLiteral("command")).toObject();
            if (!approved.isEmpty()) {
                data.insert(QStringLiteral("changes"), commandChanges(approved, command));
            }
        }
    }
    openInteraction(r, QStringLiteral("safety"), data, [this, r, canRun](const QString &answer, const QVariantMap &answerData) {
        if (answer == QLatin1String("cancel")) {
            endSilently(r);
            return;
        }
        if (answer == QLatin1String("run")) {
            if (!canRun || r->report.blocked) {
                qCWarning(SLB_LOG) << "safety: 'run' refused, the item cannot run";
                return;
            }
            if (!stillThere(r)) {
                return;
            }
            if (trust) {
                const QStringList ack = answerData.value(QStringLiteral("acknowledge")).toStringList();
                for (const QString &code : ack) {
                    if (r->report.confirmCodes.contains(code)) {
                        trust->acknowledgeWarning(r->key, code);
                    }
                }
            }
            r->safetyShown = true;
            r->settingsChanged = false;
            closeInteraction(r);
            stepDesktop(r);
            return;
        }
        if (answer == QLatin1String("approve") || answer == QLatin1String("reapprove")) {
            if (!r->report.actions.contains(answer)) {
                qCWarning(SLB_LOG) << "safety: action not offered:" << answer;
                return;
            }
            if (!stillThere(r)) {
                return;
            }
            approve(r, answer);
            return;
        }
        qCWarning(SLB_LOG) << "safety: unknown answer" << answer;
    });
}

void Launcher::Private::approve(const RequestPtr &r, const QString &)
{
    if (!trust) {
        fail(r, QStringLiteral("S14"), {r->input.item.canonicalPath});
        return;
    }
    r->acceptedCodes = r->report.confirmCodes; // the root confirmation listed them
    const QString digest = commandDigest(r); // the command the dialog showed
    const QJsonObject command = commandInput(r);
    const QString id = r->id;
    const int epoch = ++r->epoch; // ignore any older async result
    auto conn = std::make_shared<QMetaObject::Connection>();
    *conn = QObject::connect(trust, &TrustStore::rootApproved, q, [this, conn, id, epoch](const QString &key, bool ok, const QString &error) {
        RequestPtr cur = find(id);
        if (!cur || cur->epoch != epoch) {
            QObject::disconnect(*conn);
            return;
        }
        if (key != cur->key) {
            return;
        }
        QObject::disconnect(*conn);
        if (!ok) {
            showSafety(cur, false, error);
            return;
        }
        // the root confirmation counts as the confirmation; check again with the new pin
        cur->safetyShown = true;
        cur->settingsChanged = false;
        closeInteraction(cur);
        stepElevation(cur);
    });
    r->connections.append(*conn);
    trust->approveRoot(r->key, approvalPath(r), digest, command);
}

void Launcher::Private::stepDesktop(const RequestPtr &r)
{
    const ItemInfo &item = r->input.item;
    if (item.kind == Kind::Desktop) {
        if (item.hints.desktopIsLink) {
            if (r->prepareMode) {
                stepArgs(r); // BatchRunner opens the URL at the member's turn
                return;
            }
            openLink(r, item.hints.desktopUrl);
            return;
        }
        if (r->input.desktopArgv.isEmpty() && !fillDesktopArgv(r)) {
            return;
        }
    }
    stepArgs(r);
}

void Launcher::Private::openLink(const RequestPtr &r, const QString &url)
{
    if (!fileOps) {
        linkOpened(r);
        return;
    }
    // The run counts as opened when KIO found something that opens the address; its error is the
    // launch error (R21). FileOps reports the result as finished("open-url", {url}, …): two
    // requests for the same address may end on the same report, which holds for both. Without a
    // report in time the request ends as opened, so that the item can be started again.
    clearWaits(r);
    r->openingLink = url; // until the request ends (waitsForLink)
    const QString id = r->id;
    const int epoch = r->epoch;
    r->connections.append(
        QObject::connect(fileOps.data(), &FileOps::finished, q, [this, id, epoch, url](const QString &op, const QStringList &paths, bool ok, const QString &error) {
            if (op != QLatin1String("open-url") || paths != QStringList{url}) {
                return;
            }
            RequestPtr cur = find(id);
            if (!cur || cur->epoch != epoch) {
                return;
            }
            clearWaits(cur);
            if (ok) {
                linkOpened(cur);
            } else {
                fail(cur, QStringLiteral("R21"), {url, error});
            }
        }));
    r->timer = new QTimer(q);
    r->timer->setSingleShot(true);
    QObject::connect(r->timer, &QTimer::timeout, q, guard(r, [this](const RequestPtr &cur) {
        clearWaits(cur);
        linkOpened(cur);
    }));
    r->timer->start(slbInterval(kLinkOpenWaitMs));
    fileOps->openUrl(url);
}

void Launcher::Private::linkOpened(const RequestPtr &r)
{
    RunRecord rec;
    rec.runId = r->runId;
    rec.token = token;
    rec.itemKey = r->key;
    rec.itemId = r->input.item.itemId.isEmpty() ? UnitNames::itemId(r->key) : r->input.item.itemId;
    rec.itemName = displayName(r->info);
    rec.kind = QStringLiteral("openUrl");
    rec.mode = r->input.settings.runMode;
    rec.startMs = QDateTime::currentMSecsSinceEpoch();
    rec.itemKind = kindId(r->input.item.kind);
    rec.iconName = iconOf(r->input.item);
    rec.unitUser = r->tools.unitUser;
    rec.source = r->options.value(QStringLiteral("source"), QStringLiteral("ui")).toString();
    rec.notify = r->input.settings.notify;
    if (runs) {
        runs->recordInstant(rec, QStringLiteral("opened"));
    }
    succeed(r, {r->runId});
}

void Launcher::Private::stepArgs(const RequestPtr &r)
{
    if (r->options.contains(QStringLiteral("args"))) {
        r->explicitArgs = true;
        r->input.extraArgs = r->options.value(QStringLiteral("args")).toStringList();
    } else if (!r->prompted && (r->input.settings.promptArgs || r->options.value(QStringLiteral("forcePrompt")).toBool())) {
        if (r->mergedApproval && !r->prepareMode) {
            // what keeps the item from starting without a password does not depend on
            // the arguments: the blocked dialog at once, not after the arguments were typed
            const LaunchPlan dry = CommandBuilder::build(r->input, contextFor(r, r->runId));
            if (dry.elevated && dry.elevated->items.size() == 1) {
                bool possible = true;
                (void)approvalData(r->input, dry.elevated->items.first(), dry.elevated->tty, QStringLiteral("S44"), QString(), QString(), &possible);
                if (!possible) {
                    r->plan = dry;
                    offerMergedApproval(r, QString());
                    return;
                }
            }
        }
        const QStringList last = q->lastArgs(r->key);
        showArgs(r, QString::fromUtf8(CommandBuilder::shellQuoteJoin(last)), QString()); // lossless
        return;
    }
    if (r->prepareMode) {
        endPrepared(r, false);
        return;
    }
    stepBuild(r);
}

void Launcher::Private::showArgs(const RequestPtr &r, const QString &text, const QString &error)
{
    QVariantMap data;
    data.insert(QStringLiteral("lastArgs"), q->lastArgs(r->key));
    data.insert(QStringLiteral("lastText"), text);
    data.insert(QStringLiteral("fixedArgs"), r->input.settings.args);
    QVariantMap previewOptions = r->options;
    previewOptions.insert(QStringLiteral("argsText"), text);
    data.insert(QStringLiteral("preview"), q->preview(r->key, previewOptions));
    data.insert(QStringLiteral("error"), error);
    openInteraction(r, QStringLiteral("args"), data, [this, r](const QString &answer, const QVariantMap &answerData) {
        if (answer == QLatin1String("cancel")) {
            endSilently(r);
            return;
        }
        if (answer != QLatin1String("run")) {
            qCWarning(SLB_LOG) << "args: unknown answer" << answer;
            return;
        }
        if (!stillThere(r)) {
            return;
        }
        const QString text = answerData.value(QStringLiteral("text")).toString();
        QString errorId;
        const QStringList words = splitPromptedArgs(text, &errorId);
        if (!errorId.isEmpty()) {
            showArgs(r, text, errorId); // same request, same text, inline error
            return;
        }
        r->input.extraArgs = words;
        r->prompted = true;
        r->argsShown = true;
        closeInteraction(r);
        if (r->prepareMode) {
            finishPrepared(r);
            return;
        }
        stepBuild(r);
    });
}

/// The end of a prepared request whose arguments were asked for. The prompt may have been open for
/// long: the Exec line of a launcher is read again with the arguments, and one that is no longer
/// the line the safety step checked goes through the elevation and safety steps again (the member
/// is then blocked, or its approval asked for, like any other changed command).
void Launcher::Private::finishPrepared(const RequestPtr &r)
{
    if (!fillDesktopArgv(r)) {
        return;
    }
    if (!r->checkedSettings.isEmpty() && safetyFingerprint(r) != r->checkedSettings) {
        stepElevation(r);
        return;
    }
    endPrepared(r, false);
}

void Launcher::Private::stepBuild(const RequestPtr &r)
{
    // resolved again: settings edited while the request waited are what runs
    const QStringList extra = r->input.extraArgs;
    if (!resolveInput(r)) {
        return;
    }
    r->input.extraArgs = extra;
    if (!fillDesktopArgv(r)) { // expanded again: the arguments are known now
        return;
    }
    if (!r->checkedSettings.isEmpty() && safetyFingerprint(r) != r->checkedSettings) {
        // Settings edited while the request waited (an open args, safety or confirm flyout), or
        // the Exec line of a launcher rewritten meanwhile: they go through the elevation and
        // safety steps again (e.g. runAsRoot turned on, or a changed command of an approved root
        // item → S14 / S38), and an earlier args or safety flyout no longer counts as the
        // confirmation of this command. The line just read is the one the argv above came from.
        r->settingsChanged = r->settingsChanged || r->argsShown || r->safetyShown;
        r->safetyShown = false;
        r->acceptedCodes.clear();
        stepElevation(r);
        return;
    }
    r->plan = buildPlan(r);
    if (r->plan.kind == LaunchPlan::Kind::Invalid) {
        fail(r, r->plan.error.isEmpty() ? QStringLiteral("E02") : r->plan.error, r->plan.errorArgs);
        return;
    }
    if (r->mergedApproval) {
        offerMergedApproval(r, QString());
        return;
    }
    stepPasswordless(r);
}

LaunchPlan Launcher::Private::buildPlan(const RequestPtr &r)
{
    if (r->input.settings.runAsRoot && trust) {
        r->input.pin = trust->rootPin(r->key);
    }
    return CommandBuilder::build(r->input, contextFor(r, r->runId));
}

bool Launcher::Private::onePasswordlessItem(const LaunchPlan &plan)
{
    return plan.elevated && plan.elevated->method == QLatin1String("sudo-nopasswd") && plan.elevated->items.size() == 1;
}

void Launcher::Private::stepPasswordless(const RequestPtr &r)
{
    // A passwordless start in mode "Only programs I approve" that the helper would
    // refuse (not approved, or changed since) asks for the approval first and starts after it:
    // no terminal with the refusal, no notification. The answer comes from the list the helper
    // reads; when the user cannot read it (Unknown) the start goes on and the helper decides.
    const LaunchPlan &plan = r->plan;
    const bool passwordless = !r->prepareMode && onePasswordlessItem(plan);
    if (!passwordless || r->passwordlessJustApproved) {
        r->passwordlessJustApproved = false;
        stepConfirm(r);
        return;
    }
    const RootItemSpec spec = plan.elevated->items.first();
    const bool tty = plan.elevated->tty;
    const QString id = r->id;
    const int epoch = r->epoch;
    QPointer<Launcher> self(q);
    // hashing the item file may take a while (up to 2 GiB, as the helper does): off the GUI thread
    QtConcurrent::run(SLB::workerPool(), [spec, tty] {
        return SudoersSetup::checkPasswordless(spec, tty, 2LL * 1024 * 1024 * 1024);
    }).then(q, [self, this, id, epoch](const SudoersSetup::PasswordlessCheck &check) {
        if (!self) {
            return;
        }
        RequestPtr cur = find(id);
        if (!cur || cur->epoch != epoch) {
            return; // cancelled or moved on meanwhile
        }
        using State = SudoersSetup::PasswordlessCheck::State;
        if (check.state == State::NotApproved || check.state == State::Changed) {
            offerRequestApproval(cur, check.code, check.detail, QString());
            return;
        }
        stepConfirm(cur);
    });
}

void Launcher::Private::stepConfirm(const RequestPtr &r)
{
    const EffectiveSettings &eff = r->input.settings;
    const bool skipConfirm = r->options.value(QStringLiteral("skipConfirm")).toBool();
    const bool confirmedByFlyout = (r->argsShown || r->safetyShown) && !r->settingsChanged;
    const bool needConfirm = eff.confirmBeforeRun && !confirmedByFlyout && !skipConfirm;
    if (needConfirm && !(r->confirmShown && r->confirmedArgv == r->plan.displayArgv)) {
        QVariantMap data;
        data.insert(QStringLiteral("argv"), r->plan.displayArgv);
        data.insert(QStringLiteral("commandLine"), QString::fromUtf8(CommandBuilder::shellQuoteJoin(r->plan.displayArgv)));
        data.insert(QStringLiteral("mode"), r->plan.mode);
        data.insert(QStringLiteral("root"), r->plan.elevatedRun);
        data.insert(QStringLiteral("method"), r->plan.elevated ? r->plan.elevated->method : QString());
        data.insert(QStringLiteral("workingDir"), workingDirOf(r->plan, eff));
        data.insert(QStringLiteral("warnings"), q->warningsData(r->plan.warnings, r->input.item));
        const QStringList shownArgv = r->plan.displayArgv;
        openInteraction(r, QStringLiteral("confirm"), data, [this, r, shownArgv](const QString &answer, const QVariantMap &) {
            if (answer == QLatin1String("cancel")) {
                endSilently(r);
                return;
            }
            if (answer != QLatin1String("run")) {
                qCWarning(SLB_LOG) << "confirm: unknown answer" << answer;
                return;
            }
            if (!stillThere(r)) {
                return;
            }
            r->confirmShown = true;
            r->confirmedArgv = shownArgv;
            closeInteraction(r);
            stepBuild(r); // rebuilt; a different command is confirmed again
        });
        return;
    }
    stepStart(r);
}

RunRecord Launcher::Private::makeRecord(const RequestPtr &r, const LaunchPlan &plan) const
{
    const EffectiveSettings &eff = r->input.settings;
    RunRecord rec;
    rec.runId = plan.runId.isEmpty() ? r->runId : plan.runId;
    rec.token = token;
    rec.itemKey = r->key;
    rec.itemId = plan.itemId.isEmpty() ? UnitNames::itemId(r->key) : plan.itemId;
    rec.itemName = plan.itemName.isEmpty() ? displayName(r->info) : plan.itemName;
    rec.kind = planKindId(plan.kind);
    rec.mode = plan.mode;
    rec.method = plan.elevated ? plan.elevated->method : QString();
    rec.root = plan.elevatedRun;
    rec.primaryUnit = plan.primary.name;
    rec.trackedUnit = plan.trackedUnit;
    rec.chainUnitPattern = plan.stepUnitPattern.join(QLatin1Char(' '));
    rec.logPath = plan.logPath;
    rec.journalIdentifier = plan.journalIdentifier;
    rec.startMs = QDateTime::currentMSecsSinceEpoch();
    rec.displayArgv = plan.displayArgv;
    bool needsXhost = false;
    if (plan.elevated) {
        for (const RootItemSpec &spec : plan.elevated->items) {
            needsXhost = needsXhost || spec.display.needsXhost;
        }
    }
    rec.xhost = isRootPlan(plan) && needsXhost;
    rec.itemKind = kindId(r->input.item.kind);
    rec.iconName = iconOf(r->input.item);
    rec.unitUser = r->tools.unitUser;
    rec.source = r->options.value(QStringLiteral("source"), QStringLiteral("ui")).toString();
    rec.extraArgs = r->input.extraArgs;
    rec.desktopAction = r->desktopAction;
    rec.runDir = plan.runDir.isEmpty() ? paths.runDir(token, rec.runId) : plan.runDir;
    rec.singleInstance = eff.singleInstance ? QStringLiteral("single") : QString();
    rec.stopTimeoutSec = eff.stopTimeoutSec;
    rec.notify = eff.notify;
    rec.notifyMinDurationSec = eff.notifyMinDurationSec;
    // watchHelperChecks opens the approval for a refusal S44/S45 of this start
    rec.offersApproval = isRootPlan(plan) && !r->prepareMode;
    return rec;
}

void Launcher::Private::stepStart(const RequestPtr &r)
{
    const LaunchPlan &plan = r->plan;
    if (plan.kind == LaunchPlan::Kind::OpenUrl) {
        openLink(r, plan.openUrl);
        return;
    }
    const QString wd = r->input.settings.workingDir;
    if (!wd.isEmpty() && !QFileInfo(wd).isDir()) {
        fail(r, QStringLiteral("E07"), {wd});
        return;
    }
    if (!runs) {
        fail(r, QStringLiteral("R01"));
        return;
    }
    const RunRecord record = makeRecord(r, plan);
    if (!isRootPlan(plan)) {
        const QString id = r->id;
        const int epoch = r->epoch;
        QPointer<Launcher> self(q);
        runs->start(plan, record, [self, this, id, epoch](bool ok, const QString &code, const QStringList &args) {
            if (!self) {
                return;
            }
            RequestPtr cur = find(id);
            if (cur && cur->epoch == epoch) {
                onStarted(cur, ok, code, args);
            }
        });
        return;
    }
    if (!plan.elevated) {
        fail(r, QStringLiteral("E10"), {QStringLiteral("S21")});
        return;
    }
    if (record.xhost && xhost) {
        // before the session runs the item, keyed by the root scope name; never blocks the launch
        const QString instance = r->input.settings.singleInstance ? QStringLiteral("single") : record.runId;
        const QString scope = UnitNames::rootScope(r->tools.unitUser, UnitNames::rootSuffix(token, record.itemId, instance));
        const QString id = r->id;
        const int epoch = r->epoch;
        QPointer<Launcher> self(q);
        QPointer<XhostGuard> held(xhost);
        xhost->acquire(scope, [self, this, held, id, epoch, record, scope](bool ok, const QString &code) {
            if (!ok) {
                qCDebug(SLB_LOG) << "xhost fallback not available:" << code;
            }
            RequestPtr cur = self ? find(id) : RequestPtr();
            if (!cur || cur->epoch != epoch) {
                // cancelled while xhost answered: no run will release the grant at its end
                if (held) {
                    held->release(scope);
                }
                return;
            }
            startRoot(cur, record);
        });
        return;
    }
    startRoot(r, record);
}

void Launcher::Private::watchHelperChecks(RootSession *session, const QList<LaunchInput> &inputs, const QVariantMap &options)
{
    QPointer<Launcher> self(q);
    // The file an approval pins: the item file of the root argv (the Exec program of a
    // Desktop item), as the helper compares the PIN with argv[ITEMARG].
    QStringList itemFiles;
    for (const RootItemSpec &spec : session->request().items) {
        itemFiles << ((spec.itemArgIndex >= 0 && spec.itemArgIndex < spec.argv.size()) ? spec.argv.at(spec.itemArgIndex) : QString());
    }
    const QList<RootItemSpec> specs = session->request().items;
    const bool terminal = session->request().tty;
    QObject::connect(session, &RootSession::checkResult, q,
                     [self, this, inputs, itemFiles, specs, terminal, options](int i, const QString &verdict, const QString &code, const QString &detail) {
        if (!self || i < 0 || i >= inputs.size() || verdict == QLatin1String("ok")) {
            return;
        }
        const LaunchInput input = inputs.at(i);
        if (verdict == QLatin1String("refuse") && (code == QLatin1String("S44") || code == QLatin1String("S45")) && i < specs.size()) {
            // not (or no longer) approved to start without a password: offer the approval
            if (safety) {
                Finding f;
                f.code = code;
                f.severity = Severity::Block;
                f.args = detail.split(QLatin1Char('\n'));
                safety->mergeHelperChecks(input.item.key, {f});
            }
            offerApproval(input, specs.at(i), terminal, options, code, detail, QString());
            return;
        }
        const QString pinPath = itemFiles.value(i).isEmpty() ? input.item.canonicalPath : itemFiles.value(i);
        Finding f;
        f.code = code;
        f.severity = verdict == QLatin1String("refuse") ? Severity::Block : Severity::Warning;
        if (!detail.isEmpty()) {
            f.args = detail.split(QLatin1Char('\n')); // the helper joins a finding's arguments with '\n'
        }
        if (safety) {
            safety->mergeHelperChecks(input.item.key, {f});
        }
        if (verdict != QLatin1String("refuse")) {
            return;
        }
        // show the refusal; only fixes are offered, never "run"
        QVariantMap data;
        data.insert(QStringLiteral("key"), input.item.key);
        data.insert(QStringLiteral("name"), displayName(input.item));
        data.insert(QStringLiteral("icon"), iconOf(input.item));
        data.insert(QStringLiteral("findings"), safety ? safety->findings(input.item.key) : findingsData({f}));
        const QStringList actions = safety ? safety->actions(input.item.key) : QStringList();
        data.insert(QStringLiteral("actions"), actions);
        data.insert(QStringLiteral("canRun"), false);
        const bool canApprove = actions.contains(QLatin1String("approve")) || actions.contains(QLatin1String("reapprove"));
        data.insert(QStringLiteral("canApprove"), canApprove);
        data.insert(QStringLiteral("root"), true);
        data.insert(QStringLiteral("variant"), canApprove ? QStringLiteral("rootApproval") : QStringLiteral("launch"));
        data.insert(QStringLiteral("method"), input.settings.elevationMethod);
        // the command of the start that was refused (for a launcher: the Exec line it was expanded from)
        data.insert(QStringLiteral("command"),
                    Settings::rootCommandInput(input.settings, input.item, input.desktopAction, input.desktopPlainArgv).toVariantMap());
        showHelperRefusal(input, pinPath, options, data, QString());
    });
}

/// The dialog about a start the root helper refused. Its "Approve and Run" records the
/// approval and then starts the item again, as the button says: through launch(), so that the new
/// state passes every check of a start. An approval that fails comes back in the same dialog.
void Launcher::Private::showHelperRefusal(const LaunchInput &input, const QString &pinPath, const QVariantMap &options, QVariantMap data,
                                          const QString &error)
{
    if (error.isEmpty()) {
        data.remove(QStringLiteral("error"));
    } else {
        data.insert(QStringLiteral("error"), error);
    }
    const QStringList actions = data.value(QStringLiteral("actions")).toStringList();
    QPointer<Launcher> self(q);
    q->requestInteraction(QStringLiteral("safety"), data, [self, this, input, actions, pinPath, options, data](const QString &answer, const QVariantMap &) {
        if (!self || !trust || !actions.contains(answer)) {
            return;
        }
        if (answer != QLatin1String("approve") && answer != QLatin1String("reapprove")) {
            return;
        }
        const QString key = input.item.key;
        auto conn = std::make_shared<QMetaObject::Connection>();
        *conn = QObject::connect(trust, &TrustStore::rootApproved, q,
                                 [self, this, conn, key, input, pinPath, options, data](const QString &approvedKey, bool ok, const QString &approveError) {
            if (approvedKey != key) {
                return;
            }
            QObject::disconnect(*conn);
            if (!self) {
                return;
            }
            if (!ok) {
                showHelperRefusal(input, pinPath, options, data, approveError);
                return;
            }
            // the same start again: same arguments, and the approval was the confirmation
            QVariantMap again = options;
            again.remove(QStringLiteral("activationToken"));
            again.remove(QStringLiteral("forcePrompt"));
            again.insert(QStringLiteral("args"), input.extraArgs);
            again.insert(QStringLiteral("skipConfirm"), true);
            QTimer::singleShot(0, q, [self, key, again]() {
                if (self) {
                    self->launch(key, again);
                }
            });
        });
        // the command the dialog shows, not a new read of a launcher: the start that follows checks the file as it is then
        trust->approveRoot(key, pinPath, Settings::rootCommandDigest(input.settings, input.item, input.desktopAction, input.desktopPlainArgv),
                           Settings::rootCommandInput(input.settings, input.item, input.desktopAction, input.desktopPlainArgv));
    });
}

void Launcher::Private::startRoot(const RequestPtr &r, const RunRecord &record)
{
    const LaunchPlan &plan = r->plan;
    auto *session = new RootSession(*plan.elevated, paths, r->tools); // RunTracker takes ownership
    watchHelperChecks(session, {r->input}, r->options);
    const QString id = r->id;
    const int epoch = r->epoch;
    QPointer<Launcher> self(q);
    runs->startElevated({plan}, {record}, session, RootSession::RunPolicy::All, [self, this, id, epoch](bool ok, const QString &code, const QStringList &args) {
        if (!self) {
            return;
        }
        RequestPtr cur = find(id);
        if (cur && cur->epoch == epoch) {
            onStarted(cur, ok, code, args);
        }
    });
}

QString Launcher::Private::passwordMethod(const ToolSnapshot &tools)
{
    for (const char *m : {"pkexec", "run0", "kdesu"}) {
        if (tools.elevationAvailable(QString::fromLatin1(m))) {
            return QString::fromLatin1(m);
        }
    }
    return {};
}

Launcher::Private::CopyPlan Launcher::Private::copyPlanFor(const LaunchInput &input, const RootItemSpec &spec, const ToolSnapshot &tools) const
{
    CopyPlan p;
    const QString adoptDir = Paths::adoptDirectory();
    auto inAdoptDir = [&adoptDir](const QString &path) {
        return path.startsWith(adoptDir + QLatin1Char('/'));
    };
    // root-owned, neither the file nor a parent directory writable by anybody else, and not on
    // a network or FUSE file system (S08), as the helper decides it
    auto isProtected = [](const QString &path) {
        struct stat st {};
        if (path.isEmpty() || ::stat(QFile::encodeName(path).constData(), &st) != 0 || st.st_uid != 0) {
            return false;
        }
        for (const slbsafety::Issue &is : slbsafety::checkRunnerPath(QFile::encodeName(path).toStdString(), 0, static_cast<unsigned>(-1),
                                                                     slbsafety::FsOps::real())) {
            if (is.verdict == slbsafety::Verdict::Refuse || is.code == "S08") {
                return false;
            }
        }
        return true;
    };
    const QString program = spec.argv.value(0);
    const QString itemFile = spec.argv.value(spec.itemArgIndex);
    if (program != itemFile && !inAdoptDir(program) && !isProtected(program)) {
        p.blocker = i18nc("@info passwordless approval",
                          "%1, the program that starts it, can be changed without the administrator password, so it cannot start without a "
                          "password. Choose another way to ask for the password for this item.",
                          program);
        return p;
    }
    if (inAdoptDir(itemFile) || isProtected(itemFile)) {
        return p;
    }
    const QString own = input.item.canonicalPath.isEmpty() ? input.item.path : input.item.canonicalPath;
    if (itemFile != own) {
        p.blocker = i18nc("@info passwordless approval",
                          "%1 can be changed without the administrator password, and Super Launchbox can make a protected copy only of the "
                          "item's own file. Choose another way to ask for the password for this item.",
                          itemFile);
        return p;
    }
    // the copy's name: the base name with unsafe characters replaced, then "-<itemId>", at most 128 characters
    QString name = QFileInfo(own).fileName();
    static const QRegularExpression unsafe(QStringLiteral("[^A-Za-z0-9._+-]"));
    name.replace(unsafe, QStringLiteral("_"));
    const QString itemId = input.item.itemId.isEmpty() ? UnitNames::itemId(input.item.key) : input.item.itemId;
    p.needed = true;
    p.source = own;
    p.name = (name + QLatin1Char('-') + itemId).right(128);
    p.path = adoptDir + QLatin1Char('/') + tools.unitUser + QLatin1Char('/') + p.name;
    return p;
}

namespace
{
// Whether programs running as the user can change `path` (or create it): the nearest existing
// part and every folder above it must belong to root and be writable by nobody else.
bool userCanChange(const QString &path)
{
    QString p = QDir::cleanPath(path);
    while (p != QLatin1String("/") && !QFileInfo::exists(p)) {
        p = QFileInfo(p).path();
    }
    const std::string native = QFile::encodeName(p).toStdString();
    struct stat st {};
    if (::stat(native.c_str(), &st) != 0) {
        return true;
    }
    if (S_ISDIR(st.st_mode)) {
        // as the helper sees it: a refusal anywhere, a network or FUSE file system (S08), or
        // the folder itself open to everybody
        const std::string real = QFile::encodeName(QFileInfo(p).canonicalFilePath()).toStdString();
        for (const slbsafety::Issue &is : slbsafety::checkDirectoryPath(native, 0, static_cast<unsigned>(-1), slbsafety::FsOps::real())) {
            if (is.verdict == slbsafety::Verdict::Refuse || is.code == "S08" || is.path == real) {
                return true;
            }
        }
        return false;
    }
    if (st.st_uid != 0) {
        return true;
    }
    for (const slbsafety::Issue &is : slbsafety::checkRunnerPath(native, 0, static_cast<unsigned>(-1), slbsafety::FsOps::real())) {
        if (is.verdict == slbsafety::Verdict::Refuse || is.code == "S08") {
            return true;
        }
    }
    return false;
}

// The variables an approval records, as the program gets them: the item's own ones that pass
// the helper's filter, without the per-start activation token, sorted.
QStringList approvalVariables(const RootItemSpec &spec)
{
    QStringList out;
    for (const QString &e : spec.env) {
        const QString name = e.section(QLatin1Char('='), 0, 0);
        if (name == QLatin1String("XDG_ACTIVATION_TOKEN") || name == QLatin1String("DESKTOP_STARTUP_ID")) {
            continue;
        }
        if (!spec.allowDangerousEnv && slbsafety::isDangerousEntry(name.toStdString(), e.section(QLatin1Char('='), 1).toStdString())) {
            continue;
        }
        out << e;
    }
    out.sort();
    return out;
}

// The names of approval variables whose value names a file or folder the user can change.
QStringList variablesIntoUserFolders(const QStringList &variables)
{
    QStringList out;
    for (const QString &e : variables) {
        const QString value = e.section(QLatin1Char('='), 1);
        for (const QString &part : value.split(QLatin1Char(':'), Qt::SkipEmptyParts)) {
            if (part.startsWith(QLatin1Char('/')) && userCanChange(part)) {
                out << e.section(QLatin1Char('='), 0, 0);
                break;
            }
        }
    }
    return out;
}

// The limits of an approval in plain words, in the item editor's terms.
QStringList approvalLimitTexts(const RootItemSpec &spec)
{
    QStringList out;
    const QLocale locale;
    if (spec.nice) {
        out << i18nc("@info approval limit", "CPU priority %1", *spec.nice);
    }
    if (spec.ioClass) {
        const QString cls = *spec.ioClass == 1 ? i18nc("@info disk priority class", "real time")
            : *spec.ioClass == 3              ? i18nc("@info disk priority class", "idle")
                                              : i18nc("@info disk priority class", "best effort");
        out << i18nc("@info approval limit", "disk priority class %1", cls);
    }
    if (spec.ioPriority) {
        out << i18nc("@info approval limit", "disk priority %1", *spec.ioPriority);
    }
    if (spec.cpuQuotaPercent) {
        out << i18nc("@info approval limit", "CPU limit %1%", qulonglong(*spec.cpuQuotaPercent));
    }
    if (spec.memoryMax) {
        out << i18nc("@info approval limit", "memory limit %1", locale.formattedDataSize(qint64(*spec.memoryMax)));
    }
    if (spec.memoryHigh) {
        out << i18nc("@info approval limit", "memory soft limit %1", locale.formattedDataSize(qint64(*spec.memoryHigh)));
    }
    if (spec.cpuWeight) {
        out << i18nc("@info approval limit", "CPU share %1", qulonglong(*spec.cpuWeight));
    }
    return out;
}
}

std::optional<RootItemSpec> Launcher::Private::approvalSpec(const LaunchInput &input, const CopyPlan &copy, bool *tty, QString *error) const
{
    LaunchInput approveInput = input;
    if (copy.needed) {
        approveInput.item.path = copy.path;
        approveInput.item.canonicalPath = copy.path;
    }
    const BuildContext ctx = q->buildContext(UnitNames::newRunId());
    const LaunchPlan plan = CommandBuilder::build(approveInput, ctx);
    if (!plan.elevated || plan.elevated->items.size() != 1) {
        *error = q->codeText(plan.error.isEmpty() ? QStringLiteral("E10") : plan.error, plan.errorArgs);
        return std::nullopt;
    }
    *tty = plan.elevated->tty;
    return plan.elevated->items.first();
}

QString Launcher::Private::settingsBlocker(const RootItemSpec &spec)
{
    // the protected copies' folder is the administrator's (the helper checks it as root anyway)
    const QString adoptDir = Paths::adoptDirectory();
    const bool copyFolder = spec.cwd == adoptDir || spec.cwd.startsWith(adoptDir + QLatin1Char('/'));
    if (!spec.cwd.isEmpty() && !copyFolder && QFileInfo(spec.cwd).isDir() && userCanChange(spec.cwd)) {
        return i18nc("@info passwordless approval",
                     "Its working folder, %1, can be changed without the administrator password, so it cannot start without a password. "
                     "Set the item's working folder to one that only the administrator can change, such as /, or choose another way to "
                     "ask for the password for this item.",
                     spec.cwd);
    }
    if (spec.allowDangerousEnv) {
        QStringList dangerous;
        for (const QString &e : spec.env) {
            const QString name = e.section(QLatin1Char('='), 0, 0);
            if (slbsafety::isDangerousEntry(name.toStdString(), e.section(QLatin1Char('='), 1).toStdString())) {
                dangerous << name;
            }
        }
        if (!dangerous.isEmpty()) {
            return i18nc("@info passwordless approval, %1 = variable names",
                         "It passes variables that can change what any program does (%1), so it cannot start without a password. Turn "
                         "off \"Pass every environment variable\" for this item, or choose another way to ask for the password for "
                         "this item.",
                         dangerous.join(QStringLiteral(", ")));
        }
    }
    return {};
}

QVariantMap Launcher::Private::approvalData(const LaunchInput &input, const RootItemSpec &spec, bool terminal, const QString &code,
                                           const QString &detail, const QString &error, bool *possible) const
{
    const ToolSnapshot t = q->tools();
    const CopyPlan copy = copyPlanFor(input, spec, t);
    const QString method = passwordMethod(t);
    const QStringList parts = detail.split(QLatin1Char('\n'));
    // what the approval would record: the item as the next passwordless start sends it
    bool approveTty = terminal;
    QString buildError;
    const std::optional<RootItemSpec> approved = copy.blocker.isEmpty() ? approvalSpec(input, copy, &approveTty, &buildError) : std::nullopt;
    const RootItemSpec &shown = approved ? *approved : spec;
    const QStringList variables = approvalVariables(shown);
    QVariantMap data;
    data.insert(QStringLiteral("key"), input.item.key);
    data.insert(QStringLiteral("name"), displayName(input.item));
    data.insert(QStringLiteral("icon"), iconOf(input.item));
    data.insert(QStringLiteral("reason"), code == QLatin1String("S45") ? QStringLiteral("changed") : QStringLiteral("new"));
    data.insert(QStringLiteral("changed"), code == QLatin1String("S45") ? RunOptions::changedForApprovalText(parts.value(1), parts.value(2)) : QString());
    data.insert(QStringLiteral("program"), spec.argv.value(0));
    data.insert(QStringLiteral("file"), spec.argv.value(spec.itemArgIndex));
    data.insert(QStringLiteral("commandLine"), QString::fromUtf8(CommandBuilder::shellQuoteJoin(spec.argv)));
    data.insert(QStringLiteral("copy"), copy.needed);
    data.insert(QStringLiteral("copySource"), copy.source);
    data.insert(QStringLiteral("copyPath"), copy.path);
    data.insert(QStringLiteral("gui"), spec.display.enabled);
    data.insert(QStringLiteral("terminal"), terminal);
    data.insert(QStringLiteral("method"), method);
    data.insert(QStringLiteral("folder"), shown.cwd);
    data.insert(QStringLiteral("environment"), variables);
    data.insert(QStringLiteral("userVariables"), variablesIntoUserFolders(variables));
    data.insert(QStringLiteral("dangerousEnv"), shown.allowDangerousEnv);
    data.insert(QStringLiteral("limits"), approvalLimitTexts(shown));
    QString blocker = copy.blocker;
    if (blocker.isEmpty()) {
        blocker = settingsBlocker(shown);
    }
    if (blocker.isEmpty() && method.isEmpty()) {
        blocker = i18nc("@info passwordless approval",
                        "Approving needs the administrator password once, but no way to ask for it is available (pkexec, run0 or kdesu).");
    }
    data.insert(QStringLiteral("blocker"), blocker);
    data.insert(QStringLiteral("error"), error);
    if (possible) {
        *possible = blocker.isEmpty();
    }
    return data;
}

void Launcher::Private::offerApproval(const LaunchInput &input, const RootItemSpec &spec, bool terminal, const QVariantMap &options, const QString &code,
                                      const QString &detail, const QString &error)
{
    QPointer<Launcher> self(q);
    q->requestInteraction(QStringLiteral("approveNoPasswd"), approvalData(input, spec, terminal, code, detail, error),
                          [self, this, input, spec, terminal, options, code, detail](const QString &answer, const QVariantMap &) {
        if (self && answer == QLatin1String("approve")) {
            startApproval(input, spec, terminal, options, code, detail);
        }
    });
}

void Launcher::Private::recordAdoptedCopy(const LaunchInput &input, const CopyPlan &copy, qint64 srcSize, qint64 srcMtimeNs, const QString &path,
                                          const RootItemSpec::Pin &pin)
{
    // as LaunchboxInstance::adoptItem: the local-only override field, then the helper's pin
    if (!store || !trust) {
        return;
    }
    const QString key = input.item.key;
    const QVariantMap adopted{{QStringLiteral("path"), path},
                              {QStringLiteral("name"), copy.name},
                              {QStringLiteral("srcSize"), QString::number(srcSize)},
                              {QStringLiteral("srcMtimeNs"), QString::number(srcMtimeNs)},
                              {QStringLiteral("adoptedMs"), double(QDateTime::currentMSecsSinceEpoch())}};
    store->setOverrideField(key, QStringLiteral("adopted"), adopted);
    LaunchInput moved = input;
    moved.item.path = path;
    moved.item.canonicalPath = path;
    trust->approveRootPinned(key, path, Settings::rootCommandDigest(moved.settings, moved.item, moved.desktopAction),
                             Settings::rootCommandInput(moved.settings, moved.item, moved.desktopAction), pin);
}

void Launcher::Private::startApproval(const LaunchInput &input, const RootItemSpec &spec, bool terminal, const QVariantMap &options, const QString &code,
                                      const QString &detail)
{
    QPointer<Launcher> self(q);
    runApprovalSession(input, spec, [self, this, input, spec, terminal, options, code, detail](ApprovalEnd end, bool, const QString &error) {
        if (!self) {
            return;
        }
        switch (end) {
        case ApprovalEnd::Approved: {
            // the same start again, now approved: same arguments, no second confirmation
            QVariantMap again = options;
            again.remove(QStringLiteral("activationToken"));
            again.remove(QStringLiteral("forcePrompt"));
            again.insert(QStringLiteral("args"), input.extraArgs);
            again.insert(QStringLiteral("skipConfirm"), true);
            const QString key = input.item.key;
            QTimer::singleShot(0, q, [self, key, again]() {
                if (self) {
                    self->launch(key, again);
                }
            });
            return;
        }
        case ApprovalEnd::Cancelled:
            return; // the password dialog was closed: nothing changed, nothing to say
        case ApprovalEnd::NotPossible:
            offerApproval(input, spec, terminal, options, code, detail, QString());
            return;
        case ApprovalEnd::Failed:
            offerApproval(input, spec, terminal, options, code, detail, error);
            return;
        }
    });
}

void Launcher::Private::runApprovalSession(const LaunchInput &input, const RootItemSpec &spec, ApprovalDone done, const QString &knownSha)
{
    const ToolSnapshot t = q->tools();
    const QString method = passwordMethod(t);
    const CopyPlan copy = copyPlanFor(input, spec, t);
    bool approveTty = false;
    QString buildError;
    const std::optional<RootItemSpec> approved = copy.blocker.isEmpty() ? approvalSpec(input, copy, &approveTty, &buildError) : std::nullopt;
    if (!copy.blocker.isEmpty() || method.isEmpty() || (approved && !settingsBlocker(*approved).isEmpty())) {
        done(ApprovalEnd::NotPossible, false, QString());
        return;
    }
    // The item as the next passwordless start will send it: with the copy's path when the
    // approval makes the copy (which takes the place of the original for every root start).
    LaunchInput approveInput = input;
    qint64 srcSize = input.item.size;
    qint64 srcMtimeNs = input.item.mtimeNs;
    QString expectSha;
    if (copy.needed) {
        approveInput.item.path = copy.path;
        approveInput.item.canonicalPath = copy.path;
        struct stat st {};
        if (::stat(QFile::encodeName(copy.source).constData(), &st) == 0) {
            srcSize = qint64(st.st_size);
            srcMtimeNs = qint64(st.st_mtim.tv_sec) * 1000000000LL + qint64(st.st_mtim.tv_nsec);
        }
        if (trust) {
            // an approved original is copied only with the approved content
            const QJsonObject approval = trust->rootEntries().value(input.item.key).toObject();
            if (approval.value(QStringLiteral("path")).toString() == copy.source) {
                expectSha = approval.value(QStringLiteral("sha256")).toString();
            }
        }
        if (expectSha.isEmpty() && !knownSha.isEmpty()) {
            expectSha = knownSha;
        }
        if (expectSha.isEmpty()) {
            // nothing approved this content yet (the first start, one dialog): the copy
            // that becomes approved is the source as it is now, when the user said yes, never what it
            // holds when the helper copies it after the password dialog (the helper requires it)
            QPointer<Launcher> self(q);
            const QString source = copy.source;
            QtConcurrent::run(SLB::workerPool(), [source] {
                const int fd = ::open(QFile::encodeName(source).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
                if (fd < 0) {
                    return QString();
                }
                struct stat st {};
                const bool regular = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
                const QString sha = regular ? QString::fromStdString(slbsafety::sha256File(fd)) : QString();
                ::close(fd);
                return sha;
            }).then(q, [self, this, input, spec, done](const QString &sha) {
                if (!self) {
                    return;
                }
                if (sha.size() != 64) {
                    done(ApprovalEnd::Failed, false, q->codeText(QStringLiteral("E10"), {}));
                    return;
                }
                runApprovalSession(input, spec, done, sha);
            });
            return;
        }
    }
    const QString runId = UnitNames::newRunId();
    const BuildContext ctx = q->buildContext(runId);
    const LaunchPlan plan = CommandBuilder::build(approveInput, ctx);
    if (!plan.elevated || plan.elevated->items.size() != 1) {
        done(ApprovalEnd::Failed, false, q->codeText(plan.error.isEmpty() ? QStringLiteral("E10") : plan.error, plan.errorArgs));
        return;
    }
    CommandBuilder::ApproveOptions o;
    o.key = input.item.key;
    o.terminal = plan.elevated->tty;
    if (copy.needed) {
        o.adoptSource = copy.source;
        o.adoptName = copy.name;
        o.adoptSha256 = expectSha;
    }
    const QString rand = UnitNames::newRunId();
    const ElevatedRequest request = CommandBuilder::buildApprove(plan.elevated->items.first(), o, ctx, method, paths.socketPath(rand));
    if (request.elevatorArgv.isEmpty()) {
        done(ApprovalEnd::Failed, false, q->codeText(QStringLiteral("E10"), {}));
        return;
    }
    auto *session = new RootSession(request, paths, t);
    approvalSessions.append(session);
    struct State {
        bool approved = false;
        bool copied = false;
        QString refusal;
    };
    auto state = std::make_shared<State>();
    QPointer<Launcher> self(q);
    QObject::connect(session, &RootSession::adopted, q, [self, this, input, copy, srcSize, srcMtimeNs, expectSha, state](const QString &path, const RootItemSpec::Pin &pin) {
        if (!self || path != copy.path || (!expectSha.isEmpty() && pin.sha256 != expectSha)) {
            return; // the helper checks both too; never record another file
        }
        state->copied = true;
        recordAdoptedCopy(input, copy, srcSize, srcMtimeNs, path, pin);
    });
    QObject::connect(session, &RootSession::approved, q, [state](int, const QString &) {
        state->approved = true;
    });
    QObject::connect(session, &RootSession::checkResult, q, [self, this, state](int, const QString &verdict, const QString &c, const QString &text) {
        if (self && verdict == QLatin1String("refuse")) {
            state->refusal = texts()->findingText(c, text.split(QLatin1Char('\n')));
        }
    });
    QPointer<RootSession> guard(session);
    QObject::connect(session, &RootSession::finished, q, [self, this, guard, state, method, done](RootSession::EndReason reason, const QString &why) {
        if (!self) {
            return;
        }
        approvalSessions.removeAll(guard);
        if (guard) {
            guard->deleteLater();
        }
        if (state->copied && safety) {
            safety->refresh(); // the item now runs its protected copy
        }
        if (state->approved && reason == RootSession::EndReason::Completed) {
            done(ApprovalEnd::Approved, state->copied, QString());
            return;
        }
        if (reason == RootSession::EndReason::Cancelled) {
            done(ApprovalEnd::Cancelled, state->copied, QString());
            return;
        }
        done(ApprovalEnd::Failed, state->copied, !state->refusal.isEmpty() ? state->refusal : RootSession::endReasonText(reason, why, method));
    });
    session->start(RootSession::RunPolicy::All);
}

bool Launcher::Private::mergesRootApproval(const RequestPtr &r)
{
    const EffectiveSettings &eff = r->input.settings;
    const SafetyReport &report = r->report;
    if (r->prepareMode || !eff.runAsRoot || eff.elevationMethod != QLatin1String("sudo-nopasswd")
        || !(report.actions.contains(QLatin1String("approve")) || report.actions.contains(QLatin1String("reapprove")))) {
        return false;
    }
    // only what the root approval itself fixes (a Block other than S14/S38 prevents it; S06,
    // a changed file, is approved again in the root approval's own dialog first: the session of
    // the merged one expects the content approved before, runApprovalSession)
    for (const Finding &f : report.findings) {
        if (f.severity == Severity::Block && f.code != QLatin1String("S14") && f.code != QLatin1String("S38")) {
            return false;
        }
        // S40: the original of the protected copy has changed. The root approval's own dialog
        // offers "Update the Protected Copy…" for it, before a password is typed. The merged one
        // has no such action, and updating the copy after it would undo the passwordless
        // approval it had just made (the content it names is the old copy's).
        if (f.code == QLatin1String("S40")) {
            return false;
        }
    }
    // the start really goes through sudo -n (not the N27 fallback to a method that asks) …
    const LaunchPlan dry = CommandBuilder::build(r->input, contextFor(r, r->runId));
    if (!dry.elevated || dry.elevated->method != QLatin1String("sudo-nopasswd") || dry.elevated->items.size() != 1) {
        return false;
    }
    // … and the helper would refuse it (mode "approved", no approval for the item yet, or one that
    // no longer matches; a large item file is not hashed on the GUI thread here)
    if (SudoersSetup::passwordlessApprovalNeeded(r->key)) {
        return true;
    }
    using State = SudoersSetup::PasswordlessCheck::State;
    const State state = SudoersSetup::checkPasswordless(dry.elevated->items.first(), dry.elevated->tty, kSyncHashLimit).state;
    return state == State::NotApproved || state == State::Changed;
}

void Launcher::Private::offerMergedApproval(const RequestPtr &r, const QString &error)
{
    if (!r->plan.elevated || r->plan.elevated->items.size() != 1) {
        fail(r, QStringLiteral("E10"), {QStringLiteral("S21")});
        return;
    }
    // "changed" when an approval of this item no longer matches (S45), else "new"; found out on a
    // worker thread like stepPasswordless (it may hash the item file, up to 2 GiB as the helper)
    const RootItemSpec spec = r->plan.elevated->items.first();
    const bool tty = r->plan.elevated->tty;
    const QString id = r->id;
    const int epoch = r->epoch;
    QPointer<Launcher> self(q);
    QtConcurrent::run(SLB::workerPool(), [spec, tty] {
        return SudoersSetup::checkPasswordless(spec, tty, 2LL * 1024 * 1024 * 1024);
    }).then(q, [self, this, id, epoch, error](const SudoersSetup::PasswordlessCheck &check) {
        if (!self) {
            return;
        }
        RequestPtr cur = find(id);
        if (!cur || cur->epoch != epoch || !cur->plan.elevated || cur->plan.elevated->items.size() != 1) {
            return; // cancelled or moved on meanwhile
        }
        showMergedApproval(cur, check, error);
    });
}

void Launcher::Private::showMergedApproval(const RequestPtr &r, const SudoersSetup::PasswordlessCheck &check, const QString &error)
{
    const RootItemSpec spec = r->plan.elevated->items.first();
    const bool changed = check.state == SudoersSetup::PasswordlessCheck::State::Changed;
    bool possible = false;
    QVariantMap data = approvalData(r->input, spec, r->plan.elevated->tty, changed ? check.code : QStringLiteral("S44"), changed ? check.detail : QString(),
                                    error, &possible);
    data.insert(QStringLiteral("rootApproval"), true);
    // what the root approval would have listed, without S14 (the dialog is that
    // approval) and without the findings about the original file that the protected copy replaces
    const bool copy = data.value(QStringLiteral("copy")).toBool();
    const QString source = data.value(QStringLiteral("copySource")).toString();
    static const QStringList copyFixes = {QStringLiteral("S01"), QStringLiteral("S02"), QStringLiteral("S03"), QStringLiteral("S05"), QStringLiteral("S08")};
    QList<Finding> shown;
    for (const Finding &f : std::as_const(r->report.findings)) {
        if (f.code == QLatin1String("S14")) {
            continue;
        }
        const QString arg = f.args.value(0);
        if (copy && copyFixes.contains(f.code) && !arg.isEmpty() && (arg == source || source.startsWith(arg + QLatin1Char('/')))) {
            continue;
        }
        shown.append(f);
    }
    data.insert(QStringLiteral("findings"), findingsData(shown));
    data.insert(QStringLiteral("warnings"), q->warningsData(r->plan.warnings, r->input.item));
    openInteraction(r, QStringLiteral("approveNoPasswd"), data, [this, r, possible](const QString &answer, const QVariantMap &) {
        if (answer == QLatin1String("cancel")) {
            endSilently(r);
            return;
        }
        if (answer != QLatin1String("approve")) {
            qCWarning(SLB_LOG) << "approveNoPasswd: unknown answer" << answer;
            return;
        }
        if (!possible) {
            qCWarning(SLB_LOG) << "approveNoPasswd: it cannot be approved";
            return;
        }
        if (!stillThere(r)) {
            return;
        }
        startMergedApproval(r);
    });
}

void Launcher::Private::startMergedApproval(const RequestPtr &r)
{
    r->acceptedCodes = r->report.confirmCodes; // the dialog listed them
    closeInteraction(r);
    if (r->passwordlessApproved && !SudoersSetup::passwordlessApprovalNeeded(r->key)) {
        // "Try Again" after the root approval alone failed: the password was given already
        recordMergedRootApproval(r);
        return;
    }
    r->passwordlessApproved = false;
    const int epoch = ++r->epoch; // ignore any older async result
    const QString id = r->id;
    const RootItemSpec spec = r->plan.elevated->items.first();
    QPointer<Launcher> self(q);
    runApprovalSession(r->input, spec, [self, this, id, epoch](ApprovalEnd end, bool copied, const QString &error) {
        if (!self) {
            return;
        }
        RequestPtr cur = find(id);
        if (!cur || cur->epoch != epoch) {
            return; // cancelled meanwhile (a copy made is recorded anyway)
        }
        switch (end) {
        case ApprovalEnd::Cancelled:
            endSilently(cur); // the password dialog was closed: nothing approved
            return;
        case ApprovalEnd::NotPossible:
        case ApprovalEnd::Failed:
            offerMergedApproval(cur, error);
            return;
        case ApprovalEnd::Approved:
            break;
        }
        if (copied || !trust) {
            // the copy's approval was recorded with the copy (recordAdoptedCopy)
            continueAfterMergedApproval(cur);
            return;
        }
        cur->passwordlessApproved = true;
        recordMergedRootApproval(cur);
    });
}

// The root approval of the same decision, for the file that runs; a failure reopens the
// dialog with the error, and its "Try Again" comes back here without a second password.
void Launcher::Private::recordMergedRootApproval(const RequestPtr &cur)
{
    const QString id = cur->id;
    const QString digest = commandDigest(cur);
    const QJsonObject command = commandInput(cur);
    const int epoch2 = ++cur->epoch;
    auto conn = std::make_shared<QMetaObject::Connection>();
    *conn = QObject::connect(trust, &TrustStore::rootApproved, q, [this, conn, id, epoch2](const QString &key, bool ok, const QString &err) {
        RequestPtr cur2 = find(id);
        if (!cur2 || cur2->epoch != epoch2) {
            QObject::disconnect(*conn);
            return;
        }
        if (key != cur2->key) {
            return;
        }
        QObject::disconnect(*conn);
        if (!ok) {
            offerMergedApproval(cur2, err);
            return;
        }
        cur2->passwordlessApproved = false;
        continueAfterMergedApproval(cur2);
    });
    cur->connections.append(*conn);
    trust->approveRoot(cur->key, approvalPath(cur), digest, command);
}

void Launcher::Private::continueAfterMergedApproval(const RequestPtr &r)
{
    // the dialog counts as the confirmation; resolve again (an approval that made a protected copy
    // now runs the copy), then the elevation and safety steps with the new approval before the start
    r->mergedApproval = false;
    r->safetyShown = true;
    r->settingsChanged = false;
    if (!resolveInput(r)) {
        return;
    }
    stepElevation(r);
}

void Launcher::Private::offerRequestApproval(const RequestPtr &r, const QString &code, const QString &detail, const QString &error)
{
    if (!r->plan.elevated || r->plan.elevated->items.size() != 1) {
        fail(r, QStringLiteral("E10"), {QStringLiteral("S21")});
        return;
    }
    const RootItemSpec spec = r->plan.elevated->items.first();
    bool possible = false;
    const QVariantMap data = approvalData(r->input, spec, r->plan.elevated->tty, code, detail, error, &possible);
    openInteraction(r, QStringLiteral("approveNoPasswd"), data, [this, r, code, detail, possible](const QString &answer, const QVariantMap &) {
        if (answer == QLatin1String("cancel")) {
            endSilently(r);
            return;
        }
        if (answer != QLatin1String("approve")) {
            qCWarning(SLB_LOG) << "approveNoPasswd: unknown answer" << answer;
            return;
        }
        if (!possible) {
            qCWarning(SLB_LOG) << "approveNoPasswd: it cannot be approved";
            return;
        }
        if (!stillThere(r)) {
            return;
        }
        startRequestApproval(r, code, detail);
    });
}

void Launcher::Private::startRequestApproval(const RequestPtr &r, const QString &code, const QString &detail)
{
    if (r->safetyShown) {
        r->acceptedCodes = r->report.confirmCodes; // answered before this dialog: not asked again
    }
    closeInteraction(r);
    const int epoch = ++r->epoch; // ignore any older async result
    const QString id = r->id;
    const RootItemSpec spec = r->plan.elevated->items.first();
    QPointer<Launcher> self(q);
    runApprovalSession(r->input, spec, [self, this, id, epoch, code, detail](ApprovalEnd end, bool, const QString &error) {
        if (!self) {
            return;
        }
        RequestPtr cur = find(id);
        if (!cur || cur->epoch != epoch) {
            return; // cancelled meanwhile (a copy made is recorded anyway)
        }
        switch (end) {
        case ApprovalEnd::Cancelled:
            endSilently(cur); // the password dialog was closed: nothing approved, nothing started
            return;
        case ApprovalEnd::NotPossible:
        case ApprovalEnd::Failed:
            offerRequestApproval(cur, code, detail, error);
            return;
        case ApprovalEnd::Approved:
            break;
        }
        // the dialog counts as the confirmation; resolve again (an approval that made a protected
        // copy now runs the copy), then the elevation and safety steps before the start, which is
        // not checked against the list again
        cur->passwordlessJustApproved = true;
        cur->safetyShown = true;
        cur->settingsChanged = false;
        if (!resolveInput(cur)) {
            return;
        }
        stepElevation(cur);
    });
}

void Launcher::Private::onStarted(const RequestPtr &r, bool ok, const QString &code, const QStringList &args)
{
    if (!ok) {
        fail(r, code.isEmpty() ? QStringLiteral("R02") : code, args);
        return;
    }
    if (r->prompted && !r->explicitArgs) {
        rememberArgsFor(r->key, r->input.extraArgs);
    }
    succeed(r, {r->plan.runId.isEmpty() ? r->runId : r->plan.runId});
}

// ---------------------------------------------------------------------------------------------
// Launcher
// ---------------------------------------------------------------------------------------------

Launcher::Launcher(RunTracker *runs, ItemStore *store, TrustStore *trust, SafetyChecker *safety, XhostGuard *xhost, FileOps *fileOps, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->runs = runs;
    d->store = store;
    d->trust = trust;
    d->safety = safety;
    d->xhost = xhost;
    d->fileOps = fileOps;
    auto updateAvailable = [this]() {
        const bool now = available();
        if (now != d->lastAvailable) {
            d->lastAvailable = now;
            Q_EMIT availableChanged();
            Q_EMIT errorTextChanged();
        }
    };
    if (runs) {
        connect(runs, &RunTracker::availableChanged, this, updateAvailable);
    }
    connect(ToolProbe::shared(), &ToolProbe::availableChanged, this, updateAvailable);
}

Launcher::~Launcher()
{
    for (auto &entry : d->requests) {
        d->clearWaits(entry.second);
    }
    for (const QPointer<RootSession> &s : std::as_const(d->approvalSessions)) {
        if (s) {
            s->disconnect(this);
            delete s.data(); // never blocks
        }
    }
}

bool Launcher::available() const
{
    return d->runs && d->runs->available() && ToolProbe::shared()->available();
}

QString Launcher::errorText() const
{
    if (!d->runs || !d->runs->available()) {
        return codeText(QStringLiteral("R01"), {});
    }
    if (!ToolProbe::shared()->available()) {
        return codeText(QStringLiteral("R17"), {});
    }
    return {};
}

QVariantList Launcher::pending() const
{
    QVariantList list;
    for (const QString &id : d->order) {
        const auto r = d->find(id);
        if (!r || r->interactionType.isEmpty()) {
            continue;
        }
        list.append(QVariantMap{{QStringLiteral("requestId"), r->id},
                                {QStringLiteral("type"), r->interactionType},
                                {QStringLiteral("key"), r->key},
                                {QStringLiteral("name"), r->interactionData.value(QStringLiteral("name"))},
                                // not a question of a launch of the key: launch() does not bring it back
                                {QStringLiteral("foreign"), r->prepareMode || bool(r->external)}});
    }
    return list;
}

void Launcher::setPaths(const Paths &paths)
{
    d->paths = paths;
}

void Launcher::setToken(const QString &token)
{
    d->token = token;
    d->loadLastArgs();
}

void Launcher::setBatchRunner(BatchRunner *batch)
{
    d->batch = batch;
}

void Launcher::setSignatureChecker(SignatureChecker *sig)
{
    d->signatures = sig;
}

void Launcher::setNotifier(Notifier *notifier)
{
    d->notifier = notifier;
}

void Launcher::setSudoNoPasswdAllowed(bool on)
{
    d->sudoNoPasswdAllowed = on;
}

ToolSnapshot Launcher::tools() const
{
    ToolSnapshot t = ToolProbe::shared()->snapshot();
    t.sudoNoPasswdAllowed = d->sudoNoPasswdAllowed;
    return t;
}

void Launcher::setRememberPromptedArgs(bool on)
{
    if (d->rememberArgs == on) {
        return;
    }
    d->rememberArgs = on;
    if (!on) {
        d->lastArgs.clear();
        const QString path = d->lastArgsPath();
        if (!path.isEmpty()) {
            QFile::remove(path); // deleted and never written
        }
    } else {
        d->loadLastArgs();
    }
}

void Launcher::setItemLookup(ItemLookup fn)
{
    d->lookup = std::move(fn);
}

void Launcher::setInputBuilder(InputBuilder fn)
{
    d->inputBuilder = std::move(fn);
}

void Launcher::prepare(const QString &key, const QVariantMap &options, Prepared done)
{
    auto r = std::make_shared<Private::Request>();
    // BatchRunner passes its own id (`_requestId`) so stopBatch can cancel this request
    const QString wanted = options.value(QStringLiteral("_requestId")).toString();
    r->id = !wanted.isEmpty() && !d->find(wanted) ? wanted : newRequestId();
    r->key = key;
    r->runId = UnitNames::newRunId();
    r->options = options;
    r->options.insert(QStringLiteral("source"), options.value(QStringLiteral("source"), QStringLiteral("batch")));
    r->approveMode = options.value(QStringLiteral("_approve")).toBool();
    r->options.remove(QStringLiteral("_approve"));
    r->options.remove(QStringLiteral("_requestId"));
    r->desktopAction = options.value(QStringLiteral("desktopAction")).toString();
    r->prepareMode = true;
    r->prepared = std::move(done);
    d->requests.emplace(r->id, r);
    d->order.append(r->id);
    QTimer::singleShot(0, this, d->guard(r, [this](const Private::RequestPtr &cur) {
        d->stepLookup(cur);
    }));
}

QString Launcher::requestInteraction(const QString &type, const QVariantMap &data, Answer answer)
{
    auto r = std::make_shared<Private::Request>();
    r->id = newRequestId();
    r->key = data.value(QStringLiteral("key")).toString();
    r->external = std::move(answer);
    r->info.key = r->key;
    r->info.scannedName = data.value(QStringLiteral("name")).toString();
    r->info.themeIcon = data.value(QStringLiteral("icon")).toString();
    d->requests.emplace(r->id, r);
    d->order.append(r->id);
    std::weak_ptr<Private::Request> weak = r;
    d->openInteraction(r, type, data, [this, weak](const QString &ans, const QVariantMap &ansData) {
        auto cur = weak.lock();
        if (!cur) {
            return;
        }
        Answer cb = cur->external;
        d->drop(cur); // one answer per interaction; the caller opens a new one when it needs more
        if (cb) {
            cb(ans, ansData);
        }
    });
    return r->id;
}

bool Launcher::waitsForLink(const QString &url) const
{
    return std::any_of(d->requests.cbegin(), d->requests.cend(), [&url](const auto &entry) {
        return entry.second->openingLink && *entry.second->openingLink == url;
    });
}

BuildContext Launcher::buildContext(const QString &runId, const QString &batchId, const QString &chainId) const
{
    BuildContext ctx;
    ctx.token = d->token;
    ctx.runId = runId;
    ctx.paths = d->paths;
    ctx.tools = tools();
    ctx.baseEnv = QProcessEnvironment::systemEnvironment();
    ctx.nowUtc = QDateTime::currentDateTimeUtc();
    ctx.batchId = batchId;
    ctx.chainId = chainId;
    return ctx;
}

QString Launcher::launch(const QString &key, const QVariantMap &options)
{
    // a key with a pending request brings its flyout back instead of a second request
    for (const QString &id : std::as_const(d->order)) {
        const auto r = d->find(id);
        if (r && !r->prepareMode && !r->external && r->key == key) {
            reopen(id);
            return id;
        }
    }
    const QString id = newRequestId();
    if (int(d->requests.size()) >= kMaxPending) {
        QTimer::singleShot(0, this, [this, id, key]() {
            Q_EMIT launchFailed(id, key, QStringLiteral("R14"), codeText(QStringLiteral("R14"), {}));
        });
        return id;
    }
    auto r = std::make_shared<Private::Request>();
    r->id = id;
    r->key = key;
    r->runId = UnitNames::newRunId();
    r->options = options;
    if (!r->options.contains(QStringLiteral("source"))) {
        r->options.insert(QStringLiteral("source"), QStringLiteral("ui"));
    } else if (r->options.value(QStringLiteral("source")).toString() == QLatin1String("view")) {
        r->options.insert(QStringLiteral("source"), QStringLiteral("ui"));
    }
    r->desktopAction = options.value(QStringLiteral("desktopAction")).toString();
    d->requests.emplace(id, r);
    d->order.append(id);
    QTimer::singleShot(0, this, d->guard(r, [this](const Private::RequestPtr &cur) {
        d->stepLookup(cur);
    }));
    return id;
}

#if defined(SLB_TESTING)
int Launcher::passwordlessStateForTesting(const QString &key) const
{
    auto r = std::make_shared<Private::Request>();
    r->key = key;
    r->runId = UnitNames::newRunId();
    r->tools = tools();
    QString err;
    const QJsonObject adhoc;
    std::optional<LaunchInput> input = d->inputBuilder ? d->inputBuilder(key, adhoc, &err) : std::nullopt;
    if (!input) {
        return -1;
    }
    r->input = *input;
    r->haveInput = true;
    const LaunchPlan plan = d->buildPlan(r);
    if (!Private::onePasswordlessItem(plan)) {
        return -1;
    }
    return int(SudoersSetup::checkPasswordless(plan.elevated->items.first(), plan.elevated->tty, 2LL * 1024 * 1024 * 1024).state);
}
#endif

void Launcher::respond(const QString &requestId, const QString &answer, const QVariantMap &data)
{
    const auto r = d->find(requestId);
    if (!r || r->interactionType.isEmpty() || !r->handler) {
        qCWarning(SLB_LOG) << "respond: no open interaction" << requestId;
        return;
    }
    auto handler = r->handler; // the handler may replace or drop the request
    handler(answer, data);
}

void Launcher::cancel(const QString &requestId)
{
    const auto r = d->find(requestId);
    if (!r) {
        return;
    }
    if (!r->interactionType.isEmpty() && r->handler) {
        auto handler = r->handler;
        handler(QStringLiteral("cancel"), {});
        return;
    }
    d->endSilently(r); // waiting for a check or a start: the request just ends
}

void Launcher::reopen(const QString &requestId)
{
    const auto r = d->find(requestId);
    if (!r || r->interactionType.isEmpty()) {
        return;
    }
    Q_EMIT interactionRequested(r->id, r->interactionType, r->interactionData);
}

QVariantMap Launcher::preview(const QString &key, const QVariantMap &options) const
{
    QVariantMap out;
    auto setError = [this, &out](const QString &code, const QStringList &args) {
        out.insert(QStringLiteral("error"), code);
        out.insert(QStringLiteral("errorArgs"), args);
        out.insert(QStringLiteral("errorText"), codeText(code, args));
    };
    out.insert(QStringLiteral("argv"), QStringList());
    out.insert(QStringLiteral("commandLine"), QString());
    out.insert(QStringLiteral("warnings"), QVariantList());
    out.insert(QStringLiteral("argsError"), QString());
    out.insert(QStringLiteral("error"), QString());
    out.insert(QStringLiteral("errorArgs"), QStringList());
    out.insert(QStringLiteral("errorText"), QString());
    if (d->lookup && !d->lookup(key)) {
        setError(QStringLiteral("R10"), {key});
        return out;
    }
    const QJsonObject adhoc = Settings::sanitize(QJsonObject::fromVariantMap(options.value(QStringLiteral("adhoc")).toMap()), Layer::Adhoc);
    QString err;
    std::optional<LaunchInput> input = d->inputBuilder ? d->inputBuilder(key, adhoc, &err) : std::nullopt;
    if (!input) {
        setError(err.isEmpty() ? QStringLiteral("R10") : err, {key});
        return out;
    }
    const QString builtAction = input->desktopAction;
    if (options.contains(QStringLiteral("desktopAction"))) {
        input->desktopAction = options.value(QStringLiteral("desktopAction")).toString(); // as resolveInput(): over the default action
    }
    if (options.contains(QStringLiteral("argsText"))) {
        QString errorId;
        const QStringList words = splitPromptedArgs(options.value(QStringLiteral("argsText")).toString(), &errorId);
        out.insert(QStringLiteral("argsError"), errorId);
        input->extraArgs = errorId.isEmpty() ? words : QStringList();
    } else if (options.contains(QStringLiteral("args"))) {
        input->extraArgs = options.value(QStringLiteral("args")).toStringList();
    } else if (input->settings.promptArgs) {
        input->extraArgs = lastArgs(key);
    }
    if (input->desktopArgv.isEmpty() || input->desktopAction != builtAction || !input->extraArgs.isEmpty()) {
        // The Exec line of a launcher with this action and these arguments: a local file parse,
        // allowed in preview. An error leaves desktopArgv empty and the build reports E12.
        DesktopEntry::expandExec(*input, nullptr);
    }
    if (input->settings.runAsRoot && d->trust) {
        input->pin = d->trust->rootPin(key);
    }
    BuildContext ctx = buildContext(kDummyRunId);
    const LaunchPlan plan = CommandBuilder::build(*input, ctx);
    out.insert(QStringLiteral("argv"), plan.displayArgv);
    out.insert(QStringLiteral("commandLine"), QString::fromUtf8(CommandBuilder::shellQuoteJoin(plan.displayArgv)));
    out.insert(QStringLiteral("mode"), plan.mode.isEmpty() ? input->settings.runMode : plan.mode);
    out.insert(QStringLiteral("root"), input->settings.runAsRoot);
    out.insert(QStringLiteral("method"), input->settings.runAsRoot ? (plan.elevated ? plan.elevated->method : input->settings.elevationMethod) : QString());
    out.insert(QStringLiteral("workingDir"), Private::workingDirOf(plan, input->settings));
    out.insert(QStringLiteral("unit"), plan.primary.name);
    out.insert(QStringLiteral("logPath"), plan.logPath);
    out.insert(QStringLiteral("warnings"), warningsData(plan.warnings, input->item));
    if (plan.kind == LaunchPlan::Kind::Invalid) {
        setError(plan.error, plan.errorArgs);
    }
    return out;
}

QStringList Launcher::lastArgs(const QString &key) const
{
    const auto it = d->lastArgs.constFind(key);
    if (it == d->lastArgs.cend() || it->recent.isEmpty()) {
        return {};
    }
    return it->recent.first();
}

void Launcher::forgetLastArgs(const QStringList &keys)
{
    bool changed = false;
    for (const QString &key : keys) {
        changed = d->lastArgs.remove(key) > 0 || changed;
    }
    if (changed) {
        d->saveLastArgs();
    }
}

QVariantList Launcher::warningsData(const QStringList &codes, const ItemInfo &item) const
{
    QVariantList list;
    for (const QString &code : codes) {
        QStringList args;
        if (code.startsWith(QLatin1Char('S'))) {
            // The plan carries the code alone; its arguments are those of the item's own finding.
            const auto it = std::find_if(item.findings.cbegin(), item.findings.cend(), [&code](const Finding &f) {
                return f.code == code;
            });
            if (it != item.findings.cend()) {
                args = it->args;
            } else if (code == QLatin1String("S24") && !item.path.isEmpty()) {
                args = {item.path}; // raised for the setting "appImageMode", so the scan does not know it
            } else {
                continue; // a sentence with holes says nothing
            }
        }
        list.append(QVariantMap{{QStringLiteral("code"), code}, {QStringLiteral("text"), codeText(code, args)}});
    }
    return list;
}

QString Launcher::codeText(const QString &code, const QStringList &args) const
{
    auto arg = [&args](int i) {
        return i < args.size() ? args.at(i) : QString();
    };
    if (code.startsWith(QLatin1Char('R'))) {
        const int n = QStringView(code).mid(1).toInt();
        switch (n) {
        case 1:
            return i18nc("R01", "Programs cannot be started: the service manager of your login session (systemd) does not respond.");
        case 2:
            return i18nc("R02", "Could not start the program: %1", arg(1).isEmpty() ? arg(0) : arg(1));
        case 3:
            return i18nc("R03", "Could not create the folder for this run's files (%1): %2", arg(0), arg(1));
        case 4:
            return i18nc("R04", "Could not create the log file (%1): %2", arg(0), arg(1));
        case 5:
            return i18nc("R05", "%1 is already running.", arg(0));
        case 6:
            return i18nc("R06", "The password prompt was cancelled.");
        case 7: {
            // %2 is the elevator's exit code; any other detail is shown as it is (no doubled "exit code")
            bool numeric = false;
            arg(1).toInt(&numeric);
            // %1 is the method id; the text names it as RootSession::methodLabel does
            const QString method = RootSession::methodLabel(arg(0));
            if (arg(1).isEmpty()) {
                return i18nc("R07", "Could not get administrator rights with %1.", method);
            }
            if (!numeric) {
                return i18nc("R07", "Could not get administrator rights with %1 (%2).", method, arg(1));
            }
            return i18nc("R07", "Could not get administrator rights with %1 (error code %2).", method, arg(1));
        }
        case 8:
            if (arg(0).isEmpty() && arg(1).isEmpty()) {
                return i18nc("R08", "The part of Super Launchbox that runs programs as administrator reported an error.");
            }
            if (arg(1).isEmpty()) {
                return i18nc("R08", "The part of Super Launchbox that runs programs as administrator reported an error: %1", arg(0));
            }
            return i18nc("R08", "The part of Super Launchbox that runs programs as administrator reported an error: %1 %2", arg(0), arg(1));
        case 9:
            return i18nc("R09", "The security check refused to run this item as administrator (%1).", arg(0));
        case 10:
            return i18nc("R10", "The item no longer exists: %1", arg(0));
        case 11:
            return i18nc("R11", "The terminal %1 could not be started (error code %2).", arg(0), arg(1));
        case 12:
            return i18nc("R12", "Could not stop the program: %1", arg(0));
        case 13:
            return i18nc("R13", "A batch can have at most %1 items.", arg(0));
        case 14:
            return i18nc("R14", "Too many programs are waiting for an answer. Answer or cancel one of them first.");
        case 15:
            return i18nc("R15", "Too many programs are running from this widget (limit %1).", arg(0));
        case 16:
            return i18nc("R16", "%1 is a chain; chains cannot be steps of another chain.", arg(0));
        case 17:
            return i18nc("R17", "Super Launchbox is still checking which programs are installed; try again in a moment.");
        case 18:
            return i18nc("R18", "Lost contact with the program running as administrator: it keeps running, but its output is no longer recorded.");
        case 19:
            return i18nc("R19", "The widget was restarted while this batch ran; later steps were not started.");
        case 20:
            return i18nc("R20", "%1 cannot be used for a batch with one shared prompt; another method was used.", RootSession::methodLabel(arg(0)));
        case 21:
            if (arg(1).isEmpty()) {
                return i18nc("R21", "Could not open the link %1.", arg(0));
            }
            return i18nc("R21, %2 the reason", "Could not open the link %1: %2", arg(0), arg(1));
        case 22:
            return i18nc("R22, %1 a folder, %2 the reason", "Could not create the folder %1, which the program needs: %2", arg(0), arg(1));
        default:
            break;
        }
    } else if (code.startsWith(QLatin1Char('E'))) {
        // One sentence per code: the editor's text (RunOptions::noteText), and what it names, when
        // the error carries it, as a sentence of its own.
        const QString base = d->texts()->noteText(code);
        const int n = QStringView(code).mid(1).toInt();
        switch (n) {
        case 5:
            return arg(0).isEmpty() ? base : i18nc("E05 with the program, %1 the sentence", "%1 Missing: %2.", base, arg(0));
        case 7:
            return arg(0).isEmpty() ? base : i18nc("E07 with the folder, %1 the sentence", "%1 Folder: %2", base, arg(0));
        case 10: {
            // errorArgs = {reason code from elevationAvailable}, or {"H2"}: the reason is part of
            // the text, so the user sees why (S20 names the method when given)
            QString reason;
            if (arg(0) == QLatin1String("H2")) {
                reason = i18nc("E10 reason H2", "The request is too large for one administrator prompt.");
            } else if (arg(0) == QLatin1String("S20") && arg(1).isEmpty()) {
                reason = i18nc("E10 reason S20", "The administrator tool is not installed or too old.");
            } else if (arg(0).startsWith(QLatin1Char('S'))) {
                reason = d->texts()->findingText(arg(0), args.mid(1));
            }
            return reason.isEmpty() ? base : i18nc("E10 with its reason: %1 general sentence, %2 the reason", "%1 %2", base, reason);
        }
        case 12:
            return arg(0).isEmpty() ? base : i18nc("E12 with the reason, %1 the sentence", "%1 Reason: %2", base, arg(0));
        case 15:
            return arg(0).isEmpty() ? base : i18nc("E15 with the variable, %1 the sentence", "%1 Variable: %2", base, arg(0));
        default:
            if (n >= 1 && n <= 18) {
                return base;
            }
            break;
        }
    } else if (code.startsWith(QLatin1Char('N'))) {
        return d->texts()->noteText(code);
    } else if (code.startsWith(QLatin1Char('S'))) {
        return d->texts()->findingText(code, args);
    }
    return code;
}

void Launcher::refresh()
{
    d->loadLastArgs();
    const bool now = available();
    if (now != d->lastAvailable) {
        d->lastAvailable = now;
        Q_EMIT availableChanged();
        Q_EMIT errorTextChanged();
    }
}
}
