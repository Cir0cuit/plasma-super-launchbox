// SPDX-License-Identifier: GPL-2.0-or-later
//
// See launchboxinstance.h. Implementation notes:
//
//  * Units live in std::unique_ptr members of Private, declared in dependency order (store, trust,
//    scanner, fileOps, model, items, login, then the launch pipeline: logs, history, notifier, runs,
//    safety, signatures, launcher, batches). The destructor disconnects them from the instance and
//    resets them explicitly in reverse order, so the launch pipeline goes first and ItemStore last.
//    No unit has the instance as its QObject parent.
//  * Construction does no I/O: every unit is created in the constructor, in dependency order, so
//    the CONSTANT properties are never null; everything that reads or writes starts in
//    componentComplete, where the TrustStore gets its file at step 4 (TrustStore::setFile).
//  * The creation order of the units is recorded in the dynamic property "_slb_unitOrder" (object
//    names "slb-<unit>"), and every unit in "_slb_units" (name → QObject *), for
//    tst_launchboxinstance. Destruction is the reverse.
//  * requestLaunch only emits launchRequested (never while pendingRemoval, never for unknown keys,
//    never without a receiver); the C++ never launches around the QML flow. Notifier's
//    runAgainRequested goes through requestLaunch too.
//  * Once ready, InstanceRegistry::instancesChanged is emitted again so ModuleInfo lookups (ready
//    instances only) re-evaluate.
//  * adoptItem stores the source stat at nanosecond precision (as ItemInfo::mtimeNs) for S40.
//  * currentTab is persisted in ui.json, written 2 s after the last change and on destruction.
//  * The write signals of ItemStore are connected before loadConfig (step 5 of componentComplete),
//    which itself requests writes (new widget, v0 and migration write-back, corrupt-entry reset,
//    schemaVersion last). Requests made before `ready` are kept in order and emitted at step 9,
//    after the instanceToken write; later ones are emitted at once.
//
// Implementation choices:
//  * A draft item layer that is an empty map means "no draft" (the stored item layer is used).
//  * When InstanceRegistry::claimToken returns "" (not possible with the real registry), the
//    validated token is used as it is.
//  * fixPermissions(key) applies FileOps::removeWriteForOthers to the path of the first finding of
//    the cached report that the "chmod-go-w" action is offered for: S01/S02/S04 (S02: the directory
//    argument) whose cause is the group or others on a path of the user's own, or the watched
//    folder of S09 when it is the user's; else to the item's canonical path.
//  * adoptItem / unadoptItem use CommandBuilder::buildAdopt with the item's method, or the first
//    available of pkexec, run0, kdesu. A successful unadopt removes the `adopted` override field
//    and revokes the approval.
//  * ConfigSecurity lists: the approval fingerprint is the first 16 hex digits of the
//    pinned SHA-256; adoptedSize is the copy's current size (0 when it is gone); ownerName of a
//    trusted sidecar is the passwd name of its uid ("" when unknown).

#include "launchboxinstance.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMetaMethod>
#include <QPointer>
#include <QProcessEnvironment>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>

#include <KLocalizedString>

#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <utility>

#include "commandbuilder.h"
#include "desktopentry.h"
#include "fileops.h"
#include "folderscanner.h"
#include "iconprovider.h"
#include "instanceregistry.h"
#include "jsonutil.h"
#include "krunnerservice.h"
#include "rootsession.h"
#include "settingsresolver.h"
#include "slbglobal.h"
#include "truststore.h"
#include "unitnames.h"
#include "xhostguard.h"

namespace SLB
{
namespace
{
constexpr int kUiWriteDelayMs = 2000;
constexpr int kMaxErrorLines = 3; // of one failed "Make Executable"; the rest are counted
const QString kAllTab = QStringLiteral("all");

template<typename T>
bool assign(T &field, const T &value)
{
    if (field == value) {
        return false;
    }
    field = value;
    return true;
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

/// The user's private group (group name == user name and nobody else in it, as the helper decides
/// it), else (unsigned)-1 ("no private group"). Walks the account database: for a worker.
uint privateGid()
{
    return SafetyChecker::trustedGid(uint(getuid()), uint(getgid()));
}
}

struct LaunchboxInstance::Private {
    LaunchboxInstance *q = nullptr;

    // ---- owned units, dependency order ----
    std::unique_ptr<ItemStore> store;
    std::unique_ptr<TrustStore> trust;
    std::unique_ptr<FolderScanner> scanner;
    std::unique_ptr<FileOps> fileOps;
    std::unique_ptr<ItemModel> model;
    std::unique_ptr<ItemFilterModel> items;
    std::unique_ptr<LoginManager> login;
    std::unique_ptr<LogStore> logs;
    std::unique_ptr<HistoryStore> history;
    std::unique_ptr<Notifier> notifier;
    std::unique_ptr<RunTracker> runs;
    std::unique_ptr<SafetyChecker> safety;
    std::unique_ptr<SignatureChecker> signatures;
    std::unique_ptr<Launcher> launcher;
    std::unique_ptr<BatchRunner> batches;
    QStringList unitOrder;
    QVariantMap unitObjects; // name → unit, for tst_launchboxinstance (trust, scanner, fileOps have no property)

    // ---- inputs ----
    int appletId = -1;
    QString instanceToken, title, viewingRunId;
    bool pendingRemoval = false;
    int cfgSchemaVersion = 0;
    QHash<QString, QString> cfg; // config key → JSON string
    QString autoTabs = QStringLiteral("folder"), sortMode = QStringLiteral("manual");
    bool pinnedFirst = true, showHiddenItems = false, showTabs = true, krunnerEnabled = true;
    QString currentTab = kAllTab;
    int logRunCapMiB = 10, logKeepRuns = 10, logTotalCapMiB = 100, historyMaxRecords = 5000, finishedRunsKept = 50;
    bool historyEnabled = true, historyStoreArgs = true, rememberPromptedArgs = true, appImageSignatureCheck = true;
    bool allowPasswordlessSudo = false; // fail-closed until QML binds main.xml

    // ---- state ----
    bool completed = false;
    bool ready = false;
    bool claimed = false;
    QString token;
    Paths paths;
    QList<ItemInfo> scannedCache; // ItemStore::setScannedItems keeps a pointer to this
    QString emptyReason;
    QMap<QString, QMap<QString, QVariantMap>> folderProblems; // folderId → code → entry
    QStringList missingOverrideKeys;
    int executablePending = 0; // paths of makeExecutable() without a result yet
    QStringList executableFailed, executableErrors; // of those: the paths and texts of the failures
    QVariantList shortcutEntries;
    QStringList orphanTokens;
    QVariantList orphanLogin;
    bool krunnerActive = false;
    bool krunnerServed = false;
    QSet<QString> loginKeys; // keys that had a login state in the model
    QStringList loginRequestKeys; // the items that start at login, as last given to the LoginManager
    QTimer uiTimer;
    bool uiDirty = false;
    bool scanSettled = false; // the first scan ended: tab fallbacks are real from now on
    QList<std::pair<QString, QVariant>> earlyWrites; // write requests made before ready (loadConfig)
    QList<QPointer<RootSession>> adoptSessions;

    template<typename T>
    T *own(std::unique_ptr<T> &slot, T *obj, const char *name)
    {
        slot.reset(obj);
        obj->setObjectName(QStringLiteral("slb-") + QLatin1String(name));
        QQmlEngine::setObjectOwnership(obj, QQmlEngine::CppOwnership);
        unitOrder.append(QLatin1String(name));
        q->setProperty("_slb_unitOrder", unitOrder);
        unitObjects.insert(QLatin1String(name), QVariant::fromValue<QObject *>(obj));
        q->setProperty("_slb_units", unitObjects);
        return obj;
    }

    ToolSnapshot tools() const
    {
        ToolSnapshot t = ToolProbe::shared()->snapshot();
        t.sudoNoPasswdAllowed = allowPasswordlessSudo; // this widget's setting
        return t;
    }

    QString folderPath(const QString &folderId) const
    {
        const auto defs = store->folderDefs();
        for (const FolderDef &f : defs) {
            if (f.id == folderId) {
                return f.path;
            }
        }
        return {};
    }

    QJsonObject adopted(const QString &key) const
    {
        return store->overrideObject(key).value(QStringLiteral("adopted")).toObject();
    }
    QString adoptedPath(const QString &key) const
    {
        return adopted(key).value(QStringLiteral("path")).toString();
    }
    double adoptedSize(const QString &key) const
    {
        const QString path = adoptedPath(key);
        return path.isEmpty() ? 0.0 : double(QFileInfo(path).size());
    }
    /// The item's method; sudo (needs a terminal), sudo-nopasswd (the passwordless helper makes
    /// no copies while only approved programs may start) or an unavailable one → pkexec, run0,
    /// kdesu.
    static QString adoptMethod(const QString &itemMethod, const ToolSnapshot &tools)
    {
        if (itemMethod != QLatin1String("sudo") && itemMethod != QLatin1String("sudo-nopasswd") && tools.elevationAvailable(itemMethod)) {
            return itemMethod;
        }
        for (const char *m : {"pkexec", "run0", "kdesu"}) {
            if (tools.elevationAvailable(QString::fromLatin1(m))) {
                return QString::fromLatin1(m);
            }
        }
        return {};
    }

    QString displayName(const QString &key) const
    {
        QString name = model->displayName(key);
        if (name.isEmpty()) {
            if (const ItemInfo *info = model->info(key)) {
                name = info->scannedName;
            }
        }
        return name.isEmpty() ? QFileInfo(key).fileName() : name;
    }

    // ---- ui.json ----
    void loadUiState()
    {
        currentTab = kAllTab;
        const auto doc = readJsonFile(paths.uiStateFile(token), 64 * 1024);
        if (doc && doc->isObject() && doc->object().value(QStringLiteral("v")).toInt() == 1) {
            const QString tab = doc->object().value(QStringLiteral("currentTab")).toString();
            if (!tab.isEmpty()) {
                currentTab = tab;
            }
        }
    }

    void writeUiState()
    {
        uiTimer.stop();
        if (!uiDirty || token.isEmpty() || paths.stateBase.isEmpty()) {
            return;
        }
        uiDirty = false;
        const QJsonObject o{{QStringLiteral("v"), 1}, {QStringLiteral("currentTab"), currentTab}};
        if (!writeFileAtomic(paths.uiStateFile(token), QJsonDocument(o).toJson(QJsonDocument::Compact), 0600)) {
            qCWarning(SLB_LOG) << "could not write" << paths.uiStateFile(token);
        }
    }

    void scheduleUiWrite()
    {
        if (!ready) {
            return;
        }
        uiDirty = true;
        uiTimer.start(slbInterval(kUiWriteDelayMs));
    }

    void applyTab()
    {
        if (items) {
            items->setTabId(showTabs ? currentTab : kAllTab);
        }
    }

    /// Kind and folder tabs exist only after the first scan: until then a fallback of `items` to "all"
    /// must not overwrite the persisted tab; once the scan settled the tab is applied again.
    void settleScan()
    {
        if (scanSettled || scanner->scanning()) {
            return;
        }
        scanSettled = true;
        // The scanner reports the last folder's items only after its scan ended, and none at all when
        // there is nothing to scan (no folders, or every folder disabled or missing). The model gets
        // them here: every tab must exist before the current one is applied, and the model must become
        // available, or the view stays busy for good.
        scannedCache = scanner->items();
        model->setScanned(scannedCache);
        store->setScannedItems(&scannedCache);
        updateEmptyReason();
        applyTab();
    }

    // ---- summaries ----
    void updateEmptyReason()
    {
        QString reason;
        bool anyFolder = false;
        const auto defs = store->folderDefs();
        for (const FolderDef &f : defs) {
            anyFolder = anyFolder || f.enabled;
        }
        if (!anyFolder && store->extraFiles().isEmpty() && store->chainDefs().isEmpty()) {
            reason = QStringLiteral("no-folders");
        } else if (model->rowCount() == 0) {
            reason = scanner->scanning() ? QStringLiteral("scanning") : QStringLiteral("nothing-found");
        }
        if (assign(emptyReason, reason)) {
            Q_EMIT q->emptyReasonChanged();
        }
    }

    void updateMissingOverrides()
    {
        QStringList missing;
        const QStringList keys = store->overrideKeys();
        for (const QString &key : keys) {
            if (!model->contains(key)) {
                missing.append(key);
            }
        }
        if (assign(missingOverrideKeys, missing)) {
            Q_EMIT q->missingOverrideKeysChanged();
        }
    }

    void updateShortcutEntries()
    {
        QVariantList list;
        const QVariantList entries = store->shortcutEntries();
        for (const QVariant &v : entries) {
            QVariantMap e = v.toMap();
            const QString key = e.value(QStringLiteral("key")).toString();
            const QString name = model->displayName(key);
            if (!name.isEmpty()) {
                e.insert(QStringLiteral("name"), name);
            }
            e.insert(QStringLiteral("present"), model->contains(key));
            list.append(e);
        }
        if (assign(shortcutEntries, list)) {
            Q_EMIT q->shortcutEntriesChanged();
        }
    }

    QVariantList folderProblemList() const
    {
        QVariantList list;
        for (auto it = folderProblems.cbegin(); it != folderProblems.cend(); ++it) {
            for (const QVariantMap &e : it.value()) {
                list.append(e);
            }
        }
        return list;
    }

    QString folderLabel(const QString &folderId) const
    {
        const auto defs = store->folderDefs();
        for (const FolderDef &f : defs) {
            if (f.id == folderId) {
                return f.label.isEmpty() ? QFileInfo(f.path).fileName() : f.label;
            }
        }
        return folderId;
    }

    void setProblem(const QString &folderId, const QString &code, const QString &message)
    {
        folderProblems[folderId].insert(code,
                                        QVariantMap{{QStringLiteral("folderId"), folderId},
                                                    {QStringLiteral("label"), folderLabel(folderId)},
                                                    {QStringLiteral("code"), code},
                                                    {QStringLiteral("message"), message}});
        Q_EMIT q->folderProblemsChanged();
    }

    void onFolderError(const QString &folderId, const QString &message)
    {
        if (message.startsWith(QLatin1String("missing"))) {
            setProblem(folderId, QStringLiteral("missing"), i18n("Folder not found or not readable"));
        } else if (message.startsWith(QLatin1String("limit"))) {
            const QString reason = scanner->limitReason(folderId);
            setProblem(folderId,
                       QStringLiteral("limit"),
                       reason == QLatin1String("entries")    ? i18n("Too many files to look through; some items are not shown. Choose a smaller subfolder depth or a smaller folder.")
                           : reason == QLatin1String("instance") ? i18n("This widget shows at most 20000 items; the rest are not shown")
                                                                 : i18n("More than 5000 items; the rest are not shown"));
        } else if (message.startsWith(QLatin1String("names"))) {
            static const QRegularExpression digits(QStringLiteral("(\\d+)"));
            const auto match = digits.match(message);
            const int n = match.hasMatch() ? match.captured(1).toInt() : 1;
            setProblem(folderId,
                       QStringLiteral("names"),
                       i18np("%1 file has a name that is not valid UTF-8 and is not shown",
                             "%1 files have names that are not valid UTF-8 and are not shown",
                             n));
        } else {
            setProblem(folderId, QStringLiteral("missing"), message);
        }
        updateEmptyReason();
    }

    /// The scanner emits folderScanned first and the folderError signals of the same scan after it, so
    /// everything is cleared here and what still applies comes back through onFolderError.
    void onFolderScanned(const QString &folderId)
    {
        auto it = folderProblems.find(folderId);
        if (it != folderProblems.end()) {
            QMap<QString, QVariantMap> kept;
            if (it->contains(QStringLiteral("polling"))) {
                kept.insert(QStringLiteral("polling"), it->value(QStringLiteral("polling")));
            }
            if (kept.isEmpty()) {
                folderProblems.erase(it);
            } else {
                *it = kept;
            }
            Q_EMIT q->folderProblemsChanged();
        }
        updatePolling();
    }

    /// A removed or disabled folder is not scanned any more, so no scan clears its problems.
    void dropStaleProblems()
    {
        QSet<QString> listed;
        const auto defs = store->folderDefs();
        for (const FolderDef &f : defs) {
            if (f.enabled) {
                listed.insert(f.id);
            }
        }
        if (!store->extraFiles().isEmpty()) {
            listed.insert(QStringLiteral("extra"));
        }
        bool changedAny = false;
        for (auto it = folderProblems.begin(); it != folderProblems.end();) {
            const bool stale = !listed.contains(it.key());
            changedAny = changedAny || stale;
            it = stale ? folderProblems.erase(it) : std::next(it);
        }
        if (changedAny) {
            Q_EMIT q->folderProblemsChanged();
        }
    }

    // ---- file operations ----
    /// Every failed FileOps operation is announced once; "chmod-go-w" has permissionsFixed, and the
    /// link of a launch has launchFailed.
    void onFileOpFinished(const QString &op, const QStringList &paths, bool ok, const QString &error)
    {
        if (op == QLatin1String("make-executable")) {
            // One result per path: the failures of one selection are reported together.
            if (!ok) {
                executableFailed += paths;
                executableErrors += error;
            }
            if (--executablePending > 0) {
                return;
            }
            executablePending = 0;
            const QStringList failed = std::exchange(executableFailed, {});
            QStringList errors = std::exchange(executableErrors, {});
            if (errors.size() > kMaxErrorLines) {
                const int more = int(errors.size()) - kMaxErrorLines;
                errors.resize(kMaxErrorLines);
                errors += i18np("%1 more file could not be made executable.", "%1 more files could not be made executable.", more);
            }
            if (!errors.isEmpty()) {
                Q_EMIT q->fileOperationFailed(op, failed, errors.join(QLatin1Char('\n')));
            }
            return;
        }
        if (op == QLatin1String("open-url") && launcher && launcher->waitsForLink(paths.value(0))) {
            // The link of a launch: the Launcher ends the request with this result (launchFailed,
            // R21). Its connection to FileOps is made when the link is opened, after this one, so
            // the request still waits here.
            return;
        }
        if (!ok && !error.isEmpty() && op != QLatin1String("chmod-go-w")) {
            Q_EMIT q->fileOperationFailed(op, paths, error);
        }
    }

    void updatePolling()
    {
        const QStringList polling = scanner->watchProblems();
        bool changedAny = false;
        for (auto it = folderProblems.begin(); it != folderProblems.end();) {
            if (it->contains(QStringLiteral("polling")) && !polling.contains(it.key())) {
                it->remove(QStringLiteral("polling"));
                changedAny = true;
            }
            it = it->isEmpty() ? folderProblems.erase(it) : std::next(it);
        }
        for (const QString &id : polling) {
            if (!folderProblems.value(id).contains(QStringLiteral("polling"))) {
                folderProblems[id].insert(QStringLiteral("polling"),
                                          QVariantMap{{QStringLiteral("folderId"), id},
                                                      {QStringLiteral("label"), folderLabel(id)},
                                                      {QStringLiteral("code"), QStringLiteral("polling")},
                                                      {QStringLiteral("message"), i18n("Too many subfolders to watch; checked every minute")}});
                changedAny = true;
            }
        }
        if (changedAny) {
            Q_EMIT q->folderProblemsChanged();
        }
    }

    void updateOrphans()
    {
        InstanceRegistry *reg = InstanceRegistry::shared();
        const QStringList tokens = reg->orphanTokens();
        QVariantList login;
        const auto units = reg->orphanLoginUnits();
        for (const OrphanLoginUnit &u : units) {
            login.append(QVariantMap{{QStringLiteral("token"), u.token},
                                     {QStringLiteral("unitName"), u.unitName},
                                     {QStringLiteral("description"), u.description},
                                     {QStringLiteral("itemName"), u.itemName}});
        }
        const bool a = assign(orphanTokens, tokens);
        const bool b = assign(orphanLogin, login);
        if (a || b) {
            Q_EMIT q->orphansChanged();
        }
    }

    void updateKRunner()
    {
        const bool serve = ready && krunnerEnabled && !pendingRemoval;
        KRunnerService *k = KRunnerService::shared();
        if (serve != krunnerServed) {
            krunnerServed = serve;
            if (serve) {
                k->addInstance(q);
            } else {
                k->removeInstance(q);
            }
        }
        if (assign(krunnerActive, serve && k->registered())) {
            Q_EMIT q->krunnerActiveChanged();
        }
    }

    // ---- login ----
    QList<LoginRequest> loginRequests() const
    {
        QList<LoginRequest> list;
        const QStringList keys = store->overrideKeys();
        for (const QString &key : keys) {
            const QJsonObject login = store->overrideObject(key).value(QStringLiteral("runAtLogin")).toObject();
            if (!login.value(QStringLiteral("enabled")).toBool()) {
                continue;
            }
            LoginRequest r;
            r.key = key;
            r.options.enabled = true;
            r.options.delaySec = login.value(QStringLiteral("delaySec")).toInt(0);
            r.options.restart = login.value(QStringLiteral("restart")).toString(QStringLiteral("no"));
            r.options.restartSec = login.value(QStringLiteral("restartSec")).toInt(5);
            list.append(r);
        }
        return list;
    }

    /// The login items or what their units are made of (settings, chain steps) changed. Units are
    /// only rewritten when their contents differ. Before the first scan nothing more is needed: the
    /// sync that follows it reads the current settings.
    void syncLogin()
    {
        const QList<LoginRequest> requests = loginRequests();
        login->setRequests(requests);
        if (!requests.isEmpty() && scanSettled) {
            login->scheduleSync();
        }
        QStringList keys;
        for (const LoginRequest &r : requests) {
            keys.append(r.key);
        }
        if (assign(loginRequestKeys, keys)) {
            Q_EMIT InstanceRegistry::shared()->loginRequestsChanged(token); // "also starts from another widget"
        }
    }

    void updateLoginStates()
    {
        const QVariantMap states = login->states();
        QSet<QString> now;
        for (auto it = states.cbegin(); it != states.cend(); ++it) {
            now.insert(it.key());
            model->setLoginState(it.key(), it.value().toMap().value(QStringLiteral("state")).toString());
        }
        for (const QString &key : std::as_const(loginKeys)) {
            if (!now.contains(key)) {
                model->setLoginState(key, QString());
            }
        }
        loginKeys = now;
    }

    // ---- safety helpers ----
    /// The Exec argv of a Desktop item, needed before a check or an approval: its root argv is the
    /// Exec program.
    static void fillDesktopArgv(LaunchInput &in)
    {
        if (in.desktopArgv.isEmpty()) {
            DesktopEntry::expandExec(in, nullptr);
        }
    }
    /// The action a launcher starts with ("Default action" of the item editor). A travelling field
    /// like the name: the local override wins, then the folder's sidecar entry. An action the
    /// launcher no longer has counts as none (the main entry runs).
    QString defaultDesktopAction(const ItemInfo &info) const
    {
        const QJsonObject o = store->overrideObject(info.key);
        QString action;
        if (o.contains(QStringLiteral("desktopAction"))) {
            action = o.value(QStringLiteral("desktopAction")).toString();
        } else if (!o.value(QStringLiteral("ignoreSidecar")).toBool()) {
            action = store->sidecarEntry(info.key).value(QStringLiteral("desktopAction")).toString();
        }
        return info.hints.desktopActions.contains(action) ? action : QString();
    }
    /// The file a root approval pins: argv[itemArgIndex] of the root plan, else the canonical path.
    QString approvalPath(LaunchInput in) const
    {
        fillDesktopArgv(in);
        in.settings.runAsRoot = true;
        const LaunchPlan dry = CommandBuilder::build(in, q->buildContext(UnitNames::newRunId()));
        if (dry.elevated && !dry.elevated->items.isEmpty()) {
            const RootItemSpec &spec = dry.elevated->items.first();
            if (spec.itemArgIndex >= 0 && spec.itemArgIndex < spec.argv.size()) {
                return spec.argv.at(spec.itemArgIndex);
            }
        }
        return in.item.canonicalPath;
    }

    SafetyInput safetyInput(const LaunchInput &input, const LaunchPlan &dry) const
    {
        SafetyInput in;
        in.item = input.item;
        in.settings = input.settings;
        in.argv = dry.displayArgv;
        in.pin = input.pin;
        in.tools = tools();
        if (dry.elevated && !dry.elevated->items.isEmpty()) {
            in.argv = dry.elevated->items.first().argv;
            in.itemArgIndex = dry.elevated->items.first().itemArgIndex;
            in.display = dry.elevated->items.first().display;
        } else {
            qsizetype idx = in.argv.indexOf(in.item.canonicalPath);
            in.itemArgIndex = idx < 0 ? 0 : int(idx);
        }
        if (trust) {
            in.knownSigner = trust->appImageSigner(input.item.key);
        }
        in.desktopAction = input.desktopAction;
        if (signatures) {
            in.signature = signatures->signature(input.item.key);
        }
        in.folderRoot = folderPath(input.item.folderId);
        // The original of an adopted copy and its stat at adopt time (S40)
        const QJsonObject adopted = store->overrideObject(input.item.key).value(QStringLiteral("adopted")).toObject();
        const ItemInfo *orig = model->info(input.item.key);
        const QString original = orig ? (orig->canonicalPath.isEmpty() ? orig->path : orig->canonicalPath) : QString();
        if (!adopted.isEmpty() && input.settings.runAsRoot && !original.isEmpty() && original != input.item.canonicalPath) {
            SafetyInput::Adopted a;
            a.original = original;
            a.srcSize = adopted.value(QStringLiteral("srcSize")).toString().toLongLong();
            a.srcMtimeNs = adopted.value(QStringLiteral("srcMtimeNs")).toString().toLongLong();
            in.adopted = a;
        }
        return in;
    }

    void wireConfigWrites();
    void forwardWrite(const QString &key, const QVariant &value);
    void wire();
    void initPipeline();
};

// ---------------------------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------------------------

// The two write signals are connected before loadConfig (step 5 of componentComplete), because
// loadConfig itself requests writes (migration write-back, corrupt-entry reset, schemaVersion last).
// Requests made before ready are kept in order and re-emitted at step 9; later ones are re-emitted
// at once.
void LaunchboxInstance::Private::wireConfigWrites()
{
    LaunchboxInstance *self = q;
    ItemStore *st = store.get();
    QObject::connect(st, &ItemStore::configWriteRequested, self, [this](const QString &key, const QString &json) {
        forwardWrite(key, json);
    });
    QObject::connect(st, &ItemStore::schemaVersionWriteRequested, self, [this](int v) {
        forwardWrite(QStringLiteral("schemaVersion"), v);
    });
}

void LaunchboxInstance::Private::forwardWrite(const QString &key, const QVariant &value)
{
    if (!ready) {
        earlyWrites.append({key, value});
        return;
    }
    Q_EMIT q->configWriteRequested(key, value);
}

void LaunchboxInstance::Private::wire()
{
    LaunchboxInstance *self = q;
    ItemStore *st = store.get();
    QObject::connect(st, &ItemStore::itemsForgotten, self, [this](const QStringList &keys) {
        for (const QString &key : keys) {
            history->clear(key);
        }
        if (launcher) {
            launcher->forgetLastArgs(keys);
        }
    });
    QObject::connect(st, &ItemStore::foldersChanged, self, [this]() {
        dropStaleProblems();
        scanner->setFolders(store->folderDefs());
        model->foldersChanged();
        updateEmptyReason();
    });
    QObject::connect(st, &ItemStore::extraFilesChanged, self, [this]() {
        dropStaleProblems();
        scanner->setExtraFiles(store->extraFiles());
        updateEmptyReason();
    });
    QObject::connect(st, &ItemStore::kindConfigChanged, self, [this]() {
        scanner->setKindConfig(store->kindConfig());
        syncLogin(); // the interpreter of an extension (Settings::extensionRow)
    });
    QObject::connect(st, &ItemStore::overridesChanged, self, [this](const QStringList &keys) {
        model->overridesChanged(keys);
        syncLogin();
        updateShortcutEntries();
        updateMissingOverrides();
    });
    auto effective = [this]() {
        model->invalidateEffective();
        login->scheduleSync();
    };
    QObject::connect(st, &ItemStore::runDefaultsChanged, self, effective);
    QObject::connect(st, &ItemStore::presetsChanged, self, effective);
    QObject::connect(st, &ItemStore::groupsChanged, self, [this]() {
        model->groupsChanged();
    });
    QObject::connect(st, &ItemStore::chainsChanged, self, [this]() {
        model->setChains(store->chainDefs());
        syncLogin();
        updateShortcutEntries(); // the chain's name
        updateEmptyReason();
        updateMissingOverrides();
    });
    QObject::connect(st, &ItemStore::manualOrderChanged, self, [this]() {
        items->refresh();
    });
    QObject::connect(st, &ItemStore::shortcutEntriesChanged, self, [this]() {
        updateShortcutEntries();
    });
    QObject::connect(st, &ItemStore::availableChanged, self, &LaunchboxInstance::availableChanged);
    QObject::connect(st, &ItemStore::errorTextChanged, self, &LaunchboxInstance::errorTextChanged);

    FolderScanner *sc = scanner.get();
    QObject::connect(sc, &FolderScanner::itemsChanged, self, [this]() {
        scannedCache = scanner->items();
        model->setScanned(scannedCache);
        store->setScannedItems(&scannedCache);
        // Statistics loaded before the first scan found no rows to land on; new rows get theirs here
        // (setStats ignores unchanged values).
        for (const QString &key : model->keys()) {
            model->setStats(key, history->statsFor(key));
        }
        login->scheduleSync();
        if (signatures) {
            signatures->setItems(scannedCache); // AppImages are queued
        }
        updateEmptyReason();
        updateMissingOverrides();
        updateShortcutEntries();
        settleScan();
    });
    QObject::connect(sc, &FolderScanner::scanningChanged, self, [this]() {
        Q_EMIT q->scanningChanged();
        updateEmptyReason();
        updatePolling();
        settleScan();
    });
    QObject::connect(sc, &FolderScanner::folderError, self, [this](const QString &id, const QString &message) {
        onFolderError(id, message);
    });
    QObject::connect(sc, &FolderScanner::folderScanned, self, [this](const QString &id) {
        onFolderScanned(id);
    });
    // Every finished scan re-reads that folder's sidecar, so a .launchbox.json written by another
    // widget or by hand (excluded from the items, so no itemsChanged) is seen too.
    QObject::connect(sc, &FolderScanner::scanFinished, self, [this](const QString &id) {
        store->rereadSidecar(id);
    });

    QObject::connect(fileOps.get(), &FileOps::finished, self, [this](const QString &op, const QStringList &paths, bool ok, const QString &error) {
        onFileOpFinished(op, paths, ok, error);
    });

    ToolProbe *probe = ToolProbe::shared();
    QObject::connect(probe, &ToolProbe::changed, self, [this]() {
        model->invalidateEffective();
        login->scheduleSync();
        if (signatures) {
            signatures->setTools(tools());
        }
    });
    QObject::connect(probe, &ToolProbe::flatpakAppsChanged, self, [this]() {
        model->refresh();
    });
    QObject::connect(IconProvider::shared(), &IconProvider::extracted, self, [this](const QString &itemKey, const QString &cacheKey) {
        if (!model->contains(itemKey)) {
            return;
        }
        model->applyExtracted(itemKey);
        const ExtractedMeta *meta = IconProvider::shared()->cached(cacheKey);
        if (meta && meta->terminal.has_value()) {
            login->scheduleSync(); // the embedded Terminal= hint can change the default mode
        }
    });

    QObject::connect(runs.get(), &RunTracker::itemsRunStateChanged, self, [this](const QStringList &keys) {
        QStringList all = keys;
        if (all.isEmpty()) { // "everything changed" (re-attach after a restart): every row and every run
            all = model->keys();
            const RunModel *rm = runs->model();
            for (int i = 0; i < rm->rowCount(); ++i) {
                const QString key = rm->data(rm->index(i), RunModel::ItemKeyRole).toString();
                if (!key.isEmpty() && !all.contains(key)) {
                    all.append(key);
                }
            }
        }
        for (const QString &key : std::as_const(all)) {
            const RunSummary s = runs->summary(key);
            model->setRunning(key, s.active, s.state);
        }
    });
    QObject::connect(runs.get(), &RunTracker::availableChanged, self, &LaunchboxInstance::errorTextChanged);
    QObject::connect(history.get(), &HistoryStore::statsChanged, self, [this](const QStringList &keys) {
        const QStringList all = keys.isEmpty() ? model->keys() : keys;
        for (const QString &key : all) {
            model->setStats(key, history->statsFor(key));
        }
    });
    if (safety) {
        QObject::connect(safety.get(), &SafetyChecker::reportReady, self, [this](const QString &key) {
            const auto report = safety->report(key);
            model->setFindings(key, QStringLiteral("safety"), report ? report->findings : QList<Finding>());
        });
    }
    if (signatures) {
        QObject::connect(signatures.get(), &SignatureChecker::stateChanged, self, [this](const QString &key) {
            model->setSignatureState(key, signatures->state(key));
            model->setFindings(key, QStringLiteral("signature"), signatures->findings(key));
        });
    }

    Notifier *n = notifier.get();
    // "Run Again" of a notification is a requestLaunch caller: it goes through LaunchFlow like any
    // other launch and is dropped while pendingRemoval.
    QObject::connect(n, &Notifier::runAgainRequested, self, [this](const QString &key, const QStringList &args, const QString &desktopAction) {
        // the same entry of a launcher as that run: its action, or "" for the main entry
        QVariantMap options{{QStringLiteral("source"), QStringLiteral("notification")}, {QStringLiteral("desktopAction"), desktopAction}};
        if (!args.isEmpty()) {
            options.insert(QStringLiteral("args"), args);
        }
        q->requestLaunch(key, options);
    });
    QObject::connect(n, &Notifier::stopRequested, self, [this](const QString &runId) {
        runs->stop(runId);
    });
    QObject::connect(n, &Notifier::showLogRequested, self, [this](const QString &runId) {
        const auto rec = runs->record(runId);
        Q_EMIT q->showLogRequested(rec ? rec->itemKey : QString(), runId);
    });
    QObject::connect(n, &Notifier::showRunsRequested, self, &LaunchboxInstance::showRunsRequested);
    QObject::connect(n, &Notifier::showHistoryRequested, self, &LaunchboxInstance::showHistoryRequested);
    QObject::connect(n, &Notifier::reopenRequested, self, [this](const QString &requestId) {
        if (launcher) {
            launcher->reopen(requestId);
        }
    });

    if (trust) {
        QObject::connect(trust.get(), &TrustStore::changed, self, [this](const QString &) {
            Q_EMIT q->trustChanged();
            if (safety) {
                safety->refresh();
            }
        });
    }
    QObject::connect(login.get(), &LoginManager::statesChanged, self, [this]() {
        updateLoginStates();
    });
    QObject::connect(InstanceRegistry::shared(), &InstanceRegistry::orphansChanged, self, [this]() {
        updateOrphans();
    });
    QObject::connect(KRunnerService::shared(), &KRunnerService::registeredChanged, self, [this]() {
        updateKRunner();
    });
    QObject::connect(items.get(), &ItemFilterModel::tabIdChanged, self, [this]() {
        // items fell back to "all" → the instance follows (and so ui.json)
        if (scanSettled && showTabs && items->tabId() != currentTab) {
            currentTab = items->tabId();
            Q_EMIT q->currentTabChanged();
            scheduleUiWrite();
        }
    });
}

/// Step 6 of componentComplete: every setPaths / setToken of the launch pipeline.
void LaunchboxInstance::Private::initPipeline()
{
    InstanceRegistry *reg = InstanceRegistry::shared();
    SystemdClient *systemd = reg->systemd();

    static bool xhostClientSet = false; // once per process
    if (!xhostClientSet && systemd) {
        xhostClientSet = true;
        XhostGuard::shared()->setSystemdClient(systemd);
    }

    // LogStore and HistoryStore before RunTracker, so its re-attach can write
    logs->setPaths(paths);
    LogStore::Limits limits;
    limits.maxRunBytes = qint64(logRunCapMiB) * 1024 * 1024;
    limits.keepRuns = logKeepRuns;
    limits.totalBytes = qint64(logTotalCapMiB) * 1024 * 1024;
    logs->setLimits(limits);
    logs->setToken(token);
    history->setPaths(paths);
    history->setMaxRecords(historyMaxRecords);
    history->setEnabled(historyEnabled);
    history->setStoreArgs(historyStoreArgs);
    history->setToken(token);
    notifier->setLogStore(logs.get());
    RunTracker *rt = runs.get();
    notifier->setOutcomeTexts([rt](const QString &o, int c, int s, const QString &dt) {
        return rt->outcomeText(o, c, s, dt);
    });
    notifier->setViewingRunId(viewingRunId);

    ItemModel *m = model.get();
    runs->setPaths(paths);
    runs->setXhostGuard(XhostGuard::shared());
    runs->setFinishedRunsKept(finishedRunsKept);
    runs->setKeyForItemId([m](const QString &itemId) {
        return m->keyForItemId(itemId);
    });
    runs->setToken(token); // re-attaches to this token's running units

    signatures->setPaths(paths);
    signatures->setTools(tools());
    signatures->setEnabled(appImageSignatureCheck);

    LaunchboxInstance *self = q;
    launcher->setNotifier(notifier.get());
    launcher->setPaths(paths);
    launcher->setRememberPromptedArgs(rememberPromptedArgs);
    launcher->setToken(token);
    launcher->setBatchRunner(batches.get());
    launcher->setSignatureChecker(signatures.get());
    auto lookup = [m](const QString &key) -> std::optional<ItemInfo> {
        const ItemInfo *info = m->info(key);
        return info ? std::optional<ItemInfo>(*info) : std::nullopt;
    };
    launcher->setItemLookup(lookup);
    launcher->setInputBuilder([self](const QString &key, const QJsonObject &adhoc, QString *errorCode) {
        return self->buildInput(key, adhoc, errorCode);
    });
    batches->setItemLookup(lookup);
    batches->setFileOps(fileOps.get());
    batches->setToken(token);
}

// ---------------------------------------------------------------------------------------------
// LaunchboxInstance
// ---------------------------------------------------------------------------------------------

LaunchboxInstance::LaunchboxInstance(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->uiTimer.setSingleShot(true);
    connect(&d->uiTimer, &QTimer::timeout, this, [this]() {
        d->writeUiState();
    });
    // The units exist from the start (CONSTANT properties); no I/O here
    d->own(d->store, new ItemStore(), "store");
    d->own(d->trust, new TrustStore(), "trust"); // its file comes at step 4 of componentComplete (setFile)
    d->own(d->scanner, new FolderScanner(), "scanner");
    d->own(d->fileOps, new FileOps(), "fileOps");
    d->own(d->model, new ItemModel(d->store.get()), "model");
    d->own(d->items, new ItemFilterModel(d->model.get(), d->store.get()), "items");
    d->own(d->login, new LoginManager(), "login");
    d->own(d->logs, new LogStore(), "logs");
    d->own(d->history, new HistoryStore(), "history");
    d->own(d->notifier, new Notifier(), "notifier");
    d->own(d->runs, new RunTracker(InstanceRegistry::shared()->systemd(), d->logs.get(), d->history.get(), d->notifier.get()), "runs");
    d->own(d->safety, new SafetyChecker(d->trust.get()), "safety");
    d->own(d->signatures, new SignatureChecker(d->trust.get()), "signatures");
    d->own(d->launcher, new Launcher(d->runs.get(), d->store.get(), d->trust.get(), d->safety.get(), XhostGuard::shared(), d->fileOps.get()), "launcher");
    d->own(d->batches, new BatchRunner(d->launcher.get(), d->runs.get(), d->store.get(), d->notifier.get()), "batches");
    QQmlEngine::setObjectOwnership(ToolProbe::shared(), QQmlEngine::CppOwnership);
}

LaunchboxInstance::~LaunchboxInstance()
{
    d->writeUiState();
    if (d->krunnerServed) {
        KRunnerService::shared()->removeInstance(this);
    }
    if (d->claimed) {
        InstanceRegistry::shared()->release(this, d->pendingRemoval); // a pending removal becomes final
    }
    for (const auto &s : std::as_const(d->adoptSessions)) {
        delete s.data(); // never blocks
    }
    // No unit may call back into the half-destroyed instance; then reverse dependency order.
    QObject *units[] = {d->store.get(), d->trust.get(), d->scanner.get(), d->fileOps.get(), d->model.get(), d->items.get(), d->login.get(),
                        d->logs.get(), d->history.get(), d->notifier.get(), d->runs.get(), d->safety.get(), d->signatures.get(),
                        d->launcher.get(), d->batches.get()};
    for (QObject *unit : units) {
        if (unit) {
            QObject::disconnect(unit, nullptr, this, nullptr);
        }
    }
    QObject::disconnect(ToolProbe::shared(), nullptr, this, nullptr);
    QObject::disconnect(IconProvider::shared(), nullptr, this, nullptr);
    QObject::disconnect(InstanceRegistry::shared(), nullptr, this, nullptr);
    QObject::disconnect(KRunnerService::shared(), nullptr, this, nullptr);
    d->batches.reset();
    d->launcher.reset();
    d->signatures.reset();
    d->safety.reset();
    d->runs.reset();
    d->notifier.reset();
    d->history.reset();
    d->logs.reset();
    d->login.reset();
    d->items.reset();
    d->model.reset();
    d->fileOps.reset();
    d->scanner.reset();
    d->trust.reset();
    d->store.reset();
}

void LaunchboxInstance::classBegin()
{
}

void LaunchboxInstance::componentComplete()
{
    if (d->completed) {
        return;
    }
    d->completed = true;
    // 1–2: token
    static const QRegularExpression tokenRe(QStringLiteral("^[a-z0-9]{8}$"));
    QString token = tokenRe.match(d->instanceToken).hasMatch() ? d->instanceToken : UnitNames::newToken();
    if (!tokenRe.match(token).hasMatch()) { // not possible with the real UnitNames
        static const char chars[] = "abcdefghijklmnopqrstuvwxyz0123456789";
        token.clear();
        for (int i = 0; i < 8; ++i) {
            token.append(QLatin1Char(chars[QRandomGenerator::system()->bounded(36)]));
        }
    }
    const QString claimed = InstanceRegistry::shared()->claimToken(this, token, d->appletId);
    d->claimed = true;
    if (!claimed.isEmpty()) {
        token = claimed;
    } else {
        qCDebug(SLB_LOG) << "claimToken returned no token; using" << token;
    }
    d->token = token;
    const bool tokenChanged = token != d->instanceToken;
    // 3: paths and the state directory (0700)
    d->paths = Paths::fromEnvironment();
    const QString stateDir = d->paths.stateDir(token);
    QDir().mkpath(stateDir);
    const auto ownerOnly = QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner;
    QFile::setPermissions(d->paths.stateBase, ownerOnly);
    QFile::setPermissions(stateDir, ownerOnly);
    // 4: trust
    d->trust->setFile(d->paths.trustFile(token));
    d->store->setTrustStore(d->trust.get());
    d->store->setPaths(d->paths, token); // config backups
    // 5: configuration, then currentTab from ui.json
    QHash<QString, QString> entries = d->cfg;
    d->wireConfigWrites();
    d->store->loadConfig(entries, d->cfgSchemaVersion);
    d->loadUiState();
    // 6: launch pipeline
    d->initPipeline();
    d->wire();
    d->model->setAutoTabs(d->autoTabs);
    d->model->setChains(d->store->chainDefs());
    d->items->setSortMode(d->sortMode);
    d->items->setPinnedFirst(d->pinnedFirst);
    d->items->setShowHidden(d->showHiddenItems);
    d->applyTab();
    // 7: login units
    LaunchboxInstance *self = this;
    d->login->setContext(token, d->paths, InstanceRegistry::shared()->systemd(), [self](const QString &key) {
        return self->loginSource(key);
    });
    d->syncLogin();
    // 8: scanner inputs (this starts the scans)
    d->scanner->setKindConfig(d->store->kindConfig());
    d->scanner->setExtraFiles(d->store->extraFiles());
    d->scanner->setFolders(d->store->folderDefs());
    d->updateEmptyReason();
    d->updateMissingOverrides();
    d->updateShortcutEntries();
    d->updateOrphans();
    d->settleScan();
    // 9: ready
    d->ready = true;
    if (tokenChanged) {
        d->instanceToken = token;
        Q_EMIT instanceTokenChanged();
        Q_EMIT configWriteRequested(QStringLiteral("instanceToken"), token);
    }
    const auto early = std::exchange(d->earlyWrites, {});
    for (const auto &[key, value] : early) { // loadConfig's requests, schemaVersion still last
        Q_EMIT configWriteRequested(key, value);
    }
    Q_EMIT readyChanged();
    Q_EMIT availableChanged();
    Q_EMIT errorTextChanged();
    Q_EMIT currentTabChanged();
    d->updateKRunner();
    // ModuleInfo::instanceFor(…) returns only ready instances, and the registry's own
    // instancesChanged came at claimToken (before ready). Announce the change once more so a config
    // page opened during startup (it re-evaluates on instancesChanged) finds this instance.
    Q_EMIT InstanceRegistry::shared()->instancesChanged();
}

bool LaunchboxInstance::available() const
{
    return d->ready && d->store->available();
}

QString LaunchboxInstance::errorText() const
{
    if (!d->store->errorText().isEmpty()) {
        return d->store->errorText();
    }
    if (d->ready && !d->runs->available()) {
        return d->runs->errorText();
    }
    return {};
}

bool LaunchboxInstance::ready() const
{
    return d->ready;
}

int LaunchboxInstance::appletId() const
{
    return d->appletId;
}

void LaunchboxInstance::setAppletId(int appletId)
{
    if (d->ready) {
        return; // ignored after ready
    }
    if (assign(d->appletId, appletId)) {
        Q_EMIT appletIdChanged();
    }
}

QString LaunchboxInstance::instanceToken() const
{
    return d->ready ? d->token : d->instanceToken;
}

void LaunchboxInstance::setInstanceToken(const QString &instanceToken)
{
    if (d->ready) {
        if (instanceToken != d->token) {
            qCWarning(SLB_LOG) << "instanceToken changed after start; ignored until the next start";
        }
        return; // the echo of our own write is equal: a no-op
    }
    if (assign(d->instanceToken, instanceToken)) {
        Q_EMIT instanceTokenChanged();
    }
}

QString LaunchboxInstance::title() const
{
    return d->title;
}

void LaunchboxInstance::setTitle(const QString &title)
{
    if (assign(d->title, title)) {
        Q_EMIT titleChanged();
    }
}

bool LaunchboxInstance::pendingRemoval() const
{
    return d->pendingRemoval;
}

void LaunchboxInstance::setPendingRemoval(bool pendingRemoval)
{
    if (assign(d->pendingRemoval, pendingRemoval)) {
        Q_EMIT pendingRemovalChanged();
        d->updateKRunner();
    }
}

int LaunchboxInstance::cfgSchemaVersion() const
{
    return d->cfgSchemaVersion;
}

void LaunchboxInstance::setCfgSchemaVersion(int cfgSchemaVersion)
{
    if (assign(d->cfgSchemaVersion, cfgSchemaVersion)) {
        Q_EMIT cfgSchemaVersionChanged();
    }
}

// The cfg* inputs: stored before ready, forwarded to ItemStore::setConfig afterwards (equal strings are no-ops there).
#define SLB_CFG_INPUT(Getter, Setter, Key)                                                                                                                     \
    QString LaunchboxInstance::Getter() const                                                                                                                  \
    {                                                                                                                                                          \
        return d->cfg.value(QStringLiteral(Key));                                                                                                              \
    }                                                                                                                                                          \
    void LaunchboxInstance::Setter(const QString &value)                                                                                                       \
    {                                                                                                                                                          \
        if (d->cfg.contains(QStringLiteral(Key)) && d->cfg.value(QStringLiteral(Key)) == value) {                                                             \
            return;                                                                                                                                            \
        }                                                                                                                                                      \
        d->cfg.insert(QStringLiteral(Key), value);                                                                                                             \
        Q_EMIT Getter##Changed();                                                                                                                              \
        if (d->ready) {                                                                                                                                        \
            d->store->setConfig(QStringLiteral(Key), value);                                                                                                   \
        }                                                                                                                                                      \
    }

SLB_CFG_INPUT(cfgFolders, setCfgFolders, "folders")
SLB_CFG_INPUT(cfgExtraFiles, setCfgExtraFiles, "extraFiles")
SLB_CFG_INPUT(cfgFileKinds, setCfgFileKinds, "fileKinds")
SLB_CFG_INPUT(cfgRunDefaults, setCfgRunDefaults, "runDefaults")
SLB_CFG_INPUT(cfgPresets, setCfgPresets, "presets")
SLB_CFG_INPUT(cfgItemOverrides, setCfgItemOverrides, "itemOverrides")
SLB_CFG_INPUT(cfgGroups, setCfgGroups, "groups")
SLB_CFG_INPUT(cfgChains, setCfgChains, "chains")
SLB_CFG_INPUT(cfgManualOrder, setCfgManualOrder, "manualOrder")
#undef SLB_CFG_INPUT

QString LaunchboxInstance::autoTabs() const
{
    return d->autoTabs;
}

void LaunchboxInstance::setAutoTabs(const QString &autoTabs)
{
    if (assign(d->autoTabs, autoTabs)) {
        Q_EMIT autoTabsChanged();
        if (d->ready) {
            d->model->setAutoTabs(autoTabs);
        }
    }
}

QString LaunchboxInstance::sortMode() const
{
    return d->sortMode;
}

void LaunchboxInstance::setSortMode(const QString &sortMode)
{
    if (assign(d->sortMode, sortMode)) {
        Q_EMIT sortModeChanged();
        if (d->ready) {
            d->items->setSortMode(sortMode);
        }
    }
}

bool LaunchboxInstance::pinnedFirst() const
{
    return d->pinnedFirst;
}

void LaunchboxInstance::setPinnedFirst(bool pinnedFirst)
{
    if (assign(d->pinnedFirst, pinnedFirst)) {
        Q_EMIT pinnedFirstChanged();
        if (d->ready) {
            d->items->setPinnedFirst(pinnedFirst);
        }
    }
}

bool LaunchboxInstance::showHiddenItems() const
{
    return d->showHiddenItems;
}

void LaunchboxInstance::setShowHiddenItems(bool showHiddenItems)
{
    if (assign(d->showHiddenItems, showHiddenItems)) {
        Q_EMIT showHiddenItemsChanged();
        if (d->ready) {
            d->items->setShowHidden(showHiddenItems);
        }
    }
}

bool LaunchboxInstance::showTabs() const
{
    return d->showTabs;
}

void LaunchboxInstance::setShowTabs(bool showTabs)
{
    if (assign(d->showTabs, showTabs)) {
        Q_EMIT showTabsChanged();
        if (d->ready) {
            d->applyTab();
        }
    }
}

QString LaunchboxInstance::currentTab() const
{
    return d->currentTab;
}

void LaunchboxInstance::setCurrentTab(const QString &currentTab)
{
    const QString tab = currentTab.isEmpty() ? kAllTab : currentTab;
    if (assign(d->currentTab, tab)) {
        Q_EMIT currentTabChanged();
        if (d->ready) {
            d->applyTab();
            d->scheduleUiWrite(); // ui.json, never the widget config
        }
    }
}

bool LaunchboxInstance::krunnerEnabled() const
{
    return d->krunnerEnabled;
}

void LaunchboxInstance::setKrunnerEnabled(bool krunnerEnabled)
{
    if (assign(d->krunnerEnabled, krunnerEnabled)) {
        Q_EMIT krunnerEnabledChanged();
        d->updateKRunner();
    }
}

int LaunchboxInstance::logRunCapMiB() const
{
    return d->logRunCapMiB;
}

void LaunchboxInstance::setLogRunCapMiB(int v)
{
    if (assign(d->logRunCapMiB, v)) {
        Q_EMIT logRunCapMiBChanged();
        if (d->ready) {
            LogStore::Limits l;
            l.maxRunBytes = qint64(d->logRunCapMiB) * 1024 * 1024;
            l.keepRuns = d->logKeepRuns;
            l.totalBytes = qint64(d->logTotalCapMiB) * 1024 * 1024;
            d->logs->setLimits(l);
        }
    }
}

int LaunchboxInstance::logKeepRuns() const
{
    return d->logKeepRuns;
}

void LaunchboxInstance::setLogKeepRuns(int v)
{
    if (assign(d->logKeepRuns, v)) {
        Q_EMIT logKeepRunsChanged();
        if (d->ready) {
            LogStore::Limits l;
            l.maxRunBytes = qint64(d->logRunCapMiB) * 1024 * 1024;
            l.keepRuns = d->logKeepRuns;
            l.totalBytes = qint64(d->logTotalCapMiB) * 1024 * 1024;
            d->logs->setLimits(l);
        }
    }
}

int LaunchboxInstance::logTotalCapMiB() const
{
    return d->logTotalCapMiB;
}

void LaunchboxInstance::setLogTotalCapMiB(int v)
{
    if (assign(d->logTotalCapMiB, v)) {
        Q_EMIT logTotalCapMiBChanged();
        if (d->ready) {
            LogStore::Limits l;
            l.maxRunBytes = qint64(d->logRunCapMiB) * 1024 * 1024;
            l.keepRuns = d->logKeepRuns;
            l.totalBytes = qint64(d->logTotalCapMiB) * 1024 * 1024;
            d->logs->setLimits(l);
        }
    }
}

bool LaunchboxInstance::historyEnabled() const
{
    return d->historyEnabled;
}

void LaunchboxInstance::setHistoryEnabled(bool v)
{
    if (assign(d->historyEnabled, v)) {
        Q_EMIT historyEnabledChanged();
        if (d->ready) {
            d->history->setEnabled(v);
        }
    }
}

bool LaunchboxInstance::historyStoreArgs() const
{
    return d->historyStoreArgs;
}

void LaunchboxInstance::setHistoryStoreArgs(bool v)
{
    if (assign(d->historyStoreArgs, v)) {
        Q_EMIT historyStoreArgsChanged();
        if (d->ready) {
            d->history->setStoreArgs(v);
        }
    }
}

int LaunchboxInstance::historyMaxRecords() const
{
    return d->historyMaxRecords;
}

void LaunchboxInstance::setHistoryMaxRecords(int v)
{
    if (assign(d->historyMaxRecords, v)) {
        Q_EMIT historyMaxRecordsChanged();
        if (d->ready) {
            d->history->setMaxRecords(v);
        }
    }
}

bool LaunchboxInstance::rememberPromptedArgs() const
{
    return d->rememberPromptedArgs;
}

void LaunchboxInstance::setRememberPromptedArgs(bool v)
{
    if (assign(d->rememberPromptedArgs, v)) {
        Q_EMIT rememberPromptedArgsChanged();
        if (d->ready && d->launcher) {
            d->launcher->setRememberPromptedArgs(v);
        }
    }
}

int LaunchboxInstance::finishedRunsKept() const
{
    return d->finishedRunsKept;
}

void LaunchboxInstance::setFinishedRunsKept(int v)
{
    if (assign(d->finishedRunsKept, v)) {
        Q_EMIT finishedRunsKeptChanged();
        if (d->ready) {
            d->runs->setFinishedRunsKept(v);
        }
    }
}

bool LaunchboxInstance::appImageSignatureCheck() const
{
    return d->appImageSignatureCheck;
}

bool LaunchboxInstance::allowPasswordlessSudo() const
{
    return d->allowPasswordlessSudo;
}

void LaunchboxInstance::setAllowPasswordlessSudo(bool v)
{
    if (assign(d->allowPasswordlessSudo, v)) {
        d->launcher->setSudoNoPasswdAllowed(v);
        d->model->setSudoNoPasswdAllowed(v);
        if (v) {
            ToolProbe::shared()->probeSudoNoPasswd(); // check the NOPASSWD rule (sudo -n -l, runs nothing)
        }
        Q_EMIT allowPasswordlessSudoChanged();
    }
}

void LaunchboxInstance::setAppImageSignatureCheck(bool v)
{
    if (assign(d->appImageSignatureCheck, v)) {
        Q_EMIT appImageSignatureCheckChanged();
        if (d->ready && d->signatures) {
            d->signatures->setEnabled(v);
        }
    }
}

QString LaunchboxInstance::viewingRunId() const
{
    return d->viewingRunId;
}

void LaunchboxInstance::setViewingRunId(const QString &viewingRunId)
{
    if (assign(d->viewingRunId, viewingRunId)) {
        Q_EMIT viewingRunIdChanged();
        d->notifier->setViewingRunId(viewingRunId); // no I/O
    }
}

ItemStore *LaunchboxInstance::store() const
{
    return d->store.get();
}

ItemModel *LaunchboxInstance::model() const
{
    return d->model.get();
}

ItemFilterModel *LaunchboxInstance::items() const
{
    return d->items.get();
}

ToolProbe *LaunchboxInstance::tools() const
{
    return ToolProbe::shared();
}

LoginManager *LaunchboxInstance::login() const
{
    return d->login.get();
}

RunTracker *LaunchboxInstance::runs() const
{
    return d->runs.get();
}

Launcher *LaunchboxInstance::launcher() const
{
    return d->launcher.get();
}

BatchRunner *LaunchboxInstance::batches() const
{
    return d->batches.get();
}

HistoryStore *LaunchboxInstance::history() const
{
    return d->history.get();
}

LogStore *LaunchboxInstance::logs() const
{
    return d->logs.get();
}

SafetyChecker *LaunchboxInstance::safety() const
{
    return d->safety.get();
}

Notifier *LaunchboxInstance::notifier() const
{
    return d->notifier.get();
}

SignatureChecker *LaunchboxInstance::signatures() const
{
    return d->signatures.get();
}

bool LaunchboxInstance::scanning() const
{
    return d->scanner->scanning();
}

QString LaunchboxInstance::emptyReason() const
{
    return d->emptyReason;
}

QVariantList LaunchboxInstance::folderProblems() const
{
    return d->folderProblemList();
}

QStringList LaunchboxInstance::missingOverrideKeys() const
{
    return d->missingOverrideKeys;
}

QVariantList LaunchboxInstance::shortcutEntries() const
{
    return d->shortcutEntries;
}

QStringList LaunchboxInstance::orphanTokens() const
{
    return d->orphanTokens;
}

QVariantList LaunchboxInstance::orphanLogin() const
{
    return d->orphanLogin;
}

bool LaunchboxInstance::krunnerActive() const
{
    return d->krunnerActive;
}

const Paths &LaunchboxInstance::paths() const
{
    return d->paths;
}

// ---------------------------------------------------------------------------------------------
// C++ API
// ---------------------------------------------------------------------------------------------

std::optional<LaunchInput> LaunchboxInstance::buildInput(const QString &key, const QJsonObject &adhoc, QString *errorCode, const QJsonObject *draftItemLayer) const
{
    const ItemInfo *info = d->model->info(key);
    if (!info) {
        if (errorCode) {
            *errorCode = QStringLiteral("R10");
        }
        return std::nullopt;
    }
    Settings::Layers layers = d->store->layers(key, adhoc);
    if (draftItemLayer) {
        layers.item = *draftItemLayer;
    }
    const ToolSnapshot tools = d->tools();
    layers.extension = Settings::extensionRow(*info, d->store->kindConfig(), tools);
    LaunchInput in;
    in.item = *info;
    in.settings = Settings::resolve(layers, *info, tools);
    if (in.settings.runAsRoot) {
        // A root run uses the root-owned copy; runs as the user keep the original
        const QString adopted = d->store->overrideObject(key).value(QStringLiteral("adopted")).toObject().value(QStringLiteral("path")).toString();
        if (!adopted.isEmpty()) {
            in.item.path = adopted;
            in.item.canonicalPath = adopted;
        }
    }
    if (info->kind == Kind::Desktop && !info->hints.desktopIsLink) {
        const QString path = info->canonicalPath.isEmpty() ? info->path : info->canonicalPath;
        in.desktopWorkDir = DesktopEntry::read(path).workDir; // one small local file
        if (in.settings.workingDirConfigured.isEmpty() && QDir::isAbsolutePath(in.desktopWorkDir)) {
            // Without a folder of the user's choosing a launcher runs in its own Path=, not in the
            // home folder the resolver filled in. Set here, so that the check for a missing folder
            // (E07), the safety check, the preview and a root approval all see the folder the
            // program starts in.
            in.settings.workingDir = QDir::cleanPath(in.desktopWorkDir);
        }
        in.desktopAction = d->defaultDesktopAction(*info);
        // The Exec line with the fixed arguments; an error leaves desktopArgv empty and the
        // Launcher reports E12 with the parser text
        DesktopEntry::expandExec(in, nullptr);
    }
    if (in.settings.runAsRoot && d->trust) {
        in.pin = d->trust->rootPin(key);
    }
    return in;
}

LoginSource LaunchboxInstance::loginSource(const QString &key) const
{
    LoginSource src;
    QString err;
    if (key.startsWith(QLatin1String("chain:"))) {
        const QString id = key.mid(6);
        const auto defs = d->store->chainDefs();
        for (const ChainDef &c : defs) {
            if (c.id == id) {
                src.chain = c;
                break;
            }
        }
        if (!src.chain) {
            src.error = QStringLiteral("missing");
            return src;
        }
        for (const ChainStep &step : std::as_const(src.chain->steps)) {
            std::optional<LaunchInput> in = buildInput(step.key, {}, &err);
            if (!in) {
                src.error = QStringLiteral("missing");
                return src;
            }
            if (step.hasArgs) {
                in->settings.args = step.args;
            } else if (in->settings.promptArgs && d->launcher) {
                in->extraArgs = d->launcher->lastArgs(step.key); // N15
            }
            DesktopEntry::expandExec(*in, nullptr); // a launcher takes these arguments in its Exec line
            src.steps.append(*in);
        }
        return src;
    }
    std::optional<LaunchInput> in = buildInput(key, {}, &err);
    if (!in) {
        src.error = QStringLiteral("missing");
        return src;
    }
    if (in->settings.promptArgs && d->launcher) {
        in->extraArgs = d->launcher->lastArgs(key); // N15: the last stored arguments, or nothing
        DesktopEntry::expandExec(*in, nullptr); // a launcher takes them in its Exec line
    }
    src.item = *in;
    return src;
}

BuildContext LaunchboxInstance::buildContext(const QString &runId) const
{
    if (d->launcher) {
        return d->launcher->buildContext(runId);
    }
    BuildContext ctx;
    ctx.token = d->token;
    ctx.runId = runId;
    ctx.paths = d->paths;
    ctx.tools = d->tools();
    ctx.baseEnv = QProcessEnvironment::systemEnvironment();
    ctx.nowUtc = QDateTime::currentDateTimeUtc();
    return ctx;
}

// ---------------------------------------------------------------------------------------------
// QML API
// ---------------------------------------------------------------------------------------------

void LaunchboxInstance::refresh()
{
    if (!d->ready) {
        return;
    }
    d->store->refresh();
    d->scanner->rescan();
    ToolProbe::shared()->refresh();
    d->model->refresh();
    d->login->refresh();
    refreshShortcutStates();
}

void LaunchboxInstance::requestLaunch(const QString &key, const QVariantMap &options)
{
    if (!d->model->contains(key)) {
        qCDebug(SLB_LOG) << "requestLaunch: unknown item" << key;
        return;
    }
    if (d->pendingRemoval) {
        qCDebug(SLB_LOG) << "requestLaunch while the widget is being removed: dropped" << key;
        return;
    }
    if (!isSignalConnected(QMetaMethod::fromSignal(&LaunchboxInstance::launchRequested))) {
        qCWarning(SLB_LOG) << "requestLaunch: no launch flow is connected; dropped" << key;
        return;
    }
    QVariantMap opts = options;
    opts.remove(QStringLiteral("skipConfirm")); // set only by LaunchFlow itself
    Q_EMIT launchRequested(key, opts);
}

void LaunchboxInstance::showLog(const QString &key, const QString &runId)
{
    Q_EMIT showLogRequested(key, runId);
}

void LaunchboxInstance::rescan(const QString &folderId)
{
    d->scanner->rescan(folderId);
    d->model->refresh(); // icons installed meanwhile: a rescan reports only files that changed
}

void LaunchboxInstance::openContainingFolder(const QString &key)
{
    if (const ItemInfo *info = d->model->info(key); info && !info->path.isEmpty()) {
        d->fileOps->openContainingFolder(info->path);
    }
}

void LaunchboxInstance::makeExecutable(const QStringList &keys)
{
    QStringList paths;
    for (const QString &key : keys) {
        if (const ItemInfo *info = d->model->info(key); info && !info->path.isEmpty()) {
            paths.append(info->canonicalPath.isEmpty() ? info->path : info->canonicalPath);
        }
    }
    if (!paths.isEmpty()) {
        d->executablePending += int(paths.size());
        d->fileOps->makeExecutable(paths);
    }
}

void LaunchboxInstance::addFiles(const QList<QUrl> &urls, const QString &how, const QString &folderId)
{
    if (how == QLatin1String("link")) {
        QStringList paths;
        for (const QUrl &url : urls) {
            // Non-local URLs and directories are ignored for links: a directory never becomes an
            // item, it would only take a place of the 1000 in extraFiles.
            if (url.isLocalFile() && !QFileInfo(url.toLocalFile()).isDir()) {
                paths.append(url.toLocalFile());
            }
        }
        if (!paths.isEmpty()) {
            d->store->addExtraFiles(paths);
        }
        return;
    }
    const QString folder = d->folderPath(folderId);
    if (folder.isEmpty()) {
        qCWarning(SLB_LOG) << "addFiles: unknown folder" << folderId;
        return;
    }
    if (how == QLatin1String("copy")) {
        d->fileOps->copyInto(urls, folder);
    } else if (how == QLatin1String("move")) {
        d->fileOps->moveInto(urls, folder);
    }
}

void LaunchboxInstance::openUrl(const QString &url)
{
    d->fileOps->openUrl(url);
}

void LaunchboxInstance::openFile(const QString &path)
{
    d->fileOps->openFile(path);
}

void LaunchboxInstance::copyText(const QString &text)
{
    d->fileOps->copyToClipboard(text);
}

QVariantMap LaunchboxInstance::itemInfo(const QString &key) const
{
    return d->model->get(key);
}

QVariantMap LaunchboxInstance::effectiveSettings(const QString &key, const QVariantMap &draftItemLayer) const
{
    QString err;
    const QJsonObject draft = QJsonObject::fromVariantMap(draftItemLayer);
    const auto in = buildInput(key, {}, &err, draftItemLayer.isEmpty() ? nullptr : &draft);
    return in ? Settings::toJson(in->settings).toVariantMap() : QVariantMap();
}

QVariantMap LaunchboxInstance::inheritedSettings(const QString &key) const
{
    const ItemInfo *info = d->model->info(key);
    if (!info) {
        return {};
    }
    const ToolSnapshot tools = d->tools();
    Settings::Layers layers = d->store->layers(key);
    layers.extension = Settings::extensionRow(*info, d->store->kindConfig(), tools);
    return Settings::toJson(Settings::inherited(layers, *info, tools)).toVariantMap();
}

QVariantMap LaunchboxInstance::validity(const QString &key, const QVariantMap &draftItemLayer) const
{
    QString err;
    const QJsonObject draft = QJsonObject::fromVariantMap(draftItemLayer);
    const auto in = buildInput(key, {}, &err, draftItemLayer.isEmpty() ? nullptr : &draft);
    if (!in) {
        return {};
    }
    const Validity v = Settings::validity(in->settings, in->item, d->tools());
    QVariantList disabled, problems;
    for (const DisabledOption &o : v.disabled) {
        disabled.append(QVariantMap{{QStringLiteral("field"), o.field}, {QStringLiteral("value"), o.value}, {QStringLiteral("reason"), o.reason}});
    }
    for (const Finding &f : v.problems) {
        problems.append(QVariantMap{{QStringLiteral("code"), f.code},
                                    {QStringLiteral("severity"), severityId(f.severity)},
                                    {QStringLiteral("args"), f.args},
                                    {QStringLiteral("text"), d->launcher ? d->launcher->codeText(f.code, f.args) : f.code}});
    }
    return {{QStringLiteral("disabled"), disabled}, {QStringLiteral("notes"), v.notes}, {QStringLiteral("problems"), problems}};
}

QVariantMap LaunchboxInstance::preview(const QString &key, const QVariantMap &draftItemLayer) const
{
    QString err;
    const QJsonObject draft = QJsonObject::fromVariantMap(draftItemLayer);
    const auto in = buildInput(key, {}, &err, draftItemLayer.isEmpty() ? nullptr : &draft);
    auto text = [this](const QString &code, const QStringList &args) {
        return d->launcher ? d->launcher->codeText(code, args) : code;
    };
    if (!in) {
        return {{QStringLiteral("error"), err}, {QStringLiteral("errorArgs"), QStringList{key}}, {QStringLiteral("errorText"), text(err, {key})}};
    }
    const BuildContext ctx = buildContext(QStringLiteral("0000000000000000"));
    LaunchPlan plan;
    if (in->item.kind == Kind::Chain) {
        const LoginSource src = loginSource(key); // the chain and its step inputs, nothing written
        plan = src.chain ? CommandBuilder::buildChain(*src.chain, src.steps, ctx) : LaunchPlan();
        if (!src.chain) {
            plan.error = QStringLiteral("R10");
        }
    } else {
        plan = CommandBuilder::build(*in, ctx);
    }
    const QVariantList warnings = d->launcher ? d->launcher->warningsData(plan.warnings, in->item) : QVariantList();
    QVariantList notes;
    for (const QString &code : std::as_const(in->settings.notes)) {
        notes.append(QVariantMap{{QStringLiteral("code"), code}, {QStringLiteral("text"), text(code, {})}});
    }
    return {{QStringLiteral("kind"), planKindId(plan.kind)},
            {QStringLiteral("mode"), plan.mode.isEmpty() ? in->settings.runMode : plan.mode},
            {QStringLiteral("root"), in->settings.runAsRoot},
            {QStringLiteral("method"), in->settings.runAsRoot ? (plan.elevated ? plan.elevated->method : in->settings.elevationMethod) : QString()},
            {QStringLiteral("argv"), plan.displayArgv},
            {QStringLiteral("text"), QString::fromUtf8(CommandBuilder::shellQuoteJoin(plan.displayArgv))},
            {QStringLiteral("unit"), plan.primary.name},
            {QStringLiteral("logPath"), plan.logPath},
            {QStringLiteral("warnings"), warnings},
            {QStringLiteral("error"), plan.kind == LaunchPlan::Kind::Invalid ? plan.error : QString()},
            {QStringLiteral("errorArgs"), plan.errorArgs},
            {QStringLiteral("errorText"), plan.kind == LaunchPlan::Kind::Invalid ? text(plan.error, plan.errorArgs) : QString()},
            {QStringLiteral("notes"), notes}};
}

void LaunchboxInstance::setShortcutStates(const QVariantMap &states)
{
    const QStringList keys = d->model->keys();
    for (const QString &key : keys) {
        const QVariantMap state = states.value(key).toMap();
        d->model->setShortcutConflict(key, state.value(QStringLiteral("conflictWith")).toString());
        d->model->setShortcutState(key, state.value(QStringLiteral("state")).toString());
    }
}

void LaunchboxInstance::refreshShortcutStates()
{
    Q_EMIT shortcutStatesRefreshRequested();
}

void LaunchboxInstance::removeMissingOverrides()
{
    // Only what the action names: the settings (and the places in manual orders, which nothing
    // else would ever clean). Run history, counts and remembered arguments stay: a missing item
    // may be on a drive that is not plugged in, and they are there again when it is back.
    const QStringList keys = d->missingOverrideKeys;
    d->store->removeOverrides(keys);
}

void LaunchboxInstance::checkLeftovers()
{
    InstanceRegistry::shared()->sweepNow();
}

void LaunchboxInstance::removeOrphanLogin(const QStringList &tokens)
{
    InstanceRegistry::shared()->removeOrphanLogin(tokens);
}

void LaunchboxInstance::keepOrphanLogin(const QStringList &tokens)
{
    InstanceRegistry::shared()->keepOrphanLogin(tokens);
}

void LaunchboxInstance::checkSafety(const QString &key, const QVariantMap &draftItemLayer)
{
    if (!d->safety) {
        return;
    }
    QString err;
    const QJsonObject draft = QJsonObject::fromVariantMap(draftItemLayer);
    auto in = buildInput(key, {}, &err, draftItemLayer.isEmpty() ? nullptr : &draft);
    if (!in) {
        return;
    }
    Private::fillDesktopArgv(*in);
    const LaunchPlan dry = CommandBuilder::build(*in, buildContext(UnitNames::newRunId()));
    d->safety->check(d->safetyInput(*in, dry), [](SafetyReport) {}); // result: safety.reportReady(key)
}

void LaunchboxInstance::approveRoot(const QString &key)
{
    if (!d->trust) {
        Q_EMIT rootApprovalFinished(key, false, i18n("The widget is not ready yet."));
        return;
    }
    QString err;
    const QJsonObject adhoc{{QStringLiteral("runAsRoot"), true}};
    const auto in = buildInput(key, adhoc, &err);
    if (!in) {
        Q_EMIT rootApprovalFinished(key, false, d->launcher ? d->launcher->codeText(err, {key}) : err);
        return;
    }
    auto conn = std::make_shared<QMetaObject::Connection>();
    *conn = connect(d->trust.get(), &TrustStore::rootApproved, this, [this, conn, key](const QString &k, bool ok, const QString &error) {
        if (k != key) {
            return;
        }
        QObject::disconnect(*conn);
        Q_EMIT rootApprovalFinished(key, ok, error);
    });
    d->trust->approveRoot(key, d->approvalPath(*in), Settings::rootCommandDigest(in->settings, in->item, in->desktopAction),
                          Settings::rootCommandInput(in->settings, in->item, in->desktopAction));
}

QVariantMap LaunchboxInstance::rootApproval(const QString &key) const
{
    if (!d->trust) {
        return {{QStringLiteral("state"), QStringLiteral("none")}, {QStringLiteral("approvedMs"), 0}};
    }
    const QJsonObject entry = d->trust->rootEntries().value(key).toObject();
    if (entry.isEmpty()) {
        return {{QStringLiteral("state"), QStringLiteral("none")}, {QStringLiteral("approvedMs"), 0}};
    }
    QString state = QStringLiteral("approved");
    QString err;
    const auto in = buildInput(key, QJsonObject{{QStringLiteral("runAsRoot"), true}}, &err);
    if (in) {
        const QString approved = entry.value(QStringLiteral("path")).toString();
        const bool samePath = approved == in->item.canonicalPath || approved == d->approvalPath(*in);
        const bool sameCommand = d->trust->rootCommandDigest(key) == Settings::rootCommandDigest(in->settings, in->item, in->desktopAction);
        if (!samePath || !sameCommand) {
            state = QStringLiteral("changed");
        }
    }
    return {{QStringLiteral("state"), state}, {QStringLiteral("approvedMs"), entry.value(QStringLiteral("approvedMs")).toDouble()}};
}

QVariantList LaunchboxInstance::rootApprovals() const
{
    QVariantList list;
    if (!d->trust) {
        return list;
    }
    const QJsonObject entries = d->trust->rootEntries();
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        const QJsonObject e = it.value().toObject();
        const QVariantMap approval = rootApproval(it.key());
        list.append(QVariantMap{{QStringLiteral("key"), it.key()},
                                {QStringLiteral("name"), d->model->contains(it.key()) ? d->displayName(it.key()) : QFileInfo(it.key()).fileName()},
                                {QStringLiteral("path"), e.value(QStringLiteral("path")).toString()},
                                {QStringLiteral("approvedMs"), e.value(QStringLiteral("approvedMs")).toDouble()},
                                {QStringLiteral("state"), approval.value(QStringLiteral("state"))},
                                {QStringLiteral("present"), d->model->contains(it.key())},
                                {QStringLiteral("fingerprint"), e.value(QStringLiteral("sha256")).toString().left(16)},
                                {QStringLiteral("adoptedPath"), d->adoptedPath(it.key())},
                                {QStringLiteral("adoptedSize"), d->adoptedSize(it.key())}});
    }
    return list;
}

QVariantList LaunchboxInstance::acknowledgements() const
{
    QVariantList list;
    const QJsonObject entries = d->trust->acknowledgedEntries();
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        const QJsonObject codes = it.value().toObject();
        for (auto c = codes.begin(); c != codes.end(); ++c) {
            list.append(QVariantMap{{QStringLiteral("key"), it.key()},
                                    {QStringLiteral("name"), d->displayName(it.key())},
                                    {QStringLiteral("code"), c.key()},
                                    {QStringLiteral("text"), d->launcher->codeText(c.key(), {})},
                                    {QStringLiteral("ackMs"), c.value().toDouble()}});
        }
    }
    return list;
}

QVariantList LaunchboxInstance::signerKeys() const
{
    QVariantList list;
    const QJsonObject entries = d->trust->signerEntries();
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        const QJsonObject e = it.value().toObject();
        list.append(QVariantMap{{QStringLiteral("key"), it.key()},
                                {QStringLiteral("name"), d->displayName(it.key())},
                                {QStringLiteral("fingerprint"), e.value(QStringLiteral("fingerprint")).toString()},
                                {QStringLiteral("firstSeenMs"), e.value(QStringLiteral("firstSeenMs")).toDouble()},
                                {QStringLiteral("lastSeenMs"), e.value(QStringLiteral("lastSeenMs")).toDouble()}});
    }
    return list;
}

void LaunchboxInstance::forgetSignerKey(const QString &key)
{
    // The next check records the signer again (TOFU); TrustStore::changed → trustChanged.
    d->trust->setAppImageSigner(key, QString());
    if (const ItemInfo *info = d->model->info(key)) {
        d->signatures->forget({key});
        d->signatures->check(*info);
    }
}

QVariantList LaunchboxInstance::trustedSidecars() const
{
    QVariantList list;
    const QJsonObject entries = d->trust->sidecarEntries();
    const QList<FolderDef> folders = d->store->folderDefs();
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        const QJsonObject e = it.value().toObject();
        QString label;
        for (const FolderDef &f : folders) {
            if (f.id == it.key()) {
                label = f.label.isEmpty() ? QFileInfo(f.path).fileName() : f.label;
                break;
            }
        }
        const uint uid = uint(e.value(QStringLiteral("ownerUid")).toDouble(-1));
        QString ownerName;
        if (const struct passwd *pw = ::getpwuid(uid)) {
            ownerName = QString::fromLocal8Bit(pw->pw_name);
        }
        list.append(QVariantMap{{QStringLiteral("folderId"), it.key()},
                                {QStringLiteral("folderLabel"), label},
                                {QStringLiteral("path"), e.value(QStringLiteral("path")).toString()},
                                {QStringLiteral("ownerUid"), double(uid)},
                                {QStringLiteral("ownerName"), ownerName}});
    }
    return list;
}

void LaunchboxInstance::untrustSidecar(const QString &path)
{
    const QJsonObject entries = d->trust->sidecarEntries();
    for (auto it = entries.begin(); it != entries.end(); ++it) {
        if (it.value().toObject().value(QStringLiteral("path")).toString() == path) {
            d->trust->revokeSidecar(it.key()); // TrustStore::changed("folder:<id>") → ItemStore re-reads it
        }
    }
}

void LaunchboxInstance::revokeRoot(const QStringList &keys)
{
    if (d->trust) {
        d->trust->revokeRoots(keys);
    }
}

void LaunchboxInstance::resetAcknowledgements(const QString &key)
{
    if (d->trust) {
        d->trust->clearAcknowledged(key);
    }
}

void LaunchboxInstance::adoptItem(const QString &key)
{
    const QJsonObject adhoc{{QStringLiteral("runAsRoot"), true}};
    QString err;
    const ItemInfo *orig = d->model->info(key);
    std::optional<LaunchInput> in = buildInput(key, adhoc, &err);
    if (!orig || !in || !d->trust) {
        Q_EMIT adoptFinished(key, false, d->launcher ? d->launcher->codeText(QStringLiteral("R10"), {key}) : QStringLiteral("R10"));
        return;
    }
    const ToolSnapshot tools = d->tools();
    // One authentication with the item's method; instead of sudo the first available of pkexec,
    // run0, kdesu (adopt needs no terminal)
    const QString method = Private::adoptMethod(in->settings.elevationMethod, tools);
    if (method.isEmpty()) {
        Q_EMIT adoptFinished(key, false, d->launcher ? d->launcher->codeText(QStringLiteral("E10"), {}) : QStringLiteral("E10"));
        return;
    }
    // The source is always the original file (a readopt replaces the copy with the same name)
    const QString src = orig->canonicalPath.isEmpty() ? orig->path : orig->canonicalPath;
    QString name = QFileInfo(src).fileName();
    static const QRegularExpression unsafe(QStringLiteral("[^A-Za-z0-9._+-]"));
    name.replace(unsafe, QStringLiteral("_"));
    name = (name + QLatin1Char('-') + orig->itemId).right(128);
    // The stat taken when the call starts, at the scanner's precision (st_mtim in ns, as
    // ItemInfo::mtimeNs), so S40 does not see a fresh adopt as "original changed". The scanner's
    // values are the fallback when the file cannot be stat'ed now.
    qint64 srcSize = orig->size;
    qint64 srcMtimeNs = orig->mtimeNs;
    struct stat srcStat {};
    if (::stat(QFile::encodeName(src).constData(), &srcStat) == 0) {
        srcSize = qint64(srcStat.st_size);
        srcMtimeNs = qint64(srcStat.st_mtim.tv_sec) * 1000000000LL + qint64(srcStat.st_mtim.tv_nsec);
    }

    // When the original itself is approved, the helper copies only the approved content
    // ("--sha256"), so a file changed since then needs a new approval (S06) and is never approved
    // by adopting it. A readopt (the approval belongs to the copy) has no such pin.
    const QJsonObject approval = d->trust->rootEntries().value(key).toObject();
    const QString approvedSha = approval.value(QStringLiteral("path")).toString() == src ? approval.value(QStringLiteral("sha256")).toString() : QString();

    // elevator prefix + HELPER + "--proto 1 --method M --channel S --adopt SRC NAME [--sha256 HEX]"
    const QString rand = UnitNames::newRunId();
    const ElevatedRequest request = CommandBuilder::buildAdopt(src, name, approvedSha, buildContext(rand), method, d->paths.socketPath(rand));
    if (request.elevatorArgv.isEmpty()) {
        Q_EMIT adoptFinished(key, false, d->launcher ? d->launcher->codeText(QStringLiteral("E10"), {}) : QStringLiteral("E10"));
        return;
    }
    auto *session = new RootSession(request, d->paths, tools);
    d->adoptSessions.append(session);
    auto adoptedOk = std::make_shared<bool>(false);
    auto mismatch = std::make_shared<QString>();
    const LaunchInput input = *in;
    connect(session, &RootSession::adopted, this,
            [this, key, name, srcSize, srcMtimeNs, input, adoptedOk, approvedSha, mismatch](const QString &path, const RootItemSpec::Pin &pin) {
        if (!approvedSha.isEmpty() && pin.sha256 != approvedSha) {
            // the helper checks this too; never approve content other than the approved one
            *mismatch = QStringLiteral("the copy is not the approved file");
            return;
        }
        *adoptedOk = true;
        // local-only override field, then the helper's pin without hashing again
        const QVariantMap adopted{{QStringLiteral("path"), path},
                                  {QStringLiteral("name"), name},
                                  {QStringLiteral("srcSize"), QString::number(srcSize)},
                                  {QStringLiteral("srcMtimeNs"), QString::number(srcMtimeNs)},
                                  {QStringLiteral("adoptedMs"), double(QDateTime::currentMSecsSinceEpoch())}};
        d->store->setOverrideField(key, QStringLiteral("adopted"), adopted);
        LaunchInput copy = input;
        copy.item.path = path;
        copy.item.canonicalPath = path;
        d->trust->approveRootPinned(key, path, Settings::rootCommandDigest(copy.settings, copy.item, copy.desktopAction),
                                    Settings::rootCommandInput(copy.settings, copy.item, copy.desktopAction), pin);
    });
    QPointer<RootSession> guard(session);
    connect(session, &RootSession::finished, this, [this, key, adoptedOk, mismatch, guard, method](RootSession::EndReason reason, const QString &detail) {
        if (*adoptedOk) {
            Q_EMIT adoptFinished(key, true, QString());
        } else if (!mismatch->isEmpty()) {
            Q_EMIT adoptFinished(key, false, *mismatch);
        } else {
            Q_EMIT adoptFinished(key, false, RootSession::endReasonText(reason, detail, method));
        }
        if (d->safety) {
            d->safety->refresh();
        }
        d->adoptSessions.removeAll(guard);
        if (guard) {
            guard->deleteLater();
        }
    });
    session->start(RootSession::RunPolicy::All);
}

void LaunchboxInstance::unadoptItem(const QString &key)
{
    const QJsonObject adopted = d->adopted(key);
    const QString name = adopted.value(QStringLiteral("name")).toString();
    if (name.isEmpty()) {
        Q_EMIT adoptFinished(key, false, d->launcher->codeText(QStringLiteral("R10"), {key}));
        return;
    }
    const ToolSnapshot tools = d->tools();
    QString err;
    const std::optional<LaunchInput> in = buildInput(key, QJsonObject{{QStringLiteral("runAsRoot"), true}}, &err);
    const QString itemMethod = in ? in->settings.elevationMethod : QString(); // a missing item: pkexec, run0, kdesu
    const QString method = Private::adoptMethod(itemMethod, tools);
    const QString rand = UnitNames::newRunId();
    const ElevatedRequest request = method.isEmpty() ? ElevatedRequest()
                                                     : CommandBuilder::buildAdopt(QString(), name, buildContext(rand), method, d->paths.socketPath(rand), true);
    if (request.elevatorArgv.isEmpty()) {
        Q_EMIT adoptFinished(key, false, d->launcher->codeText(QStringLiteral("E10"), {}));
        return;
    }
    auto *session = new RootSession(request, d->paths, tools);
    d->adoptSessions.append(session);
    QPointer<RootSession> guard(session);
    connect(session, &RootSession::finished, this, [this, key, guard, method](RootSession::EndReason reason, const QString &detail) {
        const bool ok = reason == RootSession::EndReason::Completed;
        if (ok) {
            // the copy is gone; the original needs a new approval
            d->store->setOverrideField(key, QStringLiteral("adopted"), QVariant());
            d->trust->revokeRoot(key);
        }
        Q_EMIT adoptFinished(key, ok, ok ? QString() : RootSession::endReasonText(reason, detail, method));
        d->safety->refresh();
        d->adoptSessions.removeAll(guard);
        if (guard) {
            guard->deleteLater();
        }
    });
    session->start(RootSession::RunPolicy::All);
}

void LaunchboxInstance::fixPermissions(const QString &key)
{
    const ItemInfo *info = d->model->info(key);
    if (!info) {
        Q_EMIT permissionsFixed(key, false, d->launcher ? d->launcher->codeText(QStringLiteral("R10"), {key}) : QStringLiteral("R10"));
        return;
    }
    QString path = info->canonicalPath.isEmpty() ? info->path : info->canonicalPath;
    if (d->safety) {
        if (const auto report = d->safety->report(key)) {
            // Only a path the button was offered for (SafetyChecker): one of the user's own that its
            // group or others may write to, or the watched folder of S09. A finding with another
            // cause or another owner comes first in the report as often as not.
            const auto ownPath = [](const QString &candidate) {
                struct stat st {};
                return ::lstat(QFile::encodeName(candidate).constData(), &st) == 0 && st.st_uid == ::getuid();
            };
            const auto modeCause = [](const QString &who) {
                return who == QLatin1String("others") || who.startsWith(QLatin1String("group:"));
            };
            for (const Finding &f : report->findings) {
                QString candidate;
                if ((f.code == QLatin1String("S01") || f.code == QLatin1String("S04")) && f.args.size() >= 2 && modeCause(f.args.last())) {
                    candidate = f.args.first();
                } else if (f.code == QLatin1String("S02") && f.args.size() >= 3 && modeCause(f.args.at(2))) {
                    candidate = f.args.at(1);
                } else if (f.code == QLatin1String("S09") && !f.args.isEmpty()) {
                    candidate = f.args.first();
                }
                if (!candidate.isEmpty() && ownPath(candidate)) {
                    path = candidate;
                    break;
                }
            }
        }
    }
    auto conn = std::make_shared<QMetaObject::Connection>();
    *conn = connect(d->fileOps.get(), &FileOps::finished, this, [this, conn, key, path](const QString &op, const QStringList &paths, bool ok, const QString &error) {
        if (op != QLatin1String("chmod-go-w") || (!paths.isEmpty() && !paths.contains(path))) {
            return;
        }
        QObject::disconnect(*conn);
        if (d->safety) {
            d->safety->refresh(); // the report is recomputed
        }
        Q_EMIT permissionsFixed(key, ok, error);
    });
    // the group is looked up on a worker (it reads every account), the change follows from here
    QtConcurrent::run(SLB::workerPool(), privateGid).then(this, [this, path](uint gid) {
        d->fileOps->removeWriteForOthers(path, gid);
    });
}

void LaunchboxInstance::trustNewSigner(const QString &key)
{
    if (d->signatures) {
        d->signatures->trustNewKey(key);
    }
}
}
