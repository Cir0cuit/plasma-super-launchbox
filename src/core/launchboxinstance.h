// SPDX-License-Identifier: GPL-2.0-or-later
//
// LaunchboxInstance — the one C++ object per widget. Services.qml creates it, binds the widget
// configuration to its inputs and writes the configuration when configWriteRequested asks. It owns
// every per-widget unit, wires them together and is the only object QML reaches them through.
//
// Initialisation: the constructor creates the owned units without a token (their properties are
// CONSTANT, C++ ownership) and does no I/O; input setters before componentComplete only store
// values. componentComplete(): token (validated, claimed through InstanceRegistry, written back
// when it changed) → Paths → state directory → TrustStore → ItemStore::loadConfig (cfg strings) and
// currentTab from ui.json → launch-pipeline units with their collaborators, setPaths / setToken
// (RunTracker re-attaches) → LoginManager context → scanner inputs (scans start) → ready, KRunner
// registration when enabled. After ready the token never changes; cfg inputs go to
// ItemStore::setConfig (equal strings are no-ops, so the write round trip ends).
//
// Launch requests from outside the view (KRunner, shortcuts, notifications, history) call
// requestLaunch(key, options), which only emits launchRequested for LaunchFlow.qml (never while
// pendingRemoval); the C++ never launches around the QML flow. Options have one shape:
// {source, adhoc, args, activationToken, skipConfirm, forcePrompt, desktopAction}.
//
// currentTab lives in ui.json, never in main.xml. Owned units are held in std::unique_ptr in
// dependency order (store, trust, scanner, fileOps, model, items, login, launch pipeline) and
// destroyed in reverse; none has the instance as QObject parent. The destructor releases the token
// (finalRemoval = pendingRemoval) and leaves running units alone.

#pragma once

#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QQmlParserStatus>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>

#include <memory>
#include <optional>

#include "batchrunner.h"
#include "history.h"
#include "itemfiltermodel.h"
#include "itemmodel.h"
#include "itemstore.h"
#include "launcher.h"
#include "launchplan.h"
#include "loginmanager.h"
#include "logstore.h"
#include "notifier.h"
#include "paths.h"
#include "runtracker.h"
#include "safetychecker.h"
#include "signaturechecker.h"
#include "toolprobe.h"

namespace SLB
{
class LaunchboxInstance : public QObject, public QQmlParserStatus
{
    Q_OBJECT
    QML_ELEMENT
    Q_INTERFACES(QQmlParserStatus)

    // ---- conventions ----
    /// STATE: ready && store->available().
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    /// STATE: first error of store / scanner / runs, for the placeholder.
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: token claimed, config applied, units initialised.
    Q_PROPERTY(bool ready READ ready NOTIFY readyChanged)

    // ---- INPUT: identity (Services.qml binds these) ----
    /// INPUT: Plasmoid.id; ignored after ready
    Q_PROPERTY(int appletId READ appletId WRITE setAppletId NOTIFY appletIdChanged)
    /// INPUT: Plasmoid.configuration.instanceToken; the effective token after ready
    Q_PROPERTY(QString instanceToken READ instanceToken WRITE setInstanceToken NOTIFY instanceTokenChanged)
    /// INPUT: Plasmoid.title (KRunner subtext, notifications)
    Q_PROPERTY(QString title READ title WRITE setTitle NOTIFY titleChanged)
    /// INPUT: true between Plasmoid destroyedChanged(true) and (false)
    Q_PROPERTY(bool pendingRemoval READ pendingRemoval WRITE setPendingRemoval NOTIFY pendingRemovalChanged)

    // ---- INPUT: configuration JSON strings (main.xml String entries), forwarded to ItemStore::loadConfig / setConfig ----
    /// INPUT: "schemaVersion" (→ ItemStore::loadConfig)
    Q_PROPERTY(int cfgSchemaVersion READ cfgSchemaVersion WRITE setCfgSchemaVersion NOTIFY cfgSchemaVersionChanged)
    /// INPUT: "folders"
    Q_PROPERTY(QString cfgFolders READ cfgFolders WRITE setCfgFolders NOTIFY cfgFoldersChanged)
    /// INPUT: "extraFiles"
    Q_PROPERTY(QString cfgExtraFiles READ cfgExtraFiles WRITE setCfgExtraFiles NOTIFY cfgExtraFilesChanged)
    /// INPUT: "fileKinds"
    Q_PROPERTY(QString cfgFileKinds READ cfgFileKinds WRITE setCfgFileKinds NOTIFY cfgFileKindsChanged)
    /// INPUT: "runDefaults"
    Q_PROPERTY(QString cfgRunDefaults READ cfgRunDefaults WRITE setCfgRunDefaults NOTIFY cfgRunDefaultsChanged)
    /// INPUT: "presets"
    Q_PROPERTY(QString cfgPresets READ cfgPresets WRITE setCfgPresets NOTIFY cfgPresetsChanged)
    /// INPUT: "itemOverrides"
    Q_PROPERTY(QString cfgItemOverrides READ cfgItemOverrides WRITE setCfgItemOverrides NOTIFY cfgItemOverridesChanged)
    /// INPUT: "groups"
    Q_PROPERTY(QString cfgGroups READ cfgGroups WRITE setCfgGroups NOTIFY cfgGroupsChanged)
    /// INPUT: "chains"
    Q_PROPERTY(QString cfgChains READ cfgChains WRITE setCfgChains NOTIFY cfgChainsChanged)
    /// INPUT: "manualOrder"
    Q_PROPERTY(QString cfgManualOrder READ cfgManualOrder WRITE setCfgManualOrder NOTIFY cfgManualOrderChanged)

    // ---- INPUT: view, integration and run-side settings (forwarded; names and types as main.xml) ----
    /// INPUT: → model->setAutoTabs
    Q_PROPERTY(QString autoTabs READ autoTabs WRITE setAutoTabs NOTIFY autoTabsChanged)
    /// INPUT: → items->setSortMode
    Q_PROPERTY(QString sortMode READ sortMode WRITE setSortMode NOTIFY sortModeChanged)
    /// INPUT: → items->setPinnedFirst
    Q_PROPERTY(bool pinnedFirst READ pinnedFirst WRITE setPinnedFirst NOTIFY pinnedFirstChanged)
    /// INPUT: → items->setShowHidden
    Q_PROPERTY(bool showHiddenItems READ showHiddenItems WRITE setShowHiddenItems NOTIFY showHiddenItemsChanged)
    /// INPUT: false → items show "all"; currentTab kept
    Q_PROPERTY(bool showTabs READ showTabs WRITE setShowTabs NOTIFY showTabsChanged)
    /// INPUT: persisted in ui.json (Paths::uiStateFile, loaded at componentComplete, written debounced 2 s), not in main.xml; → items->setTabId
    Q_PROPERTY(QString currentTab READ currentTab WRITE setCurrentTab NOTIFY currentTabChanged)
    /// INPUT: served by KRunnerService while true and not pendingRemoval
    Q_PROPERTY(bool krunnerEnabled READ krunnerEnabled WRITE setKrunnerEnabled NOTIFY krunnerEnabledChanged)
    /// INPUT: main.xml → LogStore::setLimits
    Q_PROPERTY(int logRunCapMiB READ logRunCapMiB WRITE setLogRunCapMiB NOTIFY logRunCapMiBChanged)
    /// INPUT: main.xml → LogStore::setLimits
    Q_PROPERTY(int logKeepRuns READ logKeepRuns WRITE setLogKeepRuns NOTIFY logKeepRunsChanged)
    /// INPUT: main.xml → LogStore::setLimits
    Q_PROPERTY(int logTotalCapMiB READ logTotalCapMiB WRITE setLogTotalCapMiB NOTIFY logTotalCapMiBChanged)
    /// INPUT: main.xml → HistoryStore::setEnabled
    Q_PROPERTY(bool historyEnabled READ historyEnabled WRITE setHistoryEnabled NOTIFY historyEnabledChanged)
    /// INPUT: main.xml → HistoryStore::setStoreArgs
    Q_PROPERTY(bool historyStoreArgs READ historyStoreArgs WRITE setHistoryStoreArgs NOTIFY historyStoreArgsChanged)
    /// INPUT: main.xml → HistoryStore::setMaxRecords
    Q_PROPERTY(int historyMaxRecords READ historyMaxRecords WRITE setHistoryMaxRecords NOTIFY historyMaxRecordsChanged)
    /// INPUT: main.xml → Launcher::setRememberPromptedArgs
    Q_PROPERTY(bool rememberPromptedArgs READ rememberPromptedArgs WRITE setRememberPromptedArgs NOTIFY rememberPromptedArgsChanged)
    /// INPUT: main.xml → RunTracker::setFinishedRunsKept
    Q_PROPERTY(int finishedRunsKept READ finishedRunsKept WRITE setFinishedRunsKept NOTIFY finishedRunsKeptChanged)
    /// INPUT: main.xml → SignatureChecker::setEnabled
    Q_PROPERTY(bool appImageSignatureCheck READ appImageSignatureCheck WRITE setAppImageSignatureCheck NOTIFY appImageSignatureCheckChanged)
    /// INPUT: main.xml allowPasswordlessSudo → ToolSnapshot::sudoNoPasswdAllowed of this widget's
    /// launches, validity and model (Launcher, ItemModel); true also starts ToolProbe::probeSudoNoPasswd
    Q_PROPERTY(bool allowPasswordlessSudo READ allowPasswordlessSudo WRITE setAllowPasswordlessSudo NOTIFY allowPasswordlessSudoChanged)
    /// INPUT: → Notifier::setViewingRunId (LogFlyout's run while open)
    Q_PROPERTY(QString viewingRunId READ viewingRunId WRITE setViewingRunId NOTIFY viewingRunIdChanged)

    // ---- STATE: owned units (CONSTANT, CppOwnership) ----
    Q_PROPERTY(SLB::ItemStore *store READ store CONSTANT)
    Q_PROPERTY(SLB::ItemModel *model READ model CONSTANT)
    Q_PROPERTY(SLB::ItemFilterModel *items READ items CONSTANT)
    /// STATE: ToolProbe::shared()
    Q_PROPERTY(SLB::ToolProbe *tools READ tools CONSTANT)
    Q_PROPERTY(SLB::LoginManager *login READ login CONSTANT)
    Q_PROPERTY(SLB::RunTracker *runs READ runs CONSTANT)
    Q_PROPERTY(SLB::Launcher *launcher READ launcher CONSTANT)
    Q_PROPERTY(SLB::BatchRunner *batches READ batches CONSTANT)
    Q_PROPERTY(SLB::HistoryStore *history READ history CONSTANT)
    Q_PROPERTY(SLB::LogStore *logs READ logs CONSTANT)
    Q_PROPERTY(SLB::SafetyChecker *safety READ safety CONSTANT)
    Q_PROPERTY(SLB::Notifier *notifier READ notifier CONSTANT)
    /// STATE: details() for the InfoFlyout
    Q_PROPERTY(SLB::SignatureChecker *signatures READ signatures CONSTANT)

    // ---- STATE: summaries ----
    Q_PROPERTY(bool scanning READ scanning NOTIFY scanningChanged)
    /// STATE: "" | "no-folders" | "scanning" | "nothing-found"
    Q_PROPERTY(QString emptyReason READ emptyReason NOTIFY emptyReasonChanged)
    /// STATE: [{folderId, label, code: "missing"|"limit"|"polling"|"names", message}]
    Q_PROPERTY(QVariantList folderProblems READ folderProblems NOTIFY folderProblemsChanged)
    /// STATE: override keys without a model row
    Q_PROPERTY(QStringList missingOverrideKeys READ missingOverrideKeys NOTIFY missingOverrideKeysChanged)
    /// STATE: [{key, itemId, name, sequence, present}]
    Q_PROPERTY(QVariantList shortcutEntries READ shortcutEntries NOTIFY shortcutEntriesChanged)
    /// STATE: InstanceRegistry::orphanTokens()
    Q_PROPERTY(QStringList orphanTokens READ orphanTokens NOTIFY orphansChanged)
    /// STATE: [{token, unitName, description, itemName}]
    Q_PROPERTY(QVariantList orphanLogin READ orphanLogin NOTIFY orphansChanged)
    /// STATE: KRunnerService registered and serving this instance
    Q_PROPERTY(bool krunnerActive READ krunnerActive NOTIFY krunnerActiveChanged)
public:
    explicit LaunchboxInstance(QObject *parent = nullptr);
    ~LaunchboxInstance() override;
    void classBegin() override;
    void componentComplete() override;

    bool available() const;
    QString errorText() const;
    bool ready() const;
    int appletId() const;
    void setAppletId(int appletId);
    QString instanceToken() const;
    void setInstanceToken(const QString &instanceToken);
    QString title() const;
    void setTitle(const QString &title);
    bool pendingRemoval() const;
    void setPendingRemoval(bool pendingRemoval);
    int cfgSchemaVersion() const;
    void setCfgSchemaVersion(int cfgSchemaVersion);
    QString cfgFolders() const;
    void setCfgFolders(const QString &cfgFolders);
    QString cfgExtraFiles() const;
    void setCfgExtraFiles(const QString &cfgExtraFiles);
    QString cfgFileKinds() const;
    void setCfgFileKinds(const QString &cfgFileKinds);
    QString cfgRunDefaults() const;
    void setCfgRunDefaults(const QString &cfgRunDefaults);
    QString cfgPresets() const;
    void setCfgPresets(const QString &cfgPresets);
    QString cfgItemOverrides() const;
    void setCfgItemOverrides(const QString &cfgItemOverrides);
    QString cfgGroups() const;
    void setCfgGroups(const QString &cfgGroups);
    QString cfgChains() const;
    void setCfgChains(const QString &cfgChains);
    QString cfgManualOrder() const;
    void setCfgManualOrder(const QString &cfgManualOrder);
    QString autoTabs() const;
    void setAutoTabs(const QString &autoTabs);
    QString sortMode() const;
    void setSortMode(const QString &sortMode);
    bool pinnedFirst() const;
    void setPinnedFirst(bool pinnedFirst);
    bool showHiddenItems() const;
    void setShowHiddenItems(bool showHiddenItems);
    bool showTabs() const;
    void setShowTabs(bool showTabs);
    QString currentTab() const;
    void setCurrentTab(const QString &currentTab);
    bool krunnerEnabled() const;
    void setKrunnerEnabled(bool krunnerEnabled);
    int logRunCapMiB() const;
    void setLogRunCapMiB(int logRunCapMiB);
    int logKeepRuns() const;
    void setLogKeepRuns(int logKeepRuns);
    int logTotalCapMiB() const;
    void setLogTotalCapMiB(int logTotalCapMiB);
    bool historyEnabled() const;
    void setHistoryEnabled(bool historyEnabled);
    bool historyStoreArgs() const;
    void setHistoryStoreArgs(bool historyStoreArgs);
    int historyMaxRecords() const;
    void setHistoryMaxRecords(int historyMaxRecords);
    bool rememberPromptedArgs() const;
    void setRememberPromptedArgs(bool rememberPromptedArgs);
    int finishedRunsKept() const;
    void setFinishedRunsKept(int finishedRunsKept);
    bool appImageSignatureCheck() const;
    void setAppImageSignatureCheck(bool appImageSignatureCheck);
    bool allowPasswordlessSudo() const;
    void setAllowPasswordlessSudo(bool allowPasswordlessSudo);
    QString viewingRunId() const;
    void setViewingRunId(const QString &viewingRunId);
    ItemStore *store() const;
    ItemModel *model() const;
    ItemFilterModel *items() const;
    ToolProbe *tools() const;
    LoginManager *login() const;
    RunTracker *runs() const;
    Launcher *launcher() const;
    BatchRunner *batches() const;
    HistoryStore *history() const;
    LogStore *logs() const;
    SafetyChecker *safety() const;
    Notifier *notifier() const;
    bool scanning() const;
    QString emptyReason() const;
    QVariantList folderProblems() const;
    QStringList missingOverrideKeys() const;
    QVariantList shortcutEntries() const;
    QStringList orphanTokens() const;
    QVariantList orphanLogin() const;
    bool krunnerActive() const;
    // ---- C++ API (Launcher, LoginManager factory, KRunnerService) ----
    /// Builds the LaunchInput for one item: merged info (ItemModel::info), Settings::resolve over
    /// global ⊕ preset ⊕ (draftItemLayer ? *draftItemLayer : item layer) ⊕ adhoc, desktopArgv/desktopWorkDir/desktopAction
    /// for Type=Application desktop files (DesktopEntry::expandExec/read: the item's default action, its fixed arguments,
    /// and Path= as the working folder when none is configured), and the TrustStore pin for root items.
    std::optional<LaunchInput> buildInput(const QString &key, const QJsonObject &adhoc, QString *errorCode, const QJsonObject *draftItemLayer = nullptr) const;
    LoginSource loginSource(const QString &key) const; // the LoginManager factory
    BuildContext buildContext(const QString &runId) const; // token, runId, paths, tools snapshot, plasmashell env, nowUtc
    SignatureChecker *signatures() const; // owned
    const Paths &paths() const;

    // ---- QML API ----
    Q_INVOKABLE void refresh(); // store, scanner, tools, model, login, shortcut states
    Q_INVOKABLE void requestLaunch(const QString &key, const QVariantMap &options); // → launchRequested
    Q_INVOKABLE void showLog(const QString &key, const QString &runId); // → showLogRequested
    Q_INVOKABLE void rescan(const QString &folderId); // "" = all
    Q_INVOKABLE void openContainingFolder(const QString &key); // FileOps
    Q_INVOKABLE void makeExecutable(const QStringList &keys); // FileOps; rescan of the folders follows from the watcher; failure → fileOperationFailed
    Q_INVOKABLE void addFiles(const QList<QUrl> &urls, const QString &how, const QString &folderId); // how: "link" | "copy" | "move"
    Q_INVOKABLE void openUrl(const QString &url); // FileOps (Type=Link launchers, help links)
    Q_INVOKABLE void openFile(const QString &path); // FileOps (log files)
    Q_INVOKABLE void copyText(const QString &text); // FileOps::copyToClipboard
    Q_INVOKABLE QVariantMap itemInfo(const QString &key) const; // model->get(key)
    Q_INVOKABLE QVariantMap effectiveSettings(const QString &key, const QVariantMap &draftItemLayer) const; // Settings::toJson of the resolve with the draft
    Q_INVOKABLE QVariantMap inheritedSettings(const QString &key) const; // Settings::inherited (what "Inherit" shows)
    Q_INVOKABLE QVariantMap validity(const QString &key, const QVariantMap &draftItemLayer) const; // {disabled, notes, problems}
    Q_INVOKABLE QVariantMap preview(const QString &key, const QVariantMap &draftItemLayer) const;
    Q_INVOKABLE void setShortcutStates(const QVariantMap &states); // from ShortcutsBridge → model shortcutState, shortcutConflict
    Q_INVOKABLE void refreshShortcutStates(); // → shortcutStatesRefreshRequested (a page that shows them opens)
    Q_INVOKABLE void removeMissingOverrides(); // ItemStore::removeOverrides(missingOverrideKeys): history and remembered arguments stay
    Q_INVOKABLE void checkLeftovers(); // InstanceRegistry::sweepNow()
    Q_INVOKABLE void removeOrphanLogin(const QStringList &tokens);
    Q_INVOKABLE void keepOrphanLogin(const QStringList &tokens);
    // Safety and approval actions of the editor, flyouts and ConfigSecurity
    Q_INVOKABLE void checkSafety(const QString &key, const QVariantMap &draftItemLayer); // result: safety.reportReady(key)
    Q_INVOKABLE void approveRoot(const QString &key); // after the confirmation in QML → TrustStore::approveRoot(4 args) → rootApprovalFinished
    Q_INVOKABLE QVariantMap rootApproval(const QString &key) const; // {state: "none" | "approved" | "changed", approvedMs}
    Q_INVOKABLE QVariantList rootApprovals() const; // [{key, name, path, approvedMs, state, present, fingerprint, adoptedPath, adoptedSize}]
    Q_INVOKABLE void revokeRoot(const QStringList &keys);
    Q_INVOKABLE void resetAcknowledgements(const QString &key); // "" = all (TrustStore::clearAcknowledged)
    Q_INVOKABLE void adoptItem(const QString &key); // one elevator session → adoptFinished
    Q_INVOKABLE void fixPermissions(const QString &key); // FileOps::removeWriteForOthers → permissionsFixed
    Q_INVOKABLE void trustNewSigner(const QString &key); // SignatureChecker::trustNewKey
    // ConfigSecurity lists; every change emits trustChanged
    Q_INVOKABLE QVariantList acknowledgements() const; // [{key, name, code, text, ackMs}] (TrustStore acknowledged warnings)
    Q_INVOKABLE QVariantList signerKeys() const; // [{key, name, fingerprint, firstSeenMs, lastSeenMs}] (AppImage signers, TOFU)
    Q_INVOKABLE void forgetSignerKey(const QString &key);
    Q_INVOKABLE QVariantList trustedSidecars() const; // [{folderId, folderLabel, path, ownerUid, ownerName}]
    Q_INVOKABLE void untrustSidecar(const QString &path);
    Q_INVOKABLE void unadoptItem(const QString &key); // one elevator session → adoptFinished

Q_SIGNALS:
    void configWriteRequested(const QString &key, const QVariant &value); // QML: Plasmoid.configuration[key] = value
    void launchRequested(const QString &key, const QVariantMap &options); // LaunchFlow.qml runs the launch flow
    void showLogRequested(const QString &key, const QString &runId); // LaunchFlow opens LogFlyout (expanding the popup in a panel)
    void shortcutStatesRefreshRequested(); // ShortcutsBridge reads the shortcuts back (another program may have changed)
    void showRunsRequested(); // from Notifier
    void showHistoryRequested(const QString &itemKey); // from Notifier
    void rootApprovalFinished(const QString &key, bool ok, const QString &error);
    void adoptFinished(const QString &key, bool ok, const QString &error);
    void permissionsFixed(const QString &key, bool ok, const QString &error);
    void fileOperationFailed(const QString &op, const QStringList &paths, const QString &error); // FileOps::finished with an error (op ids there)
    void trustChanged();
    // NOTIFY signals of the properties above
    void availableChanged();
    void errorTextChanged();
    void readyChanged();
    void appletIdChanged();
    void instanceTokenChanged();
    void titleChanged();
    void pendingRemovalChanged();
    void cfgSchemaVersionChanged();
    void cfgFoldersChanged();
    void cfgExtraFilesChanged();
    void cfgFileKindsChanged();
    void cfgRunDefaultsChanged();
    void cfgPresetsChanged();
    void cfgItemOverridesChanged();
    void cfgGroupsChanged();
    void cfgChainsChanged();
    void cfgManualOrderChanged();
    void autoTabsChanged();
    void sortModeChanged();
    void pinnedFirstChanged();
    void showHiddenItemsChanged();
    void showTabsChanged();
    void currentTabChanged();
    void krunnerEnabledChanged();
    void logRunCapMiBChanged();
    void logKeepRunsChanged();
    void logTotalCapMiBChanged();
    void historyEnabledChanged();
    void historyStoreArgsChanged();
    void historyMaxRecordsChanged();
    void rememberPromptedArgsChanged();
    void finishedRunsKeptChanged();
    void appImageSignatureCheckChanged();
    void allowPasswordlessSudoChanged();
    void viewingRunIdChanged();
    void scanningChanged();
    void emptyReasonChanged();
    void folderProblemsChanged();
    void missingOverrideKeysChanged();
    void shortcutEntriesChanged();
    void orphansChanged();
    void krunnerActiveChanged();
private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
