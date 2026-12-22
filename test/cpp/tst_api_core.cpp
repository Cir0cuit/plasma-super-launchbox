// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_api_core — freezes the QML-facing API of the .core module.
//
// For every QML-facing class: the conventions (available, errorText, refresh()) where the class
// follows them, every property (with "rw" when QML may write it), every Q_INVOKABLE method, slot
// and signal by its normalized signature, read from the static meta-object without creating a
// backend. The role names of every model are compared with the lists below on an instance
// (constructors do no I/O). ModuleInfo's apiVersion must equal SLB_API_VERSION. Changing a name
// here means changing the package QML, FakeInstance.qml and bumping SLB_API_VERSION together.

#include <QHash>
#include <QObject>
#include <QSet>
#include <QTest>

#include "apicheck.h"

#include "batchrunner.h"
#include "history.h"
#include "itemfiltermodel.h"
#include "itemmodel.h"
#include "itemstore.h"
#include "launchboxinstance.h"
#include "launcher.h"
#include "loginmanager.h"
#include "logstore.h"
#include "logtail.h"
#include "moduleinfo.h"
#include "notifier.h"
#include "runoptions.h"
#include "runtracker.h"
#include "safetychecker.h"
#include "signaturechecker.h"
#include "sudoerssetup.h"
#include "toolprobe.h"

using namespace Qt::StringLiterals;

namespace
{
/// Role value → name must be exactly Qt::UserRole + 1 + i → names[i].
void requireRoles(const QHash<int, QByteArray> &actual, std::initializer_list<const char *> names)
{
    QHash<int, QByteArray> expected;
    int role = Qt::UserRole + 1;
    for (const char *name : names) {
        expected.insert(role++, QByteArray(name));
    }
    for (auto it = expected.cbegin(); it != expected.cend(); ++it) {
        QVERIFY2(actual.value(it.key()) == it.value(), qPrintable(u"role %1 should be %2, is %3"_s.arg(it.key()).arg(QString::fromLatin1(it.value()), QString::fromLatin1(actual.value(it.key())))));
    }
    for (auto it = actual.cbegin(); it != actual.cend(); ++it) {
        if (it.key() >= Qt::UserRole) {
            QVERIFY2(expected.contains(it.key()), qPrintable(u"unexpected role %1 %2"_s.arg(it.key()).arg(QString::fromLatin1(it.value()))));
        }
    }
}
}

class TestApiCore : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void moduleInfo()
    {
        const QMetaObject &mo = SLB::ModuleInfo::staticMetaObject;
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"apiVersion"_s,
                                            u"version"_s,
                                            u"builtModules"_s,
                                            u"helperPath"_s,
                                            u"helperInstalled"_s,
                                            u"policyInstalled"_s,
                                            u"runWrapperInstalled"_s,
                                            u"probeInstalled"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "instanceFor(QString)",
                            "instanceForApplet(int)",
                            "instancesChanged()");
        SLB::ModuleInfo info; // no I/O in the constructor
        QCOMPARE(info.apiVersion(), SLB_API_VERSION);
        QVERIFY(info.builtModules().contains(u"core"_s));
    }

    void runOptions()
    {
        const QMetaObject &mo = SLB::RunOptions::staticMetaObject;
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"schema"_s,
                                            u"builtinDefaults"_s,
                                            u"terminalTemplates"_s,
                                            u"builtinExtensions"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "resolve(QVariantMap,QVariantMap,QVariantMap,QString)",
                            "validity(QVariantMap,QString)",
                            "sanitize(QVariantMap,QString)",
                            "findingText(QString,QStringList)",
                            "noteText(QString)",
                            "loginErrorText(QString)",
                            "resolveLayers(QVariantMap,QString)",
                            "newId()",
                            "portableShortcut(QVariant)",
                            "nativeShortcut(QString)");
    }

    void sudoersSetup()
    {
        // The Security page's passwordless sudo set-up, the stop rule and rules made outside
        const QMetaObject &mo = SLB::SudoersSetup::staticMetaObject;
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"toolInstalled"_s,
                                            u"busy"_s,
                                            u"busyRequest"_s,
                                            u"helperRule"_s,
                                            u"accountRule"_s,
                                            u"likelySudoUser"_s,
                                            u"helperMode"_s,
                                            u"approvals"_s,
                                            u"stopRule"_s,
                                            u"stopRuleApplies"_s,
                                            u"outsideRules"_s,
                                            u"outsideState"_s,
                                            u"backupDir"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "refresh()",
                            "ruleFile(QString)",
                            "ruleText(QString)",
                            "ruleLine(QString)",
                            "setUp(QString)",
                            "remove(QString)",
                            "setMode(QString)",
                            "removeApproval(QString)",
                            "approvalsFor(QString)",
                            "findOutsideRules(bool)",
                            "removeOutsideRule(QString,QString)",
                            "setStopRule(bool)",
                            "changed()",
                            "finished(QString,QString,bool,QString,QString)");
        // no command to copy: the page sets everything up itself
        QCOMPARE(mo.indexOfMethod("manualCommand(QString)"), -1);
        SLB::SudoersSetup setup; // no I/O in the constructor
        QVERIFY(!setup.busy());
        QCOMPARE(setup.helperRule().value(u"setUp"_s).toBool(), false);
        QCOMPARE(setup.helperMode(), u"approved"_s); // nothing read yet, the safe choice
        QVERIFY(setup.approvals().isEmpty());
        QVERIFY(setup.outsideRules().isEmpty());
        QCOMPARE(setup.outsideState(), QString()); // not looked yet
        QCOMPARE(setup.stopRule().value(u"known"_s).toBool(), false);
        QCOMPARE(setup.backupDir(), u"/var/lib/superlaunchbox/removed-sudoers"_s);
    }

    void toolProbe()
    {
        const QMetaObject &mo = SLB::ToolProbe::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"terminals"_s,
                                            u"defaultTerminal"_s,
                                            u"elevators"_s,
                                            u"wineRunners"_s,
                                            u"javaRuntimes"_s,
                                            u"tools"_s,
                                            u"sudoNoPasswd"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "refresh()",
                            "installHint(QString)",
                            "probeSudoNoPasswd()",
                            "changed()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "flatpakAppsChanged()");
    }

    void itemStore()
    {
        const QMetaObject &mo = SLB::ItemStore::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"folders"_s,
                                            u"presets"_s,
                                            u"groups"_s,
                                            u"chains"_s,
                                            u"runDefaults"_s,
                                            u"shortcutEntries"_s,
                                            u"extraFiles"_s,
                                            u"schemaVersion"_s,
                                            u"readOnly"_s,
                                            u"sidecarStatus"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "override(QString)",
                            "setOverride(QString,QVariantMap)",
                            "setOverrideField(QString,QString,QVariant)",
                            "setPinned(QStringList,bool)",
                            "setShortcuts(QVariantMap)",
                            "setHidden(QStringList,bool)",
                            "setItemGroups(QString,QStringList)",
                            "setGroupMembership(QStringList,QString,bool)",
                            "addGroup(QString,QString)",
                            "addGroup(QString)",
                            "renameGroup(QString,QString,QString)",
                            "removeGroup(QString)",
                            "moveGroup(int,int)",
                            "addPreset(QString,QString,QVariantMap)",
                            "updatePreset(QString,QString,QString,QVariantMap)",
                            "removePreset(QString)",
                            "applyPreset(QStringList,QString)",
                            "addChain(QString,QStringList,QString,bool)",
                            "updateChain(QString,QVariantMap)",
                            "removeChain(QString)",
                            "setManualOrder(QString,QStringList)",
                            "addExtraFiles(QStringList)",
                            "removeExtraFile(QString)",
                            "importSidecar(QString,bool)",
                            "exportSidecar(QString)",
                            "layersFor(QString)",
                            "sidecarEntry(QString)",
                            "sidecarSuggestsRoot(QString)",
                            "forgetItems(QStringList)",
                            "acceptNewerConfig()",
                            "refresh()",
                            "configWriteRequested(QString,QString)",
                            "overridesChanged(QStringList)",
                            "foldersChanged()",
                            "presetsChanged()",
                            "groupsChanged()",
                            "chainsChanged()",
                            "runDefaultsChanged()",
                            "kindConfigChanged()",
                            "extraFilesChanged()",
                            "manualOrderChanged()",
                            "shortcutEntriesChanged()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "schemaVersionWriteRequested(int)",
                            "itemsForgotten(QStringList)",
                            "schemaVersionChanged()",
                            "readOnlyChanged()",
                            "sidecarStatusChanged()");
    }

    void runTracker()
    {
        const QMetaObject &mo = SLB::RunTracker::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"model"_s,
                                            u"runningCount"_s,
                                            u"finishedCount"_s,
                                            u"reattached"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "stop(QString)",
                            "kill(QString)",
                            "sendSignal(QString,int)",
                            "stopItem(QString)",
                            "stopAll()",
                            "dismiss(QString)",
                            "dismissFinished(QString)",
                            "dismissFinished()",
                            "run(QString)",
                            "stateFor(QString)",
                            "outcomeText(QString,int,int,QString)",
                            "outcomeText(QString,int,int)",
                            "refresh()",
                            "runAdded(QString,QString)",
                            "runStateChanged(QString,QString)",
                            "runFinished(QString,QString,QString,int)",
                            "itemsRunStateChanged(QStringList)",
                            "availableChanged()",
                            "errorTextChanged()",
                            "runningCountChanged()",
                            "finishedCountChanged()",
                            "reattachedChanged()");
    }

    void runModel()
    {
        const QMetaObject &mo = SLB::RunModel::staticMetaObject;
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"count"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "get(int)",
                            "indexOfRun(QString)",
                            "countChanged()");
        SLB::RunModel model;
        requireRoles(model.roleNames(), {"runId", "itemKey", "itemId", "itemName", "icon", "itemKind", "state", "mode", "root", "method", "startMs", "endMs", "mainPid", "mainExited", "processCount", "exitCode", "signal", "outcome", "outcomeClass", "outcomeText", "detail", "logPath", "journalId", "unit", "batchId", "chainId", "step", "stepCount", "stopRequested", "reattached", "canStop", "canDismiss", "errorText"});
    }

    void logStore()
    {
        const QMetaObject &mo = SLB::LogStore::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"totalBytes"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "logFiles(QString)",
                            "clearLogs(QString)",
                            "refresh()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "totalBytesChanged()",
                            "logsChanged(QString)");
    }

    void logTail()
    {
        const QMetaObject &mo = SLB::LogTail::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"path rw"_s,
                                            u"journalId rw"_s,
                                            u"follow rw"_s,
                                            u"maxLines rw"_s,
                                            u"hideMeta rw"_s,
                                            u"available"_s,
                                            u"errorText"_s,
                                            u"count"_s,
                                            u"truncated"_s,
                                            u"fileSize"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "allText()",
                            "loadEarlier()",
                            "clearView()",
                            "refresh()",
                            "linesAppended(int,int)",
                            "reset()",
                            "pathChanged()",
                            "journalIdChanged()",
                            "followChanged()",
                            "maxLinesChanged()",
                            "hideMetaChanged()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "countChanged()",
                            "truncatedChanged()",
                            "fileSizeChanged()");
        SLB::LogTail model;
        requireRoles(model.roleNames(), {"line", "meta"});
    }

    void historyStore()
    {
        const QMetaObject &mo = SLB::HistoryStore::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"recordCount"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "stats(QString)",
                            "mostUsed(int)",
                            "recordFor(QString)",
                            "clear(QString)",
                            "clearAll()",
                            "refresh()",
                            "recordAdded(QString,QString)",
                            "statsChanged(QStringList)",
                            "recordsChanged()",
                            "availableChanged()",
                            "errorTextChanged()");
    }

    void historyModel()
    {
        const QMetaObject &mo = SLB::HistoryModel::staticMetaObject;
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"store rw"_s,
                                            u"itemKey rw"_s,
                                            u"outcomeFilter rw"_s,
                                            u"includeSteps rw"_s,
                                            u"limit rw"_s,
                                            u"count"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "get(int)",
                            "storeChanged()",
                            "itemKeyChanged()",
                            "outcomeFilterChanged()",
                            "includeStepsChanged()",
                            "limitChanged()",
                            "countChanged()");
        SLB::HistoryModel model;
        requireRoles(model.roleNames(), {"runId", "key", "name", "itemKind", "mode", "root", "method", "startMs", "endMs", "durationMs", "outcome", "outcomeClass", "exitCode", "signal", "detail", "argv", "extraArgs", "logPath", "logExists", "journalId", "batchId", "chainId", "parentRunId", "reattached", "desktopAction"});
    }

    void notifier()
    {
        const QMetaObject &mo = SLB::Notifier::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "interactionWaiting(QString,QString,QString)",
                            "refresh()",
                            "showLogRequested(QString)",
                            "showRunsRequested()",
                            "showHistoryRequested(QString)",
                            "runAgainRequested(QString,QStringList,QString)",
                            "stopRequested(QString)",
                            "reopenRequested(QString)",
                            "availableChanged()",
                            "errorTextChanged()");
    }

    void launcher()
    {
        const QMetaObject &mo = SLB::Launcher::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"pending"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "launch(QString,QVariantMap)",
                            "launch(QString)",
                            "respond(QString,QString,QVariantMap)",
                            "respond(QString,QString)",
                            "cancel(QString)",
                            "reopen(QString)",
                            "preview(QString,QVariantMap)",
                            "preview(QString)",
                            "lastArgs(QString)",
                            "codeText(QString,QStringList)",
                            "refresh()",
                            "interactionRequested(QString,QString,QVariantMap)",
                            "interactionClosed(QString)",
                            "launched(QString,QString,QStringList)",
                            "launchFailed(QString,QString,QString,QString)",
                            "availableChanged()",
                            "errorTextChanged()",
                            "pendingChanged()");
    }

    void batchRunner()
    {
        const QMetaObject &mo = SLB::BatchRunner::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"batches"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "runBatch(QStringList,QVariantMap)",
                            "runChain(QString,QVariantMap)",
                            "runChain(QString)",
                            "saveAsChain(QStringList,QString,QString,bool)",
                            "stopBatch(QString)",
                            "refresh()",
                            "batchStarted(QString)",
                            "batchFinished(QString,int,int)",
                            "batchFailed(QString,QString,QString)",
                            "availableChanged()",
                            "errorTextChanged()",
                            "batchesChanged()");
    }

    void safetyChecker()
    {
        const QMetaObject &mo = SLB::SafetyChecker::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "checkFolder(QString,QString)",
                            "findings(QString)",
                            "actions(QString)",
                            "acknowledge(QString,QStringList)",
                            "refresh()",
                            "reportReady(QString)",
                            "folderChecked(QString,QVariantList)",
                            "availableChanged()",
                            "errorTextChanged()");
    }

    void signatureChecker()
    {
        const QMetaObject &mo = SLB::SignatureChecker::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "state(QString)",
                            "details(QString)",
                            "trustNewKey(QString)",
                            "refresh()",
                            "stateChanged(QString)",
                            "availableChanged()",
                            "errorTextChanged()");
    }

    void itemModel()
    {
        const QMetaObject &mo = SLB::ItemModel::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"count"_s,
                                            u"tabs"_s,
                                            u"autoTabs rw"_s,
                                            u"selectedCount"_s,
                                            u"selectedKeys"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "get(QString)",
                            "contains(QString)",
                            "setSelected(QStringList,bool)",
                            "clearSelection()",
                            "refresh()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "countChanged()",
                            "tabsChanged()",
                            "autoTabsChanged()",
                            "selectionChanged()",
                            "rowsKeysRemoved(QStringList)");
        SLB::ItemStore store;
        SLB::ItemModel model(&store);
        requireRoles(model.roleNames(), {"key", "itemId", "name", "scannedName", "path", "canonicalPath", "relPath", "folderId", "folderLabel", "kind", "kindToggle", "isChain", "isLink", "executable", "canMakeExecutable", "comment", "version", "iconSource", "iconFallback", "pinned", "hidden", "groups", "presetId", "hasOverride", "mode", "runAsRoot", "elevationMethod", "confirmBeforeRun", "promptArgs", "singleInstance", "terminalHint", "shortcut", "shortcutState", "runAtLogin", "loginState", "running", "runningCount", "runState", "runCount", "lastStartMs", "lastDurationMs", "lastExitCode", "lastOutcome", "findings", "severity", "blocked", "signature", "untrustedLauncher", "selected", "chainSteps", "chainMissingSteps", "desktopActions", "interpreterProgram", "shortcutConflict"});
    }

    void itemFilterModel()
    {
        const QMetaObject &mo = SLB::ItemFilterModel::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"count"_s,
                                            u"tabId rw"_s,
                                            u"filterText rw"_s,
                                            u"sortMode rw"_s,
                                            u"pinnedFirst rw"_s,
                                            u"showHidden rw"_s,
                                            u"kindFilter rw"_s,
                                            u"canReorder"_s,
                                            u"reordering"_s,
                                            u"matchCounts"_s,
                                            u"selectedVisibleCount"_s,
                                            u"anchorKey"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "keyAt(int)",
                            "rowOf(QString)",
                            "get(int)",
                            "firstKey()",
                            "visibleKeys()",
                            "move(int,int)",
                            "commitOrder()",
                            "cancelOrder()",
                            "moveToGroup(QStringList,QString,int)",
                            "select(QString,QString)",
                            "selectAll()",
                            "clearSelection()",
                            "selectedInOrder()",
                            "refresh()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "countChanged()",
                            "tabIdChanged()",
                            "filterTextChanged()",
                            "sortModeChanged()",
                            "pinnedFirstChanged()",
                            "showHiddenChanged()",
                            "kindFilterChanged()",
                            "canReorderChanged()",
                            "reorderingChanged()",
                            "matchCountsChanged()",
                            "selectionChanged()");
        SLB::ItemStore store;
        SLB::ItemModel source(&store);
        SLB::ItemFilterModel model(&source, &store);
        model.setSourceModel(&source); // the constructor does this already; setting it again is harmless
        requireRoles(model.roleNames(), {"key", "itemId", "name", "scannedName", "path", "canonicalPath", "relPath", "folderId", "folderLabel", "kind", "kindToggle", "isChain", "isLink", "executable", "canMakeExecutable", "comment", "version", "iconSource", "iconFallback", "pinned", "hidden", "groups", "presetId", "hasOverride", "mode", "runAsRoot", "elevationMethod", "confirmBeforeRun", "promptArgs", "singleInstance", "terminalHint", "shortcut", "shortcutState", "runAtLogin", "loginState", "running", "runningCount", "runState", "runCount", "lastStartMs", "lastDurationMs", "lastExitCode", "lastOutcome", "findings", "severity", "blocked", "signature", "untrustedLauncher", "selected", "chainSteps", "chainMissingSteps", "desktopActions", "interpreterProgram", "shortcutConflict"});
    }

    void loginManager()
    {
        const QMetaObject &mo = SLB::LoginManager::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"states"_s,
                                            u"enabledCount"_s,
                                            u"busy"_s,
                                            u"sessionTargetInactive"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "state(QString)",
                            "unitFileText(QString)",
                            "reenable(QString)",
                            "stop(QString)",
                            "refresh()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "statesChanged()",
                            "busyChanged()");
    }

    void launchboxInstance()
    {
        const QMetaObject &mo = SLB::LaunchboxInstance::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"ready"_s,
                                            u"appletId rw"_s,
                                            u"instanceToken rw"_s,
                                            u"title rw"_s,
                                            u"pendingRemoval rw"_s,
                                            u"cfgSchemaVersion rw"_s,
                                            u"cfgFolders rw"_s,
                                            u"cfgExtraFiles rw"_s,
                                            u"cfgFileKinds rw"_s,
                                            u"cfgRunDefaults rw"_s,
                                            u"cfgPresets rw"_s,
                                            u"cfgItemOverrides rw"_s,
                                            u"cfgGroups rw"_s,
                                            u"cfgChains rw"_s,
                                            u"cfgManualOrder rw"_s,
                                            u"autoTabs rw"_s,
                                            u"sortMode rw"_s,
                                            u"pinnedFirst rw"_s,
                                            u"showHiddenItems rw"_s,
                                            u"showTabs rw"_s,
                                            u"currentTab rw"_s,
                                            u"krunnerEnabled rw"_s,
                                            u"logRunCapMiB rw"_s,
                                            u"logKeepRuns rw"_s,
                                            u"logTotalCapMiB rw"_s,
                                            u"historyEnabled rw"_s,
                                            u"historyStoreArgs rw"_s,
                                            u"historyMaxRecords rw"_s,
                                            u"rememberPromptedArgs rw"_s,
                                            u"finishedRunsKept rw"_s,
                                            u"appImageSignatureCheck rw"_s,
                                            u"allowPasswordlessSudo rw"_s,
                                            u"viewingRunId rw"_s,
                                            u"store"_s,
                                            u"model"_s,
                                            u"items"_s,
                                            u"tools"_s,
                                            u"login"_s,
                                            u"runs"_s,
                                            u"launcher"_s,
                                            u"batches"_s,
                                            u"history"_s,
                                            u"logs"_s,
                                            u"safety"_s,
                                            u"notifier"_s,
                                            u"signatures"_s,
                                            u"scanning"_s,
                                            u"emptyReason"_s,
                                            u"folderProblems"_s,
                                            u"missingOverrideKeys"_s,
                                            u"shortcutEntries"_s,
                                            u"orphanTokens"_s,
                                            u"orphanLogin"_s,
                                            u"krunnerActive"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "refresh()",
                            "requestLaunch(QString,QVariantMap)",
                            "showLog(QString,QString)",
                            "rescan(QString)",
                            "openContainingFolder(QString)",
                            "makeExecutable(QStringList)",
                            "addFiles(QList<QUrl>,QString,QString)",
                            "openUrl(QString)",
                            "openFile(QString)",
                            "copyText(QString)",
                            "itemInfo(QString)",
                            "effectiveSettings(QString,QVariantMap)",
                            "inheritedSettings(QString)",
                            "validity(QString,QVariantMap)",
                            "preview(QString,QVariantMap)",
                            "setShortcutStates(QVariantMap)",
                            "refreshShortcutStates()",
                            "removeMissingOverrides()",
                            "checkLeftovers()",
                            "removeOrphanLogin(QStringList)",
                            "keepOrphanLogin(QStringList)",
                            "checkSafety(QString,QVariantMap)",
                            "approveRoot(QString)",
                            "rootApproval(QString)",
                            "rootApprovals()",
                            "revokeRoot(QStringList)",
                            "resetAcknowledgements(QString)",
                            "adoptItem(QString)",
                            "fixPermissions(QString)",
                            "trustNewSigner(QString)",
                            "configWriteRequested(QString,QVariant)",
                            "launchRequested(QString,QVariantMap)",
                            "showLogRequested(QString,QString)",
                            "shortcutStatesRefreshRequested()",
                            "showRunsRequested()",
                            "showHistoryRequested(QString)",
                            "rootApprovalFinished(QString,bool,QString)",
                            "adoptFinished(QString,bool,QString)",
                            "permissionsFixed(QString,bool,QString)",
                            "fileOperationFailed(QString,QStringList,QString)",
                            "trustChanged()",
                            "availableChanged()",
                            "errorTextChanged()",
                            "readyChanged()",
                            "appletIdChanged()",
                            "instanceTokenChanged()",
                            "titleChanged()",
                            "pendingRemovalChanged()",
                            "cfgSchemaVersionChanged()",
                            "cfgFoldersChanged()",
                            "cfgExtraFilesChanged()",
                            "cfgFileKindsChanged()",
                            "cfgRunDefaultsChanged()",
                            "cfgPresetsChanged()",
                            "cfgItemOverridesChanged()",
                            "cfgGroupsChanged()",
                            "cfgChainsChanged()",
                            "cfgManualOrderChanged()",
                            "autoTabsChanged()",
                            "sortModeChanged()",
                            "pinnedFirstChanged()",
                            "showHiddenItemsChanged()",
                            "showTabsChanged()",
                            "currentTabChanged()",
                            "krunnerEnabledChanged()",
                            "logRunCapMiBChanged()",
                            "logKeepRunsChanged()",
                            "logTotalCapMiBChanged()",
                            "historyEnabledChanged()",
                            "historyStoreArgsChanged()",
                            "historyMaxRecordsChanged()",
                            "rememberPromptedArgsChanged()",
                            "finishedRunsKeptChanged()",
                            "appImageSignatureCheckChanged()",
                            "allowPasswordlessSudoChanged()",
                            "viewingRunIdChanged()",
                            "scanningChanged()",
                            "emptyReasonChanged()",
                            "folderProblemsChanged()",
                            "missingOverrideKeysChanged()",
                            "shortcutEntriesChanged()",
                            "orphansChanged()",
                            "krunnerActiveChanged()");
    }
};

QTEST_GUILESS_MAIN(TestApiCore)
#include "tst_api_core.moc"
