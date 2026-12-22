// SPDX-License-Identifier: GPL-2.0-or-later
//
// FakeInstance — a QML stand-in for LaunchboxInstance in the package tests.
//
// It has every property, invokable and signal of LaunchboxInstance and nested fakes for store,
// model/items, tools, login, runs (with runs.model), launcher, batches, history, logs, safety,
// notifier and signatures, each with the members of its C++ class. Invokables append
// {method, args} to `calls` (method = "<nested>.<name>", e.g. "launcher.respond") and return neutral
// values; tests set fake state by assigning properties. `calls` is changed in place and never
// notifies, so a binding that calls a fake invokable does not loop. `items` and `runs.model` are
// ListModels with the role names of ItemModel and RunModel (fill them with setItems() /
// runs.model.append()); list-valued roles follow ListModel semantics. `model.get(key)` reads the row
// of `items` with that key; items.keyAt/rowOf/firstKey/visibleKeys/selectedInOrder answer from the
// ListModel (its `selected` role).
// tst_fakes_match.qml compares the members with the meta-objects of the built module, so the fake
// and the C++ API cannot drift apart: a header change updates this file too.

import QtQuick

QtObject {
    id: fake

    // ---- fake helpers (not part of the C++ API) ----
    readonly property var calls: []
    function record(method, args) {
        calls.push({ method: method, args: args });
    }
    function resetCalls() {
        calls.length = 0;
    }
    function callsOf(method) {
        return calls.filter(c => c.method === method);
    }
    /// What some invokables return: rootApproval, historyStats, signatureDetails. Change the entries in
    /// place: like the C++ calls, they do not notify the bindings that use them.
    readonly property var answers: ({})
    readonly property var roleDefaults: ({
        key: "",
        itemId: "",
        name: "",
        scannedName: "",
        path: "",
        canonicalPath: "",
        relPath: "",
        folderId: "",
        folderLabel: "",
        kind: "elf",
        kindToggle: "elf",
        isChain: false,
        isLink: false,
        executable: true,
        canMakeExecutable: false,
        comment: "",
        version: "",
        iconSource: "application-x-executable",
        iconFallback: "application-x-executable",
        pinned: false,
        hidden: false,
        groups: [],
        presetId: "",
        hasOverride: false,
        mode: "detached",
        runAsRoot: false,
        elevationMethod: "pkexec",
        confirmBeforeRun: false,
        promptArgs: false,
        singleInstance: false,
        terminalHint: false,
        shortcut: "",
        shortcutState: "",
        runAtLogin: false,
        loginState: "",
        running: false,
        runningCount: 0,
        runState: "",
        runCount: 0,
        lastStartMs: 0,
        lastDurationMs: -1,
        lastExitCode: -1,
        lastOutcome: "",
        findings: [],
        severity: "",
        blocked: false,
        signature: "",
        untrustedLauncher: false,
        selected: false,
        chainSteps: 0,
        chainMissingSteps: 0,
        desktopActions: [],
        interpreterProgram: "",
        shortcutConflict: ""
    })
    /// Replaces the rows of `items` (every role filled from roleDefaults).
    function setItems(rows) {
        items.clear();
        for (const row of rows) {
            items.append(Object.assign({}, roleDefaults, row));
        }
    }
    /// The row of `items` with that key as a plain object, or null.
    function rowFor(key) {
        for (let i = 0; i < items.count; ++i) {
            const row = items.get(i);
            if (row.key === key) {
                const copy = {};
                for (const role in roleDefaults) {
                    copy[role] = row[role];
                }
                return copy;
            }
        }
        return null;
    }

    // ---- LaunchboxInstance ----
    property bool available: true
    property string errorText: ""
    property bool ready: true
    property int appletId: 0
    property string instanceToken: ""
    property string title: ""
    property bool pendingRemoval: false
    property int cfgSchemaVersion: 0
    property string cfgFolders: ""
    property string cfgExtraFiles: ""
    property string cfgFileKinds: ""
    property string cfgRunDefaults: ""
    property string cfgPresets: ""
    property string cfgItemOverrides: ""
    property string cfgGroups: ""
    property string cfgChains: ""
    property string cfgManualOrder: ""
    property string autoTabs: ""
    property string sortMode: ""
    property bool pinnedFirst: false
    property bool showHiddenItems: false
    property bool showTabs: false
    property string currentTab: ""
    property bool krunnerEnabled: false
    property int logRunCapMiB: 0
    property int logKeepRuns: 0
    property int logTotalCapMiB: 0
    property bool historyEnabled: false
    property bool historyStoreArgs: false
    property int historyMaxRecords: 0
    property bool rememberPromptedArgs: false
    property int finishedRunsKept: 0
    property bool appImageSignatureCheck: false
    property bool allowPasswordlessSudo: false
    property string viewingRunId: ""
    property bool scanning: false
    property string emptyReason: ""
    property var folderProblems: []
    property var missingOverrideKeys: []
    property var shortcutEntries: []
    property var orphanTokens: []
    property var orphanLogin: []
    property bool krunnerActive: false
    signal configWriteRequested(string key, var value)
    signal launchRequested(string key, var options)
    signal showLogRequested(string key, string runId)
    signal shortcutStatesRefreshRequested()
    signal showRunsRequested()
    signal showHistoryRequested(string itemKey)
    signal rootApprovalFinished(string key, bool ok, string error)
    signal adoptFinished(string key, bool ok, string error)
    signal permissionsFixed(string key, bool ok, string error)
    signal fileOperationFailed(string op, var paths, string error)
    signal trustChanged()
    signal orphansChanged()
    function refresh() {
        fake.record("refresh", []);
    }
    function requestLaunch(key, options) {
        fake.record("requestLaunch", [key, options]);
    }
    function showLog(key, runId) {
        fake.record("showLog", [key, runId]);
    }
    function rescan(folderId) {
        fake.record("rescan", [folderId]);
    }
    function openContainingFolder(key) {
        fake.record("openContainingFolder", [key]);
    }
    function makeExecutable(keys) {
        fake.record("makeExecutable", [keys]);
    }
    function addFiles(urls, how, folderId) {
        fake.record("addFiles", [urls, how, folderId]);
    }
    function openUrl(url) {
        fake.record("openUrl", [url]);
    }
    function openFile(path) {
        fake.record("openFile", [path]);
    }
    function copyText(text) {
        fake.record("copyText", [text]);
    }
    function itemInfo(key) {
        fake.record("itemInfo", [key]);
        return ({});
    }
    function effectiveSettings(key, draftItemLayer) {
        fake.record("effectiveSettings", [key, draftItemLayer]);
        return ({});
    }
    function inheritedSettings(key) {
        fake.record("inheritedSettings", [key]);
        return ({});
    }
    function validity(key, draftItemLayer) {
        fake.record("validity", [key, draftItemLayer]);
        return ({});
    }
    function preview(key, draftItemLayer) {
        fake.record("preview", [key, draftItemLayer]);
        return ({});
    }
    function setShortcutStates(states) {
        fake.record("setShortcutStates", [states]);
    }
    function refreshShortcutStates() {
        fake.record("refreshShortcutStates", []);
    }
    function removeMissingOverrides() {
        fake.record("removeMissingOverrides", []);
    }
    function checkLeftovers() {
        fake.record("checkLeftovers", []);
    }
    function removeOrphanLogin(tokens) {
        fake.record("removeOrphanLogin", [tokens]);
    }
    function keepOrphanLogin(tokens) {
        fake.record("keepOrphanLogin", [tokens]);
    }
    function checkSafety(key, draftItemLayer) {
        fake.record("checkSafety", [key, draftItemLayer]);
    }
    function approveRoot(key) {
        fake.record("approveRoot", [key]);
    }
    /// Helper: what rootApprovals() returns.
    property var rootApprovalsData: []
    function rootApproval(key) {
        fake.record("rootApproval", [key]);
        return fake.answers.rootApproval || ({});
    }
    function rootApprovals() {
        fake.record("rootApprovals", []);
        return rootApprovalsData;
    }
    function revokeRoot(keys) {
        fake.record("revokeRoot", [keys]);
    }
    function resetAcknowledgements(key) {
        fake.record("resetAcknowledgements", [key]);
    }
    function adoptItem(key) {
        fake.record("adoptItem", [key]);
    }
    function fixPermissions(key) {
        fake.record("fixPermissions", [key]);
    }
    function trustNewSigner(key) {
        fake.record("trustNewSigner", [key]);
    }
    function acknowledgements() {
        fake.record("acknowledgements", []);
        return [];
    }
    function signerKeys() {
        fake.record("signerKeys", []);
        return [];
    }
    function forgetSignerKey(key) {
        fake.record("forgetSignerKey", [key]);
    }
    function trustedSidecars() {
        fake.record("trustedSidecars", []);
        return [];
    }
    function untrustSidecar(path) {
        fake.record("untrustSidecar", [path]);
    }
    function unadoptItem(key) {
        fake.record("unadoptItem", [key]);
    }

    property QtObject store: QtObject {
        objectName: "fakeStore"
        property bool available: true
        property string errorText: ""
        property var folders: []
        property var presets: []
        property var groups: []
        property var chains: []
        property var runDefaults: ({})
        property var shortcutEntries: []
        property var extraFiles: []
        property int schemaVersion: 0
        property bool readOnly: false
        property var sidecarStatus: ({})
        signal configWriteRequested(string key, string json)
        signal overridesChanged(var keys)
        signal kindConfigChanged()
        signal manualOrderChanged()
        signal schemaVersionWriteRequested(int version)
        signal itemsForgotten(var keys)
        function override(key) {
            fake.record("store.override", [key]);
            return ({});
        }
        function setOverride(key, obj) {
            fake.record("store.setOverride", [key, obj]);
        }
        function setOverrideField(key, field, value) {
            fake.record("store.setOverrideField", [key, field, value]);
        }
        function setShortcuts(shortcuts) {
            fake.record("store.setShortcuts", [shortcuts]);
        }
        function setPinned(keys, pinned) {
            fake.record("store.setPinned", [keys, pinned]);
        }
        function setHidden(keys, hidden) {
            fake.record("store.setHidden", [keys, hidden]);
        }
        function setItemGroups(key, groupIds) {
            fake.record("store.setItemGroups", [key, groupIds]);
        }
        function setGroupMembership(keys, groupId, member) {
            fake.record("store.setGroupMembership", [keys, groupId, member]);
        }
        function addGroup(name, icon) {
            fake.record("store.addGroup", [name, icon]);
            return "";
        }
        function renameGroup(id, name, icon) {
            fake.record("store.renameGroup", [id, name, icon]);
        }
        function removeGroup(id) {
            fake.record("store.removeGroup", [id]);
        }
        function moveGroup(from, to) {
            fake.record("store.moveGroup", [from, to]);
        }
        function addPreset(name, icon, settings) {
            fake.record("store.addPreset", [name, icon, settings]);
            return "";
        }
        function updatePreset(id, name, icon, settings) {
            fake.record("store.updatePreset", [id, name, icon, settings]);
        }
        function removePreset(id) {
            fake.record("store.removePreset", [id]);
        }
        function applyPreset(keys, presetId) {
            fake.record("store.applyPreset", [keys, presetId]);
        }
        function addChain(name, keys, mode, stopOnFailure) {
            fake.record("store.addChain", [name, keys, mode, stopOnFailure]);
            return "";
        }
        function updateChain(id, chain) {
            fake.record("store.updateChain", [id, chain]);
        }
        function removeChain(id) {
            fake.record("store.removeChain", [id]);
        }
        function setManualOrder(tabId, keys) {
            fake.record("store.setManualOrder", [tabId, keys]);
        }
        function addExtraFiles(paths) {
            fake.record("store.addExtraFiles", [paths]);
        }
        function removeExtraFile(path) {
            fake.record("store.removeExtraFile", [path]);
        }
        function importSidecar(folderId, replaceExisting) {
            fake.record("store.importSidecar", [folderId, replaceExisting]);
        }
        function exportSidecar(folderId) {
            fake.record("store.exportSidecar", [folderId]);
        }
        function layersFor(key) {
            fake.record("store.layersFor", [key]);
            return ({});
        }
        function sidecarEntry(key) {
            fake.record("store.sidecarEntry", [key]);
            return ({});
        }
        function sidecarSuggestsRoot(key) {
            fake.record("store.sidecarSuggestsRoot", [key]);
            return false;
        }
        function forgetItems(keys) {
            fake.record("store.forgetItems", [keys]);
        }
        function acceptNewerConfig() {
            fake.record("store.acceptNewerConfig", []);
        }
        function refresh() {
            fake.record("store.refresh", []);
        }
    }

    property QtObject model: QtObject {
        objectName: "fakeModel"
        property bool available: true
        property string errorText: ""
        property int count: fake.items.count
        property var tabs: []
        property string autoTabs: ""
        property int selectedCount: 0
        property var selectedKeys: []
        signal selectionChanged()
        signal rowsKeysRemoved(var keys)
        function get(key) {
            fake.record("model.get", [key]);
            return fake.rowFor(key) || ({}); // like ItemModel::get: an empty map for an unknown key
        }
        function contains(key) {
            fake.record("model.contains", [key]);
            return fake.rowFor(key) !== null;
        }
        function setSelected(keys, selected) {
            fake.record("model.setSelected", [keys, selected]);
        }
        function clearSelection() {
            fake.record("model.clearSelection", []);
        }
        function refresh() {
            fake.record("model.refresh", []);
        }
    }

    property ListModel items: ListModel {
        objectName: "fakeItems"
        property bool available: true
        property string errorText: ""
        property string tabId: ""
        property string filterText: ""
        property string sortMode: ""
        property bool pinnedFirst: false
        property bool showHidden: false
        property var kindFilter: []
        property bool canReorder: false
        property bool reordering: false
        property var matchCounts: ({})
        property int selectedVisibleCount: 0
        property string anchorKey: ""
        signal selectionChanged()
        function keyAt(row) {
            fake.record("items.keyAt", [row]);
            return row >= 0 && row < count ? String(get(row).key) : "";
        }
        function rowOf(key) {
            fake.record("items.rowOf", [key]);
            for (let i = 0; i < count; ++i) {
                if (get(i).key === key) {
                    return i;
                }
            }
            return -1;
        }
        function firstKey() {
            fake.record("items.firstKey", []);
            return count > 0 ? String(get(0).key) : "";
        }
        function visibleKeys() {
            fake.record("items.visibleKeys", []);
            const keys = [];
            for (let i = 0; i < count; ++i) {
                keys.push(String(get(i).key));
            }
            return keys;
        }
        function move(from, to) {
            fake.record("items.move", [from, to]);
            return false;
        }
        function commitOrder() {
            fake.record("items.commitOrder", []);
        }
        function cancelOrder() {
            fake.record("items.cancelOrder", []);
        }
        function moveToGroup(keys, groupTabId, beforeRow) {
            fake.record("items.moveToGroup", [keys, groupTabId, beforeRow]);
            return false;
        }
        function select(key, mode) {
            fake.record("items.select", [key, mode]);
        }
        function selectAll() {
            fake.record("items.selectAll", []);
        }
        function clearSelection() {
            fake.record("items.clearSelection", []);
        }
        function selectedInOrder() {
            fake.record("items.selectedInOrder", []);
            const keys = [];
            for (let i = 0; i < count; ++i) {
                if (get(i).selected === true) {
                    keys.push(String(get(i).key));
                }
            }
            return keys;
        }
        function refresh() {
            fake.record("items.refresh", []);
        }
    }

    property QtObject tools: QtObject {
        objectName: "fakeTools"
        property bool available: true
        property string errorText: ""
        property var terminals: []
        property string defaultTerminal: ""
        property var elevators: []
        property var wineRunners: []
        property var javaRuntimes: []
        property var tools: ({})
        property var sudoNoPasswd: ({ state: "unknown", sudoersLine: "", sudoRs: false })
        signal changed()
        signal flatpakAppsChanged()
        function refresh() {
            fake.record("tools.refresh", []);
        }
        function probeSudoNoPasswd() {
            fake.record("tools.probeSudoNoPasswd", []);
        }
        function installHint(toolId) {
            fake.record("tools.installHint", [toolId]);
            return "";
        }
    }

    property QtObject login: QtObject {
        objectName: "fakeLogin"
        property bool available: true
        property string errorText: ""
        property var states: ({})
        property int enabledCount: 0
        property bool busy: false
        property bool sessionTargetInactive: false
        function state(key) {
            fake.record("login.state", [key]);
            return states[key] || ({});
        }
        function unitFileText(key) {
            fake.record("login.unitFileText", [key]);
            return "";
        }
        function reenable(key) {
            fake.record("login.reenable", [key]);
        }
        function stop(key) {
            fake.record("login.stop", [key]);
        }
        function refresh() {
            fake.record("login.refresh", []);
        }
    }

    property QtObject runs: QtObject {
        objectName: "fakeRuns"
        property ListModel model: ListModel {
            objectName: "fakeRunModel"
            function indexOfRun(runId) {
                fake.record("runs.model.indexOfRun", [runId]);
                return -1;
            }
        }
        property bool available: true
        property string errorText: ""
        property int runningCount: 0
        property int finishedCount: 0
        property bool reattached: false
        signal runAdded(string runId, string itemKey)
        signal runStateChanged(string runId, string state)
        signal runFinished(string runId, string itemKey, string outcome, int exitCode)
        signal itemsRunStateChanged(var itemKeys)
        function stop(runId) {
            fake.record("runs.stop", [runId]);
        }
        function kill(runId) {
            fake.record("runs.kill", [runId]);
        }
        function sendSignal(runId, signal) {
            fake.record("runs.sendSignal", [runId, signal]);
        }
        function stopItem(itemKey) {
            fake.record("runs.stopItem", [itemKey]);
        }
        function stopAll() {
            fake.record("runs.stopAll", []);
        }
        function dismiss(runId) {
            fake.record("runs.dismiss", [runId]);
        }
        function dismissFinished(itemKey) {
            fake.record("runs.dismissFinished", [itemKey]);
        }
        function run(runId) {
            fake.record("runs.run", [runId]);
            return ({});
        }
        function stateFor(itemKey) {
            fake.record("runs.stateFor", [itemKey]);
            return ({});
        }
        function outcomeText(outcome, exitCode, signal, detail) {
            fake.record("runs.outcomeText", [outcome, exitCode, signal, detail]);
            return "";
        }
        function refresh() {
            fake.record("runs.refresh", []);
        }
    }

    property QtObject launcher: QtObject {
        objectName: "fakeLauncher"
        property bool available: true
        property string errorText: ""
        property var pending: []
        signal interactionRequested(string requestId, string type, var data)
        signal interactionClosed(string requestId)
        signal launched(string requestId, string key, var runIds)
        signal launchFailed(string requestId, string key, string code, string text)
        function launch(key, options) {
            fake.record("launcher.launch", [key, options]);
            return "";
        }
        function respond(requestId, answer, data) {
            fake.record("launcher.respond", [requestId, answer, data]);
        }
        function cancel(requestId) {
            fake.record("launcher.cancel", [requestId]);
        }
        function reopen(requestId) {
            fake.record("launcher.reopen", [requestId]);
        }
        function preview(key, options) {
            fake.record("launcher.preview", [key, options]);
            return ({});
        }
        function lastArgs(key) {
            fake.record("launcher.lastArgs", [key]);
            return [];
        }
        function codeText(code, args) {
            fake.record("launcher.codeText", [code, args]);
            return "";
        }
        function refresh() {
            fake.record("launcher.refresh", []);
        }
    }

    property QtObject batches: QtObject {
        objectName: "fakeBatches"
        property bool available: true
        property string errorText: ""
        property var batches: []
        signal batchStarted(string batchId)
        signal batchFinished(string batchId, int total, int failed)
        signal batchFailed(string batchId, string code, string text)
        function runBatch(keys, options) {
            fake.record("batches.runBatch", [keys, options]);
            return "";
        }
        function runChain(chainId, options) {
            fake.record("batches.runChain", [chainId, options]);
            return "";
        }
        function saveAsChain(keys, name, mode, stopOnFailure) {
            fake.record("batches.saveAsChain", [keys, name, mode, stopOnFailure]);
            return "";
        }
        function stopBatch(batchId) {
            fake.record("batches.stopBatch", [batchId]);
        }
        function refresh() {
            fake.record("batches.refresh", []);
        }
    }

    property QtObject history: QtObject {
        objectName: "fakeHistory"
        property bool available: true
        property string errorText: ""
        property int recordCount: 0
        signal recordAdded(string runId, string key)
        signal statsChanged(var keys)
        signal recordsChanged()
        function stats(key) {
            fake.record("history.stats", [key]);
            return fake.answers.historyStats || ({});
        }
        function mostUsed(n) {
            fake.record("history.mostUsed", [n]);
            return [];
        }
        function recordFor(runId) {
            fake.record("history.recordFor", [runId]);
            return ({});
        }
        function clear(key) {
            fake.record("history.clear", [key]);
        }
        function clearAll() {
            fake.record("history.clearAll", []);
        }
        function refresh() {
            fake.record("history.refresh", []);
        }
    }

    property QtObject logs: QtObject {
        objectName: "fakeLogs"
        property bool available: true
        property string errorText: ""
        property real totalBytes: 0
        signal logsChanged(string itemId)
        function logFiles(itemKey) {
            fake.record("logs.logFiles", [itemKey]);
            return [];
        }
        function clearLogs(itemKey) {
            fake.record("logs.clearLogs", [itemKey]);
        }
        function refresh() {
            fake.record("logs.refresh", []);
        }
    }

    property QtObject safety: QtObject {
        objectName: "fakeSafety"
        property bool available: true
        property string errorText: ""
        signal reportReady(string itemKey)
        signal folderChecked(string folderId, var findings)
        function checkFolder(folderId, path) {
            fake.record("safety.checkFolder", [folderId, path]);
        }
        function findings(itemKey) {
            fake.record("safety.findings", [itemKey]);
            return [];
        }
        function actions(itemKey) {
            fake.record("safety.actions", [itemKey]);
            return [];
        }
        function acknowledge(itemKey, codes) {
            fake.record("safety.acknowledge", [itemKey, codes]);
        }
        function refresh() {
            fake.record("safety.refresh", []);
        }
    }

    property QtObject notifier: QtObject {
        objectName: "fakeNotifier"
        property bool available: true
        property string errorText: ""
        signal showLogRequested(string runId)
        signal showRunsRequested()
        signal showHistoryRequested(string itemKey)
        signal runAgainRequested(string itemKey, var extraArgs, string desktopAction)
        signal stopRequested(string runId)
        signal reopenRequested(string requestId)
        function interactionWaiting(requestId, itemKey, name) {
            fake.record("notifier.interactionWaiting", [requestId, itemKey, name]);
        }
        function refresh() {
            fake.record("notifier.refresh", []);
        }
    }

    property QtObject signatures: QtObject {
        objectName: "fakeSignatures"
        property bool available: true
        property string errorText: ""
        signal stateChanged(string key)
        function state(key) {
            fake.record("signatures.state", [key]);
            return "";
        }
        function details(key) {
            fake.record("signatures.details", [key]);
            return fake.answers.signatureDetails || ({});
        }
        function trustNewKey(key) {
            fake.record("signatures.trustNewKey", [key]);
        }
        function refresh() {
            fake.record("signatures.refresh", []);
        }
    }
}
