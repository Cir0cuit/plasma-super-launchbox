// SPDX-License-Identifier: GPL-2.0-or-later
//
// LaunchFlow — every launch interaction of the widget. Created once per widget by Services.qml;
// lives while the widget lives, also while a panel popup is closed, because KRunner, global
// shortcuts and notifications launch through it with no view.
//
//  * activate(key, visualItem, extra) launches from the view with {source: "ui"} plus extra
//    ({adhoc, forcePrompt, desktopAction}) and remembers the anchor and options per key. Requests
//    from outside the view (instance.launchRequested) pass their options unchanged except
//    skipConfirm, which only this file may set. A launch of a key whose question is still open
//    brings that question back; with other options (another way to run it) it replaces it.
//  * Interactions of the Launcher open one flyout per request (singleInstance, safety/batchSafety,
//    args, confirm/batchConfirm, approveNoPasswd; others are cancelled with a warning). Answers go
//    through launcher.respond, Cancel / Esc / the close button through launcher.cancel. A desktop
//    flyout that hides because it lost the focus does not cancel: the request stays pending and the
//    pending chip reopens it (launcher.reopen re-emits the interaction; the existing flyout is
//    shown again). interactionClosed destroys the flyout.
//  * Visibility: in a panel with the popup closed the popup is expanded first and the flyout opens
//    once the view is visible; after 2 s without that, the flyout opens as a desktop window at the
//    panel icon, and if even that cannot be shown the notifier says that an answer is waiting and
//    the request stays pending. On the desktop the widget is always visible.
//  * Success pulses the item and, in a panel with closePopupOnLaunch, closes the popup when no
//    flyout is open and the launch came from the view. A chain request ends in the Launcher
//    without launched() (BatchRunner runs it): the chain batch's batchStarted counts as its
//    success, matched to the request by the chain's key; failures open the error InfoFlyout.
//    show*Requested signals of the instance open the log, runs and history flyouts.
//  * Editor windows: one per key, raised when open, else created as top-level windows.
//  * Menus (ItemMenu, BatchMenu, the area menu, DropMenu) are created here and built from their
//    entry descriptors by populateMenu(). popupMenus = false skips the QMenu itself (it needs a
//    QApplication, which the QML test runner does not have) and only creates the menu object.
//  * Small inline flyouts: save as chain, confirmation, new/rename group.
//  * Text helpers shared by the delegates and flyouts (relative times, durations, run states), so
//    every plural string is translated in one place with whole sentences.
//  * On destruction every flyout, menu and window is closed and destroyed.
//  Debug logging (cfg.debug) never includes environment values or prompted arguments.

import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.iconthemes as KIconThemes
import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "controls"
import "flyouts"
import "menus"
import "layout.js" as L
import "kinds.js" as K

Item {
    id: flow

    required property var instance
    required property var plasmoidItem
    property string viewingRunId

    /// The widget configuration (Plasmoid.configuration, or a plain object in tests).
    property var cfg: Plasmoid.configuration ?? ({})
    property bool immutable: Plasmoid.immutable === true
    /// True in a panel (Horizontal / Vertical form factor): flyouts open inside the popup.
    property bool inPanel: Plasmoid.formFactor === PlasmaCore.Types.Horizontal
                        || Plasmoid.formFactor === PlasmaCore.Types.Vertical
    /// The full representation (LaunchboxView) while it exists; set by LaunchboxView itself.
    property Item view: null
    /// false: menus are created but not built or opened (tests: QMenu needs a QApplication).
    property bool popupMenus: true
    /// How long to wait for the expanded popup to become visible, in ms.
    property int expandTimeoutMs: 2000
    /// Mode of batches started from the bar or the batch menu (session state, from cfg.batchMode).
    property string batchMode: cfg.batchMode === "sequential" ? "sequential" : "parallel"
    /// Stop-on-failure of sequential batches started from the bar or the batch menu (session state).
    property bool batchStopOnFailure: cfg.batchStopOnFailure !== false
    /// The home directory as a local path (for "~" abbreviations).
    readonly property string homePath: {
        const url = String(StandardPaths.writableLocation(StandardPaths.HomeLocation));
        return url.startsWith("file://") ? decodeURIComponent(url.slice(7)) : url;
    }

    /// Open interaction flyouts by request id (tests inspect it).
    readonly property var interactionFlyouts: d.flyouts
    /// The last menu created (tests inspect it).
    readonly property var currentMenu: d.menu
    /// The single show flyouts (null when not open).
    readonly property var logFlyout: d.logFlyout
    readonly property var historyFlyout: d.historyFlyout
    readonly property var runningFlyout: d.runningFlyout
    readonly property var infoFlyout: d.infoFlyout
    /// The small inline flyout last opened (group / save chain / confirmation).
    readonly property var smallFlyout: d.smallFlyout
    /// Open editor windows by key.
    readonly property var editorWindows: d.windows
    /// Why the last file operation (make executable, copy, move, open) failed; the view shows it until
    /// it is closed.
    property string fileErrorText: ""
    /// True while any flyout of this widget is visible.
    readonly property bool flyoutOpen: d.openCount > 0

    signal launchStarted(string key)
    signal configureRequested()

    visible: false

    QtObject {
        id: d

        property var flyouts: ({})          // requestId → flyout
        property var requests: ({})         // requestId → {key, source}
        property var anchors: ({})          // key → {item, options}
        property var windows: ({})          // key → editor window
        property var menu: null
        property var menuObjects: []        // { root, menu, object } populateMenu created, per target menu
        property var logFlyout: null
        property var historyFlyout: null
        property var runningFlyout: null
        property var infoFlyout: null
        property var smallFlyout: null
        property var uiBatches: ({})        // batchId → true for batches started from the bar / menu
        property var waiting: []            // ensureVisible callbacks
        property int openCount: 0
        property var fileDialog: null

        function log() {
            if (flow.cfg && flow.cfg.debug === true) {
                console.info("SLB flow", Array.prototype.slice.call(arguments).join(" "));
            }
        }

        function viewVisible() {
            return flow.view !== null && flow.view.visible && flow.view.width > 0;
        }

        /// Calls cb(fallback) once the widget can show a flyout.
        function ensureVisible(cb) {
            if (!flow.inPanel) {
                cb(false);
                return;
            }
            if (flow.plasmoidItem && flow.plasmoidItem.expanded && viewVisible()) {
                cb(false);
                return;
            }
            waiting = waiting.concat([cb]);
            if (flow.plasmoidItem) {
                flow.plasmoidItem.expanded = true;
            }
            if (viewVisible()) {
                Qt.callLater(flushWaiting, false);
            } else {
                expandTimer.restart();
            }
        }

        function flushWaiting(fallback) {
            expandTimer.stop();
            const list = waiting;
            waiting = [];
            for (const cb of list) {
                cb(fallback);
            }
        }

        /// The remembered delegate when it is still in the view's viewport, else the view.
        function anchorFor(key) {
            const remembered = anchors[key] ? anchors[key].item : null;
            const item = validAnchor(remembered) ? remembered : itemDelegate(key);
            if (validAnchor(item)) {
                return item;
            }
            return flow.view;
        }

        function itemDelegate(key) {
            const area = flow.view && flow.view.itemArea ? flow.view.itemArea : null;
            return area ? area.delegateFor(key) : null;
        }

        function validAnchor(item) {
            if (!item || !flow.view || !item.visible || item.width <= 0) {
                return false;
            }
            const area = flow.view.itemArea;
            if (!area) {
                return false;
            }
            const p = item.mapToItem(area, item.width / 2, item.height / 2);
            return p.x >= 0 && p.y >= 0 && p.x <= area.width && p.y <= area.height;
        }

        function track(flyoutObject) {
            flyoutObject.opened.connect(() => updateOpenCount());
            flyoutObject.visibleChanged.connect(() => Qt.callLater(updateOpenCount));
            return flyoutObject;
        }

        function updateOpenCount() {
            let n = 0;
            const all = Object.values(flyouts).concat([logFlyout, historyFlyout, runningFlyout, infoFlyout, smallFlyout]);
            for (const f of all) {
                if (f && f.visible) {
                    n++;
                }
            }
            openCount = n;
        }

        function destroyFlyout(f) {
            if (f) {
                f.close();
                f.destroy();
            }
        }

        function interactionComponent(type) {
            switch (type) {
            case "singleInstance":
                return singleInstanceComponent;
            case "safety":
            case "batchSafety":
                return safetyComponent;
            case "args":
                return argsComponent;
            case "confirm":
            case "batchConfirm":
                return confirmComponent;
            case "approveNoPasswd":
                return approveNoPasswdComponent;
            }
            return null;
        }

        /// The options that decide how a request runs, as text (keys in order).
        function optionsText(options) {
            const out = {};
            for (const k of Object.keys(options || {}).sort()) {
                if (k !== "source" && k !== "activationToken" && options[k] !== undefined) {
                    out[k] = options[k];
                }
            }
            return JSON.stringify(out);
        }

        /// The options to remember for a launch of `key`. The Launcher brings an open question of the
        /// key back and keeps the options it was asked with: those stay remembered when they are
        /// the same, else the open question is cancelled, so that the new request gets its own. Only
        /// a question of a launch counts: the one of a batch member or of another part of the widget
        /// (`foreign`) is not brought back by the Launcher, and cancelling it would end the batch.
        function requestOptions(key, options) {
            const open = L.toArray(flow.instance.launcher.pending).find(p => p && !p.foreign && String(p.key) === key);
            if (!open) {
                return options;
            }
            const asked = anchors[key] ? anchors[key].options : {};
            if (optionsText(asked) === optionsText(options)) {
                return asked;
            }
            flow.instance.launcher.cancel(String(open.requestId));
            return options;
        }

        /// Opens a show-flyout of the given component, replacing the previous one in `slot`.
        function showFlyout(slot, component, props, anchorKey) {
            ensureVisible(fallback => {
                destroyFlyout(d[slot]);
                const anchor = fallback ? flow.compactItem() : (anchorKey ? anchorFor(anchorKey) : flow.view);
                const f = component.createObject(flow, Object.assign({
                    instance: flow.instance,
                    flow: flow,
                    visualParent: anchor || flow,
                    inPopup: flow.inPanel && !fallback
                }, props));
                if (!f) {
                    return;
                }
                track(f);
                f.userClosed.connect(() => Qt.callLater(() => {
                    if (d[slot] === f) {
                        d[slot] = null;
                        f.destroy();
                        updateOpenCount();
                    }
                }));
                d[slot] = f;
                f.open();
                updateOpenCount();
            });
        }
    }

    Timer {
        id: expandTimer
        interval: flow.expandTimeoutMs
        onTriggered: d.flushWaiting(true)
    }

    Connections {
        target: flow.view
        ignoreUnknownSignals: true
        function onVisibleChanged() {
            if (d.waiting.length > 0 && d.viewVisible()) {
                Qt.callLater(d.flushWaiting, false);
            }
        }
    }
    onViewChanged: {
        if (d.waiting.length > 0 && d.viewVisible()) {
            Qt.callLater(d.flushWaiting, false);
        }
    }

    // ---- launches ----

    function launcherReady() {
        return instance !== null && instance !== undefined && instance.ready === true && !!instance.launcher;
    }

    function activate(key, visualItem, extra) {
        if (!key || !launcherReady()) {
            return "";
        }
        const options = Object.assign({ source: "ui" }, extra || {});
        delete options.skipConfirm;
        const remembered = d.requestOptions(key, options);
        const anchors = Object.assign({}, d.anchors);
        anchors[key] = { item: visualItem || null, options: remembered };
        d.anchors = anchors;
        d.log("activate", key, JSON.stringify(Object.keys(options)));
        const requestId = instance.launcher.launch(key, options);
        if (requestId) {
            const requests = Object.assign({}, d.requests);
            requests[requestId] = { key: key, source: "ui" };
            d.requests = requests;
        }
        return requestId;
    }

    /// A request from KRunner, a shortcut, a notification or the history.
    function launchFromOutside(key, options) {
        if (!launcherReady()) {
            return "";
        }
        const opts = Object.assign({}, options || {});
        delete opts.skipConfirm;
        if (!opts.source) {
            opts.source = "ui";
        }
        const remembered = d.requestOptions(key, opts);
        const anchors = Object.assign({}, d.anchors);
        anchors[key] = { item: d.itemDelegate(key), options: remembered };
        d.anchors = anchors;
        d.log("launchRequested", key, opts.source);
        const requestId = instance.launcher.launch(key, opts);
        if (requestId) {
            const requests = Object.assign({}, d.requests);
            requests[requestId] = { key: key, source: opts.source };
            d.requests = requests;
        }
        return requestId;
    }

    /// The options remembered for a key's current request (adhoc, forcePrompt, desktopAction…).
    function rememberedOptions(key) {
        return d.anchors[key] ? d.anchors[key].options : {};
    }

    function runBatch(keys, mode, stopOnFailure) {
        if (!launcherReady() || !instance.batches) {
            return "";
        }
        const batchId = instance.batches.runBatch(keys, { mode: mode, stopOnFailure: stopOnFailure === true, source: "ui" });
        if (batchId) {
            const b = Object.assign({}, d.uiBatches);
            b[batchId] = true;
            d.uiBatches = b;
        }
        return batchId;
    }

    // ---- interactions ----

    function handleInteraction(requestId, type, data) {
        const existing = d.flyouts[requestId];
        if (existing) {
            existing.data = data || {};
            d.ensureVisible(fallback => {
                existing.open();
                d.updateOpenCount();
            });
            return;
        }
        const component = d.interactionComponent(type);
        if (!component) {
            console.warn("SLB flow: unknown interaction type", type);
            instance.launcher.cancel(requestId);
            return;
        }
        const key = data && data.key ? String(data.key) : "";
        d.ensureVisible(fallback => {
            if (d.flyouts[requestId]) {
                return;
            }
            const anchor = fallback ? flow.compactItem() : d.anchorFor(key);
            const props = {
                instance: flow.instance,
                flow: flow,
                requestId: requestId,
                type: type,
                data: data || {},
                visualParent: anchor || flow,
                inPopup: flow.inPanel && !fallback
            };
            if (component === safetyComponent) {
                props.immutable = flow.immutable;
            }
            const f = component.createObject(flow, props);
            if (!f) {
                console.warn("SLB flow: could not create the flyout for", type);
                instance.launcher.cancel(requestId);
                return;
            }
            d.track(f);
            f.userClosed.connect(() => instance.launcher.cancel(requestId));
            const flyouts = Object.assign({}, d.flyouts);
            flyouts[requestId] = f;
            d.flyouts = flyouts;
            f.open();
            d.updateOpenCount();
            if (!f.visible && fallback) {
                instance.notifier.interactionWaiting(requestId, key, data && data.name ? String(data.name) : "");
            }
        });
    }

    function closeInteraction(requestId) {
        const f = d.flyouts[requestId];
        const flyouts = Object.assign({}, d.flyouts);
        delete flyouts[requestId];
        d.flyouts = flyouts;
        const req = d.requests[requestId];
        if (req) {
            const requests = Object.assign({}, d.requests);
            delete requests[requestId];
            d.requests = requests;
        }
        if (f) {
            d.destroyFlyout(f);
        }
        d.updateOpenCount();
    }

    function requestSucceeded(requestId, key) {
        d.log("launched", key);
        const req = d.requests[requestId];
        const source = req ? req.source : (d.anchors[key] ? d.anchors[key].options.source : "");
        if (flow.view && flow.view.itemArea) {
            flow.view.itemArea.pulse(key);
        }
        launchStarted(key);
        if (inPanel && cfg.closePopupOnLaunch !== false && !flyoutOpen && source === "ui" && plasmoidItem) {
            plasmoidItem.expanded = false;
        }
        endRequest(requestId, key);
    }

    /// Success of a chain request: the Launcher hands a chain request to BatchRunner and ends it
    /// without launched(), so the chain batch's batchStarted stands in for it. Every request of
    /// that chain key ends here; the newest one decides the source (popup closing).
    function chainStarted(batchId) {
        const list = instance && instance.batches ? (instance.batches.batches || []) : [];
        let chainId = "";
        for (let i = 0; i < list.length; ++i) {
            if (list[i].batchId === batchId) {
                chainId = list[i].chainId || "";
                break;
            }
        }
        if (!chainId) {
            return;
        }
        const key = "chain:" + chainId;
        const ids = Object.keys(d.requests).filter(id => d.requests[id].key === key);
        if (ids.length === 0 && !d.anchors[key]) {
            return; // not started through the Launcher (chain editor, another widget)
        }
        for (let i = 0; i < ids.length - 1; ++i) {
            endRequest(ids[i], "");
        }
        requestSucceeded(ids.length > 0 ? ids[ids.length - 1] : "", key);
    }

    function endRequest(requestId, key) {
        if (requestId && d.requests[requestId]) {
            const requests = Object.assign({}, d.requests);
            delete requests[requestId];
            d.requests = requests;
        }
        if (key && d.anchors[key]) {
            const anchors = Object.assign({}, d.anchors);
            delete anchors[key];
            d.anchors = anchors;
        }
    }

    Connections {
        // interactions only from a ready instance
        target: flow.instance && flow.instance.ready ? flow.instance.launcher : null
        function onInteractionRequested(requestId, type, data) {
            flow.handleInteraction(requestId, type, data);
        }
        function onInteractionClosed(requestId) {
            flow.closeInteraction(requestId);
        }
        function onLaunched(requestId, key, runIds) {
            flow.requestSucceeded(requestId, key);
        }
        function onLaunchFailed(requestId, key, code, text) {
            flow.endRequest(requestId, key);
            flow.showError(code, text, key);
        }
    }

    Connections {
        target: flow.instance
        function onLaunchRequested(key, options) {
            flow.launchFromOutside(key, options);
        }
        function onShowLogRequested(key, runId) {
            flow.showLog(key, runId);
        }
        function onShowRunsRequested() {
            flow.showRuns();
        }
        function onShowHistoryRequested(itemKey) {
            flow.showHistory(itemKey);
        }
        function onFileOperationFailed(op, paths, error) {
            flow.fileOperationFailed(op, L.toArray(paths), error);
        }
    }

    Connections {
        target: flow.instance && flow.instance.ready ? flow.instance.batches : null
        function onBatchStarted(batchId) {
            if (d.uiBatches[batchId]) {
                const b = Object.assign({}, d.uiBatches);
                delete b[batchId];
                d.uiBatches = b;
                flow.instance.items.clearSelection();
            }
            flow.chainStarted(batchId);
        }
        function onBatchFailed(batchId, code, text) {
            if (!code && !text) {
                return; // the user cancelled the batch: nothing to report
            }
            flow.showError(code, text, "");
        }
    }

    // ---- show flyouts ----

    function showLog(key, runId, extraSource) {
        d.showFlyout("logFlyout", logComponent, { key: key || "", runId: runId || "", extraSource: extraSource || null }, key);
    }

    function showHistory(key) {
        d.showFlyout("historyFlyout", historyComponent, { itemKey: key || "", cfg: flow.cfg }, key);
    }

    function showRuns() {
        d.showFlyout("runningFlyout", runningComponent, {}, "");
    }

    function showInfo(key) {
        d.showFlyout("infoFlyout", infoComponent, { mode: "item", key: key, code: "", text: "", immutable: flow.immutable }, key);
    }

    function showError(code, text, key) {
        d.showFlyout("infoFlyout", infoComponent, { mode: "error", key: key || "", code: code || "", text: text || "", immutable: flow.immutable }, key);
    }

    /// A failed file operation: in the flyout that offered "Make Executable" for the file, else in the
    /// view's error message, or in an error flyout when no view can be seen.
    function fileOperationFailed(op, paths, error) {
        if (op === "make-executable") {
            const shown = Object.values(d.flyouts).concat([d.infoFlyout])
                .filter(f => f && f.visible && typeof f.executableFailed === "function" && paths.indexOf(f.key) !== -1 && f.executableFailed(error));
            if (shown.length > 0) {
                return;
            }
        }
        if (d.viewVisible() && (!inPanel || (plasmoidItem && plasmoidItem.expanded))) {
            fileErrorText = error;
        } else {
            showError("", error, "");
        }
    }

    // ---- editors ----

    function editItem(key, page) {
        if (!key) {
            return;
        }
        const existing = d.windows[key];
        if (existing) {
            if (page) {
                existing.showPage(page);
            }
            existing.raise();
            existing.requestActivate();
            return;
        }
        const isChain = String(key).startsWith("chain:");
        openWindow(isChain ? "windows/ChainEditorWindow.qml" : "windows/ItemEditorWindow.qml", key, page || "general");
    }

    function newChain() {
        const existing = d.windows[""];
        if (existing) {
            existing.raise();
            existing.requestActivate();
            return;
        }
        openWindow("windows/ChainEditorWindow.qml", "", "general");
    }

    function openWindow(file, key, page) {
        const component = Qt.createComponent(Qt.resolvedUrl(file), Component.PreferSynchronous);
        if (component.status === Component.Loading) {
            component.statusChanged.connect(() => {
                if (component.status !== Component.Loading) {
                    createWindow(component, key, page);
                }
            });
            return;
        }
        createWindow(component, key, page);
    }

    function createWindow(component, key, page) {
        if (component.status !== Component.Ready) {
            console.warn("SLB flow: editor window not available:", component.errorString());
            return;
        }
        if (d.windows[key]) {
            return;
        }
        const w = component.createObject(null, {
            instance: flow.instance,
            flow: flow,
            key: key,
            page: page,
            readOnly: flow.immutable || (flow.instance.store && flow.instance.store.readOnly === true)
        });
        if (!w) {
            return;
        }
        const windows = Object.assign({}, d.windows);
        windows[key] = w;
        d.windows = windows;
        w.visibleChanged.connect(() => {
            if (!w.visible && d.windows[key] === w) {
                const ws = Object.assign({}, d.windows);
                delete ws[key];
                d.windows = ws;
            }
        });
        w.show();
        w.requestActivate();
    }

    // ---- small flyouts ----

    function saveChain(keys, mode, stopOnFailure) {
        d.showFlyout("smallFlyout", saveChainComponent, {
            keys: keys, mode: mode === "sequential" ? "sequential" : "parallel", stopOnFailure: stopOnFailure !== false
        }, "");
    }

    function confirm(title, text, actionText, onAccepted, destructive) {
        d.showFlyout("smallFlyout", confirmationComponent, {
            title: title, text: text, actionText: actionText, accepted: onAccepted || null, destructive: destructive === true
        }, "");
    }

    /// A new custom group; with keys, those items join it.
    function newGroup(keys) {
        d.showFlyout("smallFlyout", groupComponent, { keys: keys || [], groupId: "" }, "");
    }

    /// Rename / change the icon of a custom group (changeIcon: the focus starts on the icon).
    function editGroup(groupId, changeIcon) {
        const g = L.toArray(instance.store.groups).find(x => x && x.id === groupId);
        if (g) {
            d.showFlyout("smallFlyout", groupComponent, { keys: [], groupId: groupId, initialName: String(g.name), iconName: g.icon || "tag",
                                                              changeIcon: changeIcon === true }, "");
        }
    }

    // ---- menus ----

    function showMenu(component, props, visualParent, x, y) {
        if (d.menu) {
            const old = d.menu;
            d.menu = null;
            d.menuObjects = d.menuObjects.filter(o => o && o.root !== old);   // parented to the old menu: deleted with it
            old.destroy();
        }
        const menu = component.createObject(flow, Object.assign({ instance: flow.instance, flow: flow }, props));
        if (!menu) {
            return null;
        }
        d.menu = menu;
        if (popupMenus) {
            menu.popup(visualParent, x, y);
        } else if (menu.prepare) {
            menu.prepare();
        }
        return menu;
    }

    // The menus and flyouts get immutable / cfg from here: they are created outside the item tree.
    function openItemMenu(key, visualParent, x, y) {
        return showMenu(itemMenuComponent, { mode: "item", key: key, delegate: visualParent, immutable: flow.immutable, cfg: flow.cfg },
                        visualParent, x, y);
    }

    function openAreaMenu(visualParent, x, y) {
        return showMenu(itemMenuComponent, { mode: "area", key: "", immutable: flow.immutable, cfg: flow.cfg }, visualParent, x, y);
    }

    function openBatchMenu(visualParent, x, y) {
        return showMenu(batchMenuComponent, { mode: flow.batchMode, stopOnFailure: flow.batchStopOnFailure, immutable: flow.immutable }, visualParent, x, y);
    }

    function openDropMenu(urls, visualParent, x, y) {
        return showMenu(dropMenuComponent, { urls: urls }, visualParent, x, y);
    }

    /// Builds PlasmaExtras menu items from entry descriptors (see ItemMenu) into `menu`. What an
    /// earlier call built into the same menu is removed first; the bars reuse one menu for several
    /// lists (FilterBar: kind filter, view menu, pending chip; GroupTabs: tab menus). Section headers
    /// are menu items too (a separator with text, which is what QMenu::addSection makes), because a
    /// section added with Menu.addSection() can never be removed again.
    function populateMenu(menu, entries, trigger) {
        const keep = [];
        for (const o of d.menuObjects) {
            if (!o || !o.root || !o.object) {
                continue;               // its menu or the object itself is gone
            }
            if (o.root !== menu) {
                keep.push(o);
                continue;
            }
            if (o.menu) {
                o.menu.removeMenuItem(o.object);
            }
            o.object.destroy();
        }
        const fresh = [];
        buildEntries(menu, entries, trigger, fresh);
        for (const o of fresh) {
            o.root = menu;
        }
        d.menuObjects = keep.concat(fresh);
    }

    function buildEntries(menu, entries, trigger, created) {
        for (const e of entries) {
            if (e.section) {
                const header = menuItemComponent.createObject(menu, { separator: true, text: String(e.text).replace(/&/g, "&&") });
                menu.addMenuItem(header);
                created.push({ object: header, menu: menu });
                continue;
            }
            if (e.separator) {
                const sep = menuItemComponent.createObject(menu, { separator: true });
                menu.addMenuItem(sep);
                created.push({ object: sep, menu: menu });
                continue;
            }
            const item = menuItemComponent.createObject(menu, {
                text: String(e.text).replace(/&/g, "&&"),            // QMenu: "&" marks a mnemonic
                icon: e.icon || "",
                enabled: e.enabled !== false,
                checkable: e.checkable === true,
                checked: e.checked === true
            });
            menu.addMenuItem(item);
            created.push({ object: item, menu: menu });
            if (e.children) {
                const sub = submenuComponent.createObject(item, { visualParent: item.action });
                created.push({ object: sub, menu: null });
                buildEntries(sub, e.children, trigger, created);
            } else if (e.id) {
                const id = e.id;
                item.clicked.connect(() => trigger(id));
            }
            if (e.enabled === false && e.reason) {
                const why = menuItemComponent.createObject(menu, { text: String(e.reason).replace(/&/g, "&&"), enabled: false });
                menu.addMenuItem(why);
                created.push({ object: why, menu: menu });
            }
        }
    }

    Component {
        id: menuItemComponent
        PlasmaExtras.MenuItem {}
    }
    Component {
        id: submenuComponent
        PlasmaExtras.Menu {}
    }

    // ---- other actions ----

    /// The "Add Files…" action.
    function addFiles() {
        if (!d.fileDialog) {
            d.fileDialog = fileDialogComponent.createObject(flow);
        }
        d.fileDialog.open();
    }

    function configure() {
        configureRequested();
        if (typeof Plasmoid.internalAction === "function") {
            const action = Plasmoid.internalAction("configure");
            if (action) {
                action.trigger();
            }
        }
    }

    /// The widget writes only viewMode and sortMode itself.
    function writeConfig(key, value) {
        if (cfg) {
            cfg[key] = value;
        }
    }

    function codeText(code, args) {
        const t = launcherReady() ? instance.launcher.codeText(code, args || []) : "";
        return t !== "" ? t : code;
    }

    /// RunOptions.schema's allowed values of a field ([] when unknown).
    function allowedValues(field) {
        const schema = L.toArray(RunOptions.schema);
        const spec = schema.find(f => f && f.name === field);
        return spec ? L.toArray(spec.allowed) : [];
    }

    /// The compact representation (panel icon) or the view.
    function compactItem() {
        return plasmoidItem && plasmoidItem.compactRepresentationItem ? plasmoidItem.compactRepresentationItem : flow.view;
    }

    // ---- text helpers ----

    function agoText(ms) {
        const a = L.ago(ms, Date.now());
        switch (a.unit) {
        case "now":
            return i18nd(K.domain, "just now");
        case "minutes":
            return i18ndp(K.domain, "%1 minute ago", "%1 minutes ago", a.n);
        case "hours":
            return i18ndp(K.domain, "%1 hour ago", "%1 hours ago", a.n);
        case "days":
            return i18ndp(K.domain, "%1 day ago", "%1 days ago", a.n);
        }
        return new Date(ms).toLocaleDateString(Qt.locale(), Locale.ShortFormat);
    }

    function lastRunText(ms) {
        const a = L.ago(ms, Date.now());
        switch (a.unit) {
        case "now":
            return i18nd(K.domain, "Last run just now");
        case "minutes":
            return i18ndp(K.domain, "Last run %1 minute ago", "Last run %1 minutes ago", a.n);
        case "hours":
            return i18ndp(K.domain, "Last run %1 hour ago", "Last run %1 hours ago", a.n);
        case "days":
            return i18ndp(K.domain, "Last run %1 day ago", "Last run %1 days ago", a.n);
        }
        return i18nd(K.domain, "Last run on %1", new Date(ms).toLocaleDateString(Qt.locale(), Locale.ShortFormat));
    }

    function durationText(ms) {
        const p = L.duration(ms);
        if (!p) {
            return "";
        }
        if (p.h > 0) {
            return i18ndc(K.domain, "duration: hours and minutes", "%1 h %2 min", p.h, p.m);
        }
        if (p.m > 0) {
            return i18ndc(K.domain, "duration: minutes and seconds", "%1 min %2 s", p.m, p.s);
        }
        return i18ndc(K.domain, "duration: seconds", "%1 s", p.s);
    }

    function runStateText(runState, runningCount) {
        if ((runState === "running" || runState === "") && runningCount > 1) {
            return i18ndp(K.domain, "Running (%1 instance)", "Running (%1 instances)", runningCount);
        }
        const label = K.stateLabel(runState === "" ? "running" : runState);
        return label !== "" ? i18nd(K.domain, label) : "";
    }

    // Not Qt.formatDate/Time/DateTime(d, Locale.ShortFormat): there the value
    // of Locale.ShortFormat means Qt.ISODate and prints ISO text.
    function timeText(ms) {
        return new Date(ms).toLocaleTimeString(Qt.locale(), Locale.ShortFormat);
    }

    function dateTimeText(ms) {
        return new Date(ms).toLocaleString(Qt.locale(), Locale.ShortFormat);
    }

    // ---- components ----

    Component {
        id: argsComponent
        ArgsFlyout {}
    }
    Component {
        id: confirmComponent
        ConfirmFlyout {}
    }
    Component {
        id: safetyComponent
        SafetyFlyout {}
    }
    Component {
        id: approveNoPasswdComponent
        ApproveNoPasswdFlyout {}
    }
    Component {
        id: singleInstanceComponent
        SingleInstanceFlyout {}
    }
    Component {
        id: infoComponent
        InfoFlyout {}
    }
    Component {
        id: logComponent
        LogFlyout {}
    }
    Component {
        id: historyComponent
        HistoryFlyout {}
    }
    Component {
        id: runningComponent
        RunningFlyout {}
    }
    Component {
        id: itemMenuComponent
        ItemMenu {}
    }
    Component {
        id: batchMenuComponent
        BatchMenu {}
    }
    Component {
        id: dropMenuComponent
        DropMenu {}
    }
    Component {
        id: saveChainComponent
        SaveChainFlyout {}
    }
    Component {
        id: confirmationComponent
        ConfirmationFlyout {}
    }
    Component {
        id: groupComponent
        GroupFlyout {}
    }
    Component {
        id: fileDialogComponent
        FileDialog {
            fileMode: FileDialog.OpenFiles
            title: i18nd(K.domain, "Add Files to Super Launchbox")
            onAccepted: flow.instance.addFiles(L.toArray(selectedFiles).map(u => String(u)), "link", "")
        }
    }

    // Save as chain.
    component SaveChainFlyout: FlyoutDialog {
        id: saveFlyout
        objectName: "SaveChainFlyout"

        required property var instance
        required property var flow
        property var keys: []
        property string mode: "parallel"
        property bool stopOnFailure: true
        property string errorText: ""

        readonly property string chainName: nameField.text.trim()
        readonly property bool valid: chainName.length >= 1 && chainName.length <= 200

        title: i18nd(K.domain, "Save as Chain")
        iconName: "media-playlist-append"
        widthUnits: 20
        maxHeightUnits: 14
        initialFocusItem: nameField

        function save() {
            if (!valid) {
                return;
            }
            const id = instance.batches.saveAsChain(keys, chainName, mode, mode === "sequential" && stopOnFailure);
            if (id === "") {
                let first = "";
                for (const k of keys) {
                    const row = instance.model.get(k);
                    if (row && row.isChain) {
                        first = String(row.name);
                        break;
                    }
                }
                errorText = flow.codeText("R16", [first]);
                return;
            }
            instance.items.clearSelection();
            close();
        }

        contentItem: ColumnLayout {
            spacing: Kirigami.Units.smallSpacing
            PlasmaComponents3.TextField {
                id: nameField
                objectName: "chainNameField"
                text: i18nd(K.domain, "New Chain")
                maximumLength: 200
                Layout.fillWidth: true
                Accessible.name: i18ndc(K.domain, "@label", "Name")
                Component.onCompleted: selectAll()
            }
            PlasmaComponents3.RadioButton {
                objectName: "parallelButton"
                text: i18ndc(K.domain, "@option:radio", "All at once")
                checked: saveFlyout.mode !== "sequential"
                onToggled: if (checked) saveFlyout.mode = "parallel"
            }
            PlasmaComponents3.RadioButton {
                objectName: "sequentialButton"
                text: i18ndc(K.domain, "@option:radio", "One after another")
                checked: saveFlyout.mode === "sequential"
                onToggled: if (checked) saveFlyout.mode = "sequential"
            }
            PlasmaComponents3.CheckBox {
                objectName: "stopOnFailureBox"
                visible: saveFlyout.mode === "sequential"
                text: i18ndc(K.domain, "@option:check", "Stop at the first failure")
                checked: saveFlyout.stopOnFailure
                onToggled: saveFlyout.stopOnFailure = checked
            }
            HintMessage {
                objectName: "saveChainError"
                visible: saveFlyout.errorText !== ""
                type: "error"
                text: saveFlyout.errorText
            }
        }
        footer: RowLayout {
            PlasmaComponents3.Button {
                objectName: "saveButton"
                text: i18ndc(K.domain, "@action:button", "Save")
                icon.name: "document-save"
                highlighted: true
                enabled: saveFlyout.valid
                onClicked: saveFlyout.save()
            }
            PlasmaComponents3.Button {
                text: i18ndc(K.domain, "@action:button", "Cancel")
                icon.name: "dialog-cancel"
                onClicked: saveFlyout.dismiss()
            }
        }
    }

    // Confirmation.
    component ConfirmationFlyout: FlyoutDialog {
        id: confirmationFlyout
        objectName: "ConfirmationFlyout"

        required property var instance
        required property var flow
        property string text
        property string actionText
        property var accepted: null
        property bool destructive: false

        iconName: destructive ? "dialog-warning" : "dialog-question"
        widthUnits: 20
        maxHeightUnits: 14

        function accept() {
            const fn = accepted;
            close();
            if (typeof fn === "function") {
                fn();
            }
        }

        contentItem: ColumnLayout {
            PlasmaComponents3.Label {
                objectName: "confirmationText"
                text: confirmationFlyout.text
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
        }
        footer: RowLayout {
            PlasmaComponents3.Button {
                objectName: "acceptButton"
                text: confirmationFlyout.actionText
                icon.name: confirmationFlyout.destructive ? "edit-delete" : "dialog-ok"
                highlighted: true
                Kirigami.Theme.colorSet: confirmationFlyout.destructive ? Kirigami.Theme.Complementary : Kirigami.Theme.Button
                palette.buttonText: confirmationFlyout.destructive ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
                onClicked: confirmationFlyout.accept()
            }
            PlasmaComponents3.Button {
                objectName: "cancelButton"
                text: i18ndc(K.domain, "@action:button", "Cancel")
                icon.name: "dialog-cancel"
                onClicked: confirmationFlyout.dismiss()
            }
        }
    }

    // New group / rename.
    component GroupFlyout: FlyoutDialog {
        id: groupFlyout
        objectName: "GroupFlyout"

        required property var instance
        required property var flow
        property var keys: []
        property string groupId: ""
        property string initialName: ""
        property string iconName: "tag"
        property bool changeIcon: false
        property var iconDialog: null

        readonly property string groupName: nameField.text.trim()
        readonly property string problem: {
            if (groupName.length < 1) {
                return i18nd(K.domain, "Enter a name.");
            }
            if (groupName.length > 100) {
                return i18nd(K.domain, "The name is too long.");
            }
            const lower = groupName.toLowerCase();
            for (const g of L.toArray(instance.store.groups)) {
                if (g && g.id !== groupId && String(g.name).toLowerCase() === lower) {
                    return i18nd(K.domain, "A group with this name already exists.");
                }
            }
            return "";
        }

        title: groupId === "" ? i18nd(K.domain, "New Group") : i18nd(K.domain, "Edit Group")
        widthUnits: 20
        maxHeightUnits: 14
        initialFocusItem: changeIcon ? iconButton : nameField

        function accept() {
            if (problem !== "") {
                return;
            }
            if (groupId === "") {
                const id = instance.store.addGroup(groupName, iconName);
                if (id !== "" && keys.length > 0) {
                    instance.store.setGroupMembership(keys, id, true);
                }
            } else {
                instance.store.renameGroup(groupId, groupName, iconName);
            }
            close();
        }

        function chooseIcon() {
            if (!iconDialog) {
                iconDialog = iconDialogComponent.createObject(groupFlyout);
            }
            if (iconDialog) {
                iconDialog.open();
            }
        }

        property Component iconDialogComponent: Component {
            KIconThemes.IconDialog {
                onAccepted: groupFlyout.iconName = iconName
            }
        }

        contentItem: ColumnLayout {
            spacing: Kirigami.Units.smallSpacing
            RowLayout {
                Layout.fillWidth: true
                PlasmaComponents3.Button {
                    id: iconButton
                    objectName: "iconButton"
                    icon.name: groupFlyout.iconName
                    display: PlasmaComponents3.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Change Icon…")
                    Accessible.name: text
                    PlasmaComponents3.ToolTip.text: text
                    PlasmaComponents3.ToolTip.visible: hovered
                    onClicked: groupFlyout.chooseIcon()
                }
                PlasmaComponents3.TextField {
                    id: nameField
                    objectName: "groupNameField"
                    text: groupFlyout.initialName
                    placeholderText: i18ndc(K.domain, "@info:placeholder", "Group name")
                    maximumLength: 100
                    Layout.fillWidth: true
                }
            }
            PlasmaComponents3.Label {
                objectName: "groupProblem"
                visible: groupFlyout.problem !== "" && nameField.text !== ""
                text: groupFlyout.problem
                textFormat: Text.PlainText
                color: Kirigami.Theme.negativeTextColor
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
        }
        footer: RowLayout {
            PlasmaComponents3.Button {
                objectName: "okButton"
                text: i18ndc(K.domain, "@action:button", "OK")
                icon.name: "dialog-ok"
                highlighted: true
                enabled: groupFlyout.problem === ""
                onClicked: groupFlyout.accept()
            }
            PlasmaComponents3.Button {
                text: i18ndc(K.domain, "@action:button", "Cancel")
                icon.name: "dialog-cancel"
                onClicked: groupFlyout.dismiss()
            }
        }
    }

    Component.onDestruction: {
        expandTimer.stop();
        for (const id in d.flyouts) {
            d.destroyFlyout(d.flyouts[id]);
        }
        for (const slot of ["logFlyout", "historyFlyout", "runningFlyout", "infoFlyout", "smallFlyout"]) {
            d.destroyFlyout(d[slot]);
        }
        for (const k in d.windows) {
            const w = d.windows[k];
            if (w) {
                w.close();
                w.destroy();
            }
        }
        if (d.menu) {
            d.menu.destroy();
        }
    }
}
