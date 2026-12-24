// SPDX-License-Identifier: GPL-2.0-or-later
//
// ChainEditorWindow — edit or create a chain: the same window frame and draft rules as the item
// editor (ItemEditorWindow), with `key` = "chain:<id>" or "" for a new chain.
//
// Contract:
//  * The draft has two parts: the chain (the ChainDef JSON, from store.chains) and the chain's
//    override (hidden, pinned, groups, shortcut, runAtLogin and the chain fields of the run
//    settings). dirty = either part differs from what was loaded.
//  * CE-1 name (1…200), icon, mode (one after another / all at once), "Stop at the first failure"
//    and the window choice (background / one terminal window), both for sequential chains only.
//  * CE-2 the steps: drag handle and Move Up / Move Down / Remove, icon and name of the step's
//    item (a missing item is a warning line), a marker for steps with their own arguments and for
//    steps that run as administrator; for the selected step "Use these arguments for this step"
//    with a StringListEditor (unchecked: the step uses the item's own arguments).
//  * CE-3 "Add Items…": a searchable, checkable list of the widget's items (no chains); "Add"
//    appends the checked keys in list order; a key may be added more than once.
//  * CE-4 no steps or more than 64 → OK and Apply disabled with the reason; a missing step → error
//    line; a root step → info line (plus the N04 note for a terminal window).
//  * CE-5 options: Pinned, Hidden, Groups, Shortcut and Run at login as in the item editor (its
//    shared inline components) and a RunSettingsForm restricted to the chain fields.
//  * CE-6 saving: a new chain → store.addChain(name, keys, mode, stopOnFailure) and then
//    store.updateChain(id, {name, icon, steps, mode, stopOnFailure, window}); an existing chain →
//    store.updateChain. Then the override fields through store.setOverrideField("chain:" + id, …)
//    as in the item editor. "Delete Chain…" asks, then store.removeChain(id) and closes.
//  * Names, paths and arguments are plain text.
//  * Keys as in the item editor: the first field of the page has the focus on open and on
//    Ctrl+PgUp/PgDown; Enter triggers OK (only while it is enabled; Close when read-only), Esc
//    Cancel, Ctrl+S Apply; Enter, Ctrl+S, another page and every change of the step list or of the
//    selected step first commit the text field being edited.
//  * A step is missing when model.get(key) has no roles (ItemModel::get returns {} for an unknown
//    key, which is truthy in QML; J.modelRow).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.kitemmodels as KItemModels
import org.kde.iconthemes as KIconThemes

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls
import "../forms" as Forms

Window {
    id: win

    required property var instance
    required property var flow
    required property string key
    property string page: "general"
    property bool readOnly: false
    /// The widget's global shortcuts setting (ShortcutEditor).
    property bool shortcutsEnabled: !(flow && flow.cfg && flow.cfg.shortcutsEnabled === false)
    /// The same setting as the widget runs with now: a settings page may pass an unsaved shortcutsEnabled.
    property bool shortcutsApplied: shortcutsEnabled

    property var options: RunOptions
    property bool destroyOnClose: true

    // Only what a chain run uses of its own (BatchRunner::runChain). The terminal, what happens to
    // its window, the time to stop and "only one instance" are taken from the steps' own settings,
    // so they are not offered here.
    readonly property var chainFields: ["confirmBeforeRun", "notify", "notifyMinDurationSec"]
    // Of these, what counts for a chain only when the chain sets it itself: a widget default for
    // "Ask before running" or for the shortest run that is announced is meant for single items and
    // does not reach a chain (its steps ask for themselves). So the form does not show such a
    // default as the chain's inherited value. "Notify when it ends" is inherited as for an item.
    readonly property var ownFields: ["confirmBeforeRun", "notifyMinDurationSec"]
    readonly property int maxSteps: 64

    // ---- the override API used by the item editor's shared components ----
    readonly property var store: instance ? instance.store : null
    readonly property var row: d.row
    readonly property string itemKey: d.chainId !== "" ? "chain:" + d.chainId : ""
    readonly property var overrideDraft: d.override
    readonly property bool effectiveReadOnly: readOnly || (store !== null && store.readOnly === true)
    readonly property bool effectiveRoot: false
    readonly property bool isNew: d.chainId === ""

    readonly property bool dirty: J.stable(d.chain) !== J.stable(d.originalChain) || J.stable(d.override) !== J.stable(d.originalOverride)
    readonly property var steps: J.toArray(d.chain.steps)
    readonly property bool sequential: d.chain.mode !== "parallel"
    readonly property string blockReason: {
        const name = String(d.chain.name || "").trim();
        if (name.length < 1 || name.length > 200) {
            return i18nd(K.domain, "Enter a name of 1 to 200 characters.");
        }
        if (steps.length === 0) {
            return i18nd(K.domain, "Add at least one item.");
        }
        if (steps.length > maxSteps) {
            return i18nd(K.domain, "A chain can have at most %1 steps.", maxSteps);
        }
        return "";
    }
    readonly property bool hasMissing: d.stepInfo.some(s => s.missing)
    readonly property bool hasRoot: d.stepInfo.some(s => s.root)
    readonly property bool hasUntrusted: d.stepInfo.some(s => s.untrusted)
    readonly property bool runsInTerminal: d.chain.window === "terminal"
    readonly property string currentPage: (page === "options" || page === "shortcut") ? "options" : "chain"

    function setOverrideDraftField(field, value) {
        d.override = J.set(d.override, field, value);
        recomputeTimer.restart();
    }

    function setChainField(field, value) {
        d.chain = J.set(d.chain, field, value);
        if (field === "steps") {
            refreshSteps();
        }
    }

    function setSettings(v) {
        setOverrideDraftField("settings", (v && Object.keys(v).length > 0) ? v : undefined);
    }

    /// Reads both parts into the draft.
    function load() {
        const id = d.chainId;
        let chain = null;
        for (const c of J.toArray(store ? store.chains : [])) {
            if (c && c.id === id) {
                chain = J.parse(J.stringify(c), {});
            }
        }
        if (!chain) {
            chain = { name: i18nd(K.domain, "New Chain"), icon: "", steps: [], mode: "sequential", stopOnFailure: true, window: "background" };
            if (id !== "") {
                chain.id = id;
            }
        }
        d.originalChain = chain;
        d.chain = J.clone(chain);
        d.originalOverride = id !== "" && store ? J.parse(J.stringify(store.override("chain:" + id)), {}) : {};
        d.override = J.clone(d.originalOverride);
        d.outsideChange = false;
        d.errorText = "";
        readContext();
        refreshSteps();
        recompute();
    }

    function readContext() {
        if (!instance) {
            return;
        }
        d.row = itemKey !== "" ? J.modelRow(instance.model, itemKey) : null;
        d.layers = store && itemKey !== "" ? J.parse(J.stringify(store.layersFor(itemKey)), {}) : { global: store ? J.clone(store.runDefaults) : {} };
        const inherited = itemKey !== "" ? J.parse(J.stringify(instance.inheritedSettings(itemKey)), {})
                                         : J.parse(J.stringify(options.resolve(d.layers.global || {}, {}, {}, "chain")), {});
        const builtin = options.builtinDefaults || {};
        for (const field of ownFields) {
            inherited[field] = builtin[field];
        }
        d.inherited = inherited;
    }

    /// The widget defaults as a chain takes them: without its ownFields.
    function chainDefaults() {
        const global = J.isObject(d.layers.global) ? J.clone(d.layers.global) : {};
        for (const field of ownFields) {
            delete global[field];
        }
        return global;
    }

    function recompute() {
        const settings = J.isObject(d.override.settings) ? d.override.settings : {};
        const res = options.resolveLayers({ global: chainDefaults(), preset: {}, sidecar: {}, item: settings, adhoc: {} }, "chain");
        d.res = {
            effective: J.isObject(res && res.effective) ? res.effective : {},
            provenance: J.isObject(res && res.provenance) ? res.provenance : {}
        };
    }

    /// Step rows from the model (imperative: model.get is an invokable).
    function refreshSteps() {
        const out = [];
        for (const s of steps) {
            const r = instance ? J.modelRow(instance.model, String(s.key)) : null;
            out.push({
                key: String(s.key),
                missing: !r,
                name: r ? String(r.name || s.key) : String(s.key),
                icon: r ? String(r.iconSource || r.iconFallback || "application-x-executable") : "dialog-warning",
                root: r ? r.runAsRoot === true : false,
                untrusted: r ? r.untrustedLauncher === true : false,
                hasArgs: s.args !== undefined
            });
        }
        d.stepInfo = out;
        if (d.selected >= out.length) {
            d.selected = out.length - 1;
        }
    }

    // d.selected is an index: it stays with its step when the list changes. The arguments still
    // being typed belong to the selected step, so they are stored before the selection or the list
    // changes.

    function selectStep(index) {
        leaveField();
        d.selected = index;
    }

    function moveStep(from, to) {
        if (to < 0 || to >= steps.length || from < 0 || from >= steps.length) {
            return;
        }
        leaveField();
        setChainField("steps", J.move(steps, from, to));
        if (d.selected === from) {
            d.selected = to;
        } else if (from < d.selected && to >= d.selected) {
            d.selected -= 1;
        } else if (from > d.selected && to <= d.selected) {
            d.selected += 1;
        }
    }

    function removeStep(index) {
        leaveField();
        const next = J.removeAt(steps, index);
        if (index === d.selected) {
            d.selected = -1;
        } else if (index < d.selected) {
            d.selected -= 1;
        }
        setChainField("steps", next);
    }

    function addSteps(keys) {
        leaveField();
        const added = J.toArray(keys).map(k => ({ key: String(k) }));
        setChainField("steps", steps.concat(added));
    }

    function setStepArgs(index, args) {
        const step = steps[index];
        if (!step) {
            return;
        }
        setChainField("steps", J.replaceAt(steps, index, J.set(step, "args", args)));
    }

    /// One store write; returns the refusal text or "". The store clears errorText at the start of
    /// each mutation, so a repeated refusal with the same text still shows (writeError, set from
    /// errorTextChanged); a store that does not clear it is caught by the comparison.
    function storeWrite(fn) {
        const before = String(store.errorText || "");
        d.writeError = "";
        const result = fn();
        const after = String(store.errorText || "");
        return {
            result: result,
            refusal: d.writeError !== "" ? d.writeError : (after !== "" && after !== before ? after : "")
        };
    }

    /// CE-6: true when everything was written.
    function apply() {
        if (effectiveReadOnly || !store || blockReason !== "") {
            return false;
        }
        d.errorText = "";
        d.writing = true;
        try {
            return applyWrites();
        } finally {
            d.writing = false;
        }
    }

    function applyWrites() {
        const chain = {
            name: String(d.chain.name).trim(),
            icon: String(d.chain.icon || ""),
            steps: steps.map(s => s.args !== undefined ? { key: String(s.key), args: J.toArray(s.args) } : { key: String(s.key) }),
            mode: d.chain.mode === "parallel" ? "parallel" : "sequential",
            stopOnFailure: d.chain.stopOnFailure !== false,
            window: d.chain.window === "terminal" ? "terminal" : "background"
        };
        let id = d.chainId;
        if (id === "") {
            const added = storeWrite(() => store.addChain(chain.name, chain.steps.map(s => s.key), chain.mode, chain.stopOnFailure));
            id = String(added.result || "");
            if (id === "") {
                d.errorText = added.refusal || String(store.errorText || "") || i18nd(K.domain, "The chain could not be saved.");
                return false;
            }
            d.chainId = id;
        }
        const updated = storeWrite(() => store.updateChain(id, chain));
        if (updated.refusal !== "") {
            d.errorText = updated.refusal;
            return false;
        }
        const changes = J.overrideDiff(d.originalOverride, d.override);
        for (const c of changes) {
            const written = storeWrite(() => store.setOverrideField("chain:" + id, c.field, c.value));
            if (written.refusal !== "") {
                d.errorText = written.refusal;
                return false;
            }
        }
        load();
        return true;
    }

    function ok() {
        if (effectiveReadOnly || !dirty || apply()) {
            d.discarding = true;
            close();
        }
    }

    function cancel() {
        if (dirty && !effectiveReadOnly) {
            discardDialog.open();
        } else {
            d.discarding = true;
            close();
        }
    }

    /// Every change of the page: the old page is destroyed with its fields, so the text still being
    /// typed goes to the draft first.
    function showPage(id) {
        commitEdits();
        page = id;
    }

    function switchPage(target) {
        showPage(target);
        Qt.callLater(focusFirstField);
    }

    // ---- keys: first field focused on open, Enter = OK, Esc = Cancel ----

    /// The first visible, enabled item under `root` that takes focus with Tab (depth first), or null.
    function firstFocusable(root) {
        if (!root || !root.visible || !root.enabled) {
            return null;
        }
        if (root.activeFocusOnTab === true) {
            return root;
        }
        for (const child of J.toArray(root.children)) {
            const f = firstFocusable(child);
            if (f) {
                return f;
            }
        }
        return null;
    }

    /// Focus goes to the first field of the shown page, else to the page list.
    function focusFirstField() {
        const f = firstFocusable(pageLoader.item);
        (f ? f : pageView).forceActiveFocus(Qt.TabFocusReason);
    }

    /// Text fields write to the draft on editingFinished; taking the focus away and giving it back
    /// emits it, so a value still being typed is part of the draft before Apply or OK.
    function commitEdits() {
        const f = activeFocusItem;
        if (f && f !== focusSink) {
            focusSink.forceActiveFocus();
            f.forceActiveFocus();
        }
    }

    /// As commitEdits(), where the field itself goes away or shows another step afterwards: the focus
    /// goes to the page list instead of back into it.
    function leaveField() {
        if (activeFocusItem instanceof TextInput) {
            pageView.forceActiveFocus();
        }
    }

    /// Enter: the default button (OK while it is enabled, or Close when read-only).
    function triggerDefault() {
        if (effectiveReadOnly) {
            cancel();
            return;
        }
        commitEdits();
        if (blockReason === "") {
            ok();
        }
    }

    flags: Qt.Window
    modality: Qt.NonModal
    title: isNew ? i18ndc(K.domain, "@title:window", "New Chain — Super Launchbox")
                 : i18nd(K.domain, "Edit %1 — Super Launchbox", String(d.originalChain.name || ""))
    width: Kirigami.Units.gridUnit * 46
    height: Kirigami.Units.gridUnit * 34
    minimumWidth: Kirigami.Units.gridUnit * 32
    minimumHeight: Kirigami.Units.gridUnit * 24
    color: Kirigami.Theme.backgroundColor

    QtObject {
        id: d

        property string chainId: win.key.startsWith("chain:") ? win.key.slice(6) : ""
        property var originalChain: ({})
        property var chain: ({})
        property var originalOverride: ({})
        property var override: ({})
        property var row: null
        property var layers: ({})
        property var inherited: ({})
        property var res: ({ effective: {}, provenance: {} })
        property var stepInfo: []
        property int selected: -1
        property bool outsideChange: false
        property bool discarding: false
        property string errorText: ""
        // apply() is writing: refusals and change signals of these writes are its own (CE-6).
        property bool writing: false
        property string writeError: ""
        property var addChecked: ({})
        readonly property var addSource: {
            const inst = win.instance;
            if (inst && inst.model && typeof inst.model.rowCount === "function") {
                return inst.model;
            }
            if (inst && inst.items && typeof inst.items.get === "function" && inst.items.count !== undefined) {
                return inst.items;
            }
            return null;
        }
    }

    Timer {
        id: recomputeTimer
        interval: 100
        onTriggered: win.recompute()
    }

    Component.onCompleted: {
        load();
        if (visible) {
            Qt.callLater(focusFirstField);
        }
    }

    onClosing: close => {
        if (!d.discarding && dirty && !effectiveReadOnly) {
            close.accepted = false;
            discardDialog.open();
            return;
        }
        d.discarding = false;
    }
    onVisibleChanged: {
        if (visible) {
            Qt.callLater(focusFirstField);
        } else if (destroyOnClose) {
            Qt.callLater(() => win.destroy());
        }
    }

    Connections {
        target: win.store
        ignoreUnknownSignals: true
        function onChainsChanged() {
            if (win.isNew || d.writing) {
                return; // apply()'s own writes are not a change made elsewhere
            }
            if (!win.dirty) {
                win.load();
            } else {
                d.outsideChange = true;
            }
        }
        function onOverridesChanged(keys) {
            const list = J.toArray(keys);
            if (win.isNew || d.writing || (list.length > 0 && list.indexOf(win.itemKey) === -1)) {
                return;
            }
            if (!win.dirty) {
                win.load();
            } else {
                d.outsideChange = true;
            }
        }
        function onRunDefaultsChanged() {
            win.readContext();
            recomputeTimer.restart();
        }
        function onErrorTextChanged() {
            const text = String(win.store.errorText || "");
            if (d.writing && text !== "") {
                d.writeError = text;
            }
        }
    }

    Shortcut {
        sequence: "Ctrl+S"
        enabled: !win.effectiveReadOnly
        onActivated: {
            win.commitEdits();
            win.apply();
        }
    }
    Shortcut {
        sequence: "Escape"
        onActivated: win.cancel()
    }
    Shortcut {
        sequence: "Ctrl+PgUp"
        onActivated: win.switchPage("general")
    }
    Shortcut {
        sequence: "Ctrl+PgDown"
        onActivated: win.switchPage("options")
    }

    // Takes the focus for a moment in commitEdits().
    Item {
        id: focusSink
        objectName: "focusSink"
    }

    QQC2.Pane {
        anchors.fill: parent
        padding: Kirigami.Units.largeSpacing
        // Enter that no control used (text fields pass it on after editingFinished; text areas,
        // open combo popups and the window's dialogs keep it) triggers the default button.
        Keys.onReturnPressed: win.triggerDefault()
        Keys.onEnterPressed: win.triggerDefault()
        Kirigami.Theme.colorSet: Kirigami.Theme.Window
        Kirigami.Theme.inherit: false

        ColumnLayout {
            anchors.fill: parent
            spacing: Kirigami.Units.smallSpacing

            RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Layout.fillWidth: true
                Kirigami.Icon {
                    source: d.chain.icon ? String(d.chain.icon) : "media-playlist-play"
                    Layout.preferredWidth: Kirigami.Units.iconSizes.large
                    Layout.preferredHeight: Kirigami.Units.iconSizes.large
                }
                Kirigami.Heading {
                    level: 3
                    text: String(d.chain.name || "")
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
                Controls.KindChip {
                    kind: "chain"
                }
            }

            Kirigami.InlineMessage {
                objectName: "readOnlyMessage"
                visible: win.effectiveReadOnly
                type: Kirigami.MessageType.Warning
                text: win.store && win.store.readOnly ? i18nd(K.domain, "These settings were written by a newer version and cannot be changed here.")
                                                      : i18nd(K.domain, "The widget is locked, so its settings cannot be changed.")
                Layout.fillWidth: true
            }
            Kirigami.InlineMessage {
                objectName: "outsideChangeMessage"
                visible: d.outsideChange
                type: Kirigami.MessageType.Warning
                text: i18nd(K.domain, "The settings of this item were changed elsewhere.")
                Layout.fillWidth: true
                actions: [
                    Kirigami.Action {
                        text: i18ndc(K.domain, "@action:button", "Reload")
                        onTriggered: win.load()
                    },
                    Kirigami.Action {
                        text: i18ndc(K.domain, "@action:button", "Keep My Changes")
                        onTriggered: {
                            for (const c of J.toArray(win.store.chains)) {
                                if (c && c.id === d.chainId) {
                                    d.originalChain = J.parse(J.stringify(c), {});
                                }
                            }
                            d.originalOverride = J.parse(J.stringify(win.store.override(win.itemKey)), {});
                            d.outsideChange = false;
                        }
                    }
                ]
            }
            Kirigami.InlineMessage {
                objectName: "errorMessage"
                visible: d.errorText !== ""
                type: Kirigami.MessageType.Error
                text: J.plainForAutoText(d.errorText)
                Layout.fillWidth: true
            }

            RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Layout.fillWidth: true
                Layout.fillHeight: true

                ListView {
                    id: pageView
                    objectName: "editorPages"
                    model: [
                        { id: "general", label: i18ndc(K.domain, "@title:tab editor page", "Chain"), icon: "media-playlist-play" },
                        { id: "options", label: i18ndc(K.domain, "@title:tab editor page", "Options"), icon: "configure" }
                    ]
                    currentIndex: win.currentPage === "options" ? 1 : 0
                    clip: true
                    Layout.preferredWidth: Kirigami.Units.gridUnit * 10
                    Layout.fillHeight: true
                    delegate: QQC2.ItemDelegate {
                        required property var modelData
                        objectName: "page-" + modelData.id
                        width: ListView.view.width
                        text: modelData.label
                        icon.name: modelData.icon
                        highlighted: ListView.isCurrentItem
                        onClicked: win.showPage(modelData.id)
                    }
                }

                QQC2.ScrollView {
                    id: scroll
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    contentWidth: availableWidth

                    Loader {
                        id: pageLoader
                        objectName: "pageLoader"
                        width: scroll.availableWidth
                        sourceComponent: win.currentPage === "options" ? optionsPage : chainPage
                    }
                }
            }

            // ---- CE-4 ----
            Controls.HintMessage {
                objectName: "blockReason"
                visible: win.blockReason !== ""
                type: "warning"
                text: win.blockReason
                Layout.fillWidth: true
            }
            Controls.HintMessage {
                objectName: "missingStep"
                visible: win.hasMissing
                type: "error"
                text: i18nd(K.domain, "The chain cannot start while a step is missing.")
                Layout.fillWidth: true
            }
            Controls.HintMessage {
                objectName: "rootStep"
                visible: win.hasRoot
                type: "info"
                text: i18nd(K.domain, "Steps that run as administrator share one password prompt when the chain starts.")
                Layout.fillWidth: true
            }
            Controls.HintMessage {
                objectName: "rootTerminalNote"
                visible: win.hasRoot && win.sequential && d.chain.window === "terminal"
                type: "info"
                text: win.options.noteText("N04")
                Layout.fillWidth: true
            }

            RowLayout {
                Layout.fillWidth: true
                QQC2.Button {
                    objectName: "deleteChain"
                    visible: !win.isNew && !win.effectiveReadOnly
                    icon.name: "edit-delete"
                    text: i18ndc(K.domain, "@action:button", "Delete Chain…")
                    onClicked: deleteDialog.open()
                }
                Item {
                    Layout.fillWidth: true
                }
                QQC2.Button {
                    objectName: "cancelButton"
                    visible: !win.effectiveReadOnly
                    icon.name: "dialog-cancel"
                    text: i18ndc(K.domain, "@action:button", "Cancel")
                    onClicked: win.cancel()
                }
                QQC2.Button {
                    objectName: "applyButton"
                    visible: !win.effectiveReadOnly
                    enabled: win.dirty && win.blockReason === ""
                    icon.name: "dialog-ok-apply"
                    text: i18ndc(K.domain, "@action:button", "Apply")
                    onClicked: {
                        win.commitEdits();
                        win.apply();
                    }
                }
                QQC2.Button {
                    objectName: "okButton"
                    visible: !win.effectiveReadOnly
                    enabled: win.blockReason === ""
                    icon.name: "dialog-ok"
                    text: i18ndc(K.domain, "@action:button", "OK")
                    onClicked: {
                        win.commitEdits();
                        win.ok();
                    }
                }
                QQC2.Button {
                    objectName: "closeButton"
                    visible: win.effectiveReadOnly
                    icon.name: "window-close"
                    text: i18ndc(K.domain, "@action:button", "Close")
                    onClicked: win.cancel()
                }
            }
        }
    }

    // ---- CE-1 … CE-3 ----

    Component {
        id: chainPage

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            Kirigami.FormLayout {
                Layout.fillWidth: true

                QQC2.TextField {
                    objectName: "chainName"
                    Kirigami.FormData.label: i18nd(K.domain, "Name:")
                    enabled: !win.effectiveReadOnly
                    text: String(d.chain.name || "")
                    maximumLength: 200
                    onTextEdited: win.setChainField("name", text)
                }
                RowLayout {
                    Kirigami.FormData.label: i18nd(K.domain, "Icon:")
                    enabled: !win.effectiveReadOnly
                    QQC2.Button {
                        objectName: "chainIcon"
                        icon.name: d.chain.icon ? String(d.chain.icon) : "media-playlist-play"
                        text: i18ndc(K.domain, "@action:button", "Choose…")
                        onClicked: iconDialog.open()
                    }
                    QQC2.Button {
                        text: i18ndc(K.domain, "@action:button", "Default")
                        enabled: String(d.chain.icon || "") !== ""
                        onClicked: win.setChainField("icon", "")
                    }
                }
                // The mode and window radios share one parent: without their own groups they would
                // form one exclusive group, and choosing a window would clear the mode.
                QQC2.ButtonGroup {
                    id: modeGroup
                }
                QQC2.ButtonGroup {
                    id: windowGroup
                }
                QQC2.RadioButton {
                    objectName: "modeSequential"
                    QQC2.ButtonGroup.group: modeGroup
                    Kirigami.FormData.label: i18nd(K.domain, "Run the steps:")
                    enabled: !win.effectiveReadOnly
                    text: i18ndc(K.domain, "@option:radio chain mode", "One after another")
                    checked: win.sequential
                    onToggled: if (checked) win.setChainField("mode", "sequential")
                }
                QQC2.RadioButton {
                    objectName: "modeParallel"
                    QQC2.ButtonGroup.group: modeGroup
                    enabled: !win.effectiveReadOnly
                    text: i18ndc(K.domain, "@option:radio chain mode", "All at once")
                    checked: !win.sequential
                    onToggled: if (checked) win.setChainField("mode", "parallel")
                }
                QQC2.CheckBox {
                    objectName: "stopOnFailure"
                    visible: win.sequential
                    enabled: !win.effectiveReadOnly
                    text: i18nd(K.domain, "Stop at the first failure")
                    checked: d.chain.stopOnFailure !== false
                    onToggled: win.setChainField("stopOnFailure", checked)
                }
                QQC2.RadioButton {
                    objectName: "windowBackground"
                    QQC2.ButtonGroup.group: windowGroup
                    visible: win.sequential
                    Kirigami.FormData.label: i18nd(K.domain, "Window:")
                    enabled: !win.effectiveReadOnly
                    text: i18ndc(K.domain, "@option:radio chain window", "In the background")
                    checked: d.chain.window !== "terminal"
                    onToggled: if (checked) win.setChainField("window", "background")
                }
                QQC2.RadioButton {
                    objectName: "windowTerminal"
                    QQC2.ButtonGroup.group: windowGroup
                    visible: win.sequential
                    enabled: !win.effectiveReadOnly
                    text: i18ndc(K.domain, "@option:radio chain window", "In one terminal window")
                    checked: d.chain.window === "terminal"
                    onToggled: if (checked) win.setChainField("window", "terminal")
                }
            }

            Kirigami.Heading {
                level: 4
                text: i18nd(K.domain, "Steps")
            }

            ListView {
                id: stepList
                objectName: "stepList"
                model: d.stepInfo
                interactive: false
                // At least one row height per step, so the rows exist before the first layout
                // (the page scrolls as a whole; the list itself never scrolls).
                Layout.fillWidth: true
                Layout.preferredHeight: Math.max(contentHeight, count * Kirigami.Units.gridUnit * 2)

                delegate: QQC2.ItemDelegate {
                    id: stepDelegate

                    required property var modelData
                    required property int index

                    objectName: "step-" + index
                    width: stepList.width
                    highlighted: d.selected === index
                    onClicked: win.selectStep(index)

                    contentItem: RowLayout {
                        spacing: Kirigami.Units.smallSpacing
                        Kirigami.ListItemDragHandle {
                            visible: !win.effectiveReadOnly
                            listItem: stepDelegate
                            listView: stepList
                            onMoveRequested: (oldIndex, newIndex) => win.moveStep(oldIndex, newIndex)
                        }
                        Kirigami.Icon {
                            source: stepDelegate.modelData.icon
                            Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                            Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                        }
                        QQC2.Label {
                            objectName: "stepName"
                            text: stepDelegate.modelData.missing ? i18nd(K.domain, "Missing: %1", stepDelegate.modelData.key) : stepDelegate.modelData.name
                            textFormat: Text.PlainText
                            color: stepDelegate.modelData.missing ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
                            elide: Text.ElideMiddle
                            Layout.fillWidth: true
                        }
                        QQC2.Label {
                            objectName: "argsMarker"
                            visible: stepDelegate.modelData.hasArgs
                            text: i18nd(K.domain, "custom arguments")
                            font: Kirigami.Theme.smallFont
                            color: Kirigami.Theme.disabledTextColor
                        }
                        Kirigami.Icon {
                            objectName: "rootMarker"
                            visible: stepDelegate.modelData.root
                            source: "dialog-password"
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                            Accessible.name: i18nd(K.domain, "runs as administrator")
                        }
                        QQC2.ToolButton {
                            objectName: "stepUp"
                            icon.name: "go-up"
                            display: QQC2.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Move Up")
                            enabled: !win.effectiveReadOnly && stepDelegate.index > 0
                            Accessible.name: text
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            onClicked: win.moveStep(stepDelegate.index, stepDelegate.index - 1)
                        }
                        QQC2.ToolButton {
                            objectName: "stepDown"
                            icon.name: "go-down"
                            display: QQC2.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Move Down")
                            enabled: !win.effectiveReadOnly && stepDelegate.index < d.stepInfo.length - 1
                            Accessible.name: text
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            onClicked: win.moveStep(stepDelegate.index, stepDelegate.index + 1)
                        }
                        QQC2.ToolButton {
                            objectName: "stepRemove"
                            icon.name: "list-remove"
                            display: QQC2.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Remove")
                            enabled: !win.effectiveReadOnly
                            Accessible.name: text
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            onClicked: win.removeStep(stepDelegate.index)
                        }
                    }
                }
            }

            QQC2.Button {
                objectName: "addItems"
                enabled: !win.effectiveReadOnly && win.steps.length < win.maxSteps
                icon.name: "list-add"
                text: i18ndc(K.domain, "@action:button", "Add Items…")
                onClicked: addDialog.open()
            }

            // The selected step's arguments.
            ColumnLayout {
                id: stepArgsBox
                objectName: "stepArgs"
                visible: d.selected >= 0 && d.selected < win.steps.length
                Layout.fillWidth: true

                readonly property var step: d.selected >= 0 ? win.steps[d.selected] : undefined
                readonly property bool own: step !== undefined && step.args !== undefined

                QQC2.CheckBox {
                    objectName: "ownArgs"
                    enabled: !win.effectiveReadOnly
                    text: i18nd(K.domain, "Use these arguments for this step")
                    checked: stepArgsBox.own
                    onToggled: win.setStepArgs(d.selected, checked ? [] : undefined)
                }
                Forms.StringListEditor {
                    objectName: "stepArgsList"
                    visible: stepArgsBox.own
                    value: stepArgsBox.own ? J.toArray(stepArgsBox.step.args) : []
                    monospace: true
                    readOnly: win.effectiveReadOnly
                    Layout.fillWidth: true
                    onEdited: newList => win.setStepArgs(d.selected, newList)
                }
                QQC2.Label {
                    visible: !stepArgsBox.own
                    text: i18nd(K.domain, "Uses the item's own arguments.")
                    color: Kirigami.Theme.disabledTextColor
                }
            }
        }
    }

    // ---- CE-5 ----

    Component {
        id: optionsPage

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            // Three FormLayouts (LoginEditor and the settings form bring their own) with one label column.
            Kirigami.FormLayout {
                id: optionsForm
                Layout.fillWidth: true

                QQC2.CheckBox {
                    objectName: "pinnedCheck"
                    Kirigami.FormData.label: i18nd(K.domain, "Show:")
                    enabled: !win.effectiveReadOnly
                    text: i18nd(K.domain, "Pinned")
                    checked: d.override.pinned === true
                    onToggled: win.setOverrideDraftField("pinned", checked ? true : undefined)
                }
                QQC2.CheckBox {
                    objectName: "hiddenCheck"
                    enabled: !win.effectiveReadOnly
                    text: i18nd(K.domain, "Hidden")
                    checked: d.override.hidden === true
                    onToggled: win.setOverrideDraftField("hidden", checked ? true : undefined)
                }
                ItemEditorWindow.GroupsEditor {
                    Kirigami.FormData.label: i18nd(K.domain, "Groups:")
                    editor: win
                }
                ItemEditorWindow.ShortcutEditor {
                    Kirigami.FormData.label: i18nd(K.domain, "Shortcut:")
                    editor: win
                }
            }

            ItemEditorWindow.LoginEditor {
                editor: win
                twinFormLayouts: [optionsForm]
                Layout.fillWidth: true
            }

            Forms.RunSettingsForm {
                objectName: "settingsForm"
                formLayer: "item"
                kind: "chain"
                item: d.row
                fields: win.chainFields
                alignWith: optionsForm
                value: J.isObject(d.override.settings) ? d.override.settings : ({})
                inherited: d.inherited
                provenance: d.res.provenance
                effective: d.res.effective
                readOnly: win.effectiveReadOnly
                options: win.options
                tools: win.instance ? win.instance.tools : null
                instance: win.instance
                Layout.fillWidth: true
                onEdited: newValue => win.setSettings(newValue)
            }
        }
    }

    // ---- dialogs ----

    KIconThemes.IconDialog {
        id: iconDialog
        onIconNameChanged: iconName => {
            if (iconName) {
                win.setChainField("icon", iconName);
            }
        }
    }

    QQC2.Dialog {
        id: addDialog
        objectName: "addDialog"
        anchors.centerIn: parent
        width: Math.min(win.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 28)
        height: Math.min(win.height - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 26)
        modal: true
        title: i18ndc(K.domain, "@title:window", "Add Items")
        footer: QQC2.DialogButtonBox {
            QQC2.Button {
                objectName: "addChecked"
                text: i18ndc(K.domain, "@action:button", "Add")
                enabled: Object.keys(d.addChecked).length > 0
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.AcceptRole
            }
            QQC2.Button {
                text: i18ndc(K.domain, "@action:button", "Cancel")
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.RejectRole
            }
        }
        onAboutToShow: {
            d.addChecked = {};
            searchField.text = "";
        }
        onAccepted: {
            const entries = Object.keys(d.addChecked).map(k => ({ key: k, row: d.addChecked[k] }));
            entries.sort((a, b) => a.row - b.row);
            win.addSteps(entries.map(e => e.key));
            d.addChecked = {};
        }

        ColumnLayout {
            anchors.fill: parent
            Kirigami.SearchField {
                id: searchField
                objectName: "addSearch"
                Layout.fillWidth: true
            }
            ListView {
                id: addList
                objectName: "addList"
                clip: true
                Layout.fillWidth: true
                Layout.fillHeight: true
                model: KItemModels.KSortFilterProxyModel {
                    sourceModel: d.addSource
                    filterRoleName: "name"
                    filterString: searchField.text
                }
                delegate: QQC2.CheckDelegate {
                    id: addDelegate
                    required property int index
                    required property var model
                    objectName: "add-" + String(model.key)
                    width: addList.width
                    visible: model.isChain !== true
                    height: visible ? implicitHeight : 0
                    text: String(model.name)
                    icon.name: String(model.iconSource || model.iconFallback || "")
                    checked: d.addChecked[String(model.key)] !== undefined
                    // Item names come from files: shown as plain text; the style's label is AutoText.
                    contentItem: RowLayout {
                        spacing: Kirigami.Units.smallSpacing
                        Kirigami.Icon {
                            source: addDelegate.icon.name
                            visible: addDelegate.icon.name !== ""
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        }
                        QQC2.Label {
                            objectName: "addName"
                            text: addDelegate.text
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                    }
                    onToggled: {
                        const next = Object.assign({}, d.addChecked);
                        if (checked) {
                            // The row in the unfiltered list, so that "Add" keeps the list order
                            // (CE-3) even when the search text changed between the ticks.
                            const proxy = addList.model;
                            next[String(model.key)] = proxy.mapToSource(proxy.index(index, 0)).row;
                        } else {
                            delete next[String(model.key)];
                        }
                        d.addChecked = next;
                    }
                }
            }
        }
    }

    QQC2.Dialog {
        id: discardDialog
        objectName: "discardDialog"
        anchors.centerIn: parent
        width: Math.min(win.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 26)
        modal: true
        title: i18ndc(K.domain, "@title:window", "Discard Changes?")
        footer: QQC2.DialogButtonBox {
            QQC2.Button {
                objectName: "discardChanges"
                text: i18ndc(K.domain, "@action:button", "Discard Changes")
                icon.name: "edit-delete"
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.DestructiveRole
                onClicked: {
                    discardDialog.close();
                    d.discarding = true;
                    win.close();
                }
            }
            QQC2.Button {
                objectName: "keepEditing"
                text: i18ndc(K.domain, "@action:button", "Keep Editing")
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.RejectRole
            }
        }
        QQC2.Label {
            width: discardDialog.availableWidth
            text: i18nd(K.domain, "The changes to %1 have not been applied.", String(d.chain.name || ""))
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
    }

    QQC2.Dialog {
        id: deleteDialog
        objectName: "deleteDialog"
        anchors.centerIn: parent
        width: Math.min(win.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 26)
        modal: true
        title: i18ndc(K.domain, "@title:window", "Delete Chain")
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAccepted: {
            win.store.removeChain(d.chainId);
            d.discarding = true;
            win.close();
        }
        QQC2.Label {
            width: deleteDialog.availableWidth
            text: i18nd(K.domain, "Delete the chain “%1”? The items it runs are not changed.", String(d.originalChain.name || ""))
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
    }
}
