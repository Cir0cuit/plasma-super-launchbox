// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemEditorWindow — the per-item editor: a top-level desktop window (never a PlasmaCore.Dialog,
// so it gets keyboard focus on Wayland), created on demand by LaunchFlow.editItem or by
// ConfigIntegration (with a null `flow`).
//
// Contract (the ED rules):
//  * ED-1 the draft: on open `original` = store.override(key) (deep copy through JSON), `draft` a
//    copy; dirty = stable(draft) != stable(original). Every edit replaces the draft with a new
//    object built by cfgjson.js.
//  * ED-2 context (row, layers, inherited values) is read on open and again on overridesChanged,
//    presetsChanged, runDefaultsChanged and tools.changed.
//  * ED-3 effective values, provenance, validity and the command preview are recomputed 100 ms
//    after the last draft change; the preview uses the saved preset and folder settings, which an
//    info line says when the draft changes either.
//  * ED-4 an outside change of this override reloads a clean draft; with unsaved edits an inline
//    message offers "Reload" and "Keep My Changes" (Apply then writes the difference against the
//    newest state).
//  * ED-5 Apply writes J.overrideDiff(original, draft) field by field with
//    store.setOverrideField — non-root fields first, then elevationMethod, allowDangerousEnv,
//    rootDisplay and runAsRoot last — and stops at the first refused value (store.errorText
//    changed). When root was switched on in this edit (confirmed with "Allow") and the draft still
//    runs as root at Apply, instance.approveRoot(key) follows and its rootApprovalFinished result
//    is shown; switching it off again before Apply drops the confirmation.
//  * ED-6 OK = Apply + close; Cancel / closing with changes asks "Discard Changes" / "Keep
//    Editing".
//  * ED-7 "Reset All…" asks, then store.setOverride(key, {}); in a "Read and write" folder the
//    item's entry in the folder settings file is emptied first, elsewhere the dialog says that
//    those settings are not removed.
//  * ED-8 read-only (`readOnly` or store.readOnly): every control disabled, a warning, only
//    "Close".
//  * EP-1 the General page.
//  * EP-2 the Administrator page: runAsRoot only after a confirmation with the file once (copy
//    button; findings name it by its file name), the safety findings, the command line when it is
//    more than the file, the preview's notes and warnings and the method; a Block finding disables
//    "Allow"; the dialog is centred over the page area, never wider than it, and its body scrolls
//    above its own button row.
//  * EP-3 the Shortcut and Login page.
//  * Pages that do not apply are hidden (links: only General and Shortcut).
//  * Every run-setting page is one RunSettingsForm on the item layer.
//  * ED-9 progressive disclosure: "Show Advanced Settings" (a switch under the page list) shows
//    the rarely needed fields of the form and the Resources page. Off, the page is left out
//    unless the item sets one of its fields or it is the current page (resetting its last value
//    does not move the user away); a value the item sets is never hidden. The choice is
//    remembered for the editor windows of every widget (QtCore Settings, `superlaunchbox-ui.conf`
//    in the user's configuration folder, group "ItemEditor"); `rememberAdvanced` false (tests)
//    neither reads nor writes it.
//  * The window destroys itself after it was closed. Item names, paths, values and command lines are
//    plain text: labels use Text.PlainText; where the style renders AutoText (check box labels,
//    combo popup rows, the root dialog title) the window supplies its own plain label
//    (PlainCheckBox, PlainComboDelegate, header); placeholders and inline messages, which have no
//    format to set, get J.plainForAutoText().
//  * Keys: on open (and on Ctrl+PgUp/PgDown) the first field of the page has the focus; Enter
//    triggers OK (Close when read-only), Esc Cancel, Ctrl+S Apply. Enter, Ctrl+S, the buttons Apply
//    and OK and every change of the page first commit the text field being edited (its
//    editingFinished); Apply is enabled while such a field holds new text.
//  * A row is "missing" only when model.get(key) has no roles: ItemModel::get returns {} (truthy
//    in QML) for an unknown key (J.modelRow).
//
// Implementation choices:
//  * The header uses Kirigami.Icon with the item's icon instead of ItemIcon, with KindChip.
//  * The inline components GroupsEditor, ShortcutEditor and LoginEditor are shared with the chain
//    editor; they talk to the window through its override API (overrideDraft,
//    setOverrideDraftField, itemKey, effectiveRoot, row).
//  * `options` (default RunOptions) can be replaced by a stand-in in tests.
//  * The form's `inherited` is inheritedNoItem with the configured values of dependentFields
//    (d.inheritedForm): resolved without the item layer, they would show a value for another
//    runner or without root. inheritedNoItem knows only the saved preset and folder settings, so
//    while the draft changes either, the draft's layers are resolved instead (d.inheritedDraft).
//  * The Shortcut and Login page is two FormLayouts sharing one label column (twinFormLayouts);
//    run at login has the label "At login:" instead of a centred section title.

import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.iconthemes as KIconThemes
import org.kde.kquickcontrols as KQuickControls

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../layout.js" as L
import "../controls" as Controls
import "../forms" as Forms

Window {
    id: win

    required property var instance
    required property var flow
    required property string key
    property string page: "general"          // general | mode | args | program | root | resources | behaviour | shortcut
    property bool readOnly: false
    /// The widget's global shortcuts setting (the settings pages, which have no flow, pass it).
    property bool shortcutsEnabled: !(flow && flow.cfg && flow.cfg.shortcutsEnabled === false)
    /// The same setting as the widget runs with now: a settings page may pass an unsaved shortcutsEnabled.
    property bool shortcutsApplied: shortcutsEnabled
    /// ED-9: rarely needed settings and the Resources page are shown.
    property bool showAdvanced: false
    /// ED-9: read the choice on open and save it when it changes.
    property bool rememberAdvanced: true

    property var options: RunOptions
    property bool destroyOnClose: true

    // ---- the override API used by the shared inline components ----
    readonly property var store: instance ? instance.store : null
    readonly property var row: d.row
    readonly property string itemKey: key
    readonly property var overrideDraft: d.draft
    readonly property bool effectiveReadOnly: readOnly || (store !== null && store.readOnly === true)
    readonly property bool effectiveRoot: (d.res.effective && d.res.effective.runAsRoot === true) || J.get(d.draft, "settings.runAsRoot") === true
    /// The item opens in a terminal window (the preview's mode is the resolved one).
    readonly property bool runsInTerminal: String(d.preview.mode || "") === "terminal"
    readonly property bool dirty: J.stable(d.draft) !== J.stable(d.original)
    /// ED-5: a text field of a settings page holds text that is not in the draft yet (the fields of
    /// the General page store it while typing).
    readonly property bool pendingEdit: page !== "general" && activeFocusItem instanceof TextInput && activeFocusItem.text !== d.focusText
    readonly property bool isLink: d.row !== null && d.row.isLink === true
    /// A launcher always runs its launcher entry, so it has no choices for the Program page.
    readonly property bool isLauncher: d.row !== null && d.row.kind === "desktop"
    readonly property var visiblePages: pageList.filter(p => !(isLink && ["mode", "args", "program", "root", "resources", "behaviour"].indexOf(p.id) !== -1)
                                                        && !(p.id === "program" && isLauncher)
                                                        && !(p.id === "resources" && !showAdvanced && !resourcesSet && page !== "resources"))
    /// ED-9: the item sets a field of the Resources page (the page then stays visible).
    readonly property bool resourcesSet: {
        const s = J.isObject(d.draft.settings) ? d.draft.settings : {};
        return ["nice", "ioClass", "ioPriority", "cpuQuota", "memoryMax", "memoryHigh", "cpuWeight", "stopTimeoutSec"].some(f => s[f] !== undefined);
    }

    readonly property var pageList: [
        { id: "general", label: i18ndc(K.domain, "@title:tab editor page", "General"), icon: "document-properties" },
        { id: "mode", label: i18ndc(K.domain, "@title:tab editor page", "How It Runs"), icon: "system-run" },
        { id: "args", label: i18ndc(K.domain, "@title:tab editor page", "Arguments and Environment"), icon: "code-context" },
        { id: "program", label: i18ndc(K.domain, "@title:tab editor page", "Program"), icon: "application-x-executable" },
        { id: "root", label: i18ndc(K.domain, "@title:tab editor page", "Administrator"), icon: "dialog-password" },
        { id: "resources", label: i18ndc(K.domain, "@title:tab editor page", "Resources"), icon: "speedometer" },
        { id: "behaviour", label: i18ndc(K.domain, "@title:tab editor page", "Behaviour"), icon: "preferences-system" },
        { id: "shortcut", label: i18ndc(K.domain, "@title:tab editor page", "Shortcut and Login"), icon: "preferences-desktop-keyboard" }
    ]
    /// Fields whose "auto" / "" resolves by other settings of this item (the venv by the
    /// interpreter, runner paths and the prefix by the runner, the AppImage mode by runAsRoot).
    /// inheritedNoItem holds them resolved without the item layer, so the form gets their configured
    /// value instead and shows the resolution of the draft (`effective`).
    readonly property var dependentFields: ["pythonVenv", "appImageMode", "wineBinary", "protonPath", "javaBinary", "winePrefix"]
    readonly property var pageSections: ({
        mode: ["mode", "terminal", "headless", "service"],
        args: ["argsEnv"],
        program: ["runner"],
        root: ["root"],
        resources: ["resources"],
        behaviour: ["behaviour"]
    })

    /// ED-9: the remembered choice, read once on open. Nothing is written before that: the initial
    /// property values arrive before the Settings object has its location.
    function readUiPrefs() {
        if (rememberAdvanced) {
            const v = uiPrefs.value("showAdvanced", false);
            showAdvanced = v === true || v === "true";
        }
        d.uiPrefsRead = true;
    }

    onActiveFocusItemChanged: d.focusText = activeFocusItem instanceof TextInput ? activeFocusItem.text : ""

    onShowAdvancedChanged: {
        if (rememberAdvanced && d.uiPrefsRead) {
            uiPrefs.setValue("showAdvanced", showAdvanced);
        }
        // The Resources page was left out: show the first page instead of an empty one (the rule
        // of visiblePages, which may not be updated yet in this handler).
        if (!showAdvanced && page === "resources" && !resourcesSet) {
            page = "general";
        }
    }

    Settings {
        id: uiPrefs
        location: StandardPaths.writableLocation(StandardPaths.GenericConfigLocation) + "/superlaunchbox-ui.conf"
        category: "ItemEditor"
    }

    function setOverrideDraftField(field, value) {
        setDraft(J.set(d.draft, field, value));
    }

    function setDraft(next) {
        d.draft = next;
        // A confirmation counts only while the draft still runs as root.
        if (J.get(next, "settings.runAsRoot") !== true) {
            d.approveOnApply = false;
        }
        recomputeTimer.restart();
    }

    /// The RunSettingsForm's edited(v): an empty object removes `settings`.
    function setSettings(v) {
        setDraft(J.set(d.draft, "settings", (v && Object.keys(v).length > 0) ? v : undefined));
    }

    /// ED-1
    function load() {
        d.original = store ? J.parse(J.stringify(store.override(key)), {}) : {};
        d.draft = J.clone(d.original);
        d.approveOnApply = false;
        d.outsideChange = false;
        d.errorText = "";
        readContext();
        recompute();
        readApproval();
    }

    /// ED-2
    function readContext() {
        if (!instance) {
            return;
        }
        d.row = J.modelRow(instance.model, key);
        d.layers = store ? J.parse(J.stringify(store.layersFor(key)), {}) : {};
        d.inheritedNoItem = J.parse(J.stringify(instance.inheritedSettings(key)), {});
        d.sidecarEntry = store ? J.parse(J.stringify(store.sidecarEntry(key)), {}) : {};
    }

    function presetSettings(id) {
        if (!id || !store) {
            return {};
        }
        for (const p of J.toArray(store.presets)) {
            if (p && p.id === id) {
                return J.isObject(p.settings) ? J.clone(p.settings) : {};
            }
        }
        return {};
    }

    function presetName(id) {
        for (const p of J.toArray(store ? store.presets : [])) {
            if (p && p.id === id) {
                return String(p.name || "");
            }
        }
        return "";
    }

    /// ED-3
    function recompute() {
        if (!instance) {
            return;
        }
        const settings = J.isObject(d.draft.settings) ? d.draft.settings : {};
        const layers = d.layers || {};
        const below = {
            global: layers.global || {},
            preset: presetSettings(d.draft.preset),
            sidecar: d.draft.ignoreSidecar === true ? {} : (layers.sidecar || {})
        };
        const kind = d.row ? String(d.row.kind || "") : "";
        const res = options.resolveLayers(Object.assign({ item: settings, adhoc: {} }, below), kind);
        const effective = J.isObject(res && res.effective) ? res.effective : {};
        // How the item itself runs follows from its first line, its executable bit and the row of its
        // extension on the File Types page too, not from its kind alone. The instance knows them, but
        // reads the stored preset (previewStale), and the stored settings when the draft has none.
        if (!d.previewStale && (Object.keys(settings).length > 0 || !J.isObject(d.original.settings))) {
            const own = instance.effectiveSettings(key, settings) || {};
            for (const f of ["runner", "interpreter", "customCommand"].concat(dependentFields)) {
                if (own[f] !== undefined) {
                    effective[f] = own[f];
                }
            }
        }
        d.res = {
            effective: effective,
            provenance: J.isObject(res && res.provenance) ? res.provenance : {}
        };
        const inh = d.previewStale ? options.resolveLayers(Object.assign({ item: {}, adhoc: {} }, below), kind) : null;
        d.inheritedDraft = J.isObject(inh && inh.effective) ? inh.effective : null;
        const v = instance.validity(key, settings);
        d.validity = {
            disabled: J.toArray(v && v.disabled),
            notes: J.toArray(v && v.notes),
            problems: J.toArray(v && v.problems)
        };
        d.preview = J.parse(J.stringify(instance.preview(key, settings)), {});
        if (d.preview.error) {
            const text = instance.launcher ? instance.launcher.codeText(String(d.preview.error), J.toArray(d.preview.errorArgs).map(String)) : "";
            d.fieldlessError = text || String(d.preview.error);
        } else {
            d.fieldlessError = "";
        }
    }

    function readApproval() {
        d.approval = instance && J.get(d.original, "settings.runAsRoot") === true ? J.parse(J.stringify(instance.rootApproval(key)), {}) : {};
    }

    /// ED-5: true when every write was accepted.
    function apply() {
        if (effectiveReadOnly || !store) {
            return false;
        }
        const rootOrder = ["settings.elevationMethod", "settings.allowDangerousEnv", "settings.rootDisplay", "settings.runAsRoot"];
        const changes = J.overrideDiff(d.original, d.draft);
        const plain = changes.filter(c => rootOrder.indexOf(c.field) === -1);
        const root = rootOrder.map(f => changes.find(c => c.field === f)).filter(c => c !== undefined);
        d.errorText = "";
        d.writing = true;
        for (const c of plain.concat(root)) {
            const before = String(store.errorText || "");
            d.writeError = "";
            store.setOverrideField(key, c.field, c.value);
            const after = String(store.errorText || "");
            // A refusal sets errorText. The store clears it at the start of each mutation, so a
            // repeated refusal with the same text still shows as a change (writeError); a store
            // that does not clear it is caught by the comparison.
            const refusal = d.writeError !== "" ? d.writeError : (after !== "" && after !== before ? after : "");
            if (refusal !== "") {
                d.writing = false;
                d.errorText = refusal;
                return false;
            }
        }
        d.writing = false;
        const approve = d.approveOnApply && J.get(d.draft, "settings.runAsRoot") === true;
        d.approveOnApply = false;
        if (approve) {
            d.approvalMessage = "";
            instance.approveRoot(key);
        }
        d.original = J.parse(J.stringify(store.override(key)), {});
        d.draft = J.clone(d.original);
        d.outsideChange = false;
        readApproval();
        recompute();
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

    function resetAll() {
        resetDialog.open();
    }

    /// "off" | "read" | "sync": how the item's folder uses its settings file.
    function sidecarMode() {
        const folder = d.row && store ? J.toArray(store.folders).find(f => f && f.id === d.row.folderId) : undefined;
        return folder ? String(folder.sidecar || "off") : "off";
    }

    /// ED-7: Reset All also empties the item's entry in the folder settings file: only a "Read and
    /// write" folder, whose edits go to that file, and not for an item that ignores it.
    function resetsSidecar() {
        return sidecarMode() === "sync" && d.original.ignoreSidecar !== true && Object.keys(d.sidecarEntry).length > 0;
    }

    function resetText() {
        const name = d.row && d.row.name ? String(d.row.name) : key;
        if (resetsSidecar()) {
            return i18nd(K.domain, "Remove all settings of %1, also those in the folder settings file (.launchbox.json)? It goes back to the defaults; an administrator approval is removed too.", name);
        }
        if (Object.keys(d.sidecarEntry).length > 0 || (d.original.ignoreSidecar === true && sidecarMode() !== "off")) {
            return i18nd(K.domain, "Remove all settings of %1 made in this widget? Settings in the folder settings file (.launchbox.json) are not removed; an administrator approval is removed too.", name);
        }
        return i18nd(K.domain, "Remove all settings of %1? It goes back to the defaults; an administrator approval is removed too.", name);
    }

    /// ED-7, after the question. setOverride() changes only this widget's settings; the fields of the
    /// folder settings file are removed one by one, as an edit of them would be.
    function resetItem() {
        const entry = resetsSidecar() ? d.sidecarEntry : {};
        d.writing = true;
        for (const f in entry) {
            if (f === "settings" && J.isObject(entry.settings)) {
                for (const s in entry.settings) {
                    store.setOverrideField(key, "settings." + s, undefined);
                }
            } else {
                store.setOverrideField(key, f, undefined);
            }
        }
        store.setOverride(key, {});
        d.writing = false;
        load();
        if (Object.keys(entry).length > 0 && Object.keys(d.sidecarEntry).length > 0) {
            d.errorText = i18nd(K.domain, "The settings in the folder settings file (.launchbox.json) could not be removed.");
        }
    }

    /// Every change of the page: the old page is destroyed with its fields, so the text still being
    /// typed goes to the draft first.
    function showPage(id) {
        commitEdits();
        page = id;
    }

    function switchPage(delta) {
        const ids = visiblePages.map(p => p.id);
        const i = ids.indexOf(page);
        const next = Math.max(0, Math.min(ids.length - 1, (i === -1 ? 0 : i) + delta));
        showPage(ids[next]);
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

    /// Focus goes to the first field of the shown page, else to the page list, so that keys
    /// (Enter, typing) reach the window.
    function focusFirstField() {
        const f = firstFocusable(pageLoader.item);
        (f ? f : pageView).forceActiveFocus(Qt.TabFocusReason);
    }

    /// Text fields write to the draft on editingFinished. Taking the focus away and giving it back
    /// emits it, so a value still being typed is part of the draft before Apply, OK or another page.
    function commitEdits() {
        const f = activeFocusItem;
        if (f && f !== focusSink) {
            focusSink.forceActiveFocus();
            f.forceActiveFocus();
        }
    }

    /// Enter: the default button (OK, or Close when read-only).
    function triggerDefault() {
        if (effectiveReadOnly) {
            cancel();
            return;
        }
        commitEdits();
        ok();
    }

    // ---- EP-2 ----

    function openRootConfirm() {
        if (effectiveReadOnly) {
            return;
        }
        d.rootFindings = [];
        d.rootActions = [];
        d.rootReportReady = false;
        const candidate = J.set(J.isObject(d.draft.settings) ? d.draft.settings : {}, "runAsRoot", true);
        d.rootPreview = J.parse(J.stringify(instance.preview(key, candidate)), {});
        d.rootCheckPending = true;
        rootDialog.open();
        instance.checkSafety(key, candidate);
    }

    function allowRoot() {
        setDraft(J.set(d.draft, "settings.runAsRoot", true));
        d.approveOnApply = true;
        rootDialog.close();
    }

    /// The `use-method:<m>` action: the draft takes the method, the check runs again.
    function useMethod(method) {
        setDraft(J.set(d.draft, "settings.elevationMethod", method));
        d.rootReportReady = false;
        const candidate = J.set(J.isObject(d.draft.settings) ? d.draft.settings : {}, "runAsRoot", true);
        d.rootPreview = J.parse(J.stringify(instance.preview(key, candidate)), {});
        d.rootCheckPending = true;
        instance.checkSafety(key, candidate);
    }

    /// A finding of the root dialog: the file the dialog shows is named by its file name, so its
    /// path is shown once (with the copy button) and not again in every finding.
    function rootFindingText(f) {
        const args = J.toArray(f.args).map(a => String(a));
        const path = d.rootFilePath;
        if (path !== "" && args.indexOf(path) !== -1) {
            const t = options.findingText(String(f.code), args.map(a => a === path ? path.slice(path.lastIndexOf("/") + 1) : a));
            if (t) {
                return String(t);
            }
        }
        return f.text ? String(f.text) : String(options.findingText(String(f.code), args) || f.code);
    }

    function elevationMethodId() {
        const m = (d.res.effective && d.res.effective.elevationMethod) || J.get(d.draft, "settings.elevationMethod") || "pkexec";
        return String(m);
    }

    /// A method in a sentence, translated (never the id "sudo-nopasswd").
    function methodText(method) {
        const name = K.methodName(method);
        return name !== "" ? i18nd(K.domain, name) : "";
    }

    /// The approval dialog's method line: how often it asks. Passwordless sudo asks nothing, so it
    /// gets the Safety flyout's sentence for it instead (K.methodAsk).
    function rootMethodText() {
        const m = d.rootPreview.method ? String(d.rootPreview.method) : elevationMethodId();
        if (m === "sudo-nopasswd") {
            return i18nd(K.domain, K.methodAsk(m, false));
        }
        return i18nd(K.domain, "You will be asked for the password with %1 every time it starts.", methodText(m));
    }

    flags: Qt.Window
    modality: Qt.NonModal
    title: i18nd(K.domain, "Edit %1 — Super Launchbox", d.row && d.row.name ? String(d.row.name) : key)
    width: Kirigami.Units.gridUnit * 46
    height: Kirigami.Units.gridUnit * 34
    minimumWidth: Kirigami.Units.gridUnit * 32
    minimumHeight: Kirigami.Units.gridUnit * 24
    color: Kirigami.Theme.backgroundColor

    QtObject {
        id: d

        property var original: ({})
        property var draft: ({})
        property var row: null
        property var layers: ({})
        property var inheritedNoItem: ({})
        // The same resolved from the draft's preset and sidecar choice while they differ from the
        // saved ones, else null (set in recompute(), with `res`).
        property var inheritedDraft: null
        property var sidecarEntry: ({})
        property var res: ({ effective: {}, provenance: {} })
        property var validity: ({ disabled: [], notes: [], problems: [] })
        property var preview: ({})
        property var approval: ({})
        property bool approveOnApply: false
        // ED-9: the remembered choice was read (writes wait for it)
        property bool uiPrefsRead: false
        property bool outsideChange: false
        property bool discarding: false
        property string errorText: ""
        // The text of the focused text field when it got the focus (see win.pendingEdit).
        property string focusText: ""
        property string approvalMessage: ""
        property bool approvalOk: false
        property var rootFindings: []
        property var rootActions: []
        property bool rootReportReady: false
        // A check is out for this window (set before checkSafety, cleared when the dialog closes).
        // Not rootDialog.opened: that turns true only after the style's enter transition, and the
        // report of a fast check arrives before it (EP-2).
        property bool rootCheckPending: false
        // ED-4/ED-5: apply() is writing; refusals and overridesChanged of these writes are its own.
        property bool writing: false
        property string writeError: ""
        property var rootPreview: ({})
        /// The file the root dialog is about, and its command line when that is more than the file.
        readonly property string rootFilePath: row ? String(row.canonicalPath || row.path || "") : win.key
        readonly property string rootCommandLine: {
            const c = rootPreview.commandLine !== undefined && rootPreview.commandLine !== "" ? rootPreview.commandLine : rootPreview.text;
            return c === undefined || c === null ? "" : String(c);
        }
        readonly property bool rootCommandShown: rootCommandLine !== "" && rootCommandLine !== rootFilePath
                                                 && rootCommandLine !== L.shellQuote([rootFilePath])

        // What the form shows as inherited: inheritedNoItem, with the configured value of the layers
        // below the item (draft preset and sidecar choice, as for `res`) for win.dependentFields.
        // The configured/resolved pairs (runMode, logOutput, runner, workingDir) are read by the
        // form itself from their `<name>Configured` keys.
        readonly property var inheritedForm: {
            const out = J.clone(inheritedDraft !== null ? inheritedDraft : inheritedNoItem);
            const below = [draft.ignoreSidecar === true ? {} : (layers.sidecar || {}), win.presetSettings(draft.preset), layers.global || {}];
            const schema = J.toArray(win.options ? win.options.schema : []);
            for (const name of win.dependentFields) {
                const layer = below.find(l => J.isObject(l) && l[name] !== undefined);
                const spec = schema.find(f => f && f.name === name);
                if (layer !== undefined) {
                    out[name] = layer[name];
                } else if (spec !== undefined) {
                    out[name] = spec.builtin;
                }
            }
            return out;
        }

        readonly property bool previewStale: (d.draft.preset || "") !== (d.original.preset || "")
                                             || (d.draft.ignoreSidecar === true) !== (d.original.ignoreSidecar === true)
        readonly property var previewWithoutError: {
            const p = J.clone(preview);
            delete p.error;
            delete p.errorArgs;
            return p;
        }
        // Set in recompute(): launcher.codeText is an invokable, so it is not called from a binding.
        property string fieldlessError: ""
        // S14 (not approved yet), S38 (command changed since the approval) and S06 (file changed
        // since the approval) are what this dialog approves: like the SafetyFlyout's approval, they
        // never disable "Allow".
        readonly property bool rootBlocked: rootFindings.some(f => String(f.severity).toLowerCase() === "block"
                                                                   && f.code !== "S14" && f.code !== "S38" && f.code !== "S06")
    }

    Timer {
        id: recomputeTimer
        interval: 100
        onTriggered: win.recompute()
    }

    Component.onCompleted: {
        readUiPrefs();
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

    // ED-2 / ED-4
    Connections {
        target: win.store
        ignoreUnknownSignals: true
        function onOverridesChanged(keys) {
            const list = J.toArray(keys);
            if (list.length > 0 && list.indexOf(win.key) === -1) {
                return;
            }
            if (d.writing) {
                return; // apply()'s own writes are not a change made elsewhere (ED-4)
            }
            if (!win.dirty) {
                win.load();
            } else {
                d.outsideChange = true;
                win.readContext();
                recomputeTimer.restart();
            }
        }
        function onPresetsChanged() {
            win.readContext();
            recomputeTimer.restart();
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
    Connections {
        target: win.instance ? win.instance.tools : null
        ignoreUnknownSignals: true
        function onChanged() {
            win.readContext();
            recomputeTimer.restart();
        }
    }
    Connections {
        target: win.instance
        ignoreUnknownSignals: true
        function onRootApprovalFinished(itemKey, ok, error) {
            if (itemKey !== win.key) {
                return;
            }
            d.approvalOk = ok;
            d.approvalMessage = ok ? i18nd(K.domain, "Approved to run as administrator.") : String(error || "");
            win.readApproval();
        }
        function onTrustChanged() {
            win.readApproval();
        }
    }
    Connections {
        target: win.instance ? win.instance.safety : null
        ignoreUnknownSignals: true
        function onReportReady(itemKey) {
            if (itemKey !== win.key || !d.rootCheckPending) {
                return;
            }
            d.rootFindings = J.toArray(win.instance.safety.findings(win.key));
            d.rootActions = J.toArray(win.instance.safety.actions(win.key)).map(String);
            d.rootReportReady = true;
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
        onActivated: win.switchPage(-1)
    }
    Shortcut {
        sequence: "Ctrl+PgDown"
        onActivated: win.switchPage(1)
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

            // ---- header ----
            RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Layout.fillWidth: true

                Kirigami.Icon {
                    source: d.row ? String(d.row.iconSource || d.row.iconFallback || "application-x-executable") : "application-x-executable"
                    fallback: d.row ? String(d.row.iconFallback || "application-x-executable") : "application-x-executable"
                    Layout.preferredWidth: Kirigami.Units.iconSizes.large
                    Layout.preferredHeight: Kirigami.Units.iconSizes.large
                }
                ColumnLayout {
                    spacing: 0
                    Layout.fillWidth: true
                    Kirigami.Heading {
                        objectName: "editorName"
                        level: 3
                        text: d.row && d.row.name ? String(d.row.name) : win.key
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                    QQC2.Label {
                        text: d.row ? String(d.row.path || "") : ""
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        elide: Text.ElideMiddle
                        Layout.fillWidth: true
                    }
                }
                Controls.KindChip {
                    visible: d.row !== null
                    kind: d.row ? String(d.row.kind || "") : ""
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
                            d.original = J.parse(J.stringify(win.store.override(win.key)), {});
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
            Kirigami.InlineMessage {
                objectName: "approvalMessage"
                visible: d.approvalMessage !== ""
                type: d.approvalOk ? Kirigami.MessageType.Positive : Kirigami.MessageType.Error
                text: J.plainForAutoText(d.approvalMessage)
                Layout.fillWidth: true
            }

            // ---- pages ----
            RowLayout {
                spacing: Kirigami.Units.largeSpacing
                Layout.fillWidth: true
                Layout.fillHeight: true

                // The page list with the ED-9 switch under it.
                ColumnLayout {
                    spacing: Kirigami.Units.smallSpacing
                    Layout.preferredWidth: pageView.columnWidth
                    Layout.fillHeight: true

                    ListView {
                        id: pageView
                        objectName: "editorPages"
                        model: win.visiblePages
                        currentIndex: win.visiblePages.findIndex(p => p.id === win.page)
                        clip: true
                        boundsBehavior: Flickable.StopAtBounds
                        // Wide enough for the longest page name and for "Show Advanced Settings" at every
                        // window size, the minimum one included, between 10 and 14 grid units; it
                        // scrolls with a visible bar instead of hiding the last page under the
                        // command preview.
                        readonly property real fitWidth: Math.max(pageNameMetrics.advanceWidth + Kirigami.Units.iconSizes.smallMedium
                                                                  + Kirigami.Units.largeSpacing * 4 + scrollBarReserve,
                                                                  advancedSwitch.visible ? advancedSwitch.implicitWidth : 0)
                        readonly property real scrollBarReserve: pageScrollBar.visible ? pageScrollBar.width : 0
                        readonly property real columnWidth: Math.min(Kirigami.Units.gridUnit * 14, Math.max(Kirigami.Units.gridUnit * 10, fitWidth))
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        QQC2.ScrollBar.vertical: QQC2.ScrollBar {
                            id: pageScrollBar
                            objectName: "editorPagesScrollBar"
                        }
                        TextMetrics {
                            id: pageNameMetrics
                            font: Kirigami.Theme.defaultFont
                            text: win.visiblePages.reduce((longest, p) => String(p.label).length > longest.length ? String(p.label) : longest, "")
                        }
                        delegate: QQC2.ItemDelegate {
                            required property var modelData
                            required property int index
                            objectName: "page-" + modelData.id
                            width: ListView.view.width - ListView.view.scrollBarReserve
                            text: modelData.label
                            icon.name: modelData.icon
                            highlighted: ListView.isCurrentItem
                            onClicked: win.showPage(modelData.id)
                        }
                    }
                    QQC2.Switch {
                        id: advancedSwitch
                        objectName: "showAdvancedSwitch"
                        visible: !win.isLink
                        text: i18nd(K.domain, "Show Advanced Settings")
                        checked: win.showAdvanced
                        onToggled: {
                            win.commitEdits(); // it can leave out the current page
                            win.showAdvanced = checked;
                        }
                        Layout.fillWidth: true
                        QQC2.ToolTip.text: i18nd(K.domain, "Also show settings that are rarely needed: resource limits and priorities, which environment variables are passed on, interpreter and Wine details, output buffering.")
                        QQC2.ToolTip.visible: hovered
                        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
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
                        sourceComponent: win.page === "general" ? generalPage
                                       : win.page === "shortcut" ? shortcutPage
                                       : win.pageSections[win.page] !== undefined ? formPage : generalPage
                    }
                }
            }

            // ---- problems without a field and the preview ----
            Controls.HintMessage {
                objectName: "previewStale"
                visible: d.previewStale
                type: "info"
                text: i18nd(K.domain, "The preview uses the saved preset and folder settings until you apply.")
                Layout.fillWidth: true
            }
            Controls.HintMessage {
                objectName: "previewError"
                visible: d.fieldlessError !== ""
                type: "error"
                text: d.fieldlessError
                Layout.fillWidth: true
            }
            Repeater {
                model: d.validity.problems.filter(p => K.problemField(typeof p === "string" ? p : p.code) === "")
                delegate: Controls.HintMessage {
                    required property var modelData
                    objectName: "problem"
                    type: String(modelData.severity).toLowerCase() === "block" || String(modelData.severity).toLowerCase() === "error" ? "error" : "warning"
                    text: modelData.text ? String(modelData.text) : win.options.findingText(String(modelData.code || modelData), J.toArray(modelData.args))
                    Layout.fillWidth: true
                }
            }
            Controls.CommandPreview {
                objectName: "commandPreview"
                visible: !win.isLink
                preview: d.previewWithoutError
                instance: win.instance
                Layout.fillWidth: true
            }

            // ---- buttons ----
            RowLayout {
                Layout.fillWidth: true
                QQC2.Button {
                    objectName: "resetAll"
                    visible: !win.effectiveReadOnly
                    icon.name: "edit-reset"
                    text: i18ndc(K.domain, "@action:button", "Reset All…")
                    onClicked: win.resetAll()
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
                    enabled: win.dirty || win.pendingEdit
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

    // ---- pages ----

    Component {
        id: formPage

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            Forms.RunSettingsForm {
                id: form
                objectName: "settingsForm"
                formLayer: "item"
                value: J.isObject(d.draft.settings) ? d.draft.settings : ({})
                inherited: d.inheritedForm
                provenance: d.res.provenance
                effective: d.res.effective
                validity: d.validity
                kind: d.row ? String(d.row.kind || "") : ""
                item: d.row
                sections: win.pageSections[win.page] || []
                showAdvanced: win.showAdvanced
                readOnly: win.effectiveReadOnly
                options: win.options
                tools: win.instance ? win.instance.tools : null
                instance: win.instance
                presetName: win.presetName(d.draft.preset)
                Layout.fillWidth: true
                onEdited: newValue => win.setSettings(newValue)
                onRootConfirmRequested: win.openRootConfirm()
                onShowAdvancedRequested: win.showAdvanced = true
            }

            // EP-2: the approval state of a stored root item.
            Controls.HintMessage {
                objectName: "approvalState"
                visible: win.page === "root" && J.get(d.original, "settings.runAsRoot") === true && d.approval.state !== undefined
                type: d.approval.state === "approved" ? "positive" : "warning"
                text: d.approval.state === "approved"
                      ? i18nd(K.domain, "Approved on %1", new Date(Number(d.approval.approvedMs || 0)).toLocaleString(Qt.locale(), Locale.ShortFormat))
                      : d.approval.state === "changed"
                        ? i18nd(K.domain, "The file or its command changed since the approval: you will be asked again.")
                        : i18nd(K.domain, "Not approved yet: you will be asked at the next launch.")
                Layout.fillWidth: true
            }
        }
    }

    Component {
        id: generalPage

        Kirigami.FormLayout {
            id: general

            readonly property var draft: d.draft
            readonly property var folder: {
                if (!d.row || !win.store) {
                    return null;
                }
                for (const f of J.toArray(win.store.folders)) {
                    if (f && f.id === d.row.folderId) {
                        return f;
                    }
                }
                return null;
            }
            readonly property bool sidecarFolder: folder !== null && (folder.sidecar === "read" || folder.sidecar === "sync")

            Controls.HintMessage {
                objectName: "linkNote"
                visible: win.isLink
                type: "info"
                text: win.options.noteText("N26")
                Layout.fillWidth: true
            }

            QQC2.TextField {
                objectName: "nameField"
                Kirigami.FormData.label: i18nd(K.domain, "Name:")
                enabled: !win.effectiveReadOnly
                text: String(general.draft.name || "")
                placeholderText: d.row ? J.plainForAutoText(d.row.scannedName || "") : ""
                maximumLength: 200
                onTextEdited: win.setOverrideDraftField("name", text === "" ? undefined : text)
                onEditingFinished: win.setOverrideDraftField("name", text === "" ? undefined : text)
            }

            RowLayout {
                Kirigami.FormData.label: i18nd(K.domain, "Icon:")
                enabled: !win.effectiveReadOnly
                QQC2.Button {
                    objectName: "iconButton"
                    icon.name: general.draft.icon ? String(general.draft.icon) : (d.row ? String(d.row.iconSource || "") : "")
                    text: i18ndc(K.domain, "@action:button", "Choose…")
                    onClicked: iconDialog.open()
                }
                QQC2.Button {
                    objectName: "iconFile"
                    text: i18ndc(K.domain, "@action:button", "Choose File…")
                    onClicked: iconFileDialog.open()
                }
                QQC2.Button {
                    objectName: "iconReset"
                    text: i18ndc(K.domain, "@action:button", "Reset")
                    enabled: general.draft.icon !== undefined
                    onClicked: win.setOverrideDraftField("icon", undefined)
                }
            }

            QQC2.TextField {
                objectName: "commentField"
                Kirigami.FormData.label: i18nd(K.domain, "Comment:")
                enabled: !win.effectiveReadOnly
                text: String(general.draft.comment || "")
                placeholderText: d.row ? J.plainForAutoText(d.row.comment || "") : ""
                maximumLength: 1000
                onTextEdited: win.setOverrideDraftField("comment", text === "" ? undefined : text)
                onEditingFinished: win.setOverrideDraftField("comment", text === "" ? undefined : text)
            }

            QQC2.CheckBox {
                objectName: "pinnedCheck"
                Kirigami.FormData.label: i18nd(K.domain, "Show:")
                enabled: !win.effectiveReadOnly
                text: i18nd(K.domain, "Pinned")
                checked: general.draft.pinned === true
                onToggled: win.setOverrideDraftField("pinned", checked ? true : undefined)
            }
            QQC2.CheckBox {
                objectName: "hiddenCheck"
                enabled: !win.effectiveReadOnly
                text: i18nd(K.domain, "Hidden")
                checked: general.draft.hidden === true
                onToggled: win.setOverrideDraftField("hidden", checked ? true : undefined)
            }

            GroupsEditor {
                Kirigami.FormData.label: i18nd(K.domain, "Groups:")
                editor: win
            }

            // A Flow, not a row: at the smallest window size the button goes below the combo
            // instead of pushing the whole page past the window's edge.
            Flow {
                visible: !win.isLink
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true
                Kirigami.FormData.label: i18nd(K.domain, "Preset:")
                QQC2.ComboBox {
                    id: presetCombo
                    objectName: "presetCombo"
                    enabled: !win.effectiveReadOnly
                    textRole: "text"
                    valueRole: "value"
                    model: [{ value: "", text: i18ndc(K.domain, "@item:inlistbox no preset", "None") }].concat(
                        J.toArray(win.store ? win.store.presets : []).map(p => ({ value: String(p.id), text: String(p.name) })))
                    currentIndex: Math.max(0, K.indexIn(model, String(general.draft.preset || "")))
                    delegate: PlainComboDelegate {
                        combo: presetCombo
                    }
                    onActivated: index => win.setOverrideDraftField("preset", model[index].value === "" ? undefined : model[index].value)
                }
                QQC2.Button {
                    objectName: "saveAsPreset"
                    enabled: !win.effectiveReadOnly
                    text: i18ndc(K.domain, "@action:button", "Save Settings as Preset…")
                    onClicked: presetDialog.open()
                }
            }

            QQC2.ComboBox {
                id: desktopActionCombo
                objectName: "desktopActionCombo"
                visible: d.row !== null && J.toArray(d.row.desktopActions).length > 0
                enabled: !win.effectiveReadOnly
                Kirigami.FormData.label: i18nd(K.domain, "Default action:")
                textRole: "text"
                valueRole: "value"
                model: [{ value: "", text: i18ndc(K.domain, "@item:inlistbox desktop action", "Main entry") }].concat(
                    J.toArray(d.row ? d.row.desktopActions : []).map(a => ({ value: String(a.id), text: String(a.name || a.id) })))
                delegate: PlainComboDelegate {
                    combo: desktopActionCombo
                }
                currentIndex: Math.max(0, K.indexIn(model, String(general.draft.desktopAction || "")))
                onActivated: index => win.setOverrideDraftField("desktopAction", model[index].value === "" ? undefined : model[index].value)
            }

            // Folder settings (.launchbox.json)
            Item {
                visible: general.sidecarFolder
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: i18nd(K.domain, "Folder settings")
            }
            QQC2.Label {
                objectName: "sidecarStatus"
                visible: general.sidecarFolder
                Kirigami.FormData.label: i18nd(K.domain, "Status:")
                text: {
                    const st = general.folder && win.store.sidecarStatus ? win.store.sidecarStatus[general.folder.id] : null;
                    const state = st ? String(st.state || "") : "";
                    const label = K.sidecarStateLabel(state);
                    return label ? i18nd(K.domain, label) : state;
                }
                textFormat: Text.PlainText
            }
            QQC2.Label {
                objectName: "sidecarFields"
                visible: general.sidecarFolder && Object.keys(d.sidecarEntry).length > 0
                Kirigami.FormData.label: i18nd(K.domain, "Set there:")
                text: {
                    const names = [];
                    for (const k in d.sidecarEntry) {
                        if (k === "settings" && J.isObject(d.sidecarEntry.settings)) {
                            for (const s in d.sidecarEntry.settings) {
                                names.push(K.fieldLabel(s) ? i18nd(K.domain, K.fieldLabel(s)) : s);
                            }
                        } else {
                            names.push(K.fieldLabel(k) ? i18nd(K.domain, K.fieldLabel(k)) : k);
                        }
                    }
                    return names.join(i18ndc(K.domain, "@info list separator", ", "));
                }
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }
            QQC2.CheckBox {
                objectName: "ignoreSidecar"
                visible: general.sidecarFolder
                enabled: !win.effectiveReadOnly
                text: i18nd(K.domain, "Ignore the folder settings for this item")
                checked: general.draft.ignoreSidecar === true
                onToggled: win.setOverrideDraftField("ignoreSidecar", checked ? true : undefined)
            }
            QQC2.Label {
                visible: general.sidecarFolder && general.folder.sidecar === "sync"
                text: i18nd(K.domain, "Changes to shared fields are saved in the folder's .launchbox.json file.")
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
            }
        }
    }

    Component {
        id: shortcutPage

        // Two FormLayouts (LoginEditor is one, shared with the chain editor) with one label column.
        ColumnLayout {
            spacing: 0

            Kirigami.FormLayout {
                id: shortcutForm
                Layout.fillWidth: true

                ShortcutEditor {
                    Kirigami.FormData.label: i18nd(K.domain, "Shortcut:")
                    editor: win
                }
            }
            LoginEditor {
                editor: win
                twinFormLayouts: [shortcutForm]
                Layout.fillWidth: true
            }
        }
    }

    // ---- shared editors (also used by ChainEditorWindow) ----

    /// A ComboBox popup row whose text (preset, action names) is plain text: the
    /// style's own delegate renders AutoText. Models are lists of {value, text}.
    component PlainComboDelegate: QQC2.ItemDelegate {
        id: comboRow
        required property var modelData
        required property int index
        property QQC2.ComboBox combo
        width: ListView.view ? ListView.view.width : implicitWidth
        highlighted: combo !== null && combo.highlightedIndex === index
        text: String(modelData.text)
        contentItem: QQC2.Label {
            text: comboRow.text
            textFormat: Text.PlainText
            elide: Text.ElideRight
            verticalAlignment: Text.AlignVCenter
        }
    }

    /// A check box whose label (group names) is plain text: the style's label is AutoText.
    component PlainCheckBox: QQC2.CheckBox {
        id: plainBox
        contentItem: RowLayout {
            spacing: Kirigami.Units.smallSpacing
            Kirigami.Icon {
                source: plainBox.icon.name
                visible: plainBox.icon.name !== ""
                Layout.leftMargin: plainBox.indicator && !plainBox.mirrored ? plainBox.indicator.width + plainBox.spacing : 0
                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                Layout.preferredHeight: Kirigami.Units.iconSizes.small
            }
            QQC2.Label {
                objectName: "plainBoxLabel"
                text: plainBox.text
                textFormat: Text.PlainText
                elide: Text.ElideRight
                verticalAlignment: Text.AlignVCenter
                Layout.fillWidth: true
                Layout.leftMargin: plainBox.icon.name === "" && plainBox.indicator && !plainBox.mirrored ? plainBox.indicator.width + plainBox.spacing : 0
                Layout.rightMargin: plainBox.indicator && plainBox.mirrored ? plainBox.indicator.width + plainBox.spacing : 0
            }
        }
    }

    /// EP-1 groups: one check box per custom group, "New Group…" creates it at once and checks it.
    component GroupsEditor: ColumnLayout {
        id: groupsEditor

        required property var editor
        readonly property var groups: J.toArray(editor.store ? editor.store.groups : [])
        readonly property var member: J.toArray(editor.overrideDraft.groups)
        property string newName: ""

        function setMember(id, on) {
            const list = member.filter(g => g !== id);
            if (on) {
                list.push(id);
            }
            editor.setOverrideDraftField("groups", list.length > 0 ? list : undefined);
        }

        spacing: 0
        // The form label lines up with the first row, not with the middle of the list.
        Kirigami.FormData.buddyFor: groupsEditor.groups.length === 0 || groupRepeater.count === 0 ? noGroupsLabel : groupRepeater.itemAt(0)

        QQC2.Label {
            id: noGroupsLabel
            visible: groupsEditor.groups.length === 0
            text: i18nd(K.domain, "No groups yet.")
            color: Kirigami.Theme.disabledTextColor
        }
        Repeater {
            id: groupRepeater
            model: groupsEditor.groups
            delegate: PlainCheckBox {
                required property var modelData
                objectName: "group-" + modelData.id
                enabled: !groupsEditor.editor.effectiveReadOnly
                text: String(modelData.name)
                icon.name: modelData.icon ? String(modelData.icon) : "folder"
                checked: groupsEditor.member.indexOf(modelData.id) !== -1
                onToggled: groupsEditor.setMember(modelData.id, checked)
            }
        }
        RowLayout {
            enabled: !groupsEditor.editor.effectiveReadOnly
            QQC2.TextField {
                id: newGroupField
                objectName: "newGroupName"
                placeholderText: i18ndc(K.domain, "@info:placeholder", "New group name")
                maximumLength: 100
            }
            QQC2.Button {
                objectName: "newGroup"
                text: i18ndc(K.domain, "@action:button", "New Group…")
                enabled: newGroupField.text.trim() !== ""
                onClicked: {
                    const id = groupsEditor.editor.store.addGroup(newGroupField.text.trim(), "");
                    if (id) {
                        groupsEditor.setMember(String(id), true);
                        newGroupField.text = "";
                    }
                }
            }
        }
    }

    /// EP-3 shortcut: stored as PortableText, shown natively, conflicts inside the widget refused.
    component ShortcutEditor: ColumnLayout {
        id: shortcutEditor

        required property var editor
        property string error: ""
        /// The item's row, read again with every model change: its state can change while the window is open.
        property var row: null
        readonly property string shortcutState: row ? String(row.shortcutState || "") : ""
        readonly property string shortcutConflict: row ? String(row.shortcutConflict || "") : ""
        property bool moduleBuilt: J.toArray(ModuleInfo.builtModules).indexOf("shortcuts") !== -1
        /// Services.qml loads the module when shortcuts are switched on (and saved). Built, wanted and not
        /// loaded = broken. The model says so only for items that have a shortcut.
        property bool moduleBroken: false
        readonly property bool moduleExpected: moduleBuilt && editor.shortcutsApplied === true
        onModuleExpectedChanged: Qt.callLater(checkModule) // after Services.qml has followed the setting

        function checkModule() {
            if (!moduleExpected) {
                moduleBroken = false;
                return;
            }
            try {
                Qt.createQmlObject("import QtQml\nimport io.github.cir0cuit.superlaunchbox.shortcuts\nQtObject {}", shortcutEditor).destroy();
                moduleBroken = false;
            } catch (e) {
                moduleBroken = true;
            }
        }

        /// No shortcut can work now. The model says so only for items that have one.
        readonly property bool unavailable: !moduleBuilt || editor.shortcutsEnabled === false || moduleBroken || shortcutState === "unavailable"

        function readRow() {
            row = editor.instance ? J.modelRow(editor.instance.model, editor.itemKey) : null;
        }

        Component.onCompleted: {
            readRow();
            checkModule();
            if (editor.instance) {
                editor.instance.refreshShortcutStates(); // another program may have taken or freed it
            }
        }

        Connections {
            target: shortcutEditor.editor
            function onRowChanged() {
                shortcutEditor.readRow();
            }
        }
        Connections {
            target: shortcutEditor.editor.instance ? shortcutEditor.editor.instance.model : null
            ignoreUnknownSignals: true
            function onDataChanged() {
                shortcutEditor.readRow();
            }
        }

        /// Called with the recorded sequence (PortableText) or "" when cleared.
        function setShortcut(portable) {
            if (portable === "") {
                error = "";
                editor.setOverrideDraftField("shortcut", undefined);
                return;
            }
            for (const e of J.toArray(editor.instance ? editor.instance.shortcutEntries : [])) {
                if (e && e.key !== editor.itemKey && String(e.sequence) === portable) {
                    error = i18nd(K.domain, "Already used by %1.", String(e.name || e.key));
                    return;
                }
            }
            error = "";
            editor.setOverrideDraftField("shortcut", portable);
        }

        spacing: Kirigami.Units.smallSpacing
        Kirigami.FormData.buddyFor: sequenceItem

        KQuickControls.KeySequenceItem {
            id: sequenceItem
            objectName: "shortcutField"
            enabled: !shortcutEditor.editor.effectiveReadOnly && !shortcutEditor.unavailable
            keySequence: shortcutEditor.editor.options.nativeShortcut(String(shortcutEditor.editor.overrideDraft.shortcut || ""))
            checkForConflictsAgainst: KQuickControls.ShortcutType.GlobalShortcuts
            modifierlessAllowed: false
            multiKeyShortcutsAllowed: false
            Component.onCompleted: {
                if ("patterns" in sequenceItem) {
                    sequenceItem.patterns = KQuickControls.ShortcutPattern.Modifier | KQuickControls.ShortcutPattern.ModifierAndKey;
                }
            }
            onKeySequenceModified: shortcutEditor.setShortcut(String(shortcutEditor.editor.options.portableShortcut(keySequence) || ""))
        }
        // The field above is disabled with its clear button; a stored shortcut can still be removed.
        QQC2.Button {
            objectName: "removeShortcut"
            visible: shortcutEditor.unavailable && !shortcutEditor.editor.effectiveReadOnly
                     && String(shortcutEditor.editor.overrideDraft.shortcut || "") !== ""
            icon.name: "list-remove"
            text: i18ndc(K.domain, "@action:button", "Remove Shortcut")
            onClicked: shortcutEditor.setShortcut("")
        }
        Controls.HintMessage {
            objectName: "shortcutError"
            visible: shortcutEditor.error !== ""
            type: "error"
            text: shortcutEditor.error
            Layout.fillWidth: true
        }
        Controls.HintMessage {
            objectName: "shortcutUnavailable"
            visible: shortcutEditor.unavailable
            type: "info"
            text: !shortcutEditor.moduleBuilt ? i18nd(K.domain, "Global shortcuts are not available: Super Launchbox was installed without its optional shortcuts part.")
                : shortcutEditor.editor.shortcutsEnabled === false || !shortcutEditor.moduleBroken
                    ? i18nd(K.domain, "Global shortcuts are turned off in the settings.")
                    : i18nd(K.domain, "Global shortcuts are not available: the shortcuts part of Super Launchbox cannot be loaded. Run its install script again, then restart Plasma.")
            Layout.fillWidth: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 20
        }
        Controls.HintMessage {
            objectName: "shortcutConflict"
            visible: shortcutEditor.shortcutState === "conflict"
            type: "warning"
            text: shortcutEditor.shortcutConflict !== "" ? i18nd(K.domain, "%1 already uses this shortcut. Choose a different one.", shortcutEditor.shortcutConflict)
                                                         : i18nd(K.domain, "Another program already uses this shortcut. Choose a different one.")
            Layout.fillWidth: true
        }
    }

    /// EP-3 run at login: one runAtLogin object; disabled for root items and untrusted
    /// launchers (S15); the unit's state and file. A FormLayout of its own: the page puts it
    /// in its label column with twinFormLayouts.
    component LoginEditor: Kirigami.FormLayout {
        id: loginEditor

        required property var editor
        readonly property var login: editor.instance ? editor.instance.login : null
        readonly property var value: J.isObject(editor.overrideDraft.runAtLogin) ? editor.overrideDraft.runAtLogin : ({})
        /// The chain editor: a step is an untrusted launcher.
        readonly property bool untrustedStep: editor.hasUntrusted === true
        readonly property bool untrusted: untrustedStep || (editor.row !== null && editor.row !== undefined && editor.row.untrustedLauncher === true)
        readonly property bool blocked: editor.effectiveRoot || untrusted
        readonly property string restart: String(value.restart || "no")
        property var state: ({})
        property string unitText: ""

        function setValue(name, v) {
            const next = Object.assign({ enabled: false, delaySec: 0, restart: "no", restartSec: 5 }, value);
            next[name] = v;
            editor.setOverrideDraftField("runAtLogin", next);
        }

        function readState() {
            state = login ? J.parse(J.stringify(login.state(editor.itemKey)), {}) : {};
        }

        Component.onCompleted: readState()

        Connections {
            target: loginEditor.login
            ignoreUnknownSignals: true
            function onStatesChanged() {
                loginEditor.readState();
            }
        }

        Item {
            Kirigami.FormData.isSection: true
        }
        QQC2.CheckBox {
            objectName: "loginEnabled"
            Kirigami.FormData.label: i18nd(K.domain, "At login:")
            text: i18nd(K.domain, "Start it when I log in")
            // What is on can always be turned off, also where it can no longer be turned on.
            enabled: !loginEditor.editor.effectiveReadOnly
                     && (loginEditor.value.enabled === true
                         || (!loginEditor.blocked && (loginEditor.login === null || loginEditor.login.available !== false)))
            checked: loginEditor.value.enabled === true
            onToggled: loginEditor.setValue("enabled", checked)
        }
        Controls.HintMessage {
            objectName: "loginRootNote"
            visible: loginEditor.editor.effectiveRoot
            type: "info"
            text: i18nd(K.domain, "Items that run as administrator cannot start at login in this version.")
            Layout.fillWidth: true
        }
        Controls.HintMessage {
            objectName: "loginUntrustedNote"
            visible: loginEditor.untrusted && !loginEditor.editor.effectiveRoot
            type: "info"
            text: loginEditor.untrustedStep ? i18nd(K.domain, "A step of this chain is a launcher that is not marked as trusted, so the chain cannot start at login.")
                                            : i18nd(K.domain, "This launcher is not marked as trusted, so it cannot start at login.")
            Layout.fillWidth: true
        }
        QQC2.SpinBox {
            objectName: "loginDelay"
            Kirigami.FormData.label: i18nd(K.domain, "Delay:")
            enabled: !loginEditor.editor.effectiveReadOnly && !loginEditor.blocked
            from: 0
            to: 600
            value: Number(loginEditor.value.delaySec || 0)
            textFromValue: (v, locale) => i18ndc(K.domain, "seconds in a spin box", "%1 s", v)
            valueFromText: (text, locale) => parseInt(text, 10) || 0
            onValueModified: loginEditor.setValue("delaySec", value)
        }
        RowLayout {
            Kirigami.FormData.label: i18nd(K.domain, "Restart:")
            enabled: !loginEditor.editor.effectiveReadOnly && !loginEditor.blocked
            QQC2.ComboBox {
                objectName: "loginRestart"
                textRole: "text"
                valueRole: "value"
                model: [
                    { value: "no", text: i18ndc(K.domain, "@item:inlistbox restart", "Never") },
                    { value: "on-failure", text: i18ndc(K.domain, "@item:inlistbox restart", "When it fails") },
                    { value: "always", text: i18ndc(K.domain, "@item:inlistbox restart", "Always") }
                ]
                currentIndex: Math.max(0, K.indexIn(model, loginEditor.restart))
                onActivated: index => loginEditor.setValue("restart", model[index].value)
            }
            QQC2.Label {
                visible: loginEditor.restart !== "no"
                text: i18nd(K.domain, "after")
            }
            QQC2.SpinBox {
                objectName: "loginRestartSec"
                visible: loginEditor.restart !== "no"
                from: 1
                to: 3600
                value: Number(loginEditor.value.restartSec || 5)
                textFromValue: (v, locale) => i18ndc(K.domain, "seconds in a spin box", "%1 s", v)
                valueFromText: (text, locale) => parseInt(text, 10) || 1
                onValueModified: loginEditor.setValue("restartSec", value)
            }
        }
        Controls.HintMessage {
            objectName: "loginRestartTerminal"
            visible: loginEditor.restart !== "no" && loginEditor.editor.runsInTerminal === true
            type: "warning"
            text: loginEditor.editor.options.noteText("N25")
            Layout.fillWidth: true
        }
        Controls.HintMessage {
            objectName: "loginState"
            visible: loginEditor.state.state !== undefined
            type: loginEditor.state.state === "failed" || loginEditor.state.state === "error" ? "error" : "info"
            text: {
                const st = String(loginEditor.state.state || "");
                const label = K.loginStateLabel(st);
                const shown = label ? i18nd(K.domain, label) : st;
                return loginEditor.state.error ? i18nd(K.domain, "%1: %2", shown, loginEditor.editor.options.loginErrorText(String(loginEditor.state.error))) : shown;
            }
            Layout.fillWidth: true
        }
        RowLayout {
            visible: loginEditor.login !== null && loginEditor.editor.itemKey !== "" // "": a chain not saved yet
            QQC2.Button {
                objectName: "showUnitFile"
                text: i18ndc(K.domain, "@action:button", "Show Startup File…")
                onClicked: {
                    loginEditor.unitText = String(loginEditor.login.unitFileText(loginEditor.editor.itemKey) || "");
                    unitDialog.open();
                }
            }
            QQC2.Button {
                objectName: "reenableLogin"
                visible: loginEditor.state.state === "disabled"
                text: i18ndc(K.domain, "@action:button", "Enable Again")
                onClicked: loginEditor.login.reenable(loginEditor.editor.itemKey)
            }
        }
        Controls.HintMessage {
            objectName: "sessionTargetInactive"
            visible: loginEditor.login !== null && loginEditor.login.sessionTargetInactive === true
            type: "warning"
            text: i18nd(K.domain, "Plasma was started without systemd, so login items may not start.")
            Layout.fillWidth: true
        }
        Controls.HintMessage {
            objectName: "loginDuplicate"
            visible: loginEditor.state.duplicate === true
            type: "warning"
            text: i18nd(K.domain, "This item also starts at login from another Super Launchbox widget.")
            Layout.fillWidth: true
        }
        Controls.HintMessage {
            objectName: "loginUnavailable"
            visible: loginEditor.login !== null && loginEditor.login.available === false
            type: "warning"
            text: i18nd(K.domain, "Starting items at login is not possible on this system: it needs systemd user services.")
            Layout.fillWidth: true
            Layout.preferredWidth: Kirigami.Units.gridUnit * 20
        }

        QQC2.Dialog {
            id: unitDialog
            objectName: "unitDialog"
            parent: QQC2.Overlay.overlay
            anchors.centerIn: parent
            modal: true
            title: i18ndc(K.domain, "@title:window", "Startup File")
            footer: QQC2.DialogButtonBox {
                QQC2.Button {
                    icon.name: "edit-copy"
                    text: i18ndc(K.domain, "@action:button", "Copy")
                    onClicked: loginEditor.editor.instance.copyText(loginEditor.unitText)
                }
                QQC2.Button {
                    text: i18ndc(K.domain, "@action:button", "Close")
                    QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.RejectRole
                }
            }
            QQC2.TextArea {
                text: loginEditor.unitText
                textFormat: TextEdit.PlainText
                readOnly: true
                selectByMouse: true
                font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
                wrapMode: TextEdit.NoWrap
            }
        }
    }

    // ---- dialogs ----

    KIconThemes.IconDialog {
        id: iconDialog
        onIconNameChanged: iconName => {
            if (iconName) {
                win.setOverrideDraftField("icon", iconName);
            }
        }
    }

    FileDialog {
        id: iconFileDialog
        nameFilters: [i18nd(K.domain, "Images (*.png *.svg *.svgz *.jpg *.jpeg *.ico *.xpm)")]
        onAccepted: {
            const url = String(selectedFile);
            win.setOverrideDraftField("icon", url.startsWith("file://") ? decodeURIComponent(url.slice(7)) : url);
        }
    }

    QQC2.Dialog {
        id: presetDialog
        objectName: "presetDialog"
        anchors.centerIn: parent
        modal: true
        title: i18ndc(K.domain, "@title:window", "Save Settings as Preset")
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAboutToShow: {
            presetNameField.text = "";
            presetIconField.text = "";
        }
        Component.onCompleted: {
            const ok = standardButton(QQC2.Dialog.Ok);
            if (ok) {
                ok.enabled = Qt.binding(() => presetNameField.text.trim() !== "");
            }
        }
        onAccepted: {
            const id = win.saveAsPreset(presetNameField.text.trim(), presetIconField.text.trim());
            d.errorText = id !== "" ? "" : String(win.store.errorText || "") || i18nd(K.domain, "The preset could not be saved.");
        }
        ColumnLayout {
            QQC2.TextField {
                id: presetNameField
                objectName: "presetNameField"
                placeholderText: i18ndc(K.domain, "@info:placeholder", "Preset name")
                maximumLength: 100
                Layout.fillWidth: true
            }
            QQC2.TextField {
                id: presetIconField
                objectName: "presetIconField"
                placeholderText: i18ndc(K.domain, "@info:placeholder", "Icon name (optional)")
                Layout.fillWidth: true
            }
        }
    }

    /// EP-1 "Save Settings as Preset…": the preset gets the settings without the root fields; the
    /// draft links it and keeps only the fields a preset cannot hold.
    function saveAsPreset(name, icon) {
        if (name === "" || !store) {
            return "";
        }
        const settings = J.isObject(d.draft.settings) ? d.draft.settings : {};
        const id = store.addPreset(name, icon, J.withoutFields(settings, ["runAsRoot", "rootDisplay", "allowDangerousEnv"]));
        if (!id) {
            return "";
        }
        const kept = {};
        for (const f of ["runAsRoot", "rootDisplay", "allowDangerousEnv"]) {
            if (settings[f] !== undefined) {
                kept[f] = settings[f];
            }
        }
        setDraft(J.set(J.set(d.draft, "preset", String(id)), "settings", Object.keys(kept).length > 0 ? kept : undefined));
        return String(id);
    }

    QQC2.Dialog {
        id: rootDialog
        objectName: "rootDialog"

        /// The page area (right of the page list) in window coordinates; the whole window when that
        /// area is too narrow for the dialog. The dialog is centred over it and never wider than it.
        readonly property rect area: {
            // dependencies of the mapped geometry
            void [win.width, win.height, scroll.x, scroll.y, scroll.width, scroll.height, pageView.width];
            const margin = Kirigami.Units.largeSpacing;
            const p = scroll.mapToItem(null, 0, 0);
            if (scroll.width - 2 * margin >= Kirigami.Units.gridUnit * 22) {
                return Qt.rect(p.x, 0, scroll.width, win.height);
            }
            return Qt.rect(0, 0, win.width, win.height);
        }
        readonly property real maxHeight: Math.max(0, win.height - 2 * Kirigami.Units.largeSpacing)

        modal: true
        width: Math.min(area.width - 2 * Kirigami.Units.largeSpacing, Kirigami.Units.gridUnit * 34)
        height: Math.min(implicitHeight, maxHeight)
        x: Math.max(Kirigami.Units.largeSpacing, Math.min(area.x + (area.width - width) / 2, win.width - width - Kirigami.Units.largeSpacing))
        y: Math.max(Kirigami.Units.largeSpacing, (win.height - height) / 2)
        // The body scrolls inside the dialog: the buttons always keep their own row below it.
        contentHeight: rootBody.implicitHeight
        title: i18nd(K.domain, "Run %1 as administrator?", d.row && d.row.name ? String(d.row.name) : win.key)
        // The title holds the item name: plain text; the style's title label is AutoText.
        header: Kirigami.Heading {
            objectName: "rootDialogTitle"
            level: 2
            text: rootDialog.title
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            padding: Kirigami.Units.largeSpacing
        }
        footer: QQC2.DialogButtonBox {
            objectName: "rootDialogButtons"
            QQC2.Button {
                objectName: "allowRoot"
                text: i18ndc(K.domain, "@action:button", "Allow")
                enabled: d.rootReportReady && !d.rootBlocked
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.AcceptRole
            }
            QQC2.Button {
                objectName: "cancelRoot"
                text: i18ndc(K.domain, "@action:button", "Cancel")
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.RejectRole
            }
        }
        onAccepted: {
            if (d.rootReportReady && !d.rootBlocked) {
                win.allowRoot();
            }
        }
        onClosed: d.rootCheckPending = false

        contentItem: Flickable {
            id: rootFlick
            objectName: "rootDialogBody"
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            contentWidth: width
            contentHeight: rootBody.implicitHeight
            QQC2.ScrollBar.vertical: QQC2.ScrollBar {
                id: rootScrollBar
            }

            ColumnLayout {
                id: rootBody
                width: rootFlick.width - (rootScrollBar.visible ? rootScrollBar.width : 0)
                spacing: Kirigami.Units.smallSpacing

                // What this means, before the details (a first-time reader understands the dialog).
                QQC2.Label {
                    objectName: "rootIntro"
                    text: i18nd(K.domain, "A program that runs as administrator can change anything on this computer. Allow it only for programs you trust. You approve it once; Super Launchbox asks again only when the program or its command changes.")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                    Layout.bottomMargin: Kirigami.Units.smallSpacing
                }

                // The file, once, with a copy button; the command line only when it is more than the file.
                GridLayout {
                    columns: 2
                    columnSpacing: Kirigami.Units.largeSpacing
                    rowSpacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    QQC2.Label {
                        text: i18ndc(K.domain, "@label", "File:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                    }
                    RowLayout {
                        spacing: 0
                        Layout.fillWidth: true
                        QQC2.TextArea {
                            objectName: "rootPath"
                            text: d.rootFilePath
                            textFormat: TextEdit.PlainText
                            readOnly: true
                            selectByMouse: true
                            wrapMode: TextEdit.WrapAnywhere
                            font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
                            background: null
                            Layout.fillWidth: true
                            Accessible.name: i18ndc(K.domain, "@label", "File")
                        }
                        QQC2.ToolButton {
                            objectName: "copyRootPath"
                            icon.name: "edit-copy"
                            display: QQC2.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Copy Path")
                            Accessible.name: text
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                            Layout.alignment: Qt.AlignTop
                            onClicked: win.instance.copyText(d.rootFilePath)
                        }
                    }
                    QQC2.Label {
                        visible: d.rootCommandShown
                        text: i18ndc(K.domain, "@label", "Command:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                        Layout.topMargin: Kirigami.Units.smallSpacing
                    }
                    Controls.CommandPreview {
                        objectName: "rootPreview"
                        visible: d.rootCommandShown
                        preview: ({ commandLine: d.rootCommandLine })
                        instance: win.instance
                        Layout.fillWidth: true
                    }
                }
                QQC2.BusyIndicator {
                    visible: !d.rootReportReady
                    running: visible
                    Layout.alignment: Qt.AlignHCenter
                }
                Repeater {
                    model: d.rootFindings
                    delegate: Controls.HintMessage {
                        required property var modelData
                        objectName: "rootFinding"
                        type: String(modelData.severity).toLowerCase() === "block" || String(modelData.severity).toLowerCase() === "error" ? "error"
                              : String(modelData.severity).toLowerCase() === "info" ? "info" : "warning"
                        text: win.rootFindingText(modelData)
                        Layout.fillWidth: true
                    }
                }
                Repeater {
                    model: d.rootActions.filter(a => a.startsWith("use-method:"))
                    delegate: QQC2.Button {
                        required property string modelData
                        objectName: "useMethod-" + modelData.slice(11)
                        text: modelData.slice(11) === "sudo-nopasswd" ? i18ndc(K.domain, "@action:button", "Use Sudo Without a Password Instead")
                                                                       : i18ndc(K.domain, "@action:button", "Use %1 Instead", win.methodText(modelData.slice(11)))
                        onClicked: win.useMethod(modelData.slice(11))
                    }
                }
                // The plan's notes and warnings (the command line itself is above).
                Controls.CommandPreview {
                    objectName: "rootPreviewNotes"
                    preview: ({ notes: J.toArray(d.rootPreview.notes), warnings: J.toArray(d.rootPreview.warnings) })
                    instance: win.instance
                    Layout.fillWidth: true
                }
                QQC2.Label {
                    objectName: "rootMethod"
                    text: win.rootMethodText()
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                // The protected copy (adopt) is offered at the first launch; say here what it is.
                ColumnLayout {
                    objectName: "rootProtectedCopy"
                    property bool expanded: false
                    visible: d.rootActions.indexOf("adopt") !== -1
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    QQC2.Label {
                        objectName: "rootProtectedCopySummary"
                        text: i18nd(K.domain, "When you start it, Super Launchbox offers “Make a Protected Copy…”.") + " " + i18nd(K.domain, K.protectedCopy.summary)
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    QQC2.ToolButton {
                        objectName: "rootProtectedCopyMore"
                        text: parent.expanded ? i18ndc(K.domain, "@action:button", "Hide Details")
                                              : i18ndc(K.domain, "@action:button", "How Does a Protected Copy Work?")
                        icon.name: parent.expanded ? "arrow-up" : "help-contextual"
                        onClicked: parent.expanded = !parent.expanded
                    }
                    Repeater {
                        model: parent.expanded ? K.protectedCopy.steps : []
                        delegate: QQC2.Label {
                            required property string modelData
                            required property int index
                            text: i18nd(K.domain, "%1. %2", index + 1, i18nd(K.domain, modelData))
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                            Layout.leftMargin: Kirigami.Units.largeSpacing
                        }
                    }
                }
                QQC2.Label {
                    objectName: "rootHonesty"
                    // The honesty text, without repeating the intro ("asks again") or the
                    // explanation above it.
                    text: i18nd(K.domain, "Super Launchbox also checks that only you and the administrator can change this program. It cannot protect against programs that already run as you.")
                          + (d.rootActions.indexOf("adopt") !== -1 ? "" : " " + i18nd(K.domain, "A protected copy of the program rules that out for the program itself."))
                    textFormat: Text.PlainText
                    font: Kirigami.Theme.smallFont
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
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
            text: i18nd(K.domain, "The changes to %1 have not been applied.", d.row && d.row.name ? String(d.row.name) : win.key)
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
    }

    QQC2.Dialog {
        id: resetDialog
        objectName: "resetDialog"
        anchors.centerIn: parent
        width: Math.min(win.width - Kirigami.Units.gridUnit * 2, Kirigami.Units.gridUnit * 26)
        modal: true
        title: i18ndc(K.domain, "@title:window", "Reset All")
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAboutToShow: resetLabel.text = win.resetText()
        onAccepted: win.resetItem()
        QQC2.Label {
            id: resetLabel
            objectName: "resetText"
            width: resetDialog.availableWidth
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
        }
    }
}
