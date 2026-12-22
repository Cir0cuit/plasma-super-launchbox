// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunSettingsForm — the one form for the three layers that edit run settings: the item editor
// (formLayer "item"), the Run Defaults page ("global") and the preset sheet ("preset").
//
// Contract:
//  * `value` is this layer's SPARSE object and is never changed: every edit emits edited() with a
//    NEW object built by cfgjson.js; "reset to inherited" removes the key. The form never writes
//    resolved keys (`*Configured`, `notes`).
//  * Schema-driven: types, allowed values, ranges, patterns and per-layer permissions come from
//    `options.schema` (RunOptions, a list of FieldSpec maps). A field is shown only when the layer
//    may set it and, with `fields` given, when it is in that whitelist (then the section rules
//    below do not apply). Combo boxes list exactly `allowed`, in schema order, further limited by
//    the installed terminals, the available elevators and the runners of the kind.
//  * validity.disabled entries grey out that value with the reason as tooltip; a shown value that
//    is disabled gets a warning hint. Problems that K.problemField maps to a field are shown under
//    it; the others are left to the editor. "Automatic (%1)" labels appear on the item layer.
//    readOnly disables every control.
//  * Section visibility: on the item layer by the effective run mode / kind; on the global and
//    preset layers every section is shown under its title.
//  * Progressive disclosure: with `showAdvanced` false the rarely needed fields of
//    `advancedFields` (resource limits, priorities, environment filtering, interpreter and Wine
//    details, output buffering, …) are left out, unless this layer sets them: a value the user set
//    is never hidden. A section whose fields are all left out disappears with its title. The
//    whitelist (`fields`) ignores it. The host remembers the choice (the editor window, the pages).
//  * The sections are FormLayouts that share one label column (twinFormLayouts), so a page reads as
//    one form; `alignWith` adds a FormLayout of the page around the form to that column.
//
// Implementation choices:
//  * The layer property is `formLayer`, not `layer`: Item.layer is a FINAL grouped property, so a
//    QML file cannot redeclare it.
//  * `options` (default: the RunOptions singleton) is the source of the schema and the texts, so the
//    tests can run the form against a stand-in schema as well; `tools` (the instance's ToolProbe,
//    may be null on configuration pages), `instance` (copy buttons) and `presetName` (provenance
//    caption) are inputs the editor and pages pass in.
//  * `inherited` may be a resolved map (Settings::toJson, e.g. instance.inheritedSettings): for the
//    four configured/resolved pairs (runMode, logOutput, runner, workingDir) the form reads
//    `<name>Configured`, the value this layer inherits, and not the value it resolved to without
//    this layer: logOutput "auto" resolves by the run mode, which this layer may change, so the
//    inherited row shows "Automatic (%1)" with the resolution from `effective`.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls
import "sections" as Sections

ColumnLayout {
    id: root

    property string formLayer: "item"              // "global" | "preset" | "item"
    property var value: ({})                        // this layer's sparse object; INPUT, never mutated
    property var inherited: ({})                    // effective values without this layer
    property var provenance: ({})                   // field (and "env.<NAME>") → layer id
    property var effective: ({})                    // effective values with this layer
    property var validity: ({ disabled: [], notes: [], problems: [] })
    property string kind: ""                        // kind id; "" on the global and preset layers
    property var item: null                         // model.get(key) on the item layer
    property var sections: ["mode", "terminal", "headless", "service", "root", "argsEnv", "runner", "resources", "behaviour"]
    property var fields: null                       // optional whitelist of field names
    property bool readOnly: false
    /// False leaves the advancedFields out (unless set on this layer).
    property bool showAdvanced: true

    property var options: RunOptions
    property var tools: null
    property var instance: null
    property string presetName: ""
    /// A FormLayout outside the form whose label column the sections share (null: only each other).
    property Item alignWith: null

    signal edited(var newValue)
    signal rootConfirmRequested()
    /// "Show Them" of the hint about hidden advanced settings (the host turns them on).
    signal showAdvancedRequested()

    /// Fields of each section (for the whitelist rule and for "is anything shown in it").
    readonly property var sectionFields: ({
        mode: ["runMode", "logOutput", "unbufferedOutput"],
        terminal: ["terminalApp", "terminalCustom", "terminalHold", "terminalHoldAction"],
        headless: ["headlessXvfb", "headlessXvfbScreen", "headlessOffscreenToolkits"],
        service: ["serviceRestart", "serviceRestartSec"],
        root: ["runAsRoot", "elevationMethod", "rootDisplay", "allowDangerousEnv"],
        argsEnv: ["args", "promptArgs", "workingDir", "env", "inheritEnv"],
        runner: ["runner", "interpreter", "interpreterArgs", "pythonVenv", "wineBinary", "protonPath", "winePrefix", "wineDebug",
                 "javaBinary", "appImageMode", "customCommand", "flatpakBranch", "flatpakCommand"],
        resources: ["nice", "ioClass", "ioPriority", "cpuQuota", "memoryMax", "memoryHigh", "cpuWeight", "stopTimeoutSec"],
        behaviour: ["singleInstance", "singleInstanceAction", "confirmBeforeRun", "notify", "notifyMinDurationSec"]
    })

    /// Fields that only "Show Advanced Settings" shows (a field this layer sets is always shown).
    readonly property var advancedFields: ["unbufferedOutput", "headlessXvfbScreen", "headlessOffscreenToolkits", "serviceRestartSec",
                                           "allowDangerousEnv", "inheritEnv", "interpreterArgs", "pythonVenv", "wineDebug",
                                           "appImageMode", "flatpakBranch", "flatpakCommand",
                                           "nice", "ioClass", "ioPriority", "cpuQuota", "memoryMax", "memoryHigh", "cpuWeight", "stopTimeoutSec",
                                           "notifyMinDurationSec"]

    /// Runner entries per kind (further limited to `allowed`).
    readonly property var runnersByKind: ({
        elf: ["auto", "direct", "custom"],
        appimage: ["auto", "direct", "custom"],
        shell: ["auto", "direct", "interpreter", "custom"],
        script: ["auto", "direct", "interpreter", "custom"],
        unknown: ["auto", "interpreter", "custom"],
        exe: ["auto", "wine", "proton", "umu", "custom"],
        jar: ["auto", "java", "custom"]
    })

    readonly property var specMap: {
        const m = {};
        const list = options ? options.schema : [];
        for (let i = 0; list && i < list.length; ++i) {
            m[list[i].name] = list[i];
        }
        return m;
    }

    readonly property string effectiveRunMode: {
        const e = effective || {};
        if (e.runMode !== undefined && e.runMode !== "auto") {
            return e.runMode;
        }
        return String(current("runMode") || "");
    }

    /// The configured/resolved pairs (`<name>Configured` holds the configured value).
    readonly property var configuredPairs: ["runMode", "logOutput", "runner", "workingDir"]

    /// The label column every section lines up with (see alignWith).
    readonly property Item labelHub: alignWith !== null ? alignWith : modeSection

    readonly property bool effectiveRoot: (effective && effective.runAsRoot === true) || (value && value.runAsRoot === true)
    readonly property bool isLink: item !== null && item !== undefined && item.isLink === true

    // ---- schema and layer ----

    function spec(name) {
        return specMap[name] || null;
    }

    function allowedAtLayer(s) {
        if (formLayer === "global") {
            return s.globalAllowed === true;
        }
        if (formLayer === "preset") {
            return s.presetAllowed === true;
        }
        return s.itemAllowed === true;
    }

    /// The field exists, the layer may set it and the whitelist (if any) names it; an advanced field
    /// only with showAdvanced or when this layer sets it.
    function shown(name) {
        const s = spec(name);
        if (!s || !allowedAtLayer(s)) {
            return false;
        }
        if (fields) {
            return fields.indexOf(name) !== -1;
        }
        return showAdvanced || !isAdvanced(name) || isSet(name);
    }

    function isAdvanced(name) {
        return advancedFields.indexOf(name) !== -1;
    }

    /// `name` would be shown with the advanced settings, in a section this form shows (its
    /// own condition is the row's, see InheritField.hiddenByAdvanced).
    function hiddenByAdvanced(name) {
        if (showAdvanced || fields || !isAdvanced(name) || isSet(name)) {
            return false;
        }
        const s = spec(name);
        if (!s || !allowedAtLayer(s)) {
            return false;
        }
        for (const id in sectionFields) {
            if (sectionFields[id].indexOf(name) !== -1) {
                return sectionRuleAllows(id);
            }
        }
        return false;
    }

    /// Rows that report hiddenByAdvanced (field → true).
    property var hiddenAdvanced: ({})
    readonly property bool hasHiddenAdvanced: Object.keys(hiddenAdvanced).some(k => hiddenAdvanced[k] === true)

    function noteHiddenAdvanced(name, hidden) {
        if ((hiddenAdvanced[name] === true) !== hidden) {
            const next = Object.assign({}, hiddenAdvanced);
            next[name] = hidden;
            hiddenAdvanced = next;
        }
    }

    /// The value this layer inherits for `name` (configured, not resolved; see the contract).
    function inheritedValue(name) {
        const inh = inherited || {};
        if (configuredPairs.indexOf(name) !== -1 && inh[name + "Configured"] !== undefined) {
            return inh[name + "Configured"];
        }
        return inh[name];
    }

    function current(name) {
        const v = value || {};
        return v[name] !== undefined ? v[name] : inheritedValue(name);
    }

    function isSet(name) {
        return (value || {})[name] !== undefined;
    }

    function set(name, v) {
        edited(J.set(value || {}, name, v));
    }

    function reset(name) {
        edited(J.remove(value || {}, name));
    }

    /// Is section `id` shown?
    function sectionShown(id) {
        const names = sectionFields[id] || [];
        return names.some(n => shown(n)) && sectionRuleAllows(id);
    }

    /// sectionShown() without the fields: the section is on this page and its rule (run mode,
    /// links) holds.
    function sectionRuleAllows(id) {
        if (sections.indexOf(id) === -1) {
            return false;
        }
        if (fields || formLayer !== "item") {
            return true;
        }
        switch (id) {
        case "terminal":
            return effectiveRunMode === "terminal";
        case "headless":
            return effectiveRunMode === "headless";
        case "service":
            return effectiveRunMode === "service";
        case "root":
            return !isLink;
        }
        return true;
    }

    // ---- texts ----

    /// Translates an I18N_NOOP label from kinds.js; "" stays "" (i18nd needs a non-empty text).
    function tl(label) {
        return label ? i18nd(K.domain, label) : "";
    }

    function reasonText(code, args) {
        const c = String(code || "");
        if (c === "") {
            return "";
        }
        const t = c.startsWith("N") ? options.noteText(c) : options.findingText(c, args || []);
        return t || c;
    }

    function terminalName(id) {
        const terms = tools && tools.terminals ? tools.terminals : [];
        for (let i = 0; i < terms.length; ++i) {
            if (terms[i].id === id) {
                return terms[i].name || id;
            }
        }
        const templates = options && options.terminalTemplates ? options.terminalTemplates : [];
        for (let i = 0; i < templates.length; ++i) {
            if (templates[i].id === id) {
                return templates[i].name || id;
            }
        }
        return id;
    }

    function terminalInfo(id) {
        const terms = tools && tools.terminals ? tools.terminals : [];
        for (let i = 0; i < terms.length; ++i) {
            if (terms[i].id === id) {
                return terms[i];
            }
        }
        return null;
    }

    /// Plain label of a value of `field` (no "Automatic (…)" wrapping).
    function plainValueText(field, v) {
        if (v === undefined || v === null) {
            return "";
        }
        if (field === "terminalApp") {
            if (v === "default") {
                const def = tools && tools.defaultTerminal ? terminalName(tools.defaultTerminal) : "";
                return def !== "" ? i18nd(K.domain, "Plasma's default terminal (%1)", def)
                                  : i18nd(K.domain, "Plasma's default terminal");
            }
            if (v === "custom") {
                return i18nd(K.domain, "Custom command");
            }
            return terminalName(v);
        }
        if (typeof v === "boolean") {
            return v ? i18ndc(K.domain, "@item:inlistbox setting value", "On") : i18ndc(K.domain, "@item:inlistbox setting value", "Off");
        }
        if (J.isList(v)) {
            return J.toArray(v).join(" ");
        }
        if (typeof v === "object") {
            return Object.keys(v).sort().join(", ");
        }
        const label = tl(K.valueLabel(field, String(v)));
        if (label !== "") {
            return label;
        }
        if (v === "auto") {
            return i18nd(K.domain, "Automatic");
        }
        return String(v);
    }

    /// "Automatic (%1)" on the item layer for the fields that resolve `auto`.
    function valueText(field, v) {
        const autoFields = ["runMode", "logOutput", "runner", "appImageMode", "pythonVenv", "unbufferedOutput"];
        if (v === "auto" && autoFields.indexOf(field) !== -1) {
            if (formLayer !== "item") {
                return i18nd(K.domain, "Automatic");
            }
            let resolved = (effective || {})[field];
            if (field === "pythonVenv" && resolved === "") {
                resolved = "none";
            }
            if (resolved === undefined || resolved === null || resolved === "auto" || resolved === "") {
                return i18nd(K.domain, "Automatic");
            }
            return i18nd(K.domain, "Automatic (%1)", plainValueText(field, resolved));
        }
        if (v === "" && (field === "workingDir" || field === "interpreter" || field === "wineBinary" || field === "protonPath"
                         || field === "javaBinary" || field === "winePrefix")) {
            return i18nd(K.domain, "Automatic");
        }
        const t = plainValueText(field, v);
        return t !== "" ? t : i18ndc(K.domain, "@item:inlistbox empty setting value", "(empty)");
    }

    /// The reason text when `v` of `field` is disabled by validity, else "".
    function disabledReason(field, v) {
        const list = validity && validity.disabled ? validity.disabled : [];
        for (let i = 0; i < list.length; ++i) {
            const e = list[i];
            if (e.field === field && J.equal(e.value, v)) {
                // The value is the subject of the text ("%1 is not installed or too old."): a
                // method, or a terminal by its name (without it: "⚠  is not installed…").
                return reasonText(e.reason, typeof v === "string" ? [field === "terminalApp" ? terminalName(v) : v] : []);
            }
        }
        if (field === "elevationMethod") {
            const el = elevator(v);
            if (el && el.available === false) {
                return el.reason ? options.findingText(el.reason, [String(v)]) || el.reason : "";
            }
        }
        return "";
    }

    function elevator(id) {
        const list = tools && tools.elevators ? tools.elevators : [];
        for (let i = 0; i < list.length; ++i) {
            if (list[i].id === id) {
                return list[i];
            }
        }
        return null;
    }

    /// Combo entries [{value, text, enabled, reason}] for an enum field.
    function entries(field, shownValue) {
        const s = spec(field);
        if (!s) {
            return [];
        }
        let values = (s.allowed || []).slice();
        if (field === "terminalApp" && tools && tools.terminals) {
            // Templates only when installed; a stored id stays selectable.
            values = values.filter(v => v === "default" || v === "custom" || terminalInfo(v) !== null || v === shownValue);
        }
        if (field === "runner" && formLayer === "item" && kind !== "") {
            const byKind = runnersByKind[kind];
            if (byKind) {
                values = values.filter(v => byKind.indexOf(v) !== -1
                                       && !(v === "direct" && (kind === "shell" || kind === "script") && item && item.executable === false));
            }
        }
        if (shownValue !== undefined && shownValue !== null && values.indexOf(shownValue) === -1 && typeof shownValue === "string") {
            values.push(shownValue);
        }
        return values.map(v => {
            let text = valueText(field, v);
            if (field === "terminalApp" && v !== "default" && v !== "custom") {
                const info = terminalInfo(v);
                if (tools && tools.terminals && info === null) {
                    text = i18nd(K.domain, "%1 (not installed)", terminalName(v));
                } else if (info !== null && info.tested === false) {
                    text = i18nd(K.domain, "%1 (untested)", terminalName(v));
                }
            }
            const reason = disabledReason(field, v);
            return { value: v, text: text, enabled: reason === "", reason: reason };
        });
    }

    /// Caption: where an inherited value comes from.
    function sourceText(field) {
        if (formLayer === "global") {
            return i18nd(K.domain, "Built-in default");
        }
        const p = (provenance || {})[field];
        switch (p) {
        case "global":
            return i18nd(K.domain, "From the widget defaults");
        case "preset":
            return presetName !== "" ? i18nd(K.domain, "From preset “%1”", presetName) : i18nd(K.domain, "From the preset");
        case "sidecar":
            return i18nd(K.domain, "From the folder settings (.launchbox.json)");
        }
        return i18nd(K.domain, "Built-in default");
    }

    /// Hints of one field: the shown value is disabled, and the problems mapped to it.
    function fieldHints(field, shownValue) {
        const out = [];
        const reason = disabledReason(field, shownValue);
        if (reason !== "" && !(typeof shownValue === "boolean" && shownValue === false)) {
            out.push({ type: "warning", text: reason });
        }
        // A switch that cannot be turned on says why (E11, S21 …), not only in a tooltip.
        if (shownValue === false && spec(field) && spec(field).type === "bool") {
            const onReason = disabledReason(field, true);
            if (onReason !== "") {
                out.push({ type: "info", text: onReason });
            }
        }
        const problems = validity && validity.problems ? validity.problems : [];
        for (let i = 0; i < problems.length; ++i) {
            const p = problems[i];
            const code = typeof p === "string" ? p : p.code;
            if (K.problemField(code) === field) {
                const text = (typeof p === "object" && p.text) ? p.text : options.findingText(code, (p && p.args) || []);
                out.push({ type: (p && (p.severity === "block" || p.severity === "error")) ? "error" : "warning", text: text || code });
            }
        }
        // One line per text: a disabled value and a problem often say the same thing ("No
        // terminal program was found."). The first, most specific entry stays.
        return out.filter((h, i) => out.findIndex(o => o.text === h.text) === i);
    }

    /// Problems without a known field (shown by the editor above the preview).
    function unplacedProblems() {
        const out = [];
        const problems = validity && validity.problems ? validity.problems : [];
        for (let i = 0; i < problems.length; ++i) {
            const p = problems[i];
            const code = typeof p === "string" ? p : p.code;
            if (K.problemField(code) === "") {
                out.push(p);
            }
        }
        return out;
    }

    function copyText(text) {
        if (instance) {
            instance.copyText(text);
        }
    }

    objectName: "runSettingsForm"
    spacing: Kirigami.Units.largeSpacing

    Kirigami.InlineMessage {
        objectName: "noSchema"
        visible: Object.keys(root.specMap).length === 0
        type: Kirigami.MessageType.Error
        text: i18nd(K.domain, "The run settings cannot be shown: the Super Launchbox components are incomplete.")
        Layout.fillWidth: true
    }

    Sections.ModeSection {
        id: modeSection
        objectName: "section-mode"
        form: root
        twinFormLayouts: root.alignWith !== null ? [root.alignWith] : []
        visible: root.sectionShown("mode")
        Layout.fillWidth: true
    }
    Sections.TerminalSection {
        objectName: "section-terminal"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("terminal")
        Layout.fillWidth: true
    }
    Sections.HeadlessSection {
        objectName: "section-headless"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("headless")
        Layout.fillWidth: true
    }
    Sections.ServiceSection {
        objectName: "section-service"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("service")
        Layout.fillWidth: true
    }
    Sections.RootSection {
        objectName: "section-root"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("root")
        Layout.fillWidth: true
    }
    Sections.ArgsEnvSection {
        objectName: "section-argsEnv"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("argsEnv")
        Layout.fillWidth: true
    }
    Sections.RunnerSection {
        objectName: "section-runner"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("runner")
        Layout.fillWidth: true
    }
    Sections.ResourcesSection {
        objectName: "section-resources"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("resources")
        Layout.fillWidth: true
    }
    Sections.BehaviourSection {
        objectName: "section-behaviour"
        form: root
        twinFormLayouts: [root.labelHub]
        visible: root.sectionShown("behaviour")
        Layout.fillWidth: true
    }

    // Rows of this page are hidden with the advanced settings.
    Controls.HintMessage {
        objectName: "advancedHint"
        visible: root.hasHiddenAdvanced
        type: "info"
        text: i18nd(K.domain, "Some rarely needed settings are hidden here (“Show Advanced Settings”).")
        actionText: i18ndc(K.domain, "@action:button", "Show Them")
        onActionTriggered: root.showAdvancedRequested()
        Layout.fillWidth: true
    }
}
