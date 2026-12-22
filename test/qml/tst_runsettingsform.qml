// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunSettingsForm, InheritField and the nine sections: fields per layer (global hides args and
// runAsRoot, preset hides the root fields, the chain whitelist), combo entries = the schema's
// allowed values, edited() emits a NEW sparse object and never changes `value`, reset removes the
// key, disabled entries and hints from validity, pattern refusal, "Automatic (%1)" labels,
// provenance captions, and rootConfirmRequested instead of edited() when runAsRoot is switched on.
// Kirigami.FormData.buddyFor of every row is one Kirigami accepts: a direct child of the row, or a
// nested first row only where nested buddies exist (Kirigami 6.26+, detected through
// org.kde.kirigami.forms), so Kirigami 6.13 prints no "must be a direct child".
//
// The form gets its schema from `options`. Most cases use the stand-in below, so that the
// form's own rules are tested independently of RunOptions; the cases marked "real RunOptions" run
// the form against the RunOptions singleton of the module.

import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

import io.github.cir0cuit.superlaunchbox.core

import "../../package/contents/ui/controls" as Controls
import "../../package/contents/ui/forms" as Forms
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "RunSettingsForm"
    when: windowShown
    // TestCase is invisible by default; the rows' `visible` is what the cases look at.
    visible: true
    width: 900
    height: 2400

    // A RunOptions stand-in with a field table of its own, so the form can be tested independently
    // of RunOptions. The resolver is a plain merge (builtin ⊕ layers, "auto" run mode → detached);
    // validity is whatever the test assigns.
    QtObject {
        id: fakeOptions

        // name, type, builtin, allowed (space separated), layers (G P S I A), min, max, pattern
        readonly property var rows: [
            ["runMode", "string", "auto", "auto terminal detached headless service", "GPSIA"],
            ["terminalApp", "string", "default", "default custom konsole xterm kitty alacritty foot wezterm gnome-terminal kgx ptyxis xdg-terminal-exec", "GPSIA"],
            ["terminalCustom", "string", "", "", "GPSI"],
            ["terminalHold", "string", "keepOnError", "close keep keepOnError", "GPSIA"],
            ["terminalHoldAction", "string", "prompt", "prompt shell", "GPSI"],
            ["headlessXvfb", "bool", false, "", "GPSIA"],
            ["headlessXvfbScreen", "string", "1920x1080x24", "", "GPSI", 0, 0, "[0-9]{2,5}x[0-9]{2,5}x(8|16|24|30)"],
            ["headlessOffscreenToolkits", "bool", false, "", "GPSI"],
            ["serviceRestart", "string", "no", "no on-failure always", "GPSI"],
            ["serviceRestartSec", "int", 5, "", "GPSI", 1, 3600],
            ["logOutput", "string", "auto", "auto file journal none", "GPSIA"],
            ["unbufferedOutput", "string", "auto", "auto on off", "GPSI"],
            ["runAsRoot", "bool", false, "", "IA"],
            ["elevationMethod", "string", "pkexec", "pkexec sudo kdesu run0", "GPIA"],
            ["rootDisplay", "bool", false, "", "I"],
            ["allowDangerousEnv", "bool", false, "", "I"],
            ["workingDir", "string", "", "", "GPSI"],
            ["args", "stringlist", [], "", "PSI"],
            ["promptArgs", "bool", false, "", "PSI"],
            ["env", "envmap", ({}), "", "GPSI"],
            ["inheritEnv", "bool", true, "", "GPSI"],
            ["runner", "string", "auto", "auto direct interpreter wine proton umu java flatpak desktop custom", "PSI"],
            ["interpreter", "string", "", "", "PSI", 0, 0, "|[A-Za-z0-9._+-]+|/.*"],
            ["interpreterArgs", "stringlist", [], "", "PSI"],
            ["pythonVenv", "string", "auto", "", "GPSI"],
            ["wineBinary", "string", "", "", "GPSI"],
            ["protonPath", "string", "", "", "GPSI"],
            ["winePrefix", "string", "", "", "GPSI"],
            ["wineDebug", "string", "-all", "", "GPSI", 0, 0, "[A-Za-z0-9+,_-]{0,256}"],
            ["javaBinary", "string", "", "", "GPSI"],
            ["appImageMode", "string", "auto", "auto fuse extract", "GPSI"],
            ["customCommand", "string", "", "", "PSI"],
            ["flatpakBranch", "string", "", "", "PSI", 0, 0, "[A-Za-z0-9._-]{0,64}"],
            ["flatpakCommand", "string", "", "", "PSI", 0, 0, "[A-Za-z0-9._/+-]{0,256}"],
            ["nice", "int", 0, "", "GPSI", 0, 19],
            ["ioClass", "string", "default", "default best-effort idle", "GPSI"],
            ["ioPriority", "int", 4, "", "GPSI", 0, 7],
            ["cpuQuota", "int", 0, "", "GPSI", 0, 10000],
            ["memoryMax", "string", "", "", "GPSI", 0, 0, "|[1-9][0-9]{0,12}[KMGT]?"],
            ["memoryHigh", "string", "", "", "GPSI", 0, 0, "|[1-9][0-9]{0,12}[KMGT]?"],
            ["cpuWeight", "int", 0, "", "GPSI", 0, 10000],
            ["stopTimeoutSec", "int", 10, "", "GPSI", 1, 600],
            ["singleInstance", "bool", false, "", "GPSI"],
            ["singleInstanceAction", "string", "ask", "ask notify restart", "GPSI"],
            ["confirmBeforeRun", "bool", false, "", "GPSI"],
            ["notify", "string", "failure", "never failure always", "GPSI"],
            ["notifyMinDurationSec", "int", 0, "", "GPSI", 0, 86400]
        ]
        readonly property var schema: rows.map(r => ({
            name: r[0], type: r[1], builtin: r[2], allowed: r[3] === "" ? [] : r[3].split(" "),
            globalAllowed: r[4].indexOf("G") !== -1, presetAllowed: r[4].indexOf("P") !== -1,
            sidecarAllowed: r[4].indexOf("S") !== -1, itemAllowed: r[4].indexOf("I") !== -1,
            adhocAllowed: r[4].indexOf("A") !== -1, min: r[5] || 0, max: r[6] || 0, pattern: r[7] || "", maxLength: 4096
        }))
        readonly property var builtinDefaults: {
            const out = {};
            for (const r of rows) {
                out[r[0]] = r[2];
            }
            return out;
        }
        readonly property var terminalTemplates: [
            { id: "konsole", name: "Konsole", template: "", tested: true },
            { id: "xterm", name: "XTerm", template: "", tested: true },
            { id: "kitty", name: "kitty", template: "", tested: false }
        ]
        readonly property var builtinExtensions: ({
            sh: { enabled: true, kind: "shell", runner: "interpreter", program: "sh", args: [], mode: "" },
            py: { enabled: true, kind: "script", runner: "interpreter", program: "python3", args: [], mode: "" },
            pm: { enabled: false, kind: "script", runner: "interpreter", program: "perl", args: [], mode: "" },
            exe: { enabled: true, kind: "exe", runner: "auto", program: "", args: [], mode: "" },
            jar: { enabled: true, kind: "jar", runner: "java", program: "", args: ["-jar"], mode: "detached" }
        })
        property var validityResult: ({ disabled: [], notes: [], problems: [] })
        property int idCounter: 0
        property var calls: []

        function layerKey(layerName) {
            return layerName === "global" ? "G" : layerName === "preset" ? "P" : layerName === "sidecar" ? "S" : "I";
        }
        function merge(list) {
            const out = JSON.parse(JSON.stringify(builtinDefaults));
            for (const l of list) {
                for (const k in (l || {})) {
                    if (k === "env") {
                        out.env = Object.assign({}, out.env, l.env);
                    } else {
                        out[k] = l[k];
                    }
                }
            }
            out.runModeConfigured = out.runMode;
            if (out.runMode === "auto") {
                out.runMode = "detached";
            }
            return out;
        }
        function resolve(g, p, i, kind) {
            return merge([g, p, i]);
        }
        // Not recorded: it is called from bindings, and recording would read and write `calls`.
        function validity(eff, kind) {
            return validityResult;
        }
        function sanitize(layer, layerName) {
            calls = calls.concat([{ method: "sanitize", args: [layer, layerName] }]);
            const key = layerKey(layerName);
            const out = {};
            for (const r of rows) {
                if (layer[r[0]] !== undefined && r[4].indexOf(key) !== -1) {
                    out[r[0]] = layer[r[0]];
                }
            }
            return out;
        }
        function findingText(code, args) {
            return "finding " + code + ((args && args.length) ? " " + args.join(",") : "");
        }
        function noteText(code) {
            return "note " + code;
        }
        function resolveLayers(layers, kind) {
            calls = calls.concat([{ method: "resolveLayers", args: [layers, kind] }]);
            const order = ["global", "preset", "sidecar", "item", "adhoc"];
            const provenance = {};
            for (const name of order) {
                const l = layers[name] || {};
                for (const k in l) {
                    if (k === "env") {
                        for (const n in l.env) {
                            provenance["env." + n] = name;
                        }
                    } else {
                        provenance[k] = name;
                    }
                }
            }
            return { effective: merge(order.map(n => layers[n])), provenance: provenance };
        }
        function newId() {
            idCounter += 1;
            return ("0000000" + idCounter.toString(16)).slice(-8);
        }
        function portableShortcut(keySequence) {
            return String(keySequence);
        }
        function nativeShortcut(portable) {
            return portable;
        }
    }

    Component {
        id: formComponent
        Forms.RunSettingsForm {
            width: 860
            options: fakeOptions
        }
    }

    SignalSpy {
        id: editedSpy
        signalName: "edited"
    }

    SignalSpy {
        id: rootSpy
        signalName: "rootConfirmRequested"
    }

    Component {
        id: spyComponent
        SignalSpy {}
    }

    // SudoersSetup stand-in for RootSection
    Component {
        id: fakeSudoersComponent
        QtObject {
            property string helperMode: "approved"
            property var approvals: []
            property bool busy: false
            readonly property var calls: []
            function refresh() {
                calls.push(["refresh"]);
            }
            function removeApproval(id) {
                calls.push(["removeApproval", id]);
                return true;
            }
        }
    }

    function init() {
        // No QML warning may appear. When kinds.js has empty labels, the shared controls may warn
        // about an empty i18nd text; that one message is tolerated.
        if (K.kindLabel("elf") !== "") {
            failOnWarning(/.?/);
        } else {
            failOnWarning(/^(?![\s\S]*needs at least two parameters)[\s\S]+/);
        }
        fakeOptions.validityResult = { disabled: [], notes: [], problems: [] };
        editedSpy.clear();
        rootSpy.clear();
    }

    function makeForm(props) {
        const form = createTemporaryObject(formComponent, testCase, props || {});
        verify(form !== null);
        editedSpy.target = form;
        rootSpy.target = form;
        // Kirigami < 6.26 FormLayout moves its rows into its grid on a zero-interval timer; until
        // that ran and the layouts were polished, the sections overlap and clicks miss.
        wait(0);
        tryVerify(() => !isPolishScheduled(testCase.Window.window));
        return form;
    }

    function fieldRow(form, name) {
        return findChild(form, "field-" + name);
    }

    function isShown(form, name) {
        const row = fieldRow(form, name);
        return row !== null && row.visible;
    }

    function control(form, name) {
        const row = fieldRow(form, name);
        verify(row !== null, "no row for " + name);
        return row.loadedControl;
    }

    // ---- fields per layer ----

    function test_globalLayerHidesItemOnlyFields() {
        const form = makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults });
        verify(!form.shown("args"));
        verify(!form.shown("promptArgs"));
        verify(!form.shown("runAsRoot"));
        verify(!form.shown("rootDisplay"));
        verify(!form.shown("runner"));
        verify(form.shown("elevationMethod"));
        verify(form.shown("runMode"));
        verify(form.shown("env"));
        // Every section with a field is shown on the global layer, whatever the run mode.
        verify(form.sectionShown("terminal"));
        verify(form.sectionShown("headless"));
        verify(form.sectionShown("service"));
        verify(form.sectionShown("root"));
        verify(isShown(form, "elevationMethod"));
        verify(!isShown(form, "runAsRoot"));
        verify(!isShown(form, "args"));
    }

    function test_presetLayerHidesRootFields() {
        const form = makeForm({ formLayer: "preset", value: {}, inherited: fakeOptions.builtinDefaults });
        verify(!form.shown("runAsRoot"));
        verify(!form.shown("rootDisplay"));
        verify(!form.shown("allowDangerousEnv"));
        verify(form.shown("elevationMethod"));
        verify(form.shown("args"));
        verify(form.shown("runner"));
        verify(isShown(form, "elevationMethod"));
    }

    function test_itemLayerSectionsFollowTheRunMode() {
        const eff = fakeOptions.resolve({}, {}, { runMode: "terminal" }, "shell");
        const form = makeForm({ formLayer: "item", kind: "shell", item: { executable: true, isLink: false, path: "/x/a.sh" },
                                value: { runMode: "terminal" }, inherited: fakeOptions.builtinDefaults, effective: eff });
        verify(form.sectionShown("terminal"));
        verify(!form.sectionShown("headless"));
        verify(!form.sectionShown("service"));
        verify(form.sectionShown("root"));
        verify(isShown(form, "runAsRoot"));
        // The method and the other root rows only while the effective runAsRoot is true.
        verify(!isShown(form, "elevationMethod"));
        verify(!isShown(form, "rootDisplay"));
        form.effective = fakeOptions.resolve({}, {}, { runMode: "terminal", runAsRoot: true }, "shell");
        verify(isShown(form, "elevationMethod"));
        verify(isShown(form, "rootDisplay"));
        verify(isShown(form, "allowDangerousEnv"));
        // Links have no root section.
        form.item = { executable: true, isLink: true, path: "/x/a.desktop" };
        verify(!form.sectionShown("root"));
    }

    // Without the advanced settings the rarely needed rows are left out (a value this layer
    // sets stays), a section with nothing left disappears, and a hint offers to show them; the
    // whitelist ignores it.
    function test_advancedFieldsHidden() {
        const eff = fakeOptions.resolve({}, {}, { runMode: "detached" }, "shell");
        const form = makeForm({ formLayer: "item", kind: "shell", item: { executable: true, isLink: false, path: "/x/a.sh" },
                                value: {}, inherited: fakeOptions.builtinDefaults, effective: eff, showAdvanced: false,
                                sections: ["mode", "argsEnv", "resources"] });
        const requested = createTemporaryObject(spyComponent, testCase, { target: form, signalName: "showAdvancedRequested" });
        verify(isShown(form, "runMode"));
        verify(!isShown(form, "unbufferedOutput"));
        verify(isShown(form, "args"));
        verify(isShown(form, "env"), "environment variables themselves are a common setting");
        verify(!isShown(form, "inheritEnv"));
        verify(!form.sectionShown("resources"), "nothing left in it");
        tryVerify(() => findChild(form, "advancedHint").visible);
        findChild(form, "advancedHint").actionTriggered();
        compare(requested.count, 1);
        // A value this layer sets is shown.
        form.value = { nice: 3 };
        verify(isShown(form, "nice"));
        verify(form.sectionShown("resources"));
        verify(!isShown(form, "cpuQuota"));
        // Shown again with the advanced settings; no hint.
        form.showAdvanced = true;
        verify(isShown(form, "inheritEnv"));
        verify(isShown(form, "cpuQuota"));
        tryVerify(() => !findChild(form, "advancedHint").visible);
        // Rows the section rule hides do not count: a page with only those has no hint.
        const only = makeForm({ formLayer: "item", kind: "shell", item: { executable: true, isLink: false, path: "/x/a.sh" },
                                value: {}, inherited: fakeOptions.builtinDefaults, effective: eff, showAdvanced: false,
                                sections: ["headless", "service"] });
        wait(50);
        verify(!findChild(only, "advancedHint").visible, "headless and service rows are hidden by the run mode, not by the switch");
        // The whitelist (chains) ignores it.
        const listed = makeForm({ formLayer: "item", kind: "shell", value: {}, inherited: fakeOptions.builtinDefaults,
                                  effective: eff, showAdvanced: false, fields: ["env", "nice"], sections: ["argsEnv", "resources"] });
        verify(isShown(listed, "env"));
        verify(isShown(listed, "nice"));
    }

    function test_chainWhitelist() {
        const chainFields = ["terminalApp", "terminalCustom", "terminalHold", "terminalHoldAction", "stopTimeoutSec",
                             "singleInstance", "singleInstanceAction", "confirmBeforeRun", "notify", "notifyMinDurationSec"];
        const form = makeForm({ formLayer: "item", kind: "chain", fields: chainFields, value: {}, inherited: fakeOptions.builtinDefaults,
                                effective: fakeOptions.resolve({}, {}, {}, "chain") });
        for (const r of fakeOptions.rows) {
            compare(form.shown(r[0]), chainFields.indexOf(r[0]) !== -1, r[0]);
        }
        // With a whitelist the section rules do not apply: the terminal rows show for a detached chain.
        verify(form.sectionShown("terminal"));
        verify(!form.sectionShown("mode"));
        verify(!form.sectionShown("root"));
        verify(isShown(form, "terminalApp"));
        verify(!isShown(form, "runMode"));
    }

    // ---- combo entries ----

    function test_comboEntriesAreTheAllowedValues() {
        const form = makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults });
        for (const name of ["runMode", "logOutput", "unbufferedOutput", "terminalHold", "serviceRestart", "ioClass", "notify", "singleInstanceAction"]) {
            const allowed = fakeOptions.schema.find(s => s.name === name).allowed;
            compare(form.entries(name, form.current(name)).map(e => e.value), allowed, name);
            const combo = control(form, name);
            verify(combo !== null, name);
            compare(combo.count, allowed.length, name);
        }
    }

    function test_runnerEntriesPerKind() {
        const inh = fakeOptions.builtinDefaults;
        let form = makeForm({ formLayer: "item", kind: "exe", value: {}, inherited: inh, effective: fakeOptions.resolve({}, {}, {}, "exe") });
        compare(form.entries("runner", "auto").map(e => e.value), ["auto", "wine", "proton", "umu", "custom"]);
        form = makeForm({ formLayer: "item", kind: "script", item: { executable: false, path: "/a.py" }, value: {}, inherited: inh,
                          effective: fakeOptions.resolve({}, {}, {}, "script") });
        compare(form.entries("runner", "auto").map(e => e.value), ["auto", "interpreter", "custom"]);
        form.item = { executable: true, path: "/a.py" };
        compare(form.entries("runner", "auto").map(e => e.value), ["auto", "direct", "interpreter", "custom"]);
        form = makeForm({ formLayer: "item", kind: "desktop", value: {}, inherited: inh, effective: fakeOptions.resolve({}, {}, {}, "desktop") });
        verify(!isShown(form, "runner"));
    }

    function test_pythonEnvironmentFollowsTheInterpreter() {
        const inh = fakeOptions.builtinDefaults;
        const shown = (item, value) => isShown(makeForm({ formLayer: "item", kind: "script", item: item, value: value || {}, inherited: inh, sections: ["runner"],
                                                          effective: fakeOptions.resolve({}, {}, value || {}, "script") }), "pythonVenv");
        verify(shown({ path: "/home/u/bin/mytool", interpreterProgram: "python3" }), "#!/usr/bin/env python3 without .py");
        verify(!shown({ path: "/home/u/bin/mytool", interpreterProgram: "node" }));
        verify(!shown({ path: "/home/u/bin/tool.py", interpreterProgram: "bash" }), "the first line decides, not the name");
        verify(shown({ path: "/home/u/bin/tool.py" }));
        verify(!shown({ path: "/home/u/bin/mytool", interpreterProgram: "python3" }, { interpreter: "node" }), "the item's own interpreter wins");
    }

    function test_terminalEntriesFollowInstalledTerminals() {
        const tools = {
            terminals: [{ id: "konsole", name: "Konsole", path: "/usr/bin/konsole", tested: true },
                        { id: "kitty", name: "kitty", path: "/usr/bin/kitty", tested: false }],
            defaultTerminal: "konsole", elevators: [], tools: {}
        };
        const form = makeForm({ formLayer: "global", tools: tools, value: { terminalApp: "foot" }, inherited: fakeOptions.builtinDefaults });
        const entries = form.entries("terminalApp", "foot");
        compare(entries.map(e => e.value), ["default", "custom", "konsole", "kitty", "foot"]);
        compare(entries[0].text, "Plasma's default terminal (Konsole)");
        compare(entries[3].text, "kitty (untested)");
        compare(entries[4].text, "foot (not installed)");
    }

    function test_elevatorsNotAvailableAreDisabled() {
        const tools = { terminals: [], elevators: [{ id: "pkexec", available: true, reason: "" }, { id: "run0", available: false, reason: "S20" }], tools: {} };
        const form = makeForm({ formLayer: "global", tools: tools, value: {}, inherited: fakeOptions.builtinDefaults });
        const entries = form.entries("elevationMethod", "pkexec");
        const run0 = entries.find(e => e.value === "run0");
        verify(!run0.enabled);
        compare(run0.reason, "finding S20 run0");
        compare(entries.find(e => e.value === "sudo").text, "sudo (asks in a terminal)");
    }

    // ---- sparse output ----

    function test_comboEditEmitsNewSparseObject() {
        const value = { nice: 5 };
        const form = makeForm({ formLayer: "item", kind: "elf", value: value, inherited: fakeOptions.builtinDefaults,
                                effective: fakeOptions.resolve({}, {}, value, "elf") });
        const combo = control(form, "runMode");
        const idx = form.entries("runMode", "auto").findIndex(e => e.value === "headless");
        combo.activated(idx);
        compare(editedSpy.count, 1);
        const out = editedSpy.signalArguments[0][0];
        compare(out, { nice: 5, runMode: "headless" });
        compare(value, { nice: 5 }, "the input object is unchanged");
        verify(out !== value);
    }

    function test_resetRemovesTheKey() {
        const value = { nice: 5, notify: "always" };
        const form = makeForm({ formLayer: "global", value: value, inherited: fakeOptions.builtinDefaults });
        const row = fieldRow(form, "nice");
        verify(row.isSet);
        const reset = findChild(row, "resetButton");
        verify(reset.visible);
        mouseClick(reset);
        compare(editedSpy.count, 1);
        compare(editedSpy.signalArguments[0][0], { notify: "always" });
        compare(value, { nice: 5, notify: "always" });
        // A field that is not set has no reset button but a caption.
        const ioRow = fieldRow(form, "ioClass");
        verify(!ioRow.isSet);
        verify(!findChild(ioRow, "resetButton").visible);
        compare(findChild(ioRow, "caption").text, "Built-in default");
    }

    function test_spinAndCheckEdits() {
        const form = makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults });
        const spin = control(form, "stopTimeoutSec");
        compare(spin.from, 1);
        compare(spin.to, 600);
        compare(spin.value, 10);
        spin.value = 30;
        spin.valueModified();
        compare(editedSpy.signalArguments[0][0], { stopTimeoutSec: 30 });
        const check = control(form, "confirmBeforeRun");
        check.checked = true;
        check.toggled();
        compare(editedSpy.signalArguments[1][0], { confirmBeforeRun: true });
        // Presence decides: false is stored as a value too.
        const inherit = control(form, "inheritEnv");
        verify(inherit.checked);
        inherit.checked = false;
        inherit.toggled();
        compare(editedSpy.signalArguments[2][0], { inheritEnv: false });
    }

    function test_patternRefusal() {
        const form = makeForm({ formLayer: "global", value: { headlessXvfb: true }, inherited: fakeOptions.builtinDefaults });
        const row = fieldRow(form, "headlessXvfbScreen");
        verify(row.visible);
        const text = row.loadedControl;
        text.text = "abc";
        text.editingFinished();
        compare(editedSpy.count, 0);
        verify(row.errorText !== "");
        verify(findChild(row, "inputError").visible);
        text.text = "1280x720x24";
        text.editingFinished();
        compare(editedSpy.count, 1);
        compare(editedSpy.signalArguments[0][0], { headlessXvfb: true, headlessXvfbScreen: "1280x720x24" });
        compare(row.errorText, "");
        // memoryMax: "2G" passes, "2 G" and "50%" do not (bytes only).
        const mem = control(form, "memoryMax");
        mem.text = "2 G";
        mem.editingFinished();
        compare(editedSpy.count, 1);
        mem.text = "50%";
        mem.editingFinished();
        compare(editedSpy.count, 1);
        mem.text = "2G";
        mem.editingFinished();
        compare(editedSpy.count, 2);
    }

    // ---- disabled entries, hints and problems ----

    function test_disabledEntriesAndHints() {
        const validity = { disabled: [{ field: "runMode", value: "service", reason: "N07" },
                                      { field: "headlessXvfb", value: true, reason: "S24" }],
                           notes: [], problems: [{ code: "S30", severity: "warning", args: [], text: "No terminal found." }] };
        K.problemField("S30");   // kinds.js decides the mapping
        const form = makeForm({ formLayer: "item", kind: "elf", value: { runMode: "service" }, inherited: fakeOptions.builtinDefaults,
                                effective: fakeOptions.resolve({}, {}, { runMode: "service" }, "elf"), validity: validity });
        const service = form.entries("runMode", "service").find(e => e.value === "service");
        verify(!service.enabled);
        compare(service.reason, "note N07");
        // The shown value is disabled: a warning hint with the same text.
        const hints = form.fieldHints("runMode", "service");
        compare(hints.length, 1);
        compare(hints[0].type, "warning");
        compare(hints[0].text, "note N07");
        compare(form.disabledReason("headlessXvfb", true), "finding S24");
        // A disabled method names itself in the text, not just "⚠  is not installed or too old.".
        const withMethod = makeForm({ formLayer: "item", kind: "elf", value: {}, inherited: fakeOptions.builtinDefaults,
                                      validity: { disabled: [{ field: "elevationMethod", value: "run0", reason: "S20" }], notes: [],
                                                  problems: [{ code: "S20", severity: "warning", args: ["run0"], text: "finding S20 run0" }] } });
        compare(withMethod.disabledReason("elevationMethod", "run0"), "finding S20 run0");
        // The same text from a disabled value and a problem is shown once.
        if (K.problemField("S20") === "elevationMethod") {
            compare(withMethod.fieldHints("elevationMethod", "run0").length, 1);
        }
        // The disabled combo entry is not taken.
        const combo = control(form, "runMode");
        combo.activated(form.entries("runMode", "service").findIndex(e => e.value === "service"));
        compare(editedSpy.count, 0);
        // A problem with a known field is shown under it, otherwise left to the editor.
        if (K.problemField("S30") === "terminalApp") {
            compare(form.fieldHints("terminalApp", "default").map(h => h.text), ["No terminal found."]);
            compare(form.unplacedProblems().length, 0);
        } else {
            compare(form.unplacedProblems().length, 1);
        }
    }

    // ---- "Automatic" labels ----

    function test_automaticLabels() {
        const eff = fakeOptions.resolve({}, {}, {}, "elf");   // runMode auto → detached
        const form = makeForm({ formLayer: "item", kind: "elf", value: {}, inherited: fakeOptions.builtinDefaults, effective: eff });
        const label = form.valueText("runMode", "auto");
        const detached = form.plainValueText("runMode", "detached");
        compare(label, "Automatic (" + detached + ")");
        const g = makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults, effective: eff });
        compare(g.valueText("runMode", "auto"), "Automatic");
        compare(g.entries("runMode", "auto")[0].text, "Automatic");
    }

    // The inherited map of the item editor is resolved without the item layer (Settings::toJson):
    // logOutput "auto" resolved to "none" for a terminal run. With the item set to run headless,
    // the row shows the configured "auto" with the resolution that includes the item layer.
    function test_inheritedPairsShowTheConfiguredValue() {
        const inh = Object.assign({}, fakeOptions.builtinDefaults, {
            runModeConfigured: "auto", runMode: "terminal", logOutputConfigured: "auto", logOutput: "none",
            workingDirConfigured: "", workingDir: "/home/u/bin"
        });
        const eff = Object.assign({}, inh, { runModeConfigured: "headless", runMode: "headless", logOutput: "file" });
        const form = makeForm({ formLayer: "item", kind: "elf", value: { runMode: "headless" }, inherited: inh, effective: eff });
        const row = fieldRow(form, "logOutput");
        compare(row.shownValue, "auto");
        compare(control(form, "logOutput").currentText, "Automatic (" + form.plainValueText("logOutput", "file") + ")");
        compare(form.current("workingDir"), "", "an unset working folder is automatic, not the resolved folder");
        verify(findChild(fieldRow(form, "workingDir"), "wdAuto").checked);
        // A map without the configured keys (built-in defaults) is read as it is.
        compare(makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults }).inheritedValue("logOutput"), "auto");
    }

    // ---- provenance ----

    function test_provenanceCaptions() {
        const form = makeForm({ formLayer: "item", kind: "elf", value: {}, inherited: fakeOptions.builtinDefaults, presetName: "Games",
                                provenance: { runMode: "preset", nice: "global", logOutput: "sidecar" },
                                effective: fakeOptions.resolve({}, {}, {}, "elf") });
        compare(findChild(fieldRow(form, "runMode"), "caption").text, "From preset “Games”");
        compare(findChild(fieldRow(form, "nice"), "caption").text, "From the widget defaults");
        compare(findChild(fieldRow(form, "logOutput"), "caption").text, "From the folder settings (.launchbox.json)");
        compare(findChild(fieldRow(form, "ioClass"), "caption").text, "Built-in default");
    }

    // ---- the root switch ----

    function test_rootSwitchAsksInsteadOfEditing() {
        const form = makeForm({ formLayer: "item", kind: "elf", item: { isLink: false }, value: {}, inherited: fakeOptions.builtinDefaults,
                                effective: fakeOptions.resolve({}, {}, {}, "elf") });
        const sw = control(form, "runAsRoot");
        verify(sw !== null);
        verify(!sw.checked);
        sw.checked = true;
        sw.toggled();
        compare(rootSpy.count, 1);
        compare(editedSpy.count, 0);
        verify(!sw.checked, "the switch follows the value, not the click");
        // Switching off removes the key without a confirmation.
        form.value = { runAsRoot: true, nice: 3 };
        form.effective = fakeOptions.resolve({}, {}, form.value, "elf");
        verify(sw.checked);
        sw.checked = false;
        sw.toggled();
        compare(rootSpy.count, 1);
        compare(editedSpy.count, 1);
        compare(editedSpy.signalArguments[0][0], { nice: 3 });
    }

    function test_noPasswdApproval() {
        // with "sudo without a password" the item says whether it is approved to start without one
        const sudoers = createTemporaryObject(fakeSudoersComponent, testCase);
        const value = { runAsRoot: true, elevationMethod: "sudo-nopasswd" };
        const form = makeForm({ formLayer: "item", kind: "elf", item: { key: "/opt/tool", isLink: false }, value: value,
                                inherited: fakeOptions.builtinDefaults, effective: fakeOptions.resolve({}, {}, value, "elf") });
        const section = findChild(form, "section-root");
        verify(section !== null);
        section.sudoers = sudoers;
        const row = findChild(form, "noPasswdApproval");
        verify(row.visible);
        const text = findChild(form, "noPasswdApprovalText");
        const remove = findChild(form, "removeNoPasswdApproval");
        verify(text.text.indexOf("Not approved yet. The first time it starts, you are asked for your password once") === 0);
        verify(!remove.visible);
        sudoers.approvals = [{ id: "0123456789abcdef", key: "/opt/tool" }, { id: "fedcba9876543210", key: "/other" }];
        compare(text.text, "Approved to start without a password.");
        verify(remove.visible);
        remove.clicked();
        compare(JSON.stringify(sudoers.calls.filter(c => c[0] === "removeApproval")), JSON.stringify([["removeApproval", "0123456789abcdef"]]));
        sudoers.helperMode = "any";
        // no password, but the approval as administrator is still asked for when it is missing
        compare(text.text, "Starts without a password: \"Any program\" is chosen in the settings under Security → Passwordless sudo.");
        verify(!remove.visible);
        // passwordless sudo not set up: no approval is coming, and the program does not start (S43)
        sudoers.helperMode = "approved";
        sudoers.approvals = [];
        form.tools = { terminals: [], elevators: [{ id: "pkexec", available: true, reason: "" }, { id: "sudo-nopasswd", available: false, reason: "S42" }], tools: {} };
        verify(text.text.indexOf("Not in use: passwordless sudo is not set up") === 0, text.text);
        verify(text.text.indexOf("The program does not start until it is set up") !== -1, text.text);
        // the widget's setting is off (N27): another way asks, whether or not a rule is there
        form.validity = { disabled: [], notes: ["N27"], problems: [] };
        verify(text.text.indexOf("Not in use: passwordless sudo is turned off") === 0, text.text);
        verify(text.text.indexOf("another way asks for the password") !== -1, text.text);
        form.tools = { terminals: [], elevators: [{ id: "sudo-nopasswd", available: true, reason: "" }], tools: {} };
        verify(text.text.indexOf("Not in use: passwordless sudo is turned off") === 0, text.text);
        form.validity = { disabled: [], notes: [], problems: [] };
        form.tools = { terminals: [], elevators: [{ id: "sudo-nopasswd", available: true, reason: "" }], tools: {} };
        verify(text.text.indexOf("Not approved yet.") === 0);
        // another method: no such row
        form.value = { runAsRoot: true, elevationMethod: "pkexec" };
        form.effective = fakeOptions.resolve({}, {}, form.value, "elf");
        verify(!row.visible);
    }

    function test_rootSwitchDisabledWithReason() {
        const form = makeForm({ formLayer: "item", kind: "elf", item: { isLink: false }, value: {}, inherited: fakeOptions.builtinDefaults,
                                effective: fakeOptions.resolve({}, {}, {}, "elf"),
                                validity: { disabled: [{ field: "runAsRoot", value: true, reason: "S21" }], notes: [], problems: [] } });
        const sw = control(form, "runAsRoot");
        verify(!sw.enabled);
        compare(sw.reason, "finding S21");
    }

    function test_readOnlyDisablesControls() {
        const form = makeForm({ formLayer: "global", readOnly: true, value: { nice: 2 }, inherited: fakeOptions.builtinDefaults });
        verify(!control(form, "runMode").enabled);
        verify(!control(form, "nice").enabled);
        verify(!findChild(fieldRow(form, "nice"), "resetButton").visible);
    }

    // ---- section rules ----

    function test_conditionalRows() {
        const form = makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults });
        verify(!isShown(form, "terminalCustom"));
        verify(isShown(form, "terminalHoldAction"));     // keepOnError is not "close"
        verify(!isShown(form, "ioPriority"));
        verify(!isShown(form, "singleInstanceAction"));
        verify(!isShown(form, "notifyMinDurationSec"));
        verify(!isShown(form, "serviceRestartSec"));
        form.value = { terminalApp: "custom", terminalHold: "close", ioClass: "best-effort", singleInstance: true,
                       notify: "always", serviceRestart: "always" };
        verify(isShown(form, "terminalCustom"));
        verify(!isShown(form, "terminalHoldAction"));
        verify(isShown(form, "ioPriority"));
        verify(isShown(form, "singleInstanceAction"));
        verify(isShown(form, "notifyMinDurationSec"));
        verify(isShown(form, "serviceRestartSec"));
    }

    function test_runnerRowsFollowKindAndRunner() {
        const inh = fakeOptions.builtinDefaults;
        const form = makeForm({ formLayer: "item", kind: "exe", value: { runner: "wine" }, inherited: inh,
                                effective: fakeOptions.resolve({}, {}, { runner: "wine" }, "exe") });
        verify(isShown(form, "wineBinary"));
        verify(isShown(form, "winePrefix"));
        verify(isShown(form, "wineDebug"));
        verify(!isShown(form, "protonPath"));
        verify(!isShown(form, "javaBinary"));
        verify(!isShown(form, "interpreter"));
        form.value = { runner: "umu" };
        verify(isShown(form, "protonPath"));
        verify(!isShown(form, "wineBinary"));
        form.value = { runner: "custom" };
        verify(isShown(form, "customCommand"));
        // Global layer: every group, without the item-only runner fields.
        const g = makeForm({ formLayer: "global", value: {}, inherited: inh });
        verify(isShown(g, "wineBinary"));
        verify(isShown(g, "javaBinary"));
        verify(isShown(g, "appImageMode"));
        verify(isShown(g, "pythonVenv"));
        verify(!isShown(g, "customCommand"));
        verify(!isShown(g, "runner"));
    }

    function test_workingDirChoices() {
        const form = makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults });
        const home = findChild(form, "wdHome");
        home.checked = true;
        home.toggled();
        compare(editedSpy.signalArguments[0][0], { workingDir: "~" });
        form.value = { workingDir: "/srv/data" };
        verify(findChild(form, "wdFolder").checked);
        compare(findChild(findChild(form, "wdPath"), "pathText").text, "/srv/data");
        const auto = findChild(form, "wdAuto");
        auto.checked = true;
        auto.toggled();
        compare(editedSpy.signalArguments[1][0], { workingDir: "" });
    }

    // "This folder:" can be chosen while the folder is "Home folder": its field opens, and exactly one
    // of the three choices is selected.
    function test_workingDirFromHomeToFolder() {
        const form = makeForm({ formLayer: "global", value: { workingDir: "~" }, inherited: fakeOptions.builtinDefaults });
        form.edited.connect(v => { form.value = v; });
        const buttons = ["wdAuto", "wdHome", "wdFolder"].map(n => findChild(form, n));
        const chosen = () => buttons.filter(b => b.checked).map(b => b.objectName);
        const path = findChild(form, "wdPath");
        compare(chosen(), ["wdHome"]);
        mouseClick(buttons[2]);
        compare(chosen(), ["wdFolder"]);
        verify(path.enabled);
        compare(findChild(path, "pathText").text, "");
        compare(form.value, { workingDir: "~" }, "nothing stored before a folder is given");
        mouseClick(buttons[1]);
        compare(chosen(), ["wdHome"]);
        mouseClick(buttons[2]);
        findChild(path, "pathText").text = "/srv/data";
        findChild(path, "pathText").editingFinished();
        compare(form.value, { workingDir: "/srv/data" });
        compare(chosen(), ["wdFolder"]);
        // Reset while "This folder:" is chosen and empty: back to the inherited choice.
        form.value = { workingDir: "~" };
        compare(chosen(), ["wdHome"]);
        mouseClick(buttons[2]);
        findChild(fieldRow(form, "workingDir"), "resetButton").clicked();
        compare(form.value, {});
        compare(chosen(), ["wdAuto"]);
    }

    // The path field follows a reset after it was edited.
    function test_pathFieldFollowsReset() {
        const form = makeForm({ formLayer: "global", value: { workingDir: "/srv/a" }, inherited: fakeOptions.builtinDefaults });
        form.edited.connect(v => { form.value = v; });
        const field = findChild(findChild(form, "wdPath"), "pathText");
        field.text = "/srv/b/";
        field.editingFinished();
        compare(form.value, { workingDir: "/srv/b" });
        compare(field.text, "/srv/b");
        findChild(fieldRow(form, "workingDir"), "resetButton").clicked();
        compare(field.text, "");
    }

    // Summaries and lists of settings (K.fieldLabel) use the words of the form.
    function test_fieldLabelsMatchTheForm() {
        const form = makeForm({ formLayer: "global", value: {}, inherited: fakeOptions.builtinDefaults }); // hidden rows have their label too
        const same = ["terminalHoldAction", "serviceRestart", "serviceRestartSec", "unbufferedOutput", "elevationMethod", "workingDir", "args", "env",
                      "runner", "interpreter", "interpreterArgs", "pythonVenv", "wineBinary", "protonPath", "winePrefix", "wineDebug", "javaBinary",
                      "appImageMode", "nice", "ioClass", "ioPriority", "cpuQuota", "memoryMax", "memoryHigh", "cpuWeight", "stopTimeoutSec",
                      "singleInstanceAction", "notify"];
        for (const name of same) {
            compare(K.fieldLabel(name) + ":", fieldRow(form, name).Kirigami.FormData.label, name);
        }
        for (const name of ["runAsRoot", "allowDangerousEnv", "inheritEnv", "singleInstance", "confirmBeforeRun"]) {
            compare(K.fieldLabel(name), fieldRow(form, name).checkText, name);
        }
        compare(K.valueLabel("elevationMethod", "sudo"), form.plainValueText("elevationMethod", "sudo"));
        compare(K.valueLabel("terminalApp", "default"), form.plainValueText("terminalApp", "default"));
    }

    function test_envEditorWiring() {
        const form = makeForm({ formLayer: "global", value: { env: { A: "1" } }, inherited: fakeOptions.builtinDefaults });
        const env = findChild(form, "envEditor");
        verify(env !== null);
        env.edited({ A: "1", B: null });
        compare(editedSpy.signalArguments[0][0], { env: { A: "1", B: null } });
        env.edited(undefined);
        compare(editedSpy.signalArguments[1][0], {});
    }

    function fieldRows(item, out) {
        for (const child of item.children) {
            if (String(child.objectName).startsWith("field-")) {
                out.push(child);
            }
            fieldRows(child, out);
        }
        return out;
    }

    function nestedBuddiesSupported() {
        try {
            Qt.createQmlObject("import org.kde.kirigami.forms\nimport QtQml\nQtObject {}", testCase).destroy();
            return true;
        } catch (e) {
            return false;
        }
    }

    function test_labelBuddiesAreAccepted() {
        const nested = nestedBuddiesSupported();
        const form = makeForm({ formLayer: "item", value: { args: ["-v", "x"], env: { A: "1" } }, inherited: fakeOptions.builtinDefaults });
        const rows = fieldRows(form, []);
        verify(rows.length > 20, "found " + rows.length + " rows");
        for (const row of rows) {
            const buddy = row.Kirigami.FormData.buddyFor;
            verify(buddy !== null, row.objectName);
            if (nested) {
                verify(buddy === row.labelBuddy, row.objectName + ": the label buddy is used as given");
            } else {
                verify(buddy.parent === row, row.objectName + ": a direct child on Kirigami < 6.26");
            }
        }
        // A scalar control lines up with the control row, a direct child, on every Kirigami.
        const nice = fieldRow(form, "nice");
        compare(nice.Kirigami.FormData.buddyFor.parent, nice);
        // A list editor's label lines up with its first row where Kirigami allows it.
        const args = fieldRow(form, "args");
        verify(args.labelBuddy !== null && args.labelBuddy.parent !== args, "args names its first row");
        compare(args.Kirigami.FormData.buddyFor === args.labelBuddy, nested);
    }

    // ---- with the real RunOptions ----

    function requireRunOptions() {
        verify(RunOptions.schema.length > 0, "RunOptions provides the schema");
    }

    function test_realRunOptionsLayers() {
        requireRunOptions();
        const form = createTemporaryObject(formComponent, testCase, { options: RunOptions, formLayer: "global", value: {},
                                                                       inherited: RunOptions.builtinDefaults });
        verify(!form.shown("args"));
        verify(!form.shown("runAsRoot"));
        verify(form.shown("runMode"));
        for (const s of RunOptions.schema) {
            if (s.type === "string" && s.allowed && s.allowed.length > 0 && form.shown(s.name)) {
                compare(form.entries(s.name, undefined).map(e => e.value), s.allowed, s.name);
            }
        }
        form.formLayer = "preset";
        verify(!form.shown("runAsRoot"));
        verify(!form.shown("rootDisplay"));
        verify(form.shown("args"));
    }

    Component {
        id: previewComponent
        Controls.CommandPreview {}
    }

    // A code reported both as a note and as a warning (resolver and command builder) is shown once.
    function test_previewShowsEachTextOnce() {
        const preview = createTemporaryObject(previewComponent, testCase,
                                              { preview: { commandLine: "/x", notes: ["N20", { code: "N20", text: "" }], warnings: ["N20", "N20"] } });
        verify(preview);
        const lines = preview.noteLines;
        compare(lines.length, 1);
        compare(lines[0].type, "warning");
        compare(lines[0].text, RunOptions.noteText("N20"));
    }
}
