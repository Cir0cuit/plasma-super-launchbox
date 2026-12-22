// SPDX-License-Identifier: GPL-2.0-or-later
//
// ChainEditorWindow: add / remove / reorder steps, mode, stopOnFailure and the window option only
// for sequential chains, per-step arguments, the "Add Items…" list (no chains, list order), hints
// and blocking reasons, saving of a new chain (addChain, then updateChain) and of an existing one
// (updateChain, override fields through setOverrideField), "Delete Chain…", and the options page's
// chain-field whitelist. A missing step is found with a model whose get() returns {} for an unknown
// key, as ItemModel::get does.
// Keyboard: the name field has the focus on open, typed text reaches it, Enter triggers OK
// only while OK is enabled, Ctrl+S applies the text still being edited, Enter closes a read-only
// window.

import QtQuick
import QtTest

import "fakes"
import "../../package/contents/ui/windows" as Windows
import "../../package/contents/ui/cfgjson.js" as J
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "ChainEditor"
    when: windowShown
    visible: true
    width: 400
    height: 400

    // A RunOptions stand-in with the same field table, so the form can be tested without it.
    // The resolver is a plain merge (builtin ⊕ layers, "auto" run mode → detached); validity is
    // whatever the test assigns.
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
            ["memoryMax", "string", "", "", "GPSI", 0, 0, "|[1-9][0-9]{0,12}[KMGT]?|[1-9][0-9]?%"],
            ["memoryHigh", "string", "", "", "GPSI", 0, 0, "|[1-9][0-9]{0,12}[KMGT]?|[1-9][0-9]?%"],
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
        function loginErrorText(error) {
            return "login error " + error;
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
    // A store that keeps overrides like ItemStore does (field writes, refusals, a write log): every
    // mutation clears errorText first, a refusal sets it again, and writes emit overridesChanged /
    // chainsChanged at once (itemstore.cpp).
    // Item keys contain dots and slashes, so the maps are copied by hand, not with J.set.
    Component {
        id: storeComponent
        QtObject {
            id: st
            property string errorText: ""
            property bool readOnly: false
            property var presets: []
            property var groups: []
            property var folders: []
            property var chains: []
            property var runDefaults: ({})
            property var sidecarStatus: ({})
            property var stored: ({})
            property var layers: ({ global: {}, preset: {}, sidecar: {}, item: {} })
            property var sidecarData: ({})
            property var refuse: ({})
            property string refuseChain: ""
            property var log: []
            property int idCounter: 0
            signal overridesChanged(var keys)
            function put(key, obj) {
                const next = Object.assign({}, stored);
                if (obj === undefined || Object.keys(obj).length === 0) {
                    delete next[key];
                } else {
                    next[key] = obj;
                }
                stored = next;
            }
            function override(key) {
                return J.clone(stored[key] || {});
            }
            function setOverride(key, obj) {
                log = log.concat([{ method: "setOverride", key: key, value: J.clone(obj) }]);
                put(key, J.clone(obj));
            }
            function setOverrideField(key, field, value) {
                log = log.concat([{ method: "setOverrideField", key: key, field: field, value: value }]);
                errorText = "";
                if (refuse[field]) {
                    errorText = refuse[field];
                    return;
                }
                put(key, J.set(stored[key] || {}, field, value));
                overridesChanged([key]);
            }
            function layersFor(key) {
                return layers;
            }
            function sidecarEntry(key) {
                return sidecarData;
            }
            function addGroup(name, icon) {
                idCounter += 1;
                const id = "g000000" + idCounter;
                groups = groups.concat([{ id: id, name: name, icon: icon }]);
                log = log.concat([{ method: "addGroup", value: name }]);
                return id;
            }
            function addPreset(name, icon, settings) {
                idCounter += 1;
                const id = "p000000" + idCounter;
                presets = presets.concat([{ id: id, name: name, icon: icon, settings: J.clone(settings) }]);
                log = log.concat([{ method: "addPreset", value: { name: name, icon: icon, settings: J.clone(settings) } }]);
                return id;
            }
            function addChain(name, keys, mode, stopOnFailure) {
                idCounter += 1;
                const id = "c000000" + idCounter;
                chains = chains.concat([{ id: id, name: name, icon: "", steps: J.toArray(keys).map(k => ({ key: k })), mode: mode,
                                          stopOnFailure: stopOnFailure, window: "background" }]);
                log = log.concat([{ method: "addChain", value: { name: name, keys: J.toArray(keys), mode: mode, stopOnFailure: stopOnFailure } }]);
                errorText = "";
                return id;
            }
            function updateChain(id, chain) {
                log = log.concat([{ method: "updateChain", key: id, value: J.clone(chain) }]);
                errorText = "";
                if (refuseChain !== "") {
                    errorText = refuseChain;
                    return;
                }
                chains = J.toArray(chains).map(c => c.id === id ? Object.assign({}, c, J.clone(chain)) : c);
            }
            function removeChain(id) {
                log = log.concat([{ method: "removeChain", key: id }]);
                chains = J.toArray(chains).filter(c => c.id !== id);
            }
            function writes() {
                return log.filter(l => l.method === "setOverrideField").map(l => l.field);
            }
        }
    }

    Component {
        id: instanceComponent
        FakeInstance {
            id: fi
            // Like ItemModel::get (itemmodel.h): an empty map, not null, for an unknown key.
            model: QtObject {
                property bool available: true
                property string errorText: ""
                property int count: fi.items.count
                property var tabs: []
                property string autoTabs: ""
                property int selectedCount: 0
                property var selectedKeys: []
                signal selectionChanged()
                signal rowsKeysRemoved(var keys)
                function get(key) {
                    fi.record("model.get", [key]);
                    const r = fi.rowFor(key);
                    return r !== null ? r : {};
                }
                function contains(key) {
                    fi.record("model.contains", [key]);
                    return fi.rowFor(key) !== null;
                }
                function setSelected(keys, selected) {
                }
                function clearSelection() {
                }
                function refresh() {
                }
            }
            // Like LaunchboxInstance::inheritedSettings: the widget defaults over the built-in ones.
            function inheritedSettings(key) {
                fi.record("inheritedSettings", [key]);
                return Object.assign({}, fakeOptions.builtinDefaults, fi.store && fi.store.layers ? fi.store.layers.global : {});
            }
        }
    }

    Component {
        id: editorComponent
        Windows.ChainEditorWindow {
            options: fakeOptions
            destroyOnClose: false
        }
    }

    function init() {
        if (K.kindLabel("elf") !== "") {
            failOnWarning(/.?/);
        } else {
            failOnWarning(/^(?![\s\S]*needs at least two parameters)[\s\S]+/);
        }
    }

    function setup(chains, key, props) {
        const store = createTemporaryObject(storeComponent, testCase);
        store.chains = chains || [];
        const inst = createTemporaryObject(instanceComponent, testCase, { store: store });
        inst.setItems([
            { key: "/b/vpn.sh", name: "VPN", path: "/b/vpn.sh", kind: "shell" },
            { key: "/b/sync.sh", name: "Sync", path: "/b/sync.sh", kind: "shell" },
            { key: "/b/fix.sh", name: "Fix", path: "/b/fix.sh", kind: "shell", runAsRoot: true },
            { key: "chain:5be0c1aa", name: "Morning", path: "", kind: "chain", isChain: true }
        ]);
        const win = createTemporaryObject(editorComponent, testCase, Object.assign({ instance: inst, flow: null, key: key }, props || {}));
        verify(win !== null);
        return { store: store, inst: inst, win: win };
    }

    function morning() {
        return [{ id: "5be0c1aa", name: "Morning", icon: "", steps: [{ key: "/b/vpn.sh" }, { key: "/b/sync.sh", args: ["--fast"] }],
                  mode: "sequential", stopOnFailure: true, window: "background" }];
    }

    function test_newChain() {
        const t = setup([], "");
        verify(t.win.isNew);
        compare(t.win.steps.length, 0);
        verify(t.win.blockReason !== "", "no steps: OK is disabled");
        verify(!findChild(t.win.contentItem, "okButton").enabled);
        t.win.addSteps(["/b/vpn.sh", "/b/sync.sh", "/b/vpn.sh"]);
        compare(t.win.steps.map(s => s.key), ["/b/vpn.sh", "/b/sync.sh", "/b/vpn.sh"], "the same key may appear twice");
        compare(t.win.blockReason, "");
        t.win.setChainField("name", "Evening");
        t.win.setStepArgs(1, ["--quick"]);
        t.win.setOverrideDraftField("pinned", true);
        verify(t.win.apply());
        compare(t.store.log.map(l => l.method), ["addChain", "updateChain", "setOverrideField"]);
        compare(t.store.log[0].value, { name: "Evening", keys: ["/b/vpn.sh", "/b/sync.sh", "/b/vpn.sh"], mode: "sequential", stopOnFailure: true });
        const id = t.store.log[1].key;
        compare(t.store.log[1].value, { name: "Evening", icon: "", mode: "sequential", stopOnFailure: true, window: "background",
                                        steps: [{ key: "/b/vpn.sh" }, { key: "/b/sync.sh", args: ["--quick"] }, { key: "/b/vpn.sh" }] });
        compare(t.store.log[2].key, "chain:" + id);
        compare(t.store.log[2].field, "pinned");
        verify(!t.win.isNew);
        verify(!t.win.dirty);
    }

    function test_existingChainEdits() {
        const t = setup(morning(), "chain:5be0c1aa");
        compare(t.win.steps.map(s => s.key), ["/b/vpn.sh", "/b/sync.sh"]);
        verify(!t.win.dirty);
        // Reorder, mode, window option only for sequential.
        t.win.moveStep(1, 0);
        compare(t.win.steps.map(s => s.key), ["/b/sync.sh", "/b/vpn.sh"]);
        verify(findChild(t.win.contentItem, "windowTerminal").visible);
        verify(findChild(t.win.contentItem, "stopOnFailure").visible);
        // The mode and the window are separate choices: both show one checked radio.
        verify(findChild(t.win.contentItem, "modeSequential").checked);
        verify(findChild(t.win.contentItem, "windowBackground").checked);
        verify(!findChild(t.win.contentItem, "windowTerminal").checked);
        const parallel = findChild(t.win.contentItem, "modeParallel");
        parallel.checked = true;
        parallel.toggled();
        compare(t.win.overrideDraft !== undefined, true);
        verify(!t.win.sequential);
        verify(!findChild(t.win.contentItem, "windowTerminal").visible);
        verify(!findChild(t.win.contentItem, "stopOnFailure").visible);
        // Step arguments: the selected step's own list; unchecking removes args.
        t.win.setStepArgs(0, undefined);
        verify(t.win.steps[0].args === undefined);
        t.win.removeStep(1);
        verify(t.win.apply());
        compare(t.store.log.map(l => l.method), ["updateChain"]);
        compare(t.store.log[0].value.steps, [{ key: "/b/sync.sh" }]);
        compare(t.store.log[0].value.mode, "parallel");
    }

    // A refusal is seen on every Apply (the store clears errorText first and sets the same text
    // again), and the editor's own writes do not raise the "changed elsewhere" message.
    function test_refusedApply() {
        const t = setup(morning(), "chain:5be0c1aa");
        t.win.show();
        t.store.refuse = { "pinned": "Pinning is refused." };
        t.win.setChainField("name", "Evening");
        t.win.setOverrideDraftField("pinned", true);
        verify(!t.win.apply());
        verify(!t.win.apply(), "the second Apply is refused as well");
        verify(findChild(t.win.contentItem, "errorMessage").visible);
        verify(!findChild(t.win.contentItem, "outsideChangeMessage").visible);
        t.win.ok();
        wait(50);
        verify(t.win.visible, "OK does not close the window on a refusal");
        // A refused chain update stops before the override writes.
        t.store.refuse = {};
        t.store.refuseChain = "The chain is refused.";
        t.store.log = [];
        verify(!t.win.apply());
        verify(!t.win.apply());
        compare(t.store.log.map(l => l.method), ["updateChain", "updateChain"]);
        verify(!findChild(t.win.contentItem, "outsideChangeMessage").visible);
        // A change from elsewhere still shows while the draft is dirty.
        t.store.chainsChanged();
        verify(findChild(t.win.contentItem, "outsideChangeMessage").visible);
    }

    function test_stepArgsControls() {
        const t = setup(morning(), "chain:5be0c1aa");
        t.win.show();
        tryVerify(() => findChild(t.win.contentItem, "step-1") !== null);
        const step1 = findChild(t.win.contentItem, "step-1");
        verify(step1 !== null);
        verify(findChild(step1, "argsMarker").visible);
        verify(!findChild(findChild(t.win.contentItem, "step-0"), "argsMarker").visible);
        step1.clicked();
        const own = findChild(t.win.contentItem, "ownArgs");
        verify(own.checked);
        own.checked = false;
        own.toggled();
        verify(t.win.steps[1].args === undefined);
        own.checked = true;
        own.toggled();
        compare(t.win.steps[1].args, []);
    }

    // The text being typed into a step's arguments is stored for that step before another step or
    // page is shown.
    function test_typedStepArgumentIsKept() {
        const t = setup(morning(), "chain:5be0c1aa");
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        tryVerify(() => findChild(t.win.contentItem, "step-1") !== null);
        t.win.selectStep(1);
        const typeArgument = text => {
            const field = findChild(findChild(findChild(t.win.contentItem, "stepArgsList"), "row-0"), "rowText");
            field.forceActiveFocus();
            tryVerify(() => field.activeFocus);
            field.selectAll();
            for (const c of text) {
                keyClick(c);
            }
        };
        typeArgument("ab");
        mouseClick(findChild(t.win.contentItem, "step-0"), 60, 10);
        compare(t.win.steps[1].args, ["ab"]);
        verify(t.win.steps[0].args === undefined, "the other step gets nothing");
        t.win.selectStep(1);
        typeArgument("cd");
        mouseClick(findChild(t.win.contentItem, "page-options"));
        compare(t.win.currentPage, "options");
        compare(t.win.steps[1].args, ["cd"]);
        t.win.switchPage("general");
        tryVerify(() => findChild(t.win.contentItem, "chainName").activeFocus);
        typeArgument("ef");
        t.win.removeStep(0);
        compare(t.win.steps.map(s => [s.key, s.args]), [["/b/sync.sh", ["ef"]]]);
    }

    // The arguments box stays with its step when steps are removed or moved around it.
    function test_selectionFollowsTheStep() {
        const chains = morning();
        chains[0].steps = ["a", "b", "c", "d"].map(k => ({ key: "/b/" + k, args: [k] }));
        const t = setup(chains, "chain:5be0c1aa");
        t.win.show();
        const shown = () => {
            const box = findChild(t.win.contentItem, "stepArgs");
            return box.visible ? box.step.args[0] : "";
        };
        t.win.selectStep(1);
        compare(shown(), "b");
        t.win.removeStep(0);            // b c d
        compare(shown(), "b");
        t.win.moveStep(2, 0);           // d b c
        compare(shown(), "b");
        t.win.moveStep(0, 2);           // b c d
        compare(shown(), "b");
        t.win.moveStep(0, 1);           // c b d
        compare(shown(), "b");
        t.win.removeStep(2);            // c b
        compare(shown(), "b");
        t.win.removeStep(1);
        compare(shown(), "", "the removed step was the selected one");
        compare(t.win.steps.map(s => s.key), ["/b/c"]);
    }

    // A shortcut and login start of a new chain are saved with it: no Apply is needed first.
    function test_newChainWithShortcutAndLogin() {
        const t = setup([], "", { page: "options" });
        t.win.addSteps(["/b/vpn.sh"]);
        findChild(t.win.contentItem, "shortcutField").parent.setShortcut("Meta+X");
        const login = findChild(t.win.contentItem, "loginEnabled");
        verify(login.enabled);
        login.checked = true;
        login.toggled();
        verify(!findChild(t.win.contentItem, "showUnitFile").visible, "no startup file before the chain exists");
        t.win.show();
        t.win.ok();
        tryVerify(() => !t.win.visible);
        compare(t.store.log.map(l => l.method), ["addChain", "updateChain", "setOverrideField", "setOverrideField"]);
        const key = "chain:" + t.store.log[1].key;
        compare(t.store.override(key), { shortcut: "Meta+X", runAtLogin: { enabled: true, delaySec: 0, restart: "no", restartSec: 5 } });
    }

    function test_hints() {
        const chains = morning();
        chains[0].steps = [{ key: "/b/gone.sh" }, { key: "/b/fix.sh" }];
        chains[0].window = "terminal";
        const t = setup(chains, "chain:5be0c1aa");
        t.win.show();
        tryVerify(() => findChild(t.win.contentItem, "step-1") !== null);
        verify(t.win.hasMissing);
        verify(findChild(t.win.contentItem, "missingStep").visible);
        compare(findChild(findChild(t.win.contentItem, "step-0"), "stepName").text, "Missing: /b/gone.sh");
        verify(t.win.hasRoot);
        verify(findChild(t.win.contentItem, "rootStep").visible);
        verify(findChild(findChild(t.win.contentItem, "step-1"), "rootMarker").visible);
        compare(findChild(t.win.contentItem, "rootTerminalNote").text, "note N04");
        // More than 64 steps cannot be saved.
        const many = [];
        for (let i = 0; i < 65; ++i) {
            many.push("/b/vpn.sh");
        }
        t.win.addSteps(many);
        verify(t.win.blockReason !== "");
        verify(!t.win.apply());
        compare(t.store.log.length, 0);
    }

    function test_addItemsDialog() {
        const t = setup(morning(), "chain:5be0c1aa");
        t.win.show();
        findChild(t.win.contentItem, "addItems").clicked();
        const dialog = findChild(t.win, "addDialog") || findChild(t.win.contentItem, "addDialog");
        tryVerify(() => dialog.opened);
        const list = findChild(dialog.contentItem, "addList");
        verify(list !== null);
        tryVerify(() => list.count === 4);
        list.forceLayout();
        verify(!findChild(dialog.contentItem, "add-chain:5be0c1aa").visible, "chains are not offered");
        const fix = findChild(dialog.contentItem, "add-/b/fix.sh");
        const vpn = findChild(dialog.contentItem, "add-/b/vpn.sh");
        fix.checked = true;
        fix.toggled();
        vpn.checked = true;
        vpn.toggled();
        dialog.accept();
        compare(t.win.steps.map(s => s.key), ["/b/vpn.sh", "/b/sync.sh", "/b/vpn.sh", "/b/fix.sh"], "added in list order");
        // The search text changes between the ticks: still the list order, not the filtered rows.
        findChild(t.win.contentItem, "addItems").clicked();
        tryVerify(() => dialog.opened);
        const search = findChild(dialog.contentItem, "addSearch");
        search.text = "Fix";
        tryVerify(() => list.count === 1 && list.itemAtIndex(0) !== null && list.itemAtIndex(0).objectName === "add-/b/fix.sh");
        const fix2 = list.itemAtIndex(0);
        fix2.checked = true;
        fix2.toggled();
        search.text = "Sync";
        tryVerify(() => list.count === 1 && list.itemAtIndex(0) !== null && list.itemAtIndex(0).objectName === "add-/b/sync.sh");
        const sync = list.itemAtIndex(0);
        sync.checked = true;
        sync.toggled();
        dialog.accept();
        compare(t.win.steps.map(s => s.key).slice(4), ["/b/sync.sh", "/b/fix.sh"], "list order after filtering");
        t.win.cancel();
        const discard = findChild(t.win, "discardDialog") || findChild(t.win.contentItem, "discardDialog");
        tryVerify(() => discard.opened);
        findChild(discard.footer, "discardChanges").clicked();
        tryVerify(() => !t.win.visible);
        compare(t.store.log.length, 0, "Cancel writes nothing");
    }

    function test_deleteChain() {
        const t = setup(morning(), "chain:5be0c1aa");
        t.win.show();
        findChild(t.win.contentItem, "deleteChain").clicked();
        const dialog = findChild(t.win, "deleteDialog") || findChild(t.win.contentItem, "deleteDialog");
        tryVerify(() => dialog.opened);
        dialog.accept();
        compare(t.store.log.map(l => [l.method, l.key]), [["removeChain", "5be0c1aa"]]);
        tryVerify(() => !t.win.visible);
    }

    // A chain with an untrusted launcher does not start at login, and Restart has no effect when the
    // chain runs in a terminal window: the page says both.
    function test_loginNotes() {
        const chains = morning();
        let t = setup(chains, "chain:5be0c1aa", { page: "shortcut" });
        verify(findChild(t.win.contentItem, "loginEnabled").enabled);
        findChild(t.win.contentItem, "loginRestart").activated(1);
        verify(!findChild(t.win.contentItem, "loginRestartTerminal").visible);
        t.win.setChainField("window", "terminal");
        verify(findChild(t.win.contentItem, "loginRestartTerminal").visible);
        compare(findChild(t.win.contentItem, "loginRestartTerminal").text, "note N25");
        t.inst.items.setProperty(0, "untrustedLauncher", true);
        t.win.refreshSteps();
        verify(t.win.hasUntrusted);
        verify(!findChild(t.win.contentItem, "loginEnabled").enabled);
        const note = findChild(t.win.contentItem, "loginUntrustedNote");
        verify(note.visible);
        compare(note.text, "A step of this chain is a launcher that is not marked as trusted, so the chain cannot start at login.");
    }

    function test_optionsPage() {
        const t = setup(morning(), "chain:5be0c1aa", { page: "shortcut" });
        const form = findChild(t.win.contentItem, "settingsForm");
        verify(form !== null);
        compare(form.fields, t.win.chainFields);
        // only the settings a chain run uses of its own; the others are its steps' own
        compare(t.win.chainFields, ["confirmBeforeRun", "notify", "notifyMinDurationSec"]);
        verify(form.shown("notify"));
        verify(form.shown("confirmBeforeRun"));
        verify(!form.shown("singleInstance"));
        verify(!form.shown("terminalHold"));
        verify(!form.shown("stopTimeoutSec"));
        verify(!form.shown("runMode"));
        verify(!form.shown("runAsRoot"));
        form.edited({ notify: "always" });
        compare(t.win.overrideDraft.settings, { notify: "always" });
        findChild(t.win.contentItem, "pinnedCheck").checked = true;
        findChild(t.win.contentItem, "pinnedCheck").toggled();
        verify(t.win.apply());
        compare(t.store.writes().sort(), ["pinned", "settings.notify"]);
        compare(t.store.log.filter(l => l.method === "setOverrideField").every(l => l.key === "chain:5be0c1aa"), true);
    }

    // "Ask before running" and "Only after" count for a chain only when the chain sets them itself
    // (BatchRunner::runChain), so a widget default for them is not shown as what the chain
    // inherits. "Notify when it ends" does come from the widget defaults.
    function test_ownFieldsDoNotShowWidgetDefaults() {
        const defaults = { confirmBeforeRun: true, notify: "always", notifyMinDurationSec: 60 };
        const t = setup(morning(), "chain:5be0c1aa", { page: "shortcut" });
        t.store.layers = { global: defaults, preset: {}, sidecar: {}, item: {} };
        t.win.readContext();
        t.win.recompute();
        const form = findChild(t.win.contentItem, "settingsForm");
        compare(form.inheritedValue("notify"), "always");
        compare(form.sourceText("notify"), "From the widget defaults");
        compare(form.inheritedValue("confirmBeforeRun"), false);
        compare(form.sourceText("confirmBeforeRun"), "Built-in default");
        compare(form.inheritedValue("notifyMinDurationSec"), 0);
        compare(form.sourceText("notifyMinDurationSec"), "Built-in default");
        compare(form.effective.confirmBeforeRun, false);
        compare(form.effective.notifyMinDurationSec, 0);
        compare(form.effective.notify, "always");
        const ask = findChild(form, "field-confirmBeforeRun");
        verify(!ask.isSet);
        compare(ask.shownValue, false, "the box is not ticked by a widget default");
        // set on the chain itself: that is what the chain uses
        form.edited({ confirmBeforeRun: true, notifyMinDurationSec: 30 });
        compare(form.current("confirmBeforeRun"), true);
        verify(ask.isSet);
        tryVerify(() => form.effective.confirmBeforeRun === true); // recomputed on a short timer
        compare(form.effective.notifyMinDurationSec, 30);
        // a new chain, before it is saved: the same
        const n = setup([], "", { page: "shortcut" });
        n.store.runDefaults = defaults;
        n.win.readContext();
        n.win.recompute();
        const newForm = findChild(n.win.contentItem, "settingsForm");
        compare(newForm.inheritedValue("notify"), "always");
        compare(newForm.inheritedValue("confirmBeforeRun"), false);
        compare(newForm.inheritedValue("notifyMinDurationSec"), 0);
        compare(newForm.sourceText("confirmBeforeRun"), "Built-in default");
    }

    // ---- keyboard ----

    function test_keyboard() {
        const t = setup(morning(), "chain:5be0c1aa");
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        const name = findChild(t.win.contentItem, "chainName");
        tryVerify(() => name.activeFocus, 5000, "the name field has the focus on open");
        keyClick(Qt.Key_End);
        keyClick("X");
        keySequence("Ctrl+S");
        verify(t.win.visible, "Ctrl+S applies without closing");
        compare(t.store.log.filter(l => l.method === "updateChain").map(l => l.value.name), ["MorningX"]);
        verify(name.activeFocus, "the focus is back in the field");
        keyClick("Y");
        keyClick(Qt.Key_Return);
        tryVerify(() => !t.win.visible);
        compare(t.store.log.filter(l => l.method === "updateChain").map(l => l.value.name), ["MorningX", "MorningXY"]);
    }

    function test_enterRespectsBlockReason() {
        const t = setup([], "");
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        tryVerify(() => findChild(t.win.contentItem, "chainName").activeFocus);
        verify(t.win.blockReason !== "", "a new chain has no steps");
        keyClick(Qt.Key_Return);
        keyClick(Qt.Key_Enter);
        wait(50);
        verify(t.win.visible, "OK is disabled, so Enter does nothing");
        compare(t.store.log.length, 0);
    }

    function test_enterClosesReadOnly() {
        const t = setup(morning(), "chain:5be0c1aa", { readOnly: true });
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        tryVerify(() => t.win.activeFocusItem !== null && t.win.activeFocusItem !== t.win.contentItem);
        keyClick(Qt.Key_Return);
        tryVerify(() => !t.win.visible);
        compare(t.store.log.length, 0);
    }

    function test_readOnly() {
        const t = setup(morning(), "chain:5be0c1aa", { readOnly: true });
        verify(findChild(t.win.contentItem, "readOnlyMessage").visible);
        verify(findChild(t.win.contentItem, "closeButton").visible);
        verify(!findChild(t.win.contentItem, "deleteChain").visible);
        verify(!findChild(t.win.contentItem, "chainName").enabled);
        verify(!t.win.apply());
    }
    // ---- names, paths and messages are plain text ----

    // Every text item under `root` (items, resources, popup contents) that shows `marker` (markup)
    // as markup: a Text with the raw marker and a format other than PlainText, or a rich text
    // editor whose shown text lost the tags. Also escaped text shown as plain text (double escape).
    function markupTexts(root, marker) {
        const word = marker.replace(/<[^>]*>/g, "");
        const seen = [];
        const out = [];
        function walk(o, depth) {
            if (!o || typeof o !== "object" || depth > 80 || seen.indexOf(o) !== -1) {
                return;
            }
            seen.push(o);
            if (typeof o.textFormat === "number") {
                if (typeof o.getText === "function" && typeof o.length === "number") {
                    const shown = o.getText(0, o.length);
                    if (shown.indexOf(word) !== -1 && shown.indexOf(marker) === -1) {
                        out.push(String(o.objectName) + ": " + shown);
                    }
                } else if (typeof o.text === "string") {
                    if ((o.text.indexOf(marker) !== -1 && o.textFormat !== Text.PlainText)
                        || (o.text.indexOf("&lt;") !== -1 && o.textFormat === Text.PlainText)) {
                        out.push(String(o.objectName) + ": " + o.text);
                    }
                }
            }
            for (const p of ["children", "resources", "data", "contentChildren"]) {
                const list = o[p];
                if (list && typeof list.length === "number") {
                    for (let i = 0; i < list.length; ++i) {
                        walk(list[i], depth + 1);
                    }
                }
            }
            for (const p of ["contentItem", "header", "footer", "background", "popup"]) {
                const v = o[p];
                if (v && typeof v === "object") {
                    walk(v, depth + 1);
                }
            }
        }
        walk(root, 0);
        return out;
    }

    // Plain-text items under `root` that show `marker` literally (the check above saw something).
    function plainHits(root, marker) {
        const seen = [];
        let n = 0;
        function walk(o, depth) {
            if (!o || typeof o !== "object" || depth > 80 || seen.indexOf(o) !== -1) {
                return;
            }
            seen.push(o);
            if (typeof o.textFormat === "number" && o.textFormat === Text.PlainText && typeof o.text === "string"
                && o.text.indexOf(marker) !== -1) {
                n += 1;
            }
            for (const p of ["children", "resources", "data", "contentChildren"]) {
                const list = o[p];
                if (list && typeof list.length === "number") {
                    for (let i = 0; i < list.length; ++i) {
                        walk(list[i], depth + 1);
                    }
                }
            }
            for (const p of ["contentItem", "header", "footer", "background", "popup"]) {
                const v = o[p];
                if (v && typeof v === "object") {
                    walk(v, depth + 1);
                }
            }
        }
        walk(root, 0);
        return n;
    }

    function test_plainText() {
        const H = "<b>Hq7</b>";
        const store = createTemporaryObject(storeComponent, testCase);
        store.chains = [{ id: "5be0c1aa", name: H + "Chain", icon: "", steps: [{ key: "/b/vpn.sh", args: [H + "a"] }, { key: "/b/gone.sh" }],
                          mode: "sequential", stopOnFailure: true, window: "background" }];
        store.groups = [{ id: "g1", name: H + "Group", icon: "" }];
        const inst = createTemporaryObject(instanceComponent, testCase, { store: store });
        inst.setItems([
            { key: "/b/vpn.sh", name: H + "VPN", path: "/b/" + H + ".sh", kind: "shell" },
            { key: "chain:5be0c1aa", name: H + "Chain", path: "", kind: "chain", isChain: true, groups: ["g1"] }
        ]);
        const win = createTemporaryObject(editorComponent, testCase, { instance: inst, flow: null, key: "chain:5be0c1aa" });
        win.show();
        findChild(win.contentItem, "addItems").clicked();
        const dialog = findChild(win, "addDialog") || findChild(win.contentItem, "addDialog");
        tryVerify(() => dialog.opened);
        const list = findChild(dialog.contentItem, "addList");
        tryVerify(() => list.count === 2);
        list.forceLayout();
        let found = [];
        let hits = 0;
        for (const p of ["general", "options"]) {
            win.page = p;
            found = found.concat(markupTexts(win, H).map(x => p + " " + x));
            hits += plainHits(win, H);
        }
        found = found.concat(markupTexts(dialog, H).map(x => "add " + x));
        compare(found, []);
        verify(hits > 0);
        const row = findChild(dialog.contentItem, "add-/b/vpn.sh");
        compare(findChild(row, "addName").text, H + "VPN");
        compare(findChild(row, "addName").textFormat, Text.PlainText);
    }
}
