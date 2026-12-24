// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemEditorWindow: dirty detection; write order (root fields last) recorded by the store's
// setOverrideField, stop at a refused value; Cancel writes nothing and asks before discarding;
// outside changes with and without edits; the root switch never writes runAsRoot before the
// confirmation answered "Allow", a Block finding disables Allow, the use-method action changes
// elevationMethod, approveRoot follows Apply; Reset All; read-only; pages hidden for links; every
// run-settings page; provenance captions; disabled reasons (E11); dangerous variables marked for
// root items; run at login disabled for root and untrusted launchers (S15); "Save Settings as
// Preset…"; shortcut conflicts. The instance's model returns {} for an unknown key, as
// ItemModel::get does: such a key has no row. The name field has the focus on open, typed text
// reaches it, Enter applies and closes, Ctrl+S applies the text still being edited, Enter closes a
// read-only window. The root dialog: notes given as maps show their text, the path is shown once,
// the buttons stay below the content, the dialog fits the window and leaves the page list free; the
// Administrator page is a wide form (label beside the switch) at the default window size.
//
// The window is created offscreen with FakeInstance, a store that keeps overrides, and a
// stand-in for RunOptions.

import QtQuick
import QtQuick.Controls as QQC2
import QtTest
import org.kde.kirigami as Kirigami

import "fakes"
import "../../package/contents/ui/windows" as Windows
import "../../package/contents/ui/cfgjson.js" as J
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "ItemEditor"
    when: windowShown
    visible: true
    width: 400
    height: 400

    readonly property string itemKey: "/home/u/bin/backup.sh"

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
    // mutation clears errorText first, a refusal sets it again, and a write emits overridesChanged
    // at once (itemstore.cpp beginMutation / afterOverridesChanged).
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
            property string refusePreset: ""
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
                errorText = refusePreset;
                if (refusePreset !== "") {
                    return "";
                }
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
                return id;
            }
            function updateChain(id, chain) {
                log = log.concat([{ method: "updateChain", key: id, value: J.clone(chain) }]);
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
            property var validityData: ({ disabled: [], notes: [], problems: [] })
            property var previewData: ({ commandLine: "/home/u/bin/backup.sh --full", notes: [], warnings: [] })
            property var inheritedData: fakeOptions.builtinDefaults
            property var approvalData: ({})
            property var effectiveData: ({})
            function effectiveSettings(key, draftItemLayer) {
                fi.record("effectiveSettings", [key, draftItemLayer]);
                return effectiveData;
            }
            function inheritedSettings(key) {
                fi.record("inheritedSettings", [key]);
                return inheritedData;
            }
            function validity(key, draftItemLayer) {
                fi.record("validity", [key, draftItemLayer]);
                return validityData;
            }
            function preview(key, draftItemLayer) {
                fi.record("preview", [key, draftItemLayer]);
                return previewData;
            }
            function rootApproval(key) {
                fi.record("rootApproval", [key]);
                return approvalData;
            }
            safety: QtObject {
                property bool available: true
                property string errorText: ""
                property var findingsData: []
                property var actionsData: []
                signal reportReady(string itemKey)
                signal folderChecked(string folderId, var findings)
                function checkFolder(folderId, path) {
                }
                function findings(itemKey) {
                    return findingsData;
                }
                function actions(itemKey) {
                    return actionsData;
                }
                function acknowledge(itemKey, codes) {
                }
                function refresh() {
                }
            }
        }
    }

    Component {
        id: editorComponent
        Windows.ItemEditorWindow {
            options: fakeOptions
            destroyOnClose: false
            // Every page and field, nothing remembered (test_advancedSettings sets them itself)
            rememberAdvanced: false
            showAdvanced: true
        }
    }

    function init() {
        if (K.kindLabel("elf") !== "") {
            failOnWarning(/.?/);
        } else {
            failOnWarning(/^(?![\s\S]*needs at least two parameters)[\s\S]+/);
        }
    }

    function setup(rowProps, overrides, props) {
        const store = createTemporaryObject(storeComponent, testCase);
        store.stored = overrides || {};
        const inst = createTemporaryObject(instanceComponent, testCase, { store: store });
        inst.setItems([Object.assign({ key: itemKey, name: "Backup", scannedName: "backup.sh", path: itemKey, canonicalPath: itemKey,
                                       kind: "shell", kindToggle: "shell", executable: true, folderId: "f1" }, rowProps || {})]);
        const win = createTemporaryObject(editorComponent, testCase, Object.assign({ instance: inst, flow: null, key: itemKey }, props || {}));
        verify(win !== null);
        return { store: store, inst: inst, win: win };
    }

    function form(win) {
        return findChild(win.contentItem, "settingsForm");
    }

    // ---- dirty detection ----

    function test_dirtyDetection() {
        const t = setup({}, { [itemKey]: { name: "Backup", settings: { nice: 3, env: { A: "1" } } } });
        compare(t.win.overrideDraft, { name: "Backup", settings: { nice: 3, env: { A: "1" } } });
        verify(!t.win.dirty);
        t.win.setOverrideDraftField("name", "Backup 2");
        verify(t.win.dirty);
        t.win.setOverrideDraftField("name", "Backup");
        verify(!t.win.dirty, "back to the original content is not dirty");
        // Key order does not matter.
        t.win.setDraft({ settings: { env: { A: "1" }, nice: 3 }, name: "Backup" });
        verify(!t.win.dirty);
        compare(t.store.log.length, 0, "editing writes nothing");
        compare(t.win.title.indexOf("Edit Backup"), 0);
    }

    // ---- applying ----

    function test_applyWritesRootFieldsLast() {
        const t = setup({}, {});
        t.win.setDraft({ name: "Nightly", pinned: true,
                         settings: { runAsRoot: true, elevationMethod: "kdesu", rootDisplay: true, nice: 5, env: { A: "1", B: null } } });
        verify(t.win.apply());
        compare(t.store.writes(), ["name", "pinned", "settings.env.A", "settings.env.B", "settings.nice",
                                   "settings.elevationMethod", "settings.rootDisplay", "settings.runAsRoot"]);
        compare(t.store.override(itemKey).settings.env, { A: "1", B: null });
        verify(!t.win.dirty, "after Apply the draft is the stored state");
        // Removing a field writes undefined.
        t.store.log = [];
        t.win.setOverrideDraftField("pinned", undefined);
        verify(t.win.apply());
        compare(t.store.log.length, 1);
        compare(t.store.log[0].field, "pinned");
        verify(t.store.log[0].value === undefined);
    }

    function test_applyStopsAtRefusal() {
        const t = setup({}, {});
        t.store.refuse = { "settings.nice": "The value of nice is not valid." };
        t.win.setDraft({ comment: "c", settings: { nice: 99, runAsRoot: true } });
        verify(!t.win.apply());
        compare(t.store.writes(), ["comment", "settings.nice"], "nothing after the refused value, root not written");
        verify(findChild(t.win.contentItem, "errorMessage").visible);
        verify(t.win.dirty);
        compare(t.inst.callsOf("approveRoot").length, 0);
    }

    // The store clears errorText at every mutation and sets the same text again on a repeated
    // refusal; the editor still sees it, keeps the draft and stays open.
    function test_repeatedRefusalIsSeen() {
        const t = setup({}, {});
        t.win.show();
        t.store.refuse = { "settings.nice": "The value of nice is not valid." };
        t.win.setDraft({ settings: { nice: 99 } });
        verify(!t.win.apply());
        verify(!t.win.apply(), "the second Apply is refused as well");
        compare(t.store.writes(), ["settings.nice", "settings.nice"]);
        verify(findChild(t.win.contentItem, "errorMessage").visible);
        compare(J.get(t.win.overrideDraft, "settings.nice"), 99, "the user's value is kept");
        t.win.ok();
        wait(50);
        verify(t.win.visible, "OK does not close the window on a refusal");
    }

    // The editor's own writes during a refused Apply are no change "made elsewhere".
    function test_refusedApplyIsNoOutsideChange() {
        const t = setup({}, { [itemKey]: { name: "A" } });
        t.store.refuse = { "settings.nice": "The value of nice is not valid." };
        t.win.setDraft({ name: "B", settings: { nice: 99 } });
        verify(!t.win.apply());
        compare(t.store.override(itemKey).name, "B", "the field before the refused one was written");
        verify(!findChild(t.win.contentItem, "outsideChangeMessage").visible);
        // A real change from elsewhere still shows.
        t.store.overridesChanged([itemKey]);
        verify(findChild(t.win.contentItem, "outsideChangeMessage").visible);
    }

    // ---- cancelling ----

    function test_cancelWritesNothing() {
        const t = setup({}, { [itemKey]: { name: "Backup" } });
        t.win.show();
        t.win.setOverrideDraftField("name", "Other");
        t.win.cancel();
        const discard = findChild(t.win.contentItem, "discardDialog") || findChild(t.win, "discardDialog");
        verify(discard !== null);
        tryVerify(() => discard.opened);
        compare(t.store.log.length, 0);
        verify(t.win.visible, "still open while asking");
        findChild(discard.footer, "discardChanges").clicked();
        tryVerify(() => !t.win.visible);
        compare(t.store.log.length, 0);
    }

    function test_okAppliesAndCloses() {
        const t = setup({}, {});
        t.win.show();
        t.win.setOverrideDraftField("hidden", true);
        t.win.ok();
        tryVerify(() => !t.win.visible);
        compare(t.store.writes(), ["hidden"]);
    }

    // ---- outside changes ----

    function test_outsideChanges() {
        const t = setup({}, { [itemKey]: { name: "A" } });
        // Not dirty: reloads.
        t.store.put(itemKey, { name: "B" });
        t.store.overridesChanged([itemKey]);
        compare(t.win.overrideDraft.name, "B");
        verify(!findChild(t.win.contentItem, "outsideChangeMessage").visible);
        // Other keys are ignored.
        t.win.setOverrideDraftField("comment", "mine");
        t.store.put(itemKey, { name: "C" });
        t.store.overridesChanged(["/other"]);
        verify(!findChild(t.win.contentItem, "outsideChangeMessage").visible);
        // Dirty: the message, and "Keep My Changes" makes Apply write against the newest state.
        t.store.overridesChanged([]);
        const msg = findChild(t.win.contentItem, "outsideChangeMessage");
        verify(msg.visible);
        compare(t.win.overrideDraft.comment, "mine");
        msg.actions[1].trigger();
        verify(!msg.visible);
        verify(t.win.apply());
        compare(t.store.override(itemKey), { name: "B", comment: "mine" },
                "the draft's name B overwrites C: Apply writes the difference against the newest state");
        // Reload drops the edits.
        t.win.setOverrideDraftField("comment", "again");
        t.store.overridesChanged([itemKey]);
        findChild(t.win.contentItem, "outsideChangeMessage").actions[0].trigger();
        compare(t.win.overrideDraft.comment, "mine");
    }

    // ---- the root switch and its confirmation ----

    function test_rootNeedsConfirmation() {
        const t = setup({}, {}, { page: "root" });
        const f = form(t.win);
        verify(f !== null);
        compare(f.sections, ["root"]);
        const sw = findChild(f, "field-runAsRoot").loadedControl;
        sw.checked = true;
        sw.toggled();
        verify(J.get(t.win.overrideDraft, "settings.runAsRoot") === undefined, "the switch alone writes nothing");
        const dialog = findChild(t.win.contentItem, "rootDialog") || findChild(t.win, "rootDialog");
        verify(dialog !== null);
        tryVerify(() => dialog.opened);
        compare(t.inst.callsOf("checkSafety").length, 1);
        compare(t.inst.callsOf("checkSafety")[0].args[1].runAsRoot, true);
        const allow = findChild(dialog, "allowRoot");
        verify(!allow.enabled, "Allow waits for the safety report");
        // A Block finding keeps Allow disabled.
        t.inst.safety.findingsData = [{ code: "S01", severity: "block", args: [], text: "Others can change it." }];
        t.inst.safety.reportReady(itemKey);
        verify(!allow.enabled);
        // "Not approved yet" (S14) and "changed since the approval" (S38) are what Allow approves:
        // they never disable it, as in the SafetyFlyout.
        t.inst.safety.findingsData = [{ code: "S14", severity: "block", args: [], text: "Not approved yet." },
                                      { code: "S38", severity: "block", args: [], text: "Changed." }];
        t.inst.safety.reportReady(itemKey);
        verify(allow.enabled);
        // So is "the file changed since the approval" (S06): Apply approves the file as it is now.
        t.inst.safety.findingsData = [{ code: "S06", severity: "block", args: [], text: "Changed since you approved it." }];
        t.inst.safety.reportReady(itemKey);
        verify(allow.enabled);
        t.inst.safety.findingsData = [{ code: "S06", severity: "block", args: [], text: "Changed since you approved it." },
                                      { code: "S01", severity: "block", args: [], text: "Others can change it." }];
        t.inst.safety.reportReady(itemKey);
        verify(!allow.enabled);
        // The use-method action changes the draft's method and checks again.
        t.inst.safety.findingsData = [{ code: "S20", severity: "error", args: ["run0"], text: "run0 is not available." }];
        t.inst.safety.actionsData = ["use-method:kdesu"];
        t.inst.safety.reportReady(itemKey);
        const useKdesu = findChild(dialog.contentItem, "useMethod-kdesu");
        verify(useKdesu !== null);
        useKdesu.clicked();
        compare(J.get(t.win.overrideDraft, "settings.elevationMethod"), "kdesu");
        compare(t.inst.callsOf("checkSafety").length, 2);
        // Clean report: Allow puts runAsRoot into the draft; Apply writes it last, then approves.
        t.inst.safety.findingsData = [];
        t.inst.safety.actionsData = [];
        t.inst.safety.reportReady(itemKey);
        verify(allow.enabled);
        dialog.accept();
        compare(J.get(t.win.overrideDraft, "settings.runAsRoot"), true);
        compare(t.store.log.length, 0);
        compare(t.inst.callsOf("approveRoot").length, 0);
        verify(t.win.apply());
        compare(t.store.writes(), ["settings.elevationMethod", "settings.runAsRoot"]);
        compare(t.inst.callsOf("approveRoot").map(c => c.args[0]), [itemKey]);
        t.inst.rootApprovalFinished(itemKey, true, "");
        const msg = findChild(t.win.contentItem, "approvalMessage");
        verify(msg.visible);
        compare(msg.text, "Approved to run as administrator.");
    }

    // Plasma's dialog style fades in, so Popup.opened turns true only after the transition. A
    // safety report that arrives before that (a fast check) must still enable Allow.
    function test_rootReportBeforeTheDialogFinishedOpening() {
        const t = setup({}, {}, { page: "root" });
        const dialog = findChild(t.win, "rootDialog") || findChild(t.win.contentItem, "rootDialog");
        verify(dialog !== null);
        dialog.enter = Qt.createQmlObject('import QtQuick; Transition { NumberAnimation { property: "opacity"; from: 0; to: 1; duration: 300 } }', dialog);
        t.inst.safety.findingsData = [];
        t.inst.safety.actionsData = [];
        t.win.openRootConfirm();
        verify(!dialog.opened, "still in its enter transition");
        t.inst.safety.reportReady(itemKey);
        const allow = findChild(dialog, "allowRoot");
        verify(allow.enabled, "Allow enabled after the report");
        tryVerify(() => dialog.opened);
        verify(allow.enabled);
        // After the dialog closed, a late report for this key is ignored.
        dialog.reject();
        tryVerify(() => !dialog.visible);
        t.inst.safety.findingsData = [{ code: "S01", severity: "block", args: [], text: "Others can change it." }];
        t.inst.safety.reportReady(itemKey);
        t.win.openRootConfirm();
        verify(!allow.enabled, "a new check waits for its own report");
        dialog.reject();
    }

    function test_rootCancelLeavesSwitchOff() {
        const t = setup({}, {}, { page: "root" });
        t.win.openRootConfirm();
        const dialog = findChild(t.win, "rootDialog") || findChild(t.win.contentItem, "rootDialog");
        tryVerify(() => dialog.opened);
        dialog.reject();
        verify(J.get(t.win.overrideDraft, "settings.runAsRoot") === undefined);
        verify(!t.win.dirty);
    }

    // Allow, then the switch off again before Apply: nothing is approved.
    function test_rootSwitchedOffBeforeApplyApprovesNothing() {
        const t = setup({}, {}, { page: "root" });
        t.win.openRootConfirm();
        const dialog = findChild(t.win, "rootDialog") || findChild(t.win.contentItem, "rootDialog");
        tryVerify(() => dialog.opened);
        t.inst.safety.findingsData = [];
        t.inst.safety.actionsData = [];
        t.inst.safety.reportReady(itemKey);
        verify(findChild(dialog, "allowRoot").enabled);
        dialog.accept();
        compare(J.get(t.win.overrideDraft, "settings.runAsRoot"), true);
        const sw = findChild(form(t.win), "field-runAsRoot").loadedControl;
        sw.checked = false;
        sw.toggled();
        verify(J.get(t.win.overrideDraft, "settings.runAsRoot") !== true);
        t.win.setOverrideDraftField("name", "Renamed");
        verify(t.win.apply());
        compare(t.store.writes(), ["name"]);
        compare(t.inst.callsOf("approveRoot").length, 0);
        // Turning it on again without the dialog does not approve either.
        t.win.setOverrideDraftField("settings.runAsRoot", true);
        verify(t.win.apply());
        compare(t.inst.callsOf("approveRoot").length, 0);
    }

    function test_rootDisabledReasonShown() {
        const t = setup({ kind: "exe" }, {}, { page: "root" });
        t.inst.validityData = { disabled: [{ field: "runAsRoot", value: true, reason: "E11" }], notes: [], problems: [] };
        t.win.recompute();
        const row = findChild(form(t.win), "field-runAsRoot");
        verify(!row.loadedControl.enabled);
        const hints = form(t.win).fieldHints("runAsRoot", false);
        compare(hints.map(h => h.text), ["finding E11"]);
    }

    function test_storedRootItemShowsApproval() {
        const t = setup({ runAsRoot: true }, { [itemKey]: { settings: { runAsRoot: true } } }, { page: "root" });
        t.inst.approvalData = { state: "changed", approvedMs: 1700000000000 };
        t.win.readApproval();
        const state = findChild(t.win.contentItem, "approvalState");
        verify(state.visible);
        compare(state.text, "The file or its command changed since the approval: you will be asked again.");
        // Switching off removes the key (no confirmation); the store then revokes.
        const sw = findChild(form(t.win), "field-runAsRoot").loadedControl;
        verify(sw.checked);
        sw.checked = false;
        sw.toggled();
        verify(J.get(t.win.overrideDraft, "settings.runAsRoot") === undefined);
        verify(t.win.apply());
        compare(t.store.writes(), ["settings.runAsRoot"]);
    }

    // ---- pages ----

    function test_pagesAndSections() {
        const t = setup({}, {});
        compare(t.win.visiblePages.map(p => p.id), ["general", "mode", "args", "program", "root", "resources", "behaviour", "shortcut"]);
        const expected = { mode: ["mode", "terminal", "headless", "service"], args: ["argsEnv"], program: ["runner"], root: ["root"],
                           resources: ["resources"], behaviour: ["behaviour"] };
        for (const p in expected) {
            t.win.page = p;
            const f = form(t.win);
            verify(f !== null, p);
            compare(f.sections, expected[p], p);
            compare(f.formLayer, "item");
            compare(f.kind, "shell");
        }
        // Ctrl+PageDown / PageUp move through the pages.
        t.win.page = "general";
        t.win.switchPage(1);
        compare(t.win.page, "mode");
        t.win.switchPage(-1);
        compare(t.win.page, "general");
    }

    // Without "Show Advanced Settings" the Resources page and the rarely needed fields are
    // left out, except what the item sets; the switch brings them back, and a hidden current page
    // falls back to General.
    function test_advancedSettings() {
        const t = setup({}, {}, { showAdvanced: false, page: "args" });
        compare(t.win.visiblePages.map(p => p.id), ["general", "mode", "args", "program", "root", "behaviour", "shortcut"]);
        let f = form(t.win);
        verify(findChild(f, "field-args").visible);
        verify(findChild(f, "field-env").visible, "the page's title names them: environment variables are always shown");
        verify(!findChild(f, "field-inheritEnv").visible, "which variables are passed on is advanced");
        compare(f.showAdvanced, false);
        // A value the item sets is never hidden: the env row and the Resources page come back.
        t.win.setDraft({ settings: { inheritEnv: false, nice: 5 } });
        verify(findChild(f, "field-inheritEnv").visible);
        verify(t.win.visiblePages.some(p => p.id === "resources"));
        t.win.setDraft({});
        verify(!t.win.visiblePages.some(p => p.id === "resources"));
        // Resetting the last value on the Resources page keeps the user there.
        t.win.setDraft({ settings: { nice: 5 } });
        t.win.page = "resources";
        t.win.setDraft({});
        compare(t.win.page, "resources");
        verify(t.win.visiblePages.some(p => p.id === "resources"));
        t.win.page = "args";
        verify(!t.win.visiblePages.some(p => p.id === "resources"));
        // The switch under the page list shows everything.
        const sw = findChild(t.win.contentItem, "showAdvancedSwitch");
        verify(sw !== null);
        verify(!sw.checked);
        sw.toggle();
        sw.toggled();
        verify(t.win.showAdvanced);
        verify(findChild(f, "field-env").visible);
        verify(t.win.visiblePages.some(p => p.id === "resources"));
        t.win.page = "resources";
        f = form(t.win);
        verify(findChild(f, "field-cpuQuota").visible);
        // Turned off on the Resources page: the window goes to General instead of an empty page.
        t.win.showAdvanced = false;
        compare(t.win.page, "general");
    }

    // The choice is remembered for the next editor window (not with rememberAdvanced false).
    function test_advancedSettingsRemembered() {
        const a = setup({}, {}, { rememberAdvanced: true });
        a.win.showAdvanced = true;
        const b = setup({}, {}, { rememberAdvanced: true, showAdvanced: false });
        verify(b.win.showAdvanced, "read on open");
        b.win.showAdvanced = false;
        const c = setup({}, {}, { rememberAdvanced: true, showAdvanced: true });
        verify(!c.win.showAdvanced);
        const d = setup({}, {}, { rememberAdvanced: false, showAdvanced: true });
        verify(d.win.showAdvanced, "not read without rememberAdvanced");
    }

    function test_linkPages() {
        const t = setup({ kind: "desktop", isLink: true }, {});
        compare(t.win.visiblePages.map(p => p.id), ["general", "shortcut"]);
        verify(findChild(t.win.contentItem, "linkNote").visible);
    }

    // A launcher always runs its launcher entry: no Program page without anything on it.
    function test_launcherPages() {
        const t = setup({ kind: "desktop" }, {}, { showAdvanced: true, rememberAdvanced: false });
        compare(t.win.visiblePages.map(p => p.id), ["general", "mode", "args", "root", "resources", "behaviour", "shortcut"]);
    }

    // The kind alone does not tell how an item runs (File Types page, first line, executable bit).
    function test_runnerOfTheItemItself() {
        const t = setup({ kind: "exe", path: "/home/u/setup.exe" }, {}, { page: "program" });
        t.inst.effectiveData = { runner: "wine", winePrefix: "/home/u/.wine" };
        t.win.recompute();
        const f = form(t.win);
        compare(f.effective.runner, "wine");
        compare(f.effective.winePrefix, "/home/u/.wine");
        compare(f.valueText("runner", "auto"), "Automatic (Wine)");
        // The instance reads the stored preset, so an unsaved one is resolved without it.
        t.win.setOverrideDraftField("preset", "p1");
        t.win.recompute();
        verify(form(t.win).effective.runner !== "wine");
    }

    function test_provenanceCaptions() {
        const t = setup({}, { [itemKey]: { preset: "p1" } }, { page: "mode" });
        t.store.presets = [{ id: "p1", name: "Games", icon: "", settings: { runMode: "headless" } }];
        t.win.readContext();
        t.win.recompute();
        const f = form(t.win);
        compare(f.presetName, "Games");
        compare(f.provenance.runMode, "preset");
        compare(findChild(findChild(f, "field-runMode"), "caption").text, "From preset “Games”");
        // The effective run mode comes from the preset, so the headless section is shown.
        verify(f.sectionShown("headless"));
    }

    // A preset chosen in the draft: the inherited values are that preset's, like their captions, and
    // not the saved one's (instance.inheritedSettings knows only the saved layers).
    function test_inheritedFollowsTheDraftPreset() {
        const t = setup({}, { [itemKey]: { preset: "p1" } }, { page: "resources" });
        t.store.presets = [{ id: "p1", name: "Slow", icon: "", settings: { nice: 10 } }, { id: "p2", name: "Slower", icon: "", settings: { nice: 19 } }];
        t.inst.inheritedData = Object.assign({}, fakeOptions.builtinDefaults, { nice: 10, cpuWeight: 7 });
        t.win.readContext();
        t.win.recompute();
        const nice = findChild(form(t.win), "field-nice");
        const caption = findChild(nice, "caption");
        compare([nice.shownValue, caption.text], [10, "From preset “Slow”"]);
        compare(findChild(form(t.win), "field-cpuWeight").shownValue, 7, "the instance's values while nothing changed");
        t.win.setOverrideDraftField("preset", "p2");
        t.win.recompute();
        compare([nice.shownValue, caption.text], [19, "From preset “Slower”"]);
        t.win.setOverrideDraftField("preset", undefined);
        t.win.recompute();
        compare([nice.shownValue, caption.text], [0, "Built-in default"]);
        t.win.setOverrideDraftField("preset", "p1");
        t.win.recompute();
        compare(findChild(form(t.win), "field-cpuWeight").shownValue, 7);
    }

    // inheritedSettings is resolved without the item layer. Fields that resolve by the item's own
    // settings (runner, root) reach the form as configured in the layers below, so the form shows
    // "Automatic (…)" resolved with the draft instead of a value resolved for another runner.
    function test_inheritedDependentFields() {
        const t = setup({}, { [itemKey]: { settings: { runAsRoot: true } } }, { page: "program" });
        t.inst.inheritedData = Object.assign({}, fakeOptions.builtinDefaults,
                                             { appImageMode: "fuse", pythonVenv: "/home/u/venv", winePrefix: "/home/u/Games/umu/umu-default" });
        t.store.layers = { global: { winePrefix: "/home/u/prefix" }, preset: {}, sidecar: {}, item: {} };
        t.win.readContext();
        t.win.recompute();
        const f = form(t.win);
        compare(f.inherited.appImageMode, "auto");
        compare(f.inherited.pythonVenv, "auto");
        compare(f.inherited.winePrefix, "/home/u/prefix", "the configured value of the global layer");
        compare(f.inherited.wineBinary, "");
        compare(findChild(f, "field-appImageMode").shownValue, "auto");
    }

    /// The right edge of the form label `text` (FormLayout's own label items) in window coordinates.
    function labelRight(item, text) {
        const kids = item.children || [];
        for (let i = 0; i < kids.length; ++i) {
            const k = kids[i];
            if (k.Accessible && k.Accessible.name === text && k.hasOwnProperty("level") && k.visible) {
                return k.mapToItem(null, k.width, 0).x;
            }
            const r = labelRight(k, text);
            if (r !== -1) {
                return r;
            }
        }
        return -1;
    }

    // Each page is one form: the sections' FormLayouts share one label column (labels of one
    // column end within a pixel of each other: their widths are fractional).
    function test_onePageOneLabelColumn() {
        const t = setup({}, { [itemKey]: { settings: { runMode: "terminal" } } }, { page: "mode" });
        t.win.width = 1100;
        t.win.show();
        t.win.recompute();
        waitForRendering(t.win.contentItem);
        const sameColumn = (a, b) => labelRight(t.win.contentItem, b) > 0 && Math.abs(labelRight(t.win.contentItem, a) - labelRight(t.win.contentItem, b)) <= 1;
        verify(labelRight(t.win.contentItem, "Run:") > 0);
        tryVerify(() => sameColumn("Run:", "In the open window:"), 2000, "terminal section label column");
        verify(sameColumn("Run:", "Output:"));
        verify(sameColumn("Run:", "Terminal:"));
        t.win.page = "shortcut";
        waitForRendering(t.win.contentItem);
        verify(labelRight(t.win.contentItem, "Shortcut:") > 0);
        tryVerify(() => sameColumn("Shortcut:", "Delay:"), 2000, "login label column");
        verify(sameColumn("Shortcut:", "Restart:"));
        verify(sameColumn("Shortcut:", "At login:"));
    }

    function test_previewStaleWhenPresetChanges() {
        const t = setup({}, {});
        t.store.presets = [{ id: "p1", name: "Games", icon: "", settings: {} }];
        verify(!findChild(t.win.contentItem, "previewStale").visible);
        t.win.setOverrideDraftField("preset", "p1");
        verify(findChild(t.win.contentItem, "previewStale").visible);
    }

    function test_dangerousEnvForRoot() {
        const t = setup({ runAsRoot: true }, { [itemKey]: { settings: { runAsRoot: true, env: { LD_PRELOAD: "/x.so" } } } }, { page: "args" });
        t.inst.validityData = { disabled: [{ field: "env", value: "LD_PRELOAD", reason: "S12" }], notes: [], problems: [] };
        t.win.recompute();
        const env = findChild(form(t.win), "envEditor");
        verify(env.rootItem);
        verify(findChild(findChild(env, "env-LD_PRELOAD"), "dangerIcon").visible);
        verify(findChild(env, "rootEnvNote").visible);
    }

    function test_problemsWithoutField() {
        const t = setup({}, {});
        t.inst.previewData = { commandLine: "", error: "R07", errorArgs: ["x"] };
        t.inst.validityData = { disabled: [], notes: [], problems: [{ code: "S99", severity: "error", args: [], text: "Something is wrong." }] };
        t.win.recompute();
        verify(findChild(t.win.contentItem, "previewError").visible);
        compare(t.inst.callsOf("launcher.codeText").length, 1);
        const problem = findChild(t.win.contentItem, "problem");
        verify(problem !== null);
        compare(problem.text, "Something is wrong.");
    }

    // ---- shortcut and run at login ----

    function test_loginDisabledForRootAndUntrusted() {
        let t = setup({}, { [itemKey]: { settings: { runAsRoot: true } } }, { page: "shortcut" });
        t.win.recompute();
        verify(t.win.effectiveRoot);
        verify(!findChild(t.win.contentItem, "loginEnabled").enabled);
        verify(findChild(t.win.contentItem, "loginRootNote").visible);
        t = setup({ kind: "desktop", untrustedLauncher: true }, {}, { page: "shortcut" });
        verify(!findChild(t.win.contentItem, "loginEnabled").enabled);
        compare(findChild(t.win.contentItem, "loginUntrustedNote").text, "This launcher is not marked as trusted, so it cannot start at login.");
        t = setup({}, {}, { page: "shortcut" });
        const enabled = findChild(t.win.contentItem, "loginEnabled");
        verify(enabled.enabled);
        enabled.checked = true;
        enabled.toggled();
        compare(t.win.overrideDraft.runAtLogin, { enabled: true, delaySec: 0, restart: "no", restartSec: 5 }, "written as one object");
    }

    // An item that starts at login and later became an administrator item or an untrusted launcher:
    // the check mark can be taken away, but not put back.
    function test_blockedLoginCanBeSwitchedOff_data() {
        return [
            { tag: "untrusted", row: { kind: "desktop", untrustedLauncher: true }, override: { runAtLogin: { enabled: true } } },
            { tag: "administrator", row: {}, override: { runAtLogin: { enabled: true }, settings: { runAsRoot: true } } }
        ];
    }

    function test_blockedLoginCanBeSwitchedOff(data) {
        const t = setup(data.row, { [itemKey]: data.override }, { page: "shortcut" });
        const box = findChild(t.win.contentItem, "loginEnabled");
        verify(box.checked);
        verify(box.enabled);
        verify(!findChild(t.win.contentItem, "loginDelay").enabled);
        box.checked = false;
        box.toggled();
        compare(t.win.overrideDraft.runAtLogin.enabled, false);
        verify(!box.enabled);
    }

    // Restart has no effect in a terminal window: the page says so once a restart is chosen.
    function test_loginRestartInTerminal() {
        const t = setup({}, { [itemKey]: { runAtLogin: { enabled: true, delaySec: 0, restart: "no", restartSec: 5 } } }, { page: "shortcut" });
        const hint = findChild(t.win.contentItem, "loginRestartTerminal");
        t.inst.previewData = { mode: "terminal", commandLine: "", notes: [], warnings: [] };
        t.win.recompute();
        verify(!hint.visible, "nothing chosen that would be ignored");
        const combo = findChild(t.win.contentItem, "loginRestart");
        combo.activated(2);
        compare(t.win.overrideDraft.runAtLogin.restart, "always");
        verify(hint.visible);
        compare(hint.text, "note N25");
        t.inst.previewData = { mode: "detached", commandLine: "", notes: [], warnings: [] };
        t.win.recompute();
        verify(!hint.visible, "the restart is written to the startup file");
    }

    // The holder of a taken shortcut is named, and the state is asked for again on opening.
    function test_shortcutHolder() {
        const t = setup({ shortcut: "Meta+T", shortcutState: "conflict", shortcutConflict: "Launch x.sh (Super Launchbox)" },
                        { [itemKey]: { shortcut: "Meta+T" } }, { page: "shortcut" });
        compare(t.inst.callsOf("refreshShortcutStates").length, 1);
        const conflict = findChild(t.win.contentItem, "shortcutConflict");
        verify(conflict.visible);
        compare(conflict.text, "Launch x.sh (Super Launchbox) already uses this shortcut. Choose a different one.");
        t.inst.items.setProperty(0, "shortcutConflict", "");
        t.win.readContext();
        compare(conflict.text, "Another program already uses this shortcut. Choose a different one.");
        t.inst.items.setProperty(0, "shortcutState", "ok");
        t.win.readContext();
        verify(!conflict.visible);
    }

    // An item that starts at login and became an administrator item: it can still be turned off.
    function test_loginCanBeTurnedOffWhenBlocked() {
        const t = setup({}, { [itemKey]: { settings: { runAsRoot: true }, runAtLogin: { enabled: true, delaySec: 3, restart: "no", restartSec: 5 } } },
                        { page: "shortcut" });
        t.win.recompute();
        const box = findChild(t.win.contentItem, "loginEnabled");
        verify(box.checked);
        verify(box.enabled);
        verify(!findChild(t.win.contentItem, "loginDelay").enabled);
        box.toggle();
        box.toggled();
        compare(t.win.overrideDraft.runAtLogin.enabled, false);
        verify(!box.enabled, "and not on again");
    }

    // LoginManager's error code is shown as a sentence.
    function test_loginErrorText() {
        const t = setup({}, { [itemKey]: { runAtLogin: { enabled: true, delaySec: 0, restart: "no", restartSec: 5 } } });
        t.inst.login.states = { [itemKey]: { state: "error", error: "E18" } };
        t.win.page = "shortcut";
        compare(findChild(t.win.contentItem, "loginState").text, "Could not be set up: login error E18");
    }

    // The model has a shortcut state only for items with a shortcut: the hint also shows for an item
    // without one, nothing can be recorded, and a stored shortcut can be removed.
    function test_shortcutUnavailable() {
        const t = setup({}, {}, { page: "shortcut" });
        const field = findChild(t.win.contentItem, "shortcutField");
        const editor = field.parent;
        const hint = findChild(t.win.contentItem, "shortcutUnavailable");
        const remove = findChild(t.win.contentItem, "removeShortcut");
        editor.moduleBuilt = true;
        verify(field.enabled);
        verify(!hint.visible);
        verify(!remove.visible);
        editor.moduleBuilt = false;
        verify(!field.enabled);
        verify(hint.visible);
        verify(hint.text.indexOf("installed without its optional shortcuts part") !== -1);
        verify(!remove.visible, "nothing to remove");
        editor.moduleBuilt = true;
        editor.moduleBroken = true;
        verify(hint.visible);
        verify(!field.enabled);
        verify(/cannot be loaded/.test(hint.text), hint.text);
        // Switched on in the settings page but not saved yet: the module is not expected to be loaded.
        t.win.shortcutsApplied = false;
        tryVerify(() => !editor.moduleBroken);
        verify(field.enabled);
        t.win.shortcutsApplied = true;
        t.win.shortcutsEnabled = false;
        verify(!field.enabled);
        compare(hint.text, "Global shortcuts are turned off in the settings.");
        t.win.setOverrideDraftField("shortcut", "Meta+B");
        verify(remove.visible);
        remove.clicked();
        verify(t.win.overrideDraft.shortcut === undefined);
        verify(!remove.visible);
        // The widget's setting comes with the flow.
        const flow = createTemporaryObject(flowComponent, testCase);
        const u = setup({}, {}, { page: "shortcut", flow: flow });
        verify(!u.win.shortcutsEnabled);
    }

    Component {
        id: flowComponent
        QtObject {
            property var cfg: ({ shortcutsEnabled: false })
        }
    }

    function test_shortcutConflict() {
        const t = setup({}, {}, { page: "shortcut" });
        t.inst.shortcutEntries = [{ key: "/other", itemId: "o", name: "Other", sequence: "Meta+A", present: true }];
        const editor = findChild(t.win.contentItem, "shortcutField").parent;
        editor.setShortcut("Meta+A");
        verify(t.win.overrideDraft.shortcut === undefined);
        compare(findChild(t.win.contentItem, "shortcutError").text, "Already used by Other.");
        editor.setShortcut("Meta+B");
        compare(t.win.overrideDraft.shortcut, "Meta+B");
        editor.setShortcut("");
        verify(t.win.overrideDraft.shortcut === undefined);
    }

    // ---- the General page ----

    function test_generalFields() {
        const t = setup({ desktopActions: [] }, { [itemKey]: { settings: { nice: 4, runAsRoot: true, rootDisplay: true } } });
        const name = findChild(t.win.contentItem, "nameField");
        compare(name.placeholderText, "backup.sh");
        name.text = "Nightly backup";
        name.editingFinished();
        compare(t.win.overrideDraft.name, "Nightly backup");
        name.text = "";
        name.editingFinished();
        verify(t.win.overrideDraft.name === undefined, "an empty name removes the field");
        // New group: created at once and checked in the draft.
        const groupName = findChild(t.win.contentItem, "newGroupName");
        groupName.text = "Network";
        findChild(t.win.contentItem, "newGroup").clicked();
        compare(t.store.groups.length, 1);
        compare(t.win.overrideDraft.groups, [t.store.groups[0].id]);
        // Save as preset: the preset gets the settings without the root fields.
        compare(t.win.saveAsPreset("Mine", ""), "p0000002");
        const added = t.store.log.find(l => l.method === "addPreset");
        compare(added.value.settings, { nice: 4 });
        compare(t.win.overrideDraft.preset, "p0000002");
        compare(t.win.overrideDraft.settings, { runAsRoot: true, rootDisplay: true });
    }

    // "Save Settings as Preset": OK waits for a name, and a refusal is shown.
    function test_presetDialogNeedsAName() {
        const t = setup({}, { [itemKey]: { settings: { nice: 4 } } });
        t.win.show();
        const dialog = findChild(t.win, "presetDialog") || findChild(t.win.contentItem, "presetDialog");
        findChild(t.win.contentItem, "saveAsPreset").clicked();
        tryVerify(() => dialog.opened);
        const ok = dialog.standardButton(QQC2.Dialog.Ok);
        const name = findChild(dialog.contentItem, "presetNameField");
        verify(!ok.enabled);
        name.text = "  ";
        verify(!ok.enabled);
        name.text = "Mine";
        verify(ok.enabled);
        const store = t.store;
        store.refusePreset = "There can be at most 100 presets.";
        dialog.accept();
        const message = findChild(t.win.contentItem, "errorMessage");
        verify(message.visible);
        compare(message.text, "There can be at most 100 presets.");
        verify(t.win.overrideDraft.preset === undefined);
        store.refusePreset = "";
        tryVerify(() => !dialog.visible);
        dialog.open();
        name.text = "Mine";
        dialog.accept();
        verify(!message.visible);
        verify(t.win.overrideDraft.preset !== undefined);
    }

    function test_unknownKeyHasNoRow() {
        const t = setup({ key: "/home/u/bin/other.sh" }, {});
        verify(t.win.row === null, "ItemModel::get's {} for an unknown key is no row");
        verify(!t.win.isLink);
        compare(findChild(t.win.contentItem, "editorName").text, itemKey);
    }

    // ---- keyboard and focus ----

    function test_keyboard() {
        const t = setup({}, {});
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        const name = findChild(t.win.contentItem, "nameField");
        tryVerify(() => name.activeFocus, 5000, "the name field has the focus on open");
        keyClick("N");
        keyClick("e");
        keySequence("Ctrl+S");
        verify(t.win.visible, "Ctrl+S applies without closing");
        compare(t.store.log.map(l => [l.field, l.value]), [["name", "Ne"]]);
        verify(name.activeFocus, "the focus is back in the field");
        keyClick("w");
        keyClick(Qt.Key_Return);
        tryVerify(() => !t.win.visible);
        compare(t.store.log.map(l => [l.field, l.value]), [["name", "Ne"], ["name", "New"]]);
    }

    function openActive(overrides, props) {
        const t = setup({}, overrides, props);
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        return t;
    }

    /// Types into the text field of the settings form's row `name`.
    function typeInto(t, name, text) {
        const field = findChild(findChild(form(t.win), "field-" + name), "text");
        field.forceActiveFocus();
        tryVerify(() => field.activeFocus);
        for (const c of text) {
            keyClick(c);
        }
        return field;
    }

    // The old page is destroyed with its fields: what is being typed is stored first, however the
    // page is changed.
    function test_typedTextSurvivesAPageChange() {
        const t = openActive({}, { page: "resources" });
        const memory = () => J.get(t.win.overrideDraft, "settings.memoryMax");
        typeInto(t, "memoryMax", "5");
        mouseClick(findChild(t.win.contentItem, "page-behaviour"));
        compare(t.win.page, "behaviour");
        compare(memory(), "5");
        t.win.page = "resources";
        typeInto(t, "memoryMax", "1");
        keySequence("Ctrl+PgUp");
        verify(t.win.page !== "resources");
        compare(memory(), "51");
        t.win.page = "resources";
        typeInto(t, "memoryMax", "2");
        t.win.showPage("general");
        compare(memory(), "512");
        // The name is stored while typing.
        const name = findChild(t.win.contentItem, "nameField");
        name.forceActiveFocus();
        tryVerify(() => name.activeFocus);
        keyClick("N");
        verify(t.win.dirty);
        mouseClick(findChild(t.win.contentItem, "page-mode"));
        compare(t.win.overrideDraft.name, "N");
    }

    // The same for a new environment variable of which only the name was typed.
    function test_typedVariableNameSurvivesAPageChange() {
        gc(); // a slow machine otherwise collects garbage in steps while the page is created (Qt 6.11
              // then sometimes loses a method of a new object: "Property 'rebuild' … is not a function")
        const t = openActive({}, { page: "args" });
        const env = findChild(form(t.win), "envEditor");
        env.addVariable();
        tryVerify(() => findChild(env, "newRow") !== null && findChild(findChild(env, "newRow"), "nameField").activeFocus);
        keyClick("Q");
        mouseClick(findChild(t.win.contentItem, "page-general"));
        compare(t.win.overrideDraft.settings.env, { Q: "" });
    }

    // Hiding the advanced settings can leave out the page the text is typed on.
    function test_typedTextSurvivesHidingAdvancedSettings() {
        const t = openActive({}, { page: "resources" });
        typeInto(t, "memoryMax", "5");
        const sw = findChild(t.win.contentItem, "showAdvancedSwitch");
        sw.toggle();
        sw.toggled();
        verify(!t.win.showAdvanced);
        compare(J.get(t.win.overrideDraft, "settings.memoryMax"), "5");
        compare(t.win.page, "resources", "the item sets one of its fields now");
    }

    // Apply is enabled as soon as something was typed, and it applies that text.
    function test_applyWhileTyping() {
        let t = openActive({}, {});
        let apply = findChild(t.win.contentItem, "applyButton");
        const name = findChild(t.win.contentItem, "nameField");
        tryVerify(() => name.activeFocus);
        verify(!apply.enabled);
        keyClick("N");
        verify(apply.enabled);
        mouseClick(apply);
        compare(t.store.override(itemKey), { name: "N" });
        t.win.close();
        tryVerify(() => !t.win.visible);
        t = openActive({}, { page: "resources" });
        apply = findChild(t.win.contentItem, "applyButton");
        verify(!apply.enabled);
        const memory = typeInto(t, "memoryMax", "5");
        verify(!t.win.dirty);
        verify(apply.enabled);
        keyClick(Qt.Key_Backspace);
        verify(!apply.enabled, "typed and taken back");
        keyClick("7");
        mouseClick(apply);
        compare(t.store.override(itemKey), { settings: { memoryMax: "7" } });
        verify(!apply.enabled);
    }

    function test_keyboardPageSwitch() {
        const t = setup({}, {});
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        tryVerify(() => findChild(t.win.contentItem, "nameField").activeFocus);
        keySequence("Ctrl+PgDown");
        verify(t.win.page !== "general");
        // The focus moves into the new page (or the page list when the page has no field).
        tryVerify(() => {
            const f = t.win.activeFocusItem;
            for (let p = f; p; p = p.parent) {
                if (p === findChild(t.win.contentItem, "pageLoader") || p === findChild(t.win.contentItem, "editorPages")) {
                    return true;
                }
            }
            return false;
        });
        keyClick(Qt.Key_Escape);
        tryVerify(() => !t.win.visible);
        compare(t.store.log.length, 0);
    }

    function test_enterClosesReadOnly() {
        const t = setup({}, { [itemKey]: { name: "X" } }, { readOnly: true });
        t.win.show();
        t.win.requestActivate();
        tryVerify(() => t.win.active);
        tryVerify(() => t.win.activeFocusItem !== null && t.win.activeFocusItem !== t.win.contentItem);
        keyClick(Qt.Key_Return);
        tryVerify(() => !t.win.visible);
        compare(t.store.log.length, 0);
    }

    // ---- Reset All and read-only ----

    function test_resetAll() {
        const t = setup({}, { [itemKey]: { name: "X", settings: { nice: 1 } } });
        t.win.resetAll();
        const dialog = findChild(t.win.contentItem, "resetDialog") || findChild(t.win, "resetDialog");
        tryVerify(() => dialog.opened);
        dialog.accept();
        compare(t.store.log.filter(l => l.method === "setOverride").map(l => [l.key, l.value]), [[itemKey, {}]]);
        compare(t.win.overrideDraft, {});
    }

    // The question says what happens to the folder settings file, and Reset All does that.
    function test_resetAllFolderSettings_data() {
        return [
            { tag: "read and write", mode: "sync", ignore: false, cleared: true, text: "also those in the folder settings file" },
            { tag: "read", mode: "read", ignore: false, cleared: false, text: "are not removed" },
            { tag: "ignored", mode: "sync", ignore: true, cleared: false, text: "are not removed" }
        ];
    }

    function test_resetAllFolderSettings(data) {
        const t = setup({}, { [itemKey]: data.ignore ? { ignoreSidecar: true } : { pinned: true } });
        t.store.folders = [{ id: "f1", path: "/home/u/bin", sidecar: data.mode }];
        // as ItemStore: no entry for an item that ignores the file
        t.store.sidecarData = data.ignore ? {} : { name: "Shared", settings: { nice: 3, env: { A: "1" } } };
        t.win.load();
        t.win.resetAll();
        const dialog = findChild(t.win.contentItem, "resetDialog") || findChild(t.win, "resetDialog");
        tryVerify(() => dialog.opened);
        verify(findChild(dialog.contentItem, "resetText").text.indexOf(data.text) !== -1, findChild(dialog.contentItem, "resetText").text);
        t.store.log = [];
        dialog.accept();
        const removed = t.store.log.filter(l => l.method === "setOverrideField");
        compare(removed.map(l => l.field).sort(), data.cleared ? ["name", "settings.env", "settings.nice"] : []);
        verify(removed.every(l => l.value === undefined));
        compare(t.store.log[t.store.log.length - 1].method, "setOverride");
        compare(t.win.overrideDraft, {});
        verify(!findChild(t.win.contentItem, "outsideChangeMessage").visible);
        // this store keeps the entry, as for a file that cannot be written: that is said
        compare(findChild(t.win.contentItem, "errorMessage").visible, data.cleared);
    }

    function test_readOnly() {
        const t = setup({}, { [itemKey]: { name: "X" } }, { readOnly: true });
        verify(t.win.effectiveReadOnly);
        verify(findChild(t.win.contentItem, "readOnlyMessage").visible);
        verify(findChild(t.win.contentItem, "closeButton").visible);
        verify(!findChild(t.win.contentItem, "okButton").visible);
        verify(!findChild(t.win.contentItem, "applyButton").visible);
        verify(!findChild(t.win.contentItem, "nameField").enabled);
        t.win.page = "mode";
        verify(form(t.win).readOnly);
        verify(!t.win.apply());
        compare(t.store.log.length, 0);
        // The store's read-only state does the same.
        const u = setup({}, {});
        u.store.readOnly = true;
        verify(u.win.effectiveReadOnly);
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
        const t = setup({ name: H + "Name", scannedName: H + "scan", comment: H + "comment", path: "/x/" + H + ".sh",
                          canonicalPath: "/x/" + H + ".sh", desktopActions: [{ id: "a1", name: H + "Act" }] },
                        { [itemKey]: { comment: H + "c", groups: ["g1"], preset: "p1",
                                       settings: { env: { N: "v" + H }, args: [H + "arg"], workingDir: "/w/" + H } } });
        t.store.groups = [{ id: "g1", name: H + "Group", icon: "" }];
        t.store.presets = [{ id: "p1", name: H + "Preset", icon: "", settings: {} }];
        t.inst.previewData = { commandLine: "/x/" + H + " --a", notes: [], warnings: [] };
        t.win.load();
        t.win.show();
        let found = [];
        let hits = 0;
        for (const p of t.win.visiblePages) {
            t.win.page = p.id;
            const combos = ["presetCombo", "desktopActionCombo"].map(n => findChild(t.win.contentItem, n)).filter(c => c && c.visible);
            for (const c of combos) {
                c.popup.open();
                tryVerify(() => c.popup.opened);
            }
            found = found.concat(markupTexts(t.win, H).map(x => p.id + " " + x));
            hits += plainHits(t.win, H);
            for (const c of combos) {
                c.popup.close();
            }
        }
        compare(found, []);
        verify(hits > 0);
        // These parts show the text literally.
        t.win.page = "general";
        compare(findChild(findChild(t.win.contentItem, "group-g1"), "plainBoxLabel").text, H + "Group");
        const title = findChild(t.win, "rootDialogTitle") || findChild(t.win.contentItem, "rootDialogTitle");
        verify(title !== null);
        compare(title.textFormat, Text.PlainText);
        verify(title.text.indexOf(H + "Name") !== -1);
        compare(findChild(t.win.contentItem, "commentField").placeholderText, J.plainForAutoText(H + "scan").replace("scan", "comment"));
        // Messages that embed a path go through plainForAutoText.
        t.store.refuse = { comment: "Cannot write /x/" + H };
        t.win.setOverrideDraftField("comment", "changed");
        verify(!t.win.apply());
        compare(findChild(t.win.contentItem, "errorMessage").text, J.plainForAutoText("Cannot write /x/" + H));
    }

    // ---- root dialog: what it shows, its size and its place ----

    /// Texts of the visible text items (labels, headings, text areas) under `item`.
    function shownTexts(item) {
        const out = [];
        function walk(o) {
            if (!o || o.visible === false) {
                return;
            }
            if (typeof o.text === "string" && o.text !== "" && o.hasOwnProperty("textFormat")) {
                out.push(o.text);
            }
            const kids = o.children || [];
            for (let i = 0; i < kids.length; ++i) {
                walk(kids[i]);
            }
        }
        walk(item);
        return out;
    }

    function rootDialogOf(t) {
        return findChild(t.win, "rootDialog") || findChild(t.win.contentItem, "rootDialog");
    }

    /// Opens the root dialog with a report like the one of a user's own script run by kdesu.
    function openRootDialog(t, findings) {
        t.inst.previewData = { commandLine: itemKey, text: itemKey, root: true, method: "kdesu",
                               notes: [{ code: "N05", text: "Note five" }, "N05"],
                               warnings: [{ code: "N13", text: "Warning thirteen" }] };
        t.win.show();
        waitForRendering(t.win.contentItem);
        t.win.openRootConfirm();
        const dialog = rootDialogOf(t);
        tryVerify(() => dialog.opened);
        t.inst.safety.findingsData = findings;
        t.inst.safety.actionsData = [];
        t.inst.safety.reportReady(itemKey);
        waitForRendering(t.win.contentItem);
        return dialog;
    }

    /// The dialog lies inside the window, right of the page list when the page area has room, and
    /// its buttons have their own row below the (scrolling) body.
    function checkRootDialogGeometry(t, dialog, tag) {
        tryVerify(() => dialog.x >= 0 && dialog.x + dialog.width <= t.win.width + 0.5, 2000, tag + ": inside the window horizontally");
        verify(dialog.y >= 0 && dialog.y + dialog.height <= t.win.height + 0.5, tag + ": inside the window vertically");
        const pages = findChild(t.win.contentItem, "editorPages");
        const pagesRight = pages.mapToItem(null, pages.width, 0).x;
        if (t.win.width >= Kirigami.Units.gridUnit * 40) {
            verify(dialog.x >= pagesRight, tag + ": the page list stays visible (" + dialog.x + " < " + pagesRight + ")");
        }
        const body = dialog.contentItem;
        compare(body.objectName, "rootDialogBody");
        const bodyBottom = body.mapToItem(null, 0, body.height).y;
        const footerTop = dialog.footer.mapToItem(null, 0, 0).y;
        verify(footerTop >= bodyBottom - 0.5, tag + ": the buttons are below the body (" + footerTop + " < " + bodyBottom + ")");
        verify(body.clip, tag + ": the body clips what does not fit");
        const honesty = findChild(body, "rootHonesty");
        if (body.contentHeight <= body.height + 0.5) {
            verify(honesty.mapToItem(null, 0, honesty.height).y <= footerTop + 0.5, tag + ": the last paragraph ends above the buttons");
        } else {
            verify(dialog.height <= t.win.height, tag + ": a long body scrolls inside the window");
        }
    }

    function test_rootDialogContent() {
        const t = setup({ name: "Backup" }, {}, { page: "root" });
        const dialog = openRootDialog(t, [{ code: "S05", severity: "warning", args: [itemKey], text: itemKey + " belongs to you." }]);
        const texts = shownTexts(dialog.contentItem).concat(shownTexts(dialog.header));
        compare(texts.filter(x => x.indexOf("[object Object]") !== -1 || x.indexOf("Unknown note") !== -1), []);
        verify(texts.indexOf("Note five") !== -1, "a note given as {code, text}");
        verify(texts.indexOf("Warning thirteen") !== -1);
        // The path once (with its copy button); the finding names the file by its file name.
        compare(texts.filter(x => x.indexOf(itemKey) !== -1), [itemKey]);
        compare(findChild(dialog.contentItem, "rootPath").text, itemKey);
        verify(texts.indexOf("finding S05 backup.sh") !== -1, texts.join(" | "));
        verify(!findChild(dialog.contentItem, "rootPreview").visible, "the command line is the file: not shown twice");
        findChild(dialog.contentItem, "copyRootPath").clicked();
        compare(t.inst.callsOf("copyText").map(c => c.args[0]), [itemKey]);
        compare(findChild(dialog.contentItem, "rootMethod").text, "You will be asked for the password with kdesu every time it starts.");
        dialog.reject();
        tryVerify(() => !dialog.visible);
        // A command line that is more than the file is shown under it.
        t.inst.previewData = { commandLine: itemKey + " --full", notes: [], warnings: [] };
        t.win.openRootConfirm();
        tryVerify(() => dialog.opened);
        verify(findChild(dialog.contentItem, "rootPreview").visible);
        compare(findChild(findChild(dialog.contentItem, "rootPreview"), "commandText").text, itemKey + " --full");
        dialog.reject();
    }

    // A first-time reader understands the dialog: one sentence on what administrator means, and,
    // when the launch will offer "Make a Protected Copy…", what that is (details on request).
    function test_rootDialogExplainsProtectedCopy() {
        const t = setup({ name: "Backup" }, {}, { page: "root" });
        const dialog = openRootDialog(t, [{ code: "S05", severity: "warning", args: [itemKey], text: "It belongs to you." }]);
        verify(findChild(dialog.contentItem, "rootIntro").visible);
        const box = findChild(dialog.contentItem, "rootProtectedCopy");
        verify(!box.visible, "no adopt action, no explanation");
        verify(findChild(dialog.contentItem, "rootHonesty").text.indexOf("protected copy") !== -1, "U9 names the way out");
        t.inst.safety.actionsData = ["adopt"];
        t.inst.safety.reportReady(itemKey);
        verify(box.visible);
        verify(findChild(box, "rootProtectedCopySummary").text.indexOf(i18nd(K.domain, K.protectedCopy.summary)) !== -1);
        verify(!box.expanded);
        findChild(box, "rootProtectedCopyMore").clicked();
        verify(box.expanded);
        verify(findChild(dialog.contentItem, "rootHonesty").text.indexOf("protected copy") === -1, "not said twice");
        dialog.reject();
    }

    // Passwordless sudo asks nothing, so the method line says so, and no text shows the id
    function test_rootDialogPasswordlessSudo() {
        const t = setup({ name: "Backup" }, {}, { page: "root" });
        const dialog = openRootDialog(t, []);
        dialog.reject();
        tryVerify(() => !dialog.visible);
        t.inst.previewData = { commandLine: itemKey, text: itemKey, root: true, method: "sudo-nopasswd", notes: [], warnings: [] };
        t.win.openRootConfirm();
        tryVerify(() => dialog.opened);
        t.inst.safety.findingsData = [];
        t.inst.safety.actionsData = ["use-method:sudo-nopasswd"];
        t.inst.safety.reportReady(itemKey);
        waitForRendering(t.win.contentItem);
        compare(findChild(dialog.contentItem, "rootMethod").text, "sudo starts it without a password dialog. A program that is not approved yet asks for your password once first, unless \"Any program\" is chosen in the settings.");
        compare(findChild(dialog.contentItem, "useMethod-sudo-nopasswd").text, "Use Sudo Without a Password Instead");
        const texts = shownTexts(dialog.contentItem);
        compare(texts.filter(x => x.indexOf("sudo-nopasswd") !== -1), []);
        dialog.reject();
    }

    function test_rootDialogGeometry_data() {
        return [
            { tag: "default size", w: 0, h: 0, findings: 1 },
            { tag: "wide window", w: 1100, h: 800, findings: 1 },
            { tag: "smallest window, long report", w: -1, h: -1, findings: 12 }
        ];
    }

    function test_rootDialogGeometry(data) {
        const t = setup({ name: "Backup" }, {}, { page: "root" });
        if (data.w > 0) {
            t.win.width = data.w;
            t.win.height = data.h;
        } else if (data.w < 0) {
            t.win.width = t.win.minimumWidth;
            t.win.height = t.win.minimumHeight;
        }
        const findings = [];
        for (let i = 0; i < data.findings; ++i) {
            findings.push({ code: "S05", severity: "warning", args: [itemKey], text: "" });
        }
        const dialog = openRootDialog(t, findings);
        checkRootDialogGeometry(t, dialog, data.tag);
        // The report arriving while the dialog is open (a slower check) keeps the layout.
        t.inst.safety.findingsData = findings.concat([{ code: "S13", severity: "info", args: [], text: "Another line of text that is long enough to wrap in the dialog at every window size we test here." }]);
        t.inst.safety.reportReady(itemKey);
        waitForRendering(t.win.contentItem);
        checkRootDialogGeometry(t, dialog, data.tag + " after a second report");
        dialog.reject();
    }

    // The Administrator page is a wide form like the other pages: its label sits left of the
    // switch at the window's default size.
    // The sections of one form are twins, so a wide row on a hidden page (environment rows,
    // "Automatic (<long path>)") must not make every run-settings page put its labels above the
    // fields.
    function test_runPagesLabelsBesideFields() {
        const t = setup({}, { [itemKey]: { name: "Backup", settings: {
            runMode: "terminal", args: ["--full", "--target", "nas 01"],
            env: { RSYNC_RSH: "ssh -p 2222 -o StrictHostKeyChecking=accept-new backup@nas.example.org", TOKEN: "abc" },
            workingDir: "/home/user/Projects/infrastructure/maintenance-scripts/nightly/with/a/long/path" } } }, { page: "mode" });
        t.win.show();
        waitForRendering(t.win.contentItem);
        const sections = ["section-mode", "section-terminal"].map(name => findChild(form(t.win), name));
        tryVerify(() => sections.every(sec => sec && sec.wideMode), 2000, "wide at " + t.win.width + " px");
        // Room for a label column and a 20-grid-unit field, not for a whole path.
        t.win.width = t.win.width - sections[0].width + Kirigami.Units.gridUnit * 34;
        waitForRendering(t.win.contentItem);
        wait(50);
        for (const sec of sections) {
            verify(sec.wideMode, sec.objectName + " wide at " + sec.width + " px");
        }
    }

    // The page list shows whole page names when there is room, and scrolls with a visible bar
    // at the smallest size instead of hiding the last page.
    function test_pageListFitsAndScrolls() {
        const t = setup({}, {}, { page: "general" });
        t.win.width = Kirigami.Units.gridUnit * 50;
        t.win.show();
        waitForRendering(t.win.contentItem);
        const pages = findChild(t.win.contentItem, "editorPages");
        const args = findChild(pages, "page-args");
        verify(args);
        verify(args.implicitWidth <= args.width + 0.5, "\"" + args.text + "\" fits: " + args.implicitWidth + " <= " + args.width);
        t.win.width = t.win.minimumWidth;
        t.win.height = t.win.minimumHeight;
        waitForRendering(t.win.contentItem);
        if (pages.contentHeight > pages.height + 1) {
            tryVerify(() => findChild(pages, "editorPagesScrollBar").visible);
            tryVerify(() => pages.itemAtIndex(0).width <= pages.width - findChild(pages, "editorPagesScrollBar").width + 0.5);
        }
    }

    function test_rootPageLabelBesideSwitch() {
        const t = setup({}, {}, { page: "root" });
        t.win.show();
        waitForRendering(t.win.contentItem);
        const section = findChild(form(t.win), "section-root");
        tryVerify(() => section.wideMode, 2000, "wide form at " + t.win.width + " px");
        const sw = findChild(form(t.win), "field-runAsRoot").loadedControl;
        const right = labelRight(t.win.contentItem, "Administrator:");
        verify(right > 0 && right <= sw.mapToItem(null, 0, 0).x + 0.5, "label left of the switch");
    }
}
