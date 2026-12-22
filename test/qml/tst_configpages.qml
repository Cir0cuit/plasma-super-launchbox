// SPDX-License-Identifier: GPL-2.0-or-later
//
// The seven configuration pages: every page is created and declares exactly its cfg_ keys (never
// itemOverrides, groups, chains, manualOrder, extraFiles, schemaVersion, instanceToken or debug);
// cfg_ round trips through cfgjson.js give equal strings when nothing changed; folders add / edit /
// move / remove with the sidecar question and the S09 / S35 / S36 status; file kinds and extensions
// stay sparse; presets add / duplicate / remove and follow outside changes; appearance keeps the
// autoTabs spelling and follows viewMode / sortMode; ConfigSecurity lists approvals and folder
// findings, its buttons call the instance, and the text on the limits of the protection is shown;
// ConfigIntegration's buttons call the instance.
//
// The pages get FakeInstance, a stand-in for RunOptions and a fake configuration object
// with a valueChanged(key, value) signal; lookupInstance is off so ModuleInfo is not asked.

import QtQuick
import QtTest

import "fakes"
import "../../package/contents/ui/config" as Config
import "../../package/contents/ui/cfgjson.js" as J
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "ConfigPages"
    when: windowShown
    visible: true
    width: 1000
    height: 1400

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
            ["elevationMethod", "string", "pkexec", "pkexec sudo kdesu run0 sudo-nopasswd", "GPIA"],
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

    QtObject {
        id: fakeConfig
        property string runDefaults: "{\"nice\":4}"
        property string instanceToken: "abc12345"
        property bool allowPasswordlessSudo: false
        signal valueChanged(string key, var value)
    }

    // SudoersSetup stand-in for the Security page (tst_securitysudo tests that part)
    QtObject {
        id: fakeSudoers
        property bool toolInstalled: true
        property bool busy: false
        property string busyRequest: ""
        property var helperRule: ({ setUp: false })
        property var accountRule: ({ setUp: false })
        property bool likelySudoUser: false
        property string helperMode: "approved"
        property var approvals: []
        property var stopRule: ({ installed: false, known: true, file: "", installedMs: 0 })
        property bool stopRuleApplies: true
        property var outsideRules: []
        property string outsideState: ""
        readonly property string backupDir: "/var/lib/superlaunchbox/removed-sudoers"
        property var calls: []
        signal changed()
        signal finished(string kind, string action, bool ok, string code, string text)
        function refresh() {
            calls.push("refresh");
        }
        function findOutsideRules(asked) {
            calls.push("findOutsideRules");
            return false;
        }
        function approvalsFor(key) {
            return [];
        }
        function setStopRule(on) {
            calls.push("setStopRule");
            return false;
        }
    }

    // FakeInstance with return values the pages read (methods are overridden in this derived object).
    Component {
        id: instanceComponent
        FakeInstance {
            id: fi
            property var approvalsData: []
            property var acksData: []
            property var keysData: []
            property var sidecarsData: []
            function rootApprovals() {
                fi.record("rootApprovals", []);
                return approvalsData;
            }
        }
    }

    // A FakeInstance whose ConfigSecurity lists return entries.
    Component {
        id: extendedInstanceComponent
        FakeInstance {
            id: fx
            property var approvalsData: []
            function rootApprovals() {
                fx.record("rootApprovals", []);
                return approvalsData;
            }
            function acknowledgements() {
                fx.record("acknowledgements", []);
                return [{ key: "/bin/a", name: "A", code: "S03", text: "warned", ackMs: 1700000000000 }];
            }
            function signerKeys() {
                fx.record("signerKeys", []);
                return [{ key: "/apps/x.AppImage", name: "X", fingerprint: "ABCD", firstSeenMs: 1700000000000, lastSeenMs: 1700000000000 }];
            }
            function forgetSignerKey(key) {
                fx.record("forgetSignerKey", [key]);
            }
            function trustedSidecars() {
                fx.record("trustedSidecars", []);
                return [{ folderId: "f1", path: "/shared/.launchbox.json", ownerName: "alice" }];
            }
            function untrustSidecar(path) {
                fx.record("untrustSidecar", [path]);
            }
            function unadoptItem(key) {
                fx.record("unadoptItem", [key]);
            }
        }
    }

    Component {
        id: foldersComponent
        Config.ConfigFolders {
            lookupInstance: false
            options: fakeOptions
            configuration: fakeConfig
        }
    }
    Component {
        id: fileTypesComponent
        Config.ConfigFileTypes {
            lookupInstance: false
            options: fakeOptions
            configuration: fakeConfig
        }
    }
    Component {
        id: runningComponent
        Config.ConfigRunning {
            // Everything shown, nothing remembered (the tests of the switch set it themselves)
            rememberAdvanced: false
            showAdvanced: true
            lookupInstance: false
            options: fakeOptions
            configuration: fakeConfig
        }
    }
    Component {
        id: presetsComponent
        Config.ConfigPresets {
            lookupInstance: false
            options: fakeOptions
            configuration: fakeConfig
        }
    }
    Component {
        id: appearanceComponent
        Config.ConfigAppearance {
            configuration: fakeConfig
        }
    }
    Component {
        id: securityComponent
        Config.ConfigSecurity {
            lookupInstance: false
            options: fakeOptions
            configuration: fakeConfig
            // never the real SudoersSetup: it could start pkexec from a test
            sudoers: fakeSudoers
        }
    }
    Component {
        id: integrationComponent
        Config.ConfigIntegration {
            // Everything shown, nothing remembered (the tests of the switch set it themselves)
            rememberAdvanced: false
            showAdvanced: true
            lookupInstance: false
            options: fakeOptions
            configuration: fakeConfig
        }
    }

    readonly property var pageKeys: ({
        ConfigFolders: ["folders", "dropAction", "dropFolderId"],
        ConfigFileTypes: ["fileKinds"],
        ConfigRunning: ["runDefaults", "batchMode", "batchStopOnFailure", "logKeepRuns", "logRunCapMiB", "logTotalCapMiB", "finishedRunsKept"],
        ConfigPresets: ["presets"],
        ConfigAppearance: ["viewMode", "iconSize", "labelLines", "sortMode", "pinnedFirst", "showTabs", "autoTabs", "showAllTab",
                           "showFilterBar", "showHiddenItems", "showRunningBadge", "activation", "panelIcon", "panelBadge", "closePopupOnLaunch"],
        ConfigSecurity: ["showSafetyBadges", "appImageSignatureCheck", "allowPasswordlessSudo"],
        ConfigIntegration: ["krunnerEnabled", "shortcutsEnabled", "historyEnabled", "historyStoreArgs", "historyMaxRecords", "rememberPromptedArgs"]
    })
    readonly property var forbiddenKeys: ["itemOverrides", "groups", "chains", "manualOrder", "extraFiles", "schemaVersion", "instanceToken", "debug"]

    function init() {
        if (K.kindLabel("elf") !== "") {
            failOnWarning(/.?/);
        } else {
            failOnWarning(/^(?![\s\S]*needs at least two parameters)[\s\S]+/);
        }
        fakeOptions.idCounter = 0;
        fakeOptions.calls = [];
        fakeConfig.runDefaults = "{\"nice\":4}";
        fakeConfig.allowPasswordlessSudo = false;
    }

    function makeInstance(component) {
        const inst = createTemporaryObject(component || instanceComponent, testCase);
        verify(inst !== null);
        return inst;
    }

    function makePage(component, props) {
        const page = createTemporaryObject(component, testCase, Object.assign({ width: 900, height: 1300 }, props || {}));
        verify(page !== null);
        return page;
    }

    function callsOf(inst, method) {
        return inst.calls.filter(c => c.method === method);
    }

    // ---- every page: declared cfg_ keys ----

    function test_declaredKeys_data() {
        return [
            { tag: "ConfigFolders", component: foldersComponent },
            { tag: "ConfigFileTypes", component: fileTypesComponent },
            { tag: "ConfigRunning", component: runningComponent },
            { tag: "ConfigPresets", component: presetsComponent },
            { tag: "ConfigAppearance", component: appearanceComponent },
            { tag: "ConfigSecurity", component: securityComponent },
            { tag: "ConfigIntegration", component: integrationComponent }
        ];
    }

    function test_declaredKeys(data) {
        const page = makePage(data.component, {});
        const declared = slbTestMeta.declaredMembers(page).properties.filter(p => p.startsWith("cfg_"));
        const keys = declared.filter(p => !p.endsWith("Default")).map(p => p.slice(4)).sort();
        compare(keys, pageKeys[data.tag].slice().sort());
        for (const k of keys) {
            verify(declared.indexOf("cfg_" + k + "Default") !== -1, "cfg_" + k + "Default");
        }
        for (const f of forbiddenKeys) {
            verify(declared.indexOf("cfg_" + f) === -1, data.tag + " declares cfg_" + f);
        }
        // Without an instance the page says that the widget is still starting.
        const note = findChild(page, "noInstance");
        if (note !== null) {
            verify(note.visible);
        }
    }

    // ---- every page: no Repeater reachable from a form row through Layouts only ----
    // Kirigami.FormLayout reads Layout.minimumWidth & co of its rows. For a row that is a Layout,
    // Qt answers from its grid engine and, through each child that is a Layout, from that child's
    // engine too; an engine still holds the delegates a Repeater removed until the next polish, and
    // once they are deleted that read crashes plasmashell. Such rows are Controls.FormColumn, or
    // the Repeater sits in a non-Layout item (controls/FormColumn.qml).

    function formLayoutsBelow(item, out) {
        const list = out || [];
        if (!item) {
            return list;
        }
        if (typeof item.wideMode === "boolean" && item.twinFormLayouts !== undefined) {
            list.push(item);
        }
        for (const c of (item.children || [])) {
            formLayoutsBelow(c, list);
        }
        return list;
    }

    function isGridLayout(item) {
        return item !== null && item.uniformCellSizes !== undefined; // RowLayout, ColumnLayout, GridLayout
    }

    /// Repeaters whose parent is reached from `item` through Layouts only: "row > layout > …".
    function exposedRepeaters(item, path, out) {
        const list = out || [];
        if (!isGridLayout(item)) {
            return list;
        }
        for (const c of item.children) {
            const here = path + " > " + (c.objectName || String(c).replace(/\(.*$/, ""));
            if (c instanceof Repeater) {
                list.push(here);
            } else if (isGridLayout(c)) {
                exposedRepeaters(c, here, list);
            }
        }
        return list;
    }

    function test_formRowsKeepTheirItems(data) {
        const inst = makeInstance();
        // the structure is checked, not the rows' contents: a Repeater is a child with any model
        const page = makePage(data.component, data.tag === "ConfigAppearance" ? {} : { instance: inst });
        const forms = formLayoutsBelow(page);
        verify(forms.length > 0 || data.tag === "ConfigPresets", data.tag + ": no FormLayout found"); // Presets: a list
        let rows = 0;
        let exposed = [];
        for (const form of forms) {
            // children[0] and [1] are the FormLayout's own grid and helper item
            for (let i = 2; i < form.children.length; ++i) {
                const row = form.children[i];
                ++rows;
                exposed = exposed.concat(exposedRepeaters(row, data.tag + ": " + (row.objectName || ("row " + i))));
            }
        }
        verify(rows > 0 || forms.length === 0, data.tag + ": no form rows found");
        compare(exposed, []);
    }

    function test_formRowsKeepTheirItems_data() {
        return test_declaredKeys_data();
    }

    // ---- ConfigFolders ----

    function folderList() {
        return [
            { id: "f1", path: "/home/u/bin", enabled: true, depth: 1, include: ["*.sh"], exclude: [], showHidden: false,
              followSymlinks: true, label: "Tools", sidecar: "read" },
            { id: "f2", path: "/opt/apps", enabled: true, depth: 0, include: [], exclude: [], showHidden: false,
              followSymlinks: true, label: "", sidecar: "off", kinds: ["appimage"] }
        ];
    }

    function test_foldersRoundTripAndEdits() {
        const original = J.stringify(folderList());
        const page = makePage(foldersComponent, { cfg_folders: original, cfg_dropAction: "ask", cfg_dropFolderId: "" });
        compare(page.folders.length, 2);
        // Setting a value to what it already is writes an equal string.
        page.setEnabled(0, true);
        compare(page.cfg_folders, original);
        // Enabled switch, move, summary.
        page.setEnabled(1, false);
        compare(J.parse(page.cfg_folders, [])[1].enabled, false);
        page.moveFolder(1, 0);
        compare(J.parse(page.cfg_folders, []).map(f => f.id), ["f2", "f1"]);
        verify(page.summary(page.folders[0]).indexOf("Depth 0") === 0);
        // Add: the sheet opens with a new id, OK appends.
        page.startAdd("/srv/scripts");
        const sheet = findChild(page, "folderSheet");
        verify(sheet !== null);
        tryVerify(() => sheet.opened);
        compare(sheet.draft.id, "00000001");
        compare(sheet.draft.sidecar, "off");
        sheet.setField("depth", 2);
        verify(sheet.commit());
        sheet.close();
        const after = J.parse(page.cfg_folders, []);
        compare(after.length, 3);
        compare(after[2], { id: "00000001", path: "/srv/scripts", enabled: true, depth: 2, include: [], exclude: [], showHidden: false,
                            followSymlinks: true, label: "", sidecar: "off" });
        // Edit replaces in place.
        page.editFolder(2);
        tryVerify(() => sheet.opened);
        sheet.setField("label", "Scripts");
        sheet.commit();
        sheet.close();
        compare(J.parse(page.cfg_folders, [])[2].label, "Scripts");
        // An invalid path cannot be saved.
        sheet.openWith({ id: "x", path: "relative/dir" }, true, false);
        verify(!sheet.commit());
        sheet.close();
        // Remove asks first.
        page.removeFolder(2);
        const removeDialog = findChild(page, "removeDialog");
        tryVerify(() => removeDialog.opened);
        removeDialog.accept();
        compare(J.parse(page.cfg_folders, []).length, 2);
        // The drop folder choice lists the folders.
        page.cfg_dropAction = "copy";
        const dropFolder = findChild(page, "dropFolder");
        verify(dropFolder.enabled);
        dropFolder.activated(1);
        compare(page.cfg_dropFolderId, "f1");
    }

    function test_foldersLimit() {
        const many = [];
        for (let i = 0; i < 64; ++i) {
            many.push({ id: ("0000000" + i.toString(16)).slice(-8), path: "/d/" + i });
        }
        const page = makePage(foldersComponent, { cfg_folders: J.stringify(many) });
        verify(!findChild(page, "addFolder").enabled);
        page.startAdd("/x");
        verify(!findChild(page, "folderSheet").opened);
    }

    function test_foldersSidecarQuestion() {
        const inst = makeInstance();
        inst.store.folders = folderList();
        const page = makePage(foldersComponent, { cfg_folders: J.stringify(folderList()), instance: inst });
        // Removing a saved read folder asks first; Keep imports right before the change.
        page.removeFolder(0);
        const keep = findChild(page, "keepDialog");
        tryVerify(() => keep.opened);
        keep.reply(true);
        const removeDialog = findChild(page, "removeDialog");
        tryVerify(() => removeDialog.opened);
        compare(callsOf(inst, "store.importSidecar").length, 0, "nothing happens before the confirmation");
        removeDialog.accept();
        compare(callsOf(inst, "store.importSidecar").map(c => c.args), [["f1", false]]);
        compare(J.parse(page.cfg_folders, []).map(f => f.id), ["f2"]);

        // Switching a saved folder from read to off asks too; Do Not Keep only changes it.
        page.cfg_folders = J.stringify(folderList());
        inst.resetCalls();
        page.saveFolder(J.set(folderList()[0], "sidecar", "off"));
        tryVerify(() => keep.opened);
        keep.reply(false);
        compare(callsOf(inst, "store.importSidecar").length, 0);
        compare(J.parse(page.cfg_folders, [])[0].sidecar, "off");
        // An unsaved folder is not asked about.
        page.cfg_folders = J.stringify(folderList().concat([{ id: "new1", path: "/n", sidecar: "sync" }]));
        page.removeFolder(2);
        tryVerify(() => removeDialog.opened);
        verify(!keep.opened);
        removeDialog.reject();
    }

    function test_foldersProblems() {
        const inst = makeInstance();
        inst.store.folders = folderList();
        // The same folder written differently is still a duplicate (cleaned paths are compared).
        const list = folderList().concat([{ id: "f3", path: "/home/u/./tmp/..//bin/", label: "again" }]);
        const page = makePage(foldersComponent, { cfg_folders: J.stringify(list), instance: inst });
        // checkFolder is called for every folder once the instance is known.
        compare(callsOf(inst, "safety.checkFolder").map(c => c.args[0]), ["f1", "f2", "f3"]);
        inst.folderProblems = [{ folderId: "f1", label: "Tools", code: "missing", message: "The folder does not exist." }];
        inst.store.sidecarStatus = { f1: { state: "untrusted", message: "Owned by someone else." } };
        inst.safety.folderChecked("f2", [{ code: "S09", severity: "warning", args: ["/opt/apps"], text: "Others can write to /opt/apps." },
                                         { code: "S35", severity: "warning", args: [], text: "S35 text" },
                                         { code: "S36", severity: "warning", args: [], text: "S36 text" }]);
        const p0 = page.problemsOf(0).map(p => p.text);
        verify(p0.indexOf("The folder does not exist.") !== -1);
        verify(p0.indexOf("Owned by someone else.") !== -1);
        compare(page.problemsOf(1).map(p => p.text), ["Others can write to /opt/apps.", "S35 text", "S36 text"]);
        compare(page.problemsOf(2).map(p => p.text), ["This folder is already in the list; files listed there are not added twice."]);
        // The rows show them.
        const list0 = findChild(page, "folderList");
        list0.forceLayout();
        const row1 = findChild(page, "folder-1");
        verify(row1 !== null);
        compare(row1.problems.length, 3);
    }

    // An earlier entry that is switched off lists nothing: the later one is no duplicate then.
    function test_duplicateOfADisabledFolder() {
        const list = [{ id: "f1", path: "/srv/tools", enabled: false }, { id: "f2", path: "/srv/tools/", enabled: true, depth: 3 }];
        const page = makePage(foldersComponent, { cfg_folders: J.stringify(list) });
        compare(page.problemsOf(1), []);
        page.setEnabled(0, true);
        compare(page.problemsOf(1).length, 1);
    }

    // The sheet is one object used for every folder: its path field shows the folder it was opened
    // with, also after an edit, a refused text or Cancel for another folder.
    function test_folderSheetPathFollowsTheFolder() {
        const list = [{ id: "f1", path: "/srv/a" }, { id: "f2", path: "/srv/b" }];
        const page = makePage(foldersComponent, { cfg_folders: J.stringify(list) });
        const sheet = findChild(page, "folderSheet");
        const path = findChild(sheet, "folderPath");
        const field = findChild(path, "pathText");
        page.editFolder(0);
        tryVerify(() => sheet.opened);
        compare(field.text, "/srv/a");
        field.text = "/srv/changed/";
        field.editingFinished();
        compare(sheet.draft.path, "/srv/changed");
        compare(field.text, "/srv/changed", "the normalised path");
        sheet.reject();
        tryVerify(() => !sheet.opened);
        page.editFolder(1);
        tryVerify(() => sheet.opened);
        compare(field.text, "/srv/b");
        field.editingFinished();
        compare(sheet.draft.path, "/srv/b");
        // a refused text and its error do not stay for the next time, not even for the same folder
        field.text = "relative";
        field.editingFinished();
        verify(path.errorText !== "");
        sheet.reject();
        tryVerify(() => !sheet.opened);
        page.editFolder(1);
        tryVerify(() => sheet.opened);
        compare(field.text, "/srv/b");
        compare(path.errorText, "");
        sheet.reject();
    }

    // Off, the scanner skips linked files too, so the option does not speak of folders only.
    function test_followSymlinksLabel() {
        const page = makePage(foldersComponent, { cfg_folders: "" });
        compare(findChild(findChild(page, "folderSheet"), "followSymlinks").text, "Follow symbolic links");
    }

    function test_foldersExtraFiles() {
        const inst = makeInstance();
        inst.store.extraFiles = ["/home/u/a.sh", "/tmp/b.AppImage"];
        const page = makePage(foldersComponent, { cfg_folders: "", instance: inst });
        const list = findChild(page, "folderList");
        list.forceLayout();
        const remove = findChild(page, "removeExtraFile");
        verify(remove !== null);
        mouseClick(remove);
        compare(callsOf(inst, "store.removeExtraFile").map(c => c.args[0]), ["/home/u/a.sh"]);
        compare(page.cfg_folders, "", "added files are not a cfg_ entry");
    }

    function test_folderSheetFields() {
        const page = makePage(foldersComponent, { cfg_folders: "" });
        const sheet = findChild(page, "folderSheet");
        sheet.openWith({ id: "a", path: "/x", enabled: true, depth: 0, include: [], exclude: [], sidecar: "off" }, false, false);
        tryVerify(() => sheet.opened);
        // Own kinds: an empty list warns.
        const own = findChild(sheet, "ownKinds");
        own.checked = true;
        own.toggled();
        compare(sheet.draft.kinds, sheet.kindToggles);
        sheet.setField("kinds", []);
        verify(findChild(sheet, "noKindsWarning").visible);
        // Patterns refuse empty entries.
        const include = findChild(sheet, "includeList");
        verify(include.validate("") !== "");
        compare(include.validate("*.py"), "");
        // Sidecar actions only for saved folders with a store.
        verify(!findChild(sheet, "importSidecar").visible);
        sheet.close();
    }

    // A draft change that empties both pattern lists in one frame must not destroy rows the form
    // layout is still measuring (SIGSEGV in QQuickGridLayoutItem::sizePolicy).
    function test_folderSheetEmptiesBothLists() {
        const both = [{ id: "f1", path: "/home/u/bin", enabled: true, depth: 1, include: ["*.sh", "*.py"], exclude: ["test_*"],
                        showHidden: false, followSymlinks: true, label: "Tools", sidecar: "read" }];
        const page = makePage(foldersComponent, { cfg_folders: J.stringify(both) });
        const sheet = findChild(page, "folderSheet");
        page.editFolder(0);
        tryVerify(() => sheet.opened);
        waitForRendering(sheet.contentItem);
        sheet.close();
        tryVerify(() => !sheet.opened);
        page.startAdd("/srv/new");
        tryVerify(() => sheet.opened);
        waitForRendering(sheet.contentItem);
        compare(findChild(sheet, "includeList").count, 0);
        compare(findChild(sheet, "excludeList").count, 0);
        // And back: both lists fill in one frame.
        sheet.close();
        page.editFolder(0);
        tryVerify(() => sheet.opened);
        waitForRendering(sheet.contentItem);
        compare(findChild(sheet, "includeList").count, 2);
        compare(findChild(sheet, "excludeList").count, 1);
        sheet.close();
    }

    // ---- ConfigFileTypes ----

    function test_fileKindsSparse() {
        const page = makePage(fileTypesComponent, { cfg_fileKinds: "" });
        const exe = findChild(page, "kind-exe");
        verify(exe.checked);
        exe.checked = false;
        exe.toggled();
        compare(page.cfg_fileKinds, "{\"kinds\":{\"exe\":false}}");
        exe.checked = true;
        exe.toggled();
        compare(page.cfg_fileKinds, "{}");
        // Options equal to the default are not stored.
        page.setOption("showSharedLibs", true);
        compare(J.parse(page.cfg_fileKinds, {}), { showSharedLibs: true });
        page.setOption("showSharedLibs", false);
        compare(J.parse(page.cfg_fileKinds, {}), {});
        page.setOption("shNoShebang", "sh");
        compare(J.parse(page.cfg_fileKinds, {}), { shNoShebang: "sh" });
    }

    function test_extensionTable() {
        const page = makePage(fileTypesComponent, { cfg_fileKinds: J.stringify({ extensions: { xsh: { enabled: true, kind: "script", runner: "interpreter", program: "xonsh" } } }) });
        compare(page.rows.map(r => r.ext), ["exe", "jar", "pm", "py", "sh", "xsh"]);
        const table = findChild(page, "extensionTable");
        verify(table !== null);
        verify(findChild(table, "ext-xsh") !== null);
        // What the switches do not cover is said above the table: files recognised by their content.
        const hint = findChild(page, "extensionsHint");
        verify(hint !== null && hint.visible);
        verify(hint.text.indexOf("#!") >= 0, hint.text);
        compare(hint.wrapMode, Text.Wrap);
        // A built-in row edited: only the changed field is stored, marked "changed", Reset removes it.
        const py = page.rows.find(r => r.ext === "py");
        page.saveExtension("py", J.set(py.merged, "program", "/usr/bin/python3.13"), py.builtin);
        compare(J.parse(page.cfg_fileKinds, {}).extensions.py, { program: "/usr/bin/python3.13" });
        const pyRow = page.rows.find(r => r.ext === "py");
        verify(pyRow.changed);
        verify(findChild(findChild(page, "ext-py"), "changedMark").visible);
        page.resetExtension("py");
        compare(J.parse(page.cfg_fileKinds, {}).extensions.py, undefined);
        // Disabling a built-in row stores enabled:false only.
        page.setExtensionEnabled(page.rows.find(r => r.ext === "sh"), false);
        compare(J.parse(page.cfg_fileKinds, {}).extensions.sh, { enabled: false });
        // The user row has Remove, not Reset.
        verify(findChild(findChild(page, "ext-xsh"), "removeExt").visible);
        verify(!findChild(findChild(page, "ext-xsh"), "resetExt").visible);
        // The columns line up whatever a row's marks are, and narrow pages keep the switch and
        // the buttons on the page.
        page.saveExtension("py", J.set(py.merged, "program", "/usr/bin/python3.13"), py.builtin);
        waitForRendering(table);
        const switchX = ext => { const sw = findChild(findChild(page, "ext-" + ext), "extEnabled"); return sw.mapToItem(table, 0, 0).x; };
        tryCompare(findChild(findChild(page, "ext-py"), "changedMark"), "visible", true);
        compare(switchX("py"), switchX("sh"));
        compare(switchX("xsh"), switchX("sh"));
        compare(findChild(findChild(page, "ext-exe"), "extProgram").text, "Automatic");
        page.width = 420;
        tryVerify(() => !findChild(findChild(page, "ext-sh"), "extRunner").visible);
        const edit = findChild(findChild(page, "ext-sh"), "editExt");
        tryVerify(() => edit.mapToItem(table, edit.width, 0).x <= table.width + 0.5);
    }

    function test_extensionSheet() {
        const page = makePage(fileTypesComponent, { cfg_fileKinds: "" });
        page.addExtension();
        const sheet = findChild(page, "extensionSheet");
        tryVerify(() => sheet.opened);
        verify(!sheet.valid);
        sheet.ext = "py";
        compare(sheet.extError !== "", true, "an existing extension is refused");
        sheet.ext = "Bad.Ext";
        verify(sheet.extError !== "");
        // launchers and Flatpak files never reach the table: a row for them would have no effect
        for (const fixed of ["desktop", "flatpakref", "flatpak"]) {
            sheet.ext = fixed;
            verify(sheet.extError.indexOf("." + fixed) >= 0, fixed);
            verify(!sheet.valid);
        }
        sheet.ext = "xsh";
        compare(sheet.extError, "");
        verify(sheet.programMissing, "a user interpreter row needs a program");
        sheet.setField("program", "xonsh");
        verify(sheet.valid);
        verify(sheet.commit());
        sheet.close();
        compare(J.parse(page.cfg_fileKinds, {}).extensions.xsh,
                { enabled: true, kind: "script", runner: "interpreter", program: "xonsh", args: [], mode: "" });
    }

    // A command of the user's own needs its text; Windows and Java programs have no program or arguments.
    function test_extensionSheetFields() {
        const page = makePage(fileTypesComponent, { cfg_fileKinds: "" });
        const sheet = findChild(page, "extensionSheet");
        const shown = name => findChild(sheet.contentItem, name).visible;
        page.editExtension(page.rows.find(r => r.ext === "exe"));
        tryVerify(() => sheet.opened);
        verify(!shown("programField") && !shown("argsList"));
        sheet.setField("runner", "custom");
        verify(shown("programField") && !shown("argsList"));
        verify(!sheet.valid, "a custom command must not be empty");
        verify(shown("programError"));
        compare(findChild(sheet.contentItem, "programError").text, "Enter the command that starts these files.");
        sheet.setField("program", "bottles {file}");
        verify(sheet.valid);
        verify(sheet.commit());
        compare(J.parse(page.cfg_fileKinds, {}).extensions.exe, { runner: "custom", program: "bottles {file}" });
        // back to Wine: the command goes
        sheet.close();
        page.editExtension(page.rows.find(r => r.ext === "exe"));
        sheet.setField("runner", "wine");
        verify(sheet.commit());
        compare(J.parse(page.cfg_fileKinds, {}).extensions.exe, { runner: "wine" });
        sheet.close();
        page.editExtension(page.rows.find(r => r.ext === "py"));
        verify(shown("programField") && shown("argsList"));
        sheet.close();
    }

    // The .sh row shows and changes the shell of "Run .sh files that name no shell with:".
    function test_shRowIsTheOption() {
        const page = makePage(fileTypesComponent, { cfg_fileKinds: "" });
        const sheet = findChild(page, "extensionSheet");
        const shRow = () => page.rows.find(r => r.ext === "sh");
        const program = () => findChild(findChild(page, "ext-sh"), "extProgram").text;
        compare(program(), "bash");
        page.setOption("shNoShebang", "sh");
        compare(program(), "sh");
        page.setOption("shNoShebang", "bash");
        // another field: the shell stays
        page.editExtension(shRow());
        compare(sheet.draft.program, "bash");
        sheet.setField("mode", "detached");
        verify(sheet.commit());
        sheet.close();
        compare(J.parse(page.cfg_fileKinds, {}), { extensions: { sh: { mode: "detached" } } });
        compare(program(), "bash");
        // sh in the row is sh in the option
        page.editExtension(shRow());
        sheet.setField("program", "sh");
        verify(sheet.commit());
        sheet.close();
        compare(J.parse(page.cfg_fileKinds, {}), { extensions: { sh: { mode: "detached" } }, shNoShebang: "sh" });
        compare(findChild(page, "shNoShebang").currentText, "sh");
        // any other shell belongs to the row
        page.editExtension(shRow());
        sheet.setField("program", "dash");
        verify(sheet.commit());
        sheet.close();
        compare(J.parse(page.cfg_fileKinds, {}).extensions.sh, { mode: "detached", program: "dash" });
        compare(program(), "dash");
    }

    // OK follows the text while the program is typed: a disabled button takes no focus, so clicking
    // it would never finish the edit.
    function test_extensionSheetProgramWhileTyping() {
        const page = makePage(fileTypesComponent, { cfg_fileKinds: "" });
        page.addExtension();
        const sheet = findChild(page, "extensionSheet");
        tryVerify(() => sheet.opened);
        sheet.ext = "xsh";
        const program = findChild(sheet, "programField");
        program.forceActiveFocus();
        tryVerify(() => program.activeFocus);
        keyClick("s");
        keyClick("h");
        compare(sheet.draft.program, "sh");
        verify(sheet.valid);
        compare(program.text, "sh");
        sheet.reject();
    }

    // Files without the execute bit are listed by default (the option below the kinds).
    function test_programKindDescription() {
        const page = makePage(fileTypesComponent, { cfg_fileKinds: "" });
        compare(page.kindDescription("elf"), "Compiled programs.");
    }

    function test_detectedRunners() {
        const inst = makeInstance();
        inst.tools.wineRunners = [{ id: "w", kind: "wine", name: "Wine", path: "/usr/bin/wine", version: "9.0" }];
        inst.tools.tools = { flatpak: true, unsquashfs: false };
        const page = makePage(fileTypesComponent, { cfg_fileKinds: "", instance: inst });
        verify(findChild(page, "detectedRunners").visible);
        findChild(page, "detectAgain").clicked();
        compare(callsOf(inst, "tools.refresh").length, 1);
    }

    // ---- ConfigRunning ----

    function test_runningDefaults() {
        const page = makePage(runningComponent, { cfg_runDefaults: "{\"nice\":2}", cfg_batchMode: "parallel", cfg_batchStopOnFailure: true,
                                                  cfg_logKeepRuns: 10, cfg_logRunCapMiB: 10, cfg_logTotalCapMiB: 100, cfg_finishedRunsKept: 50 });
        const form = findChild(page, "defaultsForm");
        verify(form !== null);
        compare(form.formLayer, "global");
        compare(form.value, { nice: 2 });
        form.edited({ nice: 2, runMode: "terminal", args: ["-x"] });
        // Sanitized for the global layer (args is not allowed there) and written with sorted keys.
        compare(page.cfg_runDefaults, "{\"nice\":2,\"runMode\":\"terminal\"}");
        verify(fakeOptions.calls.some(c => c.method === "sanitize" && c.args[1] === "global"));
        // Batch mode radios.
        const seq = findChild(page, "batchSequential");
        seq.checked = true;
        seq.toggled();
        compare(page.cfg_batchMode, "sequential");
        verify(findChild(page, "batchStopOnFailure").enabled);
    }

    // "Show Advanced Settings" leaves the rarely needed rows out until it is switched on;
    // a value the page sets is never hidden; the choice is remembered for the settings window.
    function test_advancedSwitch() {
        const inst = makeInstance();
        inst.tools.available = true;
        const page = makePage(runningComponent, { cfg_runDefaults: "{\"nice\":4}", instance: inst, showAdvanced: false });
        const form = findChild(page, "defaultsForm");
        verify(findChild(form, "field-runMode").visible);
        verify(findChild(form, "field-nice").visible, "a value set on this page is never hidden");
        verify(!findChild(form, "field-cpuQuota").visible);
        verify(!findChild(page, "logKeepRuns").visible);
        verify(!findChild(page, "helpers").visible);
        verify(findChild(page, "batchParallel").visible);
        const sw = findChild(page, "showAdvancedSwitch");
        verify(!sw.checked);
        sw.toggle();
        sw.toggled();
        verify(page.showAdvanced);
        verify(findChild(form, "field-cpuQuota").visible);
        verify(findChild(page, "logKeepRuns").visible);
        verify(findChild(page, "helpers").visible);

        const integration = makePage(integrationComponent, { instance: inst, showAdvanced: false });
        verify(findChild(integration, "historyEnabled").visible);
        verify(!findChild(integration, "historyMaxRecords").visible);
        verify(!findChild(integration, "diagnostics").visible);
        verify(!findChild(integration, "checkLeftovers").visible);
        integration.showAdvanced = true;
        verify(findChild(integration, "historyMaxRecords").visible);
        verify(findChild(integration, "diagnostics").visible);
    }

    function test_advancedSwitchRemembered() {
        const a = makePage(runningComponent, { rememberAdvanced: true });
        a.showAdvanced = true;
        verify(makePage(integrationComponent, { rememberAdvanced: true, showAdvanced: false }).showAdvanced, "shared by the pages");
        a.showAdvanced = false;
        verify(!makePage(runningComponent, { rememberAdvanced: true, showAdvanced: true }).showAdvanced);
        verify(makePage(runningComponent, { rememberAdvanced: false, showAdvanced: true }).showAdvanced);
    }

    function test_runningTools() {
        const inst = makeInstance();
        inst.tools.available = true;
        inst.tools.tools = { systemdUser: false, xvfbRun: false, xhost: true, stdbuf: true };
        inst.tools.terminals = [{ id: "kitty", name: "kitty", path: "/usr/bin/kitty", tested: false }];
        inst.logs.totalBytes = 2048;
        const page = makePage(runningComponent, { cfg_runDefaults: "", instance: inst });
        verify(findChild(page, "noSystemd").visible);
        verify(findChild(page, "logsUsage").visible);
        verify(findChild(page, "logsUsage").text.indexOf("Logs use") === 0);
    }

    // The Run Defaults page greys out "sudo without a password" (S42) while the Security page's
    // setting is off, and lists the method with that reason
    function test_runningPasswordlessSudoGate() {
        const inst = makeInstance();
        inst.tools.elevators = [{ id: "pkexec", available: true, reason: "" }, { id: "sudo-nopasswd", available: true, reason: "" }];
        let page = makePage(runningComponent, { cfg_runDefaults: "", instance: inst });
        const greyed = p => J.toArray(p.validity.disabled).filter(e => e.field === "elevationMethod" && e.value === "sudo-nopasswd").map(e => e.reason);
        compare(greyed(page), ["S42"]);
        compare(findChild(page, "defaultsForm").validity, page.validity);
        fakeConfig.allowPasswordlessSudo = true;
        compare(greyed(page), []);
    }

    // ---- ConfigPresets ----

    // The summary uses the names of the settings form.
    function test_presetSummary() {
        const page = makePage(presetsComponent, { cfg_presets: "" });
        compare(page.summary({ settings: { inheritEnv: false, cpuWeight: 200, terminalApp: "default", singleInstance: true } }),
                "Start from Plasma's environment: off · CPU share 200 · Plasma's default terminal · Allow only one instance");
    }

    function test_presetsEdits() {
        const original = J.stringify([{ id: "p1", name: "Games", icon: "input-gaming", settings: { runMode: "detached", nice: 5 } }]);
        const page = makePage(presetsComponent, { cfg_presets: original });
        compare(page.presets.length, 1);
        verify(page.summary(page.presets[0]) !== "");
        page.addPreset();
        const sheet = findChild(page, "presetSheet");
        tryVerify(() => sheet.opened);
        compare(sheet.draft.id, "00000001");
        verify(sheet.nameError !== "", "a name is needed");
        sheet.draft = J.set(sheet.draft, "name", "games");
        verify(sheet.nameError !== "", "names are unique ignoring case");
        sheet.draft = J.set(J.set(sheet.draft, "name", "Office"), "settings", { runMode: "terminal", runAsRoot: true });
        verify(sheet.commit());
        sheet.close();
        const list = J.parse(page.cfg_presets, []);
        compare(list.length, 2);
        compare(list[1], { id: "00000001", name: "Office", icon: "", settings: { runMode: "terminal" } },
                "the preset layer cannot hold runAsRoot (sanitize)");
        // The preset form is on the preset layer: no root switch.
        const form = findChild(sheet, "presetForm");
        compare(form.formLayer, "preset");
        verify(!form.shown("runAsRoot"));
        // Duplicate and remove.
        page.duplicatePreset(0);
        compare(J.parse(page.cfg_presets, []).map(p => p.name), ["Games", "Games (copy)", "Office"]);
        page.removePreset(1);
        const removeDialog = findChild(page, "removeDialog");
        tryVerify(() => removeDialog.opened);
        removeDialog.accept();
        compare(J.parse(page.cfg_presets, []).map(p => p.name), ["Games", "Office"]);
        page.movePreset(1, 0);
        compare(J.parse(page.cfg_presets, []).map(p => p.name), ["Office", "Games"]);
    }

    // A preset cannot pick "sudo without a password" while the Security page's setting is off
    // (S42, as on the Run Defaults page)
    function test_presetPasswordlessSudoGate() {
        const page = makePage(presetsComponent, { cfg_presets: "[]" });
        page.addPreset();
        const sheet = findChild(page, "presetSheet");
        tryVerify(() => sheet.opened);
        const greyed = () => J.toArray(sheet.validity.disabled).filter(e => e.field === "elevationMethod" && e.value === "sudo-nopasswd").map(e => e.reason);
        compare(greyed(), ["S42"]);
        compare(findChild(sheet, "presetForm").validity, sheet.validity);
        fakeConfig.allowPasswordlessSudo = true;
        compare(greyed(), []);
        sheet.close();
    }

    function test_presetsFollowOutsideChanges() {
        const first = J.stringify([{ id: "p1", name: "A", icon: "", settings: {} }]);
        const page = makePage(presetsComponent, { cfg_presets: first });
        // No unsaved edit: the widget's change is taken over.
        const second = J.stringify([{ id: "p1", name: "A", icon: "", settings: {} }, { id: "p2", name: "B", icon: "", settings: {} }]);
        fakeConfig.valueChanged("presets", second);
        compare(page.cfg_presets, second);
        // With an unsaved edit the page keeps it (Apply wins).
        page.duplicatePreset(0);
        const edited = page.cfg_presets;
        fakeConfig.valueChanged("presets", first);
        compare(page.cfg_presets, edited);
        // Other keys are ignored.
        fakeConfig.valueChanged("folders", "[]");
        compare(page.cfg_presets, edited);
    }

    // ---- ConfigAppearance ----

    function test_appearance() {
        const page = makePage(appearanceComponent, { cfg_viewMode: "grid", cfg_sortMode: "manual", cfg_autoTabs: "folder", cfg_iconSize: "medium",
                                                     cfg_activation: "system", cfg_labelLines: 2, cfg_showTabs: true });
        const auto = findChild(page, "autoTabs");
        compare(auto.model.map(e => e.value), ["folder", "kind", "none"]);
        auto.activated(1);
        compare(page.cfg_autoTabs, "kind");
        const list = findChild(page, "viewList");
        list.checked = true;
        list.toggled();
        compare(page.cfg_viewMode, "list");
        verify(!findChild(page, "labelLines").enabled, "lines only for the grid");
        // viewMode now has an unsaved edit, so an outside change does not replace it ...
        fakeConfig.valueChanged("viewMode", "tiles");
        compare(page.cfg_viewMode, "list");
        // ... while sortMode follows.
        fakeConfig.valueChanged("sortMode", "recent");
        compare(page.cfg_sortMode, "recent");
        compare(findChild(page, "sortMode").currentValue, "recent");
        const sizes = findChild(page, "iconSize").model.map(e => e.value);
        compare(sizes, ["small", "medium", "large", "huge"]);
    }

    // ---- ConfigSecurity ----

    function test_securityLists() {
        const inst = makeInstance();
        inst.approvalsData = [{ key: "/usr/local/bin/tool", name: "Tool", path: "/usr/local/bin/tool", approvedMs: 1700000000000, state: "approved", present: true },
                              { key: "/opt/x", name: "X", path: "/opt/x", approvedMs: 1700000000000, state: "changed", present: true }];
        inst.store.folders = [{ id: "f1", path: "/shared", label: "Shared" }];
        const page = makePage(securityComponent, { instance: inst, cfg_showSafetyBadges: true, cfg_appImageSignatureCheck: true });
        compare(callsOf(inst, "safety.checkFolder").map(c => c.args), [["f1", "/shared"]]);
        // Every text wraps or elides: the page never scrolls sideways (Kirigami 6.13 takes the content
        // width from the widest implicit width)
        tryVerify(() => page.flickable.contentWidth <= page.width, 3000, "content " + page.flickable.contentWidth + " in a " + page.width + " page");
        verify(findChild(page, "approval-/usr/local/bin/tool") !== null);
        verify(!findChild(page, "noApprovals").visible);
        compare(findChild(page, "approvalsHelp").text, "Remove takes a program off this list at once. The next time it runs as administrator, you approve it again, and it asks for your password if it started without one.");
        verify(findChild(page, "approvalsHelp").visible, "Revoke acts at once and the page says so");
        findChild(findChild(page, "approval-/opt/x"), "revoke").clicked();
        compare(callsOf(inst, "revokeRoot").map(c => c.args[0]), [["/opt/x"]]);
        // trustChanged reloads the list.
        const before = callsOf(inst, "rootApprovals").length;
        inst.approvalsData = [];
        inst.trustChanged();
        compare(callsOf(inst, "rootApprovals").length, before + 1);
        verify(findChild(page, "noApprovals").visible);
        // Folder findings.
        inst.safety.folderChecked("f1", [{ code: "S09", severity: "warning", args: ["/shared"], text: "Others can write to /shared." }]);
        const finding = findChild(findChild(page, "folderCheck-f1"), "folderFinding");
        verify(finding !== null);
        compare(finding.text, "Others can write to /shared.");
        // Nothing hidden: said so, and no "Show All Again"; the limits of the protection are shown.
        verify(findChild(page, "noHiddenWarnings").visible);
        verify(!findChild(page, "resetAcknowledgements").visible);
        verify(findChild(page, "honestyText").text.indexOf("It cannot protect against programs that already run as you.") !== -1);
        // The two check boxes.
        const sig = findChild(page, "signatureCheck");
        sig.checked = false;
        sig.toggled();
        compare(page.cfg_appImageSignatureCheck, false);
        // The page shows the helper state from ModuleInfo.
        verify(findChild(page, "helperState") !== null);
        // The long check box texts wrap, and a click on the text toggles the box.
        const sigText = findChild(sig, "wrapCheckText");
        verify(sigText.wrapMode === Text.Wrap);
        mouseClick(sigText);
        verify(sig.checked);
        compare(page.cfg_appImageSignatureCheck, true);
    }

    // The lists of the instance's other safety data, each with its action
    function test_securityRequestedApi() {
        const inst = makeInstance(extendedInstanceComponent);
        inst.approvalsData = [{ key: "/opt/y", name: "Y", path: "/opt/y", approvedMs: 1, state: "approved", present: true, adoptedPath: "/var/lib/x/y", adoptedSize: 10 }];
        const page = makePage(securityComponent, { instance: inst });
        findChild(page, "forgetKey").clicked();
        compare(callsOf(inst, "forgetSignerKey").map(c => c.args[0]), ["/apps/x.AppImage"]);
        findChild(page, "untrustSidecar").clicked();
        compare(callsOf(inst, "untrustSidecar").map(c => c.args[0]), ["/shared/.launchbox.json"]);
        // Each hidden warning with "Show Again", and "Show All Again" for all of them
        compare(findChild(page, "resetAck").text, "Show Again");
        verify(!findChild(page, "noHiddenWarnings").visible);
        const all = findChild(page, "resetAcknowledgements");
        verify(all.visible);
        compare(all.text, "Show All Again");
        findChild(page, "resetAck").clicked();
        all.clicked();
        compare(callsOf(inst, "resetAcknowledgements").map(c => c.args[0]), ["/bin/a", ""]);
        // The copy is called a protected copy, stopping is "Stop Using the Protected Copy…",
        // and the page explains it, steps behind "How Does a Protected Copy Work?"
        const row = findChild(page, "approval-/opt/y");
        compare(findChild(row, "adoptedCopy").text.indexOf("Protected copy: /var/lib/x/y ("), 0);
        compare(findChild(row, "unadopt").text, "Stop Using the Protected Copy…");
        findChild(page, "unadopt").clicked();
        compare(callsOf(inst, "unadoptItem").map(c => c.args[0]), ["/opt/y"]);
        verify(findChild(page, "protectedCopyHelp").visible);
        compare(findChild(page, "protectedCopySummary").text, "A copy of the program that only the administrator can change. Super Launchbox offers “Make a Protected Copy…” before a program that you can change runs as administrator.");
        verify(findChild(page, "protectedCopyStep") === null);
        const more = findChild(page, "protectedCopyMore");
        compare(more.text, "How Does a Protected Copy Work?");
        more.clicked();
        compare(more.text, "Hide Details");
        tryVerify(() => findChild(page, "protectedCopyStep") !== null);
        // the protected copy is explained once, right below: not in the intro as well
        verify(findChild(page, "honestyText").text.indexOf("protected copy") === -1);
        verify(findChild(page, "honestyText").text.indexOf("root-owned") === -1);
        // no command to copy anywhere: the stop rule is allowed on the page itself
        verify(findChild(page, "stopRuleText").text.indexOf("install.sh") === -1);
        compare(findChild(page, "copyStopRuleCommand"), null);
        verify(findChild(page, "allowStopRule").visible);
        compare(callsOf(inst, "copyText").length, 0);
        // narrow page: the buttons sit under the texts, so nothing is cut off sideways
        page.width = 420;
        tryVerify(() => page.flickable.contentWidth <= page.width, 3000, "content " + page.flickable.contentWidth + " in a " + page.width + " page");
    }

    // ---- ConfigIntegration ----

    function test_integrationButtons() {
        const inst = makeInstance();
        inst.orphanLogin = [{ token: "zz000001", unitName: "app-superlaunchbox-zz000001_x.service", description: "", itemName: "Old" }];
        inst.missingOverrideKeys = ["/gone/a.sh"];
        inst.login.states = { "/home/u/a.sh": { state: "disabled", unitName: "u1", error: "", duplicate: false },
                              "/home/u/b.sh": { state: "active", unitName: "u2", error: "", duplicate: true } };
        inst.shortcutEntries = [{ key: "/home/u/a.sh", itemId: "i1", name: "A", sequence: "Meta+A", present: true }];
        const page = makePage(integrationComponent, { instance: inst, cfg_historyMaxRecords: 5000, cfg_krunnerEnabled: true });
        findChild(page, "removeOrphan").clicked();
        compare(callsOf(inst, "removeOrphanLogin").map(c => c.args[0]), [["zz000001"]]);
        findChild(page, "keepOrphan").clicked();
        compare(callsOf(inst, "keepOrphanLogin").map(c => c.args[0]), [["zz000001"]]);
        findChild(page, "checkLeftovers").clicked();
        compare(callsOf(inst, "checkLeftovers").length, 1);
        findChild(findChild(page, "login-/home/u/a.sh"), "reenable").clicked();
        compare(callsOf(inst, "login.reenable").map(c => c.args[0]), ["/home/u/a.sh"]);
        findChild(findChild(page, "login-/home/u/b.sh"), "stopLogin").clicked();
        compare(callsOf(inst, "login.stop").map(c => c.args[0]), ["/home/u/b.sh"]);
        // Clear history asks first.
        findChild(page, "clearHistory").clicked();
        const clear = findChild(page, "clearDialog");
        tryVerify(() => clear.opened);
        compare(callsOf(inst, "history.clearAll").length, 0);
        clear.accept();
        compare(callsOf(inst, "history.clearAll").length, 1);
        // Missing items: asks with the paths, then removes.
        page.instance.missingOverrideKeys = ["/gone/a.sh"];
        verify(findChild(page, "missingOverridesAtOnce").visible, "removing them acts at once and the page says so");
        const missing = findChild(page, "missingDialog");
        compare(missing.subtitle, "");
        verify(findChild(missing, "missingText").text.indexOf("/gone/a.sh") !== -1);
        missing.open();
        tryVerify(() => missing.opened);
        missing.accept();
        compare(callsOf(inst, "removeMissingOverrides").length, 1);
        // Newer config.
        inst.store.readOnly = true;
        verify(findChild(page, "newerConfig").visible);
        const newer = findChild(page, "newerDialog");
        newer.open();
        tryVerify(() => newer.opened);
        newer.accept();
        compare(callsOf(inst, "store.acceptNewerConfig").length, 1);
        // Diagnostics: copied through the instance, no item paths.
        findChild(page, "copyDiagnostics").clicked();
        const copied = callsOf(inst, "copyText");
        compare(copied.length, 1);
        verify(copied[0].args[0].indexOf("/home/u/") === -1);
        verify(copied[0].args[0].indexOf("Super Launchbox") === 0);
        // Show unit file.
        findChild(findChild(page, "login-/home/u/a.sh"), "showUnit").clicked();
        compare(callsOf(inst, "login.unitFileText").map(c => c.args[0]), ["/home/u/a.sh"]);
        findChild(page, "unitDialog").close();
        // cfg_ check boxes.
        const kr = findChild(page, "krunnerEnabled");
        kr.checked = false;
        kr.toggled();
        compare(page.cfg_krunnerEnabled, false);
    }

    // A taken shortcut names its holder, which can be an item of another widget; the states are read
    // again when the page opens.
    function test_integrationShortcutStates() {
        const inst = makeInstance();
        inst.setItems([{ key: "/a", name: "A", path: "/a", kind: "shell", shortcut: "Meta+A", shortcutState: "conflict",
                         shortcutConflict: "Launch A (Super Launchbox)" },
                       { key: "/b", name: "B", path: "/b", kind: "shell", shortcut: "Meta+B", shortcutState: "conflict" }]);
        inst.shortcutEntries = [{ key: "/a", itemId: "i1", name: "A", sequence: "Meta+A", present: true },
                                { key: "/b", itemId: "i2", name: "B", sequence: "Meta+B", present: true }];
        const page = makePage(integrationComponent, { instance: inst });
        compare(callsOf(inst, "refreshShortcutStates").length, 1);
        compare(findChild(findChild(page, "shortcut-/a"), "shortcutStateLabel").text, "Used by Launch A (Super Launchbox)");
        compare(findChild(findChild(page, "shortcut-/b"), "shortcutStateLabel").text, "Used by another program");
    }

    // A login item that cannot be set up says why in words, not with LoginManager's code.
    function test_integrationLoginError() {
        const inst = makeInstance();
        inst.setItems([{ key: "/home/u/a.sh", name: "A", path: "/home/u/a.sh", kind: "shell" }]);
        inst.login.states = { "/home/u/a.sh": { state: "error", unitName: "u1", error: "E18", duplicate: false } };
        const page = makePage(integrationComponent, { instance: inst });
        const row = findChild(page, "login-/home/u/a.sh");
        compare(findChild(row, "loginError").text, "login error E18");
    }

    function test_integrationOpensEditor() {
        const inst = makeInstance();
        inst.setItems([{ key: "/home/u/a.sh", name: "A", path: "/home/u/a.sh", kind: "shell" }]);
        const page = makePage(integrationComponent, { instance: inst });
        const win = page.openEditor("/home/u/a.sh");
        verify(win !== null);
        compare(win.page, "shortcut");
        compare(win.key, "/home/u/a.sh");
        verify(win.flow === null);
        compare(page.openEditors.length, 1);
        win.close();
        tryVerify(() => page.openEditors.length === 0);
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
        let found = [];
        let hits = 0;
        const scan = (root, tag) => {
            found = found.concat(markupTexts(root, H).map(x => tag + " " + x));
            hits += plainHits(root, H);
        };
        // Folders: list rows, problems, the drop folder choice, the remove question.
        let inst = makeInstance();
        const folders = [{ id: "f1", path: "/home/u/" + H, enabled: true, depth: 1, include: [H + "*.sh"], exclude: [H], showHidden: false,
                           followSymlinks: true, label: H + "Tools", sidecar: "off" }];
        inst.store.folders = folders;
        inst.store.extraFiles = ["/x/" + H + ".sh"];
        let page = makePage(foldersComponent, { cfg_folders: J.stringify(folders), cfg_dropAction: "copy", instance: inst });
        inst.folderProblems = [{ folderId: "f1", label: H, code: "missing", message: H + " is missing" }];
        inst.safety.folderChecked("f1", [{ code: "S09", severity: "warning", args: [H], text: "Others can write to " + H }]);
        findChild(page, "folderList").forceLayout();
        const drop = findChild(page, "dropFolder");
        drop.popup.open();
        tryVerify(() => drop.popup.opened);
        page.removeFolder(0);
        const removeFolder = findChild(page, "removeDialog");
        tryVerify(() => removeFolder.opened);
        compare(removeFolder.subtitle, "");
        verify(findChild(removeFolder, "removeText").text.indexOf(H) !== -1);
        scan(page, "folders");
        scan(removeFolder, "folders/remove");
        scan(drop.popup, "folders/drop");
        removeFolder.reject();
        drop.popup.close();
        // Presets: list and the remove question.
        page = makePage(presetsComponent, { cfg_presets: J.stringify([{ id: "p1", name: H + "Games", icon: "", settings: { env: { A: H } } }]) });
        page.removePreset(0);
        const removePreset = findChild(page, "removeDialog");
        tryVerify(() => removePreset.opened);
        verify(findChild(removePreset, "removeText").text.indexOf(H + "Games") !== -1);
        scan(page, "presets");
        scan(removePreset, "presets/remove");
        removePreset.reject();
        // File types and running defaults.
        page = makePage(fileTypesComponent, { cfg_fileKinds: J.stringify({ extensions: { x: { enabled: true, kind: "script", runner: "custom", program: "/p/" + H, args: [H] } } }) });
        scan(page, "fileTypes");
        page = makePage(runningComponent, { cfg_runDefaults: J.stringify({ env: { V: H }, workingDir: "/w/" + H }) });
        scan(page, "running");
        // Security: approvals and folder findings.
        inst = makeInstance(extendedInstanceComponent);
        inst.approvalsData = [{ key: "/o/" + H, name: H + "Tool", path: "/o/" + H, approvedMs: 1, state: "changed", present: true, adoptedPath: "/a/" + H, adoptedSize: 10 }];
        inst.store.folders = [{ id: "f1", path: "/s/" + H, label: H + "Shared" }];
        page = makePage(securityComponent, { instance: inst });
        inst.safety.folderChecked("f1", [{ code: "S09", severity: "warning", args: [H], text: "Others can write to " + H }]);
        scan(page, "safety");
        // Integration: shortcut and login lists, orphans, the missing-items question.
        inst = makeInstance();
        inst.setItems([{ key: "/home/u/a.sh", name: H + "A", path: "/home/u/a.sh", kind: "shell" }]);
        inst.orphanLogin = [{ token: "zz000001", unitName: "app-x.service", description: H + "d", itemName: H + "Old" }];
        inst.login.states = { "/home/u/a.sh": { state: "failed", unitName: "u1", error: H + " failed", duplicate: false } };
        inst.shortcutEntries = [{ key: "/home/u/a.sh", itemId: "i1", name: H + "A", sequence: "Meta+A", present: true }];
        page = makePage(integrationComponent, { instance: inst });
        page.instance.missingOverrideKeys = ["/gone/" + H + ".sh"];
        const missing = findChild(page, "missingDialog");
        verify(findChild(missing, "missingText").text.indexOf("/gone/" + H + ".sh") !== -1);
        scan(page, "integration");
        scan(missing, "integration/missing");
        compare(found, []);
        verify(hits >= 6);
    }
}

