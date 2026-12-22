// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemMenu, BatchMenu and DropMenu: the entries per row kind (file, added file, chain, link,
// launcher with actions, running, administrator, immutable), the ad-hoc options of "Run With", the
// administrator entry and its reason, group and preset submenus, the area menu, the batch menu's
// any/all entries and limits, and DropMenu with 0, 1 and 3 enabled folders and non-local URLs. The
// menus are data-driven (entries() / trigger()); the QMenu itself needs a QApplication and is
// checked by hand in a live session.

import QtQuick
import QtTest
import org.kde.plasma.extras as PlasmaExtras

import "../../package/contents/ui"
import "../../package/contents/ui/menus"
import "fakes"

TestCase {
    id: testCase
    name: "Menus"

    component QuietFake: FakeInstance {
        readonly property var log: []
        function record(method, args) {
            log.push({ method: method, args: args });
        }
        function resetCalls() {
            log.length = 0;
        }
        function callsOf(method) {
            return log.filter(c => c.method === method);
        }
    }

    QuietFake {
        id: fake
        instanceToken: "abcd1234"
    }

    QtObject {
        id: plasmoidItem
        property bool expanded: false
        property var fullRepresentationItem: null
        property var compactRepresentationItem: null
    }

    LaunchFlow {
        id: launchFlow
        instance: fake
        plasmoidItem: plasmoidItem
        popupMenus: false
        inPanel: false
        immutable: false
        cfg: ({})
    }

    Component {
        id: itemMenuComponent
        ItemMenu {
            instance: fake
            flow: launchFlow
            immutable: false
            cfg: ({})
        }
    }
    Component {
        id: batchMenuComponent
        BatchMenu {
            instance: fake
            flow: launchFlow
            immutable: false
        }
    }
    Component {
        id: dropMenuComponent
        DropMenu {
            instance: fake
            flow: launchFlow
        }
    }

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.setItems([
            { key: "/bin/tool", name: "Tool", path: "/bin/tool", folderId: "f1", kind: "elf", mode: "detached" },
            { key: "/home/u/x.sh", name: "X", path: "/home/u/x.sh", folderId: "extra", kind: "shell", canMakeExecutable: true, mode: "terminal" },
            { key: "chain:c1", name: "Morning", path: "", folderId: "", kind: "chain", isChain: true },
            { key: "/apps/site.desktop", name: "Site", path: "/apps/site.desktop", kind: "desktop", isLink: true },
            { key: "/apps/ed.desktop", name: "Ed", path: "/apps/ed.desktop", kind: "desktop", mode: "detached",
              desktopActions: [{ id: "new", name: "New Window" }, { id: "priv", name: "Private <b>Window</b>" }] },
            { key: "/bin/run", name: "Run", path: "/bin/run", kind: "elf", running: true, runningCount: 1, runState: "running", runCount: 3 },
            { key: "/bin/root", name: "Root", path: "/bin/root", kind: "elf", runAsRoot: true, groups: ["g1"], presetId: "p1" }
        ]);
        fake.store.groups = [{ id: "g1", name: "Work", icon: "tag" }, { id: "g2", name: "Games", icon: "" }];
        fake.store.presets = [{ id: "p1", name: "Quiet", icon: "" }];
        fake.store.folders = [];
        fake.tools.tools = ({ xvfbRun: "/usr/bin/xvfb-run" });
        fake.tools.elevators = [{ id: "pkexec", available: true }];
        fake.runs.model.clear();
        fake.resetCalls();
    }

    function menuFor(key, extra) {
        const menu = createTemporaryObject(itemMenuComponent, testCase, Object.assign({ key: key, mode: "item" }, extra || {}));
        verify(menu);
        menu.prepare();
        return menu;
    }

    function find(entries, id) {
        for (const e of entries) {
            if (e.id === id) {
                return e;
            }
            if (e.children) {
                const inner = find(e.children, id);
                if (inner) {
                    return inner;
                }
            }
        }
        return null;
    }

    function ids(entries) {
        const out = [];
        for (const e of entries) {
            if (e.id) {
                out.push(e.id);
            }
            if (e.children) {
                for (const id of ids(e.children)) {
                    out.push(id);
                }
            }
        }
        return out;
    }

    function test_fileItem() {
        const entries = menuFor("/bin/tool").entries();
        const all = ids(entries);
        for (const id of ["run", "runWith", "terminal", "terminalKeep", "headless", "xvfb", "service", "withArgs", "runAsRoot",
                          "showOutput", "history", "details", "edit", "pin", "hide", "groups", "preset", "openFolder", "copyPath"]) {
            verify(all.indexOf(id) >= 0, id);
        }
        // the current mode is not offered again
        verify(all.indexOf("background") < 0);
        // each "Run With" entry has its own icon, terminal variants aside
        const runWith = find(entries, "runWith").children.filter(e => e.id && e.id !== "terminalKeep");
        const icons = runWith.map(e => e.icon);
        compare(new Set(icons).size, icons.length, icons.join(","));
        // not running: no stop entries; nothing ran yet: output and history disabled
        verify(all.indexOf("stop") < 0);
        verify(all.indexOf("forceStop") < 0);
        compare(find(entries, "showOutput").enabled, false);
        compare(find(entries, "history").enabled, false);
        // watched folder items cannot be removed, only hidden
        verify(all.indexOf("removeExtra") < 0);
        verify(all.indexOf("makeExecutable") < 0);
        compare(entries[0].id, "run");
        compare(entries[0].text, "Run");
        verify(!entries[entries.length - 1].separator, "no trailing separator");
    }

    function test_extraFile() {
        const entries = menuFor("/home/u/x.sh").entries();
        const all = ids(entries);
        verify(all.indexOf("removeExtra") >= 0);
        verify(all.indexOf("makeExecutable") >= 0);
        verify(all.indexOf("terminal") < 0, "already terminal mode");
        verify(all.indexOf("background") >= 0);
    }

    function test_chain() {
        const entries = menuFor("chain:c1").entries();
        const all = ids(entries);
        compare(entries[0].text, "Run Chain");
        verify(all.indexOf("runWith") < 0);
        verify(all.indexOf("runAsRoot") < 0);
        verify(all.indexOf("preset") < 0);
        verify(all.indexOf("openFolder") < 0);
        verify(all.indexOf("copyPath") < 0);
        verify(all.indexOf("deleteChain") >= 0);
        compare(find(entries, "edit").text, "Edit Chain…");
    }

    function test_link() {
        const entries = menuFor("/apps/site.desktop").entries();
        const all = ids(entries);
        compare(entries[0].text, "Open");
        verify(all.indexOf("runWith") < 0);
        verify(all.indexOf("runAsRoot") < 0);
        verify(all.indexOf("runAsUser") < 0);
    }

    function test_desktopActions() {
        const entries = menuFor("/apps/ed.desktop").entries();
        const runWith = find(entries, "runWith");
        const section = runWith.children.find(e => e.section);
        verify(section);
        const a = find(entries, "desktopAction:new");
        verify(a);
        compare(a.text, "New Window");
        compare(a.plain, true);
        compare(find(entries, "desktopAction:priv").text, "Private <b>Window</b>");
        // the launcher's own command stays reachable when the item has a default action
        const main = find(entries, "desktopAction:");
        verify(main);
        compare(main.text, "Main Entry");
        verify(runWith.children.indexOf(main) > runWith.children.indexOf(section));
        verify(runWith.children.indexOf(main) < runWith.children.indexOf(a));
        // no actions, no section
        verify(!find(menuFor("/bin/tool").entries(), "desktopAction:"));
    }

    function test_trustLauncherEntry() {
        // An untrusted launcher: the entry says what it does for a launcher; other kinds keep "Make Executable".
        compare(find(menuFor("/home/u/x.sh").entries(), "makeExecutable").text, "Make Executable");
        verify(!find(menuFor("/apps/ed.desktop").entries(), "makeExecutable"), "trusted launcher: nothing to do");
        fake.setItems([{ key: "/home/u/new.desktop", name: "New", path: "/home/u/new.desktop", folderId: "extra", kind: "desktop", mode: "detached",
                         canMakeExecutable: true }]);
        const menu = menuFor("/home/u/new.desktop");
        const entry = find(menu.entries(), "makeExecutable");
        verify(entry);
        compare(entry.text, "Trust This Launcher");
        menu.trigger("makeExecutable");
        compare(JSON.stringify(fake.callsOf("makeExecutable")[0].args), JSON.stringify([["/home/u/new.desktop"]]));
    }

    function test_runWithOptions_data() {
        return [
            { tag: "terminal", id: "terminal", key: "/bin/tool", opts: { adhoc: { runMode: "terminal" } } },
            { tag: "terminal keep", id: "terminalKeep", key: "/bin/tool", opts: { adhoc: { runMode: "terminal", terminalHold: "keep" } } },
            { tag: "background", id: "background", key: "/home/u/x.sh", opts: { adhoc: { runMode: "detached" } } },
            { tag: "headless", id: "headless", key: "/bin/tool", opts: { adhoc: { runMode: "headless" } } },
            { tag: "xvfb", id: "xvfb", key: "/bin/tool", opts: { adhoc: { runMode: "headless", headlessXvfb: true } } },
            { tag: "service", id: "service", key: "/bin/tool", opts: { adhoc: { runMode: "service" } } },
            { tag: "with args", id: "withArgs", key: "/bin/tool", opts: { forcePrompt: true } },
            { tag: "desktop action", id: "desktopAction:new", key: "/apps/ed.desktop", opts: { desktopAction: "new" } },
            { tag: "desktop main entry", id: "desktopAction:", key: "/apps/ed.desktop", opts: { desktopAction: "" } },
            { tag: "as administrator", id: "runAsRoot", key: "/bin/tool", opts: { adhoc: { runAsRoot: true } } },
            { tag: "as user", id: "runAsUser", key: "/bin/root", opts: { adhoc: { runAsRoot: false } } }
        ];
    }

    function test_runWithOptions(data) {
        const menu = menuFor(data.key);
        menu.trigger(data.id);
        const launches = fake.callsOf("launcher.launch");
        compare(launches.length, 1);
        compare(launches[0].args[0], data.key);
        const opts = launches[0].args[1];
        compare(opts.source, "ui");
        for (const k in data.opts) {
            compare(JSON.stringify(opts[k]), JSON.stringify(data.opts[k]), k);
        }
    }

    function test_xvfbMissing() {
        fake.tools.tools = ({});
        const xvfb = find(menuFor("/bin/tool").entries(), "xvfb");
        compare(xvfb.enabled, false);
        compare(fake.callsOf("tools.installHint").length, 1);
        compare(fake.callsOf("tools.installHint")[0].args[0], "xvfb");
    }

    function test_rootEntry() {
        const menu = menuFor("/bin/tool");
        const root = find(menu.entries(), "runAsRoot");
        verify(root);
        // in this build the helper is not installed (or no elevator): the reason comes with it
        if (root.enabled === false) {
            verify(root.reason !== "", "a disabled entry carries its reason");
        }
        fake.tools.elevators = [{ id: "pkexec", available: false }];
        menu.prepare();
        compare(find(menu.entries(), "runAsRoot").enabled, false);
        const rootRow = menuFor("/bin/root");
        verify(find(rootRow.entries(), "runAsUser"));
        compare(find(rootRow.entries(), "runAsRoot"), null);
    }

    function test_running() {
        fake.runs.model.append({ runId: "r1", itemKey: "/bin/run", canStop: true });
        fake.runs.model.append({ runId: "r2", itemKey: "/bin/other", canStop: true });
        fake.runs.model.append({ runId: "r3", itemKey: "/bin/run", canStop: false });
        const menu = menuFor("/bin/run");
        const entries = menu.entries();
        verify(find(entries, "stop"));
        verify(find(entries, "forceStop"));
        verify(find(entries, "stop").icon !== find(entries, "forceStop").icon, "Stop and Force Stop look different");
        compare(find(entries, "showOutput").enabled, true);
        compare(find(entries, "history").enabled, true);
        menu.trigger("stop");
        compare(fake.callsOf("runs.stopItem")[0].args[0], "/bin/run");
        menu.trigger("forceStop");
        const kills = fake.callsOf("runs.kill");
        compare(kills.length, 1);
        compare(kills[0].args[0], "r1");
    }

    function test_immutable() {
        const entries = menuFor("/bin/tool", { immutable: true }).entries();
        const all = ids(entries);
        for (const id of ["edit", "pin", "hide", "groups", "preset", "makeExecutable", "removeExtra", "deleteChain", "newGroup"]) {
            verify(all.indexOf(id) < 0, id);
        }
        for (const id of ["run", "showOutput", "history", "details", "openFolder"]) {
            verify(all.indexOf(id) >= 0, id);
        }
    }

    function test_groupsAndPresets() {
        const menu = menuFor("/bin/root");
        // a ListModel cannot hold the string list of the "groups" role: set it as the C++ model gives it
        menu.row = Object.assign({}, menu.row, { groups: ["g1"] });
        const entries = menu.entries();
        compare(find(entries, "group:g1").checked, true);
        compare(find(entries, "group:g2").checked, false);
        verify(find(entries, "newGroup"));
        compare(find(entries, "preset:p1").checked, true);
        compare(find(entries, "preset:").checked, false);
        menu.trigger("group:g1");
        let call = fake.callsOf("store.setGroupMembership")[0];
        compare(JSON.stringify(call.args), JSON.stringify([["/bin/root"], "g1", false]));
        menu.trigger("group:g2");
        call = fake.callsOf("store.setGroupMembership")[1];
        compare(call.args[2], true);
        menu.trigger("preset:");
        compare(JSON.stringify(fake.callsOf("store.applyPreset")[0].args), JSON.stringify([["/bin/root"], ""]));
        // no presets: no preset submenu
        fake.store.presets = [];
        verify(!find(menuFor("/bin/tool").entries(), "preset"));
    }

    function test_actions() {
        const menu = menuFor("/home/u/x.sh");
        menu.trigger("pin");
        compare(JSON.stringify(fake.callsOf("store.setPinned")[0].args), JSON.stringify([["/home/u/x.sh"], true]));
        menu.trigger("hide");
        compare(JSON.stringify(fake.callsOf("store.setHidden")[0].args), JSON.stringify([["/home/u/x.sh"], true]));
        menu.trigger("makeExecutable");
        compare(JSON.stringify(fake.callsOf("makeExecutable")[0].args), JSON.stringify([["/home/u/x.sh"]]));
        menu.trigger("copyPath");
        compare(fake.callsOf("copyText")[0].args[0], "/home/u/x.sh");
        menu.trigger("openFolder");
        compare(fake.callsOf("openContainingFolder")[0].args[0], "/home/u/x.sh");
        menu.trigger("removeExtra");
        compare(fake.callsOf("store.removeExtraFile")[0].args[0], "/home/u/x.sh");
        menu.trigger("showOutput");
        compare(fake.callsOf("showLog")[0].args[0], "/home/u/x.sh");
    }

    function test_deleteChainConfirms() {
        const menu = menuFor("chain:c1");
        menu.trigger("deleteChain");
        compare(fake.callsOf("store.removeChain").length, 0, "asks first");
        verify(launchFlow.smallFlyout);
        compare(launchFlow.smallFlyout.objectName, "ConfirmationFlyout");
        launchFlow.smallFlyout.accept();
        compare(fake.callsOf("store.removeChain")[0].args[0], "c1");
    }

    function test_areaMenu() {
        const menu = createTemporaryObject(itemMenuComponent, testCase, { mode: "area", key: "", cfg: { viewMode: "list", sortMode: "recent" } });
        menu.prepare();
        const entries = menu.entries();
        const all = ids(entries);
        for (const id of ["addFiles", "newGroup", "newChain", "viewMode:grid", "viewMode:list", "viewMode:tiles", "sortMode:manual",
                          "sortMode:recent", "selectAll", "rescan", "configure"]) {
            verify(all.indexOf(id) >= 0, id);
        }
        compare(find(entries, "viewMode:list").checked, true);
        compare(find(entries, "sortMode:recent").checked, true);
        // View entries: two exclusive groups, sort choices under a "Sort By" section
        compare(entries.filter(e => e.group === "viewMode").length, 3);
        compare(entries.filter(e => e.group === "sortMode").length, 5);
        const sortAt = entries.findIndex(e => e.section);
        compare(entries[sortAt].text, "Sort By");
        compare(entries[sortAt + 1].id, "sortMode:manual");
        menu.trigger("rescan");
        compare(fake.callsOf("rescan")[0].args[0], "");
        menu.trigger("selectAll");
        compare(fake.callsOf("items.selectAll").length, 1);
        const immutableMenu = createTemporaryObject(itemMenuComponent, testCase, { mode: "area", key: "", immutable: true });
        const fixed = ids(immutableMenu.entries());
        verify(fixed.indexOf("addFiles") < 0);
        verify(fixed.indexOf("viewMode:grid") < 0);
        verify(fixed.indexOf("selectAll") >= 0);
        verify(fixed.indexOf("rescan") >= 0);
    }

    // The exclusive view entries become radio items: actions in an exclusive group, left in place.
    function test_areaMenuRadioGroups() {
        const menu = createTemporaryObject(itemMenuComponent, testCase, { mode: "area", key: "", cfg: { viewMode: "tiles", sortMode: "kind" } });
        const entries = menu.entries();
        const target = createTemporaryObject(fakeMenuComponent, testCase);
        for (const e of entries) {
            target.addMenuItem(e.separator || e.section ? realItemComponent.createObject(null, { separator: true, text: e.text || "" })
                                                        : realItemComponent.createObject(null, { text: e.text, checkable: e.checkable === true,
                                                                                                checked: e.checked === true }));
        }
        const before = target.content.map(i => i.text).join("|");
        menu.exclusiveGroups(target, entries);
        compare(target.content.map(i => i.text).join("|"), before);
        const tiles = target.content.find(i => i.text === "Compact Tiles");
        const icons = target.content.find(i => i.text === "Icons");
        const kind = target.content.find(i => i.text === "Kind");
        verify(tiles.action.actionGroup && tiles.action.actionGroup === icons.action.actionGroup);
        verify(kind.action.actionGroup && kind.action.actionGroup !== tiles.action.actionGroup);
        verify(tiles.checked && kind.checked && !icons.checked);
        verify(!target.content.find(i => i.text === "Rescan Folders").action.actionGroup);
        icons.action.trigger();
        verify(icons.checked && !tiles.checked && kind.checked);
        for (const i of target.content.slice()) {
            i.destroy();
        }
    }

    Component {
        id: realItemComponent
        PlasmaExtras.MenuItem {}
    }
    Component {
        id: fakeMenuComponent
        QtObject {
            property var content: []
            function addMenuItem(item, before) {
                const list = content.filter(i => i !== item);
                const at = before ? list.indexOf(before) : -1;
                if (at >= 0) {
                    list.splice(at, 0, item);
                } else {
                    list.push(item);
                }
                content = list;
            }
            function removeMenuItem(item) {
                content = content.filter(i => i !== item);
            }
        }
    }

    function test_flowPassesImmutable() {
        launchFlow.immutable = true;
        let menu = launchFlow.openItemMenu("/bin/tool", null, 0, 0);
        compare(menu.immutable, true);
        menu = launchFlow.openAreaMenu(null, 0, 0);
        compare(menu.immutable, true);
        menu = launchFlow.openBatchMenu(null, 0, 0);
        compare(menu.immutable, true);
        launchFlow.immutable = false;
        menu = launchFlow.openItemMenu("/bin/tool", null, 0, 0);
        compare(menu.immutable, false);
    }

    // ---- BatchMenu ----

    function test_batchMenu() {
        fake.model.selectedCount = 3;
        const menu = createTemporaryObject(batchMenuComponent, testCase, { stopOnFailure: true });
        // the fake's selectedInOrder returns []; set the keys as prepare() would
        menu.prepare();
        menu.keys = ["/bin/tool", "/home/u/x.sh", "/bin/run"];
        const f = { anyPinned: false, allPinned: false, anyHidden: false, allHidden: false, chains: [], fileKeys: menu.keys,
                    executableKeys: ["/home/u/x.sh"], runningKeys: ["/bin/run"], members: { g1: 3 }, inspected: 3, complete: true };
        menu.flags = f;
        const entries = menu.entries();
        const all = ids(entries);
        for (const id of ["runParallel", "runSequential", "saveChain", "pinAll", "hideAll", "groups", "preset", "makeExecutable",
                          "stop", "selectAll", "clearSelection"]) {
            verify(all.indexOf(id) >= 0, id);
        }
        verify(all.indexOf("unpinAll") < 0);
        verify(all.indexOf("showAll") < 0);
        // A separator between "Stop" and "Select All".
        const stopAt = entries.findIndex(e => e.id === "stop");
        verify(entries[stopAt + 1].separator === true);
        compare(find(entries, "group:g1").checked, true);
        menu.trigger("runSequential");
        const run = fake.callsOf("batches.runBatch")[0];
        compare(run.args[1].mode, "sequential");
        compare(run.args[1].stopOnFailure, true);
        compare(run.args[1].source, "ui");
        menu.trigger("group:g1");
        compare(fake.callsOf("store.setGroupMembership")[0].args[2], false);
        menu.trigger("stop");
        compare(fake.callsOf("runs.stopItem")[0].args[0], "/bin/run");
        menu.trigger("makeExecutable");
        compare(JSON.stringify(fake.callsOf("makeExecutable")[0].args[0]), JSON.stringify(["/home/u/x.sh"]));
    }

    function test_batchMenuSaveChainUsesBarMode_data() {
        return [
            { tag: "sequential", mode: "sequential", stop: false, button: "sequentialButton" },
            { tag: "parallel", mode: "parallel", stop: true, button: "parallelButton" }
        ];
    }

    // "Save as Chain…" starts with the bar's mode and stop-on-failure, like the bar's button
    function test_batchMenuSaveChainUsesBarMode(data) {
        launchFlow.batchMode = data.mode;
        launchFlow.batchStopOnFailure = data.stop;
        const menu = launchFlow.openBatchMenu(null, 0, 0);
        compare(menu.mode, data.mode);
        menu.keys = ["/bin/tool", "/home/u/x.sh"];
        menu.trigger("saveChain");
        const f = launchFlow.smallFlyout;
        compare(f.objectName, "SaveChainFlyout");
        compare(f.mode, data.mode);
        compare(f.stopOnFailure, data.stop);
        verify(findChild(f.contentItem, data.button).checked);
        f.close();
        launchFlow.batchMode = "parallel";
        launchFlow.batchStopOnFailure = true;
    }

    function test_batchMenuLimitsAndChains() {
        const menu = createTemporaryObject(batchMenuComponent, testCase, {});
        menu.keys = new Array(65).fill("/bin/tool");
        menu.flags = { chains: ["Morning"], fileKeys: [], executableKeys: [], runningKeys: [], members: {}, inspected: 1, complete: true,
                       anyPinned: true, allPinned: true, anyHidden: false, allHidden: false };
        const entries = menu.entries();
        compare(find(entries, "runParallel").enabled, false);
        compare(find(entries, "runSequential").enabled, false);
        compare(find(entries, "saveChain").enabled, false);
        compare(fake.callsOf("launcher.codeText").filter(c => c.args[0] === "R16").length, 1);
        compare(fake.callsOf("launcher.codeText").filter(c => c.args[0] === "R13").length, 1);
        verify(!find(entries, "preset"), "no file keys: no preset entry");
        verify(!find(entries, "pinAll"));
        verify(find(entries, "unpinAll"));
        // more than 500 keys: both forms of a toggle
        menu.flags = Object.assign({}, menu.flags, { complete: false });
        const many = ids(menu.entries());
        verify(many.indexOf("pinAll") >= 0 && many.indexOf("unpinAll") >= 0);
        verify(many.indexOf("hideAll") >= 0 && many.indexOf("showAll") >= 0);
    }

    function test_batchMenuPrepareReadsRows() {
        const menu = createTemporaryObject(batchMenuComponent, testCase, {});
        menu.prepare();
        compare(fake.callsOf("items.selectedInOrder").length, 1);
        compare(menu.keys.length, 0);
    }

    // ---- DropMenu ----

    function dropMenu(urls) {
        const menu = createTemporaryObject(dropMenuComponent, testCase, { urls: urls });
        verify(menu);
        return menu;
    }

    function test_dropNoFolder() {
        fake.store.folders = [{ id: "f9", path: "/x", enabled: false }];
        const entries = dropMenu(["file:///tmp/a", "file:///tmp/b"]).entries();
        compare(entries[0].section, true);
        compare(entries[0].text, "2 files");
        compare(JSON.stringify(ids(entries)), JSON.stringify(["link", "cancel"]));
        compare(find(entries, "link").enabled, true);
    }

    function test_dropOneFolder() {
        fake.store.folders = [{ id: "f1", path: "/home/u/bin", label: "Scripts", enabled: true }];
        const menu = dropMenu(["file:///tmp/a"]);
        const entries = menu.entries();
        compare(find(entries, "copy:f1").text, "Copy into Scripts");
        compare(find(entries, "move:f1").text, "Move into Scripts");
        menu.trigger("move:f1");
        compare(JSON.stringify(fake.callsOf("addFiles")[0].args), JSON.stringify([["file:///tmp/a"], "move", "f1"]));
        menu.trigger("link");
        compare(JSON.stringify(fake.callsOf("addFiles")[1].args), JSON.stringify([["file:///tmp/a"], "link", ""]));
        menu.trigger("cancel");
        compare(fake.callsOf("addFiles").length, 2);
    }

    function test_dropThreeFolders() {
        fake.store.folders = [{ id: "f1", path: "/a/one", enabled: true }, { id: "f2", path: "/b/two", enabled: true },
                              { id: "f3", path: "/c/three", enabled: true }];
        const menu = dropMenu(["file:///tmp/a"]);
        const entries = menu.entries();
        const copyInto = find(entries, "copyInto");
        const moveInto = find(entries, "moveInto");
        compare(copyInto.children.length, 3);
        compare(moveInto.children.length, 3);
        compare(copyInto.children[1].text, "two (/b/two)");
        menu.trigger("copy:f3");
        compare(JSON.stringify(fake.callsOf("addFiles")[0].args), JSON.stringify([["file:///tmp/a"], "copy", "f3"]));
    }

    function test_dropNonLocal() {
        fake.store.folders = [{ id: "f1", path: "/home/u/bin", enabled: true }];
        const entries = dropMenu(["https://example.org/x.sh", "file:///tmp/a"]).entries();
        compare(find(entries, "link").enabled, false);
        verify(find(entries, "link").reason !== "");
        verify(find(entries, "copy:f1"));
    }

    // The bars reuse one menu for several lists. populateMenu replaces what it built
    // into that menu before, section headers included, and leaves other menus alone.
    Component {
        id: recordingMenuComponent
        QtObject {
            property var items: []
            property int sections: 0
            function addMenuItem(item) {
                items = items.concat([item]);
            }
            function removeMenuItem(item) {
                items = items.filter(i => i !== item);
            }
            function addSection(text) {
                ++sections;
            }
        }
    }

    function test_populateMenuReplaces() {
        const a = createTemporaryObject(recordingMenuComponent, testCase);
        const b = createTemporaryObject(recordingMenuComponent, testCase);
        const view = [{ id: "v1", text: "Icons" }, { section: true, text: "Sort By" }, { id: "s1", text: "Name" },
                      { separator: true }, { id: "x", text: "Tom & Jerry" }];
        const kinds = [{ id: "k0", text: "All Kinds" }, { separator: true }, { id: "k1", text: "Scripts" }];
        launchFlow.populateMenu(a, view, id => {});
        compare(a.items.length, 5);
        compare(a.sections, 0, "no section that could not be removed again");
        const header = a.items[1];
        verify(header.separator);
        compare(header.text, "Sort By");
        compare(a.items[4].text, "Tom && Jerry");
        launchFlow.populateMenu(b, kinds, id => {});
        compare(b.items.length, 3);
        compare(a.items.length, 5, "another menu is left alone");
        for (let n = 0; n < 3; ++n) {
            launchFlow.populateMenu(a, kinds, id => {});
            compare(a.items.length, 3);
            launchFlow.populateMenu(a, view, id => {});
            compare(a.items.length, 5, "nothing piles up");
        }
        compare(a.items.filter(i => i.text === "Sort By").length, 1);
        compare(a.sections, 0);
        compare(b.items.length, 3);
        let triggered = "";
        launchFlow.populateMenu(a, kinds, id => { triggered = id; });
        a.items[2].clicked();
        compare(triggered, "k1");
    }
}
