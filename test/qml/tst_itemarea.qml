// SPDX-License-Identifier: GPL-2.0-or-later
//
// The item area and the full view: the view per viewMode, the placeholders per emptyReason and for
// filter / custom group / hidden cases with their actions, cells that fill the width, the item view
// as the only scrolling element (no delegate, bar or card scrolls), background click and menu,
// drops by cfg.dropAction (link / copy / move into an enabled folder / ask → DropMenu; non-local
// and immutable refused; nothing launched), the batch bar at two selected items with its run /
// mode / stop-on-failure / R13 limit, the filter bar and tab visibility rules, chips moving into
// the tab row, typing to search and Esc.

import QtQuick
import QtTest
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.components as PlasmaComponents3
import org.kde.kirigami as Kirigami

import "../../package/contents/ui"
import "../../package/contents/ui/layout.js" as L
import "../../package/contents/ui/views"
import "fakes"

TestCase {
    id: testCase
    name: "ItemArea"
    width: 640
    height: 480
    visible: true
    when: windowShown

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
        id: fakePlasmoidItem // not "plasmoidItem": inside LaunchFlow and LaunchboxView that names their own property (a binding loop)
        property bool expanded: false
        property var fullRepresentationItem: null
        property var compactRepresentationItem: null
    }

    LaunchFlow {
        id: launchFlow
        instance: fake
        plasmoidItem: fakePlasmoidItem
        popupMenus: false
        inPanel: false
        immutable: false
        cfg: ({})
    }

    Component {
        id: areaComponent
        ItemArea {
            width: 600
            height: 400
            instance: fake
            flow: launchFlow
            immutable: false
        }
    }

    Component {
        id: viewComponent
        LaunchboxView {
            width: 640
            height: 480
            instance: fake
            flow: launchFlow
            plasmoidItem: fakePlasmoidItem
            immutable: false
        }
    }

    function rows(n) {
        const out = [];
        for (let i = 0; i < n; ++i) {
            out.push({ key: "/bin/item" + i, name: "Item " + i, path: "/bin/item" + i });
        }
        return out;
    }

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.ready = true;
        fake.model.available = true;
        fake.setItems(rows(30));
        fake.model.selectedCount = 0;
        fake.items.selectedVisibleCount = 0;
        fake.items.filterText = "";
        fake.items.kindFilter = [];
        fake.items.matchCounts = {};
        fake.scanning = false;
        fake.emptyReason = "";
        fake.currentTab = "all";
        fake.model.tabs = [];
        fake.store.folders = [];
        fake.store.readOnly = false;
        fake.errorText = "";
        fake.runs.runningCount = 0;
        fake.runs.finishedCount = 0;
        fake.launcher.pending = [];
        fake.folderProblems = [];
        fake.resetCalls();
    }

    function cleanup() {
        for (const f of [launchFlow.logFlyout, launchFlow.historyFlyout, launchFlow.runningFlyout, launchFlow.infoFlyout, launchFlow.smallFlyout]) {
            if (f) {
                f.close();
            }
        }
        // flyouts are windows of their own: give the focus back to the test window
        testCase.Window.window.requestActivate();
        tryVerify(() => testCase.Window.window.active);
    }

    function makeArea(cfg) {
        const area = createTemporaryObject(areaComponent, testCase, { cfg: cfg || { viewMode: "grid" } });
        verify(area);
        return area;
    }

    function test_viewChoice_data() {
        return [
            { tag: "grid", mode: "grid", tiles: false, list: false },
            { tag: "tiles", mode: "tiles", tiles: true, list: false },
            { tag: "list", mode: "list", tiles: false, list: true },
            { tag: "unknown → grid", mode: "mosaic", tiles: false, list: false }
        ];
    }

    function test_viewChoice(data) {
        const area = makeArea({ viewMode: data.mode });
        tryVerify(() => area.view !== null);
        compare(area.view.objectName, "itemView");
        compare(area.view.tiles === undefined, data.list);
        if (!data.list) {
            compare(area.view.tiles, data.tiles);
        }
        compare(area.view.model, fake.items);
    }

    function test_fillsWidth_data() {
        return [{ tag: "grid", mode: "grid" }, { tag: "tiles", mode: "tiles" }, { tag: "list", mode: "list" }];
    }

    function test_fillsWidth(data) {
        const area = makeArea({ viewMode: data.mode });
        tryVerify(() => area.view !== null && area.view.count === 30);
        for (const w of [200, 333, 599]) {
            area.width = w;
            const v = area.view;
            compare(v.width, w);
            // The cells fill the width up to the overlaid scroll bar, never under it.
            const bar = findChild(v, "verticalScrollBar");
            const usable = w - (bar && bar.visible ? bar.width : 0);
            tryCompare(v, "scrollBarReserve", bar && bar.visible ? bar.width : 0);
            compare(v.cellWidth * v.columns <= usable, true);
            verify(usable - v.cellWidth * v.columns < v.columns, "cells fill the width " + w);
            if (data.mode === "list" && v.itemAtIndex(0)) {
                verify(v.itemAtIndex(0).width <= usable);
            }
            compare(v.contentWidth <= w + 1 || v.contentWidth === -1, true);
            compare(v.flickableDirection, Flickable.VerticalFlick);
        }
    }

    // Every Flickable under the view root: only the item view scrolls.
    function flickables(item, out) {
        if (!item) {
            return out;
        }
        if (item.flickableDirection !== undefined && item.contentHeight !== undefined) {
            out.push(item);
        }
        for (let i = 0; i < item.children.length; ++i) {
            flickables(item.children[i], out);
        }
        return out;
    }

    function test_onlyItemAreaScrolls() {
        fake.model.tabs = [{ id: "all", type: "all", name: "All", icon: "view-list-icons", count: 30, editable: false },
                           { id: "group:a", type: "group", name: "A", icon: "tag", count: 0, editable: true }];
        fake.model.selectedCount = 2;
        const view = createTemporaryObject(viewComponent, testCase, { cfg: { viewMode: "grid", showFilterBar: true } });
        verify(view);
        tryVerify(() => view.itemArea.view !== null && view.itemArea.view.count === 30);
        const all = flickables(view, []);
        const scrolling = all.filter(f => f.contentHeight > f.height + 1 && f.visible && f.interactive !== false || (f.visible && f.contentHeight > f.height + 1));
        compare(scrolling.length, 1, "only one scrolling element");
        compare(scrolling[0], view.itemArea.view);
        // the item area takes the rest of the height, the bars their implicit height
        verify(view.itemArea.height > view.height / 2);
        verify(view.batchBar.visible);
        verify(view.batchBar.height <= view.batchBar.implicitHeight + 1);
    }

    function test_placeholders_data() {
        return [
            { tag: "not ready", ready: false, reason: "", count: 30, filter: "", tab: "all", expect: "busy" },
            { tag: "no folders", ready: true, reason: "no-folders", count: 0, filter: "", tab: "all", expect: "no-folders", icon: "folder-add", text: "Add your scripts and programs" },
            { tag: "scanning", ready: true, reason: "scanning", count: 0, filter: "", tab: "all", expect: "scanning" },
            { tag: "nothing found", ready: true, reason: "nothing-found", count: 0, filter: "", tab: "all", expect: "nothing-found", icon: "edit-none", text: "No programs found" },
            { tag: "no matches", ready: true, reason: "", count: 0, filter: "zz", tab: "all", expect: "no-matches", icon: "edit-find", text: "No matches for “zz”" },
            { tag: "empty group", ready: true, reason: "", count: 0, filter: "", tab: "group:a1", expect: "empty-group", icon: "tag", text: "This group is empty" },
            { tag: "all hidden", ready: true, reason: "", count: 0, filter: "", tab: "all", expect: "all-hidden", icon: "view-hidden", text: "Every item here is hidden" },
            { tag: "items", ready: true, reason: "", count: 30, filter: "", tab: "all", expect: "" }
        ];
    }

    function test_placeholders(data) {
        fake.ready = data.ready;
        fake.emptyReason = data.reason;
        fake.setItems(rows(data.count));
        fake.items.filterText = data.filter;
        fake.currentTab = data.tab;
        const area = makeArea();
        compare(area.placeholderReason, data.expect);
        const placeholder = findChild(area, "placeholder");
        verify(placeholder);
        if (data.icon) {
            verify(findChild(area, "placeholderColumn").visible);
            compare(placeholder.iconName, data.icon);
            compare(placeholder.text, data.expect === "no-matches" ? "<html>" + data.text + "</html>" : data.text);
        }
        if (data.expect === "busy") {
            verify(findChild(area, "busyIndicator").visible);
        }
        if (data.expect === "scanning") {
            // The indicator sits above the message instead of over its text.
            const busy = findChild(area, "scanningIndicator");
            verify(busy.visible);
            verify(!findChild(area, "busyIndicator").visible);
            tryVerify(() => busy.y + busy.height <= placeholder.y);
        }
        if (data.expect === "") {
            verify(!findChild(area, "placeholderColumn").visible);
            verify(area.view.visible);
        }
    }

    function test_placeholderActions() {
        fake.emptyReason = "no-folders";
        fake.setItems([]);
        const spy = createTemporaryObject(spyComponent, testCase, { target: launchFlow, signalName: "configureRequested" });
        let area = makeArea();
        compare(findChild(area, "placeholder").helpfulAction, null);
        findChild(area, "addFoldersButton").action.trigger();
        compare(spy.count, 1);
        verify(findChild(area, "addFilesButton").visible);
        tryVerify(() => findChild(area, "addFoldersButton").width === findChild(area, "addFilesButton").width);
        area.immutable = true;
        verify(!findChild(area, "addFilesButton").visible);
        verify(findChild(area, "addFoldersButton").visible);

        fake.emptyReason = "";
        fake.items.filterText = "zz";
        fake.currentTab = "group:a1";
        fake.items.matchCounts = { all: 3, "group:a1": 0 };
        area = makeArea();
        compare(findChild(area, "placeholder").explanation, "3 matches in other tabs");
        findChild(area, "placeholder").helpfulAction.trigger();
        compare(fake.currentTab, "all");

        // nothing to show in other tabs, or no tabs at all: no such button
        fake.currentTab = "group:a1";
        fake.items.matchCounts = { all: 0 };
        compare(findChild(area, "placeholder").helpfulAction, null);
        fake.items.matchCounts = { all: 3 };
        verify(findChild(area, "placeholder").helpfulAction !== null);
        area.cfg = { viewMode: "grid", showTabs: false };
        compare(findChild(area, "placeholder").helpfulAction, null);
        compare(findChild(area, "placeholder").explanation, "");
    }

    // The kind filter hides everything: said so, with the way back.
    function test_noKindMatches_data() {
        return [{ tag: "all", tab: "all" }, { tag: "group", tab: "group:a1" }];
    }

    function test_noKindMatches(data) {
        fake.setItems([]);
        fake.currentTab = data.tab;
        fake.items.kindFilter = ["jar"];
        const area = makeArea();
        const placeholder = findChild(area, "placeholder");
        compare(area.placeholderReason, "no-kind-matches");
        compare(placeholder.text, "No items of the chosen kinds");
        compare(placeholder.iconName, "view-filter");
        compare(placeholder.helpfulAction.text, "Show All Kinds");
        fake.items.filterText = "zz";
        compare(area.placeholderReason, "no-matches", "the text comes first");
        fake.items.filterText = "";
        placeholder.helpfulAction.trigger();
        compare(fake.items.kindFilter.length, 0);
        compare(area.placeholderReason, data.tab === "all" ? "all-hidden" : "empty-group");
    }

    // The first-run message fits the widget from its minimum size (12 × 10 grid units, main.qml)
    // up: the title and both buttons stay inside the widget, side by side only when both fit.
    function test_firstRunFitsSmallWidgets_data() {
        return [[12, 10], [12, 12], [12, 14], [12, 20], [16, 10], [28, 22]].map(s => ({ tag: s[0] + "x" + s[1], w: s[0], h: s[1] }));
    }

    function test_firstRunFitsSmallWidgets(data) {
        fake.emptyReason = "no-folders";
        fake.setItems([]);
        const view = createTemporaryObject(viewComponent, testCase, { cfg: { viewMode: "grid" },
                                                                      width: data.w * Kirigami.Units.gridUnit, height: data.h * Kirigami.Units.gridUnit });
        verify(view);
        waitForRendering(view);
        const inside = (item) => {
            const r = item.mapToItem(view, 0, 0, item.width, item.height);
            return r.x >= -0.5 && r.y >= -0.5 && r.x + r.width <= view.width + 0.5 && r.y + r.height <= view.height + 0.5;
        };
        const folders = findChild(view, "addFoldersButton");
        const files = findChild(view, "addFilesButton");
        tryVerify(() => folders.width > 0 && files.width > 0);
        verify(inside(folders), "Add Folder… inside the widget");
        verify(inside(files), "Add Files… inside the widget");
        verify(inside(findChild(view, "placeholder")), "the title inside the widget");
        const twoColumns = findChild(view, "emptyButtons").columns === 2;
        verify(twoColumns === (Math.abs(folders.y - files.y) < 1), "side by side only in two columns");
        // the icon follows iconName itself: Plasma 6.3's message keeps a null source visible
        const ph = findChild(view, "placeholder");
        let icons = 0;
        for (const c of ph.children) {
            if (c && c.isMask !== undefined && c.fallback !== undefined && c.placeholder !== undefined) {
                ++icons;
                compare(c.visible, ph.iconName !== "", "icon shown only with an icon name");
            }
        }
        compare(icons, 1);
        // the explanation keeps a grid unit to the widget's sides, like the centred title
        const column = findChild(view, "placeholderColumn");
        const r = column.mapToItem(view, 0, 0, column.width, column.height);
        verify(r.x >= Kirigami.Units.gridUnit - 0.5 && r.x + r.width <= view.width - Kirigami.Units.gridUnit + 0.5, "side margins");
    }

    function test_backgroundClick() {
        fake.setItems(rows(2));
        const area = makeArea();
        tryVerify(() => area.view !== null && area.view.count === 2);
        mouseClick(area, area.width - 5, area.height - 5);
        compare(fake.callsOf("items.clearSelection").length, 1);
        mouseClick(area, area.width - 5, area.height - 5, Qt.RightButton);
        verify(launchFlow.currentMenu);
        compare(launchFlow.currentMenu.mode, "area");
        compare(fake.callsOf("launcher.launch").length, 0);
    }

    function test_drop_data() {
        return [
            { tag: "link", cfg: { dropAction: "link" }, urls: ["file:///tmp/a.sh"], call: ["file:///tmp/a.sh"], how: "link", folder: "" },
            { tag: "copy into folder", cfg: { dropAction: "copy", dropFolderId: "f1" }, urls: ["file:///tmp/a.sh"], how: "copy", folder: "f1" },
            { tag: "move into folder", cfg: { dropAction: "move", dropFolderId: "f1" }, urls: ["file:///tmp/a.sh"], how: "move", folder: "f1" },
            { tag: "copy, unknown folder → ask", cfg: { dropAction: "copy", dropFolderId: "nope" }, urls: ["file:///tmp/a.sh"], how: "", menu: true },
            { tag: "copy, disabled folder → ask", cfg: { dropAction: "copy", dropFolderId: "f2" }, urls: ["file:///tmp/a.sh"], how: "", menu: true },
            { tag: "ask", cfg: { dropAction: "ask" }, urls: ["file:///tmp/a.sh"], how: "", menu: true },
            { tag: "unknown → ask", cfg: { dropAction: "bogus" }, urls: ["file:///tmp/a.sh"], how: "", menu: true }
        ];
    }

    function test_drop(data) {
        fake.store.folders = [{ id: "f1", path: "/home/u/bin", enabled: true }, { id: "f2", path: "/opt/x", enabled: false }];
        const area = makeArea(data.cfg);
        area.dropUrls(data.urls, 10, 10);
        const adds = fake.callsOf("addFiles");
        if (data.menu) {
            compare(adds.length, 0);
            verify(launchFlow.currentMenu);
            compare(JSON.stringify(launchFlow.currentMenu.urls), JSON.stringify(data.urls));
        } else {
            compare(adds.length, 1);
            compare(adds[0].args[1], data.how);
            compare(adds[0].args[2], data.folder);
        }
        compare(fake.callsOf("launcher.launch").length, 0, "nothing is launched by a drop");
        compare(fake.callsOf("requestLaunch").length, 0);
    }

    function test_dropRefused() {
        const area = makeArea({ dropAction: "link" });
        area.immutable = true;
        area.dropUrls(["file:///tmp/a"], 1, 1);
        compare(fake.callsOf("addFiles").length, 0);
        area.immutable = false;
        fake.ready = false;
        area.dropUrls(["file:///tmp/a"], 1, 1);
        compare(fake.callsOf("addFiles").length, 0);
        fake.ready = true;
        verify(!area.acceptsExternal({ hasUrls: false, urls: [] }));
        verify(area.acceptsExternal({ hasUrls: true, urls: ["file:///x"] }));
    }

    // ---- full view ----

    function makeView(cfg) {
        const view = createTemporaryObject(viewComponent, testCase, { cfg: cfg || { viewMode: "grid" } });
        verify(view);
        tryVerify(() => view.itemArea.view !== null);
        return view;
    }

    // Modules of version 1.0.0 do not rebuild themselves: a note says so until it is closed.
    function test_outdatedModules() {
        const view = makeView();
        const message = findChild(view, "outdatedMessage");
        verify(!message.visible);
        view.modulesOutdated = true;
        verify(message.visible);
        verify(/git pull.*install\.sh/.test(message.text), message.text);
        compare(message.actions.length, 1);
        message.visible = false; // what the close button does
        waitForRendering(view);
        verify(!message.visible);
    }

    function test_batchBar() {
        // The bar shows the flow's session state, which follows the settings (the bar does not
        // overwrite the flow's bindings to cfg at load).
        launchFlow.cfg = { batchMode: "sequential", batchStopOnFailure: true };
        const view = makeView({ viewMode: "grid", batchMode: "sequential", batchStopOnFailure: true });
        compare(launchFlow.batchMode, "sequential");
        launchFlow.cfg = { batchMode: "parallel", batchStopOnFailure: true };
        compare(view.batchBar.mode, "parallel", "a settings change still applies");
        launchFlow.cfg = { batchMode: "sequential", batchStopOnFailure: true };
        verify(!view.batchBar.visible);
        fake.model.selectedCount = 2;
        fake.items.selectedVisibleCount = 1;
        verify(view.batchBar.visible);
        compare(findChild(view.batchBar, "selectedLabel").text, "2 selected");
        verify(findChild(view.batchBar, "notShownLabel").visible);
        compare(findChild(view.batchBar, "notShownLabel").text, "1 not shown here");
        compare(view.batchBar.mode, "sequential");
        verify(findChild(view.batchBar, "stopOnFailureBox").visible);
        compare(findChild(view.batchBar, "stopOnFailureBox").Accessible.name, "Stop at the first failure");
        compare(findChild(view.batchBar, "parallelButton").text, "All at Once");
        findChild(view.batchBar, "runButton").clicked();
        const runs = fake.callsOf("batches.runBatch");
        compare(runs.length, 1);
        compare(runs[0].args[1].mode, "sequential");
        compare(runs[0].args[1].stopOnFailure, true);
        compare(runs[0].args[1].source, "ui");
        findChild(view.batchBar, "parallelButton").clicked();
        compare(view.batchBar.mode, "parallel");
        compare(launchFlow.batchMode, "parallel", "shared with the batch menu");
        verify(!findChild(view.batchBar, "stopOnFailureBox").visible);
        findChild(view.batchBar, "clearButton").clicked();
        compare(fake.callsOf("items.clearSelection").length, 1);
        findChild(view.batchBar, "moreButton").clicked();
        verify(launchFlow.currentMenu && launchFlow.currentMenu.keys !== undefined);
        // more than 64: Run is disabled
        fake.model.selectedCount = 65;
        verify(!findChild(view.batchBar, "runButton").enabled);
        view.batchBar.run();
        compare(fake.callsOf("batches.runBatch").length, 1);
        // mode is session state, never written
        compare(view.cfg.batchMode, "sequential");
        launchFlow.cfg = ({});
    }

    // The longest texts (sequential mode) never push a button out of the bar.
    function test_batchBarFits_data() {
        return [24, 28, 32, 40].map(w => ({ tag: w + " grid units", w: w }));
    }

    function test_batchBarFits(data) {
        launchFlow.batchMode = "sequential";
        const view = createTemporaryObject(viewComponent, testCase, { cfg: { viewMode: "grid" }, width: data.w * Kirigami.Units.gridUnit });
        verify(view);
        fake.model.selectedCount = 12;
        verify(!view.batchBar.compact);
        verify(findChild(view.batchBar, "stopOnFailureBox").visible);
        const clear = findChild(view.batchBar, "clearButton");
        tryVerify(() => clear.width > 0 && clear.mapToItem(view, clear.width, 0).x <= view.width + 0.5);
    }

    function test_batchStartedClearsSelection() {
        const view = makeView();
        fake.model.selectedCount = 2;
        launchFlow.runBatch(["/bin/item1", "/bin/item2"], "parallel", false);
        // the fake returns "" as batch id; simulate the runner's id
        fake.batches.batchStarted("other");
        compare(fake.callsOf("items.clearSelection").length, 0, "only batches started here");
    }

    function test_filterBarVisibility() {
        fake.model.tabs = [{ id: "all", type: "all", name: "All", icon: "", count: 30, editable: false },
                           { id: "group:a", type: "group", name: "A", icon: "tag", count: 0, editable: true }];
        let view = makeView({ viewMode: "grid", showFilterBar: false, showTabs: true });
        verify(view.tabsVisible);
        verify(!view.filterBar.visible, "no search field, no chips: no filter row");
        fake.runs.runningCount = 2;
        verify(view.chipsInTabs);
        verify(!view.filterBar.visible, "chips move to the tab row instead of a row of their own");
        compare(findChild(view.groupTabs, "trailingSlot").visible, true);
        compare(view.filterBar.chips.parent, findChild(view.groupTabs, "trailingSlot"));
        fake.items.filterText = "x";
        verify(view.filterBar.visible);
        compare(view.filterBar.chips.parent, findChild(view.filterBar, "chipSlot"));
    }

    // Without a tab row and without the search field, the chips still get a row of their own
    // (the pending chip is the way back to a desktop flyout that lost focus).
    function test_chipsWithoutTabs_data() {
        const twoTabs = [{ id: "all", type: "all", name: "All", icon: "", count: 30, editable: false },
                         { id: "group:a", type: "group", name: "A", icon: "tag", count: 0, editable: true }];
        const oneTab = [{ id: "all", type: "all", name: "All", icon: "", count: 30, editable: false }];
        const out = [];
        for (const t of [{ name: "tabs off", tabs: twoTabs, showTabs: false }, { name: "one tab", tabs: oneTab, showTabs: true }]) {
            for (const chip of ["runningChip", "recentChip", "pendingChip", "problemsChip"]) {
                out.push({ tag: t.name + ", " + chip, tabs: t.tabs, showTabs: t.showTabs, chip: chip });
            }
        }
        return out;
    }

    function test_chipsWithoutTabs(data) {
        fake.model.tabs = data.tabs;
        const view = makeView({ viewMode: "grid", showFilterBar: false, showTabs: data.showTabs });
        verify(!view.tabsVisible);
        verify(!view.chipsInTabs);
        verify(!view.filterBar.visible, "no search field, no chips: no filter row");
        if (data.chip === "runningChip") {
            fake.runs.runningCount = 2;
        } else if (data.chip === "recentChip") {
            fake.runs.finishedCount = 1;
        } else if (data.chip === "pendingChip") {
            fake.launcher.pending = [{ requestId: "q1", type: "args", key: "/bin/item1", name: "Item 1" }];
        } else {
            fake.folderProblems = [{ folderId: "f1", label: "bin", code: "missing", message: "Folder not found" }];
        }
        verify(view.filterBar.hasChips);
        verify(view.filterBarVisible);
        verify(view.filterBar.visible, "the chips get a row of their own");
        verify(!view.filterBar.searchVisible, "the search field stays hidden");
        compare(view.filterBar.chips.parent, findChild(view.filterBar, "chipSlot"));
        verify(findChild(view.filterBar, data.chip).visible);
        if (data.chip === "pendingChip") {
            findChild(view.filterBar, "pendingChip").clicked();
            compare(fake.callsOf("launcher.reopen")[0].args[0], "q1");
        }
        fake.runs.runningCount = 0;
        fake.runs.finishedCount = 0;
        fake.launcher.pending = [];
        fake.folderProblems = [];
        verify(!view.filterBar.visible, "the row goes away with the last chip");
    }

    function test_singleTabHidden() {
        fake.model.tabs = [{ id: "all", type: "all", name: "All", icon: "", count: 30, editable: false }];
        const view = makeView({ viewMode: "grid", showTabs: true });
        verify(!view.tabsVisible);
    }

    function test_messages() {
        const view = makeView();
        const readOnly = findChild(view, "readOnlyMessage");
        const error = findChild(view, "errorMessage");
        verify(!readOnly.visible);
        verify(!error.visible);
        fake.store.readOnly = true;
        fake.store.errorText = "Written by a newer version";
        verify(readOnly.visible);
        compare(readOnly.text, "<html>Written by a newer version</html>");
        fake.errorText = "Scan failed";
        verify(error.visible);
        error.visible = false;      // the close button
        verify(!error.visible);
        fake.errorText = "Another error";
        verify(error.visible);
        // closed, gone, and back with the same text: a new occurrence
        error.visible = false;
        verify(!error.visible);
        fake.errorText = "";
        fake.errorText = "Another error";
        verify(error.visible);
        compare(readOnly.actions[0].text, "Configure…");
    }

    function test_failedFileOperation() {
        const view = makeView();
        const message = findChild(view, "fileErrorMessage");
        verify(!message.visible);
        fake.fileOperationFailed("make-executable", ["/bin/item1"], "Cannot make <b>item1</b> executable");
        verify(message.visible);
        compare(message.text, L.plainForAutoText("Cannot make <b>item1</b> executable"));
        message.visible = false;    // the close button
        verify(!message.visible);
        compare(launchFlow.fileErrorText, "");
        fake.fileOperationFailed("make-executable", ["/bin/item1"], "Cannot make <b>item1</b> executable");
        verify(message.visible, "the same error again");
        message.visible = false;
    }

    function test_typingStartsSearch() {
        const view = makeView({ viewMode: "grid", showFilterBar: false });
        view.itemArea.focusView();
        verify(!view.filterBar.searchVisible);
        keyClick(Qt.Key_B);
        verify(view.filterBar.searchVisible);
        compare(fake.items.filterText, "b");
        keyClick(Qt.Key_C);
        compare(fake.items.filterText, "bc");
        // the field follows the filter also after the search was started by typing
        const field = findChild(view.filterBar, "searchField");
        compare(field.text, "bc");
        keyClick(Qt.Key_Down);
        verify(view.itemArea.view.activeFocus);
        keyClick(Qt.Key_Escape);
        compare(fake.items.filterText, "");
        compare(field.text, "");
        tryVerify(() => !view.filterBar.searchVisible, 1000, "the switched-off field goes away with the text");
        keyClick(Qt.Key_X);
        compare(fake.items.filterText, "x");
        compare(field.text, "x");
        // Esc in the field keeps it in step too
        keyClick(Qt.Key_Escape);
        compare(field.text, "");
        verify(field.visible && field.activeFocus);
        fake.items.filterText = "from elsewhere";
        compare(field.text, "from elsewhere");
    }

    // The switched-off search bar, shown for a moment: its buttons can be used.
    function test_hiddenSearchBarButtons_data() {
        return [{ tag: "kind", button: "kindFilterButton" }, { tag: "view", button: "viewMenuButton" }];
    }

    function test_hiddenSearchBarButtons(data) {
        const view = makeView({ viewMode: "grid", showFilterBar: false });
        view.itemArea.focusView();
        keyClick(Qt.Key_F, Qt.ControlModifier);
        const field = findChild(view.filterBar, "searchField");
        verify(field.visible && field.activeFocus);
        const button = findChild(view.filterBar, data.button);
        waitForRendering(view);
        const spy = createTemporaryObject(spyComponent, testCase, { target: button, signalName: "clicked" });
        mousePress(button);
        wait(50);
        verify(button.visible, "the bar stays while one of its buttons is pressed");
        mouseRelease(button);
        compare(spy.count, 1);
        verify(field.visible);
        view.itemArea.focusView();
        tryVerify(() => !view.filterBar.searchVisible, 1000, "the focus left the bar");
    }

    // A kind filter is never active without the bar that shows it.
    function test_kindFilterShowsBar() {
        const view = makeView({ viewMode: "grid", showFilterBar: false });
        verify(!view.filterBar.searchVisible);
        fake.items.kindFilter = ["shell"];
        verify(findChild(view.filterBar, "kindFilterButton").visible);
        verify(findChild(view.filterBar, "kindFilterButton").checked);
        fake.items.kindFilter = [];
        verify(!view.filterBar.searchVisible);
    }

    // The panel popup opens: main.qml calls focusOpened().
    function test_focusOpened() {
        let view = makeView({ viewMode: "grid", showFilterBar: true });
        view.focusOpened();
        verify(findChild(view.filterBar, "searchField").activeFocus);
        view.destroy();
        view = makeView({ viewMode: "grid", showFilterBar: false });
        view.focusOpened();
        wait(20);
        verify(!view.filterBar.searchVisible, "a search bar that is switched off stays hidden");
        verify(view.itemArea.activeFocus);
        compare(view.itemArea.view.currentIndex, -1, "nothing is chosen for Enter");
        keyClick(Qt.Key_Return);
        compare(fake.callsOf("launcher.launch").length, 0);
        keyClick(Qt.Key_B);
        verify(view.filterBar.searchVisible, "typing still searches");
        compare(fake.items.filterText, "b");
    }

    // Enter starts the first match of a search; without a text it only goes to the items.
    function test_enterInSearchField() {
        const view = makeView({ viewMode: "grid", showFilterBar: true });
        const field = findChild(view.filterBar, "searchField");
        field.forceActiveFocus();
        keyClick(Qt.Key_Return);
        compare(fake.callsOf("launcher.launch").length, 0);
        verify(view.itemArea.view.activeFocus);
        compare(view.itemArea.view.currentIndex, 0);
        field.forceActiveFocus();
        keyClick(Qt.Key_I);
        keyClick(Qt.Key_Return);
        compare(fake.callsOf("launcher.launch").length, 1);
        compare(fake.callsOf("launcher.launch")[0].args[0], "/bin/item0");
    }

    function test_ctrlF() {
        const view = makeView({ viewMode: "grid", showFilterBar: true });
        view.itemArea.focusView();
        keyClick(Qt.Key_F, Qt.ControlModifier);
        verify(findChild(view.filterBar, "searchField").activeFocus);
    }

    function test_searchKeys() {
        const view = makeView({ viewMode: "grid", showFilterBar: true });
        const field = findChild(view.filterBar, "searchField");
        field.forceActiveFocus();
        keyClick(Qt.Key_A);
        compare(fake.items.filterText, "a");
        keyClick(Qt.Key_Escape);
        compare(field.text, "");
        compare(fake.items.filterText, "");
        keyClick(Qt.Key_Down);
        verify(view.itemArea.view.activeFocus);
    }

    function test_registersWithFlow() {
        const view = makeView();
        compare(launchFlow.view, view);
    }


    // ---- tabs ----

    function tabsFixture() {
        fake.model.tabs = [{ id: "all", type: "all", name: "All", icon: "view-list-icons", count: 30, editable: false },
                           { id: "group:g1", type: "group", name: "Work", icon: "tag", count: 2, editable: true },
                           { id: "folder:f1", type: "folder", name: "bin", icon: "folder", count: 28, editable: false },
                           { id: "kind:shell", type: "kind", name: "", kindId: "shell", icon: "", count: 5, editable: false }];
        fake.store.groups = [{ id: "g1", name: "Work", icon: "tag" }, { id: "g2", name: "Games", icon: "" }];
        fake.store.folders = [{ id: "f1", path: "/home/u/bin", enabled: true }];
    }

    function test_tabs() {
        tabsFixture();
        fake.folderProblems = [{ folderId: "f1", label: "bin", code: "missing", message: "Folder not found" }];
        const view = makeView({ viewMode: "grid", showTabs: true, showAllTab: true });
        const tabs = view.groupTabs;
        compare(tabs.visibleTabs.length, 4);
        compare(findChild(tabs, "tab-kind:shell").Accessible.name, "Shell script");
        compare(tabs.tabIcon(tabs.visibleTabs[3]), "application-x-shellscript");
        compare(tabs.tabIcon(tabs.visibleTabs[2]), "dialog-warning", "folder with a problem");
        verify(findChild(tabs, "tab-all").checked);
        findChild(tabs, "tab-group:g1").clicked();
        compare(fake.currentTab, "group:g1", "a click selects the tab");
        verify(findChild(tabs, "tab-group:g1").checked);
        // with a filter: match counts, tabs without matches dimmed but shown
        fake.items.filterText = "x";
        fake.items.matchCounts = { all: 3, "group:g1": 0, "folder:f1": 3, "kind:shell": 1 };
        compare(findChild(tabs, "tab-folder:f1").Accessible.name, "bin (3)");
        compare(findChild(tabs, "tab-group:g1").opacity, 0.6);
        compare(findChild(tabs, "tab-folder:f1").opacity, 1);
        // A tab whose name does not fit its share shows only its icon, never a name broken
        // mid-word; with room the names come back.
        fake.items.filterText = "";
        const shell = findChild(tabs, "tab-kind:shell");
        view.width = 260;
        tryVerify(() => shell.display === PlasmaComponents3.AbstractButton.IconOnly);
        verify(shell.width < shell.fullWidth);
        view.width = 900;
        tryVerify(() => shell.display === PlasmaComponents3.AbstractButton.TextBesideIcon);
        verify(shell.width >= shell.fullWidth);
    }

    function test_tabsAllHidden() {
        tabsFixture();
        fake.currentTab = "all";
        const view = makeView({ viewMode: "grid", showTabs: true, showAllTab: false });
        compare(view.groupTabs.visibleTabs.length, 3);
        tryCompare(fake, "currentTab", "group:g1", 1000, "the first shown tab");
    }

    // The remembered folder tab is not listed before the first scan: it is kept (ui.json).
    function test_rememberedTabSurvivesTheScan() {
        const allTab = { id: "all", type: "all", name: "All", icon: "", count: 0, editable: false };
        const folderTab = { id: "folder:f1", type: "folder", name: "bin", icon: "folder", count: 3, editable: false };
        fake.currentTab = "folder:f1";
        fake.model.tabs = [allTab];
        fake.model.available = false;
        fake.scanning = true;
        const view = makeView({ viewMode: "grid", showTabs: true });
        wait(20);
        compare(fake.currentTab, "folder:f1");
        fake.model.available = true;        // the first of two folders is done
        wait(20);
        compare(fake.currentTab, "folder:f1");
        fake.model.tabs = [allTab, folderTab];
        fake.scanning = false;
        wait(20);
        compare(fake.currentTab, "folder:f1");
        verify(findChild(view.groupTabs, "tab-folder:f1").checked);
        // a tab that is still missing when a scan ends is really gone
        fake.scanning = true;
        fake.model.tabs = [allTab];
        wait(20);
        compare(fake.currentTab, "folder:f1");
        fake.scanning = false;
        tryCompare(fake, "currentTab", "all");
    }

    function test_tabMenus() {
        tabsFixture();
        const view = makeView({ viewMode: "grid", showTabs: true });
        const tabs = view.groupTabs;
        const ids = entries => entries.filter(e => e.id).map(e => e.id);
        const group = tabs.visibleTabs[1];
        compare(JSON.stringify(ids(tabs.tabMenuEntries(group))),
                JSON.stringify(["rename", "changeIcon", "moveLeft", "moveRight", "removeGroup", "newGroup"]));
        compare(tabs.tabMenuEntries(group).find(e => e.id === "moveLeft").enabled, false);
        tabs.triggerTabEntry(group, "moveRight");
        compare(JSON.stringify(fake.callsOf("store.moveGroup")[0].args), JSON.stringify([0, 1]));
        tabs.triggerTabEntry(group, "removeGroup");
        compare(fake.callsOf("store.removeGroup").length, 0, "asks first");
        launchFlow.smallFlyout.accept();
        compare(fake.callsOf("store.removeGroup")[0].args[0], "g1");
        tabs.triggerTabEntry(group, "rename");
        compare(launchFlow.smallFlyout.objectName, "GroupFlyout");
        compare(launchFlow.smallFlyout.groupId, "g1");
        compare(launchFlow.smallFlyout.title, "Edit Group");
        compare(launchFlow.smallFlyout.initialFocusItem.objectName, "groupNameField");
        tabs.triggerTabEntry(group, "changeIcon");
        compare(launchFlow.smallFlyout.title, "Edit Group");
        compare(launchFlow.smallFlyout.initialFocusItem.objectName, "iconButton", "the icon comes first");
        launchFlow.smallFlyout.close();
        const folder = tabs.visibleTabs[2];
        fake.folderProblems = [{ folderId: "f1", label: "bin", code: "missing", message: "Folder not found" }];
        const folderEntries = tabs.tabMenuEntries(folder);
        compare(JSON.stringify(ids(folderEntries)), JSON.stringify(["rescan", "openFolder", "problem", "newGroup"]));
        compare(folderEntries.find(e => e.id === "problem").enabled, false);
        tabs.triggerTabEntry(folder, "rescan");
        compare(fake.callsOf("rescan")[0].args[0], "f1");
        tabs.triggerTabEntry(folder, "openFolder");
        compare(fake.callsOf("openUrl")[0].args[0], "file:///home/u/bin");
        fake.store.folders = [{ id: "f1", path: "/home/u/C# tools?", enabled: true }];
        tabs.triggerTabEntry(folder, "openFolder");
        compare(fake.callsOf("openUrl")[1].args[0], "file:///home/u/C%23%20tools%3F");
        // immutable: no tab menu at all, not even on folder tabs
        tabs.immutable = true;
        compare(JSON.stringify(ids(tabs.tabMenuEntries(group))), JSON.stringify([]));
        compare(tabs.tabMenuEntries(folder).length, 0);
        verify(!findChild(tabs, "newGroupButton").visible);
    }

    function test_dropOnTabs() {
        tabsFixture();
        const view = makeView({ viewMode: "grid", showTabs: true });
        const tabs = view.groupTabs;
        verify(tabs.dropOnTab(tabs.visibleTabs[1], ["/bin/item1", "/bin/item2"]));
        compare(JSON.stringify(fake.callsOf("items.moveToGroup")[0].args), JSON.stringify([["/bin/item1", "/bin/item2"], "group:g1", -1]));
        verify(!tabs.dropOnTab(tabs.visibleTabs[2], ["/bin/item1"]), "only custom groups take drops");
        verify(!tabs.dropOnTab(tabs.visibleTabs[0], ["/bin/item1"]));
        compare(fake.callsOf("items.moveToGroup").length, 1);
        // only internal drags of this instance
        const d = view.itemArea.view.itemAtIndex(0);
        compare(JSON.stringify(tabs.internalKeys({ source: d })), JSON.stringify(["/bin/item0"]));
        compare(tabs.internalKeys({ source: null, hasUrls: true }), null);
    }

    // A tab opens after 700 ms of hovering, not after a drag only passed over it.
    function test_dragOverTabs() {
        tabsFixture();
        fake.currentTab = "group:g1";
        const view = makeView({ viewMode: "grid", showTabs: true });
        const tabs = view.groupTabs;
        waitForRendering(view);
        const behaviour = view.itemArea.view.itemAtIndex(0).behaviour;
        behaviour.prepareDrag();
        const mime = behaviour.dragArea.mimeData;
        const over = (id, step, dx) => {
            const tab = findChild(tabs, "tab-" + id);
            return slbTestMeta.sendDrag(tab, step, tab.width / 2 + (dx || 0), tab.height / 2, mime);
        };
        // across every tab, then into the items
        verify(over("all", "enter") !== -1, "the tab follows the drag");
        compare(over("all", "move", 3), Qt.IgnoreAction, "but nothing can be dropped here");
        over("group:g1", "move");
        compare(over("group:g1", "move", 3), Qt.CopyAction);
        over("folder:f1", "move");
        compare(over("folder:f1", "move", 3), Qt.IgnoreAction);
        over("kind:shell", "move");
        slbTestMeta.sendDrag(view.itemArea, "move", 100, 100, mime);
        wait(900);
        compare(fake.currentTab, "group:g1", "passing over a tab does not open it");
        // hovering does
        over("folder:f1", "move");
        tryCompare(fake, "currentTab", "folder:f1", 1500);
        over("all", "move");
        over("all", "leave");
        wait(900);
        compare(fake.currentTab, "folder:f1", "the drag ended");
        // a drop goes to groups only
        over("folder:f1", "enter");
        compare(over("folder:f1", "drop"), -1);
        compare(fake.callsOf("items.moveToGroup").length, 0);
        over("group:g1", "enter");
        compare(over("group:g1", "drop"), Qt.CopyAction);
        compare(JSON.stringify(fake.callsOf("items.moveToGroup")[0].args), JSON.stringify([["/bin/item0"], "group:g1", -1]));
        wait(900);
        compare(fake.currentTab, "folder:f1");
    }

    function test_newGroupFlyout() {
        tabsFixture();
        launchFlow.newGroup(["/bin/item1"]);
        const f = launchFlow.smallFlyout;
        compare(f.objectName, "GroupFlyout");
        const field = findChild(f.contentItem, "groupNameField");
        field.text = "work";
        compare(f.problem, "A group with this name already exists.", "unique, case-insensitive");
        verify(!findChild(f.footer, "okButton").enabled);
        field.text = "";
        verify(!findChild(f.footer, "okButton").enabled);
        field.text = "x".repeat(101);
        compare(field.text.length, 100, "1…100 characters");
        field.text = "Tools";
        verify(findChild(f.footer, "okButton").enabled);
        f.accept();
        compare(JSON.stringify(fake.callsOf("store.addGroup")[0].args), JSON.stringify(["Tools", "tag"]));
        // the fake returns "" as the new id: no membership call then
        compare(fake.callsOf("store.setGroupMembership").length, 0);
    }

    // ---- filter bar ----

    function test_kindFilter() {
        const view = makeView({ viewMode: "grid", showFilterBar: true });
        const bar = view.filterBar;
        const entries = bar.kindEntries();
        compare(entries[0].id, "kind:");
        compare(entries.filter(e => e.id && e.id !== "kind:").length, 8);
        bar.toggleKind("shell");
        compare(JSON.stringify(fake.items.kindFilter), JSON.stringify(["shell"]));
        bar.toggleKind("elf");
        compare(JSON.stringify(fake.items.kindFilter), JSON.stringify(["shell", "elf"]));
        bar.toggleKind("shell");
        compare(JSON.stringify(fake.items.kindFilter), JSON.stringify(["elf"]));
        verify(findChild(bar, "kindFilterButton").checked);
        bar.toggleKind("");
        compare(fake.items.kindFilter.length, 0);
    }

    function test_viewMenu() {
        const cfg = { viewMode: "grid", sortMode: "name", showFilterBar: true };
        const view = makeView(cfg);
        const bar = view.filterBar;
        const ids = bar.viewEntries().filter(e => e.id).map(e => e.id);
        compare(JSON.stringify(ids), JSON.stringify(["viewMode:grid", "viewMode:list", "viewMode:tiles", "sortMode:manual", "sortMode:name",
                                                     "sortMode:mostUsed", "sortMode:recent", "sortMode:kind", "selectAll", "configure"]));
        compare(bar.viewEntries().find(e => e.id === "sortMode:name").checked, true);
        launchFlow.cfg = cfg;
        bar.triggerView("viewMode:tiles");
        compare(cfg.viewMode, "tiles", "the view menu writes viewMode");
        bar.triggerView("sortMode:recent");
        compare(cfg.sortMode, "recent");
        bar.immutable = true;
        compare(JSON.stringify(bar.viewEntries().filter(e => e.id).map(e => e.id)), JSON.stringify(["selectAll"]));
        launchFlow.cfg = {};
    }

    // Layout and sort are exclusive choices, drawn as radio items (actions in an exclusive group).
    function test_viewMenuRadioGroups() {
        const view = makeView({ viewMode: "list", sortMode: "name", showFilterBar: true });
        const bar = view.filterBar;
        const entries = bar.viewEntries();
        compare(entries.filter(e => e.group === "viewMode").map(e => e.id).join(), "viewMode:grid,viewMode:list,viewMode:tiles");
        compare(entries.filter(e => e.group === "sortMode").length, 5);
        const menu = createTemporaryObject(radioMenuComponent, testCase);
        for (const e of entries) {
            const item = e.separator || e.section ? menuItemComponent.createObject(menu, { separator: true, text: e.text || "" })
                                                  : menuItemComponent.createObject(menu, { text: e.text, checkable: e.checkable === true,
                                                                                           checked: e.checked === true, icon: e.icon || "" });
            menu.addMenuItem(item);
        }
        const before = menu.content.map(i => i.text);
        let clicks = 0;
        menu.content[1].clicked.connect(() => ++clicks);
        bar.exclusiveGroups(menu, entries);
        compare(menu.content.map(i => i.text).join("|"), before.join("|"), "items stay in place");
        const icons = menu.content[0], list = menu.content[1], name = menu.content.find(i => i.text === "Name");
        verify(list.action.actionGroup, "grouped");
        verify(list.action.actionGroup === icons.action.actionGroup);
        verify(name.action.actionGroup !== list.action.actionGroup, "layout and sort are separate groups");
        compare(list.action.actionGroup.exclusionPolicy, 1, "exclusive");
        verify(list.checked && !icons.checked && name.checked);
        verify(!menu.content.find(i => i.text === "Select All").action.actionGroup, "plain items stay plain");
        compare(list.icon, "view-list-details");
        icons.action.trigger();
        verify(icons.checked && !list.checked, "one choice at a time");
        verify(name.checked, "the other group is untouched");
        list.action.trigger();
        compare(clicks, 1, "the item still reports clicks");
        for (const i of menu.content.slice()) {
            i.destroy();
        }
    }

    Component {
        id: menuItemComponent
        PlasmaExtras.MenuItem {}
    }
    Component {
        id: radioMenuComponent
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

    function test_chips() {
        const view = makeView({ viewMode: "grid", showFilterBar: true });
        const bar = view.filterBar;
        verify(!bar.hasChips);
        fake.runs.runningCount = 2;
        verify(findChild(bar, "runningChip").visible);
        compare(findChild(bar, "runningChip").text, "2 running");
        findChild(bar, "runningChip").clicked();
        verify(launchFlow.runningFlyout);
        launchFlow.runningFlyout.close();
        fake.runs.runningCount = 0;
        fake.runs.finishedCount = 1;
        verify(!findChild(bar, "runningChip").visible);
        verify(findChild(bar, "recentChip").visible);
        fake.launcher.pending = [{ requestId: "q1", type: "args", key: "/bin/item1", name: "Item 1" }];
        verify(findChild(bar, "pendingChip").visible);
        compare(findChild(bar, "pendingChip").text, "1 waiting");
        findChild(bar, "pendingChip").clicked();
        compare(fake.callsOf("launcher.reopen")[0].args[0], "q1");
        fake.launcher.pending = [{ requestId: "q1", type: "args", key: "a", name: "A" }, { requestId: "q2", type: "safety", key: "b", name: "B" }];
        const entries = bar.pendingEntries();
        compare(entries.length, 2);
        compare(entries[1].text, "B — security check");
        fake.folderProblems = [{ folderId: "f1", label: "bin", code: "missing", message: "Folder not found" }];
        verify(findChild(bar, "problemsChip").visible);
        compare(findChild(bar, "problemsChip").text, "1");
        verify(bar.hasChips);
    }

    Component {
        id: spyComponent
        SignalSpy {}
    }
}
