// SPDX-License-Identifier: GPL-2.0-or-later
//
// DelegateBehaviour and the item area's input handling: plain clicks in single- and double-click
// mode, Ctrl / Shift / Ctrl+Shift clicks through items.select, right click / press-and-hold →
// ItemMenu (the row made current and selected alone first) or (part of a multi-selection) BatchMenu
// keeping the selection, the middle button does nothing, blocked rows still go to the Launcher,
// hover changes nothing, the drag payload (keys in display order, token, URLs), live reorder calls
// (move / commitOrder / cancelOrder) and the item view's keys.
// Real ItemArea + views over FakeInstance's ListModel; menus are created but not opened.

import QtQuick
import QtTest

import "../../package/contents/ui"
import "../../package/contents/ui/views"
import "fakes"

TestCase {
    id: testCase
    name: "DelegateBehaviour"
    width: 600
    height: 400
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
        id: areaComponent
        ItemArea {
            width: 600
            height: 400
            instance: fake
            flow: launchFlow
            immutable: false
        }
    }

    property var area: null

    function rows(n) {
        const out = [];
        for (let i = 0; i < n; ++i) {
            out.push({ key: "/bin/item" + i, name: "Item " + i, path: "/bin/item" + i });
        }
        return out;
    }

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.setItems(rows(12));
        fake.model.selectedCount = 0;
        fake.items.canReorder = false;
        fake.items.filterText = "";
        fake.items.kindFilter = [];
        fake.items.sortMode = "";
        fake.emptyReason = "";
        fake.currentTab = "all";
        area = createTemporaryObject(areaComponent, testCase, { cfg: { viewMode: "grid", activation: "single" } });
        verify(area);
        tryVerify(() => area.view !== null && area.view.count === 12);
        tryVerify(() => area.view.itemAtIndex(0) !== null);
        fake.resetCalls();
    }

    function delegateAt(i) {
        return area.view.itemAtIndex(i);
    }

    function test_singleClickActivates() {
        mouseClick(delegateAt(1));
        const launches = fake.callsOf("launcher.launch");
        compare(launches.length, 1);
        compare(launches[0].args[0], "/bin/item1");
        compare(launches[0].args[1].source, "ui");
        compare(area.view.currentIndex, 1);
        compare(fake.callsOf("items.select").length, 0);
    }

    function test_singleClickClearsSelectionFirst() {
        fake.model.selectedCount = 2;
        mouseClick(delegateAt(1));
        compare(fake.callsOf("items.clearSelection").length, 1);
        compare(fake.callsOf("launcher.launch").length, 1);
    }

    function test_doubleClickMode() {
        area.cfg = { viewMode: "grid", activation: "double" };
        mouseClick(delegateAt(2));
        compare(fake.callsOf("launcher.launch").length, 0);
        const sel = fake.callsOf("items.select");
        compare(sel.length, 1);
        compare(sel[0].args[0], "/bin/item2");
        compare(sel[0].args[1], "replace");
        mouseDoubleClickSequence(delegateAt(2));
        compare(fake.callsOf("launcher.launch").length, 1);
    }

    function test_modifierClicks_data() {
        return [
            { tag: "ctrl", mods: Qt.ControlModifier, mode: "toggle" },
            { tag: "shift", mods: Qt.ShiftModifier, mode: "range" },
            { tag: "ctrl+shift", mods: Qt.ControlModifier | Qt.ShiftModifier, mode: "rangeAdd" }
        ];
    }

    function test_modifierClicks(data) {
        mouseClick(delegateAt(3), 5, 5, Qt.LeftButton, data.mods);
        const sel = fake.callsOf("items.select");
        compare(sel.length, 1);
        compare(sel[0].args[0], "/bin/item3");
        compare(sel[0].args[1], data.mode);
        compare(fake.callsOf("launcher.launch").length, 0, "modifier clicks never launch");
    }

    function test_rightClickItemMenu() {
        mouseClick(delegateAt(4), 5, 5, Qt.RightButton);
        verify(launchFlow.currentMenu);
        compare(launchFlow.currentMenu.mode, "item");
        compare(launchFlow.currentMenu.key, "/bin/item4");
        const sel = fake.callsOf("items.select");
        compare(sel.length, 1, "an unselected row is selected alone first");
        compare(sel[0].args[0], "/bin/item4");
        compare(sel[0].args[1], "replace");
        compare(area.view.currentIndex, 4);
        compare(fake.callsOf("items.clearSelection").length, 0);
        compare(fake.callsOf("launcher.launch").length, 0);
    }

    function test_rightClickBatchMenu() {
        fake.items.setProperty(4, "selected", true);
        fake.model.selectedCount = 2;
        mouseClick(delegateAt(4), 5, 5, Qt.RightButton);
        verify(launchFlow.currentMenu);
        verify(launchFlow.currentMenu.keys !== undefined, "BatchMenu");
        compare(fake.callsOf("items.select").length, 0, "a multi-selection is kept");
        compare(area.view.currentIndex, 4);
        // a selected row alone (selection of one) gets the item menu
        fake.model.selectedCount = 1;
        mouseClick(delegateAt(4), 5, 5, Qt.RightButton);
        compare(launchFlow.currentMenu.key, "/bin/item4");
        compare(fake.callsOf("items.select").length, 0, "already selected");
    }

    function test_pressAndHoldMenu() {
        mousePress(delegateAt(5));
        wait(800);
        mouseRelease(delegateAt(5));
        verify(launchFlow.currentMenu);
        compare(launchFlow.currentMenu.key, "/bin/item5");
        compare(fake.callsOf("items.select").length, 1, "selected like a right click");
        compare(fake.callsOf("items.select")[0].args[0], "/bin/item5");
        compare(fake.callsOf("launcher.launch").length, 0, "press-and-hold does not launch");
    }

    function test_longRightClickItemMenu() {
        mousePress(delegateAt(5), 5, 5, Qt.RightButton);
        wait(800);
        mouseRelease(delegateAt(5), 5, 5, Qt.RightButton);
        verify(launchFlow.currentMenu);
        compare(launchFlow.currentMenu.key, "/bin/item5");
        compare(fake.callsOf("items.select").length, 1, "one menu");
        compare(fake.callsOf("launcher.launch").length, 0);
    }

    function test_middleButtonDoesNothing() {
        mouseClick(delegateAt(1), 5, 5, Qt.MiddleButton);
        compare(fake.log.length, 0);
    }

    function test_blockedRowStillActivates() {
        fake.items.setProperty(6, "blocked", true);
        mouseClick(delegateAt(6));
        compare(fake.callsOf("launcher.launch").length, 1);
    }

    function test_hoverChangesNothing() {
        const before = area.view.currentIndex;
        mouseMove(delegateAt(7), 5, 5);
        compare(area.view.currentIndex, before);
        compare(fake.callsOf("items.select").length, 0);
        verify(delegateAt(7).behaviour.containsMouse);
    }

    function test_dragPayload() {
        const d = delegateAt(2);
        compare(JSON.stringify(d.behaviour.dragKeys()), JSON.stringify(["/bin/item2"]));
        d.behaviour.prepareDrag();
        const mime = d.behaviour.dragArea.mimeData;
        compare(mime.urls.length, 1);
        compare(String(mime.urls[0]), "file:///bin/item2");
        verify(mime.formats.indexOf("application/x-superlaunchbox-items") >= 0);
        compare(mime.source, d);
        // part of a multi-selection: the selection in display order
        fake.items.setProperty(2, "selected", true);
        fake.model.selectedCount = 3;
        d.behaviour.dragKeys();
        compare(fake.callsOf("items.selectedInOrder").length, 1);
        // chains carry no URL
        fake.items.setProperty(3, "isChain", true);
        delegateAt(3).behaviour.prepareDrag();
        compare(delegateAt(3).behaviour.dragArea.mimeData.urls.length, 0);
    }

    function test_internalDragClassified() {
        const d = delegateAt(2);
        d.behaviour.prepareDrag();
        const info = area.classifyDrag(d.behaviour.dragArea.mimeData);
        verify(info.internal);
        compare(JSON.stringify(info.keys), JSON.stringify(["/bin/item2"]));
        compare(info.fromRow, 2);
    }

    function test_dragReorder() {
        fake.items.canReorder = true;
        fake.items.reordering = true;
        const target = delegateAt(5);
        const p = target.mapToItem(area, target.width / 2, target.height / 2);
        area.internalDragMove(["/bin/item1"], p.x, p.y, 1);
        const moves = fake.callsOf("items.move");
        compare(moves.length, 1);
        compare(moves[0].args[0], 1);
        compare(moves[0].args[1], 5);
        area.internalDragEnd(true);
        compare(fake.callsOf("items.commitOrder").length, 1);
        area.internalDragMove(["/bin/item1"], p.x, p.y, 1);
        area.internalDragEnd(false);
        compare(fake.callsOf("items.cancelOrder").length, 1);
    }

    function test_dragNoReorder() {
        fake.items.canReorder = false;
        const target = delegateAt(5);
        const p = target.mapToItem(area, target.width / 2, target.height / 2);
        area.internalDragMove(["/bin/item1"], p.x, p.y, 1);
        compare(fake.callsOf("items.move").length, 0);
        verify(findChild(area, "reorderHint").visible, "the reorder hint is shown");
        compare(findChild(area, "reorderHint").text, "Choose “Manual Order” to arrange items by dragging.");
        // with "Manual Order" chosen the kind filter is what is in the way
        fake.items.kindFilter = ["shell"];
        compare(findChild(area, "reorderHint").text, "Choose “Manual Order” to arrange items by dragging.");
        fake.items.sortMode = "manual";
        compare(findChild(area, "reorderHint").text, "Show all kinds to arrange items.");
        fake.items.filterText = "x";
        compare(findChild(area, "reorderHint").text, "Clear the search to arrange items.");
        area.internalDragEnd(false);
        verify(!findChild(area, "reorderHint").visible);
        // multi-key drags never reorder
        fake.items.canReorder = true;
        area.internalDragMove(["/bin/item1", "/bin/item2"], p.x, p.y, 1);
        compare(fake.callsOf("items.move").length, 0);
        area.internalDragEnd(true);
    }

    function test_immutableRefusesReorder() {
        area.immutable = true;
        fake.items.canReorder = true;
        const target = delegateAt(5);
        const p = target.mapToItem(area, target.width / 2, target.height / 2);
        area.internalDragMove(["/bin/item1"], p.x, p.y, 1);
        compare(fake.callsOf("items.move").length, 0);
        area.internalDragEnd(true);
    }

    // ---- keys ----

    function focusAt(i) {
        area.view.currentIndex = i;
        area.view.forceActiveFocus();
        verify(area.view.activeFocus);
    }

    function test_arrowKeys() {
        const columns = area.view.columns;
        verify(columns > 1);
        focusAt(0);
        keyClick(Qt.Key_Right);
        compare(area.view.currentIndex, 1);
        keyClick(Qt.Key_Down);
        compare(area.view.currentIndex, 1 + columns);
        keyClick(Qt.Key_Left);
        compare(area.view.currentIndex, columns);
        keyClick(Qt.Key_End);
        compare(area.view.currentIndex, 11);
        keyClick(Qt.Key_Home);
        compare(area.view.currentIndex, 0);
        compare(fake.callsOf("items.select").length, 0, "plain movement does not select");
    }

    function test_shiftArrowSelectsRange() {
        focusAt(0);
        keyClick(Qt.Key_Right, Qt.ShiftModifier);
        const sel = fake.callsOf("items.select");
        compare(sel.length, 1);
        compare(sel[0].args[0], "/bin/item1");
        compare(sel[0].args[1], "range");
    }

    function test_enterActivates() {
        focusAt(3);
        keyClick(Qt.Key_Return);
        let launches = fake.callsOf("launcher.launch");
        compare(launches.length, 1);
        compare(launches[0].args[0], "/bin/item3");
        compare(launches[0].args[1].forcePrompt, undefined);
        keyClick(Qt.Key_Return, Qt.ShiftModifier);
        launches = fake.callsOf("launcher.launch");
        compare(launches.length, 2);
        compare(launches[1].args[1].forcePrompt, true);
    }

    function test_spaceAndCtrlA() {
        focusAt(2);
        keyClick(Qt.Key_Space);
        const sel = fake.callsOf("items.select");
        compare(sel.length, 1);
        compare(sel[0].args[1], "toggle");
        keyClick(Qt.Key_A, Qt.ControlModifier);
        compare(fake.callsOf("items.selectAll").length, 1);
    }

    function test_menuKey() {
        focusAt(4);
        keyClick(Qt.Key_Menu);
        verify(launchFlow.currentMenu);
        compare(launchFlow.currentMenu.key, "/bin/item4");
        keyClick(Qt.Key_F10, Qt.ShiftModifier);
        compare(launchFlow.currentMenu.key, "/bin/item4");
    }

    function test_f2Edits() {
        focusAt(1);
        keyClick(Qt.Key_F2);
        tryVerify(() => launchFlow.editorWindows["/bin/item1"] !== undefined);
        const w = launchFlow.editorWindows["/bin/item1"];
        compare(w.key, "/bin/item1");
        w.close();
        area.immutable = true;
        focusAt(2);
        keyClick(Qt.Key_F2);
        wait(50);
        compare(launchFlow.editorWindows["/bin/item2"], undefined);
    }

    function test_keyboardReorder() {
        fake.items.canReorder = true;
        focusAt(1);
        keyClick(Qt.Key_Right, Qt.AltModifier | Qt.ShiftModifier);
        const moves = fake.callsOf("items.move");
        compare(moves.length, 1);
        compare(moves[0].args[0], 1);
        compare(moves[0].args[1], 2);
        compare(fake.callsOf("items.commitOrder").length, 1);
        fake.items.canReorder = false;
        keyClick(Qt.Key_Right, Qt.AltModifier | Qt.ShiftModifier);
        compare(fake.callsOf("items.move").length, 1, "no reorder without canReorder");
    }

    function test_upOnFirstRowRequestsSearch() {
        const spy = createTemporaryObject(spyComponent, testCase, { target: area, signalName: "searchRequested" });
        focusAt(1);
        keyClick(Qt.Key_Up);
        compare(spy.count, 1);
    }

    function test_escape() {
        fake.model.selectedCount = 2;
        focusAt(1);
        keyClick(Qt.Key_Escape);
        compare(fake.callsOf("items.clearSelection").length, 1);
        fake.model.selectedCount = 0;
        fake.items.filterText = "abc";
        keyClick(Qt.Key_Escape);
        compare(fake.items.filterText, "");
    }

    Component {
        id: spyComponent
        SignalSpy {}
    }
}
