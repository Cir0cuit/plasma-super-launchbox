// SPDX-License-Identifier: GPL-2.0-or-later
//
// DelegateBehaviour — mouse, touch, keyboard-menu, selection and drag handling shared by the grid,
// tile and list delegates.
//
//  * Ctrl / Shift / Ctrl+Shift clicks select through items.select (L.selectionMode); they never
//    launch. A plain click activates in single-click mode (clearing a selection first) or selects
//    in double-click mode, where a double click activates. Every click makes the row current and
//    focuses the view. Hover changes only the highlight; the middle button does nothing. Blocked
//    rows are activated like any other: the Launcher explains.
//  * Right click, press-and-hold (600 ms without movement) and openMenu() show the BatchMenu when
//    this row is part of a multi-selection, else the ItemMenu. A right click or press-and-hold
//    makes the row current and, unless it is already selected, selects it alone first (as Dolphin
//    does); the Menu key and the menu button leave the selection as it is. Menus are created and
//    shown by LaunchFlow (flow.openItemMenu / openBatchMenu).
//  * The DragArea starts real drags: file URLs for file items, the selection's keys in
//    display order (or this key) in "application/x-superlaunchbox-items" with this instance's
//    token, and the delegate as source. Drops are handled by ItemArea and GroupTabs.
//  * tooltipSubText() and stateWords() build the plain-text tooltip lines and the accessible
//    description from the delegate's roles.

import QtQuick
import org.kde.draganddrop as DragDrop
import org.kde.kirigami as Kirigami

import io.github.cir0cuit.superlaunchbox.core

import "../layout.js" as L
import "../kinds.js" as K

Item {
    id: behaviour

    required property var instance
    required property var flow
    required property string key
    required property int index
    required property Item visualItem
    required property Item view

    /// The widget configuration (Plasmoid.configuration, or a plain object in tests).
    property var cfg: ({})
    property bool immutable: false

    readonly property bool containsMouse: mouseArea.containsMouse
    readonly property bool pressed: mouseArea.pressed
    readonly property alias dragArea: dragArea

    /// Keys a drag from this row carries: the selection in display order when this row is
    /// part of a multi-selection, else this key.
    function dragKeys() {
        const row = visualItem;
        if (row && row.selected && instance.model.selectedCount >= 2) {
            return instance.items.selectedInOrder();
        }
        return [key];
    }

    /// "single" or "double" from cfg.activation (system → the platform's style hint).
    function activationMode() {
        const a = cfg ? cfg.activation : undefined;
        if (a === "single" || a === "double") {
            return a;
        }
        return Qt.styleHints.singleClickActivation ? "single" : "double";
    }

    function makeCurrent() {
        if (view) {
            view.currentIndex = index;
            view.forceActiveFocus();
        }
    }

    /// A left click with these modifiers: selects or activates.
    function click(modifiers) {
        makeCurrent();
        const ctrl = (modifiers & Qt.ControlModifier) !== 0;
        const shift = (modifiers & Qt.ShiftModifier) !== 0;
        if (ctrl || shift) {
            instance.items.select(key, L.selectionMode(ctrl, shift));
            return;
        }
        if (activationMode() === "single") {
            if (instance.model.selectedCount > 0) {
                instance.items.clearSelection();
            }
            flow.activate(key, visualItem);
        } else {
            instance.items.select(key, "replace");
        }
    }

    function doubleClick(modifiers) {
        if ((modifiers & (Qt.ControlModifier | Qt.ShiftModifier)) !== 0) {
            return;
        }
        if (activationMode() === "double") {
            flow.activate(key, visualItem);
        }
    }

    /// Opens the menu; x/y in this item's coordinates; keyboard = opened from the keyboard (below
    /// the row).
    function openMenu(x, y, keyboard) {
        const row = visualItem;
        if (row && row.selected && instance.model.selectedCount >= 2) {
            flow.openBatchMenu(visualItem, keyboard ? -1 : x, keyboard ? -1 : y);
        } else {
            flow.openItemMenu(key, visualItem, keyboard ? -1 : x, keyboard ? -1 : y);
        }
    }

    /// The menu opened by the pointer: make the row current and select it alone unless it is
    /// already selected (a multi-selection it belongs to is kept), then open the menu at x/y.
    function pointerMenu(x, y) {
        makeCurrent();
        const row = visualItem;
        if (!(row && row.selected)) {
            instance.items.select(key, "replace");
        }
        openMenu(x, y, false);
    }

    function prepareDrag() {
        const row = visualItem;
        const urls = [];
        if (row && !row.isChain && row.path) {
            urls.push("file://" + encodeURI(row.path).replace(/#/g, "%23").replace(/\?/g, "%3F"));
        }
        dragArea.mimeData.urls = urls;
        dragArea.mimeData.source = visualItem;
        dragArea.mimeData.setData("application/x-superlaunchbox-items",
                                  JSON.stringify({ token: instance.instanceToken, keys: dragKeys() }));
    }

    /// The words for the delegate's state, joined with the translated list separator.
    function stateWords() {
        const row = visualItem;
        if (!row) {
            return "";
        }
        const words = [];
        if (row.running) {
            words.push(i18nd(K.domain, "running"));
        }
        if (row.runAsRoot) {
            words.push(i18nd(K.domain, "runs as administrator"));
        }
        if (!row.running && K.outcomeClass(row.lastOutcome) === "failure") {
            words.push(i18nd(K.domain, "last run failed"));
        }
        if (row.selected) {
            words.push(i18nd(K.domain, "selected"));
        }
        return words.join(i18ndc(K.domain, "@info list separator", ", "));
    }

    /// Up to five plain-text lines (comment; path; run state or last run; shortcut; first finding).
    function tooltipSubText() {
        const row = visualItem;
        if (!row) {
            return "";
        }
        const lines = [];
        if (row.comment) {
            lines.push(row.comment);
        }
        if (row.path) {
            lines.push(L.homeTilde(row.path, flow.homePath));
        }
        if (row.running) {
            lines.push(flow.runStateText(row.runState, row.runningCount));
        } else if (row.lastStartMs > 0) {
            const outcome = instance.runs.outcomeText(row.lastOutcome, row.lastExitCode, 0, "");
            lines.push(i18nd(K.domain, "Last run %1 · %2", flow.agoText(row.lastStartMs), outcome));
        }
        if (row.shortcut) {
            const nativeText = RunOptions.nativeShortcut(row.shortcut);
            lines.push(i18nd(K.domain, "Shortcut: %1", nativeText !== "" ? nativeText : row.shortcut));
        }
        const findings = L.toArray(row.findings);
        if (findings.length > 0) {
            const f = findings[0];
            const text = RunOptions.findingText(f.code, L.toArray(f.args).map(a => String(a)));
            lines.push(text !== "" ? text : String(f.code));
        }
        return lines.join("\n");
    }

    DragDrop.DragArea {
        id: dragArea
        objectName: "dragArea"
        anchors.fill: parent
        supportedActions: Qt.CopyAction
        defaultAction: Qt.CopyAction
        delegate: behaviour.visualItem && behaviour.visualItem.dragIcon ? behaviour.visualItem.dragIcon : behaviour.visualItem
        enabled: behaviour.instance !== null && behaviour.instance.ready
        onDragStarted: behaviour.prepareDrag()
        onDrop: action => {
            if (behaviour.instance.items.reordering) {
                behaviour.instance.items.cancelOrder();
            }
        }

        MouseArea {
            id: mouseArea
            objectName: "delegateMouseArea"
            anchors.fill: parent
            hoverEnabled: true
            acceptedButtons: Qt.LeftButton | Qt.RightButton | Qt.MiddleButton
            pressAndHoldInterval: 600

            property bool held: false

            onPressed: mouse => {
                held = false;
                if (mouse.button === Qt.LeftButton) {
                    behaviour.prepareDrag();
                }
            }
            onClicked: mouse => {
                if (held) {
                    return;
                }
                if (mouse.button === Qt.RightButton) {
                    behaviour.pointerMenu(mouse.x, mouse.y);
                } else if (mouse.button === Qt.LeftButton) {
                    behaviour.click(mouse.modifiers);
                }
            }
            onDoubleClicked: mouse => {
                if (mouse.button === Qt.LeftButton) {
                    behaviour.doubleClick(mouse.modifiers);
                }
            }
            onPressAndHold: mouse => {
                if (mouse.button === Qt.LeftButton) {
                    held = true;
                    behaviour.pointerMenu(mouse.x, mouse.y);
                } else {
                    mouse.accepted = false; // still a click when the button is released
                }
            }
        }
    }
}
