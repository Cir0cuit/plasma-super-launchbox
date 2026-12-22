// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemGridView — the icon grid and the compact tiles.
//
// Cells come from L.cells() and always fill the width exactly, so there is never a horizontal
// scroll; the view scrolls vertically only and is the only scrolling element of the widget. Mouse
// drags start item drags (DragArea in the delegates), so the view flicks only for touch input; the
// wheel scrolls through Kirigami.WheelHandler. Delegates draw their own highlight. Keys are handled
// by the owner (ItemArea.handleKey through keyHandler). Background clicks (empty space between and
// below the cells) go to backgroundPressed().

import QtQuick
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3

import "../layout.js" as L

GridView {
    id: gridView

    objectName: "itemView"

    required property var instance
    /// The LaunchFlow (named so because GridView already has a `flow` property).
    required property var launchFlow
    property bool tiles: false
    property var cfg: ({})
    property bool immutable: false
    property int iconPx: Kirigami.Units.iconSizes.large
    property real lineHeight: Kirigami.Units.gridUnit
    /// function(event) → handles a key press (set by ItemArea).
    property var keyHandler: null
    /// function(mouse) → background click / menu (set by ItemArea).
    property var backgroundHandler: null

    readonly property var cells: L.cells({
        viewMode: tiles ? "tiles" : "grid",
        iconPx: iconPx,
        width: width - scrollBarReserve,
        labelLines: cfg.labelLines,
        gridUnit: Kirigami.Units.gridUnit,
        smallSpacing: Kirigami.Units.smallSpacing,
        largeSpacing: Kirigami.Units.largeSpacing,
        lineHeight: lineHeight
    })
    readonly property int columns: cells.columns
    /// The Plasma scroll bar is drawn over the content: the cells end before it. Set from the bar's
    /// handlers after the current layout pass, not bound: the bar's visibility depends on the content
    /// height, which depends on the cells (a binding would be a loop). It settles at once: fewer columns never make the
    /// content shorter, so the bar cannot toggle back.
    property real scrollBarReserve: 0
    function updateScrollBarReserve() {
        scrollBarReserve = verticalBar.visible ? verticalBar.width : 0;
    }

    signal pulseRequested(string key)

    model: instance.items
    cellWidth: cells.cellWidth
    cellHeight: cells.cellHeight
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    flickableDirection: Flickable.VerticalFlick
    interactive: Kirigami.Settings.hasTransientTouchInput || Kirigami.Settings.tabletMode
    keyNavigationEnabled: true
    keyNavigationWraps: false
    highlightFollowsCurrentItem: false
    activeFocusOnTab: true
    cacheBuffer: Math.max(0, height * 2)
    currentIndex: -1

    PlasmaComponents3.ScrollBar.vertical: PlasmaComponents3.ScrollBar {
        id: verticalBar
        objectName: "verticalScrollBar"
        onVisibleChanged: Qt.callLater(gridView.updateScrollBarReserve)
        onWidthChanged: Qt.callLater(gridView.updateScrollBarReserve)
    }

    Kirigami.WheelHandler {
        target: gridView
        filterMouseEvents: false
        keyNavigationEnabled: false
    }

    Keys.onPressed: event => {
        if (gridView.keyHandler) {
            gridView.keyHandler(event);
        }
    }

    MouseArea {
        objectName: "backgroundMouseArea"
        parent: gridView.contentItem
        z: -1
        x: 0
        y: 0
        width: gridView.width
        height: Math.max(gridView.height, gridView.contentHeight)
        acceptedButtons: Qt.LeftButton | Qt.RightButton
        pressAndHoldInterval: 600
        onClicked: mouse => {
            if (gridView.backgroundHandler) {
                gridView.backgroundHandler(mouse, mouse.button === Qt.RightButton, mapToItem(gridView, mouse.x, mouse.y));
            }
        }
        onPressAndHold: mouse => {
            if (gridView.backgroundHandler) {
                gridView.backgroundHandler(mouse, true, mapToItem(gridView, mouse.x, mouse.y));
            }
        }
    }

    delegate: gridView.tiles ? tileComponent : gridComponent

    Component {
        id: gridComponent
        GridDelegate {
            instance: gridView.instance
            flow: gridView.launchFlow
            view: gridView
            cfg: gridView.cfg
            immutable: gridView.immutable
            iconPx: gridView.iconPx
        }
    }
    Component {
        id: tileComponent
        TileDelegate {
            instance: gridView.instance
            flow: gridView.launchFlow
            view: gridView
            cfg: gridView.cfg
            immutable: gridView.immutable
            iconPx: gridView.iconPx
        }
    }
}
