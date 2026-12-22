// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemListView — the list view mode: one column of ListDelegate rows of the L.cells() height. Same
// scrolling, key and background rules as ItemGridView: vertical only, the only scrolling element of
// the widget, touch flicks, the wheel scrolls.

import QtQuick
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3

import "../layout.js" as L

ListView {
    id: listView

    objectName: "itemView"

    required property var instance
    required property var flow
    property var cfg: ({})
    property bool immutable: false
    property int iconPx: Kirigami.Units.iconSizes.smallMedium
    property real lineHeight: Kirigami.Units.gridUnit
    property var keyHandler: null
    property var backgroundHandler: null

    readonly property var cells: L.cells({
        viewMode: "list",
        iconPx: iconPx,
        width: width - scrollBarReserve,
        labelLines: 1,
        gridUnit: Kirigami.Units.gridUnit,
        smallSpacing: Kirigami.Units.smallSpacing,
        largeSpacing: Kirigami.Units.largeSpacing,
        lineHeight: lineHeight
    })
    readonly property int columns: 1
    readonly property int cellWidth: width - scrollBarReserve
    /// The Plasma scroll bar is drawn over the content: rows end before it, so the right-hand
    /// texts and badges are not hidden under it.
    readonly property real scrollBarReserve: verticalBar.visible ? verticalBar.width : 0
    readonly property int cellHeight: cells.cellHeight

    signal pulseRequested(string key)

    model: instance.items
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
    reuseItems: false

    PlasmaComponents3.ScrollBar.vertical: PlasmaComponents3.ScrollBar {
        id: verticalBar
        objectName: "verticalScrollBar"
    }

    Kirigami.WheelHandler {
        target: listView
        filterMouseEvents: false
        keyNavigationEnabled: false
    }

    Keys.onPressed: event => {
        if (listView.keyHandler) {
            listView.keyHandler(event);
        }
    }

    MouseArea {
        objectName: "backgroundMouseArea"
        parent: listView.contentItem
        z: -1
        x: 0
        y: Math.min(0, listView.contentY)
        width: listView.width
        height: Math.max(listView.height, listView.contentHeight) + Math.abs(y)
        acceptedButtons: Qt.LeftButton | Qt.RightButton
        pressAndHoldInterval: 600
        onClicked: mouse => {
            if (listView.backgroundHandler) {
                listView.backgroundHandler(mouse, mouse.button === Qt.RightButton, mapToItem(listView, mouse.x, mouse.y));
            }
        }
        onPressAndHold: mouse => {
            if (listView.backgroundHandler) {
                listView.backgroundHandler(mouse, true, mapToItem(listView, mouse.x, mouse.y));
            }
        }
    }

    delegate: ListDelegate {
        instance: listView.instance
        flow: listView.flow
        view: listView
        cfg: listView.cfg
        immutable: listView.immutable
        iconPx: listView.iconPx
    }
}
