// SPDX-License-Identifier: GPL-2.0-or-later
//
// StatusBadge — one round badge on an item icon: an icon or a count ("99+" from 100) on a
// coloured disc with a 1 px border in the background colour, so it separates from any icon. Colour
// is never the only carrier: every badge has an icon or a number, and an accessible name. `pulsing`
// makes the opacity breathe (run states starting / authorizing / stopping); it stays still when
// animations are off (Kirigami.Units.longDuration === 0).

import QtQuick
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3

import "../layout.js" as L

Item {
    id: badge

    property string iconName
    property int count: 0
    property string accessibleName
    property color backgroundColor: Kirigami.Theme.highlightColor
    property color textColor: Kirigami.Theme.highlightedTextColor
    property bool pulsing: false
    /// true: a monochrome icon drawn in textColor on the coloured disc; false: a full-colour
    /// status icon (error, warning) drawn as it is on a plain disc (a mask would flatten it).
    property bool mask: true
    /// A square full-colour icon (emblem-error) is inset to the disc's inscribed square, so its
    /// corners stay inside the disc.
    property bool square: false

    Accessible.role: Accessible.Indicator
    Accessible.name: accessibleName

    Rectangle {
        id: disc
        anchors.fill: parent
        radius: height / 2
        color: badge.mask ? badge.backgroundColor : Kirigami.Theme.backgroundColor
        border.width: 1
        border.color: Kirigami.Theme.backgroundColor

        Kirigami.Icon {
            visible: badge.count <= 1
            anchors.fill: parent
            anchors.margins: badge.mask || badge.square ? Math.max(1, Math.round(parent.height * 0.15)) : 1
            source: badge.iconName
            color: badge.mask ? badge.textColor : "transparent"
            isMask: badge.mask
        }
        PlasmaComponents3.Label {
            visible: badge.count > 1
            anchors.centerIn: parent
            text: L.badgeCount(badge.count)
            textFormat: Text.PlainText
            color: badge.textColor
            font.pixelSize: Math.max(6, Math.round(parent.height * 0.6))
            font.bold: true
        }
    }

    SequentialAnimation on opacity {
        running: badge.pulsing && Kirigami.Units.longDuration > 0 && badge.visible
        loops: Animation.Infinite
        alwaysRunToEnd: true
        NumberAnimation { from: 1.0; to: 0.35; duration: Kirigami.Units.longDuration * 2; easing.type: Easing.InOutQuad }
        NumberAnimation { from: 0.35; to: 1.0; duration: Kirigami.Units.longDuration * 2; easing.type: Easing.InOutQuad }
    }
}
