// SPDX-License-Identifier: GPL-2.0-or-later
//
// KindChip — the kind of an item as a small rounded chip: kind icon and translated kind label.
// Used in the InfoFlyout header and in the item editor window, so it uses only QtQuick, Kirigami
// and QQC2 controls that both the Plasma and the desktop style render.
//
// API: property string kind — a kind id of kinds.js; unknown ids show "Other file".

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K

Item {
    id: chip

    property string kind

    implicitWidth: row.implicitWidth + 2 * Kirigami.Units.smallSpacing
    implicitHeight: row.implicitHeight + Kirigami.Units.smallSpacing

    Accessible.role: Accessible.StaticText
    Accessible.name: label.text

    Rectangle {
        anchors.fill: parent
        radius: height / 2
        color: Kirigami.Theme.alternateBackgroundColor
    }

    RowLayout {
        id: row
        anchors.centerIn: parent
        spacing: Kirigami.Units.smallSpacing

        Kirigami.Icon {
            source: K.kindIcon(chip.kind)
            Layout.preferredWidth: Kirigami.Units.iconSizes.small
            Layout.preferredHeight: Kirigami.Units.iconSizes.small
        }
        QQC2.Label {
            id: label
            text: i18nd(K.domain, K.kindLabel(chip.kind))
            textFormat: Text.PlainText
            font: Kirigami.Theme.smallFont
        }
    }
}
