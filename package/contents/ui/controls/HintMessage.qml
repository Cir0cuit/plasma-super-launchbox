// SPDX-License-Identifier: GPL-2.0-or-later
//
// HintMessage — one compact message line: severity icon, wrapping plain-text label and an optional
// flat action button. It is a line, not a card: no frame, no background, so it never repeats or
// competes with the content around it.
//
// API: type "info" | "warning" | "error" | "positive", text (shown as plain text), actionText
// (button shown when non-empty) and signal actionTriggered().
//
// A Layout.preferredWidth set by the user also caps the implicit width (the unwrapped text
// otherwise): Kirigami.FormLayout up to 6.13 sizes its rows from the implicit width too, and a long
// warning made a settings page scroll sideways (Debian 13).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

Item {
    id: hint

    property string type: "info"
    property string text
    property string actionText

    signal actionTriggered()

    readonly property string iconName: type === "warning" ? "dialog-warning"
                                     : type === "error" ? "dialog-error"
                                     : type === "positive" ? "dialog-positive"
                                     : "dialog-information"

    implicitWidth: Layout.preferredWidth > 0 ? Math.min(row.implicitWidth, Layout.preferredWidth) : row.implicitWidth
    implicitHeight: row.implicitHeight
    Layout.fillWidth: true

    Accessible.role: Accessible.StaticText
    Accessible.name: text

    RowLayout {
        id: row
        anchors.left: parent.left
        anchors.right: parent.right
        spacing: Kirigami.Units.smallSpacing

        Kirigami.Icon {
            source: hint.iconName
            Layout.preferredWidth: Kirigami.Units.iconSizes.small
            Layout.preferredHeight: Kirigami.Units.iconSizes.small
            Layout.alignment: Qt.AlignTop
        }
        QQC2.Label {
            objectName: "hintText"
            text: hint.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
        QQC2.ToolButton {
            objectName: "hintAction"
            visible: hint.actionText !== ""
            text: hint.actionText
            flat: true
            Layout.alignment: Qt.AlignTop
            onClicked: hint.actionTriggered()
        }
    }
}
