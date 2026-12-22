// SPDX-License-Identifier: GPL-2.0-or-later
//
// WrapCheckBox — a check box whose text wraps. A QQC2.CheckBox never wraps its own text, so a long
// one made a settings page wider than a narrow window (its text cut off at the edge). This is the
// box without text and a wrapping label beside it; a click on the label toggles the box, like a
// click on the box's own text.
//
// API: text (plain text), checked, enabled, signal toggled() (only for user changes, like
// AbstractButton.toggled), and `box` (the QQC2.CheckBox, for focus and accessibility).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

RowLayout {
    id: root

    property string text
    property alias checked: box.checked
    readonly property alias box: box

    signal toggled()

    spacing: 0

    QQC2.CheckBox {
        id: box
        Accessible.name: root.text
        Layout.alignment: Qt.AlignTop
        onToggled: root.toggled()
    }
    QQC2.Label {
        objectName: "wrapCheckText"
        text: root.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        // The first line sits level with the box.
        topPadding: Math.max(0, Math.round((box.implicitHeight - metrics.height) / 2))
        Layout.fillWidth: true
        Layout.preferredWidth: Kirigami.Units.gridUnit * 20
        Layout.alignment: Qt.AlignTop

        FontMetrics {
            id: metrics
        }
        TapHandler {
            enabled: root.enabled
            onTapped: {
                box.toggle();
                root.toggled();
            }
        }
    }
}
