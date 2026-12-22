// SPDX-License-Identifier: GPL-2.0-or-later
//
// OutcomeLabel — icon and text of a run outcome. Colour is never the only carrier, so the icon
// always differs per class and the text is always available as tooltip/accessible name when only
// the icon is shown.
//
// API: outcome (an outcome id, see outcomeStyle in kinds.js), text (already translated, from
// runs.outcomeText — never passed through i18n again), iconOnly.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K

RowLayout {
    id: outcomeLabel

    property string outcome
    property string text
    property bool iconOnly

    readonly property var style: K.outcomeStyle(outcome)

    spacing: Kirigami.Units.smallSpacing
    Accessible.role: Accessible.StaticText
    Accessible.name: text

    Kirigami.Icon {
        source: outcomeLabel.style.icon
        Layout.preferredWidth: Kirigami.Units.iconSizes.small
        Layout.preferredHeight: Kirigami.Units.iconSizes.small

        QQC2.ToolTip.text: outcomeLabel.text
        QQC2.ToolTip.visible: outcomeLabel.iconOnly && outcomeLabel.text !== "" && iconHover.hovered
        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        HoverHandler {
            id: iconHover
        }
    }
    QQC2.Label {
        visible: !outcomeLabel.iconOnly && outcomeLabel.text !== ""
        text: outcomeLabel.text
        textFormat: Text.PlainText
        color: Kirigami.Theme[outcomeLabel.style.color]
        elide: Text.ElideRight
        Layout.fillWidth: true
    }
}
