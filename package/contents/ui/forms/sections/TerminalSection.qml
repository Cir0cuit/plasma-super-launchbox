// SPDX-License-Identifier: GPL-2.0-or-later
//
// TerminalSection — settings for runs in a terminal window. Item layer: shown when the effective run
// mode is "terminal" (the form decides). The terminal list offers only installed templates
// (untested ones marked); a stored id that is not installed stays selectable. The custom command
// row appears with terminalApp = custom, the hold action row when the hold value is not the
// "close the window" value (K.holdValue("close")).

import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

import "../../kinds.js" as K
import ".."

Kirigami.FormLayout {
    id: section

    property var form

    readonly property string closeValue: K.holdValue("close") || "close"

    Item {
        visible: section.form.formLayer !== "item"
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "For runs in a terminal window")
    }

    InheritField {
        field: "terminalApp"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "Terminal:")
    }

    InheritField {
        field: "terminalCustom"
        form: section.form
        condition: section.form.current("terminalApp") === "custom"
        monospace: true
        placeholder: "konsole -e {cmd}"
        helpText: i18nd(K.domain, "{cmd} is replaced by the command; {workdir} and {title} are optional.")
        Kirigami.FormData.label: i18nd(K.domain, "Command:")
    }

    InheritField {
        field: "terminalHold"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "When it ends:")
    }

    InheritField {
        field: "terminalHoldAction"
        form: section.form
        condition: section.form.current("terminalHold") !== section.closeValue
        Kirigami.FormData.label: i18nd(K.domain, "In the open window:")
    }
}
