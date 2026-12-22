// SPDX-License-Identifier: GPL-2.0-or-later
//
// ModeSection — how an item runs: run mode, where its output goes and output buffering. Every row
// is an InheritField over the RunSettingsForm `form`; the controls and their value lists come from
// the schema, the "Automatic (%1)" labels from the form. Shown on every layer; on the global and
// preset layers under its title.

import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

import "../../kinds.js" as K
import ".."

Kirigami.FormLayout {
    id: section

    property var form

    Item {
        visible: section.form.formLayer !== "item"
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "How it runs")
    }

    InheritField {
        field: "runMode"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "Run:")
    }

    InheritField {
        field: "logOutput"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "Output:")
    }

    InheritField {
        field: "unbufferedOutput"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "Show output at once:")
        helpText: i18nd(K.domain, "Asks programs not to hold back their output, so the log shows it while it runs.")
    }
}
