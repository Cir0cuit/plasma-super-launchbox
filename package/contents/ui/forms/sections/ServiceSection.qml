// SPDX-License-Identifier: GPL-2.0-or-later
//
// ServiceSection — settings for runs as a systemd service. Item layer: shown when the effective
// run mode is "service". The restart delay row appears when restarting is on.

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
        Kirigami.FormData.label: i18nd(K.domain, "For background services")
    }

    InheritField {
        field: "serviceRestart"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "Restart automatically:")
    }

    InheritField {
        field: "serviceRestartSec"
        form: section.form
        condition: section.form.current("serviceRestart") !== "no"
        suffix: i18ndc(K.domain, "seconds suffix of a spin box", " s")
        Kirigami.FormData.label: i18nd(K.domain, "Restart after:")
    }
}
