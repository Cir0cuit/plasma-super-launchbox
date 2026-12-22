// SPDX-License-Identifier: GPL-2.0-or-later
//
// BehaviourSection — single instance, confirmation and notifications. The action row appears
// with single instance on; the minimum duration row when notifications are sent for every run
// (notify = "always").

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
        Kirigami.FormData.label: i18nd(K.domain, "Behaviour")
    }

    InheritField {
        field: "singleInstance"
        form: section.form
        checkText: i18nd(K.domain, "Allow only one instance")
        Kirigami.FormData.label: i18nd(K.domain, "Instances:")
    }

    InheritField {
        field: "singleInstanceAction"
        form: section.form
        condition: section.form.current("singleInstance") === true
        Kirigami.FormData.label: i18nd(K.domain, "When it is already running:")
    }

    InheritField {
        field: "confirmBeforeRun"
        form: section.form
        checkText: i18nd(K.domain, "Ask before running")
        Kirigami.FormData.label: i18nd(K.domain, "Confirmation:")
    }

    InheritField {
        field: "notify"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "Notify when it ends:")
    }

    InheritField {
        field: "notifyMinDurationSec"
        form: section.form
        condition: section.form.current("notify") === "always"
        suffix: i18ndc(K.domain, "seconds suffix of a spin box", " s")
        helpText: i18nd(K.domain, "Runs that end sooner without an error are not announced.")
        Kirigami.FormData.label: i18nd(K.domain, "Only after:")
    }
}
