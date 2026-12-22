// SPDX-License-Identifier: GPL-2.0-or-later
//
// ResourcesSection — priority and limits of the run's systemd unit: nice, I/O class and priority
// (priority only for best-effort), CPU quota (0 = no limit), memory limits (systemd size syntax,
// checked against the schema pattern), CPU weight (0 = default) and the stop timeout. Ranges come
// from the schema; a typed value outside them is not emitted.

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
        Kirigami.FormData.label: i18nd(K.domain, "Priority and resource limits")
    }

    InheritField {
        field: "nice"
        form: section.form
        helpText: i18nd(K.domain, "0 is normal; higher numbers make the program give way to others (its “nice” value).")
        Kirigami.FormData.label: i18nd(K.domain, "CPU priority:")
    }

    InheritField {
        field: "ioClass"
        form: section.form
        Kirigami.FormData.label: i18nd(K.domain, "Disk priority class:")
    }

    InheritField {
        field: "ioPriority"
        form: section.form
        condition: section.form.current("ioClass") === "best-effort"
        Kirigami.FormData.label: i18nd(K.domain, "Disk priority:")
    }

    InheritField {
        field: "cpuQuota"
        form: section.form
        suffix: i18ndc(K.domain, "percent suffix of a spin box", "%")
        zeroText: i18nd(K.domain, "No limit")
        helpText: i18nd(K.domain, "Percent of one CPU; 200% is two full CPUs.")
        Kirigami.FormData.label: i18nd(K.domain, "CPU limit:")
    }

    InheritField {
        field: "memoryMax"
        form: section.form
        placeholder: i18nd(K.domain, "e.g. 2G or 512M")
        Kirigami.FormData.label: i18nd(K.domain, "Memory limit:")
    }

    InheritField {
        field: "memoryHigh"
        form: section.form
        placeholder: i18nd(K.domain, "e.g. 2G or 512M")
        helpText: i18nd(K.domain, "Above this the program is slowed down and its memory is reclaimed.")
        Kirigami.FormData.label: i18nd(K.domain, "Memory soft limit:")
    }

    InheritField {
        field: "cpuWeight"
        form: section.form
        zeroText: i18nd(K.domain, "Default")
        helpText: i18nd(K.domain, "Its share of the processor when the computer is busy; 100 is normal.")
        Kirigami.FormData.label: i18nd(K.domain, "CPU share:")
    }

    InheritField {
        field: "stopTimeoutSec"
        form: section.form
        suffix: i18ndc(K.domain, "seconds suffix of a spin box", " s")
        helpText: i18nd(K.domain, "How long Stop waits before it ends the program by force.")
        Kirigami.FormData.label: i18nd(K.domain, "Time to stop:")
    }
}
