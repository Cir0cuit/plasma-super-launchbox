// SPDX-License-Identifier: GPL-2.0-or-later
//
// HeadlessSection — settings for runs without a display. Item layer: shown when the effective
// run mode is "headless". Xvfb can be chosen only when xvfb-run is installed; otherwise the check
// box is disabled and the install command is offered with a copy button. The screen size row
// appears with Xvfb, the offscreen-toolkits row without it.

import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

import "../../kinds.js" as K
import ".."

Kirigami.FormLayout {
    id: section

    property var form

    readonly property bool xvfbMissing: section.form.tools !== null && section.form.tools !== undefined
                                        && section.form.tools.tools !== undefined && section.form.tools.tools.xvfbRun === false
    readonly property bool xvfb: section.form.current("headlessXvfb") === true
    // Read when xvfb-run turns out to be missing (an invokable, so not from a binding).
    property string xvfbHint: ""

    function refreshHint() {
        xvfbHint = xvfbMissing ? String(section.form.tools.installHint("xvfb") || "") : "";
    }

    onXvfbMissingChanged: refreshHint()
    Component.onCompleted: refreshHint()

    Item {
        visible: section.form.formLayer !== "item"
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "For runs without a window")
    }

    InheritField {
        id: xvfbField
        field: "headlessXvfb"
        form: section.form
        checkText: i18nd(K.domain, "Give it an invisible virtual screen (Xvfb)")
        enabled: !section.xvfbMissing || section.xvfb
        extraHints: {
            if (!section.xvfbMissing) {
                return [];
            }
            const cmd = section.xvfbHint;
            return [{
                type: "info",
                text: cmd !== "" ? i18nd(K.domain, "This needs the tool xvfb-run, which is not installed. Install it with: %1", cmd)
                                 : i18nd(K.domain, "This needs the tool xvfb-run, which is not installed."),
                actionText: cmd !== "" ? i18ndc(K.domain, "@action:button", "Copy") : "",
                action: () => section.form.copyText(cmd)
            }];
        }
        Kirigami.FormData.label: i18nd(K.domain, "Virtual screen:")
    }

    InheritField {
        field: "headlessXvfbScreen"
        form: section.form
        condition: section.xvfb
        placeholder: "1920x1080x24"
        helpText: i18nd(K.domain, "Width x height x colour depth.")
        Kirigami.FormData.label: i18nd(K.domain, "Screen size:")
    }

    InheritField {
        field: "headlessOffscreenToolkits"
        form: section.form
        condition: !section.xvfb
        checkText: i18nd(K.domain, "Tell Qt and SDL programs to draw off-screen")
        Kirigami.FormData.label: i18nd(K.domain, "Drawing:")
    }
}
