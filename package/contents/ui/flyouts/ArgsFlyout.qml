// SPDX-License-Identifier: GPL-2.0-or-later
//
// ArgsFlyout — the `args` interaction: extra arguments for one launch.
//
// data: requestId, key, name, icon, lastArgs, lastText, fixedArgs, preview, error.
// The field is prefilled with lastText (all selected); a live preview of the command line follows
// the text (150 ms debounce) through launcher.preview(key, {argsText, …the request's options}).
// A quoting error ("quoting": an unclosed quote; "meta": | ; & < > ( ) …) is shown under the field
// and disables Run; data.error (re-emitted interaction after a failed split) shows the same line
// and keeps the text. Run → launcher.respond(requestId, "run", {text}); Cancel, Esc and the close
// button → launcher.cancel(requestId) (through LaunchFlow's userClosed handler).

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3

import "../controls"
import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: argsFlyout

    objectName: "ArgsFlyout"

    required property var instance
    required property var flow
    property string requestId
    property string type
    property var data: ({})

    /// The current preview map (data.preview first, then launcher.preview results).
    property var preview: data && data.preview ? data.preview : ({})
    /// "" | "quoting" | "meta"
    property string argsError: data && data.error ? String(data.error) : ""
    readonly property string key: data && data.key ? String(data.key) : ""
    readonly property string name: data && data.name ? String(data.name) : ""
    readonly property alias argsField: field

    title: i18nd(K.domain, "Arguments for %1", name)
    iconName: data && data.icon ? String(data.icon) : "edit-rename"
    widthUnits: 26
    maxHeightUnits: 18
    initialFocusItem: field

    onDataChanged: {
        if (data && data.error) {
            argsError = String(data.error);
        }
        if (data && data.preview) {
            preview = data.preview;
        }
    }

    function errorText(code) {
        if (code === "quoting") {
            return i18nd(K.domain, "A quote is not closed.");
        }
        if (code === "meta") {
            return i18nd(K.domain, "Characters such as | ; & < > ( ) are not allowed here.");
        }
        return "";
    }

    function updatePreview() {
        const options = Object.assign({}, flow.rememberedOptions(key), { argsText: field.text });
        delete options.skipConfirm;
        const p = instance.launcher.preview(key, options) || {};
        preview = p;
        argsError = p.argsError ? String(p.argsError) : "";
    }

    function run() {
        if (argsError !== "") {
            return;
        }
        instance.launcher.respond(requestId, "run", { text: field.text });
    }

    function cancel() {
        instance.launcher.cancel(requestId);
        close();
    }

    property Timer previewTimer: Timer {
        interval: 150
        onTriggered: argsFlyout.updatePreview()
    }

    contentItem: ColumnLayout {
        spacing: Kirigami.Units.smallSpacing

        PlasmaComponents3.Label {
            objectName: "fixedArgs"
            readonly property var fixed: L.toArray(argsFlyout.data ? argsFlyout.data.fixedArgs : [])
            visible: fixed.length > 0
            text: i18nd(K.domain, "Always passed: %1", L.shellQuote(fixed))
            textFormat: Text.PlainText
            wrapMode: Text.WrapAnywhere
            Layout.fillWidth: true
        }
        PlasmaComponents3.TextField {
            id: field
            objectName: "argsField"
            text: argsFlyout.data && argsFlyout.data.lastText ? String(argsFlyout.data.lastText) : ""
            font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
            Layout.fillWidth: true
            Accessible.name: i18ndc(K.domain, "@label", "Arguments")
            Component.onCompleted: selectAll()
            onTextEdited: argsFlyout.previewTimer.restart()
        }
        PlasmaComponents3.Label {
            text: i18nd(K.domain, "Quote words that contain spaces. Variables such as $HOME are passed as typed.")
            textFormat: Text.PlainText
            font: Kirigami.Theme.smallFont
            color: Kirigami.Theme.disabledTextColor
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
        HintMessage {
            objectName: "argsError"
            visible: argsFlyout.argsError !== ""
            type: "error"
            text: argsFlyout.errorText(argsFlyout.argsError)
        }
        CommandPreview {
            objectName: "argsPreview"
            instance: argsFlyout.instance
            preview: argsFlyout.preview
            Layout.fillWidth: true
        }
    }

    footer: RowLayout {
        PlasmaComponents3.Button {
            objectName: "runButton"
            text: i18ndc(K.domain, "@action:button", "Run")
            icon.name: "media-playback-start"
            highlighted: true
            enabled: argsFlyout.argsError === ""
            onClicked: argsFlyout.run()
        }
        PlasmaComponents3.Button {
            objectName: "cancelButton"
            text: i18ndc(K.domain, "@action:button", "Cancel")
            icon.name: "dialog-cancel"
            onClicked: argsFlyout.cancel()
        }
    }
}
