// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfirmFlyout — the `confirm` and `batchConfirm` interactions.
//
// confirm: "Run <name>?", the command line, the run mode, the elevation method when it runs as
// administrator, the working folder and every warning of the plan. batchConfirm: the chain
// name or "Run N items?", the batch mode, a (scrolling) list of the members with icon, name, mode
// and an administrator marker, and the one shared administrator prompt when any member is root.
// Run → launcher.respond(requestId, "run"); Cancel / Esc / close → launcher.cancel(requestId).
// The content scrolls as one piece inside the flyout (the footer keeps its own row below it); a
// warning given as a code alone is shown with its text (RunOptions), never as the code or a map.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3

import io.github.cir0cuit.superlaunchbox.core

import "../controls"
import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: confirmFlyout

    objectName: "ConfirmFlyout"

    required property var instance
    required property var flow
    property string requestId
    property string type
    property var data: ({})

    readonly property bool batch: type === "batchConfirm"
    readonly property var members: L.toArray(data ? data.members : [])
    readonly property bool anyRoot: members.some(m => m && m.root === true)
    readonly property string name: data && data.name ? String(data.name) : ""
    /// Which programs start without a password (SudoersSetup; tests pass a fake).
    property var sudoers: SudoersSetup

    title: batch ? (name !== "" ? name : i18ndp(K.domain, "Run %1 item?", "Run %1 items?", members.length))
                 : i18nd(K.domain, "Run %1?", name)
    iconName: data && data.icon ? String(data.icon) : "dialog-question"
    widthUnits: 26
    maxHeightUnits: 26

    function modeLabel(mode) {
        const label = K.valueLabel("runMode", mode);
        return label !== "" ? i18nd(K.domain, label) : String(mode || "");
    }

    /// The "Access:" line of a single run (never the method id).
    function rootText(method) {
        if (method === "sudo-nopasswd") {
            return i18nd(K.domain, "As administrator with sudo without a password");
        }
        const name = K.methodName(method);
        return i18nd(K.domain, "As administrator with %1", name !== "" ? i18nd(K.domain, name) : "");
    }

    /// The batch's one shared administrator access (passwordless sudo asks nothing).
    function batchRootText(method) {
        if (method === "sudo-nopasswd") {
            // with "Any program" chosen nothing needs approving
            return confirmFlyout.sudoers && confirmFlyout.sudoers.helperMode === "any"
                   ? i18nd(K.domain, "The programs run as administrator with sudo without a password.")
                   : i18nd(K.domain, "The programs run as administrator with sudo without a password. A program that is not approved yet to start without a password is not started: start it on its own once to approve it.");
        }
        const name = K.methodName(method);
        return i18nd(K.domain, "You will be asked for administrator access once, with %1.", name !== "" ? i18nd(K.domain, name) : "");
    }

    function batchModeText() {
        if (data.mode === "sequential") {
            return data.stopOnFailure ? i18nd(K.domain, "One after another, stopping at the first failure")
                                      : i18nd(K.domain, "One after another");
        }
        return i18nd(K.domain, "All at once");
    }

    /// A plan warning: {code, text} (launcher) or a code.
    function warningText(w) {
        if (w && typeof w === "object") {
            if (w.text) {
                return String(w.text);
            }
            w = w.code;
        }
        const code = String(w || "");
        if (code === "") {
            return "";
        }
        const t = code.startsWith("N") ? RunOptions.noteText(code) : RunOptions.findingText(code, []);
        return t !== "" ? t : code;
    }

    function run() {
        instance.launcher.respond(requestId, "run", {});
    }

    function cancel() {
        instance.launcher.cancel(requestId);
        close();
    }

    contentItem: ColumnLayout {
        spacing: 0

        Flickable {
            id: bodyFlick
            objectName: "confirmBody"
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            contentWidth: width
            contentHeight: body.implicitHeight
            implicitHeight: body.implicitHeight
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredHeight: body.implicitHeight
            PlasmaComponents3.ScrollBar.vertical: PlasmaComponents3.ScrollBar {
                id: bodyScrollBar
            }

            ColumnLayout {
                id: body
                width: bodyFlick.width - (bodyScrollBar.visible ? bodyScrollBar.width + Kirigami.Units.smallSpacing : 0)
                spacing: Kirigami.Units.smallSpacing

                // ---- single item ----
                CommandPreview {
                    objectName: "confirmCommand"
                    visible: !confirmFlyout.batch
                    instance: confirmFlyout.instance
                    preview: confirmFlyout.batch ? null : { commandLine: confirmFlyout.data.commandLine || L.shellQuote(confirmFlyout.data.argv) }
                    Layout.fillWidth: true
                }
                GridLayout {
                    visible: !confirmFlyout.batch
                    columns: 2
                    columnSpacing: Kirigami.Units.largeSpacing
                    rowSpacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    PlasmaComponents3.Label {
                        text: i18ndc(K.domain, "@label", "Run mode:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        objectName: "confirmMode"
                        text: confirmFlyout.modeLabel(confirmFlyout.data.mode)
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        visible: confirmFlyout.data.root === true
                        text: i18ndc(K.domain, "@label", "Access:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        objectName: "confirmRoot"
                        visible: confirmFlyout.data.root === true
                        text: confirmFlyout.rootText(String(confirmFlyout.data.method || ""))
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        visible: !!confirmFlyout.data.workingDir
                        text: i18ndc(K.domain, "@label", "Working folder:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        objectName: "confirmWorkingDir"
                        visible: !!confirmFlyout.data.workingDir
                        text: String(confirmFlyout.data.workingDir || "")
                        textFormat: Text.PlainText
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                }
                Repeater {
                    model: confirmFlyout.batch ? [] : L.toArray(confirmFlyout.data.warnings)
                    delegate: HintMessage {
                        required property var modelData
                        type: "warning"
                        text: confirmFlyout.warningText(modelData)
                    }
                }

                // ---- batch ----
                PlasmaComponents3.Label {
                    objectName: "batchMode"
                    visible: confirmFlyout.batch
                    text: confirmFlyout.batch ? confirmFlyout.batchModeText() : ""
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                ListView {
                    objectName: "batchMembers"
                    visible: confirmFlyout.batch
                    model: confirmFlyout.batch ? confirmFlyout.members : []
                    // Full height: the body around it scrolls (one scroll area, and no second
                    // scroll bar drawn over the rows).
                    interactive: false
                    Layout.fillWidth: true
                    Layout.preferredHeight: contentHeight
                    delegate: RowLayout {
                        required property var modelData
                        width: ListView.view.width
                        spacing: Kirigami.Units.smallSpacing
                        Kirigami.Icon {
                            readonly property var row: confirmFlyout.instance.model.get(String(modelData.key)) || {}
                            source: row.iconSource || row.iconFallback || "application-x-executable"
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        }
                        PlasmaComponents3.Label {
                            text: String(modelData.name || modelData.key)
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                        PlasmaComponents3.Label {
                            text: confirmFlyout.modeLabel(modelData.mode)
                            textFormat: Text.PlainText
                            color: Kirigami.Theme.disabledTextColor
                            font: Kirigami.Theme.smallFont
                        }
                        Kirigami.Icon {
                            visible: modelData.root === true
                            source: "dialog-password"
                            Accessible.name: i18nd(K.domain, "Runs as administrator")
                            Layout.preferredWidth: Kirigami.Units.iconSizes.small
                            Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        }
                    }
                }
                PlasmaComponents3.Label {
                    objectName: "batchRootLine"
                    visible: confirmFlyout.batch && confirmFlyout.anyRoot
                    text: confirmFlyout.batchRootText(String(confirmFlyout.data.method || ""))
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
            }
        }
    }

    footer: RowLayout {
        PlasmaComponents3.Button {
            objectName: "runButton"
            text: i18ndc(K.domain, "@action:button", "Run")
            icon.name: "media-playback-start"
            highlighted: true
            onClicked: confirmFlyout.run()
        }
        PlasmaComponents3.Button {
            objectName: "cancelButton"
            text: i18ndc(K.domain, "@action:button", "Cancel")
            icon.name: "dialog-cancel"
            onClicked: confirmFlyout.cancel()
        }
    }
}
