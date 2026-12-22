// SPDX-License-Identifier: GPL-2.0-or-later
//
// ApproveNoPasswdFlyout — the `approveNoPasswd` interaction: a program set to
// "sudo without a password" that is not approved yet (reason "new", S44) or changed since its
// approval (reason "changed", S45, with what changed). Says in plain words what approving will do:
// the password is asked once now, after that the program starts without asking as long as it
// stays the same; a script that others than the administrator can change will be stored as a
// protected copy first (the copy's path on a line of its own). It shows everything the approval
// will hold: the command line, the working folder, every variable the program gets (with a warning
// for values in folders that programs running as the user can change) and the limits. Programs
// with windows and programs in a terminal get an honest warning: another program running as the
// user could drive them. A `blocker` (an unprotected runner or working folder, dangerous
// variables, no password method) replaces the approve button, the title says it cannot be
// approved and the sentences about approving are left out; an `error` of an earlier attempt is
// shown above the buttons.
//
// With `rootApproval` (the first start of a program that was never approved to run as
// administrator either) this one dialog is both approvals: the title asks "Allow <name> to start
// as administrator without a password?", the lead says what running as administrator means and that
// the password is asked once, and the root check's findings (the warnings the root approval would
// list, without "not approved yet") and the plan's warnings are shown with the command line. The
// Launcher records the root approval in the same step.
// "Approve and Run" → launcher.respond(requestId, "approve"); Cancel / Esc / close → launcher.cancel.
//
// data: {key, name, icon, reason, changed, program, file, commandLine, copy, copySource, copyPath,
//        gui, terminal, method, folder, environment, userVariables, dangerousEnv, limits, blocker, error,
//        rootApproval, findings: [{code, severity, args, text}], warnings: [{code, text}]}

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3

import "../controls"
import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: approveFlyout

    objectName: "ApproveNoPasswdFlyout"

    required property var instance
    required property var flow
    property string requestId
    property string type
    property var data: ({})

    readonly property string name: data && data.name ? String(data.name) : ""
    readonly property bool changed: data && data.reason === "changed"
    readonly property string blocker: data && data.blocker ? String(data.blocker) : ""
    readonly property string error: data && data.error ? String(data.error) : ""
    readonly property bool blocked: blocker !== ""
    readonly property var environment: data && data.environment ? Array.from(data.environment) : []
    readonly property var userVariables: data && data.userVariables ? Array.from(data.userVariables) : []
    readonly property var limits: data && data.limits ? Array.from(data.limits) : []
    readonly property string folder: data && data.folder ? String(data.folder) : ""
    /// Both approvals in one (the root approval and the passwordless one).
    readonly property bool rootApproval: data && data.rootApproval === true
    /// The root check's findings, Block → Info (only with rootApproval).
    readonly property var findings: L.toArray(data ? data.findings : [])
                                    .map((f, i) => ({ f: f, i: i }))
                                    .sort((a, b) => (K.severityRank(String(a.f.severity)) - K.severityRank(String(b.f.severity))) || (a.i - b.i))
                                    .map(x => x.f)

    title: blocked ? i18nd(K.domain, "%1 cannot start without a password", name)
         : rootApproval ? i18nd(K.domain, "Allow %1 to start as administrator without a password?", name)
         : changed ? i18nd(K.domain, "%1 changed", name) : i18nd(K.domain, "Approve %1?", name)
    iconName: rootApproval && !blocked ? "dialog-password" : "security-medium"
    widthUnits: rootApproval ? 28 : 26
    maxHeightUnits: 30

    function approve() {
        instance.launcher.respond(requestId, "approve", {});
    }

    function cancel() {
        instance.launcher.cancel(requestId);
        close();
    }

    function askText() {
        const ask = K.methodAsk(String(data.method || ""), false);
        return ask !== "" ? i18nd(K.domain, ask) : "";
    }

    contentItem: ColumnLayout {
        spacing: 0

        Flickable {
            id: bodyFlick
            objectName: "approveBody"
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

                PlasmaComponents3.Label {
                    objectName: "approveLead"
                    visible: !approveFlyout.blocked
                    text: approveFlyout.rootApproval
                          ? i18nd(K.domain, "%1 will run as administrator, so it can change anything on this computer. Allow it only if you trust it. You will be asked for your password once now; after that it starts without asking, as long as it stays the same.", approveFlyout.name)
                          : approveFlyout.changed
                          ? (approveFlyout.data.changed
                             ? i18nd(K.domain, "%1 changed since you approved it to start without a password (changed: %2). Approve it again: you will be asked for your password once now, and after that it starts without asking.", approveFlyout.name, String(approveFlyout.data.changed))
                             : i18nd(K.domain, "%1 changed since you approved it to start without a password. Approve it again: you will be asked for your password once now, and after that it starts without asking.", approveFlyout.name))
                          : i18nd(K.domain, "Approve %1 to start without a password. You will be asked for your password once now; after that it starts without asking, as long as it stays the same.", approveFlyout.name)
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                CommandPreview {
                    objectName: "approveCommand"
                    instance: approveFlyout.instance
                    preview: ({ commandLine: String(approveFlyout.data.commandLine || ""),
                                warnings: approveFlyout.blocked ? [] : L.toArray(approveFlyout.data.warnings) })
                    Layout.fillWidth: true
                }
                // what else the approval will hold: the folder, every variable, the limits
                GridLayout {
                    objectName: "approveSettings"
                    columns: 2
                    columnSpacing: Kirigami.Units.largeSpacing
                    rowSpacing: 0
                    Layout.fillWidth: true
                    PlasmaComponents3.Label {
                        text: i18ndc(K.domain, "@label", "Working folder:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        objectName: "approveFolder"
                        text: approveFlyout.folder
                        textFormat: Text.PlainText
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        text: i18ndc(K.domain, "@label", "Variables:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        objectName: "approveEnvironment"
                        text: approveFlyout.environment.length > 0 ? approveFlyout.environment.join("\n")
                                                                   : i18ndc(K.domain, "no variables of its own", "None of its own")
                        textFormat: Text.PlainText
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        visible: approveFlyout.limits.length > 0
                        text: i18ndc(K.domain, "@label", "Limits:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        objectName: "approveLimits"
                        visible: approveFlyout.limits.length > 0
                        text: approveFlyout.limits.join(i18ndc(K.domain, "separator of a list in a sentence", ", "))
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
                // the root check's findings (rootApproval): what the root approval would list
                ColumnLayout {
                    objectName: "approveFindings"
                    visible: approveFlyout.findings.length > 0 && !approveFlyout.blocked
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    Repeater {
                        model: approveFlyout.blocked ? [] : approveFlyout.findings
                        delegate: RowLayout {
                            required property var modelData
                            objectName: "approveFinding-" + modelData.code
                            spacing: Kirigami.Units.smallSpacing
                            Layout.fillWidth: true
                            Kirigami.Icon {
                                source: K.severityIcon(String(modelData.severity))
                                Accessible.name: i18nd(K.domain, K.severityLabel(String(modelData.severity)))
                                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                                Layout.alignment: Qt.AlignTop
                            }
                            PlasmaComponents3.Label {
                                text: String(modelData.text || modelData.code)
                                textFormat: Text.PlainText
                                wrapMode: Text.Wrap
                                Layout.fillWidth: true
                            }
                        }
                    }
                }
                HintMessage {
                    objectName: "approveUserVariables"
                    visible: approveFlyout.userVariables.length > 0 && !approveFlyout.blocked
                    type: "warning"
                    text: i18nd(K.domain, "These variables name files or folders that programs running as you can change: %1. The approved program could read settings or start programs from there as administrator. Approve it only if that is safe.", approveFlyout.userVariables.join(", "))
                    Layout.fillWidth: true
                }
                PlasmaComponents3.Label {
                    objectName: "approveCopy"
                    visible: approveFlyout.data.copy === true && !approveFlyout.blocked
                    text: i18nd(K.domain, "Your script will be stored as a protected copy that only the administrator can change, and the copy is what will start. Changes to the original are used only after you update the copy and approve it again. The copy:")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                PlasmaComponents3.Label {
                    objectName: "approveCopyPath"
                    visible: approveFlyout.data.copy === true && !approveFlyout.blocked
                    text: String(approveFlyout.data.copyPath || "")
                    textFormat: Text.PlainText
                    font: Kirigami.Theme.smallFont
                    wrapMode: Text.WrapAnywhere
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.largeSpacing
                }
                PlasmaComponents3.Label {
                    objectName: "approveScope"
                    visible: !approveFlyout.blocked
                    text: i18nd(K.domain, "Only this program, with exactly these settings, will be approved. Other programs running as you can start it too, but they cannot use the approval to start anything else as administrator.")
                    textFormat: Text.PlainText
                    font: Kirigami.Theme.smallFont
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                PlasmaComponents3.Label {
                    // what an approval cannot cover, in one sentence
                    objectName: "approveReads"
                    visible: !approveFlyout.blocked
                    text: i18nd(K.domain, "Approve only programs that do not read scripts or settings you can change, because those could be changed later without asking.")
                    textFormat: Text.PlainText
                    font: Kirigami.Theme.smallFont
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                HintMessage {
                    objectName: "approveWindows"
                    visible: approveFlyout.data.gui === true && !approveFlyout.blocked
                    type: "warning"
                    text: i18nd(K.domain, "It may open windows. A program with windows, such as a file manager, an editor or a terminal, can be used to start other programs, so another program running as you could then do anything as administrator through it. Approve only programs that do one fixed job.")
                    Layout.fillWidth: true
                }
                HintMessage {
                    objectName: "approveTerminal"
                    visible: approveFlyout.data.terminal === true && !approveFlyout.blocked
                    type: "warning"
                    text: i18nd(K.domain, "It runs in a terminal and reads what is typed there. Another program running as you could start it in a terminal of its own and type into it, so approve it only if that is safe.")
                    Layout.fillWidth: true
                }
                PlasmaComponents3.Label {
                    objectName: "approveAsk"
                    visible: approveFlyout.blocker === "" && approveFlyout.askText() !== ""
                    text: approveFlyout.askText()
                    textFormat: Text.PlainText
                    font: Kirigami.Theme.smallFont
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                HintMessage {
                    objectName: "approveBlocker"
                    visible: approveFlyout.blocker !== ""
                    type: "error"
                    text: approveFlyout.blocker
                    Layout.fillWidth: true
                }
                HintMessage {
                    objectName: "approveError"
                    visible: approveFlyout.error !== "" && approveFlyout.blocker === ""
                    type: "error"
                    text: approveFlyout.error
                    Layout.fillWidth: true
                }
            }
        }
    }

    footer: RowLayout {
        PlasmaComponents3.Button {
            objectName: "approveButton"
            visible: approveFlyout.blocker === ""
            text: approveFlyout.error !== "" ? i18ndc(K.domain, "@action:button", "Try Again")
                                             : i18ndc(K.domain, "@action:button", "Approve and Run")
            icon.name: "security-medium"
            highlighted: true
            onClicked: approveFlyout.approve()
        }
        PlasmaComponents3.Button {
            objectName: "cancelButton"
            text: approveFlyout.blocker !== "" ? i18ndc(K.domain, "@action:button", "Close")
                                               : i18ndc(K.domain, "@action:button", "Cancel")
            icon.name: "dialog-cancel"
            onClicked: approveFlyout.cancel()
        }
    }
}
