// SPDX-License-Identifier: GPL-2.0-or-later
//
// SudoSetupDialog — asks before the Security page changes something that needs the administrator
// password. One dialog for every request, said in plain words for someone who has never
// heard of sudoers or polkit, and never with a command line:
//   helper  / install   what changes (programs set to "sudo without a password" start without a
//                       password; with mode "approved" each one asks for the password once first),
//                       that sudo itself and terminals keep asking, and what other programs running
//                       as the user can do: with "approved" start the approved programs exactly as
//                       approved and nothing else, with "any" start any program as administrator;
//                       accountOn: the whole-account rule lets everything through for now;
//   account / install   several warnings, each on its own line (any program could act as
//                       administrator without asking first; the password no longer guards
//                       administrator access; only for a computer the user alone uses; "Only for
//                       Super Launchbox" is the safer choice), and an explicit "I understand" box:
//                       the confirm button stays disabled until it is ticked;
//   either  / remove    what changes back (for the helper: the approved programs are cleared too;
//                       accountOn: programs keep starting without a password through that rule),
//                       and (when the page asks for it) the box "Also stop offering sudo without a
//                       password", ticked: Super Launchbox runs sudo with -n, which never asks, so
//                       programs set to that method would fail after the removal;
//   mode    / any       the honest warning (any program running as the user could then start any
//                       program as administrator) and an explicit "I understand" box;
//   mode    / approved  that only approved programs start without a password from now on;
//   outside / remove    a rule made outside Super Launchbox (covers "all" | "main-helper" |
//                       "helper"): the file by name, what happens after it (for "all": whether sudo
//                       still works for the account, from otherAccess), that a copy is kept where
//                       only the administrator can read it, and for "all" the box "First set up
//                       'Only for Super Launchbox'" (offerHelperFirst; ticked by default; the page
//                       then sets it up and removes the file after it, two password prompts);
//   stop-rule / install | remove   stopping administrator programs after a Plasma restart without
//                       the password: what it allows, that it applies to every account (each stops
//                       only its own programs), and how to take it back.
// Helper and account installs also offer "Make it the default for programs that run as
// administrator" (useByDefault, on by default), which the page applies after a successful set-up.
// alreadyOn (a helper install while a rule made elsewhere already allows it) adds a line on what
// setting it up here changes.
//
// API: kind ("helper" | "account" | "mode" | "outside" | "stop-rule"), action ("install" |
// "remove"; for "mode": "approved" | "any"), ask(kind, action, options) with options {alreadyOn,
// offerStop, mode, accountOn, file, covers, otherAccess, offerHelperFirst, backupDir} resets the
// boxes and opens the dialog, signal confirmed(kind, action, useByDefault, stopOffering,
// helperFirst). confirmAction is the footer's confirm action (tests read its `enabled`).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K
import "../controls" as Controls

Kirigami.Dialog {
    id: dialog

    property string kind: "helper"
    property string action: "install"
    readonly property bool install: action === "install"
    readonly property bool accountInstall: kind === "account" && install
    readonly property bool helperInstall: kind === "helper" && install
    /// A rule of Super Launchbox is set up (helper or account), not the other requests.
    readonly property bool ruleInstall: helperInstall || accountInstall
    readonly property bool ruleRemove: (kind === "helper" || kind === "account") && action === "remove"
    readonly property bool modeChange: kind === "mode"
    readonly property bool modeAny: modeChange && action === "any"
    readonly property bool outsideRemove: kind === "outside"
    readonly property bool stopRule: kind === "stop-rule"
    /// The mode in place ("approved" | "any"), for the helper set-up texts.
    property string mode: "approved"
    property bool alreadyOn: false
    property bool accountOn: false
    property bool offerStop: false
    /// outside: the file, what the rule covers, whether another rule still lets the account use sudo.
    property string file: ""
    property string covers: "all"
    property string otherAccess: "unknown"
    property bool offerHelperFirst: false
    property string backupDir: "/var/lib/superlaunchbox/removed-sudoers"
    readonly property bool helperFirstShown: outsideRemove && covers === "all" && offerHelperFirst
    property bool understood: false
    property bool useByDefault: true
    property bool stopOffering: true
    property bool helperFirst: true
    readonly property bool helperFirstTicked: helperFirstShown && helperFirst
    readonly property real textWidth: Kirigami.Units.gridUnit * 24

    signal confirmed(string kind, string action, bool useByDefault, bool stopOffering, bool helperFirst)

    function ask(newKind, newAction, options) {
        const o = options || {};
        kind = newKind;
        action = newAction;
        alreadyOn = o.alreadyOn === true;
        accountOn = o.accountOn === true;
        offerStop = o.offerStop === true;
        mode = o.mode === "any" ? "any" : "approved";
        file = o.file ? String(o.file) : "";
        covers = o.covers === "main-helper" || o.covers === "helper" ? String(o.covers) : "all";
        otherAccess = o.otherAccess === "yes" || o.otherAccess === "no" ? String(o.otherAccess) : "unknown";
        offerHelperFirst = o.offerHelperFirst === true;
        backupDir = o.backupDir ? String(o.backupDir) : "/var/lib/superlaunchbox/removed-sudoers";
        // a click on a box replaces its binding, so the boxes are reset themselves too
        understood = false;
        understandBox.checked = false;
        understandAnyBox.checked = false;
        useByDefault = true;
        useByDefaultBox.checked = true;
        stopOffering = true;
        stopOfferingBox.checked = true;
        helperFirst = true;
        helperFirstBox.checked = true;
        open();
    }

    property Kirigami.Action confirmAction: Kirigami.Action {
        objectName: "confirmSudoAction"
        text: dialog.modeAny ? i18ndc(K.domain, "@action:button", "Allow Any Program")
            : dialog.modeChange ? i18ndc(K.domain, "@action:button", "Only Approved Programs")
            : dialog.stopRule && dialog.install ? i18ndc(K.domain, "@action:button", "Allow")
            : !dialog.install ? i18ndc(K.domain, "@action:button", "Remove")
            : dialog.kind === "account" ? i18ndc(K.domain, "@action:button", "Set Up for My Whole Account")
            : i18ndc(K.domain, "@action:button", "Set Up")
        icon.name: dialog.modeAny ? "dialog-warning" : dialog.modeChange ? "security-high"
                 : !dialog.install ? "edit-delete-remove" : dialog.kind === "account" ? "dialog-warning" : "security-medium"
        enabled: !(dialog.accountInstall || dialog.modeAny) || dialog.understood
        onTriggered: {
            dialog.confirmed(dialog.kind, dialog.action, dialog.ruleInstall && dialog.useByDefault,
                             !dialog.install && dialog.offerStop && dialog.stopOffering && !dialog.helperFirstTicked,
                             dialog.helperFirstTicked);
            dialog.close();
        }
    }

    objectName: "sudoSetupDialog"
    // every title asks what the confirm button does
    title: {
        if (modeAny) {
            return i18ndc(K.domain, "@title:window", "Allow any program without a password?");
        }
        if (modeChange) {
            return i18ndc(K.domain, "@title:window", "Allow only approved programs?");
        }
        if (stopRule) {
            return install ? i18ndc(K.domain, "@title:window", "Allow stopping without a password?")
                           : i18ndc(K.domain, "@title:window", "Ask for the password again?");
        }
        if (outsideRemove) {
            return covers === "main-helper" ? i18ndc(K.domain, "@title:window", "Remove the older rule for the administrator helper?")
                 : covers === "helper" ? i18ndc(K.domain, "@title:window", "Remove passwordless sudo for Super Launchbox?")
                 : i18ndc(K.domain, "@title:window", "Remove passwordless sudo for your whole account?");
        }
        if (install) {
            return kind === "account" ? i18ndc(K.domain, "@title:window", "Passwordless sudo for your whole account?")
                                      : i18ndc(K.domain, "@title:window", "Passwordless sudo for Super Launchbox?");
        }
        return kind === "account" ? i18ndc(K.domain, "@title:window", "Remove passwordless sudo for your whole account?")
                                  : i18ndc(K.domain, "@title:window", "Remove Super Launchbox's passwordless sudo?");
    }
    padding: Kirigami.Units.largeSpacing
    standardButtons: QQC2.Dialog.Cancel
    customFooterActions: [dialog.confirmAction]

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        // ---- helper / install ----
        QQC2.Label {
            objectName: "helperWhat"
            visible: dialog.helperInstall
            text: dialog.mode === "any"
                  ? i18nd(K.domain, "Programs set to \"sudo without a password\" in Super Launchbox will start without asking for a password.")
                  : i18nd(K.domain, "Programs set to \"sudo without a password\" in Super Launchbox will start without asking for a password. Each one asks for your password once first, to be approved, and again only when it changes.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        QQC2.Label {
            objectName: "helperUnchanged"
            visible: dialog.helperInstall
            text: i18nd(K.domain, "sudo in a terminal keeps asking for your password, and so does everything else that asks for the administrator password.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.HintMessage {
            objectName: "helperCaveat"
            visible: dialog.helperInstall
            type: dialog.mode === "any" ? "warning" : "info"
            text: dialog.mode === "any"
                  ? i18nd(K.domain, "With \"Any program\" chosen, other programs on your account could also use this rule to start programs as administrator. Every start is written to the system log, and you can switch to \"Only programs I approve\" on the Security page at any time.")
                  : i18nd(K.domain, "Other programs that run as you could start the programs you approved, exactly as you approved them, but they cannot use this to start anything else as administrator.")
            Layout.preferredWidth: dialog.textWidth
        }
        // only with "Any program": with "Only programs I approve" nothing else can be started this
        // way, and the line would blur the difference to the rule for the whole account
        Controls.HintMessage {
            objectName: "helperWho"
            visible: dialog.helperInstall && dialog.mode === "any"
            type: "info"
            text: i18nd(K.domain, "Best on a computer that only you use.")
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.HintMessage {
            objectName: "accountOnNote"
            visible: dialog.helperInstall && dialog.accountOn
            type: "info"
            text: i18nd(K.domain, "The rule for your whole account currently lets everything through. This rule takes over once that one is removed.")
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- account / install: the warnings ----
        QQC2.Label {
            objectName: "accountWhat"
            visible: dialog.accountInstall
            text: i18nd(K.domain, "sudo will stop asking for your password, for every command and every program. Please read this first:")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.HintMessage {
            objectName: "accountWarningPrograms"
            visible: dialog.accountInstall
            type: "warning"
            text: i18nd(K.domain, "Every program you run could then act as administrator without asking you first.")
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.HintMessage {
            objectName: "accountWarningPassword"
            visible: dialog.accountInstall
            type: "warning"
            text: i18nd(K.domain, "Your password no longer guards administrator access: anyone at your unlocked computer could change or install anything on it.")
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.HintMessage {
            objectName: "accountWarningWho"
            visible: dialog.accountInstall
            type: "warning"
            text: i18nd(K.domain, "Set it up only on a computer that you alone use.")
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.HintMessage {
            objectName: "accountSaferChoice"
            visible: dialog.accountInstall
            type: "info"
            text: i18nd(K.domain, "If you only want programs from Super Launchbox to start without a password, cancel and choose \"Only for Super Launchbox\" with \"Only programs I approve\" instead. Then sudo itself and terminals keep asking for your password, and other programs running as you can start only the programs you approved.")
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.WrapCheckBox {
            id: understandBox
            objectName: "understandRisk"
            visible: dialog.accountInstall
            text: i18nd(K.domain, "I understand the risks and want sudo to stop asking for my password")
            checked: dialog.understood
            onToggled: dialog.understood = checked
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- mode: any program / only approved programs ----
        Controls.HintMessage {
            objectName: "modeAnyWarning"
            visible: dialog.modeAny
            type: "warning"
            text: i18nd(K.domain, "Other programs on your account could then also start programs as administrator without a password, not only the ones you approved. Choose it if you trust the software you run. Every start is written to the system log, and you can switch back at any time.")
            Layout.preferredWidth: dialog.textWidth
        }
        QQC2.Label {
            objectName: "modeAnyKeeps"
            visible: dialog.modeAny
            text: i18nd(K.domain, "Programs set to \"sudo without a password\" then start without asking for a password. The first time, and after a change, you only confirm that the program may run as administrator. sudo itself and terminals keep asking for your password.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.WrapCheckBox {
            id: understandAnyBox
            objectName: "understandAny"
            visible: dialog.modeAny
            text: i18nd(K.domain, "I understand that other programs on my account could use this too")
            checked: dialog.understood
            onToggled: dialog.understood = checked
            Layout.preferredWidth: dialog.textWidth
        }
        QQC2.Label {
            objectName: "modeApprovedWhat"
            visible: dialog.modeChange && !dialog.modeAny
            text: i18nd(K.domain, "From now on, only programs you approved start without a password. Any other program set to \"sudo without a password\" asks for your password once, the first time it starts, to be approved. Programs you approved before keep starting without a password.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- helper install while a rule made elsewhere already allows it ----
        Controls.HintMessage {
            objectName: "alreadyOnNote"
            visible: dialog.helperInstall && dialog.alreadyOn
            type: "info"
            text: i18nd(K.domain, "sudo already allows this through a rule made outside Super Launchbox. Setting it up here adds a rule of Super Launchbox's own, which you can later remove on this page. The other rule stays until it is changed where it was made.")
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- outside / remove: a rule made outside Super Launchbox ----
        QQC2.Label {
            objectName: "outsideWhat"
            visible: dialog.outsideRemove
            text: dialog.covers === "main-helper"
                  ? i18nd(K.domain, "The file %1 holds an older rule that lets the Super Launchbox administrator helper start without a password. Super Launchbox no longer needs it.", dialog.file)
                  : dialog.covers === "helper"
                    ? i18nd(K.domain, "It was set up outside Super Launchbox, in the file %1. Programs set to \"sudo without a password\" then ask for the password, unless you set it up here.", dialog.file)
                    : i18nd(K.domain, "It was set up outside Super Launchbox, in the file %1.", dialog.file)
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        QQC2.Label {
            objectName: "outsideAfter"
            visible: dialog.outsideRemove && dialog.covers === "all"
            text: dialog.otherAccess === "yes"
                  ? i18nd(K.domain, "sudo then asks for your password again, unless another rule still allows it.")
                  : dialog.otherAccess === "no"
                    ? i18nd(K.domain, "No other rule lets your account use sudo, so sudo will not work for it afterwards; the administrator password still works for settings like this one.")
                    : i18nd(K.domain, "If no other rule lets your account use sudo, sudo will not work for it afterwards; the administrator password still works for settings like this one.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.WrapCheckBox {
            id: helperFirstBox
            objectName: "helperFirst"
            visible: dialog.helperFirstShown
            text: i18nd(K.domain, "First set up \"Only for Super Launchbox\", so programs you approve there can still start without a password")
            checked: dialog.helperFirst
            onToggled: dialog.helperFirst = checked
            Layout.preferredWidth: dialog.textWidth
        }
        QQC2.Label {
            objectName: "outsideBackup"
            visible: dialog.outsideRemove
            text: i18nd(K.domain, "Super Launchbox keeps a copy of the file in %1, which only the administrator can read.", dialog.backupDir)
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- stop-rule / install | remove ----
        QQC2.Label {
            objectName: "stopWhat"
            visible: dialog.stopRule && dialog.install
            text: i18nd(K.domain, "After a Plasma restart, you can then stop the programs Super Launchbox started for you as administrator without typing the password. Other programs that run as you could stop them too, but they cannot start anything with it, and stopping at once with \"Force Stop\" still asks.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.HintMessage {
            objectName: "stopAllAccounts"
            visible: dialog.stopRule && dialog.install
            type: "info"
            text: i18nd(K.domain, "This applies to every account on this computer; each can stop only the programs Super Launchbox started for it.")
            Layout.preferredWidth: dialog.textWidth
        }
        QQC2.Label {
            objectName: "stopRemoveWhat"
            visible: dialog.stopRule && !dialog.install
            text: i18nd(K.domain, "Stopping programs that run as administrator after a Plasma restart then asks for the administrator password again, for every account on this computer.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- remove ----
        QQC2.Label {
            objectName: "removeApprovals"
            visible: dialog.ruleRemove && dialog.kind === "helper"
            text: i18nd(K.domain, "The list of approved programs is cleared too: after a new set-up, each program asks to be approved again.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        QQC2.Label {
            objectName: "removeWhat"
            visible: dialog.ruleRemove
            // the other rule of Super Launchbox, or one made outside it, may still be in place
            text: dialog.kind === "account"
                  ? i18nd(K.domain, "sudo will ask for your password again, for every command, unless another rule still allows it.")
                  : dialog.accountOn
                  ? i18nd(K.domain, "The rule for your whole account stays, so programs still start as administrator without a password until you remove that one too.")
                  : i18nd(K.domain, "Super Launchbox will no longer be able to start programs as administrator without a password, unless another rule still allows it.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
        Controls.WrapCheckBox {
            id: stopOfferingBox
            objectName: "stopOffering"
            visible: !dialog.install && dialog.offerStop && !dialog.helperFirstTicked
            text: i18nd(K.domain, "Also stop offering \"sudo without a password\" in Super Launchbox, so that programs set to it ask for a password again instead of failing to start")
            checked: dialog.stopOffering
            onToggled: dialog.stopOffering = checked
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- set-ups of a rule ----
        Controls.WrapCheckBox {
            id: useByDefaultBox
            objectName: "useByDefault"
            visible: dialog.ruleInstall
            text: i18nd(K.domain, "Make it the default for programs that run as administrator")
            checked: dialog.useByDefault
            onToggled: dialog.useByDefault = checked
            Layout.preferredWidth: dialog.textWidth
        }

        // ---- every request ----
        QQC2.Label {
            objectName: "passwordOnce"
            text: {
                if (dialog.modeChange) {
                    return i18nd(K.domain, "Your computer asks for the administrator password once now, to change this. You can change it back on this page at any time.");
                }
                if (dialog.stopRule) {
                    return dialog.install
                        ? i18nd(K.domain, "Your computer asks for the administrator password once now, to add the permission. You can remove it on this page at any time.")
                        : i18nd(K.domain, "Your computer asks for the administrator password once now, to remove the permission.");
                }
                if (dialog.outsideRemove) {
                    return dialog.helperFirstTicked
                        ? i18nd(K.domain, "Your computer asks for the administrator password twice now: once to set up \"Only for Super Launchbox\", once to remove the file.")
                        : i18nd(K.domain, "Your computer asks for the administrator password once now, to remove the file.");
                }
                return dialog.install
                    ? i18nd(K.domain, "Your computer asks for the administrator password once now, to add the rule. You can remove it again on this page at any time.")
                    : i18nd(K.domain, "Your computer asks for the administrator password once now, to remove the rule.");
            }
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            font: Kirigami.Theme.smallFont
            Layout.fillWidth: true
            Layout.preferredWidth: dialog.textWidth
        }
    }
}
