// SPDX-License-Identifier: GPL-2.0-or-later
//
// RootSection — running as administrator. Item layer only (not for links): the runAsRoot switch,
// and — only while the effective runAsRoot is true — the method, display pass-through and
// dangerous-variable rows. On the global and preset layers only the default method is shown, under
// its own title.
//
// The switch never writes runAsRoot itself: switching it on asks the editor for the confirmation
// (form.rootConfirmRequested()); switching it off removes the key. Methods whose elevator is not
// available are disabled with the reason; "sudo without a password" is greyed out with S42 until
// the Security settings allow it, and says where to set it up when chosen.
// With that method, the item layer also says whether the item is approved to start without a
// password ("Approved to start without a password" with Remove, not approved yet, or "any
// program" chosen), from the SudoersSetup singleton (`sudoers`, read again when the section loads);
// while the method cannot be used it never says that an approval is coming, but what the start does:
// with the widget's setting off another way asks (N27); with the setting on and no usable rule
// (S43) the item does not start, because the resolver keeps a method the item sets itself.
//
// Layout: the rows with long help or warning texts get a bounded preferred width. A FormLayout takes
// the widest row's implicit width (an unwrapped sentence) as the width it needs, switches to narrow
// mode when the page is narrower — labels above the fields, "Administrator:" above the switch — and
// stays there (Kirigami only re-measures in wide mode). Bounded, the texts wrap and the labels stay
// beside the fields like on the other editor pages.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import io.github.cir0cuit.superlaunchbox.core

import "../../kinds.js" as K
import ".."

Kirigami.FormLayout {
    id: section

    property var form

    readonly property bool itemLayer: section.form.formLayer === "item"
    /// Preferred width of rows with wrapping texts (see the layout note above).
    readonly property real textRowWidth: Kirigami.Units.gridUnit * 20
    /// The passwordless approvals (SudoersSetup; tests pass a fake).
    property var sudoers: SudoersSetup
    readonly property string itemKey: section.form.item && section.form.item.key ? String(section.form.item.key) : ""
    readonly property bool noPasswdShown: section.itemLayer && section.form.effectiveRoot && section.shownMethod === "sudo-nopasswd" && section.itemKey !== ""
    readonly property var noPasswdApprovals: noPasswdShown && sudoers && sudoers.approvals
                                             ? Array.from(sudoers.approvals).filter(a => a && a.key === section.itemKey) : []
    /// The widget's setting is off: the start falls back to another way to ask (N27).
    readonly property bool noPasswdReplaced: {
        const v = section.form.validity;
        return !!v && !!v.notes && Array.from(v.notes).indexOf("N27") !== -1;
    }
    /// The method cannot be used right now (passwordless sudo not set up, or sudo still asks), so no
    /// approval happens: the item does not start (S43). Unknown without tools.
    readonly property bool noPasswdUnusable: {
        const tools = section.form.tools;
        const list = tools && tools.elevators ? Array.from(tools.elevators) : [];
        const e = list.find(m => m && m.id === "sudo-nopasswd");
        return !!e && e.available !== true;
    }
    readonly property string shownMethod: {
        const v = section.form.value || {};
        if (v.elevationMethod !== undefined) {
            return String(v.elevationMethod);
        }
        const e = section.form.effective || {};
        return e.elevationMethod !== undefined ? String(e.elevationMethod) : "";
    }

    Item {
        visible: !section.itemLayer
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "Default method for items that run as administrator")
    }

    InheritField {
        field: "runAsRoot"
        form: section.form
        editor: "switch"
        showCaption: false
        checkText: i18nd(K.domain, "Run as administrator")
        Kirigami.FormData.label: i18nd(K.domain, "Administrator:")
    }

    InheritField {
        field: "elevationMethod"
        form: section.form
        condition: !section.itemLayer || section.form.effectiveRoot
        helpText: section.shownMethod === "sudo-nopasswd"
                  ? i18nd(K.domain, "sudo starts it without a password dialog. This needs passwordless sudo, set up in the settings under Security → Passwordless sudo.")
                  : ""
        Layout.preferredWidth: section.textRowWidth
        Kirigami.FormData.label: i18nd(K.domain, "Run as administrator with:")
    }

    RowLayout {
        objectName: "noPasswdApproval"
        visible: section.noPasswdShown
        Layout.preferredWidth: section.textRowWidth
        Kirigami.FormData.label: i18nd(K.domain, "Without a password:")
        QQC2.Label {
            objectName: "noPasswdApprovalText"
            text: section.noPasswdReplaced
                  ? i18nd(K.domain, "Not in use: passwordless sudo is turned off in Super Launchbox (settings: Security → Passwordless sudo), so another way asks for the password when it starts.")
                  : section.noPasswdUnusable
                  ? i18nd(K.domain, "Not in use: passwordless sudo is not set up for Super Launchbox, or sudo still asks for a password. The program does not start until it is set up or you choose another way to ask for the password.")
                  : section.sudoers && section.sudoers.helperMode === "any"
                  ? i18nd(K.domain, "Starts without a password: \"Any program\" is chosen in the settings under Security → Passwordless sudo.")
                  : section.noPasswdApprovals.length > 0
                    ? i18nd(K.domain, "Approved to start without a password.")
                    : i18nd(K.domain, "Not approved yet. The first time it starts, you are asked for your password once to approve it; after that it starts without asking.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
        QQC2.Button {
            objectName: "removeNoPasswdApproval"
            visible: section.noPasswdApprovals.length > 0 && !!section.sudoers && section.sudoers.helperMode !== "any"
            enabled: !!section.sudoers && section.sudoers.busy !== true
            text: i18ndc(K.domain, "@action:button", "Remove")
            onClicked: section.sudoers.removeApproval(String(section.noPasswdApprovals[0].id))
        }
    }

    InheritField {
        field: "rootDisplay"
        form: section.form
        condition: section.form.effectiveRoot
        checkText: i18nd(K.domain, "Allow it to open windows on your screen")
        helpText: i18nd(K.domain, "Off by default. Needed only for programs with a window.")
        Layout.preferredWidth: section.textRowWidth
        Kirigami.FormData.label: i18nd(K.domain, "Display:")
    }

    InheritField {
        field: "allowDangerousEnv"
        form: section.form
        condition: section.form.effectiveRoot
        checkText: i18nd(K.domain, "Pass every environment variable")
        warningText: i18nd(K.domain, "Variables that change how programs load code can make the program run other code as administrator.")
        Layout.preferredWidth: section.textRowWidth
        Kirigami.FormData.label: i18nd(K.domain, "Environment:")
    }

    function refreshApprovals() {
        if (section.noPasswdShown && section.sudoers && typeof section.sudoers.refresh === "function") {
            section.sudoers.refresh();
        }
    }
    onNoPasswdShownChanged: refreshApprovals()
    Component.onCompleted: refreshApprovals()
}
