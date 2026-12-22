// SPDX-License-Identifier: GPL-2.0-or-later
//
// InfoFlyout — item details and launch errors.
//
// mode "item": the item's icon (no badges), name and kind; then a two-column list of the facts
// that have a value — path (copy, open folder), folder, how it runs, the command line with its
// notes, the last run, the number of runs, the shortcut and its state, the login state, the AppImage
// signature, and every finding (Info included). A safety section shows the administrator approval
// (date, Revoke), whether it runs a protected copy (adopt: the copy's path and what that means), the
// signature details, and for administrator items whether running as administrator is set up (the
// helper and the polkit policy are installed). An item set to "sudo without a password" says whether
// it is approved to start without one ("Approved to start without a password" with Remove, not
// approved yet, or "any program" chosen), from the SudoersSetup singleton (`sudoers`, read again
// when the flyout opens). A folder sidecar that suggests administrator rights shows a hint whose
// action opens the editor's root page (the local confirmation happens there).
// Footer: Edit… (not immutable), Show Output, History.
//
// mode "error": the item name (or "Super Launchbox"), the error text as the C++ translated it, and
// the fix button of the code (E03 make executable and run again when the bit is set, or show why it
// could not be set, E04/E07/E13/E15 edit, E05 copy the install command, E09/E16 configure, E01
// remove an added file, R05 show output, R17 try again, S.. details).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../controls"
import "../views"
import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: infoFlyout

    objectName: "InfoFlyout"

    required property var instance
    required property var flow
    property string mode: "item"
    property string key
    property string code
    property string text
    property bool immutable: Plasmoid.immutable === true

    /// The row as read when the flyout opened (re-read on open()).
    property var row: ({})
    readonly property bool hasRow: row && row.key !== undefined && row.key !== ""
    readonly property var preview: mode === "item" && hasRow ? (instance.preview(key, {}) || {}) : ({})
    readonly property var findings: L.toArray(row.findings)
    /// Counts the changes of the approvals: rootApproval() and rootApprovals() are calls and do not notify.
    property int trustRevision: 0
    property Connections trustConnections: Connections {
        target: infoFlyout.instance
        function onTrustChanged() {
            infoFlyout.trustRevision++;
        }
    }
    readonly property var approval: trustRevision >= 0 && mode === "item" && hasRow && row.runAsRoot ? (instance.rootApproval(key) || {}) : ({})
    /// The protected copy (adopt) of an administrator item, "" when it has none.
    readonly property string adoptedPath: {
        if (trustRevision < 0 || mode !== "item" || !hasRow || !row.runAsRoot) {
            return "";
        }
        const entry = L.toArray(instance.rootApprovals()).find(a => a && a.key === key);
        return entry && entry.adoptedPath ? String(entry.adoptedPath) : "";
    }
    readonly property var signatureDetails: mode === "item" && hasRow && row.signature && instance.signatures ? (instance.signatures.details(key) || {}) : ({})
    readonly property bool sidecarSuggestsRoot: mode === "item" && hasRow && !row.runAsRoot && instance.store.sidecarSuggestsRoot(key) === true
    /// E03: waiting for the execute bit before launching again.
    property bool waitingForExecutable: false
    /// The passwordless approvals (SudoersSetup; tests pass a fake).
    property var sudoers: SudoersSetup
    readonly property bool noPasswdItem: mode === "item" && hasRow && row.runAsRoot === true && row.elevationMethod === "sudo-nopasswd"
    readonly property var noPasswdApprovals: noPasswdItem && sudoers && sudoers.approvals ? L.toArray(sudoers.approvals).filter(a => a && a.key === key) : []

    title: mode === "error" ? (hasRow ? String(row.name) : i18nd(K.domain, "Super Launchbox")) : (hasRow ? String(row.name) : "")
    iconName: mode === "error" ? "dialog-error" : ""
    widthUnits: 28
    maxHeightUnits: 30

    onOpened: {
        refreshRow();
        if (row.shortcut) {
            instance.refreshShortcutStates(); // another program may have taken or freed it
        }
    }
    onKeyChanged: refreshRow()
    Component.onCompleted: refreshRow()

    property Connections modelConnections: Connections {
        target: infoFlyout.instance ? infoFlyout.instance.model : null
        ignoreUnknownSignals: true
        function onDataChanged() {
            if (!infoFlyout.row.shortcut) {
                return;
            }
            const now = infoFlyout.instance.model.get(infoFlyout.key) || {};
            if (now.shortcut && (now.shortcutState !== infoFlyout.row.shortcutState || now.shortcutConflict !== infoFlyout.row.shortcutConflict)) {
                infoFlyout.row = now;
            }
        }
    }

    function refreshRow() {
        row = key !== "" ? (instance.model.get(key) || {}) : {};
        if (noPasswdItem && sudoers && typeof sudoers.refresh === "function") {
            sudoers.refresh();
        }
    }

    /// The method cannot be used right now (no approval happens): the item keeps the method it sets
    /// itself and does not start (S43); where the start falls back, the row shows the other method.
    readonly property bool noPasswdUnusable: {
        const list = instance && instance.tools && instance.tools.elevators ? L.toArray(instance.tools.elevators) : [];
        const e = list.find(m => m && m.id === "sudo-nopasswd");
        return !!e && e.available !== true;
    }

    function noPasswdText() {
        if (noPasswdUnusable) {
            return i18nd(K.domain, "Not in use: passwordless sudo is not set up for Super Launchbox, or sudo still asks for a password. The program does not start until it is set up or you choose another way to ask for the password.");
        }
        if (sudoers && sudoers.helperMode === "any") {
            return i18nd(K.domain, "Starts without a password: \"Any program\" is chosen in the settings under Security → Passwordless sudo.");
        }
        if (noPasswdApprovals.length > 0) {
            return i18nd(K.domain, "Approved to start without a password (%1).", flow.dateTimeText(Number(noPasswdApprovals[0].approvedMs || 0)));
        }
        return i18nd(K.domain, "Not approved to start without a password yet. The next time it starts, you are asked for your password once to approve it.");
    }

    function modeText() {
        const label = K.valueLabel("runMode", row.mode);
        const modeLabel = label !== "" ? i18nd(K.domain, label) : String(row.mode || "");
        const method = K.methodName(row.elevationMethod); // never the id "sudo-nopasswd"
        return row.runAsRoot ? i18nd(K.domain, "%1, as administrator with %2", modeLabel, method !== "" ? i18nd(K.domain, method) : "")
                             : modeLabel;
    }

    function shortcutText() {
        const nativeText = RunOptions.nativeShortcut(String(row.shortcut || ""));
        const shown = nativeText !== "" ? nativeText : String(row.shortcut || "");
        if (row.shortcutState === "conflict") {
            return row.shortcutConflict ? i18nd(K.domain, "%1, used by %2", shown, String(row.shortcutConflict))
                                        : i18nd(K.domain, "%1 (taken by another program)", shown);
        }
        if (row.shortcutState === "unavailable") {
            return i18nd(K.domain, "%1 (not available)", shown);
        }
        return shown;
    }

    function findingText(f) {
        const t = RunOptions.findingText(String(f.code), L.toArray(f.args).map(a => String(a)));
        return t !== "" ? t : String(f.code);
    }

    /// {text, action} of the fix button for the error code, or null.
    readonly property var fix: {
        if (mode !== "error") {
            return null;
        }
        const c = String(code || "");
        if (c === "E03" && key !== "") {
            return { id: "makeExecutable", text: i18ndc(K.domain, "@action:button", "Make Executable and Run") };
        }
        if ((c === "E04" || c === "E07" || c === "E13" || c === "E15") && key !== "") {
            return { id: "edit", text: i18ndc(K.domain, "@action:button", "Edit Item…") };
        }
        if (c === "E05" && key !== "" && installHint !== "") {
            return { id: "copyInstall", text: i18ndc(K.domain, "@action:button", "Copy Install Command") };
        }
        if (c === "E09" || c === "E16") {
            return { id: "configure", text: i18ndc(K.domain, "@action:button", "Configure…") };
        }
        if (c === "E01" && hasRow && row.folderId === "extra") {
            return { id: "removeExtra", text: i18ndc(K.domain, "@action:button", "Remove from Widget") };
        }
        if (c === "R05" && key !== "") {
            return { id: "showOutput", text: i18ndc(K.domain, "@action:button", "Show Output") };
        }
        if (c === "R17" && key !== "") {
            return { id: "retry", text: i18ndc(K.domain, "@action:button", "Try Again") };
        }
        if (c.startsWith("S") && key !== "") {
            return { id: "details", text: i18ndc(K.domain, "@action:button", "Details…") };
        }
        return null;
    }
    readonly property string installHint: {
        if (mode !== "error" || code !== "E05" || key === "") {
            return "";
        }
        const p = instance.preview(key, {}) || {};
        const args = L.toArray(p.errorArgs);
        return args.length > 1 ? String(instance.tools.installHint(String(args[1])) || "") : "";
    }

    function runFix() {
        if (!fix) {
            return;
        }
        switch (fix.id) {
        case "makeExecutable":
            instance.makeExecutable([key]);
            waitingForExecutable = true;
            executableTimer.attempts = 0;
            executableTimer.restart();
            break;
        case "edit":
            flow.editItem(key, "");
            close();
            break;
        case "copyInstall":
            instance.copyText(installHint);
            break;
        case "configure":
            flow.configure();
            close();
            break;
        case "removeExtra":
            instance.store.removeExtraFile(String(row.path));
            close();
            break;
        case "showOutput":
            instance.showLog(key, "");
            close();
            break;
        case "retry":
            close();
            flow.activate(key, null, undefined);
            break;
        case "details":
            mode = "item";
            refreshRow();
            break;
        }
    }

    /// The execute bit could not be set (LaunchFlow): shown here when this flyout waits for it.
    function executableFailed(error) {
        if (!waitingForExecutable) {
            return false;
        }
        executableTimer.stop();
        waitingForExecutable = false;
        text = error;
        return true;
    }

    // E03: check the execute bit for at most 10 s, then launch again.
    property Timer executableTimer: Timer {
        property int attempts: 0
        interval: 500
        repeat: true
        onTriggered: {
            attempts++;
            const r = infoFlyout.instance.model.get(infoFlyout.key) || {};
            if (r.executable === true) {
                stop();
                infoFlyout.waitingForExecutable = false;
                infoFlyout.close();
                infoFlyout.flow.activate(infoFlyout.key, null, undefined);
            } else if (attempts >= 20) {
                stop();
                infoFlyout.waitingForExecutable = false;
            }
        }
    }

    contentItem: ColumnLayout {
        spacing: Kirigami.Units.smallSpacing

        // ---- error mode ----
        PlasmaComponents3.Label {
            objectName: "errorText"
            visible: infoFlyout.mode === "error"
            text: infoFlyout.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }

        // ---- item mode ----
        RowLayout {
            objectName: "infoHeader"
            visible: infoFlyout.mode === "item" && infoFlyout.hasRow
            spacing: Kirigami.Units.largeSpacing
            Layout.fillWidth: true

            ItemIcon {
                iconPx: Kirigami.Units.iconSizes.large
                showBadges: false
                iconSource: String(infoFlyout.row.iconSource || "")
                iconFallback: String(infoFlyout.row.iconFallback || "")
                Layout.preferredWidth: Kirigami.Units.iconSizes.large
                Layout.preferredHeight: Kirigami.Units.iconSizes.large
            }
            ColumnLayout {
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true
                Kirigami.Heading {
                    objectName: "infoName"
                    level: 3
                    text: String(infoFlyout.row.name || "")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                KindChip {
                    kind: String(infoFlyout.row.kind || "unknown")
                }
            }
        }

        HintMessage {
            objectName: "sidecarHint"
            visible: infoFlyout.mode === "item" && infoFlyout.sidecarSuggestsRoot
            type: "info"
            text: i18nd(K.domain, "The folder settings suggest running this item as administrator.")
            actionText: infoFlyout.immutable ? "" : i18ndc(K.domain, "@action:button", "Run as Administrator…")
            onActionTriggered: {
                infoFlyout.flow.editItem(infoFlyout.key, "root");
                infoFlyout.close();
            }
        }

        QQC2.ScrollView {
            id: detailsScroll
            visible: infoFlyout.mode === "item" && infoFlyout.hasRow
            clip: true
            contentWidth: availableWidth
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredHeight: Math.min(details.implicitHeight, Kirigami.Units.gridUnit * 22)

            GridLayout {
                id: details
                objectName: "infoDetails"
                width: detailsScroll.availableWidth
                columns: 2
                columnSpacing: Kirigami.Units.largeSpacing
                rowSpacing: Kirigami.Units.smallSpacing

                readonly property var r: infoFlyout.row

                // Path
                PlasmaComponents3.Label {
                    visible: !!details.r.path
                    text: i18ndc(K.domain, "@label", "Path:")
                    Layout.alignment: Qt.AlignRight | Qt.AlignTop
                }
                RowLayout {
                    visible: !!details.r.path
                    spacing: 0
                    Layout.fillWidth: true
                    QQC2.TextArea {
                        objectName: "infoPath"
                        text: String(details.r.path || "")
                        textFormat: TextEdit.PlainText
                        readOnly: true
                        selectByMouse: true
                        wrapMode: TextEdit.WrapAnywhere
                        background: null
                        padding: 0
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.ToolButton {
                        icon.name: "edit-copy"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Copy")
                        Accessible.name: text
                        PlasmaComponents3.ToolTip.text: text
                        PlasmaComponents3.ToolTip.visible: hovered
                        onClicked: infoFlyout.instance.copyText(String(details.r.path))
                    }
                    PlasmaComponents3.ToolButton {
                        icon.name: "document-open-folder"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Open Folder")
                        Accessible.name: text
                        PlasmaComponents3.ToolTip.text: text
                        PlasmaComponents3.ToolTip.visible: hovered
                        onClicked: infoFlyout.instance.openContainingFolder(infoFlyout.key)
                    }
                }
                // Folder
                PlasmaComponents3.Label {
                    visible: !!details.r.folderLabel
                    text: i18ndc(K.domain, "@label", "Folder:")
                    Layout.alignment: Qt.AlignRight
                }
                PlasmaComponents3.Label {
                    visible: !!details.r.folderLabel
                    text: String(details.r.folderLabel || "")
                    textFormat: Text.PlainText
                    elide: Text.ElideMiddle
                    Layout.fillWidth: true
                }
                // Run mode
                PlasmaComponents3.Label {
                    objectName: "infoModeLabel"
                    visible: !details.r.isLink && !!details.r.mode
                    text: i18ndc(K.domain, "@label", "Run mode:")
                    Layout.alignment: Qt.AlignRight
                }
                PlasmaComponents3.Label {
                    objectName: "infoMode"
                    visible: !details.r.isLink && !!details.r.mode
                    text: infoFlyout.hasRow ? infoFlyout.modeText() : ""
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                // Command
                PlasmaComponents3.Label {
                    visible: infoFlyout.mode === "item" && (!!infoFlyout.preview.text || !!infoFlyout.preview.error)
                    text: i18ndc(K.domain, "@label", "Command:")
                    Layout.alignment: Qt.AlignRight | Qt.AlignTop
                }
                CommandPreview {
                    objectName: "infoCommand"
                    visible: infoFlyout.mode === "item" && (!!infoFlyout.preview.text || !!infoFlyout.preview.error)
                    instance: infoFlyout.instance
                    preview: infoFlyout.preview
                    Layout.fillWidth: true
                }
                // Last run
                PlasmaComponents3.Label {
                    visible: details.r.lastStartMs > 0
                    text: i18ndc(K.domain, "@label", "Last run:")
                    Layout.alignment: Qt.AlignRight
                }
                RowLayout {
                    visible: details.r.lastStartMs > 0
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    PlasmaComponents3.Label {
                        text: details.r.lastStartMs > 0 ? infoFlyout.flow.agoText(details.r.lastStartMs) : ""
                        textFormat: Text.PlainText
                    }
                    OutcomeLabel {
                        outcome: String(details.r.lastOutcome || "")
                        text: details.r.lastStartMs > 0
                              ? infoFlyout.instance.runs.outcomeText(String(details.r.lastOutcome || ""), Number(details.r.lastExitCode), 0, "") : ""
                    }
                    PlasmaComponents3.Label {
                        visible: details.r.lastDurationMs >= 0
                        text: details.r.lastDurationMs >= 0 ? infoFlyout.flow.durationText(details.r.lastDurationMs) : ""
                        textFormat: Text.PlainText
                        color: Kirigami.Theme.disabledTextColor
                    }
                }
                // Number of runs
                PlasmaComponents3.Label {
                    objectName: "infoRunsLabel"
                    visible: details.r.runCount > 0
                    text: i18ndc(K.domain, "@label", "Number of runs:")
                    Layout.alignment: Qt.AlignRight
                }
                PlasmaComponents3.Label {
                    visible: details.r.runCount > 0
                    text: String(details.r.runCount || 0)
                }
                // Shortcut
                PlasmaComponents3.Label {
                    visible: !!details.r.shortcut
                    text: i18ndc(K.domain, "@label", "Shortcut:")
                    Layout.alignment: Qt.AlignRight
                }
                PlasmaComponents3.Label {
                    objectName: "infoShortcut"
                    visible: !!details.r.shortcut
                    text: infoFlyout.hasRow ? infoFlyout.shortcutText() : ""
                    textFormat: Text.PlainText
                }
                // At login
                PlasmaComponents3.Label {
                    visible: !!details.r.loginState
                    text: i18ndc(K.domain, "@label", "At login:")
                    Layout.alignment: Qt.AlignRight
                }
                PlasmaComponents3.Label {
                    visible: !!details.r.loginState
                    text: K.loginStateLabel(String(details.r.loginState || "")) !== ""
                          ? i18nd(K.domain, K.loginStateLabel(String(details.r.loginState))) : String(details.r.loginState || "")
                    textFormat: Text.PlainText
                }
                // Signature
                PlasmaComponents3.Label {
                    visible: !!details.r.signature
                    text: i18ndc(K.domain, "@label", "Signature:")
                    Layout.alignment: Qt.AlignRight | Qt.AlignTop
                }
                ColumnLayout {
                    visible: !!details.r.signature
                    spacing: 0
                    Layout.fillWidth: true
                    PlasmaComponents3.Label {
                        objectName: "infoSignature"
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                        text: K.signatureLabel(String(details.r.signature || "")) !== ""
                              ? i18nd(K.domain, K.signatureLabel(String(details.r.signature))) : String(details.r.signature || "")
                        textFormat: Text.PlainText
                    }
                    PlasmaComponents3.Label {
                        visible: !!infoFlyout.signatureDetails.fingerprint
                        text: i18nd(K.domain, "Key %1", String(infoFlyout.signatureDetails.fingerprint || ""))
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        // the check uses the key inside the file, so it cannot tell who signed it
                        objectName: "infoSignatureKeyNote"
                        visible: details.r.signature === "valid"
                        text: i18nd(K.domain, "The key comes from the file itself, so this does not show who made it. The key is remembered, and you are warned if it changes.")
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        readonly property string reason: K.signatureReason(infoFlyout.signatureDetails.reason || "")
                        objectName: "infoSignatureReason"
                        visible: reason !== ""
                        text: reason !== "" ? i18nd(K.domain, reason) : ""
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
                // Administrator
                PlasmaComponents3.Label {
                    visible: details.r.runAsRoot === true
                    text: i18ndc(K.domain, "@label", "Administrator:")
                    Layout.alignment: Qt.AlignRight | Qt.AlignTop
                }
                ColumnLayout {
                    objectName: "infoApproval"
                    visible: details.r.runAsRoot === true
                    spacing: 0
                    Layout.fillWidth: true
                    RowLayout {
                        PlasmaComponents3.Label {
                            // "to run as administrator": the line below may speak of the other approval,
                            // to start without a password
                            text: infoFlyout.approval.state === "approved" && infoFlyout.approval.approvedMs
                                  ? i18nd(K.domain, "Approved to run as administrator on %1", infoFlyout.flow.dateTimeText(Number(infoFlyout.approval.approvedMs)))
                                  : infoFlyout.approval.state === "changed" ? i18nd(K.domain, "Changed since it was approved to run as administrator")
                                  : i18nd(K.domain, "Not approved to run as administrator yet")
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                        }
                        PlasmaComponents3.Button {
                            objectName: "revokeButton"
                            visible: !infoFlyout.immutable && (infoFlyout.approval.state === "approved" || infoFlyout.approval.state === "changed")
                            text: i18ndc(K.domain, "@action:button", "Remove")
                            onClicked: infoFlyout.instance.revokeRoot([infoFlyout.key])
                        }
                    }
                    RowLayout {
                        objectName: "infoNoPasswd"
                        visible: infoFlyout.noPasswdItem
                        PlasmaComponents3.Label {
                            objectName: "infoNoPasswdText"
                            text: infoFlyout.noPasswdItem ? infoFlyout.noPasswdText() : ""
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                        }
                        PlasmaComponents3.Button {
                            objectName: "infoRemoveNoPasswd"
                            visible: !infoFlyout.immutable && infoFlyout.noPasswdApprovals.length > 0 && !!infoFlyout.sudoers && infoFlyout.sudoers.helperMode !== "any"
                            enabled: !!infoFlyout.sudoers && infoFlyout.sudoers.busy !== true
                            text: i18ndc(K.domain, "@action:button", "Remove")
                            onClicked: infoFlyout.sudoers.removeApproval(String(infoFlyout.noPasswdApprovals[0].id))
                        }
                    }
                    PlasmaComponents3.Label {
                        objectName: "infoProtectedCopy"
                        visible: infoFlyout.adoptedPath !== ""
                        text: i18nd(K.domain, "Runs its protected copy %1, which only the administrator can change. Changes to the original are used after you update the copy.", infoFlyout.adoptedPath)
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        objectName: "infoRootSetup"
                        text: ModuleInfo.helperInstalled && ModuleInfo.policyInstalled
                              ? i18nd(K.domain, "Running programs as administrator is set up on this system.")
                              : i18nd(K.domain, "Running programs as administrator is not set up: a part of Super Launchbox that is installed for the whole system is missing.")
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
                // Problems (every finding, Info included)
                PlasmaComponents3.Label {
                    visible: infoFlyout.findings.length > 0
                    text: i18ndc(K.domain, "@label", "Problems:")
                    Layout.alignment: Qt.AlignRight | Qt.AlignTop
                }
                ColumnLayout {
                    objectName: "infoFindings"
                    visible: infoFlyout.findings.length > 0
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    Repeater {
                        model: infoFlyout.findings
                        delegate: RowLayout {
                            required property var modelData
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
                                text: infoFlyout.findingText(modelData)
                                textFormat: Text.PlainText
                                wrapMode: Text.Wrap
                                Layout.fillWidth: true
                            }
                        }
                    }
                }
            }
        }
    }

    footer: RowLayout {
        // error mode
        PlasmaComponents3.Button {
            objectName: "fixButton"
            visible: infoFlyout.mode === "error" && infoFlyout.fix !== null
            enabled: !infoFlyout.waitingForExecutable
            text: infoFlyout.fix ? infoFlyout.fix.text : ""
            highlighted: true
            onClicked: infoFlyout.runFix()
        }
        // item mode
        PlasmaComponents3.Button {
            objectName: "editButton"
            visible: infoFlyout.mode === "item" && infoFlyout.hasRow && !infoFlyout.immutable
            text: i18ndc(K.domain, "@action:button", "Edit…")
            icon.name: "document-edit"
            onClicked: {
                infoFlyout.flow.editItem(infoFlyout.key, "");
                infoFlyout.close();
            }
        }
        PlasmaComponents3.Button {
            objectName: "showOutputButton"
            visible: infoFlyout.mode === "item" && infoFlyout.hasRow
            text: i18ndc(K.domain, "@action:button", "Show Output")
            icon.name: "utilities-log-viewer"
            onClicked: infoFlyout.instance.showLog(infoFlyout.key, "")
        }
        PlasmaComponents3.Button {
            objectName: "historyButton"
            visible: infoFlyout.mode === "item" && infoFlyout.hasRow
            text: i18ndc(K.domain, "@action:button", "History")
            icon.name: "view-history"
            onClicked: infoFlyout.flow.showHistory(infoFlyout.key)
        }
        PlasmaComponents3.Button {
            objectName: "closeButton"
            visible: infoFlyout.mode === "error"
            text: i18ndc(K.domain, "@action:button", "Close")
            icon.name: "dialog-close"
            highlighted: infoFlyout.fix === null
            onClicked: infoFlyout.close()
        }
    }
}
