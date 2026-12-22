// SPDX-License-Identifier: GPL-2.0-or-later
//
// SafetyFlyout — the `safety` and `batchSafety` interactions.
//
// `safety`, variant "launch": the findings sorted Block → Info, each with its severity icon and
// label, its text (plain, the paths in it are written out there), a copy button per path among its
// arguments, its fix buttons (each action once) and — for acknowledgeable findings only
// (warning/error, never S06/S10/S11/S15) — a "Do not warn about this again" check box.
// With canRun the command line and the plan's warnings are shown too, because this flyout replaces
// the confirmation. Footer: "Approve and Run" when the actions offer approve/reapprove, else
// "Run Anyway" when canRun (never without canRun), and always Cancel.
//
// Variant "rootApproval": the file (data.file {path, owner, mode, size, mtimeMs, link}: the
// canonical path never elided, with a copy button, the other facts when given, the time in the
// locale's short format), the command line exactly as the authentication dialog shows it (left out
// when it is the file alone), the method and how it will ask, every finding (the file shown above is
// named by its file name there, without a second copy button), the adopt offer, the "what changed"
// block of a re-approval (env values hidden until "Show values"), and the honesty text.
// The approve button is disabled while a Block other than S14/S38/S06 is present (those three are
// what the approval itself answers: not approved yet, command changed, file changed).
//
// The content scrolls as one piece inside the flyout (the footer keeps its own row below it).
//
// `batchSafety`: one section per member with findings or blocked; "Run the Others" when canRunRest.
//
// Fix actions run only from a click here (never from notifications, KRunner or shortcuts). Adopt
// ("Make a Protected Copy…"), readopt, unadopt and "remove write access" wait for the instance's
// result (a line says what is happening, the fix buttons are disabled meanwhile); on success the
// request is cancelled and the item is launched again with the same options, on failure the error
// is shown here. "Trust This Launcher" / "Make Executable" waits the same way until the item's row
// shows the change (at most 10 s, as the InfoFlyout does for E03), then launches again; when the
// row does not change, the error says so. "Copy Fix Command" copies the setfacl call that removes
// the extra access rules the S23 findings name.
//
// The protected copy is explained where it is offered: one summary line under the fix
// buttons (next to "Approve and Run": what each of the two choices does) and the steps of
// K.protectedCopy behind "How Does a Protected Copy Work?". While a copy action runs, its busy line
// sits right under the buttons and "Approve and Run" / "Run Anyway" wait (the result relaunches).
// The rootApproval variant starts with one sentence that says what running as administrator means.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../controls"
import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: safetyFlyout

    objectName: "SafetyFlyout"

    required property var instance
    required property var flow
    property string requestId
    property string type
    property var data: ({})
    /// Fixes that change the configuration are not offered on an immutable widget.
    property bool immutable: Plasmoid.immutable === true

    readonly property bool batch: type === "batchSafety"
    readonly property string key: data && data.key ? String(data.key) : ""
    readonly property string name: data && data.name ? String(data.name) : ""
    readonly property string variant: data && data.variant === "rootApproval" ? "rootApproval" : "launch"
    readonly property bool canRun: data && data.canRun === true
    readonly property var findings: sortFindings(L.toArray(data ? data.findings : []))
    readonly property var actions: {
        const fromData = L.toArray(data ? data.actions : []);
        if (fromData.length > 0 || batch || key === "") {
            return fromData.map(a => String(a));
        }
        return L.toArray(instance.safety.actions(key)).map(a => String(a));
    }
    readonly property string approveAction: actions.indexOf("reapprove") >= 0 ? "reapprove"
                                          : actions.indexOf("approve") >= 0 ? "approve"
                                          : data && data.canApprove === true ? "approve" : ""
    readonly property bool canApprove: approveAction !== ""
    /// A Block other than S14/S38/S06 prevents the approval: not approved yet, the command
    /// changed and the file changed since the approval are what approving again answers.
    readonly property bool approvalBlocked: findings.some(f => f.severity === "block" && f.code !== "S14" && f.code !== "S38" && f.code !== "S06")
    /// Codes the user ticked "do not warn again" for.
    property var acknowledged: ({})
    /// Error of the last fix action ("" = none).
    property string actionError: ""
    /// The adopt-family action waiting for its result ("" = none): "adopt" | "readopt" | "unadopt".
    property string adoptPending: ""
    /// "make-executable" was clicked: waiting for the item's row to show the change.
    property bool executablePending: false
    /// A fix action is running: its result starts the item again, nothing else may start it meanwhile.
    readonly property bool fixPending: adoptPending !== "" || executablePending
    /// The protected copy actions on offer (the flyout then explains the copy).
    readonly property bool offersProtectedCopy: actions.some(a => a === "adopt" || a === "readopt" || a === "unadopt")
    property bool protectedCopyExpanded: false
    property bool showEnvValues: false
    /// The command line.
    readonly property string commandLine: {
        if (data && data.commandLine) {
            return String(data.commandLine);
        }
        if (data && data.argv) {
            return L.shellQuote(L.toArray(data.argv));
        }
        if ((data.root === true || variant === "rootApproval") && key !== "") {
            const p = instance.launcher.preview(key, flow.rememberedOptions(key)) || {};
            return p.commandLine ? String(p.commandLine) : "";
        }
        return "";
    }

    /// The file the approval is for ("" outside the rootApproval variant).
    readonly property var fileData: data && data.file ? data.file : ({})
    readonly property string filePath: {
        if (variant !== "rootApproval" || batch) {
            return "";
        }
        if (fileData.path) {
            return String(fileData.path);
        }
        const row = key !== "" ? (instance.model.get(key) || {}) : {};
        return String(row.canonicalPath || row.path || "");
    }
    /// The command line says nothing more than the file (a script run by itself).
    readonly property bool commandIsFile: filePath !== "" && (commandLine === filePath || commandLine === L.shellQuote([filePath]))

    title: batch ? i18nd(K.domain, "Some items cannot run")
         : variant === "rootApproval" ? i18nd(K.domain, "Run %1 as administrator?", name)
         : canRun ? i18nd(K.domain, "Check before running %1", name)
         : i18nd(K.domain, "%1 cannot run yet", name)
    iconName: batch ? "dialog-error" : variant === "rootApproval" ? "dialog-password" : !canRun ? "dialog-error" : "dialog-warning"
    widthUnits: 28
    maxHeightUnits: 30

    /// Block → Info; findings of one severity keep their order (the sort is made stable).
    function sortFindings(list) {
        return list.map((f, i) => ({ f: f, i: i }))
                   .sort((a, b) => (K.severityRank(a.f.severity) - K.severityRank(b.f.severity)) || (a.i - b.i))
                   .map(x => x.f);
    }

    /// A finding's text. With the file shown above (rootApproval), the file is named by its file
    /// name in the text, so its path is written out once.
    function findingText(f) {
        const args = L.toArray(f.args).map(a => String(a));
        if (filePath !== "" && args.indexOf(filePath) !== -1) {
            const name = filePath.slice(filePath.lastIndexOf("/") + 1);
            const named = RunOptions.findingText(String(f.code), args.map(a => a === filePath ? name : a));
            if (named !== "") {
                return named;
            }
        }
        if (f.text) {
            return String(f.text);
        }
        const t = RunOptions.findingText(String(f.code), args);
        return t !== "" ? t : String(f.code);
    }

    /// The paths among a finding's arguments that get a copy button (not the file shown above).
    function pathsOf(f) {
        return L.toArray(f.args).map(a => String(a)).filter(a => a.startsWith("/") && a !== filePath);
    }

    /// A time in the locale's short date-time format.
    function dateTimeText(ms) {
        return new Date(ms).toLocaleString(Qt.locale(), Locale.ShortFormat);
    }

    /// The acknowledge list: ticked codes that may be acknowledged.
    function acknowledgeList() {
        const out = [];
        for (const f of findings) {
            if (acknowledged[f.code] === true && K.acknowledgeable(f.code, f.severity) && out.indexOf(f.code) < 0) {
                out.push(f.code);
            }
        }
        return out;
    }

    function setAcknowledged(code, on) {
        const copy = Object.assign({}, acknowledged);
        copy[code] = on;
        acknowledged = copy;
    }

    /// How the method asks for access.
    function askText(method) {
        const ask = K.methodAsk(method, findings.some(f => f.code === "S13"));
        if (ask !== "") {
            return i18nd(K.domain, ask);
        }
        return method ? i18nd(K.domain, "Access is requested with %1.", methodText(method)) : "";
    }

    /// A method in a sentence, translated (never the id "sudo-nopasswd").
    function methodText(method) {
        const name = K.methodName(method);
        return name !== "" ? i18nd(K.domain, name) : "";
    }

    /// "What changed": a readable name for a changed field (never the raw `settings.env.X` key).
    function changeLabel(field) {
        const f = String(field || "");
        if (f.startsWith("settings.env.")) {
            return i18nd(K.domain, "Environment variable %1", f.slice("settings.env.".length));
        }
        if (f === "path") {
            return i18nd(K.domain, "File");
        }
        const label = K.fieldLabel(f);
        return label !== "" ? i18nd(K.domain, label) : f;
    }

    /// One side of a change: "(not set)" for a missing value, dots for a hidden secret.
    function changeValue(v, secret) {
        if (v === undefined || v === null || v === "") {
            return i18ndc(K.domain, "@info a setting without a value", "(not set)");
        }
        if (secret && !showEnvValues) {
            return "•••";
        }
        return typeof v === "object" ? JSON.stringify(v) : String(v);
    }

    function relaunch() {
        const options = flow.rememberedOptions(key);
        const extra = {};
        for (const k of ["adhoc", "forcePrompt", "desktopAction", "args", "activationToken"]) {
            if (options && options[k] !== undefined) {
                extra[k] = options[k];
            }
        }
        instance.launcher.cancel(requestId);
        close();
        flow.activate(key, null, extra);
    }

    /// Fix buttons for the offered actions (each once).
    readonly property var fixButtons: {
        const out = [];
        const seen = {};
        for (const a of actions) {
            if (seen[a]) {
                continue;
            }
            seen[a] = true;
            if (immutable && (a.startsWith("use-method:") || a === "edit-item" || a === "enable-root" || a === "choose-terminal")) {
                continue;
            }
            if (a === "adopt" || a === "readopt") {
                out.push({ action: a, text: a === "adopt" ? i18ndc(K.domain, "@action:button", "Make a Protected Copy…")
                                                         : i18ndc(K.domain, "@action:button", "Update the Protected Copy…"), icon: "document-save-as" });
            } else if (a === "unadopt") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Stop Using the Protected Copy…"), icon: "edit-undo" });
            } else if (a === "chmod-go-w") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Remove Write Access for Others"), icon: "object-locked" });
            } else if (a.startsWith("use-method:")) {
                out.push({ action: a, text: a.slice(11) === "sudo-nopasswd" ? i18ndc(K.domain, "@action:button", "Use Sudo Without a Password Instead")
                                                                            : i18ndc(K.domain, "@action:button", "Use %1 Instead", methodText(a.slice(11))),
                           icon: "dialog-password" });
            } else if (a === "trust-new-key") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Trust the New Key"), icon: "security-medium" });
            } else if (a === "make-executable") {
                out.push({ action: a, text: findings.some(f => f.code === "S15") ? i18ndc(K.domain, "@action:button", "Trust This Launcher")
                                                                                 : i18ndc(K.domain, "@action:button", "Make Executable"), icon: "system-run" });
            } else if (a === "copy-command") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Copy Fix Command"), icon: "edit-copy" });
            } else if (a.startsWith("install:")) {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Copy Install Command"), icon: "edit-copy" });
            } else if (a === "edit-item") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Edit Item…"), icon: "document-edit" });
            } else if (a === "choose-terminal") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Choose a Terminal…"), icon: "utilities-terminal" });
            } else if (a === "open-folder") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Show in Folder"), icon: "document-open-folder" });
            } else if (a === "enable-root") {
                out.push({ action: a, text: i18ndc(K.domain, "@action:button", "Run as Administrator…"), icon: "dialog-password" });
            }
            // approve / reapprove: the footer button; install-helper: the S21 text explains it.
        }
        if (!seen["trust-new-key"] && findings.some(f => f.code === "S11")) {
            out.push({ action: "trust-new-key", text: i18ndc(K.domain, "@action:button", "Trust the New Key"), icon: "security-medium" });
        }
        return out;
    }

    function runAction(action) {
        actionError = "";
        if (action === "adopt" || action === "readopt") {
            adoptPending = action;
            instance.adoptItem(key);
        } else if (action === "unadopt") {
            adoptPending = action;
            instance.unadoptItem(key);
        } else if (action === "chmod-go-w") {
            instance.fixPermissions(key);
        } else if (action.startsWith("use-method:")) {
            instance.store.setOverrideField(key, "settings.elevationMethod", action.slice(11));
            relaunch();
        } else if (action === "trust-new-key") {
            instance.trustNewSigner(key);
            instance.launcher.respond(requestId, "run", { acknowledge: [] });
        } else if (action === "make-executable") {
            instance.makeExecutable([key]);
            executablePending = true;
            executableTimer.attempts = 0;
            executableTimer.restart();
        } else if (action === "copy-command") {
            const command = aclFixCommand();
            if (command !== "") {
                instance.copyText(command);
            }
        } else if (action.startsWith("install:")) {
            const hint = instance.tools.installHint(action.slice(8));
            if (hint) {
                instance.copyText(hint);
            }
        } else if (action === "edit-item") {
            flow.editItem(key, "");
        } else if (action === "choose-terminal") {
            flow.configure();
        } else if (action === "open-folder") {
            instance.openContainingFolder(key);
        } else if (action === "enable-root") {
            flow.editItem(key, "root");
        }
    }

    /// The execute bit could not be set (LaunchFlow): said at once, without waiting for the row.
    function executableFailed(error) {
        executableTimer.stop();
        executablePending = false;
        actionError = error;
        return true;
    }

    /// "Copy Fix Command" (S23): the setfacl calls that remove the extra access rules the findings
    /// name, one call per path ("" when no finding names one). A user or group without a name is
    /// given as "#<id>" in the finding and as the bare number here.
    function aclFixCommand() {
        const paths = [];
        const specs = {};
        for (const f of findings) {
            const args = L.toArray(f.args).map(a => String(a));
            if (String(f.code) !== "S23" || args.length < 2 || !args[0].startsWith("/")) {
                continue;
            }
            const who = args[1];
            let spec = "";
            if (who === "bad-acl") {
                spec = "all";
            } else if (who.startsWith("acl-user:") && who.length > 9) {
                spec = "u:" + who.slice(9).replace(/^#(?=[0-9]+$)/, "");
            } else if (who.startsWith("acl-group:") && who.length > 10) {
                spec = "g:" + who.slice(10).replace(/^#(?=[0-9]+$)/, "");
            } else {
                continue;
            }
            if (specs[args[0]] === undefined) {
                specs[args[0]] = [];
                paths.push(args[0]);
            }
            if (specs[args[0]].indexOf(spec) < 0) {
                specs[args[0]].push(spec);
            }
        }
        return paths.map(path => specs[path].indexOf("all") >= 0 ? L.shellQuote(["setfacl", "-b", "--", path])
                                                                 : L.shellQuote(["setfacl", "-x", specs[path].join(","), "--", path])).join("; ");
    }

    function approve() {
        if (canApprove && !approvalBlocked && !fixPending) {
            instance.launcher.respond(requestId, approveAction, {});
        }
    }

    function runAnyway() {
        if (canRun && !fixPending) {
            instance.launcher.respond(requestId, "run", { acknowledge: acknowledgeList() });
        }
    }

    function runRest() {
        if (data && data.canRunRest === true) {
            instance.launcher.respond(requestId, "runRest", {});
        }
    }

    function cancel() {
        instance.launcher.cancel(requestId);
        close();
    }

    property Connections instanceConnections: Connections {
        target: safetyFlyout.instance
        function onAdoptFinished(itemKey, ok, error) {
            if (itemKey !== safetyFlyout.key) {
                return;
            }
            const action = safetyFlyout.adoptPending;
            safetyFlyout.adoptPending = "";
            if (ok) {
                safetyFlyout.relaunch();
            } else if (error !== "") {
                safetyFlyout.actionError = error;
            } else {
                safetyFlyout.actionError = action === "unadopt" ? i18nd(K.domain, "The protected copy could not be removed. Super Launchbox still uses it.")
                                         : action === "readopt" ? i18nd(K.domain, "The protected copy could not be updated. It still holds the old version.")
                                         : i18nd(K.domain, "The protected copy could not be made. Nothing was changed.");
            }
        }
        function onPermissionsFixed(itemKey, ok, error) {
            if (itemKey !== safetyFlyout.key) {
                return;
            }
            if (ok) {
                safetyFlyout.relaunch();
            } else {
                safetyFlyout.actionError = error !== "" ? error : i18nd(K.domain, "The permissions could not be changed.");
            }
        }
    }

    // "make-executable": the item's row shows the change after the folder was read again. Checked
    // for at most 10 s, then the item is launched again (the remembered options are kept).
    property Timer executableTimer: Timer {
        property int attempts: 0
        interval: 500
        repeat: true
        onTriggered: {
            if (!safetyFlyout.executablePending || !safetyFlyout.visible) {
                stop();
                safetyFlyout.executablePending = false;
                return;
            }
            attempts++;
            const r = safetyFlyout.instance.model.get(safetyFlyout.key) || {};
            if (r.executable === true && r.untrustedLauncher !== true) {
                stop();
                safetyFlyout.executablePending = false;
                safetyFlyout.relaunch();
            } else if (attempts >= 20) {
                stop();
                safetyFlyout.executablePending = false;
                safetyFlyout.actionError = safetyFlyout.findings.some(f => f.code === "S15")
                    ? i18nd(K.domain, "%1 is still not marked as trusted. Check that you are allowed to change the file, then try again.", safetyFlyout.name)
                    : i18nd(K.domain, "%1 is still not marked as executable. Check that you are allowed to change the file, then try again.", safetyFlyout.name);
            }
        }
    }

    contentItem: ColumnLayout {
        spacing: 0

        // Everything scrolls as one piece; the flyout gives it the height up to its maximum.
        Flickable {
            id: bodyFlick
            objectName: "safetyBody"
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

                // What running as administrator means, before the details (a first-time reader
                // understands the flyout on its own).
                PlasmaComponents3.Label {
                    objectName: "rootIntro"
                    visible: !safetyFlyout.batch && safetyFlyout.variant === "rootApproval"
                    text: i18nd(K.domain, "A program that runs as administrator can change anything on this computer. Approve it only if you trust it.")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                    Layout.bottomMargin: Kirigami.Units.smallSpacing
                }

                // The file.
                GridLayout {
                    objectName: "fileInfo"
                    readonly property var file: safetyFlyout.fileData
                    visible: safetyFlyout.variant === "rootApproval"
                    columns: 2
                    columnSpacing: Kirigami.Units.largeSpacing
                    Layout.fillWidth: true

                    PlasmaComponents3.Label {
                        text: i18ndc(K.domain, "@label", "File:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    RowLayout {
                        spacing: Kirigami.Units.smallSpacing
                        Layout.fillWidth: true
                        QQC2.TextArea {
                            objectName: "approvalPath"
                            text: safetyFlyout.filePath
                            textFormat: TextEdit.PlainText
                            readOnly: true
                            selectByMouse: true
                            wrapMode: TextEdit.WrapAnywhere
                            background: null
                            padding: 0
                            Layout.fillWidth: true
                            Layout.alignment: Qt.AlignTop
                            Accessible.name: i18ndc(K.domain, "@label", "File")
                        }
                        PlasmaComponents3.ToolButton {
                            objectName: "copyApprovalPath"
                            icon.name: "edit-copy"
                            display: PlasmaComponents3.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Copy Path")
                            Accessible.name: text
                            PlasmaComponents3.ToolTip.text: text
                            PlasmaComponents3.ToolTip.visible: hovered
                            Layout.alignment: Qt.AlignTop
                            onClicked: safetyFlyout.instance.copyText(safetyFlyout.filePath)
                        }
                    }
                    PlasmaComponents3.Label {
                        visible: !!parent.file.owner
                        text: i18ndc(K.domain, "@label", "Owner:")
                        Layout.alignment: Qt.AlignRight
                    }
                    PlasmaComponents3.Label {
                        objectName: "fileOwner"
                        visible: !!parent.file.owner
                        // the owner in words; who may change the file is what the findings say
                        text: String(parent.file.owner || "") === "root" ? i18nd(K.domain, "the administrator")
                              : parent.file.ownerIsYou === true ? i18nd(K.domain, "you (%1)", String(parent.file.owner))
                              : String(parent.file.owner || "")
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.Label {
                        visible: parent.file.size !== undefined
                        text: i18ndc(K.domain, "@label", "Size:")
                        Layout.alignment: Qt.AlignRight
                    }
                    PlasmaComponents3.Label {
                        visible: parent.file.size !== undefined
                        text: parent.file.size !== undefined ? Qt.locale().formattedDataSize(Number(parent.file.size)) : ""
                        textFormat: Text.PlainText
                    }
                    PlasmaComponents3.Label {
                        visible: !!parent.file.mtimeMs
                        text: i18ndc(K.domain, "@label", "Modified:")
                        Layout.alignment: Qt.AlignRight
                    }
                    PlasmaComponents3.Label {
                        visible: !!parent.file.mtimeMs
                        text: parent.file.mtimeMs ? safetyFlyout.dateTimeText(Number(parent.file.mtimeMs)) : ""
                        textFormat: Text.PlainText
                    }
                    PlasmaComponents3.Label {
                        visible: !!(parent.file.linkTarget || parent.file.link)
                        text: i18ndc(K.domain, "@label", "Link to:")
                        Layout.alignment: Qt.AlignRight | Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        visible: !!(parent.file.linkTarget || parent.file.link)
                        text: String(parent.file.linkTarget || parent.file.link || "")
                        textFormat: Text.PlainText
                        wrapMode: Text.WrapAnywhere
                        Layout.fillWidth: true
                    }
                }

                // The command line.
                CommandPreview {
                    objectName: "safetyCommand"
                    visible: !safetyFlyout.batch && safetyFlyout.commandLine !== ""
                             && (safetyFlyout.canRun || safetyFlyout.data.root === true || safetyFlyout.variant === "rootApproval")
                    // The plan's warnings stay; the command line is left out when it is the file shown above.
                    showCommand: !safetyFlyout.commandIsFile
                    instance: safetyFlyout.instance
                    preview: ({ commandLine: safetyFlyout.commandLine, warnings: L.toArray(safetyFlyout.data.warnings) })
                    Layout.fillWidth: true
                }

                // The method and how it asks for access.
                PlasmaComponents3.Label {
                    objectName: "methodText"
                    visible: !safetyFlyout.batch && (safetyFlyout.variant === "rootApproval" || safetyFlyout.data.root === true) && text !== ""
                    text: safetyFlyout.askText(String(safetyFlyout.data.method || ""))
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }

                // Findings or batch members, scrolling when long.
                ListView {
                    id: findingList
                    objectName: "findingList"
                    // Full height: the body around it scrolls (one scroll area, not two).
                    interactive: false
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    Layout.preferredHeight: contentHeight
                    model: safetyFlyout.batch
                           ? L.toArray(safetyFlyout.data.members).filter(m => m && (m.blocked === true || L.toArray(m.findings).length > 0))
                           : safetyFlyout.findings
                    delegate: safetyFlyout.batch ? memberDelegate : findingDelegate
                }

                // "What changed" (re-approval).
                ColumnLayout {
                    objectName: "changes"
                    readonly property var changes: L.toArray(safetyFlyout.data.changes)
                    visible: changes.length > 0 && !safetyFlyout.batch
                    spacing: 0
                    Layout.fillWidth: true

                    RowLayout {
                        Layout.fillWidth: true
                        Kirigami.Heading {
                            level: 5
                            text: i18nd(K.domain, "What changed")
                            Layout.fillWidth: true
                        }
                        PlasmaComponents3.ToolButton {
                            objectName: "showValuesButton"
                            visible: parent.parent.changes.some(c => String(c.field || "").startsWith("settings.env") || String(c.field || "") === "env")
                            checkable: true
                            checked: safetyFlyout.showEnvValues
                            text: i18ndc(K.domain, "@action:button", "Show values")
                            onToggled: safetyFlyout.showEnvValues = checked
                        }
                    }
                    Repeater {
                        model: parent.changes
                        delegate: PlasmaComponents3.Label {
                            required property var modelData
                            readonly property bool secret: String(modelData.field || "").startsWith("settings.env") || String(modelData.field || "") === "env"
                            objectName: "change"
                            text: i18nd(K.domain, "%1: %2 → %3", safetyFlyout.changeLabel(modelData.field),
                                        safetyFlyout.changeValue(modelData.old, secret),
                                        safetyFlyout.changeValue(modelData["new"], secret))
                            textFormat: Text.PlainText
                            wrapMode: Text.WrapAnywhere
                            Layout.fillWidth: true
                        }
                    }
                }

                // Fix buttons.
                Flow {
                    objectName: "fixButtons"
                    visible: !safetyFlyout.batch && safetyFlyout.fixButtons.length > 0
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    Repeater {
                        model: safetyFlyout.batch ? [] : safetyFlyout.fixButtons
                        delegate: PlasmaComponents3.Button {
                            required property var modelData
                            objectName: "fix-" + modelData.action
                            enabled: !safetyFlyout.fixPending
                            text: modelData.text
                            icon.name: modelData.icon
                            onClicked: safetyFlyout.runAction(modelData.action)
                        }
                    }
                }
                // Right under the buttons, so it stays in view when the steps below are open.
                RowLayout {
                    objectName: "adoptBusy"
                    visible: safetyFlyout.fixPending
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    PlasmaComponents3.BusyIndicator {
                        running: parent.visible
                        Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                        Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                    }
                    PlasmaComponents3.Label {
                        text: safetyFlyout.executablePending ? (safetyFlyout.findings.some(f => f.code === "S15") ? i18nd(K.domain, "Marking the launcher as trusted…")
                                                                                                                  : i18nd(K.domain, "Making the file executable…"))
                            : safetyFlyout.adoptPending === "unadopt" ? i18nd(K.domain, "Removing the protected copy… Confirm with your password if asked.")
                            : safetyFlyout.adoptPending === "readopt" ? i18nd(K.domain, "Updating the protected copy… Confirm with your password if asked.")
                            : i18nd(K.domain, "Making the protected copy… Confirm with your password if asked.")
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
                // What a protected copy is, where it is offered. Next to "Approve and Run" it
                // says what each choice does (making the copy approves the program, too).
                ColumnLayout {
                    objectName: "protectedCopyHelp"
                    visible: !safetyFlyout.batch && safetyFlyout.offersProtectedCopy
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    PlasmaComponents3.Label {
                        objectName: "protectedCopySummary"
                        text: safetyFlyout.canApprove && safetyFlyout.actions.indexOf("adopt") >= 0 ? i18nd(K.domain, K.protectedCopy.choice)
                                                                                                   : i18nd(K.domain, K.protectedCopy.summary)
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.ToolButton {
                        objectName: "protectedCopyMore"
                        text: safetyFlyout.protectedCopyExpanded ? i18ndc(K.domain, "@action:button", "Hide Details")
                                                                 : i18ndc(K.domain, "@action:button", "How Does a Protected Copy Work?")
                        icon.name: safetyFlyout.protectedCopyExpanded ? "arrow-up" : "help-contextual"
                        onClicked: safetyFlyout.protectedCopyExpanded = !safetyFlyout.protectedCopyExpanded
                    }
                    Repeater {
                        model: safetyFlyout.protectedCopyExpanded ? K.protectedCopy.steps : []
                        delegate: PlasmaComponents3.Label {
                            required property string modelData
                            required property int index
                            objectName: "protectedCopyStep"
                            text: i18nd(K.domain, "%1. %2", index + 1, i18nd(K.domain, modelData))
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                            Layout.leftMargin: Kirigami.Units.largeSpacing
                        }
                    }
                }
                HintMessage {
                    objectName: "actionError"
                    visible: safetyFlyout.actionError !== ""
                    type: "error"
                    text: safetyFlyout.actionError
                }
                HintMessage {
                    objectName: "approvalError"
                    visible: !!safetyFlyout.data.error && typeof safetyFlyout.data.error === "string"
                    type: "error"
                    text: typeof safetyFlyout.data.error === "string" ? safetyFlyout.data.error : ""
                }

                // What the approval covers, and the honesty text.
                PlasmaComponents3.Label {
                    objectName: "fingerprintText"
                    visible: !safetyFlyout.batch && safetyFlyout.canApprove
                    text: i18nd(K.domain, "Super Launchbox remembers exactly this file and command. If either changes, you will be asked again.")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                PlasmaComponents3.Label {
                    objectName: "honestyText"
                    visible: !safetyFlyout.batch && (safetyFlyout.variant === "rootApproval" || safetyFlyout.canApprove)
                    // After the fingerprint sentence it does not repeat "asks again"; where a
                    // protected copy is on offer, the explanation above already names the way out.
                    text: (safetyFlyout.canApprove ? i18nd(K.domain, "Super Launchbox also checks that only you and the administrator can change this program. It cannot protect against programs that already run as you.")
                                                   : i18nd(K.domain, "Super Launchbox checks that only you and the administrator can change this program, and asks again when it changes. It cannot protect against programs that already run as you."))
                          + (safetyFlyout.offersProtectedCopy ? "" : " " + i18nd(K.domain, "A protected copy of the program rules that out for the program itself."))
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    font: Kirigami.Theme.smallFont
                    color: Kirigami.Theme.disabledTextColor
                    Layout.fillWidth: true
                }
            }
        }
    }

    property Component findingDelegate: Component {
        ColumnLayout {
            required property var modelData
            readonly property var paths: safetyFlyout.pathsOf(modelData)
            readonly property bool ackable: K.acknowledgeable(String(modelData.code), String(modelData.severity))
            objectName: "finding-" + modelData.code
            width: ListView.view ? ListView.view.width : implicitWidth
            spacing: 0

            RowLayout {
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
                    objectName: "findingText"
                    text: safetyFlyout.findingText(modelData)
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                // The paths are written out in the text; each gets a copy button here.
                Repeater {
                    model: paths
                    delegate: PlasmaComponents3.ToolButton {
                        required property string modelData
                        objectName: "copyPath"
                        icon.name: "edit-copy"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Copy Path")
                        Accessible.name: i18ndc(K.domain, "@action:button", "Copy %1", modelData)
                        PlasmaComponents3.ToolTip.text: L.plainForAutoText(i18ndc(K.domain, "@info:tooltip", "Copy %1", modelData))
                        PlasmaComponents3.ToolTip.visible: hovered
                        Layout.alignment: Qt.AlignTop
                        onClicked: safetyFlyout.instance.copyText(modelData)
                    }
                }
            }
            // The check box text is a separate wrapping label: a check box's own text never wraps,
            // and its width would push the finding rows past the flyout's edge.
            RowLayout {
                visible: ackable && safetyFlyout.canRun && safetyFlyout.variant === "launch"
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true
                Layout.leftMargin: Kirigami.Units.iconSizes.small + Kirigami.Units.smallSpacing
                PlasmaComponents3.CheckBox {
                    id: ackBox
                    objectName: "ack-" + modelData.code
                    Accessible.name: i18nd(K.domain, "Do not warn about this again for %1", safetyFlyout.name)
                    checked: safetyFlyout.acknowledged[modelData.code] === true
                    onToggled: safetyFlyout.setAcknowledged(String(modelData.code), checked)
                    Layout.alignment: Qt.AlignTop
                }
                PlasmaComponents3.Label {
                    objectName: "ackText"
                    text: i18nd(K.domain, "Do not warn about this again for %1", safetyFlyout.name)
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                    TapHandler {
                        onTapped: {
                            ackBox.checked = !ackBox.checked;
                            ackBox.toggled();
                        }
                    }
                }
            }
        }
    }

    property Component memberDelegate: Component {
        ColumnLayout {
            required property var modelData
            objectName: "member-" + modelData.key
            width: ListView.view ? ListView.view.width : implicitWidth
            spacing: 0
            RowLayout {
                spacing: Kirigami.Units.smallSpacing
                Kirigami.Icon {
                    readonly property var row: safetyFlyout.instance.model.get(String(modelData.key)) || {}
                    source: row.iconSource || row.iconFallback || "application-x-executable"
                    Layout.preferredWidth: Kirigami.Units.iconSizes.small
                    Layout.preferredHeight: Kirigami.Units.iconSizes.small
                }
                PlasmaComponents3.Label {
                    text: String(modelData.name || modelData.key)
                    textFormat: Text.PlainText
                    font.bold: true
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
            }
            Repeater {
                model: safetyFlyout.sortFindings(L.toArray(modelData.findings))
                delegate: RowLayout {
                    required property var modelData
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.iconSizes.small + Kirigami.Units.smallSpacing
                    Kirigami.Icon {
                        source: K.severityIcon(String(modelData.severity))
                        Layout.preferredWidth: Kirigami.Units.iconSizes.small
                        Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        Layout.alignment: Qt.AlignTop
                    }
                    PlasmaComponents3.Label {
                        text: safetyFlyout.findingText(modelData)
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
            }
        }
    }

    footer: RowLayout {
        PlasmaComponents3.Button {
            objectName: "approveButton"
            visible: !safetyFlyout.batch && safetyFlyout.canApprove
            // not while a fix action runs: its result starts the item again by itself
            enabled: !safetyFlyout.approvalBlocked && !safetyFlyout.fixPending
            text: i18ndc(K.domain, "@action:button", "Approve and Run")
            icon.name: "dialog-password"
            highlighted: true
            onClicked: safetyFlyout.approve()
        }
        PlasmaComponents3.Button {
            objectName: "runButton"
            visible: !safetyFlyout.batch && !safetyFlyout.canApprove && safetyFlyout.canRun
            enabled: !safetyFlyout.fixPending
            text: i18ndc(K.domain, "@action:button", "Run Anyway")
            icon.name: "media-playback-start"
            highlighted: true
            onClicked: safetyFlyout.runAnyway()
        }
        PlasmaComponents3.Button {
            objectName: "runRestButton"
            visible: safetyFlyout.batch && safetyFlyout.data.canRunRest === true
            text: i18ndc(K.domain, "@action:button", "Run the Others")
            icon.name: "media-playback-start"
            highlighted: true
            onClicked: safetyFlyout.runRest()
        }
        PlasmaComponents3.Button {
            objectName: "cancelButton"
            // nothing to run or approve here: the only way out closes the flyout
            readonly property bool onlyButton: !(!safetyFlyout.batch && safetyFlyout.canApprove)
                                               && !(!safetyFlyout.batch && !safetyFlyout.canApprove && safetyFlyout.canRun)
                                               && !(safetyFlyout.batch && safetyFlyout.data.canRunRest === true)
            text: onlyButton ? i18ndc(K.domain, "@action:button", "Close") : i18ndc(K.domain, "@action:button", "Cancel")
            icon.name: "dialog-cancel"
            onClicked: safetyFlyout.cancel()
        }
    }
}
