// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigSecurity — running as administrator, passwordless sudo, approvals, checks and hidden
// warnings.
//
// Contract:
//  * Declares cfg_showSafetyBadges, cfg_appImageSignatureCheck and cfg_allowPasswordlessSudo
//    (+ Default) only; the keys keep their names (stored configuration).
//  * One Kirigami.FormLayout, five sections in this order: "Running as administrator", "Passwordless
//    sudo", "Approved programs", "Checks", "Hidden warnings". Each block is one form row whose label
//    names it and whose field is a column: status line, help, the buttons that act on it, then its
//    busy and result lines. A Repeater always lives inside such a column (FormLayout appends rows a
//    Repeater creates later at the end of the form). Each status is said once, each risk once, in
//    the block it belongs to.
//  * Form rows: a row with a Repeater anywhere inside it is a Controls.FormColumn, never a
//    ColumnLayout: Kirigami.FormLayout reads Layout.minimumWidth / maximumWidth of its rows, which
//    for a Layout Qt answers from grid engines that can still hold delegates a Repeater has deleted,
//    which can crash plasmashell (FormColumn.qml says more).
//  * The passwordless sudo statuses come from one evaluation (sudoView), and nothing that calls
//    into SudoersSetup runs inside a change notification (Qt.callLater).
//  * No command lines anywhere on the page or in its dialogs: everything that needs the
//    administrator password runs through SudoersSetup (slb-sudoers under pkexec); nothing is
//    copied to be run by hand.
//  * "Running as administrator": whether the root helper and the polkit policy are installed
//    ("Status:", ModuleInfo; else the S21 text), the default method with the other available and
//    the missing ones (names only), and the stop rule: its state from SudoersSetup.stopRule with
//    "Allow Without Password…" / "Ask for Password Again…" (SudoSetupDialog kind "stop-rule", then
//    setStopRule). A success shows no result line: the status above it already changed.
//  * "Passwordless sudo": two kinds, each with its rating, help, one status line
//    and "Set Up…" / "Remove…" through SudoSetupDialog. "Only for Super Launchbox" can always be set
//    up when it is not set up by Super Launchbox, also while a rule for the whole account lets
//    everything through (its status line says what it adds then). Rules made outside Super
//    Launchbox are found with SudoersSetup.findOutsideRules (no password: it only reads): a file
//    that holds nothing but such a rule can be removed here (removeOutsideRule; the tool keeps a
//    copy), any other file is named and left alone. Removing a whole-account rule made outside can
//    first set up "Only for Super Launchbox" (one confirmation, two password prompts). Entries
//    marked `ours` are rule files of Super Launchbox whose status file is gone: shown as set up by
//    Super Launchbox and removed with remove(kind). The check box "Offer \"sudo without a
//    password\"…" (form label "In Super Launchbox:") is the setting allowPasswordlessSudo; set-up and
//    removal switch it themselves.
//  * Under "Only for Super Launchbox" the choice which programs start without a password
//    ("Only programs I approve (recommended)" / "Any program (less safe)", switched only through
//    the dialog); the programs approved that way are in "Approved programs".
//  * "Approved programs": what the checks can and cannot protect against, and ONE list, a row
//    per item key: the items approved to run as administrator (instance.rootApprovals(), refreshed
//    on trustChanged) and the programs approved to start without a password (sudoers.approvals,
//    while a rule for Super Launchbox is in place). Each row says which of the two applies
//    ("Runs as administrator…", "Starts without a password…"); its one "Remove" takes both away
//    (revokeRoot at once; removeApproval for each passwordless approval, without a password),
//    "Remove All…" asks first. The two records stay separate underneath. "Stop Using the Protected
//    Copy…" and what a protected copy is follow.
//  * "Checks": AppImage signatures (+ the keys seen, "Forget"), badges, the
//    S09 / S35 / S36 results of safety.checkFolder per folder, trusted folder settings files.
//  * "Hidden warnings": each with "Show Again", and "Show All Again".
//  * Every call into an invokable that an older module may lack is checked first (has(),
//    sudoersHas()), so a widget newer than its system part shows what it can.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls
import "../dialogs" as Dialogs

KCMUtils.SimpleKCM {
    id: page

    property bool cfg_showSafetyBadges
    property bool cfg_showSafetyBadgesDefault
    property bool cfg_appImageSignatureCheck
    property bool cfg_appImageSignatureCheckDefault
    property bool cfg_allowPasswordlessSudo
    property bool cfg_allowPasswordlessSudoDefault

    // ---- backends ----
    property var options: RunOptions
    property var moduleInfo: ModuleInfo
    property var sudoers: SudoersSetup
    property var configuration: d.attachedConfiguration()
    property bool lookupInstance: true
    property var instance: null
    readonly property bool hasInstance: instance !== null && instance !== undefined
    readonly property var tools: hasInstance ? instance.tools : null

    /// What the checks can and cannot protect against, in the plural: no program is in view here.
    /// The protected copy is explained right below it, so its sentence is left out here.
    readonly property string honestyText: i18nd(K.domain, "For programs that run as administrator, Super Launchbox checks that only you and the administrator can change them, and asks again when they change. It cannot protect against programs that already run as you.")

    /// Preferred width of wrapping texts and rows. Their implicit width is the unwrapped text, which
    /// made the FormLayout wider than the window (cut off at the right, or a sideways scroll with
    /// Kirigami 6.13, whose ScrollablePage takes its content width from the widest implicit width).
    /// Every text of this page wraps or elides within it and still fills the width it gets.
    readonly property real wrapWidth: Kirigami.Units.gridUnit * 20

    // ---- passwordless sudo ----

    readonly property bool hasSudoers: sudoers !== null && sudoers !== undefined

    /// Everything the passwordless sudo part derives from the probe's result (tools.sudoNoPasswd:
    /// {state, sudoersLine, sudoRs, helperRule, accountRule, mainHelperRule}, from ToolProbe) and
    /// from SudoersSetup, worked out in ONE evaluation (sudoViewOf below); the properties after it
    /// only pass its fields on. As separate bindings each one read part of a new probe result in
    /// turn, so for a moment the page was in a state that never existed (sudo already "available",
    /// its listing still empty: the helper "outside", the account "unknown"). That showed the choice
    /// and the passwordless approvals and took them away again on every check, and the rows of
    /// "Approved programs" were made twice anew each time (deleted delegates can crash
    /// plasmashell, see "Form rows" above). Both sources notify with one signal for all their
    /// properties, so each change of either gives one new, consistent view.
    readonly property var sudoView: sudoViewOf(tools ? tools.sudoNoPasswd : null, hasSudoers ? sudoers : null, d.droppedOurs)

    readonly property var sudoInfo: sudoView.info
    readonly property string sudoState: sudoView.state
    readonly property bool sudoMissing: sudoView.state === "missing"
    /// What `sudo -n -l` lists: "yes" | "no" | "" (not known).
    readonly property string listedHelper: sudoView.listedHelper
    readonly property string listedAccount: sudoView.listedAccount
    /// A NOPASSWD rule for slb-root-helper itself (written by hand for an earlier version): any program
    /// can start the helper without a password then, whatever the choice below.
    readonly property string listedMainHelper: sudoView.listedMainHelper
    /// What slb-sudoers set up: {setUp, file, rule, installedMs}.
    readonly property var helperMarker: sudoView.helperMarker
    readonly property var accountMarker: sudoView.accountMarker
    readonly property bool sudoToolInstalled: hasSudoers && sudoers.toolInstalled === true
    /// The setup tool is missing: every button that runs it is disabled, said once at the top.
    readonly property bool toolMissing: hasSudoers && !sudoToolInstalled
    readonly property bool sudoBusy: hasSudoers && sudoers.busy === true
    /// "approved" (also when nothing was chosen) | "any".
    readonly property string sudoMode: sudoView.sudoMode
    /// The approved programs [{id, key, name, file, program, commandLine, approvedMs, gui, terminal}].
    readonly property var approvalList: sudoView.approvalList

    // ---- rules made outside Super Launchbox ----

    readonly property var outsideRules: sudoView.outsideRules
    readonly property string outsideState: hasSudoers && sudoers.outsideState ? String(sudoers.outsideState) : ""
    function outsideOf(covers) {
        return d.outsideOf(outsideRules, covers);
    }
    readonly property var outsideAll: sudoView.outsideAll
    readonly property var outsideMain: sudoView.outsideMain
    readonly property var outsideHelper: sudoView.outsideHelper
    /// A rule file of ours whose status file is gone (`ours`), until a removal of it succeeded or
    /// sudo's listing says the rule is not there.
    function ourEntry(covers, listed) {
        return d.ourEntry(outsideRules, d.droppedOurs, covers, listed);
    }
    readonly property var ourAccountEntry: sudoView.ourAccountEntry
    readonly property var ourHelperEntry: sudoView.ourHelperEntry

    // ---- the stop rule ----

    readonly property bool hasStopRule: sudoersHas("setStopRule")
    readonly property var stopRuleInfo: hasSudoers && sudoers.stopRule ? sudoers.stopRule : ({})
    readonly property bool stopRuleInstalled: stopRuleInfo.installed === true
    readonly property bool stopRuleApplies: hasStopRule && sudoers.stopRuleApplies === true

    /// "missing" | "slb" | "slb-blocked" | "outside" | "checking" | "unknown" | "off"
    readonly property string accountStatus: sudoView.accountStatus
    /// The rule for the whole account lets everything through right now.
    readonly property bool accountRuleOn: sudoView.accountRuleOn
    /// Another rule already lets any program start anything as administrator without a password: the
    /// rule for the whole account, or an older rule for the helper itself.
    readonly property bool anyProgramCanElevate: sudoView.anyProgramCanElevate
    /// "missing" | "slb" | "slb-blocked" | "outside" | "checking" | "no-helper" | "unknown" | "off".
    readonly property string helperStatus: sudoView.helperStatus
    /// "Only for Super Launchbox" can be set up whatever the account rule does.
    readonly property bool canSetUpHelper: sudoView.canSetUpHelper
    readonly property bool canRemoveHelper: sudoView.canRemoveHelper
    /// A second account rule next to one made outside adds nothing: not offered then.
    readonly property bool canSetUpAccount: sudoView.canSetUpAccount
    readonly property bool canRemoveAccount: sudoView.canRemoveAccount
    /// The choice and the list belong to a rule for Super Launchbox that is in place.
    readonly property bool showChoice: sudoView.showChoice
    /// Programs set to "sudo without a password" start without one right now (as recorded or as
    /// sudo listed it): "yes" | "no" | "" while that is not known.
    readonly property string ruleUsable: sudoView.ruleUsable

    /// The view of sudoView from `info` (tools.sudoNoPasswd, or null), `s` (SudoersSetup, or null)
    /// and `dropped` (d.droppedOurs). Reads every property it depends on itself, so the binding
    /// follows the two sources and nothing derived from them.
    function sudoViewOf(info, s, dropped) {
        const i = info ? info : ({});
        const state = i.state ? String(i.state) : "unknown";
        const listedHelper = i.helperRule ? String(i.helperRule) : "";
        const listedAccount = i.accountRule ? String(i.accountRule) : "";
        const listedMainHelper = i.mainHelperRule ? String(i.mainHelperRule) : "";
        const helperMarker = s && s.helperRule ? s.helperRule : ({});
        const accountMarker = s && s.accountRule ? s.accountRule : ({});
        const rules = s && s.outsideRules ? J.toArray(s.outsideRules) : [];
        const ourAccount = d.ourEntry(rules, dropped, "all", listedAccount);
        const ourHelper = d.ourEntry(rules, dropped, "helper", listedHelper);
        const missing = state === "missing";

        // "checking" comes before the listing: during a new check the old one may be out of date
        let account = "unknown";
        if (missing) {
            account = "missing";
        } else if (accountMarker.setUp === true || ourAccount !== null) {
            account = listedAccount === "no" && state !== "checking" ? "slb-blocked" : "slb";
        } else if (state === "checking") {
            account = "checking";
        } else if (listedAccount === "yes") {
            account = "outside";
        } else if (listedAccount === "no" || state === "needs-password") {
            account = "off";
        }
        const accountOn = account === "slb" || account === "outside";

        // with the account rule on, sudo's listing cannot tell a separate helper rule from the
        // account rule, so it is not claimed as one
        let helper = "off";
        if (missing) {
            helper = "missing";
        } else if (helperMarker.setUp === true || ourHelper !== null) {
            helper = state === "needs-password" && !accountOn ? "slb-blocked" : "slb";
        } else if (state === "checking") {
            helper = "checking";
        } else if (moduleInfo && moduleInfo.helperInstalled === false) {
            helper = "no-helper";
        } else if (!accountOn && (listedHelper === "yes" || (listedHelper === "" && state === "available"))) {
            helper = "outside";
        } else if (state === "unknown" || state === "no-helper") {
            helper = state;
        }

        const canRemoveHelper = helperMarker.setUp === true || ourHelper !== null;
        const showChoice = canRemoveHelper || helper === "outside";
        const approvals = s && s.approvals ? J.toArray(s.approvals) : [];
        return {
            info: i,
            state: state,
            listedHelper: listedHelper,
            listedAccount: listedAccount,
            listedMainHelper: listedMainHelper,
            helperMarker: helperMarker,
            accountMarker: accountMarker,
            sudoMode: s && s.helperMode === "any" ? "any" : "approved",
            approvalList: approvals,
            outsideRules: rules,
            outsideAll: d.outsideOf(rules, "all"),
            outsideMain: d.outsideOf(rules, "main-helper"),
            outsideHelper: d.outsideOf(rules, "helper"),
            ourAccountEntry: ourAccount,
            ourHelperEntry: ourHelper,
            accountStatus: account,
            accountRuleOn: accountOn,
            anyProgramCanElevate: accountOn || listedMainHelper === "yes",
            helperStatus: helper,
            canSetUpHelper: helperMarker.setUp !== true && ourHelper === null && !missing,
            canRemoveHelper: canRemoveHelper,
            canSetUpAccount: ["off", "unknown", "checking"].indexOf(account) !== -1,
            canRemoveAccount: accountMarker.setUp === true || ourAccount !== null,
            showChoice: showChoice,
            ruleUsable: helper === "slb" || helper === "outside" || accountOn ? "yes"
                      : ["off", "slb-blocked", "missing", "no-helper"].indexOf(helper) !== -1 ? "no" : "",
            // the passwordless approvals that count: root's list, while a rule for Super Launchbox
            // is in place (removing one needs that rule)
            sudoApprovals: showChoice ? approvals : []
        };
    }

    /// Whether to look for rules made outside Super Launchbox: sudo lists one that this page would
    /// explain, or the stop rule's state is not known otherwise.
    readonly property bool lookWanted: hasSudoers && sudoToolInstalled && sudoersHas("findOutsideRules")
                                       && (listedAccount === "yes" || listedMainHelper === "yes" || helperStatus === "outside"
                                           || stopRuleInfo.known !== true)
    readonly property bool wantOutsideLook: lookWanted && !sudoBusy && sudoState !== "checking" && outsideState !== "refused"
                                            && outsideState !== "looking"

    function sudoersHas(method) {
        return hasSudoers && typeof sudoers[method] === "function";
    }

    /// Where a rule made outside Super Launchbox is, and whether this page can remove it (one
    /// sentence for every block; %1 is the full path).
    function whereText(entry) {
        if (!entry || !entry.file) {
            return outsideState === "looking" && !entry
                   ? i18nd(K.domain, "Looking for the file that holds it…")
                   : i18nd(K.domain, "Super Launchbox could not tell which file holds it, so it leaves it alone.");
        }
        const file = String(entry.file);
        if (entry.removable === true) {
            return i18nd(K.domain, "It is in the file %1. Super Launchbox can remove it for you.", file);
        }
        switch (String(entry.reason || "")) {
        case "shape":
            return i18nd(K.domain, "It is in %1, together with other settings, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there.", file);
        case "group":
            return i18nd(K.domain, "It is in %1 and applies to a group of users or to all users, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there.", file);
        case "main-file":
            return i18nd(K.domain, "It is in %1, sudo's main settings file, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there.", file);
        }
        return i18nd(K.domain, "It is in %1, which Super Launchbox cannot safely recognise, so it leaves it alone. Whoever set up sudo on this computer can remove it there.", file);
    }

    /// The choice in place, as a sentence for the status line; none while the older rule for
    /// the helper is there (its own warning says what applies then).
    function modeSentence() {
        if (listedMainHelper === "yes") {
            return "";
        }
        return sudoMode === "any"
            ? i18nd(K.domain, "Every program set to \"sudo without a password\" starts without asking for your password. The first time, and after it changes, you only confirm that it may run as administrator.")
            : i18nd(K.domain, "Only programs you approved start without a password.");
    }

    /// Sentences joined by a space, the empty ones left out.
    function sentences(list) {
        return list.filter(s => s !== "").join(" ");
    }

    readonly property string blockedText: i18nd(K.domain, "Set up by Super Launchbox, but sudo still asks for a password. Remove it and set it up again. If that does not help, another sudo setting on this computer overrides it, and whoever set up sudo on this computer has to change that setting.")

    function helperStatusText() {
        switch (helperStatus) {
        case "slb":
            return accountRuleOn
                ? i18nd(K.domain, "On, set up by Super Launchbox. While the rule for your whole account is on, it lets everything through anyway; this rule takes over once that one is removed.")
                : sentences([i18nd(K.domain, "On, set up by Super Launchbox."), modeSentence()]);
        case "slb-blocked":
            return blockedText;
        case "outside": {
            const entry = outsideHelper.length > 0 ? outsideHelper[0] : null;
            if (entry && entry.removable === true) {
                return sentences([i18nd(K.domain, "On, through a rule made outside Super Launchbox."), whereText(entry), modeSentence()]);
            }
            const intro = i18nd(K.domain, "On, through a rule made outside Super Launchbox, which this page does not change. Setting it up here adds a rule of its own, which you can remove here; the other rule stays.");
            return sentences([intro, entry ? whereText(entry) : "", modeSentence()]);
        }
        case "no-helper":
            return options ? options.findingText("S21", []) : "";
        case "checking":
            return i18nd(K.domain, "Checking…");
        }
        return accountRuleOn
            ? i18nd(K.domain, "Not set up. Right now the rule for your whole account lets everything through, so programs start without a password anyway. Set this up too if you want them to keep starting without a password after that rule is removed.")
            : i18nd(K.domain, "Not set up. Programs that run as administrator ask for a password.");
    }

    function helperStatusType() {
        switch (helperStatus) {
        case "slb":
            return !accountRuleOn && sudoMode === "approved" && listedMainHelper !== "yes" ? "positive" : "info";
        case "slb-blocked":
        case "no-helper":
            return "warning";
        }
        return "info";
    }

    function accountStatusText() {
        switch (accountStatus) {
        case "slb":
            return i18nd(K.domain, "On, set up by Super Launchbox. sudo does not ask for your password for any command.");
        case "slb-blocked":
            return blockedText;
        case "outside":
            return i18nd(K.domain, "On, set up outside Super Launchbox.");
        case "checking":
            return i18nd(K.domain, "Checking…");
        }
        return i18nd(K.domain, "Off. sudo asks for your password.");
    }

    function accountStatusType() {
        switch (accountStatus) {
        case "off":
            return "positive";
        case "checking":
        case "unknown":
            return "info";
        }
        return "warning";
    }

    function checkSudo() {
        if (tools && typeof tools.probeSudoNoPasswd === "function") {
            tools.probeSudoNoPasswd();
        }
    }

    /// "Check Again" / "Check Now": the status files, sudo's listing and (when it is wanted) the
    /// files that hold rules made outside Super Launchbox, also after a refused look.
    function recheckSudo() {
        if (hasSudoers) {
            sudoers.refresh();
        }
        if (lookWanted && !sudoBusy && outsideState !== "looking") {
            d.lookedForProbe = d.probeSerial + 1; // this look stands for the probe that starts now
            sudoers.findOutsideRules(true);
        }
        checkSudo();
    }

    /// The probe on opening: never for a user sudo knows nothing about.
    function checkSudoOnOpen() {
        if (sudoState !== "unknown") {
            return;
        }
        if (cfg_allowPasswordlessSudo || helperMarker.setUp === true || accountMarker.setUp === true || (hasSudoers && sudoers.likelySudoUser === true)) {
            checkSudo();
        }
    }

    /// One look per probe result while it is wanted (findOutsideRules(false) never runs in "refused").
    function maybeLookOutside() {
        if (!d.completed || !wantOutsideLook || d.lookedForProbe === d.probeSerial) {
            return;
        }
        d.lookedForProbe = d.probeSerial;
        sudoers.findOutsideRules(false);
    }
    // Never from inside a change notification: findOutsideRules() emits SudoersSetup.changed at
    // once, which re-entered the bindings still being updated (the binding loops on
    // sudoToolInstalled and wantOutsideLook when the page opened). Qt.callLater runs it once,
    // after the update, and maybeLookOutside() checks again then.
    onWantOutsideLookChanged: Qt.callLater(maybeLookOutside)
    onSudoStateChanged: {
        if (d.previousSudoState === "checking" && sudoState !== "checking") {
            ++d.probeSerial;
        }
        d.previousSudoState = sudoState;
        Qt.callLater(maybeLookOutside);
    }
    onOutsideStateChanged: {
        if (outsideState === "looking") {
            d.droppedOurs = ({});
        }
    }

    /// allowPasswordlessSudo at once (cfg_ and the saved value), and optionally the default method.
    function setPasswordlessSudo(on, asDefault) {
        cfg_allowPasswordlessSudo = on;
        if (configuration && typeof configuration.allowPasswordlessSudo === "boolean") {
            configuration.allowPasswordlessSudo = on;
        }
        if (!configuration || typeof configuration.runDefaults !== "string") {
            return;
        }
        const g = J.parse(configuration.runDefaults, {});
        if (on && asDefault && g.elevationMethod !== "sudo-nopasswd") {
            configuration.runDefaults = J.stringify(J.set(g, "elevationMethod", "sudo-nopasswd"));
        } else if (!on && g.elevationMethod === "sudo-nopasswd") {
            configuration.runDefaults = J.stringify(J.remove(g, "elevationMethod"));
        }
    }

    /// No rule of Super Launchbox would be left after removing `kind` ("helper" | "account"), and
    /// no rule made outside lets programs through: the method would only fail then.
    function nothingLeftAfter(kind) {
        const helperLeft = kind !== "helper" && (helperMarker.setUp === true || ourHelperEntry !== null || helperStatus === "outside");
        const accountLeft = kind !== "account" && (accountMarker.setUp === true || ourAccountEntry !== null || accountStatus === "outside");
        return !helperLeft && !accountLeft;
    }

    function askSudo(kind, action) {
        d.sudoResult = null;
        sudoDialog.ask(kind, action, {
            alreadyOn: action === "install" && kind === "helper" && helperStatus === "outside",
            accountOn: kind === "helper" && accountRuleOn,
            offerStop: action === "remove" && cfg_allowPasswordlessSudo && nothingLeftAfter(kind),
            mode: sudoMode
        });
    }

    /// Removing a rule made outside Super Launchbox (`covers` "all" | "main-helper" | "helper").
    function askOutside(entry, covers) {
        if (!entry || entry.removable !== true || !sudoersHas("removeOutsideRule")) {
            return;
        }
        d.sudoResult = null;
        d.pendingEntry = entry;
        const offerHelperFirst = covers === "all" && canSetUpHelper && cfg_allowPasswordlessSudo && moduleInfo.helperInstalled !== false;
        sudoDialog.ask("outside", "remove", {
            file: String(entry.file),
            covers: covers,
            otherAccess: String(entry.otherAccess || "unknown"),
            offerHelperFirst: offerHelperFirst,
            offerStop: covers !== "main-helper" && cfg_allowPasswordlessSudo && nothingLeftAfter(covers === "all" ? "account" : "helper"),
            backupDir: sudoers.backupDir ? String(sudoers.backupDir) : ""
        });
    }

    function askStopRule(on) {
        d.sudoResult = null;
        sudoDialog.ask("stop-rule", on ? "install" : "remove", {});
    }

    /// A click on one of the two choices: asks first, never changes anything by itself.
    function chooseMode(mode) {
        if (mode === sudoMode || !hasSudoers) {
            return;
        }
        d.sudoResult = null;
        sudoDialog.ask("mode", mode, { mode: sudoMode });
    }

    /// Passwordless approvals one after the other (`ids`: their ids, or ["all"]); without a
    /// password, removing only takes rights away. The rest waits in d.unapproveQueue.
    function removeApprovals(ids) {
        if (!hasSudoers || ids.length === 0) {
            return;
        }
        d.sudoResult = null;
        d.requestBlock = "approved";
        d.unapproveQueue = ids.slice(1);
        sudoers.removeApproval(ids[0]);
    }

    /// The one "Remove" of a row of "Approved programs": both records of the program.
    function removeApproved(row) {
        if (row.root !== null && hasInstance) {
            instance.revokeRoot([row.key]);
        }
        removeApprovals(row.sudo.map(s => String(s.id)));
    }

    /// "Remove All" asks first, like every other removal on this page.
    function askRemoveAllApprovals() {
        removeAllDialog.open();
    }

    function removeAllApproved() {
        const keys = d.approvals.map(a => String(a.key));
        if (keys.length > 0 && hasInstance) {
            instance.revokeRoot(keys);
        }
        if (sudoApprovals.length > 0) {
            removeApprovals(["all"]);
        }
    }

    function startSudo(kind, action, asDefault, stopOffering, helperFirst) {
        if (!hasSudoers) {
            return;
        }
        d.sudoResult = null;
        d.pendingDefault = asDefault;
        d.pendingStop = stopOffering;
        d.chain = null;
        d.chainText = "";
        if (kind === "stop-rule") {
            d.requestBlock = "stop";
            sudoers.setStopRule(action === "install");
        } else if (kind === "outside") {
            const entry = d.pendingEntry;
            const covers = sudoDialog.covers;
            d.requestBlock = covers === "all" ? "account" : "helper";
            if (!entry) {
                return;
            }
            if (helperFirst) {
                // one confirmation for both: "Only for Super Launchbox" first, the removal after it
                d.chain = { name: String(entry.name), covers: covers };
                d.pendingDefault = false;
                sudoers.setUp("helper");
            } else {
                startOutsideRemoval(covers, String(entry.name), "");
            }
        } else if (kind === "mode") {
            d.requestBlock = "helper";
            sudoers.setMode(action);
        } else {
            d.requestBlock = kind === "account" ? "account" : "helper";
            if (action === "install") {
                sudoers.setUp(kind);
            } else {
                sudoers.remove(kind);
            }
        }
    }

    /// removeOutsideRule, with `before` (the result of a set-up just made) in front of its result.
    function startOutsideRemoval(covers, name, before) {
        d.chainText = before;
        d.awaitingOutside = true;
        const started = sudoers.removeOutsideRule(covers, name);
        if (!started && d.awaitingOutside) {
            // refused before anything ran (busy, or a name the tool does not take)
            d.awaitingOutside = false;
            const left = i18nd(K.domain, "Something went wrong, so the file was left as it is.");
            d.sudoResult = { ok: false, code: "failed", text: before !== "" ? i18nd(K.domain, "%1 %2", before, left) : left, detail: "", block: d.requestBlock };
            d.chainText = "";
            d.requestBlock = "";
        }
    }

    /// "<sentence> Details: <tool line>" → {text, detail}: the tool's own line stays collapsed.
    function splitDetail(text) {
        const s = String(text || "");
        const marker = " Details: ";
        const at = s.indexOf(marker);
        return at < 0 ? { text: s, detail: "" } : { text: s.slice(0, at), detail: s.slice(at + marker.length) };
    }

    function sudoFinished(kind, action, ok, code, text) {
        if (kind === "approval" && d.unapproveQueue.length > 0) {
            const next = d.unapproveQueue;
            d.unapproveQueue = [];
            if (ok) {
                removeApprovals(next);
                return;
            }
        }
        const parts = splitDetail(text);
        let shown = parts.text;
        if (ok && kind === "helper" && action === "remove" && accountRuleOn) {
            shown = i18nd(K.domain, "Removed. The rule for your whole account stays, so programs still start as administrator without a password.");
        }
        if (kind === "helper" && action === "install" && d.chain !== null) {
            const chain = d.chain;
            d.chain = null;
            if (ok) {
                setPasswordlessSudo(true, false);
                startOutsideRemoval(chain.covers, chain.name, shown);
                return;
            }
            d.sudoResult = { ok: false, code: String(code || ""), text: i18nd(K.domain, "%1 The rule for your whole account was left as it is.", shown),
                             detail: parts.detail, block: "account" };
            d.requestBlock = "";
            checkSudo();
            return;
        }
        if (kind === "outside") {
            d.awaitingOutside = false;
        }
        if (ok && action === "install" && (kind === "helper" || kind === "account")) {
            setPasswordlessSudo(true, d.pendingDefault);
        } else if (ok && d.pendingStop && cfg_allowPasswordlessSudo) {
            setPasswordlessSudo(false, false);
            shown = i18nd(K.domain, "%1 Super Launchbox no longer offers \"sudo without a password\"; programs set to it ask for a password again.", shown);
        }
        if (ok && action === "remove" && (kind === "helper" || kind === "account")) {
            const covers = kind === "account" ? "all" : "helper";
            if (ourEntry(covers, "") !== null) {
                d.droppedOurs = J.set(d.droppedOurs, covers, true);
            }
        }
        if (kind === "outside" && d.chainText !== "") {
            shown = i18nd(K.domain, "%1 %2", d.chainText, shown);
        }
        d.chainText = "";
        d.pendingStop = false;
        const block = d.requestBlock !== "" ? d.requestBlock
                    : kind === "account" ? "account" : kind === "stop-rule" ? "stop" : "helper";
        d.requestBlock = "";
        // a stop rule allowed or removed changes the status line above it: nothing more to say
        d.sudoResult = kind === "stop-rule" && ok ? null
                     : { ok: ok, code: String(code || ""), text: shown, detail: parts.detail, block: block };
        if (kind !== "stop-rule") {
            checkSudo();
        }
    }

    /// The block a running request belongs to ("stop" | "helper" | "account" | "approved").
    readonly property string busyBlock: {
        if (d.requestBlock !== "") {
            return d.requestBlock;
        }
        const r = hasSudoers ? String(sudoers.busyRequest || "") : "";
        return r === "unapprove" ? "approved"
             : r.indexOf("stop-rule") !== -1 ? "stop" : r.endsWith("-account") || r.indexOf("outside-account") !== -1 ? "account" : "helper";
    }

    readonly property string defaultMethod: {
        const g = J.parse(configuration && typeof configuration.runDefaults === "string" ? configuration.runDefaults : "", {});
        if (g.elevationMethod) {
            return String(g.elevationMethod);
        }
        const b = options ? options.builtinDefaults : null;
        return b && b.elevationMethod ? String(b.elevationMethod) : "pkexec";
    }

    /// The methods the probe found, sudo-nopasswd only while it is offered.
    readonly property var methods: tools ? J.toArray(tools.elevators).filter(e => e && (e.id !== "sudo-nopasswd" || cfg_allowPasswordlessSudo)) : []
    readonly property string otherMethodsText: methods.filter(e => e.available && String(e.id) !== defaultMethod).map(e => methodLabel(e.id)).join(", ")
    readonly property string missingMethodsText: methods.filter(e => !e.available).map(e => methodLabel(e.id)).join(", ")

    /// A method as the method lists show it (the combo box label, never the id "sudo-nopasswd").
    function methodLabel(id) {
        const label = K.valueLabel("elevationMethod", String(id || ""));
        return label !== "" ? i18nd(K.domain, label) : String(id || "");
    }

    function findInstance() {
        if (!lookupInstance) {
            return;
        }
        let found = null;
        const appletId = d.attachedAppletId();
        if (appletId > 0) {
            found = ModuleInfo.instanceForApplet(appletId);
        }
        if (!found && configuration && configuration.instanceToken) {
            found = ModuleInfo.instanceFor(String(configuration.instanceToken));
        }
        instance = found;
    }

    function has(method) {
        return hasInstance && typeof instance[method] === "function";
    }

    function reload() {
        d.approvals = hasInstance ? J.toArray(instance.rootApprovals()) : [];
        d.acks = has("acknowledgements") ? J.toArray(instance.acknowledgements()) : [];
        d.keys = has("signerKeys") ? J.toArray(instance.signerKeys()) : [];
        d.sidecars = has("trustedSidecars") ? J.toArray(instance.trustedSidecars()) : [];
    }

    function checkFolders() {
        if (!hasInstance || !instance.safety || !instance.store) {
            return;
        }
        for (const f of J.toArray(instance.store.folders)) {
            if (f && f.id && f.path) {
                instance.safety.checkFolder(f.id, f.path);
            }
        }
    }

    function dateText(ms) {
        return ms > 0 ? new Date(ms).toLocaleString(Qt.locale(), Locale.ShortFormat) : "";
    }

    function approvalState(entry) {
        if (entry.present === false) {
            return i18nd(K.domain, "The item is missing.");
        }
        if (entry.state === "changed") {
            return i18nd(K.domain, "The file or its command changed since the approval.");
        }
        return i18nd(K.domain, "Approved.");
    }

    /// The passwordless approvals that count: root's list, while a rule for Super Launchbox is in
    /// place (removing one needs that rule).
    readonly property var sudoApprovals: sudoView.sudoApprovals

    /// "Approved programs": a row per item key {key, name, root, sudo}. `root` is the approval to
    /// run as administrator (this widget's trust store) or null, `sudo` the approvals to start
    /// without a password (root's list, for every widget of this user). The two records stay
    /// separate; a row only shows them together.
    readonly property var approvedRows: {
        const rows = [];
        const byKey = {};
        for (const a of d.approvals) {
            const row = { key: String(a.key), name: String(a.name || a.key), root: a, sudo: [] };
            rows.push(row);
            byKey[row.key] = row;
        }
        for (const s of sudoApprovals) {
            const key = String(s.key || s.file || s.id);
            let row = byKey[key];
            if (!row) {
                row = { key: key, name: String(s.name || s.key || s.file), root: null, sudo: [] };
                rows.push(row);
                byKey[key] = row;
            }
            row.sudo.push(s);
        }
        return rows;
    }

    /// What the second line of a row shows: the item's path, else the passwordless command.
    function approvedPath(row) {
        if (row.root !== null) {
            return String(row.root.path || "");
        }
        const s = row.sudo[0];
        // a protected copy's path says nothing to most people: what it is instead
        return s.protectedCopy === true ? i18nd(K.domain, "Runs its protected copy") : String(s.commandLine || s.file || "");
    }

    function rootLine(entry) {
        const line = i18nd(K.domain, "Runs as administrator, approved %1.", dateText(Number(entry.approvedMs || 0)));
        return entry.present === false || entry.state === "changed" ? i18nd(K.domain, "%1 %2", line, approvalState(entry)) : line;
    }

    /// One passwordless approval; the command only when the program has more than one.
    function sudoLine(entry, several) {
        const date = dateText(Number(entry.approvedMs || 0));
        return several ? i18nd(K.domain, "Starts without a password as %1, approved %2.", String(entry.commandLine || entry.file || ""), date)
                       : i18nd(K.domain, "Starts without a password, approved %1.", date);
    }

    function folderLabel(f) {
        if (f.label) {
            return String(f.label);
        }
        const p = String(f.path || "");
        return p.slice(p.lastIndexOf("/") + 1);
    }

    objectName: "configSecurity"

    /// The rating of one kind of passwordless sudo: an icon and a short bold line in a colour.
    component RatingLine: RowLayout {
        id: rating
        property string iconName
        property string text
        property color color
        spacing: Kirigami.Units.smallSpacing
        Layout.fillWidth: true
        Kirigami.Icon {
            source: rating.iconName
            color: rating.color
            Layout.preferredWidth: Kirigami.Units.iconSizes.small
            Layout.preferredHeight: Kirigami.Units.iconSizes.small
        }
        QQC2.Label {
            objectName: "ratingText"
            text: rating.text
            textFormat: Text.PlainText
            color: rating.color
            font.bold: true
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }

    /// A small help line that wraps.
    component HelpLabel: QQC2.Label {
        textFormat: Text.PlainText
        font: Kirigami.Theme.smallFont
        wrapMode: Text.Wrap
        Layout.fillWidth: true
    }

    /// "Waiting for the administrator password…" while a request of this block runs.
    component BusyLine: Controls.HintMessage {
        property string block
        visible: page.sudoBusy && page.busyBlock === block
        type: "info"
        text: page.hasSudoers && page.sudoers.busyRequest === "unapprove" ? i18nd(K.domain, "Removing…")
                                                                           : i18nd(K.domain, "Waiting for the administrator password…")
    }

    /// The result of the last request of this block; the tool's own line only behind "Show Details".
    component ResultLine: ColumnLayout {
        id: resultLine
        property string block
        readonly property var result: d.sudoResult !== null && d.sudoResult.block === block ? d.sudoResult : null
        readonly property string type: !result ? "info" : result.ok ? "positive" : result.code === "cancelled" ? "info" : "error"
        readonly property string text: result ? String(result.text) : ""
        readonly property string detail: result ? String(result.detail || "") : ""
        property bool detailShown: false
        onResultChanged: detailShown = false
        visible: result !== null && !page.sudoBusy
        spacing: 0
        Layout.fillWidth: true
        Controls.HintMessage {
            type: resultLine.type
            text: resultLine.text
        }
        QQC2.ToolButton {
            objectName: "resultDetailsToggle"
            visible: resultLine.detail !== ""
            text: resultLine.detailShown ? i18ndc(K.domain, "@action:button", "Hide Details") : i18ndc(K.domain, "@action:button", "Show Details")
            icon.name: resultLine.detailShown ? "arrow-up" : "arrow-down"
            onClicked: resultLine.detailShown = !resultLine.detailShown
        }
        QQC2.Label {
            objectName: "resultDetails"
            visible: resultLine.detailShown && resultLine.detail !== ""
            text: resultLine.detail
            textFormat: Text.PlainText
            font: Kirigami.Theme.smallFont
            color: Kirigami.Theme.disabledTextColor
            wrapMode: Text.WrapAnywhere
            Layout.fillWidth: true
        }
    }

    /// Space between two blocks of one section (FormLayout leaves only its row spacing).
    component Gap: Item {
        implicitHeight: Kirigami.Units.largeSpacing
    }

    /// A sub-list title inside a block ("Start without a password:", "Signing keys seen so far:").
    component ListTitle: QQC2.Label {
        textFormat: Text.PlainText
        font.weight: Font.DemiBold
        wrapMode: Text.Wrap
        Layout.fillWidth: true
        Layout.topMargin: Kirigami.Units.smallSpacing
    }

    QtObject {
        id: d

        property var approvals: []
        property var acks: []
        property var keys: []
        property var sidecars: []
        property var folderFindings: ({})
        property bool completed: false
        property var sudoResult: null // {ok, code, text, detail, block} of the last request
        property string requestBlock: "" // the block the running request was started in
        property bool pendingDefault: false
        property bool pendingStop: false
        property var pendingEntry: null // the rule made outside the dialog asks about
        property var chain: null // {name, covers}: remove this rule after the set-up that runs now
        property string chainText: "" // the set-up's result, put in front of the removal's
        property bool awaitingOutside: false
        property var droppedOurs: ({}) // covers → true: our own rule file was just removed
        property int probeSerial: 0
        property int lookedForProbe: -1
        property string previousSudoState: ""
        property bool protectedCopyExpanded: false
        property var unapproveQueue: [] // passwordless approvals still to remove after the running one

        /// The rules made outside Super Launchbox among `rules` that cover `covers`.
        function outsideOf(rules, covers) {
            return rules.filter(e => e && e.ours !== true && String(e.covers) === covers);
        }
        /// Our rule file for `covers` among `rules` whose status file is gone, or null once its
        /// removal succeeded (`dropped`) or sudo's listing says it is not there.
        function ourEntry(rules, dropped, covers, listed) {
            if (dropped[covers] === true || listed === "no") {
                return null;
            }
            const e = rules.find(x => x && x.ours === true && String(x.covers) === covers);
            return e ? e : null;
        }

        function attachedConfiguration() {
            try {
                const c = Plasmoid.configuration;
                return c ? c : null;
            } catch (e) {
                return null;
            }
        }
        function attachedAppletId() {
            try {
                const id = Plasmoid.id;
                return typeof id === "number" ? id : 0;
            } catch (e) {
                return 0;
            }
        }
    }

    function refreshAll() {
        reload();
        checkFolders();
    }

    Component.onCompleted: {
        findInstance();
        d.previousSudoState = sudoState;
        d.completed = true;
        refreshAll();
        if (hasSudoers) {
            sudoers.refresh();
        }
        checkSudoOnOpen();
        maybeLookOutside();
    }
    onInstanceChanged: {
        if (d.completed) {
            refreshAll();
        }
    }

    Connections {
        target: ModuleInfo
        function onInstancesChanged() {
            page.findInstance();
        }
    }

    Connections {
        target: page.hasInstance ? page.instance : null
        ignoreUnknownSignals: true
        function onTrustChanged() {
            page.reload();
        }
        function onAdoptFinished(key, ok, error) {
            page.reload();
        }
    }

    Connections {
        target: page.hasSudoers ? page.sudoers : null
        ignoreUnknownSignals: true
        function onFinished(kind, action, ok, code, text) {
            page.sudoFinished(kind, action, ok, code, text);
        }
    }

    Dialogs.SudoSetupDialog {
        id: sudoDialog
        onConfirmed: (kind, action, useByDefault, stopOffering, helperFirst) => page.startSudo(kind, action, useByDefault, stopOffering, helperFirst)
    }

    Kirigami.PromptDialog {
        id: removeAllDialog
        objectName: "removeAllApprovalsDialog"
        title: i18ndc(K.domain, "@title:window", "Remove all approved programs?")
        maximumWidth: Kirigami.Units.gridUnit * 22 // the sentence wraps instead of widening the dialog
        subtitle: i18nd(K.domain, "Every program on the list then has to be approved again the next time it runs as administrator, and asks for your password if it started without one.")
        standardButtons: QQC2.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                objectName: "confirmRemoveAll"
                text: i18ndc(K.domain, "@action:button", "Remove All")
                icon.name: "edit-delete-remove"
                onTriggered: {
                    removeAllDialog.close();
                    page.removeAllApproved();
                }
            }
        ]
    }

    Connections {
        target: page.hasInstance ? page.instance.safety : null
        ignoreUnknownSignals: true
        function onFolderChecked(folderId, findings) {
            d.folderFindings = J.set(d.folderFindings, folderId, J.toArray(findings).map(f => ({
                code: f.code, severity: f.severity, args: J.toArray(f.args), text: f.text
            })));
        }
    }

    Kirigami.FormLayout {
        id: form

        // ---- top of the page ----
        ColumnLayout {
            objectName: "pageTop"
            spacing: Kirigami.Units.largeSpacing
            Layout.preferredWidth: page.wrapWidth
            Kirigami.InlineMessage {
                objectName: "noInstance"
                visible: !page.hasInstance
                type: Kirigami.MessageType.Information
                text: i18nd(K.domain, "The widget is still starting; some information is not shown yet.")
                Layout.fillWidth: true
            }
            Controls.HintMessage {
                objectName: "toolMissing"
                visible: page.toolMissing
                type: "warning"
                text: i18nd(K.domain, "The setup tool of Super Launchbox is not installed, so settings that need the administrator password cannot be changed here. Install Super Launchbox again to get it.")
            }
            QQC2.Label {
                objectName: "pageIntro"
                text: i18nd(K.domain, "Super Launchbox can start programs as administrator. Here you choose how it asks for permission, what may start without a password, and which checks it makes first.")
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
        }

        // ======== 1. Running as administrator ========
        Item {
            objectName: "sectionRunning"
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18nd(K.domain, "Running as administrator")
        }
        Controls.HintMessage {
            objectName: "helperState"
            Kirigami.FormData.label: i18nd(K.domain, "Status:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            readonly property bool ready: page.moduleInfo.helperInstalled && page.moduleInfo.policyInstalled
            type: ready ? "positive" : "warning"
            Layout.preferredWidth: page.wrapWidth
            text: ready ? i18nd(K.domain, "Ready.")
                        : (page.options.findingText("S21", []) || i18nd(K.domain, "Running programs as administrator is not set up: a part of Super Launchbox that is installed for the whole system is missing. Install Super Launchbox again to get it."))
        }
        ColumnLayout {
            objectName: "methods"
            Kirigami.FormData.label: i18nd(K.domain, "Run as administrator with:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            QQC2.Label {
                objectName: "defaultMethod"
                text: page.methodLabel(page.defaultMethod)
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            HelpLabel {
                objectName: "defaultMethodHelp"
                text: i18nd(K.domain, "Change it on the Run Defaults page, or for each item in its settings.")
            }
            HelpLabel {
                objectName: "otherMethods"
                visible: page.otherMethodsText !== ""
                text: i18nd(K.domain, "Also available: %1", page.otherMethodsText)
            }
            HelpLabel {
                objectName: "missingMethods"
                visible: page.missingMethodsText !== ""
                text: i18nd(K.domain, "Not available on this computer: %1", page.missingMethodsText)
                color: Kirigami.Theme.disabledTextColor
            }
        }
        Gap {}
        ColumnLayout {
            objectName: "stopRule"
            Kirigami.FormData.label: i18nd(K.domain, "After a Plasma restart:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            HelpLabel {
                objectName: "stopRuleText"
                text: i18nd(K.domain, "Programs that run as administrator keep running when Plasma restarts.")
            }
            Controls.HintMessage {
                objectName: "stopRuleState"
                type: page.stopRuleApplies && page.stopRuleInstalled ? "positive" : "info"
                text: !page.hasStopRule || page.stopRuleApplies
                      ? (page.stopRuleInstalled ? i18nd(K.domain, "Stopping them afterwards does not ask for a password.")
                                                : i18nd(K.domain, "Stopping them afterwards asks for the administrator password."))
                      : i18nd(K.domain, "Stopping them afterwards asks for the administrator password. A permission to skip it only works for user names made of lowercase letters, digits and \"_\".")
            }
            RowLayout {
                spacing: Kirigami.Units.smallSpacing
                visible: page.stopRuleApplies
                QQC2.Button {
                    objectName: "allowStopRule"
                    visible: !page.stopRuleInstalled
                    enabled: page.sudoToolInstalled && !page.sudoBusy
                    icon.name: "security-medium"
                    text: i18ndc(K.domain, "@action:button", "Allow Without Password…")
                    onClicked: page.askStopRule(true)
                }
                QQC2.Button {
                    objectName: "removeStopRule"
                    visible: page.stopRuleInstalled
                    enabled: page.sudoToolInstalled && !page.sudoBusy
                    icon.name: "edit-delete-remove"
                    text: i18ndc(K.domain, "@action:button", "Ask for Password Again…")
                    onClicked: page.askStopRule(false)
                }
            }
            BusyLine {
                objectName: "stopRuleBusy"
                block: "stop"
            }
            ResultLine {
                objectName: "stopRuleResult"
                block: "stop"
            }
        }

        // ======== 2. Passwordless sudo ========
        Item {
            objectName: "sectionSudo"
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18nd(K.domain, "Passwordless sudo")
        }
        ColumnLayout {
            objectName: "sudoTop"
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            QQC2.Label {
                objectName: "sudoIntro"
                visible: !page.sudoMissing
                text: i18nd(K.domain, "Programs that run as administrator normally ask for your password each time. With passwordless sudo they start right away. The two kinds below differ in what they allow.")
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            // under the intro, above both statuses it checks again (beside the intro it squeezed the text)
            QQC2.ToolButton {
                objectName: "checkAgain"
                visible: !page.sudoMissing && page.sudoState !== "unknown"
                enabled: page.sudoState !== "checking" && !page.sudoBusy
                icon.name: "view-refresh"
                text: i18ndc(K.domain, "@action:button", "Check Again")
                onClicked: page.recheckSudo()
            }
            Controls.HintMessage {
                objectName: "sudoMissingText"
                visible: page.sudoMissing
                type: "info"
                text: i18nd(K.domain, "sudo is not installed on this computer, so passwordless sudo is not available.")
            }
            Controls.HintMessage {
                objectName: "sudoCheck"
                visible: page.sudoState === "unknown" && !page.sudoBusy
                type: "info"
                text: i18nd(K.domain, "Not checked yet whether sudo lets you start programs without a password.")
                actionText: i18ndc(K.domain, "@action:button", "Check Now")
                onActionTriggered: page.recheckSudo()
            }
        }

        // ---- Only for Super Launchbox ----
        Gap {
            visible: !page.sudoMissing
        }
        Controls.FormColumn {
            objectName: "helperBlock"
            visible: !page.sudoMissing
            Kirigami.FormData.label: i18nd(K.domain, "Only for Super Launchbox:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            // the pair of "Not recommended" below: green, never the caution colour
            RatingLine {
                objectName: "helperRuleRating"
                iconName: "security-high"
                color: Kirigami.Theme.positiveTextColor
                text: i18nd(K.domain, "Recommended")
            }
            // true only while no rule lets sudo itself skip the password
            HelpLabel {
                objectName: "helperRuleHelp"
                visible: !page.accountRuleOn
                text: i18nd(K.domain, "Programs set to \"sudo without a password\" start without a password dialog. sudo itself and terminals keep asking.")
            }
            Controls.HintMessage {
                objectName: "helperRuleState"
                visible: page.helperStatus !== "unknown"
                type: page.helperStatusType()
                text: page.helperStatusText()
            }
            RowLayout {
                spacing: Kirigami.Units.smallSpacing
                visible: page.canSetUpHelper || page.canRemoveHelper || removeOutsideHelper.visible
                QQC2.Button {
                    objectName: "setUpHelper"
                    visible: page.canSetUpHelper
                    // a rule made elsewhere is on: setting it up here too is the exception, not the offer
                    flat: page.helperStatus === "outside"
                    enabled: page.sudoToolInstalled && !page.sudoBusy && page.moduleInfo.helperInstalled !== false && page.helperStatus !== "checking"
                    icon.name: "security-medium"
                    text: page.helperStatus === "outside" ? i18ndc(K.domain, "@action:button", "Set Up Here Too…")
                                                         : i18ndc(K.domain, "@action:button", "Set Up…")
                    onClicked: page.askSudo("helper", "install")
                }
                QQC2.Button {
                    objectName: "removeHelper"
                    visible: page.canRemoveHelper
                    enabled: page.sudoToolInstalled && !page.sudoBusy
                    icon.name: "edit-delete-remove"
                    text: i18ndc(K.domain, "@action:button", "Remove…")
                    onClicked: page.askSudo("helper", "remove")
                }
                QQC2.Button {
                    id: removeOutsideHelper
                    objectName: "removeOutsideHelper"
                    readonly property var entry: page.outsideHelper.length > 0 ? page.outsideHelper[0] : null
                    visible: page.helperStatus === "outside" && entry !== null && entry.removable === true
                    enabled: page.sudoToolInstalled && !page.sudoBusy
                    icon.name: "edit-delete-remove"
                    text: i18ndc(K.domain, "@action:button", "Remove…")
                    onClicked: page.askOutside(entry, "helper")
                }
            }

            // An older hand-made rule for the helper itself: any program can do anything through it.
            ColumnLayout {
                objectName: "sudoMainHelperRule"
                visible: page.listedMainHelper === "yes" && page.sudoState !== "checking"
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true
                Layout.topMargin: Kirigami.Units.smallSpacing
                Repeater {
                    model: page.outsideMain.length > 0 ? page.outsideMain : [{ none: true }]
                    delegate: ColumnLayout {
                        id: mainRow
                        required property var modelData
                        required property int index
                        readonly property var entry: modelData && modelData.none !== true ? modelData : null
                        objectName: "mainHelperRule-" + index
                        spacing: Kirigami.Units.smallSpacing
                        Layout.fillWidth: true
                        Controls.HintMessage {
                            objectName: "mainHelperRuleText"
                            type: "warning"
                            text: i18nd(K.domain, "An older rule lets any program that runs as you start the Super Launchbox administrator helper without a password, so the choice below adds no protection while it is there. Super Launchbox no longer needs it. %1", page.whereText(mainRow.entry))
                        }
                        QQC2.Button {
                            objectName: "removeOutsideMain"
                            visible: mainRow.entry !== null && mainRow.entry.removable === true
                            enabled: page.sudoToolInstalled && !page.sudoBusy
                            icon.name: "edit-delete-remove"
                            // the rule above has its own "Remove…" right before this one
                            text: i18ndc(K.domain, "@action:button", "Remove the Older Rule…")
                            onClicked: page.askOutside(mainRow.entry, "main-helper")
                        }
                    }
                }
            }

            // which programs the rule above may start, indented under it
            ColumnLayout {
                objectName: "sudoModeChoice"
                visible: page.showChoice
                spacing: 0
                Layout.fillWidth: true
                Layout.leftMargin: Kirigami.Units.gridUnit
                Layout.topMargin: Kirigami.Units.smallSpacing
                ListTitle {
                    objectName: "sudoModeTitle"
                    text: i18nd(K.domain, "Which programs start without a password:")
                }
                // the radio buttons only show the choice in place (never checkable themselves), a click asks first
                QQC2.RadioButton {
                    objectName: "modeApproved"
                    checkable: false
                    autoExclusive: false
                    checked: page.sudoMode === "approved"
                    enabled: page.sudoToolInstalled && !page.sudoBusy
                    text: i18nd(K.domain, "Only programs I approve (recommended)")
                    onClicked: page.chooseMode("approved")
                }
                HelpLabel {
                    objectName: "modeApprovedHelp"
                    text: page.anyProgramCanElevate
                          ? i18nd(K.domain, "Each program asks for your password once, the first time it starts this way, and again only when it changes.")
                          : i18nd(K.domain, "Each program asks for your password once, the first time it starts this way, and again only when it changes. Other programs that run as you can start the approved programs too, exactly as approved, but nothing else.")
                    Layout.leftMargin: Kirigami.Units.gridUnit * 1.5
                }
                QQC2.RadioButton {
                    objectName: "modeAny"
                    checkable: false
                    autoExclusive: false
                    checked: page.sudoMode === "any"
                    enabled: page.sudoToolInstalled && !page.sudoBusy
                    text: i18nd(K.domain, "Any program (less safe)")
                    onClicked: page.chooseMode("any")
                }
                // the risk of "Any program", said once: a warning while it is chosen, a plain line otherwise
                Controls.HintMessage {
                    objectName: "modeAnyWarning"
                    visible: page.sudoMode === "any"
                    type: "warning"
                    text: i18nd(K.domain, "Programs start without asking for your password. The first time, and after a change, you only confirm that the program may run as administrator. Other programs on your account could use this too, so choose it if you trust the software you run. Every start is written to the system log.")
                    Layout.leftMargin: Kirigami.Units.gridUnit * 1.5
                }
                HelpLabel {
                    objectName: "modeAnyHelp"
                    visible: page.sudoMode !== "any"
                    text: i18nd(K.domain, "Programs start without asking for your password. The first time, and after a change, you only confirm that the program may run as administrator. Other programs on your account could use this too, so choose it if you trust the software you run. Every start is written to the system log.")
                    Layout.leftMargin: Kirigami.Units.gridUnit * 1.5
                }
                // the approved programs are listed once, with the others, in their own section
                QQC2.Label {
                    objectName: "modeListHint"
                    visible: page.sudoMode === "approved"
                    text: i18nd(K.domain, "The programs you approve are listed under \"Approved programs\" below.")
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                }
            }
            BusyLine {
                objectName: "sudoBusy"
                block: "helper"
            }
            ResultLine {
                objectName: "sudoResult"
                block: "helper"
            }
        }

        // ---- For my whole account ----
        Gap {
            visible: !page.sudoMissing
        }
        Controls.FormColumn {
            objectName: "accountBlock"
            visible: !page.sudoMissing
            Kirigami.FormData.label: i18nd(K.domain, "For my whole account:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            RatingLine {
                objectName: "accountRuleRating"
                iconName: "dialog-warning"
                color: Kirigami.Theme.negativeTextColor
                text: i18nd(K.domain, "Not recommended")
            }
            // the account risk, said here once
            HelpLabel {
                objectName: "accountRuleHelp"
                text: i18nd(K.domain, "sudo stops asking for your password for every command, so every program you run could act as administrator without asking you. Best only on a computer that you alone use.")
            }
            Controls.HintMessage {
                objectName: "accountRuleState"
                visible: page.accountStatus !== "unknown"
                type: page.accountStatusType()
                text: page.accountStatusText()
            }
            // where a rule made outside Super Launchbox is, and its Remove… when the file is recognised
            ColumnLayout {
                objectName: "outsideAccountRules"
                visible: page.accountStatus === "outside" || (page.accountStatus === "slb" && page.outsideAll.length > 0)
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true
                Repeater {
                    model: page.outsideAll.length > 0 ? page.outsideAll : [{ none: true }]
                    delegate: ColumnLayout {
                        id: outsideRow
                        required property var modelData
                        required property int index
                        readonly property var entry: modelData && modelData.none !== true ? modelData : null
                        readonly property bool removable: entry !== null && entry.removable === true
                        objectName: "outsideRule-" + index
                        spacing: Kirigami.Units.smallSpacing
                        Layout.fillWidth: true
                        QQC2.Label {
                            objectName: "outsideRuleText"
                            text: page.whereText(outsideRow.entry)
                            textFormat: Text.PlainText
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                        }
                        HelpLabel {
                            objectName: "outsideKeepHint"
                            visible: outsideRow.removable && page.canSetUpHelper && page.cfg_allowPasswordlessSudo
                            text: i18nd(K.domain, "Removing it can first set up \"Only for Super Launchbox\", so programs you approve there can still start without a password.")
                        }
                        QQC2.Button {
                            objectName: "removeOutsideAccount"
                            visible: outsideRow.removable
                            enabled: page.sudoToolInstalled && !page.sudoBusy
                            icon.name: "edit-delete-remove"
                            text: i18ndc(K.domain, "@action:button", "Remove…")
                            onClicked: page.askOutside(outsideRow.entry, "all")
                        }
                    }
                }
            }
            RowLayout {
                spacing: Kirigami.Units.smallSpacing
                visible: page.canSetUpAccount || page.canRemoveAccount
                QQC2.Button {
                    objectName: "setUpAccount"
                    visible: page.canSetUpAccount
                    enabled: page.sudoToolInstalled && !page.sudoBusy && page.accountStatus !== "checking"
                    icon.name: "dialog-warning"
                    text: i18ndc(K.domain, "@action:button", "Set Up…")
                    onClicked: page.askSudo("account", "install")
                }
                QQC2.Button {
                    objectName: "removeAccount"
                    visible: page.canRemoveAccount
                    enabled: page.sudoToolInstalled && !page.sudoBusy
                    icon.name: "edit-delete-remove"
                    text: i18ndc(K.domain, "@action:button", "Remove…")
                    onClicked: page.askSudo("account", "remove")
                }
            }
            BusyLine {
                objectName: "sudoBusyAccount"
                block: "account"
            }
            ResultLine {
                objectName: "sudoResultAccount"
                block: "account"
            }
        }

        // ---- whether Super Launchbox offers the method (allowPasswordlessSudo) ----
        // A check box: one control that always shows the setting. Set-up and removal switch it
        // themselves. Its form label and help line say what it is: one of the methods of
        // "Run as administrator with:", not a third kind of rule.
        Gap {
            visible: !page.sudoMissing
        }
        ColumnLayout {
            objectName: "sudoMethodRow"
            visible: !page.sudoMissing
            Kirigami.FormData.label: i18nd(K.domain, "In Super Launchbox:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            Controls.WrapCheckBox {
                objectName: "offerSudoMethod"
                text: i18nd(K.domain, "Offer \"sudo without a password\" for programs that run as administrator")
                checked: page.cfg_allowPasswordlessSudo
                Layout.fillWidth: true
                onToggled: {
                    page.setPasswordlessSudo(checked, false);
                    if (checked) {
                        page.checkSudo();
                    }
                }
            }
            HelpLabel {
                objectName: "sudoMethodHelp"
                text: i18nd(K.domain, "Adds it to the choices for \"Run as administrator with\". Setting up a rule above turns this on.")
            }
            HelpLabel {
                objectName: "sudoMethodOffHint"
                visible: !page.cfg_allowPasswordlessSudo && page.ruleUsable === "yes"
                text: i18nd(K.domain, "Programs ask for the password until this is ticked.")
            }
            Controls.HintMessage {
                objectName: "sudoMethodStale"
                visible: page.cfg_allowPasswordlessSudo && page.ruleUsable === "no" && !page.sudoBusy
                type: "warning"
                text: i18nd(K.domain, "sudo still asks for a password, so programs set to \"sudo without a password\" do not start. Set up a rule above, or turn this off so they ask for a password instead.")
            }
        }

        // ======== 3. Approved programs ========
        Item {
            objectName: "sectionApproved"
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18nd(K.domain, "Approved programs")
        }
        QQC2.Label {
            objectName: "honestyText"
            text: page.honestyText
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.preferredWidth: page.wrapWidth
        }
        Gap {}
        // one list: a row per program, saying whether it runs as administrator, starts without a
        // password, or both; its one Remove takes away what the row shows
        Controls.FormColumn {
            objectName: "approvals"
            visible: page.hasInstance || page.approvedRows.length > 0
            spacing: Kirigami.Units.largeSpacing
            Layout.preferredWidth: page.wrapWidth
            QQC2.Label {
                objectName: "noApprovals"
                visible: page.approvedRows.length === 0
                text: i18nd(K.domain, "No program is approved yet.")
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            Repeater {
                model: page.approvedRows
                // the texts above, the buttons under them: a narrow page keeps the path readable
                delegate: ColumnLayout {
                    id: approvedRow
                    required property var modelData
                    readonly property var root: modelData.root
                    readonly property bool warn: root !== null && (root.state === "changed" || root.present === false)
                    objectName: "approval-" + modelData.key
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    RowLayout {
                        spacing: Kirigami.Units.largeSpacing
                        Layout.fillWidth: true
                        Kirigami.Icon {
                            source: approvedRow.warn ? "dialog-warning" : "security-high"
                            Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                            Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                            Layout.alignment: Qt.AlignTop
                        }
                        ColumnLayout {
                            spacing: 0
                            Layout.fillWidth: true
                            QQC2.Label {
                                text: approvedRow.modelData.name
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            QQC2.Label {
                                objectName: "approvalPath"
                                text: page.approvedPath(approvedRow.modelData)
                                textFormat: Text.PlainText
                                font: Kirigami.Theme.smallFont
                                elide: Text.ElideMiddle
                                Layout.fillWidth: true
                            }
                            QQC2.Label {
                                objectName: "approvalAdmin"
                                visible: approvedRow.root !== null
                                text: visible ? page.rootLine(approvedRow.root) : ""
                                textFormat: Text.PlainText
                                font: Kirigami.Theme.smallFont
                                color: approvedRow.warn ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.textColor
                                wrapMode: Text.Wrap
                                Layout.fillWidth: true
                            }
                            QQC2.Label {
                                objectName: "adoptedCopy"
                                visible: approvedRow.root !== null && !!approvedRow.root.adoptedPath
                                text: visible ? i18nd(K.domain, "Protected copy: %1 (%2)", String(approvedRow.root.adoptedPath),
                                                      Qt.locale().formattedDataSize(Number(approvedRow.root.adoptedSize || 0))) : ""
                                textFormat: Text.PlainText
                                font: Kirigami.Theme.smallFont
                                elide: Text.ElideMiddle
                                Layout.fillWidth: true
                            }
                            Repeater {
                                model: approvedRow.modelData.sudo
                                delegate: QQC2.Label {
                                    required property var modelData
                                    objectName: "approvalNoPassword"
                                    text: page.sudoLine(modelData, approvedRow.modelData.sudo.length > 1)
                                    textFormat: Text.PlainText
                                    font: Kirigami.Theme.smallFont
                                    wrapMode: Text.Wrap
                                    Layout.fillWidth: true
                                }
                            }
                        }
                    }
                    RowLayout {
                        spacing: Kirigami.Units.smallSpacing
                        Layout.alignment: Qt.AlignRight
                        QQC2.Button {
                            objectName: "unadopt"
                            visible: approvedRow.root !== null && !!approvedRow.root.adoptedPath && page.has("unadoptItem")
                            icon.name: "edit-delete-remove"
                            text: i18ndc(K.domain, "@action:button", "Stop Using the Protected Copy…")
                            onClicked: page.instance.unadoptItem(approvedRow.modelData.key)
                        }
                        QQC2.Button {
                            objectName: "revoke"
                            // a passwordless approval goes through sudo: one change at a time
                            enabled: approvedRow.modelData.sudo.length === 0 || !page.sudoBusy
                            icon.name: "edit-delete-remove"
                            text: i18ndc(K.domain, "@action:button", "Remove")
                            onClicked: page.removeApproved(approvedRow.modelData)
                        }
                    }
                }
            }
            QQC2.Button {
                objectName: "removeAllApprovals"
                visible: page.approvedRows.length > 1
                enabled: page.sudoApprovals.length === 0 || !page.sudoBusy
                icon.name: "edit-delete-remove"
                text: i18ndc(K.domain, "@action:button", "Remove All…")
                Layout.alignment: Qt.AlignRight
                onClicked: page.askRemoveAllApprovals()
            }
            HelpLabel {
                objectName: "approvalsHelp"
                visible: page.approvedRows.length > 0
                text: i18nd(K.domain, "Remove takes a program off this list at once. The next time it runs as administrator, you approve it again, and it asks for your password if it started without one.")
            }
            BusyLine {
                objectName: "approvalsBusy"
                block: "approved"
            }
            ResultLine {
                objectName: "approvalsResult"
                block: "approved"
            }
        }
        // what a protected copy is, where it is made, and the steps
        Gap {}
        Controls.FormColumn {
            objectName: "protectedCopyHelp"
            visible: page.hasInstance
            Kirigami.FormData.label: i18nd(K.domain, "Protected copies:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            // short here; the steps behind the button say the rest
            HelpLabel {
                objectName: "protectedCopySummary"
                text: i18nd(K.domain, "A copy of the program that only the administrator can change. Super Launchbox offers “Make a Protected Copy…” before a program that you can change runs as administrator.")
            }
            QQC2.ToolButton {
                objectName: "protectedCopyMore"
                text: d.protectedCopyExpanded ? i18ndc(K.domain, "@action:button", "Hide Details")
                                              : i18ndc(K.domain, "@action:button", "How Does a Protected Copy Work?")
                icon.name: d.protectedCopyExpanded ? "arrow-up" : "help-contextual"
                onClicked: d.protectedCopyExpanded = !d.protectedCopyExpanded
            }
            Repeater {
                model: d.protectedCopyExpanded ? K.protectedCopy.steps : []
                delegate: QQC2.Label {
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

        // ======== 4. Checks ========
        Item {
            objectName: "sectionChecks"
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18nd(K.domain, "Checks")
        }
        Controls.FormColumn {
            objectName: "appImageChecks"
            Kirigami.FormData.label: i18nd(K.domain, "AppImages:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            Controls.WrapCheckBox {
                objectName: "signatureCheck"
                text: i18nd(K.domain, "Check the signatures of AppImages and warn when the signing key changes")
                checked: page.cfg_appImageSignatureCheck
                Layout.fillWidth: true
                onToggled: page.cfg_appImageSignatureCheck = checked
            }
            Controls.HintMessage {
                objectName: "gpgMissing"
                visible: page.tools !== null && page.tools.tools !== undefined && page.tools.tools.gpg === false
                type: "info"
                text: i18nd(K.domain, "gpg is not installed, so signatures cannot be checked. Install GnuPG with your software manager to check them.")
            }
            ColumnLayout {
                objectName: "signerKeys"
                visible: page.has("signerKeys") && d.keys.length > 0
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true
                ListTitle {
                    text: i18nd(K.domain, "Signing keys seen so far:")
                }
                Repeater {
                    model: d.keys
                    delegate: RowLayout {
                        required property var modelData
                        objectName: "signerKey"
                        Layout.fillWidth: true
                        QQC2.Label {
                            text: i18nd(K.domain, "%1: %2, first seen %3, last seen %4", String(modelData.name || modelData.key), String(modelData.fingerprint || ""),
                                        page.dateText(Number(modelData.firstSeenMs || 0)), page.dateText(Number(modelData.lastSeenMs || 0)))
                            textFormat: Text.PlainText
                            font: Kirigami.Theme.smallFont
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                        }
                        QQC2.Button {
                            objectName: "forgetKey"
                            text: i18ndc(K.domain, "@action:button", "Forget")
                            Layout.alignment: Qt.AlignTop
                            onClicked: {
                                page.instance.forgetSignerKey(modelData.key);
                                page.reload();
                            }
                        }
                    }
                }
            }
        }
        ColumnLayout {
            objectName: "badges"
            Kirigami.FormData.label: i18nd(K.domain, "Badges:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            Controls.WrapCheckBox {
                objectName: "safetyBadges"
                text: i18nd(K.domain, "Show security badges on item icons")
                checked: page.cfg_showSafetyBadges
                Layout.fillWidth: true
                onToggled: page.cfg_showSafetyBadges = checked
            }
            HelpLabel {
                text: i18nd(K.domain, "Checks at launch run either way.")
            }
        }
        Controls.FormColumn {
            objectName: "folderChecks"
            visible: page.hasInstance && page.instance.store && J.toArray(page.instance.store.folders).length > 0
            Kirigami.FormData.label: i18nd(K.domain, "Folders:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            Repeater {
                model: page.hasInstance && page.instance.store ? J.toArray(page.instance.store.folders) : []
                delegate: ColumnLayout {
                    id: folderRow
                    required property var modelData
                    readonly property var findings: J.toArray(d.folderFindings[modelData.id])
                    objectName: "folderCheck-" + modelData.id
                    spacing: 0
                    Layout.fillWidth: true
                    QQC2.Label {
                        text: page.folderLabel(modelData)
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                    Controls.HintMessage {
                        visible: folderRow.findings.length === 0
                        type: "positive"
                        text: i18nd(K.domain, "No problems found.")
                    }
                    Repeater {
                        model: folderRow.findings
                        delegate: Controls.HintMessage {
                            required property var modelData
                            objectName: "folderFinding"
                            type: modelData.severity === "info" ? "info" : "warning"
                            text: modelData.text ? String(modelData.text) : page.options.findingText(String(modelData.code), J.toArray(modelData.args))
                        }
                    }
                }
            }
        }
        Controls.FormColumn {
            objectName: "trustedSidecars"
            visible: page.has("trustedSidecars") && d.sidecars.length > 0
            Kirigami.FormData.label: i18nd(K.domain, "Folder settings files:")
            Kirigami.FormData.labelAlignment: Qt.AlignTop
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            HelpLabel {
                text: i18nd(K.domain, "Settings files in your folders that you chose to trust:")
            }
            Repeater {
                model: d.sidecars
                delegate: RowLayout {
                    required property var modelData
                    objectName: "trustedSidecar"
                    Layout.fillWidth: true
                    QQC2.Label {
                        text: i18nd(K.domain, "%1 (owner: %2)", String(modelData.path || ""), String(modelData.ownerName || modelData.ownerUid || ""))
                        textFormat: Text.PlainText
                        elide: Text.ElideMiddle
                        Layout.fillWidth: true
                    }
                    QQC2.Button {
                        objectName: "untrustSidecar"
                        text: i18ndc(K.domain, "@action:button", "Stop Trusting")
                        onClicked: {
                            page.instance.untrustSidecar(modelData.path);
                            page.reload();
                        }
                    }
                }
            }
        }

        // ======== 5. Hidden warnings ========
        Item {
            objectName: "sectionHidden"
            visible: page.hasInstance
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18nd(K.domain, "Hidden warnings")
        }
        Controls.FormColumn {
            objectName: "hiddenWarnings"
            visible: page.hasInstance
            spacing: Kirigami.Units.smallSpacing
            Layout.preferredWidth: page.wrapWidth
            QQC2.Label {
                objectName: "noHiddenWarnings"
                visible: d.acks.length === 0
                text: i18nd(K.domain, "No warnings are hidden.")
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            Repeater {
                model: d.acks
                delegate: RowLayout {
                    required property var modelData
                    objectName: "acknowledgement"
                    Layout.fillWidth: true
                    QQC2.Label {
                        text: i18nd(K.domain, "%1: %2 (%3)", String(modelData.name || modelData.key), String(modelData.text || modelData.code),
                                    page.dateText(Number(modelData.ackMs || 0)))
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    QQC2.Button {
                        objectName: "resetAck"
                        text: i18ndc(K.domain, "@action:button", "Show Again")
                        Layout.alignment: Qt.AlignTop
                        onClicked: {
                            page.instance.resetAcknowledgements(String(modelData.key));
                            page.reload();
                        }
                    }
                }
            }
            QQC2.Button {
                objectName: "resetAcknowledgements"
                visible: d.acks.length > 0
                text: i18ndc(K.domain, "@action:button", "Show All Again")
                onClicked: {
                    page.instance.resetAcknowledgements("");
                    page.reload();
                }
            }
        }
    }
}
