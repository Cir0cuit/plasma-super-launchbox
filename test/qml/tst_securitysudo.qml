// SPDX-License-Identifier: GPL-2.0-or-later
//
// The Security page's administrator and passwordless sudo parts and SudoSetupDialog: the states
// S1–S7 (each named at its tests below) and further states (checking, sudo missing, helper not
// installed, blocked, rules of ours without status files, rules made outside Super Launchbox that
// can or cannot be removed, the older rule for the helper, the stop rule); that "Only for Super
// Launchbox" can be set up while a whole-account rule is on; the set-up and removal flows
// (dialog, SudoersSetup call, finished, the setting and the default method, a new check); the
// account-wide warnings with "I understand"; removing a rule made outside (the file named, the
// backup named, "First set up 'Only for Super Launchbox'" chained before the removal); the stop
// rule allowed and removed on the page; the choice "Only programs I approve" / "Any program"; the
// one list of "Approved programs" (a row per program with what applies to it, one Remove for both
// records, Remove All…); the "Offer \"sudo without a password\"" check box with its form label; the look for rules made
// outside (once per probe result, never by itself after a refusal); and that no visible text on the
// page or in its dialog holds a command line, "visudo" or "polkit" (with a self-test of the
// pattern), no copy button, no sideways scroll, the sections in order.

import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

import "fakes"
import "../../package/contents/ui/config" as Config
import "../../package/contents/ui/cfgjson.js" as J
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "SecuritySudo"
    when: windowShown
    visible: true
    width: 1000
    height: 1400

    QtObject {
        id: fakeOptions
        readonly property var schema: []
        readonly property var builtinDefaults: ({ elevationMethod: "pkexec" })
        readonly property var terminalTemplates: []
        readonly property var builtinExtensions: ({})
        function findingText(code, args) {
            return code === "S21" ? "Running programs as administrator is not set up: a part of Super Launchbox that is installed for the whole system is missing. Install Super Launchbox again to get it." : "";
        }
        function noteText(code) {
            return "";
        }
    }

    QtObject {
        id: fakeConfig
        property string runDefaults: "{\"nice\":4}"
        property string instanceToken: "abc12345"
        property bool allowPasswordlessSudo: false
        signal valueChanged(string key, var value)
    }

    Component {
        id: instanceComponent
        FakeInstance {
            property var approvalsData: []
            function rootApprovals() {
                return approvalsData;
            }
        }
    }

    // SudoersSetup stand-in: every member the page uses, calls recorded in `calls`.
    Component {
        id: sudoersComponent
        QtObject {
            property bool toolInstalled: true
            property bool busy: false
            property string busyRequest: ""
            property var helperRule: ({ setUp: false, file: "", rule: "", installedMs: 0 })
            property var accountRule: ({ setUp: false, file: "", rule: "", installedMs: 0 })
            property bool likelySudoUser: false
            property string helperMode: "approved"
            property var approvals: []
            property var stopRule: ({ installed: false, known: true, file: "", installedMs: 0 })
            property bool stopRuleApplies: true
            property var outsideRules: []
            property string outsideState: ""
            readonly property string backupDir: "/var/lib/superlaunchbox/removed-sudoers"
            readonly property var calls: []
            signal changed()
            signal finished(string kind, string action, bool ok, string code, string text)
            function refresh() {
                calls.push(["refresh"]);
            }
            function ruleFile(kind) {
                return "/etc/sudoers.d/90-superlaunchbox-" + kind + "-1000";
            }
            function ruleLine(kind) {
                return kind === "helper" ? "#1000 ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd" : "#1000 ALL=(ALL:ALL) NOPASSWD: ALL";
            }
            function ruleText(kind) {
                return "# superlaunchbox-sudoers-marker: " + kind + " 1000\n" + ruleLine(kind) + "\n";
            }
            function setUp(kind) {
                calls.push(["setUp", kind]);
                busy = true;
                busyRequest = "install-" + kind;
                return true;
            }
            function remove(kind) {
                calls.push(["remove", kind]);
                busy = true;
                busyRequest = "remove-" + kind;
                return true;
            }
            function setMode(mode) {
                calls.push(["setMode", mode]);
                busy = true;
                busyRequest = "mode-" + mode;
                return true;
            }
            function removeApproval(id) {
                calls.push(["removeApproval", id]);
                busy = true;
                busyRequest = "unapprove";
                return true;
            }
            function approvalsFor(key) {
                return approvals.filter(a => a.key === key);
            }
            function findOutsideRules(asked) {
                calls.push(["findOutsideRules", asked]);
                return !(outsideState === "refused" && !asked);
            }
            function removeOutsideRule(covers, name) {
                calls.push(["removeOutsideRule", covers, name]);
                busy = true;
                busyRequest = "remove-outside-" + (covers === "all" ? "account" : covers) + "-rule";
                return true;
            }
            function setStopRule(on) {
                calls.push(["setStopRule", on]);
                busy = true;
                busyRequest = on ? "install-stop-rule" : "remove-stop-rule";
                return true;
            }
            function callsOf(name) {
                return calls.filter(c => c[0] === name);
            }
        }
    }

    // ModuleInfo stand-in: whether the helper is installed must never come from this machine
    Component {
        id: moduleInfoComponent
        QtObject {
            property bool helperInstalled: true
            property bool policyInstalled: true
            property string helperPath: "/usr/local/libexec/superlaunchbox/slb-root-helper"
        }
    }

    Component {
        id: securityComponent
        Config.ConfigSecurity {
            lookupInstance: false
            options: fakeOptions
            configuration: fakeConfig
        }
    }

    // one recognisable whole-account rule made outside Super Launchbox
    readonly property var alexRule: ({ file: "/etc/sudoers.d/alex-nopasswd", name: "alex-nopasswd", covers: "all", removable: true, reason: "",
                                       ours: false, otherAccess: "yes" })
    readonly property var accountOnSudo: ({ state: "available", helperRule: "yes", accountRule: "yes" })

    function init() {
        if (K.kindLabel("elf") !== "") {
            failOnWarning(/.?/);
        }
        fakeConfig.runDefaults = "{\"nice\":4}";
        fakeConfig.allowPasswordlessSudo = false;
    }

    /// page + its fakes. `sudo`: tools.sudoNoPasswd; `helper`/`account`: status files of ours;
    /// `outside`: outsideRules; `stop`: stopRule; `stopApplies`; `tool`; `helperInstalled`; `allowed`.
    function makePage(opts) {
        const o = opts || {};
        const inst = createTemporaryObject(instanceComponent, testCase);
        inst.tools.sudoNoPasswd = Object.assign({ state: "needs-password", sudoersLine: "", sudoRs: false, helperRule: "no", accountRule: "no" }, o.sudo || {});
        inst.tools.elevators = o.elevators || [{ id: "pkexec", available: true }, { id: "sudo", available: true }, { id: "run0", available: false, reason: "S20" },
                                               { id: "sudo-nopasswd", available: true }];
        inst.approvalsData = o.rootApprovals || [];
        inst.store.folders = o.folders || [];
        const sudoers = createTemporaryObject(sudoersComponent, testCase);
        sudoers.likelySudoUser = o.likely === true;
        sudoers.toolInstalled = o.tool !== false;
        sudoers.helperMode = o.mode === "any" ? "any" : "approved";
        sudoers.approvals = o.approvals || [];
        sudoers.outsideRules = o.outside || [];
        sudoers.outsideState = o.outsideState || (o.outside ? "done" : "");
        sudoers.stopRule = Object.assign({ installed: false, known: true, file: "", installedMs: 0 }, o.stop || {});
        sudoers.stopRuleApplies = o.stopApplies !== false;
        if (o.helper) {
            sudoers.helperRule = { setUp: true, file: sudoers.ruleFile("helper"), rule: sudoers.ruleLine("helper"), installedMs: 1700000000000 };
        }
        if (o.account) {
            sudoers.accountRule = { setUp: true, file: sudoers.ruleFile("account"), rule: sudoers.ruleLine("account"), installedMs: 1700000000000 };
        }
        const moduleInfo = createTemporaryObject(moduleInfoComponent, testCase, { helperInstalled: o.helperInstalled !== false });
        const page = createTemporaryObject(securityComponent, testCase, {
            width: o.width || 900, height: 1300, instance: inst, sudoers: sudoers, moduleInfo: moduleInfo, cfg_allowPasswordlessSudo: o.allowed === true
        });
        verify(page !== null);
        return { page: page, inst: inst, sudoers: sudoers, moduleInfo: moduleInfo };
    }

    function child(page, name) {
        const c = findChild(page, name);
        verify(c !== null, name);
        return c;
    }

    /// The looks for rules made outside so far. The page starts one after the change that wants
    /// it has been handled (Qt.callLater), so the events are processed first.
    function looks(t) {
        wait(0);
        return t.sudoers.callsOf("findOutsideRules");
    }

    function probes(t) {
        return t.inst.calls.filter(c => c.method === "tools.probeSudoNoPasswd").length;
    }

    function openedDialog(t) {
        const dialog = findChild(t.page, "sudoSetupDialog");
        verify(dialog !== null);
        tryVerify(() => dialog.opened);
        return dialog;
    }

    function closeDialog(dialog) {
        dialog.close();
        tryVerify(() => !dialog.visible);
    }

    function inDialog(dialog, name) {
        const c = findChild(dialog.contentItem, name) || findChild(dialog, name);
        verify(c !== null, name);
        return c;
    }

    function tick(box, on) {
        box.checked = on;
        box.toggled();
    }

    function finish(t, kind, action, ok, code, text) {
        t.sudoers.busy = false;
        t.sudoers.busyRequest = "";
        t.sudoers.finished(kind, action, ok, code, text);
    }

    function setProbe(t, sudo) {
        t.inst.tools.sudoNoPasswd = Object.assign({ state: "needs-password", sudoersLine: "", sudoRs: false, helperRule: "no", accountRule: "no" }, sudo);
    }

    function noSidewaysScroll(page) {
        tryVerify(() => page.flickable.contentWidth <= page.width, 3000, "content " + page.flickable.contentWidth + " in a " + page.width + " page");
    }

    /// Every visible text below `item` (labels, messages, buttons, check boxes, form labels).
    function visibleTexts(item, out) {
        const list = out || [];
        if (!item || item.visible === false) {
            return list;
        }
        if (typeof item.text === "string" && item.text !== "") {
            list.push(item.text);
        }
        if (typeof item.title === "string" && item.title !== "") {
            list.push(item.title);
        }
        for (const c of (item.children || [])) {
            visibleTexts(c, list);
        }
        return list;
    }

    function allObjectNames(item, out) {
        const list = out || [];
        if (!item) {
            return list;
        }
        if (item.objectName) {
            list.push(String(item.objectName));
        }
        for (const c of (item.children || [])) {
            allObjectNames(c, list);
        }
        return list;
    }

    // no command line, no "visudo" or "polkit"; prose such as "sudo asks for your password" passes
    readonly property var commandLine: /visudo|polkit|install\.sh|\bsudo -[A-Za-z]|\bsudo (?:visudo|tee|cp|mv|rm|nano|vi|vim|sh|bash|dnf|apt)\b|\bpkexec\s+[\/.]|\bdnf\b|\bapt\b|pacman|\.\//m

    function checkTexts(texts, where) {
        for (const s of texts) {
            verify(!commandLine.test(s), where + ": " + s);
            verify(s.indexOf("in secret") === -1, where + ": " + s);
        }
    }

    function checkPage(t, where) {
        const texts = visibleTexts(t.page);
        verify(texts.length > 20, where + ": only " + texts.length + " texts found"); // the walk reached the page
        verify(texts.indexOf("Passwordless sudo") !== -1 || texts.indexOf("sudo is not installed on this computer, so passwordless sudo is not available.") !== -1, where);
        checkTexts(texts, where);
        for (const n of allObjectNames(t.page)) {
            verify(!n.startsWith("copy"), where + ": " + n);
        }
        compare(t.inst.calls.filter(c => c.method === "copyText").length, 0, where);
    }

    // ---- S1: a fresh computer ----

    function test_s1_fresh() {
        const t = makePage({ folders: [{ id: "f1", path: "/home/u/Scripts" }, { id: "f2", path: "/home/u/Tools" }] });
        compare(child(t.page, "helperState").text, "Ready.");
        compare(child(t.page, "helperState").type, "positive");
        compare(child(t.page, "defaultMethod").text, "pkexec (system dialog)");
        compare(child(t.page, "otherMethods").text, "Also available: sudo (asks in a terminal)");
        compare(child(t.page, "missingMethods").text, "Not available on this computer: run0");
        compare(child(t.page, "stopRuleState").text, "Stopping them afterwards asks for the administrator password.");
        verify(child(t.page, "allowStopRule").visible);
        verify(child(t.page, "allowStopRule").enabled);
        verify(!child(t.page, "removeStopRule").visible);
        // passwordless sudo: Check Again at the intro, no "not checked" line
        verify(child(t.page, "checkAgain").visible);
        verify(!child(t.page, "sudoCheck").visible);
        verify(!child(t.page, "sudoMissingText").visible);
        compare(child(t.page, "helperRuleRating").text, "Recommended");
        compare(child(t.page, "helperRuleRating").color, Kirigami.Theme.positiveTextColor);
        verify(child(t.page, "helperRuleHelp").visible);
        compare(child(t.page, "helperRuleState").text, "Not set up. Programs that run as administrator ask for a password.");
        compare(child(t.page, "helperRuleState").type, "info");
        verify(child(t.page, "setUpHelper").visible);
        verify(child(t.page, "setUpHelper").enabled);
        compare(child(t.page, "setUpHelper").text, "Set Up…");
        verify(!child(t.page, "removeHelper").visible);
        verify(!child(t.page, "sudoModeChoice").visible);
        verify(!child(t.page, "modeListHint").visible);
        compare(child(t.page, "accountRuleRating").text, "Not recommended");
        compare(child(t.page, "accountRuleRating").color, Kirigami.Theme.negativeTextColor);
        verify(child(t.page, "accountRuleHelp").visible);
        compare(child(t.page, "accountRuleState").text, "Off. sudo asks for your password.");
        compare(child(t.page, "accountRuleState").type, "positive");
        verify(child(t.page, "setUpAccount").visible);
        verify(!child(t.page, "removeAccount").visible);
        verify(!child(t.page, "outsideAccountRules").visible);
        // the setting as a check box with its form label and help line, unticked
        verify(!child(t.page, "offerSudoMethod").checked);
        compare(child(t.page, "sudoMethodRow").Kirigami.FormData.label, "In Super Launchbox:");
        compare(child(t.page, "offerSudoMethod").text, "Offer \"sudo without a password\" for programs that run as administrator");
        compare(child(t.page, "sudoMethodHelp").text, "Adds it to the choices for \"Run as administrator with\". Setting up a rule above turns this on.");
        verify(!child(t.page, "sudoMethodOffHint").visible);
        verify(!child(t.page, "sudoMethodStale").visible);
        verify(!child(t.page, "toolMissing").visible);
        // approved programs, checks, hidden warnings
        verify(child(t.page, "noApprovals").visible);
        compare(child(t.page, "noApprovals").text, "No program is approved yet.");
        verify(child(t.page, "protectedCopyHelp").visible);
        verify(child(t.page, "folderChecks").visible);
        verify(child(t.page, "noHiddenWarnings").visible);
        verify(!child(t.page, "resetAcknowledgements").visible);
        // nothing asks for the file of a rule made outside: no listing says there is one
        compare(looks(t).length, 0);
        noSidewaysScroll(t.page);
        checkPage(t, "S1");
    }

    // ---- S2: a whole-account rule made outside Super Launchbox that can be recognised ----

    function test_s2_outsideAccountRecognised() {
        const t = makePage({ sudo: accountOnSudo, outside: [alexRule], allowed: true });
        // "Only for Super Launchbox" can be set up, and the page says what it adds now
        compare(child(t.page, "helperRuleRating").text, "Recommended");
        verify(!child(t.page, "helperRuleHelp").visible);
        compare(child(t.page, "helperRuleState").text, "Not set up. Right now the rule for your whole account lets everything through, so programs start without a password anyway. Set this up too if you want them to keep starting without a password after that rule is removed.");
        compare(child(t.page, "helperRuleState").type, "info");
        const setUp = child(t.page, "setUpHelper");
        verify(setUp.visible);
        verify(setUp.enabled);
        verify(!setUp.flat);
        compare(setUp.text, "Set Up…");
        verify(!child(t.page, "sudoModeChoice").visible);
        // the account rule: on, made outside, in this file, removable here
        compare(child(t.page, "accountRuleState").text, "On, set up outside Super Launchbox.");
        compare(child(t.page, "accountRuleState").type, "warning");
        const row = child(t.page, "outsideRule-0");
        compare(findChild(row, "outsideRuleText").text, "It is in the file /etc/sudoers.d/alex-nopasswd. Super Launchbox can remove it for you.");
        verify(findChild(row, "outsideKeepHint").visible);
        verify(findChild(row, "removeOutsideAccount").visible);
        verify(!child(t.page, "setUpAccount").visible);
        verify(!child(t.page, "removeAccount").visible);
        verify(child(t.page, "offerSudoMethod").checked);
        verify(!child(t.page, "sudoMethodStale").visible);
        checkPage(t, "S2");
        // its set-up dialog says that the account rule lets everything through for now
        setUp.clicked();
        let dialog = openedDialog(t);
        compare(dialog.kind, "helper");
        verify(inDialog(dialog, "accountOnNote").visible);
        verify(!inDialog(dialog, "alreadyOnNote").visible);
        checkTexts(visibleTexts(dialog.contentItem), "S2 helper dialog");
        closeDialog(dialog);
    }

    function test_s2_removeOutsideAccountRule() {
        fakeConfig.allowPasswordlessSudo = true;
        const t = makePage({ sudo: accountOnSudo, outside: [alexRule], allowed: true });
        findChild(child(t.page, "outsideRule-0"), "removeOutsideAccount").clicked();
        const dialog = openedDialog(t);
        compare(dialog.kind, "outside");
        compare(dialog.title, "Remove passwordless sudo for your whole account?");
        compare(inDialog(dialog, "outsideWhat").text, "It was set up outside Super Launchbox, in the file /etc/sudoers.d/alex-nopasswd.");
        compare(inDialog(dialog, "outsideAfter").text, "sudo then asks for your password again, unless another rule still allows it.");
        compare(inDialog(dialog, "outsideBackup").text, "Super Launchbox keeps a copy of the file in /var/lib/superlaunchbox/removed-sudoers, which only the administrator can read.");
        const first = inDialog(dialog, "helperFirst");
        verify(first.visible);
        verify(first.checked);
        verify(inDialog(dialog, "passwordOnce").text.indexOf("twice now") !== -1);
        verify(!inDialog(dialog, "stopOffering").visible, "set up first: nothing to stop offering");
        verify(!inDialog(dialog, "useByDefault").visible);
        verify(!inDialog(dialog, "understandRisk").visible);
        verify(dialog.confirmAction.enabled, "it only takes rights away");
        compare(dialog.confirmAction.text, "Remove");
        checkTexts(visibleTexts(dialog.contentItem), "outside dialog");
        // without the set-up first: one password, and the setting can go with the rule
        tick(first, false);
        verify(inDialog(dialog, "passwordOnce").text.indexOf("once now, to remove the file") !== -1);
        const stop = inDialog(dialog, "stopOffering");
        verify(stop.visible);
        verify(stop.checked);
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("removeOutsideRule"), [["removeOutsideRule", "all", "alex-nopasswd"]]);
        compare(t.sudoers.callsOf("setUp").length, 0);
        tryVerify(() => !dialog.visible);
        verify(child(t.page, "sudoBusyAccount").visible);
        verify(!child(t.page, "sudoBusy").visible);
        finish(t, "outside", "remove", true, "", "Removed. A copy of the file is kept in /var/lib/superlaunchbox/removed-sudoers, which only the administrator can read.");
        const result = child(t.page, "sudoResultAccount");
        verify(result.visible);
        compare(result.type, "positive");
        verify(result.text.indexOf("Removed. A copy of the file is kept") === 0);
        verify(result.text.indexOf("no longer offers") !== -1);
        verify(!child(t.page, "sudoResult").visible);
        compare(t.page.cfg_allowPasswordlessSudo, false);
        compare(fakeConfig.allowPasswordlessSudo, false);
    }

    function test_s2_chainSetUpThenRemove() {
        fakeConfig.allowPasswordlessSudo = true;
        let t = makePage({ sudo: accountOnSudo, outside: [alexRule], allowed: true });
        findChild(child(t.page, "outsideRule-0"), "removeOutsideAccount").clicked();
        let dialog = openedDialog(t);
        dialog.confirmAction.trigger();
        // "Only for Super Launchbox" first, reported in the account block
        compare(t.sudoers.callsOf("setUp"), [["setUp", "helper"]]);
        compare(t.sudoers.callsOf("removeOutsideRule").length, 0);
        verify(child(t.page, "sudoBusyAccount").visible);
        verify(!child(t.page, "sudoBusy").visible);
        finish(t, "helper", "install", true, "", "Done. Programs you approve start without a password.");
        compare(t.sudoers.callsOf("removeOutsideRule"), [["removeOutsideRule", "all", "alex-nopasswd"]]);
        verify(!child(t.page, "sudoResult").visible);
        finish(t, "outside", "remove", true, "", "Removed. A copy of the file is kept in /var/lib/superlaunchbox/removed-sudoers, which only the administrator can read.");
        const result = child(t.page, "sudoResultAccount");
        verify(result.visible);
        compare(result.type, "positive");
        compare(result.text, "Done. Programs you approve start without a password. Removed. A copy of the file is kept in /var/lib/superlaunchbox/removed-sudoers, which only the administrator can read.");
        // the setting stays on (set up first), the default method is not touched
        compare(t.page.cfg_allowPasswordlessSudo, true);
        compare(J.parse(fakeConfig.runDefaults, {}), { nice: 4 });
        // the set-up cancelled: nothing removed, and the page says so
        t = makePage({ sudo: accountOnSudo, outside: [alexRule], allowed: true });
        findChild(child(t.page, "outsideRule-0"), "removeOutsideAccount").clicked();
        dialog = openedDialog(t);
        dialog.confirmAction.trigger();
        finish(t, "helper", "install", false, "cancelled", "The password dialog was closed. Nothing was changed.");
        compare(t.sudoers.callsOf("removeOutsideRule").length, 0);
        const left = child(t.page, "sudoResultAccount");
        verify(left.visible);
        compare(left.text, "The password dialog was closed. Nothing was changed. The rule for your whole account was left as it is.");
        compare(left.type, "info");
    }

    // ---- S3: a whole-account rule made outside that cannot be recognised ----

    function test_s3_outsideAccountNotRecognised_data() {
        return [
            { tag: "main-file", entry: { file: "/etc/sudoers", name: "", covers: "all", removable: false, reason: "main-file", ours: false, otherAccess: "unknown" },
              text: "It is in /etc/sudoers, sudo's main settings file, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there." },
            { tag: "shape", entry: { file: "/etc/sudoers.d/admins", name: "admins", covers: "all", removable: false, reason: "shape", ours: false, otherAccess: "yes" },
              text: "It is in /etc/sudoers.d/admins, together with other settings, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there." },
            { tag: "group", entry: { file: "/etc/sudoers.d/wheel", name: "wheel", covers: "all", removable: false, reason: "group", ours: false, otherAccess: "yes" },
              text: "It is in /etc/sudoers.d/wheel and applies to a group of users or to all users, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there." },
            { tag: "file", entry: { file: "/etc/sudoers.d/odd", name: "odd", covers: "all", removable: false, reason: "file", ours: false, otherAccess: "yes" },
              text: "It is in /etc/sudoers.d/odd, which Super Launchbox cannot safely recognise, so it leaves it alone. Whoever set up sudo on this computer can remove it there." },
            { tag: "no file name", entry: { file: "", name: "", covers: "all", removable: false, reason: "file", ours: false, otherAccess: "yes" },
              text: "Super Launchbox could not tell which file holds it, so it leaves it alone." },
            { tag: "nothing found", entry: null,
              text: "Super Launchbox could not tell which file holds it, so it leaves it alone." }
        ];
    }

    function test_s3_outsideAccountNotRecognised(data) {
        const t = makePage({ sudo: accountOnSudo, outside: data.entry ? [data.entry] : [], allowed: true });
        compare(child(t.page, "accountRuleState").text, "On, set up outside Super Launchbox.");
        const row = child(t.page, "outsideRule-0");
        compare(findChild(row, "outsideRuleText").text, data.text);
        verify(!findChild(row, "removeOutsideAccount").visible);
        verify(!findChild(row, "outsideKeepHint").visible);
        verify(!child(t.page, "setUpAccount").visible);
        // "Only for Super Launchbox" as in S2
        verify(child(t.page, "setUpHelper").visible);
        verify(child(t.page, "setUpHelper").enabled);
        checkPage(t, data.tag);
    }

    function test_lookingForTheFile() {
        const t = makePage({ sudo: accountOnSudo, outsideState: "looking" });
        compare(findChild(child(t.page, "outsideRule-0"), "outsideRuleText").text, "Looking for the file that holds it…");
    }

    // ---- S4 / S5: the rule for Super Launchbox set up here ----

    readonly property var twoApprovals: [
        { id: "0123456789abcdef", key: "/home/u/backup.sh", name: "Backup", file: "/usr/local/libexec/superlaunchbox/adopted/u/backup.sh-x",
          commandLine: "/usr/local/libexec/superlaunchbox/adopted/u/backup.sh-x", approvedMs: 1700000000000, protectedCopy: true },
        { id: "fedcba9876543210", key: "/usr/bin/fwupdmgr", name: "Firmware", file: "/usr/bin/fwupdmgr", commandLine: "/usr/bin/fwupdmgr refresh", approvedMs: 1700000100000 }
    ]

    function test_s4_helperApproved() {
        const t = makePage({ helper: true, allowed: true, approvals: twoApprovals, stop: { installed: true },
                             rootApprovals: [{ key: "/home/u/backup.sh", name: "Backup", path: "/home/u/backup.sh", approvedMs: 1, state: "approved", present: true },
                                             { key: "/opt/other", name: "Other", path: "/opt/other", approvedMs: 1, state: "approved", present: true }],
                             sudo: { state: "available", helperRule: "yes", accountRule: "no" } });
        compare(child(t.page, "stopRuleState").text, "Stopping them afterwards does not ask for a password.");
        compare(child(t.page, "stopRuleState").type, "positive");
        verify(child(t.page, "removeStopRule").visible);
        compare(child(t.page, "removeStopRule").text, "Ask for Password Again…");
        verify(!child(t.page, "allowStopRule").visible);
        compare(child(t.page, "helperRuleState").text, "On, set up by Super Launchbox. Only programs you approved start without a password.");
        compare(child(t.page, "helperRuleState").type, "positive");
        verify(child(t.page, "removeHelper").visible);
        verify(!child(t.page, "setUpHelper").visible);
        verify(child(t.page, "modeApproved").checked);
        verify(child(t.page, "modeApprovedHelp").text.indexOf("but nothing else") !== -1);
        // the risk of "Any program" as a plain line while it is not chosen
        verify(!child(t.page, "modeAnyWarning").visible);
        verify(child(t.page, "modeAnyHelp").visible);
        // the choice points to the one list of approved programs
        compare(child(t.page, "modeListHint").text, "The programs you approve are listed under \"Approved programs\" below.");
        verify(child(t.page, "modeListHint").visible);
        compare(child(t.page, "accountRuleState").text, "Off. sudo asks for your password.");
        verify(child(t.page, "setUpAccount").visible);
        // one list: Backup once, with both lines; Other runs as administrator only; Firmware only
        // starts without a password (its own command, no item of this widget)
        const backup = child(t.page, "approval-/home/u/backup.sh");
        compare(findChild(backup, "approvalPath").text, "/home/u/backup.sh");
        verify(findChild(backup, "approvalAdmin").visible);
        verify(findChild(backup, "approvalAdmin").text.startsWith("Runs as administrator, approved "));
        const backupNoPassword = findChild(backup, "approvalNoPassword");
        verify(backupNoPassword !== null);
        verify(backupNoPassword.text.startsWith("Starts without a password, approved "));
        const other = child(t.page, "approval-/opt/other");
        verify(findChild(other, "approvalAdmin").visible);
        compare(findChild(other, "approvalNoPassword"), null);
        const firmware = child(t.page, "approval-/usr/bin/fwupdmgr");
        compare(findChild(firmware, "approvalPath").text, "/usr/bin/fwupdmgr refresh");
        verify(!findChild(firmware, "approvalAdmin").visible);
        verify(findChild(firmware, "approvalNoPassword") !== null);
        compare(t.page.approvedRows.length, 3);
        verify(child(t.page, "removeAllApprovals").visible);
        verify(child(t.page, "approvalsHelp").visible);
        compare(child(t.page, "approvalsHelp").text, "Remove takes a program off this list at once. The next time it runs as administrator, you approve it again, and it asks for your password if it started without one.");
        noSidewaysScroll(t.page);
        checkPage(t, "S4");
    }

    function test_s5_modeAny() {
        const t = makePage({ helper: true, allowed: true, mode: "any", sudo: { state: "available", helperRule: "yes", accountRule: "no" } });
        compare(child(t.page, "helperRuleRating").text, "Recommended");
        compare(child(t.page, "helperRuleRating").color, Kirigami.Theme.positiveTextColor);
        compare(child(t.page, "helperRuleState").text, "On, set up by Super Launchbox. Every program set to \"sudo without a password\" starts without asking for your password. The first time, and after it changes, you only confirm that it may run as administrator.");
        compare(child(t.page, "helperRuleState").type, "info");
        verify(child(t.page, "modeAny").checked);
        const warning = child(t.page, "modeAnyWarning");
        verify(warning.visible);
        compare(warning.type, "warning");
        // the password is what goes away; the approval as administrator is still asked for
        compare(warning.text, "Programs start without asking for your password. The first time, and after a change, you only confirm that the program may run as administrator. Other programs on your account could use this too, so choose it if you trust the software you run. Every start is written to the system log.");
        compare(child(t.page, "modeAnyHelp").text, warning.text);
        verify(!child(t.page, "modeAnyHelp").visible);
        // mode any and nothing approved: nothing listed, no pointer to the list
        verify(child(t.page, "noApprovals").visible);
        verify(!child(t.page, "modeListHint").visible);
        checkPage(t, "S5");
    }

    // ---- S6: the setup tool is missing ----

    function test_s6_toolMissing() {
        const t = makePage({ tool: false, helper: true, sudo: { state: "available", helperRule: "yes" } });
        const top = child(t.page, "toolMissing");
        verify(top.visible);
        compare(top.text, "The setup tool of Super Launchbox is not installed, so settings that need the administrator password cannot be changed here. Install Super Launchbox again to get it.");
        for (const name of ["allowStopRule", "removeHelper", "setUpAccount", "modeApproved", "modeAny"]) {
            verify(child(t.page, name).visible, name);
            verify(!child(t.page, name).enabled, name);
        }
        const t2 = makePage({ tool: false });
        verify(!child(t2.page, "setUpHelper").enabled);
        const t3 = makePage({ tool: false, sudo: accountOnSudo, outside: [alexRule] });
        verify(!findChild(child(t3.page, "outsideRule-0"), "removeOutsideAccount").enabled);
        checkPage(t, "S6");
        // the tool is missing: no look for rules made outside either
        compare(looks(t3).length, 0);
    }

    // ---- S7: not checked yet ----

    function test_s7_unknown() {
        const t = makePage({ sudo: { state: "unknown", helperRule: "", accountRule: "" } });
        const check = child(t.page, "sudoCheck");
        verify(check.visible);
        compare(check.text, "Not checked yet whether sudo lets you start programs without a password.");
        compare(check.actionText, "Check Now");
        verify(!child(t.page, "checkAgain").visible);
        verify(!child(t.page, "helperRuleState").visible);
        verify(!child(t.page, "accountRuleState").visible);
        verify(child(t.page, "setUpHelper").visible);
        verify(child(t.page, "setUpAccount").visible);
        verify(!child(t.page, "sudoModeChoice").visible);
        checkPage(t, "S7");
    }

    function test_checking() {
        // right after a change the probe still holds the old listing while it checks again: the
        // page says "Checking…", never "set up outside Super Launchbox"
        const t = makePage({ sudo: { state: "checking", helperRule: "yes", accountRule: "yes" } });
        compare(child(t.page, "helperRuleState").text, "Checking…");
        compare(child(t.page, "accountRuleState").text, "Checking…");
        verify(!child(t.page, "sudoCheck").visible);
        verify(!child(t.page, "checkAgain").enabled);
        verify(child(t.page, "setUpHelper").visible);
        verify(!child(t.page, "setUpHelper").enabled);
        verify(!child(t.page, "setUpAccount").enabled);
        setProbe(t, {});
        compare(child(t.page, "helperRuleState").text, "Not set up. Programs that run as administrator ask for a password.");
        verify(child(t.page, "setUpHelper").enabled);
    }

    function test_sudoMissing() {
        const t = makePage({ sudo: { state: "missing", helperRule: "", accountRule: "" } });
        const missing = child(t.page, "sudoMissingText");
        verify(missing.visible);
        compare(missing.text, "sudo is not installed on this computer, so passwordless sudo is not available.");
        for (const name of ["sudoIntro", "helperBlock", "accountBlock", "sudoMethodRow", "sudoCheck", "setUpHelper", "setUpAccount"]) {
            verify(!child(t.page, name).visible, name);
        }
        checkPage(t, "sudo missing");
    }

    function test_helperNotInstalled() {
        // the Set Up button needs the installed helper (ModuleInfo, never this machine's state)
        const t = makePage({ helperInstalled: false });
        compare(child(t.page, "helperRuleState").text, fakeOptions.findingText("S21", []));
        compare(child(t.page, "helperRuleState").type, "warning");
        verify(child(t.page, "setUpHelper").visible);
        verify(!child(t.page, "setUpHelper").enabled);
        verify(child(t.page, "setUpAccount").enabled); // the account rule does not name it
    }

    function test_blocked() {
        let t = makePage({ helper: true, sudo: { state: "needs-password", helperRule: "no" } });
        compare(child(t.page, "helperRuleState").type, "warning");
        const text = child(t.page, "helperRuleState").text;
        verify(text.indexOf("sudo still asks for a password") !== -1);
        verify(text.indexOf("Remove it and set it up again") !== -1);
        verify(text.indexOf("whoever set up sudo on this computer has to change that setting") !== -1);
        verify(child(t.page, "removeHelper").visible);
        t = makePage({ account: true, sudo: { state: "needs-password", helperRule: "no", accountRule: "no" } });
        compare(child(t.page, "accountRuleState").type, "warning");
        verify(child(t.page, "accountRuleState").text.indexOf("sudo still asks for a password") !== -1);
        verify(child(t.page, "removeAccount").visible);
    }

    function test_accountOursHelperOurs() {
        // both rules of ours: the account rule lets everything through, the helper rule takes over after it
        const t = makePage({ helper: true, account: true, allowed: true, sudo: accountOnSudo });
        compare(child(t.page, "helperRuleState").text, "On, set up by Super Launchbox. While the rule for your whole account is on, it lets everything through anyway; this rule takes over once that one is removed.");
        compare(child(t.page, "helperRuleState").type, "info");
        compare(child(t.page, "helperRuleRating").text, "Recommended");
        verify(!child(t.page, "helperRuleHelp").visible);
        compare(child(t.page, "modeApprovedHelp").text, "Each program asks for your password once, the first time it starts this way, and again only when it changes.");
        compare(child(t.page, "accountRuleState").text, "On, set up by Super Launchbox. sudo does not ask for your password for any command.");
        compare(child(t.page, "accountRuleState").type, "warning");
        verify(child(t.page, "removeHelper").visible);
        verify(child(t.page, "removeAccount").visible);
        verify(!child(t.page, "setUpHelper").visible);
        verify(!child(t.page, "setUpAccount").visible);
        verify(!child(t.page, "outsideAccountRules").visible);
        // removing the helper rule keeps the setting: the account rule still lets programs through
        child(t.page, "removeHelper").clicked();
        const dialog = openedDialog(t);
        verify(!inDialog(dialog, "stopOffering").visible);
        compare(dialog.title, "Remove Super Launchbox's passwordless sudo?");
        verify(inDialog(dialog, "removeApprovals").visible);
        closeDialog(dialog);
        checkPage(t, "account ours + helper ours");
    }

    function test_oursWithoutStatusFile() {
        // rule files of ours whose status files are gone: shown as ours, removed with remove(kind)
        const t = makePage({ allowed: true, sudo: accountOnSudo, outside: [
            { file: "/etc/sudoers.d/90-superlaunchbox-account-1000", name: "90-superlaunchbox-account-1000", covers: "all", removable: false, reason: "", ours: true, otherAccess: "unknown" },
            { file: "/etc/sudoers.d/90-superlaunchbox-helper-1000", name: "90-superlaunchbox-helper-1000", covers: "helper", removable: false, reason: "", ours: true, otherAccess: "unknown" }] });
        verify(child(t.page, "accountRuleState").text.startsWith("On, set up by Super Launchbox."));
        verify(child(t.page, "helperRuleState").text.startsWith("On, set up by Super Launchbox."));
        verify(!child(t.page, "outsideAccountRules").visible);
        verify(child(t.page, "removeAccount").visible);
        verify(child(t.page, "removeHelper").visible);
        verify(!child(t.page, "setUpHelper").visible);
        child(t.page, "removeAccount").clicked();
        let dialog = openedDialog(t);
        compare(dialog.kind, "account");
        compare(dialog.title, "Remove passwordless sudo for your whole account?");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("remove"), [["remove", "account"]]);
        compare(t.sudoers.callsOf("removeOutsideRule").length, 0);
        finish(t, "account", "remove", true, "", "Removed.");
        // gone from the page at once, before the next look
        verify(!child(t.page, "removeAccount").visible);
        child(t.page, "removeHelper").clicked();
        dialog = openedDialog(t);
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("remove")[1], ["remove", "helper"]);
    }

    // ---- rules made outside for the helper ----

    function test_helperRuleOutside() {
        const entry = { file: "/etc/sudoers.d/launchbox", name: "launchbox", covers: "helper", removable: true, reason: "", ours: false, otherAccess: "yes" };
        let t = makePage({ allowed: true, sudo: { state: "available", helperRule: "yes", accountRule: "no" }, outside: [entry] });
        compare(child(t.page, "helperRuleState").text, "On, through a rule made outside Super Launchbox. It is in the file /etc/sudoers.d/launchbox. Super Launchbox can remove it for you. Only programs you approved start without a password.");
        verify(child(t.page, "sudoModeChoice").visible);
        const setUp = child(t.page, "setUpHelper");
        verify(setUp.visible);
        verify(setUp.flat);
        compare(setUp.text, "Set Up Here Too…");
        setUp.clicked();
        let dialog = openedDialog(t);
        verify(inDialog(dialog, "alreadyOnNote").visible);
        verify(!inDialog(dialog, "accountOnNote").visible);
        closeDialog(dialog);
        const remove = child(t.page, "removeOutsideHelper");
        verify(remove.visible);
        remove.clicked();
        dialog = openedDialog(t);
        compare(dialog.title, "Remove passwordless sudo for Super Launchbox?");
        compare(inDialog(dialog, "outsideWhat").text, "It was set up outside Super Launchbox, in the file /etc/sudoers.d/launchbox. Programs set to \"sudo without a password\" then ask for the password, unless you set it up here.");
        verify(!inDialog(dialog, "helperFirst").visible);
        verify(!inDialog(dialog, "outsideAfter").visible);
        verify(inDialog(dialog, "stopOffering").visible);
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("removeOutsideRule"), [["removeOutsideRule", "helper", "launchbox"]]);
        verify(child(t.page, "sudoBusy").visible);
        finish(t, "outside", "remove", false, "not-recognised", "The file is no longer one that Super Launchbox can recognise (it holds more than the one rule, or it changed), so it was left alone. Nothing was changed.");
        verify(child(t.page, "sudoResult").visible);
        compare(child(t.page, "sudoResult").type, "error");
        verify(!child(t.page, "sudoResultAccount").visible);
        // not recognised, or no file found: named, left alone, no Remove
        t = makePage({ sudo: { state: "available", helperRule: "yes", accountRule: "no" },
                       outside: [{ file: "/etc/sudoers.d/mixed", name: "mixed", covers: "helper", removable: false, reason: "shape", ours: false, otherAccess: "yes" }] });
        compare(child(t.page, "helperRuleState").text, "On, through a rule made outside Super Launchbox, which this page does not change. Setting it up here adds a rule of its own, which you can remove here; the other rule stays. It is in /etc/sudoers.d/mixed, together with other settings, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there. Only programs you approved start without a password.");
        verify(!child(t.page, "removeOutsideHelper").visible);
        t = makePage({ sudo: { state: "available", helperRule: "yes", accountRule: "no" } });
        compare(child(t.page, "helperRuleState").text, "On, through a rule made outside Super Launchbox, which this page does not change. Setting it up here adds a rule of its own, which you can remove here; the other rule stays. Only programs you approved start without a password.");
        verify(!child(t.page, "removeOutsideHelper").visible);
        checkPage(t, "helper outside");
    }

    function test_olderRuleForTheHelper() {
        const entry = { file: "/etc/sudoers.d/slb-helper", name: "slb-helper", covers: "main-helper", removable: true, reason: "", ours: false, otherAccess: "unknown" };
        let t = makePage({ helper: true, allowed: true, outside: [entry], sudo: { state: "available", helperRule: "yes", accountRule: "no", mainHelperRule: "yes" } });
        const row = child(t.page, "mainHelperRule-0");
        const text = findChild(row, "mainHelperRuleText");
        compare(text.type, "warning");
        compare(text.text, "An older rule lets any program that runs as you start the Super Launchbox administrator helper without a password, so the choice below adds no protection while it is there. Super Launchbox no longer needs it. It is in the file /etc/sudoers.d/slb-helper. Super Launchbox can remove it for you.");
        // said once, in that warning: the status line does not name the choice (it adds nothing
        // while the older rule is there), and is not "positive"
        compare(child(t.page, "helperRuleState").text, "On, set up by Super Launchbox.");
        compare(child(t.page, "helperRuleState").type, "info");
        verify(child(t.page, "modeApprovedHelp").text.indexOf("but nothing else") === -1);
        verify(child(t.page, "helperRuleHelp").visible);
        const remove = findChild(row, "removeOutsideMain");
        verify(remove.visible);
        compare(remove.text, "Remove the Older Rule…"); // not a second plain "Remove…" under the rule's own
        remove.clicked();
        const dialog = openedDialog(t);
        compare(dialog.title, "Remove the older rule for the administrator helper?");
        compare(inDialog(dialog, "outsideWhat").text, "The file /etc/sudoers.d/slb-helper holds an older rule that lets the Super Launchbox administrator helper start without a password. Super Launchbox no longer needs it.");
        verify(!inDialog(dialog, "stopOffering").visible, "the rule for Super Launchbox stays");
        verify(!inDialog(dialog, "helperFirst").visible);
        checkTexts(visibleTexts(dialog.contentItem), "main-helper dialog");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("removeOutsideRule"), [["removeOutsideRule", "main-helper", "slb-helper"]]);
        finish(t, "outside", "remove", true, "", "Removed. A copy of the file is kept in /var/lib/superlaunchbox/removed-sudoers, which only the administrator can read.");
        verify(child(t.page, "sudoResult").visible);
        compare(t.page.cfg_allowPasswordlessSudo, true);
        checkPage(t, "older helper rule");
        // not removable, and not found: plain words, no button
        t = makePage({ helper: true, sudo: { state: "available", helperRule: "yes", mainHelperRule: "yes" },
                       outside: [{ file: "/etc/sudoers", name: "", covers: "main-helper", removable: false, reason: "main-file", ours: false, otherAccess: "unknown" }] });
        verify(findChild(child(t.page, "mainHelperRule-0"), "mainHelperRuleText").text.endsWith("It is in /etc/sudoers, sudo's main settings file, so Super Launchbox does not change it. Whoever set up sudo on this computer can remove it there."));
        verify(!findChild(child(t.page, "mainHelperRule-0"), "removeOutsideMain").visible);
        t = makePage({ helper: true, sudo: { state: "available", helperRule: "yes", mainHelperRule: "yes" } });
        verify(findChild(child(t.page, "mainHelperRule-0"), "mainHelperRuleText").text.endsWith("Super Launchbox could not tell which file holds it, so it leaves it alone."));
        // none listed: no warning
        t = makePage({ helper: true, sudo: { state: "available", helperRule: "yes", mainHelperRule: "no" } });
        verify(!child(t.page, "sudoMainHelperRule").visible);
        compare(child(t.page, "helperRuleState").type, "positive");
    }

    // ---- the look for rules made outside (once per probe result, only when wanted) ----

    function test_lookForOutsideRules() {
        // a listing that says there is such a rule: one look on opening, without asking
        let t = makePage({ sudo: accountOnSudo });
        compare(looks(t), [["findOutsideRules", false]]);
        // not again while the probe result stays the same
        t.sudoers.outsideState = "looking";
        t.sudoers.outsideState = "done";
        compare(looks(t).length, 1);
        // a new probe result: one more look
        setProbe(t, { state: "checking", helperRule: "yes", accountRule: "yes" });
        compare(looks(t).length, 1);
        setProbe(t, accountOnSudo);
        compare(looks(t), [["findOutsideRules", false], ["findOutsideRules", false]]);
        // nothing listed and the stop rule known: no look
        t = makePage({});
        compare(looks(t).length, 0);
        // the stop rule's state not known otherwise: a look
        t = makePage({ stop: { known: false } });
        compare(looks(t).length, 1);
        compare(child(t.page, "stopRuleState").text, "Stopping them afterwards asks for the administrator password.");
        // refused: never by itself again, only after "Check Again"
        t = makePage({ sudo: accountOnSudo, outsideState: "refused" });
        compare(looks(t).length, 0);
        setProbe(t, { state: "checking", helperRule: "yes", accountRule: "yes" });
        setProbe(t, accountOnSudo);
        compare(looks(t).length, 0);
        const before = probes(t);
        child(t.page, "checkAgain").clicked();
        compare(looks(t), [["findOutsideRules", true]]);
        compare(probes(t), before + 1);
        verify(t.sudoers.callsOf("refresh").length >= 2, "status files read again too");
        // a busy request: wait for it
        t = makePage({ sudo: accountOnSudo });
        compare(looks(t).length, 1);
    }

    // ---- the stop rule ----

    function test_stopRule() {
        const t = makePage();
        const before = probes(t);
        child(t.page, "allowStopRule").clicked();
        let dialog = openedDialog(t);
        compare(dialog.kind, "stop-rule");
        compare(dialog.title, "Allow stopping without a password?");
        verify(inDialog(dialog, "stopWhat").visible);
        verify(inDialog(dialog, "stopWhat").text.indexOf("\"Force Stop\" still asks") !== -1);
        verify(inDialog(dialog, "stopAllAccounts").visible);
        verify(!inDialog(dialog, "useByDefault").visible);
        verify(!inDialog(dialog, "alreadyOnNote").visible);
        verify(!inDialog(dialog, "removeWhat").visible);
        compare(inDialog(dialog, "passwordOnce").text, "Your computer asks for the administrator password once now, to add the permission. You can remove it on this page at any time.");
        compare(dialog.confirmAction.text, "Allow");
        verify(dialog.confirmAction.enabled);
        checkTexts(visibleTexts(dialog.contentItem), "stop-rule dialog");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("setStopRule"), [["setStopRule", true]]);
        tryVerify(() => !dialog.visible);
        verify(child(t.page, "stopRuleBusy").visible);
        verify(!child(t.page, "sudoBusy").visible);
        verify(!child(t.page, "sudoBusyAccount").visible);
        t.sudoers.stopRule = { installed: true, known: true, file: "/etc/polkit-1/rules.d/50-io.github.cir0cuit.superlaunchbox-stop.rules", installedMs: 1 };
        finish(t, "stop-rule", "install", true, "", "Done.");
        // the status line changed: no result line, and no new sudo check
        verify(!child(t.page, "stopRuleResult").visible);
        compare(child(t.page, "stopRuleState").type, "positive");
        compare(probes(t), before);
        child(t.page, "removeStopRule").clicked();
        dialog = openedDialog(t);
        compare(dialog.title, "Ask for the password again?");
        verify(inDialog(dialog, "stopRemoveWhat").visible);
        verify(!inDialog(dialog, "stopWhat").visible);
        compare(inDialog(dialog, "passwordOnce").text, "Your computer asks for the administrator password once now, to remove the permission.");
        compare(dialog.confirmAction.text, "Remove");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("setStopRule")[1], ["setStopRule", false]);
        finish(t, "stop-rule", "remove", false, "cancelled", "The password dialog was closed. Nothing was changed.");
        const result = child(t.page, "stopRuleResult");
        verify(result.visible);
        compare(result.type, "info");
        verify(!child(t.page, "sudoResult").visible);
        // a user name the rule does not cover: said so, no button
        const odd = makePage({ stopApplies: false });
        compare(child(odd.page, "stopRuleState").text, "Stopping them afterwards asks for the administrator password. A permission to skip it only works for user names made of lowercase letters, digits and \"_\".");
        verify(!child(odd.page, "allowStopRule").visible);
        verify(!child(odd.page, "removeStopRule").visible);
    }

    // ---- set up ----

    function test_helperFlow() {
        const t = makePage();
        const before = probes(t);
        child(t.page, "setUpHelper").clicked();
        const dialog = openedDialog(t);
        compare(dialog.kind, "helper");
        compare(dialog.action, "install");
        verify(inDialog(dialog, "helperWhat").visible);
        verify(inDialog(dialog, "helperUnchanged").visible);
        verify(inDialog(dialog, "helperCaveat").visible);
        compare(inDialog(dialog, "helperCaveat").type, "info");
        verify(inDialog(dialog, "helperCaveat").text.indexOf("could start the programs you approved, exactly as you approved them") !== -1);
        // "a computer that only you use" belongs to "Any program" and the whole account, not here
        verify(!inDialog(dialog, "helperWho").visible);
        verify(!inDialog(dialog, "accountOnNote").visible);
        verify(!inDialog(dialog, "alreadyOnNote").visible);
        verify(!inDialog(dialog, "accountWarningPrograms").visible);
        verify(!inDialog(dialog, "outsideWhat").visible);
        verify(!inDialog(dialog, "stopWhat").visible);
        compare(inDialog(dialog, "useByDefault").text, "Make it the default for programs that run as administrator");
        verify(dialog.confirmAction.enabled, "no extra confirmation for the helper rule");
        checkTexts(visibleTexts(dialog.contentItem), "helper dialog");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("setUp"), [["setUp", "helper"]]);
        tryVerify(() => !dialog.visible);
        verify(child(t.page, "sudoBusy").visible);
        verify(!child(t.page, "sudoBusyAccount").visible);
        verify(!child(t.page, "setUpAccount").enabled, "one change at a time");
        verify(!child(t.page, "allowStopRule").enabled, "one change at a time");
        finish(t, "helper", "install", true, "", "Done. Programs you mark \"Run as administrator\" now start without asking for a password.");
        compare(t.page.cfg_allowPasswordlessSudo, true);
        compare(fakeConfig.allowPasswordlessSudo, true);
        verify(child(t.page, "offerSudoMethod").checked);
        compare(J.parse(fakeConfig.runDefaults, {}), { nice: 4, elevationMethod: "sudo-nopasswd" });
        compare(probes(t), before + 1);
        const result = child(t.page, "sudoResult");
        verify(result.visible);
        compare(result.type, "positive");
        verify(!child(t.page, "sudoBusy").visible);
        t.sudoers.helperRule = { setUp: true, file: t.sudoers.ruleFile("helper"), rule: "", installedMs: 1 };
        verify(child(t.page, "removeHelper").visible);
    }

    function test_withoutDefaultMethod() {
        const t = makePage();
        child(t.page, "setUpHelper").clicked();
        const dialog = openedDialog(t);
        const box = inDialog(dialog, "useByDefault");
        verify(box.visible);
        verify(box.checked);
        tick(box, false);
        dialog.confirmAction.trigger();
        finish(t, "helper", "install", true, "", "Done.");
        compare(fakeConfig.allowPasswordlessSudo, true);
        compare(J.parse(fakeConfig.runDefaults, {}), { nice: 4 });
    }

    function test_accountWarnings() {
        const t = makePage();
        child(t.page, "setUpAccount").clicked();
        const dialog = openedDialog(t);
        compare(dialog.kind, "account");
        for (const name of ["accountWhat", "accountWarningPrograms", "accountWarningPassword", "accountWarningWho", "accountSaferChoice", "understandRisk", "useByDefault"]) {
            verify(inDialog(dialog, name).visible, name);
        }
        // calm: every warning is a warning, none an error
        for (const name of ["accountWarningPrograms", "accountWarningPassword", "accountWarningWho"]) {
            compare(inDialog(dialog, name).type, "warning", name);
        }
        verify(inDialog(dialog, "accountSaferChoice").text.indexOf("\"Only programs I approve\"") !== -1);
        verify(!inDialog(dialog, "understandAny").visible);
        verify(!inDialog(dialog, "helperWhat").visible);
        checkTexts(visibleTexts(dialog.contentItem), "account dialog");
        // disabled until "I understand" is ticked
        verify(!dialog.confirmAction.enabled);
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("setUp").length, 0);
        verify(dialog.visible);
        const box = inDialog(dialog, "understandRisk");
        verify(!box.checked);
        tick(box, true);
        verify(dialog.confirmAction.enabled);
        compare(dialog.confirmAction.text, "Set Up for My Whole Account");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("setUp"), [["setUp", "account"]]);
        tryVerify(() => !dialog.visible);
        verify(child(t.page, "sudoBusyAccount").visible);
        finish(t, "account", "install", true, "", "Done. sudo no longer asks for your password.");
        compare(t.page.cfg_allowPasswordlessSudo, true);
        verify(child(t.page, "sudoResultAccount").visible);
        // a new request asks again
        t.page.askSudo("account", "install");
        tryVerify(() => dialog.opened);
        verify(!dialog.confirmAction.enabled);
        verify(!inDialog(dialog, "understandRisk").checked);
        closeDialog(dialog);
    }

    function test_cancelInDialog() {
        const t = makePage();
        child(t.page, "setUpHelper").clicked();
        const dialog = openedDialog(t);
        dialog.reject();
        tryVerify(() => !dialog.visible);
        compare(t.sudoers.callsOf("setUp").length, 0);
        compare(t.page.cfg_allowPasswordlessSudo, false);
    }

    // ---- remove ----

    function test_removeStopsOffering() {
        fakeConfig.allowPasswordlessSudo = true;
        fakeConfig.runDefaults = "{\"elevationMethod\":\"sudo-nopasswd\",\"nice\":4}";
        const t = makePage({ helper: true, allowed: true, sudo: { state: "available", helperRule: "yes" } });
        child(t.page, "removeHelper").clicked();
        const dialog = openedDialog(t);
        compare(dialog.action, "remove");
        verify(inDialog(dialog, "removeWhat").visible);
        // the other rule (the whole account, or one made elsewhere) may still let programs through
        compare(inDialog(dialog, "removeWhat").text, "Super Launchbox will no longer be able to start programs as administrator without a password, unless another rule still allows it.");
        verify(!inDialog(dialog, "useByDefault").visible);
        const box = inDialog(dialog, "stopOffering");
        verify(box.visible);
        verify(box.checked);
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("remove"), [["remove", "helper"]]);
        compare(t.page.cfg_allowPasswordlessSudo, true, "nothing switched off before it worked");
        t.sudoers.helperRule = { setUp: false };
        finish(t, "helper", "remove", true, "", "Removed. Super Launchbox can no longer start programs as administrator without a password, unless another rule still allows it.");
        const result = child(t.page, "sudoResult");
        compare(result.type, "positive");
        verify(result.text.indexOf("no longer offers") !== -1);
        compare(t.page.cfg_allowPasswordlessSudo, false);
        verify(!child(t.page, "offerSudoMethod").checked);
        compare(J.parse(fakeConfig.runDefaults, {}), { nice: 4 });
    }

    function test_removeKeepsOffering() {
        // the box unticked: the setting stays, and once sudo is asked again the page says it fails
        fakeConfig.allowPasswordlessSudo = true;
        const t = makePage({ helper: true, allowed: true, sudo: { state: "available", helperRule: "yes" } });
        child(t.page, "removeHelper").clicked();
        const dialog = openedDialog(t);
        tick(inDialog(dialog, "stopOffering"), false);
        dialog.confirmAction.trigger();
        t.sudoers.helperRule = { setUp: false };
        finish(t, "helper", "remove", true, "", "Removed.");
        compare(child(t.page, "sudoResult").text, "Removed.");
        compare(t.page.cfg_allowPasswordlessSudo, true);
        setProbe(t, {});
        const stale = child(t.page, "sudoMethodStale");
        verify(stale.visible);
        compare(stale.type, "warning");
        verify(stale.text.indexOf("do not start") !== -1);
        // the box itself turns it off
        tick(child(t.page, "offerSudoMethod"), false);
        compare(t.page.cfg_allowPasswordlessSudo, false);
        compare(fakeConfig.allowPasswordlessSudo, false);
        verify(!stale.visible);
    }

    function test_offerCheckBox() {
        // a rule made outside lets programs through, the setting is off: the box says what it changes
        const t = makePage({ sudo: { state: "available", helperRule: "yes" } });
        const box = child(t.page, "offerSudoMethod");
        verify(!box.checked);
        const hint = child(t.page, "sudoMethodOffHint");
        verify(hint.visible);
        compare(hint.text, "Programs ask for the password until this is ticked.");
        tick(box, true);
        compare(t.page.cfg_allowPasswordlessSudo, true);
        compare(fakeConfig.allowPasswordlessSudo, true);
        compare(probes(t), 1);
        verify(!hint.visible);
        verify(!child(t.page, "sudoMethodStale").visible);
        // and "sudo without a password" is listed with the other methods while it is offered
        verify(child(t.page, "otherMethods").text.indexOf("sudo without a password") !== -1);
        tick(box, false);
        verify(child(t.page, "otherMethods").text.indexOf("sudo without a password") === -1);
    }

    function test_removeKeepsWhenOtherRuleOn() {
        const t = makePage({ helper: true, account: true, allowed: true, sudo: accountOnSudo });
        child(t.page, "removeHelper").clicked();
        const dialog = openedDialog(t);
        verify(!inDialog(dialog, "stopOffering").visible);
        // the rule for the whole account stays: nothing says that passwordless starts end
        compare(inDialog(dialog, "removeWhat").text, "The rule for your whole account stays, so programs still start as administrator without a password until you remove that one too.");
        verify(!inDialog(dialog, "accountOnNote").visible);
        dialog.confirmAction.trigger();
        finish(t, "helper", "remove", true, "", "Removed. Super Launchbox can no longer start programs as administrator without a password.");
        compare(child(t.page, "sudoResult").text, "Removed. The rule for your whole account stays, so programs still start as administrator without a password.");
        compare(t.page.cfg_allowPasswordlessSudo, true);
    }

    // ---- errors ----

    function test_errors() {
        const t = makePage();
        child(t.page, "setUpHelper").clicked();
        openedDialog(t).confirmAction.trigger();
        const text = "sudo on this computer is set up in a way Super Launchbox cannot add rules to, so nothing was changed.";
        finish(t, "helper", "install", false, "no-includedir", text);
        const result = child(t.page, "sudoResult");
        compare(result.type, "error");
        compare(result.text, text);
        verify(!findChild(result, "resultDetailsToggle").visible);
        compare(t.page.cfg_allowPasswordlessSudo, false);
        // a closed password dialog is not an error
        child(t.page, "setUpHelper").clicked();
        openedDialog(t).confirmAction.trigger();
        finish(t, "helper", "install", false, "cancelled", "The password dialog was closed. Nothing was changed.");
        compare(result.type, "info");
    }

    function test_detailsCollapsed() {
        // the tool's own line (it may name a path or a program) only behind "Show Details"
        const t = makePage({ sudo: accountOnSudo, outside: [alexRule] });
        findChild(child(t.page, "outsideRule-0"), "removeOutsideAccount").clicked();
        openedDialog(t).confirmAction.trigger();
        finish(t, "outside", "remove", false, "restored", "sudo's own check found a problem without this file, so it was put back. Nothing was changed. Details: visudo: /etc/sudoers.d/other: syntax error near line 3");
        const result = child(t.page, "sudoResultAccount");
        compare(result.text, "sudo's own check found a problem without this file, so it was put back. Nothing was changed.");
        const details = findChild(result, "resultDetails");
        verify(!details.visible);
        checkPage(t, "restored, collapsed");
        const toggle = findChild(result, "resultDetailsToggle");
        verify(toggle.visible);
        compare(toggle.text, "Show Details");
        toggle.clicked();
        verify(details.visible);
        compare(details.text, "visudo: /etc/sudoers.d/other: syntax error near line 3");
        compare(toggle.text, "Hide Details");
    }

    // ---- when sudo is asked ----

    function test_probeOnOpen() {
        let t = makePage({ sudo: { state: "unknown", helperRule: "", accountRule: "" } });
        compare(probes(t), 0);
        child(t.page, "sudoCheck").actionTriggered();
        compare(probes(t), 1);
        verify(t.sudoers.callsOf("refresh").length >= 2, "status files read again too");
        t = makePage({ likely: true, sudo: { state: "unknown" } });
        compare(probes(t), 1);
        t = makePage({ allowed: true, sudo: { state: "unknown" } });
        compare(probes(t), 1);
        t = makePage({ account: true, sudo: { state: "unknown" } });
        compare(probes(t), 1);
        t = makePage({ likely: true, sudo: { state: "needs-password" } });
        compare(probes(t), 0);
    }

    // ---- which programs start without a password ----

    function test_switchToAny() {
        const t = makePage({ helper: true, sudo: { state: "available", helperRule: "yes" } });
        const any = child(t.page, "modeAny");
        compare(any.text, "Any program (less safe)");
        compare(child(t.page, "modeApproved").text, "Only programs I approve (recommended)");
        any.clicked();
        verify(!any.checked, "a click never switches by itself");
        verify(child(t.page, "modeApproved").checked);
        const dialog = openedDialog(t);
        compare(dialog.kind, "mode");
        compare(dialog.action, "any");
        verify(inDialog(dialog, "modeAnyWarning").visible);
        compare(inDialog(dialog, "modeAnyWarning").type, "warning");
        compare(dialog.title, "Allow any program without a password?");
        compare(inDialog(dialog, "modeAnyKeeps").text, "Programs set to \"sudo without a password\" then start without asking for a password. The first time, and after a change, you only confirm that the program may run as administrator. sudo itself and terminals keep asking for your password.");
        verify(!inDialog(dialog, "helperCaveat").visible);
        verify(!inDialog(dialog, "useByDefault").visible);
        verify(inDialog(dialog, "passwordOnce").text.indexOf("to change this") !== -1);
        verify(!dialog.confirmAction.enabled);
        tick(inDialog(dialog, "understandAny"), true);
        verify(dialog.confirmAction.enabled);
        compare(dialog.confirmAction.text, "Allow Any Program");
        checkTexts(visibleTexts(dialog.contentItem), "mode any dialog");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("setMode"), [["setMode", "any"]]);
        tryVerify(() => !dialog.visible);
        verify(child(t.page, "sudoBusy").visible);
        verify(!any.enabled, "one change at a time");
        t.sudoers.helperMode = "any";
        finish(t, "mode", "any", true, "", "Done.");
        verify(any.checked);
        verify(child(t.page, "modeAnyWarning").visible);
        compare(child(t.page, "sudoResult").type, "positive");
        compare(t.page.cfg_allowPasswordlessSudo, false, "the setting is not touched by a change of the choice");
    }

    function test_switchBackToApproved() {
        const t = makePage({ helper: true, mode: "any", sudo: { state: "available", helperRule: "yes" } });
        child(t.page, "modeAny").clicked(); // already in place: nothing to ask
        compare(findChild(t.page, "sudoSetupDialog").opened, false);
        child(t.page, "modeApproved").clicked();
        const dialog = openedDialog(t);
        compare(dialog.action, "approved");
        verify(inDialog(dialog, "modeApprovedWhat").visible);
        verify(dialog.confirmAction.enabled, "taking rights away needs no extra confirmation");
        dialog.confirmAction.trigger();
        compare(t.sudoers.callsOf("setMode"), [["setMode", "approved"]]);
        finish(t, "mode", "approved", false, "cancelled", "The password dialog was closed. Nothing was changed.");
        compare(child(t.page, "sudoResult").type, "info");
        verify(child(t.page, "modeAny").checked);
    }

    function test_setUpWithAny() {
        const t = makePage({ mode: "any" });
        child(t.page, "setUpHelper").clicked();
        const dialog = openedDialog(t);
        compare(inDialog(dialog, "helperCaveat").type, "warning");
        verify(inDialog(dialog, "helperCaveat").text.indexOf("on the Security page") !== -1);
        verify(inDialog(dialog, "helperWhat").text.indexOf("asks for your password once") === -1);
        verify(inDialog(dialog, "helperWho").visible);
        closeDialog(dialog);
    }

    function test_approvedList() {
        let t = makePage({ helper: true, sudo: { state: "available", helperRule: "yes" } });
        verify(child(t.page, "approvals").visible);
        verify(child(t.page, "noApprovals").visible);
        verify(!child(t.page, "removeAllApprovals").visible);
        verify(!child(t.page, "approvalsHelp").visible);
        verify(child(t.page, "modeListHint").visible);
        const root = [{ key: "/home/u/backup.sh", name: "Backup", path: "/home/u/backup.sh", approvedMs: 1, state: "approved", present: true }];
        t = makePage({ helper: true, approvals: twoApprovals, rootApprovals: root, sudo: { state: "available", helperRule: "yes" } });
        verify(!child(t.page, "noApprovals").visible);
        // one Remove takes both records of the row: the approval to run as administrator at once,
        // the passwordless one through sudo, without a password
        findChild(child(t.page, "approval-/home/u/backup.sh"), "revoke").clicked();
        compare(t.inst.calls.filter(c => c.method === "revokeRoot").map(c => c.args[0]), [["/home/u/backup.sh"]]);
        compare(t.sudoers.callsOf("removeApproval"), [["removeApproval", "0123456789abcdef"]]);
        compare(child(t.page, "approvalsBusy").text, "Removing…");
        verify(child(t.page, "approvalsBusy").visible);
        verify(!child(t.page, "sudoBusy").visible, "busy next to the list, not in the rule's block");
        verify(!child(t.page, "removeAllApprovals").enabled);
        verify(!findChild(child(t.page, "approval-/usr/bin/fwupdmgr"), "revoke").enabled, "one change at a time");
        t.inst.approvalsData = [];
        t.inst.trustChanged();
        t.sudoers.approvals = [twoApprovals[1]];
        finish(t, "approval", "remove", true, "", "Removed. The program asks for your password once again the next time it starts as administrator.");
        compare(child(t.page, "approvalsResult").type, "positive");
        verify(!child(t.page, "sudoResult").visible);
        compare(findChild(t.page, "approval-/home/u/backup.sh"), null);
        verify(!child(t.page, "removeAllApprovals").visible, "Remove All only for more than one");
        // a row that only starts without a password: Remove touches nothing else
        findChild(child(t.page, "approval-/usr/bin/fwupdmgr"), "revoke").clicked();
        compare(t.inst.calls.filter(c => c.method === "revokeRoot").length, 1);
        compare(t.sudoers.callsOf("removeApproval")[1], ["removeApproval", "fedcba9876543210"]);
        finish(t, "approval", "remove", true, "", "Removed.");
        // Remove All… asks first, then takes everything on the list
        t.sudoers.approvals = twoApprovals;
        t.inst.approvalsData = root.concat([{ key: "/opt/other", name: "Other", path: "/opt/other", approvedMs: 1, state: "approved", present: true }]);
        t.inst.trustChanged();
        compare(child(t.page, "removeAllApprovals").text, "Remove All…");
        child(t.page, "removeAllApprovals").clicked();
        const ask = findChild(t.page, "removeAllApprovalsDialog");
        tryVerify(() => ask.opened);
        compare(t.sudoers.callsOf("removeApproval").length, 2);
        ask.customFooterActions[0].trigger();
        compare(t.inst.calls.filter(c => c.method === "revokeRoot").map(c => c.args[0])[1], ["/home/u/backup.sh", "/opt/other"]);
        compare(t.sudoers.callsOf("removeApproval")[2], ["removeApproval", "all"]);
        finish(t, "approval", "remove-all", false, "not-allowed", "sudo did not allow Super Launchbox to change the list without a password, so nothing was removed.");
        compare(child(t.page, "approvalsResult").type, "error");
        noSidewaysScroll(t.page);
        // two passwordless approvals of one program: both lines name their command, Remove takes
        // them one after the other
        const twice = [twoApprovals[1], Object.assign({}, twoApprovals[1], { id: "1111222233334444", commandLine: "/usr/bin/fwupdmgr update" })];
        t = makePage({ helper: true, approvals: twice, sudo: { state: "available", helperRule: "yes" } });
        const row = child(t.page, "approval-/usr/bin/fwupdmgr");
        const lines = visibleTexts(row);
        verify(lines.some(l => l.startsWith("Starts without a password as /usr/bin/fwupdmgr update, approved ")), JSON.stringify(lines));
        findChild(row, "revoke").clicked();
        compare(t.sudoers.callsOf("removeApproval"), [["removeApproval", "fedcba9876543210"]]);
        finish(t, "approval", "remove", true, "", "Removed.");
        compare(t.sudoers.callsOf("removeApproval")[1], ["removeApproval", "1111222233334444"]);
        verify(child(t.page, "approvalsBusy").visible);
        finish(t, "approval", "remove", true, "", "Removed.");
        compare(t.sudoers.callsOf("removeApproval").length, 2);
        compare(child(t.page, "approvalsResult").type, "positive");
        // with "any program" a kept list still shows (it applies again after switching back)
        t = makePage({ helper: true, mode: "any", approvals: twoApprovals, sudo: { state: "available", helperRule: "yes" } });
        verify(child(t.page, "approval-/usr/bin/fwupdmgr") !== null);
    }

    function test_choiceWithTheRule() {
        // no rule for Super Launchbox: no choice, no passwordless approvals
        for (const opts of [{ sudo: { state: "missing", helperRule: "", accountRule: "" } },
                            { sudo: { state: "unknown", helperRule: "", accountRule: "" } },
                            { sudo: { state: "needs-password", helperRule: "no", accountRule: "no" } },
                            { sudo: accountOnSudo, outside: [alexRule] }]) {
            const t = makePage(Object.assign({ approvals: twoApprovals }, opts));
            verify(!child(t.page, "sudoModeChoice").visible, JSON.stringify(opts));
            // root's passwordless approvals mean nothing without the rule: not listed
            compare(findChild(t.page, "approvalNoPassword"), null, JSON.stringify(opts));
            verify(child(t.page, "noApprovals").visible, JSON.stringify(opts));
        }
        // a rule of ours, also while sudo still asks: the choice belongs to it
        for (const sudo of [{ state: "available", helperRule: "yes" }, { state: "needs-password", helperRule: "no" }]) {
            const t = makePage({ helper: true, sudo: sudo });
            verify(child(t.page, "sudoModeChoice").visible, JSON.stringify(sudo));
            compare(child(t.page, "sudoModeTitle").text, "Which programs start without a password:");
        }
    }

    function test_resultNextToItsBlock() {
        const t = makePage();
        child(t.page, "setUpAccount").clicked();
        const dialog = openedDialog(t);
        tick(inDialog(dialog, "understandRisk"), true);
        dialog.confirmAction.trigger();
        verify(child(t.page, "sudoBusyAccount").visible);
        verify(!child(t.page, "sudoBusy").visible);
        verify(!child(t.page, "stopRuleBusy").visible);
        finish(t, "account", "install", false, "cancelled", "The password dialog was closed. Nothing was changed.");
        verify(child(t.page, "sudoResultAccount").visible);
        verify(!child(t.page, "sudoResult").visible);
        verify(!child(t.page, "stopRuleResult").visible);
    }

    // ---- the whole page ----

    function test_ratingSameEverywhere() {
        for (const opts of [{}, { sudo: accountOnSudo, outside: [alexRule] }, { helper: true, mode: "any", sudo: { state: "available", helperRule: "yes" } },
                            { helper: true, sudo: { state: "available", helperRule: "yes", mainHelperRule: "yes" } },
                            { helper: true, account: true, sudo: accountOnSudo }, { sudo: { state: "checking" } }]) {
            const t = makePage(opts);
            compare(child(t.page, "helperRuleRating").text, "Recommended", JSON.stringify(opts));
            compare(child(t.page, "helperRuleRating").color, Kirigami.Theme.positiveTextColor, JSON.stringify(opts));
        }
    }

    function test_commandLinePattern() {
        // the pattern itself: forbidden forms caught, ordinary prose and method names let through
        for (const s of ["sudo visudo -f /etc/sudoers.d/90-superlaunchbox-helper-1000", "./install.sh --polkit-stop-rule", "Run sudo -n -l first.",
                         "pkexec /usr/local/libexec/superlaunchbox/slb-sudoers install-helper", "sudo dnf install gnupg2", "sudo apt install gnupg",
                         "then sudo tee /etc/sudoers.d/x", "pacman -S gnupg", "the polkit rules folder", "Open it with visudo."]) {
            verify(commandLine.test(s), s);
        }
        for (const s of ["sudo asks for your password.", "pkexec (system dialog)", "sudo (asks in a terminal)", "sudo without a password",
                         "Programs set to \"sudo without a password\" start without a password dialog. sudo itself and terminals keep asking.",
                         "sudo is not installed on this computer, so passwordless sudo is not available.",
                         "It is in the file /etc/sudoers.d/alex-nopasswd. Super Launchbox can remove it for you."]) {
            verify(!commandLine.test(s), s);
        }
    }

    function test_noCommandLines() {
        const states = [
            {}, { sudo: accountOnSudo, outside: [alexRule], allowed: true }, { tool: false },
            { sudo: { state: "unknown", helperRule: "", accountRule: "" } }, { sudo: { state: "missing" } }, { sudo: { state: "checking" } },
            { helperInstalled: false }, { helper: true, account: true, sudo: accountOnSudo, stop: { installed: true } },
            { helper: true, mode: "any", approvals: twoApprovals, sudo: { state: "available", helperRule: "yes", mainHelperRule: "yes" } },
            { stopApplies: false }, { allowed: true }
        ];
        for (const opts of states) {
            checkPage(makePage(opts), JSON.stringify(opts));
        }
        // the results whose texts are about sudo's or the system's settings
        const results = [
            ["outside", "remove", "restored", "sudo's own check found a problem without this file, so it was put back. Nothing was changed. Details: visudo: parse error"],
            ["outside", "remove", "sudo-broken", "sudo's settings already contain an error, so Super Launchbox did not change them. Nothing was changed. Details: visudo: /etc/sudoers: syntax error"],
            ["helper", "install", "no-includedir", "sudo on this computer is set up in a way Super Launchbox cannot add rules to, so nothing was changed."],
            ["stop-rule", "install", "no-polkit", "This computer's permission settings could not be found, so the permission could not be added. Nothing was changed."],
            ["stop-rule", "install", "polkit-unsafe", "The folder for this computer's permission settings can be changed by other users, so Super Launchbox did not add the permission. Nothing was changed. Details: /etc/polkit-1/rules.d is owned by uid 1000"]
        ];
        for (const r of results) {
            const t = makePage({ sudo: accountOnSudo, outside: [alexRule] });
            if (r[0] === "outside") {
                findChild(child(t.page, "outsideRule-0"), "removeOutsideAccount").clicked();
            } else if (r[0] === "stop-rule") {
                child(t.page, "allowStopRule").clicked();
            } else {
                child(t.page, "setUpHelper").clicked();
            }
            openedDialog(t).confirmAction.trigger();
            finish(t, r[0], r[1], false, r[2], r[3]);
            checkPage(t, r[2]);
        }
    }

    function test_sectionsInOrder() {
        const t = makePage({ folders: [{ id: "f1", path: "/home/u/Scripts" }] });
        const names = ["sectionRunning", "sectionSudo", "sectionApproved", "sectionChecks", "sectionHidden"];
        const y = n => child(t.page, n).mapToItem(t.page.flickable.contentItem, 0, 0).y;
        // FormLayout places its rows from a timer (Kirigami 6.13 and older): wait until it has
        tryVerify(() => names.every((n, i) => i === 0 || y(n) > y(names[i - 1])), 3000, "sections in order: " + names.map(y));
        const ys = names.map(y);
        for (let i = 1; i < ys.length; ++i) {
            verify(ys[i] > ys[i - 1], names[i] + " below " + names[i - 1] + ": " + ys);
        }
        // each block below its own section, its buttons next to it
        verify(y("stopRule") > y("sectionRunning") && y("stopRule") < y("sectionSudo"));
        verify(y("helperBlock") > y("sectionSudo") && y("accountBlock") > y("helperBlock") && y("sudoMethodRow") > y("accountBlock"));
        verify(y("approvals") > y("sectionApproved") && y("approvals") < y("sectionChecks"));
        verify(y("protectedCopyHelp") > y("approvals") && y("protectedCopyHelp") < y("sectionChecks"));
        verify(y("folderChecks") > y("sectionChecks") && y("hiddenWarnings") > y("sectionHidden"));
    }

    function test_noSidewaysScroll() {
        for (const opts of [{ sudo: accountOnSudo, outside: [alexRule], allowed: true },
                            { helper: true, approvals: twoApprovals, sudo: { state: "available", helperRule: "yes", mainHelperRule: "yes" } }]) {
            const t = makePage(opts);
            noSidewaysScroll(t.page);
            t.page.width = 420;
            noSidewaysScroll(t.page);
        }
    }
}
