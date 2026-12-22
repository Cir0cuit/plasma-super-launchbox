// SPDX-License-Identifier: GPL-2.0-or-later
//
// Pictures of the Security page for review: only when $SLB_RENDER_DIR is set (an absolute folder,
// read through slbTestMeta.renderDir()), the page is built with the same kind of stand-ins as
// tst_securitysudo (FakeInstance with folders, approvals, keys and hidden warnings, a SudoersSetup
// stand-in with every member, ModuleInfo and RunOptions stand-ins; never this computer's state) in
// the states listed in test_states_data(), and saved as <nn>-<state>.png (the 900×1400 view) and
// <nn>-<state>-full.png (the whole page), plus the open dialogs as dlg-<name>.png (the window with
// the dialog over the page). Every grab and save must succeed. Without the variable each function
// passes at once. The runner has no Plasma theme: its "small" font falls back to a 9 pt face with
// about 26 px a line (measured), where Plasma's default small font is Noto Sans 8 pt at 15 px a
// line (normal text 10 pt at 18 px). Small help lines look double-spaced in these pictures only; on
// a desktop they are single-spaced like the rest.
//
// Usage: mkdir -p /tmp/slb-render && cd build && SLB_RENDER_DIR=/tmp/slb-render ctest -R qml_tst_securityrender

import QtQuick
import QtTest

import "fakes"
import "../../package/contents/ui/config" as Config

TestCase {
    id: testCase
    name: "SecurityRender"
    when: windowShown
    visible: true
    width: 900
    height: 1400

    readonly property string renderDir: slbTestMeta.renderDir()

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
        property string runDefaults: "{}"
        property string instanceToken: "abc12345"
        property bool allowPasswordlessSudo: false
        signal valueChanged(string key, var value)
    }

    Component {
        id: instanceComponent
        FakeInstance {
            property var approvalsData: []
            property bool withLists: true
            function rootApprovals() {
                return approvalsData;
            }
            function acknowledgements() {
                return withLists ? [{ key: "/home/u/Tools/sync.sh", name: "sync.sh", code: "S03", text: "Others can change this file.", ackMs: 1760000000000 }] : [];
            }
            function signerKeys() {
                return withLists ? [{ key: "/home/u/Apps/Editor.AppImage", name: "Editor", fingerprint: "3A1F 9C2B 77D0 41E8", firstSeenMs: 1750000000000, lastSeenMs: 1760000000000 }] : [];
            }
            function trustedSidecars() {
                return withLists ? [{ folderId: "f2", path: "/home/u/Tools/.launchbox.json", ownerName: "u" }] : [];
            }
            function unadoptItem(key) {
            }
            function forgetSignerKey(key) {
            }
            function untrustSidecar(path) {
            }
        }
    }

    Component {
        id: sudoersComponent
        QtObject {
            property bool toolInstalled: true
            property bool busy: false
            property string busyRequest: ""
            property var helperRule: ({ setUp: false })
            property var accountRule: ({ setUp: false })
            property bool likelySudoUser: false
            property string helperMode: "approved"
            property var approvals: []
            property var stopRule: ({ installed: false, known: true, file: "", installedMs: 0 })
            property bool stopRuleApplies: true
            property var outsideRules: []
            property string outsideState: "done"
            readonly property string backupDir: "/var/lib/superlaunchbox/removed-sudoers"
            signal changed()
            signal finished(string kind, string action, bool ok, string code, string text)
            function refresh() {
            }
            function ruleFile(kind) {
                return "/etc/sudoers.d/90-superlaunchbox-" + kind + "-1000";
            }
            function ruleLine(kind) {
                return "";
            }
            function ruleText(kind) {
                return "";
            }
            function setUp(kind) {
                return false;
            }
            function remove(kind) {
                return false;
            }
            function setMode(mode) {
                return false;
            }
            function removeApproval(id) {
                return false;
            }
            function approvalsFor(key) {
                return approvals.filter(a => a.key === key);
            }
            function findOutsideRules(asked) {
                return false;
            }
            function removeOutsideRule(covers, name) {
                return false;
            }
            function setStopRule(on) {
                return false;
            }
        }
    }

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

    readonly property var alexRule: ({ file: "/etc/sudoers.d/alex-nopasswd", name: "alex-nopasswd", covers: "all", removable: true, reason: "",
                                       ours: false, otherAccess: "yes" })
    readonly property var accountOnSudo: ({ state: "available", helperRule: "yes", accountRule: "yes" })
    readonly property var passwordless: [
        { id: "0123456789abcdef", key: "/home/u/Tools/backup.sh", name: "Backup", file: "/usr/local/libexec/superlaunchbox/adopted/u/backup.sh-x",
          commandLine: "/usr/local/libexec/superlaunchbox/adopted/u/backup.sh-x", approvedMs: 1760000000000, protectedCopy: true },
        { id: "fedcba9876543210", key: "/usr/bin/fwupdmgr", name: "Firmware update", file: "/usr/bin/fwupdmgr", commandLine: "/usr/bin/fwupdmgr refresh --force",
          approvedMs: 1760000100000 }
    ]
    readonly property var rootApprovals: [
        { key: "/home/u/Tools/backup.sh", name: "Backup", path: "/home/u/Tools/backup.sh", approvedMs: 1760000000000, state: "approved", present: true,
          adoptedPath: "/usr/local/libexec/superlaunchbox/adopted/u/backup.sh-x", adoptedSize: 4096 },
        { key: "/home/u/Tools/disk-check.sh", name: "Disk check", path: "/home/u/Tools/disk-check.sh", approvedMs: 1760000000000, state: "changed", present: true }
    ]

    function makePage(o) {
        fakeConfig.allowPasswordlessSudo = o.allowed === true;
        fakeConfig.runDefaults = o.allowed === true ? "{\"elevationMethod\":\"sudo-nopasswd\"}" : "{}";
        const inst = createTemporaryObject(instanceComponent, testCase);
        inst.withLists = o.lists !== false;
        inst.tools.sudoNoPasswd = Object.assign({ state: "needs-password", sudoersLine: "", sudoRs: false, helperRule: "no", accountRule: "no" }, o.sudo || {});
        inst.tools.elevators = [{ id: "pkexec", available: true }, { id: "sudo", available: true }, { id: "kdesu", available: false, reason: "S20" },
                                { id: "run0", available: true }, { id: "sudo-nopasswd", available: true }];
        inst.tools.tools = { gpg: true };
        inst.approvalsData = o.rootApprovals || [];
        inst.store.folders = [{ id: "f1", path: "/home/u/Scripts", label: "Scripts" }, { id: "f2", path: "/home/u/Tools", label: "Tools" }];
        const sudoers = createTemporaryObject(sudoersComponent, testCase);
        sudoers.toolInstalled = o.tool !== false;
        sudoers.helperMode = o.mode === "any" ? "any" : "approved";
        sudoers.approvals = o.approvals || [];
        sudoers.outsideRules = o.outside || [];
        sudoers.stopRule = Object.assign({ installed: false, known: true, file: "", installedMs: 0 }, o.stop || {});
        if (o.helper) {
            sudoers.helperRule = { setUp: true, file: sudoers.ruleFile("helper"), rule: "", installedMs: 1760000000000 };
        }
        if (o.account) {
            sudoers.accountRule = { setUp: true, file: sudoers.ruleFile("account"), rule: "", installedMs: 1760000000000 };
        }
        const moduleInfo = createTemporaryObject(moduleInfoComponent, testCase, { helperInstalled: o.helperInstalled !== false });
        const page = createTemporaryObject(securityComponent, testCase, {
            x: 0, y: 0, width: o.width || 900, height: 1400, instance: inst, sudoers: sudoers, moduleInfo: moduleInfo,
            cfg_allowPasswordlessSudo: o.allowed === true, cfg_appImageSignatureCheck: true, cfg_showSafetyBadges: true
        });
        verify(page !== null);
        inst.safety.folderChecked("f2", [{ code: "S09", severity: "warning", args: ["/home/u/Tools"], text: "Others can write to /home/u/Tools." }]);
        return { page: page, inst: inst, sudoers: sudoers };
    }

    function grab(item, file) {
        const path = renderDir + "/" + file;
        let done = false;
        let saved = false;
        const started = item.grabToImage(result => {
            saved = result.saveToFile(path);
            done = true;
        });
        verify(started, "grab " + path);
        tryVerify(() => done, 10000, "grab " + path);
        verify(saved, "save " + path);
    }

    function settle() {
        wait(150);
    }

    function test_states_data() {
        return [
            { tag: "01-s1-fresh", opts: {} },
            { tag: "02-s2-outside-account", opts: { sudo: accountOnSudo, outside: [alexRule], allowed: true } },
            { tag: "03-s3-outside-not-recognised", opts: { sudo: accountOnSudo, allowed: true,
              outside: [{ file: "/etc/sudoers", name: "", covers: "all", removable: false, reason: "main-file", ours: false, otherAccess: "unknown" }] } },
            { tag: "04-s4-helper-approved", opts: { helper: true, allowed: true, approvals: passwordless, rootApprovals: rootApprovals, stop: { installed: true },
              sudo: { state: "available", helperRule: "yes", accountRule: "no" } } },
            { tag: "05-s5-mode-any", opts: { helper: true, allowed: true, mode: "any", sudo: { state: "available", helperRule: "yes", accountRule: "no" } } },
            { tag: "06-s6-tool-missing", opts: { tool: false } },
            { tag: "07-s7-unknown", opts: { sudo: { state: "unknown", helperRule: "", accountRule: "" }, lists: false } },
            { tag: "08-checking", opts: { sudo: { state: "checking", helperRule: "yes", accountRule: "no" } } },
            { tag: "09-sudo-missing", opts: { sudo: { state: "missing", helperRule: "", accountRule: "" } } },
            { tag: "10-account-ours-helper-ours", opts: { helper: true, account: true, allowed: true, sudo: accountOnSudo } },
            { tag: "11-older-helper-rule", opts: { helper: true, allowed: true, sudo: { state: "available", helperRule: "yes", accountRule: "no", mainHelperRule: "yes" },
              outside: [{ file: "/etc/sudoers.d/launchbox-helper", name: "launchbox-helper", covers: "main-helper", removable: true, reason: "", ours: false, otherAccess: "unknown" }] } },
            { tag: "12-s2-narrow", opts: { width: 420, sudo: accountOnSudo, outside: [alexRule], allowed: true } }
        ];
    }

    function test_states(data) {
        if (renderDir === "") {
            console.log("SLB_RENDER_DIR is not set (or not absolute): nothing rendered");
            return;
        }
        const t = makePage(data.opts);
        settle();
        grab(t.page, data.tag + ".png");
        t.page.height = Math.max(1400, Math.ceil(t.page.flickable.contentHeight) + 2);
        settle();
        grab(t.page, data.tag + "-full.png");
    }

    function grabDialog(t, file) {
        const dialog = findChild(t.page, "sudoSetupDialog");
        verify(dialog !== null);
        tryVerify(() => dialog.opened);
        settle();
        grab(Window.window.contentItem, file);
        dialog.close();
        tryVerify(() => !dialog.visible);
    }

    function test_dialogs() {
        if (renderDir === "") {
            console.log("SLB_RENDER_DIR is not set (or not absolute): nothing rendered");
            return;
        }
        let t = makePage({ sudo: accountOnSudo, outside: [alexRule], allowed: true });
        findChild(findChild(t.page, "outsideRule-0"), "removeOutsideAccount").clicked();
        grabDialog(t, "dlg-outside-remove.png");
        t = makePage({});
        findChild(t.page, "setUpAccount").clicked();
        grabDialog(t, "dlg-account-setup.png");
        findChild(t.page, "allowStopRule").clicked();
        grabDialog(t, "dlg-stop-rule.png");
        t = makePage({ helper: true, allowed: true, sudo: { state: "available", helperRule: "yes", accountRule: "no" } });
        findChild(t.page, "modeAny").clicked();
        grabDialog(t, "dlg-mode-any.png");
        t = makePage({ sudo: accountOnSudo, outside: [alexRule], allowed: true });
        findChild(t.page, "setUpHelper").clicked();
        grabDialog(t, "dlg-helper-setup-account-on.png");
    }
}
