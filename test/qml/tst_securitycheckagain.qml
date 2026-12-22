// SPDX-License-Identifier: GPL-2.0-or-later
//
// "Check Again" under "Passwordless sudo" on the Security page, many times in a row and while the
// results come in, with backends that notify as the real ones do (SlbTestFakes: one changed() for
// every property of SudoersSetup and of ToolProbe, a fresh list or map on every read, changed()
// emitted synchronously inside refresh(), findOutsideRules() and probeSudoNoPasswd(), the results a
// few milliseconds later from the event loop). The state: a rule for the whole account made outside
// Super Launchbox that it recognises, "Only for Super Launchbox" not set up, the setup tool
// installed, programs approved both ways, the stop rule allowed.
//
// Kirigami.FormLayout reads `Layout.minimumWidth` of its rows; for a row whose child item has been
// deleted that crashes plasmashell (SIGSEGV in QQuickGridLayoutBase::sizeHint). Opening the page
// must also log no binding loops on sudoToolInstalled and wantOutsideLook. Run this file under the
// sanitizer build, or with MALLOC_PERTURB_, to make a read of freed memory crash at once.

import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

import SlbTestFakes

import "fakes"
import "../../package/contents/ui/config" as Config
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "SecurityCheckAgain"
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
            return "";
        }
        function noteText(code) {
            return "";
        }
    }

    QtObject {
        id: fakeConfig
        property string runDefaults: "{\"elevationMethod\":\"sudo-nopasswd\"}"
        property string instanceToken: "abc12345"
        property bool allowPasswordlessSudo: true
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

    Component {
        id: sudoersComponent
        FakeSudoersSetup {}
    }

    Component {
        id: probeComponent
        FakeToolProbe {}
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

    readonly property var accountRuleOutside: ({ file: "/etc/sudoers.d/alex-nopasswd", name: "alex-nopasswd", covers: "all", removable: true,
                                                 reason: "", ours: false, otherAccess: "yes" })
    readonly property var probeResult: ({ state: "available", sudoersLine: "", sudoRs: false, helperRule: "yes", accountRule: "yes",
                                          mainHelperRule: "no" })
    readonly property var sudoApprovals: [
        { id: "a1", key: "f1/whoami-root.sh", name: "whoami-root.sh", file: "/home/alex/Scripts/whoami-root.sh", program: "/usr/bin/bash",
          commandLine: "/home/alex/Scripts/whoami-root.sh", approvedMs: 1760900000000, gui: false, terminal: true },
        { id: "a2", key: "f1/backup.sh", name: "backup.sh", file: "/home/alex/Scripts/backup.sh", program: "/usr/bin/bash",
          commandLine: "/home/alex/Scripts/backup.sh", approvedMs: 1760900000000, gui: false, terminal: false }
    ]
    readonly property var rootApprovals: [
        { key: "f1/whoami-root.sh", name: "whoami-root.sh", path: "/home/alex/Scripts/whoami-root.sh", approvedMs: 1760900000000, state: "ok", present: true }
    ]

    function init() {
        if (K.kindLabel("elf") !== "") {
            failOnWarning(/.?/);
        }
        fakeConfig.allowPasswordlessSudo = true;
    }

    /// The page as the user opens it: the widget's own probe already ran (allowPasswordlessSudo).
    function makePage(findDelay, probeDelay) {
        const inst = createTemporaryObject(instanceComponent, testCase);
        const probe = createTemporaryObject(probeComponent, testCase);
        probe.elevatorList = [{ id: "pkexec", available: true, reason: "" }, { id: "sudo", available: true, reason: "" },
                              { id: "kdesu", available: false, reason: "S20" }, { id: "run0", available: false, reason: "S20" },
                              { id: "sudo-nopasswd", available: true, reason: "" }];
        probe.sudoResult = probeResult;
        probe.sudoWanted = true;
        probe.sudoDone = true;
        probe.probeDelayMs = probeDelay;
        inst.tools = probe;
        inst.approvalsData = rootApprovals;
        inst.store.folders = [{ id: "f1", path: "/home/alex/Scripts" }, { id: "f2", path: "/home/alex/Tools" }];
        const sudoers = createTemporaryObject(sudoersComponent, testCase);
        // a fresh plasmashell: the singleton as its constructor leaves it until the page's refresh()
        sudoers.setFake("toolInstalled", false);
        sudoers.setFake("stopRule", { installed: false, known: false, file: "", installedMs: 0 });
        sudoers.setFake("stopRuleApplies", false);
        sudoers.refreshState = {
            toolInstalled: true,
            likelySudoUser: true,
            helperMode: "approved",
            approvals: sudoApprovals,
            stopRule: { installed: true, known: true, file: "/etc/polkit-1/rules.d/49-superlaunchbox-stop-1000.rules", installedMs: 1761000000000 },
            stopRuleApplies: true
        };
        sudoers.foundRules = [accountRuleOutside];
        sudoers.findDelayMs = findDelay;
        const moduleInfo = createTemporaryObject(moduleInfoComponent, testCase);
        const page = createTemporaryObject(securityComponent, testCase, {
            width: 900, height: 1300, instance: inst, sudoers: sudoers, moduleInfo: moduleInfo, cfg_allowPasswordlessSudo: true
        });
        verify(page !== null);
        return { page: page, inst: inst, sudoers: sudoers, probe: probe };
    }

    function child(page, name) {
        const c = findChild(page, name);
        verify(c !== null, name);
        return c;
    }

    /// The probe and the look ended and the page shows the state described at the top.
    function settled(t) {
        tryVerify(() => !t.probe.running() && t.page.sudoState === "available" && t.page.outsideState === "done", 5000);
        tryVerify(() => child(t.page, "accountRuleState").text === "On, set up outside Super Launchbox.", 5000);
        compare(child(t.page, "outsideRule-0").visible, true);
        compare(child(t.page, "removeOutsideAccount").visible, true);
        compare(t.page.helperStatus, "off");
        compare(t.page.accountStatus, "outside");
    }

    // ---- opening the page ----

    function test_1_open_noBindingLoop() {
        failOnWarning(/Binding loop/);
        const t = makePage(5, 20);
        settled(t);
        // one look on opening, none by itself afterwards
        compare(t.sudoers.callCount("findOutsideRules"), 1);
    }

    // ---- Check Again, many times, with results arriving in between ----

    function test_2_checkAgain_data() {
        return [
            { tag: "find first", find: 2, probe: 15 },
            { tag: "probe first", find: 25, probe: 3 },
            { tag: "together", find: 6, probe: 6 },
            { tag: "slow", find: 40, probe: 35 }
        ];
    }

    function test_2_checkAgain(data) {
        const t = makePage(data.find, data.probe);
        settled(t);
        const button = child(t.page, "checkAgain");
        const pauses = [0, 1, 2, 4, 7, 12, 20, 33];
        for (let i = 0; i < 40; ++i) {
            tryVerify(() => button.visible && button.enabled, 5000, "Check Again " + i);
            mouseClick(button);
            wait(pauses[i % pauses.length]);
            if (i % 5 === 4) {
                // results arriving while the user waits a little, then clicks again
                tryVerify(() => !t.probe.running(), 5000);
            }
        }
        settled(t);
        verify(t.sudoers.callCount("refresh") >= 41);
        verify(t.probe.callCount("probeSudoNoPasswd") >= 40);
    }
}
