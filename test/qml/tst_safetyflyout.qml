// SPDX-License-Identifier: GPL-2.0-or-later
//
// SafetyFlyout: the `launch` variant (titles, findings sorted Block → Info with severity icons,
// paths shown with copy buttons, "do not warn again" only for acknowledgeable findings and only
// those codes acknowledged, Run Anyway / Approve and Run / never Run without canRun), fix buttons
// per action and their calls (adopt and chmod relaunch on success, show the error on failure;
// use-method; trust-new-key; install; edit; open folder), the `rootApproval` variant (full unelided
// path, command line, how the method asks, the text on what the check cannot protect against,
// approval blocked by other Blocks, "what changed" with env values hidden until Show values), and
// `batchSafety`.

import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

import "../../package/contents/ui"
import "../../package/contents/ui/flyouts"
import "../../package/contents/ui/kinds.js" as K
import "fakes"

TestCase {
    id: testCase
    name: "SafetyFlyout"
    width: 640
    height: 480
    visible: true
    when: windowShown

    component QuietFake: FakeInstance {
        readonly property var log: []
        function record(method, args) {
            log.push({ method: method, args: args });
        }
        function resetCalls() {
            log.length = 0;
        }
        function callsOf(method) {
            return log.filter(c => c.method === method);
        }
    }

    QuietFake {
        id: fake
        instanceToken: "abcd1234"
    }

    QtObject {
        id: plasmoidItem
        property bool expanded: false
        property var fullRepresentationItem: null
        property var compactRepresentationItem: null
    }

    Item {
        id: anchorItem
        width: 100
        height: 100
    }

    LaunchFlow {
        id: launchFlow
        instance: fake
        plasmoidItem: plasmoidItem
        popupMenus: false
        inPanel: false
        immutable: false
        cfg: ({})
        view: anchorItem
    }

    Component {
        id: safetyComponent
        SafetyFlyout {}
    }

    readonly property string longPath: "/home/user/a/very/long/path/that/must/never/be/elided/in/the/root/confirmation/tool.sh"

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.setItems([{ key: "/bin/tool", name: "Tool", path: "/bin/tool", canonicalPath: longPath, kind: "shell" }]);
        fake.resetCalls();
    }

    function make(type, data) {
        const f = createTemporaryObject(safetyComponent, testCase, {
            instance: fake, flow: launchFlow, visualParent: anchorItem, inPopup: false, requestId: "q1", type: type,
            data: Object.assign({ requestId: "q1", type: type, key: "/bin/tool", name: "Tool", icon: "" }, data)
        });
        verify(f);
        f.open();
        return f;
    }

    function finding(code, severity, args, text) {
        return { code: code, severity: severity, args: args || [], text: text || ("text of " + code) };
    }

    function test_titles() {
        compare(make("safety", { findings: [], canRun: true }).title, "Check before running Tool");
        compare(make("safety", { findings: [], canRun: false }).title, "Tool cannot run yet");
        compare(make("safety", { findings: [], canRun: false, variant: "rootApproval", actions: ["approve"] }).title, "Run Tool as administrator?");
        compare(make("batchSafety", { members: [], canRunRest: false }).title, "Some items cannot run");
    }

    function test_sorting() {
        const f = make("safety", { canRun: true, findings: [finding("S13", "info"), finding("S04", "warning"), finding("S01", "block"), finding("S17", "error")] });
        compare(JSON.stringify(f.findings.map(x => x.code)), JSON.stringify(["S01", "S17", "S04", "S13"]));
        const list = findChild(f.contentItem, "findingList");
        tryVerify(() => list.itemAtIndex(3) !== null);
        compare(findChild(list.itemAtIndex(0), "findingText").text, "text of S01");
        compare(findChild(list.itemAtIndex(0), "findingText").textFormat, Text.PlainText);
    }

    function test_acknowledge() {
        const f = make("safety", { canRun: true, actions: [], findings: [
            finding("S04", "warning"), finding("S06", "warning"), finding("S10", "warning"), finding("S11", "warning"),
            finding("S17", "error"), finding("S13", "info") ] });
        const list = findChild(f.contentItem, "findingList");
        tryVerify(() => list.itemAtIndex(5) !== null);
        const box = code => findChild(f.contentItem, "ack-" + code);
        verify(box("S04").visible);
        verify(box("S17").visible);
        verify(!box("S06").visible);
        verify(!box("S10").visible);
        verify(!box("S11").visible);
        verify(!box("S13").visible);
        // ticking the never-acknowledged ones has no effect anyway
        f.setAcknowledged("S04", true);
        f.setAcknowledged("S06", true);
        f.setAcknowledged("S11", true);
        f.runAnyway();
        const r = fake.callsOf("launcher.respond")[0];
        compare(r.args[1], "run");
        compare(JSON.stringify(r.args[2].acknowledge), JSON.stringify(["S04"]));
    }

    // Enter with the focus on the "Do not warn…" box confirms the dialog, as it does from anywhere
    // else in it; it does not click the box, which would undo the tick just made.
    function test_enterOnTheCheckBoxRuns() {
        const f = createTemporaryObject(safetyComponent, testCase, {
            instance: fake, flow: launchFlow, visualParent: anchorItem, inPopup: true, requestId: "q1", type: "safety",
            data: { requestId: "q1", type: "safety", key: "/bin/tool", name: "Tool", icon: "", canRun: true, actions: [], findings: [finding("S04", "warning")] }
        });
        verify(f);
        testCase.Window.window.requestActivate(); // the popup lives in the test window
        tryVerify(() => testCase.Window.active);
        f.open();
        tryVerify(() => f.host.opened);
        const list = findChild(f.contentItem, "findingList");
        tryVerify(() => list.itemAtIndex(0) !== null);
        const box = findChild(f.contentItem, "ack-S04");
        verify(box.visible);
        mouseClick(box);
        verify(box.checked);
        tryVerify(() => box.activeFocus, 1000, "the click put the focus on the box");
        keyClick(Qt.Key_Return);
        verify(box.checked, "the tick stays");
        const responses = fake.callsOf("launcher.respond");
        compare(responses.length, 1, "Enter runs");
        compare(responses[0].args[1], "run");
        compare(JSON.stringify(responses[0].args[2].acknowledge), JSON.stringify(["S04"]));
    }

    // The "Do not warn…" text wraps, so a long item name never pushes the finding rows (and
    // their copy buttons) past the flyout's edge; a tap on the text ticks the box.
    function test_acknowledgeWraps() {
        const f = make("safety", { canRun: true, actions: [], name: "Backup home directory to NAS with a very long name indeed and then some more",
                                   findings: [finding("S04", "warning", ["/home/u/bin"], "The folder /home/u/bin can be changed by others.")] });
        const list = findChild(f.contentItem, "findingList");
        tryVerify(() => list.itemAtIndex(0) !== null);
        const row = list.itemAtIndex(0);
        waitForRendering(row);
        verify(row.children[0].width <= list.width + 0.5, row.children[0].width + " > " + list.width);
        const copy = findChild(row, "copyPath");
        verify(copy.mapToItem(list, copy.width, 0).x <= list.width + 0.5);
        const text = findChild(row, "ackText");
        verify(text.lineCount > 1);
        mouseClick(text);
        verify(findChild(row, "ack-S04").checked);
        verify(f.acknowledged.S04 === true);
    }

    function test_runAnywayOnlyWithCanRun() {
        let f = make("safety", { canRun: true, actions: [], findings: [finding("S04", "warning")] });
        verify(findChild(f.footer, "runButton").visible);
        verify(!findChild(f.footer, "approveButton").visible);
        compare(f.defaultButton().objectName, "runButton");
        f = make("safety", { canRun: false, actions: [], findings: [finding("S01", "block")] });
        verify(!findChild(f.footer, "runButton").visible);
        compare(f.defaultButton(), null);
    }

    function test_approve() {
        const f = make("safety", { canRun: false, root: true, actions: ["approve"], findings: [finding("S14", "block")], commandLine: "pkexec /bin/tool" });
        verify(findChild(f.footer, "approveButton").visible);
        verify(findChild(f.footer, "approveButton").enabled);
        verify(findChild(f.contentItem, "fingerprintText").visible);
        verify(findChild(f.contentItem, "safetyCommand").visible);
        f.approve();
        compare(JSON.stringify(fake.callsOf("launcher.respond")[0].args.slice(0, 2)), JSON.stringify(["q1", "approve"]));
        const re = make("safety", { canRun: false, root: true, actions: ["reapprove"], findings: [finding("S38", "block")] });
        re.approve();
        compare(fake.callsOf("launcher.respond")[1].args[1], "reapprove");
    }

    // The file changed since the approval (S06): approving again is what the dialog is for, so
    // its button works; any other Block next to it still prevents the approval.
    function test_approveAgainAfterTheFileChanged() {
        const f = make("safety", { variant: "rootApproval", canRun: false, root: true, canApprove: true, actions: ["reapprove"],
                                   findings: [finding("S06", "block", [longPath, "mtime"])] });
        verify(!f.approvalBlocked);
        const button = findChild(f.footer, "approveButton");
        verify(button.visible);
        verify(button.enabled);
        button.clicked();
        compare(JSON.stringify(fake.callsOf("launcher.respond")[0].args.slice(0, 2)), JSON.stringify(["q1", "reapprove"]));
        fake.resetCalls();
        const blocked = make("safety", { variant: "rootApproval", canRun: false, root: true, canApprove: true, actions: ["reapprove"],
                                         findings: [finding("S06", "block", [longPath, "mtime"]), finding("S01", "block", [longPath, "others"])] });
        verify(blocked.approvalBlocked);
        verify(!findChild(blocked.footer, "approveButton").enabled);
        blocked.approve();
        compare(fake.callsOf("launcher.respond").length, 0);
    }

    function test_approvalBlocked() {
        const f = make("safety", { canRun: false, root: true, actions: ["approve"], findings: [finding("S14", "block"), finding("S01", "block", [longPath])] });
        verify(f.approvalBlocked);
        verify(!findChild(f.footer, "approveButton").enabled);
        f.approve();
        compare(fake.callsOf("launcher.respond").length, 0);
    }

    function test_fixButtons_data() {
        return [
            { tag: "adopt", action: "adopt", call: "adoptItem" },
            { tag: "chmod", action: "chmod-go-w", call: "fixPermissions" },
            { tag: "use method", action: "use-method:run0", call: "store.setOverrideField" },
            { tag: "trust new key", action: "trust-new-key", call: "trustNewSigner" },
            { tag: "make executable", action: "make-executable", call: "makeExecutable" },
            { tag: "install", action: "install:xvfb", call: "tools.installHint" },
            { tag: "open folder", action: "open-folder", call: "openContainingFolder" }
        ];
    }

    function test_fixButtons(data) {
        const f = make("safety", { canRun: true, actions: [data.action], findings: [finding("S04", "warning")] });
        const button = findChild(f.contentItem, "fix-" + data.action);
        verify(button, "button for " + data.action);
        button.clicked();
        compare(fake.callsOf(data.call).length, 1, data.call);
        if (data.action === "use-method:run0") {
            compare(JSON.stringify(fake.callsOf("store.setOverrideField")[0].args), JSON.stringify(["/bin/tool", "settings.elevationMethod", "run0"]));
            compare(fake.callsOf("launcher.cancel")[0].args[0], "q1");
            compare(fake.callsOf("launcher.launch")[0].args[0], "/bin/tool", "launched again");
        }
        if (data.action === "trust-new-key") {
            compare(JSON.stringify(fake.callsOf("launcher.respond")[0].args), JSON.stringify(["q1", "run", { acknowledge: [] }]));
        }
    }

    // "Copy Fix Command" (S23): the setfacl call for the extra access rules the findings name, one
    // call per path, never an internal word such as "acl-user:bob" or another finding's argument.
    function test_copyFixCommand() {
        const f = make("safety", { canRun: true, actions: ["copy-command"], findings: [
            finding("S01", "warning", [longPath, "others"]),
            finding("S23", "warning", ["/home/u/x.sh", "acl-user:bob"]),
            finding("S23", "warning", ["/home/u/my dir", "acl-group:#1001"]),
            finding("S23", "warning", ["/home/u/x.sh", "acl-group:staff"]),
            finding("S23", "warning", ["/home/u/bad", "bad-acl"]),
            finding("S23", "warning", ["/home/u/gone", "missing"])] });
        compare(f.aclFixCommand(), "setfacl -x u:bob,g:staff -- /home/u/x.sh; setfacl -x g:1001 -- '/home/u/my dir'; setfacl -b -- /home/u/bad");
        findChild(f.contentItem, "fix-copy-command").clicked();
        compare(fake.callsOf("copyText").length, 1);
        compare(fake.callsOf("copyText")[0].args[0], f.aclFixCommand());
        // a user without a name: the bare number
        const g = make("safety", { canRun: true, actions: ["copy-command"], findings: [finding("S23", "warning", ["/srv/t", "acl-user:#1002"])] });
        compare(g.aclFixCommand(), "setfacl -x u:1002 -- /srv/t");
        // nothing to build a command from: nothing is copied
        fake.resetCalls();
        const none = make("safety", { canRun: true, actions: ["copy-command"], findings: [finding("S01", "warning", [longPath, "others"])] });
        findChild(none.contentItem, "fix-copy-command").clicked();
        compare(fake.callsOf("copyText").length, 0);
    }

    // "Trust This Launcher" / "Make Executable": a line says what is happening, nothing else can
    // start the item meanwhile, and once the item's row shows the change it is launched again
    // with the same options.
    function test_makeExecutableWaitsAndRelaunches() {
        fake.setItems([{ key: "/bin/tool", name: "Tool", path: "/bin/tool", canonicalPath: longPath, kind: "desktop", executable: false, untrustedLauncher: true }]);
        launchFlow.activate("/bin/tool", null, { adhoc: { runMode: "terminal" } });
        fake.resetCalls();
        const f = make("safety", { canRun: true, actions: ["make-executable"], findings: [finding("S15", "warning", [longPath])] });
        const button = findChild(f.contentItem, "fix-make-executable");
        compare(button.text, "Trust This Launcher");
        button.clicked();
        compare(fake.callsOf("makeExecutable").length, 1);
        verify(f.executablePending);
        const busy = findChild(f.contentItem, "adoptBusy");
        verify(busy.visible);
        verify(!button.enabled);
        verify(!findChild(f.footer, "runButton").enabled);
        f.runAnyway();
        compare(fake.callsOf("launcher.respond").length, 0);
        // the folder was not read again yet: still waiting
        f.executableTimer.triggered();
        verify(f.executablePending);
        compare(fake.callsOf("launcher.launch").length, 0);
        // the row shows the change: launched again
        fake.setItems([{ key: "/bin/tool", name: "Tool", path: "/bin/tool", canonicalPath: longPath, kind: "desktop", executable: true, untrustedLauncher: false }]);
        f.executableTimer.triggered();
        verify(!f.executablePending);
        verify(!f.executableTimer.running);
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q1");
        const relaunch = fake.callsOf("launcher.launch")[0];
        compare(relaunch.args[0], "/bin/tool");
        compare(relaunch.args[1].adhoc.runMode, "terminal", "with the same options");
    }

    // The row never shows the change (the file could not be changed): the error says so and the
    // buttons work again.
    function test_makeExecutableFailureIsShown_data() {
        return [
            { tag: "launcher", code: "S15", text: "Tool is still not marked as trusted. Check that you are allowed to change the file, then try again." },
            { tag: "program", code: "S39", text: "Tool is still not marked as executable. Check that you are allowed to change the file, then try again." }
        ];
    }

    function test_makeExecutableFailureIsShown(data) {
        fake.setItems([{ key: "/bin/tool", name: "Tool", path: "/bin/tool", canonicalPath: longPath, kind: "shell", executable: false,
                         untrustedLauncher: data.code === "S15" }]);
        const f = make("safety", { canRun: true, actions: ["make-executable"], findings: [finding(data.code, "warning", [longPath, "/bin/sh"])] });
        findChild(f.contentItem, "fix-make-executable").clicked();
        for (let i = 0; i < 20; ++i) {
            verify(f.executablePending, "attempt " + i);
            f.executableTimer.triggered();
        }
        verify(!f.executablePending);
        verify(!f.executableTimer.running);
        compare(f.actionError, data.text);
        verify(findChild(f.contentItem, "actionError").visible);
        verify(findChild(f.contentItem, "fix-make-executable").enabled);
        verify(findChild(f.footer, "runButton").enabled);
        compare(fake.callsOf("launcher.launch").length, 0);
    }

    // The widget reports that the file could not be changed: said at once, no 10 s wait.
    function test_makeExecutableFailureReportedAtOnce() {
        fake.setItems([{ key: "/bin/tool", name: "Tool", path: "/bin/tool", canonicalPath: longPath, kind: "shell", executable: false }]);
        const f = make("safety", { canRun: true, actions: ["make-executable"], findings: [finding("S39", "warning", [longPath, "/bin/sh"])] });
        findChild(f.contentItem, "fix-make-executable").clicked();
        verify(f.executablePending);
        verify(f.executableTimer.running);
        verify(f.executableFailed("Cannot make /bin/tool executable: Read-only file system"));
        verify(!f.executablePending);
        verify(!f.executableTimer.running);
        compare(f.actionError, "Cannot make /bin/tool executable: Read-only file system");
        verify(!findChild(f.contentItem, "adoptBusy").visible);
        verify(findChild(f.contentItem, "fix-make-executable").enabled);
        compare(fake.callsOf("launcher.launch").length, 0);
    }

    function test_noButtonForApproveAndInstallHelper() {
        const f = make("safety", { canRun: false, actions: ["approve", "install-helper"], findings: [finding("S21", "block")] });
        compare(findChild(f.contentItem, "fix-approve"), null);
        compare(findChild(f.contentItem, "fix-install-helper"), null);
    }

    function test_s11AddsTrustButton() {
        const f = make("safety", { canRun: true, actions: [], findings: [finding("S11", "warning")] });
        verify(findChild(f.contentItem, "fix-trust-new-key"));
    }

    function test_adoptResult() {
        launchFlow.activate("/bin/tool", null, { adhoc: { runMode: "terminal" } });
        fake.resetCalls();
        const f = make("safety", { canRun: false, actions: ["adopt"], findings: [finding("S01", "block")] });
        findChild(f.contentItem, "fix-adopt").clicked();
        fake.adoptFinished("/bin/other", true, "");
        compare(fake.callsOf("launcher.cancel").length, 0, "other keys are ignored");
        fake.adoptFinished("/bin/tool", false, "No space left");
        compare(f.actionError, "No space left");
        verify(findChild(f.contentItem, "actionError").visible);
        fake.adoptFinished("/bin/tool", true, "");
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q1");
        const relaunch = fake.callsOf("launcher.launch")[0];
        compare(relaunch.args[0], "/bin/tool");
        compare(relaunch.args[1].adhoc.runMode, "terminal", "with the same options");
    }

    // While the copy is made, the busy line sits right under the buttons (in view even with the
    // steps open) and neither footer button can start a second run.
    function test_adoptBusyBlocksTheFooter() {
        const f = make("safety", { variant: "rootApproval", canRun: false, actions: ["approve", "adopt"], findings: [finding("S05", "warning")] });
        findChild(f.contentItem, "protectedCopyMore").clicked();
        findChild(f.contentItem, "fix-adopt").clicked();
        const busy = findChild(f.contentItem, "adoptBusy");
        verify(busy.visible);
        const help = findChild(f.contentItem, "protectedCopyHelp");
        verify(busy.y < help.y, "the busy line comes before the explanation");
        verify(!findChild(f.footer, "approveButton").enabled);
        f.approve();
        compare(fake.callsOf("launcher.respond").length, 0);
        fake.adoptFinished("/bin/tool", false, "No space left");
        verify(findChild(f.footer, "approveButton").enabled);
        const run = make("safety", { canRun: true, actions: ["adopt"], findings: [finding("S05", "warning")] });
        findChild(run.contentItem, "fix-adopt").clicked();
        verify(!findChild(run.footer, "runButton").enabled);
        run.runAnyway();
        compare(fake.callsOf("launcher.respond").length, 0);
    }

    // What a protected copy is, right where it is offered: the summary always, the steps behind
    // "How Does a Protected Copy Work?"; nothing about it when no copy action is on offer.
    function test_protectedCopyHelp() {
        const f = make("safety", { variant: "rootApproval", canRun: true, actions: ["approve", "adopt"],
                                   findings: [finding("S05", "warning", [longPath])] });
        verify(findChild(f.contentItem, "rootIntro").visible, "the approval says what administrator means");
        const help = findChild(f.contentItem, "protectedCopyHelp");
        verify(help.visible);
        // next to "Approve and Run": what each choice does, and that the copy is approved too
        compare(findChild(help, "protectedCopySummary").text, K.protectedCopy.choice);
        verify(K.protectedCopy.choice.indexOf("approves it as well") !== -1);
        compare(findChild(f.contentItem, "fix-adopt").text, "Make a Protected Copy…");
        // the honesty text does not repeat what the explanation says
        verify(findChild(f.contentItem, "honestyText").text.indexOf("protected copy") === -1);
        const more = findChild(help, "protectedCopyMore");
        compare(more.text, "How Does a Protected Copy Work?");
        verify(findChild(help, "protectedCopyStep") === null);
        more.clicked();
        tryVerify(() => findChild(help, "protectedCopyStep") !== null);
        compare(more.text, "Hide Details");
        const steps = [];
        for (let i = 0; i < help.children.length; ++i) {
            if (help.children[i].objectName === "protectedCopyStep") {
                steps.push(help.children[i].text);
            }
        }
        compare(steps.length, K.protectedCopy.steps.length);
        verify(steps.some(s => s.indexOf("update the copy") !== -1), "a changed original is noticed");
        verify(steps.some(s => s.indexOf("Security page") !== -1), "where to stop using it");
        // Not offered: no help, no administrator sentence outside the approval.
        const plain = make("safety", { canRun: true, actions: [], findings: [finding("S04", "warning")] });
        verify(!findChild(plain.contentItem, "protectedCopyHelp").visible);
        verify(!findChild(plain.contentItem, "rootIntro").visible);
    }

    // A missing copy (S41): update it or stop using it; while the elevator runs a line says so and
    // the buttons wait; a failure without a text says what did (not) happen.
    function test_protectedCopyUpdateAndStop() {
        const f = make("safety", { canRun: false, actions: ["readopt", "unadopt"],
                                   findings: [finding("S41", "block", ["/usr/libexec/superlaunchbox/adopted/u/tool-1"])] });
        compare(findChild(f.contentItem, "fix-readopt").text, "Update the Protected Copy…");
        compare(findChild(f.contentItem, "protectedCopySummary").text, K.protectedCopy.summary, "no approve choice here");
        const stop = findChild(f.contentItem, "fix-unadopt");
        compare(stop.text, "Stop Using the Protected Copy…");
        verify(findChild(f.contentItem, "protectedCopyHelp").visible);
        stop.clicked();
        compare(fake.callsOf("unadoptItem").map(c => c.args[0]), ["/bin/tool"]);
        verify(findChild(f.contentItem, "adoptBusy").visible);
        verify(!stop.enabled, "one copy action at a time");
        fake.adoptFinished("/bin/tool", false, "");
        compare(f.actionError, "The protected copy could not be removed. Super Launchbox still uses it.");
        verify(!findChild(f.contentItem, "adoptBusy").visible);
        verify(stop.enabled);
        findChild(f.contentItem, "fix-readopt").clicked();
        compare(fake.callsOf("adoptItem").map(c => c.args[0]), ["/bin/tool"]);
        fake.adoptFinished("/bin/tool", false, "");
        compare(f.actionError, "The protected copy could not be updated. It still holds the old version.");
        fake.resetCalls();
        stop.clicked();
        fake.adoptFinished("/bin/tool", true, "");
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q1", "stopped: the item is started again (it asks for approval)");
    }

    // The original of a protected copy has changed (S40, an Info finding the Launcher shows before
    // an administrator start): both choices are there, updating the copy and running it as it is,
    // and there is nothing to tick, so the next start says it again until the copy is updated.
    function test_changedOriginalBeforeTheStart() {
        const copy = "/usr/local/libexec/superlaunchbox/adopted/u/tool-1";
        const data = { canRun: true, root: true, method: "pkexec", commandLine: copy, actions: ["readopt"],
                       findings: [finding("S40", "info", ["/bin/tool", copy])] };
        const f = make("safety", data);
        compare(f.title, "Check before running Tool");
        const list = findChild(f.contentItem, "findingList");
        tryVerify(() => list.itemAtIndex(0) !== null);
        verify(!findChild(f.contentItem, "ack-S40").visible);
        const update = findChild(f.contentItem, "fix-readopt");
        compare(update.text, "Update the Protected Copy…");
        const run = findChild(f.footer, "runButton");
        verify(run.visible && run.enabled, "the copy as it is");
        verify(!findChild(f.footer, "approveButton").visible);
        // update: one permission prompt, then the same start again, now with the new copy
        update.clicked();
        compare(fake.callsOf("adoptItem").map(c => c.args[0]), ["/bin/tool"]);
        verify(findChild(f.contentItem, "adoptBusy").visible);
        verify(!run.enabled);
        compare(fake.callsOf("launcher.respond").length, 0);
        fake.adoptFinished("/bin/tool", true, "");
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q1");
        compare(fake.callsOf("launcher.launch")[0].args[0], "/bin/tool");
        // or run the existing copy
        fake.resetCalls();
        const g = make("safety", data);
        findChild(g.footer, "runButton").clicked();
        const r = fake.callsOf("launcher.respond")[0];
        compare(r.args[0], "q1");
        compare(r.args[1], "run");
        compare(JSON.stringify(r.args[2].acknowledge), "[]");
        compare(fake.callsOf("adoptItem").length, 0);
    }

    function test_permissionsResult() {
        const f = make("safety", { canRun: false, actions: ["chmod-go-w"], findings: [finding("S02", "block")] });
        findChild(f.contentItem, "fix-chmod-go-w").clicked();
        fake.permissionsFixed("/bin/tool", false, "");
        compare(f.actionError, "The permissions could not be changed.");
        fake.permissionsFixed("/bin/tool", true, "");
        compare(fake.callsOf("launcher.cancel").length, 1);
    }

    function test_rootApproval() {
        const f = make("safety", { variant: "rootApproval", canRun: false, root: true, method: "pkexec", actions: ["approve", "adopt"],
                                   findings: [finding("S14", "block"), finding("S03", "warning")],
                                   commandLine: "pkexec /usr/local/libexec/superlaunchbox/slb-root-helper --run " + longPath,
                                   file: { owner: "user", mode: "rwxr-x---", size: 1024, mtimeMs: Date.now() } });
        const path = findChild(f.contentItem, "approvalPath");
        verify(path.visible);
        compare(path.text, longPath);
        compare(path.textFormat, TextEdit.PlainText);
        compare(path.wrapMode, TextEdit.WrapAnywhere, "never elided, long paths wrap");
        verify(findChild(f.contentItem, "commandText").text.indexOf(longPath) > 0);
        compare(findChild(f.contentItem, "methodText").text, "pkexec asks for an administrator password in a system dialog.");
        verify(findChild(f.contentItem, "honestyText").visible);
        compare(findChild(f.contentItem, "honestyText").text,
                "Super Launchbox also checks that only you and the administrator can change this program. It cannot protect against programs that already run as you.");
        // without a copy on offer the text names it as the way out
        const plain = make("safety", { variant: "rootApproval", canRun: false, root: true, method: "pkexec", actions: [], findings: [] });
        compare(findChild(plain.contentItem, "honestyText").text,
                "Super Launchbox checks that only you and the administrator can change this program, and asks again when it changes. It cannot protect against programs that already run as you. A protected copy of the program rules that out for the program itself.");
        verify(findChild(f.contentItem, "fix-adopt"), "the adopt offer");
        verify(findChild(f.footer, "approveButton").enabled);
    }

    // "Sudo without a password": while the original of the protected copy has changed (S40), the
    // Launcher shows this flyout instead of the one dialog that approves both and asks for the
    // password. The copy can be updated from here, before anything is approved.
    function test_rootApprovalWithChangedOriginal() {
        const copy = "/usr/local/libexec/superlaunchbox/adopted/u/tool-1";
        const f = make("safety", { variant: "rootApproval", canRun: false, canApprove: true, root: true, method: "sudo-nopasswd",
                                   actions: ["reapprove", "readopt"],
                                   findings: [finding("S38", "block", [copy, "args"]), finding("S40", "info", ["/bin/tool", copy])],
                                   commandLine: copy + " --all",
                                   file: { path: copy, owner: "root", mode: "rwxr-xr-x", size: 1024, mtimeMs: Date.now() } });
        const update = findChild(f.contentItem, "fix-readopt");
        verify(update && update.visible);
        compare(update.text, "Update the Protected Copy…");
        verify(findChild(f.footer, "approveButton").visible);
        verify(!findChild(f.footer, "runButton").visible, "the approval is due: never Run Anyway");
        update.clicked();
        compare(fake.callsOf("adoptItem").map(c => c.args[0]), ["/bin/tool"]);
        compare(fake.callsOf("launcher.respond").length, 0, "nothing approved meanwhile");
        fake.adoptFinished("/bin/tool", true, "");
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q1");
        compare(fake.callsOf("launcher.launch")[0].args[0], "/bin/tool", "the start is repeated with the new copy");
    }

    function test_methodTexts() {
        let f = make("safety", { variant: "rootApproval", canRun: false, method: "sudo", actions: ["approve"], findings: [] });
        compare(findChild(f.contentItem, "methodText").text, "sudo asks for your password in a terminal window.");
        f = make("safety", { variant: "rootApproval", canRun: false, method: "kdesu", actions: ["approve"], findings: [] });
        compare(findChild(f.contentItem, "methodText").text, "kdesu asks for your password.");
        f = make("safety", { variant: "rootApproval", canRun: false, method: "kdesu", actions: ["approve"], findings: [finding("S13", "info")] });
        compare(findChild(f.contentItem, "methodText").text, "kdesu asks for the root password.");
        f = make("safety", { variant: "rootApproval", canRun: false, method: "sudo-nopasswd", actions: ["approve"], findings: [] });
        compare(findChild(f.contentItem, "methodText").text, "sudo starts it without a password dialog. A program that is not approved yet asks for your password once first, unless \"Any program\" is chosen in the settings.");
        f = make("safety", { variant: "rootApproval", canRun: false, method: "run0", actions: ["approve"], findings: [] });
        compare(findChild(f.contentItem, "methodText").text, "run0 asks for an administrator password in a system dialog.");
        // a method this version does not know is named as it is
        f = make("safety", { variant: "rootApproval", canRun: false, method: "future-method", actions: ["approve"], findings: [] });
        compare(findChild(f.contentItem, "methodText").text, "Access is requested with future-method.");
        // the fix button names the method, never its id
        compare(f.methodText("sudo-nopasswd"), "sudo without a password");
    }

    function test_changesHideEnvValues() {
        const f = make("safety", { variant: "rootApproval", canRun: false, actions: ["reapprove"], findings: [finding("S38", "block")],
                                   changes: [{ field: "settings.env.TOKEN", old: "s3cret", "new": "t0p" }, { field: "settings.nice", old: 0, "new": 5 },
                                             { field: "settings.workingDir", old: "", "new": "/srv" }] });
        const block = findChild(f.contentItem, "changes");
        verify(block.visible);
        const texts = () => {
            const out = [];
            for (let i = 0; i < block.children.length; ++i) {
                const c = block.children[i];
                if (c.objectName === "change") {
                    out.push(c.text);
                }
            }
            return out.join("\n");
        };
        verify(texts().indexOf("s3cret") < 0, "env values hidden");
        verify(texts().indexOf("t0p") < 0);
        verify(texts().indexOf("0 → 5") >= 0, texts());
        // Readable names, and "(not set)" instead of an empty side.
        verify(texts().indexOf("settings.") < 0, texts());
        verify(texts().indexOf("Environment variable TOKEN: ••• → •••") >= 0, texts());
        verify(texts().indexOf("(not set) → /srv") >= 0, texts());
        const show = findChild(f.contentItem, "showValuesButton");
        verify(show.visible);
        f.showEnvValues = true;
        verify(texts().indexOf("s3cret → t0p") >= 0, texts());
    }

    function test_batchSafety() {
        const f = make("batchSafety", { canRunRest: true, members: [
            { key: "/bin/tool", name: "Tool", root: true, blocked: true, findings: [finding("S01", "block")] },
            { key: "/bin/ok", name: "Fine", root: false, blocked: false, findings: [] },
            { key: "/bin/warn", name: "Warn", root: false, blocked: false, findings: [finding("S04", "warning")] } ] });
        const list = findChild(f.contentItem, "findingList");
        compare(list.count, 2, "members with findings or blocked");
        verify(findChild(f.footer, "runRestButton").visible);
        verify(!findChild(f.footer, "runButton").visible);
        f.runRest();
        compare(fake.callsOf("launcher.respond")[0].args[1], "runRest");
        const none = make("batchSafety", { canRunRest: false, members: [] });
        verify(!findChild(none.footer, "runRestButton").visible);
        none.runRest();
        compare(fake.callsOf("launcher.respond").length, 1);
    }

    function test_immutableHidesConfigFixes() {
        const f = createTemporaryObject(safetyComponent, testCase, {
            instance: fake, flow: launchFlow, visualParent: anchorItem, inPopup: false, requestId: "q1", type: "safety", immutable: true,
            data: { requestId: "q1", type: "safety", key: "/bin/tool", name: "Tool", canRun: false,
                    actions: ["use-method:run0", "edit-item", "enable-root", "choose-terminal", "open-folder"], findings: [] } });
        const actions = f.fixButtons.map(b => b.action);
        compare(JSON.stringify(actions), JSON.stringify(["open-folder"]));
    }

    function test_cancel() {
        const f = make("safety", { canRun: true, actions: [], findings: [] });
        findChild(f.footer, "cancelButton").clicked();
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q1");
        verify(!f.visible);
    }

    // ---- what the flyout shows, and its layout ----

    readonly property string scriptPath: "/home/u/launchbox-test/hello.sh"

    /// Texts of the visible text items (labels, text areas) under `item`.
    function shownTexts(item) {
        const out = [];
        function walk(o) {
            if (!o || o.visible === false) {
                return;
            }
            if (typeof o.text === "string" && o.text !== "" && o.hasOwnProperty("textFormat")) {
                out.push(o.text);
            }
            const kids = o.children || [];
            for (let i = 0; i < kids.length; ++i) {
                walk(kids[i]);
            }
        }
        walk(item);
        return out;
    }

    /// The footer has its own row below the scrolling body, and the flyout keeps its maximum height.
    function checkLayout(f, tag) {
        const frame = f.host.frameLoader.item;
        const body = findChild(f.contentItem, "safetyBody");
        verify(body !== null, tag);
        verify(body.clip, tag + ": the body clips what does not fit");
        const bodyBottom = body.mapToItem(frame, 0, body.height).y;
        const footerTop = f.footer.mapToItem(frame, 0, 0).y;
        verify(footerTop >= bodyBottom - 0.5, tag + ": the buttons are below the body (" + footerTop + " < " + bodyBottom + ")");
        verify(frame.height <= f.maxHeightUnits * Kirigami.Units.gridUnit + 0.5, tag + ": at most maxHeightUnits high");
        if (body.contentHeight <= body.height + 0.5) {
            const last = findChild(f.contentItem, "honestyText");
            if (last && last.visible) {
                verify(last.mapToItem(frame, 0, last.height).y <= footerTop + 0.5, tag + ": the last paragraph ends above the buttons");
            }
        }
    }

    function rootData(extra) {
        return Object.assign({ variant: "rootApproval", canRun: false, root: true, method: "kdesu", actions: ["approve", "adopt"],
                               findings: [finding("S05", "warning", [scriptPath], scriptPath + " belongs to you.")],
                               commandLine: scriptPath, warnings: [{ code: "N13", text: "Warning thirteen" }, "N05"],
                               file: { path: scriptPath, owner: "u", mode: "rwxr-xr-x", size: 120, mtimeMs: 1792422579000 } }, extra || {});
    }

    // The file once (with a copy button), the finding names it by its file name, the command
    // line only when it is more than the file, the time in the locale's short format.
    function test_rootApprovalShowsTheFileOnce() {
        const f = make("safety", rootData());
        compare(f.iconName, "dialog-password");
        const texts = shownTexts(f.contentItem);
        compare(texts.filter(x => x.indexOf("[object Object]") !== -1 || x.indexOf("Unknown note") !== -1), []);
        compare(texts.filter(x => x.indexOf(scriptPath) !== -1), [scriptPath]);
        const list = findChild(f.contentItem, "findingList");
        tryVerify(() => list.itemAtIndex(0) !== null);
        const text = findChild(list.itemAtIndex(0), "findingText").text;
        verify(text.indexOf("hello.sh") !== -1 && text.indexOf(scriptPath) === -1, text);
        compare(findChild(list.itemAtIndex(0), "copyPath"), null, "no second copy button for the file");
        verify(!findChild(f.contentItem, "commandText").visible, "the command line is the file");
        verify(texts.indexOf("Warning thirteen") !== -1, "the plan's warnings stay");
        findChild(f.contentItem, "copyApprovalPath").clicked();
        compare(fake.callsOf("copyText").map(c => c.args[0]), [scriptPath]);
        const modified = new Date(1792422579000).toLocaleString(Qt.locale(), Locale.ShortFormat);
        verify(texts.indexOf(modified) !== -1, texts.join(" | "));
        compare(texts.filter(x => /\d{4}-\d\d-\d\dT\d\d:/.test(x)), [], "no ISO times");
        checkLayout(f, "root approval");
        // A command line with more than the file is shown.
        const g = make("safety", rootData({ commandLine: scriptPath + " --full" }));
        verify(findChild(g.contentItem, "commandText").visible);
        compare(findChild(g.contentItem, "commandText").text, scriptPath + " --full");
    }

    // Other paths keep one copy button each, next to the text that names them.
    function test_launchFindingPaths() {
        const f = make("safety", { canRun: true, actions: ["open-folder"], commandLine: scriptPath,
                                   findings: [finding("S02", "warning", ["/home/u/launchbox-test"], "/home/u/launchbox-test can be changed by others.")] });
        const list = findChild(f.contentItem, "findingList");
        tryVerify(() => list.itemAtIndex(0) !== null);
        const copy = findChild(list.itemAtIndex(0), "copyPath");
        verify(copy !== null && copy.visible);
        copy.clicked();
        compare(fake.callsOf("copyText").map(c => c.args[0]), ["/home/u/launchbox-test"]);
        verify(findChild(f.contentItem, "commandText").visible, "U4: the command line replaces the confirmation");
        checkLayout(f, "launch");
    }

    function test_layoutLongReport_data() {
        return [
            { tag: "root approval", type: "safety", data: rootData() },
            { tag: "launch", type: "safety", data: { canRun: true, actions: ["chmod-go-w", "open-folder"], commandLine: scriptPath } },
            { tag: "batch", type: "batchSafety", data: { canRunRest: true, members: [] } }
        ];
    }

    // A long report scrolls inside the flyout; the footer is never drawn over it.
    function test_layoutLongReport(data) {
        const many = [];
        for (let i = 0; i < 30; ++i) {
            many.push(finding("S04", "warning", ["/home/u/f" + i], "/home/u/f" + i + " is a file with a long explanation that wraps onto a second line."));
        }
        const d = Object.assign({}, data.data);
        if (data.type === "batchSafety") {
            d.members = [{ key: "/bin/tool", name: "Tool", root: true, blocked: true, findings: many }];
        } else {
            d.findings = many;
        }
        const f = make(data.type, d);
        waitForRendering(f.host.frameLoader.item);
        const body = findChild(f.contentItem, "safetyBody");
        tryVerify(() => body.contentHeight > body.height, 2000, "the body scrolls");
        checkLayout(f, data.tag);
    }
}
