// SPDX-License-Identifier: GPL-2.0-or-later
//
// The flyouts with fake data: the host (title, width per flyout, Enter → default button, close
// button → userClosed; the panel's in-popup host shows its frame in the window, sized by it, with a
// clickable default button and Esc), ArgsFlyout (prefill, live preview, quoting errors gate Run,
// run data), ConfirmFlyout (single and batch texts), the SingleInstanceFlyout stop path, InfoFlyout
// (details, safety section, signature lines, the fix button of every error code), RunningFlyout
// (rows, buttons, batches, empty text), HistoryFlyout (summary, day headers, row actions, empty
// texts) and LogFlyout (sources, a fake LogTail with live lines and truncation, the message for a
// run in a terminal window, viewingRunId), ApproveNoPasswdFlyout (a new and a changed approval, the
// protected copy, the honest warnings for windows and terminals, the error and the blocker; the one
// dialog of a first start that is the root approval too, at a normal and a narrow width) and
// InfoFlyout's "start without a password" line. No binding loops or warnings from the package files
// (failOnWarning).

import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

import "../../package/contents/ui"
import "../../package/contents/ui/flyouts"
import "fakes"

TestCase {
    id: testCase
    name: "Flyouts"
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

    // A stand-in for LogTail (same members as the C++ type).
    ListModel {
        id: fakeTail
        property string path
        property string journalId
        property bool follow
        property int maxLines: 5000
        property bool hideMeta: true
        property bool available: true
        property string errorText: ""
        property bool truncated: false
        property real fileSize: 0
        property int loadEarlierCalls: 0
        property int clearCalls: 0
        signal linesAppended(int first, int last)
        signal reset()
        function allText() {
            const out = [];
            for (let i = 0; i < count; ++i) {
                out.push(get(i).line);
            }
            return out.join("\n");
        }
        function loadEarlier() {
            loadEarlierCalls++;
        }
        function clearView() {
            clearCalls++;
            clear();
        }
        function refresh() {
        }
    }

    // A stand-in for HistoryModel rows (same role names).
    ListModel {
        id: fakeHistory
    }

    Component {
        id: argsComponent
        ArgsFlyout {}
    }
    Component {
        id: confirmComponent
        ConfirmFlyout {}
    }
    Component {
        id: approveComponent
        ApproveNoPasswdFlyout {}
    }
    // SudoersSetup stand-in for InfoFlyout
    Component {
        id: sudoersComponent
        QtObject {
            property string helperMode: "approved"
            property var approvals: []
            property bool busy: false
            readonly property var calls: []
            function refresh() {
                calls.push(["refresh"]);
            }
            function removeApproval(id) {
                calls.push(["removeApproval", id]);
                return true;
            }
        }
    }
    Component {
        id: singleComponent
        SingleInstanceFlyout {}
    }
    Component {
        id: infoComponent
        InfoFlyout {}
    }
    Component {
        id: runningComponent
        RunningFlyout {}
    }
    Component {
        id: historyComponent
        HistoryFlyout {}
    }
    Component {
        id: logComponent
        LogFlyout {}
    }

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.setItems([{ key: "/bin/tool", name: "Tool", path: "/bin/tool", kind: "elf", mode: "detached", folderLabel: "bin",
                         folderId: "f1", runCount: 4, lastStartMs: Date.now() - 120000, lastOutcome: "failed", lastExitCode: 3,
                         lastDurationMs: 61000 },
                       { key: "/home/u/x.sh", name: "X", path: "/home/u/x.sh", kind: "shell", folderId: "extra" }]);
        fake.runs.model.clear();
        fake.runs.runningCount = 0;
        fake.runs.finishedCount = 0;
        fake.batches.batches = [];
        fakeTail.clear();
        fakeTail.errorText = "";
        fakeTail.truncated = false;
        fakeHistory.clear();
        launchFlow.viewingRunId = "";
        for (const name in fake.answers) {
            delete fake.answers[name];
        }
        fake.history.recordCount = 0;
        plasmoidItem.expanded = false;
        fake.resetCalls();
    }

    function make(component, props) {
        const f = createTemporaryObject(component, testCase, Object.assign({ instance: fake, flow: launchFlow, visualParent: anchorItem, inPopup: false }, props));
        verify(f);
        return f;
    }

    // ---- host ----

    function test_hostWidths_data() {
        return [
            { tag: "args", c: "argsComponent", w: 26 }, { tag: "confirm", c: "confirmComponent", w: 26 },
            { tag: "single", c: "singleComponent", w: 22 }, { tag: "info", c: "infoComponent", w: 28 },
            { tag: "running", c: "runningComponent", w: 30 }, { tag: "history", c: "historyComponent", w: 30 },
            { tag: "log", c: "logComponent", w: 40 }
        ];
    }

    function test_hostWidths(data) {
        const components = { argsComponent: argsComponent, confirmComponent: confirmComponent, singleComponent: singleComponent,
                             infoComponent: infoComponent, runningComponent: runningComponent, historyComponent: historyComponent,
                             logComponent: logComponent };
        const extras = { logComponent: { tail: fakeTail, key: "/bin/tool" }, historyComponent: { historyModel: fakeHistory },
                         infoComponent: { key: "/bin/tool" }, runningComponent: {}, argsComponent: { data: {} },
                         confirmComponent: { data: {} }, singleComponent: { data: {} } };
        const f = make(components[data.c], extras[data.c]);
        compare(f.widthUnits, data.w);
        f.open();
        verify(f.visible);
        compare(f.host.mainItem.width, data.w * Kirigami.Units.gridUnit);
        f.close();
        verify(!f.visible);
    }

    function test_enterTriggersDefault() {
        const f = make(argsComponent, { requestId: "a1", type: "args", data: { key: "/bin/tool", name: "Tool", lastText: "x" } });
        compare(f.defaultButton().objectName, "runButton");
        f.open();
        f.internal.triggerDefault(null);
        compare(fake.callsOf("launcher.respond").length, 1);
    }

    function test_closeButtonUserClosed() {
        const f = make(confirmComponent, { requestId: "c1", type: "confirm", data: { name: "Tool" } });
        const spy = createTemporaryObject(spyComponent, testCase, { target: f, signalName: "userClosed" });
        f.open();
        findChild(f.host.mainItem, "flyoutCloseButton").clicked();
        compare(spy.count, 1);
        verify(!f.visible);
        compare(findChild(f.host.mainItem, "flyoutTitle").textFormat, Text.PlainText);
    }

    // ---- in-popup host (panel) ----

    /// The popup lives in the test window; desktop flyouts of earlier tests may have taken the activation.
    function activateWindow() {
        testCase.Window.window.requestActivate();
        tryVerify(() => testCase.Window.active);
    }

    function test_popupHostShowsFrame_data() {
        return test_hostWidths_data();
    }

    function test_popupHostShowsFrame(data) {
        const components = { argsComponent: argsComponent, confirmComponent: confirmComponent, singleComponent: singleComponent,
                             infoComponent: infoComponent, runningComponent: runningComponent, historyComponent: historyComponent,
                             logComponent: logComponent };
        const extras = { logComponent: { tail: fakeTail, key: "/bin/tool" }, historyComponent: { historyModel: fakeHistory },
                         infoComponent: { key: "/bin/tool" }, runningComponent: {}, argsComponent: { data: {} },
                         confirmComponent: { data: {} }, singleComponent: { data: {} } };
        const f = make(components[data.c], Object.assign({ inPopup: true }, extras[data.c]));
        f.open();
        verify(f.visible);
        tryVerify(() => f.host.opened);
        const frame = f.host.frameLoader.item;
        verify(frame);
        // the frame (title, content, footer) is shown in the popup, not left behind in its Loader
        compare(frame.Window.window, testCase.Window.window);
        compare(f.contentItem.Window.window, testCase.Window.window);
        verify(findChild(frame, "flyoutTitle").Window.window);
        const avail = testCase.width - 2 * Kirigami.Units.largeSpacing - 2 * f.host.padding;
        compare(frame.width, Math.min(data.w * Kirigami.Units.gridUnit, avail));
        verify(frame.height > 0);
        compare(f.host.availableWidth, frame.width, "the popup is sized by the frame");
        compare(f.host.availableHeight, frame.height);
        f.close();
        verify(!f.visible);
    }

    function test_popupHostDefaultButton() {
        const f = make(confirmComponent, { inPopup: true, requestId: "p1", type: "confirm", data: { key: "/bin/tool", name: "Tool" } });
        activateWindow();
        f.open();
        tryVerify(() => f.host.opened);
        const run = findChild(f.footer, "runButton");
        tryVerify(() => run.activeFocus, 1000, "the default button has the focus");
        keyClick(Qt.Key_Return);
        compare(fake.callsOf("launcher.respond").length, 1, "Enter triggers the default button");
        mouseClick(run);
        compare(fake.callsOf("launcher.respond").length, 2, "the default button can be clicked");
        compare(fake.callsOf("launcher.respond")[1].args[0], "p1");
    }

    // Enter presses the button that has the focus, never the highlighted one in its place.
    function test_enterPressesFocusedButton() {
        const f = make(confirmComponent, { inPopup: true, requestId: "p3", type: "confirm", data: { key: "/bin/tool", name: "Tool" } });
        const spy = createTemporaryObject(spyComponent, testCase, { target: f, signalName: "userClosed" });
        activateWindow();
        f.open();
        tryVerify(() => f.host.opened);
        tryVerify(() => findChild(f.footer, "runButton").activeFocus);
        keyClick(Qt.Key_Tab);
        verify(findChild(f.footer, "cancelButton").activeFocus);
        keyClick(Qt.Key_Return);
        compare(fake.callsOf("launcher.respond").length, 0, "Cancel does not run the program");
        compare(fake.callsOf("launcher.cancel").length, 1);
        f.open();
        tryVerify(() => f.host.opened);
        tryVerify(() => findChild(f.footer, "runButton").activeFocus);
        findChild(f.host.frameLoader.item, "flyoutCloseButton").forceActiveFocus(Qt.TabFocusReason);
        keyClick(Qt.Key_Enter);
        compare(fake.callsOf("launcher.respond").length, 0);
        compare(spy.count, 1, "the close button closes");
    }

    // A checkable button switches, as with Space.
    function test_enterTogglesFocusedButton() {
        const f = make(logComponent, { inPopup: true, tail: fakeTail, key: "/bin/tool" });
        activateWindow();
        f.open();
        tryVerify(() => f.host.opened);
        const wrap = findChild(f.contentItem, "wrapButton");
        verify(f.wrapLines && wrap.checked);
        wrap.forceActiveFocus(Qt.TabFocusReason);
        keyClick(Qt.Key_Return);
        verify(!f.wrapLines && !wrap.checked);
        keyClick(Qt.Key_Return);
        verify(f.wrapLines && wrap.checked);
    }

    function test_popupHostEscape() {
        const f = make(confirmComponent, { inPopup: true, requestId: "p2", type: "confirm", data: { name: "Tool" } });
        const spy = createTemporaryObject(spyComponent, testCase, { target: f, signalName: "userClosed" });
        activateWindow();
        f.open();
        tryVerify(() => f.host.opened);
        tryVerify(() => findChild(f.footer, "runButton").activeFocus);
        keyClick(Qt.Key_Escape);
        tryVerify(() => !f.visible);
        compare(spy.count, 1);
    }

    // ---- ArgsFlyout ----

    function test_args() {
        const f = make(argsComponent, { requestId: "a2", type: "args", data: {
            key: "/bin/tool", name: "Tool", lastText: "--fast 'a b'", fixedArgs: ["--log", "x y"],
            preview: { commandLine: "/bin/tool --log 'x y' --fast 'a b'" } } });
        f.open();
        compare(f.title, "Arguments for Tool");
        const field = findChild(f.contentItem, "argsField");
        compare(field.text, "--fast 'a b'");
        compare(findChild(f.contentItem, "fixedArgs").text, "Always passed: --log 'x y'");
        compare(findChild(f.contentItem, "commandText").text, "/bin/tool --log 'x y' --fast 'a b'");
        f.run();
        const r = fake.callsOf("launcher.respond")[0];
        compare(JSON.stringify(r.args), JSON.stringify(["a2", "run", { text: "--fast 'a b'" }]));
    }

    function test_argsPreviewDebounced() {
        const f = make(argsComponent, { requestId: "a3", type: "args", data: { key: "/bin/tool", name: "Tool", lastText: "" } });
        launchFlow.activate("/bin/tool", null, { adhoc: { runMode: "terminal" } });
        f.open();
        const field = findChild(f.contentItem, "argsField");
        field.forceActiveFocus();
        field.text = "abc";
        field.textEdited();
        compare(fake.callsOf("launcher.preview").length, 0, "debounced");
        tryVerify(() => fake.callsOf("launcher.preview").length === 1, 1000);
        const p = fake.callsOf("launcher.preview")[0];
        compare(p.args[0], "/bin/tool");
        compare(p.args[1].argsText, "abc");
        compare(p.args[1].adhoc.runMode, "terminal", "the request's options");
    }

    function test_argsErrorGatesRun_data() {
        return [
            { tag: "quoting", error: "quoting", text: "A quote is not closed." },
            { tag: "meta", error: "meta", text: "Characters such as | ; & < > ( ) are not allowed here." }
        ];
    }

    function test_argsErrorGatesRun(data) {
        const f = make(argsComponent, { requestId: "a4", type: "args", data: { key: "/bin/tool", name: "Tool", lastText: "'open", error: data.error } });
        f.open();
        const error = findChild(f.contentItem, "argsError");
        verify(error.visible);
        compare(error.text, data.text);
        compare(findChild(f.contentItem, "argsField").text, "'open", "the text is kept");
        verify(!findChild(f.footer, "runButton").enabled);
        f.run();
        compare(fake.callsOf("launcher.respond").length, 0);
        f.argsError = "";
        verify(findChild(f.footer, "runButton").enabled);
    }

    // ---- ConfirmFlyout ----

    function test_confirmSingle() {
        const f = make(confirmComponent, { requestId: "c2", type: "confirm", data: {
            key: "/bin/tool", name: "Tool", argv: ["/bin/tool", "a b"], mode: "terminal", root: true, method: "pkexec",
            workingDir: "/tmp", warnings: [{ code: "N05", text: "Runs with extract-and-run" }] } });
        f.open();
        compare(f.title, "Run Tool?");
        compare(findChild(f.contentItem, "commandText").text, "/bin/tool 'a b'");
        compare(findChild(f.contentItem, "confirmMode").text, "In a terminal window");
        compare(findChild(f.contentItem, "confirmRoot").text, "As administrator with pkexec");
        compare(findChild(f.contentItem, "confirmWorkingDir").text, "/tmp");
        // the words of the settings
        const labels = shownTexts(f.contentItem);
        verify(labels.indexOf("Run mode:") !== -1);
        verify(labels.indexOf("Working folder:") !== -1);
        // The method id never reaches the text, and passwordless sudo asks for nothing
        f.data = Object.assign({}, f.data, { method: "sudo-nopasswd" });
        compare(findChild(f.contentItem, "confirmRoot").text, "As administrator with sudo without a password");
        f.run();
        compare(JSON.stringify(fake.callsOf("launcher.respond")[0].args.slice(0, 2)), JSON.stringify(["c2", "run"]));
        f.cancel();
        compare(fake.callsOf("launcher.cancel")[0].args[0], "c2");
    }

    // ---- ApproveNoPasswdFlyout ----

    function test_approveNew() {
        const f = make(approveComponent, { requestId: "a1", type: "approveNoPasswd", data: {
            key: "/home/u/x.sh", name: "Backup", reason: "new", program: "/home/u/x.sh", file: "/home/u/x.sh",
            commandLine: "/home/u/x.sh --all", copy: true, copySource: "/home/u/x.sh",
            copyPath: "/usr/local/libexec/superlaunchbox/adopted/u/x.sh-1", gui: false, terminal: false, method: "pkexec", blocker: "", error: "",
            folder: "/usr/local/libexec/superlaunchbox/adopted/u", environment: ["FOO=1", "XDG_CONFIG_HOME=/home/u/.config"],
            userVariables: ["XDG_CONFIG_HOME"], limits: ["CPU priority 5", "memory limit 100 MiB"] } });
        f.open();
        compare(f.title, "Approve Backup?");
        // everything the approval will hold: the folder, every variable, the limits
        compare(findChild(f.contentItem, "approveFolder").text, "/usr/local/libexec/superlaunchbox/adopted/u");
        compare(findChild(f.contentItem, "approveEnvironment").text, "FOO=1\nXDG_CONFIG_HOME=/home/u/.config");
        compare(findChild(f.contentItem, "approveLimits").text, "CPU priority 5, memory limit 100 MiB");
        const userVars = findChild(f.contentItem, "approveUserVariables");
        verify(userVars.visible);
        compare(userVars.type, "warning");
        verify(userVars.text.indexOf("XDG_CONFIG_HOME") !== -1);
        const lead = findChild(f.contentItem, "approveLead").text;
        verify(lead.indexOf("Approve Backup to start without a password") === 0);
        verify(lead.indexOf("asked for your password once now") !== -1);
        verify(lead.indexOf("after that it starts without asking") !== -1);
        compare(findChild(f.contentItem, "commandText").text, "/home/u/x.sh --all");
        const copy = findChild(f.contentItem, "approveCopy");
        verify(copy.visible);
        verify(copy.text.indexOf("will be stored as a protected copy") !== -1); // nothing is approved yet
        // the path on a line of its own, so it never breaks after "(/"
        compare(findChild(f.contentItem, "approveCopyPath").text, "/usr/local/libexec/superlaunchbox/adopted/u/x.sh-1");
        // honest about what other programs can still do
        const scope = findChild(f.contentItem, "approveScope").text;
        verify(scope.indexOf("will be approved") !== -1);
        verify(scope.indexOf("cannot use the approval to start anything else") !== -1);
        // and about what an approval cannot cover: files the program reads by itself
        const reads = findChild(f.contentItem, "approveReads");
        verify(reads.visible);
        compare(reads.text, "Approve only programs that do not read scripts or settings you can change, because those could be changed later without asking.");
        verify(!findChild(f.contentItem, "approveWindows").visible);
        verify(!findChild(f.contentItem, "approveTerminal").visible);
        compare(findChild(f.contentItem, "approveAsk").text, "pkexec asks for an administrator password in a system dialog.");
        verify(!findChild(f.contentItem, "approveBlocker").visible);
        verify(!findChild(f.contentItem, "approveError").visible);
        const button = findChild(f.footer, "approveButton");
        verify(button.visible);
        compare(button.text, "Approve and Run");
        button.clicked();
        compare(JSON.stringify(fake.callsOf("launcher.respond")[0].args.slice(0, 2)), JSON.stringify(["a1", "approve"]));
        findChild(f.footer, "cancelButton").clicked();
        compare(fake.callsOf("launcher.cancel")[0].args[0], "a1");
    }

    function test_approveChanged() {
        const f = make(approveComponent, { requestId: "a2", type: "approveNoPasswd", data: {
            key: "/usr/bin/tool", name: "Tool", reason: "changed", changed: "the arguments, the working folder", commandLine: "/usr/bin/tool -x",
            copy: false, gui: true, terminal: true, method: "run0", blocker: "", error: "Could not get administrator rights with run0." } });
        f.open();
        compare(f.title, "Tool changed");
        verify(findChild(f.contentItem, "approveLead").text.indexOf("(changed: the arguments, the working folder)") !== -1);
        verify(!findChild(f.contentItem, "approveCopy").visible);
        // a program with windows or in a terminal can be driven by other programs: said plainly
        const windows = findChild(f.contentItem, "approveWindows");
        verify(windows.visible);
        compare(windows.type, "warning");
        verify(windows.text.indexOf("could then do anything as administrator through it") !== -1);
        verify(findChild(f.contentItem, "approveTerminal").visible);
        verify(findChild(f.contentItem, "approveError").visible);
        compare(findChild(f.contentItem, "approveError").text, "Could not get administrator rights with run0.");
        compare(findChild(f.footer, "approveButton").text, "Try Again");
        // no variables of its own, no limits
        compare(findChild(f.contentItem, "approveEnvironment").text, "None of its own");
        verify(!findChild(f.contentItem, "approveLimits").visible);
        verify(!findChild(f.contentItem, "approveUserVariables").visible);
    }

    function test_approveBlocked() {
        const f = make(approveComponent, { requestId: "a3", type: "approveNoPasswd", data: {
            key: "/home/u/y.py", name: "Y", reason: "new", commandLine: "/home/u/venv/bin/python /home/u/y.py", copy: false, method: "pkexec",
            blocker: "/home/u/venv/bin/python, the program that starts it, can be changed without the administrator password.", error: "" } });
        f.open();
        const blocker = findChild(f.contentItem, "approveBlocker");
        verify(blocker.visible);
        compare(blocker.type, "error");
        verify(!findChild(f.contentItem, "approveAsk").visible);
        verify(!findChild(f.footer, "approveButton").visible);
        compare(findChild(f.footer, "cancelButton").text, "Close");
        // nothing above the error speaks of approving it
        compare(f.title, "Y cannot start without a password");
        verify(!findChild(f.contentItem, "approveLead").visible);
        verify(!findChild(f.contentItem, "approveScope").visible);
        verify(!findChild(f.contentItem, "approveReads").visible);
        verify(!findChild(f.contentItem, "approveCopy").visible);
    }

    // the first start of a program never approved as administrator: ONE dialog for both approvals
    function test_approveMergedRoot() {
        const f = make(approveComponent, { requestId: "a4", type: "approveNoPasswd", data: {
            key: "/home/u/x.sh", name: "Backup", reason: "new", rootApproval: true, program: "/home/u/x.sh", file: "/home/u/x.sh",
            commandLine: "/home/u/x.sh --all", copy: true, copySource: "/home/u/x.sh",
            copyPath: "/usr/local/libexec/superlaunchbox/adopted/u/x.sh-1", gui: false, terminal: false, method: "pkexec", blocker: "", error: "",
            folder: "/usr/local/libexec/superlaunchbox/adopted/u", environment: ["FOO=1"], userVariables: [], limits: [],
            findings: [{ code: "S12", severity: "info", args: ["info", "LD_PRELOAD"], text: "These variables are not passed to programs run as administrator: LD_PRELOAD." },
                       { code: "S38", severity: "block", args: ["/home/u/x.sh", "env"], text: "The command for x.sh has changed since you approved it. Changed: env." }],
            warnings: [{ code: "N05", text: "A plan warning." }] } });
        f.open();
        compare(f.title, "Allow Backup to start as administrator without a password?");
        compare(f.widthUnits, 28);
        const lead = findChild(f.contentItem, "approveLead").text;
        verify(lead.indexOf("Backup will run as administrator, so it can change anything on this computer.") === 0, lead);
        verify(lead.indexOf("asked for your password once now") !== -1);
        // what will run, as in the passwordless approval
        compare(findChild(f.contentItem, "commandText").text, "/home/u/x.sh --all");
        compare(findChild(f.contentItem, "approveFolder").text, "/usr/local/libexec/superlaunchbox/adopted/u");
        compare(findChild(f.contentItem, "approveEnvironment").text, "FOO=1");
        verify(findChild(f.contentItem, "approveCopy").visible);
        compare(findChild(f.contentItem, "approveCopyPath").text, "/usr/local/libexec/superlaunchbox/adopted/u/x.sh-1");
        // the root check's findings, Block first, and the plan's warnings under the command line
        const list = findChild(f.contentItem, "approveFindings");
        verify(list.visible);
        verify(findChild(f.contentItem, "approveFinding-S38"));
        verify(findChild(f.contentItem, "approveFinding-S12"));
        compare(f.findings[0].code, "S38");
        verify(shownTexts(f.contentItem).some(t => t.indexOf("A plan warning.") !== -1));
        verify(findChild(f.contentItem, "approveScope").visible);
        verify(findChild(f.contentItem, "approveReads").visible);
        compare(findChild(f.contentItem, "approveAsk").text, "pkexec asks for an administrator password in a system dialog.");
        // one decision: Approve and Run / Cancel
        const button = findChild(f.footer, "approveButton");
        verify(button.visible);
        compare(button.text, "Approve and Run");
        compare(findChild(f.footer, "cancelButton").text, "Cancel");
        button.clicked();
        compare(JSON.stringify(fake.callsOf("launcher.respond")[0].args.slice(0, 2)), JSON.stringify(["a4", "approve"]));
        // blocked: says only that, as for the passwordless approval alone
        f.data = Object.assign({}, f.data, { blocker: "Its working folder, /home/u, can be changed without the administrator password, so it cannot start without a password." });
        compare(f.title, "Backup cannot start without a password");
        verify(!findChild(f.contentItem, "approveLead").visible);
        verify(!findChild(f.contentItem, "approveFindings").visible);
        verify(!findChild(f.contentItem, "approveCopy").visible);
        verify(!shownTexts(f.contentItem).some(t => t.indexOf("A plan warning.") !== -1));
        verify(findChild(f.contentItem, "approveBlocker").visible);
        verify(!findChild(f.footer, "approveButton").visible);
        compare(findChild(f.footer, "cancelButton").text, "Close");
        // narrow: nothing wider than the flyout, the body still fills it
        f.data = Object.assign({}, f.data, { blocker: "" });
        f.widthUnits = 16;
        waitForRendering(f.contentItem);
        const body = findChild(f.contentItem, "approveBody");
        verify(body.contentWidth <= body.width + 1);
        verify(findChild(f.contentItem, "approveLead").width <= body.width + 1);
    }

    function test_infoNoPasswd() {
        fake.items.setProperty(0, "runAsRoot", true);
        fake.items.setProperty(0, "elevationMethod", "sudo-nopasswd");
        const sudoers = createTemporaryObject(sudoersComponent, testCase);
        sudoers.approvals = [{ id: "0123456789abcdef", key: "/bin/tool", name: "Tool", approvedMs: 1700000000000 },
                             { id: "fedcba9876543210", key: "/other", name: "Other", approvedMs: 1 }];
        const f = make(infoComponent, { mode: "item", key: "/bin/tool", sudoers: sudoers });
        f.open();
        verify(sudoers.calls.some(c => c[0] === "refresh"), "read again when opened");
        const line = findChild(f.contentItem, "infoNoPasswd");
        verify(line.visible);
        verify(findChild(f.contentItem, "infoNoPasswdText").text.indexOf("Approved to start without a password") === 0);
        const remove = findChild(f.contentItem, "infoRemoveNoPasswd");
        verify(remove.visible);
        remove.clicked();
        compare(JSON.stringify(sudoers.calls.filter(c => c[0] === "removeApproval")), JSON.stringify([["removeApproval", "0123456789abcdef"]]));
        // not approved yet: said, nothing to remove
        sudoers.approvals = [];
        verify(findChild(f.contentItem, "infoNoPasswdText").text.indexOf("Not approved to start without a password yet") === 0);
        verify(!remove.visible);
        // "any program" chosen: no approval needed
        sudoers.helperMode = "any";
        verify(findChild(f.contentItem, "infoNoPasswdText").text.indexOf("\"Any program\" is chosen") !== -1);
        // sudo still asks: the item keeps the method and does not start
        const elevators = fake.tools.elevators;
        fake.tools.elevators = [{ id: "sudo-nopasswd", available: false, reason: "S43" }];
        verify(findChild(f.contentItem, "infoNoPasswdText").text.indexOf("The program does not start until it is set up") !== -1);
        fake.tools.elevators = elevators;
        // another method: no such line
        f.close();
        fake.items.setProperty(0, "elevationMethod", "pkexec");
        const g = make(infoComponent, { mode: "item", key: "/bin/tool", sudoers: sudoers });
        g.open();
        verify(!findChild(g.contentItem, "infoNoPasswd").visible);
    }

    function test_confirmBatch_data() {
        return [
            { tag: "parallel", data: { mode: "parallel", members: [{ key: "/bin/tool", name: "Tool", root: false, mode: "detached" }, { key: "/home/u/x.sh", name: "X", root: true, mode: "terminal" }], method: "pkexec" },
              title: "Run 2 items?", modeText: "All at once", root: true },
            { tag: "sequential stop", data: { mode: "sequential", stopOnFailure: true, members: [{ key: "/bin/tool", name: "Tool" }] },
              title: "Run 1 item?", modeText: "One after another, stopping at the first failure", root: false },
            { tag: "chain", data: { name: "Morning", mode: "sequential", stopOnFailure: false, members: [] },
              title: "Morning", modeText: "One after another", root: false }
        ];
    }

    function test_confirmBatch(data) {
        const f = make(confirmComponent, { requestId: "c3", type: "batchConfirm", data: data.data });
        f.open();
        compare(f.title, data.title);
        compare(findChild(f.contentItem, "batchMode").text, data.modeText);
        compare(findChild(f.contentItem, "batchRootLine").visible, data.root);
        if (data.root) {
            compare(findChild(f.contentItem, "batchRootLine").text, "You will be asked for administrator access once, with pkexec.");
            // One sudo -n session for the batch asks nothing
            f.data = Object.assign({}, f.data, { method: "sudo-nopasswd" });
            compare(findChild(f.contentItem, "batchRootLine").text, "The programs run as administrator with sudo without a password. A program that is not approved yet to start without a password is not started: start it on its own once to approve it.");
            // "Any program" chosen: nothing waits for an approval
            const sudoers = createTemporaryObject(sudoersComponent, testCase);
            sudoers.helperMode = "any";
            f.sudoers = sudoers;
            compare(findChild(f.contentItem, "batchRootLine").text, "The programs run as administrator with sudo without a password.");
        }
    }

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

    /// The footer has its own row below the (scrolling) body.
    function checkFooterBelowBody(f, tag) {
        const frame = f.host.frameLoader.item;
        const body = findChild(f.contentItem, "confirmBody");
        verify(body !== null && body.clip, tag);
        const bodyBottom = body.mapToItem(frame, 0, body.height).y;
        const footerTop = f.footer.mapToItem(frame, 0, 0).y;
        verify(footerTop >= bodyBottom - 0.5, tag + ": the buttons are below the body (" + footerTop + " < " + bodyBottom + ")");
        verify(frame.height <= f.maxHeightUnits * Kirigami.Units.gridUnit + 0.5, tag + ": at most maxHeightUnits high");
    }

    // Warnings given as codes or {code, text} show their text, never a code or "[object Object]".
    function test_confirmWarningTexts() {
        const f = make(confirmComponent, { requestId: "c4", type: "confirm", data: {
            key: "/bin/tool", name: "Tool", argv: ["/bin/tool"], mode: "detached", root: true, method: "kdesu",
            warnings: [{ code: "N13", text: "Warning thirteen" }, "N05", { code: "N05" }] } });
        f.open();
        const texts = shownTexts(f.contentItem);
        compare(texts.filter(x => x.indexOf("[object Object]") !== -1 || x.indexOf("Unknown note") !== -1 || x === "N05"), []);
        verify(texts.indexOf("Warning thirteen") !== -1);
        checkFooterBelowBody(f, "confirm");
    }

    // With administrator members and a long list: the list scrolls, the footer keeps its row.
    function test_confirmBatchLayout() {
        const members = [];
        for (let i = 0; i < 40; ++i) {
            members.push({ key: "/bin/tool", name: "Tool " + i, root: i % 3 === 0, mode: "terminal" });
        }
        const f = make(confirmComponent, { requestId: "c5", type: "batchConfirm", data: { mode: "sequential", stopOnFailure: true, members: members, method: "pkexec" } });
        f.open();
        waitForRendering(f.host.frameLoader.item);
        verify(findChild(f.contentItem, "batchRootLine").visible);
        checkFooterBelowBody(f, "batch");
    }

    // ---- SingleInstanceFlyout ----

    function test_singleInstance() {
        const f = make(singleComponent, { requestId: "s1", type: "singleInstance", data: { key: "/bin/tool", name: "Tool", runId: "r9", state: "running", startMs: Date.now() } });
        f.open();
        verify(findChild(f.contentItem, "singleText").text.indexOf("Tool is already running") === 0);
        compare(f.defaultButton().objectName, "restartButton");
        findChild(f.footer, "stopButton").clicked();
        compare(fake.callsOf("runs.stop")[0].args[0], "r9");
        compare(fake.callsOf("launcher.cancel")[0].args[0], "s1");
        findChild(f.footer, "showLogButton").clicked();
        compare(fake.callsOf("launcher.respond")[0].args[1], "showLog");
        verify(launchFlow.logFlyout, "the log is opened by the flyout");
        compare(launchFlow.logFlyout.runId, "r9");
        findChild(f.footer, "restartButton").clicked();
        compare(fake.callsOf("launcher.respond")[1].args[1], "restart");
    }

    // ---- InfoFlyout ----

    function test_infoItem() {
        const f = make(infoComponent, { mode: "item", key: "/bin/tool" });
        f.open();
        compare(f.title, "Tool");
        verify(findChild(f.contentItem, "infoHeader").visible);
        compare(findChild(f.contentItem, "infoName").text, "Tool");
        compare(findChild(f.contentItem, "infoPath").text, "/bin/tool");
        compare(findChild(f.contentItem, "infoMode").text, "In the background");
        // The mode and the count are two different rows, named so that neither reads as the other
        compare(findChild(f.contentItem, "infoModeLabel").text, "Run mode:");
        compare(findChild(f.contentItem, "infoRunsLabel").text, "Number of runs:");
        verify(findChild(f.footer, "editButton").visible);
        findChild(f.footer, "historyButton").clicked();
        verify(launchFlow.historyFlyout);
        findChild(f.footer, "showOutputButton").clicked();
        compare(fake.callsOf("showLog")[0].args[0], "/bin/tool");
        f.immutable = true;
        verify(!findChild(f.footer, "editButton").visible);
    }

    // The shortcut row: the holder of a taken shortcut is named; the state is asked for on opening.
    function test_infoShortcut() {
        fake.items.setProperty(0, "shortcut", "Meta+T");
        fake.items.setProperty(0, "shortcutState", "conflict");
        fake.items.setProperty(0, "shortcutConflict", "Overview (KWin)");
        fake.resetCalls();
        let f = make(infoComponent, { mode: "item", key: "/bin/tool" });
        f.open();
        compare(fake.callsOf("refreshShortcutStates").length, 1);
        compare(findChild(f.contentItem, "infoShortcut").text, "Meta+T, used by Overview (KWin)");
        fake.items.setProperty(0, "shortcutConflict", "");
        f.refreshRow();
        compare(findChild(f.contentItem, "infoShortcut").text, "Meta+T (taken by another program)");
    }

    function test_infoSafetySection() {
        fake.items.setProperty(0, "runAsRoot", true);
        fake.items.setProperty(0, "elevationMethod", "pkexec");
        fake.items.setProperty(0, "signature", "signer-changed");
        const f = make(infoComponent, { mode: "item", key: "/bin/tool" });
        f.open();
        compare(findChild(f.contentItem, "infoMode").text, "In the background, as administrator with pkexec");
        verify(findChild(f.contentItem, "infoApproval").visible);
        compare(fake.callsOf("rootApproval").length > 0, true);
        compare(findChild(f.contentItem, "infoSignature").text, "Signed with a different key");
        compare(fake.callsOf("signatures.details").length > 0, true);
        verify(!findChild(f.contentItem, "infoProtectedCopy").visible, "no protected copy");
        verify(findChild(f.contentItem, "infoRootSetup").text.indexOf("Running programs as administrator is") === 0);
        f.close();
        // An item that runs its protected copy says so, and what it means for the original.
        fake.rootApprovalsData = [{ key: "/bin/tool", adoptedPath: "/usr/libexec/superlaunchbox/adopted/u/tool-1", adoptedSize: 10 }];
        const g = make(infoComponent, { mode: "item", key: "/bin/tool" });
        g.open();
        const copy = findChild(g.contentItem, "infoProtectedCopy");
        verify(copy.visible);
        verify(copy.text.indexOf("/usr/libexec/superlaunchbox/adopted/u/tool-1") !== -1);
        verify(copy.text.indexOf("update the copy") !== -1);
        fake.rootApprovalsData = [];
    }

    // The approval is read again when it changes: Remove shows its effect at once.
    function test_infoRemoveApproval() {
        fake.items.setProperty(0, "runAsRoot", true);
        fake.answers.rootApproval = { state: "approved", approvedMs: 1700000000000 };
        fake.rootApprovalsData = [{ key: "/bin/tool", adoptedPath: "/usr/libexec/superlaunchbox/adopted/u/tool-1", adoptedSize: 10 }];
        const f = make(infoComponent, { mode: "item", key: "/bin/tool" });
        f.open();
        const remove = findChild(f.contentItem, "revokeButton");
        verify(remove.visible);
        verify(shownTexts(f.contentItem).some(t => t.indexOf("Approved to run as administrator on") === 0));
        remove.clicked();
        compare(fake.callsOf("revokeRoot")[0].args[0][0], "/bin/tool");
        fake.answers.rootApproval = {};
        fake.rootApprovalsData = [];
        fake.trustChanged();
        verify(!remove.visible);
        verify(shownTexts(f.contentItem).indexOf("Not approved to run as administrator yet") !== -1);
        verify(!findChild(f.contentItem, "infoProtectedCopy").visible);
    }

    // A reason is a sentence, never SignatureChecker's id; "valid" says what was checked.
    function test_infoSignature_data() {
        return [
            { tag: "gpg missing", state: "error", details: { reason: "gpg-missing" }, label: "Signature could not be checked",
              reason: "gpg, the program that checks signatures, is not installed.", note: false },
            { tag: "exit code", state: "error", details: { reason: "probe-exit-3" }, label: "Signature could not be checked",
              reason: "The signature could not be read from the file.", note: false },
            { tag: "unknown reason", state: "error", details: { reason: "future-reason" }, label: "Signature could not be checked", reason: "", note: false },
            { tag: "valid", state: "valid", details: { fingerprint: "ABCD", reason: "" }, label: "Signed, and the contents match the signature", reason: "", note: true }
        ];
    }

    function test_infoSignature(data) {
        fake.items.setProperty(0, "signature", data.state);
        fake.answers.signatureDetails = data.details;
        const f = make(infoComponent, { mode: "item", key: "/bin/tool" });
        f.open();
        compare(findChild(f.contentItem, "infoSignature").text, data.label);
        const reason = findChild(f.contentItem, "infoSignatureReason");
        compare(reason.visible, data.reason !== "");
        compare(reason.text, data.reason);
        const note = findChild(f.contentItem, "infoSignatureKeyNote");
        compare(note.visible, data.note);
        verify(note.text.indexOf("does not show who made it") !== -1);
    }

    function test_infoFix_data() {
        return [
            { tag: "E03", code: "E03", key: "/bin/tool", text: "Make Executable and Run", call: "makeExecutable" },
            { tag: "E04", code: "E04", key: "/bin/tool", text: "Edit Item…" },
            { tag: "E07", code: "E07", key: "/bin/tool", text: "Edit Item…" },
            { tag: "E13", code: "E13", key: "/bin/tool", text: "Edit Item…" },
            { tag: "E15", code: "E15", key: "/bin/tool", text: "Edit Item…" },
            { tag: "E05 without hint", code: "E05", key: "/bin/tool", text: "" },
            { tag: "E09", code: "E09", key: "/bin/tool", text: "Configure…" },
            { tag: "E16", code: "E16", key: "", text: "Configure…" },
            { tag: "E01 added file", code: "E01", key: "/home/u/x.sh", text: "Remove from Widget", call: "store.removeExtraFile" },
            { tag: "E01 watched folder", code: "E01", key: "/bin/tool", text: "" },
            { tag: "R05", code: "R05", key: "/bin/tool", text: "Show Output", call: "showLog" },
            { tag: "R17", code: "R17", key: "/bin/tool", text: "Try Again", call: "launcher.launch" },
            { tag: "S01", code: "S01", key: "/bin/tool", text: "Details…" },
            { tag: "R14", code: "R14", key: "/bin/tool", text: "" }
        ];
    }

    function test_infoFix(data) {
        const f = make(infoComponent, { mode: "error", key: data.key, code: data.code, text: "Something failed" });
        f.open();
        compare(findChild(f.contentItem, "errorText").text, "Something failed");
        const button = findChild(f.footer, "fixButton");
        compare(button.visible, data.text !== "");
        if (data.text === "") {
            return;
        }
        compare(button.text, data.text);
        button.clicked();
        if (data.call) {
            compare(fake.callsOf(data.call).length, 1, data.call);
        }
        if (data.code === "S01") {
            compare(f.mode, "item");
        }
    }

    function test_infoErrorTitle() {
        const f = make(infoComponent, { mode: "error", key: "", code: "R01", text: "x" });
        compare(f.title, "Super Launchbox");
        compare(f.iconName, "dialog-error");
    }

    // ---- RunningFlyout ----

    function runRow(extra) {
        return Object.assign({ runId: "r1", itemKey: "/bin/tool", itemName: "Tool", icon: "", state: "running", root: false,
                               startMs: Date.now() - 5000, endMs: 0, mainExited: false, processCount: 1, exitCode: -1,
                               outcome: "", outcomeText: "", step: 0, stepCount: 0, canStop: true, canDismiss: false, errorText: "" }, extra || {});
    }

    function test_running() {
        fake.runs.model.append(runRow({ runId: "r1" }));
        fake.runs.model.append(runRow({ runId: "r2", state: "stopping" }));
        fake.runs.model.append(runRow({ runId: "r3", state: "finished", outcome: "failed", outcomeText: "Failed (error code 3)", canStop: false, canDismiss: true, endMs: Date.now() }));
        fake.runs.model.append(runRow({ runId: "r4", mainExited: true, processCount: 2, exitCode: 0, stepCount: 3, step: 2, root: true }));
        fake.runs.runningCount = 3;
        fake.runs.finishedCount = 1;
        fake.batches.batches = [{ batchId: "b1", name: "Morning", total: 3, done: 1, failed: 1 }];
        const f = make(runningComponent, {});
        f.open();
        tryVerify(() => ["r1", "r2", "r3", "r4"].every(id => findChild(f.contentItem, "run-" + id) !== null));
        const r1 = findChild(f.contentItem, "run-r1");
        compare(findChild(r1, "runState").text, "Running");
        findChild(r1, "stopRunButton").clicked();
        compare(fake.callsOf("runs.stop")[0].args[0], "r1");
        const r2 = findChild(f.contentItem, "run-r2");
        verify(findChild(r2, "killRunButton").visible);
        verify(!findChild(r2, "stopRunButton").visible);
        findChild(r2, "killRunButton").clicked();
        compare(fake.callsOf("runs.kill")[0].args[0], "r2");
        const r3 = findChild(f.contentItem, "run-r3");
        verify(findChild(r3, "runOutcome").visible);
        findChild(r3, "dismissRunButton").clicked();
        compare(fake.callsOf("runs.dismiss")[0].args[0], "r3");
        findChild(r3, "runOutputButton").clicked();
        verify(launchFlow.logFlyout);
        const r4 = findChild(f.contentItem, "run-r4");
        compare(findChild(r4, "mainExited").text, "The program itself has ended, but 2 programs it started are still running.");
        const batch = findChild(f.contentItem, "batch-b1");
        verify(batch);
        findChild(batch, "stopBatchButton").clicked();
        compare(fake.callsOf("batches.stopBatch")[0].args[0], "b1");
        findChild(f.footer, "stopAllButton").clicked();
        compare(fake.callsOf("runs.stopAll").length, 1);
        findChild(f.footer, "clearFinishedButton").clicked();
        compare(fake.callsOf("runs.dismissFinished")[0].args[0], "");
        verify(!findChild(f.contentItem, "runsEmpty").visible);
    }

    function test_runningEmpty() {
        const f = make(runningComponent, {});
        f.open();
        verify(findChild(f.contentItem, "runsEmpty").visible);
        compare(findChild(f.contentItem, "runsEmpty").text, "Nothing is running.");
        verify(!findChild(f.footer, "stopAllButton").enabled);
    }

    // ---- HistoryFlyout ----

    function historyRow(extra) {
        return Object.assign({ runId: "h1", key: "/bin/tool", name: "Tool", itemKind: "elf", mode: "detached", root: false, method: "",
                               startMs: new Date(2026, 9, 18, 10, 0).getTime(), endMs: 0, durationMs: 1500, outcome: "success",
                               outcomeClass: "success", exitCode: 0, signal: 0, detail: "", argv: ["/bin/tool"], extraArgs: [],
                               logPath: "/tmp/h1.log", logExists: true, journalId: "", batchId: "", chainId: "", parentRunId: "",
                               reattached: false, desktopAction: "" }, extra || {});
    }

    function test_historyRows() {
        fakeHistory.append(historyRow({ runId: "h1" }));
        fakeHistory.append(historyRow({ runId: "h2", startMs: new Date(2026, 9, 18, 9, 0).getTime() }));
        fakeHistory.append(historyRow({ runId: "h3", startMs: new Date(2026, 9, 17, 9, 0).getTime(), outcome: "failed", exitCode: 1 }));
        const f = make(historyComponent, { itemKey: "", historyModel: fakeHistory });
        f.open();
        compare(f.title, "History");
        verify(findChild(f.contentItem, "stepsBox").visible);
        const list = findChild(f.contentItem, "historyList");
        tryVerify(() => list.itemAtIndex(2) !== null);
        verify(findChild(list.itemAtIndex(0), "dayHeader").visible);
        verify(!findChild(list.itemAtIndex(1), "dayHeader").visible, "same day");
        verify(findChild(list.itemAtIndex(2), "dayHeader").visible, "new day");
        f.showOutput(fakeHistory.get(0));
        verify(launchFlow.logFlyout);
        compare(launchFlow.logFlyout.extraSource.logPath, "/tmp/h1.log");
        f.runAgain(historyRow({ extraArgs: ["-v"] }));
        const req = fake.callsOf("requestLaunch")[0];
        compare(req.args[0], "/bin/tool");
        compare(req.args[1].source, "history");
        compare(JSON.stringify(req.args[1].args), JSON.stringify(["-v"]));
        f.runAgain(historyRow({ extraArgs: [] }));
        compare(fake.callsOf("requestLaunch")[1].args[1].args, undefined);
        compare(fake.callsOf("requestLaunch")[1].args[1].desktopAction, undefined, "not a launcher");
        // a launcher runs the same entry again: the action of that run, or its main entry
        f.runAgain(historyRow({ key: "/apps/ed.desktop", itemKind: "desktop", desktopAction: "new-private-window" }));
        compare(fake.callsOf("requestLaunch")[2].args[1].desktopAction, "new-private-window");
        f.runAgain(historyRow({ key: "/apps/ed.desktop", itemKind: "desktop", desktopAction: "" }));
        compare(fake.callsOf("requestLaunch")[3].args[1].desktopAction, "");
    }

    function test_historyOneItem() {
        fakeHistory.append(historyRow({}));
        const f = make(historyComponent, { itemKey: "/bin/tool", historyModel: fakeHistory });
        f.open();
        compare(f.title, "Tool");
        verify(!findChild(f.contentItem, "stepsBox").visible);
        compare(fake.callsOf("history.stats")[0].args[0], "/bin/tool");
        verify(findChild(f.footer, "deleteLogsButton").visible);
        f.deleteLogs();
        verify(launchFlow.smallFlyout);
        launchFlow.smallFlyout.accept();
        compare(fake.callsOf("logs.clearLogs")[0].args[0], "/bin/tool");
        f.clearHistory();
        launchFlow.smallFlyout.accept();
        compare(fake.callsOf("history.clear")[0].args[0], "/bin/tool");
    }

    function test_historyEmpty() {
        let f = make(historyComponent, { itemKey: "", historyModel: fakeHistory, cfg: { historyEnabled: false } });
        f.open();
        compare(findChild(f.contentItem, "historyEmpty").text, "History is turned off in the settings.");
        f = make(historyComponent, { itemKey: "", historyModel: fakeHistory, cfg: { historyEnabled: true } });
        compare(findChild(f.contentItem, "historyEmpty").text, "No runs recorded yet.");
        f.clearHistory();
        launchFlow.smallFlyout.accept();
        compare(fake.callsOf("history.clearAll").length, 1);
    }

    // A filter without matches does not deny the runs there are, and they can still be cleared.
    function test_historyFilterWithoutMatches_data() {
        return [
            { tag: "one item", itemKey: "/bin/tool", stats: { count: 20 }, records: 0, filter: "failure", text: "No failed runs.", clear: true },
            { tag: "all items", itemKey: "", stats: {}, records: 20, filter: "success", text: "No successful runs.", clear: true },
            { tag: "nothing recorded", itemKey: "", stats: {}, records: 0, filter: "failure", text: "No failed runs.", clear: false }
        ];
    }

    function test_historyFilterWithoutMatches(data) {
        fake.answers.historyStats = data.stats;
        fake.history.recordCount = data.records;
        const f = make(historyComponent, { itemKey: data.itemKey, historyModel: fakeHistory, outcomeFilter: data.filter });
        f.open();
        const empty = findChild(f.contentItem, "historyEmpty");
        verify(empty.visible);
        compare(empty.text, data.text);
        compare(empty.explanation, "");
        compare(findChild(f.footer, "clearHistoryButton").enabled, data.clear);
        f.outcomeFilter = "all";
        compare(empty.text, "No runs recorded yet.");
        verify(empty.explanation !== "");
    }

    function test_historySummaryFollowsStats() {
        fake.answers.historyStats = { count: 12, failureCount: 3, avgDurationMs: 4000 };
        fakeHistory.append(historyRow({}));
        const f = make(historyComponent, { itemKey: "/bin/tool", historyModel: fakeHistory });
        f.open();
        const summary = findChild(f.contentItem, "historySummary");
        compare(summary.text, "12 runs · 3 failed · average 4 s");
        fake.answers.historyStats = { count: 13, failureCount: 3, avgDurationMs: 4000 };
        fake.history.statsChanged(["/other"]);
        compare(summary.text, "12 runs · 3 failed · average 4 s");
        fake.history.statsChanged(["/bin/tool"]);
        compare(summary.text, "13 runs · 3 failed · average 4 s");
        // Clear History…: the store reports every key
        fake.answers.historyStats = {};
        fakeHistory.clear();
        fake.history.statsChanged([]);
        verify(!summary.visible);
        verify(!findChild(f.footer, "clearHistoryButton").enabled);
    }

    // ---- LogFlyout ----

    // The box names the run whose lines are shown, also after the list was rebuilt.
    function test_logSourceBoxKeepsChoice() {
        fake.runs.model.append(runRow({ runId: "r2", logPath: "/tmp/r2.log", startMs: 2000 }));
        fake.runs.model.append(runRow({ runId: "r1", logPath: "/tmp/r1.log", startMs: 1000 }));
        const f = make(logComponent, { key: "/bin/tool", runId: "", tail: fakeTail });
        f.open();
        const box = findChild(f.contentItem, "sourceBox");
        compare(box.currentIndex, 0);
        box.currentIndex = 1;               // what a click in the list does
        box.activated(1);
        compare(f.source.runId, "r1");
        fake.runs.model.setProperty(0, "state", "finished");
        fake.runs.runFinished("r2", "/bin/tool", "success", 0);
        compare(f.source.runId, "r1", "the chosen run stays");
        compare(box.currentIndex, 1);
        // a newer run moves the chosen one down
        fake.runs.model.append(runRow({ runId: "r3", logPath: "/tmp/r3.log", startMs: 3000 }));
        fake.runs.runAdded("r3", "/bin/tool");
        compare(f.source.runId, "r1");
        compare(box.currentIndex, 2);
    }

    // The run counts as viewed only while the panel popup is open.
    function test_logViewingEndsWithThePopup() {
        fake.runs.model.append(runRow({ runId: "r1", logPath: "/tmp/r1.log" }));
        if (launchFlow.logFlyout) {
            launchFlow.logFlyout.close();   // of an earlier test: it views a run of its own
        }
        plasmoidItem.expanded = true;
        const f = make(logComponent, { inPopup: true, key: "/bin/tool", runId: "", tail: fakeTail });
        f.open();
        compare(launchFlow.viewingRunId, "r1");
        plasmoidItem.expanded = false;      // the popup window closed: the flyout inside stays "visible"
        verify(f.visible);
        compare(launchFlow.viewingRunId, "");
        fake.runs.runStateChanged("r1", "stopping");
        compare(launchFlow.viewingRunId, "", "a rebuild behind the closed popup views nothing");
        plasmoidItem.expanded = true;
        compare(launchFlow.viewingRunId, "r1");
        f.close();
        compare(launchFlow.viewingRunId, "");
    }

    // Dragging the scroll bar up stops the scrolling to new lines, dragging it down starts it again.
    function test_logScrollBarStopsFollowing() {
        fake.runs.model.append(runRow({ runId: "r1", logPath: "/tmp/r1.log" }));
        const f = make(logComponent, { inPopup: true, key: "/bin/tool", runId: "", tail: fakeTail });
        activateWindow();
        f.open();
        tryVerify(() => f.host.opened);
        for (let i = 0; i < 200; ++i) {
            fakeTail.append({ line: "line " + i, meta: false });
        }
        const view = findChild(f.contentItem, "logLines");
        const bar = findChild(view, "lineScrollBar");
        waitForRendering(view);
        fakeTail.linesAppended(0, 199);
        tryVerify(() => view.contentHeight > view.height && view.atYEnd);
        const x = bar.width / 2;
        mousePress(bar, x, bar.height - 8);
        verify(bar.pressed);
        mouseMove(bar, x, bar.height / 2);
        mouseMove(bar, x, bar.height / 3);
        verify(!view.atYEnd);
        const during = view.contentY;
        fakeTail.append({ line: "new", meta: false });
        fakeTail.linesAppended(200, 200);
        wait(20);
        verify(Math.abs(view.contentY - during) < 50, "nothing moves under the pointer");
        mouseRelease(bar, x, bar.height / 3);
        const at = view.contentY;
        fakeTail.append({ line: "newer", meta: false });
        fakeTail.linesAppended(201, 201);
        wait(20);
        verify(Math.abs(view.contentY - at) < 50, "the line being read stays");
        verify(!view.atYEnd);
        mousePress(bar, x, bar.height / 3);
        mouseMove(bar, x, bar.height - 20);
        mouseMove(bar, x, bar.height + 50);
        mouseRelease(bar, x, bar.height + 50);
        verify(view.atYEnd);
        fakeTail.append({ line: "last", meta: false });
        fakeTail.linesAppended(202, 202);
        tryVerify(() => view.atYEnd);
    }

    function test_logSources() {
        fake.runs.model.append(runRow({ runId: "r1", logPath: "/tmp/r1.log", journalId: "", mode: "detached", startMs: 2000 }));
        fake.runs.model.append(runRow({ runId: "r2", itemKey: "/other", logPath: "/tmp/r2.log", startMs: 3000 }));
        fake.runs.model.append(runRow({ runId: "r0", state: "finished", logPath: "/tmp/r0.log", outcome: "success", outcomeText: "Succeeded", startMs: 1000 }));
        const f = make(logComponent, { key: "/bin/tool", runId: "", tail: fakeTail,
                                       extraSource: { runId: "h9", logPath: "/tmp/h9.log", journalId: "", startMs: 500 } });
        f.open();
        compare(f.sources.length, 3, "this key's runs and the history source");
        compare(f.sources[0].runId, "r1", "newest first");
        compare(f.source.runId, "r1", "the active source is selected");
        compare(fakeTail.path, "/tmp/r1.log");
        compare(fakeTail.follow, true);
        compare(fakeTail.hideMeta, true);
        compare(launchFlow.viewingRunId, "r1");
        f.currentIndex = 1;
        compare(fakeTail.path, "/tmp/r0.log");
        compare(fakeTail.follow, false);
        compare(launchFlow.viewingRunId, "r0");
        f.close();
        compare(launchFlow.viewingRunId, "");
    }

    function test_logSelectsRequestedRun() {
        fake.runs.model.append(runRow({ runId: "r1", logPath: "/tmp/r1.log", startMs: 2000 }));
        fake.runs.model.append(runRow({ runId: "r0", state: "finished", logPath: "/tmp/r0.log", startMs: 1000 }));
        const f = make(logComponent, { key: "/bin/tool", runId: "r0", tail: fakeTail });
        f.open();
        compare(f.source.runId, "r0");
    }

    function test_logLines() {
        fake.runs.model.append(runRow({ runId: "r1", logPath: "/tmp/r1.log" }));
        const f = make(logComponent, { key: "/bin/tool", runId: "", tail: fakeTail });
        f.open();
        const lines = findChild(f.contentItem, "logLines");
        verify(lines.visible);
        fakeTail.append({ line: "# header", meta: true });
        fakeTail.append({ line: "<b>hello</b>", meta: false });
        fakeTail.linesAppended(0, 1);
        tryVerify(() => lines.itemAtIndex(1) !== null);
        compare(lines.itemAtIndex(1).text, "<b>hello</b>");
        compare(lines.itemAtIndex(1).textFormat, Text.PlainText);
        verify(!findChild(f.contentItem, "loadEarlierButton").visible);
        fakeTail.truncated = true;
        verify(findChild(f.contentItem, "loadEarlierButton").visible);
        findChild(f.contentItem, "loadEarlierButton").clicked();
        compare(fakeTail.loadEarlierCalls, 1);
        findChild(f.contentItem, "copyAllButton").clicked();
        compare(fake.callsOf("copyText")[0].args[0], "# header\n<b>hello</b>");
        findChild(f.contentItem, "headerButton").toggle();
        findChild(f.contentItem, "headerButton").toggled();
        compare(fakeTail.hideMeta, false);
        findChild(f.contentItem, "stopButton").clicked();
        compare(fake.callsOf("runs.stop")[0].args[0], "r1");
        findChild(f.contentItem, "openEditorButton").clicked();
        compare(fake.callsOf("openFile")[0].args[0], "/tmp/r1.log");
        findChild(f.contentItem, "clearButton").clicked();
        compare(fakeTail.clearCalls, 1);
    }

    // A readable source without lines says so instead of showing a blank pane.
    function test_logNoLines() {
        fake.runs.model.append(runRow({ runId: "r1", logPath: "/tmp/r1.log", startMs: 2000 }));
        fake.runs.model.append(runRow({ runId: "r0", state: "finished", logPath: "/tmp/r0.log", startMs: 1000 }));
        const f = make(logComponent, { key: "/bin/tool", runId: "", tail: fakeTail });
        f.open();
        verify(findChild(f.contentItem, "logLines").visible);
        const empty = findChild(f.contentItem, "noLinesMessage");
        verify(empty.visible);
        compare(empty.text, "No output yet.");
        f.currentIndex = 1;
        compare(empty.text, "This run printed nothing.");
        fakeTail.append({ line: "hello", meta: false });
        verify(!empty.visible);
        findChild(f.contentItem, "clearButton").clicked();
        fakeTail.clear();
        verify(empty.visible);
        compare(empty.text, "The view was cleared.", "a finished run prints nothing more");
        f.currentIndex = 0;
        compare(empty.text, "No output yet.");
        findChild(f.contentItem, "clearButton").clicked();
        compare(empty.text, "The view was cleared. New output appears here.");
        // the run ends: the view is still the cleared one, not a run without output
        fake.runs.model.setProperty(0, "state", "finished");
        fake.runs.runFinished("r1", "/bin/tool", "success", 0);
        compare(empty.text, "The view was cleared.");
    }

    function test_logMessages_data() {
        return [
            { tag: "no sources", rows: [], error: "", text: "Nothing recorded yet. The output of a run appears here, unless it ran in a terminal window." },
            { tag: "terminal", rows: [{ runId: "r1", mode: "terminal", logPath: "", journalId: "" }], error: "", text: "This run was in a terminal window, so its output was shown there and not saved." },
            { tag: "not recorded", rows: [{ runId: "r1", mode: "detached", logPath: "", journalId: "" }], error: "", text: "The output of this run was not saved (its settings say “Not saved”)." },
            { tag: "missing", rows: [{ runId: "r1", logPath: "/tmp/x.log" }], error: "missing", text: "The log file no longer exists." },
            { tag: "permission", rows: [{ runId: "r1", logPath: "/tmp/x.log" }], error: "permission", text: "The log file cannot be read." },
            { tag: "journalctl", rows: [{ runId: "r1", logPath: "", journalId: "slb-x" }], error: "journalctl", text: "This output is in the system log, but the program that reads it (journalctl) is not installed." }
        ];
    }

    function test_logMessages(data) {
        for (const r of data.rows) {
            fake.runs.model.append(runRow(r));
        }
        fakeTail.errorText = data.error;
        const f = make(logComponent, { key: "/bin/tool", runId: "", tail: fakeTail });
        f.open();
        const message = findChild(f.contentItem, "logMessage");
        verify(message.visible);
        compare(message.text, data.text);
        verify(!findChild(f.contentItem, "logLines").visible);
    }

    function test_logJournalSource() {
        fake.runs.model.append(runRow({ runId: "r1", logPath: "", journalId: "slb-abc" }));
        const f = make(logComponent, { key: "/bin/tool", runId: "", tail: fakeTail });
        f.open();
        compare(fakeTail.path, "");
        compare(fakeTail.journalId, "slb-abc");
    }

    function test_logRebuildsOnRunChanges() {
        const f = make(logComponent, { key: "/bin/tool", runId: "", tail: fakeTail });
        f.open();
        compare(f.sources.length, 0);
        fake.runs.model.append(runRow({ runId: "r7", logPath: "/tmp/r7.log" }));
        fake.runs.runAdded("r7", "/bin/tool");
        compare(f.sources.length, 1);
        fake.runs.runAdded("r8", "/other");
        compare(f.sources.length, 1);
    }

    Component {
        id: spyComponent
        SignalSpy {}
    }
}
