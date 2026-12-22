// SPDX-License-Identifier: GPL-2.0-or-later
//
// LaunchFlow: every interaction type opens its flyout, answers go to launcher.respond / cancel, a
// flyout that loses the focus does not cancel, interactionClosed destroys it, a reopened request
// reuses its flyout, unknown types are cancelled; activation options and requests from KRunner /
// shortcuts / notifications / history (skipConfirm dropped, same path); panel expansion first (and
// the desktop fallback with its notification); the popup closing rule after a launch, also for a
// chain (its batchStarted); a panel flyout's content is in the popup's window; failures open the
// error flyout; show-requests open the log / runs / history flyouts; a `safety` interaction
// without canRun offers no Run and with canRun shows the command line.

import QtQuick
import QtTest

import "../../package/contents/ui"
import "fakes"

TestCase {
    id: testCase
    name: "LaunchFlow"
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
        property var compactRepresentationItem: compactItem
        onExpandedChanged: if (testCase.followExpansion) viewItem.visible = expanded
    }

    property bool followExpansion: true

    Item {
        id: viewItem
        width: 400
        height: 300
        visible: true
        property var itemArea: null
    }
    Item {
        id: compactItem
        width: 20
        height: 20
    }

    LaunchFlow {
        id: launchFlow
        instance: fake
        plasmoidItem: plasmoidItem
        popupMenus: false
        inPanel: false
        immutable: false
        expandTimeoutMs: 150
        cfg: ({})
    }

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.setItems([{ key: "/bin/tool", name: "Tool", path: "/bin/tool" }]);
        launchFlow.inPanel = false;
        launchFlow.cfg = {};
        launchFlow.view = viewItem;
        viewItem.visible = true;
        plasmoidItem.expanded = false;
        followExpansion = true;
        fake.resetCalls();
    }

    function cleanup() {
        for (const id in launchFlow.interactionFlyouts) {
            fake.launcher.interactionClosed(id);
        }
        for (const f of [launchFlow.logFlyout, launchFlow.historyFlyout, launchFlow.runningFlyout, launchFlow.infoFlyout, launchFlow.smallFlyout]) {
            if (f) {
                f.close();
            }
        }
        tryVerify(() => !launchFlow.flyoutOpen);
    }

    function interact(id, type, extra) {
        const data = Object.assign({ requestId: id, type: type, key: "/bin/tool", name: "Tool", icon: "system-run" }, extra || {});
        fake.launcher.interactionRequested(id, type, data);
    }

    function test_flyoutPerType_data() {
        return [
            { tag: "singleInstance", type: "singleInstance", name: "SingleInstanceFlyout", extra: { runId: "r1", state: "running", startMs: 0 } },
            { tag: "safety", type: "safety", name: "SafetyFlyout", extra: { findings: [], canRun: true, actions: [] } },
            { tag: "batchSafety", type: "batchSafety", name: "SafetyFlyout", extra: { members: [], canRunRest: true } },
            { tag: "args", type: "args", name: "ArgsFlyout", extra: { lastArgs: [], lastText: "", fixedArgs: [], preview: {} } },
            { tag: "confirm", type: "confirm", name: "ConfirmFlyout", extra: { argv: ["/bin/tool"], mode: "detached" } },
            { tag: "batchConfirm", type: "batchConfirm", name: "ConfirmFlyout", extra: { members: [], mode: "parallel" } },
            { tag: "approveNoPasswd", type: "approveNoPasswd", name: "ApproveNoPasswdFlyout", extra: { reason: "new", commandLine: "/bin/tool", method: "pkexec" } },
            { tag: "approveNoPasswd with rootApproval", type: "approveNoPasswd", name: "ApproveNoPasswdFlyout",
              extra: { reason: "new", rootApproval: true, commandLine: "/bin/tool", method: "pkexec", findings: [], warnings: [] } }
        ];
    }

    function test_flyoutPerType(data) {
        interact("q1", data.type, data.extra);
        const f = launchFlow.interactionFlyouts["q1"];
        verify(f, "flyout created");
        compare(f.objectName, data.name);
        compare(f.requestId, "q1");
        compare(f.type, data.type);
        verify(f.visible);
        compare(f.inPopup, false);
    }

    function test_unknownTypeCancelled() {
        ignoreWarning(/unknown interaction type/);
        interact("q2", "telepathy", {});
        compare(launchFlow.interactionFlyouts["q2"], undefined);
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q2");
    }

    function test_answers() {
        interact("q3", "args", { lastText: "--fast", preview: {} });
        const f = launchFlow.interactionFlyouts["q3"];
        findChild(f.footer, "runButton").clicked();
        const r = fake.callsOf("launcher.respond");
        compare(r.length, 1);
        compare(r[0].args[0], "q3");
        compare(r[0].args[1], "run");
        compare(r[0].args[2].text, "--fast");
        findChild(f.footer, "cancelButton").clicked();
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q3");
    }

    function test_escapeAndCloseCancel() {
        interact("q4", "confirm", { argv: ["/bin/tool"] });
        let f = launchFlow.interactionFlyouts["q4"];
        f.dismiss();                                  // Esc / close button
        compare(fake.callsOf("launcher.cancel").length, 1);
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q4");
        fake.launcher.interactionClosed("q4");
        // the close button of the frame
        interact("q5", "confirm", { argv: ["/bin/tool"] });
        f = launchFlow.interactionFlyouts["q5"];
        findChild(f.host.mainItem, "flyoutCloseButton").clicked();
        compare(fake.callsOf("launcher.cancel").length, 2);
        compare(fake.callsOf("launcher.cancel")[1].args[0], "q5");
    }

    function test_focusLossDoesNotCancel() {
        interact("q6", "args", { preview: {} });
        const f = launchFlow.interactionFlyouts["q6"];
        f.host.visible = false;                       // the dialog hid itself (window deactivated)
        verify(!f.visible);
        compare(fake.callsOf("launcher.cancel").length, 0);
        // the pending chip reopens it: the launcher re-emits the interaction, the flyout comes back
        interact("q6", "args", { preview: {}, lastText: "again" });
        compare(launchFlow.interactionFlyouts["q6"], f, "same flyout");
        verify(f.visible);
        compare(f.data.lastText, "again");
    }

    function test_interactionClosedDestroys() {
        interact("q7", "confirm", { argv: ["/bin/tool"] });
        verify(launchFlow.interactionFlyouts["q7"]);
        fake.launcher.interactionClosed("q7");
        compare(launchFlow.interactionFlyouts["q7"], undefined);
    }

    // Another way to run an item replaces its open question; the same way brings it back.
    function test_openQuestionAndOtherOptions_data() {
        return [
            { tag: "same", first: { adhoc: { runMode: "terminal" } }, second: { adhoc: { runMode: "terminal" } }, cancels: false },
            { tag: "plain click twice", first: undefined, second: undefined, cancels: false },
            { tag: "as administrator", first: undefined, second: { adhoc: { runAsRoot: true } }, cancels: true },
            { tag: "back to a plain click", first: { adhoc: { runMode: "terminal" } }, second: undefined, cancels: true }
        ];
    }

    function test_openQuestionAndOtherOptions(data) {
        launchFlow.activate("/bin/tool", null, data.first);
        fake.launcher.pending = [{ requestId: "q20", type: "args", key: "/bin/tool", name: "Tool" }];
        launchFlow.activate("/bin/tool", viewItem, data.second);
        const cancels = fake.callsOf("launcher.cancel");
        compare(cancels.length, data.cancels ? 1 : 0);
        if (data.cancels) {
            compare(cancels[0].args[0], "q20");
            verify(fake.log.findIndex(c => c.method === "launcher.cancel") < fake.log.map(c => c.method).lastIndexOf("launcher.launch"), "cancelled first");
        }
        compare(JSON.stringify(launchFlow.rememberedOptions("/bin/tool").adhoc), JSON.stringify((data.second || {}).adhoc));
        compare(fake.callsOf("launcher.launch").length, 2);
        fake.launcher.pending = [];
        launchFlow.endRequest("", "/bin/tool");
    }

    // The question of a batch member, or of another part of the widget, about the same item is not
    // the item's own: the Launcher does not bring it back, and cancelling it would end the batch.
    function test_foreignQuestionStays() {
        launchFlow.activate("/bin/tool", null, undefined);
        fake.launcher.pending = [{ requestId: "q30", type: "args", key: "/bin/tool", name: "Tool", foreign: true }];
        launchFlow.activate("/bin/tool", viewItem, { adhoc: { runMode: "terminal" } });
        compare(fake.callsOf("launcher.cancel").length, 0, "the batch's question stays");
        compare(JSON.stringify(launchFlow.rememberedOptions("/bin/tool").adhoc), JSON.stringify({ runMode: "terminal" }));
        // the item's own question behind a foreign one is still found
        fake.launcher.pending = [{ requestId: "q30", type: "safety", key: "/bin/tool", name: "Tool", foreign: true },
                                 { requestId: "q31", type: "args", key: "/bin/tool", name: "Tool", foreign: false }];
        launchFlow.activate("/bin/tool", viewItem, { adhoc: { runAsRoot: true } });
        compare(fake.callsOf("launcher.cancel").length, 1);
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q31");
        fake.launcher.pending = [];
        launchFlow.endRequest("", "/bin/tool");
    }

    // A batch the user cancelled ends without a code or a text: there is nothing to show.
    function test_cancelledBatchShowsNoError() {
        fake.batches.batchFailed("b1", "", "");
        wait(20);
        compare(launchFlow.infoFlyout, null);
        fake.batches.batchFailed("b2", "R13", "A batch can have at most 64 items.");
        tryVerify(() => launchFlow.infoFlyout !== null);
        compare(launchFlow.infoFlyout.mode, "error");
        compare(launchFlow.infoFlyout.text, "A batch can have at most 64 items.");
        launchFlow.infoFlyout.userClosed();
        tryVerify(() => launchFlow.infoFlyout === null);
    }

    function test_openQuestionFromOutside() {
        launchFlow.activate("/bin/tool", null, { adhoc: { runMode: "terminal" } });
        fake.launcher.pending = [{ requestId: "q21", type: "args", key: "/bin/tool", name: "Tool" }];
        fake.launchRequested("/bin/other", { source: "shortcut" });
        compare(fake.callsOf("launcher.cancel").length, 0, "another item's question stays");
        fake.launchRequested("/bin/tool", { source: "shortcut", activationToken: "tok" });
        compare(fake.callsOf("launcher.cancel")[0].args[0], "q21");
        // the same options from another source, with a token of its own, are the same request
        fake.launchRequested("/bin/tool", { source: "krunner", activationToken: "tok2" });
        compare(fake.callsOf("launcher.cancel").length, 1);
        compare(launchFlow.rememberedOptions("/bin/tool").activationToken, "tok", "what the open request holds");
        fake.launcher.pending = [];
        launchFlow.endRequest("", "/bin/tool");
        launchFlow.endRequest("", "/bin/other");
    }

    function test_notReady() {
        fake.ready = false;
        compare(launchFlow.activate("/bin/tool", null, undefined), "");
        fake.launchRequested("/bin/tool", { source: "krunner" });
        compare(fake.callsOf("launcher.launch").length, 0, "nothing before the instance is ready");
        fake.ready = true;
        launchFlow.activate("/bin/tool", null, undefined);
        compare(fake.callsOf("launcher.launch").length, 1);
    }

    function test_activateOptions() {
        launchFlow.activate("/bin/tool", null, { adhoc: { runMode: "terminal" }, skipConfirm: true, forcePrompt: true });
        const l = fake.callsOf("launcher.launch")[0];
        compare(l.args[0], "/bin/tool");
        compare(l.args[1].source, "ui");
        compare(l.args[1].adhoc.runMode, "terminal");
        compare(l.args[1].forcePrompt, true);
        compare(l.args[1].skipConfirm, undefined);
        compare(launchFlow.rememberedOptions("/bin/tool").adhoc.runMode, "terminal");
    }

    function test_requestsFromOutside_data() {
        return [
            { tag: "krunner", options: { source: "krunner", activationToken: "tok" } },
            { tag: "shortcut", options: { source: "shortcut" } },
            { tag: "notification", options: { source: "notification", skipConfirm: true } },
            { tag: "history", options: { source: "history", args: ["-v"] } }
        ];
    }

    function test_requestsFromOutside(data) {
        fake.launchRequested("/bin/tool", data.options);
        const l = fake.callsOf("launcher.launch");
        compare(l.length, 1);
        compare(l[0].args[0], "/bin/tool");
        const opts = l[0].args[1];
        compare(opts.source, data.options.source);
        compare(opts.skipConfirm, undefined, "skipConfirm from outside is dropped");
        if (data.options.args) {
            compare(JSON.stringify(opts.args), JSON.stringify(data.options.args));
        }
        if (data.options.activationToken) {
            compare(opts.activationToken, "tok");
        }
    }

    function test_panelExpandsFirst() {
        launchFlow.inPanel = true;
        viewItem.visible = false;
        plasmoidItem.expanded = false;
        fake.launchRequested("/bin/tool", { source: "krunner" });
        interact("q8", "args", { preview: {} });
        verify(plasmoidItem.expanded, "the popup is expanded first");
        tryVerify(() => launchFlow.interactionFlyouts["q8"] !== undefined);
        const f = launchFlow.interactionFlyouts["q8"];
        compare(f.inPopup, true, "inside the popup");
        verify(f.visible);
        // the frame is shown in the popup's window, not left in its Loader
        verify(f.host.frameLoader.item.Window.window, "the flyout's frame is in a window");
        compare(f.contentItem.Window.window, testCase.Window.window);
        compare(fake.callsOf("notifier.interactionWaiting").length, 0);
    }

    function test_panelFallback() {
        launchFlow.inPanel = true;
        followExpansion = false;
        viewItem.visible = false;
        interact("q9", "args", { preview: {} });
        verify(plasmoidItem.expanded);
        tryVerify(() => launchFlow.interactionFlyouts["q9"] !== undefined, 2000);
        const f = launchFlow.interactionFlyouts["q9"];
        compare(f.inPopup, false, "a desktop window");
        compare(f.visualParent, compactItem);
    }

    function test_popupClosesAfterLaunch() {
        launchFlow.inPanel = true;
        plasmoidItem.expanded = true;
        launchFlow.cfg = { closePopupOnLaunch: true };
        launchFlow.activate("/bin/tool", null, undefined);
        fake.launcher.launched("", "/bin/tool", ["r1"]);
        compare(plasmoidItem.expanded, false);
    }

    function test_popupStaysOpen_data() {
        return [
            { tag: "setting off", cfg: { closePopupOnLaunch: false }, source: "ui", flyout: false },
            { tag: "from krunner", cfg: { closePopupOnLaunch: true }, source: "krunner", flyout: false },
            { tag: "flyout open", cfg: { closePopupOnLaunch: true }, source: "ui", flyout: true }
        ];
    }

    function test_popupStaysOpen(data) {
        launchFlow.inPanel = true;
        plasmoidItem.expanded = true;
        launchFlow.cfg = data.cfg;
        if (data.flyout) {
            interact("q10", "confirm", { argv: [] });
            tryVerify(() => launchFlow.flyoutOpen);
        }
        if (data.source === "ui") {
            launchFlow.activate("/bin/tool", null, undefined);
        } else {
            fake.launchRequested("/bin/tool", { source: data.source });
        }
        fake.launcher.launched("", "/bin/tool", ["r1"]);
        compare(plasmoidItem.expanded, true);
    }

    // The Launcher ends a chain request without launched(); batchStarted of the chain's
    // batch stands in for it
    function test_chainStartedClosesPopup_data() {
        return [
            { tag: "from the view", source: "ui", batch: { batchId: "b1", chainId: "c1" }, closes: true, pulses: true },
            { tag: "from a shortcut", source: "shortcut", batch: { batchId: "b1", chainId: "c1" }, closes: false, pulses: true },
            { tag: "another chain", source: "ui", batch: { batchId: "b1", chainId: "c2" }, closes: false, pulses: false },
            { tag: "ad-hoc batch", source: "ui", batch: { batchId: "b1", chainId: "" }, closes: false, pulses: false }
        ];
    }

    function test_chainStartedClosesPopup(data) {
        fake.setItems([{ key: "/bin/tool", name: "Tool" }, { key: "chain:c1", name: "Morning", isChain: true }]);
        launchFlow.inPanel = true;
        plasmoidItem.expanded = true;
        launchFlow.cfg = { closePopupOnLaunch: true };
        const spy = createTemporaryObject(spyComponent, testCase, { target: launchFlow, signalName: "launchStarted" });
        if (data.source === "ui") {
            launchFlow.activate("chain:c1", null, undefined);
        } else {
            fake.launchRequested("chain:c1", { source: data.source });
        }
        fake.batches.batches = [data.batch];
        fake.batches.batchStarted("b1");
        compare(plasmoidItem.expanded, !data.closes);
        compare(spy.count, data.pulses ? 1 : 0);
        if (data.pulses) {
            compare(spy.signalArguments[0][0], "chain:c1");
            // the request has ended: a second start of the batch does nothing
            fake.batches.batchStarted("b1");
            compare(spy.count, 1);
        }
        fake.batches.batches = [];
        launchFlow.endRequest("", "chain:c1");
    }

    function test_launchedSignal() {
        const spy = createTemporaryObject(spyComponent, testCase, { target: launchFlow, signalName: "launchStarted" });
        fake.launcher.launched("x", "/bin/tool", ["r1"]);
        compare(spy.count, 1);
        compare(spy.signalArguments[0][0], "/bin/tool");
    }

    function test_failureShowsError() {
        fake.launcher.launchFailed("x", "/bin/tool", "E03", "Not executable");
        verify(launchFlow.infoFlyout);
        compare(launchFlow.infoFlyout.mode, "error");
        compare(launchFlow.infoFlyout.code, "E03");
        compare(launchFlow.infoFlyout.text, "Not executable");
        verify(launchFlow.infoFlyout.visible);
    }

    function test_failedFileOperation() {
        viewItem.visible = true; // init() may have collapsed the popup, which hides it
        const paths = ["/bin/tool"];
        // The view shows it (LaunchboxView, tst_itemarea).
        fake.fileOperationFailed("move", paths, "The folder /x does not exist.");
        compare(launchFlow.fileErrorText, "The folder /x does not exist.");
        compare(launchFlow.infoFlyout, null);
        launchFlow.fileErrorText = "";
        // The popup is closed: the error opens it.
        launchFlow.inPanel = true;
        plasmoidItem.expanded = false;
        fake.fileOperationFailed("open-url", ["https://example.org"], "No connection");
        tryVerify(() => launchFlow.infoFlyout !== null);
        verify(plasmoidItem.expanded);
        compare(launchFlow.infoFlyout.mode, "error");
        compare(launchFlow.infoFlyout.text, "No connection");
        compare(launchFlow.fileErrorText, "");
    }

    function test_failedMakeExecutableInTheFlyout() {
        viewItem.visible = true; // init() may have collapsed the popup, which hides it
        fake.launcher.launchFailed("x", "/bin/tool", "E03", "Not executable");
        const f = launchFlow.infoFlyout;
        verify(f.visible);
        f.runFix();
        verify(f.waitingForExecutable);
        fake.fileOperationFailed("make-executable", ["/bin/other"], "Cannot make /bin/other executable");
        verify(f.waitingForExecutable, "another file");
        launchFlow.fileErrorText = "";
        fake.fileOperationFailed("make-executable", ["/bin/tool"], "Cannot make /bin/tool executable");
        verify(!f.waitingForExecutable);
        verify(!f.executableTimer.running);
        compare(f.text, "Cannot make /bin/tool executable");
        compare(launchFlow.fileErrorText, "", "said once");
        // The flyout does not wait any more: the view says it.
        fake.fileOperationFailed("make-executable", ["/bin/tool"], "Again");
        compare(launchFlow.fileErrorText, "Again");
        launchFlow.fileErrorText = "";
        // The safety flyout shows it in its own error line.
        interact("q9", "safety", { findings: [], canRun: false, actions: ["make-executable"] });
        fake.fileOperationFailed("make-executable", ["/bin/tool"], "Read-only");
        compare(launchFlow.interactionFlyouts["q9"].actionError, "Read-only");
        compare(launchFlow.fileErrorText, "");
    }

    function test_showRequests() {
        fake.showLogRequested("/bin/tool", "r5");
        verify(launchFlow.logFlyout);
        compare(launchFlow.logFlyout.key, "/bin/tool");
        compare(launchFlow.logFlyout.runId, "r5");
        fake.showRunsRequested();
        verify(launchFlow.runningFlyout);
        verify(launchFlow.runningFlyout.visible);
        fake.showHistoryRequested("/bin/tool");
        verify(launchFlow.historyFlyout);
        compare(launchFlow.historyFlyout.itemKey, "/bin/tool");
    }

    function test_safetyWithoutCanRun() {
        interact("q11", "safety", { findings: [{ code: "S01", severity: "block", args: ["/bin/tool"], text: "Others can change it" }],
                                    canRun: false, actions: [], root: false });
        const f = launchFlow.interactionFlyouts["q11"];
        verify(!findChild(f.footer, "runButton").visible, "no Run without canRun");
        verify(!findChild(f.footer, "approveButton").visible);
        verify(findChild(f.footer, "cancelButton").visible);
        f.runAnyway();
        compare(fake.callsOf("launcher.respond").length, 0);
    }

    function test_safetyWithCanRunShowsCommand() {
        interact("q12", "safety", { findings: [{ code: "S04", severity: "warning", args: [], text: "Writable" }],
                                    canRun: true, actions: [], commandLine: "/bin/tool --x", warnings: [] });
        const f = launchFlow.interactionFlyouts["q12"];
        verify(findChild(f.contentItem, "safetyCommand").visible, "the command line replaces the confirmation (U4)");
        compare(findChild(f.contentItem, "commandText").text, "/bin/tool --x");
        verify(findChild(f.footer, "runButton").visible);
    }

    function test_destructionClosesEverything() {
        const flow2 = createTemporaryObject(flowComponent, testCase, {});
        flow2.view = viewItem;
        fake.launcher.interactionRequested("q13", "confirm", { requestId: "q13", type: "confirm", key: "/bin/tool", name: "Tool" });
        const f = flow2.interactionFlyouts["q13"];
        verify(f && f.visible);
        const holder = { flyout: f };
        flow2.destroy();
        tryVerify(() => !holder.flyout || holder.flyout.objectName !== "ConfirmFlyout", 2000, "the flyout is destroyed with the flow");
    }


    // ---- editors ----

    function test_editors() {
        launchFlow.editItem("/bin/tool", "root");
        tryVerify(() => launchFlow.editorWindows["/bin/tool"] !== undefined);
        const w = launchFlow.editorWindows["/bin/tool"];
        compare(w.key, "/bin/tool");
        compare(w.page, "root");
        compare(w.readOnly, false);
        compare(w.instance, fake);
        compare(w.flow, launchFlow);
        verify(w.visible);
        // a second request raises the same window and switches the page
        launchFlow.editItem("/bin/tool", "general");
        compare(launchFlow.editorWindows["/bin/tool"], w);
        compare(w.page, "general");
        w.close();
        tryVerify(() => launchFlow.editorWindows["/bin/tool"] === undefined);
        // chains open the chain editor; a new chain has the key ""
        launchFlow.editItem("chain:c1", "");
        tryVerify(() => launchFlow.editorWindows["chain:c1"] !== undefined);
        verify(String(launchFlow.editorWindows["chain:c1"]).indexOf("ChainEditorWindow") >= 0);
        launchFlow.editorWindows["chain:c1"].close();
        launchFlow.newChain();
        tryVerify(() => launchFlow.editorWindows[""] !== undefined);
        verify(String(launchFlow.editorWindows[""]).indexOf("ChainEditorWindow") >= 0);
        launchFlow.editorWindows[""].close();
    }

    function test_editorReadOnly() {
        launchFlow.immutable = true;
        launchFlow.editItem("/bin/tool", "");
        tryVerify(() => launchFlow.editorWindows["/bin/tool"] !== undefined);
        compare(launchFlow.editorWindows["/bin/tool"].readOnly, true);
        launchFlow.editorWindows["/bin/tool"].close();
        launchFlow.immutable = false;
        fake.store.readOnly = true;
        launchFlow.editItem("/bin/tool", "");
        tryVerify(() => launchFlow.editorWindows["/bin/tool"] !== undefined);
        compare(launchFlow.editorWindows["/bin/tool"].readOnly, true);
        launchFlow.editorWindows["/bin/tool"].close();
        fake.store.readOnly = false;
    }

    // ---- save as chain ----

    function test_saveChain() {
        fake.setItems([{ key: "/bin/tool", name: "Tool" }, { key: "chain:c1", name: "Morning", isChain: true }]);
        launchFlow.saveChain(["/bin/tool", "chain:c1"], "sequential", true);
        const f = launchFlow.smallFlyout;
        compare(f.objectName, "SaveChainFlyout");
        compare(findChild(f.contentItem, "chainNameField").text, "New Chain");
        verify(findChild(f.contentItem, "sequentialButton").checked);
        verify(findChild(f.contentItem, "stopOnFailureBox").visible);
        compare(findChild(f.contentItem, "parallelButton").text, "All at once");
        compare(findChild(f.contentItem, "stopOnFailureBox").text, "Stop at the first failure");
        f.save();
        const call = fake.callsOf("batches.saveAsChain")[0];
        compare(JSON.stringify(call.args), JSON.stringify([["/bin/tool", "chain:c1"], "New Chain", "sequential", true]));
        // the fake returns "": the R16 text is shown and the flyout stays open
        verify(findChild(f.contentItem, "saveChainError").visible);
        compare(fake.callsOf("launcher.codeText")[0].args[0], "R16");
        compare(JSON.stringify(fake.callsOf("launcher.codeText")[0].args[1]), JSON.stringify(["Morning"]));
        verify(f.visible);
        findChild(f.contentItem, "chainNameField").text = "";
        verify(!findChild(f.footer, "saveButton").enabled);
        f.close();
    }

    function test_saveChainInPanel() {
        // the desktop flyouts of earlier tests took the activation; the popup lives in this window
        testCase.Window.window.requestActivate();
        tryVerify(() => testCase.Window.active);
        launchFlow.inPanel = true;
        plasmoidItem.expanded = true;
        launchFlow.saveChain(["/bin/tool"], "parallel", true);
        const f = launchFlow.smallFlyout;
        verify(f.inPopup);
        tryVerify(() => f.host.opened);
        const field = findChild(f.contentItem, "chainNameField");
        verify(field.Window.window, "the flyout's content is in the popup's window");
        tryVerify(() => field.activeFocus, 1000, "the name field has the focus");
        mouseClick(findChild(f.footer, "saveButton"));
        compare(fake.callsOf("batches.saveAsChain").length, 1, "Save can be clicked");
        f.close();
    }

    // ---- text helpers ----

    function test_texts() {
        compare(launchFlow.agoText(Date.now()), "just now");
        compare(launchFlow.agoText(Date.now() - 2 * 3600000), "2 hours ago");
        compare(launchFlow.lastRunText(Date.now() - 86400000), "Last run 1 day ago");
        compare(launchFlow.durationText(61000), "1 min 1 s");
        compare(launchFlow.durationText(3725000), "1 h 2 min");
        compare(launchFlow.durationText(4000), "4 s");
        compare(launchFlow.durationText(-1), "");
        compare(launchFlow.runStateText("running", 3), "Running (3 instances)");
        compare(launchFlow.runStateText("holding", 1), "Finished, terminal open");
        compare(launchFlow.runStateText("", 1), "Running");
    }

    Component {
        id: flowComponent
        LaunchFlow {
            instance: fake
            plasmoidItem: plasmoidItem
            popupMenus: false
            inPanel: false
            immutable: false
            cfg: ({})
        }
    }

    Component {
        id: spyComponent
        SignalSpy {}
    }
}
