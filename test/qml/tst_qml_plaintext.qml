// SPDX-License-Identifier: GPL-2.0-or-later
//
// Plain text everywhere: an item whose name, comment and version are
// `<b>x</b><img src="file:///etc/passwd">&amp;` must show literally in every delegate, its tooltip,
// the tab bar, the menus and every flyout. The check walks the item trees and requires every text
// element that shows the hostile string to use plain text; tooltip texts are plain (or escaped where
// the tooltip cannot be switched to plain text). The editor window's title is checked in
// tst_itemeditor.

import QtQuick
import QtTest

import "../../package/contents/ui"
import "../../package/contents/ui/views"
import "../../package/contents/ui/bars"
import "../../package/contents/ui/flyouts"
import "../../package/contents/ui/menus"
import "fakes"

TestCase {
    id: testCase
    name: "QmlPlainText"
    width: 640
    height: 480
    visible: true
    when: windowShown

    readonly property string evil: "<b>x</b><img src=\"file:///etc/passwd\">&amp;"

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
        id: viewComponent
        LaunchboxView {
            width: 640
            height: 480
            instance: fake
            flow: launchFlow
            plasmoidItem: plasmoidItem
            immutable: false
        }
    }

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.setItems([{ key: "/bin/" + evil, name: evil, comment: evil, path: "/bin/" + evil, relPath: evil, kind: "shell",
                         folderLabel: evil, folderId: "extra", runCount: 1, lastStartMs: Date.now() - 1000, lastOutcome: "failed",
                         findings: [] }]);
        fake.model.tabs = [{ id: "all", type: "all", name: "All", icon: "", count: 1, editable: false },
                           { id: "group:g", type: "group", name: evil, icon: "tag", count: 1, editable: true }];
        fake.store.groups = [{ id: "g", name: evil, icon: "tag" }];
        fake.resetCalls();
    }

    function chain(item) {
        const out = [];
        for (let p = item; p; p = p.parent) {
            out.push(String(p).replace(/\(0x[0-9a-f]+\)/, "") + (p.objectName ? "#" + p.objectName : ""));
        }
        return out.join(" < ");
    }

    /// Every item under `root` that shows `evil` must be plain text. Returns the number checked.
    function checkTree(root) {
        let checked = 0;
        const visit = item => {
            if (!item) {
                return;
            }
            if (item.text !== undefined && typeof item.text === "string" && item.text.indexOf("<img") >= 0
                    && item.textFormat !== undefined) {
                compare(item.textFormat, Text.PlainText, "plain text: " + chain(item));
                checked++;
            }
            const kids = item.children || [];
            for (let i = 0; i < kids.length; ++i) {
                visit(kids[i]);
            }
            if (item.contentItem && item.contentItem !== item && kids.indexOf(item.contentItem) < 0) {
                visit(item.contentItem);
            }
        };
        visit(root);
        return checked;
    }

    function test_delegates_data() {
        return [{ tag: "grid", mode: "grid" }, { tag: "tiles", mode: "tiles" }, { tag: "list", mode: "list" }];
    }

    function test_delegates(data) {
        const view = createTemporaryObject(viewComponent, testCase, { cfg: { viewMode: data.mode, showTabs: true } });
        tryVerify(() => view.itemArea.view !== null && view.itemArea.view.itemAtIndex(0) !== null);
        const delegate = view.itemArea.view.itemAtIndex(0);
        verify(checkTree(delegate) >= 1);
        compare(findChild(delegate, "nameLabel").text, evil, "shown literally");
        // tooltip: plain text where the tooltip supports it, escaped otherwise
        const tip = delegate.toolTip;
        if ("textFormat" in tip) {
            compare(tip.textFormat, Text.PlainText);
            compare(tip.mainText, evil);
        } else {
            verify(tip.mainText.indexOf("<img") < 0);
        }
        verify(delegate.behaviour.tooltipSubText().indexOf(evil) >= 0, "the comment line as given (shown as plain text)");
        // the tab bar
        checkTree(view.groupTabs);
    }

    function test_flyouts() {
        launchFlow.showInfo("/bin/" + evil);
        verify(launchFlow.infoFlyout);
        compare(launchFlow.infoFlyout.title, evil);
        verify(checkTree(launchFlow.infoFlyout.host.mainItem) >= 2);

        fake.launcher.interactionRequested("q1", "confirm", { requestId: "q1", type: "confirm", key: "/bin/" + evil, name: evil,
                                                              argv: ["/bin/" + evil], workingDir: evil, warnings: [{ code: "N01", text: evil }] });
        const confirm = launchFlow.interactionFlyouts["q1"];
        verify(checkTree(confirm.host.mainItem) >= 3);

        fake.launcher.interactionRequested("q2", "safety", { requestId: "q2", type: "safety", key: "/bin/" + evil, name: evil, canRun: true,
                                                             findings: [{ code: "S04", severity: "warning", args: ["/bin/" + evil], text: evil }], actions: [] });
        const safety = launchFlow.interactionFlyouts["q2"];
        tryVerify(() => findChild(safety.contentItem, "findingText") !== null);
        verify(checkTree(safety.host.mainItem) >= 2);

        fake.launcher.interactionRequested("q3", "args", { requestId: "q3", type: "args", key: "/bin/" + evil, name: evil, lastText: evil,
                                                           fixedArgs: [evil], preview: { commandLine: evil } });
        verify(checkTree(launchFlow.interactionFlyouts["q3"].host.mainItem) >= 2);

        fake.launcher.interactionRequested("q4", "singleInstance", { requestId: "q4", type: "singleInstance", key: "/bin/" + evil, name: evil, runId: "r", startMs: 0 });
        verify(checkTree(launchFlow.interactionFlyouts["q4"].host.mainItem) >= 1);

        for (const id of ["q1", "q2", "q3", "q4"]) {
            fake.launcher.interactionClosed(id);
        }
        launchFlow.infoFlyout.close();
    }

    function test_menus() {
        const menu = launchFlow.openItemMenu("/bin/" + evil, anchorItem, 0, 0);
        verify(menu);
        // names from files are marked plain: LaunchFlow doubles "&" so the QMenu shows them literally
        fake.items.setProperty(0, "desktopActions", []);
        const groups = menu.entries().find(e => e.id === "groups");
        const g = groups.children.find(e => e.id === "group:g");
        compare(g.text, evil);
        compare(g.plain, true);
    }
}
