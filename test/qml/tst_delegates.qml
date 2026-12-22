// SPDX-License-Identifier: GPL-2.0-or-later
//
// Grid, tile and list delegates: name and icon (override name/icon arrive through the roles), the
// running badge (icon, count, kept-open terminal, pulsing states), the outcome label of a failed
// last run, the administrator badge, the problem badge per severity (info none, warning,
// error/block) and signature, the configuration switches showRunningBadge / showSafetyBadges,
// inline badges for small icons, hidden rows dimmed, the run-state texts, tooltip lines and the
// accessible description. Uses FakeInstance and a real LaunchFlow; nothing is launched.

import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

import "../../package/contents/ui"
import "../../package/contents/ui/views"
import "fakes"

TestCase {
    id: testCase
    name: "Delegates"
    width: 600
    height: 400
    visible: true
    when: windowShown

    // FakeInstance with its own call log (`log`); FakeInstance's `calls` does not notify either.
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
    }

    QtObject {
        id: plasmoidItem
        property bool expanded: false
        property var fullRepresentationItem: null
        property var compactRepresentationItem: null
    }

    LaunchFlow {
        id: launchFlow
        instance: fake
        plasmoidItem: plasmoidItem
        popupMenus: false
        inPanel: false
        immutable: false
        cfg: ({})
    }

    Component {
        id: gridComponent
        GridDelegate {}
    }
    Component {
        id: tileComponent
        TileDelegate {}
    }
    Component {
        id: listComponent
        ListDelegate {}
    }
    Component {
        id: iconComponent
        ItemIcon {}
    }

    function init() {
        failOnWarning(/contents\/ui\//);
        fake.resetCalls();
    }

    // The roles the delegates declare.
    readonly property var delegateRoles: ["key", "name", "comment", "path", "relPath", "kind", "isChain", "isLink", "iconSource",
        "iconFallback", "hidden", "pinned", "selected", "running", "runningCount", "runState", "runAsRoot", "mode", "lastOutcome",
        "lastExitCode", "lastStartMs", "severity", "blocked", "findings", "signature", "untrustedLauncher", "chainMissingSteps", "shortcut"]

    function make(component, roles, extra) {
        const all = Object.assign({}, fake.roleDefaults, { key: "/bin/x", name: "X", path: "/bin/x" }, roles || {});
        const props = { instance: fake, flow: launchFlow, index: 0, cfg: ({}) };
        for (const r of delegateRoles) {
            props[r] = all[r];
        }
        Object.assign(props, extra || {});
        const d = createTemporaryObject(component, testCase, props);
        verify(d !== null, "delegate created");
        return d;
    }

    function badgeSlots(d) {
        return d.itemIcon.badges.map(b => b.slot);
    }

    function badge(d, slot) {
        return d.itemIcon.badge(slot);
    }

    function test_names_data() {
        return [{ tag: "grid", c: gridComponent }, { tag: "tiles", c: tileComponent }, { tag: "list", c: listComponent }];
    }

    function test_names(data) {
        const d = make(data.c, { name: "Backup", iconSource: "document-save" });
        const label = findChild(d, "nameLabel");
        verify(label);
        compare(label.text, "Backup");
        compare(label.textFormat, Text.PlainText);
        compare(d.Accessible.name, "Backup");
        compare(findChild(d, "itemIconImage").source, "document-save");
    }

    function test_iconFallback() {
        const d = make(gridComponent, { iconSource: "", iconFallback: "text-x-script" });
        compare(findChild(d, "itemIconImage").source, "text-x-script");
    }

    function test_runningBadge() {
        let d = make(gridComponent, { running: true, runningCount: 1, runState: "running" }, { iconPx: 48 });
        verify(badge(d, "running"));
        compare(badge(d, "running").icon, "media-playback-start");
        compare(badge(d, "running").count, 0);
        compare(badge(d, "running").pulsing, false);
        verify(findChild(d, "badge-running"));

        d = make(gridComponent, { running: true, runningCount: 3, runState: "running" }, { iconPx: 48 });
        compare(badge(d, "running").count, 3);

        d = make(gridComponent, { running: true, runningCount: 1, runState: "holding" }, { iconPx: 48 });
        compare(badge(d, "running").icon, "media-playback-pause");
        compare(badge(d, "running").colorRole, "neutralTextColor");

        for (const state of ["starting", "authorizing", "stopping"]) {
            d = make(gridComponent, { running: true, runningCount: 1, runState: state }, { iconPx: 48 });
            compare(badge(d, "running").pulsing, true, state);
        }

        d = make(gridComponent, { running: true, runningCount: 1, runState: "running" }, { iconPx: 48, cfg: { showRunningBadge: false } });
        compare(badge(d, "running"), null);
    }

    function test_rootBadge() {
        let d = make(gridComponent, { runAsRoot: true }, { iconPx: 48 });
        compare(badge(d, "root").icon, "object-locked");
        // always shown, whatever the switches say
        d = make(gridComponent, { runAsRoot: true }, { iconPx: 48, cfg: { showRunningBadge: false, showSafetyBadges: false } });
        verify(badge(d, "root"));
        d = make(gridComponent, { runAsRoot: false }, { iconPx: 48 });
        compare(badge(d, "root"), null);
    }

    // While the run badge pulses (any repaint of a sibling after the first frame), Kirigami.Icon
    // can be painted over the root badge. The badge must stay on top of the icon.
    function test_rootBadgeStaysOnTopWhilePulsing() {
        const props = { x: 20, y: 20, iconPx: 48, iconSource: "application-x-executable", running: true, runningCount: 1,
                        runState: "starting", runAsRoot: true };
        const both = createTemporaryObject(iconComponent, testCase, props);
        const plain = createTemporaryObject(iconComponent, testCase, Object.assign({}, props, { x: 100, running: false, runAsRoot: false }));
        verify(both && plain);
        const root = findChild(both, "badge-root");
        verify(root);
        wait(Math.max(300, Kirigami.Units.longDuration * 2)); // the pulse has repainted the run badge
        const img = grabImage(testCase);
        const px = (item, x, y) => { const p = item.mapToItem(testCase, x, y); return Qt.color(img.pixel(Math.round(p.x), Math.round(p.y))); };
        const at = { x: root.x + root.width * 0.8, y: root.y + root.height * 0.22 };
        const disc = Qt.color(root.backgroundColor);
        const shown = px(both, at.x, at.y);
        const icon = px(plain, at.x, at.y);
        const near = (c1, c2) => Math.abs(c1.r - c2.r) < 0.05 && Math.abs(c1.g - c2.g) < 0.05 && Math.abs(c1.b - c2.b) < 0.05;
        verify(!near(icon, disc), "the icon covers the sample point (" + icon + ")");
        verify(near(shown, disc), "root badge on top: " + shown + " vs " + disc);
    }

    function test_problemBadge_data() {
        return [
            { tag: "none", roles: {}, icon: "" },
            { tag: "info severity: no badge", roles: { severity: "info" }, icon: "" },
            { tag: "warning", roles: { severity: "warning" }, icon: "dialog-warning" },
            { tag: "error", roles: { severity: "error" }, icon: "dialog-error" },
            { tag: "block", roles: { severity: "block", blocked: true }, icon: "dialog-error" },
            { tag: "invalid signature", roles: { signature: "invalid" }, icon: "security-low" },
            { tag: "signer changed", roles: { signature: "signer-changed" }, icon: "security-low" },
            { tag: "unsigned is normal", roles: { signature: "unsigned" }, icon: "" },
            { tag: "untrusted launcher", roles: { untrustedLauncher: true }, icon: "dialog-warning" },
            { tag: "missing chain steps", roles: { chainMissingSteps: 2 }, icon: "dialog-warning" },
            { tag: "failed last run", roles: { lastOutcome: "failed", lastStartMs: 1000 }, icon: "emblem-error" },
            { tag: "failed but running", roles: { lastOutcome: "failed", running: true, runningCount: 1, runState: "running" }, icon: "" },
            { tag: "stopped is not a failure", roles: { lastOutcome: "stopped" }, icon: "" },
            { tag: "block wins over signature", roles: { blocked: true, severity: "block", signature: "invalid" }, icon: "dialog-error" }
        ];
    }

    function test_problemBadge(data) {
        const d = make(gridComponent, data.roles, { iconPx: 48 });
        const b = badge(d, "problem");
        compare(b ? b.icon : "", data.icon);
    }

    function test_safetySwitch() {
        let d = make(gridComponent, { severity: "warning" }, { iconPx: 48, cfg: { showSafetyBadges: false } });
        compare(badge(d, "problem"), null);
        d = make(gridComponent, { signature: "invalid" }, { iconPx: 48, cfg: { showSafetyBadges: false } });
        compare(badge(d, "problem"), null);
        // the failed-run badge follows showRunningBadge
        d = make(gridComponent, { lastOutcome: "failed" }, { iconPx: 48, cfg: { showSafetyBadges: false } });
        compare(badge(d, "problem").icon, "emblem-error");
        d = make(gridComponent, { lastOutcome: "failed" }, { iconPx: 48, cfg: { showRunningBadge: false } });
        compare(badge(d, "problem"), null);
    }

    function test_inlineBadgesForSmallIcons() {
        const d = make(listComponent, { runAsRoot: true, severity: "warning" }, { iconPx: 22 });
        verify(!d.itemIcon.badgesOnIcon);
        compare(findChild(d, "badge-root"), null);
        verify(findChild(d, "inlineBadge-root"));
        verify(findChild(d, "inlineBadge-problem"));
        const g = make(gridComponent, { runAsRoot: true }, { iconPx: 48 });
        verify(g.itemIcon.badgesOnIcon);
        verify(findChild(g, "badge-root"));
        compare(findChild(g, "inlineBadge-root"), null);
    }

    function test_hiddenDimmed() {
        compare(make(gridComponent, { hidden: true }).opacity, 0.5);
        compare(make(gridComponent, { hidden: false }).opacity, 1);
    }

    function test_tileStatusLine() {
        let d = make(tileComponent, { running: true, runningCount: 1, runState: "authorizing", comment: "c" });
        compare(findChild(d, "statusLabel").text, "Waiting for the administrator password…");
        d = make(tileComponent, { running: true, runningCount: 2, runState: "running" });
        compare(findChild(d, "statusLabel").text, "Running (2 instances)");
        d = make(tileComponent, { comment: "Backs up", relPath: "bin/x" });
        compare(findChild(d, "statusLabel").text, "Backs up");
        d = make(tileComponent, { comment: "", relPath: "bin/x" });
        compare(findChild(d, "statusLabel").text, "bin/x");
        d = make(tileComponent, { comment: "", relPath: "", kind: "appimage" });
        compare(findChild(d, "statusLabel").text, "AppImage");
    }

    function test_listRow() {
        let d = make(listComponent, { comment: "", path: launchFlow.homePath + "/bin/tool" });
        compare(findChild(d, "subtitleLabel").text, "~/bin/tool");
        d = make(listComponent, { running: true, runningCount: 1, runState: "stopping" });
        compare(findChild(d, "rightLabel").text, "Stopping…");
        d = make(listComponent, { lastStartMs: Date.now() - 3 * 60000, lastOutcome: "failed", lastExitCode: 2 });
        compare(findChild(d, "rightLabel").text, "Last run 3 minutes ago");
        verify(findChild(d, "lastOutcome").visible);
        compare(findChild(d, "inlineBadge-problem"), null, "the failure is shown once, beside the last-run text");
        compare(d.itemIcon.badge("problem"), null);
        // a more serious problem keeps its badge
        d = make(listComponent, { lastStartMs: Date.now() - 3 * 60000, lastOutcome: "failed", severity: "warning" });
        verify(findChild(d, "inlineBadge-problem"));
        compare(d.itemIcon.badge("problem").icon, "dialog-warning");
        d = make(listComponent, { lastStartMs: Date.now() - 3 * 60000, lastOutcome: "success" });
        verify(!findChild(d, "lastOutcome").visible);
    }

    function test_listHoverButtons() {
        const d = make(listComponent, { running: true, runningCount: 1, runState: "running" });
        const stop = findChild(d, "stopButton");
        verify(stop);
        stop.clicked();
        compare(fake.callsOf("runs.stopItem").length, 1);
        compare(fake.callsOf("runs.stopItem")[0].args[0], "/bin/x");
        const menuButton = findChild(d, "menuButton");
        menuButton.clicked();
        verify(launchFlow.currentMenu !== null);
        compare(launchFlow.currentMenu.key, "/bin/x");
    }

    function test_accessibleDescription() {
        const d = make(gridComponent, { running: true, runningCount: 1, runState: "running", runAsRoot: true, selected: true });
        const words = d.Accessible.description;
        verify(words.indexOf("running") >= 0, words);
        verify(words.indexOf("runs as administrator") >= 0, words);
        verify(words.indexOf("selected") >= 0, words);
        const failed = make(listComponent, { lastOutcome: "oom" });
        verify(failed.Accessible.description.indexOf("last run failed") >= 0);
    }

    function test_tooltipLines() {
        const d = make(gridComponent, { comment: "Does things", path: "/opt/x", shortcut: "Meta+X", lastStartMs: Date.now() - 120000,
                                        lastOutcome: "success", findings: [{ code: "S04", severity: "warning", args: ["/opt/x"], source: "safety" }] });
        const text = d.behaviour.tooltipSubText();
        const lines = text.split("\n");
        compare(lines[0], "Does things");
        compare(lines[1], "/opt/x");
        verify(lines[2].indexOf("Last run") === 0, lines[2]);
        verify(lines[3].indexOf("Shortcut: ") === 0, lines[3]);
        compare(lines.length, 5);
        compare(fake.callsOf("runs.outcomeText").length > 0, true);
    }

    function test_pulse() {
        const d = make(gridComponent, {}, { iconPx: 48 });
        d.itemIcon.pulse();
        // the animation runs (scale changes) and ends at 1
        tryCompare(findChild(d, "itemIconImage"), "scale", 1.0, 2000);
    }
}
