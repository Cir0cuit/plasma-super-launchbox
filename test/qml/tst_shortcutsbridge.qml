// SPDX-License-Identifier: GPL-2.0-or-later
//
// ShortcutsBridge with a FakeInstance and the real ShortcutManager of the .shortcuts module, which
// has no session bus here and so registers nothing (test_nothingRegistered): changes made in System
// Settings are collected and written together, also when the bridge ends before the write is due; an
// instance that asks for fresh states reaches ShortcutManager.refresh() without a warning.

import QtQuick
import QtTest

import io.github.cir0cuit.superlaunchbox.core

import "fakes"

TestCase {
    id: testCase
    name: "ShortcutsBridge"

    Component {
        id: instanceComponent
        FakeInstance {
            instanceToken: "abcd1234"
            shortcutEntries: [{ key: "/a", itemId: "aaaaaaaaaaaa", name: "A", sequence: "Meta+F1", present: true },
                              { key: "/b", itemId: "bbbbbbbbbbbb", name: "B", sequence: "Meta+F2", present: true }]
        }
    }

    // In init(), where a skip holds for the test function that follows; one in initTestCase()
    // would skip the first function only and let the others fail on the missing module.
    function init() {
        if (ModuleInfo.builtModules.indexOf("shortcuts") === -1) {
            skip("the .shortcuts module was not built");
        }
        failOnWarning(/ShortcutsBridge/);
    }

    function setup() {
        const inst = createTemporaryObject(instanceComponent, testCase);
        const component = Qt.createComponent(Qt.resolvedUrl("../../package/contents/ui/ShortcutsBridge.qml"));
        compare(component.status, Component.Ready, component.errorString());
        const bridge = component.createObject(testCase, { instance: inst });
        verify(bridge !== null);
        return { inst: inst, bridge: bridge };
    }

    function test_nothingRegistered() {
        const t = setup();
        verify(!t.bridge.available);
        compare(t.bridge.token, "abcd1234");
        t.bridge.destroy();
    }

    function test_swapIsOneWrite() {
        const t = setup();
        t.bridge.shortcutChanged("/a", "Meta+F2");
        wait(20); // System Settings reports the second item a moment later
        t.bridge.shortcutChanged("/b", "Meta+F1");
        compare(t.inst.callsOf("store.setShortcuts").length, 0);
        tryVerify(() => t.inst.callsOf("store.setShortcuts").length === 1);
        compare(t.inst.callsOf("store.setShortcuts")[0].args, [{ "/a": "Meta+F2", "/b": "Meta+F1" }]);
        // The next change starts a new collection; "" is a cleared shortcut.
        t.bridge.shortcutChanged("/a", "");
        tryVerify(() => t.inst.callsOf("store.setShortcuts").length === 2);
        compare(t.inst.callsOf("store.setShortcuts")[1].args, [{ "/a": "" }]);
        compare(t.inst.callsOf("store.setOverrideField").length, 0);
        t.bridge.destroy();
    }

    function test_writtenWhenTheBridgeEnds() {
        const t = setup();
        t.bridge.shortcutChanged("/a", "Meta+F3");
        t.bridge.destroy();
        tryVerify(() => t.inst.callsOf("store.setShortcuts").length === 1, 150, "without waiting for the timer");
    }

    function test_refreshRequest() {
        const t = setup();
        t.inst.shortcutStatesRefreshRequested();
        t.bridge.destroy();
    }
}
