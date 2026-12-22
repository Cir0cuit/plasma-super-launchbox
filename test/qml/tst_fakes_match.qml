// SPDX-License-Identifier: GPL-2.0-or-later
//
// The QML fakes match the C++ types: every property, invokable and signal that the SLB classes
// declare exists in FakeInstance.qml at the matching place, and the fake declares nothing else
// except its documented helpers. The real members come from the meta-objects of the built module
// (slbTestMeta, test/qml/quicktest_main.cpp); nothing is instantiated.

import QtQuick
import QtTest

import io.github.cir0cuit.superlaunchbox.core

import "fakes"

TestCase {
    name: "FakesMatch"

    FakeInstance {
        id: fake
    }

    // Fake-only members of the root (the call log, the answers and the row helpers).
    readonly property var helpers: ["calls", "record", "resetCalls", "callsOf", "answers", "roleDefaults", "setItems", "rowFor", "rootApprovalsData"]

    function objectAt(path) {
        let obj = fake;
        if (path === "") {
            return obj;
        }
        for (const part of path.split(".")) {
            obj = obj[part];
        }
        return obj;
    }

    function test_members_data() {
        return [
            { tag: "LaunchboxInstance", path: "", type: "SLB::LaunchboxInstance" },
            { tag: "store", path: "store", type: "SLB::ItemStore" },
            { tag: "model", path: "model", type: "SLB::ItemModel" },
            { tag: "items", path: "items", type: "SLB::ItemFilterModel" },
            { tag: "tools", path: "tools", type: "SLB::ToolProbe" },
            { tag: "login", path: "login", type: "SLB::LoginManager" },
            { tag: "runs", path: "runs", type: "SLB::RunTracker" },
            { tag: "runs.model", path: "runs.model", type: "SLB::RunModel" },
            { tag: "launcher", path: "launcher", type: "SLB::Launcher" },
            { tag: "batches", path: "batches", type: "SLB::BatchRunner" },
            { tag: "history", path: "history", type: "SLB::HistoryStore" },
            { tag: "logs", path: "logs", type: "SLB::LogStore" },
            { tag: "safety", path: "safety", type: "SLB::SafetyChecker" },
            { tag: "notifier", path: "notifier", type: "SLB::Notifier" },
            { tag: "signatures", path: "signatures", type: "SLB::SignatureChecker" }
        ];
    }

    function test_members(data) {
        const real = slbTestMeta.members(data.type);
        verify(real.found, data.type + " is not known to the built module");
        const obj = objectAt(data.path);
        verify(obj !== null && obj !== undefined, "FakeInstance has no '" + data.path + "'");
        const realNames = real.properties.concat(real.methods, real.signals);
        for (const name of realNames) {
            verify(name in obj, data.type + "::" + name + " is missing in FakeInstance" + (data.path ? "." + data.path : ""));
        }
        // Nothing extra: the fake's own declarations are C++ members, implicit change signals of
        // declared properties, or (root only) the documented helpers.
        const own = slbTestMeta.declaredMembers(obj);
        const extra = own.properties.concat(own.methods, own.signals).filter(name => {
            if (realNames.indexOf(name) !== -1) {
                return false;
            }
            if (name.endsWith("Changed") && own.properties.indexOf(name.slice(0, -7)) !== -1) {
                return false;
            }
            return !(data.path === "" && helpers.indexOf(name) !== -1);
        });
        compare(extra, [], "FakeInstance" + (data.path ? "." + data.path : "") + " declares members " + data.type + " does not have");
    }
}
