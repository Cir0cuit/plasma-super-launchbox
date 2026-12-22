// SPDX-License-Identifier: GPL-2.0-or-later
//
// The QML test runner itself (test/qml/quicktest_main.cpp):
//  * An implicitWidth binding loop located only in Plasma's PC3 ComboBox.qml (Plasma 6.8) is
//    logged as QINFO and does not trip failOnWarning(); the same loop in any other file, or one
//    that involves a binding of ours, still reaches QtTest as a warning.
//  * org.kde.plasma.plasmoid and .configuration import in every run, from libplasma or from
//    the runner's stand-ins (stubbedPlasmaModules(), on Plasma < 6.5), and behave alike: outside
//    plasmashell Plasmoid.* reads as undefined without a warning, and a ConfigModel counts its
//    categories.
// The fake files are created with Qt.createQmlObject under made-up URLs; nothing is installed.

import QtQuick
import QtTest

TestCase {
    id: testCase
    name: "Harness"

    readonly property string loopSource: "import QtQuick\nItem {\n    implicitWidth: implicitWidth + 1\n}\n"

    function makeAt(url) {
        const obj = Qt.createQmlObject(loopSource, testCase, url);
        verify(obj);
        obj.destroy();
    }

    function test_upstreamComboBoxLoopIsTolerated() {
        failOnWarning(/Binding loop/);
        const before = slbTestMeta.toleratedWarnings();
        makeAt("file:///nonexistent/qml/org/kde/plasma/components/ComboBox.qml");
        verify(slbTestMeta.toleratedWarnings() > before, "the loop was seen and tolerated");
    }

    function test_otherLoopsStillWarn_data() {
        return [
            { tag: "package file", url: "file:///nonexistent/package/contents/ui/flyouts/LogFlyout.qml" },
            { tag: "other upstream control", url: "file:///nonexistent/qml/org/kde/plasma/components/SpinBox.qml" },
            { tag: "a ComboBox of ours", url: "file:///nonexistent/package/contents/ui/controls/ComboBox.qml" }
        ];
    }

    function test_otherLoopsStillWarn(data) {
        const before = slbTestMeta.toleratedWarnings();
        // ignoreWarning fails the test with "did not receive message" when the runner swallowed it.
        ignoreWarning(/Binding loop detected for property "implicitWidth"/);
        makeAt(data.url);
        compare(slbTestMeta.toleratedWarnings(), before);
    }

    function test_plasmaShellModulesImport_data() {
        return [
            { tag: "plasmoid", module: "org.kde.plasma.plasmoid" },
            { tag: "configuration", module: "org.kde.plasma.configuration" }
        ];
    }

    function test_plasmaShellModulesImport(data) {
        const obj = Qt.createQmlObject("import " + data.module + "\nimport QtQml\nQtObject {}", testCase);
        verify(obj, data.module);
        obj.destroy();
    }

    function test_stubbedPlasmaModules() {
        // Only the two shell modules are ever replaced, each at most once.
        const stubbed = slbTestMeta.stubbedPlasmaModules();
        for (const module of stubbed) {
            verify(module === "org.kde.plasma.plasmoid" || module === "org.kde.plasma.configuration", module);
        }
        compare(new Set(stubbed).size, stubbed.length);
    }

    function test_plasmoidOutsideShell() {
        failOnWarning(/./);
        const obj = Qt.createQmlObject("import QtQml\nimport org.kde.plasma.plasmoid\nQtObject {\n"
                                       + "    property var cfg: Plasmoid.configuration\n"
                                       + "    property var fallback: Plasmoid.configuration ?? ({ k: 1 })\n"
                                       + "    property bool immutable: Plasmoid.immutable === true\n"
                                       + "    property string internalAction: typeof Plasmoid.internalAction\n"
                                       + "    property int priority: Plasmoid.HighPriorityAction\n"
                                       + "}", testCase);
        verify(obj);
        compare(obj.cfg, undefined);
        compare(obj.fallback.k, 1);
        compare(obj.immutable, false);
        compare(obj.internalAction, "undefined");
        verify(obj.priority > 0, "the ActionPriority enum is there");
        obj.destroy();
    }

    function test_configModelCountsCategories() {
        failOnWarning(/./);
        const obj = Qt.createQmlObject("import QtQml\nimport org.kde.plasma.configuration\nConfigModel {\n"
                                       + "    ConfigCategory { name: \"A\"; icon: \"folder\"; source: \"config/A.qml\" }\n"
                                       + "    ConfigCategory { name: \"B\"; icon: \"bookmarks\"; source: \"config/B.qml\" }\n"
                                       + "}", testCase);
        verify(obj);
        compare(obj.count, 2);
        obj.destroy();
    }
}
