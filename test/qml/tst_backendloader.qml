// SPDX-License-Identifier: GPL-2.0-or-later
//
// BackendLoader with a fake import and a status file of its own: modules on the import path win and
// their version is checked; the build folder from status.ini is tried once and again when it is a new
// one; every state the widget explains; the shortcuts module follows the core module. One test uses
// the real import with the modules of the build tree. QSettings writes the status file here, so the
// quoting is Qt's own; tst_rebuild checks what slb-rebuild writes.

import QtQuick
import QtCore
import QtTest

import "../../package/contents/ui"

TestCase {
    id: testCase
    name: "BackendLoader"

    readonly property url dir: StandardPaths.writableLocation(StandardPaths.TempLocation)
    property int files: 0
    property var imports: []
    property var working: ({}) // import → api version

    readonly property string coreUri: "io.github.cir0cuit.superlaunchbox.core"
    readonly property string shortcutsUri: "io.github.cir0cuit.superlaunchbox.shortcuts"

    Component {
        id: settingsComponent
        Settings {
            category: "build"
        }
    }

    Component {
        id: loaderComponent
        BackendLoader {
            tryImport: (what, core) => {
                testCase.imports.push(what);
                return what in testCase.working ? { ok: true, api: core ? testCase.working[what] : 0, error: "" }
                                                : { ok: false, api: 0, error: "cannot import " + what };
            }
        }
    }

    Component {
        id: realComponent
        BackendLoader {}
    }

    function folder(build, suffix) {
        return "\"file://" + build + "/qml/io/github/cir0cuit/superlaunchbox/" + suffix + "\"";
    }

    function init() {
        imports = [];
        working = {};
        ++files;
    }

    function writeStatus(values) {
        const s = createTemporaryObject(settingsComponent, testCase, { location: dir + "/status-" + files + ".ini" });
        for (const key of ["state", "dir", "problem", "missing", "install", "log"]) {
            s.setValue(key, values[key] || "");
        }
        s.sync();
    }

    function make() {
        const loader = createTemporaryObject(loaderComponent, testCase, { statusFile: dir + "/status-" + files + ".ini" });
        verify(loader);
        loader.timer.interval = 100000; // the test calls check() itself
        return loader;
    }

    function test_importPathWins() {
        working[coreUri] = 1;
        writeStatus({ state: "ready", dir: "/b/1" });
        const loader = make();
        compare(loader.state, "ready");
        verify(loader.ready);
        verify(!loader.timer.running);
        compare(loader.loadedFrom, "");
        compare(imports, [coreUri]);
    }

    function test_buildFolder() {
        working[folder("/b%20%C3%BC/1", "core")] = 1;
        writeStatus({ state: "ready", dir: "/b ü/1" });
        const loader = make();
        compare(loader.state, "ready");
        compare(loader.loadedFrom, "/b ü/1");
        working[folder("/b%20%C3%BC/1", "shortcuts")] = 0;
        compare(loader.load("shortcuts"), "");
        compare(imports[imports.length - 1], folder("/b%20%C3%BC/1", "shortcuts"));
        // That build is gone, the current one has it.
        delete working[folder("/b%20%C3%BC/1", "shortcuts")];
        verify(loader.load("shortcuts") !== "");
        writeStatus({ state: "ready", dir: "/b/3" });
        working[folder("/b/3", "shortcuts")] = 0;
        compare(loader.load("shortcuts"), "");
    }

    // The first widget loaded the core module from the folder: the second one finds it by name.
    function test_secondWidgetLoadsShortcuts() {
        working[coreUri] = 1;
        working[folder("/b/1", "shortcuts")] = 0;
        writeStatus({ state: "ready", dir: "/b/1" });
        const loader = make();
        compare(loader.loadedFrom, "");
        compare(loader.load("shortcuts"), "");
    }

    function test_otherVersion() {
        working[coreUri] = 2;
        const loader = make();
        compare(loader.state, "mismatch");
        verify(!loader.ready);
        verify(!loader.timer.running);
    }

    function test_nothingInstalled() {
        const loader = make();
        compare(loader.state, "unusable");
        verify(loader.loadError !== "");
        verify(loader.timer.running);
        compare(imports, [coreUri]);
    }

    function test_rebuildFinishesWhileRunning() {
        ignoreWarning(/the modules in .* cannot be loaded/);
        writeStatus({ state: "building", dir: "/b/1" });
        const loader = make();
        compare(loader.state, "building");
        loader.check();
        compare(imports, [coreUri, folder("/b/1", "core")]); // each folder once
        working[folder("/b/2", "core")] = 1;
        writeStatus({ state: "ready", dir: "/b/2" });
        loader.check();
        compare(loader.state, "ready");
        compare(loader.loadedFrom, "/b/2");
        compare(loader.loadError, "");
        verify(!loader.timer.running);
    }

    // The service starts together with Plasma and needs a moment to notice that the build does not fit.
    function test_serviceHasNotLookedYet() {
        ignoreWarning(/the modules in .* cannot be loaded/);
        writeStatus({ state: "ready", dir: "/b/1" });
        const loader = make();
        compare(loader.state, "checking");
        for (let i = 0; i < loader.patience; ++i) {
            loader.check();
        }
        compare(loader.state, "unusable");
        writeStatus({ state: "building", dir: "/b/1" });
        loader.check();
        compare(loader.state, "building");
    }

    function test_failure() {
        writeStatus({ state: "failed", dir: "", problem: "tools", missing: "cmake, make", install: "sudo dnf install cmake, \"make\"", log: "/l/rebuild.log" });
        const loader = make();
        compare(loader.state, "failed");
        compare(loader.problem, "tools");
        compare(loader.missing, "cmake, make");
        compare(loader.installCommand, "sudo dnf install cmake, \"make\"");
        compare(loader.logFile, "/l/rebuild.log");
        verify(loader.timer.running);
    }

    // expectedApiVersion is SLB_API_VERSION of the modules built from this source.
    function test_realModules() {
        const loader = createTemporaryObject(realComponent, testCase, { statusFile: dir + "/none.ini" });
        compare(loader.state, "ready", loader.loadError);
        compare(loader.load("nosuchmodule") !== "", true);
    }
}
