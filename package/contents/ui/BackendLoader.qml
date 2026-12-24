// SPDX-License-Identifier: GPL-2.0-or-later
//
// BackendLoader — finds and loads the compiled modules before any other file of the package uses
// them, and says why when that fails.
//
// src/scripts/slb-rebuild builds the modules into the user's data folder and builds them again after
// a system upgrade. That folder is not on Qt's import path, so the module is imported once by its
// folder here; from then on "import io.github.cir0cuit.superlaunchbox.core" finds it registered in
// every other file. Modules on Qt's import path (a distribution package) win: a module that this
// process has loaded already is found that way too, and is never loaded a second time from another
// folder.
//
// While the modules cannot be loaded, status.ini is read every few seconds. A build that finishes gets
// a new folder, so it is loaded without a restart of Plasma. Files that import the modules by name
// must not be loaded before `ready`: Qt remembers a failed import for the file that made it.
//
// state: "checking"  the service has not looked at the modules yet
//        "ready"     loaded, and of the version this package was written for
//        "mismatch"  loaded, but of another version; only a new process can load another one
//        "building"  slb-rebuild compiles them
//        "failed"    slb-rebuild gave up: problem, missing, installCommand, logFile
//        "unusable"  absent, or built but refused by the dynamic linker: loadError

import QtQml
import QtCore

import "kinds.js" as K

QtObject {
    id: backendLoader

    readonly property int expectedApiVersion: K.moduleApiVersion
    readonly property string uriBase: "io.github.cir0cuit.superlaunchbox"
    property url statusFile: StandardPaths.writableLocation(StandardPaths.GenericDataLocation) + "/superlaunchbox/modules/status.ini"

    property string state: "checking"
    readonly property bool ready: state === "ready"
    property string problem: ""
    property string missing: ""
    property string installCommand: ""
    property string logFile: ""
    property string loadError: ""
    /// The build folder the modules were loaded from; "" for modules on Qt's import path.
    property string loadedFrom: ""

    /// How long a build that does not load may wait for the service to notice it (checks of 3 s).
    readonly property int patience: 5
    property int checks: 0
    property string triedFolder: ""

    /// Evaluates a small QML document that uses the import; a test passes its own. Returns
    /// { ok, api, error }.
    property var tryImport: (what, core) => {
        try {
            const object = Qt.createQmlObject("import QtQml\nimport " + what + " as Module\nQtObject {"
                                              + (core ? " readonly property int api: Module.ModuleInfo.apiVersion" : "") + " }", backendLoader);
            const api = core ? object.api : 0;
            object.destroy();
            return { ok: true, api: api, error: "" };
        } catch (e) {
            const errors = e.qmlErrors ? Array.from(e.qmlErrors).map(x => x.message) : [String(e)];
            return { ok: false, api: 0, error: errors.join("\n") };
        }
    }

    readonly property Settings status: Settings {
        location: backendLoader.statusFile
        category: "build"
    }

    readonly property Timer timer: Timer {
        interval: 3000
        repeat: true
        running: backendLoader.state !== "ready" && backendLoader.state !== "mismatch"
        onTriggered: backendLoader.check()
    }

    /// "/a b/c" → "\"file:///a%20b/c\"", an import of a folder.
    function folderImport(folder) {
        return "\"file://" + folder.split("/").map(encodeURIComponent).join("/") + "\"";
    }

    function moduleFolder(build, suffix) {
        return build + "/qml/" + uriBase.replace(/\./g, "/") + "/" + suffix;
    }

    function accept(api, from) {
        loadedFrom = from;
        loadError = "";
        state = api === expectedApiVersion ? "ready" : "mismatch";
    }

    function check() {
        ++checks;
        if (checks === 1) {
            const named = tryImport(uriBase + ".core", true);
            if (named.ok) {
                accept(named.api, "");
                return;
            }
            loadError = named.error;
        }
        status.sync();
        const read = key => String(status.value(key, "") ?? "");
        const build = read("dir");
        // Each folder once: a library that could not be loaded does not change, a new build has a new folder.
        if (build !== "" && build !== triedFolder) {
            triedFolder = build;
            const result = tryImport(folderImport(moduleFolder(build, "core")), true);
            if (result.ok) {
                accept(result.api, build);
                return;
            }
            loadError = result.error;
            console.warn("Super Launchbox: the modules in", build, "cannot be loaded:", result.error);
        }
        problem = read("problem");
        missing = read("missing");
        installCommand = read("install");
        logFile = read("log");
        const told = read("state");
        if (told === "building" || told === "failed") {
            state = told;
        } else {
            state = told === "ready" && checks < patience ? "checking" : "unusable";
        }
    }

    /// Makes another module known to this process, from the build of the core module or, when that one is
    /// gone or another widget has loaded it, from the current build. Returns "" or the error.
    function load(suffix) {
        const named = tryImport(uriBase + "." + suffix, false);
        if (named.ok) {
            return "";
        }
        status.sync();
        let error = named.error;
        for (const build of [loadedFrom, String(status.value("dir", "") ?? "")]) {
            if (build !== "") {
                const result = tryImport(folderImport(moduleFolder(build, suffix)), false);
                if (result.ok) {
                    return "";
                }
                error = result.error;
            }
        }
        return error;
    }

    Component.onCompleted: check()
}
