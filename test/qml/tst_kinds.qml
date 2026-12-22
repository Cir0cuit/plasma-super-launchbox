// SPDX-License-Identifier: GPL-2.0-or-later
//
// kinds.js: every kind id has a label and an icon, unknown ids fall back; every outcome has its
// class and style; every enum value of the settings fields (and the alternative spellings) has a
// label, also for the values the built RunOptions.schema lists; holdValue picks by role; the other
// tables return "" for unknown ids; the domain is the widget's.

import QtQuick
import QtTest

import io.github.cir0cuit.superlaunchbox.core

import "../../package/contents/ui/kinds.js" as K

TestCase {
    name: "Kinds"

    // Kind ids (itemtypes.h kindId).
    readonly property var kindIds: ["elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpakref", "flatpak", "chain", "unknown"]

    // Enum fields and their values.
    readonly property var enums: ({
        runMode: ["auto", "terminal", "detached", "headless", "service"],
        terminalApp: ["default", "custom", "konsole", "xterm", "kitty", "alacritty", "foot", "wezterm", "gnome-terminal", "kgx", "ptyxis", "xdg-terminal-exec"],
        terminalHold: ["close", "keep", "keepOnError", "never", "always", "onerror"],
        terminalHoldAction: ["prompt", "shell"],
        serviceRestart: ["no", "on-failure", "always"],
        logOutput: ["auto", "file", "journal", "none"],
        unbufferedOutput: ["auto", "on", "off"],
        elevationMethod: ["pkexec", "sudo", "kdesu", "run0"],
        runner: ["auto", "direct", "interpreter", "wine", "proton", "umu", "java", "flatpak", "desktop", "custom"],
        pythonVenv: ["auto", "none"],
        appImageMode: ["auto", "fuse", "extract"],
        ioClass: ["default", "best-effort", "idle"],
        singleInstanceAction: ["ask", "notify", "restart", "ignore"],
        notify: ["never", "failure", "always"]
    })

    // Settings field names (47 rows) and the top-level override fields.
    readonly property var fieldNames: ["runMode", "terminalApp", "terminalCustom", "terminalHold", "terminalHoldAction", "headlessXvfb",
        "headlessXvfbScreen", "headlessOffscreenToolkits", "serviceRestart", "serviceRestartSec", "logOutput", "unbufferedOutput",
        "runAsRoot", "elevationMethod", "rootDisplay", "allowDangerousEnv", "workingDir", "args", "promptArgs", "env", "inheritEnv",
        "runner", "interpreter", "interpreterArgs", "pythonVenv", "wineBinary", "protonPath", "winePrefix", "wineDebug", "javaBinary",
        "appImageMode", "customCommand", "flatpakBranch", "flatpakCommand", "nice", "ioClass", "ioPriority", "cpuQuota", "memoryMax",
        "memoryHigh", "cpuWeight", "stopTimeoutSec", "singleInstance", "singleInstanceAction", "confirmBeforeRun", "notify",
        "notifyMinDurationSec", "name", "icon", "comment", "hidden", "pinned", "desktopAction", "groups", "preset", "shortcut",
        "runAtLogin", "ignoreSidecar", "settings"]

    function test_domain() {
        compare(K.domain, "plasma_applet_io.github.cir0cuit.superlaunchbox");
        compare(K.I18N_NOOP("x"), "x");
    }

    function test_kinds() {
        for (const id of kindIds) {
            verify(K.kindLabel(id) !== "", "label of " + id);
            verify(K.kindIcon(id) !== "", "icon of " + id);
            verify(i18nd(K.domain, K.kindLabel(id)) !== "", "translatable label of " + id);
        }
        compare(K.kindLabel("elf"), "Program");
        compare(K.kindIcon("appimage"), "application-vnd.appimage");
        compare(K.kindIcon("flatpak"), K.kindIcon("flatpakref"));
        compare(K.kindLabel("no-such-kind"), K.kindLabel("unknown"));
        compare(K.kindIcon("no-such-kind"), "unknown");
        compare(JSON.stringify(K.kindIds), JSON.stringify(kindIds));
        compare(JSON.stringify(K.kindToggles), JSON.stringify(["elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpak"]));
    }

    function test_outcomes_data() {
        return [
            { tag: "success", cls: "success" }, { tag: "opened", cls: "success" }, { tag: "handedOff", cls: "success" },
            { tag: "failed", cls: "failure" }, { tag: "signal", cls: "failure" }, { tag: "coredump", cls: "failure" },
            { tag: "oom", cls: "failure" }, { tag: "startFailed", cls: "failure" }, { tag: "refused", cls: "failure" },
            { tag: "denied", cls: "failure" }, { tag: "lost", cls: "failure" },
            { tag: "stopped", cls: "neutral" }, { tag: "killed", cls: "neutral" }, { tag: "cancelled", cls: "neutral" },
            { tag: "closed", cls: "neutral" }, { tag: "unknown", cls: "neutral" },
            { tag: "something-new", cls: "neutral" }, { tag: "", cls: "neutral" }
        ];
    }

    function test_outcomes(data) {
        compare(K.outcomeClass(data.tag), data.cls);
        const style = K.outcomeStyle(data.tag);
        verify(style.icon !== "");
        verify(style.color !== "");
        compare(style.cls, data.cls);
    }

    function test_outcomeStyles() {
        compare(K.outcomeStyle("success").icon, "dialog-ok-apply");
        compare(K.outcomeStyle("success").color, "positiveTextColor");
        compare(K.outcomeStyle("failed").icon, "dialog-error");
        compare(K.outcomeStyle("failed").color, "negativeTextColor");
        compare(K.outcomeStyle("stopped").icon, "process-stop");
        compare(K.outcomeStyle("killed").icon, "process-stop");
        compare(K.outcomeStyle("cancelled").icon, "dialog-cancel");
        compare(K.outcomeStyle("closed").icon, "dialog-cancel");
        compare(K.outcomeStyle("unknown").icon, "dialog-information");
        compare(K.outcomeStyle("unknown").color, "disabledTextColor");
    }

    function test_valueLabels() {
        for (const field in enums) {
            for (const value of enums[field]) {
                verify(K.valueLabel(field, value) !== "", field + " = " + value);
            }
        }
        compare(K.valueLabel("runMode", "no-such-mode"), "");
        compare(K.valueLabel("noSuchField", "auto"), "");
        compare(K.valueLabel("terminalHold", "close"), K.valueLabel("terminalHold", "never"));
        compare(K.valueLabel("terminalHold", "keepOnError"), "Keep it open if the program fails");
        compare(K.valueLabel("singleInstanceAction", "notify"), K.valueLabel("singleInstanceAction", "ignore"));
    }

    // A method in a sentence is never the id "sudo-nopasswd"; every method has an ask sentence
    function test_methodNames() {
        for (const m of ["pkexec", "sudo", "kdesu", "run0", "sudo-nopasswd"]) {
            verify(K.methodName(m) !== "" && K.methodName(m).indexOf("nopasswd") === -1, m);
            verify(K.methodAsk(m, false) !== "", m);
        }
        compare(K.methodName("pkexec"), "pkexec");
        compare(K.methodName("sudo-nopasswd"), "sudo without a password"); // the name the method lists use
        compare(K.methodName("future-method"), "future-method");
        compare(K.methodName(undefined), "");
        compare(K.methodAsk("kdesu", true), "kdesu asks for the root password.");
        compare(K.methodAsk("run0", false), "run0 asks for an administrator password in a system dialog.");
        compare(K.methodAsk("future-method", false), "");
    }

    function test_valueLabels_schema() {
        // Every allowed value the built RunOptions lists.
        const schema = RunOptions.schema;
        for (let i = 0; i < schema.length; ++i) {
            const f = schema[i];
            const allowed = f.allowed || [];
            if (f.type !== "string" || allowed.length === 0) {
                continue;
            }
            for (let j = 0; j < allowed.length; ++j) {
                verify(K.valueLabel(f.name, allowed[j]) !== "", f.name + " = " + allowed[j]);
            }
        }
    }

    function test_holdValue() {
        compare(K.holdValue("close"), "close");
        compare(K.holdValue("keep"), "keep");
        compare(K.holdValue("onError"), "keepOnError");
        compare(K.holdValue("keep", ["never", "always", "onerror"]), "always");
        compare(K.holdValue("onError", ["never", "always", "onerror"]), "onerror");
        compare(K.holdValue("close", ["never", "always", "onerror"]), "never");
        compare(K.holdValue("bogus"), "");
        compare(K.holdValue("keep", ["close"]), "");
        compare(K.holdValue("keep", []), "keep");
    }

    function test_fieldLabels() {
        for (const name of fieldNames) {
            verify(K.fieldLabel(name) !== "", name);
        }
        compare(K.fieldLabel("settings.nice"), K.fieldLabel("nice"));
        compare(K.fieldLabel("noSuchField"), "");
    }

    function test_stateLabels() {
        for (const s of ["starting", "authorizing", "running", "stopping", "holding"]) {
            verify(K.stateLabel(s) !== "", s);
        }
        compare(K.stateLabel(""), "");
        for (const s of ["pending", "enabled", "active", "failed", "disabled", "masked", "item-missing", "root-unsupported", "untrusted", "error", "foreign", "no-systemd"]) {
            verify(K.loginStateLabel(s) !== "", s);
        }
        compare(K.loginStateLabel("x"), "");
        for (const s of ["checking", "unsigned", "valid", "invalid", "signer-changed", "error"]) {
            verify(K.signatureLabel(s) !== "", s);
        }
        compare(K.signatureLabel(""), "");
        for (const s of ["off", "none", "ok", "newer", "unsupported", "invalid", "untrusted", "error"]) {
            verify(K.sidecarStateLabel(s) !== "", s);
        }
        for (const t of ["singleInstance", "safety", "args", "confirm", "batchSafety", "batchConfirm", "approveNoPasswd"]) {
            verify(K.interactionLabel(t) !== "", t);
        }
        compare(K.interactionLabel("other"), "");
        compare(K.interactionLabel("approveNoPasswd"), "approval to start without a password"); // approving asks for it
        compare(K.fieldLabel("workingDir"), "Working folder"); // as in the settings form
    }

    // Every reason id of SignatureChecker has a sentence; an unknown id is never shown.
    function test_signatureReasons() {
        for (const r of ["probe-missing", "probe-timeout", "probe-failed", "probe-exit-3", "probe-exit--1", "probe-output", "gpg-missing",
                         "no-runtime-dir", "io", "gpg-timeout", "gpg-failed", "gpg-exit-2", "no-pubkey", "errsig", "no-status", "bad-status"]) {
            verify(K.signatureReason(r).endsWith("."), r);
        }
        compare(K.signatureReason("gpg-missing"), "gpg, the program that checks signatures, is not installed.");
        compare(K.signatureReason("future-reason"), "");
        compare(K.signatureReason(""), "");
        compare(K.signatureReason(undefined), "");
    }

    function test_severities() {
        compare(K.severityIcon("block"), "dialog-error");
        compare(K.severityIcon("error"), "dialog-error");
        compare(K.severityIcon("warning"), "dialog-warning");
        compare(K.severityIcon("info"), "dialog-information");
        compare(K.severityLabel("block"), "Blocked");
        compare(K.severityLabel("error"), "Will probably fail");
        verify(K.severityRank("block") < K.severityRank("error"));
        verify(K.severityRank("error") < K.severityRank("warning"));
        verify(K.severityRank("warning") < K.severityRank("info"));
    }

    function test_acknowledgeable() {
        verify(K.acknowledgeable("S04", "warning"));
        verify(K.acknowledgeable("S17", "error"));
        verify(!K.acknowledgeable("S06", "warning"));
        verify(!K.acknowledgeable("S10", "warning"));
        verify(!K.acknowledgeable("S11", "warning"));
        verify(!K.acknowledgeable("S15", "warning"));
        verify(!K.acknowledgeable("S14", "block"));
        verify(!K.acknowledgeable("S13", "info"));
        verify(!K.acknowledgeable("S35", "warning"));
    }

    function test_problemField() {
        compare(K.problemField("S17"), "interpreter");
        compare(K.problemField("S30"), "terminalApp");
        compare(K.problemField("E05"), "runner");
        compare(K.problemField("S99"), "");
    }
}
