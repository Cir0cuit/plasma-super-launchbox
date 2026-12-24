// SPDX-License-Identifier: GPL-2.0-or-later
//
// kinds.js — the translation domain and every id → label/icon table of the widget.
//
// Contract: `.pragma library`, pure. Labels are English source strings marked with I18N_NOOP so
// that po/Messages.sh extracts them; this file never translates (a library has no QML context).
// Display sites translate with i18nd(K.domain, K.kindLabel(id)). Every lookup returns
// "" (or a neutral default) for an unknown id, so stored values from a newer version never break
// the view. `domain` is the only place the translation domain is spelled.
.pragma library

/// The version of the compiled modules this package was written for: SLB_API_VERSION in CMakeLists.txt.
var moduleApiVersion = 1;

var domain = "plasma_applet_io.github.cir0cuit.superlaunchbox"; // the only place the domain is spelled

function I18N_NOOP(text) {
    return text;
}

function lookup(table, id, fallback) {
    return Object.prototype.hasOwnProperty.call(table, id) ? table[id] : fallback;
}

// ---- kinds ("flatpak" doubles as the toggle id of both Flatpak kinds) ----

var kinds = {
    elf: { label: I18N_NOOP("Program"), icon: "application-x-executable" },
    appimage: { label: I18N_NOOP("AppImage"), icon: "application-vnd.appimage" },
    shell: { label: I18N_NOOP("Shell script"), icon: "application-x-shellscript" },
    script: { label: I18N_NOOP("Script"), icon: "text-x-script" },
    desktop: { label: I18N_NOOP("Launcher"), icon: "application-x-desktop" },
    exe: { label: I18N_NOOP("Windows program"), icon: "application-x-ms-dos-executable" },
    jar: { label: I18N_NOOP("Java program"), icon: "application-x-java-archive" },
    flatpakref: { label: I18N_NOOP("Flatpak reference"), icon: "application-vnd.flatpak.ref" },
    flatpak: { label: I18N_NOOP("Flatpak"), icon: "application-vnd.flatpak.ref" },
    chain: { label: I18N_NOOP("Chain"), icon: "media-playlist-play" },
    unknown: { label: I18N_NOOP("Other file"), icon: "unknown" }
};

/// Every kind id, in Kind enum order.
var kindIds = ["elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpakref", "flatpak", "chain", "unknown"];

/// The kind toggle ids of fileKinds.kinds (kind filter menu); chains have a kind tab but no toggle.
var kindToggles = ["elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpak"];

function kindLabel(id) {
    return lookup(kinds, id, kinds.unknown).label;
}

function kindIcon(id) {
    return lookup(kinds, id, kinds.unknown).icon;
}

// ---- outcomes ("lost" only for old records) ----

var outcomeClasses = {
    success: "success",
    opened: "success",
    handedOff: "success",
    failed: "failure",
    signal: "failure",
    coredump: "failure",
    oom: "failure",
    startFailed: "failure",
    refused: "failure",
    denied: "failure",
    lost: "failure",
    stopped: "neutral",
    killed: "neutral",
    cancelled: "neutral",
    closed: "neutral",
    unknown: "neutral"
};

/// Every outcome id this file knows (both tables).
var outcomeIds = Object.keys(outcomeClasses);

/// "success" | "failure" | "neutral"; unknown ids → "neutral".
function outcomeClass(id) {
    return lookup(outcomeClasses, id, "neutral");
}

/// {icon, color, cls} for OutcomeLabel; color is a Kirigami.Theme member name.
function outcomeStyle(id) {
    const cls = outcomeClass(id);
    if (cls === "success") {
        return { icon: "dialog-ok-apply", color: "positiveTextColor", cls: cls };
    }
    if (cls === "failure") {
        return { icon: "dialog-error", color: "negativeTextColor", cls: cls };
    }
    if (id === "stopped" || id === "killed") {
        return { icon: "process-stop", color: "disabledTextColor", cls: cls };
    }
    if (id === "cancelled" || id === "closed") {
        return { icon: "dialog-cancel", color: "disabledTextColor", cls: cls };
    }
    return { icon: "dialog-information", color: "disabledTextColor", cls: cls };
}

// ---- run settings values ----

var values = {
    runMode: {
        auto: I18N_NOOP("Automatic"),
        terminal: I18N_NOOP("In a terminal window"),
        detached: I18N_NOOP("In the background"),
        headless: I18N_NOOP("Without a window (headless)"),
        service: I18N_NOOP("As a background service (can restart automatically)")
    },
    terminalApp: {
        "default": I18N_NOOP("Plasma's default terminal"),
        custom: I18N_NOOP("Custom command"),
        konsole: I18N_NOOP("Konsole"),
        xterm: I18N_NOOP("XTerm"),
        kitty: I18N_NOOP("kitty"),
        alacritty: I18N_NOOP("Alacritty"),
        foot: I18N_NOOP("foot"),
        wezterm: I18N_NOOP("WezTerm"),
        "gnome-terminal": I18N_NOOP("GNOME Terminal"),
        kgx: I18N_NOOP("GNOME Console"),
        ptyxis: I18N_NOOP("Ptyxis"),
        "xdg-terminal-exec": I18N_NOOP("xdg-terminal-exec")
    },
    terminalHold: {
        close: I18N_NOOP("Close the window"),
        never: I18N_NOOP("Close the window"),
        keep: I18N_NOOP("Keep the window open"),
        always: I18N_NOOP("Keep the window open"),
        keepOnError: I18N_NOOP("Keep it open if the program fails"),
        onerror: I18N_NOOP("Keep it open if the program fails")
    },
    terminalHoldAction: {
        prompt: I18N_NOOP("Wait for Enter"),
        shell: I18N_NOOP("Open a shell")
    },
    serviceRestart: {
        no: I18N_NOOP("Never"),
        "on-failure": I18N_NOOP("When it fails"),
        always: I18N_NOOP("Always")
    },
    logOutput: {
        auto: I18N_NOOP("Automatic"),
        file: I18N_NOOP("Saved in a log file"),
        journal: I18N_NOOP("Saved in the system log"),
        none: I18N_NOOP("Not saved")
    },
    unbufferedOutput: {
        auto: I18N_NOOP("Automatic"),
        on: I18N_NOOP("On"),
        off: I18N_NOOP("Off")
    },
    elevationMethod: {
        pkexec: I18N_NOOP("pkexec (system dialog)"),
        sudo: I18N_NOOP("sudo (asks in a terminal)"),
        kdesu: I18N_NOOP("kdesu"),
        run0: I18N_NOOP("run0"),
        "sudo-nopasswd": I18N_NOOP("sudo without a password")
    },
    runner: {
        auto: I18N_NOOP("Automatic"),
        direct: I18N_NOOP("Run directly"),
        interpreter: I18N_NOOP("Interpreter"),
        wine: I18N_NOOP("Wine"),
        proton: I18N_NOOP("Proton"),
        umu: I18N_NOOP("umu-launcher (Proton outside Steam)"),
        java: I18N_NOOP("Java"),
        flatpak: I18N_NOOP("Flatpak"),
        desktop: I18N_NOOP("Its launcher entry"),
        custom: I18N_NOOP("Custom command")
    },
    pythonVenv: {
        auto: I18N_NOOP("Automatic"),
        none: I18N_NOOP("None")
    },
    appImageMode: {
        auto: I18N_NOOP("Automatic"),
        fuse: I18N_NOOP("Mount it (starts faster)"),
        extract: I18N_NOOP("Unpack it first, then run")
    },
    ioClass: {
        "default": I18N_NOOP("Default"),
        "best-effort": I18N_NOOP("Normal (with a priority)"),
        idle: I18N_NOOP("Only when the disk is idle")
    },
    singleInstanceAction: {
        ask: I18N_NOOP("Ask what to do"),
        restart: I18N_NOOP("Restart it"),
        notify: I18N_NOOP("Only show a notification"),
        ignore: I18N_NOOP("Only show a notification")
    },
    notify: {
        never: I18N_NOOP("Never"),
        failure: I18N_NOOP("When it fails"),
        always: I18N_NOOP("Always")
    },
    batchMode: {
        parallel: I18N_NOOP("All at once"),
        sequential: I18N_NOOP("One after another")
    }
};

/// Label of one value of an enum field; "" for an unknown field or value.
function valueLabel(field, value) {
    const table = lookup(values, field, null);
    return table ? lookup(table, value, "") : "";
}

// ---- elevation methods in sentences (the id "sudo-nopasswd" never reaches the user) ----

/// A method inside a sentence ("As administrator with %1"): the program for pkexec, sudo, kdesu and
/// run0 (not translated), "passwordless sudo" for sudo-nopasswd (translate it). Same texts as the
/// C++ RootSession::methodLabel. An unknown id is returned as it is.
var methodNames = {
    pkexec: "pkexec",
    sudo: "sudo",
    kdesu: "kdesu",
    run0: "run0",
    "sudo-nopasswd": I18N_NOOP("sudo without a password")
};

function methodName(id) {
    return lookup(methodNames, id, String(id === undefined || id === null ? "" : id));
}

/// How each method asks for access, as a sentence (SafetyFlyout, item editor).
/// "kdesu-root": kdesu when it may ask for the root password (S13).
var methodAsks = {
    pkexec: I18N_NOOP("pkexec asks for an administrator password in a system dialog."),
    run0: I18N_NOOP("run0 asks for an administrator password in a system dialog."),
    kdesu: I18N_NOOP("kdesu asks for your password."),
    "kdesu-root": I18N_NOOP("kdesu asks for the root password."),
    sudo: I18N_NOOP("sudo asks for your password in a terminal window."),
    "sudo-nopasswd": I18N_NOOP("sudo starts it without a password dialog. A program that is not approved yet asks for your password once first, unless \"Any program\" is chosen in the settings.")
};

/// The ask sentence of `id` (untranslated); "" for an unknown id.
function methodAsk(id, kdesuMaySu) {
    return lookup(methodAsks, id === "kdesu" && kdesuMaySu === true ? "kdesu-root" : id, "");
}

// ---- the protected copy ("adopt") ----

/// What "Make a Protected Copy…" does, for people who see it for the first time: a one-line
/// summary shown with the button, and the steps behind its "How does it work?" (SafetyFlyout, the
/// editor's administrator dialog). The texts promise only this: the copy lives in a system
/// folder only root can change, making and updating it is one authentication, runs as the user keep
/// the original, a changed original is shown before a start of the item alone, not in a batch or
/// chain (S40, "Update the Protected Copy…"), and stopping (unadopt, ConfigSecurity and S41)
/// removes the copy and the approval.
var protectedCopy = {
    summary: I18N_NOOP("A protected copy is a copy of the program that only the administrator can change. Making it also approves the program, and from then on the copy is what runs as administrator, so programs running as you cannot change it."),
    /// The same, where "Approve and Run" is the other choice (SafetyFlyout).
    choice: I18N_NOOP("“Approve and Run” runs the file where it is. “Make a Protected Copy…” approves it as well, but runs a copy that only the administrator can change, so programs running as you cannot change it."),
    steps: [
        I18N_NOOP("Super Launchbox copies the program into a system folder that only the administrator can change. Making the copy asks for administrator permission once."),
        I18N_NOOP("From then on, the copy is what runs as administrator."),
        I18N_NOOP("Your original stays where it is, and you keep editing it as before. When it runs without administrator rights, the original is used."),
        I18N_NOOP("After you change the original, Super Launchbox tells you the next time you start the program as administrator, and offers to update the copy, with one more permission prompt. In a chain, or when you start several items together, the existing copy runs without this question."),
        I18N_NOOP("You can stop using the copy at any time with “Stop Using the Protected Copy…” on the Security page of the settings. The original then needs your approval again before it runs as administrator.")
    ]
};

var holdRoles = {
    close: ["close", "never"],
    keep: ["keep", "always"],
    onError: ["keepOnError", "onerror"]
};

/// The terminalHold value whose label role is `role` ("close" | "keep" | "onError"), picked from
/// `allowed` (RunOptions.schema's list; the stored values when omitted or empty). "" if none.
function holdValue(role, allowed) {
    const candidates = lookup(holdRoles, role, []);
    const list = allowed && allowed.length > 0 ? allowed : ["close", "keep", "keepOnError"];
    for (let i = 0; i < candidates.length; ++i) {
        for (let j = 0; j < list.length; ++j) {
            if (list[j] === candidates[i]) {
                return candidates[i];
            }
        }
    }
    return "";
}

// ---- field labels (run settings and the top-level override fields) ----
// The words of the settings form (forms/sections), so a name in a summary can be found there.

var fields = {
    runMode: I18N_NOOP("Run mode"),
    terminalApp: I18N_NOOP("Terminal"),
    terminalCustom: I18N_NOOP("Custom terminal command"),
    terminalHold: I18N_NOOP("When the program ends"),
    terminalHoldAction: I18N_NOOP("In the open window"),
    headlessXvfb: I18N_NOOP("Virtual screen"),
    headlessXvfbScreen: I18N_NOOP("Virtual screen size"),
    headlessOffscreenToolkits: I18N_NOOP("Draw off-screen"),
    serviceRestart: I18N_NOOP("Restart automatically"),
    serviceRestartSec: I18N_NOOP("Restart after"),
    logOutput: I18N_NOOP("Output"),
    unbufferedOutput: I18N_NOOP("Show output at once"),
    runAsRoot: I18N_NOOP("Run as administrator"),
    elevationMethod: I18N_NOOP("Run as administrator with"),
    rootDisplay: I18N_NOOP("Display access as administrator"),
    allowDangerousEnv: I18N_NOOP("Pass every environment variable"),
    workingDir: I18N_NOOP("Working folder"),
    args: I18N_NOOP("Arguments"),
    promptArgs: I18N_NOOP("Ask for arguments"),
    env: I18N_NOOP("Environment"),
    inheritEnv: I18N_NOOP("Start from Plasma's environment"),
    runner: I18N_NOOP("Run with"),
    interpreter: I18N_NOOP("Interpreter"),
    interpreterArgs: I18N_NOOP("Interpreter arguments"),
    pythonVenv: I18N_NOOP("Python environment"),
    wineBinary: I18N_NOOP("Wine"),
    protonPath: I18N_NOOP("Proton"),
    winePrefix: I18N_NOOP("Windows folder"),
    wineDebug: I18N_NOOP("Wine debug output"),
    javaBinary: I18N_NOOP("Java runtime"),
    appImageMode: I18N_NOOP("Start AppImages"),
    customCommand: I18N_NOOP("Custom command"),
    flatpakBranch: I18N_NOOP("Flatpak branch"),
    flatpakCommand: I18N_NOOP("Flatpak command"),
    nice: I18N_NOOP("CPU priority"),
    ioClass: I18N_NOOP("Disk priority class"),
    ioPriority: I18N_NOOP("Disk priority"),
    cpuQuota: I18N_NOOP("CPU limit"),
    memoryMax: I18N_NOOP("Memory limit"),
    memoryHigh: I18N_NOOP("Memory soft limit"),
    cpuWeight: I18N_NOOP("CPU share"),
    stopTimeoutSec: I18N_NOOP("Time to stop"),
    singleInstance: I18N_NOOP("Allow only one instance"),
    singleInstanceAction: I18N_NOOP("When it is already running"),
    confirmBeforeRun: I18N_NOOP("Ask before running"),
    notify: I18N_NOOP("Notify when it ends"),
    notifyMinDurationSec: I18N_NOOP("Notify only after"),
    // top-level override fields
    name: I18N_NOOP("Name"),
    icon: I18N_NOOP("Icon"),
    comment: I18N_NOOP("Comment"),
    hidden: I18N_NOOP("Hidden"),
    pinned: I18N_NOOP("Pinned"),
    desktopAction: I18N_NOOP("Default action"),
    groups: I18N_NOOP("Groups"),
    preset: I18N_NOOP("Preset"),
    shortcut: I18N_NOOP("Global shortcut"),
    runAtLogin: I18N_NOOP("Run at login"),
    ignoreSidecar: I18N_NOOP("Ignore folder settings"),
    settings: I18N_NOOP("Run settings")
};

/// Short label of a run setting or override field ("settings.nice" is accepted); "" if unknown.
function fieldLabel(name) {
    const plain = typeof name === "string" && name.startsWith("settings.") ? name.slice(9) : name;
    return lookup(fields, plain, "");
}

// ---- states ----

var runStates = {
    starting: I18N_NOOP("Starting…"),
    authorizing: I18N_NOOP("Waiting for the administrator password…"),
    running: I18N_NOOP("Running"),
    stopping: I18N_NOOP("Stopping…"),
    holding: I18N_NOOP("Finished, terminal open")
};

/// The run state texts (the plural "Running (%1 instances)" is built at the site).
function stateLabel(runState) {
    return lookup(runStates, runState, "");
}

var loginStates = {
    pending: I18N_NOOP("Being set up"),
    enabled: I18N_NOOP("Starts at login"),
    active: I18N_NOOP("Running since login"),
    failed: I18N_NOOP("Failed at login"),
    disabled: I18N_NOOP("Turned off outside the widget"),
    masked: I18N_NOOP("Blocked by the system"),
    "item-missing": I18N_NOOP("The item is missing"),
    "root-unsupported": I18N_NOOP("Not possible for administrator items"),
    untrusted: I18N_NOOP("Not possible for launchers that are not marked as trusted"),
    error: I18N_NOOP("Could not be set up"),
    foreign: I18N_NOOP("Its startup file was changed outside the widget"),
    "no-systemd": I18N_NOOP("Not possible on this system")
};

function loginStateLabel(state) {
    return lookup(loginStates, state, "");
}

var signatureStates = {
    checking: I18N_NOOP("Checking the signature…"),
    unsigned: I18N_NOOP("Not signed"),
    valid: I18N_NOOP("Signed, and the contents match the signature"),
    invalid: I18N_NOOP("Invalid signature"),
    "signer-changed": I18N_NOOP("Signed with a different key"),
    error: I18N_NOOP("Signature could not be checked")
};

function signatureLabel(state) {
    return lookup(signatureStates, state, "");
}

/// Why a signature could not be checked: SignatureChecker's reason ids. "probe-exit-" and
/// "gpg-exit-" are followed by the exit code.
var signatureReasons = {
    "probe-missing": I18N_NOOP("The part of Super Launchbox that reads signatures is missing."),
    "probe-timeout": I18N_NOOP("Reading the signature took too long."),
    "probe-failed": I18N_NOOP("The signature could not be read from the file."),
    "probe-exit-": I18N_NOOP("The signature could not be read from the file."),
    "probe-output": I18N_NOOP("The signature could not be read from the file."),
    "gpg-missing": I18N_NOOP("gpg, the program that checks signatures, is not installed."),
    "no-runtime-dir": I18N_NOOP("The temporary files for the check could not be written."),
    io: I18N_NOOP("The temporary files for the check could not be written."),
    "gpg-timeout": I18N_NOOP("gpg took too long to check the signature."),
    "gpg-failed": I18N_NOOP("gpg could not check the signature."),
    "gpg-exit-": I18N_NOOP("gpg could not check the signature."),
    "no-pubkey": I18N_NOOP("The file does not contain the key it was signed with."),
    errsig: I18N_NOOP("gpg could not check the signature."),
    "no-status": I18N_NOOP("gpg could not check the signature."),
    "bad-status": I18N_NOOP("gpg could not check the signature.")
};

/// Sentence of a reason id; "" for an unknown id.
function signatureReason(reason) {
    return lookup(signatureReasons, String(reason).replace(/-exit--?\d+$/, "-exit-"), "");
}

var sidecarStates = {
    off: I18N_NOOP("Off"),
    none: I18N_NOOP("No settings file yet"),
    ok: I18N_NOOP("In use"),
    newer: I18N_NOOP("Written by a newer version"),
    unsupported: I18N_NOOP("Not supported by this version"),
    invalid: I18N_NOOP("Not valid"),
    untrusted: I18N_NOOP("Not trusted"),
    error: I18N_NOOP("Cannot be read")
};

function sidecarStateLabel(state) {
    return lookup(sidecarStates, state, "");
}

var interactions = {
    singleInstance: I18N_NOOP("already running"),
    safety: I18N_NOOP("security check"),
    args: I18N_NOOP("arguments"),
    confirm: I18N_NOOP("confirmation"),
    batchSafety: I18N_NOOP("security check"),
    batchConfirm: I18N_NOOP("confirmation"),
    approveNoPasswd: I18N_NOOP("approval to start without a password")
};

/// Label of an interaction type (pending chip menu).
function interactionLabel(type) {
    return lookup(interactions, type, "");
}

// ---- severities ----

var severities = {
    block: { label: I18N_NOOP("Blocked"), icon: "dialog-error", rank: 0 },
    error: { label: I18N_NOOP("Will probably fail"), icon: "dialog-error", rank: 1 },
    warning: { label: I18N_NOOP("Warning"), icon: "dialog-warning", rank: 2 },
    info: { label: I18N_NOOP("Information"), icon: "dialog-information", rank: 3 }
};

function severityLabel(severity) {
    return lookup(severities, severity, severities.info).label;
}

function severityIcon(severity) {
    return lookup(severities, severity, severities.info).icon;
}

/// Sort rank: block 0 … info 3 (unknown = info).
function severityRank(severity) {
    return lookup(severities, severity, severities.info).rank;
}

/// Codes that are never acknowledged although they are not Block.
var neverAcknowledged = ["S06", "S10", "S11", "S15"];

/// Whether a finding offers "Do not warn about this again": warning or error severity, not a
/// never-acknowledged code, not a folder-status code.
function acknowledgeable(code, severity) {
    if (severity !== "warning" && severity !== "error") {
        return false;
    }
    return neverAcknowledged.indexOf(code) < 0 && code !== "S35" && code !== "S36";
}

// ---- problem code → run settings field ----

var problemFields = {
    S12: "env",
    S13: "elevationMethod",
    S17: "interpreter",
    S20: "elevationMethod",
    S24: "appImageMode",
    S25: "javaBinary",
    S29: "elevationMethod",
    S30: "terminalApp",
    S34: "workingDir",
    S42: "elevationMethod",
    S43: "elevationMethod",
    E04: "interpreter",
    E05: "runner",
    E07: "workingDir",
    E09: "terminalApp",
    E10: "elevationMethod",
    E11: "runAsRoot",
    E13: "customCommand",
    E15: "env",
    N02: "elevationMethod",
    N03: "elevationMethod",
    N27: "elevationMethod",
    N16: "terminalApp"
};

/// The run settings field a validity problem belongs to, "" when it has none.
function problemField(code) {
    return lookup(problemFields, code, "");
}

/// Index of the entry whose `value` equals `value` in a combo box model (a JS array of
/// {value, text} or a ListModel), -1 if none. Combo boxes bind `currentIndex` to this instead of
/// `indexOfValue()`, which runs before the box has read its model and then never re-evaluates.
function indexIn(model, value) {
    if (!model) {
        return -1;
    }
    const n = model.length !== undefined ? model.length : (model.count || 0);
    for (let i = 0; i < n; ++i) {
        const e = model.get ? model.get(i) : model[i];
        if (e && e.value === value) {
            return i;
        }
    }
    return -1;
}
