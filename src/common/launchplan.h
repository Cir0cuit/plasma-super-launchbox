// SPDX-License-Identifier: GPL-2.0-or-later
//
// The data that flows through the launch pipeline:
//
//   LaunchInput + BuildContext ──CommandBuilder (pure)──► LaunchPlan ──Launcher──► RunTracker / RootSession
//                                                                         └──► RunRecord (run.json)
//
//  * UnitSpec: the properties of one transient user unit; DBusSystemdClient maps it to D-Bus
//    (UnitProperties::fromSpec in systemdclient.h).
//  * RootItemSpec / ElevatedRequest: one root item as the helper receives it, and one elevator
//    session (single item or batch) with the elevator argv built by CommandBuilder.
//  * LaunchPlan: everything the Launcher needs to execute one launch; pure data.
//  * RunRecord: the persistent description of one run (run.json; JSON keys = field names).
//    There is no `trigger` field; `source` holds the trigger. `kind` is the plan kind id
//    ("unit" "terminal" "elevated" "elevatedTerminal" "chain" "openUrl"), `itemKind` the item kind id.
//
// HistoryRecord lives in history.h and ItemStats in itemtypes.h; neither is here.

#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QProcessEnvironment>
#include <QStringList>

#include <optional>

#include "itemtypes.h"
#include "paths.h"
#include "settingstypes.h"
#include "toolinfo.h"

namespace SLB
{

/// Properties of one transient user unit. Plain data; DBusSystemdClient maps it to D-Bus.
struct UnitSpec {
    QString name, description, slice;
    QStringList execArgv; // argv[0] absolute; sent as ExecStartEx with flag "no-env-expand"
    QString type = QStringLiteral("exec");
    QString exitType = QStringLiteral("cgroup");
    bool remainAfterExit = true;
    QString workingDirectory;
    QStringList environment; // "NAME=value"
    QStringList unsetEnvironment;
    QString standardInput = QStringLiteral("null");
    QString outputMode = QStringLiteral("file"); // "file" | "journal" | "null"
    QString outputFile; // for "file": appended (StandardOutput/ErrorFileToAppend)
    QString syslogIdentifier;
    quint64 timeoutStopUSec = 90'000'000;
    std::optional<int> nice, ioClass, ioPriority; // ioClass: 1 realtime, 2 best-effort, 3 idle
    std::optional<quint64> cpuQuotaPerSecUSec, memoryMax, memoryHigh, cpuWeight;
    QString restart; // "" | "on-failure" | "always"
    quint64 restartUSec = 0;
    std::optional<quint64> startLimitIntervalUSec; // service mode with restart
    std::optional<quint32> startLimitBurst;
    bool operator==(const UnitSpec &) const = default;
};

struct FileToWrite {
    QString name; // relative to the run dir
    QByteArray content;
    int mode = 0600;
};

/// Display pass-through data for a root GUI item.
struct RootDisplay {
    bool enabled = false;
    QString waylandAbs;
    QString x11Display;
    QString xauthority;
    bool needsXhost = false;
};

/// One root item as the helper receives it.
struct RootItemSpec {
    QStringList argv; // argv[0] absolute
    int itemArgIndex = 0; // index in argv of the item file (0 for direct, 1 for "interp script")
    QStringList env; // "NAME=value", already filtered user-side (helper filters again)
    QString cwd;
    QString unitSuffix; // "<token>_<itemId>-<runId>"; helper prefixes "superlaunchbox-<unitUser>-"
    QString description;
    RootDisplay display;
    std::optional<int> nice, ioClass, ioPriority;
    std::optional<quint64> cpuQuotaPercent, memoryMax, memoryHigh, cpuWeight;
    bool allowDangerousEnv = false;
    struct Pin {
        QString sha256;
        quint64 dev = 0, ino = 0;
        qint64 size = 0, mtimeNs = 0, ctimeNs = 0;
    };
    std::optional<Pin> pin;
    QString runId, itemKey; // not sent; for bookkeeping
};

struct ElevatedRequest {
    QString method; // "pkexec" | "sudo" | "kdesu" | "run0" | "sudo-nopasswd"
    bool tty = false; // helper runs inside a terminal (one item only)
    QStringList elevatorArgv; // elevator prefix + helper path + the helper's own arguments
    QStringList elevatorEnv; // clean env for QProcess; unused when tty
    QString socketPath;
    QList<RootItemSpec> items;
    QString approveKey; // an approval session (CommandBuilder::buildApprove): the item key; "" otherwise
};

/// Input to CommandBuilder for one item.
struct LaunchInput {
    ItemInfo item;
    EffectiveSettings settings;
    QStringList extraArgs; // prompted args (appended after settings.args)
    QStringList desktopArgv; // pre-expanded Exec (kind Desktop, Type=Application)
    QStringList desktopPlainArgv; // the same Exec line, read at the same time, without the user's arguments: what an approval covers
    bool desktopArgsPassed = false; // the Exec line took the user's arguments as its files or addresses (N18 when it did not)
    bool desktopOptionsLeftOut = false; // … but not all of them: those that begin with "-" are options, which no Exec line takes (N28)
    QString desktopWorkDir; // Path= of the .desktop
    QString desktopAction; // the [Desktop Action <id>] desktopArgv was expanded from; "" = the main Exec
    std::optional<RootItemSpec::Pin> pin; // approved fingerprint (root items)
};

struct BuildContext {
    QString token; // 8 [a-z0-9]
    QString runId; // 16 hex
    Paths paths;
    ToolSnapshot tools;
    QProcessEnvironment baseEnv; // plasmashell's environment
    QString activationToken; // XDG_ACTIVATION_TOKEN to pass, or ""
    QDateTime nowUtc;
    QString batchId, chainId;
};

/// Output of CommandBuilder. Pure data; the Launcher executes it.
struct LaunchPlan {
    enum class Kind { Invalid, UserUnit, Terminal, Elevated, ElevatedTerminal, Chain, OpenUrl };
    Kind kind = Kind::Invalid;
    QString error; // Invalid: reason code (finding code or "E..")
    QStringList errorArgs;
    QString runId, itemKey, itemId, itemName;
    UnitSpec primary; // UserUnit/Chain: the unit; Terminal/ElevatedTerminal: the outer terminal unit
    QString trackedUnit; // unit whose exit status is the run's: inner (Terminal) or primary
    QStringList stepUnitPattern; // Chain: patterns of step units ("…@<runId>-s*")
    QString runDir; // absolute; created by RunTracker (0700)
    QList<FileToWrite> runDirFiles; // launch.sh, hold, holdaction, chain.sh
    QStringList neededDirs; // folders the program needs and does not create itself (Proton's compat data folder); created (0700) when missing
    std::optional<ElevatedRequest> elevated;
    QString openUrl; // OpenUrl
    QString logPath; // "" when not logging to a file
    QStringList stepLogPaths; // Chain (background, not login): the steps' own file logs
    QString journalIdentifier; // SyslogIdentifier when outputMode journal
    QStringList displayArgv; // final program argv for history/log header/confirm dialog
    QString mode; // resolved run mode
    bool elevatedRun = false;
    QStringList warnings; // finding codes worth showing (e.g. N02)
    QByteArray logHeader; // header LogStore writes to logPath before the unit starts
    int stopTimeoutSec = 10; // copy of settings.stopTimeoutSec, for RunTracker's escalation
    QString hold; // Terminal kinds: "never" | "always" | "onerror" (mapped from settings.terminalHold); else ""
    QString outerUnit; // Terminal kinds: = primary.name; else ""
};

/// Persistent description of one run ($XDG_RUNTIME_DIR/superlaunchbox/<token>/runs/<runId>/run.json).
struct RunRecord {
    QString runId, token, itemKey, itemId, itemName, kind, mode, method;
    bool root = false;
    QString primaryUnit, trackedUnit, rootScope, chainUnitPattern;
    QString logPath, journalIdentifier;
    qint64 startMs = 0;
    QString batchId, chainId;
    bool stopRequested = false;
    qint64 stopRequestedMs = 0;
    QStringList displayArgv;
    bool xhost = false;
    QString itemKind; // kindId() of the item ("chain" for chains); `kind` is the plan kind id
    QString iconName; // themeIcon or fallbackIcon at launch time (notifications)
    QString unitUser; // ToolSnapshot::unitUser (root scope names)
    QString source; // "ui" | "krunner" | "shortcut" | "notification" | "history" | "batch" | "chain" | "login"
    QStringList extraArgs; // prompted args of this run ("Run again" reuses them)
    QString desktopAction; // the [Desktop Action <id>] of this run, "" = the main Exec ("Run again" reuses it)
    QStringList stepKeys; // chains: item key of step k at index k-1
    QStringList stepLogPaths; // chains: the steps' own file logs (LaunchPlan::stepLogPaths); capped and kept active like logPath
    QString parentRunId; // chain step records: the chain run (history only; "" otherwise)
    QString runDir; // absolute
    QString singleInstance; // "" or the fixed instance name ("single") the tracked unit uses
    int stopTimeoutSec = 10; // EffectiveSettings::stopTimeoutSec at launch
    QString notify; // EffectiveSettings::notify at launch
    int notifyMinDurationSec = 0;
    bool killSent = false; // SIGKILL sent by us (Kill or escalation)
    /// Not saved: the Launcher opens the approval for a helper refusal S44/S45 of this run,
    /// so RunTracker sends no notification for it and closes a terminal that shows it.
    bool offersApproval = false;
};
}
