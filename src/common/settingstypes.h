// SPDX-License-Identifier: GPL-2.0-or-later
//
// Run-settings types shared by the resolver (SettingsResolver), the command builder, the safety
// checks and the launch pipeline.
//
// Contract:
//  * EffectiveSettings holds every run setting fully resolved; field names are the JSON keys.
//    Value sets: terminalHold close|keep|keepOnError, singleInstanceAction ask|notify|restart,
//    notify never|failure|always.
//  * Layer orders the sources of a setting from lowest to highest. It is never stored as a
//    number (Sidecar was inserted before Item).
//  * Validity lists option values the UI must grey out (with the reason code), the coercion
//    notes "N.." applied by the resolver and blocking problems (findings).

#pragma once

#include <QMap>
#include <QString>
#include <QStringList>

#include <optional>

#include "itemtypes.h"

namespace SLB
{
enum class Layer { Builtin, Global, Preset, Sidecar, Item, Adhoc }; // not stored as a number

/// Fully resolved run settings (every field set). Field names == JSON keys.
struct EffectiveSettings {
    QString runModeConfigured; // as configured, may be "auto"
    QString runMode; // resolved: "terminal" | "detached" | "headless" | "service"
    QString terminalApp, terminalCustom, terminalHold, terminalHoldAction;
    bool headlessXvfb = false;
    QString headlessXvfbScreen;
    bool headlessOffscreenToolkits = false;
    QString serviceRestart;
    int serviceRestartSec = 5;
    QString logOutputConfigured, logOutput; // resolved: "file" | "journal" | "none"
    QString unbufferedOutput; // "auto" | "on" | "off"
    bool runAsRoot = false;
    QString elevationMethod;
    bool rootDisplay = false;
    bool allowDangerousEnv = false;
    QString workingDir; // resolved absolute directory
    QString workingDirConfigured; // "" | "~" | absolute
    QStringList args;
    bool promptArgs = false;
    QMap<QString, std::optional<QString>> env; // nullopt = unset this variable
    bool inheritEnv = true;
    QString runner; // resolved: "direct" | "interpreter" | "wine" | "proton" | "umu" | "java" | "flatpak" | "desktop" | "custom" | "chain"
    QString runnerConfigured; // may be "auto"
    QString interpreter;
    QStringList interpreterArgs;
    QString pythonVenv;
    QString wineBinary, protonPath, winePrefix, wineDebug, javaBinary, appImageMode, customCommand, flatpakBranch, flatpakCommand;
    int nice = 0;
    QString ioClass;
    int ioPriority = 4;
    int cpuQuota = 0;
    QString memoryMax, memoryHigh;
    int cpuWeight = 0;
    int stopTimeoutSec = 10;
    bool singleInstance = false;
    QString singleInstanceAction;
    bool confirmBeforeRun = false;
    QString notify;
    int notifyMinDurationSec = 0;
    QStringList notes; // coercion notes: ids "N01"..
};

struct DisabledOption {
    QString field;
    QString value;
    QString reason; // reason = finding/notes code
};

struct Validity {
    QList<DisabledOption> disabled; // option values the UI must grey out, with reason codes
    QStringList notes; // coercions applied
    QList<Finding> problems; // e.g. S17 interpreter missing, S30 no terminal
};
}
