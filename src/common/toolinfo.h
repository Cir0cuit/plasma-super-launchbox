// SPDX-License-Identifier: GPL-2.0-or-later
//
// ToolSnapshot: what the host offers (systemd, terminals, elevators, runners, display variables),
// produced asynchronously by ToolProbe and passed by value to the pure units (resolver,
// command builder, safety evaluation), so they never search PATH or start processes themselves.
//
// elevationAvailable() is pure and inline; reason codes:
//   "S20"  unknown method, tool not found, or run0 with systemd < 257
//   "S21"  slb-root-helper or the polkit policy is not installed
//   "S29"  pkexec without its setuid bit
//   "S42"  sudo-nopasswd while this widget's allowPasswordlessSudo setting is off
//   "S43"  sudo-nopasswd, but `sudo -n -l <helper>` did not list the helper without a password
// The order of the checks is: tool (S20) → run0 version (S20) → allowPasswordlessSudo (S42) →
// helper/policy (S21) → setuid (S29) → sudo rule (S43).
// sudo needs no setuid check (sudo-rs and sudo are both fine).
//
// sudoNoPasswdAllowed is not probed: it is the per-widget allowPasswordlessSudo setting, false
// (fail-closed) in every snapshot ToolProbe hands out. The widget's own launch path (Launcher,
// ItemModel, LaunchboxInstance) sets it on its copy; listing contexts without a widget
// (RunOptions, ToolProbe::elevators) set it to true so they show what the probe found.

#pragma once

#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

namespace SLB
{
struct TerminalInfo {
    QString id;
    QString name;
    QString path;
    bool tested = false;
};

struct WineRunnerInfo {
    QString id;
    QString kind; // "wine"|"proton"|"umu"
    QString name;
    QString path;
    QString version;
};

struct JavaInfo {
    QString path;
    QString home;
    bool gui = false;
};

/// Snapshot of the host's tools, produced by ToolProbe (async) and passed by value to pure code.
struct ToolSnapshot {
    bool systemdUser = false;
    int systemdVersion = 0;
    bool graphicalSessionActive = true;
    QString systemdRun, systemctl, journalctl, sh = QStringLiteral("/bin/sh"), bash, stdbuf;
    QList<TerminalInfo> terminals; // only installed ones
    QString kdeTerminalApplication; // kdeglobals [General] TerminalApplication ("" → konsole)
    QString defaultTerminalId; // mapped id of the above, or "custom-kde"
    QString pkexec;
    bool pkexecSetuid = false;
    QString sudo;
    bool sudoRs = false;
    QString kdesu;
    bool kdesuMaySu = false; // true on Arch / when super-user-command=su
    QString run0; // "" unless systemdVersion >= 257
    /// `sudo -n -l <helper>` (lists, runs nothing): "available" (a NOPASSWD rule lets the user run
    /// the helper), "needs-password" (sudo wants a password or has no rule for it), "" (not checked:
    /// sudo or the helper missing, or ToolProbe::probeSudoNoPasswd never asked for it).
    QString sudoNoPasswd;
    QString sudoersLine; // "<user> ALL=(root) NOPASSWD: <helper>", escaped for sudoers; "" when unknown
    bool sudoNoPasswdAllowed = false; // the widget's allowPasswordlessSudo setting (see above); never probed
    bool helperInstalled = false;
    bool policyInstalled = false;
    QString xvfbRun, xhost, gpg, unsquashfs, flatpak, wine, umuRun;
    QList<WineRunnerInfo> wineRunners;
    QList<JavaInfo> javas;
    QString steamRoot;
    bool fusermount = false; // binary found AND /dev/fuse usable
    bool libfuse2 = false;
    bool tmpNoexec = false; // $TMPDIR (else /tmp) is mounted noexec
    QSet<QString> flatpakApps; // installed app ids
    QString distroId;
    QStringList distroIdLike;
    QString userName;
    uint uid = 0;
    QString homeDir;
    QString unitUser; // unitUser = UnitUser form
    QString waylandDisplay, display, xauthority, xdgRuntimeDir; // from plasmashell env
    QSet<QString> userCgroupControllers; // cgroup.controllers of the user manager's cgroup ("cpu","io","memory","pids")
    QString sleep; // absolute path of sleep(1), for login units
    QString rootPath = QStringLiteral("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");

    /// method: "pkexec" | "sudo" | "kdesu" | "run0" | "sudo-nopasswd". False + reason code: "S20" tool
    /// missing / run0 < 257, "S42" passwordless sudo not allowed by the widget's setting, "S21" helper or
    /// policy not installed, "S29" pkexec without setuid, "S43" no NOPASSWD rule for the helper.
    bool elevationAvailable(const QString &method, QString *reasonCode = nullptr) const
    {
        auto fail = [reasonCode](const char *code) {
            if (reasonCode) {
                *reasonCode = QString::fromLatin1(code);
            }
            return false;
        };
        QString tool;
        if (method == QLatin1String("pkexec")) {
            tool = pkexec;
        } else if (method == QLatin1String("sudo")) {
            tool = sudo;
        } else if (method == QLatin1String("kdesu")) {
            tool = kdesu;
        } else if (method == QLatin1String("run0")) {
            tool = run0;
        } else if (method == QLatin1String("sudo-nopasswd")) {
            tool = sudo;
        } else {
            return fail("S20");
        }
        if (tool.isEmpty()) {
            return fail("S20");
        }
        if (method == QLatin1String("run0") && systemdVersion < 257) {
            return fail("S20");
        }
        const bool noPasswd = method == QLatin1String("sudo-nopasswd");
        if (noPasswd && !sudoNoPasswdAllowed) {
            return fail("S42");
        }
        if (!helperInstalled || !policyInstalled) {
            return fail("S21");
        }
        if (method == QLatin1String("pkexec") && !pkexecSetuid) {
            return fail("S29");
        }
        if (noPasswd && sudoNoPasswd != QLatin1String("available")) {
            return fail("S43");
        }
        if (reasonCode) {
            reasonCode->clear();
        }
        return true;
    }
};
}
