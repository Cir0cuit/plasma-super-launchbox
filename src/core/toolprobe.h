// SPDX-License-Identifier: GPL-2.0-or-later
//
// ToolProbe — what the host offers, probed asynchronously once per process.
//
// Detection uses QStandardPaths::findExecutable over plasmashell's PATH plus fixed candidate
// paths (kdesu under libexec, Wine/Proton/Steam/umu, Java), prefixed with
// TestGuard::fixedPathRoot() in test builds. Versions come from async QProcess calls of trusted
// system tools only (run0 --version, systemctl --version, sudo -V, wine --version,
// pkexec --version), never from items. pkexecSetuid from QFileInfo + S_ISUID; kdesuMaySu from
// /etc/os-release ID=arch or super-user-command=su; helper/policy as ModuleInfo;
// graphicalSessionActive from SystemdClient::getUnitState(Session, "graphical-session.target");
// fusermount only when /dev/fuse is usable; tmpNoexec from /proc/self/mountinfo;
// userCgroupControllers from the user manager's cgroup.controllers; sleep via findExecutable.
//
// probeSudoNoPasswd() turns on the `sudo -n -l <helper>` and `sudo -n -l` checks for the rest of
// the process and probes again; LaunchboxInstance calls it when its allowPasswordlessSudo setting is
// on, the Security page when it opens, after each set-up or removal and when the user asks to check
// again. sudoNoPasswd shows the result.
//
// installHint(toolId) gives one copy-paste install command for this distribution (ID / ID_LIKE:
// fedora, debian|ubuntu, arch) for xvfb, xhost, squashfs, gpg, wine, java, libfuse2, kdesu; ""
// when unknown.
//
// shared() is created lazily (parent QCoreApplication) and probes on first use, never in the
// constructor. The public constructor, setSharedForTesting() and setSnapshotForTesting() exist for
// tests; production code never calls the last two.

#pragma once

#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QVariantList>
#include <QVariantMap>

#include <memory>

#include "toolinfo.h"

namespace SLB
{
class ToolProbe : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("use LaunchboxInstance.tools")

    /// STATE: the first probe finished.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: [{id,name,path,tested}] of installed terminals.
    Q_PROPERTY(QVariantList terminals READ terminals NOTIFY changed)
    /// STATE: id of Plasma's default terminal (ToolSnapshot::defaultTerminalId).
    Q_PROPERTY(QString defaultTerminal READ defaultTerminal NOTIFY changed)
    /// STATE: [{id,available,reason}] for pkexec,sudo,kdesu,run0,sudo-nopasswd. sudo-nopasswd is listed as
    /// the probe found it; whether a widget allows it (allowPasswordlessSudo, S42) is that widget's matter.
    Q_PROPERTY(QVariantList elevators READ elevators NOTIFY changed)
    /// STATE: [{id,kind,name,path,version}].
    Q_PROPERTY(QVariantList wineRunners READ wineRunners NOTIFY changed)
    /// STATE: [{path,home,gui}].
    Q_PROPERTY(QVariantList javaRuntimes READ javaRuntimes NOTIFY changed)
    /// STATE: {xvfbRun:bool, xhost:bool, gpg:bool, unsquashfs:bool, flatpak:bool, stdbuf:bool, systemdUser:bool,
    /// graphicalSessionActive:bool, helperInstalled:bool, policyInstalled:bool}
    Q_PROPERTY(QVariantMap tools READ toolsMap NOTIFY changed)
    /// STATE: {state, sudoersLine, sudoRs, helperRule, accountRule, mainHelperRule} of passwordless sudo for the root
    /// helper. state: "available" | "needs-password" | "missing" (no sudo) | "no-helper" (S21) |
    /// "checking" | "unknown" (probeSudoNoPasswd() not called yet). sudoersLine: the NOPASSWD rule the
    /// user could add. helperRule / accountRule: "yes" | "no" | "" whether the user's NOPASSWD
    /// rules, as `sudo -n -l` lists them, cover the helper / every command; mainHelperRule likewise
    /// whether one names slb-root-helper itself (an older hand-made rule that lets any program start
    /// the helper without a password, so "only programs I approve" protects nothing); "" = not known
    /// (yet, or "checking": a listing from before a change is never shown as current).
    Q_PROPERTY(QVariantMap sudoNoPasswd READ sudoNoPasswdInfo NOTIFY changed)

public:
    explicit ToolProbe(QObject *parent = nullptr);
    ~ToolProbe() override;

    static ToolProbe *shared(); // process-wide, lazily created, probes on first use
    static void setSharedForTesting(ToolProbe *probe); // tests only
    /// Tests only: replaces the snapshot, sets available, emits changed (no probing afterwards).
    void setSnapshotForTesting(const ToolSnapshot &snapshot);

    ToolSnapshot snapshot() const; // copy, thread-safe

    bool available() const;
    QString errorText() const;
    QVariantList terminals() const;
    QString defaultTerminal() const;
    QVariantList elevators() const;
    QVariantList wineRunners() const;
    QVariantList javaRuntimes() const;
    QVariantMap toolsMap() const;
    QVariantMap sudoNoPasswdInfo() const;

    Q_INVOKABLE void refresh(); // re-probe (async)
    Q_INVOKABLE void probeSudoNoPasswd(); // include `sudo -n -l <helper>` from now on, and re-probe (async)
    Q_INVOKABLE QString installHint(const QString &toolId) const; // one copy-paste command for this distro, "" if unknown
    void refreshFlatpakApps(); // async `flatpak list --app --columns=application`

Q_SIGNALS:
    void changed();
    void availableChanged();
    void errorTextChanged();
    void flatpakAppsChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
