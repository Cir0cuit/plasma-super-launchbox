// SPDX-License-Identifier: GPL-2.0-or-later
//
// Paths: every location Super Launchbox reads or writes, in one value type.
//
//   runtimeBase  $XDG_RUNTIME_DIR/superlaunchbox                 (0700; run dirs, sockets, xhost marker)
//   stateBase    $XDG_STATE_HOME/superlaunchbox                  (0700; per-token state, logs, history)
//   cacheBase    $XDG_CACHE_HOME/superlaunchbox                  (icon and signature cache)
//   unitDir      $XDG_CONFIG_HOME/systemd/user                   (login units)
//   dataBase     $XDG_DATA_HOME/superlaunchbox                   (Wine/Proton prefixes)
//   helper, runWrapper, probe                                    (installed libexec files)
//
// Every member function is a pure string computation; nothing here creates a file or a
// directory (the writers do that and set the modes). fromEnvironment() reads the XDG
// locations through QStandardPaths and $XDG_RUNTIME_DIR; an unset $XDG_RUNTIME_DIR gives an
// empty runtimeBase (RootSession refuses root launches then).
//
// Only builds compiled with SLB_TESTING (the *_test libraries, the test executables and
// slb-root-helper-test) honour the test variable that redirects helper, runWrapper and probe
// into a test libexec directory. The installed plugin never reads it.

#pragma once

#include <QDateTime>
#include <QStandardPaths>
#include <QString>

#include "slbglobal.h"
#include "testguard.h"

namespace SLB
{
struct Paths {
    QString runtimeBase; // $XDG_RUNTIME_DIR/superlaunchbox   (0700)
    QString stateBase; // QStandardPaths::GenericStateLocation + /superlaunchbox  (fallback ~/.local/state)
    QString cacheBase; // GenericCacheLocation + /superlaunchbox
    QString unitDir; // GenericConfigLocation + /systemd/user
    QString dataBase; // GenericDataLocation + /superlaunchbox
    QString helper, runWrapper, probe; // from slbglobal.h; the test libexec override applies only in SLB_TESTING builds
    QString helperNoPasswd; // the passwordless copy of the helper, the only one sudo-nopasswd starts

    /// The helper an elevation method starts: the passwordless copy for sudo-nopasswd, else the helper.
    QString helperFor(const QString &method) const
    {
        return method == QLatin1String("sudo-nopasswd") ? helperNoPasswd : helper;
    }

    QString stateDir(const QString &token) const // stateBase/<token>
    {
        return stateBase + QLatin1Char('/') + token;
    }
    QString runsDir(const QString &token) const // runtimeBase/<token>/runs
    {
        return runtimeBase + QLatin1Char('/') + token + QStringLiteral("/runs");
    }
    QString runDir(const QString &token, const QString &runId) const // runtimeBase/<token>/runs/<runId>
    {
        return runsDir(token) + QLatin1Char('/') + runId;
    }
    QString socketPath(const QString &rand) const // runtimeBase/root-<rand>.sock; rand = 16 lower-case hex
    {
        return runtimeBase + QStringLiteral("/root-") + rand + QStringLiteral(".sock");
    }
    QString logDir(const QString &token, const QString &itemId) const // stateBase/<token>/logs/<itemId>
    {
        return stateDir(token) + QStringLiteral("/logs/") + itemId;
    }
    /// …/<yyyyMMdd-HHmmss>-<runId>.log (local time in name)
    QString logFile(const QString &token, const QString &itemId, const QDateTime &startUtc, const QString &runId) const
    {
        return logDir(token, itemId) + QLatin1Char('/') + startUtc.toLocalTime().toString(QStringLiteral("yyyyMMdd-HHmmss")) + QLatin1Char('-') + runId
            + QStringLiteral(".log");
    }
    QString historyFile(const QString &token) const // stateBase/<token>/history.jsonl
    {
        return stateDir(token) + QStringLiteral("/history.jsonl");
    }
    QString lastArgsFile(const QString &token) const // stateBase/<token>/lastargs.json
    {
        return stateDir(token) + QStringLiteral("/lastargs.json");
    }
    QString statsFile(const QString &token) const // stateBase/<token>/stats.json
    {
        return stateDir(token) + QStringLiteral("/stats.json");
    }
    QString uiStateFile(const QString &token) const // stateBase/<token>/ui.json
    {
        return stateDir(token) + QStringLiteral("/ui.json");
    }
    QString configBackupDir(const QString &token) const // stateBase/<token>/config-backup
    {
        return stateDir(token) + QStringLiteral("/config-backup");
    }
    QString prefixDir(const QString &name) const // dataBase/prefixes/<name>
    {
        return dataBase + QStringLiteral("/prefixes/") + name;
    }
    QString trustFile(const QString &token) const // stateBase/<token>/trust.json
    {
        return stateDir(token) + QStringLiteral("/trust.json");
    }
    QString loginDir(const QString &token, const QString &itemId) const // stateBase/<token>/login/<itemId>
    {
        return stateDir(token) + QStringLiteral("/login/") + itemId;
    }
    QString instancesFile() const // stateBase/instances.json
    {
        return stateBase + QStringLiteral("/instances.json");
    }
    QString iconCacheDir() const // cacheBase/icons
    {
        return cacheBase + QStringLiteral("/icons");
    }
    QString xhostMarker() const // runtimeBase/xhost-root.json
    {
        return runtimeBase + QStringLiteral("/xhost-root.json");
    }

    /// SLB_ADOPT_DIR, where the helper keeps protected copies; $SLB_TEST_ADOPT_DIR in test builds.
    static QString adoptDirectory()
    {
#if defined(SLB_TESTING)
        const QString test = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        if (!test.isEmpty()) {
            return test;
        }
#endif
        return kAdoptDir;
    }

    static Paths fromEnvironment()
    {
        auto base = [](QStandardPaths::StandardLocation loc, const QString &fallback) {
            QString dir = QStandardPaths::writableLocation(loc);
            if (dir.isEmpty()) {
                dir = fallback;
            }
            return dir;
        };
        const QString home = qEnvironmentVariable("HOME");
        Paths p;
        const QString runtime = qEnvironmentVariable("XDG_RUNTIME_DIR");
        p.runtimeBase = runtime.isEmpty() ? QString() : runtime + QLatin1Char('/') + kSubdir;
        p.stateBase = base(QStandardPaths::GenericStateLocation, home + QStringLiteral("/.local/state")) + QLatin1Char('/') + kSubdir;
        p.cacheBase = base(QStandardPaths::GenericCacheLocation, home + QStringLiteral("/.cache")) + QLatin1Char('/') + kSubdir;
        p.unitDir = base(QStandardPaths::GenericConfigLocation, home + QStringLiteral("/.config")) + QStringLiteral("/systemd/user");
        p.dataBase = base(QStandardPaths::GenericDataLocation, home + QStringLiteral("/.local/share")) + QLatin1Char('/') + kSubdir;
        p.helper = kHelperPath;
        p.helperNoPasswd = kHelperNoPasswdPath;
        p.runWrapper = kRunWrapper;
        p.probe = kProbePath;
#if defined(SLB_TESTING)
        const QString libexec = qEnvironmentVariable("SLB_TEST_LIBEXEC");
        if (!libexec.isEmpty()) {
            p.helper = libexec + QStringLiteral("/slb-root-helper");
            p.helperNoPasswd = libexec + QStringLiteral("/slb-root-helper-nopasswd");
            p.runWrapper = libexec + QStringLiteral("/slb-run");
            p.probe = libexec + QStringLiteral("/slb-probe");
        }
        TestGuard::checkPaths({p.runtimeBase, p.stateBase, p.cacheBase, p.unitDir, p.dataBase});
#endif
        return p;
    }
};
}
