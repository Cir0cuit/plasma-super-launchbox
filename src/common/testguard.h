// SPDX-License-Identifier: GPL-2.0-or-later
//
// SLB::TestGuard — the tripwire of the test harness.
//
// Compiled in only with SLB_TESTING (the *_test libraries and the test executables). In every
// other build the three functions are empty inlines, so the installed plugin carries no test
// hook at all (checked by tst_release_build_hooks).
//
//  * checkProgram(absPath) is called before every QProcess start in core (RootSession,
//    XhostGuard, SignatureChecker, IconProvider, ToolProbe, LogTail). It aborts the test (qFatal)
//    unless the program is one of the harness's stub tools, a file in the test libexec directory
//    or the test home (stub scripts written by the test), a binary built in the build tree,
//    /bin/sh or /usr/bin/sh, or — only when the test allows it — the real gpg.
//  * checkBus(systemBus, unitName) is called by DBusSystemdClient for every call. The system bus
//    aborts unless a DBUS test started its own dbus-daemon as the system bus
//    ($SLB_TEST_PRIVATE_SYSTEM_BUS == $DBUS_SYSTEM_BUS_ADDRESS, inside the private session bus).
//    The session bus is allowed only when it is the private bus of a DBUS test (exported by the
//    harness), or for opt-in integration tests on units named app-superlaunchbox-zztest00_*.
//  * fixedPathRoot() is the prefix ToolProbe puts in front of fixed candidate paths (such as
//    kdesu under /usr/lib*/libexec/kf6/), an empty tree in tests; "" outside tests.

#pragma once

#include <QString>
#include <QStringList>

#if defined(SLB_TESTING)
#include <QDir>
#include <QFileInfo>
#include <QtGlobal>

#include <pwd.h>
#include <unistd.h>
#endif

namespace SLB::TestGuard
{
#if defined(SLB_TESTING)
namespace Detail
{
inline bool below(const QString &path, const QString &dir)
{
    if (dir.isEmpty()) {
        return false;
    }
    const QString base = QDir::cleanPath(dir);
    return path == base || path.startsWith(base + QLatin1Char('/'));
}

inline QString testHome()
{
    // HOME of a test is <build>/test/homes/<name>/home; the test home is its parent.
    const QString home = qEnvironmentVariable("HOME");
    return home.isEmpty() ? QString() : QFileInfo(home).absolutePath();
}
}

/// Called by every QProcess start in core (RootSession, XhostGuard, SignatureChecker, IconProvider,
/// ToolProbe, LogTail). qFatal unless absPath is below $SLB_TEST_STUBS, $SLB_TEST_LIBEXEC or the test
/// home (stub scripts), is the built helper/probe, is /bin/sh or /usr/bin/sh, or (only with
/// SLB_TEST_ALLOW_GPG=1) the real gpg.
inline void checkProgram(const QString &absPath)
{
    const QString path = QDir::cleanPath(absPath);
    if (!QFileInfo(absPath).isAbsolute()) {
        qFatal("SLB TestGuard: refusing to start a program without an absolute path: %s", qPrintable(absPath));
    }
    if (path == QLatin1String("/bin/sh") || path == QLatin1String("/usr/bin/sh")) {
        return;
    }
    if (Detail::below(path, qEnvironmentVariable("SLB_TEST_STUBS")) || Detail::below(path, qEnvironmentVariable("SLB_TEST_LIBEXEC"))
        || Detail::below(path, Detail::testHome())) {
        return;
    }
    const QString canonical = QFileInfo(path).canonicalFilePath();
    if (!canonical.isEmpty() && Detail::below(canonical, qEnvironmentVariable("SLB_BUILD_DIR"))) {
        return; // a binary built in the build tree (slb-probe, slb-root-helper-test, a test executable)
    }
    if (qEnvironmentVariableIntValue("SLB_TEST_ALLOW_GPG") == 1) {
        const QString name = QFileInfo(path).fileName();
        if ((name == QLatin1String("gpg") || name == QLatin1String("gpg2"))
            && (Detail::below(path, QStringLiteral("/usr/bin")) || Detail::below(path, QStringLiteral("/bin"))
                || Detail::below(path, QStringLiteral("/usr/local/bin")))) {
            return;
        }
    }
    qFatal("SLB TestGuard: a test tried to start a real program: %s", qPrintable(absPath));
}

/// Called by Paths::fromEnvironment(). qFatal when a state, cache, config, data or runtime location
/// lies in the real user's own directories (~/.local, ~/.config, ~/.cache of the passwd home, or
/// /run/user/<uid>): a test binary started outside ctest inherits the real HOME and XDG variables
/// and would otherwise read and delete the user's real widget state.
inline void checkPaths(const QStringList &locations)
{
    const struct passwd *pw = getpwuid(getuid());
    const QString realHome = pw && pw->pw_dir ? QDir::cleanPath(QString::fromLocal8Bit(pw->pw_dir)) : QString();
    const QString realRuntime = QStringLiteral("/run/user/%1").arg(getuid());
    for (const QString &location : locations) {
        if (location.isEmpty()) {
            continue;
        }
        const QString path = QDir::cleanPath(location);
        const bool real = Detail::below(path, realRuntime)
            || (!realHome.isEmpty()
                && (Detail::below(path, realHome + QStringLiteral("/.local")) || Detail::below(path, realHome + QStringLiteral("/.config"))
                    || Detail::below(path, realHome + QStringLiteral("/.cache"))));
        if (real) {
            qFatal("SLB TestGuard: a test would use the real user's directory %s; run tests through ctest", qPrintable(path));
        }
    }
}

/// True when the system bus is a private dbus-daemon a DBUS test started itself.
inline bool privateSystemBus()
{
    const QString privateSystem = qEnvironmentVariable("SLB_TEST_PRIVATE_SYSTEM_BUS");
    return !privateSystem.isEmpty() && qEnvironmentVariable("DBUS_SYSTEM_BUS_ADDRESS") == privateSystem
        && !qEnvironmentVariable("SLB_TEST_PRIVATE_BUS").isEmpty();
}

/// Called by DBusSystemdClient for every call. System bus: qFatal unless privateSystemBus(). Session
/// bus: allowed when DBUS_SESSION_BUS_ADDRESS == $SLB_TEST_PRIVATE_BUS, or when SLB_TEST_INTEGRATION=1
/// and unitName (if any) starts with "app-superlaunchbox-zztest00_"; otherwise qFatal.
inline void checkBus(bool systemBus, const QString &unitName = {})
{
    if (systemBus) {
        if (privateSystemBus()) {
            return;
        }
        qFatal("SLB TestGuard: a test tried to use the system bus (unit %s)", qPrintable(unitName));
    }
    const QString privateBus = qEnvironmentVariable("SLB_TEST_PRIVATE_BUS");
    if (!privateBus.isEmpty() && qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS") == privateBus) {
        return;
    }
    if (qEnvironmentVariableIntValue("SLB_TEST_INTEGRATION") == 1
        && (unitName.isEmpty() || unitName.startsWith(QLatin1String("app-superlaunchbox-zztest00_")))) {
        return;
    }
    qFatal("SLB TestGuard: a test tried to use a session bus that is not its private bus (unit %s)", qPrintable(unitName));
}

/// Prefix for fixed candidate paths (ToolProbe, helper self-checks are not affected): $SLB_TEST_ROOTFS.
inline QString fixedPathRoot()
{
    return qEnvironmentVariable("SLB_TEST_ROOTFS");
}
#else
inline void checkProgram(const QString &)
{
}
inline void checkBus(bool, const QString & = {})
{
}
inline QString fixedPathRoot()
{
    return {};
}
inline void checkPaths(const QStringList &)
{
}
#endif
}
