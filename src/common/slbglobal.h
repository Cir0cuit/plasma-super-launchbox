// SPDX-License-Identifier: GPL-2.0-or-later
//
// Constants, the logging category and process-wide helpers shared by every Qt target of
// Super Launchbox (the core and shortcuts QML modules, slb-probe and the test libraries).
//
// The paths below are compile definitions set by src/CMakeLists.txt from the same CMake
// variables that are baked into the polkit policy, so the module, the policy and the
// installed files always agree. Test builds (SLB_TESTING) may redirect the helper, run wrapper
// and probe through Paths (paths.h), never through these constants.
//
// SLB_LOG is defined once per shared object / executable in core/slbglobal.cpp (hidden
// visibility keeps the copies apart). Enable it with
//   QT_LOGGING_RULES="io.github.cir0cuit.superlaunchbox.debug=true"
//
// slbInterval(): every timer interval and timeout of the module goes through it, so
// tests can shrink 30 s retries and 5 s debounces with $SLB_TEST_TIME_SCALE.
//
// scanPool() / workerPool(): the module's private thread pools. Never use
// QThreadPool::globalInstance(): plasmashell shares it with every applet, and a walk on a hung
// network mount would block all of them.

#pragma once

#include <QLoggingCategory>
#include <QString>

#include <algorithm>
#include <cmath>

class QThreadPool;

Q_DECLARE_LOGGING_CATEGORY(SLB_LOG) // category "io.github.cir0cuit.superlaunchbox"; defined once per module .so

namespace SLB
{
inline const QString kAppletId = QStringLiteral("io.github.cir0cuit.superlaunchbox");
inline const QString kComponentName = kAppletId; // KNotification, KGlobalAccel, icon name
inline const QString kUnitPrefix = QStringLiteral("app-superlaunchbox-");
inline const QString kUserSlice = QStringLiteral("app-superlaunchbox.slice");
inline const QString kRootPrefix = QStringLiteral("superlaunchbox-");
inline const QString kRootSlice = QStringLiteral("superlaunchbox.slice");
inline const QString kSubdir = QStringLiteral("superlaunchbox"); // runtime/state/cache subdir
inline const QString kHelperPath = QStringLiteral(SLB_HELPER_PATH);
inline const QString kHelperNoPasswdPath = QStringLiteral(SLB_HELPER_NOPASSWD_PATH); // the copy sudo -n starts
inline const QString kRunWrapper = QStringLiteral(SLB_RUN_PATH);
inline const QString kProbePath = QStringLiteral(SLB_PROBE_PATH);
inline const QString kPolicyFile = QStringLiteral(SLB_POLICY_FILE);
inline const QString kAdoptDir = QStringLiteral(SLB_ADOPT_DIR);
inline const QString kSudoersToolPath = QStringLiteral(SLB_SUDOERS_TOOL_PATH); // slb-sudoers
inline const QString kSudoersFindPath = QStringLiteral(SLB_SUDOERS_FIND_PATH); // slb-sudoers-find
inline const QString kSudoersPolicyFile = QStringLiteral(SLB_SUDOERS_POLICY_FILE);
inline constexpr int kApiVersion = SLB_API_VERSION;
inline constexpr int kProtocolVersion = 1; // helper channel protocol
inline constexpr int kExtractorVersion = 1; // icon cache invalidation

/// Every interval and timeout goes through this. Returns ms; with SLB_TESTING it is multiplied
/// by $SLB_TEST_TIME_SCALE (float, default 1), minimum 1 ms. Values <= 0 (zero timers) are returned unchanged.
inline int slbInterval(int ms)
{
#if defined(SLB_TESTING)
    if (ms <= 0) {
        return ms;
    }
    bool ok = false;
    const double scale = qEnvironmentVariable("SLB_TEST_TIME_SCALE").toDouble(&ok);
    if (!ok || !(scale > 0.0)) {
        return ms;
    }
    const double scaled = std::round(double(ms) * scale);
    return int(std::clamp(scaled, 1.0, 2147483647.0));
#else
    return ms;
#endif
}

/// Private thread pools of the module, created on first use (defined in slbglobal.cpp).
/// scanPool(): at most 2 threads, folder walks only. workerPool(): at most
/// 4 threads, every other QtConcurrent::run of the module (hashing, safety checks, history load, icon
/// cache, sidecar I/O). Never QThreadPool::globalInstance(), which plasmashell shares with all applets.
QThreadPool *scanPool();
QThreadPool *workerPool();
}
