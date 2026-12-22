// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_api_cpp — freezes every public C++ signature of every header in src/.
//
// Each function of the table takes the address of every public function and member function
// through a static_cast to its exact type (SLB_FREEZE_FREE / SLB_FREEZE_MEMBER), checks the type
// of every public data member (SLB_FREEZE_FIELD) and that every public constructor accepts its
// parameter list (std::is_constructible). A changed signature no longer compiles; taking the
// addresses makes the linker demand a definition, so the test also proves that the units define
// everything the headers declare. The plain-C++ headers of slb_safety and the root helper are
// frozen here too (the test links slb_helper_core and slb_safety). The .shortcuts module is frozen
// in tst_api_shortcuts.
//
// The table was generated from the headers' declarations; a header change updates the header and
// this table together.

#include <QObject>
#include <QTest>

#include <type_traits>

#include "apicheck.h"

#include "itemtypes.h"
#include "jsonutil.h"
#include "launchplan.h"
#include "paths.h"
#include "settingstypes.h"
#include "slbglobal.h"
#include "testguard.h"
#include "toolinfo.h"
#include "envfilter.h"
#include "pathcheck.h"
#include "protocol.h"
#include "unituser.h"
#include "appimage.h"
#include "elf.h"
#include "pe.h"
#include "shebang.h"
#include "squashfs.h"
#include "zipmanifest.h"
#include "adopt.h"
#include "runner.h"
#include "session.h"
#include "batchrunner.h"
#include "chainscript.h"
#include "commandbuilder.h"
#include "configmigration.h"
#include "dbussystemdclient.h"
#include "desktopentry.h"
#include "envbuilder.h"
#include "fileclassifier.h"
#include "fileops.h"
#include "folderscanner.h"
#include "history.h"
#include "iconprovider.h"
#include "instanceregistry.h"
#include "itemfiltermodel.h"
#include "itemmodel.h"
#include "itemstore.h"
#include "krunnerservice.h"
#include "launchboxinstance.h"
#include "launcher.h"
#include "loginmanager.h"
#include "loginunit.h"
#include "logstore.h"
#include "logtail.h"
#include "moduleinfo.h"
#include "notifier.h"
#include "programresolver.h"
#include "rootsession.h"
#include "runoptions.h"
#include "runtracker.h"
#include "safetychecker.h"
#include "settingsresolver.h"
#include "sidecar.h"
#include "signaturechecker.h"
#include "systemdclient.h"
#include "terminals.h"
#include "toolprobe.h"
#include "truststore.h"
#include "unitnames.h"
#include "xhostguard.h"


namespace SLB
{
[[maybe_unused]] void freeze_common_itemtypes()
{
    SLB_FREEZE_FREE(kindId, QString (*)(Kind));
    SLB_FREEZE_FREE(kindFromId, Kind (*)(QStringView));
    SLB_FREEZE_FREE(kindToggleId, QString (*)(Kind));
    SLB_FREEZE_FIELD(Finding, code, QString);
    SLB_FREEZE_FIELD(Finding, severity, Severity);
    SLB_FREEZE_FIELD(Finding, args, QStringList);
    SLB_FREEZE_FIELD(KindHints, defaultMode, QString);
    SLB_FREEZE_FIELD(KindHints, interpreter, QString);
    SLB_FREEZE_FIELD(KindHints, interpreterArg, QString);
    SLB_FREEZE_FIELD(KindHints, interpreterProgram, QString);
    SLB_FREEZE_FIELD(KindHints, extension, QString);
    SLB_FREEZE_FIELD(KindHints, shebangProblem, QString);
    SLB_FREEZE_FIELD(KindHints, elfMachine, QString);
    SLB_FREEZE_FIELD(KindHints, foreignArch, bool);
    SLB_FREEZE_FIELD(KindHints, elfGui, bool);
    SLB_FREEZE_FIELD(KindHints, elfStatic, bool);
    SLB_FREEZE_FIELD(KindHints, appImageType, int);
    SLB_FREEZE_FIELD(KindHints, appImageRuntime, QString);
    SLB_FREEZE_FIELD(KindHints, appImageTruncated, bool);
    SLB_FREEZE_FIELD(KindHints, appImageNeedsLibfuse2, bool);
    SLB_FREEZE_FIELD(KindHints, appImageUpdateInfo, QString);
    SLB_FREEZE_FIELD(KindHints, peSubsystem, QString);
    SLB_FREEZE_FIELD(KindHints, peDotNet, bool);
    SLB_FREEZE_FIELD(KindHints, peExtensionRole, QString);
    SLB_FREEZE_FIELD(KindHints, winePrefix, QString);
    SLB_FREEZE_FIELD(KindHints, desktopTerminal, bool);
    SLB_FREEZE_FIELD(KindHints, desktopIsLink, bool);
    SLB_FREEZE_FIELD(KindHints, desktopUrl, QString);
    SLB_FREEZE_FIELD(KindHints, desktopUntrusted, bool);
    SLB_FREEZE_FIELD(KindHints, desktopSubstituteUid, bool);
    SLB_FREEZE_FIELD(KindHints, desktopTryExecMissing, bool);
    SLB_FREEZE_FIELD(KindHints, desktopActions, QStringList);
    SLB_FREEZE_FIELD(KindHints, desktopActionNames, QStringList);
    SLB_FREEZE_FIELD(KindHints, elfInterp, QString);
    SLB_FREEZE_FIELD(KindHints, flatpakAppId, QString);
    SLB_FREEZE_FIELD(KindHints, flatpakBranch, QString);
    SLB_FREEZE_FIELD(KindHints, flatpakInstalled, bool);
    SLB_FREEZE_FIELD(KindHints, jarRunnable, bool);
    SLB_FREEZE_FIELD(KindHints, venvPath, QString);
    SLB_FREEZE_FIELD(ItemInfo, key, QString);
    SLB_FREEZE_FIELD(ItemInfo, itemId, QString);
    SLB_FREEZE_FIELD(ItemInfo, path, QString);
    SLB_FREEZE_FIELD(ItemInfo, canonicalPath, QString);
    SLB_FREEZE_FIELD(ItemInfo, folderId, QString);
    SLB_FREEZE_FIELD(ItemInfo, relPath, QString);
    SLB_FREEZE_FIELD(ItemInfo, kind, Kind);
    SLB_FREEZE_FIELD(ItemInfo, executable, bool);
    SLB_FREEZE_FIELD(ItemInfo, hiddenFile, bool);
    SLB_FREEZE_FIELD(ItemInfo, size, qint64);
    SLB_FREEZE_FIELD(ItemInfo, mtimeNs, qint64);
    SLB_FREEZE_FIELD(ItemInfo, inode, quint64);
    SLB_FREEZE_FIELD(ItemInfo, dev, quint64);
    SLB_FREEZE_FIELD(ItemInfo, scannedName, QString);
    SLB_FREEZE_FIELD(ItemInfo, comment, QString);
    SLB_FREEZE_FIELD(ItemInfo, version, QString);
    SLB_FREEZE_FIELD(ItemInfo, themeIcon, QString);
    SLB_FREEZE_FIELD(ItemInfo, fallbackIcon, QString);
    SLB_FREEZE_FIELD(ItemInfo, hints, KindHints);
    SLB_FREEZE_FIELD(ItemInfo, findings, QList<Finding>);
    SLB_FREEZE_FIELD(ChainStep, key, QString);
    SLB_FREEZE_FIELD(ChainStep, args, QStringList);
    SLB_FREEZE_FIELD(ChainStep, hasArgs, bool);
    SLB_FREEZE_FIELD(ChainDef, id, QString);
    SLB_FREEZE_FIELD(ChainDef, name, QString);
    SLB_FREEZE_FIELD(ChainDef, icon, QString);
    SLB_FREEZE_FIELD(ChainDef, steps, QList<ChainStep>);
    SLB_FREEZE_FIELD(ChainDef, mode, QString);
    SLB_FREEZE_FIELD(ChainDef, stopOnFailure, bool);
    SLB_FREEZE_FIELD(ChainDef, window, QString);
    SLB_FREEZE_FIELD(SignatureState, status, SignatureState::Status);
    SLB_FREEZE_FIELD(SignatureState, fingerprint, QString);
    SLB_FREEZE_FIELD(ItemStats, count, int);
    SLB_FREEZE_FIELD(ItemStats, successCount, int);
    SLB_FREEZE_FIELD(ItemStats, failureCount, int);
    SLB_FREEZE_FIELD(ItemStats, firstStartMs, qint64);
    SLB_FREEZE_FIELD(ItemStats, lastStartMs, qint64);
    SLB_FREEZE_FIELD(ItemStats, lastEndMs, qint64);
    SLB_FREEZE_FIELD(ItemStats, lastDurationMs, qint64);
    SLB_FREEZE_FIELD(ItemStats, avgDurationMs, qint64);
    SLB_FREEZE_FIELD(ItemStats, totalDurationMs, qint64);
    SLB_FREEZE_FIELD(ItemStats, lastOutcome, QString);
    SLB_FREEZE_FIELD(ItemStats, lastRunId, QString);
    SLB_FREEZE_FIELD(ItemStats, lastExitCode, int);
    SLB_FREEZE_FIELD(ItemStats, usageScore, double);
    SLB_FREEZE_FIELD(ItemStats, lastLogPath, QString);
}
}

namespace SLB
{
[[maybe_unused]] void freeze_common_jsonutil()
{
    SLB_FREEZE_FREE(permissionsFromMode, QFileDevice::Permissions (*)(int));
    SLB_FREEZE_FREE(writeFileAtomic, bool (*)(const QString &, const QByteArray &, int));
    SLB_FREEZE_FREE(readJsonFile, std::optional<QJsonDocument> (*)(const QString &, qint64));
    SLB_FREEZE_FREE(toVariant, QVariant (*)(const QJsonValue &));
    SLB_FREEZE_FREE(fromVariant, QJsonValue (*)(const QVariant &));
    SLB_FREEZE_FREE(compactJson, QString (*)(const QJsonObject &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_common_launchplan()
{
    SLB_FREEZE_FIELD(UnitSpec, name, QString);
    SLB_FREEZE_FIELD(UnitSpec, description, QString);
    SLB_FREEZE_FIELD(UnitSpec, slice, QString);
    SLB_FREEZE_FIELD(UnitSpec, execArgv, QStringList);
    SLB_FREEZE_FIELD(UnitSpec, type, QString);
    SLB_FREEZE_FIELD(UnitSpec, exitType, QString);
    SLB_FREEZE_FIELD(UnitSpec, remainAfterExit, bool);
    SLB_FREEZE_FIELD(UnitSpec, workingDirectory, QString);
    SLB_FREEZE_FIELD(UnitSpec, environment, QStringList);
    SLB_FREEZE_FIELD(UnitSpec, unsetEnvironment, QStringList);
    SLB_FREEZE_FIELD(UnitSpec, standardInput, QString);
    SLB_FREEZE_FIELD(UnitSpec, outputMode, QString);
    SLB_FREEZE_FIELD(UnitSpec, outputFile, QString);
    SLB_FREEZE_FIELD(UnitSpec, syslogIdentifier, QString);
    SLB_FREEZE_FIELD(UnitSpec, timeoutStopUSec, quint64);
    SLB_FREEZE_FIELD(UnitSpec, nice, std::optional<int>);
    SLB_FREEZE_FIELD(UnitSpec, ioClass, std::optional<int>);
    SLB_FREEZE_FIELD(UnitSpec, ioPriority, std::optional<int>);
    SLB_FREEZE_FIELD(UnitSpec, cpuQuotaPerSecUSec, std::optional<quint64>);
    SLB_FREEZE_FIELD(UnitSpec, memoryMax, std::optional<quint64>);
    SLB_FREEZE_FIELD(UnitSpec, memoryHigh, std::optional<quint64>);
    SLB_FREEZE_FIELD(UnitSpec, cpuWeight, std::optional<quint64>);
    SLB_FREEZE_FIELD(UnitSpec, restart, QString);
    SLB_FREEZE_FIELD(UnitSpec, restartUSec, quint64);
    SLB_FREEZE_FIELD(UnitSpec, startLimitIntervalUSec, std::optional<quint64>);
    SLB_FREEZE_FIELD(UnitSpec, startLimitBurst, std::optional<quint32>);
    SLB_FREEZE_FIELD(FileToWrite, name, QString);
    SLB_FREEZE_FIELD(FileToWrite, content, QByteArray);
    SLB_FREEZE_FIELD(FileToWrite, mode, int);
    SLB_FREEZE_FIELD(RootDisplay, enabled, bool);
    SLB_FREEZE_FIELD(RootDisplay, waylandAbs, QString);
    SLB_FREEZE_FIELD(RootDisplay, x11Display, QString);
    SLB_FREEZE_FIELD(RootDisplay, xauthority, QString);
    SLB_FREEZE_FIELD(RootDisplay, needsXhost, bool);
    SLB_FREEZE_FIELD(RootItemSpec, argv, QStringList);
    SLB_FREEZE_FIELD(RootItemSpec, itemArgIndex, int);
    SLB_FREEZE_FIELD(RootItemSpec, env, QStringList);
    SLB_FREEZE_FIELD(RootItemSpec, cwd, QString);
    SLB_FREEZE_FIELD(RootItemSpec, unitSuffix, QString);
    SLB_FREEZE_FIELD(RootItemSpec, description, QString);
    SLB_FREEZE_FIELD(RootItemSpec, display, RootDisplay);
    SLB_FREEZE_FIELD(RootItemSpec, nice, std::optional<int>);
    SLB_FREEZE_FIELD(RootItemSpec, ioClass, std::optional<int>);
    SLB_FREEZE_FIELD(RootItemSpec, ioPriority, std::optional<int>);
    SLB_FREEZE_FIELD(RootItemSpec, cpuQuotaPercent, std::optional<quint64>);
    SLB_FREEZE_FIELD(RootItemSpec, memoryMax, std::optional<quint64>);
    SLB_FREEZE_FIELD(RootItemSpec, memoryHigh, std::optional<quint64>);
    SLB_FREEZE_FIELD(RootItemSpec, cpuWeight, std::optional<quint64>);
    SLB_FREEZE_FIELD(RootItemSpec, allowDangerousEnv, bool);
    SLB_FREEZE_FIELD(RootItemSpec, pin, std::optional<RootItemSpec::Pin>);
    SLB_FREEZE_FIELD(RootItemSpec, runId, QString);
    SLB_FREEZE_FIELD(RootItemSpec, itemKey, QString);
    SLB_FREEZE_FIELD(RootItemSpec::Pin, sha256, QString);
    SLB_FREEZE_FIELD(RootItemSpec::Pin, dev, quint64);
    SLB_FREEZE_FIELD(RootItemSpec::Pin, ino, quint64);
    SLB_FREEZE_FIELD(RootItemSpec::Pin, size, qint64);
    SLB_FREEZE_FIELD(RootItemSpec::Pin, mtimeNs, qint64);
    SLB_FREEZE_FIELD(RootItemSpec::Pin, ctimeNs, qint64);
    SLB_FREEZE_FIELD(ElevatedRequest, method, QString);
    SLB_FREEZE_FIELD(ElevatedRequest, tty, bool);
    SLB_FREEZE_FIELD(ElevatedRequest, elevatorArgv, QStringList);
    SLB_FREEZE_FIELD(ElevatedRequest, elevatorEnv, QStringList);
    SLB_FREEZE_FIELD(ElevatedRequest, socketPath, QString);
    SLB_FREEZE_FIELD(ElevatedRequest, items, QList<RootItemSpec>);
    SLB_FREEZE_FIELD(ElevatedRequest, approveKey, QString);
    SLB_FREEZE_FIELD(LaunchInput, item, ItemInfo);
    SLB_FREEZE_FIELD(LaunchInput, settings, EffectiveSettings);
    SLB_FREEZE_FIELD(LaunchInput, extraArgs, QStringList);
    SLB_FREEZE_FIELD(LaunchInput, desktopArgv, QStringList);
    SLB_FREEZE_FIELD(LaunchInput, desktopPlainArgv, QStringList);
    SLB_FREEZE_FIELD(LaunchInput, desktopArgsPassed, bool);
    SLB_FREEZE_FIELD(LaunchInput, desktopOptionsLeftOut, bool);
    SLB_FREEZE_FIELD(LaunchInput, desktopWorkDir, QString);
    SLB_FREEZE_FIELD(LaunchInput, desktopAction, QString);
    SLB_FREEZE_FIELD(LaunchInput, pin, std::optional<RootItemSpec::Pin>);
    SLB_FREEZE_FIELD(BuildContext, token, QString);
    SLB_FREEZE_FIELD(BuildContext, runId, QString);
    SLB_FREEZE_FIELD(BuildContext, paths, Paths);
    SLB_FREEZE_FIELD(BuildContext, tools, ToolSnapshot);
    SLB_FREEZE_FIELD(BuildContext, baseEnv, QProcessEnvironment);
    SLB_FREEZE_FIELD(BuildContext, activationToken, QString);
    SLB_FREEZE_FIELD(BuildContext, nowUtc, QDateTime);
    SLB_FREEZE_FIELD(BuildContext, batchId, QString);
    SLB_FREEZE_FIELD(BuildContext, chainId, QString);
    SLB_FREEZE_FIELD(LaunchPlan, kind, LaunchPlan::Kind);
    SLB_FREEZE_FIELD(LaunchPlan, error, QString);
    SLB_FREEZE_FIELD(LaunchPlan, errorArgs, QStringList);
    SLB_FREEZE_FIELD(LaunchPlan, runId, QString);
    SLB_FREEZE_FIELD(LaunchPlan, itemKey, QString);
    SLB_FREEZE_FIELD(LaunchPlan, itemId, QString);
    SLB_FREEZE_FIELD(LaunchPlan, itemName, QString);
    SLB_FREEZE_FIELD(LaunchPlan, primary, UnitSpec);
    SLB_FREEZE_FIELD(LaunchPlan, trackedUnit, QString);
    SLB_FREEZE_FIELD(LaunchPlan, stepUnitPattern, QStringList);
    SLB_FREEZE_FIELD(LaunchPlan, runDir, QString);
    SLB_FREEZE_FIELD(LaunchPlan, runDirFiles, QList<FileToWrite>);
    SLB_FREEZE_FIELD(LaunchPlan, elevated, std::optional<ElevatedRequest>);
    SLB_FREEZE_FIELD(LaunchPlan, openUrl, QString);
    SLB_FREEZE_FIELD(LaunchPlan, logPath, QString);
    SLB_FREEZE_FIELD(LaunchPlan, journalIdentifier, QString);
    SLB_FREEZE_FIELD(LaunchPlan, displayArgv, QStringList);
    SLB_FREEZE_FIELD(LaunchPlan, mode, QString);
    SLB_FREEZE_FIELD(LaunchPlan, elevatedRun, bool);
    SLB_FREEZE_FIELD(LaunchPlan, warnings, QStringList);
    SLB_FREEZE_FIELD(LaunchPlan, logHeader, QByteArray);
    SLB_FREEZE_FIELD(LaunchPlan, stopTimeoutSec, int);
    SLB_FREEZE_FIELD(LaunchPlan, hold, QString);
    SLB_FREEZE_FIELD(LaunchPlan, outerUnit, QString);
    SLB_FREEZE_FIELD(RunRecord, runId, QString);
    SLB_FREEZE_FIELD(RunRecord, token, QString);
    SLB_FREEZE_FIELD(RunRecord, itemKey, QString);
    SLB_FREEZE_FIELD(RunRecord, itemId, QString);
    SLB_FREEZE_FIELD(RunRecord, itemName, QString);
    SLB_FREEZE_FIELD(RunRecord, kind, QString);
    SLB_FREEZE_FIELD(RunRecord, mode, QString);
    SLB_FREEZE_FIELD(RunRecord, method, QString);
    SLB_FREEZE_FIELD(RunRecord, root, bool);
    SLB_FREEZE_FIELD(RunRecord, primaryUnit, QString);
    SLB_FREEZE_FIELD(RunRecord, trackedUnit, QString);
    SLB_FREEZE_FIELD(RunRecord, rootScope, QString);
    SLB_FREEZE_FIELD(RunRecord, chainUnitPattern, QString);
    SLB_FREEZE_FIELD(RunRecord, logPath, QString);
    SLB_FREEZE_FIELD(RunRecord, journalIdentifier, QString);
    SLB_FREEZE_FIELD(RunRecord, startMs, qint64);
    SLB_FREEZE_FIELD(RunRecord, batchId, QString);
    SLB_FREEZE_FIELD(RunRecord, chainId, QString);
    SLB_FREEZE_FIELD(RunRecord, stopRequested, bool);
    SLB_FREEZE_FIELD(RunRecord, stopRequestedMs, qint64);
    SLB_FREEZE_FIELD(RunRecord, displayArgv, QStringList);
    SLB_FREEZE_FIELD(RunRecord, xhost, bool);
    SLB_FREEZE_FIELD(RunRecord, itemKind, QString);
    SLB_FREEZE_FIELD(RunRecord, iconName, QString);
    SLB_FREEZE_FIELD(RunRecord, unitUser, QString);
    SLB_FREEZE_FIELD(RunRecord, source, QString);
    SLB_FREEZE_FIELD(RunRecord, extraArgs, QStringList);
    SLB_FREEZE_FIELD(RunRecord, desktopAction, QString);
    SLB_FREEZE_FIELD(RunRecord, stepKeys, QStringList);
    SLB_FREEZE_FIELD(RunRecord, parentRunId, QString);
    SLB_FREEZE_FIELD(RunRecord, runDir, QString);
    SLB_FREEZE_FIELD(RunRecord, singleInstance, QString);
    SLB_FREEZE_FIELD(RunRecord, stopTimeoutSec, int);
    SLB_FREEZE_FIELD(RunRecord, notify, QString);
    SLB_FREEZE_FIELD(RunRecord, notifyMinDurationSec, int);
    SLB_FREEZE_FIELD(RunRecord, killSent, bool);
    SLB_FREEZE_FIELD(RunRecord, offersApproval, bool);
}
}

namespace SLB
{
[[maybe_unused]] void freeze_common_paths()
{
    SLB_FREEZE_FIELD(Paths, runtimeBase, QString);
    SLB_FREEZE_FIELD(Paths, stateBase, QString);
    SLB_FREEZE_FIELD(Paths, cacheBase, QString);
    SLB_FREEZE_FIELD(Paths, unitDir, QString);
    SLB_FREEZE_FIELD(Paths, dataBase, QString);
    SLB_FREEZE_FIELD(Paths, helper, QString);
    SLB_FREEZE_FIELD(Paths, helperNoPasswd, QString);
    SLB_FREEZE_FIELD(Paths, runWrapper, QString);
    SLB_FREEZE_FIELD(Paths, probe, QString);
    SLB_FREEZE_MEMBER(Paths, stateDir, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, runsDir, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, runDir, QString (Paths::*)(const QString &, const QString &) const);
    SLB_FREEZE_MEMBER(Paths, socketPath, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, logDir, QString (Paths::*)(const QString &, const QString &) const);
    SLB_FREEZE_MEMBER(Paths, logFile, QString (Paths::*)(const QString &, const QString &, const QDateTime &, const QString &) const);
    SLB_FREEZE_MEMBER(Paths, historyFile, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, lastArgsFile, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, statsFile, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, uiStateFile, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, configBackupDir, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, prefixDir, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, trustFile, QString (Paths::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Paths, loginDir, QString (Paths::*)(const QString &, const QString &) const);
    SLB_FREEZE_MEMBER(Paths, instancesFile, QString (Paths::*)() const);
    SLB_FREEZE_MEMBER(Paths, iconCacheDir, QString (Paths::*)() const);
    SLB_FREEZE_MEMBER(Paths, xhostMarker, QString (Paths::*)() const);
    SLB_FREEZE_FREE(Paths::fromEnvironment, Paths (*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_common_settingstypes()
{
    SLB_FREEZE_FIELD(EffectiveSettings, runModeConfigured, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, runMode, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, terminalApp, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, terminalCustom, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, terminalHold, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, terminalHoldAction, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, headlessXvfb, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, headlessXvfbScreen, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, headlessOffscreenToolkits, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, serviceRestart, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, serviceRestartSec, int);
    SLB_FREEZE_FIELD(EffectiveSettings, logOutputConfigured, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, logOutput, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, unbufferedOutput, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, runAsRoot, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, elevationMethod, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, rootDisplay, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, allowDangerousEnv, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, workingDir, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, workingDirConfigured, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, args, QStringList);
    SLB_FREEZE_FIELD(EffectiveSettings, promptArgs, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, env, QMap<QString, std::optional<QString>>);
    SLB_FREEZE_FIELD(EffectiveSettings, inheritEnv, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, runner, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, runnerConfigured, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, interpreter, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, interpreterArgs, QStringList);
    SLB_FREEZE_FIELD(EffectiveSettings, pythonVenv, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, wineBinary, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, protonPath, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, winePrefix, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, wineDebug, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, javaBinary, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, appImageMode, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, customCommand, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, flatpakBranch, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, flatpakCommand, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, nice, int);
    SLB_FREEZE_FIELD(EffectiveSettings, ioClass, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, ioPriority, int);
    SLB_FREEZE_FIELD(EffectiveSettings, cpuQuota, int);
    SLB_FREEZE_FIELD(EffectiveSettings, memoryMax, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, memoryHigh, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, cpuWeight, int);
    SLB_FREEZE_FIELD(EffectiveSettings, stopTimeoutSec, int);
    SLB_FREEZE_FIELD(EffectiveSettings, singleInstance, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, singleInstanceAction, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, confirmBeforeRun, bool);
    SLB_FREEZE_FIELD(EffectiveSettings, notify, QString);
    SLB_FREEZE_FIELD(EffectiveSettings, notifyMinDurationSec, int);
    SLB_FREEZE_FIELD(EffectiveSettings, notes, QStringList);
    SLB_FREEZE_FIELD(DisabledOption, field, QString);
    SLB_FREEZE_FIELD(DisabledOption, value, QString);
    SLB_FREEZE_FIELD(DisabledOption, reason, QString);
    SLB_FREEZE_FIELD(Validity, disabled, QList<DisabledOption>);
    SLB_FREEZE_FIELD(Validity, notes, QStringList);
    SLB_FREEZE_FIELD(Validity, problems, QList<Finding>);
}
}

namespace SLB
{
[[maybe_unused]] void freeze_common_slbglobal()
{
    SLB_FREEZE_FREE(slbInterval, int (*)(int));
    SLB_FREEZE_FREE(scanPool, QThreadPool * (*)());
    SLB_FREEZE_FREE(workerPool, QThreadPool * (*)());
}
}

namespace SLB::TestGuard::Detail
{
[[maybe_unused]] void freeze_common_testguard_SLB_TestGuard_Detail()
{
    SLB_FREEZE_FREE(below, bool (*)(const QString &, const QString &));
    SLB_FREEZE_FREE(testHome, QString (*)());
}
}

namespace SLB::TestGuard
{
[[maybe_unused]] void freeze_common_testguard_SLB_TestGuard()
{
    SLB_FREEZE_FREE(checkProgram, void (*)(const QString &));
    SLB_FREEZE_FREE(checkBus, void (*)(bool, const QString &));
    SLB_FREEZE_FREE(fixedPathRoot, QString (*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_common_toolinfo()
{
    SLB_FREEZE_FIELD(TerminalInfo, id, QString);
    SLB_FREEZE_FIELD(TerminalInfo, name, QString);
    SLB_FREEZE_FIELD(TerminalInfo, path, QString);
    SLB_FREEZE_FIELD(TerminalInfo, tested, bool);
    SLB_FREEZE_FIELD(WineRunnerInfo, id, QString);
    SLB_FREEZE_FIELD(WineRunnerInfo, kind, QString);
    SLB_FREEZE_FIELD(WineRunnerInfo, name, QString);
    SLB_FREEZE_FIELD(WineRunnerInfo, path, QString);
    SLB_FREEZE_FIELD(WineRunnerInfo, version, QString);
    SLB_FREEZE_FIELD(JavaInfo, path, QString);
    SLB_FREEZE_FIELD(JavaInfo, home, QString);
    SLB_FREEZE_FIELD(JavaInfo, gui, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, systemdUser, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, systemdVersion, int);
    SLB_FREEZE_FIELD(ToolSnapshot, graphicalSessionActive, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, systemdRun, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, systemctl, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, journalctl, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, sh, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, bash, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, stdbuf, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, terminals, QList<TerminalInfo>);
    SLB_FREEZE_FIELD(ToolSnapshot, kdeTerminalApplication, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, defaultTerminalId, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, pkexec, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, pkexecSetuid, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, sudo, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, sudoRs, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, kdesu, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, kdesuMaySu, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, run0, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, helperInstalled, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, policyInstalled, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, xvfbRun, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, xhost, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, gpg, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, unsquashfs, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, flatpak, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, wine, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, umuRun, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, wineRunners, QList<WineRunnerInfo>);
    SLB_FREEZE_FIELD(ToolSnapshot, javas, QList<JavaInfo>);
    SLB_FREEZE_FIELD(ToolSnapshot, steamRoot, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, fusermount, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, libfuse2, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, tmpNoexec, bool);
    SLB_FREEZE_FIELD(ToolSnapshot, flatpakApps, QSet<QString>);
    SLB_FREEZE_FIELD(ToolSnapshot, distroId, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, distroIdLike, QStringList);
    SLB_FREEZE_FIELD(ToolSnapshot, userName, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, uid, uint);
    SLB_FREEZE_FIELD(ToolSnapshot, homeDir, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, unitUser, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, waylandDisplay, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, display, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, xauthority, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, xdgRuntimeDir, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, userCgroupControllers, QSet<QString>);
    SLB_FREEZE_FIELD(ToolSnapshot, sleep, QString);
    SLB_FREEZE_FIELD(ToolSnapshot, rootPath, QString);
    SLB_FREEZE_MEMBER(ToolSnapshot, elevationAvailable, bool (ToolSnapshot::*)(const QString &, QString *) const);
}
}

namespace slbsafety
{
[[maybe_unused]] void freeze_safety_envfilter()
{
    SLB_FREEZE_FREE(isDangerous, bool (*)(std::string_view));
    SLB_FREEZE_FREE(buildRootEnv, std::vector<std::string> (*)(const std::vector<std::string> &, bool, const std::string &, const std::string &, const std::string &, const std::string &, std::vector<std::string> *));
}
}

namespace slbsafety
{
[[maybe_unused]] void freeze_safety_pathcheck()
{
    SLB_FREEZE_FIELD(FsOps, lstat, std::function<int (const std::string &, struct stat *)>);
    SLB_FREEZE_FIELD(FsOps, stat, std::function<int (const std::string &, struct stat *)>);
    SLB_FREEZE_FIELD(FsOps, realpath, std::function<std::string (const std::string &)>);
    SLB_FREEZE_FIELD(FsOps, aclAccess, std::function<std::vector<unsigned char> (const std::string &)>);
    SLB_FREEZE_FIELD(FsOps, mountFsType, std::function<std::string (const std::string &)>);
    SLB_FREEZE_FIELD(FsOps, mountNoexec, std::function<bool (const std::string &)>);
    SLB_FREEZE_FIELD(FsOps, readlink, std::function<std::string (const std::string &)>);
    SLB_FREEZE_FREE(FsOps::real, FsOps (*)());
    SLB_FREEZE_FIELD(Issue, code, std::string);
    SLB_FREEZE_FIELD(Issue, verdict, Verdict);
    SLB_FREEZE_FIELD(Issue, path, std::string);
    SLB_FREEZE_FIELD(Issue, detail, std::string);
    SLB_FREEZE_FREE(checkExecutablePath, std::vector<Issue> (*)(const std::string &, unsigned int, unsigned int, const FsOps &));
    SLB_FREEZE_FREE(checkRunnerPath, std::vector<Issue> (*)(const std::string &, unsigned int, unsigned int, const FsOps &));
    SLB_FREEZE_FREE(checkFolder, std::vector<Issue> (*)(const std::string &, const FsOps &));
    SLB_FREEZE_FREE(compareFingerprint, std::string (*)(int, const struct stat &, const std::string &, unsigned long long, unsigned long long, long long, long long, long long));
    SLB_FREEZE_FREE(sha256File, std::string (*)(int));
    SLB_FREEZE_FIELD(ShebangTarget, interpreter, std::string);
    SLB_FREEZE_FIELD(ShebangTarget, program, std::string);
    SLB_FREEZE_FIELD(ShebangTarget, programFound, bool);
    SLB_FREEZE_FREE(shebangTarget, std::optional<ShebangTarget> (*)(int, const std::string &, const FsOps &));
}
}

namespace slbproto
{
[[maybe_unused]] void freeze_safety_protocol()
{
    SLB_FREEZE_FREE(b64encode, std::string (*)(std::string_view));
    SLB_FREEZE_FREE(b64decode, std::optional<std::string> (*)(std::string_view));
    SLB_FREEZE_FIELD(Message, verb, std::string);
    SLB_FREEZE_FIELD(Message, fields, std::vector<std::string>);
    SLB_FREEZE_FREE(parseLine, std::optional<Message> (*)(std::string_view));
    SLB_FREEZE_FREE(formatLine, std::string (*)(const Message &));
    SLB_FREEZE_MEMBER(LineBuffer, feed, void (LineBuffer::*)(std::string_view));
    SLB_FREEZE_MEMBER(LineBuffer, next, std::optional<std::string> (LineBuffer::*)());
    SLB_FREEZE_MEMBER(LineBuffer, overflow, bool (LineBuffer::*)() const);
}
}

namespace slbsafety
{
[[maybe_unused]] void freeze_safety_unituser()
{
    SLB_FREEZE_FREE(unitUser, std::string (*)(const std::string &, unsigned int));
    SLB_FREEZE_FREE(isPrivateGroup, bool (*)(const std::string &, const std::string &, const std::vector<std::string> &, bool));
    SLB_FREEZE_FREE(privateGroup, unsigned int (*)(const std::string &, unsigned int, unsigned int));
}
}

namespace SLB::Formats
{
[[maybe_unused]] void freeze_formats_appimage_SLB_Formats()
{
    SLB_FREEZE_FIELD(AppImageInfo, type, int);
    SLB_FREEZE_FIELD(AppImageInfo, runtime, QString);
    SLB_FREEZE_FIELD(AppImageInfo, squashfsOffset, qint64);
    SLB_FREEZE_FIELD(AppImageInfo, compression, int);
    SLB_FREEZE_FIELD(AppImageInfo, truncated, bool);
    SLB_FREEZE_FIELD(AppImageInfo, updateInfo, QString);
    SLB_FREEZE_FIELD(AppImageInfo, needsLibfuse2, bool);
    SLB_FREEZE_FIELD(AppImageInfo, signedSections, bool);
    SLB_FREEZE_FIELD(AppImageInfo, sigOffset, qint64);
    SLB_FREEZE_FIELD(AppImageInfo, sigSize, qint64);
    SLB_FREEZE_FIELD(AppImageInfo, keyOffset, qint64);
    SLB_FREEZE_FIELD(AppImageInfo, keySize, qint64);
    SLB_FREEZE_FREE(inspectAppImage, AppImageInfo (*)(QIODevice &));
    SLB_FREEZE_FIELD(AppImageMeta, desktopFile, QByteArray);
    SLB_FREEZE_FIELD(AppImageMeta, desktopName, QString);
    SLB_FREEZE_FIELD(AppImageMeta, icon, QByteArray);
    SLB_FREEZE_FIELD(AppImageMeta, error, QString);
    SLB_FREEZE_FREE(extractAppImageMeta, AppImageMeta (*)(QIODevice &, const AppImageInfo &));
    SLB_FREEZE_FREE(appImageSignedDigest, QString (*)(QIODevice &, const AppImageInfo &));
    SLB_FREEZE_FREE(appImageDigestSeconds, int (*)(qint64));
    SLB_FREEZE_FREE(appImageSignature, QByteArray (*)(QIODevice &, const AppImageInfo &));
    SLB_FREEZE_FREE(appImageKey, QByteArray (*)(QIODevice &, const AppImageInfo &));
}
}

namespace SLB::Formats
{
[[maybe_unused]] void freeze_formats_elf_SLB_Formats()
{
    SLB_FREEZE_FIELD(ElfInfo, valid, bool);
    SLB_FREEZE_FIELD(ElfInfo, is64, bool);
    SLB_FREEZE_FIELD(ElfInfo, littleEndian, bool);
    SLB_FREEZE_FIELD(ElfInfo, type, enum ElfInfo::Type);
    SLB_FREEZE_FIELD(ElfInfo, machine, quint16);
    SLB_FREEZE_FIELD(ElfInfo, machineName, QString);
    SLB_FREEZE_FIELD(ElfInfo, interp, QString);
    SLB_FREEZE_FIELD(ElfInfo, needed, QStringList);
    SLB_FREEZE_FIELD(ElfInfo, gui, bool);
    SLB_FREEZE_FIELD(ElfInfo, appImageType, int);
    SLB_FREEZE_FIELD(ElfInfo, shoff, quint64);
    SLB_FREEZE_FIELD(ElfInfo, shentsize, quint16);
    SLB_FREEZE_FIELD(ElfInfo, shnum, quint16);
    SLB_FREEZE_FIELD(ElfInfo, shstrndx, quint16);
    SLB_FREEZE_FIELD(ElfInfo, sections, QList<ElfInfo::Section>);
    SLB_FREEZE_FIELD(ElfInfo::Section, name, QString);
    SLB_FREEZE_FIELD(ElfInfo::Section, offset, quint64);
    SLB_FREEZE_FIELD(ElfInfo::Section, size, quint64);
    SLB_FREEZE_MEMBER(ElfInfo, endOfSectionTable, qint64 (ElfInfo::*)() const);
    SLB_FREEZE_FREE(readElf, ElfInfo (*)(QIODevice &));
    SLB_FREEZE_FREE(isGuiLibrary, bool (*)(QStringView));
}
}

namespace SLB::Formats
{
[[maybe_unused]] void freeze_formats_pe_SLB_Formats()
{
    SLB_FREEZE_FIELD(PeInfo, valid, bool);
    SLB_FREEZE_FIELD(PeInfo, machine, quint16);
    SLB_FREEZE_FIELD(PeInfo, dll, bool);
    SLB_FREEZE_FIELD(PeInfo, dotNet, bool);
    SLB_FREEZE_FIELD(PeInfo, subsystem, enum PeInfo::Subsystem);
    SLB_FREEZE_FIELD(PeInfo, hasIcon, bool);
    SLB_FREEZE_FREE(readPe, PeInfo (*)(QIODevice &));
    SLB_FREEZE_FREE(extractPeIcon, QByteArray (*)(QIODevice &, qint64));
}
}

namespace SLB::Formats
{
[[maybe_unused]] void freeze_formats_shebang_SLB_Formats()
{
    SLB_FREEZE_FIELD(Shebang, interp, QString);
    SLB_FREEZE_FIELD(Shebang, arg, QString);
    SLB_FREEZE_FIELD(Shebang, program, QString);
    SLB_FREEZE_FIELD(Shebang, problem, QString);
    SLB_FREEZE_FREE(parseShebang, std::optional<Shebang> (*)(const QByteArray &));
    SLB_FREEZE_FREE(normaliseProgram, QString (*)(const QString &));
}
}

namespace SLB::Formats
{
[[maybe_unused]] void freeze_formats_squashfs_SLB_Formats()
{
    static_assert(std::is_constructible_v<SquashfsReader, QIODevice &, qint64>);
    SLB_FREEZE_MEMBER(SquashfsReader, open, bool (SquashfsReader::*)());
    SLB_FREEZE_MEMBER(SquashfsReader, error, QString (SquashfsReader::*)() const);
    SLB_FREEZE_MEMBER(SquashfsReader, compression, int (SquashfsReader::*)() const);
    SLB_FREEZE_MEMBER(SquashfsReader, bytesUsed, quint64 (SquashfsReader::*)() const);
    SLB_FREEZE_MEMBER(SquashfsReader, listRoot, QStringList (SquashfsReader::*)());
    SLB_FREEZE_MEMBER(SquashfsReader, readFile, QByteArray (SquashfsReader::*)(const QString &, qint64));
}
}

namespace SLB::Formats
{
[[maybe_unused]] void freeze_formats_zipmanifest_SLB_Formats()
{
    SLB_FREEZE_FIELD(JarManifest, valid, bool);
    SLB_FREEZE_FIELD(JarManifest, mainClass, QString);
    SLB_FREEZE_FIELD(JarManifest, title, QString);
    SLB_FREEZE_FIELD(JarManifest, version, QString);
    SLB_FREEZE_FREE(readJarManifest, JarManifest (*)(QIODevice &));
}
}

namespace slbhelper
{
[[maybe_unused]] void freeze_helper_adopt()
{
    SLB_FREEZE_FREE(adoptFile, int (*)(const std::string &, const std::string &, const Invoker &, const slbsafety::FsOps &, ItemSpec::Pin *, std::string *, std::string *));
    SLB_FREEZE_FREE(unadoptFile, int (*)(const std::string &, const Invoker &, std::string *));
}
}

namespace slbhelper
{
[[maybe_unused]] void freeze_helper_runner()
{
    SLB_FREEZE_FIELD(LaunchRequest, unitName, std::string);
    SLB_FREEZE_FIELD(LaunchRequest, description, std::string);
    SLB_FREEZE_FIELD(LaunchRequest, slice, std::string);
    SLB_FREEZE_FIELD(LaunchRequest, argv, std::vector<std::string>);
    SLB_FREEZE_FIELD(LaunchRequest, envp, std::vector<std::string>);
    SLB_FREEZE_FIELD(LaunchRequest, cwd, std::string);
    SLB_FREEZE_FIELD(LaunchRequest, nice, std::optional<int>);
    SLB_FREEZE_FIELD(LaunchRequest, ioClass, std::optional<int>);
    SLB_FREEZE_FIELD(LaunchRequest, ioPrio, std::optional<int>);
    SLB_FREEZE_FIELD(LaunchRequest, scopeProperties, std::vector<std::string>);
    SLB_FREEZE_FIELD(LaunchRequest, tty, bool);
    SLB_FREEZE_FIELD(Child, pid, pid_t);
    SLB_FREEZE_FIELD(Child, outFd, int);
    SLB_FREEZE_FIELD(Child, errFd, int);
    SLB_FREEZE_FIELD(Child, unitName, std::string);
    SLB_FREEZE_FIELD(Child, cgroupDir, std::string);
    SLB_FREEZE_FREE(systemdRunArgv, std::vector<std::string> (*)(const LaunchRequest &, const std::string &));
    SLB_FREEZE_MEMBER(Runner, spawn, std::optional<Child> (Runner::*)(const LaunchRequest &, int *));
    SLB_FREEZE_MEMBER(Runner, scopeCgroup, std::optional<std::string> (Runner::*)(pid_t, const std::string &));
    SLB_FREEZE_MEMBER(Runner, cgroupPopulated, bool (Runner::*)(const std::string &));
    SLB_FREEZE_MEMBER(Runner, signalScope, int (Runner::*)(const std::string &, int));
    SLB_FREEZE_FREE(makeRealRunner, std::unique_ptr<Runner> (*)());
}
}

namespace slbhelper
{
[[maybe_unused]] void freeze_helper_session()
{
    SLB_FREEZE_FIELD(ItemArgs, index, int);
    SLB_FREEZE_FIELD(ItemArgs, gui, bool);
    SLB_FREEZE_FIELD(ItemArgs, dangerousEnv, bool);
    SLB_FREEZE_FIELD(ItemArgs, itemArgIndex, int);
    SLB_FREEZE_FIELD(ItemArgs, argv, std::vector<std::string>);
    SLB_FREEZE_FIELD(CommandLine, mode, enum CommandLine::Mode);
    SLB_FREEZE_FIELD(CommandLine, method, std::string);
    SLB_FREEZE_FIELD(CommandLine, channel, std::string);
    SLB_FREEZE_FIELD(CommandLine, tty, bool);
    SLB_FREEZE_FIELD(CommandLine, hold, Hold);
    SLB_FREEZE_FIELD(CommandLine, items, std::vector<ItemArgs>);
    SLB_FREEZE_FIELD(CommandLine, adoptSrc, std::string);
    SLB_FREEZE_FIELD(CommandLine, adoptName, std::string);
    SLB_FREEZE_FREE(parseCommandLine, std::optional<CommandLine> (*)(int, const char *const *, std::string *));
    SLB_FREEZE_FIELD(InheritedEnv, pkexecUid, std::optional<std::string>);
    SLB_FREEZE_FIELD(InheritedEnv, sudoUid, std::optional<std::string>);
    SLB_FREEZE_FIELD(InheritedEnv, sudoGid, std::optional<std::string>);
    SLB_FREEZE_FIELD(InheritedEnv, lang, std::optional<std::string>);
    SLB_FREEZE_FIELD(InheritedEnv, language, std::optional<std::string>);
    SLB_FREEZE_FIELD(InheritedEnv, term, std::optional<std::string>);
    SLB_FREEZE_FIELD(InheritedEnv, lcVars, std::vector<std::string>);
    SLB_FREEZE_FIELD(Invoker, uid, unsigned int);
    SLB_FREEZE_FIELD(Invoker, gid, unsigned int);
    SLB_FREEZE_FIELD(Invoker, name, std::string);
    SLB_FREEZE_FIELD(Invoker, home, std::string);
    SLB_FREEZE_FIELD(Invoker, unitUser, std::string);
    SLB_FREEZE_FIELD(Invoker, source, std::string);
    SLB_FREEZE_FREE(resolveInvoker, std::optional<Invoker> (*)(const InheritedEnv &, const std::string &, const slbsafety::FsOps &, const std::function<std::optional<struct passwd> (unsigned int)> &, std::string *));
    SLB_FREEZE_FIELD(ItemSpec, unitSuffix, std::string);
    SLB_FREEZE_FIELD(ItemSpec, description, std::string);
    SLB_FREEZE_FIELD(ItemSpec, cwd, std::string);
    SLB_FREEZE_FIELD(ItemSpec, env, std::vector<std::string>);
    SLB_FREEZE_FIELD(ItemSpec, waylandAbs, std::string);
    SLB_FREEZE_FIELD(ItemSpec, x11Display, std::string);
    SLB_FREEZE_FIELD(ItemSpec, xauthority, std::string);
    SLB_FREEZE_FIELD(ItemSpec, nice, std::optional<int>);
    SLB_FREEZE_FIELD(ItemSpec, ioClass, std::optional<int>);
    SLB_FREEZE_FIELD(ItemSpec, ioPrio, std::optional<int>);
    SLB_FREEZE_FIELD(ItemSpec, cpuQuotaPercent, std::optional<unsigned long long>);
    SLB_FREEZE_FIELD(ItemSpec, memoryMax, std::optional<unsigned long long>);
    SLB_FREEZE_FIELD(ItemSpec, memoryHigh, std::optional<unsigned long long>);
    SLB_FREEZE_FIELD(ItemSpec, cpuWeight, std::optional<unsigned long long>);
    SLB_FREEZE_FIELD(ItemSpec, pin, std::optional<ItemSpec::Pin>);
    SLB_FREEZE_FIELD(ItemSpec, allowDangerousEnv, bool);
    SLB_FREEZE_FIELD(ItemSpec, state, enum ItemSpec::State);
    SLB_FREEZE_FIELD(ItemSpec::Pin, sha256, std::string);
    SLB_FREEZE_FIELD(ItemSpec::Pin, dev, unsigned long long);
    SLB_FREEZE_FIELD(ItemSpec::Pin, ino, unsigned long long);
    SLB_FREEZE_FIELD(ItemSpec::Pin, size, long long);
    SLB_FREEZE_FIELD(ItemSpec::Pin, mtimeNs, long long);
    SLB_FREEZE_FIELD(ItemSpec::Pin, ctimeNs, long long);
    static_assert(std::is_constructible_v<Session, CommandLine, Invoker, int, Runner &, const slbsafety::FsOps &>);
    SLB_FREEZE_MEMBER(Session, run, int (Session::*)());
    SLB_FREEZE_MEMBER(Session, handleLine, void (Session::*)(std::string_view));
    SLB_FREEZE_MEMBER(Session, takeOutgoing, std::vector<std::string> (Session::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_batchrunner()
{
    static_assert(std::is_constructible_v<BatchRunner, Launcher *, RunTracker *, ItemStore *, Notifier *, QObject *>);
    SLB_FREEZE_MEMBER(BatchRunner, available, bool (BatchRunner::*)() const);
    SLB_FREEZE_MEMBER(BatchRunner, errorText, QString (BatchRunner::*)() const);
    SLB_FREEZE_MEMBER(BatchRunner, batches, QVariantList (BatchRunner::*)() const);
    SLB_FREEZE_MEMBER(BatchRunner, setToken, void (BatchRunner::*)(const QString &));
    SLB_FREEZE_MEMBER(BatchRunner, setItemLookup, void (BatchRunner::*)(BatchRunner::ItemLookup));
    SLB_FREEZE_MEMBER(BatchRunner, setFileOps, void (BatchRunner::*)(FileOps *));
    SLB_FREEZE_MEMBER(BatchRunner, runBatch, QString (BatchRunner::*)(const QStringList &, const QVariantMap &));
    SLB_FREEZE_MEMBER(BatchRunner, runChain, QString (BatchRunner::*)(const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(BatchRunner, saveAsChain, QString (BatchRunner::*)(const QStringList &, const QString &, const QString &, bool));
    SLB_FREEZE_MEMBER(BatchRunner, stopBatch, void (BatchRunner::*)(const QString &));
    SLB_FREEZE_MEMBER(BatchRunner, refresh, void (BatchRunner::*)());
    SLB_FREEZE_MEMBER(BatchRunner, batchStarted, void (BatchRunner::*)(const QString &));
    SLB_FREEZE_MEMBER(BatchRunner, batchFinished, void (BatchRunner::*)(const QString &, int, int));
    SLB_FREEZE_MEMBER(BatchRunner, batchFailed, void (BatchRunner::*)(const QString &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(BatchRunner, availableChanged, void (BatchRunner::*)());
    SLB_FREEZE_MEMBER(BatchRunner, errorTextChanged, void (BatchRunner::*)());
    SLB_FREEZE_MEMBER(BatchRunner, batchesChanged, void (BatchRunner::*)());
}
}

namespace SLB::ChainScript
{
[[maybe_unused]] void freeze_core_chainscript_SLB_ChainScript()
{
    SLB_FREEZE_FREE(render, QByteArray (*)(const ChainDef &, const QList<LaunchPlan> &, const BuildContext &, bool));
}
}

namespace SLB::CommandBuilder
{
[[maybe_unused]] void freeze_core_commandbuilder_SLB_CommandBuilder()
{
    SLB_FREEZE_FREE(build, LaunchPlan (*)(const LaunchInput &, const BuildContext &));
    SLB_FREEZE_FREE(buildElevated, ElevatedRequest (*)(const QList<LaunchInput> &, const QList<QString> &, const BuildContext &, const QString &, bool, const QString &));
    SLB_FREEZE_FREE(buildAdopt, ElevatedRequest (*)(const QString &, const QString &, const BuildContext &, const QString &, const QString &, bool));
    SLB_FREEZE_FREE(buildApprove, ElevatedRequest (*)(const RootItemSpec &, const ApproveOptions &, const BuildContext &, const QString &, const QString &));
    SLB_FREEZE_FREE(buildChain, LaunchPlan (*)(const ChainDef &, const QList<LaunchInput> &, const BuildContext &));
    SLB_FREEZE_FREE(shellQuoteJoin, QByteArray (*)(const QStringList &));
    SLB_FREEZE_FREE(runOptions, QStringList (*)(const UnitSpec &, CliStyle));
    SLB_FREEZE_FREE(helperArgs, QStringList (*)(const QList<RootItemSpec> &, const QString &, const QString &, bool, const QString &));
}
}

namespace SLB::ConfigMigration
{
[[maybe_unused]] void freeze_core_configmigration_SLB_ConfigMigration()
{
    SLB_FREEZE_FREE(migrate, bool (*)(int, Entries &, QStringList *));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_dbussystemdclient()
{
    static_assert(std::is_constructible_v<DBusSystemdClient, QObject *>);
    SLB_FREEZE_MEMBER(DBusSystemdClient, available, bool (DBusSystemdClient::*)(DBusSystemdClient::Bus) const);
    SLB_FREEZE_MEMBER(DBusSystemdClient, startTransientUnit, void (DBusSystemdClient::*)(const UnitSpec &, DBusSystemdClient::Done));
    SLB_FREEZE_MEMBER(DBusSystemdClient, stopUnit, void (DBusSystemdClient::*)(DBusSystemdClient::Bus, const QString &, DBusSystemdClient::Done));
    SLB_FREEZE_MEMBER(DBusSystemdClient, killUnit, void (DBusSystemdClient::*)(DBusSystemdClient::Bus, const QString &, const QString &, int, DBusSystemdClient::Done, bool));
    SLB_FREEZE_MEMBER(DBusSystemdClient, resetFailedUnit, void (DBusSystemdClient::*)(DBusSystemdClient::Bus, const QString &, DBusSystemdClient::Done));
    SLB_FREEZE_MEMBER(DBusSystemdClient, listUnits, void (DBusSystemdClient::*)(DBusSystemdClient::Bus, const QStringList &, std::function<void (QList<DBusSystemdClient::UnitState>)>));
    SLB_FREEZE_MEMBER(DBusSystemdClient, getUnitState, void (DBusSystemdClient::*)(DBusSystemdClient::Bus, const QString &, std::function<void (std::optional<DBusSystemdClient::UnitState>)>));
    SLB_FREEZE_MEMBER(DBusSystemdClient, watchUnit, void (DBusSystemdClient::*)(DBusSystemdClient::Bus, const QString &));
    SLB_FREEZE_MEMBER(DBusSystemdClient, unwatchUnit, void (DBusSystemdClient::*)(DBusSystemdClient::Bus, const QString &));
    SLB_FREEZE_MEMBER(DBusSystemdClient, reload, void (DBusSystemdClient::*)(DBusSystemdClient::Done));
    SLB_FREEZE_MEMBER(DBusSystemdClient, enableUnitFiles, void (DBusSystemdClient::*)(const QStringList &, DBusSystemdClient::Done));
    SLB_FREEZE_MEMBER(DBusSystemdClient, disableUnitFiles, void (DBusSystemdClient::*)(const QStringList &, DBusSystemdClient::Done));
    SLB_FREEZE_MEMBER(DBusSystemdClient, getUnitFileState, void (DBusSystemdClient::*)(const QString &, std::function<void (QString)>));
}
}

namespace SLB::DesktopEntry
{
[[maybe_unused]] void freeze_core_desktopentry_SLB_DesktopEntry()
{
    SLB_FREEZE_FIELD(Info, valid, bool);
    SLB_FREEZE_FIELD(Info, type, QString);
    SLB_FREEZE_FIELD(Info, name, QString);
    SLB_FREEZE_FIELD(Info, comment, QString);
    SLB_FREEZE_FIELD(Info, icon, QString);
    SLB_FREEZE_FIELD(Info, url, QString);
    SLB_FREEZE_FIELD(Info, workDir, QString);
    SLB_FREEZE_FIELD(Info, terminal, bool);
    SLB_FREEZE_FIELD(Info, noDisplay, bool);
    SLB_FREEZE_FIELD(Info, hidden, bool);
    SLB_FREEZE_FIELD(Info, authorized, bool);
    SLB_FREEZE_FIELD(Info, tryExecMissing, bool);
    SLB_FREEZE_FIELD(Info, substituteUid, bool);
    SLB_FREEZE_FIELD(Info, actions, QStringList);
    SLB_FREEZE_FIELD(Info, execProgram, QString);
    SLB_FREEZE_FREE(read, Info (*)(const QString &));
    SLB_FREEZE_FREE(execArgv, QStringList (*)(const QString &, const QList<QUrl> &, const QString &, QString *));
    SLB_FREEZE_FREE(argUrls, QList<QUrl> (*)(const QStringList &, const QString &));
    SLB_FREEZE_FREE(expandExec, bool (*)(LaunchInput &, QString *));
    SLB_FREEZE_FREE(readFlatpakRef, Info (*)(const QString &));
}
}

namespace SLB::EnvBuilder
{
[[maybe_unused]] void freeze_core_envbuilder_SLB_EnvBuilder()
{
    SLB_FREEZE_FIELD(Result, set, QStringList);
    SLB_FREEZE_FIELD(Result, unset, QStringList);
    SLB_FREEZE_FREE(build, Result (*)(const EffectiveSettings &, const ProgramResolver::Result &, const QProcessEnvironment &, const QString &, bool));
    SLB_FREEZE_FREE(dropList, QStringList (*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_fileclassifier()
{
    SLB_FREEZE_FIELD(KindConfig, enabledKinds, QSet<QString>);
    SLB_FREEZE_FIELD(KindConfig, extensions, QHash<QString, QJsonObject>);
    SLB_FREEZE_FIELD(KindConfig, shNoShebang, QString);
    SLB_FREEZE_FIELD(KindConfig, showNonExecutable, bool);
    SLB_FREEZE_FIELD(KindConfig, showSharedLibs, bool);
    SLB_FREEZE_FREE(FileClassifier::classify, std::optional<ItemInfo> (*)(const QString &, const QString &, const QString &, const KindConfig &));
    SLB_FREEZE_FREE(FileClassifier::detectKind, Kind (*)(const QByteArray &, const QString &, const KindConfig &));
    SLB_FREEZE_FREE(FileClassifier::venvFor, QString (*)(const QString &, const QString &));
    SLB_FREEZE_FREE(FileClassifier::winePrefixFor, QString (*)(const QString &));
    SLB_FREEZE_FREE(FileClassifier::javaHasGui, bool (*)(const QString &));
    SLB_FREEZE_FREE(FileClassifier::archCompatible, bool (*)(const QString &, const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_fileops()
{
    static_assert(std::is_constructible_v<FileOps, QObject *>);
    SLB_FREEZE_MEMBER(FileOps, makeExecutable, void (FileOps::*)(const QStringList &));
    SLB_FREEZE_MEMBER(FileOps, copyInto, void (FileOps::*)(const QList<QUrl> &, const QString &));
    SLB_FREEZE_MEMBER(FileOps, moveInto, void (FileOps::*)(const QList<QUrl> &, const QString &));
    SLB_FREEZE_MEMBER(FileOps, openContainingFolder, void (FileOps::*)(const QString &));
    SLB_FREEZE_MEMBER(FileOps, openUrl, void (FileOps::*)(const QString &));
    SLB_FREEZE_MEMBER(FileOps, openFile, void (FileOps::*)(const QString &));
    SLB_FREEZE_MEMBER(FileOps, copyToClipboard, void (FileOps::*)(const QString &));
    SLB_FREEZE_MEMBER(FileOps, removeWriteForOthers, void (FileOps::*)(const QString &, uint));
    SLB_FREEZE_MEMBER(FileOps, finished, void (FileOps::*)(const QString &, const QStringList &, bool, const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_folderscanner()
{
    SLB_FREEZE_FIELD(FolderDef, id, QString);
    SLB_FREEZE_FIELD(FolderDef, path, QString);
    SLB_FREEZE_FIELD(FolderDef, enabled, bool);
    SLB_FREEZE_FIELD(FolderDef, depth, int);
    SLB_FREEZE_FIELD(FolderDef, include, QStringList);
    SLB_FREEZE_FIELD(FolderDef, exclude, QStringList);
    SLB_FREEZE_FIELD(FolderDef, kinds, std::optional<QStringList>);
    SLB_FREEZE_FIELD(FolderDef, showHidden, bool);
    SLB_FREEZE_FIELD(FolderDef, followSymlinks, bool);
    SLB_FREEZE_FIELD(FolderDef, label, QString);
    SLB_FREEZE_FIELD(FolderDef, sidecar, QString);
    static_assert(std::is_constructible_v<FolderScanner, QObject *>);
    SLB_FREEZE_MEMBER(FolderScanner, setFolders, void (FolderScanner::*)(const QList<FolderDef> &));
    SLB_FREEZE_MEMBER(FolderScanner, setExtraFiles, void (FolderScanner::*)(const QStringList &));
    SLB_FREEZE_MEMBER(FolderScanner, setKindConfig, void (FolderScanner::*)(const KindConfig &));
    SLB_FREEZE_MEMBER(FolderScanner, rescan, void (FolderScanner::*)(const QString &));
    SLB_FREEZE_MEMBER(FolderScanner, items, QList<ItemInfo> (FolderScanner::*)() const);
    SLB_FREEZE_MEMBER(FolderScanner, scanning, bool (FolderScanner::*)() const);
    SLB_FREEZE_MEMBER(FolderScanner, limitReason, QString (FolderScanner::*)(const QString &) const);
    SLB_FREEZE_MEMBER(FolderScanner, watchProblems, QStringList (FolderScanner::*)() const);
    SLB_FREEZE_MEMBER(FolderScanner, folderScanned, void (FolderScanner::*)(const QString &));
    SLB_FREEZE_MEMBER(FolderScanner, itemsChanged, void (FolderScanner::*)());
    SLB_FREEZE_MEMBER(FolderScanner, scanningChanged, void (FolderScanner::*)());
    SLB_FREEZE_MEMBER(FolderScanner, folderError, void (FolderScanner::*)(const QString &, const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_history()
{
    SLB_FREEZE_FIELD(HistoryRecord, runId, QString);
    SLB_FREEZE_FIELD(HistoryRecord, parentRunId, QString);
    SLB_FREEZE_FIELD(HistoryRecord, key, QString);
    SLB_FREEZE_FIELD(HistoryRecord, itemId, QString);
    SLB_FREEZE_FIELD(HistoryRecord, name, QString);
    SLB_FREEZE_FIELD(HistoryRecord, itemKind, QString);
    SLB_FREEZE_FIELD(HistoryRecord, mode, QString);
    SLB_FREEZE_FIELD(HistoryRecord, method, QString);
    SLB_FREEZE_FIELD(HistoryRecord, source, QString);
    SLB_FREEZE_FIELD(HistoryRecord, root, bool);
    SLB_FREEZE_FIELD(HistoryRecord, reattached, bool);
    SLB_FREEZE_FIELD(HistoryRecord, startMs, qint64);
    SLB_FREEZE_FIELD(HistoryRecord, endMs, qint64);
    SLB_FREEZE_FIELD(HistoryRecord, durationMs, qint64);
    SLB_FREEZE_FIELD(HistoryRecord, outcome, QString);
    SLB_FREEZE_FIELD(HistoryRecord, exitCode, int);
    SLB_FREEZE_FIELD(HistoryRecord, signal, int);
    SLB_FREEZE_FIELD(HistoryRecord, detail, QString);
    SLB_FREEZE_FIELD(HistoryRecord, batchId, QString);
    SLB_FREEZE_FIELD(HistoryRecord, chainId, QString);
    SLB_FREEZE_FIELD(HistoryRecord, argv, QStringList);
    SLB_FREEZE_FIELD(HistoryRecord, extraArgs, QStringList);
    SLB_FREEZE_FIELD(HistoryRecord, desktopAction, QString);
    SLB_FREEZE_FIELD(HistoryRecord, logPath, QString);
    SLB_FREEZE_FIELD(HistoryRecord, journalId, QString);
    SLB_FREEZE_FIELD(HistoryRecord, argvTruncated, bool);
    SLB_FREEZE_FIELD(HistoryRecord, unknown, QJsonObject);
    SLB_FREEZE_FREE(HistoryRecord::fromRun, HistoryRecord (*)(const RunRecord &, const QString &, int, int, const QString &, qint64, bool));
    SLB_FREEZE_MEMBER(HistoryRecord, toJson, QJsonObject (HistoryRecord::*)() const);
    SLB_FREEZE_FREE(HistoryRecord::fromJson, std::optional<HistoryRecord> (*)(const QJsonObject &));
    static_assert(std::is_constructible_v<HistoryStore, QObject *>);
    SLB_FREEZE_MEMBER(HistoryStore, available, bool (HistoryStore::*)() const);
    SLB_FREEZE_MEMBER(HistoryStore, errorText, QString (HistoryStore::*)() const);
    SLB_FREEZE_MEMBER(HistoryStore, recordCount, int (HistoryStore::*)() const);
    SLB_FREEZE_MEMBER(HistoryStore, setPaths, void (HistoryStore::*)(const Paths &));
    SLB_FREEZE_MEMBER(HistoryStore, setToken, void (HistoryStore::*)(const QString &));
    SLB_FREEZE_MEMBER(HistoryStore, setMaxRecords, void (HistoryStore::*)(int));
    SLB_FREEZE_MEMBER(HistoryStore, setEnabled, void (HistoryStore::*)(bool));
    SLB_FREEZE_MEMBER(HistoryStore, setStoreArgs, void (HistoryStore::*)(bool));
    SLB_FREEZE_MEMBER(HistoryStore, append, void (HistoryStore::*)(const HistoryRecord &));
    SLB_FREEZE_MEMBER(HistoryStore, records, const QList<HistoryRecord> & (HistoryStore::*)() const);
    SLB_FREEZE_MEMBER(HistoryStore, statsFor, ItemStats (HistoryStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(HistoryStore, usageScore, double (HistoryStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(HistoryStore, stats, QVariantMap (HistoryStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(HistoryStore, mostUsed, QStringList (HistoryStore::*)(int) const);
    SLB_FREEZE_MEMBER(HistoryStore, recordFor, QVariantMap (HistoryStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(HistoryStore, clear, void (HistoryStore::*)(const QString &));
    SLB_FREEZE_MEMBER(HistoryStore, clearAll, void (HistoryStore::*)());
    SLB_FREEZE_MEMBER(HistoryStore, refresh, void (HistoryStore::*)());
    SLB_FREEZE_MEMBER(HistoryStore, recordAdded, void (HistoryStore::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(HistoryStore, statsChanged, void (HistoryStore::*)(const QStringList &));
    SLB_FREEZE_MEMBER(HistoryStore, recordsChanged, void (HistoryStore::*)());
    SLB_FREEZE_MEMBER(HistoryStore, availableChanged, void (HistoryStore::*)());
    SLB_FREEZE_MEMBER(HistoryStore, errorTextChanged, void (HistoryStore::*)());
    static_assert(std::is_constructible_v<HistoryModel, QObject *>);
    SLB_FREEZE_MEMBER(HistoryModel, rowCount, int (HistoryModel::*)(const QModelIndex &) const);
    SLB_FREEZE_MEMBER(HistoryModel, data, QVariant (HistoryModel::*)(const QModelIndex &, int) const);
    SLB_FREEZE_MEMBER(HistoryModel, roleNames, QHash<int, QByteArray> (HistoryModel::*)() const);
    SLB_FREEZE_MEMBER(HistoryModel, store, HistoryStore * (HistoryModel::*)() const);
    SLB_FREEZE_MEMBER(HistoryModel, setStore, void (HistoryModel::*)(HistoryStore *));
    SLB_FREEZE_MEMBER(HistoryModel, itemKey, QString (HistoryModel::*)() const);
    SLB_FREEZE_MEMBER(HistoryModel, setItemKey, void (HistoryModel::*)(const QString &));
    SLB_FREEZE_MEMBER(HistoryModel, outcomeFilter, QString (HistoryModel::*)() const);
    SLB_FREEZE_MEMBER(HistoryModel, setOutcomeFilter, void (HistoryModel::*)(const QString &));
    SLB_FREEZE_MEMBER(HistoryModel, includeSteps, bool (HistoryModel::*)() const);
    SLB_FREEZE_MEMBER(HistoryModel, setIncludeSteps, void (HistoryModel::*)(bool));
    SLB_FREEZE_MEMBER(HistoryModel, limit, int (HistoryModel::*)() const);
    SLB_FREEZE_MEMBER(HistoryModel, setLimit, void (HistoryModel::*)(int));
    SLB_FREEZE_MEMBER(HistoryModel, get, QVariantMap (HistoryModel::*)(int) const);
    SLB_FREEZE_MEMBER(HistoryModel, storeChanged, void (HistoryModel::*)());
    SLB_FREEZE_MEMBER(HistoryModel, itemKeyChanged, void (HistoryModel::*)());
    SLB_FREEZE_MEMBER(HistoryModel, outcomeFilterChanged, void (HistoryModel::*)());
    SLB_FREEZE_MEMBER(HistoryModel, includeStepsChanged, void (HistoryModel::*)());
    SLB_FREEZE_MEMBER(HistoryModel, limitChanged, void (HistoryModel::*)());
    SLB_FREEZE_MEMBER(HistoryModel, countChanged, void (HistoryModel::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_iconprovider()
{
    SLB_FREEZE_FIELD(ExtractedMeta, cacheKey, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, iconFile, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, desktopFile, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, name, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, comment, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, version, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, terminal, std::optional<bool>);
    SLB_FREEZE_FIELD(ExtractedMeta, desktopIcon, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, updateInfo, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, compression, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, runtime, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, peSubsystem, QString);
    SLB_FREEZE_FIELD(ExtractedMeta, truncated, bool);
    SLB_FREEZE_FIELD(ExtractedMeta, needsLibfuse2, bool);
    SLB_FREEZE_FIELD(ExtractedMeta, error, QString);
    SLB_FREEZE_FREE(IconProvider::shared, IconProvider * (*)());
    static_assert(std::is_constructible_v<IconProvider, const QString &, const QString &, QObject *, int>);
    SLB_FREEZE_FREE(IconProvider::setSharedForTesting, void (*)(IconProvider *));
    SLB_FREEZE_FREE(IconProvider::wantsExtraction, bool (*)(const ItemInfo &));
    SLB_FREEZE_FREE(IconProvider::cacheKey, QString (*)(const ItemInfo &));
    SLB_FREEZE_MEMBER(IconProvider, request, void (IconProvider::*)(const ItemInfo &));
    SLB_FREEZE_MEMBER(IconProvider, cached, const ExtractedMeta * (IconProvider::*)(const QString &) const);
    SLB_FREEZE_MEMBER(IconProvider, canRetry, bool (IconProvider::*)(const QString &) const);
    SLB_FREEZE_MEMBER(IconProvider, forgetMissingThemeIcons, void (IconProvider::*)());
    SLB_FREEZE_MEMBER(IconProvider, iconSource, QString (IconProvider::*)(const ItemInfo &, const QString &, const ExtractedMeta *, const ToolSnapshot &) const);
    SLB_FREEZE_MEMBER(IconProvider, probeAvailable, bool (IconProvider::*)() const);
    SLB_FREEZE_MEMBER(IconProvider, pendingCount, int (IconProvider::*)() const);
    SLB_FREEZE_MEMBER(IconProvider, extracted, void (IconProvider::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(IconProvider, pendingCountChanged, void (IconProvider::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_instanceregistry()
{
    SLB_FREEZE_FIELD(OrphanLoginUnit, token, QString);
    SLB_FREEZE_FIELD(OrphanLoginUnit, unitName, QString);
    SLB_FREEZE_FIELD(OrphanLoginUnit, description, QString);
    SLB_FREEZE_FIELD(OrphanLoginUnit, itemName, QString);
    SLB_FREEZE_FREE(InstanceRegistry::shared, InstanceRegistry * (*)());
    static_assert(std::is_constructible_v<InstanceRegistry, const Paths &, const QString &, QObject *>);
    SLB_FREEZE_FREE(InstanceRegistry::setSharedForTesting, void (*)(InstanceRegistry *));
    SLB_FREEZE_MEMBER(InstanceRegistry, claimToken, QString (InstanceRegistry::*)(LaunchboxInstance *, const QString &, int));
    SLB_FREEZE_MEMBER(InstanceRegistry, release, void (InstanceRegistry::*)(LaunchboxInstance *, bool));
    SLB_FREEZE_MEMBER(InstanceRegistry, instance, LaunchboxInstance * (InstanceRegistry::*)(const QString &) const);
    SLB_FREEZE_MEMBER(InstanceRegistry, instances, QList<LaunchboxInstance *> (InstanceRegistry::*)() const);
    SLB_FREEZE_MEMBER(InstanceRegistry, loginElsewhere, QStringList (InstanceRegistry::*)(const QString &, const QString &) const);
    SLB_FREEZE_MEMBER(InstanceRegistry, systemd, SystemdClient * (InstanceRegistry::*)());
    SLB_FREEZE_MEMBER(InstanceRegistry, setSystemdForTesting, void (InstanceRegistry::*)(SystemdClient *));
    SLB_FREEZE_MEMBER(InstanceRegistry, orphanTokens, QStringList (InstanceRegistry::*)() const);
    SLB_FREEZE_MEMBER(InstanceRegistry, orphanLoginUnits, QList<OrphanLoginUnit> (InstanceRegistry::*)() const);
    SLB_FREEZE_MEMBER(InstanceRegistry, sweepNow, void (InstanceRegistry::*)());
    SLB_FREEZE_MEMBER(InstanceRegistry, removeOrphanLogin, void (InstanceRegistry::*)(const QStringList &));
    SLB_FREEZE_MEMBER(InstanceRegistry, keepOrphanLogin, void (InstanceRegistry::*)(const QStringList &));
    SLB_FREEZE_MEMBER(InstanceRegistry, instancesChanged, void (InstanceRegistry::*)());
    SLB_FREEZE_MEMBER(InstanceRegistry, orphansChanged, void (InstanceRegistry::*)());
    SLB_FREEZE_MEMBER(InstanceRegistry, loginRequestsChanged, void (InstanceRegistry::*)(const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_itemfiltermodel()
{
    static_assert(std::is_constructible_v<ItemFilterModel, ItemModel *, ItemStore *, QObject *>);
    SLB_FREEZE_MEMBER(ItemFilterModel, available, bool (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, errorText, QString (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, tabId, QString (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, setTabId, void (ItemFilterModel::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemFilterModel, filterText, QString (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, setFilterText, void (ItemFilterModel::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemFilterModel, sortMode, QString (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, setSortMode, void (ItemFilterModel::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemFilterModel, pinnedFirst, bool (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, setPinnedFirst, void (ItemFilterModel::*)(bool));
    SLB_FREEZE_MEMBER(ItemFilterModel, showHidden, bool (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, setShowHidden, void (ItemFilterModel::*)(bool));
    SLB_FREEZE_MEMBER(ItemFilterModel, kindFilter, QStringList (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, setKindFilter, void (ItemFilterModel::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ItemFilterModel, canReorder, bool (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, reordering, bool (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, matchCounts, QVariantMap (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, selectedVisibleCount, int (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, anchorKey, QString (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, keyAt, QString (ItemFilterModel::*)(int) const);
    SLB_FREEZE_MEMBER(ItemFilterModel, rowOf, int (ItemFilterModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemFilterModel, get, QVariantMap (ItemFilterModel::*)(int) const);
    SLB_FREEZE_MEMBER(ItemFilterModel, firstKey, QString (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, visibleKeys, QStringList (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, move, bool (ItemFilterModel::*)(int, int));
    SLB_FREEZE_MEMBER(ItemFilterModel, commitOrder, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, cancelOrder, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, moveToGroup, bool (ItemFilterModel::*)(const QStringList &, const QString &, int));
    SLB_FREEZE_MEMBER(ItemFilterModel, select, void (ItemFilterModel::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemFilterModel, selectAll, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, clearSelection, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, selectedInOrder, QStringList (ItemFilterModel::*)() const);
    SLB_FREEZE_MEMBER(ItemFilterModel, refresh, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, availableChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, errorTextChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, countChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, tabIdChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, filterTextChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, sortModeChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, pinnedFirstChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, showHiddenChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, kindFilterChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, canReorderChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, reorderingChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, matchCountsChanged, void (ItemFilterModel::*)());
    SLB_FREEZE_MEMBER(ItemFilterModel, selectionChanged, void (ItemFilterModel::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_itemmodel()
{
    SLB_FREEZE_MEMBER(ItemModel, roleNames, QHash<int, QByteArray> (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, rowCount, int (ItemModel::*)(const QModelIndex &) const);
    SLB_FREEZE_MEMBER(ItemModel, data, QVariant (ItemModel::*)(const QModelIndex &, int) const);
    static_assert(std::is_constructible_v<ItemModel, ItemStore *, QObject *>);
    SLB_FREEZE_MEMBER(ItemModel, available, bool (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, errorText, QString (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, tabs, QVariantList (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, autoTabs, QString (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, setAutoTabs, void (ItemModel::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemModel, selectedCount, int (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, selectedKeys, QStringList (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, setScanned, void (ItemModel::*)(const QList<ItemInfo> &));
    SLB_FREEZE_MEMBER(ItemModel, setChains, void (ItemModel::*)(const QList<ChainDef> &));
    SLB_FREEZE_MEMBER(ItemModel, overridesChanged, void (ItemModel::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ItemModel, groupsChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, foldersChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, invalidateEffective, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, applyExtracted, void (ItemModel::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemModel, setRunning, void (ItemModel::*)(const QString &, int, const QString &));
    SLB_FREEZE_MEMBER(ItemModel, setStats, void (ItemModel::*)(const QString &, const ItemStats &));
    SLB_FREEZE_MEMBER(ItemModel, setFindings, void (ItemModel::*)(const QString &, const QString &, const QList<Finding> &));
    SLB_FREEZE_MEMBER(ItemModel, setSignatureState, void (ItemModel::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemModel, setLoginState, void (ItemModel::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemModel, setShortcutState, void (ItemModel::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemModel, setShortcutConflict, void (ItemModel::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemModel, info, const ItemInfo * (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, keyForItemId, QString (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, displayName, QString (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, iconSource, QString (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, stats, ItemStats (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, rowOf, int (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, keys, QStringList (ItemModel::*)() const);
    SLB_FREEZE_MEMBER(ItemModel, tabsOf, QStringList (ItemModel::*)(int) const);
    SLB_FREEZE_FIELD(ItemModel::MatchHit, row, int);
    SLB_FREEZE_FIELD(ItemModel::MatchHit, rank, int);
    SLB_FREEZE_FIELD(ItemModel::MatchHit, exact, bool);
    SLB_FREEZE_MEMBER(ItemModel, match, QList<ItemModel::MatchHit> (ItemModel::*)(const QStringList &, int) const);
    SLB_FREEZE_MEMBER(ItemModel, isSelected, bool (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, setSelectedKeys, void (ItemModel::*)(const QSet<QString> &));
    SLB_FREEZE_MEMBER(ItemModel, get, QVariantMap (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, contains, bool (ItemModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemModel, setSelected, void (ItemModel::*)(const QStringList &, bool));
    SLB_FREEZE_MEMBER(ItemModel, clearSelection, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, refresh, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, availableChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, errorTextChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, countChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, tabsChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, autoTabsChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, selectionChanged, void (ItemModel::*)());
    SLB_FREEZE_MEMBER(ItemModel, rowsKeysRemoved, void (ItemModel::*)(const QStringList &));
}
}

namespace SLB::Match
{
[[maybe_unused]] void freeze_core_itemmodel_SLB_Match()
{
    SLB_FREEZE_FREE(fold, QString (*)(QStringView));
    SLB_FREEZE_FREE(tokens, QStringList (*)(QStringView));
    SLB_FREEZE_FREE(rank, int (*)(const QStringList &, const QString &, const QString &, bool *));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_itemstore()
{
    static_assert(std::is_constructible_v<ItemStore, QObject *>);
    SLB_FREEZE_MEMBER(ItemStore, available, bool (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, errorText, QString (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, folders, QVariantList (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, presets, QVariantList (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, groups, QVariantList (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, chains, QVariantList (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, runDefaults, QVariantMap (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, shortcutEntries, QVariantList (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, schemaVersion, int (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, readOnly, bool (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, sidecarStatus, QVariantMap (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, loadConfig, void (ItemStore::*)(const QHash<QString, QString> &, int));
    SLB_FREEZE_MEMBER(ItemStore, setConfig, void (ItemStore::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemStore, configString, QString (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, setScannedItems, void (ItemStore::*)(const QList<ItemInfo> *));
    SLB_FREEZE_MEMBER(ItemStore, setTrustStore, void (ItemStore::*)(TrustStore *));
    SLB_FREEZE_MEMBER(ItemStore, setPaths, void (ItemStore::*)(const Paths &, const QString &));
    SLB_FREEZE_MEMBER(ItemStore, itemLayer, QJsonObject (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, presetLayer, QJsonObject (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, globalLayer, QJsonObject (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, overrideObject, QJsonObject (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, sidecarLayer, QJsonObject (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, layers, Settings::Layers (ItemStore::*)(const QString &, const QJsonObject &) const);
    SLB_FREEZE_MEMBER(ItemStore, overrideKeys, QStringList (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, folderDefs, QList<FolderDef> (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, extraFiles, QStringList (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, kindConfig, KindConfig (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, chainDefs, QList<ChainDef> (ItemStore::*)() const);
    SLB_FREEZE_MEMBER(ItemStore, manualOrder, QStringList (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, override, QVariantMap (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, setOverride, void (ItemStore::*)(const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(ItemStore, setOverrideField, void (ItemStore::*)(const QString &, const QString &, const QVariant &));
    SLB_FREEZE_MEMBER(ItemStore, setShortcuts, void (ItemStore::*)(const QVariantMap &));
    SLB_FREEZE_MEMBER(ItemStore, setPinned, void (ItemStore::*)(const QStringList &, bool));
    SLB_FREEZE_MEMBER(ItemStore, setHidden, void (ItemStore::*)(const QStringList &, bool));
    SLB_FREEZE_MEMBER(ItemStore, setItemGroups, void (ItemStore::*)(const QString &, const QStringList &));
    SLB_FREEZE_MEMBER(ItemStore, setGroupMembership, void (ItemStore::*)(const QStringList &, const QString &, bool));
    SLB_FREEZE_MEMBER(ItemStore, addGroup, QString (ItemStore::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemStore, renameGroup, void (ItemStore::*)(const QString &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemStore, removeGroup, void (ItemStore::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemStore, moveGroup, void (ItemStore::*)(int, int));
    SLB_FREEZE_MEMBER(ItemStore, addPreset, QString (ItemStore::*)(const QString &, const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(ItemStore, updatePreset, void (ItemStore::*)(const QString &, const QString &, const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(ItemStore, removePreset, void (ItemStore::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemStore, applyPreset, void (ItemStore::*)(const QStringList &, const QString &));
    SLB_FREEZE_MEMBER(ItemStore, addChain, QString (ItemStore::*)(const QString &, const QStringList &, const QString &, bool));
    SLB_FREEZE_MEMBER(ItemStore, updateChain, void (ItemStore::*)(const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(ItemStore, removeChain, void (ItemStore::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemStore, setManualOrder, void (ItemStore::*)(const QString &, const QStringList &));
    SLB_FREEZE_MEMBER(ItemStore, addExtraFiles, void (ItemStore::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ItemStore, removeExtraFile, void (ItemStore::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemStore, importSidecar, void (ItemStore::*)(const QString &, bool));
    SLB_FREEZE_MEMBER(ItemStore, exportSidecar, void (ItemStore::*)(const QString &));
    SLB_FREEZE_MEMBER(ItemStore, layersFor, QVariantMap (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, sidecarEntry, QVariantMap (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, sidecarSuggestsRoot, bool (ItemStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ItemStore, forgetItems, void (ItemStore::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ItemStore, removeOverrides, void (ItemStore::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ItemStore, acceptNewerConfig, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, refresh, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, configWriteRequested, void (ItemStore::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ItemStore, overridesChanged, void (ItemStore::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ItemStore, foldersChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, presetsChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, groupsChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, chainsChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, runDefaultsChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, kindConfigChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, extraFilesChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, manualOrderChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, shortcutEntriesChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, availableChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, errorTextChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, schemaVersionWriteRequested, void (ItemStore::*)(int));
    SLB_FREEZE_MEMBER(ItemStore, itemsForgotten, void (ItemStore::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ItemStore, schemaVersionChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, readOnlyChanged, void (ItemStore::*)());
    SLB_FREEZE_MEMBER(ItemStore, sidecarStatusChanged, void (ItemStore::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_krunnerservice()
{
    SLB_FREEZE_FIELD(RemoteAction, id, QString);
    SLB_FREEZE_FIELD(RemoteAction, text, QString);
    SLB_FREEZE_FIELD(RemoteAction, iconName, QString);
    SLB_FREEZE_FIELD(RemoteImage, width, int);
    SLB_FREEZE_FIELD(RemoteImage, height, int);
    SLB_FREEZE_FIELD(RemoteImage, rowStride, int);
    SLB_FREEZE_FIELD(RemoteImage, hasAlpha, bool);
    SLB_FREEZE_FIELD(RemoteImage, bitsPerSample, int);
    SLB_FREEZE_FIELD(RemoteImage, channels, int);
    SLB_FREEZE_FIELD(RemoteImage, data, QByteArray);
    SLB_FREEZE_FIELD(RemoteMatch, id, QString);
    SLB_FREEZE_FIELD(RemoteMatch, text, QString);
    SLB_FREEZE_FIELD(RemoteMatch, iconName, QString);
    SLB_FREEZE_FIELD(RemoteMatch, categoryRelevance, int);
    SLB_FREEZE_FIELD(RemoteMatch, relevance, double);
    SLB_FREEZE_FIELD(RemoteMatch, properties, QVariantMap);
    SLB_FREEZE_FREE(operator<<, QDBusArgument & (*)(QDBusArgument &, const RemoteAction &));
    SLB_FREEZE_FREE(operator>>, const QDBusArgument & (*)(const QDBusArgument &, RemoteAction &));
    SLB_FREEZE_FREE(operator<<, QDBusArgument & (*)(QDBusArgument &, const RemoteImage &));
    SLB_FREEZE_FREE(operator>>, const QDBusArgument & (*)(const QDBusArgument &, RemoteImage &));
    SLB_FREEZE_FREE(operator<<, QDBusArgument & (*)(QDBusArgument &, const RemoteMatch &));
    SLB_FREEZE_FREE(operator>>, const QDBusArgument & (*)(const QDBusArgument &, RemoteMatch &));
    SLB_FREEZE_FREE(KRunnerService::shared, KRunnerService * (*)());
    static_assert(std::is_constructible_v<KRunnerService, QObject *>);
    SLB_FREEZE_FREE(KRunnerService::setSharedForTesting, void (*)(KRunnerService *));
    SLB_FREEZE_FREE(KRunnerService::serviceName, QString (*)());
    SLB_FREEZE_FREE(KRunnerService::objectPath, QString (*)());
    SLB_FREEZE_MEMBER(KRunnerService, addInstance, void (KRunnerService::*)(LaunchboxInstance *));
    SLB_FREEZE_MEMBER(KRunnerService, removeInstance, void (KRunnerService::*)(LaunchboxInstance *));
    SLB_FREEZE_MEMBER(KRunnerService, registered, bool (KRunnerService::*)() const);
    SLB_FREEZE_MEMBER(KRunnerService, matchesFor, RemoteMatches (KRunnerService::*)(const QString &));
    SLB_FREEZE_MEMBER(KRunnerService, Config, QVariantMap (KRunnerService::*)());
    SLB_FREEZE_MEMBER(KRunnerService, Actions, SLB::RemoteActions (KRunnerService::*)());
    SLB_FREEZE_MEMBER(KRunnerService, Match, SLB::RemoteMatches (KRunnerService::*)(const QString &));
    SLB_FREEZE_MEMBER(KRunnerService, Run, void (KRunnerService::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(KRunnerService, SetActivationToken, void (KRunnerService::*)(const QString &));
    SLB_FREEZE_MEMBER(KRunnerService, Teardown, void (KRunnerService::*)());
    SLB_FREEZE_MEMBER(KRunnerService, registeredChanged, void (KRunnerService::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_launchboxinstance()
{
    static_assert(std::is_constructible_v<LaunchboxInstance, QObject *>);
    SLB_FREEZE_MEMBER(LaunchboxInstance, classBegin, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, componentComplete, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, available, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, errorText, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, ready, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, appletId, int (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setAppletId, void (LaunchboxInstance::*)(int));
    SLB_FREEZE_MEMBER(LaunchboxInstance, instanceToken, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setInstanceToken, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, title, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setTitle, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, pendingRemoval, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setPendingRemoval, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgSchemaVersion, int (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgSchemaVersion, void (LaunchboxInstance::*)(int));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgFolders, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgFolders, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgExtraFiles, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgExtraFiles, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgFileKinds, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgFileKinds, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgRunDefaults, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgRunDefaults, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgPresets, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgPresets, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgItemOverrides, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgItemOverrides, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgGroups, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgGroups, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgChains, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgChains, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgManualOrder, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCfgManualOrder, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, autoTabs, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setAutoTabs, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, sortMode, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setSortMode, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, pinnedFirst, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setPinnedFirst, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, showHiddenItems, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setShowHiddenItems, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, showTabs, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setShowTabs, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, currentTab, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setCurrentTab, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, krunnerEnabled, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setKrunnerEnabled, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, logRunCapMiB, int (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setLogRunCapMiB, void (LaunchboxInstance::*)(int));
    SLB_FREEZE_MEMBER(LaunchboxInstance, logKeepRuns, int (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setLogKeepRuns, void (LaunchboxInstance::*)(int));
    SLB_FREEZE_MEMBER(LaunchboxInstance, logTotalCapMiB, int (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setLogTotalCapMiB, void (LaunchboxInstance::*)(int));
    SLB_FREEZE_MEMBER(LaunchboxInstance, historyEnabled, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setHistoryEnabled, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, historyStoreArgs, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setHistoryStoreArgs, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, historyMaxRecords, int (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setHistoryMaxRecords, void (LaunchboxInstance::*)(int));
    SLB_FREEZE_MEMBER(LaunchboxInstance, rememberPromptedArgs, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setRememberPromptedArgs, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, finishedRunsKept, int (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setFinishedRunsKept, void (LaunchboxInstance::*)(int));
    SLB_FREEZE_MEMBER(LaunchboxInstance, appImageSignatureCheck, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setAppImageSignatureCheck, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, allowPasswordlessSudo, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setAllowPasswordlessSudo, void (LaunchboxInstance::*)(bool));
    SLB_FREEZE_MEMBER(LaunchboxInstance, viewingRunId, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setViewingRunId, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, store, ItemStore * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, model, ItemModel * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, items, ItemFilterModel * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, tools, ToolProbe * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, login, LoginManager * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, runs, RunTracker * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, launcher, Launcher * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, batches, BatchRunner * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, history, HistoryStore * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, logs, LogStore * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, safety, SafetyChecker * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, notifier, Notifier * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, scanning, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, emptyReason, QString (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, folderProblems, QVariantList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, missingOverrideKeys, QStringList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, shortcutEntries, QVariantList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, orphanTokens, QStringList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, orphanLogin, QVariantList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, krunnerActive, bool (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, buildInput, std::optional<LaunchInput> (LaunchboxInstance::*)(const QString &, const QJsonObject &, QString *, const QJsonObject *) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, loginSource, LoginSource (LaunchboxInstance::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, buildContext, BuildContext (LaunchboxInstance::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, signatures, SignatureChecker * (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, paths, const Paths & (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, refresh, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, requestLaunch, void (LaunchboxInstance::*)(const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, showLog, void (LaunchboxInstance::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, rescan, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, openContainingFolder, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, makeExecutable, void (LaunchboxInstance::*)(const QStringList &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, addFiles, void (LaunchboxInstance::*)(const QList<QUrl> &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, openUrl, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, openFile, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, copyText, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, itemInfo, QVariantMap (LaunchboxInstance::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, effectiveSettings, QVariantMap (LaunchboxInstance::*)(const QString &, const QVariantMap &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, inheritedSettings, QVariantMap (LaunchboxInstance::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, validity, QVariantMap (LaunchboxInstance::*)(const QString &, const QVariantMap &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, preview, QVariantMap (LaunchboxInstance::*)(const QString &, const QVariantMap &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, setShortcutStates, void (LaunchboxInstance::*)(const QVariantMap &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, refreshShortcutStates, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, removeMissingOverrides, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, checkLeftovers, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, removeOrphanLogin, void (LaunchboxInstance::*)(const QStringList &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, keepOrphanLogin, void (LaunchboxInstance::*)(const QStringList &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, checkSafety, void (LaunchboxInstance::*)(const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, approveRoot, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, rootApproval, QVariantMap (LaunchboxInstance::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, rootApprovals, QVariantList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, revokeRoot, void (LaunchboxInstance::*)(const QStringList &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, resetAcknowledgements, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, adoptItem, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, fixPermissions, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, trustNewSigner, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, acknowledgements, QVariantList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, signerKeys, QVariantList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, forgetSignerKey, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, trustedSidecars, QVariantList (LaunchboxInstance::*)() const);
    SLB_FREEZE_MEMBER(LaunchboxInstance, untrustSidecar, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, unadoptItem, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, configWriteRequested, void (LaunchboxInstance::*)(const QString &, const QVariant &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, launchRequested, void (LaunchboxInstance::*)(const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, showLogRequested, void (LaunchboxInstance::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, shortcutStatesRefreshRequested, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, showRunsRequested, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, showHistoryRequested, void (LaunchboxInstance::*)(const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, rootApprovalFinished, void (LaunchboxInstance::*)(const QString &, bool, const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, adoptFinished, void (LaunchboxInstance::*)(const QString &, bool, const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, permissionsFixed, void (LaunchboxInstance::*)(const QString &, bool, const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, fileOperationFailed, void (LaunchboxInstance::*)(const QString &, const QStringList &, const QString &));
    SLB_FREEZE_MEMBER(LaunchboxInstance, trustChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, availableChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, errorTextChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, readyChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, appletIdChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, instanceTokenChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, titleChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, pendingRemovalChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgSchemaVersionChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgFoldersChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgExtraFilesChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgFileKindsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgRunDefaultsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgPresetsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgItemOverridesChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgGroupsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgChainsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, cfgManualOrderChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, autoTabsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, sortModeChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, pinnedFirstChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, showHiddenItemsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, showTabsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, currentTabChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, krunnerEnabledChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, logRunCapMiBChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, logKeepRunsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, logTotalCapMiBChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, historyEnabledChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, historyStoreArgsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, historyMaxRecordsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, rememberPromptedArgsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, finishedRunsKeptChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, appImageSignatureCheckChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, allowPasswordlessSudoChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, viewingRunIdChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, scanningChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, emptyReasonChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, folderProblemsChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, missingOverrideKeysChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, shortcutEntriesChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, orphansChanged, void (LaunchboxInstance::*)());
    SLB_FREEZE_MEMBER(LaunchboxInstance, krunnerActiveChanged, void (LaunchboxInstance::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_launcher()
{
    SLB_FREEZE_FIELD(PreparedLaunch, key, QString);
    SLB_FREEZE_FIELD(PreparedLaunch, info, ItemInfo);
    SLB_FREEZE_FIELD(PreparedLaunch, settings, EffectiveSettings);
    SLB_FREEZE_FIELD(PreparedLaunch, input, LaunchInput);
    SLB_FREEZE_FIELD(PreparedLaunch, findings, QList<Finding>);
    SLB_FREEZE_FIELD(PreparedLaunch, blocked, bool);
    SLB_FREEZE_FIELD(PreparedLaunch, errorCode, QString);
    SLB_FREEZE_FIELD(PreparedLaunch, errorArgs, QStringList);
    static_assert(std::is_constructible_v<Launcher, RunTracker *, ItemStore *, TrustStore *, SafetyChecker *, XhostGuard *, FileOps *, QObject *>);
    SLB_FREEZE_MEMBER(Launcher, available, bool (Launcher::*)() const);
    SLB_FREEZE_MEMBER(Launcher, errorText, QString (Launcher::*)() const);
    SLB_FREEZE_MEMBER(Launcher, pending, QVariantList (Launcher::*)() const);
    SLB_FREEZE_MEMBER(Launcher, setPaths, void (Launcher::*)(const Paths &));
    SLB_FREEZE_MEMBER(Launcher, setToken, void (Launcher::*)(const QString &));
    SLB_FREEZE_MEMBER(Launcher, setBatchRunner, void (Launcher::*)(BatchRunner *));
    SLB_FREEZE_MEMBER(Launcher, setSignatureChecker, void (Launcher::*)(SignatureChecker *));
    SLB_FREEZE_MEMBER(Launcher, setNotifier, void (Launcher::*)(Notifier *));
    SLB_FREEZE_MEMBER(Launcher, setRememberPromptedArgs, void (Launcher::*)(bool));
    SLB_FREEZE_MEMBER(Launcher, setItemLookup, void (Launcher::*)(Launcher::ItemLookup));
    SLB_FREEZE_MEMBER(Launcher, setInputBuilder, void (Launcher::*)(Launcher::InputBuilder));
    SLB_FREEZE_MEMBER(Launcher, prepare, void (Launcher::*)(const QString &, const QVariantMap &, Launcher::Prepared));
    SLB_FREEZE_MEMBER(Launcher, requestInteraction, QString (Launcher::*)(const QString &, const QVariantMap &, Launcher::Answer));
    SLB_FREEZE_MEMBER(Launcher, buildContext, BuildContext (Launcher::*)(const QString &, const QString &, const QString &) const);
    SLB_FREEZE_MEMBER(Launcher, waitsForLink, bool (Launcher::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Launcher, launch, QString (Launcher::*)(const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(Launcher, respond, void (Launcher::*)(const QString &, const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(Launcher, cancel, void (Launcher::*)(const QString &));
    SLB_FREEZE_MEMBER(Launcher, reopen, void (Launcher::*)(const QString &));
    SLB_FREEZE_MEMBER(Launcher, preview, QVariantMap (Launcher::*)(const QString &, const QVariantMap &) const);
    SLB_FREEZE_MEMBER(Launcher, lastArgs, QStringList (Launcher::*)(const QString &) const);
    SLB_FREEZE_MEMBER(Launcher, forgetLastArgs, void (Launcher::*)(const QStringList &));
    SLB_FREEZE_MEMBER(Launcher, codeText, QString (Launcher::*)(const QString &, const QStringList &) const);
    SLB_FREEZE_MEMBER(Launcher, refresh, void (Launcher::*)());
    SLB_FREEZE_MEMBER(Launcher, interactionRequested, void (Launcher::*)(const QString &, const QString &, const QVariantMap &));
    SLB_FREEZE_MEMBER(Launcher, interactionClosed, void (Launcher::*)(const QString &));
    SLB_FREEZE_MEMBER(Launcher, launched, void (Launcher::*)(const QString &, const QString &, const QStringList &));
    SLB_FREEZE_MEMBER(Launcher, launchFailed, void (Launcher::*)(const QString &, const QString &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(Launcher, availableChanged, void (Launcher::*)());
    SLB_FREEZE_MEMBER(Launcher, errorTextChanged, void (Launcher::*)());
    SLB_FREEZE_MEMBER(Launcher, pendingChanged, void (Launcher::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_loginmanager()
{
    SLB_FREEZE_FIELD(LoginRequest, key, QString);
    SLB_FREEZE_FIELD(LoginRequest, options, LoginUnit::Options);
    SLB_FREEZE_FIELD(LoginSource, item, std::optional<LaunchInput>);
    SLB_FREEZE_FIELD(LoginSource, chain, std::optional<ChainDef>);
    SLB_FREEZE_FIELD(LoginSource, steps, QList<LaunchInput>);
    SLB_FREEZE_FIELD(LoginSource, error, QString);
    static_assert(std::is_constructible_v<LoginManager, QObject *>);
    SLB_FREEZE_MEMBER(LoginManager, available, bool (LoginManager::*)() const);
    SLB_FREEZE_MEMBER(LoginManager, errorText, QString (LoginManager::*)() const);
    SLB_FREEZE_MEMBER(LoginManager, states, QVariantMap (LoginManager::*)() const);
    SLB_FREEZE_MEMBER(LoginManager, enabledCount, int (LoginManager::*)() const);
    SLB_FREEZE_MEMBER(LoginManager, busy, bool (LoginManager::*)() const);
    SLB_FREEZE_MEMBER(LoginManager, sessionTargetInactive, bool (LoginManager::*)() const);
    SLB_FREEZE_MEMBER(LoginManager, setContext, void (LoginManager::*)(const QString &, const Paths &, SystemdClient *, LoginManager::SourceFactory));
    SLB_FREEZE_MEMBER(LoginManager, setRequests, void (LoginManager::*)(const QList<LoginRequest> &));
    SLB_FREEZE_MEMBER(LoginManager, scheduleSync, void (LoginManager::*)());
    SLB_FREEZE_MEMBER(LoginManager, unitNameFor, QString (LoginManager::*)(const QString &) const);
    SLB_FREEZE_FREE(LoginManager::unitFiles, QStringList (*)(const Paths &, const QString &));
    SLB_FREEZE_FREE(LoginManager::removeUnits, void (*)(SystemdClient *, const Paths &, const QStringList &, std::function<void (bool, const QString &)>));
    SLB_FREEZE_MEMBER(LoginManager, state, QVariantMap (LoginManager::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LoginManager, unitFileText, QString (LoginManager::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LoginManager, reenable, void (LoginManager::*)(const QString &));
    SLB_FREEZE_MEMBER(LoginManager, stop, void (LoginManager::*)(const QString &));
    SLB_FREEZE_MEMBER(LoginManager, refresh, void (LoginManager::*)());
    SLB_FREEZE_MEMBER(LoginManager, availableChanged, void (LoginManager::*)());
    SLB_FREEZE_MEMBER(LoginManager, errorTextChanged, void (LoginManager::*)());
    SLB_FREEZE_MEMBER(LoginManager, statesChanged, void (LoginManager::*)());
    SLB_FREEZE_MEMBER(LoginManager, busyChanged, void (LoginManager::*)());
}
}

namespace SLB::LoginUnit
{
[[maybe_unused]] void freeze_core_loginunit_SLB_LoginUnit()
{
    SLB_FREEZE_FIELD(Options, enabled, bool);
    SLB_FREEZE_FIELD(Options, delaySec, int);
    SLB_FREEZE_FIELD(Options, restart, QString);
    SLB_FREEZE_FIELD(Options, restartSec, int);
    SLB_FREEZE_FIELD(Rendered, unitName, QString);
    SLB_FREEZE_FIELD(Rendered, unitFile, QByteArray);
    SLB_FREEZE_FIELD(Rendered, loginDirFiles, QList<FileToWrite>);
    SLB_FREEZE_FIELD(Rendered, error, QString);
    SLB_FREEZE_FREE(render, Rendered (*)(const LaunchInput &, const Options &, const BuildContext &));
    SLB_FREEZE_FREE(renderChain, Rendered (*)(const ChainDef &, const QList<LaunchInput> &, const Options &, const BuildContext &));
    SLB_FREEZE_FREE(quoteExecArg, QString (*)(const QString &));
    SLB_FREEZE_FREE(quoteEnvAssignment, QString (*)(const QString &, const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_logstore()
{
    SLB_FREEZE_FIELD(LogStore::Limits, maxRunBytes, qint64);
    SLB_FREEZE_FIELD(LogStore::Limits, keepTailBytes, qint64);
    SLB_FREEZE_FIELD(LogStore::Limits, keepRuns, int);
    SLB_FREEZE_FIELD(LogStore::Limits, totalBytes, qint64);
    static_assert(std::is_constructible_v<LogStore, QObject *>);
    SLB_FREEZE_MEMBER(LogStore, available, bool (LogStore::*)() const);
    SLB_FREEZE_MEMBER(LogStore, errorText, QString (LogStore::*)() const);
    SLB_FREEZE_MEMBER(LogStore, totalBytes, qint64 (LogStore::*)() const);
    SLB_FREEZE_MEMBER(LogStore, setPaths, void (LogStore::*)(const Paths &));
    SLB_FREEZE_MEMBER(LogStore, setToken, void (LogStore::*)(const QString &));
    SLB_FREEZE_MEMBER(LogStore, setLimits, void (LogStore::*)(const LogStore::Limits &));
    SLB_FREEZE_MEMBER(LogStore, setActivePaths, void (LogStore::*)(const QSet<QString> &));
    SLB_FREEZE_MEMBER(LogStore, beginRun, bool (LogStore::*)(const LaunchPlan &, const RunRecord &, QString *));
    SLB_FREEZE_MEMBER(LogStore, append, void (LogStore::*)(const QString &, const QByteArray &));
    SLB_FREEZE_MEMBER(LogStore, appendFooter, void (LogStore::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(LogStore, enforceCap, void (LogStore::*)(const QString &));
    SLB_FREEZE_MEMBER(LogStore, bodySize, qint64 (LogStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LogStore, lastLines, QString (LogStore::*)(const QString &, int, int) const);
    SLB_FREEZE_MEMBER(LogStore, prune, void (LogStore::*)());
    SLB_FREEZE_MEMBER(LogStore, logFiles, QVariantList (LogStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(LogStore, clearLogs, void (LogStore::*)(const QString &));
    SLB_FREEZE_MEMBER(LogStore, refresh, void (LogStore::*)());
    SLB_FREEZE_MEMBER(LogStore, availableChanged, void (LogStore::*)());
    SLB_FREEZE_MEMBER(LogStore, errorTextChanged, void (LogStore::*)());
    SLB_FREEZE_MEMBER(LogStore, totalBytesChanged, void (LogStore::*)());
    SLB_FREEZE_MEMBER(LogStore, logsChanged, void (LogStore::*)(const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_logtail()
{
    static_assert(std::is_constructible_v<LogTail, QObject *>);
    SLB_FREEZE_MEMBER(LogTail, rowCount, int (LogTail::*)(const QModelIndex &) const);
    SLB_FREEZE_MEMBER(LogTail, data, QVariant (LogTail::*)(const QModelIndex &, int) const);
    SLB_FREEZE_MEMBER(LogTail, roleNames, QHash<int, QByteArray> (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, path, QString (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, setPath, void (LogTail::*)(const QString &));
    SLB_FREEZE_MEMBER(LogTail, journalId, QString (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, setJournalId, void (LogTail::*)(const QString &));
    SLB_FREEZE_MEMBER(LogTail, follow, bool (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, setFollow, void (LogTail::*)(bool));
    SLB_FREEZE_MEMBER(LogTail, maxLines, int (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, setMaxLines, void (LogTail::*)(int));
    SLB_FREEZE_MEMBER(LogTail, hideMeta, bool (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, setHideMeta, void (LogTail::*)(bool));
    SLB_FREEZE_MEMBER(LogTail, available, bool (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, errorText, QString (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, truncated, bool (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, fileSize, qint64 (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, allText, QString (LogTail::*)() const);
    SLB_FREEZE_MEMBER(LogTail, loadEarlier, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, clearView, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, refresh, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, linesAppended, void (LogTail::*)(int, int));
    SLB_FREEZE_MEMBER(LogTail, reset, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, pathChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, journalIdChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, followChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, maxLinesChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, hideMetaChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, availableChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, errorTextChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, countChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, truncatedChanged, void (LogTail::*)());
    SLB_FREEZE_MEMBER(LogTail, fileSizeChanged, void (LogTail::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_moduleinfo()
{
    static_assert(std::is_constructible_v<ModuleInfo, QObject *>);
    SLB_FREEZE_MEMBER(ModuleInfo, apiVersion, int (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, version, QString (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, builtModules, QStringList (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, helperPath, QString (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, helperInstalled, bool (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, policyInstalled, bool (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, runWrapperInstalled, bool (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, probeInstalled, bool (ModuleInfo::*)() const);
    SLB_FREEZE_MEMBER(ModuleInfo, instanceFor, QObject * (ModuleInfo::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ModuleInfo, instanceForApplet, QObject * (ModuleInfo::*)(int) const);
    SLB_FREEZE_MEMBER(ModuleInfo, instancesChanged, void (ModuleInfo::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_notifier()
{
    SLB_FREEZE_FIELD(BatchSummary, batchId, QString);
    SLB_FREEZE_FIELD(BatchSummary, chainId, QString);
    SLB_FREEZE_FIELD(BatchSummary, name, QString);
    SLB_FREEZE_FIELD(BatchSummary, iconName, QString);
    SLB_FREEZE_FIELD(BatchSummary, total, int);
    SLB_FREEZE_FIELD(BatchSummary, succeeded, int);
    SLB_FREEZE_FIELD(BatchSummary, failed, int);
    SLB_FREEZE_FIELD(BatchSummary, skipped, int);
    SLB_FREEZE_FIELD(BatchSummary, failedNames, QStringList);
    SLB_FREEZE_FIELD(BatchSummary, durationMs, qint64);
    SLB_FREEZE_FIELD(BatchSummary, stoppedEarly, bool);
    SLB_FREEZE_FIELD(BatchSummary, notify, QString);
    SLB_FREEZE_FIELD(BatchSummary, runIds, QStringList);
    static_assert(std::is_constructible_v<Notifier, QObject *>);
    SLB_FREEZE_MEMBER(Notifier, available, bool (Notifier::*)() const);
    SLB_FREEZE_MEMBER(Notifier, errorText, QString (Notifier::*)() const);
    SLB_FREEZE_FREE(Notifier::componentName, QString (*)());
    SLB_FREEZE_MEMBER(Notifier, setLogStore, void (Notifier::*)(LogStore *));
    SLB_FREEZE_MEMBER(Notifier, setOutcomeTexts, void (Notifier::*)(std::function<QString (const QString &, int, int, const QString &)>));
    SLB_FREEZE_MEMBER(Notifier, runFinished, void (Notifier::*)(const RunRecord &, const QString &, int, int, const QString &, qint64));
    SLB_FREEZE_MEMBER(Notifier, batchFinished, void (Notifier::*)(const BatchSummary &));
    SLB_FREEZE_MEMBER(Notifier, finishedWhileAway, void (Notifier::*)(int, int, const QStringList &));
    SLB_FREEZE_MEMBER(Notifier, alreadyRunning, void (Notifier::*)(const QString &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(Notifier, safetyRefused, void (Notifier::*)(const RunRecord &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(Notifier, safetyWarning, void (Notifier::*)(const QString &, const QString &, const QList<Finding> &));
    SLB_FREEZE_MEMBER(Notifier, interactionWaiting, void (Notifier::*)(const QString &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(Notifier, closeFor, void (Notifier::*)(const QString &));
    SLB_FREEZE_MEMBER(Notifier, setViewingRunId, void (Notifier::*)(const QString &));
    SLB_FREEZE_MEMBER(Notifier, refresh, void (Notifier::*)());
    SLB_FREEZE_MEMBER(Notifier, showLogRequested, void (Notifier::*)(const QString &));
    SLB_FREEZE_MEMBER(Notifier, showRunsRequested, void (Notifier::*)());
    SLB_FREEZE_MEMBER(Notifier, showHistoryRequested, void (Notifier::*)(const QString &));
    SLB_FREEZE_MEMBER(Notifier, runAgainRequested, void (Notifier::*)(const QString &, const QStringList &, const QString &));
    SLB_FREEZE_MEMBER(Notifier, stopRequested, void (Notifier::*)(const QString &));
    SLB_FREEZE_MEMBER(Notifier, reopenRequested, void (Notifier::*)(const QString &));
    SLB_FREEZE_MEMBER(Notifier, availableChanged, void (Notifier::*)());
    SLB_FREEZE_MEMBER(Notifier, errorTextChanged, void (Notifier::*)());
}
}

namespace SLB::ProgramResolver
{
[[maybe_unused]] void freeze_core_programresolver_SLB_ProgramResolver()
{
    SLB_FREEZE_FIELD(Result, argv, QStringList);
    SLB_FREEZE_FIELD(Result, itemArgIndex, int);
    SLB_FREEZE_FIELD(Result, setEnv, QStringList);
    SLB_FREEZE_FIELD(Result, unsetEnv, QStringList);
    SLB_FREEZE_FIELD(Result, workDirDefault, QString);
    SLB_FREEZE_FIELD(Result, runner, QString);
    SLB_FREEZE_FIELD(Result, error, QString);
    SLB_FREEZE_FIELD(Result, errorArgs, QStringList);
    SLB_FREEZE_FIELD(Result, notes, QStringList);
    SLB_FREEZE_FREE(resolve, Result (*)(const LaunchInput &, const ToolSnapshot &, const QProcessEnvironment &, const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_rootsession()
{
    static_assert(std::is_constructible_v<RootSession, const ElevatedRequest &, const Paths &, const ToolSnapshot &, QObject *>);
    SLB_FREEZE_MEMBER(RootSession, request, const ElevatedRequest & (RootSession::*)() const);
    SLB_FREEZE_MEMBER(RootSession, state, RootSession::State (RootSession::*)() const);
    SLB_FREEZE_MEMBER(RootSession, unitUser, QString (RootSession::*)() const);
    SLB_FREEZE_MEMBER(RootSession, scopeName, QString (RootSession::*)(int) const);
    SLB_FREEZE_MEMBER(RootSession, pendingCount, int (RootSession::*)() const);
    SLB_FREEZE_MEMBER(RootSession, start, void (RootSession::*)(RootSession::RunPolicy));
    SLB_FREEZE_MEMBER(RootSession, listenOnly, void (RootSession::*)(RootSession::RunPolicy));
    SLB_FREEZE_MEMBER(RootSession, externalElevatorFinished, void (RootSession::*)(int));
    SLB_FREEZE_MEMBER(RootSession, run, void (RootSession::*)(int));
    SLB_FREEZE_MEMBER(RootSession, stop, void (RootSession::*)(int, const QString &));
    SLB_FREEZE_MEMBER(RootSession, finishInput, void (RootSession::*)());
    SLB_FREEZE_MEMBER(RootSession, abort, void (RootSession::*)());
    SLB_FREEZE_FREE(RootSession::endReasonText, QString (*)(RootSession::EndReason, const QString &, const QString &));
    SLB_FREEZE_FREE(RootSession::methodLabel, QString (*)(const QString &));
    SLB_FREEZE_FREE(RootSession::liveSessionCount, int (*)());
    SLB_FREEZE_MEMBER(RootSession, stateChanged, void (RootSession::*)(SLB::RootSession::State));
    SLB_FREEZE_MEMBER(RootSession, authenticated, void (RootSession::*)(const QString &));
    SLB_FREEZE_MEMBER(RootSession, checkResult, void (RootSession::*)(int, const QString &, const QString &, const QString &));
    SLB_FREEZE_MEMBER(RootSession, itemStarted, void (RootSession::*)(int, const QString &, quint32));
    SLB_FREEZE_MEMBER(RootSession, itemOutput, void (RootSession::*)(int, int, const QByteArray &));
    SLB_FREEZE_MEMBER(RootSession, itemExited, void (RootSession::*)(int, const QString &, int));
    SLB_FREEZE_MEMBER(RootSession, adopted, void (RootSession::*)(const QString &, const SLB::RootItemSpec::Pin &));
    SLB_FREEZE_MEMBER(RootSession, finished, void (RootSession::*)(SLB::RootSession::EndReason, const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_runoptions()
{
    static_assert(std::is_constructible_v<RunOptions, QObject *>);
    SLB_FREEZE_MEMBER(RunOptions, schema, QVariantList (RunOptions::*)() const);
    SLB_FREEZE_MEMBER(RunOptions, builtinDefaults, QVariantMap (RunOptions::*)() const);
    SLB_FREEZE_MEMBER(RunOptions, terminalTemplates, QVariantList (RunOptions::*)() const);
    SLB_FREEZE_MEMBER(RunOptions, builtinExtensions, QVariantMap (RunOptions::*)() const);
    SLB_FREEZE_MEMBER(RunOptions, resolve, QVariantMap (RunOptions::*)(const QVariantMap &, const QVariantMap &, const QVariantMap &, const QString &) const);
    SLB_FREEZE_MEMBER(RunOptions, validity, QVariantMap (RunOptions::*)(const QVariantMap &, const QString &) const);
    SLB_FREEZE_MEMBER(RunOptions, sanitize, QVariantMap (RunOptions::*)(const QVariantMap &, const QString &) const);
    SLB_FREEZE_MEMBER(RunOptions, findingText, QString (RunOptions::*)(const QString &, const QStringList &) const);
    SLB_FREEZE_MEMBER(RunOptions, noteText, QString (RunOptions::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunOptions, loginErrorText, QString (RunOptions::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunOptions, resolveLayers, QVariantMap (RunOptions::*)(const QVariantMap &, const QString &) const);
    SLB_FREEZE_MEMBER(RunOptions, newId, QString (RunOptions::*)() const);
    SLB_FREEZE_MEMBER(RunOptions, portableShortcut, QString (RunOptions::*)(const QVariant &) const);
    SLB_FREEZE_MEMBER(RunOptions, nativeShortcut, QString (RunOptions::*)(const QString &) const);
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_runtracker()
{
    static_assert(std::is_constructible_v<RunModel, QObject *>);
    SLB_FREEZE_MEMBER(RunModel, rowCount, int (RunModel::*)(const QModelIndex &) const);
    SLB_FREEZE_MEMBER(RunModel, data, QVariant (RunModel::*)(const QModelIndex &, int) const);
    SLB_FREEZE_MEMBER(RunModel, roleNames, QHash<int, QByteArray> (RunModel::*)() const);
    SLB_FREEZE_MEMBER(RunModel, get, QVariantMap (RunModel::*)(int) const);
    SLB_FREEZE_MEMBER(RunModel, indexOfRun, int (RunModel::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunModel, countChanged, void (RunModel::*)());
    SLB_FREEZE_FIELD(RunSummary, active, int);
    SLB_FREEZE_FIELD(RunSummary, state, QString);
    SLB_FREEZE_FIELD(RunSummary, lastOutcome, QString);
    SLB_FREEZE_FIELD(RunSummary, lastExitCode, int);
    SLB_FREEZE_FIELD(RunSummary, newestRunId, QString);
    static_assert(std::is_constructible_v<RunTracker, SystemdClient *, LogStore *, HistoryStore *, Notifier *, QObject *>);
    SLB_FREEZE_MEMBER(RunTracker, available, bool (RunTracker::*)() const);
    SLB_FREEZE_MEMBER(RunTracker, errorText, QString (RunTracker::*)() const);
    SLB_FREEZE_MEMBER(RunTracker, model, RunModel * (RunTracker::*)() const);
    SLB_FREEZE_MEMBER(RunTracker, runningCount, int (RunTracker::*)() const);
    SLB_FREEZE_MEMBER(RunTracker, finishedCount, int (RunTracker::*)() const);
    SLB_FREEZE_MEMBER(RunTracker, reattached, bool (RunTracker::*)() const);
    SLB_FREEZE_MEMBER(RunTracker, setPaths, void (RunTracker::*)(const Paths &));
    SLB_FREEZE_MEMBER(RunTracker, setToken, void (RunTracker::*)(const QString &));
    SLB_FREEZE_MEMBER(RunTracker, setXhostGuard, void (RunTracker::*)(XhostGuard *));
    SLB_FREEZE_MEMBER(RunTracker, setFinishedRunsKept, void (RunTracker::*)(int));
    SLB_FREEZE_MEMBER(RunTracker, setKeyForItemId, void (RunTracker::*)(RunTracker::KeyForItemId));
    SLB_FREEZE_MEMBER(RunTracker, start, void (RunTracker::*)(const LaunchPlan &, const RunRecord &, RunTracker::StartDone));
    SLB_FREEZE_MEMBER(RunTracker, startElevated, void (RunTracker::*)(const QList<LaunchPlan> &, const QList<RunRecord> &, RootSession *, RootSession::RunPolicy, RunTracker::StartDone));
    SLB_FREEZE_MEMBER(RunTracker, recordInstant, void (RunTracker::*)(const RunRecord &, const QString &));
    SLB_FREEZE_MEMBER(RunTracker, record, std::optional<RunRecord> (RunTracker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunTracker, activeRunIds, QStringList (RunTracker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunTracker, summary, RunSummary (RunTracker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunTracker, sessionFor, RootSession * (RunTracker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunTracker, stop, void (RunTracker::*)(const QString &));
    SLB_FREEZE_MEMBER(RunTracker, kill, void (RunTracker::*)(const QString &));
    SLB_FREEZE_MEMBER(RunTracker, sendSignal, void (RunTracker::*)(const QString &, int));
    SLB_FREEZE_MEMBER(RunTracker, stopItem, void (RunTracker::*)(const QString &));
    SLB_FREEZE_MEMBER(RunTracker, stopAll, void (RunTracker::*)());
    SLB_FREEZE_MEMBER(RunTracker, dismiss, void (RunTracker::*)(const QString &));
    SLB_FREEZE_MEMBER(RunTracker, dismissFinished, void (RunTracker::*)(const QString &));
    SLB_FREEZE_MEMBER(RunTracker, run, QVariantMap (RunTracker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunTracker, stateFor, QVariantMap (RunTracker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(RunTracker, outcomeText, QString (RunTracker::*)(const QString &, int, int, const QString &) const);
    SLB_FREEZE_MEMBER(RunTracker, refresh, void (RunTracker::*)());
    SLB_FREEZE_MEMBER(RunTracker, runAdded, void (RunTracker::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(RunTracker, runStateChanged, void (RunTracker::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(RunTracker, runFinished, void (RunTracker::*)(const QString &, const QString &, const QString &, int));
    SLB_FREEZE_MEMBER(RunTracker, itemsRunStateChanged, void (RunTracker::*)(const QStringList &));
    SLB_FREEZE_MEMBER(RunTracker, availableChanged, void (RunTracker::*)());
    SLB_FREEZE_MEMBER(RunTracker, errorTextChanged, void (RunTracker::*)());
    SLB_FREEZE_MEMBER(RunTracker, runningCountChanged, void (RunTracker::*)());
    SLB_FREEZE_MEMBER(RunTracker, finishedCountChanged, void (RunTracker::*)());
    SLB_FREEZE_MEMBER(RunTracker, reattachedChanged, void (RunTracker::*)());
}
}

namespace SLB::Outcome
{
[[maybe_unused]] void freeze_core_runtracker_SLB_Outcome()
{
    SLB_FREEZE_FREE(classOf, QString (*)(const QString &));
    SLB_FREEZE_FREE(isFailure, bool (*)(const QString &));
    SLB_FREEZE_FREE(all, const QStringList & (*)());
    SLB_FREEZE_FIELD(Mapped, outcome, QString);
    SLB_FREEZE_FIELD(Mapped, exitCode, int);
    SLB_FREEZE_FIELD(Mapped, signal, int);
    SLB_FREEZE_FIELD(Mapped, detail, QString);
    SLB_FREEZE_FREE(fromUnit, Mapped (*)(const SystemdClient::UnitState &, bool, bool));
    SLB_FREEZE_FREE(fromHelperExit, Mapped (*)(const QString &, int, bool, bool));
    SLB_FREEZE_FREE(fromStatusFile, Mapped (*)(int, bool, bool));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_safetychecker()
{
    SLB_FREEZE_FIELD(SafetyInput, item, ItemInfo);
    SLB_FREEZE_FIELD(SafetyInput, settings, EffectiveSettings);
    SLB_FREEZE_FIELD(SafetyInput, argv, QStringList);
    SLB_FREEZE_FIELD(SafetyInput, itemArgIndex, int);
    SLB_FREEZE_FIELD(SafetyInput, pin, std::optional<RootItemSpec::Pin>);
    SLB_FREEZE_FIELD(SafetyInput, signature, SignatureState);
    SLB_FREEZE_FIELD(SafetyInput, knownSigner, QString);
    SLB_FREEZE_FIELD(SafetyInput, folderRoot, QString);
    SLB_FREEZE_FIELD(SafetyInput, display, RootDisplay);
    SLB_FREEZE_FIELD(SafetyInput, tools, ToolSnapshot);
    SLB_FREEZE_FIELD(SafetyInput, approvedPath, QString);
    SLB_FREEZE_FIELD(SafetyInput, approvedDigest, QString);
    SLB_FREEZE_FIELD(SafetyInput, commandDigest, QString);
    SLB_FREEZE_FIELD(SafetyInput, commandChanges, QStringList);
    SLB_FREEZE_FIELD(SafetyInput, desktopAction, QString);
    SLB_FREEZE_FIELD(SafetyInput, adopted, std::optional<SafetyInput::Adopted>);
    SLB_FREEZE_FIELD(SafetyInput::Adopted, original, QString);
    SLB_FREEZE_FIELD(SafetyInput::Adopted, srcSize, qint64);
    SLB_FREEZE_FIELD(SafetyInput::Adopted, srcMtimeNs, qint64);
    SLB_FREEZE_FIELD(SafetyReport, itemKey, QString);
    SLB_FREEZE_FIELD(SafetyReport, findings, QList<Finding>);
    SLB_FREEZE_FIELD(SafetyReport, blocked, bool);
    SLB_FREEZE_FIELD(SafetyReport, confirmCodes, QStringList);
    SLB_FREEZE_FIELD(SafetyReport, actions, QStringList);
    static_assert(std::is_constructible_v<SafetyChecker, TrustStore *, QObject *>);
    SLB_FREEZE_MEMBER(SafetyChecker, available, bool (SafetyChecker::*)() const);
    SLB_FREEZE_MEMBER(SafetyChecker, errorText, QString (SafetyChecker::*)() const);
    SLB_FREEZE_MEMBER(SafetyChecker, check, void (SafetyChecker::*)(const SafetyInput &, std::function<void (SafetyReport)>));
    SLB_FREEZE_FREE(SafetyChecker::evaluate, SafetyReport (*)(const SafetyInput &, const slbsafety::FsOps &, unsigned int, unsigned int, const std::function<bool (const QString &)> &));
    SLB_FREEZE_FREE(SafetyChecker::trustedGid, unsigned int (*)(unsigned int, unsigned int));
    SLB_FREEZE_MEMBER(SafetyChecker, checkFolder, void (SafetyChecker::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(SafetyChecker, findings, QVariantList (SafetyChecker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(SafetyChecker, actions, QStringList (SafetyChecker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(SafetyChecker, acknowledge, void (SafetyChecker::*)(const QString &, const QStringList &));
    SLB_FREEZE_MEMBER(SafetyChecker, refresh, void (SafetyChecker::*)());
    SLB_FREEZE_MEMBER(SafetyChecker, mergeHelperChecks, void (SafetyChecker::*)(const QString &, const QList<Finding> &));
    SLB_FREEZE_MEMBER(SafetyChecker, report, std::optional<SafetyReport> (SafetyChecker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(SafetyChecker, reportReady, void (SafetyChecker::*)(const QString &));
    SLB_FREEZE_MEMBER(SafetyChecker, folderChecked, void (SafetyChecker::*)(const QString &, const QVariantList &));
    SLB_FREEZE_MEMBER(SafetyChecker, availableChanged, void (SafetyChecker::*)());
    SLB_FREEZE_MEMBER(SafetyChecker, errorTextChanged, void (SafetyChecker::*)());
}
}

namespace SLB::Settings
{
[[maybe_unused]] void freeze_core_settingsresolver_SLB_Settings()
{
    SLB_FREEZE_FIELD(FieldSpec, name, QString);
    SLB_FREEZE_FIELD(FieldSpec, type, QString);
    SLB_FREEZE_FIELD(FieldSpec, builtin, QJsonValue);
    SLB_FREEZE_FIELD(FieldSpec, allowed, QStringList);
    SLB_FREEZE_FIELD(FieldSpec, min, int);
    SLB_FREEZE_FIELD(FieldSpec, max, int);
    SLB_FREEZE_FIELD(FieldSpec, globalAllowed, bool);
    SLB_FREEZE_FIELD(FieldSpec, presetAllowed, bool);
    SLB_FREEZE_FIELD(FieldSpec, itemAllowed, bool);
    SLB_FREEZE_FIELD(FieldSpec, adhocAllowed, bool);
    SLB_FREEZE_FIELD(FieldSpec, sidecarAllowed, bool);
    SLB_FREEZE_FIELD(FieldSpec, pattern, QString);
    SLB_FREEZE_FIELD(FieldSpec, maxLength, int);
    SLB_FREEZE_FIELD(Layers, global, QJsonObject);
    SLB_FREEZE_FIELD(Layers, preset, QJsonObject);
    SLB_FREEZE_FIELD(Layers, sidecar, QJsonObject);
    SLB_FREEZE_FIELD(Layers, item, QJsonObject);
    SLB_FREEZE_FIELD(Layers, adhoc, QJsonObject);
    SLB_FREEZE_FREE(schema, const QList<FieldSpec> & (*)());
    SLB_FREEZE_FREE(builtinDefaults, QJsonObject (*)());
    SLB_FREEZE_FREE(sanitize, QJsonObject (*)(const QJsonObject &, Layer, QStringList *));
    SLB_FREEZE_FREE(resolve, EffectiveSettings (*)(const QJsonObject &, const QJsonObject &, const QJsonObject &, const QJsonObject &, const ItemInfo &, const ToolSnapshot &));
    SLB_FREEZE_FREE(inherited, EffectiveSettings (*)(const QJsonObject &, const QJsonObject &, const ItemInfo &, const ToolSnapshot &));
    SLB_FREEZE_FREE(validity, Validity (*)(const EffectiveSettings &, const ItemInfo &, const ToolSnapshot &));
    SLB_FREEZE_FREE(toJson, QJsonObject (*)(const EffectiveSettings &));
    SLB_FREEZE_FREE(mergeLayers, QJsonObject (*)(const QList<QJsonObject> &));
    SLB_FREEZE_FREE(resolve, EffectiveSettings (*)(const Layers &, const ItemInfo &, const ToolSnapshot &));
    SLB_FREEZE_FREE(inherited, EffectiveSettings (*)(const Layers &, const ItemInfo &, const ToolSnapshot &));
    SLB_FREEZE_FREE(provenance, QHash<QString, Layer> (*)(const Layers &));
    SLB_FREEZE_FREE(rootCommandDigest, QString (*)(const EffectiveSettings &, const ItemInfo &, const QString &, const QStringList &));
    SLB_FREEZE_FREE(rootCommandInput, QJsonObject (*)(const EffectiveSettings &, const ItemInfo &, const QString &, const QStringList &));
    SLB_FREEZE_FREE(builtinFileKinds, QJsonObject (*)());
    SLB_FREEZE_FREE(kindConfigFrom, KindConfig (*)(const QJsonObject &));
}
}

namespace SLB::Sidecar
{
[[maybe_unused]] void freeze_core_sidecar_SLB_Sidecar()
{
    SLB_FREEZE_FREE(exportOverride, QJsonObject (*)(const QJsonObject &, const QString &));
    SLB_FREEZE_FREE(importOverride, QJsonObject (*)(const QJsonObject &, const QString &));
    SLB_FREEZE_FREE(read, std::optional<QJsonObject> (*)(const QString &, QString *));
    SLB_FREEZE_FREE(write, bool (*)(const QString &, const QJsonObject &, QString *));
    SLB_FREEZE_FIELD(ReadResult, doc, std::optional<QJsonObject>);
    SLB_FREEZE_FIELD(ReadResult, state, QString);
    SLB_FREEZE_FIELD(ReadResult, message, QString);
    SLB_FREEZE_FIELD(ReadResult, version, int);
    SLB_FREEZE_FIELD(ReadResult, trustIssues, QList<Finding>);
    SLB_FREEZE_FREE(readChecked, ReadResult (*)(const QString &, unsigned int, unsigned int, const TrustPredicate &));
    SLB_FREEZE_FIELD(FieldChange, relPath, QString);
    SLB_FREEZE_FIELD(FieldChange, field, QString);
    SLB_FREEZE_FIELD(FieldChange, value, std::optional<QJsonValue>);
    SLB_FREEZE_FREE(applyChanges, bool (*)(const QString &, const QList<FieldChange> &, QString *));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_signaturechecker()
{
    static_assert(std::is_constructible_v<SignatureChecker, TrustStore *, QObject *>);
    SLB_FREEZE_MEMBER(SignatureChecker, available, bool (SignatureChecker::*)() const);
    SLB_FREEZE_MEMBER(SignatureChecker, errorText, QString (SignatureChecker::*)() const);
    SLB_FREEZE_MEMBER(SignatureChecker, setPaths, void (SignatureChecker::*)(const Paths &));
    SLB_FREEZE_MEMBER(SignatureChecker, setTools, void (SignatureChecker::*)(const ToolSnapshot &));
    SLB_FREEZE_MEMBER(SignatureChecker, setEnabled, void (SignatureChecker::*)(bool));
    SLB_FREEZE_MEMBER(SignatureChecker, setItems, void (SignatureChecker::*)(const QList<ItemInfo> &));
    SLB_FREEZE_MEMBER(SignatureChecker, check, void (SignatureChecker::*)(const ItemInfo &));
    SLB_FREEZE_MEMBER(SignatureChecker, forget, void (SignatureChecker::*)(const QStringList &));
    SLB_FREEZE_MEMBER(SignatureChecker, signature, SignatureState (SignatureChecker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(SignatureChecker, state, QString (SignatureChecker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(SignatureChecker, findings, QList<Finding> (SignatureChecker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(SignatureChecker, details, QVariantMap (SignatureChecker::*)(const QString &) const);
    SLB_FREEZE_MEMBER(SignatureChecker, trustNewKey, void (SignatureChecker::*)(const QString &));
    SLB_FREEZE_MEMBER(SignatureChecker, whenReady, void (SignatureChecker::*)(const QString &, int, std::function<void (SignatureState)>));
    SLB_FREEZE_MEMBER(SignatureChecker, refresh, void (SignatureChecker::*)());
    SLB_FREEZE_MEMBER(SignatureChecker, stateChanged, void (SignatureChecker::*)(const QString &));
    SLB_FREEZE_MEMBER(SignatureChecker, availableChanged, void (SignatureChecker::*)());
    SLB_FREEZE_MEMBER(SignatureChecker, errorTextChanged, void (SignatureChecker::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_systemdclient()
{
    SLB_FREEZE_FIELD(SystemdClient::UnitState, name, QString);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, loaded, bool);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, activeState, QString);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, subState, QString);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, result, QString);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, execMainCode, int);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, execMainStatus, int);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, mainPid, quint32);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, activeEnterUSec, quint64);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, inactiveEnterUSec, quint64);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, controlGroup, QString);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, description, QString);
    SLB_FREEZE_FIELD(SystemdClient::UnitState, answered, bool);
    SLB_FREEZE_MEMBER(SystemdClient, available, bool (SystemdClient::*)(SystemdClient::Bus) const);
    SLB_FREEZE_MEMBER(SystemdClient, startTransientUnit, void (SystemdClient::*)(const UnitSpec &, SystemdClient::Done));
    SLB_FREEZE_MEMBER(SystemdClient, stopUnit, void (SystemdClient::*)(SystemdClient::Bus, const QString &, SystemdClient::Done));
    SLB_FREEZE_MEMBER(SystemdClient, killUnit, void (SystemdClient::*)(SystemdClient::Bus, const QString &, const QString &, int, SystemdClient::Done, bool));
    SLB_FREEZE_MEMBER(SystemdClient, resetFailedUnit, void (SystemdClient::*)(SystemdClient::Bus, const QString &, SystemdClient::Done));
    SLB_FREEZE_MEMBER(SystemdClient, listUnits, void (SystemdClient::*)(SystemdClient::Bus, const QStringList &, std::function<void (QList<SystemdClient::UnitState>)>));
    SLB_FREEZE_MEMBER(SystemdClient, getUnitState, void (SystemdClient::*)(SystemdClient::Bus, const QString &, std::function<void (std::optional<SystemdClient::UnitState>)>));
    SLB_FREEZE_MEMBER(SystemdClient, watchUnit, void (SystemdClient::*)(SystemdClient::Bus, const QString &));
    SLB_FREEZE_MEMBER(SystemdClient, unwatchUnit, void (SystemdClient::*)(SystemdClient::Bus, const QString &));
    SLB_FREEZE_MEMBER(SystemdClient, reload, void (SystemdClient::*)(SystemdClient::Done));
    SLB_FREEZE_MEMBER(SystemdClient, enableUnitFiles, void (SystemdClient::*)(const QStringList &, SystemdClient::Done));
    SLB_FREEZE_MEMBER(SystemdClient, disableUnitFiles, void (SystemdClient::*)(const QStringList &, SystemdClient::Done));
    SLB_FREEZE_MEMBER(SystemdClient, getUnitFileState, void (SystemdClient::*)(const QString &, std::function<void (QString)>));
    SLB_FREEZE_MEMBER(SystemdClient, unitChanged, void (SystemdClient::*)(SLB::SystemdClient::Bus, const SLB::SystemdClient::UnitState &));
    SLB_FREEZE_MEMBER(SystemdClient, unitRemoved, void (SystemdClient::*)(SLB::SystemdClient::Bus, const QString &));
    SLB_FREEZE_MEMBER(SystemdClient, availableChanged, void (SystemdClient::*)());
}
}

namespace SLB::UnitProperties
{
[[maybe_unused]] void freeze_core_systemdclient_SLB_UnitProperties()
{
    SLB_FREEZE_FIELD(Property, name, QString);
    SLB_FREEZE_FIELD(Property, signature, QString);
    SLB_FREEZE_FIELD(Property, value, QVariant);
    SLB_FREEZE_FREE(fromSpec, QList<Property> (*)(const UnitSpec &));
}
}

namespace SLB::Terminals
{
[[maybe_unused]] void freeze_core_terminals_SLB_Terminals()
{
    SLB_FREEZE_FIELD(Template, id, QString);
    SLB_FREEZE_FIELD(Template, name, QString);
    SLB_FREEZE_FIELD(Template, binary, QString);
    SLB_FREEZE_FIELD(Template, argv, QStringList);
    SLB_FREEZE_FIELD(Template, tested, bool);
    SLB_FREEZE_FREE(builtins, const QList<Template> & (*)());
    SLB_FREEZE_FREE(argv, QStringList (*)(const QString &, const QString &, const ToolSnapshot &, const QString &, const QString &, const QStringList &, QString *));
    SLB_FREEZE_FREE(idForBinary, QString (*)(const QString &));
    SLB_FREEZE_FREE(sanitizeTitle, QString (*)(const QString &));
    SLB_FREEZE_FREE(holdMessageFiles, QList<FileToWrite> (*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_toolprobe()
{
    static_assert(std::is_constructible_v<ToolProbe, QObject *>);
    SLB_FREEZE_FREE(ToolProbe::shared, ToolProbe * (*)());
    SLB_FREEZE_FREE(ToolProbe::setSharedForTesting, void (*)(ToolProbe *));
    SLB_FREEZE_MEMBER(ToolProbe, setSnapshotForTesting, void (ToolProbe::*)(const ToolSnapshot &));
    SLB_FREEZE_MEMBER(ToolProbe, snapshot, ToolSnapshot (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, available, bool (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, errorText, QString (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, terminals, QVariantList (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, defaultTerminal, QString (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, elevators, QVariantList (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, wineRunners, QVariantList (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, javaRuntimes, QVariantList (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, toolsMap, QVariantMap (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, refresh, void (ToolProbe::*)());
    SLB_FREEZE_MEMBER(ToolProbe, installHint, QString (ToolProbe::*)(const QString &) const);
    SLB_FREEZE_MEMBER(ToolProbe, sudoNoPasswdInfo, QVariantMap (ToolProbe::*)() const);
    SLB_FREEZE_MEMBER(ToolProbe, probeSudoNoPasswd, void (ToolProbe::*)());
    SLB_FREEZE_MEMBER(ToolProbe, refreshFlatpakApps, void (ToolProbe::*)());
    SLB_FREEZE_MEMBER(ToolProbe, changed, void (ToolProbe::*)());
    SLB_FREEZE_MEMBER(ToolProbe, availableChanged, void (ToolProbe::*)());
    SLB_FREEZE_MEMBER(ToolProbe, errorTextChanged, void (ToolProbe::*)());
    SLB_FREEZE_MEMBER(ToolProbe, flatpakAppsChanged, void (ToolProbe::*)());
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_truststore()
{
    static_assert(std::is_constructible_v<TrustStore, const QString &, QObject *>);
    static_assert(std::is_default_constructible_v<TrustStore>); // file set later (setFile)
    SLB_FREEZE_MEMBER(TrustStore, rootPin, std::optional<RootItemSpec::Pin> (TrustStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(TrustStore, approveRoot, void (TrustStore::*)(const QString &, const QString &, const QString &, const QJsonObject &));
    SLB_FREEZE_MEMBER(TrustStore, approveRootPinned, void (TrustStore::*)(const QString &, const QString &, const QString &, const QJsonObject &, const RootItemSpec::Pin &));
    SLB_FREEZE_MEMBER(TrustStore, rootCommandDigest, QString (TrustStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(TrustStore, rootEntries, QJsonObject (TrustStore::*)() const);
    SLB_FREEZE_MEMBER(TrustStore, revokeRoot, void (TrustStore::*)(const QString &));
    SLB_FREEZE_MEMBER(TrustStore, revokeRoots, void (TrustStore::*)(const QStringList &));
    SLB_FREEZE_MEMBER(TrustStore, trustSidecar, void (TrustStore::*)(const QString &, const QString &, uint));
    SLB_FREEZE_MEMBER(TrustStore, sidecarTrusted, bool (TrustStore::*)(const QString &, const QString &, uint) const);
    SLB_FREEZE_MEMBER(TrustStore, revokeSidecar, void (TrustStore::*)(const QString &));
    SLB_FREEZE_MEMBER(TrustStore, clearAcknowledged, void (TrustStore::*)(const QString &));
    SLB_FREEZE_MEMBER(TrustStore, appImageSigner, QString (TrustStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(TrustStore, appImageSignerFirstSeenMs, qint64 (TrustStore::*)(const QString &) const);
    SLB_FREEZE_MEMBER(TrustStore, setFile, void (TrustStore::*)(const QString &));
    SLB_FREEZE_MEMBER(TrustStore, file, QString (TrustStore::*)() const);
    SLB_FREEZE_MEMBER(TrustStore, signerEntries, QJsonObject (TrustStore::*)() const);
    SLB_FREEZE_MEMBER(TrustStore, acknowledgedEntries, QJsonObject (TrustStore::*)() const);
    SLB_FREEZE_MEMBER(TrustStore, sidecarEntries, QJsonObject (TrustStore::*)() const);
    SLB_FREEZE_MEMBER(TrustStore, setAppImageSigner, void (TrustStore::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(TrustStore, warningAcknowledged, bool (TrustStore::*)(const QString &, const QString &) const);
    SLB_FREEZE_MEMBER(TrustStore, acknowledgeWarning, void (TrustStore::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(TrustStore, rootApproved, void (TrustStore::*)(const QString &, bool, const QString &));
    SLB_FREEZE_MEMBER(TrustStore, changed, void (TrustStore::*)(const QString &));
}
}

namespace SLB::UnitNames
{
[[maybe_unused]] void freeze_core_unitnames_SLB_UnitNames()
{
    SLB_FREEZE_FREE(itemId, QString (*)(const QString &));
    SLB_FREEZE_FREE(newRunId, QString (*)());
    SLB_FREEZE_FREE(newToken, QString (*)());
    SLB_FREEZE_FREE(runUnit, QString (*)(const QString &, const QString &, const QString &));
    SLB_FREEZE_FREE(terminalOuterUnit, QString (*)(const QString &, const QString &, const QString &));
    SLB_FREEZE_FREE(chainStepUnit, QString (*)(const QString &, const QString &, const QString &, int));
    SLB_FREEZE_FREE(loginUnit, QString (*)(const QString &, const QString &));
    SLB_FREEZE_FREE(rootSessionUnit, QString (*)(const QString &, const QString &));
    SLB_FREEZE_FREE(rootSuffix, QString (*)(const QString &, const QString &, const QString &));
    SLB_FREEZE_FREE(rootScope, QString (*)(const QString &, const QString &));
    SLB_FREEZE_FREE(userPattern, QString (*)(const QString &));
    SLB_FREEZE_FREE(rootPattern, QString (*)(const QString &, const QString &));
    SLB_FREEZE_FREE(anyUserPattern, QString (*)());
    SLB_FREEZE_FIELD(Parsed, type, enum Parsed::Type);
    SLB_FREEZE_FIELD(Parsed, token, QString);
    SLB_FREEZE_FIELD(Parsed, itemId, QString);
    SLB_FREEZE_FIELD(Parsed, instance, QString);
    SLB_FREEZE_FIELD(Parsed, runId, QString);
    SLB_FREEZE_FIELD(Parsed, step, int);
    SLB_FREEZE_FREE(parse, std::optional<Parsed> (*)(const QString &));
}
}

namespace SLB
{
[[maybe_unused]] void freeze_core_xhostguard()
{
    static_assert(std::is_constructible_v<XhostGuard, QObject *>);
    SLB_FREEZE_FREE(XhostGuard::shared, XhostGuard * (*)());
    SLB_FREEZE_FREE(XhostGuard::setSharedForTesting, void (*)(XhostGuard *));
    SLB_FREEZE_MEMBER(XhostGuard, setSystemdClient, void (XhostGuard::*)(SystemdClient *));
    SLB_FREEZE_MEMBER(XhostGuard, acquire, void (XhostGuard::*)(const QString &, std::function<void (bool, const QString &)>));
    SLB_FREEZE_MEMBER(XhostGuard, release, void (XhostGuard::*)(const QString &));
    SLB_FREEZE_MEMBER(XhostGuard, sweep, void (XhostGuard::*)());
    SLB_FREEZE_MEMBER(XhostGuard, holders, int (XhostGuard::*)() const);
    SLB_FREEZE_MEMBER(XhostGuard, granted, bool (XhostGuard::*)() const);
    SLB_FREEZE_MEMBER(XhostGuard, grantChanged, void (XhostGuard::*)(bool));
    SLB_FREEZE_MEMBER(XhostGuard, revokeFailed, void (XhostGuard::*)(const QString &));
}
}

class TestApiCpp : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void freezeAll()
    {
        SLB::freeze_common_itemtypes();
        SLB::freeze_common_jsonutil();
        SLB::freeze_common_launchplan();
        SLB::freeze_common_paths();
        SLB::freeze_common_settingstypes();
        SLB::freeze_common_slbglobal();
        SLB::TestGuard::Detail::freeze_common_testguard_SLB_TestGuard_Detail();
        SLB::TestGuard::freeze_common_testguard_SLB_TestGuard();
        SLB::freeze_common_toolinfo();
        slbsafety::freeze_safety_envfilter();
        slbsafety::freeze_safety_pathcheck();
        slbproto::freeze_safety_protocol();
        slbsafety::freeze_safety_unituser();
        SLB::Formats::freeze_formats_appimage_SLB_Formats();
        SLB::Formats::freeze_formats_elf_SLB_Formats();
        SLB::Formats::freeze_formats_pe_SLB_Formats();
        SLB::Formats::freeze_formats_shebang_SLB_Formats();
        SLB::Formats::freeze_formats_squashfs_SLB_Formats();
        SLB::Formats::freeze_formats_zipmanifest_SLB_Formats();
        slbhelper::freeze_helper_adopt();
        slbhelper::freeze_helper_runner();
        slbhelper::freeze_helper_session();
        SLB::freeze_core_batchrunner();
        SLB::ChainScript::freeze_core_chainscript_SLB_ChainScript();
        SLB::CommandBuilder::freeze_core_commandbuilder_SLB_CommandBuilder();
        SLB::ConfigMigration::freeze_core_configmigration_SLB_ConfigMigration();
        SLB::freeze_core_dbussystemdclient();
        SLB::DesktopEntry::freeze_core_desktopentry_SLB_DesktopEntry();
        SLB::EnvBuilder::freeze_core_envbuilder_SLB_EnvBuilder();
        SLB::freeze_core_fileclassifier();
        SLB::freeze_core_fileops();
        SLB::freeze_core_folderscanner();
        SLB::freeze_core_history();
        SLB::freeze_core_iconprovider();
        SLB::freeze_core_instanceregistry();
        SLB::freeze_core_itemfiltermodel();
        SLB::freeze_core_itemmodel();
        SLB::Match::freeze_core_itemmodel_SLB_Match();
        SLB::freeze_core_itemstore();
        SLB::freeze_core_krunnerservice();
        SLB::freeze_core_launchboxinstance();
        SLB::freeze_core_launcher();
        SLB::freeze_core_loginmanager();
        SLB::LoginUnit::freeze_core_loginunit_SLB_LoginUnit();
        SLB::freeze_core_logstore();
        SLB::freeze_core_logtail();
        SLB::freeze_core_moduleinfo();
        SLB::freeze_core_notifier();
        SLB::ProgramResolver::freeze_core_programresolver_SLB_ProgramResolver();
        SLB::freeze_core_rootsession();
        SLB::freeze_core_runoptions();
        SLB::freeze_core_runtracker();
        SLB::Outcome::freeze_core_runtracker_SLB_Outcome();
        SLB::freeze_core_safetychecker();
        SLB::Settings::freeze_core_settingsresolver_SLB_Settings();
        SLB::Sidecar::freeze_core_sidecar_SLB_Sidecar();
        SLB::freeze_core_signaturechecker();
        SLB::freeze_core_systemdclient();
        SLB::UnitProperties::freeze_core_systemdclient_SLB_UnitProperties();
        SLB::Terminals::freeze_core_terminals_SLB_Terminals();
        SLB::freeze_core_toolprobe();
        SLB::freeze_core_truststore();
        SLB::UnitNames::freeze_core_unitnames_SLB_UnitNames();
        SLB::freeze_core_xhostguard();
        QVERIFY(true);
    }
};

QTEST_GUILESS_MAIN(TestApiCpp)
#include "tst_api_cpp.moc"
