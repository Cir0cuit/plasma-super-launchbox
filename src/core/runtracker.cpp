// SPDX-License-Identifier: GPL-2.0-or-later
//
// See runtracker.h. Implementation notes:
//
//  * Rows live in RunModel::Private as shared Run objects; RunTracker::Private indexes them by run
//    id and by watched unit ("U:<name>" session bus, "S:<name>" system bus). Every unit event goes
//    through onUnit(), which knows the role of the unit in its run (main, terminal inner/outer,
//    chain step, root scope). A run ends in finalise(), exactly once per run (Run::finalised); a
//    terminal run may be finalised while its window still holds.
//  * Nothing here blocks: D-Bus goes through SystemdClient (async), run directories and small
//    state files are written synchronously (tmpfs, a few hundred bytes), the re-attach scan of
//    run.json files runs in SLB::workerPool().
//  * Unit names and patterns come from UnitNames, never from string formats in this file.
//
// Implementation choices:
//  * The `done` callback of start()/startElevated() is always called asynchronously (queued).
//  * A unit is "final" when it is failed, active/exited, or inactive after it has run (an
//    inactive unit with no timestamps and no exit status is a unit that has not started yet).
//  * Terminal runs: when the outer unit ends with status 0 before anything of the program was seen
//    (no inner unit, no started/status/closed file) the run waits until 20 s after the outer unit
//    became active, because hand-off terminals end their outer unit at once; then it is
//    `closed`. The helper's tty exit code for ElevatedTerminal runs is taken from RUNDIR/status
//    when present (konsole always exits 0), else from the outer unit's ExecMainStatus.
//  * Chain step history records use runId "<chain runId>-s<k>" and parentRunId = chain runId.
//  * final.json "notified" is also true for runs covered by the one finishedWhileAway notification.
//  * Before a single-instance retry after UnitExists, the leftover unit is acknowledged and the
//    retry waits (up to 2 s) until the unit is gone; its events are ignored meanwhile.
//  * Root runs whose helper channel is gone (`lost`) without a STARTED scope finish as `unknown`.
//  * Test builds read $SLB_TEST_CGROUP_ROOT instead of /sys/fs/cgroup for processCount.
//  * Re-attach also ignores the inner and step units of login units (instances "login",
//    "login-s<k>"); a chain run is a terminal chain when its run directory has a `hold` file.
//  * start() creates the log directories of a chain's step items (systemd does not create the
//    parents of `append:` files); the step log files themselves are created by systemd.
//  * Orphan rows are named by the unit Description without the "Super Launchbox: " prefix, or by
//    the unit name when the Description is empty.
//  * Re-attach never calls a run ended because the manager did not answer: without the session listing
//    it starts over a little later, and a root run whose scope could not be looked up stays "running"
//    until the poll knows better.
//  * A stop on the system bus may wait for the password: its escalation timer starts with the reply.
//  * `handedOff` applies to UserUnit runs (kind "unit") only, not to chains or orphans.

#include "runtracker.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QTimer>
#include <QtConcurrent>

#include <KFormat>
#include <KLocalizedString>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <memory>

#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "history.h"
#include "jsonutil.h"
#include "logstore.h"
#include "notifier.h"
#include "slbglobal.h"
#include "terminals.h"
#include "unitnames.h"
#include "unituser.h"
#include "xhostguard.h"

namespace SLB
{
namespace
{
using Bus = SystemdClient::Bus;
using UnitState = SystemdClient::UnitState;

const QString kStarting = QStringLiteral("starting");
const QString kAuthorizing = QStringLiteral("authorizing");
const QString kRunning = QStringLiteral("running");
const QString kStopping = QStringLiteral("stopping");
const QString kHolding = QStringLiteral("holding");
const QString kFinished = QStringLiteral("finished");

const QString kKindUnit = QStringLiteral("unit");
const QString kKindTerminal = QStringLiteral("terminal");
const QString kKindElevated = QStringLiteral("elevated");
const QString kKindElevatedTerminal = QStringLiteral("elevatedTerminal");
const QString kKindChain = QStringLiteral("chain");

const QString kNoSuchUnit = QStringLiteral("org.freedesktop.systemd1.NoSuchUnit");
const QString kUnitExists = QStringLiteral("org.freedesktop.systemd1.UnitExists");

/// The manager's answer when a call needs an authorisation that was not given: it may not ask
/// for one (a call sent without interactive authorisation), or the answer was no.
bool refusedForAuthorisation(const QString &errorName)
{
    return errorName == QLatin1String("org.freedesktop.DBus.Error.InteractiveAuthorizationRequired")
        || errorName == QLatin1String("org.freedesktop.DBus.Error.AccessDenied");
}

constexpr int kMaxActiveRuns = 64; // more are refused with R15
constexpr int kMaxReattachDirs = 500;
constexpr int kPollMs = 5000;
constexpr int kTerminalStartMs = 20000;
constexpr int kStatusWaitMs = 150; // the inner unit ended before RUNDIR/status was written
constexpr int kStatusWaitTries = 40; // 6 s; the window ending settles it sooner
constexpr int kReattachTimeoutMs = 10000;
constexpr int kCoalesceMs = 100; // itemsRunStateChanged
constexpr qint64 kStaleDirMs = 24LL * 3600 * 1000;

/// An orphan row is named by its unit's Description without our prefix.
QString orphanName(const SystemdClient::UnitState &st)
{
    static const QString prefix = QStringLiteral("Super Launchbox: ");
    QString name = st.description;
    if (name.startsWith(prefix)) {
        name = name.mid(prefix.size());
    }
    if (name.endsWith(QLatin1String(" (terminal)"))) {
        name.chop(11); // the outer unit of a terminal run
    }
    name = name.trimmed();
    return name.isEmpty() ? st.name : name;
}

qint64 nowMs()
{
    return QDateTime::currentMSecsSinceEpoch();
}

QString wkey(Bus bus, const QString &name)
{
    return (bus == Bus::System ? QStringLiteral("S:") : QStringLiteral("U:")) + name;
}

bool isActiveState(const QString &state)
{
    return state != kFinished;
}

/// A unit whose main program ended: failed, active/exited, or inactive after it ran.
bool isFinal(const UnitState &st)
{
    if (st.activeState == QLatin1String("failed")) {
        return true;
    }
    if (st.activeState == QLatin1String("active") && st.subState == QLatin1String("exited")) {
        return true;
    }
    if (st.activeState == QLatin1String("inactive")) {
        return st.inactiveEnterUSec != 0 || st.execMainCode != 0 || st.activeEnterUSec != 0;
    }
    return false;
}

bool isRunningState(const UnitState &st)
{
    return st.activeState == QLatin1String("active") || st.activeState == QLatin1String("reloading")
        || st.activeState == QLatin1String("activating") || st.activeState == QLatin1String("deactivating");
}

int stateRank(const QString &state)
{
    // stopping > running > holding > authorizing > starting (RunSummary::state)
    if (state == kStopping) {
        return 5;
    }
    if (state == kRunning) {
        return 4;
    }
    if (state == kHolding) {
        return 3;
    }
    if (state == kAuthorizing) {
        return 2;
    }
    if (state == kStarting) {
        return 1;
    }
    return 0;
}

QString signalName(int sig)
{
    switch (sig) {
    case SIGHUP:
        return QStringLiteral("SIGHUP");
    case SIGINT:
        return QStringLiteral("SIGINT");
    case SIGQUIT:
        return QStringLiteral("SIGQUIT");
    case SIGILL:
        return QStringLiteral("SIGILL");
    case SIGTRAP:
        return QStringLiteral("SIGTRAP");
    case SIGABRT:
        return QStringLiteral("SIGABRT");
    case SIGBUS:
        return QStringLiteral("SIGBUS");
    case SIGFPE:
        return QStringLiteral("SIGFPE");
    case SIGKILL:
        return QStringLiteral("SIGKILL");
    case SIGUSR1:
        return QStringLiteral("SIGUSR1");
    case SIGSEGV:
        return QStringLiteral("SIGSEGV");
    case SIGUSR2:
        return QStringLiteral("SIGUSR2");
    case SIGPIPE:
        return QStringLiteral("SIGPIPE");
    case SIGALRM:
        return QStringLiteral("SIGALRM");
    case SIGTERM:
        return QStringLiteral("SIGTERM");
    case SIGXCPU:
        return QStringLiteral("SIGXCPU");
    case SIGXFSZ:
        return QStringLiteral("SIGXFSZ");
    case SIGSYS:
        return QStringLiteral("SIGSYS");
    default:
        return QString();
    }
}

/// Texts of the run-side codes RunTracker shows itself (the Launcher has the full table).
QString codeText(const QString &code, const QStringList &args)
{
    const QString a1 = args.value(0);
    const QString a2 = args.value(1);
    if (code == QLatin1String("R01")) {
        return i18n("Programs cannot be started: the service manager of your login session (systemd) does not respond.");
    }
    if (code == QLatin1String("R02")) {
        return i18n("Could not start the program: %1", a2.isEmpty() ? a1 : a2);
    }
    if (code == QLatin1String("R07")) {
        // %2 is the elevator's exit code; any other detail (its stderr, RootSession's "exit code N")
        // is shown as it is, so "exit code" never appears twice
        bool numeric = false;
        a2.toInt(&numeric);
        // %1 is RootSession::methodLabel (never the method id)
        if (a2.isEmpty()) {
            return i18n("Could not get administrator rights with %1.", a1);
        }
        if (!numeric) {
            return i18n("Could not get administrator rights with %1 (%2).", a1, a2);
        }
        return i18n("Could not get administrator rights with %1 (error code %2).", a1, a2);
    }
    if (code == QLatin1String("R08")) {
        if (a1.isEmpty() && a2.isEmpty()) {
            return i18n("The part of Super Launchbox that runs programs as administrator reported an error.");
        }
        if (a2.isEmpty()) {
            return i18n("The part of Super Launchbox that runs programs as administrator reported an error: %1", a1);
        }
        return i18n("The part of Super Launchbox that runs programs as administrator reported an error: %1 %2", a1, a2);
    }
    if (code == QLatin1String("R11")) {
        return i18n("The terminal %1 could not be started (error code %2).", a1, a2);
    }
    if (code == QLatin1String("R12")) {
        return i18n("Could not stop the program: %1", a1);
    }
    if (code == QLatin1String("R18")) {
        return i18n("Lost contact with the program running as administrator: it keeps running, but its output is no longer recorded.");
    }
    return code;
}

QString outcomeTextImpl(const QString &outcome, int exitCode, int signal, const QString &detail)
{
    const QString sigName = signalName(signal);
    const QString sigText = sigName.isEmpty() ? QString::number(signal) : QStringLiteral("%1 (%2)").arg(sigName).arg(signal);
    if (outcome == QLatin1String("success")) {
        return i18n("Finished successfully");
    }
    if (outcome == QLatin1String("opened")) {
        return i18n("Opened");
    }
    if (outcome == QLatin1String("handedOff")) {
        return i18n("Handed over to another program");
    }
    if (outcome == QLatin1String("failed")) {
        return i18n("Failed (error code %1)", exitCode);
    }
    if (outcome == QLatin1String("signal")) {
        if (signal == 0) {
            return i18n("Ended by the system or another program");
        }
        return i18n("Ended by the system or another program (signal %1)", sigText);
    }
    if (outcome == QLatin1String("coredump")) {
        if (detail == QLatin1String("stop-timeout-abort")) {
            return i18n("Forced to end while stopping; a crash report was saved");
        }
        return i18n("Crashed (signal %1); a crash report was saved", sigText);
    }
    if (outcome == QLatin1String("oom")) {
        return i18n("Killed because the system ran out of memory");
    }
    if (outcome == QLatin1String("startFailed")) {
        return i18n("Could not be started");
    }
    if (outcome == QLatin1String("refused")) {
        if (!detail.isEmpty()) {
            return i18n("Refused by the security check (%1)", detail);
        }
        return i18n("Refused by the security check");
    }
    if (outcome == QLatin1String("denied")) {
        return i18n("Administrator rights were not given");
    }
    if (outcome == QLatin1String("stopped")) {
        return i18n("Stopped");
    }
    if (outcome == QLatin1String("killed")) {
        return i18n("Forced to stop");
    }
    if (outcome == QLatin1String("cancelled")) {
        return i18n("Cancelled");
    }
    if (outcome == QLatin1String("closed")) {
        return i18n("Window closed");
    }
    return i18n("Ended, status unknown");
}

// ---------------------------------------------------------------------------------------------
// run.json / final.json
// ---------------------------------------------------------------------------------------------

QJsonObject recordToJson(const RunRecord &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("v"), 1);
    o.insert(QStringLiteral("runId"), r.runId);
    o.insert(QStringLiteral("token"), r.token);
    o.insert(QStringLiteral("itemKey"), r.itemKey);
    o.insert(QStringLiteral("itemId"), r.itemId);
    o.insert(QStringLiteral("itemName"), r.itemName);
    o.insert(QStringLiteral("kind"), r.kind);
    o.insert(QStringLiteral("mode"), r.mode);
    o.insert(QStringLiteral("method"), r.method);
    o.insert(QStringLiteral("root"), r.root);
    o.insert(QStringLiteral("primaryUnit"), r.primaryUnit);
    o.insert(QStringLiteral("trackedUnit"), r.trackedUnit);
    o.insert(QStringLiteral("rootScope"), r.rootScope);
    o.insert(QStringLiteral("chainUnitPattern"), r.chainUnitPattern);
    o.insert(QStringLiteral("logPath"), r.logPath);
    o.insert(QStringLiteral("journalIdentifier"), r.journalIdentifier);
    o.insert(QStringLiteral("startMs"), r.startMs);
    o.insert(QStringLiteral("batchId"), r.batchId);
    o.insert(QStringLiteral("chainId"), r.chainId);
    o.insert(QStringLiteral("stopRequested"), r.stopRequested);
    o.insert(QStringLiteral("stopRequestedMs"), r.stopRequestedMs);
    o.insert(QStringLiteral("displayArgv"), QJsonArray::fromStringList(r.displayArgv));
    o.insert(QStringLiteral("xhost"), r.xhost);
    o.insert(QStringLiteral("itemKind"), r.itemKind);
    o.insert(QStringLiteral("iconName"), r.iconName);
    o.insert(QStringLiteral("unitUser"), r.unitUser);
    o.insert(QStringLiteral("source"), r.source);
    o.insert(QStringLiteral("extraArgs"), QJsonArray::fromStringList(r.extraArgs));
    o.insert(QStringLiteral("desktopAction"), r.desktopAction);
    o.insert(QStringLiteral("stepKeys"), QJsonArray::fromStringList(r.stepKeys));
    o.insert(QStringLiteral("stepLogPaths"), QJsonArray::fromStringList(r.stepLogPaths));
    o.insert(QStringLiteral("parentRunId"), r.parentRunId);
    o.insert(QStringLiteral("runDir"), r.runDir);
    o.insert(QStringLiteral("singleInstance"), r.singleInstance);
    o.insert(QStringLiteral("stopTimeoutSec"), r.stopTimeoutSec);
    o.insert(QStringLiteral("notify"), r.notify);
    o.insert(QStringLiteral("notifyMinDurationSec"), r.notifyMinDurationSec);
    o.insert(QStringLiteral("killSent"), r.killSent);
    return o;
}

QStringList stringList(const QJsonValue &v)
{
    QStringList out;
    const QJsonArray a = v.toArray();
    for (const QJsonValue &e : a) {
        out.append(e.toString());
    }
    return out;
}

std::optional<RunRecord> recordFromJson(const QJsonObject &o)
{
    if (o.value(QStringLiteral("v")).toInt(0) != 1) {
        return std::nullopt;
    }
    RunRecord r;
    r.runId = o.value(QStringLiteral("runId")).toString();
    if (r.runId.isEmpty()) {
        return std::nullopt;
    }
    r.token = o.value(QStringLiteral("token")).toString();
    r.itemKey = o.value(QStringLiteral("itemKey")).toString();
    r.itemId = o.value(QStringLiteral("itemId")).toString();
    r.itemName = o.value(QStringLiteral("itemName")).toString();
    r.kind = o.value(QStringLiteral("kind")).toString();
    r.mode = o.value(QStringLiteral("mode")).toString();
    r.method = o.value(QStringLiteral("method")).toString();
    r.root = o.value(QStringLiteral("root")).toBool();
    r.primaryUnit = o.value(QStringLiteral("primaryUnit")).toString();
    r.trackedUnit = o.value(QStringLiteral("trackedUnit")).toString();
    r.rootScope = o.value(QStringLiteral("rootScope")).toString();
    r.chainUnitPattern = o.value(QStringLiteral("chainUnitPattern")).toString();
    r.logPath = o.value(QStringLiteral("logPath")).toString();
    r.journalIdentifier = o.value(QStringLiteral("journalIdentifier")).toString();
    r.startMs = qint64(o.value(QStringLiteral("startMs")).toDouble());
    r.batchId = o.value(QStringLiteral("batchId")).toString();
    r.chainId = o.value(QStringLiteral("chainId")).toString();
    r.stopRequested = o.value(QStringLiteral("stopRequested")).toBool();
    r.stopRequestedMs = qint64(o.value(QStringLiteral("stopRequestedMs")).toDouble());
    r.displayArgv = stringList(o.value(QStringLiteral("displayArgv")));
    r.xhost = o.value(QStringLiteral("xhost")).toBool();
    r.itemKind = o.value(QStringLiteral("itemKind")).toString();
    r.iconName = o.value(QStringLiteral("iconName")).toString();
    r.unitUser = o.value(QStringLiteral("unitUser")).toString();
    r.source = o.value(QStringLiteral("source")).toString();
    r.extraArgs = stringList(o.value(QStringLiteral("extraArgs")));
    r.desktopAction = o.value(QStringLiteral("desktopAction")).toString();
    r.stepKeys = stringList(o.value(QStringLiteral("stepKeys")));
    r.stepLogPaths = stringList(o.value(QStringLiteral("stepLogPaths"))); // absent in older run.json
    r.parentRunId = o.value(QStringLiteral("parentRunId")).toString();
    r.runDir = o.value(QStringLiteral("runDir")).toString();
    r.singleInstance = o.value(QStringLiteral("singleInstance")).toString();
    r.stopTimeoutSec = o.value(QStringLiteral("stopTimeoutSec")).toInt(10);
    r.notify = o.value(QStringLiteral("notify")).toString();
    r.notifyMinDurationSec = o.value(QStringLiteral("notifyMinDurationSec")).toInt(0);
    r.killSent = o.value(QStringLiteral("killSent")).toBool();
    return r;
}

// ---------------------------------------------------------------------------------------------
// Files in the run directory
// ---------------------------------------------------------------------------------------------

QString errnoText(int err)
{
    return QString::fromLocal8Bit(std::strerror(err));
}

/// mkdir 0700; an existing entry must be a real directory owned by us (never a symlink).
bool ensurePrivateDir(const QString &path, bool mustBeNew, QString *error)
{
    const QByteArray p = QFile::encodeName(path);
    if (::mkdir(p.constData(), 0700) == 0) {
        ::chmod(p.constData(), 0700); // umask
        return true;
    }
    const int err = errno;
    if (err != EEXIST || mustBeNew) {
        *error = errnoText(err);
        return false;
    }
    struct stat st;
    if (::lstat(p.constData(), &st) != 0) {
        *error = errnoText(errno);
        return false;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != ::getuid()) {
        *error = QStringLiteral("not a private directory");
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        ::chmod(p.constData(), 0700);
    }
    return true;
}

/// Creates every directory from `base` down to `dir` (0700); `dir` itself must not exist yet.
bool makeRunDir(const QString &base, const QString &dir, QString *error)
{
    const QString cleanBase = QDir::cleanPath(base);
    const QString cleanDir = QDir::cleanPath(dir);
    if (cleanBase.isEmpty() || !cleanDir.startsWith(cleanBase + QLatin1Char('/'))) {
        *error = QStringLiteral("run directory outside the runtime directory");
        return false;
    }
    if (!ensurePrivateDir(cleanBase, false, error)) {
        return false;
    }
    const QStringList parts = cleanDir.mid(cleanBase.size() + 1).split(QLatin1Char('/'), Qt::SkipEmptyParts);
    QString cur = cleanBase;
    for (int i = 0; i < parts.size(); ++i) {
        if (parts.at(i) == QLatin1String("..") || parts.at(i) == QLatin1String(".")) {
            *error = QStringLiteral("invalid run directory");
            return false;
        }
        cur += QLatin1Char('/') + parts.at(i);
        if (!ensurePrivateDir(cur, i == parts.size() - 1, error)) {
            return false;
        }
    }
    return true;
}

bool writeNewFile(const QString &dir, const QString &name, const QByteArray &content, int mode, QString *error)
{
    if (name.isEmpty() || name.contains(QLatin1Char('/')) || name == QLatin1String("..") || name == QLatin1String(".")) {
        *error = QStringLiteral("invalid file name %1").arg(name);
        return false;
    }
    const QByteArray p = QFile::encodeName(dir + QLatin1Char('/') + name);
    const int fd = ::open(p.constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 0777);
    if (fd < 0) {
        *error = errnoText(errno);
        return false;
    }
    ::fchmod(fd, mode_t(mode & 0777));
    qint64 done = 0;
    while (done < content.size()) {
        const ssize_t n = ::write(fd, content.constData() + done, size_t(content.size() - done));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            *error = errnoText(errno);
            ::close(fd);
            return false;
        }
        done += n;
    }
    ::close(fd);
    return true;
}

/// "<k> <rc>" / "<k> stopped" lines of a chain's steps file.
struct StepLine {
    int k = 0;
    bool stopped = false;
    int rc = 0;
    qint64 startMs = -1, endMs = -1;
};

QList<StepLine> readSteps(const QString &runDir)
{
    QList<StepLine> out;
    QFile f(runDir + QStringLiteral("/steps"));
    if (!f.open(QIODevice::ReadOnly)) {
        return out;
    }
    const QList<QByteArray> lines = f.read(256 * 1024).split('\n');
    for (const QByteArray &line : lines) {
        const QList<QByteArray> w = line.simplified().split(' ');
        if (w.size() < 2) {
            continue;
        }
        bool ok = false;
        StepLine s;
        s.k = w.at(0).toInt(&ok);
        if (!ok || s.k <= 0) {
            continue;
        }
        if (w.at(1) == "stopped") {
            s.stopped = true;
        } else {
            s.rc = w.at(1).toInt(&ok);
            if (!ok) {
                continue;
            }
        }
        if (w.size() >= 4) {
            bool ok1 = false, ok2 = false;
            const qint64 a = w.at(2).toLongLong(&ok1);
            const qint64 b = w.at(3).toLongLong(&ok2);
            if (ok1 && ok2) {
                s.startMs = a * 1000;
                s.endMs = b * 1000;
            }
        }
        out.append(s);
    }
    return out;
}

std::optional<int> readStatus(const QString &runDir)
{
    QFile f(runDir + QStringLiteral("/status"));
    if (!f.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    bool ok = false;
    const int rc = f.read(64).trimmed().toInt(&ok);
    if (!ok) {
        return std::nullopt;
    }
    return rc;
}

bool runFileExists(const QString &runDir, const char *name)
{
    if (runDir.isEmpty()) {
        return false;
    }
    return QFileInfo::exists(runDir + QLatin1Char('/') + QLatin1String(name));
}

QString cgroupRoot()
{
#if defined(SLB_TESTING)
    const QString root = qEnvironmentVariable("SLB_TEST_CGROUP_ROOT");
    if (!root.isEmpty()) {
        return root;
    }
#endif
    return QStringLiteral("/sys/fs/cgroup");
}

int countCgroupProcs(const QString &controlGroup)
{
    if (controlGroup.isEmpty() || controlGroup.contains(QLatin1String(".."))) {
        return -1;
    }
    QFile f(cgroupRoot() + controlGroup + QStringLiteral("/cgroup.procs"));
    if (!f.open(QIODevice::ReadOnly)) {
        return -1;
    }
    const QByteArray data = f.read(1024 * 1024);
    int n = 0;
    for (const QByteArray &line : data.split('\n')) {
        if (!line.trimmed().isEmpty()) {
            ++n;
        }
    }
    return n;
}

QString ownUnitUser()
{
    const uid_t uid = ::getuid();
    const struct passwd *pw = ::getpwuid(uid);
    if (!pw || !pw->pw_name) {
        return QString();
    }
    return QString::fromStdString(slbsafety::unitUser(std::string(pw->pw_name), unsigned(uid)));
}

/// What the re-attach worker found in one run directory.
struct FoundRun {
    QString dir;
    RunRecord rec;
    bool hasFinal = false;
    QJsonObject final;
};
} // namespace

// =============================================================================================
// Outcome
// =============================================================================================

namespace Outcome
{
const QStringList &all()
{
    static const QStringList ids{QStringLiteral("success"),
                                 QStringLiteral("opened"),
                                 QStringLiteral("handedOff"),
                                 QStringLiteral("failed"),
                                 QStringLiteral("signal"),
                                 QStringLiteral("coredump"),
                                 QStringLiteral("oom"),
                                 QStringLiteral("startFailed"),
                                 QStringLiteral("refused"),
                                 QStringLiteral("denied"),
                                 QStringLiteral("stopped"),
                                 QStringLiteral("killed"),
                                 QStringLiteral("cancelled"),
                                 QStringLiteral("closed"),
                                 QStringLiteral("unknown")};
    return ids;
}

QString classOf(const QString &outcome)
{
    if (outcome == QLatin1String("success") || outcome == QLatin1String("opened") || outcome == QLatin1String("handedOff")) {
        return QStringLiteral("success");
    }
    if (outcome == QLatin1String("failed") || outcome == QLatin1String("signal") || outcome == QLatin1String("coredump")
        || outcome == QLatin1String("oom") || outcome == QLatin1String("startFailed") || outcome == QLatin1String("refused")
        || outcome == QLatin1String("denied")) {
        return QStringLiteral("failure");
    }
    return QStringLiteral("neutral");
}

bool isFailure(const QString &outcome)
{
    return classOf(outcome) == QLatin1String("failure");
}

namespace
{
/// A stop the user asked for turns the shell's "killed by SIGTERM/SIGINT/SIGHUP" codes into `stopped`.
void applyStopCodes(Mapped &m, bool stopRequested)
{
    if (stopRequested && (m.outcome == QLatin1String("success") || m.outcome == QLatin1String("failed"))
        && (m.exitCode == 143 || m.exitCode == 130 || m.exitCode == 129)) {
        m.outcome = QStringLiteral("stopped");
    }
}

Mapped fromKilled(int sig, bool stopRequested, bool killSent)
{
    Mapped m;
    m.exitCode = -1;
    m.signal = sig;
    if (killSent) {
        m.outcome = QStringLiteral("killed");
    } else if (stopRequested) {
        m.outcome = QStringLiteral("stopped");
    } else {
        m.outcome = QStringLiteral("signal");
    }
    return m;
}
}

Mapped fromUnit(const SystemdClient::UnitState &st, bool stopRequested, bool killSent)
{
    Mapped m;
    switch (st.execMainCode) {
    case 1: // CLD_EXITED
        if (st.execMainStatus == 0) {
            m.outcome = QStringLiteral("success");
            m.exitCode = 0;
        } else {
            m.outcome = QStringLiteral("failed");
            m.exitCode = st.execMainStatus;
        }
        break;
    case 2: // CLD_KILLED
        m = fromKilled(st.execMainStatus, stopRequested, killSent);
        break;
    case 3: // CLD_DUMPED
        m.outcome = QStringLiteral("coredump");
        m.exitCode = -1;
        m.signal = st.execMainStatus;
        if (stopRequested) {
            m.detail = QStringLiteral("stop-timeout-abort");
        }
        break;
    default:
        m.outcome = QStringLiteral("unknown");
        m.exitCode = -1;
        m.signal = 0;
        m.detail = st.result;
        break;
    }
    if (st.result == QLatin1String("oom-kill") && (st.execMainCode == 1 || st.execMainCode == 2)) {
        m.outcome = QStringLiteral("oom");
        m.exitCode = -1;
        m.signal = st.execMainCode == 2 ? st.execMainStatus : 0;
        m.detail.clear();
    }
    applyStopCodes(m, stopRequested);
    return m;
}

Mapped fromHelperExit(const QString &how, int value, bool stopRequested, bool killSent)
{
    Mapped m;
    if (how == QLatin1String("exited")) {
        if (value == 0) {
            m.outcome = QStringLiteral("success");
            m.exitCode = 0;
        } else {
            m.outcome = QStringLiteral("failed");
            m.exitCode = value;
        }
        applyStopCodes(m, stopRequested);
    } else if (how == QLatin1String("killed")) {
        m = fromKilled(value, stopRequested, killSent);
    } else if (how == QLatin1String("dumped")) {
        m.outcome = QStringLiteral("coredump");
        m.signal = value;
        if (stopRequested) {
            m.detail = QStringLiteral("stop-timeout-abort");
        }
    } else if (how == QLatin1String("failed")) {
        m.outcome = QStringLiteral("startFailed");
        m.detail = QStringLiteral("errno:%1").arg(value);
    } else if (how == QLatin1String("refused")) {
        m.outcome = QStringLiteral("refused");
    } else {
        m.outcome = QStringLiteral("unknown");
        m.detail = how;
    }
    return m;
}

Mapped fromStatusFile(int rc, bool stopRequested, bool killSent)
{
    Mapped m;
    if (rc == 0) {
        m.outcome = QStringLiteral("success");
        m.exitCode = 0;
    } else if (rc == 255) {
        if (killSent) {
            m.outcome = QStringLiteral("killed");
            m.signal = SIGKILL;
        } else if (stopRequested) {
            m.outcome = QStringLiteral("stopped");
        } else {
            m.outcome = QStringLiteral("signal");
            m.signal = 0;
            m.detail = QStringLiteral("status-255");
        }
    } else {
        m.outcome = QStringLiteral("failed");
        m.exitCode = rc;
        applyStopCodes(m, stopRequested);
    }
    return m;
}
}

// =============================================================================================
// Run (one row)
// =============================================================================================

namespace
{
struct Run {
    RunRecord rec;
    QString state = kStarting;
    QString stateBeforeStop;
    bool stillEndingNote = false; // errorText says that the stop goes on without its SIGKILL (doKill)
    qint64 endMs = 0;
    quint32 mainPid = 0;
    bool mainExited = false;
    int processCount = -1;
    int exitCode = -1;
    int signal = 0;
    QString outcome, detail, errorText;
    int step = 0, stepCount = 0;
    bool reattached = false;
    bool finalised = false;
    bool notified = false;
    bool orphan = false;
    Bus orphanBus = Bus::Session;
    // start
    bool startPending = false;
    bool startedOk = false;
    bool ackingLeftover = false;
    bool stopAfterStart = false;
    int stopGeneration = 0;
    // terminal
    bool terminalLike = false; // terminal, elevatedTerminal, chain in a terminal window
    bool innerSeen = false;
    bool innerEnded = false; // the inner unit ended; the result may still be on its way (RUNDIR/status)
    int statusWaits = 0; // retries while waiting for RUNDIR/status after the inner unit ended
    bool outerActive = false;
    bool outerEnded = false;
    qint64 outerActiveMs = 0;
    bool startTimerArmed = false;
    // chain
    QStringList stepUnits; // index k-1
    QSet<int> stepsActive;
    QSet<int> stepsRecorded;
    QHash<int, qint64> stepStartMs;
    // root
    QPointer<RootSession> session;
    int sessionIndex = -1;
    bool authenticated = false;
    bool sessionLost = false;
    bool rootAwaitingOuter = false; // re-attached sudo terminal still before HELLO
    // last state of every unit of the run (key = wkey)
    QHash<QString, UnitState> units;
    QSet<QString> seen; // units that were ever reported (wkey)

    bool isRoot() const
    {
        return rec.kind == kKindElevated || rec.kind == kKindElevatedTerminal;
    }
    bool hasLiveSession() const
    {
        return session && !sessionLost;
    }
    QString unitRole() const
    {
        if (isRoot()) {
            return rec.rootScope;
        }
        return rec.trackedUnit;
    }
};
using RunPtr = std::shared_ptr<Run>;
}

// =============================================================================================
// RunModel
// =============================================================================================

struct RunModel::Private {
    QList<RunPtr> rows;
    std::function<QString(const QString &, int, int, const QString &)> outcomeText = outcomeTextImpl;
};

RunModel::RunModel(QObject *parent)
    : QAbstractListModel(parent)
    , d(std::make_unique<Private>())
{
}

RunModel::~RunModel() = default;

int RunModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid()) {
        return 0;
    }
    return int(d->rows.size());
}

QVariant RunModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= d->rows.size()) {
        return {};
    }
    const Run &r = *d->rows.at(index.row());
    switch (role) {
    case RunIdRole:
        return r.rec.runId;
    case ItemKeyRole:
        return r.rec.itemKey;
    case ItemIdRole:
        return r.rec.itemId;
    case Qt::DisplayRole:
    case ItemNameRole:
        return r.rec.itemName;
    case IconRole:
        return r.rec.iconName;
    case ItemKindRole:
        return r.rec.itemKind;
    case StateRole:
        return r.state;
    case ModeRole:
        return r.rec.mode;
    case RootRole:
        return r.rec.root || r.isRoot();
    case MethodRole:
        return r.rec.method;
    case StartMsRole:
        return r.rec.startMs;
    case EndMsRole:
        return r.endMs;
    case MainPidRole:
        return r.mainPid;
    case MainExitedRole:
        return r.mainExited;
    case ProcessCountRole:
        return r.processCount;
    case ExitCodeRole:
        return r.exitCode;
    case SignalRole:
        return r.signal;
    case OutcomeRole:
        return r.outcome;
    case OutcomeClassRole:
        return r.outcome.isEmpty() ? QString() : Outcome::classOf(r.outcome);
    case OutcomeTextRole:
        return r.outcome.isEmpty() ? QString() : d->outcomeText(r.outcome, r.exitCode, r.signal, r.detail);
    case DetailRole:
        return r.detail;
    case LogPathRole:
        return r.rec.logPath;
    case JournalIdRole:
        return r.rec.journalIdentifier;
    case UnitRole:
        if (r.isRoot()) {
            return r.rec.rootScope.isEmpty() ? r.rec.primaryUnit : r.rec.rootScope;
        }
        return r.rec.trackedUnit;
    case BatchIdRole:
        return r.rec.batchId;
    case ChainIdRole:
        return r.rec.chainId;
    case StepRole:
        return r.step;
    case StepCountRole:
        return r.stepCount;
    case StopRequestedRole:
        return r.rec.stopRequested;
    case ReattachedRole:
        return r.reattached;
    case CanStopRole:
        return isActiveState(r.state);
    case CanDismissRole:
        return r.state == kFinished;
    case ErrorTextRole:
        return r.errorText;
    default:
        return {};
    }
}

QHash<int, QByteArray> RunModel::roleNames() const
{
    return {
        {RunIdRole, "runId"},
        {ItemKeyRole, "itemKey"},
        {ItemIdRole, "itemId"},
        {ItemNameRole, "itemName"},
        {IconRole, "icon"},
        {ItemKindRole, "itemKind"},
        {StateRole, "state"},
        {ModeRole, "mode"},
        {RootRole, "root"},
        {MethodRole, "method"},
        {StartMsRole, "startMs"},
        {EndMsRole, "endMs"},
        {MainPidRole, "mainPid"},
        {MainExitedRole, "mainExited"},
        {ProcessCountRole, "processCount"},
        {ExitCodeRole, "exitCode"},
        {SignalRole, "signal"},
        {OutcomeRole, "outcome"},
        {OutcomeClassRole, "outcomeClass"},
        {OutcomeTextRole, "outcomeText"},
        {DetailRole, "detail"},
        {LogPathRole, "logPath"},
        {JournalIdRole, "journalId"},
        {UnitRole, "unit"},
        {BatchIdRole, "batchId"},
        {ChainIdRole, "chainId"},
        {StepRole, "step"},
        {StepCountRole, "stepCount"},
        {StopRequestedRole, "stopRequested"},
        {ReattachedRole, "reattached"},
        {CanStopRole, "canStop"},
        {CanDismissRole, "canDismiss"},
        {ErrorTextRole, "errorText"},
    };
}

QVariantMap RunModel::get(int row) const
{
    QVariantMap map;
    if (row < 0 || row >= d->rows.size()) {
        return map;
    }
    const QModelIndex idx = index(row);
    const QHash<int, QByteArray> roles = roleNames();
    for (auto it = roles.constBegin(); it != roles.constEnd(); ++it) {
        map.insert(QString::fromLatin1(it.value()), data(idx, it.key()));
    }
    return map;
}

int RunModel::indexOfRun(const QString &runId) const
{
    for (int i = 0; i < d->rows.size(); ++i) {
        if (d->rows.at(i)->rec.runId == runId) {
            return i;
        }
    }
    return -1;
}

// =============================================================================================
// RunTracker::Private
// =============================================================================================

struct RunTracker::Private {
    RunTracker *q = nullptr;
    QPointer<SystemdClient> systemd;
    QPointer<LogStore> logs;
    QPointer<HistoryStore> history;
    QPointer<Notifier> notifier;
    QPointer<XhostGuard> xhost;
    RunModel *model = nullptr;
    Paths paths;
    QString token;
    int finishedRunsKept = 50;
    KeyForItemId keyForItemId;

    QHash<QString, RunPtr> runs; // every row by run id
    QHash<QString, QString> watchOwner; // wkey → run id

    QTimer pollTimer;
    QTimer coalesceTimer;
    QSet<QString> pendingKeys;
    bool pendingAll = false;

    bool reattachedFlag = false;
    int reattachGeneration = 0;
    bool reattachRunning = false;
    std::optional<bool> lastAvailable;
    int lastRunning = -1;
    int lastFinished = -1;

    // ---- model helpers ----------------------------------------------------------------------

    RunPtr find(const QString &runId) const
    {
        return runs.value(runId);
    }

    int rowOf(const QString &runId) const
    {
        return model->indexOfRun(runId);
    }

    void insertRow(const RunPtr &run)
    {
        QList<RunPtr> &rows = model->d->rows;
        int pos = 0;
        while (pos < rows.size() && rows.at(pos)->rec.startMs > run->rec.startMs) { // ties: the later row first
            ++pos;
        }
        model->beginInsertRows({}, pos, pos);
        rows.insert(pos, run);
        runs.insert(run->rec.runId, run);
        model->endInsertRows();
        Q_EMIT model->countChanged();
        updateCounts();
        updateActiveLogs();
    }

    void removeRow(const QString &runId)
    {
        const int row = rowOf(runId);
        RunPtr run = runs.take(runId);
        if (row >= 0) {
            model->beginRemoveRows({}, row, row);
            model->d->rows.removeAt(row);
            model->endRemoveRows();
            Q_EMIT model->countChanged();
        }
        if (run) {
            unwatchAll(*run);
        }
        updateCounts();
        updateActiveLogs();
    }

    void changed(const Run &run)
    {
        const int row = rowOf(run.rec.runId);
        if (row >= 0) {
            const QModelIndex idx = model->index(row);
            Q_EMIT model->dataChanged(idx, idx);
        }
    }

    void updateCounts()
    {
        int running = 0, finished = 0;
        for (const RunPtr &r : std::as_const(model->d->rows)) {
            if (r->state == kFinished) {
                ++finished;
            } else {
                ++running;
            }
        }
        if (running != lastRunning) {
            lastRunning = running;
            Q_EMIT q->runningCountChanged();
        }
        if (finished != lastFinished) {
            lastFinished = finished;
            Q_EMIT q->finishedCountChanged();
        }
        if (running > 0) {
            if (!pollTimer.isActive()) {
                pollTimer.start();
            }
        } else {
            pollTimer.stop();
        }
    }

    /// Keeps the size cap on the run's file log and, for a chain, on its steps' own logs.
    void enforceCaps(const RunRecord &rec) const
    {
        if (!rec.logPath.isEmpty()) {
            logs->enforceCap(rec.logPath);
        }
        for (const QString &p : rec.stepLogPaths) {
            logs->enforceCap(p);
        }
    }

    void updateActiveLogs()
    {
        if (!logs) {
            return;
        }
        QSet<QString> active;
        for (const RunPtr &r : std::as_const(model->d->rows)) {
            if (r->finalised) {
                continue;
            }
            if (!r->rec.logPath.isEmpty()) {
                active.insert(r->rec.logPath);
            }
            // A chain's steps write their own logs while the chain runs: retention must not
            // delete them under a running step.
            for (const QString &p : std::as_const(r->rec.stepLogPaths)) {
                active.insert(p);
            }
        }
        logs->setActivePaths(active);
    }

    void setState(Run &run, const QString &state)
    {
        if (run.state == state) {
            return;
        }
        run.state = state;
        changed(run);
        updateCounts();
        Q_EMIT q->runStateChanged(run.rec.runId, state);
        touchKeys(run);
    }

    void touchKeys(const Run &run)
    {
        if (!run.rec.itemKey.isEmpty()) {
            pendingKeys.insert(run.rec.itemKey);
        }
        for (int k : run.stepsActive) {
            pendingKeys.insert(run.rec.stepKeys.value(k - 1));
        }
        if (run.step > 0) {
            pendingKeys.insert(run.rec.stepKeys.value(run.step - 1));
        }
        pendingKeys.remove(QString());
        if (!coalesceTimer.isActive()) {
            coalesceTimer.start();
        }
    }

    void touchAll()
    {
        pendingAll = true;
        if (!coalesceTimer.isActive()) {
            coalesceTimer.start();
        }
    }

    void flushKeys()
    {
        QStringList keys;
        if (!pendingAll) {
            keys = QStringList(pendingKeys.cbegin(), pendingKeys.cend());
            keys.sort();
        }
        pendingAll = false;
        pendingKeys.clear();
        Q_EMIT q->itemsRunStateChanged(keys);
    }

    // ---- persistence ------------------------------------------------------------------------

    void persist(const Run &run)
    {
        if (run.rec.runDir.isEmpty() || run.orphan) {
            return;
        }
        const QByteArray json = QJsonDocument(recordToJson(run.rec)).toJson(QJsonDocument::Compact);
        if (!writeFileAtomic(run.rec.runDir + QStringLiteral("/run.json"), json, 0600)) {
            qCWarning(SLB_LOG) << "could not write run.json of" << run.rec.runId;
        }
    }

    void writeFinal(const Run &run)
    {
        if (run.rec.runDir.isEmpty() || run.orphan) {
            return;
        }
        QJsonObject o;
        o.insert(QStringLiteral("v"), 1);
        o.insert(QStringLiteral("outcome"), run.outcome);
        o.insert(QStringLiteral("exitCode"), run.exitCode);
        o.insert(QStringLiteral("signal"), run.signal);
        o.insert(QStringLiteral("endMs"), run.endMs);
        o.insert(QStringLiteral("detail"), run.detail);
        o.insert(QStringLiteral("mainExited"), run.mainExited);
        o.insert(QStringLiteral("notified"), run.notified);
        if (!writeFileAtomic(run.rec.runDir + QStringLiteral("/final.json"), QJsonDocument(o).toJson(QJsonDocument::Compact), 0600)) {
            qCWarning(SLB_LOG) << "could not write final.json of" << run.rec.runId; // run dir deleted meanwhile: logged, not shown
        }
    }

    bool runDirSafe(const QString &dir) const
    {
        if (dir.isEmpty() || paths.runtimeBase.isEmpty() || token.isEmpty()) {
            return false;
        }
        const QString clean = QDir::cleanPath(dir);
        return clean.startsWith(QDir::cleanPath(paths.runsDir(token)) + QLatin1Char('/'));
    }

    void removeRunDir(const QString &dir) const
    {
        if (runDirSafe(dir)) {
            QDir(dir).removeRecursively();
        }
    }

    // ---- watching ---------------------------------------------------------------------------

    void watch(Run &run, Bus bus, const QString &name)
    {
        if (name.isEmpty() || !systemd) {
            return;
        }
        const QString key = wkey(bus, name);
        const QString owner = watchOwner.value(key);
        watchOwner.insert(key, run.rec.runId);
        if (owner.isEmpty()) {
            systemd->watchUnit(bus, name);
        }
    }

    void unwatch(const Run &run, Bus bus, const QString &name)
    {
        if (name.isEmpty()) {
            return;
        }
        const QString key = wkey(bus, name);
        if (watchOwner.value(key) != run.rec.runId) {
            return;
        }
        watchOwner.remove(key);
        if (systemd) {
            systemd->unwatchUnit(bus, name);
        }
    }

    void unwatchAll(const Run &run)
    {
        QStringList keys;
        for (auto it = watchOwner.constBegin(); it != watchOwner.constEnd(); ++it) {
            if (it.value() == run.rec.runId) {
                keys.append(it.key());
            }
        }
        for (const QString &key : std::as_const(keys)) {
            watchOwner.remove(key);
            if (systemd) {
                systemd->unwatchUnit(key.startsWith(QLatin1String("S:")) ? Bus::System : Bus::Session, key.mid(2));
            }
        }
    }

    QStringList sessionUnits(const Run &run) const
    {
        QStringList names;
        if (!run.rec.primaryUnit.isEmpty()) {
            names.append(run.rec.primaryUnit);
        }
        if (!run.isRoot() && !run.rec.trackedUnit.isEmpty() && !names.contains(run.rec.trackedUnit)) {
            names.append(run.rec.trackedUnit);
        }
        return names;
    }

    void watchRun(Run &run)
    {
        if (run.orphan && run.orphanBus == Bus::System) {
            watch(run, Bus::System, run.rec.rootScope);
            return;
        }
        for (const QString &name : sessionUnits(run)) {
            watch(run, Bus::Session, name);
        }
        for (const QString &name : std::as_const(run.stepUnits)) {
            watch(run, Bus::Session, name);
        }
        if (run.isRoot() && !run.rec.rootScope.isEmpty()) {
            watch(run, Bus::System, run.rec.rootScope);
        }
    }

    void computeStepUnits(Run &run)
    {
        run.stepUnits.clear();
        if (run.rec.kind != kKindChain) {
            return;
        }
        for (int k = 1; k <= run.rec.stepKeys.size(); ++k) {
            run.stepUnits.append(UnitNames::chainStepUnit(token.isEmpty() ? run.rec.token : token,
                                                          UnitNames::itemId(run.rec.stepKeys.at(k - 1)),
                                                          run.rec.runId,
                                                          k));
        }
        run.stepCount = int(run.rec.stepKeys.size());
    }

    // ---- unit events --------------------------------------------------------------------------

    void onUnitChanged(Bus bus, const UnitState &st)
    {
        const QString key = wkey(bus, st.name);
        RunPtr run = find(watchOwner.value(key));
        if (!run) {
            return;
        }
        onUnit(run, bus, st.name, &st);
    }

    void onUnitRemoved(Bus bus, const QString &name)
    {
        const QString key = wkey(bus, name);
        RunPtr run = find(watchOwner.value(key));
        if (!run) {
            return;
        }
        onUnit(run, bus, name, nullptr);
    }

    /// One unit of `run` changed (st) or disappeared (st == nullptr).
    void onUnit(const RunPtr &runPtr, Bus bus, const QString &name, const UnitState *st)
    {
        Run &run = *runPtr;
        const QString key = wkey(bus, name);
        if (run.ackingLeftover && bus == Bus::Session && name == run.rec.primaryUnit) {
            return;
        }
        if (st) {
            run.units.insert(key, *st);
            run.seen.insert(key);
        }
        if (run.state == kFinished) {
            if (!st) {
                unwatch(run, bus, name);
            }
            return;
        }

        if (bus == Bus::System) {
            onRootScope(runPtr, name, st);
            return;
        }
        const int stepIndex = run.stepUnits.indexOf(name);
        if (stepIndex >= 0) {
            onStep(runPtr, stepIndex + 1, st);
            return;
        }
        const bool isPrimary = name == run.rec.primaryUnit;
        const bool isTracked = name == run.rec.trackedUnit;
        if (run.isRoot()) {
            if (isPrimary) {
                onOuter(runPtr, st);
            }
            return;
        }
        if (isPrimary && isTracked) {
            onMain(runPtr, name, st);
        } else if (isTracked) {
            onInner(runPtr, st);
        } else if (isPrimary) {
            onOuter(runPtr, st);
        }
    }

    /// The end of an earlier main process says nothing about a service that systemd starts again.
    void clearMainExit(Run &run) const
    {
        run.mainExited = false;
        run.exitCode = -1;
        run.signal = 0;
    }

    void updateMainProcess(Run &run, const UnitState &st)
    {
        run.mainPid = st.mainPid;
        const bool active = st.activeState == QLatin1String("active") && st.subState == QLatin1String("running");
        if (active && st.mainPid != 0 && run.mainExited) {
            clearMainExit(run); // the service was started again
        }
        const bool exited = active && st.mainPid == 0 && st.execMainCode != 0;
        if (exited) {
            run.mainExited = true;
            if (st.execMainCode == 1) {
                run.exitCode = st.execMainStatus;
            } else {
                run.signal = st.execMainStatus;
            }
        }
    }

    /// A unit that is both primary and tracked (UserUnit, chain, orphan).
    void onMain(const RunPtr &runPtr, const QString &name, const UnitState *st)
    {
        Run &run = *runPtr;
        if (run.finalised) {
            if (!st || isFinal(*st) || st->activeState == QLatin1String("inactive")) {
                finishHolding(run);
            }
            return;
        }
        if (!st) {
            finishFromCache(runPtr, wkey(Bus::Session, name));
            return;
        }
        if (st->subState == QLatin1String("auto-restart")) {
            run.detail = QStringLiteral("restarting");
            clearMainExit(run);
            changed(run);
            if (run.state != kStopping) {
                setState(run, kRunning);
            }
            return;
        }
        if (isFinal(*st)) {
            if (run.terminalLike) {
                finishTerminalChain(runPtr, st);
                return;
            }
            Outcome::Mapped m = Outcome::fromUnit(*st, run.rec.stopRequested, run.rec.killSent);
            finalise(runPtr, m, endFrom(*st), false, false);
            return;
        }
        if (st->activeState == QLatin1String("activating")) {
            if (run.state == kAuthorizing) {
                setState(run, kStarting);
            }
            return;
        }
        if (st->activeState == QLatin1String("deactivating")) {
            setState(run, kStopping);
            return;
        }
        if (st->activeState == QLatin1String("active")) {
            if (run.detail == QLatin1String("restarting")) {
                run.detail.clear();
            }
            if (run.terminalLike) {
                run.outerActive = true; // a chain in a terminal window: the tracked unit is the window
            }
            updateMainProcess(run, *st);
            changed(run);
            if (run.state != kStopping) {
                setState(run, kRunning);
            }
        }
    }

    /// A terminal-window chain: the tracked unit is the outer terminal; results come from RUNDIR/status.
    void finishTerminalChain(const RunPtr &runPtr, const UnitState *st)
    {
        Run &run = *runPtr;
        Outcome::Mapped m;
        if (auto rc = readStatus(run.rec.runDir)) {
            m = Outcome::fromStatusFile(*rc, run.rec.stopRequested, run.rec.killSent);
        } else if (st && st->execMainCode == 1 && st->execMainStatus != 0) {
            m.outcome = QStringLiteral("startFailed");
            run.errorText = codeText(QStringLiteral("R11"), {terminalIdOf(run), QString::number(st->execMainStatus)});
        } else if (runFileExists(run.rec.runDir, "closed")) {
            m.outcome = QStringLiteral("closed");
        } else {
            m.outcome = QStringLiteral("unknown");
        }
        finalise(runPtr, m, st ? endFrom(*st) : 0, false, false);
    }

    qint64 endFrom(const UnitState &st) const
    {
        return st.inactiveEnterUSec ? qint64(st.inactiveEnterUSec / 1000) : 0;
    }

    /// A tracked unit vanished without a final state seen.
    void finishFromCache(const RunPtr &runPtr, const QString &key)
    {
        Run &run = *runPtr;
        const auto it = run.units.constFind(key);
        if (it != run.units.constEnd() && it->execMainCode != 0) {
            if (run.terminalLike && run.rec.kind == kKindChain) {
                finishTerminalChain(runPtr, &*it);
                return;
            }
            finalise(runPtr, Outcome::fromUnit(*it, run.rec.stopRequested, run.rec.killSent), endFrom(*it), false, false);
            return;
        }
        if (run.terminalLike) {
            if (auto rc = readStatus(run.rec.runDir)) {
                finalise(runPtr, Outcome::fromStatusFile(*rc, run.rec.stopRequested, run.rec.killSent), 0, false, false);
                return;
            }
        }
        Outcome::Mapped m;
        m.outcome = QStringLiteral("unknown");
        finalise(runPtr, m, 0, false, false);
    }

    /// Terminal inner unit.
    void onInner(const RunPtr &runPtr, const UnitState *st)
    {
        Run &run = *runPtr;
        if (run.finalised) {
            return;
        }
        if (st && !isFinal(*st)) {
            if (isRunningState(*st)) {
                run.innerSeen = true;
                updateMainProcess(run, *st);
                changed(run);
                if (st->activeState == QLatin1String("deactivating")) {
                    setState(run, kStopping);
                } else if (run.state != kStopping) {
                    setState(run, kRunning);
                }
            }
            return;
        }
        if (!st && !run.innerSeen) {
            return; // never existed (or not yet): nothing to say
        }
        run.innerSeen = true;
        Outcome::Mapped m;
        qint64 end = 0;
        const UnitState *last = st;
        const auto it = run.units.constFind(wkey(Bus::Session, run.rec.trackedUnit));
        if (!last && it != run.units.constEnd()) {
            last = &*it;
        }
        if (last && last->execMainCode != 0) {
            m = Outcome::fromUnit(*last, run.rec.stopRequested, run.rec.killSent);
            end = endFrom(*last);
        } else if (auto rc = readStatus(run.rec.runDir)) {
            m = Outcome::fromStatusFile(*rc, run.rec.stopRequested, run.rec.killSent);
        } else if (!run.outerEnded && run.statusWaits < kStatusWaitTries) {
            // A collected --pty unit leaves no exit status, and slb-run writes RUNDIR/status only
            // after systemd-run returned: wait for the file (or for the window to end) a little.
            run.innerEnded = true;
            ++run.statusWaits;
            const QString runId = run.rec.runId;
            QTimer::singleShot(slbInterval(kStatusWaitMs), q, [this, runId]() {
                if (RunPtr again = find(runId)) {
                    onInner(again, nullptr);
                }
            });
            return;
        } else {
            m.outcome = QStringLiteral("unknown");
        }
        const bool holding = run.outerActive && !run.outerEnded;
        finalise(runPtr, m, end, holding, false);
    }

    /// Terminal outer unit and the ElevatedTerminal outer unit.
    void onOuter(const RunPtr &runPtr, const UnitState *st)
    {
        Run &run = *runPtr;
        if (st && !isFinal(*st)) {
            if (st->activeState == QLatin1String("active") || st->activeState == QLatin1String("activating")) {
                run.outerActive = true;
                if (run.outerActiveMs == 0) {
                    run.outerActiveMs = nowMs();
                }
                if (!run.isRoot()) {
                    armTerminalStartTimer(runPtr);
                }
            }
            return;
        }
        // the outer unit (the window) ended
        run.outerActive = false;
        run.outerEnded = true;
        int status = 0;
        const UnitState *last = st;
        const auto it = run.units.constFind(wkey(Bus::Session, run.rec.primaryUnit));
        if (!last && it != run.units.constEnd()) {
            last = &*it;
        }
        if (last && last->execMainCode == 1) {
            status = last->execMainStatus;
        }
        if (run.finalised) {
            finishHolding(run); // the window of a holding run closed
            return;
        }
        if (run.isRoot()) {
            if (run.rootAwaitingOuter) {
                Outcome::Mapped m;
                m.outcome = QStringLiteral("cancelled");
                m.detail = QStringLiteral("widget-restarted-before-start");
                finalise(runPtr, m, 0, false, true);
                return;
            }
            if (run.session) {
                const std::optional<int> rc = readStatus(run.rec.runDir);
                run.session->externalElevatorFinished(rc ? *rc : status);
            }
            return;
        }
        if (run.finalised) {
            return;
        }
        if (run.innerSeen && !run.innerEnded) {
            return; // the program runs on (hand-off terminal) or its end is reported by the inner unit
        }
        if (auto rc = readStatus(run.rec.runDir)) {
            finalise(runPtr, Outcome::fromStatusFile(*rc, run.rec.stopRequested, run.rec.killSent), 0, false, false);
            return;
        }
        if (run.innerEnded) { // the program ended, the window closed, and no status was written
            Outcome::Mapped m;
            m.outcome = QStringLiteral("unknown");
            finalise(runPtr, m, 0, false, false);
            return;
        }
        if (status != 0) {
            Outcome::Mapped m;
            m.outcome = QStringLiteral("startFailed");
            m.detail = QStringLiteral("terminal-exit:%1").arg(status);
            run.errorText = codeText(QStringLiteral("R11"), {terminalIdOf(run), QString::number(status)});
            finalise(runPtr, m, 0, false, false);
            return;
        }
        if (runFileExists(run.rec.runDir, "closed")) {
            Outcome::Mapped m;
            m.outcome = QStringLiteral("closed");
            finalise(runPtr, m, 0, false, false);
            return;
        }
        if (run.rec.stopRequested) {
            Outcome::Mapped m;
            m.outcome = run.rec.killSent ? QStringLiteral("killed") : QStringLiteral("stopped");
            finalise(runPtr, m, 0, false, false);
            return;
        }
        // Hand-off terminals end their outer unit at once; wait for the program until the start deadline.
        armTerminalStartTimer(runPtr);
    }

    /// R11's terminal id: not part of the run record, so the generic word (the term.log path follows in the UI).
    QString terminalIdOf(const Run &) const
    {
        return i18nc("@item placeholder for the terminal program", "terminal");
    }

    void armTerminalStartTimer(const RunPtr &runPtr)
    {
        Run &run = *runPtr;
        if (run.startTimerArmed || run.innerSeen || run.finalised) {
            return;
        }
        run.startTimerArmed = true;
        const qint64 base = run.outerActiveMs ? run.outerActiveMs : nowMs();
        const qint64 left = std::max<qint64>(0, base + kTerminalStartMs - nowMs());
        const QString runId = run.rec.runId;
        QTimer::singleShot(slbInterval(int(std::max<qint64>(1, left))), q, [this, runId]() {
            terminalStartDeadline(runId);
        });
    }

    void terminalStartDeadline(const QString &runId)
    {
        RunPtr runPtr = find(runId);
        if (!runPtr) {
            return;
        }
        Run &run = *runPtr;
        run.startTimerArmed = false;
        if (run.finalised || run.innerSeen) {
            return;
        }
        if (auto rc = readStatus(run.rec.runDir)) {
            finalise(runPtr, Outcome::fromStatusFile(*rc, run.rec.stopRequested, run.rec.killSent), 0, run.outerActive, false);
            return;
        }
        if (runFileExists(run.rec.runDir, "started")) {
            return; // the program started; the inner unit or the status file will tell
        }
        Outcome::Mapped m;
        if (run.outerEnded) {
            m.outcome = QStringLiteral("closed");
            finalise(runPtr, m, 0, false, false);
            return;
        }
        // No started file and no inner unit 20 s after the outer unit became active.
        m.outcome = QStringLiteral("startFailed");
        m.detail = QStringLiteral("terminal-did-not-start");
        run.errorText = i18n("The terminal did not start the command; see %1.", run.rec.runDir + QStringLiteral("/term.log"));
        const QString outer = run.rec.primaryUnit;
        finalise(runPtr, m, 0, false, false);
        if (systemd && !outer.isEmpty()) {
            systemd->stopUnit(Bus::Session, outer, [](bool, const QString &, const QString &) { });
        }
    }

    void finishHolding(Run &run)
    {
        setState(run, kFinished);
        run.endMs = run.endMs ? run.endMs : nowMs();
        changed(run);
        ackRun(run, true);
        trim();
    }

    /// A chain step unit.
    void onStep(const RunPtr &runPtr, int k, const UnitState *st)
    {
        Run &run = *runPtr;
        if (st && !isFinal(*st)) {
            if (isRunningState(*st) && !run.stepsActive.contains(k)) {
                run.stepsActive.insert(k);
                run.step = k;
                run.stepCount = int(run.rec.stepKeys.size());
                if (st->activeEnterUSec) {
                    run.stepStartMs.insert(k, qint64(st->activeEnterUSec / 1000));
                } else if (!run.stepStartMs.contains(k)) {
                    run.stepStartMs.insert(k, nowMs());
                }
                changed(run);
                touchKeys(run);
            }
            return;
        }
        const bool wasActive = run.stepsActive.remove(k);
        if (!st && !wasActive && !run.seen.contains(wkey(Bus::Session, run.stepUnits.value(k - 1)))) {
            return;
        }
        if (!run.stepsRecorded.contains(k)) {
            Outcome::Mapped m;
            const UnitState *last = st;
            const auto it = run.units.constFind(wkey(Bus::Session, run.stepUnits.value(k - 1)));
            if (!last && it != run.units.constEnd()) {
                last = &*it;
            }
            qint64 end = 0;
            if (last && last->execMainCode != 0) {
                m = Outcome::fromUnit(*last, run.rec.stopRequested, run.rec.killSent);
                end = endFrom(*last);
            } else {
                bool found = false;
                const QList<StepLine> lines = readSteps(run.rec.runDir);
                for (const StepLine &line : lines) {
                    if (line.k == k) {
                        m = stepOutcome(line, run);
                        found = true;
                    }
                }
                if (!found) {
                    m.outcome = QStringLiteral("unknown");
                }
            }
            recordStep(run, k, m, run.stepStartMs.value(k, -1), end ? end : nowMs(), false);
        }
        if (st && st->activeState == QLatin1String("failed") && systemd) {
            const QString name = st->name;
            systemd->resetFailedUnit(Bus::Session, name, [](bool, const QString &, const QString &) { });
        }
        touchKeys(run);
        changed(run);
    }

    Outcome::Mapped stepOutcome(const StepLine &line, const Run &run) const
    {
        Outcome::Mapped m;
        if (line.stopped) {
            m.outcome = QStringLiteral("stopped");
            return m;
        }
        return Outcome::fromStatusFile(line.rc == 255 ? 255 : line.rc, run.rec.stopRequested, run.rec.killSent);
    }

    void recordStep(Run &run, int k, const Outcome::Mapped &m, qint64 startMs, qint64 endMs, bool reattached)
    {
        if (run.stepsRecorded.contains(k)) {
            return;
        }
        run.stepsRecorded.insert(k);
        if (!history) {
            return;
        }
        RunRecord step = run.rec;
        step.runId = run.rec.runId + QStringLiteral("-s") + QString::number(k);
        step.parentRunId = run.rec.runId;
        step.itemKey = run.rec.stepKeys.value(k - 1);
        step.itemId = UnitNames::itemId(step.itemKey);
        step.itemName = QFileInfo(step.itemKey).fileName();
        step.itemKind.clear();
        step.kind = kKindUnit;
        step.logPath.clear();
        step.journalIdentifier.clear();
        step.stepKeys.clear();
        step.displayArgv.clear();
        step.extraArgs.clear();
        step.startMs = startMs;
        HistoryRecord h = HistoryRecord::fromRun(step, m.outcome, m.exitCode, m.signal, m.detail, endMs, reattached);
        h.runId = step.runId;
        h.parentRunId = run.rec.runId;
        h.key = step.itemKey;
        h.itemId = step.itemId;
        h.chainId = run.rec.chainId;
        h.startMs = startMs;
        h.endMs = endMs;
        h.durationMs = (startMs > 0 && endMs >= startMs) ? endMs - startMs : -1;
        history->append(h);
    }

    void recordMissingSteps(Run &run, bool reattached)
    {
        if (run.rec.kind != kKindChain) {
            return;
        }
        const QList<StepLine> lines = readSteps(run.rec.runDir);
        for (const StepLine &line : lines) {
            if (line.k < 1 || line.k > run.rec.stepKeys.size() || run.stepsRecorded.contains(line.k)) {
                continue;
            }
            const qint64 start = line.startMs >= 0 ? line.startMs : (reattached ? -1 : run.stepStartMs.value(line.k, -1));
            const qint64 end = line.endMs >= 0 ? line.endMs : (reattached ? -1 : nowMs());
            recordStep(run, line.k, stepOutcome(line, run), start, end, reattached);
        }
    }

    /// The system-bus scope of a root run (secondary source while a session lives; fallback after).
    void onRootScope(const RunPtr &runPtr, const QString &name, const UnitState *st)
    {
        Run &run = *runPtr;
        if (name != run.rec.rootScope || run.finalised) {
            return;
        }
        if (st && !st->controlGroup.isEmpty()) {
            run.processCount = countCgroupProcs(st->controlGroup);
        }
        if (run.hasLiveSession()) {
            changed(run);
            return; // the helper's EXIT is authoritative
        }
        if (st && !isFinal(*st) && st->activeState != QLatin1String("inactive")) {
            if (st->activeState == QLatin1String("deactivating")) {
                setState(run, kStopping);
            } else if (run.state != kStopping) {
                setState(run, kRunning);
            }
            changed(run);
            return;
        }
        Outcome::Mapped m;
        m.outcome = QStringLiteral("unknown");
        if (run.reattached && !run.sessionLost) {
            m.detail = QStringLiteral("root-ended-while-away");
        }
        finalise(runPtr, m, st ? endFrom(*st) : 0, run.outerActive && !run.outerEnded, false);
    }

    // ---- finalising -------------------------------------------------------------------------

    bool shouldNotify(const Run &run, qint64 durationMs) const
    {
        if (!run.rec.batchId.isEmpty() && !run.reattached) {
            return false;
        }
        const QString cls = Outcome::classOf(run.outcome);
        if (cls == QLatin1String("neutral")) {
            return false;
        }
        const QString notify = run.rec.notify.isEmpty() ? QStringLiteral("failure") : run.rec.notify;
        if (notify == QLatin1String("never")) {
            return false;
        }
        if (cls == QLatin1String("success")) {
            if (notify != QLatin1String("always")) {
                return false;
            }
            if (durationMs < qint64(run.rec.notifyMinDurationSec) * 1000) {
                return false;
            }
        }
        return true;
    }

    /// Ends a run, once. `silent`: finalised during re-attach, no individual notification.
    void finalise(const RunPtr &runPtr, Outcome::Mapped m, qint64 endMs, bool holding, bool silent, bool skipNotify = false)
    {
        Run &run = *runPtr;
        if (run.finalised) {
            return;
        }
        run.finalised = true;
        ++run.stopGeneration; // cancels a pending escalation
        if (run.stillEndingNote) {
            run.stillEndingNote = false; // it has ended
            run.errorText.clear();
        }
        if (m.outcome == QLatin1String("unknown")) {
            if (run.rec.killSent) {
                m.outcome = QStringLiteral("killed");
                m.exitCode = -1;
                m.signal = SIGKILL;
            } else if (run.rec.stopRequested) {
                m.outcome = QStringLiteral("stopped");
            }
        }
        run.endMs = endMs > 0 ? endMs : nowMs();
        if (run.endMs < run.rec.startMs) {
            run.endMs = run.rec.startMs;
        }
        const qint64 durationMs = run.endMs - run.rec.startMs;
        if (m.outcome == QLatin1String("success") && run.rec.kind == kKindUnit && !run.orphan && run.rec.mode == QLatin1String("detached")
            && durationMs < 1000 && logs
            && !run.rec.logPath.isEmpty() && logs->bodySize(run.rec.logPath) == 0) {
            m.outcome = QStringLiteral("handedOff");
        }
        run.outcome = m.outcome;
        run.exitCode = m.exitCode;
        run.signal = m.signal;
        if (!m.detail.isEmpty() || run.detail == QLatin1String("restarting")) {
            run.detail = m.detail;
        }
        run.stepsActive.clear();
        const bool notify = !silent && !skipNotify && shouldNotify(run, durationMs);
        run.notified = notify || (skipNotify && run.outcome == QLatin1String("refused"));
        writeFinal(run);
        if (history) {
            history->append(HistoryRecord::fromRun(run.rec, run.outcome, run.exitCode, run.signal, run.detail, run.endMs, run.reattached));
        }
        recordMissingSteps(run, run.reattached && silent);
        if (logs) {
            enforceCaps(run.rec); // a run shorter than a poll, or one that went on while the widget was away
        }
        if (logs && !run.rec.logPath.isEmpty()) {
            if (run.isRoot() && run.reattached) {
                logs->append(run.rec.logPath, QByteArrayLiteral("# output after the widget restart was not recorded\n"));
            }
            logs->appendFooter(run.rec.logPath, footerLine(run));
        }
        if (notify && notifier) {
            notifier->runFinished(run.rec, run.outcome, run.exitCode, run.signal, run.detail, durationMs);
        }
        if (run.rec.xhost) {
            releaseXhost(run);
        }
        if (holding) {
            run.state = kHolding;
        } else {
            run.state = kFinished;
        }
        changed(run);
        updateCounts();
        updateActiveLogs();
        Q_EMIT q->runStateChanged(run.rec.runId, run.state);
        ackRun(run, !holding);
        Q_EMIT q->runFinished(run.rec.runId, run.rec.itemKey, run.outcome, run.exitCode);
        touchKeys(run);
        trim();
    }

    QString footerLine(const Run &run) const
    {
        const QString when = QDateTime::fromMSecsSinceEpoch(run.endMs).toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        const QString after = KFormat().formatDuration(quint64(std::max<qint64>(0, run.endMs - run.rec.startMs)));
        return QStringLiteral("# ---- %1 · %2 · after %3")
            .arg(when, outcomeTextImpl(run.outcome, run.exitCode, run.signal, run.detail), after);
    }

    void releaseXhost(const Run &run)
    {
        releaseXhost(run.rec);
    }

    void releaseXhost(const RunRecord &rec)
    {
        // the name the grant was acquired under: instance "single" for single-instance runs
        const QString instance = rec.singleInstance.isEmpty() ? rec.runId : rec.singleInstance;
        QString scope = UnitNames::rootScope(rec.unitUser, UnitNames::rootSuffix(token.isEmpty() ? rec.token : token, rec.itemId, instance));
        if (scope.isEmpty()) {
            scope = rec.rootScope;
        }
        if (scope.isEmpty()) {
            return;
        }
        XhostGuard *guard = xhost ? xhost.data() : XhostGuard::shared();
        if (guard) {
            guard->release(scope);
        }
    }

    /// Acknowledges every session unit of the run in a final state: ResetFailedUnit + StopUnit, then unwatch.
    void ackRun(Run &run, bool includeOuter)
    {
        if (!systemd) {
            return;
        }
        QStringList names;
        if (run.orphan && run.orphanBus == Bus::System) {
            unwatch(run, Bus::System, run.rec.rootScope);
            return;
        }
        for (const QString &name : sessionUnits(run)) {
            if (!includeOuter && name == run.rec.primaryUnit && name != run.rec.trackedUnit) {
                continue;
            }
            names.append(name);
        }
        for (const QString &name : std::as_const(run.stepUnits)) {
            names.append(name);
        }
        const QString runId = run.rec.runId;
        for (const QString &name : std::as_const(names)) {
            const QString key = wkey(Bus::Session, name);
            const auto it = run.units.constFind(key);
            const bool loadedFinal = it != run.units.constEnd() && it->activeState != QLatin1String("inactive") && isFinal(*it);
            if (!loadedFinal) {
                if (it == run.units.constEnd() || !isRunningState(*it)) {
                    unwatch(run, Bus::Session, name);
                }
                continue;
            }
            acknowledge(Bus::Session, name, runId, {});
        }
        if (run.isRoot() && !run.rec.rootScope.isEmpty()) {
            unwatch(run, Bus::System, run.rec.rootScope); // scopes are collected by systemd (--collect)
        }
    }

    /// ResetFailedUnit + StopUnit (NoSuchUnit counts as success), then unwatch; `then` afterwards.
    void acknowledge(Bus bus, const QString &name, const QString &runId, std::function<void()> then)
    {
        QPointer<RunTracker> self(q);
        systemd->resetFailedUnit(bus, name, [this, self, bus, name, runId, then](bool, const QString &, const QString &) {
            if (!self || !systemd) {
                return;
            }
            systemd->stopUnit(bus, name, [this, self, bus, name, runId, then](bool, const QString &, const QString &) {
                if (!self) {
                    return;
                }
                // a run that is gone gave its watches back in removeRow; the client counts watches,
                // so nothing is unwatched here that this tracker does not hold
                if (RunPtr run = find(runId)) {
                    if (run->state == kFinished || run->ackingLeftover) {
                        unwatch(*run, bus, name);
                    }
                }
                if (then) {
                    then();
                }
            });
        });
    }

    void trim()
    {
        QList<RunPtr> finished;
        for (const RunPtr &r : std::as_const(model->d->rows)) {
            if (r->state == kFinished) {
                finished.append(r);
            }
        }
        if (finished.size() <= finishedRunsKept) {
            return;
        }
        std::sort(finished.begin(), finished.end(), [](const RunPtr &a, const RunPtr &b) {
            return a->endMs < b->endMs;
        });
        const qsizetype extra = finished.size() - finishedRunsKept;
        for (qsizetype i = 0; i < extra; ++i) {
            dismissRun(finished.at(i)->rec.runId);
        }
    }

    void dismissRun(const QString &runId)
    {
        RunPtr run = find(runId);
        if (!run || run->state != kFinished) {
            return;
        }
        const QString dir = run->rec.runDir;
        const QString key = run->rec.itemKey;
        removeRow(runId);
        removeRunDir(dir);
        if (notifier) {
            notifier->closeFor(runId);
        }
        pendingKeys.insert(key);
        if (!coalesceTimer.isActive()) {
            coalesceTimer.start();
        }
    }

    // ---- stop / kill -----------------------------------------------------------------------

    /// An administrator run in a terminal of which only the window is left (the program ended and the
    /// window is held open), or that a restart of the widget caught before the program: there is
    /// nothing to stop as administrator.
    bool onlyRootWindow(const Run &run) const
    {
        return run.rec.kind == kKindElevatedTerminal && !run.rec.primaryUnit.isEmpty()
            && (run.finalised || (!run.hasLiveSession() && run.rec.rootScope.isEmpty()));
    }

    /// Stopping `run` goes through systemd on the system bus, which may show the password dialog.
    bool stopsOnSystemBus(const Run &run) const
    {
        return (run.isRoot() || (run.orphan && run.orphanBus == Bus::System)) && !onlyRootWindow(run) && !run.hasLiveSession()
            && !run.rec.rootScope.isEmpty();
    }

    void sendStop(const RunPtr &runPtr)
    {
        Run &run = *runPtr;
        if (!systemd) {
            return;
        }
        const QString runId = run.rec.runId;
        auto onReply = [this, runId](bool ok, const QString &errorName, const QString &message) {
            stopReply(runId, ok, errorName, message);
        };
        if (onlyRootWindow(run)) {
            writeMarker(run, "nohold");
            systemd->stopUnit(Bus::Session, run.rec.primaryUnit, onReply);
            return;
        }
        if (run.isRoot() || (run.orphan && run.orphanBus == Bus::System)) {
            if (run.hasLiveSession()) {
                run.session->stop(run.sessionIndex, QStringLiteral("TERM"));
            } else if (!run.rec.rootScope.isEmpty()) {
                systemd->stopUnit(Bus::System, run.rec.rootScope, onReply); // may ask polkit
            }
            return;
        }
        if (run.rec.kind == kKindChain && !run.orphan) {
            writeMarker(run, "stop");
            systemd->stopUnit(Bus::Session, run.rec.trackedUnit, onReply);
            const QStringList patterns = run.rec.chainUnitPattern.isEmpty() ? QStringList() : QStringList{run.rec.chainUnitPattern};
            QPointer<RunTracker> self(q);
            if (!patterns.isEmpty()) {
                systemd->listUnits(Bus::Session, patterns, [this, self](const QList<UnitState> &units) {
                    if (!self || !systemd) {
                        return;
                    }
                    for (const UnitState &u : units) {
                        if (isRunningState(u) && !isFinal(u)) {
                            systemd->stopUnit(Bus::Session, u.name, [](bool, const QString &, const QString &) { });
                        }
                    }
                });
            }
            return;
        }
        if (run.terminalLike) {
            writeMarker(run, "nohold");
            if (run.finalised || (!run.innerSeen && run.rec.trackedUnit != run.rec.primaryUnit)) {
                // holding: the program ended, only the window is left; before the program: close the window
                systemd->stopUnit(Bus::Session, run.rec.primaryUnit, onReply);
                if (!run.innerSeen && !run.finalised) {
                    systemd->stopUnit(Bus::Session, run.rec.trackedUnit, [](bool, const QString &, const QString &) { });
                }
                return;
            }
        }
        systemd->stopUnit(Bus::Session, run.rec.trackedUnit, onReply);
    }

    /// The helper refused before it started anything, and the approval is shown instead: the
    /// wrapper must not hold the window (nohold), and a window already holding is closed.
    void closeRefusedTerminal(const Run &run)
    {
        writeMarker(run, "nohold");
        if (systemd && !run.rec.primaryUnit.isEmpty()) {
            systemd->stopUnit(Bus::Session, run.rec.primaryUnit, [](bool, const QString &, const QString &) { });
        }
    }

    void writeMarker(const Run &run, const char *name) const
    {
        if (!runDirSafe(run.rec.runDir)) {
            return;
        }
        QString error;
        const QString file = QString::fromLatin1(name);
        if (!QFileInfo::exists(run.rec.runDir + QLatin1Char('/') + file)) {
            writeNewFile(run.rec.runDir, file, QByteArray(), 0600, &error);
        }
    }

    void stopReply(const QString &runId, bool ok, const QString &errorName, const QString &message)
    {
        RunPtr runPtr = find(runId);
        if (!runPtr) {
            return;
        }
        Run &run = *runPtr;
        if (ok || errorName == kNoSuchUnit) {
            if (ok && run.state == kStopping && run.rec.stopRequested && !run.rec.killSent && stopsOnSystemBus(run)) {
                armEscalation(runPtr); // not before: the user may have been typing the password until now
            }
            return;
        }
        if (run.state == kFinished) {
            return;
        }
        // Back to the previous state, no escalation.
        ++run.stopGeneration;
        run.rec.stopRequested = false;
        run.rec.stopRequestedMs = 0;
        persist(run);
        run.errorText = codeText(QStringLiteral("R12"), {message.isEmpty() ? errorName : message});
        const QString back = run.stateBeforeStop.isEmpty() ? kRunning : run.stateBeforeStop;
        changed(run);
        setState(run, back);
    }

    void armEscalation(const RunPtr &runPtr)
    {
        Run &run = *runPtr;
        const int gen = ++run.stopGeneration;
        const int sec = std::clamp(run.rec.stopTimeoutSec, 1, 600);
        const QString runId = run.rec.runId;
        QTimer::singleShot(slbInterval(sec * 1000), q, [this, runId, gen]() {
            RunPtr r = find(runId);
            if (!r || r->stopGeneration != gen || r->state == kFinished) {
                return;
            }
            doKill(r, true);
        });
    }

    void doStop(const RunPtr &runPtr)
    {
        Run &run = *runPtr;
        if (run.state == kFinished) {
            return;
        }
        if (run.state == kStopping && run.rec.stopRequested) {
            doKill(runPtr); // a second Stop acts as Kill
            return;
        }
        if (run.state != kStopping) { // else doKill kept it
            run.stateBeforeStop = run.state;
        }
        run.rec.stopRequested = true;
        run.rec.stopRequestedMs = nowMs();
        run.errorText.clear();
        persist(run); // before the first stop call
        const QString before = run.state;
        setState(run, kStopping);
        if (before == kAuthorizing && run.session) {
            run.session->abort();
            return;
        }
        if (run.startPending) {
            run.stopAfterStart = true;
            armEscalation(runPtr);
            return;
        }
        sendStop(runPtr);
        if (!stopsOnSystemBus(run)) { // else stopReply arms it
            armEscalation(runPtr);
        }
    }

    /// `automatic`: the SIGKILL that follows a Stop by itself, when the time to stop is over. Only
    /// what the user does (Force Stop, a second Stop) may open the password dialog, so on the
    /// system bus it is sent without interactive authorisation. Refused for that reason, the stop
    /// that was accepted goes on, and the row says so; nothing is reported as failed. Any other
    /// error is shown as it is (R12), as for a kill the user asked for.
    void doKill(const RunPtr &runPtr, bool automatic = false)
    {
        Run &run = *runPtr;
        if (run.state == kFinished) {
            return;
        }
        ++run.stopGeneration;
        run.rec.killSent = true;
        persist(run);
        if (run.stillEndingNote && !automatic) {
            run.stillEndingNote = false; // Force Stop is the answer to it
            run.errorText.clear();
            changed(run);
        }
        if (run.state != kHolding && run.state != kStopping) {
            run.stateBeforeStop = run.state;
            run.errorText.clear();
            setState(run, kStopping);
        }
        if (!systemd) {
            return;
        }
        const QString runId = run.rec.runId;
        auto onReply = [this, runId, automatic](bool ok, const QString &errorName, const QString &message) {
            if (ok || errorName == kNoSuchUnit) {
                return;
            }
            RunPtr r = find(runId);
            if (!r || r->state == kFinished) {
                return;
            }
            // nothing was killed: the way it ends later is its own, and Force Stop can be tried again
            r->rec.killSent = false;
            persist(*r);
            if (automatic && refusedForAuthorisation(errorName) && r->state == kStopping && r->rec.stopRequested) {
                qCInfo(SLB_LOG) << "the forced stop after the time to stop was not authorised:" << runId << errorName << message;
                r->stillEndingNote = true;
                r->errorText = i18n("The program is still ending. “Force Stop” ends it at once.");
                changed(*r);
                return;
            }
            r->errorText = codeText(QStringLiteral("R12"), {message.isEmpty() ? errorName : message});
            changed(*r);
            if (r->state == kStopping && !r->rec.stopRequested) {
                setState(*r, r->stateBeforeStop.isEmpty() ? kRunning : r->stateBeforeStop);
            }
        };
        if (run.isRoot() || (run.orphan && run.orphanBus == Bus::System)) {
            if (run.hasLiveSession()) {
                run.session->stop(run.sessionIndex, QStringLiteral("KILL"));
            } else if (stopsOnSystemBus(run)) {
                systemd->killUnit(Bus::System, run.rec.rootScope, QStringLiteral("all"), SIGKILL, onReply, !automatic);
            }
            if (run.rec.kind == kKindElevatedTerminal && !run.rec.primaryUnit.isEmpty()) {
                systemd->killUnit(Bus::Session, run.rec.primaryUnit, QStringLiteral("all"), SIGKILL, [](bool, const QString &, const QString &) { });
            }
            return;
        }
        QStringList names;
        if (!run.rec.trackedUnit.isEmpty()) {
            names.append(run.rec.trackedUnit);
        }
        if (!run.rec.primaryUnit.isEmpty() && !names.contains(run.rec.primaryUnit)) {
            names.append(run.rec.primaryUnit);
        }
        for (int k : std::as_const(run.stepsActive)) {
            names.append(run.stepUnits.value(k - 1));
        }
        for (const QString &name : std::as_const(names)) {
            if (name.isEmpty()) {
                continue;
            }
            if (!run.rec.stopRequested) {
                // systemd starts a killed service with Restart= again unless a stop job is there; after
                // a Stop there is one already
                systemd->stopUnit(Bus::Session, name, [](bool, const QString &, const QString &) { });
            }
            const bool tracked = name == run.rec.trackedUnit;
            systemd->killUnit(Bus::Session, name, QStringLiteral("all"), SIGKILL,
                              tracked ? onReply : SystemdClient::Done([](bool, const QString &, const QString &) { }));
        }
    }

    // ---- root sessions, re-attach (defined further below) -------------------------------------

    void connectSession(RootSession *session, const QStringList &runIds);
    void sessionFinished(RootSession *session, const QStringList &runIds, RootSession::EndReason reason, const QString &detail);
    void startReattach();
    void onScanned(const QList<FoundRun> &found, int gen);
    void finishReattach(int gen);
    void addReattached(const RunPtr &run, const QString &state);
    void finaliseAway(const RunPtr &run, const Outcome::Mapped &m, qint64 endMs, bool holding);
    void reattachRecord(const FoundRun &f);
    void reattachOrphans();

    // re-attach state
    QList<FoundRun> scanned;
    QHash<QString, UnitState> listedSession, listedSystem;
    bool sessionListed = false, systemListed = false; // the manager answered: a unit that is not listed is gone
    int pendingListings = 0;
    bool reattachOverdue = false; // kReattachTimeoutMs passed
    bool reattachFinished = true;
    QSet<QString> matchedUnits; // wkeys that belong to a record or a row
    QStringList awayIds;
    int awayFailed = 0;

    // ---- start (defined after RunTracker::start) ----------------------------------------------

    void startUnit(const QString &runId, const UnitSpec &spec, StartDone done, bool retry);
    void ackLeftoverThenRetry(const QString &runId, const UnitSpec &spec, StartDone done, int attempt);

    // ---- polling -----------------------------------------------------------------------------

    void poll()
    {
        if (!systemd) {
            return;
        }
        const QList<RunPtr> rows = model->d->rows;
        QPointer<RunTracker> self(q);
        for (const RunPtr &runPtr : rows) {
            Run &run = *runPtr;
            if (run.state == kFinished || run.startPending || run.ackingLeftover) {
                continue;
            }
            const QString runId = run.rec.runId;
            if (!run.isRoot() && !(run.orphan && run.orphanBus == Bus::System)) {
                for (const QString &name : sessionUnits(run)) {
                    if (run.finalised && name != run.rec.primaryUnit) {
                        continue; // holding: only the window matters
                    }
                    systemd->getUnitState(Bus::Session, name, [this, self, runId, name](std::optional<UnitState> st) {
                        if (self) {
                            pollReply(runId, Bus::Session, name, st);
                        }
                    });
                }
                for (int k : std::as_const(run.stepsActive)) {
                    const QString name = run.stepUnits.value(k - 1);
                    systemd->getUnitState(Bus::Session, name, [this, self, runId, name](std::optional<UnitState> st) {
                        if (self) {
                            pollReply(runId, Bus::Session, name, st);
                        }
                    });
                }
            } else if (run.rec.kind == kKindElevatedTerminal && !run.rec.primaryUnit.isEmpty()) {
                const QString name = run.rec.primaryUnit;
                systemd->getUnitState(Bus::Session, name, [this, self, runId, name](std::optional<UnitState> st) {
                    if (self) {
                        pollReply(runId, Bus::Session, name, st);
                    }
                });
            }
            if ((run.isRoot() || run.orphan) && !run.hasLiveSession() && !run.rec.rootScope.isEmpty() && systemd->available(Bus::System)) {
                const QString name = run.rec.rootScope;
                systemd->getUnitState(Bus::System, name, [this, self, runId, name](std::optional<UnitState> st) {
                    if (self) {
                        pollReply(runId, Bus::System, name, st);
                    }
                });
            }
            pollFiles(runPtr);
            if (!run.finalised && logs) {
                enforceCaps(run.rec);
            }
        }
    }

    void pollReply(const QString &runId, Bus bus, const QString &name, const std::optional<UnitState> &st)
    {
        RunPtr run = find(runId);
        if (!run || run->state == kFinished) {
            return;
        }
        if (st && !st->answered) {
            return; // says nothing about the unit; the next poll asks again
        }
        const QString key = wkey(bus, name);
        if (st) {
            if (!st->controlGroup.isEmpty() && name == run->unitRole()) {
                run->processCount = countCgroupProcs(st->controlGroup);
                changed(*run);
            }
            onUnit(run, bus, name, &*st);
            return;
        }
        // A unit that is gone: only meaningful when we saw it before, or when it is the started primary
        // or the root scope (its name comes from the helper's STARTED).
        const bool knewIt = run->seen.contains(key) || (bus == Bus::Session && name == run->rec.primaryUnit && run->startedOk)
            || (bus == Bus::System && name == run->rec.rootScope);
        if (knewIt) {
            onUnit(run, bus, name, nullptr);
        }
    }

    void pollFiles(const RunPtr &runPtr)
    {
        Run &run = *runPtr;
        if (!run.terminalLike || run.finalised || run.rec.runDir.isEmpty()) {
            return;
        }
        if (run.state == kStarting && runFileExists(run.rec.runDir, "started")) {
            setState(run, kRunning);
        }
        if (run.isRoot()) {
            return;
        }
        const bool innerActive = run.innerSeen && run.units.contains(wkey(Bus::Session, run.rec.trackedUnit))
            && !isFinal(run.units.value(wkey(Bus::Session, run.rec.trackedUnit)));
        if (innerActive && run.rec.trackedUnit != run.rec.primaryUnit) {
            return;
        }
        if (auto rc = readStatus(run.rec.runDir)) {
            // launch.sh returned and no live inner state says otherwise: the program ended.
            if (run.rec.trackedUnit == run.rec.primaryUnit || !run.innerSeen || !innerActive) {
                const bool holding = run.outerActive && !run.outerEnded;
                finalise(runPtr, Outcome::fromStatusFile(*rc, run.rec.stopRequested, run.rec.killSent), 0, holding, false);
            }
        }
    }
};

// =============================================================================================
// RunTracker
// =============================================================================================

RunTracker::RunTracker(SystemdClient *systemd, LogStore *logs, HistoryStore *history, Notifier *notifier, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->systemd = systemd;
    d->logs = logs;
    d->history = history;
    d->notifier = notifier;
    d->model = new RunModel(this);
    d->pollTimer.setInterval(slbInterval(kPollMs));
    connect(&d->pollTimer, &QTimer::timeout, this, [this]() {
        d->poll();
    });
    d->coalesceTimer.setSingleShot(true);
    d->coalesceTimer.setInterval(slbInterval(kCoalesceMs));
    connect(&d->coalesceTimer, &QTimer::timeout, this, [this]() {
        d->flushKeys();
    });
    if (systemd) {
        connect(systemd, &SystemdClient::unitChanged, this, [this](SystemdClient::Bus bus, const SystemdClient::UnitState &st) {
            d->onUnitChanged(bus, st);
        });
        connect(systemd, &SystemdClient::unitRemoved, this, [this](SystemdClient::Bus bus, const QString &name) {
            d->onUnitRemoved(bus, name);
        });
        connect(systemd, &SystemdClient::availableChanged, this, [this]() {
            const bool now = d->systemd && d->systemd->available(SystemdClient::Bus::Session);
            const bool before = d->lastAvailable.value_or(!now);
            d->lastAvailable = now;
            if (now == before) {
                return;
            }
            Q_EMIT availableChanged();
            Q_EMIT errorTextChanged();
            if (now) {
                if (!d->token.isEmpty()) {
                    // re-attach again: rows already present are updated, not duplicated
                    QMetaObject::invokeMethod(this, [this]() { setToken(d->token); }, Qt::QueuedConnection);
                }
            } else {
                d->pollTimer.stop();
            }
        });
    }
}

RunTracker::~RunTracker()
{
    // Never stops runs (the re-attach finds them after a restart); only timers stop and watches end.
    d->pollTimer.stop();
    d->coalesceTimer.stop();
    if (d->systemd) {
        disconnect(d->systemd, nullptr, this, nullptr);
        const QStringList keys = d->watchOwner.keys();
        for (const QString &key : keys) {
            d->systemd->unwatchUnit(key.startsWith(QLatin1String("S:")) ? SystemdClient::Bus::System : SystemdClient::Bus::Session, key.mid(2));
        }
    }
    d->watchOwner.clear();
    for (const RunPtr &run : std::as_const(d->runs)) {
        if (run->session) {
            disconnect(run->session, nullptr, this, nullptr);
        }
    }
}

bool RunTracker::available() const
{
    return d->systemd && d->systemd->available(SystemdClient::Bus::Session);
}

QString RunTracker::errorText() const
{
    return available() ? QString() : codeText(QStringLiteral("R01"), {});
}

RunModel *RunTracker::model() const
{
    return d->model;
}

int RunTracker::runningCount() const
{
    int n = 0;
    for (const RunPtr &r : std::as_const(d->model->d->rows)) {
        if (r->state != kFinished) {
            ++n;
        }
    }
    return n;
}

int RunTracker::finishedCount() const
{
    return int(d->model->d->rows.size()) - runningCount();
}

bool RunTracker::reattached() const
{
    return d->reattachedFlag;
}

void RunTracker::setPaths(const Paths &paths)
{
    d->paths = paths;
}

void RunTracker::setXhostGuard(XhostGuard *guard)
{
    d->xhost = guard;
}

void RunTracker::setFinishedRunsKept(int n)
{
    d->finishedRunsKept = std::clamp(n, 0, 100000);
    d->trim();
}

void RunTracker::setKeyForItemId(KeyForItemId fn)
{
    d->keyForItemId = std::move(fn);
}

// ---------------------------------------------------------------------------------------------
// start
// ---------------------------------------------------------------------------------------------

namespace
{
void queueDone(QObject *ctx, RunTracker::StartDone done, bool ok, const QString &code, const QStringList &args)
{
    if (!done) {
        return;
    }
    QTimer::singleShot(0, ctx, [done, ok, code, args]() {
        done(ok, code, args);
    });
}
}

void RunTracker::start(const LaunchPlan &plan, const RunRecord &record, StartDone done)
{
    if (!available()) {
        queueDone(this, done, false, QStringLiteral("R01"), {});
        return;
    }
    if (runningCount() >= kMaxActiveRuns) {
        queueDone(this, done, false, QStringLiteral("R15"), {QString::number(kMaxActiveRuns)});
        return;
    }
    auto run = std::make_shared<Run>();
    run->rec = record;
    RunRecord &rec = run->rec;
    if (rec.token.isEmpty()) {
        rec.token = d->token;
    }
    if (rec.runId.isEmpty()) {
        rec.runId = plan.runId;
    }
    if (rec.runDir.isEmpty()) {
        rec.runDir = plan.runDir.isEmpty() ? d->paths.runDir(d->token, rec.runId) : plan.runDir;
    }
    if (rec.primaryUnit.isEmpty()) {
        rec.primaryUnit = plan.primary.name;
    }
    if (rec.trackedUnit.isEmpty()) {
        rec.trackedUnit = plan.trackedUnit.isEmpty() ? plan.primary.name : plan.trackedUnit;
    }
    if (rec.logPath.isEmpty()) {
        rec.logPath = plan.logPath;
    }
    if (rec.stepLogPaths.isEmpty()) {
        rec.stepLogPaths = plan.stepLogPaths;
    }
    if (rec.journalIdentifier.isEmpty()) {
        rec.journalIdentifier = plan.journalIdentifier;
    }
    if (rec.chainUnitPattern.isEmpty() && !plan.stepUnitPattern.isEmpty()) {
        rec.chainUnitPattern = plan.stepUnitPattern.constFirst();
    }
    if (rec.startMs == 0) {
        rec.startMs = nowMs();
    }
    if (rec.kind.isEmpty()) {
        rec.kind = plan.kind == LaunchPlan::Kind::Terminal ? kKindTerminal : plan.kind == LaunchPlan::Kind::Chain ? kKindChain : kKindUnit;
    }
    const bool terminalPlan = plan.kind == LaunchPlan::Kind::Terminal || plan.kind == LaunchPlan::Kind::ElevatedTerminal || !plan.outerUnit.isEmpty()
        || rec.kind == kKindTerminal;
    run->terminalLike = terminalPlan;

    // run directory, its files, run.json
    QString error;
    if (!makeRunDir(d->paths.runtimeBase, rec.runDir, &error)) {
        queueDone(this, done, false, QStringLiteral("R03"), {rec.runDir, error});
        return;
    }
    QList<FileToWrite> files = plan.runDirFiles;
    if (terminalPlan) {
        files.append(Terminals::holdMessageFiles());
    }
    QSet<QString> written;
    for (const FileToWrite &f : std::as_const(files)) {
        if (written.contains(f.name)) {
            continue;
        }
        written.insert(f.name);
        if (!writeNewFile(rec.runDir, f.name, f.content, f.mode, &error)) {
            d->removeRunDir(rec.runDir);
            queueDone(this, done, false, QStringLiteral("R03"), {rec.runDir, error});
            return;
        }
    }
    if (!writeFileAtomic(rec.runDir + QStringLiteral("/run.json"), QJsonDocument(recordToJson(rec)).toJson(QJsonDocument::Compact), 0600)) {
        d->removeRunDir(rec.runDir);
        queueDone(this, done, false, QStringLiteral("R03"), {rec.runDir, QStringLiteral("run.json")});
        return;
    }
    for (const QString &dir : plan.neededDirs) {
        if (!makeMissingDirs(dir)) {
            d->removeRunDir(rec.runDir);
            queueDone(this, done, false, QStringLiteral("R22"), {dir, errnoText(errno)});
            return;
        }
    }
    // chain steps log into their own items' log directories, which systemd does not create
    if (rec.kind == kKindChain && !d->paths.stateBase.isEmpty()) {
        for (const QString &stepKey : std::as_const(rec.stepKeys)) {
            const QString id = UnitNames::itemId(stepKey);
            if (!id.isEmpty()) {
                QString ignored;
                ensurePrivateDir(d->paths.stateBase, false, &ignored);
                ensurePrivateDir(d->paths.stateDir(d->token), false, &ignored);
                ensurePrivateDir(d->paths.stateDir(d->token) + QStringLiteral("/logs"), false, &ignored);
                ensurePrivateDir(d->paths.logDir(d->token, id), false, &ignored);
            }
        }
    }
    // the log file with its header, before the unit starts
    if (!plan.logPath.isEmpty() && d->logs) {
        QString logError;
        if (!d->logs->beginRun(plan, rec, &logError)) {
            d->removeRunDir(rec.runDir);
            queueDone(this, done, false, QStringLiteral("R04"), {plan.logPath, logError});
            return;
        }
    }
    // the row first
    run->state = kStarting;
    d->computeStepUnits(*run);
    run->startPending = true;
    d->insertRow(run);
    Q_EMIT runAdded(rec.runId, rec.itemKey);
    d->touchKeys(*run);
    // watch every unit before the start
    d->watchRun(*run);
    d->startUnit(run->rec.runId, plan.primary, done, false);
}

// The D-Bus start and its reply; `retry` marks the one retry after a leftover single instance.
void RunTracker::Private::startUnit(const QString &runId, const UnitSpec &spec, StartDone done, bool retry)
{
    QPointer<RunTracker> self(q);
    systemd->startTransientUnit(spec, [this, self, runId, spec, done, retry](bool ok, const QString &errorName, const QString &message) {
        if (!self) {
            return;
        }
        RunPtr runPtr = find(runId);
        if (!runPtr) {
            if (done) {
                done(false, QStringLiteral("R02"), {errorName, message});
            }
            return;
        }
        Run &run = *runPtr;
        run.startPending = false;
        run.ackingLeftover = false;
        if (ok) {
            run.startedOk = true;
            if (run.stopAfterStart) {
                run.stopAfterStart = false;
                // stop on the next turn: the unit is loaded by then (the reply may precede its first state)
                QTimer::singleShot(0, q, [this, self, runId]() {
                    RunPtr r = self ? find(runId) : RunPtr();
                    if (r && r->state != kFinished) {
                        sendStop(r);
                    }
                });
            }
            if (done) {
                done(true, QString(), {});
            }
            return;
        }
        if (errorName == kUnitExists && !run.rec.singleInstance.isEmpty() && !retry) {
            // another active row owns the unit → R05; else a finished leftover: acknowledge and retry once
            bool owned = false;
            for (const RunPtr &other : std::as_const(model->d->rows)) {
                if (other.get() != &run && other->state != kFinished
                    && (other->rec.primaryUnit == spec.name || other->rec.trackedUnit == spec.name)) {
                    owned = true;
                    break;
                }
            }
            if (owned) {
                const QString dir = run.rec.runDir;
                const QString name = run.rec.itemName;
                removeRow(runId);
                removeRunDir(dir);
                if (done) {
                    done(false, QStringLiteral("R05"), {name});
                }
                return;
            }
            run.ackingLeftover = true;
            run.startPending = true;
            ackLeftoverThenRetry(runId, spec, done, 0);
            return;
        }
        // any other error: the row stays, finished/startFailed with the R02 text
        run.errorText = codeText(QStringLiteral("R02"), {errorName, message});
        Outcome::Mapped m;
        m.outcome = QStringLiteral("startFailed");
        m.detail = errorName;
        finalise(runPtr, m, 0, false, false);
        if (done) {
            done(false, QStringLiteral("R02"), {errorName, message});
        }
    });
}

void RunTracker::Private::ackLeftoverThenRetry(const QString &runId, const UnitSpec &spec, StartDone done, int attempt)
{
    QPointer<RunTracker> self(q);
    auto retryWhenGone = [this, self, runId, spec, done, attempt]() {
        if (!self || !systemd) {
            return;
        }
        systemd->getUnitState(Bus::Session, spec.name, [this, self, runId, spec, done, attempt](std::optional<UnitState> st) {
            if (!self || !find(runId)) {
                return;
            }
            if (st && st->loaded && attempt < 20) {
                QTimer::singleShot(slbInterval(100), q, [this, self, runId, spec, done, attempt]() {
                    if (self && find(runId)) {
                        ackLeftoverThenRetry(runId, spec, done, attempt + 1);
                    }
                });
                return;
            }
            startUnit(runId, spec, done, true);
        });
    };
    if (attempt == 0) {
        // acknowledge the leftover; the new row keeps its watch on the name and ignores its events meanwhile
        systemd->resetFailedUnit(Bus::Session, spec.name, [this, self, spec, retryWhenGone](bool, const QString &, const QString &) {
            if (!self || !systemd) {
                return;
            }
            systemd->stopUnit(Bus::Session, spec.name, [retryWhenGone](bool, const QString &, const QString &) {
                retryWhenGone();
            });
        });
    } else {
        retryWhenGone();
    }
}

// ---------------------------------------------------------------------------------------------
// startElevated
// ---------------------------------------------------------------------------------------------

void RunTracker::startElevated(const QList<LaunchPlan> &plans, const QList<RunRecord> &records, RootSession *session, RootSession::RunPolicy policy,
                               StartDone done)
{
    // A refused start registers no run, so nothing would release the xhost grants acquired for it
    // at a run's end: they go back here.
    auto releaseGrants = [this, plans, records]() {
        for (qsizetype i = 0; i < records.size(); ++i) {
            RunRecord rec = records.at(i);
            if (!rec.xhost) {
                continue;
            }
            if (rec.runId.isEmpty() && i < plans.size()) {
                rec.runId = plans.at(i).runId;
            }
            d->releaseXhost(rec);
        }
    };
    if (!session) {
        releaseGrants();
        queueDone(this, done, false, QStringLiteral("R08"), {}); // no session: nothing the user can act on
        return;
    }
    session->setParent(this); // RunTracker owns the session from here on
    const qsizetype n = std::min(plans.size(), records.size());
    auto refuse = [this, session, done, releaseGrants](const QString &code, const QStringList &args) {
        session->abort();
        session->deleteLater();
        releaseGrants();
        queueDone(this, done, false, code, args);
    };
    if (!available()) {
        refuse(QStringLiteral("R01"), {});
        return;
    }
    if (n == 0) {
        refuse(QStringLiteral("R08"), {});
        return;
    }
    if (runningCount() + n > kMaxActiveRuns) {
        refuse(QStringLiteral("R15"), {QString::number(kMaxActiveRuns)});
        return;
    }
    const bool tty = plans.constFirst().kind == LaunchPlan::Kind::ElevatedTerminal;
    QList<RunPtr> created;
    QStringList dirs;
    for (qsizetype i = 0; i < n; ++i) {
        const LaunchPlan &plan = plans.at(i);
        auto run = std::make_shared<Run>();
        run->rec = records.at(i);
        RunRecord &rec = run->rec;
        rec.root = true;
        if (rec.token.isEmpty()) {
            rec.token = d->token;
        }
        if (rec.runId.isEmpty()) {
            rec.runId = plan.runId;
        }
        if (rec.kind.isEmpty()) {
            rec.kind = plan.kind == LaunchPlan::Kind::ElevatedTerminal ? kKindElevatedTerminal : kKindElevated;
        }
        if (rec.runDir.isEmpty()) {
            rec.runDir = plan.runDir.isEmpty() ? d->paths.runDir(d->token, rec.runId) : plan.runDir;
        }
        if (rec.primaryUnit.isEmpty()) {
            rec.primaryUnit = plan.primary.name;
        }
        if (rec.logPath.isEmpty()) {
            rec.logPath = plan.logPath;
        }
        if (rec.startMs == 0) {
            rec.startMs = nowMs();
        }
        run->terminalLike = plan.kind == LaunchPlan::Kind::ElevatedTerminal;
        QString error;
        QString code;
        QStringList args;
        if (!makeRunDir(d->paths.runtimeBase, rec.runDir, &error)) {
            code = QStringLiteral("R03");
            args = {rec.runDir, error};
        } else {
            dirs.append(rec.runDir);
            QList<FileToWrite> files = plan.runDirFiles;
            if (run->terminalLike) {
                files.append(Terminals::holdMessageFiles());
            }
            QSet<QString> written;
            for (const FileToWrite &f : std::as_const(files)) {
                if (written.contains(f.name)) {
                    continue;
                }
                written.insert(f.name);
                if (!writeNewFile(rec.runDir, f.name, f.content, f.mode, &error)) {
                    code = QStringLiteral("R03");
                    args = {rec.runDir, error};
                    break;
                }
            }
            if (code.isEmpty()
                && !writeFileAtomic(rec.runDir + QStringLiteral("/run.json"), QJsonDocument(recordToJson(rec)).toJson(QJsonDocument::Compact), 0600)) {
                code = QStringLiteral("R03");
                args = {rec.runDir, QStringLiteral("run.json")};
            }
            if (code.isEmpty() && !plan.logPath.isEmpty() && d->logs) {
                QString logError;
                if (!d->logs->beginRun(plan, rec, &logError)) {
                    code = QStringLiteral("R04");
                    args = {plan.logPath, logError};
                }
            }
        }
        if (!code.isEmpty()) {
            for (const QString &dir : std::as_const(dirs)) {
                d->removeRunDir(dir);
            }
            refuse(code, args);
            return;
        }
        run->state = kAuthorizing;
        run->session = session;
        run->sessionIndex = int(i);
        created.append(run);
    }
    QStringList runIds;
    for (const RunPtr &run : std::as_const(created)) {
        runIds.append(run->rec.runId);
        d->insertRow(run);
        Q_EMIT runAdded(run->rec.runId, run->rec.itemKey);
        d->touchKeys(*run);
    }
    d->connectSession(session, runIds); // before start
    if (!tty) {
        session->start(policy);
        queueDone(this, done, true, QString(), {});
        return;
    }
    // ElevatedTerminal: socket first, then the outer terminal unit (watched before its start)
    session->listenOnly(policy);
    RunPtr run = created.constFirst();
    d->watch(*run, SystemdClient::Bus::Session, run->rec.primaryUnit);
    run->startPending = true;
    const QString runId = run->rec.runId;
    QPointer<RunTracker> self(this);
    QPointer<RootSession> guard(session);
    d->systemd->startTransientUnit(plans.constFirst().primary, [this, self, guard, runId, done](bool ok, const QString &errorName, const QString &message) {
        if (!self) {
            return;
        }
        RunPtr r = d->find(runId);
        if (r) {
            r->startPending = false;
            r->startedOk = ok;
        }
        if (ok) {
            if (r && r->stopAfterStart) {
                r->stopAfterStart = false;
                QTimer::singleShot(0, this, [this, self, runId]() {
                    RunPtr again = self ? d->find(runId) : RunPtr();
                    if (again && again->state != kFinished) {
                        d->sendStop(again);
                    }
                });
            }
            if (done) {
                done(true, QString(), {});
            }
            return;
        }
        if (r) {
            r->errorText = codeText(QStringLiteral("R02"), {errorName, message});
            Outcome::Mapped m;
            m.outcome = QStringLiteral("startFailed");
            m.detail = errorName;
            d->finalise(r, m, 0, false, false);
        }
        if (guard) {
            guard->abort();
        }
        if (done) {
            done(false, QStringLiteral("R02"), {errorName, message});
        }
    });
}

void RunTracker::Private::connectSession(RootSession *session, const QStringList &runIds)
{
    auto runAt = [this, runIds](int i) -> RunPtr {
        if (i < 0 || i >= runIds.size()) {
            return {};
        }
        return find(runIds.at(i));
    };
    QObject::connect(session, &RootSession::authenticated, q, [this, runIds](const QString &) {
        for (const QString &id : runIds) {
            if (RunPtr r = find(id)) {
                r->authenticated = true;
                if (r->state == kAuthorizing) {
                    setState(*r, kStarting);
                }
            }
        }
    });
    QObject::connect(session, &RootSession::checkResult, q, [this, runAt](int i, const QString &verdict, const QString &code, const QString &detail) {
        RunPtr r = runAt(i);
        if (!r || r->finalised) {
            return;
        }
        if (verdict == QLatin1String("refuse")) {
            // A passwordless start that is not (or no longer) approved opens the
            // approval in the Launcher; that dialog is the one message: no notification, and a
            // terminal that shows the refusal is closed instead of waiting for Enter
            const bool approval = r->rec.offersApproval && (code == QLatin1String("S44") || code == QLatin1String("S45"));
            if (approval && r->terminalLike) {
                closeRefusedTerminal(*r);
            }
            Outcome::Mapped m;
            m.outcome = QStringLiteral("refused");
            m.detail = code;
            finalise(r, m, 0, false, false, true);
            if (notifier && !approval) {
                notifier->safetyRefused(r->rec, code, detail);
            }
        } else if (verdict == QLatin1String("warn")) {
            if (!r->detail.split(QLatin1Char(' '), Qt::SkipEmptyParts).contains(code)) {
                r->detail = r->detail.isEmpty() ? code : r->detail + QLatin1Char(' ') + code;
            }
            changed(*r);
        }
    });
    QObject::connect(session, &RootSession::itemStarted, q, [this, runAt](int i, const QString &scopeName, quint32 pid) {
        RunPtr r = runAt(i);
        if (!r || r->finalised) {
            return;
        }
        r->authenticated = true;
        r->rec.rootScope = scopeName;
        r->mainPid = pid;
        persist(*r);
        if (!scopeName.isEmpty()) {
            watch(*r, Bus::System, scopeName); // secondary source
        }
        changed(*r);
        if (r->state != kStopping) {
            setState(*r, kRunning);
        }
    });
    QObject::connect(session, &RootSession::itemOutput, q, [this, runAt](int i, int, const QByteArray &bytes) {
        RunPtr r = runAt(i);
        if (r && logs && !r->rec.logPath.isEmpty()) {
            logs->append(r->rec.logPath, bytes);
        }
    });
    QObject::connect(session, &RootSession::itemExited, q, [this, runAt](int i, const QString &how, int value) {
        RunPtr r = runAt(i);
        if (!r || r->finalised) {
            return;
        }
        if (how == QLatin1String("lost")) {
            // an event, not an outcome — follow the scope on the system bus from now on
            r->sessionLost = true;
            r->errorText = codeText(QStringLiteral("R18"), {});
            changed(*r);
            if (r->rec.rootScope.isEmpty()) {
                Outcome::Mapped m;
                m.outcome = QStringLiteral("unknown");
                m.detail = QStringLiteral("lost-before-start");
                finalise(r, m, 0, false, false);
            } else {
                watch(*r, Bus::System, r->rec.rootScope);
            }
            return;
        }
        const bool holding = r->rec.kind == kKindElevatedTerminal && r->outerActive && !r->outerEnded;
        finalise(r, Outcome::fromHelperExit(how, value, r->rec.stopRequested, r->rec.killSent), 0, holding, false);
    });
    QPointer<RootSession> guard(session);
    QObject::connect(session, &RootSession::finished, q, [this, guard, runIds](RootSession::EndReason reason, const QString &detail) {
        sessionFinished(guard.data(), runIds, reason, detail);
    });
}

void RunTracker::Private::sessionFinished(RootSession *session, const QStringList &runIds, RootSession::EndReason reason, const QString &detail)
{
    bool authenticated = false;
    for (const QString &id : runIds) {
        if (RunPtr r = find(id)) {
            authenticated = authenticated || r->authenticated;
        }
    }
    for (const QString &id : runIds) {
        RunPtr r = find(id);
        if (!r) {
            continue;
        }
        if (r->session == session) {
            r->session = nullptr;
        }
        if (r->finalised) {
            continue;
        }
        if (!authenticated) {
            Outcome::Mapped m;
            switch (reason) {
            case RootSession::EndReason::Cancelled:
            case RootSession::EndReason::Aborted:
            case RootSession::EndReason::Completed:
                m.outcome = QStringLiteral("cancelled");
                break;
            case RootSession::EndReason::Denied:
                m.outcome = QStringLiteral("denied");
                m.detail = detail.left(200);
                if (r->rec.method == QLatin1String("sudo-nopasswd")) {
                    // sudo -n asked nothing; the detail is the whole sentence (what to do, then
                    // sudo's own line), never "<method id> could not authorise the run"
                    r->errorText = RootSession::endReasonText(reason, detail.left(400), r->rec.method);
                } else {
                    r->errorText = codeText(QStringLiteral("R07"), {RootSession::methodLabel(r->rec.method), detail.left(200)});
                }
                break;
            case RootSession::EndReason::ElevatorFailed:
                m.outcome = QStringLiteral("startFailed");
                m.detail = detail.left(200);
                r->errorText = codeText(QStringLiteral("R07"), {RootSession::methodLabel(r->rec.method), detail.left(200)});
                break;
            case RootSession::EndReason::HelperError:
            case RootSession::EndReason::ProtocolError:
                m.outcome = QStringLiteral("startFailed");
                m.detail = detail.left(200);
                r->errorText = RootSession::endReasonText(reason, detail.left(200)); // not the enum's internal name
                break;
            }
            finalise(r, m, 0, false, false);
            continue;
        }
        // after HELLO: items without EXIT continue on the system bus, or never started
        r->sessionLost = true;
        if (r->rec.rootScope.isEmpty()) {
            Outcome::Mapped m;
            m.outcome = r->state == kStopping ? QStringLiteral("stopped") : QStringLiteral("unknown");
            m.detail = QStringLiteral("lost-before-start");
            finalise(r, m, 0, false, false);
        } else {
            if (r->errorText.isEmpty()) {
                r->errorText = codeText(QStringLiteral("R18"), {});
            }
            watch(*r, Bus::System, r->rec.rootScope);
            changed(*r);
        }
    }
    if (session) {
        session->deleteLater();
    }
}

// ---------------------------------------------------------------------------------------------
// re-attach
// ---------------------------------------------------------------------------------------------

namespace
{
QList<FoundRun> scanRunDirs(const QString &runsDir, const QString &token)
{
    QList<FoundRun> found;
    if (runsDir.isEmpty()) {
        return found;
    }
    QDir dir(runsDir);
    const QFileInfoList entries = dir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks | QDir::Hidden, QDir::Time);
    const qint64 now = nowMs();
    int taken = 0;
    for (const QFileInfo &fi : entries) {
        if (taken >= kMaxReattachDirs) {
            break;
        }
        ++taken;
        const QString path = fi.absoluteFilePath();
        std::optional<RunRecord> rec;
        if (auto doc = readJsonFile(path + QStringLiteral("/run.json"), 1024 * 1024)) {
            rec = recordFromJson(doc->object());
        }
        if (!rec || rec->token != token) {
            const bool readable = rec.has_value();
            if (!readable && fi.lastModified().toMSecsSinceEpoch() < now - kStaleDirMs) {
                QDir(path).removeRecursively();
            }
            continue;
        }
        FoundRun f;
        f.dir = path;
        f.rec = *rec;
        if (f.rec.runDir.isEmpty() || QDir::cleanPath(f.rec.runDir) != QDir::cleanPath(path)) {
            f.rec.runDir = path;
        }
        if (auto fin = readJsonFile(path + QStringLiteral("/final.json"), 64 * 1024)) {
            f.hasFinal = true;
            f.final = fin->object();
        }
        found.append(f);
    }
    return found;
}
}

void RunTracker::Private::startReattach()
{
    const int gen = ++reattachGeneration;
    reattachFinished = false;
    const QString runsDir = paths.runtimeBase.isEmpty() || token.isEmpty() ? QString() : paths.runsDir(token);
    const QString tok = token;
    auto *watcher = new QFutureWatcher<QList<FoundRun>>(q);
    QObject::connect(watcher, &QFutureWatcher<QList<FoundRun>>::finished, q, [this, watcher, gen]() {
        const QList<FoundRun> found = watcher->result();
        watcher->deleteLater();
        if (gen == reattachGeneration) {
            onScanned(found, gen);
        }
    });
    watcher->setFuture(QtConcurrent::run(SLB::workerPool(), [runsDir, tok]() {
        return scanRunDirs(runsDir, tok);
    }));
}

void RunTracker::Private::onScanned(const QList<FoundRun> &found, int gen)
{
    if (systemd && !systemd->available(Bus::Session)) {
        // Without the user manager nothing can be matched: finalising now would call every live run
        // "unknown". The re-attach runs again when the manager becomes available (availableChanged).
        reattachFinished = true;
        return;
    }
    scanned = found;
    listedSession.clear();
    listedSystem.clear();
    sessionListed = !systemd;
    systemListed = false;
    pendingListings = 0;
    reattachOverdue = false;
    QPointer<RunTracker> self(q);
    if (!systemd) {
        finishReattach(gen);
        return;
    }
    auto list = [this, self, gen](Bus bus, const QStringList &patterns) {
        ++pendingListings;
        systemd->listUnits(bus, patterns, [this, self, gen, bus](const QList<UnitState> &units) {
            if (!self || gen != reattachGeneration || reattachFinished) {
                return;
            }
            bool answered = true;
            for (const UnitState &u : units) {
                answered = answered && u.answered;
                if (!u.name.isEmpty()) {
                    (bus == Bus::Session ? listedSession : listedSystem).insert(u.name, u);
                }
            }
            (bus == Bus::Session ? sessionListed : systemListed) = answered;
            if (--pendingListings == 0 || (reattachOverdue && bus == Bus::Session)) {
                finishReattach(gen);
            }
        });
    };
    const QString userPattern = UnitNames::userPattern(token);
    if (userPattern.isEmpty()) {
        sessionListed = true; // no name of ours to look for
    } else {
        list(Bus::Session, {userPattern});
    }
    // The system bus is listed without asking available() first: this is its first use, so available()
    // does not know the manager yet and says false.
    QSet<QString> users;
    for (const FoundRun &f : found) {
        if (!f.rec.unitUser.isEmpty()) {
            users.insert(f.rec.unitUser);
        }
    }
    const QString own = ownUnitUser();
    if (!own.isEmpty()) {
        users.insert(own);
    }
    QStringList patterns;
    for (const QString &u : std::as_const(users)) {
        const QString pattern = UnitNames::rootPattern(u, token);
        if (!pattern.isEmpty()) {
            patterns.append(pattern);
        }
    }
    patterns.sort();
    if (!patterns.isEmpty()) {
        list(Bus::System, patterns);
    }
    if (pendingListings == 0) {
        finishReattach(gen);
        return;
    }
    QTimer::singleShot(slbInterval(kReattachTimeoutMs), q, [this, self, gen]() {
        if (!self || gen != reattachGeneration || reattachFinished) {
            return;
        }
        // continue with what arrived, but never without the session listing: its reply (or
        // its error) comes for certain, and without it every run would look ended
        reattachOverdue = true;
        if (sessionListed) {
            finishReattach(gen);
        }
    });
}

void RunTracker::Private::addReattached(const RunPtr &run, const QString &state)
{
    run->state = state;
    insertRow(run);
    watchRun(*run);
    Q_EMIT q->runAdded(run->rec.runId, run->rec.itemKey);
    touchKeys(*run);
    if (logs) {
        enforceCaps(run->rec);
    }
    if (run->rec.stopRequested && state != kAuthorizing && stopsOnSystemBus(*run)) {
        // An administrator run whose Stop was pending when the widget went away. Going on with it
        // here would ask for the password for a SIGKILL nobody asked for now, perhaps
        // without the normal stop ever having been authorised, and again at every later start
        // while it stays unanswered. Nothing is sent (only what the user does may open that
        // dialog, as in doKill): a run that is ending keeps counting as stopped by the user, any
        // other runs as before, and Stop asks again when the user does.
        if (state == kStopping) {
            run->stateBeforeStop = kRunning;
        } else {
            run->rec.stopRequested = false;
            run->rec.stopRequestedMs = 0;
            run->rec.killSent = false;
            persist(*run);
            changed(*run);
        }
        return;
    }
    if (run->rec.stopRequested && state != kAuthorizing) {
        run->stateBeforeStop = state == kStopping ? kRunning : state;
        setState(*run, kStopping);
        const qint64 deadline = run->rec.stopRequestedMs + qint64(std::clamp(run->rec.stopTimeoutSec, 1, 600)) * 1000;
        if (run->rec.killSent || deadline <= nowMs()) {
            doKill(run, true); // overdue stop
        } else {
            const int gen = ++run->stopGeneration;
            const QString runId = run->rec.runId;
            QTimer::singleShot(slbInterval(int(deadline - nowMs())), q, [this, runId, gen]() {
                RunPtr r = find(runId);
                if (r && r->stopGeneration == gen && r->state != kFinished) {
                    doKill(r, true);
                }
            });
        }
    }
}

void RunTracker::Private::finaliseAway(const RunPtr &run, const Outcome::Mapped &m, qint64 endMs, bool holding)
{
    run->state = kStarting;
    insertRow(run);
    watchRun(*run);
    finalise(run, m, endMs, holding, true);
    if (run->rec.notify == QLatin1String("never")) {
        return;
    }
    awayIds.append(run->rec.runId);
    if (Outcome::isFailure(run->outcome)) {
        ++awayFailed;
    }
}

void RunTracker::Private::reattachRecord(const FoundRun &f)
{
    auto run = std::make_shared<Run>();
    run->rec = f.rec;
    run->reattached = true;
    RunRecord &rec = run->rec;
    if (rec.kind == kKindChain && QFileInfo::exists(rec.runDir + QStringLiteral("/hold"))) {
        run->terminalLike = true;
    } else {
        run->terminalLike = rec.kind == kKindTerminal || rec.kind == kKindElevatedTerminal;
    }
    computeStepUnits(*run);
    // seed the unit cache from the listings
    auto seed = [&](Bus bus, const QString &name) -> std::optional<UnitState> {
        if (name.isEmpty()) {
            return std::nullopt;
        }
        const QHash<QString, UnitState> &listed = bus == Bus::Session ? listedSession : listedSystem;
        matchedUnits.insert(wkey(bus, name));
        const auto it = listed.constFind(name);
        if (it == listed.constEnd()) {
            return std::nullopt;
        }
        run->units.insert(wkey(bus, name), *it);
        run->seen.insert(wkey(bus, name));
        return *it;
    };
    const std::optional<UnitState> primary = seed(Bus::Session, rec.primaryUnit);
    const std::optional<UnitState> tracked = run->isRoot() ? std::nullopt : seed(Bus::Session, rec.trackedUnit);
    QList<std::optional<UnitState>> steps;
    for (const QString &name : std::as_const(run->stepUnits)) {
        steps.append(seed(Bus::Session, name));
    }
    const std::optional<UnitState> scope = run->isRoot() ? seed(Bus::System, rec.rootScope) : std::nullopt;

    auto alive = [](const std::optional<UnitState> &st) {
        return st && !isFinal(*st) && st->activeState != QLatin1String("inactive");
    };

    // already finalised
    if (f.hasFinal) {
        run->outcome = f.final.value(QStringLiteral("outcome")).toString();
        run->exitCode = f.final.value(QStringLiteral("exitCode")).toInt(-1);
        run->signal = f.final.value(QStringLiteral("signal")).toInt(0);
        run->endMs = qint64(f.final.value(QStringLiteral("endMs")).toDouble());
        run->detail = f.final.value(QStringLiteral("detail")).toString();
        run->mainExited = f.final.value(QStringLiteral("mainExited")).toBool();
        run->notified = f.final.value(QStringLiteral("notified")).toBool();
        run->finalised = true;
        const bool holding = run->terminalLike && alive(primary) && rec.primaryUnit != rec.trackedUnit;
        run->state = holding ? kHolding : kFinished;
        insertRow(run);
        if (holding) {
            run->outerActive = true;
            watch(*run, Bus::Session, rec.primaryUnit);
        }
        if (systemd) {
            for (auto it = run->units.constBegin(); it != run->units.constEnd(); ++it) {
                if (it.key().startsWith(QLatin1String("U:")) && isFinal(*it) && it->activeState != QLatin1String("inactive")) {
                    acknowledge(Bus::Session, it.key().mid(2), rec.runId, {});
                }
            }
        }
        return;
    }

    // no final.json
    if (run->isRoot()) {
        run->outerActive = alive(primary);
        if (rec.rootScope.isEmpty()) {
            if (rec.kind == kKindElevatedTerminal && alive(primary)) {
                run->rootAwaitingOuter = true; // finalises when the still-open terminal ends
                addReattached(run, kAuthorizing);
                return;
            }
            Outcome::Mapped m;
            m.outcome = QStringLiteral("cancelled");
            m.detail = QStringLiteral("widget-restarted-before-start");
            finaliseAway(run, m, 0, false);
            return;
        }
        if (!scope && !systemListed) {
            addReattached(run, kRunning); // not looked up: the poll finds out; processCount stays -1 until then
            return;
        }
        if (alive(scope)) {
            if (!scope->controlGroup.isEmpty()) {
                run->processCount = countCgroupProcs(scope->controlGroup);
            }
            addReattached(run, scope->activeState == QLatin1String("deactivating") ? kStopping : kRunning);
            return;
        }
        Outcome::Mapped m;
        m.outcome = QStringLiteral("unknown");
        m.detail = QStringLiteral("root-ended-while-away");
        finaliseAway(run, m, scope ? endFrom(*scope) : 0, run->outerActive);
        return;
    }

    if (run->terminalLike && rec.kind != kKindChain) {
        run->outerActive = alive(primary);
        if (run->outerActive) {
            run->outerActiveMs = nowMs();
        }
        if (alive(tracked)) {
            run->innerSeen = true;
            updateMainProcess(*run, *tracked);
            addReattached(run, tracked->activeState == QLatin1String("deactivating") ? kStopping : kRunning);
            return;
        }
        if (tracked && tracked->execMainCode != 0) {
            run->innerSeen = true;
            finaliseAway(run, Outcome::fromUnit(*tracked, rec.stopRequested, rec.killSent), endFrom(*tracked), run->outerActive);
            return;
        }
        if (auto rc = readStatus(rec.runDir)) {
            finaliseAway(run, Outcome::fromStatusFile(*rc, rec.stopRequested, rec.killSent), 0, run->outerActive);
            return;
        }
        if (run->outerActive) {
            addReattached(run, runFileExists(rec.runDir, "started") ? kRunning : kStarting);
            armTerminalStartTimer(run);
            return;
        }
        Outcome::Mapped m;
        m.outcome = runFileExists(rec.runDir, "closed") ? QStringLiteral("closed") : QStringLiteral("unknown");
        finaliseAway(run, m, 0, false);
        return;
    }

    if (run->terminalLike) { // chain in a terminal window: the outer unit is the tracked one
        if (alive(primary)) {
            run->outerActive = true;
            if (auto rc = readStatus(rec.runDir)) {
                finaliseAway(run, Outcome::fromStatusFile(*rc, rec.stopRequested, rec.killSent), 0, false);
                return;
            }
            addReattached(run, kRunning);
            return;
        }
        Outcome::Mapped m;
        if (auto rc = readStatus(rec.runDir)) {
            m = Outcome::fromStatusFile(*rc, rec.stopRequested, rec.killSent);
        } else {
            m.outcome = runFileExists(rec.runDir, "closed") ? QStringLiteral("closed") : QStringLiteral("unknown");
        }
        finaliseAway(run, m, 0, false);
        return;
    }

    // UserUnit and background chains
    const std::optional<UnitState> &main = tracked;
    if (alive(main)) {
        for (int k = 1; k <= steps.size(); ++k) {
            if (alive(steps.at(k - 1))) {
                run->stepsActive.insert(k);
                run->step = k;
                if (steps.at(k - 1)->activeEnterUSec) {
                    run->stepStartMs.insert(k, qint64(steps.at(k - 1)->activeEnterUSec / 1000));
                }
            }
        }
        if (rec.kind == kKindChain) {
            // steps that ended while the widget was away
            const QList<StepLine> lines = readSteps(rec.runDir);
            for (const StepLine &line : lines) {
                if (line.k >= 1 && line.k <= rec.stepKeys.size() && !run->stepsActive.contains(line.k)) {
                    recordStep(*run, line.k, stepOutcome(line, *run), line.startMs, line.endMs, true);
                }
            }
        }
        updateMainProcess(*run, *main);
        QString state = kRunning;
        if (main->activeState == QLatin1String("deactivating")) {
            state = kStopping;
        } else if (main->activeState == QLatin1String("activating") && main->subState != QLatin1String("auto-restart")) {
            state = kStarting;
        }
        if (main->subState == QLatin1String("auto-restart")) {
            run->detail = QStringLiteral("restarting");
        }
        addReattached(run, state);
        return;
    }
    if (main && (isFinal(*main) || main->execMainCode != 0)) {
        finaliseAway(run, Outcome::fromUnit(*main, rec.stopRequested, rec.killSent), endFrom(*main), false);
        return;
    }
    Outcome::Mapped m;
    m.outcome = QStringLiteral("unknown");
    if (rec.kind == kKindChain) {
        const QList<StepLine> lines = readSteps(rec.runDir);
        int lastFail = 0;
        bool stopped = false;
        int done = 0;
        for (const StepLine &line : lines) {
            ++done;
            if (line.stopped) {
                stopped = true;
            } else if (line.rc != 0) {
                lastFail = line.rc;
            }
        }
        if (stopped) {
            m.outcome = QStringLiteral("stopped");
        } else if (lastFail != 0) {
            m = Outcome::fromStatusFile(lastFail, rec.stopRequested, rec.killSent);
        } else if (done > 0 && done >= rec.stepKeys.size()) {
            m.outcome = QStringLiteral("success");
            m.exitCode = 0;
        }
    }
    finaliseAway(run, m, 0, false);
}

void RunTracker::Private::reattachOrphans()
{
    struct Orphan {
        RunPtr run;
        QString main;
    };
    QHash<QString, Orphan> orphans;
    auto consider = [&](Bus bus, const UnitState &st) {
        const QString key = wkey(bus, st.name);
        if (matchedUnits.contains(key) || watchOwner.contains(key)) {
            return;
        }
        const std::optional<UnitNames::Parsed> parsed = UnitNames::parse(st.name);
        if (!parsed || parsed->type == UnitNames::Parsed::Type::Login || parsed->token != token) {
            return; // login units are LoginManager's
        }
        if (parsed->instance == QLatin1String("login") || parsed->instance.startsWith(QLatin1String("login-"))) {
            return; // the inner and step units of a login unit (instance "login", "login-s<k>") are LoginManager's too
        }
        QString id = parsed->runId.isEmpty() ? parsed->instance : parsed->runId;
        if (parsed->type == UnitNames::Parsed::Type::ChainStep) {
            id += QStringLiteral("-s") + QString::number(parsed->step);
        }
        if (id.isEmpty() || runs.contains(id)) {
            return;
        }
        const QString groupKey = (bus == Bus::System ? QStringLiteral("S:") : QStringLiteral("U:")) + id;
        Orphan &o = orphans[groupKey];
        if (!o.run) {
            o.run = std::make_shared<Run>();
            RunRecord &rec = o.run->rec;
            rec.runId = id;
            rec.token = token;
            rec.itemId = parsed->itemId;
            rec.itemKey = keyForItemId ? keyForItemId(parsed->itemId) : QString();
            rec.itemName = orphanName(st);
            rec.mode = QStringLiteral("unknown");
            rec.kind = bus == Bus::System ? kKindElevated : kKindUnit;
            rec.root = bus == Bus::System;
            rec.startMs = st.activeEnterUSec ? qint64(st.activeEnterUSec / 1000) : nowMs();
            o.run->orphan = true;
            o.run->orphanBus = bus;
            o.run->reattached = true;
        }
        Run &run = *o.run;
        run.units.insert(key, st);
        run.seen.insert(key);
        if (bus == Bus::System) {
            run.rec.rootScope = st.name;
            o.main = st.name;
        } else if (parsed->type == UnitNames::Parsed::Type::TerminalOuter) {
            run.rec.primaryUnit = st.name;
            run.rec.kind = kKindTerminal;
            run.terminalLike = true;
            if (o.main.isEmpty()) {
                o.main = st.name;
            }
        } else {
            run.rec.trackedUnit = st.name;
            o.main = st.name;
        }
    };
    for (const UnitState &st : std::as_const(listedSession)) {
        consider(Bus::Session, st);
    }
    for (const UnitState &st : std::as_const(listedSystem)) {
        consider(Bus::System, st);
    }
    QStringList keys = orphans.keys();
    keys.sort();
    for (const QString &key : std::as_const(keys)) {
        Orphan &o = orphans[key];
        Run &run = *o.run;
        if (run.orphanBus == Bus::Session) {
            if (run.rec.trackedUnit.isEmpty()) {
                run.rec.trackedUnit = run.rec.primaryUnit; // only the window is left
                run.terminalLike = false;
                run.rec.kind = kKindUnit;
            }
            if (run.rec.primaryUnit.isEmpty()) {
                run.rec.primaryUnit = run.rec.trackedUnit;
            }
            if (run.rec.primaryUnit != run.rec.trackedUnit) {
                run.terminalLike = true;
            }
        }
        const Bus bus = run.orphanBus;
        const UnitState st = run.units.value(wkey(bus, o.main));
        const bool active = !isFinal(st) && st.activeState != QLatin1String("inactive");
        if (active) {
            if (run.terminalLike) {
                run.innerSeen = true;
                run.outerActive = true;
            }
            updateMainProcess(run, st);
            addReattached(o.run, st.activeState == QLatin1String("deactivating") ? kStopping : kRunning);
            continue;
        }
        Outcome::Mapped m = bus == Bus::System ? Outcome::Mapped{QStringLiteral("unknown"), -1, 0, QStringLiteral("root-ended-while-away")}
                                               : Outcome::fromUnit(st, false, false);
        run.state = kStarting;
        insertRow(o.run);
        watchRun(run);
        finalise(o.run, m, endFrom(st), false, true);
    }
}

void RunTracker::Private::finishReattach(int gen)
{
    if (gen != reattachGeneration || reattachFinished) {
        return;
    }
    reattachFinished = true;
    if (!sessionListed) {
        // The manager did not answer: nothing can be said about any run, so ask again a little later.
        scanned.clear();
        listedSession.clear();
        listedSystem.clear();
        QTimer::singleShot(slbInterval(kPollMs), q, [this, gen]() {
            if (gen == reattachGeneration) {
                startReattach();
            }
        });
        return;
    }
    awayIds.clear();
    awayFailed = 0;
    matchedUnits.clear();
    // units of rows that already exist (a second re-attach after the manager came back) are not orphans
    for (auto it = watchOwner.constBegin(); it != watchOwner.constEnd(); ++it) {
        matchedUnits.insert(it.key());
    }
    bool existing = false;
    for (const FoundRun &f : std::as_const(scanned)) {
        if (RunPtr run = find(f.rec.runId)) {
            existing = true;
            for (const QString &name : sessionUnits(*run)) {
                matchedUnits.insert(wkey(Bus::Session, name));
            }
            for (const QString &name : std::as_const(run->stepUnits)) {
                matchedUnits.insert(wkey(Bus::Session, name));
            }
            if (!run->rec.rootScope.isEmpty()) {
                matchedUnits.insert(wkey(Bus::System, run->rec.rootScope));
            }
            continue;
        }
        reattachRecord(f);
    }
    reattachOrphans();
    // one notification for runs that ended while the widget was away, when one failed
    if (awayFailed > 0 && notifier) {
        notifier->finishedWhileAway(int(awayIds.size()), awayFailed, awayIds);
        for (const QString &id : std::as_const(awayIds)) {
            if (RunPtr run = find(id)) {
                run->notified = true;
                writeFinal(*run);
            }
        }
    }
    scanned.clear();
    listedSession.clear();
    listedSystem.clear();
    if (existing || !model->d->rows.isEmpty()) {
        poll();
        updateCounts(); // starts the poll timer again, which stops while the manager is away
    }
    const bool was = reattachedFlag;
    reattachedFlag = true;
    if (!was) {
        Q_EMIT q->reattachedChanged();
    }
    touchAll();
}

// ---------------------------------------------------------------------------------------------
// public API
// ---------------------------------------------------------------------------------------------

void RunTracker::setToken(const QString &token)
{
    if (token != d->token) {
        // rows of the old token leave the model; their units keep running (InstanceRegistry's sweep)
        const QList<RunPtr> rows = d->model->d->rows;
        for (const RunPtr &run : rows) {
            d->removeRow(run->rec.runId);
        }
        d->token = token;
        if (d->reattachedFlag) {
            d->reattachedFlag = false;
            Q_EMIT reattachedChanged();
        }
    }
    if (token.isEmpty()) {
        return;
    }
    d->startReattach();
}

void RunTracker::recordInstant(const RunRecord &record, const QString &outcome)
{
    if (!d->history) {
        return;
    }
    RunRecord rec = record;
    if (rec.token.isEmpty()) {
        rec.token = d->token;
    }
    if (rec.startMs == 0) {
        rec.startMs = nowMs();
    }
    d->history->append(HistoryRecord::fromRun(rec, outcome, -1, 0, QString(), std::max(rec.startMs, nowMs()), false));
}

std::optional<RunRecord> RunTracker::record(const QString &runId) const
{
    if (RunPtr run = d->find(runId)) {
        return run->rec;
    }
    return std::nullopt;
}

QStringList RunTracker::activeRunIds(const QString &itemKey) const
{
    QStringList ids;
    for (const RunPtr &run : std::as_const(d->model->d->rows)) {
        if (run->state == kFinished) {
            continue;
        }
        bool match = run->rec.itemKey == itemKey;
        for (int k : std::as_const(run->stepsActive)) {
            if (run->rec.stepKeys.value(k - 1) == itemKey) {
                match = true;
            }
        }
        if (match) {
            ids.append(run->rec.runId);
        }
    }
    return ids;
}

RunSummary RunTracker::summary(const QString &itemKey) const
{
    RunSummary s;
    for (const RunPtr &run : std::as_const(d->model->d->rows)) {
        bool own = run->rec.itemKey == itemKey;
        bool stepActive = false;
        for (int k : std::as_const(run->stepsActive)) {
            if (run->rec.stepKeys.value(k - 1) == itemKey) {
                stepActive = true;
            }
        }
        if (!own && !stepActive) {
            continue;
        }
        if (s.newestRunId.isEmpty()) {
            s.newestRunId = run->rec.runId; // rows are newest first
        }
        if (run->state != kFinished && (own || stepActive)) {
            ++s.active;
            const QString state = own ? run->state : kRunning;
            if (stateRank(state) > stateRank(s.state)) {
                s.state = state;
            }
        } else if (own && run->state == kFinished && s.lastOutcome.isEmpty()) {
            s.lastOutcome = run->outcome;
            s.lastExitCode = run->exitCode;
        }
    }
    return s;
}

RootSession *RunTracker::sessionFor(const QString &runId) const
{
    if (RunPtr run = d->find(runId)) {
        return run->session.data();
    }
    return nullptr;
}

void RunTracker::stop(const QString &runId)
{
    if (RunPtr run = d->find(runId)) {
        d->doStop(run);
    }
}

void RunTracker::kill(const QString &runId)
{
    if (RunPtr run = d->find(runId)) {
        d->doKill(run);
    }
}

void RunTracker::sendSignal(const QString &runId, int signal)
{
    if (signal != SIGHUP && signal != SIGINT && signal != SIGUSR1 && signal != SIGUSR2) {
        return;
    }
    RunPtr run = d->find(runId);
    if (!run || run->state == kFinished || !d->systemd) {
        return;
    }
    if (run->isRoot() || (run->orphan && run->orphanBus == SystemdClient::Bus::System)) {
        if (run->hasLiveSession()) {
            run->session->stop(run->sessionIndex, QString::number(signal));
        } else if (!run->rec.rootScope.isEmpty()) {
            d->systemd->killUnit(SystemdClient::Bus::System, run->rec.rootScope, QStringLiteral("all"), signal, [](bool, const QString &, const QString &) { });
        }
        return;
    }
    if (!run->rec.trackedUnit.isEmpty()) {
        d->systemd->killUnit(SystemdClient::Bus::Session, run->rec.trackedUnit, QStringLiteral("all"), signal, [](bool, const QString &, const QString &) { });
    }
}

void RunTracker::stopItem(const QString &itemKey)
{
    const QList<RunPtr> rows = d->model->d->rows;
    for (const RunPtr &run : rows) {
        if (run->rec.itemKey == itemKey && run->state != kFinished) {
            d->doStop(run);
        }
    }
}

void RunTracker::stopAll()
{
    const QList<RunPtr> rows = d->model->d->rows;
    for (const RunPtr &run : rows) {
        if (run->state != kFinished) {
            d->doStop(run);
        }
    }
}

void RunTracker::dismiss(const QString &runId)
{
    d->dismissRun(runId);
}

void RunTracker::dismissFinished(const QString &itemKey)
{
    const QList<RunPtr> rows = d->model->d->rows;
    for (const RunPtr &run : rows) {
        if (run->state == kFinished && (itemKey.isEmpty() || run->rec.itemKey == itemKey)) {
            d->dismissRun(run->rec.runId);
        }
    }
}

QVariantMap RunTracker::run(const QString &runId) const
{
    return d->model->get(d->model->indexOfRun(runId));
}

QVariantMap RunTracker::stateFor(const QString &itemKey) const
{
    const RunSummary s = summary(itemKey);
    return {
        {QStringLiteral("active"), s.active},
        {QStringLiteral("state"), s.state},
        {QStringLiteral("lastOutcome"), s.lastOutcome},
        {QStringLiteral("lastExitCode"), s.lastExitCode},
        {QStringLiteral("newestRunId"), s.newestRunId},
    };
}

QString RunTracker::outcomeText(const QString &outcome, int exitCode, int signal, const QString &detail) const
{
    return outcomeTextImpl(outcome, exitCode, signal, detail);
}

void RunTracker::refresh()
{
    d->poll();
}
}
