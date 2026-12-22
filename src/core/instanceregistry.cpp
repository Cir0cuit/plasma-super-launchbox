// SPDX-License-Identifier: GPL-2.0-or-later
//
// See instanceregistry.h. Implementation notes:
//
//  * instances.json: read without a lock (writes are atomic renames); every write is a
//    read-modify-write under QLockFile "instances.json.lock" (stale after 10 s), tryLock(0)
//    retried by timer three times at 100 ms, then skipped with a warning: the file is advisory.
//    Unknown keys of the file and of each entry are kept. Mode 0600 in stateBase (0700).
//  * claimToken reads instances.json synchronously (one small file, at instance start) because it
//    must answer at once; everything else that touches the disk runs in SLB::workerPool().
//  * Liveness of another process: /proc/<pid>/comm equals the recorded host truncated to 15 bytes.
//    Entries of this process are never "alive elsewhere": only the instances registered here are
//    live in this process.
//  * Deletion of a state directory always checks the token pattern ([a-z0-9]{8}) first, so an
//    empty or hostile token can never reach stateBase itself.
//  * Orphan sweep: configured tokens come from every *appletsrc directly in configDir
//    (≤ 8 MiB, parsed line by line; an applet group is any group path ending in [Applets][<id>],
//    so applets nested in other containments are found too). The notification about orphan login
//    units is sent once per removed widget and process (Persistent, actions Remove / Keep); nothing
//    is removed without an answer. removeOrphanLogin/keepOrphanLogin act only on tokens of the last
//    sweep's orphan list.
//  * Plasma writes its layout with a delay, so a widget removed in this process may still be in the
//    file when release() starts the sweep: tokens released for good here do not count as configured.
//
// Implementation choices:
//  * claimToken validates `wanted` (8 [a-z0-9]); an invalid one is replaced like a taken one.
//    Up to 16 fresh tokens are tried.
//  * A token with login units but no instances.json entry gets an entry when the user answers
//    "Keep" (it stores keptUnits).
//  * After removeOrphanLogin finishes, a new sweep runs so the lists are current.

#include "instanceregistry.h"

#include <KLocalizedString>
#include <KNotification>

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QLockFile>
#include <QPointer>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QThreadPool>
#include <QTimer>
#include <QtConcurrentRun>

#include <unistd.h>

#include "dbussystemdclient.h"
#include "jsonutil.h"
#include "launchboxinstance.h"
#include "loginmanager.h"
#include "notifier.h"
#include "slbglobal.h"
#include "unitnames.h"

namespace SLB
{
namespace
{
constexpr int kSweepDelayMs = 60 * 1000;
constexpr int kDailyMs = 24 * 60 * 60 * 1000;
constexpr int kLockRetryMs = 100;
constexpr int kLockRetries = 3;
constexpr int kLockStaleMs = 10 * 1000;
constexpr qint64 kOrphanGraceMs = qint64(30) * 24 * 60 * 60 * 1000;
constexpr qint64 kMaxAppletsrcBytes = 8 * 1024 * 1024;
constexpr int kTokenTries = 16;

InstanceRegistry *s_shared = nullptr;
InstanceRegistry *s_testShared = nullptr;

bool isToken(const QString &token)
{
    static const QRegularExpression re(QStringLiteral("^[a-z0-9]{8}$"));
    return re.match(token).hasMatch();
}

QString hostName()
{
    return QCoreApplication::applicationName();
}

/// /proc/<pid> exists and its comm is the recorded host (15 bytes).
bool pidAlive(qint64 pid, const QString &host)
{
    if (pid <= 0 || host.isEmpty()) {
        return false;
    }
    QFile comm(QStringLiteral("/proc/%1/comm").arg(pid));
    if (!comm.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QByteArray name = comm.readAll().trimmed();
    return name == host.toUtf8().left(15);
}

QJsonObject readInstancesObject(const QString &path)
{
    const std::optional<QJsonDocument> doc = readJsonFile(path);
    if (!doc || !doc->isObject()) {
        return {};
    }
    return doc->object().value(QStringLiteral("instances")).toObject();
}

bool ensurePrivateDir(const QString &path)
{
    if (QFileInfo(path).isDir()) {
        return true;
    }
    return QDir().mkpath(path) && QFile::setPermissions(path, permissionsFromMode(0700));
}

/// Deletes stateBase/<token>, keeping login/ when `keepLogin`.
void deleteStateDir(const Paths &paths, const QString &token, bool keepLogin)
{
    if (!isToken(token) || paths.stateBase.isEmpty()) {
        return;
    }
    const QString dir = paths.stateDir(token);
    const QFileInfo info(dir);
    if (info.isSymLink() || !info.isDir()) {
        if (info.isSymLink()) {
            QFile::remove(dir);
        }
        return;
    }
    if (!keepLogin) {
        QDir(dir).removeRecursively();
        return;
    }
    const QFileInfoList entries = QDir(dir).entryInfoList(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System);
    for (const QFileInfo &entry : entries) {
        if (entry.fileName() == QLatin1String("login")) {
            continue;
        }
        if (entry.isDir() && !entry.isSymLink()) {
            QDir(entry.absoluteFilePath()).removeRecursively();
        } else {
            QFile::remove(entry.absoluteFilePath());
        }
    }
}

/// Deletes the run directories of `token` that hold a final.json.
void deleteFinishedRunDirs(const Paths &paths, const QString &token)
{
    if (!isToken(token) || paths.runtimeBase.isEmpty()) {
        return;
    }
    const QFileInfoList runs = QDir(paths.runsDir(token)).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QFileInfo &run : runs) {
        if (!run.isSymLink() && QFileInfo::exists(run.absoluteFilePath() + QStringLiteral("/final.json"))) {
            QDir(run.absoluteFilePath()).removeRecursively();
        }
    }
}

/// "[a][b][c]" → {"a","b","c"}; empty for a malformed header.
QStringList groupPath(const QString &line)
{
    QStringList parts;
    int i = 0;
    while (i < line.size()) {
        if (line.at(i) != QLatin1Char('[')) {
            break;
        }
        const int end = line.indexOf(QLatin1Char(']'), i + 1);
        if (end < 0) {
            return {};
        }
        parts.append(line.mid(i + 1, end - i - 1));
        i = end + 1;
    }
    return parts;
}

/// Tokens of our applets in every *appletsrc directly in configDir.
QSet<QString> configuredTokens(const QString &configDir)
{
    QSet<QString> tokens;
    if (configDir.isEmpty()) {
        return tokens;
    }
    const QFileInfoList files = QDir(configDir).entryInfoList({QStringLiteral("*appletsrc")}, QDir::Files | QDir::Hidden);
    for (const QFileInfo &info : files) {
        if (info.size() > kMaxAppletsrcBytes) {
            continue;
        }
        QFile file(info.absoluteFilePath());
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            continue;
        }
        QSet<QString> ours; // applet group paths whose plugin is ours
        QHash<QString, QString> tokenOf; // applet group path → instanceToken
        QStringList group;
        const QChar sep(0x1f);
        while (!file.atEnd()) {
            const QString line = QString::fromUtf8(file.readLine(64 * 1024)).trimmed();
            if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) {
                continue;
            }
            if (line.startsWith(QLatin1Char('['))) {
                group = groupPath(line);
                continue;
            }
            const int eq = line.indexOf(QLatin1Char('='));
            if (eq <= 0 || group.isEmpty()) {
                continue;
            }
            QString key = line.left(eq).trimmed();
            const int bracket = key.indexOf(QLatin1Char('['));
            if (bracket > 0) {
                key = key.left(bracket); // "key[$e]" and localised keys
            }
            const QString value = line.mid(eq + 1).trimmed();
            const qsizetype n = group.size();
            if (key == QLatin1String("plugin") && n >= 2 && group.at(n - 2) == QLatin1String("Applets")) {
                if (value == kAppletId) {
                    ours.insert(group.join(sep));
                }
            } else if (key == QLatin1String("instanceToken") && n >= 4 && group.at(n - 1) == QLatin1String("General")
                       && group.at(n - 2) == QLatin1String("Configuration") && group.at(n - 4) == QLatin1String("Applets")) {
                tokenOf.insert(group.mid(0, n - 2).join(sep), value);
            }
        }
        for (auto it = tokenOf.cbegin(); it != tokenOf.cend(); ++it) {
            if (ours.contains(it.key()) && isToken(it.value())) {
                tokens.insert(it.value());
            }
        }
    }
    return tokens;
}

/// Description= of a unit file ("" when absent).
QString unitDescription(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }
    for (int i = 0; i < 200 && !file.atEnd(); ++i) {
        const QString line = QString::fromUtf8(file.readLine(4096)).trimmed();
        if (line.startsWith(QLatin1String("Description="))) {
            return line.mid(12).replace(QLatin1String("%%"), QLatin1String("%"));
        }
    }
    return {};
}

/// Login unit names per token in paths.unitDir.
QHash<QString, QStringList> loginUnitsByToken(const Paths &paths)
{
    QHash<QString, QStringList> result;
    if (paths.unitDir.isEmpty()) {
        return result;
    }
    const QFileInfoList entries = QDir(paths.unitDir).entryInfoList(QDir::Files | QDir::Hidden | QDir::System, QDir::Name);
    for (const QFileInfo &info : entries) {
        if (info.isSymLink() || !info.isFile()) {
            continue;
        }
        const std::optional<UnitNames::Parsed> parsed = UnitNames::parse(info.fileName());
        if (parsed && parsed->type == UnitNames::Parsed::Type::Login && isToken(parsed->token)) {
            result[parsed->token].append(info.fileName());
        }
    }
    return result;
}

struct SweepResult {
    QStringList orphans;
    QList<OrphanLoginUnit> loginUnits;
    QHash<QString, qint64> orphanSince; // token → new orphanSinceMs
    QStringList reset; // tokens whose orphanSinceMs goes back to 0
    QStringList drop; // instances.json entries to remove
};

SweepResult sweep(const Paths &paths, const QString &configDir, const QSet<QString> &localTokens, const QSet<QString> &removedTokens, qint64 now,
                  qint64 ownPid)
{
    SweepResult r;
    const QSet<QString> configured = configuredTokens(configDir) - removedTokens;
    const QJsonObject instances = readInstancesObject(paths.instancesFile());

    QSet<QString> live = localTokens;
    for (auto it = instances.constBegin(); it != instances.constEnd(); ++it) {
        const QJsonObject e = it.value().toObject();
        const qint64 pid = e.value(QStringLiteral("pid")).toInteger();
        if (pid != ownPid && pidAlive(pid, e.value(QStringLiteral("host")).toString())) {
            live.insert(it.key());
        }
    }

    const QHash<QString, QStringList> units = loginUnitsByToken(paths);
    QSet<QString> stateDirs;
    const QFileInfoList dirs = QDir(paths.stateBase).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QFileInfo &dir : dirs) {
        if (isToken(dir.fileName())) {
            stateDirs.insert(dir.fileName());
        }
    }
    QSet<QString> artifacts = stateDirs;
    for (auto it = units.cbegin(); it != units.cend(); ++it) {
        artifacts.insert(it.key());
    }
    for (auto it = instances.constBegin(); it != instances.constEnd(); ++it) {
        if (isToken(it.key())) {
            artifacts.insert(it.key());
        }
    }

    for (const QString &t : std::as_const(artifacts)) {
        const QJsonObject e = instances.value(t).toObject();
        if (configured.contains(t) || live.contains(t)) {
            if (e.value(QStringLiteral("orphanSinceMs")).toInteger() != 0) {
                r.reset.append(t);
            }
            continue;
        }
        r.orphans.append(t);
        const qint64 removed = e.value(QStringLiteral("removedMs")).toInteger();
        qint64 since = e.value(QStringLiteral("orphanSinceMs")).toInteger();
        if (since == 0) {
            since = removed > 0 ? removed : now;
            r.orphanSince.insert(t, since);
        }
        const bool hasUnits = units.contains(t);
        if (stateDirs.contains(t) && (removed > 0 || now - since > kOrphanGraceMs)) {
            deleteStateDir(paths, t, hasUnits);
            if (!hasUnits) {
                stateDirs.remove(t);
            }
        }
        if (hasUnits) {
            QSet<QString> kept;
            const QJsonArray keptArray = e.value(QStringLiteral("keptUnits")).toArray();
            for (const QJsonValue &v : keptArray) {
                kept.insert(v.toString());
            }
            const QStringList names = units.value(t);
            bool allKept = true;
            for (const QString &name : names) {
                allKept = allKept && kept.contains(name);
            }
            if (!allKept) {
                for (const QString &name : names) {
                    OrphanLoginUnit u;
                    u.token = t;
                    u.unitName = name;
                    u.description = unitDescription(paths.unitDir + QLatin1Char('/') + name);
                    u.itemName = u.description;
                    if (u.itemName.startsWith(QLatin1String("Super Launchbox: "))) {
                        u.itemName = u.itemName.mid(17);
                    }
                    r.loginUnits.append(u);
                }
            }
        }
    }
    // Entries without other artifacts that are neither configured nor live.
    for (auto it = instances.constBegin(); it != instances.constEnd(); ++it) {
        const QString t = it.key();
        if (!units.contains(t) && !stateDirs.contains(t) && !configured.contains(t) && !live.contains(t)) {
            r.drop.append(t);
        }
    }
    r.orphans.sort();
    std::sort(r.loginUnits.begin(), r.loginUnits.end(), [](const OrphanLoginUnit &a, const OrphanLoginUnit &b) {
        return a.token == b.token ? a.unitName < b.unitName : a.token < b.token;
    });
    return r;
}

bool sameUnits(const QList<OrphanLoginUnit> &a, const QList<OrphanLoginUnit> &b)
{
    if (a.size() != b.size()) {
        return false;
    }
    for (qsizetype i = 0; i < a.size(); ++i) {
        if (a.at(i).token != b.at(i).token || a.at(i).unitName != b.at(i).unitName || a.at(i).description != b.at(i).description) {
            return false;
        }
    }
    return true;
}
}

struct InstanceRegistry::Private {
    struct Live {
        QPointer<LaunchboxInstance> inst;
        LaunchboxInstance *raw = nullptr;
        QString token;
        int appletId = 0;
    };

    InstanceRegistry *q = nullptr;
    Paths paths;
    QString configDir;
    QList<Live> live;
    SystemdClient *ownSystemd = nullptr; // child of the registry
    QPointer<SystemdClient> testSystemd;
    QTimer sweepTimer;
    QTimer dailyTimer;
    bool sweepScheduled = false;
    bool sweeping = false;
    bool sweepAgain = false;
    QSet<QString> removedTokens; // released with finalRemoval by this process
    QSet<QString> notifiedTokens; // tokens an orphan notification named
    QStringList orphanTokens;
    QList<OrphanLoginUnit> orphanUnits;

    using Mutator = std::function<void(QJsonObject &instances)>;

    /// Read-modify-write of instances.json under the lock; retried by timer.
    void updateInstances(const Mutator &mutate, int attempt = 0)
    {
        if (paths.stateBase.isEmpty() || !ensurePrivateDir(paths.stateBase)) {
            return;
        }
        const QString path = paths.instancesFile();
        QLockFile lock(path + QStringLiteral(".lock"));
        lock.setStaleLockTime(kLockStaleMs);
        if (!lock.tryLock(0)) {
            if (attempt < kLockRetries) {
                QPointer<InstanceRegistry> guard(q);
                QTimer::singleShot(slbInterval(kLockRetryMs), q, [this, guard, mutate, attempt]() {
                    if (guard) {
                        updateInstances(mutate, attempt + 1);
                    }
                });
            } else {
                qCWarning(SLB_LOG) << "instances.json is locked; update skipped";
            }
            return;
        }
        QJsonObject root;
        if (const std::optional<QJsonDocument> doc = readJsonFile(path); doc && doc->isObject()) {
            root = doc->object();
        }
        QJsonObject instances = root.value(QStringLiteral("instances")).toObject();
        mutate(instances);
        root.insert(QStringLiteral("v"), 1);
        root.insert(QStringLiteral("instances"), instances);
        if (!writeFileAtomic(path, QJsonDocument(root).toJson(QJsonDocument::Compact), 0600)) {
            qCWarning(SLB_LOG) << "cannot write instances.json";
        }
    }

    bool takenHere(const QString &token) const
    {
        for (const Live &l : live) {
            if (l.inst && l.token == token) {
                return true;
            }
        }
        return false;
    }

    static bool takenElsewhere(const QJsonObject &instances, const QString &token, int appletId)
    {
        const QJsonObject e = instances.value(token).toObject();
        if (e.isEmpty()) {
            return false;
        }
        const qint64 pid = e.value(QStringLiteral("pid")).toInteger();
        const QString host = e.value(QStringLiteral("host")).toString();
        if (pid == qint64(::getpid()) || !pidAlive(pid, host)) {
            return false;
        }
        return host != hostName() || e.value(QStringLiteral("plasmoidId")).toInt() != appletId;
    }

    void pruneDead()
    {
        live.removeIf([](const Live &l) {
            return !l.inst;
        });
    }

    void touchLive()
    {
        QStringList tokens;
        for (const Live &l : std::as_const(live)) {
            if (l.inst) {
                tokens.append(l.token);
            }
        }
        if (tokens.isEmpty()) {
            return;
        }
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        updateInstances([tokens, now](QJsonObject &instances) {
            for (const QString &t : tokens) {
                QJsonObject e = instances.value(t).toObject();
                e.insert(QStringLiteral("lastSeenMs"), now);
                instances.insert(t, e);
            }
        });
    }

    void runSweep()
    {
        if (sweeping) {
            sweepAgain = true;
            return;
        }
        sweeping = true;
        sweepAgain = false;
        QSet<QString> local;
        for (const Live &l : std::as_const(live)) {
            if (l.inst) {
                local.insert(l.token);
            }
        }
        const Paths p = paths;
        const QString config = configDir;
        const QSet<QString> removed = removedTokens;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        const qint64 pid = qint64(::getpid());
        QtConcurrent::run(SLB::workerPool(), [p, config, local, removed, now, pid]() {
            return sweep(p, config, local, removed, now, pid);
        }).then(q, [this](const SweepResult &r) {
            applySweep(r);
        });
    }

    void applySweep(const SweepResult &r)
    {
        sweeping = false;
        if (!r.orphanSince.isEmpty() || !r.reset.isEmpty() || !r.drop.isEmpty()) {
            const QHash<QString, qint64> since = r.orphanSince;
            const QStringList reset = r.reset;
            const QStringList drop = r.drop;
            updateInstances([since, reset, drop](QJsonObject &instances) {
                for (auto it = since.cbegin(); it != since.cend(); ++it) {
                    QJsonObject e = instances.value(it.key()).toObject();
                    if (e.value(QStringLiteral("orphanSinceMs")).toInteger() == 0) {
                        e.insert(QStringLiteral("orphanSinceMs"), it.value());
                        instances.insert(it.key(), e);
                    }
                }
                for (const QString &t : reset) {
                    if (instances.contains(t)) {
                        QJsonObject e = instances.value(t).toObject();
                        e.insert(QStringLiteral("orphanSinceMs"), 0);
                        instances.insert(t, e);
                    }
                }
                for (const QString &t : drop) {
                    instances.remove(t);
                }
            });
        }
        const bool changed = r.orphans != orphanTokens || !sameUnits(r.loginUnits, orphanUnits);
        orphanTokens = r.orphans;
        orphanUnits = r.loginUnits;
        if (changed) {
            Q_EMIT q->orphansChanged();
        }
        if (!orphanUnits.isEmpty()) {
            notifyOrphans();
        }
        if (sweepAgain) {
            runSweep();
        }
    }

    /// One notification per removed widget and process.
    void notifyOrphans()
    {
        QStringList tokens;
        int n = 0;
        for (const OrphanLoginUnit &u : std::as_const(orphanUnits)) {
            if (notifiedTokens.contains(u.token)) {
                continue;
            }
            ++n;
            if (!tokens.contains(u.token)) {
                tokens.append(u.token);
            }
        }
        if (tokens.isEmpty()) {
            return;
        }
        notifiedTokens.unite(QSet<QString>(tokens.cbegin(), tokens.cend()));
        const QString component = Notifier::componentName();
        const bool own = component == kComponentName;
        auto *notification = new KNotification(own ? QStringLiteral("orphanLoginItems") : QStringLiteral("notification"), KNotification::Persistent);
        notification->setComponentName(component);
        notification->setIconName(kComponentName);
        notification->setTitle(i18n("Super Launchbox"));
        notification->setText(i18np("%1 login item of a removed Super Launchbox is still active.",
                                     "%1 login items of a removed Super Launchbox are still active.",
                                     n));
        KNotificationAction *remove = notification->addAction(i18nc("@action:button leftover login items", "Remove"));
        QObject::connect(remove, &KNotificationAction::activated, q, [this, tokens]() {
            q->removeOrphanLogin(tokens);
        });
        KNotificationAction *keep = notification->addAction(i18nc("@action:button leftover login items", "Keep"));
        QObject::connect(keep, &KNotificationAction::activated, q, [this, tokens]() {
            q->keepOrphanLogin(tokens);
        });
        notification->sendEvent();
    }

    QStringList orphanSubset(const QStringList &tokens) const
    {
        QStringList out;
        for (const QString &t : tokens) {
            if (isToken(t) && orphanTokens.contains(t) && !takenHere(t) && !out.contains(t)) {
                out.append(t);
            }
        }
        return out;
    }
};

InstanceRegistry *InstanceRegistry::shared()
{
    if (s_testShared) {
        return s_testShared;
    }
    if (!s_shared) {
        s_shared = new InstanceRegistry(Paths::fromEnvironment(),
                                        QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation),
                                        QCoreApplication::instance());
    }
    return s_shared;
}

InstanceRegistry::InstanceRegistry(const Paths &paths, const QString &configDir, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->paths = paths;
    d->configDir = configDir;
    d->sweepTimer.setSingleShot(true);
    connect(&d->sweepTimer, &QTimer::timeout, this, [this]() {
        d->runSweep();
    });
    connect(&d->dailyTimer, &QTimer::timeout, this, [this]() {
        d->touchLive();
    });
}

InstanceRegistry::~InstanceRegistry()
{
    if (s_shared == this) {
        s_shared = nullptr;
    }
    if (s_testShared == this) {
        s_testShared = nullptr;
    }
}

void InstanceRegistry::setSharedForTesting(InstanceRegistry *r)
{
    s_testShared = r;
}

QString InstanceRegistry::claimToken(LaunchboxInstance *inst, const QString &wanted, int appletId)
{
    if (!inst) {
        return {};
    }
    d->pruneDead();
    for (const Private::Live &l : std::as_const(d->live)) {
        if (l.raw == inst) {
            return l.token;
        }
    }
    const QJsonObject instances = readInstancesObject(d->paths.instancesFile());
    QString token = wanted;
    for (int i = 0; i < kTokenTries; ++i) {
        if (isToken(token) && !d->takenHere(token) && !Private::takenElsewhere(instances, token, appletId)) {
            break;
        }
        token = UnitNames::newToken();
    }
    if (!isToken(token) || d->takenHere(token)) {
        qCWarning(SLB_LOG) << "could not claim an instance token";
        return {};
    }

    d->live.append({QPointer<LaunchboxInstance>(inst), inst, token, appletId});
    d->removedTokens.remove(token);
    d->notifiedTokens.remove(token);
    connect(inst, &QObject::destroyed, this, [this]() {
        const qsizetype before = d->live.size();
        d->pruneDead();
        if (d->live.size() != before) {
            Q_EMIT instancesChanged();
        }
    });

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const QString host = hostName();
    const qint64 pid = qint64(::getpid());
    d->updateInstances([token, appletId, now, host, pid](QJsonObject &all) {
        QJsonObject e = all.value(token).toObject();
        e.insert(QStringLiteral("host"), host);
        e.insert(QStringLiteral("pid"), pid);
        e.insert(QStringLiteral("plasmoidId"), appletId);
        if (!e.contains(QStringLiteral("containmentId"))) {
            e.insert(QStringLiteral("containmentId"), 0);
        }
        if (e.value(QStringLiteral("firstSeenMs")).toInteger() == 0) {
            e.insert(QStringLiteral("firstSeenMs"), now);
        }
        e.insert(QStringLiteral("lastSeenMs"), now);
        e.insert(QStringLiteral("removedMs"), 0);
        e.insert(QStringLiteral("orphanSinceMs"), 0);
        if (!e.contains(QStringLiteral("keptUnits"))) {
            e.insert(QStringLiteral("keptUnits"), QJsonArray());
        }
        all.insert(token, e);
    });

    if (!d->sweepScheduled) {
        d->sweepScheduled = true;
        d->sweepTimer.start(slbInterval(kSweepDelayMs));
    }
    if (!d->dailyTimer.isActive()) {
        d->dailyTimer.start(slbInterval(kDailyMs));
    }
    Q_EMIT instancesChanged();
    return token;
}

void InstanceRegistry::release(LaunchboxInstance *inst, bool finalRemoval)
{
    QString token;
    for (qsizetype i = 0; i < d->live.size(); ++i) {
        if (d->live.at(i).raw == inst) {
            token = d->live.at(i).token;
            d->live.removeAt(i);
            break;
        }
    }
    d->pruneDead();
    if (token.isEmpty()) {
        return;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    d->updateInstances([token, now, finalRemoval](QJsonObject &all) {
        QJsonObject e = all.value(token).toObject();
        e.insert(QStringLiteral("lastSeenMs"), now);
        if (finalRemoval) {
            e.insert(QStringLiteral("removedMs"), now);
        }
        all.insert(token, e);
    });
    if (finalRemoval && isToken(token)) {
        d->removedTokens.insert(token);
        const Paths p = d->paths;
        QtConcurrent::run(SLB::workerPool(), [p, token]() {
            const bool hasUnits = !LoginManager::unitFiles(p, token).isEmpty();
            deleteStateDir(p, token, hasUnits);
            deleteFinishedRunDirs(p, token);
            return hasUnits;
        }).then(this, [this](bool hasUnits) {
            if (hasUnits) {
                d->runSweep(); // the user is told now; without another widget no later sweep would
            }
        });
    }
    Q_EMIT instancesChanged();
    Q_EMIT loginRequestsChanged(token);
}

LaunchboxInstance *InstanceRegistry::instance(const QString &token) const
{
    if (token.isEmpty()) {
        return nullptr;
    }
    for (const Private::Live &l : std::as_const(d->live)) {
        if (l.inst && l.token == token) {
            return l.inst.data();
        }
    }
    return nullptr;
}

QList<LaunchboxInstance *> InstanceRegistry::instances() const
{
    QList<LaunchboxInstance *> result;
    for (const Private::Live &l : std::as_const(d->live)) {
        if (l.inst) {
            result.append(l.inst.data());
        }
    }
    return result;
}

QStringList InstanceRegistry::loginElsewhere(const QString &itemKey, const QString &exceptToken) const
{
    QStringList tokens;
    for (const Private::Live &l : std::as_const(d->live)) {
        if (!l.inst || l.token == exceptToken) {
            continue;
        }
        ItemStore *store = l.inst->store();
        if (!store) {
            continue;
        }
        const QJsonObject login = store->overrideObject(itemKey).value(QStringLiteral("runAtLogin")).toObject();
        if (login.value(QStringLiteral("enabled")).toBool()) {
            tokens.append(l.token);
        }
    }
    return tokens;
}

SystemdClient *InstanceRegistry::systemd()
{
    if (d->testSystemd) {
        return d->testSystemd.data();
    }
    if (!d->ownSystemd) {
        d->ownSystemd = new DBusSystemdClient(this);
    }
    return d->ownSystemd;
}

void InstanceRegistry::setSystemdForTesting(SystemdClient *client)
{
    d->testSystemd = client;
}

QStringList InstanceRegistry::orphanTokens() const
{
    return d->orphanTokens;
}

QList<OrphanLoginUnit> InstanceRegistry::orphanLoginUnits() const
{
    return d->orphanUnits;
}

void InstanceRegistry::sweepNow()
{
    d->sweepScheduled = true;
    d->sweepTimer.stop();
    d->runSweep();
}

void InstanceRegistry::removeOrphanLogin(const QStringList &tokens)
{
    const QStringList orphans = d->orphanSubset(tokens);
    if (orphans.isEmpty()) {
        return;
    }
    auto pending = std::make_shared<int>(int(orphans.size()));
    QPointer<InstanceRegistry> guard(this);
    for (const QString &t : orphans) {
        const QStringList names = LoginManager::unitFiles(d->paths, t);
        LoginManager::removeUnits(systemd(), d->paths, names, [this, guard, t, pending](bool ok, const QString &error) {
            if (!guard) {
                return;
            }
            if (ok) {
                const Paths p = d->paths;
                QtConcurrent::run(SLB::workerPool(), [p, t]() {
                    deleteStateDir(p, t, false);
                }).then(this, [this, t, pending]() {
                    d->updateInstances([t](QJsonObject &all) {
                        all.remove(t);
                    });
                    if (--*pending == 0) {
                        d->runSweep();
                    }
                });
                return;
            }
            qCWarning(SLB_LOG) << "removing leftover login units failed:" << error;
            if (--*pending == 0) {
                d->runSweep();
            }
        });
    }
}

void InstanceRegistry::keepOrphanLogin(const QStringList &tokens)
{
    const QStringList orphans = d->orphanSubset(tokens);
    if (orphans.isEmpty()) {
        return;
    }
    QHash<QString, QStringList> kept;
    for (const OrphanLoginUnit &u : std::as_const(d->orphanUnits)) {
        if (orphans.contains(u.token)) {
            kept[u.token].append(u.unitName);
        }
    }
    if (kept.isEmpty()) {
        return;
    }
    d->updateInstances([kept](QJsonObject &all) {
        for (auto it = kept.cbegin(); it != kept.cend(); ++it) {
            QJsonObject e = all.value(it.key()).toObject();
            e.insert(QStringLiteral("keptUnits"), QJsonArray::fromStringList(it.value()));
            all.insert(it.key(), e);
        }
    });
    d->orphanUnits.removeIf([&kept](const OrphanLoginUnit &u) {
        return kept.contains(u.token);
    });
    Q_EMIT orphansChanged();
}
}
