// SPDX-License-Identifier: GPL-2.0-or-later
//
// See xhostguard.h. The scoped "xhost +si:localuser:root" fallback for root GUI items without a
// readable X cookie.
//
// Every xhost call is an async QProcess (5 s timeout, killed on expiry) as the user, with
// plasmashell's DISPLAY/XAUTHORITY. Calls never overlap: a FIFO of operations (list, grant,
// revoke) runs one at a time; acquire/release requests queue behind the running operation.
//
// Implementation choices:
//  * The xhost program is ToolSnapshot::xhost once ToolProbe has a snapshot; before that (or when
//    the probe is not available) the plain PATH lookup of `xhost` stands in, so a launch is not held
//    back by a slow probe. With an empty result acquire() fails with "S31" at once.
//  * acquire() of a name that already holds the grant answers done(true) without another call.
//  * A failed revoke keeps the marker (ours = true), so a later sweep() can retry; granted() then
//    stays true. The next acquire() that finds the entry still listed keeps it ours, and the last
//    release revokes it.
//  * A grant whose verification got no answer is taken back at once; when that fails as well it is
//    kept as ours like a failed revoke.
//  * The marker lives at Paths::fromEnvironment().xhostMarker(); the runtime directory is created
//    0700 when missing and is refused when it is not a real directory of the user.

#include "xhostguard.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QPointer>
#include <QProcess>
#include <QStandardPaths>
#include <QTimer>

#include <cerrno>
#include <deque>
#include <sys/stat.h>
#include <unistd.h>

#include "jsonutil.h"
#include "paths.h"
#include "slbglobal.h"
#include "systemdclient.h"
#include "testguard.h"
#include "toolprobe.h"

namespace SLB
{
namespace
{
XhostGuard *s_shared = nullptr;
const QString kGrant = QStringLiteral("+si:localuser:root");
const QString kRevoke = QStringLiteral("-si:localuser:root");
const QString kEntry = QStringLiteral("SI:localuser:root");
constexpr int kTimeoutMs = 5000;

bool listed(const QByteArray &output)
{
    const QList<QByteArray> lines = output.split('\n');
    for (const QByteArray &l : lines) {
        if (QString::fromLocal8Bit(l).trimmed().compare(kEntry, Qt::CaseInsensitive) == 0) {
            return true;
        }
    }
    return false;
}
}

struct XhostGuard::Private {
    XhostGuard *q = nullptr;
    QPointer<SystemdClient> systemd;
    QStringList holders;
    bool ours = false; // we granted it and must revoke it
    bool preexisting = false; // granted by someone else: never revoked
    qint64 since = 0;
    bool sweepScheduled = false;
    bool sweepDone = false;
    bool busy = false;
    std::deque<std::function<void()>> queue; // pending operations
    QStringList watched; // adopted holders watched on the system bus

    QString xhost() const
    {
        ToolProbe *probe = ToolProbe::shared();
        if (probe && probe->available()) {
            return probe->snapshot().xhost;
        }
        return QStandardPaths::findExecutable(QStringLiteral("xhost"));
    }

    QString markerPath() const
    {
        return Paths::fromEnvironment().xhostMarker();
    }

    // Runs xhost with args; done(ok, exitCode, stdout). ok=false on failure to start or timeout.
    void runXhost(const QStringList &args, std::function<void(bool, const QByteArray &)> done)
    {
        const QString program = xhost();
        if (program.isEmpty()) {
            done(false, {});
            return;
        }
        TestGuard::checkProgram(program);
        auto *p = new QProcess(q);
        p->setProgram(program);
        p->setArguments(args);
        p->setStandardInputFile(QProcess::nullDevice());
        p->setProcessChannelMode(QProcess::SeparateChannels);
        auto *timer = new QTimer(p);
        timer->setSingleShot(true);
        auto finished = std::make_shared<bool>(false);
        auto complete = [p, done, finished](bool ok) {
            if (*finished) {
                return;
            }
            *finished = true;
            const QByteArray out = p->readAllStandardOutput();
            p->deleteLater();
            done(ok, out);
        };
        QObject::connect(timer, &QTimer::timeout, p, [p, complete]() {
            qCWarning(SLB_LOG) << "xhost did not answer within 5 s";
            p->kill();
            complete(false);
        });
        QObject::connect(p, &QProcess::finished, p, [complete](int code, QProcess::ExitStatus status) {
            complete(status == QProcess::NormalExit && code == 0);
        });
        QObject::connect(p, &QProcess::errorOccurred, p, [complete](QProcess::ProcessError e) {
            if (e == QProcess::FailedToStart) {
                complete(false);
            }
        });
        timer->start(slbInterval(kTimeoutMs));
        p->start();
    }

    void enqueue(std::function<void()> op)
    {
        queue.push_back(std::move(op));
        if (!busy) {
            next();
        }
    }

    void next()
    {
        if (queue.empty()) {
            busy = false;
            return;
        }
        busy = true;
        auto op = std::move(queue.front());
        queue.pop_front();
        op();
    }

    void opDone()
    {
        QPointer<XhostGuard> self(q);
        QTimer::singleShot(0, q, [self]() {
            if (self) {
                self->d->next();
            }
        });
    }

    bool ensureRuntimeDir(const QString &dir) const
    {
        const QByteArray name = QFile::encodeName(dir);
        struct stat st{};
        if (::lstat(name.constData(), &st) != 0) {
            if (errno != ENOENT || ::mkdir(name.constData(), 0700) != 0 || ::lstat(name.constData(), &st) != 0) {
                return false;
            }
        }
        return S_ISDIR(st.st_mode) && st.st_uid == ::getuid();
    }

    void writeMarker()
    {
        const QString path = markerPath();
        if (path.startsWith(QLatin1Char('/')) == false || !ensureRuntimeDir(QFileInfo(path).path())) {
            qCWarning(SLB_LOG) << "xhost marker: no usable runtime directory";
            return;
        }
        QLockFile lock(path + QStringLiteral(".lock"));
        lock.setStaleLockTime(slbInterval(10000));
        if (!lock.tryLock(0)) {
            lock.removeStaleLockFile();
            lock.tryLock(0);
        }
        QJsonObject o;
        o.insert(QStringLiteral("v"), 1);
        o.insert(QStringLiteral("display"), qEnvironmentVariable("DISPLAY"));
        o.insert(QStringLiteral("ours"), ours);
        o.insert(QStringLiteral("holders"), QJsonArray::fromStringList(holders));
        o.insert(QStringLiteral("since"), since);
        writeFileAtomic(path, QJsonDocument(o).toJson(QJsonDocument::Compact), 0600);
    }

    void removeMarker()
    {
        const QString path = markerPath();
        QLockFile lock(path + QStringLiteral(".lock"));
        lock.tryLock(0);
        QFile::remove(path);
    }

    void doAcquire(const QString &scope, std::function<void(bool, const QString &)> done)
    {
        if (holders.contains(scope)) {
            done(true, {});
            opDone();
            return;
        }
        if (!holders.isEmpty()) {
            holders.append(scope);
            writeMarker();
            done(true, {});
            opDone();
            return;
        }
        // First holder: list → grant → list
        runXhost({}, [this, scope, done](bool ok, const QByteArray &out) {
            if (!ok) {
                done(false, QStringLiteral("S31"));
                opDone();
                return;
            }
            if (listed(out)) {
                // `ours` still set: our own grant, left over from a revoke that failed (or from a
                // grant nobody could verify). It stays ours, so the last release revokes it.
                preexisting = !ours;
                holders.append(scope);
                since = QDateTime::currentMSecsSinceEpoch();
                writeMarker();
                done(true, {});
                opDone();
                return;
            }
            runXhost({kGrant}, [this, scope, done](bool, const QByteArray &) {
                runXhost({}, [this, scope, done](bool ok2, const QByteArray &out2) {
                    if (!ok2 || !listed(out2)) {
                        qCWarning(SLB_LOG) << "xhost grant could not be verified";
                        done(false, QStringLiteral("S31"));
                        if (ok2) {
                            opDone(); // the list answered: the entry is not there
                            return;
                        }
                        // The grant was sent and nobody knows whether it took: take it back. When
                        // that cannot be verified either, the entry counts as ours (marker kept),
                        // so the next release or sweep revokes it.
                        ours = true;
                        preexisting = false;
                        since = QDateTime::currentMSecsSinceEpoch();
                        revoke([this]() {
                            opDone();
                        });
                        return;
                    }
                    preexisting = false;
                    ours = true;
                    holders.append(scope);
                    since = QDateTime::currentMSecsSinceEpoch();
                    writeMarker();
                    Q_EMIT q->grantChanged(true);
                    done(true, {});
                    opDone();
                });
            });
        });
    }

    void revoke(std::function<void()> after)
    {
        runXhost({kRevoke}, [this, after](bool, const QByteArray &) {
            runXhost({}, [this, after](bool ok, const QByteArray &out) {
                if (!ok || listed(out)) {
                    qCWarning(SLB_LOG) << "xhost grant for root could not be revoked";
                    writeMarker(); // keep ours=true for a later sweep
                    Q_EMIT q->revokeFailed(ok ? QStringLiteral("SI:localuser:root is still in the X access list")
                                              : QStringLiteral("xhost did not answer"));
                } else {
                    ours = false;
                    removeMarker();
                    Q_EMIT q->grantChanged(false);
                }
                after();
            });
        });
    }

    void doRelease(const QString &scope)
    {
        if (!holders.removeAll(scope)) {
            opDone();
            return;
        }
        if (!holders.isEmpty()) {
            writeMarker();
            opDone();
            return;
        }
        if (ours) {
            revoke([this]() {
                opDone();
            });
            return;
        }
        preexisting = false;
        removeMarker();
        opDone();
    }

    void doSweep()
    {
        sweepDone = true;
        const auto doc = readJsonFile(markerPath(), 64 * 1024);
        if (!doc || !doc->isObject()) {
            opDone();
            return;
        }
        const QJsonObject o = doc->object();
        if (o.value(QStringLiteral("display")).toString() != qEnvironmentVariable("DISPLAY")) {
            removeMarker(); // another X server: nothing of ours is in its access list
            opDone();
            return;
        }
        QStringList names;
        for (const QJsonValue &v : o.value(QStringLiteral("holders")).toArray()) {
            const QString name = v.toString();
            if (name.startsWith(kRootPrefix) && name.endsWith(QLatin1String(".scope"))) {
                names.append(name);
            }
        }
        const bool markerOurs = o.value(QStringLiteral("ours")).toBool();
        const qint64 markerSince = static_cast<qint64>(o.value(QStringLiteral("since")).toDouble());
        auto finishSweep = [this, markerOurs, markerSince](const QStringList &active) {
            if (!active.isEmpty()) {
                for (const QString &n : active) {
                    if (!holders.contains(n)) {
                        holders.append(n);
                    }
                    if (systemd && !watched.contains(n)) {
                        watched.append(n);
                        systemd->watchUnit(SystemdClient::Bus::System, n);
                    }
                }
                ours = markerOurs;
                preexisting = !markerOurs;
                since = markerSince;
                writeMarker();
                if (ours) {
                    Q_EMIT q->grantChanged(true);
                }
                opDone();
                return;
            }
            if (markerOurs) {
                ours = true;
                revoke([this]() {
                    opDone();
                });
                return;
            }
            removeMarker();
            opDone();
        };
        if (names.isEmpty() || !systemd) {
            finishSweep({});
            return;
        }
        QPointer<XhostGuard> self(q);
        systemd->listUnits(SystemdClient::Bus::System, names, [self, finishSweep](const QList<SystemdClient::UnitState> &units) {
            if (!self) {
                return;
            }
            QStringList active;
            for (const SystemdClient::UnitState &u : units) {
                if (u.activeState == QLatin1String("active") || u.activeState == QLatin1String("activating") || u.activeState == QLatin1String("deactivating")) {
                    active.append(u.name);
                }
            }
            finishSweep(active);
        });
    }

    void onUnitGone(const QString &name)
    {
        if (!watched.contains(name)) {
            return;
        }
        watched.removeAll(name);
        if (systemd) {
            systemd->unwatchUnit(SystemdClient::Bus::System, name);
        }
        q->release(name);
    }
};

XhostGuard::XhostGuard(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
}

XhostGuard::~XhostGuard()
{
    // Holders keep the grant and the marker; running xhost calls are left to finish on their own.
    for (QProcess *p : findChildren<QProcess *>(Qt::FindDirectChildrenOnly)) {
        p->disconnect();
        p->setParent(nullptr);
        // the timeout timer is the sender of its own connection, so p->disconnect() leaves it armed:
        // it would call back into this guard after it is gone. It may still stop a hanging xhost.
        for (QTimer *timer : p->findChildren<QTimer *>(Qt::FindDirectChildrenOnly)) {
            timer->disconnect();
            QObject::connect(timer, &QTimer::timeout, p, &QProcess::kill);
        }
        if (p->state() == QProcess::NotRunning) {
            delete p;
        } else {
            QObject::connect(p, &QProcess::finished, p, &QObject::deleteLater);
        }
    }
    if (s_shared == this) {
        s_shared = nullptr;
    }
}

XhostGuard *XhostGuard::shared()
{
    if (!s_shared) {
        s_shared = new XhostGuard(QCoreApplication::instance());
    }
    return s_shared;
}

void XhostGuard::setSharedForTesting(XhostGuard *guard)
{
    s_shared = guard;
}

void XhostGuard::setSystemdClient(SystemdClient *client)
{
    if (d->systemd == client) {
        return;
    }
    if (d->systemd) {
        d->systemd->disconnect(this);
    }
    d->systemd = client;
    if (client) {
        connect(client, &SystemdClient::unitRemoved, this, [this](SystemdClient::Bus bus, const QString &name) {
            if (bus == SystemdClient::Bus::System) {
                d->onUnitGone(name);
            }
        });
        connect(client, &SystemdClient::unitChanged, this, [this](SystemdClient::Bus bus, const SystemdClient::UnitState &state) {
            if (bus == SystemdClient::Bus::System && (state.activeState == QLatin1String("inactive") || state.activeState == QLatin1String("failed"))) {
                d->onUnitGone(state.name);
            }
        });
        if (!d->sweepScheduled) {
            d->sweepScheduled = true;
            QPointer<XhostGuard> self(this);
            QTimer::singleShot(0, this, [self]() {
                if (self && !self->d->sweepDone) {
                    self->sweep();
                }
            });
        }
    }
}

void XhostGuard::acquire(const QString &scopeName, std::function<void(bool ok, const QString &errorCode)> done)
{
    auto reply = [done](bool ok, const QString &code) {
        if (done) {
            done(ok, code);
        }
    };
    if (d->xhost().isEmpty()) {
        QTimer::singleShot(0, this, [reply]() {
            reply(false, QStringLiteral("S31"));
        });
        return;
    }
    d->enqueue([this, scopeName, reply]() {
        d->doAcquire(scopeName, reply);
    });
}

void XhostGuard::release(const QString &scopeName)
{
    d->enqueue([this, scopeName]() {
        d->doRelease(scopeName);
    });
}

void XhostGuard::sweep()
{
    if (d->sweepDone) {
        return;
    }
    d->sweepDone = true;
    d->enqueue([this]() {
        d->doSweep();
    });
}

int XhostGuard::holders() const
{
    return int(d->holders.size());
}

bool XhostGuard::granted() const
{
    return d->ours;
}
}
