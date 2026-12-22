// SPDX-License-Identifier: GPL-2.0-or-later
//
// See truststore.h. trust.json of one widget instance.
//
// File: {"v":1, "roots":{key:{path, approvedMs, sha256, dev, ino, size, mtimeNs, ctimeNs (decimal
// strings), commandDigest, command}}, "appImageSigners":{key:{fingerprint, firstSeenMs,
// lastSeenMs}}, "acknowledged":{key:{code:ms}}, "sidecars":{folderId:{path, ownerUid, trustedMs}}}.
//
// Loading happens on first use (the constructor does no I/O) under the mutex, so a worker thread
// may call the const queries (ItemStore's sidecar reads use sidecarTrusted). Every change rewrites
// the whole file synchronously on the calling (GUI) thread: it is small and local, and an approval
// must be on disk before the launch it allows continues. Before a write the state directory
// (stateBase/<token>) and stateBase are created 0700 or tightened to 0700; a directory that is a
// symlink or belongs to someone else is never written into, the change then stays in memory for
// this session only and is logged.
//
// A file that is not a regular file owned by the user, larger than 1 MiB or not JSON is renamed to
// trust.json.corrupt-<ms>; a file with "v" > 1 to trust.json.v<N>.bak; the store then starts empty
// (every root item needs a new approval: the safe direction).
//
// approveRoot hashes on SLB::workerPool(): open(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC), fstat,
// regular-file check, SHA-256 of the fd (QCryptographicHash; the same digest as
// slbsafety::sha256File, which lives in the helper library), then stores the pin on the GUI thread
// and emits rootApproved. revokeRoot also drops the item's acknowledgements.
//
// acknowledgeWarning refuses the codes that are never acknowledged in any context: the always-Block
// codes S06 S14 S20 S21 S29 S34 S38 S41 S42 S43, the "confirmed at every launch" codes S10 S11 S15 and the
// folder-status-only codes S35 S36. Whether a user-side Warning such as S01 may be acknowledged is
// SafetyChecker's decision (it knows user vs root).

#include "truststore.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QMutex>
#include <QPointer>
#include <QtConcurrent/QtConcurrentRun>

#include <cerrno>
#include <cstring>
#include <utility>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "jsonutil.h"
#include "slbglobal.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
constexpr qint64 kMaxFileBytes = 1024 * 1024;
constexpr int kFileVersion = 1;

const QStringList &neverAcknowledged()
{
    static const QStringList codes = {u"S06"_s, u"S10"_s, u"S11"_s, u"S14"_s, u"S15"_s, u"S20"_s, u"S21"_s,
                                      u"S29"_s, u"S34"_s, u"S35"_s, u"S36"_s, u"S38"_s, u"S41"_s, u"S42"_s, u"S43"_s};
    return codes;
}

qint64 nowMs()
{
    return QDateTime::currentMSecsSinceEpoch();
}

struct HashResult {
    bool ok = false;
    QString error;
    RootItemSpec::Pin pin;
};

HashResult hashFile(const QString &path)
{
    HashResult r;
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        r.error = u"cannot open %1: %2"_s.arg(path, QString::fromLocal8Bit(std::strerror(errno)));
        return r;
    }
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        r.error = u"%1 is not a regular file"_s.arg(path);
        return r;
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    char buf[1 << 16];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            r.error = u"cannot read %1: %2"_s.arg(path, QString::fromLocal8Bit(std::strerror(errno)));
            ::close(fd);
            return r;
        }
        if (n == 0) {
            break;
        }
        hash.addData(QByteArrayView(buf, n));
    }
    ::close(fd);
    r.pin.sha256 = QString::fromLatin1(hash.result().toHex());
    r.pin.dev = quint64(st.st_dev);
    r.pin.ino = quint64(st.st_ino);
    r.pin.size = qint64(st.st_size);
    r.pin.mtimeNs = qint64(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
    r.pin.ctimeNs = qint64(st.st_ctim.tv_sec) * 1000000000LL + st.st_ctim.tv_nsec;
    r.ok = true;
    return r;
}

/// Creates `dir` 0700 when missing, tightens a wider mode; false when it is a symlink, not a
/// directory or not ours.
bool ensurePrivateDir(const QString &dir)
{
    const QByteArray path = QFile::encodeName(dir);
    struct stat st;
    if (::lstat(path.constData(), &st) != 0) {
        if (errno != ENOENT) {
            return false;
        }
        if (::mkdir(path.constData(), 0700) != 0 && errno != EEXIST) {
            return false;
        }
        if (::lstat(path.constData(), &st) != 0) {
            return false;
        }
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode) || st.st_uid != ::getuid()) {
        return false;
    }
    if ((st.st_mode & 07777) != 0700 && ::chmod(path.constData(), 0700) != 0) {
        return false;
    }
    return true;
}
}

struct TrustStore::Private {
    QString file;
    mutable QMutex mutex;
    mutable bool loaded = false;
    mutable QJsonObject roots, signers, acknowledged, sidecars;
    QString failNextApproval; // tests only

    void loadLocked() const
    {
        if (loaded || file.isEmpty()) {
            return; // no file yet (setFile comes later): an empty store in memory
        }
        loaded = true;
        const QByteArray path = QFile::encodeName(file);
        struct stat st;
        if (::lstat(path.constData(), &st) != 0) {
            return; // no file yet: empty store
        }
        auto renameAside = [this](const QString &suffix) {
            const QString target = file + suffix;
            if (!QFile::rename(file, target)) {
                qCWarning(SLB_LOG) << "trust store: cannot move aside" << file;
            } else {
                qCWarning(SLB_LOG) << "trust store: moved" << file << "to" << target << "- every root item needs a new approval";
            }
        };
        if (!S_ISREG(st.st_mode) || st.st_uid != ::getuid() || st.st_size > kMaxFileBytes) {
            renameAside(u".corrupt-"_s + QString::number(nowMs()));
            return;
        }
        const std::optional<QJsonDocument> doc = readJsonFile(file, kMaxFileBytes);
        if (!doc || !doc->isObject()) {
            renameAside(u".corrupt-"_s + QString::number(nowMs()));
            return;
        }
        const QJsonObject o = doc->object();
        const int v = o.value(u"v"_s).toInt(0);
        if (v > kFileVersion) {
            renameAside(u".v"_s + QString::number(v) + u".bak"_s);
            return;
        }
        roots = o.value(u"roots"_s).toObject();
        signers = o.value(u"appImageSigners"_s).toObject();
        acknowledged = o.value(u"acknowledged"_s).toObject();
        sidecars = o.value(u"sidecars"_s).toObject();
    }

    /// Writes the whole file. Called with the mutex held.
    void saveLocked() const
    {
        if (file.isEmpty()) {
            qCWarning(SLB_LOG) << "trust store: no file set; the change stays in memory";
            return;
        }
        const QString stateDir = QFileInfo(file).absolutePath();
        const QString stateBase = QFileInfo(stateDir).absolutePath();
        if (!QDir().mkpath(QFileInfo(stateBase).absolutePath()) || !ensurePrivateDir(stateBase) || !ensurePrivateDir(stateDir)) {
            qCWarning(SLB_LOG) << "trust store: refusing to write into" << stateDir << "(missing, not a private directory, or not ours)";
            return;
        }
        const QJsonObject o{{u"v"_s, kFileVersion},
                            {u"roots"_s, roots},
                            {u"appImageSigners"_s, signers},
                            {u"acknowledged"_s, acknowledged},
                            {u"sidecars"_s, sidecars}};
        if (!writeFileAtomic(file, compactJson(o).toUtf8(), 0600)) {
            qCWarning(SLB_LOG) << "trust store: cannot write" << file;
        }
    }
};

TrustStore::TrustStore(const QString &file, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->file = file;
}

TrustStore::~TrustStore() = default;

void TrustStore::setFile(const QString &file)
{
    QMutexLocker lock(&d->mutex);
    if (d->file == file) {
        return;
    }
    d->file = file;
    d->loaded = false;
    d->roots = d->signers = d->acknowledged = d->sidecars = QJsonObject();
}

QString TrustStore::file() const
{
    QMutexLocker lock(&d->mutex);
    return d->file;
}

std::optional<RootItemSpec::Pin> TrustStore::rootPin(const QString &key) const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    if (!d->roots.contains(key)) {
        return std::nullopt;
    }
    const QJsonObject r = d->roots.value(key).toObject();
    RootItemSpec::Pin pin;
    pin.sha256 = r.value(u"sha256"_s).toString();
    pin.dev = r.value(u"dev"_s).toString().toULongLong();
    pin.ino = r.value(u"ino"_s).toString().toULongLong();
    pin.size = r.value(u"size"_s).toString().toLongLong();
    pin.mtimeNs = r.value(u"mtimeNs"_s).toString().toLongLong();
    pin.ctimeNs = r.value(u"ctimeNs"_s).toString().toLongLong();
    return pin;
}

void TrustStore::approveRoot(const QString &key, const QString &path, const QString &commandDigest, const QJsonObject &command)
{
    QPointer<TrustStore> self(this);
    const QString failWith = std::exchange(d->failNextApproval, QString());
    auto future = QtConcurrent::run(SLB::workerPool(), [path, failWith] {
        if (!failWith.isEmpty()) {
            HashResult failed;
            failed.error = failWith;
            return failed;
        }
        return hashFile(path);
    });
    future.then(this, [self, key, path, commandDigest, command](const HashResult &r) {
        if (!self) {
            return;
        }
        if (!r.ok) {
            qCWarning(SLB_LOG) << "trust store: approval of" << key << "failed:" << r.error;
            Q_EMIT self->rootApproved(key, false, r.error);
            return;
        }
        self->approveRootPinned(key, path, commandDigest, command, r.pin);
        Q_EMIT self->rootApproved(key, true, QString());
    });
}

#ifdef SLB_TESTING
void TrustStore::failNextRootApprovalForTesting(const QString &error)
{
    d->failNextApproval = error;
}
#endif

void TrustStore::approveRootPinned(const QString &key, const QString &path, const QString &commandDigest, const QJsonObject &command,
                                   const RootItemSpec::Pin &pin)
{
    {
        QMutexLocker lock(&d->mutex);
        d->loadLocked();
        const QJsonObject entry{{u"path"_s, path},
                                {u"approvedMs"_s, double(nowMs())},
                                {u"sha256"_s, pin.sha256},
                                {u"dev"_s, QString::number(pin.dev)},
                                {u"ino"_s, QString::number(pin.ino)},
                                {u"size"_s, QString::number(pin.size)},
                                {u"mtimeNs"_s, QString::number(pin.mtimeNs)},
                                {u"ctimeNs"_s, QString::number(pin.ctimeNs)},
                                {u"commandDigest"_s, commandDigest},
                                {u"command"_s, command}};
        d->roots.insert(key, entry);
        d->saveLocked();
    }
    Q_EMIT changed(key);
}

QString TrustStore::rootCommandDigest(const QString &key) const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return d->roots.value(key).toObject().value(u"commandDigest"_s).toString();
}

QJsonObject TrustStore::rootEntries() const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return d->roots;
}

void TrustStore::revokeRoot(const QString &key)
{
    revokeRoots({key});
}

void TrustStore::revokeRoots(const QStringList &keys)
{
    QStringList changedKeys;
    {
        QMutexLocker lock(&d->mutex);
        d->loadLocked();
        for (const QString &key : keys) {
            const bool hadRoot = d->roots.contains(key);
            const bool hadAcks = d->acknowledged.contains(key);
            d->roots.remove(key);
            d->acknowledged.remove(key);
            if (hadRoot || hadAcks) {
                changedKeys.append(key);
            }
        }
        if (!changedKeys.isEmpty()) {
            d->saveLocked();
        }
    }
    for (const QString &key : std::as_const(changedKeys)) {
        Q_EMIT changed(key);
    }
}

void TrustStore::trustSidecar(const QString &folderId, const QString &path, uint ownerUid)
{
    {
        QMutexLocker lock(&d->mutex);
        d->loadLocked();
        d->sidecars.insert(folderId, QJsonObject{{u"path"_s, path}, {u"ownerUid"_s, double(ownerUid)}, {u"trustedMs"_s, double(nowMs())}});
        d->saveLocked();
    }
    Q_EMIT changed(u"folder:"_s + folderId);
}

bool TrustStore::sidecarTrusted(const QString &folderId, const QString &path, uint ownerUid) const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    if (!d->sidecars.contains(folderId)) {
        return false;
    }
    const QJsonObject s = d->sidecars.value(folderId).toObject();
    // The trust lapses when the owner or the path changes.
    return s.value(u"path"_s).toString() == path && s.value(u"ownerUid"_s).toDouble(-1) == double(ownerUid);
}

void TrustStore::revokeSidecar(const QString &folderId)
{
    {
        QMutexLocker lock(&d->mutex);
        d->loadLocked();
        if (!d->sidecars.contains(folderId)) {
            return;
        }
        d->sidecars.remove(folderId);
        d->saveLocked();
    }
    Q_EMIT changed(u"folder:"_s + folderId);
}

void TrustStore::clearAcknowledged(const QString &key)
{
    {
        QMutexLocker lock(&d->mutex);
        d->loadLocked();
        if (key.isEmpty()) {
            if (d->acknowledged.isEmpty()) {
                return;
            }
            d->acknowledged = QJsonObject();
        } else {
            if (!d->acknowledged.contains(key)) {
                return;
            }
            d->acknowledged.remove(key);
        }
        d->saveLocked();
    }
    Q_EMIT changed(key);
}

QString TrustStore::appImageSigner(const QString &key) const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return d->signers.value(key).toObject().value(u"fingerprint"_s).toString();
}

qint64 TrustStore::appImageSignerFirstSeenMs(const QString &key) const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return qint64(d->signers.value(key).toObject().value(u"firstSeenMs"_s).toDouble(0));
}

QJsonObject TrustStore::signerEntries() const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return d->signers;
}

QJsonObject TrustStore::acknowledgedEntries() const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return d->acknowledged;
}

QJsonObject TrustStore::sidecarEntries() const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return d->sidecars;
}

void TrustStore::setAppImageSigner(const QString &key, const QString &fingerprint)
{
    {
        QMutexLocker lock(&d->mutex);
        d->loadLocked();
        QJsonObject entry = d->signers.value(key).toObject();
        const qint64 now = nowMs();
        if (fingerprint.isEmpty()) {
            if (!d->signers.contains(key)) {
                return;
            }
            d->signers.remove(key);
        } else {
            if (entry.value(u"fingerprint"_s).toString() != fingerprint) {
                entry.insert(u"fingerprint"_s, fingerprint);
                entry.insert(u"firstSeenMs"_s, double(now));
            }
            entry.insert(u"lastSeenMs"_s, double(now));
            d->signers.insert(key, entry);
        }
        d->saveLocked();
    }
    Q_EMIT changed(key);
}

bool TrustStore::warningAcknowledged(const QString &key, const QString &code) const
{
    QMutexLocker lock(&d->mutex);
    d->loadLocked();
    return d->acknowledged.value(key).toObject().contains(code);
}

void TrustStore::acknowledgeWarning(const QString &key, const QString &code)
{
    if (key.isEmpty() || code.isEmpty() || neverAcknowledged().contains(code)) {
        qCWarning(SLB_LOG) << "trust store: refusing to acknowledge" << code << "for" << key << "(never acknowledged)";
        return;
    }
    {
        QMutexLocker lock(&d->mutex);
        d->loadLocked();
        QJsonObject acks = d->acknowledged.value(key).toObject();
        acks.insert(code, double(nowMs()));
        d->acknowledged.insert(key, acks);
        d->saveLocked();
    }
    Q_EMIT changed(key);
}
}
