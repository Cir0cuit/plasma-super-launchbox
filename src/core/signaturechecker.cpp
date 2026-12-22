// SPDX-License-Identifier: GPL-2.0-or-later
//
// See signaturechecker.h. Implementation notes:
//
//  * Items: only kind AppImage with hints.appImageType == 2 take part. Each has an Entry with its
//    identity (canonicalPath, size, mtimeNs, inode — the IconProvider cache key). An entry
//    whose identity is new or changed becomes Pending ("checking") and is scheduled.
//  * Scheduling: setItems restarts a 2 s debounce (slbInterval) and then queues every Pending entry
//    at the back of one process-wide FIFO (CheckQueue) that runs a single verification at a time
//    across all instances. check(), whenReady() and refresh() queue at the front without the
//    debounce, because a launch is waiting.
//  * One verification (VerifyJob): (1) unless refresh() forced it, the cache file
//    cacheBase/icons/<cacheKey>.sig.json is read in SLB::workerPool(); a valid entry ends the job
//    without any process. (2) `slb-probe digest <file>` (async QProcess, environment PATH, HOME,
//    LANG, LC_ALL from this process plus QT_QPA_PLATFORM=offscreen, stdin closed, stderr dropped,
//    stdout ≤ 256 KiB, 10 s plus 1 s per 20 MB of the file, because a signed file is read to its
//    end; whenReady() has its own, shorter timeout). "signed": false → Unsigned. (3) gpg in a fresh QTemporaryDir
//    runtimeBase/gpg-XXXXXX (0700; key.asc, sig.asc, digest.txt written 0600; digest.txt holds the
//    hex digest without a newline, which is what appimagetool signs): `--import`, then `--verify`
//    with `--status-fd 1`, each 15 s, environment exactly PATH=/usr/bin:/bin LANG=C LC_ALL=C. The
//    directory is removed when the job ends. (4) Status lines → BADSIG: Bad; else VALIDSIG with exit
//    0: Valid with the last field (primary key fingerprint); else CannotVerify.
//  * TOFU: a Valid result with no signer in the TrustStore records the fingerprint silently.
//    "signer-changed" and S11 are computed when asked (state(), findings()), from the TrustStore, so
//    trustNewKey() and changes made elsewhere apply at once; TrustStore::changed(key) re-emits
//    stateChanged(key).
//  * Cache: Unsigned, Valid, Bad and the CannotVerify results that come from gpg's verdict
//    on the file (no public key, ERRSIG, no status line, non-zero exit) are written atomically
//    (0600, directory 0700) in the worker pool. Results caused by this machine (gpg or probe
//    missing, timeouts, no runtime directory, I/O errors) are not cached, so installing gpg later
//    is not masked; an entry with reason "gpg-missing" is re-checked when setTools brings a gpg.
//  * Disabled (setEnabled(false)): state "" / NotApplicable / no findings for every key, the queue
//    entries of this instance are dropped, a running job is abandoned, waiters get NotApplicable.
//    The item list is still remembered, so enabling again schedules the checks.
//  * gpg creates a socket directory below /run/user/<uid>/gnupg for every homedir, even with
//    --no-autostart; the job removes it again when it is empty (removeGpgSocketDir).
//  * Processes are never waited for synchronously. A job that is destroyed while a process runs
//    detaches the QProcess, kills it and lets it delete itself when it has finished.
//  * Choices made here: findings carry Severity::Warning (the user-side severity
//    of S10/S11; SafetyChecker raises S10 to Block for root items); S11 fingerprints are written as
//    groups of four hex digits separated by spaces; details().firstSeenMs is the TOFU record's
//    (TrustStore::appImageSignerFirstSeenMs, 0 when none); errorText is "gpg" while enabled without
//    a gpg, else "".

#include "signaturechecker.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <QThreadPool>
#include <QTemporaryDir>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>

#include <optional>

#include <unistd.h>

#include "appimage.h"
#include "jsonutil.h"
#include "slbglobal.h"
#include "testguard.h"
#include "truststore.h"

namespace SLB
{
namespace
{
constexpr int kDebounceMs = 2000;
constexpr int kGpgTimeoutMs = 15000;
constexpr qint64 kMaxProcessOutput = 256 * 1024;
constexpr qint64 kMaxCacheFile = 64 * 1024;

using Status = SignatureState::Status;

struct Identity {
    QString path;
    qint64 size = 0;
    qint64 mtimeNs = 0;
    quint64 inode = 0;
    bool operator==(const Identity &) const = default;
};

Identity identityOf(const ItemInfo &info)
{
    return {info.canonicalPath.isEmpty() ? info.path : info.canonicalPath, info.size, info.mtimeNs, info.inode};
}

/// The cache key, shared with IconProvider.
QString cacheKeyOf(const Identity &id)
{
    const QString material = id.path + QChar(0) + QString::number(id.size) + QChar(0) + QString::number(id.mtimeNs) + QChar(0) + QString::number(id.inode);
    return QString::fromLatin1(QCryptographicHash::hash(material.toUtf8(), QCryptographicHash::Sha1).toHex());
}

bool takesPart(const ItemInfo &info)
{
    return info.kind == Kind::AppImage && info.hints.appImageType == 2;
}

QString groupFingerprint(const QString &fpr)
{
    QString out;
    for (qsizetype i = 0; i < fpr.size(); i += 4) {
        if (!out.isEmpty()) {
            out += QLatin1Char(' ');
        }
        out += fpr.mid(i, 4);
    }
    return out;
}

struct Outcome {
    Status status = Status::CannotVerify;
    QString fingerprint;
    QString reason;
    bool cacheable = false;
    bool fromCache = false;
};

QString cacheState(Status s)
{
    switch (s) {
    case Status::Unsigned:
        return QStringLiteral("unsigned");
    case Status::Valid:
        return QStringLiteral("valid");
    case Status::Bad:
        return QStringLiteral("bad");
    default:
        return QStringLiteral("error");
    }
}

std::optional<Outcome> outcomeFromCache(const QJsonObject &o)
{
    if (o.value(QStringLiteral("v")).toInt() != 1) {
        return std::nullopt;
    }
    const QString state = o.value(QStringLiteral("state")).toString();
    Outcome out;
    out.fromCache = true;
    out.fingerprint = o.value(QStringLiteral("fingerprint")).toString();
    out.reason = o.value(QStringLiteral("error")).toString();
    if (state == QLatin1String("unsigned")) {
        out.status = Status::Unsigned;
    } else if (state == QLatin1String("valid") && !out.fingerprint.isEmpty()) {
        out.status = Status::Valid;
    } else if (state == QLatin1String("bad")) {
        out.status = Status::Bad;
    } else if (state == QLatin1String("error")) {
        out.status = Status::CannotVerify;
    } else {
        return std::nullopt;
    }
    return out;
}

/// gpg ≥ 2.1 creates /run/user/<uid>/gnupg/d.<zbase32(sha1(homedir)[0..15])> for every homedir that
/// is not the default one, also with --no-autostart. Removing that (empty) directory after a check
/// keeps one leftover per verification out of the user's runtime directory. rmdir never removes a
/// directory that is not empty.
void removeGpgSocketDir(const QString &homedir)
{
    static const char alphabet[] = "ybndrfg8ejkmcpqxot1uwisza345h769";
    const QByteArray sha = QCryptographicHash::hash(homedir.toUtf8(), QCryptographicHash::Sha1).left(15);
    QString suffix;
    quint32 buffer = 0;
    int bits = 0;
    for (char c : sha) {
        buffer = (buffer << 8) | quint8(c);
        bits += 8;
        while (bits >= 5) {
            suffix += QLatin1Char(alphabet[(buffer >> (bits - 5)) & 31]);
            bits -= 5;
        }
    }
    const QString uid = QString::number(::getuid());
    for (const QString &base : {QStringLiteral("/run/user/"), QStringLiteral("/var/run/user/")}) {
        QDir().rmdir(base + uid + QStringLiteral("/gnupg/d.") + suffix);
    }
}

/// Kills a process without waiting for it; it deletes itself once it has finished.
void abandon(QProcess *p)
{
    if (!p) {
        return;
    }
    QObject::disconnect(p, nullptr, nullptr, nullptr);
    p->setParent(nullptr);
    if (p->state() == QProcess::NotRunning) {
        p->deleteLater();
        return;
    }
    QObject::connect(p, &QProcess::finished, p, &QObject::deleteLater);
    QObject::connect(p, &QProcess::errorOccurred, p, [p](QProcess::ProcessError e) {
        if (e == QProcess::FailedToStart) {
            p->deleteLater();
        }
    });
    p->kill();
}

// ------------------------------------------------------------------------------- process-wide queue

/// One verification at a time for the whole process. Entries hold a start function; the
/// job calls `done` exactly once when it ends (also when its owner is destroyed). `giveWay` asks
/// the owner of the running entry to end it early and queue it again (true when it did).
class CheckQueue : public QObject
{
public:
    using Start = std::function<void(std::function<void()> done)>;
    using GiveWay = std::function<bool()>;

    static CheckQueue *instance()
    {
        if (!s_queue) {
            s_queue = new CheckQueue(QCoreApplication::instance());
        }
        return s_queue;
    }

    /// The queue if it exists; never creates one (destructors during shutdown).
    static CheckQueue *existing()
    {
        return s_queue;
    }

    void add(QObject *owner, const QString &key, bool front, Start start, GiveWay giveWay)
    {
        if (m_running && m_currentOwner == owner && m_currentKey == key) {
            return;
        }
        for (qsizetype i = 0; i < m_items.size(); ++i) {
            if (m_items[i].owner == owner && m_items[i].key == key) {
                if (front && i > 0) {
                    m_items.move(i, 0);
                }
                return;
            }
        }
        Item item{QPointer<QObject>(owner), key, std::move(start), std::move(giveWay)};
        if (front) {
            m_items.prepend(std::move(item));
        } else {
            m_items.append(std::move(item));
        }
        QTimer::singleShot(0, this, [this]() {
            pump();
        });
    }

    /// Drops queued entries of `owner` (all when keys is empty).
    void remove(QObject *owner, const QStringList &keys = {})
    {
        m_items.removeIf([&](const Item &i) {
            return !i.owner || (i.owner == owner && (keys.isEmpty() || keys.contains(i.key)));
        });
    }

    /// A launch waits for the result of (owner, key): a running check of something else, which
    /// may read a large file for minutes, gives way if its owner agrees (nobody waits for it).
    void makeWayFor(QObject *owner, const QString &key)
    {
        if (!m_running || (m_currentOwner == owner && m_currentKey == key) || !m_currentGiveWay) {
            return;
        }
        const GiveWay giveWay = m_currentGiveWay; // ending the job clears the member
        giveWay();
    }

    bool pending(QObject *owner, const QString &key) const
    {
        if (m_running && m_currentOwner == owner && m_currentKey == key) {
            return true;
        }
        return std::any_of(m_items.cbegin(), m_items.cend(), [&](const Item &i) {
            return i.owner == owner && i.key == key;
        });
    }

private:
    explicit CheckQueue(QObject *parent)
        : QObject(parent)
    {
    }

    struct Item {
        QPointer<QObject> owner;
        QString key;
        Start start;
        GiveWay giveWay;
    };

    void pump()
    {
        while (!m_running && !m_items.isEmpty()) {
            Item item = m_items.takeFirst();
            if (!item.owner) {
                continue;
            }
            m_running = true;
            m_currentOwner = item.owner.data();
            m_currentKey = item.key;
            m_currentGiveWay = std::move(item.giveWay);
            auto called = std::make_shared<bool>(false);
            QPointer<CheckQueue> self(this);
            item.start([self, called]() {
                if (*called || !self) {
                    return;
                }
                *called = true;
                self->m_running = false;
                self->m_currentOwner = nullptr;
                self->m_currentKey.clear();
                self->m_currentGiveWay = nullptr;
                QTimer::singleShot(0, self.data(), [self]() {
                    if (self) {
                        self->pump();
                    }
                });
            });
        }
    }

    static inline QPointer<CheckQueue> s_queue;
    QList<Item> m_items;
    bool m_running = false;
    QObject *m_currentOwner = nullptr;
    QString m_currentKey;
    GiveWay m_currentGiveWay;
};

// ------------------------------------------------------------------------------------ one check

/// The steps of one verification. Lives as a child of its SignatureChecker. The queue's `done` runs
/// exactly once (at the latest from the destructor), then `onFinished` at most once.
class VerifyJob : public QObject
{
public:
    using Finished = std::function<void(const QString &key, const Outcome &outcome)>;

    struct Input {
        QString key;
        Identity id;
        QString cacheFile;
        QString probe;
        QString gpg;
        QString runtimeBase;
        bool force = false;
    };

    VerifyJob(const Input &in, std::function<void()> done, Finished onFinished, QObject *parent)
        : QObject(parent)
        , m_in(in)
        , m_done(std::move(done))
        , m_onFinished(std::move(onFinished))
    {
        m_timer.setSingleShot(true);
        connect(&m_timer, &QTimer::timeout, this, [this]() {
            m_timedOut = true;
            if (m_proc) {
                m_proc->kill();
            }
        });
    }

    ~VerifyJob() override
    {
        abandon(m_proc.data());
        if (m_gpgHome) {
            removeGpgSocketDir(m_gpgHome->path());
            m_gpgHome.reset();
        }
        if (m_done) {
            m_done();
        }
    }

    const Input &input() const
    {
        return m_in;
    }

    void start()
    {
        if (m_in.force || m_in.cacheFile.isEmpty()) {
            runProbe();
            return;
        }
        const QString file = m_in.cacheFile;
        QPointer<VerifyJob> self(this);
        QtConcurrent::run(SLB::workerPool(), [file]() -> std::optional<QJsonObject> {
            const std::optional<QJsonDocument> doc = readJsonFile(file, kMaxCacheFile);
            if (!doc || !doc->isObject()) {
                return std::nullopt;
            }
            return doc->object();
        }).then(this, [self](const std::optional<QJsonObject> &cached) {
            if (!self) {
                return;
            }
            if (cached) {
                if (const std::optional<Outcome> o = outcomeFromCache(*cached)) {
                    self->finish(*o);
                    return;
                }
            }
            self->runProbe();
        });
    }

private:
    void fail(const QString &reason, bool cacheable = false)
    {
        Outcome o;
        o.status = Status::CannotVerify;
        o.reason = reason;
        o.cacheable = cacheable;
        finish(o);
    }

    void finish(const Outcome &o)
    {
        if (m_finished) {
            return;
        }
        m_finished = true;
        m_timer.stop();
        abandon(m_proc.data());
        m_proc = nullptr;
        if (m_gpgHome) {
            removeGpgSocketDir(m_gpgHome->path());
            m_gpgHome.reset(); // removes the temporary GNUPGHOME
        }
        if (m_done) {
            auto done = std::move(m_done);
            m_done = nullptr;
            done();
        }
        // Last: the receiver may delete this job.
        if (m_onFinished) {
            auto onFinished = std::move(m_onFinished);
            m_onFinished = nullptr;
            onFinished(m_in.key, o);
        }
    }

    /// Starts `program`; `onDone(exitCode, ok)` gets ok = false on a timeout, crash or start failure.
    void startProcess(const QString &program, const QStringList &args, const QProcessEnvironment &env, int timeoutMs,
                      std::function<void(int, bool)> onDone)
    {
        TestGuard::checkProgram(program);
        auto *p = new QProcess(this);
        m_proc = p;
        m_output.clear();
        m_timedOut = false;
        m_overflow = false;
        p->setProgram(program);
        p->setArguments(args);
        p->setProcessEnvironment(env);
        p->setStandardInputFile(QProcess::nullDevice());
        p->setStandardErrorFile(QProcess::nullDevice());
        connect(p, &QProcess::readyReadStandardOutput, this, [this, p]() {
            m_output += p->readAllStandardOutput();
            if (m_output.size() > kMaxProcessOutput) {
                m_overflow = true;
                p->kill();
            }
        });
        connect(p, &QProcess::errorOccurred, this, [this, p, onDone](QProcess::ProcessError e) {
            if (e == QProcess::FailedToStart && m_proc == p) {
                m_timer.stop();
                m_proc = nullptr;
                p->deleteLater();
                onDone(-1, false);
            }
        });
        connect(p, &QProcess::finished, this, [this, p, onDone](int code, QProcess::ExitStatus status) {
            if (m_proc != p) {
                return;
            }
            m_timer.stop();
            m_output += p->readAllStandardOutput();
            m_proc = nullptr;
            p->deleteLater();
            const bool ok = !m_timedOut && !m_overflow && status == QProcess::NormalExit;
            onDone(code, ok);
        });
        m_timer.start(slbInterval(timeoutMs));
        p->start(QIODevice::ReadOnly);
    }

    void runProbe()
    {
        if (m_in.probe.isEmpty() || !QFileInfo(m_in.probe).isExecutable()) {
            fail(QStringLiteral("probe-missing"));
            return;
        }
        QProcessEnvironment env;
        for (const char *name : {"PATH", "HOME", "LANG", "LC_ALL"}) {
            if (qEnvironmentVariableIsSet(name)) {
                env.insert(QLatin1String(name), qEnvironmentVariable(name));
            }
        }
        env.insert(QStringLiteral("QT_QPA_PLATFORM"), QStringLiteral("offscreen"));
        startProcess(m_in.probe, {QStringLiteral("digest"), m_in.id.path}, env, Formats::appImageDigestSeconds(m_in.id.size) * 1000, [this](int code, bool ok) {
            if (!ok) {
                fail(m_timedOut ? QStringLiteral("probe-timeout") : QStringLiteral("probe-failed"));
                return;
            }
            if (code != 0) {
                fail(QStringLiteral("probe-exit-") + QString::number(code));
                return;
            }
            onDigest(m_output);
        });
    }

    void onDigest(const QByteArray &out)
    {
        QJsonParseError err;
        const QJsonDocument doc = QJsonDocument::fromJson(out, &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) {
            fail(QStringLiteral("probe-output"));
            return;
        }
        const QJsonObject o = doc.object();
        if (!o.value(QStringLiteral("signed")).toBool()) {
            Outcome u;
            u.status = Status::Unsigned;
            u.cacheable = true;
            finish(u);
            return;
        }
        static const QRegularExpression hex(QStringLiteral("^[0-9a-f]{64}$"));
        m_digest = o.value(QStringLiteral("digest")).toString().toLatin1();
        m_signature = o.value(QStringLiteral("signature")).toString().toUtf8();
        m_key = o.value(QStringLiteral("key")).toString().toUtf8();
        if (!hex.match(QString::fromLatin1(m_digest)).hasMatch() || m_signature.isEmpty()) {
            fail(QStringLiteral("probe-output"));
            return;
        }
        runGpg();
    }

    bool writePrivate(const QString &path, const QByteArray &data)
    {
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
            return false;
        }
        if (!f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
            return false;
        }
        return f.write(data) == data.size();
    }

    void runGpg()
    {
        if (m_in.gpg.isEmpty()) {
            fail(QStringLiteral("gpg-missing"));
            return;
        }
        if (m_in.runtimeBase.isEmpty()) {
            fail(QStringLiteral("no-runtime-dir"));
            return;
        }
        QDir base(m_in.runtimeBase);
        if (!base.exists()) {
            if (!QDir().mkpath(m_in.runtimeBase)) {
                fail(QStringLiteral("io"));
                return;
            }
            QFile::setPermissions(m_in.runtimeBase, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        }
        m_gpgHome = std::make_unique<QTemporaryDir>(m_in.runtimeBase + QStringLiteral("/gpg-XXXXXX"));
        if (!m_gpgHome->isValid()) {
            m_gpgHome.reset();
            fail(QStringLiteral("io"));
            return;
        }
        const QString dir = m_gpgHome->path();
        if (!writePrivate(dir + QStringLiteral("/key.asc"), m_key) || !writePrivate(dir + QStringLiteral("/sig.asc"), m_signature)
            || !writePrivate(dir + QStringLiteral("/digest.txt"), m_digest)) {
            fail(QStringLiteral("io"));
            return;
        }
        QProcessEnvironment env;
        env.insert(QStringLiteral("PATH"), QStringLiteral("/usr/bin:/bin"));
        env.insert(QStringLiteral("LANG"), QStringLiteral("C"));
        env.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
        const QStringList importArgs{QStringLiteral("--homedir"),    dir,
                                     QStringLiteral("--batch"),      QStringLiteral("--no-tty"),
                                     QStringLiteral("--quiet"),      QStringLiteral("--no-autostart"),
                                     QStringLiteral("--no-auto-key-retrieve"), QStringLiteral("--import"),
                                     dir + QStringLiteral("/key.asc")};
        startProcess(m_in.gpg, importArgs, env, kGpgTimeoutMs, [this, dir, env](int, bool ok) {
            if (!ok) {
                fail(m_timedOut ? QStringLiteral("gpg-timeout") : QStringLiteral("gpg-failed"));
                return;
            }
            const QStringList verifyArgs{QStringLiteral("--homedir"),
                                         dir,
                                         QStringLiteral("--batch"),
                                         QStringLiteral("--no-tty"),
                                         QStringLiteral("--no-autostart"),
                                         QStringLiteral("--no-auto-key-retrieve"),
                                         QStringLiteral("--status-fd"),
                                         QStringLiteral("1"),
                                         QStringLiteral("--verify"),
                                         dir + QStringLiteral("/sig.asc"),
                                         dir + QStringLiteral("/digest.txt")};
            startProcess(m_in.gpg, verifyArgs, env, kGpgTimeoutMs, [this](int code, bool ok) {
                if (!ok) {
                    fail(m_timedOut ? QStringLiteral("gpg-timeout") : QStringLiteral("gpg-failed"));
                    return;
                }
                onStatus(m_output, code);
            });
        });
    }

    void onStatus(const QByteArray &out, int exitCode)
    {
        bool bad = false, noPubkey = false, errsig = false, any = false;
        QString fingerprint;
        static const QRegularExpression fprRe(QStringLiteral("^[0-9A-F]{40}([0-9A-F]{24})?$"));
        for (const QByteArray &raw : out.split('\n')) {
            const QByteArray line = raw.trimmed();
            if (!line.startsWith("[GNUPG:] ")) {
                continue;
            }
            any = true;
            const QList<QByteArray> fields = line.mid(9).split(' ');
            const QByteArray keyword = fields.value(0);
            if (keyword == "BADSIG") {
                bad = true;
            } else if (keyword == "VALIDSIG" && fields.size() >= 2) {
                fingerprint = QString::fromLatin1(fields.last()).toUpper();
            } else if (keyword == "NO_PUBKEY") {
                noPubkey = true;
            } else if (keyword == "ERRSIG") {
                errsig = true;
            }
        }
        Outcome o;
        if (bad) {
            o.status = Status::Bad;
            o.cacheable = true;
        } else if (!fingerprint.isEmpty() && exitCode == 0 && fprRe.match(fingerprint).hasMatch()) {
            o.status = Status::Valid;
            o.fingerprint = fingerprint;
            o.cacheable = true;
        } else {
            o.status = Status::CannotVerify;
            o.cacheable = true;
            if (noPubkey) {
                o.reason = QStringLiteral("no-pubkey");
            } else if (errsig) {
                o.reason = QStringLiteral("errsig");
            } else if (!any) {
                o.reason = QStringLiteral("no-status");
            } else if (exitCode != 0) {
                o.reason = QStringLiteral("gpg-exit-") + QString::number(exitCode);
            } else {
                o.reason = QStringLiteral("bad-status");
            }
        }
        finish(o);
    }

    Input m_in;
    std::function<void()> m_done;
    Finished m_onFinished;
    QTimer m_timer;
    QPointer<QProcess> m_proc;
    QByteArray m_output;
    bool m_timedOut = false;
    bool m_overflow = false;
    bool m_finished = false;
    std::unique_ptr<QTemporaryDir> m_gpgHome;
    QByteArray m_digest, m_signature, m_key;
};
}

// ------------------------------------------------------------------------------- the checker

struct SignatureChecker::Private {
    struct Entry {
        Identity id;
        QString cacheKey;
        Status status = Status::Pending;
        QString fingerprint;
        QString reason;
        bool force = false;
    };
    struct Waiter {
        QString key;
        QTimer *timer = nullptr;
        std::function<void(SignatureState)> done;
    };

    SignatureChecker *q = nullptr;
    QPointer<TrustStore> trust;
    Paths paths;
    QString gpg;
    bool enabled = true;
    QHash<QString, Entry> entries;
    QTimer debounce;
    QList<Waiter> waiters;
    QPointer<VerifyJob> job;

    bool available() const
    {
        return enabled && !gpg.isEmpty();
    }

    QString errorText() const
    {
        return enabled && gpg.isEmpty() ? QStringLiteral("gpg") : QString();
    }

    QString cacheFile(const Entry &e) const
    {
        if (paths.cacheBase.isEmpty()) {
            return {};
        }
        return paths.iconCacheDir() + QLatin1Char('/') + e.cacheKey + QStringLiteral(".sig.json");
    }

    void notifyStatusProperties(bool wasAvailable, const QString &wasError)
    {
        if (available() != wasAvailable) {
            Q_EMIT q->availableChanged();
        }
        if (errorText() != wasError) {
            Q_EMIT q->errorTextChanged();
        }
    }

    void schedule(const QString &key, bool front)
    {
        if (!enabled || !entries.contains(key)) {
            return;
        }
        QPointer<SignatureChecker> owner(q);
        CheckQueue::instance()->add(
            q, key, front,
            [owner, key](std::function<void()> done) {
                if (!owner) {
                    done();
                    return;
                }
                owner->d->run(key, std::move(done));
            },
            [owner, key]() {
                return owner && owner->d->giveWay(key);
            });
    }

    /// The running check of `key` ends for a launch that waits for another file, and is queued
    /// again behind it; its entry stays Pending. Not when a launch waits for `key` itself: two
    /// launches would otherwise restart each other's checks.
    bool giveWay(const QString &key)
    {
        if (!job || job->input().key != key) {
            return false;
        }
        const bool awaited = std::any_of(waiters.cbegin(), waiters.cend(), [&key](const Waiter &w) {
            return w.key == key;
        });
        if (awaited) {
            return false;
        }
        abortJob();
        schedule(key, false);
        return true;
    }

    void scheduleAllPending(bool front)
    {
        for (auto it = entries.cbegin(); it != entries.cend(); ++it) {
            if (it->status == Status::Pending) {
                schedule(it.key(), front);
            }
        }
    }

    void run(const QString &key, std::function<void()> done)
    {
        const auto it = entries.constFind(key);
        if (!enabled || it == entries.constEnd() || it->status != Status::Pending) {
            done();
            return;
        }
        VerifyJob::Input in;
        in.key = key;
        in.id = it->id;
        in.cacheFile = cacheFile(*it);
        in.probe = paths.probe;
        in.gpg = gpg;
        in.runtimeBase = paths.runtimeBase;
        in.force = it->force;
        const Identity id = in.id;
        auto *j = new VerifyJob(
            in, std::move(done),
            [this, id](const QString &k, const Outcome &o) {
                if (job) {
                    job->deleteLater();
                    job = nullptr;
                }
                onOutcome(k, id, o);
                // A newer file appeared while this one was checked: check it too.
                const auto e = entries.constFind(k);
                if (enabled && e != entries.constEnd() && e->status == Status::Pending) {
                    schedule(k, false);
                }
            },
            q);
        job = j;
        j->start();
    }

    void abortJob()
    {
        if (job) {
            delete job.data(); // the destructor ends the queue slot and kills a running process
        }
    }

    void onOutcome(const QString &key, const Identity &id, const Outcome &o)
    {
        auto it = entries.find(key);
        if (it == entries.end() || it->id != id || !enabled) {
            return; // forgotten, replaced by a newer file, or disabled meanwhile
        }
        it->status = o.status;
        it->fingerprint = o.status == Status::Valid ? o.fingerprint : QString();
        it->reason = o.reason;
        it->force = false;
        if (o.status == Status::Valid && trust && trust->appImageSigner(key).isEmpty()) {
            trust->setAppImageSigner(key, o.fingerprint); // TOFU, silently
        }
        if (o.cacheable && !o.fromCache) {
            writeCache(*it, o);
        }
        Q_EMIT q->stateChanged(key);
        fireWaiters(key);
    }

    void writeCache(const Entry &e, const Outcome &o)
    {
        const QString file = cacheFile(e);
        if (file.isEmpty()) {
            return;
        }
        const QString dir = paths.iconCacheDir();
        const QJsonObject json{{QStringLiteral("v"), 1},
                               {QStringLiteral("state"), cacheState(o.status)},
                               {QStringLiteral("fingerprint"), o.fingerprint},
                               {QStringLiteral("checkedMs"), QDateTime::currentMSecsSinceEpoch()},
                               {QStringLiteral("error"), o.reason}};
        const QByteArray data = QJsonDocument(json).toJson(QJsonDocument::Compact);
        const QString base = paths.cacheBase;
        SLB::workerPool()->start([base, dir, file, data]() {
            const QFileDevice::Permissions privateDir = QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner;
            for (const QString &d : {base, dir}) {
                if (!QFileInfo::exists(d)) {
                    if (!QDir().mkpath(d)) {
                        return;
                    }
                    QFile::setPermissions(d, privateDir);
                }
            }
            if (!writeFileAtomic(file, data, 0600)) {
                qCWarning(SLB_LOG) << "SignatureChecker: cannot write" << file;
            }
        });
    }

    void fireWaiters(const QString &key)
    {
        const SignatureState st = q->signature(key);
        QList<Waiter> ready;
        waiters.removeIf([&](const Waiter &w) {
            if (w.key != key) {
                return false;
            }
            ready.append(w);
            return true;
        });
        for (Waiter &w : ready) {
            delete w.timer;
            w.done(st);
        }
    }

    void fireAllWaiters()
    {
        QSet<QString> keys;
        for (const Waiter &w : std::as_const(waiters)) {
            keys.insert(w.key);
        }
        for (const QString &k : std::as_const(keys)) {
            fireWaiters(k);
        }
    }
};

SignatureChecker::SignatureChecker(TrustStore *trust, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->trust = trust;
    d->debounce.setSingleShot(true);
    connect(&d->debounce, &QTimer::timeout, this, [this]() {
        d->scheduleAllPending(false);
    });
    if (trust) {
        connect(trust, &TrustStore::changed, this, [this](const QString &key) {
            if (d->enabled && d->entries.contains(key)) {
                Q_EMIT stateChanged(key);
            }
        });
    }
}

SignatureChecker::~SignatureChecker()
{
    if (CheckQueue *queue = CheckQueue::existing()) {
        queue->remove(this);
    }
    d->abortJob();
    for (Private::Waiter &w : d->waiters) {
        delete w.timer;
    }
}

bool SignatureChecker::available() const
{
    return d->available();
}

QString SignatureChecker::errorText() const
{
    return d->errorText();
}

void SignatureChecker::setPaths(const Paths &paths)
{
    d->paths = paths;
}

void SignatureChecker::setTools(const ToolSnapshot &tools)
{
    const bool wasAvailable = d->available();
    const QString wasError = d->errorText();
    const bool gained = d->gpg.isEmpty() && !tools.gpg.isEmpty();
    d->gpg = tools.gpg;
    d->notifyStatusProperties(wasAvailable, wasError);
    if (gained && d->enabled) {
        for (auto it = d->entries.begin(); it != d->entries.end(); ++it) {
            if (it->status == Status::CannotVerify && it->reason == QLatin1String("gpg-missing")) {
                it->status = Status::Pending;
                Q_EMIT stateChanged(it.key());
                d->schedule(it.key(), false);
            }
        }
    }
}

void SignatureChecker::setEnabled(bool enabled)
{
    if (d->enabled == enabled) {
        return;
    }
    const bool wasAvailable = d->available();
    const QString wasError = d->errorText();
    d->enabled = enabled;
    if (!enabled) {
        d->debounce.stop();
        CheckQueue::instance()->remove(this);
        d->abortJob();
        for (auto it = d->entries.begin(); it != d->entries.end(); ++it) {
            if (it->status == Status::Pending) {
                it->force = false;
            }
        }
        d->fireAllWaiters();
    }
    d->notifyStatusProperties(wasAvailable, wasError);
    for (auto it = d->entries.cbegin(); it != d->entries.cend(); ++it) {
        Q_EMIT stateChanged(it.key());
    }
    if (enabled && std::any_of(d->entries.cbegin(), d->entries.cend(), [](const Private::Entry &e) {
            return e.status == Status::Pending;
        })) {
        d->debounce.start(slbInterval(kDebounceMs));
    }
}

void SignatureChecker::setItems(const QList<ItemInfo> &items)
{
    QSet<QString> seen;
    bool anyPending = false;
    for (const ItemInfo &info : items) {
        if (!takesPart(info)) {
            continue;
        }
        seen.insert(info.key);
        const Identity id = identityOf(info);
        auto it = d->entries.find(info.key);
        if (it != d->entries.end() && it->id == id) {
            anyPending = anyPending || it->status == Status::Pending;
            continue;
        }
        Private::Entry e;
        e.id = id;
        e.cacheKey = cacheKeyOf(id);
        const bool changed = it == d->entries.end() || it->status != Status::Pending;
        d->entries.insert(info.key, e);
        anyPending = true;
        if (changed && d->enabled) {
            Q_EMIT stateChanged(info.key);
        }
    }
    QStringList gone;
    for (auto it = d->entries.cbegin(); it != d->entries.cend(); ++it) {
        if (!seen.contains(it.key())) {
            gone.append(it.key());
        }
    }
    if (!gone.isEmpty()) {
        forget(gone);
    }
    if (anyPending && d->enabled) {
        d->debounce.start(slbInterval(kDebounceMs));
    }
}

void SignatureChecker::check(const ItemInfo &info)
{
    if (!takesPart(info) || !d->enabled) {
        return;
    }
    const Identity id = identityOf(info);
    auto it = d->entries.find(info.key);
    if (it == d->entries.end() || it->id != id) {
        Private::Entry e;
        e.id = id;
        e.cacheKey = cacheKeyOf(id);
        d->entries.insert(info.key, e);
        Q_EMIT stateChanged(info.key);
    } else if (it->status != Status::Pending) {
        return; // already known for this identity
    }
    d->schedule(info.key, true);
}

void SignatureChecker::forget(const QStringList &keys)
{
    CheckQueue::instance()->remove(this, keys);
    if (d->job && keys.contains(d->job->input().key)) {
        d->abortJob();
    }
    for (const QString &k : keys) {
        if (d->entries.remove(k) > 0 && d->enabled) {
            Q_EMIT stateChanged(k);
        }
        d->fireWaiters(k);
    }
}

SignatureState SignatureChecker::signature(const QString &key) const
{
    if (!d->enabled) {
        return {};
    }
    const auto it = d->entries.constFind(key);
    if (it == d->entries.constEnd()) {
        return {};
    }
    return {it->status, it->fingerprint};
}

QString SignatureChecker::state(const QString &key) const
{
    const SignatureState s = signature(key);
    switch (s.status) {
    case Status::NotApplicable:
        return {};
    case Status::Pending:
        return QStringLiteral("checking");
    case Status::Unsigned:
        return QStringLiteral("unsigned");
    case Status::Valid: {
        const QString known = d->trust ? d->trust->appImageSigner(key) : QString();
        return (!known.isEmpty() && known != s.fingerprint) ? QStringLiteral("signer-changed") : QStringLiteral("valid");
    }
    case Status::Bad:
        return QStringLiteral("invalid");
    case Status::CannotVerify:
        return QStringLiteral("error");
    }
    return {};
}

QList<Finding> SignatureChecker::findings(const QString &key) const
{
    const SignatureState s = signature(key);
    const auto it = d->entries.constFind(key);
    if (it == d->entries.constEnd()) {
        return {};
    }
    const QString path = it->id.path;
    if (s.status == Status::Bad) {
        return {{QStringLiteral("S10"), Severity::Warning, {path}}};
    }
    if (s.status == Status::Valid && d->trust) {
        const QString known = d->trust->appImageSigner(key);
        if (!known.isEmpty() && known != s.fingerprint) {
            return {{QStringLiteral("S11"), Severity::Warning, {path, groupFingerprint(s.fingerprint), groupFingerprint(known)}}};
        }
    }
    return {};
}

QVariantMap SignatureChecker::details(const QString &key) const
{
    const SignatureState s = signature(key);
    const auto it = d->entries.constFind(key);
    const bool known = d->enabled && it != d->entries.constEnd();
    return {
        {QStringLiteral("state"), state(key)},
        {QStringLiteral("fingerprint"), s.fingerprint},
        {QStringLiteral("knownFingerprint"), known && d->trust ? d->trust->appImageSigner(key) : QString()},
        {QStringLiteral("firstSeenMs"), known && d->trust ? d->trust->appImageSignerFirstSeenMs(key) : qint64(0)},
        {QStringLiteral("reason"), known ? it->reason : QString()},
    };
}

void SignatureChecker::trustNewKey(const QString &key)
{
    const SignatureState s = signature(key);
    if (s.status != Status::Valid || s.fingerprint.isEmpty() || !d->trust) {
        return;
    }
    d->trust->setAppImageSigner(key, s.fingerprint);
    Q_EMIT stateChanged(key);
}

void SignatureChecker::whenReady(const QString &key, int timeoutMs, std::function<void(SignatureState)> done)
{
    if (!done) {
        return;
    }
    const SignatureState now = signature(key);
    if (now.status != Status::Pending) {
        QTimer::singleShot(0, this, [done, now]() {
            done(now);
        });
        return;
    }
    auto *timer = new QTimer(this);
    timer->setSingleShot(true);
    d->waiters.append({key, timer, std::move(done)});
    connect(timer, &QTimer::timeout, this, [this, timer]() {
        for (qsizetype i = 0; i < d->waiters.size(); ++i) {
            if (d->waiters[i].timer == timer) {
                Private::Waiter w = d->waiters.takeAt(i);
                timer->deleteLater();
                w.done(signature(w.key));
                return;
            }
        }
    });
    timer->start(slbInterval(std::max(timeoutMs, 0)));
    // The launch waits a limited time, and without a result it goes on unchecked. A check of
    // another file that nobody waits for must not use that time up.
    CheckQueue::instance()->makeWayFor(this, key);
    d->schedule(key, true);
}

void SignatureChecker::refresh()
{
    if (!d->enabled) {
        return;
    }
    for (auto it = d->entries.begin(); it != d->entries.end(); ++it) {
        if (d->job && d->job->input().key == it.key()) {
            d->abortJob();
        }
        it->status = Status::Pending;
        it->fingerprint.clear();
        it->reason.clear();
        it->force = true;
        Q_EMIT stateChanged(it.key());
    }
    d->debounce.stop();
    d->scheduleAllPending(false);
}
}

