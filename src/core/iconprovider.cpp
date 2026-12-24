// SPDX-License-Identifier: GPL-2.0-or-later
//
// See iconprovider.h. Icon and metadata extraction through slb-probe, the on-disk cache
// (cacheBase/icons) and the icon fallback chain.
//
// Implementation notes:
//  * A job per cache key: disk lookup in SLB::workerPool() → (miss) FIFO probe queue, at most two
//    QProcess children at once → output validation and publishing in the worker pool → memory
//    cache → extracted(itemKey, cacheKey) for every item key that waited on the job. Nothing here
//    blocks: no waitFor*, the probe is killed by a timer, results come back queued and guarded by a
//    QPointer.
//  * The probe gets a minimal environment (PATH, HOME, LANG, LC_ALL, QT_QPA_PLATFORM=offscreen),
//    closed stdin, discarded stderr and a 64 KiB stdout cap; the PNG it wrote is only accepted
//    when it is ≤ 1 MiB and its header says ≤ 256×256 and non-empty (QImageReader reads the header
//    only, in the worker); the .desktop when it is ≤ 64 KiB. Both are opened with
//    O_NONBLOCK|O_NOFOLLOW and checked with fstat (regular file) before anything is read.
//  * Entries are published as <key>.png, <key>.desktop, then <key>.json (atomic, 0600, last). The
//    cache key changes with path, size, mtime and inode, so a new file gets a new URL.
//  * Implementation choices: a disk entry is looked up even when the probe is missing (a valid
//    entry needs no probe); only a miss turns into the in-memory "no-probe" result, which a
//    later request retries once the probe exists. A probe that cannot be started (QProcess
//    FailedToStart) is treated like a missing probe (not cached on disk). An exit code other than
//    0, 2 and 3 is "bad-output". Pruning also removes ".tmp-*" files older than one day (left by a
//    crash). The SignatureChecker's "<key>.sig.json" goes with its entry; one without an entry is
//    kept for 30 days.
//  * Failures that may be over later: "timeout" (a busy disk, a slow network folder) is kept in
//    memory only; "crash" is cached on disk for 7 days; "unsupported-compression", in memory or on
//    disk, is no hit while unsquashfs is on PATH, at most one more probe per key and process
//    (unsquashfs may be too old for the probe).
//  * QIcon::hasThemeIcon results are memoised per name; the memo is dropped whenever
//    QIcon::themeName() differs from the value at the previous lookup (checked on every lookup), and
//    its negative answers on every ItemModel::refresh() (forgetMissingThemeIcons).

#include "iconprovider.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QIcon>
#include <QImageReader>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMimeDatabase>
#include <QPointer>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRandomGenerator>
#include <QSet>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <QtConcurrent>

#include <KConfigGroup>
#include <KDesktopFile>

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>

#include "jsonutil.h"
#include "paths.h"
#include "slbglobal.h"
#include "testguard.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
IconProvider *s_shared = nullptr;
bool s_warnedNoProbe = false; // one warning per process

constexpr int kMaxProbes = 2;
constexpr qint64 kMaxStdout = 64 * 1024;
constexpr qint64 kMaxJson = 64 * 1024;
constexpr qint64 kMaxPng = 1024 * 1024;
constexpr int kMaxIconSide = 256;
constexpr qint64 kMaxDesktop = 64 * 1024;
constexpr qint64 kMaxOverrideIcon = 8 * 1024 * 1024;
constexpr int kPruneDelayMs = 120000;
constexpr qint64 kPruneAgeMs = 30LL * 86400000;
constexpr qint64 kTouchAgeMs = 86400000; // touch when older than one day
constexpr qint64 kCrashAgeMs = 7LL * 86400000; // a crash of the probe is tried again after this
constexpr int kPruneHigh = 5000;
constexpr int kPruneLow = 4000;
constexpr size_t kMemoryCap = 4096;

QString hex8()
{
    return QString::number(QRandomGenerator::global()->generate(), 16).rightJustified(8, u'0');
}

/// Creates the cache directory with mode 0700. Its parent is created normally.
bool ensureCacheDir(const QString &dir)
{
    QDir().mkpath(QFileInfo(dir).absolutePath());
    const QByteArray path = QFile::encodeName(dir);
    if (::mkdir(path.constData(), 0700) != 0 && errno != EEXIST) {
        return false;
    }
    struct stat st;
    if (::lstat(path.constData(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        return false;
    }
    return true;
}

bool sameIdentity(const QJsonObject &o, const ItemInfo &info)
{
    auto num = [&o](const QString &key) {
        const QJsonValue v = o.value(key);
        return v.isString() ? v.toString() : (v.isDouble() ? QString::number(qint64(v.toDouble())) : QString());
    };
    return o.value(u"path"_s).toString() == info.canonicalPath && num(u"size"_s) == QString::number(info.size)
        && num(u"mtimeNs"_s) == QString::number(info.mtimeNs) && num(u"inode"_s) == QString::number(info.inode);
}

/// ExtractedMeta from the probe's JSON and the published files (localised name/comment via KDesktopFile).
ExtractedMeta metaFrom(const QString &key, const QJsonObject &probe, const QString &error, const QString &iconFile, const QString &desktopFile)
{
    ExtractedMeta m;
    m.cacheKey = key;
    m.iconFile = iconFile;
    m.desktopFile = desktopFile;
    m.name = probe.value(u"name"_s).toString();
    m.comment = probe.value(u"comment"_s).toString();
    m.version = probe.value(u"version"_s).toString();
    if (probe.value(u"terminal"_s).isBool()) {
        m.terminal = probe.value(u"terminal"_s).toBool();
    }
    m.updateInfo = probe.value(u"updateInfo"_s).toString();
    m.compression = probe.value(u"compression"_s).toString();
    m.runtime = probe.value(u"runtime"_s).toString();
    m.peSubsystem = probe.value(u"peSubsystem"_s).toString();
    m.truncated = probe.value(u"truncated"_s).toBool();
    m.needsLibfuse2 = probe.value(u"needsLibfuse2"_s).toBool();
    m.error = error;
    if (!desktopFile.isEmpty()) {
        const KDesktopFile df(desktopFile);
        const QString name = df.readName();
        if (!name.isEmpty()) {
            m.name = name;
        }
        const QString comment = df.readComment();
        if (!comment.isEmpty()) {
            m.comment = comment;
        }
        m.desktopIcon = df.readIcon();
        const KConfigGroup group = df.desktopGroup();
        if (!m.terminal && group.hasKey("Terminal")) {
            m.terminal = group.readEntry("Terminal", false);
        }
    }
    return m;
}

/// The tool slb-probe needs for lzo, lz4 and lzma images, searched like the probe searches it.
bool unsquashfsAvailable()
{
    return !QStandardPaths::findExecutable(u"unsquashfs"_s).isEmpty();
}

/// <key>.json valid for this file and extractor → the cached result, else nullopt. With
/// retryUnsupported an "unsupported-compression" entry is no hit when unsquashfs is there now.
std::optional<ExtractedMeta> diskLookup(const QString &cacheDir, const QString &key, const ItemInfo &info, bool retryUnsupported)
{
    if (!ensureCacheDir(cacheDir)) {
        return std::nullopt;
    }
    const QString jsonPath = cacheDir + u'/' + key + u".json"_s;
    const auto doc = readJsonFile(jsonPath, kMaxJson);
    if (!doc || !doc->isObject()) {
        return std::nullopt;
    }
    const QJsonObject o = doc->object();
    if (o.value(u"v"_s).toInt() != 1 || o.value(u"extractor"_s).toInt() != kExtractorVersion || !sameIdentity(o, info)) {
        return std::nullopt;
    }
    const QString error = o.value(u"error"_s).toString();
    if (error == QLatin1String("unsupported-compression") && retryUnsupported && unsquashfsAvailable()) {
        return std::nullopt;
    }
    if (error == QLatin1String("crash") && QDateTime::currentMSecsSinceEpoch() - qint64(o.value(u"createdMs"_s).toDouble()) > kCrashAgeMs) {
        return std::nullopt;
    }
    const QString png = cacheDir + u'/' + key + u".png"_s;
    const QString desktop = cacheDir + u'/' + key + u".desktop"_s;
    const QString iconFile = o.value(u"icon"_s).toBool() && QFileInfo(png).isFile() ? png : QString();
    const QString desktopFile = o.value(u"desktop"_s).toBool() && QFileInfo(desktop).isFile() ? desktop : QString();
    struct stat st;
    const QByteArray encoded = QFile::encodeName(jsonPath);
    if (::stat(encoded.constData(), &st) == 0) {
        const qint64 mtimeMs = qint64(st.st_mtim.tv_sec) * 1000 + st.st_mtim.tv_nsec / 1000000;
        if (QDateTime::currentMSecsSinceEpoch() - mtimeMs > kTouchAgeMs) {
            ::utimensat(AT_FDCWD, encoded.constData(), nullptr, 0); // still in use: keep it from pruning
        }
    }
    return metaFrom(key, o.value(u"probe"_s).toObject(), error, iconFile, desktopFile);
}

struct ProbeOutcome {
    int exitCode = 0;
    bool crashed = false;
    bool timedOut = false;
    bool overflow = false;
    QByteArray stdoutData;
};

void removeTemps(const QString &cacheDir, const QString &key)
{
    const QDir dir(cacheDir);
    const QStringList temps = dir.entryList({u".tmp-"_s + key + u"-*"_s}, QDir::Files | QDir::Hidden | QDir::System);
    for (const QString &name : temps) {
        QFile::remove(dir.filePath(name));
    }
}

/// Opened with O_NONBLOCK|O_NOFOLLOW, the type and size checked with fstat on the
/// descriptor; a FIFO or device put in place of a probe output never blocks the worker.
/// Returns the open descriptor (caller closes it), or -1.
int openRegular(const QString &path, qint64 maxSize)
{
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > maxSize) {
        ::close(fd);
        return -1;
    }
    return fd;
}

/// A PNG of at most 1 MiB whose header says non-empty and at most 256×256.
bool validIcon(const QString &path)
{
    const int fd = openRegular(path, kMaxPng);
    if (fd < 0) {
        return false;
    }
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    QImageReader reader(&file);
    const QSize size = reader.size(); // header only
    return size.isValid() && !size.isEmpty() && size.width() <= kMaxIconSide && size.height() <= kMaxIconSide;
}

bool validDesktop(const QString &path)
{
    const int fd = openRegular(path, kMaxDesktop);
    if (fd < 0) {
        return false;
    }
    ::close(fd);
    return true;
}

bool replaceFile(const QString &from, const QString &to)
{
    return ::rename(QFile::encodeName(from).constData(), QFile::encodeName(to).constData()) == 0;
}

/// Maps the probe's result, validates its output and publishes the entry (.json last;
/// none after a timeout or when the dynamic linker could not start the probe (exit code 127, a
/// library changed), which say something about this moment and not about the file).
ExtractedMeta publish(const QString &cacheDir, const QString &key, const QString &outBase, const ItemInfo &info, const ProbeOutcome &run)
{
    QJsonObject probe;
    QString error;
    if (run.timedOut) {
        error = u"timeout"_s;
    } else if (run.overflow) {
        error = u"bad-output"_s;
    } else if (run.crashed) {
        error = u"crash"_s;
    } else if (run.exitCode == 0) {
        std::optional<QJsonDocument> doc = readJsonFile(outBase + u".json"_s, kMaxJson);
        if (!doc) {
            QJsonParseError parseError;
            const QJsonDocument fromStdout = QJsonDocument::fromJson(run.stdoutData, &parseError);
            if (parseError.error == QJsonParseError::NoError) {
                doc = fromStdout;
            }
        }
        if (!doc || !doc->isObject() || doc->object().value(u"v"_s).toInt() != 1) {
            error = u"bad-output"_s;
        } else {
            probe = doc->object();
            error = probe.value(u"error"_s).toString();
        }
    } else if (run.exitCode == 2) {
        error = u"unsupported"_s;
    } else if (run.exitCode == 3) {
        error = u"parse-error"_s;
    } else {
        error = u"bad-output"_s;
    }

    const QString png = cacheDir + u'/' + key + u".png"_s;
    const QString desktop = cacheDir + u'/' + key + u".desktop"_s;
    const bool keepOutput = error.isEmpty() || error == QLatin1String("unsupported-compression");
    bool icon = false;
    bool desktopOk = false;
    if (keepOutput) {
        const QString outPng = outBase + u".png"_s;
        icon = validIcon(outPng) && replaceFile(outPng, png);
        const QString outDesktop = outBase + u".desktop"_s;
        desktopOk = validDesktop(outDesktop) && replaceFile(outDesktop, desktop);
    }
    if (!icon) {
        QFile::remove(png);
    }
    if (!desktopOk) {
        QFile::remove(desktop);
    }

    QJsonObject entry;
    entry.insert(u"v"_s, 1);
    entry.insert(u"extractor"_s, kExtractorVersion);
    entry.insert(u"path"_s, info.canonicalPath);
    entry.insert(u"size"_s, QString::number(info.size));
    entry.insert(u"mtimeNs"_s, QString::number(info.mtimeNs));
    entry.insert(u"inode"_s, QString::number(info.inode));
    entry.insert(u"createdMs"_s, double(QDateTime::currentMSecsSinceEpoch()));
    entry.insert(u"probe"_s, probe);
    entry.insert(u"error"_s, error);
    entry.insert(u"icon"_s, icon);
    entry.insert(u"desktop"_s, desktopOk);
    if (!run.timedOut && run.exitCode != 127 && !writeFileAtomic(cacheDir + u'/' + key + u".json"_s, QJsonDocument(entry).toJson(QJsonDocument::Compact), 0600)) {
        qCWarning(SLB_LOG) << "IconProvider: could not write the cache entry" << key;
    }
    removeTemps(cacheDir, key);
    return metaFrom(key, probe, error, icon ? png : QString(), desktopOk ? desktop : QString());
}

/// Prunes the cache, in a worker: 30 days unused, source gone, other extractor, orphans; then the
/// size cap.
void prune(const QString &cacheDir)
{
    QDir dir(cacheDir);
    if (!dir.exists()) {
        return;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const QFileInfoList files = dir.entryInfoList(QDir::Files | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot);
    QHash<QString, qint64> entries; // key → .json mtime ms
    QSet<QString> others; // keys of .png / .desktop
    QHash<QString, qint64> signatures; // key → .sig.json mtime ms (SignatureChecker's)
    auto removeEntry = [&dir](const QString &key) {
        QFile::remove(dir.filePath(key + u".json"_s));
        QFile::remove(dir.filePath(key + u".png"_s));
        QFile::remove(dir.filePath(key + u".desktop"_s));
        QFile::remove(dir.filePath(key + u".sig.json"_s));
    };
    for (const QFileInfo &fi : files) {
        const QString name = fi.fileName();
        if (name.startsWith(QLatin1String(".tmp-"))) {
            if (now - fi.lastModified().toMSecsSinceEpoch() > kTouchAgeMs) {
                QFile::remove(fi.filePath());
            }
            continue;
        }
        if (name.endsWith(QLatin1String(".sig.json"))) {
            signatures.insert(name.chopped(9), fi.lastModified().toMSecsSinceEpoch());
            continue;
        }
        if (name.endsWith(QLatin1String(".json"))) {
            entries.insert(name.chopped(5), fi.lastModified().toMSecsSinceEpoch());
        } else if (name.endsWith(QLatin1String(".png"))) {
            others.insert(name.chopped(4));
        } else if (name.endsWith(QLatin1String(".desktop"))) {
            others.insert(name.chopped(8));
        }
    }
    for (auto it = entries.begin(); it != entries.end();) {
        const QString key = it.key();
        bool remove = now - it.value() > kPruneAgeMs;
        if (!remove) {
            const auto doc = readJsonFile(dir.filePath(key + u".json"_s), kMaxJson);
            if (!doc || !doc->isObject() || doc->object().value(u"extractor"_s).toInt() != kExtractorVersion) {
                remove = true;
            } else {
                const QString path = doc->object().value(u"path"_s).toString();
                remove = path.isEmpty() || !QFileInfo::exists(path);
            }
        }
        if (remove) {
            removeEntry(key);
            it = entries.erase(it);
        } else {
            ++it;
        }
    }
    for (const QString &key : std::as_const(others)) {
        if (!entries.contains(key)) {
            QFile::remove(dir.filePath(key + u".png"_s));
            QFile::remove(dir.filePath(key + u".desktop"_s));
        }
    }
    for (auto it = signatures.cbegin(); it != signatures.cend(); ++it) {
        if (!entries.contains(it.key()) && now - it.value() > kPruneAgeMs) {
            QFile::remove(dir.filePath(it.key() + u".sig.json"_s));
        }
    }
    if (entries.size() > kPruneHigh) {
        QList<std::pair<qint64, QString>> byAge;
        byAge.reserve(entries.size());
        for (auto it = entries.cbegin(); it != entries.cend(); ++it) {
            byAge.append({it.value(), it.key()});
        }
        std::sort(byAge.begin(), byAge.end());
        const qsizetype excess = byAge.size() - kPruneLow;
        for (qsizetype i = 0; i < excess; ++i) {
            removeEntry(byAge.at(i).second);
        }
    }
}

struct Job {
    QString key;
    ItemInfo info;
    QStringList waiting; // item keys
    QPointer<QProcess> process;
    QTimer *timer = nullptr;
    QString outBase;
    ProbeOutcome outcome;
    bool hadUnsquashfs = false; // on PATH when the probe started
    bool finished = false;
};
}

struct IconProvider::Private {
    IconProvider *q = nullptr;
    QString cacheDir;
    QString probePath;
    int probeTimeoutMs = 10000;

    struct Entry {
        std::unique_ptr<ExtractedMeta> meta;
        quint64 used = 0;
    };
    std::unordered_map<QString, Entry> cache; // node-based: cached() pointers stay valid until eviction
    quint64 tick = 0;

    QHash<QString, std::shared_ptr<Job>> jobs; // by cache key, until finished
    QList<std::shared_ptr<Job>> probeQueue; // FIFO
    int running = 0;
    bool pruneScheduled = false;
    QSet<QString> unsupported; // "unsupported-compression" although unsquashfs was there: not tried again

    mutable QHash<QString, bool> themeMemo;
    mutable QString memoTheme;
    mutable bool memoInit = false;

    void setPending()
    {
        Q_EMIT q->pendingCountChanged();
    }

    bool canRetry(const QString &key) const
    {
        const auto it = cache.find(key);
        if (it == cache.end()) {
            return false;
        }
        const QString &error = it->second.meta->error;
        if (error == QLatin1String("no-probe")) {
            return q->probeAvailable();
        }
        return error == QLatin1String("unsupported-compression") && !unsupported.contains(key) && unsquashfsAvailable() && q->probeAvailable();
    }

    void store(const ExtractedMeta &meta)
    {
        Entry &e = cache[meta.cacheKey];
        e.meta = std::make_unique<ExtractedMeta>(meta);
        e.used = ++tick;
        if (cache.size() > kMemoryCap) {
            auto oldest = cache.end();
            for (auto it = cache.begin(); it != cache.end(); ++it) {
                if (it->first != meta.cacheKey && (oldest == cache.end() || it->second.used < oldest->second.used)) {
                    oldest = it;
                }
            }
            if (oldest != cache.end()) {
                cache.erase(oldest);
            }
        }
    }

    void finishJob(const std::shared_ptr<Job> &job, const ExtractedMeta &meta)
    {
        if (job->finished) {
            return;
        }
        job->finished = true;
        if (job->hadUnsquashfs && meta.error == QLatin1String("unsupported-compression")) {
            unsupported.insert(job->key);
        }
        store(meta);
        jobs.remove(job->key);
        setPending();
        for (const QString &itemKey : std::as_const(job->waiting)) {
            Q_EMIT q->extracted(itemKey, job->key);
        }
    }

    void finishNoProbe(const std::shared_ptr<Job> &job)
    {
        if (!s_warnedNoProbe) {
            s_warnedNoProbe = true;
            qCWarning(SLB_LOG) << "IconProvider: slb-probe is not installed or not executable:" << probePath
                               << "- icons of AppImages and Windows programs are not extracted";
        }
        ExtractedMeta meta;
        meta.cacheKey = job->key;
        meta.error = u"no-probe"_s; // memory only
        finishJob(job, meta);
    }

    void startLookup(const std::shared_ptr<Job> &job)
    {
        QPointer<IconProvider> guard(q);
        const QString dir = cacheDir;
        const QString key = job->key;
        const ItemInfo info = job->info;
        const bool retryUnsupported = !unsupported.contains(key) && q->probeAvailable();
        (void)QtConcurrent::run(SLB::workerPool(), [guard, dir, key, info, job, retryUnsupported]() {
            std::optional<ExtractedMeta> hit = diskLookup(dir, key, info, retryUnsupported);
            QMetaObject::invokeMethod(
                QCoreApplication::instance(),
                [guard, job, hit = std::move(hit)]() {
                    if (!guard) {
                        return;
                    }
                    Private *d = guard->d.get();
                    if (hit) {
                        d->finishJob(job, *hit);
                    } else if (!guard->probeAvailable()) {
                        d->finishNoProbe(job);
                    } else {
                        d->probeQueue.append(job);
                        d->startProbes();
                    }
                },
                Qt::QueuedConnection);
        });
    }

    void startProbes()
    {
        while (running < kMaxProbes && !probeQueue.isEmpty()) {
            startProbe(probeQueue.takeFirst());
        }
    }

    void startProbe(const std::shared_ptr<Job> &job)
    {
        TestGuard::checkProgram(probePath);
        auto *process = new QProcess(q);
        job->process = process;
        job->hadUnsquashfs = unsquashfsAvailable();
        job->outBase = cacheDir + u"/.tmp-"_s + job->key + u'-' + hex8();
        QProcessEnvironment env;
        const QProcessEnvironment sys = QProcessEnvironment::systemEnvironment();
        for (const QString &name : {u"PATH"_s, u"HOME"_s, u"LANG"_s, u"LC_ALL"_s}) {
            if (sys.contains(name)) {
                env.insert(name, sys.value(name));
            }
        }
        env.insert(u"QT_QPA_PLATFORM"_s, u"offscreen"_s);
        process->setProcessEnvironment(env);
        process->setProgram(probePath);
        process->setArguments({u"extract"_s, job->info.canonicalPath, job->outBase});
        process->setWorkingDirectory(cacheDir);
        process->setStandardInputFile(QProcess::nullDevice());
        process->setStandardErrorFile(QProcess::nullDevice());
        process->setReadChannel(QProcess::StandardOutput);

        job->timer = new QTimer(process);
        job->timer->setSingleShot(true);
        QObject::connect(job->timer, &QTimer::timeout, process, [job]() {
            job->outcome.timedOut = true;
            if (job->process) {
                job->process->kill();
            }
        });
        QObject::connect(process, &QProcess::readyReadStandardOutput, process, [job]() {
            if (!job->process) {
                return;
            }
            const QByteArray chunk = job->process->readAllStandardOutput();
            if (job->outcome.stdoutData.size() + chunk.size() > kMaxStdout) {
                job->outcome.overflow = true;
                job->process->kill();
                return;
            }
            job->outcome.stdoutData += chunk;
        });
        QObject::connect(process, &QProcess::finished, q, [this, job](int exitCode, QProcess::ExitStatus status) {
            onProbeDone(job, exitCode, status == QProcess::CrashExit, false);
        });
        QObject::connect(process, &QProcess::errorOccurred, q, [this, job](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) {
                onProbeDone(job, -1, false, true);
            }
        });
        ++running;
        process->start();
        job->timer->start(slbInterval(probeTimeoutMs));
    }

    void onProbeDone(const std::shared_ptr<Job> &job, int exitCode, bool crashed, bool failedToStart)
    {
        if (!job->process) {
            return; // already handled
        }
        QProcess *process = job->process;
        if (!job->outcome.overflow && !failedToStart) {
            const QByteArray rest = process->readAllStandardOutput();
            if (job->outcome.stdoutData.size() + rest.size() > kMaxStdout) {
                job->outcome.overflow = true;
            } else {
                job->outcome.stdoutData += rest;
            }
        }
        job->timer->stop();
        job->process = nullptr;
        process->disconnect(q);
        process->deleteLater();
        --running;
        if (failedToStart) {
            removeTemps(cacheDir, job->key);
            finishNoProbe(job);
            startProbes();
            return;
        }
        job->outcome.exitCode = exitCode;
        job->outcome.crashed = crashed;
        QPointer<IconProvider> guard(q);
        const QString dir = cacheDir;
        (void)QtConcurrent::run(SLB::workerPool(), [guard, dir, job]() {
            const ExtractedMeta meta = publish(dir, job->key, job->outBase, job->info, job->outcome);
            QMetaObject::invokeMethod(
                QCoreApplication::instance(),
                [guard, job, meta]() {
                    if (guard) {
                        guard->d->finishJob(job, meta);
                    }
                },
                Qt::QueuedConnection);
        });
        startProbes();
    }

    void schedulePrune()
    {
        if (pruneScheduled) {
            return;
        }
        pruneScheduled = true;
        const QString dir = cacheDir;
        QTimer::singleShot(slbInterval(kPruneDelayMs), q, [dir]() {
            (void)QtConcurrent::run(SLB::workerPool(), [dir]() {
                prune(dir);
            });
        });
    }

    bool themeHas(const QString &name) const
    {
        if (name.isEmpty()) {
            return false;
        }
        const QString theme = QIcon::themeName();
        if (!memoInit || theme != memoTheme) {
            themeMemo.clear();
            memoTheme = theme;
            memoInit = true;
        }
        const auto it = themeMemo.constFind(name);
        if (it != themeMemo.constEnd()) {
            return it.value();
        }
        const bool has = QIcon::hasThemeIcon(name);
        themeMemo.insert(name, has);
        return has;
    }
};

IconProvider *IconProvider::shared()
{
    if (!s_shared) {
        const Paths paths = Paths::fromEnvironment();
        s_shared = new IconProvider(paths.iconCacheDir(), paths.probe, QCoreApplication::instance());
    }
    return s_shared;
}

IconProvider::IconProvider(const QString &cacheDir, const QString &probePath, QObject *parent, int probeTimeoutMs)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->cacheDir = cacheDir;
    d->probePath = probePath;
    d->probeTimeoutMs = probeTimeoutMs > 0 ? probeTimeoutMs : 10000;
}

IconProvider::~IconProvider()
{
    for (const auto &job : std::as_const(d->jobs)) {
        if (job->process) {
            QProcess *process = job->process;
            job->process = nullptr;
            process->disconnect(this);
            process->kill(); // the process object is a child of this provider and goes with it
        }
    }
    if (s_shared == this) {
        s_shared = nullptr;
    }
}

void IconProvider::setSharedForTesting(IconProvider *p)
{
    s_shared = p;
}

bool IconProvider::wantsExtraction(const ItemInfo &info)
{
    return (info.kind == Kind::AppImage && info.hints.appImageType == 2)
        || (info.kind == Kind::Exe && info.hints.peExtensionRole == QLatin1String("exe"));
}

QString IconProvider::cacheKey(const ItemInfo &info)
{
    const QString material = info.canonicalPath + QChar(0) + QString::number(info.size) + QChar(0) + QString::number(info.mtimeNs) + QChar(0)
        + QString::number(info.inode);
    return QString::fromLatin1(QCryptographicHash::hash(material.toUtf8(), QCryptographicHash::Sha1).toHex());
}

void IconProvider::request(const ItemInfo &info)
{
    if (!wantsExtraction(info) || info.canonicalPath.isEmpty()) {
        return;
    }
    d->schedulePrune();
    const QString key = cacheKey(info);
    if (auto it = d->cache.find(key); it != d->cache.end()) {
        if (d->canRetry(key)) {
            d->cache.erase(it); // installed meanwhile: never masked by the old failure
        } else {
            it->second.used = ++d->tick;
            const QString itemKey = info.key;
            QTimer::singleShot(0, this, [this, itemKey, key]() {
                Q_EMIT extracted(itemKey, key); // never synchronously inside request()
            });
            return;
        }
    }
    if (const auto job = d->jobs.value(key)) {
        if (!job->waiting.contains(info.key)) {
            job->waiting.append(info.key);
        }
        return;
    }
    auto job = std::make_shared<Job>();
    job->key = key;
    job->info = info;
    job->waiting = {info.key};
    d->jobs.insert(key, job);
    d->setPending();
    d->startLookup(job);
}

const ExtractedMeta *IconProvider::cached(const QString &cacheKey) const
{
    const auto it = d->cache.find(cacheKey);
    return it == d->cache.end() ? nullptr : it->second.meta.get();
}

bool IconProvider::canRetry(const QString &cacheKey) const
{
    return d->canRetry(cacheKey);
}

void IconProvider::forgetMissingThemeIcons()
{
    const qsizetype missing = d->themeMemo.removeIf([](const QHash<QString, bool>::iterator &it) {
        return !it.value();
    });
    if (missing > 0) {
        // QIcon remembers missing icons itself; setting the search paths, also the same ones, clears that.
        QIcon::setThemeSearchPaths(QIcon::themeSearchPaths());
    }
}

QString IconProvider::iconSource(const ItemInfo &info, const QString &overrideIcon, const ExtractedMeta *meta, const ToolSnapshot &tools) const
{
    auto fileUrl = [](const QString &path) -> QString {
        const QFileInfo fi(path);
        if (fi.isFile() && fi.isReadable() && fi.size() <= kMaxOverrideIcon) {
            return QUrl::fromLocalFile(fi.absoluteFilePath()).toString();
        }
        return {};
    };
    auto isUrl = [](const QString &value) {
        return value.startsWith(QLatin1String("http:"), Qt::CaseInsensitive) || value.startsWith(QLatin1String("https:"), Qt::CaseInsensitive);
    };

    // 1. override icon
    if (!overrideIcon.isEmpty() && !isUrl(overrideIcon)) {
        if (!overrideIcon.contains(u'/')) {
            return overrideIcon;
        }
        if (QFileInfo(overrideIcon).isAbsolute()) {
            if (const QString url = fileUrl(overrideIcon); !url.isEmpty()) {
                return url;
            }
        }
    }
    // 2. extracted icon
    if (meta && !meta->iconFile.isEmpty()) {
        return QUrl::fromLocalFile(meta->iconFile).toString();
    }
    // 3. metadata icon (Flatpak app id first for an installed app)
    if (!info.hints.flatpakAppId.isEmpty() && tools.flatpakApps.contains(info.hints.flatpakAppId) && d->themeHas(info.hints.flatpakAppId)) {
        return info.hints.flatpakAppId;
    }
    const QString theme = info.themeIcon;
    if (!theme.isEmpty() && !isUrl(theme)) {
        if (theme.startsWith(u'/')) {
            if (const QString url = fileUrl(theme); !url.isEmpty()) {
                return url;
            }
        } else if (!theme.contains(u'/') && d->themeHas(theme)) {
            return theme;
        }
    }
    // 4. Icon= of the embedded .desktop
    if (meta && !meta->desktopIcon.isEmpty() && !meta->desktopIcon.contains(u'/') && d->themeHas(meta->desktopIcon)) {
        return meta->desktopIcon;
    }
    // 5. MIME icon
    if (!info.canonicalPath.isEmpty()) {
        const QMimeType mime = QMimeDatabase().mimeTypeForFile(info.canonicalPath);
        if (mime.isValid()) {
            if (d->themeHas(mime.iconName())) {
                return mime.iconName();
            }
            if (d->themeHas(mime.genericIconName())) {
                return mime.genericIconName();
            }
        }
    }
    // 6. kind fallback, 7. generic
    if (!info.fallbackIcon.isEmpty()) {
        return info.fallbackIcon;
    }
    if (info.kind == Kind::Chain) {
        return u"media-playlist-play"_s;
    }
    return u"application-x-executable"_s;
}

bool IconProvider::probeAvailable() const
{
    if (d->probePath.isEmpty()) {
        return false;
    }
    const QFileInfo fi(d->probePath);
    return fi.isFile() && fi.isExecutable();
}

int IconProvider::pendingCount() const
{
    return int(d->jobs.size());
}
}
