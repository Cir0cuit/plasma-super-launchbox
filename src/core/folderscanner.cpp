// SPDX-License-Identifier: GPL-2.0-or-later
//
// See folderscanner.h.
//
// The walk lists directories with opendir/readdir and decodes names with QFile::decodeName:
// QDirIterator drops names that are not valid UTF-8 in Qt 6.11, and the scanner has to count
// them.
//
// Structure:
//  * GUI thread (Private): the folder table in display order, per folder its items (a QMap by
//    relPath, so a folder's items keep a stable order), per-directory walk statistics, the
//    watched directories, the classification cache and the timers. "extra" is a pseudo folder
//    that classifies the explicitly added files and watches their parent directories.
//  * Worker (runJob, on SLB::scanPool()): walks one folder, or only the subtrees whose directories
//    changed, classifies files and returns everything by value. It reads a copy of the cache and
//    the folder definition; the only shared state is the cancel flag. Results come back through a
//    QFutureWatcher, so every signal is emitted on the GUI thread. The GUI thread never stats a
//    path: whether a missing root or its parent is a directory comes from the job (or, for the 30 s
//    retry, from a probe on the same pool), and a watched directory counts as gone when inotify
//    says so (DirWatcher). A result whose generation is not the folder's current one (definition
//    changed, rescan, destruction) is dropped.
//
// Implementation choices:
//  * Classification cache: per folder, keyed by the path as found and validated with the
//    target's (canonical identity) size, mtimeNs, inode, dev and mode. The mode is part of the key
//    because "Make executable" / "Trust this launcher" change only the mode and must
//    reclassify. Negative results ("not an item") are cached too. An explicit rescan() and
//    setKindConfig() clear the cache (tools may have been installed); watcher rescans keep it.
//  * Pre-filter: a regular file that is not executable for the user is opened only when
//    its extension is one of the always-listed kinds (desktop flatpakref flatpak jar exe msi bat
//    cmd), or showNonExecutable is on and the file has no extension, an extension-map row, or one
//    of the names ELF/AppImage files come with (appimage bin run elf out x86_64 x86 x64 amd64
//    i386 i686 aarch64 arm64 armhf arm; so with showSharedLibs) while elf or appimage is enabled.
//    So a non-executable "Foo-x86_64.AppImage" or "game.x86_64" is listed (E03 / loader run);
//    a non-executable ELF called "tool.dat" is not.
//  * Globs apply to files only; directories are always descended (within depth).
//  * folderScanned(id) is emitted after a scan when the folder's items changed, when its problem
//    state (missing, limit, names, polling) changed, and after the first scan following
//    setFolders / setKindConfig / rescan. The folderError signals of the same scan follow it, so
//    a consumer can clear the folder's problems on folderScanned and add those that follow.
//  * scanFinished(id) follows every completed (not cancelled, not superseded) scan of a configured
//    folder, also when nothing changed: a file the walk excludes (the sidecar .launchbox.json)
//    changes no item, and ItemStore re-reads it on this signal. The watcher's debounce therefore
//    also paces those re-reads. It is also emitted for an idle folder whose "limit" changes because
//    the 20 000-item instance budget starts or stops cutting it after another folder's scan or a
//    change of the folder list. That budget is applied to the scanned items in display order, not
//    to the walks, which run in parallel; each walk is bounded by the 5000-item folder limit.
//  * folderError messages are codes: "missing", "limit", "names:<count>".
//  * Missing extra files give no item (ItemStore/ItemModel show them as missing).
//  * A folder root that exists but cannot be listed (EACCES) is "missing" like an absent one and
//    is retried the same way (only the root failing is a folder error). With followSymlinks
//    off, symlinked files are skipped like symlinked directories.

#include "folderscanner.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QHash>
#include <QMap>
#include <QScopeGuard>
#include <QPointer>
#include <QRegularExpression>
#include <QSet>
#include <QSocketNotifier>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>

#include <atomic>
#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <functional>
#include <set>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "slbglobal.h"

namespace SLB
{
namespace
{
constexpr int kMaxDepth = 8;
constexpr int kMaxItemsPerFolder = 5000;
constexpr int kMaxEntriesPerFolder = 50000;
constexpr int kMaxItemsPerInstance = 20000;
constexpr int kMaxWatchesPerFolder = 256;
constexpr int kMaxWatchesTotal = 1024;
constexpr int kDebounceMs = 500;
constexpr int kMinRescanGapMs = 2000;
constexpr int kMaxRescanDelayMs = 10000;
constexpr int kPollMs = 60000;
constexpr int kRetryMs = 30000;
constexpr int kMaxCacheEntries = 60000;

const QString kExtraId = QStringLiteral("extra");

/// Directory watches of every FolderScanner of the process.
std::atomic<int> g_watchCount{0};

struct CacheEntry {
    qint64 size = 0;
    qint64 mtimeNs = 0;
    quint64 inode = 0;
    quint64 dev = 0;
    quint32 mode = 0;
    std::optional<ItemInfo> info;
};
using Cache = QHash<QString, CacheEntry>;

struct DirStat {
    int entries = 0;
    int names = 0; // entries skipped: name not valid UTF-8
};

/// Glob rules: no '/' → basename, with '/' → relPath; '*' and '?' do not cross '/';
/// "**" is "*"; case-sensitive; invalid patterns dropped; exclude wins; empty include = all.
struct Globs {
    QList<QRegularExpression> includeBase, includeRel, excludeBase, excludeRel;

    static void add(const QString &pattern, QList<QRegularExpression> &base, QList<QRegularExpression> &rel)
    {
        QString p = pattern.trimmed();
        if (p.isEmpty()) {
            return;
        }
        while (p.contains(QLatin1String("**"))) {
            p.replace(QLatin1String("**"), QLatin1String("*"));
        }
        const QRegularExpression re(QRegularExpression::wildcardToRegularExpression(p));
        if (!re.isValid()) {
            return;
        }
        (p.contains(QLatin1Char('/')) ? rel : base).append(re);
    }

    static Globs from(const FolderDef &def)
    {
        Globs g;
        static const QStringList defaults{QStringLiteral("*~"),
                                          QStringLiteral("*.bak"),
                                          QStringLiteral("*.orig"),
                                          QStringLiteral("*.swp"),
                                          QStringLiteral(".launchbox.json")};
        for (const QString &p : defaults) {
            add(p, g.excludeBase, g.excludeRel);
        }
        for (const QString &p : def.exclude) {
            add(p, g.excludeBase, g.excludeRel);
        }
        for (const QString &p : def.include) {
            add(p, g.includeBase, g.includeRel);
        }
        return g;
    }

    static bool any(const QList<QRegularExpression> &list, const QString &text)
    {
        for (const QRegularExpression &re : list) {
            if (re.match(text).hasMatch()) {
                return true;
            }
        }
        return false;
    }

    bool accepts(const QString &relPath, const QString &baseName) const
    {
        if (any(excludeBase, baseName) || any(excludeRel, relPath)) {
            return false;
        }
        if (includeBase.isEmpty() && includeRel.isEmpty()) {
            return true;
        }
        return any(includeBase, baseName) || any(includeRel, relPath);
    }
};

QString extensionOf(const QString &fileName)
{
    const qsizetype dot = fileName.lastIndexOf(QLatin1Char('.'));
    if (dot <= 0 || dot == fileName.size() - 1) {
        return {};
    }
    return fileName.mid(dot + 1).toLower();
}

bool executableForUser(const struct stat &st)
{
    const uid_t uid = ::geteuid();
    if (uid == 0) {
        return (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
    }
    if (st.st_uid == uid) {
        return (st.st_mode & S_IXUSR) != 0;
    }
    bool inGroup = st.st_gid == ::getegid();
    if (!inGroup) {
        gid_t groups[256];
        const int n = ::getgroups(256, groups);
        for (int i = 0; i < n && !inGroup; ++i) {
            inGroup = groups[i] == st.st_gid;
        }
    }
    return (st.st_mode & (inGroup ? S_IXGRP : S_IXOTH)) != 0;
}

/// Whether the file is worth opening (see the header comment).
bool worthOpening(const QString &name, const struct stat &st, const KindConfig &cfg)
{
    if (executableForUser(st)) {
        return true;
    }
    static const QSet<QString> alwaysListed{QStringLiteral("desktop"),
                                            QStringLiteral("flatpakref"),
                                            QStringLiteral("flatpak"),
                                            QStringLiteral("jar"),
                                            QStringLiteral("exe"),
                                            QStringLiteral("msi"),
                                            QStringLiteral("bat"),
                                            QStringLiteral("cmd")};
    const QString ext = extensionOf(name);
    if (alwaysListed.contains(ext)) {
        return true;
    }
    if (!cfg.showNonExecutable) {
        return false;
    }
    if (ext.isEmpty() || cfg.extensions.contains(ext)) {
        return true;
    }
    // ELF and AppImage are recognised by content and have no extension-map row. A fresh
    // download is not executable (E03, "Make executable"); these are the names they come with.
    static const QSet<QString> binaryNames{QStringLiteral("appimage"),
                                           QStringLiteral("bin"),
                                           QStringLiteral("run"),
                                           QStringLiteral("elf"),
                                           QStringLiteral("out"),
                                           QStringLiteral("x86_64"),
                                           QStringLiteral("x86"),
                                           QStringLiteral("x64"),
                                           QStringLiteral("amd64"),
                                           QStringLiteral("i386"),
                                           QStringLiteral("i686"),
                                           QStringLiteral("aarch64"),
                                           QStringLiteral("arm64"),
                                           QStringLiteral("armhf"),
                                           QStringLiteral("arm")};
    const bool binaryKinds = cfg.enabledKinds.contains(QStringLiteral("elf")) || cfg.enabledKinds.contains(QStringLiteral("appimage"));
    return binaryKinds && (binaryNames.contains(ext) || (cfg.showSharedLibs && ext == QLatin1String("so")));
}

/// A decoded name that cannot be opened again (not valid UTF-8 on disk).
bool undecodableName(const QString &path, const QString &name)
{
    if (!name.contains(QChar(QChar::ReplacementCharacter))) {
        return false;
    }
    struct stat st{};
    return ::lstat(QFile::encodeName(path).constData(), &st) != 0 && errno == ENOENT;
}

int levelOf(const QString &rel)
{
    return rel.isEmpty() ? 0 : int(rel.count(QLatin1Char('/'))) + 1;
}

bool underRel(const QString &relPath, const QString &relDir)
{
    return relDir.isEmpty() || relPath.startsWith(relDir + QLatin1Char('/'));
}

bool underAbs(const QString &path, const QString &dir)
{
    return path == dir || path.startsWith(dir + QLatin1Char('/'));
}

/// Every field of the record, so that any change (a venv that appeared, a finding's argument) is
/// a change of the folder's items.
QString itemSignature(const ItemInfo &i)
{
    QStringList p;
    p << i.key << i.itemId << i.path << i.canonicalPath << i.folderId << i.relPath << QString::number(int(i.kind)) << QString::number(int(i.executable))
      << QString::number(int(i.hiddenFile)) << QString::number(i.size) << QString::number(i.mtimeNs) << QString::number(i.inode) << QString::number(i.dev)
      << i.scannedName << i.comment << i.version << i.themeIcon << i.fallbackIcon;
    const KindHints &h = i.hints;
    p << h.defaultMode << h.interpreter << h.interpreterArg << h.interpreterProgram << h.extension << h.shebangProblem << h.elfMachine
      << QString::number(int(h.foreignArch)) << QString::number(int(h.elfGui)) << QString::number(int(h.elfStatic)) << QString::number(h.appImageType)
      << h.appImageRuntime << QString::number(int(h.appImageTruncated)) << QString::number(int(h.appImageNeedsLibfuse2)) << h.appImageUpdateInfo
      << h.peSubsystem << QString::number(int(h.peDotNet)) << h.peExtensionRole << h.winePrefix << QString::number(int(h.desktopTerminal))
      << QString::number(int(h.desktopIsLink)) << h.desktopUrl << QString::number(int(h.desktopUntrusted)) << QString::number(int(h.desktopSubstituteUid))
      << QString::number(int(h.desktopTryExecMissing)) << h.desktopActions.join(QLatin1Char('\x1f')) << h.desktopActionNames.join(QLatin1Char('\x1f'))
      << h.elfInterp << h.flatpakAppId << h.flatpakBranch << QString::number(int(h.flatpakInstalled)) << QString::number(int(h.jarRunnable)) << h.venvPath;
    for (const Finding &f : i.findings) {
        p << f.code + QLatin1Char(':') + QString::number(int(f.severity)) + QLatin1Char(':') + f.args.join(QLatin1Char('\x1f'));
    }
    return p.join(QLatin1Char('\x1e'));
}

bool sameDef(const FolderDef &a, const FolderDef &b)
{
    return a.id == b.id && a.path == b.path && a.enabled == b.enabled && a.depth == b.depth && a.include == b.include && a.exclude == b.exclude
        && a.kinds == b.kinds && a.showHidden == b.showHidden && a.followSymlinks == b.followSymlinks && a.label == b.label && a.sidecar == b.sidecar;
}

KindConfig configFor(const FolderDef &def, const KindConfig &global)
{
    KindConfig cfg = global;
    if (def.kinds) {
        cfg.enabledKinds = QSet<QString>(def.kinds->cbegin(), def.kinds->cend()); // replaces the global toggles
    }
    return cfg;
}

// ---------------------------------------------------------------------------------------------
// Worker side
// ---------------------------------------------------------------------------------------------

/// The parent directory of a clean absolute path, by string only (no disk access).
QString parentDir(const QString &path)
{
    const QString clean = QDir::cleanPath(path);
    const qsizetype slash = clean.lastIndexOf(QLatin1Char('/'));
    return slash <= 0 ? QStringLiteral("/") : clean.left(slash);
}

/// stat() follows links. Worker threads only: on a hung network mount it blocks.
bool isDirectory(const QString &path)
{
    struct stat st{};
    return ::stat(QFile::encodeName(path).constData(), &st) == 0 && S_ISDIR(st.st_mode);
}

/// The folder root must be a directory that can be listed; a root that exists but cannot be
/// opened (EACCES) is "missing" like an absent one and is retried the same way. Worker threads only.
bool isReadableDirectory(const QString &path)
{
    if (!isDirectory(path)) {
        return false;
    }
    DIR *dir = ::opendir(QFile::encodeName(path).constData());
    if (!dir) {
        return false;
    }
    ::closedir(dir);
    return true;
}

/// Result of the missing-folder retry probe (worker side).
struct Probe {
    bool rootIsDir = false;
    bool parentIsDir = false;
};

Probe probeRoot(const QString &root)
{
    Probe p;
    p.rootIsDir = isReadableDirectory(root);
    p.parentIsDir = !p.rootIsDir && isDirectory(parentDir(root));
    return p;
}

struct JobInput {
    QString folderId;
    QString root;
    FolderDef def;
    KindConfig cfg;
    QList<QPair<QString, int>> starts; // relDir ("" = root), levels left below it
    QStringList extraFiles; // folder "extra" only
    Cache cache;
    int itemBudget = kMaxItemsPerFolder;
    int entryBudget = kMaxEntriesPerFolder;
    std::shared_ptr<std::atomic_bool> cancel;
};

struct JobResult {
    bool cancelled = false;
    bool rootMissing = false;
    bool parentIsDir = false; // with rootMissing: the root's parent is a directory (to watch it)
    QList<ItemInfo> items;
    QList<QPair<QString, QString>> dirs; // (relDir, absolute dir) walked
    QHash<QString, DirStat> dirStats;
    bool itemLimit = false;
    bool entryLimit = false;
    Cache cacheUsed;
    int extraNames = 0;
};

class Walker
{
public:
    Walker(const JobInput &in, JobResult &out)
        : m_in(in)
        , m_out(out)
        , m_globs(Globs::from(in.def))
    {
    }

    void walkStart(const QString &relDir, int levelsLeft)
    {
        const QString abs = relDir.isEmpty() ? m_in.root : m_in.root + QLatin1Char('/') + relDir;
        // Ancestors count as visited, so a link back up is not followed again.
        QString chain = m_in.root;
        const QStringList parts = relDir.isEmpty() ? QStringList() : relDir.split(QLatin1Char('/'));
        for (qsizetype i = 0; i <= parts.size(); ++i) {
            struct stat st{};
            if (::stat(QFile::encodeName(chain).constData(), &st) != 0 || !S_ISDIR(st.st_mode)) {
                return; // the subtree is gone: its items disappear
            }
            m_visited.insert({quint64(st.st_dev), quint64(st.st_ino)});
            if (i < parts.size()) {
                chain += QLatin1Char('/') + parts.at(i);
            }
        }
        walkDir(abs, relDir, levelsLeft);
    }

    bool stopped() const
    {
        return m_stop;
    }

private:
    void walkDir(const QString &abs, const QString &rel, int levelsLeft)
    {
        m_out.dirs.append({rel, abs});
        DirStat stat; // stored at the end: recursion inserts into dirStats (no reference across it)
        const auto store = qScopeGuard([&] {
            m_out.dirStats.insert(rel, stat);
        });
        // readdir, not QDirIterator: Qt 6.11's iterator silently drops names that are not valid
        // UTF-8, so they could not be counted.
        QList<QByteArray> rawNames;
        if (DIR *dir = ::opendir(QFile::encodeName(abs).constData())) {
            while (const dirent *entry = ::readdir(dir)) {
                const QByteArray raw(entry->d_name);
                if (raw != "." && raw != "..") {
                    rawNames.append(raw);
                }
            }
            ::closedir(dir);
        }
        std::sort(rawNames.begin(), rawNames.end());
        for (const QByteArray &raw : std::as_const(rawNames)) {
            const QString name = QFile::decodeName(raw);
            if (m_stop) {
                return;
            }
            if (m_in.cancel && m_in.cancel->load()) {
                m_out.cancelled = true;
                m_stop = true;
                return;
            }
            if (++m_entries > m_in.entryBudget) {
                m_out.entryLimit = true;
                m_stop = true;
                return;
            }
            ++stat.entries;
            const QString full = abs + QLatin1Char('/') + name;
            const QString relChild = rel.isEmpty() ? name : rel + QLatin1Char('/') + name;
            if (undecodableName(full, name)) {
                ++stat.names;
                continue;
            }
            if (name.startsWith(QLatin1Char('.')) && !m_in.def.showHidden) {
                continue;
            }
            const QByteArray enc = QFile::encodeName(full);
            struct stat st{};
            if (::lstat(enc.constData(), &st) != 0) {
                continue; // vanished
            }
            const bool isLink = S_ISLNK(st.st_mode);
            if (isLink && !m_in.def.followSymlinks) {
                continue; // links are followed only with followSymlinks (files and directories)
            }
            if (isLink && ::stat(enc.constData(), &st) != 0) {
                continue; // dangling link or a loop (ELOOP)
            }
            if (S_ISDIR(st.st_mode)) {
                if (levelsLeft <= 0) {
                    continue;
                }
                const std::pair<quint64, quint64> id{quint64(st.st_dev), quint64(st.st_ino)};
                if (m_visited.count(id)) {
                    continue; // never twice into one (dev, inode)
                }
                m_visited.insert(id);
                walkDir(full, relChild, levelsLeft - 1);
                continue;
            }
            if (!S_ISREG(st.st_mode)) {
                continue; // FIFO, socket, device: never opened
            }
            if (!m_globs.accepts(relChild, name) || !worthOpening(name, st, m_in.cfg)) {
                continue;
            }
            classify(full, st);
        }
    }

    void classify(const QString &full, const struct stat &st)
    {
        CacheEntry entry;
        entry.size = qint64(st.st_size);
        entry.mtimeNs = qint64(st.st_mtim.tv_sec) * 1000000000LL + qint64(st.st_mtim.tv_nsec);
        entry.inode = quint64(st.st_ino);
        entry.dev = quint64(st.st_dev);
        entry.mode = quint32(st.st_mode);
        const auto hit = m_in.cache.constFind(full);
        if (hit != m_in.cache.cend() && hit->size == entry.size && hit->mtimeNs == entry.mtimeNs && hit->inode == entry.inode && hit->dev == entry.dev
            && hit->mode == entry.mode) {
            entry.info = hit->info;
        } else {
            entry.info = FileClassifier::classify(full, m_in.folderId, m_in.root, m_in.cfg);
        }
        m_out.cacheUsed.insert(full, entry);
        if (!entry.info || m_keys.contains(entry.info->key)) {
            return;
        }
        if (m_out.items.size() >= m_in.itemBudget) {
            m_out.itemLimit = true;
            m_stop = true;
            return;
        }
        m_keys.insert(entry.info->key);
        m_out.items.append(*entry.info);
    }

    const JobInput &m_in;
    JobResult &m_out;
    Globs m_globs;
    std::set<std::pair<quint64, quint64>> m_visited;
    QSet<QString> m_keys;
    int m_entries = 0;
    bool m_stop = false;
};

JobResult runJob(const JobInput &in)
{
    JobResult out;
    if (in.folderId == kExtraId) {
        QSet<QString> keys;
        for (const QString &path : in.extraFiles) {
            if (in.cancel && in.cancel->load()) {
                out.cancelled = true;
                return out;
            }
            if (undecodableName(path, QFileInfo(path).fileName())) {
                ++out.extraNames;
                continue;
            }
            const std::optional<ItemInfo> info = FileClassifier::classify(path, kExtraId, QString(), in.cfg);
            if (info && !keys.contains(info->key)) {
                keys.insert(info->key);
                out.items.append(*info);
            }
            const QString dir = QFileInfo(path).absolutePath();
            if (QFileInfo(dir).isDir()) {
                out.dirs.append({QString(), dir});
            }
        }
        return out;
    }
    if (!isReadableDirectory(in.root)) {
        out.rootMissing = true;
        out.parentIsDir = isDirectory(parentDir(in.root));
        return out;
    }
    Walker walker(in, out);
    for (const auto &start : in.starts) {
        if (walker.stopped()) {
            break;
        }
        walker.walkStart(start.first, start.second);
    }
    return out;
}
}

// ---------------------------------------------------------------------------------------------
// GUI side
// ---------------------------------------------------------------------------------------------

namespace
{
/// Watches directories with inotify. QFileSystemWatcher reports neither a file changed in place
/// (saved by nano, overwritten by cp, a download that ends) nor a directory that is itself renamed.
class DirWatcher
{
public:
    /// A directory with a change, and whether it is gone (deleted, moved away or unmounted): a
    /// directory that is gone is no longer watched.
    using Changed = std::function<void(const QString &dir, bool gone)>;

    explicit DirWatcher(Changed changed)
        : m_changed(std::move(changed))
        , m_fd(::inotify_init1(IN_NONBLOCK | IN_CLOEXEC))
    {
        if (m_fd >= 0) {
            m_notifier = std::make_unique<QSocketNotifier>(m_fd, QSocketNotifier::Read);
            QObject::connect(m_notifier.get(), &QSocketNotifier::activated, m_notifier.get(), [this] {
                readEvents();
            });
        }
    }

    ~DirWatcher()
    {
        m_notifier.reset();
        if (m_fd >= 0) {
            ::close(m_fd);
        }
    }

    DirWatcher(const DirWatcher &) = delete;
    DirWatcher &operator=(const DirWatcher &) = delete;

    /// Also for a path that is watched already: another directory there now replaces the old one.
    bool addPath(const QString &dir)
    {
        const int wd = m_fd < 0 ? -1
                                : ::inotify_add_watch(m_fd,
                                                      QFile::encodeName(dir).constData(),
                                                      IN_ATTRIB | IN_CLOSE_WRITE | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE | IN_MOVE_SELF | IN_ONLYDIR);
        if (wd < 0) {
            return false;
        }
        if (m_ids.value(dir, -1) != wd) {
            removePath(dir);
            m_ids.insert(dir, wd);
            m_paths[wd].insert(dir);
        }
        return true;
    }

    void removePath(const QString &dir)
    {
        const int wd = m_ids.value(dir, -1);
        if (wd < 0) {
            return;
        }
        m_ids.remove(dir);
        QSet<QString> &paths = m_paths[wd]; // two paths can lead to one directory
        paths.remove(dir);
        if (paths.isEmpty()) {
            m_paths.remove(wd);
            ::inotify_rm_watch(m_fd, wd);
        }
    }

private:
    void readEvents()
    {
        QMap<QString, bool> dirs; // path → gone
        alignas(inotify_event) char buf[16384];
        ssize_t n = 0;
        while ((n = ::read(m_fd, buf, sizeof buf)) > 0) {
            for (ssize_t pos = 0; pos < n;) {
                const auto *event = reinterpret_cast<const inotify_event *>(buf + pos);
                pos += ssize_t(sizeof(inotify_event) + event->len);
                if (event->mask & IN_Q_OVERFLOW) { // events were lost: any directory may have changed
                    for (auto it = m_ids.cbegin(); it != m_ids.cend(); ++it) {
                        dirs[it.key()] |= false;
                    }
                    continue;
                }
                const bool gone = (event->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT | IN_IGNORED)) != 0;
                const QSet<QString> paths = m_paths.value(event->wd);
                for (const QString &path : paths) {
                    dirs[path] |= gone;
                    if (gone) {
                        removePath(path);
                    }
                }
            }
        }
        for (auto it = dirs.cbegin(); it != dirs.cend(); ++it) {
            m_changed(it.key(), it.value());
        }
    }

    Changed m_changed;
    int m_fd = -1;
    std::unique_ptr<QSocketNotifier> m_notifier;
    QHash<QString, int> m_ids; // path → watch descriptor
    QHash<int, QSet<QString>> m_paths;
};
}

struct FolderScanner::Private {
    struct Folder {
        FolderDef def;
        QMap<QString, ItemInfo> items; // by relPath (extra: by position)
        QHash<QString, DirStat> dirStats;
        QSet<QString> watched; // absolute directories this folder watches
        bool polling = false;
        bool missing = false;
        bool limit = false;
        bool itemLimited = false; // sticky until the next full scan (a cut walk is redone in full)
        bool entryLimited = false;
        bool instanceLimited = false; // items past the 20 000-item instance budget
        int names = 0;
        Cache cache;
        quint64 generation = 0;
        std::shared_ptr<std::atomic_bool> cancel;
        bool running = false;
        bool report = true; // folderScanned after the next scan even without changes
        QString problemSignature;
        QSet<QString> pendingDirs; // relDirs changed while waiting
        bool pendingFull = false;
        QElapsedTimer firstPending;
        QElapsedTimer lastStart;
        QTimer *debounce = nullptr;
        QTimer *poll = nullptr;
        QTimer *retry = nullptr;
        bool probing = false; // a retry probe is out on the scan pool
        QString parentWatch;
    };

    FolderScanner *q;
    KindConfig config;
    std::vector<std::unique_ptr<Folder>> folders; // display order
    std::unique_ptr<Folder> extra;
    QStringList extraFiles;
    std::unique_ptr<DirWatcher> watcher; // created on the first watch
    QHash<QString, QSet<QString>> watchOwners; // dir → folder ids
    int ownWatches = 0;
    QTimer *emitTimer = nullptr;
    bool scanningState = false;
    mutable QList<ItemInfo> unionItems;
    mutable bool unionDirty = true;

    explicit Private(FolderScanner *owner)
        : q(owner)
    {
    }

    Folder *find(const QString &id) const
    {
        if (id == kExtraId) {
            return extra.get();
        }
        for (const auto &f : folders) {
            if (f->def.id == id) {
                return f.get();
            }
        }
        return nullptr;
    }

    Folder *makeFolder(const FolderDef &def)
    {
        auto *f = new Folder;
        f->def = def;
        const QString id = def.id;
        f->debounce = new QTimer(q);
        f->debounce->setSingleShot(true);
        QObject::connect(f->debounce, &QTimer::timeout, q, [this, id] {
            if (Folder *folder = find(id)) {
                startPending(*folder);
                updateScanning();
            }
        });
        f->poll = new QTimer(q);
        QObject::connect(f->poll, &QTimer::timeout, q, [this, id] {
            if (Folder *folder = find(id)) {
                startScan(*folder, {});
                updateScanning();
            }
        });
        f->retry = new QTimer(q);
        QObject::connect(f->retry, &QTimer::timeout, q, [this, id] {
            if (Folder *folder = find(id)) {
                probeMissing(*folder);
            }
        });
        return f;
    }

    void dropFolder(Folder &f)
    {
        if (f.cancel) {
            f.cancel->store(true);
        }
        f.generation++;
        f.running = false;
        setWatches(f, {});
        unwatchParent(f);
        delete f.debounce;
        delete f.poll;
        delete f.retry;
        f.debounce = f.poll = f.retry = nullptr;
    }

    // --- watching ---

    DirWatcher *ensureWatcher()
    {
        if (!watcher) {
            watcher = std::make_unique<DirWatcher>([this](const QString &dir, bool gone) {
                directoryChanged(dir, gone);
            });
        }
        return watcher.get();
    }

    bool addWatch(const QString &dir, const QString &id)
    {
        QSet<QString> &owners = watchOwners[dir];
        if (owners.isEmpty()) {
            if (g_watchCount.fetch_add(1) >= kMaxWatchesTotal) {
                g_watchCount.fetch_sub(1);
                watchOwners.remove(dir);
                return false;
            }
            if (!ensureWatcher()->addPath(dir)) {
                g_watchCount.fetch_sub(1);
                watchOwners.remove(dir);
                return false;
            }
            ++ownWatches;
        }
        owners.insert(id);
        return true;
    }

    void removeWatch(const QString &dir, const QString &id)
    {
        auto it = watchOwners.find(dir);
        if (it == watchOwners.end()) {
            return;
        }
        it->remove(id);
        if (it->isEmpty()) {
            watchOwners.erase(it);
            if (watcher) {
                watcher->removePath(dir);
            }
            g_watchCount.fetch_sub(1);
            --ownWatches;
        }
    }

    /// Replaces the folder's watch set; beyond the budgets the folder is polled instead.
    void setWatches(Folder &f, const QSet<QString> &dirs)
    {
        const QString id = f.def.id;
        const QSet<QString> old = f.watched;
        for (const QString &dir : old) {
            if (!dirs.contains(dir)) {
                removeWatch(dir, id);
            }
        }
        f.watched.clear();
        bool overBudget = id != kExtraId && dirs.size() > kMaxWatchesPerFolder;
        if (!overBudget) {
            for (const QString &dir : dirs) {
                if (old.contains(dir)) {
                    ensureWatcher()->addPath(dir); // the walk may have found another directory there
                    f.watched.insert(dir);
                } else if (addWatch(dir, id)) {
                    f.watched.insert(dir);
                } else {
                    overBudget = true;
                    break;
                }
            }
        }
        if (overBudget) {
            for (const QString &dir : std::as_const(f.watched)) {
                removeWatch(dir, id);
            }
            f.watched.clear();
        }
        const bool polling = overBudget && !dirs.isEmpty();
        f.polling = polling;
        if (f.poll) {
            if (polling) {
                if (!f.poll->isActive()) {
                    f.poll->start(slbInterval(kPollMs));
                }
            } else {
                f.poll->stop();
            }
        }
    }

    /// parentIsDir comes from the worker (runJob or probeRoot): no disk access here.
    void watchParent(Folder &f, bool parentIsDir)
    {
        const QString parent = parentDir(f.def.path);
        if (f.parentWatch == parent || !parentIsDir) {
            return;
        }
        unwatchParent(f);
        if (addWatch(parent, f.def.id)) {
            f.parentWatch = parent;
        }
    }

    void unwatchParent(Folder &f)
    {
        if (!f.parentWatch.isEmpty()) {
            removeWatch(f.parentWatch, f.def.id);
            f.parentWatch.clear();
        }
    }

    /// Retry of a missing folder (30 s): the root and its parent are stat'ed on the scan pool,
    /// never here, so a hung network mount cannot block the GUI thread. One probe at a
    /// time per folder; a probe that comes back after the folder changed is dropped.
    void probeMissing(Folder &f)
    {
        if (f.probing || f.running || !f.missing) {
            return;
        }
        f.probing = true;
        const QString id = f.def.id;
        const QString path = f.def.path;
        const quint64 generation = f.generation;
        auto *futureWatcher = new QFutureWatcher<Probe>(q);
        QObject::connect(futureWatcher, &QFutureWatcher<Probe>::finished, q, [this, futureWatcher, id, path, generation] {
            futureWatcher->deleteLater();
            Folder *folder = find(id);
            if (!folder) {
                return;
            }
            folder->probing = false;
            if (futureWatcher->isCanceled() || futureWatcher->future().resultCount() == 0 || folder->generation != generation
                || folder->def.path != path || !folder->missing || folder->running) {
                return;
            }
            const Probe probe = futureWatcher->result();
            if (probe.rootIsDir) {
                startScan(*folder, {});
                updateScanning();
            } else {
                watchParent(*folder, probe.parentIsDir); // the parent may have appeared since
            }
        });
        futureWatcher->setFuture(QtConcurrent::run(SLB::scanPool(), probeRoot, QDir::cleanPath(path)));
    }

    /// gone: the directory was removed or moved away. The watches below it went with it; all are
    /// forgotten, so that a directory created again under the same name is watched by the next walk.
    void directoryChanged(const QString &dir, bool gone)
    {
        if (gone) {
            const QStringList watchedDirs = watchOwners.keys();
            for (const QString &below : watchedDirs) {
                if (below != dir && underAbs(below, dir)) {
                    ownersChanged(below, true);
                }
            }
        }
        ownersChanged(dir, gone);
    }

    void ownersChanged(const QString &dir, bool gone)
    {
        const QSet<QString> owners = watchOwners.value(dir);
        for (const QString &id : owners) {
            Folder *f = find(id);
            if (!f || !f->debounce) {
                continue;
            }
            if (id == kExtraId || f->missing || f->itemLimited || f->entryLimited || dir == f->parentWatch) {
                f->pendingFull = true;
            } else {
                const QString root = QDir::cleanPath(f->def.path);
                f->pendingDirs.insert(dir == root ? QString() : dir.mid(root.size() + 1));
            }
            if (gone && f->watched.remove(dir)) {
                removeWatch(dir, id);
            }
            if (gone && dir == f->parentWatch) {
                unwatchParent(*f);
            }
            schedule(*f);
        }
    }

    // --- scheduling (500 ms debounce, ≥ 2 s between starts, ≤ 10 s under a stream) ---

    void schedule(Folder &f)
    {
        if (!f.firstPending.isValid()) {
            f.firstPending.start();
        }
        qint64 delay = slbInterval(kDebounceMs);
        const qint64 maxDelay = slbInterval(kMaxRescanDelayMs);
        if (f.firstPending.elapsed() + delay > maxDelay) {
            delay = std::max<qint64>(0, maxDelay - f.firstPending.elapsed());
        }
        if (f.lastStart.isValid()) {
            delay = std::max<qint64>(delay, slbInterval(kMinRescanGapMs) - f.lastStart.elapsed());
        }
        if (f.debounce) {
            f.debounce->start(int(std::max<qint64>(0, delay)));
        }
    }

    void startPending(Folder &f)
    {
        if (f.running) {
            return; // picked up when the running job ends
        }
        if (!f.pendingFull && f.pendingDirs.isEmpty()) {
            return;
        }
        QList<QPair<QString, int>> starts;
        if (!f.pendingFull && !f.pendingDirs.contains(QString())) {
            QStringList dirs(f.pendingDirs.cbegin(), f.pendingDirs.cend());
            dirs.sort();
            for (const QString &rel : std::as_const(dirs)) {
                bool nested = false;
                for (const auto &s : std::as_const(starts)) {
                    nested = nested || underRel(rel, s.first);
                }
                const int left = f.def.depth - levelOf(rel);
                if (!nested && left >= 0) {
                    starts.append({rel, left});
                }
            }
            if (starts.isEmpty()) {
                f.pendingDirs.clear();
                f.firstPending.invalidate();
                return;
            }
        }
        startScan(f, starts);
    }

    /// starts empty = the whole folder.
    void startScan(Folder &f, const QList<QPair<QString, int>> &starts)
    {
        if (f.cancel) {
            f.cancel->store(true);
        }
        f.pendingDirs.clear();
        f.pendingFull = false;
        f.firstPending.invalidate();
        if (f.debounce) {
            f.debounce->stop();
        }
        f.lastStart.start();
        const quint64 generation = ++f.generation;
        f.cancel = std::make_shared<std::atomic_bool>(false);
        f.running = true;

        JobInput in;
        in.folderId = f.def.id;
        in.def = f.def;
        in.cfg = configFor(f.def, config);
        in.cache = f.cache;
        in.cancel = f.cancel;
        if (f.def.id == kExtraId) {
            in.extraFiles = extraFiles;
        } else {
            in.root = QDir::cleanPath(f.def.path);
            in.starts = starts.isEmpty() ? QList<QPair<QString, int>>{{QString(), f.def.depth}} : starts;
            // Budgets: what the rest of the folder already holds. The instance budget is
            // applied to the scanned items in display order (applyInstanceBudget), not to the walk:
            // folders scan in parallel, so what the folders before this one hold is not known yet.
            int outside = 0;
            int outsideEntries = 0;
            if (!starts.isEmpty()) {
                for (auto it = f.items.cbegin(); it != f.items.cend(); ++it) {
                    bool inside = false;
                    for (const auto &s : starts) {
                        inside = inside || underRel(it.key(), s.first);
                    }
                    outside += inside ? 0 : 1;
                }
                for (auto it = f.dirStats.cbegin(); it != f.dirStats.cend(); ++it) {
                    bool inside = false;
                    for (const auto &s : starts) {
                        inside = inside || it.key() == s.first || underRel(it.key(), s.first);
                    }
                    outsideEntries += inside ? 0 : it->entries;
                }
            }
            in.itemBudget = std::max(0, kMaxItemsPerFolder - outside);
            in.entryBudget = std::max(0, kMaxEntriesPerFolder - outsideEntries);
        }
        const QString id = f.def.id;
        auto *futureWatcher = new QFutureWatcher<JobResult>(q);
        QObject::connect(futureWatcher, &QFutureWatcher<JobResult>::finished, q, [this, futureWatcher, id, generation, starts] {
            futureWatcher->deleteLater();
            if (futureWatcher->isCanceled() || futureWatcher->future().resultCount() == 0) {
                return;
            }
            finished(id, generation, starts, futureWatcher->result());
        });
        futureWatcher->setFuture(QtConcurrent::run(SLB::scanPool(), runJob, in));
    }

    /// An item listed through a link is no longer in the walked directories. The full walk had
    /// dropped the same file at its real place as a duplicate.
    static bool linkedItemGone(const Folder &f, const QList<QPair<QString, int>> &starts, const JobResult &res)
    {
        QSet<QString> gone;
        for (auto it = f.items.cbegin(); it != f.items.cend(); ++it) {
            if (it->path == it->canonicalPath) {
                continue;
            }
            for (const auto &s : starts) {
                if (underRel(it.key(), s.first)) {
                    gone.insert(it->key);
                    break;
                }
            }
        }
        for (const ItemInfo &info : res.items) {
            gone.remove(info.key);
        }
        return !gone.isEmpty();
    }

    void finished(const QString &id, quint64 generation, const QList<QPair<QString, int>> &starts, const JobResult &res)
    {
        Folder *fp = find(id);
        if (!fp || fp->generation != generation) {
            return; // superseded
        }
        Folder &f = *fp;
        f.running = false;
        if (res.cancelled) {
            updateScanning();
            return;
        }
        if (!res.rootMissing && linkedItemGone(f, starts, res)) {
            startScan(f, {}); // its target may be in a directory that did not change
            return;
        }
        const QString before = signatureOf(f);
        const QString oldProblems = f.problemSignature;

        if (id == kExtraId) {
            f.items.clear();
            for (qsizetype i = 0; i < res.items.size(); ++i) {
                f.items.insert(QStringLiteral("%1").arg(i, 6, 10, QLatin1Char('0')), res.items.at(i));
            }
            f.names = res.extraNames;
            f.cache.clear();
            QSet<QString> dirs;
            for (const auto &d : res.dirs) {
                dirs.insert(d.second);
            }
            setWatches(f, dirs);
        } else if (res.rootMissing) {
            f.items.clear();
            f.dirStats.clear();
            f.limit = f.itemLimited = f.entryLimited = f.instanceLimited = false;
            f.names = 0;
            setWatches(f, {});
            f.missing = true;
            watchParent(f, res.parentIsDir);
            if (!f.retry->isActive()) {
                f.retry->start(slbInterval(kRetryMs));
            }
        } else {
            if (f.missing) {
                f.missing = false;
                f.retry->stop();
                unwatchParent(f);
            }
            const QString root = QDir::cleanPath(f.def.path);
            QSet<QString> dirs = f.watched;
            if (starts.isEmpty()) {
                f.items.clear();
                f.dirStats.clear();
                f.cache.clear();
                dirs.clear();
                f.itemLimited = false;
                f.entryLimited = false;
            } else {
                for (const auto &s : starts) {
                    for (auto it = f.items.begin(); it != f.items.end();) {
                        it = underRel(it.key(), s.first) ? f.items.erase(it) : std::next(it);
                    }
                    for (auto it = f.dirStats.begin(); it != f.dirStats.end();) {
                        it = (it.key() == s.first || underRel(it.key(), s.first)) ? f.dirStats.erase(it) : std::next(it);
                    }
                    const QString absStart = s.first.isEmpty() ? root : root + QLatin1Char('/') + s.first;
                    for (auto it = dirs.begin(); it != dirs.end();) {
                        it = underAbs(*it, absStart) ? dirs.erase(it) : std::next(it);
                    }
                }
            }
            for (const ItemInfo &info : res.items) {
                f.items.insert(info.relPath, info);
            }
            for (auto it = res.dirStats.cbegin(); it != res.dirStats.cend(); ++it) {
                f.dirStats.insert(it.key(), it.value());
            }
            for (const auto &d : res.dirs) {
                dirs.insert(d.second);
            }
            for (auto it = res.cacheUsed.cbegin(); it != res.cacheUsed.cend(); ++it) {
                f.cache.insert(it.key(), it.value());
            }
            if (f.cache.size() > kMaxCacheEntries) {
                f.cache = res.cacheUsed;
            }
            f.itemLimited = f.itemLimited || res.itemLimit;
            f.entryLimited = f.entryLimited || res.entryLimit;
            f.limit = f.itemLimited || f.entryLimited;
            int names = 0;
            for (const DirStat &s : std::as_const(f.dirStats)) {
                names += s.names;
            }
            f.names = names;
            setWatches(f, dirs);
        }

        const bool changed = signatureOf(f) != before;
        // Sets f.limit too (instance budget); other folders it now cuts or no longer cuts follow.
        const QList<Report> others = applyInstanceBudget(&f);
        f.problemSignature = problemsOf(f);
        if (changed) {
            unionDirty = true;
            emitTimer->start(0);
        }
        const bool report = changed || f.report || f.problemSignature != oldProblems;
        f.report = false;
        QList<Report> reports;
        if (report) {
            reports.append(reportOf(f));
        }
        reports += others;
        if (f.pendingFull || !f.pendingDirs.isEmpty()) {
            schedule(f);
        }
        // Nothing below touches f: a slot may change the folder table.
        QPointer<FolderScanner> guard(q);
        if (!emitReports(reports)) {
            return;
        }
        updateScanning();
        if (guard && id != kExtraId) {
            Q_EMIT q->scanFinished(id);
        }
    }

    struct Report {
        QString id;
        bool missing = false;
        bool limit = false;
        int names = 0;
    };

    static Report reportOf(const Folder &f)
    {
        return {f.def.id, f.missing, f.limit, f.names};
    }

    /// folderScanned, then the folder's folderError signals (see the header comment). A slot may
    /// change the folder table or delete the scanner: works on copies, false when it is gone.
    bool emitReports(const QList<Report> &reports)
    {
        QPointer<FolderScanner> guard(q);
        for (const Report &r : reports) {
            if (!guard) {
                return false;
            }
            Q_EMIT q->folderScanned(r.id);
            if (guard && r.missing) {
                Q_EMIT q->folderError(r.id, QStringLiteral("missing"));
            }
            if (guard && r.limit) {
                Q_EMIT q->folderError(r.id, QStringLiteral("limit"));
            }
            if (guard && r.names > 0) {
                Q_EMIT q->folderError(r.id, QStringLiteral("names:%1").arg(r.names));
            }
        }
        return !guard.isNull();
    }

    /// An instance lists at most 20 000 items. Counted like rebuildUnion (display order, a
    /// key counts once, first folder wins); a folder with an item past the budget gets "limit".
    /// Updates every folder's limit flag. Returns the folders other than `self` whose problem
    /// state changed by it and that are not scanning (a running scan reports when it ends).
    QList<Report> applyInstanceBudget(const Folder *self)
    {
        QList<Report> reports;
        QSet<QString> keys;
        int used = 0;
        for (const auto &fp : folders) {
            Folder &f = *fp;
            bool cut = false;
            for (const ItemInfo &info : std::as_const(f.items)) {
                if (keys.contains(info.key)) {
                    continue;
                }
                if (used >= kMaxItemsPerInstance) {
                    cut = true;
                    break;
                }
                keys.insert(info.key);
                ++used;
            }
            f.instanceLimited = cut;
            f.limit = f.itemLimited || f.entryLimited || f.instanceLimited;
            if (&f == self || f.running) {
                continue;
            }
            const QString problems = problemsOf(f);
            if (problems != f.problemSignature) {
                f.problemSignature = problems;
                reports.append(reportOf(f));
            }
        }
        return reports;
    }

    static QString signatureOf(const Folder &f)
    {
        QString sig;
        for (const ItemInfo &i : f.items) {
            sig += itemSignature(i) + QLatin1Char('\n');
        }
        return sig;
    }

    static QString problemsOf(const Folder &f)
    {
        return QStringLiteral("%1%2%3:%4").arg(int(f.missing)).arg(int(f.limit)).arg(int(f.polling)).arg(f.names);
    }

    void updateScanning()
    {
        bool any = extra && extra->running;
        for (const auto &f : folders) {
            any = any || f->running;
        }
        if (any != scanningState) {
            scanningState = any;
            Q_EMIT q->scanningChanged();
        }
    }

    void markLayoutChanged()
    {
        unionDirty = true;
        emitTimer->start(0);
    }

    void rebuildUnion() const
    {
        unionItems.clear();
        QSet<QString> keys;
        auto addAll = [&](const Folder &f) {
            for (const ItemInfo &info : f.items) {
                if (unionItems.size() >= kMaxItemsPerInstance) {
                    return;
                }
                if (!keys.contains(info.key)) {
                    keys.insert(info.key);
                    unionItems.append(info);
                }
            }
        };
        for (const auto &f : folders) {
            addAll(*f);
        }
        if (extra) {
            addAll(*extra);
        }
        unionDirty = false;
    }
};

FolderScanner::FolderScanner(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>(this))
{
    d->emitTimer = new QTimer(this);
    d->emitTimer->setSingleShot(true);
    connect(d->emitTimer, &QTimer::timeout, this, &FolderScanner::itemsChanged);
}

FolderScanner::~FolderScanner()
{
    // Never waits for a job: the jobs own copies of their input and only see the flag.
    for (const auto &f : d->folders) {
        d->dropFolder(*f);
    }
    if (d->extra) {
        d->dropFolder(*d->extra);
    }
}

void FolderScanner::setFolders(const QList<FolderDef> &folders)
{
    QStringList oldOrder;
    for (const auto &f : d->folders) {
        oldOrder << f->def.id;
    }
    std::vector<std::unique_ptr<Private::Folder>> next;
    QList<Private::Folder *> toScan; // started once the new table is in place (budgets, order)
    QSet<QString> seen;
    bool layoutChanged = false;
    for (FolderDef def : folders) {
        if (def.id.isEmpty() || def.id == kExtraId || seen.contains(def.id) || !def.enabled || def.path.isEmpty() || QDir::isRelativePath(def.path)) {
            continue; // invalid entries are dropped; disabled folders list nothing
        }
        seen.insert(def.id);
        def.path = QDir::cleanPath(def.path);
        def.depth = std::clamp(def.depth, 0, kMaxDepth);
        std::unique_ptr<Private::Folder> f;
        for (auto &old : d->folders) {
            if (old && old->def.id == def.id) {
                f = std::move(old);
                break;
            }
        }
        if (!f) {
            f.reset(d->makeFolder(def));
            f->report = true;
            toScan << f.get();
            next.push_back(std::move(f));
            layoutChanged = true;
            continue;
        }
        if (!sameDef(f->def, def)) {
            const bool rootChanged = f->def.path != def.path;
            if (rootChanged) {
                d->unwatchParent(*f);
                f->missing = false;
                f->retry->stop();
                d->setWatches(*f, {});
                f->items.clear();
                f->dirStats.clear();
                layoutChanged = true;
            }
            f->def = def;
            f->cache.clear();
            f->report = true;
            toScan << f.get();
            next.push_back(std::move(f));
            continue;
        }
        next.push_back(std::move(f));
    }
    for (auto &old : d->folders) {
        if (old) { // removed or disabled
            d->dropFolder(*old);
            layoutChanged = true;
        }
    }
    d->folders = std::move(next);
    for (Private::Folder *f : std::as_const(toScan)) {
        d->startScan(*f, {});
    }
    QStringList newOrder;
    for (const auto &f : d->folders) {
        newOrder << f->def.id;
    }
    // The order decides which folder wins a duplicate (first folder wins) and which folders the
    // instance budget cuts.
    if (layoutChanged || newOrder != oldOrder) {
        d->markLayoutChanged();
        if (!d->emitReports(d->applyInstanceBudget(nullptr))) {
            return;
        }
    }
    d->updateScanning();
}

void FolderScanner::setExtraFiles(const QStringList &paths)
{
    QStringList clean;
    for (const QString &p : paths) {
        if (!p.isEmpty() && !QDir::isRelativePath(p)) {
            clean << QDir::cleanPath(p);
        }
    }
    if (d->extra && clean == d->extraFiles) {
        return;
    }
    d->extraFiles = clean;
    if (!d->extra) {
        FolderDef def;
        def.id = kExtraId;
        d->extra.reset(d->makeFolder(def));
    }
    if (clean.isEmpty()) {
        d->extra->generation++;
        if (d->extra->cancel) {
            d->extra->cancel->store(true);
        }
        d->extra->running = false;
        const bool had = !d->extra->items.isEmpty();
        d->extra->items.clear();
        d->setWatches(*d->extra, {});
        if (had) {
            d->markLayoutChanged();
        }
        d->updateScanning();
        return;
    }
    d->extra->report = true;
    d->startScan(*d->extra, {});
    d->updateScanning();
}

void FolderScanner::setKindConfig(const KindConfig &cfg)
{
    d->config = cfg;
    for (const auto &f : d->folders) {
        f->cache.clear();
        f->report = true;
        d->startScan(*f, {});
    }
    if (d->extra && !d->extraFiles.isEmpty()) {
        d->extra->report = true;
        d->startScan(*d->extra, {});
    }
    d->updateScanning();
}

void FolderScanner::rescan(const QString &folderId)
{
    auto again = [this](Private::Folder &f) {
        f.cache.clear(); // tools may have been installed since (S17, S25)
        f.report = true;
        d->startScan(f, {});
    };
    if (folderId.isEmpty()) {
        for (const auto &f : d->folders) {
            again(*f);
        }
        if (d->extra && !d->extraFiles.isEmpty()) {
            again(*d->extra);
        }
    } else if (Private::Folder *f = d->find(folderId); f && (f != d->extra.get() || !d->extraFiles.isEmpty())) {
        again(*f);
    }
    d->updateScanning();
}

QList<ItemInfo> FolderScanner::items() const
{
    if (d->unionDirty) {
        d->rebuildUnion();
    }
    return d->unionItems;
}

bool FolderScanner::scanning() const
{
    return d->scanningState;
}

QString FolderScanner::limitReason(const QString &folderId) const
{
    const Private::Folder *f = d->find(folderId);
    if (!f || !f->limit) {
        return {};
    }
    return f->itemLimited ? QStringLiteral("items") : f->entryLimited ? QStringLiteral("entries") : QStringLiteral("instance");
}

QStringList FolderScanner::watchProblems() const
{
    QStringList ids;
    for (const auto &f : d->folders) {
        if (f->polling) {
            ids << f->def.id;
        }
    }
    return ids;
}
}
