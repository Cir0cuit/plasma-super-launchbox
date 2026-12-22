// SPDX-License-Identifier: GPL-2.0-or-later
//
// FolderScanner: depth 0–8, hidden entries, include/exclude globs (exclude wins, relative-path
// patterns, default excludes), symlinked directories visited once per (dev, inode) and loops,
// link/target de-duplication, first folder wins, per-folder kinds, extra files, the 5000-item,
// 50 000-entry and 20 000-item instance limits (also on the first parallel load), non-executable
// AppImages and ELF names, watch limits with the polling fallback (per folder and process-wide),
// the debounce and coalesced itemsChanged, incremental rescans of only the changed directory, files
// changed in place, a renamed and replaced folder, a removed link whose target stays, the missing
// folder and its retry, the classification cache (mode changes reclassify), non-UTF-8 names, FIFOs
// and broken links, cancellation, the private scan pool, signals on the GUI thread, and that no
// stub tool runs. Timers run with SLB_TEST_TIME_SCALE=0.01: 500 ms → 5 ms, 30 s → 300 ms.

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonObject>
#include <QSemaphore>
#include <QSignalSpy>
#include <QTest>
#include <QThread>
#include <QThreadPool>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fixtures.h"
#include "folderscanner.h"
#include "slbglobal.h"
#include "stubtools.h"

using namespace SLB;
using SLB::Test::TempTree;

namespace
{
KindConfig config()
{
    KindConfig cfg;
    for (const char *k : {"elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpak"}) {
        cfg.enabledKinds.insert(QString::fromLatin1(k));
    }
    auto row = [](const char *kind, const char *program) {
        return QJsonObject{{QStringLiteral("enabled"), true},
                           {QStringLiteral("kind"), QString::fromLatin1(kind)},
                           {QStringLiteral("runner"), QStringLiteral("interpreter")},
                           {QStringLiteral("program"), QString::fromLatin1(program)},
                           {QStringLiteral("mode"), QString()}};
    };
    cfg.extensions.insert(QStringLiteral("sh"), row("shell", "sh"));
    cfg.extensions.insert(QStringLiteral("py"), row("script", "python3"));
    QJsonObject pm = row("script", "perl");
    pm[QStringLiteral("enabled")] = false;
    cfg.extensions.insert(QStringLiteral("pm"), pm);
    return cfg;
}

FolderDef folder(const QString &id, const QString &path, int depth = 0)
{
    FolderDef def;
    def.id = id;
    def.path = path;
    def.depth = depth;
    return def;
}

QStringList relPaths(const QList<ItemInfo> &items, const QString &folderId = {})
{
    QStringList out;
    for (const ItemInfo &i : items) {
        if (folderId.isEmpty() || i.folderId == folderId) {
            out << i.relPath;
        }
    }
    out.sort();
    return out;
}

const ItemInfo *byRel(const QList<ItemInfo> &items, const QString &rel)
{
    for (const ItemInfo &i : items) {
        if (i.relPath == rel) {
            return &i;
        }
    }
    return nullptr;
}

/// Many empty files fast (open/close), names prefix + number.
void makeFiles(const QString &dir, const QString &prefix, const QString &suffix, int count, int mode)
{
    QDir().mkpath(dir);
    for (int i = 0; i < count; ++i) {
        const QByteArray path = QFile::encodeName(dir + QStringLiteral("/%1%2%3").arg(prefix).arg(i, 6, 10, QLatin1Char('0')).arg(suffix));
        const int fd = ::open(path.constData(), O_CREAT | O_WRONLY | O_CLOEXEC, mode);
        if (fd >= 0) {
            ::close(fd);
        }
    }
}

bool waitIdle(FolderScanner &s, int timeoutMs = 20000)
{
    QElapsedTimer t;
    t.start();
    // A scan that just started may report idle only after its result arrives.
    QTest::qWait(1);
    while (s.scanning() && t.elapsed() < timeoutMs) {
        QTest::qWait(5);
    }
    QTest::qWait(5); // queued itemsChanged / follow-up rescans
    while (s.scanning() && t.elapsed() < timeoutMs) {
        QTest::qWait(5);
    }
    return !s.scanning();
}
}

class TestFolderScanner : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.01");
        QCOMPARE(slbInterval(500), 5);
        Test::resetStubLog();
    }

    void cleanupTestCase()
    {
        QVERIFY2(Test::stubCalls().isEmpty(), "a stub tool was started during a scan");
        QVERIFY(SLB::scanPool()->waitForDone(10000));
    }

    void constructorDoesNoWork()
    {
        FolderScanner s;
        QVERIFY(!s.scanning());
        QVERIFY(s.items().isEmpty());
        QVERIFY(s.watchProblems().isEmpty());
    }

    void depth_data()
    {
        QTest::addColumn<int>("depth");
        for (int d = 0; d <= 9; ++d) {
            QTest::newRow(qPrintable(QStringLiteral("depth %1").arg(d))) << d;
        }
    }

    void depth()
    {
        QFETCH(int, depth);
        TempTree tree;
        QString rel;
        for (int level = 0; level <= 9; ++level) {
            tree.write(rel + QStringLiteral("f%1.sh").arg(level), "echo\n", 0755);
            rel += QStringLiteral("d%1/").arg(level + 1);
        }
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("a"), tree.root(), depth)});
        QVERIFY(waitIdle(s));
        const int expected = std::min(depth, 8) + 1; // 0 = files directly in the folder, clamped at 8
        QCOMPARE(s.items().size(), expected);
    }

    void hidden()
    {
        TempTree tree;
        tree.write(QStringLiteral("visible.sh"), "echo\n", 0755);
        tree.write(QStringLiteral(".hidden.sh"), "echo\n", 0755);
        tree.write(QStringLiteral(".hdir/inner.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        FolderDef def = folder(QStringLiteral("a"), tree.root(), 1);
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("visible.sh")});
        def.showHidden = true;
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList({QStringLiteral(".hdir/inner.sh"), QStringLiteral(".hidden.sh"), QStringLiteral("visible.sh")}));
        QVERIFY(byRel(s.items(), QStringLiteral(".hidden.sh"))->hiddenFile);
    }

    void globs()
    {
        TempTree tree;
        for (const char *f : {"a.sh", "b.py", "tools/c.py", "tools/sub/d.py", "old/e.sh", "x.sh~", "y.sh.bak", "z.sh.orig", "w.sh.swp", "keep.sh"}) {
            tree.write(QString::fromLatin1(f), "echo\n", 0755);
        }
        tree.write(QStringLiteral(".launchbox.json"), "{}\n", 0755);
        FolderScanner s;
        KindConfig cfg = config();
        cfg.extensions.insert(QStringLiteral("json"), cfg.extensions.value(QStringLiteral("sh")));
        s.setKindConfig(cfg);
        FolderDef def = folder(QStringLiteral("g"), tree.root(), 2);
        def.showHidden = true;
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        // default excludes: *~ *.bak *.orig *.swp .launchbox.json
        QCOMPARE(relPaths(s.items()),
                 QStringList({QStringLiteral("a.sh"),
                              QStringLiteral("b.py"),
                              QStringLiteral("keep.sh"),
                              QStringLiteral("old/e.sh"),
                              QStringLiteral("tools/c.py"),
                              QStringLiteral("tools/sub/d.py")}));
        def.include = {QStringLiteral("*.sh"), QStringLiteral("tools/*.py")};
        def.exclude = {QStringLiteral("old/*"), QStringLiteral("keep*")};
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        // basename patterns, relPath patterns ('*' does not cross '/'), exclude wins
        QCOMPARE(relPaths(s.items()), QStringList({QStringLiteral("a.sh"), QStringLiteral("tools/c.py")}));
        def.include = {QStringLiteral("tools/**.py")}; // "**" is "*"
        def.exclude.clear();
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("tools/c.py")});
        def.include = {QStringLiteral("*.SH")}; // case-sensitive
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QVERIFY(s.items().isEmpty());
    }

    void invalidGlobsAreDropped()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        tree.write(QStringLiteral("b.py"), "print(1)\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        FolderDef def = folder(QStringLiteral("g"), tree.root());
        def.include = {QStringLiteral("["), QStringLiteral("*.py")};
        def.exclude = {QStringLiteral("*[")};
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("b.py")});
        def.include = {QStringLiteral("[a-")}; // nothing valid left: empty include = every file
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(s.items().size(), 2);
    }

    void symlinkedDirectories()
    {
        TempTree tree;
        tree.write(QStringLiteral("real/x.sh"), "echo\n", 0755);
        tree.symlink(QStringLiteral("alias"), tree.path(QStringLiteral("real")));
        tree.symlink(QStringLiteral("real/loop"), tree.root()); // back to the folder root
        tree.symlink(QStringLiteral("real/self"), tree.path(QStringLiteral("real/self"))); // ELOOP
        tree.symlink(QStringLiteral("dangling.sh"), tree.path(QStringLiteral("nothing.sh")));
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        FolderDef def = folder(QStringLiteral("l"), tree.root(), 8);
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        // "alias" sorts before "real": the directory is walked once, through the link (the key is
        // the target).
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("alias/x.sh")});
        QCOMPARE(s.items().first().key, QFileInfo(tree.path(QStringLiteral("real/x.sh"))).canonicalFilePath());
        QVERIFY(errors.isEmpty()); // loops and broken links are skipped silently

        def.followSymlinks = false;
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("real/x.sh")});
    }

    void symlinkedFilesFollowTheSetting()
    {
        // A link to a file is classified only when followSymlinks is on (then its key is the
        // target); with it off, lstat says "link", not a regular file, and the entry is skipped.
        TempTree outside;
        const QString target = outside.write(QStringLiteral("target.sh"), "echo\n", 0755);
        TempTree tree;
        tree.write(QStringLiteral("own.sh"), "echo\n", 0755);
        tree.symlink(QStringLiteral("link.sh"), target);
        FolderScanner s;
        s.setKindConfig(config());
        FolderDef def = folder(QStringLiteral("f"), tree.root());
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), (QStringList{QStringLiteral("link.sh"), QStringLiteral("own.sh")}));
        def.followSymlinks = false;
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("own.sh")});
    }

    void linkAndTargetAreOneItem()
    {
        // The first folder wins: a link in folder b to a file in folder a is one item.
        TempTree a;
        TempTree b;
        const QString target = a.write(QStringLiteral("tool.sh"), "echo\n", 0755);
        b.symlink(QStringLiteral("tool-link.sh"), target);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("a"), a.root()), folder(QStringLiteral("b"), b.root())});
        QVERIFY(waitIdle(s));
        QCOMPARE(s.items().size(), 1);
        QCOMPARE(s.items().first().folderId, QStringLiteral("a"));
        s.setFolders({folder(QStringLiteral("b"), b.root()), folder(QStringLiteral("a"), a.root())});
        QVERIFY(waitIdle(s));
        QCOMPARE(s.items().size(), 1);
        QCOMPARE(s.items().first().folderId, QStringLiteral("b"));
        QCOMPARE(s.items().first().path, b.path(QStringLiteral("tool-link.sh")));

        // The same folder twice: the second lists nothing new.
        s.setFolders({folder(QStringLiteral("a"), a.root()), folder(QStringLiteral("a2"), a.root())});
        QVERIFY(waitIdle(s));
        QCOMPARE(s.items().size(), 1);
        QCOMPARE(s.items().first().folderId, QStringLiteral("a"));
    }

    void folderKindsAndDisabled()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        tree.write(QStringLiteral("b.py"), "print(1)\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        FolderDef def = folder(QStringLiteral("k"), tree.root());
        def.kinds = QStringList{QStringLiteral("shell")}; // replaces the global toggles
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("a.sh")});
        def.kinds = QStringList(); // an empty list lists nothing
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QVERIFY(s.items().isEmpty());
        def.kinds.reset();
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(s.items().size(), 2);
        QSignalSpy changed(&s, &FolderScanner::itemsChanged);
        def.enabled = false;
        s.setFolders({def});
        QTRY_VERIFY(s.items().isEmpty());
        QTRY_VERIFY(changed.count() >= 1);
    }

    void kindConfigRescans()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        tree.write(QStringLiteral("b.py"), "print(1)\n", 0755);
        FolderScanner s;
        s.setFolders({folder(QStringLiteral("k"), tree.root())});
        QVERIFY(waitIdle(s));
        QVERIFY(s.items().isEmpty()); // no configuration yet: no kind is enabled
        s.setKindConfig(config());
        QVERIFY(waitIdle(s));
        QCOMPARE(s.items().size(), 2);
        KindConfig cfg = config();
        cfg.enabledKinds.remove(QStringLiteral("script"));
        s.setKindConfig(cfg);
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("a.sh")});
    }

    void extraFiles()
    {
        TempTree tree;
        TempTree other;
        const QString inFolder = tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        const QString outside = other.write(QStringLiteral("solo.py"), "print(1)\n", 0644);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("f"), tree.root())});
        s.setExtraFiles({outside, inFolder, other.path(QStringLiteral("missing.sh"))});
        QVERIFY(waitIdle(s));
        const QList<ItemInfo> items = s.items();
        QCOMPARE(items.size(), 2); // the folder wins; a missing extra file gives no item
        QCOMPARE(items.at(0).folderId, QStringLiteral("f"));
        QCOMPARE(items.at(1).folderId, QStringLiteral("extra"));
        QCOMPARE(items.at(1).path, outside);
        QVERIFY(items.at(1).relPath.isEmpty());
        // The extra file's directory is watched: a chmod shows up.
        ::chmod(QFile::encodeName(outside).constData(), 0755);
        QTRY_VERIFY_WITH_TIMEOUT(s.items().size() == 2 && s.items().at(1).executable, 5000);
        s.setExtraFiles({});
        QTRY_COMPARE(s.items().size(), 1);
    }

    void itemLimit()
    {
        TempTree tree;
        makeFiles(tree.root(), QStringLiteral("t"), QStringLiteral(".sh"), 5001, 0755);
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        s.setFolders({folder(QStringLiteral("big"), tree.root())});
        QVERIFY(waitIdle(s, 50000));
        QCOMPARE(s.items().size(), 5000);
        QVERIFY(errors.contains(QVariantList({QStringLiteral("big"), QStringLiteral("limit")})));
        QCOMPARE(s.limitReason(QStringLiteral("big")), QStringLiteral("items"));
        QVERIFY(s.limitReason(QStringLiteral("other")).isEmpty());
    }

    void entryLimit()
    {
        // At most 50 000 visited entries; the items found so far are kept.
        TempTree tree;
        tree.write(QStringLiteral("a0.sh"), "echo\n", 0755);
        makeFiles(tree.root(), QStringLiteral("n"), QStringLiteral(".txt"), 50001, 0644);
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        s.setFolders({folder(QStringLiteral("many"), tree.root())});
        QVERIFY(waitIdle(s, 50000));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("a0.sh")});
        QVERIFY(errors.contains(QVariantList({QStringLiteral("many"), QStringLiteral("limit")})));
        QCOMPARE(s.limitReason(QStringLiteral("many")), QStringLiteral("entries"));
    }

    void instanceLimit()
    {
        // At most 20 000 items per instance; the folders that run over get "limit", also when
        // all folders are loaded at once and scan in parallel.
        TempTree tree;
        QList<FolderDef> defs;
        for (int f = 0; f < 4; ++f) {
            makeFiles(tree.path(QStringLiteral("f%1").arg(f)), QStringLiteral("t"), QStringLiteral(".sh"), 5000, 0755);
            defs << folder(QStringLiteral("f%1").arg(f), tree.path(QStringLiteral("f%1").arg(f)));
        }
        makeFiles(tree.path(QStringLiteral("last")), QStringLiteral("t"), QStringLiteral(".sh"), 3, 0755);
        defs << folder(QStringLiteral("last"), tree.path(QStringLiteral("last")));
        auto countOf = [](const QList<ItemInfo> &items, const QString &id) {
            return relPaths(items, id).size();
        };
        const QVariantList lastLimit({QStringLiteral("last"), QStringLiteral("limit")});
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        QSignalSpy scanned(&s, &FolderScanner::folderScanned);
        QStringList lastLog; // the consumer's view of "last": clear on folderScanned, add errors
        connect(&s, &FolderScanner::folderScanned, this, [&lastLog](const QString &id) {
            if (id == QLatin1String("last")) {
                lastLog = {QStringLiteral("scanned")};
            }
        });
        connect(&s, &FolderScanner::folderError, this, [&lastLog](const QString &id, const QString &message) {
            if (id == QLatin1String("last")) {
                lastLog << message;
            }
        });
        s.setFolders(defs);
        QVERIFY(waitIdle(s, 50000));
        QCOMPARE(s.items().size(), 20000);
        QCOMPARE(countOf(s.items(), QStringLiteral("last")), 0);
        QVERIFY(errors.contains(lastLimit));
        for (int f = 0; f < 4; ++f) {
            QVERIFY(!errors.contains(QVariantList({QStringLiteral("f%1").arg(f), QStringLiteral("limit")})));
        }
        QCOMPARE(lastLog, QStringList({QStringLiteral("scanned"), QStringLiteral("limit")}));

        // A rescan of an earlier folder keeps the cut (its items are replaced, not added).
        errors.clear();
        s.rescan(QStringLiteral("f0"));
        QVERIFY(waitIdle(s, 50000));
        QCOMPARE(s.items().size(), 20000);
        QCOMPARE(countOf(s.items(), QStringLiteral("last")), 0);

        // Without f0 the budget suffices: "last" is reported clean and lists its items.
        errors.clear();
        scanned.clear();
        defs.removeFirst();
        s.setFolders(defs);
        QVERIFY(waitIdle(s, 50000));
        QCOMPARE(s.items().size(), 15003);
        QCOMPARE(countOf(s.items(), QStringLiteral("last")), 3);
        QVERIFY(scanned.contains(QVariantList({QStringLiteral("last")})));
        QVERIFY(!errors.contains(lastLimit));
        QCOMPARE(lastLog, QStringList{QStringLiteral("scanned")});
        QVERIFY(s.limitReason(QStringLiteral("last")).isEmpty());

        // f0 back in front: "last" is cut again without a scan of its own.
        errors.clear();
        s.setFolders(QList<FolderDef>{folder(QStringLiteral("f0"), tree.path(QStringLiteral("f0")))} + defs);
        QVERIFY(waitIdle(s, 50000));
        QCOMPARE(s.items().size(), 20000);
        QCOMPARE(countOf(s.items(), QStringLiteral("last")), 0);
        QVERIFY(errors.contains(lastLimit));
        QCOMPARE(lastLog, QStringList({QStringLiteral("scanned"), QStringLiteral("limit")}));
        QCOMPARE(s.limitReason(QStringLiteral("last")), QStringLiteral("instance"));
    }

    void nonExecutableAppImages()
    {
        // A fresh download (no +x, ".AppImage") is listed; its launch offers "Make executable" (E03).
        TempTree tree;
        Test::ElfSpec spec;
        spec.appImageType = 2;
        const QByteArray image = Test::elf(spec);
        tree.write(QStringLiteral("Foo-x86_64.AppImage"), image, 0644);
        tree.write(QStringLiteral("Bar.appimage"), image, 0644);
        tree.write(QStringLiteral("Baz"), image, 0644);
        tree.write(QStringLiteral("Qux.dat"), image, 0644); // no row, not a binary name: not opened
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("a"), tree.root())});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList({QStringLiteral("Bar.appimage"), QStringLiteral("Baz"), QStringLiteral("Foo-x86_64.AppImage")}));
        for (const ItemInfo &i : s.items()) {
            QCOMPARE(i.kind, Kind::AppImage);
            QVERIFY(!i.executable);
        }
        // showNonExecutable off: only +x files (and the always-listed kinds).
        KindConfig cfg = config();
        cfg.showNonExecutable = false;
        s.setKindConfig(cfg);
        QVERIFY(waitIdle(s));
        QVERIFY(s.items().isEmpty());
        // The appimage kind off: the names are not opened for it.
        cfg = config();
        cfg.enabledKinds.remove(QStringLiteral("appimage"));
        cfg.enabledKinds.remove(QStringLiteral("elf"));
        s.setKindConfig(cfg);
        QVERIFY(waitIdle(s));
        QVERIFY(s.items().isEmpty());
    }

    void nonExecutableElfNames()
    {
        // N08: a non-executable ELF runs through its loader; the usual binary names are opened.
        TempTree tree;
        const QByteArray bin = Test::elf(Test::ElfSpec());
        for (const char *name : {"game.x86_64", "tool.bin", "setup.run", "server.arm64", "plain"}) {
            tree.write(QString::fromLatin1(name), bin, 0644);
        }
        tree.write(QStringLiteral("data.pak"), bin, 0644); // no row, not a binary name
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("e"), tree.root())});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()),
                 QStringList({QStringLiteral("game.x86_64"), QStringLiteral("plain"), QStringLiteral("server.arm64"), QStringLiteral("setup.run"), QStringLiteral("tool.bin")}));
        for (const ItemInfo &i : s.items()) {
            QCOMPARE(i.kind, Kind::Elf);
        }
    }

    void nonMatchingFilesAreNotOpened()
    {
        // Globs and the extension map come before open(): such files cost one stat only.
        TempTree tree;
        const QByteArray body(4096, 'x');
        for (int i = 0; i < 200; ++i) {
            tree.write(QStringLiteral("doc%1.txt").arg(i), body, 0644); // no row, not executable
            tree.write(QStringLiteral("skip%1.sh").arg(i), body, 0755); // excluded by a glob
        }
        tree.write(QStringLiteral("keep.sh"), "echo\n", 0755);
        auto bytesRead = [] {
            QFile io(QStringLiteral("/proc/self/io"));
            if (!io.open(QIODevice::ReadOnly)) {
                return qint64(-1);
            }
            for (const QByteArray &line : io.readAll().split('\n')) {
                if (line.startsWith("rchar:")) {
                    return line.mid(6).trimmed().toLongLong();
                }
            }
            return qint64(-1);
        };
        if (bytesRead() < 0) {
            QSKIP("/proc/self/io is not readable");
        }
        FolderScanner s;
        s.setKindConfig(config());
        FolderDef def = folder(QStringLiteral("n"), tree.root());
        def.exclude = {QStringLiteral("skip*")};
        const qint64 before = bytesRead();
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        const qint64 used = bytesRead() - before;
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("keep.sh")});
        QVERIFY2(used < 200 * 512, qPrintable(QStringLiteral("read %1 bytes").arg(used)));
    }

    void rescanRateUnderAStream()
    {
        // A constant stream of events (a download) still rescans, at most once per 2 s
        // (20 ms here) and at least once per 10 s (100 ms here), although the 500 ms (5 ms)
        // debounce never runs out.
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("r"), tree.root())});
        QVERIFY(waitIdle(s));
        QSignalSpy scanned(&s, &FolderScanner::folderScanned);
        QElapsedTimer t;
        t.start();
        int n = 0;
        while (t.elapsed() < 400) {
            tree.write(QStringLiteral("n%1.sh").arg(n++), "echo\n", 0755);
            QTest::qWait(2);
        }
        const int duringStream = int(scanned.count());
        QVERIFY2(duringStream >= 2, qPrintable(QString::number(duringStream)));
        QVERIFY2(duringStream <= 400 / 20 + 3, qPrintable(QString::number(duringStream)));
        QTRY_COMPARE_WITH_TIMEOUT(s.items().size(), n + 1, 5000);
    }

    void watchLimitPerFolder()
    {
        TempTree tree;
        for (int i = 0; i < 257; ++i) {
            QDir().mkpath(tree.path(QStringLiteral("d%1").arg(i)));
        }
        tree.write(QStringLiteral("d0/x.sh"), "echo\n", 0755);
        TempTree small;
        small.write(QStringLiteral("y.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy scanned(&s, &FolderScanner::folderScanned);
        s.setFolders({folder(QStringLiteral("wide"), tree.root(), 1), folder(QStringLiteral("small"), small.root(), 1)});
        QVERIFY(waitIdle(s));
        QCOMPARE(s.watchProblems(), QStringList{QStringLiteral("wide")}); // 258 directories > 256
        QCOMPARE(s.items().size(), 2);
        // Polled every 60 s (0.6 s here): a new file appears without a watch.
        tree.write(QStringLiteral("d5/new.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("d5/new.sh")), 5000);
        // Back under the budget → watched again.
        FolderDef narrow = folder(QStringLiteral("wide"), tree.root(), 0);
        s.setFolders({narrow, folder(QStringLiteral("small"), small.root(), 1)});
        QVERIFY(waitIdle(s));
        QVERIFY(s.watchProblems().isEmpty());
    }

    void watchLimitProcessWide()
    {
        // 1024 watches for the whole process, shared by every FolderScanner.
        TempTree tree;
        QList<FolderDef> defs;
        for (int f = 0; f < 4; ++f) {
            for (int i = 0; i < 250; ++i) {
                QDir().mkpath(tree.path(QStringLiteral("f%1/d%2").arg(f).arg(i)));
            }
            defs << folder(QStringLiteral("f%1").arg(f), tree.path(QStringLiteral("f%1").arg(f)), 1); // 251 watches each
        }
        for (int i = 0; i < 40; ++i) {
            QDir().mkpath(tree.path(QStringLiteral("g/d%1").arg(i)));
        }
        {
            FolderScanner first;
            first.setKindConfig(config());
            first.setFolders(defs);
            QVERIFY(waitIdle(first));
            QVERIFY(first.watchProblems().isEmpty()); // 1004 watches
            FolderScanner second;
            second.setKindConfig(config());
            second.setFolders({folder(QStringLiteral("g"), tree.path(QStringLiteral("g")), 1)});
            QVERIFY(waitIdle(second));
            QCOMPARE(second.watchProblems(), QStringList{QStringLiteral("g")}); // 41 more would exceed 1024
        }
        // Destroyed scanners give their watches back.
        FolderScanner third;
        third.setKindConfig(config());
        third.setFolders({folder(QStringLiteral("g"), tree.path(QStringLiteral("g")), 1)});
        QVERIFY(waitIdle(third));
        QVERIFY(third.watchProblems().isEmpty());
    }

    void watcherDebounceAndCoalescing()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("w"), tree.root())});
        QVERIFY(waitIdle(s));
        QSignalSpy changed(&s, &FolderScanner::itemsChanged);
        for (int i = 0; i < 20; ++i) {
            tree.write(QStringLiteral("n%1.sh").arg(i), "echo\n", 0755);
        }
        QTRY_COMPARE_WITH_TIMEOUT(s.items().size(), 21, 5000);
        QVERIFY(waitIdle(s));
        QTest::qWait(50);
        QVERIFY2(changed.count() >= 1 && changed.count() <= 3, qPrintable(QString::number(changed.count())));
        // Removal is seen too.
        QFile::remove(tree.path(QStringLiteral("a.sh")));
        QTRY_COMPARE_WITH_TIMEOUT(s.items().size(), 20, 5000);
    }

    void incrementalRescan()
    {
        // An event in one directory rescans that directory only.
        TempTree tree;
        tree.write(QStringLiteral("x/one.sh"), "echo\n", 0755);
        const QString other = tree.write(QStringLiteral("y/tool.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("i"), tree.root(), 1)});
        QVERIFY(waitIdle(s));
        QCOMPARE(byRel(s.items(), QStringLiteral("y/tool.sh"))->size, qint64(5));
        // Change y/tool.sh and keep it open (no directory event before it is closed), then create a
        // file in x.
        QFile f(other);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("echo changed in place\n");
        QVERIFY(f.flush());
        QTest::qWait(50);
        tree.write(QStringLiteral("x/two.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("x/two.sh")), 5000);
        QCOMPARE(byRel(s.items(), QStringLiteral("y/tool.sh"))->size, qint64(5)); // y was not walked again
        // A full rescan sees it.
        s.rescan(QStringLiteral("i"));
        QVERIFY(waitIdle(s));
        QCOMPARE(byRel(s.items(), QStringLiteral("y/tool.sh"))->size, qint64(22));
        f.close();
        // A new subdirectory is walked and watched.
        tree.write(QStringLiteral("z/three.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("z/three.sh")), 5000);
        tree.write(QStringLiteral("z/four.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("z/four.sh")), 5000);
        // A removed subdirectory takes its items along.
        QVERIFY(QDir(tree.path(QStringLiteral("z"))).removeRecursively());
        QTRY_VERIFY_WITH_TIMEOUT(!byRel(s.items(), QStringLiteral("z/three.sh")), 5000);
        // Created again under the same name, it is watched again (Qt dropped the old watch).
        tree.write(QStringLiteral("z/five.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("z/five.sh")), 5000);
        QVERIFY(waitIdle(s));
        tree.write(QStringLiteral("z/six.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("z/six.sh")), 5000);
        // Removed and created again before the scanner sees the events: the walk finds the
        // directory as before, and it must still be watched anew.
        QVERIFY(waitIdle(s));
        QVERIFY(QDir(tree.path(QStringLiteral("z"))).removeRecursively());
        tree.write(QStringLiteral("z/seven.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("z/seven.sh")), 5000);
        QVERIFY(waitIdle(s));
        tree.write(QStringLiteral("z/eight.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("z/eight.sh")), 5000);
    }

    void filesChangedInPlace()
    {
        // Saved by nano, overwritten by cp, a download that ends: no name in the directory changes.
        TempTree tree;
        const QString launcher = tree.write(QStringLiteral("l.desktop"), "[Desktop Entry]\nType=Application\nName=Old\nExec=true\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("p"), tree.root())});
        QVERIFY(waitIdle(s));
        QCOMPARE(byRel(s.items(), QStringLiteral("l.desktop"))->scannedName, QStringLiteral("Old"));
        QFile edit(launcher);
        QVERIFY(edit.open(QIODevice::WriteOnly | QIODevice::Truncate));
        edit.write("[Desktop Entry]\nType=Application\nName=New\nExec=true\n");
        edit.close();
        QTRY_COMPARE_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("l.desktop"))->scannedName, QStringLiteral("New"), 5000);

        // A download is listed while it grows and read again when it is complete.
        QFile download(tree.path(QStringLiteral("get.sh")));
        QVERIFY(download.open(QIODevice::WriteOnly));
        download.write("echo");
        QVERIFY(download.flush());
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("get.sh")), 5000);
        QVERIFY(waitIdle(s));
        QCOMPARE(byRel(s.items(), QStringLiteral("get.sh"))->size, qint64(4));
        download.write(" complete\n");
        download.close();
        QTRY_COMPARE_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("get.sh"))->size, qint64(14), 5000);
    }

    void renamedAndReplacedRoot()
    {
        TempTree tree;
        const QString path = tree.path(QStringLiteral("scripts"));
        tree.write(QStringLiteral("scripts/sub/old.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        s.setFolders({folder(QStringLiteral("r"), path, 1)});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("sub/old.sh")});
        // Renamed: the folder is missing.
        QVERIFY(QDir().rename(path, tree.path(QStringLiteral("scripts-old"))));
        QTRY_VERIFY_WITH_TIMEOUT(s.items().isEmpty(), 5000);
        QTRY_VERIFY(errors.contains(QVariantList({QStringLiteral("r"), QStringLiteral("missing")})));
        // Back again, then replaced by another folder before the scanner sees the events.
        QVERIFY(QDir().rename(tree.path(QStringLiteral("scripts-old")), path));
        QTRY_COMPARE_WITH_TIMEOUT(relPaths(s.items()), QStringList{QStringLiteral("sub/old.sh")}, 5000);
        QVERIFY(waitIdle(s));
        QVERIFY(QDir().rename(path, tree.path(QStringLiteral("scripts-old"))));
        tree.write(QStringLiteral("scripts/sub/new.sh"), "echo\n", 0755);
        QTRY_COMPARE_WITH_TIMEOUT(relPaths(s.items()), QStringList{QStringLiteral("sub/new.sh")}, 5000);
        QVERIFY(waitIdle(s));
        // The new folder and its subfolder are watched, the renamed ones are not.
        tree.write(QStringLiteral("scripts/sub/later.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("sub/later.sh")), 5000);
        tree.write(QStringLiteral("scripts/top.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("top.sh")), 5000);
        QVERIFY(waitIdle(s));
        QSignalSpy finished(&s, &FolderScanner::scanFinished);
        tree.write(QStringLiteral("scripts-old/sub/unseen.sh"), "echo\n", 0755);
        QTest::qWait(100);
        QVERIFY(finished.isEmpty());
    }

    void removedLinkShowsItsTarget()
    {
        // A link that sorts before its target takes the item; without the link the target is
        // listed at its real place, also when its directory did not change.
        TempTree tree;
        tree.write(QStringLiteral("opt/tool.sh"), "echo\n", 0755);
        tree.write(QStringLiteral("real/inner.sh"), "echo\n", 0755);
        QVERIFY(QDir().mkpath(tree.path(QStringLiteral("bin"))));
        tree.symlink(QStringLiteral("bin/tool.sh"), tree.path(QStringLiteral("opt/tool.sh")));
        tree.symlink(QStringLiteral("bin/dir"), tree.path(QStringLiteral("real")));
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("l"), tree.root(), 2)});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList({QStringLiteral("bin/dir/inner.sh"), QStringLiteral("bin/tool.sh")}));
        QVERIFY(QFile::remove(tree.path(QStringLiteral("bin/tool.sh"))));
        QTRY_COMPARE_WITH_TIMEOUT(relPaths(s.items()), QStringList({QStringLiteral("bin/dir/inner.sh"), QStringLiteral("opt/tool.sh")}), 5000);
        QVERIFY(QFile::remove(tree.path(QStringLiteral("bin/dir"))));
        QTRY_COMPARE_WITH_TIMEOUT(relPaths(s.items()), QStringList({QStringLiteral("opt/tool.sh"), QStringLiteral("real/inner.sh")}), 5000);
    }

    void modeChangeReclassifies()
    {
        // The cache is keyed with the mode: "Make executable" / "Trust this launcher" show up.
        TempTree tree;
        const QString py = tree.write(QStringLiteral("t.py"), "print(1)\n", 0644);
        const QString launcher = tree.write(QStringLiteral("l.desktop"), "[Desktop Entry]\nType=Application\nName=L\nExec=true\n", 0644);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("m"), tree.root())});
        QVERIFY(waitIdle(s));
        QVERIFY(!byRel(s.items(), QStringLiteral("t.py"))->executable);
        QVERIFY(byRel(s.items(), QStringLiteral("l.desktop"))->hints.desktopUntrusted);
        ::chmod(QFile::encodeName(py).constData(), 0755);
        ::chmod(QFile::encodeName(launcher).constData(), 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("t.py"))->executable, 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!byRel(s.items(), QStringLiteral("l.desktop"))->hints.desktopUntrusted, 5000);
    }

    void missingFolderAndRetry()
    {
        TempTree tree;
        const QString path = tree.path(QStringLiteral("later"));
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        QSignalSpy scanned(&s, &FolderScanner::folderScanned);
        s.setFolders({folder(QStringLiteral("m"), path)});
        QVERIFY(waitIdle(s));
        QVERIFY(errors.contains(QVariantList({QStringLiteral("m"), QStringLiteral("missing")})));
        // The parent is watched: creating the folder brings it in.
        scanned.clear();
        errors.clear();
        tree.write(QStringLiteral("later/a.sh"), "echo\n", 0755);
        QTRY_COMPARE_WITH_TIMEOUT(s.items().size(), 1, 5000);
        QTRY_VERIFY(scanned.contains(QVariantList{QStringLiteral("m")}));
        QVERIFY(!errors.contains(QVariantList({QStringLiteral("m"), QStringLiteral("missing")})));
        // Removed again → missing again.
        QVERIFY(QDir(path).removeRecursively());
        QTRY_VERIFY_WITH_TIMEOUT(s.items().isEmpty(), 5000);
        QTRY_VERIFY(errors.contains(QVariantList({QStringLiteral("m"), QStringLiteral("missing")})));
    }

    void unreadableRootIsMissing()
    {
        // A folder root that exists but cannot be listed is the one failure that is a folder
        // error ("missing"); it is retried and comes back once readable.
        TempTree tree;
        tree.write(QStringLiteral("locked/a.sh"), "echo\n", 0755);
        const QString path = tree.path(QStringLiteral("locked"));
        QVERIFY(QFile::setPermissions(path, QFileDevice::Permissions()));
        if (::access(QFile::encodeName(path).constData(), R_OK) == 0) {
            QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
            QSKIP("the test user can read a mode-000 directory (running with CAP_DAC_OVERRIDE)");
        }
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        s.setFolders({folder(QStringLiteral("u"), path)});
        QVERIFY(waitIdle(s));
        QVERIFY(errors.contains(QVariantList({QStringLiteral("u"), QStringLiteral("missing")})));
        QVERIFY(s.items().isEmpty());
        QVERIFY(!s.watchProblems().contains(QStringLiteral("u"))); // a root error, not a watch problem
        QVERIFY(QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
        QTRY_COMPARE_WITH_TIMEOUT(s.items().size(), 1, 5000); // the 30 s retry (scaled)
    }

    void missingParentRetry()
    {
        // No parent to watch: the 30 s retry (0.3 s here) finds the folder.
        TempTree tree;
        const QString path = tree.path(QStringLiteral("p/q/r"));
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        s.setFolders({folder(QStringLiteral("r"), path)});
        QVERIFY(waitIdle(s));
        QCOMPARE(errors.count(), 1);
        tree.write(QStringLiteral("p/q/r/a.sh"), "echo\n", 0755);
        QTRY_COMPARE_WITH_TIMEOUT(s.items().size(), 1, 5000);
    }

    void specialEntries()
    {
        // A Latin-1 name is skipped and counted; names with space, newline and ' are items.
        // A FIFO is skipped without blocking. Broken links are skipped silently.
        TempTree tree;
        const QByteArray latin1 = QFile::encodeName(tree.root()) + "/caf\xe9.sh";
        const int fd = ::open(latin1.constData(), O_CREAT | O_WRONLY | O_CLOEXEC, 0755);
        QVERIFY(fd >= 0);
        ::close(fd);
        QCOMPARE(::mkfifo(QFile::encodeName(tree.path(QStringLiteral("pipe.sh"))).constData(), 0755), 0);
        tree.write(QStringLiteral("with space.sh"), "echo\n", 0755);
        tree.write(QStringLiteral("new\nline.sh"), "echo\n", 0755);
        tree.write(QStringLiteral("it's.sh"), "echo\n", 0755);
        tree.symlink(QStringLiteral("broken.sh"), tree.path(QStringLiteral("gone.sh")));
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy errors(&s, &FolderScanner::folderError);
        QElapsedTimer t;
        t.start();
        s.setFolders({folder(QStringLiteral("s"), tree.root())});
        QVERIFY(waitIdle(s, 5000));
        QVERIFY(t.elapsed() < 5000);
        QCOMPARE(relPaths(s.items()), QStringList({QStringLiteral("it's.sh"), QStringLiteral("new\nline.sh"), QStringLiteral("with space.sh")}));
        QCOMPARE(errors.count(), 1);
        QCOMPARE(errors.first(), QVariantList({QStringLiteral("s"), QStringLiteral("names:1")}));
        ::unlink(latin1.constData());
    }

    void cancellation()
    {
        // A changed definition cancels the running walk; destruction never waits for one.
        TempTree tree;
        makeFiles(tree.path(QStringLiteral("d")), QStringLiteral("t"), QStringLiteral(".sh"), 3000, 0755);
        tree.write(QStringLiteral("only.py"), "print(1)\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        FolderDef def = folder(QStringLiteral("c"), tree.root(), 1);
        s.setFolders({def});
        def.include = {QStringLiteral("*.py")};
        s.setFolders({def});
        QVERIFY(waitIdle(s));
        QCOMPARE(relPaths(s.items()), QStringList{QStringLiteral("only.py")});

        QElapsedTimer t;
        t.start();
        {
            FolderScanner gone;
            gone.setKindConfig(config());
            gone.setFolders({folder(QStringLiteral("c"), tree.root(), 1)});
        }
        QVERIFY(t.elapsed() < 1000);
        QVERIFY(SLB::scanPool()->waitForDone(10000)); // the cancelled job ends by itself
    }

    void neverOnTheGlobalPool()
    {
        // Occupy every thread of the global pool; the scan still finishes.
        QThreadPool *global = QThreadPool::globalInstance();
        const int n = global->maxThreadCount();
        QSemaphore release;
        QSemaphore started;
        for (int i = 0; i < n; ++i) {
            global->start([&] {
                started.release();
                release.acquire();
            });
        }
        QVERIFY(started.tryAcquire(n, 5000));
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("p"), tree.root())});
        const bool idle = waitIdle(s, 5000);
        const int count = int(s.items().size());
        release.release(n);
        global->waitForDone(5000);
        QVERIFY(idle);
        QCOMPARE(count, 1);
    }

    void signalsOnGuiThread()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        QThread *gui = QThread::currentThread();
        int wrongThread = 0;
        int itemSignals = 0;
        connect(&s, &FolderScanner::itemsChanged, this, [&] {
            ++itemSignals;
            wrongThread += QThread::currentThread() != gui;
        }, Qt::DirectConnection);
        connect(&s, &FolderScanner::folderScanned, this, [&] {
            wrongThread += QThread::currentThread() != gui;
        }, Qt::DirectConnection);
        connect(&s, &FolderScanner::scanningChanged, this, [&] {
            wrongThread += QThread::currentThread() != gui;
        }, Qt::DirectConnection);
        s.setFolders({folder(QStringLiteral("t"), tree.root())});
        QTRY_VERIFY(itemSignals > 0);
        QCOMPARE(wrongThread, 0);
    }

    void folderScannedAndScanning()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy scanning(&s, &FolderScanner::scanningChanged);
        QSignalSpy scanned(&s, &FolderScanner::folderScanned);
        QSignalSpy errors(&s, &FolderScanner::folderError);
        s.setFolders({folder(QStringLiteral("x"), tree.root())});
        QVERIFY(s.scanning());
        QVERIFY(waitIdle(s));
        QVERIFY(scanning.count() >= 2);
        QCOMPARE(scanned.count(), 1);
        QVERIFY(errors.isEmpty()); // a clean scan
        // An explicit rescan reports again even without changes.
        s.rescan();
        QVERIFY(waitIdle(s));
        QCOMPARE(scanned.count(), 2);
        // Removing the folder drops its items.
        QSignalSpy changed(&s, &FolderScanner::itemsChanged);
        s.setFolders({});
        QTRY_VERIFY(changed.count() >= 1);
        QVERIFY(s.items().isEmpty());
    }

    // A watcher rescan that changes no item (the sidecar is excluded from the items) still ends in
    // scanFinished, so ItemStore re-reads a sidecar another widget wrote.
    void scanFinishedWithoutChanges()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        QSignalSpy finished(&s, &FolderScanner::scanFinished);
        s.setFolders({folder(QStringLiteral("x"), tree.root())});
        QVERIFY(waitIdle(s));
        QTRY_COMPARE(finished.count(), 1);
        QCOMPARE(finished.first().first().toString(), QStringLiteral("x"));
        QSignalSpy scanned(&s, &FolderScanner::folderScanned);
        QSignalSpy changed(&s, &FolderScanner::itemsChanged);
        finished.clear();
        tree.write(QStringLiteral(".launchbox.json"), "{\"version\":1,\"items\":{}}\n", 0644);
        QTRY_VERIFY(finished.count() >= 1);
        QVERIFY(waitIdle(s));
        QCOMPARE(finished.last().first().toString(), QStringLiteral("x"));
        QCOMPARE(s.items().size(), 1);
        QVERIFY(changed.isEmpty());
        QVERIFY(scanned.isEmpty()); // nothing changed: no folderScanned, as before
    }

    void invalidDefinitionsAreDropped()
    {
        TempTree tree;
        tree.write(QStringLiteral("a.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QString(), tree.root()), folder(QStringLiteral("extra"), tree.root()), folder(QStringLiteral("rel"), QStringLiteral("relative/dir")),
                      folder(QStringLiteral("ok"), tree.root())});
        QVERIFY(waitIdle(s));
        QCOMPARE(s.items().size(), 1);
        QCOMPARE(s.items().first().folderId, QStringLiteral("ok"));
    }

    void classificationIsCached()
    {
        // The second walk reuses results: an unchanged file keeps its record even if it would now
        // classify differently (here: the venv appears later; only an explicit rescan re-reads it).
        TempTree tree;
        tree.write(QStringLiteral("run.py"), "print(1)\n", 0644);
        tree.write(QStringLiteral("sub/x.sh"), "echo\n", 0755);
        FolderScanner s;
        s.setKindConfig(config());
        s.setFolders({folder(QStringLiteral("c"), tree.root(), 1)});
        QVERIFY(waitIdle(s));
        QVERIFY(byRel(s.items(), QStringLiteral("run.py"))->hints.venvPath.isEmpty());
        tree.write(QStringLiteral(".venv/pyvenv.cfg"), "home = /usr/bin\n", 0644); // event on the root → walk with cache
        tree.write(QStringLiteral("other.sh"), "echo\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(byRel(s.items(), QStringLiteral("other.sh")), 5000);
        QVERIFY(byRel(s.items(), QStringLiteral("run.py"))->hints.venvPath.isEmpty());
        s.rescan();
        QVERIFY(waitIdle(s));
        QCOMPARE(byRel(s.items(), QStringLiteral("run.py"))->hints.venvPath, tree.path(QStringLiteral(".venv")));
    }
};

QTEST_GUILESS_MAIN(TestFolderScanner)
#include "tst_folderscanner.moc"
