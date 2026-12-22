// SPDX-License-Identifier: GPL-2.0-or-later
//
// FileClassifier:
//  * detection order over byte heads and file names (binary content first, .desktop by its name,
//    "#!", then the other fixed extensions, then the extension map), shebang kinds (shell vs
//    script, the shebang beats the extension, except for a launcher: a *.desktop file with a
//    [Desktop Entry] group is one even when it begins with "#!");
//  * every default-mode hint; venv and Wine prefix detection; disabled kinds, .pm, .flatpakrepo,
//    shared libraries, showNonExecutable, hidden files;
//  * findings S15 S16 S17 S18 S19 S25 S26 S28 S39, each raised and absent; S24 is never raised by
//    the classifier (only hints.appImageNeedsLibfuse2);
//  * only regular files are opened (a FIFO never blocks), names that are not valid UTF-8 are not
//    items, the classifier reads only the headers (counted with /proc/self/io), and nothing is
//    ever executed (the stub tools' call log stays empty).
// The KindConfig is built here by hand from the table of built-in kinds, so these cases do not
// depend on Settings::builtinFileKinds.

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QScopeGuard>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTest>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fileclassifier.h"
#include "fixtures.h"
#include "stubtools.h"

using namespace SLB;
using SLB::Test::TempTree;

namespace
{
QJsonObject row(const QString &kind, const QString &runner, const QString &program, const QStringList &args = {}, const QString &mode = {}, bool enabled = true)
{
    return QJsonObject{{QStringLiteral("enabled"), enabled},
                       {QStringLiteral("kind"), kind},
                       {QStringLiteral("runner"), runner},
                       {QStringLiteral("program"), program},
                       {QStringLiteral("args"), QJsonArray::fromStringList(args)},
                       {QStringLiteral("mode"), mode}};
}

/// The built-in kinds as a merged KindConfig (what
/// Settings::kindConfigFrom(builtinFileKinds()) gives).
KindConfig builtinConfig()
{
    KindConfig cfg;
    for (const char *k : {"elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpak"}) {
        cfg.enabledKinds.insert(QString::fromLatin1(k));
    }
    const QString interp = QStringLiteral("interpreter");
    for (const char *sh : {"sh", "bash", "zsh", "ksh", "csh", "tcsh", "fish"}) {
        cfg.extensions.insert(QString::fromLatin1(sh), row(QStringLiteral("shell"), interp, QString::fromLatin1(sh)));
    }
    const QString script = QStringLiteral("script");
    cfg.extensions.insert(QStringLiteral("py"), row(script, interp, QStringLiteral("python3")));
    cfg.extensions.insert(QStringLiteral("pyw"), row(script, interp, QStringLiteral("python3"), {}, QStringLiteral("detached")));
    cfg.extensions.insert(QStringLiteral("pl"), row(script, interp, QStringLiteral("perl")));
    cfg.extensions.insert(QStringLiteral("pm"), row(script, interp, QStringLiteral("perl"), {}, {}, false));
    cfg.extensions.insert(QStringLiteral("rb"), row(script, interp, QStringLiteral("ruby")));
    for (const char *js : {"js", "mjs", "cjs"}) {
        cfg.extensions.insert(QString::fromLatin1(js), row(script, interp, QStringLiteral("node")));
    }
    cfg.extensions.insert(QStringLiteral("ts"), row(script, interp, QString()));
    cfg.extensions.insert(QStringLiteral("lua"), row(script, interp, QStringLiteral("lua")));
    cfg.extensions.insert(QStringLiteral("php"), row(script, interp, QStringLiteral("php")));
    cfg.extensions.insert(QStringLiteral("tcl"), row(script, interp, QStringLiteral("tclsh")));
    cfg.extensions.insert(QStringLiteral("awk"), row(script, interp, QStringLiteral("awk"), {QStringLiteral("-f")}));
    cfg.extensions.insert(QStringLiteral("r"), row(script, interp, QStringLiteral("Rscript")));
    cfg.extensions.insert(QStringLiteral("jl"), row(script, interp, QStringLiteral("julia")));
    cfg.extensions.insert(QStringLiteral("nu"), row(script, interp, QStringLiteral("nu")));
    cfg.extensions.insert(QStringLiteral("ps1"), row(script, interp, QStringLiteral("pwsh"), {QStringLiteral("-File")}));
    cfg.extensions.insert(QStringLiteral("go"), row(script, interp, QStringLiteral("go"), {QStringLiteral("run")}));
    cfg.extensions.insert(QStringLiteral("exe"), row(QStringLiteral("exe"), QStringLiteral("auto"), QString()));
    cfg.extensions.insert(QStringLiteral("msi"),
                          row(QStringLiteral("exe"), QStringLiteral("auto"), QString(), {QStringLiteral("msiexec"), QStringLiteral("/i")}, QStringLiteral("detached")));
    for (const char *bat : {"bat", "cmd"}) {
        cfg.extensions.insert(QString::fromLatin1(bat),
                              row(QStringLiteral("exe"), QStringLiteral("auto"), QString(), {QStringLiteral("cmd"), QStringLiteral("/c")}, QStringLiteral("terminal")));
    }
    cfg.extensions.insert(QStringLiteral("jar"), row(QStringLiteral("jar"), QStringLiteral("java"), QString(), {QStringLiteral("-jar")}, QStringLiteral("detached")));
    cfg.shNoShebang = QStringLiteral("bash");
    return cfg;
}

QStringList codes(const ItemInfo &info)
{
    QStringList out;
    for (const Finding &f : info.findings) {
        out << f.code;
    }
    return out;
}

std::optional<Finding> findingOf(const ItemInfo &info, const QString &code)
{
    for (const Finding &f : info.findings) {
        if (f.code == code) {
            return f;
        }
    }
    return std::nullopt;
}

QString hostArch()
{
    const QString a = QSysInfo::currentCpuArchitecture();
    return a == QLatin1String("arm64") ? QStringLiteral("aarch64") : a;
}

/// Bytes read by this process so far (/proc/self/io rchar).
qint64 bytesRead()
{
    QFile io(QStringLiteral("/proc/self/io"));
    if (!io.open(QIODevice::ReadOnly)) {
        return -1;
    }
    const QList<QByteArray> lines = io.readAll().split('\n');
    for (const QByteArray &line : lines) {
        if (line.startsWith("rchar:")) {
            return line.mid(6).trimmed().toLongLong();
        }
    }
    return -1;
}

QByteArray le(quint64 v, int n)
{
    QByteArray out;
    for (int i = 0; i < n; ++i) {
        out.append(char((v >> (8 * i)) & 0xff));
    }
    return out;
}

/// The fixture ELF without DF_1_PIE and PT_INTERP: a plain shared object (ET_DYN).
QByteArray sharedLibrary()
{
    Test::ElfSpec spec;
    spec.interp.clear();
    spec.pie = true;
    spec.needed = {QStringLiteral("libc.so.6")};
    QByteArray bytes = Test::elf(spec);
    const QByteArray flag = le(0x6ffffffb, 8) + le(0x08000000, 8);
    const qsizetype at = bytes.indexOf(flag);
    if (at >= 0) {
        bytes.replace(at + 8, 8, le(0, 8));
    }
    return bytes;
}

/// A squashfs 4.0 superblock that claims far more bytes than follow it (a cut download).
QByteArray truncatedSquashfs()
{
    QByteArray sb;
    sb += le(0x73717368, 4); // magic "hsqs"
    sb += le(1, 4); // inodes
    sb += le(0, 4); // mkfs time
    sb += le(131072, 4); // block size
    sb += le(0, 4); // fragments
    sb += le(1, 2); // gzip
    sb += le(17, 2); // block log
    sb += le(0, 2); // flags
    sb += le(1, 2); // ids
    sb += le(4, 2); // major
    sb += le(0, 2); // minor
    sb += le(0, 8); // root inode
    sb += le(10 * 1024 * 1024, 8); // bytes used
    for (int i = 0; i < 6; ++i) {
        sb += le(96, 8); // id, xattr, inode, directory, fragment, export table starts
    }
    return sb;
}
}

class TestFileClassifier : public QObject
{
    Q_OBJECT

private:
    TempTree m_tree;
    KindConfig m_cfg = builtinConfig();

    std::optional<ItemInfo> classify(const QString &path, const KindConfig &cfg)
    {
        return FileClassifier::classify(path, QStringLiteral("f1"), m_tree.root(), cfg);
    }
    std::optional<ItemInfo> classify(const QString &path)
    {
        return classify(path, m_cfg);
    }

private Q_SLOTS:
    void initTestCase()
    {
        Test::resetStubLog();
    }

    void cleanupTestCase()
    {
        // Classifying never started any program (every tool on PATH is a recording stub).
        QVERIFY2(Test::stubCalls().isEmpty(), "a stub tool was started during classification");
    }

    // --- detection order --------------------------------------------------------------------

    void detectKind_data()
    {
        QTest::addColumn<QByteArray>("head");
        QTest::addColumn<QString>("name");
        QTest::addColumn<int>("kind");
        const QByteArray elfHead = Test::elf({});
        Test::ElfSpec ai;
        ai.appImageType = 2;
        Test::ElfSpec ai1;
        ai1.appImageType = 1;
        QTest::newRow("elf") << elfHead << QStringLiteral("tool") << int(Kind::Elf);
        QTest::newRow("elf beats extension") << elfHead << QStringLiteral("tool.sh") << int(Kind::Elf);
        QTest::newRow("appimage type 2") << Test::elf(ai).left(512) << QStringLiteral("App") << int(Kind::AppImage);
        QTest::newRow("appimage type 1") << Test::elf(ai1).left(512) << QStringLiteral("App.AppImage") << int(Kind::AppImage);
        QTest::newRow("pe") << Test::pe({}).left(512) << QStringLiteral("setup") << int(Kind::Exe);
        QTest::newRow("mz without pe, .exe") << QByteArray("MZ") + QByteArray(100, '\0') << QStringLiteral("old.exe") << int(Kind::Exe);
        QTest::newRow("mz without pe, no ext") << QByteArray("MZ") + QByteArray(100, '\0') << QStringLiteral("old") << int(Kind::Unknown);
        QTest::newRow("jar") << QByteArray("PK\x03\x04rest") << QStringLiteral("app.jar") << int(Kind::Jar);
        QTest::newRow("zip is not jar") << QByteArray("PK\x03\x04rest") << QStringLiteral("app.zip") << int(Kind::Unknown);
        QTest::newRow(".jar without zip") << QByteArray("hello") << QStringLiteral("fake.jar") << int(Kind::Unknown);
        QTest::newRow("desktop") << QByteArray("[Desktop Entry]\n") << QStringLiteral("a.desktop") << int(Kind::Desktop);
        // tentative for a "#!" head: classify() reads the key file (classify_desktopWithShebang)
        QTest::newRow("desktop with shebang") << QByteArray("#!/usr/bin/env ./Browser/execdesktop\n#\n") << QStringLiteral("start-tor-browser.desktop")
                                              << int(Kind::Desktop);
        QTest::newRow("elf beats .desktop") << elfHead << QStringLiteral("x.desktop") << int(Kind::Elf);
        QTest::newRow("flatpakref") << QByteArray("[Flatpak Ref]\n") << QStringLiteral("a.flatpakref") << int(Kind::FlatpakRef);
        QTest::newRow("flatpak bundle") << QByteArray("flatpak\0\1\0", 10) << QStringLiteral("a.flatpak") << int(Kind::FlatpakBundle);
        QTest::newRow("flatpakrepo") << QByteArray("[Flatpak Repo]\n") << QStringLiteral("a.flatpakrepo") << int(Kind::Unknown);
        QTest::newRow(".py, no shebang") << QByteArray("print(1)\n") << QStringLiteral("a.py") << int(Kind::Script);
        QTest::newRow(".sh, no shebang") << QByteArray("echo 1\n") << QStringLiteral("a.sh") << int(Kind::Shell);
        QTest::newRow("upper-case extension") << QByteArray("echo 1\n") << QStringLiteral("A.SH") << int(Kind::Shell);
        QTest::newRow(".pm is off") << QByteArray("package X;\n") << QStringLiteral("X.pm") << int(Kind::Unknown);
        QTest::newRow(".bat") << QByteArray("@echo off\r\n") << QStringLiteral("run.bat") << int(Kind::Exe);
        QTest::newRow("unknown ext") << QByteArray("text\n") << QStringLiteral("notes.txt") << int(Kind::Unknown);
        QTest::newRow("no ext, no magic") << QByteArray("text\n") << QStringLiteral("README") << int(Kind::Unknown);
        QTest::newRow("dotfile") << QByteArray("x\n") << QStringLiteral(".sh") << int(Kind::Unknown);
    }

    void detectKind()
    {
        QFETCH(QByteArray, head);
        QFETCH(QString, name);
        QFETCH(int, kind);
        QCOMPARE(int(FileClassifier::detectKind(head, name, m_cfg)), kind);
    }

    void detectKind_userExtension()
    {
        KindConfig cfg = m_cfg;
        cfg.extensions.insert(QStringLiteral("xsh"), row(QString(), QStringLiteral("interpreter"), QStringLiteral("xonsh")));
        cfg.extensions.insert(QStringLiteral("ysh"), row(QStringLiteral("shell"), QStringLiteral("interpreter"), QStringLiteral("ysh")));
        QCOMPARE(FileClassifier::detectKind("x\n", QStringLiteral("a.xsh"), cfg), Kind::Script); // no kind → script
        QCOMPARE(FileClassifier::detectKind("x\n", QStringLiteral("a.ysh"), cfg), Kind::Shell);
        cfg.extensions[QStringLiteral("pm")][QStringLiteral("enabled")] = true;
        QCOMPARE(FileClassifier::detectKind("x\n", QStringLiteral("X.pm"), cfg), Kind::Script);
    }

    void detectKind_shebang_data()
    {
        QTest::addColumn<QByteArray>("head");
        QTest::addColumn<QString>("name");
        QTest::addColumn<int>("kind");
        QTest::newRow("python in .sh") << QByteArray("#!/usr/bin/python3\n") << QStringLiteral("mismatch.sh") << int(Kind::Script);
        QTest::newRow("bash in .py") << QByteArray("#!/bin/bash\n") << QStringLiteral("x.py") << int(Kind::Shell);
        QTest::newRow("env -S python3") << QByteArray("#!/usr/bin/env -S python3 -u\n") << QStringLiteral("tool") << int(Kind::Script);
        QTest::newRow("env dash") << QByteArray("#!/usr/bin/env dash\n") << QStringLiteral("tool") << int(Kind::Shell);
        QTest::newRow("fish") << QByteArray("#!/usr/bin/fish\n") << QStringLiteral("tool") << int(Kind::Shell);
        QTest::newRow("perl in disabled .pm") << QByteArray("#!/usr/bin/perl -w\n") << QStringLiteral("X.pm") << int(Kind::Script);
        QTest::newRow("unknown ext with shebang") << QByteArray("#!/usr/bin/node\n") << QStringLiteral("x.txt") << int(Kind::Script);
        QTest::newRow("bom") << QByteArray("\xEF\xBB\xBF#!/bin/sh\necho\n") << QStringLiteral("bom") << int(Kind::Shell);
        QTest::newRow("crlf") << QByteArray("#!/usr/bin/python3\r\nprint(1)\r\n") << QStringLiteral("crlf") << int(Kind::Script);
    }

    void detectKind_shebang()
    {
        QFETCH(QByteArray, head);
        QFETCH(QString, name);
        QFETCH(int, kind);
        QCOMPARE(int(FileClassifier::detectKind(head, name, m_cfg)), kind);
    }

    // --- the ItemInfo record ----------------------------------------------------------------

    void classify_recordFields()
    {
        const QString path = m_tree.write(QStringLiteral("sub/tool.py"), "print('hi')\n", 0644);
        const std::optional<ItemInfo> info = classify(path);
        QVERIFY(info);
        QCOMPARE(info->kind, Kind::Script);
        QCOMPARE(info->path, path);
        QCOMPARE(info->canonicalPath, QFileInfo(path).canonicalFilePath());
        QCOMPARE(info->key, info->canonicalPath);
        QCOMPARE(info->folderId, QStringLiteral("f1"));
        QCOMPARE(info->relPath, QStringLiteral("sub/tool.py"));
        QVERIFY(!info->executable);
        QVERIFY(!info->hiddenFile);
        QCOMPARE(info->size, qint64(12));
        struct stat st{};
        QCOMPARE(::stat(QFile::encodeName(path).constData(), &st), 0);
        QCOMPARE(info->inode, quint64(st.st_ino));
        QCOMPARE(info->dev, quint64(st.st_dev));
        QCOMPARE(info->mtimeNs, qint64(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec);
        QCOMPARE(info->scannedName, QStringLiteral("tool.py"));
        QCOMPARE(info->hints.extension, QStringLiteral("py"));
        QCOMPARE(info->fallbackIcon, QStringLiteral("text-x-python3"));
        QCOMPARE(info->itemId.size(), 12);

        const std::optional<ItemInfo> extra = FileClassifier::classify(path, QStringLiteral("extra"), QString(), m_cfg);
        QVERIFY(extra);
        QCOMPARE(extra->folderId, QStringLiteral("extra"));
        QVERIFY(extra->relPath.isEmpty());
    }

    void classify_itemId()
    {
        const QString path = m_tree.write(QStringLiteral("id.sh"), "echo\n", 0755);
        const std::optional<ItemInfo> info = classify(path);
        QVERIFY(info);
        QCOMPARE(info->itemId, Test::item(info->key, Kind::Shell).itemId);
    }

    void classify_hiddenFile()
    {
        const std::optional<ItemInfo> info = classify(m_tree.write(QStringLiteral(".hidden.sh"), "echo\n", 0755));
        QVERIFY(info);
        QVERIFY(info->hiddenFile);
        QVERIFY(info->executable);
    }

    void classify_symlinkKeyIsTarget()
    {
        // The key is the canonical path; the path stays the link the user sees.
        const QString target = m_tree.write(QStringLiteral("real/target.sh"), "echo\n", 0755);
        const QString link = m_tree.symlink(QStringLiteral("link.sh"), target);
        const std::optional<ItemInfo> info = classify(link);
        QVERIFY(info);
        QCOMPARE(info->path, link);
        QCOMPARE(info->key, QFileInfo(target).canonicalFilePath());
        QVERIFY(!classify(m_tree.symlink(QStringLiteral("dangling.sh"), m_tree.path(QStringLiteral("nope.sh")))));
        QVERIFY(!classify(m_tree.symlink(QStringLiteral("self.sh"), m_tree.path(QStringLiteral("self.sh")))));
    }

    void classify_onlyRegularFiles()
    {
        // A FIFO is not opened for a blocking read; directories and missing paths are no items.
        const QString fifo = m_tree.path(QStringLiteral("pipe.sh"));
        QCOMPARE(::mkfifo(QFile::encodeName(fifo).constData(), 0755), 0);
        QElapsedTimer t;
        t.start();
        QVERIFY(!classify(fifo));
        QVERIFY(t.elapsed() < 2000);
        QVERIFY(!classify(m_tree.mkdir(QStringLiteral("dir.sh"))));
        QVERIFY(!classify(m_tree.path(QStringLiteral("missing.sh"))));
        QVERIFY(!FileClassifier::classify(QStringLiteral("relative.sh"), QStringLiteral("f1"), m_tree.root(), m_cfg));
    }

    void classify_nonUtf8Name()
    {
        // The decoded name cannot be opened again, so it is never an item.
        const QByteArray raw = QFile::encodeName(m_tree.root()) + "/caf\xe9.sh";
        const int fd = ::open(raw.constData(), O_CREAT | O_WRONLY | O_CLOEXEC, 0755);
        QVERIFY(fd >= 0);
        QCOMPARE(::write(fd, "echo\n", 5), ssize_t(5));
        ::close(fd);
        const QString decoded = QFile::decodeName(raw);
        QVERIFY(decoded.contains(QChar(QChar::ReplacementCharacter)));
        QVERIFY(!classify(decoded));
        // A name that really contains U+FFFD is fine.
        QVERIFY(classify(m_tree.write(QStringLiteral("real�.sh"), "echo\n", 0755)));
        ::unlink(raw.constData());
    }

    void classify_namesWithSpecialCharacters()
    {
        for (const QString &name : {QStringLiteral("with space.sh"), QStringLiteral("new\nline.sh"), QStringLiteral("it's.sh"), QStringLiteral("-dash.sh")}) {
            const std::optional<ItemInfo> info = classify(m_tree.write(name, "echo\n", 0755));
            QVERIFY2(info, qPrintable(name));
            QCOMPARE(info->scannedName, name);
        }
    }

    // --- kind toggles, showNonExecutable, disabled rows -------------------------------------

    void classify_disabledKinds()
    {
        const QString py = m_tree.write(QStringLiteral("k/a.py"), "print(1)\n", 0755);
        const QString desktop = m_tree.write(QStringLiteral("k/a.desktop"), "[Desktop Entry]\nType=Application\nName=A\nExec=true\n", 0755);
        const QString ref = m_tree.write(QStringLiteral("k/a.flatpakref"), "[Flatpak Ref]\nName=org.example.A\n", 0644);
        KindConfig cfg = m_cfg;
        QVERIFY(classify(py, cfg));
        cfg.enabledKinds.remove(QStringLiteral("script"));
        QVERIFY(!classify(py, cfg));
        cfg.enabledKinds.remove(QStringLiteral("desktop"));
        QVERIFY(!classify(desktop, cfg));
        QVERIFY(classify(ref, cfg));
        cfg.enabledKinds.remove(QStringLiteral("flatpak")); // FlatpakRef and FlatpakBundle share "flatpak"
        QVERIFY(!classify(ref, cfg));
        cfg.enabledKinds.clear();
        QVERIFY(!classify(py, cfg));
    }

    void classify_pmAndFlatpakrepo()
    {
        QVERIFY(!classify(m_tree.write(QStringLiteral("X.pm"), "package X;\n1;\n", 0644)));
        QVERIFY(!classify(m_tree.write(QStringLiteral("repo.flatpakrepo"), "[Flatpak Repo]\nUrl=https://example.org/\n", 0644)));
        QVERIFY(!classify(m_tree.write(QStringLiteral("notes.txt"), "hello\n", 0755)));
    }

    void classify_showNonExecutable()
    {
        const QString plain = m_tree.write(QStringLiteral("ne/plain.py"), "print(1)\n", 0644);
        const QString exec = m_tree.write(QStringLiteral("ne/exec.py"), "print(1)\n", 0755);
        const QString launcher = m_tree.write(QStringLiteral("ne/l.desktop"), "[Desktop Entry]\nType=Application\nName=L\nExec=true\n", 0644);
        const QString bat = m_tree.write(QStringLiteral("ne/r.bat"), "@echo off\r\n", 0644);
        KindConfig cfg = m_cfg;
        cfg.showNonExecutable = false;
        QVERIFY(!classify(plain, cfg));
        QVERIFY(classify(exec, cfg));
        QVERIFY(classify(launcher, cfg)); // always listed
        QVERIFY(classify(bat, cfg));
        cfg.showNonExecutable = true;
        QVERIFY(classify(plain, cfg));
    }

    // --- scripts ------------------------------------------------------------------------------

    void classify_extensionScripts()
    {
        // python3 and bash present whatever the host has (a missing one would add S17)
        TempTree bin;
        bin.write(QStringLiteral("python3"), "#!/bin/true\n", 0755);
        bin.write(QStringLiteral("bash"), "#!/bin/true\n", 0755);
        const QByteArray oldPath = qgetenv("PATH");
        const auto restore = qScopeGuard([&oldPath] {
            qputenv("PATH", oldPath);
        });
        qputenv("PATH", QFile::encodeName(bin.root()) + ':' + oldPath);
        const std::optional<ItemInfo> py = classify(m_tree.write(QStringLiteral("s/a.py"), "print(1)\n", 0644));
        QVERIFY(py);
        QCOMPARE(py->kind, Kind::Script);
        QVERIFY(py->hints.interpreter.isEmpty()); // no shebang
        QCOMPARE(py->hints.interpreterProgram, QStringLiteral("python3"));
        QCOMPARE(py->hints.defaultMode, QStringLiteral("terminal"));
        QCOMPARE(codes(*py), QStringList{QStringLiteral("S39")});
        QCOMPARE(findingOf(*py, QStringLiteral("S39"))->severity, Severity::Info);
        QCOMPARE(findingOf(*py, QStringLiteral("S39"))->args, QStringList({py->path, QStringLiteral("python3")}));

        const std::optional<ItemInfo> pyw = classify(m_tree.write(QStringLiteral("s/gui.pyw"), "print(1)\n", 0755));
        QVERIFY(pyw);
        QCOMPARE(pyw->hints.defaultMode, QStringLiteral("detached")); // extension row mode
        QVERIFY(!codes(*pyw).contains(QStringLiteral("S39")));

        const std::optional<ItemInfo> sh = classify(m_tree.write(QStringLiteral("s/a.sh"), "echo 1\n", 0644));
        QVERIFY(sh);
        QCOMPARE(sh->kind, Kind::Shell);
        QCOMPARE(sh->hints.interpreterProgram, QStringLiteral("bash")); // shNoShebang
        QCOMPARE(sh->fallbackIcon, QStringLiteral("application-x-shellscript"));
        QCOMPARE(findingOf(*sh, QStringLiteral("S39"))->args.value(1), QStringLiteral("bash"));

        const std::optional<ItemInfo> ts = classify(m_tree.write(QStringLiteral("s/a.ts"), "console.log(1)\n", 0755));
        QVERIFY(ts);
        QVERIFY(!codes(*ts).contains(QStringLiteral("S17"))); // runner chosen at launch
    }

    void classify_interpreterMissing_extension()
    {
        // S17 raised and absent, extension rows.
        KindConfig cfg = m_cfg;
        cfg.extensions.insert(QStringLiteral("nosh"), row(QStringLiteral("script"), QStringLiteral("interpreter"), QStringLiteral("slb-no-such-interp")));
        cfg.extensions.insert(QStringLiteral("yessh"), row(QStringLiteral("script"), QStringLiteral("interpreter"), QStringLiteral("sh")));
        const std::optional<ItemInfo> missing = classify(m_tree.write(QStringLiteral("m/a.nosh"), "x\n", 0755), cfg);
        QVERIFY(missing);
        QCOMPARE(findingOf(*missing, QStringLiteral("S17"))->args, QStringList{QStringLiteral("slb-no-such-interp")});
        QCOMPARE(findingOf(*missing, QStringLiteral("S17"))->severity, Severity::Error);
        const std::optional<ItemInfo> present = classify(m_tree.write(QStringLiteral("m/a.yessh"), "x\n", 0755), cfg);
        QVERIFY(present);
        QVERIFY(!codes(*present).contains(QStringLiteral("S17")));
    }

    void classify_shNoShebangFallsBackToSh()
    {
        // shNoShebang "bash": bash only when installed, else sh (no S17 for a missing bash).
        TempTree bin;
        bin.write(QStringLiteral("sh"), "#!/bin/true\n", 0755);
        const QByteArray oldPath = qgetenv("PATH");
        const auto restore = qScopeGuard([&oldPath] {
            qputenv("PATH", oldPath);
        });
        qputenv("PATH", QFile::encodeName(bin.root()));
        KindConfig cfg = m_cfg;
        cfg.shNoShebang = QStringLiteral("bash");
        const std::optional<ItemInfo> noBash = classify(m_tree.write(QStringLiteral("nb/a.sh"), "echo\n", 0755), cfg);
        QVERIFY(noBash);
        QCOMPARE(noBash->hints.interpreterProgram, QStringLiteral("sh"));
        QVERIFY(!codes(*noBash).contains(QStringLiteral("S17")));
        bin.write(QStringLiteral("bash"), "#!/bin/true\n", 0755);
        const std::optional<ItemInfo> withBash = classify(m_tree.write(QStringLiteral("nb/b.sh"), "echo\n", 0755), cfg);
        QVERIFY(withBash);
        QCOMPARE(withBash->hints.interpreterProgram, QStringLiteral("bash"));
        QVERIFY(!codes(*withBash).contains(QStringLiteral("S17")));
    }

    void classify_shRowWithItsOwnProgram()
    {
        // The built-in program "sh" of the .sh row stands for shNoShebang; another one is taken as it is.
        KindConfig cfg = m_cfg;
        QJsonObject own = cfg.extensions.value(QStringLiteral("sh"));
        own.insert(QStringLiteral("program"), QStringLiteral("slb-no-such-shell"));
        cfg.extensions.insert(QStringLiteral("sh"), own);
        const std::optional<ItemInfo> other = classify(m_tree.write(QStringLiteral("own/a.sh"), "echo\n", 0755), cfg);
        QVERIFY(other);
        QCOMPARE(other->hints.interpreterProgram, QStringLiteral("slb-no-such-shell"));
        QCOMPARE(findingOf(*other, QStringLiteral("S17"))->args, QStringList{QStringLiteral("slb-no-such-shell")});
        // a command of the user's own names no interpreter
        own.insert(QStringLiteral("runner"), QStringLiteral("custom"));
        cfg.extensions.insert(QStringLiteral("sh"), own);
        const std::optional<ItemInfo> custom = classify(m_tree.write(QStringLiteral("own/b.sh"), "echo\n", 0755), cfg);
        QVERIFY(custom);
        QCOMPARE(custom->hints.interpreterProgram, QString());
        QVERIFY(!codes(*custom).contains(QStringLiteral("S17")));
    }

    void classify_shebangScripts()
    {
        const std::optional<ItemInfo> env = classify(m_tree.write(QStringLiteral("sb/tool"), "#!/usr/bin/env python3\nprint(1)\n", 0755));
        QVERIFY(env);
        QCOMPARE(env->kind, Kind::Script);
        QCOMPARE(env->hints.interpreter, QStringLiteral("/usr/bin/env"));
        QCOMPARE(env->hints.interpreterArg, QStringLiteral("python3"));
        QCOMPARE(env->hints.interpreterProgram, QStringLiteral("python3"));
        QVERIFY(env->hints.shebangProblem.isEmpty());
        QCOMPARE(env->hints.defaultMode, QStringLiteral("terminal"));
        QVERIFY(!codes(*env).contains(QStringLiteral("S16")));
        QVERIFY(!codes(*env).contains(QStringLiteral("S39")));

        const std::optional<ItemInfo> arg = classify(m_tree.write(QStringLiteral("sb/perl"), "#!/usr/bin/perl -w\n", 0644));
        QVERIFY(arg);
        QCOMPARE(arg->hints.interpreter, QStringLiteral("/usr/bin/perl"));
        QCOMPARE(arg->hints.interpreterArg, QStringLiteral("-w"));
        QCOMPARE(arg->fallbackIcon, QStringLiteral("application-x-perl"));
        QCOMPARE(findingOf(*arg, QStringLiteral("S39"))->args, QStringList({arg->path, QStringLiteral("/usr/bin/perl")}));
    }

    void classify_brokenShebangs_data()
    {
        QTest::addColumn<QByteArray>("bytes");
        QTest::addColumn<QString>("problem");
        QTest::addColumn<QString>("interpreter");
        QTest::addColumn<QString>("program");
        QTest::newRow("bom") << QByteArray("\xEF\xBB\xBF#!/bin/sh\necho\n") << QStringLiteral("bom") << QStringLiteral("/bin/sh") << QStringLiteral("sh");
        QTest::newRow("crlf") << QByteArray("#!/usr/bin/env python3\r\nprint(1)\r\n") << QStringLiteral("crlf") << QStringLiteral("/usr/bin/env")
                              << QStringLiteral("python3");
        QTest::newRow("too long") << QByteArray("#!/bin/sh -c ") + QByteArray(300, 'x') + "\n" << QStringLiteral("too-long") << QStringLiteral("/bin/sh")
                                  << QStringLiteral("sh");
    }

    void classify_brokenShebangs()
    {
        // The cleaned interpreter is stored; S16 raised (W) with the interpreter it runs through.
        QFETCH(QByteArray, bytes);
        QFETCH(QString, problem);
        QFETCH(QString, interpreter);
        QFETCH(QString, program);
        const std::optional<ItemInfo> info = classify(m_tree.write(QStringLiteral("broken/%1").arg(QString::fromLatin1(QTest::currentDataTag())), bytes, 0755));
        QVERIFY(info);
        QCOMPARE(info->hints.shebangProblem, problem);
        QCOMPARE(info->hints.interpreter, interpreter);
        QCOMPARE(info->hints.interpreterProgram, program);
        const std::optional<Finding> s16 = findingOf(*info, QStringLiteral("S16"));
        QVERIFY(s16);
        QCOMPARE(s16->severity, Severity::Warning);
        QCOMPARE(s16->args, QStringList({info->path, problem, program}));
    }

    void classify_interpreterMissing_shebang()
    {
        const std::optional<ItemInfo> viaEnv = classify(m_tree.write(QStringLiteral("i/env"), "#!/usr/bin/env slb-no-such-interp\n", 0755));
        QVERIFY(viaEnv);
        QCOMPARE(findingOf(*viaEnv, QStringLiteral("S17"))->args, QStringList{QStringLiteral("slb-no-such-interp")});
        const std::optional<ItemInfo> absolute = classify(m_tree.write(QStringLiteral("i/abs"), "#!/opt/slb-nope/bin/tool\n", 0755));
        QVERIFY(absolute);
        QCOMPARE(findingOf(*absolute, QStringLiteral("S17"))->args, QStringList{QStringLiteral("/opt/slb-nope/bin/tool")});
        const std::optional<ItemInfo> fine = classify(m_tree.write(QStringLiteral("i/fine"), "#!/bin/sh\n", 0755));
        QVERIFY(fine);
        QVERIFY(!codes(*fine).contains(QStringLiteral("S17")));
    }

    void classify_venv()
    {
        // A venv beside the script or in a parent up to the folder root; never above it.
        m_tree.write(QStringLiteral("proj/.venv/pyvenv.cfg"), "home = /usr/bin\n", 0644);
        const std::optional<ItemInfo> deep = classify(m_tree.write(QStringLiteral("proj/pkg/run.py"), "print(1)\n", 0644));
        QVERIFY(deep);
        QCOMPARE(deep->hints.venvPath, m_tree.path(QStringLiteral("proj/.venv")));
        const std::optional<ItemInfo> other = classify(m_tree.write(QStringLiteral("elsewhere/run.py"), "print(1)\n", 0644));
        QVERIFY(other);
        QVERIFY(other->hints.venvPath.isEmpty());
        const std::optional<ItemInfo> notPython = classify(m_tree.write(QStringLiteral("proj/pkg/run.sh"), "echo\n", 0644));
        QVERIFY(notPython);
        QVERIFY(notPython->hints.venvPath.isEmpty());
    }

    void venvFor()
    {
        m_tree.write(QStringLiteral("vf/a/venv/pyvenv.cfg"), "x\n", 0644);
        m_tree.write(QStringLiteral("vf/a/b/env/pyvenv.cfg"), "x\n", 0644);
        m_tree.write(QStringLiteral("vf/a/b/c/x.py"), "x\n", 0644);
        const QString root = m_tree.path(QStringLiteral("vf"));
        QCOMPARE(FileClassifier::venvFor(m_tree.path(QStringLiteral("vf/a/b/c/x.py")), root), m_tree.path(QStringLiteral("vf/a/b/env")));
        QCOMPARE(FileClassifier::venvFor(m_tree.path(QStringLiteral("vf/a/x.py")), root), m_tree.path(QStringLiteral("vf/a/venv")));
        // stop at the folder root: a venv above it is not used
        QVERIFY(FileClassifier::venvFor(m_tree.path(QStringLiteral("vf/a/b/c/x.py")), m_tree.path(QStringLiteral("vf/a/b/c"))).isEmpty());
        // no folder root (added files): only the script's own directory
        QVERIFY(FileClassifier::venvFor(m_tree.path(QStringLiteral("vf/a/b/c/x.py")), QString()).isEmpty());
        QCOMPARE(FileClassifier::venvFor(m_tree.path(QStringLiteral("vf/a/b/y.py")), QString()), m_tree.path(QStringLiteral("vf/a/b/env")));
        // .venv wins over venv and env in the same directory
        m_tree.write(QStringLiteral("vf/a/.venv/pyvenv.cfg"), "x\n", 0644);
        QCOMPARE(FileClassifier::venvFor(m_tree.path(QStringLiteral("vf/a/x.py")), root), m_tree.path(QStringLiteral("vf/a/.venv")));
    }

    void classify_venvShebangAlreadyInside()
    {
        m_tree.write(QStringLiteral("inv/.venv/pyvenv.cfg"), "x\n", 0644);
        const QByteArray line = "#!" + QFile::encodeName(m_tree.path(QStringLiteral("inv/.venv/bin/python"))) + "\n";
        const std::optional<ItemInfo> info = classify(m_tree.write(QStringLiteral("inv/t.py"), line, 0755));
        QVERIFY(info);
        QVERIFY(info->hints.venvPath.isEmpty());
    }

    // --- ELF and AppImage -------------------------------------------------------------------

    void classify_elf()
    {
        Test::ElfSpec gui;
        gui.needed = {QStringLiteral("libX11.so.6"), QStringLiteral("libc.so.6")};
        const std::optional<ItemInfo> g = classify(m_tree.write(QStringLiteral("elf/gui"), Test::elf(gui), 0755));
        QVERIFY(g);
        QCOMPARE(g->kind, Kind::Elf);
        QVERIFY(g->hints.elfGui);
        QCOMPARE(g->hints.defaultMode, QStringLiteral("detached"));
        QCOMPARE(g->hints.elfInterp, QStringLiteral("/lib64/ld-linux-x86-64.so.2"));
        QVERIFY(!g->hints.elfStatic);
        QCOMPARE(g->hints.elfMachine, QStringLiteral("x86_64"));
        QCOMPARE(g->fallbackIcon, QStringLiteral("application-x-executable"));

        Test::ElfSpec console;
        console.needed = {QStringLiteral("libc.so.6")};
        const std::optional<ItemInfo> c = classify(m_tree.write(QStringLiteral("elf/console"), Test::elf(console), 0755));
        QVERIFY(c);
        QVERIFY(!c->hints.elfGui);
        QCOMPARE(c->hints.defaultMode, QStringLiteral("terminal"));
        QVERIFY(c->findings.isEmpty() || !codes(*c).contains(QStringLiteral("S39")));

        Test::ElfSpec stat;
        stat.interp.clear();
        stat.pie = false;
        const std::optional<ItemInfo> s = classify(m_tree.write(QStringLiteral("elf/static"), Test::elf(stat), 0755));
        QVERIFY(s);
        QVERIFY(s->hints.elfStatic);
        QVERIFY(s->hints.elfInterp.isEmpty());
    }

    void classify_elfNotExecutable()
    {
        Test::ElfSpec spec;
        const QString withInterp = m_tree.write(QStringLiteral("elfne/dyn"), Test::elf(spec), 0644);
        const std::optional<ItemInfo> dyn = classify(withInterp);
        QVERIFY(dyn);
        QCOMPARE(findingOf(*dyn, QStringLiteral("S39"))->args, QStringList({withInterp, spec.interp})); // N08: runs through its loader
        Test::ElfSpec stat;
        stat.interp.clear();
        stat.pie = false;
        const std::optional<ItemInfo> s = classify(m_tree.write(QStringLiteral("elfne/static"), Test::elf(stat), 0644));
        QVERIFY(s); // listed; the launch gives E03 "Make executable"
        QVERIFY(!codes(*s).contains(QStringLiteral("S39")));
        KindConfig cfg = m_cfg;
        cfg.showNonExecutable = false;
        QVERIFY(!classify(withInterp, cfg));
    }

    void classify_sharedLibraries()
    {
        const QString lib = m_tree.write(QStringLiteral("lib/libfoo.so.1"), sharedLibrary(), 0755);
        QVERIFY(!classify(lib));
        KindConfig cfg = m_cfg;
        cfg.showSharedLibs = true;
        const std::optional<ItemInfo> shown = classify(lib, cfg);
        QVERIFY(shown);
        QCOMPARE(shown->kind, Kind::Elf);
        QCOMPARE(shown->fallbackIcon, QStringLiteral("application-x-sharedlib"));
    }

    void classify_foreignArchitecture()
    {
        const bool hostIsArm = hostArch() == QLatin1String("aarch64");
        Test::ElfSpec foreign;
        foreign.machine = hostIsArm ? 62 : 183;
        foreign.interp = QStringLiteral("/lib/ld-linux-aarch64.so.1");
        const std::optional<ItemInfo> info = classify(m_tree.write(QStringLiteral("arch/foreign"), Test::elf(foreign), 0755));
        QVERIFY(info);
        QVERIFY(info->hints.foreignArch);
        const std::optional<Finding> s18 = findingOf(*info, QStringLiteral("S18"));
        QVERIFY(s18);
        QCOMPARE(s18->severity, Severity::Warning);
        QCOMPARE(s18->args, QStringList({info->path, hostIsArm ? QStringLiteral("x86_64") : QStringLiteral("aarch64"), hostArch()}));
        Test::ElfSpec native;
        native.machine = hostIsArm ? 183 : 62;
        const std::optional<ItemInfo> ok = classify(m_tree.write(QStringLiteral("arch/native"), Test::elf(native), 0755));
        QVERIFY(ok);
        QVERIFY(!ok->hints.foreignArch);
        QVERIFY(!codes(*ok).contains(QStringLiteral("S18")));
    }

    void archCompatible_data()
    {
        QTest::addColumn<QString>("file");
        QTest::addColumn<QString>("host");
        QTest::addColumn<bool>("compatible");
        QTest::newRow("same") << "riscv64" << "riscv64" << true;
        QTest::newRow("multilib") << "i386" << "x86_64" << true;
        QTest::newRow("64-bit on 32-bit") << "x86_64" << "i386" << false;
        QTest::newRow("32-bit ARM on ARM64") << "arm" << "aarch64" << true;
        QTest::newRow("32-bit ARM on a PC") << "arm" << "x86_64" << false;
        QTest::newRow("unnamed file machine") << "0x15" << "x86_64" << false;
        QTest::newRow("unnamed host") << "0x15" << "power64le" << true; // nothing to compare with
        QTest::newRow("damaged header") << "" << "x86_64" << true;
    }

    void archCompatible()
    {
        QFETCH(QString, file);
        QFETCH(QString, host);
        QFETCH(bool, compatible);
        QCOMPARE(FileClassifier::archCompatible(file, host), compatible);
    }

    void javaHasGui()
    {
        TempTree modern, java8, jdk8, headless;
        modern.write(QStringLiteral("lib/libawt_xawt.so"), "", 0644);
        QVERIFY(FileClassifier::javaHasGui(modern.root()));
        java8.write(QStringLiteral("lib/amd64/libawt_xawt.so"), "", 0644);
        QVERIFY(FileClassifier::javaHasGui(java8.root()));
        jdk8.write(QStringLiteral("lib/tools.jar"), "", 0644);
        jdk8.write(QStringLiteral("jre/lib/aarch64/libawt_xawt.so"), "", 0644);
        QVERIFY(FileClassifier::javaHasGui(jdk8.root()));
        headless.write(QStringLiteral("lib/amd64/libawt_headless.so"), "", 0644);
        QVERIFY(!FileClassifier::javaHasGui(headless.root()));
    }

    void classify_appImageKind()
    {
        Test::ElfSpec spec;
        spec.appImageType = 2;
        const std::optional<ItemInfo> info = classify(m_tree.write(QStringLiteral("ai/App.AppImage"), Test::elf(spec), 0755));
        QVERIFY(info);
        QCOMPARE(info->kind, Kind::AppImage);
        QCOMPARE(info->hints.appImageType, 2);
        QCOMPARE(info->hints.defaultMode, QStringLiteral("detached"));
        QCOMPARE(info->fallbackIcon, QStringLiteral("application-vnd.appimage"));
        QVERIFY(!codes(*info).contains(QStringLiteral("S39"))); // an AppImage cannot run through a loader (E03)
        KindConfig cfg = m_cfg;
        cfg.enabledKinds.remove(QStringLiteral("appimage"));
        QVERIFY(!classify(info->path, cfg));
    }

    void classify_appImageFindings()
    {
        // S19: a cut download (the squashfs claims 10 MiB, 96 bytes follow).
        Test::ElfSpec cut;
        cut.appImageType = 2;
        cut.interp.clear();
        cut.pie = false;
        cut.appendix = truncatedSquashfs();
        const std::optional<ItemInfo> truncated = classify(m_tree.write(QStringLiteral("aif/cut.AppImage"), Test::elf(cut), 0755));
        QVERIFY(truncated);
        QVERIFY(truncated->hints.appImageTruncated);
        QCOMPARE(findingOf(*truncated, QStringLiteral("S19"))->severity, Severity::Warning);
        QCOMPARE(truncated->hints.appImageRuntime, QStringLiteral("static"));
        QVERIFY(!truncated->hints.appImageNeedsLibfuse2);
        QVERIFY(!codes(*truncated).contains(QStringLiteral("S24")));

        // The old dynamic runtime dlopens libfuse.so.2, and the (test) system has none: the hint is
        // set, but S24 is not raised here. With the default appImageMode "auto" that AppImage runs
        // extract-and-run (N05), where S24 does not apply; ProgramResolver raises S24 for
        // appImageMode "fuse".
        Test::ElfSpec dynamic;
        dynamic.appImageType = 2;
        dynamic.needed = {QStringLiteral("libfuse.so.2"), QStringLiteral("libc.so.6")};
        dynamic.appendix = truncatedSquashfs();
        const std::optional<ItemInfo> fuse = classify(m_tree.write(QStringLiteral("aif/dyn.AppImage"), Test::elf(dynamic), 0755));
        QVERIFY(fuse);
        QCOMPARE(fuse->hints.appImageRuntime, QStringLiteral("dynamic"));
        QVERIFY(fuse->hints.appImageNeedsLibfuse2);
        QVERIFY(!codes(*fuse).contains(QStringLiteral("S24")));
        // Consistency for any parser result: the findings follow the hints.
        for (const ItemInfo &i : {*truncated, *fuse}) {
            QCOMPARE(codes(i).contains(QStringLiteral("S19")), i.hints.appImageTruncated);
        }
    }

    // --- Windows, Java ----------------------------------------------------------------------

    void classify_exeByExtension()
    {
        const std::optional<ItemInfo> bat = classify(m_tree.write(QStringLiteral("win/run.bat"), "@echo off\r\n", 0644));
        QVERIFY(bat);
        QCOMPARE(bat->kind, Kind::Exe);
        QCOMPARE(bat->hints.peExtensionRole, QStringLiteral("bat"));
        QCOMPARE(bat->hints.defaultMode, QStringLiteral("terminal"));
        QCOMPARE(bat->fallbackIcon, QStringLiteral("application-x-ms-dos-executable"));
        QVERIFY(!codes(*bat).contains(QStringLiteral("S39"))); // runs through Wine, never needs +x
        const std::optional<ItemInfo> msi = classify(m_tree.write(QStringLiteral("win/setup.msi"), QByteArray("\xD0\xCF\x11\xE0", 4), 0644));
        QVERIFY(msi);
        QCOMPARE(msi->hints.peExtensionRole, QStringLiteral("msi"));
        QCOMPARE(msi->hints.defaultMode, QStringLiteral("detached"));
        const std::optional<ItemInfo> exe = classify(m_tree.write(QStringLiteral("pfx/drive_c/Program Files/App/app.exe"), Test::pe({}), 0644));
        QVERIFY(exe);
        QCOMPARE(exe->hints.peExtensionRole, QStringLiteral("exe"));
        QCOMPARE(exe->hints.winePrefix, m_tree.path(QStringLiteral("pfx")));
    }

    void classify_pe()
    {
        const std::optional<ItemInfo> gui = classify(m_tree.write(QStringLiteral("pe/gui.exe"), Test::pe({}), 0644));
        QVERIFY(gui);
        QCOMPARE(gui->hints.peSubsystem, QStringLiteral("gui"));
        QCOMPARE(gui->hints.defaultMode, QStringLiteral("detached"));
        Test::PeSpec consoleSpec;
        consoleSpec.gui = false;
        const std::optional<ItemInfo> console = classify(m_tree.write(QStringLiteral("pe/console"), Test::pe(consoleSpec), 0755));
        QVERIFY(console);
        QCOMPARE(console->kind, Kind::Exe); // by content, without an extension
        QCOMPARE(console->hints.peSubsystem, QStringLiteral("console"));
        QCOMPARE(console->hints.defaultMode, QStringLiteral("terminal"));
        Test::PeSpec net;
        net.dotNet = true;
        QVERIFY(classify(m_tree.write(QStringLiteral("pe/net.exe"), Test::pe(net), 0644))->hints.peDotNet);
        Test::PeSpec dll;
        dll.dll = true;
        QVERIFY(!classify(m_tree.write(QStringLiteral("pe/lib.exe"), Test::pe(dll), 0644)));
    }

    void winePrefixFor()
    {
        QCOMPARE(FileClassifier::winePrefixFor(QStringLiteral("/home/u/.wine/drive_c/Program Files/x.exe")), QStringLiteral("/home/u/.wine"));
        QCOMPARE(FileClassifier::winePrefixFor(QStringLiteral("/s/compatdata/1/pfx/drive_c/x.exe")), QStringLiteral("/s/compatdata/1/pfx"));
        QVERIFY(FileClassifier::winePrefixFor(QStringLiteral("/home/u/games/x.exe")).isEmpty());
        QVERIFY(FileClassifier::winePrefixFor(QStringLiteral("/home/u/drive_c")).isEmpty()); // the file itself
    }

    void classify_jar()
    {
        const QByteArray manifest = "Manifest-Version: 1.0\r\nMain-Class: org.example.Main\r\nImplementation-Title: Example Tool\r\n"
                                    "Implementation-Version: 2.1\r\n\r\n";
        const QString runnable = m_tree.write(QStringLiteral("jar/tool.jar"), Test::zipStored({{QStringLiteral("META-INF/MANIFEST.MF"), manifest}}), 0644);
        // S25 raised: the only Java on PATH is the stub, whose "home" has no libawt_xawt.so.
        qunsetenv("JAVA_HOME");
        const std::optional<ItemInfo> info = classify(runnable);
        QVERIFY(info);
        QCOMPARE(info->kind, Kind::Jar);
        QVERIFY(info->hints.jarRunnable);
        QCOMPARE(info->scannedName, QStringLiteral("Example Tool"));
        QCOMPARE(info->version, QStringLiteral("2.1"));
        QCOMPARE(info->hints.defaultMode, QStringLiteral("detached"));
        QCOMPARE(findingOf(*info, QStringLiteral("S25"))->severity, Severity::Warning);

        // S25 absent: a GUI runtime is installed.
        TempTree jdk;
        jdk.write(QStringLiteral("bin/java"), "#!/bin/sh\nexit 0\n", 0755);
        jdk.write(QStringLiteral("lib/libawt_xawt.so"), "", 0644);
        qputenv("JAVA_HOME", QFile::encodeName(jdk.root()));
        const std::optional<ItemInfo> withGui = classify(runnable);
        qunsetenv("JAVA_HOME");
        QVERIFY(withGui);
        QVERIFY(!codes(*withGui).contains(QStringLiteral("S25")));
        TempTree java8; // up to Java 8 the library is in an architecture folder
        java8.write(QStringLiteral("bin/java"), "#!/bin/sh\nexit 0\n", 0755);
        java8.write(QStringLiteral("lib/amd64/libawt_xawt.so"), "", 0644);
        qputenv("JAVA_HOME", QFile::encodeName(java8.root()));
        const std::optional<ItemInfo> withJava8 = classify(runnable);
        qunsetenv("JAVA_HOME");
        QVERIFY(withJava8);
        QVERIFY(!codes(*withJava8).contains(QStringLiteral("S25")));

        // A library jar (no Main-Class) is listed only with showNonExecutable, and never gets S25.
        const QString library = m_tree.write(QStringLiteral("jar/lib.jar"),
                                             Test::zipStored({{QStringLiteral("META-INF/MANIFEST.MF"), "Manifest-Version: 1.0\r\nClass-Path: x.jar\r\n\r\n"}}),
                                             0644);
        const std::optional<ItemInfo> lib = classify(library);
        QVERIFY(lib);
        QVERIFY(!lib->hints.jarRunnable);
        QVERIFY(!codes(*lib).contains(QStringLiteral("S25")));
        KindConfig cfg = m_cfg;
        cfg.showNonExecutable = false;
        QVERIFY(!classify(library, cfg));
    }

    // --- launchers --------------------------------------------------------------------------

    void classify_desktop()
    {
        const QString path = m_tree.write(QStringLiteral("dt/app.desktop"),
                                          "[Desktop Entry]\nType=Application\nName=Nice App\nComment=Does it\nIcon=utilities-terminal\n"
                                          "Exec=true\nTerminal=true\nActions=new;\n\n[Desktop Action new]\nName=New Window\nExec=true --new\n",
                                          0755);
        const std::optional<ItemInfo> info = classify(path);
        QVERIFY(info);
        QCOMPARE(info->kind, Kind::Desktop);
        QCOMPARE(info->scannedName, QStringLiteral("Nice App"));
        QCOMPARE(info->comment, QStringLiteral("Does it"));
        QCOMPARE(info->themeIcon, QStringLiteral("utilities-terminal"));
        QVERIFY(info->hints.desktopTerminal);
        QCOMPARE(info->hints.defaultMode, QStringLiteral("terminal"));
        QCOMPARE(info->hints.desktopActions, QStringList{QStringLiteral("new")});
        QCOMPARE(info->hints.desktopActionNames, QStringList{QStringLiteral("New Window")});
        QVERIFY(!info->hints.desktopUntrusted);
        QVERIFY(info->findings.isEmpty()); // S15, S26, S28 absent

        const std::optional<ItemInfo> plain = classify(m_tree.write(QStringLiteral("dt/plain.desktop"), "[Desktop Entry]\nType=Application\nName=P\nExec=true\n", 0755));
        QVERIFY(plain);
        QCOMPARE(plain->hints.defaultMode, QStringLiteral("detached"));

        const std::optional<ItemInfo> link = classify(m_tree.write(QStringLiteral("dt/link.desktop"), "[Desktop Entry]\nType=Link\nName=Docs\nURL=https://example.org/\n", 0755));
        QVERIFY(link);
        QVERIFY(link->hints.desktopIsLink);
        QCOMPARE(link->hints.desktopUrl, QStringLiteral("https://example.org/"));

        QVERIFY(!classify(m_tree.write(QStringLiteral("dt/dir.desktop"), "[Desktop Entry]\nType=Directory\nName=D\n", 0755)));
        QVERIFY(!classify(m_tree.write(QStringLiteral("dt/junk.desktop"), "junk\n", 0755)));
    }

    void classify_desktopThatCannotStart()
    {
        // Hidden=true counts as deleted (how a menu editor removes an entry); an application
        // without Exec= has nothing to start. Neither is listed; NoDisplay=true still is.
        QVERIFY(!classify(m_tree.write(QStringLiteral("dtx/hidden.desktop"), "[Desktop Entry]\nType=Application\nName=H\nExec=true\nHidden=true\n", 0755)));
        QVERIFY(!classify(m_tree.write(QStringLiteral("dtx/noexec.desktop"), "[Desktop Entry]\nType=Application\nName=N\nDBusActivatable=true\n", 0755)));
        QVERIFY(!classify(m_tree.write(QStringLiteral("dtx/emptyexec.desktop"), "[Desktop Entry]\nType=Application\nName=E\nExec=\n", 0755)));
        QVERIFY(!classify(m_tree.write(QStringLiteral("dtx/hiddenlink.desktop"), "[Desktop Entry]\nType=Link\nName=L\nURL=https://example.org/\nHidden=true\n", 0755)));
        QVERIFY(classify(m_tree.write(QStringLiteral("dtx/nodisplay.desktop"), "[Desktop Entry]\nType=Application\nName=D\nExec=true\nNoDisplay=true\n", 0755)));
        QVERIFY(classify(m_tree.write(QStringLiteral("dtx/link.desktop"), "[Desktop Entry]\nType=Link\nName=L\nURL=https://example.org/\n", 0755))); // a link has no Exec
    }

    void classify_desktopWithShebang()
    {
        // The Tor Browser's launcher: made to be run from a shell too, so it begins with "#!", and
        // its [Desktop Entry] group starts after more than 512 bytes of comments (beyond the head).
        QByteArray tor = "#!/usr/bin/env ./Browser/execdesktop\n#\n";
        while (tor.size() < 1200) {
            tor += "# This file is a self-modifying .desktop file that can be run from the shell.\n";
        }
        const QByteArray icon = QFile::encodeName(m_tree.path(QStringLiteral("tor/browser/chrome/icons/default/default128.png")));
        tor += "#\n[Desktop Entry]\nType=Application\nName=Tor Browser\nGenericName=Web Browser\nComment=Private browsing\n"
               "Categories=Network;WebBrowser;Security;\n"
               "Exec=sh -c '\"$(dirname \"$*\")\"/Browser/start-tor-browser --detach || ([ ! -x \"$(dirname \"$*\")\"/Browser/start-tor-browser ] && "
               "\"$(dirname \"$*\")\"/start-tor-browser --detach)' dummy %k\n"
               "X-TorBrowser-ExecShell=./Browser/start-tor-browser --detach\nIcon="
            + icon + "\nStartupWMClass=Tor Browser\n";
        QVERIFY(tor.indexOf("[Desktop Entry]") > 512);
        const QString path = m_tree.write(QStringLiteral("tor/start-tor-browser.desktop"), tor, 0700);
        const std::optional<ItemInfo> info = classify(path);
        QVERIFY(info);
        QCOMPARE(info->kind, Kind::Desktop);
        QCOMPARE(info->scannedName, QStringLiteral("Tor Browser"));
        QCOMPARE(info->comment, QStringLiteral("Private browsing"));
        QCOMPARE(info->themeIcon, QString::fromUtf8(icon));
        QCOMPARE(info->fallbackIcon, QStringLiteral("application-x-desktop"));
        QCOMPARE(info->hints.defaultMode, QStringLiteral("detached"));
        QVERIFY(!info->hints.desktopUntrusted);
        QVERIFY(info->hints.interpreter.isEmpty()); // not a script: no interpreter, no S16/S17/S39
        QVERIFY(info->hints.interpreterProgram.isEmpty());
        QVERIFY(info->hints.shebangProblem.isEmpty());
        QVERIFY2(info->findings.isEmpty(), qPrintable(codes(*info).join(QLatin1Char(' '))));

        // without the execute bit it is still the launcher, only not trusted yet (S15), also when
        // files that are not executable are not listed
        const QString plain = m_tree.write(QStringLiteral("tor/plain.desktop"), tor, 0644);
        KindConfig strict = m_cfg;
        strict.showNonExecutable = false;
        const std::optional<ItemInfo> untrusted = classify(plain, strict);
        QVERIFY(untrusted);
        QCOMPARE(untrusted->kind, Kind::Desktop);
        QCOMPARE(codes(*untrusted), QStringList{QStringLiteral("S15")});

        // a launcher follows the "desktop" toggle alone, whatever the script toggles say
        KindConfig noScripts = m_cfg;
        noScripts.enabledKinds.remove(QStringLiteral("script"));
        noScripts.enabledKinds.remove(QStringLiteral("shell"));
        QVERIFY(classify(path, noScripts));
        KindConfig noLaunchers = m_cfg;
        noLaunchers.enabledKinds.remove(QStringLiteral("desktop"));
        QVERIFY(!classify(path, noLaunchers));

        // "#!" and a group of another type: not an item, as without the "#!" line
        QVERIFY(!classify(m_tree.write(QStringLiteral("tor/dir.desktop"), "#!/bin/sh\n[Desktop Entry]\nType=Directory\nName=D\n", 0755)));

        // "#!" and no group: a script that only has the name of a launcher stays a script
        const QString tool = m_tree.write(QStringLiteral("tor/tool.desktop"), "#!/bin/sh\necho tool\n", 0755);
        const std::optional<ItemInfo> script = classify(tool);
        QVERIFY(script);
        QCOMPARE(script->kind, Kind::Shell);
        QCOMPARE(script->hints.interpreter, QStringLiteral("/bin/sh"));
        QCOMPARE(script->scannedName, QStringLiteral("tool.desktop"));
        QVERIFY(classify(tool, noLaunchers));
        KindConfig noShell = m_cfg;
        noShell.enabledKinds.remove(QStringLiteral("shell"));
        QVERIFY(!classify(tool, noShell));
        QVERIFY(!classify(m_tree.write(QStringLiteral("tor/tool644.desktop"), "#!/bin/sh\necho tool\n", 0644), strict));

        // a key file over 1 MiB is not read: with "#!" the file is the script its first line says
        const std::optional<ItemInfo> big =
            classify(m_tree.write(QStringLiteral("tor/big.desktop"), "#!/usr/bin/perl\n" + QByteArray(1024 * 1024 + 16, '#') + "\n[Desktop Entry]\nType=Application\nName=B\nExec=true\n", 0755));
        QVERIFY(big);
        QCOMPARE(big->kind, Kind::Script);
    }

    void classify_desktopFindings()
    {
        const std::optional<ItemInfo> untrusted = classify(m_tree.write(QStringLiteral("dtf/u.desktop"), "[Desktop Entry]\nType=Application\nName=U\nExec=true\n", 0644));
        QVERIFY(untrusted);
        QVERIFY(untrusted->hints.desktopUntrusted);
        QCOMPARE(findingOf(*untrusted, QStringLiteral("S15"))->severity, Severity::Warning);
        QCOMPARE(findingOf(*untrusted, QStringLiteral("S15"))->args, QStringList{untrusted->path});

        const std::optional<ItemInfo> tryExec = classify(
            m_tree.write(QStringLiteral("dtf/t.desktop"), "[Desktop Entry]\nType=Application\nName=T\nExec=true\nTryExec=slb-no-such-program-xyz\n", 0755));
        QVERIFY(tryExec);
        QVERIFY(tryExec->hints.desktopTryExecMissing);
        QCOMPARE(findingOf(*tryExec, QStringLiteral("S26"))->args, QStringList{QStringLiteral("slb-no-such-program-xyz")});
        QCOMPARE(findingOf(*tryExec, QStringLiteral("S26"))->severity, Severity::Info);

        const std::optional<ItemInfo> suid = classify(m_tree.write(QStringLiteral("dtf/s.desktop"), "[Desktop Entry]\nType=Application\nName=S\nExec=true\nX-KDE-SubstituteUID=true\n", 0755));
        QVERIFY(suid);
        QVERIFY(suid->hints.desktopSubstituteUid);
        QCOMPARE(findingOf(*suid, QStringLiteral("S28"))->args, QStringList{QStringLiteral("root")});
        QCOMPARE(findingOf(*suid, QStringLiteral("S28"))->severity, Severity::Info);
        const std::optional<ItemInfo> bob = classify(
            m_tree.write(QStringLiteral("dtf/b.desktop"), "[Desktop Entry]\nType=Application\nName=B\nExec=true\nX-KDE-SubstituteUID=true\nX-KDE-Username=bob\n", 0755));
        QCOMPARE(findingOf(*bob, QStringLiteral("S28"))->args, QStringList{QStringLiteral("bob")});
    }

    void classify_flatpakRef()
    {
        const QString path = m_tree.write(QStringLiteral("fp/app.flatpakref"),
                                          "[Flatpak Ref]\nName=org.example.SlbTest\nBranch=stable\nTitle=Slb Test\nIcon=https://example.org/i.png\n", 0644);
        const std::optional<ItemInfo> notInstalled = classify(path);
        QVERIFY(notInstalled);
        QCOMPARE(notInstalled->kind, Kind::FlatpakRef);
        QCOMPARE(notInstalled->hints.flatpakAppId, QStringLiteral("org.example.SlbTest"));
        QCOMPARE(notInstalled->hints.flatpakBranch, QStringLiteral("stable"));
        QVERIFY(!notInstalled->hints.flatpakInstalled);
        QCOMPARE(notInstalled->scannedName, QStringLiteral("Slb Test"));
        QVERIFY(notInstalled->themeIcon.isEmpty()); // the URL is never used
        QCOMPARE(notInstalled->hints.defaultMode, QStringLiteral("detached"));
        QCOMPARE(notInstalled->fallbackIcon, QStringLiteral("application-vnd.flatpak.ref"));

        const QString dataHome = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
        QVERIFY(QDir().mkpath(dataHome + QStringLiteral("/flatpak/app/org.example.SlbTest/current")));
        const std::optional<ItemInfo> installed = classify(path);
        QVERIFY(installed->hints.flatpakInstalled);
        QCOMPARE(installed->themeIcon, QStringLiteral("org.example.SlbTest"));
        QDir(dataHome + QStringLiteral("/flatpak")).removeRecursively();

        QVERIFY(!classify(m_tree.write(QStringLiteral("fp/rt.flatpakref"), "[Flatpak Ref]\nName=org.example.Platform\nIsRuntime=true\n", 0644)));
    }

    void classify_flatpakBundle()
    {
        QByteArray head("flatpak\0\1\0\x89\xe5", 12);
        head += QByteArray(20, '\0') + "app/org.example.Bundle/x86_64/stable" + QByteArray(40, '\0');
        const std::optional<ItemInfo> info = classify(m_tree.write(QStringLiteral("fp/b.flatpak"), head, 0644));
        QVERIFY(info);
        QCOMPARE(info->kind, Kind::FlatpakBundle);
        QCOMPARE(info->hints.flatpakAppId, QStringLiteral("org.example.Bundle"));
        QCOMPARE(info->hints.flatpakBranch, QStringLiteral("stable"));
        const std::optional<ItemInfo> unknown = classify(m_tree.write(QStringLiteral("fp/u.flatpak"), "flatpak junk", 0644));
        QVERIFY(unknown);
        QVERIFY(unknown->hints.flatpakAppId.isEmpty());
    }

    // --- reads only headers, runs nothing --------------------------------------------------

    void classify_readsOnlyTheHeaders()
    {
        if (bytesRead() < 0) {
            QSKIP("/proc/self/io is not readable");
        }
        // 32 MiB behind a script head: only the first bytes may be read.
        const QString big = m_tree.write(QStringLiteral("big/large.py"), QByteArray("print(1)\n") + QByteArray(32 * 1024 * 1024, '#'), 0755);
        QVERIFY(classify(big)); // warm-up (locale, caches)
        const qint64 before = bytesRead();
        QVERIFY(classify(big));
        const qint64 used = bytesRead() - before;
        QVERIFY2(used < 64 * 1024, qPrintable(QStringLiteral("read %1 bytes").arg(used)));
    }

    void classify_elfReadsOnlyTheHeaders()
    {
        if (bytesRead() < 0) {
            QSKIP("/proc/self/io is not readable");
        }
        Test::ElfSpec spec;
        spec.needed = {QStringLiteral("libc.so.6")};
        spec.appendix = QByteArray(32 * 1024 * 1024, '\0');
        const QString big = m_tree.write(QStringLiteral("big/large-elf"), Test::elf(spec), 0755);
        QVERIFY(classify(big));
        const qint64 before = bytesRead();
        QVERIFY(classify(big));
        const qint64 used = bytesRead() - before;
        QVERIFY2(used < 256 * 1024, qPrintable(QStringLiteral("read %1 bytes").arg(used)));
    }

    void classify_neverExecutes()
    {
        // Interpreters and runners named by items are stub tools here; none may run.
        Test::resetStubLog();
        const QString stubs = qEnvironmentVariable("SLB_TEST_STUBS");
        classify(m_tree.write(QStringLiteral("ne4/a"), "#!/usr/bin/env wine\n", 0755));
        classify(m_tree.write(QStringLiteral("ne4/b"), "#!" + QFile::encodeName(stubs) + "/xterm\n", 0755));
        classify(m_tree.write(QStringLiteral("ne4/c.exe"), Test::pe({}), 0755));
        classify(m_tree.write(QStringLiteral("ne4/d.jar"), Test::zipStored({{QStringLiteral("META-INF/MANIFEST.MF"), "Main-Class: A\r\n\r\n"}}), 0755));
        classify(m_tree.write(QStringLiteral("ne4/e.flatpakref"), "[Flatpak Ref]\nName=org.example.E\n", 0644));
        classify(m_tree.write(QStringLiteral("ne4/f.desktop"), "[Desktop Entry]\nType=Application\nName=F\nExec=" + QFile::encodeName(stubs) + "/konsole\nTryExec=xterm\n", 0755));
        QVERIFY(Test::stubCalls().isEmpty());
    }
};

QTEST_GUILESS_MAIN(TestFileClassifier)
#include "tst_fileclassifier.moc"
