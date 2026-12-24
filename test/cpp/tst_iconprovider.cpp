// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_iconprovider — IconProvider with a scripted stub slb-probe in the test home (allowed by
// TestGuard): wantsExtraction and the cache key (changes with path, size, mtime, inode); success
// with output validation, the localised name from the published .desktop, the minimal probe
// environment and argv; memory hits signalled on a zero timer, deduplication of concurrent
// requests; exit 2/3, a crash, a timeout (short test-only timeout), a stdout flood, bad JSON, an
// unexpected exit code, an oversized or too large PNG; the cache hit after a restart, negative
// caching on disk, extractor-version invalidation, the touch of an old entry; "no-probe" and
// "timeout" kept in memory only, "unsupported-compression" tried again once unsquashfs is there; at
// most two probes at once and a hanging probe that blocks nothing; the memory cap; pruning; every
// step of the fallback chain and the theme memo.
//
// The crash case ends the stub with SIGKILL instead of SIGSEGV: for QProcess both are a CrashExit,
// and a SIGSEGV of /bin/sh would leave a core dump of the shell in the user's journal.

#include <QBuffer>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QIcon>
#include <QImage>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMimeDatabase>
#include <QObject>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>
#include <QUrl>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fixtures.h"
#include "iconprovider.h"
#include "slbglobal.h"
#include "stubtools.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
int s_noProbeWarnings = 0;
QtMessageHandler s_previousHandler = nullptr;

void countingHandler(QtMsgType type, const QMessageLogContext &context, const QString &message)
{
    if (type == QtWarningMsg && message.contains(u"slb-probe is not installed"_s)) {
        ++s_noProbeWarnings;
        return;
    }
    s_previousHandler(type, context, message);
}

const char kProbe[] = R"SH(#!/bin/sh
d=$(dirname "$HOME")
echo "$*" >> "$d/probe-calls"
env > "$d/probe-env"
mode=$(cat "$d/mode-$(basename "$2")" 2>/dev/null) || mode=$(cat "$d/probe-mode" 2>/dev/null)
out="$3"
ok() {
  cp "$d/icon.png" "$out.png"
  cp "$d/app.desktop" "$out.desktop"
  printf '%s' '{"v":1,"extractor":1,"kind":"appimage","name":"C Name","comment":"C comment","version":"1.2","terminal":true,"icon":true,"iconSize":64,"desktop":true,"updateInfo":"zsync|x","compression":"zstd","truncated":false,"runtime":"static","needsLibfuse2":false,"peSubsystem":"","error":""}' > "$out.json"
  cat "$out.json"
}
case "$mode" in
  success) ok; exit 0 ;;
  slow) mkdir "$d/running.$$"; ls -d "$d"/running.* | wc -l >> "$d/concurrency"; sleep 0.3; rmdir "$d/running.$$"; ok; exit 0 ;;
  exit2) exit 2 ;;
  exit3) exit 3 ;;
  exit7) exit 7 ;;
  linker) echo 'slb-probe: symbol lookup error' >&2; exit 127 ;;
  crash) kill -KILL $$ ;;
  hang) exec sleep 30 ;;
  bigpng) cp "$d/big.png" "$out.png"; printf '{"v":1,"error":""}' > "$out.json"; exit 0 ;;
  hugepng) cp "$d/huge.png" "$out.png"; printf '{"v":1,"error":""}' > "$out.json"; exit 0 ;;
  flood) i=0; while [ $i -lt 3000 ]; do echo "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; i=$((i+1)); done; exit 0 ;;
  badjson) echo 'not json' > "$out.json"; echo 'not json'; exit 0 ;;
  stdoutonly) printf '%s' '{"v":1,"name":"From stdout","error":""}'; exit 0 ;;
  fifo) mkfifo "$out.png"; cp "$d/app.desktop" "$out.desktop"; printf '{"v":1,"error":""}' > "$out.json"; exit 0 ;;
  linkpng) ln -s "$d/icon.png" "$out.png"; printf '{"v":1,"error":""}' > "$out.json"; exit 0 ;;
  nocompress) cp "$d/app.desktop" "$out.desktop"; printf '%s' '{"v":1,"name":"C Name","error":"unsupported-compression"}' > "$out.json"; exit 0 ;;
  *) exit 9 ;;
esac
)SH";

QString testHome()
{
    return QFileInfo(qEnvironmentVariable("HOME")).absolutePath();
}

void writeFile(const QString &path, const QByteArray &data)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    f.write(data);
}

QByteArray readFile(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

void setMode(const QString &mode)
{
    writeFile(testHome() + u"/probe-mode"_s, mode.toUtf8());
}

/// Mode for one file only (wins over the global mode).
void setModeFor(const QString &file, const QString &mode)
{
    writeFile(testHome() + u"/mode-"_s + QFileInfo(file).fileName(), mode.toUtf8());
}

QStringList probeCalls()
{
    const QByteArray data = readFile(testHome() + u"/probe-calls"_s);
    QStringList calls = QString::fromUtf8(data).split(u'\n', Qt::SkipEmptyParts);
    return calls;
}

int modeOf(const QString &path)
{
    struct stat st;
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

void setMtime(const QString &path, qint64 secondsAgo)
{
    struct timespec times[2];
    const qint64 t = QDateTime::currentSecsSinceEpoch() - secondsAgo;
    times[0].tv_sec = t;
    times[0].tv_nsec = 0;
    times[1] = times[0];
    ::utimensat(AT_FDCWD, QFile::encodeName(path).constData(), times, 0);
}

/// An AppImage (type 2) item for an existing file, with the identity from stat().
ItemInfo appImage(const QString &path)
{
    ItemInfo info = Test::item(path, Kind::AppImage);
    info.hints.appImageType = 2;
    info.fallbackIcon = u"application-vnd.appimage"_s;
    struct stat st;
    if (::stat(QFile::encodeName(path).constData(), &st) == 0) {
        info.size = st.st_size;
        info.mtimeNs = qint64(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec;
        info.inode = st.st_ino;
        info.dev = st.st_dev;
    }
    return info;
}

QByteArray png(int w, int h)
{
    QImage image(w, h, QImage::Format_ARGB32);
    image.fill(Qt::red);
    QByteArray data;
    QBuffer buffer(&data);
    buffer.open(QIODevice::WriteOnly);
    image.save(&buffer, "PNG");
    return data;
}
}

class TestIconProvider : public QObject
{
    Q_OBJECT

    QString m_probe;
    QString m_cache;
    Test::TempTree m_tree;
    int m_file = 0;

    QString newFile(const QString &suffix = u".AppImage"_s)
    {
        const int n = ++m_file;
        return m_tree.write(u"f%1%2"_s.arg(n).arg(suffix), "payload " + QByteArray::number(n), 0755);
    }

    /// request() and wait for the extracted signal of this item.
    const ExtractedMeta *extract(IconProvider &p, const ItemInfo &info, int timeoutMs = 10000)
    {
        QSignalSpy spy(&p, &IconProvider::extracted);
        p.request(info);
        if (!spy.wait(timeoutMs) && spy.isEmpty()) {
            return nullptr;
        }
        [&] {
            QCOMPARE(spy.constFirst().at(0).toString(), info.key);
            QCOMPARE(spy.constFirst().at(1).toString(), IconProvider::cacheKey(info));
        }();
        return p.cached(IconProvider::cacheKey(info));
    }

    /// Replaces PATH by a directory with only the programs the stub probe runs, plus unsquashfs when wanted.
    void setToolPath(bool unsquashfs)
    {
        const QString dir = testHome() + (unsquashfs ? u"/bin-with"_s : u"/bin-without"_s);
        QDir().mkpath(dir);
        for (const QString &tool : {u"dirname"_s, u"basename"_s, u"cat"_s, u"env"_s, u"cp"_s}) {
            QFile::link(QStandardPaths::findExecutable(tool, {u"/usr/bin"_s, u"/bin"_s}), dir + u'/' + tool);
        }
        if (unsquashfs) {
            writeFile(dir + u"/unsquashfs"_s, "#!/bin/sh\nexit 1\n");
            QFile::setPermissions(dir + u"/unsquashfs"_s, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        }
        qputenv("PATH", QFile::encodeName(dir));
    }

private Q_SLOTS:
    void initTestCase()
    {
        const QString build = qEnvironmentVariable("SLB_BUILD_DIR");
        if (build.isEmpty() || !qEnvironmentVariable("HOME").startsWith(build + u'/')) {
            qFatal("tst_iconprovider must run under ctest (scratch HOME below SLB_BUILD_DIR)");
        }
        s_previousHandler = qInstallMessageHandler(countingHandler);
        m_probe = Test::writeStubScript(u"slb-probe"_s, kProbe);
        QVERIFY(!m_probe.isEmpty());
        writeFile(testHome() + u"/icon.png"_s, png(64, 64));
        writeFile(testHome() + u"/big.png"_s, png(300, 300));
        QByteArray huge = png(100, 100);
        huge.append(QByteArray(2 * 1024 * 1024, 'z')); // valid header, 2 MiB file
        writeFile(testHome() + u"/huge.png"_s, huge);
        writeFile(testHome() + u"/app.desktop"_s,
                  "[Desktop Entry]\nType=Application\nName=App Name\nComment=A comment\nIcon=slbtest-app\nTerminal=false\nExec=app\n");

        // a small icon theme for the fallback chain
        const QString themes = testHome() + u"/icons"_s;
        for (const char *theme : {"slbtest", "slbother"}) {
            writeFile(themes + u'/' + QLatin1String(theme) + u"/index.theme"_s,
                      "[Icon Theme]\nName=" + QByteArray(theme) + "\nDirectories=apps/48\n\n[apps/48]\nSize=48\nType=Fixed\n");
        }
        // .sh: application-x-shellscript up to shared-mime-info 2.4, text-x-shellscript from 2.5
        for (const char *name : {"slbtest-app", "org.example.App", "slbtest-meta", "application-x-shellscript", "text-x-shellscript", "text-x-script"}) {
            writeFile(themes + u"/slbtest/apps/48/"_s + QLatin1String(name) + u".png"_s, png(48, 48));
        }
        writeFile(themes + u"/slbother/apps/48/later.png"_s, png(48, 48));
        QIcon::setThemeSearchPaths({themes});
        QIcon::setFallbackSearchPaths({});
        QIcon::setFallbackThemeName(u"slbtest"_s);
        QIcon::setThemeName(u"slbtest"_s);
    }

    void cleanupTestCase()
    {
        qInstallMessageHandler(s_previousHandler);
        QCOMPARE(s_noProbeWarnings, 1); // one warning per process, although four tests had no probe
    }

    void init()
    {
        m_cache = testHome() + u"/cache-%1"_s.arg(QString::fromLatin1(QTest::currentTestFunction()));
        QDir(m_cache).removeRecursively();
        QFile::remove(testHome() + u"/probe-calls"_s);
        QFile::remove(testHome() + u"/concurrency"_s);
        setMode(u"success"_s);
        qunsetenv("SLB_TEST_TIME_SCALE");
    }

    void wantsAndKey()
    {
        ItemInfo info = appImage(newFile());
        QVERIFY(IconProvider::wantsExtraction(info));
        info.hints.appImageType = 1;
        QVERIFY(!IconProvider::wantsExtraction(info));
        ItemInfo exe = Test::item(u"/w/setup.exe"_s, Kind::Exe);
        exe.hints.peExtensionRole = u"exe"_s;
        QVERIFY(IconProvider::wantsExtraction(exe));
        exe.hints.peExtensionRole = u"msi"_s;
        QVERIFY(!IconProvider::wantsExtraction(exe));
        QVERIFY(!IconProvider::wantsExtraction(Test::item(u"/bin/x"_s, Kind::Elf)));

        ItemInfo a = Test::item(u"/a/App.AppImage"_s, Kind::AppImage);
        a.size = 10;
        a.mtimeNs = 20;
        a.inode = 30;
        const QString key = IconProvider::cacheKey(a);
        const QString material = u"/a/App.AppImage"_s + QChar(0) + u"10"_s + QChar(0) + u"20"_s + QChar(0) + u"30"_s;
        QCOMPARE(key, QString::fromLatin1(QCryptographicHash::hash(material.toUtf8(), QCryptographicHash::Sha1).toHex()));
        QCOMPARE(key.size(), 40);
        ItemInfo b = a;
        b.mtimeNs = 21;
        QVERIFY(IconProvider::cacheKey(b) != key);
        b = a;
        b.inode = 31;
        QVERIFY(IconProvider::cacheKey(b) != key);
        b = a;
        b.size = 11;
        QVERIFY(IconProvider::cacheKey(b) != key);
        b = a;
        b.canonicalPath = u"/a/Other.AppImage"_s;
        QVERIFY(IconProvider::cacheKey(b) != key);
        b = a;
        b.key = u"/link/App.AppImage"_s; // the item key is not part of the cache key
        QCOMPARE(IconProvider::cacheKey(b), key);
    }

    void successPublishesAndValidates()
    {
        IconProvider p(m_cache, m_probe);
        QVERIFY(p.probeAvailable());
        const ItemInfo info = appImage(newFile());
        const QString key = IconProvider::cacheKey(info);
        QSignalSpy pending(&p, &IconProvider::pendingCountChanged);
        const ExtractedMeta *meta = extract(p, info);
        QVERIFY(meta);
        QVERIFY(!pending.isEmpty());
        QCOMPARE(p.pendingCount(), 0);
        QCOMPARE(meta->cacheKey, key);
        QCOMPARE(meta->error, QString());
        QCOMPARE(meta->iconFile, m_cache + u'/' + key + u".png"_s);
        QCOMPARE(meta->desktopFile, m_cache + u'/' + key + u".desktop"_s);
        QCOMPARE(meta->name, u"App Name"_s); // from the published .desktop, not the probe's C name
        QCOMPARE(meta->comment, u"A comment"_s);
        QCOMPARE(meta->version, u"1.2"_s);
        QCOMPARE(meta->terminal, std::optional<bool>(true));
        QCOMPARE(meta->desktopIcon, u"slbtest-app"_s);
        QCOMPARE(meta->compression, u"zstd"_s);
        QCOMPARE(meta->updateInfo, u"zsync|x"_s);
        QCOMPARE(meta->runtime, u"static"_s);
        QVERIFY(QFileInfo(meta->iconFile).isFile());

        QCOMPARE(modeOf(m_cache), 0700);
        const QString json = m_cache + u'/' + key + u".json"_s;
        QCOMPARE(modeOf(json), 0600);
        const QJsonObject o = QJsonDocument::fromJson(readFile(json)).object();
        QCOMPARE(o.value(u"v"_s).toInt(), 1);
        QCOMPARE(o.value(u"extractor"_s).toInt(), kExtractorVersion);
        QCOMPARE(o.value(u"path"_s).toString(), info.canonicalPath);
        QCOMPARE(o.value(u"size"_s).toString(), QString::number(info.size)); // decimal strings
        QCOMPARE(o.value(u"mtimeNs"_s).toString(), QString::number(info.mtimeNs));
        QCOMPARE(o.value(u"inode"_s).toString(), QString::number(info.inode));
        QCOMPARE(o.value(u"icon"_s).toBool(), true);
        QCOMPARE(o.value(u"desktop"_s).toBool(), true);
        QCOMPARE(o.value(u"probe"_s).toObject().value(u"name"_s).toString(), u"C Name"_s);
        QVERIFY(o.value(u"createdMs"_s).toDouble() > 0);
        QCOMPARE(QDir(m_cache).entryList({u".tmp-*"_s}, QDir::Files | QDir::Hidden).size(), 0);

        // argv and the minimal environment
        const QStringList calls = probeCalls();
        QCOMPARE(calls.size(), 1);
        const QStringList argv = calls.constFirst().split(u' ');
        QCOMPARE(argv.at(0), u"extract"_s);
        QCOMPARE(argv.at(1), info.canonicalPath);
        QVERIFY(argv.at(2).startsWith(m_cache + u"/.tmp-"_s + key + u'-'));
        const QString env = QString::fromUtf8(readFile(testHome() + u"/probe-env"_s));
        QVERIFY(env.contains(u"QT_QPA_PLATFORM=offscreen"_s));
        QVERIFY(env.contains(u"HOME="_s));
        QVERIFY(env.contains(u"PATH="_s));
        for (const QString &bad : {u"XDG_"_s, u"SLB_"_s, u"DBUS_"_s, u"DISPLAY="_s}) {
            QVERIFY2(!env.contains(bad), qPrintable(bad));
        }
    }

    void memoryHitIsAsynchronousAndDeduplicated()
    {
        setMode(u"slow"_s);
        IconProvider p(m_cache, m_probe);
        const ItemInfo info = appImage(newFile());
        ItemInfo viaLink = info;
        viaLink.key = u"/some/link.AppImage"_s; // a second item with the same file
        QSignalSpy spy(&p, &IconProvider::extracted);
        p.request(info);
        p.request(viaLink);
        p.request(info);
        QCOMPARE(p.pendingCount(), 1);
        QTRY_COMPARE(spy.count(), 2);
        QCOMPARE(probeCalls().size(), 1);
        QStringList keys{spy.at(0).at(0).toString(), spy.at(1).at(0).toString()};
        keys.sort();
        QStringList expected{info.key, viaLink.key};
        expected.sort();
        QCOMPARE(keys, expected);

        spy.clear();
        p.request(info);
        QCOMPARE(spy.count(), 0); // never synchronously inside request()
        QTRY_COMPARE(spy.count(), 1);
        QCOMPARE(probeCalls().size(), 1);
    }

    void failuresAreNegativeAndCached_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<QString>("error");
        QTest::addColumn<bool>("icon");
        QTest::newRow("exit 2") << u"exit2"_s << u"unsupported"_s << false;
        QTest::newRow("exit 3") << u"exit3"_s << u"parse-error"_s << false;
        QTest::newRow("other exit") << u"exit7"_s << u"bad-output"_s << false;
        QTest::newRow("crash") << u"crash"_s << u"crash"_s << false;
        QTest::newRow("stdout flood") << u"flood"_s << u"bad-output"_s << false;
        QTest::newRow("bad json") << u"badjson"_s << u"bad-output"_s << false;
        QTest::newRow("png too big (pixels)") << u"bigpng"_s << QString() << false;
        QTest::newRow("png too big (bytes)") << u"hugepng"_s << QString() << false;
        QTest::newRow("json from stdout") << u"stdoutonly"_s << QString() << false;
        QTest::newRow("fifo instead of png") << u"fifo"_s << QString() << false;
        QTest::newRow("symlink instead of png") << u"linkpng"_s << QString() << false;
        QTest::newRow("unsupported compression") << u"nocompress"_s << u"unsupported-compression"_s << false;
    }

    void failuresAreNegativeAndCached()
    {
        QFETCH(QString, mode);
        QFETCH(QString, error);
        QFETCH(bool, icon);
        const QByteArray path = qgetenv("PATH");
        const auto restore = qScopeGuard([&path] {
            qputenv("PATH", path);
        });
        if (mode == u"nocompress"_s) {
            setToolPath(false); // with unsquashfs it would be tried again: unsupportedIsTriedAgainWithUnsquashfs
        }
        setMode(mode);
        const ItemInfo info = appImage(newFile());
        const QString key = IconProvider::cacheKey(info);
        {
            IconProvider p(m_cache, m_probe);
            const ExtractedMeta *meta = extract(p, info);
            QVERIFY(meta);
            QCOMPARE(meta->error, error);
            QCOMPARE(!meta->iconFile.isEmpty(), icon);
            QVERIFY(!QFile::exists(m_cache + u'/' + key + u".png"_s));
            if (mode == u"stdoutonly"_s) {
                QCOMPARE(meta->name, u"From stdout"_s);
            }
            if (mode == u"nocompress"_s) {
                QCOMPARE(meta->name, u"App Name"_s); // desktop data of the fallback kept
                QVERIFY(!meta->desktopFile.isEmpty());
            }
            const QJsonObject o = QJsonDocument::fromJson(readFile(m_cache + u'/' + key + u".json"_s)).object();
            QCOMPARE(o.value(u"error"_s).toString(), error);
            QCOMPARE(o.value(u"icon"_s).toBool(), false);
            QCOMPARE(QDir(m_cache).entryList({u".tmp-*"_s}, QDir::Files | QDir::Hidden).size(), 0);
        }
        // negative results are cached on disk: no second probe after a restart
        setMode(u"success"_s);
        IconProvider again(m_cache, m_probe);
        const ExtractedMeta *meta = extract(again, info);
        QVERIFY(meta);
        QCOMPARE(meta->error, error);
        QCOMPARE(probeCalls().size(), 1);
    }

    void unsupportedIsTriedAgainWithUnsquashfs()
    {
        const QByteArray path = qgetenv("PATH");
        const auto restore = qScopeGuard([&path] {
            qputenv("PATH", path);
        });
        setToolPath(false);
        setMode(u"nocompress"_s);
        const ItemInfo info = appImage(newFile());
        const QString key = IconProvider::cacheKey(info);
        {
            IconProvider p(m_cache, m_probe);
            QVERIFY(!p.canRetry(key)); // nothing known yet
            QCOMPARE(extract(p, info)->error, u"unsupported-compression"_s);
            QVERIFY(!p.canRetry(key));
            setToolPath(true); // installed meanwhile, but too old for the probe
            QVERIFY(p.canRetry(key));
            QCOMPARE(extract(p, info)->error, u"unsupported-compression"_s);
            QCOMPARE(probeCalls().size(), 2);
            QVERIFY(!p.canRetry(key)); // once per process
            QCOMPARE(extract(p, info)->error, u"unsupported-compression"_s);
            QCOMPARE(probeCalls().size(), 2);
        }
        // after a restart the entry on disk is not used either
        setMode(u"success"_s);
        IconProvider p(m_cache, m_probe);
        const ExtractedMeta *meta = extract(p, info);
        QCOMPARE(meta->error, QString());
        QVERIFY(!meta->iconFile.isEmpty());
        QCOMPARE(probeCalls().size(), 3);
        QVERIFY(!p.canRetry(key));
    }

    void crashIsTriedAgainAfterAWeek()
    {
        setMode(u"crash"_s);
        const ItemInfo info = appImage(newFile());
        const QString json = m_cache + u'/' + IconProvider::cacheKey(info) + u".json"_s;
        {
            IconProvider p(m_cache, m_probe);
            QCOMPARE(extract(p, info)->error, u"crash"_s);
        }
        QJsonObject o = QJsonDocument::fromJson(readFile(json)).object();
        o.insert(u"createdMs"_s, double(QDateTime::currentMSecsSinceEpoch() - 8LL * 86400000));
        writeFile(json, QJsonDocument(o).toJson());
        setMode(u"success"_s);
        IconProvider p(m_cache, m_probe);
        QCOMPARE(extract(p, info)->error, QString());
        QCOMPARE(probeCalls().size(), 2);
    }

    void timeoutKillsTheProbe()
    {
        IconProvider p(m_cache, m_probe, nullptr, 300);
        const ItemInfo hanging = appImage(newFile());
        setModeFor(hanging.canonicalPath, u"hang"_s);
        QElapsedTimer timer;
        timer.start();
        QSignalSpy spy(&p, &IconProvider::extracted);
        p.request(hanging);
        // a hanging probe blocks neither the event loop nor the other slot
        QTest::qWait(50);
        const ItemInfo other = appImage(newFile());
        p.request(other);
        QTRY_COMPARE(spy.count(), 2);
        QCOMPARE(spy.at(0).at(0).toString(), other.key); // finished first
        QVERIFY(timer.elapsed() < 5000);
        const ExtractedMeta *meta = p.cached(IconProvider::cacheKey(hanging));
        QVERIFY(meta);
        QCOMPARE(meta->error, u"timeout"_s);
        QCOMPARE(p.cached(IconProvider::cacheKey(other))->error, QString());
        // memory only: after a restart the file is tried again
        QVERIFY(!QFile::exists(m_cache + u'/' + IconProvider::cacheKey(hanging) + u".json"_s));
        QCOMPARE(QDir(m_cache).entryList({u".tmp-*"_s}, QDir::Files | QDir::Hidden).size(), 0);
        setModeFor(hanging.canonicalPath, u"success"_s);
        IconProvider again(m_cache, m_probe);
        QCOMPARE(extract(again, hanging)->error, QString());
    }

    void atMostTwoProbes()
    {
        setMode(u"slow"_s);
        IconProvider p(m_cache, m_probe);
        QSignalSpy spy(&p, &IconProvider::extracted);
        for (int i = 0; i < 5; ++i) {
            p.request(appImage(newFile()));
        }
        QCOMPARE(p.pendingCount(), 5);
        QTRY_COMPARE_WITH_TIMEOUT(spy.count(), 5, 15000);
        QCOMPARE(p.pendingCount(), 0);
        const QStringList levels = QString::fromUtf8(readFile(testHome() + u"/concurrency"_s)).split(u'\n', Qt::SkipEmptyParts);
        QCOMPARE(levels.size(), 5);
        int max = 0;
        for (const QString &l : levels) {
            max = std::max(max, l.trimmed().toInt());
        }
        QVERIFY2(max <= 2, qPrintable(levels.join(u',')));
        QCOMPARE(max, 2);
    }

    void diskHitAfterRestartAndKeyChange()
    {
        const QString path = newFile();
        ItemInfo info = appImage(path);
        {
            IconProvider p(m_cache, m_probe);
            QVERIFY(extract(p, info));
        }
        IconProvider p(m_cache, m_probe);
        const ExtractedMeta *meta = extract(p, info);
        QVERIFY(meta);
        QCOMPARE(meta->name, u"App Name"_s);
        QCOMPARE(meta->iconFile, m_cache + u'/' + IconProvider::cacheKey(info) + u".png"_s);
        QCOMPARE(probeCalls().size(), 1);

        // the file changes: new mtime → new key → probed again, new URL
        setMtime(path, 3600);
        const ItemInfo changed = appImage(path);
        QVERIFY(IconProvider::cacheKey(changed) != IconProvider::cacheKey(info));
        const ExtractedMeta *meta2 = extract(p, changed);
        QVERIFY(meta2);
        QCOMPARE(probeCalls().size(), 2);
        QVERIFY(meta2->iconFile != meta->iconFile);

        // atomic replace with the same mtime but another inode → another key
        const QString tmp = path + u".new"_s;
        QVERIFY(QFile::copy(path, tmp));
        struct stat st;
        QCOMPARE(::stat(QFile::encodeName(path).constData(), &st), 0);
        struct timespec times[2] = {st.st_atim, st.st_mtim};
        ::utimensat(AT_FDCWD, QFile::encodeName(tmp).constData(), times, 0);
        QCOMPARE(::rename(QFile::encodeName(tmp).constData(), QFile::encodeName(path).constData()), 0);
        const ItemInfo replaced = appImage(path);
        QCOMPARE(replaced.mtimeNs, changed.mtimeNs);
        QVERIFY(IconProvider::cacheKey(replaced) != IconProvider::cacheKey(changed));
    }

    void extractorVersionAndTouch()
    {
        const ItemInfo info = appImage(newFile());
        const QString key = IconProvider::cacheKey(info);
        const QString json = m_cache + u'/' + key + u".json"_s;
        {
            IconProvider p(m_cache, m_probe);
            QVERIFY(extract(p, info));
        }
        // an entry older than a day is touched on a hit
        setMtime(json, 3 * 86400);
        {
            IconProvider p(m_cache, m_probe);
            QVERIFY(extract(p, info));
            QCOMPARE(probeCalls().size(), 1);
            QVERIFY(QFileInfo(json).lastModified().secsTo(QDateTime::currentDateTime()) < 3600);
        }
        // another extractor version is stale → probed again
        QJsonObject o = QJsonDocument::fromJson(readFile(json)).object();
        o.insert(u"extractor"_s, kExtractorVersion + 1);
        writeFile(json, QJsonDocument(o).toJson());
        {
            IconProvider p(m_cache, m_probe);
            QVERIFY(extract(p, info));
            QCOMPARE(probeCalls().size(), 2);
        }
        // an entry of another file (same key file, other identity) is not a hit
        o = QJsonDocument::fromJson(readFile(json)).object();
        o.insert(u"inode"_s, u"1"_s);
        writeFile(json, QJsonDocument(o).toJson());
        IconProvider p(m_cache, m_probe);
        QVERIFY(extract(p, info));
        QCOMPARE(probeCalls().size(), 3);
    }

    /// Exit code 127: the dynamic linker could not start the probe because a library changed. That
    /// says nothing about the file, so a rebuilt probe gets another try after a restart.
    void linkerFailureIsMemoryOnly()
    {
        const ItemInfo info = appImage(newFile());
        const QString json = m_cache + u'/' + IconProvider::cacheKey(info) + u".json"_s;
        setMode(u"linker"_s);
        {
            IconProvider p(m_cache, m_probe);
            const ExtractedMeta *meta = extract(p, info);
            QVERIFY(meta);
            QCOMPARE(meta->error, u"bad-output"_s);
            QVERIFY(!QFile::exists(json));
        }
        setMode(u"success"_s);
        IconProvider p(m_cache, m_probe);
        const ExtractedMeta *meta = extract(p, info);
        QVERIFY(meta);
        QCOMPARE(meta->error, QString());
        QVERIFY(QFile::exists(json));
    }

    void missingProbeIsMemoryOnly()
    {
        const QString missing = testHome() + u"/no-such-probe"_s;
        IconProvider p(m_cache, missing);
        QVERIFY(!p.probeAvailable());
        const ItemInfo info = appImage(newFile());
        const ExtractedMeta *meta = extract(p, info);
        QVERIFY(meta);
        QCOMPARE(meta->error, u"no-probe"_s);
        QVERIFY(!QFile::exists(m_cache + u'/' + IconProvider::cacheKey(info) + u".json"_s));
        // logged once per process (counted by the message handler, checked in cleanupTestCase)
        const ExtractedMeta *meta2 = extract(p, appImage(newFile()));
        QVERIFY(meta2);
        QCOMPARE(meta2->error, u"no-probe"_s);
        // the probe appears (installed meanwhile): the next request retries
        QVERIFY(QFile::copy(m_probe, missing));
        QFile::setPermissions(missing, QFileDevice::ReadOwner | QFileDevice::ExeOwner);
        QVERIFY(p.probeAvailable());
        const ExtractedMeta *meta3 = extract(p, info);
        QVERIFY(meta3);
        QCOMPARE(meta3->error, QString());
        QFile::remove(missing);
    }

    void memoryCap()
    {
        IconProvider p(m_cache, testHome() + u"/no-such-probe"_s);
        QSignalSpy spy(&p, &IconProvider::extracted);
        QStringList keys;
        for (int i = 0; i < 4100; ++i) {
            ItemInfo info = Test::item(u"/virtual/app%1.AppImage"_s.arg(i), Kind::AppImage);
            info.hints.appImageType = 2;
            keys.append(IconProvider::cacheKey(info));
            p.request(info);
        }
        QTRY_COMPARE_WITH_TIMEOUT(spy.count(), 4100, 30000);
        int held = 0;
        for (const QString &k : std::as_const(keys)) {
            held += p.cached(k) != nullptr;
        }
        QCOMPARE(held, 4096);
        QVERIFY(p.cached(keys.constLast()));
    }

    void pruning()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.002"); // 120 s → 240 ms
        QDir().mkpath(m_cache);
        const QString existing = newFile();
        auto entry = [this](const QString &key, const QString &path, int extractor, qint64 ageSecs) {
            QJsonObject o{{u"v"_s, 1}, {u"extractor"_s, extractor}, {u"path"_s, path}, {u"size"_s, u"1"_s}, {u"mtimeNs"_s, u"1"_s},
                          {u"inode"_s, u"1"_s}, {u"icon"_s, true}, {u"desktop"_s, false}, {u"error"_s, QString()}};
            writeFile(m_cache + u'/' + key + u".json"_s, QJsonDocument(o).toJson(QJsonDocument::Compact));
            writeFile(m_cache + u'/' + key + u".png"_s, "png");
            setMtime(m_cache + u'/' + key + u".json"_s, ageSecs);
        };
        const QString keep = QString(40, u'1');
        const QString old = QString(40, u'2');
        const QString gone = QString(40, u'3');
        const QString stale = QString(40, u'4');
        entry(keep, existing, kExtractorVersion, 0);
        entry(old, existing, kExtractorVersion, 31 * 86400);
        entry(gone, u"/no/such/file.AppImage"_s, kExtractorVersion, 0);
        entry(stale, existing, kExtractorVersion + 1, 0);
        writeFile(m_cache + u'/' + QString(40, u'5') + u".png"_s, "orphan");
        writeFile(m_cache + u'/' + QString(40, u'6') + u".desktop"_s, "orphan");
        const QString sigNew = QString(40, u'7');
        const QString sigOld = QString(40, u'8');
        for (const QString &key : {keep, old, gone, sigNew, sigOld}) {
            writeFile(m_cache + u'/' + key + u".sig.json"_s, "{}"); // SignatureChecker's files
        }
        setMtime(m_cache + u'/' + keep + u".sig.json"_s, 40 * 86400); // old, but its item is still there
        setMtime(m_cache + u'/' + sigOld + u".sig.json"_s, 31 * 86400);
        writeFile(m_cache + u"/.tmp-"_s + old + u"-deadbeef.png"_s, "leftover");
        setMtime(m_cache + u"/.tmp-"_s + old + u"-deadbeef.png"_s, 2 * 86400);
        writeFile(m_cache + u"/.tmp-"_s + keep + u"-cafebabe.png"_s, "in flight");

        IconProvider p(m_cache, testHome() + u"/no-such-probe"_s);
        p.request(appImage(existing)); // the first request schedules the pruning
        QTRY_VERIFY(!QFile::exists(m_cache + u'/' + old + u".json"_s));
        QTRY_VERIFY(!QFile::exists(m_cache + u'/' + stale + u".png"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + old + u".png"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + gone + u".json"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + stale + u".json"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + QString(40, u'5') + u".png"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + QString(40, u'6') + u".desktop"_s));
        QVERIFY(!QFile::exists(m_cache + u"/.tmp-"_s + old + u"-deadbeef.png"_s));
        QVERIFY(QFile::exists(m_cache + u"/.tmp-"_s + keep + u"-cafebabe.png"_s));
        QVERIFY(QFile::exists(m_cache + u'/' + keep + u".json"_s));
        QVERIFY(QFile::exists(m_cache + u'/' + keep + u".png"_s));
        QVERIFY(QFile::exists(m_cache + u'/' + keep + u".sig.json"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + old + u".sig.json"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + gone + u".sig.json"_s));
        QTRY_VERIFY(!QFile::exists(m_cache + u'/' + sigOld + u".sig.json"_s));
        QVERIFY(QFile::exists(m_cache + u'/' + sigNew + u".sig.json"_s));
    }

    void pruningCap()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.002");
        QDir().mkpath(m_cache);
        const QString existing = newFile();
        const QByteArray body = QJsonDocument(QJsonObject{{u"v"_s, 1}, {u"extractor"_s, kExtractorVersion}, {u"path"_s, existing}})
                                    .toJson(QJsonDocument::Compact);
        QStringList keys;
        for (int i = 0; i < 5003; ++i) {
            const QString key = QString::number(i).rightJustified(40, u'0');
            keys.append(key);
            const QString path = m_cache + u'/' + key + u".json"_s;
            writeFile(path, body);
            setMtime(path, 5003 - i); // key 0 is the oldest
        }
        IconProvider p(m_cache, testHome() + u"/no-such-probe"_s);
        p.request(appImage(existing));
        QTRY_COMPARE_WITH_TIMEOUT(QDir(m_cache).entryList({u"*.json"_s}, QDir::Files).size(), 4000, 20000);
        QVERIFY(!QFile::exists(m_cache + u'/' + keys.at(0) + u".json"_s));
        QVERIFY(!QFile::exists(m_cache + u'/' + keys.at(1002) + u".json"_s));
        QVERIFY(QFile::exists(m_cache + u'/' + keys.at(1003) + u".json"_s));
        QVERIFY(QFile::exists(m_cache + u'/' + keys.constLast() + u".json"_s));
    }

    void fallbackChain()
    {
        IconProvider p(m_cache, m_probe);
        const ToolSnapshot none;
        const QString iconFile = testHome() + u"/icon.png"_s;
        const QString iconUrl = QUrl::fromLocalFile(iconFile).toString();
        ItemInfo info = Test::item(m_tree.write(u"tool.sh"_s, "#!/bin/sh\n", 0755), Kind::Shell);
        info.fallbackIcon = u"kind-fallback"_s;
        info.themeIcon = u"slbtest-meta"_s;
        ExtractedMeta meta;
        meta.iconFile = iconFile;
        meta.desktopIcon = u"slbtest-app"_s;

        // 1. override: a name as is (even if missing from the theme), a readable file as URL
        QCOMPARE(p.iconSource(info, u"no-such-name"_s, &meta, none), u"no-such-name"_s);
        QCOMPARE(p.iconSource(info, iconFile, &meta, none), iconUrl);
        const QString bigFile = m_tree.write(u"big.png"_s, QByteArray(9 * 1024 * 1024, 'x'));
        // unreadable / too large / missing / URL → next step (the extracted icon)
        const QString extractedUrl = QUrl::fromLocalFile(meta.iconFile).toString();
        QCOMPARE(p.iconSource(info, bigFile, &meta, none), extractedUrl);
        QCOMPARE(p.iconSource(info, u"/no/such.png"_s, &meta, none), extractedUrl);
        QCOMPARE(p.iconSource(info, u"https://example.org/x.png"_s, &meta, none), extractedUrl);
        // 2. extracted icon
        QCOMPARE(p.iconSource(info, {}, &meta, none), extractedUrl);
        // 3. metadata icon: a theme name that exists; an absolute path; URLs skipped
        meta.iconFile.clear();
        QCOMPARE(p.iconSource(info, {}, &meta, none), u"slbtest-meta"_s);
        info.themeIcon = iconFile;
        QCOMPARE(p.iconSource(info, {}, &meta, none), iconUrl);
        info.themeIcon = u"http://example.org/icon.png"_s;
        QCOMPARE(p.iconSource(info, {}, &meta, none), u"slbtest-app"_s);
        //    an installed Flatpak: the app id first
        info.themeIcon = u"slbtest-meta"_s;
        info.hints.flatpakAppId = u"org.example.App"_s;
        ToolSnapshot flatpak;
        flatpak.flatpakApps = {u"org.example.App"_s};
        QCOMPARE(p.iconSource(info, {}, &meta, flatpak), u"org.example.App"_s);
        QCOMPARE(p.iconSource(info, {}, &meta, none), u"slbtest-meta"_s); // not installed
        info.hints.flatpakAppId.clear();
        // 4. Icon= of the embedded .desktop
        info.themeIcon = u"missing-from-theme"_s;
        QCOMPARE(p.iconSource(info, {}, &meta, none), u"slbtest-app"_s);
        // 5. MIME icon (the .sh file's icon is in the test theme under either name)
        meta.desktopIcon = u"also-missing"_s;
        const QString shIcon = QMimeDatabase().mimeTypeForFile(info.canonicalPath).iconName();
        QVERIFY2(shIcon == u"application-x-shellscript"_s || shIcon == u"text-x-shellscript"_s, qPrintable(shIcon));
        QCOMPARE(p.iconSource(info, {}, &meta, none), shIcon);
        QCOMPARE(p.iconSource(info, {}, nullptr, none), shIcon);
        // 6. kind fallback (an unknown file type whose MIME icons are missing from the theme)
        ItemInfo plain = Test::item(m_tree.write(u"data.slbunknown"_s, QByteArray(64, '\x01')), Kind::Unknown);
        plain.fallbackIcon = u"kind-fallback"_s;
        QCOMPARE(p.iconSource(plain, {}, nullptr, none), u"kind-fallback"_s);
        // 7. the generic icon; chains
        plain.fallbackIcon.clear();
        QCOMPARE(p.iconSource(plain, {}, nullptr, none), u"application-x-executable"_s);
        ItemInfo chain;
        chain.key = u"chain:1234abcd"_s;
        chain.kind = Kind::Chain;
        QCOMPARE(p.iconSource(chain, {}, nullptr, none), u"media-playlist-play"_s);

        // the theme memo follows a theme change
        ItemInfo later = plain;
        later.themeIcon = u"later"_s;
        QCOMPARE(p.iconSource(later, {}, nullptr, none), u"application-x-executable"_s);
        QIcon::setThemeName(u"slbother"_s);
        QCOMPARE(p.iconSource(later, {}, nullptr, none), u"later"_s);
        QIcon::setThemeName(u"slbtest"_s);
    }

    void iconInstalledLater()
    {
        IconProvider p(m_cache, m_probe);
        ItemInfo info = Test::item(m_tree.write(u"late.slbunknown"_s, QByteArray(64, '\x01')), Kind::Unknown);
        info.fallbackIcon = u"kind-fallback"_s;
        info.themeIcon = u"slbtest-late"_s;
        QCOMPARE(p.iconSource(info, {}, nullptr, {}), u"kind-fallback"_s);
        writeFile(testHome() + u"/icons/slbtest/apps/48/slbtest-late.png"_s, png(48, 48));
        QCOMPARE(p.iconSource(info, {}, nullptr, {}), u"kind-fallback"_s); // remembered
        p.forgetMissingThemeIcons();
        QCOMPARE(p.iconSource(info, {}, nullptr, {}), u"slbtest-late"_s);
    }

    void sharedAccessor()
    {
        IconProvider p(m_cache, m_probe);
        IconProvider::setSharedForTesting(&p);
        QCOMPARE(IconProvider::shared(), &p);
        IconProvider::setSharedForTesting(nullptr);
        IconProvider *shared = IconProvider::shared(); // created lazily, no I/O
        QVERIFY(shared && shared != &p);
        QCOMPARE(shared->parent(), QCoreApplication::instance());
        QCOMPARE(shared->pendingCount(), 0);
    }
};

QTEST_MAIN(TestIconProvider)
#include "tst_iconprovider.moc"
