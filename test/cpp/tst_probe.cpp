// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_probe: the built slb-probe ($SLB_TEST_LIBEXEC/slb-probe):
//  * --version prints "slb-probe <version> <extractorVersion>";
//  * extract on AppImage fixtures (static and dynamic runtime, compressed with gzip/xz/zstd) and PE
//    fixtures writes a PNG of at most 256 px, the .desktop (AppImage only), and the JSON with every
//    field, identical on stdout and in <outBase>.json; files are 0600 and created exclusively;
//  * unsupported compression: "error":"unsupported-compression" with exit 0 when unsquashfs is not
//    usable (the PATH stub, or a version below 4.5), and the unsquashfs fallback (stub in script
//    mode serving the files) when it is;
//  * icons in a format other than PNG, JPEG, ICO, XPM and SVG are not decoded, also not inside an SVG;
//    of several equally large images of an .ico the one with the most colours is taken;
//  * the rlimits the probe sets are seen by its child (the unsquashfs stub reads /proc/self/limits);
//  * exit 2 for unsupported kinds, exit 3 for parse errors (no squashfs, an invalid PE, a hostile
//    squashfs with huge declared sizes — within the 10 s limit — a FIFO, a directory), exit 1 for
//    usage errors and an existing output file;
//  * digest: the JSON of a signed fixture (digest computed independently), an unsigned one, exit 3
//    for a file that is not an AppImage; a higher CPU limit for a large signed file.

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

#include <limits>

#include <sys/stat.h>

#include "appimage.h"
#include "formatfixtures.h"
#include "slbglobal.h"

using namespace SLB::Test::FormatFixtures;
using T = SqfsNode::Type;

#if defined(__SANITIZE_ADDRESS__)
#define TST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define TST_ASAN 1
#endif
#endif

namespace
{
struct Run {
    int exitCode = -1;
    QProcess::ExitStatus status = QProcess::CrashExit;
    QByteArray out, err;
    qint64 ms = 0;
};

QSize pngSize(const QByteArray &png)
{
    if (png.size() < 24 || !png.startsWith("\x89PNG")) {
        return {};
    }
    auto be = [&](int off) {
        return (quint32(quint8(png[off])) << 24) | (quint32(quint8(png[off + 1])) << 16) | (quint32(quint8(png[off + 2])) << 8)
            | quint32(quint8(png[off + 3]));
    };
    return QSize(int(be(16)), int(be(20)));
}

QByteArray readAll(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

const QStringList kJsonKeys{QStringLiteral("v"),           QStringLiteral("extractor"),     QStringLiteral("kind"),     QStringLiteral("name"),
                            QStringLiteral("comment"),     QStringLiteral("version"),       QStringLiteral("terminal"), QStringLiteral("icon"),
                            QStringLiteral("iconSize"),    QStringLiteral("desktop"),       QStringLiteral("updateInfo"),
                            QStringLiteral("compression"), QStringLiteral("truncated"),     QStringLiteral("runtime"),
                            QStringLiteral("needsLibfuse2"), QStringLiteral("peSubsystem"), QStringLiteral("error")};
}

class TestProbe : public QObject
{
    Q_OBJECT

    QString m_probe;
    std::unique_ptr<QTemporaryDir> m_dir;

    QString write(const QString &name, const QByteArray &bytes)
    {
        const QString path = m_dir->filePath(name);
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate) || f.write(bytes) != bytes.size()) {
            qFatal("cannot write %s", qPrintable(path));
        }
        return path;
    }

    Run run(const QStringList &args, const QProcessEnvironment &extra = {})
    {
        QProcess p;
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        for (const QString &k : extra.keys()) {
            env.insert(k, extra.value(k));
        }
        env.insert(QStringLiteral("QT_QPA_PLATFORM"), QStringLiteral("offscreen"));
        p.setProcessEnvironment(env);
        QElapsedTimer t;
        t.start();
        p.start(m_probe, args);
        Run r;
        if (!p.waitForFinished(30000)) {
            p.kill();
            p.waitForFinished();
        }
        r.ms = t.elapsed();
        r.exitCode = p.exitCode();
        r.status = p.exitStatus();
        r.out = p.readAllStandardOutput();
        r.err = p.readAllStandardError();
        return r;
    }

    QJsonObject extractOk(const QString &file, const QString &outBase, const QProcessEnvironment &env = {})
    {
        const Run r = run({QStringLiteral("extract"), file, outBase}, env);
        if (r.status != QProcess::NormalExit || r.exitCode != 0) {
            qWarning("probe failed: exit %d: %s", r.exitCode, r.err.constData());
            return {};
        }
        const QByteArray json = readAll(outBase + QStringLiteral(".json"));
        if (json != r.out) {
            qWarning("stdout differs from the .json file");
            return {};
        }
        const QJsonObject o = QJsonDocument::fromJson(json).object();
        for (const QString &k : kJsonKeys) {
            if (!o.contains(k)) {
                qWarning("JSON lacks %s", qPrintable(k));
                return {};
            }
        }
        if (o.size() != kJsonKeys.size()) {
            qWarning("JSON has extra keys");
            return {};
        }
        return o;
    }

    QString unsquashfsScript(const QString &version, const QMap<QString, QByteArray> &files)
    {
        const QString served = m_dir->filePath(QStringLiteral("served"));
        QDir().mkpath(served);
        QByteArray listing = "squashfs-root\n";
        for (auto it = files.cbegin(); it != files.cend(); ++it) {
            QFile f(served + QLatin1Char('/') + it.key());
            if (!f.open(QIODevice::WriteOnly) || f.write(it.value()) != it.value().size()) {
                qFatal("cannot write %s", qPrintable(f.fileName()));
            }
            listing += "squashfs-root/" + it.key().toUtf8() + "\n";
        }
        listing += "squashfs-root/usr\nsquashfs-root/usr/bin\nsquashfs-root/usr/bin/app\n";
        write(QStringLiteral("listing.txt"), listing);
        const QString script = write(QStringLiteral("unsquashfs.sh"),
                                     "#!/bin/sh\n"
                                     "cat /proc/self/limits > '"
                                         + m_dir->filePath(QStringLiteral("limits")).toUtf8()
                                         + "'\n"
                                           "case $1 in\n"
                                           "-version) echo 'unsquashfs version "
                                         + version.toUtf8()
                                         + " (2023/03/25)'; echo 'copyright'; exit 1 ;;\n" // the real tool exits 1 here
                                           "-p) [ \"$2\" = 1 ] || exit 7; shift 2 ;;\n"
                                           "*) exit 9 ;;\n"
                                           "esac\n"
                                           "case $1 in -o) shift 2 ;; *) exit 9 ;; esac\n"
                                           "case $1 in\n"
                                           "-l) cat '"
                                         + m_dir->filePath(QStringLiteral("listing.txt")).toUtf8()
                                         + "' ;;\n"
                                           "-cat) cat '"
                                         + served.toUtf8()
                                         + "'/\"$3\" ;;\n"
                                           "*) exit 8 ;;\n"
                                           "esac\n");
        QFile::setPermissions(script, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        return script;
    }

private Q_SLOTS:
    void initTestCase()
    {
        m_probe = qEnvironmentVariable("SLB_TEST_LIBEXEC") + QStringLiteral("/slb-probe");
        QVERIFY2(QFileInfo(m_probe).isExecutable(), qPrintable(m_probe));
        m_dir = std::make_unique<QTemporaryDir>();
        QVERIFY(m_dir->isValid());
    }

    void version()
    {
        const Run r = run({QStringLiteral("--version")});
        QCOMPARE(r.exitCode, 0);
        QCOMPARE(r.out, QByteArray("slb-probe " SLB_VERSION_STRING " ") + QByteArray::number(SLB::kExtractorVersion) + "\n");
    }

    void usage()
    {
        QCOMPARE(run({}).exitCode, 1);
        QCOMPARE(run({QStringLiteral("extract"), QStringLiteral("/x")}).exitCode, 1);
        QCOMPARE(run({QStringLiteral("frobnicate"), QStringLiteral("/x")}).exitCode, 1);
        QCOMPARE(run({QStringLiteral("digest")}).exitCode, 1);
    }

    void extractAppImage_data()
    {
        QTest::addColumn<int>("compression");
        QTest::addColumn<bool>("dynamic");
        QTest::addColumn<QString>("name");
        QTest::newRow("gzip static") << 1 << false << "gzip";
        QTest::newRow("xz dynamic") << 4 << true << "xz";
        QTest::newRow("zstd static") << 6 << false << "zstd";
    }

    void extractAppImage()
    {
        QFETCH(int, compression);
        QFETCH(bool, dynamic);
        QFETCH(QString, name);
        const QByteArray desktop = appDesktop("Probe App", true);
        const QString file = write(QStringLiteral("app-%1.AppImage").arg(name),
                                   appImage({.dynamicRuntime = dynamic,
                                             .squashfs = squashfs({.compression = compression, .nodes = appTree(png(512, 300), desktop)}),
                                             .updateInfo = "zsync|https://example.invalid/app.zsync"}));
        const QString outBase = m_dir->filePath(QStringLiteral("out-") + name);
        const QJsonObject o = extractOk(file, outBase);
        QVERIFY(!o.isEmpty());
        QCOMPARE(o.value(QStringLiteral("v")).toInt(), 1);
        QCOMPARE(o.value(QStringLiteral("extractor")).toInt(), SLB::kExtractorVersion);
        QCOMPARE(o.value(QStringLiteral("kind")).toString(), QStringLiteral("appimage"));
        QCOMPARE(o.value(QStringLiteral("name")).toString(), QStringLiteral("Probe App"));
        QCOMPARE(o.value(QStringLiteral("comment")).toString(), QStringLiteral("A test application"));
        QCOMPARE(o.value(QStringLiteral("version")).toString(), QStringLiteral("1.2.3"));
        QCOMPARE(o.value(QStringLiteral("terminal")).toBool(), true);
        QCOMPARE(o.value(QStringLiteral("icon")).toBool(), true);
        QCOMPARE(o.value(QStringLiteral("iconSize")).toInt(), 256);
        QCOMPARE(o.value(QStringLiteral("desktop")).toBool(), true);
        QCOMPARE(o.value(QStringLiteral("updateInfo")).toString(), QStringLiteral("zsync|https://example.invalid/app.zsync"));
        QCOMPARE(o.value(QStringLiteral("compression")).toString(), name);
        QCOMPARE(o.value(QStringLiteral("truncated")).toBool(), false);
        QCOMPARE(o.value(QStringLiteral("runtime")).toString(), dynamic ? QStringLiteral("dynamic") : QStringLiteral("static"));
        QCOMPARE(o.value(QStringLiteral("needsLibfuse2")).toBool(), dynamic);
        QCOMPARE(o.value(QStringLiteral("peSubsystem")).toString(), QString());
        QCOMPARE(o.value(QStringLiteral("error")).toString(), QString());
        const QByteArray pngBytes = readAll(outBase + QStringLiteral(".png"));
        QCOMPARE(pngSize(pngBytes), QSize(256, 150)); // 512×300 scaled to fit 256, aspect kept
        QCOMPARE(readAll(outBase + QStringLiteral(".desktop")), desktop);
        for (const char *ext : {".png", ".desktop", ".json"}) {
            struct stat st{};
            QCOMPARE(::stat(QFile::encodeName(outBase + QLatin1String(ext)).constData(), &st), 0);
            QCOMPARE(int(st.st_mode & 07777), 0600);
        }
    }

    void smallIconKeptAndSvg()
    {
        const QString file = write(QStringLiteral("small.AppImage"), appImage({.squashfs = squashfs({.nodes = appTree(png(32, 48))})}));
        const QString outBase = m_dir->filePath(QStringLiteral("out-small"));
        const QJsonObject o = extractOk(file, outBase);
        QCOMPARE(o.value(QStringLiteral("iconSize")).toInt(), 48);
        QCOMPARE(pngSize(readAll(outBase + QStringLiteral(".png"))), QSize(32, 48));

        const QByteArray svg = "<svg xmlns='http://www.w3.org/2000/svg' width='64' height='32'><rect width='64' height='32' fill='red'/></svg>";
        const QString svgFile = write(QStringLiteral("svg.AppImage"), appImage({.squashfs = squashfs({.nodes = appTree(svg)})}));
        const QString svgBase = m_dir->filePath(QStringLiteral("out-svg"));
        const QJsonObject s = extractOk(svgFile, svgBase);
        QVERIFY(!s.isEmpty());
        if (!s.value(QStringLiteral("icon")).toBool()) {
            QSKIP("the Qt SVG image plugin (qt6-qtsvg) is not installed");
        }
        QCOMPARE(pngSize(readAll(svgBase + QStringLiteral(".png"))), QSize(256, 128));
    }

    void otherImageFormatsRefused()
    {
        // GIF stands for every image plugin that may be installed (EPS starts Ghostscript).
        const QByteArray gif = QByteArray::fromBase64("R0lGODlhAQABAIAAAP8AAP///ywAAAAAAQABAAACAkQBADs="); // one red pixel
        auto iconOf = [this](const QString &name, const QByteArray &icon) {
            const QString outBase = m_dir->filePath(QStringLiteral("out-") + name);
            extractOk(write(name + QStringLiteral(".AppImage"), appImage({.squashfs = squashfs({.nodes = appTree(icon)})})), outBase);
            return readAll(outBase + QStringLiteral(".png"));
        };
        QVERIFY(iconOf(QStringLiteral("gif"), gif).isEmpty());
        const QByteArray start = "<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' width='64' height='64'>"
                                 "<rect width='32' height='32' fill='blue'/>";
        const QByteArray plain = iconOf(QStringLiteral("svg-plain"), start + "</svg>");
        if (plain.isEmpty()) {
            QSKIP("the Qt SVG image plugin (qt6-qtsvg) is not installed");
        }
        auto embedded = [&start](const char *type, const QByteArray &image) {
            return start + "<image width='64' height='64' xlink:href='data:image/" + type + ";base64," + image.toBase64() + "'/></svg>";
        };
        QVERIFY(iconOf(QStringLiteral("svg-png"), embedded("png", png(8, 8))) != plain); // an embedded PNG is drawn
        QCOMPARE(iconOf(QStringLiteral("svg-gif"), embedded("gif", gif)), plain); // a GIF is not
    }

    void jpegAndXpm()
    {
        const QByteArray xpm = "/* XPM */\nstatic char *x[] = {\n\"2 2 1 1\",\n\"a c #ff0000\",\n\"aa\",\n\"aa\"};\n";
        const QJsonObject x = extractOk(write(QStringLiteral("xpm.AppImage"), appImage({.squashfs = squashfs({.nodes = appTree(xpm)})})), m_dir->filePath(QStringLiteral("out-xpm")));
        QCOMPARE(x.value(QStringLiteral("iconSize")).toInt(), 2);
        const QByteArray jpeg = QByteArray::fromBase64(
            "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAFA3PEY8MlBGQUZaVVBfeMiCeG5uePWvuZHI////////////////////////////////////////////////////wAALCAAIAAgBAREA"
            "/8QAFAABAAAAAAAAAAAAAAAAAAAAAP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AP//Z");
        const QJsonObject j = extractOk(write(QStringLiteral("jpeg.AppImage"), appImage({.squashfs = squashfs({.nodes = appTree(jpeg)})})), m_dir->filePath(QStringLiteral("out-jpeg")));
        QCOMPARE(j.value(QStringLiteral("iconSize")).toInt(), 8);
    }

    void noIconNoDesktop()
    {
        const QString file =
            write(QStringLiteral("bare.AppImage"), appImage({.squashfs = squashfs({.nodes = {{"AppRun", T::File, "#!/bin/sh\n", {}}, {".DirIcon", T::File, "not an image", {}}}})}));
        const QString outBase = m_dir->filePath(QStringLiteral("out-bare"));
        const QJsonObject o = extractOk(file, outBase);
        QCOMPARE(o.value(QStringLiteral("icon")).toBool(), false);
        QCOMPARE(o.value(QStringLiteral("iconSize")).toInt(), 0);
        QCOMPARE(o.value(QStringLiteral("desktop")).toBool(), false);
        QVERIFY(!QFile::exists(outBase + QStringLiteral(".png")));
        QVERIFY(!QFile::exists(outBase + QStringLiteral(".desktop")));
    }

    void truncatedAppImage()
    {
        AppImageLayout l;
        const QByteArray full = appImage({.squashfs = squashfs({.fragments = false, .nodes = appTree(png(16, 16)) + QList<SqfsNode>{{"pad", T::File, noise(1, 20000), {}}}})}, &l);
        // Drop the last 4 KiB padding block and some more: bytes_used now exceeds the file.
        const QString file = write(QStringLiteral("cut.AppImage"), full.left(full.size() - 6000));
        const Run r = run({QStringLiteral("extract"), file, m_dir->filePath(QStringLiteral("out-cut"))});
        // The tables lie after the data, so they are gone too: a parse error. truncated is reported by
        // FileClassifier from inspectAppImage; the probe only says it cannot read the image.
        QCOMPARE(r.exitCode, 3);
    }

    void unsupportedCompressionWithoutUnsquashfs()
    {
        const QString file = write(QStringLiteral("lz4.AppImage"), appImage({.squashfs = squashfs({.compression = 5, .nodes = appTree(png(16, 16))})}));
        // The PATH stub of unsquashfs prints nothing (no version): not usable.
        const QString outBase = m_dir->filePath(QStringLiteral("out-lz4"));
        const QJsonObject o = extractOk(file, outBase);
        QCOMPARE(o.value(QStringLiteral("error")).toString(), QStringLiteral("unsupported-compression"));
        QCOMPARE(o.value(QStringLiteral("compression")).toString(), QStringLiteral("lz4"));
        QCOMPARE(o.value(QStringLiteral("icon")).toBool(), false);
        QCOMPARE(o.value(QStringLiteral("desktop")).toBool(), false);
        // unsquashfs 4.4 has no -cat: not used either.
        QProcessEnvironment env;
        env.insert(QStringLiteral("SLB_STUB_UNSQUASHFS"), QStringLiteral("script:") + unsquashfsScript(QStringLiteral("4.4"), {}));
        const QString outBase2 = m_dir->filePath(QStringLiteral("out-lz4-old"));
        QCOMPARE(extractOk(file, outBase2, env).value(QStringLiteral("error")).toString(), QStringLiteral("unsupported-compression"));
    }

    void unsquashfsFallbackAndLimits()
    {
        const QByteArray icon = png(300, 300);
        const QByteArray desktop = appDesktop("Fallback");
        const QString file = write(QStringLiteral("lzo.AppImage"), appImage({.squashfs = squashfs({.compression = 3, .nodes = appTree(icon, desktop)})}));
        QProcessEnvironment env;
        env.insert(QStringLiteral("SLB_STUB_UNSQUASHFS"),
                   QStringLiteral("script:")
                       + unsquashfsScript(QStringLiteral("4.6.1"), {{QStringLiteral(".DirIcon"), icon}, {QStringLiteral("app.desktop"), desktop}}));
        const QString outBase = m_dir->filePath(QStringLiteral("out-lzo"));
        const QJsonObject o = extractOk(file, outBase, env);
        QCOMPARE(o.value(QStringLiteral("error")).toString(), QString());
        QCOMPARE(o.value(QStringLiteral("compression")).toString(), QStringLiteral("lzo"));
        QCOMPARE(o.value(QStringLiteral("name")).toString(), QStringLiteral("Fallback"));
        QCOMPARE(o.value(QStringLiteral("iconSize")).toInt(), 256);
        QCOMPARE(readAll(outBase + QStringLiteral(".desktop")), desktop);

        // The limits the probe set are inherited by its child.
        const QString limits = QString::fromUtf8(readAll(m_dir->filePath(QStringLiteral("limits"))));
        const QRegularExpression cpu(QStringLiteral("Max cpu time\\s+10\\s+10\\s+seconds"));
        QVERIFY2(cpu.match(limits).hasMatch(), qPrintable(limits));
#if !defined(TST_ASAN)
        const QRegularExpression as(QStringLiteral("Max address space\\s+1073741824\\s+1073741824\\s+bytes"));
        QVERIFY2(as.match(limits).hasMatch(), qPrintable(limits));
#endif
    }

    void realUnsquashfsFallback()
    {
        // The real unsquashfs, under the probe's rlimits (it inherits RLIMIT_AS = 1 GiB).
        const QString tool = QStandardPaths::findExecutable(QStringLiteral("unsquashfs"), {QStringLiteral("/usr/bin"), QStringLiteral("/usr/sbin")});
        if (tool.isEmpty() || !haveMksquashfs()) {
            QSKIP("squashfs-tools (mksquashfs, unsquashfs) not installed: the real unsquashfs fallback is not tested");
        }
        const QByteArray icon = png(300, 200);
        const QByteArray desktop = appDesktop("Real Fallback");
        std::optional<QByteArray> sq = mksquashfs(appTree(icon, desktop), QStringLiteral("lz4"));
        if (!sq) {
            sq = mksquashfs(appTree(icon, desktop), QStringLiteral("lzo"));
        }
        if (!sq) {
            QSKIP("mksquashfs supports neither lz4 nor lzo: the real unsquashfs fallback is not tested");
        }
        const QString file = write(QStringLiteral("real-fallback.AppImage"), appImage({.squashfs = *sq}));
        QProcessEnvironment env;
        env.insert(QStringLiteral("SLB_STUB_UNSQUASHFS"), QStringLiteral("script:") + tool);
        const QString outBase = m_dir->filePath(QStringLiteral("out-real-fallback"));
        const QJsonObject o = extractOk(file, outBase, env);
        QCOMPARE(o.value(QStringLiteral("error")).toString(), QString());
        QCOMPARE(o.value(QStringLiteral("name")).toString(), QStringLiteral("Real Fallback"));
        QCOMPARE(o.value(QStringLiteral("iconSize")).toInt(), 256);
        QCOMPARE(pngSize(readAll(outBase + QStringLiteral(".png"))), QSize(256, 170)); // 200 × 256 / 300, rounded down by Qt
        QCOMPARE(readAll(outBase + QStringLiteral(".desktop")), desktop);
    }

    void extractPe()
    {
        const QList<IconImage> group{{16, 16, 32, png(16, 16)}, {48, 48, 32, png(48, 48)}, {32, 32, 32, dib(32, 32)}};
        const QString file = write(QStringLiteral("app.exe"), pe({.subsystem = 3, .groups = {group}}));
        const QString outBase = m_dir->filePath(QStringLiteral("out-exe"));
        const QJsonObject o = extractOk(file, outBase);
        QCOMPARE(o.value(QStringLiteral("kind")).toString(), QStringLiteral("exe"));
        QCOMPARE(o.value(QStringLiteral("peSubsystem")).toString(), QStringLiteral("console"));
        QCOMPARE(o.value(QStringLiteral("icon")).toBool(), true);
        QCOMPARE(o.value(QStringLiteral("iconSize")).toInt(), 48); // the largest image of the group
        QCOMPARE(o.value(QStringLiteral("desktop")).toBool(), false);
        QCOMPARE(pngSize(readAll(outBase + QStringLiteral(".png"))), QSize(48, 48));
        QVERIFY(!QFile::exists(outBase + QStringLiteral(".desktop")));

        const QString dibOnly = write(QStringLiteral("dib.exe"), pe({.groups = {{{32, 32, 32, dib(32, 32)}}}}));
        const QJsonObject d = extractOk(dibOnly, m_dir->filePath(QStringLiteral("out-dib")));
        QCOMPARE(d.value(QStringLiteral("peSubsystem")).toString(), QStringLiteral("gui"));
        QCOMPARE(d.value(QStringLiteral("iconSize")).toInt(), 32);

        // The largest size in 16 colours, 256 colours and 32 bits: the last one, in either order.
        const QByteArray red = png(48, 48, 0xffff0000), green = png(48, 48, 0xff00ff00), blue = png(48, 48, 0xff0000ff);
        auto iconOf = [this](const QString &name, const QList<IconImage> &images) {
            const QString base = m_dir->filePath(QStringLiteral("out-") + name);
            extractOk(write(name + QStringLiteral(".exe"), pe({.groups = {images}})), base);
            return readAll(base + QStringLiteral(".png"));
        };
        const QByteArray expected = iconOf(QStringLiteral("only32"), {{48, 48, 32, blue}});
        QVERIFY(!expected.isEmpty());
        QCOMPARE(iconOf(QStringLiteral("rising"), {{48, 48, 4, red}, {16, 16, 4, png(16, 16)}, {48, 48, 8, green}, {48, 48, 32, blue}, {16, 16, 32, png(16, 16)}}), expected);
        QCOMPARE(iconOf(QStringLiteral("falling"), {{48, 48, 32, blue}, {48, 48, 8, green}, {48, 48, 4, red}}), expected);

        const QString noIcon = write(QStringLiteral("plain.exe"), pe({}));
        const QString outPlain = m_dir->filePath(QStringLiteral("out-plain"));
        const QJsonObject n = extractOk(noIcon, outPlain);
        QCOMPARE(n.value(QStringLiteral("icon")).toBool(), false);
        QVERIFY(!QFile::exists(outPlain + QStringLiteral(".png")));
    }

    void unsupportedKinds()
    {
        ElfBuild plain;
        plain.interp = "/lib64/ld-linux-x86-64.so.2";
        plain.pieFlag = true;
        for (const QByteArray &bytes : {QByteArray("#!/bin/sh\necho hi\n"), elf(plain), appImage({.type = 1, .squashfs = squashfs({.nodes = appTree(png(8, 8))})}),
                                        QByteArray()}) {
            const QString file = write(QStringLiteral("unsupported"), bytes);
            const QString outBase = m_dir->filePath(QStringLiteral("out-unsupported"));
            const Run r = run({QStringLiteral("extract"), file, outBase});
            QCOMPARE(r.exitCode, 2);
            QVERIFY(!QFile::exists(outBase + QStringLiteral(".json")));
        }
    }

    void parseErrors()
    {
        QByteArray badPe = pe({});
        badPe[0x80] = 'X';
        const QByteArray noSquashfs = appImage({.squashfs = QByteArray(8192, 'Z')});
        SqfsLayout l;
        QByteArray image = squashfs({.nodes = appTree(png(8, 8))}, &l);
        setU16(image, l.inodeTable + 2 + 24, 0xFFFF); // the root directory declares a huge listing
        setU64(image, 40, 0xFFFFFFFFFFull); // and bytes_used is far beyond the file
        const QByteArray hostile = appImage({.squashfs = image});
        for (const QByteArray &bytes : {badPe, noSquashfs, hostile}) {
            const QString file = write(QStringLiteral("broken"), bytes);
            const Run r = run({QStringLiteral("extract"), file, m_dir->filePath(QStringLiteral("out-broken"))});
            QCOMPARE(r.status, QProcess::NormalExit);
            QCOMPARE(r.exitCode, 3);
            QVERIFY(r.ms < 10000);
        }
        // Not a regular file: a FIFO does not block, a directory, a missing file.
        const QString fifo = m_dir->filePath(QStringLiteral("fifo"));
        QCOMPARE(::mkfifo(QFile::encodeName(fifo).constData(), 0600), 0);
        const Run f = run({QStringLiteral("extract"), fifo, m_dir->filePath(QStringLiteral("out-fifo"))});
        QCOMPARE(f.exitCode, 3);
        QVERIFY(f.ms < 5000);
        QCOMPARE(run({QStringLiteral("extract"), m_dir->path(), m_dir->filePath(QStringLiteral("out-dir"))}).exitCode, 3);
        QCOMPARE(run({QStringLiteral("extract"), m_dir->filePath(QStringLiteral("missing")), m_dir->filePath(QStringLiteral("out-m"))}).exitCode, 3);
        QCOMPARE(run({QStringLiteral("digest"), fifo}).exitCode, 3);
    }

    void existingOutputRefused()
    {
        const QString file = write(QStringLiteral("again.exe"), pe({.groups = {{{16, 16, 32, png(16, 16)}}}}));
        const QString outBase = m_dir->filePath(QStringLiteral("out-again"));
        write(QStringLiteral("out-again.png"), "planted");
        const Run r = run({QStringLiteral("extract"), file, outBase});
        QCOMPARE(r.exitCode, 1);
        QCOMPARE(readAll(outBase + QStringLiteral(".png")), QByteArray("planted"));
        // A symlink planted at the output name is not followed.
        const QString target = m_dir->filePath(QStringLiteral("victim"));
        write(QStringLiteral("victim"), "keep");
        const QString outLink = m_dir->filePath(QStringLiteral("out-link"));
        QVERIFY(QFile::link(target, outLink + QStringLiteral(".json")));
        QCOMPARE(run({QStringLiteral("extract"), write(QStringLiteral("plain2.exe"), pe({})), outLink}).exitCode, 1);
        QCOMPARE(readAll(target), QByteArray("keep"));
    }

    void digestSigned()
    {
        AppImageLayout l;
        const QByteArray base = appImage({.squashfs = squashfs({.nodes = appTree(png(16, 16))})}, &l);
        const QByteArray sig = "-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n";
        const QByteArray key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\ndef\n-----END PGP PUBLIC KEY BLOCK-----\n";
        const QByteArray signedFile = embedSignature(base, l, sig, key);
        const Run r = run({QStringLiteral("digest"), write(QStringLiteral("signed.AppImage"), signedFile)});
        QCOMPARE(r.exitCode, 0);
        const QJsonObject o = QJsonDocument::fromJson(r.out).object();
        QCOMPARE(o.value(QStringLiteral("signed")).toBool(), true);
        QCOMPARE(o.value(QStringLiteral("digest")).toString(), signedDigest(signedFile, l));
        QCOMPARE(o.value(QStringLiteral("signature")).toString(), QString::fromLatin1(sig));
        QCOMPARE(o.value(QStringLiteral("key")).toString(), QString::fromLatin1(key));

        const Run u = run({QStringLiteral("digest"), write(QStringLiteral("unsigned.AppImage"), base)});
        QCOMPARE(u.exitCode, 0);
        const QJsonObject uo = QJsonDocument::fromJson(u.out).object();
        QCOMPARE(uo.value(QStringLiteral("signed")).toBool(), false);
        QVERIFY(uo.contains(QStringLiteral("digest")) && uo.contains(QStringLiteral("signature")) && uo.contains(QStringLiteral("key")));

        QCOMPARE(run({QStringLiteral("digest"), write(QStringLiteral("x.exe"), pe({}))}).exitCode, 3);
        QCOMPARE(run({QStringLiteral("digest"), write(QStringLiteral("t1.AppImage"), appImage({.type = 1}))}).exitCode, 3);
    }

    void digestTime()
    {
        using SLB::Formats::appImageDigestSeconds;
        QCOMPARE(appImageDigestSeconds(0), 10);
        QCOMPARE(appImageDigestSeconds(100'000), 10);
        QCOMPARE(appImageDigestSeconds(2'000'000'000), 110);
        QCOMPARE(appImageDigestSeconds(std::numeric_limits<qint64>::max()), 300);

        // A signed file of 8 GB (sparse, so it takes no space): the probe raises its CPU limit to 300 s.
        AppImageLayout l;
        const QByteArray base = appImage({.squashfs = squashfs({.nodes = appTree(png(16, 16))})}, &l);
        const QString file = write(QStringLiteral("large.AppImage"), embedSignature(base, l, "sig", "key"));
        QVERIFY(QFile::resize(file, 8'000'000'000));
        QProcess p;
        p.start(m_probe, {QStringLiteral("digest"), file});
        QVERIFY(p.waitForStarted());
        const QRegularExpression cpu(QStringLiteral("Max cpu time\\s+300\\s+300\\s+seconds"));
        const QString limits = QStringLiteral("/proc/%1/limits").arg(p.processId());
        const bool raised = QTest::qWaitFor([&] {
            return cpu.match(QString::fromUtf8(readAll(limits))).hasMatch();
        }, 5000);
        p.kill();
        QVERIFY(p.waitForFinished());
        QFile::remove(file);
        QVERIFY(raised);
    }
};

QTEST_GUILESS_MAIN(TestProbe)
#include "tst_probe.moc"
