// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_appimage: inspectAppImage (type 1/2, static vs dynamic runtime, needsLibfuse2, squashfs
// offset and compression, truncated downloads, update information, signed sections),
// extractAppImageMeta (root .desktop, .DirIcon through symlinks, the Icon= fallbacks, the caps of
// 64 KiB and 8 MiB, an unsupported compression), appImageSignedDigest against a digest computed
// independently in the test, and armored signature/key with NUL bytes stripped.
// Mutation loop: 2000 mutations of every fixture.

#include <QBuffer>
#include <QCryptographicHash>
#include <QObject>
#include <QTest>

#include "appimage.h"
#include "formatfixtures.h"

using namespace SLB::Formats;
using namespace SLB::Test::FormatFixtures;
using T = SqfsNode::Type;

namespace
{
struct Dev {
    QBuffer buf;
    explicit Dev(const QByteArray &bytes)
    {
        buf.setData(bytes);
        buf.open(QIODevice::ReadOnly);
    }
};

QByteArray image(const QList<SqfsNode> &nodes, int compression = 1)
{
    return squashfs({.compression = compression, .nodes = nodes});
}

const QByteArray kSig = "-----BEGIN PGP SIGNATURE-----\n\niHUEABYKAB0WIQT=\n=abcd\n-----END PGP SIGNATURE-----\n";
const QByteArray kKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEZ=\n=wxyz\n-----END PGP PUBLIC KEY BLOCK-----\n";
}

class TestAppImage : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void staticRuntime()
    {
        AppImageLayout l;
        const QByteArray bytes = appImage({.squashfs = image(appTree(png(64, 64))), .updateInfo = "gh-releases-zsync|o|r|latest|x.zsync"}, &l);
        Dev d(bytes);
        const AppImageInfo info = inspectAppImage(d.buf);
        QCOMPARE(info.type, 2);
        QCOMPARE(info.runtime, QStringLiteral("static"));
        QCOMPARE(info.squashfsOffset, l.squashfsOffset);
        QCOMPARE(info.compression, 1);
        QVERIFY(!info.truncated);
        QVERIFY(!info.needsLibfuse2); // static runtimes bundle libfuse
        QCOMPARE(info.updateInfo, QStringLiteral("gh-releases-zsync|o|r|latest|x.zsync"));
        QVERIFY(!info.signedSections);
        QCOMPARE(info.sigOffset, l.sigOffset);
        QCOMPARE(info.sigSize, 1024);
        QCOMPARE(info.keyOffset, l.keyOffset);
        QCOMPARE(info.keySize, 8192);
    }

    void dynamicRuntime()
    {
        const QByteArray bytes = appImage({.dynamicRuntime = true, .squashfs = image(appTree(png(16, 16)), 6)});
        Dev d(bytes);
        const AppImageInfo info = inspectAppImage(d.buf);
        QCOMPARE(info.type, 2);
        QCOMPARE(info.runtime, QStringLiteral("dynamic"));
        QVERIFY(info.needsLibfuse2);
        QCOMPARE(info.compression, 6);
        QVERIFY(info.updateInfo.isEmpty());

        // A dynamic runtime without the libfuse.so.2 string.
        QByteArray other = bytes;
        const qsizetype at = other.indexOf("libfuse.so.2");
        QVERIFY(at > 0);
        other[at + 7] = 'X';
        Dev d2(other);
        QVERIFY(!inspectAppImage(d2.buf).needsLibfuse2);
    }

    void type1AndOthers()
    {
        Dev t1(appImage({.type = 1, .squashfs = image(appTree(png(16, 16)))}));
        const AppImageInfo i1 = inspectAppImage(t1.buf);
        QCOMPARE(i1.type, 1);
        QCOMPARE(i1.squashfsOffset, -1);
        QVERIFY(i1.runtime.isEmpty());
        QVERIFY(extractAppImageMeta(t1.buf, i1).icon.isEmpty());

        ElfBuild plain;
        plain.interp = "/lib64/ld-linux-x86-64.so.2";
        plain.pieFlag = true;
        Dev elfDev(elf(plain));
        QCOMPARE(inspectAppImage(elfDev.buf).type, 0);
        Dev text("#!/bin/sh\n");
        QCOMPARE(inspectAppImage(text.buf).type, 0);
        Dev empty(QByteArray{});
        QCOMPARE(inspectAppImage(empty.buf).type, 0);
    }

    void noSquashfs()
    {
        // Something other than "hsqs" after the section table.
        Dev d(appImage({.squashfs = QByteArray(4096, 'Z')}));
        const AppImageInfo info = inspectAppImage(d.buf);
        QCOMPARE(info.type, 2);
        QCOMPARE(info.squashfsOffset, -1);
        const AppImageMeta meta = extractAppImageMeta(d.buf, info);
        QCOMPARE(meta.error, QStringLiteral("not-appimage"));
    }

    void truncated()
    {
        const QByteArray bytes = appImage({.squashfs = image(appTree(png(16, 16)))});
        AppImageLayout l;
        appImage({.squashfs = image(appTree(png(16, 16)))}, &l);
        // Cut inside the squashfs: bytes_used points beyond the end.
        Dev cut(bytes.left(int(l.squashfsOffset) + 200));
        const AppImageInfo a = inspectAppImage(cut.buf);
        QCOMPARE(a.type, 2);
        QCOMPARE(a.squashfsOffset, l.squashfsOffset);
        QVERIFY(a.truncated);
        // Cut inside the runtime: the section table is gone.
        Dev cutRuntime(bytes.left(3000));
        const AppImageInfo b = inspectAppImage(cutRuntime.buf);
        QCOMPARE(b.type, 2);
        QVERIFY(b.truncated);
        QCOMPARE(b.squashfsOffset, -1);
        // Complete file (the image is padded to 4 KiB, bytes_used is smaller): not truncated.
        Dev whole(bytes);
        QVERIFY(!inspectAppImage(whole.buf).truncated);
    }

    void signedSections()
    {
        AppImageLayout l;
        const QByteArray unsignedFile = appImage({.squashfs = image(appTree(png(16, 16)))}, &l);
        QByteArray padded = kSig;
        padded.insert(10, QByteArray(3, '\0')); // stray NULs inside are stripped too
        const QByteArray signedFile = embedSignature(unsignedFile, l, padded, kKey);
        Dev d(signedFile);
        const AppImageInfo info = inspectAppImage(d.buf);
        QVERIFY(info.signedSections);
        QCOMPARE(appImageSignature(d.buf, info), kSig);
        QCOMPARE(appImageKey(d.buf, info), kKey);
        // The digest ignores both sections: equal for the signed and the unsigned file.
        const QString expected = signedDigest(signedFile, l);
        QCOMPARE(expected, QString::fromLatin1(QCryptographicHash::hash(unsignedFile, QCryptographicHash::Sha256).toHex()));
        QCOMPARE(appImageSignedDigest(d.buf, info), expected);
        QCOMPARE(appImageSignedDigest(d.buf, info).size(), 64);
        // One flipped byte in the squashfs changes it.
        QByteArray tampered = signedFile;
        tampered[l.squashfsOffset + 300] = char(tampered[l.squashfsOffset + 300] ^ 1);
        Dev t(tampered);
        QVERIFY(appImageSignedDigest(t.buf, inspectAppImage(t.buf)) != expected);

        Dev u(unsignedFile);
        const AppImageInfo ui = inspectAppImage(u.buf);
        QVERIFY(!ui.signedSections);
        QVERIFY(appImageSignature(u.buf, ui).isEmpty());
        QVERIFY(appImageKey(u.buf, ui).isEmpty());
    }

    void digestOfLargeFile()
    {
        // More than one 1 MiB chunk, with a section straddling nothing special.
        AppImageLayout l;
        QList<SqfsNode> nodes = appTree(png(16, 16));
        nodes.append({"usr/share/big", T::File, noise(7, 3 * 1024 * 1024), {}});
        const QByteArray file = embedSignature(appImage({.squashfs = image(nodes)}, &l), l, kSig, kKey);
        Dev d(file);
        const AppImageInfo info = inspectAppImage(d.buf);
        QCOMPARE(appImageSignedDigest(d.buf, info), signedDigest(file, l));
    }

    void extractMeta()
    {
        const QByteArray icon = png(128, 128);
        Dev d(appImage({.squashfs = image(appTree(icon, appDesktop("My App", true)), 4)}));
        const AppImageInfo info = inspectAppImage(d.buf);
        QCOMPARE(info.compression, 4);
        const AppImageMeta meta = extractAppImageMeta(d.buf, info);
        QVERIFY2(meta.error.isEmpty(), qPrintable(meta.error));
        QCOMPARE(meta.desktopName, QStringLiteral("app.desktop"));
        QCOMPARE(meta.desktopFile, appDesktop("My App", true));
        QCOMPARE(meta.icon, icon); // .DirIcon → app.png
    }

    void dirIconChain()
    {
        // WayVR layout: .DirIcon → app.png → usr/share/icons/hicolor/128x128/apps/app.png.
        const QByteArray icon = png(128, 128, 0xff112233);
        const QList<SqfsNode> nodes{{"app.desktop", T::File, appDesktop(), {}},
                                    {".DirIcon", T::Symlink, {}, "app.png"},
                                    {"app.png", T::Symlink, {}, "usr/share/icons/hicolor/128x128/apps/app.png"},
                                    {"usr/share/icons/hicolor/128x128/apps/app.png", T::File, icon, {}}};
        Dev d(appImage({.squashfs = image(nodes)}));
        QCOMPARE(extractAppImageMeta(d.buf, inspectAppImage(d.buf)).icon, icon);
    }

    void iconFallbacks_data()
    {
        QTest::addColumn<QList<SqfsNode>>("nodes");
        QTest::addColumn<QByteArray>("icon");
        const QByteArray a = png(32, 32, 0xffaa0000);
        const QByteArray b = png(64, 64, 0xff00aa00);
        const QByteArray svg = "<svg xmlns='http://www.w3.org/2000/svg' width='16' height='16'/>";
        QTest::newRow("Icon.png at root") << QList<SqfsNode>{{"app.desktop", T::File, appDesktop(), {}}, {"app.png", T::File, a, {}}} << a;
        QTest::newRow("Icon.svg at root") << QList<SqfsNode>{{"app.desktop", T::File, appDesktop(), {}}, {"app.svg", T::File, svg, {}}} << svg;
        QTest::newRow("largest hicolor") << QList<SqfsNode>{{"app.desktop", T::File, appDesktop(), {}},
                                                           {"usr/share/icons/hicolor/48x48/apps/app.png", T::File, a, {}},
                                                           {"usr/share/icons/hicolor/256x256/apps/app.png", T::File, b, {}}}
                                         << b;
        QTest::newRow("scalable") << QList<SqfsNode>{{"app.desktop", T::File, appDesktop(), {}},
                                                    {"usr/share/icons/hicolor/scalable/apps/app.svg", T::File, svg, {}}}
                                  << svg;
        QTest::newRow("broken .DirIcon falls back") << QList<SqfsNode>{{"app.desktop", T::File, appDesktop(), {}},
                                                                      {".DirIcon", T::Symlink, {}, "/usr/share/pixmaps/evil.png"},
                                                                      {"app.png", T::File, a, {}}}
                                                    << a;
        QTest::newRow("Icon with a path is ignored")
            << QList<SqfsNode>{{"app.desktop", T::File, "[Desktop Entry]\nIcon=usr/../../etc/x\n", {}}, {"app.png", T::File, a, {}}} << QByteArray();
        QTest::newRow("no desktop, no icon") << QList<SqfsNode>{{"AppRun", T::File, "#!/bin/sh\n", {}}} << QByteArray();
    }

    void iconFallbacks()
    {
        QFETCH(QList<SqfsNode>, nodes);
        QFETCH(QByteArray, icon);
        Dev d(appImage({.squashfs = image(nodes)}));
        const AppImageMeta meta = extractAppImageMeta(d.buf, inspectAppImage(d.buf));
        QVERIFY(meta.error.isEmpty());
        QCOMPARE(meta.icon, icon);
    }

    void caps()
    {
        QList<SqfsNode> nodes{{"app.desktop", T::File, "[Desktop Entry]\nName=x\n" + QByteArray(64 * 1024, '#'), {}},
                              {"small.desktop", T::File, appDesktop(), {}},
                              {".DirIcon", T::File, QByteArray(8 * 1024 * 1024 + 1, 'i'), {}}};
        Dev d(appImage({.squashfs = image(nodes)}));
        const AppImageMeta meta = extractAppImageMeta(d.buf, inspectAppImage(d.buf));
        QCOMPARE(meta.desktopName, QStringLiteral("small.desktop")); // the first one is over 64 KiB
        QVERIFY(meta.icon.isEmpty()); // over 8 MiB; Icon=app has no file
        QList<SqfsNode> exact{{".DirIcon", T::File, QByteArray(8 * 1024 * 1024, 'i'), {}}};
        Dev e(appImage({.squashfs = image(exact)}));
        QCOMPARE(extractAppImageMeta(e.buf, inspectAppImage(e.buf)).icon.size(), 8 * 1024 * 1024);
    }

    void unsupportedCompression()
    {
        Dev d(appImage({.squashfs = image(appTree(png(16, 16)), 5)}));
        const AppImageInfo info = inspectAppImage(d.buf);
        QCOMPARE(info.compression, 5);
        const AppImageMeta meta = extractAppImageMeta(d.buf, info);
        QCOMPARE(meta.error, QStringLiteral("unsupported-compression"));
        QVERIFY(meta.icon.isEmpty());
        QVERIFY(meta.desktopFile.isEmpty());
    }

    void mksquashfsAppImage()
    {
        if (!haveMksquashfs()) {
            QSKIP("mksquashfs not installed (squashfs-tools): AppImages with compressed metadata are not tested");
        }
        const QByteArray icon = png(256, 256);
        const std::optional<QByteArray> sq = mksquashfs(appTree(icon), QStringLiteral("zstd"));
        QVERIFY(sq);
        Dev d(appImage({.squashfs = *sq}));
        const AppImageInfo info = inspectAppImage(d.buf);
        QCOMPARE(info.compression, 6);
        QVERIFY(!info.truncated);
        const AppImageMeta meta = extractAppImageMeta(d.buf, info);
        QCOMPARE(meta.icon, icon);
        QCOMPARE(meta.desktopFile, appDesktop());
    }

    void mutationLoop()
    {
        AppImageLayout l;
        const QByteArray base = appImage({.squashfs = image(appTree(png(16, 16)))}, &l);
        const QList<QByteArray> fixtures{base, embedSignature(base, l, kSig, kKey),
                                         appImage({.dynamicRuntime = true, .squashfs = image(appTree(dib(8, 8)), 6), .updateInfo = "zsync|u"})};
        for (const QByteArray &f : fixtures) {
            for (quint32 i = 0; i < 2000; ++i) {
                Dev d(mutate(f, 0xa1000000u + i));
                const AppImageInfo info = inspectAppImage(d.buf);
                QVERIFY(info.updateInfo.size() <= 4096);
                const AppImageMeta meta = extractAppImageMeta(d.buf, info);
                QVERIFY(meta.desktopFile.size() <= 64 * 1024);
                QVERIFY(meta.icon.size() <= 8 * 1024 * 1024);
                QVERIFY(appImageSignature(d.buf, info).size() <= 64 * 1024);
                QVERIFY(appImageKey(d.buf, info).size() <= 64 * 1024);
                if (info.type == 2 && (i % 8) == 0) {
                    const QString digest = appImageSignedDigest(d.buf, info);
                    QVERIFY(digest.isEmpty() || digest.size() == 64);
                }
            }
        }
    }
};

QTEST_GUILESS_MAIN(TestAppImage)
#include "tst_appimage.moc"
