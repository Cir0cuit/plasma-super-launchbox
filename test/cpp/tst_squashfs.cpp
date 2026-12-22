// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_squashfs: SquashfsReader over images written by the fixture writer (uncompressed metadata;
// data gzip/xz/zstd; with and without fragments; multi-block files) and over images made by the
// real mksquashfs (compressed metadata, default 128 KiB blocks; skipped with the reason when
// mksquashfs is not installed): root listing, file reads, symlink rules (relative links followed,
// absolute links and ".." escapes refused, 16 hops), maxBytes, "unsupported-compression" (lz4, lzo,
// lzma), a damaged superblock and inode table, an offset inside a larger device. Mutation loop:
// 2000 mutations of every fixture.

#include <QBuffer>
#include <QObject>
#include <QTest>

#include "formatfixtures.h"
#include "squashfs.h"

using namespace SLB::Formats;
using namespace SLB::Test::FormatFixtures;
using T = SqfsNode::Type;

namespace
{
QByteArray pattern(int size, int seed = 0)
{
    QByteArray out(size, '\0');
    for (int i = 0; i < size; ++i) {
        out[i] = char('a' + (i * 7 + seed) % 26);
    }
    return out;
}

QList<SqfsNode> tree()
{
    return {
        {"hello.txt", T::File, "hello world\n", {}},
        {"empty", T::File, {}, {}},
        {"big.bin", T::File, pattern(20000), {}},
        {"exact.bin", T::File, pattern(8192, 3), {}},
        {"dir/sub/deep.txt", T::File, "deep\n", {}},
        {"dir/up", T::Symlink, {}, "../hello.txt"},
        {"dir/sub/twice", T::Symlink, {}, "../../dir/up"},
        {"link", T::Symlink, {}, "dir/sub/deep.txt"},
        {"dirlink", T::Symlink, {}, "dir/sub"},
        {"abs", T::Symlink, {}, "/etc/passwd"},
        {"escape", T::Symlink, {}, "../outside"},
        {"dir/escape2", T::Symlink, {}, "../../x"},
        {"loop1", T::Symlink, {}, "loop2"},
        {"loop2", T::Symlink, {}, "loop1"},
        {"emptydir", T::Dir, {}, {}},
    };
}

/// A chain of n relative links ending at hello.txt: c0 → c1 → … → c(n-1) → hello.txt.
QList<SqfsNode> chain(int n)
{
    QList<SqfsNode> nodes{{"hello.txt", T::File, "hi", {}}};
    for (int i = 0; i < n; ++i) {
        nodes.append({"c" + QByteArray::number(i), T::Symlink, {}, i + 1 < n ? "c" + QByteArray::number(i + 1) : QByteArray("hello.txt")});
    }
    return nodes;
}

struct Image {
    QBuffer buf;
    explicit Image(const QByteArray &bytes)
    {
        buf.setData(bytes);
        buf.open(QIODevice::ReadOnly);
    }
};
}

class TestSquashfs : public QObject
{
    Q_OBJECT

    void checkTree(const QByteArray &bytes, int compression)
    {
        Image img(bytes);
        SquashfsReader r(img.buf, 0);
        QVERIFY2(r.open(), qPrintable(r.error()));
        QCOMPARE(r.compression(), compression);
        QVERIFY(r.bytesUsed() <= quint64(bytes.size()));
        const QStringList root = r.listRoot();
        QCOMPARE(root, QStringList({QStringLiteral("abs"), QStringLiteral("big.bin"), QStringLiteral("dir"), QStringLiteral("dirlink"),
                                    QStringLiteral("empty"), QStringLiteral("emptydir"), QStringLiteral("escape"), QStringLiteral("exact.bin"),
                                    QStringLiteral("hello.txt"), QStringLiteral("link"), QStringLiteral("loop1"), QStringLiteral("loop2")}));
        QCOMPARE(r.readFile(QStringLiteral("hello.txt"), 1024), QByteArray("hello world\n"));
        QCOMPARE(r.readFile(QStringLiteral("/hello.txt"), 1024), QByteArray("hello world\n"));
        QCOMPARE(r.readFile(QStringLiteral("big.bin"), 1 << 20), pattern(20000));
        QCOMPARE(r.readFile(QStringLiteral("exact.bin"), 1 << 20), pattern(8192, 3));
        QCOMPARE(r.readFile(QStringLiteral("dir/sub/deep.txt"), 1024), QByteArray("deep\n"));
        QVERIFY(r.readFile(QStringLiteral("empty"), 1024).isEmpty());
        QVERIFY(r.error().isEmpty());
        // Relative symlinks, also through directories and with "..".
        QCOMPARE(r.readFile(QStringLiteral("link"), 1024), QByteArray("deep\n"));
        QCOMPARE(r.readFile(QStringLiteral("dir/up"), 1024), QByteArray("hello world\n"));
        QCOMPARE(r.readFile(QStringLiteral("dir/sub/twice"), 1024), QByteArray("hello world\n"));
        QCOMPARE(r.readFile(QStringLiteral("dirlink/deep.txt"), 1024), QByteArray("deep\n"));
        QCOMPARE(r.readFile(QStringLiteral("dir/sub/../../hello.txt"), 1024), QByteArray("hello world\n"));
        // Refusals.
        QVERIFY(r.readFile(QStringLiteral("abs"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("absolute-symlink"));
        QVERIFY(r.readFile(QStringLiteral("escape"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("symlink-escape"));
        QVERIFY(r.readFile(QStringLiteral("dir/escape2"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("symlink-escape"));
        QVERIFY(r.readFile(QStringLiteral("../hello.txt"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("symlink-escape"));
        QVERIFY(r.readFile(QStringLiteral("loop1"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("symlink-loop"));
        QVERIFY(r.readFile(QStringLiteral("missing"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("not-found"));
        QVERIFY(r.readFile(QStringLiteral("dir"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("not-a-file"));
        QVERIFY(r.readFile(QStringLiteral("hello.txt/x"), 1024).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("not-a-directory"));
        // maxBytes
        QVERIFY(r.readFile(QStringLiteral("big.bin"), 19999).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("too-large"));
        QCOMPARE(r.readFile(QStringLiteral("big.bin"), 20000).size(), 20000);
        QVERIFY(r.readFile(QStringLiteral("link"), 4).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("too-large"));
    }

private Q_SLOTS:
    void fixtureImages_data()
    {
        QTest::addColumn<int>("compression");
        QTest::addColumn<bool>("fragments");
        QTest::addColumn<int>("blockSize");
        for (int c : {1, 4, 6}) {
            for (bool f : {true, false}) {
                QTest::addRow("comp %d fragments %d", c, int(f)) << c << f << 4096;
            }
        }
        QTest::newRow("gzip 128k blocks") << 1 << true << 131072;
    }

    void fixtureImages()
    {
        QFETCH(int, compression);
        QFETCH(bool, fragments);
        QFETCH(int, blockSize);
        checkTree(squashfs({.compression = compression, .blockSize = quint32(blockSize), .fragments = fragments, .nodes = tree()}), compression);
    }

    void mksquashfsImages_data()
    {
        QTest::addColumn<QString>("comp");
        QTest::addColumn<int>("id");
        QTest::addColumn<int>("blockSize");
        QTest::newRow("gzip") << "gzip" << 1 << 131072;
        QTest::newRow("xz") << "xz" << 4 << 131072;
        QTest::newRow("zstd") << "zstd" << 6 << 131072;
        QTest::newRow("zstd 4k blocks") << "zstd" << 6 << 4096;
    }

    void mksquashfsImages()
    {
        QFETCH(QString, comp);
        QFETCH(int, id);
        QFETCH(int, blockSize);
        if (!haveMksquashfs()) {
            QSKIP("mksquashfs not installed (squashfs-tools): images with compressed metadata are not tested");
        }
        const std::optional<QByteArray> bytes = mksquashfs(tree(), comp, blockSize);
        QVERIFY2(bytes, "mksquashfs failed");
        checkTree(*bytes, id);
    }

    void manyEntries()
    {
        // More than one metadata block of inodes and directory entries (and > 256 per header).
        QList<SqfsNode> nodes;
        for (int i = 0; i < 700; ++i) {
            nodes.append({"file-with-a-longer-name-" + QByteArray::number(i).rightJustified(4, '0'), T::File, QByteArray::number(i), {}});
        }
        Image img(squashfs({.nodes = nodes}));
        SquashfsReader r(img.buf, 0);
        QVERIFY(r.open());
        const QStringList root = r.listRoot();
        QCOMPARE(root.size(), 700);
        QCOMPARE(r.readFile(QStringLiteral("file-with-a-longer-name-0699"), 100), QByteArray("699"));
        QCOMPARE(r.readFile(QStringLiteral("file-with-a-longer-name-0000"), 100), QByteArray("0"));
        if (haveMksquashfs()) {
            const std::optional<QByteArray> real = mksquashfs(nodes, QStringLiteral("gzip"));
            QVERIFY(real);
            Image img2(*real);
            SquashfsReader r2(img2.buf, 0);
            QVERIFY(r2.open());
            QCOMPARE(r2.listRoot(), root);
            QCOMPARE(r2.readFile(QStringLiteral("file-with-a-longer-name-0350"), 100), QByteArray("350"));
        }
    }

    void rootListCap()
    {
        QList<SqfsNode> nodes;
        for (int i = 0; i < 4200; ++i) {
            nodes.append({"f" + QByteArray::number(i).rightJustified(5, '0'), T::File, "x", {}});
        }
        Image img(squashfs({.nodes = nodes}));
        SquashfsReader r(img.buf, 0);
        QVERIFY(r.open());
        QCOMPARE(r.listRoot().size(), 4096);
        QCOMPARE(r.readFile(QStringLiteral("f04199"), 10), QByteArray("x")); // lookups are not capped
    }

    void symlinkHops()
    {
        {
            Image img(squashfs({.nodes = chain(16)}));
            SquashfsReader r(img.buf, 0);
            QVERIFY(r.open());
            QCOMPARE(r.readFile(QStringLiteral("c0"), 10), QByteArray("hi"));
        }
        {
            Image img(squashfs({.nodes = chain(17)}));
            SquashfsReader r(img.buf, 0);
            QVERIFY(r.open());
            QVERIFY(r.readFile(QStringLiteral("c0"), 10).isEmpty());
            QCOMPARE(r.error(), QStringLiteral("symlink-loop"));
            QCOMPARE(r.readFile(QStringLiteral("c1"), 10), QByteArray("hi"));
        }
    }

    void unsupportedCompression_data()
    {
        QTest::addColumn<int>("id");
        QTest::newRow("lzma") << 2;
        QTest::newRow("lzo") << 3;
        QTest::newRow("lz4") << 5;
        QTest::newRow("unknown") << 9;
    }

    void unsupportedCompression()
    {
        QFETCH(int, id);
        Image img(squashfs({.compression = id, .nodes = tree()}));
        SquashfsReader r(img.buf, 0);
        QVERIFY(!r.open());
        QCOMPARE(r.error(), QStringLiteral("unsupported-compression"));
        QCOMPARE(r.compression(), id);
        QVERIFY(r.listRoot().isEmpty());
        QVERIFY(r.readFile(QStringLiteral("hello.txt"), 100).isEmpty());
    }

    void mksquashfsLz4()
    {
        if (!haveMksquashfs()) {
            QSKIP("mksquashfs not installed (squashfs-tools)");
        }
        const std::optional<QByteArray> bytes = mksquashfs(tree(), QStringLiteral("lz4"));
        if (!bytes) {
            QSKIP("mksquashfs was built without lz4 support");
        }
        Image img(*bytes);
        SquashfsReader r(img.buf, 0);
        QVERIFY(!r.open());
        QCOMPARE(r.error(), QStringLiteral("unsupported-compression"));
        QCOMPARE(r.compression(), 5);
    }

    void damagedSuperblock()
    {
        SqfsLayout l;
        const QByteArray good = squashfs({.nodes = tree()}, &l);
        auto openErr = [](const QByteArray &bytes) {
            Image img(bytes);
            SquashfsReader r(img.buf, 0);
            if (r.open()) {
                return QStringLiteral("opened");
            }
            return r.error();
        };
        QCOMPARE(openErr(good), QStringLiteral("opened"));
        QCOMPARE(openErr(good.left(95)), QStringLiteral("not-squashfs"));
        QByteArray magic = good;
        magic[0] = 'X';
        QCOMPARE(openErr(magic), QStringLiteral("not-squashfs"));
        QByteArray version = good;
        setU16(version, 28, 3);
        QCOMPARE(openErr(version), QStringLiteral("unsupported-version"));
        QByteArray block = good;
        setU32(block, 12, 1000);
        QCOMPARE(openErr(block), QStringLiteral("bad-superblock"));
        QByteArray blockLog = good;
        setU16(blockLog, 22, 13);
        QCOMPARE(openErr(blockLog), QStringLiteral("bad-superblock"));
        QByteArray inodeTable = good;
        setU64(inodeTable, 64, 0xffffffffffull);
        QCOMPARE(openErr(inodeTable), QStringLiteral("bad-superblock"));
        QByteArray used = good;
        setU64(used, 40, 10);
        QCOMPARE(openErr(used), QStringLiteral("bad-superblock"));
        QByteArray root = good;
        setU64(root, 32, quint64(0x7fff) << 16);
        QVERIFY(openErr(root) != QLatin1String("opened"));
    }

    void damagedInodeTable()
    {
        SqfsLayout l;
        const QByteArray good = squashfs({.nodes = tree()}, &l);
        // Metadata block header claims more than 8 KiB.
        QByteArray header = good;
        setU16(header, l.inodeTable, 0x8000 | 0x7fff);
        Image a(header);
        SquashfsReader ra(a.buf, 0);
        QVERIFY(!ra.open());
        QCOMPARE(ra.error(), QStringLiteral("corrupt"));
        // An inode of an unknown type (a device node). Inodes are written root first, 32 bytes each here.
        SqfsLayout l2;
        QByteArray type = squashfs({.nodes = {{"a", T::File, "A", {}}, {"b", T::File, "B", {}}}}, &l2);
        const qint64 fileA = l2.inodeTable + 2 + 32;
        QCOMPARE(int(quint8(type[fileA])), 2);
        setU16(type, fileA, 4);
        Image b(type);
        SquashfsReader rb(b.buf, 0);
        QVERIFY(rb.open());
        QVERIFY(rb.readFile(QStringLiteral("a"), 100).isEmpty());
        QCOMPARE(rb.error(), QStringLiteral("bad-inode"));
        QCOMPARE(rb.readFile(QStringLiteral("b"), 100), QByteArray("B"));
        // Compressed data that does not decode.
        QByteArray garbled = good;
        garbled.replace(96, 64, QByteArray(64, '\x55'));
        Image d(garbled);
        SquashfsReader rd(d.buf, 0);
        QVERIFY(rd.open());
        QVERIFY(rd.readFile(QStringLiteral("big.bin"), 1 << 20).isEmpty());
        QCOMPARE(rd.error(), QStringLiteral("corrupt"));
    }

    void hugeDeclaredSizes()
    {
        SqfsLayout l;
        QByteArray bytes = squashfs({.nodes = {{"f", T::File, "abc", {}}}}, &l);
        // The file inode (basic, after the root's 32 bytes) declares 3 GiB: refused by maxBytes, not allocated.
        const qint64 inode = l.inodeTable + 2 + 32;
        QCOMPARE(int(quint8(bytes[inode])), 2);
        setU32(bytes, inode + 28, 0xC0000000u);
        Image img(bytes);
        SquashfsReader r(img.buf, 0);
        QVERIFY(r.open());
        QVERIFY(r.readFile(QStringLiteral("f"), 8 << 20).isEmpty());
        QCOMPARE(r.error(), QStringLiteral("too-large"));
        // The root directory declares a 64 KiB listing that is not there.
        QByteArray dir = squashfs({.nodes = {{"f", T::File, "abc", {}}}}, &l);
        const qint64 root = l.inodeTable + 2; // the root inode is written first
        QCOMPARE(int(quint8(dir[root])), 1);
        setU16(dir, root + 24, 0xFFFF);
        Image img2(dir);
        SquashfsReader r2(img2.buf, 0);
        r2.open();
        QVERIFY(r2.listRoot().isEmpty());
    }

    void truncatedImage()
    {
        SqfsLayout l;
        const QByteArray good = squashfs({.fragments = false, .nodes = {{"a", T::File, pattern(9000), {}}, {"b", T::File, "small", {}}}}, &l);
        // The tables follow the data, so an image cut before them cannot be opened at all.
        Image img(good.left(int(l.inodeTable) + 10));
        SquashfsReader r(img.buf, 0);
        QVERIFY(!r.open());
    }

    void offsetInsideDevice()
    {
        const QByteArray image = squashfs({.compression = 6, .nodes = tree()});
        const QByteArray device = QByteArray(12345, 'R') + image;
        Image img(device);
        SquashfsReader r(img.buf, 12345);
        QVERIFY(r.open());
        QCOMPARE(r.readFile(QStringLiteral("link"), 100), QByteArray("deep\n"));
        SquashfsReader wrong(img.buf, 12344);
        QVERIFY(!wrong.open());
        SquashfsReader past(img.buf, device.size());
        QVERIFY(!past.open());
        SquashfsReader negative(img.buf, -1);
        QVERIFY(!negative.open());
    }

    void notOpened()
    {
        Image img(QByteArray(200, '\0'));
        SquashfsReader r(img.buf, 0);
        QVERIFY(r.listRoot().isEmpty());
        QVERIFY(r.readFile(QStringLiteral("x"), 10).isEmpty());
        QVERIFY(!r.open());
    }

    void mutationLoop()
    {
        QList<QByteArray> fixtures{squashfs({.nodes = tree()}), squashfs({.compression = 4, .fragments = false, .nodes = chain(3)}),
                                   squashfs({.compression = 6, .nodes = tree()})};
        if (haveMksquashfs()) {
            for (const QString &c : {QStringLiteral("gzip"), QStringLiteral("xz"), QStringLiteral("zstd")}) {
                if (const auto b = mksquashfs(chain(2) + QList<SqfsNode>{{"d/x", T::File, pattern(5000), {}}}, c, 4096)) {
                    fixtures.append(*b);
                }
            }
        }
        for (const QByteArray &f : std::as_const(fixtures)) {
            for (quint32 i = 0; i < 2000; ++i) {
                Image img(mutate(f, 0x5f000000u + i));
                SquashfsReader r(img.buf, 0);
                if (!r.open()) {
                    continue;
                }
                const QStringList root = r.listRoot();
                QVERIFY(root.size() <= 4096);
                for (const QString &name : root) {
                    QVERIFY(r.readFile(name, 64 * 1024).size() <= 64 * 1024);
                }
                QVERIFY(r.readFile(QStringLiteral("d/x"), 4096).size() <= 4096);
            }
        }
    }
};

QTEST_GUILESS_MAIN(TestSquashfs)
#include "tst_squashfs.moc"
