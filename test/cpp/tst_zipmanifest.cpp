// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_zipmanifest: readJarManifest over stored and deflated manifests, 72-byte continuation lines,
// a missing Main-Class (library jar), a missing manifest, the 64 KiB cap (a longer manifest whose
// main section ends before it is read), zip64 archives, zip64 markers without a valid zip64 record,
// a damaged central directory, local header or CRC, an archive comment, and the fixture zip of
// fixtures.h. Mutation loop: 2000 mutations per fixture.

#include <QBuffer>
#include <QObject>
#include <QTest>

#include "fixtures.h"
#include "formatfixtures.h"
#include "zipmanifest.h"

using namespace SLB::Formats;
using namespace SLB::Test::FormatFixtures;

namespace
{
JarManifest read(const QByteArray &bytes)
{
    QBuffer buf;
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    return readJarManifest(buf);
}

/// The archive with its count, size and offset moved into a zip64 record, as above 65 535 entries.
QByteArray asZip64(QByteArray bytes)
{
    const qsizetype eocd = bytes.lastIndexOf(QByteArray("PK\x05\x06", 4));
    auto u16 = [&bytes](qsizetype off) {
        return quint32(quint8(bytes[off])) | (quint32(quint8(bytes[off + 1])) << 8);
    };
    QByteArray record(56 + 20, '\0');
    setU32(record, 0, 0x06064b50);
    setU64(record, 4, 44);
    setU64(record, 24, u16(eocd + 10));
    setU64(record, 32, u16(eocd + 10));
    setU64(record, 40, u16(eocd + 12) | (u16(eocd + 14) << 16));
    setU64(record, 48, u16(eocd + 16) | (u16(eocd + 18) << 16));
    setU32(record, 56, 0x07064b50);
    setU64(record, 56 + 8, quint64(eocd));
    setU32(record, 56 + 16, 1);
    setU16(bytes, eocd + 8, 0xFFFF);
    setU16(bytes, eocd + 10, 0xFFFF);
    setU32(bytes, eocd + 12, 0xFFFFFFFFu);
    setU32(bytes, eocd + 16, 0xFFFFFFFFu);
    return bytes.insert(eocd, record);
}

QByteArray app(bool deflate)
{
    return zip({{"META-INF/", {}, false},
                {"META-INF/MANIFEST.MF",
                 manifest({{"Main-Class", "org.example.Main"}, {"Implementation-Title", "Example"}, {"Implementation-Version", "2.0.1"}}), deflate},
                {"org/example/Main.class", QByteArray(500, 'c'), deflate}});
}
}

class TestZipManifest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void storedAndDeflated_data()
    {
        QTest::addColumn<bool>("deflate");
        QTest::newRow("stored") << false;
        QTest::newRow("deflate") << true;
    }

    void storedAndDeflated()
    {
        QFETCH(bool, deflate);
        const JarManifest m = read(app(deflate));
        QVERIFY(m.valid);
        QCOMPARE(m.mainClass, QStringLiteral("org.example.Main"));
        QCOMPARE(m.title, QStringLiteral("Example"));
        QCOMPARE(m.version, QStringLiteral("2.0.1"));
    }

    void continuationLines()
    {
        const QByteArray longClass = "org.example." + QByteArray(150, 'x') + ".Main";
        const QByteArray text = manifest({{"Main-Class", longClass}, {"Implementation-Title", QByteArray(80, 't')}});
        QVERIFY(text.contains("\r\n ")); // really wrapped
        const JarManifest m = read(zip({{"META-INF/MANIFEST.MF", text, true}}));
        QVERIFY(m.valid);
        QCOMPARE(m.mainClass, QString::fromLatin1(longClass));
        QCOMPARE(m.title, QString(80, QLatin1Char('t')));
    }

    void lineEndingsAndCase()
    {
        const QByteArray lf = "Manifest-Version: 1.0\nmain-class: a.B\nIMPLEMENTATION-TITLE:NoSpace\n\nName: x\nMain-Class: not.Main\n";
        const JarManifest m = read(zip({{"meta-inf/manifest.mf", lf, false}}));
        QVERIFY(m.valid);
        QCOMPARE(m.mainClass, QStringLiteral("a.B")); // the per-entry section is not the main section
        QCOMPARE(m.title, QStringLiteral("NoSpace"));
        const QByteArray cr = "Manifest-Version: 1.0\rMain-Class: c.D\r";
        QCOMPARE(read(zip({{"META-INF/MANIFEST.MF", cr, false}})).mainClass, QStringLiteral("c.D"));
    }

    void library()
    {
        const JarManifest m = read(zip({{"META-INF/MANIFEST.MF", manifest({{"Class-Path", "a.jar b.jar"}}), true}}));
        QVERIFY(m.valid);
        QVERIFY(m.mainClass.isEmpty());
    }

    void missingManifest()
    {
        QVERIFY(!read(zip({{"a.txt", "x", false}})).valid);
        QVERIFY(!read(zip({})).valid);
        QVERIFY(!read({}).valid);
        QVERIFY(!read("PK\x03\x04 not really").valid);
    }

    void wp0Fixture()
    {
        const QByteArray bytes = SLB::Test::zipStored({{QStringLiteral("META-INF/MANIFEST.MF"), QByteArray("Manifest-Version: 1.0\r\nMain-Class: W.P0\r\n\r\n")}});
        QCOMPARE(read(bytes).mainClass, QStringLiteral("W.P0"));
    }

    void cap()
    {
        const QByteArray fits = manifest({{"Main-Class", "a.B"}, {"X-Pad", QByteArray(60000, 'p')}});
        QVERIFY(fits.size() <= 64 * 1024);
        QVERIFY(read(zip({{"META-INF/MANIFEST.MF", fits, true}})).valid);
        const QByteArray tooBig = manifest({{"Main-Class", "a.B"}, {"X-Pad", QByteArray(70000, 'p')}});
        QVERIFY(!read(zip({{"META-INF/MANIFEST.MF", tooBig, false}})).valid);
        QVERIFY(!read(zip({{"META-INF/MANIFEST.MF", tooBig, true}})).valid); // small compressed, too large inflated
        // The central directory lies about the size: the inflater stops at the cap.
        QByteArray lie = zip({{"META-INF/MANIFEST.MF", tooBig, true}});
        const qsizetype cd = lie.lastIndexOf(QByteArray("PK\x01\x02", 4));
        setU32(lie, cd + 24, 1000);
        QVERIFY(!read(lie).valid);
    }

    void longManifestOfASignedJar_data()
    {
        QTest::addColumn<bool>("deflate");
        QTest::newRow("stored") << false;
        QTest::newRow("deflate") << true;
    }

    void longManifestOfASignedJar()
    {
        QFETCH(bool, deflate);
        QByteArray text = manifest({{"Main-Class", "org.example.Main"}, {"Implementation-Title", "Signed"}});
        const QByteArray digests = noise(7, 32 * 3000);
        for (int i = 0; i < 3000; ++i) { // one section per class
            text += "Name: org/example/Class" + QByteArray::number(i) + ".class\r\nSHA-256-Digest: " + digests.mid(i * 32, 32).toBase64() + "\r\n\r\n";
        }
        QVERIFY(text.size() > 3 * 64 * 1024);
        const JarManifest m = read(zip({{"META-INF/MANIFEST.MF", text, deflate}, {"org/example/Main.class", "c", false}}));
        QVERIFY(m.valid);
        QCOMPARE(m.mainClass, QStringLiteral("org.example.Main"));
        QCOMPARE(m.title, QStringLiteral("Signed"));
    }

    void zip64()
    {
        for (bool deflate : {false, true}) {
            const JarManifest m = read(asZip64(app(deflate)));
            QVERIFY(m.valid);
            QCOMPARE(m.mainClass, QStringLiteral("org.example.Main"));
        }
        // Sizes and offset of the entry in its zip64 extra field.
        QByteArray jar = zip({{"META-INF/MANIFEST.MF", manifest({{"Main-Class", "a.B"}}), false}});
        const qsizetype cd = jar.indexOf(QByteArray("PK\x01\x02", 4));
        const quint32 length = quint32(manifest({{"Main-Class", "a.B"}}).size());
        QByteArray extra(4 + 4 + 24, '\0');
        setU16(extra, 0, 0xCAFE); // another field first (the jar tool writes this one)
        setU16(extra, 4, 1);
        setU16(extra, 6, 24);
        setU64(extra, 8, length);
        setU64(extra, 16, length);
        setU64(extra, 24, 0);
        setU32(jar, cd + 20, 0xFFFFFFFFu);
        setU32(jar, cd + 24, 0xFFFFFFFFu);
        setU16(jar, cd + 30, quint16(extra.size()));
        setU32(jar, cd + 42, 0xFFFFFFFFu);
        jar.insert(cd + 46 + qsizetype(sizeof("META-INF/MANIFEST.MF")) - 1, extra);
        const qsizetype eocd = jar.lastIndexOf(QByteArray("PK\x05\x06", 4));
        setU32(jar, eocd + 12, quint32(eocd - cd));
        QCOMPARE(read(jar).mainClass, QStringLiteral("a.B"));
        QCOMPARE(read(asZip64(jar)).mainClass, QStringLiteral("a.B"));
        setU16(jar, cd + 30, 8); // the extra field ends before the values
        QVERIFY(!read(jar).valid);
    }

    void brokenZip64Refused()
    {
        const QByteArray good = app(true);
        const qsizetype eocd = good.lastIndexOf(QByteArray("PK\x05\x06", 4));
        QByteArray entries = good;
        setU16(entries, eocd + 10, 0xFFFF);
        QVERIFY(!read(entries).valid);
        QByteArray offset = good;
        setU32(offset, eocd + 16, 0xFFFFFFFFu);
        QVERIFY(!read(offset).valid);
        QByteArray size = good;
        setU32(size, eocd + 12, 0xFFFFFFFFu);
        QVERIFY(!read(size).valid);
        // A zip64 end-of-central-directory locator right before the record.
        QByteArray locator = good;
        QByteArray loc(20, '\0');
        setU32(loc, 0, 0x07064b50);
        locator.insert(eocd, loc);
        QVERIFY(!read(locator).valid);
    }

    void archiveComment()
    {
        QVERIFY(read(zip({{"META-INF/MANIFEST.MF", manifest({{"Main-Class", "a.B"}}), true}}, QByteArray(65535, 'c'))).valid);
    }

    void damaged()
    {
        const QByteArray good = app(true);
        const qsizetype eocd = good.lastIndexOf(QByteArray("PK\x05\x06", 4));
        const qsizetype cd = good.indexOf(QByteArray("PK\x01\x02", 4));
        QByteArray cdOff = good;
        setU32(cdOff, eocd + 16, quint32(good.size()));
        QVERIFY(!read(cdOff).valid);
        QByteArray cdSig = good;
        cdSig[cd] = 'X';
        QVERIFY(!read(cdSig).valid);
        QByteArray nameLen = good;
        setU16(nameLen, cd + 28, 0xFFFF);
        QVERIFY(!read(nameLen).valid);
        // The manifest's local header offset points nowhere.
        QByteArray local = good;
        const qsizetype mfEntry = good.indexOf("META-INF/MANIFEST.MF", cd) - 46;
        setU32(local, mfEntry + 42, 0x7ffffff0u);
        QVERIFY(!read(local).valid);
        // CRC mismatch.
        QByteArray crc = good;
        setU32(crc, mfEntry + 16, 0x12345678);
        QVERIFY(!read(crc).valid);
        // Unknown method.
        QByteArray method = good;
        setU16(method, mfEntry + 10, 12);
        QVERIFY(!read(method).valid);
        // Truncated archive: no end record.
        QVERIFY(!read(good.left(good.size() - 10)).valid);
    }

    void mutationLoop()
    {
        const QList<QByteArray> fixtures{app(false), app(true), zip({{"META-INF/MANIFEST.MF", manifest({{"Main-Class", QByteArray(200, 'm')}}), true}}), asZip64(app(true))};
        for (const QByteArray &f : fixtures) {
            for (quint32 i = 0; i < 2000; ++i) {
                const JarManifest m = read(mutate(f, 0x21000000u + i));
                QVERIFY(m.mainClass.size() <= 64 * 1024);
            }
        }
    }
};

QTEST_GUILESS_MAIN(TestZipManifest)
#include "tst_zipmanifest.moc"
