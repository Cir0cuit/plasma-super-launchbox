// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_pe: readPe (subsystem, DLL, .NET, machine, icon presence) and extractPeIcon (first
// RT_GROUP_ICON → .ico byte-identical to a reference built independently, the 4 MiB cap, broken and
// self-referencing resource trees terminate). Mutation loop: 2000 mutations of every fixture, no
// crash, output never above the cap.

#include <QBuffer>
#include <QObject>
#include <QTest>

#include "formatfixtures.h"
#include "pe.h"

using namespace SLB::Formats;
using namespace SLB::Test::FormatFixtures;

namespace
{
QBuffer *open(QBuffer &buf, const QByteArray &bytes)
{
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    return &buf;
}

PeInfo info(const QByteArray &bytes)
{
    QBuffer buf;
    return readPe(*open(buf, bytes));
}

QByteArray icon(const QByteArray &bytes, qint64 maxBytes = 4 * 1024 * 1024)
{
    QBuffer buf;
    return extractPeIcon(*open(buf, bytes), maxBytes);
}

QList<IconImage> sampleGroup()
{
    return {{16, 16, 32, dib(16, 16)}, {32, 32, 32, dib(32, 32, 0xff00ff00)}, {256, 256, 32, png(256, 256)}};
}
}

class TestPe : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void headers_data()
    {
        QTest::addColumn<QByteArray>("bytes");
        QTest::addColumn<int>("subsystem");
        QTest::addColumn<bool>("dll");
        QTest::addColumn<bool>("dotNet");
        QTest::addColumn<int>("machine");
        QTest::newRow("x64 gui") << pe({}) << int(PeInfo::Subsystem::Gui) << false << false << 0x8664;
        QTest::newRow("x64 console") << pe({.subsystem = 3}) << int(PeInfo::Subsystem::Console) << false << false << 0x8664;
        QTest::newRow("i386 gui pe32") << pe({.machine = 0x14c, .pe32plus = false}) << int(PeInfo::Subsystem::Gui) << false << false << 0x14c;
        QTest::newRow("arm64 console") << pe({.machine = 0xaa64, .subsystem = 3}) << int(PeInfo::Subsystem::Console) << false << false << 0xaa64;
        QTest::newRow("dll") << pe({.dll = true}) << int(PeInfo::Subsystem::Gui) << true << false << 0x8664;
        QTest::newRow(".NET pe32") << pe({.machine = 0x14c, .pe32plus = false, .subsystem = 3, .dotNet = true}) << int(PeInfo::Subsystem::Console)
                                   << false << true << 0x14c;
        QTest::newRow("native subsystem") << pe({.subsystem = 1}) << int(PeInfo::Subsystem::Unknown) << false << false << 0x8664;
    }

    void headers()
    {
        QFETCH(QByteArray, bytes);
        QFETCH(int, subsystem);
        QFETCH(bool, dll);
        QFETCH(bool, dotNet);
        QFETCH(int, machine);
        const PeInfo i = info(bytes);
        QVERIFY(i.valid);
        QCOMPARE(int(i.subsystem), subsystem);
        QCOMPARE(i.dll, dll);
        QCOMPARE(i.dotNet, dotNet);
        QCOMPARE(int(i.machine), machine);
        QVERIFY(!i.hasIcon);
        QVERIFY(icon(bytes).isEmpty());
    }

    void notPe()
    {
        QVERIFY(!info({}).valid);
        QVERIFY(!info("MZ").valid);
        QByteArray noSig = pe({});
        noSig[0x80] = 'X';
        QVERIFY(!info(noSig).valid);
        QByteArray farLfanew = pe({});
        setU32(farLfanew, 0x3C, 0xfffffff0u);
        QVERIFY(!info(farLfanew).valid);
        QByteArray badMagic = pe({});
        setU16(badMagic, 0x80 + 24, 0x0107);
        QVERIFY(!info(badMagic).valid);
        QByteArray tinyOpt = pe({});
        setU16(tinyOpt, 0x80 + 4 + 16, 1);
        QVERIFY(!info(tinyOpt).valid);
        QVERIFY(icon(noSig).isEmpty());
    }

    void iconMatchesReference()
    {
        const QList<IconImage> group = sampleGroup();
        const QByteArray bytes = pe({.groups = {group, {{48, 48, 32, png(48, 48)}}}});
        const PeInfo i = info(bytes);
        QVERIFY(i.valid);
        QVERIFY(i.hasIcon);
        const QByteArray ico = icon(bytes);
        QCOMPARE(ico, SLB::Test::FormatFixtures::ico(group)); // first group only
        QCOMPARE(ico.mid(0, 6), QByteArray("\0\0\1\0\3\0", 6));
    }

    void iconPe32()
    {
        const QList<IconImage> group{{32, 32, 32, dib(32, 32)}};
        const QByteArray bytes = pe({.machine = 0x14c, .pe32plus = false, .groups = {group}});
        QCOMPARE(icon(bytes), SLB::Test::FormatFixtures::ico(group));
    }

    void iconCap()
    {
        const QList<IconImage> group = sampleGroup();
        const QByteArray bytes = pe({.groups = {group}});
        const QByteArray full = icon(bytes);
        QVERIFY(!full.isEmpty());
        QCOMPARE(icon(bytes, full.size()), full);
        QVERIFY(icon(bytes, full.size() - 1).isEmpty());
        QVERIFY(icon(bytes, 0).isEmpty());
        // The default cap is 4 MiB: a 5 MiB icon image is refused.
        const QByteArray big = pe({.groups = {{{256, 256, 32, QByteArray(5 * 1024 * 1024, 'p')}}}});
        QVERIFY(icon(big).isEmpty());
        QVERIFY(!icon(big, 6 * 1024 * 1024).isEmpty());
    }

    void selfReferencingTree()
    {
        PeLayout l;
        const QByteArray bytes = pe({.groups = {sampleGroup()}}, &l);
        // RT_GROUP_ICON's type directory → the root directory itself.
        QByteArray loopRoot = bytes;
        setU32(loopRoot, l.rootGroupEntry + 4, 0x80000000u);
        QVERIFY(icon(loopRoot).isEmpty());
        // The group's language entry points at its own directory.
        QByteArray loopLang = bytes;
        const quint32 langDir = quint32(l.firstGroupLangEntry - 16 - l.rsrcOffset);
        setU32(loopLang, l.firstGroupLangEntry + 4, 0x80000000u | langDir);
        QVERIFY(icon(loopLang).isEmpty());
        // RT_ICON's directory → the root: no image is found.
        QByteArray loopIcons = bytes;
        setU32(loopIcons, l.rootIconEntry + 4, 0x80000000u);
        QVERIFY(icon(loopIcons).isEmpty());
        QVERIFY(info(loopIcons).valid);
    }

    void brokenTree()
    {
        PeLayout l;
        const QByteArray bytes = pe({.groups = {sampleGroup()}}, &l);
        QByteArray outside = bytes;
        setU32(outside, l.rootGroupEntry + 4, 0x80000000u | 0x7ffffff0u);
        QVERIFY(icon(outside).isEmpty());
        QVERIFY(!info(outside).hasIcon);
        QByteArray dataEntry = bytes;
        setU32(dataEntry, l.firstGroupLangEntry + 4, 0x7ffffff0u);
        QVERIFY(icon(dataEntry).isEmpty());
        // Directory claims 0xFFFF entries.
        QByteArray count = bytes;
        setU16(count, l.rsrcOffset + 14, 0xFFFF);
        icon(count); // terminates; content irrelevant
        // A truncated file cuts the resource data.
        QVERIFY(icon(bytes.left(int(l.rsrcOffset) + 40)).isEmpty());
    }

    void missingIconIdsDropped()
    {
        PeLayout l;
        QList<IconImage> group = sampleGroup();
        QByteArray bytes = pe({.groups = {group}}, &l);
        // Point the second group entry at an icon id that does not exist.
        const QByteArray grpHead("\0\0\1\0\3\0", 6);
        const qsizetype grp = bytes.indexOf(grpHead, l.rsrcOffset);
        QVERIFY(grp > 0);
        setU16(bytes, grp + 6 + 14 + 12, 77);
        const QByteArray ico = icon(bytes);
        QCOMPARE(ico, SLB::Test::FormatFixtures::ico({group[0], group[2]}));
    }

    void mutationLoop()
    {
        const QList<QByteArray> fixtures{pe({}), pe({.groups = {{{16, 16, 32, png(16, 16)}, {32, 32, 32, dib(32, 32)}}}}),
                                         pe({.machine = 0x14c, .pe32plus = false, .dotNet = true, .groups = {{{16, 16, 32, dib(16, 16)}}}})};
        for (const QByteArray &f : fixtures) {
            for (quint32 i = 0; i < 2000; ++i) {
                const QByteArray m = mutate(f, 0x9e000000u + i);
                info(m);
                QVERIFY(icon(m, 64 * 1024).size() <= 64 * 1024);
            }
        }
    }
};

QTEST_GUILESS_MAIN(TestPe)
#include "tst_pe.moc"
