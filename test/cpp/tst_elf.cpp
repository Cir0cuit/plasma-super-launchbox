// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_elf: readElf and isGuiLibrary over the format fixtures: 32/64-bit, both byte orders, exec /
// PIE / static PIE / shared library, PT_INTERP, DT_NEEDED with its cap of 256, every GUI soname
// pattern, the section cap of 512, endOfSectionTable, the AppImage magic, and hostile headers
// (truncated, tables past EOF or overlapping the ELF header, shnum 0xFFFF, unterminated strings) →
// valid = false or a bounded result. A mutation loop (2000 mutations of every fixture, fixed seed)
// checks that nothing crashes and no list exceeds its cap.

#include <QBuffer>
#include <QObject>
#include <QTest>

#include "elf.h"
#include "formatfixtures.h"

using namespace SLB::Formats;
using namespace SLB::Test::FormatFixtures;

namespace
{
ElfInfo parse(const QByteArray &bytes)
{
    QBuffer buf;
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    return readElf(buf);
}

QByteArray pieWithX11()
{
    ElfBuild b;
    b.interp = "/lib64/ld-linux-x86-64.so.2";
    b.needed = {"libX11.so.6", "libc.so.6"};
    b.pieFlag = true;
    return elf(b);
}
}

class TestElf : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void types_data()
    {
        QTest::addColumn<QByteArray>("bytes");
        QTest::addColumn<int>("type");
        QTest::addColumn<bool>("is64");
        QTest::addColumn<bool>("littleEndian");
        QTest::addColumn<QString>("machine");
        QTest::addColumn<QString>("interp");

        ElfBuild pie;
        pie.interp = "/lib64/ld-linux-x86-64.so.2";
        pie.pieFlag = true;
        QTest::newRow("x86_64 pie") << elf(pie) << int(ElfInfo::Type::Pie) << true << true << "x86_64" << "/lib64/ld-linux-x86-64.so.2";

        ElfBuild exec;
        exec.type = 2;
        exec.interp = "/lib64/ld-linux-x86-64.so.2";
        exec.needed = {"libc.so.6"};
        QTest::newRow("x86_64 exec") << elf(exec) << int(ElfInfo::Type::Exec) << true << true << "x86_64" << "/lib64/ld-linux-x86-64.so.2";

        ElfBuild staticExec;
        staticExec.type = 2;
        QTest::newRow("static exec") << elf(staticExec) << int(ElfInfo::Type::Exec) << true << true << "x86_64" << "";

        ElfBuild staticPie;
        staticPie.pieFlag = true;
        QTest::newRow("static pie") << elf(staticPie) << int(ElfInfo::Type::StaticPie) << true << true << "x86_64" << "";

        ElfBuild lib;
        lib.needed = {"libc.so.6"};
        QTest::newRow("shared library") << elf(lib) << int(ElfInfo::Type::SharedLib) << true << true << "x86_64" << "";

        ElfBuild aarch64 = pie;
        aarch64.machine = 183;
        aarch64.interp = "/lib/ld-linux-aarch64.so.1";
        QTest::newRow("aarch64") << elf(aarch64) << int(ElfInfo::Type::Pie) << true << true << "aarch64" << "/lib/ld-linux-aarch64.so.1";

        ElfBuild i386;
        i386.is64 = false;
        i386.machine = 3;
        i386.type = 2;
        i386.interp = "/lib/ld-linux.so.2";
        i386.needed = {"libc.so.6"};
        QTest::newRow("i386 32-bit") << elf(i386) << int(ElfInfo::Type::Exec) << false << true << "i386" << "/lib/ld-linux.so.2";

        ElfBuild arm = i386;
        arm.machine = 40;
        arm.interp = "/lib/ld-linux-armhf.so.3";
        QTest::newRow("arm 32-bit") << elf(arm) << int(ElfInfo::Type::Exec) << false << true << "arm" << "/lib/ld-linux-armhf.so.3";

        ElfBuild riscv = pie;
        riscv.machine = 243;
        QTest::newRow("riscv64") << elf(riscv) << int(ElfInfo::Type::Pie) << true << true << "riscv64" << "/lib64/ld-linux-x86-64.so.2";

        ElfBuild riscv32 = i386;
        riscv32.machine = 243;
        QTest::newRow("riscv32") << elf(riscv32) << int(ElfInfo::Type::Exec) << false << true << "riscv32" << "/lib/ld-linux.so.2";

        ElfBuild loongarch = pie;
        loongarch.machine = 258;
        QTest::newRow("loongarch64") << elf(loongarch) << int(ElfInfo::Type::Pie) << true << true << "loongarch64" << "/lib64/ld-linux-x86-64.so.2";

        ElfBuild be = pie;
        be.bigEndian = true;
        be.machine = 21; // PPC64
        QTest::newRow("ppc64 big endian") << elf(be) << int(ElfInfo::Type::Pie) << true << false << "0x15" << "/lib64/ld-linux-x86-64.so.2";

        ElfBuild be32;
        be32.is64 = false;
        be32.bigEndian = true;
        be32.machine = 8; // MIPS
        be32.type = 2;
        QTest::newRow("mips 32-bit big endian") << elf(be32) << int(ElfInfo::Type::Exec) << false << false << "0x8" << "";

        ElfBuild other;
        other.type = 1; // ET_REL
        QTest::newRow("relocatable") << elf(other) << int(ElfInfo::Type::Other) << true << true << "x86_64" << "";
    }

    void types()
    {
        QFETCH(QByteArray, bytes);
        QFETCH(int, type);
        QFETCH(bool, is64);
        QFETCH(bool, littleEndian);
        QFETCH(QString, machine);
        QFETCH(QString, interp);
        const ElfInfo info = parse(bytes);
        QVERIFY(info.valid);
        QCOMPARE(int(info.type), type);
        QCOMPARE(info.is64, is64);
        QCOMPARE(info.littleEndian, littleEndian);
        QCOMPARE(info.machineName, machine);
        QCOMPARE(info.interp, interp);
        QCOMPARE(info.appImageType, 0);
    }

    void neededAndGui()
    {
        const ElfInfo info = parse(pieWithX11());
        QVERIFY(info.valid);
        QCOMPARE(info.needed, QStringList({QStringLiteral("libX11.so.6"), QStringLiteral("libc.so.6")}));
        QVERIFY(info.gui);

        ElfBuild cli;
        cli.interp = "/lib64/ld-linux-x86-64.so.2";
        cli.needed = {"libc.so.6", "libm.so.6"};
        const ElfInfo c = parse(elf(cli));
        QCOMPARE(c.needed.size(), 2);
        QVERIFY(!c.gui);

        ElfBuild be;
        be.bigEndian = true;
        be.is64 = false;
        be.interp = "/lib/ld.so.1";
        be.needed = {"libQt6Gui.so.6"};
        const ElfInfo b = parse(elf(be));
        QCOMPARE(b.needed, QStringList{QStringLiteral("libQt6Gui.so.6")});
        QVERIFY(b.gui);
    }

    void neededCap()
    {
        ElfBuild b;
        b.interp = "/lib64/ld-linux-x86-64.so.2";
        for (int i = 0; i < 300; ++i) {
            b.needed.append("libdep" + QByteArray::number(i) + ".so");
        }
        const ElfInfo info = parse(elf(b));
        QVERIFY(info.valid);
        QCOMPARE(info.needed.size(), 256);
        QCOMPARE(info.needed.first(), QStringLiteral("libdep0.so"));
        QCOMPARE(info.needed.last(), QStringLiteral("libdep255.so"));
    }

    void guiPatterns_data()
    {
        QTest::addColumn<QString>("soname");
        QTest::addColumn<bool>("gui");
        for (const char *s : {"libX11.so.6", "libxcb.so.1", "libwayland-client.so.0", "libQt5Gui.so.5", "libQt6Gui.so.6", "libgtk-3.so.0",
                              "libgtk-4.so.1", "libgdk-3.so.0", "libSDL2-2.0.so.0", "libSDL3.so.0", "libGL.so.1", "libEGL.so.1",
                              "libvulkan.so.1", "libglfw.so.3", "libSFML-graphics.so.2.6"}) {
            QTest::newRow(s) << QString::fromLatin1(s) << true;
        }
        for (const char *s : {"libc.so.6", "libm.so.6", "libQt6Core.so.6", "libX11-xcb-not", "libGLU.so.1", "libSFML-system.so.2.6", "libxcb", "libz.so.1"}) {
            QTest::newRow(s) << QString::fromLatin1(s) << false;
        }
    }

    void guiPatterns()
    {
        QFETCH(QString, soname);
        QFETCH(bool, gui);
        QCOMPARE(isGuiLibrary(soname), gui);
    }

    void sectionsAndEnd()
    {
        ElfBuild b;
        b.pieFlag = true;
        b.sections = {{".upd_info", QByteArray(1024, '\0')}, {".sha256_sig", QByteArray(1024, '\0')}};
        b.appendix = "APPENDIX";
        ElfLayout layout;
        const QByteArray bytes = elf(b, &layout);
        const ElfInfo info = parse(bytes);
        QVERIFY(info.valid);
        QCOMPARE(qint64(info.shoff), layout.shoff);
        QCOMPARE(int(info.shnum), int(layout.shnum));
        QCOMPARE(int(info.shentsize), 64);
        QCOMPARE(info.endOfSectionTable(), layout.endOfSectionTable);
        QCOMPARE(bytes.mid(info.endOfSectionTable()), QByteArray("APPENDIX"));
        QStringList names;
        for (const auto &s : info.sections) {
            names.append(s.name);
        }
        QVERIFY(names.contains(QStringLiteral(".upd_info")));
        QVERIFY(names.contains(QStringLiteral(".shstrtab")));
        const auto it = std::find_if(info.sections.cbegin(), info.sections.cend(), [](const ElfInfo::Section &s) {
            return s.name == QLatin1String(".sha256_sig");
        });
        QVERIFY(it != info.sections.cend());
        QCOMPARE(qint64(it->offset), layout.sections.value(".sha256_sig").first);
        QCOMPARE(qint64(it->size), 1024);
    }

    void sectionCap()
    {
        ElfBuild b;
        b.pieFlag = true;
        for (int i = 0; i < 600; ++i) {
            b.sections.append({".s" + QByteArray::number(i), QByteArray("x")});
        }
        const QByteArray bytes = elf(b);
        const ElfInfo info = parse(bytes);
        QVERIFY(info.valid);
        QVERIFY(info.shnum > 600);
        QCOMPARE(info.sections.size(), 512);
        // The end of the table still counts every header.
        QCOMPARE(info.endOfSectionTable(), qint64(bytes.size()));
    }

    void appImageMagic()
    {
        for (int t : {1, 2}) {
            ElfBuild b;
            b.pieFlag = true;
            b.appImageType = t;
            const ElfInfo info = parse(elf(b));
            QVERIFY(info.valid);
            QCOMPARE(info.appImageType, t);
        }
        ElfBuild b;
        b.pieFlag = true;
        QByteArray bytes = elf(b);
        bytes[8] = 'A';
        bytes[9] = 'I';
        bytes[10] = 3; // unknown type
        QCOMPARE(parse(bytes).appImageType, 0);
    }

    void notElf()
    {
        QVERIFY(!parse({}).valid);
        QVERIFY(!parse("#!/bin/sh\n").valid);
        QVERIFY(!parse(QByteArray("\x7f" "ELF", 4)).valid);
        QByteArray badClass = pieWithX11();
        badClass[4] = 3;
        QVERIFY(!parse(badClass).valid);
        QByteArray badData = pieWithX11();
        badData[5] = 0;
        QVERIFY(!parse(badData).valid);
    }

    void truncatedHeader()
    {
        const QByteArray full = pieWithX11();
        QVERIFY(!parse(full.left(40)).valid); // ELF64 header is 64 bytes
        ElfBuild b;
        b.is64 = false;
        b.type = 2;
        QVERIFY(!parse(elf(b).left(51)).valid);
        // Header complete but the section table cut off.
        QVERIFY(!parse(full.left(full.size() - 10)).valid);
    }

    void tablesPastEof()
    {
        ElfLayout l;
        const QByteArray full = elf(ElfBuild{.interp = "/lib/ld.so", .pieFlag = true}, &l);
        QByteArray ph = full;
        setU64(ph, 0x20, quint64(full.size()) + 100);
        QVERIFY(!parse(ph).valid);
        QByteArray sh = full;
        setU64(sh, 0x28, quint64(full.size()));
        QVERIFY(!parse(sh).valid);
        QByteArray huge = full;
        setU64(huge, 0x28, 0xfffffffffffffff0ull); // wraps around without overflow checks
        QVERIFY(!parse(huge).valid);
        QByteArray many = full;
        setU16(many, 0x3C, 0xFFFF);
        QVERIFY(!parse(many).valid);
        QByteArray manyPh = full;
        setU16(manyPh, 0x38, 0xFFFF);
        QVERIFY(!parse(manyPh).valid);
    }

    void overlappingAndSmallEntries()
    {
        const QByteArray full = pieWithX11();
        QByteArray overlap = full;
        setU64(overlap, 0x20, 8); // program headers inside the ELF header
        QVERIFY(!parse(overlap).valid);
        QByteArray shOverlap = full;
        setU64(shOverlap, 0x28, 0);
        QVERIFY(!parse(shOverlap).valid);
        QByteArray smallPh = full;
        setU16(smallPh, 0x36, 8);
        QVERIFY(!parse(smallPh).valid);
        QByteArray smallSh = full;
        setU16(smallSh, 0x3A, 8);
        QVERIFY(!parse(smallSh).valid);
    }

    void noSectionsIsValid()
    {
        QByteArray stripped = pieWithX11();
        setU16(stripped, 0x3C, 0);
        setU64(stripped, 0x28, 0);
        const ElfInfo info = parse(stripped);
        QVERIFY(info.valid);
        QVERIFY(info.sections.isEmpty());
        QCOMPARE(info.needed.size(), 2); // found through the program headers
    }

    void unterminatedStrings()
    {
        ElfLayout l;
        ElfBuild b;
        b.interp = "/lib64/ld-linux-x86-64.so.2";
        b.needed = {"libX11.so.6"};
        b.pieFlag = true;
        QByteArray bytes = elf(b, &l);
        // DT_STRSZ shrunk so that "libX11.so.6" has no terminator inside the table.
        const qint64 dyn = l.dynamicOffset;
        QCOMPARE(qint64(quint8(bytes[dyn + 16])), 5); // DT_STRTAB entry follows DT_NEEDED
        setU64(bytes, dyn + 32 + 8, 5);
        const ElfInfo info = parse(bytes);
        QVERIFY(info.valid);
        QVERIFY(info.needed.isEmpty());
        QVERIFY(!info.gui);

        // An interpreter string without NUL inside its segment is dropped.
        QByteArray interp = elf(b, &l);
        const qint64 pathOff = l.ehsize + l.phnum * l.phentsize;
        interp[pathOff + 27] = 'X'; // overwrite the terminating NUL
        const ElfInfo i2 = parse(interp);
        QVERIFY(i2.valid);
        QVERIFY(i2.interp.isEmpty());
        QCOMPARE(int(i2.type), int(ElfInfo::Type::Pie)); // PT_INTERP still present

        // A DT_NEEDED offset beyond the table.
        QByteArray far = elf(b, &l);
        setU64(far, l.dynamicOffset + 8, 0x7fffffff);
        QVERIFY(parse(far).needed.isEmpty());
    }

    void sectionNamesOutOfRange()
    {
        ElfLayout l;
        QByteArray bytes = elf(ElfBuild{.pieFlag = true, .sections = {{".a", "1"}}}, &l);
        setU16(bytes, 0x3E, 999); // shstrndx out of range
        const ElfInfo info = parse(bytes);
        QVERIFY(info.valid);
        QVERIFY(!info.sections.isEmpty());
        for (const auto &s : info.sections) {
            QVERIFY(s.name.isEmpty());
        }
    }

    void mutationLoop()
    {
        QList<QByteArray> fixtures{pieWithX11(), elf(ElfBuild{.type = 2}), elf(ElfBuild{.is64 = false, .bigEndian = true, .needed = {"libGL.so.1"}}),
                                   elf(ElfBuild{.pieFlag = true, .appImageType = 2, .sections = {{".sha256_sig", QByteArray(64, 'S')}}})};
        int parsed = 0;
        for (const QByteArray &f : std::as_const(fixtures)) {
            for (quint32 i = 0; i < 2000; ++i) {
                const ElfInfo info = parse(mutate(f, 0x5eed0000u + i));
                QVERIFY(info.needed.size() <= 256);
                QVERIFY(info.sections.size() <= 512);
                QVERIFY(info.interp.size() <= 4096);
                parsed += info.valid ? 1 : 0;
            }
        }
        QVERIFY(parsed > 0); // some mutations still parse
        for (quint32 i = 0; i < 500; ++i) {
            QVERIFY(!parse(noise(i, int(i % 300))).valid);
        }
    }
};

QTEST_GUILESS_MAIN(TestElf)
#include "tst_elf.moc"
