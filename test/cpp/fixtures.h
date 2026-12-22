// SPDX-License-Identifier: GPL-2.0-or-later
//
// Shared test fixtures: temporary trees with modes, generators of minimal but valid ELF / PE /
// zip / script / desktop bytes, Paths and a ToolSnapshot for tests, and a consistent ItemInfo. The
// format-specific fixtures used only by the format parser tests are in formatfixtures.h.
//
//  * TempTree: a QTemporaryDir under $TMPDIR (the test home); write/mkdir set the given mode and
//    create missing parents (0755). Copies share the directory; it is removed with the last copy.
//  * elf(ElfSpec): ELF header (32/64-bit, little endian, the machine), program headers (PT_LOAD,
//    PT_INTERP when interp is set, PT_DYNAMIC when there are DT_NEEDED entries or the file is a PIE),
//    a dynamic section with DT_NEEDED/DT_STRTAB/DT_STRSZ (+ DT_FLAGS_1 DF_1_PIE for PIEs), section
//    headers (.interp .dynstr .dynamic .shstrtab) and the AppImage magic in e_ident[8..10] when
//    appImageType > 0. `appendix` follows the section header table (where an AppImage's squashfs
//    starts). e_type is ET_DYN for pie, else ET_EXEC; static = no interp and no needed.
//  * pe(PeSpec): DOS header + "PE\0\0" + COFF header + optional header (PE32+ for x86-64/ARM64,
//    else PE32) with the subsystem, the CLR data directory when dotNet, one .text section; no
//    resources.
//  * zipStored(entries): stored (uncompressed) entries + central directory + end record (CRC-32
//    from zlib).
//  * scratchPaths(): Paths::fromEnvironment() of the test (every base under the test home /
//    XDG_RUNTIME_DIR; helper/probe/runWrapper from SLB_TEST_LIBEXEC).
//  * fakeTools(): user alice (uid 1000, home /home/alice) with a fixed set of tools.
//  * item(path, kind): key = canonicalPath = path, itemId = first 12 hex of sha1(key), names from
//    the file name, executable, folder "extra".

#pragma once

#include <QByteArray>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

#include <memory>

#include "itemtypes.h"
#include "paths.h"
#include "toolinfo.h"

class QTemporaryDir;

namespace SLB::Test
{
class TempTree // QTemporaryDir under the test home
{
public:
    TempTree();
    QString root() const;
    QString path(const QString &rel) const;
    QString write(const QString &rel, const QByteArray &bytes, int mode = 0644);
    QString mkdir(const QString &rel, int mode = 0755);
    QString symlink(const QString &rel, const QString &target);

private:
    std::shared_ptr<QTemporaryDir> m_dir;
};

struct ElfSpec {
    quint16 machine = 62;
    bool is64 = true;
    QString interp = QStringLiteral("/lib64/ld-linux-x86-64.so.2");
    QStringList needed;
    bool pie = true;
    int appImageType = 0;
    QByteArray appendix;
};
QByteArray elf(const ElfSpec &s); // minimal valid ELF with PT_INTERP, PT_DYNAMIC/DT_NEEDED, section headers

struct PeSpec {
    bool gui = true;
    bool dll = false;
    bool dotNet = false;
    quint16 machine = 0x8664;
};
QByteArray pe(const PeSpec &s); // DOS stub + PE headers, no resources

QByteArray zipStored(const QList<QPair<QString, QByteArray>> &entries); // stored entries + central directory
QByteArray script(const QByteArray &shebangLine, const QByteArray &body = "echo hi\n");
QByteArray desktopFile(const QList<QPair<QString, QString>> &keys, const QString &group = QStringLiteral("Desktop Entry"));
Paths scratchPaths(); // every base under the test home / XDG_RUNTIME_DIR
ToolSnapshot fakeTools(); // user alice, uid 1000, home /home/alice, a fixed set of tools
ItemInfo item(const QString &path, Kind kind); // key, itemId, names filled consistently
}
