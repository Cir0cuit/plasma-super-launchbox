// SPDX-License-Identifier: GPL-2.0-or-later
//
// See fixtures.h. The byte generators write little-endian structures field by field, so a test
// can read them back with any conforming parser; they make no attempt at being runnable programs.

#include "fixtures.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>

#include <zlib.h>

#include "jsonutil.h"

namespace SLB::Test
{
namespace
{
// Little-endian writer with patching.
class Bytes
{
public:
    QByteArray data;

    int size() const
    {
        return int(data.size());
    }
    void u8(quint8 v)
    {
        data.append(char(v));
    }
    void u16(quint16 v)
    {
        u8(quint8(v & 0xff));
        u8(quint8(v >> 8));
    }
    void u32(quint32 v)
    {
        u16(quint16(v & 0xffff));
        u16(quint16(v >> 16));
    }
    void u64(quint64 v)
    {
        u32(quint32(v & 0xffffffffu));
        u32(quint32(v >> 32));
    }
    void word(bool is64, quint64 v) // ELF address/offset size
    {
        if (is64) {
            u64(v);
        } else {
            u32(quint32(v));
        }
    }
    void raw(const QByteArray &b)
    {
        data.append(b);
    }
    void zeros(int n)
    {
        data.append(QByteArray(n, '\0'));
    }
    void align(int n)
    {
        while (data.size() % n) {
            data.append('\0');
        }
    }
    void put16(int at, quint16 v)
    {
        data[at] = char(v & 0xff);
        data[at + 1] = char(v >> 8);
    }
    void put32(int at, quint32 v)
    {
        put16(at, quint16(v & 0xffff));
        put16(at + 2, quint16(v >> 16));
    }
};

void applyMode(const QString &path, int mode)
{
    QFile::setPermissions(path, permissionsFromMode(mode));
}
}

// ---------------------------------------------------------------------------- TempTree

TempTree::TempTree()
    : m_dir(std::make_shared<QTemporaryDir>(QDir::tempPath() + QStringLiteral("/slb-tree-XXXXXX")))
{
}

QString TempTree::root() const
{
    return m_dir->path();
}

QString TempTree::path(const QString &rel) const
{
    return rel.isEmpty() ? root() : root() + QLatin1Char('/') + rel;
}

QString TempTree::write(const QString &rel, const QByteArray &bytes, int mode)
{
    const QString p = path(rel);
    QDir().mkpath(QFileInfo(p).absolutePath());
    QFile file(p);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return {};
    }
    file.write(bytes);
    file.close();
    applyMode(p, mode);
    return p;
}

QString TempTree::mkdir(const QString &rel, int mode)
{
    const QString p = path(rel);
    QDir().mkpath(p);
    applyMode(p, mode);
    return p;
}

QString TempTree::symlink(const QString &rel, const QString &target)
{
    const QString p = path(rel);
    QDir().mkpath(QFileInfo(p).absolutePath());
    QFile::remove(p);
    QFile::link(target, p);
    return p;
}

// ---------------------------------------------------------------------------- ELF

QByteArray elf(const ElfSpec &s)
{
    const bool w = s.is64;
    const int ehsize = w ? 64 : 52;
    const int phentsize = w ? 56 : 32;
    const int shentsize = w ? 64 : 40;
    const int dynentsize = w ? 16 : 8;
    const bool hasInterp = !s.interp.isEmpty();
    const bool hasDynamic = !s.needed.isEmpty() || s.pie;
    const quint64 base = s.pie ? 0 : 0x400000;

    // string tables
    QByteArray dynstr("\0", 1);
    QList<quint32> neededOffsets;
    for (const QString &n : s.needed) {
        neededOffsets.append(quint32(dynstr.size()));
        dynstr.append(n.toUtf8());
        dynstr.append('\0');
    }
    QByteArray shstrtab("\0", 1);
    auto addName = [&shstrtab](const char *name) {
        const quint32 off = quint32(shstrtab.size());
        shstrtab.append(name);
        shstrtab.append('\0');
        return off;
    };
    const quint32 nInterp = hasInterp ? addName(".interp") : 0;
    const quint32 nDynstr = hasDynamic ? addName(".dynstr") : 0;
    const quint32 nDynamic = hasDynamic ? addName(".dynamic") : 0;
    const quint32 nShstrtab = addName(".shstrtab");

    const int phnum = 1 + (hasInterp ? 1 : 0) + (hasDynamic ? 1 : 0);
    int offset = ehsize + phnum * phentsize;
    const QByteArray interpBytes = s.interp.toUtf8() + QByteArray("\0", 1);
    const int offInterp = offset;
    if (hasInterp) {
        offset += int(interpBytes.size());
    }
    const int offDynstr = offset;
    if (hasDynamic) {
        offset += int(dynstr.size());
    }
    offset = (offset + 7) & ~7;
    const int offDynamic = offset;
    const int dynCount = hasDynamic ? int(s.needed.size()) + 2 + (s.pie ? 1 : 0) + 1 : 0;
    offset += dynCount * dynentsize;
    const int offShstrtab = offset;
    offset += int(shstrtab.size());
    offset = (offset + 7) & ~7;
    const int shoff = offset;
    const int shnum = 1 + (hasInterp ? 1 : 0) + (hasDynamic ? 2 : 0) + 1;
    const int loadSize = shoff;

    Bytes b;
    // e_ident
    b.raw(QByteArray("\x7f" "ELF", 4));
    b.u8(w ? 2 : 1); // class
    b.u8(1); // little endian
    b.u8(1); // version
    b.u8(0); // OS ABI
    if (s.appImageType > 0) {
        b.u8('A');
        b.u8('I');
        b.u8(quint8(s.appImageType));
        b.zeros(5);
    } else {
        b.zeros(8);
    }
    b.u16(s.pie ? 3 : 2); // e_type ET_DYN / ET_EXEC
    b.u16(s.machine);
    b.u32(1); // e_version
    b.word(w, base + quint64(loadSize)); // e_entry (anywhere inside the image)
    b.word(w, quint64(ehsize)); // e_phoff
    b.word(w, quint64(shoff)); // e_shoff
    b.u32(0); // e_flags
    b.u16(quint16(ehsize));
    b.u16(quint16(phentsize));
    b.u16(quint16(phnum));
    b.u16(quint16(shentsize));
    b.u16(quint16(shnum));
    b.u16(quint16(shnum - 1)); // e_shstrndx: last section

    auto phdr = [&](quint32 type, quint32 flags, quint64 off, quint64 size, quint64 align) {
        b.u32(type);
        if (w) {
            b.u32(flags);
            b.u64(off);
            b.u64(base + off);
            b.u64(base + off);
            b.u64(size);
            b.u64(size);
            b.u64(align);
        } else {
            b.u32(quint32(off));
            b.u32(quint32(base + off));
            b.u32(quint32(base + off));
            b.u32(quint32(size));
            b.u32(quint32(size));
            b.u32(flags);
            b.u32(quint32(align));
        }
    };
    if (hasInterp) {
        phdr(3, 4, quint64(offInterp), quint64(interpBytes.size()), 1); // PT_INTERP
    }
    phdr(1, 5, 0, quint64(loadSize), 0x1000); // PT_LOAD
    if (hasDynamic) {
        phdr(2, 6, quint64(offDynamic), quint64(dynCount * dynentsize), 8); // PT_DYNAMIC
    }
    if (hasInterp) {
        b.raw(interpBytes);
    }
    if (hasDynamic) {
        b.raw(dynstr);
    }
    b.align(8);
    if (hasDynamic) {
        auto dyn = [&](quint64 tag, quint64 val) {
            b.word(w, tag);
            b.word(w, val);
        };
        for (quint32 off : std::as_const(neededOffsets)) {
            dyn(1, off); // DT_NEEDED
        }
        dyn(5, base + quint64(offDynstr)); // DT_STRTAB
        dyn(10, quint64(dynstr.size())); // DT_STRSZ
        if (s.pie) {
            dyn(0x6ffffffb, 0x08000000); // DT_FLAGS_1 = DF_1_PIE
        }
        dyn(0, 0); // DT_NULL
    }
    b.raw(shstrtab);
    b.align(8);

    auto shdr = [&](quint32 name, quint32 type, quint64 flags, quint64 off, quint64 size, quint32 link, quint64 align, quint64 entsize) {
        b.u32(name);
        b.u32(type);
        b.word(w, flags);
        b.word(w, flags & 2 ? base + off : 0);
        b.word(w, off);
        b.word(w, size);
        b.u32(link);
        b.u32(0);
        b.word(w, align);
        b.word(w, entsize);
    };
    b.zeros(shentsize); // SHT_NULL
    int index = 1;
    if (hasInterp) {
        shdr(nInterp, 1, 2, quint64(offInterp), quint64(interpBytes.size()), 0, 1, 0);
        ++index;
    }
    if (hasDynamic) {
        const int dynstrIndex = index;
        shdr(nDynstr, 3, 2, quint64(offDynstr), quint64(dynstr.size()), 0, 1, 0);
        shdr(nDynamic, 6, 3, quint64(offDynamic), quint64(dynCount * dynentsize), quint32(dynstrIndex), 8, quint64(dynentsize));
    }
    shdr(nShstrtab, 3, 0, quint64(offShstrtab), quint64(shstrtab.size()), 0, 1, 0);
    b.raw(s.appendix);
    return b.data;
}

// ---------------------------------------------------------------------------- PE

QByteArray pe(const PeSpec &s)
{
    const bool plus = s.machine == 0x8664 || s.machine == 0xAA64;
    const int optSize = plus ? 240 : 224;
    Bytes b;
    b.raw("MZ");
    b.zeros(0x3c - 2);
    b.u32(0x80); // e_lfanew
    b.zeros(0x80 - b.size());
    b.raw(QByteArray("PE\0\0", 4));
    // COFF header
    b.u16(s.machine);
    b.u16(1); // sections
    b.u32(0);
    b.u32(0);
    b.u32(0);
    b.u16(quint16(optSize));
    quint16 characteristics = 0x0002; // EXECUTABLE_IMAGE
    if (plus) {
        characteristics |= 0x0020; // LARGE_ADDRESS_AWARE
    } else {
        characteristics |= 0x0100; // 32BIT_MACHINE
    }
    if (s.dll) {
        characteristics |= 0x2000;
    }
    b.u16(characteristics);
    // optional header
    const int optStart = b.size();
    b.u16(plus ? 0x20b : 0x10b);
    b.u8(14); // linker version
    b.u8(0);
    b.u32(0x200); // SizeOfCode
    b.u32(0); // SizeOfInitializedData
    b.u32(0); // SizeOfUninitializedData
    b.u32(0x1000); // AddressOfEntryPoint
    b.u32(0x1000); // BaseOfCode
    if (plus) {
        b.u64(0x140000000ull); // ImageBase
    } else {
        b.u32(0x1000); // BaseOfData
        b.u32(0x400000); // ImageBase
    }
    b.u32(0x1000); // SectionAlignment
    b.u32(0x200); // FileAlignment
    b.u16(6);
    b.u16(0); // OS version
    b.u16(0);
    b.u16(0); // image version
    b.u16(6);
    b.u16(0); // subsystem version
    b.u32(0); // Win32VersionValue
    b.u32(0x2000); // SizeOfImage
    b.u32(0x200); // SizeOfHeaders
    b.u32(0); // CheckSum
    Q_ASSERT(b.size() - optStart == 68);
    b.u16(s.gui ? 2 : 3); // Subsystem: WINDOWS_GUI / WINDOWS_CUI
    b.u16(0); // DllCharacteristics
    for (int i = 0; i < 4; ++i) {
        b.word(plus, 0x100000); // stack/heap reserve/commit
    }
    b.u32(0); // LoaderFlags
    b.u32(16); // NumberOfRvaAndSizes
    for (int i = 0; i < 16; ++i) {
        if (i == 14 && s.dotNet) {
            b.u32(0x1000); // CLR runtime header in .text
            b.u32(72);
        } else {
            b.u32(0);
            b.u32(0);
        }
    }
    Q_ASSERT(b.size() - optStart == optSize);
    // section table
    b.raw(QByteArray(".text\0\0\0", 8));
    b.u32(0x200); // VirtualSize
    b.u32(0x1000); // VirtualAddress
    b.u32(0x200); // SizeOfRawData
    b.u32(0x200); // PointerToRawData
    b.u32(0);
    b.u32(0);
    b.u16(0);
    b.u16(0);
    b.u32(0x60000020); // CODE | EXECUTE | READ
    b.zeros(0x200 - b.size());
    // .text raw data
    const int text = b.size();
    b.zeros(0x200);
    if (s.dotNet) {
        b.put32(text, 72); // IMAGE_COR20_HEADER.cb
        b.put16(text + 4, 2); // MajorRuntimeVersion
        b.put16(text + 6, 5); // MinorRuntimeVersion
    }
    return b.data;
}

// ---------------------------------------------------------------------------- zip

QByteArray zipStored(const QList<QPair<QString, QByteArray>> &entries)
{
    Bytes b;
    Bytes central;
    for (const auto &entry : entries) {
        const QByteArray name = entry.first.toUtf8();
        const QByteArray &data = entry.second;
        const quint32 crc = quint32(crc32(0L, reinterpret_cast<const Bytef *>(data.constData()), uInt(data.size())));
        const quint32 localOffset = quint32(b.size());
        b.u32(0x04034b50);
        b.u16(20); // version needed
        b.u16(0); // flags
        b.u16(0); // method: stored
        b.u16(0); // time
        b.u16(0x21); // date 1980-01-01
        b.u32(crc);
        b.u32(quint32(data.size()));
        b.u32(quint32(data.size()));
        b.u16(quint16(name.size()));
        b.u16(0); // extra
        b.raw(name);
        b.raw(data);

        central.u32(0x02014b50);
        central.u16(20); // version made by
        central.u16(20); // version needed
        central.u16(0);
        central.u16(0);
        central.u16(0);
        central.u16(0x21);
        central.u32(crc);
        central.u32(quint32(data.size()));
        central.u32(quint32(data.size()));
        central.u16(quint16(name.size()));
        central.u16(0); // extra
        central.u16(0); // comment
        central.u16(0); // disk
        central.u16(0); // internal attributes
        central.u32(0); // external attributes
        central.u32(localOffset);
        central.raw(name);
    }
    const quint32 cdOffset = quint32(b.size());
    b.raw(central.data);
    b.u32(0x06054b50);
    b.u16(0);
    b.u16(0);
    b.u16(quint16(entries.size()));
    b.u16(quint16(entries.size()));
    b.u32(quint32(central.size()));
    b.u32(cdOffset);
    b.u16(0); // comment length
    return b.data;
}

// ---------------------------------------------------------------------------- text files

QByteArray script(const QByteArray &shebangLine, const QByteArray &body)
{
    if (shebangLine.isEmpty()) {
        return body;
    }
    QByteArray out = shebangLine;
    if (!out.endsWith('\n')) {
        out.append('\n');
    }
    return out + body;
}

QByteArray desktopFile(const QList<QPair<QString, QString>> &keys, const QString &group)
{
    QByteArray out = "[" + group.toUtf8() + "]\n";
    for (const auto &kv : keys) {
        out += kv.first.toUtf8() + "=" + kv.second.toUtf8() + "\n";
    }
    return out;
}

// ---------------------------------------------------------------------------- values

Paths scratchPaths()
{
    return Paths::fromEnvironment();
}

ToolSnapshot fakeTools()
{
    ToolSnapshot t;
    t.systemdUser = true;
    t.systemdVersion = 259;
    t.graphicalSessionActive = true;
    t.systemdRun = QStringLiteral("/usr/bin/systemd-run");
    t.systemctl = QStringLiteral("/usr/bin/systemctl");
    t.journalctl = QStringLiteral("/usr/bin/journalctl");
    t.sh = QStringLiteral("/bin/sh");
    t.bash = QStringLiteral("/usr/bin/bash");
    t.stdbuf = QStringLiteral("/usr/bin/stdbuf");
    t.terminals = {
        TerminalInfo{QStringLiteral("konsole"), QStringLiteral("Konsole"), QStringLiteral("/usr/bin/konsole"), true},
        TerminalInfo{QStringLiteral("xterm"), QStringLiteral("XTerm"), QStringLiteral("/usr/bin/xterm"), true},
    };
    t.kdeTerminalApplication = QStringLiteral("konsole");
    t.defaultTerminalId = QStringLiteral("konsole");
    t.pkexec = QStringLiteral("/usr/bin/pkexec");
    t.pkexecSetuid = true;
    t.sudo = QStringLiteral("/usr/bin/sudo");
    t.kdesu = QStringLiteral("/usr/lib64/libexec/kf6/kdesu");
    t.run0 = QStringLiteral("/usr/bin/run0");
    t.helperInstalled = true;
    t.policyInstalled = true;
    t.xvfbRun = QStringLiteral("/usr/bin/xvfb-run");
    t.xhost = QStringLiteral("/usr/bin/xhost");
    t.gpg = QStringLiteral("/usr/bin/gpg");
    t.unsquashfs = QStringLiteral("/usr/bin/unsquashfs");
    t.flatpak = QStringLiteral("/usr/bin/flatpak");
    t.wine = QStringLiteral("/usr/bin/wine");
    t.umuRun = QStringLiteral("/usr/bin/umu-run");
    t.wineRunners = {
        WineRunnerInfo{QStringLiteral("wine"), QStringLiteral("wine"), QStringLiteral("Wine"), QStringLiteral("/usr/bin/wine"), QStringLiteral("10.0")},
        WineRunnerInfo{QStringLiteral("umu"), QStringLiteral("umu"), QStringLiteral("umu-launcher"), QStringLiteral("/usr/bin/umu-run"), QString()},
    };
    t.javas = {JavaInfo{QStringLiteral("/usr/bin/java"), QStringLiteral("/usr/lib/jvm/java-21-openjdk"), true}};
    t.steamRoot = QStringLiteral("/home/alice/.local/share/Steam");
    t.fusermount = true;
    t.libfuse2 = true;
    t.tmpNoexec = false;
    t.distroId = QStringLiteral("fedora");
    t.userName = QStringLiteral("alice");
    t.uid = 1000;
    t.homeDir = QStringLiteral("/home/alice");
    t.unitUser = QStringLiteral("alice");
    t.waylandDisplay = QStringLiteral("wayland-0");
    t.display = QStringLiteral(":0");
    t.xauthority = QStringLiteral("/run/user/1000/xauth_AbCdEf");
    t.xdgRuntimeDir = QStringLiteral("/run/user/1000");
    t.userCgroupControllers = {QStringLiteral("cpu"), QStringLiteral("io"), QStringLiteral("memory"), QStringLiteral("pids")};
    t.sleep = QStringLiteral("/usr/bin/sleep");
    return t;
}

ItemInfo item(const QString &path, Kind kind)
{
    ItemInfo info;
    info.key = path;
    info.itemId = QString::fromLatin1(QCryptographicHash::hash(path.toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
    info.path = path;
    info.canonicalPath = path;
    info.folderId = QStringLiteral("extra");
    info.kind = kind;
    info.executable = true;
    const QString fileName = QFileInfo(path).fileName();
    info.hiddenFile = fileName.startsWith(QLatin1Char('.'));
    info.scannedName = fileName;
    info.fallbackIcon = QStringLiteral("application-x-executable");
    return info;
}
}
