// SPDX-License-Identifier: GPL-2.0-or-later
//
// See elf.h. Implementation notes:
//
//  * Every read goes through readAt(), which refuses ranges outside [0, dev.size()) and never
//    allocates more than the requested (capped) length. Integer arithmetic on offsets is done in
//    quint64 with explicit overflow checks, so a hostile e_shoff near 2^64 cannot wrap around.
//  * Caps: program headers 512 entries, dynamic entries 16384, DT_NEEDED 256 names, sections
//    512, every string 4096 bytes. A string that is not NUL-terminated within its table (or the
//    cap) is skipped, never read past.
//  * valid = false when the ELF header itself is unusable: bad magic/class/data, a program or
//    section header table that overlaps the ELF header, lies (partly) past the end of the device,
//    or has an entry size smaller than the format's. Missing optional parts (no PT_DYNAMIC, an
//    unmappable DT_STRTAB, shnum 0) leave the file valid with empty lists.
//  * appImageType is taken from e_ident[8..10] as soon as the magic and class are readable, also
//    for a file whose later headers are broken, so a truncated AppImage is still recognised.
//  * File type: ET_EXEC → Exec; ET_DYN with PT_INTERP → Pie; ET_DYN with DT_FLAGS_1 & DF_1_PIE
//    and no PT_INTERP → StaticPie; any other ET_DYN → SharedLib.
//  * DT_STRTAB is a virtual address; it is mapped to a file offset through the PT_LOAD segments.
//    When no segment maps it, the section named ".dynstr" is used instead.

#include "elf.h"

#include <QByteArray>

#include <algorithm>
#include <limits>

namespace SLB::Formats
{
namespace
{
constexpr int kMaxProgramHeaders = 512;
constexpr int kMaxDynamicEntries = 16384;
constexpr int kMaxNeeded = 256;
constexpr int kMaxSections = 512;
constexpr int kMaxString = 4096;

constexpr quint32 PT_LOAD = 1;
constexpr quint32 PT_DYNAMIC = 2;
constexpr quint32 PT_INTERP = 3;
constexpr quint64 DT_NULL = 0;
constexpr quint64 DT_NEEDED = 1;
constexpr quint64 DT_STRTAB = 5;
constexpr quint64 DT_STRSZ = 10;
constexpr quint64 DT_FLAGS_1 = 0x6ffffffb;
constexpr quint64 DF_1_PIE = 0x08000000;

/// Reads exactly len bytes at off, or returns an empty array when the range is not inside the device.
QByteArray readAt(QIODevice &dev, quint64 off, quint64 len)
{
    const qint64 size = dev.size();
    if (size < 0 || len == 0 || off > quint64(size) || len > quint64(size) - off || len > quint64(std::numeric_limits<int>::max())) {
        return {};
    }
    if (!dev.seek(qint64(off))) {
        return {};
    }
    QByteArray out = dev.read(qint64(len));
    if (quint64(out.size()) != len) {
        return {};
    }
    return out;
}

bool rangeInside(quint64 off, quint64 len, quint64 size)
{
    return off <= size && len <= size - off;
}

/// Overflow-checked a * b, saturating at UINT64_MAX.
quint64 mulSat(quint64 a, quint64 b)
{
    if (a != 0 && b > std::numeric_limits<quint64>::max() / a) {
        return std::numeric_limits<quint64>::max();
    }
    return a * b;
}

quint64 addSat(quint64 a, quint64 b)
{
    if (b > std::numeric_limits<quint64>::max() - a) {
        return std::numeric_limits<quint64>::max();
    }
    return a + b;
}

class Reader
{
public:
    Reader(const QByteArray &bytes, bool le)
        : m_bytes(bytes)
        , m_le(le)
    {
    }
    bool has(int off, int len) const
    {
        return off >= 0 && len >= 0 && off <= m_bytes.size() && len <= m_bytes.size() - off;
    }
    quint64 u(int off, int len) const
    {
        if (!has(off, len)) {
            return 0;
        }
        quint64 v = 0;
        for (int i = 0; i < len; ++i) {
            const quint64 byte = quint8(m_bytes[off + (m_le ? len - 1 - i : i)]);
            v = (v << 8) | byte;
        }
        return v;
    }
    quint16 u16(int off) const
    {
        return quint16(u(off, 2));
    }
    quint32 u32(int off) const
    {
        return quint32(u(off, 4));
    }
    quint64 u64(int off) const
    {
        return u(off, 8);
    }
    quint64 word(int off, bool is64) const
    {
        return is64 ? u64(off) : u32(off);
    }

private:
    const QByteArray &m_bytes;
    bool m_le;
};

struct Segment {
    quint32 type = 0;
    quint64 offset = 0, vaddr = 0, filesz = 0;
};

/// The NUL-terminated string at table[off], bounded by the table, kMaxString and the device.
/// Returns false when there is no terminator inside those bounds.
bool readString(QIODevice &dev, quint64 tableOff, quint64 tableSize, quint64 off, QString *out)
{
    if (off >= tableSize) {
        return false;
    }
    const quint64 avail = std::min<quint64>(tableSize - off, kMaxString);
    const quint64 devSize = quint64(std::max<qint64>(dev.size(), 0));
    const quint64 start = addSat(tableOff, off);
    if (start >= devSize) {
        return false;
    }
    const QByteArray bytes = readAt(dev, start, std::min(avail, devSize - start));
    const int nul = bytes.indexOf('\0');
    if (nul < 0) {
        return false;
    }
    *out = QString::fromUtf8(bytes.constData(), nul);
    return true;
}

QString machineName(quint16 m, bool is64)
{
    switch (m) {
    case 62:
        return QStringLiteral("x86_64");
    case 183:
        return QStringLiteral("aarch64");
    case 3:
        return QStringLiteral("i386");
    case 40:
        return QStringLiteral("arm");
    case 243:
        return is64 ? QStringLiteral("riscv64") : QStringLiteral("riscv32");
    case 258:
        return is64 ? QStringLiteral("loongarch64") : QStringLiteral("loongarch32");
    default:
        return QStringLiteral("0x") + QString::number(m, 16);
    }
}
}

qint64 ElfInfo::endOfSectionTable() const
{
    const quint64 end = addSat(shoff, mulSat(shentsize, shnum));
    if (end > quint64(std::numeric_limits<qint64>::max())) {
        return std::numeric_limits<qint64>::max();
    }
    return qint64(end);
}

ElfInfo readElf(QIODevice &dev)
{
    ElfInfo info;
    if (!dev.isOpen() || !dev.isReadable()) {
        return info;
    }
    const QByteArray ident = readAt(dev, 0, 16);
    if (ident.size() != 16 || !ident.startsWith("\x7f" "ELF")) {
        return info;
    }
    const quint8 cls = quint8(ident[4]);
    const quint8 data = quint8(ident[5]);
    if ((cls != 1 && cls != 2) || (data != 1 && data != 2)) {
        return info;
    }
    info.is64 = cls == 2;
    info.littleEndian = data == 1;
    if (ident[8] == 'A' && ident[9] == 'I' && (ident[10] == 1 || ident[10] == 2)) {
        info.appImageType = ident[10];
    }

    const bool w = info.is64;
    const int ehsize = w ? 64 : 52;
    const QByteArray ehdr = readAt(dev, 0, quint64(ehsize));
    if (ehdr.size() != ehsize) {
        return info;
    }
    const Reader h(ehdr, info.littleEndian);
    const quint16 type = h.u16(16);
    info.machine = h.u16(18);
    info.machineName = machineName(info.machine, info.is64);
    const quint64 phoff = h.word(w ? 0x20 : 0x1C, w);
    info.shoff = h.word(w ? 0x28 : 0x20, w);
    const quint16 phentsize = h.u16(w ? 0x36 : 0x2A);
    const quint16 phnum = h.u16(w ? 0x38 : 0x2C);
    info.shentsize = h.u16(w ? 0x3A : 0x2E);
    info.shnum = h.u16(w ? 0x3C : 0x30);
    info.shstrndx = h.u16(w ? 0x3E : 0x32);

    const quint64 devSize = quint64(dev.size());
    const int minPh = w ? 56 : 32;
    const int minSh = w ? 64 : 40;

    // Header tables: in bounds, not overlapping the ELF header, entry sizes large enough.
    if (phnum > 0) {
        if (phentsize < minPh || phoff < quint64(ehsize) || !rangeInside(phoff, mulSat(phentsize, phnum), devSize)) {
            return info;
        }
    }
    if (info.shnum > 0) {
        if (info.shentsize < minSh || info.shoff < quint64(ehsize) || !rangeInside(info.shoff, mulSat(info.shentsize, info.shnum), devSize)) {
            return info;
        }
    }
    info.valid = true;

    // Program headers.
    QList<Segment> segments;
    bool hasInterp = false;
    const int phCount = std::min<int>(phnum, kMaxProgramHeaders);
    if (phCount > 0) {
        const QByteArray table = readAt(dev, phoff, quint64(phentsize) * quint64(phCount));
        const Reader r(table, info.littleEndian);
        for (int i = 0; i < phCount; ++i) {
            const int b = i * phentsize;
            Segment s;
            s.type = r.u32(b);
            if (w) {
                s.offset = r.u64(b + 8);
                s.vaddr = r.u64(b + 16);
                s.filesz = r.u64(b + 32);
            } else {
                s.offset = r.u32(b + 4);
                s.vaddr = r.u32(b + 8);
                s.filesz = r.u32(b + 16);
            }
            segments.append(s);
            if (s.type == PT_INTERP && !hasInterp) {
                hasInterp = true;
                QString interp;
                if (rangeInside(s.offset, s.filesz, devSize) && readString(dev, s.offset, s.filesz, 0, &interp)) {
                    info.interp = interp;
                }
            }
        }
    }

    // Section headers (names resolved through shstrndx).
    const int shCount = std::min<int>(info.shnum, kMaxSections);
    struct RawSection {
        quint32 name = 0;
        quint64 offset = 0, size = 0;
    };
    QList<RawSection> raw;
    if (shCount > 0) {
        const QByteArray table = readAt(dev, info.shoff, quint64(info.shentsize) * quint64(shCount));
        const Reader r(table, info.littleEndian);
        for (int i = 0; i < shCount; ++i) {
            const int b = i * info.shentsize;
            RawSection s;
            s.name = r.u32(b);
            s.offset = w ? r.u64(b + 24) : r.u32(b + 16);
            s.size = w ? r.u64(b + 32) : r.u32(b + 20);
            raw.append(s);
        }
        quint64 strOff = 0, strSize = 0;
        if (info.shstrndx < raw.size()) {
            strOff = raw[info.shstrndx].offset;
            strSize = raw[info.shstrndx].size;
            if (!rangeInside(strOff, strSize, devSize)) {
                strSize = 0;
            }
        }
        for (const RawSection &s : std::as_const(raw)) {
            ElfInfo::Section sec;
            QString name;
            if (strSize > 0 && readString(dev, strOff, strSize, s.name, &name)) {
                sec.name = name;
            }
            sec.offset = s.offset;
            sec.size = s.size;
            info.sections.append(sec);
        }
    }

    // Dynamic section: DT_NEEDED, DT_STRTAB/DT_STRSZ, DT_FLAGS_1.
    bool pieFlag = false;
    for (const Segment &dyn : std::as_const(segments)) {
        if (dyn.type != PT_DYNAMIC) {
            continue;
        }
        const int entSize = w ? 16 : 8;
        if (!rangeInside(dyn.offset, dyn.filesz, devSize)) {
            break;
        }
        const quint64 count = std::min<quint64>(dyn.filesz / quint64(entSize), kMaxDynamicEntries);
        const QByteArray table = readAt(dev, dyn.offset, count * quint64(entSize));
        const Reader r(table, info.littleEndian);
        QList<quint64> neededOffsets;
        quint64 strtab = 0, strsz = 0;
        bool haveStrtab = false;
        for (quint64 i = 0; i < count && table.size() > 0; ++i) {
            const int b = int(i) * entSize;
            const quint64 tag = r.word(b, w);
            const quint64 val = r.word(b + (w ? 8 : 4), w);
            if (tag == DT_NULL) {
                break;
            }
            if (tag == DT_NEEDED && neededOffsets.size() < kMaxNeeded) {
                neededOffsets.append(val);
            } else if (tag == DT_STRTAB) {
                strtab = val;
                haveStrtab = true;
            } else if (tag == DT_STRSZ) {
                strsz = val;
            } else if (tag == DT_FLAGS_1 && (val & DF_1_PIE)) {
                pieFlag = true;
            }
        }
        if (!neededOffsets.isEmpty()) {
            // Map the string table's virtual address to a file offset.
            quint64 strOff = 0;
            bool mapped = false;
            if (haveStrtab) {
                for (const Segment &load : std::as_const(segments)) {
                    if (load.type == PT_LOAD && strtab >= load.vaddr && strtab - load.vaddr < load.filesz) {
                        strOff = load.offset + (strtab - load.vaddr);
                        if (strOff >= load.offset) { // no wrap-around
                            mapped = true;
                        }
                        break;
                    }
                }
            }
            if (!mapped) {
                for (const ElfInfo::Section &s : std::as_const(info.sections)) {
                    if (s.name == QLatin1String(".dynstr")) {
                        strOff = s.offset;
                        if (strsz == 0) {
                            strsz = s.size;
                        }
                        mapped = true;
                        break;
                    }
                }
            }
            if (mapped && strOff < devSize) {
                if (strsz == 0 || strsz > devSize - strOff) {
                    strsz = devSize - strOff;
                }
                for (quint64 off : std::as_const(neededOffsets)) {
                    QString name;
                    if (readString(dev, strOff, strsz, off, &name) && !name.isEmpty()) {
                        info.needed.append(name);
                    }
                }
            }
        }
        break; // only the first PT_DYNAMIC counts
    }

    switch (type) {
    case 2:
        info.type = ElfInfo::Type::Exec;
        break;
    case 3:
        info.type = hasInterp ? ElfInfo::Type::Pie : (pieFlag ? ElfInfo::Type::StaticPie : ElfInfo::Type::SharedLib);
        break;
    default:
        info.type = ElfInfo::Type::Other;
        break;
    }
    info.gui = std::any_of(info.needed.cbegin(), info.needed.cend(), [](const QString &n) {
        return isGuiLibrary(n);
    });
    return info;
}

bool isGuiLibrary(QStringView soname)
{
    static const char *const prefixes[] = {"libX11.so",    "libxcb.so",   "libwayland-client.so", "libQt5Gui", "libQt6Gui",
                                           "libgtk-",      "libgdk-",     "libSDL2",              "libSDL3",   "libGL.so",
                                           "libEGL",       "libvulkan",   "libglfw",              "libSFML-graphics"};
    for (const char *p : prefixes) {
        if (soname.startsWith(QLatin1StringView(p))) {
            return true;
        }
    }
    return false;
}
}
