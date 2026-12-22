// SPDX-License-Identifier: GPL-2.0-or-later
//
// See pe.h. Implementation notes:
//
//  * Headers: "MZ", e_lfanew (u32 at 0x3C), "PE\0\0", COFF header, optional header magic 0x10b
//    (PE32) or 0x20b (PE32+). Subsystem at optional header + 68 (2 GUI, 3 console), data
//    directories at + 96 / + 112: entry 2 = resources, entry 14 = CLR header (.NET).
//  * RVA → file offset through the section table (at most 96 sections, the PE limit). A range
//    must lie inside the section's raw data and inside the device; anything else is "not found".
//  * The resource tree is walked iteratively with a fixed depth (type → name → language). At
//    each level the first entry is taken; a directory that points back to itself or to any
//    other directory therefore cannot loop: after three levels a data entry is required.
//    Directories are capped at 4096 entries.
//  * extractPeIcon: the first RT_GROUP_ICON (14) entry in directory order (named entries come
//    first, as in the file), its GRPICONDIR (6-byte header, 14-byte entries ending in a u16
//    RT_ICON id), each RT_ICON (3) image looked up by id, then an .ico is written: 6-byte header,
//    16-byte entries with a u32 offset, image data in entry order. The byte count of an entry is
//    the size of the RT_ICON data actually copied. Group entries whose image is missing are
//    dropped. This is the layout `wrestool -x -t14` writes. The result is empty when it would
//    exceed maxBytes or when no image could be copied.

#include "pe.h"

#include <QList>

#include <algorithm>
#include <limits>
#include <optional>

namespace SLB::Formats
{
namespace
{
constexpr quint32 RT_ICON = 3;
constexpr quint32 RT_GROUP_ICON = 14;
constexpr int kMaxSections = 96;
constexpr int kMaxDirEntries = 4096;
constexpr int kMaxGroupEntries = 256;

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

quint32 le(const QByteArray &b, qint64 off, int len)
{
    if (off < 0 || off + len > b.size()) {
        return 0;
    }
    quint32 v = 0;
    for (int i = len - 1; i >= 0; --i) {
        v = (v << 8) | quint8(b[off + i]);
    }
    return v;
}

struct SectionRange {
    quint32 va = 0, vsize = 0, rawSize = 0, rawPtr = 0;
};

struct Pe {
    bool valid = false;
    PeInfo info;
    QList<SectionRange> sections;
    quint32 rsrcRva = 0, rsrcSize = 0;
};

Pe parse(QIODevice &dev)
{
    Pe pe;
    if (!dev.isOpen() || !dev.isReadable()) {
        return pe;
    }
    const QByteArray dos = readAt(dev, 0, 64);
    if (dos.size() != 64 || !dos.startsWith("MZ")) {
        return pe;
    }
    const quint32 lfanew = le(dos, 0x3C, 4);
    const QByteArray coff = readAt(dev, lfanew, 24);
    if (coff.size() != 24 || !coff.startsWith(QByteArray("PE\0\0", 4))) {
        return pe;
    }
    pe.info.machine = quint16(le(coff, 4, 2));
    const int nsec = int(le(coff, 6, 2));
    const quint32 optSize = le(coff, 20, 2);
    const quint32 characteristics = le(coff, 22, 2);
    pe.info.dll = characteristics & 0x2000;
    const quint64 optOff = quint64(lfanew) + 24;
    const QByteArray opt = readAt(dev, optOff, optSize);
    if (optSize < 2 || opt.size() != int(optSize)) {
        return pe;
    }
    const quint32 magic = le(opt, 0, 2);
    if (magic != 0x10b && magic != 0x20b) {
        return pe;
    }
    const bool plus = magic == 0x20b;
    if (opt.size() >= 70) {
        const quint32 sub = le(opt, 68, 2);
        pe.info.subsystem = sub == 2 ? PeInfo::Subsystem::Gui : (sub == 3 ? PeInfo::Subsystem::Console : PeInfo::Subsystem::Unknown);
    }
    const int ddOff = plus ? 112 : 96;
    const quint32 nRva = opt.size() >= ddOff ? le(opt, ddOff - 4, 4) : 0;
    auto dataDir = [&](quint32 index, quint32 *rva, quint32 *size) {
        const qint64 o = ddOff + qint64(index) * 8;
        if (index >= nRva || o + 8 > opt.size()) {
            *rva = 0;
            *size = 0;
            return;
        }
        *rva = le(opt, o, 4);
        *size = le(opt, o + 4, 4);
    };
    quint32 clrRva = 0, clrSize = 0;
    dataDir(14, &clrRva, &clrSize);
    pe.info.dotNet = clrRva != 0;
    dataDir(2, &pe.rsrcRva, &pe.rsrcSize);
    pe.valid = true;
    pe.info.valid = true;

    const int count = std::min(nsec, kMaxSections);
    const QByteArray table = readAt(dev, optOff + optSize, quint64(count) * 40);
    for (int i = 0; i < count && table.size() == count * 40; ++i) {
        SectionRange s;
        s.vsize = le(table, i * 40 + 8, 4);
        s.va = le(table, i * 40 + 12, 4);
        s.rawSize = le(table, i * 40 + 16, 4);
        s.rawPtr = le(table, i * 40 + 20, 4);
        pe.sections.append(s);
    }
    return pe;
}

/// File offset of [rva, rva + len) when the whole range lies in one section's raw data.
std::optional<quint64> rvaToOffset(const Pe &pe, quint32 rva, quint32 len)
{
    for (const SectionRange &s : pe.sections) {
        const quint64 span = std::max(s.vsize, s.rawSize);
        if (rva >= s.va && quint64(rva) - s.va < span) {
            const quint64 delta = quint64(rva) - s.va;
            if (delta + len > s.rawSize) {
                return std::nullopt;
            }
            return quint64(s.rawPtr) + delta;
        }
    }
    return std::nullopt;
}

class ResourceTree
{
public:
    ResourceTree(QIODevice &dev, const Pe &pe)
        : m_dev(dev)
        , m_pe(pe)
    {
        if (pe.rsrcRva == 0 || pe.rsrcSize == 0) {
            return;
        }
        for (const SectionRange &s : pe.sections) {
            if (pe.rsrcRva >= s.va && quint64(pe.rsrcRva) - s.va < std::max(s.vsize, s.rawSize)) {
                const quint64 delta = quint64(pe.rsrcRva) - s.va;
                if (delta >= s.rawSize) {
                    return;
                }
                m_base = quint64(s.rawPtr) + delta;
                m_size = std::min<quint64>(pe.rsrcSize, s.rawSize - delta);
                m_ok = true;
                return;
            }
        }
    }
    bool ok() const
    {
        return m_ok;
    }

    struct Entry {
        quint32 nameOrId = 0; // high bit set: named entry
        quint32 target = 0; // high bit set: subdirectory
    };

    /// Entries of the directory at offset `off` (relative to the resource section).
    QList<Entry> directory(quint32 off) const
    {
        QList<Entry> out;
        if (!m_ok || quint64(off) + 16 > m_size) {
            return out;
        }
        const QByteArray head = readAt(m_dev, m_base + off, 16);
        if (head.size() != 16) {
            return out;
        }
        int n = int(le(head, 12, 2)) + int(le(head, 14, 2));
        n = std::min(n, kMaxDirEntries);
        const quint64 avail = (m_size - off - 16) / 8;
        n = int(std::min<quint64>(quint64(n), avail));
        if (n <= 0) {
            return out;
        }
        const QByteArray ents = readAt(m_dev, m_base + off + 16, quint64(n) * 8);
        for (int i = 0; i < n && ents.size() == n * 8; ++i) {
            out.append({le(ents, i * 8, 4), le(ents, i * 8 + 4, 4)});
        }
        return out;
    }

    /// Follows `target` down to a data entry: at most two more directory levels (name → language),
    /// taking the first entry of each. Returns the data, or empty when anything is out of bounds.
    QByteArray leaf(quint32 target, qint64 maxBytes) const
    {
        for (int depth = 0; depth < 3 && (target & 0x80000000u); ++depth) {
            const QList<Entry> sub = directory(target & 0x7fffffffu);
            if (sub.isEmpty()) {
                return {};
            }
            target = sub.first().target;
        }
        if (target & 0x80000000u) {
            return {};
        }
        if (quint64(target) + 16 > m_size) {
            return {};
        }
        const QByteArray entry = readAt(m_dev, m_base + target, 16);
        if (entry.size() != 16) {
            return {};
        }
        const quint32 rva = le(entry, 0, 4);
        const quint32 size = le(entry, 4, 4);
        if (size == 0 || qint64(size) > maxBytes) {
            return {};
        }
        const std::optional<quint64> off = rvaToOffset(m_pe, rva, size);
        if (!off) {
            return {};
        }
        return readAt(m_dev, *off, size);
    }

    /// The root entry for a type id (named entries ignored).
    std::optional<quint32> typeTarget(quint32 type) const
    {
        const QList<Entry> root = directory(0);
        for (const Entry &e : root) {
            if (!(e.nameOrId & 0x80000000u) && e.nameOrId == type) {
                return e.target;
            }
        }
        return std::nullopt;
    }

private:
    QIODevice &m_dev;
    const Pe &m_pe;
    quint64 m_base = 0, m_size = 0;
    bool m_ok = false;
};

void put16(QByteArray &b, quint32 v)
{
    b.append(char(v & 0xff));
    b.append(char((v >> 8) & 0xff));
}

void put32(QByteArray &b, quint32 v)
{
    put16(b, v & 0xffff);
    put16(b, v >> 16);
}
}

PeInfo readPe(QIODevice &dev)
{
    Pe pe = parse(dev);
    if (!pe.valid) {
        return {};
    }
    const ResourceTree tree(dev, pe);
    if (tree.ok()) {
        const std::optional<quint32> groups = tree.typeTarget(RT_GROUP_ICON);
        const std::optional<quint32> icons = tree.typeTarget(RT_ICON);
        pe.info.hasIcon = groups && icons && (*groups & 0x80000000u) && !tree.directory(*groups & 0x7fffffffu).isEmpty();
    }
    return pe.info;
}

QByteArray extractPeIcon(QIODevice &dev, qint64 maxBytes)
{
    const Pe pe = parse(dev);
    if (!pe.valid || maxBytes <= 0) {
        return {};
    }
    const ResourceTree tree(dev, pe);
    if (!tree.ok()) {
        return {};
    }
    const std::optional<quint32> groupsTarget = tree.typeTarget(RT_GROUP_ICON);
    const std::optional<quint32> iconsTarget = tree.typeTarget(RT_ICON);
    if (!groupsTarget || !iconsTarget || !(*groupsTarget & 0x80000000u) || !(*iconsTarget & 0x80000000u)) {
        return {};
    }
    const QList<ResourceTree::Entry> groups = tree.directory(*groupsTarget & 0x7fffffffu);
    if (groups.isEmpty()) {
        return {};
    }
    const QByteArray grp = tree.leaf(groups.first().target, 6 + 14 * kMaxGroupEntries);
    if (grp.size() < 6 || le(grp, 0, 2) != 0 || le(grp, 2, 2) != 1) {
        return {};
    }
    const int count = std::min<int>(int(le(grp, 4, 2)), kMaxGroupEntries);
    if (grp.size() < 6 + 14 * count) {
        return {};
    }
    const QList<ResourceTree::Entry> iconDir = tree.directory(*iconsTarget & 0x7fffffffu);

    struct Image {
        QByteArray head; // w h colors reserved planes bitcount (8 bytes)
        QByteArray data;
    };
    QList<Image> images;
    qint64 total = 6;
    for (int i = 0; i < count; ++i) {
        const int b = 6 + 14 * i;
        const quint32 id = le(grp, b + 12, 2);
        QByteArray data;
        for (const ResourceTree::Entry &e : iconDir) {
            if (!(e.nameOrId & 0x80000000u) && e.nameOrId == id) {
                data = tree.leaf(e.target, maxBytes);
                break;
            }
        }
        if (data.isEmpty()) {
            continue;
        }
        total += 16 + data.size();
        if (total > maxBytes) {
            return {};
        }
        images.append({grp.mid(b, 8), data});
    }
    if (images.isEmpty()) {
        return {};
    }
    QByteArray ico;
    ico.reserve(int(total));
    put16(ico, 0);
    put16(ico, 1);
    put16(ico, quint32(images.size()));
    quint32 offset = 6 + 16 * quint32(images.size());
    for (const Image &img : std::as_const(images)) {
        ico.append(img.head);
        put32(ico, quint32(img.data.size()));
        put32(ico, offset);
        offset += quint32(img.data.size());
    }
    for (const Image &img : std::as_const(images)) {
        ico.append(img.data);
    }
    return ico;
}
}
