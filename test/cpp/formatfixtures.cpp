// SPDX-License-Identifier: GPL-2.0-or-later
//
// See formatfixtures.h. The builders write the formats from their specifications (ELF gABI,
// PE/COFF, APPNOTE.TXT, squashfs 4.0), not by calling the parsers under test, so a parser and its
// fixture cannot share a misunderstanding unnoticed; the squashfs images are in addition checked
// against the real mksquashfs/unsquashfs where the tests can (tst_squashfs).

#include "formatfixtures.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMap>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>

#include <algorithm>

#include <lzma.h>
#include <zlib.h>
#include <zstd.h>

namespace SLB::Test::FormatFixtures
{
namespace
{
class Rng
{
public:
    explicit Rng(quint32 seed)
        : m_state(seed ? seed : 0x9e3779b9u)
    {
    }
    quint32 next()
    {
        quint32 x = m_state;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        m_state = x;
        return x;
    }
    quint32 below(quint32 n)
    {
        return n ? next() % n : 0;
    }

private:
    quint32 m_state;
};

void put(QByteArray &b, qint64 off, int len, quint64 v, bool le)
{
    if (off < 0 || off + len > b.size()) {
        return;
    }
    for (int i = 0; i < len; ++i) {
        const int shift = 8 * (le ? i : len - 1 - i);
        b[off + i] = char((v >> shift) & 0xff);
    }
}

void append(QByteArray &b, int len, quint64 v, bool le = true)
{
    const qint64 off = b.size();
    b.append(QByteArray(len, '\0'));
    put(b, off, len, v, le);
}

qint64 alignUp(qint64 v, qint64 a)
{
    return (v + a - 1) / a * a;
}

QByteArray zlibCompress(const QByteArray &in)
{
    uLongf len = compressBound(uLong(in.size()));
    QByteArray out(qsizetype(len), '\0');
    if (compress2(reinterpret_cast<Bytef *>(out.data()), &len, reinterpret_cast<const Bytef *>(in.constData()), uLong(in.size()), 9) != Z_OK) {
        return {};
    }
    out.resize(qsizetype(len));
    return out;
}

QByteArray rawDeflate(const QByteArray &in)
{
    z_stream zs{};
    deflateInit2(&zs, 9, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
    QByteArray out(qsizetype(deflateBound(&zs, uLong(in.size()))), '\0');
    zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(in.constData()));
    zs.avail_in = uInt(in.size());
    zs.next_out = reinterpret_cast<Bytef *>(out.data());
    zs.avail_out = uInt(out.size());
    deflate(&zs, Z_FINISH);
    out.resize(qsizetype(zs.total_out));
    deflateEnd(&zs);
    return out;
}

QByteArray xzCompress(const QByteArray &in)
{
    QByteArray out(in.size() + 1024, '\0');
    size_t pos = 0;
    if (lzma_easy_buffer_encode(6, LZMA_CHECK_CRC32, nullptr, reinterpret_cast<const uint8_t *>(in.constData()), size_t(in.size()),
                                reinterpret_cast<uint8_t *>(out.data()), &pos, size_t(out.size()))
        != LZMA_OK) {
        return {};
    }
    out.resize(qsizetype(pos));
    return out;
}

QByteArray zstdCompress(const QByteArray &in)
{
    QByteArray out(qsizetype(ZSTD_compressBound(size_t(in.size()))), '\0');
    const size_t n = ZSTD_compress(out.data(), size_t(out.size()), in.constData(), size_t(in.size()), 3);
    if (ZSTD_isError(n)) {
        return {};
    }
    out.resize(qsizetype(n));
    return out;
}

/// Compressed form for a squashfs data block, or empty when it should be stored.
QByteArray compressBlock(int compression, const QByteArray &in)
{
    QByteArray out;
    switch (compression) {
    case 1:
        out = zlibCompress(in);
        break;
    case 4:
        out = xzCompress(in);
        break;
    case 6:
        out = zstdCompress(in);
        break;
    default:
        return {};
    }
    return (!out.isEmpty() && out.size() < in.size()) ? out : QByteArray();
}

quint32 crc(const QByteArray &data)
{
    return quint32(crc32(crc32(0L, Z_NULL, 0), reinterpret_cast<const Bytef *>(data.constData()), uInt(data.size())));
}
}

QByteArray noise(quint32 seed, int size)
{
    Rng rng(seed);
    QByteArray out(std::max(size, 0), '\0');
    for (qsizetype i = 0; i < out.size(); ++i) {
        out[i] = char(rng.next() & 0xff);
    }
    return out;
}

QByteArray mutate(const QByteArray &in, quint32 seed)
{
    Rng rng(seed * 2654435761u + 1);
    if (in.isEmpty()) {
        return noise(seed, int(rng.below(64)));
    }
    QByteArray out = in;
    const quint32 size = quint32(out.size());
    // Half of the positions fall into the first 1 KiB, where most headers live.
    auto position = [&]() {
        return (rng.next() & 1) ? rng.below(std::min<quint32>(size, 1024)) : rng.below(size);
    };
    const quint32 mode = rng.below(10);
    if (mode < 5) {
        const int n = 1 + int(rng.below(8));
        for (int i = 0; i < n; ++i) {
            out[position()] = char(rng.next() & 0xff);
        }
    } else if (mode < 8) {
        static const quint32 values[] = {0, 1, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff};
        const quint32 v = (rng.next() & 3) == 0 ? size + rng.below(16) : values[rng.below(sizeof(values) / sizeof(values[0]))];
        const quint32 pos = position() & ~3u;
        put(out, pos, std::min<int>(4, int(size - pos)), v, true);
    } else if (mode == 8) {
        out.truncate(qsizetype(rng.below(size)));
    } else {
        const quint32 pos = position();
        out.insert(pos, noise(rng.next(), 1 + int(rng.below(64))));
    }
    return out;
}

void setU16(QByteArray &b, qint64 off, quint16 v, bool littleEndian)
{
    put(b, off, 2, v, littleEndian);
}

void setU32(QByteArray &b, qint64 off, quint32 v, bool littleEndian)
{
    put(b, off, 4, v, littleEndian);
}

void setU64(QByteArray &b, qint64 off, quint64 v, bool littleEndian)
{
    put(b, off, 8, v, littleEndian);
}

// ------------------------------------------------------------------------------------------- ELF

QByteArray elf(const ElfBuild &s, ElfLayout *layoutOut)
{
    const bool w = s.is64;
    const bool le = !s.bigEndian;
    ElfLayout L;
    L.ehsize = w ? 64 : 52;
    L.phentsize = w ? 56 : 32;
    L.shentsize = w ? 64 : 40;
    const int dynent = w ? 16 : 8;
    const bool hasInterp = !s.interp.isEmpty();
    const bool hasDynamic = !s.needed.isEmpty() || s.pieFlag || s.forceDynamic;
    const quint64 base = s.type == 2 ? 0x400000 : 0;

    QByteArray dynstr("\0", 1);
    QList<quint64> neededOffsets;
    for (const QByteArray &n : s.needed) {
        neededOffsets.append(quint64(dynstr.size()));
        dynstr.append(n);
        dynstr.append('\0');
    }
    QByteArray shstrtab("\0", 1);
    auto addName = [&shstrtab](const QByteArray &name) {
        const quint32 off = quint32(shstrtab.size());
        shstrtab.append(name);
        shstrtab.append('\0');
        return off;
    };
    struct Sec {
        quint32 name = 0, type = 0;
        quint64 flags = 0;
        qint64 offset = 0, size = 0;
        quint32 link = 0;
        quint64 entsize = 0;
        QByteArray label;
    };
    QList<Sec> secs;
    secs.append(Sec()); // SHN_UNDEF

    L.phnum = 1 + (hasInterp ? 1 : 0) + (hasDynamic ? 1 : 0);
    L.phoff = L.ehsize;
    qint64 off = L.ehsize + L.phnum * L.phentsize;
    const QByteArray interpBytes = s.interp + QByteArray("\0", 1);
    const qint64 offInterp = off;
    if (hasInterp) {
        secs.append({addName(".interp"), 1, 2, offInterp, interpBytes.size(), 0, 0, ".interp"});
        off += interpBytes.size();
    }
    L.dynstrOffset = off;
    int dynstrIndex = 0;
    if (hasDynamic) {
        dynstrIndex = int(secs.size());
        secs.append({addName(".dynstr"), 3, 2, off, dynstr.size(), 0, 0, ".dynstr"});
        off += dynstr.size();
    }
    off = alignUp(off, 8);
    L.dynamicOffset = off;
    const qint64 dynCount = hasDynamic ? s.needed.size() + 2 + (s.pieFlag ? 1 : 0) + 1 : 0;
    if (hasDynamic) {
        secs.append({addName(".dynamic"), 6, 3, off, dynCount * dynent, quint32(dynstrIndex), quint64(dynent), ".dynamic"});
        off += dynCount * dynent;
    }
    QList<qint64> extraOffsets;
    for (const ElfSection &e : s.sections) {
        off = alignUp(off, 8);
        extraOffsets.append(off);
        secs.append({addName(e.name), e.type, 0, off, e.data.size(), 0, 0, e.name});
        off += e.data.size();
    }
    const quint32 shstrName = addName(".shstrtab");
    const qint64 offShstrtab = off;
    secs.append({shstrName, 3, 0, off, shstrtab.size(), 0, 0, ".shstrtab"});
    off += shstrtab.size();
    off = alignUp(off, 8);
    L.shoff = off;
    L.shnum = secs.size();
    L.endOfSectionTable = L.shoff + L.shnum * L.shentsize;

    QByteArray b(L.endOfSectionTable, '\0');
    // e_ident
    b[0] = 0x7f;
    b[1] = 'E';
    b[2] = 'L';
    b[3] = 'F';
    b[4] = char(w ? 2 : 1);
    b[5] = char(le ? 1 : 2);
    b[6] = 1;
    if (s.appImageType > 0) {
        b[8] = 'A';
        b[9] = 'I';
        b[10] = char(s.appImageType);
    }
    put(b, 16, 2, s.type, le);
    put(b, 18, 2, s.machine, le);
    put(b, 20, 4, 1, le);
    if (w) {
        put(b, 24, 8, base + quint64(L.ehsize), le);
        put(b, 32, 8, quint64(L.phoff), le);
        put(b, 40, 8, quint64(L.shoff), le);
        put(b, 52, 2, quint64(L.ehsize), le);
        put(b, 54, 2, quint64(L.phentsize), le);
        put(b, 56, 2, quint64(L.phnum), le);
        put(b, 58, 2, quint64(L.shentsize), le);
        put(b, 60, 2, quint64(L.shnum), le);
        put(b, 62, 2, quint64(L.shnum - 1), le);
    } else {
        put(b, 24, 4, base + quint64(L.ehsize), le);
        put(b, 28, 4, quint64(L.phoff), le);
        put(b, 32, 4, quint64(L.shoff), le);
        put(b, 40, 2, quint64(L.ehsize), le);
        put(b, 42, 2, quint64(L.phentsize), le);
        put(b, 44, 2, quint64(L.phnum), le);
        put(b, 46, 2, quint64(L.shentsize), le);
        put(b, 48, 2, quint64(L.shnum), le);
        put(b, 50, 2, quint64(L.shnum - 1), le);
    }
    qint64 ph = L.phoff;
    auto phdr = [&](quint32 type, quint32 flags, quint64 o, quint64 size) {
        if (w) {
            put(b, ph, 4, type, le);
            put(b, ph + 4, 4, flags, le);
            put(b, ph + 8, 8, o, le);
            put(b, ph + 16, 8, base + o, le);
            put(b, ph + 24, 8, base + o, le);
            put(b, ph + 32, 8, size, le);
            put(b, ph + 40, 8, size, le);
            put(b, ph + 48, 8, type == 1 ? 0x1000 : 8, le);
        } else {
            put(b, ph, 4, type, le);
            put(b, ph + 4, 4, o, le);
            put(b, ph + 8, 4, base + o, le);
            put(b, ph + 12, 4, base + o, le);
            put(b, ph + 16, 4, size, le);
            put(b, ph + 20, 4, size, le);
            put(b, ph + 24, 4, flags, le);
            put(b, ph + 28, 4, type == 1 ? 0x1000 : 4, le);
        }
        ph += L.phentsize;
    };
    if (hasInterp) {
        phdr(3, 4, quint64(offInterp), quint64(interpBytes.size()));
        b.replace(offInterp, interpBytes.size(), interpBytes);
    }
    phdr(1, 5, 0, quint64(L.shoff));
    if (hasDynamic) {
        phdr(2, 6, quint64(L.dynamicOffset), quint64(dynCount * dynent));
        b.replace(L.dynstrOffset, dynstr.size(), dynstr);
        qint64 d = L.dynamicOffset;
        auto dyn = [&](quint64 tag, quint64 val) {
            put(b, d, w ? 8 : 4, tag, le);
            put(b, d + (w ? 8 : 4), w ? 8 : 4, val, le);
            d += dynent;
        };
        for (quint64 o : std::as_const(neededOffsets)) {
            dyn(1, o);
        }
        dyn(5, base + quint64(L.dynstrOffset));
        dyn(10, quint64(dynstr.size()));
        if (s.pieFlag) {
            dyn(0x6ffffffb, 0x08000000);
        }
        dyn(0, 0);
    }
    for (int i = 0; i < s.sections.size(); ++i) {
        b.replace(extraOffsets[i], s.sections[i].data.size(), s.sections[i].data);
    }
    b.replace(offShstrtab, shstrtab.size(), shstrtab);
    for (int i = 0; i < secs.size(); ++i) {
        const Sec &sec = secs[i];
        const qint64 h = L.shoff + i * L.shentsize;
        const quint64 addr = (sec.flags & 2) ? base + quint64(sec.offset) : 0;
        if (w) {
            put(b, h, 4, sec.name, le);
            put(b, h + 4, 4, sec.type, le);
            put(b, h + 8, 8, sec.flags, le);
            put(b, h + 16, 8, addr, le);
            put(b, h + 24, 8, quint64(sec.offset), le);
            put(b, h + 32, 8, quint64(sec.size), le);
            put(b, h + 40, 4, sec.link, le);
            put(b, h + 48, 8, i ? 1 : 0, le);
            put(b, h + 56, 8, sec.entsize, le);
        } else {
            put(b, h, 4, sec.name, le);
            put(b, h + 4, 4, sec.type, le);
            put(b, h + 8, 4, sec.flags, le);
            put(b, h + 12, 4, addr, le);
            put(b, h + 16, 4, quint64(sec.offset), le);
            put(b, h + 20, 4, quint64(sec.size), le);
            put(b, h + 24, 4, sec.link, le);
            put(b, h + 32, 4, i ? 1 : 0, le);
            put(b, h + 36, 4, sec.entsize, le);
        }
        if (i > 0) {
            L.sections.insert(sec.label, {sec.offset, sec.size});
        }
    }
    b.append(s.appendix);
    if (layoutOut) {
        *layoutOut = L;
    }
    return b;
}

// -------------------------------------------------------------------------------------------- PE

QByteArray png(int width, int height, quint32 argb)
{
    auto chunk = [](QByteArray &out, const char *type, const QByteArray &data) {
        append(out, 4, quint64(data.size()), false);
        const QByteArray body = QByteArray(type, 4) + data;
        out.append(body);
        append(out, 4, crc(body), false);
    };
    QByteArray out("\x89PNG\r\n\x1a\n", 8);
    QByteArray ihdr;
    append(ihdr, 4, quint64(width), false);
    append(ihdr, 4, quint64(height), false);
    ihdr.append(char(8)); // bit depth
    ihdr.append(char(6)); // RGBA
    ihdr.append(QByteArray(3, '\0'));
    chunk(out, "IHDR", ihdr);
    QByteArray raw;
    raw.reserve(qsizetype(height) * (1 + 4 * width));
    const char px[4] = {char((argb >> 16) & 0xff), char((argb >> 8) & 0xff), char(argb & 0xff), char((argb >> 24) & 0xff)};
    for (int y = 0; y < height; ++y) {
        raw.append('\0');
        for (int x = 0; x < width; ++x) {
            raw.append(px, 4);
        }
    }
    chunk(out, "IDAT", zlibCompress(raw));
    chunk(out, "IEND", {});
    return out;
}

QByteArray dib(int width, int height, quint32 argb)
{
    QByteArray out;
    append(out, 4, 40);
    append(out, 4, quint64(width));
    append(out, 4, quint64(2 * height));
    append(out, 2, 1);
    append(out, 2, 32);
    append(out, 4, 0);
    const int maskStride = ((width + 31) / 32) * 4;
    append(out, 4, quint64(width * height * 4 + maskStride * height));
    out.append(QByteArray(16, '\0'));
    for (int i = 0; i < width * height; ++i) {
        append(out, 4, argb);
    }
    out.append(QByteArray(maskStride * height, '\0'));
    return out;
}

QByteArray ico(const QList<IconImage> &images)
{
    QByteArray out;
    append(out, 2, 0);
    append(out, 2, 1);
    append(out, 2, quint64(images.size()));
    quint32 offset = 6 + 16 * quint32(images.size());
    for (const IconImage &img : images) {
        out.append(char(img.width >= 256 ? 0 : img.width));
        out.append(char(img.height >= 256 ? 0 : img.height));
        out.append('\0');
        out.append('\0');
        append(out, 2, 1);
        append(out, 2, img.bitCount);
        append(out, 4, quint64(img.data.size()));
        append(out, 4, offset);
        offset += quint32(img.data.size());
    }
    for (const IconImage &img : images) {
        out.append(img.data);
    }
    return out;
}

QByteArray pe(const PeBuild &s, PeLayout *layoutOut)
{
    PeLayout L;
    const quint32 rsrcRva = 0x2000;
    // ---- resource section (offsets relative to its start)
    QByteArray rsrc;
    QList<QPair<quint32, QByteArray>> icons; // id, data
    for (const QList<IconImage> &group : s.groups) {
        for (const IconImage &img : group) {
            icons.append({quint32(icons.size() + 1), img.data});
        }
    }
    const int nIcons = int(icons.size());
    const int nGroups = int(s.groups.size());
    qint64 rootIconEntryRel = -1, rootGroupEntryRel = -1, firstGroupLangEntryRel = -1;
    if (nGroups > 0) {
        const qint64 rootDir = 0;
        const qint64 iconTypeDir = rootDir + 16 + 2 * 8;
        const qint64 groupTypeDir = iconTypeDir + 16 + 8 * nIcons;
        const qint64 iconLangDirs = groupTypeDir + 16 + 8 * nGroups;
        const qint64 groupLangDirs = iconLangDirs + qint64(nIcons) * 24;
        const qint64 dataEntries = groupLangDirs + qint64(nGroups) * 24;
        qint64 blobs = dataEntries + qint64(nIcons + nGroups) * 16;
        rsrc = QByteArray(blobs, '\0');
        auto dirHeader = [&](qint64 at, int ids) {
            put(rsrc, at + 14, 2, quint64(ids), true);
        };
        auto entry = [&](qint64 at, quint32 id, quint32 target) {
            put(rsrc, at, 4, id, true);
            put(rsrc, at + 4, 4, target, true);
        };
        auto addBlob = [&](const QByteArray &data) {
            const qint64 at = rsrc.size();
            rsrc.append(data);
            rsrc.append(QByteArray(alignUp(rsrc.size(), 4) - rsrc.size(), '\0'));
            return at;
        };
        dirHeader(rootDir, 2);
        entry(rootDir + 16, 3, 0x80000000u | quint32(iconTypeDir));
        entry(rootDir + 24, 14, 0x80000000u | quint32(groupTypeDir));
        rootIconEntryRel = rootDir + 16;
        rootGroupEntryRel = rootDir + 24;
        dirHeader(iconTypeDir, nIcons);
        dirHeader(groupTypeDir, nGroups);
        int dataIndex = 0;
        for (int i = 0; i < nIcons; ++i) {
            const qint64 lang = iconLangDirs + i * 24;
            entry(iconTypeDir + 16 + i * 8, icons[i].first, 0x80000000u | quint32(lang));
            dirHeader(lang, 1);
            const qint64 de = dataEntries + qint64(dataIndex++) * 16;
            entry(lang + 16, 1033, quint32(de));
            const qint64 blob = addBlob(icons[i].second);
            put(rsrc, de, 4, rsrcRva + quint64(blob), true);
            put(rsrc, de + 4, 4, quint64(icons[i].second.size()), true);
        }
        quint32 iconId = 1;
        for (int g = 0; g < nGroups; ++g) {
            const qint64 lang = groupLangDirs + g * 24;
            entry(groupTypeDir + 16 + g * 8, quint32(100 + g), 0x80000000u | quint32(lang));
            dirHeader(lang, 1);
            if (g == 0) {
                firstGroupLangEntryRel = lang + 16;
            }
            const qint64 de = dataEntries + qint64(dataIndex++) * 16;
            entry(lang + 16, 1033, quint32(de));
            QByteArray grp;
            append(grp, 2, 0);
            append(grp, 2, 1);
            append(grp, 2, quint64(s.groups[g].size()));
            for (const IconImage &img : s.groups[g]) {
                grp.append(char(img.width >= 256 ? 0 : img.width));
                grp.append(char(img.height >= 256 ? 0 : img.height));
                grp.append('\0');
                grp.append('\0');
                append(grp, 2, 1);
                append(grp, 2, img.bitCount);
                append(grp, 4, quint64(img.data.size()));
                append(grp, 2, iconId++);
            }
            const qint64 blob = addBlob(grp);
            put(rsrc, de, 4, rsrcRva + quint64(blob), true);
            put(rsrc, de + 4, 4, quint64(grp.size()), true);
        }
    }

    // ---- headers
    const qint64 lfanew = 0x80;
    const int optSize = s.pe32plus ? 240 : 224;
    const int nsec = nGroups > 0 ? 2 : 1;
    const qint64 headersEnd = alignUp(lfanew + 24 + optSize + nsec * 40, 0x200);
    const qint64 textRaw = headersEnd;
    const qint64 rsrcRaw = textRaw + 0x200;
    const qint64 rsrcRawSize = alignUp(rsrc.size(), 0x200);
    QByteArray b(rsrcRaw + (nGroups > 0 ? rsrcRawSize : 0), '\0');
    b[0] = 'M';
    b[1] = 'Z';
    put(b, 0x3C, 4, quint64(lfanew), true);
    b.replace(lfanew, 4, QByteArray("PE\0\0", 4));
    const qint64 coff = lfanew + 4;
    put(b, coff, 2, s.machine, true);
    put(b, coff + 2, 2, quint64(nsec), true);
    put(b, coff + 16, 2, quint64(optSize), true);
    put(b, coff + 18, 2, 0x0002 | (s.pe32plus ? 0x0020 : 0x0100) | (s.dll ? 0x2000 : 0), true);
    const qint64 opt = coff + 20;
    put(b, opt, 2, s.pe32plus ? 0x20b : 0x10b, true);
    put(b, opt + 16, 4, 0x1000, true); // AddressOfEntryPoint
    put(b, opt + 32, 4, 0x1000, true); // SectionAlignment
    put(b, opt + 36, 4, 0x200, true); // FileAlignment
    put(b, opt + 56, 4, quint64(rsrcRva + alignUp(rsrc.size(), 0x1000)), true); // SizeOfImage
    put(b, opt + 60, 4, quint64(headersEnd), true); // SizeOfHeaders
    put(b, opt + 68, 2, s.subsystem, true);
    const qint64 dd = opt + (s.pe32plus ? 112 : 96);
    put(b, dd - 4, 4, 16, true); // NumberOfRvaAndSizes
    if (nGroups > 0) {
        put(b, dd + 2 * 8, 4, rsrcRva, true);
        put(b, dd + 2 * 8 + 4, 4, quint64(rsrc.size()), true);
    }
    if (s.dotNet) {
        put(b, dd + 14 * 8, 4, 0x1000, true);
        put(b, dd + 14 * 8 + 4, 4, 72, true);
    }
    const qint64 sec = opt + optSize;
    auto section = [&](qint64 at, const char *name, quint32 va, quint32 vsize, quint32 rawSize, quint32 rawPtr, quint32 flags) {
        b.replace(at, int(qstrlen(name)), QByteArray(name));
        put(b, at + 8, 4, vsize, true);
        put(b, at + 12, 4, va, true);
        put(b, at + 16, 4, rawSize, true);
        put(b, at + 20, 4, rawPtr, true);
        put(b, at + 36, 4, flags, true);
    };
    section(sec, ".text", 0x1000, 0x200, 0x200, quint32(textRaw), 0x60000020);
    b[textRaw] = char(0xc3); // ret
    if (nGroups > 0) {
        section(sec + 40, ".rsrc", rsrcRva, quint32(rsrc.size()), quint32(rsrcRawSize), quint32(rsrcRaw), 0x40000040);
        b.replace(rsrcRaw, rsrc.size(), rsrc);
        L.rsrcOffset = rsrcRaw;
        L.rootIconEntry = rsrcRaw + rootIconEntryRel;
        L.rootGroupEntry = rsrcRaw + rootGroupEntryRel;
        L.firstGroupLangEntry = rsrcRaw + firstGroupLangEntryRel;
    }
    if (layoutOut) {
        *layoutOut = L;
    }
    return b;
}

// ------------------------------------------------------------------------------------------- zip

QByteArray zip(const QList<ZipEntry> &entries, const QByteArray &comment)
{
    QByteArray out;
    QByteArray central;
    for (const ZipEntry &e : entries) {
        const QByteArray stored = e.deflate ? rawDeflate(e.data) : e.data;
        const quint32 c = crc(e.data);
        const quint32 local = quint32(out.size());
        append(out, 4, 0x04034b50);
        append(out, 2, 20);
        append(out, 2, 0);
        append(out, 2, e.deflate ? 8 : 0);
        append(out, 2, 0);
        append(out, 2, 0x21);
        append(out, 4, c);
        append(out, 4, quint64(stored.size()));
        append(out, 4, quint64(e.data.size()));
        append(out, 2, quint64(e.name.size()));
        append(out, 2, 0);
        out.append(e.name);
        out.append(stored);

        append(central, 4, 0x02014b50);
        append(central, 2, 20);
        append(central, 2, 20);
        append(central, 2, 0);
        append(central, 2, e.deflate ? 8 : 0);
        append(central, 2, 0);
        append(central, 2, 0x21);
        append(central, 4, c);
        append(central, 4, quint64(stored.size()));
        append(central, 4, quint64(e.data.size()));
        append(central, 2, quint64(e.name.size()));
        append(central, 2, 0);
        append(central, 2, 0);
        append(central, 2, 0);
        append(central, 2, 0);
        append(central, 4, 0);
        append(central, 4, local);
        central.append(e.name);
    }
    const quint32 cdOffset = quint32(out.size());
    out.append(central);
    append(out, 4, 0x06054b50);
    append(out, 2, 0);
    append(out, 2, 0);
    append(out, 2, quint64(entries.size()));
    append(out, 2, quint64(entries.size()));
    append(out, 4, quint64(central.size()));
    append(out, 4, cdOffset);
    append(out, 2, quint64(comment.size()));
    out.append(comment);
    return out;
}

QByteArray manifest(const QList<QPair<QByteArray, QByteArray>> &attributes)
{
    QByteArray out;
    auto line = [&out](const QByteArray &text) {
        QByteArray rest = text;
        out.append(rest.left(72));
        out.append("\r\n");
        rest = rest.mid(72);
        while (!rest.isEmpty()) {
            out.append(' ');
            out.append(rest.left(71));
            out.append("\r\n");
            rest = rest.mid(71);
        }
    };
    line("Manifest-Version: 1.0");
    for (const auto &a : attributes) {
        line(a.first + ": " + a.second);
    }
    out.append("\r\n");
    return out;
}

// -------------------------------------------------------------------------------------- squashfs

QByteArray squashfs(const SqfsBuild &s, SqfsLayout *layoutOut)
{
    constexpr int kMeta = 8192;
    struct Node {
        QByteArray name;
        SqfsNode::Type type = SqfsNode::Type::Dir;
        QByteArray data, target;
        int parent = -1;
        QList<int> children;
        quint32 number = 0;
        qint64 inodePos = 0; // position in the uncompressed inode stream
        // file
        quint64 blocksStart = 0;
        QList<quint32> blockWords;
        quint32 fragment = 0xFFFFFFFFu, fragOffset = 0;
        // dir
        qint64 dirPos = 0, dirSize = 0;
    };
    QList<Node> nodes(1); // root
    QMap<QByteArray, int> byPath{{QByteArray(), 0}};
    auto ensureDir = [&](const QByteArray &path) {
        QByteArray cur;
        int parent = 0;
        for (const QByteArray &part : path.split('/')) {
            if (part.isEmpty()) {
                continue;
            }
            cur = cur.isEmpty() ? part : cur + '/' + part;
            auto it = byPath.find(cur);
            if (it == byPath.end()) {
                Node n;
                n.name = part;
                n.parent = parent;
                nodes.append(n);
                const int idx = int(nodes.size() - 1);
                nodes[parent].children.append(idx);
                it = byPath.insert(cur, idx);
            }
            parent = it.value();
        }
        return parent;
    };
    for (const SqfsNode &sn : s.nodes) {
        const qsizetype slash = sn.path.lastIndexOf('/');
        const QByteArray dir = slash < 0 ? QByteArray() : sn.path.left(slash);
        const QByteArray name = slash < 0 ? sn.path : sn.path.mid(slash + 1);
        if (sn.type == SqfsNode::Type::Dir) {
            ensureDir(sn.path);
            continue;
        }
        const int parent = ensureDir(dir);
        Node n;
        n.name = name;
        n.type = sn.type;
        n.data = sn.data;
        n.target = sn.target;
        n.parent = parent;
        nodes.append(n);
        nodes[parent].children.append(int(nodes.size() - 1));
    }
    for (Node &n : nodes) {
        std::sort(n.children.begin(), n.children.end(), [&nodes](int a, int b) {
            return nodes[a].name < nodes[b].name;
        });
    }
    // Depth-first order; root gets the highest inode number (as mksquashfs does).
    QList<int> order;
    QList<int> stack{0};
    while (!stack.isEmpty()) {
        const int i = stack.takeLast();
        order.append(i);
        for (auto it = nodes[i].children.crbegin(); it != nodes[i].children.crend(); ++it) {
            stack.append(*it);
        }
    }
    quint32 number = 1;
    for (int i : std::as_const(order)) {
        if (i != 0) {
            nodes[i].number = number++;
        }
    }
    nodes[0].number = number;
    const quint32 inodeCount = number;

    // ---- data blocks and fragments
    QByteArray img(96, '\0');
    struct Frag {
        quint64 start;
        quint32 word;
    };
    QList<Frag> frags;
    QByteArray fragBuf;
    auto flushFrag = [&]() {
        if (fragBuf.isEmpty()) {
            return;
        }
        const QByteArray c = compressBlock(s.compression, fragBuf);
        frags.append({quint64(img.size()), c.isEmpty() ? quint32(fragBuf.size()) | 0x1000000u : quint32(c.size())});
        img.append(c.isEmpty() ? fragBuf : c);
        fragBuf.clear();
    };
    for (int i : std::as_const(order)) {
        Node &n = nodes[i];
        if (n.type != SqfsNode::Type::File) {
            continue;
        }
        n.blocksStart = quint64(img.size());
        const qint64 size = n.data.size();
        const qint64 full = s.fragments ? size / s.blockSize : (size + s.blockSize - 1) / s.blockSize;
        for (qint64 k = 0; k < full; ++k) {
            const QByteArray block = n.data.mid(k * s.blockSize, s.blockSize);
            const QByteArray c = compressBlock(s.compression, block);
            n.blockWords.append(c.isEmpty() ? quint32(block.size()) | 0x1000000u : quint32(c.size()));
            img.append(c.isEmpty() ? block : c);
        }
        const qint64 tail = size - full * s.blockSize;
        if (s.fragments && tail > 0) {
            if (fragBuf.size() + tail > s.blockSize) {
                flushFrag();
            }
            n.fragment = quint32(frags.size());
            n.fragOffset = quint32(fragBuf.size());
            fragBuf.append(n.data.right(tail));
        }
    }
    flushFrag();

    // ---- inode positions (uncompressed stream; blocks of 8192 stored as 8194 bytes)
    auto inodeSize = [&](const Node &n) -> qint64 {
        switch (n.type) {
        case SqfsNode::Type::Dir:
            return 32;
        case SqfsNode::Type::File:
            return 32 + 4 * n.blockWords.size();
        case SqfsNode::Type::Symlink:
            return 24 + n.target.size();
        }
        return 0;
    };
    auto refOf = [](qint64 pos) {
        return (quint64(pos / kMeta) * (kMeta + 2) << 16) | quint64(pos % kMeta);
    };
    qint64 ipos = 0;
    for (int i : std::as_const(order)) {
        nodes[i].inodePos = ipos;
        ipos += inodeSize(nodes[i]);
    }
    // ---- directory listings
    QByteArray dirStream;
    for (int i : std::as_const(order)) {
        Node &n = nodes[i];
        if (n.type != SqfsNode::Type::Dir) {
            continue;
        }
        n.dirPos = dirStream.size();
        int k = 0;
        while (k < n.children.size()) {
            const quint64 startBlock = quint64(nodes[n.children[k]].inodePos / kMeta) * (kMeta + 2);
            int count = 0;
            while (k + count < n.children.size() && count < 256
                   && quint64(nodes[n.children[k + count]].inodePos / kMeta) * (kMeta + 2) == startBlock) {
                ++count;
            }
            const quint32 baseNumber = nodes[n.children[k]].number;
            append(dirStream, 4, quint64(count - 1));
            append(dirStream, 4, startBlock);
            append(dirStream, 4, baseNumber);
            for (int c = 0; c < count; ++c) {
                const Node &ch = nodes[n.children[k + c]];
                append(dirStream, 2, quint64(ch.inodePos % kMeta));
                append(dirStream, 2, quint64(quint16(qint16(ch.number - baseNumber))));
                append(dirStream, 2, ch.type == SqfsNode::Type::Dir ? 1 : (ch.type == SqfsNode::Type::File ? 2 : 3));
                append(dirStream, 2, quint64(ch.name.size() - 1));
                dirStream.append(ch.name);
            }
            k += count;
        }
        n.dirSize = dirStream.size() - n.dirPos;
    }
    // ---- inode stream
    QByteArray inodeStream;
    for (int i : std::as_const(order)) {
        const Node &n = nodes[i];
        const int typeId = n.type == SqfsNode::Type::Dir ? 1 : (n.type == SqfsNode::Type::File ? 2 : 3);
        append(inodeStream, 2, quint64(typeId));
        append(inodeStream, 2, n.type == SqfsNode::Type::Dir ? 0755 : (n.type == SqfsNode::Type::File ? 0644 : 0777));
        append(inodeStream, 2, 0); // uid index
        append(inodeStream, 2, 0); // gid index
        append(inodeStream, 4, 0); // mtime
        append(inodeStream, 4, n.number);
        if (n.type == SqfsNode::Type::Dir) {
            int subdirs = 0;
            for (int c : n.children) {
                subdirs += nodes[c].type == SqfsNode::Type::Dir ? 1 : 0;
            }
            append(inodeStream, 4, quint64(n.dirPos / kMeta) * (kMeta + 2));
            append(inodeStream, 4, quint64(2 + subdirs));
            append(inodeStream, 2, quint64(n.dirSize + 3));
            append(inodeStream, 2, quint64(n.dirPos % kMeta));
            append(inodeStream, 4, n.parent < 0 ? inodeCount + 1 : nodes[n.parent].number);
        } else if (n.type == SqfsNode::Type::File) {
            append(inodeStream, 4, n.blocksStart);
            append(inodeStream, 4, n.fragment);
            append(inodeStream, 4, n.fragOffset);
            append(inodeStream, 4, quint64(n.data.size()));
            for (quint32 word : n.blockWords) {
                append(inodeStream, 4, word);
            }
        } else {
            append(inodeStream, 4, 1);
            append(inodeStream, 4, quint64(n.target.size()));
            inodeStream.append(n.target);
        }
    }
    auto writeMeta = [&img](const QByteArray &stream) {
        for (qint64 p = 0; p < stream.size(); p += kMeta) {
            const QByteArray chunk = stream.mid(p, kMeta);
            append(img, 2, quint64(chunk.size()) | 0x8000);
            img.append(chunk);
        }
    };
    SqfsLayout L;
    L.inodeTable = img.size();
    writeMeta(inodeStream);
    L.dirTable = img.size();
    writeMeta(dirStream);
    // fragment table: entries in metadata blocks, then the index of block positions
    QByteArray fragEntries;
    for (const Frag &f : std::as_const(frags)) {
        append(fragEntries, 8, f.start);
        append(fragEntries, 4, f.word);
        append(fragEntries, 4, 0);
    }
    QList<quint64> fragIndex;
    for (qint64 p = 0; p < fragEntries.size(); p += kMeta) {
        fragIndex.append(quint64(img.size()));
        const QByteArray chunk = fragEntries.mid(p, kMeta);
        append(img, 2, quint64(chunk.size()) | 0x8000);
        img.append(chunk);
    }
    L.fragTable = img.size();
    for (quint64 ptr : std::as_const(fragIndex)) {
        append(img, 8, ptr);
    }
    // id table: one id (0)
    const quint64 idBlock = quint64(img.size());
    append(img, 2, 4 | 0x8000);
    append(img, 4, 0);
    L.idTable = img.size();
    append(img, 8, idBlock);
    L.bytesUsed = img.size();

    QByteArray &sb = img;
    put(sb, 0, 4, 0x73717368, true);
    put(sb, 4, 4, inodeCount, true);
    put(sb, 8, 4, 0, true);
    put(sb, 12, 4, s.blockSize, true);
    put(sb, 16, 4, quint64(frags.size()), true);
    put(sb, 20, 2, quint64(s.compression), true);
    int log = 0;
    while ((1u << log) < s.blockSize) {
        ++log;
    }
    put(sb, 22, 2, quint64(log), true);
    put(sb, 24, 2, 0x0001 | 0x0200 | (s.fragments ? 0 : 0x0010), true); // uncompressed inodes, no xattrs
    put(sb, 26, 2, 1, true);
    put(sb, 28, 2, 4, true);
    put(sb, 30, 2, 0, true);
    put(sb, 32, 8, refOf(nodes[0].inodePos), true);
    put(sb, 40, 8, quint64(L.bytesUsed), true);
    put(sb, 48, 8, quint64(L.idTable), true);
    put(sb, 56, 8, ~0ull, true);
    put(sb, 64, 8, quint64(L.inodeTable), true);
    put(sb, 72, 8, quint64(L.dirTable), true);
    put(sb, 80, 8, quint64(L.fragTable), true);
    put(sb, 88, 8, ~0ull, true);
    img.append(QByteArray(alignUp(img.size(), 4096) - img.size(), '\0'));
    if (layoutOut) {
        *layoutOut = L;
    }
    return img;
}

bool haveMksquashfs()
{
    return !QStandardPaths::findExecutable(QStringLiteral("mksquashfs"), {QStringLiteral("/usr/bin"), QStringLiteral("/usr/sbin"), QStringLiteral("/bin"),
                                                                           QStringLiteral("/sbin")})
                .isEmpty();
}

std::optional<QByteArray> mksquashfs(const QList<SqfsNode> &nodes, const QString &compression, int blockSize)
{
    const QString tool = QStandardPaths::findExecutable(QStringLiteral("mksquashfs"),
                                                        {QStringLiteral("/usr/bin"), QStringLiteral("/usr/sbin"), QStringLiteral("/bin"), QStringLiteral("/sbin")});
    if (tool.isEmpty()) {
        return std::nullopt;
    }
    QTemporaryDir dir;
    if (!dir.isValid()) {
        return std::nullopt;
    }
    const QString root = dir.filePath(QStringLiteral("root"));
    QDir().mkpath(root);
    for (const SqfsNode &n : nodes) {
        const QString path = root + QLatin1Char('/') + QString::fromUtf8(n.path);
        QDir().mkpath(QFileInfo(path).absolutePath());
        switch (n.type) {
        case SqfsNode::Type::Dir:
            QDir().mkpath(path);
            break;
        case SqfsNode::Type::Symlink:
            QFile::link(QString::fromUtf8(n.target), path);
            break;
        case SqfsNode::Type::File: {
            QFile f(path);
            if (!f.open(QIODevice::WriteOnly) || f.write(n.data) != n.data.size()) {
                return std::nullopt;
            }
            break;
        }
        }
    }
    const QString out = dir.filePath(QStringLiteral("image.sqfs"));
    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);
    p.start(tool, {root, out, QStringLiteral("-comp"), compression, QStringLiteral("-b"), QString::number(blockSize), QStringLiteral("-noappend"),
                   QStringLiteral("-no-xattrs"), QStringLiteral("-all-root"), QStringLiteral("-quiet"), QStringLiteral("-no-progress")});
    if (!p.waitForFinished(60000) || p.exitStatus() != QProcess::NormalExit || p.exitCode() != 0) {
        return std::nullopt;
    }
    QFile f(out);
    if (!f.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    return f.readAll();
}

// -------------------------------------------------------------------------------------- AppImage

QByteArray appImage(const AppImageBuild &s, AppImageLayout *layoutOut)
{
    ElfBuild e;
    e.is64 = true;
    e.machine = 62;
    e.appImageType = s.type;
    QByteArray text("\x31\xc0\xc3 runtime ", 12);
    if (s.dynamicRuntime) {
        e.type = 2;
        e.interp = "/lib64/ld-linux-x86-64.so.2";
        e.needed = {"libdl.so.2", "libpthread.so.0", "libz.so.1", "libc.so.6"};
        text += "dlopen(): error loading libfuse.so.2";
    } else {
        e.type = 3;
        e.pieFlag = true;
        text += "No suitable fusermount binary found on the $PATH";
    }
    text.append(QByteArray(256, '\x90'));
    auto padded = [](const QByteArray &v, int size) {
        return v.left(size) + QByteArray(size - std::min<int>(int(v.size()), size), '\0');
    };
    e.sections = {{".text", text},
                  {".upd_info", padded(s.updateInfo, 1024)},
                  {".sha256_sig", padded(s.signature, 1024)},
                  {".sig_key", padded(s.key, 8192)},
                  {".digest_md5", QByteArray(16, '\0')}};
    e.appendix = s.squashfs;
    ElfLayout el;
    const QByteArray out = elf(e, &el);
    if (layoutOut) {
        AppImageLayout L;
        L.squashfsOffset = s.squashfs.isEmpty() ? -1 : el.endOfSectionTable;
        L.sigOffset = el.sections.value(".sha256_sig").first;
        L.sigSize = el.sections.value(".sha256_sig").second;
        L.keyOffset = el.sections.value(".sig_key").first;
        L.keySize = el.sections.value(".sig_key").second;
        L.updOffset = el.sections.value(".upd_info").first;
        *layoutOut = L;
    }
    return out;
}

QString signedDigest(QByteArray file, const AppImageLayout &l)
{
    file.replace(l.sigOffset, l.sigSize, QByteArray(l.sigSize, '\0'));
    file.replace(l.keyOffset, l.keySize, QByteArray(l.keySize, '\0'));
    return QString::fromLatin1(QCryptographicHash::hash(file, QCryptographicHash::Sha256).toHex());
}

QByteArray embedSignature(QByteArray file, const AppImageLayout &l, const QByteArray &signature, const QByteArray &key)
{
    file.replace(l.sigOffset, std::min<qint64>(signature.size(), l.sigSize), signature.left(l.sigSize));
    file.replace(l.keyOffset, std::min<qint64>(key.size(), l.keySize), key.left(l.keySize));
    return file;
}

QByteArray appDesktop(const QByteArray &name, bool terminal)
{
    return "[Desktop Entry]\nType=Application\nName=" + name + "\nName[de]=" + name + " DE\nComment=A test\\sapplication\nIcon=app\nExec=app\n"
        + "Terminal=" + (terminal ? "true" : "false") + "\nX-AppImage-Version=1.2.3\nCategories=Utility;\n\n[Desktop Action Other]\nName=Other\n";
}

QList<SqfsNode> appTree(const QByteArray &iconBytes, const QByteArray &desktop)
{
    using T = SqfsNode::Type;
    return {
        {"app.desktop", T::File, desktop.isEmpty() ? appDesktop() : desktop, {}},
        {"app.png", T::File, iconBytes, {}},
        {".DirIcon", T::Symlink, {}, "app.png"},
        {"AppRun", T::Symlink, {}, "usr/bin/app"},
        {"usr/bin/app", T::File, "#!/bin/sh\necho app\n", {}},
    };
}
}
