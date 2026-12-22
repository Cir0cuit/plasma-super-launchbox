// SPDX-License-Identifier: GPL-2.0-or-later
//
// See zipmanifest.h. Implementation notes:
//
//  * The end-of-central-directory record is searched backwards in the last 65 557 bytes
//    (22-byte record + the largest comment). With a zip64 locator in front of it (the jar tool
//    writes one above 65 535 entries) the count, size and offset come from the zip64 record;
//    0xFFFF / 0xFFFFFFFF in those fields without a locator gives valid = false.
//  * The central directory must lie inside the file; it is read once (at most 16 MiB) and walked
//    entry by entry with bounds checks. The manifest is the entry named META-INF/MANIFEST.MF
//    (compared case-insensitively, as the JDK does); sizes and an offset of 0xFFFFFFFF come from
//    its zip64 extra field.
//  * The data is located through the local header (its own name and extra lengths). Methods:
//    0 stored, 8 deflate (raw inflate). At most 64 KiB of the manifest are read; the inflater
//    never produces more. A manifest that fits must have the announced size and CRC-32. Of a
//    longer one (a signed jar has one section per class) only the start is read, without these
//    checks, and it counts only when its main section ends inside that start.
//  * The manifest's main section (up to the first empty line) is parsed: lines end in CRLF, LF
//    or CR, a line that starts with one space continues the previous one (72-byte wrapping),
//    attribute names are case-insensitive. valid = true once the manifest was read; Main-Class may
//    still be empty (a library jar).

#include "zipmanifest.h"

#include <QByteArray>

#include <algorithm>
#include <limits>

#include <zlib.h>

namespace SLB::Formats
{
namespace
{
constexpr quint64 kMaxManifest = 64 * 1024;
constexpr quint64 kMaxManifestInput = kMaxManifest + 4096; // deflate can add a little to incompressible data
constexpr quint64 kMaxCentralDirectory = 16 * 1024 * 1024;
constexpr quint32 kEocdSig = 0x06054b50;
constexpr quint32 kZip64LocatorSig = 0x07064b50;
constexpr quint32 kZip64EocdSig = 0x06064b50;
constexpr quint32 kCentralSig = 0x02014b50;
constexpr quint32 kLocalSig = 0x04034b50;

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

quint64 le64(const QByteArray &b, qint64 off)
{
    return le(b, off, 4) | (quint64(le(b, off + 4, 4)) << 32);
}

/// Replaces the fields that are 0xFFFFFFFF by the values of the zip64 extra field (id 1), which
/// holds only those, in this order. False when one is missing.
bool readZip64Extra(const QByteArray &extra, const QList<quint64 *> &fields)
{
    qint64 p = 0;
    while (p + 4 <= extra.size() && le(extra, p, 2) != 1) {
        p += 4 + le(extra, p + 2, 2);
    }
    const qint64 end = p + 4 <= extra.size() ? std::min<qint64>(p + 4 + le(extra, p + 2, 2), extra.size()) : 0;
    p += 4;
    for (quint64 *field : fields) {
        if (*field != 0xFFFFFFFFu) {
            continue;
        }
        if (p + 8 > end) {
            return false;
        }
        *field = le64(extra, p);
        p += 8;
    }
    return true;
}

/// Inflates at most cap bytes. False on damaged data, and, unless `startOnly`, when the stream
/// does not end within the input and the cap.
bool rawInflate(const QByteArray &in, qint64 cap, bool startOnly, QByteArray *out)
{
    z_stream zs{};
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
        return false;
    }
    out->resize(cap);
    zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(in.constData()));
    zs.avail_in = uInt(in.size());
    zs.next_out = reinterpret_cast<Bytef *>(out->data());
    zs.avail_out = uInt(cap);
    int rc = Z_OK;
    while (rc == Z_OK) {
        rc = inflate(&zs, Z_FINISH);
        if (rc == Z_OK && zs.avail_out == 0) {
            rc = Z_BUF_ERROR;
        }
    }
    const qint64 produced = qint64(zs.total_out);
    inflateEnd(&zs);
    if (rc != Z_STREAM_END && !(startOnly && rc == Z_BUF_ERROR)) {
        out->clear();
        return false;
    }
    out->resize(produced);
    return true;
}

/// Reads the main section. False when the text ends before the empty line that closes it.
bool parseManifest(const QByteArray &text, JarManifest *m)
{
    bool closed = false;
    // Split into logical lines of the main section.
    QList<QByteArray> lines;
    qsizetype i = 0;
    const qsizetype n = text.size();
    while (i < n) {
        qsizetype end = i;
        while (end < n && text.at(end) != '\r' && text.at(end) != '\n') {
            ++end;
        }
        const QByteArray line = text.mid(i, end - i);
        if (end < n && text.at(end) == '\r' && end + 1 < n && text.at(end + 1) == '\n') {
            end += 2;
        } else if (end < n) {
            end += 1;
        }
        i = end;
        if (line.isEmpty()) {
            closed = true;
            break; // end of the main section
        }
        if (line.startsWith(' ') && !lines.isEmpty()) {
            lines.last().append(line.mid(1));
        } else {
            lines.append(line);
        }
    }
    for (const QByteArray &line : std::as_const(lines)) {
        const qsizetype colon = line.indexOf(':');
        if (colon <= 0) {
            continue;
        }
        const QByteArray name = line.left(colon).trimmed().toLower();
        QByteArray value = line.mid(colon + 1);
        if (value.startsWith(' ')) {
            value.remove(0, 1);
        }
        const QString v = QString::fromUtf8(value).trimmed();
        if (name == "main-class") {
            m->mainClass = v;
        } else if (name == "implementation-title") {
            m->title = v;
        } else if (name == "implementation-version") {
            m->version = v;
        }
    }
    return closed;
}
}

JarManifest readJarManifest(QIODevice &dev)
{
    JarManifest m;
    if (!dev.isOpen() || !dev.isReadable()) {
        return m;
    }
    const qint64 size = dev.size();
    if (size < 22) {
        return m;
    }
    const qint64 tailLen = std::min<qint64>(size, 22 + 65535);
    const QByteArray tail = readAt(dev, quint64(size - tailLen), quint64(tailLen));
    qint64 eocd = -1;
    for (qint64 p = tail.size() - 22; p >= 0; --p) {
        if (le(tail, p, 4) == kEocdSig) {
            eocd = p;
            break;
        }
    }
    if (eocd < 0) {
        return m;
    }
    quint64 entries = le(tail, eocd + 10, 2);
    quint64 cdSize = le(tail, eocd + 12, 4);
    quint64 cdOffset = le(tail, eocd + 16, 4);
    if (eocd >= 20 && le(tail, eocd - 20, 4) == kZip64LocatorSig) {
        const QByteArray record = readAt(dev, le64(tail, eocd - 12), 56);
        if (record.size() != 56 || le(record, 0, 4) != kZip64EocdSig) {
            return m;
        }
        entries = le64(record, 32);
        cdSize = le64(record, 40);
        cdOffset = le64(record, 48);
    } else if (entries == 0xFFFF || cdSize == 0xFFFFFFFFu || cdOffset == 0xFFFFFFFFu) {
        return m; // zip64 markers without the zip64 record
    }
    if (cdSize == 0 || cdSize > kMaxCentralDirectory || cdOffset > quint64(size) || cdSize > quint64(size) - cdOffset) {
        return m;
    }
    const QByteArray cd = readAt(dev, cdOffset, cdSize);
    if (cd.size() != qsizetype(cdSize)) {
        return m;
    }
    qint64 p = 0;
    for (quint64 k = 0; k < entries && p + 46 <= cd.size(); ++k) {
        if (le(cd, p, 4) != kCentralSig) {
            return m;
        }
        const quint32 method = le(cd, p + 10, 2);
        const quint32 crc = le(cd, p + 16, 4);
        quint64 compSize = le(cd, p + 20, 4);
        quint64 uncompSize = le(cd, p + 24, 4);
        const qint64 nameLen = le(cd, p + 28, 2);
        const qint64 extraLen = le(cd, p + 30, 2);
        const qint64 commentLen = le(cd, p + 32, 2);
        quint64 localOffset = le(cd, p + 42, 4);
        if (p + 46 + nameLen > cd.size()) {
            return m;
        }
        const QByteArray name = cd.mid(p + 46, nameLen);
        const qint64 extraOff = p + 46 + nameLen;
        p += 46 + nameLen + extraLen + commentLen;
        if (name.toUpper() != "META-INF/MANIFEST.MF") {
            continue;
        }
        if ((method != 0 && method != 8) || !readZip64Extra(cd.mid(extraOff, extraLen), {&uncompSize, &compSize, &localOffset})) {
            return m;
        }
        const bool startOnly = uncompSize > kMaxManifest || compSize > kMaxManifestInput;
        const QByteArray local = readAt(dev, localOffset, 30);
        if (local.size() != 30 || le(local, 0, 4) != kLocalSig) {
            return m;
        }
        const quint64 dataOff = localOffset + 30 + le(local, 26, 2) + le(local, 28, 2);
        const quint64 dataLen = std::min(compSize, method == 0 ? kMaxManifest : kMaxManifestInput);
        QByteArray data;
        if (dataLen > 0) {
            data = readAt(dev, dataOff, dataLen);
            if (data.size() != qsizetype(dataLen)) {
                return m;
            }
        }
        QByteArray text;
        if (method == 0) {
            if (compSize != uncompSize) {
                return m;
            }
            text = data;
        } else if (!rawInflate(data, qint64(kMaxManifest), startOnly, &text) || (!startOnly && text.size() != qsizetype(uncompSize))) {
            return m;
        }
        if (startOnly) {
            JarManifest start;
            if (parseManifest(text, &start)) {
                m = start;
                m.valid = true;
            }
            return m;
        }
        const quint32 actual = quint32(crc32(crc32(0L, Z_NULL, 0), reinterpret_cast<const Bytef *>(text.constData()), uInt(text.size())));
        if (actual != crc) {
            return m;
        }
        parseManifest(text, &m);
        m.valid = true;
        return m;
    }
    return m;
}
}
