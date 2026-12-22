// SPDX-License-Identifier: GPL-2.0-or-later
//
// See appimage.h. Implementation notes:
//
//  * Type: e_ident[8..10] = "AI\x01" / "AI\x02" (readElf). Only type 2 is inspected further; a
//    type-1 file reports type 1 and nothing else (generic icon, launched normally).
//  * Runtime: "dynamic" when the runtime ELF has a PT_INTERP, else "static". needsLibfuse2: a
//    dynamic runtime whose runtime part (the bytes before the squashfs, at most 8 MiB scanned)
//    contains "libfuse.so.2".
//  * Squashfs offset = end of the ELF section header table; it counts only when "hsqs" is there.
//    compression and bytes_used come from that superblock; truncated = the section table or
//    offset + bytes_used lies beyond the end of the file.
//  * Sections .upd_info, .sha256_sig, .sig_key are located through the section headers; a
//    section counts only when it lies completely inside the file. updateInfo = .upd_info with
//    NUL bytes removed (at most 4 KiB read). signedSections = .sha256_sig has a non-zero byte.
//  * appImageSignedDigest streams the file in 1 MiB chunks through SHA-256, writing zeros over
//    both signature sections (their full sh_size), and returns lower-case hex — the value
//    appimagetool signed. Signature and key are capped at 64 KiB each.
//  * extractAppImageMeta: root .desktop (first in directory order, ≤ 64 KiB) and the icon:
//    .DirIcon (≤ 8 MiB, relative symlinks followed by SquashfsReader), else <Icon>.png/.svg/.xpm
//    at the root, else usr/share/icons/hicolor/<largest size>/apps/<Icon>.png (or the scalable
//    .svg). An Icon= value containing '/' or ".." is ignored. The error field carries the
//    reader's error when the image cannot be opened (e.g. "unsupported-compression").

#include "appimage.h"

#include <QCryptographicHash>
#include <QStringList>

#include <algorithm>
#include <limits>

#include "elf.h"
#include "squashfs.h"

namespace SLB::Formats
{
namespace
{
constexpr qint64 kMaxDesktop = 64 * 1024;
constexpr qint64 kMaxIcon = 8 * 1024 * 1024;
constexpr qint64 kMaxRuntimeScan = 8 * 1024 * 1024;
constexpr qint64 kMaxArmor = 64 * 1024;
constexpr qint64 kChunk = 1024 * 1024;

QByteArray readAt(QIODevice &dev, qint64 off, qint64 len)
{
    const qint64 size = dev.size();
    if (size < 0 || off < 0 || len <= 0 || off > size || len > size - off || len > qint64(std::numeric_limits<int>::max())) {
        return {};
    }
    if (!dev.seek(off)) {
        return {};
    }
    QByteArray out = dev.read(len);
    if (out.size() != len) {
        return {};
    }
    return out;
}

quint64 le(const QByteArray &b, qint64 off, int len)
{
    if (off < 0 || off + len > b.size()) {
        return 0;
    }
    quint64 v = 0;
    for (int i = len - 1; i >= 0; --i) {
        v = (v << 8) | quint8(b[off + i]);
    }
    return v;
}

QByteArray stripNul(QByteArray b)
{
    b.removeIf([](char c) {
        return c == '\0';
    });
    return b;
}

/// Unescaped value of `key` in the [Desktop Entry] group (C locale), "" when absent.
QString desktopValue(const QByteArray &desktop, const char *key)
{
    bool inGroup = false;
    const QList<QByteArray> lines = desktop.split('\n');
    for (QByteArray line : lines) {
        line = line.trimmed();
        if (line.startsWith('[')) {
            inGroup = line == "[Desktop Entry]";
            continue;
        }
        if (!inGroup) {
            continue;
        }
        const qsizetype eq = line.indexOf('=');
        if (eq <= 0 || line.left(eq).trimmed() != key) {
            continue;
        }
        return QString::fromUtf8(line.mid(eq + 1).trimmed());
    }
    return {};
}

bool containsBytes(QIODevice &dev, qint64 end, const QByteArray &needle)
{
    const qint64 stop = std::min(end, kMaxRuntimeScan);
    qint64 pos = 0;
    while (pos < stop) {
        const qint64 len = std::min<qint64>(kChunk + needle.size(), stop - pos);
        const QByteArray chunk = readAt(dev, pos, len);
        if (chunk.isEmpty()) {
            return false;
        }
        if (chunk.contains(needle)) {
            return true;
        }
        pos += kChunk;
    }
    return false;
}
}

AppImageInfo inspectAppImage(QIODevice &dev)
{
    AppImageInfo info;
    const ElfInfo elf = readElf(dev);
    info.type = elf.appImageType;
    if (info.type != 2) {
        return info;
    }
    const qint64 size = dev.size();
    if (!elf.valid) {
        // The header announces an AppImage but its tables do not fit: a cut-off download.
        info.truncated = true;
        return info;
    }
    info.runtime = elf.interp.isEmpty() ? QStringLiteral("static") : QStringLiteral("dynamic");
    const qint64 offset = elf.endOfSectionTable();
    if (offset > size) {
        info.truncated = true;
    } else if (offset > 0 && offset + 96 <= size) {
        const QByteArray sb = readAt(dev, offset, 96);
        if (sb.startsWith("hsqs")) {
            info.squashfsOffset = offset;
            info.compression = int(le(sb, 20, 2));
            const quint64 bytesUsed = le(sb, 40, 8);
            if (bytesUsed > quint64(size - offset)) {
                info.truncated = true;
            }
        }
    }
    for (const ElfInfo::Section &s : elf.sections) {
        if (s.size == 0 || s.offset > quint64(size) || s.size > quint64(size) - s.offset) {
            continue;
        }
        if (s.name == QLatin1String(".upd_info")) {
            info.updateInfo = QString::fromUtf8(stripNul(readAt(dev, qint64(s.offset), qint64(std::min<quint64>(s.size, 4096))))).trimmed();
        } else if (s.name == QLatin1String(".sha256_sig") && info.sigSize == 0) {
            info.sigOffset = qint64(s.offset);
            info.sigSize = qint64(s.size);
        } else if (s.name == QLatin1String(".sig_key") && info.keySize == 0) {
            info.keyOffset = qint64(s.offset);
            info.keySize = qint64(s.size);
        }
    }
    if (info.sigSize > 0) {
        const QByteArray sig = readAt(dev, info.sigOffset, std::min(info.sigSize, kMaxArmor));
        info.signedSections = std::any_of(sig.cbegin(), sig.cend(), [](char c) {
            return c != '\0';
        });
    }
    if (info.runtime == QLatin1String("dynamic")) {
        const qint64 runtimeEnd = info.squashfsOffset > 0 ? info.squashfsOffset : std::min(offset, size);
        info.needsLibfuse2 = containsBytes(dev, runtimeEnd, QByteArrayLiteral("libfuse.so.2"));
    }
    return info;
}

AppImageMeta extractAppImageMeta(QIODevice &dev, const AppImageInfo &info)
{
    AppImageMeta meta;
    if (info.type != 2 || info.squashfsOffset < 0) {
        meta.error = QStringLiteral("not-appimage");
        return meta;
    }
    SquashfsReader reader(dev, info.squashfsOffset);
    if (!reader.open()) {
        meta.error = reader.error();
        return meta;
    }
    const QStringList root = reader.listRoot();
    if (root.isEmpty() && !reader.error().isEmpty()) {
        meta.error = reader.error();
        return meta;
    }
    for (const QString &name : root) {
        if (name.endsWith(QLatin1String(".desktop")) && !name.startsWith(QLatin1Char('.'))) {
            const QByteArray bytes = reader.readFile(name, kMaxDesktop);
            if (!bytes.isEmpty()) {
                meta.desktopFile = bytes;
                meta.desktopName = name;
                break;
            }
        }
    }
    if (root.contains(QLatin1String(".DirIcon"))) {
        meta.icon = reader.readFile(QStringLiteral(".DirIcon"), kMaxIcon);
    }
    if (meta.icon.isEmpty() && !meta.desktopFile.isEmpty()) {
        const QString icon = desktopValue(meta.desktopFile, "Icon");
        if (!icon.isEmpty() && !icon.contains(QLatin1Char('/')) && !icon.contains(QLatin1String(".."))) {
            QStringList candidates;
            for (const char *ext : {".png", ".svg", ".xpm"}) {
                candidates.append(icon + QLatin1String(ext));
            }
            for (const char *size : {"512x512", "256x256", "192x192", "128x128", "96x96", "64x64", "48x48", "32x32"}) {
                candidates.append(QStringLiteral("usr/share/icons/hicolor/") + QLatin1String(size) + QStringLiteral("/apps/") + icon + QStringLiteral(".png"));
            }
            candidates.append(QStringLiteral("usr/share/icons/hicolor/scalable/apps/") + icon + QStringLiteral(".svg"));
            for (const QString &c : std::as_const(candidates)) {
                if (!c.contains(QLatin1Char('/')) && !root.contains(c)) {
                    continue;
                }
                meta.icon = reader.readFile(c, kMaxIcon);
                if (!meta.icon.isEmpty()) {
                    break;
                }
            }
        }
    }
    return meta;
}

QString appImageSignedDigest(QIODevice &dev, const AppImageInfo &info)
{
    const qint64 size = dev.size();
    if (size <= 0 || !dev.seek(0)) {
        return {};
    }
    struct Range {
        qint64 begin, end;
    };
    QList<Range> zeroed;
    if (info.sigSize > 0) {
        zeroed.append({info.sigOffset, info.sigOffset + info.sigSize});
    }
    if (info.keySize > 0) {
        zeroed.append({info.keyOffset, info.keyOffset + info.keySize});
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 pos = 0;
    while (pos < size) {
        QByteArray chunk = dev.read(std::min(kChunk, size - pos));
        if (chunk.isEmpty()) {
            return {};
        }
        const qint64 end = pos + chunk.size();
        for (const Range &r : std::as_const(zeroed)) {
            const qint64 b = std::max(r.begin, pos);
            const qint64 e = std::min(r.end, end);
            if (b < e) {
                std::fill(chunk.begin() + (b - pos), chunk.begin() + (e - pos), '\0');
            }
        }
        hash.addData(chunk);
        pos = end;
    }
    return QString::fromLatin1(hash.result().toHex());
}

QByteArray appImageSignature(QIODevice &dev, const AppImageInfo &info)
{
    if (info.sigSize <= 0) {
        return {};
    }
    return stripNul(readAt(dev, info.sigOffset, std::min(info.sigSize, kMaxArmor)));
}

QByteArray appImageKey(QIODevice &dev, const AppImageInfo &info)
{
    if (info.keySize <= 0) {
        return {};
    }
    return stripNul(readAt(dev, info.keyOffset, std::min(info.keySize, kMaxArmor)));
}
}
