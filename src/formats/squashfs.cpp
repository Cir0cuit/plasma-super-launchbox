// SPDX-License-Identifier: GPL-2.0-or-later
//
// See squashfs.h. Layout facts used here (squashfs 4.0, little endian):
//
//  * Superblock (96 bytes): magic "hsqs", inode_count, block_size (4 KiB … 1 MiB, power of two,
//    block_log must match), fragment count, compression (1 gzip = zlib stream, 4 xz, 6 zstd;
//    2 lzma, 3 lzo, 5 lz4 are refused with "unsupported-compression"), version 4.0, root inode
//    reference, bytes_used and the table offsets. Every offset is relative to the squashfs start.
//  * Metadata blocks: u16 header, length = h & 0x7FFF, stored uncompressed when h & 0x8000, at
//    most 8 KiB once decoded. Inode references are (block offset << 16) | offset in block.
//  * Data blocks: size word & 0xFFFFFF = stored length, bit 24 = uncompressed, 0 = sparse.
//    Fragments: tails packed into fragment blocks, located through the fragment table.
//
// Bounds: nothing is read beyond min(bytes_used, device size - offset) ("limit"); a truncated
// image therefore still yields what lies before the cut. Every metadata read is capped (inodes
// 64 KiB including the block list, directory listings 2 MiB, symlink targets 4096 bytes), every
// decompression is capped at its block size (the decoder fails instead of growing), the
// directory walk is iterative, path resolution allows at most 16 symlink hops, absolute link
// targets are refused, and ".." may not leave the root. Only directory, regular file and
// symlink inodes (basic and extended) are accepted. Decoded metadata blocks are cached (at most
// 256) because lookups revisit the same blocks.

#include "squashfs.h"

#include <QHash>
#include <QList>

#include <algorithm>
#include <limits>

#include <lzma.h>
#include <zlib.h>
#include <zstd.h>

namespace SLB::Formats
{
namespace
{
constexpr quint32 kMagic = 0x73717368;
constexpr int kMetaBlock = 8192;
constexpr quint64 kMaxDirListing = 2 * 1024 * 1024;
constexpr quint64 kMaxSymlink = 4096;
constexpr int kMaxHops = 16;
constexpr int kMaxRootNames = 4096;
constexpr int kMetaCacheEntries = 256;
constexpr quint32 kNoFragment = 0xFFFFFFFFu;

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

enum class InodeType { Other, Dir, File, Symlink };

struct Inode {
    InodeType type = InodeType::Other;
    // directory
    quint32 dirStart = 0, dirOffset = 0;
    quint64 dirSize = 0; // listing bytes including the 3 phantom bytes
    // file
    quint64 blocksStart = 0, fileSize = 0;
    quint32 fragment = kNoFragment, fragOffset = 0;
    int headerLen = 0; // bytes before the block size list
    quint64 ref = 0;
    // symlink
    QByteArray target;
};

struct DirEntry {
    QString name;
    quint64 ref = 0;
};

bool inflateZlib(const QByteArray &in, qint64 cap, QByteArray *out)
{
    z_stream zs{};
    if (inflateInit(&zs) != Z_OK) {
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
    const bool ok = rc == Z_STREAM_END;
    const qint64 produced = qint64(zs.total_out);
    inflateEnd(&zs);
    if (!ok) {
        out->clear();
        return false;
    }
    out->resize(produced);
    return true;
}

bool decodeXz(const QByteArray &in, qint64 cap, QByteArray *out)
{
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_stream_decoder(&strm, 64u * 1024 * 1024, 0) != LZMA_OK) {
        return false;
    }
    out->resize(cap);
    strm.next_in = reinterpret_cast<const uint8_t *>(in.constData());
    strm.avail_in = size_t(in.size());
    strm.next_out = reinterpret_cast<uint8_t *>(out->data());
    strm.avail_out = size_t(cap);
    lzma_ret rc = LZMA_OK;
    while (rc == LZMA_OK) {
        rc = lzma_code(&strm, LZMA_FINISH);
        if (rc == LZMA_OK && strm.avail_out == 0) {
            rc = LZMA_BUF_ERROR;
        }
    }
    const bool ok = rc == LZMA_STREAM_END;
    const qint64 produced = qint64(strm.total_out);
    lzma_end(&strm);
    if (!ok) {
        out->clear();
        return false;
    }
    out->resize(produced);
    return true;
}

bool decodeZstd(ZSTD_DCtx *ctx, const QByteArray &in, qint64 cap, QByteArray *out)
{
    if (!ctx) {
        return false;
    }
    out->resize(cap);
    const size_t n = ZSTD_decompressDCtx(ctx, out->data(), size_t(cap), in.constData(), size_t(in.size()));
    if (ZSTD_isError(n)) {
        out->clear();
        return false;
    }
    out->resize(qint64(n));
    return true;
}
}

struct SquashfsReader::Private {
    Private(QIODevice &device, qint64 off)
        : dev(device)
        , offset(off)
    {
    }
    ~Private()
    {
        if (zstd) {
            ZSTD_freeDCtx(zstd);
        }
    }

    QIODevice &dev;
    qint64 offset;
    bool opened = false;
    QString error;
    int compression = 0;
    quint32 blockSize = 0, fragCount = 0;
    quint64 rootRef = 0, bytesUsed = 0, inodeTable = 0, dirTable = 0, fragTable = 0;
    quint64 limit = 0;
    ZSTD_DCtx *zstd = nullptr;
    QHash<quint64, QPair<QByteArray, quint64>> metaCache;
    qint64 fragCacheIndex = -1;
    QByteArray fragCache;

    bool fail(const QString &e)
    {
        if (error.isEmpty()) {
            error = e;
        }
        return false;
    }

    /// Raw bytes at squashfs-relative pos; the range must lie below `limit`.
    bool raw(quint64 pos, quint64 len, QByteArray *out)
    {
        if (pos > limit || len > limit - pos || len > quint64(std::numeric_limits<int>::max())) {
            return fail(QStringLiteral("corrupt"));
        }
        if (len == 0) {
            out->clear();
            return true;
        }
        if (!dev.seek(offset + qint64(pos))) {
            return fail(QStringLiteral("io"));
        }
        *out = dev.read(qint64(len));
        if (quint64(out->size()) != len) {
            return fail(QStringLiteral("io"));
        }
        return true;
    }

    bool decompress(const QByteArray &in, qint64 cap, QByteArray *out)
    {
        bool ok = false;
        switch (compression) {
        case 1:
            ok = inflateZlib(in, cap, out);
            break;
        case 4:
            ok = decodeXz(in, cap, out);
            break;
        case 6:
            if (!zstd) {
                zstd = ZSTD_createDCtx();
            }
            ok = decodeZstd(zstd, in, cap, out);
            break;
        default:
            break;
        }
        return ok ? true : fail(QStringLiteral("corrupt"));
    }

    /// One decoded metadata block at pos, and the position of the next one.
    bool metaBlock(quint64 pos, QByteArray *data, quint64 *next)
    {
        const auto it = metaCache.constFind(pos);
        if (it != metaCache.constEnd()) {
            *data = it->first;
            *next = it->second;
            return true;
        }
        QByteArray head;
        if (!raw(pos, 2, &head)) {
            return false;
        }
        const quint32 h = quint32(le(head, 0, 2));
        const quint32 len = h & 0x7FFF;
        if (len == 0 || len > kMetaBlock) {
            return fail(QStringLiteral("corrupt"));
        }
        QByteArray body;
        if (!raw(pos + 2, len, &body)) {
            return false;
        }
        if (!(h & 0x8000)) {
            QByteArray decoded;
            if (!decompress(body, kMetaBlock, &decoded)) {
                return false;
            }
            body = decoded;
        }
        if (body.isEmpty()) {
            return fail(QStringLiteral("corrupt"));
        }
        *data = body;
        *next = pos + 2 + len;
        if (metaCache.size() >= kMetaCacheEntries) {
            metaCache.clear();
        }
        metaCache.insert(pos, {body, *next});
        return true;
    }

    /// len bytes of the metadata stream that starts at block `blockPos` (squashfs-relative),
    /// `inBlock` bytes into the decoded block.
    bool metaRead(quint64 blockPos, quint32 inBlock, quint64 len, QByteArray *out)
    {
        out->clear();
        if (inBlock >= kMetaBlock) {
            return fail(QStringLiteral("corrupt"));
        }
        quint64 pos = blockPos;
        quint64 skip = inBlock;
        while (quint64(out->size()) < len) {
            QByteArray data;
            quint64 next = 0;
            if (!metaBlock(pos, &data, &next)) {
                return false;
            }
            if (skip >= quint64(data.size())) {
                return fail(QStringLiteral("corrupt"));
            }
            const quint64 want = len - quint64(out->size());
            const quint64 take = std::min<quint64>(want, quint64(data.size()) - skip);
            out->append(data.constData() + skip, qsizetype(take));
            skip = 0;
            pos = next;
        }
        return true;
    }

    bool readInode(quint64 ref, Inode *ino)
    {
        const quint64 blk = ref >> 16;
        const quint32 off = quint32(ref & 0xFFFF);
        if (blk > limit || inodeTable > limit - blk) {
            return fail(QStringLiteral("corrupt"));
        }
        const quint64 blockPos = inodeTable + blk;
        QByteArray d;
        if (!metaRead(blockPos, off, 16, &d)) {
            return false;
        }
        const quint32 type = quint32(le(d, 0, 2));
        *ino = Inode();
        ino->ref = ref;
        switch (type) {
        case 1: { // basic directory
            if (!metaRead(blockPos, off, 32, &d)) {
                return false;
            }
            ino->type = InodeType::Dir;
            ino->dirStart = quint32(le(d, 16, 4));
            ino->dirSize = le(d, 24, 2);
            ino->dirOffset = quint32(le(d, 26, 2));
            return true;
        }
        case 8: { // extended directory
            if (!metaRead(blockPos, off, 40, &d)) {
                return false;
            }
            ino->type = InodeType::Dir;
            ino->dirSize = le(d, 20, 4);
            ino->dirStart = quint32(le(d, 24, 4));
            ino->dirOffset = quint32(le(d, 34, 2));
            return true;
        }
        case 2: { // basic file
            if (!metaRead(blockPos, off, 32, &d)) {
                return false;
            }
            ino->type = InodeType::File;
            ino->blocksStart = le(d, 16, 4);
            ino->fragment = quint32(le(d, 20, 4));
            ino->fragOffset = quint32(le(d, 24, 4));
            ino->fileSize = le(d, 28, 4);
            ino->headerLen = 32;
            return true;
        }
        case 9: { // extended file
            if (!metaRead(blockPos, off, 56, &d)) {
                return false;
            }
            ino->type = InodeType::File;
            ino->blocksStart = le(d, 16, 8);
            ino->fileSize = le(d, 24, 8);
            ino->fragment = quint32(le(d, 44, 4));
            ino->fragOffset = quint32(le(d, 48, 4));
            ino->headerLen = 56;
            return true;
        }
        case 3:
        case 10: { // symlink
            if (!metaRead(blockPos, off, 24, &d)) {
                return false;
            }
            const quint64 size = le(d, 20, 4);
            if (size == 0 || size > kMaxSymlink) {
                return fail(QStringLiteral("corrupt"));
            }
            if (!metaRead(blockPos, off, 24 + size, &d)) {
                return false;
            }
            ino->type = InodeType::Symlink;
            ino->target = d.mid(24);
            return true;
        }
        default:
            return fail(QStringLiteral("bad-inode"));
        }
    }

    bool listDir(const Inode &dir, QList<DirEntry> *out, int maxEntries)
    {
        out->clear();
        if (dir.type != InodeType::Dir) {
            return fail(QStringLiteral("not-a-directory"));
        }
        if (dir.dirSize <= 3) {
            return true;
        }
        const quint64 size = dir.dirSize - 3;
        if (size > kMaxDirListing) {
            return fail(QStringLiteral("too-large"));
        }
        if (quint64(dir.dirStart) > limit || dirTable > limit - dir.dirStart) {
            return fail(QStringLiteral("corrupt"));
        }
        QByteArray d;
        if (!metaRead(dirTable + dir.dirStart, dir.dirOffset, size, &d)) {
            return false;
        }
        qint64 p = 0;
        while (p + 12 <= d.size()) {
            const quint64 count = le(d, p, 4) + 1;
            const quint64 start = le(d, p + 4, 4);
            p += 12;
            if (count > 256) {
                return fail(QStringLiteral("corrupt"));
            }
            for (quint64 i = 0; i < count; ++i) {
                if (p + 8 > d.size()) {
                    return fail(QStringLiteral("corrupt"));
                }
                const quint64 entryOffset = le(d, p, 2);
                const qint64 nameLen = qint64(le(d, p + 6, 2)) + 1;
                p += 8;
                if (nameLen > 256 || p + nameLen > d.size()) {
                    return fail(QStringLiteral("corrupt"));
                }
                const QByteArray raw = d.mid(p, nameLen);
                p += nameLen;
                if (raw.contains('/') || raw.contains('\0') || raw == "." || raw == "..") {
                    continue;
                }
                if (out->size() < maxEntries) {
                    out->append({QString::fromUtf8(raw), (start << 16) | entryOffset});
                }
            }
        }
        return true;
    }

    bool lookup(const QString &path, Inode *result)
    {
        Inode root;
        if (!readInode(rootRef, &root)) {
            return false;
        }
        QList<Inode> stack{root}; // directories from the root down to the current one
        QStringList pending = path.split(QLatin1Char('/'), Qt::SkipEmptyParts);
        int hops = 0;
        Inode current = root;
        while (!pending.isEmpty()) {
            const QString name = pending.takeFirst();
            if (name == QLatin1String(".")) {
                continue;
            }
            if (name == QLatin1String("..")) {
                if (stack.size() <= 1) {
                    return fail(QStringLiteral("symlink-escape"));
                }
                stack.removeLast();
                current = stack.last();
                continue;
            }
            if (current.type != InodeType::Dir) {
                return fail(QStringLiteral("not-a-directory"));
            }
            QList<DirEntry> entries;
            if (!listDir(current, &entries, std::numeric_limits<int>::max())) {
                return false;
            }
            const auto it = std::find_if(entries.cbegin(), entries.cend(), [&name](const DirEntry &e) {
                return e.name == name;
            });
            if (it == entries.cend()) {
                return fail(QStringLiteral("not-found"));
            }
            Inode child;
            if (!readInode(it->ref, &child)) {
                return false;
            }
            if (child.type == InodeType::Symlink) {
                if (++hops > kMaxHops) {
                    return fail(QStringLiteral("symlink-loop"));
                }
                if (child.target.startsWith('/')) {
                    return fail(QStringLiteral("absolute-symlink"));
                }
                // The target is relative to the directory that holds the link (still `current`).
                const QStringList parts = QString::fromUtf8(child.target).split(QLatin1Char('/'), Qt::SkipEmptyParts);
                pending = parts + pending;
                continue;
            }
            if (child.type == InodeType::Dir) {
                stack.append(child);
            } else if (!pending.isEmpty()) {
                // A file in the middle of a path: the next component cannot be resolved.
                return fail(QStringLiteral("not-a-directory"));
            }
            current = child;
        }
        *result = current;
        return true;
    }

    bool fragmentBlock(quint32 index, QByteArray *out)
    {
        if (index >= fragCount) {
            return fail(QStringLiteral("corrupt"));
        }
        if (fragCacheIndex == qint64(index)) {
            *out = fragCache;
            return true;
        }
        const quint64 ptrPos = fragTable + 8 * quint64(index / 512);
        if (fragTable > limit || ptrPos < fragTable) {
            return fail(QStringLiteral("corrupt"));
        }
        QByteArray ptr;
        if (!raw(ptrPos, 8, &ptr)) {
            return false;
        }
        QByteArray entry;
        if (!metaRead(le(ptr, 0, 8), (index % 512) * 16, 16, &entry)) {
            return false;
        }
        const quint64 start = le(entry, 0, 8);
        const quint32 sizeWord = quint32(le(entry, 8, 4));
        const quint32 len = sizeWord & 0xFFFFFF;
        if (len == 0 || len > blockSize) {
            return fail(QStringLiteral("corrupt"));
        }
        QByteArray rawBlock;
        if (!raw(start, len, &rawBlock)) {
            return false;
        }
        if (sizeWord & 0x1000000) {
            *out = rawBlock;
        } else if (!decompress(rawBlock, blockSize, out)) {
            return false;
        }
        fragCacheIndex = index;
        fragCache = *out;
        return true;
    }

    bool readData(const Inode &ino, qint64 maxBytes, QByteArray *out)
    {
        out->clear();
        if (ino.type != InodeType::File) {
            return fail(QStringLiteral("not-a-file"));
        }
        if (maxBytes < 0 || ino.fileSize > quint64(maxBytes)) {
            return fail(QStringLiteral("too-large"));
        }
        const quint64 size = ino.fileSize;
        const bool hasFragment = ino.fragment != kNoFragment;
        const quint64 nBlocks = hasFragment ? size / blockSize : (size + blockSize - 1) / blockSize;
        QByteArray list;
        const quint64 blk = ino.ref >> 16;
        if (!metaRead(inodeTable + blk, quint32(ino.ref & 0xFFFF), quint64(ino.headerLen) + 4 * nBlocks, &list)) {
            return false;
        }
        out->reserve(qsizetype(size));
        quint64 pos = ino.blocksStart;
        for (quint64 i = 0; i < nBlocks; ++i) {
            const quint32 word = quint32(le(list, qint64(ino.headerLen + 4 * i), 4));
            const quint32 len = word & 0xFFFFFF;
            const quint64 expected = std::min<quint64>(blockSize, size - quint64(out->size()));
            if (len == 0) { // sparse
                out->append(QByteArray(qsizetype(expected), '\0'));
                continue;
            }
            if (len > blockSize) {
                return fail(QStringLiteral("corrupt"));
            }
            QByteArray rawBlock;
            if (!raw(pos, len, &rawBlock)) {
                return false;
            }
            pos += len;
            QByteArray block;
            if (word & 0x1000000) {
                block = rawBlock;
            } else if (!decompress(rawBlock, blockSize, &block)) {
                return false;
            }
            if (quint64(block.size()) < expected) {
                return fail(QStringLiteral("corrupt"));
            }
            out->append(block.constData(), qsizetype(expected));
        }
        if (hasFragment) {
            const quint64 tail = size - quint64(out->size());
            if (tail > 0) {
                QByteArray frag;
                if (!fragmentBlock(ino.fragment, &frag)) {
                    return false;
                }
                if (quint64(ino.fragOffset) > quint64(frag.size()) || tail > quint64(frag.size()) - ino.fragOffset) {
                    return fail(QStringLiteral("corrupt"));
                }
                out->append(frag.constData() + ino.fragOffset, qsizetype(tail));
            }
        }
        if (quint64(out->size()) != size) {
            out->clear();
            return fail(QStringLiteral("corrupt"));
        }
        return true;
    }
};

SquashfsReader::SquashfsReader(QIODevice &dev, qint64 offset)
    : d(std::make_unique<Private>(dev, offset))
{
}

SquashfsReader::~SquashfsReader() = default;

bool SquashfsReader::open()
{
    d->opened = false;
    d->error.clear();
    d->metaCache.clear();
    d->fragCacheIndex = -1;
    QIODevice &dev = d->dev;
    if (!dev.isOpen() || !dev.isReadable() || d->offset < 0) {
        return d->fail(QStringLiteral("io"));
    }
    const qint64 devSize = dev.size();
    if (devSize < 0 || d->offset > devSize - 96) {
        return d->fail(QStringLiteral("not-squashfs"));
    }
    if (!dev.seek(d->offset)) {
        return d->fail(QStringLiteral("io"));
    }
    const QByteArray sb = dev.read(96);
    if (sb.size() != 96 || le(sb, 0, 4) != kMagic) {
        return d->fail(QStringLiteral("not-squashfs"));
    }
    d->compression = int(le(sb, 20, 2));
    if (le(sb, 28, 2) != 4 || le(sb, 30, 2) != 0) {
        return d->fail(QStringLiteral("unsupported-version"));
    }
    if (d->compression != 1 && d->compression != 4 && d->compression != 6) {
        return d->fail(QStringLiteral("unsupported-compression"));
    }
    d->blockSize = quint32(le(sb, 12, 4));
    const quint32 blockLog = quint32(le(sb, 22, 2));
    if (d->blockSize < 4096 || d->blockSize > 1024 * 1024 || (d->blockSize & (d->blockSize - 1)) != 0 || (1u << (blockLog & 31)) != d->blockSize) {
        return d->fail(QStringLiteral("bad-superblock"));
    }
    d->fragCount = quint32(le(sb, 16, 4));
    d->rootRef = le(sb, 32, 8);
    d->bytesUsed = le(sb, 40, 8);
    d->inodeTable = le(sb, 64, 8);
    d->dirTable = le(sb, 72, 8);
    d->fragTable = le(sb, 80, 8);
    if (d->bytesUsed < 96) {
        return d->fail(QStringLiteral("bad-superblock"));
    }
    d->limit = std::min<quint64>(d->bytesUsed, quint64(devSize - d->offset));
    if (d->inodeTable >= d->limit || d->dirTable >= d->limit) {
        return d->fail(QStringLiteral("bad-superblock"));
    }
    Inode root;
    if (!d->readInode(d->rootRef, &root)) {
        return false;
    }
    if (root.type != InodeType::Dir) {
        return d->fail(QStringLiteral("bad-superblock"));
    }
    d->opened = true;
    return true;
}

QString SquashfsReader::error() const
{
    return d->error;
}

int SquashfsReader::compression() const
{
    return d->compression;
}

quint64 SquashfsReader::bytesUsed() const
{
    return d->bytesUsed;
}

QStringList SquashfsReader::listRoot()
{
    QStringList names;
    if (!d->opened) {
        return names;
    }
    Inode root;
    QList<DirEntry> entries;
    if (!d->readInode(d->rootRef, &root) || !d->listDir(root, &entries, kMaxRootNames)) {
        return names;
    }
    names.reserve(entries.size());
    for (const DirEntry &e : std::as_const(entries)) {
        names.append(e.name);
    }
    return names;
}

QByteArray SquashfsReader::readFile(const QString &path, qint64 maxBytes)
{
    if (!d->opened) {
        d->fail(QStringLiteral("not-open"));
        return {};
    }
    d->error.clear();
    Inode ino;
    if (!d->lookup(path, &ino)) {
        return {};
    }
    QByteArray out;
    if (!d->readData(ino, maxBytes, &out)) {
        return {};
    }
    return out;
}
}
