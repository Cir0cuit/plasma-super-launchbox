// SPDX-License-Identifier: GPL-2.0-or-later
//
// Format fixtures of the format parser tests: byte builders for every format the parsers of
// src/formats read, plus the mutation generator of the parser tests. Everything is deterministic
// and built in memory; nothing here runs an inspected file. The generic generators of fixtures.h
// stay available.
//
//  * elf(): ELF32/ELF64, either byte order, any e_type and machine, PT_INTERP, PT_DYNAMIC with
//    DT_NEEDED/DT_STRTAB/DT_STRSZ (+ DT_FLAGS_1 DF_1_PIE), extra named sections, the AppImage
//    magic and an appendix after the section header table (an AppImage's squashfs). ElfLayout
//    reports where everything went, so tests can patch single fields.
//  * pe(): DOS + PE headers (PE32 or PE32+), subsystem, DLL and .NET flags, and a .rsrc section
//    with RT_ICON / RT_GROUP_ICON entries (type → name → language). PeLayout gives the file
//    offsets of the resource directory entries, so a test can make the tree point at itself.
//    ico() builds the expected .ico of one group independently; png() and dib() make icon images.
//  * zip(): local headers, central directory and end record; entries stored or deflated (raw
//    deflate); manifest() writes attributes with the 72-byte line wrapping of the jar spec.
//  * squashfs(): a squashfs 4.0 image with directories, files and symlinks. Metadata blocks are
//    written uncompressed (bit 0x8000), data blocks and fragment blocks are compressed with the
//    image's compressor (gzip, xz, zstd) when that saves space; any other compression id is
//    written into the superblock unchanged (used for "unsupported-compression"). mksquashfs()
//    runs the real tool for images with compressed metadata (nullopt when it is not installed).
//  * appImage(): an AppImage type 2 (or 1): an ELF64 runtime (static: ET_DYN without PT_INTERP;
//    dynamic: ET_EXEC with PT_INTERP and "libfuse.so.2" in its data) with the sections .upd_info
//    (1024), .sha256_sig (1024), .sig_key (8192) and .digest_md5 (16), followed by the squashfs.
//    signedDigest() is an independent SHA-256 over the file with both signature sections zeroed.
//  * noise() / mutate(): xorshift32 pseudo-random bytes and single mutations (byte changes,
//    boundary values in 32-bit fields, truncation, inserted noise) for the mutation loops.

#pragma once

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QPair>
#include <QString>

#include <optional>

namespace SLB::Test::FormatFixtures
{
/// Deterministic pseudo-random bytes for mutation loops (seed, size).
QByteArray noise(quint32 seed, int size);
/// One deterministic mutation of `in` (never longer than in.size() + 64 bytes).
QByteArray mutate(const QByteArray &in, quint32 seed);

/// Little/big endian field patching for tests.
void setU16(QByteArray &b, qint64 off, quint16 v, bool littleEndian = true);
void setU32(QByteArray &b, qint64 off, quint32 v, bool littleEndian = true);
void setU64(QByteArray &b, qint64 off, quint64 v, bool littleEndian = true);

// ---------------------------------------------------------------- ELF
struct ElfSection {
    QByteArray name{};
    QByteArray data{};
    quint32 type = 1; // SHT_PROGBITS
};

struct ElfBuild {
    bool is64 = true;
    bool bigEndian = false;
    quint16 type = 3; // ET_DYN
    quint16 machine = 62;
    QByteArray interp{}; // PT_INTERP when non-empty
    QList<QByteArray> needed{}; // DT_NEEDED
    bool pieFlag = false; // DT_FLAGS_1 = DF_1_PIE
    bool forceDynamic = false; // PT_DYNAMIC even without needed/pieFlag
    int appImageType = 0;
    QList<ElfSection> sections{}; // extra sections after .interp/.dynstr/.dynamic
    QByteArray appendix{}; // bytes after the section header table
};

struct ElfLayout {
    qint64 ehsize = 0, phoff = 0, phentsize = 0, phnum = 0;
    qint64 shoff = 0, shentsize = 0, shnum = 0;
    qint64 dynstrOffset = 0, dynamicOffset = 0;
    qint64 endOfSectionTable = 0; // == appendix offset
    QHash<QByteArray, QPair<qint64, qint64>> sections; // name → (offset, size)
};

QByteArray elf(const ElfBuild &spec, ElfLayout *layout = nullptr);

// ---------------------------------------------------------------- PE
struct IconImage {
    int width = 16, height = 16;
    quint16 bitCount = 32;
    QByteArray data; // PNG or DIB bytes
};

struct PeBuild {
    quint16 machine = 0x8664;
    bool pe32plus = true;
    quint16 subsystem = 2; // 2 GUI, 3 console
    bool dll = false;
    bool dotNet = false;
    QList<QList<IconImage>> groups{}; // one RT_GROUP_ICON per list; ids 1.. for the RT_ICONs
};

struct PeLayout {
    qint64 rsrcOffset = -1; // file offset of the resource section
    qint64 rootIconEntry = -1; // file offset of the root directory entry for RT_ICON (8 bytes)
    qint64 rootGroupEntry = -1; // … for RT_GROUP_ICON
    qint64 firstGroupLangEntry = -1; // file offset of the language entry of the first group
};

QByteArray pe(const PeBuild &spec, PeLayout *layout = nullptr);
/// The .ico of one group, as wrestool -x -t14 writes it.
QByteArray ico(const QList<IconImage> &images);
/// A valid RGBA PNG of one colour.
QByteArray png(int width, int height, quint32 argb = 0xff3366cc);
/// An icon DIB (BITMAPINFOHEADER, 32 bpp, AND mask) of one colour.
QByteArray dib(int width, int height, quint32 argb = 0xffcc6633);

// ---------------------------------------------------------------- zip / jar
struct ZipEntry {
    QByteArray name;
    QByteArray data;
    bool deflate = false;
};
QByteArray zip(const QList<ZipEntry> &entries, const QByteArray &comment = {});
/// Manifest text: "Manifest-Version: 1.0" first, then the attributes; lines wrapped at 72 bytes.
QByteArray manifest(const QList<QPair<QByteArray, QByteArray>> &attributes);

// ---------------------------------------------------------------- squashfs
struct SqfsNode {
    enum class Type { File, Dir, Symlink };
    QByteArray path; // relative, no leading slash; parents are created implicitly
    Type type = Type::File;
    QByteArray data{}; // file content
    QByteArray target{}; // symlink target
};

struct SqfsBuild {
    int compression = 1; // 1 gzip, 4 xz, 6 zstd; others are written as is (data stored uncompressed)
    quint32 blockSize = 4096;
    bool fragments = true;
    QList<SqfsNode> nodes{};
};

struct SqfsLayout {
    qint64 inodeTable = 0, dirTable = 0, fragTable = 0, idTable = 0, bytesUsed = 0;
};

QByteArray squashfs(const SqfsBuild &spec, SqfsLayout *layout = nullptr);
/// Runs mksquashfs on a temporary tree of `nodes` (compression "gzip" | "xz" | "zstd" | "lz4").
/// nullopt when mksquashfs is missing or fails.
std::optional<QByteArray> mksquashfs(const QList<SqfsNode> &nodes, const QString &compression, int blockSize = 131072);
bool haveMksquashfs();

// ---------------------------------------------------------------- AppImage
struct AppImageBuild {
    int type = 2;
    bool dynamicRuntime = false;
    QByteArray squashfs{};
    QByteArray updateInfo{};
    QByteArray signature{}; // written into .sha256_sig (1024 bytes, NUL padded)
    QByteArray key{}; // written into .sig_key (8192 bytes, NUL padded)
};

struct AppImageLayout {
    qint64 squashfsOffset = -1;
    qint64 sigOffset = 0, sigSize = 0, keyOffset = 0, keySize = 0, updOffset = 0;
};

QByteArray appImage(const AppImageBuild &spec, AppImageLayout *layout = nullptr);
/// SHA-256 (lower-case hex) over `file` with [sigOffset, +sigSize) and [keyOffset, +keySize) zeroed.
QString signedDigest(QByteArray file, const AppImageLayout &layout);
/// Writes signature and key into the sections of an AppImage built with `layout`.
QByteArray embedSignature(QByteArray file, const AppImageLayout &layout, const QByteArray &signature, const QByteArray &key);

/// A typical AppImage root: app.desktop, .DirIcon → app.png (symlink), app.png, AppRun.
QList<SqfsNode> appTree(const QByteArray &iconBytes, const QByteArray &desktop = {});
QByteArray appDesktop(const QByteArray &name = "Test App", bool terminal = false);
}
