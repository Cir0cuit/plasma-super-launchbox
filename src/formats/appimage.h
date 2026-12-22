// SPDX-License-Identifier: GPL-2.0-or-later
//
// AppImage inspection: type 1/2 detection, runtime kind (static or dynamic; a dynamic runtime that
// needs libfuse.so.2), the squashfs offset and compression, truncation, update information, and the
// signature sections (.sha256_sig, .sig_key). Hostile input rules as elf.h.
//
// extractAppImageMeta reads the root .desktop (≤ 64 KiB) and the .DirIcon (≤ 8 MiB) from the
// embedded squashfs. appImageSignedDigest is SHA-256 over the file with .sha256_sig and .sig_key
// zeroed (lower-case hex); appImageSignature / appImageKey return the armored text with NUL bytes
// stripped. Used only inside slb-probe (never inside plasmashell).

#pragma once

#include <QByteArray>
#include <QIODevice>
#include <QString>

#include <algorithm>

namespace SLB::Formats
{
struct AppImageInfo {
    int type = 0;
    QString runtime; // "static" | "dynamic"
    qint64 squashfsOffset = -1;
    int compression = 0;
    bool truncated = false;
    QString updateInfo;
    bool needsLibfuse2 = false; // dynamic runtime whose runtime part contains "libfuse.so.2"
    bool signedSections = false; // .sha256_sig non-zero
    qint64 sigOffset = 0, sigSize = 0, keyOffset = 0, keySize = 0;
};

AppImageInfo inspectAppImage(QIODevice &dev);

struct AppImageMeta {
    QByteArray desktopFile;
    QString desktopName;
    QByteArray icon;
    QString error;
};

AppImageMeta extractAppImageMeta(QIODevice &dev, const AppImageInfo &info); // .desktop ≤ 64 KiB, icon ≤ 8 MiB
/// SHA-256 over the file with .sha256_sig and .sig_key zeroed, as lower-case hex.
QString appImageSignedDigest(QIODevice &dev, const AppImageInfo &info);
/// Seconds that digest may take for a file of this size: 10 s plus 1 s per 20 MB, at most 5 minutes.
/// The CPU limit slb-probe sets itself and the timeout SignatureChecker gives it.
constexpr int appImageDigestSeconds(qint64 fileSize)
{
    return int(10 + std::clamp<qint64>(fileSize / 20'000'000, 0, 290));
}
QByteArray appImageSignature(QIODevice &dev, const AppImageInfo &info); // armored text, NULs stripped
QByteArray appImageKey(QIODevice &dev, const AppImageInfo &info);
}
