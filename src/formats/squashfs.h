// SPDX-License-Identifier: GPL-2.0-or-later
//
// Minimal read-only squashfs 4.0 reader for AppImage metadata. Supports gzip, xz and zstd
// compression; anything else makes open() fail with "unsupported-compression" (the probe then
// falls back to unsquashfs). Hostile input rules: bounds checks against the device, at most 4096
// root entries, symlinks followed only when relative and inside the image (16 hops at most,
// absolute links and ".." escapes refused), file reads capped by maxBytes.
//
// The reader keeps its state behind a d-pointer; squashfs.cpp defines it.

#pragma once

#include <QIODevice>
#include <QString>
#include <QStringList>

#include <memory>

namespace SLB::Formats
{
class SquashfsReader
{
public:
    SquashfsReader(QIODevice &dev, qint64 offset);
    ~SquashfsReader();
    SquashfsReader(const SquashfsReader &) = delete;
    SquashfsReader &operator=(const SquashfsReader &) = delete;

    bool open(); // reads + validates the superblock
    QString error() const;
    int compression() const; // 1 gzip, 4 xz, 6 zstd; others → open() fails with "unsupported-compression"
    quint64 bytesUsed() const;
    QStringList listRoot(); // names in "/" (max 4096)
    /// Reads a file by path; follows relative symlinks (max 16 hops, refuses absolute links and "..")
    /// escaping the root; returns empty + error on failure or when larger than maxBytes.
    QByteArray readFile(const QString &path, qint64 maxBytes);

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
