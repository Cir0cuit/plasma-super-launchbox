// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: inspectAppImage, extractAppImageMeta, appImageSignedDigest, appImageSignature and
// appImageKey over a QBuffer holding the input. Checks the caps of appimage.h (.desktop ≤ 64 KiB,
// icon ≤ 8 MiB, armor ≤ 64 KiB) and the digest format. Without SLB_FUZZ it runs over
// test/fuzz/corpus/fuzz_appimage/ through fuzzmain.cpp.

#include <QBuffer>
#include <QByteArray>

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "appimage.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    using namespace SLB::Formats;
    const QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(data), qsizetype(size));
    QBuffer buf;
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    const AppImageInfo info = inspectAppImage(buf);
    const AppImageMeta meta = extractAppImageMeta(buf, info);
    if (meta.desktopFile.size() > 64 * 1024 || meta.icon.size() > 8 * 1024 * 1024) {
        std::abort();
    }
    if (info.type == 2) {
        const QString digest = appImageSignedDigest(buf, info);
        if (!digest.isEmpty() && digest.size() != 64) {
            std::abort();
        }
    }
    if (appImageSignature(buf, info).size() > 64 * 1024 || appImageKey(buf, info).size() > 64 * 1024) {
        std::abort();
    }
    return 0;
}
