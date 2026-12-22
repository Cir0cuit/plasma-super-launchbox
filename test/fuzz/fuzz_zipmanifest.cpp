// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: readJarManifest over a QBuffer holding the input; a parsed manifest never yields
// more than the 64 KiB it may hold. Without SLB_FUZZ it runs over
// test/fuzz/corpus/fuzz_zipmanifest/ through fuzzmain.cpp.

#include <QBuffer>
#include <QByteArray>

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "zipmanifest.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    using namespace SLB::Formats;
    const QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(data), qsizetype(size));
    QBuffer buf;
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    const JarManifest m = readJarManifest(buf);
    if (m.mainClass.size() + m.title.size() + m.version.size() > 64 * 1024) {
        std::abort();
    }
    return 0;
}
