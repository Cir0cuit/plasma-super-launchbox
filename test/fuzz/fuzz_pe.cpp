// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: readPe and extractPeIcon over a QBuffer holding the input; the icon never exceeds
// the cap it is given. Without SLB_FUZZ it runs over test/fuzz/corpus/fuzz_pe/ through fuzzmain.cpp.

#include <QBuffer>
#include <QByteArray>

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "pe.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    using namespace SLB::Formats;
    const QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(data), qsizetype(size));
    QBuffer buf;
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    (void)readPe(buf);
    constexpr qint64 cap = 1024 * 1024;
    if (extractPeIcon(buf, cap).size() > cap) {
        std::abort();
    }
    return 0;
}
