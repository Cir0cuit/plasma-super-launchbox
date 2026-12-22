// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: readElf and isGuiLibrary over a QBuffer holding the input.
// Checks the caps of elf.h on every input: DT_NEEDED ≤ 256 names, sections ≤ 512.
// Without SLB_FUZZ it runs over test/fuzz/corpus/fuzz_elf/ through fuzzmain.cpp.

#include <QBuffer>
#include <QByteArray>

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "elf.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    using namespace SLB::Formats;
    const QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(data), qsizetype(size));
    QBuffer buf;
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    const ElfInfo info = readElf(buf);
    if (info.needed.size() > 256 || info.sections.size() > 512) {
        std::abort();
    }
    (void)info.endOfSectionTable();
    for (const QString &n : info.needed) {
        (void)isGuiLibrary(n);
    }
    return 0;
}
