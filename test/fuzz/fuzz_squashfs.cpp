// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: SquashfsReader at offset 0 of the input: open, list the root, read every root entry
// and a few nested and symlinked paths with a 1 MiB cap. Checks the root listing cap (4096) and
// maxBytes on every read. Without SLB_FUZZ it runs over test/fuzz/corpus/fuzz_squashfs/ through
// fuzzmain.cpp.

#include <QBuffer>
#include <QByteArray>
#include <QStringList>

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "squashfs.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    using namespace SLB::Formats;
    const QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(data), qsizetype(size));
    QBuffer buf;
    buf.setData(bytes);
    buf.open(QIODevice::ReadOnly);
    SquashfsReader reader(buf, 0);
    if (!reader.open()) {
        return 0;
    }
    constexpr qint64 cap = 1024 * 1024;
    const QStringList root = reader.listRoot();
    if (root.size() > 4096) {
        std::abort();
    }
    QStringList paths = root;
    paths << QStringLiteral(".DirIcon") << QStringLiteral("usr/bin/app") << QStringLiteral("dir/sub/../up") << QStringLiteral("a/b/c/d");
    for (const QString &p : std::as_const(paths)) {
        if (reader.readFile(p, cap).size() > cap) {
            std::abort();
        }
    }
    return 0;
}
