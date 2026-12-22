// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: slbsafety::shebangTarget (the helper's shebang reader, input in a memfd, a FakeFs for
// the program search) and the classifier's parseShebang (slb_formats). Invariants: no result without
// a leading "#!", the fd offset is unchanged, a found env program is absolute.

#include <QByteArray>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <sys/mman.h>
#include <unistd.h>

#include "fakefs.h"
#include "pathcheck.h"
#include "shebang.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)SLB::Formats::parseShebang(QByteArray(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size)));

    const int fd = memfd_create("fuzz-shebang", MFD_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    size_t off = 0;
    while (off < size) {
        const ssize_t n = ::write(fd, data + off, size - off);
        if (n <= 0) {
            ::close(fd);
            return 0;
        }
        off += static_cast<size_t>(n);
    }
    const off_t before = ::lseek(fd, 0, SEEK_CUR);
    SLB::Test::FakeFs fs;
    fs.addDir("/usr", 0, 0, 0755);
    fs.addDir("/usr/bin", 0, 0, 0755);
    fs.addFile("/usr/bin/python3", 0, 0, 0755);
    fs.addFile("/usr/bin/env", 0, 0, 0755);
    const auto t = slbsafety::shebangTarget(fd, slbsafety::kRootPath, fs.ops());
    if (::lseek(fd, 0, SEEK_CUR) != before) {
        std::abort();
    }
    ::close(fd);
    if (t && (size < 2 || data[0] != '#' || data[1] != '!')) {
        std::abort();
    }
    if (t && t->programFound && !t->program.empty() && t->program[0] != '/') {
        std::abort();
    }
    return 0;
}
