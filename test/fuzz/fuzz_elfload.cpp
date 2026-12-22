// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: slbsafety::readElfLoadPaths over the input in a memfd.
// Without SLB_FUZZ it runs over test/fuzz/corpus/fuzz_elfload/ through fuzzmain.cpp; that corpus
// holds the shapes fuzzing found (a PT_DYNAMIC whose file offset or size disagrees with what ld.so
// reads at its address, a second PT_DYNAMIC, a dynamic section without DT_NULL, overlapping
// PT_LOADs, a PT_PHDR elsewhere, a PT_LOAD offset that wraps around, audit and filter libraries).
//
// Invariants checked on every input:
//  * nullopt exactly for input that is not ELF (shorter than 16 bytes or without the magic);
//  * the caps (256 entries per list, 4096 bytes per string), no NUL in an entry, every entry
//    present in the input, the same result twice;
//  * a result that is not `damaged` agrees with a plain oracle of what the loader reads: every
//    PT_LOAD lies inside the file, at most one PT_DYNAMIC, its offset is where its address maps,
//    the dynamic entries read at that address end with DT_NULL inside the segment, and every
//    RPATH/RUNPATH folder, needed path and audit or filter library they name is reported.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "elfload.h"

namespace
{
struct Bytes {
    const uint8_t *data;
    size_t size;
    bool is64 = true;
    bool little = true;

    bool has(uint64_t off, uint64_t len) const
    {
        return off <= size && len <= size - off;
    }
    uint64_t num(uint64_t off, size_t len) const
    {
        uint64_t v = 0;
        for (size_t i = 0; i < len; ++i) {
            v = (v << 8) | data[off + (little ? len - 1 - i : i)];
        }
        return v;
    }
};

struct Load {
    uint64_t offset, vaddr, filesz, memsz;
};

void require(bool ok)
{
    if (!ok) {
        std::abort();
    }
}

bool contains(const std::vector<std::string> &list, const std::string &s)
{
    for (const std::string &e : list) {
        if (e == s) {
            return true;
        }
    }
    return false;
}

bool inInput(const uint8_t *data, size_t size, const std::string &s)
{
    return s.empty() || (size > 0 && ::memmem(data, size, s.data(), s.size()) != nullptr);
}

std::vector<std::string> split(const std::string &s)
{
    std::vector<std::string> out;
    size_t start = 0;
    while (true) {
        const size_t colon = s.find(':', start);
        out.push_back(s.substr(start, colon == std::string::npos ? std::string::npos : colon - start));
        if (colon == std::string::npos) {
            return out;
        }
        start = colon + 1;
    }
}

std::optional<slbsafety::ElfLoadPaths> parse(const uint8_t *data, size_t size)
{
    const int fd = ::memfd_create("fuzz_elfload", MFD_CLOEXEC);
    require(fd >= 0);
    size_t done = 0;
    while (done < size) {
        const ssize_t n = ::write(fd, data + done, size - done);
        require(n > 0);
        done += static_cast<size_t>(n);
    }
    auto r = slbsafety::readElfLoadPaths(fd);
    ::close(fd);
    return r;
}

// What the loader reads, the plain way; only for a result that is not damaged.
void checkAgainstOracle(const uint8_t *data, size_t size, const slbsafety::ElfLoadPaths &r)
{
    Bytes b{data, size};
    b.is64 = data[4] == 2;
    b.little = data[5] == 1;
    require(data[4] == 1 || data[4] == 2);
    require(data[5] == 1 || data[5] == 2);
    const uint64_t ehSize = b.is64 ? 64 : 52;
    require(b.has(0, ehSize));
    const uint64_t phoff = b.is64 ? b.num(32, 8) : b.num(28, 4);
    const uint64_t phentsize = b.is64 ? b.num(54, 2) : b.num(42, 2);
    const uint64_t phnum = b.is64 ? b.num(56, 2) : b.num(44, 2);
    std::vector<Load> loads;
    std::vector<Load> dynamics;
    for (uint64_t i = 0; i < phnum; ++i) {
        const uint64_t at = phoff + i * phentsize;
        require(b.has(at, b.is64 ? 56 : 32));
        const uint64_t type = b.num(at, 4);
        Load s{};
        if (b.is64) {
            s = {b.num(at + 8, 8), b.num(at + 16, 8), b.num(at + 32, 8), b.num(at + 40, 8)};
        } else {
            s = {b.num(at + 4, 4), b.num(at + 8, 4), b.num(at + 16, 4), b.num(at + 20, 4)};
        }
        if (type == 1) {
            require(b.has(s.offset, s.filesz));
            loads.push_back(s);
        } else if (type == 2) {
            dynamics.push_back(s);
        }
    }
    require(dynamics.size() <= 1);
    if (dynamics.empty()) {
        return;
    }
    auto mapped = [&loads](uint64_t addr) -> const Load * {
        for (const Load &l : loads) {
            if (addr >= l.vaddr && addr - l.vaddr < l.filesz) {
                return &l;
            }
        }
        return nullptr;
    };
    const Load &dyn = dynamics.front();
    const Load *seg = mapped(dyn.vaddr);
    require(seg != nullptr);
    require(dyn.offset == seg->offset + (dyn.vaddr - seg->vaddr));
    const uint64_t ent = b.is64 ? 16 : 8;
    const uint64_t end = seg->offset + seg->filesz;
    uint64_t strtab = 0;
    bool sawNull = false;
    std::vector<std::pair<uint64_t, uint64_t>> strings;
    for (uint64_t at = dyn.offset; at <= end && ent <= end - at; at += ent) {
        const uint64_t tag = b.num(at, ent / 2);
        const uint64_t val = b.num(at + ent / 2, ent / 2);
        if (tag == 0) {
            sawNull = true;
            break;
        }
        if (tag == 5) {
            strtab = val;
        } else if (tag == 1 || tag == 15 || tag == 29 || tag == 0x6ffffefb || tag == 0x6ffffefc || tag == 0x7ffffffd || tag == 0x7fffffff) {
            strings.emplace_back(tag, val);
        }
    }
    require(sawNull);
    for (const auto &[tag, off] : strings) {
        const uint64_t addr = strtab + off;
        require(addr >= strtab);
        const Load *s = mapped(addr);
        require(s != nullptr);
        const uint64_t from = s->offset + (addr - s->vaddr);
        const uint64_t to = s->offset + s->filesz;
        const void *nul = std::memchr(data + from, '\0', static_cast<size_t>(to - from));
        require(nul != nullptr);
        const std::string text(reinterpret_cast<const char *>(data + from), static_cast<const uint8_t *>(nul) - (data + from));
        if (tag == 1) {
            require(text.find_first_of("/$") == std::string::npos || contains(r.neededPaths, text));
        } else if (tag == 15 || tag == 29) {
            for (const std::string &part : split(text)) {
                require(contains(r.searchFolders, part));
            }
        } else {
            for (const std::string &part : split(text)) {
                require(part.find_first_of("/$") == std::string::npos || contains(r.otherLibraries, part));
            }
        }
    }
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const auto r = parse(data, size);
    const bool elf = size >= 16 && std::memcmp(data, "\x7f" "ELF", 4) == 0;
    require(r.has_value() == elf);
    if (!r) {
        return 0;
    }
    for (const auto *list : {&r->searchFolders, &r->neededPaths, &r->otherLibraries}) {
        require(list->size() <= 256);
        for (const std::string &e : *list) {
            require(e.size() <= 4096 && e.find('\0') == std::string::npos && inInput(data, size, e));
        }
    }
    require(r->interpreter.size() <= 4096 && r->interpreter.find('\0') == std::string::npos && inInput(data, size, r->interpreter));
    const auto again = parse(data, size);
    require(again && again->damaged == r->damaged && again->interpreter == r->interpreter && again->searchFolders == r->searchFolders
            && again->neededPaths == r->neededPaths && again->otherLibraries == r->otherLibraries);
    if (!r->damaged) {
        checkAgainstOracle(data, size, *r);
    }
    return 0;
}
