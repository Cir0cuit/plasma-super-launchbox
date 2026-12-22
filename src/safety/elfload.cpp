// SPDX-License-Identifier: GPL-2.0-or-later
//
// See elfload.h. ELF32 and ELF64 in either byte order (the helper only runs native files, but a
// foreign file must not confuse it). Caps: 4096 program headers, 65536 dynamic entries, 4096
// bytes per string, 256 search folders, 256 needed paths and 256 other libraries.
//
// How the loader finds what it reads (glibc rtld and dl-load, Linux binfmt_elf), which is what this
// models:
//  * The kernel maps each PT_LOAD in program header order: the page-aligned file range, then
//    zeros from p_filesz to the end of that page and anonymous pages up to p_memsz. A later
//    segment replaces what an earlier one mapped on the same page.
//  * The program headers ld.so reads are those in memory at AT_PHDR, which the kernel computes
//    from the PT_LOAD holding e_phoff (Linux ≥ 5.18) or from the first PT_LOAD (older kernels);
//    ld.so takes the load address from PT_PHDR (AT_PHDR - p_vaddr).
//  * ld.so finds the dynamic section at the load address + PT_DYNAMIC's p_vaddr (the last
//    PT_DYNAMIC wins) and reads it up to DT_NULL, whatever p_filesz says; DT_STRTAB is an
//    address, and every string is read at DT_STRTAB + its offset up to its NUL.
// So the dynamic section and the strings are read through the PT_LOAD mapping here, and only from
// the file-backed part of a segment, and every layout in which the mapped bytes could differ from
// the file bytes read is `damaged`.

#include "elfload.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

namespace slbsafety
{
namespace
{
constexpr std::uint32_t kPtLoad = 1;
constexpr std::uint32_t kPtDynamic = 2;
constexpr std::uint32_t kPtInterp = 3;
constexpr std::uint32_t kPtPhdr = 6;
constexpr std::uint64_t kDtNull = 0;
constexpr std::uint64_t kDtNeeded = 1;
constexpr std::uint64_t kDtStrtab = 5;
constexpr std::uint64_t kDtStrsz = 10;
constexpr std::uint64_t kDtRpath = 15;
constexpr std::uint64_t kDtRunpath = 29;
constexpr std::uint64_t kDtDepaudit = 0x6ffffefb;
constexpr std::uint64_t kDtAudit = 0x6ffffefc;
constexpr std::uint64_t kDtAuxiliary = 0x7ffffffd;
constexpr std::uint64_t kDtFilter = 0x7fffffff;
constexpr std::size_t kMaxPhdrs = 4096;
constexpr std::size_t kMaxDyn = 65536;
constexpr std::size_t kMaxString = 4096;
constexpr std::size_t kMaxEntries = 256;

struct Reader {
    int fd;
    std::uint64_t size;
    bool is64;
    bool little;

    bool read(std::uint64_t off, void *buf, std::size_t len) const
    {
        if (off > size || len > size - off) {
            return false;
        }
        auto *p = static_cast<unsigned char *>(buf);
        std::size_t done = 0;
        while (done < len) {
            const ssize_t n = ::pread(fd, p + done, len - done, static_cast<off_t>(off + done));
            if (n <= 0) {
                return false; // the file shrank: fail closed
            }
            done += static_cast<std::size_t>(n);
        }
        return true;
    }
    std::uint64_t num(const unsigned char *p, std::size_t len) const
    {
        std::uint64_t v = 0;
        for (std::size_t i = 0; i < len; ++i) {
            const std::size_t at = little ? len - 1 - i : i;
            v = (v << 8) | p[at];
        }
        return v;
    }
    /// A NUL-terminated string at off, inside [off, limit) (limit ≤ size); false when there is no
    /// NUL in time or it is longer than kMaxString.
    bool string(std::uint64_t off, std::uint64_t limit, std::string *out) const
    {
        out->clear();
        char buf[256];
        while (off < limit) {
            const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(sizeof buf, limit - off));
            if (!read(off, buf, chunk)) {
                return false;
            }
            const void *nul = std::memchr(buf, '\0', chunk);
            const std::size_t take = nul ? static_cast<std::size_t>(static_cast<const char *>(nul) - buf) : chunk;
            out->append(buf, take);
            if (out->size() > kMaxString) {
                return false;
            }
            if (nul) {
                return true;
            }
            off += chunk;
        }
        return false;
    }
};

struct Segment {
    std::uint32_t type = 0;
    std::uint64_t offset = 0, vaddr = 0, filesz = 0, memsz = 0;
};

void splitInto(const std::string &value, std::vector<std::string> *out, bool *damaged)
{
    std::size_t start = 0;
    while (true) {
        const std::size_t colon = value.find(':', start);
        if (out->size() >= kMaxEntries) {
            *damaged = true;
            return;
        }
        out->push_back(value.substr(start, colon == std::string::npos ? std::string::npos : colon - start));
        if (colon == std::string::npos) {
            return;
        }
        start = colon + 1;
    }
}

/// A name the loader takes as a path: it has a '/', or a '$' (glibc expands the dynamic string
/// tokens $ORIGIN, ${ORIGIN}, $LIB and $PLATFORM of DT_NEEDED, DT_FILTER and DT_AUXILIARY names
/// before it tests for a '/', so "$ORIGIN.so" is the file "<folder above>/<own folder>.so"; any
/// '$' is kept, a '$' that is no such token is then refused by the caller like $LIB)
bool namesPath(const std::string &name)
{
    return name.find('/') != std::string::npos || name.find('$') != std::string::npos;
}

bool addLibrary(const std::string &name, std::vector<std::string> *out)
{
    if (!namesPath(name) || std::find(out->begin(), out->end(), name) != out->end()) {
        return true;
    }
    if (out->size() >= kMaxEntries) {
        return false;
    }
    out->push_back(name);
    return true;
}

/// offset - address is the same for both (without unsigned wrap-around)
bool sameDelta(const Segment &a, const Segment &b)
{
    if (a.vaddr >= b.vaddr) {
        return a.offset >= b.offset && a.vaddr - b.vaddr == a.offset - b.offset;
    }
    return b.offset >= a.offset && b.vaddr - a.vaddr == b.offset - a.offset;
}

std::uint64_t pageSize()
{
    const long p = ::sysconf(_SC_PAGESIZE);
    return p > 0 && (p & (p - 1)) == 0 ? static_cast<std::uint64_t>(p) : 4096;
}

/// The PT_LOAD (sorted by address, disjoint) whose file-backed part holds `addr`, or nullptr.
const Segment *mappedAt(const std::vector<Segment> &loads, std::uint64_t addr)
{
    auto it = std::upper_bound(loads.begin(), loads.end(), addr, [](std::uint64_t a, const Segment &s) {
        return a < s.vaddr;
    });
    if (it == loads.begin()) {
        return nullptr;
    }
    --it;
    return addr - it->vaddr < it->filesz ? &*it : nullptr;
}
}

std::optional<ElfLoadPaths> readElfLoadPaths(int fd)
{
    struct stat st{};
    if (fd < 0 || ::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 16) {
        return std::nullopt;
    }
    unsigned char ident[16];
    Reader r{fd, static_cast<std::uint64_t>(st.st_size), false, true};
    if (!r.read(0, ident, sizeof ident) || std::memcmp(ident, "\x7f" "ELF", 4) != 0) {
        return std::nullopt;
    }
    ElfLoadPaths out;
    auto damaged = [&out]() -> std::optional<ElfLoadPaths> {
        out.damaged = true;
        return out;
    };
    if ((ident[4] != 1 && ident[4] != 2) || (ident[5] != 1 && ident[5] != 2)) {
        return damaged();
    }
    r.is64 = ident[4] == 2;
    r.little = ident[5] == 1;
    const std::uint64_t addrLimit = r.is64 ? ~std::uint64_t(0) : 0xffffffffULL; // the highest address
    unsigned char eh[64];
    const std::size_t ehSize = r.is64 ? 64 : 52;
    if (!r.read(0, eh, ehSize)) {
        return damaged();
    }
    const std::uint64_t phoff = r.is64 ? r.num(eh + 32, 8) : r.num(eh + 28, 4);
    const std::uint64_t phentsize = r.is64 ? r.num(eh + 54, 2) : r.num(eh + 42, 2);
    const std::uint64_t phnum = r.is64 ? r.num(eh + 56, 2) : r.num(eh + 44, 2);
    const std::uint64_t minEnt = r.is64 ? 56 : 32;
    if (phnum == 0) {
        return out; // nothing to load (a relocatable object, say): nothing it names
    }
    if (phnum >= 0xffff || phnum > kMaxPhdrs || phentsize < minEnt) {
        return damaged();
    }
    std::vector<Segment> loads; // in program header order
    std::vector<std::uint64_t> phdrAddrs; // p_vaddr of each PT_PHDR
    std::size_t dynamicCount = 0;
    Segment dynamic{};
    for (std::uint64_t i = 0; i < phnum; ++i) {
        unsigned char ph[56];
        if (!r.read(phoff + i * phentsize, ph, static_cast<std::size_t>(minEnt))) {
            return damaged();
        }
        Segment s{};
        s.type = static_cast<std::uint32_t>(r.num(ph, 4));
        if (r.is64) {
            s.offset = r.num(ph + 8, 8);
            s.vaddr = r.num(ph + 16, 8);
            s.filesz = r.num(ph + 32, 8);
            s.memsz = r.num(ph + 40, 8);
        } else {
            s.offset = r.num(ph + 4, 4);
            s.vaddr = r.num(ph + 8, 4);
            s.filesz = r.num(ph + 16, 4);
            s.memsz = r.num(ph + 20, 4);
        }
        if (s.type == kPtInterp && out.interpreter.empty()) {
            // the kernel takes the first one, up to its first NUL
            if (s.filesz == 0 || s.offset > r.size || s.filesz > r.size - s.offset || !r.string(s.offset, s.offset + s.filesz, &out.interpreter)
                || out.interpreter.empty()) {
                return damaged();
            }
        } else if (s.type == kPtDynamic) {
            ++dynamicCount;
            dynamic = s;
        } else if (s.type == kPtPhdr) {
            phdrAddrs.push_back(s.vaddr);
        } else if (s.type == kPtLoad) {
            // inside the file, no more file than memory, no address wrap (the kernel refuses these)
            if (s.offset > r.size || s.filesz > r.size - s.offset || s.filesz > s.memsz || s.vaddr > addrLimit || s.memsz > addrLimit - s.vaddr) {
                return damaged();
            }
            loads.push_back(s);
        }
    }
    if (dynamicCount == 0) {
        return out; // a static program: the loader reads nothing it names
    }
    if (dynamicCount > 1) {
        return damaged(); // ld.so takes the last one; nothing a toolchain makes
    }

    // the segments as mapped: disjoint, and pages shared by two segments hold the same file bytes
    // in both (same offset - address) with no zero fill of the first one on that page
    std::vector<Segment> mapped;
    for (const Segment &s : loads) {
        if (s.memsz > 0) {
            mapped.push_back(s);
        }
    }
    std::sort(mapped.begin(), mapped.end(), [](const Segment &a, const Segment &b) {
        return a.vaddr < b.vaddr;
    });
    const std::uint64_t page = pageSize();
    for (std::size_t i = 1; i < mapped.size(); ++i) {
        const Segment &a = mapped[i - 1];
        const Segment &b = mapped[i];
        if (a.vaddr + a.memsz > b.vaddr) {
            return damaged();
        }
        const bool sharePage = (a.vaddr + a.memsz - 1) / page >= b.vaddr / page;
        if (sharePage && (!sameDelta(a, b) || a.memsz != a.filesz)) {
            return damaged();
        }
    }

    // the program header table where ld.so reads it: in the file-backed part of a segment, the
    // same address with either kernel rule, and PT_PHDR (the load address ld.so derives) agreeing
    {
        const std::uint64_t tableSize = phnum * phentsize;
        const Segment *holder = nullptr;
        for (const Segment &s : mapped) {
            if (phoff >= s.offset && phoff - s.offset < s.filesz && tableSize <= s.filesz - (phoff - s.offset)) {
                holder = &s;
                break;
            }
        }
        if (!holder || loads.empty() || !sameDelta(*holder, loads.front())) {
            return damaged();
        }
        const std::uint64_t tableAddr = holder->vaddr + (phoff - holder->offset);
        for (const std::uint64_t a : phdrAddrs) {
            if (a != tableAddr) {
                return damaged();
            }
        }
    }

    // the dynamic entries, at PT_DYNAMIC's address, up to DT_NULL inside the segment's file part
    const Segment *dynSeg = mappedAt(mapped, dynamic.vaddr);
    if (!dynSeg || dynamic.offset != dynSeg->offset + (dynamic.vaddr - dynSeg->vaddr)) {
        return damaged();
    }
    const std::uint64_t entSize = r.is64 ? 16 : 8;
    const std::uint64_t dynEnd = dynSeg->offset + dynSeg->filesz;
    std::uint64_t strtab = 0, strsz = 0;
    bool haveStrtab = false;
    bool sawNull = false;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> strings; // tag, string offset
    for (std::uint64_t i = 0; i < kMaxDyn; ++i) {
        const std::uint64_t at = dynamic.offset + i * entSize;
        if (at > dynEnd || entSize > dynEnd - at) {
            break; // runs into the zero-filled part or past the segment: no DT_NULL in the file
        }
        unsigned char d[16];
        if (!r.read(at, d, static_cast<std::size_t>(entSize))) {
            return damaged();
        }
        const std::uint64_t tag = r.is64 ? r.num(d, 8) : r.num(d, 4);
        const std::uint64_t val = r.is64 ? r.num(d + 8, 8) : r.num(d + 4, 4);
        if (tag == kDtNull) {
            sawNull = true;
            break;
        }
        if (tag == kDtStrtab) {
            strtab = val; // the last one wins, as in ld.so
            haveStrtab = true;
        } else if (tag == kDtStrsz) {
            strsz = val;
        } else if (tag == kDtNeeded || tag == kDtRpath || tag == kDtRunpath || tag == kDtAudit || tag == kDtDepaudit || tag == kDtAuxiliary
                   || tag == kDtFilter) {
            if (strings.size() >= kMaxEntries * 2) {
                return damaged();
            }
            strings.emplace_back(tag, val);
        }
    }
    if (!sawNull) {
        return damaged();
    }
    if (strings.empty()) {
        return out;
    }
    if (!haveStrtab) {
        return damaged();
    }
    // every string at DT_STRTAB + its offset, read up to its NUL inside the file-backed part of
    // the segment holding that address (and inside DT_STRSZ when given)
    for (const auto &[tag, off] : strings) {
        if ((strsz != 0 && off >= strsz) || off > addrLimit - strtab) {
            return damaged();
        }
        const std::uint64_t addr = strtab + off;
        const Segment *seg = mappedAt(mapped, addr);
        if (!seg) {
            return damaged();
        }
        std::string text;
        if (!r.string(seg->offset + (addr - seg->vaddr), seg->offset + seg->filesz, &text)) {
            return damaged();
        }
        if (tag == kDtNeeded) {
            if (namesPath(text)) {
                if (out.neededPaths.size() >= kMaxEntries) {
                    return damaged();
                }
                out.neededPaths.push_back(text);
            }
        } else if (tag == kDtRpath || tag == kDtRunpath) {
            splitInto(text, &out.searchFolders, &out.damaged);
            if (out.damaged) {
                return out;
            }
        } else {
            std::vector<std::string> parts;
            splitInto(text, &parts, &out.damaged);
            if (out.damaged) {
                return out;
            }
            if (parts.size() > 1 && !addLibrary(text, &out.otherLibraries)) {
                return damaged();
            }
            for (const std::string &p : parts) {
                if (!addLibrary(p, &out.otherLibraries)) {
                    return damaged();
                }
            }
        }
    }
    return out;
}

std::optional<std::string> expandOrigin(const std::string &entry, const std::string &originDir)
{
    std::string out;
    std::size_t i = 0;
    while (i < entry.size()) {
        if (entry[i] != '$') {
            out += entry[i++];
            continue;
        }
        if (entry.compare(i, 9, "${ORIGIN}") == 0) {
            out += originDir;
            i += 9;
        } else if (entry.compare(i, 7, "$ORIGIN") == 0
                   && (i + 7 == entry.size() || !(std::isalnum(static_cast<unsigned char>(entry[i + 7])) || entry[i + 7] == '_'))) {
            out += originDir;
            i += 7;
        } else {
            return std::nullopt; // $LIB, $PLATFORM: depend on the machine
        }
    }
    return out;
}
}
