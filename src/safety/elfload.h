// SPDX-License-Identifier: GPL-2.0-or-later
//
// What the kernel and the dynamic loader read besides an ELF file itself when it starts:
// the program interpreter (PT_INTERP), the library search folders the file names (DT_RPATH,
// DT_RUNPATH), libraries named by a path (a DT_NEEDED entry with a '/' or a '$') and the audit and
// filter libraries (DT_AUDIT, DT_DEPAUDIT, DT_AUXILIARY, DT_FILTER: glibc loads those of the
// program itself).
//
// Dynamic string tokens in library names (glibc elf/dl-deps.c, elf/dl-load.c): for DT_NEEDED,
// DT_FILTER and DT_AUXILIARY, _dl_map_object_deps replaces $ORIGIN / ${ORIGIN} (the folder of the
// object), $LIB and $PLATFORM first (expand_dst) and only then does _dl_map_object test the result
// for a '/': a name with a token but without a '/' ("$ORIGIN.so") is still opened as a path,
// "<the folder above>/<the object's folder>.so", and never searched in the library folders. The
// program runs as root without AT_SECURE (sudo, pkexec and run0 start it as a plain root process),
// so the tokens are expanded. Such names are therefore listed like names with a '/'. A program that is protected can still run code from a folder the user can change when
// its RUNPATH points there (a binary built by the user and copied into the protected adopt
// directory keeps its build tree's RUNPATH), so an approval checks these too. Plain C++20, no Qt.
//
// The file is read the way the loader sees it once mapped: the dynamic section and its strings are
// found by their addresses through the PT_LOAD segments (as ld.so does), never by PT_DYNAMIC's file
// offset or size, and the dynamic section is read up to its DT_NULL. Anything that would let the
// mapped image differ from what is read here makes the file `damaged`: a second PT_DYNAMIC (the
// loader takes the last one), a PT_DYNAMIC whose offset and address disagree, PT_LOAD segments that
// overlap (a later one replaces an earlier one) or share a page with different file offsets, a
// segment that lies outside the file or whose zero-filled part shares a page with the next one, a
// program header table or PT_PHDR that the kernel and the loader would place elsewhere, and a
// dynamic section or string that runs into the zero-filled part of its segment or past it.
//
// The input is treated as hostile: every offset and length is checked against the file size,
// lists are capped, and nothing is followed recursively. Reads with pread (the fd offset is
// unchanged); never maps or executes anything.

#pragma once

#include <optional>
#include <string>
#include <vector>

namespace slbsafety
{
struct ElfLoadPaths {
    std::string interpreter; // PT_INTERP as written, "" for none
    std::vector<std::string> searchFolders; // DT_RPATH and DT_RUNPATH entries split at ':', as written (empty entries kept)
    std::vector<std::string> neededPaths; // DT_NEEDED entries that contain '/' or '$', as written
    /// DT_AUDIT, DT_DEPAUDIT, DT_AUXILIARY and DT_FILTER libraries that contain '/' or '$', as
    /// written: every ':'-separated part with one, and the whole value as well when it has a ':'
    /// (glibc splits the audit lists, not the filters)
    std::vector<std::string> otherLibraries;
    bool damaged = false; // an ELF file whose headers or dynamic section could not be read completely
};

/// nullopt when fd is not an ELF file (no "\x7fELF" magic). For an ELF file: what it names; with
/// `damaged` set when a header, the dynamic section or a string lies outside the file or outside
/// what its segments map, the segments are inconsistent (see above), or a list is longer than the
/// caps (such a file is never approved: what it loads is unknown).
std::optional<ElfLoadPaths> readElfLoadPaths(int fd);

/// One search folder entry with $ORIGIN / ${ORIGIN} replaced by `originDir` (the folder of the
/// file's real path). nullopt for an entry the loader would expand in ways that depend on the
/// machine ($LIB, $PLATFORM or any other '$'). A relative result (also "") is returned as is: the
/// loader takes it relative to the working folder.
std::optional<std::string> expandOrigin(const std::string &entry, const std::string &originDir);
}
