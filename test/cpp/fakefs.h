// SPDX-License-Identifier: GPL-2.0-or-later
//
// FakeFs: an in-memory file system tree that produces slbsafety::FsOps for the path-check, helper
// and safety-checker tests. Plain C++ (also used by the fuzz targets).
//
//  * "/" exists from the start (root:root 0755). Every add* call needs its parent directory to
//    exist; addPath() creates missing parents as root:root 0755 directories.
//  * Nodes carry type, owner, group, mode (permission bits incl. sticky), an ACL blob
//    (system.posix_acl_access format; aclBlob() builds one) and, for links, the target text.
//  * lstat/stat/realpath resolve like the kernel: intermediate links are followed (40 hops at most,
//    ELOOP beyond), "." and ".." are handled physically, a missing component is ENOENT.
//  * Mount points carry a file system type and a noexec flag; st_dev is the index of the longest
//    mount point containing the canonical path (1 = "/"). mountFsType/mountNoexec answer from the
//    same table (default type "ext4").
//  * failPath(path, errno) makes every lstat/stat/realpath that reaches `path` fail with errno;
//    setRealpath(path, result) overrides the realpath answer for one path (race simulation).
//  * Every function sets errno on failure, as the real calls do.
//
// The FakeFs must outlive the FsOps it returned (the lambdas keep a pointer to it).
//
// Also here (header-only, for every test that runs the real slb-root-helper-test): the scripts that
// emulate `systemd-run --scope` and `systemctl kill`. Write them with SLB::Test::writeStubScript
// and select them with setStubMode("systemd-run", "script:<path>") and setStubMode("systemctl",
// "script:<path>").

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "pathcheck.h"

namespace SLB::Test
{
class FakeFs
{
public:
    FakeFs();

    /// FsOps whose functions read this tree (the FakeFs must outlive them).
    slbsafety::FsOps ops() const;
    /// Adds a directory / regular file / symlink with owner and mode; parents must exist.
    void addDir(const std::string &path, unsigned uid, unsigned gid, unsigned mode);
    void addFile(const std::string &path, unsigned uid, unsigned gid, unsigned mode);
    void addSymlink(const std::string &path, const std::string &target);
    void addSymlink(const std::string &path, const std::string &target, unsigned uid, unsigned gid);
    void addFifo(const std::string &path, unsigned uid, unsigned gid, unsigned mode);
    /// Creates the missing parents of `path` as root:root 0755 directories.
    void addParents(const std::string &path);

    void setAcl(const std::string &path, const std::vector<unsigned char> &blob);
    void setMode(const std::string &path, unsigned mode);
    void setOwner(const std::string &path, unsigned uid, unsigned gid);
    void addMount(const std::string &mountPoint, const std::string &fsType, bool noexec = false);
    void failPath(const std::string &path, int err);
    void setRealpath(const std::string &path, const std::string &result);
    /// openRead: a regular file of the tree below `prefix` is opened for real (the tests write
    /// those files); any other regular file of the tree reads as an empty file; anything else fails.
    void setRealRoot(const std::string &prefix);
    void remove(const std::string &path);

    struct AclEntry {
        std::uint16_t tag; // 0x01 user_obj, 0x02 user, 0x04 group_obj, 0x08 group, 0x10 mask, 0x20 other
        std::uint16_t perm; // rwx = 7
        std::uint32_t id;
    };
    static std::vector<unsigned char> aclBlob(const std::vector<AclEntry> &entries);
    /// The usual ACL: user_obj, group_obj, mask, other plus the given named entries.
    static std::vector<unsigned char> aclWith(unsigned userObj, unsigned groupObj, unsigned mask, unsigned other,
                                              const std::vector<AclEntry> &named);

    /// Number of FsOps calls made so far (cost checks).
    int calls() const
    {
        return m_calls;
    }

private:
    enum class Type { Dir, File, Link, Fifo };
    struct Node {
        Type type = Type::File;
        unsigned uid = 0, gid = 0, mode = 0644;
        std::string target;
        std::vector<unsigned char> acl;
        unsigned long long ino = 0;
    };
    struct Mount {
        std::string type;
        bool noexec = false;
    };

    void add(const std::string &path, Node node);
    // Resolves `path`; followLast: follow a final symlink. Returns the canonical path or "" with *err.
    std::string resolve(const std::string &path, bool followLast, int *err) const;
    int fillStat(const std::string &canonical, struct stat *st) const;
    std::string mountOf(const std::string &canonical) const;

    std::map<std::string, Node> m_nodes;
    std::map<std::string, Mount> m_mounts;
    std::map<std::string, int> m_fail;
    std::map<std::string, std::string> m_realpathOverride;
    std::string m_realRoot;
    unsigned long long m_nextIno = 2;
    mutable int m_calls = 0;
};

/// `systemd-run --scope … -- argv` for slb-root-helper-test: writes
/// $SLB_TEST_CGROUP_STATE/<pid>.cgroup and <unit>.scope.events ("populated 1"), runs the command as
/// its child (pid in <unit>.scope.pid), writes "populated 0" when it ended and exits with its
/// status, re-raising a fatal signal.
inline const char *systemdRunEmulator()
{
    return R"SH(#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Test emulation of systemd-run --scope
unit=
for a in "$@"; do
    case $a in
    --unit=*) unit=${a#--unit=} ;;
    --) break ;;
    esac
done
while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
[ $# -gt 0 ] && shift
d=${SLB_TEST_CGROUP_STATE:?}
mkdir -p "$d"
printf '0::/superlaunchbox.slice/%s.scope\n' "$unit" >"$d/$$.cgroup"
printf 'populated 1\n' >"$d/$unit.scope.events"
exec 3<&0
"$@" <&3 3<&- &
child=$!
printf '%s\n' "$child" >"$d/$unit.scope.pid"
wait "$child"
st=$?
printf 'populated 0\n' >"$d/$unit.scope.events"
if [ "$st" -gt 128 ]; then
    trap - TERM HUP USR1 USR2
    kill -"$(kill -l "$st")" $$
fi
exit "$st"
)SH";
}

/// `systemctl kill --signal=N -- <unit>.scope` for slb-root-helper-test: signals the pid the
/// systemd-run emulator recorded.
inline const char *systemctlEmulator()
{
    return R"SH(#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Test emulation of systemctl kill
sig=15
unit=
for a in "$@"; do
    case $a in
    --signal=*) sig=${a#--signal=} ;;
    *) unit=$a ;;
    esac
done
d=${SLB_TEST_CGROUP_STATE:?}
pid=$(cat "$d/$unit.pid" 2>/dev/null) || exit 1
kill -"$sig" "$pid"
)SH";
}
}
