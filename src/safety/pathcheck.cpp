// SPDX-License-Identifier: GPL-2.0-or-later
//
// See pathcheck.h. Implements the path check algorithm, the fingerprint compare, SHA-256 and
// shebangTarget(). Plain C++20, no Qt.
//
// Issue fields: `path` is the file system object the issue is about (the directory for S02/S03,
// the resolved file for S01/S05/S07, the link for S22, the first directory of a mount for S08);
// `detail` is the machine value of the finding: a who encoding with numeric ids ("user:1001",
// "group:50", "others", "acl-user:1001", "acl-group:50"; callers turn ids into names), a reason
// ("not-absolute", "missing", "not-regular", "too-deep", "too-many-links", "race", "bad-acl",
// "cannot-check:<errno name>"), the target of a link (S22 Warn), the mount point (S07) or the
// file system type (S08). Empty for S03 and S05.
//
// Implementation choices:
//  * A missing parent (ENOENT while walking a chain) ends that chain quietly; the file rule then
//    reports S01 "missing". Any other lstat/stat error is S02 "cannot-check:<errno>" and also ends
//    the chain (nothing below it can be examined).
//  * A group-writable directory whose group is trusted (trustedGid or 0) is fine, sticky or not;
//    a sticky directory writable by an untrusted group is S03, as a sticky o+w one.
//  * What lies in a sticky directory writable by others must be trusted, a symlink included: its
//    owner can retarget it, so an untrusted owner gives S02 (intermediate) or S01 (last component).
//  * A runner gets at most one S05 for the written chains (the first directory owned by the
//    invoking user, from "/" downwards), so a venv inside the home directory gives one finding, not
//    one per level.
//  * The S07 mount point is the topmost directory of the target chain on the same device as the
//    file; S08 is checked once per device (one mountFsType call per device change).
//  * Runner variant: S01/S02 become S04; S22 is never reported (a too-many-links or race refusal
//    becomes S04 with that detail).
//  * A link among the directories of a written chain is followed hop by hop like a link in
//    the last component: the written chain of each hop's target and the folder the link ends
//    in get the directory rules, so /opt/app/current -> /home/bob/rel -> /opt/app-1.2 has /home/bob
//    examined too, and what follows a link into a sticky folder must be trusted there. Such hops
//    give S02 (never S22); more than 40 of them in one check, or one that changes under the check,
//    is S02 "too-many-links" or "race".
//  * shebangTarget reads env's arguments as parseEnvArguments does (VAR=value words, -C folders and
//    -S text included) and splits the whole line at blanks, as -S would: a line without -S, which the
//    kernel hands to env as one argument, never runs more than this finds. ShebangTarget has no field
//    for the CR note, so a stripped CR is not reported here (the classifier reports CRLF, S16).

#include "pathcheck.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <set>
#include <string_view>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace slbsafety
{
namespace
{
constexpr std::size_t kMaxComponents = 64;
constexpr int kMaxLinkHops = 40;

std::string errnoName(int err)
{
    if (const char *name = strerrorname_np(err)) {
        return name;
    }
    return "E" + std::to_string(err);
}

std::vector<std::string> components(const std::string &path)
{
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= path.size()) {
        const std::size_t slash = path.find('/', start);
        const std::size_t end = slash == std::string::npos ? path.size() : slash;
        if (end > start) {
            std::string c = path.substr(start, end - start);
            if (c != ".") {
                out.push_back(std::move(c));
            }
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    return out;
}

std::string joinPrefix(const std::vector<std::string> &comps, std::size_t n)
{
    if (n == 0) {
        return "/";
    }
    std::string out;
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back('/');
        out.append(comps[i]);
    }
    return out;
}

std::string dirName(const std::string &path)
{
    const std::size_t slash = path.rfind('/');
    if (slash == std::string::npos || slash == 0) {
        return "/";
    }
    return path.substr(0, slash);
}

std::string baseName(const std::string &path)
{
    const std::size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

// --- POSIX access ACL (system.posix_acl_access, version 2) ---
constexpr std::uint16_t kAclUserObj = 0x01;
constexpr std::uint16_t kAclUser = 0x02;
constexpr std::uint16_t kAclGroupObj = 0x04;
constexpr std::uint16_t kAclGroup = 0x08;
constexpr std::uint16_t kAclMask = 0x10;
constexpr std::uint16_t kAclOther = 0x20;
constexpr unsigned kPermWrite = 2;

struct AclEntry {
    std::uint16_t tag = 0;
    std::uint16_t perm = 0;
    std::uint32_t id = 0;
};

struct Acl {
    bool present = false; // a non-empty blob
    bool valid = false;
    std::vector<AclEntry> entries;
    unsigned mask = 7;
    unsigned groupObj = 0;
    bool hasGroupObj = false;
};

std::uint32_t le32(const unsigned char *p)
{
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) | (static_cast<std::uint32_t>(p[2]) << 16)
        | (static_cast<std::uint32_t>(p[3]) << 24);
}

std::uint16_t le16(const unsigned char *p)
{
    return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

Acl parseAcl(const std::vector<unsigned char> &blob)
{
    Acl acl;
    if (blob.empty()) {
        return acl;
    }
    acl.present = true;
    if (blob.size() < 4 || (blob.size() - 4) % 8 != 0 || le32(blob.data()) != 2) {
        return acl;
    }
    for (std::size_t off = 4; off + 8 <= blob.size(); off += 8) {
        AclEntry e;
        e.tag = le16(blob.data() + off);
        e.perm = le16(blob.data() + off + 2);
        e.id = le32(blob.data() + off + 4);
        switch (e.tag) {
        case kAclUserObj:
        case kAclUser:
        case kAclGroup:
        case kAclOther:
            break;
        case kAclGroupObj:
            acl.groupObj = e.perm & 7u;
            acl.hasGroupObj = true;
            break;
        case kAclMask:
            acl.mask = e.perm & 7u;
            break;
        default:
            return acl; // unknown tag: not a format we understand
        }
        if (e.perm > 7) {
            return acl;
        }
        acl.entries.push_back(e);
    }
    acl.valid = true;
    return acl;
}

const std::array<std::string_view, 10> kNetworkFs = {"nfs", "nfs4", "cifs", "smb3", "9p", "virtiofs", "ceph", "glusterfs", "afs", "fuse"};

bool isNetworkOrFuse(const std::string &type)
{
    if (type.rfind("fuse.", 0) == 0) {
        return true;
    }
    return std::find(kNetworkFs.begin(), kNetworkFs.end(), type) != kNetworkFs.end();
}

class Checker
{
public:
    Checker(const FsOps &ops, unsigned uid, unsigned gid, bool runner)
        : m_ops(ops)
        , m_uid(uid)
        , m_gid(gid)
        , m_runner(runner)
    {
    }

    std::vector<Issue> run(const std::string &path);
    std::vector<Issue> runDirectory(const std::string &path);

private:
    struct DirInfo {
        bool stickyNext = false; // the next component must be owned by 0 or trustedUid
        unsigned long long dev = 0;
    };

    bool trustedUid(unsigned uid) const
    {
        return uid == 0 || uid == m_uid;
    }
    bool trustedGid(unsigned gid) const
    {
        return gid == 0 || gid == m_gid;
    }

    void add(std::string code, Verdict verdict, const std::string &path, std::string detail)
    {
        if (m_runner && (code == "S01" || code == "S02" || code == "S22")) {
            if (code == "S22" && verdict != Verdict::Refuse) {
                return; // runners never report S22
            }
            code = "S04";
        }
        for (const Issue &i : m_issues) {
            if (i.code == code && i.path == path && i.verdict == verdict) {
                return; // one issue per (code, path); S22 may be both the Warn and a Refuse
            }
        }
        m_issues.push_back(Issue{std::move(code), verdict, path, std::move(detail)});
    }

    bool groupWritable(const struct stat &st, const Acl &acl) const
    {
        if (acl.present && acl.valid && acl.hasGroupObj) {
            return (acl.groupObj & acl.mask & kPermWrite) != 0;
        }
        return (st.st_mode & S_IWGRP) != 0;
    }

    void checkAcl(const std::string &path, const Acl &acl)
    {
        if (!acl.present) {
            return;
        }
        if (!acl.valid) {
            add("S23", Verdict::Refuse, path, "bad-acl");
            return;
        }
        for (const AclEntry &e : acl.entries) {
            if ((e.perm & acl.mask & kPermWrite) == 0) {
                continue;
            }
            if (e.tag == kAclUser && !trustedUid(e.id)) {
                add("S23", Verdict::Refuse, path, "acl-user:" + std::to_string(e.id));
            } else if (e.tag == kAclGroup && !trustedGid(e.id)) {
                add("S23", Verdict::Refuse, path, "acl-group:" + std::to_string(e.id));
            }
        }
    }

    // The directory rule. Returns whether the next component must be trusted (sticky + writable by
    // others).
    bool dirRule(const std::string &dir, const struct stat &st, bool writtenChain)
    {
        bool stickyNext = false;
        const unsigned uid = st.st_uid;
        const unsigned gid = st.st_gid;
        if (!trustedUid(uid)) {
            add("S02", Verdict::Refuse, dir, "user:" + std::to_string(uid));
        }
        const bool sticky = (st.st_mode & S_ISVTX) != 0;
        if (st.st_mode & S_IWOTH) {
            if (sticky) {
                add("S03", Verdict::Warn, dir, "");
                stickyNext = true;
            } else {
                add("S02", Verdict::Refuse, dir, "others");
            }
        }
        const Acl acl = parseAcl(m_ops.aclAccess(dir));
        if (groupWritable(st, acl) && !trustedGid(gid)) {
            if (sticky) {
                add("S03", Verdict::Warn, dir, "");
                stickyNext = true;
            } else {
                add("S02", Verdict::Refuse, dir, "group:" + std::to_string(gid));
            }
        }
        checkAcl(dir, acl);
        if (m_runner && writtenChain && uid == m_uid && m_uid != 0 && !m_pc8Reported) {
            m_pc8Reported = true;
            add("S05", Verdict::Warn, dir, "");
        }
        return stickyNext;
    }

    // Walks the proper prefixes of `path`. Written chains use lstat, target chains stat.
    // Returns whether the last component (`path` itself) must be trusted (sticky parent).
    bool walkChain(const std::string &path, bool writtenChain)
    {
        const std::vector<std::string> comps = components(path);
        bool stickyNext = false;
        for (std::size_t n = 0; n < comps.size(); ++n) {
            const std::string prefix = joinPrefix(comps, n);
            auto known = m_dirs.find(prefix);
            struct stat st{};
            errno = 0;
            const int rc = writtenChain ? m_ops.lstat(prefix, &st) : m_ops.stat(prefix, &st);
            if (rc != 0) {
                const int err = errno ? errno : ENOENT;
                if (err != ENOENT) {
                    add("S02", Verdict::Refuse, prefix, "cannot-check:" + errnoName(err));
                }
                m_chainBroken = true;
                return false;
            }
            if (stickyNext && !trustedUid(st.st_uid)) {
                add("S02", Verdict::Refuse, prefix, "user:" + std::to_string(st.st_uid));
            }
            if (S_ISDIR(st.st_mode)) {
                if (known == m_dirs.end()) {
                    DirInfo info;
                    info.stickyNext = dirRule(prefix, st, writtenChain);
                    info.dev = st.st_dev;
                    known = m_dirs.emplace(prefix, info).first;
                } else if (writtenChain && m_runner && st.st_uid == m_uid && m_uid != 0 && !m_pc8Reported) {
                    m_pc8Reported = true;
                    add("S05", Verdict::Warn, prefix, "");
                }
                stickyNext = known->second.stickyNext;
            } else if (S_ISLNK(st.st_mode)) {
                // the link itself was checked against its parent; the places it passes through and
                // the folder it ends in are walked here (a target chain has no links: it uses stat)
                stickyNext = false;
                if (writtenChain && !walkLinkHops(prefix, &stickyNext)) {
                    m_chainBroken = true;
                    return false;
                }
            } else {
                m_chainBroken = true; // a non-directory in the middle: the path cannot resolve
                return false;
            }
        }
        return stickyNext;
    }

    // A link among the directories of a written chain, hop by hop as run() walks a link in the last
    // component: the written chain of each hop's target, so that a link that leads through another
    // link (or through a folder reached by links) has every place it passes through examined, and
    // the folder it ends in gets the directory rule (*stickyAfter: what lies in that folder must be
    // trusted). Each link is walked once; kMaxLinkHops bounds all of them together. False when the
    // chain cannot be followed.
    bool walkLinkHops(const std::string &link, bool *stickyAfter)
    {
        const auto [walked, fresh] = m_walkedLinks.emplace(link, false);
        if (!fresh) {
            *stickyAfter = walked->second;
            return true;
        }
        std::string cur = link;
        while (true) {
            const std::string target = m_ops.readlink(cur);
            if (target.empty()) {
                add("S02", Verdict::Refuse, link, "race");
                return false;
            }
            const std::string next = target.front() == '/' ? target : (dirName(cur) == "/" ? "/" + target : dirName(cur) + "/" + target);
            if (++m_linkHops > kMaxLinkHops) {
                add("S02", Verdict::Refuse, link, "too-many-links");
                return false;
            }
            if (tooDeep(next)) {
                return false;
            }
            const bool sticky = walkChain(next, true);
            struct stat hst{};
            if (m_ops.lstat(next, &hst) != 0) {
                return false; // a dangling link, or a hop that could not be walked: the path cannot resolve
            }
            if (sticky && !trustedUid(hst.st_uid)) {
                add("S02", Verdict::Refuse, next, "user:" + std::to_string(hst.st_uid));
            }
            if (S_ISLNK(hst.st_mode)) {
                cur = next;
                continue;
            }
            if (S_ISDIR(hst.st_mode)) {
                auto known = m_dirs.find(next);
                if (known == m_dirs.end()) {
                    DirInfo info;
                    info.stickyNext = dirRule(next, hst, true);
                    info.dev = hst.st_dev;
                    known = m_dirs.emplace(next, info).first;
                }
                *stickyAfter = known->second.stickyNext;
                m_walkedLinks[link] = *stickyAfter;
            }
            return true;
        }
    }

    bool tooDeep(const std::string &path)
    {
        if (components(path).size() > kMaxComponents) {
            add("S02", Verdict::Refuse, path, "too-deep");
            return true;
        }
        return false;
    }

    void reportMissing(const std::string &path, int err)
    {
        add("S01", Verdict::Refuse, path, err == ENOENT || err == 0 ? "missing" : "cannot-check:" + errnoName(err));
    }

    // Mounts (the target chain from "/" down, then `target` itself): S07 for a file on a noexec
    // mount, S08 for each network or FUSE file system on the way.
    void mountRule(const std::string &target, const struct stat &st, bool file)
    {
        std::vector<std::pair<std::string, unsigned long long>> chain;
        {
            const std::vector<std::string> comps = components(target);
            for (std::size_t n = 0; n < comps.size(); ++n) {
                const std::string prefix = joinPrefix(comps, n);
                const auto it = m_dirs.find(prefix);
                if (it != m_dirs.end()) {
                    chain.emplace_back(prefix, it->second.dev);
                }
            }
            chain.emplace_back(target, st.st_dev);
        }
        if (file && m_ops.mountNoexec(target)) {
            std::string mountPoint = target;
            for (const auto &[p, dev] : chain) {
                if (dev == st.st_dev) {
                    mountPoint = p;
                    break;
                }
            }
            add("S07", Verdict::Refuse, target, mountPoint);
        }
        std::set<unsigned long long> seenDevs;
        bool first = true;
        unsigned long long previousDev = 0;
        for (const auto &[p, dev] : chain) {
            if (!first && dev == previousDev) {
                continue; // same file system as the previous component
            }
            first = false;
            previousDev = dev;
            if (seenDevs.count(dev)) {
                continue;
            }
            const std::string type = m_ops.mountFsType(p);
            if (isNetworkOrFuse(type)) {
                seenDevs.insert(dev);
                add("S08", Verdict::Warn, p, type);
            }
        }
    }

    const FsOps &m_ops;
    unsigned m_uid, m_gid;
    bool m_runner;
    bool m_pc8Reported = false;
    bool m_chainBroken = false;
    int m_linkHops = 0; // hops of links among the directories of written chains (walkLinkHops)
    std::map<std::string, bool> m_walkedLinks; // link → what lies in the folder it ends in must be trusted
    std::vector<Issue> m_issues;
    std::map<std::string, DirInfo> m_dirs;
};

std::vector<Issue> Checker::run(const std::string &path)
{
    if (path.empty() || path.front() != '/') {
        add("S01", Verdict::Refuse, path, "not-absolute");
        return m_issues;
    }
    if (tooDeep(path)) {
        return m_issues;
    }
    // written chain of the path
    const bool stickyLast = walkChain(path, true);

    // final component
    struct stat lst{};
    errno = 0;
    if (m_ops.lstat(path, &lst) != 0) {
        reportMissing(path, errno);
        return m_issues;
    }
    if (stickyLast && !trustedUid(lst.st_uid)) {
        add(S_ISDIR(lst.st_mode) ? "S02" : "S01", Verdict::Refuse, path, "user:" + std::to_string(lst.st_uid));
    }

    std::size_t s22Index = SIZE_MAX;
    std::string end = path;
    if (S_ISLNK(lst.st_mode)) {
        if (!m_runner) {
            add("S22", Verdict::Warn, path, "");
            s22Index = m_issues.size() - 1;
        }
        std::string cur = path;
        int hops = 0;
        while (true) {
            const std::string target = m_ops.readlink(cur);
            if (target.empty()) {
                add("S22", Verdict::Refuse, path, "race");
                return m_issues;
            }
            const std::string next = target.front() == '/' ? target : (dirName(cur) == "/" ? "/" + target : dirName(cur) + "/" + target);
            if (++hops > kMaxLinkHops) {
                add("S22", Verdict::Refuse, path, "too-many-links");
                return m_issues;
            }
            if (tooDeep(next)) {
                return m_issues;
            }
            const bool sticky = walkChain(next, true);
            struct stat hst{};
            errno = 0;
            if (m_ops.lstat(next, &hst) != 0) {
                reportMissing(path, errno); // dangling link
                return m_issues;
            }
            if (sticky && !trustedUid(hst.st_uid)) {
                add(S_ISDIR(hst.st_mode) ? "S02" : "S01", Verdict::Refuse, next, "user:" + std::to_string(hst.st_uid));
            }
            if (!S_ISLNK(hst.st_mode)) {
                end = next;
                break;
            }
            cur = next;
        }
    }

    // the resolved file
    errno = 0;
    const std::string target = m_ops.realpath(path);
    if (target.empty()) {
        reportMissing(path, errno);
        return m_issues;
    }
    if (S_ISLNK(lst.st_mode)) {
        // The end of the manual chain must be the realpath. The last hop is not a link, so its
        // realpath is realpath(dirname) + "/" + basename.
        const std::string endDir = m_ops.realpath(dirName(end));
        const std::string endReal = endDir.empty() ? std::string() : (endDir == "/" ? "/" + baseName(end) : endDir + "/" + baseName(end));
        if (endReal != target) {
            add("S22", Verdict::Refuse, path, "race");
        }
        if (s22Index != SIZE_MAX) {
            m_issues[s22Index].detail = target;
        }
    }
    if (tooDeep(target)) {
        return m_issues;
    }

    // target chain
    const bool stickyTarget = walkChain(target, false);

    // file rule
    struct stat st{};
    errno = 0;
    if (m_ops.stat(target, &st) != 0) {
        reportMissing(target, errno);
        return m_issues;
    }
    if (stickyTarget && !trustedUid(st.st_uid)) {
        add("S01", Verdict::Refuse, target, "user:" + std::to_string(st.st_uid));
    }
    if (!S_ISREG(st.st_mode)) {
        add("S01", Verdict::Refuse, target, "not-regular");
        return m_issues;
    }
    if (!trustedUid(st.st_uid)) {
        add("S01", Verdict::Refuse, target, "user:" + std::to_string(st.st_uid));
    }
    if (st.st_mode & S_IWOTH) {
        add("S01", Verdict::Refuse, target, "others");
    }
    const Acl acl = parseAcl(m_ops.aclAccess(target));
    if (groupWritable(st, acl) && !trustedGid(st.st_gid)) {
        add("S01", Verdict::Refuse, target, "group:" + std::to_string(st.st_gid));
    }
    checkAcl(target, acl);
    if (st.st_uid == m_uid && m_uid != 0) {
        add("S05", Verdict::Warn, target, "");
    }

    // mounts
    mountRule(target, st, true);
    return m_issues;
}

std::vector<Issue> Checker::runDirectory(const std::string &path)
{
    if (path.empty() || path.front() != '/') {
        add("S02", Verdict::Refuse, path, "not-absolute");
        return m_issues;
    }
    if (tooDeep(path)) {
        return m_issues;
    }
    const std::string target = m_ops.realpath(path);
    if (target.empty()) {
        add("S02", Verdict::Refuse, path, "missing");
        return m_issues;
    }
    if (tooDeep(target)) {
        return m_issues;
    }
    const bool sticky = walkChain(target, false);
    struct stat st{};
    if (m_ops.stat(target, &st) != 0 || !S_ISDIR(st.st_mode)) {
        add("S02", Verdict::Refuse, target, "not-directory");
        return m_issues;
    }
    if (sticky && !trustedUid(st.st_uid)) {
        add("S02", Verdict::Refuse, target, "user:" + std::to_string(st.st_uid));
    }
    if (m_dirs.find(target) == m_dirs.end()) {
        dirRule(target, st, false);
    }
    mountRule(target, st, false);
    return m_issues;
}

// --- SHA-256 (FIPS 180-4), small and dependency free ---
class Sha256
{
public:
    void update(const unsigned char *data, std::size_t len)
    {
        m_total += len;
        while (len > 0) {
            const std::size_t take = std::min(len, std::size_t(64) - m_used);
            std::memcpy(m_block.data() + m_used, data, take);
            m_used += take;
            data += take;
            len -= take;
            if (m_used == 64) {
                compress();
                m_used = 0;
            }
        }
    }

    std::string hex()
    {
        const std::uint64_t bits = m_total * 8;
        const unsigned char one = 0x80;
        update(&one, 1);
        const unsigned char zero = 0;
        while (m_used != 56) {
            update(&zero, 1);
        }
        std::array<unsigned char, 8> len{};
        for (int i = 0; i < 8; ++i) {
            len[static_cast<std::size_t>(i)] = static_cast<unsigned char>(bits >> (56 - 8 * i));
        }
        update(len.data(), len.size());
        static const char digits[] = "0123456789abcdef";
        std::string out;
        for (std::uint32_t h : m_h) {
            for (int s = 28; s >= 0; s -= 4) {
                out.push_back(digits[(h >> s) & 0xf]);
            }
        }
        return out;
    }

private:
    static std::uint32_t rotr(std::uint32_t x, int n)
    {
        return (x >> n) | (x << (32 - n));
    }

    void compress()
    {
        static const std::uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
            0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
            0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
            0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
            0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            const std::size_t b = static_cast<std::size_t>(i) * 4;
            w[i] = (static_cast<std::uint32_t>(m_block[b]) << 24) | (static_cast<std::uint32_t>(m_block[b + 1]) << 16)
                | (static_cast<std::uint32_t>(m_block[b + 2]) << 8) | static_cast<std::uint32_t>(m_block[b + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = m_h[0], b = m_h[1], c = m_h[2], d = m_h[3], e = m_h[4], f = m_h[5], g = m_h[6], h = m_h[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ (~e & g);
            const std::uint32_t t1 = h + s1 + ch + k[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        m_h[0] += a;
        m_h[1] += b;
        m_h[2] += c;
        m_h[3] += d;
        m_h[4] += e;
        m_h[5] += f;
        m_h[6] += g;
        m_h[7] += h;
    }

    std::array<std::uint32_t, 8> m_h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::array<unsigned char, 64> m_block{};
    std::size_t m_used = 0;
    std::uint64_t m_total = 0;
};

long long nsOf(const struct timespec &ts)
{
    return static_cast<long long>(ts.tv_sec) * 1000000000LL + static_cast<long long>(ts.tv_nsec);
}

// --- mount table (FsOps::real) ---
std::string unescapeMountField(const std::string &s)
{
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '3') {
            const int v = (s[i + 1] - '0') * 64 + (s[i + 2] - '0') * 8 + (s[i + 3] - '0');
            out.push_back(static_cast<char>(v));
            i += 3;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::string mountTypeFor(const std::string &path)
{
    char *resolved = ::realpath(path.c_str(), nullptr);
    const std::string p = resolved ? std::string(resolved) : path;
    std::free(resolved);
    std::ifstream in("/proc/self/mountinfo");
    std::string line, best, bestType;
    while (std::getline(in, line)) {
        // id parent major:minor root mountpoint options [optional…] - fstype source superoptions
        std::vector<std::string> f;
        std::size_t start = 0;
        while (start <= line.size()) {
            const std::size_t sp = line.find(' ', start);
            f.push_back(line.substr(start, sp == std::string::npos ? std::string::npos : sp - start));
            if (sp == std::string::npos) {
                break;
            }
            start = sp + 1;
        }
        if (f.size() < 7) {
            continue;
        }
        std::size_t sep = 6;
        while (sep < f.size() && f[sep] != "-") {
            ++sep;
        }
        if (sep + 1 >= f.size()) {
            continue;
        }
        const std::string mp = unescapeMountField(f[4]);
        const bool prefix = mp == "/" || p == mp || (p.size() > mp.size() && p.compare(0, mp.size(), mp) == 0 && p[mp.size()] == '/');
        if (prefix && mp.size() >= best.size()) {
            best = mp; // equal length: a later mount shadows an earlier one
            bestType = f[sep + 1];
        }
    }
    return bestType;
}
}

FsOps FsOps::real()
{
    FsOps ops;
    ops.lstat = [](const std::string &p, struct stat *st) {
        return ::lstat(p.c_str(), st);
    };
    ops.stat = [](const std::string &p, struct stat *st) {
        return ::stat(p.c_str(), st);
    };
    ops.realpath = [](const std::string &p) {
        char *r = ::realpath(p.c_str(), nullptr);
        if (!r) {
            return std::string();
        }
        std::string out(r);
        std::free(r);
        return out;
    };
    ops.aclAccess = [](const std::string &p) {
        std::vector<unsigned char> buf(4096);
        const ssize_t n = ::lgetxattr(p.c_str(), "system.posix_acl_access", buf.data(), buf.size());
        if (n <= 0) {
            if (n < 0 && errno == ERANGE) {
                return std::vector<unsigned char>{0xff}; // larger than any sane ACL: unparsable → S23 bad-acl
            }
            return std::vector<unsigned char>();
        }
        buf.resize(static_cast<std::size_t>(n));
        return buf;
    };
    ops.mountFsType = [](const std::string &p) {
        return mountTypeFor(p);
    };
    ops.mountNoexec = [](const std::string &p) {
        struct statvfs vfs{};
        if (::statvfs(p.c_str(), &vfs) != 0) {
            return false;
        }
        return (vfs.f_flag & ST_NOEXEC) != 0;
    };
    ops.readlink = [](const std::string &p) {
        std::vector<char> buf(PATH_MAX);
        const ssize_t n = ::readlink(p.c_str(), buf.data(), buf.size());
        if (n <= 0 || static_cast<std::size_t>(n) >= buf.size()) {
            return std::string();
        }
        return std::string(buf.data(), static_cast<std::size_t>(n));
    };
    ops.openRead = [](const std::string &p) {
        return ::open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    };
    return ops;
}

std::vector<Issue> checkExecutablePath(const std::string &path, unsigned trustedUid, unsigned trustedGid, const FsOps &ops)
{
    return Checker(ops, trustedUid, trustedGid, false).run(path);
}

std::vector<Issue> checkRunnerPath(const std::string &path, unsigned trustedUid, unsigned trustedGid, const FsOps &ops)
{
    return Checker(ops, trustedUid, trustedGid, true).run(path);
}

std::vector<Issue> checkDirectoryPath(const std::string &path, unsigned trustedUid, unsigned trustedGid, const FsOps &ops)
{
    return Checker(ops, trustedUid, trustedGid, false).runDirectory(path);
}

std::vector<Issue> checkFolder(const std::string &path, const FsOps &ops)
{
    struct stat st{};
    if (ops.stat(path, &st) != 0) {
        return {};
    }
    if ((st.st_mode & S_IWOTH) && !(st.st_mode & S_ISVTX)) {
        return {Issue{"S09", Verdict::Warn, path, ""}};
    }
    return {};
}

std::string compareFingerprint(int fd, const struct stat &st, const std::string &sha256hex, unsigned long long dev, unsigned long long ino,
                               long long size, long long mtimeNs, long long ctimeNs)
{
    // The device number is not compared: it is assigned when the file system is mounted and may
    // differ after a reboot or replug although nothing changed. The SHA-256 below is always checked.
    (void)dev;
    if (static_cast<unsigned long long>(st.st_ino) != ino) {
        return "inode";
    }
    if (static_cast<long long>(st.st_size) != size) {
        return "size";
    }
    if (nsOf(st.st_mtim) != mtimeNs) {
        return "mtime";
    }
    if (nsOf(st.st_ctim) != ctimeNs) {
        return "ctime";
    }
    const std::string actual = sha256File(fd);
    if (actual.empty() || actual != sha256hex) {
        return "hash";
    }
    return {};
}

std::string sha256File(int fd)
{
    Sha256 sha;
    std::vector<unsigned char> buf(64 * 1024);
    off_t offset = 0;
    while (true) {
        const ssize_t n = ::pread(fd, buf.data(), buf.size(), offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return {};
        }
        if (n == 0) {
            break;
        }
        sha.update(buf.data(), static_cast<std::size_t>(n));
        offset += n;
    }
    return sha.hex();
}

std::optional<ShebangTarget> shebangTarget(int fd, const std::string &searchPath, const FsOps &ops)
{
    char buf[256];
    ssize_t n;
    do {
        n = ::pread(fd, buf, sizeof buf, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 2 || buf[0] != '#' || buf[1] != '!') {
        return std::nullopt;
    }
    std::string line(buf + 2, static_cast<std::size_t>(n) - 2);
    const std::size_t nl = line.find('\n');
    if (nl != std::string::npos) {
        line.resize(nl);
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    // the kernel splits at the first blank: interpreter, then the rest as one argument
    std::vector<std::string> words;
    {
        std::size_t i = 0;
        while (i < line.size()) {
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
                ++i;
            }
            const std::size_t start = i;
            while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
                ++i;
            }
            if (i > start) {
                words.push_back(line.substr(start, i - start));
            }
        }
    }
    ShebangTarget t;
    if (words.empty()) {
        return t; // "#!" with nothing after it: no interpreter (the kernel refuses with ENOEXEC)
    }
    t.interpreter = words[0];
    if (baseName(t.interpreter) != "env") {
        t.options.assign(words.begin() + 1, words.end());
        return t;
    }
    const EnvArguments env = parseEnvArguments(std::vector<std::string>(words.begin() + 1, words.end()));
    t.envAssignments = env.assignments;
    t.envFolders = env.folders;
    t.unclear = env.unclear;
    if (env.split) {
        // -S takes the rest of the line: quotes, escapes, ${VAR} and comments anywhere in it count
        for (const std::string &w : env.words) {
            if (w.find_first_of("'\"\\$") != std::string::npos || w[0] == '#') {
                t.unclear = true;
            }
        }
    }
    if (env.program >= env.words.size()) {
        t.programFound = false;
        return t;
    }
    t.options.assign(env.words.begin() + static_cast<std::ptrdiff_t>(env.program) + 1, env.words.end());
    const std::string prog = env.words[env.program];
    auto isExecutableFile = [&ops](const std::string &p) {
        struct stat st{};
        return ops.stat(p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0;
    };
    if (prog.find('/') != std::string::npos) {
        t.program = prog;
        t.programFound = isExecutableFile(prog);
        return t;
    }
    std::size_t start = 0;
    while (start <= searchPath.size()) {
        const std::size_t colon = searchPath.find(':', start);
        const std::string dir = searchPath.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
        if (!dir.empty() && dir.front() == '/') {
            const std::string candidate = dir + "/" + prog;
            if (isExecutableFile(candidate)) {
                t.program = candidate;
                t.programFound = true;
                return t;
            }
        }
        if (colon == std::string::npos) {
            break;
        }
        start = colon + 1;
    }
    t.program = prog;
    t.programFound = false;
    return t;
}
EnvArguments parseEnvArguments(const std::vector<std::string> &args)
{
    EnvArguments e;
    e.words = args;
    struct LongOption {
        const char *name;
        int arg; // 0 none, 1 required, 2 optional ("=value" only)
        char as; // the short option it stands for, 0 for one without effect here
    };
    static const LongOption longOptions[] = {
        {"ignore-environment", 0, 'i'}, {"null", 0, '0'},          {"unset", 1, 'u'},          {"chdir", 1, 'C'},
        {"split-string", 1, 'S'},       {"block-signal", 2, 0},    {"default-signal", 2, 0},   {"ignore-signal", 2, 0},
        {"list-signal-handling", 0, 0}, {"debug", 0, 'v'},         {"help", 0, 'h'},           {"version", 0, 'V'},
    };
    bool runsNothing = false; // --help, --version
    // -S: its text, split at blanks, takes the place of the option's words (env reads on in it)
    auto splitInto = [&e](std::size_t at, std::size_t remove, const std::string &text) {
        std::vector<std::string> pieces;
        std::size_t k = 0;
        while (k < text.size()) {
            while (k < text.size() && (text[k] == ' ' || text[k] == '\t' || text[k] == '\n' || text[k] == '\v' || text[k] == '\f' || text[k] == '\r')) {
                ++k;
            }
            const std::size_t from = k;
            while (k < text.size() && !(text[k] == ' ' || text[k] == '\t' || text[k] == '\n' || text[k] == '\v' || text[k] == '\f' || text[k] == '\r')) {
                ++k;
            }
            if (k > from) {
                pieces.push_back(text.substr(from, k - from));
            }
        }
        for (const std::string &p : pieces) {
            if (p.find_first_of("'\"\\$") != std::string::npos || p[0] == '#') {
                e.unclear = true; // quoting, escapes, ${VAR} and comments: what env makes of them is not modelled
            }
        }
        e.split = true;
        e.words.erase(e.words.begin() + static_cast<std::ptrdiff_t>(at), e.words.begin() + static_cast<std::ptrdiff_t>(at + remove));
        e.words.insert(e.words.begin() + static_cast<std::ptrdiff_t>(at), pieces.begin(), pieces.end());
    };
    std::size_t i = 0;
    while (i < e.words.size() && !e.unclear) {
        const std::string w = e.words[i];
        if (w == "--") {
            ++i;
            break;
        }
        if (w == "-") {
            ++i; // like -i
            continue;
        }
        if (w.size() < 2 || w[0] != '-') {
            break;
        }
        if (w[1] == '-') {
            const std::size_t eq = w.find('=');
            const std::string name = w.substr(2, eq == std::string::npos ? std::string::npos : eq - 2);
            const LongOption *match = nullptr;
            int matches = 0;
            for (const LongOption &o : longOptions) {
                const std::string full = o.name;
                if (full == name) {
                    match = &o;
                    matches = 1;
                    break;
                }
                if (!name.empty() && full.compare(0, name.size(), name) == 0) {
                    match = &o;
                    ++matches;
                }
            }
            if (matches != 1 || (match->arg == 0 && eq != std::string::npos)) {
                e.unclear = true; // env refuses an unknown or ambiguous option
                break;
            }
            std::string value;
            std::size_t used = 1;
            if (match->arg == 1) {
                if (eq != std::string::npos) {
                    value = w.substr(eq + 1);
                } else if (i + 1 < e.words.size()) {
                    value = e.words[i + 1];
                    used = 2;
                } else {
                    e.unclear = true;
                    break;
                }
            }
            if (match->as == 'h' || match->as == 'V') {
                runsNothing = true;
            }
            if (match->as == 'C') {
                e.folders.push_back(value);
            }
            if (match->as == 'S') {
                splitInto(i, used, value);
                continue;
            }
            i += used;
            continue;
        }
        // a cluster of short options
        bool next = true;
        for (std::size_t k = 1; k < w.size() && next; ++k) {
            const char c = w[k];
            if (c == 'i' || c == '0' || c == 'v') {
                continue;
            }
            if (c != 'u' && c != 'C' && c != 'S') {
                e.unclear = true;
                next = false;
                break;
            }
            std::string value = w.substr(k + 1);
            std::size_t used = 1;
            if (value.empty()) {
                if (i + 1 >= e.words.size()) {
                    e.unclear = true;
                    next = false;
                    break;
                }
                value = e.words[i + 1];
                used = 2;
            }
            if (c == 'C') {
                e.folders.push_back(value);
            }
            if (c == 'S') {
                splitInto(i, used, value);
                next = false; // read on from the split words, at i
                break;
            }
            i += used;
            next = false;
            break;
        }
        if (e.unclear) {
            break;
        }
        if (next) {
            ++i; // flags only
        }
    }
    if (e.unclear || runsNothing) {
        e.program = e.words.size();
        return e;
    }
    while (i < e.words.size() && e.words[i].find('=') != std::string::npos) {
        e.assignments.push_back(e.words[i]);
        ++i;
    }
    e.program = i;
    return e;
}
}
