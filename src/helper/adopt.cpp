// SPDX-License-Identifier: GPL-2.0-or-later
//
// See adopt.h. The helper's "--adopt" and "--unadopt": a root-owned copy of an item in
// SLB_ADOPT_DIR/<unitUser>/<NAME>, so that a root item is no longer writable by the user. Plain
// C++20, no Qt.
//
//  * A1: NAME matches ^[A-Za-z0-9+_][A-Za-z0-9._+-]{0,127}$. SLB_ADOPT_DIR and the per-user
//    directory are created 0755 on first use; both, and every directory above them, must be owned
//    by root (the test build: root or the current user) and writable by nobody else.
//  * A2: the source must be its own realpath (no symbolic link, "." or ".." anywhere), is checked
//    with checkExecutablePath (Refuse → no copy) and opened by a walk from "/" with openat and
//    O_NOFOLLOW on every component, so a link swapped in later is refused too. Every directory on
//    the way must be searchable by the invoking user. The source must be a regular file of at
//    most 4 GiB, owned by the invoking user, or owned by root and readable by the invoking user
//    (so root's own unreadable files cannot be copied out; a script without an exec bit, which
//    runs through its interpreter, is fine). "Searchable" and "readable" are what the kernel
//    would grant the user: the mode bits, or the file's POSIX access ACL when it has one (the
//    folder a desktop mounts a drive in, /media/<user> or /run/media/<user>, is root's and open
//    to the user only through an ACL entry). It is copied into ".<NAME>.tmp-<random>"
//    (O_CREAT|O_EXCL, 0700), then fchown and fchmod: 0755 root:root only when every user can
//    reach and read the source (adoptOthersMay on the file and on every directory above it),
//    else 0750 root:<private group> (0700 root:root without one). With --sha256 the copy's hash
//    must be the approved one, otherwise it is removed before it replaces anything. Then fsync,
//    rename over the destination and fsync of the directory.
//  * A3: *out is the pin (sha256, dev, ino, size, mtimeNs, ctimeNs) of the destination.
//  * A4: unadopt unlinks a regular file only, never a link or a directory.
//
// Return values are errno codes; *error gets a short English reason. The test build takes the
// adopt directory from setAdoptDirForTesting() (main.cpp, $SLB_TEST_ADOPT_DIR).

#include "adopt.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <grp.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

#include "unituser.h"

#ifndef SLB_ADOPT_DIR
#define SLB_ADOPT_DIR "/usr/local/libexec/superlaunchbox/adopted"
#endif

namespace slbhelper
{

namespace
{
std::string g_adoptDir = SLB_ADOPT_DIR;
constexpr long long kMaxAdoptBytes = 4LL * 1024 * 1024 * 1024;

bool validName(const std::string &name)
{
    if (name.empty() || name.size() > 128) {
        return false;
    }
    for (std::size_t i = 0; i < name.size(); ++i) {
        const char c = name[i];
        const bool base = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '_';
        if (!(base || (i > 0 && (c == '.' || c == '-')))) {
            return false;
        }
    }
    return true;
}

unsigned trustedOwner()
{
#ifdef SLB_HELPER_TESTING
    return ::getuid();
#else
    return 0;
#endif
}

// The directory and every directory above it: owned by root (or the test user), no group/other write.
bool trustedDirChain(const std::string &dir, std::string *error)
{
    std::string cur = dir;
    while (true) {
        struct stat st{};
        if (::lstat(cur.c_str(), &st) != 0) {
            *error = "cannot check " + cur + ": " + std::strerror(errno);
            return false;
        }
        if (!S_ISDIR(st.st_mode)) {
            *error = cur + " is not a directory";
            return false;
        }
        const bool owner = st.st_uid == 0 || st.st_uid == trustedOwner();
        const bool sticky = (st.st_mode & S_ISVTX) != 0;
        if (!owner || ((st.st_mode & (S_IWGRP | S_IWOTH)) && !sticky)) {
            *error = cur + " is not protected";
            return false;
        }
        if (cur == "/") {
            return true;
        }
        const std::size_t slash = cur.rfind('/');
        cur = slash == 0 ? "/" : cur.substr(0, slash);
    }
}

bool ensureDir(const std::string &dir, std::string *error)
{
    if (::mkdir(dir.c_str(), 0755) != 0 && errno != EEXIST) {
        *error = "cannot create " + dir + ": " + std::strerror(errno);
        return false;
    }
    return trustedDirChain(dir, error);
}

std::string randomHex()
{
    unsigned char bytes[8] = {};
    if (::getrandom(bytes, sizeof bytes, 0) != static_cast<ssize_t>(sizeof bytes)) {
        const auto t = static_cast<unsigned long long>(::getpid()) ^ static_cast<unsigned long long>(::time(nullptr));
        std::memcpy(bytes, &t, sizeof bytes);
    }
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0xf]);
    }
    return out;
}

long long nsOf(const struct timespec &ts)
{
    return static_cast<long long>(ts.tv_sec) * 1000000000LL + static_cast<long long>(ts.tv_nsec);
}

// The user's private group (named like the user, nobody else in it), else (unsigned)-1.
unsigned privateGid(const Invoker &who)
{
    return slbsafety::privateGroup(who.name, who.uid, who.gid);
}

// The invoking user's groups (primary first), for the read and search checks of A2.
std::vector<gid_t> groupsOf(const Invoker &who)
{
    std::vector<gid_t> groups(64);
    int n = static_cast<int>(groups.size());
    if (!who.name.empty() && ::getgrouplist(who.name.c_str(), who.gid, groups.data(), &n) < 0 && n > static_cast<int>(groups.size())) {
        groups.resize(static_cast<std::size_t>(n));
        if (::getgrouplist(who.name.c_str(), who.gid, groups.data(), &n) < 0) {
            n = 0;
        }
    } else if (who.name.empty()) {
        n = 0;
    }
    groups.resize(static_cast<std::size_t>(std::max(n, 0)));
    if (std::find(groups.begin(), groups.end(), static_cast<gid_t>(who.gid)) == groups.end()) {
        groups.insert(groups.begin(), static_cast<gid_t>(who.gid));
    }
    return groups;
}

// An extended POSIX access ACL (named users or groups) on the file behind fd, which also works for
// O_PATH descriptors. When that cannot be told, assume one: the copy then stays private.
bool mayHaveAccessAcl(int fd)
{
    const std::string p = "/proc/self/fd/" + std::to_string(fd);
    if (::getxattr(p.c_str(), "system.posix_acl_access", nullptr, 0) >= 0) {
        return true;
    }
    return errno != ENODATA && errno != EOPNOTSUPP;
}

// The POSIX access ACL (system.posix_acl_access) of the file behind fd, read the same way; empty
// when it has none or it cannot be read (the mode bits then decide, as without an ACL).
std::vector<unsigned char> accessAclOf(int fd)
{
    const std::string p = "/proc/self/fd/" + std::to_string(fd);
    std::vector<unsigned char> blob(4096);
    const ssize_t n = ::getxattr(p.c_str(), "system.posix_acl_access", blob.data(), blob.size());
    blob.resize(n > 0 ? static_cast<std::size_t>(n) : 0);
    return blob;
}

// A2: open the canonical, absolute `path` component by component from "/", never following a
// symbolic link, and only through directories the invoking user may search. Returns the fd or -1.
// *othersReach: every user may search every directory on the way (adoptOthersMay).
int openSourceNoFollow(const std::string &path, const Invoker &who, const std::vector<gid_t> &groups, bool *othersReach, std::string *error)
{
    *othersReach = true;
    std::vector<std::string> parts;
    for (std::size_t pos = 1; pos <= path.size();) {
        const std::size_t slash = path.find('/', pos);
        const std::size_t end = slash == std::string::npos ? path.size() : slash;
        parts.push_back(path.substr(pos, end - pos));
        pos = end + 1;
    }
    if (path.empty() || path[0] != '/' || parts.empty()) {
        *error = "the source must be an absolute path";
        errno = EINVAL;
        return -1;
    }
    for (const std::string &p : parts) {
        if (p.empty() || p == "." || p == "..") {
            *error = "the source path is not canonical";
            errno = EINVAL;
            return -1;
        }
    }
    int dirFd = ::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    std::string cur;
    for (std::size_t i = 0; dirFd >= 0; ++i) {
        struct stat ds{};
        if (::fstat(dirFd, &ds) != 0 || !S_ISDIR(ds.st_mode)) {
            const int e = errno ? errno : ENOTDIR;
            ::close(dirFd);
            *error = (cur.empty() ? std::string("/") : cur) + " is not a directory";
            errno = e;
            return -1;
        }
        if (!adoptUserMay(ds, accessAclOf(dirFd), who, groups, 1)) {
            ::close(dirFd);
            *error = "you cannot open " + (cur.empty() ? std::string("/") : cur);
            errno = EACCES;
            return -1;
        }
        *othersReach = *othersReach && adoptOthersMay(ds, 1, mayHaveAccessAcl(dirFd));
        cur += "/" + parts[i];
        struct stat ls{};
        if (::fstatat(dirFd, parts[i].c_str(), &ls, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(ls.st_mode)) {
            ::close(dirFd);
            *error = cur + " is a symbolic link";
            errno = ELOOP;
            return -1;
        }
        const bool last = i + 1 == parts.size();
        const int flags = last ? (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC) : (O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const int next = ::openat(dirFd, parts[i].c_str(), flags);
        const int e = errno;
        ::close(dirFd);
        if (next < 0) {
            *error = "cannot open " + cur + ": " + std::strerror(e);
            errno = e;
            return -1;
        }
        if (last) {
            return next;
        }
        dirFd = next;
    }
    *error = "cannot open /";
    return -1;
}
}

bool adoptUserMay(const struct stat &st, const Invoker &who, const std::vector<gid_t> &groups, unsigned perm)
{
    if (who.uid == 0) {
        return true;
    }
    if (st.st_uid == who.uid) {
        return ((st.st_mode >> 6) & perm) == perm;
    }
    if (std::find(groups.begin(), groups.end(), st.st_gid) != groups.end()) {
        return ((st.st_mode >> 3) & perm) == perm;
    }
    return (st.st_mode & perm) == perm;
}

bool adoptUserMay(const struct stat &st, const std::vector<unsigned char> &acl, const Invoker &who, const std::vector<gid_t> &groups, unsigned perm)
{
    // system.posix_acl_access: a version word (2), then entries of tag and permissions (two bytes
    // each) and id (four bytes), little endian. The owner's entry is the owner bits of the mode.
    constexpr unsigned kUserObj = 0x01, kUser = 0x02, kGroupObj = 0x04, kGroup = 0x08, kMask = 0x10, kOther = 0x20;
    auto u16 = [&acl](std::size_t at) {
        return static_cast<unsigned>(acl[at]) | (static_cast<unsigned>(acl[at + 1]) << 8);
    };
    const bool readable = acl.size() >= 4 + 8 && (acl.size() - 4) % 8 == 0 && u16(0) == 2 && u16(2) == 0;
    if (who.uid == 0 || st.st_uid == who.uid || !readable) {
        return adoptUserMay(st, who, groups, perm);
    }
    unsigned mask = 7;
    for (std::size_t at = 4; at < acl.size(); at += 8) {
        const unsigned tag = u16(at);
        if ((tag != kUserObj && tag != kUser && tag != kGroupObj && tag != kGroup && tag != kMask && tag != kOther) || u16(at + 2) > 7) {
            return adoptUserMay(st, who, groups, perm); // not a list this code understands
        }
        if (tag == kMask) {
            mask = u16(at + 2);
        }
    }
    // the order of acl(5): the user's own entry, else the entries of the user's groups (any one of
    // them may grant it), else "other"; the mask limits every entry but the owner's and "other"
    bool named = false, inGroup = false, userGrants = false, groupGrants = false, otherGrants = (st.st_mode & perm) == perm;
    for (std::size_t at = 4; at < acl.size(); at += 8) {
        const unsigned tag = u16(at);
        const unsigned entry = u16(at + 2);
        const unsigned id = u16(at + 4) | (u16(at + 6) << 16);
        if (tag == kUser && id == who.uid) {
            named = true;
            userGrants = (entry & mask & perm) == perm;
        } else if ((tag == kGroupObj && std::find(groups.begin(), groups.end(), st.st_gid) != groups.end())
                   || (tag == kGroup && std::find(groups.begin(), groups.end(), static_cast<gid_t>(id)) != groups.end())) {
            inGroup = true;
            groupGrants = groupGrants || (entry & mask & perm) == perm;
        } else if (tag == kOther) {
            otherGrants = (entry & perm) == perm;
        }
    }
    return named ? userGrants : inGroup ? groupGrants : otherGrants;
}

bool adoptOthersMay(const struct stat &st, unsigned perm, bool extendedAcl)
{
    // "others" alone is not everyone: the owning group's members get the group bits instead, and
    // named ACL entries override both.
    return !extendedAcl && (st.st_mode & perm) == perm && ((st.st_mode >> 3) & perm) == perm;
}

std::string adoptSourceRefusal(const struct stat &file, const Invoker &who, const std::vector<gid_t> &groups)
{
    return adoptSourceRefusal(file, {}, who, groups);
}

std::string adoptSourceRefusal(const struct stat &file, const std::vector<unsigned char> &acl, const Invoker &who, const std::vector<gid_t> &groups)
{
    if (!S_ISREG(file.st_mode)) {
        return "the source is not a regular file";
    }
    if (file.st_size > kMaxAdoptBytes) {
        return "the source is larger than 4 GiB";
    }
    // the user's own file, or a root-owned one the user could read anyway; root's private files
    // (/etc/shadow, keys) never get a copy
    if (who.uid == 0 || file.st_uid == who.uid) {
        return {};
    }
    if (file.st_uid == 0 && adoptUserMay(file, acl, who, groups, 4)) {
        return {};
    }
    return file.st_uid == 0 ? "the source belongs to root and you cannot read it" : "the source belongs to another user";
}

AdoptCopyMode adoptCopyMode(bool othersReach, unsigned privateGid)
{
    if (othersReach) {
        return {0755, 0};
    }
    if (privateGid == static_cast<unsigned>(-1)) {
        return {0700, 0};
    }
    return {0750, privateGid};
}

#ifdef SLB_HELPER_TESTING
void setAdoptDirForTesting(const std::string &dir)
{
    g_adoptDir = dir;
}
#endif

int adoptFile(const std::string &src, const std::string &name, const Invoker &who, const slbsafety::FsOps &ops, ItemSpec::Pin *out,
              std::string *destPath, std::string *error)
{
    return adoptFile(src, name, std::string(), who, ops, out, destPath, error);
}

int adoptFile(const std::string &src, const std::string &name, const std::string &expectSha256, const Invoker &who, const slbsafety::FsOps &ops,
              ItemSpec::Pin *out, std::string *destPath, std::string *error)
{
    std::string err;
    auto fail = [&](int code, const std::string &what) {
        if (error) {
            *error = what;
        }
        return code;
    };
    if (!validName(name)) {
        return fail(EINVAL, "invalid copy name");
    }
    if (who.unitUser.empty() || who.unitUser.find('/') != std::string::npos || who.unitUser == "." || who.unitUser == "..") {
        return fail(EINVAL, "invalid user");
    }
    // A2: source. The widget sends the canonical path; anything that resolves elsewhere (a link
    // planted at any component, ".", "..") is refused rather than followed.
    const std::string real = ops.realpath(src);
    if (real.empty()) {
        return fail(ENOENT, "the source does not exist");
    }
    if (real != src) {
        return fail(ELOOP, "the source path contains a symbolic link: " + src + " resolves to " + real);
    }
    const unsigned privateGroup = privateGid(who); // read once: it walks the account database
    for (const slbsafety::Issue &is : slbsafety::checkExecutablePath(real, who.uid, privateGroup, ops)) {
        if (is.verdict == slbsafety::Verdict::Refuse) {
            return fail(EPERM, is.code + " " + is.path + " " + is.detail);
        }
    }
    // A1: directories
    if (!ensureDir(g_adoptDir, &err)) {
        return fail(EPERM, err);
    }
    const std::string dir = g_adoptDir + "/" + who.unitUser;
    if (!ensureDir(dir, &err)) {
        return fail(EPERM, err);
    }
    const std::vector<gid_t> groups = groupsOf(who);
    bool dirsReach = false;
    const int in = openSourceNoFollow(real, who, groups, &dirsReach, &err);
    if (in < 0) {
        const int e = errno ? errno : EIO;
        return fail(e, err);
    }
    struct stat sst{};
    if (::fstat(in, &sst) != 0) {
        const int e = errno;
        ::close(in);
        return fail(e, std::string("cannot check the source: ") + std::strerror(e));
    }
    const std::string refusal = adoptSourceRefusal(sst, accessAclOf(in), who, groups);
    if (!refusal.empty()) {
        ::close(in);
        return fail(!S_ISREG(sst.st_mode) ? EINVAL : sst.st_size > kMaxAdoptBytes ? EFBIG : EACCES, refusal);
    }
    // The copy is never readable by more people than the source.
    const AdoptCopyMode copy = adoptCopyMode(dirsReach && adoptOthersMay(sst, 4, mayHaveAccessAcl(in)), privateGroup);
    const std::string tmp = dir + "/." + name + ".tmp-" + randomHex();
    const int outFd = ::open(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0700);
    if (outFd < 0) {
        const int e = errno;
        ::close(in);
        return fail(e, std::string("cannot create the copy: ") + std::strerror(e));
    }
    std::vector<char> buf(256 * 1024);
    off_t offset = 0;
    bool ok = true;
    int ioErr = 0;
    while (true) {
        const ssize_t n = ::pread(in, buf.data(), buf.size(), offset);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            ok = false;
            ioErr = errno;
            break;
        }
        if (n == 0) {
            break;
        }
        ssize_t written = 0;
        while (written < n) {
            const ssize_t w = ::write(outFd, buf.data() + written, static_cast<std::size_t>(n - written));
            if (w < 0 && errno == EINTR) {
                continue;
            }
            if (w <= 0) {
                ok = false;
                ioErr = w < 0 ? errno : EIO;
                break;
            }
            written += w;
        }
        if (!ok) {
            break;
        }
        offset += n;
    }
    ::close(in);
    if (ok && ::geteuid() == 0 && ::fchown(outFd, 0, static_cast<gid_t>(copy.gid)) != 0) {
        ok = false;
        ioErr = errno;
    }
    if (ok && (::fchmod(outFd, static_cast<mode_t>(copy.mode)) != 0 || ::fsync(outFd) != 0)) {
        ok = false;
        ioErr = errno;
    }
    // A2/A3: the hash of what was copied (the copy is root's from here on), checked against the
    // approved content before the copy replaces anything
    const std::string sha = ok ? slbsafety::sha256File(outFd) : std::string();
    if (ok && sha.empty()) {
        ok = false;
        ioErr = EIO;
    }
    if (ok && !expectSha256.empty() && sha != expectSha256) {
        ::close(outFd);
        ::unlink(tmp.c_str());
        return fail(EPERM, "the source is not the file you approved (it changed since): approve it again before adopting it");
    }
    const std::string dest = dir + "/" + name;
    if (ok && ::rename(tmp.c_str(), dest.c_str()) != 0) {
        ok = false;
        ioErr = errno;
    }
    if (!ok) {
        ::close(outFd);
        ::unlink(tmp.c_str());
        return fail(ioErr ? ioErr : EIO, std::string("cannot write the copy: ") + std::strerror(ioErr ? ioErr : EIO));
    }
    const int dirFd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirFd >= 0) {
        ::fsync(dirFd);
        ::close(dirFd);
    }
    // A3: the destination's fingerprint, taken after the rename (which may change ctime)
    struct stat dst{}, named{};
    const bool same = ::fstat(outFd, &dst) == 0 && ::lstat(dest.c_str(), &named) == 0 && named.st_dev == dst.st_dev && named.st_ino == dst.st_ino;
    ::close(outFd);
    if (!same) {
        return fail(EIO, "cannot read the copy back");
    }
    if (out) {
        out->sha256 = sha;
        out->dev = static_cast<unsigned long long>(dst.st_dev);
        out->ino = static_cast<unsigned long long>(dst.st_ino);
        out->size = static_cast<long long>(dst.st_size);
        out->mtimeNs = nsOf(dst.st_mtim);
        out->ctimeNs = nsOf(dst.st_ctim);
    }
    if (destPath) {
        *destPath = dest;
    }
    return 0;
}

std::string adoptDestination(const std::string &name, const Invoker &who)
{
    if (!validName(name) || who.unitUser.empty() || who.unitUser.find('/') != std::string::npos || who.unitUser == "." || who.unitUser == "..") {
        return {};
    }
    return g_adoptDir + "/" + who.unitUser + "/" + name;
}

int unadoptFile(const std::string &name, const Invoker &who, std::string *error)
{
    auto fail = [&](int code, const std::string &what) {
        if (error) {
            *error = what;
        }
        return code;
    };
    if (!validName(name)) {
        return fail(EINVAL, "invalid copy name");
    }
    if (who.unitUser.empty() || who.unitUser.find('/') != std::string::npos || who.unitUser == "." || who.unitUser == "..") {
        return fail(EINVAL, "invalid user");
    }
    const std::string dir = g_adoptDir + "/" + who.unitUser;
    std::string err;
    if (!trustedDirChain(dir, &err)) {
        return fail(EPERM, err);
    }
    const std::string path = dir + "/" + name;
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        return fail(errno, std::string("no such copy: ") + std::strerror(errno));
    }
    if (!S_ISREG(st.st_mode)) {
        return fail(EINVAL, "not a regular file");
    }
    if (::unlink(path.c_str()) != 0) {
        return fail(errno, std::string("cannot remove the copy: ") + std::strerror(errno));
    }
    return 0;
}
}
