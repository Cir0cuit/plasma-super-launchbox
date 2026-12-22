// SPDX-License-Identifier: GPL-2.0-or-later
//
// See fakefs.h.

#include "fakefs.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace SLB::Test
{
namespace
{
std::vector<std::string> split(const std::string &path)
{
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= path.size()) {
        const std::size_t slash = path.find('/', start);
        const std::size_t end = slash == std::string::npos ? path.size() : slash;
        if (end > start) {
            out.push_back(path.substr(start, end - start));
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    return out;
}

std::string parentOf(const std::string &path)
{
    const std::size_t slash = path.rfind('/');
    if (slash == std::string::npos || slash == 0) {
        return "/";
    }
    return path.substr(0, slash);
}

std::string join(const std::string &dir, const std::string &name)
{
    return dir == "/" ? "/" + name : dir + "/" + name;
}
}

FakeFs::FakeFs()
{
    Node root;
    root.type = Type::Dir;
    root.mode = 0755;
    root.ino = 1;
    m_nodes["/"] = root;
    m_mounts["/"] = Mount{"ext4", false};
}

void FakeFs::add(const std::string &path, Node node)
{
    node.ino = m_nextIno++;
    m_nodes[path] = std::move(node);
}

void FakeFs::addDir(const std::string &path, unsigned uid, unsigned gid, unsigned mode)
{
    add(path, Node{Type::Dir, uid, gid, mode, {}, {}, 0});
}

void FakeFs::addFile(const std::string &path, unsigned uid, unsigned gid, unsigned mode)
{
    add(path, Node{Type::File, uid, gid, mode, {}, {}, 0});
}

void FakeFs::addSymlink(const std::string &path, const std::string &target)
{
    addSymlink(path, target, 0, 0);
}

void FakeFs::addSymlink(const std::string &path, const std::string &target, unsigned uid, unsigned gid)
{
    add(path, Node{Type::Link, uid, gid, 0777, target, {}, 0});
}

void FakeFs::addFifo(const std::string &path, unsigned uid, unsigned gid, unsigned mode)
{
    add(path, Node{Type::Fifo, uid, gid, mode, {}, {}, 0});
}

void FakeFs::addParents(const std::string &path)
{
    const std::vector<std::string> comps = split(path);
    std::string cur = "/";
    for (std::size_t i = 0; i + 1 < comps.size(); ++i) {
        cur = join(cur, comps[i]);
        if (!m_nodes.count(cur)) {
            addDir(cur, 0, 0, 0755);
        }
    }
}

void FakeFs::setAcl(const std::string &path, const std::vector<unsigned char> &blob)
{
    m_nodes[path].acl = blob;
}

void FakeFs::setMode(const std::string &path, unsigned mode)
{
    m_nodes[path].mode = mode;
}

void FakeFs::setOwner(const std::string &path, unsigned uid, unsigned gid)
{
    m_nodes[path].uid = uid;
    m_nodes[path].gid = gid;
}

void FakeFs::addMount(const std::string &mountPoint, const std::string &fsType, bool noexec)
{
    m_mounts[mountPoint] = Mount{fsType, noexec};
}

void FakeFs::failPath(const std::string &path, int err)
{
    m_fail[path] = err;
}

void FakeFs::setRealpath(const std::string &path, const std::string &result)
{
    m_realpathOverride[path] = result;
}

void FakeFs::remove(const std::string &path)
{
    m_nodes.erase(path);
}

std::vector<unsigned char> FakeFs::aclBlob(const std::vector<AclEntry> &entries)
{
    std::vector<unsigned char> out = {2, 0, 0, 0};
    for (const AclEntry &e : entries) {
        out.push_back(static_cast<unsigned char>(e.tag & 0xff));
        out.push_back(static_cast<unsigned char>(e.tag >> 8));
        out.push_back(static_cast<unsigned char>(e.perm & 0xff));
        out.push_back(static_cast<unsigned char>(e.perm >> 8));
        for (int s = 0; s < 32; s += 8) {
            out.push_back(static_cast<unsigned char>((e.id >> s) & 0xff));
        }
    }
    return out;
}

std::vector<unsigned char> FakeFs::aclWith(unsigned userObj, unsigned groupObj, unsigned mask, unsigned other, const std::vector<AclEntry> &named)
{
    std::vector<AclEntry> entries;
    entries.push_back({0x01, static_cast<std::uint16_t>(userObj), 0xffffffffu});
    for (const AclEntry &e : named) {
        if (e.tag == 0x02) {
            entries.push_back(e);
        }
    }
    entries.push_back({0x04, static_cast<std::uint16_t>(groupObj), 0xffffffffu});
    for (const AclEntry &e : named) {
        if (e.tag == 0x08) {
            entries.push_back(e);
        }
    }
    entries.push_back({0x10, static_cast<std::uint16_t>(mask), 0xffffffffu});
    entries.push_back({0x20, static_cast<std::uint16_t>(other), 0xffffffffu});
    return aclBlob(entries);
}

std::string FakeFs::resolve(const std::string &path, bool followLast, int *err) const
{
    if (path.empty() || path.front() != '/') {
        *err = ENOENT;
        return {};
    }
    std::vector<std::string> todo = split(path);
    std::string cur = "/";
    int hops = 0;
    std::size_t i = 0;
    while (i < todo.size()) {
        const std::string comp = todo[i];
        const bool last = i + 1 == todo.size();
        ++i;
        if (comp == ".") {
            continue;
        }
        if (comp == "..") {
            cur = parentOf(cur);
            continue;
        }
        const std::string next = join(cur, comp);
        const auto failed = m_fail.find(next);
        if (failed != m_fail.end()) {
            *err = failed->second;
            return {};
        }
        const auto it = m_nodes.find(next);
        if (it == m_nodes.end()) {
            *err = ENOENT;
            return {};
        }
        if (it->second.type == Type::Link && (!last || followLast)) {
            if (++hops > 40) {
                *err = ELOOP;
                return {};
            }
            const std::string &target = it->second.target;
            std::vector<std::string> rest(todo.begin() + static_cast<std::ptrdiff_t>(i), todo.end());
            std::vector<std::string> expanded = split(target);
            expanded.insert(expanded.end(), rest.begin(), rest.end());
            todo = expanded;
            i = 0;
            if (!target.empty() && target.front() == '/') {
                cur = "/";
            }
            continue;
        }
        if (!last && it->second.type != Type::Dir) {
            *err = ENOTDIR;
            return {};
        }
        cur = next;
    }
    return cur;
}

std::string FakeFs::mountOf(const std::string &canonical) const
{
    std::string best = "/";
    for (const auto &[mp, mount] : m_mounts) {
        (void)mount;
        const bool prefix = mp == "/" || canonical == mp || (canonical.size() > mp.size() && canonical.compare(0, mp.size(), mp) == 0 && canonical[mp.size()] == '/');
        if (prefix && mp.size() > best.size()) {
            best = mp;
        }
    }
    return best;
}

int FakeFs::fillStat(const std::string &canonical, struct stat *st) const
{
    const auto it = m_nodes.find(canonical);
    if (it == m_nodes.end()) {
        errno = ENOENT;
        return -1;
    }
    std::memset(st, 0, sizeof *st);
    const Node &n = it->second;
    switch (n.type) {
    case Type::Dir:
        st->st_mode = S_IFDIR;
        break;
    case Type::File:
        st->st_mode = S_IFREG;
        break;
    case Type::Link:
        st->st_mode = S_IFLNK;
        break;
    case Type::Fifo:
        st->st_mode = S_IFIFO;
        break;
    }
    st->st_mode |= static_cast<mode_t>(n.mode & 07777);
    st->st_uid = n.uid;
    st->st_gid = n.gid;
    st->st_ino = n.ino;
    const std::string mp = mountOf(canonical);
    unsigned long long dev = 1;
    for (const auto &[p, mount] : m_mounts) {
        (void)mount;
        if (p == mp) {
            break;
        }
        ++dev;
    }
    st->st_dev = dev;
    st->st_size = n.type == Type::Link ? static_cast<off_t>(n.target.size()) : 0;
    st->st_nlink = 1;
    return 0;
}

slbsafety::FsOps FakeFs::ops() const
{
    slbsafety::FsOps ops;
    ops.lstat = [this](const std::string &p, struct stat *st) {
        ++m_calls;
        int err = 0;
        const std::string canonical = resolve(p, false, &err);
        if (canonical.empty()) {
            errno = err;
            return -1;
        }
        return fillStat(canonical, st);
    };
    ops.stat = [this](const std::string &p, struct stat *st) {
        ++m_calls;
        int err = 0;
        const std::string canonical = resolve(p, true, &err);
        if (canonical.empty()) {
            errno = err;
            return -1;
        }
        return fillStat(canonical, st);
    };
    ops.realpath = [this](const std::string &p) {
        ++m_calls;
        const auto over = m_realpathOverride.find(p);
        if (over != m_realpathOverride.end()) {
            return over->second;
        }
        int err = 0;
        const std::string canonical = resolve(p, true, &err);
        if (canonical.empty()) {
            errno = err;
        }
        return canonical;
    };
    ops.aclAccess = [this](const std::string &p) {
        ++m_calls;
        int err = 0;
        const std::string canonical = resolve(p, false, &err);
        const auto it = m_nodes.find(canonical);
        return it == m_nodes.end() ? std::vector<unsigned char>() : it->second.acl;
    };
    ops.mountFsType = [this](const std::string &p) {
        ++m_calls;
        int err = 0;
        std::string canonical = resolve(p, true, &err);
        if (canonical.empty()) {
            canonical = p;
        }
        return m_mounts.at(mountOf(canonical)).type;
    };
    ops.mountNoexec = [this](const std::string &p) {
        ++m_calls;
        int err = 0;
        std::string canonical = resolve(p, true, &err);
        if (canonical.empty()) {
            canonical = p;
        }
        return m_mounts.at(mountOf(canonical)).noexec;
    };
    ops.readlink = [this](const std::string &p) {
        ++m_calls;
        int err = 0;
        const std::string canonical = resolve(p, false, &err);
        const auto it = m_nodes.find(canonical);
        if (it == m_nodes.end() || it->second.type != Type::Link) {
            errno = it == m_nodes.end() ? (err ? err : ENOENT) : EINVAL;
            return std::string();
        }
        return it->second.target;
    };
    ops.openRead = [this](const std::string &p) {
        ++m_calls;
        int err = 0;
        const std::string canonical = resolve(p, false, &err);
        const auto it = m_nodes.find(canonical);
        if (canonical.empty() || it == m_nodes.end()) {
            errno = err ? err : ENOENT;
            return -1;
        }
        if (it->second.type == Type::Link) {
            errno = ELOOP;
            return -1;
        }
        if (it->second.type != Type::File) {
            errno = EACCES;
            return -1;
        }
        if (!m_realRoot.empty() && canonical.compare(0, m_realRoot.size() + 1, m_realRoot + "/") == 0) {
            return ::open(canonical.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        }
        return ::memfd_create("fakefs-empty", MFD_CLOEXEC);
    };
    return ops;
}

void FakeFs::setRealRoot(const std::string &prefix)
{
    m_realRoot = prefix;
}
}
