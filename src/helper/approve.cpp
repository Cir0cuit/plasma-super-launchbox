// SPDX-License-Identifier: GPL-2.0-or-later
//
// See approve.h. Implementation choices:
//  * An approval list that does not parse is replaced by the next approval and counts as empty
//    until then (nothing is approved by a damaged file).
//  * The list holds at most slbsudoers::kMaxApprovals entries; a new approval beyond that drops
//    the oldest one.
//  * S45 is reported for the first approval of the same item file (its real path), or of the same
//    item argument when the file is gone; "protection" joins the changed fields when a file of an
//    otherwise matching approval is no longer protected.

#include "approve.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include "elfload.h"
#include "envfilter.h"
#include "sudoers.h"
#include "unituser.h"

namespace slbhelper
{
namespace
{
bool g_passwordless = false;
std::string g_stateDir = slbsudoers::kStateDir;
unsigned g_stateOwner = 0;
bool g_stateRootOwned = true;
unsigned g_protectedOwner = 0; // root; the test helper's own user in its end-to-end tests

constexpr int kMaxScriptLevels = 5; // "#!" lines the kernel follows from one script to the next

// A file only root can change. A network or FUSE file system on the way (S08, a warning for a
// start with a password) is never protected: what it shows as root's can be changed from outside
// this computer, or by the process that serves it.
bool protectedPath(const std::string &path, const slbsafety::FsOps &ops)
{
    if (path.empty()) {
        return false;
    }
    for (const slbsafety::Issue &is : slbsafety::checkRunnerPath(path, g_protectedOwner, static_cast<unsigned>(-1), ops)) {
        if (is.verdict == slbsafety::Verdict::Refuse || is.code == "S08") {
            return false;
        }
    }
    struct stat st{};
    return ops.stat(path, &st) == 0 && (st.st_uid == 0 || st.st_uid == g_protectedOwner);
}

// The working folder and every parent. A sticky folder others may write (/tmp) is not
// protected as the working folder itself (a program that reads files by relative names would read
// what anybody put there); above it, it is like any sticky parent (the folder below must belong to
// root, which the chain check requires). A folder on a network or FUSE file system (S08) is not
// protected, as for a file.
bool protectedFolder(const std::string &path, const slbsafety::FsOps &ops)
{
    const std::string real = ops.realpath(path);
    if (path.empty() || real.empty()) {
        return false;
    }
    for (const slbsafety::Issue &is : slbsafety::checkDirectoryPath(path, g_protectedOwner, static_cast<unsigned>(-1), ops)) {
        if (is.verdict == slbsafety::Verdict::Refuse || is.code == "S08" || is.path == real) {
            return false;
        }
    }
    return true;
}

std::string parentOf(const std::string &path)
{
    const std::size_t slash = path.find_last_of('/');
    return slash == std::string::npos || slash == 0 ? std::string("/") : path.substr(0, slash);
}

// A path the loader may read (elfload.h): an existing folder must be protected as a working
// folder is (no sticky folder others may write), an existing file like a program; a path that does
// not exist yet is protected when nobody but root can create it: the nearest existing folder above
// it is protected, and no part of it is a link (a dangling link names a place someone may create).
bool protectedLocation(const std::string &path, const slbsafety::FsOps &ops)
{
    std::string p = path;
    while (true) {
        struct stat st{};
        if (ops.stat(p, &st) == 0) {
            if (p != path && !S_ISDIR(st.st_mode)) {
                return false;
            }
            return S_ISDIR(st.st_mode) ? protectedFolder(p, ops) : protectedPath(p, ops);
        }
        struct stat lst{};
        if (ops.lstat(p, &lst) == 0 || p == "/" || p.empty()) {
            return false; // a dangling link, or nothing exists at all
        }
        p = parentOf(p);
    }
}

std::string joinUnder(const std::string &folder, const std::string &relative)
{
    if (relative.empty()) {
        return folder;
    }
    return folder == "/" ? "/" + relative : folder + "/" + relative;
}

// What the kernel and the loader read when the ELF file at `real` (open as `fd`) starts: its
// interpreter, its RPATH/RUNPATH folders ($ORIGIN = its own folder; relative ones count from
// `runFolder`, the folder the file really starts in, as the loader takes them) and libraries it
// names by a path (a '/' or a dynamic string token, elfload.h). The first one that is not protected
// becomes d.unprotected; a damaged file or a machine-dependent token ($LIB, $PLATFORM, or any other
// '$') is not readable: never approved.
void checkLoadedBy(int fd, const std::string &real, const std::string &runFolder, ItemDescription &d, const slbsafety::FsOps &ops)
{
    const auto elf = slbsafety::readElfLoadPaths(fd);
    if (!elf || !d.unprotected.empty()) {
        return;
    }
    if (elf->damaged) {
        d.readable = false;
        return;
    }
    auto require = [&d, &ops](const std::string &path) {
        if (d.unprotected.empty() && !protectedLocation(path, ops)) {
            d.unprotected = path;
        }
    };
    auto absolute = [&runFolder](const std::string &p) {
        return !p.empty() && p[0] == '/' ? p : joinUnder(runFolder.empty() ? std::string("/") : runFolder, p);
    };
    if (!elf->interpreter.empty()) {
        require(absolute(elf->interpreter));
    }
    const std::string origin = parentOf(real);
    for (const std::string &entry : elf->searchFolders) {
        const auto expanded = slbsafety::expandOrigin(entry, origin);
        if (!expanded) {
            d.readable = false;
            return;
        }
        const std::string folder = absolute(*expanded);
        require(folder);
        // ld.so searches the folders for this machine's CPU level below it first (glibc 2.33+)
        for (const char *level : {"", "/x86-64-v2", "/x86-64-v3", "/x86-64-v4", "/power9", "/power10", "/z13", "/z14", "/z15", "/z16"}) {
            require(joinUnder(folder, std::string("glibc-hwcaps") + level));
        }
    }
    // a needed name with a '/' or a token is expanded like a folder ($ORIGIN/../lib/libx.so, and
    // "$ORIGIN.so", which glibc expands before it looks for a '/': the file next to the folder)
    for (const std::string &needed : elf->neededPaths) {
        const auto expanded = slbsafety::expandOrigin(needed, origin);
        if (!expanded) {
            d.readable = false;
            return;
        }
        require(absolute(*expanded));
    }
    // audit and filter libraries; which object's $ORIGIN an audit name gets is not modelled, and
    // glibc expands the tokens of an audit name only when it has a '/': any '$' is never approved
    for (const std::string &library : elf->otherLibraries) {
        if (library.find('$') != std::string::npos) {
            d.readable = false;
            return;
        }
        require(absolute(library));
    }
}

std::string baseName(const std::string &path)
{
    const std::size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

// The words a runner gets besides the item: env's NAME=VALUE words go through the rules
// for variables (a dangerous one is never approved, and a path in a value must be protected), env's
// -C folder must be protected like the working folder, and a runner's option word that names a path
// as a whole must be protected (`base` is the folder relative paths count from). Words are never
// taken apart: a path inside a word (--opt=PATH, -IPATH, a ':' list, inline code such as
// "bash -c 'source FILE'") is what the program reads by itself, which an approval cannot cover
// (the approval dialog says so). An unclear reading is never approved.
struct WordChecker {
    ItemDescription &d;
    const slbsafety::FsOps &ops;
    std::string base;

    std::string absolute(const std::string &p) const
    {
        return !p.empty() && p[0] == '/' ? p : joinUnder(base.empty() ? std::string("/") : base, p);
    }
    void requireLocation(const std::string &path, bool folder = false)
    {
        if (d.unprotected.empty() && !protectedLocation(path, ops)) {
            d.unprotected = path;
            d.unprotectedFolder = folder;
        }
    }
    /// Option words: a whole word that is an absolute path, a relative one with a '/', or the plain
    /// name of something that is there (python3 helper.py) names that path; a word starting with
    /// '-' is an option. Code in a word ("print('a/b')") resolves to a place below the protected
    /// folder and passes; only a real path into a folder the user can change is refused.
    void words(const std::vector<std::string> &list)
    {
        for (const std::string &w : list) {
            if (w.empty() || w[0] == '-') {
                continue;
            }
            const std::string p = absolute(w);
            struct stat st{};
            if (w.find('/') != std::string::npos || ops.lstat(p, &st) == 0) {
                requireLocation(p);
            }
        }
    }
    void assignments(const std::vector<std::string> &list)
    {
        for (const std::string &a : list) {
            const std::size_t eq = a.find('=');
            const std::string name = a.substr(0, eq);
            const std::string value = a.substr(eq + 1);
            if (name.empty() || slbsafety::isDangerousEntry(name, value)) {
                if (std::find(d.dangerous.begin(), d.dangerous.end(), name) == d.dangerous.end()) {
                    d.dangerous.push_back(name.empty() ? std::string("=") : name);
                }
            }
            std::size_t start = 0;
            while (start <= value.size()) {
                const std::size_t colon = value.find(':', start);
                const std::string part = value.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
                if (part.find('/') != std::string::npos) {
                    requireLocation(absolute(part));
                }
                if (colon == std::string::npos) {
                    break;
                }
                start = colon + 1;
            }
        }
    }
    void folders(const std::vector<std::string> &list)
    {
        for (const std::string &f : list) {
            base = absolute(f); // later relative names count from there
            requireLocation(base, true);
        }
    }
};

// A program env starts by name: the first executable file of that name in the root PATH, as
// shebangTarget resolves it.
std::string resolveInRootPath(const std::string &name, const std::string &base, const slbsafety::FsOps &ops)
{
    if (name.find('/') != std::string::npos) {
        return name[0] == '/' ? name : joinUnder(base.empty() ? std::string("/") : base, name);
    }
    const std::string path = slbsafety::kRootPath;
    std::size_t start = 0;
    while (start <= path.size()) {
        const std::size_t colon = path.find(':', start);
        const std::string dir = path.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
        struct stat st{};
        const std::string candidate = dir + "/" + name;
        if (!dir.empty() && ops.stat(candidate, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0) {
            return candidate;
        }
        if (colon == std::string::npos) {
            break;
        }
        start = colon + 1;
    }
    return name;
}

std::string randomId()
{
    unsigned char bytes[8] = {};
    std::size_t got = 0;
    while (got < sizeof bytes) {
        const ssize_t n = ::getrandom(bytes + got, sizeof bytes - got, 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        got += static_cast<std::size_t>(n);
    }
    static const char hex[] = "0123456789abcdef";
    std::string out;
    for (const unsigned char b : bytes) {
        out += hex[b >> 4];
        out += hex[b & 0xf];
    }
    return out;
}

// The user's private group (named like the user, no other members): the approvals file may then
// be readable by that group; nullopt when the primary group is shared or unknown.
std::optional<unsigned> privateGroupOf(const Invoker &who)
{
    const unsigned gid = slbsafety::privateGroup(who.name, who.uid, who.gid);
    if (gid == static_cast<unsigned>(-1)) {
        return std::nullopt;
    }
    return gid;
}

int writeList(const std::vector<slbsudoers::Approval> &list, const Invoker &who, std::string *error)
{
    return slbsudoers::writeFileForReader(g_stateDir, slbsudoers::approvalsFileName(who.uid), slbsudoers::approvalsText(list), g_stateRootOwned,
                                          who.uid, privateGroupOf(who), error);
}
}

constexpr int kLockWaitMs = 10000; // the lock is held only for one rewrite of the list

void setPasswordless(bool on)
{
    g_passwordless = on;
}

bool passwordless()
{
    return g_passwordless;
}

void setSudoStateDir(const std::string &dir, unsigned owner, bool rootOwned)
{
    g_stateDir = dir;
    g_stateOwner = owner;
    g_stateRootOwned = rootOwned;
}

std::string sudoStateDir()
{
    return g_stateDir;
}

#ifdef SLB_HELPER_TESTING
void setProtectedOwnerForTesting(unsigned uid)
{
    g_protectedOwner = uid;
}
#endif

slbsudoers::SudoMode currentSudoMode(const Invoker &who)
{
    return slbsudoers::readMode(g_stateDir, who.uid, g_stateOwner);
}

std::vector<std::string> approvalEnv(const std::vector<std::string> &requested, bool allowDangerous)
{
    return slbsudoers::approvalEnv(requested, allowDangerous);
}

std::vector<std::string> approvalLimits(const ItemSpec &spec)
{
    std::vector<std::string> out;
    if (spec.nice) {
        out.push_back("nice=" + std::to_string(*spec.nice));
    }
    if (spec.ioClass) {
        out.push_back("ioclass=" + std::to_string(*spec.ioClass));
    }
    if (spec.ioPrio) {
        out.push_back("ioprio=" + std::to_string(*spec.ioPrio));
    }
    if (spec.cpuQuotaPercent) {
        out.push_back("cpuquota=" + std::to_string(*spec.cpuQuotaPercent));
    }
    if (spec.memoryMax) {
        out.push_back("memorymax=" + std::to_string(*spec.memoryMax));
    }
    if (spec.memoryHigh) {
        out.push_back("memoryhigh=" + std::to_string(*spec.memoryHigh));
    }
    if (spec.cpuWeight) {
        out.push_back("cpuweight=" + std::to_string(*spec.cpuWeight));
    }
    return out;
}

ItemDescription describeItem(const ItemArgs &args, const ItemSpec &spec, bool terminal, const slbsafety::FsOps &ops)
{
    ItemDescription d;
    slbsudoers::Approval &r = d.record;
    const std::string &program = args.argv[0];
    const std::string &itemPath = args.argv[static_cast<std::size_t>(args.itemArgIndex)];
    r.name = spec.description;
    r.argv = args.argv;
    r.itemArgIndex = args.itemArgIndex;
    r.program = ops.realpath(program);
    r.file = ops.realpath(itemPath);
    const std::string realCwd = ops.realpath(spec.cwd);
    r.cwd = realCwd.empty() ? spec.cwd : realCwd;
    r.env = approvalEnv(spec.env, spec.allowDangerousEnv);
    r.gui = args.gui;
    r.dangerousEnv = spec.allowDangerousEnv;
    r.terminal = terminal;
    r.limits = approvalLimits(spec);
    if (spec.allowDangerousEnv) {
        // what passes only because of the flag: never approved
        const std::vector<std::string> safe = approvalEnv(spec.env, false);
        for (const std::string &e : r.env) {
            if (std::find(safe.begin(), safe.end(), e) == safe.end()) {
                d.dangerous.push_back(e.substr(0, e.find('=')));
            }
        }
    }

    auto require = [&d, &ops](const std::string &path) {
        if (d.unprotected.empty() && !protectedPath(path, ops)) {
            d.unprotected = path;
        }
    };
    // The folder each file really starts in, which relative library folders count from:
    // argv[0] starts in the working folder; with env as argv[0], env's -C folders apply to the
    // program env starts (and to the item when it is that program or that program's file)
    const bool argvEnv = baseName(program) == "env" || baseName(r.program) == "env";
    std::optional<slbsafety::EnvArguments> envArgs;
    std::string envRunFolder = r.cwd;
    if (argvEnv) {
        envArgs = slbsafety::parseEnvArguments(std::vector<std::string>(args.argv.begin() + 1, args.argv.end()));
        if (envArgs->folders.size() > 1) {
            d.readable = false; // GNU env keeps only the last -C; not modelled, so not approvable
        }
        if (!envArgs->unclear && !envArgs->split) {
            for (const std::string &f : envArgs->folders) {
                envRunFolder = !f.empty() && f[0] == '/' ? f : joinUnder(envRunFolder.empty() ? std::string("/") : envRunFolder, f);
            }
        }
    }
    const std::string itemFolder = args.itemArgIndex == 0 ? r.cwd : envRunFolder;
    std::vector<std::pair<std::string, std::string>> runnerFolders; // each runner's real path and the folder it starts in
    require(program);
    require(itemPath);
    // the item file is opened only when protected (its content cannot change before the start),
    // only as a regular file (never a FIFO or a device), never as a terminal, and up to a size
    struct stat pre{};
    const bool canOpen = d.unprotected.empty() && !r.file.empty() && ops.stat(r.file, &pre) == 0 && S_ISREG(pre.st_mode)
        && static_cast<long long>(pre.st_size) <= kMaxHashedSize;
    const int fd = canOpen ? ::open(r.file.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC) : -1;
    struct stat st{};
    if (fd < 0 || ::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || static_cast<long long>(st.st_size) > kMaxHashedSize) {
        d.readable = false;
    } else {
        r.sha256 = slbsafety::sha256File(fd);
        if (const auto sb = slbsafety::shebangTarget(fd, slbsafety::kRootPath, ops); sb && !sb->interpreter.empty()) {
            const std::string interp = ops.realpath(sb->interpreter);
            r.runners.push_back(interp.empty() ? sb->interpreter : interp);
            runnerFolders.emplace_back(r.runners.back(), itemFolder); // the kernel starts it where the item starts
            require(sb->interpreter);
            // what the line hands on: env's variables and -C folder, and paths in the options
            WordChecker words{d, ops, itemFolder};
            words.assignments(sb->envAssignments);
            if (sb->envFolders.size() > 1) {
                d.readable = false; // several -C on the line: env keeps only the last; not modelled
            }
            words.folders(sb->envFolders);
            if (sb->unclear) {
                // env reads the line in a way not modelled (quotes, escapes, ${VAR}, an unknown
                // option): what it runs is unknown, so the item is not readable
                d.readable = false;
                if (!sb->program.empty()) {
                    const std::string prog = ops.realpath(sb->program);
                    r.runners.push_back(prog.empty() ? sb->program : prog);
                } else {
                    r.runners.push_back("?");
                }
            } else if (!sb->program.empty()) {
                const std::string prog = ops.realpath(sb->program);
                r.runners.push_back(prog.empty() ? sb->program : prog);
                runnerFolders.emplace_back(r.runners.back(), words.base); // after the line's -C folders
                require(sb->program);
            } else if (!sb->programFound) {
                r.runners.push_back("?");
                if (d.unprotected.empty()) {
                    d.unprotected = sb->interpreter;
                }
            }
            words.words(sb->options);
        }
    }
    if (fd >= 0) {
        if (!r.sha256.empty()) {
            checkLoadedBy(fd, r.file, itemFolder, d, ops);
        }
        ::close(fd);
    }
    if (r.sha256.empty()) {
        d.readable = false;
    }
    // what argv[0] gets besides the item: the words before it (a runner's options), and when it is
    // env, its variables, -C folder and the program it starts (which runs as root too)
    std::vector<std::pair<std::string, std::string>> alsoRuns; // real path, the folder it starts in
    {
        WordChecker words{d, ops, r.cwd};
        const std::size_t item = static_cast<std::size_t>(args.itemArgIndex);
        if (argvEnv) {
            const slbsafety::EnvArguments &e = *envArgs;
            if (e.unclear || e.split) {
                d.readable = false; // -S would move the item to another word
            } else {
                words.assignments(e.assignments);
                words.folders(e.folders);
                const std::size_t at = e.program + 1; // its index in argv
                if (e.program >= e.words.size() || (item > 0 && at > item)) {
                    if (item > 0) {
                        d.readable = false; // the item is one of env's own words
                    }
                } else if (at != item) {
                    const std::string runner = resolveInRootPath(args.argv[at], words.base, ops);
                    require(runner);
                    const std::string real = ops.realpath(runner);
                    alsoRuns.emplace_back(real.empty() ? runner : real, words.base); // after env's -C folders
                    if (at < item) {
                        words.words(std::vector<std::string>(args.argv.begin() + static_cast<std::ptrdiff_t>(at) + 1,
                                                             args.argv.begin() + static_cast<std::ptrdiff_t>(item)));
                    }
                }
            }
        } else if (item > 1) {
            words.words(std::vector<std::string>(args.argv.begin() + 1, args.argv.begin() + static_cast<std::ptrdiff_t>(item)));
        }
    }
    // the program and the runners are protected (only root can change them), but what they load
    // may not be: the same check for each (the item file was checked above)
    // (each in the folder it starts in: a relative RUNPATH counts from there)
    // A program or runner that is a script itself is started through the interpreter of its own
    // "#!" line (and the program env starts there), which run as root as well: they must be
    // protected like the item's, and what they are given and load counts the same way, level by
    // level as far as the kernel follows such lines. They are checked here, not recorded.
    struct Started {
        std::string path, folder;
        int level;
    };
    std::vector<Started> all{{r.program, r.cwd, 0}};
    for (const auto *list : {&runnerFolders, &alsoRuns}) {
        for (const auto &[path, folder] : *list) {
            all.push_back({path, folder, 0});
        }
    }
    std::vector<std::pair<std::string, std::string>> loaded{{r.file, itemFolder}};
    for (std::size_t k = 0; k < all.size(); ++k) {
        const Started s = all[k]; // a copy: the list grows below
        const std::string &path = s.path;
        const std::string &folder = s.folder;
        if (!d.unprotected.empty() || !d.readable || path.empty() || path == "?" || path[0] != '/'
            || std::find(loaded.begin(), loaded.end(), std::make_pair(path, folder)) != loaded.end()) {
            continue;
        }
        loaded.emplace_back(path, folder);
        struct stat pst{};
        if (ops.stat(path, &pst) != 0 || !S_ISREG(pst.st_mode)) {
            continue; // not a file that runs (the protection check above decided about it)
        }
        const int pfd = ops.openRead ? ops.openRead(path) : ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (pfd < 0) {
            d.readable = false;
            continue;
        }
        checkLoadedBy(pfd, path, folder, d, ops);
        const auto sb = slbsafety::shebangTarget(pfd, slbsafety::kRootPath, ops);
        ::close(pfd);
        if (!sb || sb->interpreter.empty()) {
            continue;
        }
        if (s.level >= kMaxScriptLevels) {
            d.readable = false; // deeper than the kernel follows: it would not start
            d.unreadableFile = path;
            d.unreadableReason = "too-many-scripts";
            continue;
        }
        require(sb->interpreter);
        const std::string interp = ops.realpath(sb->interpreter);
        all.push_back({interp.empty() ? sb->interpreter : interp, folder, s.level + 1});
        WordChecker words{d, ops, folder};
        words.assignments(sb->envAssignments);
        words.folders(sb->envFolders);
        if (sb->unclear || sb->envFolders.size() > 1) {
            d.readable = false; // as for the item's own line: what env runs is unknown
            d.unreadableFile = path;
            d.unreadableReason = "unclear-script";
        } else if (!sb->program.empty()) {
            require(sb->program);
            const std::string prog = ops.realpath(sb->program);
            all.push_back({prog.empty() ? sb->program : prog, words.base, s.level + 1});
        } else if (!sb->programFound && d.unprotected.empty()) {
            d.unprotected = sb->interpreter;
        }
        words.words(sb->options);
    }
    struct stat cwdSt{};
    if (d.unprotected.empty() && ops.stat(spec.cwd, &cwdSt) == 0 && S_ISDIR(cwdSt.st_mode) && !protectedFolder(spec.cwd, ops)) {
        d.unprotected = spec.cwd;
        d.unprotectedFolder = true;
    }
    return d;
}

std::vector<std::string> envDifferences(const std::vector<std::string> &approved, const std::vector<std::string> &now)
{
    return slbsudoers::envDifferences(approved, now);
}

RunVerdict checkApproved(const ItemArgs &args, const ItemSpec &spec, bool terminal, const Invoker &who, const slbsafety::FsOps &ops)
{
    RunVerdict v;
    const std::string &itemPath = args.argv[static_cast<std::size_t>(args.itemArgIndex)];
    const ItemDescription now = describeItem(args, spec, terminal, ops);
    const std::vector<slbsudoers::Approval> list = slbsudoers::readApprovals(g_stateDir, who.uid, g_stateOwner);
    const bool sound = now.unprotected.empty() && now.readable && now.dangerous.empty();
    // the same decision the widget predicts before it starts anything
    const slbsudoers::ApprovalVerdict m = slbsudoers::matchApprovals(list, now.record, itemPath, sound);
    v.allowed = m.allowed;
    v.code = m.code;
    v.args = m.args;
    if (v.allowed) {
        v.cwd = now.record.cwd;
    }
    return v;
}

std::optional<std::string> recordApproval(slbsudoers::Approval record, const Invoker &who, std::string *error)
{
    if (!slbsudoers::ensureDirectory(g_stateDir, 0755, g_stateRootOwned, error)) {
        return std::nullopt;
    }
    const slbsudoers::ApprovalsLock lock(g_stateDir, who.uid, g_stateRootOwned, kLockWaitMs);
    if (!lock.ok()) {
        *error = "cannot lock the list of approved programs in " + g_stateDir + ": " + std::strerror(lock.error());
        return std::nullopt;
    }
    std::vector<slbsudoers::Approval> list = slbsudoers::readApprovals(g_stateDir, who.uid, g_stateOwner);
    list.erase(std::remove_if(list.begin(), list.end(),
                              [&record](const slbsudoers::Approval &a) {
                                  return a.key == record.key;
                              }),
               list.end());
    while (list.size() >= slbsudoers::kMaxApprovals) {
        list.erase(std::min_element(list.begin(), list.end(), [](const slbsudoers::Approval &a, const slbsudoers::Approval &b) {
            return a.approvedSec < b.approvedSec;
        }));
    }
    std::string id;
    do {
        id = randomId();
    } while (std::any_of(list.begin(), list.end(), [&id](const slbsudoers::Approval &a) {
        return a.id == id;
    }));
    record.id = id;
    record.approvedSec = static_cast<long long>(::time(nullptr));
    list.push_back(std::move(record));
    if (writeList(list, who, error) != slbsudoers::kExitOk) {
        return std::nullopt;
    }
    return id;
}

int removeApprovals(const std::string &which, const Invoker &who, std::string *error)
{
    struct stat st{};
    if (::lstat(g_stateDir.c_str(), &st) != 0) {
        return 0; // nothing was ever approved
    }
    const slbsudoers::ApprovalsLock lock(g_stateDir, who.uid, g_stateRootOwned, kLockWaitMs);
    if (!lock.ok()) {
        *error = "cannot lock the list of approved programs in " + g_stateDir + ": " + std::strerror(lock.error());
        return -1;
    }
    bool missing = false;
    const auto text = slbsudoers::readProtectedFile(g_stateDir, slbsudoers::approvalsFileName(who.uid), g_stateOwner, slbsudoers::kMaxApprovalsFile,
                                                    &missing);
    if (!text) {
        if (missing) {
            return 0;
        }
        *error = "the list of approved programs is not a protected file";
        return -1;
    }
    const auto parsed = slbsudoers::parseApprovals(*text);
    std::vector<slbsudoers::Approval> list = parsed.value_or(std::vector<slbsudoers::Approval>());
    const std::size_t before = list.size();
    if (which == "all") {
        list.clear();
    } else {
        list.erase(std::remove_if(list.begin(), list.end(),
                                  [&which](const slbsudoers::Approval &a) {
                                      return a.id == which;
                                  }),
                   list.end());
    }
    if (parsed && list.size() == before) {
        return 0; // nothing to remove: the list stays as it is (a list that does not parse is replaced)
    }
    if (writeList(list, who, error) != slbsudoers::kExitOk) {
        return -1;
    }
    return static_cast<int>(before - list.size());
}
}
