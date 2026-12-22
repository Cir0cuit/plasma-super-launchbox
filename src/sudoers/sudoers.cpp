// SPDX-License-Identifier: GPL-2.0-or-later
//
// See sudoers.h. The order of an install:
//   0. helper kind: the helper path must be plain (8) and the helper protected (10);
//   1. sudo's main file: the first of Config::sudoersFiles that exists (9 when none), read, and it
//      must include the rules directory (4 otherwise: the tool never edits the main file);
//   2. visudo: the first candidate that is an executable regular file (owned by root, not writable
//      by group or others) (5 when none);
//   3. the rules directory and the status directory exist or are created (0750 / 0755), are real
//      directories, owned by root and not writable by group or others (8 otherwise);
//   4. a file of the rule's name that exists must carry our marker of the same kind and uid (7);
//   5. the rule file is written next to its final name under a name with a dot (sudo skips it),
//      mode 0440 root:root, synced, checked with `visudo -c -f <temporary file>` (6 when rejected)
//      and renamed into place;
//   6. the status file is written the same way (0644); when that fails the rule file is removed
//      again, so the widget never misses a rule the tool wrote.
// A remove deletes the rule file only when it carries our marker (7 otherwise; a missing file is
// fine), then the status file, and for the helper kind the user's mode and approvals files. A
// failure in between leaves a status file without a rule: the page still shows the rule as set up
// by Super Launchbox and offers Remove again, which then succeeds. A mode request writes only the
// mode file (sudo-mode-<uid>, 0644) into the status directory; it needs neither sudo nor the rule.
//
// visudo runs with a fixed environment (PATH of system directories, LC_ALL=C), standard input
// from /dev/null and its output collected (first 2 KiB) for the message.
//
// find-outside-rules (read-only): sudo's main file and every file of the rules directory sudo reads
// (no '.', not ending in '~'; at most 256, links and non-regular entries skipped), each read with
// readRegularFileAt; a rule line that names the user (name, #uid, one of its groups, or ALL) and
// lets it run ALL, the helper or its passwordless copy without a password becomes an entry, one per
// file and kind, at most 16. An entry is removable when its file lies in the rules directory, has a
// name remove-outside-* accepts, belongs to root, is writable by nobody else, has one name and at
// most 64 KiB, sudo reads the directory, and recogniseOutsideRule finds exactly that one rule. Our
// own marked files of this uid are entries with "ours" (removed with remove-helper /
// remove-account); those of other uids are skipped. Nothing from the files but their names and
// fixed words is printed.
// remove-outside-<kind>-rule <name>: the same checks, then visudo -c -f <main file> (13 when sudo's
// settings fail already), the backup directory (0700) and its lock, the copy of the bytes read
// (0600, <name>-<UTC time>Z, never replacing one), the file renamed to a hidden name sudo skips
// (same device and inode as read, else put back: 11), visudo again: 0 → the hidden file goes;
// otherwise it is renamed back and the copy removed (12). Signals that end or stop the tool are
// held off from the lock on.
// install-stop-rule: polkit installed (14), its rules folder present, never created (14), owned by
// root or polkitd and not writable by others (15); a file of that name must carry the marker (7);
// then the rule (0644) and its status file (0644; when that fails the rule goes again).
// remove-stop-rule: the file only when it carries the marker (7), then the status file always.

#include "sudoers.h"

#include "pathcheck.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <dirent.h>
#include <fnmatch.h>
#include <glob.h>
#include <regex.h>
#include <sys/file.h>
#include <sys/random.h>
#include <unistd.h>

namespace slbsudoers
{
namespace
{
constexpr std::size_t kMaxSudoersFile = 1024 * 1024;
constexpr std::size_t kMaxRuleFile = 64 * 1024;
constexpr std::size_t kMaxVisudoOutput = 2048;

std::string trim(const std::string &s)
{
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) {
        return {};
    }
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::vector<std::string> lines(const std::string &text)
{
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= text.size()) {
        const auto nl = text.find('\n', start);
        if (nl == std::string::npos) {
            if (start < text.size()) {
                out.push_back(text.substr(start));
            }
            break;
        }
        out.push_back(text.substr(start, nl - start));
        start = nl + 1;
    }
    return out;
}

std::string withoutTrailingSlash(std::string path)
{
    while (path.size() > 1 && path.back() == '/') {
        path.pop_back();
    }
    return path;
}

std::string errnoText(const std::string &what)
{
    return what + ": " + std::strerror(errno);
}

/// Reads at most `limit` bytes of a regular file (no symlink). nullopt with *error otherwise.
std::optional<std::string> readSmallFile(const std::string &path, std::size_t limit, std::string *error)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        *error = errnoText("open " + path);
        return std::nullopt;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        *error = path + " is not a regular file";
        ::close(fd);
        return std::nullopt;
    }
    std::string out;
    char buf[4096];
    while (out.size() < limit) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            *error = errnoText("read " + path);
            ::close(fd);
            return std::nullopt;
        }
        if (n == 0) {
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    if (out.size() > limit) {
        out.resize(limit);
    }
    return out;
}

bool writeAll(int fd, const std::string &data)
{
    std::size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = ::write(fd, data.data() + done, data.size() - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    return true;
}

/// A directory the tool writes into: created with `mode` when missing; otherwise it must be a real
/// directory, owned by root (by the caller in tests) and not writable by group or others.
bool ensureDir(const std::string &path, mode_t mode, bool rootOwned, std::string *error)
{
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        if (errno != ENOENT) {
            *error = errnoText("lstat " + path);
            return false;
        }
        if (::mkdir(path.c_str(), mode) != 0 && errno != EEXIST) {
            *error = errnoText("mkdir " + path);
            return false;
        }
        if (::chmod(path.c_str(), mode) != 0) {
            *error = errnoText("chmod " + path);
            return false;
        }
        if (::lstat(path.c_str(), &st) != 0) {
            *error = errnoText("lstat " + path);
            return false;
        }
    }
    const uid_t owner = rootOwned ? 0 : ::geteuid();
    if (!S_ISDIR(st.st_mode) || st.st_uid != owner || (st.st_mode & 022) != 0) {
        *error = path + " is not a directory of " + (rootOwned ? std::string("root") : std::string("this user"))
            + " that only its owner can change";
        return false;
    }
    return true;
}

/// Writes `content` to dir/name through a temporary file in the same directory whose name contains
/// a dot. `validate` (optional) sees the finished temporary file before the rename; its false
/// removes the file and returns kExitInvalid. Returns kExitOk or kExitFailed / kExitInvalid.
int writeAtomically(const std::string &dir, const std::string &name, const std::string &content, mode_t mode, bool rootOwned,
                    const std::function<bool(const std::string &tmp, std::string *error)> &validate, std::string *error,
                    const std::function<void(int fd)> &adjust = {})
{
    std::string tmp = dir + "/.slb-" + name + "-XXXXXX";
    std::vector<char> buf(tmp.begin(), tmp.end());
    buf.push_back('\0');
    const int fd = ::mkostemp(buf.data(), O_CLOEXEC);
    if (fd < 0) {
        *error = errnoText("create a file in " + dir);
        return kExitFailed;
    }
    tmp.assign(buf.data());
    auto fail = [&](const std::string &what) {
        *error = errnoText(what);
        ::close(fd);
        ::unlink(tmp.c_str());
        return kExitFailed;
    };
    if (!writeAll(fd, content)) {
        return fail("write " + tmp);
    }
    if (::fchmod(fd, mode) != 0) {
        return fail("chmod " + tmp);
    }
    if (rootOwned && ::fchown(fd, 0, 0) != 0) {
        return fail("chown " + tmp);
    }
    if (adjust) {
        adjust(fd);
    }
    if (::fsync(fd) != 0) {
        return fail("fsync " + tmp);
    }
    if (::close(fd) != 0) {
        *error = errnoText("close " + tmp);
        ::unlink(tmp.c_str());
        return kExitFailed;
    }
    if (validate && !validate(tmp, error)) {
        ::unlink(tmp.c_str());
        return kExitInvalid;
    }
    const std::string target = dir + "/" + name;
    if (::rename(tmp.c_str(), target.c_str()) != 0) {
        *error = errnoText("rename to " + target);
        ::unlink(tmp.c_str());
        return kExitFailed;
    }
    const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
    return kExitOk;
}

bool usableVisudo(const std::string &path, bool rootOwned)
{
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0) {
        return false;
    }
    return !rootOwned || (st.st_uid == 0 && (st.st_mode & 022) == 0);
}

/// `visudo -c -f file` with a fixed environment. Returns its exit status (-1 when it could not run)
/// and its output (first kMaxVisudoOutput bytes).
int runVisudo(const std::string &visudo, const std::string &file, std::string *output)
{
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) {
        *output = errnoText("pipe");
        return -1;
    }
    const pid_t pid = ::fork();
    if (pid < 0) {
        *output = errnoText("fork");
        ::close(fds[0]);
        ::close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull < 0 || ::dup2(devnull, 0) < 0 || ::dup2(fds[1], 1) < 0 || ::dup2(fds[1], 2) < 0) {
            ::_exit(127);
        }
        const char *const argv[] = {visudo.c_str(), "-c", "-f", file.c_str(), nullptr};
        const char *const envp[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", nullptr};
        ::execve(visudo.c_str(), const_cast<char *const *>(argv), const_cast<char *const *>(envp));
        ::_exit(127);
    }
    ::close(fds[1]);
    char buf[512];
    for (;;) {
        const ssize_t n = ::read(fds[0], buf, sizeof buf);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        if (output->size() < kMaxVisudoOutput) {
            output->append(buf, std::min(static_cast<std::size_t>(n), kMaxVisudoOutput - output->size()));
        }
    }
    ::close(fds[0]);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::string jsonString(const std::string &s)
{
    std::string out = "\"";
    for (const char c : s) {
        switch (c) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                static const char hex[] = "0123456789abcdef";
                out += "\\u00";
                out += hex[(c >> 4) & 0xf];
                out += hex[c & 0xf];
            } else {
                out += c;
            }
        }
    }
    return out + "\"";
}

bool runasIsRoot(const std::string &runas)
{
    const std::string users = runas.substr(0, runas.find(':'));
    std::size_t start = 0;
    while (start <= users.size()) {
        auto comma = users.find(',', start);
        if (comma == std::string::npos) {
            comma = users.size();
        }
        const std::string u = trim(users.substr(start, comma - start));
        if (u == "ALL" || u == "root" || u == "#0") {
            return true;
        }
        start = comma + 1;
    }
    return false;
}

/// A run-as list that does not name root (runasIsRoot) may still include it through a Runas_Alias
/// (not expanded here), a group or a netgroup.
bool runasMayBeRoot(const std::string &runas)
{
    const std::string users = runas.substr(0, runas.find(':'));
    std::size_t start = 0;
    while (start <= users.size()) {
        auto comma = users.find(',', start);
        if (comma == std::string::npos) {
            comma = users.size();
        }
        const std::string u = trim(users.substr(start, comma - start));
        if (!u.empty() && (u[0] == '%' || u[0] == '+')) {
            return true;
        }
        if (!u.empty() && u[0] >= 'A' && u[0] <= 'Z' && u.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == std::string::npos) {
            return true; // an alias name
        }
        start = comma + 1;
    }
    return false;
}

bool startsWithWord(const std::string &s, const char *word)
{
    const std::size_t n = std::strlen(word);
    return s.compare(0, n, word) == 0;
}
}

bool ensureDirectory(const std::string &path, unsigned mode, bool rootOwned, std::string *error)
{
    return ensureDir(path, static_cast<mode_t>(mode), rootOwned, error);
}

int writeFileAtomically(const std::string &dir, const std::string &name, const std::string &content, unsigned mode, bool rootOwned,
                        std::string *error)
{
    return writeAtomically(dir, name, content, static_cast<mode_t>(mode), rootOwned, {}, error);
}

int writeFileForReader(const std::string &dir, const std::string &name, const std::string &content, bool rootOwned, unsigned readerUid,
                       std::optional<unsigned> privateGid, std::string *error)
{
    return writeAtomically(dir, name, content, 0600, rootOwned, {}, error, [readerUid, privateGid](int fd) {
        // the user's private group, readable by nobody else
        if (privateGid && ::fchown(fd, static_cast<uid_t>(-1), static_cast<gid_t>(*privateGid)) == 0 && ::fchmod(fd, 0640) == 0) {
            return;
        }
        // else a POSIX ACL entry for the user alone (system.posix_acl_access, version 2, little
        // endian): owner rw, the user r, owning group none, mask r, others none
        struct Entry {
            std::uint16_t tag, perm;
            std::uint32_t id;
        };
        const Entry entries[] = {{0x01, 6, 0xffffffffU}, {0x02, 4, readerUid}, {0x04, 0, 0xffffffffU}, {0x10, 4, 0xffffffffU}, {0x20, 0, 0xffffffffU}};
        std::vector<unsigned char> blob = {2, 0, 0, 0};
        for (const Entry &e : entries) {
            for (int i = 0; i < 2; ++i) {
                blob.push_back(static_cast<unsigned char>((e.tag >> (8 * i)) & 0xff));
            }
            for (int i = 0; i < 2; ++i) {
                blob.push_back(static_cast<unsigned char>((e.perm >> (8 * i)) & 0xff));
            }
            for (int i = 0; i < 4; ++i) {
                blob.push_back(static_cast<unsigned char>((e.id >> (8 * i)) & 0xff));
            }
        }
        if (::fsetxattr(fd, "system.posix_acl_access", blob.data(), blob.size(), 0) != 0) {
            ::fchmod(fd, 0600); // no ACLs here: only root reads it (the widget then shows no list)
        }
    });
}

const char *kindName(Kind kind)
{
    return kind == Kind::Helper ? "helper" : "account";
}

std::optional<Kind> kindFromName(const std::string &name)
{
    if (name == "helper") {
        return Kind::Helper;
    }
    if (name == "account") {
        return Kind::Account;
    }
    return std::nullopt;
}

const char *coversName(Covers covers)
{
    switch (covers) {
    case Covers::All:
        return "all";
    case Covers::MainHelper:
        return "main-helper";
    case Covers::Helper:
        break;
    }
    return "helper";
}

std::optional<Covers> coversFromName(const std::string &name)
{
    for (const Covers c : {Covers::All, Covers::MainHelper, Covers::Helper}) {
        if (name == coversName(c)) {
            return c;
        }
    }
    return std::nullopt;
}

std::string requestWord(const Request &request)
{
    switch (request.action) {
    case Action::Mode:
        return std::string("mode-") + modeWord(request.mode);
    case Action::StopRuleInstall:
        return "install-stop-rule";
    case Action::StopRuleRemove:
        return "remove-stop-rule";
    case Action::FindOutside:
        return "find-outside-rules";
    case Action::RemoveOutside:
        // the rule for the whole account is "account" here, as in install-account
        return std::string("remove-outside-") + (request.covers == Covers::All ? "account" : coversName(request.covers)) + "-rule";
    case Action::Install:
    case Action::Remove:
        break;
    }
    return std::string(request.action == Action::Install ? "install-" : "remove-") + kindName(request.kind);
}

bool validOutsideName(const std::string &name)
{
    if (name.empty() || name.size() > 64 || name[0] == '-' || name.rfind("90-superlaunchbox-", 0) == 0) {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '-';
    });
}

std::optional<Request> parseArguments(int argc, const char *const *argv, std::string *error)
{
    if (argc < 2 || !argv || !argv[1]) {
        *error = "expected a request: install-helper, remove-helper, install-account, remove-account, mode-approved, mode-any, "
                 "install-stop-rule, remove-stop-rule, find-outside-rules or remove-outside-{account,main-helper,helper}-rule <file name>";
        return std::nullopt;
    }
    const std::string word = argv[1];
    std::vector<Request> all;
    for (const Action action : {Action::Install, Action::Remove}) {
        for (const Kind kind : {Kind::Helper, Kind::Account}) {
            all.push_back(Request{action, kind, SudoMode::Approved, Covers::All, {}});
        }
    }
    for (const SudoMode mode : {SudoMode::Approved, SudoMode::Any}) {
        all.push_back(Request{Action::Mode, Kind::Helper, mode, Covers::All, {}});
    }
    for (const Action action : {Action::StopRuleInstall, Action::StopRuleRemove, Action::FindOutside}) {
        all.push_back(Request{action, Kind::Helper, SudoMode::Approved, Covers::All, {}});
    }
    for (const Covers covers : {Covers::All, Covers::MainHelper, Covers::Helper}) {
        all.push_back(Request{Action::RemoveOutside, Kind::Helper, SudoMode::Approved, covers, {}});
    }
    for (Request r : all) {
        if (word != requestWord(r)) {
            continue;
        }
        if (r.action != Action::RemoveOutside) {
            if (argc != 2) {
                *error = word + " takes no further argument";
                return std::nullopt;
            }
            return r;
        }
        if (argc != 3 || !argv[2]) {
            *error = word + " takes exactly one file name";
            return std::nullopt;
        }
        r.name = argv[2];
        if (!validOutsideName(r.name)) {
            *error = "not a file name " + word + " accepts";
            return std::nullopt;
        }
        return r;
    }
    *error = "unknown request";
    return std::nullopt;
}

std::optional<unsigned> parseUid(const std::string &text)
{
    if (text.empty() || text.size() > 10 || (text.size() > 1 && text[0] == '0')) {
        return std::nullopt;
    }
    unsigned long long value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        value = value * 10 + static_cast<unsigned>(c - '0');
    }
    if (value >= 4294967295ULL) { // (uid_t)-1 is "no user"
        return std::nullopt;
    }
    return static_cast<unsigned>(value);
}

std::string ruleFileName(Kind kind, unsigned uid)
{
    return std::string("90-superlaunchbox-") + kindName(kind) + "-" + std::to_string(uid);
}

std::string statusFileName(Kind kind, unsigned uid)
{
    return std::string("sudoers-") + kindName(kind) + "-" + std::to_string(uid) + ".json";
}

std::string markerLine(Kind kind, unsigned uid)
{
    return std::string("# superlaunchbox-sudoers-marker: ") + kindName(kind) + " " + std::to_string(uid);
}

std::string ruleLine(Kind kind, unsigned uid, const std::string &helperPath)
{
    const std::string user = "#" + std::to_string(uid);
    if (kind == Kind::Helper) {
        return user + " ALL=(root) NOPASSWD: " + helperPath;
    }
    return user + " ALL=(ALL:ALL) NOPASSWD: ALL";
}

std::string ruleFileText(Kind kind, unsigned uid, const std::string &helperPath)
{
    std::string text;
    if (kind == Kind::Helper) {
        text += "# Super Launchbox: lets the user with uid " + std::to_string(uid)
            + " start the passwordless copy of the Super Launchbox\n"
              "# administrator helper without a password. It starts only the programs the user approved\n"
              "# with a password, unless the user chose \"any program\" in Super Launchbox; sudo itself\n"
              "# keeps asking.\n";
    } else {
        text += "# Super Launchbox: lets the user with uid " + std::to_string(uid)
            + " run every command as administrator without a password.\n";
    }
    text += "# Set up from the Security settings of Super Launchbox, which can also remove it.\n";
    text += markerLine(kind, uid) + "\n";
    text += ruleLine(kind, uid, helperPath) + "\n";
    return text;
}

bool carriesMarker(const std::string &text, Kind kind, unsigned uid)
{
    const std::string marker = markerLine(kind, uid);
    for (std::string line : lines(text)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line == marker) {
            return true;
        }
    }
    return false;
}

bool plainSudoersPath(const std::string &path)
{
    if (path.size() < 2 || path[0] != '/') {
        return false;
    }
    for (const char c : path) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' || c == '+'
            || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool protectedHelper(const std::string &path, unsigned owner, unsigned trustedGid, std::string *error, const std::string &mainHelperPath)
{
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        *error = errnoText("the helper " + path);
        return false;
    }
    if (S_ISLNK(st.st_mode)) {
        // sudo would start the file it leads to, the helper itself, without a password
        *error = "the helper " + path + " is a link, not a file of its own";
        return false;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0 || st.st_uid != owner) {
        *error = "the helper " + path + " is not an executable file owned by " + (owner == 0 ? std::string("root") : std::to_string(owner));
        return false;
    }
    struct stat main{};
    if (!mainHelperPath.empty() && ::stat(mainHelperPath.c_str(), &main) == 0 && main.st_dev == st.st_dev && main.st_ino == st.st_ino) {
        *error = "the helper " + path + " is the same file as " + mainHelperPath + ", not a file of its own";
        return false;
    }
    for (const slbsafety::Issue &issue : slbsafety::checkRunnerPath(path, owner, trustedGid, slbsafety::FsOps::real())) {
        if (issue.verdict == slbsafety::Verdict::Refuse) {
            *error = "the helper " + path + " is not protected (" + issue.code + " " + issue.path + (issue.detail.empty() ? "" : ": " + issue.detail) + ")";
            return false;
        }
    }
    return true;
}

bool includesDir(const std::string &sudoersText, const std::string &sudoersFile, const std::string &dir)
{
    const std::string wanted = withoutTrailingSlash(dir);
    const auto slash = sudoersFile.rfind('/');
    const std::string base = slash == std::string::npos || slash == 0 ? std::string("/") : sudoersFile.substr(0, slash);
    for (const std::string &raw : lines(sudoersText)) {
        const std::string line = trim(raw);
        std::string rest;
        if (startsWithWord(line, "#includedir") || startsWithWord(line, "@includedir")) {
            rest = line.substr(11);
        } else {
            continue;
        }
        if (rest.empty() || (rest[0] != ' ' && rest[0] != '\t')) {
            continue; // "#includedirx", or nothing after the keyword
        }
        rest = trim(rest);
        if (rest.size() >= 2 && rest.front() == '"' && rest.back() == '"') {
            rest = rest.substr(1, rest.size() - 2);
        }
        if (rest.empty()) {
            continue;
        }
        if (rest[0] != '/') {
            rest = (base == "/" ? std::string() : base) + "/" + rest;
        }
        if (withoutTrailingSlash(rest) == wanted) {
            return true;
        }
    }
    return false;
}

std::string statusJson(Kind kind, unsigned uid, const std::string &file, const std::string &rule, long long installedSec)
{
    return std::string("{\"kind\":") + jsonString(kindName(kind)) + ",\"uid\":" + std::to_string(uid) + ",\"file\":" + jsonString(file)
        + ",\"rule\":" + jsonString(rule) + ",\"installed\":" + std::to_string(installedSec) + "}\n";
}

namespace
{
bool sameFile(const std::string &a, const std::string &b)
{
    struct stat sa{}, sb{};
    return ::stat(a.c_str(), &sa) == 0 && ::stat(b.c_str(), &sb) == 0 && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

bool hasWildcard(const std::string &s)
{
    return s.find_first_of("*?[") != std::string::npos;
}

std::string folderOf(const std::string &path)
{
    const std::size_t slash = path.rfind('/');
    return slash == std::string::npos ? std::string() : path.substr(0, slash + 1); // with the '/'
}

// The first word of a listed command with sudo's quoting removed (backslash escapes, double
// quotes), and whether arguments follow it.
std::string commandWord(const std::string &part, bool *hasArgs)
{
    std::string word;
    bool quoted = false;
    std::size_t i = 0;
    for (; i < part.size(); ++i) {
        const char c = part[i];
        if (c == '\\' && i + 1 < part.size()) {
            word += part[++i];
        } else if (c == '"') {
            quoted = !quoted;
        } else if (!quoted && (c == ' ' || c == '\t')) {
            break;
        } else {
            word += c;
        }
    }
    *hasArgs = !trim(part.substr(i)).empty();
    return word;
}
}

bool sudoCommandCovers(const std::string &command, const std::string &path)
{
    if (!command.empty() && command[0] == '^' && !path.empty()) {
        // sudo ≥ 1.9.10: a command that starts with '^' (and ends with '$') is a POSIX extended
        // regular expression matched against the path
        regex_t re{};
        if (::regcomp(&re, command.c_str(), REG_EXTENDED | REG_NOSUB) != 0) {
            return false;
        }
        const bool match = ::regexec(&re, path.c_str(), 0, nullptr, 0) == 0;
        ::regfree(&re);
        return match;
    }
    if (command.empty() || path.empty() || command[0] != '/') {
        return false;
    }
    if (command.back() == '/') {
        // a folder: every file directly in it (sudo compares each by device and inode)
        const std::string folder = folderOf(path);
        if (folder == command || (hasWildcard(command) && ::fnmatch(command.c_str(), folder.c_str(), FNM_PATHNAME) == 0)) {
            return true;
        }
        DIR *d = hasWildcard(command) ? nullptr : ::opendir(command.c_str());
        if (!d) {
            return false;
        }
        struct stat target{};
        const bool haveTarget = ::stat(path.c_str(), &target) == 0;
        bool found = false;
        while (haveTarget && !found) {
            const struct dirent *e = ::readdir(d);
            if (!e) {
                break;
            }
            if (e->d_type != DT_LNK && e->d_type != DT_UNKNOWN && e->d_ino != target.st_ino) {
                continue;
            }
            struct stat st{};
            found = ::stat((command + e->d_name).c_str(), &st) == 0 && st.st_dev == target.st_dev && st.st_ino == target.st_ino;
        }
        ::closedir(d);
        return found;
    }
    if (hasWildcard(command)) {
        // sudo matches the path with fnmatch(FNM_PATHNAME), and every existing match by inode
        if (::fnmatch(command.c_str(), path.c_str(), FNM_PATHNAME) == 0) {
            return true;
        }
        glob_t g{};
        bool found = false;
        if (::glob(command.c_str(), GLOB_NOSORT, nullptr, &g) == 0) {
            for (std::size_t i = 0; i < g.gl_pathc && !found; ++i) {
                found = sameFile(g.gl_pathv[i], path);
            }
        }
        ::globfree(&g);
        return found;
    }
    return command == path || sameFile(command, path);
}

ListedRules parseSudoList(const std::string &output, const std::string &helperPath, const std::string &mainHelperPath)
{
    ListedRules r;
    bool inRules = false;
    std::vector<std::string> entries; // one privilege per entry, wrapped lines joined
    for (const std::string &raw : lines(output)) {
        if (raw.find("may run the following commands") != std::string::npos) {
            inRules = true;
            r.parsed = true;
            continue;
        }
        if (!inRules) {
            continue;
        }
        const std::string line = trim(raw);
        if (line.empty()) {
            inRules = false; // the next heading or the end
            continue;
        }
        if (line[0] == '(') {
            entries.push_back(line);
        } else if (!entries.empty() && (raw[0] == ' ' || raw[0] == '\t')) {
            entries.back() += " " + line; // a wrapped continuation
        }
    }
    for (const std::string &entry : entries) {
        bool asRoot = false;
        bool noPasswd = false;
        std::size_t i = 0;
        while (i < entry.size()) {
            while (i < entry.size() && (entry[i] == ' ' || entry[i] == '\t')) {
                ++i;
            }
            if (i >= entry.size()) {
                break;
            }
            if (entry[i] == '(') {
                const auto close = entry.find(')', i);
                if (close == std::string::npos) {
                    break;
                }
                asRoot = runasIsRoot(entry.substr(i + 1, close - i - 1));
                i = close + 1;
                continue;
            }
            auto comma = entry.find(',', i);
            if (comma == std::string::npos) {
                comma = entry.size();
            }
            std::string part = trim(entry.substr(i, comma - i));
            i = comma + 1;
            // options (ROLE=…, TIMEOUT=…), digests (sha256:…) and tags (NOPASSWD:, SETENV:, …)
            for (bool more = true; more && !part.empty();) {
                more = false;
                const auto space = part.find_first_of(" \t");
                const std::string word = part.substr(0, space);
                const bool upper = !word.empty() && word.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ_") == word.size() - 1;
                if (upper && word.back() == ':') {
                    if (word == "NOPASSWD:") {
                        noPasswd = true;
                    } else if (word == "PASSWD:") {
                        noPasswd = false;
                    }
                    more = true;
                } else if (const std::size_t eq = word.find('='); eq != std::string::npos && eq > 0 && space != std::string::npos
                           && word.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ_") == eq) {
                    more = true; // ROLE=…, TYPE=…, TIMEOUT=…, CWD=/dir, CHROOT=/dir: an option, whatever its value
                } else if (word.rfind("sha", 0) == 0 && word.find(':') != std::string::npos && space != std::string::npos) {
                    more = true;
                }
                if (more) {
                    part = space == std::string::npos ? std::string() : trim(part.substr(space));
                }
            }
            if (!noPasswd || !asRoot || part.empty() || part[0] == '!') {
                continue; // a negated command takes rights away
            }
            if (part == "ALL") {
                r.helper = true;
                r.account = true;
                continue;
            }
            bool hasArgs = false;
            const std::string command = commandWord(part, &hasArgs);
            if (!helperPath.empty() && !hasArgs && sudoCommandCovers(command, helperPath)) {
                r.helper = true;
            }
            if (!mainHelperPath.empty() && command != helperPath && sudoCommandCovers(command, mainHelperPath)) {
                // a hand-made rule that reaches the helper itself (with or without arguments; by its
                // path, its folder, a wildcard or another name for the same file). The copy's own
                // path is the copy's rule: a copy that is a link to the helper is refused by the
                // helper itself, started under that name (exit 6)
                r.mainHelper = true;
            }
        }
    }
    return r;
}

namespace
{
/// Every character of `s` that is special in a POSIX extended regular expression, escaped.
std::string regexEscape(const std::string &s)
{
    std::string out;
    for (const char c : s) {
        if (std::strchr(".[]{}()\\*+?^$|", c)) {
            out += '\\';
        }
        out += c;
    }
    return out;
}

bool fullMatch(const std::string &pattern, const std::string &text)
{
    regex_t re{};
    if (::regcomp(&re, pattern.c_str(), REG_EXTENDED | REG_NOSUB) != 0) {
        return false;
    }
    const bool match = ::regexec(&re, text.c_str(), 0, nullptr, 0) == 0;
    ::regfree(&re);
    return match;
}

/// A user name sudoers takes as one word without escaping, compared literally by the recognition.
bool plainUserName(const std::string &name)
{
    if (name.empty() || !((name[0] >= 'a' && name[0] <= 'z') || name[0] == '_')) {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
    });
}

bool printableAscii(const std::string &s)
{
    return std::all_of(s.begin(), s.end(), [](char c) {
        return static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) <= 0x7e;
    });
}
}

std::optional<Covers> recogniseOutsideRule(const std::string &text, unsigned uid, const std::string &userName, const std::string &helperPath,
                                           const std::string &mainHelperPath, std::string *why)
{
    auto refuse = [why](const char *reason) {
        if (why) {
            *why = reason;
        }
        return std::optional<Covers>();
    };
    // the bytes first, on the whole buffer: no NUL, no other control byte, nothing above 0x7e (a BOM,
    // a no-break space or a look-alike letter would make the line mean something else to a reader)
    std::string clean;
    clean.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c == '\r') {
            if (i + 1 < text.size() && text[i + 1] == '\n') {
                continue;
            }
            return refuse("a carriage return inside a line");
        }
        if (c != '\t' && c != '\n' && (c < 0x20 || c > 0x7e)) {
            return refuse("bytes other than printable ASCII");
        }
        clean += static_cast<char>(c);
    }
    std::vector<std::string> rules;
    for (const std::string &line : lines(clean)) {
        if (!line.empty() && line.back() == '\\') {
            return refuse("a line that continues on the next one");
        }
        const std::size_t b = line.find_first_not_of(" \t");
        if (b == std::string::npos) {
            continue; // blank
        }
        if (line[b] == '#' && (b + 1 == line.size() || line[b + 1] == ' ' || line[b + 1] == '\t' || line[b + 1] == '#')) {
            continue; // a comment; "#include", "#1000 …" and every other '#' word are not
        }
        rules.push_back(line);
    }
    if (rules.size() != 1) {
        return refuse(rules.empty() ? "no rule" : "more than the one rule");
    }
    const std::string &rule = rules.front();
    const std::string ws = "[ \t]";
    const std::string who = "(#" + std::to_string(uid) + (plainUserName(userName) ? "|" + regexEscape(userName) : std::string()) + ")";
    const std::string head = "^" + ws + "*" + who + ws + "+ALL" + ws + "*=" + ws + "*\\(" + ws + "*";
    const std::string tag = ws + "*NOPASSWD" + ws + "*:" + ws + "*";
    if (fullMatch(head + "ALL" + ws + "*(:" + ws + "*ALL" + ws + "*)?\\)" + tag + "ALL" + ws + "*$", rule)) {
        return Covers::All;
    }
    const std::string runas = "(root|ALL|ALL" + ws + "*:" + ws + "*ALL)" + ws + "*\\)";
    if (plainSudoersPath(mainHelperPath) && fullMatch(head + runas + tag + regexEscape(mainHelperPath) + ws + "*$", rule)) {
        return Covers::MainHelper;
    }
    if (plainSudoersPath(helperPath) && fullMatch(head + runas + tag + regexEscape(helperPath) + ws + "*$", rule)) {
        return Covers::Helper;
    }
    return refuse("a rule that is not one passwordless rule for this user");
}

std::optional<std::string> readRegularFileAt(int dirfd, const std::string &name, std::size_t limit, struct stat *st, std::string *error,
                                             const std::function<void(int stage)> &hook)
{
    struct stat first{};
    if (::fstatat(dirfd, name.c_str(), &first, AT_SYMLINK_NOFOLLOW) != 0) {
        *error = errnoText("stat " + name);
        return std::nullopt;
    }
    if (!S_ISREG(first.st_mode)) {
        *error = name + " is not a regular file"; // a FIFO or device is never opened
        return std::nullopt;
    }
    if (hook) {
        hook(0);
    }
    const int fd = ::openat(dirfd, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        *error = errnoText("open " + name);
        return std::nullopt;
    }
    struct stat now{};
    if (::fstat(fd, &now) != 0 || !S_ISREG(now.st_mode) || now.st_dev != first.st_dev || now.st_ino != first.st_ino) {
        ::close(fd);
        *error = name + " changed while it was read";
        return std::nullopt;
    }
    if (hook) {
        hook(1);
    }
    std::string out;
    char buf[4096];
    while (out.size() <= limit) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            *error = errnoText("read " + name);
            ::close(fd);
            return std::nullopt;
        }
        if (n == 0) {
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    if (out.size() > limit) {
        *error = name + " is larger than " + std::to_string(limit) + " bytes";
        return std::nullopt;
    }
    if (now.st_size < 0 || out.size() != static_cast<std::size_t>(now.st_size)) {
        *error = name + " changed while it was read";
        return std::nullopt;
    }
    *st = now;
    return out;
}

bool polkitRulesFolderSafe(const struct stat &st, unsigned expectedOwner, std::optional<unsigned> polkitdUid, std::string *error)
{
    const bool owner = st.st_uid == expectedOwner || (polkitdUid && st.st_uid == *polkitdUid);
    if (S_ISDIR(st.st_mode) && owner && (st.st_mode & 002) == 0) {
        return true;
    }
    char mode[8];
    std::snprintf(mode, sizeof mode, "%04o", static_cast<unsigned>(st.st_mode & 07777));
    *error = std::string(S_ISDIR(st.st_mode) ? "a folder" : "not a folder") + " owned by uid " + std::to_string(st.st_uid) + " with mode " + mode;
    return false;
}

bool carriesStopRuleMarker(const std::string &text)
{
    const std::vector<std::string> all = lines(text);
    if (all.size() < 2) {
        return false;
    }
    std::string second = all[1];
    if (!second.empty() && second.back() == '\r') {
        second.pop_back();
    }
    return second == kStopRuleMarker;
}

std::string stopRuleStatusJson(const std::string &file, long long installedSec)
{
    return std::string("{\"kind\":\"polkit-stop-rule\",\"file\":") + jsonString(file) + ",\"installed\":" + std::to_string(installedSec) + "}\n";
}

ApprovalsLock::ApprovalsLock(const std::string &dir, unsigned uid, bool rootOwned, int waitMs, bool create)
{
    // nothing the caller sends may stop or end the holder half-way (sudo passes signals on)
    sigset_t all;
    sigfillset(&all);
    ::pthread_sigmask(SIG_BLOCK, &all, &m_oldMask);
    const int stops[3] = {SIGTSTP, SIGTTIN, SIGTTOU};
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    for (int k = 0; k < 3; ++k) {
        ::sigaction(stops[k], &ignore, &m_oldStop[k]);
    }
    const std::string path = dir + "/" + lockFileName(uid);
    const uid_t owner = rootOwned ? 0 : ::geteuid();
    struct timespec start{};
    ::clock_gettime(CLOCK_MONOTONIC, &start);
    auto waitedMs = [&start] {
        struct timespec now{};
        ::clock_gettime(CLOCK_MONOTONIC, &now);
        return (now.tv_sec - start.tv_sec) * 1000LL + (now.tv_nsec - start.tv_nsec) / 1000000LL;
    };
    int replaced = 0;
    while (true) {
        const int fd = ::open(path.c_str(), O_RDWR | (create ? O_CREAT : 0) | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
        if (fd < 0) {
            m_error = errno;
            return;
        }
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != owner) {
            ::close(fd);
            m_error = EPERM;
            return;
        }
        if ((st.st_mode & 077) != 0) {
            // someone may have it open from before: a new file nobody else can open
            ::close(fd);
            if (!create || ++replaced > 2) {
                m_error = EPERM;
                return;
            }
            ::unlink(path.c_str());
            continue;
        }
        while (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
            if ((errno != EWOULDBLOCK && errno != EINTR) || waitedMs() >= waitMs) {
                m_error = errno == EWOULDBLOCK ? ETIMEDOUT : errno;
                ::close(fd);
                return;
            }
            const struct timespec pause{0, 50 * 1000 * 1000};
            ::nanosleep(&pause, nullptr);
        }
        // the file locked must still be the lock file: one removed (or replaced) while this waited
        // is a lock nobody else sees any more, so the lock is taken again on the file there now
        struct stat now{};
        if (::lstat(path.c_str(), &now) == 0 && now.st_dev == st.st_dev && now.st_ino == st.st_ino) {
            m_fd = fd;
            return;
        }
        ::close(fd);
        if (waitedMs() >= waitMs) {
            m_error = ETIMEDOUT;
            return;
        }
    }
}

ApprovalsLock::~ApprovalsLock()
{
    if (m_fd >= 0) {
        ::close(m_fd);
    }
    const int stops[3] = {SIGTSTP, SIGTTIN, SIGTTOU};
    for (int k = 0; k < 3; ++k) {
        ::sigaction(stops[k], &m_oldStop[k], nullptr);
    }
    ::pthread_sigmask(SIG_SETMASK, &m_oldMask, nullptr);
}

namespace
{
constexpr std::size_t kMaxLookedAt = 256; // files of the rules directory find-outside-rules reads
constexpr std::size_t kMaxReported = 16; // rules it reports

std::string mainSudoersFile(const Config &config)
{
    for (const std::string &candidate : config.sudoersFiles) {
        struct stat st{};
        if (::lstat((config.root + candidate).c_str(), &st) == 0) {
            return candidate;
        }
    }
    return {};
}

std::string firstVisudo(const Config &config)
{
    for (const std::string &candidate : config.visudoCandidates) {
        if (usableVisudo(config.root + candidate, config.rootOwned)) {
            return config.root + candidate;
        }
    }
    return {};
}

/// Holds off the signals that could end or stop a removal half-way (a logout, ^Z), as ApprovalsLock does.
class SignalGuard
{
public:
    SignalGuard()
    {
        sigset_t set;
        sigemptyset(&set);
        for (const int s : {SIGHUP, SIGINT, SIGTERM, SIGQUIT}) {
            sigaddset(&set, s);
        }
        ::pthread_sigmask(SIG_BLOCK, &set, &m_oldMask);
        struct sigaction ignore{};
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        for (int k = 0; k < 3; ++k) {
            ::sigaction(kStops[k], &ignore, &m_oldStop[k]);
        }
    }
    ~SignalGuard()
    {
        for (int k = 0; k < 3; ++k) {
            ::sigaction(kStops[k], &m_oldStop[k], nullptr);
        }
        ::pthread_sigmask(SIG_SETMASK, &m_oldMask, nullptr);
    }
    SignalGuard(const SignalGuard &) = delete;
    SignalGuard &operator=(const SignalGuard &) = delete;

private:
    static constexpr int kStops[3] = {SIGTSTP, SIGTTIN, SIGTTOU};
    sigset_t m_oldMask;
    struct sigaction m_oldStop[3];
};

struct Fd {
    int fd = -1;
    ~Fd()
    {
        if (fd >= 0) {
            ::close(fd);
        }
    }
};

std::string randomHex(const Config &config)
{
    if (config.randomHex) {
        return config.randomHex();
    }
    unsigned char bytes[4] = {};
    if (::getrandom(bytes, sizeof bytes, 0) != static_cast<ssize_t>(sizeof bytes)) {
        const auto t = static_cast<unsigned long>(::time(nullptr)) ^ static_cast<unsigned long>(::getpid());
        std::memcpy(bytes, &t, sizeof bytes);
    }
    static const char hex[] = "0123456789abcdef";
    std::string out;
    for (const unsigned char b : bytes) {
        out += hex[b >> 4];
        out += hex[b & 0xf];
    }
    return out;
}

// ---- find-outside-rules ----

/// One rule line of a sudoers file that names the user (by name or #uid: personal; through a
/// group or ALL: not), with what it lets run.
struct MentioningRule {
    bool personal = false;
    bool noPasswdAll = false;
    bool noPasswdHelper = false;
    bool noPasswdMain = false;
    bool anyAll = false; // ALL among its commands, as root, with or without a password
    bool maybeAll = false; // ALL among its commands, as a run-as alias or group that may include root
};

struct ScannedFile {
    std::string shown; // the path as sudo sees it
    std::string name; // in the rules directory; "" for the main file
    bool main = false;
    std::optional<Kind> ours; // a rule file of ours for this uid
    bool fileOk = false; // owner, mode, links, size, name: as remove-outside-* requires
    std::string text;
    std::vector<MentioningRule> rules;
};

bool startsWithBlankAfter(const std::string &line, const char *word)
{
    const std::size_t n = std::strlen(word);
    return line.compare(0, n, word) == 0 && line.size() > n && (line[n] == ' ' || line[n] == '\t');
}

bool isIncludeLine(const std::string &line)
{
    for (const char *word : {"#include", "#includedir", "@include", "@includedir"}) {
        if (startsWithBlankAfter(line, word)) {
            return true;
        }
    }
    return false;
}

/// Lines with continuations joined and carriage returns removed.
std::vector<std::string> logicalLines(const std::string &text)
{
    std::vector<std::string> out;
    std::string pending;
    for (std::string line : lines(text)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (!line.empty() && line.back() == '\\') {
            line.pop_back();
            pending += line + " ";
            continue;
        }
        out.push_back(pending + line);
        pending.clear();
    }
    if (!pending.empty()) {
        out.push_back(pending);
    }
    return out;
}

/// The commands of a rule (the text after '='), split at the commas outside parentheses.
std::vector<std::string> commandPieces(const std::string &text)
{
    std::vector<std::string> out;
    std::string piece;
    int depth = 0;
    for (const char c : text) {
        if (c == '(') {
            ++depth;
        } else if (c == ')' && depth > 0) {
            --depth;
        }
        if (c == ',' && depth == 0) {
            out.push_back(piece);
            piece.clear();
        } else {
            piece += c;
        }
    }
    out.push_back(piece);
    return out;
}

/// Reads one user specification of a sudoers file the way find-outside-rules needs it: whom it
/// names and what it lets run as root without a password. Not a full sudoers parser: aliases are
/// not expanded (a rule through a User_Alias is not reported), host lists are not looked at. The
/// run-as list counts as parseSudoList reads it: none means root, and it carries on to the
/// commands after it. A command that runs as another account only is not counted; a run-as alias
/// or group, which may include root, counts for the passwordless rules and makes otherAccess
/// "unknown".
std::optional<MentioningRule> scanRule(const std::string &raw, unsigned uid, const Config &config)
{
    const std::string line = trim(raw);
    if (line.empty() || isIncludeLine(line) || line[0] == '@') {
        return std::nullopt;
    }
    if (line[0] == '#' && !(line.size() > 1 && line[1] >= '0' && line[1] <= '9')) {
        return std::nullopt; // a comment
    }
    const std::string first = line.substr(0, line.find_first_of(" \t"));
    if (first.rfind("Defaults", 0) == 0 || first == "User_Alias" || first == "Runas_Alias" || first == "Host_Alias" || first == "Cmnd_Alias"
        || first == "Cmd_Alias") {
        return std::nullopt;
    }
    // the user list: words joined by commas, blanks allowed after a comma
    std::size_t i = 0;
    std::string users;
    while (i < line.size()) {
        const std::size_t end = line.find_first_of(" \t", i);
        users += line.substr(i, end == std::string::npos ? std::string::npos : end - i);
        i = end == std::string::npos ? line.size() : line.find_first_not_of(" \t", end);
        if (i == std::string::npos) {
            i = line.size();
        }
        if (!(users.back() == ',' || (i < line.size() && line[i] == ','))) {
            break;
        }
    }
    const std::size_t eq = line.find('=', i);
    if (eq == std::string::npos) {
        return std::nullopt;
    }
    MentioningRule rule;
    bool group = false;
    for (std::string u : commandPieces(users)) {
        u = trim(u);
        if (u.empty() || u[0] == '!') {
            continue;
        }
        if (u == "#" + std::to_string(uid) || (!config.userName.empty() && u == config.userName)) {
            rule.personal = true;
        } else if (u == "ALL") {
            group = true;
        } else if (u.rfind("%#", 0) == 0) {
            for (const Config::Group &g : config.userGroups) {
                group = group || u.substr(2) == std::to_string(g.gid);
            }
        } else if (u.size() > 1 && u[0] == '%' && u[1] != ':') {
            for (const Config::Group &g : config.userGroups) {
                group = group || u.substr(1) == g.name;
            }
        }
    }
    if (!rule.personal && !group) {
        return std::nullopt;
    }
    std::string commands = line.substr(eq + 1);
    for (std::size_t h = commands.find('#'); h != std::string::npos; h = commands.find('#', h + 1)) {
        if (h > 0 && (commands[h - 1] == ' ' || commands[h - 1] == '\t') && !(h + 1 < commands.size() && commands[h + 1] >= '0' && commands[h + 1] <= '9')) {
            commands.resize(h); // a trailing comment
            break;
        }
    }
    bool noPasswd = false;
    bool asRoot = true;
    bool maybeRoot = false;
    for (std::string piece : commandPieces(commands)) {
        piece = trim(piece);
        while (!piece.empty() && piece[0] == '(') {
            const std::size_t close = piece.find(')');
            if (close != std::string::npos) {
                const std::string runas = piece.substr(1, close - 1);
                asRoot = runasIsRoot(runas);
                maybeRoot = !asRoot && runasMayBeRoot(runas);
            }
            piece = close == std::string::npos ? std::string() : trim(piece.substr(close + 1));
        }
        // tags (NOPASSWD:, PASSWD:, SETENV: …, with or without a blank after the colon), options
        // (ROLE=…, TIMEOUT=…, CWD=…) and digests (sha256:…)
        for (bool more = true; more && !piece.empty();) {
            more = false;
            std::size_t k = 0;
            while (k < piece.size() && ((piece[k] >= 'A' && piece[k] <= 'Z') || piece[k] == '_')) {
                ++k;
            }
            if (k > 0 && k < piece.size() && piece[k] == ':' && piece.compare(0, k, "ALL") != 0) {
                const std::string word = piece.substr(0, k);
                if (word == "NOPASSWD") {
                    noPasswd = true;
                } else if (word == "PASSWD") {
                    noPasswd = false;
                }
                piece = trim(piece.substr(k + 1));
                more = true;
            } else if (k > 0 && k < piece.size() && piece[k] == '=') {
                const std::size_t blank = piece.find_first_of(" \t");
                piece = blank == std::string::npos ? std::string() : trim(piece.substr(blank));
                more = true;
            } else if (piece.rfind("sha", 0) == 0 && piece.find(':') != std::string::npos && piece.find(':') < piece.find_first_of(" \t")) {
                const std::size_t blank = piece.find_first_of(" \t");
                piece = blank == std::string::npos ? std::string() : trim(piece.substr(blank));
                more = true;
            }
        }
        if (piece.empty() || piece[0] == '!') {
            continue; // a negated command takes rights away
        }
        if (!asRoot && !maybeRoot) {
            continue; // runs as another account, not as root
        }
        const std::string command = piece.substr(0, piece.find_first_of(" \t"));
        if (command == "ALL") {
            rule.anyAll = rule.anyAll || asRoot;
            rule.maybeAll = rule.maybeAll || !asRoot;
            rule.noPasswdAll = rule.noPasswdAll || noPasswd;
        } else if (noPasswd && !config.helperPath.empty() && command == config.helperPath) {
            rule.noPasswdHelper = true;
        } else if (noPasswd && !config.mainHelperPath.empty() && command == config.mainHelperPath) {
            rule.noPasswdMain = true;
        }
    }
    return rule;
}

/// The rules of one file that name the user; *unknownInclude when it includes anything that is not
/// the rules directory (main file) or anything at all (a file in the rules directory).
void scanFile(ScannedFile &file, unsigned uid, const Config &config, bool *unknownInclude)
{
    for (const std::string &raw : logicalLines(file.text)) {
        const std::string line = trim(raw);
        if (isIncludeLine(line)) {
            if (!(file.main && includesDir(line, file.shown, config.sudoersDir))) {
                *unknownInclude = true;
            }
            continue;
        }
        if (const auto rule = scanRule(line, uid, config)) {
            file.rules.push_back(*rule);
        }
    }
}

Outcome findOutsideRules(unsigned uid, const Config &config)
{
    const std::string &root = config.root;
    const unsigned owner = config.rootOwned ? 0U : static_cast<unsigned>(::geteuid());
    std::vector<ScannedFile> files;
    bool unknown = false; // some rules may not have been read
    bool complete = true;
    bool readsDir = false;

    const std::string mainFile = mainSudoersFile(config);
    if (!mainFile.empty()) {
        ScannedFile f;
        f.shown = mainFile;
        f.main = true;
        struct stat st{};
        std::string error;
        if (auto text = readRegularFileAt(AT_FDCWD, root + mainFile, kMaxSudoersFile, &st, &error, config.readHook)) {
            f.text = std::move(*text);
            readsDir = includesDir(f.text, mainFile, config.sudoersDir);
            scanFile(f, uid, config, &unknown);
            files.push_back(std::move(f));
        } else {
            unknown = true;
        }
    }

    Fd dir;
    dir.fd = ::open((root + config.sudoersDir).c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir.fd >= 0) {
        struct stat dst{};
        const bool dirOk = ::fstat(dir.fd, &dst) == 0 && S_ISDIR(dst.st_mode) && dst.st_uid == owner && (dst.st_mode & 022) == 0;
        std::vector<std::string> names;
        const int listFd = ::dup(dir.fd);
        DIR *d = listFd >= 0 ? ::fdopendir(listFd) : nullptr;
        if (!d) {
            if (listFd >= 0) {
                ::close(listFd);
            }
            unknown = true;
        } else {
            while (const struct dirent *e = ::readdir(d)) {
                const std::string name = e->d_name;
                // sudo skips names with a '.' (also ".", "..", our hidden names) and names ending in '~'
                if (name.empty() || name.find('.') != std::string::npos || name.back() == '~') {
                    continue;
                }
                names.push_back(name);
            }
            ::closedir(d);
        }
        std::sort(names.begin(), names.end());
        if (names.size() > kMaxLookedAt) {
            names.resize(kMaxLookedAt);
            unknown = true;
            complete = false;
        }
        for (const std::string &name : names) {
            struct stat lst{};
            if (::fstatat(dir.fd, name.c_str(), &lst, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(lst.st_mode)) {
                continue; // links and anything else are not opened
            }
            ScannedFile f;
            f.name = name;
            f.shown = config.sudoersDir + "/" + name;
            struct stat st{};
            std::string error;
            auto text = readRegularFileAt(dir.fd, name, kMaxSudoersFile, &st, &error, config.readHook);
            if (!text) {
                unknown = true;
                continue;
            }
            f.text = std::move(*text);
            if (name.rfind("90-superlaunchbox-", 0) == 0 && f.text.find("# superlaunchbox-sudoers-marker: ") != std::string::npos) {
                if (carriesMarker(f.text, Kind::Helper, uid)) {
                    f.ours = Kind::Helper;
                } else if (carriesMarker(f.text, Kind::Account, uid)) {
                    f.ours = Kind::Account;
                } else {
                    continue; // a rule of ours for another user
                }
            }
            f.fileOk = dirOk && readsDir && st.st_uid == owner && (st.st_mode & 022) == 0 && st.st_nlink == 1 && st.st_size <= static_cast<off_t>(kMaxRuleFile)
                && validOutsideName(name);
            scanFile(f, uid, config, &unknown);
            files.push_back(std::move(f));
        }
    } else if (errno != ENOENT) {
        unknown = true;
    }

    // whether another rule, outside the file and outside our own files, lets the user use sudo for
    // everything (with or without a password): then removing the file leaves sudo usable
    auto otherAccess = [&](const ScannedFile &self) -> std::string {
        bool maybe = false;
        for (const ScannedFile &f : files) {
            if (&f == &self || f.ours || (!f.main && !readsDir)) {
                continue;
            }
            for (const MentioningRule &r : f.rules) {
                if (r.anyAll) {
                    return "yes";
                }
                maybe = maybe || r.maybeAll;
            }
        }
        return unknown || maybe ? "unknown" : "no";
    };

    std::string json = "{\"rules\":[";
    std::size_t reported = 0;
    auto add = [&](const ScannedFile &f, Covers covers, bool removable, const std::string &reason, bool ours) {
        if (reported == kMaxReported) {
            complete = false;
            return;
        }
        const bool plain = printableAscii(f.shown);
        json += std::string(reported ? "," : "") + "{\"file\":" + jsonString(plain ? f.shown : std::string()) + ",\"name\":"
            + jsonString(plain ? f.name : std::string()) + ",\"covers\":" + jsonString(coversName(covers)) + ",\"removable\":"
            + (removable && plain ? "true" : "false") + ",\"reason\":" + jsonString(removable && plain ? std::string() : plain ? reason : "file")
            + ",\"ours\":" + (ours ? "true" : "false") + ",\"otherAccess\":" + jsonString(otherAccess(f)) + "}";
        ++reported;
    };
    for (const ScannedFile &f : files) {
        if (f.ours) {
            add(f, *f.ours == Kind::Helper ? Covers::Helper : Covers::All, true, {}, true);
            continue;
        }
        for (const Covers covers : {Covers::All, Covers::MainHelper, Covers::Helper}) {
            bool any = false;
            bool personal = false;
            for (const MentioningRule &r : f.rules) {
                const bool hit = covers == Covers::All ? r.noPasswdAll : covers == Covers::MainHelper ? r.noPasswdMain : r.noPasswdHelper;
                any = any || hit;
                personal = personal || (hit && r.personal);
            }
            if (!any) {
                continue;
            }
            std::string reason;
            if (f.main) {
                reason = "main-file";
            } else if (!personal) {
                reason = "group";
            } else if (!f.fileOk) {
                reason = "file";
            } else if (recogniseOutsideRule(f.text, uid, config.userName, config.helperPath, config.mainHelperPath) != covers) {
                reason = "shape";
            }
            add(f, covers, reason.empty(), reason, false);
        }
    }

    bool stopRule = false;
    {
        struct stat st{};
        std::string error;
        const std::string path = root + withoutTrailingSlash(config.polkitRulesDir) + "/" + kStopRuleFileName;
        if (const auto text = readRegularFileAt(AT_FDCWD, path, kMaxRuleFile, &st, &error)) {
            stopRule = carriesStopRuleMarker(*text);
        }
    }
    json += std::string("],\"complete\":") + (complete ? "true" : "false") + ",\"stopRule\":" + (stopRule ? "true" : "false") + "}\n";
    Outcome out{kExitOk, "looked for passwordless rules of uid " + std::to_string(uid) + ": " + std::to_string(reported) + " found", json};
    return out;
}

// ---- remove-outside-*-rule ----

/// The backup directory: created 0700 when missing, else a real directory of root (the test user)
/// that nobody else may use.
bool ensurePrivateDir(const std::string &path, bool rootOwned, std::string *error)
{
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        if (errno != ENOENT || (::mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) || ::chmod(path.c_str(), 0700) != 0
            || ::lstat(path.c_str(), &st) != 0) {
            *error = errnoText("create " + path);
            return false;
        }
    }
    const uid_t owner = rootOwned ? 0 : ::geteuid();
    if (!S_ISDIR(st.st_mode) || st.st_uid != owner || (st.st_mode & 077) != 0) {
        *error = path + " is not a directory that only its owner can use";
        return false;
    }
    return true;
}

std::string utcStamp(long long sec)
{
    const auto t = static_cast<time_t>(sec);
    struct tm tm{};
    ::gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y%m%dT%H%M%SZ", &tm);
    return buf;
}

/// Writes `content` as a new 0600 file named base, base-2, base-3 … in `dir` (never replacing one).
bool writeBackup(const std::string &dir, const std::string &base, const std::string &content, bool rootOwned, std::string *written, std::string *error)
{
    std::string tmp = dir + "/.tmp-XXXXXX";
    std::vector<char> buf(tmp.begin(), tmp.end());
    buf.push_back('\0');
    const int fd = ::mkostemp(buf.data(), O_CLOEXEC);
    if (fd < 0) {
        *error = errnoText("create a file in " + dir);
        return false;
    }
    tmp.assign(buf.data());
    const bool ok = writeAll(fd, content) && ::fchmod(fd, 0600) == 0 && (!rootOwned || ::fchown(fd, 0, 0) == 0) && ::fsync(fd) == 0;
    if (::close(fd) != 0 || !ok) {
        *error = errnoText("write " + tmp);
        ::unlink(tmp.c_str());
        return false;
    }
    for (int k = 1; k < 1000; ++k) {
        const std::string name = k == 1 ? base : base + "-" + std::to_string(k);
        if (::renameat2(AT_FDCWD, tmp.c_str(), AT_FDCWD, (dir + "/" + name).c_str(), RENAME_NOREPLACE) == 0) {
            *written = name;
            const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd >= 0) {
                ::fsync(dfd);
                ::close(dfd);
            }
            return true;
        }
        if (errno != EEXIST) {
            break;
        }
    }
    *error = errnoText("name the copy in " + dir);
    ::unlink(tmp.c_str());
    return false;
}

Outcome removeOutsideRule(const Request &request, unsigned uid, const Config &config)
{
    const std::string &root = config.root;
    const std::string &name = request.name;
    const std::string shown = config.sudoersDir + "/" + name;
    std::string error;
    if (!validOutsideName(name)) {
        return {kExitUsage, "not a file name this request accepts", {}};
    }
    const std::string mainFile = mainSudoersFile(config);
    if (mainFile.empty()) {
        return {kExitNoSudoers, "sudo's configuration file was not found", {}};
    }
    const auto mainText = readSmallFile(root + mainFile, kMaxSudoersFile, &error);
    if (!mainText) {
        return {kExitFailed, error, {}};
    }
    if (!includesDir(*mainText, mainFile, config.sudoersDir)) {
        return {kExitNotRecognised, "sudo does not read " + config.sudoersDir + "; " + shown + " was left alone", {}};
    }
    Fd dir;
    dir.fd = ::open((root + config.sudoersDir).c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir.fd < 0) {
        return {errno == ENOENT ? kExitNotRecognised : kExitFailed, errnoText("open " + config.sudoersDir) + "; nothing was changed", {}};
    }
    const unsigned owner = config.rootOwned ? 0U : static_cast<unsigned>(::geteuid());
    struct stat dst{};
    if (::fstat(dir.fd, &dst) != 0 || dst.st_uid != owner || (dst.st_mode & 022) != 0) {
        return {kExitNotRecognised, config.sudoersDir + " can be changed by others; " + shown + " was left alone", {}};
    }
    struct stat st{};
    const auto text = readRegularFileAt(dir.fd, name, kMaxRuleFile, &st, &error, config.readHook);
    if (!text) {
        return {kExitNotRecognised, error + "; " + shown + " was left alone", {}};
    }
    if (st.st_uid != owner || (st.st_mode & 022) != 0 || st.st_nlink != 1) {
        return {kExitNotRecognised, shown + " has another owner, can be changed by others or has more than one name; it was left alone", {}};
    }
    std::string why;
    const auto covers = recogniseOutsideRule(*text, uid, config.userName, config.helperPath, config.mainHelperPath, &why);
    if (covers != request.covers) {
        return {kExitNotRecognised,
                shown + " holds " + (covers ? std::string("a rule of another kind (") + coversName(*covers) + ")" : why) + "; it was left alone", {}};
    }
    const std::string visudo = firstVisudo(config);
    if (visudo.empty()) {
        return {kExitNoVisudo, "visudo was not found", {}};
    }
    std::string visudoOutput;
    int rc = runVisudo(visudo, root + mainFile, &visudoOutput);
    if (rc != 0) {
        return {kExitSudoBroken, "sudo's settings did not pass sudo's own check before the change (exit " + std::to_string(rc) + "): " + trim(visudoOutput), {}};
    }
    const std::string stateDir = root + config.stateDir;
    const std::string shownBackupDir = config.backupDir.empty() ? config.stateDir + "/" + kBackupDirName : config.backupDir;
    const std::string backupDir = root + shownBackupDir;
    if (!ensureDir(stateDir, 0755, config.rootOwned, &error) || !ensurePrivateDir(backupDir, config.rootOwned, &error)) {
        return {kExitFailed, error + "; nothing was changed", {}};
    }
    // one removal at a time; only root can reach the lock file, so nobody else can hold it
    Fd lock;
    lock.fd = ::open((backupDir + "/.lock").c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat lst{};
    if (lock.fd < 0 || ::fstat(lock.fd, &lst) != 0 || !S_ISREG(lst.st_mode) || lst.st_uid != owner) {
        return {kExitFailed, errnoText("lock " + shownBackupDir) + "; nothing was changed", {}};
    }
    while (::flock(lock.fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            return {kExitFailed, errnoText("lock " + shownBackupDir) + "; nothing was changed", {}};
        }
    }
    const SignalGuard guard; // a logout cannot stop it half-way from here on

    const long long now = config.now ? config.now() : static_cast<long long>(::time(nullptr));
    std::string backupName;
    if (!writeBackup(backupDir, name + "-" + utcStamp(now), *text, config.rootOwned, &backupName, &error)) {
        return {kExitFailed, error + "; nothing was changed", {}};
    }
    const std::string backupPath = backupDir + "/" + backupName;
    const std::string shownBackup = shownBackupDir + "/" + backupName;
    // out of sudo's sight under a name it skips ('.'), never replacing anything there
    std::string hidden;
    for (int attempt = 0; attempt < 16; ++attempt) {
        const std::string candidate = ".slb-removed-" + name + "-" + randomHex(config);
        if (::renameat2(dir.fd, name.c_str(), dir.fd, candidate.c_str(), RENAME_NOREPLACE) == 0) {
            hidden = candidate;
            break;
        }
        if (errno != EEXIST) {
            break;
        }
    }
    if (hidden.empty()) {
        const std::string what = errnoText("move " + shown);
        ::unlink(backupPath.c_str());
        return {kExitFailed, what + "; nothing was changed", {}};
    }
    struct stat moved{};
    if (::fstatat(dir.fd, hidden.c_str(), &moved, AT_SYMLINK_NOFOLLOW) != 0 || moved.st_dev != st.st_dev || moved.st_ino != st.st_ino) {
        // replaced after it was read: put it back as it is
        if (::renameat2(dir.fd, hidden.c_str(), dir.fd, name.c_str(), RENAME_NOREPLACE) != 0) {
            return {kExitFailed, errnoText(shown + " changed while it was removed, and putting it back failed") + "; it is now " + config.sudoersDir + "/"
                        + hidden + ", the copy " + shownBackup, {}};
        }
        ::unlink(backupPath.c_str());
        return {kExitNotRecognised, shown + " changed while it was removed; it was left alone", {}};
    }
    ::fsync(dir.fd);
    visudoOutput.clear();
    rc = runVisudo(visudo, root + mainFile, &visudoOutput);
    if (rc != 0) {
        if (::renameat2(dir.fd, hidden.c_str(), dir.fd, name.c_str(), RENAME_NOREPLACE) != 0) {
            return {kExitFailed, errnoText("sudo's settings did not pass sudo's own check without " + shown + ", and putting it back failed") + "; it is now "
                        + config.sudoersDir + "/" + hidden + ", the copy " + shownBackup, {}};
        }
        ::fsync(dir.fd);
        ::unlink(backupPath.c_str());
        return {kExitRestored, "sudo's settings did not pass sudo's own check without " + shown + ", so it was put back (exit " + std::to_string(rc) + "): " + trim(visudoOutput), {}};
    }
    if (::unlinkat(dir.fd, hidden.c_str(), 0) != 0) {
        return {kExitFailed, errnoText("remove " + config.sudoersDir + "/" + hidden) + " (sudo ignores it); the copy is " + shownBackup, {}};
    }
    ::fsync(dir.fd);
    return {kExitOk, "moved " + shown + " (" + coversName(request.covers) + " rule of uid " + std::to_string(uid) + ") to " + shownBackup, {}};
}

// ---- install-stop-rule / remove-stop-rule ----

Outcome stopRule(bool install, unsigned uid, const Config &config)
{
    const std::string &root = config.root;
    const std::string shownDir = withoutTrailingSlash(config.polkitRulesDir);
    const std::string shownFile = shownDir + "/" + kStopRuleFileName;
    const std::string dir = root + shownDir;
    const std::string file = root + shownFile;
    const std::string stateDir = root + config.stateDir;
    const std::string statusPath = stateDir + "/" + kStopRuleStatusName;
    std::string error;
    // a file of that name must be ours (it carries the marker) before it is replaced or removed
    auto foreign = [&](bool *exists) -> std::optional<Outcome> {
        struct stat st{};
        *exists = false;
        if (::lstat(file.c_str(), &st) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                return std::nullopt;
            }
            return Outcome{kExitFailed, errnoText("lstat " + shownFile), {}};
        }
        *exists = true;
        if (!S_ISREG(st.st_mode)) {
            return Outcome{kExitForeign, shownFile + " is not a regular file; left alone", {}};
        }
        const auto text = readSmallFile(file, kMaxRuleFile, &error);
        if (!text) {
            return Outcome{kExitFailed, error, {}};
        }
        if (!carriesStopRuleMarker(*text)) {
            return Outcome{kExitForeign, shownFile + " was not written by Super Launchbox; left alone", {}};
        }
        return std::nullopt;
    };
    bool exists = false;
    if (!install) {
        if (auto refusal = foreign(&exists)) {
            return *refusal;
        }
        if (exists && ::unlink(file.c_str()) != 0) {
            return {kExitFailed, errnoText("remove " + shownFile) + "; nothing was changed", {}};
        }
        if (::unlink(statusPath.c_str()) != 0 && errno != ENOENT && errno != ENOTDIR) {
            return {kExitFailed, errnoText("remove " + config.stateDir + "/" + kStopRuleStatusName) + "; the rule was removed, its record was not", {}};
        }
        ::rmdir(stateDir.c_str()); // only when empty
        return {kExitOk, "removed the polkit stop rule " + shownFile + " (asked by uid " + std::to_string(uid) + ")", {}};
    }
    const bool polkit = std::any_of(config.polkitDirs.begin(), config.polkitDirs.end(), [&root](const std::string &d) {
        struct stat st{};
        return ::lstat((root + d).c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    });
    if (!polkit) {
        return {kExitNoPolkit, "polkit is not installed (no /etc/polkit-1 or /usr/share/polkit-1); nothing was changed", {}};
    }
    struct stat dst{};
    if (::lstat(dir.c_str(), &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        // never created: the folder belongs to polkit's package
        return {kExitNoPolkit, "polkit's rules folder " + shownDir + " was not found; nothing was changed", {}};
    }
    std::optional<unsigned> polkitd;
    {
        std::vector<char> buf(16384);
        struct passwd pw{};
        struct passwd *found = nullptr;
        if (!config.polkitdUser.empty() && ::getpwnam_r(config.polkitdUser.c_str(), &pw, buf.data(), buf.size(), &found) == 0 && found
            && found->pw_uid < 1000) {
            polkitd = static_cast<unsigned>(found->pw_uid);
        }
    }
    const unsigned owner = config.rootOwned ? 0U : static_cast<unsigned>(::geteuid());
    if (!polkitRulesFolderSafe(dst, owner, polkitd, &error)) {
        return {kExitPolkitUnsafe, "polkit's rules folder " + shownDir + " is " + error + "; nothing was changed", {}};
    }
    if (auto refusal = foreign(&exists)) {
        return *refusal;
    }
    // the temporary name does not end in ".rules", so polkit never reads it half-written
    int rc = writeAtomically(dir, kStopRuleFileName, config.stopRuleText, 0644, config.rootOwned, {}, &error);
    if (rc != kExitOk) {
        return {rc, error, {}};
    }
    const long long now = config.now ? config.now() : static_cast<long long>(::time(nullptr));
    if (!ensureDir(stateDir, 0755, config.rootOwned, &error)
        || (rc = writeAtomically(stateDir, kStopRuleStatusName, stopRuleStatusJson(shownFile, now), 0644, config.rootOwned, {}, &error)) != kExitOk) {
        ::unlink(file.c_str()); // no rule the widget cannot see
        return {kExitFailed, error + "; the rule was removed again", {}};
    }
    return {kExitOk, "installed the polkit stop rule in " + shownFile + " (asked by uid " + std::to_string(uid) + ")", {}};
}
}

Outcome perform(const Request &request, unsigned uid, const Config &config)
{
    switch (request.action) {
    case Action::StopRuleInstall:
    case Action::StopRuleRemove:
        return stopRule(request.action == Action::StopRuleInstall, uid, config);
    case Action::FindOutside:
        return findOutsideRules(uid, config);
    case Action::RemoveOutside:
        return removeOutsideRule(request, uid, config);
    case Action::Install:
    case Action::Remove:
    case Action::Mode:
        break;
    }
    const Kind kind = request.kind;
    const std::string &root = config.root;
    const std::string name = ruleFileName(kind, uid);
    const std::string shownTarget = config.sudoersDir + "/" + name; // as sudo and the user see it
    const std::string rulesDir = root + config.sudoersDir;
    const std::string stateDir = root + config.stateDir;
    const std::string target = rulesDir + "/" + name;
    const std::string statusName = statusFileName(kind, uid);
    const std::string statusPath = stateDir + "/" + statusName;
    std::string error;

    if (request.action == Action::Mode) {
        // the passwordless helper reads it; a missing file means "approved"
        if (!ensureDir(stateDir, 0755, config.rootOwned, &error)) {
            return {kExitFailed, error};
        }
        const int rc = writeAtomically(stateDir, modeFileName(uid), std::string(modeWord(request.mode)) + "\n", 0644, config.rootOwned, {}, &error);
        if (rc != kExitOk) {
            return {rc, error};
        }
        return {kExitOk, std::string("passwordless starts of uid ") + std::to_string(uid) + " now allow "
                             + (request.mode == SudoMode::Any ? "any program" : "approved programs only")};
    }

    if (request.action == Action::Remove) {
        struct stat st{};
        if (::lstat(target.c_str(), &st) == 0) {
            if (!S_ISREG(st.st_mode)) {
                return {kExitForeign, shownTarget + " is not a regular file; left alone"};
            }
            const auto text = readSmallFile(target, kMaxRuleFile, &error);
            if (!text) {
                return {kExitFailed, error};
            }
            if (!carriesMarker(*text, kind, uid)) {
                return {kExitForeign, shownTarget + " was not written by Super Launchbox; left alone"};
            }
            if (::unlink(target.c_str()) != 0) {
                return {kExitFailed, errnoText("remove " + shownTarget) + "; nothing was changed"};
            }
        } else if (errno != ENOENT && errno != ENOTDIR) {
            return {kExitFailed, errnoText("lstat " + target)};
        }
        if (::unlink(statusPath.c_str()) != 0 && errno != ENOENT && errno != ENOTDIR) {
            // the widget still shows the rule as set up by Super Launchbox, so Remove stays offered
            return {kExitFailed, errnoText("remove " + statusPath) + "; the rule was removed, its record was not"};
        }
        if (kind == Kind::Helper) {
            // the user's choice and approved programs go with the rule (a new set-up starts afresh),
            // under the helper's lock: a helper that read the list before would otherwise write it
            // back after it was removed. The lock file goes last, while held (a waiter then finds it
            // gone and locks the new one). A holder that does not let go in time (stopped from
            // outside) cannot keep the removal waiting: the rule is gone already, and the list goes
            // anyway.
            const ApprovalsLock lock(stateDir, uid, config.rootOwned, 10000, false);
            for (const std::string &name : {modeFileName(uid), approvalsFileName(uid), lockFileName(uid)}) {
                const std::string path = stateDir + "/" + name;
                if (::unlink(path.c_str()) != 0 && errno != ENOENT && errno != ENOTDIR) {
                    return {kExitFailed, errnoText("remove " + path) + "; the rule was removed"};
                }
            }
        }
        ::rmdir(stateDir.c_str()); // only when empty
        return {kExitOk, std::string("removed the ") + kindName(kind) + " rule of uid " + std::to_string(uid)};
    }

    if (kind == Kind::Helper) {
        if (!plainSudoersPath(config.helperPath)) {
            return {kExitFailed, "the helper path \"" + config.helperPath + "\" cannot be written into a sudoers rule"};
        }
        const unsigned owner = config.rootOwned ? 0U : static_cast<unsigned>(::geteuid());
        const unsigned group = config.rootOwned ? static_cast<unsigned>(-1) : static_cast<unsigned>(::getegid());
        if (!protectedHelper(root + config.helperPath, owner, group, &error, config.mainHelperPath.empty() ? std::string() : root + config.mainHelperPath)) {
            return {kExitUnsafeHelper, error + "; a rule for it would let others become administrator"};
        }
    }
    std::string mainFile;
    for (const std::string &candidate : config.sudoersFiles) {
        struct stat st{};
        if (::lstat((root + candidate).c_str(), &st) == 0) {
            mainFile = candidate;
            break;
        }
    }
    if (mainFile.empty()) {
        return {kExitNoSudoers, "sudo's configuration file was not found"};
    }
    const auto mainText = readSmallFile(root + mainFile, kMaxSudoersFile, &error);
    if (!mainText) {
        return {kExitFailed, error};
    }
    if (!includesDir(*mainText, mainFile, config.sudoersDir)) {
        return {kExitNoIncludeDir, mainFile + " does not include " + config.sudoersDir + " (no #includedir or @includedir line); it was not changed"};
    }
    std::string visudo;
    for (const std::string &candidate : config.visudoCandidates) {
        if (usableVisudo(root + candidate, config.rootOwned)) {
            visudo = root + candidate;
            break;
        }
    }
    if (visudo.empty()) {
        return {kExitNoVisudo, "visudo was not found"};
    }
    if (!ensureDir(rulesDir, 0750, config.rootOwned, &error) || !ensureDir(stateDir, 0755, config.rootOwned, &error)) {
        return {kExitFailed, error};
    }
    struct stat st{};
    if (::lstat(target.c_str(), &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            return {kExitForeign, shownTarget + " exists and is not a regular file; left alone"};
        }
        const auto text = readSmallFile(target, kMaxRuleFile, &error);
        if (!text) {
            return {kExitFailed, error};
        }
        if (!carriesMarker(*text, kind, uid)) {
            return {kExitForeign, shownTarget + " exists and was not written by Super Launchbox; left alone"};
        }
    } else if (errno != ENOENT) {
        return {kExitFailed, errnoText("lstat " + target)};
    }

    const std::string rule = ruleLine(kind, uid, config.helperPath);
    std::string visudoOutput;
    auto validate = [&visudo, &visudoOutput](const std::string &tmp, std::string *why) {
        const int rc = runVisudo(visudo, tmp, &visudoOutput);
        if (rc == 0) {
            return true;
        }
        *why = "visudo rejected the rule (exit " + std::to_string(rc) + "): " + trim(visudoOutput);
        return false;
    };
    int rc = writeAtomically(rulesDir, name, ruleFileText(kind, uid, config.helperPath), 0440, config.rootOwned, validate, &error);
    if (rc != kExitOk) {
        return {rc, error};
    }
    const long long now = config.now ? config.now() : static_cast<long long>(::time(nullptr));
    rc = writeAtomically(stateDir, statusName, statusJson(kind, uid, shownTarget, rule, now), 0644, config.rootOwned, {}, &error);
    if (rc != kExitOk) {
        ::unlink(target.c_str()); // no rule the widget cannot see
        return {kExitFailed, error + "; the rule was removed again"};
    }
    return {kExitOk, std::string("installed the ") + kindName(kind) + " rule of uid " + std::to_string(uid) + " in " + shownTarget};
}

Outcome runTool(int argc, const char *const *argv, const std::optional<std::string> &pkexecUid, const Config &config)
{
    std::string error;
    const auto request = parseArguments(argc, argv, &error);
    if (!request) {
        return {kExitUsage, "usage error: " + error};
    }
    if (config.findOnly && request->action != Action::FindOutside) {
        return {kExitUsage, "usage error: this program only takes find-outside-rules"};
    }
    if (!pkexecUid) {
        return {kExitInvoker, "PKEXEC_UID is not set: start this tool through pkexec"};
    }
    const auto uid = parseUid(*pkexecUid);
    if (!uid) {
        return {kExitInvoker, "PKEXEC_UID is not a user id"};
    }
    if (*uid == 0) {
        return {kExitInvoker, "the rules are for a user account; root needs none"};
    }
    std::vector<char> buf(16384);
    struct passwd pw{};
    struct passwd *found = nullptr;
    if (::getpwuid_r(*uid, &pw, buf.data(), buf.size(), &found) != 0 || !found) {
        return {kExitInvoker, "no user has the uid " + std::to_string(*uid), {}};
    }
    // the name and the groups: a rule outside Super Launchbox may name the user either way
    Config withUser = config;
    withUser.userName = found->pw_name ? found->pw_name : "";
    withUser.userGroups.clear();
    std::vector<gid_t> gids(64);
    int count = static_cast<int>(gids.size());
    if (::getgrouplist(withUser.userName.c_str(), found->pw_gid, gids.data(), &count) < 0 && count > static_cast<int>(gids.size())) {
        gids.resize(static_cast<std::size_t>(count));
        ::getgrouplist(withUser.userName.c_str(), found->pw_gid, gids.data(), &count);
    }
    gids.resize(static_cast<std::size_t>(std::max(0, std::min(count, static_cast<int>(gids.size())))));
    for (const gid_t gid : gids) {
        Config::Group group{static_cast<unsigned>(gid), {}};
        std::vector<char> gbuf(16384);
        struct group gr{};
        struct group *g = nullptr;
        if (::getgrgid_r(gid, &gr, gbuf.data(), gbuf.size(), &g) == 0 && g && g->gr_name) {
            group.name = g->gr_name;
        }
        withUser.userGroups.push_back(group);
    }
    return perform(*request, *uid, withUser);
}
}
