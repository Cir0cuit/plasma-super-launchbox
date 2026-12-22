// SPDX-License-Identifier: GPL-2.0-or-later
//
// See session.h. slb-root-helper's command line, invoking user and channel session (messages,
// checks before a start, root environment, start, stop, adopt, exit codes). Plain C++20 with libc
// and slb_safety only.
//
// The loop (Session::run) polls the channel, the item pipes, a signalfd (SIGCHLD SIGTERM SIGINT,
// plus SIGHUP SIGQUIT with --tty), one pidfd per item main process and an inotify fd on the
// scopes' cgroup.events. A pidfd makes child exits visible even when the signal goes to another
// thread (the tests run the loop in a thread); the reaping itself is waitpid() on the known pids,
// plus waitpid(-1) for orphans when the process is a child subreaper (the real helper).
//
// CHECK details carry the arguments of the safety finding joined with '\n' (S01: path, who; S02:
// item path, directory, who; S03: item path, directory; S04: runner, item path, who; S05: path;
// S06: path, reason; S07: path, mount point; S08: path, fs type; S12: dropped|allowed, names; S14:
// path; S17: program; S22: link, target or reason; S23: path, who; S32: item name; S34: directory;
// S31: none). Who values use names: user:<name>, group:<name>, acl-user:<name>, acl-group:<name>,
// others; "#<id>" when the id has no name.
//
// Implementation choices:
//  * A STOP for a removed item, a RUN after STOP-before-RUN and a RUN for an item that was reported
//    failed are protocol errors, like a second RUN.
//  * After a protocol error and after the idle timeout the items that never got RUN are reported
//    "EXIT i failed 125", as for BYE, so the widget is never left waiting.
//  * After BYE the channel is still read: STOP stays possible, RUN is a protocol error.
//  * SIGTERM/SIGINT of the helper itself (non-tty): no further RUN is accepted (as BYE), every
//    running scope gets SIGTERM, output keeps flowing while the channel is up.
//  * The shebang of the item file is checked whatever ARGIDX is; a program without an execute bit
//    is reported as S01 with the reason "not-executable". The shebang check also reads the "#!"
//    line of argv[0] when that is a runner, and of the item's interpreter and env program: a runner
//    that is a script gets its own interpreter checked the same way (S04, S17), five levels deep.
//  * A start is refused when the path of the program or item file has a control character (a line
//    break among them) or a bidirectional control (S01 "hidden-text"), with every method: pkexec
//    and kdesu show the command in their dialog, and the log line shows it too. Other arguments may
//    hold them (a script given to "sh -c" has line breaks); an approval is stricter (every word).
//  * Slice fallback: when systemd-run fails before the scope exists (exit status 1) and its own
//    "Failed to start transient scope unit:" line names the slice, the item is started once more
//    without --slice, and later items of the session go without it too. A scope path that ends in
//    " (deleted)" counts as the scope, so an item that exits at once is never started twice.
//  * Refusals are also printed to the terminal in tty mode, so a sudo user sees why nothing ran. A
//    passwordless start refused as not approved (S44/S45) does not hold the window: the widget
//    shows the approval instead and closes the window.
//  * The syslog line of a start is "run uid=<u> method=<m> unit=<unit> argv=<argv>"; item exits are
//    logged as "exit unit=<unit> <how> <value>". setLogToSyslog(false) (the default, used by the
//    tests) writes the same lines to stderr.
//  * The passwordless copy (approve.h passwordless()) checks the approvals before any other check,
//    in mode "approved" (S44/S45, nothing else is checked or started then). An --approve session
//    first requires the channel's working folder, variables and limits to be those of its command
//    line (what the password dialog showed; else a protocol error), then makes the optional
//    protected copy, checks that every file is protected (S46), that every text the record holds
//    shows as written (S01 hidden-text) and that the working directory exists (S34), records the
//    approval, answers "APPROVED i <id>" and "EXIT i exited 0" and starts nothing. TERM/COLORTERM
//    of a tty session never carry a path. An allowed passwordless start runs in the real path of
//    the checked working folder, and its STOP takes only TERM and KILL. For every root start
//    XDG_ACTIVATION_TOKEN and DESKTOP_STARTUP_ID reach only items with windows, as plain tokens.
//    The shebang check opens only a regular file (stat first, O_NOCTTY).

#include "session.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <grp.h>
#include <optional>
#include <poll.h>
#include <set>
#include <string>
#include <string_view>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#include "adopt.h"
#include "approve.h"
#include "envfilter.h"
#include "protocol.h"
#include "runner.h"
#include "textcheck.h"
#include "unituser.h"

#ifndef SLB_VERSION_STRING
#define SLB_VERSION_STRING "0"
#endif

namespace slbhelper
{
namespace
{
using Clock = std::chrono::steady_clock;

bool g_syslog = false;
std::vector<std::string> g_ttyEnv; // TERM / COLORTERM of the helper's own environment
int g_idleTimeoutMs = 300000;

constexpr std::size_t kMaxItems = 32;
constexpr std::size_t kMaxWords = 1024;
constexpr std::size_t kMaxWordBytes = 128 * 1024;
constexpr std::size_t kMaxArgvBytes = 512 * 1024;
constexpr std::size_t kMaxEnvVars = 512;
constexpr std::size_t kMaxEnvBytes = 256 * 1024;
constexpr std::size_t kMaxQueueBytes = 8 * 1024 * 1024;
constexpr std::size_t kOutChunk = 64 * 1024;
constexpr int kScopeWaitMs = 10000;
constexpr int kScopePollMs = 10;
constexpr int kPopulatedPollMs = 500;
constexpr int kFlushTimeoutMs = 5000;
constexpr int kMaxScriptLevels = 5; // "#!" lines the kernel follows from one script to the next

// --- small parsers -------------------------------------------------------------------------

std::optional<unsigned long long> parseUnsigned(std::string_view s, unsigned long long max)
{
    if (s.empty() || s.size() > 20 || (s.size() > 1 && s[0] == '0')) {
        return std::nullopt;
    }
    unsigned long long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        const unsigned long long digit = static_cast<unsigned long long>(c - '0');
        if (v > (max - digit) / 10) {
            return std::nullopt;
        }
        v = v * 10 + digit;
    }
    return v;
}

std::optional<long long> parseSigned(std::string_view s, long long min, long long max)
{
    bool neg = false;
    if (!s.empty() && s[0] == '-') {
        neg = true;
        s.remove_prefix(1);
    }
    const auto u = parseUnsigned(s, static_cast<unsigned long long>(LLONG_MAX));
    if (!u) {
        return std::nullopt;
    }
    const long long v = neg ? -static_cast<long long>(*u) : static_cast<long long>(*u);
    if (neg && *u == 0) {
        return std::nullopt; // "-0"
    }
    if (v < min || v > max) {
        return std::nullopt;
    }
    return v;
}

bool isLowerHex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

bool isLowerAlnum(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z');
}

// ^[a-z0-9]{8}_[0-9a-f]{12}-[0-9a-f]{16}$
bool validSuffix(std::string_view s)
{
    if (s.size() != 8 + 1 + 12 + 1 + 16 || s[8] != '_' || s[21] != '-') {
        return false;
    }
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (i == 8 || i == 21) {
            continue;
        }
        if (i < 8 ? !isLowerAlnum(s[i]) : !isLowerHex(s[i])) {
            return false;
        }
    }
    return true;
}

bool validEnvName(std::string_view n)
{
    if (n.empty()) {
        return false;
    }
    for (std::size_t i = 0; i < n.size(); ++i) {
        const char c = n[i];
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
        if (!(alpha || (i > 0 && c >= '0' && c <= '9'))) {
            return false;
        }
    }
    return true;
}

// ^[A-Za-z0-9.-]*:[0-9]+(\.[0-9]+)?$
bool validX11Display(std::string_view s)
{
    const std::size_t colon = s.rfind(':');
    if (colon == std::string_view::npos) {
        return false;
    }
    for (std::size_t i = 0; i < colon; ++i) {
        const char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) {
            return false;
        }
    }
    const std::string_view rest = s.substr(colon + 1);
    const std::size_t dot = rest.find('.');
    auto digits = [](std::string_view d) {
        return !d.empty() && std::all_of(d.begin(), d.end(), [](char c) {
            return c >= '0' && c <= '9';
        });
    };
    if (dot == std::string_view::npos) {
        return digits(rest);
    }
    return digits(rest.substr(0, dot)) && digits(rest.substr(dot + 1));
}

// Valid UTF-8 without C0 and C1 control characters (U+0000–U+001F, U+007F, U+0080–U+009F).
bool cleanUtf8(std::string_view s)
{
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) {
                return false;
            }
            ++i;
            continue;
        }
        std::size_t len;
        unsigned cp;
        if ((c & 0xe0) == 0xc0) {
            len = 2;
            cp = c & 0x1fu;
        } else if ((c & 0xf0) == 0xe0) {
            len = 3;
            cp = c & 0x0fu;
        } else if ((c & 0xf8) == 0xf0) {
            len = 4;
            cp = c & 0x07u;
        } else {
            return false;
        }
        if (i + len > s.size()) {
            return false;
        }
        for (std::size_t k = 1; k < len; ++k) {
            const auto cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xc0) != 0x80) {
                return false;
            }
            cp = (cp << 6) | (cc & 0x3fu);
        }
        if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff)) {
            return false; // overlong, out of range or a surrogate
        }
        if (cp >= 0x80 && cp <= 0x9f) {
            return false; // C1
        }
        i += len;
    }
    return true;
}

std::string baseName(const std::string &path)
{
    const std::size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string userName(unsigned uid)
{
    std::vector<char> buf(16384);
    struct passwd pw{};
    struct passwd *res = nullptr;
    if (getpwuid_r(uid, &pw, buf.data(), buf.size(), &res) == 0 && res && res->pw_name) {
        return res->pw_name;
    }
    return "#" + std::to_string(uid);
}

std::string groupName(unsigned gid)
{
    std::vector<char> buf(16384);
    struct group gr{};
    struct group *res = nullptr;
    if (getgrgid_r(gid, &gr, buf.data(), buf.size(), &res) == 0 && res && res->gr_name) {
        return res->gr_name;
    }
    return "#" + std::to_string(gid);
}

// "user:1001" → "user:alice" (or "user:#1001"); reasons and "others" are unchanged.
std::string whoWithNames(const std::string &detail)
{
    const std::size_t colon = detail.find(':');
    if (colon == std::string::npos) {
        return detail;
    }
    const std::string kind = detail.substr(0, colon);
    const auto id = parseUnsigned(std::string_view(detail).substr(colon + 1), 0xffffffffULL);
    if (!id) {
        return detail;
    }
    const auto n = static_cast<unsigned>(*id);
    if (kind == "user" || kind == "acl-user") {
        return kind + ":" + userName(n);
    }
    if (kind == "group" || kind == "acl-group") {
        return kind + ":" + groupName(n);
    }
    return detail;
}

std::string joinArgs(const std::vector<std::string> &args)
{
    std::string out;
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (i) {
            out.push_back('\n');
        }
        out.append(args[i]);
    }
    return out;
}

// Finding arguments of an slb_safety issue. itemPath: the item file; for S04 the runner
// is the issue's object.
std::vector<std::string> issueArgs(const slbsafety::Issue &is, const std::string &itemPath)
{
    const std::string who = whoWithNames(is.detail);
    if (is.code == "S01" || is.code == "S23") {
        return {is.path, who};
    }
    if (is.code == "S02") {
        return {itemPath, is.path, who};
    }
    if (is.code == "S03") {
        return {itemPath, is.path};
    }
    if (is.code == "S04") {
        return {is.path, itemPath, who};
    }
    if (is.code == "S05") {
        return {is.path};
    }
    return {is.path, is.detail}; // S07 mount point, S08 type, S22 target or reason
}

// An activation token or startup id as compositors and launchers make them: 1 … 256 letters,
// digits and . _ - : + = @ (no slash, no space, no control character).
bool plainToken(std::string_view value)
{
    if (value.empty() || value.size() > 256) {
        return false;
    }
    for (const char c : value) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':'
            || c == '+' || c == '=' || c == '@';
        if (!ok) {
            return false;
        }
    }
    return true;
}

std::string signalSpec(std::string_view how, int *sig)
{
    if (how == "TERM") {
        *sig = SIGTERM;
        return "TERM";
    }
    if (how == "KILL") {
        *sig = SIGKILL;
        return "KILL";
    }
    const auto n = parseUnsigned(how, 64);
    if (n && *n >= 1) {
        *sig = static_cast<int>(*n);
        return std::string(how);
    }
    return {};
}

long long nsOf(const struct timespec &ts)
{
    return static_cast<long long>(ts.tv_sec) * 1000000000LL + static_cast<long long>(ts.tv_nsec);
}

// The cgroup path of the item's pid names its scope. Once a quickly exiting item's scope has
// been collected, cgroup v2 still shows the zombie's path with " (deleted)" appended; that is the
// scope too (the item ran), never a systemd-run failure. Returns the live path without the
// suffix, or nullopt.
std::optional<std::string> scopePathOf(const std::optional<std::string> &path, const std::string &unitName)
{
    if (!path) {
        return std::nullopt;
    }
    static constexpr std::string_view kDeleted = " (deleted)";
    std::string p = *path;
    if (p.size() > kDeleted.size() && p.compare(p.size() - kDeleted.size(), std::string::npos, kDeleted) == 0) {
        p.resize(p.size() - kDeleted.size());
    }
    const std::string want = "/" + unitName + ".scope";
    if (p.size() >= want.size() && p.compare(p.size() - want.size(), std::string::npos, want) == 0) {
        return p;
    }
    return std::nullopt;
}

// Slice fallback: only systemd-run's own refusal of the slice counts, i.e. a line of its stderr
// that starts with "Failed to start transient scope unit:" and names the slice. Text the item may
// have printed (it runs in place of systemd-run) never starts a second run.
bool systemdRunRefusedSlice(const std::string &earlyStderr)
{
    static constexpr std::string_view kPrefix = "failed to start transient scope unit:";
    std::size_t pos = 0;
    while (pos < earlyStderr.size()) {
        std::size_t end = earlyStderr.find('\n', pos);
        if (end == std::string::npos) {
            end = earlyStderr.size();
        }
        std::string lower = earlyStderr.substr(pos, end - pos);
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (lower.compare(0, kPrefix.size(), kPrefix) == 0 && lower.find("slice", kPrefix.size()) != std::string::npos) {
            return true;
        }
        pos = end + 1;
    }
    return false;
}

bool sameFile(const struct stat &a, const struct stat &b)
{
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size && nsOf(a.st_mtim) == nsOf(b.st_mtim)
        && nsOf(a.st_ctim) == nsOf(b.st_ctim);
}

int msUntil(Clock::time_point t)
{
    const auto d = std::chrono::duration_cast<std::chrono::milliseconds>(t - Clock::now()).count();
    return d < 0 ? 0 : (d > 3600000 ? 3600000 : static_cast<int>(d));
}

void writeAll(int fd, const std::string &text)
{
    std::size_t off = 0;
    while (off < text.size()) {
        const ssize_t n = ::write(fd, text.data() + off, text.size() - off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return;
        }
        off += static_cast<std::size_t>(n);
    }
}
}

bool dialogText(std::string_view s)
{
    return slbsafety::shownAsWritten(s); // control, bidirectional and every other format character
}

bool pkexecNamedHelper(std::string_view argv0, std::string_view helperPath)
{
    return !helperPath.empty() && argv0 == helperPath;
}

void setLogToSyslog(bool enabled)
{
    g_syslog = enabled;
}

void setTtyEnvironment(const std::vector<std::string> &vars)
{
    g_ttyEnv = vars;
}

void setIdleTimeoutMs(int ms)
{
    g_idleTimeoutMs = ms;
}

void logLine(int priority, const std::string &text)
{
    // one entry is one line: a name with a line break or an escape in it (a refusal is logged
    // before the name is checked) must not look like a second entry, nor reach a terminal
    const std::string line = slbsafety::onOneLine(text);
    if (g_syslog) {
        syslog(priority, "%s", line.c_str());
    } else {
        std::fprintf(stderr, "slb-root-helper: %s\n", line.c_str());
    }
}

// =============================================================================================
// Command line
// =============================================================================================

std::optional<CommandLine> parseCommandLine(int argc, const char *const *argv, std::string *error)
{
    auto fail = [error](const std::string &what) -> std::optional<CommandLine> {
        if (error) {
            *error = what;
        }
        return std::nullopt;
    };
    if (argc < 1 || !argv) {
        return fail("no arguments");
    }
    std::size_t total = 0;
    for (int i = 1; i < argc; ++i) {
        if (!argv[i]) {
            return fail("null argument");
        }
        const std::size_t len = std::strlen(argv[i]);
        if (len > kMaxWordBytes) {
            return fail("argument " + std::to_string(i) + " is longer than 128 KiB");
        }
        total += len + 1;
    }
    if (total > kMaxArgvBytes) {
        return fail("the command line is longer than 512 KiB");
    }
    const int n = argc - 1;
    int pos = 1;
    auto next = [&](const char *what) -> const char * {
        if (pos >= argc) {
            return nullptr;
        }
        (void)what;
        return argv[pos++];
    };
    auto expect = [&](const char *opt) {
        return pos < argc && std::strcmp(argv[pos], opt) == 0 ? (++pos, true) : false;
    };

    CommandLine cmd;
    if (n == 0) {
        return fail("no arguments");
    }
    // An approval says so in its first argument, where polkit picks the action (and the
    // message) by it; nowhere else. The password dialog shows its words joined by spaces, so each
    // must show as written
    if (pos < argc && std::strcmp(argv[pos], "--approve") == 0) {
        for (int i = 1; i < argc; ++i) {
            if (!dialogText(argv[i])) {
                return fail("argument " + std::to_string(i) + " of --approve has control, format or bidirectional characters or invalid UTF-8");
            }
        }
    }
    if (expect("--approve")) {
        const char *key = next("key");
        if (!key || !*key || std::strlen(key) > 4096 || !cleanUtf8(key)) {
            return fail("--approve needs a key of at most 4096 bytes without control characters");
        }
        cmd.mode = CommandLine::Mode::Approve;
        cmd.approveKey = key;
    }
    if (!expect("--proto")) {
        return fail("expected --proto");
    }
    const char *proto = next("protocol version");
    if (!proto || std::string_view(proto) != std::to_string(slbproto::kVersion)) {
        return fail("unsupported protocol version");
    }
    if (!expect("--method")) {
        return fail("expected --method");
    }
    const char *method = next("method");
    if (!method) {
        return fail("missing method");
    }
    cmd.method = method;
    if (cmd.method != "pkexec" && cmd.method != "sudo" && cmd.method != "kdesu" && cmd.method != "run0" && cmd.method != "sudo-nopasswd") {
        return fail("unknown method " + cmd.method);
    }
    if (!expect("--channel")) {
        return fail("expected --channel");
    }
    const char *channel = next("channel");
    if (!channel || channel[0] != '/') {
        return fail("the channel must be an absolute path");
    }
    cmd.channel = channel;

    if (cmd.mode != CommandLine::Mode::Approve && expect("--adopt")) {
        const char *src = next("source");
        const char *name = next("name");
        if (!src || !name) {
            return fail("--adopt needs a source and a name");
        }
        if (src[0] != '/') {
            return fail("the adopt source must be an absolute path");
        }
        cmd.mode = CommandLine::Mode::Adopt;
        cmd.adoptSrc = src;
        cmd.adoptName = name;
        if (expect("--sha256")) {
            // the approved content; the copy must match it
            const char *sha = next("sha256");
            if (!sha || std::strlen(sha) != 64 || std::strspn(sha, "0123456789abcdef") != 64) {
                return fail("--sha256 needs 64 lowercase hex digits");
            }
            cmd.adoptSha256 = sha;
        }
        if (pos != argc) {
            return fail("unexpected argument after --adopt");
        }
        return cmd;
    }
    if (cmd.mode != CommandLine::Mode::Approve && expect("--unadopt")) {
        const char *name = next("name");
        if (!name) {
            return fail("--unadopt needs a name");
        }
        cmd.mode = CommandLine::Mode::Unadopt;
        cmd.adoptName = name;
        if (pos != argc) {
            return fail("unexpected argument after --unadopt");
        }
        return cmd;
    }
    if (pos < argc && std::strcmp(argv[pos], "--approve") == 0) {
        return fail("--approve must be the first argument");
    }
    if (cmd.mode == CommandLine::Mode::Approve) {
        // --approve KEY <the usual three> [--terminal] [--name NAME] --cwd DIR
        // [--env NAME=VALUE]… [--limit KEY=VALUE]… [--adopt SRC NAME --sha256 HEX] <one item>
        cmd.approveTerminal = expect("--terminal");
        if (expect("--name")) {
            const char *name = next("name");
            if (!name || !*name || std::strlen(name) > 256) {
                return fail("--name needs 1 to 256 bytes");
            }
            cmd.approveName = name;
        }
        if (!expect("--cwd")) {
            return fail("--approve needs --cwd");
        }
        const char *cwd = next("cwd");
        if (!cwd || cwd[0] != '/' || std::strlen(cwd) > 4096) {
            return fail("--cwd needs an absolute path");
        }
        cmd.approveCwd = cwd;
        std::size_t envBytes = 0;
        while (expect("--env")) {
            const char *e = next("variable");
            const std::string_view entry = e ? std::string_view(e) : std::string_view();
            const std::size_t eq = entry.find('=');
            if (!e || eq == std::string_view::npos || !validEnvName(entry.substr(0, eq))) {
                return fail("--env needs NAME=VALUE");
            }
            envBytes += entry.size();
            if (cmd.approveEnv.size() + 1 > kMaxEnvVars || envBytes > kMaxEnvBytes) {
                return fail("too many --env variables");
            }
            const std::string_view name = entry.substr(0, eq);
            if (std::any_of(cmd.approveEnv.begin(), cmd.approveEnv.end(), [name](const std::string &e) {
                    return std::string_view(e).substr(0, e.find('=')) == name;
                })) {
                return fail("--env names a variable twice"); // the dialog would show both values, the program get one
            }
            cmd.approveEnv.emplace_back(entry);
        }
        while (expect("--limit")) {
            const char *l = next("limit");
            const std::string_view word = l ? std::string_view(l) : std::string_view();
            const std::size_t eq = word.find('=');
            const std::string_view key = word.substr(0, eq);
            const bool known = key == "nice" || key == "ioclass" || key == "ioprio" || key == "cpuquota" || key == "memorymax" || key == "memoryhigh"
                || key == "cpuweight";
            const std::string_view value = eq == std::string_view::npos ? std::string_view() : word.substr(eq + 1);
            const bool number = !value.empty() && value.size() <= 20
                && std::all_of(value.begin() + (value[0] == '-' ? 1 : 0), value.end(), [](char c) {
                       return c >= '0' && c <= '9';
                   })
                && value != "-";
            const bool again = std::any_of(cmd.approveLimits.begin(), cmd.approveLimits.end(), [key](const std::string &w) {
                return std::string_view(w).substr(0, w.find('=')) == key;
            });
            if (!known || !number || again) {
                return fail("--limit needs a known KEY=VALUE, once each");
            }
            cmd.approveLimits.emplace_back(word);
        }
        if (expect("--adopt")) {
            const char *src = next("source");
            const char *name = next("name");
            if (!src || !name || src[0] != '/') {
                return fail("--adopt needs an absolute source and a name");
            }
            cmd.adoptSrc = src;
            cmd.adoptName = name;
            // the copy becomes approved: only with the content the widget showed, never what the
            // source holds when the helper copies it after the password dialog
            if (!expect("--sha256")) {
                return fail("--approve --adopt needs --sha256");
            }
            const char *sha = next("sha256");
            if (!sha || std::strlen(sha) != 64 || std::strspn(sha, "0123456789abcdef") != 64) {
                return fail("--sha256 needs 64 lowercase hex digits");
            }
            cmd.adoptSha256 = sha;
        }
        if (pos < argc && std::strcmp(argv[pos], "--tty") == 0) {
            return fail("--approve does not take --tty");
        }
    } else if (expect("--tty")) {
        cmd.tty = true;
        if (!expect("--hold")) {
            return fail("--tty needs --hold");
        }
        const char *hold = next("hold");
        if (!hold) {
            return fail("missing hold value");
        }
        const std::string_view h(hold);
        if (h == "always") {
            cmd.hold = Hold::Always;
        } else if (h == "never") {
            cmd.hold = Hold::Never;
        } else if (h == "onerror") {
            cmd.hold = Hold::OnError;
        } else {
            return fail("unknown hold value " + std::string(h));
        }
    }
    while (pos < argc) {
        if (!expect("--item")) {
            return fail(std::string("unexpected argument ") + argv[pos]);
        }
        if (cmd.items.size() >= kMaxItems) {
            return fail("more than 32 items");
        }
        ItemArgs item;
        const char *idx = next("index");
        const auto i = idx ? parseUnsigned(idx, kMaxItems) : std::nullopt;
        if (!i || *i != cmd.items.size()) {
            return fail("item indexes must be 0, 1, 2, … in order");
        }
        item.index = static_cast<int>(*i);
        const char *flags = next("flags");
        if (!flags) {
            return fail("missing item flags");
        }
        const std::string_view f(flags);
        if (f == "-") {
        } else if (f == "gui") {
            item.gui = true;
        } else if (f == "dangerous-env") {
            item.dangerousEnv = true;
        } else if (f == "gui,dangerous-env") {
            item.gui = true;
            item.dangerousEnv = true;
        } else {
            return fail("bad item flags " + std::string(f));
        }
        const char *argIdx = next("argidx");
        const char *count = next("count");
        const auto ai = argIdx ? parseUnsigned(argIdx, kMaxWords) : std::nullopt;
        const auto cnt = count ? parseUnsigned(count, kMaxWords) : std::nullopt;
        if (!ai || !cnt || *cnt < 1) {
            return fail("bad item argument index or count");
        }
        if (*ai >= *cnt) {
            return fail("the item argument index must be smaller than the count");
        }
        if (static_cast<std::size_t>(argc - pos) < *cnt) {
            return fail("fewer arguments than the item count says");
        }
        item.itemArgIndex = static_cast<int>(*ai);
        for (unsigned long long k = 0; k < *cnt; ++k) {
            item.argv.emplace_back(argv[pos++]);
        }
        if (item.argv[0].empty() || item.argv[0][0] != '/') {
            return fail("the program of an item must be an absolute path");
        }
        cmd.items.push_back(std::move(item));
    }
    if (cmd.items.empty()) {
        return fail("no items");
    }
    if (cmd.tty && cmd.items.size() != 1) {
        return fail("--tty takes exactly one item");
    }
    if (cmd.mode == CommandLine::Mode::Approve && cmd.items.size() != 1) {
        return fail("--approve takes exactly one item");
    }
    return cmd;
}

// =============================================================================================
// Invoking user
// =============================================================================================

std::optional<Invoker> resolveInvoker(const InheritedEnv &env, const std::string &channelPath, const slbsafety::FsOps &ops,
                                      const std::function<std::optional<struct passwd>(unsigned)> &getpw, std::string *error)
{
    auto fail = [error](const std::string &what) -> std::optional<Invoker> {
        if (error) {
            *error = what;
        }
        return std::nullopt;
    };
    Invoker who;
    std::optional<unsigned long long> pk, su;
    if (env.pkexecUid) {
        pk = parseUnsigned(*env.pkexecUid, 0xffffffffULL);
        if (!pk) {
            return fail("PKEXEC_UID is not a valid uid");
        }
    }
    if (env.sudoUid) {
        su = parseUnsigned(*env.sudoUid, 0xffffffffULL);
        if (!su) {
            return fail("SUDO_UID is not a valid uid");
        }
    }
    if (pk && su && *pk != *su) {
        return fail("PKEXEC_UID and SUDO_UID differ");
    }
    if (pk) {
        who.uid = static_cast<unsigned>(*pk);
        who.source = "PKEXEC_UID";
    } else if (su) {
        who.uid = static_cast<unsigned>(*su);
        who.source = "SUDO_UID";
    } else {
        // /run/user/<n>/superlaunchbox/root-<16 hex>.sock with the directory lstat-owned by n
        const std::string prefix = "/run/user/";
        if (channelPath.compare(0, prefix.size(), prefix) != 0) {
            return fail("cannot tell the invoking user");
        }
        const std::size_t slash = channelPath.find('/', prefix.size());
        if (slash == std::string::npos) {
            return fail("cannot tell the invoking user");
        }
        const auto n = parseUnsigned(std::string_view(channelPath).substr(prefix.size(), slash - prefix.size()), 0xffffffffULL);
        const std::string dir = channelPath.substr(0, slash) + "/superlaunchbox";
        const std::string rest = channelPath.substr(slash);
        const std::string base = "/superlaunchbox/root-";
        if (!n || rest.size() != base.size() + 16 + 5 || rest.compare(0, base.size(), base) != 0
            || rest.compare(rest.size() - 5, 5, ".sock") != 0) {
            return fail("cannot tell the invoking user");
        }
        for (std::size_t i = base.size(); i < base.size() + 16; ++i) {
            if (!isLowerHex(rest[i])) {
                return fail("cannot tell the invoking user");
            }
        }
        struct stat st{};
        if (ops.lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != *n) {
            return fail("cannot tell the invoking user");
        }
        who.uid = static_cast<unsigned>(*n);
        who.source = "socket-dir";
    }
    if (who.uid == 0) {
        return fail("the widget must run as a normal user");
    }
    const auto pw = getpw ? getpw(who.uid) : std::nullopt;
    if (!pw || !pw->pw_name) {
        return fail("unknown user " + std::to_string(who.uid));
    }
    who.name = pw->pw_name;
    who.gid = pw->pw_gid;
    who.home = pw->pw_dir ? pw->pw_dir : "";
    who.unitUser = slbsafety::unitUser(who.name, who.uid);
    return who;
}

// =============================================================================================
// Session
// =============================================================================================

namespace
{
struct Item {
    ItemArgs args;
    ItemSpec spec;
    bool gotUnit = false, gotCwd = false;
    bool runReceived = false;
    pid_t pid = -1;
    int pidfd = -1;
    int outFd = -1, errFd = -1;
    std::string unitName; // without ".scope"; "" without systemd
    std::string cgroupDir;
    int watch = -1;
    Clock::time_point scopeDeadline, nextScopePoll, nextPopulatedPoll;
    bool mainReaped = false;
    bool exitedBeforeScope = false; // Starting, exited (seen without reaping) and its zombie not in the scope
    int waitStatus = 0;
    bool populated = true;
    std::string earlyStderr; // systemd-run errors before the scope exists (slice fallback)
    bool sliceRetried = false;
    LaunchRequest request;
    std::size_t dropped = 0; // OUT bytes dropped
};
}

struct Session::Private {
    Private(CommandLine c, Invoker w, int fd, Runner &r, const slbsafety::FsOps &o)
        : cmd(std::move(c))
        , who(std::move(w))
        , channel(fd)
        , runner(r)
        , ops(o)
    {
        for (const ItemArgs &a : cmd.items) {
            Item it;
            it.args = a;
            items.push_back(std::move(it));
        }
        // the primary group is trusted only when it is the user's private group: named like
        // the user, and nobody else in it (another member could change what the checks accept)
        trustedGid = slbsafety::privateGroup(who.name, who.uid, who.gid);
        struct stat st{};
        noScope = !(ops.lstat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode));
    }

    CommandLine cmd;
    Invoker who;
    int channel;
    Runner &runner;
    slbsafety::FsOps ops;
    std::vector<Item> items;
    unsigned trustedGid = static_cast<unsigned>(-1);
    bool noScope = false;
    bool sliceInUse = true;

    std::deque<std::string> outgoing;
    std::size_t outgoingBytes = 0;
    std::size_t outgoingFront = 0; // bytes of outgoing.front() already sent

    bool noMoreRuns = false; // BYE, EOF, protocol error, idle limit, SIGTERM: no further RUN
    bool inputClosed = false; // the channel is not read any more (EOF, protocol error); STOP still works after BYE
    bool outputClosed = false; // channel EOF or write error: output is discarded
    bool protocolError = false;
    bool anyStarted = false;
    bool hangup = false; // tty: the terminal went away
    int ttyExit = 125;
    /// tty: refused before anything started because it is not (or no longer) approved to start
    /// without a password: the widget shows the approval, so no "Press Enter" here
    bool ttyNoHold = false;
    std::string ttyMessage;
    Clock::time_point idleSince = Clock::now();
    std::vector<pid_t> helperChildren; // systemctl kill
    slbproto::LineBuffer lines;
    int inotifyFd = -1;

    // --- output ---
    void send(const slbproto::Message &m, bool control = true)
    {
        if (outputClosed) {
            return;
        }
        std::string line = slbproto::formatLine(m);
        if (line.empty()) {
            logLine(LOG_ERR, "internal error: cannot encode " + m.verb);
            return;
        }
        if (!control && outgoingBytes + line.size() > kMaxQueueBytes) {
            return; // caller counts the drop
        }
        outgoingBytes += line.size();
        outgoing.push_back(std::move(line));
    }
    void check(std::size_t i, const char *verdict, const std::string &code, const std::string &detail)
    {
        send({"CHECK", {std::to_string(i), verdict, code, slbproto::b64encode(detail)}});
    }
    void exitMsg(std::size_t i, const std::string &how, long long value)
    {
        send({"EXIT", {std::to_string(i), how, std::to_string(value)}});
    }

    void protoError(const std::string &detail)
    {
        if (inputClosed && protocolError) {
            return;
        }
        protocolError = true;
        send({"ERROR", {"proto", slbproto::b64encode(detail)}});
        logLine(LOG_WARNING, "protocol error: " + detail);
        endRuns(true);
        inputClosed = true;
    }

    // No more RUN: items that never got one are reported unless the channel is gone.
    void endRuns(bool report)
    {
        noMoreRuns = true;
        for (std::size_t i = 0; i < items.size(); ++i) {
            Item &it = items[i];
            if (!it.runReceived && it.spec.state == ItemSpec::State::Spec) {
                it.spec.state = ItemSpec::State::Done;
                if (report) {
                    exitMsg(i, "failed", ECANCELED);
                }
            }
        }
    }

    bool running() const
    {
        for (const Item &it : items) {
            const auto s = it.spec.state;
            if (s == ItemSpec::State::Starting || s == ItemSpec::State::Running || s == ItemSpec::State::MainExited
                || s == ItemSpec::State::Checking) {
                return true;
            }
        }
        return false;
    }

    // --- message handling ---
    std::optional<std::size_t> index(const std::string &field)
    {
        const auto v = parseUnsigned(field, 0xffffffffULL);
        if (!v || *v >= items.size()) {
            return std::nullopt;
        }
        return static_cast<std::size_t>(*v);
    }

    void handle(std::string_view line);
    void handleSpec(const slbproto::Message &m, Item &it, std::size_t i);
    void startItem(std::size_t i);
    void spawnItem(std::size_t i);
    void stopItem(std::size_t i, int sig);
    void pollItems();
    void reap();
    void finishItem(std::size_t i);
    void drain(Item &it);
    void readPipe(std::size_t i, int stream);
    void scopeAppeared(std::size_t i, const std::string &path);
    std::string rootRuntimeDir();
    int runAdopt();
    int runUnadopt();
    void approveItem(std::size_t i);
    void refuseItem(std::size_t i, const std::string &code, const std::vector<std::string> &args, const std::string &ttyText);
};

void Session::Private::handle(std::string_view line)
{
    if (inputClosed) {
        return;
    }
    const auto parsed = slbproto::parseLine(line);
    if (!parsed) {
        protoError("unparsable line");
        return;
    }
    const slbproto::Message &m = *parsed;
    if (m.verb == "BYE") {
        if (!m.fields.empty()) {
            protoError("BYE takes no fields");
            return;
        }
        if (noMoreRuns && !protocolError) {
            return; // a second BYE is harmless
        }
        endRuns(true);
        return;
    }
    if (cmd.mode == CommandLine::Mode::Adopt || cmd.mode == CommandLine::Mode::Unadopt) {
        protoError("unexpected " + m.verb + " in adopt mode");
        return;
    }
    if (m.fields.empty()) {
        protoError(m.verb + " without fields");
        return;
    }
    const auto i = index(m.fields[0]);
    if (!i) {
        protoError("bad item index in " + m.verb);
        return;
    }
    Item &it = items[*i];
    if (m.verb == "RUN") {
        if (m.fields.size() != 1) {
            protoError("RUN takes one field");
            return;
        }
        if (noMoreRuns) {
            protoError("RUN after BYE");
            return;
        }
        if (it.runReceived || it.spec.state != ItemSpec::State::Spec) {
            protoError("RUN " + std::to_string(*i) + " again");
            return;
        }
        if (!it.gotUnit || !it.gotCwd) {
            protoError("RUN " + std::to_string(*i) + " without UNIT and CWD");
            return;
        }
        it.runReceived = true;
        startItem(*i);
        return;
    }
    if (m.verb == "STOP") {
        int sig = 0;
        if (m.fields.size() != 2 || signalSpec(m.fields[1], &sig).empty()) {
            protoError("bad STOP");
            return;
        }
        if (passwordless() && sig != SIGTERM && sig != SIGKILL) {
            protoError("bad STOP: only TERM and KILL without a password");
            return;
        }
        if (it.spec.state == ItemSpec::State::Spec) {
            it.spec.state = ItemSpec::State::Done; // stopped before RUN: never started
            it.runReceived = true;
            exitMsg(*i, "failed", ECANCELED);
            return;
        }
        stopItem(*i, sig);
        return;
    }
    if (it.runReceived || it.spec.state != ItemSpec::State::Spec) {
        protoError(m.verb + " for item " + std::to_string(*i) + " after RUN");
        return;
    }
    handleSpec(m, it, *i);
}

void Session::Private::handleSpec(const slbproto::Message &m, Item &it, std::size_t i)
{
    const std::vector<std::string> &f = m.fields;
    auto decode = [this](const std::string &field, std::string *out) {
        const auto d = slbproto::b64decode(field);
        if (!d) {
            protoError("bad base64");
            return false;
        }
        *out = *d;
        return true;
    };
    if (m.verb == "UNIT") {
        std::string desc;
        if (f.size() != 3 || !validSuffix(f[1]) || !decode(f[2], &desc)) {
            if (!protocolError) {
                protoError("bad UNIT");
            }
            return;
        }
        if (desc.size() > 256 || !cleanUtf8(desc)) {
            protoError("bad unit description");
            return;
        }
        for (std::size_t k = 0; k < items.size(); ++k) {
            if (k != i && items[k].gotUnit && items[k].spec.unitSuffix == f[1]) {
                protoError("unit suffix used twice");
                return;
            }
        }
        it.spec.unitSuffix = f[1];
        it.spec.description = desc;
        it.gotUnit = true;
    } else if (m.verb == "CWD") {
        std::string cwd;
        if (f.size() != 2 || !decode(f[1], &cwd)) {
            if (!protocolError) {
                protoError("bad CWD");
            }
            return;
        }
        if (cwd.empty() || cwd[0] != '/' || cwd.find('\0') != std::string::npos || cwd.size() > 4096) {
            protoError("bad working directory");
            return;
        }
        it.spec.cwd = cwd;
        it.gotCwd = true;
    } else if (m.verb == "ITEMARG") {
        const auto v = f.size() == 2 ? parseUnsigned(f[1], kMaxWords) : std::nullopt;
        if (!v || static_cast<int>(*v) != it.args.itemArgIndex) {
            protoError("ITEMARG does not match the command line");
            return;
        }
    } else if (m.verb == "ENV") {
        std::string entry;
        if (f.size() != 2 || !decode(f[1], &entry)) {
            if (!protocolError) {
                protoError("bad ENV");
            }
            return;
        }
        const std::size_t eq = entry.find('=');
        if (eq == std::string::npos || !validEnvName(std::string_view(entry).substr(0, eq))) {
            protoError("bad environment variable");
            return;
        }
        std::size_t bytes = entry.size();
        for (const std::string &e : it.spec.env) {
            bytes += e.size();
        }
        if (it.spec.env.size() + 1 > kMaxEnvVars || bytes > kMaxEnvBytes) {
            protoError("too many environment variables");
            return;
        }
        it.spec.env.push_back(entry);
    } else if (m.verb == "DISPLAY") {
        if (!it.args.gui) {
            protoError("DISPLAY for an item without the gui flag");
            return;
        }
        std::string wl, x11, xa;
        if (f.size() != 4 || !decode(f[1], &wl) || !decode(f[2], &x11) || !decode(f[3], &xa)) {
            if (!protocolError) {
                protoError("bad DISPLAY");
            }
            return;
        }
        const std::string runUser = "/run/user/" + std::to_string(who.uid) + "/";
        const bool wlOk = wl.empty() || (wl.compare(0, runUser.size(), runUser) == 0 && wl.size() > runUser.size() && wl.find("/../") == std::string::npos);
        const bool x11Ok = x11.empty() || validX11Display(x11);
        const bool xaOk = xa.empty() || xa[0] == '/';
        const bool noNul = wl.find('\0') == std::string::npos && xa.find('\0') == std::string::npos;
        if (!wlOk || !x11Ok || !xaOk || !noNul) {
            protoError("bad DISPLAY values");
            return;
        }
        it.spec.waylandAbs = wl;
        it.spec.x11Display = x11;
        it.spec.xauthority = xa;
    } else if (m.verb == "LIMIT") {
        if (f.size() != 3) {
            protoError("bad LIMIT");
            return;
        }
        const std::string &key = f[1];
        const std::string &val = f[2];
        auto range = [&](long long lo, long long hi) {
            return parseSigned(val, lo, hi);
        };
        if (key == "nice") {
            const auto v = range(-20, 19);
            if (!v) {
                protoError("bad nice value");
                return;
            }
            it.spec.nice = static_cast<int>(*v);
        } else if (key == "ioclass") {
            const auto v = range(1, 3);
            if (!v) {
                protoError("bad I/O class");
                return;
            }
            it.spec.ioClass = static_cast<int>(*v);
        } else if (key == "ioprio") {
            const auto v = range(0, 7);
            if (!v) {
                protoError("bad I/O priority");
                return;
            }
            it.spec.ioPrio = static_cast<int>(*v);
        } else if (key == "cpuquota") {
            const auto v = range(1, 100000);
            if (!v) {
                protoError("bad CPU quota");
                return;
            }
            it.spec.cpuQuotaPercent = static_cast<unsigned long long>(*v);
        } else if (key == "memorymax" || key == "memoryhigh") {
            const auto v = parseUnsigned(val, 1ULL << 62);
            if (!v || *v < 1048576ULL) {
                protoError("bad memory limit");
                return;
            }
            (key == "memorymax" ? it.spec.memoryMax : it.spec.memoryHigh) = *v;
        } else if (key == "cpuweight") {
            const auto v = range(1, 10000);
            if (!v) {
                protoError("bad CPU weight");
                return;
            }
            it.spec.cpuWeight = static_cast<unsigned long long>(*v);
        } else {
            protoError("unknown LIMIT " + key);
            return;
        }
    } else if (m.verb == "PIN") {
        if (f.size() != 7 || f[1].size() != 64 || !std::all_of(f[1].begin(), f[1].end(), isLowerHex)) {
            protoError("bad PIN");
            return;
        }
        const auto dev = parseUnsigned(f[2], ~0ULL);
        const auto ino = parseUnsigned(f[3], ~0ULL);
        const auto size = parseSigned(f[4], 0, LLONG_MAX);
        const auto mt = parseSigned(f[5], LLONG_MIN + 1, LLONG_MAX);
        const auto ct = parseSigned(f[6], LLONG_MIN + 1, LLONG_MAX);
        if (!dev || !ino || !size || !mt || !ct) {
            protoError("bad PIN numbers");
            return;
        }
        it.spec.pin = ItemSpec::Pin{f[1], *dev, *ino, *size, *mt, *ct};
    } else if (m.verb == "OPT") {
        if (f.size() != 3 || f[1] != "allowDangerousEnv" || (f[2] != "0" && f[2] != "1")) {
            protoError("bad OPT");
            return;
        }
        if (f[2] == "1" && !it.args.dangerousEnv) {
            protoError("allowDangerousEnv without the dangerous-env flag");
            return;
        }
        it.spec.allowDangerousEnv = f[2] == "1";
    } else {
        protoError("unknown verb " + m.verb);
    }
}

std::string Session::Private::rootRuntimeDir()
{
    struct stat st{};
    if (ops.lstat("/run/user/0", &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0 && (st.st_mode & 07777) == 0700) {
        return "/run/user/0";
    }
    const std::string base = "/run/superlaunchbox";
    const std::string dir = base + "/runtime-root";
    ::mkdir(base.c_str(), 0755); // fails harmlessly when it exists (checked below) or when not root
    ::mkdir(dir.c_str(), 0700);
    struct stat bst{}, dst{};
    if (ops.lstat(base, &bst) == 0 && S_ISDIR(bst.st_mode) && bst.st_uid == 0 && (bst.st_mode & 022) == 0 && ops.lstat(dir, &dst) == 0
        && S_ISDIR(dst.st_mode) && dst.st_uid == 0 && (dst.st_mode & 07777) == 0700) {
        return dir;
    }
    return {};
}

void Session::Private::refuseItem(std::size_t i, const std::string &code, const std::vector<std::string> &args, const std::string &ttyText)
{
    Item &it = items[i];
    check(i, "refuse", code, joinArgs(args));
    exitMsg(i, "refused", 0);
    it.spec.state = ItemSpec::State::Done;
    if (cmd.tty) {
        // a refused name may hold escapes or line breaks: never sent to the terminal as they are
        writeAll(STDERR_FILENO, "slb-root-helper: refused (" + code + "): " + slbsafety::onOneLine(ttyText) + "\n");
        ttyExit = 125;
    }
    if (!running()) {
        idleSince = Clock::now();
    }
}

// A session with a password records what the item runs, after the optional protected
// copy, instead of starting it. Only protected files can be approved.
void Session::Private::approveItem(std::size_t i)
{
    Item &it = items[i];
    it.spec.state = ItemSpec::State::Checking;
    const std::string itemPath = it.args.argv[static_cast<std::size_t>(it.args.itemArgIndex)];
    // what is recorded is what the password dialog showed: the command line's folder, variables
    // and limits; a channel that says otherwise (replaced while the dialog was open) is refused
    {
        std::vector<std::string> limitsNow = approvalLimits(it.spec);
        std::vector<std::string> limitsShown = cmd.approveLimits;
        std::sort(limitsNow.begin(), limitsNow.end());
        std::sort(limitsShown.begin(), limitsShown.end());
        if (it.spec.cwd != cmd.approveCwd || approvalEnv(it.spec.env, it.spec.allowDangerousEnv) != approvalEnv(cmd.approveEnv, it.spec.allowDangerousEnv)
            || limitsNow != limitsShown) {
            protoError("the working folder, variables or limits differ from the command line of --approve");
            it.spec.state = ItemSpec::State::Done;
            return;
        }
    }
    if (!cmd.adoptSrc.empty()) {
        // the copy must be the item file the command line names, in this user's adopt directory
        if (adoptDestination(cmd.adoptName, who) != itemPath) {
            protoError("the item of --approve is not the protected copy that --adopt makes");
            it.spec.state = ItemSpec::State::Done;
            return;
        }
        bool refused = false;
        for (const slbsafety::Issue &is : slbsafety::checkExecutablePath(cmd.adoptSrc, who.uid, trustedGid, ops)) {
            const bool refuse = is.verdict == slbsafety::Verdict::Refuse;
            refused = refused || refuse;
            check(i, refuse ? "refuse" : "warn", is.code, joinArgs(issueArgs(is, cmd.adoptSrc)));
        }
        ItemSpec::Pin pin;
        std::string dest, error;
        if (!refused) {
            const int rc = adoptFile(cmd.adoptSrc, cmd.adoptName, cmd.adoptSha256, who, ops, &pin, &dest, &error);
            if (rc != 0) {
                check(i, "refuse", "S01", joinArgs({cmd.adoptSrc, error}));
                logLine(LOG_WARNING, "adopt of " + cmd.adoptSrc + " failed: " + error);
                refused = true;
            }
        }
        if (refused) {
            exitMsg(i, "refused", 0);
            it.spec.state = ItemSpec::State::Done;
            return;
        }
        logLine(LOG_NOTICE, "adopt uid=" + std::to_string(who.uid) + " method=" + cmd.method + " src=" + cmd.adoptSrc + " dest=" + dest);
        send({"ADOPTED",
              {slbproto::b64encode(dest), pin.sha256, std::to_string(pin.dev), std::to_string(pin.ino), std::to_string(pin.size),
               std::to_string(pin.mtimeNs), std::to_string(pin.ctimeNs)}});
    }
    const ItemDescription desc = describeItem(it.args, it.spec, cmd.approveTerminal, ops);
    if (!desc.unprotected.empty()) {
        refuseItem(i, "S46", desc.unprotectedFolder ? std::vector<std::string>{desc.unprotected, "folder"} : std::vector<std::string>{desc.unprotected},
                   desc.unprotected);
        return;
    }
    if (!desc.readable) {
        if (!desc.unreadableFile.empty()) { // not the item: the script that starts it, and why
            refuseItem(i, "S01", {desc.unreadableFile, desc.unreadableReason}, desc.unreadableFile);
            return;
        }
        refuseItem(i, "S01", {itemPath, "cannot-open"}, itemPath);
        return;
    }
    if (!desc.dangerous.empty()) {
        std::string names;
        for (const std::string &n : desc.dangerous) {
            names += (names.empty() ? "" : ",") + n;
        }
        refuseItem(i, "S46", {names, "environment"}, names);
        return;
    }
    struct stat st{};
    if (ops.stat(it.spec.cwd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        refuseItem(i, "S34", {it.spec.cwd}, it.spec.cwd);
        return;
    }
    // every text the approval records shows as written (the command line's words were checked
    // already; the real paths of the program, the item, the runners and the folder were not)
    {
        const slbsudoers::Approval &r = desc.record;
        std::vector<std::string> texts{r.program, r.file, r.cwd};
        texts.insert(texts.end(), r.argv.begin(), r.argv.end());
        texts.insert(texts.end(), r.runners.begin(), r.runners.end());
        texts.insert(texts.end(), r.env.begin(), r.env.end());
        texts.insert(texts.end(), r.limits.begin(), r.limits.end());
        if (!std::all_of(texts.begin(), texts.end(), [](const std::string &t) {
                return dialogText(t);
            })) {
            refuseItem(i, "S01", {itemPath, "hidden-text"}, itemPath + " leads to a name with hidden characters");
            return;
        }
    }
    slbsudoers::Approval record = desc.record;
    record.key = cmd.approveKey;
    record.name = cmd.approveName; // what the dialog showed, never the channel's unit description
    std::string error;
    const auto id = recordApproval(std::move(record), who, &error);
    if (!id) {
        send({"ERROR", {"approve", slbproto::b64encode(error)}});
        logLine(LOG_WARNING, "approve of " + itemPath + " failed: " + error);
        exitMsg(i, "failed", EIO);
        it.spec.state = ItemSpec::State::Done;
        return;
    }
    std::string argvText;
    for (const std::string &a : it.args.argv) {
        argvText += (argvText.empty() ? "" : " ") + a;
    }
    for (char &c : argvText) {
        if (static_cast<unsigned char>(c) < 0x20) {
            c = '?';
        }
    }
    logLine(LOG_NOTICE, "approve uid=" + std::to_string(who.uid) + " method=" + cmd.method + " id=" + *id + " argv=" + argvText);
    send({"APPROVED", {std::to_string(i), *id}});
    exitMsg(i, "exited", 0);
    it.spec.state = ItemSpec::State::Done;
}

void Session::Private::startItem(std::size_t i)
{
    if (cmd.mode == CommandLine::Mode::Approve) {
        approveItem(i);
        return;
    }
    Item &it = items[i];
    it.spec.state = ItemSpec::State::Checking;
    // the passwordless copy starts only approved programs, unless the user chose "any"
    if (passwordless() && currentSudoMode(who) != slbsudoers::SudoMode::Any) {
        const RunVerdict verdict = checkApproved(it.args, it.spec, cmd.tty, who, ops);
        if (!verdict.allowed) {
            const std::string &path = it.args.argv[static_cast<std::size_t>(it.args.itemArgIndex)];
            refuseItem(i, verdict.code, verdict.args,
                       verdict.code == "S44" ? path + " is not approved to start without a password"
                                             : path + " changed since it was approved to start without a password");
            ttyNoHold = cmd.tty;
            logLine(LOG_NOTICE, "refused uid=" + std::to_string(who.uid) + " " + verdict.code + " " + path);
            return;
        }
        it.spec.cwd = verdict.cwd; // the checked real path, never the name the caller sent
    }
    const std::vector<std::string> &argv = it.args.argv;
    const std::string &program = argv[0];
    const std::string itemPath = argv[static_cast<std::size_t>(it.args.itemArgIndex)];
    bool refused = false;
    bool anyFinding = false;
    std::vector<std::string> ttyNotes;
    auto report = [&](const char *verdict, const std::string &code, const std::vector<std::string> &args) {
        anyFinding = true;
        if (std::strcmp(verdict, "refuse") == 0) {
            refused = true;
            // a refused name may hold escapes or line breaks: never sent to the terminal as
            // they are, and the values of one finding stay on its line
            std::string note = "slb-root-helper: refused (" + code + "):";
            for (const std::string &arg : args) {
                note += " " + slbsafety::onOneLine(arg);
            }
            ttyNotes.push_back(note);
        }
        check(i, verdict, code, joinArgs(args));
    };
    auto reportIssues = [&](const std::vector<slbsafety::Issue> &issues) {
        for (const slbsafety::Issue &is : issues) {
            report(is.verdict == slbsafety::Verdict::Refuse ? "refuse" : "warn", is.code, issueArgs(is, itemPath));
        }
    };

    // what runs besides the item file: argv[0] as a runner, and the interpreter and program of the
    // item's "#!" line (their own "#!" lines are looked at below)
    std::vector<std::string> runners;

    // program
    {
        // the password dialog and the log show the program and the item file in one line: a name
        // that breaks or reorders that line would show another command than the one that runs
        for (const std::string *word : {&program, &itemPath}) {
            if ((word == &program || it.args.itemArgIndex > 0) && slbsafety::breaksOrReordersLine(*word)) {
                report("refuse", "S01", {*word, "hidden-text"});
            }
        }
        struct stat st{};
        if (ops.stat(program, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) == 0) {
            report("refuse", "S01", {program, "not-executable"});
        }
        if (it.args.itemArgIndex > 0) {
            reportIssues(slbsafety::checkRunnerPath(program, who.uid, trustedGid, ops));
            runners.push_back(program);
        } else {
            reportIssues(slbsafety::checkExecutablePath(program, who.uid, trustedGid, ops));
        }
    }
    // item file
    if (it.args.itemArgIndex > 0) {
        reportIssues(slbsafety::checkExecutablePath(itemPath, who.uid, trustedGid, ops));
    }
    // interpreter from the shebang
    int fd = -1;
    struct stat itemStat{};
    {
        const std::string real = ops.realpath(itemPath);
        struct stat pre{};
        const bool regular = !real.empty() && ops.stat(real, &pre) == 0 && S_ISREG(pre.st_mode);
        if (regular) {
            // only a regular file is opened (never a FIFO or a device), and never as a terminal
            fd = ::open(real.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        }
        if (!real.empty() && !regular && ops.stat(real, &pre) == 0) {
            report("refuse", "S01", {itemPath, "not-regular"});
        } else if (fd < 0) {
            report("refuse", "S01", {itemPath, real.empty() ? "missing" : "cannot-open"});
        } else if (::fstat(fd, &itemStat) != 0 || !S_ISREG(itemStat.st_mode)) {
            report("refuse", "S01", {itemPath, "not-regular"});
            ::close(fd);
            fd = -1;
        } else if (const auto sb = slbsafety::shebangTarget(fd, slbsafety::kRootPath, ops); sb && !sb->interpreter.empty()) {
            reportIssues(slbsafety::checkRunnerPath(sb->interpreter, who.uid, trustedGid, ops));
            runners.push_back(sb->interpreter);
            if (!sb->program.empty() || !sb->programFound) {
                if (!sb->programFound) {
                    report("refuse", "S17", {sb->program.empty() ? sb->interpreter : sb->program});
                } else {
                    reportIssues(slbsafety::checkRunnerPath(sb->program, who.uid, trustedGid, ops));
                    runners.push_back(sb->program);
                }
            }
        }
    }
    // The same for the runners: one that is a script itself is started through the interpreter of
    // its own "#!" line (and the program env starts there), which run as root too. The same check
    // for them, level by level as far as the kernel follows such lines; each file once.
    {
        std::vector<std::string> seen;
        std::size_t levelEnd = runners.size();
        int level = 0;
        for (std::size_t k = 0; k < runners.size() && level < kMaxScriptLevels; ++k) {
            // (a path that is not absolute was refused by the path check; it is never opened)
            const std::string real = !runners[k].empty() && runners[k][0] == '/' ? ops.realpath(runners[k]) : std::string();
            struct stat rst{};
            if (!real.empty() && std::find(seen.begin(), seen.end(), real) == seen.end() && ops.stat(real, &rst) == 0 && S_ISREG(rst.st_mode)) {
                seen.push_back(real);
                // only a regular file is opened; one that cannot be read is left to the path check above
                const int rfd = ops.openRead ? ops.openRead(real) : ::open(real.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
                const auto sb = rfd >= 0 ? slbsafety::shebangTarget(rfd, slbsafety::kRootPath, ops) : std::nullopt;
                if (rfd >= 0) {
                    ::close(rfd);
                }
                if (sb && !sb->interpreter.empty()) {
                    reportIssues(slbsafety::checkRunnerPath(sb->interpreter, who.uid, trustedGid, ops));
                    runners.push_back(sb->interpreter);
                    if (!sb->programFound) {
                        report("refuse", "S17", {sb->program.empty() ? sb->interpreter : sb->program});
                    } else if (!sb->program.empty()) {
                        reportIssues(slbsafety::checkRunnerPath(sb->program, who.uid, trustedGid, ops));
                        runners.push_back(sb->program);
                    }
                }
            }
            if (k + 1 == levelEnd) {
                levelEnd = runners.size();
                ++level;
            }
        }
    }
    // fingerprint
    if (fd >= 0) {
        if (it.spec.pin) {
            const ItemSpec::Pin &p = *it.spec.pin;
            const std::string reason = slbsafety::compareFingerprint(fd, itemStat, p.sha256, p.dev, p.ino, p.size, p.mtimeNs, p.ctimeNs);
            if (!reason.empty()) {
                report("refuse", "S06", {itemPath, reason});
            }
        } else {
            report("warn", "S14", {itemPath});
        }
    }
    // working directory
    {
        struct stat st{};
        if (ops.stat(it.spec.cwd, &st) != 0 || !S_ISDIR(st.st_mode)) {
            report("refuse", "S34", {it.spec.cwd});
        }
    }
    // environment and display
    std::string runtimeDir, wayland, x11, xauth;
    if (it.args.gui) {
        runtimeDir = rootRuntimeDir();
        if (!it.spec.waylandAbs.empty()) {
            struct stat st{};
            if (ops.lstat(it.spec.waylandAbs, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == who.uid) {
                wayland = it.spec.waylandAbs;
            } else {
                report("warn", "S31", {});
            }
        }
        x11 = it.spec.x11Display;
        if (!it.spec.xauthority.empty()) {
            struct stat st{};
            if (ops.lstat(it.spec.xauthority, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == who.uid && (st.st_mode & (S_IWGRP | S_IWOTH)) == 0) {
                xauth = it.spec.xauthority;
            } else {
                report("warn", "S31", {});
            }
        }
    }
    std::vector<std::string> dropped;
    std::vector<std::string> env = slbsafety::buildRootEnv(it.spec.env, it.spec.allowDangerousEnv, wayland, x11, xauth, runtimeDir, &dropped);
    // the activation token only reaches an item that may open windows, and only as a plain
    // token (the caller picks its value; a passwordless start does not compare it)
    env.erase(std::remove_if(env.begin(), env.end(),
                             [&it](const std::string &e) {
                                 for (const std::string_view name : {std::string_view("XDG_ACTIVATION_TOKEN="), std::string_view("DESKTOP_STARTUP_ID=")}) {
                                     if (e.compare(0, name.size(), name) == 0) {
                                         return !it.args.gui || !plainToken(std::string_view(e).substr(name.size()));
                                     }
                                 }
                                 return false;
                             }),
              env.end());
    if (!dropped.empty()) {
        std::string names;
        for (const std::string &n : dropped) {
            names += (names.empty() ? "" : ",") + n;
        }
        report("warn", "S12", {"dropped", names});
    }
    if (it.spec.allowDangerousEnv) {
        std::string names;
        for (const std::string &e : it.spec.env) {
            const std::size_t eq = e.find('=');
            const std::string name = e.substr(0, eq);
            if (slbsafety::isDangerousEntry(name, eq == std::string::npos ? std::string_view() : std::string_view(e).substr(eq + 1)) && name != "PATH") {
                names += (names.empty() ? "" : ",") + name;
            }
        }
        if (!names.empty()) {
            report("warn", "S12", {"allowed", names});
        }
    }
    if (noScope) {
        report("warn", "S32", {baseName(itemPath)});
    }
    if (refused) {
        if (fd >= 0) {
            ::close(fd);
        }
        exitMsg(i, "refused", 0);
        it.spec.state = ItemSpec::State::Done;
        if (cmd.tty) {
            for (const std::string &n : ttyNotes) {
                writeAll(STDERR_FILENO, n + "\n");
            }
            ttyExit = 125;
        }
        if (!running()) {
            idleSince = Clock::now();
        }
        return;
    }
    // just before the spawn: the opened file must still be the checked one
    if (fd >= 0) {
        struct stat again{};
        const bool same = ::fstat(fd, &again) == 0 && sameFile(again, itemStat);
        ::close(fd);
        if (!same) {
            check(i, "refuse", "S06", joinArgs({itemPath, "race"}));
            exitMsg(i, "refused", 0);
            it.spec.state = ItemSpec::State::Done;
            if (cmd.tty) {
                writeAll(STDERR_FILENO, "slb-root-helper: refused (S06): " + slbsafety::onOneLine(itemPath) + " changed during the check\n");
            }
            return;
        }
    }
    if (!anyFinding) {
        check(i, "ok", "-", "");
    }

    // the helper's own names, and TERM/COLORTERM of the terminal in tty mode
    env.push_back("SUPERLAUNCHBOX_INVOKING_UID=" + std::to_string(who.uid));
    env.push_back("SUPERLAUNCHBOX_RUN_ID=" + it.spec.unitSuffix.substr(it.spec.unitSuffix.find('-') + 1));
    if (cmd.tty) {
        for (const std::string &v : g_ttyEnv) {
            const std::string value = v.substr(v.find('=') + 1);
            if (value.find('/') != std::string::npos || value.find('%') != std::string::npos || value.find("..") != std::string::npos) {
                continue; // like the requested TERM (envfilter): no path in a terminal type
            }
            const std::string name = v.substr(0, v.find('=') + 1);
            env.erase(std::remove_if(env.begin(), env.end(),
                                     [&name](const std::string &e) {
                                         return e.compare(0, name.size(), name) == 0;
                                     }),
                      env.end());
            env.push_back(v);
        }
    }

    LaunchRequest &req = it.request;
    req.unitName = noScope ? std::string() : "superlaunchbox-" + who.unitUser + "-" + it.spec.unitSuffix;
    req.description = it.spec.description;
    req.slice = sliceInUse ? "superlaunchbox.slice" : "";
    req.argv = argv;
    req.envp = env;
    req.cwd = it.spec.cwd;
    req.nice = it.spec.nice;
    req.ioClass = it.spec.ioClass;
    req.ioPrio = it.spec.ioPrio;
    req.scopeProperties.clear();
    if (it.spec.memoryMax) {
        req.scopeProperties.push_back("MemoryMax=" + std::to_string(*it.spec.memoryMax));
    }
    if (it.spec.memoryHigh) {
        req.scopeProperties.push_back("MemoryHigh=" + std::to_string(*it.spec.memoryHigh));
    }
    if (it.spec.cpuQuotaPercent) {
        req.scopeProperties.push_back("CPUQuota=" + std::to_string(*it.spec.cpuQuotaPercent) + "%");
    }
    if (it.spec.cpuWeight) {
        req.scopeProperties.push_back("CPUWeight=" + std::to_string(*it.spec.cpuWeight));
    }
    req.tty = cmd.tty;
    std::string argvText;
    for (const std::string &a : argv) {
        argvText += (argvText.empty() ? "" : " ") + a;
    }
    for (char &c : argvText) {
        if (static_cast<unsigned char>(c) < 0x20) {
            c = '?';
        }
    }
    logLine(LOG_NOTICE, "run uid=" + std::to_string(who.uid) + " method=" + cmd.method + " unit=" + (req.unitName.empty() ? "-" : req.unitName)
                            + " argv=" + argvText);
    spawnItem(i);
}

void Session::Private::spawnItem(std::size_t i)
{
    Item &it = items[i];
    int err = 0;
    if (cmd.tty) {
        // Ctrl+C reaches only the item while it runs; the helper ignores SIGINT/SIGQUIT (signalfd).
    }
    const auto child = runner.spawn(it.request, &err);
    if (!child) {
        exitMsg(i, "failed", err ? err : EIO);
        it.spec.state = ItemSpec::State::Done;
        if (cmd.tty) {
            writeAll(STDERR_FILENO, "slb-root-helper: cannot start: " + std::string(std::strerror(err ? err : EIO)) + "\n");
            ttyExit = 125;
        }
        if (!running()) {
            idleSince = Clock::now();
        }
        return;
    }
    anyStarted = true;
    it.pid = child->pid;
    it.outFd = child->outFd;
    it.errFd = child->errFd;
    it.unitName = it.request.unitName;
    it.mainReaped = false;
    it.exitedBeforeScope = false;
    it.populated = true;
    it.earlyStderr.clear();
    it.pidfd = static_cast<int>(::syscall(SYS_pidfd_open, it.pid, 0));
    if (it.pidfd >= 0) {
        ::fcntl(it.pidfd, F_SETFD, FD_CLOEXEC);
    }
    if (it.unitName.empty()) {
        // no systemd: the session of the item's pid stands in for the cgroup
        it.cgroupDir = "sid:" + std::to_string(it.pid);
        it.spec.state = ItemSpec::State::Running;
        send({"STARTED", {std::to_string(i), "-", std::to_string(it.pid)}});
        it.nextPopulatedPoll = Clock::now() + std::chrono::milliseconds(kPopulatedPollMs);
        return;
    }
    it.spec.state = ItemSpec::State::Starting;
    it.scopeDeadline = Clock::now() + std::chrono::milliseconds(kScopeWaitMs);
    it.nextScopePoll = Clock::now();
}

void Session::Private::scopeAppeared(std::size_t i, const std::string &path)
{
    Item &it = items[i];
    it.spec.state = ItemSpec::State::Running;
    it.cgroupDir = "/sys/fs/cgroup" + path;
    send({"STARTED", {std::to_string(i), it.unitName + ".scope", std::to_string(it.pid)}});
    if (inotifyFd >= 0) {
        it.watch = inotify_add_watch(inotifyFd, (it.cgroupDir + "/cgroup.events").c_str(), IN_MODIFY);
    }
    it.nextPopulatedPoll = Clock::now() + std::chrono::milliseconds(kPopulatedPollMs);
}

void Session::Private::stopItem(std::size_t i, int sig)
{
    Item &it = items[i];
    switch (it.spec.state) {
    case ItemSpec::State::Starting:
        if (it.pid > 0 && !it.mainReaped) {
            ::kill(it.pid, sig); // systemd-run execs the item in place once the scope exists
        }
        break;
    case ItemSpec::State::Running:
    case ItemSpec::State::MainExited:
        if (it.unitName.empty()) {
            // no systemd: the item's process group. Once the main process is reaped its number may
            // be handed out again: signal the group only while the item's session still has
            // processes (a group keeps its number while it has members). A terminal item shares the
            // helper's group: then the item alone.
            if (it.pid > 0 && (it.spec.state != ItemSpec::State::MainExited || runner.cgroupPopulated(it.cgroupDir))) {
                if (::kill(-it.pid, sig) != 0 && errno == ESRCH && !it.mainReaped) {
                    ::kill(it.pid, sig);
                }
            }
        } else {
            const int pid = runner.signalScope(it.unitName + ".scope", sig);
            if (pid > 0) {
                helperChildren.push_back(pid);
            }
        }
        break;
    default:
        break; // done already, or not started (handled by the caller)
    }
}

void Session::Private::readPipe(std::size_t i, int stream)
{
    Item &it = items[i];
    int &fd = stream == 1 ? it.outFd : it.errFd;
    if (fd < 0) {
        return;
    }
    std::string buf(kOutChunk, '\0');
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
        if (errno == EAGAIN || errno == EINTR) {
            return;
        }
    }
    if (n <= 0) {
        ::close(fd);
        fd = -1;
        return;
    }
    buf.resize(static_cast<std::size_t>(n));
    if (stream == 2 && it.spec.state == ItemSpec::State::Starting && it.earlyStderr.size() < 4096) {
        it.earlyStderr += buf.substr(0, 4096 - it.earlyStderr.size());
    }
    if (outputClosed) {
        return; // drained and discarded
    }
    const std::size_t before = outgoing.size();
    send({"OUT", {std::to_string(i), std::to_string(stream), slbproto::b64encode(buf)}}, false);
    if (outgoing.size() == before) {
        it.dropped += static_cast<std::size_t>(n);
    }
}

void Session::Private::drain(Item &it)
{
    const std::size_t i = static_cast<std::size_t>(&it - items.data());
    for (int round = 0; round < 64 && (it.outFd >= 0 || it.errFd >= 0); ++round) {
        bool any = false;
        for (int stream : {1, 2}) {
            int fd = stream == 1 ? it.outFd : it.errFd;
            if (fd < 0) {
                continue;
            }
            struct pollfd p{fd, POLLIN, 0};
            if (::poll(&p, 1, 0) > 0) {
                readPipe(i, stream);
                any = true;
            }
        }
        if (!any) {
            break;
        }
    }
}

void Session::Private::finishItem(std::size_t i)
{
    Item &it = items[i];
    drain(it);
    // The scope is empty: whatever is still connected to the pipes belongs to nobody we supervise.
    for (int *fd : {&it.outFd, &it.errFd, &it.pidfd}) {
        if (*fd >= 0) {
            ::close(*fd);
            *fd = -1;
        }
    }
    if (it.watch >= 0 && inotifyFd >= 0) {
        inotify_rm_watch(inotifyFd, it.watch);
        it.watch = -1;
    }
    if (it.dropped > 0) {
        // the drop notice goes before EXIT, so it lands in the run's log
        const std::string note = "[superlaunchbox: " + std::to_string(it.dropped) + " bytes of output dropped]\n";
        it.dropped = 0;
        send({"OUT", {std::to_string(i), "2", slbproto::b64encode(note)}});
    }
    std::string how;
    int value = 0;
    if (WIFEXITED(it.waitStatus)) {
        how = "exited";
        value = WEXITSTATUS(it.waitStatus);
        ttyExit = value;
    } else if (WIFSIGNALED(it.waitStatus)) {
        how = WCOREDUMP(it.waitStatus) ? "dumped" : "killed";
        value = WTERMSIG(it.waitStatus);
        ttyExit = 128 + value;
    } else {
        how = "failed";
        value = EIO;
        ttyExit = 125;
    }
    exitMsg(i, how, value);
    it.spec.state = ItemSpec::State::Done;
    logLine(LOG_NOTICE, "exit unit=" + (it.unitName.empty() ? std::string("-") : it.unitName) + " " + how + " " + std::to_string(value));
    if (cmd.tty) {
        const std::string name = baseName(it.args.argv[static_cast<std::size_t>(it.args.itemArgIndex)]);
        ttyMessage = how == "exited" ? "\n[" + name + " exited with " + std::to_string(value) + "]\n"
                                     : "\n[" + name + " killed by signal " + std::to_string(value) + "]\n";
        writeAll(STDOUT_FILENO, ttyMessage);
    }
    if (!running()) {
        idleSince = Clock::now();
    }
}

void Session::Private::reap()
{
    auto dispatch = [this](pid_t pid, int status) {
        for (std::size_t i = 0; i < items.size(); ++i) {
            Item &it = items[i];
            if (it.pid == pid && !it.mainReaped) {
                it.mainReaped = true;
                it.waitStatus = status;
                if (it.pidfd >= 0) {
                    ::close(it.pidfd);
                    it.pidfd = -1;
                }
                if (it.spec.state == ItemSpec::State::Running) {
                    it.spec.state = ItemSpec::State::MainExited;
                }
                it.nextPopulatedPoll = Clock::now();
                return;
            }
        }
        helperChildren.erase(std::remove(helperChildren.begin(), helperChildren.end(), pid), helperChildren.end());
    };
    for (Item &it : items) {
        // a Starting item is reaped only after pollItems saw its zombie outside the scope
        if (it.pid > 0 && !it.mainReaped && (it.spec.state != ItemSpec::State::Starting || it.exitedBeforeScope)) {
            int status = 0;
            const pid_t r = ::waitpid(it.pid, &status, WNOHANG);
            if (r == it.pid) {
                dispatch(r, status);
            }
        }
    }
    for (std::size_t k = 0; k < helperChildren.size();) {
        int status = 0;
        if (::waitpid(helperChildren[k], &status, WNOHANG) != 0) {
            helperChildren.erase(helperChildren.begin() + static_cast<std::ptrdiff_t>(k));
        } else {
            ++k;
        }
    }
    int subreaper = 0;
    if (::prctl(PR_GET_CHILD_SUBREAPER, &subreaper) == 0 && subreaper) {
        // orphans reparented to us are reaped silently. waitpid(-1) could take a Starting item
        // before pollItems has seen where its zombie is, so look first and leave that one waiting.
        while (true) {
            siginfo_t si{};
            if (::waitid(P_ALL, 0, &si, WEXITED | WNOHANG | WNOWAIT) != 0 || si.si_pid <= 0) {
                break;
            }
            const bool held = std::any_of(items.begin(), items.end(), [&si](const Item &it) {
                return it.pid == si.si_pid && !it.mainReaped && it.spec.state == ItemSpec::State::Starting && !it.exitedBeforeScope;
            });
            if (held) {
                break; // the next pollItems pass decides whether its scope existed, then reaps it
            }
            int status = 0;
            const pid_t r = ::waitpid(-1, &status, WNOHANG);
            if (r <= 0) {
                break;
            }
            dispatch(r, status);
        }
    }
}

void Session::Private::pollItems()
{
    // Exit first (without reaping), then the scope, then reaping: a zombie still shows its cgroup
    // (with " (deleted)" once systemd has collected the scope), and once the item has exited that
    // path is final. So an item that moved into its scope, ran and exited between two polls is
    // never mistaken for a systemd-run failure; reap() leaves Starting items alone until
    // this loop has seen their zombie outside the scope.
    for (std::size_t i = 0; i < items.size(); ++i) {
        Item &it = items[i];
        if (it.spec.state != ItemSpec::State::Starting || it.mainReaped || it.exitedBeforeScope) {
            continue;
        }
        siginfo_t si{};
        const bool exited = ::waitid(P_PID, static_cast<id_t>(it.pid), &si, WEXITED | WNOHANG | WNOWAIT) == 0 && si.si_pid == it.pid;
        const auto path = scopePathOf(runner.scopeCgroup(it.pid, it.unitName), it.unitName);
        const auto now = Clock::now();
        if (path) {
            scopeAppeared(i, *path);
        } else if (exited) {
            it.exitedBeforeScope = true; // reaped below, as a systemd-run failure
        } else if (now >= it.scopeDeadline) {
            logLine(LOG_WARNING, "scope " + it.unitName + " did not appear; killing systemd-run");
            ::kill(it.pid, SIGKILL);
            it.scopeDeadline = now + std::chrono::hours(24); // reaped next, as a systemd-run failure
        }
        it.nextScopePoll = now + std::chrono::milliseconds(kScopePollMs);
    }
    reap();
    const auto now = Clock::now();
    for (std::size_t i = 0; i < items.size(); ++i) {
        Item &it = items[i];
        if (it.spec.state == ItemSpec::State::Starting && it.mainReaped) {
            // systemd-run failed before the scope existed
            drain(it);
            for (int *fd : {&it.outFd, &it.errFd, &it.pidfd}) {
                if (*fd >= 0) {
                    ::close(*fd);
                    *fd = -1;
                }
            }
            // systemd-run exits 1 (EXIT_FAILURE) when the manager refuses the transient unit
            const bool runFailed = WIFEXITED(it.waitStatus) && WEXITSTATUS(it.waitStatus) == 1;
            if (!it.request.slice.empty() && !it.sliceRetried && runFailed && systemdRunRefusedSlice(it.earlyStderr)) {
                logLine(LOG_WARNING, "systemd-run refused the slice; starting without --slice");
                sliceInUse = false;
                it.sliceRetried = true;
                it.request.slice.clear();
                spawnItem(i);
                continue;
            }
            const int st = WIFEXITED(it.waitStatus) ? WEXITSTATUS(it.waitStatus) : 128 + WTERMSIG(it.waitStatus);
            exitMsg(i, "failed", 1000 + st);
            it.spec.state = ItemSpec::State::Done;
            if (cmd.tty) {
                ttyExit = 125;
            }
            if (!running()) {
                idleSince = Clock::now();
            }
            continue;
        }
        if (it.spec.state == ItemSpec::State::MainExited && now >= it.nextPopulatedPoll) {
            it.populated = !it.cgroupDir.empty() && runner.cgroupPopulated(it.cgroupDir);
            it.nextPopulatedPoll = now + std::chrono::milliseconds(kPopulatedPollMs);
            if (!it.populated) {
                finishItem(i); // main reaped and the scope is empty
            }
        }
    }
}

int Session::Private::runAdopt()
{
    const std::string &src = cmd.adoptSrc;
    bool refused = false;
    for (const slbsafety::Issue &is : slbsafety::checkExecutablePath(src, who.uid, trustedGid, ops)) {
        const bool refuse = is.verdict == slbsafety::Verdict::Refuse;
        refused = refused || refuse;
        check(0, refuse ? "refuse" : "warn", is.code, joinArgs(issueArgs(is, src)));
    }
    if (refused) {
        return 1;
    }
    ItemSpec::Pin pin;
    std::string dest, error;
    const int rc = adoptFile(src, cmd.adoptName, cmd.adoptSha256, who, ops, &pin, &dest, &error);
    if (rc != 0) {
        check(0, "refuse", "S01", joinArgs({src, error}));
        logLine(LOG_WARNING, "adopt of " + src + " failed: " + error);
        return 1;
    }
    logLine(LOG_NOTICE, "adopt uid=" + std::to_string(who.uid) + " method=" + cmd.method + " src=" + src + " dest=" + dest);
    send({"ADOPTED",
          {slbproto::b64encode(dest), pin.sha256, std::to_string(pin.dev), std::to_string(pin.ino), std::to_string(pin.size), std::to_string(pin.mtimeNs),
           std::to_string(pin.ctimeNs)}});
    return 0;
}

int Session::Private::runUnadopt()
{
    std::string error;
    const int rc = unadoptFile(cmd.adoptName, who, &error);
    if (rc != 0) {
        send({"ERROR", {"unadopt", slbproto::b64encode(error)}});
        exitMsg(0, "failed", rc);
        return 1;
    }
    logLine(LOG_NOTICE, "unadopt uid=" + std::to_string(who.uid) + " name=" + cmd.adoptName);
    exitMsg(0, "exited", 0);
    return 0;
}

Session::Session(CommandLine cmd, Invoker who, int channelFd, Runner &runner, const slbsafety::FsOps &ops)
    : d(std::make_unique<Private>(std::move(cmd), std::move(who), channelFd, runner, ops))
{
}

Session::~Session()
{
    for (Item &it : d->items) {
        for (int *fd : {&it.outFd, &it.errFd, &it.pidfd}) {
            if (*fd >= 0) {
                ::close(*fd);
            }
        }
    }
    if (d->inotifyFd >= 0) {
        ::close(d->inotifyFd);
    }
}

void Session::handleLine(std::string_view line)
{
    d->handle(line);
}

std::vector<std::string> Session::takeOutgoing()
{
    std::vector<std::string> out(d->outgoing.begin(), d->outgoing.end());
    if (!out.empty() && d->outgoingFront > 0) {
        out.front().erase(0, d->outgoingFront);
    }
    d->outgoing.clear();
    d->outgoingBytes = 0;
    d->outgoingFront = 0;
    return out;
}

int Session::run()
{
    Private &p = *d;
    // Signals: blocked in this thread and read from a signalfd.
    sigset_t mask, oldMask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    if (p.cmd.tty) {
        sigaddset(&mask, SIGHUP);
        sigaddset(&mask, SIGQUIT);
    }
    pthread_sigmask(SIG_BLOCK, &mask, &oldMask);
    const int sigFd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    p.inotifyFd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (p.channel >= 0) {
        ::fcntl(p.channel, F_SETFL, ::fcntl(p.channel, F_GETFL) | O_NONBLOCK);
    }

    p.send({"HELLO", {std::to_string(slbproto::kVersion), SLB_VERSION_STRING, std::to_string(p.items.size()), p.who.unitUser}});
    p.idleSince = Clock::now();
    int adoptResult = -1;
    if (p.cmd.mode == CommandLine::Mode::Adopt) {
        adoptResult = p.runAdopt();
        p.noMoreRuns = p.inputClosed = true;
    } else if (p.cmd.mode == CommandLine::Mode::Unadopt) {
        adoptResult = p.runUnadopt();
        p.noMoreRuns = p.inputClosed = true;
    }

    bool sigTermSeen = false;
    while (true) {
        p.pollItems();
        // queue drained: report dropped output once
        if (p.outgoing.empty()) {
            for (std::size_t i = 0; i < p.items.size(); ++i) {
                if (p.items[i].dropped > 0) {
                    const std::string note = "[superlaunchbox: " + std::to_string(p.items[i].dropped) + " bytes of output dropped]\n";
                    p.items[i].dropped = 0;
                    p.send({"OUT", {std::to_string(i), "2", slbproto::b64encode(note)}});
                }
            }
        }
        // idle limit
        if (!p.noMoreRuns && !p.running() && Clock::now() - p.idleSince > std::chrono::milliseconds(g_idleTimeoutMs)) {
            p.send({"ERROR", {"timeout", slbproto::b64encode("no RUN within " + std::to_string(g_idleTimeoutMs / 1000) + " s")}});
            logLine(LOG_WARNING, "idle timeout");
            p.endRuns(true);
            p.inputClosed = true;
        }
        const bool done = p.noMoreRuns && !p.running();
        if (done && (p.outgoing.empty() || p.outputClosed || p.channel < 0)) {
            break;
        }
        if (done) {
            // flush what is queued, bounded (the widget reads continuously; this never waits for long)
            const auto deadline = Clock::now() + std::chrono::milliseconds(kFlushTimeoutMs);
            while (!p.outgoing.empty() && !p.outputClosed && Clock::now() < deadline) {
                struct pollfd pf{p.channel, POLLOUT, 0};
                if (::poll(&pf, 1, msUntil(deadline)) <= 0) {
                    break;
                }
                const std::string &front = p.outgoing.front();
                const ssize_t n = ::send(p.channel, front.data() + p.outgoingFront, front.size() - p.outgoingFront, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                    continue;
                }
                if (n <= 0) {
                    p.outputClosed = true;
                    break;
                }
                p.outgoingFront += static_cast<std::size_t>(n);
                if (p.outgoingFront == front.size()) {
                    p.outgoingBytes -= front.size();
                    p.outgoing.pop_front();
                    p.outgoingFront = 0;
                }
            }
            break;
        }

        std::vector<struct pollfd> fds;
        enum class Src { Channel, Signal, Inotify, Out, Err, Pid };
        std::vector<std::pair<Src, std::size_t>> src;
        if (p.channel >= 0 && !p.outputClosed) {
            short ev = 0;
            if (!p.inputClosed) {
                ev |= POLLIN;
            }
            if (!p.outgoing.empty()) {
                ev |= POLLOUT;
            }
            if (ev) {
                fds.push_back({p.channel, ev, 0});
                src.emplace_back(Src::Channel, 0);
            }
        }
        if (sigFd >= 0) {
            fds.push_back({sigFd, POLLIN, 0});
            src.emplace_back(Src::Signal, 0);
        }
        if (p.inotifyFd >= 0) {
            fds.push_back({p.inotifyFd, POLLIN, 0});
            src.emplace_back(Src::Inotify, 0);
        }
        auto timeout = Clock::now() + std::chrono::milliseconds(1000);
        for (std::size_t i = 0; i < p.items.size(); ++i) {
            const Item &it = p.items[i];
            if (it.outFd >= 0) {
                fds.push_back({it.outFd, POLLIN, 0});
                src.emplace_back(Src::Out, i);
            }
            if (it.errFd >= 0) {
                fds.push_back({it.errFd, POLLIN, 0});
                src.emplace_back(Src::Err, i);
            }
            if (it.pidfd >= 0) {
                fds.push_back({it.pidfd, POLLIN, 0});
                src.emplace_back(Src::Pid, i);
            } else if (it.pid > 0 && !it.mainReaped) {
                timeout = std::min(timeout, Clock::now() + std::chrono::milliseconds(100)); // no pidfd: poll waitpid
            }
            if (it.spec.state == ItemSpec::State::Starting) {
                timeout = std::min(timeout, it.nextScopePoll);
            } else if (it.spec.state == ItemSpec::State::MainExited) {
                timeout = std::min(timeout, it.nextPopulatedPoll);
            }
        }
        if (!p.noMoreRuns && !p.running()) {
            timeout = std::min(timeout, p.idleSince + std::chrono::milliseconds(g_idleTimeoutMs) + std::chrono::milliseconds(1));
        }
        const int rc = ::poll(fds.data(), fds.size(), msUntil(timeout));
        if (rc < 0 && errno != EINTR) {
            logLine(LOG_ERR, std::string("poll failed: ") + std::strerror(errno));
            break;
        }
        for (std::size_t k = 0; rc > 0 && k < fds.size(); ++k) {
            const short re = fds[k].revents;
            if (!re) {
                continue;
            }
            const auto [kind, i] = src[k];
            switch (kind) {
            case Src::Channel: {
                if (re & POLLOUT) {
                    while (!p.outgoing.empty()) {
                        const std::string &front = p.outgoing.front();
                        const ssize_t n = ::send(p.channel, front.data() + p.outgoingFront, front.size() - p.outgoingFront, MSG_NOSIGNAL | MSG_DONTWAIT);
                        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
                            break;
                        }
                        if (n <= 0) {
                            p.outputClosed = true;
                            p.endRuns(false);
                            p.inputClosed = true;
                            p.outgoing.clear();
                            p.outgoingBytes = 0;
                            p.outgoingFront = 0;
                            break;
                        }
                        p.outgoingFront += static_cast<std::size_t>(n);
                        if (p.outgoingFront == front.size()) {
                            p.outgoingBytes -= front.size();
                            p.outgoing.pop_front();
                            p.outgoingFront = 0;
                        }
                    }
                }
                if ((re & (POLLHUP | POLLERR)) && p.inputClosed && !p.outputClosed) {
                    // the widget is gone and we no longer read: drop what is queued (no busy loop)
                    p.outputClosed = true;
                    p.outgoing.clear();
                    p.outgoingBytes = 0;
                    p.outgoingFront = 0;
                }
                if ((re & (POLLIN | POLLHUP | POLLERR)) && !p.inputClosed) {
                    char buf[65536];
                    const ssize_t n = ::recv(p.channel, buf, sizeof buf, MSG_DONTWAIT);
                    if (n > 0) {
                        p.lines.feed(std::string_view(buf, static_cast<std::size_t>(n)));
                        while (!p.inputClosed) {
                            const auto line = p.lines.next();
                            if (!line) {
                                break;
                            }
                            p.handle(*line);
                        }
                        if (p.lines.overflow()) {
                            p.protoError("line longer than 1 MiB");
                        }
                    } else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
                        // the widget is gone. Running items keep running; output is discarded.
                        logLine(LOG_NOTICE, "channel closed by the widget");
                        p.endRuns(false);
                        p.inputClosed = true;
                        p.outputClosed = true;
                        p.outgoing.clear();
                        p.outgoingBytes = 0;
                        p.outgoingFront = 0;
                    }
                }
                break;
            }
            case Src::Signal: {
                struct signalfd_siginfo si{};
                while (::read(sigFd, &si, sizeof si) == static_cast<ssize_t>(sizeof si)) {
                    const int sig = static_cast<int>(si.ssi_signo);
                    if (sig == SIGCHLD) {
                        continue; // reaped below
                    }
                    if (p.cmd.tty && (sig == SIGINT || sig == SIGQUIT)) {
                        continue; // Ctrl+C is for the item
                    }
                    if (sig == SIGHUP) {
                        p.hangup = true; // terminal closed: stop the item, no hold
                    } else if (!sigTermSeen) {
                        logLine(LOG_NOTICE, "terminated: stopping the running items");
                    }
                    sigTermSeen = true;
                    for (std::size_t j = 0; j < p.items.size(); ++j) {
                        p.stopItem(j, SIGTERM);
                    }
                    p.endRuns(!p.outputClosed);
                }
                break;
            }
            case Src::Inotify: {
                char buf[4096];
                while (::read(p.inotifyFd, buf, sizeof buf) > 0) {
                }
                for (Item &it : p.items) {
                    if (it.watch >= 0) {
                        it.nextPopulatedPoll = Clock::now();
                    }
                }
                break;
            }
            case Src::Out:
                p.readPipe(i, 1);
                break;
            case Src::Err:
                p.readPipe(i, 2);
                break;
            case Src::Pid:
                break; // reaped below
            }
        }
    }

    if (sigFd >= 0) {
        ::close(sigFd);
    }
    // consume pending blocked signals of our own children before restoring the mask
    pthread_sigmask(SIG_SETMASK, &oldMask, nullptr);

    if (p.cmd.mode == CommandLine::Mode::Adopt || p.cmd.mode == CommandLine::Mode::Unadopt) {
        return adoptResult < 0 ? 1 : adoptResult;
    }
    if (p.cmd.tty) {
        const bool error = p.ttyExit != 0;
        if (!p.hangup && !p.ttyNoHold && (p.cmd.hold == Hold::Always || (p.cmd.hold == Hold::OnError && error))) {
            writeAll(STDOUT_FILENO, "Press Enter to close this window.\n");
            char c = 0;
            while (true) {
                const ssize_t n = ::read(STDIN_FILENO, &c, 1);
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n <= 0 || c == '\n') {
                    break;
                }
            }
        }
        return p.ttyExit;
    }
    if (p.protocolError && !p.anyStarted) {
        return 5;
    }
    return 0;
}
}
