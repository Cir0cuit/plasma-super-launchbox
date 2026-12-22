// SPDX-License-Identifier: GPL-2.0-or-later
//
// slb-root-helper internals: the command line grammar, the invoking user and the channel session
// (messages, checks before a start, start, stop). Plain C++20 with libc and slb_safety only: no
// Qt, no libsystemd, no D-Bus, no shell.
//
//  * parseCommandLine is pure; argv[0] is ignored.
//  * resolveInvoker takes the environment copied before clearenv() (InheritedEnv), the channel
//    path, FsOps and a passwd lookup, all injectable for tests.
//  * Session runs the poll(2) loop over the channel fd, the item pipes, a signalfd and inotify on
//    cgroup.events. Tests drive it without a channel through handleLine() / takeOutgoing() and a
//    FakeRunner (test/cpp/fakerunner.h). Its state lives behind a d-pointer.

#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <pwd.h>
#include <string>
#include <string_view>
#include <vector>

#include "pathcheck.h"

namespace slbhelper
{
class Runner;

enum class Hold { Never, Always, OnError };

struct ItemArgs {
    int index = 0;
    bool gui = false;
    bool dangerousEnv = false;
    int itemArgIndex = 0;
    std::vector<std::string> argv;
};

struct CommandLine {
    enum class Mode { Run, Adopt, Unadopt, Approve } mode = Mode::Run;
    std::string method, channel;
    bool tty = false;
    Hold hold = Hold::Never;
    std::vector<ItemArgs> items;
    std::string adoptSrc, adoptName; // Adopt; Approve with "--adopt SRC NAME" (the copy is the item file)
    std::string adoptSha256; // "--adopt SRC NAME --sha256 HEX": the approved content, "" = none
    std::string approveKey; // Approve: the widget's item key, stored with the approval
    std::string approveName; // Approve: "--name NAME", the item's name the approval is listed under ("" = none)
    bool approveTerminal = false; // Approve: "--terminal", the item runs in a terminal
    // Approve: what the approval records besides the item, on the authenticated command line so the
    // password dialog shows it; the channel's spec must say the same
    std::string approveCwd; // "--cwd DIR"
    std::vector<std::string> approveEnv; // "--env NAME=VALUE", in order
    std::vector<std::string> approveLimits; // "--limit KEY=VALUE" (approvalLimits' words)
};

/// Pure. argv[0] is ignored. An approval is shown in the password dialog as its command line, words
/// joined by spaces: each of its words must be valid UTF-8 without control characters, format
/// characters or line separators (dialogText), its --env names differ, and --adopt needs --sha256
/// (the content the widget approved, never what the source holds later).
std::optional<CommandLine> parseCommandLine(int argc, const char *const *argv, std::string *error);
/// Valid UTF-8 without hidden characters (slbsafety::shownAsWritten, textcheck.h): no C0/C1 control
/// characters, no U+2028/U+2029 and no format character (Unicode category Cf: the bidirectional
/// controls, U+00AD, U+200B–U+200D, U+2060, U+FEFF, …): text that shows as written.
bool dialogText(std::string_view s);
/// pkexec picks the polkit action (and its message) by comparing the program path as given, word
/// for word, and passes that spelling on as argv[0]: started by pkexec, the helper must have been
/// named exactly by its installed path, else the dialog was pkexec's generic one.
bool pkexecNamedHelper(std::string_view argv0, std::string_view helperPath);

/// The only variables read from the inherited environment, copied once at start, before clearenv().
struct InheritedEnv {
    std::optional<std::string> pkexecUid, sudoUid, sudoGid, lang, language, term;
    std::vector<std::string> lcVars;
};

struct Invoker {
    unsigned uid = 0, gid = 0;
    std::string name, home, unitUser;
    std::string source; /* "PKEXEC_UID" | "SUDO_UID" | "socket-dir" */
};

/// Pure apart from FsOps and the passwd lookup (injectable).
std::optional<Invoker> resolveInvoker(const InheritedEnv &env, const std::string &channelPath, const slbsafety::FsOps &ops,
                                      const std::function<std::optional<struct passwd>(unsigned)> &getpw, std::string *error);

struct ItemSpec { // assembled from channel messages
    std::string unitSuffix, description, cwd;
    std::vector<std::string> env;
    std::string waylandAbs, x11Display, xauthority;
    std::optional<int> nice, ioClass, ioPrio;
    std::optional<unsigned long long> cpuQuotaPercent, memoryMax, memoryHigh, cpuWeight;
    struct Pin {
        std::string sha256;
        unsigned long long dev = 0, ino = 0;
        long long size = 0, mtimeNs = 0, ctimeNs = 0;
    };
    std::optional<Pin> pin;
    bool allowDangerousEnv = false;
    enum class State { Spec, Checking, Starting, Running, MainExited, Done } state = State::Spec;
};

/// The poll(2) loop: channel fd, item pipes, signalfd (SIGCHLD SIGTERM SIGINT SIGHUP), inotify on cgroup.events.
class Session
{
public:
    Session(CommandLine cmd, Invoker who, int channelFd, Runner &runner, const slbsafety::FsOps &ops);
    ~Session();
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    int run(); // returns the process exit code
    // exposed for tests (driven without a real channel)
    void handleLine(std::string_view line);
    std::vector<std::string> takeOutgoing();

private:
    struct Private;
    std::unique_ptr<Private> d;
};

// Process-wide knobs main.cpp sets from its environment before the session starts (getenv is
// allowed in main.cpp only, check_noqt).
void setLogToSyslog(bool enabled); // syslog lines (off in tests and the fuzzer)
void logLine(int priority, const std::string &text); // syslog when enabled, stderr otherwise
void setTtyEnvironment(const std::vector<std::string> &vars); // TERM/COLORTERM of a tty session
void setIdleTimeoutMs(int ms); // idle limit (tests shorten it)
}
