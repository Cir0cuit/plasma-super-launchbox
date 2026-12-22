// SPDX-License-Identifier: GPL-2.0-or-later
//
// slb-root-helper: runs Super Launchbox items as root, one elevator invocation per session.
// Started only through pkexec, run0, kdesu or sudo (`sudo -n` for sudo-nopasswd); it runs nothing
// but systemd-run and systemctl from fixed paths, and the item argv given on its own authenticated
// command line.
//
// Startup, in this order:
//   S1 --version → "slb-root-helper <version> proto <n>", exit 0 (any uid)
//   S2 must be root (exit 2)               S3 umask, close fds, signals, not dumpable, subreaper
//   S4 copy the few inherited variables, then clearenv()                S5 parse argv (exit 2)
//   S6 self check: /proc/self/exe is SLB_HELPER_PATH and protected (exit 6)
//   S7 systemd-run / systemctl from /usr/bin or /bin, root-owned and protected (exit 6)
//   S8 invoking user from PKEXEC_UID / SUDO_UID / the socket directory (exit 3)
//   S9 connect to the widget's socket: path, owner and mode checks, SO_PEERCRED (exit 4)
//   S10 syslog the session, HELLO, Session::run()
//
// Passwordless starts: installed a second time as slb-root-helper-nopasswd, the file the
// sudoers rule names. Started as that file (realpath of /proc/self/exe), no password was asked:
// --approve is refused (exit 7), --adopt and --unadopt too unless the user chose "any program",
// and every item must be approved (Session, approve.h); the caller's resource limits, scheduling
// (nice, CPUs, I/O priority, OOM score, utilisation clamps) and personality, NUMA policy and huge
// page setting are replaced by the usual ones, and a caller with memory-deny-write-execute set is
// refused. Started by pkexec, the helper must have been named by its installed path (pkexec
// picks its action, and the dialog's message, by that spelling).
// "--unapprove <id>|all" only removes approvals (it needs no channel and is allowed without a
// password: it only takes rights away). Started by sudo under the copy's name
// (SUDO_COMMAND) while running as the helper itself, the copy is a link: exit 6.
//
// Test build (SLB_HELPER_TESTING → slb-root-helper-test, never installed):
// refuses to run as root; S2 and S6 are skipped; the invoking user falls back to getuid();
// the socket directory may be any directory owned by the current user; systemd-run and systemctl
// come from $SLB_TEST_SYSTEMD_RUN / $SLB_TEST_SYSTEMCTL, the adopt directory from
// $SLB_TEST_ADOPT_DIR, the stub cgroup state from $SLB_TEST_CGROUP_STATE; the SLB_STUB_* and
// SLB_TEST_* variables are passed on to the stubs; log lines go to stderr instead of syslog. The
// passwordless copy is the test helper started under the name slb-root-helper-nopasswd (a link),
// its status directory lies below $SLB_TEST_SUDOERS_ROOT and belongs to the test user, whose own
// files count as protected.

#include <cerrno>
#include <cstdint>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include "adopt.h"
#include "approve.h"
#include "pathcheck.h"
#include "protocol.h"
#include "runner.h"
#include "session.h"
#include "sudoers.h"

#ifndef SLB_VERSION_STRING
#define SLB_VERSION_STRING "0"
#endif
#ifndef SLB_HELPER_PATH
#define SLB_HELPER_PATH "/usr/local/libexec/superlaunchbox/slb-root-helper"
#endif
#ifndef SLB_HELPER_NOPASSWD_PATH
#define SLB_HELPER_NOPASSWD_PATH "/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd"
#endif

extern char **environ;

namespace
{
constexpr int kExitUsage = 2;
constexpr int kExitInvoker = 3;
constexpr int kExitChannel = 4;
constexpr int kExitUnsafe = 6;
constexpr int kExitNeedsPassword = 7; // refused by the passwordless copy
constexpr int kExitFailed = 8; // --unapprove could not change the list

int die(int code, const std::string &message)
{
    std::fprintf(stderr, "slb-root-helper: %s\n", message.c_str());
    return code;
}

std::optional<std::string> envCopy(const char *name)
{
    const char *v = getenv(name);
    if (!v) {
        return std::nullopt;
    }
    return std::string(v);
}

void closeFrom3()
{
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) == 0) {
        return;
    }
    struct rlimit rl{};
    long max = 1024;
    if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        max = static_cast<long>(rl.rlim_cur);
    }
    for (long fd = 3; fd < max; ++fd) {
        ::close(static_cast<int>(fd));
    }
}

#ifndef SLB_HELPER_TESTING
bool executableRootFile(const std::string &path)
{
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && (st.st_mode & 0111) != 0;
}

bool noRefusal(const std::vector<slbsafety::Issue> &issues, std::string *code)
{
    for (const slbsafety::Issue &is : issues) {
        if (is.verdict == slbsafety::Verdict::Refuse) {
            *code = is.code + " " + is.path + " " + is.detail;
            return false;
        }
    }
    return true;
}
#endif

// SUDO_COMMAND is "<command path> <arguments>"; true when the command is a file named
// slb-root-helper-nopasswd (the path sudo matched, in whatever spelling the caller used).
bool namesNoPasswdCopy(const std::string &sudoCommand)
{
    const std::string command = sudoCommand.substr(0, sudoCommand.find(' '));
    const std::size_t slash = command.rfind('/');
    return (slash == std::string::npos ? command : command.substr(slash + 1)) == "slb-root-helper-nopasswd";
}

// sudo keeps the caller's resource limits (all but the core size) and scheduling. A
// caller could set a tiny file size, memory or CPU limit and make an approved program fail
// half-way through a write, or starve it (idle scheduling, one CPU, nice 19, idle I/O, a huge timer
// slack, the first victim of the OOM killer). The usual system values instead; a limit that cannot
// be raised (only the test helper, which does not run as root) is raised as far as the hard limit
// allows, and what an unprivileged process may not undo stays as it is there.
void resetLimits()
{
    struct Wanted {
        int resource;
        rlim_t soft;
        rlim_t hard;
    };
    const Wanted wanted[] = {
        {RLIMIT_FSIZE, RLIM_INFINITY, RLIM_INFINITY}, {RLIMIT_CPU, RLIM_INFINITY, RLIM_INFINITY},
        {RLIMIT_AS, RLIM_INFINITY, RLIM_INFINITY},    {RLIMIT_DATA, RLIM_INFINITY, RLIM_INFINITY},
        {RLIMIT_STACK, 8 * 1024 * 1024, RLIM_INFINITY}, {RLIMIT_NOFILE, 1024, 524288},
    };
    for (const Wanted &w : wanted) {
        struct rlimit next{w.soft, w.hard};
        if (::setrlimit(w.resource, &next) == 0) {
            continue;
        }
        struct rlimit cur{};
        if (::getrlimit(w.resource, &cur) != 0) {
            continue;
        }
        next.rlim_max = cur.rlim_max;
        if (next.rlim_max != RLIM_INFINITY && (next.rlim_cur == RLIM_INFINITY || next.rlim_cur > next.rlim_max)) {
            next.rlim_cur = next.rlim_max;
        }
        ::setrlimit(w.resource, &next);
    }
    // the core size as services get it, the others as PID 1 has them (the kernel's defaults);
    // when PID 1 cannot be read (the test helper) the soft limit is raised to the hard one
    struct rlimit core{0, RLIM_INFINITY};
    if (::setrlimit(RLIMIT_CORE, &core) != 0) {
        core.rlim_max = 0;
        struct rlimit cur{};
        if (::getrlimit(RLIMIT_CORE, &cur) == 0) {
            core.rlim_max = cur.rlim_max;
            ::setrlimit(RLIMIT_CORE, &core);
        }
    }
    for (const int resource : {RLIMIT_SIGPENDING, RLIMIT_MSGQUEUE, RLIMIT_MEMLOCK, RLIMIT_NPROC, RLIMIT_LOCKS, RLIMIT_RTPRIO, RLIMIT_RTTIME,
                               RLIMIT_NICE}) {
        struct rlimit system{};
        if (::prlimit(1, static_cast<__rlimit_resource>(resource), nullptr, &system) == 0
            && ::setrlimit(static_cast<__rlimit_resource>(resource), &system) == 0) {
            continue;
        }
        struct rlimit cur{};
        if (::getrlimit(static_cast<__rlimit_resource>(resource), &cur) == 0 && cur.rlim_cur != cur.rlim_max) {
            cur.rlim_cur = cur.rlim_max;
            ::setrlimit(static_cast<__rlimit_resource>(resource), &cur);
        }
    }
}

#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#endif
#ifndef PR_GET_MDWE
#define PR_GET_MDWE 66
#endif

// sched_setattr (glibc has a wrapper only since 2.41): the fields up to the utilisation clamps
struct SchedAttr {
    std::uint32_t size;
    std::uint32_t policy;
    std::uint64_t flags;
    std::int32_t nice;
    std::uint32_t priority;
    std::uint64_t runtime, deadline, period;
    std::uint32_t utilMin, utilMax;
};
constexpr std::uint64_t kSchedFlagKeepPolicy = 0x08;
constexpr std::uint64_t kSchedFlagKeepParams = 0x10;
constexpr std::uint64_t kSchedFlagUtilClampMin = 0x20;
constexpr std::uint64_t kSchedFlagUtilClampMax = 0x40;

// Normal scheduling on every CPU, nice 0, the default I/O priority and timer slack,
// no OOM preference. An approved nice or I/O class is applied to the item itself (runner.cpp).
// The same class of inherited process state besides scheduling: the personality (setarch: a
// 32-bit uname, a 2.6 kernel version; PER_LINUX32 and UNAME26 survive the setuid exec), utilisation
// clamps (kept by sched_setscheduler), a NUMA memory policy and a disabled transparent huge pages
// setting go back to the defaults. A forced speculation-control disable only makes the item slower
// and cannot be undone; memory-deny-write-execute cannot be undone either and breaks programs that
// generate code, so such a start is refused (noUndoableState).
void resetScheduling()
{
    ::personality(PER_LINUX);
    SchedAttr attr{};
    attr.size = sizeof attr;
    attr.flags = kSchedFlagKeepPolicy | kSchedFlagKeepParams | kSchedFlagUtilClampMin | kSchedFlagUtilClampMax;
    attr.utilMin = static_cast<std::uint32_t>(-1); // -1: back to the system default (Linux ≥ 5.11)
    attr.utilMax = static_cast<std::uint32_t>(-1);
    if (::syscall(SYS_sched_setattr, 0, &attr, 0U) != 0) {
        attr.utilMin = 0;
        attr.utilMax = 1024; // SCHED_CAPACITY_SCALE: no clamping
        ::syscall(SYS_sched_setattr, 0, &attr, 0U);
    }
    ::syscall(SYS_set_mempolicy, 0 /* MPOL_DEFAULT */, nullptr, 0UL);
    ::prctl(PR_SET_THP_DISABLE, 0, 0, 0, 0);
    struct sched_param param{};
    param.sched_priority = 0;
    ::sched_setscheduler(0, SCHED_OTHER, &param); // also clears SCHED_RESET_ON_FORK
    ::setpriority(PRIO_PROCESS, 0, 0);
    cpu_set_t all;
    CPU_ZERO(&all);
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        CPU_SET(cpu, &all);
    }
    ::sched_setaffinity(0, sizeof all, &all); // the kernel keeps only the CPUs this process may use
    ::syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0, 0 /* IOPRIO_CLASS_NONE: from the nice value */);
    ::prctl(PR_SET_TIMERSLACK, 0, 0, 0, 0); // 0: back to the default
    const int fd = ::open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        if (::write(fd, "0", 1) < 0) {
        }
        ::close(fd);
    }
}

// Inherited state that cannot be undone and changes what an approved program can do.
bool noUndoableState(std::string *why)
{
    const int mdwe = ::prctl(PR_GET_MDWE, 0, 0, 0, 0);
    if (mdwe > 0) {
        *why = "started with memory-deny-write-execute set, which cannot be undone";
        return false;
    }
    return true;
}

bool isLowerHex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// Returns the connected fd or -1 with *error.
int connectChannel(const std::string &path, const slbhelper::Invoker &who, std::string *error)
{
    if (path.empty() || path[0] != '/' || path.size() >= sizeof(sockaddr_un::sun_path)) {
        *error = "bad channel path";
        return -1;
    }
    const std::size_t slash = path.rfind('/');
    const std::string base = path.substr(slash + 1);
    bool baseOk = base.size() == 5 + 16 + 5 && base.compare(0, 5, "root-") == 0 && base.compare(21, 5, ".sock") == 0;
    for (std::size_t i = 5; baseOk && i < 21; ++i) {
        baseOk = isLowerHex(base[i]);
    }
    if (!baseOk) {
        *error = "bad channel name";
        return -1;
    }
    const std::string dir = slash == 0 ? "/" : path.substr(0, slash);
    const std::size_t up = dir.rfind('/');
    const std::string above = up == 0 ? "/" : dir.substr(0, up);
#ifndef SLB_HELPER_TESTING
    if (dir != "/run/user/" + std::to_string(who.uid) + "/superlaunchbox") {
        *error = "the channel is not in the user's runtime directory";
        return -1;
    }
#endif
    struct stat st{};
    if (::lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != who.uid || (st.st_mode & 07777) != 0700) {
        *error = "the channel directory is not a private directory of the user";
        return -1;
    }
    if (::lstat(above.c_str(), &st) != 0 || st.st_uid != who.uid) {
        *error = "the directory above the channel does not belong to the user";
        return -1;
    }
    if (::lstat(path.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode) || st.st_uid != who.uid) {
        *error = "the channel is not a socket of the user";
        return -1;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        *error = std::string("socket: ") + std::strerror(errno);
        return -1;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            *error = std::string("connect: ") + std::strerror(errno);
            ::close(fd);
            return -1;
        }
        struct pollfd p{fd, POLLOUT, 0};
        if (::poll(&p, 1, 10000) != 1) {
            *error = "connect: timeout";
            ::close(fd);
            return -1;
        }
        int soErr = 0;
        socklen_t len = sizeof soErr;
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) != 0 || soErr != 0) {
            *error = std::string("connect: ") + std::strerror(soErr ? soErr : errno);
            ::close(fd);
            return -1;
        }
    }
    struct ucred cred{};
    socklen_t len = sizeof cred;
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 || cred.uid != who.uid) {
        *error = "the channel belongs to another user";
        ::close(fd);
        return -1;
    }
    return fd;
}

std::optional<struct passwd> lookupUser(unsigned uid)
{
    static std::vector<char> buf(16384);
    static struct passwd pw;
    struct passwd *res = nullptr;
    if (getpwuid_r(uid, &pw, buf.data(), buf.size(), &res) != 0 || !res) {
        return std::nullopt;
    }
    return pw;
}
}

bool validUnapprove(const char *which)
{
    if (std::strcmp(which, "all") == 0) {
        return true;
    }
    return std::strlen(which) == 16 && std::strspn(which, "0123456789abcdef") == 16;
}

int main(int argc, char **argv)
{
    // S1
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
        std::printf("slb-root-helper %s proto %d\n", SLB_VERSION_STRING, slbproto::kVersion);
        return 0;
    }
    const bool unapprove = argc == 3 && std::strcmp(argv[1], "--unapprove") == 0;
    // S2
#ifdef SLB_HELPER_TESTING
    if (::geteuid() == 0) {
        return die(kExitUsage, "slb-root-helper-test refuses to run as root");
    }
#else
    if (::geteuid() != 0) {
        return die(kExitUsage, "must be started through pkexec, run0, kdesu or sudo");
    }
#endif
    // S3
    ::umask(022);
    closeFrom3();
    sigset_t none;
    sigemptyset(&none);
    ::sigprocmask(SIG_SETMASK, &none, nullptr);
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    for (int s = 1; s < NSIG; ++s) {
        ::sigaction(s, &dfl, nullptr);
    }
    ::signal(SIGPIPE, SIG_IGN);
    ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    ::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

    // S4
    slbhelper::InheritedEnv inherited;
    inherited.pkexecUid = envCopy("PKEXEC_UID");
    inherited.sudoUid = envCopy("SUDO_UID");
    inherited.sudoGid = envCopy("SUDO_GID");
    inherited.lang = envCopy("LANG");
    inherited.language = envCopy("LANGUAGE");
    inherited.term = envCopy("TERM");
    const auto sudoCommand = envCopy("SUDO_COMMAND");
    const auto colorTerm = envCopy("COLORTERM");
    for (char **e = environ; e && *e; ++e) {
        if (std::strncmp(*e, "LC_", 3) == 0) {
            inherited.lcVars.emplace_back(*e);
        }
    }
#ifdef SLB_HELPER_TESTING
    std::vector<std::string> testVars;
    for (char **e = environ; e && *e; ++e) {
        if (std::strncmp(*e, "SLB_STUB_", 9) == 0 || std::strncmp(*e, "SLB_TEST_", 9) == 0) {
            testVars.emplace_back(*e);
        }
    }
    const std::string testSystemdRun = envCopy("SLB_TEST_SYSTEMD_RUN").value_or("");
    const std::string testSystemctl = envCopy("SLB_TEST_SYSTEMCTL").value_or("");
    const std::string testAdoptDir = envCopy("SLB_TEST_ADOPT_DIR").value_or("");
    const std::string testCgroupState = envCopy("SLB_TEST_CGROUP_STATE").value_or("");
    const std::string testSudoersRoot = envCopy("SLB_TEST_SUDOERS_ROOT").value_or("");
#endif
    ::clearenv();

    // S5
    std::string error;
    std::optional<slbhelper::CommandLine> cmd;
    if (unapprove) {
        if (!validUnapprove(argv[2])) {
            return die(kExitUsage, "usage error: --unapprove needs an approval id (16 hex digits) or \"all\"");
        }
    } else {
        cmd = slbhelper::parseCommandLine(argc, argv, &error);
        if (!cmd) {
            return die(kExitUsage, "usage error: " + error);
        }
    }
    if (!cmd || !cmd->tty) {
        ::signal(SIGHUP, SIG_IGN);
    }
    std::vector<std::string> ttyVars;
    if (cmd && cmd->tty) {
        if (inherited.term) {
            ttyVars.push_back("TERM=" + *inherited.term);
        }
        if (colorTerm) {
            ttyVars.push_back("COLORTERM=" + *colorTerm);
        }
    }
    slbhelper::setTtyEnvironment(ttyVars);

    const slbsafety::FsOps ops = slbsafety::FsOps::real();
    // S6, S7
    bool passwordless = false;
#ifdef SLB_HELPER_TESTING
    slbhelper::setRealRunnerTools(testSystemdRun, testSystemctl);
    slbhelper::setRealRunnerTestEnvironment(testCgroupState, testVars);
    if (!testAdoptDir.empty()) {
        slbhelper::setAdoptDirForTesting(testAdoptDir);
    }
    {
        const char *slash = std::strrchr(argv[0], '/');
        passwordless = std::strcmp(slash ? slash + 1 : argv[0], "slb-root-helper-nopasswd") == 0;
    }
    slbhelper::setSudoStateDir((testSudoersRoot.empty() ? std::string("/nonexistent") : testSudoersRoot) + slbsudoers::kStateDir, ::getuid(), false);
    slbhelper::setProtectedOwnerForTesting(::getuid());
#else
    {
        const std::string self = ops.realpath("/proc/self/exe");
        std::string why;
        if (self != SLB_HELPER_PATH && self != SLB_HELPER_NOPASSWD_PATH) {
            return die(kExitUnsafe, std::string("unsafe installation: ") + self + " (not " + SLB_HELPER_PATH + ")");
        }
        // the kernel's name of this file, never argv or the environment
        passwordless = self == SLB_HELPER_NOPASSWD_PATH;
        // pkexec matched its action by the path as given (another spelling, such as
        // "…//slb-root-helper", falls back to its generic action and message)
        if (inherited.pkexecUid && !slbhelper::pkexecNamedHelper(argv[0], passwordless ? SLB_HELPER_NOPASSWD_PATH : SLB_HELPER_PATH)) {
            return die(kExitUnsafe, std::string("started by pkexec as ") + argv[0] + ", not as " + (passwordless ? SLB_HELPER_NOPASSWD_PATH : SLB_HELPER_PATH));
        }
        if (!noRefusal(slbsafety::checkRunnerPath(self, 0, 0, ops), &why)) {
            return die(kExitUnsafe, "unsafe installation: " + why);
        }
        struct stat st{};
        const bool systemd = ::lstat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode);
        std::string systemdRun, systemctl;
        for (const char *candidate : {"/usr/bin/systemd-run", "/bin/systemd-run"}) {
            if (executableRootFile(candidate) && noRefusal(slbsafety::checkRunnerPath(candidate, 0, 0, ops), &why)) {
                systemdRun = candidate;
                break;
            }
        }
        for (const char *candidate : {"/usr/bin/systemctl", "/bin/systemctl"}) {
            if (executableRootFile(candidate) && noRefusal(slbsafety::checkRunnerPath(candidate, 0, 0, ops), &why)) {
                systemctl = candidate;
                break;
            }
        }
        if (systemd && (systemdRun.empty() || systemctl.empty())) {
            return die(kExitUnsafe, "systemd-run or systemctl is missing or not protected");
        }
        slbhelper::setRealRunnerTools(systemdRun, systemctl);
        slbhelper::setSudoStateDir(slbsudoers::kStateDir, 0, true);
    }
#endif
    // sudo ran the passwordless copy's path, but this is the helper itself (the copy is
    // a link to it, say from packaging that links duplicate files): the rule would hand out every
    // right a password gives
    if (!passwordless && inherited.sudoUid && sudoCommand && namesNoPasswdCopy(*sudoCommand)) {
        return die(kExitUnsafe, "unsafe installation: slb-root-helper-nopasswd leads to slb-root-helper; it must be a file of its own");
    }
    slbhelper::setPasswordless(passwordless);
    if (passwordless) {
        std::string why;
        if (!noUndoableState(&why)) {
            return die(kExitUsage, why);
        }
        resetLimits(); // the caller's limits and scheduling never reach a program started without a password
        resetScheduling();
    }

    // S8
#ifdef SLB_HELPER_TESTING
    if (!inherited.pkexecUid && !inherited.sudoUid) {
        inherited.pkexecUid = std::to_string(::getuid()); // fall back to the current uid
    }
#endif
    const auto who = slbhelper::resolveInvoker(inherited, cmd ? cmd->channel : std::string(), ops, lookupUser, &error);
    if (!who) {
        return die(kExitInvoker, "invoking user: " + error);
    }

    // Removing approvals needs no channel, and no password (it only takes rights away)
    if (unapprove) {
#ifndef SLB_HELPER_TESTING
        ::openlog("slb-root-helper", LOG_PID, LOG_AUTHPRIV);
        slbhelper::setLogToSyslog(true);
#endif
        const int removed = slbhelper::removeApprovals(argv[2], *who, &error);
        if (removed < 0) {
            slbhelper::logLine(LOG_WARNING, "unapprove uid=" + std::to_string(who->uid) + " failed: " + error);
            return die(kExitFailed, "could not change the approved programs: " + error);
        }
        slbhelper::logLine(LOG_NOTICE, "unapprove uid=" + std::to_string(who->uid) + " which=" + argv[2] + " removed=" + std::to_string(removed));
        std::printf("slb-root-helper: removed %d\n", removed);
        return 0;
    }
    // Without a password nothing is approved, and in mode "approved" no copy is
    // made or removed (a replaced copy would change what an approval stands for)
    if (passwordless && cmd->mode == slbhelper::CommandLine::Mode::Approve) {
        return die(kExitNeedsPassword, "approving a program needs a password; started without one");
    }
    if (passwordless && (cmd->mode == slbhelper::CommandLine::Mode::Adopt || cmd->mode == slbhelper::CommandLine::Mode::Unadopt)
        && slbhelper::currentSudoMode(*who) != slbsudoers::SudoMode::Any) {
        return die(kExitNeedsPassword, "protected copies need a password while only approved programs may start without one");
    }

    // S9
    const int channel = connectChannel(cmd->channel, *who, &error);
    if (channel < 0) {
        return die(kExitChannel, "channel: " + error);
    }

    // S10
#ifndef SLB_HELPER_TESTING
    ::openlog("slb-root-helper", LOG_PID, LOG_AUTHPRIV);
    slbhelper::setLogToSyslog(true);
#endif
    slbhelper::logLine(LOG_NOTICE, "session uid=" + std::to_string(who->uid) + " method=" + cmd->method + " items=" + std::to_string(cmd->items.size())
                                      + " source=" + who->source + (passwordless ? " passwordless" : ""));
    const std::unique_ptr<slbhelper::Runner> runner = slbhelper::makeRealRunner();
    slbhelper::Session session(*cmd, *who, channel, *runner, ops);
    const int rc = session.run();
    ::close(channel);
    return rc;
}
