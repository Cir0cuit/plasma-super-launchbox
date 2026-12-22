// SPDX-License-Identifier: GPL-2.0-or-later
//
// See runner.h. systemdRunArgv and RealRunner: fork + execve of systemd-run (or, without systemd as
// PID 1, of the item itself), the steps of the child, the scope's cgroup from /proc/<pid>/cgroup
// and cgroup.events, and `systemctl kill` for stop. Plain C++20, no Qt.
//
// Between fork and execve the child only makes async-signal-safe calls on data prepared before the
// fork. An exec failure is reported through an O_CLOEXEC status pipe; spawn() then returns
// nullopt with that errno, after reaping the child.
//
// The tool paths come from main.cpp: setRealRunnerTools(). In the test build (SLB_HELPER_TESTING)
// main.cpp also hands over the cgroup state directory of the systemd-run stub and the test
// variables the stubs need (setRealRunnerTestEnvironment); both setters exist only in that build.
//
// Without systemd the item is exec'd directly in a new session; cgroupPopulated("sid:<pid>")
// stands in for the cgroup and is true while any process of that session is alive.

#include "runner.h"

#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace slbhelper
{
namespace
{
std::string g_systemdRun;
std::string g_systemctl;
#ifdef SLB_HELPER_TESTING
std::string g_cgroupStateDir;
std::vector<std::string> g_testVars;
#endif

constexpr int kIoprioWhoProcess = 1;
constexpr int kIoprioClassShift = 13;

std::vector<char *> cStrings(std::vector<std::string> &strings)
{
    std::vector<char *> out;
    out.reserve(strings.size() + 1);
    for (std::string &s : strings) {
        out.push_back(s.data());
    }
    out.push_back(nullptr);
    return out;
}

std::string readFile(const std::string &path, bool *ok)
{
    std::ifstream in(path);
    if (!in) {
        *ok = false;
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    *ok = true;
    return ss.str();
}

#ifdef SLB_HELPER_TESTING
std::string baseName(const std::string &path)
{
    const std::size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}
#endif

// Any live process whose session id is `sid`.
bool sessionAlive(long sid)
{
    DIR *dir = ::opendir("/proc");
    if (!dir) {
        return false;
    }
    bool alive = false;
    while (dirent *e = ::readdir(dir)) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') {
            continue;
        }
        bool ok = false;
        const std::string stat = readFile(std::string("/proc/") + e->d_name + "/stat", &ok);
        const std::size_t paren = stat.rfind(')');
        if (!ok || paren == std::string::npos) {
            continue;
        }
        // ") S ppid pgrp session …"
        std::istringstream fields(stat.substr(paren + 1));
        std::string state;
        long ppid = 0, pgrp = 0, session = 0;
        fields >> state >> ppid >> pgrp >> session;
        if (session == sid && state != "Z" && state != "X") {
            alive = true;
            break;
        }
    }
    ::closedir(dir);
    return alive;
}

class RealRunner : public Runner
{
public:
    std::optional<Child> spawn(const LaunchRequest &req, int *err) override;
    std::optional<std::string> scopeCgroup(pid_t pid, const std::string &unitName) override;
    bool cgroupPopulated(const std::string &cgroupDir) override;
    int signalScope(const std::string &unitName, int sig) override;
};

std::optional<Child> RealRunner::spawn(const LaunchRequest &req, int *err)
{
    auto fail = [err](int e) -> std::optional<Child> {
        if (err) {
            *err = e;
        }
        return std::nullopt;
    };
    if (req.argv.empty()) {
        return fail(EINVAL);
    }
    const bool scope = !req.unitName.empty();
    if (scope && g_systemdRun.empty()) {
        return fail(ENOENT);
    }
    std::vector<std::string> argv = scope ? systemdRunArgv(req, g_systemdRun) : req.argv;
    std::vector<std::string> envp = req.envp;
#ifdef SLB_HELPER_TESTING
    envp.insert(envp.end(), g_testVars.begin(), g_testVars.end());
#endif
    const std::string path = argv[0];
    std::vector<char *> cargv = cStrings(argv);
    std::vector<char *> cenvp = cStrings(envp);

    int status[2] = {-1, -1};
    int out[2] = {-1, -1};
    int errp[2] = {-1, -1};
    int devNull = -1;
    auto closeAll = [&]() {
        for (int fd : {status[0], status[1], out[0], out[1], errp[0], errp[1], devNull}) {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    };
    if (::pipe2(status, O_CLOEXEC) != 0) {
        return fail(errno);
    }
    if (!req.tty) {
        if (::pipe2(out, O_CLOEXEC) != 0 || ::pipe2(errp, O_CLOEXEC) != 0) {
            const int e = errno;
            closeAll();
            return fail(e);
        }
        devNull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (devNull < 0) {
            const int e = errno;
            closeAll();
            return fail(e);
        }
    }
    const char *cwd = req.cwd.empty() ? "/" : req.cwd.c_str();
    const bool setNice = req.nice.has_value();
    const int niceValue = req.nice.value_or(0);
    const bool setIo = req.ioClass.has_value();
    const int ioValue = (req.ioClass.value_or(0) << kIoprioClassShift) | req.ioPrio.value_or(req.ioClass.value_or(0) == 3 ? 0 : 4);
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    sigset_t none;
    sigemptyset(&none);

    const pid_t pid = ::fork();
    if (pid < 0) {
        const int e = errno;
        closeAll();
        return fail(e);
    }
    if (pid == 0) {
        // child: async-signal-safe calls only
        ::sigprocmask(SIG_SETMASK, &none, nullptr);
        for (int s = 1; s < NSIG; ++s) {
            ::sigaction(s, &dfl, nullptr);
        }
        if (!req.tty) {
            ::setsid();
            if (::dup2(devNull, STDIN_FILENO) < 0 || ::dup2(out[1], STDOUT_FILENO) < 0 || ::dup2(errp[1], STDERR_FILENO) < 0) {
                goto failed;
            }
        }
        if (::chdir(cwd) != 0) {
            goto failed;
        }
        if (setNice && ::setpriority(PRIO_PROCESS, 0, niceValue) != 0) {
            goto failed;
        }
        if (setIo && ::syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, ioValue) != 0) {
            goto failed;
        }
        ::umask(022);
        ::execve(path.c_str(), cargv.data(), cenvp.data());
    failed:
        const int e = errno;
        if (::write(status[1], &e, sizeof e) < 0) {
        }
        ::_exit(127);
    }
    // parent
    ::close(status[1]);
    status[1] = -1;
    if (!req.tty) {
        ::close(out[1]);
        ::close(errp[1]);
        ::close(devNull);
        out[1] = errp[1] = devNull = -1;
    }
    int childErr = 0;
    ssize_t n;
    do {
        n = ::read(status[0], &childErr, sizeof childErr);
    } while (n < 0 && errno == EINTR);
    ::close(status[0]);
    status[0] = -1;
    if (n == static_cast<ssize_t>(sizeof childErr)) {
        int st = 0;
        while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        }
        closeAll();
        return fail(childErr ? childErr : EIO);
    }
    Child child;
    child.pid = pid;
    child.unitName = req.unitName;
    if (!req.tty) {
        child.outFd = out[0];
        child.errFd = errp[0];
        ::fcntl(child.outFd, F_SETFL, ::fcntl(child.outFd, F_GETFL) | O_NONBLOCK);
        ::fcntl(child.errFd, F_SETFL, ::fcntl(child.errFd, F_GETFL) | O_NONBLOCK);
    }
    return child;
}

std::optional<std::string> RealRunner::scopeCgroup(pid_t pid, const std::string &unitName)
{
    (void)unitName;
    bool ok = false;
#ifdef SLB_HELPER_TESTING
    const std::string text = readFile(g_cgroupStateDir + "/" + std::to_string(pid) + ".cgroup", &ok);
#else
    const std::string text = readFile("/proc/" + std::to_string(pid) + "/cgroup", &ok);
#endif
    if (!ok) {
        return std::nullopt;
    }
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.rfind("0::", 0) == 0) {
            return line.substr(3);
        }
    }
    return std::nullopt;
}

bool RealRunner::cgroupPopulated(const std::string &cgroupDir)
{
    if (cgroupDir.rfind("sid:", 0) == 0) {
        return sessionAlive(std::strtol(cgroupDir.c_str() + 4, nullptr, 10));
    }
    bool ok = false;
#ifdef SLB_HELPER_TESTING
    const std::string text = readFile(g_cgroupStateDir + "/" + baseName(cgroupDir) + ".events", &ok);
#else
    const std::string text = readFile(cgroupDir + "/cgroup.events", &ok);
#endif
    if (!ok) {
        return false; // ENOENT: the scope is gone (--collect)
    }
    return text.find("populated 1") != std::string::npos;
}

int RealRunner::signalScope(const std::string &unitName, int sig)
{
    if (g_systemctl.empty()) {
        return -ENOENT;
    }
    std::vector<std::string> argv = {g_systemctl, "kill", "--signal=" + std::to_string(sig), "--", unitName};
    std::vector<std::string> envp;
#ifdef SLB_HELPER_TESTING
    envp = g_testVars;
#endif
    std::vector<char *> cargv = cStrings(argv);
    std::vector<char *> cenvp = cStrings(envp);
    const int devNull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    sigset_t none;
    sigemptyset(&none);
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::sigprocmask(SIG_SETMASK, &none, nullptr);
        for (int s = 1; s < NSIG; ++s) {
            ::sigaction(s, &dfl, nullptr);
        }
        if (devNull >= 0) {
            ::dup2(devNull, STDIN_FILENO);
            ::dup2(devNull, STDOUT_FILENO);
        }
        ::execve(cargv[0], cargv.data(), cenvp.data());
        ::_exit(127);
    }
    const int forkErr = errno;
    if (devNull >= 0) {
        ::close(devNull);
    }
    return pid < 0 ? -forkErr : pid;
}
}

void setRealRunnerTools(const std::string &systemdRun, const std::string &systemctl)
{
    g_systemdRun = systemdRun;
    g_systemctl = systemctl;
}

#ifdef SLB_HELPER_TESTING
void setRealRunnerTestEnvironment(const std::string &cgroupStateDir, const std::vector<std::string> &vars)
{
    g_cgroupStateDir = cgroupStateDir;
    g_testVars = vars;
}
#endif

std::vector<std::string> systemdRunArgv(const LaunchRequest &req, const std::string &systemdRunPath)
{
    // --expand-environment=no: systemd-run 258 and newer would otherwise expand "$NAME" and "${NAME}"
    // in the item's arguments from the item's environment, which the channel supplies: the program
    // would get other arguments than the command line that was authenticated
    std::vector<std::string> argv = {systemdRunPath, "--scope", "--quiet", "--collect", "--expand-environment=no", "--unit=" + req.unitName};
    if (!req.slice.empty()) {
        argv.push_back("--slice=" + req.slice);
    }
    argv.push_back("--description=" + req.description);
    for (const std::string &prop : req.scopeProperties) {
        argv.push_back("-p");
        argv.push_back(prop);
    }
    argv.push_back("--");
    argv.insert(argv.end(), req.argv.begin(), req.argv.end());
    return argv;
}

std::unique_ptr<Runner> makeRealRunner()
{
    return std::make_unique<RealRunner>();
}
}
