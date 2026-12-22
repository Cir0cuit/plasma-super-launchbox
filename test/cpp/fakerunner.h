// SPDX-License-Identifier: GPL-2.0-or-later
//
// FakeRunner: a slbhelper::Runner for Session tests. Header-only, plain C++.
//
//  * spawn() records the LaunchRequest and takes the next Script (or `fallback`). It forks a real,
//    harmless child that writes Script::out / Script::err to the item pipes, sleeps lifeMs and then
//    exits with exitCode or raises `signal` — so the Session's reaping, pidfd and pipe handling run
//    for real. With forkChildren = false (the fuzz target) spawn fails with ENOSYS instead.
//  * scopeCgroup() answers "/superlaunchbox.slice/<unit>.scope" when Script::scopeAppears (with
//    " (deleted)" appended when Script::scopeDeleted: the collected scope of a zombie), else
//    nothing. Script::exitDuringScopeCheck: the child waits until the first scopeCgroup()
//    call, which answers "not in the scope yet" but lets the child exit and returns only once it
//    is a zombie; later calls answer the collected scope (" (deleted)"). That is an item that
//    moved into its scope, ran and exited between the helper's scope check and its reaping.
//    cgroupPopulated() is true while the child exists and for populatedAfterExitMs after it is
//    gone (daemonised children).
//  * signalScope() records (unit, signal) in signalLog and signals the child of that unit.
//
// The Session may run in another thread; every member is guarded by `mutex`.
//
// The scripts that emulate systemd-run/systemctl for the real slb-root-helper-test are in fakefs.h
// (core tests include it; this header needs the helper's include directory).

#pragma once

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
#include <mutex>
#include <optional>
#include <string>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "runner.h"

namespace SLB::Test
{
class FakeRunner : public slbhelper::Runner
{
public:
    struct Script {
        int exitCode = 0;
        int signal = 0; // raise this signal instead of exiting
        int lifeMs = 0;
        std::string out, err;
        bool failSpawn = false;
        int spawnErrno = ENOENT;
        bool scopeAppears = true;
        bool scopeDeleted = false;
        bool exitDuringScopeCheck = false;
        int populatedAfterExitMs = 0;
    };

    std::deque<Script> scripts;
    Script fallback;
    bool forkChildren = true;
    std::vector<slbhelper::LaunchRequest> requests;
    std::vector<std::pair<std::string, int>> signalLog;
    mutable std::mutex mutex;

    ~FakeRunner() override
    {
        std::lock_guard<std::mutex> lock(mutex);
        for (Spawned &s : m_spawned) {
            if (s.goFd >= 0) {
                ::close(s.goFd);
            }
            if (::kill(s.pid, 0) == 0) {
                ::kill(s.pid, SIGKILL);
            }
        }
    }

    std::optional<slbhelper::Child> spawn(const slbhelper::LaunchRequest &req, int *err) override
    {
        std::lock_guard<std::mutex> lock(mutex);
        requests.push_back(req);
        Script script = fallback;
        if (!scripts.empty()) {
            script = scripts.front();
            scripts.pop_front();
        }
        if (!forkChildren || script.failSpawn) {
            if (err) {
                *err = forkChildren ? script.spawnErrno : ENOSYS;
            }
            return std::nullopt;
        }
        int out[2], errp[2];
        if (::pipe2(out, O_CLOEXEC) != 0) {
            if (err) {
                *err = errno;
            }
            return std::nullopt;
        }
        if (::pipe2(errp, O_CLOEXEC) != 0) {
            ::close(out[0]);
            ::close(out[1]);
            if (err) {
                *err = errno;
            }
            return std::nullopt;
        }
        int go[2] = {-1, -1};
        if (script.exitDuringScopeCheck && ::pipe2(go, O_CLOEXEC) != 0) {
            if (err) {
                *err = errno;
            }
            ::close(out[0]);
            ::close(out[1]);
            ::close(errp[0]);
            ::close(errp[1]);
            return std::nullopt;
        }
        sigset_t none;
        sigemptyset(&none);
        struct sigaction dfl{};
        dfl.sa_handler = SIG_DFL;
        const pid_t pid = ::fork();
        if (pid == 0) {
            // async-signal-safe only
            ::sigprocmask(SIG_SETMASK, &none, nullptr);
            for (int s : {SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2, SIGPIPE}) {
                ::sigaction(s, &dfl, nullptr);
            }
            ::close(out[0]);
            ::close(errp[0]);
            writeAll(out[1], script.out);
            writeAll(errp[1], script.err);
            ::close(out[1]);
            ::close(errp[1]);
            if (go[0] >= 0) {
                char c;
                while (::read(go[0], &c, 1) < 0 && errno == EINTR) {
                }
            }
            if (script.lifeMs > 0) {
                struct timespec ts{script.lifeMs / 1000, static_cast<long>(script.lifeMs % 1000) * 1000000L};
                while (::nanosleep(&ts, &ts) != 0 && errno == EINTR) {
                }
            }
            if (script.signal) {
                ::kill(::getpid(), script.signal);
            }
            ::_exit(script.exitCode);
        }
        ::close(out[1]);
        ::close(errp[1]);
        if (go[0] >= 0) {
            ::close(go[0]);
        }
        if (pid < 0) {
            ::close(out[0]);
            ::close(errp[0]);
            if (go[1] >= 0) {
                ::close(go[1]);
            }
            if (err) {
                *err = errno;
            }
            return std::nullopt;
        }
        ::fcntl(out[0], F_SETFL, O_NONBLOCK);
        ::fcntl(errp[0], F_SETFL, O_NONBLOCK);
        m_spawned.push_back(Spawned{pid, req.unitName, script, {}, go[1]});
        slbhelper::Child child;
        child.pid = pid;
        child.outFd = out[0];
        child.errFd = errp[0];
        child.unitName = req.unitName;
        return child;
    }

    std::optional<std::string> scopeCgroup(pid_t pid, const std::string &unitName) override
    {
        std::lock_guard<std::mutex> lock(mutex);
        for (Spawned &s : m_spawned) {
            if (s.pid == pid) {
                if (s.goFd >= 0) {
                    // this read saw the item outside its scope; it runs and exits right after
                    (void)!::write(s.goFd, "x", 1);
                    ::close(s.goFd);
                    s.goFd = -1;
                    s.script.scopeDeleted = true;
                    waitZombie(pid);
                    return std::string("/user.slice/elsewhere.scope");
                }
                if (!s.script.scopeAppears) {
                    return std::string("/user.slice/elsewhere.scope");
                }
                if (s.script.scopeDeleted) {
                    return "/superlaunchbox.slice/" + unitName + ".scope (deleted)";
                }
                return "/superlaunchbox.slice/" + unitName + ".scope";
            }
        }
        return std::nullopt;
    }

    bool cgroupPopulated(const std::string &cgroupDir) override
    {
        std::lock_guard<std::mutex> lock(mutex);
        for (Spawned &s : m_spawned) {
            const bool match = cgroupDir == "sid:" + std::to_string(s.pid)
                || (!s.unit.empty() && cgroupDir.size() > s.unit.size() + 7 && cgroupDir.compare(cgroupDir.size() - s.unit.size() - 7, std::string::npos, "/" + s.unit + ".scope") == 0);
            if (!match) {
                continue;
            }
            if (::kill(s.pid, 0) == 0) {
                return true; // still running (or not yet reaped)
            }
            const auto now = std::chrono::steady_clock::now();
            if (s.goneSince == std::chrono::steady_clock::time_point{}) {
                s.goneSince = now;
            }
            return now < s.goneSince + std::chrono::milliseconds(s.script.populatedAfterExitMs);
        }
        return false;
    }

    int signalScope(const std::string &unitName, int sig) override
    {
        std::lock_guard<std::mutex> lock(mutex);
        signalLog.emplace_back(unitName, sig);
        for (const Spawned &s : m_spawned) {
            if (s.unit + ".scope" == unitName) {
                ::kill(s.pid, sig);
            }
        }
        return 0;
    }

    std::size_t requestCount() const
    {
        std::lock_guard<std::mutex> lock(mutex);
        return requests.size();
    }

private:
    struct Spawned {
        pid_t pid;
        std::string unit;
        Script script;
        std::chrono::steady_clock::time_point goneSince;
        int goFd = -1; // exitDuringScopeCheck: one byte lets the child exit
    };
    std::vector<Spawned> m_spawned;

    // until /proc/<pid>/stat shows state Z (at most 2 s)
    static void waitZombie(pid_t pid)
    {
        const std::string path = "/proc/" + std::to_string(pid) + "/stat";
        for (int n = 0; n < 2000; ++n) {
            char buf[512] = {};
            const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            const ssize_t r = fd >= 0 ? ::read(fd, buf, sizeof buf - 1) : -1;
            if (fd >= 0) {
                ::close(fd);
            }
            const char *paren = r > 0 ? std::strrchr(buf, ')') : nullptr;
            if (r <= 0 || (paren && paren[1] == ' ' && paren[2] == 'Z')) {
                return;
            }
            struct timespec ts{0, 1000000L};
            ::nanosleep(&ts, nullptr);
        }
    }

    static void writeAll(int fd, const std::string &data)
    {
        std::size_t off = 0;
        while (off < data.size()) {
            const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                return;
            }
            off += static_cast<std::size_t>(n);
        }
    }
};

}
