// SPDX-License-Identifier: GPL-2.0-or-later
//
// Starting, observing and signalling root items. Plain C++20, no Qt.
//
// Every root item runs in its own system scope through `systemd-run --scope`, started by
// fork + execve of an absolute path (never a PATH search, never a shell). systemdRunArgv() is the
// pure part, tested byte for byte. Runner is the seam the Session uses; RealRunner lives in
// runner.cpp and is created with makeRealRunner(), FakeRunner lives in the tests.
//
// Test build (SLB_HELPER_TESTING): scopeCgroup / cgroupPopulated read the files the
// systemd-run stub writes instead of /proc and the cgroup tree.

#pragma once

#include <memory>
#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

namespace slbhelper
{
struct LaunchRequest {
    std::string unitName, description, slice = "superlaunchbox.slice";
    std::vector<std::string> argv, envp;
    std::string cwd;
    std::optional<int> nice, ioClass, ioPrio;
    std::vector<std::string> scopeProperties; // "MemoryMax=…", "MemoryHigh=…", "CPUQuota=…%", "CPUWeight=…"
    bool tty = false;
};

struct Child {
    pid_t pid = -1;
    int outFd = -1, errFd = -1;
    std::string unitName;
    std::string cgroupDir;
};

/// Pure: the systemd-run argv for a request (tested byte for byte).
std::vector<std::string> systemdRunArgv(const LaunchRequest &req, const std::string &systemdRunPath);

class Runner // RealRunner in runner.cpp; FakeRunner in the tests
{
public:
    virtual ~Runner() = default;
    virtual std::optional<Child> spawn(const LaunchRequest &req, int *err) = 0; // fork + exec
    virtual std::optional<std::string> scopeCgroup(pid_t pid, const std::string &unitName) = 0; // from /proc/<pid>/cgroup
    virtual bool cgroupPopulated(const std::string &cgroupDir) = 0; // cgroup.events "populated 1"; ENOENT → false
    virtual int signalScope(const std::string &unitName, int sig) = 0; // systemctl kill
};

/// Lets main.cpp create the RealRunner that lives in runner.cpp.
std::unique_ptr<Runner> makeRealRunner();
/// The tool paths the RealRunner executes (systemd-run, systemctl), checked by main.cpp.
void setRealRunnerTools(const std::string &systemdRun, const std::string &systemctl);
#ifdef SLB_HELPER_TESTING
/// Test build only: the stub cgroup state directory and the SLB_* variables passed to the stubs.
void setRealRunnerTestEnvironment(const std::string &cgroupStateDir, const std::vector<std::string> &vars);
#endif
}
