// SPDX-License-Identifier: GPL-2.0-or-later
//
// slb-sudoers: sets up or removes the passwordless sudo rules of Super Launchbox for the user who
// started it through pkexec. Grammar: one request word, install-helper, remove-helper,
// install-account, remove-account, mode-approved, mode-any, install-stop-rule, remove-stop-rule or
// find-outside-rules, and nothing else; or remove-outside-account-rule, remove-outside-main-helper-
// rule or remove-outside-helper-rule followed by exactly one file name. The user comes from
// PKEXEC_UID only. The polkit policy io.github.cir0cuit.superlaunchbox.sudoers.policy has one
// action per request word (exec.argv1), so the password dialog says in plain words what is about to
// change; all are auth_admin except find-outside-rules, which only reads. The helper rule names the
// passwordless copy of the helper (SLB_HELPER_NOPASSWD_PATH).
//
// slb-sudoers-find (SLB_SUDOERS_FIND_ONLY): the same program built to take find-outside-rules and
// nothing else (Config::findOnly). It is the only exec.path of the password-free find action; every
// action that changes something names slb-sudoers. So the actions differ by program, not only by
// exec.argv1: a polkit that ignored argv1 could still never pick the password-free action for a
// request that writes.
//
// find-outside-rules prints exactly its JSON object on standard output (Outcome::stdoutPayload, no
// prefix, nothing else) and logs one line without any file content.
//
// Startup: --version (any uid) → "slb-sudoers <version>"; must be root (exit 2); umask 022, every
// signal back to its default; PKEXEC_UID copied, then clearenv(); everything else is
// slbsudoers::runTool. The result goes to syslog (authpriv) and, unless it succeeded, to stderr.
//
// Test build (SLB_HELPER_TESTING → slb-sudoers-test, never installed): refuses to run as root;
// every location (sudo's main files, /etc/sudoers.d, /var/lib/superlaunchbox, the visudo
// candidates) lies below $SLB_TEST_SUDOERS_ROOT and belongs to the test user; no syslog.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include "sudoers.h"

#ifndef SLB_VERSION_STRING
#define SLB_VERSION_STRING "0"
#endif
#ifndef SLB_HELPER_PATH
#define SLB_HELPER_PATH "/usr/local/libexec/superlaunchbox/slb-root-helper"
#endif
#ifdef SLB_SUDOERS_FIND_ONLY
#define SLB_TOOL_NAME "slb-sudoers-find"
#else
#define SLB_TOOL_NAME "slb-sudoers"
#endif
#ifndef SLB_HELPER_NOPASSWD_PATH
#define SLB_HELPER_NOPASSWD_PATH "/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd"
#endif

namespace
{
std::optional<std::string> envCopy(const char *name)
{
    const char *v = getenv(name);
    if (!v) {
        return std::nullopt;
    }
    return std::string(v);
}
}

int main(int argc, char **argv)
{
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
        std::printf(SLB_TOOL_NAME " %s\n", SLB_VERSION_STRING);
        return 0;
    }
#ifdef SLB_HELPER_TESTING
    if (::geteuid() == 0) {
        std::fprintf(stderr, "slb-sudoers: slb-sudoers-test refuses to run as root\n");
        return slbsudoers::kExitUsage;
    }
#else
    if (::geteuid() != 0) {
        std::fprintf(stderr, "slb-sudoers: must be started through pkexec\n");
        return slbsudoers::kExitUsage;
    }
#endif
    ::umask(022);
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    for (int s = 1; s < NSIG; ++s) {
        ::sigaction(s, &dfl, nullptr);
    }

    const std::optional<std::string> pkexecUid = envCopy("PKEXEC_UID");
    slbsudoers::Config config;
    config.helperPath = SLB_HELPER_NOPASSWD_PATH;
    config.mainHelperPath = SLB_HELPER_PATH;
#ifdef SLB_SUDOERS_FIND_ONLY
    config.findOnly = true;
#endif
#ifdef SLB_HELPER_TESTING
    const std::string root = envCopy("SLB_TEST_SUDOERS_ROOT").value_or("");
    if (root.empty() || root[0] != '/') {
        std::fprintf(stderr, "slb-sudoers: slb-sudoers-test needs SLB_TEST_SUDOERS_ROOT\n");
        return slbsudoers::kExitUsage;
    }
    config.root = root;
    config.rootOwned = false;
#endif
    ::clearenv();

    const slbsudoers::Outcome outcome = slbsudoers::runTool(argc, argv, pkexecUid, config);
#ifndef SLB_HELPER_TESTING
    ::openlog("slb-sudoers", LOG_PID, LOG_AUTHPRIV);
    const int priority = outcome.exitCode != 0 ? LOG_WARNING : outcome.stdoutPayload.empty() ? LOG_NOTICE : LOG_INFO;
    ::syslog(priority, "%s", outcome.message.c_str());
    ::closelog();
#endif
    if (outcome.exitCode == 0 && !outcome.stdoutPayload.empty()) {
        std::fputs(outcome.stdoutPayload.c_str(), stdout);
    } else if (outcome.exitCode != 0) {
        std::fprintf(stderr, "slb-sudoers: %s\n", outcome.message.c_str());
    } else {
        std::printf("slb-sudoers: %s\n", outcome.message.c_str());
    }
    return outcome.exitCode;
}
