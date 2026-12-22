// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: slbhelper::Session::handleLine with a FakeRunner that never starts a process
// (forkChildren = false) and a FakeFs, over the input split on '\n'. Two items (one with the gui and
// dangerous-env flags). Invariants: every outgoing line parses, and after an ERROR nothing but EXIT
// lines follow (the session stops reading).

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

#include "fakefs.h"
#include "fakerunner.h"
#include "protocol.h"
#include "session.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    SLB::Test::FakeFs fs;
    fs.addDir("/bin", 0, 0, 0755);
    fs.addFile("/bin/sh", 0, 0, 0755);
    fs.addDir("/tmp", 0, 0, 01777);
    fs.addParents("/run/systemd/system/x");
    SLB::Test::FakeRunner runner;
    runner.forkChildren = false;
    slbhelper::CommandLine cmd;
    cmd.method = "pkexec";
    cmd.channel = "/run/user/1000/superlaunchbox/root-0123456789abcdef.sock";
    slbhelper::ItemArgs a;
    a.argv = {"/bin/sh"};
    slbhelper::ItemArgs b;
    b.index = 1;
    b.gui = true;
    b.dangerousEnv = true;
    b.argv = {"/bin/sh", "-c", "true"};
    cmd.items = {a, b};
    slbhelper::Invoker who;
    who.uid = 1000;
    who.gid = 4000000;
    who.name = "fuzz";
    who.unitUser = "fuzz";
    slbhelper::Session session(cmd, who, -1, runner, fs.ops());
    const std::string_view input(reinterpret_cast<const char *>(data), size);
    std::size_t start = 0;
    while (start <= input.size()) {
        const std::size_t nl = input.find('\n', start);
        const std::string_view line = input.substr(start, nl == std::string_view::npos ? std::string_view::npos : nl - start);
        session.handleLine(line);
        if (nl == std::string_view::npos) {
            break;
        }
        start = nl + 1;
    }
    bool error = false;
    for (const std::string &out : session.takeOutgoing()) {
        if (out.empty() || out.back() != '\n') {
            std::abort();
        }
        const auto m = slbproto::parseLine(std::string_view(out).substr(0, out.size() - 1));
        if (!m) {
            std::abort();
        }
        if (error && m->verb != "EXIT") {
            std::abort();
        }
        error = error || m->verb == "ERROR";
    }
    return 0;
}
