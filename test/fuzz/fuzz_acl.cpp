// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: the POSIX ACL xattr parser of the path checks, reached through
// checkExecutablePath/checkRunnerPath with the input as the system.posix_acl_access value of the file
// and of its directory in a FakeFs tree. Invariant: an ACL never produces anything but S23 (or a
// clean result) for a root-owned file in root-owned directories.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "fakefs.h"
#include "pathcheck.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const std::vector<unsigned char> blob(data, data + size);
    SLB::Test::FakeFs fs;
    fs.addDir("/opt", 0, 0, 0755);
    fs.addFile("/opt/tool", 0, 0, 0755);
    fs.setAcl("/opt/tool", blob);
    for (const auto &issue : slbsafety::checkExecutablePath("/opt/tool", 1000, 1000, fs.ops())) {
        if (issue.code != "S23") {
            std::abort();
        }
    }
    fs.setAcl("/opt/tool", {});
    fs.setAcl("/opt", blob);
    for (const auto &issue : slbsafety::checkRunnerPath("/opt/tool", 1000, static_cast<unsigned>(-1), fs.ops())) {
        if (issue.code != "S23") {
            std::abort();
        }
    }
    return 0;
}
