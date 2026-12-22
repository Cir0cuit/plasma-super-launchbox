// SPDX-License-Identifier: GPL-2.0-or-later
//
// The helper's side of passwordless starts: which programs the passwordless copy
// (slb-root-helper-nopasswd, started by `sudo -n`) may start, and the approvals that a session
// with a password records. Plain C++20 with libc, slb_safety and slb_sudoers only.
//
//  * describeItem: the record of what an item would run: real paths of the program, the item
//    file and the shebang interpreter (and env's program), the item file's SHA-256, argv, the real
//    path of the working folder, the environment as the program gets it, the flags and the
//    limits. It also names the first of those files that is not protected: owned by root, and
//    neither it nor a parent directory writable by anybody else (slbsafety::checkRunnerPath with
//    root as the only trusted owner), and not on a network or FUSE file system (S08: its content
//    can change from outside this computer), then the working folder when it or a parent is not
//    protected (slbsafety::checkDirectoryPath). Only protected programs in protected folders can be
//    approved or started without a password, so the approved content cannot change between the
//    check and the start. The item file is opened only when it is protected and a regular
//    file (never a FIFO or a device, O_NOCTTY), and hashed only up to kMaxHashedSize. Variables
//    that pass only because dangerous variables are allowed are listed: such an item is never
//    approved. What a
//    runner is given counts the same way: env's NAME=VALUE words (in the shebang line, or with env
//    as argv[0]) are variables (a dangerous one is listed, a path in a value must be protected),
//    env's -C folder must be protected, and so must every option word before the item or on the
//    shebang line that names a path as a whole (words are never taken apart: a path inside a word
//    or in inline code is what the program reads by itself, which no approval covers); a line env
//    would read in a way not modelled is not readable. What the program, the item file and the
//    runners make the loader read (elfload.h) counts too, relative library folders from the folder
//    each really starts in (env's -C folder for the program env starts).
//  * checkApproved (mode "approved"): allowed when one approval matches the record exactly
//    and every file is protected; otherwise S45 (an approval for the same item file differs: the
//    fields that changed) or S44 (not approved). The decision is slbsudoers::matchApprovals, which
//    the widget calls with its own record before it starts anything.
//  * recordApproval / removeApprovals change the list under an exclusive lock of their own
//    (slbsudoers::ApprovalsLock, 0600, waited for at most 10 s, not to be stopped by the caller
//    while held) and write it atomically, readable by root and the user only
//    (slbsudoers::writeFileForReader); a removal that removes nothing leaves the file alone.

#pragma once

#include <optional>
#include <string>
#include <vector>

#include "approvals.h"
#include "pathcheck.h"
#include "session.h"

namespace slbhelper
{
/// Process-wide knobs main.cpp sets: this process is the passwordless copy, and where
/// the mode and approvals live (the status directory; files must belong to `owner`, writes chown
/// to root when rootOwned).
void setPasswordless(bool on);
bool passwordless();
void setSudoStateDir(const std::string &dir, unsigned owner, bool rootOwned);
std::string sudoStateDir();
slbsudoers::SudoMode currentSudoMode(const Invoker &who);
#ifdef SLB_HELPER_TESTING
/// Test build only: files of this user count as protected too (the end-to-end tests own their files).
void setProtectedOwnerForTesting(unsigned uid);
#endif

/// The environment an approval compares: buildRootEnv of the requested variables without the
/// display variables (the gui flag stands for them) and without the per-start activation token,
/// sorted (slbsudoers::approvalEnv, which the widget uses too).
std::vector<std::string> approvalEnv(const std::vector<std::string> &requested, bool allowDangerous);
/// The limits of a spec as "key=value" in a fixed order (nice ioclass ioprio cpuquota memorymax
/// memoryhigh cpuweight).
std::vector<std::string> approvalLimits(const ItemSpec &spec);

struct ItemDescription {
    slbsudoers::Approval record; // id, time and key empty; cwd is the real path of the working folder
    std::string unprotected; // the first file (or the working folder) that is not protected, "" when all are
    bool unprotectedFolder = false; // `unprotected` is the working folder
    std::vector<std::string> dangerous; // names passed only because dangerous variables are allowed
    bool readable = true; // the item file could be opened and hashed
    /// !readable because of another file than the item: a program or runner that is a script itself.
    /// The file, and why: "unclear-script" (its "#!" line does not say which program runs it) or
    /// "too-many-scripts" (it is one script too deep in a row of scripts that start one another).
    std::string unreadableFile, unreadableReason;
};
inline constexpr long long kMaxHashedSize = 2LL * 1024 * 1024 * 1024; // larger item files are never approved
ItemDescription describeItem(const ItemArgs &args, const ItemSpec &spec, bool terminal, const slbsafety::FsOps &ops);

struct RunVerdict {
    bool allowed = false;
    std::string code; // "S44" | "S45"
    /// S44: item path; S45: item path, comma-joined changed fields, and with "environment" among
    /// them the comma-joined names of the variables that differ ("*" for the dangerous-variables flag)
    std::vector<std::string> args;
    std::string cwd; // allowed: the real path of the checked working folder, the one to start in
};
/// The names of the variables in which two approval environments differ, sorted.
std::vector<std::string> envDifferences(const std::vector<std::string> &approved, const std::vector<std::string> &now);
/// The passwordless start of one item in mode "approved".
RunVerdict checkApproved(const ItemArgs &args, const ItemSpec &spec, bool terminal, const Invoker &who, const slbsafety::FsOps &ops);

/// Adds `record` for who.uid (an existing approval with the same key is replaced), with a fresh id
/// and the current time. The id, or nullopt with *error.
std::optional<std::string> recordApproval(slbsudoers::Approval record, const Invoker &who, std::string *error);
/// Removes the approval `which` (16 hex digits) or every approval ("all"). The number removed, or
/// -1 with *error.
int removeApprovals(const std::string &which, const Invoker &who, std::string *error);
}
