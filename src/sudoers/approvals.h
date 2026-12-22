// SPDX-License-Identifier: GPL-2.0-or-later
//
// slbsudoers approvals: what the passwordless helper may start for one user. Plain C++20,
// no Qt: used by slb-root-helper (reads the mode, checks and writes the list as root), by
// slb-sudoers (writes the mode, removes both files with the helper rule) and by the .core module
// (SudoersSetup shows them, and predicts the helper's answer before a start with the same
// matchApprovals).
//
// Root-owned files per user in the status directory (/var/lib/superlaunchbox, root 0755):
//   sudo-mode-<uid>       "approved\n" or "any\n" (0644). Written by slb-sudoers (mode-approved,
//                         mode-any), always after a password. A missing, unreadable, foreign or
//                         unknown file means "approved": the safe choice.
//   sudo-approved-<uid>   the approved programs (0640, readable by root and that user only: its
//                         group is the user's private group, or an ACL entry names the user; the
//                         variables may hold secrets). Written only by slb-root-helper in a session
//                         that asked for a password (never by the passwordless copy of the helper,
//                         which may only remove entries). One header line, then one line per entry:
//                             superlaunchbox-sudo-approved 1
//                             entry id=<16 hex> at=<seconds> key=<b64> name=<b64> argv=<b64>,<b64>…
//                                   argidx=<n> program=<b64> file=<b64> sha256=<hex> runners=<b64>,…
//                                   cwd=<b64> env=<b64>,… gui=0|1 denv=0|1 tty=0|1 limits=<b64>,…
//                         (one line). Every text is base64 (no quoting rules: a value can never
//                         contain a separator), lists are comma-joined. A file that does not parse
//                         exactly counts as empty: nothing is approved.
//   .approvals-lock-<uid> the helper's lock for changing that list (0600: nobody else can open it,
//                         so nobody else can hold it).
// The helper has no JSON parser (libc only); this format needs none.

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace slbsudoers
{
/// Which programs the passwordless helper may start: only approved ones (the default) or any.
enum class SudoMode { Approved, Any };

std::string modeFileName(unsigned uid); // "sudo-mode-1000"
std::string approvalsFileName(unsigned uid); // "sudo-approved-1000"
std::string lockFileName(unsigned uid); // ".approvals-lock-1000": the helper's lock for changing that list (0600)
const char *modeWord(SudoMode mode); // "approved" | "any"
/// "any" (with at most one trailing '\n') → Any; anything else, the empty text included → Approved.
SudoMode parseMode(const std::string &text);

/// One approved program: exactly what may run without a password.
struct Approval {
    std::string id; // 16 lowercase hex digits
    long long approvedSec = 0;
    std::string key; // the widget's item key (shown, and replaced when the item is approved again)
    std::string name; // the item's name as the widget described it
    std::vector<std::string> argv; // the item's whole argv, word for word
    int itemArgIndex = 0;
    std::string program; // realpath of argv[0]
    std::string file; // realpath of argv[itemArgIndex]
    std::string sha256; // of `file`
    std::vector<std::string> runners; // realpaths of the shebang interpreter and of env's program
    std::string cwd;
    std::vector<std::string> env; // the environment as the program gets it, sorted
    bool gui = false; // may open windows (display pass-through)
    bool dangerousEnv = false; // every variable passed
    bool terminal = false; // runs in a terminal (its input comes from whoever owns the terminal)
    std::vector<std::string> limits; // "nice=5", "memorymax=…", in the helper's fixed order
};

inline constexpr std::size_t kMaxApprovals = 256;
inline constexpr std::size_t kMaxApprovalsFile = 4 * 1024 * 1024;

std::string approvalsText(const std::vector<Approval> &list);
/// nullopt unless the text is exactly the format above (header, known fields, valid values).
std::optional<std::vector<Approval>> parseApprovals(const std::string &text);
/// The fields in which `now` differs from `approved`, as ids in a fixed order: "program", "file",
/// "content", "interpreter", "arguments", "folder", "environment", "window", "terminal", "limits".
/// Empty when they match (id, time, key and name are not compared).
std::vector<std::string> approvalDifferences(const Approval &approved, const Approval &now);

/// The environment an approval compares: slbsafety::buildRootEnv of the requested variables
/// without the display variables (the gui flag stands for them) and without the per-start
/// activation token (XDG_ACTIVATION_TOKEN, DESKTOP_STARTUP_ID), sorted. The helper records and
/// checks with it; the widget predicts the helper's answer with it.
std::vector<std::string> approvalEnv(const std::vector<std::string> &requested, bool allowDangerous);
/// The names of the variables in which two approval environments differ, sorted.
std::vector<std::string> envDifferences(const std::vector<std::string> &approved, const std::vector<std::string> &now);

/// What the passwordless start of one item gets in mode "approved", from the list and the
/// record of what it would run now. `sound`: every file and the working folder are protected and
/// readable, and no dangerous variable passes (only the helper can know that for sure; the widget
/// passes true). Allowed when one approval has no differences and the start is sound; else "S45"
/// with {itemPath, changed fields[, variable names]} when an approval for the same item file (by
/// real path; by the item argument when the file is gone) exists or a matching one is no longer
/// sound ("protection"), else "S44" with {itemPath}.
struct ApprovalVerdict {
    bool allowed = false;
    std::string code; // "" | "S44" | "S45"
    std::vector<std::string> args;
};
ApprovalVerdict matchApprovals(const std::vector<Approval> &list, const Approval &now, const std::string &itemPath, bool sound);

/// Reads dir/name when the directory and the file belong to `owner`, neither is writable by group
/// or others, the file is a regular file (a link is never followed) and at most `limit` bytes.
/// nullopt otherwise, with *missing true when the file does not exist (or the directory).
std::optional<std::string> readProtectedFile(const std::string &dir, const std::string &name, unsigned owner, std::size_t limit, bool *missing);
/// The mode of `uid` from `stateDir` (files of `owner`); Approved unless the file says "any".
SudoMode readMode(const std::string &stateDir, unsigned uid, unsigned owner);
/// The approvals of `uid` (files of `owner`); empty when missing, foreign or not parseable.
std::vector<Approval> readApprovals(const std::string &stateDir, unsigned uid, unsigned owner);
}
