// SPDX-License-Identifier: GPL-2.0-or-later
//
// The helper's "--adopt" and "--unadopt" modes: copy an item into the root-owned adopt
// directory (SLB_ADOPT_DIR, created 0755 by root on first use) after checking its name and source
// (the steps are listed in adopt.cpp), and report the copy's fingerprint (ADOPTED message). Plain
// C++20, no Qt.

#pragma once

#include <string>
#include <sys/stat.h>
#include <vector>

#include "pathcheck.h"
#include "session.h"

namespace slbhelper
{
/// Returns 0 and fills *out, or an errno-like code with *error.
int adoptFile(const std::string &src, const std::string &name, const Invoker &who, const slbsafety::FsOps &ops, ItemSpec::Pin *out,
              std::string *destPath, std::string *error);
/// The same with "--sha256": expectSha256 (lowercase hex, "" = none) is the approved content; a copy
/// with another hash is removed and nothing is replaced.
int adoptFile(const std::string &src, const std::string &name, const std::string &expectSha256, const Invoker &who, const slbsafety::FsOps &ops,
              ItemSpec::Pin *out, std::string *destPath, std::string *error);

// The decisions about the source, pure (stat values in, the tests feed them; root runs them on the
// real source).
/// Owner/group/other bits for the invoking user (perm 4 read, 1 search); `groups` from getgrouplist.
bool adoptUserMay(const struct stat &st, const Invoker &who, const std::vector<gid_t> &groups, unsigned perm);
/// The same for a file with the POSIX access ACL `acl` (the raw system.posix_acl_access value): the
/// entry acl(5) picks for the user (the user's own, else those of the user's groups, else "other"),
/// limited by the mask. An empty or unreadable `acl` leaves the decision to the mode bits.
bool adoptUserMay(const struct stat &st, const std::vector<unsigned char> &acl, const Invoker &who, const std::vector<gid_t> &groups, unsigned perm);
/// Every user may (perm 4 read, 1 search): other and group bits both, and no extended ACL.
bool adoptOthersMay(const struct stat &st, unsigned perm, bool extendedAcl);
/// "" when the invoking user may adopt the opened source, else the reason.
std::string adoptSourceRefusal(const struct stat &file, const Invoker &who, const std::vector<gid_t> &groups);
/// The same with the source's POSIX access ACL (see adoptUserMay).
std::string adoptSourceRefusal(const struct stat &file, const std::vector<unsigned char> &acl, const Invoker &who, const std::vector<gid_t> &groups);
struct AdoptCopyMode {
    unsigned mode = 0700;
    unsigned gid = 0;
};
/// 0755 root:root when every user can reach and read the source, else 0750 root:<privateGid>, or
/// 0700 root:root without a private group (privateGid = (unsigned)-1).
AdoptCopyMode adoptCopyMode(bool othersReach, unsigned privateGid);
int unadoptFile(const std::string &name, const Invoker &who, std::string *error);
/// SLB_ADOPT_DIR/<unitUser>/<name>: where adoptFile puts the copy ("" for a name or user that is
/// refused).
std::string adoptDestination(const std::string &name, const Invoker &who);
#ifdef SLB_HELPER_TESTING
/// Test build only: the adopt directory below the test home instead of SLB_ADOPT_DIR.
void setAdoptDirForTesting(const std::string &dir);
#endif
}
