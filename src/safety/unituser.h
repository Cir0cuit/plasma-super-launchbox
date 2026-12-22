// SPDX-License-Identifier: GPL-2.0-or-later
//
// The unit-name-safe form of a user name, used in root scope names
// superlaunchbox-<unitUser>-<token>_<itemId>-<runId>.scope. Plain C++20, no Qt.
//
// unitUser(userName, uid) → userName when it matches ^[a-z_][a-z0-9_]{0,31}$, else "U" + uid.
// The fallback starts with an upper-case letter, so it never equals a name of the first form.
// The optional polkit stop rule only works for the first form (documented in install.sh --help).
//
// Also here: the user's private group, the one group besides root's whose write access the path
// checks accept (the trustedGid of pathcheck.h). A group counts as private only when nobody but the
// user is in it; the name alone ("alice" for alice) does not say so, since an administrator can add
// members to it (usermod -aG alice www-data).

#pragma once

#include <string>
#include <vector>

namespace slbsafety
{
std::string unitUser(const std::string &userName, unsigned uid);

/// The rule of privateGroup on values already read: the group is named like the user, its member
/// list (gr_mem) names nobody but the user, and no other account has it as its primary group.
bool isPrivateGroup(const std::string &userName, const std::string &groupName, const std::vector<std::string> &members, bool primaryOfAnother);
/// `gid` when it is the private group of the user `userName` (uid `uid`), else (unsigned)-1, the
/// "no private group" of the path checks. Reads the group and the account database (getgrgid_r,
/// getpwent_r), which can take long with network accounts: once per session or user action, never
/// per file, and on a worker thread where there is one. Safe to call from several threads.
unsigned privateGroup(const std::string &userName, unsigned uid, unsigned gid);
}
