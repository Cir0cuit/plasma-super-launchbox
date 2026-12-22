// SPDX-License-Identifier: GPL-2.0-or-later
//
// See unituser.h. The user part of root scope names: the user name when it is a safe unit-name
// word (^[a-z_][a-z0-9_]{0,31}$, so it can never contain '-' and no user name is a prefix of
// another one's units), else "U<uid>". The upper-case U keeps the fallback out of the first form:
// a real user literally named "u1002" can never own the units (or the adopt directory) of the user
// with uid 1002 whose name failed the regex. Plain C++20, no Qt.
//
// privateGroup: the group database for the name and the members, then every account for one that
// has the group as its primary group (members of that kind are not in gr_mem). The reading
// position of setpwent/getpwent_r/endpwent is one for the whole process, so the walk is done by
// one thread at a time: two walks at once would each see only the accounts the other left, and
// could miss the one that makes the group shared.

#include "unituser.h"

#include <grp.h>
#include <mutex>
#include <pwd.h>

namespace slbsafety
{
std::string unitUser(const std::string &userName, unsigned uid)
{
    bool ok = !userName.empty() && userName.size() <= 32;
    for (std::size_t i = 0; ok && i < userName.size(); ++i) {
        const char c = userName[i];
        const bool lowerOrUnderscore = (c >= 'a' && c <= 'z') || c == '_';
        const bool digit = c >= '0' && c <= '9';
        ok = i == 0 ? lowerOrUnderscore : (lowerOrUnderscore || digit);
    }
    if (ok) {
        return userName;
    }
    return "U" + std::to_string(uid);
}

bool isPrivateGroup(const std::string &userName, const std::string &groupName, const std::vector<std::string> &members, bool primaryOfAnother)
{
    if (userName.empty() || groupName != userName || primaryOfAnother) {
        return false;
    }
    for (const std::string &member : members) {
        if (member != userName) {
            return false;
        }
    }
    return true;
}

unsigned privateGroup(const std::string &userName, unsigned uid, unsigned gid)
{
    const unsigned none = static_cast<unsigned>(-1);
    std::vector<char> buf(16384);
    struct group gr{};
    struct group *res = nullptr;
    if (getgrgid_r(gid, &gr, buf.data(), buf.size(), &res) != 0 || !res || !res->gr_name) {
        return none;
    }
    std::vector<std::string> members;
    for (char **m = res->gr_mem; m && *m; ++m) {
        members.emplace_back(*m);
    }
    if (!isPrivateGroup(userName, res->gr_name, members, false)) {
        return none;
    }
    // nor another account with it as its primary group (gr_mem lists only supplementary members)
    bool shared = false;
    static std::mutex walk;
    const std::lock_guard<std::mutex> lock(walk);
    ::setpwent();
    struct passwd pw{};
    struct passwd *pres = nullptr;
    std::vector<char> pbuf(16384);
    while (!shared && ::getpwent_r(&pw, pbuf.data(), pbuf.size(), &pres) == 0 && pres) {
        shared = pres->pw_gid == gid && pres->pw_uid != uid;
    }
    ::endpwent();
    return shared ? none : gid;
}
}
