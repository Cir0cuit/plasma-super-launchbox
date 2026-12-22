// SPDX-License-Identifier: GPL-2.0-or-later
//
// See approvals.h. The parser is strict: one unknown field, one bad value or a duplicate field makes
// the whole file count as empty, so a damaged list never approves more than it should.

#include "approvals.h"

#include "envfilter.h"
#include "protocol.h"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace slbsudoers
{
namespace
{
constexpr const char *kHeader = "superlaunchbox-sudo-approved 1";

std::string b64List(const std::vector<std::string> &items)
{
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        out += (i ? "," : "") + slbproto::b64encode(items[i]);
    }
    return out;
}

/// "" is the empty list; otherwise every comma-separated part must be valid base64 (an empty part
/// is the empty string, so ["/bin/x", ""] survives a round trip).
std::optional<std::vector<std::string>> parseB64List(const std::string &text)
{
    std::vector<std::string> out;
    if (text.empty()) {
        return out;
    }
    std::size_t start = 0;
    while (true) {
        const std::size_t comma = text.find(',', start);
        const std::string part = text.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        const auto decoded = slbproto::b64decode(part);
        if (!decoded) {
            return std::nullopt;
        }
        out.push_back(*decoded);
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
    }
    return out;
}

std::optional<long long> parseNumber(const std::string &text, long long max)
{
    if (text.empty() || text.size() > 19 || (text.size() > 1 && text[0] == '0')) {
        return std::nullopt;
    }
    long long v = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        v = v * 10 + (c - '0');
    }
    return v <= max ? std::optional<long long>(v) : std::nullopt;
}

bool lowerHex(const std::string &s, std::size_t size)
{
    return s.size() == size && std::all_of(s.begin(), s.end(), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

std::optional<Approval> parseEntry(const std::string &line)
{
    Approval a;
    std::vector<std::string> seen;
    std::size_t pos = 6; // after "entry "
    while (pos <= line.size()) {
        std::size_t space = line.find(' ', pos);
        if (space == std::string::npos) {
            space = line.size();
        }
        const std::string word = line.substr(pos, space - pos);
        pos = space + 1;
        if (word.empty()) {
            return std::nullopt;
        }
        const std::size_t eq = word.find('=');
        if (eq == std::string::npos) {
            return std::nullopt;
        }
        const std::string name = word.substr(0, eq);
        const std::string value = word.substr(eq + 1);
        if (std::find(seen.begin(), seen.end(), name) != seen.end()) {
            return std::nullopt;
        }
        seen.push_back(name);
        auto text = [&value](std::string *out) {
            const auto d = slbproto::b64decode(value);
            if (!d) {
                return false;
            }
            *out = *d;
            return true;
        };
        auto list = [&value](std::vector<std::string> *out) {
            const auto l = parseB64List(value);
            if (!l) {
                return false;
            }
            *out = *l;
            return true;
        };
        auto flag = [&value](bool *out) {
            if (value != "0" && value != "1") {
                return false;
            }
            *out = value == "1";
            return true;
        };
        bool ok = false;
        if (name == "id") {
            ok = lowerHex(value, 16);
            a.id = value;
        } else if (name == "at") {
            const auto v = parseNumber(value, 1LL << 62);
            ok = v.has_value();
            a.approvedSec = v.value_or(0);
        } else if (name == "key") {
            ok = text(&a.key);
        } else if (name == "name") {
            ok = text(&a.name);
        } else if (name == "argv") {
            ok = list(&a.argv) && !a.argv.empty() && !a.argv[0].empty() && a.argv[0][0] == '/';
        } else if (name == "argidx") {
            const auto v = parseNumber(value, 1024);
            ok = v.has_value();
            a.itemArgIndex = static_cast<int>(v.value_or(0));
        } else if (name == "program") {
            ok = text(&a.program) && !a.program.empty() && a.program[0] == '/';
        } else if (name == "file") {
            ok = text(&a.file) && !a.file.empty() && a.file[0] == '/';
        } else if (name == "sha256") {
            ok = lowerHex(value, 64);
            a.sha256 = value;
        } else if (name == "runners") {
            ok = list(&a.runners);
        } else if (name == "cwd") {
            ok = text(&a.cwd) && !a.cwd.empty() && a.cwd[0] == '/';
        } else if (name == "env") {
            ok = list(&a.env);
        } else if (name == "gui") {
            ok = flag(&a.gui);
        } else if (name == "denv") {
            ok = flag(&a.dangerousEnv);
        } else if (name == "tty") {
            ok = flag(&a.terminal);
        } else if (name == "limits") {
            ok = list(&a.limits);
        }
        if (!ok) {
            return std::nullopt;
        }
        if (space == line.size()) {
            break;
        }
    }
    static const std::vector<std::string> required = {"id",   "at",      "key",    "name", "argv", "argidx", "program", "file", "sha256",
                                                      "runners", "cwd", "env", "gui", "denv", "tty",    "limits"};
    if (seen.size() != required.size()) {
        return std::nullopt;
    }
    if (a.itemArgIndex < 0 || static_cast<std::size_t>(a.itemArgIndex) >= a.argv.size()) {
        return std::nullopt;
    }
    return a;
}
}

std::string modeFileName(unsigned uid)
{
    return "sudo-mode-" + std::to_string(uid);
}

std::string approvalsFileName(unsigned uid)
{
    return "sudo-approved-" + std::to_string(uid);
}

std::string lockFileName(unsigned uid)
{
    return ".approvals-lock-" + std::to_string(uid);
}

const char *modeWord(SudoMode mode)
{
    return mode == SudoMode::Any ? "any" : "approved";
}

SudoMode parseMode(const std::string &text)
{
    return text == "any" || text == "any\n" ? SudoMode::Any : SudoMode::Approved;
}

std::string approvalsText(const std::vector<Approval> &list)
{
    std::string out = std::string(kHeader) + "\n";
    for (const Approval &a : list) {
        out += "entry id=" + a.id + " at=" + std::to_string(a.approvedSec) + " key=" + slbproto::b64encode(a.key) + " name="
            + slbproto::b64encode(a.name) + " argv=" + b64List(a.argv) + " argidx=" + std::to_string(a.itemArgIndex)
            + " program=" + slbproto::b64encode(a.program) + " file=" + slbproto::b64encode(a.file) + " sha256=" + a.sha256
            + " runners=" + b64List(a.runners) + " cwd=" + slbproto::b64encode(a.cwd) + " env=" + b64List(a.env)
            + " gui=" + (a.gui ? "1" : "0") + " denv=" + (a.dangerousEnv ? "1" : "0") + " tty=" + (a.terminal ? "1" : "0")
            + " limits=" + b64List(a.limits) + "\n";
    }
    return out;
}

std::optional<std::vector<Approval>> parseApprovals(const std::string &text)
{
    std::vector<Approval> out;
    std::size_t start = 0;
    bool header = false;
    while (start < text.size()) {
        std::size_t nl = text.find('\n', start);
        if (nl == std::string::npos) {
            nl = text.size();
        }
        const std::string line = text.substr(start, nl - start);
        start = nl + 1;
        if (!header) {
            if (line != kHeader) {
                return std::nullopt;
            }
            header = true;
            continue;
        }
        if (line.empty()) {
            continue;
        }
        if (line.compare(0, 6, "entry ") != 0 || out.size() >= kMaxApprovals) {
            return std::nullopt;
        }
        auto entry = parseEntry(line);
        if (!entry) {
            return std::nullopt;
        }
        for (const Approval &other : out) {
            if (other.id == entry->id) {
                return std::nullopt;
            }
        }
        out.push_back(std::move(*entry));
    }
    if (!header) {
        return std::nullopt;
    }
    return out;
}

std::vector<std::string> approvalDifferences(const Approval &approved, const Approval &now)
{
    std::vector<std::string> out;
    if (approved.program != now.program) {
        out.emplace_back("program");
    }
    if (approved.file != now.file) {
        out.emplace_back("file");
    }
    if (approved.sha256 != now.sha256) {
        out.emplace_back("content");
    }
    if (approved.runners != now.runners) {
        out.emplace_back("interpreter");
    }
    if (approved.argv != now.argv || approved.itemArgIndex != now.itemArgIndex) {
        out.emplace_back("arguments");
    }
    if (approved.cwd != now.cwd) {
        out.emplace_back("folder");
    }
    if (approved.env != now.env || approved.dangerousEnv != now.dangerousEnv) {
        out.emplace_back("environment");
    }
    if (approved.gui != now.gui) {
        out.emplace_back("window");
    }
    if (approved.terminal != now.terminal) {
        out.emplace_back("terminal");
    }
    if (approved.limits != now.limits) {
        out.emplace_back("limits");
    }
    return out;
}

std::vector<std::string> approvalEnv(const std::vector<std::string> &requested, bool allowDangerous)
{
    std::vector<std::string> env = slbsafety::buildRootEnv(requested, allowDangerous, "", "", "", "", nullptr);
    env.erase(std::remove_if(env.begin(), env.end(),
                             [](const std::string &e) {
                                 return e.rfind("XDG_ACTIVATION_TOKEN=", 0) == 0 || e.rfind("DESKTOP_STARTUP_ID=", 0) == 0;
                             }),
              env.end());
    std::sort(env.begin(), env.end());
    return env;
}

std::vector<std::string> envDifferences(const std::vector<std::string> &approved, const std::vector<std::string> &now)
{
    std::vector<std::string> names;
    auto add = [&names](const std::vector<std::string> &from, const std::vector<std::string> &other) {
        for (const std::string &e : from) {
            if (std::find(other.begin(), other.end(), e) == other.end()) {
                const std::string name = e.substr(0, e.find('='));
                if (std::find(names.begin(), names.end(), name) == names.end()) {
                    names.push_back(name);
                }
            }
        }
    };
    add(approved, now);
    add(now, approved);
    std::sort(names.begin(), names.end());
    return names;
}

ApprovalVerdict matchApprovals(const std::vector<Approval> &list, const Approval &now, const std::string &itemPath, bool sound)
{
    auto joinComma = [](const std::vector<std::string> &items) {
        std::string out;
        for (const std::string &s : items) {
            out += (out.empty() ? "" : ",") + s;
        }
        return out;
    };
    ApprovalVerdict v;
    for (const Approval &a : list) {
        if (approvalDifferences(a, now).empty()) {
            if (sound) {
                v.allowed = true;
                return v;
            }
            v.code = "S45";
            v.args = {itemPath, "protection"};
            return v;
        }
    }
    for (const Approval &a : list) {
        const bool sameFile = !now.file.empty() ? a.file == now.file : a.argv[static_cast<std::size_t>(a.itemArgIndex)] == itemPath;
        if (!sameFile) {
            continue;
        }
        std::vector<std::string> changed = approvalDifferences(a, now);
        if (now.sha256.empty()) {
            // a file that is not protected is never read: its content is unknown, not changed
            changed.erase(std::remove_if(changed.begin(), changed.end(),
                                         [](const std::string &f) {
                                             return f == "content" || f == "interpreter";
                                         }),
                          changed.end());
        }
        if (!sound) {
            changed.emplace_back("protection");
        }
        v.code = "S45";
        v.args = {itemPath, joinComma(changed)};
        if (std::find(changed.begin(), changed.end(), "environment") != changed.end()) {
            std::vector<std::string> names = envDifferences(a.env, now.env);
            if (a.dangerousEnv != now.dangerousEnv) {
                names.insert(names.begin(), "*");
            }
            v.args.push_back(joinComma(names));
        }
        return v;
    }
    v.code = "S44";
    v.args = {itemPath};
    return v;
}

std::optional<std::string> readProtectedFile(const std::string &dir, const std::string &name, unsigned owner, std::size_t limit, bool *missing)
{
    if (missing) {
        *missing = false;
    }
    struct stat dst{};
    if (::lstat(dir.c_str(), &dst) != 0) {
        if (missing) {
            *missing = errno == ENOENT;
        }
        return std::nullopt;
    }
    if (!S_ISDIR(dst.st_mode) || dst.st_uid != owner || (dst.st_mode & 022) != 0) {
        return std::nullopt;
    }
    const std::string path = dir + "/" + name;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (missing) {
            *missing = errno == ENOENT;
        }
        return std::nullopt;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != owner || (st.st_mode & 022) != 0 || st.st_size < 0
        || static_cast<std::size_t>(st.st_size) > limit) {
        ::close(fd);
        return std::nullopt;
    }
    std::string out;
    char buf[8192];
    while (out.size() <= limit) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            ::close(fd);
            return std::nullopt;
        }
        if (n == 0) {
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    if (out.size() > limit) {
        return std::nullopt;
    }
    return out;
}

SudoMode readMode(const std::string &stateDir, unsigned uid, unsigned owner)
{
    const auto text = readProtectedFile(stateDir, modeFileName(uid), owner, 64, nullptr);
    return text ? parseMode(*text) : SudoMode::Approved;
}

std::vector<Approval> readApprovals(const std::string &stateDir, unsigned uid, unsigned owner)
{
    const auto text = readProtectedFile(stateDir, approvalsFileName(uid), owner, kMaxApprovalsFile, nullptr);
    if (!text) {
        return {};
    }
    auto list = parseApprovals(*text);
    return list ? *list : std::vector<Approval>();
}
}
