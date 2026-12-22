// SPDX-License-Identifier: GPL-2.0-or-later
//
// slbsudoers: the passwordless sudo rules Super Launchbox can set up for the user.
// Plain C++20, no Qt: used by the root tool slb-sudoers (main.cpp) and, for the rule texts, the
// file names and the parsing of `sudo -n -l`, by the .core module (SudoersSetup, ToolProbe), so
// the widget shows exactly what the tool writes.
//
// Two kinds of rule, each one file in /etc/sudoers.d, written from fixed templates only (the uid
// is the one variable, written as sudoers' "#<uid>", so no user name ever reaches a rule):
//   helper   "#<uid> ALL=(root) NOPASSWD: <slb-root-helper-nopasswd>"   (only the passwordless copy
//            of the Super Launchbox helper, a file of its own: a soft link to the helper would make
//            the rule start the helper itself, and sudo also matches a command by its inode, so
//            install-helper refuses a link and a second name of the helper's file)
//   account  "#<uid> ALL=(ALL:ALL) NOPASSWD: ALL"               (everything, the user's whole account)
// File names have no '.' and no '~' (sudo skips such files in an include directory) and start
// with "90-" (sudo reads the directory in order and the last matching rule wins, so a later
// distribution rule rarely overrides ours). Every file carries the marker line; the tool removes
// only files that carry the marker of the same kind and uid.
//
// What the passwordless helper starts depends on the user's choice, the mode (approvals.h):
// "approved" (the default, and what a missing mode file means) starts only programs the user
// approved with a password before, exactly as approved; "any" starts whatever it is given, which
// is close to root for any program running as the user. The tool writes the mode (mode-approved,
// mode-any); it never writes approvals. Because the rule hands out the helper without a password,
// install-helper also refuses a helper that is not protected (the same check slb-root-helper makes
// of itself: root-owned, and neither it nor a parent directory writable by anybody else), so an
// installation below a user-writable prefix never becomes instant root. remove-helper also removes
// the mode and the approvals of the user.
//
// Status files (world-readable, root-owned, /var/lib/superlaunchbox/sudoers-<kind>-<uid>.json) tell
// the widget what the tool set up; /etc/sudoers.d itself is not readable by users on most
// distributions. The tool keeps them in step with the rule files (written after a rule, removed
// after it). A rule without its status file (say /var/lib was cleaned) shows as "set up outside
// Super Launchbox"; setting it up again rewrites our own file and its status file.
//
// Rules made outside Super Launchbox: find-outside-rules (read-only, the one request
// polkit allows without a password) reports, as one JSON object on standard output, which files
// hold passwordless rules for the user (the whole account, the helper itself, or the passwordless
// copy) and whether each one may be removed. remove-outside-<kind>-rule <name> removes such a file
// only when it is recognised (recogniseOutsideRule: a root-owned regular file directly in
// /etc/sudoers.d holding nothing but that one rule for this user): visudo checks sudo's settings
// first, the file is copied to a root-only backup (/var/lib/superlaunchbox/removed-sudoers), moved
// out of sudo's sight, and visudo checks again; when that fails, the file is put back.
//
// The polkit stop rule: install-stop-rule / remove-stop-rule write or remove the same file
// install.sh --polkit-stop-rule installs (stoprule.h), with a status file of its own
// (/var/lib/superlaunchbox/polkit-stop-rule.json).
//
// Tool exit codes (the widget maps them to plain words, SudoersSetup::resultText):
//   0 done   2 usage (arguments, not root)   3 invoking user (no or bad PKEXEC_UID, root, unknown)
//   4 sudo does not read /etc/sudoers.d (no #includedir / @includedir in its main file)
//   5 visudo not found   6 visudo rejected the file   7 a file of that name is not ours
//   8 other failure (file system, unsafe directory)   9 sudo's main configuration file not found
//   10 the helper is missing or not protected (install-helper)
//   11 not recognised (remove-outside-*: the file is missing or not of the recognised shape, or sudo
//      does not read /etc/sudoers.d; left alone)   12 restored (the check after the removal failed;
//      the file was put back)   13 sudo's settings were already invalid (nothing changed)
//   14 polkit's rules folder not found   15 polkit's rules folder unsafe (owner or mode)

#pragma once

#include <csignal>
#include <sys/stat.h>

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "approvals.h"
#include "stoprule.h"

namespace slbsudoers
{
enum class Kind { Helper, Account };
enum class Action { Install, Remove, Mode, StopRuleInstall, StopRuleRemove, FindOutside, RemoveOutside };
/// What a passwordless rule made outside Super Launchbox lets the user run: everything ("all"),
/// the helper itself ("main-helper", an older hand-made rule) or the passwordless copy
/// ("helper").
enum class Covers { All, MainHelper, Helper };

struct Request {
    Action action = Action::Install;
    Kind kind = Kind::Helper; // Mode: always Helper
    SudoMode mode = SudoMode::Approved; // Mode only
    Covers covers = Covers::All; // RemoveOutside only
    std::string name; // RemoveOutside only: the file name in /etc/sudoers.d
};

inline constexpr int kExitOk = 0;
inline constexpr int kExitUsage = 2;
inline constexpr int kExitInvoker = 3;
inline constexpr int kExitNoIncludeDir = 4;
inline constexpr int kExitNoVisudo = 5;
inline constexpr int kExitInvalid = 6;
inline constexpr int kExitForeign = 7;
inline constexpr int kExitFailed = 8;
inline constexpr int kExitNoSudoers = 9;
inline constexpr int kExitUnsafeHelper = 10;
inline constexpr int kExitNotRecognised = 11;
inline constexpr int kExitRestored = 12;
inline constexpr int kExitSudoBroken = 13;
inline constexpr int kExitNoPolkit = 14;
inline constexpr int kExitPolkitUnsafe = 15;

inline constexpr const char *kSudoersDir = "/etc/sudoers.d";
inline constexpr const char *kStateDir = "/var/lib/superlaunchbox";
inline constexpr const char *kBackupDirName = "removed-sudoers"; // in kStateDir: copies of removed rule files
inline constexpr const char *kStopRuleStatusName = "polkit-stop-rule.json"; // in kStateDir

const char *kindName(Kind kind); // "helper" | "account"
std::optional<Kind> kindFromName(const std::string &name);
const char *coversName(Covers covers); // "all" | "main-helper" | "helper"
std::optional<Covers> coversFromName(const std::string &name);
/// The first argument word: "install-helper", "remove-helper", "install-account", "remove-account",
/// "mode-approved", "mode-any", "install-stop-rule", "remove-stop-rule", "find-outside-rules" or
/// "remove-outside-<all → account | main-helper | helper>-rule" (the file name is not part of it).
std::string requestWord(const Request &request);

/// argv[1] must be exactly one of the twelve request words (compared exactly). The three
/// remove-outside words take exactly one more argument, a file name (validOutsideName); every
/// other word takes none.
std::optional<Request> parseArguments(int argc, const char *const *argv, std::string *error);
/// A file name remove-outside-* accepts: ^[A-Za-z0-9_+-]{1,64}$, not starting with '-' and not
/// with "90-superlaunchbox-" (our own files are removed with remove-helper / remove-account).
bool validOutsideName(const std::string &name);
/// A uid as PKEXEC_UID gives it: decimal digits only, no sign, no leading zero, 0 … 4294967294.
std::optional<unsigned> parseUid(const std::string &text);

std::string ruleFileName(Kind kind, unsigned uid); // "90-superlaunchbox-helper-1000"
std::string statusFileName(Kind kind, unsigned uid); // "sudoers-helper-1000.json"
std::string markerLine(Kind kind, unsigned uid); // "# superlaunchbox-sudoers-marker: helper 1000"
/// The rule itself, e.g. "#1000 ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd".
std::string ruleLine(Kind kind, unsigned uid, const std::string &helperPath);
/// The whole file: comment lines, the marker line and the rule, each ending in '\n'.
std::string ruleFileText(Kind kind, unsigned uid, const std::string &helperPath);
/// True when one line of text is exactly markerLine(kind, uid).
bool carriesMarker(const std::string &text, Kind kind, unsigned uid);
/// A helper path sudoers can take as one word without escaping: absolute, [A-Za-z0-9/._+-] only.
bool plainSudoersPath(const std::string &path);
/// The helper at `path` may be handed out without a password: an executable regular file owned by
/// `owner` (root), itself no soft link (lstat), not the same file (device and inode) as
/// `mainHelperPath` when that exists, and slbsafety::checkRunnerPath(path, owner, trustedGid) finds
/// nothing to refuse (no write access for anybody else on the file or any parent directory, no ACL
/// write entry, no noexec mount). A link to the main helper would make the rule start the helper
/// itself, which then believes a password was asked. The tool passes 0 and no group
/// ((unsigned)-1), as slb-root-helper checks itself; tests pass their own user and its private
/// group. False with *error otherwise.
bool protectedHelper(const std::string &path, unsigned owner, unsigned trustedGid, std::string *error, const std::string &mainHelperPath = {});

/// True when the sudoers main file text includes `dir` with "#includedir" or "@includedir"
/// (optionally quoted, with or without a trailing '/'; a relative path is relative to the
/// directory of `sudoersFile`). "# includedir" (with a space) and "##includedir" are comments.
bool includesDir(const std::string &sudoersText, const std::string &sudoersFile, const std::string &dir);

/// The status file, one JSON object: {"kind","uid","file","rule","installed"} (installed: seconds
/// since the epoch).
std::string statusJson(Kind kind, unsigned uid, const std::string &file, const std::string &rule, long long installedSec);

/// Whether one command of a sudoers rule (as `sudo -l` lists it, quoting removed) lets sudo run
/// `path`, the way sudo matches: the same path or another name for the same file (device and
/// inode); a folder ending in '/' covers every file directly in it; a pattern with wildcards
/// covers what fnmatch(FNM_PATHNAME) matches and every existing match that is the same file; a
/// command that starts with '^' is a regular expression (sudo ≥ 1.9.10, POSIX extended) and covers
/// what it matches. Paths are compared as the caller sees them: a rule naming another name for the
/// helper in a folder the caller cannot search is not recognised.
bool sudoCommandCovers(const std::string &command, const std::string &path);

/// Whether `text` is exactly one passwordless rule for this user made outside Super Launchbox, and
/// which: the bytes are printable ASCII, tabs and newlines only (a '\r' only before '\n'), no line
/// ends in '\\', and every line is blank, a comment ("#" alone or followed by a blank or "#"), or
/// THE one rule line:
///   All         USER ALL=(ALL[:ALL]) NOPASSWD: ALL
///   MainHelper  USER ALL=(root | ALL | ALL:ALL) NOPASSWD: <mainHelperPath>
///   Helper      USER ALL=(root | ALL | ALL:ALL) NOPASSWD: <helperPath>
/// with blanks allowed around '=', '(', ':' and ')'; USER is "#<uid>", or `userName` when it is a
/// plain name (^[a-z_][a-z0-9_.-]*$, compared literally). Nothing else: no Defaults, aliases,
/// includes, other users, other tags, arguments or trailing comments. nullopt otherwise, with a
/// short English reason in *why.
std::optional<Covers> recogniseOutsideRule(const std::string &text, unsigned uid, const std::string &userName, const std::string &helperPath,
                                           const std::string &mainHelperPath, std::string *why = nullptr);

/// Reads a regular file without following a link and without blocking: fstatat(AT_SYMLINK_NOFOLLOW)
/// must find a regular file, openat(O_NOFOLLOW | O_NONBLOCK) the same one (device and inode), and
/// the bytes read must be exactly its size, at most `limit`. `hook` (tests) runs after the fstatat
/// (stage 0) and after the openat and its fstat (stage 1). nullopt with *error otherwise; *st is
/// the file's stat.
std::optional<std::string> readRegularFileAt(int dirfd, const std::string &name, std::size_t limit, struct stat *st, std::string *error,
                                             const std::function<void(int stage)> &hook = {});

/// Whether polkit's rules folder may receive the stop rule: a real directory owned by
/// `expectedOwner` (root; the test user in tests) or by the polkitd system user (`polkitdUid`, when
/// it exists), and not writable by others. False with *error naming the owner and mode.
bool polkitRulesFolderSafe(const struct stat &st, unsigned expectedOwner, std::optional<unsigned> polkitdUid, std::string *error);
/// True when the second line of `text` is kStopRuleMarker.
bool carriesStopRuleMarker(const std::string &text);
/// The stop rule's status file: {"kind":"polkit-stop-rule","file":<file>,"installed":<sec>}.
std::string stopRuleStatusJson(const std::string &file, long long installedSec);

/// What `LC_ALL=C sudo -n -l` lists: whether a NOPASSWD entry that runs as root covers the helper
/// (sudoCommandCovers without arguments, or ALL), whether one covers ALL, and whether one covers
/// `mainHelperPath`, the helper itself (with or without arguments: a rule written by hand for an
/// older version, which lets any program start the helper itself without a password).
/// `parsed` is false when the text has no "may run the following commands" heading (a password
/// was needed, no rules, unknown format).
struct ListedRules {
    bool parsed = false;
    bool helper = false;
    bool account = false;
    bool mainHelper = false;
};
ListedRules parseSudoList(const std::string &output, const std::string &helperPath, const std::string &mainHelperPath = {});

/// Locations and checks of one run. The defaults are the real ones; the test build of the tool
/// and the unit tests set `root` to a scratch directory (every location below lies inside it, the
/// paths written into files and messages stay the real ones) and rootOwned = false.
struct Config {
    std::string root; // "" = the real file system
    std::vector<std::string> sudoersFiles{"/etc/sudoers", "/usr/etc/sudoers"}; // the first that exists is sudo's main file
    std::string sudoersDir = kSudoersDir;
    std::string stateDir = kStateDir;
    std::vector<std::string> visudoCandidates{"/usr/sbin/visudo", "/usr/bin/visudo", "/sbin/visudo", "/usr/sbin/visudo-rs",
                                              "/usr/bin/visudo-rs"};
    std::string helperPath;
    std::string mainHelperPath; // slb-root-helper itself: the passwordless copy must be another file
    /// true: written files are chowned to root, and directories and visudo must belong to root and
    /// not be writable by group or others. false (tests): owned by whoever runs it.
    bool rootOwned = true;
    std::function<long long()> now; // seconds since the epoch; time(nullptr) when unset
    // The polkit stop rule: written to polkitRulesDir, which must exist; polkit counts as
    // installed when one of polkitDirs exists; the folder may also belong to polkitdUser.
    std::string polkitRulesDir = kPolkitRulesDir;
    std::vector<std::string> polkitDirs{"/etc/polkit-1", "/usr/share/polkit-1"};
    std::string polkitdUser = "polkitd";
    std::string stopRuleText = kStopRuleText;
    /// Copies of rule files removed by remove-outside-*: "" = stateDir + "/removed-sudoers".
    std::string backupDir;
    /// The invoking user (set by runTool from PKEXEC_UID): its name and groups, for find-outside-rules
    /// and the recognition of a rule by name.
    struct Group {
        unsigned gid = 0;
        std::string name;
    };
    std::string userName;
    std::vector<Group> userGroups;
    std::function<std::string()> randomHex; // 8 hex digits for a hidden name; getrandom when unset
    std::function<void(int stage)> readHook; // tests: readRegularFileAt's hook for the files of find / remove
    /// slb-sudoers-find: every request but find-outside-rules is refused before anything
    /// else, so the password-free polkit action can never run a request that changes something.
    bool findOnly = false;
};

struct Outcome {
    Outcome() = default;
    Outcome(int code, std::string text, std::string payload = {})
        : exitCode(code)
        , message(std::move(text))
        , stdoutPayload(std::move(payload))
    {
    }
    int exitCode = kExitOk;
    std::string message; // one English line for the log and stderr
    /// find-outside-rules: exactly what goes to standard output (one JSON object and a newline);
    /// "" for every other request.
    std::string stdoutPayload;
};

/// A directory the tools write into: created with `mode` when missing; otherwise it must be a real
/// directory owned by root (rootOwned) or by the caller (tests), not writable by group or others.
bool ensureDirectory(const std::string &path, unsigned mode, bool rootOwned, std::string *error);
/// Writes dir/name through a temporary file with a dot in its name in the same directory (mode,
/// owner root:root when rootOwned, fsync, rename, directory fsync). kExitOk or kExitFailed.
int writeFileAtomically(const std::string &dir, const std::string &name, const std::string &content, unsigned mode, bool rootOwned,
                        std::string *error);
/// As writeFileAtomically, for a file that holds one user's secrets (the approved programs
/// with their variables) and that this user, and nobody else but root, may read: 0640 with the
/// user's private group as its group (`privateGid`, when given and the chown works); else 0640
/// with a POSIX ACL entry for `readerUid` (owning group and others nothing); else 0600.
int writeFileForReader(const std::string &dir, const std::string &name, const std::string &content, bool rootOwned, unsigned readerUid,
                       std::optional<unsigned> privateGid, std::string *error);

/// Exclusive lock for one change of a user's list of approved programs, held until
/// destruction: the file dir/.approvals-lock-<uid> (lockFileName; 0600, owned by root when
/// rootOwned, else by the caller), never the directory, which others can open and lock. A lock file
/// that others could open is replaced; with `create` false a missing one is not made (nobody holds
/// it then) and ok() is false. Waits at most waitMs (LOCK_NB and retries), then ok() is false with
/// error() ETIMEDOUT. From construction to destruction SIGTSTP, SIGTTIN and SIGTTOU are ignored and
/// every other catchable signal is blocked: sudo passes the signals its caller sends on to the
/// helper (^Z included), and a stopped holder would keep every other change, a revocation too,
/// waiting. The lock may be taken on a lock file that is removed meanwhile: after flock the file
/// must still be the one at that path, else it is locked again (so remove-helper may remove the lock
/// file while it holds it). What it cannot prevent: a holder frozen from outside (the cgroup freezer
/// of the caller's own session, which a helper started from it shares) keeps the lock; the other
/// changes then fail after waitMs with ETIMEDOUT and the reason, and remove-helper removes the files
/// without waiting longer.
class ApprovalsLock
{
public:
    ApprovalsLock(const std::string &dir, unsigned uid, bool rootOwned, int waitMs = 10000, bool create = true);
    ~ApprovalsLock();
    ApprovalsLock(const ApprovalsLock &) = delete;
    ApprovalsLock &operator=(const ApprovalsLock &) = delete;
    bool ok() const
    {
        return m_fd >= 0;
    }
    int error() const // errno of the failure: EPERM (not a private file), ENOENT (missing), ETIMEDOUT, …
    {
        return m_error;
    }

private:
    int m_fd = -1;
    int m_error = 0;
    sigset_t m_oldMask;
    struct sigaction m_oldStop[3];
};

/// Carries out an already authorised request for `uid` (install: for the helper kind the helper
/// check, then the include check, visudo -cf of the new file before it is moved into place, then
/// the status file; remove: only a file with our marker, then the status file, and for the helper
/// kind the mode and approvals files and then the lock file, under the helper's lock
/// (ApprovalsLock, waited for at most 10 s, never created); mode: the mode file only; the stop
/// rule, find-outside-rules and remove-outside-*: see sudoers.cpp).
Outcome perform(const Request &request, unsigned uid, const Config &config);

/// The whole tool after the process set-up: arguments (with Config::findOnly every request but
/// find-outside-rules is a usage error), the invoking user from PKEXEC_UID (refused when missing,
/// malformed, 0 or not a known user; its name and groups go into the Config), then perform().
Outcome runTool(int argc, const char *const *argv, const std::optional<std::string> &pkexecUid, const Config &config);
}
