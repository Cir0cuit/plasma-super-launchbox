// SPDX-License-Identifier: GPL-2.0-or-later
//
// Ownership and permission checks of item paths, runner paths and watched folders. Plain
// C++20, no Qt.
//
// Used twice with the same code: authoritatively by slb-root-helper as root at launch time,
// and advisorily by SafetyChecker (user side) for the UI. Every file system access goes through
// FsOps, so tests drive the algorithm with an in-memory tree (test/cpp/fakefs.h).
//
// Finding codes: S01/S02 writable by others (Refuse), S03 sticky world-writable parent (Warn),
// S04 runner writable by others (Refuse), S05 owned by the invoking user (Warn), S07 noexec mount
// (Refuse), S08 FUSE/NFS/CIFS/9p (Warn), S09 world-writable folder (Warn), S22 symlink (Warn),
// S23 ACL write entry for others (Refuse).

#pragma once

#include <functional>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace slbsafety
{
struct FsOps { // injectable for tests
    std::function<int(const std::string &, struct stat *)> lstat;
    std::function<int(const std::string &, struct stat *)> stat;
    std::function<std::string(const std::string &)> realpath; // "" on error
    std::function<std::vector<unsigned char>(const std::string &)> aclAccess; // raw system.posix_acl_access, empty if none
    std::function<std::string(const std::string &)> mountFsType; // e.g. "ext4", "fuse.sshfs", "nfs4"
    std::function<bool(const std::string &)> mountNoexec;
    std::function<std::string(const std::string &)> readlink; // "" on error
    /// Opens a file for reading (O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC); -1 with
    /// errno on error. Used only for files already found protected (see elfload.h).
    std::function<int(const std::string &)> openRead;
    static FsOps real();
};

enum class Verdict { Ok, Warn, Refuse };

struct Issue {
    std::string code;
    Verdict verdict;
    std::string path;
    std::string detail;
};

/// trustedUid: the invoking user. Owners root(0) and trustedUid are trusted. trustedGid == (unsigned)-1
/// means "no private group".
/// Checks the file and every parent dir up to "/": writable by anyone else → S01/S02 Refuse;
/// sticky world-writable parent → S03 Warn; group-writable by a group other than the user's
/// private group (gid == trustedGid and group name == user name) → Refuse; ACL write entries for
/// other users/groups → S23 Refuse; symlinks are resolved (the link's own dir and the target's
/// dirs are both checked, S22); noexec mount → S07 Refuse; FUSE/NFS/CIFS/9p → S08 Warn;
/// file owned by trustedUid → S05 Warn ("user-writable root item").
std::vector<Issue> checkExecutablePath(const std::string &path, unsigned trustedUid, unsigned trustedGid, const FsOps &ops);
/// Same rules, used for interpreters/runners (codes S04 instead of S01).
std::vector<Issue> checkRunnerPath(const std::string &path, unsigned trustedUid, unsigned trustedGid, const FsOps &ops);
/// A folder and every parent up to "/" (the working folder of a passwordless start): realpath
/// first (missing → S02 Refuse "missing", not a directory → S02 Refuse "not-directory"), then the
/// directory rules on each: owner neither root nor trustedUid, writable by others or by an
/// untrusted group → S02 Refuse, sticky and writable by others → S03 Warn, ACL write entries → S23
/// Refuse, FUSE/NFS/CIFS/9p on the way → S08 Warn. A protected folder has no Refuse, no S08, and no
/// S03 for the folder itself.
std::vector<Issue> checkDirectoryPath(const std::string &path, unsigned trustedUid, unsigned trustedGid, const FsOps &ops);
/// World-writable (o+w) without sticky bit → S09 (Warn). Used for watched folders.
std::vector<Issue> checkFolder(const std::string &path, const FsOps &ops);
/// Fingerprint compare; returns "" when equal, else a reason ("size", "mtime", "ctime", "inode", "hash").
/// `dev` is not compared (a device number is not stable across mounts); the hash always is.
std::string compareFingerprint(int fd, const struct stat &st, const std::string &sha256hex, unsigned long long dev, unsigned long long ino,
                               long long size, long long mtimeNs, long long ctimeNs);
std::string sha256File(int fd); // hex; implemented with a small built-in SHA-256 (no OpenSSL)

// ---- root PATH, "#!" lines and env arguments ----
inline constexpr const char *kRootPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

struct ShebangTarget {
    std::string interpreter; // absolute path as written after "#!"
    std::string program; // for ".../env [-S] [options] prog": prog resolved in `searchPath`; else ""
    bool programFound = true; // false: env program not in searchPath (→ S17)
    std::vector<std::string> envAssignments; // env's NAME=VALUE words, in order
    std::vector<std::string> envFolders; // env's -C / --chdir folders, in order
    /// The words the interpreter (or env's program) gets before the script: its options as written
    std::vector<std::string> options;
    /// env reads the line in a way not modelled here (-S text with quotes, a backslash, '$' or a
    /// '#' comment; an unknown or ambiguous option): what it runs is unknown
    bool unclear = false;
};

/// Reads at most 256 bytes from fd at offset 0 (pread; the fd offset is unchanged). nullopt: no "#!".
/// Rules: strip one trailing CR (and say so in the detail); interpreter = first word; the other words
/// (split at blanks) are its options, except for basename "env": env's arguments as parseEnvArguments
/// reads them, its program resolved (a program with '/' is taken as is) and the words after it the
/// program's options. Resolution uses ops.stat only (no exec, no PATH).
std::optional<ShebangTarget> shebangTarget(int fd, const std::string &searchPath, const FsOps &ops);

struct EnvArguments {
    std::vector<std::string> words; // the arguments with every -S / --split-string text split at blanks
    std::vector<std::string> assignments; // NAME=VALUE words env puts into the environment, in order
    std::vector<std::string> folders; // -C / --chdir folders, in order
    std::size_t program = 0; // index into `words` of the program env runs; words.size() when it runs none
    bool split = false; // -S / --split-string was used
    bool unclear = false; // an unknown or ambiguous option, or -S text with quotes, a backslash, '$' or a '#' word
};
/// How GNU env reads its arguments (argv after argv[0]): options until the first word that is not
/// one ("--" ends them; -i, -0, -v, "-" take nothing; -u, -C, -S take the rest of the word or the
/// next word; long options also as unique prefixes, with "=value" or the next word), then NAME=VALUE
/// words, then the program. -S splits its text at blanks and goes on reading options in it.
EnvArguments parseEnvArguments(const std::vector<std::string> &args);
}
