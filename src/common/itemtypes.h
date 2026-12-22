// SPDX-License-Identifier: GPL-2.0-or-later
//
// Item vocabulary shared by every unit: the file kinds with their stable config ids, safety and
// classification findings, the byte-derived classification hints, the scanned item record
// (ItemInfo), chain definitions, the AppImage signature state and per-item run statistics.
//
// Contract:
//  * Kind ids ("elf" "appimage" "shell" "script" "desktop" "exe" "jar" "flatpakref" "flatpak"
//    "chain" "unknown") are stored in users' configurations and are never renamed. kindFromId()
//    maps every unknown id to Kind::Unknown.
//  * ItemInfo::key is the identity everywhere: the canonical absolute path of the file, or
//    "chain:<chainId>". itemId = UnitNames::itemId(key) is derived.
//  * Finding::code is a catalogue id "S01".."S46" (S27 is reserved for classification).
//  * ItemStats is the single definition of per-item statistics. HistoryStore produces it,
//    ItemModel and KRunnerService read it, stats.json uses the field names as keys.
//  * Everything here is plain data and inline helpers: no I/O.

#pragma once

#include <QList>
#include <QString>
#include <QStringList>

#include <optional>

namespace SLB
{

/// Stable ids (stored in config): "elf" "appimage" "shell" "script" "desktop" "exe" "jar"
/// "flatpakref" "flatpak" "chain" "unknown". Never rename.
enum class Kind { Unknown, Elf, AppImage, Shell, Script, Desktop, Exe, Jar, FlatpakRef, FlatpakBundle, Chain };

inline QString kindId(Kind k)
{
    switch (k) {
    case Kind::Elf:
        return QStringLiteral("elf");
    case Kind::AppImage:
        return QStringLiteral("appimage");
    case Kind::Shell:
        return QStringLiteral("shell");
    case Kind::Script:
        return QStringLiteral("script");
    case Kind::Desktop:
        return QStringLiteral("desktop");
    case Kind::Exe:
        return QStringLiteral("exe");
    case Kind::Jar:
        return QStringLiteral("jar");
    case Kind::FlatpakRef:
        return QStringLiteral("flatpakref");
    case Kind::FlatpakBundle:
        return QStringLiteral("flatpak");
    case Kind::Chain:
        return QStringLiteral("chain");
    case Kind::Unknown:
        break;
    }
    return QStringLiteral("unknown");
}

/// Unknown id → Kind::Unknown.
inline Kind kindFromId(QStringView id)
{
    static const Kind all[] = {Kind::Elf, Kind::AppImage, Kind::Shell, Kind::Script, Kind::Desktop, Kind::Exe,
                               Kind::Jar, Kind::FlatpakRef, Kind::FlatpakBundle, Kind::Chain};
    for (Kind k : all) {
        if (id == kindId(k)) {
            return k;
        }
    }
    return Kind::Unknown;
}

/// Toggle group of a kind in fileKinds.kinds: FlatpakRef and FlatpakBundle share "flatpak".
inline QString kindToggleId(Kind k)
{
    if (k == Kind::FlatpakRef || k == Kind::FlatpakBundle) {
        return QStringLiteral("flatpak");
    }
    return kindId(k);
}

enum class Severity { Info, Warning, Error, Block }; // Block = launch refused until resolved

/// One safety/classification finding. code is a catalogue id "S01".."S46" (S27 reserved).
struct Finding {
    QString code;
    Severity severity = Severity::Info;
    QStringList args; // message arguments (paths, names, fingerprints)
    bool operator==(const Finding &) const = default;
};

/// Facts from classification that influence defaults; all byte-derived, never from executing.
struct KindHints {
    QString defaultMode; // "terminal" | "detached" | "" — resolves runMode "auto"
    QString interpreter; // shebang interpreter as written ("/usr/bin/env" or "/usr/bin/python3"), "" if none
    QString interpreterArg; // the single shebang argument, "" if none
    QString interpreterProgram; // normalised program ("python3", "bash", "node"); for env: the program after env options
    QString extension; // lower-case extension without dot, "" if none
    QString shebangProblem; // "" | "bom" | "crlf" | "too-long"
    QString elfMachine; // "x86_64" | "aarch64" | "i386" | other e_machine as "0x.."
    bool foreignArch = false;
    bool elfGui = false; // DT_NEEDED has a GUI toolkit library
    bool elfStatic = false;
    int appImageType = 0; // 0 = not AppImage, 1, 2
    QString appImageRuntime; // "static" | "dynamic" | ""
    bool appImageTruncated = false;
    bool appImageNeedsLibfuse2 = false;
    QString appImageUpdateInfo;
    QString peSubsystem; // "gui" | "console" | ""
    bool peDotNet = false;
    QString peExtensionRole; // "exe" | "msi" | "bat"
    QString winePrefix; // auto-detected prefix (parent of a "drive_c" component), "" if none
    bool desktopTerminal = false;
    bool desktopIsLink = false; // Type=Link
    QString desktopUrl; // URL= of Type=Link
    bool desktopUntrusted = false; // !KDesktopFile::isAuthorizedDesktopFile
    bool desktopSubstituteUid = false; // X-KDE-SubstituteUID=true
    bool desktopTryExecMissing = false;
    QStringList desktopActions; // [Desktop Action <id>] ids
    QStringList desktopActionNames; // localised Name= of each action, parallel to desktopActions
    QString elfInterp; // PT_INTERP of an ELF ("" for static ELF and non-ELF)
    QString flatpakAppId, flatpakBranch;
    bool flatpakInstalled = false;
    bool jarRunnable = false; // manifest has Main-Class
    QString venvPath; // detected venv dir, "" if none
};

/// One scanned (or explicitly added) file, or a chain. key is the identity everywhere.
struct ItemInfo {
    QString key; // canonical absolute path; chains: "chain:<chainId>"
    QString itemId; // UnitNames::itemId(key): 12 lower-case hex chars
    QString path; // absolute path as found (may be a symlink); chains: ""
    QString canonicalPath; // realpath; chains: ""
    QString folderId; // id of the watched folder; "extra" for added files; "" for chains
    QString relPath; // path relative to the folder root ("" for extra/chain)
    Kind kind = Kind::Unknown;
    bool executable = false; // +x for the user
    bool hiddenFile = false; // basename starts with '.'
    qint64 size = 0;
    qint64 mtimeNs = 0;
    quint64 inode = 0;
    quint64 dev = 0;
    QString scannedName; // display name before overrides (desktop/AppImage/jar title, else file name)
    QString comment; // desktop Comment / AppImage comment / ""
    QString version; // AppImage X-AppImage-Version / jar Implementation-Version
    QString themeIcon; // icon name or absolute path from metadata; "" → kind fallback
    QString fallbackIcon; // kind fallback icon name
    KindHints hints;
    QList<Finding> findings; // classification findings (S15–S19, S24–S28, S39)
};

struct ChainStep {
    QString key;
    QStringList args;
    bool hasArgs = false; // hasArgs=false → step uses its own args
};

struct ChainDef {
    QString id; // 8 hex
    QString name, icon;
    QList<ChainStep> steps;
    QString mode = QStringLiteral("sequential"); // "sequential" | "parallel"
    bool stopOnFailure = true;
    QString window = QStringLiteral("background"); // "background" | "terminal" (sequential only)
};

/// AppImage signature verification result; produced by SignatureChecker.
struct SignatureState {
    enum class Status { NotApplicable, Pending, Unsigned, Valid, Bad, CannotVerify }; // verification outcomes
    Status status = Status::NotApplicable;
    QString fingerprint; // VALIDSIG fingerprint, "" otherwise
    bool operator==(const SignatureState &) const = default;
};

/// Per-item run statistics (the only definition). Produced by HistoryStore, read by ItemModel and
/// KRunnerService; stats.json keys = field names. Empty struct = never run.
struct ItemStats {
    int count = 0; // records except outcome "cancelled"
    int successCount = 0, failureCount = 0; // by Outcome::classOf
    qint64 firstStartMs = 0, lastStartMs = 0, lastEndMs = 0;
    qint64 lastDurationMs = -1, avgDurationMs = -1, totalDurationMs = 0; // avg over the last 20 success-class runs with a duration
    QString lastOutcome, lastRunId;
    int lastExitCode = -1; // -1 = none
    double usageScore = 0; // computed by HistoryStore::usageScore()
    QString lastLogPath; // "" when the last run had no log file
    bool operator==(const ItemStats &) const = default;
};
}
