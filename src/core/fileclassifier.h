// SPDX-License-Identifier: GPL-2.0-or-later
//
// FileClassifier — decides whether a file is an item and of which kind, from its bytes only.
// Never executes anything.
//
// classify() opens the file with O_RDONLY|O_NONBLOCK|O_CLOEXEC, re-checks S_ISREG with fstat and
// reads at most 512 bytes plus the ELF/PE headers, the key file of a .desktop/.flatpakref, or a
// jar's central directory. Detection order: ELF (+AppImage magic) → "MZ"+"PE\0\0" → "PK\3\4"+".jar"
// → .desktop by extension → "#!" → .flatpakref / .flatpak by extension → extension map → not an
// item. A *.desktop file that begins with "#!" is a launcher when it has a [Desktop Entry] group,
// else the script its first line says.
//
// Default-mode hints (hints.defaultMode): shell/script → the extension map's `mode` if set
// (.pyw → detached) else terminal; ELF → detached if elfGui else terminal; AppImage → detached
// (until metadata says Terminal=true); exe → gui→detached, console→terminal; jar → detached;
// desktop → its Terminal= value; flatpak → detached; unknown/extension-only scripts → terminal.
// Findings set here: S15 S16 S17 S18 S19 S25 S26 S28 (and S39). S24 is ProgramResolver's (appImageMode
// "fuse"); the classifier sets only hints.appImageNeedsLibfuse2.
//
// KindConfig is the merged fileKinds configuration: built-ins ⊕ the sparse config entry, produced
// by Settings::kindConfigFrom. Extension objects carry the optional `kind` field.

#pragma once

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QSet>
#include <QString>

#include <optional>

#include "itemtypes.h"

namespace SLB
{
struct KindConfig { // from fileKinds JSON, already merged with built-ins
    QSet<QString> enabledKinds; // toggle ids
    QHash<QString, QJsonObject> extensions; // ext → {enabled, runner, program, args, mode}
    QString shNoShebang = QStringLiteral("bash");
    bool showNonExecutable = true;
    bool showSharedLibs = false;
};

class FileClassifier
{
public:
    /// Classifies one regular file. Reads ≤ 512 bytes + ELF/PE headers + (desktop/flatpakref) the key file,
    /// + (jar) the central directory. Never executes anything. Returns nullopt when the file is not an item
    /// (kind disabled, shared library, non-runnable jar with showNonExecutable=false, .pm, .flatpakrepo, …).
    static std::optional<ItemInfo> classify(const QString &path, const QString &folderId, const QString &folderRoot, const KindConfig &cfg);
    /// Detection order: ELF (+AppImage magic) → "MZ"+"PE\0\0" → "PK\3\4"+".jar" → .desktop by
    /// extension → "#!" → .flatpakref / .flatpak by extension → extension map → not an item. Desktop is
    /// tentative for a head with "#!": classify() falls back to the "#!" kind without a [Desktop Entry] group.
    static Kind detectKind(const QByteArray &head, const QString &fileName, const KindConfig &cfg);
    static QString venvFor(const QString &scriptPath, const QString &stopAtDir);
    static QString winePrefixFor(const QString &exePath); // parent of a "drive_c" component
    /// The Java runtime below home (<home>/bin/java) can show windows: it has libawt_xawt.so in lib/, or, up
    /// to Java 8, in lib/<architecture>/ of the runtime or of the runtime inside the JDK (jre/).
    static bool javaHasGui(const QString &home);
    /// A program for fileArch (ElfInfo::machineName) runs on host. True for a host readElf() has no name for.
    static bool archCompatible(const QString &fileArch, const QString &host);
};
}
