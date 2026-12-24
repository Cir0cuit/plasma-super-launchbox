// SPDX-License-Identifier: GPL-2.0-or-later
//
// IconProvider — process-wide extraction of icons and metadata from AppImages and .exe files
// through slb-probe, an on-disk cache, and the icon fallback chain. Deliberately not a
// QQuickImageProvider: the views get file:// URLs or theme names for
// Kirigami.Icon { source; fallback }.
//
//  * request(info): deduplicated; memory hit → extracted() on a zero timer (never synchronously);
//    disk hit (<key>.json valid for the identity and kExtractorVersion) → no probe; miss → at most
//    2 probe processes at a time, 10 s timeout, minimal environment, output validated before
//    publishing (PNG ≤ 1 MiB and ≤ 256×256 by header, .desktop ≤ 64 KiB), negative results cached
//    too (except "no-probe", "timeout" and a probe the dynamic linker could not start, memory only; "unsupported-compression" until unsquashfs
//    is installed). Pruning once per process 120 s after the first request.
//  * cacheKey = sha1(canonicalPath \0 size \0 mtimeNs \0 inode), lower-case hex.
//  * iconSource(): override icon → extracted icon → metadata icon (Flatpak app id first) →
//    embedded .desktop Icon= → MIME icon → kind fallback → "application-x-executable".
//  * Every QProcess start passes TestGuard::checkProgram in test builds; timeouts go through
//    slbInterval. shared() and the constructor do no I/O.

#pragma once

#include <QObject>
#include <QString>

#include <memory>
#include <optional>

#include "itemtypes.h"
#include "toolinfo.h"

namespace SLB
{
struct ExtractedMeta {
    QString cacheKey;
    QString iconFile; // absolute <cacheDir>/<key>.png, "" if none
    QString desktopFile; // absolute <cacheDir>/<key>.desktop (AppImage), "" if none
    QString name, comment, version; // name/comment localised via KDesktopFile(desktopFile) when present, else the probe's C-locale values
    std::optional<bool> terminal; // Terminal= of the embedded .desktop
    QString desktopIcon; // Icon= of the embedded .desktop
    QString updateInfo, compression, runtime, peSubsystem;
    bool truncated = false, needsLibfuse2 = false;
    QString error; // "" | "unsupported" | "parse-error" | "unsupported-compression" | "timeout" | "crash" | "bad-output" | "no-probe"
};

class IconProvider : public QObject
{
    Q_OBJECT
public:
    static IconProvider *shared(); // cacheDir = Paths::fromEnvironment().iconCacheDir(), probe = Paths::probe
    /// probeTimeoutMs: the 10 s probe timeout; tests pass a shorter value.
    IconProvider(const QString &cacheDir, const QString &probePath, QObject *parent = nullptr, int probeTimeoutMs = 10000);
    ~IconProvider() override;
    static void setSharedForTesting(IconProvider *p);

    static bool wantsExtraction(const ItemInfo &info); // AppImage with hints.appImageType == 2; Exe with hints.peExtensionRole == "exe"
    static QString cacheKey(const ItemInfo &info);
    void request(const ItemInfo &info); // async + deduplicated; no-op when !wantsExtraction
    const ExtractedMeta *cached(const QString &cacheKey) const; // memory cache; nullptr while unknown
    /// The memory cache holds a failure whose missing tool (slb-probe, unsquashfs) is there now: request() extracts again.
    bool canRetry(const QString &cacheKey) const;
    void forgetMissingThemeIcons(); // the next iconSource() looks again for icons that were not in the theme
    /// The icon fallback chain. overrideIcon = override "icon" ("" if none). Returns a theme name or a file:// URL string.
    QString iconSource(const ItemInfo &info, const QString &overrideIcon, const ExtractedMeta *meta, const ToolSnapshot &tools) const;
    bool probeAvailable() const; // probe file exists and is executable
    int pendingCount() const;

Q_SIGNALS:
    void extracted(const QString &itemKey, const QString &cacheKey); // memory cache now holds cacheKey (success or negative)
    void pendingCountChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
