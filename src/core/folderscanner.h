// SPDX-License-Identifier: GPL-2.0-or-later
//
// FolderScanner — walks the watched folders, classifies their files and keeps watching them.
//
// One worker job per folder on SLB::scanPool() (never the global pool); results are posted back to
// the GUI thread. Depth 0…8, hidden entries only with showHidden, symlinked directories only with
// followSymlinks and never twice into one (dev, inode); at most 5000 items and 50 000 visited
// entries per folder ("limit"), 20 000 items per instance. Include/exclude globs (exclude wins,
// default excludes *~ *.bak *.orig *.swp .launchbox.json) are applied before a file is opened. Only
// regular files are classified; names that are not valid UTF-8 are skipped and counted ("names").
// Watching: inotify per scanned directory (256 per folder, 1024 per process), also for files
// written in place and for a renamed or replaced folder, events debounced 500 ms, incremental
// rescans of the changed directory, polling every 60 s beyond the budget (watchProblems), a missing
// folder retried every 30 s. Timers go through slbInterval. Constructors do no I/O; the first
// setFolders starts the scans. State lives behind the d-pointer.

#pragma once

#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>

#include <memory>
#include <optional>

#include "fileclassifier.h"
#include "itemtypes.h"

namespace SLB
{
struct FolderDef {
    QString id, path;
    bool enabled = true;
    int depth = 0;
    QStringList include, exclude;
    std::optional<QStringList> kinds;
    bool showHidden = false;
    bool followSymlinks = true;
    QString label;
    QString sidecar = QStringLiteral("off"); // "off" | "read" | "sync"
};

class FolderScanner : public QObject
{
    Q_OBJECT
public:
    explicit FolderScanner(QObject *parent = nullptr);
    ~FolderScanner() override;

    void setFolders(const QList<FolderDef> &folders); // diff by id; rescans changed/new, drops removed
    void setExtraFiles(const QStringList &paths); // explicit files, folderId "extra"
    void setKindConfig(const KindConfig &cfg); // full rescan
    void rescan(const QString &folderId = {}); // "" = all
    QList<ItemInfo> items() const; // current union, deduplicated by key (first folder wins)
    bool scanning() const;
    QString limitReason(const QString &folderId) const; // of a "limit" error: "items" | "entries" | "instance", "" = no limit
    QStringList watchProblems() const; // folder ids that fell back to polling

Q_SIGNALS:
    void folderScanned(const QString &folderId); // after items of that folder changed
    void itemsChanged(); // coalesced
    void scanFinished(const QString &folderId); // after every completed scan of a configured folder, changed or not
    void scanningChanged();
    void folderError(const QString &folderId, const QString &message);

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
