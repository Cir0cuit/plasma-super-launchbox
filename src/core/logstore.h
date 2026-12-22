// SPDX-License-Identifier: GPL-2.0-or-later
//
// LogStore — per-run log files under Paths::logDir(token, itemId). Logs live in $XDG_STATE_HOME so
// they survive logout.
//
//  * beginRun: creates the item's log directory (0700) and the file (0600, O_EXCL), writes the
//    header (LaunchPlan::logHeader; control characters escaped, never environment values),
//    and prunes the item's old logs. Synchronous: small local writes only. A full disk
//    fails the launch (R04) instead of running with a silently missing log.
//  * append: the relay of root output (plasmashell is the only writer, O_APPEND, one write() of
//    ≤ 64 KiB per call; reopen once on ENOENT/ESTALE). appendFooter: the last line of a finished run.
//  * enforceCap: above maxRunBytes keep the last keepTailBytes from a line start, rewrite
//    the header and a truncation marker; never writes NUL bytes.
//  * prune: retention per item (keepRuns + active paths), total cap per instance;
//    async in SLB::workerPool(); foreign files are never deleted.
// File names come only from Paths::logFile(): <yyyyMMdd-HHmmss>-<runId>.log.

#pragma once

#include <QByteArray>
#include <QObject>
#include <QQmlEngine>
#include <QSet>
#include <QString>
#include <QVariantList>

#include <memory>

#include "launchplan.h"
#include "paths.h"

namespace SLB
{
class LogStore : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: the state directory is writable.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: bytes used by this instance's logs (updated after prune, at most every 5 s).
    Q_PROPERTY(qint64 totalBytes READ totalBytes NOTIFY totalBytesChanged)

public:
    struct Limits {
        qint64 maxRunBytes = 10 * 1024 * 1024;
        qint64 keepTailBytes = 1024 * 1024;
        int keepRuns = 10;
        qint64 totalBytes = 100 * 1024 * 1024;
    };

    explicit LogStore(QObject *parent = nullptr);
    ~LogStore() override;

    bool available() const;
    QString errorText() const;
    qint64 totalBytes() const;

    void setPaths(const Paths &paths);
    void setToken(const QString &token); // schedules prune() (startup pruning)
    void setLimits(const Limits &limits); // from logRunCapMiB / logKeepRuns / logTotalCapMiB
    /// Active log paths (RunTracker keeps this current); never truncated by retention, never deleted.
    void setActivePaths(const QSet<QString> &paths);
    /// Creates the dir (0700) and the file (0600, O_EXCL; an existing file is an error), writes the header,
    /// prunes the item's old logs. Synchronous: small local writes only.
    bool beginRun(const LaunchPlan &plan, const RunRecord &record, QString *error);
    void append(const QString &path, const QByteArray &bytes); // root relay; O_APPEND; cap check every 256 KiB written
    void appendFooter(const QString &path, const QString &line);
    void enforceCap(const QString &path);
    qint64 bodySize(const QString &path) const; // file size minus header size (header length kept in memory; -1 unknown)
    QString lastLines(const QString &path, int maxLines, int maxChars) const; // reads ≤ 8 KiB from the end; ANSI stripped
    void prune(); // async in a worker

    // QML API
    Q_INVOKABLE QVariantList logFiles(const QString &itemKey) const; // [{path, runId, startMs, size, active}] newest first
    Q_INVOKABLE void clearLogs(const QString &itemKey); // deletes the key's logs except active ones
    Q_INVOKABLE void refresh(); // recompute totalBytes

Q_SIGNALS:
    void availableChanged();
    void errorTextChanged();
    void totalBytesChanged();
    void logsChanged(const QString &itemId);

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
