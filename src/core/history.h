// SPDX-License-Identifier: GPL-2.0-or-later
//
// HistoryStore + HistoryModel — durable run history per instance (Paths::historyFile(token), JSON
// lines), per-item statistics and the "most used" score.
// RunTracker is the only writer.
//
//  * One compact JSON object per line, 0600, appended with one write() on an O_APPEND fd.
//  * Loading in SLB::workerPool() (≤ 64 MiB; damaged lines skipped and counted in errorText);
//    appends that arrive before the load finished are queued.
//  * Compaction above maxRecords × 1.2 (atomic rewrite in a worker, appends queued meanwhile).
//  * (runId, parentRunId) is unique. Usage score Σ 0.5^(ageDays/30) over records except
//    cancelled/denied/refused. Outcome classes via Outcome::classOf. clear(key) includes step
//    records; logs are never deleted here. Records keep the key at launch time.
//  * stats.json persists the ItemStats of every key (debounced 5 s and at destruction).
//  * setEnabled(false): append() writes nothing. setStoreArgs(false): argv/extraArgs not written.
//
// HistoryRecord is the single history record type: JSON keys = field names, "v":1 first,
// unknown keys kept on rewrite. ItemStats lives in itemtypes.h.

#pragma once

#include <QAbstractListModel>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <memory>
#include <optional>

#include "itemtypes.h"
#include "launchplan.h"
#include "paths.h"

namespace SLB
{
/// One line of history.jsonl. JSON keys = field names; "v":1 first. Unknown keys are kept on rewrite.
struct HistoryRecord {
    QString runId, parentRunId; // parentRunId: chain run of a step record
    QString key, itemId, name, itemKind; // key "" for orphans whose item is unknown
    QString mode, method, source; // method "" for user runs
    bool root = false, reattached = false;
    qint64 startMs = 0, endMs = 0, durationMs = -1;
    QString outcome;
    int exitCode = -1;
    int signal = 0;
    QString detail;
    QString batchId, chainId;
    QStringList argv; // RunRecord::displayArgv (arguments included; environment never)
    QStringList extraArgs; // prompted arguments of the run
    QString desktopAction; // the launcher action that ran; "" = the main entry (written only when set)
    QString logPath, journalId;
    bool argvTruncated = false; // line > 64 KiB: argv cut from the end
    QJsonObject unknown; // keys of newer versions, written back unchanged
    static HistoryRecord fromRun(const RunRecord &rec, const QString &outcome, int exitCode, int signal, const QString &detail, qint64 endMs,
                                 bool reattached);
    QJsonObject toJson() const;
    static std::optional<HistoryRecord> fromJson(const QJsonObject &o);
};

// ItemStats (count, successCount, failureCount, …, usageScore, lastLogPath) is defined in itemtypes.h.

class HistoryStore : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: file loaded (or absent = empty history).
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    /// STATE: e.g. "3 damaged lines skipped".
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: records in memory.
    Q_PROPERTY(int recordCount READ recordCount NOTIFY recordsChanged)

public:
    explicit HistoryStore(QObject *parent = nullptr);
    ~HistoryStore() override;

    bool available() const;
    QString errorText() const;
    int recordCount() const;

    void setPaths(const Paths &paths);
    void setToken(const QString &token); // loads async
    void setMaxRecords(int n); // historyMaxRecords
    void setEnabled(bool on); // historyEnabled: false → append() writes nothing
    void setStoreArgs(bool on); // historyStoreArgs: false → argv/extraArgs not written
    /// Appends unless a record with this runId (same parentRunId) exists. Records arriving before the load
    /// finished are queued and applied after it.
    void append(const HistoryRecord &rec);
    const QList<HistoryRecord> &records() const; // oldest first, in memory
    ItemStats statsFor(const QString &key) const;
    double usageScore(const QString &key) const; // cached, recomputed at most every 60 s or on append

    // QML API
    Q_INVOKABLE QVariantMap stats(const QString &key) const; // ItemStats as a map (keys = field names)
    Q_INVOKABLE QStringList mostUsed(int n) const; // keys by usageScore desc, then lastStartMs desc
    Q_INVOKABLE QVariantMap recordFor(const QString &runId) const; // {} if unknown
    Q_INVOKABLE void clear(const QString &key); // removes the key's records (rewrite)
    Q_INVOKABLE void clearAll();
    Q_INVOKABLE void refresh(); // reload from disk

Q_SIGNALS:
    void recordAdded(const QString &runId, const QString &key);
    void statsChanged(const QStringList &keys); // [] = all (after load/clear)
    void recordsChanged();
    void availableChanged();
    void errorTextChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};

/// QML list for HistoryFlyout: newest first, filtered.
class HistoryModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT

    /// INPUT: the instance's HistoryStore.
    Q_PROPERTY(SLB::HistoryStore *store READ store WRITE setStore NOTIFY storeChanged)
    /// INPUT: "" = all items.
    Q_PROPERTY(QString itemKey READ itemKey WRITE setItemKey NOTIFY itemKeyChanged)
    /// INPUT: "all" | "failure" | "success".
    Q_PROPERTY(QString outcomeFilter READ outcomeFilter WRITE setOutcomeFilter NOTIFY outcomeFilterChanged)
    /// INPUT: show chain step records (default false when itemKey == "", else true).
    Q_PROPERTY(bool includeSteps READ includeSteps WRITE setIncludeSteps NOTIFY includeStepsChanged)
    /// INPUT: default 200.
    Q_PROPERTY(int limit READ limit WRITE setLimit NOTIFY limitChanged)
    /// STATE: number of rows.
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)

public:
    enum Role {
        RunIdRole = Qt::UserRole + 1,
        KeyRole,
        NameRole,
        ItemKindRole,
        ModeRole,
        RootRole,
        MethodRole,
        StartMsRole,
        EndMsRole,
        DurationMsRole,
        OutcomeRole,
        OutcomeClassRole,
        ExitCodeRole,
        SignalRole,
        DetailRole,
        ArgvRole,
        ExtraArgsRole,
        LogPathRole,
        LogExistsRole,
        JournalIdRole,
        BatchIdRole,
        ChainIdRole,
        ParentRunIdRole,
        ReattachedRole,
        DesktopActionRole
    };
    Q_ENUM(Role)

    explicit HistoryModel(QObject *parent = nullptr);
    ~HistoryModel() override;

    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override; // lower-camel names of the roles

    HistoryStore *store() const;
    void setStore(HistoryStore *store);
    QString itemKey() const;
    void setItemKey(const QString &itemKey);
    QString outcomeFilter() const;
    void setOutcomeFilter(const QString &outcomeFilter);
    bool includeSteps() const;
    void setIncludeSteps(bool includeSteps);
    int limit() const;
    void setLimit(int limit);

    Q_INVOKABLE QVariantMap get(int row) const;

Q_SIGNALS:
    void storeChanged();
    void itemKeyChanged();
    void outcomeFilterChanged();
    void includeStepsChanged();
    void limitChanged();
    void countChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
