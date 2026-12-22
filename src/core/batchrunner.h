// SPDX-License-Identifier: GPL-2.0-or-later
//
// BatchRunner — multi-select batches and saved chain items: parallel, or sequential with optional
// stop on failure, with one shared root prompt, and "save batch as chain".
//
// Drivers: parallel (each member its own run, root members in one shared RootSession);
// sequential without root and Type=Link members → driver "unit" (one chain unit through
// CommandBuilder::buildChain, survives a plasmashell restart); sequential with root members →
// driver "memory" (members started from here one by one; root members through one session with
// RunPolicy::Manual; a restart ends the driver and the leftover batch file reports R19). Members
// go through Launcher::prepare one after another; blocked members are listed together
// (batchSafety); any confirmBeforeRun member gives one batchConfirm. Root sessions are split at 32
// items; a cancelled split session aborts the others still queued. Member runs never notify;
// the batch notifies once (Notifier::batchFinished).

#pragma once

#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

#include <memory>

#include "launcher.h"

namespace SLB
{
class RunTracker;
class ItemStore;
class Notifier;
class FileOps;

class BatchRunner : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: == Launcher.available.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: batches not finished: [{batchId, chainId, name, mode, stopOnFailure, total, done, failed,
    ///        skipped, state ("preparing"|"authorizing"|"running"|"stopping"), currentKey, runIds, driver}]
    ///        driver = "unit" (chain unit, survives a restart) | "memory" (driven from here).
    Q_PROPERTY(QVariantList batches READ batches NOTIFY batchesChanged)

public:
    BatchRunner(Launcher *launcher, RunTracker *runs, ItemStore *store, Notifier *notifier, QObject *parent = nullptr);
    ~BatchRunner() override;

    bool available() const;
    QString errorText() const;
    QVariantList batches() const;

    void setToken(const QString &token);
    using ItemLookup = Launcher::ItemLookup;
    void setItemLookup(ItemLookup fn);
    /// Opens Type=Link members at their turn; without it such members count as failed (E12).
    void setFileOps(FileOps *fileOps);

    // QML API
    /// keys in view order. options: {mode:"parallel"|"sequential", stopOnFailure:bool, source}. Returns batchId.
    Q_INVOKABLE QString runBatch(const QStringList &keys, const QVariantMap &options);
    /// Saved chain (ChainDef from ItemStore::chainDefs()). Returns batchId ("" if the chain is unknown → launchFailed R10).
    Q_INVOKABLE QString runChain(const QString &chainId, const QVariantMap &options = {});
    /// ItemStore::addChain(name, keys, mode, stopOnFailure); returns the chain id. Chain keys in keys → R16, "" returned.
    Q_INVOKABLE QString saveAsChain(const QStringList &keys, const QString &name, const QString &mode, bool stopOnFailure);
    Q_INVOKABLE void stopBatch(const QString &batchId); // stops running members, cancels pending ones
    Q_INVOKABLE void refresh();

Q_SIGNALS:
    void batchStarted(const QString &batchId);
    void batchFinished(const QString &batchId, int total, int failed);
    void batchFailed(const QString &batchId, const QString &code, const QString &text); // never started
    void availableChanged();
    void errorTextChanged();
    void batchesChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
