// SPDX-License-Identifier: GPL-2.0-or-later
//
// SafetyChecker — the user-side, advisory pre-launch checks. It produces the findings the
// Launcher acts on (Block → refuse; unacknowledged Warning → confirm) and that the SafetyFlyout,
// InfoFlyout and item editor show. The root helper repeats the authoritative checks as root; a
// helper refusal is merged back with mergeHelperChecks.
//
//  * check(): async on SLB::workerPool(); done runs on the GUI thread. Never hashes (the helper
//    does). evaluate() is the synchronous, pure core (FsOps injectable) used by check() and tests.
//    Order: the elevation method first; path checks still run when it blocks, so everything is
//    listed at once.
//  * Reports are cached per item key until the next check or refresh(); report() returns the
//    cached report for C++ consumers, findings()/actions() the QML shapes
//    ({code, severity: "info"|"warning"|"error"|"block", args, text}, action ids).
//  * Warnings are confirmed once per item and code (TrustStore::acknowledgeWarning); S06, S10, S11
//    and Block codes are never acknowledged permanently.
//  * "unsigned", "pending" and "cannot verify" signature states produce no finding.

#pragma once

#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>
#include <QVariantList>

#include <functional>
#include <memory>
#include <optional>

#include "itemtypes.h"
#include "launchplan.h"
#include "pathcheck.h"
#include "settingstypes.h"
#include "toolinfo.h"

namespace SLB
{
class TrustStore;

struct SafetyInput {
    ItemInfo item;
    EffectiveSettings settings;
    QStringList argv; // final program argv from CommandBuilder (LaunchPlan::displayArgv / RootItemSpec)
    int itemArgIndex = 0;
    std::optional<RootItemSpec::Pin> pin; // TrustStore::rootPin(key)
    SignatureState signature; // AppImage only
    QString knownSigner; // TrustStore::appImageSigner(key)
    QString folderRoot; // watched folder path, "" for extra files/chains
    RootDisplay display; // as CommandBuilder computed it
    ToolSnapshot tools;
    // Approval data for a pure evaluate() (the approval and adopted copy checks). check() fills the
    // empty ones from its TrustStore on the GUI thread.
    QString approvedPath; // TrustStore roots[key].path ("" = the pin alone counts)
    QString approvedDigest; // TrustStore::rootCommandDigest(key)
    QString commandDigest; // Settings::rootCommandDigest(settings, item, desktopAction)
    QStringList commandChanges; // fields that differ from the stored command object (S38 argument 2)
    QString desktopAction; // part of the digest of Desktop items
    struct Adopted {
        QString original; // the original file (S40 argument 0)
        qint64 srcSize = 0;
        qint64 srcMtimeNs = 0;
    };
    std::optional<Adopted> adopted; // the `adopted` override field: S40 when the original changed
};

struct SafetyReport {
    QString itemKey;
    QList<Finding> findings; // item.findings (classification) + safety findings, sorted Block→Info, then code
    bool blocked = false; // any Severity::Block
    QStringList confirmCodes; // Warning/Error codes not yet acknowledged (never-ack codes always)
    QStringList actions; // offered fixes as action ids ("approve" "reapprove" "adopt" "chmod-go-w" "use-method:<m>" …)
};

class SafetyChecker : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: always true once constructed.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)

public:
    explicit SafetyChecker(TrustStore *trust, QObject *parent = nullptr);
    ~SafetyChecker() override;

    bool available() const;
    QString errorText() const;

    /// Async (QtConcurrent on SLB::workerPool()); done runs on the GUI thread. Never hashes (the helper does).
    void check(const SafetyInput &in, std::function<void(SafetyReport)> done);
    /// The synchronous core, pure apart from ops; used by check() in the worker and by tests.
    static SafetyReport evaluate(const SafetyInput &in, const slbsafety::FsOps &ops, unsigned uid, unsigned gid,
                                 const std::function<bool(const QString &code)> &acknowledged);
    /// The group whose write access the path checks accept for the user `uid`: `gid` when it is that user's private
    /// group as the root helper decides it (slbsafety::privateGroup), else (unsigned)-1. It reads the group and the
    /// whole account database, which can take long with network accounts: call it on a worker thread, never on the
    /// GUI thread. One answer serves the calls of the next few seconds (the checks of one scan), from any thread.
    static unsigned trustedGid(unsigned uid, unsigned gid);
    /// Folder flag for the config page / tab header (S09). Async; result via folderChecked.
    Q_INVOKABLE void checkFolder(const QString &folderId, const QString &path);
    /// Cached last report for QML: [{code, severity:"info"|"warning"|"error"|"block", args:[…], text}] (text via RunOptions::findingText).
    Q_INVOKABLE QVariantList findings(const QString &itemKey) const;
    Q_INVOKABLE QStringList actions(const QString &itemKey) const;
    Q_INVOKABLE void acknowledge(const QString &itemKey, const QStringList &codes); // TrustStore::acknowledgeWarning
    Q_INVOKABLE void refresh(); // drops the cache; reports recomputed on next check
#if defined(SLB_TESTING)
    /// Tests only: the file system check() looks at, in place of the real one. A test cannot make
    /// a file that belongs to root, which every protected copy is. Built only into the test libraries.
    void setFsOpsForTesting(const slbsafety::FsOps &ops);
#endif
    /// Helper CHECK results (RootSession::checkResult) as Findings; merged into the cached report.
    void mergeHelperChecks(const QString &itemKey, const QList<Finding> &checks);
    /// The cached report for C++ consumers (LaunchboxInstance → ItemModel findings), nullopt before a check.
    std::optional<SafetyReport> report(const QString &itemKey) const;

Q_SIGNALS:
    void reportReady(const QString &itemKey);
    void folderChecked(const QString &folderId, const QVariantList &findings);
    void availableChanged();
    void errorTextChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
