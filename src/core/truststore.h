// SPDX-License-Identifier: GPL-2.0-or-later
//
// TrustStore — local trust decisions of one widget instance: root approvals (file fingerprint +
// digest of the effective command), AppImage signer pins (TOFU), sidecar trust of foreign owners,
// and acknowledged warnings. File: Paths::trustFile(token), 0600, atomic writes. Kept out of the
// widget configuration on purpose: it never travels in sidecars or copied layouts.
//
//  * approveRoot hashes the file asynchronously in SLB::workerPool() with O_NOFOLLOW, stores the
//    pin, the command digest and the digest input (`command`, so S38 can list changed fields),
//    then emits rootApproved(key, ok, error). It is called only from the root approval
//    confirmation; check_forbidden limits its call sites.
//  * approveRootPinned stores a pin computed by the helper (adopt).
//  * Never-acknowledgeable codes (S06, S10, S11, every Block) are refused by acknowledgeWarning.
//  * A corrupt or foreign-owned file is renamed aside and the store starts empty (the safe
//    direction: new approvals). The constructor does no I/O; the file is read on first use. A
//    LaunchboxInstance creates its TrustStore before the token is known and sets the file with
//    setFile().

#pragma once

#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QStringList>

#include <memory>
#include <optional>

#include "launchplan.h"

namespace SLB
{
class TrustStore : public QObject
{
    Q_OBJECT
public:
    explicit TrustStore(const QString &file = {}, QObject *parent = nullptr); // Paths::trustFile(token), 0600
    ~TrustStore() override;

    /// The trust file, when it was not known at construction. Valid before first use; a later call
    /// drops what was loaded and reads the new file on the next use.
    void setFile(const QString &file);
    QString file() const;

    std::optional<RootItemSpec::Pin> rootPin(const QString &key) const;
    /// Async stat + SHA-256 in a worker; stores the digest and its input object (`command`,
    /// so S38 can list changed fields); emits rootApproved. Called only from the root approval confirmation.
    void approveRoot(const QString &key, const QString &path, const QString &commandDigest, const QJsonObject &command);
    void approveRootPinned(const QString &key, const QString &path, const QString &commandDigest, const QJsonObject &command,
                           const RootItemSpec::Pin &pin); // adopt
#ifdef SLB_TESTING
    /// Tests only: the next approveRoot fails with `error`, as a file that cannot be read would (for
    /// the retry of a first start that asks for both approvals in one dialog).
    void failNextRootApprovalForTesting(const QString &error);
#endif
    QString rootCommandDigest(const QString &key) const;
    QJsonObject rootEntries() const; // ConfigSecurity list
    void revokeRoot(const QString &key);
    void revokeRoots(const QStringList &keys);
    void trustSidecar(const QString &folderId, const QString &path, uint ownerUid);
    bool sidecarTrusted(const QString &folderId, const QString &path, uint ownerUid) const;
    void revokeSidecar(const QString &folderId);
    void clearAcknowledged(const QString &key); // "" = all (resetAcknowledgements)
    QString appImageSigner(const QString &key) const; // TOFU fingerprint, "" if none
    qint64 appImageSignerFirstSeenMs(const QString &key) const; // 0 if none
    void setAppImageSigner(const QString &key, const QString &fingerprint); // "" forgets the key
    /// ConfigSecurity lists, in the trust.json shapes:
    QJsonObject signerEntries() const; // {key: {fingerprint, firstSeenMs, lastSeenMs}}
    QJsonObject acknowledgedEntries() const; // {key: {code: ackMs}}
    QJsonObject sidecarEntries() const; // {folderId: {path, ownerUid, trustedMs}}
    bool warningAcknowledged(const QString &key, const QString &code) const; // e.g. S05 shown once
    void acknowledgeWarning(const QString &key, const QString &code);

Q_SIGNALS:
    void rootApproved(const QString &key, bool ok, const QString &error);
    void changed(const QString &key);

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
