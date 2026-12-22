// SPDX-License-Identifier: GPL-2.0-or-later
//
// SignatureChecker — AppImage type-2 signature verification for one widget instance.
//
// The digest is computed out of process with `slb-probe digest` (async QProcess, 10 s and more
// for a large file); gpg runs isolated in a fresh 0700 directory under runtimeBase (two async runs,
// 15 s each, the directory removed afterwards); status lines → SignatureState; trust on first use
// through TrustStore::setAppImageSigner. Results are cached in cacheBase/icons/<cacheKey>.sig.json
// keyed by (canonicalPath, size, mtimeNs, inode). One check at a time per process (a FIFO queue
// shared by every instance), starting 2 s after a scan settles. Disabled (main.xml
// appImageSignatureCheck false) → every state "", no findings, no processes. No setter does I/O
// before the first setItems/check.
//
// state() ids (the ItemModel `signature` role): "" | "checking" | "unsigned" | "valid" |
// "invalid" | "signer-changed" | "error". findings(): S10 (Bad) and S11 (Valid with a known,
// different signer); nothing for Unsigned / Pending / CannotVerify.

#pragma once

#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <functional>
#include <memory>

#include "itemtypes.h"
#include "paths.h"
#include "toolinfo.h"

namespace SLB
{
class TrustStore;

/// Verifies AppImage type-2 signatures for one widget instance. Digest out of process with
/// `slb-probe digest` (async QProcess, 10 s and more for a large file); gpg isolated in a fresh 0700 dir under runtimeBase
/// (two async runs, 15 s each, removed afterwards); status lines → SignatureState; TOFU via
/// TrustStore::setAppImageSigner. Results cached in cacheBase/icons/<cacheKey>.sig.json,
/// identity (canonicalPath, size, mtimeNs, inode). One check at a time per process (a FIFO queue shared by
/// every instance), starting 2 s after a scan settles.
class SignatureChecker : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: enabled && ToolSnapshot::gpg non-empty.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)

public:
    explicit SignatureChecker(TrustStore *trust, QObject *parent = nullptr);
    ~SignatureChecker() override;

    bool available() const;
    QString errorText() const;

    void setPaths(const Paths &paths); // cache dir, runtime dir for gpg homes (no init())
    void setTools(const ToolSnapshot &tools); // gpg path; probe path comes from Paths
    void setEnabled(bool enabled); // main.xml appImageSignatureCheck; false → every state "", no findings, no processes
    void setItems(const QList<ItemInfo> &items); // AppImages whose identity changed are queued
    void check(const ItemInfo &info); // one item now (before a launch); AppImage type 2 only
    void forget(const QStringList &keys);
    SignatureState signature(const QString &key) const; // NotApplicable for other kinds
    /// Ids of the ItemModel `signature` role: "" | "checking" | "unsigned" | "valid" | "invalid" | "signer-changed" | "error".
    Q_INVOKABLE QString state(const QString &key) const;
    /// S10 (Bad) and S11 (Valid with a known, different signer). Nothing for Unsigned / Pending / CannotVerify.
    QList<Finding> findings(const QString &key) const;
    Q_INVOKABLE QVariantMap details(const QString &key) const; // {state, fingerprint, knownFingerprint, firstSeenMs, reason}
    Q_INVOKABLE void trustNewKey(const QString &key); // S11 action `trust-new-key` → TrustStore::setAppImageSigner
    /// Root launches wait for a pending result; done(state) on the GUI thread.
    void whenReady(const QString &key, int timeoutMs, std::function<void(SignatureState)> done);
    Q_INVOKABLE void refresh(); // re-check everything (cache ignored)

Q_SIGNALS:
    void stateChanged(const QString &key);
    void availableChanged();
    void errorTextChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
