// SPDX-License-Identifier: GPL-2.0-or-later
//
// Sidecar — the optional per-folder `.launchbox.json` with portable per-item settings.
// Pure functions plus file I/O on the folder.
//
//  * exportOverride / importOverride filter what travels: never runAsRoot, elevationMethod,
//    rootDisplay, allowDangerousEnv, runAtLogin, shortcut, groups, preset or adopted; a
//    sidecar never grants root, it can only carry the rootSuggested hint (export only). Path fields
//    are converted to and from "./rel" (".." escapes refused).
//  * read(): validates "format"/"version", at most 2 MiB. write(): atomic, keeps unknown
//    top-level keys of an existing file.
//  * readChecked(): the trust rules (lstat): a symlink or non-regular file, a file writable by others
//    (anyone but uid, root and the groups gid and 0), or a folder with S09 → S36; owner ∉ {uid, 0}
//    and not trusted → S35 (trustIssues); otherwise read(). The trust predicate wraps
//    TrustStore::sidecarTrusted(folderId, path, ownerUid) so this unit stays independent of
//    TrustStore.
//  * applyChanges(): re-read, merge field by field, atomic write under the sync lock.

#pragma once

#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QString>

#include <functional>
#include <optional>

#include "itemtypes.h"

namespace SLB::Sidecar
{
inline const QString kFileName = QStringLiteral(".launchbox.json");

/// Filters an override for export: drops runAsRoot, elevationMethod, rootDisplay, allowDangerousEnv
/// (from settings), and top-level runAtLogin, shortcut, groups, preset. Icon paths inside the folder become "./rel".
QJsonObject exportOverride(const QJsonObject &override, const QString &folderRoot);
QJsonObject importOverride(const QJsonObject &sidecarItem, const QString &folderRoot); // same filter on import (never trust a sidecar for root)
std::optional<QJsonObject> read(const QString &folderRoot, QString *error); // validates "format"/"version"; ≤ 2 MiB
bool write(const QString &folderRoot, const QJsonObject &items, QString *error); // atomic; keeps unknown top-level keys of an existing file

/// Result of readChecked().
struct ReadResult {
    std::optional<QJsonObject> doc;
    QString state; // "off" | "none" | "ok" | "newer" | "unsupported" | "invalid" | "untrusted" | "error"
    QString message;
    int version = 0;
    QList<Finding> trustIssues; // S35 / S36
};

/// Sidecar trust of a foreign owner: TrustStore::sidecarTrusted(folderId, path, ownerUid) bound to the folder.
using TrustPredicate = std::function<bool(const QString &path, uint ownerUid)>;
/// Trust checks + read(). An empty predicate trusts no foreign owner.
ReadResult readChecked(const QString &folderRoot, unsigned uid, unsigned gid, const TrustPredicate &trusted = {});

struct FieldChange {
    QString relPath;
    QString field; // field "name" | "settings.<n>" | "settings.env.<NAME>"
    std::optional<QJsonValue> value; // nullopt = remove
};
bool applyChanges(const QString &folderRoot, const QList<FieldChange> &changes, QString *error); // re-read, field merge, atomic write
}
