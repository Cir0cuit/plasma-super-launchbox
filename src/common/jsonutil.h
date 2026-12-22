// SPDX-License-Identifier: GPL-2.0-or-later
//
// Small JSON and file helpers used by every store.
//
//  * writeFileAtomic(path, data, mode): QSaveFile (write to a temporary file in the same
//    directory, then rename), then the permissions of the octal `mode` (0600 for every state
//    file). Returns false on any error; the old file stays untouched then.
//    The directory must exist; this helper never creates directories.
//  * makeMissingDirs(path): creates a directory and its missing parents with mode 0700; what
//    exists already keeps its permissions.
//  * readJsonFile(path, maxBytes): nullopt when the file is missing, larger than maxBytes,
//    unreadable or not valid JSON. Default cap 8 MiB.
//  * toVariant / fromVariant: QJsonValue <-> QVariant for QML-facing maps. An invalid QVariant
//    (JS undefined) becomes QJsonValue::Undefined, which callers treat as "absent".
//  * compactJson(object): compact UTF-8 text with sorted keys (QJsonObject keeps keys sorted),
//    so equal content gives an equal string — config writes are deterministic.

#pragma once

#ifdef QT_QML_LIB
#include <QJSValue>
#endif

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QSaveFile>
#include <QString>
#include <QVariant>

#include <cerrno>
#include <optional>

namespace SLB
{
/// Octal mode (e.g. 0600) → QFileDevice permissions (owner, group, other; the "user" bits mirror owner).
inline QFileDevice::Permissions permissionsFromMode(int mode)
{
    QFileDevice::Permissions p;
    if (mode & 0400) {
        p |= QFileDevice::ReadOwner | QFileDevice::ReadUser;
    }
    if (mode & 0200) {
        p |= QFileDevice::WriteOwner | QFileDevice::WriteUser;
    }
    if (mode & 0100) {
        p |= QFileDevice::ExeOwner | QFileDevice::ExeUser;
    }
    if (mode & 0040) {
        p |= QFileDevice::ReadGroup;
    }
    if (mode & 0020) {
        p |= QFileDevice::WriteGroup;
    }
    if (mode & 0010) {
        p |= QFileDevice::ExeGroup;
    }
    if (mode & 0004) {
        p |= QFileDevice::ReadOther;
    }
    if (mode & 0002) {
        p |= QFileDevice::WriteOther;
    }
    if (mode & 0001) {
        p |= QFileDevice::ExeOther;
    }
    return p;
}

/// QSaveFile + setPermissions(mode). The permissions are set on the temporary file before the
/// rename, so the final file never exists with a wider mode.
inline bool writeFileAtomic(const QString &path, const QByteArray &data, int mode)
{
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        return false;
    }
    if (!file.setPermissions(permissionsFromMode(mode))) {
        file.cancelWriting();
        return false;
    }
    if (file.write(data) != data.size()) {
        file.cancelWriting();
        return false;
    }
    return file.commit();
}

/// mkdir -p with mode 0700 for every directory it creates; false (with errno) when `path` is no directory afterwards.
inline bool makeMissingDirs(const QString &path)
{
    const QString dir = QDir::cleanPath(path);
    if (QFileInfo(dir).isDir()) {
        return true;
    }
    const QString parent = QFileInfo(dir).absolutePath();
    if (!dir.startsWith(QLatin1Char('/')) || parent == dir || !makeMissingDirs(parent)) {
        return false;
    }
    if (QDir().mkdir(dir, permissionsFromMode(0700))) {
        return true;
    }
    const int error = errno;
    if (QFileInfo(dir).isDir()) {
        return true;
    }
    errno = error;
    return false;
}

/// nullopt: missing, unreadable, larger than maxBytes, or not JSON.
inline std::optional<QJsonDocument> readJsonFile(const QString &path, qint64 maxBytes = 8 * 1024 * 1024)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    if (file.size() > maxBytes) {
        return std::nullopt;
    }
    const QByteArray data = file.read(maxBytes + 1);
    if (data.size() > maxBytes) {
        return std::nullopt;
    }
    QJsonParseError error;
    const QJsonDocument doc = QJsonDocument::fromJson(data, &error);
    if (error.error != QJsonParseError::NoError) {
        return std::nullopt;
    }
    return doc;
}

inline QVariant toVariant(const QJsonValue &value)
{
    return value.toVariant();
}

/// JS undefined / an invalid QVariant → QJsonValue::Undefined ("absent"). A JS object or array
/// handed to a QVariant parameter arrives as a QJSValue inside the QVariant (Qt 6), which
/// QJsonValue::fromVariant does not understand; it is unwrapped first.
inline QJsonValue fromVariant(const QVariant &value)
{
    if (!value.isValid()) {
        return QJsonValue(QJsonValue::Undefined);
    }
#ifdef QT_QML_LIB
    if (value.metaType() == QMetaType::fromType<QJSValue>()) {
        const QJSValue js = value.value<QJSValue>();
        if (js.isUndefined()) {
            return QJsonValue(QJsonValue::Undefined);
        }
        return QJsonValue::fromVariant(js.toVariant(QJSValue::ConvertJSObjects));
    }
#endif
    return QJsonValue::fromVariant(value);
}

/// Compact JSON with sorted keys: equal content → equal string.
inline QString compactJson(const QJsonObject &object)
{
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}
}
