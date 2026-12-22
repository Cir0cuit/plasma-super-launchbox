// SPDX-License-Identifier: GPL-2.0-or-later
//
// See sidecar.h. The `.launchbox.json` file of a folder.
//
// Every function here is pure apart from the file I/O on the folder and may run on a worker
// thread (ItemStore calls read/readChecked/applyChanges from SLB::workerPool()): user and group
// names are looked up with the reentrant getpwuid_r/getgrgid_r, nothing touches a QObject.
//
// Reading: the file is opened with O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC and fstat'ed before a
// byte is read (a FIFO or device never blocks), at most 2 MiB. States: "none" (no file),
// "ok", "newer" (version > 1: read, never written), "unsupported" (minReaderVersion > 1: ignored),
// "invalid" (not JSON, wrong format, too large, more than 5000 items), "untrusted"
// (readChecked only, S35/S36), "error" (I/O error, or the file changed between the trust check and
// the read).
//
// Writing (write, applyChanges): never through a symlink or onto a non-regular file, never over a
// newer, unsupported or invalid file (that would lose data), keeps unknown top-level keys and the
// file's mode (a new file gets 0666 & ~umask, the umask read from /proc/self/status because umask(2)
// cannot be queried without changing it), atomic (QSaveFile), indented so the file stays readable
// by people. The sync lock (a QLockFile) is ItemStore's (it knows the runtime directory).
//
// Choices made here: an export of a path equal to the folder root gives "./", which imports
// as the folder root; trust issues are reported all at once (every cause of S36, then S35).

#include "sidecar.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "jsonutil.h"
#include "settingsresolver.h"
#include "slbglobal.h"

using namespace Qt::StringLiterals;

namespace SLB::Sidecar
{
namespace
{
const QString kFormat = u"superlaunchbox-sidecar"_s;
constexpr int kReaderVersion = 1;
constexpr qint64 kMaxBytes = 2 * 1024 * 1024;
constexpr int kMaxItems = 5000;

const QStringList &travellingTopLevel()
{
    static const QStringList fields = {u"name"_s, u"icon"_s, u"comment"_s, u"hidden"_s, u"pinned"_s, u"desktopAction"_s};
    return fields;
}

const QStringList &pathSettings()
{
    static const QStringList fields = {u"workingDir"_s, u"pythonVenv"_s, u"winePrefix"_s, u"interpreter"_s,
                                       u"wineBinary"_s, u"protonPath"_s, u"javaBinary"_s};
    return fields;
}

QString filePath(const QString &folderRoot)
{
    return QDir::cleanPath(folderRoot) + QLatin1Char('/') + kFileName;
}

/// Valid top-level travelling value (types and lengths).
bool validTopLevel(const QString &field, const QJsonValue &v)
{
    if (field == QLatin1String("hidden") || field == QLatin1String("pinned")) {
        return v.isBool();
    }
    if (!v.isString()) {
        return false;
    }
    const QString s = v.toString();
    if (field == QLatin1String("name")) {
        return !s.isEmpty() && s.size() <= 200;
    }
    if (field == QLatin1String("comment")) {
        return s.size() <= 1000;
    }
    return s.size() <= 4096;
}

/// Absolute path inside the folder root → "./rel"; anything else unchanged.
QString toRelative(const QString &value, const QString &folderRoot)
{
    if (!value.startsWith(QLatin1Char('/'))) {
        return value;
    }
    const QString cleaned = QDir::cleanPath(value);
    QStringList roots = {QDir::cleanPath(folderRoot)};
    const QString canonical = QFileInfo(folderRoot).canonicalFilePath();
    if (!canonical.isEmpty() && !roots.contains(canonical)) {
        roots.append(canonical);
    }
    for (const QString &root : std::as_const(roots)) {
        if (cleaned == root) {
            return u"./"_s;
        }
        const QString prefix = root == QLatin1String("/") ? root : root + QLatin1Char('/');
        if (cleaned.startsWith(prefix)) {
            return u"./"_s + cleaned.mid(prefix.size());
        }
    }
    return value;
}

/// "./rel" → "<folderRoot>/rel"; nullopt for ".." components, an absolute part, or a result outside the root.
std::optional<QString> fromRelative(const QString &value, const QString &folderRoot)
{
    if (!value.startsWith(QLatin1String("./"))) {
        return value;
    }
    const QString rel = value.mid(2);
    if (rel.startsWith(QLatin1Char('/'))) {
        return std::nullopt;
    }
    const QStringList parts = rel.split(QLatin1Char('/'));
    for (const QString &part : parts) {
        if (part == QLatin1String("..")) {
            return std::nullopt;
        }
    }
    const QString root = QDir::cleanPath(folderRoot);
    const QString result = QDir::cleanPath(root + QLatin1Char('/') + rel);
    const QString prefix = root == QLatin1String("/") ? root : root + QLatin1Char('/');
    if (result != root && !result.startsWith(prefix)) {
        return std::nullopt;
    }
    return result;
}

bool validRelPath(const QString &rel)
{
    if (rel.isEmpty() || rel.size() > 1024 || rel.startsWith(QLatin1Char('/')) || rel.startsWith(QLatin1String("./"))) {
        return false;
    }
    const QStringList parts = rel.split(QLatin1Char('/'));
    for (const QString &part : parts) {
        if (part.isEmpty() || part == QLatin1String(".") || part == QLatin1String("..")) {
            return false;
        }
    }
    return true;
}

QString userName(uid_t uid)
{
    struct passwd pw;
    struct passwd *result = nullptr;
    char buf[4096];
    if (::getpwuid_r(uid, &pw, buf, sizeof buf, &result) == 0 && result) {
        return QString::fromLocal8Bit(result->pw_name);
    }
    return u"#"_s + QString::number(uid);
}

QString groupName(gid_t gid)
{
    struct group gr;
    struct group *result = nullptr;
    char buf[8192];
    if (::getgrgid_r(gid, &gr, buf, sizeof buf, &result) == 0 && result) {
        return QString::fromLocal8Bit(result->gr_name);
    }
    return u"#"_s + QString::number(gid);
}

int currentUmask()
{
    QFile status(u"/proc/self/status"_s);
    if (status.open(QIODevice::ReadOnly)) {
        const QList<QByteArray> lines = status.readAll().split('\n');
        for (const QByteArray &line : lines) {
            if (line.startsWith("Umask:")) {
                bool ok = false;
                const int mask = line.mid(6).trimmed().toInt(&ok, 8);
                if (ok) {
                    return mask & 0777;
                }
            }
        }
    }
    return 022;
}

struct Raw {
    std::optional<QJsonObject> doc;
    QString state;
    QString message;
    int version = 0;
    dev_t dev = 0;
    ino_t ino = 0;
    int mode = -1; // permission bits of the existing file, -1 when there is none
};

/// Reads and validates the file. Never follows a symlink.
Raw readRaw(const QString &folderRoot)
{
    Raw r;
    const QByteArray path = QFile::encodeName(filePath(folderRoot));
    const int fd = ::open(path.constData(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        const int err = errno;
        if (err == ENOENT) {
            r.state = u"none"_s;
        } else {
            r.state = u"error"_s;
            r.message = QString::fromLocal8Bit(std::strerror(err));
        }
        return r;
    }
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        r.state = u"invalid"_s;
        r.message = u"not a regular file"_s;
        return r;
    }
    r.dev = st.st_dev;
    r.ino = st.st_ino;
    r.mode = int(st.st_mode & 07777);
    if (st.st_size > kMaxBytes) {
        ::close(fd);
        r.state = u"invalid"_s;
        r.message = u"larger than 2 MiB"_s;
        return r;
    }
    QByteArray data;
    char buf[65536];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int err = errno;
            ::close(fd);
            r.state = u"error"_s;
            r.message = QString::fromLocal8Bit(std::strerror(err));
            return r;
        }
        if (n == 0) {
            break;
        }
        data.append(buf, n);
        if (data.size() > kMaxBytes) {
            ::close(fd);
            r.state = u"invalid"_s;
            r.message = u"larger than 2 MiB"_s;
            return r;
        }
    }
    ::close(fd);

    QJsonParseError perr;
    const QJsonDocument json = QJsonDocument::fromJson(data, &perr);
    if (perr.error != QJsonParseError::NoError || !json.isObject()) {
        r.state = u"invalid"_s;
        r.message = perr.error != QJsonParseError::NoError ? perr.errorString() : u"not a JSON object"_s;
        return r;
    }
    const QJsonObject doc = json.object();
    if (doc.value(u"format"_s).toString() != kFormat) {
        r.state = u"invalid"_s;
        r.message = u"not a Super Launchbox folder settings file"_s;
        return r;
    }
    const QJsonValue version = doc.value(u"version"_s);
    const double vd = version.toDouble(-1);
    if (!version.isDouble() || vd < 1 || vd != double(qint64(vd)) || vd > 1e9) {
        r.state = u"invalid"_s;
        r.message = u"missing or invalid version"_s;
        return r;
    }
    r.version = int(vd);
    if (doc.contains(u"minReaderVersion"_s)) {
        const QJsonValue mrv = doc.value(u"minReaderVersion"_s);
        const double md = mrv.toDouble(-1);
        if (!mrv.isDouble() || md < 1 || md != double(qint64(md))) {
            r.state = u"invalid"_s;
            r.message = u"invalid minReaderVersion"_s;
            return r;
        }
        if (md > kReaderVersion) {
            r.state = u"unsupported"_s;
            r.message = u"needs a newer version of Super Launchbox"_s;
            return r;
        }
    }
    if (doc.contains(u"items"_s) && !doc.value(u"items"_s).isObject()) {
        r.state = u"invalid"_s;
        r.message = u"items is not an object"_s;
        return r;
    }
    if (doc.value(u"items"_s).toObject().size() > kMaxItems) {
        r.state = u"invalid"_s;
        r.message = u"more than 5000 items"_s;
        return r;
    }
    r.doc = doc;
    r.state = r.version > kReaderVersion ? u"newer"_s : u"ok"_s;
    return r;
}

/// Writes `doc` atomically (format, version and generator set here). `mode` < 0: a new file.
bool writeDoc(const QString &folderRoot, QJsonObject doc, int mode, QString *error)
{
    doc.insert(u"format"_s, kFormat);
    doc.insert(u"version"_s, kReaderVersion);
    doc.insert(u"generator"_s, u"Super Launchbox "_s + QStringLiteral(SLB_VERSION_STRING));
    if (!doc.value(u"items"_s).isObject()) {
        doc.insert(u"items"_s, QJsonObject());
    }
    const int fileMode = mode >= 0 ? (mode & 0777) : (0666 & ~currentUmask());
    if (!writeFileAtomic(filePath(folderRoot), QJsonDocument(doc).toJson(QJsonDocument::Indented), fileMode)) {
        if (error) {
            *error = u"could not write %1"_s.arg(filePath(folderRoot));
        }
        return false;
    }
    return true;
}

/// The existing file for a write: refuses symlinks, other file types and files a write would damage.
std::optional<Raw> existingForWrite(const QString &folderRoot, QString *error)
{
    struct stat st;
    const QByteArray path = QFile::encodeName(filePath(folderRoot));
    if (::lstat(path.constData(), &st) == 0 && (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode))) {
        if (error) {
            *error = u"%1 is not a regular file"_s.arg(filePath(folderRoot));
        }
        return std::nullopt;
    }
    Raw raw = readRaw(folderRoot);
    if (raw.state == QLatin1String("none")) {
        raw.doc = QJsonObject();
        raw.mode = -1;
        return raw;
    }
    if (raw.state != QLatin1String("ok")) {
        if (error) {
            *error = raw.state == QLatin1String("newer") ? u"the file was written by a newer version"_s : u"the file cannot be updated: %1"_s.arg(raw.state);
        }
        return std::nullopt;
    }
    return raw;
}

// ---- ACL (system.posix_acl_access, version 2 format) ----------------------------------------

struct AclWriters {
    bool parsed = true;
    bool present = false;
    bool groupObjWrite = false; // group_obj ∧ mask
    QList<uint> users, groups; // named entries with write (∧ mask)
};

AclWriters aclWriters(const QByteArray &path)
{
    AclWriters w;
    char buf[4096];
    const ssize_t n = ::lgetxattr(path.constData(), "system.posix_acl_access", buf, sizeof buf);
    if (n < 0) {
        w.parsed = errno == ENODATA || errno == ENOTSUP || errno == EOPNOTSUPP;
        return w;
    }
    if (n < 4 || (n - 4) % 8 != 0) {
        w.parsed = false;
        return w;
    }
    auto u16 = [&buf](ssize_t off) {
        return uint(quint8(buf[off])) | (uint(quint8(buf[off + 1])) << 8);
    };
    auto u32 = [&buf](ssize_t off) {
        return uint(quint8(buf[off])) | (uint(quint8(buf[off + 1])) << 8) | (uint(quint8(buf[off + 2])) << 16) | (uint(quint8(buf[off + 3])) << 24);
    };
    if (u32(0) != 2) {
        w.parsed = false;
        return w;
    }
    w.present = true;
    uint mask = 7;
    for (ssize_t off = 4; off < n; off += 8) {
        if (u16(off) == 0x10) { // ACL_MASK
            mask = u16(off + 2);
        }
    }
    for (ssize_t off = 4; off < n; off += 8) {
        const uint tag = u16(off);
        const bool write = (u16(off + 2) & mask & 2) != 0;
        if (!write) {
            continue;
        }
        if (tag == 0x02) { // ACL_USER
            w.users.append(u32(off + 4));
        } else if (tag == 0x04) { // ACL_GROUP_OBJ
            w.groupObjWrite = true;
        } else if (tag == 0x08) { // ACL_GROUP
            w.groups.append(u32(off + 4));
        }
    }
    return w;
}
} // namespace

QJsonObject exportOverride(const QJsonObject &override, const QString &folderRoot)
{
    QJsonObject out;
    for (const QString &field : travellingTopLevel()) {
        const QJsonValue v = override.value(field);
        if (v.isUndefined() || !validTopLevel(field, v)) {
            continue;
        }
        out.insert(field, field == QLatin1String("icon") ? QJsonValue(toRelative(v.toString(), folderRoot)) : v);
    }
    const QJsonObject local = override.value(u"settings"_s).toObject();
    QJsonObject settings = Settings::sanitize(local, Layer::Sidecar); // drops root fields and everything not allowed in a sidecar
    for (const QString &field : pathSettings()) {
        if (settings.contains(field)) {
            settings.insert(field, toRelative(settings.value(field).toString(), folderRoot));
        }
    }
    if (!settings.isEmpty()) {
        out.insert(u"settings"_s, settings);
    }
    if (local.value(u"runAsRoot"_s).toBool()) {
        out.insert(u"rootSuggested"_s, true); // a hint, never a grant
    }
    return out;
}

QJsonObject importOverride(const QJsonObject &sidecarItem, const QString &folderRoot)
{
    QJsonObject out;
    for (const QString &field : travellingTopLevel()) {
        const QJsonValue v = sidecarItem.value(field);
        if (v.isUndefined() || !validTopLevel(field, v)) {
            continue;
        }
        if (field == QLatin1String("icon")) {
            const std::optional<QString> icon = fromRelative(v.toString(), folderRoot);
            if (!icon) {
                qCWarning(SLB_LOG) << "sidecar: dropped icon outside the folder" << v.toString();
                continue;
            }
            out.insert(field, *icon);
        } else {
            out.insert(field, v);
        }
    }
    QJsonObject settings = sidecarItem.value(u"settings"_s).toObject();
    for (const QString &field : pathSettings()) {
        if (!settings.value(field).isString()) {
            continue;
        }
        const std::optional<QString> converted = fromRelative(settings.value(field).toString(), folderRoot);
        if (!converted) {
            qCWarning(SLB_LOG) << "sidecar: dropped" << field << "outside the folder:" << settings.value(field).toString();
            settings.remove(field);
        } else {
            settings.insert(field, *converted);
        }
    }
    QStringList dropped;
    settings = Settings::sanitize(settings, Layer::Sidecar, &dropped);
    for (const QString &d : std::as_const(dropped)) {
        qCWarning(SLB_LOG) << "sidecar: dropped setting" << d;
    }
    if (!settings.isEmpty()) {
        out.insert(u"settings"_s, settings);
    }
    return out;
}

std::optional<QJsonObject> read(const QString &folderRoot, QString *error)
{
    const Raw r = readRaw(folderRoot);
    if (!r.doc) {
        if (error) {
            *error = r.state == QLatin1String("none") ? u"no folder settings file"_s : r.message;
        }
        return std::nullopt;
    }
    return r.doc;
}

bool write(const QString &folderRoot, const QJsonObject &items, QString *error)
{
    if (items.size() > kMaxItems) {
        if (error) {
            *error = u"more than 5000 items"_s;
        }
        return false;
    }
    const std::optional<Raw> existing = existingForWrite(folderRoot, error);
    if (!existing) {
        return false;
    }
    QJsonObject doc = *existing->doc;
    doc.insert(u"items"_s, items);
    return writeDoc(folderRoot, doc, existing->mode, error);
}

ReadResult readChecked(const QString &folderRoot, unsigned uid, unsigned gid, const TrustPredicate &trusted)
{
    ReadResult result;
    const QString file = filePath(folderRoot);
    const QByteArray path = QFile::encodeName(file);
    struct stat st;
    if (::lstat(path.constData(), &st) != 0) {
        const int err = errno;
        if (err == ENOENT) {
            result.state = u"none"_s;
        } else {
            result.state = u"error"_s;
            result.message = QString::fromLocal8Bit(std::strerror(err));
        }
        return result;
    }
    auto s36 = [&result, &file](const QString &who) {
        const Finding f{u"S36"_s, Severity::Warning, {file, who}};
        if (!result.trustIssues.contains(f)) {
            result.trustIssues.append(f);
        }
    };
    if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        s36(u"others"_s);
    } else {
        if (st.st_mode & S_IWOTH) {
            s36(u"others"_s);
        }
        const AclWriters acl = aclWriters(path);
        if (!acl.parsed) {
            s36(u"others"_s);
        }
        const bool groupWrite = acl.present ? acl.groupObjWrite : (st.st_mode & S_IWGRP) != 0;
        if (groupWrite && st.st_gid != gid && st.st_gid != 0) {
            s36(u"group:"_s + groupName(st.st_gid));
        }
        for (uint u : acl.users) {
            if (u != uid && u != 0) {
                s36(u"acl-user:"_s + userName(u));
            }
        }
        for (uint g : acl.groups) {
            if (g != gid && g != 0) {
                s36(u"acl-group:"_s + groupName(g));
            }
        }
    }
    struct stat rootSt;
    if (::stat(QFile::encodeName(folderRoot).constData(), &rootSt) == 0 && (rootSt.st_mode & S_IWOTH) && !(rootSt.st_mode & S_ISVTX)) {
        s36(u"others"_s); // the folder has S09
    }
    if (result.trustIssues.isEmpty() && st.st_uid != uid && st.st_uid != 0 && !(trusted && trusted(file, st.st_uid))) {
        result.trustIssues.append(Finding{u"S35"_s, Severity::Warning, {file, u"user:"_s + userName(st.st_uid)}});
    }
    if (!result.trustIssues.isEmpty()) {
        result.state = u"untrusted"_s;
        result.message = result.trustIssues.constFirst().code == QLatin1String("S35") ? u"the folder settings file belongs to another user"_s
                                                                                       : u"the folder settings file can be changed by others"_s;
        return result;
    }
    const Raw raw = readRaw(folderRoot);
    if (raw.doc && (raw.dev != st.st_dev || raw.ino != st.st_ino)) {
        result.state = u"error"_s;
        result.message = u"the file changed while it was being checked"_s;
        return result;
    }
    result.doc = raw.doc;
    result.state = raw.state;
    result.message = raw.message;
    result.version = raw.version;
    return result;
}

bool applyChanges(const QString &folderRoot, const QList<FieldChange> &changes, QString *error)
{
    const std::optional<Raw> existing = existingForWrite(folderRoot, error);
    if (!existing) {
        return false;
    }
    QJsonObject doc = *existing->doc;
    QJsonObject items = doc.value(u"items"_s).toObject();
    for (const FieldChange &change : changes) {
        if (!validRelPath(change.relPath) || change.field.isEmpty()) {
            qCWarning(SLB_LOG) << "sidecar: refused change of" << change.relPath << change.field;
            continue;
        }
        QJsonObject entry = items.value(change.relPath).toObject();
        if (change.field.startsWith(QLatin1String("settings."))) {
            QJsonObject settings = entry.value(u"settings"_s).toObject();
            const QString name = change.field.mid(9);
            if (name.startsWith(QLatin1String("env."))) {
                QJsonObject env = settings.value(u"env"_s).toObject();
                if (change.value) {
                    env.insert(name.mid(4), *change.value);
                } else {
                    env.remove(name.mid(4));
                }
                if (env.isEmpty()) {
                    settings.remove(u"env"_s);
                } else {
                    settings.insert(u"env"_s, env);
                }
            } else if (change.value) {
                settings.insert(name, *change.value);
            } else {
                settings.remove(name);
            }
            if (settings.isEmpty()) {
                entry.remove(u"settings"_s);
            } else {
                entry.insert(u"settings"_s, settings);
            }
        } else if (change.value) {
            entry.insert(change.field, *change.value);
        } else {
            entry.remove(change.field);
        }
        if (entry.isEmpty()) {
            items.remove(change.relPath);
        } else {
            items.insert(change.relPath, entry);
        }
    }
    if (items.size() > kMaxItems) {
        if (error) {
            *error = u"more than 5000 items"_s;
        }
        return false;
    }
    doc.insert(u"items"_s, items);
    return writeDoc(folderRoot, doc, existing->mode, error);
}
}
