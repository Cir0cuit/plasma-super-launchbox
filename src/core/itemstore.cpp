// SPDX-License-Identifier: GPL-2.0-or-later
//
// See itemstore.h. Owner of the JSON configuration entries of one widget.
//
// Data flow. LaunchboxInstance hands every config string to loadConfig() once, then to setConfig()
// per change. Each entry is parsed and sanitized ("read = sanitize") into its canonical form;
// configString() is compactJson of that form, so the echo of our own write is equal and a no-op.
// Mutations change the canonical form and emit configWriteRequested(key, configString(key)); QML
// writes it. Nothing is debounced here. A store with a config from a newer version is read-only:
// every mutation is refused with readOnlyText() until acceptNewerConfig().
//
// Sidecars. For every enabled folder in mode read/sync, `.launchbox.json` is read on a
// worker (Sidecar::readChecked) when the scanned items change (setScannedItems), after every
// finished scan of the folder (rereadSidecar, from FolderScanner::scanFinished: the folder watcher
// sees a sidecar written by another widget or by hand, debounced by the scanner), when the folders
// change, on refresh() and when TrustStore reports a change of that folder's sidecar trust.
// rereadSidecar is coalesced to the next event-loop turn and dropped when a read of that folder
// starts first (the itemsChanged of the same scan). Results come back to the GUI thread with a
// generation number; an equal result is a no-op, otherwise overridesChanged(keys of the folder) and
// sidecarStatusChanged. The directory watch is the scanner's and not there for a folder that is
// polled: the sidecar file of every read/sync folder is therefore watched as well (one
// QFileSystemWatcher here, re-armed after each read because an atomic replace drops the watch), and
// a change re-reads it after 500 ms of quiet. Our own writes: a file
// event while our write of that folder is in flight is ignored (the read after the write covers
// it); edits waiting for or inside a write are laid over every read, so a read that raced our
// write never shows the file without them; the scan the watcher starts after our write re-reads
// equal content (a no-op). Trust of a foreign owner is decided here on the GUI thread
// (TrustStore::sidecarTrusted), so no worker touches the TrustStore. Edits of travelling fields
// of items in `sync` folders change the in-memory sidecar entry at once, remove the field from the
// local override and are written 500 ms later (coalesced per folder) on SLB::workerPool() under the
// QLockFile runtimeBase/sidecar-<sha1(canonical root)>.lock (tryLock 2 s, stale after 10 s): re-read,
// field merge, atomic write (Sidecar::applyChanges). A failed write puts the edits back into the
// local override and sets the folder state to "error" (no edit is lost). Import, export and sidecar
// reads never approve root: nothing in this file calls TrustStore::approveRoot.
//
// Implementation choices:
//  * Config backups go to Paths::configBackupDir(token) as given by setPaths;
//    without paths there is no backup (logged).
//  * A folder entry without a valid id gets the stable id sha1(path)[0..8) instead of being dropped.
//  * Canonical forms are normalised objects with every field (folders without `kinds` when absent),
//    except runDefaults, preset settings and overrides, which stay sparse.
//  * errorText is cleared at the start of every mutating call (except while read-only), so the
//    editor sees a change for every refusal.
//  * Groups: a duplicate name (case-insensitive) is refused; presets get " (2)", " (3)", ….
//  * pinned/hidden false is stored only when the sidecar sets the field (presence decides);
//    otherwise the field is removed (sparse).
//  * sidecarStatus entries also carry "findings" ([{code, severity, args}], S35/S36) for the UI.

#include "itemstore.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFileSystemWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLockFile>
#include <QMap>
#include <QPointer>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSet>
#include <QThreadPool>
#include <QTimer>
#include <QtConcurrent/QtConcurrentRun>

#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <memory>

#include "configmigration.h"
#include "jsonutil.h"
#include "paths.h"
#include "safetychecker.h"
#include "sidecar.h"
#include "slbglobal.h"
#include "truststore.h"
#include "unitnames.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
constexpr int kMaxFolders = 64;
constexpr int kMaxExtraFiles = 1000;
constexpr int kMaxPresets = 100;
constexpr int kMaxGroups = 100;
constexpr int kMaxChains = 200;
constexpr int kMaxSteps = 64;
constexpr int kMaxOverrides = 5000;
constexpr qsizetype kMaxOverridesBytes = 4 * 1024 * 1024;
constexpr int kMaxOrderKeys = 5000;
constexpr int kMaxList = 256;
constexpr int kMaxString = 4096;
constexpr int kBackupsPerEntry = 5;

/// loadConfig order.
const QStringList &entryKeys()
{
    static const QStringList keys = {u"fileKinds"_s, u"runDefaults"_s, u"presets"_s, u"groups"_s, u"chains"_s,
                                     u"itemOverrides"_s, u"manualOrder"_s, u"extraFiles"_s, u"folders"_s};
    return keys;
}

const QStringList &objectEntries()
{
    static const QStringList keys = {u"fileKinds"_s, u"runDefaults"_s, u"itemOverrides"_s, u"manualOrder"_s};
    return keys;
}

const QStringList &travellingTopLevel()
{
    static const QStringList fields = {u"name"_s, u"icon"_s, u"comment"_s, u"hidden"_s, u"pinned"_s, u"desktopAction"_s};
    return fields;
}

/// The only run settings of a chain override.
const QStringList &chainSettings()
{
    static const QStringList fields = {u"terminalApp"_s, u"terminalCustom"_s, u"terminalHold"_s, u"terminalHoldAction"_s,
                                       u"stopTimeoutSec"_s, u"singleInstance"_s, u"singleInstanceAction"_s, u"confirmBeforeRun"_s,
                                       u"notify"_s, u"notifyMinDurationSec"_s};
    return fields;
}

QString readOnlyText()
{
    return u"These settings were saved by a newer version of Super Launchbox. Changes are not saved."_s;
}

bool isHexId(const QString &s)
{
    static const QRegularExpression re(u"^[0-9a-f]{8}$"_s);
    return re.match(s).hasMatch();
}

bool isChainKey(const QString &key)
{
    return key.startsWith(QLatin1String("chain:")) && isHexId(key.mid(6));
}

bool isItemKey(const QString &key)
{
    return isChainKey(key) || (key.startsWith(QLatin1Char('/')) && key.size() <= kMaxString && !key.contains(QLatin1Char('\n')));
}

bool isAbsolutePath(const QString &p)
{
    return p.startsWith(QLatin1Char('/')) && p.size() <= kMaxString && !p.contains(QLatin1Char('\0'));
}

QString newHexId()
{
    return QString::number(QRandomGenerator::system()->generate(), 16).rightJustified(8, QLatin1Char('0'));
}

QString uniqueId(const QSet<QString> &taken)
{
    QString id;
    do {
        id = newHexId();
    } while (taken.contains(id));
    return id;
}

QString serialise(const QJsonValue &v)
{
    if (v.isObject()) {
        return compactJson(v.toObject());
    }
    return QString::fromUtf8(QJsonDocument(v.toArray()).toJson(QJsonDocument::Compact));
}

bool validString(const QJsonValue &v, int minLen, int maxLen)
{
    return v.isString() && v.toString().size() >= minLen && v.toString().size() <= maxLen;
}

std::optional<QStringList> stringList(const QJsonValue &v, int maxEntries = kMaxList)
{
    if (!v.isArray() || v.toArray().size() > maxEntries) {
        return std::nullopt;
    }
    QStringList out;
    for (const QJsonValue &e : v.toArray()) {
        if (!e.isString() || e.toString().size() > kMaxString) {
            return std::nullopt;
        }
        out.append(e.toString());
    }
    return out;
}

QJsonArray toArray(const QStringList &list)
{
    QJsonArray a;
    for (const QString &s : list) {
        a.append(s);
    }
    return a;
}

QStringList dedupe(const QStringList &list)
{
    QStringList out;
    QSet<QString> seen;
    for (const QString &s : list) {
        if (!seen.contains(s)) {
            seen.insert(s);
            out.append(s);
        }
    }
    return out;
}

bool validGlob(const QString &pattern)
{
    return QRegularExpression(QRegularExpression::wildcardToRegularExpression(pattern)).isValid();
}

// ---- entry sanitizers ---------------------------------------------------------------------

QJsonArray sanitizeFolders(const QJsonValue &v)
{
    QJsonArray out;
    QSet<QString> ids;
    for (const QJsonValue &e : v.toArray()) {
        const QJsonObject in = e.toObject();
        const QString path = in.value(u"path"_s).toString();
        if (!isAbsolutePath(path)) {
            qCWarning(SLB_LOG) << "folders: dropped an entry without a valid path";
            continue;
        }
        QString id = in.value(u"id"_s).toString();
        if (!isHexId(id)) {
            id = QString::fromLatin1(QCryptographicHash::hash(path.toUtf8(), QCryptographicHash::Sha1).toHex().left(8));
            qCWarning(SLB_LOG) << "folders: entry for" << path << "had no valid id, using" << id;
        }
        if (ids.contains(id) || out.size() >= kMaxFolders) {
            qCWarning(SLB_LOG) << "folders: dropped duplicate or excess entry" << id;
            continue;
        }
        ids.insert(id);
        QJsonObject f;
        f.insert(u"id"_s, id);
        f.insert(u"path"_s, QDir::cleanPath(path));
        f.insert(u"enabled"_s, in.value(u"enabled"_s).isBool() ? in.value(u"enabled"_s).toBool() : true);
        const int depth = in.value(u"depth"_s).toInt(0);
        f.insert(u"depth"_s, in.value(u"depth"_s).isDouble() && depth >= 0 && depth <= 8 ? depth : 0);
        for (const QString &globs : {u"include"_s, u"exclude"_s}) {
            QStringList kept;
            for (const QString &g : stringList(in.value(globs)).value_or(QStringList())) {
                if (validGlob(g)) {
                    kept.append(g);
                }
            }
            f.insert(globs, toArray(kept));
        }
        if (in.contains(u"kinds"_s)) {
            static const QStringList toggles = {u"elf"_s, u"appimage"_s, u"shell"_s, u"script"_s, u"desktop"_s, u"exe"_s, u"jar"_s, u"flatpak"_s};
            if (const std::optional<QStringList> kinds = stringList(in.value(u"kinds"_s))) {
                QStringList kept;
                for (const QString &k : *kinds) {
                    if (toggles.contains(k) && !kept.contains(k)) {
                        kept.append(k);
                    }
                }
                f.insert(u"kinds"_s, toArray(kept));
            }
        }
        f.insert(u"showHidden"_s, in.value(u"showHidden"_s).toBool(false));
        f.insert(u"followSymlinks"_s, in.value(u"followSymlinks"_s).isBool() ? in.value(u"followSymlinks"_s).toBool() : true);
        f.insert(u"label"_s, validString(in.value(u"label"_s), 0, 200) ? in.value(u"label"_s).toString() : QString());
        const QString sidecar = in.value(u"sidecar"_s).toString();
        f.insert(u"sidecar"_s, (sidecar == QLatin1String("read") || sidecar == QLatin1String("sync")) ? sidecar : u"off"_s);
        out.append(f);
    }
    return out;
}

QStringList sanitizeExtraFiles(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &e : v.toArray()) {
        const QString p = e.toString();
        if (isAbsolutePath(p) && !out.contains(p) && out.size() < kMaxExtraFiles) {
            out.append(p);
        } else {
            qCWarning(SLB_LOG) << "extraFiles: dropped" << p;
        }
    }
    return out;
}

/// The sparse fileKinds object of a merged KindConfig (only differences from the built-ins).
QJsonObject sparseFileKinds(const KindConfig &k)
{
    const QJsonObject builtins = Settings::builtinFileKinds();
    const QJsonObject builtinExt = builtins.value(u"extensions"_s).toObject();
    QJsonObject out;
    QJsonObject kinds;
    const QJsonObject builtinKinds = builtins.value(u"kinds"_s).toObject();
    for (auto it = builtinKinds.constBegin(); it != builtinKinds.constEnd(); ++it) {
        const bool on = k.enabledKinds.contains(it.key());
        if (on != it.value().toBool()) {
            kinds.insert(it.key(), on);
        }
    }
    if (!kinds.isEmpty()) {
        out.insert(u"kinds"_s, kinds);
    }
    QJsonObject ext;
    for (auto it = k.extensions.constBegin(); it != k.extensions.constEnd(); ++it) {
        if (!builtinExt.contains(it.key())) {
            ext.insert(it.key(), it.value());
            continue;
        }
        const QJsonObject base = builtinExt.value(it.key()).toObject();
        QJsonObject diff;
        for (auto f = it.value().constBegin(); f != it.value().constEnd(); ++f) {
            if (f.key() != QLatin1String("kind") && base.value(f.key()) != f.value()) {
                diff.insert(f.key(), f.value());
            }
        }
        if (!diff.isEmpty()) {
            ext.insert(it.key(), diff);
        }
    }
    if (!ext.isEmpty()) {
        out.insert(u"extensions"_s, ext);
    }
    if (k.shNoShebang != builtins.value(u"shNoShebang"_s).toString()) {
        out.insert(u"shNoShebang"_s, k.shNoShebang);
    }
    if (k.showNonExecutable != builtins.value(u"showNonExecutable"_s).toBool()) {
        out.insert(u"showNonExecutable"_s, k.showNonExecutable);
    }
    if (k.showSharedLibs != builtins.value(u"showSharedLibs"_s).toBool()) {
        out.insert(u"showSharedLibs"_s, k.showSharedLibs);
    }
    return out;
}

QJsonObject sanitizeLayer(const QJsonValue &v, Layer which, const char *what)
{
    QStringList dropped;
    const QJsonObject out = Settings::sanitize(v.toObject(), which, &dropped);
    for (const QString &d : std::as_const(dropped)) {
        qCWarning(SLB_LOG) << what << ": dropped" << d;
    }
    return out;
}

QString uniqueName(const QString &name, const QStringList &taken)
{
    auto takenCi = [&taken](const QString &n) {
        return std::any_of(taken.cbegin(), taken.cend(), [&n](const QString &t) {
            return t.compare(n, Qt::CaseInsensitive) == 0;
        });
    };
    if (!takenCi(name)) {
        return name;
    }
    for (int i = 2;; ++i) {
        const QString candidate = name.left(94) + u" (%1)"_s.arg(i);
        if (!takenCi(candidate)) {
            return candidate;
        }
    }
}

QJsonArray sanitizePresets(const QJsonValue &v)
{
    QJsonArray out;
    QSet<QString> ids;
    for (const QJsonValue &e : v.toArray()) {
        const QJsonObject in = e.toObject();
        const QString id = in.value(u"id"_s).toString();
        if (!isHexId(id) || ids.contains(id) || !validString(in.value(u"name"_s), 1, 100) || out.size() >= kMaxPresets) {
            qCWarning(SLB_LOG) << "presets: dropped entry" << id;
            continue;
        }
        ids.insert(id);
        out.append(QJsonObject{{u"id"_s, id},
                               {u"name"_s, in.value(u"name"_s).toString()},
                               {u"icon"_s, validString(in.value(u"icon"_s), 0, kMaxString) ? in.value(u"icon"_s).toString() : QString()},
                               {u"settings"_s, sanitizeLayer(in.value(u"settings"_s), Layer::Preset, "presets")}});
    }
    return out;
}

QJsonArray sanitizeGroups(const QJsonValue &v)
{
    QJsonArray out;
    QSet<QString> ids;
    for (const QJsonValue &e : v.toArray()) {
        const QJsonObject in = e.toObject();
        const QString id = in.value(u"id"_s).toString();
        if (!isHexId(id) || ids.contains(id) || !validString(in.value(u"name"_s), 1, 100) || out.size() >= kMaxGroups) {
            qCWarning(SLB_LOG) << "groups: dropped entry" << id;
            continue;
        }
        ids.insert(id);
        out.append(QJsonObject{{u"id"_s, id},
                               {u"name"_s, in.value(u"name"_s).toString()},
                               {u"icon"_s, validString(in.value(u"icon"_s), 0, kMaxString) ? in.value(u"icon"_s).toString() : QString()}});
    }
    return out;
}

std::optional<QJsonObject> sanitizeChain(const QJsonObject &in, const QString &id)
{
    if (!isHexId(id) || !validString(in.value(u"name"_s), 1, 200)) {
        return std::nullopt;
    }
    QJsonArray steps;
    for (const QJsonValue &s : in.value(u"steps"_s).toArray()) {
        const QJsonObject step = s.toObject();
        const QString key = step.value(u"key"_s).toString();
        if (key.isEmpty() || key.startsWith(QLatin1String("chain:")) || !isItemKey(key)) {
            qCWarning(SLB_LOG) << "chains: dropped step" << key;
            continue;
        }
        QJsonObject clean{{u"key"_s, key}};
        if (step.contains(u"args"_s)) {
            if (const std::optional<QStringList> args = stringList(step.value(u"args"_s))) {
                clean.insert(u"args"_s, toArray(*args));
            }
        }
        steps.append(clean);
    }
    if (steps.isEmpty() || steps.size() > kMaxSteps) {
        return std::nullopt;
    }
    const QString mode = in.value(u"mode"_s).toString() == QLatin1String("parallel") ? u"parallel"_s : u"sequential"_s;
    QString window = in.value(u"window"_s).toString() == QLatin1String("terminal") ? u"terminal"_s : u"background"_s;
    if (mode == QLatin1String("parallel")) {
        window = u"background"_s;
    }
    return QJsonObject{{u"id"_s, id},
                       {u"name"_s, in.value(u"name"_s).toString()},
                       {u"icon"_s, validString(in.value(u"icon"_s), 0, kMaxString) ? in.value(u"icon"_s).toString() : QString()},
                       {u"steps"_s, steps},
                       {u"mode"_s, mode},
                       {u"stopOnFailure"_s, in.value(u"stopOnFailure"_s).isBool() ? in.value(u"stopOnFailure"_s).toBool() : true},
                       {u"window"_s, window}};
}

QJsonArray sanitizeChains(const QJsonValue &v)
{
    QJsonArray out;
    QSet<QString> ids;
    for (const QJsonValue &e : v.toArray()) {
        const QJsonObject in = e.toObject();
        const QString id = in.value(u"id"_s).toString();
        const std::optional<QJsonObject> chain = ids.contains(id) || out.size() >= kMaxChains ? std::nullopt : sanitizeChain(in, id);
        if (!chain) {
            qCWarning(SLB_LOG) << "chains: dropped entry" << id;
            continue;
        }
        ids.insert(id);
        out.append(*chain);
    }
    return out;
}

/// One override, `adopted` included. Unknown fields and invalid values are dropped.
QJsonObject sanitizeOverride(const QString &key, const QJsonObject &in)
{
    const bool chain = isChainKey(key);
    QJsonObject out;
    auto take = [&](const QString &field, bool ok) {
        if (in.contains(field)) {
            if (ok) {
                out.insert(field, in.value(field));
            } else {
                qCWarning(SLB_LOG) << "itemOverrides: dropped" << field << "of" << key;
            }
        }
    };
    if (!chain) {
        take(u"name"_s, validString(in.value(u"name"_s), 1, 200));
        take(u"icon"_s, validString(in.value(u"icon"_s), 1, kMaxString));
        take(u"comment"_s, validString(in.value(u"comment"_s), 0, 1000));
        take(u"desktopAction"_s, validString(in.value(u"desktopAction"_s), 0, kMaxString));
        take(u"preset"_s, isHexId(in.value(u"preset"_s).toString()));
        take(u"ignoreSidecar"_s, in.value(u"ignoreSidecar"_s).isBool());
        if (in.contains(u"adopted"_s)) {
            const QJsonObject a = in.value(u"adopted"_s).toObject();
            static const QRegularExpression dec(u"^[0-9]{1,20}$"_s);
            if (isAbsolutePath(a.value(u"path"_s).toString()) && validString(a.value(u"name"_s), 1, 128) && dec.match(a.value(u"srcSize"_s).toString()).hasMatch()
                && dec.match(a.value(u"srcMtimeNs"_s).toString()).hasMatch() && a.value(u"adoptedMs"_s).isDouble()) {
                out.insert(u"adopted"_s,
                           QJsonObject{{u"path"_s, a.value(u"path"_s)},
                                       {u"name"_s, a.value(u"name"_s)},
                                       {u"srcSize"_s, a.value(u"srcSize"_s)},
                                       {u"srcMtimeNs"_s, a.value(u"srcMtimeNs"_s)},
                                       {u"adoptedMs"_s, a.value(u"adoptedMs"_s)}});
            } else {
                qCWarning(SLB_LOG) << "itemOverrides: dropped adopted of" << key;
            }
        }
    } else {
        for (const QString &f : {u"name"_s, u"icon"_s, u"comment"_s, u"desktopAction"_s, u"preset"_s, u"ignoreSidecar"_s, u"adopted"_s}) {
            if (in.contains(f)) {
                qCWarning(SLB_LOG) << "itemOverrides: dropped" << f << "of chain" << key;
            }
        }
    }
    take(u"hidden"_s, in.value(u"hidden"_s).isBool());
    take(u"pinned"_s, in.value(u"pinned"_s).isBool());
    if (in.contains(u"groups"_s)) {
        QStringList groups;
        for (const QString &g : stringList(in.value(u"groups"_s)).value_or(QStringList())) {
            if (isHexId(g) && !groups.contains(g)) {
                groups.append(g);
            }
        }
        if (!groups.isEmpty()) {
            out.insert(u"groups"_s, toArray(groups));
        }
    }
    if (validString(in.value(u"shortcut"_s), 1, 256)) {
        out.insert(u"shortcut"_s, in.value(u"shortcut"_s));
    }
    if (in.value(u"runAtLogin"_s).isObject()) {
        const QJsonObject r = in.value(u"runAtLogin"_s).toObject();
        QJsonObject clean;
        if (r.value(u"enabled"_s).isBool()) {
            clean.insert(u"enabled"_s, r.value(u"enabled"_s));
        }
        const double delay = r.value(u"delaySec"_s).toDouble(-1);
        if (r.value(u"delaySec"_s).isDouble() && delay >= 0 && delay <= 600 && delay == double(int(delay))) {
            clean.insert(u"delaySec"_s, int(delay));
        }
        const QString restart = r.value(u"restart"_s).toString();
        if (restart == QLatin1String("no") || restart == QLatin1String("on-failure") || restart == QLatin1String("always")) {
            clean.insert(u"restart"_s, restart);
        }
        const double restartSec = r.value(u"restartSec"_s).toDouble(-1);
        if (r.value(u"restartSec"_s).isDouble() && restartSec >= 1 && restartSec <= 3600 && restartSec == double(int(restartSec))) {
            clean.insert(u"restartSec"_s, int(restartSec));
        }
        if (!clean.isEmpty()) {
            out.insert(u"runAtLogin"_s, clean);
        }
    }
    if (in.contains(u"settings"_s)) {
        QJsonObject settings = sanitizeLayer(in.value(u"settings"_s), Layer::Item, "itemOverrides");
        if (chain) {
            for (const QString &f : settings.keys()) {
                if (!chainSettings().contains(f)) {
                    settings.remove(f);
                    qCWarning(SLB_LOG) << "itemOverrides: dropped settings." << f << "of chain" << key;
                }
            }
        }
        if (!settings.isEmpty()) {
            out.insert(u"settings"_s, settings);
        }
    }
    return out;
}

QJsonObject sanitizeOverrides(const QJsonValue &v)
{
    QJsonObject out;
    const QJsonObject in = v.toObject();
    for (auto it = in.constBegin(); it != in.constEnd(); ++it) {
        if (!isItemKey(it.key()) || !it.value().isObject() || out.size() >= kMaxOverrides) {
            qCWarning(SLB_LOG) << "itemOverrides: dropped entry" << it.key();
            continue;
        }
        const QJsonObject o = sanitizeOverride(it.key(), it.value().toObject());
        if (!o.isEmpty()) {
            out.insert(it.key(), o);
        }
    }
    return out;
}

QJsonObject sanitizeManualOrder(const QJsonValue &v)
{
    QJsonObject out;
    const QJsonObject in = v.toObject();
    for (auto it = in.constBegin(); it != in.constEnd(); ++it) {
        if (it.key().isEmpty() || it.key().size() > 256) {
            continue;
        }
        QStringList keys;
        QSet<QString> seen;
        for (const QJsonValue &k : it.value().toArray()) {
            const QString key = k.toString();
            if (isItemKey(key) && !seen.contains(key) && keys.size() < kMaxOrderKeys) {
                seen.insert(key);
                keys.append(key);
            }
        }
        if (!keys.isEmpty()) {
            out.insert(it.key(), toArray(keys));
        }
    }
    return out;
}

/// The user's private group as the helper decides it (named like the user, nobody else in it), else
/// (unsigned)-1. Walks the account database: called on a worker (readSidecarJob).
unsigned privateGid()
{
    return SafetyChecker::trustedGid(unsigned(::getuid()), unsigned(::getgid()));
}

struct SidecarRead {
    Sidecar::ReadResult result;
    uint foreignOwner = 0; // non-zero: a trusted-looking file of another owner, decided on the GUI thread
    bool foreign = false;
};

/// Worker: readChecked with "trust every foreign owner" so the GUI thread can decide with TrustStore.
SidecarRead readSidecarJob(const QString &root)
{
    SidecarRead out;
    const uint uid = uint(::getuid());
    out.result = Sidecar::readChecked(root, uid, privateGid(), [&out, uid](const QString &, uint owner) {
        if (owner != uid && owner != 0) {
            out.foreign = true;
            out.foreignOwner = owner;
        }
        return true;
    });
    return out;
}

QString lockPathFor(const QString &root)
{
    const Paths paths = Paths::fromEnvironment();
    if (paths.runtimeBase.isEmpty()) {
        return {};
    }
    QDir().mkpath(paths.runtimeBase);
    QFile::setPermissions(paths.runtimeBase, permissionsFromMode(0700));
    const QString canonical = QFileInfo(root).canonicalFilePath().isEmpty() ? QDir::cleanPath(root) : QFileInfo(root).canonicalFilePath();
    return paths.runtimeBase + u"/sidecar-"_s + QString::fromLatin1(QCryptographicHash::hash(canonical.toUtf8(), QCryptographicHash::Sha1).toHex())
        + u".lock"_s;
}

/// Worker: lock, refuse foreign or unreadable files, then the field merge.
QString writeSidecarJob(const QString &root, const QList<Sidecar::FieldChange> &changes)
{
    const QString lockPath = lockPathFor(root);
    std::unique_ptr<QLockFile> lock;
    if (!lockPath.isEmpty()) {
        lock = std::make_unique<QLockFile>(lockPath);
        lock->setStaleLockTime(slbInterval(10000));
        if (!lock->tryLock(slbInterval(2000))) {
            return u"another program is writing the folder settings file"_s;
        }
    }
    const SidecarRead check = readSidecarJob(root);
    if (check.foreign) {
        return u"the folder settings file belongs to another user"_s;
    }
    if (check.result.state != QLatin1String("ok") && check.result.state != QLatin1String("none")) {
        return check.result.message.isEmpty() ? u"the folder settings file cannot be written (%1)"_s.arg(check.result.state) : check.result.message;
    }
    QString error;
    if (!Sidecar::applyChanges(root, changes, &error)) {
        return error.isEmpty() ? u"could not write the folder settings file"_s : error;
    }
    return {};
}

/// Applies one field change to a sidecar `items` object (same rules as Sidecar::applyChanges).
void applyFieldChange(QJsonObject &items, const Sidecar::FieldChange &c)
{
    QJsonObject entry = items.value(c.relPath).toObject();
    if (c.field.startsWith(QLatin1String("settings."))) {
        QJsonObject settings = entry.value(u"settings"_s).toObject();
        const QString name = c.field.mid(9);
        if (name.startsWith(QLatin1String("env."))) {
            QJsonObject env = settings.value(u"env"_s).toObject();
            if (c.value) {
                env.insert(name.mid(4), *c.value);
            } else {
                env.remove(name.mid(4));
            }
            if (env.isEmpty()) {
                settings.remove(u"env"_s);
            } else {
                settings.insert(u"env"_s, env);
            }
        } else if (c.value) {
            settings.insert(name, *c.value);
        } else {
            settings.remove(name);
        }
        if (settings.isEmpty()) {
            entry.remove(u"settings"_s);
        } else {
            entry.insert(u"settings"_s, settings);
        }
    } else if (c.value) {
        entry.insert(c.field, *c.value);
    } else {
        entry.remove(c.field);
    }
    if (entry.isEmpty()) {
        items.remove(c.relPath);
    } else {
        items.insert(c.relPath, entry);
    }
}

QVariantList findingsToVariant(const QList<Finding> &findings)
{
    QVariantList out;
    for (const Finding &f : findings) {
        static const char *const sev[] = {"info", "warning", "error", "block"};
        out.append(QVariantMap{{u"code"_s, f.code}, {u"severity"_s, QString::fromLatin1(sev[int(f.severity)])}, {u"args"_s, f.args}});
    }
    return out;
}
} // namespace

struct ItemStore::Private {
    ItemStore *q = nullptr;
    bool available = false;
    QString errorText;
    int schemaVersion = 0;
    bool readOnly = false;

    QJsonArray folders;
    QStringList extraFiles;
    QJsonObject fileKinds;
    KindConfig kindConfig = Settings::kindConfigFrom({});
    QJsonObject runDefaults;
    QJsonArray presets;
    QJsonObject overrides;
    QJsonArray groups;
    QJsonArray chains;
    QJsonObject manualOrder;
    QHash<QString, QString> lastInput; // raw strings last received or requested per entry

    const QList<ItemInfo> *scanned = nullptr;
    QHash<QString, QPair<QString, QString>> located; // key → (folderId, relPath)
    QHash<QString, QHash<QString, QString>> byRel; // folderId → relPath → key
    QHash<QString, QString> scannedNames; // key → scannedName

    QPointer<TrustStore> trust;

    struct FolderSidecar {
        QString root;
        QString mode = u"off"_s;
        QString state = u"off"_s;
        QString message;
        int version = 0;
        QJsonObject items; // the file's items (raw, sidecar form)
        bool foreignTrusted = false; // a trusted file of another owner: read-only
        uint foreignOwner = 0;
        QList<Finding> findings;
        quint64 generation = 0;
        QList<Sidecar::FieldChange> pending;
        QMap<quint64, QList<Sidecar::FieldChange>> inFlight; // writes not yet answered, by write number
        std::shared_ptr<QTimer> timer;
    };
    QHash<QString, FolderSidecar> sidecars;
    quint64 generationCounter = 0;
    quint64 writeCounter = 0;
    QSet<QString> rereadPending; // folders scanned or changed since their last read
    QTimer *rereadTimer = nullptr;
    QFileSystemWatcher *fileWatcher = nullptr; // the sidecar files themselves (in-place edits)
    QHash<QString, QString> watchedFiles; // folder id → its watched sidecar path
    void scheduleReread(const QString &folderId, int delayMs);
    void watchSidecar(const QString &folderId, const QString &root); // root "" = stop watching

    // ---- helpers ----
    void setError(const QString &text)
    {
        if (errorText != text) {
            errorText = text;
            Q_EMIT q->errorTextChanged();
        }
    }
    void beginMutation()
    {
        if (!readOnly) {
            setError(QString());
        }
    }
    bool canWrite()
    {
        if (readOnly) {
            setError(readOnlyText());
            return false;
        }
        return true;
    }
    QString canonical(const QString &key) const;
    void requestWrite(const QString &key)
    {
        if (readOnly) {
            return;
        }
        const QString json = canonical(key);
        lastInput.insert(key, json);
        Q_EMIT q->configWriteRequested(key, json);
    }
    bool applyEntry(const QString &key, const QJsonValue &value);
    void emitEntryChanged(const QString &key);
    Paths paths;
    QString token;
    QString stateDir() const
    {
        return token.isEmpty() ? QString() : paths.stateDir(token);
    }
    void backup(const QString &entry, const QString &raw, const QString &tag);
    QSet<QString> groupIds() const;
    QSet<QString> presetIds() const;
    QSet<QString> folderIds() const;
    void dropFolderOrders(const QSet<QString> &removedIds);
    QJsonObject cleanOverrideForWrite(const QString &key, QJsonObject o) const;
    bool storeOverride(const QString &key, const QJsonObject &o, QString *refusal, qsizetype *totalBytes = nullptr);
    void setFlag(const QStringList &keys, const QString &field, bool on);
    QStringList shortcutsSnapshot() const;
    void afterOverridesChanged(const QStringList &keys, const QStringList &shortcutsBefore);
    /// removeOverrides() / forgetItems(): the overrides of `keys` and their places in every manual
    /// order go, and the approvals with them. `forget`: also the acknowledgements of items that
    /// had no override, and itemsForgotten (history, counts, remembered arguments).
    void dropItems(const QStringList &keys, bool forget);
    void reindex();
    void readSidecars(const QStringList &folderIds = {});
    void applyRead(const QString &folderId, quint64 gen, const SidecarRead &read);
    QStringList keysOfFolder(const QString &folderId) const;
    QJsonObject sidecarItem(const QString &key) const;
    bool sidecarWritable(const QString &folderId) const;
    bool routeToSidecar(const QString &key, const QString &field, const QJsonValue &value);
    void scheduleSidecarWrite(const QString &folderId);
    void flushSidecar(const QString &folderId);
    void restoreLocal(const QString &folderId, const QList<Sidecar::FieldChange> &changes, const QString &error);
    QVariantMap statusMap(const QString &folderId) const;
    QString nameFor(const QString &key) const;
};

QString ItemStore::Private::canonical(const QString &key) const
{
    if (key == QLatin1String("folders")) {
        return serialise(folders);
    }
    if (key == QLatin1String("extraFiles")) {
        return serialise(toArray(extraFiles));
    }
    if (key == QLatin1String("fileKinds")) {
        return serialise(fileKinds);
    }
    if (key == QLatin1String("runDefaults")) {
        return serialise(runDefaults);
    }
    if (key == QLatin1String("presets")) {
        return serialise(presets);
    }
    if (key == QLatin1String("itemOverrides")) {
        return serialise(overrides);
    }
    if (key == QLatin1String("groups")) {
        return serialise(groups);
    }
    if (key == QLatin1String("chains")) {
        return serialise(chains);
    }
    if (key == QLatin1String("manualOrder")) {
        return serialise(manualOrder);
    }
    return {};
}

bool ItemStore::Private::applyEntry(const QString &key, const QJsonValue &value)
{
    const QString before = canonical(key);
    if (key == QLatin1String("folders")) {
        folders = sanitizeFolders(value);
    } else if (key == QLatin1String("extraFiles")) {
        extraFiles = sanitizeExtraFiles(value);
    } else if (key == QLatin1String("fileKinds")) {
        kindConfig = Settings::kindConfigFrom(value.toObject());
        fileKinds = sparseFileKinds(kindConfig);
    } else if (key == QLatin1String("runDefaults")) {
        runDefaults = sanitizeLayer(value, Layer::Global, "runDefaults");
    } else if (key == QLatin1String("presets")) {
        presets = sanitizePresets(value);
    } else if (key == QLatin1String("itemOverrides")) {
        overrides = sanitizeOverrides(value);
    } else if (key == QLatin1String("groups")) {
        groups = sanitizeGroups(value);
    } else if (key == QLatin1String("chains")) {
        chains = sanitizeChains(value);
    } else if (key == QLatin1String("manualOrder")) {
        manualOrder = sanitizeManualOrder(value);
    } else {
        return false;
    }
    return canonical(key) != before;
}

void ItemStore::Private::emitEntryChanged(const QString &key)
{
    if (key == QLatin1String("folders")) {
        Q_EMIT q->foldersChanged();
        reindex();
        readSidecars();
    } else if (key == QLatin1String("extraFiles")) {
        Q_EMIT q->extraFilesChanged();
    } else if (key == QLatin1String("fileKinds")) {
        Q_EMIT q->kindConfigChanged();
    } else if (key == QLatin1String("runDefaults")) {
        Q_EMIT q->runDefaultsChanged();
    } else if (key == QLatin1String("presets")) {
        Q_EMIT q->presetsChanged();
    } else if (key == QLatin1String("itemOverrides")) {
        Q_EMIT q->overridesChanged({});
        Q_EMIT q->shortcutEntriesChanged();
    } else if (key == QLatin1String("groups")) {
        Q_EMIT q->groupsChanged();
    } else if (key == QLatin1String("chains")) {
        Q_EMIT q->chainsChanged();
    } else if (key == QLatin1String("manualOrder")) {
        Q_EMIT q->manualOrderChanged();
    }
}

void ItemStore::Private::backup(const QString &entry, const QString &raw, const QString &tag)
{
    const QString base = stateDir();
    if (base.isEmpty()) {
        qCWarning(SLB_LOG) << "config: no state directory, cannot back up" << entry << tag;
        return;
    }
    const QString dir = paths.configBackupDir(token);
    if (!QDir().mkpath(dir)) {
        qCWarning(SLB_LOG) << "config: cannot create" << dir;
        return;
    }
    QFile::setPermissions(base, permissionsFromMode(0700));
    QFile::setPermissions(dir, permissionsFromMode(0700));
    const QString stamp = QDateTime::currentDateTime().toString(u"yyyyMMdd-HHmmss"_s);
    const QString stem = dir + QLatin1Char('/') + entry + QLatin1Char('-') + tag + QLatin1Char('-') + stamp;
    QString file = stem + u".json"_s;
    for (int n = 2; QFileInfo::exists(file) && n < 100; ++n) {
        file = stem + u"-%1.json"_s.arg(n, 2, 10, QLatin1Char('0')); // two backups in one second keep both
    }
    if (!writeFileAtomic(file, raw.toUtf8(), 0600)) {
        qCWarning(SLB_LOG) << "config: cannot write backup" << file;
        return;
    }
    // At most kBackupsPerEntry files per entry, oldest deleted. The order key is the time stamp in the
    // name (plus the collision suffix), so files of different tags compare by time.
    static const QRegularExpression stampRe(u"-([0-9]{8}-[0-9]{6}(?:-[0-9]{2})?)\\.json$"_s);
    QList<QPair<QString, QString>> files;
    for (const QString &name : QDir(dir).entryList({entry + u"-*.json"_s}, QDir::Files)) {
        const QRegularExpressionMatch m = stampRe.match(name);
        files.append({m.hasMatch() ? m.captured(1) : QString(), name});
    }
    std::sort(files.begin(), files.end());
    while (files.size() > kBackupsPerEntry) {
        QFile::remove(dir + QLatin1Char('/') + files.takeFirst().second);
    }
}

QSet<QString> ItemStore::Private::groupIds() const
{
    QSet<QString> ids;
    for (const QJsonValue &g : groups) {
        ids.insert(g.toObject().value(u"id"_s).toString());
    }
    return ids;
}

QSet<QString> ItemStore::Private::presetIds() const
{
    QSet<QString> ids;
    for (const QJsonValue &p : presets) {
        ids.insert(p.toObject().value(u"id"_s).toString());
    }
    return ids;
}

QSet<QString> ItemStore::Private::folderIds() const
{
    QSet<QString> ids;
    for (const QJsonValue &f : folders) {
        ids.insert(f.toObject().value(u"id"_s).toString());
    }
    return ids;
}

/// The manual order of a folder's tab goes with the folder. A folder that is only disabled or missing
/// keeps it.
void ItemStore::Private::dropFolderOrders(const QSet<QString> &removedIds)
{
    if (readOnly) {
        return;
    }
    bool changed = false;
    for (const QString &id : removedIds) {
        const QString tab = u"folder:"_s + id;
        if (manualOrder.contains(tab)) {
            manualOrder.remove(tab);
            changed = true;
        }
    }
    if (changed) {
        requestWrite(u"manualOrder"_s);
        Q_EMIT q->manualOrderChanged();
    }
}

/// Links to removed groups / presets go on the next write of the override.
QJsonObject ItemStore::Private::cleanOverrideForWrite(const QString &key, QJsonObject o) const
{
    o = sanitizeOverride(key, o);
    if (o.contains(u"groups"_s)) {
        const QSet<QString> ids = groupIds();
        QStringList kept;
        for (const QJsonValue &g : o.value(u"groups"_s).toArray()) {
            if (ids.contains(g.toString())) {
                kept.append(g.toString());
            }
        }
        if (kept.isEmpty()) {
            o.remove(u"groups"_s);
        } else {
            o.insert(u"groups"_s, toArray(kept));
        }
    }
    if (o.contains(u"preset"_s) && !presetIds().contains(o.value(u"preset"_s).toString())) {
        o.remove(u"preset"_s);
    }
    return o;
}

/// Stores one override (already cleaned), {} deletes it. Refuses a duplicate shortcut and the limits.
/// totalBytes: the size of the whole entry, kept up to date for a caller that stores many overrides
/// (without it the entry is serialised here for its size).
bool ItemStore::Private::storeOverride(const QString &key, const QJsonObject &o, QString *refusal, qsizetype *totalBytes)
{
    const QJsonObject old = overrides.value(key).toObject();
    const QString shortcut = o.value(u"shortcut"_s).toString();
    if (!shortcut.isEmpty() && shortcut != old.value(u"shortcut"_s).toString()) {
        for (auto it = overrides.constBegin(); it != overrides.constEnd(); ++it) {
            if (it.key() != key && it.value().toObject().value(u"shortcut"_s).toString() == shortcut) {
                *refusal = u"The shortcut %1 is already used by another item."_s.arg(shortcut);
                return false;
            }
        }
    }
    QJsonObject next = overrides;
    if (o.isEmpty()) {
        next.remove(key);
    } else {
        next.insert(key, o);
    }
    const auto entryBytes = [&key](const QJsonObject &entry) {
        return entry.isEmpty() ? 0 : serialise(QJsonObject{{key, entry}}).toUtf8().size() - 1; // braces off, a comma on
    };
    const qsizetype bytes = totalBytes ? *totalBytes + entryBytes(o) - entryBytes(old) : serialise(next).toUtf8().size();
    if (next.size() > kMaxOverrides || bytes > kMaxOverridesBytes) {
        *refusal = u"Too many item settings: the limit is 5000 items and 4 MiB."_s;
        return false;
    }
    if (totalBytes) {
        *totalBytes = bytes;
    }
    overrides = next;
    // runAsRoot off or the override deleted → the approval goes.
    const bool wasRoot = old.value(u"settings"_s).toObject().value(u"runAsRoot"_s).toBool();
    const bool isRoot = o.value(u"settings"_s).toObject().value(u"runAsRoot"_s).toBool();
    if (trust && ((wasRoot && !isRoot) || (o.isEmpty() && !old.isEmpty()))) {
        trust->revokeRoot(key);
    }
    return true;
}

QStringList ItemStore::Private::shortcutsSnapshot() const
{
    QStringList out;
    for (auto it = overrides.constBegin(); it != overrides.constEnd(); ++it) {
        const QString s = it.value().toObject().value(u"shortcut"_s).toString();
        if (!s.isEmpty()) {
            out.append(it.key() + QLatin1Char('\n') + s);
        }
    }
    return out;
}

void ItemStore::Private::afterOverridesChanged(const QStringList &keys, const QStringList &shortcutsBefore)
{
    requestWrite(u"itemOverrides"_s);
    Q_EMIT q->overridesChanged(keys);
    if (shortcutsSnapshot() != shortcutsBefore) {
        Q_EMIT q->shortcutEntriesChanged();
    }
}

void ItemStore::Private::dropItems(const QStringList &keys, bool forget)
{
    beginMutation();
    if (!canWrite() || keys.isEmpty()) {
        return;
    }
    const QStringList shortcutsBefore = shortcutsSnapshot();
    QStringList removed;
    for (const QString &key : keys) {
        if (overrides.contains(key)) {
            overrides.remove(key);
            removed.append(key);
        }
    }
    const QSet<QString> gone(keys.cbegin(), keys.cend());
    bool orderChanged = false;
    for (const QString &tab : manualOrder.keys()) {
        QStringList order = stringList(manualOrder.value(tab), kMaxOrderKeys).value_or(QStringList());
        const auto dropped = order.removeIf([&gone](const QString &key) {
            return gone.contains(key);
        });
        if (dropped > 0) {
            orderChanged = true;
            order.isEmpty() ? manualOrder.remove(tab) : (void)manualOrder.insert(tab, toArray(order));
        }
    }
    if (trust && forget) {
        trust->revokeRoots(keys); // also drops their acknowledgements
        for (const QString &key : keys) {
            trust->clearAcknowledged(key);
        }
    } else if (trust) {
        trust->revokeRoots(removed); // as for any deleted override (storeOverride())
    }
    if (!removed.isEmpty()) {
        afterOverridesChanged(removed, shortcutsBefore);
    }
    if (orderChanged) {
        requestWrite(u"manualOrder"_s);
        Q_EMIT q->manualOrderChanged();
    }
    if (forget) {
        Q_EMIT q->itemsForgotten(keys);
    }
}

void ItemStore::Private::reindex()
{
    located.clear();
    byRel.clear();
    scannedNames.clear();
    if (!scanned) {
        return;
    }
    for (const ItemInfo &info : *scanned) {
        scannedNames.insert(info.key, info.scannedName);
        if (info.folderId.isEmpty() || info.folderId == QLatin1String("extra") || info.relPath.isEmpty()) {
            continue;
        }
        located.insert(info.key, {info.folderId, info.relPath});
        byRel[info.folderId].insert(info.relPath, info.key);
    }
}

QStringList ItemStore::Private::keysOfFolder(const QString &folderId) const
{
    return byRel.value(folderId).values();
}

void ItemStore::Private::readSidecars(const QStringList &folderIds)
{
    if (folderIds.isEmpty()) {
        rereadPending.clear();
    } else {
        for (const QString &id : folderIds) {
            rereadPending.remove(id);
        }
    }
    QSet<QString> present;
    for (const QJsonValue &v : std::as_const(folders)) {
        const QJsonObject f = v.toObject();
        const QString id = f.value(u"id"_s).toString();
        present.insert(id);
        FolderSidecar &s = sidecars[id];
        const QString mode = f.value(u"enabled"_s).toBool() ? f.value(u"sidecar"_s).toString() : u"off"_s;
        const QString root = f.value(u"path"_s).toString();
        if (mode == QLatin1String("off")) {
            const bool hadLayer = !s.items.isEmpty();
            const bool changed = s.state != QLatin1String("off");
            s.mode = mode;
            s.root = root;
            s.state = u"off"_s;
            s.message.clear();
            s.items = QJsonObject();
            s.findings.clear();
            s.version = 0;
            ++s.generation;
            watchSidecar(id, QString());
            if (changed) {
                Q_EMIT q->sidecarStatusChanged();
            }
            if (hadLayer) {
                Q_EMIT q->overridesChanged(keysOfFolder(id));
            }
            continue;
        }
        s.mode = mode;
        s.root = root;
        if (!folderIds.isEmpty() && !folderIds.contains(id)) {
            continue;
        }
        const quint64 gen = ++generationCounter;
        s.generation = gen;
        QPointer<ItemStore> guard(q);
        auto future = QtConcurrent::run(SLB::workerPool(), [root] {
            return readSidecarJob(root);
        });
        future.then(q, [this, guard, id, gen](const SidecarRead &read) {
            if (guard) {
                applyRead(id, gen, read);
            }
        });
    }
    for (auto it = sidecars.begin(); it != sidecars.end();) {
        if (!present.contains(it.key())) {
            watchSidecar(it.key(), QString());
            it = sidecars.erase(it);
            Q_EMIT q->sidecarStatusChanged();
        } else {
            ++it;
        }
    }
}

void ItemStore::Private::applyRead(const QString &folderId, quint64 gen, const SidecarRead &read)
{
    auto it = sidecars.find(folderId);
    if (it == sidecars.end() || it->generation != gen) {
        return; // a newer read or a mode change superseded this one
    }
    FolderSidecar &s = *it;
    Sidecar::ReadResult r = read.result;
    bool foreignTrusted = false;
    if (read.foreign && r.trustIssues.isEmpty()) {
        const QString file = QDir::cleanPath(s.root) + QLatin1Char('/') + Sidecar::kFileName;
        if (trust && trust->sidecarTrusted(folderId, file, read.foreignOwner)) {
            foreignTrusted = true;
        } else {
            struct passwd pw;
            struct passwd *res = nullptr;
            char buf[4096];
            const QString owner = (::getpwuid_r(read.foreignOwner, &pw, buf, sizeof buf, &res) == 0 && res) ? QString::fromLocal8Bit(res->pw_name)
                                                                                                         : u"#"_s + QString::number(read.foreignOwner);
            r = Sidecar::ReadResult();
            r.state = u"untrusted"_s;
            r.message = u"the folder settings file belongs to another user"_s;
            r.trustIssues.append(Finding{u"S35"_s, Severity::Warning, {file, u"user:"_s + owner}});
        }
    }
    const bool readable = r.doc && (r.state == QLatin1String("ok") || r.state == QLatin1String("newer"));
    QJsonObject items = readable ? r.doc->value(u"items"_s).toObject() : QJsonObject();
    // Edits still waiting for or inside a write stay visible (they are applied on top of the file,
    // oldest first): a read that raced our own write must not show the file without them.
    for (const QList<Sidecar::FieldChange> &batch : std::as_const(s.inFlight)) {
        for (const Sidecar::FieldChange &c : batch) {
            applyFieldChange(items, c);
        }
    }
    for (const Sidecar::FieldChange &c : std::as_const(s.pending)) {
        applyFieldChange(items, c);
    }
    const bool layerChanged = items != s.items;
    const bool statusChanged = s.state != r.state || s.message != r.message || s.version != r.version || s.findings != r.trustIssues
        || s.foreignTrusted != foreignTrusted;
    s.state = r.state;
    s.message = r.message;
    s.version = r.version;
    s.findings = r.trustIssues;
    s.foreignTrusted = foreignTrusted;
    s.foreignOwner = read.foreignOwner;
    s.items = items;
    watchSidecar(folderId, s.mode == QLatin1String("off") ? QString() : s.root);
    if (statusChanged || layerChanged) {
        Q_EMIT q->sidecarStatusChanged();
    }
    if (layerChanged) {
        Q_EMIT q->overridesChanged(keysOfFolder(folderId));
    }
}

QJsonObject ItemStore::Private::sidecarItem(const QString &key) const
{
    const auto loc = located.constFind(key);
    if (loc == located.constEnd()) {
        return {};
    }
    const auto s = sidecars.constFind(loc->first);
    if (s == sidecars.constEnd() || (s->state != QLatin1String("ok") && s->state != QLatin1String("newer"))) {
        return {};
    }
    if (overrides.value(key).toObject().value(u"ignoreSidecar"_s).toBool()) {
        return {};
    }
    return s->items.value(loc->second).toObject();
}

bool ItemStore::Private::sidecarWritable(const QString &folderId) const
{
    const auto s = sidecars.constFind(folderId);
    return s != sidecars.constEnd() && s->mode == QLatin1String("sync") && (s->state == QLatin1String("ok") || s->state == QLatin1String("none"))
        && !s->foreignTrusted;
}

/// A travelling field of an item in a writable sync folder goes to the sidecar.
bool ItemStore::Private::routeToSidecar(const QString &key, const QString &field, const QJsonValue &value)
{
    const auto loc = located.constFind(key);
    if (loc == located.constEnd() || !sidecarWritable(loc->first) || overrides.value(key).toObject().value(u"ignoreSidecar"_s).toBool()) {
        return false;
    }
    std::optional<QJsonValue> sidecarValue;
    if (field.startsWith(QLatin1String("settings."))) {
        const QString name = field.mid(9);
        if (name.startsWith(QLatin1String("env."))) {
            if (!value.isUndefined()) {
                sidecarValue = value;
            }
        } else {
            const Settings::FieldSpec *spec = nullptr;
            for (const Settings::FieldSpec &f : Settings::schema()) {
                if (f.name == name) {
                    spec = &f;
                }
            }
            if (!spec || !spec->sidecarAllowed) {
                return false;
            }
            if (!value.isUndefined() && !value.isNull()) {
                const QJsonObject exported = Sidecar::exportOverride(QJsonObject{{u"settings"_s, QJsonObject{{name, value}}}}, sidecars.value(loc->first).root);
                sidecarValue = exported.value(u"settings"_s).toObject().value(name);
                if (sidecarValue->isUndefined()) {
                    return false;
                }
            }
        }
    } else if (travellingTopLevel().contains(field)) {
        if (!value.isUndefined() && !value.isNull()) {
            const QJsonObject exported = Sidecar::exportOverride(QJsonObject{{field, value}}, sidecars.value(loc->first).root);
            sidecarValue = exported.value(field);
            if (sidecarValue->isUndefined()) {
                return false;
            }
        }
    } else {
        return false;
    }
    FolderSidecar &s = sidecars[loc->first];
    const Sidecar::FieldChange change{loc->second, field, sidecarValue};
    s.pending.append(change);
    applyFieldChange(s.items, change); // the edit shows at once
    if (s.state == QLatin1String("none")) {
        s.state = u"ok"_s; // the file is created by the write
        s.version = 1;
    }
    scheduleSidecarWrite(loc->first);
    Q_EMIT q->sidecarStatusChanged();
    return true;
}

void ItemStore::Private::scheduleReread(const QString &folderId, int delayMs)
{
    rereadPending.insert(folderId);
    if (!rereadTimer) {
        rereadTimer = new QTimer(q);
        rereadTimer->setSingleShot(true);
        QObject::connect(rereadTimer, &QTimer::timeout, q, [this]() {
            if (rereadPending.isEmpty()) {
                return; // a read of every scanned folder started first
            }
            const QStringList ids(rereadPending.cbegin(), rereadPending.cend());
            readSidecars(ids);
        });
    }
    // A scan's re-read runs on the next turn; file events are debounced (trailing), but never
    // postpone a re-read that is already due at once.
    if (!(rereadTimer->isActive() && rereadTimer->interval() == 0)) {
        rereadTimer->start(delayMs);
    }
}

void ItemStore::Private::watchSidecar(const QString &folderId, const QString &root)
{
    const QString file = root.isEmpty() ? QString() : QDir::cleanPath(root) + QLatin1Char('/') + Sidecar::kFileName;
    const QString old = watchedFiles.value(folderId);
    if (!old.isEmpty() && old != file) {
        watchedFiles.remove(folderId);
        bool shared = false;
        for (const QString &other : std::as_const(watchedFiles)) {
            shared = shared || other == old;
        }
        if (fileWatcher && !shared) {
            fileWatcher->removePath(old);
        }
    }
    if (file.isEmpty()) {
        return;
    }
    watchedFiles.insert(folderId, file);
    if (!fileWatcher) {
        fileWatcher = new QFileSystemWatcher(q);
        QObject::connect(fileWatcher, &QFileSystemWatcher::fileChanged, q, [this](const QString &path) {
            for (auto it = watchedFiles.constBegin(); it != watchedFiles.constEnd(); ++it) {
                if (it.value() != path) {
                    continue;
                }
                const auto sc = sidecars.constFind(it.key());
                if (sc != sidecars.constEnd() && !sc->inFlight.isEmpty()) {
                    continue; // our own write: the read after it covers this event
                }
                scheduleReread(it.key(), slbInterval(500));
            }
        });
    }
    // An atomic replace (ours, another widget's, most editors') drops the watch with the old
    // inode; every read re-arms it. A missing file is not watched (ENOENT is silent): the
    // directory watch sees it appear.
    if (!fileWatcher->files().contains(file)) {
        fileWatcher->addPath(file);
    }
}

void ItemStore::Private::scheduleSidecarWrite(const QString &folderId)
{
    FolderSidecar &s = sidecars[folderId];
    if (!s.timer) {
        s.timer = std::make_shared<QTimer>();
        s.timer->setSingleShot(true);
        QObject::connect(s.timer.get(), &QTimer::timeout, q, [this, folderId] {
            flushSidecar(folderId);
        });
    }
    s.timer->start(slbInterval(500));
}

void ItemStore::Private::flushSidecar(const QString &folderId)
{
    auto it = sidecars.find(folderId);
    if (it == sidecars.end() || it->pending.isEmpty()) {
        return;
    }
    const QList<Sidecar::FieldChange> changes = it->pending;
    it->pending.clear();
    const quint64 write = ++writeCounter;
    it->inFlight.insert(write, changes);
    const QString root = it->root;
    QPointer<ItemStore> guard(q);
    auto future = QtConcurrent::run(SLB::workerPool(), [root, changes] {
        return writeSidecarJob(root, changes);
    });
    future.then(q, [this, guard, folderId, changes, write](const QString &error) {
        if (!guard) {
            return;
        }
        if (auto done = sidecars.find(folderId); done != sidecars.end()) {
            done->inFlight.remove(write);
        }
        if (!error.isEmpty()) {
            // The folder keeps the state "error" until the next refresh(): its edits go local meanwhile.
            qCWarning(SLB_LOG) << "sidecar: write of folder" << folderId << "failed:" << error;
            restoreLocal(folderId, changes, error);
            return;
        }
        readSidecars({folderId});
    });
}

/// A failed sidecar write: the edits go back into the local overrides (no edit is lost).
void ItemStore::Private::restoreLocal(const QString &folderId, const QList<Sidecar::FieldChange> &changes, const QString &error)
{
    auto it = sidecars.find(folderId);
    const QString root = it != sidecars.end() ? it->root : QString();
    const QStringList shortcutsBefore = shortcutsSnapshot();
    QStringList keys;
    for (const Sidecar::FieldChange &c : changes) {
        const QString key = byRel.value(folderId).value(c.relPath);
        if (key.isEmpty()) {
            continue;
        }
        QJsonObject o = overrides.value(key).toObject();
        if (c.field.startsWith(QLatin1String("settings."))) {
            QJsonObject settings = o.value(u"settings"_s).toObject();
            const QString name = c.field.mid(9);
            if (name.startsWith(QLatin1String("env."))) {
                QJsonObject env = settings.value(u"env"_s).toObject();
                if (c.value) {
                    env.insert(name.mid(4), *c.value);
                } else {
                    env.remove(name.mid(4));
                }
                settings.insert(u"env"_s, env);
            } else if (c.value) {
                const QJsonObject imported = Sidecar::importOverride(QJsonObject{{u"settings"_s, QJsonObject{{name, *c.value}}}}, root);
                const QJsonValue v = imported.value(u"settings"_s).toObject().value(name);
                if (!v.isUndefined()) {
                    settings.insert(name, v);
                }
            } else {
                settings.remove(name);
            }
            o.insert(u"settings"_s, settings);
        } else if (c.value) {
            const QJsonValue v = Sidecar::importOverride(QJsonObject{{c.field, *c.value}}, root).value(c.field);
            if (!v.isUndefined()) {
                o.insert(c.field, v);
            }
        } else {
            o.remove(c.field);
        }
        QString refusal;
        if (storeOverride(key, cleanOverrideForWrite(key, o), &refusal)) {
            keys.append(key);
        }
    }
    if (it != sidecars.end()) {
        it->state = u"error"_s;
        it->message = error;
        ++it->generation;
    }
    Q_EMIT q->sidecarStatusChanged();
    if (!keys.isEmpty()) {
        afterOverridesChanged(keys, shortcutsBefore);
    }
}

QVariantMap ItemStore::Private::statusMap(const QString &folderId) const
{
    const FolderSidecar s = sidecars.value(folderId);
    int matched = 0;
    int unmatched = 0;
    const QHash<QString, QString> rel = byRel.value(folderId);
    for (auto it = s.items.constBegin(); it != s.items.constEnd(); ++it) {
        rel.contains(it.key()) ? ++matched : ++unmatched;
    }
    return {{u"state"_s, s.state},
            {u"message"_s, s.message},
            {u"items"_s, matched},
            {u"unmatched"_s, unmatched},
            {u"version"_s, s.version},
            {u"findings"_s, findingsToVariant(s.findings)}};
}

QString ItemStore::Private::nameFor(const QString &key) const
{
    const QString own = overrides.value(key).toObject().value(u"name"_s).toString();
    if (!own.isEmpty()) {
        return own;
    }
    if (isChainKey(key)) {
        for (const QJsonValue &c : chains) {
            if (c.toObject().value(u"id"_s).toString() == key.mid(6)) {
                return c.toObject().value(u"name"_s).toString();
            }
        }
    }
    const QString fromSidecar = sidecarItem(key).value(u"name"_s).toString();
    if (!fromSidecar.isEmpty()) {
        return fromSidecar;
    }
    const QString scanned = scannedNames.value(key);
    return scanned.isEmpty() ? QFileInfo(key).fileName() : scanned;
}

// =============================================================================================

ItemStore::ItemStore(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
}

ItemStore::~ItemStore()
{
    // Pending sidecar edits are written now (synchronously would block; a last queued job is
    // enough because writeSidecarJob owns copies of everything it needs).
    for (auto it = d->sidecars.begin(); it != d->sidecars.end(); ++it) {
        if (!it->pending.isEmpty()) {
            const QString root = it->root;
            const QList<Sidecar::FieldChange> changes = it->pending;
            SLB::workerPool()->start([root, changes] {
                writeSidecarJob(root, changes);
            });
        }
    }
}

bool ItemStore::available() const
{
    return d->available;
}

QString ItemStore::errorText() const
{
    return d->errorText;
}

QVariantList ItemStore::folders() const
{
    return d->folders.toVariantList();
}

QVariantList ItemStore::presets() const
{
    return d->presets.toVariantList();
}

QVariantList ItemStore::groups() const
{
    return d->groups.toVariantList();
}

QVariantList ItemStore::chains() const
{
    return d->chains.toVariantList();
}

QVariantMap ItemStore::runDefaults() const
{
    return d->runDefaults.toVariantMap();
}

QVariantList ItemStore::shortcutEntries() const
{
    QVariantList out;
    for (auto it = d->overrides.constBegin(); it != d->overrides.constEnd(); ++it) {
        const QString seq = it.value().toObject().value(u"shortcut"_s).toString();
        if (seq.isEmpty()) {
            continue;
        }
        out.append(QVariantMap{{u"key"_s, it.key()}, {u"itemId"_s, UnitNames::itemId(it.key())}, {u"name"_s, d->nameFor(it.key())}, {u"sequence"_s, seq}});
    }
    return out;
}

int ItemStore::schemaVersion() const
{
    return d->schemaVersion;
}

bool ItemStore::readOnly() const
{
    return d->readOnly;
}

QVariantMap ItemStore::sidecarStatus() const
{
    QVariantMap out;
    for (const QJsonValue &v : std::as_const(d->folders)) {
        const QString id = v.toObject().value(u"id"_s).toString();
        out.insert(id, d->statusMap(id));
    }
    return out;
}

void ItemStore::loadConfig(const QHash<QString, QString> &entries, int schemaVersion)
{
    using namespace ConfigMigration;
    QStringList corrupt;
    Entries parsed;
    bool allEmpty = true;
    for (const QString &key : entryKeys()) {
        const QString raw = entries.value(key);
        d->lastInput.insert(key, raw);
        if (raw.trimmed().isEmpty()) {
            continue;
        }
        allEmpty = false;
        QJsonParseError err;
        const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8(), &err);
        const bool wantObject = objectEntries().contains(key);
        if (err.error != QJsonParseError::NoError || (wantObject ? !doc.isObject() : !doc.isArray())) {
            d->backup(key, raw, u"corrupt"_s);
            corrupt.append(key);
            continue;
        }
        parsed.insert(key, wantObject ? QJsonValue(doc.object()) : QJsonValue(doc.array()));
    }

    QStringList writeBack;
    bool writeVersion = false;
    if (schemaVersion > kCurrent) {
        d->readOnly = true;
    } else if (schemaVersion == 0) {
        writeVersion = true;
        if (!allEmpty) {
            for (const QString &key : entryKeys()) {
                if (!entries.value(key).trimmed().isEmpty()) {
                    d->backup(key, entries.value(key), u"v0"_s);
                }
            }
            writeBack = entryKeys();
        }
    } else if (schemaVersion < kCurrent) {
        for (const QString &key : entryKeys()) {
            if (!entries.value(key).trimmed().isEmpty()) {
                d->backup(key, entries.value(key), u"v"_s + QString::number(schemaVersion));
            }
        }
        QStringList log;
        Entries migrated = parsed;
        if (migrate(schemaVersion, migrated, &log)) {
            for (const QString &line : std::as_const(log)) {
                qCInfo(SLB_LOG) << "config migration:" << line;
            }
            parsed = migrated;
        }
        writeBack = entryKeys();
        writeVersion = true;
    }

    for (const QString &key : entryKeys()) {
        d->applyEntry(key, parsed.value(key));
    }
    const int oldVersion = d->schemaVersion;
    d->schemaVersion = schemaVersion;
    d->available = true;

    if (d->readOnly) {
        d->setError(readOnlyText());
    } else if (!corrupt.isEmpty()) {
        d->setError(u"These settings could not be read and were reset: %1. A copy was saved in the configuration backup folder."_s.arg(corrupt.join(u", "_s)));
    }
    for (const QString &key : std::as_const(writeBack)) {
        if (!d->canonical(key).isEmpty() && (entries.value(key).trimmed().size() > 0 || d->canonical(key) != d->lastInput.value(key))) {
            d->requestWrite(key);
        }
    }
    if (writeVersion && !d->readOnly) {
        d->schemaVersion = kCurrent;
        Q_EMIT schemaVersionWriteRequested(kCurrent); // last
    }
    if (oldVersion != d->schemaVersion) {
        Q_EMIT schemaVersionChanged();
    }
    if (d->readOnly) {
        Q_EMIT readOnlyChanged();
    }
    d->reindex();
    for (const QString &key : entryKeys()) {
        d->emitEntryChanged(key);
    }
    Q_EMIT availableChanged();
}

void ItemStore::setConfig(const QString &key, const QString &json)
{
    if (!entryKeys().contains(key)) {
        qCWarning(SLB_LOG) << "config: unknown entry" << key;
        return;
    }
    if (d->lastInput.value(key) == json || (d->available && d->canonical(key) == json)) {
        d->lastInput.insert(key, json);
        return;
    }
    d->lastInput.insert(key, json);
    const QSet<QString> foldersBefore = d->folderIds();
    bool corrupt = false;
    QJsonValue value;
    if (!json.trimmed().isEmpty()) {
        QJsonParseError err;
        const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &err);
        const bool wantObject = objectEntries().contains(key);
        if (err.error != QJsonParseError::NoError || (wantObject ? !doc.isObject() : !doc.isArray())) {
            corrupt = true;
            d->backup(key, json, u"corrupt"_s);
            d->setError(u"The setting %1 could not be read and was reset. A copy was saved in the configuration backup folder."_s.arg(key));
        } else {
            value = wantObject ? QJsonValue(doc.object()) : QJsonValue(doc.array());
        }
    }
    if (d->applyEntry(key, value)) {
        d->emitEntryChanged(key);
        if (key == QLatin1String("folders") && !corrupt) {
            d->dropFolderOrders(foldersBefore - d->folderIds());
        }
    }
}

QString ItemStore::configString(const QString &key) const
{
    return d->canonical(key);
}

void ItemStore::setScannedItems(const QList<ItemInfo> *items)
{
    QHash<QString, QJsonObject> before;
    for (auto it = d->located.constBegin(); it != d->located.constEnd(); ++it) {
        const QJsonObject e = d->sidecarItem(it.key());
        if (!e.isEmpty()) {
            before.insert(it.key(), e);
        }
    }
    d->scanned = items;
    d->reindex();
    QStringList changed;
    QSet<QString> keys(before.keyBegin(), before.keyEnd());
    for (auto it = d->located.constBegin(); it != d->located.constEnd(); ++it) {
        keys.insert(it.key());
    }
    for (const QString &key : std::as_const(keys)) {
        if (d->sidecarItem(key) != before.value(key)) {
            changed.append(key);
        }
    }
    if (!changed.isEmpty()) {
        Q_EMIT overridesChanged(changed);
    }
    Q_EMIT sidecarStatusChanged();
    d->readSidecars(); // when the folders are scanned
}

void ItemStore::rereadSidecar(const QString &folderId)
{
    d->scheduleReread(folderId, 0);
}

void ItemStore::setPaths(const Paths &paths, const QString &token)
{
    d->paths = paths;
    d->token = token;
}

void ItemStore::setTrustStore(TrustStore *trust)
{
    if (d->trust == trust) {
        return;
    }
    if (d->trust) {
        disconnect(d->trust, nullptr, this, nullptr);
    }
    d->trust = trust;
    if (trust) {
        connect(trust, &TrustStore::changed, this, [this](const QString &key) {
            if (key.startsWith(QLatin1String("folder:"))) {
                d->readSidecars({key.mid(7)}); // re-read after a trust decision
            }
        });
    }
}

QJsonObject ItemStore::itemLayer(const QString &key) const
{
    return d->overrides.value(key).toObject().value(u"settings"_s).toObject();
}

QJsonObject ItemStore::presetLayer(const QString &key) const
{
    const QString id = d->overrides.value(key).toObject().value(u"preset"_s).toString();
    if (id.isEmpty()) {
        return {};
    }
    for (const QJsonValue &p : std::as_const(d->presets)) {
        if (p.toObject().value(u"id"_s).toString() == id) {
            return p.toObject().value(u"settings"_s).toObject();
        }
    }
    return {};
}

QJsonObject ItemStore::globalLayer() const
{
    return d->runDefaults;
}

QJsonObject ItemStore::overrideObject(const QString &key) const
{
    QJsonObject o = d->overrides.value(key).toObject();
    if (o.contains(u"groups"_s)) {
        const QSet<QString> ids = d->groupIds();
        QStringList kept;
        for (const QJsonValue &g : o.value(u"groups"_s).toArray()) {
            if (ids.contains(g.toString())) {
                kept.append(g.toString());
            }
        }
        if (kept.isEmpty()) {
            o.remove(u"groups"_s);
        } else {
            o.insert(u"groups"_s, toArray(kept));
        }
    }
    return o;
}

QJsonObject ItemStore::sidecarLayer(const QString &key) const
{
    const QJsonObject entry = d->sidecarItem(key);
    if (entry.isEmpty()) {
        return {};
    }
    const QString folderId = d->located.value(key).first;
    return Sidecar::importOverride(entry, d->sidecars.value(folderId).root).value(u"settings"_s).toObject();
}

Settings::Layers ItemStore::layers(const QString &key, const QJsonObject &adhoc) const
{
    return Settings::Layers{globalLayer(), presetLayer(key), sidecarLayer(key), itemLayer(key), adhoc};
}

QStringList ItemStore::overrideKeys() const
{
    return d->overrides.keys();
}

QList<FolderDef> ItemStore::folderDefs() const
{
    QList<FolderDef> out;
    for (const QJsonValue &v : std::as_const(d->folders)) {
        const QJsonObject f = v.toObject();
        FolderDef def;
        def.id = f.value(u"id"_s).toString();
        def.path = f.value(u"path"_s).toString();
        def.enabled = f.value(u"enabled"_s).toBool(true);
        def.depth = f.value(u"depth"_s).toInt();
        def.include = stringList(f.value(u"include"_s)).value_or(QStringList());
        def.exclude = stringList(f.value(u"exclude"_s)).value_or(QStringList());
        if (f.contains(u"kinds"_s)) {
            def.kinds = stringList(f.value(u"kinds"_s)).value_or(QStringList());
        }
        def.showHidden = f.value(u"showHidden"_s).toBool();
        def.followSymlinks = f.value(u"followSymlinks"_s).toBool(true);
        def.label = f.value(u"label"_s).toString();
        def.sidecar = f.value(u"sidecar"_s).toString(u"off"_s);
        out.append(def);
    }
    return out;
}

QStringList ItemStore::extraFiles() const
{
    return d->extraFiles;
}

KindConfig ItemStore::kindConfig() const
{
    return d->kindConfig;
}

QList<ChainDef> ItemStore::chainDefs() const
{
    QList<ChainDef> out;
    for (const QJsonValue &v : std::as_const(d->chains)) {
        const QJsonObject c = v.toObject();
        ChainDef def;
        def.id = c.value(u"id"_s).toString();
        def.name = c.value(u"name"_s).toString();
        def.icon = c.value(u"icon"_s).toString();
        for (const QJsonValue &s : c.value(u"steps"_s).toArray()) {
            ChainStep step;
            step.key = s.toObject().value(u"key"_s).toString();
            step.hasArgs = s.toObject().contains(u"args"_s);
            step.args = stringList(s.toObject().value(u"args"_s)).value_or(QStringList());
            def.steps.append(step);
        }
        def.mode = c.value(u"mode"_s).toString();
        def.stopOnFailure = c.value(u"stopOnFailure"_s).toBool(true);
        def.window = c.value(u"window"_s).toString();
        out.append(def);
    }
    return out;
}

QStringList ItemStore::manualOrder(const QString &tabId) const
{
    return stringList(d->manualOrder.value(tabId), kMaxOrderKeys).value_or(QStringList());
}

QVariantMap ItemStore::override(const QString &key) const
{
    return overrideObject(key).toVariantMap();
}

void ItemStore::setOverride(const QString &key, const QVariantMap &obj)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    if (!isItemKey(key)) {
        d->setError(u"Unknown item."_s);
        return;
    }
    const QStringList shortcutsBefore = d->shortcutsSnapshot();
    QString refusal;
    if (!d->storeOverride(key, d->cleanOverrideForWrite(key, QJsonObject::fromVariantMap(obj)), &refusal)) {
        d->setError(refusal);
        return;
    }
    d->afterOverridesChanged({key}, shortcutsBefore);
}

void ItemStore::setOverrideField(const QString &key, const QString &field, const QVariant &value)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    if (!isItemKey(key) || field.isEmpty()) {
        d->setError(u"Unknown item or setting."_s);
        return;
    }
    QJsonValue v = fromVariant(value);
    const bool envField = field.startsWith(QLatin1String("settings.env."));
    // undefined removes; null removes, except for one variable, where null means "unset".
    const bool remove = v.isUndefined() || (v.isNull() && !envField);
    QJsonObject o = d->overrides.value(key).toObject();
    if (field.startsWith(QLatin1String("settings."))) {
        QJsonObject settings = o.value(u"settings"_s).toObject();
        const QString name = field.mid(9);
        if (envField) {
            const QString var = name.mid(4);
            QJsonObject env = settings.value(u"env"_s).toObject();
            if (remove) {
                env.remove(var);
            } else {
                env.insert(var, v);
            }
            if (env.isEmpty()) {
                settings.remove(u"env"_s);
            } else {
                settings.insert(u"env"_s, env);
            }
        } else if (remove) {
            settings.remove(name);
        } else {
            settings.insert(name, v);
        }
        if (settings.isEmpty()) {
            o.remove(u"settings"_s);
        } else {
            o.insert(u"settings"_s, settings);
        }
    } else if (remove) {
        o.remove(field);
    } else {
        o.insert(field, v);
    }
    const QJsonObject clean = d->cleanOverrideForWrite(key, o);
    // The value passes the same sanitize as on read; an invalid value is refused, not stored.
    if (!remove) {
        bool survived = false;
        if (envField) {
            survived = clean.value(u"settings"_s).toObject().value(u"env"_s).toObject().contains(field.mid(13));
        } else if (field.startsWith(QLatin1String("settings."))) {
            survived = clean.value(u"settings"_s).toObject().contains(field.mid(9));
        } else {
            survived = clean.contains(field);
        }
        if (!survived) {
            d->setError(u"The value of %1 is not valid here."_s.arg(field));
            return;
        }
    }
    // Travelling fields of sync folders go to the sidecar entry.
    if (d->routeToSidecar(key, field, remove ? QJsonValue(QJsonValue::Undefined) : v)) {
        QJsonObject local = d->overrides.value(key).toObject();
        if (field.startsWith(QLatin1String("settings."))) {
            QJsonObject settings = local.value(u"settings"_s).toObject();
            if (envField) {
                QJsonObject env = settings.value(u"env"_s).toObject();
                env.remove(field.mid(13));
                env.isEmpty() ? settings.remove(u"env"_s) : (void)settings.insert(u"env"_s, env);
            } else {
                settings.remove(field.mid(9));
            }
            settings.isEmpty() ? local.remove(u"settings"_s) : (void)local.insert(u"settings"_s, settings);
        } else {
            local.remove(field);
        }
        const QStringList shortcutsBefore = d->shortcutsSnapshot();
        QString refusal;
        if (local != d->overrides.value(key).toObject() && d->storeOverride(key, d->cleanOverrideForWrite(key, local), &refusal)) {
            d->afterOverridesChanged({key}, shortcutsBefore);
        } else {
            Q_EMIT overridesChanged({key});
        }
        return;
    }
    const QStringList shortcutsBefore = d->shortcutsSnapshot();
    QString refusal;
    if (!d->storeOverride(key, clean, &refusal)) {
        d->setError(refusal);
        return;
    }
    d->afterOverridesChanged({key}, shortcutsBefore);
}

void ItemStore::setShortcuts(const QVariantMap &shortcuts)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    const QString field = u"shortcut"_s;
    QMap<QString, QString> wanted;
    for (auto it = shortcuts.constBegin(); it != shortcuts.constEnd(); ++it) {
        const QString shortcut = it.value().toString();
        if (!isItemKey(it.key()) || (!shortcut.isEmpty() && !sanitizeOverride(it.key(), {{field, shortcut}}).contains(field))) {
            d->setError(u"The value of %1 is not valid here."_s.arg(field)); // the others are still written
            continue;
        }
        wanted.insert(it.key(), shortcut);
    }
    // Every changed item, and any other holder of a new shortcut, first lets go of its own: a swap
    // is no duplicate (storeOverride).
    QStringList touched = wanted.keys();
    const QStringList taken = wanted.values();
    for (auto it = d->overrides.constBegin(); it != d->overrides.constEnd(); ++it) {
        const QString old = it.value().toObject().value(field).toString();
        if (!old.isEmpty() && !wanted.contains(it.key()) && taken.contains(old)) {
            touched.append(it.key());
        }
    }
    const QStringList shortcutsBefore = d->shortcutsSnapshot();
    const QJsonObject before = d->overrides;
    const auto store = [this, &field](const QString &key, const QString &shortcut) {
        QJsonObject o = d->overrides.value(key).toObject();
        shortcut.isEmpty() ? o.remove(field) : (void)o.insert(field, shortcut);
        QString refusal;
        if (!d->storeOverride(key, d->cleanOverrideForWrite(key, o), &refusal)) {
            d->setError(refusal);
        }
    };
    for (const QString &key : std::as_const(touched)) {
        store(key, QString());
    }
    for (auto it = wanted.cbegin(); it != wanted.cend(); ++it) {
        if (!it.value().isEmpty()) {
            store(it.key(), it.value());
        }
    }
    touched.removeIf([this, &before](const QString &key) {
        return d->overrides.value(key) == before.value(key);
    });
    if (!touched.isEmpty()) {
        d->afterOverridesChanged(touched, shortcutsBefore);
    }
}

/// pinned / hidden of many items: as setOverrideField per key, with one write and one overridesChanged.
/// The first refusal stays in errorText.
void ItemStore::Private::setFlag(const QStringList &keys, const QString &field, bool on)
{
    beginMutation();
    if (!canWrite()) {
        return;
    }
    const QStringList shortcutsBefore = shortcutsSnapshot();
    qsizetype totalBytes = serialise(overrides).toUtf8().size();
    QStringList changed;
    QString firstRefusal;
    bool stored = false;
    for (const QString &key : keys) {
        QString refusal;
        if (!isItemKey(key)) {
            refusal = u"Unknown item or setting."_s;
        } else {
            const QJsonValue v = on || sidecarItem(key).contains(field) ? QJsonValue(on) : QJsonValue(QJsonValue::Undefined);
            const bool routed = routeToSidecar(key, field, v); // then the field leaves the local override
            const QJsonObject old = overrides.value(key).toObject();
            QJsonObject o = old;
            routed || v.isUndefined() ? o.remove(field) : (void)o.insert(field, v);
            if (o != old) {
                if (storeOverride(key, cleanOverrideForWrite(key, o), &refusal, &totalBytes)) {
                    stored = true;
                }
            }
            if (routed || (o != old && refusal.isEmpty())) {
                changed.append(key);
            }
        }
        if (firstRefusal.isEmpty()) {
            firstRefusal = refusal;
        }
    }
    if (stored) {
        afterOverridesChanged(changed, shortcutsBefore);
    } else if (!changed.isEmpty()) {
        Q_EMIT q->overridesChanged(changed);
    }
    if (!firstRefusal.isEmpty()) {
        setError(firstRefusal);
    }
}

void ItemStore::setPinned(const QStringList &keys, bool pinned)
{
    d->setFlag(keys, u"pinned"_s, pinned);
}

void ItemStore::setHidden(const QStringList &keys, bool hidden)
{
    d->setFlag(keys, u"hidden"_s, hidden);
}

void ItemStore::setItemGroups(const QString &key, const QStringList &groupIds)
{
    const QSet<QString> ids = d->groupIds();
    QStringList kept;
    for (const QString &g : dedupe(groupIds)) {
        if (ids.contains(g)) {
            kept.append(g);
        }
    }
    setOverrideField(key, u"groups"_s, kept.isEmpty() ? QVariant() : QVariant(kept));
}

void ItemStore::setGroupMembership(const QStringList &keys, const QString &groupId, bool member)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    if (!d->groupIds().contains(groupId)) {
        d->setError(u"Unknown group."_s);
        return;
    }
    const QStringList shortcutsBefore = d->shortcutsSnapshot();
    QStringList changed;
    for (const QString &key : keys) {
        if (!isItemKey(key)) {
            continue;
        }
        QJsonObject o = d->overrides.value(key).toObject();
        QStringList groups = stringList(o.value(u"groups"_s)).value_or(QStringList());
        if (member == groups.contains(groupId)) {
            continue;
        }
        member ? groups.append(groupId) : (void)groups.removeAll(groupId);
        groups.isEmpty() ? o.remove(u"groups"_s) : (void)o.insert(u"groups"_s, toArray(groups));
        QString refusal;
        if (d->storeOverride(key, d->cleanOverrideForWrite(key, o), &refusal)) {
            changed.append(key);
        } else {
            d->setError(refusal);
        }
    }
    if (!changed.isEmpty()) {
        d->afterOverridesChanged(changed, shortcutsBefore);
    }
}

QString ItemStore::addGroup(const QString &name, const QString &icon)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return {};
    }
    const QString trimmed = name.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 100 || d->groups.size() >= kMaxGroups) {
        d->setError(u"A group needs a name of at most 100 characters, and there can be at most 100 groups."_s);
        return {};
    }
    for (const QJsonValue &g : std::as_const(d->groups)) {
        if (g.toObject().value(u"name"_s).toString().compare(trimmed, Qt::CaseInsensitive) == 0) {
            d->setError(u"A group named %1 already exists."_s.arg(trimmed));
            return {};
        }
    }
    const QString id = uniqueId(d->groupIds());
    d->groups.append(QJsonObject{{u"id"_s, id}, {u"name"_s, trimmed}, {u"icon"_s, icon.left(kMaxString)}});
    d->requestWrite(u"groups"_s);
    Q_EMIT groupsChanged();
    return id;
}

void ItemStore::renameGroup(const QString &id, const QString &name, const QString &icon)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    const QString trimmed = name.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 100) {
        d->setError(u"A group needs a name of at most 100 characters."_s);
        return;
    }
    int index = -1;
    for (int i = 0; i < d->groups.size(); ++i) {
        const QJsonObject g = d->groups.at(i).toObject();
        if (g.value(u"id"_s).toString() == id) {
            index = i;
        } else if (g.value(u"name"_s).toString().compare(trimmed, Qt::CaseInsensitive) == 0) {
            d->setError(u"A group named %1 already exists."_s.arg(trimmed));
            return;
        }
    }
    if (index < 0) {
        d->setError(u"Unknown group."_s);
        return;
    }
    d->groups.replace(index, QJsonObject{{u"id"_s, id}, {u"name"_s, trimmed}, {u"icon"_s, icon.left(kMaxString)}});
    d->requestWrite(u"groups"_s);
    Q_EMIT groupsChanged();
}

void ItemStore::removeGroup(const QString &id)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    bool found = false;
    for (int i = 0; i < d->groups.size(); ++i) {
        if (d->groups.at(i).toObject().value(u"id"_s).toString() == id) {
            d->groups.removeAt(i);
            found = true;
            break;
        }
    }
    if (!found) {
        return;
    }
    const QStringList shortcutsBefore = d->shortcutsSnapshot();
    QStringList changed;
    for (const QString &key : d->overrides.keys()) {
        QJsonObject o = d->overrides.value(key).toObject();
        QStringList groups = stringList(o.value(u"groups"_s)).value_or(QStringList());
        if (!groups.removeAll(id)) {
            continue;
        }
        groups.isEmpty() ? o.remove(u"groups"_s) : (void)o.insert(u"groups"_s, toArray(groups));
        QString refusal;
        if (d->storeOverride(key, o, &refusal)) {
            changed.append(key);
        }
    }
    d->requestWrite(u"groups"_s);
    Q_EMIT groupsChanged();
    if (!changed.isEmpty()) {
        d->afterOverridesChanged(changed, shortcutsBefore);
    }
    if (d->manualOrder.contains(u"group:"_s + id)) {
        d->manualOrder.remove(u"group:"_s + id);
        d->requestWrite(u"manualOrder"_s);
        Q_EMIT manualOrderChanged();
    }
}

void ItemStore::moveGroup(int from, int to)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    if (from < 0 || from >= d->groups.size() || to < 0 || to >= d->groups.size() || from == to) {
        return;
    }
    const QJsonValue g = d->groups.at(from);
    d->groups.removeAt(from);
    d->groups.insert(to, g);
    d->requestWrite(u"groups"_s);
    Q_EMIT groupsChanged();
}

QString ItemStore::addPreset(const QString &name, const QString &icon, const QVariantMap &settings)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return {};
    }
    const QString trimmed = name.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 100 || d->presets.size() >= kMaxPresets) {
        d->setError(u"A preset needs a name of at most 100 characters, and there can be at most 100 presets."_s);
        return {};
    }
    QStringList names;
    for (const QJsonValue &p : std::as_const(d->presets)) {
        names.append(p.toObject().value(u"name"_s).toString());
    }
    const QString id = uniqueId(d->presetIds());
    // A preset never holds root elevation: sanitize at the preset layer drops runAsRoot and friends.
    d->presets.append(QJsonObject{{u"id"_s, id},
                                  {u"name"_s, uniqueName(trimmed, names)},
                                  {u"icon"_s, icon.left(kMaxString)},
                                  {u"settings"_s, sanitizeLayer(QJsonObject::fromVariantMap(settings), Layer::Preset, "presets")}});
    d->requestWrite(u"presets"_s);
    Q_EMIT presetsChanged();
    return id;
}

void ItemStore::updatePreset(const QString &id, const QString &name, const QString &icon, const QVariantMap &settings)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    const QString trimmed = name.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 100) {
        d->setError(u"A preset needs a name of at most 100 characters."_s);
        return;
    }
    int index = -1;
    QStringList names;
    for (int i = 0; i < d->presets.size(); ++i) {
        const QJsonObject p = d->presets.at(i).toObject();
        if (p.value(u"id"_s).toString() == id) {
            index = i;
        } else {
            names.append(p.value(u"name"_s).toString());
        }
    }
    if (index < 0) {
        d->setError(u"Unknown preset."_s);
        return;
    }
    d->presets.replace(index,
                       QJsonObject{{u"id"_s, id},
                                   {u"name"_s, uniqueName(trimmed, names)},
                                   {u"icon"_s, icon.left(kMaxString)},
                                   {u"settings"_s, sanitizeLayer(QJsonObject::fromVariantMap(settings), Layer::Preset, "presets")}});
    d->requestWrite(u"presets"_s);
    Q_EMIT presetsChanged();
}

void ItemStore::removePreset(const QString &id)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    bool found = false;
    for (int i = 0; i < d->presets.size(); ++i) {
        if (d->presets.at(i).toObject().value(u"id"_s).toString() == id) {
            d->presets.removeAt(i);
            found = true;
            break;
        }
    }
    if (!found) {
        return;
    }
    const QStringList shortcutsBefore = d->shortcutsSnapshot();
    QStringList changed;
    for (const QString &key : d->overrides.keys()) {
        QJsonObject o = d->overrides.value(key).toObject();
        if (o.value(u"preset"_s).toString() != id) {
            continue;
        }
        o.remove(u"preset"_s);
        QString refusal;
        if (d->storeOverride(key, o, &refusal)) {
            changed.append(key);
        }
    }
    d->requestWrite(u"presets"_s);
    Q_EMIT presetsChanged();
    if (!changed.isEmpty()) {
        d->afterOverridesChanged(changed, shortcutsBefore);
    }
}

void ItemStore::applyPreset(const QStringList &keys, const QString &presetId)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    if (!presetId.isEmpty() && !d->presetIds().contains(presetId)) {
        d->setError(u"Unknown preset."_s);
        return;
    }
    const QStringList shortcutsBefore = d->shortcutsSnapshot();
    QStringList changed;
    for (const QString &key : keys) {
        if (!isItemKey(key) || isChainKey(key)) {
            continue; // chains have no preset
        }
        // Only the link is set: no value is copied, so editing the preset changes every linked item.
        QJsonObject o = d->overrides.value(key).toObject();
        if (o.value(u"preset"_s).toString() == presetId) {
            continue;
        }
        presetId.isEmpty() ? o.remove(u"preset"_s) : (void)o.insert(u"preset"_s, presetId);
        QString refusal;
        if (d->storeOverride(key, d->cleanOverrideForWrite(key, o), &refusal)) {
            changed.append(key);
        }
    }
    if (!changed.isEmpty()) {
        d->afterOverridesChanged(changed, shortcutsBefore);
    }
}

QString ItemStore::addChain(const QString &name, const QStringList &keys, const QString &mode, bool stopOnFailure)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return {};
    }
    if (d->chains.size() >= kMaxChains) {
        d->setError(u"There can be at most 200 chains."_s);
        return {};
    }
    QJsonArray steps;
    for (const QString &key : keys) {
        if (isChainKey(key) || key.startsWith(QLatin1String("chain:"))) {
            d->setError(u"A chain cannot contain another chain."_s);
            return {};
        }
        steps.append(QJsonObject{{u"key"_s, key}});
    }
    QSet<QString> taken;
    for (const QJsonValue &c : std::as_const(d->chains)) {
        taken.insert(c.toObject().value(u"id"_s).toString());
    }
    const QString id = uniqueId(taken);
    const std::optional<QJsonObject> chain = sanitizeChain(
        QJsonObject{{u"name"_s, name.trimmed()}, {u"steps"_s, steps}, {u"mode"_s, mode}, {u"stopOnFailure"_s, stopOnFailure}, {u"window"_s, u"background"_s}}, id);
    if (!chain || chain->value(u"steps"_s).toArray().size() != steps.size()) {
        d->setError(u"A chain needs a name of at most 200 characters and 1 to 64 items."_s);
        return {};
    }
    d->chains.append(*chain);
    d->requestWrite(u"chains"_s);
    Q_EMIT chainsChanged();
    return id;
}

void ItemStore::updateChain(const QString &id, const QVariantMap &chain)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    int index = -1;
    for (int i = 0; i < d->chains.size(); ++i) {
        if (d->chains.at(i).toObject().value(u"id"_s).toString() == id) {
            index = i;
        }
    }
    if (index < 0) {
        d->setError(u"Unknown chain."_s);
        return;
    }
    const std::optional<QJsonObject> clean = sanitizeChain(QJsonObject::fromVariantMap(chain), id);
    if (!clean) {
        d->setError(u"A chain needs a name of at most 200 characters and 1 to 64 items."_s);
        return;
    }
    if (d->chains.at(index).toObject() == *clean) {
        return;
    }
    d->chains.replace(index, *clean);
    d->requestWrite(u"chains"_s);
    Q_EMIT chainsChanged();
}

void ItemStore::removeChain(const QString &id)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    bool found = false;
    for (int i = 0; i < d->chains.size(); ++i) {
        if (d->chains.at(i).toObject().value(u"id"_s).toString() == id) {
            d->chains.removeAt(i);
            found = true;
            break;
        }
    }
    if (!found) {
        return;
    }
    d->requestWrite(u"chains"_s);
    Q_EMIT chainsChanged();
    const QString key = u"chain:"_s + id;
    if (d->overrides.contains(key)) {
        const QStringList shortcutsBefore = d->shortcutsSnapshot();
        QString refusal;
        d->storeOverride(key, {}, &refusal);
        d->afterOverridesChanged({key}, shortcutsBefore);
    }
}

void ItemStore::setManualOrder(const QString &tabId, const QStringList &keys)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    if (tabId.isEmpty() || tabId.size() > 256) {
        return;
    }
    QStringList clean;
    for (const QString &key : dedupe(keys)) {
        if (isItemKey(key)) {
            clean.append(key);
        }
    }
    if (clean.size() > kMaxOrderKeys) {
        d->setError(u"The order of a tab can hold at most 5000 items."_s);
        return;
    }
    const QJsonValue next = clean.isEmpty() ? QJsonValue() : QJsonValue(toArray(clean));
    if (d->manualOrder.value(tabId) == next) {
        return;
    }
    clean.isEmpty() ? d->manualOrder.remove(tabId) : (void)d->manualOrder.insert(tabId, next);
    d->requestWrite(u"manualOrder"_s);
    Q_EMIT manualOrderChanged();
}

void ItemStore::addExtraFiles(const QStringList &paths)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    QSet<QString> canonicals;
    for (const QString &p : std::as_const(d->extraFiles)) {
        const QString c = QFileInfo(p).canonicalFilePath();
        canonicals.insert(c.isEmpty() ? QDir::cleanPath(p) : c);
    }
    QStringList next = d->extraFiles;
    for (const QString &raw : paths) {
        if (!isAbsolutePath(raw)) {
            continue;
        }
        const QString path = QDir::cleanPath(raw);
        const QString c = QFileInfo(path).canonicalFilePath();
        const QString canonical = c.isEmpty() ? path : c;
        if (canonicals.contains(canonical)) {
            continue; // duplicates (same canonical path) are removed on write
        }
        canonicals.insert(canonical);
        next.append(path);
    }
    if (next.size() > kMaxExtraFiles) {
        d->setError(u"At most 1000 files can be added one by one."_s);
        return;
    }
    if (next == d->extraFiles) {
        return;
    }
    d->extraFiles = next;
    d->requestWrite(u"extraFiles"_s);
    Q_EMIT extraFilesChanged();
}

void ItemStore::removeExtraFile(const QString &path)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    const QString canonical = QFileInfo(path).canonicalFilePath();
    QStringList next;
    for (const QString &p : std::as_const(d->extraFiles)) {
        const bool same = p == path || (!canonical.isEmpty() && QFileInfo(p).canonicalFilePath() == canonical);
        if (!same) {
            next.append(p);
        }
    }
    if (next == d->extraFiles) {
        return;
    }
    d->extraFiles = next;
    d->requestWrite(u"extraFiles"_s);
    Q_EMIT extraFilesChanged();
}

void ItemStore::importSidecar(const QString &folderId, bool replaceExisting)
{
    d->beginMutation();
    if (!d->canWrite()) {
        return;
    }
    QString root;
    for (const QJsonValue &v : std::as_const(d->folders)) {
        if (v.toObject().value(u"id"_s).toString() == folderId) {
            root = v.toObject().value(u"path"_s).toString();
        }
    }
    if (root.isEmpty()) {
        d->setError(u"Unknown folder."_s);
        return;
    }
    QPointer<ItemStore> guard(this);
    auto future = QtConcurrent::run(SLB::workerPool(), [root] {
        return readSidecarJob(root);
    });
    future.then(this, [this, guard, folderId, root, replaceExisting](const SidecarRead &read) {
        if (!guard || !d->canWrite()) {
            return;
        }
        const QString file = QDir::cleanPath(root) + QLatin1Char('/') + Sidecar::kFileName;
        if (!read.result.trustIssues.isEmpty() || (read.foreign && !(d->trust && d->trust->sidecarTrusted(folderId, file, read.foreignOwner)))) {
            d->setError(u"The folder settings file is not trusted, so it was not imported."_s);
            return;
        }
        if (!read.result.doc) {
            d->setError(read.result.state == QLatin1String("none") ? u"This folder has no settings file."_s
                                                                   : u"The folder settings file cannot be read: %1"_s.arg(read.result.message));
            return;
        }
        const QJsonObject items = read.result.doc->value(u"items"_s).toObject();
        const QHash<QString, QString> rel = d->byRel.value(folderId);
        const QStringList shortcutsBefore = d->shortcutsSnapshot();
        QStringList changed;
        for (auto it = items.constBegin(); it != items.constEnd(); ++it) {
            const QString key = rel.value(it.key());
            if (key.isEmpty()) {
                continue;
            }
            // Filter + path conversion + sanitize for the sidecar layer: never root, never local-only fields.
            const QJsonObject imported = Sidecar::importOverride(it.value().toObject(), root);
            QJsonObject o = d->overrides.value(key).toObject();
            for (auto f = imported.constBegin(); f != imported.constEnd(); ++f) {
                if (f.key() == QLatin1String("settings")) {
                    QJsonObject settings = o.value(u"settings"_s).toObject();
                    const QJsonObject add = f.value().toObject();
                    for (auto s = add.constBegin(); s != add.constEnd(); ++s) {
                        if (s.key() == QLatin1String("env")) {
                            QJsonObject env = settings.value(u"env"_s).toObject();
                            const QJsonObject addEnv = s.value().toObject();
                            for (auto e = addEnv.constBegin(); e != addEnv.constEnd(); ++e) {
                                if (replaceExisting || !env.contains(e.key())) {
                                    env.insert(e.key(), e.value());
                                }
                            }
                            settings.insert(u"env"_s, env);
                        } else if (replaceExisting || !settings.contains(s.key())) {
                            settings.insert(s.key(), s.value());
                        }
                    }
                    o.insert(u"settings"_s, settings);
                } else if (replaceExisting || !o.contains(f.key())) {
                    o.insert(f.key(), f.value());
                }
            }
            const QJsonObject clean = d->cleanOverrideForWrite(key, o);
            if (clean == d->overrides.value(key).toObject()) {
                continue;
            }
            QString refusal;
            if (d->storeOverride(key, clean, &refusal)) {
                changed.append(key);
            } else {
                d->setError(refusal);
            }
        }
        if (!changed.isEmpty()) {
            d->afterOverridesChanged(changed, shortcutsBefore);
        }
    });
}

void ItemStore::exportSidecar(const QString &folderId)
{
    d->beginMutation();
    QString root;
    QString mode;
    for (const QJsonValue &v : std::as_const(d->folders)) {
        if (v.toObject().value(u"id"_s).toString() == folderId) {
            root = v.toObject().value(u"path"_s).toString();
            mode = v.toObject().value(u"sidecar"_s).toString();
        }
    }
    if (root.isEmpty()) {
        d->setError(u"Unknown folder."_s);
        return;
    }
    const auto known = d->sidecars.constFind(folderId);
    if (known != d->sidecars.constEnd()) {
        static const QStringList refused = {u"untrusted"_s, u"newer"_s, u"unsupported"_s};
        if (refused.contains(known->state) || known->foreignTrusted) {
            d->setError(known->foreignTrusted ? u"This file belongs to another user."_s : u"The folder settings file cannot be written (%1)."_s.arg(known->state));
            return;
        }
    }
    // Every travelling field of every item with an override; absent ones are removed. In the modes
    // "read" and "sync" the item also uses the fields of the file (a sync folder keeps its travelling
    // fields only there), so nothing is removed: the local fields are laid over them.
    const bool replace = mode != QLatin1String("read") && mode != QLatin1String("sync");
    QStringList travellingSettings;
    for (const Settings::FieldSpec &f : Settings::schema()) {
        if (f.sidecarAllowed) {
            travellingSettings.append(f.name);
        }
    }
    QList<Sidecar::FieldChange> changes;
    const QHash<QString, QString> rel = d->byRel.value(folderId);
    for (auto it = rel.constBegin(); it != rel.constEnd(); ++it) {
        if (!d->overrides.contains(it.value())) {
            continue;
        }
        const QJsonObject exported = Sidecar::exportOverride(d->overrides.value(it.value()).toObject(), root);
        QStringList topLevel = travellingTopLevel();
        topLevel.append(u"rootSuggested"_s);
        for (const QString &field : std::as_const(topLevel)) {
            if (!replace && !exported.contains(field)) {
                continue;
            }
            changes.append(Sidecar::FieldChange{it.key(), field, exported.contains(field) ? std::optional<QJsonValue>(exported.value(field)) : std::nullopt});
        }
        const QJsonObject settings = exported.value(u"settings"_s).toObject();
        for (const QString &field : std::as_const(travellingSettings)) {
            if (!replace && field == QLatin1String("env")) { // layers merge it per variable
                const QJsonObject env = settings.value(field).toObject();
                for (auto e = env.constBegin(); e != env.constEnd(); ++e) {
                    changes.append(Sidecar::FieldChange{it.key(), u"settings.env."_s + e.key(), e.value()});
                }
                continue;
            }
            if (!replace && !settings.contains(field)) {
                continue;
            }
            changes.append(Sidecar::FieldChange{it.key(), u"settings."_s + field,
                                                settings.contains(field) ? std::optional<QJsonValue>(settings.value(field)) : std::nullopt});
        }
    }
    QPointer<ItemStore> guard(this);
    auto future = QtConcurrent::run(SLB::workerPool(), [root, changes] {
        return writeSidecarJob(root, changes);
    });
    future.then(this, [this, guard, folderId](const QString &error) {
        if (!guard) {
            return;
        }
        if (!error.isEmpty()) {
            d->setError(u"Export failed: %1"_s.arg(error));
        }
        d->readSidecars({folderId});
    });
}

QVariantMap ItemStore::layersFor(const QString &key) const
{
    return {{u"global"_s, globalLayer().toVariantMap()},
            {u"preset"_s, presetLayer(key).toVariantMap()},
            {u"sidecar"_s, sidecarLayer(key).toVariantMap()},
            {u"item"_s, itemLayer(key).toVariantMap()}};
}

QVariantMap ItemStore::sidecarEntry(const QString &key) const
{
    const QJsonObject entry = d->sidecarItem(key);
    if (entry.isEmpty()) {
        return {};
    }
    return Sidecar::importOverride(entry, d->sidecars.value(d->located.value(key).first).root).toVariantMap();
}

bool ItemStore::sidecarSuggestsRoot(const QString &key) const
{
    return d->sidecarItem(key).value(u"rootSuggested"_s).toBool();
}

void ItemStore::removeOverrides(const QStringList &keys)
{
    d->dropItems(keys, false);
}

void ItemStore::forgetItems(const QStringList &keys)
{
    d->dropItems(keys, true);
}

void ItemStore::acceptNewerConfig()
{
    if (!d->readOnly) {
        return;
    }
    for (const QString &key : entryKeys()) {
        const QString raw = d->lastInput.value(key);
        if (!raw.trimmed().isEmpty()) {
            d->backup(key, raw, u"v"_s + QString::number(d->schemaVersion));
        }
    }
    d->readOnly = false;
    d->setError(QString());
    for (const QString &key : entryKeys()) {
        d->requestWrite(key);
    }
    d->schemaVersion = ConfigMigration::kCurrent;
    Q_EMIT schemaVersionWriteRequested(ConfigMigration::kCurrent);
    Q_EMIT schemaVersionChanged();
    Q_EMIT readOnlyChanged();
}

void ItemStore::refresh()
{
    d->readSidecars();
}
}
