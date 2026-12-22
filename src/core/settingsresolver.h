// SPDX-License-Identifier: GPL-2.0-or-later
//
// Settings — the pure run-settings resolver.
//
// Layers, lowest first: builtin ⊕ global ⊕ preset ⊕ sidecar ⊕ item ⊕ adhoc. Each layer is sanitized
// for its own permissions before the merge (a sidecar can never set runAsRoot, elevationMethod,
// rootDisplay or allowDangerousEnv); "env" merges per variable (null = unset), lists replace. Then
// "auto" values are resolved and the coercions applied, each noted as an "N.." code in
// EffectiveSettings::notes.
//
// Pure: no clock, no PATH lookups, no files — tools come from the ToolSnapshot argument.
//
// This header also owns the built-in extension table (builtinFileKinds, as a fileKinds object) and
// its merge with the sparse config entry (kindConfigFrom), used by FileClassifier,
// ItemStore::kindConfig() and RunOptions.builtinExtensions.

#pragma once

#include <QHash>
#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QString>
#include <QStringList>

#include "fileclassifier.h"
#include "itemtypes.h"
#include "settingstypes.h"
#include "toolinfo.h"

namespace SLB::Settings
{
struct FieldSpec {
    QString name;
    QString type; // "string" | "bool" | "int" | "stringlist" | "envmap"
    QJsonValue builtin;
    QStringList allowed;
    int min = 0, max = 0;
    bool globalAllowed = true, presetAllowed = true, itemAllowed = true, adhocAllowed = false;
    bool sidecarAllowed = true;
    QString pattern;
    int maxLength = 4096;
};

struct Layers {
    QJsonObject global, preset, sidecar, item, adhoc;
    /// The user's row of the extension table for the item (extensionRow()), below every layer; empty = the built-in rules.
    QJsonObject extension = {};
};

const QList<FieldSpec> &schema();
QJsonObject builtinDefaults();
/// Drops unknown keys, wrong types, out-of-range values and fields not allowed in `layer`; reports each drop.
QJsonObject sanitize(const QJsonObject &layer, Layer which, QStringList *dropped = nullptr);
/// builtin ⊕ global ⊕ preset ⊕ item ⊕ adhoc (each sanitized), "auto" resolution, then coercion.
EffectiveSettings resolve(const QJsonObject &global, const QJsonObject &preset, const QJsonObject &item, const QJsonObject &adhoc, const ItemInfo &info,
                          const ToolSnapshot &tools);
/// Same layers without the item (and adhoc) layer: what an item would inherit.
EffectiveSettings inherited(const QJsonObject &global, const QJsonObject &preset, const ItemInfo &info, const ToolSnapshot &tools);
Validity validity(const EffectiveSettings &eff, const ItemInfo &info, const ToolSnapshot &tools);
QJsonObject toJson(const EffectiveSettings &eff); // full object, all fields
/// Merge rule for one key: later layer replaces; "env" merges per variable (null = unset); lists replace.
QJsonObject mergeLayers(const QList<QJsonObject> &lowToHigh);
// The layer-aware forms (the 4-object resolve == resolve({global, preset, {}, item, adhoc}, …))
EffectiveSettings resolve(const Layers &layers, const ItemInfo &info, const ToolSnapshot &tools);
EffectiveSettings inherited(const Layers &layers, const ItemInfo &info, const ToolSnapshot &tools); // ignores item + adhoc
QHash<QString, Layer> provenance(const Layers &layers); // field → layer that set it; "env.<NAME>" per variable; absent = Builtin
/// The digest input object (what TrustStore keeps as `command`, so S38 can list changed fields).
/// desktopArgv: the Exec argv of a Desktop item without user URLs; when empty for kind Desktop it is read
/// with DesktopEntry::execArgv(canonicalPath, {}, desktopAction) — the resolver's only file read.
QJsonObject rootCommandInput(const EffectiveSettings &eff, const ItemInfo &info, const QString &desktopAction, const QStringList &desktopArgv = {});
/// sha256 of compactJson(rootCommandInput(…)).
QString rootCommandDigest(const EffectiveSettings &eff, const ItemInfo &info, const QString &desktopAction, const QStringList &desktopArgv = {});
// The built-in extension table and its merge with the config entry (settingsresolver.h includes fileclassifier.h for KindConfig)
QJsonObject builtinFileKinds();
KindConfig kindConfigFrom(const QJsonObject &fileKinds);
/// The row of the extension table that decides how `info` runs (Layers::extension): empty when it is an unchanged
/// built-in row, which the resolver and ProgramResolver apply themselves. For .sh the program is shNoShebang's
/// shell ("bash" only when installed), unless the user's row names another program.
QJsonObject extensionRow(const ItemInfo &info, const KindConfig &cfg, const ToolSnapshot &tools);
}
