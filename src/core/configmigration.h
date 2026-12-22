// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigMigration — pure migration of the JSON configuration entries between schema versions.
// ItemStore calls migrate(old, entries) for 0 < schemaVersion < kCurrent after backing up every
// non-empty entry.
//
// migrate() runs the steps old→old+1→…→kCurrent; each step is a function over the whole set of
// parsed entries (keyed by entry name: "folders", "itemOverrides", …), so data can move between
// entries. Each step accepts its own output (idempotent): a crash before schemaVersion is written
// runs it again. A field removed by a step is logged in *log, never dropped silently. Returns
// false (entries unchanged) for an unknown or newer `from`.

#pragma once

#include <QHash>
#include <QJsonValue>
#include <QString>
#include <QStringList>

namespace SLB::ConfigMigration
{
inline constexpr int kCurrent = 2; // 2: elevationMethod "sudo-nopasswd"
using Entries = QHash<QString, QJsonValue>;
bool migrate(int from, Entries &entries, QStringList *log);
}
