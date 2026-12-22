// SPDX-License-Identifier: GPL-2.0-or-later
//
// See configmigration.h. Migration of the JSON configuration entries between schema versions.
//
// kSteps[n] migrates version n+1 → n+2 and is a function over the whole set of parsed entries,
// so a step can move data between entries. Version 1 is the first schema. The rules every step must
// follow are checked by the loop below and by tst_configmigration:
//  * a step accepts its own output (idempotent): a crash before schemaVersion is written runs it
//    again on the migrated data;
//  * a field a step removes is reported in *log (the backup file keeps it), never dropped silently.
// `from` below 1 (0 = never written, handled by ItemStore without migration) or above kCurrent
// returns false and leaves the entries untouched.
//
// Steps:
//  1 → 2  elevationMethod gains the value "sudo-nopasswd". Nothing to convert: the step
//         exists so that a version-1 build sees schemaVersion 2 and turns read-only instead of
//         sanitizing the new value away when it writes runDefaults, presets or itemOverrides back.

#include "configmigration.h"

#include <functional>
#include <vector>

#include "slbglobal.h"

using namespace Qt::StringLiterals;

namespace SLB::ConfigMigration
{
namespace
{
using Step = std::function<void(Entries &entries, QStringList *log)>;

/// kSteps[i] migrates version i + 1 to i + 2.
const std::vector<Step> &steps()
{
    static const std::vector<Step> table = {
        [](Entries &, QStringList *) {
            // 1 → 2: a pure addition (elevationMethod "sudo-nopasswd"), no data changes
        },
    };
    return table;
}

static_assert(kCurrent >= 1, "schema versions start at 1");
}

bool migrate(int from, Entries &entries, QStringList *log)
{
    if (from < 1 || from > kCurrent) {
        if (log) {
            log->append(u"migration from schema version %1 is not possible (current %2)"_s.arg(from).arg(kCurrent));
        }
        return false;
    }
    if (int(steps().size()) != kCurrent - 1) {
        qCWarning(SLB_LOG) << "config migration: step table does not match kCurrent" << kCurrent;
        return false;
    }
    Entries work = entries;
    for (int v = from; v < kCurrent; ++v) {
        steps().at(size_t(v - 1))(work, log);
        if (log) {
            log->append(u"migrated configuration from schema version %1 to %2"_s.arg(v).arg(v + 1));
        }
    }
    entries = work;
    return true;
}
}
