// SPDX-License-Identifier: GPL-2.0-or-later
//
// ProgramResolver — item kind × runner → the program argv and the runner's environment. Pure:
// argv[0] is made absolute through the PATH of the given base environment, never through the
// process's own PATH; nothing is started or read from disk.
//
// Result.itemArgIndex is the index of the item file in argv (0 direct, 1 for "interpreter
// script"); setEnv/unsetEnv carry runner variables (WINEPREFIX, VIRTUAL_ENV, …); error/errorArgs
// an "E.." code when the combination cannot run; notes the coercion notes it applied.
// The only place where "sh -c" may appear is the custom runner (see test/cmake/check_forbidden.cmake).

#pragma once

#include <QProcessEnvironment>
#include <QString>
#include <QStringList>

#include "launchplan.h"
#include "toolinfo.h"

namespace SLB::ProgramResolver
{
struct Result {
    QStringList argv;
    int itemArgIndex = 0;
    QStringList setEnv;
    QStringList unsetEnv;
    QString workDirDefault;
    QString runner;
    QString error;
    QStringList errorArgs;
    QStringList notes;
};

/// Kind × runner → argv (argv[0] absolute via the base env PATH) + runner env (WINEPREFIX, VIRTUAL_ENV, …).
Result resolve(const LaunchInput &in, const ToolSnapshot &tools, const QProcessEnvironment &baseEnv, const QString &homeDir);
}
