// SPDX-License-Identifier: GPL-2.0-or-later
//
// EnvBuilder — the environment of one run. Pure.
//
// base (inheritEnv ? the plasmashell environment minus dropList() : a minimal set) + runner
// environment + settings.env (null = unset) + the run mode's environment (headless unsets the
// display variables; Xvfb; output buffering) + the activation token. forRoot applies the root
// rules of envfilter.h on the user side as well.

#pragma once

#include <QProcessEnvironment>
#include <QString>
#include <QStringList>

#include "programresolver.h"
#include "settingstypes.h"

namespace SLB::EnvBuilder
{
struct Result {
    QStringList set; // "NAME=value"
    QStringList unset; // names
};

/// Base (inheritEnv ? baseEnv minus the drop list : minimal set) + runner env + settings.env + mode env.
Result build(const EffectiveSettings &s, const ProgramResolver::Result &prog, const QProcessEnvironment &baseEnv, const QString &activationToken,
             bool forRoot);
QStringList dropList(); // names never passed on
}
