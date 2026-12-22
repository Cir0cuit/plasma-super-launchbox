// SPDX-License-Identifier: GPL-2.0-or-later
//
// ChainScript — renders chain.sh, the POSIX sh driver of a sequential chain run. Pure.
// Every generated word goes through KShell::quoteArg. The script starts each step as its own
// transient unit, writes `steps` lines ("<k> <rc> [start end]") into the run directory, honours
// `stop` (no further step) and stops at the first failure when the chain says so, exiting with the
// failing step's code.

#pragma once

#include <QByteArray>
#include <QList>

#include "itemtypes.h"
#include "launchplan.h"

namespace SLB::ChainScript
{
QByteArray render(const ChainDef &chain, const QList<LaunchPlan> &steps, const BuildContext &ctx, bool inTerminal);
}
