// SPDX-License-Identifier: GPL-2.0-or-later
//
// CommandBuilder — LaunchInput + BuildContext → LaunchPlan. Pure: it never touches the file system,
// D-Bus or the clock (it reads ctx.nowUtc). Pipeline: short cuts (Type=Link → OpenUrl) →
// preconditions → ProgramResolver → EnvBuilder → mode wrapper (xvfb-run, stdbuf) → unit / elevation
// / terminal assembly by (runMode, runAsRoot) → bookkeeping. Invalid plans carry an "E.." code.
//
//  * buildElevated: one ElevatedRequest for one helper session (one item, or a batch of root
//    items). The helper command line is built by helperArgs; the elevator argv and environment
//    depend on the method. tty=true only with exactly one item. socketPath =
//    Paths::socketPath(rand): rand = ctx.runId for single launches (build()), a fresh
//    UnitNames::newRunId() per batch.
//  * buildChain: a sequential chain without root steps.
//  * terminalHold mapping: close → never, keep → always, keepOnError → onerror (the `hold` file and
//    the helper's --hold).
//  * shellQuoteJoin = KShell::joinArgs, except that a word with a control character is
//    single-quoted with every byte kept (KShell::quoteArg drops them); runOptions = the systemd-run
//    options of a UnitSpec.

#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

#include "itemtypes.h"
#include "launchplan.h"

namespace SLB::CommandBuilder
{
LaunchPlan build(const LaunchInput &in, const BuildContext &ctx); // single item
/// Root items (one or many) for one helper session. tty=true only with exactly one item. socketPath =
/// Paths::socketPath(rand): rand = ctx.runId for single launches (build()), a fresh UnitNames::newRunId() per batch.
ElevatedRequest buildElevated(const QList<LaunchInput> &items, const QList<QString> &runIds, const BuildContext &ctx, const QString &method, bool tty,
                              const QString &socketPath);
/// The adopt / unadopt session: elevator prefix (never a terminal) + HELPER +
/// "--proto 1 --method <method> --channel <socketPath>" + "--adopt <src> <name>" or "--unadopt <name>".
/// No items. method "sudo" (needs a terminal) or an unknown method → empty elevatorArgv (refused).
ElevatedRequest buildAdopt(const QString &src, const QString &name, const BuildContext &ctx, const QString &method, const QString &socketPath,
                           bool unadopt = false);
/// The same, with "--sha256 <expectSha256>" after "--adopt <src> <name>" when expectSha256 is set: the helper copies only that
/// content. Not used by unadopt.
ElevatedRequest buildAdopt(const QString &src, const QString &name, const QString &expectSha256, const BuildContext &ctx, const QString &method,
                           const QString &socketPath, bool unadopt = false);
/// An approval session: elevator prefix (pkexec, run0 or kdesu: a method that asks for a
/// password; sudo and sudo-nopasswd → empty elevatorArgv) + HELPER (never the passwordless copy) +
/// "--approve <key> --proto 1 --method M --channel S [--terminal] --cwd <item.cwd> [--env <NAME=value>]…
/// [--limit <key>=<value>]… [--adopt <src> <name> [--sha256 <hex>]]" + "--item 0 …" of `item` (its pin
/// dropped): --approve first (polkit's own action and message), and what the approval records on the
/// command line the password dialog shows. Empty without an absolute item.cwd. With adopt,
/// item.argv[itemArgIndex] must be the copy's path. req.items = {item}, req.approveKey = key.
struct ApproveOptions {
    QString key; // the item key, stored with the approval
    bool terminal = false; // the item runs in a terminal
    QString adoptSource, adoptName, adoptSha256; // the protected copy made in the same session (optional)
};
ElevatedRequest buildApprove(const RootItemSpec &item, const ApproveOptions &options, const BuildContext &ctx, const QString &method, const QString &socketPath);
/// The limits an approval records, as the helper's approvalLimits words in its fixed order
/// ("nice=5", "ioclass=2", "ioprio=4", "cpuquota=50", "memorymax=…", "memoryhigh=…", "cpuweight=…"):
/// the --limit words of buildApprove and what the widget compares before a passwordless start.
QStringList approvalLimitWords(const RootItemSpec &item);
LaunchPlan buildChain(const ChainDef &chain, const QList<LaunchInput> &steps, const BuildContext &ctx); // sequential, no root steps
QByteArray shellQuoteJoin(const QStringList &argv); // lossless KShell::joinArgs (control characters kept)
enum class CliStyle { Pty, Wait };
/// UnitSpec → systemd-run options (everything between SYSRUN and "--").
QStringList runOptions(const UnitSpec &spec, CliStyle style);
/// The helper words after HELPER, in exactly this form: --proto 1 --method <method> --channel <socketPath>
/// [--tty --hold <hold>] then per item --item <I> <FLAGS> <ARGIDX> <N> <argv…>. hold ∈ never|always|onerror.
QStringList helperArgs(const QList<RootItemSpec> &items, const QString &method, const QString &socketPath, bool tty, const QString &hold);
}
