// SPDX-License-Identifier: GPL-2.0-or-later
//
// See loginunit.h. Renders the unit file from the plan CommandBuilder builds for the same input
// with the run id "login" and a fixed clock (so the bytes depend on neither ctx.runId nor
// ctx.nowUtc): program argv, working directory, environment (only what differs from the session),
// limits and output come from that plan; Restart= from Options.
//
// Quoting: ExecStart=/ExecStartPre= words through quoteExecArg (C escapes for control characters,
// %% and $$; the program path itself keeps a single $, because systemd replaces $$ only in the
// arguments), Environment= through quoteEnvAssignment, WorkingDirectory= and the append: path raw
// with only % doubled (systemd does not unquote them); a control character or a leading/trailing
// space in such a path gives E18. A backslash at the end of a line would join the next directive to
// it: a working folder that ends in one gets a "/" after it. An Environment=/UnsetEnvironment=
// entry with an invalid name or a control character other than TAB in its value (CommandBuilder
// refuses those with E15, for item and runner values alike) gives E15 here too, so no value can add
// a directive line. Description= and the first comment line get control characters and a backslash
// at the end replaced by a space and % doubled.
//
// Terminal mode: ExecStart= is the terminal argv with cmd = {slb-run, loginDir}, the unit
// file has no Environment=, UnsetEnvironment=, limit or Restart= lines, and loginDirFiles carry
// launch.sh, hold, holdaction and the msg.* files of Terminals::holdMessageFiles(). A terminal
// that is not installed makes the item a background login unit (as N16 does for runs).
//
// renderChain: chain.sh in loginDir with step instances login-s<k>; ExecStart=<sh>
// <loginDir>/chain.sh, or the terminal form for chains whose window is a terminal.

#include "loginunit.h"

#include <QTimeZone>

#include "commandbuilder.h"
#include "slbglobal.h"
#include "terminals.h"
#include "unitnames.h"

namespace SLB::LoginUnit
{
namespace
{
const QString kLogin = QStringLiteral("login");

BuildContext loginContext(const BuildContext &ctx)
{
    BuildContext c = ctx;
    c.runId = kLogin;
    c.nowUtc = QDateTime::fromMSecsSinceEpoch(0, QTimeZone::UTC);
    c.activationToken.clear();
    c.batchId.clear();
    c.chainId.clear();
    return c;
}

/// One valid Environment= / UnsetEnvironment= entry: a name of [A-Za-z_][A-Za-z0-9_]* and a value
/// without control characters other than TAB. CommandBuilder refuses other entries with E15
/// already; this check keeps the file one line per directive even if a plan slipped through
/// (quoteEnvAssignment does not escape line breaks).
bool safeEnvName(const QString &name)
{
    if (name.isEmpty() || name.at(0).isDigit()) {
        return false;
    }
    for (const QChar c : name) {
        if (!(c == QLatin1Char('_') || (c >= QLatin1Char('A') && c <= QLatin1Char('Z')) || (c >= QLatin1Char('a') && c <= QLatin1Char('z'))
              || (c >= QLatin1Char('0') && c <= QLatin1Char('9')))) {
            return false;
        }
    }
    return true;
}

bool safeEnvValue(const QString &value)
{
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if ((u < 0x20 && u != 0x09) || u == 0x7F) {
            return false;
        }
    }
    return true;
}

/// Description= and the comment line: control characters → space, % → %%, backslashes at the end
/// (systemd's line continuation) → space.
QString cleanText(const QString &text)
{
    QString out;
    out.reserve(text.size());
    for (const QChar c : text) {
        const ushort u = c.unicode();
        if (u < 0x20 || (u >= 0x7F && u <= 0x9F)) {
            out += QLatin1Char(' ');
        } else if (c == QLatin1Char('%')) {
            out += QStringLiteral("%%");
        } else {
            out += c;
        }
    }
    for (qsizetype i = out.size() - 1; i >= 0 && (out.at(i) == QLatin1Char('\\') || out.at(i).isSpace()); --i) {
        out[i] = QLatin1Char(' ');
    }
    return out;
}

/// WorkingDirectory= and append: paths: raw, % doubled; nullopt when not writable safely.
std::optional<QString> rawPath(const QString &path)
{
    if (path.isEmpty() || path.front().isSpace() || path.back().isSpace() || path.back() == QLatin1Char('\\')) {
        return std::nullopt;
    }
    for (const QChar c : path) {
        const ushort u = c.unicode();
        if (u < 0x20 || u == 0x7F) {
            return std::nullopt;
        }
    }
    QString out = path;
    out.replace(QLatin1Char('%'), QStringLiteral("%%"));
    return out;
}

/// The first word of ExecStart= / ExecStartPre=: as quoteExecArg, but with a single $. systemd
/// expands variables and $$ only in the arguments, never in the path of the program.
QString quoteProgram(const QString &program)
{
    return quoteExecArg(program).replace(QStringLiteral("$$"), QStringLiteral("$"));
}

QString execLine(const QStringList &argv)
{
    QStringList words;
    for (const QString &a : argv) {
        words << (words.isEmpty() ? quoteProgram(a) : quoteExecArg(a));
    }
    return words.join(QLatin1Char(' '));
}

struct Body {
    QString execStart;
    QString workDir;
    QStringList env, unset;
    QString output; // "append:<path>" | "journal" | "null"
    UnitSpec limits;
    bool terminal = false;
};

Rendered fileFor(const QString &unitName, const QString &header, const QString &name, const Body &b, const Options &opt, const BuildContext &ctx,
                 const QString &iid)
{
    Rendered r;
    r.unitName = unitName;
    const auto wd = rawPath(b.workDir.endsWith(QLatin1Char('\\')) ? b.workDir + QLatin1Char('/') : b.workDir);
    if (!wd) {
        r.error = QStringLiteral("E18");
        return r;
    }
    QString out;
    if (b.output.startsWith(QLatin1String("append:"))) {
        const auto path = rawPath(b.output.mid(7));
        if (!path) {
            r.error = QStringLiteral("E18");
            return r;
        }
        out = QStringLiteral("append:") + *path;
    } else {
        out = b.output;
    }
    const int delay = qMax(0, opt.delaySec);
    QString f;
    f += QStringLiteral("# Generated by Super Launchbox (widget ") + ctx.token + QStringLiteral(") for ") + cleanText(header)
        + QStringLiteral(". Edits are overwritten.\n");
    f += QStringLiteral("[Unit]\n");
    f += QStringLiteral("Description=Super Launchbox: ") + cleanText(name) + QLatin1Char('\n');
    f += QStringLiteral("PartOf=graphical-session.target\nAfter=graphical-session.target\nStartLimitIntervalSec=60\nStartLimitBurst=3\n\n");
    f += QStringLiteral("[Service]\nType=exec\nExitType=cgroup\nSlice=") + kUserSlice + QLatin1Char('\n');
    if (delay > 0) {
        f += QStringLiteral("ExecStartPre=") + execLine({ctx.tools.sleep, QString::number(delay)}) + QLatin1Char('\n');
    }
    f += QStringLiteral("TimeoutStartSec=") + QString::number(delay + 30) + QLatin1Char('\n');
    f += QStringLiteral("ExecStart=") + b.execStart + QLatin1Char('\n');
    f += QStringLiteral("WorkingDirectory=") + *wd + QLatin1Char('\n');
    if (!b.terminal) {
        for (const QString &e : b.env) {
            const qsizetype eq = e.indexOf(QLatin1Char('='));
            if (eq <= 0 || !safeEnvName(e.left(eq)) || !safeEnvValue(e.mid(eq + 1))) {
                r.error = QStringLiteral("E15");
                return r;
            }
            f += QStringLiteral("Environment=") + quoteEnvAssignment(e.left(eq), e.mid(eq + 1)) + QLatin1Char('\n');
        }
        for (const QString &n : b.unset) {
            if (!safeEnvName(n)) {
                r.error = QStringLiteral("E15");
                return r;
            }
        }
        if (!b.unset.isEmpty()) {
            f += QStringLiteral("UnsetEnvironment=") + b.unset.join(QLatin1Char(' ')) + QLatin1Char('\n');
        }
    }
    f += QStringLiteral("StandardInput=null\n");
    f += QStringLiteral("StandardOutput=") + out + QLatin1Char('\n');
    f += QStringLiteral("StandardError=") + out + QLatin1Char('\n');
    f += QStringLiteral("SyslogIdentifier=slb-") + iid + QStringLiteral("-login\n");
    if (!b.terminal && (opt.restart == QLatin1String("on-failure") || opt.restart == QLatin1String("always"))) {
        f += QStringLiteral("Restart=") + opt.restart + QLatin1Char('\n');
        f += QStringLiteral("RestartSec=") + QString::number(qMax(1, opt.restartSec)) + QStringLiteral("s\n");
    }
    if (!b.terminal) {
        const UnitSpec &l = b.limits;
        if (l.nice) {
            f += QStringLiteral("Nice=") + QString::number(*l.nice) + QLatin1Char('\n');
        }
        if (l.ioClass) {
            f += QStringLiteral("IOSchedulingClass=") + (*l.ioClass == 3 ? QStringLiteral("idle") : QStringLiteral("best-effort")) + QLatin1Char('\n');
        }
        if (l.ioPriority) {
            f += QStringLiteral("IOSchedulingPriority=") + QString::number(*l.ioPriority) + QLatin1Char('\n');
        }
        if (l.cpuQuotaPerSecUSec) {
            f += QStringLiteral("CPUQuota=") + QString::number(*l.cpuQuotaPerSecUSec / 10000) + QStringLiteral("%\n");
        }
        if (l.memoryMax) {
            f += QStringLiteral("MemoryMax=") + QString::number(*l.memoryMax) + QLatin1Char('\n');
        }
        if (l.memoryHigh) {
            f += QStringLiteral("MemoryHigh=") + QString::number(*l.memoryHigh) + QLatin1Char('\n');
        }
        if (l.cpuWeight) {
            f += QStringLiteral("CPUWeight=") + QString::number(*l.cpuWeight) + QLatin1Char('\n');
        }
    }
    f += QStringLiteral("TimeoutStopSec=90\n\n");
    f += QStringLiteral("[Install]\nWantedBy=graphical-session.target\n");
    r.unitFile = f.toUtf8();
    return r;
}

QString outputFor(const UnitSpec &u)
{
    if (u.outputMode == QLatin1String("file")) {
        return QStringLiteral("append:") + u.outputFile;
    }
    if (u.outputMode == QLatin1String("journal")) {
        return QStringLiteral("journal");
    }
    return QStringLiteral("null");
}
}

Rendered render(const LaunchInput &in, const Options &opt, const BuildContext &ctx)
{
    Rendered r;
    const QString iid = in.item.itemId.isEmpty() ? UnitNames::itemId(in.item.key) : in.item.itemId;
    r.unitName = UnitNames::loginUnit(ctx.token, iid);
    if (in.settings.runAsRoot) {
        r.error = QStringLiteral("E11");
        return r;
    }
    if (!opt.enabled) {
        return r;
    }
    const BuildContext lctx = loginContext(ctx);
    const LaunchPlan plan = CommandBuilder::build(in, lctx);
    if (plan.kind == LaunchPlan::Kind::Invalid) {
        r.error = plan.error;
        return r;
    }
    if (plan.kind != LaunchPlan::Kind::UserUnit && plan.kind != LaunchPlan::Kind::Terminal) {
        r.error = QStringLiteral("E11"); // a Type=Link launcher cannot run at login
        return r;
    }
    const QString name = plan.itemName;
    Body b;
    b.workDir = plan.primary.workingDirectory;
    if (plan.kind == LaunchPlan::Kind::Terminal) {
        b.terminal = true;
        b.execStart = execLine(plan.primary.execArgv);
        b.output = QStringLiteral("null");
        r.loginDirFiles = plan.runDirFiles + Terminals::holdMessageFiles();
    } else {
        b.execStart = execLine(plan.primary.execArgv);
        b.env = plan.primary.environment;
        b.unset = plan.primary.unsetEnvironment;
        b.output = outputFor(plan.primary);
        b.limits = plan.primary;
    }
    Rendered f = fileFor(r.unitName, in.item.path, name, b, opt, ctx, iid);
    f.loginDirFiles = f.error.isEmpty() ? r.loginDirFiles : QList<FileToWrite>();
    f.neededDirs = plan.neededDirs;
    return f;
}

Rendered renderChain(const ChainDef &chain, const QList<LaunchInput> &steps, const Options &opt, const BuildContext &ctx)
{
    Rendered r;
    const QString key = QStringLiteral("chain:") + chain.id;
    const QString iid = UnitNames::itemId(key);
    r.unitName = UnitNames::loginUnit(ctx.token, iid);
    for (const LaunchInput &s : steps) {
        if (s.settings.runAsRoot) {
            r.error = QStringLiteral("E11");
            return r;
        }
    }
    if (!opt.enabled) {
        return r;
    }
    const BuildContext lctx = loginContext(ctx);
    const LaunchPlan plan = CommandBuilder::buildChain(chain, steps, lctx);
    if (plan.kind == LaunchPlan::Kind::Invalid) {
        r.error = plan.error;
        return r;
    }
    Body b;
    b.workDir = plan.primary.workingDirectory;
    b.execStart = execLine(plan.primary.execArgv);
    if (!plan.outerUnit.isEmpty()) {
        b.terminal = true;
        b.output = QStringLiteral("null");
        r.loginDirFiles = plan.runDirFiles + Terminals::holdMessageFiles();
    } else {
        // the chain unit itself: no item environment of its own, its output in loginDir
        b.output = outputFor(plan.primary);
        r.loginDirFiles = plan.runDirFiles;
    }
    Rendered f = fileFor(r.unitName, key, chain.name, b, opt, ctx, iid);
    f.loginDirFiles = f.error.isEmpty() ? r.loginDirFiles : QList<FileToWrite>();
    f.neededDirs = plan.neededDirs;
    return f;
}

QString quoteExecArg(const QString &arg)
{
    QString out = QStringLiteral("\"");
    for (const QChar c : arg) {
        const ushort u = c.unicode();
        switch (u) {
        case '\\':
            out += QStringLiteral("\\\\");
            break;
        case '"':
            out += QStringLiteral("\\\"");
            break;
        case '%':
            out += QStringLiteral("%%");
            break;
        case '$':
            out += QStringLiteral("$$");
            break;
        case '\n':
            out += QStringLiteral("\\n");
            break;
        case '\t':
            out += QStringLiteral("\\t");
            break;
        case '\r':
            out += QStringLiteral("\\r");
            break;
        default:
            if (u < 0x20 || u == 0x7F) {
                out += QStringLiteral("\\x%1").arg(u, 2, 16, QLatin1Char('0'));
            } else {
                out += c;
            }
        }
    }
    out += QLatin1Char('"');
    return out;
}

QString quoteEnvAssignment(const QString &name, const QString &value)
{
    QString v = name + QLatin1Char('=') + value;
    v.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
    v.replace(QLatin1Char('"'), QStringLiteral("\\\""));
    v.replace(QLatin1Char('%'), QStringLiteral("%%"));
    return QLatin1Char('"') + v + QLatin1Char('"');
}
}
