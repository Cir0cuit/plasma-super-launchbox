// SPDX-License-Identifier: GPL-2.0-or-later
//
// See commandbuilder.h. The pipeline for one item (build), one helper session (buildElevated)
// and one sequential chain (buildChain); runOptions renders a unit as systemd-run options,
// helperArgs the root helper's command line.
//
// Structure: prepare() resolves one LaunchInput (program, mode, environment, working directory)
// and collects every blocking problem with a row number that ranks it (Block::row, rowFor()); the
// problem with the lowest row wins, so the order of the checks in the code does not matter. The
// assemble* functions then build the plan kinds, and bookkeeping() fills the fields they share.
//
// Implementation choices:
//  * Unresolved settings ("auto", "") are resolved here as Settings::resolve does, and the
//    resolver's coercions that the builder can see are repeated (N01 N02 N03 N09 N10 N11 N12 N13
//    N14 N16 N20 N25); notes are de-duplicated, so a note from both sides appears once.
//  * Terminal mode without an installed terminal (S30): E09 for sudo, otherwise the run falls
//    back to detached with a log file (N16). A custom terminal whose argv[0] is a bare name is
//    resolved through the base PATH (E05 when missing).
//  * Elevation method: sudo in the background, or an unavailable method, is replaced by the
//    first available of pkexec, run0, kdesu (N02 / N03; N27 for sudo-nopasswd while the widget's
//    allowPasswordlessSudo is off); none → E10 with the reason code of the configured method
//    (for sudo in the background: of pkexec). sudo-nopasswd needs no terminal: it runs every mode,
//    background (`sudo -n --`) and terminal (`sudo -n --` inside launch.sh), and is never chosen
//    as a substitute.
//  * buildElevated refuses a request over the size limits (32 items, 1024 words per item, 128 KiB
//    per word, 512 KiB in all) by returning it with an empty elevatorArgv and no items; build()
//    turns that into E10 with errorArgs {"H2"}.
//  * Memory limits given in percent are dropped. Byte values saturate at 2^62, the helper's upper
//    bound, instead of wrapping.
//  * Chains: the terminal of a `terminal` chain uses the first step's terminal settings (the
//    chain item's own settings are not an input of buildChain). A failing step makes
//    the chain plan Invalid with that step's code.
//  * Login rendering (LoginUnit) calls build()/buildChain() with runId "login" (never a valid run
//    id): the run directory is then Paths::loginDir, the unit instance "login", file output goes
//    to <loginDir>/output.log (chain steps: output-s<k>.log), no log header is rendered and the
//    environment keeps only what differs from the session. Nothing then depends on ctx.nowUtc or
//    a real run id.

#include "commandbuilder.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>

#include <KLocalizedString>
#include <KShell>

#include "chainscript.h"
#include "envbuilder.h"
#include "programresolver.h"
#include "slbglobal.h"
#include "terminals.h"
#include "textcheck.h"
#include "unitnames.h"

namespace SLB::CommandBuilder
{
namespace
{
const QString kLogin = QStringLiteral("login");

struct Block {
    double row = 0;
    QString code;
    QStringList args;
};

struct Limits {
    std::optional<int> nice, ioClass, ioPriority;
    std::optional<quint64> cpuQuotaPercent, memoryMax, memoryHigh, cpuWeight;
};

struct Options {
    bool forceBackground = false; // batch root members and background chain steps
    bool skipElevation = false; // buildElevated: the method is given
    QString method; // with skipElevation: that method (the working folder depends on it)
    QString runId;
};

/// One item, resolved and checked by prepare().
struct Prep {
    LaunchInput in; // settings normalised
    bool root = false;
    bool login = false;
    QString token, rid, iid, inst, name, title;
    QString mode, logOutput, method;
    bool tty = false;
    ProgramResolver::Result prog;
    QStringList notes;
    QList<Block> blocks;
    QStringList displayArgv;
    int itemArgIndex = 0;
    QString workDir, runDir;
    QStringList termArgv;
    EnvBuilder::Result env;
    Limits limits;
    QString hold, holdAction;

    void note(const QString &n)
    {
        if (!notes.contains(n)) {
            notes << n;
        }
    }
    void block(double row, const QString &code, const QStringList &args = {})
    {
        blocks << Block{row, code, args};
    }
    const Block *firstBlock() const
    {
        const Block *best = nullptr;
        for (const Block &b : blocks) {
            if (!best || b.row < best->row) {
                best = &b;
            }
        }
        return best;
    }
};

bool is(const QString &a, const char *b)
{
    return a == QLatin1String(b);
}

/// terminalHold → hold file / --hold value.
QString holdFor(const QString &terminalHold)
{
    if (is(terminalHold, "close")) {
        return QStringLiteral("never");
    }
    if (is(terminalHold, "keep")) {
        return QStringLiteral("always");
    }
    return QStringLiteral("onerror");
}

double rowFor(const QString &code)
{
    static const QHash<QString, double> rows = {
        {QStringLiteral("E02"), 1},
        {QStringLiteral("E03"), 3},
        {QStringLiteral("E04"), 5},
        {QStringLiteral("E05"), 7},
        {QStringLiteral("E12"), 7.5},
        {QStringLiteral("E06"), 13},
        {QStringLiteral("E08"), 15},
        {QStringLiteral("E11"), 16},
        {QStringLiteral("E10"), 19},
        {QStringLiteral("E09"), 21},
        {QStringLiteral("E15"), 45},
        {QStringLiteral("E13"), 46},
        {QStringLiteral("E14"), 46.5},
        {QStringLiteral("E16"), 47},
    };
    return rows.value(code, 50);
}

bool validEnvName(const QString &name)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*\\z"));
    return re.match(name).hasMatch();
}

bool validEnvValue(const QString &value)
{
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if ((u < 0x20 && u != 0x09) || u == 0x7F) {
            return false;
        }
    }
    return QString::fromUtf8(value.toUtf8()) == value;
}

bool safeRunDir(const QString &dir)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9/._-]+\\z"));
    return re.match(dir).hasMatch();
}

/// Largest memory limit the builder emits: 2^62 bytes, the upper bound the root helper accepts;
/// larger than any machine's memory, so the limit has no effect there.
constexpr quint64 kMemoryLimitMax = quint64(1) << 62;

std::optional<quint64> memoryBytes(const QString &v)
{
    static const QRegularExpression re(QStringLiteral("^([0-9]{1,13})([KMGT]?)\\z"));
    const auto m = re.match(v);
    if (!m.hasMatch()) {
        return std::nullopt;
    }
    const quint64 n = m.captured(1).toULongLong();
    const QString unit = m.captured(2);
    const int shift = unit.isEmpty() ? 0 : (QStringLiteral("KMGT").indexOf(unit) + 1) * 10;
    if (n == 0) {
        return std::nullopt;
    }
    // The pattern allows up to 9999999999999T, far beyond 64 bits. Saturate at the helper's upper
    // bound (2^62 bytes) before shifting, so the value can never wrap (to 0, say).
    if (n > (kMemoryLimitMax >> shift)) {
        return kMemoryLimitMax;
    }
    return n << shift;
}

/// Defaults for values a resolver would normally have resolved; keeps the builder total.
void normalise(EffectiveSettings &s, const ItemInfo &it)
{
    if (s.runMode.isEmpty() || is(s.runMode, "auto")) {
        s.runMode = it.hints.defaultMode.isEmpty() ? QStringLiteral("terminal") : it.hints.defaultMode;
    }
    if (s.logOutput.isEmpty() || is(s.logOutput, "auto")) {
        s.logOutput = is(s.runMode, "terminal") ? QStringLiteral("none") : is(s.runMode, "service") ? QStringLiteral("journal") : QStringLiteral("file");
    }
    if (s.terminalApp.isEmpty()) {
        s.terminalApp = QStringLiteral("default");
    }
    if (s.terminalHold.isEmpty()) {
        s.terminalHold = QStringLiteral("keepOnError");
    }
    if (s.terminalHoldAction.isEmpty()) {
        s.terminalHoldAction = QStringLiteral("prompt");
    }
    if (s.elevationMethod.isEmpty()) {
        s.elevationMethod = QStringLiteral("pkexec");
    }
    if (s.unbufferedOutput.isEmpty()) {
        s.unbufferedOutput = QStringLiteral("auto");
    }
    if (s.headlessXvfbScreen.isEmpty()) {
        s.headlessXvfbScreen = QStringLiteral("1920x1080x24");
    }
    if (s.serviceRestart.isEmpty()) {
        s.serviceRestart = QStringLiteral("no");
    }
    if (s.stopTimeoutSec <= 0) {
        s.stopTimeoutSec = 10;
    }
}

/// KShell::quoteArg, except for words with a C0, DEL or C1 character: KShell (KF 6.31)
/// drops such characters silently, so "/x/a<LF>b" would come back as "/x/ab", a different file.
/// Those words are single-quoted as they are; sh keeps every byte inside single quotes.
QString quoteWord(const QString &w)
{
    for (const QChar c : w) {
        const ushort u = c.unicode();
        if (u < 0x20 || (u >= 0x7F && u <= 0x9F)) {
            QString q = w;
            q.replace(QLatin1Char('\''), QStringLiteral("'\\''"));
            return QLatin1Char('\'') + q + QLatin1Char('\'');
        }
    }
    return KShell::quoteArg(w);
}

QString joinWords(const QStringList &words)
{
    QStringList quoted;
    quoted.reserve(words.size());
    for (const QString &w : words) {
        quoted << quoteWord(w);
    }
    return quoted.join(QLatin1Char(' '));
}

QString escapeControls(const QString &text)
{
    QString out;
    out.reserve(text.size());
    for (const QChar c : text) {
        const ushort u = c.unicode();
        if (u == '\n') {
            out += QStringLiteral("\\n");
        } else if (u == '\t') {
            out += QStringLiteral("\\t");
        } else if (u == '\r') {
            out += QStringLiteral("\\r");
        } else if (u < 0x20 || u == 0x7F) {
            out += QStringLiteral("\\x%1").arg(u, 2, 16, QLatin1Char('0'));
        } else {
            out += c;
        }
    }
    return out;
}

/// The header at the top of a log file.
QByteArray logHeader(const QString &name, const QString &rid, const QDateTime &nowUtc, const QString &mode, const QString &method,
                     const QStringList &displayArgv, const QString &workDir)
{
    QString h;
    h += QStringLiteral("# Super Launchbox · ") + escapeControls(name) + QLatin1Char('\n');
    h += QStringLiteral("# run ") + rid + QStringLiteral(" · started ") + nowUtc.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss t"))
        + QStringLiteral(" · mode ") + mode;
    if (!method.isEmpty()) {
        // technical header line: the command form, not the internal id of passwordless sudo
        h += QStringLiteral(" · as root via ") + (method == QLatin1String("sudo-nopasswd") ? QStringLiteral("sudo -n") : method);
    }
    h += QLatin1Char('\n');
    h += QStringLiteral("# command: ") + escapeControls(joinWords(displayArgv)) + QLatin1Char('\n');
    h += QStringLiteral("# working directory: ") + escapeControls(workDir) + QLatin1Char('\n');
    h += QStringLiteral("# ----\n");
    return h.toUtf8();
}

/// Lookup through the base PATH for a terminal argv[0] given as a bare name.
QString lookupUser(const QString &name, const QProcessEnvironment &baseEnv)
{
    if (name.startsWith(QLatin1Char('/'))) {
        return name;
    }
    if (name.isEmpty() || name.contains(QLatin1Char('/'))) {
        return QString();
    }
    const QStringList paths = baseEnv.value(QStringLiteral("PATH")).split(QLatin1Char(':'), Qt::SkipEmptyParts);
    return paths.isEmpty() ? QString() : QStandardPaths::findExecutable(name, paths);
}

bool isPythonHints(const KindHints &h)
{
    static const QRegularExpression re(QStringLiteral("^python[0-9.]*\\z"));
    return re.match(h.interpreterProgram).hasMatch() || re.match(h.interpreter.section(QLatin1Char('/'), -1)).hasMatch()
        || is(h.extension, "py") || is(h.extension, "pyw");
}

/// The resource limits of a run. For user runs values are coerced here and missing controllers are
/// handled in applyUserLimits(), both with notes; root keeps the values.
Limits limitsFor(Prep &p)
{
    const EffectiveSettings &s = p.in.settings;
    Limits l;
    int nice = s.nice;
    if (nice < 0 && !p.root) {
        p.note(QStringLiteral("N09"));
        nice = 0;
    }
    if (nice != 0) {
        l.nice = nice;
    }
    QString io = s.ioClass;
    if (is(io, "realtime") && !p.root) {
        p.note(QStringLiteral("N10"));
        io = QStringLiteral("best-effort");
    }
    if (is(io, "best-effort")) {
        l.ioClass = 2;
        l.ioPriority = s.ioPriority;
    } else if (is(io, "idle")) {
        l.ioClass = 3;
    } else if (is(io, "realtime")) {
        l.ioClass = 1;
        l.ioPriority = s.ioPriority;
    }
    if (s.cpuQuota > 0) {
        l.cpuQuotaPercent = quint64(s.cpuQuota);
    }
    if (!s.memoryMax.isEmpty()) {
        l.memoryMax = memoryBytes(s.memoryMax);
    }
    if (!s.memoryHigh.isEmpty()) {
        l.memoryHigh = memoryBytes(s.memoryHigh);
    }
    if (s.cpuWeight > 0) {
        l.cpuWeight = quint64(s.cpuWeight);
    }
    return l;
}

void applyUserLimits(Prep &p, const ToolSnapshot &tools, UnitSpec &u)
{
    const Limits &l = p.limits;
    const bool cpu = tools.userCgroupControllers.contains(QStringLiteral("cpu"));
    const bool mem = tools.userCgroupControllers.contains(QStringLiteral("memory"));
    u.nice = l.nice;
    u.ioClass = l.ioClass;
    u.ioPriority = l.ioPriority;
    if (l.cpuQuotaPercent) {
        if (cpu) {
            u.cpuQuotaPerSecUSec = *l.cpuQuotaPercent * 10000;
        } else {
            p.note(QStringLiteral("N11"));
        }
    }
    if (l.cpuWeight) {
        if (cpu) {
            u.cpuWeight = l.cpuWeight;
        } else {
            p.note(QStringLiteral("N11"));
        }
    }
    if (l.memoryMax || l.memoryHigh) {
        if (mem) {
            u.memoryMax = l.memoryMax;
            u.memoryHigh = l.memoryHigh;
        } else {
            p.note(QStringLiteral("N11"));
        }
    }
}

/// Picks the elevation method. Returns false after adding a block.
bool chooseMethod(Prep &p, const ToolSnapshot &tools)
{
    QString method = p.in.settings.elevationMethod;
    QString reason;
    const bool sudoBackground = is(method, "sudo") && !p.tty;
    const bool available = !sudoBackground && tools.elevationAvailable(method, &reason);
    if (available) {
        p.method = method;
    } else {
        if (sudoBackground) {
            tools.elevationAvailable(QStringLiteral("pkexec"), &reason);
        }
        for (const char *candidate : {"pkexec", "run0", "kdesu"}) {
            const QString c = QString::fromLatin1(candidate);
            if (c != method && tools.elevationAvailable(c)) {
                p.method = c;
                break;
            }
        }
        if (p.method.isEmpty()) {
            p.block(19, QStringLiteral("E10"), {reason});
            return false;
        }
        if (sudoBackground) {
            p.note(QStringLiteral("N02"));
        } else if (is(method, "sudo-nopasswd") && !tools.sudoNoPasswdAllowed) {
            p.note(QStringLiteral("N27"));
        } else {
            p.note(QStringLiteral("N03"));
        }
    }
    if (is(p.method, "kdesu") && p.tty) {
        p.note(QStringLiteral("N20"));
    }
    return true;
}

Prep prepare(const LaunchInput &input, const BuildContext &ctx, const Options &opt)
{
    Prep p;
    p.in = input;
    EffectiveSettings &s = p.in.settings;
    const ItemInfo &it = p.in.item;
    const ToolSnapshot &tools = ctx.tools;
    normalise(s, it);

    p.root = s.runAsRoot;
    p.login = ctx.runId == kLogin;
    p.token = ctx.token;
    p.rid = opt.runId.isEmpty() ? ctx.runId : opt.runId;
    p.iid = it.itemId.isEmpty() ? UnitNames::itemId(it.key) : it.itemId;
    p.inst = p.login ? kLogin : (s.singleInstance ? QStringLiteral("single") : p.rid);
    p.name = it.scannedName.isEmpty() ? QFileInfo(it.path).fileName() : it.scannedName;
    p.title = Terminals::sanitizeTitle(p.name);
    p.runDir = p.login ? ctx.paths.loginDir(p.token, p.iid) : ctx.paths.runDir(p.token, p.rid);
    p.mode = s.runMode;
    p.hold = holdFor(s.terminalHold);
    p.holdAction = is(s.terminalHoldAction, "shell") ? QStringLiteral("shell") : QStringLiteral("prompt");

    if (it.kind == Kind::Unknown || it.kind == Kind::Chain) {
        p.block(1, QStringLiteral("E02"));
        return p;
    }
    if (!tools.systemdUser) {
        p.block(47, QStringLiteral("E16"));
    }

    // Program
    p.prog = ProgramResolver::resolve(p.in, tools, ctx.baseEnv, tools.homeDir);
    for (const QString &n : std::as_const(p.prog.notes)) {
        p.note(n);
    }
    if (!p.prog.error.isEmpty()) {
        p.block(rowFor(p.prog.error), p.prog.error, p.prog.errorArgs);
    }

    // Item environment (invalid → E15)
    for (auto e = s.env.constBegin(); e != s.env.constEnd(); ++e) {
        if (!validEnvName(e.key()) || (e.value() && !validEnvValue(*e.value()))) {
            p.block(45, QStringLiteral("E15"), {e.key()});
            break;
        }
    }
    // The runner environment holds item settings too (winePrefix, pythonVenv, protonPath, …): it gets
    // the same check as the item environment, so a line break can never reach a unit file or -E.
    for (const QString &pair : std::as_const(p.prog.setEnv)) {
        const qsizetype eq = pair.indexOf(QLatin1Char('='));
        const QString name = pair.left(qMax<qsizetype>(eq, 0));
        if (eq <= 0 || !validEnvName(name) || !validEnvValue(pair.mid(eq + 1))) {
            p.block(45, QStringLiteral("E15"), {name});
            break;
        }
    }
    for (const QString &name : std::as_const(p.prog.unsetEnv)) {
        if (!validEnvName(name)) {
            p.block(45, QStringLiteral("E15"), {name});
            break;
        }
    }

    // Mode coercions
    if (opt.forceBackground && is(p.mode, "terminal")) {
        p.mode = QStringLiteral("detached");
        if (is(s.logOutput, "none")) {
            s.logOutput = QStringLiteral("file");
        }
    }
    const bool restart = is(s.serviceRestart, "on-failure") || is(s.serviceRestart, "always");
    if (restart && is(p.mode, "terminal")) {
        p.note(QStringLiteral("N25"));
    }
    if (is(p.mode, "terminal")) {
        if (!is(s.logOutput, "none")) {
            p.note(QStringLiteral("N01"));
        }
        QString err;
        p.termArgv = Terminals::argv(s.terminalApp, s.terminalCustom, tools, QString(), QString(), {}, &err);
        if (is(err, "S30")) {
            if (p.root && is(s.elevationMethod, "sudo")) {
                p.block(21, QStringLiteral("E09"));
            } else {
                p.note(QStringLiteral("N16"));
                p.mode = QStringLiteral("detached");
                p.termArgv.clear();
                if (is(s.logOutput, "none")) {
                    s.logOutput = QStringLiteral("file");
                }
            }
        } else if (!err.isEmpty()) {
            p.block(rowFor(err), err);
        } else if (!safeRunDir(p.runDir)) {
            p.block(46.5, QStringLiteral("E14"), {p.runDir});
        }
    }
    p.tty = is(p.mode, "terminal");
    p.logOutput = p.tty ? QStringLiteral("none") : s.logOutput;
    if (is(p.mode, "headless") && s.rootDisplay && p.root) {
        p.note(QStringLiteral("N14"));
    }

    if (p.root) {
        if (!opt.skipElevation) {
            chooseMethod(p, tools);
        } else {
            p.method = opt.method;
        }
        if (is(p.mode, "service") && restart) {
            p.note(QStringLiteral("N12"));
        }
        if (is(p.logOutput, "journal")) {
            p.note(QStringLiteral("N13"));
            p.logOutput = QStringLiteral("file");
        }
    }

    const bool headless = is(p.mode, "headless");
    const bool xvfb = headless && s.headlessXvfb;
    if (xvfb && tools.xvfbRun.isEmpty()) {
        p.block(28, QStringLiteral("E05"), {QStringLiteral("xvfb-run"), QStringLiteral("xvfb")});
    }
    if (p.firstBlock()) {
        return p;
    }

    // Mode wrapper (stdbuf before xvfb-run)
    QStringList argv = p.prog.argv;
    int prefix = 0;
    if (is(s.unbufferedOutput, "on") && !p.tty) {
        if (!tools.stdbuf.isEmpty()) {
            argv = QStringList{tools.stdbuf, QStringLiteral("-oL"), QStringLiteral("-eL")} + argv;
            prefix += 3;
        } else {
            p.note(QStringLiteral("N24"));
        }
    }
    if (xvfb) {
        argv = QStringList{tools.xvfbRun, QStringLiteral("-a"), QStringLiteral("-s"),
                           QStringLiteral("-screen 0 ") + s.headlessXvfbScreen + QStringLiteral(" -nolisten tcp")}
            + argv;
        prefix += 4;
    }
    p.displayArgv = argv;
    p.itemArgIndex = p.prog.itemArgIndex < 0 ? -1 : p.prog.itemArgIndex + prefix;

    // Extract-and-run below a noexec $TMPDIR
    if (!p.root && tools.tmpNoexec && p.prog.setEnv.contains(QStringLiteral("APPIMAGE_EXTRACT_AND_RUN=1"))) {
        p.prog.setEnv << QStringLiteral("TMPDIR=") + ctx.paths.cacheBase + QStringLiteral("/appimage-tmp");
    }

    // Environment
    EffectiveSettings es = s;
    es.runMode = p.mode;
    const QString token = (p.tty || p.login) ? QString() : ctx.activationToken; // terminal: the outer unit gets it
    p.env = EnvBuilder::build(es, p.prog, ctx.baseEnv, p.root ? ctx.activationToken : token, p.root);
    if (!p.tty && is(s.unbufferedOutput, "auto") && isPythonHints(it.hints) && !s.env.contains(QStringLiteral("PYTHONUNBUFFERED"))) {
        const QString pair = QStringLiteral("PYTHONUNBUFFERED=1");
        bool has = false;
        for (const QString &e : std::as_const(p.env.set)) {
            has = has || e.startsWith(QLatin1String("PYTHONUNBUFFERED="));
        }
        if (!has) {
            p.env.set << pair;
            std::sort(p.env.set.begin(), p.env.set.end(), [](const QString &a, const QString &b) {
                return a.section(QLatin1Char('='), 0, 0) < b.section(QLatin1Char('='), 0, 0);
            });
        }
    }
    if (p.login && !p.root) {
        // Login rendering: only what differs from the session; no activation names unless asked for.
        QStringList kept;
        for (const QString &e : std::as_const(p.env.set)) {
            const QString n = e.section(QLatin1Char('='), 0, 0);
            if (!ctx.baseEnv.contains(n) || ctx.baseEnv.value(n) != e.mid(n.size() + 1)) {
                kept << e;
            }
        }
        p.env.set = kept;
        if (!headless) {
            for (const char *n : {"XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"}) {
                const QString name = QString::fromLatin1(n);
                if (!s.env.contains(name)) {
                    p.env.unset.removeAll(name);
                }
            }
        }
    }

    // Working directory
    if (!s.workingDir.isEmpty()) {
        p.workDir = QDir::cleanPath(s.workingDir);
    } else if (is(s.workingDirConfigured, "~")) {
        p.workDir = tools.homeDir;
    } else if (s.workingDirConfigured.startsWith(QLatin1Char('/'))) {
        p.workDir = QDir::cleanPath(s.workingDirConfigured);
    } else {
        p.workDir = p.prog.workDirDefault;
    }
    // Started through sudo without a password, a program runs in a folder that only the
    // administrator can change. Without a folder of its own choosing: the folder of the file that
    // runs (for a protected copy the copy's folder, not the original's, which the settings resolved),
    // and "/" instead of the home folder (a .desktop item's or a Flatpak's default).
    if (p.root && is(p.method, "sudo-nopasswd") && s.workingDirConfigured.isEmpty()) {
        p.workDir = p.prog.workDirDefault == tools.homeDir ? QStringLiteral("/") : p.prog.workDirDefault;
    }

    p.limits = limitsFor(p);

    // Terminal argv with the real working directory, title and command
    if (p.tty) {
        QString err;
        p.termArgv = Terminals::argv(s.terminalApp, s.terminalCustom, tools, p.workDir, p.title, {ctx.paths.runWrapper, p.runDir}, &err);
        if (!p.termArgv.isEmpty()) {
            const QString resolved = lookupUser(p.termArgv.first(), ctx.baseEnv);
            if (resolved.isEmpty()) {
                p.block(7, QStringLiteral("E05"), {p.termArgv.first(), QString()});
            } else {
                p.termArgv[0] = resolved;
            }
        }
    }
    return p;
}

LaunchPlan invalidPlan(const Prep &p, const Block &b)
{
    LaunchPlan plan;
    plan.kind = LaunchPlan::Kind::Invalid;
    plan.error = b.code;
    plan.errorArgs = b.args;
    plan.runId = p.rid;
    plan.itemKey = p.in.item.key;
    plan.itemId = p.iid;
    plan.itemName = p.name;
    plan.mode = p.mode;
    plan.stopTimeoutSec = p.in.settings.stopTimeoutSec;
    plan.warnings = p.in.settings.notes;
    for (const QString &n : p.notes) {
        if (!plan.warnings.contains(n)) {
            plan.warnings << n;
        }
    }
    return plan;
}

void bookkeeping(LaunchPlan &plan, const Prep &p)
{
    plan.runId = p.rid;
    plan.itemKey = p.in.item.key;
    plan.itemId = p.iid;
    plan.itemName = p.name;
    plan.mode = p.mode;
    plan.elevatedRun = p.root;
    plan.runDir = p.runDir;
    plan.displayArgv = p.displayArgv;
    plan.stopTimeoutSec = p.in.settings.stopTimeoutSec;
    if (is(p.prog.runner, "proton")) {
        // Proton opens a lock file in this folder and does not create it (Steam does that for its games).
        const QString name = QStringLiteral("STEAM_COMPAT_DATA_PATH=");
        for (const QString &e : p.env.set) {
            if (e.startsWith(name + QLatin1Char('/'))) {
                plan.neededDirs << e.mid(name.size());
            }
        }
    }
    QStringList w;
    for (const QString &n : p.in.settings.notes + p.notes) {
        if (!w.contains(n)) {
            w << n;
        }
    }
    plan.warnings = w;
}

QString logPathFor(const Prep &p, const BuildContext &ctx)
{
    if (!is(p.logOutput, "file")) {
        return QString();
    }
    if (p.login) {
        return ctx.paths.loginDir(p.token, p.iid) + QStringLiteral("/output.log");
    }
    return ctx.paths.logFile(p.token, p.iid, ctx.nowUtc, p.rid);
}

/// The program's own unit, used as the UserUnit primary, the inner unit of a terminal
/// run and (converted) a chain step.
UnitSpec programUnit(Prep &p, const BuildContext &ctx)
{
    const EffectiveSettings &s = p.in.settings;
    UnitSpec u;
    u.name = UnitNames::runUnit(p.token, p.iid, p.inst);
    u.description = QStringLiteral("Super Launchbox: ") + p.title;
    u.slice = kUserSlice;
    u.execArgv = p.displayArgv;
    u.remainAfterExit = true;
    u.workingDirectory = p.workDir;
    u.environment = p.env.set;
    u.unsetEnvironment = p.env.unset;
    if (is(p.logOutput, "file")) {
        u.outputMode = QStringLiteral("file");
        u.outputFile = logPathFor(p, ctx);
    } else if (is(p.logOutput, "journal")) {
        u.outputMode = QStringLiteral("journal");
    } else {
        u.outputMode = QStringLiteral("null");
    }
    u.syslogIdentifier = QStringLiteral("slb-") + p.iid + QLatin1Char('-') + (p.login ? kLogin : p.rid);
    applyUserLimits(p, ctx.tools, u);
    if (is(p.mode, "service") && !p.login) {
        if (is(s.serviceRestart, "on-failure") || is(s.serviceRestart, "always")) {
            u.restart = s.serviceRestart;
            u.restartUSec = quint64(qMax(1, s.serviceRestartSec)) * 1000000;
            u.startLimitIntervalUSec = 60000000;
            u.startLimitBurst = 3;
            if (is(s.serviceRestart, "always")) {
                u.remainAfterExit = false;
                p.note(QStringLiteral("N21"));
            }
        }
    }
    return u;
}

/// The outer terminal unit: only the base environment and the activation token.
UnitSpec outerUnit(const Prep &p, const BuildContext &ctx, const QString &unitName, const QString &iid, const QString &rid)
{
    EffectiveSettings so = p.in.settings;
    so.runMode = QStringLiteral("terminal");
    so.env.clear();
    so.unbufferedOutput = QStringLiteral("off");
    const EnvBuilder::Result env = EnvBuilder::build(so, ProgramResolver::Result{}, ctx.baseEnv, p.login ? QString() : ctx.activationToken, false);
    UnitSpec u;
    u.name = unitName;
    u.description = QStringLiteral("Super Launchbox: ") + p.title + QStringLiteral(" (terminal)");
    u.slice = kUserSlice;
    u.execArgv = p.termArgv;
    u.remainAfterExit = false;
    u.workingDirectory = p.workDir;
    u.environment = env.set;
    u.unsetEnvironment = env.unset;
    u.outputMode = QStringLiteral("file");
    u.outputFile = p.runDir + QStringLiteral("/term.log");
    u.syslogIdentifier = QStringLiteral("slb-") + iid + QLatin1Char('-') + rid + QStringLiteral("-term");
    return u;
}

QByteArray launchScript(const QString &rid, const QString &iid, const QString &promptLine, const QString &commandLine)
{
    QString s;
    s += QStringLiteral("#!/bin/sh\n");
    s += QStringLiteral("# Generated by Super Launchbox for run ") + rid + QStringLiteral(" of ") + iid + QStringLiteral(". Do not edit.\n");
    s += QStringLiteral("export SYSTEMD_ADJUST_TERMINAL_TITLE=0 SYSTEMD_TINT_BACKGROUND=0\n");
    s += QStringLiteral("set --\n");
    s += QStringLiteral("if [ -n \"${COLORTERM-}\" ]; then set -- -E \"COLORTERM=$COLORTERM\"; fi\n");
    if (!promptLine.isEmpty()) {
        s += promptLine + QLatin1Char('\n');
    }
    s += QStringLiteral("exec ") + commandLine + QLatin1Char('\n');
    return s.toUtf8();
}

QList<FileToWrite> holdFiles(const Prep &p)
{
    return {
        FileToWrite{QStringLiteral("hold"), (p.hold + QLatin1Char('\n')).toUtf8(), 0600},
        FileToWrite{QStringLiteral("holdaction"), (p.holdAction + QLatin1Char('\n')).toUtf8(), 0600},
    };
}

QString cutUtf8(const QString &text, int maxBytes)
{
    if (text.toUtf8().size() <= maxBytes) {
        return text;
    }
    QString out;
    int bytes = 0;
    const QList<uint> points = text.toUcs4();
    for (const uint cp : points) {
        const char32_t one[1] = {char32_t(cp)};
        const QString ch = QString::fromUcs4(one, 1);
        const int n = int(ch.toUtf8().size());
        if (bytes + n > maxBytes) {
            break;
        }
        out += ch;
        bytes += n;
    }
    return out;
}

RootItemSpec rootSpec(const Prep &p, const BuildContext &ctx)
{
    const EffectiveSettings &s = p.in.settings;
    const ToolSnapshot &tools = ctx.tools;
    RootItemSpec r;
    r.argv = p.displayArgv;
    r.itemArgIndex = p.itemArgIndex < 0 ? 0 : p.itemArgIndex;
    r.env = p.env.set;
    r.cwd = p.workDir;
    r.unitSuffix = UnitNames::rootSuffix(p.token, p.iid, p.inst);
    r.description = cutUtf8(QStringLiteral("Super Launchbox: ") + p.title, 200);
    if (s.rootDisplay && !is(p.mode, "headless")) {
        r.display.enabled = true;
        if (!tools.waylandDisplay.isEmpty()) {
            r.display.waylandAbs = tools.waylandDisplay.startsWith(QLatin1Char('/')) ? tools.waylandDisplay
                                                                                     : tools.xdgRuntimeDir + QLatin1Char('/') + tools.waylandDisplay;
        }
        r.display.x11Display = tools.display;
        r.display.xauthority = tools.xauthority;
        r.display.needsXhost = !r.display.x11Display.isEmpty() && r.display.xauthority.isEmpty();
    }
    r.nice = p.limits.nice;
    r.ioClass = p.limits.ioClass;
    r.ioPriority = p.limits.ioPriority;
    r.cpuQuotaPercent = p.limits.cpuQuotaPercent;
    r.memoryMax = p.limits.memoryMax;
    r.memoryHigh = p.limits.memoryHigh;
    r.cpuWeight = p.limits.cpuWeight;
    r.allowDangerousEnv = s.allowDangerousEnv;
    r.pin = p.in.pin;
    r.runId = p.rid;
    r.itemKey = p.in.item.key;
    return r;
}

QStringList elevatorPrefix(const QString &method, bool tty, const BuildContext &ctx, const QString &rand)
{
    const ToolSnapshot &t = ctx.tools;
    if (is(method, "pkexec")) {
        return {t.pkexec, QStringLiteral("--disable-internal-agent")};
    }
    if (is(method, "run0")) {
        QStringList a{t.run0};
        if (!tty) {
            a << QStringLiteral("--pipe");
        }
        a << QStringLiteral("--unit=") + UnitNames::rootSessionUnit(t.unitUser, rand) << QStringLiteral("--description=Super Launchbox root session")
          << QStringLiteral("--");
        return a;
    }
    if (is(method, "kdesu")) {
        return {t.kdesu, QStringLiteral("--noignorebutton"), QStringLiteral("-n"), QStringLiteral("-t"), QStringLiteral("-i"), QStringLiteral("system-run"),
                QStringLiteral("--")};
    }
    if (is(method, "sudo")) {
        return {t.sudo, QStringLiteral("-k"), QStringLiteral("--")};
    }
    if (is(method, "sudo-nopasswd")) {
        // -n never asks (sudo exits 1 instead); no -k, which would also drop the user's sudo
        // timestamp for other programs. The same prefix in the background and in launch.sh.
        return {t.sudo, QStringLiteral("-n"), QStringLiteral("--")};
    }
    return {};
}

QStringList elevatorEnvFor(const QString &method, const QProcessEnvironment &base)
{
    QStringList env;
    for (const QString &n : base.keys()) {
        const bool locale = n == QLatin1String("LANG") || n == QLatin1String("LANGUAGE") || n.startsWith(QLatin1String("LC_"));
        const QString v = base.value(n);
        if (locale && !v.contains(QLatin1Char('/')) && !v.contains(QLatin1Char('%')) && !v.contains(QLatin1String(".."))) {
            env << n + QLatin1Char('=') + v;
        }
    }
    if (is(method, "run0") || is(method, "kdesu")) {
        env << QStringLiteral("PATH=/usr/local/bin:/usr/bin:/bin");
    }
    if (is(method, "kdesu")) {
        for (const char *n : {"HOME", "USER", "LOGNAME", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE",
                              "XDG_CURRENT_DESKTOP", "KDE_FULL_SESSION", "KDE_SESSION_VERSION", "DBUS_SESSION_BUS_ADDRESS"}) {
            const QString name = QString::fromLatin1(n);
            if (base.contains(name)) {
                env << name + QLatin1Char('=') + base.value(name);
            }
        }
    }
    if (is(method, "sudo")) {
        env.clear();
    }
    std::sort(env.begin(), env.end());
    return env;
}

bool withinLimits(const QList<RootItemSpec> &items, const QStringList &helperWords)
{
    if (items.isEmpty() || items.size() > 32) {
        return false;
    }
    qint64 total = 0;
    for (const RootItemSpec &r : items) {
        if (r.argv.isEmpty() || r.argv.size() > 1024) {
            return false;
        }
    }
    for (const QString &w : helperWords) {
        const qint64 n = w.toUtf8().size();
        if (n > 128 * 1024) {
            return false;
        }
        total += n + 1;
    }
    return total <= 512 * 1024;
}

ElevatedRequest makeRequest(const QList<RootItemSpec> &items, const BuildContext &ctx, const QString &method, bool tty, const QString &socketPath,
                            const QString &hold)
{
    ElevatedRequest req;
    req.method = method;
    req.tty = tty && items.size() == 1;
    req.socketPath = socketPath;
    QString rand = socketPath.section(QLatin1Char('/'), -1);
    if (rand.startsWith(QLatin1String("root-")) && rand.endsWith(QLatin1String(".sock"))) {
        rand = rand.mid(5, rand.size() - 10);
    } else {
        rand = ctx.runId;
    }
    const QStringList words = helperArgs(items, method, socketPath, req.tty, hold);
    if (!withinLimits(items, words)) {
        return req;
    }
    req.items = items;
    req.elevatorArgv = elevatorPrefix(method, req.tty, ctx, rand) + QStringList{ctx.paths.helperFor(method)} + words;
    if (!req.tty) {
        req.elevatorEnv = elevatorEnvFor(method, ctx.baseEnv);
    }
    return req;
}

LaunchPlan assembleUserUnit(Prep &p, const BuildContext &ctx)
{
    LaunchPlan plan;
    plan.kind = LaunchPlan::Kind::UserUnit;
    plan.primary = programUnit(p, ctx);
    plan.trackedUnit = plan.primary.name;
    plan.logPath = logPathFor(p, ctx);
    if (is(p.logOutput, "journal")) {
        plan.journalIdentifier = plan.primary.syslogIdentifier;
    }
    bookkeeping(plan, p);
    if (!plan.logPath.isEmpty() && !p.login) {
        plan.logHeader = logHeader(p.name, p.rid, ctx.nowUtc, p.mode, QString(), p.displayArgv, p.workDir);
    }
    return plan;
}

LaunchPlan assembleTerminal(Prep &p, const BuildContext &ctx)
{
    LaunchPlan plan;
    plan.kind = LaunchPlan::Kind::Terminal;
    UnitSpec inner = programUnit(p, ctx);
    inner.remainAfterExit = false;
    inner.outputMode.clear();
    inner.outputFile.clear();
    inner.restart.clear();
    inner.restartUSec = 0;
    inner.startLimitIntervalUSec.reset();
    inner.startLimitBurst.reset();
    plan.primary = outerUnit(p, ctx, UnitNames::terminalOuterUnit(p.token, p.iid, p.inst), p.iid, p.login ? kLogin : p.rid);
    plan.trackedUnit = inner.name;
    plan.outerUnit = plan.primary.name;
    plan.hold = p.hold;
    const QString cmd = joinWords(QStringList{ctx.tools.systemdRun} + runOptions(inner, CliStyle::Pty)) + QStringLiteral(" \"$@\" -- ")
        + joinWords(p.displayArgv);
    plan.runDirFiles = holdFiles(p);
    plan.runDirFiles << FileToWrite{QStringLiteral("launch.sh"), launchScript(p.login ? kLogin : p.rid, p.iid, QString(), cmd), 0600};
    bookkeeping(plan, p);
    return plan;
}

LaunchPlan assembleElevated(Prep &p, const BuildContext &ctx)
{
    LaunchPlan plan;
    const RootItemSpec spec = rootSpec(p, ctx);
    ElevatedRequest req = makeRequest({spec}, ctx, p.method, p.tty, ctx.paths.socketPath(p.rid), p.hold);
    if (req.elevatorArgv.isEmpty()) {
        return invalidPlan(p, Block{19, QStringLiteral("E10"), {QStringLiteral("H2")}});
    }
    plan.trackedUnit = UnitNames::rootScope(ctx.tools.unitUser, spec.unitSuffix);
    if (p.tty) {
        plan.kind = LaunchPlan::Kind::ElevatedTerminal;
        plan.primary = outerUnit(p, ctx, UnitNames::terminalOuterUnit(p.token, p.iid, p.inst), p.iid, p.rid);
        plan.outerUnit = plan.primary.name;
        plan.hold = p.hold;
        QString prompt;
        if (is(p.method, "sudo") || is(p.method, "run0")) {
            prompt = QStringLiteral("printf '%s\\n' ") + quoteWord(i18n("Super Launchbox: %1 needs administrator rights.", p.name));
        }
        plan.runDirFiles = holdFiles(p);
        plan.runDirFiles << FileToWrite{QStringLiteral("launch.sh"), launchScript(p.rid, p.iid, prompt, joinWords(req.elevatorArgv)), 0600};
    } else {
        plan.kind = LaunchPlan::Kind::Elevated;
        plan.logPath = logPathFor(p, ctx);
    }
    plan.elevated = req;
    bookkeeping(plan, p);
    if (!plan.logPath.isEmpty()) {
        plan.logHeader = logHeader(p.name, p.rid, ctx.nowUtc, p.mode, p.method, p.displayArgv, p.workDir);
    }
    return plan;
}

/// The plan of one chain step: the step's unit in `primary`, its argv in displayArgv.
LaunchPlan chainStepPlan(const LaunchInput &input, const ChainDef &chain, const BuildContext &ctx, int k, QStringList *notes)
{
    LaunchInput in = input;
    EffectiveSettings &s = in.settings;
    normalise(s, in.item);
    const bool terminalChain = is(chain.window, "terminal");
    if (is(s.serviceRestart, "on-failure") || is(s.serviceRestart, "always")) {
        notes->append(QStringLiteral("N25"));
        s.serviceRestart = QStringLiteral("no");
    }
    Options opt;
    if (!terminalChain && is(s.runMode, "terminal")) {
        notes->append(QStringLiteral("N17"));
        opt.forceBackground = true;
    }
    if (terminalChain) {
        s.runMode = is(s.runMode, "terminal") ? QStringLiteral("detached") : s.runMode; // shares the chain's window (--pty)
        s.logOutput = QStringLiteral("none");
    }
    BuildContext sctx = ctx;
    sctx.activationToken.clear();
    Prep p = prepare(in, sctx, opt);
    if (const Block *b = p.firstBlock()) {
        return invalidPlan(p, *b);
    }
    const bool login = ctx.runId == kLogin;
    const QString stepRun = ctx.runId + QStringLiteral("-s") + QString::number(k);
    UnitSpec u = programUnit(p, sctx);
    u.name = UnitNames::chainStepUnit(p.token, p.iid, ctx.runId, k);
    u.remainAfterExit = false;
    u.restart.clear();
    u.restartUSec = 0;
    u.startLimitIntervalUSec.reset();
    u.startLimitBurst.reset();
    u.syslogIdentifier = QStringLiteral("slb-") + p.iid + QLatin1Char('-') + stepRun;
    if (is(u.outputMode, "file")) {
        const QString chainIid = UnitNames::itemId(QStringLiteral("chain:") + chain.id);
        u.outputFile = login ? ctx.paths.loginDir(p.token, chainIid) + QStringLiteral("/output-s") + QString::number(k) + QStringLiteral(".log")
                             : ctx.paths.logFile(p.token, p.iid, ctx.nowUtc, stepRun);
    }
    if (terminalChain) {
        u.outputMode.clear();
        u.outputFile.clear();
        // The steps run in the chain's terminal, which sets TERM and COLORTERM. The step was
        // prepared as "detached" (it shares the window through --pty), so EnvBuilder's terminal rule
        // did not apply: drop both names here, from set and unset.
        const auto isTermVar = [](const QString &name) {
            return name == QLatin1String("TERM") || name == QLatin1String("COLORTERM");
        };
        u.environment.removeIf([&](const QString &entry) {
            return isTermVar(entry.section(QLatin1Char('='), 0, 0));
        });
        u.unsetEnvironment.removeIf(isTermVar);
    }
    LaunchPlan plan;
    plan.kind = LaunchPlan::Kind::UserUnit;
    plan.primary = u;
    plan.trackedUnit = u.name;
    bookkeeping(plan, p);
    plan.logPath = is(u.outputMode, "file") ? u.outputFile : QString();
    for (const QString &n : std::as_const(plan.warnings)) {
        notes->append(n);
    }
    return plan;
}
}

LaunchPlan build(const LaunchInput &in, const BuildContext &ctx)
{
    // Short cuts
    if (in.item.kind == Kind::Desktop && in.item.hints.desktopIsLink) {
        LaunchPlan plan;
        plan.kind = LaunchPlan::Kind::OpenUrl;
        plan.openUrl = in.item.hints.desktopUrl;
        plan.runId = ctx.runId;
        plan.itemKey = in.item.key;
        plan.itemId = in.item.itemId.isEmpty() ? UnitNames::itemId(in.item.key) : in.item.itemId;
        plan.itemName = in.item.scannedName;
        plan.warnings = in.settings.notes;
        if (!plan.warnings.contains(QStringLiteral("N26"))) {
            plan.warnings << QStringLiteral("N26");
        }
        return plan;
    }
    Prep p = prepare(in, ctx, Options{});
    if (const Block *b = p.firstBlock()) {
        return invalidPlan(p, *b);
    }
    if (p.root) {
        return assembleElevated(p, ctx);
    }
    if (p.tty) {
        return assembleTerminal(p, ctx);
    }
    return assembleUserUnit(p, ctx);
}

ElevatedRequest buildElevated(const QList<LaunchInput> &items, const QList<QString> &runIds, const BuildContext &ctx, const QString &method, bool tty,
                              const QString &socketPath)
{
    const bool single = tty && items.size() == 1;
    QList<RootItemSpec> specs;
    QString hold = QStringLiteral("onerror");
    for (int i = 0; i < items.size(); ++i) {
        Options opt;
        opt.skipElevation = true;
        opt.method = method;
        opt.forceBackground = !single;
        opt.runId = i < runIds.size() ? runIds.at(i) : ctx.runId;
        LaunchInput in = items.at(i);
        in.settings.runAsRoot = true;
        Prep p = prepare(in, ctx, opt);
        p.method = method;
        if (p.firstBlock()) {
            ElevatedRequest refused;
            refused.method = method;
            refused.tty = single;
            refused.socketPath = socketPath;
            return refused;
        }
        if (single) {
            hold = p.hold;
        }
        specs << rootSpec(p, ctx);
    }
    return makeRequest(specs, ctx, method, single, socketPath, hold);
}

LaunchPlan buildChain(const ChainDef &chain, const QList<LaunchInput> &steps, const BuildContext &ctx)
{
    const QString key = QStringLiteral("chain:") + chain.id;
    const QString iid = UnitNames::itemId(key);
    const bool login = ctx.runId == kLogin;
    LaunchPlan plan;
    plan.runId = ctx.runId;
    plan.itemKey = key;
    plan.itemId = iid;
    plan.itemName = chain.name;
    plan.runDir = login ? ctx.paths.loginDir(ctx.token, iid) : ctx.paths.runDir(ctx.token, ctx.runId);

    for (const LaunchInput &s : steps) {
        if (s.settings.runAsRoot) {
            plan.kind = LaunchPlan::Kind::Invalid;
            plan.error = QStringLiteral("E17");
            return plan;
        }
    }
    if (steps.isEmpty()) {
        plan.kind = LaunchPlan::Kind::Invalid;
        plan.error = QStringLiteral("E02");
        return plan;
    }
    if (!ctx.tools.systemdUser) {
        plan.kind = LaunchPlan::Kind::Invalid;
        plan.error = QStringLiteral("E16");
        return plan;
    }

    ChainDef def = chain;
    QStringList notes;
    // The chain's window: the first step's terminal settings.
    Prep tp;
    if (is(def.window, "terminal")) {
        LaunchInput first = steps.first();
        normalise(first.settings, first.item);
        tp.in = first;
        tp.token = ctx.token;
        tp.iid = iid;
        tp.rid = ctx.runId;
        tp.login = login;
        tp.name = chain.name;
        tp.title = Terminals::sanitizeTitle(chain.name);
        tp.runDir = plan.runDir;
        tp.workDir = ctx.tools.homeDir;
        tp.hold = holdFor(first.settings.terminalHold);
        tp.holdAction = is(first.settings.terminalHoldAction, "shell") ? QStringLiteral("shell") : QStringLiteral("prompt");
        QString err;
        tp.termArgv = Terminals::argv(first.settings.terminalApp, first.settings.terminalCustom, ctx.tools, tp.workDir, tp.title,
                                      {ctx.paths.runWrapper, plan.runDir}, &err);
        if (is(err, "S30")) {
            notes << QStringLiteral("N16");
            def.window = QStringLiteral("background");
        } else if (!err.isEmpty() || !safeRunDir(plan.runDir)) {
            plan.kind = LaunchPlan::Kind::Invalid;
            plan.error = err.isEmpty() ? QStringLiteral("E14") : err;
            return plan;
        } else {
            const QString resolved = lookupUser(tp.termArgv.first(), ctx.baseEnv);
            if (resolved.isEmpty()) {
                plan.kind = LaunchPlan::Kind::Invalid;
                plan.error = QStringLiteral("E05");
                plan.errorArgs = {tp.termArgv.first(), QString()};
                return plan;
            }
            tp.termArgv[0] = resolved;
        }
    }
    const bool terminalChain = is(def.window, "terminal");

    QList<LaunchPlan> stepPlans;
    for (int k = 0; k < steps.size(); ++k) {
        LaunchPlan sp = chainStepPlan(steps.at(k), def, ctx, k + 1, &notes);
        if (sp.kind == LaunchPlan::Kind::Invalid) {
            plan.kind = LaunchPlan::Kind::Invalid;
            plan.error = sp.error;
            plan.errorArgs = sp.errorArgs;
            plan.warnings = sp.warnings;
            return plan;
        }
        plan.neededDirs << sp.neededDirs;
        stepPlans << sp;
    }

    const QByteArray script = ChainScript::render(def, stepPlans, ctx, terminalChain);
    const QString scriptPath = plan.runDir + QStringLiteral("/chain.sh");
    plan.kind = LaunchPlan::Kind::Chain;
    plan.mode = terminalChain ? QStringLiteral("terminal") : QStringLiteral("detached");
    plan.stepUnitPattern = {kUnitPrefix + ctx.token + QStringLiteral("_*@") + ctx.runId + QStringLiteral("-s*.service")};
    QStringList dedup;
    for (const QString &n : std::as_const(notes)) {
        if (!dedup.contains(n)) {
            dedup << n;
        }
    }
    plan.warnings = dedup;

    if (terminalChain) {
        plan.primary = outerUnit(tp, ctx, UnitNames::terminalOuterUnit(ctx.token, iid, login ? kLogin : ctx.runId), iid, login ? kLogin : ctx.runId);
        plan.trackedUnit = plan.primary.name;
        plan.outerUnit = plan.primary.name;
        plan.hold = tp.hold;
        plan.runDirFiles = holdFiles(tp);
        plan.runDirFiles << FileToWrite{QStringLiteral("launch.sh"),
                                        launchScript(ctx.runId, iid, QString(), joinWords({ctx.tools.sh, scriptPath})), 0600};
        plan.runDirFiles << FileToWrite{QStringLiteral("chain.sh"), script, 0600};
        plan.displayArgv = {ctx.tools.sh, scriptPath};
        return plan;
    }

    EffectiveSettings cs;
    cs.runMode = QStringLiteral("detached");
    cs.unbufferedOutput = QStringLiteral("off");
    const EnvBuilder::Result env = EnvBuilder::build(cs, ProgramResolver::Result{}, ctx.baseEnv, QString(), false);
    UnitSpec u;
    u.name = UnitNames::runUnit(ctx.token, iid, login ? kLogin : ctx.runId);
    u.description = QStringLiteral("Super Launchbox: ") + Terminals::sanitizeTitle(chain.name);
    u.slice = kUserSlice;
    u.execArgv = {ctx.tools.sh, scriptPath};
    u.remainAfterExit = true;
    u.workingDirectory = ctx.tools.homeDir;
    u.environment = env.set;
    u.unsetEnvironment = env.unset;
    u.outputMode = QStringLiteral("file");
    u.outputFile = login ? plan.runDir + QStringLiteral("/output.log") : ctx.paths.logFile(ctx.token, iid, ctx.nowUtc, ctx.runId);
    u.syslogIdentifier = QStringLiteral("slb-") + iid + QLatin1Char('-') + (login ? kLogin : ctx.runId);
    plan.primary = u;
    plan.trackedUnit = u.name;
    plan.logPath = u.outputFile;
    if (!login) {
        // Each file-logging step writes its own log; RunTracker caps them and keeps them active like
        // the chain's log. Login steps log into loginDir instead.
        for (const LaunchPlan &sp : std::as_const(stepPlans)) {
            if (!sp.primary.outputFile.isEmpty()) {
                plan.stepLogPaths << sp.primary.outputFile;
            }
        }
    }
    plan.displayArgv = u.execArgv;
    plan.runDirFiles = {FileToWrite{QStringLiteral("chain.sh"), script, 0600}};
    if (!login) {
        plan.logHeader = logHeader(chain.name, ctx.runId, ctx.nowUtc, plan.mode, QString(), u.execArgv, u.workingDirectory);
    }
    return plan;
}

QByteArray shellQuoteJoin(const QStringList &argv)
{
    return joinWords(argv).toUtf8();
}

QStringList runOptions(const UnitSpec &spec, CliStyle style)
{
    Q_ASSERT(!spec.remainAfterExit); // RemainAfterExit=yes makes --pty / --wait hang
    QStringList o;
    auto p = [&o](const QString &value) {
        o << QStringLiteral("-p") << value;
    };
    o << QStringLiteral("--user") << (style == CliStyle::Pty ? QStringLiteral("--pty") : QStringLiteral("--wait")) << QStringLiteral("--quiet")
      << QStringLiteral("--expand-environment=no");
    if (!spec.name.isEmpty()) {
        o << QStringLiteral("--unit=") + spec.name;
    }
    if (!spec.description.isEmpty()) {
        o << QStringLiteral("--description=") + spec.description;
    }
    if (!spec.slice.isEmpty()) {
        o << QStringLiteral("--slice=") + spec.slice;
    }
    if (!spec.workingDirectory.isEmpty()) {
        o << QStringLiteral("--working-directory=") + spec.workingDirectory;
    }
    p(QStringLiteral("Type=") + spec.type);
    p(QStringLiteral("ExitType=") + spec.exitType);
    const quint64 t = spec.timeoutStopUSec;
    p(QStringLiteral("TimeoutStopSec=") + (t % 1000000 == 0 ? QString::number(t / 1000000) : QString::number(t) + QStringLiteral("us")));
    for (const QString &e : spec.environment) {
        o << QStringLiteral("-E") << e;
    }
    for (const QString &n : spec.unsetEnvironment) {
        p(QStringLiteral("UnsetEnvironment=") + n);
    }
    if (style == CliStyle::Wait) {
        if (!spec.standardInput.isEmpty()) {
            p(QStringLiteral("StandardInput=") + spec.standardInput);
        }
        if (is(spec.outputMode, "file") && !spec.outputFile.isEmpty()) {
            p(QStringLiteral("StandardOutput=append:") + spec.outputFile);
            p(QStringLiteral("StandardError=append:") + spec.outputFile);
        } else if (is(spec.outputMode, "journal")) {
            p(QStringLiteral("StandardOutput=journal"));
            p(QStringLiteral("StandardError=journal"));
        } else if (is(spec.outputMode, "null")) {
            p(QStringLiteral("StandardOutput=null"));
            p(QStringLiteral("StandardError=null"));
        }
    }
    if (!spec.syslogIdentifier.isEmpty()) {
        p(QStringLiteral("SyslogIdentifier=") + spec.syslogIdentifier);
    }
    if (spec.nice) {
        p(QStringLiteral("Nice=") + QString::number(*spec.nice));
    }
    if (spec.ioClass) {
        static const char *names[] = {"none", "realtime", "best-effort", "idle"};
        const int c = *spec.ioClass;
        p(QStringLiteral("IOSchedulingClass=") + QString::fromLatin1(c >= 0 && c <= 3 ? names[c] : "best-effort"));
    }
    if (spec.ioPriority) {
        p(QStringLiteral("IOSchedulingPriority=") + QString::number(*spec.ioPriority));
    }
    if (spec.cpuQuotaPerSecUSec) {
        p(QStringLiteral("CPUQuota=") + QString::number(*spec.cpuQuotaPerSecUSec / 10000) + QLatin1Char('%'));
    }
    if (spec.memoryMax) {
        p(QStringLiteral("MemoryMax=") + QString::number(*spec.memoryMax));
    }
    if (spec.memoryHigh) {
        p(QStringLiteral("MemoryHigh=") + QString::number(*spec.memoryHigh));
    }
    if (spec.cpuWeight) {
        p(QStringLiteral("CPUWeight=") + QString::number(*spec.cpuWeight));
    }
    return o;
}

ElevatedRequest buildAdopt(const QString &src, const QString &name, const BuildContext &ctx, const QString &method, const QString &socketPath, bool unadopt)
{
    return buildAdopt(src, name, QString(), ctx, method, socketPath, unadopt);
}

ElevatedRequest buildAdopt(const QString &src, const QString &name, const QString &expectSha256, const BuildContext &ctx, const QString &method,
                           const QString &socketPath, bool unadopt)
{
    ElevatedRequest req;
    req.method = method;
    req.tty = false;
    req.socketPath = socketPath;
    if (is(method, "sudo")) {
        return req; // sudo asks in a terminal; adopt runs in the background (LaunchboxInstance picks another method)
    }
    QString rand = socketPath.section(QLatin1Char('/'), -1);
    if (rand.startsWith(QLatin1String("root-")) && rand.endsWith(QLatin1String(".sock"))) {
        rand = rand.mid(5, rand.size() - 10);
    } else {
        rand = ctx.runId;
    }
    const QStringList prefix = elevatorPrefix(method, false, ctx, rand);
    if (prefix.isEmpty() || prefix.first().isEmpty() || name.isEmpty() || (!unadopt && src.isEmpty())) {
        return req;
    }
    QStringList words{QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), method, QStringLiteral("--channel"), socketPath};
    if (unadopt) {
        words << QStringLiteral("--unadopt") << name;
    } else {
        words << QStringLiteral("--adopt") << src << name;
        if (!expectSha256.isEmpty()) {
            words << QStringLiteral("--sha256") << expectSha256; // only the approved content
        }
    }
    req.elevatorArgv = prefix + QStringList{ctx.paths.helperFor(method)} + words;
    req.elevatorEnv = elevatorEnvFor(method, ctx.baseEnv);
    return req;
}

ElevatedRequest buildApprove(const RootItemSpec &item, const ApproveOptions &options, const BuildContext &ctx, const QString &method, const QString &socketPath)
{
    ElevatedRequest req;
    req.method = method;
    req.tty = false;
    req.socketPath = socketPath;
    // Only a method that asks for a password, in the background
    if (is(method, "sudo") || is(method, "sudo-nopasswd") || options.key.isEmpty() || item.argv.isEmpty()) {
        return req;
    }
    QString rand = socketPath.section(QLatin1Char('/'), -1);
    if (rand.startsWith(QLatin1String("root-")) && rand.endsWith(QLatin1String(".sock"))) {
        rand = rand.mid(5, rand.size() - 10);
    } else {
        rand = ctx.runId;
    }
    const QStringList prefix = elevatorPrefix(method, false, ctx, rand);
    if (prefix.isEmpty() || prefix.first().isEmpty()) {
        return req;
    }
    RootItemSpec spec = item;
    spec.pin.reset(); // the approval hashes the file itself
    if (!spec.cwd.startsWith(QLatin1Char('/'))) {
        return req;
    }
    const QStringList itemWords = helperArgs({spec}, method, socketPath, false, QString()).mid(6); // "--item 0 …"
    // --approve first (polkit picks the approval's own action and message by it), then everything
    // the approval records besides the item, so the password dialog's command line shows it
    QStringList words{QStringLiteral("--approve"), options.key, QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), method,
                      QStringLiteral("--channel"), socketPath};
    if (options.terminal) {
        words << QStringLiteral("--terminal");
    }
    {
        // the name the approval is listed under, shown in the dialog like everything it records
        // (without the control, format and bidirectional characters and line separators the helper
        // refuses there, slbsafety::hiddenCharacter)
        QString name;
        for (const char32_t c : spec.description.toUcs4()) {
            if (slbsafety::hiddenCharacter(c)) {
                continue;
            }
            const char32_t one[1] = {c};
            name += QString::fromUcs4(one, 1);
        }
        if (!name.isEmpty()) {
            words << QStringLiteral("--name") << name;
        }
    }
    words << QStringLiteral("--cwd") << spec.cwd;
    for (const QString &e : std::as_const(spec.env)) {
        words << QStringLiteral("--env") << e;
    }
    for (const QString &l : approvalLimitWords(spec)) {
        words << QStringLiteral("--limit") << l;
    }
    if (!options.adoptSource.isEmpty()) {
        if (options.adoptSha256.isEmpty()) {
            return req; // the helper copies only the content the user approved
        }
        words << QStringLiteral("--adopt") << options.adoptSource << options.adoptName << QStringLiteral("--sha256") << options.adoptSha256;
    }
    words << itemWords;
    if (!withinLimits({spec}, words)) {
        return req;
    }
    req.items = {spec};
    req.approveKey = options.key;
    req.elevatorArgv = prefix + QStringList{ctx.paths.helper} + words;
    req.elevatorEnv = elevatorEnvFor(method, ctx.baseEnv);
    return req;
}

QStringList approvalLimitWords(const RootItemSpec &item)
{
    QStringList words;
    auto limit = [&words](const char *key, auto value) {
        if (value) {
            words << QLatin1String(key) + QLatin1Char('=') + QString::number(*value);
        }
    };
    limit("nice", item.nice);
    limit("ioclass", item.ioClass);
    limit("ioprio", item.ioPriority);
    limit("cpuquota", item.cpuQuotaPercent);
    limit("memorymax", item.memoryMax);
    limit("memoryhigh", item.memoryHigh);
    limit("cpuweight", item.cpuWeight);
    return words;
}

QStringList helperArgs(const QList<RootItemSpec> &items, const QString &method, const QString &socketPath, bool tty, const QString &hold)
{
    QStringList a{QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), method, QStringLiteral("--channel"), socketPath};
    if (tty) {
        a << QStringLiteral("--tty") << QStringLiteral("--hold") << hold;
    }
    for (int i = 0; i < items.size(); ++i) {
        const RootItemSpec &r = items.at(i);
        QStringList flags;
        if (r.display.enabled) {
            flags << QStringLiteral("gui");
        }
        if (r.allowDangerousEnv) {
            flags << QStringLiteral("dangerous-env");
        }
        a << QStringLiteral("--item") << QString::number(i) << (flags.isEmpty() ? QStringLiteral("-") : flags.join(QLatin1Char(','))) << QString::number(r.itemArgIndex)
          << QString::number(r.argv.size());
        a << r.argv;
    }
    return a;
}
}
