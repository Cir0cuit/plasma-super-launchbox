// SPDX-License-Identifier: GPL-2.0-or-later
//
// See programresolver.h. Implementation notes and choices:
//
//  * Program lookup uses QStandardPaths::findExecutable over the PATH of the *base*
//    environment (user runs) or tools.rootPath (root runs), never the process's own PATH. An
//    empty search list is "not found" (findExecutable would fall back to $PATH otherwise).
//    Absolute names are taken as they are: a missing file fails the unit start (Type=exec, 203).
//  * The item file F is item.path for user runs and item.canonicalPath for root runs. The
//    default working directory is always the directory of item.path.
//  * runner "" or "auto" (an unresolved setting) is resolved here, and a runner that cannot apply
//    to the kind ("direct" for an .exe) falls back to the kind's own, so the builder never needs
//    the resolver to have run.
//  * The extension map does not reach the builder (LaunchInput has no KindConfig): the builder uses
//    settings.interpreter / interpreterArgs when set, else the built-in rows (builtinRow). `.ts`
//    takes the first of `deno run`, `bun`, `npx tsx` that is found.
//  * A shebang problem (bom/crlf/too-long) always takes the N07 path, executable or not.
//  * Venv: a direct run (executable script, good python shebang) stays `F ARGS` with only the venv
//    environment; an absolute shebang then does not use the venv's python (Settings::resolve does
//    not choose a direct run where that would ignore a venv the user chose). Interpreter runs use
//    <venv>/bin/python; for `env` shebangs the words after the program are kept only for `env -S`.
//  * interpreterArgs replace the options of a shebang. For `env` shebangs the program after env
//    (and, with `env -S`, env's own options and assignments before it) is not an option and stays.
//  * Custom commands: KShell treats '{' and '}' as meta characters, so the placeholders are swapped
//    for private-use code points before KShell::splitArgs and back afterwards. When {file} is
//    present but {args} is not, ARGS are appended at the end (they would be lost otherwise). The
//    only place "sh -c" can come from is the user's own custom command.
//  * Proton: protonPath may name the directory or its `proton` script. msi/bat role words (msiexec
//    /i, cmd /c) are inserted after the runner's own words for every Windows runner.
//    STEAM_COMPAT_DATA_PATH falls back to $XDG_DATA_HOME (else ~/.local/share) +
//    /superlaunchbox/prefixes/proton-default, the resolver's default.
//  * Notes and warnings in Result::notes: N05 N06 N07 N08 N18 N22 N23 N28 and the warnings S16
//    (broken shebang), S18 (foreign ELF), S19 (truncated AppImage), S24 (FUSE forced but
//    missing), S28 (SubstituteUID). The TMPDIR of an extracted AppImage needs Paths::cacheBase and
//    is added by CommandBuilder.

#include "programresolver.h"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>

#include <KShell>

#include "slbglobal.h"

namespace SLB::ProgramResolver
{
namespace
{
const QChar kSentFile(0xE003);
const QChar kSentArgs(0xE004);
const QChar kSentDir(0xE005);

struct Ctx {
    const LaunchInput &in;
    const ToolSnapshot &tools;
    const QProcessEnvironment &baseEnv;
    QString homeDir;
    bool root = false;
    Result r;
};

bool fail(Ctx &c, const char *code, const QStringList &args = {})
{
    if (c.r.error.isEmpty()) {
        c.r.error = QString::fromLatin1(code);
        c.r.errorArgs = args;
    }
    return false;
}

void note(Ctx &c, const char *code)
{
    const QString n = QString::fromLatin1(code);
    if (!c.r.notes.contains(n)) {
        c.r.notes << n;
    }
}

QString baseName(const QString &path)
{
    return path.section(QLatin1Char('/'), -1);
}

QString toolIdFor(const QString &name)
{
    const QString b = baseName(name);
    if (b == QLatin1String("wine") || b == QLatin1String("wine64")) {
        return QStringLiteral("wine");
    }
    if (b == QLatin1String("java")) {
        return QStringLiteral("java");
    }
    if (b == QLatin1String("xvfb-run")) {
        return QStringLiteral("xvfb");
    }
    if (b == QLatin1String("unsquashfs")) {
        return QStringLiteral("squashfs");
    }
    if (b == QLatin1String("gpg") || b == QLatin1String("xhost") || b == QLatin1String("kdesu")) {
        return b;
    }
    return QString();
}

QStringList searchPaths(const Ctx &c)
{
    const QString path = c.root ? c.tools.rootPath : c.baseEnv.value(QStringLiteral("PATH"));
    return path.split(QLatin1Char(':'), Qt::SkipEmptyParts);
}

/// Returns "" (and sets E05) when the program cannot be found.
QString lookup(Ctx &c, const QString &name)
{
    if (name.startsWith(QLatin1Char('/'))) {
        return name;
    }
    if (name.isEmpty() || name.contains(QLatin1Char('/'))) {
        fail(c, "E05", {name, toolIdFor(name)});
        return QString();
    }
    const QStringList paths = searchPaths(c);
    const QString found = paths.isEmpty() ? QString() : QStandardPaths::findExecutable(name, paths);
    if (found.isEmpty()) {
        fail(c, "E05", {name, toolIdFor(name)});
    }
    return found;
}

/// Silent variant for "first found of" choices.
QString probe(const Ctx &c, const QString &name)
{
    const QStringList paths = searchPaths(c);
    return paths.isEmpty() ? QString() : QStandardPaths::findExecutable(name, paths);
}

bool isPythonName(const QString &program)
{
    static const QRegularExpression re(QStringLiteral("^python[0-9.]*\\z"));
    return re.match(baseName(program)).hasMatch();
}

/// The runner to use for "auto"/"" and for runners that do not apply to the kind.
QString effectiveRunner(const Ctx &c)
{
    const ItemInfo &it = c.in.item;
    const EffectiveSettings &s = c.in.settings;
    QString runner = s.runner;
    const bool unset = runner.isEmpty() || runner == QLatin1String("auto");
    switch (it.kind) {
    case Kind::Elf:
    case Kind::AppImage:
        if (unset || (runner != QLatin1String("custom") && runner != QLatin1String("interpreter"))) {
            return QStringLiteral("direct");
        }
        return runner;
    case Kind::Shell:
    case Kind::Script:
        if (unset || (runner != QLatin1String("direct") && runner != QLatin1String("interpreter") && runner != QLatin1String("custom"))) {
            const bool shebangOk = !it.hints.interpreter.isEmpty() && it.hints.shebangProblem.isEmpty();
            return (it.executable && shebangOk && s.interpreter.isEmpty()) ? QStringLiteral("direct") : QStringLiteral("interpreter");
        }
        return runner;
    case Kind::Exe:
        if (runner == QLatin1String("wine") || runner == QLatin1String("proton") || runner == QLatin1String("umu") || runner == QLatin1String("custom")) {
            return runner;
        }
        if (!c.tools.umuRun.isEmpty()) {
            return QStringLiteral("umu");
        }
        if (!c.tools.wine.isEmpty()) {
            return QStringLiteral("wine");
        }
        for (const WineRunnerInfo &w : c.tools.wineRunners) {
            if (w.kind == QLatin1String("wine")) {
                return QStringLiteral("wine");
            }
        }
        for (const WineRunnerInfo &w : c.tools.wineRunners) {
            if (w.kind == QLatin1String("proton")) {
                return QStringLiteral("proton");
            }
        }
        return QStringLiteral("wine");
    case Kind::Jar:
        return runner == QLatin1String("custom") ? runner : QStringLiteral("java");
    case Kind::Desktop:
        return runner == QLatin1String("custom") ? runner : QStringLiteral("desktop");
    case Kind::FlatpakRef:
    case Kind::FlatpakBundle:
        return runner == QLatin1String("custom") ? runner : QStringLiteral("flatpak");
    case Kind::Chain:
    case Kind::Unknown:
        break;
    }
    return runner;
}

struct ExtRow {
    QString program;
    QStringList args;
};

/// The built-in rows for interpreters.
std::optional<ExtRow> builtinRow(const Ctx &c, const QString &ext)
{
    static const QHash<QString, ExtRow> rows = {
        {QStringLiteral("bash"), {QStringLiteral("bash"), {}}},
        {QStringLiteral("zsh"), {QStringLiteral("zsh"), {}}},
        {QStringLiteral("ksh"), {QStringLiteral("ksh"), {}}},
        {QStringLiteral("csh"), {QStringLiteral("csh"), {}}},
        {QStringLiteral("tcsh"), {QStringLiteral("tcsh"), {}}},
        {QStringLiteral("fish"), {QStringLiteral("fish"), {}}},
        {QStringLiteral("py"), {QStringLiteral("python3"), {}}},
        {QStringLiteral("pyw"), {QStringLiteral("python3"), {}}},
        {QStringLiteral("pl"), {QStringLiteral("perl"), {}}},
        {QStringLiteral("rb"), {QStringLiteral("ruby"), {}}},
        {QStringLiteral("js"), {QStringLiteral("node"), {}}},
        {QStringLiteral("mjs"), {QStringLiteral("node"), {}}},
        {QStringLiteral("cjs"), {QStringLiteral("node"), {}}},
        {QStringLiteral("lua"), {QStringLiteral("lua"), {}}},
        {QStringLiteral("php"), {QStringLiteral("php"), {}}},
        {QStringLiteral("tcl"), {QStringLiteral("tclsh"), {}}},
        {QStringLiteral("awk"), {QStringLiteral("awk"), {QStringLiteral("-f")}}},
        {QStringLiteral("r"), {QStringLiteral("Rscript"), {}}},
        {QStringLiteral("jl"), {QStringLiteral("julia"), {}}},
        {QStringLiteral("nu"), {QStringLiteral("nu"), {}}},
        {QStringLiteral("ps1"), {QStringLiteral("pwsh"), {QStringLiteral("-File")}}},
        {QStringLiteral("go"), {QStringLiteral("go"), {QStringLiteral("run")}}},
    };
    if (ext == QLatin1String("sh")) {
        // KindConfig::shNoShebang: bash when installed, else sh.
        return ExtRow{c.tools.bash.isEmpty() ? QStringLiteral("sh") : c.tools.bash, {}};
    }
    if (ext == QLatin1String("ts")) {
        if (!probe(c, QStringLiteral("deno")).isEmpty()) {
            return ExtRow{QStringLiteral("deno"), {QStringLiteral("run")}};
        }
        if (!probe(c, QStringLiteral("bun")).isEmpty()) {
            return ExtRow{QStringLiteral("bun"), {}};
        }
        return ExtRow{QStringLiteral("npx"), {QStringLiteral("tsx")}};
    }
    const auto it = rows.constFind(ext);
    if (it == rows.constEnd()) {
        return std::nullopt;
    }
    return *it;
}

QString venvFor(const Ctx &c)
{
    const QString v = c.in.settings.pythonVenv;
    if (v == QLatin1String("auto")) {
        return c.in.item.hints.venvPath;
    }
    if (v == QLatin1String("none") || !v.startsWith(QLatin1Char('/'))) {
        return QString();
    }
    return v;
}

/// Words of a shebang argument that a venv python keeps: all of them for a direct
/// interpreter, for `env` only the words after the program when `-S` split the line.
QStringList venvShebangArgs(const KindHints &h)
{
    if (h.interpreterArg.isEmpty()) {
        return {};
    }
    if (baseName(h.interpreter) != QLatin1String("env")) {
        return {h.interpreterArg};
    }
    QStringList words = h.interpreterArg.split(QRegularExpression(QStringLiteral("[ \t]+")), Qt::SkipEmptyParts);
    if (words.isEmpty() || !words.first().startsWith(QLatin1String("-S"))) {
        return {};
    }
    const QString rest = words.takeFirst().mid(2);
    if (!rest.isEmpty()) {
        words.prepend(rest);
    }
    // skip env options and NAME=value assignments, then the program itself
    while (!words.isEmpty() && (words.first().startsWith(QLatin1Char('-')) || words.first().contains(QLatin1Char('=')))) {
        words.removeFirst();
    }
    if (!words.isEmpty()) {
        words.removeFirst();
    }
    return words;
}

/// `env` shebangs: the words up to and including the program env starts, e.g. {"python3"} or, with
/// `-S`, {"-i", "LANG=C", "python3"}. Empty when no program is named.
QStringList envProgramWords(const KindHints &h)
{
    QStringList words = h.interpreterArg.split(QRegularExpression(QStringLiteral("[ \t]+")), Qt::SkipEmptyParts);
    if (words.isEmpty()) {
        return {};
    }
    QString first = words.first();
    for (const QLatin1String option : {QLatin1String("-S"), QLatin1String("--split-string=")}) {
        if (first.startsWith(option)) {
            first = first.mid(option.size());
            words.removeFirst();
            if (!first.isEmpty()) {
                words.prepend(first);
            }
            break;
        }
    }
    static const QStringList withValue = {QStringLiteral("-u"), QStringLiteral("--unset"), QStringLiteral("-C"), QStringLiteral("--chdir")};
    for (qsizetype i = 0; i < words.size(); ++i) {
        if (withValue.contains(words.at(i))) {
            ++i;
        } else if (!words.at(i).startsWith(QLatin1Char('-')) && !words.at(i).contains(QLatin1Char('='))) {
            return words.first(i + 1);
        }
    }
    return {};
}

void applyVenvEnv(Ctx &c, const QString &venv)
{
    if (c.root) {
        note(c, "N23");
        return;
    }
    const QString base = c.baseEnv.value(QStringLiteral("PATH"));
    c.r.setEnv << QStringLiteral("VIRTUAL_ENV=") + venv;
    c.r.setEnv << QStringLiteral("PATH=") + venv + QStringLiteral("/bin") + (base.isEmpty() ? QString() : QLatin1Char(':') + base);
    c.r.unsetEnv << QStringLiteral("PYTHONHOME");
}

QString fileArg(const Ctx &c)
{
    const ItemInfo &it = c.in.item;
    return (c.root && !it.canonicalPath.isEmpty()) ? it.canonicalPath : it.path;
}

QStringList userArgs(const Ctx &c)
{
    return c.in.settings.args + c.in.extraArgs;
}

/// `P IARGS F ARGS` with the venv substitution.
bool programRun(Ctx &c, const QString &program, const QStringList &iargs)
{
    const QString p = lookup(c, program);
    if (p.isEmpty()) {
        return false;
    }
    QString prog = p;
    const QString venv = venvFor(c);
    if (!venv.isEmpty() && isPythonName(program)) {
        prog = venv + QStringLiteral("/bin/python");
        applyVenvEnv(c, venv);
    }
    c.r.argv = QStringList{prog} + iargs + QStringList{fileArg(c)} + userArgs(c);
    c.r.itemArgIndex = 1 + int(iargs.size());
    c.r.runner = QStringLiteral("interpreter");
    return true;
}

/// Shebang run `I [A] F ARGS` (kernel semantics) or, with a python venv, `<venv>/bin/python [A'] F ARGS`.
bool shebangRun(Ctx &c)
{
    const KindHints &h = c.in.item.hints;
    const EffectiveSettings &s = c.in.settings;
    const QString venv = venvFor(c);
    const bool python = isPythonName(h.interpreterProgram) || isPythonName(h.interpreter);
    if (!venv.isEmpty() && python) {
        const QStringList a = s.interpreterArgs.isEmpty() ? venvShebangArgs(h) : s.interpreterArgs;
        c.r.argv = QStringList{venv + QStringLiteral("/bin/python")} + a + QStringList{fileArg(c)} + userArgs(c);
        c.r.itemArgIndex = 1 + int(a.size());
        c.r.runner = QStringLiteral("interpreter");
        applyVenvEnv(c, venv);
        return true;
    }
    const QString interp = lookup(c, h.interpreter);
    if (interp.isEmpty()) {
        return false;
    }
    QStringList a;
    if (!s.interpreterArgs.isEmpty()) {
        if (baseName(h.interpreter) == QLatin1String("env")) {
            a = envProgramWords(h);
            if (a.size() == 1) {
                return programRun(c, a.first(), s.interpreterArgs);
            }
        }
        a += s.interpreterArgs;
    } else if (!h.interpreterArg.isEmpty()) {
        a << h.interpreterArg;
    }
    c.r.argv = QStringList{interp} + a + QStringList{fileArg(c)} + userArgs(c);
    c.r.itemArgIndex = 1 + int(a.size());
    c.r.runner = QStringLiteral("interpreter");
    return true;
}

bool extensionRun(Ctx &c)
{
    const KindHints &h = c.in.item.hints;
    const auto row = builtinRow(c, h.extension);
    if (!row) {
        return fail(c, "E04");
    }
    const QStringList iargs = c.in.settings.interpreterArgs.isEmpty() ? row->args : c.in.settings.interpreterArgs;
    return programRun(c, row->program, iargs);
}

bool interpreterRun(Ctx &c)
{
    const ItemInfo &it = c.in.item;
    const KindHints &h = it.hints;
    const EffectiveSettings &s = c.in.settings;
    if (!s.interpreter.isEmpty()) {
        return programRun(c, s.interpreter, s.interpreterArgs);
    }
    if (it.kind == Kind::Elf) {
        if (h.elfInterp.isEmpty()) {
            return fail(c, "E03");
        }
        const QString loader = lookup(c, h.elfInterp);
        if (loader.isEmpty()) {
            return false;
        }
        c.r.argv = QStringList{loader, fileArg(c)} + userArgs(c);
        c.r.itemArgIndex = 1;
        c.r.runner = QStringLiteral("interpreter");
        note(c, "N08");
        return true;
    }
    if (it.kind != Kind::Shell && it.kind != Kind::Script) {
        return fail(c, "E04");
    }
    if (!h.shebangProblem.isEmpty()) {
        note(c, "N07");
        if (it.executable) {
            note(c, "S16");
        }
        if (!h.interpreterProgram.isEmpty()) {
            return programRun(c, h.interpreterProgram, s.interpreterArgs);
        }
        return extensionRun(c);
    }
    if (!h.interpreter.isEmpty()) {
        return shebangRun(c);
    }
    return extensionRun(c);
}

bool appImageRun(Ctx &c)
{
    const ItemInfo &it = c.in.item;
    const KindHints &h = it.hints;
    const EffectiveSettings &s = c.in.settings;
    if (!it.executable) {
        return fail(c, "E03");
    }
    c.r.argv = QStringList{fileArg(c)} + userArgs(c);
    c.r.itemArgIndex = 0;
    c.r.runner = QStringLiteral("direct");
    if (h.appImageTruncated) {
        note(c, "S19");
    }
    const bool fuseMissing = (h.appImageNeedsLibfuse2 && !c.tools.libfuse2) || (h.appImageRuntime == QLatin1String("static") && !c.tools.fusermount);
    const QString mode = s.appImageMode;
    bool extract = mode == QLatin1String("extract");
    if (mode.isEmpty() || mode == QLatin1String("auto")) {
        extract = c.root || fuseMissing;
    }
    if (mode == QLatin1String("fuse") && fuseMissing) {
        note(c, "S24");
    }
    if (!extract) {
        return true;
    }
    if (h.appImageType == 1) {
        note(c, "N06");
        return true;
    }
    c.r.setEnv << QStringLiteral("APPIMAGE_EXTRACT_AND_RUN=1");
    if (c.root || fuseMissing) {
        note(c, "N05");
    }
    return true;
}

bool directRun(Ctx &c)
{
    const ItemInfo &it = c.in.item;
    const KindHints &h = it.hints;
    switch (it.kind) {
    case Kind::Elf:
        if (h.foreignArch) {
            note(c, "S18");
        }
        if (!it.executable) {
            return interpreterRun(c);
        }
        c.r.argv = QStringList{fileArg(c)} + userArgs(c);
        c.r.itemArgIndex = 0;
        c.r.runner = QStringLiteral("direct");
        return true;
    case Kind::AppImage:
        return appImageRun(c);
    case Kind::Shell:
    case Kind::Script: {
        const bool shebangOk = !h.interpreter.isEmpty() && h.shebangProblem.isEmpty();
        if (!it.executable || !shebangOk) {
            return interpreterRun(c);
        }
        // Shell/Script, executable, shebang ok: direct, F ARGS, only the venv environment; argv[0]
        // stays the script, so a root run has nothing to change.
        const QString venv = venvFor(c);
        const bool python = isPythonName(h.interpreterProgram) || isPythonName(h.interpreter);
        if (!venv.isEmpty() && python && !c.root) {
            applyVenvEnv(c, venv);
        }
        c.r.argv = QStringList{fileArg(c)} + userArgs(c);
        c.r.itemArgIndex = 0;
        c.r.runner = QStringLiteral("direct");
        return true;
    }
    default:
        break;
    }
    return fail(c, "E02");
}

QString winePrefix(const Ctx &c)
{
    const QString p = c.in.settings.winePrefix;
    return p.isEmpty() ? c.in.item.hints.winePrefix : p;
}

QStringList windowsRoleArgs(const Ctx &c)
{
    const KindHints &h = c.in.item.hints;
    QString role = h.peExtensionRole;
    if (role.isEmpty()) {
        if (h.extension == QLatin1String("msi")) {
            role = QStringLiteral("msi");
        } else if (h.extension == QLatin1String("bat") || h.extension == QLatin1String("cmd")) {
            role = QStringLiteral("bat");
        }
    }
    if (role == QLatin1String("msi")) {
        return {QStringLiteral("msiexec"), QStringLiteral("/i")};
    }
    if (role == QLatin1String("bat")) {
        return {QStringLiteral("cmd"), QStringLiteral("/c")};
    }
    return {};
}

void wineDebug(Ctx &c)
{
    if (!c.in.settings.wineDebug.isEmpty()) {
        c.r.setEnv << QStringLiteral("WINEDEBUG=") + c.in.settings.wineDebug;
    }
}

bool wineRun(Ctx &c)
{
    const EffectiveSettings &s = c.in.settings;
    QString w;
    if (!s.wineBinary.isEmpty()) {
        w = lookup(c, s.wineBinary);
    } else if (!c.tools.wine.isEmpty()) {
        w = c.tools.wine;
    } else {
        for (const WineRunnerInfo &r : c.tools.wineRunners) {
            if (r.kind == QLatin1String("wine") && !r.path.isEmpty()) {
                w = r.path;
                break;
            }
        }
        if (w.isEmpty()) {
            w = lookup(c, QStringLiteral("wine"));
        }
    }
    if (w.isEmpty()) {
        return false;
    }
    const QStringList role = windowsRoleArgs(c);
    c.r.argv = QStringList{w} + role + QStringList{fileArg(c)} + userArgs(c);
    c.r.itemArgIndex = 1 + int(role.size());
    c.r.runner = QStringLiteral("wine");
    if (const QString pfx = winePrefix(c); !pfx.isEmpty()) {
        c.r.setEnv << QStringLiteral("WINEPREFIX=") + pfx;
    }
    wineDebug(c);
    return true;
}

bool protonRun(Ctx &c)
{
    const EffectiveSettings &s = c.in.settings;
    if (!s.protonPath.startsWith(QLatin1Char('/'))) {
        return fail(c, "E05", {QStringLiteral("proton"), QString()});
    }
    const QString script = baseName(s.protonPath) == QLatin1String("proton") ? s.protonPath : s.protonPath + QStringLiteral("/proton");
    const QStringList role = windowsRoleArgs(c);
    c.r.argv = QStringList{script, QStringLiteral("waitforexitandrun")} + role + QStringList{fileArg(c)} + userArgs(c);
    c.r.itemArgIndex = 2 + int(role.size());
    c.r.runner = QStringLiteral("proton");
    const QString pfx = winePrefix(c);
    QString compat;
    if (!pfx.isEmpty()) {
        compat = baseName(pfx) == QLatin1String("pfx") ? QFileInfo(pfx).path() : pfx;
    } else {
        QString data = c.baseEnv.value(QStringLiteral("XDG_DATA_HOME"));
        if (!data.startsWith(QLatin1Char('/'))) {
            data = c.homeDir + QStringLiteral("/.local/share");
        }
        compat = data + QLatin1Char('/') + kSubdir + QStringLiteral("/prefixes/proton-default");
    }
    c.r.setEnv << QStringLiteral("STEAM_COMPAT_DATA_PATH=") + compat;
    if (!c.tools.steamRoot.isEmpty()) {
        c.r.setEnv << QStringLiteral("STEAM_COMPAT_CLIENT_INSTALL_PATH=") + c.tools.steamRoot;
    } else {
        note(c, "N22");
    }
    wineDebug(c);
    return true;
}

bool umuRun(Ctx &c)
{
    const EffectiveSettings &s = c.in.settings;
    const QString u = c.tools.umuRun.isEmpty() ? lookup(c, QStringLiteral("umu-run")) : c.tools.umuRun;
    if (u.isEmpty()) {
        return false;
    }
    const QStringList role = windowsRoleArgs(c);
    c.r.argv = QStringList{u} + role + QStringList{fileArg(c)} + userArgs(c);
    c.r.itemArgIndex = 1 + int(role.size());
    c.r.runner = QStringLiteral("umu");
    c.r.setEnv << QStringLiteral("GAMEID=umu-default");
    if (const QString pfx = winePrefix(c); !pfx.isEmpty()) {
        c.r.setEnv << QStringLiteral("WINEPREFIX=") + pfx;
    }
    if (!s.protonPath.isEmpty()) {
        c.r.setEnv << QStringLiteral("PROTONPATH=") + s.protonPath;
    }
    wineDebug(c);
    return true;
}

bool javaRun(Ctx &c)
{
    const ItemInfo &it = c.in.item;
    const EffectiveSettings &s = c.in.settings;
    if (it.kind == Kind::Jar && !it.hints.jarRunnable) {
        return fail(c, "E06");
    }
    QString j;
    if (!s.javaBinary.isEmpty()) {
        j = lookup(c, s.javaBinary);
    } else {
        if (!c.root) {
            const QString home = c.baseEnv.value(QStringLiteral("JAVA_HOME"));
            if (home.startsWith(QLatin1Char('/'))) {
                const QString candidate = home + QStringLiteral("/bin/java");
                if (QFileInfo(candidate).isExecutable()) {
                    j = candidate;
                }
            }
        }
        if (j.isEmpty()) {
            j = lookup(c, QStringLiteral("java"));
        }
    }
    if (j.isEmpty()) {
        return false;
    }
    c.r.argv = QStringList{j, QStringLiteral("-jar"), fileArg(c)} + userArgs(c);
    c.r.itemArgIndex = 2;
    c.r.runner = QStringLiteral("java");
    for (const Finding &f : it.findings) {
        if (f.code == QLatin1String("S25")) {
            note(c, "S25");
        }
    }
    return true;
}

bool flatpakRun(Ctx &c)
{
    const ItemInfo &it = c.in.item;
    const KindHints &h = it.hints;
    const EffectiveSettings &s = c.in.settings;
    const QString fp = c.tools.flatpak.isEmpty() ? lookup(c, QStringLiteral("flatpak")) : c.tools.flatpak;
    if (fp.isEmpty()) {
        return false;
    }
    const QString appId = h.flatpakAppId;
    const bool installed = !appId.isEmpty() && (h.flatpakInstalled || c.tools.flatpakApps.contains(appId));
    if (!installed) {
        return fail(c, "E08", {appId});
    }
    QStringList argv{fp, QStringLiteral("run")};
    const QString branch = s.flatpakBranch.isEmpty() ? h.flatpakBranch : s.flatpakBranch;
    if (!branch.isEmpty()) {
        argv << QStringLiteral("--branch=") + branch;
    }
    if (!s.flatpakCommand.isEmpty()) {
        argv << QStringLiteral("--command=") + s.flatpakCommand;
    }
    argv << appId;
    c.r.argv = argv + userArgs(c);
    c.r.itemArgIndex = -1;
    c.r.runner = QStringLiteral("flatpak");
    return true;
}

bool desktopRun(Ctx &c)
{
    const LaunchInput &in = c.in;
    const KindHints &h = in.item.hints;
    if (in.desktopArgv.isEmpty() || in.desktopArgv.first().isEmpty()) {
        return fail(c, "E12", {QString()});
    }
    QStringList argv = in.desktopArgv;
    argv[0] = lookup(c, argv.first());
    if (argv.first().isEmpty()) {
        return false;
    }
    c.r.argv = argv;
    c.r.itemArgIndex = 0;
    c.r.runner = QStringLiteral("desktop");
    if (h.desktopSubstituteUid) {
        note(c, "S28");
    }
    // N18: user arguments given, but the Exec line did not take them. Decided where the line was
    // expanded (DesktopEntry::expandExec): the words of the argv do not tell, since a fixed word
    // of the line may contain an argument that was dropped.
    if (!userArgs(c).isEmpty() && !in.desktopArgsPassed) {
        note(c, "N18");
    } else if (in.desktopOptionsLeftOut) {
        note(c, "N28"); // the files and addresses were passed, the options given with them were not
    }
    return true;
}

bool customRun(Ctx &c)
{
    const QString cmd = c.in.settings.customCommand;
    for (const QChar ch : cmd) {
        if (ch.unicode() >= 0xE000 && ch.unicode() <= 0xE00F) {
            return fail(c, "E13");
        }
    }
    QString masked = cmd;
    masked.replace(QStringLiteral("{file}"), QString(kSentFile));
    masked.replace(QStringLiteral("{args}"), QString(kSentArgs));
    masked.replace(QStringLiteral("{dir}"), QString(kSentDir));
    KShell::Errors err = KShell::NoError;
    const QStringList words = KShell::splitArgs(masked, KShell::AbortOnMeta | KShell::TildeExpand, &err);
    if (err != KShell::NoError || words.isEmpty()) {
        return fail(c, "E13");
    }
    const QString f = fileArg(c);
    const QString dir = QFileInfo(c.in.item.path).absolutePath();
    const QStringList args = userArgs(c);
    QStringList argv;
    int fileIndex = -1;
    bool hadArgs = false;
    for (const QString &w : words) {
        if (w == QString(kSentArgs)) {
            argv << args;
            hadArgs = true;
            continue;
        }
        if (w.contains(kSentArgs)) {
            return fail(c, "E13");
        }
        if (w.contains(kSentFile) && fileIndex < 0) {
            fileIndex = int(argv.size());
        }
        QString x = w;
        x.replace(kSentFile, f);
        x.replace(kSentDir, dir);
        argv << x;
    }
    if (fileIndex < 0) {
        fileIndex = int(argv.size());
        argv << f;
    }
    if (!hadArgs) {
        argv << args;
    }
    if (argv.isEmpty() || argv.first().isEmpty()) {
        return fail(c, "E13");
    }
    argv[0] = lookup(c, argv.first());
    if (argv.first().isEmpty()) {
        return false;
    }
    c.r.argv = argv;
    c.r.itemArgIndex = fileIndex;
    c.r.runner = QStringLiteral("custom");
    return true;
}
}

Result resolve(const LaunchInput &in, const ToolSnapshot &tools, const QProcessEnvironment &baseEnv, const QString &homeDir)
{
    Ctx c{in, tools, baseEnv, homeDir, in.settings.runAsRoot, {}};
    const ItemInfo &it = in.item;

    switch (it.kind) {
    case Kind::Desktop:
        c.r.workDirDefault = in.desktopWorkDir.isEmpty() ? homeDir : in.desktopWorkDir;
        break;
    case Kind::FlatpakRef:
    case Kind::FlatpakBundle:
        c.r.workDirDefault = homeDir;
        break;
    default:
        c.r.workDirDefault = QFileInfo(it.path).absolutePath();
        break;
    }

    if (it.kind == Kind::Unknown || it.kind == Kind::Chain) {
        fail(c, "E02");
        return c.r;
    }

    const QString runner = effectiveRunner(c);
    bool ok = false;
    if (runner == QLatin1String("custom")) {
        ok = customRun(c);
    } else if (runner == QLatin1String("desktop")) {
        ok = it.kind == Kind::Desktop ? desktopRun(c) : fail(c, "E02");
    } else if (runner == QLatin1String("flatpak")) {
        ok = flatpakRun(c);
    } else if (runner == QLatin1String("wine")) {
        ok = wineRun(c);
    } else if (runner == QLatin1String("proton")) {
        ok = protonRun(c);
    } else if (runner == QLatin1String("umu")) {
        ok = umuRun(c);
    } else if (runner == QLatin1String("java")) {
        ok = javaRun(c);
    } else if (runner == QLatin1String("interpreter")) {
        ok = (it.kind == Kind::AppImage) ? appImageRun(c) : interpreterRun(c);
    } else {
        ok = directRun(c);
    }
    if (!ok) {
        c.r.argv.clear();
        c.r.setEnv.clear();
        c.r.unsetEnv.clear();
        c.r.itemArgIndex = 0;
        return c.r;
    }

    // Runners that cannot run as root, checked after the program so that a missing tool or a
    // missing app is reported first.
    if (c.root
        && (c.r.runner == QLatin1String("wine") || c.r.runner == QLatin1String("proton") || c.r.runner == QLatin1String("umu")
            || c.r.runner == QLatin1String("flatpak"))) {
        fail(c, "E11", {c.r.runner});
        c.r.argv.clear();
        c.r.setEnv.clear();
        c.r.unsetEnv.clear();
        return c.r;
    }
    return c.r;
}
}
