// SPDX-License-Identifier: GPL-2.0-or-later
//
// See settingsresolver.h. The run-settings resolver and the built-in extension table.
//
// Pipeline of resolve(): every layer is sanitized for its own Layer, merged in the order
// builtin ⊕ global ⊕ preset ⊕ sidecar ⊕ item ⊕ adhoc ("env" per variable), parsed into
// EffectiveSettings, then the "auto"/empty values are resolved and the coercions the resolver owns
// are applied, each recorded as an "N.." note.
//
// Implementation choices:
//  * resolve() has no KindConfig: the built-in rows of the extension table are its own (and
//    ProgramResolver's) rules; a row the user added or changed comes in as Layers::extension. It is
//    lower than every layer: it applies only where the item has the runner "auto" and, for scripts,
//    neither a first line that names the interpreter nor an interpreter of its own. The runner is
//    set before the Wine prefix and the runner binary are resolved, so both belong to it. Only the
//    program and arguments of script rows are used; Windows programs and Java programs have no such
//    fields (msiexec /i, cmd /c and -jar are fixed) except the command of the runner "custom".
//  * A direct run gives the script neither interpreterArgs nor, with an absolute first line or as
//    root, a venv. An item with the runner "auto" that has interpreterArgs, or a venv the user chose
//    and a direct run would ignore, therefore runs through its interpreter. A venv that was only
//    detected changes nothing.
//  * The runner-specific values (winePrefix, wineBinary, protonPath, javaBinary) are resolved only
//    when the resolved runner uses them, so a tool installed later does not change the root command
//    digest of an unrelated item.
//  * wineBinary, protonPath and javaBinary are taken from ToolSnapshot for user runs only. For
//    runAsRoot the configured value stays (usually ""): the user's JAVA_HOME/PATH must not be
//    consulted for root, ProgramResolver then looks the program up in tools.rootPath, and runner
//    binaries found by ToolProbe stay out of the digest, so detecting a new JVM never asks for a
//    new root approval (S38). Validity reports E05 for such a root item only when ToolProbe found
//    no runner of that type at all.
//  * A root item whose method is sudo in a non-terminal mode keeps sudo when no other method is
//    available; validity then blocks it with E10.
//  * sudo-nopasswd while the widget's allowPasswordlessSudo is off
//    (ToolSnapshot::sudoNoPasswdAllowed) is replaced like an inherited unavailable method, also
//    when the item set it itself, with note N27; it is never a substitute for another method. With
//    the setting on but no NOPASSWD rule (S43) an own sudo-nopasswd stays and validity blocks it,
//    as for every other own method.
//  * workingDir "" of a Desktop item resolves to the home directory: the entry's Path= is not in
//    ItemInfo; LaunchboxInstance::buildInput, which reads the entry, puts it in place of the home
//    directory when workingDirConfigured == "".
//  * The proton default prefix lives below GenericDataLocation/superlaunchbox/prefixes
//    (Paths::dataBase); reading that location is the only environment access of resolve().
//  * N11 is applied only when ToolSnapshot::userCgroupControllers is non-empty (empty = unknown).
//    N09 and N10 cannot occur: nice and ioClass have no negative / realtime values.
//  * A venv without pyvenv.cfg is reported by validity() as E05 (Block, args {<venv>/bin/python,
//    ""}), only when the venv applies (python item, runner direct/interpreter). That stat is
//    validity()'s only file access; resolve() keeps the path as configured.
//  * rootCommandInput() / rootCommandDigest() read the .desktop entry for kind Desktop when the
//    caller passes no desktopArgv (DesktopEntry::execArgv without URLs); every other input is the
//    ItemInfo and the effective settings. The adopted copy is covered because the caller passes the
//    ItemInfo with the copy's canonicalPath.

#include "settingsresolver.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMutex>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>

#include <algorithm>
#include <cmath>
#include <string>
#include <vector>

#include "desktopentry.h"
#include "envfilter.h"
#include "jsonutil.h"
#include "slbglobal.h"

using namespace Qt::StringLiterals;

namespace SLB::Settings
{
namespace
{
constexpr int kMaxListEntries = 256;
constexpr int kMaxListString = 4096;
constexpr int kMaxEnvEntries = 256;
constexpr int kMaxEnvValue = 32768;

const QString kAbsPath = u"/[^\\n\\r]*"_s;
const QString kEnvName = u"[A-Za-z_][A-Za-z0-9_]*"_s;

struct Row {
    const char *name;
    const char *type;
    QJsonValue builtin;
    QStringList allowed;
    int min;
    int max;
    const char *layers; // letters of G P S I A
    QString pattern;
};

QList<FieldSpec> buildSchema()
{
    // Bytes only: systemd's percent form has no place in UnitSpec / the helper's LIMIT.
    const QString memory = u"|[1-9][0-9]{0,12}[KMGT]?"_s;
    const QList<Row> rows = {
        {"runMode", "string", u"auto"_s, {u"auto"_s, u"terminal"_s, u"detached"_s, u"headless"_s, u"service"_s}, 0, 0, "GPSIA", {}},
        {"terminalApp",
         "string",
         u"default"_s,
         {u"default"_s,
          u"custom"_s,
          u"konsole"_s,
          u"xterm"_s,
          u"kitty"_s,
          u"alacritty"_s,
          u"foot"_s,
          u"wezterm"_s,
          u"gnome-terminal"_s,
          u"kgx"_s,
          u"ptyxis"_s,
          u"xdg-terminal-exec"_s},
         0,
         0,
         "GPSIA",
         {}},
        {"terminalCustom", "string", u""_s, {}, 0, 0, "GPSI", {}},
        {"terminalHold", "string", u"keepOnError"_s, {u"close"_s, u"keep"_s, u"keepOnError"_s}, 0, 0, "GPSIA", {}},
        {"terminalHoldAction", "string", u"prompt"_s, {u"prompt"_s, u"shell"_s}, 0, 0, "GPSI", {}},
        {"headlessXvfb", "bool", false, {}, 0, 0, "GPSIA", {}},
        {"headlessXvfbScreen", "string", u"1920x1080x24"_s, {}, 0, 0, "GPSI", u"[0-9]{2,5}x[0-9]{2,5}x(8|16|24|30)"_s},
        {"headlessOffscreenToolkits", "bool", false, {}, 0, 0, "GPSI", {}},
        {"serviceRestart", "string", u"no"_s, {u"no"_s, u"on-failure"_s, u"always"_s}, 0, 0, "GPSI", {}},
        {"serviceRestartSec", "int", 5, {}, 1, 3600, "GPSI", {}},
        {"logOutput", "string", u"auto"_s, {u"auto"_s, u"file"_s, u"journal"_s, u"none"_s}, 0, 0, "GPSIA", {}},
        {"unbufferedOutput", "string", u"auto"_s, {u"auto"_s, u"on"_s, u"off"_s}, 0, 0, "GPSI", {}},
        {"runAsRoot", "bool", false, {}, 0, 0, "IA", {}},
        {"elevationMethod", "string", u"pkexec"_s, {u"pkexec"_s, u"sudo"_s, u"kdesu"_s, u"run0"_s, u"sudo-nopasswd"_s}, 0, 0, "GPIA", {}},
        {"rootDisplay", "bool", false, {}, 0, 0, "I", {}},
        {"allowDangerousEnv", "bool", false, {}, 0, 0, "I", {}},
        {"workingDir", "string", u""_s, {}, 0, 0, "GPSI", u"|~|"_s + kAbsPath},
        {"args", "stringlist", QJsonArray(), {}, 0, 0, "PSI", {}},
        {"promptArgs", "bool", false, {}, 0, 0, "PSI", {}},
        {"env", "envmap", QJsonObject(), {}, 0, 0, "GPSI", kEnvName},
        {"inheritEnv", "bool", true, {}, 0, 0, "GPSI", {}},
        {"runner",
         "string",
         u"auto"_s,
         {u"auto"_s, u"direct"_s, u"interpreter"_s, u"wine"_s, u"proton"_s, u"umu"_s, u"java"_s, u"flatpak"_s, u"desktop"_s, u"custom"_s},
         0,
         0,
         "PSI",
         {}},
        {"interpreter", "string", u""_s, {}, 0, 0, "PSI", u"|[A-Za-z0-9._+-]+|"_s + kAbsPath},
        {"interpreterArgs", "stringlist", QJsonArray(), {}, 0, 0, "PSI", {}},
        {"pythonVenv", "string", u"auto"_s, {}, 0, 0, "GPSI", u"auto|none|"_s + kAbsPath},
        {"wineBinary", "string", u""_s, {}, 0, 0, "GPSI", u"|"_s + kAbsPath},
        {"protonPath", "string", u""_s, {}, 0, 0, "GPSI", u"|GE-Proton[A-Za-z0-9._-]*|"_s + kAbsPath},
        {"winePrefix", "string", u""_s, {}, 0, 0, "GPSI", u"|"_s + kAbsPath},
        {"wineDebug", "string", u"-all"_s, {}, 0, 0, "GPSI", u"[A-Za-z0-9+,_-]{0,256}"_s},
        {"javaBinary", "string", u""_s, {}, 0, 0, "GPSI", u"|"_s + kAbsPath},
        {"appImageMode", "string", u"auto"_s, {u"auto"_s, u"fuse"_s, u"extract"_s}, 0, 0, "GPSI", {}},
        {"customCommand", "string", u""_s, {}, 0, 0, "PSI", {}},
        {"flatpakBranch", "string", u""_s, {}, 0, 0, "PSI", u"[A-Za-z0-9._-]{0,64}"_s},
        {"flatpakCommand", "string", u""_s, {}, 0, 0, "PSI", u"[A-Za-z0-9._/+-]{0,256}"_s},
        {"nice", "int", 0, {}, 0, 19, "GPSI", {}},
        {"ioClass", "string", u"default"_s, {u"default"_s, u"best-effort"_s, u"idle"_s}, 0, 0, "GPSI", {}},
        {"ioPriority", "int", 4, {}, 0, 7, "GPSI", {}},
        {"cpuQuota", "int", 0, {}, 0, 10000, "GPSI", {}},
        {"memoryMax", "string", u""_s, {}, 0, 0, "GPSI", memory},
        {"memoryHigh", "string", u""_s, {}, 0, 0, "GPSI", memory},
        {"cpuWeight", "int", 0, {}, 0, 10000, "GPSI", {}},
        {"stopTimeoutSec", "int", 10, {}, 1, 600, "GPSI", {}},
        {"singleInstance", "bool", false, {}, 0, 0, "GPSI", {}},
        {"singleInstanceAction", "string", u"ask"_s, {u"ask"_s, u"notify"_s, u"restart"_s}, 0, 0, "GPSI", {}},
        {"confirmBeforeRun", "bool", false, {}, 0, 0, "GPSI", {}},
        {"notify", "string", u"failure"_s, {u"never"_s, u"failure"_s, u"always"_s}, 0, 0, "GPSI", {}},
        {"notifyMinDurationSec", "int", 0, {}, 0, 86400, "GPSI", {}},
    };
    QList<FieldSpec> out;
    out.reserve(rows.size());
    for (const Row &r : rows) {
        FieldSpec f;
        f.name = QString::fromLatin1(r.name);
        f.type = QString::fromLatin1(r.type);
        f.builtin = r.builtin;
        f.allowed = r.allowed;
        f.min = r.min;
        f.max = r.max;
        const QByteArray layers(r.layers);
        f.globalAllowed = layers.contains('G');
        f.presetAllowed = layers.contains('P');
        f.sidecarAllowed = layers.contains('S');
        f.itemAllowed = layers.contains('I');
        f.adhocAllowed = layers.contains('A');
        f.pattern = r.pattern;
        f.maxLength = 4096;
        out.append(f);
    }
    return out;
}

const FieldSpec *findSpec(const QString &name)
{
    static const QHash<QString, int> index = [] {
        QHash<QString, int> h;
        const QList<FieldSpec> &s = schema();
        for (int i = 0; i < s.size(); ++i) {
            h.insert(s.at(i).name, i);
        }
        return h;
    }();
    const auto it = index.constFind(name);
    return it == index.constEnd() ? nullptr : &schema().at(*it);
}

bool allowedAt(const FieldSpec &f, Layer which)
{
    switch (which) {
    case Layer::Builtin:
        return true;
    case Layer::Global:
        return f.globalAllowed;
    case Layer::Preset:
        return f.presetAllowed;
    case Layer::Sidecar:
        return f.sidecarAllowed;
    case Layer::Item:
        return f.itemAllowed;
    case Layer::Adhoc:
        return f.adhocAllowed;
    }
    return false;
}

bool fullMatch(const QString &pattern, const QString &value)
{
    if (pattern.isEmpty()) {
        return true;
    }
    static QHash<QString, QRegularExpression> cache;
    static QMutex mutex;
    QMutexLocker lock(&mutex);
    auto it = cache.find(pattern);
    if (it == cache.end()) {
        it = cache.insert(pattern, QRegularExpression(QRegularExpression::anchoredPattern(pattern)));
    }
    return it->match(value).hasMatch();
}

bool isIntegral(const QJsonValue &v, int *out)
{
    if (!v.isDouble()) {
        return false;
    }
    const double d = v.toDouble();
    if (!std::isfinite(d) || std::trunc(d) != d || d < -2147483648.0 || d > 2147483647.0) {
        return false;
    }
    *out = int(d);
    return true;
}

bool validStringList(const QJsonValue &v)
{
    if (!v.isArray()) {
        return false;
    }
    const QJsonArray a = v.toArray();
    if (a.size() > kMaxListEntries) {
        return false;
    }
    for (const QJsonValue &e : a) {
        if (!e.isString() || e.toString().size() > kMaxListString) {
            return false;
        }
    }
    return true;
}

/// Value check of one field (not the layer permission). envmap is handled by the caller.
bool validValue(const FieldSpec &f, const QJsonValue &v)
{
    if (f.type == QLatin1String("bool")) {
        return v.isBool();
    }
    if (f.type == QLatin1String("int")) {
        int i = 0;
        return isIntegral(v, &i) && i >= f.min && i <= f.max;
    }
    if (f.type == QLatin1String("string")) {
        if (!v.isString()) {
            return false;
        }
        const QString s = v.toString();
        if (s.size() > f.maxLength) {
            return false;
        }
        if (!f.allowed.isEmpty() && !f.allowed.contains(s)) {
            return false;
        }
        return fullMatch(f.pattern, s);
    }
    if (f.type == QLatin1String("stringlist")) {
        return validStringList(v);
    }
    return false;
}

QStringList toStringList(const QJsonValue &v)
{
    QStringList out;
    const QJsonArray a = v.toArray();
    out.reserve(a.size());
    for (const QJsonValue &e : a) {
        out.append(e.toString());
    }
    return out;
}

QJsonArray fromStringList(const QStringList &list)
{
    QJsonArray a;
    for (const QString &s : list) {
        a.append(s);
    }
    return a;
}

QJsonObject envToJson(const QMap<QString, std::optional<QString>> &env)
{
    QJsonObject o;
    for (auto it = env.cbegin(); it != env.cend(); ++it) {
        o.insert(it.key(), it.value() ? QJsonValue(*it.value()) : QJsonValue(QJsonValue::Null));
    }
    return o;
}

// ---- parse the merged object ---------------------------------------------------------------

EffectiveSettings fromMerged(const QJsonObject &m)
{
    auto s = [&m](const char *k) {
        return m.value(QLatin1String(k)).toString();
    };
    auto b = [&m](const char *k) {
        return m.value(QLatin1String(k)).toBool();
    };
    auto i = [&m](const char *k) {
        return m.value(QLatin1String(k)).toInt();
    };
    EffectiveSettings e;
    e.runModeConfigured = s("runMode");
    e.runMode = e.runModeConfigured;
    e.terminalApp = s("terminalApp");
    e.terminalCustom = s("terminalCustom");
    e.terminalHold = s("terminalHold");
    e.terminalHoldAction = s("terminalHoldAction");
    e.headlessXvfb = b("headlessXvfb");
    e.headlessXvfbScreen = s("headlessXvfbScreen");
    e.headlessOffscreenToolkits = b("headlessOffscreenToolkits");
    e.serviceRestart = s("serviceRestart");
    e.serviceRestartSec = i("serviceRestartSec");
    e.logOutputConfigured = s("logOutput");
    e.logOutput = e.logOutputConfigured;
    e.unbufferedOutput = s("unbufferedOutput");
    e.runAsRoot = b("runAsRoot");
    e.elevationMethod = s("elevationMethod");
    e.rootDisplay = b("rootDisplay");
    e.allowDangerousEnv = b("allowDangerousEnv");
    e.workingDirConfigured = s("workingDir");
    e.workingDir = e.workingDirConfigured;
    e.args = toStringList(m.value(u"args"_s));
    e.promptArgs = b("promptArgs");
    const QJsonObject env = m.value(u"env"_s).toObject();
    for (auto it = env.constBegin(); it != env.constEnd(); ++it) {
        if (it.value().isNull()) {
            e.env.insert(it.key(), std::nullopt);
        } else {
            e.env.insert(it.key(), it.value().toString());
        }
    }
    e.inheritEnv = b("inheritEnv");
    e.runnerConfigured = s("runner");
    e.runner = e.runnerConfigured;
    e.interpreter = s("interpreter");
    e.interpreterArgs = toStringList(m.value(u"interpreterArgs"_s));
    e.pythonVenv = s("pythonVenv");
    e.wineBinary = s("wineBinary");
    e.protonPath = s("protonPath");
    e.winePrefix = s("winePrefix");
    e.wineDebug = s("wineDebug");
    e.javaBinary = s("javaBinary");
    e.appImageMode = s("appImageMode");
    e.customCommand = s("customCommand");
    e.flatpakBranch = s("flatpakBranch");
    e.flatpakCommand = s("flatpakCommand");
    e.nice = i("nice");
    e.ioClass = s("ioClass");
    e.ioPriority = i("ioPriority");
    e.cpuQuota = i("cpuQuota");
    e.memoryMax = s("memoryMax");
    e.memoryHigh = s("memoryHigh");
    e.cpuWeight = i("cpuWeight");
    e.stopTimeoutSec = i("stopTimeoutSec");
    e.singleInstance = b("singleInstance");
    e.singleInstanceAction = s("singleInstanceAction");
    e.confirmBeforeRun = b("confirmBeforeRun");
    e.notify = s("notify");
    e.notifyMinDurationSec = i("notifyMinDurationSec");
    return e;
}

// ---- helpers for the auto rules ------------------------------------------------------------

void addNote(EffectiveSettings &e, const char *code)
{
    const QString c = QString::fromLatin1(code);
    if (!e.notes.contains(c)) {
        e.notes.append(c);
    }
}

/// Runner values a user may set per kind; "auto" is always allowed.
QStringList runnersForKind(const ItemInfo &info)
{
    switch (info.kind) {
    case Kind::Elf:
    case Kind::AppImage:
        return {u"direct"_s, u"custom"_s};
    case Kind::Shell:
    case Kind::Script:
        if (info.executable) {
            return {u"direct"_s, u"interpreter"_s, u"custom"_s};
        }
        return {u"interpreter"_s, u"custom"_s};
    case Kind::Exe:
        return {u"wine"_s, u"proton"_s, u"umu"_s, u"custom"_s};
    case Kind::Jar:
        return {u"java"_s, u"custom"_s};
    case Kind::Desktop:
        return {u"desktop"_s};
    case Kind::FlatpakRef:
    case Kind::FlatpakBundle:
        return {u"flatpak"_s};
    case Kind::Chain:
        return {};
    case Kind::Unknown:
        break;
    }
    return {u"interpreter"_s, u"custom"_s};
}

QJsonObject builtinRow(const QString &ext)
{
    if (ext.isEmpty()) {
        return {};
    }
    static const QJsonObject rows = builtinFileKinds().value(u"extensions"_s).toObject();
    return rows.value(ext).toObject();
}

/// Natural order for version strings ("9.0-4" < "10.0-1"): digit runs compare as numbers. QCollator's
/// numeric mode depends on the locale backend (none in the C locale), so it is done by hand.
bool versionLess(const QString &a, const QString &b)
{
    qsizetype i = 0;
    qsizetype j = 0;
    while (i < a.size() && j < b.size()) {
        if (a.at(i).isDigit() && b.at(j).isDigit()) {
            qsizetype ei = i;
            qsizetype ej = j;
            while (ei < a.size() && a.at(ei).isDigit()) {
                ++ei;
            }
            while (ej < b.size() && b.at(ej).isDigit()) {
                ++ej;
            }
            QStringView na = QStringView(a).mid(i, ei - i);
            QStringView nb = QStringView(b).mid(j, ej - j);
            while (na.size() > 1 && na.front() == u'0') {
                na = na.mid(1);
            }
            while (nb.size() > 1 && nb.front() == u'0') {
                nb = nb.mid(1);
            }
            if (na.size() != nb.size()) {
                return na.size() < nb.size();
            }
            if (const int c = na.compare(nb); c != 0) {
                return c < 0;
            }
            i = ei;
            j = ej;
            continue;
        }
        if (a.at(i) != b.at(j)) {
            return a.at(i) < b.at(j);
        }
        ++i;
        ++j;
    }
    return a.size() - i < b.size() - j;
}

QString newestProton(const ToolSnapshot &tools)
{
    const WineRunnerInfo *best = nullptr;
    for (const WineRunnerInfo &w : tools.wineRunners) {
        if (w.kind != QLatin1String("proton")) {
            continue;
        }
        const QString v = w.version.isEmpty() ? w.name : w.version;
        if (!best || versionLess(best->version.isEmpty() ? best->name : best->version, v)) {
            best = &w;
        }
    }
    return best ? best->path : QString();
}

bool hasWine(const ToolSnapshot &tools)
{
    if (!tools.wine.isEmpty()) {
        return true;
    }
    return std::any_of(tools.wineRunners.cbegin(), tools.wineRunners.cend(), [](const WineRunnerInfo &w) {
        return w.kind == QLatin1String("wine");
    });
}

QString normalisedPython(const QString &program)
{
    static const QRegularExpression re(u"^python[0-9.]*$"_s);
    const QString base = QFileInfo(program).fileName();
    return re.match(base).hasMatch() ? u"python3"_s : base;
}

/// A venv the user chose that `F ARGS` would not use: the first line names a python outside it by
/// path (one found through env comes from the venv's bin in PATH), or the run is as root (no PATH).
bool directRunIgnoresVenv(const ItemInfo &info, const EffectiveSettings &e)
{
    if (!e.pythonVenv.startsWith(QLatin1Char('/')) || normalisedPython(info.hints.interpreterProgram) != QLatin1String("python3")) {
        return false;
    }
    const QFileInfo interpreter(info.hints.interpreter);
    if (interpreter.fileName() == QLatin1String("env")) {
        return e.runAsRoot;
    }
    return interpreter.absolutePath() != QDir::cleanPath(e.pythonVenv) + u"/bin"_s;
}

QString autoRunner(const ItemInfo &info, const EffectiveSettings &e, const ToolSnapshot &tools)
{
    switch (info.kind) {
    case Kind::Elf:
    case Kind::AppImage:
        return u"direct"_s;
    case Kind::Shell:
    case Kind::Script: {
        const bool usableShebang = !info.hints.interpreter.isEmpty() && info.hints.shebangProblem.isEmpty();
        if (info.executable && usableShebang && e.interpreter.isEmpty() && e.interpreterArgs.isEmpty() && !directRunIgnoresVenv(info, e)) {
            return u"direct"_s;
        }
        return u"interpreter"_s;
    }
    case Kind::Exe:
        if (!tools.umuRun.isEmpty()) {
            return u"umu"_s;
        }
        if (hasWine(tools)) {
            return u"wine"_s;
        }
        if (!newestProton(tools).isEmpty()) {
            return u"proton"_s;
        }
        return u"wine"_s; // validity: "runner missing"
    case Kind::Jar:
        return u"java"_s;
    case Kind::Desktop:
        return u"desktop"_s;
    case Kind::FlatpakRef:
    case Kind::FlatpakBundle:
        return u"flatpak"_s;
    case Kind::Chain:
        return u"chain"_s;
    case Kind::Unknown:
        break;
    }
    return u"interpreter"_s;
}

/// The user's row of the extension table (see the file comment); called while runner "auto" is still open.
void applyExtensionRow(EffectiveSettings &e, const ItemInfo &info, const QJsonObject &row)
{
    const QString kind = row.value(u"kind"_s).toString();
    const QString runner = row.value(u"runner"_s).toString();
    const QString program = row.value(u"program"_s).toString();
    const bool script = (info.kind == Kind::Shell || info.kind == Kind::Script) && (kind == QLatin1String("shell") || kind == QLatin1String("script"));
    if (!script && kind != kindId(info.kind)) {
        return; // empty, or the row of another kind (a file's content decides its kind, not its name)
    }
    if (script && (!info.hints.interpreter.isEmpty() || !e.interpreter.isEmpty())) {
        return;
    }
    if (e.runner == QLatin1String("auto") && (runner == QLatin1String("custom") || info.kind == Kind::Exe)) {
        e.runner = runner;
        if (runner == QLatin1String("custom") && e.customCommand.isEmpty()) {
            e.customCommand = program;
        }
    }
    if (!script || runner != QLatin1String("interpreter") || program.isEmpty() || e.runner == QLatin1String("custom")) {
        return;
    }
    e.interpreter = program;
    if (e.interpreterArgs.isEmpty()) {
        e.interpreterArgs = toStringList(row.value(u"args"_s));
    }
}

/// The interpreter program an item runs through (for the venv rule): own setting, shebang, extension row.
QString interpreterProgram(const ItemInfo &info, const EffectiveSettings &e)
{
    if (!e.interpreter.isEmpty()) {
        return normalisedPython(e.interpreter);
    }
    if (!info.hints.interpreterProgram.isEmpty()) {
        return normalisedPython(info.hints.interpreterProgram);
    }
    return normalisedPython(builtinRow(info.hints.extension).value(u"program"_s).toString());
}

/// Whether a venv applies to the item: runner direct or interpreter with a python program.
bool venvApplies(const ItemInfo &info, const EffectiveSettings &e)
{
    const bool pyRunner = e.runner == QLatin1String("direct") || e.runner == QLatin1String("interpreter");
    return pyRunner && interpreterProgram(info, e) == QLatin1String("python3");
}

bool terminalAvailable(const EffectiveSettings &e, const ToolSnapshot &tools)
{
    auto installed = [&tools](const QString &id) {
        return std::any_of(tools.terminals.cbegin(), tools.terminals.cend(), [&id](const TerminalInfo &t) {
            return t.id == id;
        });
    };
    if (e.terminalApp == QLatin1String("custom")) {
        return true; // an empty or broken template is an invalid template (E13), not a missing terminal
    }
    if (e.terminalApp == QLatin1String("default")) {
        if (tools.defaultTerminalId == QLatin1String("custom-kde")) {
            return !tools.kdeTerminalApplication.isEmpty();
        }
        return !tools.defaultTerminalId.isEmpty() && installed(tools.defaultTerminalId);
    }
    return installed(e.terminalApp);
}

QString dataBase()
{
    QString dir = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    if (dir.isEmpty()) {
        dir = QDir::homePath() + u"/.local/share"_s;
    }
    return dir + QLatin1Char('/') + kSubdir;
}

/// Substitute for an elevation method, in this order: global default → pkexec → run0 → kdesu (sudo
/// only when allowed). Never sudo-nopasswd, also when it is the global default: an item set to a
/// method that asks for a password must not end up running without one.
QString fallbackMethod(const QString &globalDefault, bool allowSudo, const ToolSnapshot &tools)
{
    QStringList order;
    if (!globalDefault.isEmpty()) {
        order.append(globalDefault);
    }
    order << u"pkexec"_s << u"run0"_s << u"kdesu"_s;
    for (const QString &m : std::as_const(order)) {
        if (m == QLatin1String("sudo-nopasswd")) {
            continue;
        }
        if (m == QLatin1String("sudo") && !allowSudo) {
            continue;
        }
        if (tools.elevationAvailable(m)) {
            return m;
        }
    }
    return {};
}

void resolveAuto(EffectiveSettings &e, const ItemInfo &info, const ToolSnapshot &tools, const QJsonObject &extension)
{
    // runMode
    if (e.runMode == QLatin1String("auto")) {
        static const QStringList modes = {u"terminal"_s, u"detached"_s, u"headless"_s, u"service"_s};
        if (modes.contains(info.hints.defaultMode)) {
            e.runMode = info.hints.defaultMode;
        } else if (info.kind == Kind::Chain) {
            e.runMode = u"detached"_s;
        } else {
            e.runMode = u"terminal"_s;
        }
    }
    // runner (a value the kind does not allow is coerced back to auto)
    if (e.runner != QLatin1String("auto") && !runnersForKind(info).contains(e.runner)) {
        e.runner = u"auto"_s;
    }
    applyExtensionRow(e, info, extension);
    if (e.runner == QLatin1String("auto")) {
        e.runner = autoRunner(info, e, tools);
    }
    // workingDir
    if (e.workingDir.isEmpty()) {
        const bool homeKind = info.kind == Kind::Desktop || info.kind == Kind::Chain || info.kind == Kind::FlatpakRef
            || info.kind == Kind::FlatpakBundle || info.path.isEmpty();
        e.workingDir = homeKind ? tools.homeDir : QFileInfo(info.path).absolutePath();
    } else if (e.workingDir == QLatin1String("~")) {
        e.workingDir = tools.homeDir;
    } else {
        e.workingDir = QDir::cleanPath(e.workingDir);
    }
    // pythonVenv
    if (e.pythonVenv == QLatin1String("auto")) {
        e.pythonVenv = venvApplies(info, e) ? info.hints.venvPath : QString();
    } else if (e.pythonVenv == QLatin1String("none")) {
        e.pythonVenv.clear();
    } else {
        e.pythonVenv = QDir::cleanPath(e.pythonVenv);
    }
    // winePrefix
    const bool wineLike = e.runner == QLatin1String("wine") || e.runner == QLatin1String("proton") || e.runner == QLatin1String("umu");
    if (e.winePrefix.isEmpty() && wineLike) {
        if (!info.hints.winePrefix.isEmpty()) {
            e.winePrefix = info.hints.winePrefix;
        } else if (e.runner == QLatin1String("wine")) {
            e.winePrefix = tools.homeDir + u"/.wine"_s;
        } else if (e.runner == QLatin1String("proton")) {
            e.winePrefix = dataBase() + u"/prefixes/proton-default"_s;
        } else {
            e.winePrefix = tools.homeDir + u"/Games/umu/umu-default"_s;
        }
    }
    // runner binaries (user runs only; for root see the file comment)
    if (e.runAsRoot) {
        // nothing: ProgramResolver resolves an empty value with tools.rootPath
    } else if (e.wineBinary.isEmpty() && e.runner == QLatin1String("wine")) {
        e.wineBinary = tools.wine;
        if (e.wineBinary.isEmpty()) {
            for (const WineRunnerInfo &w : tools.wineRunners) {
                if (w.kind == QLatin1String("wine")) {
                    e.wineBinary = w.path;
                    break;
                }
            }
        }
    }
    if (!e.runAsRoot && e.protonPath.isEmpty() && e.runner == QLatin1String("proton")) {
        e.protonPath = newestProton(tools);
    }
    if (!e.runAsRoot && e.javaBinary.isEmpty() && e.runner == QLatin1String("java")) {
        for (const JavaInfo &j : tools.javas) {
            if (info.kind != Kind::Jar || j.gui) {
                e.javaBinary = j.path;
                break;
            }
        }
        if (e.javaBinary.isEmpty() && !tools.javas.isEmpty()) {
            e.javaBinary = tools.javas.constFirst().path;
        }
    }
    // appImageMode
    if (e.appImageMode == QLatin1String("auto")) {
        const bool extract = e.runAsRoot || (info.hints.appImageRuntime == QLatin1String("static") && !tools.fusermount)
            || (info.hints.appImageNeedsLibfuse2 && !tools.libfuse2);
        e.appImageMode = extract ? u"extract"_s : u"fuse"_s;
    }
}

void resolveLogOutput(EffectiveSettings &e)
{
    if (e.logOutputConfigured == QLatin1String("auto")) {
        if (e.runMode == QLatin1String("terminal")) {
            e.logOutput = u"none"_s;
        } else if (e.runMode == QLatin1String("service")) {
            e.logOutput = u"journal"_s;
        } else {
            e.logOutput = u"file"_s;
        }
    } else {
        e.logOutput = e.logOutputConfigured;
    }
    if (e.runMode == QLatin1String("terminal") && e.logOutput != QLatin1String("none")) {
        e.logOutput = u"none"_s; // terminal mode has no log
        addNote(e, "N01");
    }
    if (e.runAsRoot && e.logOutput == QLatin1String("journal")) {
        e.logOutput = u"file"_s;
        addNote(e, "N13");
    }
}

void coerce(EffectiveSettings &e, const ItemInfo &info, const ToolSnapshot &tools, const QString &globalMethod, bool ownMethod)
{
    // N16: terminal mode without a terminal (root + sudo blocks with E09 instead, validity).
    const bool sudoRoot = e.runAsRoot && e.elevationMethod == QLatin1String("sudo");
    if (e.runMode == QLatin1String("terminal") && !terminalAvailable(e, tools) && !sudoRoot) {
        e.runMode = u"detached"_s;
        addNote(e, "N16");
    }
    // Elevation method (choosing a fallback is the resolver's job).
    if (e.runAsRoot) {
        if (e.elevationMethod == QLatin1String("sudo") && e.runMode != QLatin1String("terminal")) {
            const QString m = fallbackMethod(globalMethod, false, tools);
            if (!m.isEmpty()) {
                e.elevationMethod = m;
                addNote(e, "N02");
            }
            // else: sudo stays and validity blocks with E10
        } else if (e.elevationMethod == QLatin1String("sudo-nopasswd") && !tools.sudoNoPasswdAllowed) {
            // the widget does not allow passwordless sudo; own or inherited
            const QString m = fallbackMethod(globalMethod, e.runMode == QLatin1String("terminal"), tools);
            if (!m.isEmpty()) {
                e.elevationMethod = m;
                addNote(e, "N27");
            }
        } else if (!tools.elevationAvailable(e.elevationMethod) && !ownMethod) {
            const QString m = fallbackMethod(globalMethod, e.runMode == QLatin1String("terminal"), tools);
            if (!m.isEmpty() && m != e.elevationMethod) {
                e.elevationMethod = m;
                addNote(e, "N03");
            }
        }
        if (e.elevationMethod == QLatin1String("kdesu") && e.runMode == QLatin1String("terminal")) {
            addNote(e, "N20");
        }
    }
    resolveLogOutput(e);
    // Restart.
    if (e.serviceRestart != QLatin1String("no")) {
        if (e.runMode == QLatin1String("terminal")) {
            e.serviceRestart = u"no"_s;
            addNote(e, "N25");
        } else if (e.runMode == QLatin1String("service") && e.runAsRoot) {
            e.serviceRestart = u"no"_s;
            addNote(e, "N12");
        }
    }
    // N14: no display in headless mode.
    if (e.runMode == QLatin1String("headless") && e.rootDisplay) {
        e.rootDisplay = false;
        addNote(e, "N14");
    }
    // N11: cgroup limits of user services need delegated controllers (empty set = unknown).
    if (!e.runAsRoot && !tools.userCgroupControllers.isEmpty()) {
        bool dropped = false;
        if (!tools.userCgroupControllers.contains(u"cpu"_s) && (e.cpuQuota != 0 || e.cpuWeight != 0)) {
            e.cpuQuota = 0;
            e.cpuWeight = 0;
            dropped = true;
        }
        if (!tools.userCgroupControllers.contains(u"memory"_s) && (!e.memoryMax.isEmpty() || !e.memoryHigh.isEmpty())) {
            e.memoryMax.clear();
            e.memoryHigh.clear();
            dropped = true;
        }
        if (dropped) {
            addNote(e, "N11");
        }
    }
    // N19: untrusted launchers are always confirmed (S15).
    if (info.kind == Kind::Desktop && info.hints.desktopUntrusted) {
        e.confirmBeforeRun = true;
        addNote(e, "N19");
    }
}

QJsonObject sanitizedFor(const QJsonObject &layer, Layer which)
{
    QStringList dropped;
    const QJsonObject out = sanitize(layer, which, &dropped);
    for (const QString &d : std::as_const(dropped)) {
        qCDebug(SLB_LOG) << "settings: dropped" << d << "at layer" << int(which);
    }
    return out;
}

// ---- built-in extension table --------------------------------------------------------------

QJsonObject extRow(const char *kind, const char *runner, const QString &program, const QStringList &args, const char *mode, bool enabled)
{
    return QJsonObject{{u"enabled"_s, enabled},
                       {u"kind"_s, QString::fromLatin1(kind)},
                       {u"runner"_s, QString::fromLatin1(runner)},
                       {u"program"_s, program},
                       {u"args"_s, fromStringList(args)},
                       {u"mode"_s, QString::fromLatin1(mode)}};
}

const QStringList &toggleIds()
{
    static const QStringList ids = {u"elf"_s, u"appimage"_s, u"shell"_s, u"script"_s, u"desktop"_s, u"exe"_s, u"jar"_s, u"flatpak"_s};
    return ids;
}

QStringList runnersForRowKind(const QString &kind)
{
    if (kind == QLatin1String("exe")) {
        return {u"auto"_s, u"wine"_s, u"proton"_s, u"umu"_s, u"custom"_s};
    }
    if (kind == QLatin1String("jar")) {
        return {u"java"_s, u"custom"_s};
    }
    return {u"interpreter"_s, u"custom"_s};
}
} // namespace

const QList<FieldSpec> &schema()
{
    static const QList<FieldSpec> s = buildSchema();
    return s;
}

QJsonObject builtinDefaults()
{
    QJsonObject o;
    for (const FieldSpec &f : schema()) {
        o.insert(f.name, f.builtin);
    }
    return o;
}

QJsonObject sanitize(const QJsonObject &layer, Layer which, QStringList *dropped)
{
    QJsonObject out;
    auto drop = [dropped](const QString &what) {
        if (dropped) {
            dropped->append(what);
        }
    };
    for (auto it = layer.constBegin(); it != layer.constEnd(); ++it) {
        const QString key = it.key();
        const FieldSpec *f = findSpec(key);
        if (!f || !allowedAt(*f, which)) {
            drop(key);
            continue;
        }
        const QJsonValue v = it.value();
        if (f->type == QLatin1String("envmap")) {
            if (!v.isObject()) {
                drop(key);
                continue;
            }
            const QJsonObject env = v.toObject();
            if (env.size() > kMaxEnvEntries) {
                drop(key);
                continue;
            }
            QJsonObject clean;
            for (auto e = env.constBegin(); e != env.constEnd(); ++e) {
                const QString name = e.key();
                const QJsonValue value = e.value();
                const bool nameOk = fullMatch(kEnvName, name) && !name.startsWith(QLatin1String("SLB_"));
                const bool valueOk = value.isNull() || (value.isString() && value.toString().size() <= kMaxEnvValue);
                if (nameOk && valueOk) {
                    clean.insert(name, value);
                } else {
                    drop(u"env."_s + name);
                }
            }
            out.insert(key, clean);
            continue;
        }
        if (!validValue(*f, v)) {
            drop(key);
            continue;
        }
        if (f->type == QLatin1String("int")) {
            out.insert(key, v.toInt()); // a whole double such as 5.0 is stored as 5
        } else {
            out.insert(key, v);
        }
    }
    return out;
}

QJsonObject mergeLayers(const QList<QJsonObject> &lowToHigh)
{
    QJsonObject merged;
    for (const QJsonObject &layer : lowToHigh) {
        for (auto it = layer.constBegin(); it != layer.constEnd(); ++it) {
            if (it.key() == QLatin1String("env") && it.value().isObject()) {
                QJsonObject env = merged.value(u"env"_s).toObject();
                const QJsonObject add = it.value().toObject();
                for (auto e = add.constBegin(); e != add.constEnd(); ++e) {
                    env.insert(e.key(), e.value());
                }
                merged.insert(u"env"_s, env);
            } else {
                merged.insert(it.key(), it.value());
            }
        }
    }
    return merged;
}

EffectiveSettings resolve(const Layers &layers, const ItemInfo &info, const ToolSnapshot &tools)
{
    const QJsonObject g = sanitizedFor(layers.global, Layer::Global);
    const QJsonObject p = sanitizedFor(layers.preset, Layer::Preset);
    const QJsonObject s = sanitizedFor(layers.sidecar, Layer::Sidecar);
    const QJsonObject i = sanitizedFor(layers.item, Layer::Item);
    const QJsonObject a = sanitizedFor(layers.adhoc, Layer::Adhoc);
    EffectiveSettings e = fromMerged(mergeLayers({builtinDefaults(), g, p, s, i, a}));
    resolveAuto(e, info, tools, layers.extension);
    const QString globalMethod = g.value(u"elevationMethod"_s).toString(u"pkexec"_s);
    const bool ownMethod = i.contains(u"elevationMethod"_s) || a.contains(u"elevationMethod"_s);
    coerce(e, info, tools, globalMethod, ownMethod);
    return e;
}

EffectiveSettings resolve(const QJsonObject &global, const QJsonObject &preset, const QJsonObject &item, const QJsonObject &adhoc, const ItemInfo &info,
                          const ToolSnapshot &tools)
{
    return resolve(Layers{global, preset, {}, item, adhoc}, info, tools);
}

EffectiveSettings inherited(const Layers &layers, const ItemInfo &info, const ToolSnapshot &tools)
{
    return resolve(Layers{layers.global, layers.preset, layers.sidecar, {}, {}, layers.extension}, info, tools);
}

EffectiveSettings inherited(const QJsonObject &global, const QJsonObject &preset, const ItemInfo &info, const ToolSnapshot &tools)
{
    return resolve(Layers{global, preset, {}, {}, {}}, info, tools);
}

QHash<QString, Layer> provenance(const Layers &layers)
{
    QHash<QString, Layer> out;
    const QList<QPair<Layer, QJsonObject>> ordered = {
        {Layer::Global, layers.global},
        {Layer::Preset, layers.preset},
        {Layer::Sidecar, layers.sidecar},
        {Layer::Item, layers.item},
        {Layer::Adhoc, layers.adhoc},
    };
    for (const auto &[layer, raw] : ordered) {
        const QJsonObject clean = sanitize(raw, layer);
        for (auto it = clean.constBegin(); it != clean.constEnd(); ++it) {
            out.insert(it.key(), layer);
            if (it.key() == QLatin1String("env")) {
                const QJsonObject env = it.value().toObject();
                for (auto e = env.constBegin(); e != env.constEnd(); ++e) {
                    out.insert(u"env."_s + e.key(), layer);
                }
            }
        }
    }
    return out;
}

Validity validity(const EffectiveSettings &eff, const ItemInfo &info, const ToolSnapshot &tools)
{
    Validity v;
    v.notes = eff.notes;

    // Runner values the kind does not allow.
    const QStringList kindRunners = runnersForKind(info);
    for (const QString &r : findSpec(u"runner"_s)->allowed) {
        if (r == QLatin1String("auto") || kindRunners.contains(r)) {
            continue;
        }
        const bool notExecutable = r == QLatin1String("direct") && (info.kind == Kind::Shell || info.kind == Kind::Script) && !info.executable;
        v.disabled.append({u"runner"_s, r, notExecutable ? u"S39"_s : u"kind"_s});
    }
    // Root: not for Windows runners, Flatpak, chains or link launchers (E11).
    static const QStringList noRootRunners = {u"wine"_s, u"proton"_s, u"umu"_s, u"flatpak"_s};
    const bool rootForbidden = info.kind == Kind::Exe || info.kind == Kind::FlatpakRef || info.kind == Kind::FlatpakBundle || info.kind == Kind::Chain
        || (info.kind == Kind::Desktop && info.hints.desktopIsLink) || noRootRunners.contains(eff.runner);
    if (rootForbidden) {
        v.disabled.append({u"runAsRoot"_s, u"true"_s, u"E11"_s});
    }
    // Elevation methods that are not available.
    QString anyAvailable;
    for (const QString &m : {u"pkexec"_s, u"sudo"_s, u"kdesu"_s, u"run0"_s, u"sudo-nopasswd"_s}) {
        QString reason;
        if (!tools.elevationAvailable(m, &reason)) {
            v.disabled.append({u"elevationMethod"_s, m, reason});
        } else if (anyAvailable.isEmpty()) {
            anyAvailable = m;
        }
    }
    // Terminals that are not installed (S30).
    for (const QString &t : findSpec(u"terminalApp"_s)->allowed) {
        if (t == QLatin1String("custom")) {
            continue;
        }
        EffectiveSettings probe;
        probe.terminalApp = t;
        if (!terminalAvailable(probe, tools)) {
            v.disabled.append({u"terminalApp"_s, t, u"S30"_s});
        }
    }
    if (tools.xvfbRun.isEmpty()) {
        v.disabled.append({u"headlessXvfb"_s, u"true"_s, u"E05"_s});
    }

    // Variables of the item that the root environment leaves out (S12), as SafetyChecker lists them.
    if (eff.runAsRoot) {
        std::vector<std::string> requested;
        for (auto it = eff.env.constBegin(); it != eff.env.constEnd(); ++it) {
            if (it.value()) {
                requested.push_back((it.key() + QLatin1Char('=') + *it.value()).toStdString());
            }
        }
        std::vector<std::string> dropped;
        (void)slbsafety::buildRootEnv(requested, eff.allowDangerousEnv, {}, {}, {}, {}, &dropped);
        for (const std::string &name : dropped) {
            v.disabled.append({u"env"_s, QString::fromStdString(name), u"S12"_s});
        }
    }

    // Problems.
    auto problem = [&v](const QString &code, Severity sev, const QStringList &args = {}) {
        v.problems.append(Finding{code, sev, args});
    };
    if (info.kind == Kind::Unknown) {
        problem(u"E02"_s, Severity::Block);
    }
    if (!tools.systemdUser || (tools.systemdVersion > 0 && tools.systemdVersion < 254)) {
        problem(u"E16"_s, Severity::Block);
    }
    if (eff.notes.contains(u"N16"_s)) {
        problem(u"S30"_s, Severity::Info);
    }
    if (eff.runner == QLatin1String("custom") && eff.customCommand.trimmed().isEmpty()) {
        problem(u"E13"_s, Severity::Block);
    }
    // Root items keep runner binaries unresolved (see the file comment): missing only when
    // ToolProbe found no runner of that type at all.
    const bool root = eff.runAsRoot;
    if (eff.runner == QLatin1String("wine") && eff.wineBinary.isEmpty() && (!root || !hasWine(tools))) {
        problem(u"E05"_s, Severity::Block, {u"wine"_s, u"wine"_s});
    } else if (eff.runner == QLatin1String("proton") && eff.protonPath.isEmpty() && (!root || newestProton(tools).isEmpty())) {
        problem(u"E05"_s, Severity::Block, {u"proton"_s, QString()});
    } else if (eff.runner == QLatin1String("umu") && tools.umuRun.isEmpty()) {
        problem(u"E05"_s, Severity::Block, {u"umu-run"_s, QString()});
    } else if (eff.runner == QLatin1String("java") && eff.javaBinary.isEmpty() && (!root || tools.javas.isEmpty())) {
        problem(u"E05"_s, Severity::Block, {u"java"_s, u"java"_s});
    } else if (eff.runner == QLatin1String("flatpak") && tools.flatpak.isEmpty()) {
        problem(u"E05"_s, Severity::Block, {u"flatpak"_s, QString()});
    }
    if (eff.runMode == QLatin1String("headless") && eff.headlessXvfb && tools.xvfbRun.isEmpty()) {
        problem(u"E05"_s, Severity::Block, {u"xvfb-run"_s, u"xvfb"_s});
    }
    // A venv directory must contain pyvenv.cfg, else the run would start a missing
    // <venv>/bin/python. Only where the venv applies: a python item run directly or through
    // its interpreter. E05, argument the venv interpreter, no install hint.
    if (!eff.pythonVenv.isEmpty() && venvApplies(info, eff) && !QFileInfo(eff.pythonVenv + u"/pyvenv.cfg"_s).isFile()) {
        problem(u"E05"_s, Severity::Block, {eff.pythonVenv + u"/bin/python"_s, QString()});
    }
    // S17 from classification, when the item still runs through that interpreter.
    if (eff.runner == QLatin1String("interpreter") || eff.runner == QLatin1String("direct")) {
        if (eff.interpreter.isEmpty()) {
            for (const Finding &f : info.findings) {
                if (f.code == QLatin1String("S17")) {
                    v.problems.append(Finding{f.code, Severity::Error, f.args});
                }
            }
        }
    }
    if (eff.runAsRoot) {
        if (rootForbidden) {
            problem(u"E11"_s, Severity::Block);
        }
        QString reason;
        if (!tools.elevationAvailable(eff.elevationMethod, &reason)) {
            if (anyAvailable.isEmpty()) {
                problem(u"E10"_s, Severity::Block, {reason});
            } else if (reason == QLatin1String("S43")) {
                problem(reason, Severity::Block); // set up on the Security page, no rule to copy
            } else {
                problem(reason, Severity::Block, {eff.elevationMethod});
            }
        } else if (eff.elevationMethod == QLatin1String("sudo") && eff.runMode != QLatin1String("terminal")) {
            // No other method is available (the resolver keeps sudo only then), and sudo cannot run
            // in the background. Argument: the reason of the first method in the order of
            // fallbackMethod().
            QString firstReason;
            for (const QString &m : {u"pkexec"_s, u"run0"_s, u"kdesu"_s}) {
                if (!tools.elevationAvailable(m, &firstReason)) {
                    break;
                }
            }
            problem(u"E10"_s, Severity::Block, {firstReason});
        }
        if (eff.elevationMethod == QLatin1String("sudo") && eff.runMode == QLatin1String("terminal") && !terminalAvailable(eff, tools)) {
            problem(u"E09"_s, Severity::Block);
        }
    }
    return v;
}

QJsonObject toJson(const EffectiveSettings &e)
{
    QJsonObject o;
    o.insert(u"runModeConfigured"_s, e.runModeConfigured);
    o.insert(u"runMode"_s, e.runMode);
    o.insert(u"terminalApp"_s, e.terminalApp);
    o.insert(u"terminalCustom"_s, e.terminalCustom);
    o.insert(u"terminalHold"_s, e.terminalHold);
    o.insert(u"terminalHoldAction"_s, e.terminalHoldAction);
    o.insert(u"headlessXvfb"_s, e.headlessXvfb);
    o.insert(u"headlessXvfbScreen"_s, e.headlessXvfbScreen);
    o.insert(u"headlessOffscreenToolkits"_s, e.headlessOffscreenToolkits);
    o.insert(u"serviceRestart"_s, e.serviceRestart);
    o.insert(u"serviceRestartSec"_s, e.serviceRestartSec);
    o.insert(u"logOutputConfigured"_s, e.logOutputConfigured);
    o.insert(u"logOutput"_s, e.logOutput);
    o.insert(u"unbufferedOutput"_s, e.unbufferedOutput);
    o.insert(u"runAsRoot"_s, e.runAsRoot);
    o.insert(u"elevationMethod"_s, e.elevationMethod);
    o.insert(u"rootDisplay"_s, e.rootDisplay);
    o.insert(u"allowDangerousEnv"_s, e.allowDangerousEnv);
    o.insert(u"workingDir"_s, e.workingDir);
    o.insert(u"workingDirConfigured"_s, e.workingDirConfigured);
    o.insert(u"args"_s, fromStringList(e.args));
    o.insert(u"promptArgs"_s, e.promptArgs);
    o.insert(u"env"_s, envToJson(e.env));
    o.insert(u"inheritEnv"_s, e.inheritEnv);
    o.insert(u"runner"_s, e.runner);
    o.insert(u"runnerConfigured"_s, e.runnerConfigured);
    o.insert(u"interpreter"_s, e.interpreter);
    o.insert(u"interpreterArgs"_s, fromStringList(e.interpreterArgs));
    o.insert(u"pythonVenv"_s, e.pythonVenv);
    o.insert(u"wineBinary"_s, e.wineBinary);
    o.insert(u"protonPath"_s, e.protonPath);
    o.insert(u"winePrefix"_s, e.winePrefix);
    o.insert(u"wineDebug"_s, e.wineDebug);
    o.insert(u"javaBinary"_s, e.javaBinary);
    o.insert(u"appImageMode"_s, e.appImageMode);
    o.insert(u"customCommand"_s, e.customCommand);
    o.insert(u"flatpakBranch"_s, e.flatpakBranch);
    o.insert(u"flatpakCommand"_s, e.flatpakCommand);
    o.insert(u"nice"_s, e.nice);
    o.insert(u"ioClass"_s, e.ioClass);
    o.insert(u"ioPriority"_s, e.ioPriority);
    o.insert(u"cpuQuota"_s, e.cpuQuota);
    o.insert(u"memoryMax"_s, e.memoryMax);
    o.insert(u"memoryHigh"_s, e.memoryHigh);
    o.insert(u"cpuWeight"_s, e.cpuWeight);
    o.insert(u"stopTimeoutSec"_s, e.stopTimeoutSec);
    o.insert(u"singleInstance"_s, e.singleInstance);
    o.insert(u"singleInstanceAction"_s, e.singleInstanceAction);
    o.insert(u"confirmBeforeRun"_s, e.confirmBeforeRun);
    o.insert(u"notify"_s, e.notify);
    o.insert(u"notifyMinDurationSec"_s, e.notifyMinDurationSec);
    o.insert(u"notes"_s, fromStringList(e.notes));
    return o;
}

// eff comes from a resolve() with runAsRoot set, which does not look up runner binaries:
// wineBinary, protonPath and javaBinary hold only paths the user configured, never a runner binary
// found by ToolProbe, so a newly detected JVM or Proton keeps the approval.
QJsonObject rootCommandInput(const EffectiveSettings &eff, const ItemInfo &info, const QString &desktopAction, const QStringList &desktopArgv)
{
    QJsonObject o{
        {u"v"_s, 1},
        {u"path"_s, info.canonicalPath},
        {u"kind"_s, kindId(info.kind)},
        {u"desktopAction"_s, desktopAction},
        {u"runner"_s, eff.runner},
        {u"interpreter"_s, eff.interpreter},
        {u"interpreterArgs"_s, fromStringList(eff.interpreterArgs)},
        {u"pythonVenv"_s, eff.pythonVenv},
        {u"args"_s, fromStringList(eff.args)},
        {u"promptArgs"_s, eff.promptArgs},
        {u"env"_s, envToJson(eff.env)},
        {u"inheritEnv"_s, eff.inheritEnv},
        {u"workingDir"_s, eff.workingDir},
        {u"customCommand"_s, eff.customCommand},
        {u"wineBinary"_s, eff.wineBinary},
        {u"protonPath"_s, eff.protonPath},
        {u"winePrefix"_s, eff.winePrefix},
        {u"javaBinary"_s, eff.javaBinary},
        {u"appImageMode"_s, eff.appImageMode},
        {u"flatpakBranch"_s, eff.flatpakBranch},
        {u"flatpakCommand"_s, eff.flatpakCommand},
        {u"rootDisplay"_s, eff.rootDisplay},
        {u"allowDangerousEnv"_s, eff.allowDangerousEnv},
    };
    if (info.kind == Kind::Desktop) {
        // The Exec argv expanded without user URLs, so any edit of Exec= needs a new approval.
        QStringList argv = desktopArgv;
        if (argv.isEmpty() && !info.canonicalPath.isEmpty()) {
            QString error;
            argv = DesktopEntry::execArgv(info.canonicalPath, {}, desktopAction, &error);
        }
        o.insert(u"desktopArgv"_s, fromStringList(argv));
    }
    return o;
}

QString rootCommandDigest(const EffectiveSettings &eff, const ItemInfo &info, const QString &desktopAction, const QStringList &desktopArgv)
{
    const QJsonObject o = rootCommandInput(eff, info, desktopAction, desktopArgv);
    return QString::fromLatin1(QCryptographicHash::hash(compactJson(o).toUtf8(), QCryptographicHash::Sha256).toHex());
}

QJsonObject builtinFileKinds()
{
    QJsonObject kinds;
    for (const QString &id : toggleIds()) {
        kinds.insert(id, true);
    }
    QJsonObject ext;
    auto shell = [&ext](const char *e, const char *program) {
        ext.insert(QString::fromLatin1(e), extRow("shell", "interpreter", QString::fromLatin1(program), {}, "", true));
    };
    auto script = [&ext](const char *e, const char *program, const QStringList &args = {}, const char *mode = "", bool enabled = true) {
        ext.insert(QString::fromLatin1(e), extRow("script", "interpreter", QString::fromLatin1(program), args, mode, enabled));
    };
    shell("sh", "sh");
    shell("bash", "bash");
    shell("zsh", "zsh");
    shell("ksh", "ksh");
    shell("csh", "csh");
    shell("tcsh", "tcsh");
    shell("fish", "fish");
    script("py", "python3");
    script("pyw", "python3", {}, "detached");
    script("pl", "perl");
    script("pm", "perl", {}, "", false);
    script("rb", "ruby");
    script("js", "node");
    script("mjs", "node");
    script("cjs", "node");
    script("ts", "");
    script("lua", "lua");
    script("php", "php");
    script("tcl", "tclsh");
    script("awk", "awk", {u"-f"_s});
    script("r", "Rscript");
    script("jl", "julia");
    script("nu", "nu");
    script("ps1", "pwsh", {u"-File"_s});
    script("go", "go", {u"run"_s});
    ext.insert(u"exe"_s, extRow("exe", "auto", QString(), {}, "", true));
    ext.insert(u"msi"_s, extRow("exe", "auto", QString(), {u"msiexec"_s, u"/i"_s}, "detached", true));
    ext.insert(u"bat"_s, extRow("exe", "auto", QString(), {u"cmd"_s, u"/c"_s}, "terminal", true));
    ext.insert(u"cmd"_s, extRow("exe", "auto", QString(), {u"cmd"_s, u"/c"_s}, "terminal", true));
    ext.insert(u"jar"_s, extRow("jar", "java", QString(), {u"-jar"_s}, "detached", true));
    return QJsonObject{{u"kinds"_s, kinds},
                       {u"extensions"_s, ext},
                       {u"shNoShebang"_s, u"bash"_s},
                       {u"showNonExecutable"_s, true},
                       {u"showSharedLibs"_s, false}};
}

KindConfig kindConfigFrom(const QJsonObject &fileKinds)
{
    static const QRegularExpression extRe(u"^[a-z0-9_+-]{1,16}$"_s);
    const QJsonObject builtins = builtinFileKinds();
    KindConfig cfg;

    QJsonObject toggles = builtins.value(u"kinds"_s).toObject();
    const QJsonObject storedKinds = fileKinds.value(u"kinds"_s).toObject();
    for (auto it = storedKinds.constBegin(); it != storedKinds.constEnd(); ++it) {
        if (toggleIds().contains(it.key()) && it.value().isBool()) {
            toggles.insert(it.key(), it.value());
        } else {
            qCWarning(SLB_LOG) << "fileKinds: dropped kinds." << it.key();
        }
    }
    for (auto it = toggles.constBegin(); it != toggles.constEnd(); ++it) {
        if (it.value().toBool()) {
            cfg.enabledKinds.insert(it.key());
        }
    }

    const QJsonObject builtinExt = builtins.value(u"extensions"_s).toObject();
    for (auto it = builtinExt.constBegin(); it != builtinExt.constEnd(); ++it) {
        cfg.extensions.insert(it.key(), it.value().toObject());
    }
    const QJsonObject storedExt = fileKinds.value(u"extensions"_s).toObject();
    for (auto it = storedExt.constBegin(); it != storedExt.constEnd(); ++it) {
        const QString ext = it.key();
        if (!extRe.match(ext).hasMatch() || !it.value().isObject()) {
            qCWarning(SLB_LOG) << "fileKinds: dropped extension" << ext;
            continue;
        }
        const QJsonObject stored = it.value().toObject();
        const bool isBuiltin = builtinExt.contains(ext);
        QJsonObject row = isBuiltin ? builtinExt.value(ext).toObject() : extRow("script", "", QString(), {}, "", true);
        // A user extension is shell or script, without (a valid) kind it is script; a bad kind loses
        // only that field. The kind of a built-in row never changes.
        const QJsonValue storedKind = stored.value(u"kind"_s);
        if (!isBuiltin) {
            QString kind = u"script"_s;
            if (storedKind.toString() == QLatin1String("shell") || storedKind.toString() == QLatin1String("script")) {
                kind = storedKind.toString();
            } else if (!storedKind.isUndefined()) {
                qCWarning(SLB_LOG) << "fileKinds: dropped kind" << storedKind << "of user extension" << ext;
            }
            row.insert(u"kind"_s, kind);
        } else if (!storedKind.isUndefined() && storedKind != row.value(u"kind"_s)) {
            qCWarning(SLB_LOG) << "fileKinds: dropped kind" << storedKind << "of built-in extension" << ext;
        }
        const QString rowKind = row.value(u"kind"_s).toString();
        if (stored.value(u"enabled"_s).isBool()) {
            row.insert(u"enabled"_s, stored.value(u"enabled"_s));
        }
        const QString runner = stored.value(u"runner"_s).toString();
        if (stored.contains(u"runner"_s)) {
            if (runnersForRowKind(rowKind).contains(runner)) {
                row.insert(u"runner"_s, runner);
            } else {
                qCWarning(SLB_LOG) << "fileKinds: dropped runner" << runner << "of" << ext;
            }
        }
        const QJsonValue program = stored.value(u"program"_s);
        if (program.isString() && program.toString().size() <= 4096) {
            row.insert(u"program"_s, program);
        }
        if (stored.contains(u"args"_s) && validStringList(stored.value(u"args"_s))) {
            row.insert(u"args"_s, stored.value(u"args"_s));
        }
        const QJsonValue mode = stored.value(u"mode"_s);
        if (mode.isString() && QStringList({u""_s, u"terminal"_s, u"detached"_s}).contains(mode.toString())) {
            row.insert(u"mode"_s, mode);
        }
        if (!isBuiltin) {
            const QString r = row.value(u"runner"_s).toString();
            if (r.isEmpty() || row.value(u"program"_s).toString().trimmed().isEmpty()) {
                qCWarning(SLB_LOG) << "fileKinds: dropped incomplete user extension" << ext;
                continue;
            }
        }
        cfg.extensions.insert(ext, row);
    }

    const QString sh = fileKinds.value(u"shNoShebang"_s).toString();
    if (sh == QLatin1String("sh") || sh == QLatin1String("bash")) {
        cfg.shNoShebang = sh;
    }
    if (fileKinds.value(u"showNonExecutable"_s).isBool()) {
        cfg.showNonExecutable = fileKinds.value(u"showNonExecutable"_s).toBool();
    }
    if (fileKinds.value(u"showSharedLibs"_s).isBool()) {
        cfg.showSharedLibs = fileKinds.value(u"showSharedLibs"_s).toBool();
    }
    return cfg;
}

QJsonObject extensionRow(const ItemInfo &info, const KindConfig &cfg, const ToolSnapshot &tools)
{
    const QString ext = info.hints.extension.isEmpty() && info.kind == Kind::Exe ? u"exe"_s : info.hints.extension;
    QJsonObject row = cfg.extensions.value(ext);
    const QJsonObject own = builtinRow(ext);
    const QString program = row.value(u"program"_s).toString();
    if (ext == QLatin1String("sh") && row.value(u"runner"_s) == own.value(u"runner"_s)
        && (program.isEmpty() || program == own.value(u"program"_s).toString())) {
        // the row's "sh" stands for the shell of the option shNoShebang
        const bool bash = cfg.shNoShebang != QLatin1String("sh");
        if (bash && row == own) {
            return {}; // ProgramResolver's own rule: bash when installed, else sh
        }
        row.insert(u"program"_s, bash && !tools.bash.isEmpty() ? u"bash"_s : u"sh"_s);
        return row;
    }
    return row == own ? QJsonObject() : row;
}
}
