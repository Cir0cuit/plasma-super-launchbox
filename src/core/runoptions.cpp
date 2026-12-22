// SPDX-License-Identifier: GPL-2.0-or-later
//
// See runoptions.h. The QML face of the resolver.
//
// Conversions: QVariantMap ⇄ QJsonObject through QJsonObject::fromVariantMap/toVariantMap; a
// JS undefined value inside a map is dropped by that conversion, which is what "absent" means in a
// layer. validity() takes the map that resolve() returned (Settings::toJson) and parses it back
// field by field; missing fields keep the EffectiveSettings defaults.
//
// Texts: findingText renders the safety findings (S01–S46; their who/reason encodings are
// rendered as words) with i18nc context "safety finding <code>"; noteText renders the coercion notes
// N01–N28. Settings::validity also reports E-codes (problems) and the reason "kind" (a runner the
// item's kind cannot use), so noteText knows those too and findingText falls back to noteText for
// every code that does not start with "S". The placeholders of N02/N03 ("uses <method>") are
// rendered without the method: notes carry no arguments.
//
// Kind "" (configuration pages: no kind-specific rules). The resolver has no "no kind" form, so
// RunOptions applies it on top of a pathless Kind::Unknown item:
//  * resolve/resolveLayers keep the configured runner instead of the per-kind choice. "auto"
//    stays "auto"; an explicit runner is resolved through a stand-in kind that allows it (direct,
//    interpreter, custom → script; wine, proton, umu → exe; java → jar; flatpak → flatpakref;
//    desktop → desktop), so the runner's own rules (prefix, detected binary) still apply. The
//    stand-in adds no other rule for a pathless item, except the Jar preference for a GUI Java
//    runtime, which is undone (the first runtime, as for other kinds).
//  * validity drops what follows from the kind alone: E02 (kind Unknown) and the runner values
//    greyed out for the kind (reason "kind" / "S39"). Runner and tool rules (E05, E11 for Windows
//    runners, elevation, terminals) stay.
//
// Passwordless sudo: the snapshot used here has sudoNoPasswdAllowed = true, because RunOptions
// has no widget and the setting is per widget. sudo-nopasswd is therefore offered by what the probe
// found (S43 when sudo wants a password); the widget's own validity (LaunchboxInstance) and every
// launch apply allowPasswordlessSudo (S42, N27), and the Run Defaults page adds S42 itself.

#include "runoptions.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QKeySequence>
#include <QRandomGenerator>
#include <QRegularExpression>

#include <KLocalizedString>

#include <functional>

#include "itemtypes.h"
#include "settingsresolver.h"
#include "terminals.h"
#include "toolprobe.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
QString layerName(Layer l)
{
    switch (l) {
    case Layer::Builtin:
        return u"builtin"_s;
    case Layer::Global:
        return u"global"_s;
    case Layer::Preset:
        return u"preset"_s;
    case Layer::Sidecar:
        return u"sidecar"_s;
    case Layer::Item:
        return u"item"_s;
    case Layer::Adhoc:
        return u"adhoc"_s;
    }
    return u"builtin"_s;
}

std::optional<Layer> layerFromName(const QString &name)
{
    for (Layer l : {Layer::Builtin, Layer::Global, Layer::Preset, Layer::Sidecar, Layer::Item, Layer::Adhoc}) {
        if (layerName(l) == name) {
            return l;
        }
    }
    return std::nullopt;
}

QString severityName(Severity s)
{
    switch (s) {
    case Severity::Info:
        return u"info"_s;
    case Severity::Warning:
        return u"warning"_s;
    case Severity::Error:
        return u"error"_s;
    case Severity::Block:
        return u"block"_s;
    }
    return u"info"_s;
}

ItemInfo infoForKind(const QString &kind)
{
    ItemInfo info;
    info.kind = kindFromId(kind);
    info.executable = true;
    return info;
}

/// The kind that allows an explicit runner (Kind::Unknown for "auto" and anything else).
Kind standInKind(const QString &runner)
{
    if (runner == QLatin1String("direct") || runner == QLatin1String("interpreter") || runner == QLatin1String("custom")) {
        return Kind::Script;
    }
    if (runner == QLatin1String("wine") || runner == QLatin1String("proton") || runner == QLatin1String("umu")) {
        return Kind::Exe;
    }
    if (runner == QLatin1String("java")) {
        return Kind::Jar;
    }
    if (runner == QLatin1String("flatpak")) {
        return Kind::FlatpakRef;
    }
    if (runner == QLatin1String("desktop")) {
        return Kind::Desktop;
    }
    return Kind::Unknown;
}

/// Settings::resolve for a kind id, or without kind-specific rules for "" (see the file comment).
/// The probe's snapshot for a listing without a widget (see the file comment).
ToolSnapshot listingTools()
{
    ToolSnapshot tools = ToolProbe::shared()->snapshot();
    tools.sudoNoPasswdAllowed = true;
    return tools;
}

EffectiveSettings resolveFor(const Settings::Layers &layers, const QString &kind)
{
    const ToolSnapshot tools = listingTools();
    ItemInfo info = infoForKind(kind);
    if (!kind.isEmpty()) {
        return Settings::resolve(layers, info, tools);
    }
    const EffectiveSettings generic = Settings::resolve(layers, info, tools);
    info.kind = standInKind(generic.runnerConfigured);
    if (info.kind == Kind::Unknown) {
        EffectiveSettings e = generic;
        e.runner = generic.runnerConfigured;
        return e;
    }
    EffectiveSettings e = Settings::resolve(layers, info, tools);
    if (e.runner == QLatin1String("java") && !e.runAsRoot && generic.javaBinary.isEmpty() && !tools.javas.isEmpty()) {
        e.javaBinary = tools.javas.constFirst().path; // undo the Jar-only GUI preference
    }
    return e;
}

QStringList listOf(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &e : v.toArray()) {
        out.append(e.toString());
    }
    return out;
}

/// Inverse of Settings::toJson (missing fields keep their defaults).
EffectiveSettings effectiveFromJson(const QJsonObject &o)
{
    EffectiveSettings e;
    auto str = [&o](const char *k, QString &field) {
        if (o.value(QLatin1String(k)).isString()) {
            field = o.value(QLatin1String(k)).toString();
        }
    };
    auto boolean = [&o](const char *k, bool &field) {
        if (o.value(QLatin1String(k)).isBool()) {
            field = o.value(QLatin1String(k)).toBool();
        }
    };
    auto integer = [&o](const char *k, int &field) {
        if (o.value(QLatin1String(k)).isDouble()) {
            field = o.value(QLatin1String(k)).toInt();
        }
    };
    auto list = [&o](const char *k, QStringList &field) {
        if (o.value(QLatin1String(k)).isArray()) {
            field = listOf(o.value(QLatin1String(k)));
        }
    };
    str("runModeConfigured", e.runModeConfigured);
    str("runMode", e.runMode);
    str("terminalApp", e.terminalApp);
    str("terminalCustom", e.terminalCustom);
    str("terminalHold", e.terminalHold);
    str("terminalHoldAction", e.terminalHoldAction);
    boolean("headlessXvfb", e.headlessXvfb);
    str("headlessXvfbScreen", e.headlessXvfbScreen);
    boolean("headlessOffscreenToolkits", e.headlessOffscreenToolkits);
    str("serviceRestart", e.serviceRestart);
    integer("serviceRestartSec", e.serviceRestartSec);
    str("logOutputConfigured", e.logOutputConfigured);
    str("logOutput", e.logOutput);
    str("unbufferedOutput", e.unbufferedOutput);
    boolean("runAsRoot", e.runAsRoot);
    str("elevationMethod", e.elevationMethod);
    boolean("rootDisplay", e.rootDisplay);
    boolean("allowDangerousEnv", e.allowDangerousEnv);
    str("workingDir", e.workingDir);
    str("workingDirConfigured", e.workingDirConfigured);
    list("args", e.args);
    boolean("promptArgs", e.promptArgs);
    const QJsonObject env = o.value(u"env"_s).toObject();
    for (auto it = env.constBegin(); it != env.constEnd(); ++it) {
        e.env.insert(it.key(), it.value().isNull() ? std::nullopt : std::optional<QString>(it.value().toString()));
    }
    boolean("inheritEnv", e.inheritEnv);
    str("runner", e.runner);
    str("runnerConfigured", e.runnerConfigured);
    str("interpreter", e.interpreter);
    list("interpreterArgs", e.interpreterArgs);
    str("pythonVenv", e.pythonVenv);
    str("wineBinary", e.wineBinary);
    str("protonPath", e.protonPath);
    str("winePrefix", e.winePrefix);
    str("wineDebug", e.wineDebug);
    str("javaBinary", e.javaBinary);
    str("appImageMode", e.appImageMode);
    str("customCommand", e.customCommand);
    str("flatpakBranch", e.flatpakBranch);
    str("flatpakCommand", e.flatpakCommand);
    integer("nice", e.nice);
    str("ioClass", e.ioClass);
    integer("ioPriority", e.ioPriority);
    integer("cpuQuota", e.cpuQuota);
    str("memoryMax", e.memoryMax);
    str("memoryHigh", e.memoryHigh);
    integer("cpuWeight", e.cpuWeight);
    integer("stopTimeoutSec", e.stopTimeoutSec);
    boolean("singleInstance", e.singleInstance);
    str("singleInstanceAction", e.singleInstanceAction);
    boolean("confirmBeforeRun", e.confirmBeforeRun);
    str("notify", e.notify);
    integer("notifyMinDurationSec", e.notifyMinDurationSec);
    list("notes", e.notes);
    return e;
}

/// The `who` encodings of the safety findings.
QString whoText(const QString &who)
{
    if (who == QLatin1String("others")) {
        return i18nc("safety finding: who can change a file", "every user");
    }
    if (who.startsWith(QLatin1String("user:"))) {
        return i18nc("safety finding: who can change a file", "the user %1", who.mid(5));
    }
    if (who.startsWith(QLatin1String("group:"))) {
        return i18nc("safety finding: who can change a file", "the group %1", who.mid(6));
    }
    if (who.startsWith(QLatin1String("acl-user:"))) {
        return i18nc("safety finding: who can change a file", "the user %1 (through extra access rules)", who.mid(9));
    }
    if (who.startsWith(QLatin1String("acl-group:"))) {
        return i18nc("safety finding: who can change a file", "the group %1 (through extra access rules)", who.mid(10));
    }
    return who;
}

/// The path checks put a reason in the place of the "who" argument of S01, S02, S22 and S23
/// when a path could not be judged ("missing", "not-absolute", …, "cannot-check:<ERRNO>"). Those
/// get a sentence of their own; "" when `who` is a who value.
QString pathReasonText(const QString &path, const QString &who)
{
    if (who == QLatin1String("missing")) {
        return i18nc("safety finding: path reason", "%1 does not exist.", path);
    }
    if (who == QLatin1String("not-absolute")) {
        return i18nc("safety finding: path reason", "%1 is not an absolute path.", path);
    }
    if (who == QLatin1String("not-regular")) {
        return i18nc("safety finding: path reason", "%1 is not a regular file.", path);
    }
    if (who == QLatin1String("not-executable")) {
        return i18nc("safety finding: path reason", "%1 is not executable.", path);
    }
    if (who == QLatin1String("cannot-open")) {
        return i18nc("safety finding: path reason", "%1 could not be opened.", path);
    }
    if (who == QLatin1String("unclear-script")) {
        return i18nc("safety finding: path reason", "The first line of %1 does not say clearly which program runs it.", path);
    }
    if (who == QLatin1String("too-many-scripts")) {
        return i18nc("safety finding: path reason", "%1 is started through too many scripts in a row.", path);
    }
    if (who == QLatin1String("hidden-text")) {
        return i18nc("safety finding: path reason",
                     "%1 leads to a file or folder whose name has invisible or direction-changing characters, so it cannot be shown as written.", path);
    }
    if (who == QLatin1String("too-deep")) {
        return i18nc("safety finding: path reason", "%1 lies too deep in the folder tree to be checked.", path);
    }
    if (who == QLatin1String("too-many-links")) {
        return i18nc("safety finding: path reason", "%1 goes through too many symbolic links.", path);
    }
    if (who == QLatin1String("race")) {
        return i18nc("safety finding: path reason", "%1 changed while it was being checked.", path);
    }
    if (who == QLatin1String("bad-acl")) {
        return i18nc("safety finding: path reason", "%1 has extra access rules (ACL) that could not be read.", path);
    }
    if (who.startsWith(QLatin1String("cannot-check:"))) {
        return i18nc("safety finding: path reason, %2 = system error name", "%1 could not be checked (%2).", path, who.mid(13));
    }
    return {};
}

/// The `reason` encodings of S06.
QString reasonText(const QString &reason)
{
    if (reason == QLatin1String("size")) {
        return i18nc("safety finding S06 reason", "its size changed");
    }
    if (reason == QLatin1String("mtime")) {
        return i18nc("safety finding S06 reason", "it was modified");
    }
    if (reason == QLatin1String("ctime")) {
        return i18nc("safety finding S06 reason", "its attributes changed");
    }
    if (reason == QLatin1String("inode")) {
        return i18nc("safety finding S06 reason", "it was replaced");
    }
    if (reason == QLatin1String("hash")) {
        return i18nc("safety finding S06 reason", "its content changed");
    }
    if (reason == QLatin1String("race")) {
        return i18nc("safety finding S06 reason", "it changed while it was being checked");
    }
    return reason;
}

QString shebangProblemText(const QString &problem)
{
    if (problem == QLatin1String("bom")) {
        return i18nc("safety finding S16 problem", "a byte order mark");
    }
    if (problem == QLatin1String("crlf")) {
        return i18nc("safety finding S16 problem", "Windows line endings");
    }
    if (problem == QLatin1String("too-long")) {
        return i18nc("safety finding S16 problem", "more than 255 characters");
    }
    return problem;
}
}

struct RunOptions::Private {
};

RunOptions::RunOptions(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
}

RunOptions::~RunOptions() = default;

QVariantList RunOptions::schema() const
{
    QVariantList out;
    for (const Settings::FieldSpec &f : Settings::schema()) {
        out.append(QVariantMap{{u"name"_s, f.name},
                               {u"type"_s, f.type},
                               {u"builtin"_s, f.builtin.toVariant()},
                               {u"allowed"_s, f.allowed},
                               {u"min"_s, f.min},
                               {u"max"_s, f.max},
                               {u"globalAllowed"_s, f.globalAllowed},
                               {u"presetAllowed"_s, f.presetAllowed},
                               {u"itemAllowed"_s, f.itemAllowed},
                               {u"adhocAllowed"_s, f.adhocAllowed},
                               {u"sidecarAllowed"_s, f.sidecarAllowed},
                               {u"pattern"_s, f.pattern},
                               {u"maxLength"_s, f.maxLength}});
    }
    return out;
}

QVariantMap RunOptions::builtinDefaults() const
{
    return Settings::builtinDefaults().toVariantMap();
}

QVariantList RunOptions::terminalTemplates() const
{
    QVariantList out;
    for (const Terminals::Template &t : Terminals::builtins()) {
        out.append(QVariantMap{{u"id"_s, t.id}, {u"name"_s, t.name}, {u"template"_s, t.argv.join(QLatin1Char(' '))}, {u"tested"_s, t.tested}});
    }
    return out;
}

QVariantMap RunOptions::builtinExtensions() const
{
    return Settings::builtinFileKinds().toVariantMap();
}

QVariantMap RunOptions::resolve(const QVariantMap &global, const QVariantMap &preset, const QVariantMap &item, const QString &kind) const
{
    const Settings::Layers layers{QJsonObject::fromVariantMap(global), QJsonObject::fromVariantMap(preset), {}, QJsonObject::fromVariantMap(item), {}};
    return Settings::toJson(resolveFor(layers, kind)).toVariantMap();
}

QVariantMap RunOptions::validity(const QVariantMap &effective, const QString &kind) const
{
    const Validity v = Settings::validity(effectiveFromJson(QJsonObject::fromVariantMap(effective)), infoForKind(kind), listingTools());
    const bool noKind = kind.isEmpty(); // config pages: drop what follows from the kind alone
    QVariantList disabled;
    for (const DisabledOption &o : v.disabled) {
        if (noKind && o.field == QLatin1String("runner")) {
            continue;
        }
        disabled.append(QVariantMap{{u"field"_s, o.field}, {u"value"_s, o.value}, {u"reason"_s, o.reason}});
    }
    QVariantList problems;
    for (const Finding &f : v.problems) {
        if (noKind && f.code == QLatin1String("E02")) {
            continue;
        }
        problems.append(QVariantMap{{u"code"_s, f.code}, {u"severity"_s, severityName(f.severity)}, {u"args"_s, f.args}, {u"text"_s, findingText(f.code, f.args)}});
    }
    return {{u"disabled"_s, disabled}, {u"notes"_s, v.notes}, {u"problems"_s, problems}};
}

QVariantMap RunOptions::sanitize(const QVariantMap &layer, const QString &layerName) const
{
    const std::optional<Layer> which = layerFromName(layerName);
    if (!which) {
        return {};
    }
    return Settings::sanitize(QJsonObject::fromVariantMap(layer), *which).toVariantMap();
}

QVariantMap RunOptions::resolveLayers(const QVariantMap &layers, const QString &kind) const
{
    const QJsonObject l = QJsonObject::fromVariantMap(layers);
    const Settings::Layers in{l.value(u"global"_s).toObject(), l.value(u"preset"_s).toObject(), l.value(u"sidecar"_s).toObject(),
                              l.value(u"item"_s).toObject(), l.value(u"adhoc"_s).toObject()};
    const EffectiveSettings eff = resolveFor(in, kind);
    QVariantMap provenance;
    for (const Settings::FieldSpec &f : Settings::schema()) {
        provenance.insert(f.name, u"builtin"_s);
    }
    const QHash<QString, Layer> prov = Settings::provenance(in);
    for (auto it = prov.constBegin(); it != prov.constEnd(); ++it) {
        provenance.insert(it.key(), layerName(it.value()));
    }
    return {{u"effective"_s, Settings::toJson(eff).toVariantMap()}, {u"provenance"_s, provenance}};
}

QString RunOptions::findingText(const QString &code, const QStringList &args) const
{
    if (!code.startsWith(QLatin1Char('S'))) {
        return noteText(code);
    }
    const auto a = [&args](int i) {
        return args.value(i);
    };
    if (code == QLatin1String("S01") || code == QLatin1String("S23")) {
        if (const QString t = pathReasonText(a(0), a(1)); !t.isEmpty()) {
            return t;
        }
    }
    if (code == QLatin1String("S02")) {
        if (const QString t = pathReasonText(a(1), a(2)); !t.isEmpty()) {
            return t;
        }
    }
    if (code == QLatin1String("S22")) {
        if (const QString t = pathReasonText(a(0), a(1)); !t.isEmpty()) {
            return t;
        }
    }
    if (code == QLatin1String("S01")) {
        return i18nc("safety finding S01", "%1 can be changed by %2, not only by you or the administrator.", a(0), whoText(a(1)));
    }
    if (code == QLatin1String("S02")) {
        return i18nc("safety finding S02", "%1, a folder that contains %2, can be changed by %3. They could replace the program.", a(1), a(0), whoText(a(2)));
    }
    if (code == QLatin1String("S03")) {
        return i18nc("safety finding S03",
                     "%1 is in %2, where every user can create files. Keep programs you run as administrator in a folder only you can change.",
                     a(0),
                     a(1));
    }
    if (code == QLatin1String("S04")) {
        return i18nc("safety finding S04", "%1, which runs %2, can be changed by %3.", a(0), a(1), whoText(a(2)));
    }
    if (code == QLatin1String("S05")) {
        return i18nc("safety finding S05", "%1 belongs to you. Any program running as you could change it before it runs as administrator.", a(0));
    }
    if (code == QLatin1String("S06")) {
        return i18nc("safety finding S06", "%1 has changed since you approved it to run as administrator (%2).", a(0), reasonText(a(1)));
    }
    if (code == QLatin1String("S07")) {
        return i18nc("safety finding S07", "%1 is on a file system that does not allow running programs (%2).", a(0), a(1));
    }
    if (code == QLatin1String("S08")) {
        return i18nc("safety finding S08", "%1 is on a network drive or a mounted file system (%2), so its content can be changed from outside this computer.", a(0), a(1));
    }
    if (code == QLatin1String("S09")) {
        return i18nc("safety finding S09", "Every user can add, remove or replace files in the folder %1.", a(0));
    }
    if (code == QLatin1String("S10")) {
        return i18nc("safety finding S10", "The signature of %1 does not match its contents. The file may have been modified.", a(0));
    }
    if (code == QLatin1String("S11")) {
        return i18nc("safety finding S11", "%1 is now signed with a different key (%2) than before (%3).", a(0), a(1), a(2));
    }
    if (code == QLatin1String("S12")) {
        if (a(0) == QLatin1String("allowed")) {
            return i18nc("safety finding S12 warning", "Variables that can change how programs load code are passed to a program run as administrator: %1.", a(1));
        }
        return i18nc("safety finding S12 info", "These variables are not passed to programs run as administrator: %1.", a(1));
    }
    if (code == QLatin1String("S13")) {
        return i18nc("safety finding S13", "kdesu may ask for the root password on this system, not your own.");
    }
    if (code == QLatin1String("S14")) {
        return i18nc("safety finding S14", "Running %1 as administrator has not been approved yet.", a(0));
    }
    if (code == QLatin1String("S15")) {
        return i18nc("safety finding S15", "%1 is a launcher that is not marked as trusted.", a(0));
    }
    if (code == QLatin1String("S16")) {
        return i18nc("safety finding S16", "The first line of %1 has %2, so the system cannot run it directly. It runs through %3 instead.", a(0),
                     shebangProblemText(a(1)), a(2));
    }
    if (code == QLatin1String("S17")) {
        return i18nc("safety finding S17", "The interpreter %1 is not installed.", a(0));
    }
    if (code == QLatin1String("S18")) {
        return i18nc("safety finding S18", "%1 is built for %2, not for this computer (%3).", a(0), a(1), a(2));
    }
    if (code == QLatin1String("S19")) {
        return i18nc("safety finding S19", "%1 looks incomplete. The download may have been cut off.", a(0));
    }
    if (code == QLatin1String("S20")) {
        // the subject is the tool: sudo-nopasswd is sudo, never the method id in the text
        return i18nc("safety finding S20", "%1 is not installed or too old.", a(0) == QLatin1String("sudo-nopasswd") ? u"sudo"_s : a(0));
    }
    if (code == QLatin1String("S21")) {
        return i18nc("safety finding S21", "Running programs as administrator is not set up: a part of Super Launchbox that is installed for the whole system is missing. Install Super Launchbox again to get it.");
    }
    if (code == QLatin1String("S22")) {
        return i18nc("safety finding S22", "%1 is a link to %2. The checks and the approval apply to %2.", a(0), a(1));
    }
    if (code == QLatin1String("S23")) {
        return i18nc("safety finding S23", "%1 has extra access rules that let %2 change it.", a(0), whoText(a(1)));
    }
    if (code == QLatin1String("S24")) {
        return i18nc("safety finding S24", "%1 needs the system library libfuse2 to start, and it is not installed.", a(0));
    }
    if (code == QLatin1String("S25")) {
        return i18nc("safety finding S25", "Only a Java runtime without graphics support is installed.");
    }
    if (code == QLatin1String("S26")) {
        return i18nc("safety finding S26", "This launcher checks for %1, which is not installed.", a(0));
    }
    if (code == QLatin1String("S28")) {
        return i18nc("safety finding S28", "This launcher asks to run as %1. Super Launchbox does not switch users by itself.", a(0));
    }
    if (code == QLatin1String("S29")) {
        return i18nc("safety finding S29", "pkexec cannot ask for the password on this system: it is installed without the permissions it needs (setuid). Choose another method.");
    }
    if (code == QLatin1String("S30")) {
        return i18nc("safety finding S30", "No terminal program was found.");
    }
    if (code == QLatin1String("S31")) {
        return i18nc("safety finding S31",
                     "This program may not be able to open a window as administrator: that needs the small tool xhost, which is not installed.");
    }
    if (code == QLatin1String("S32")) {
        return i18nc("safety finding S32", "This system does not use systemd, so stopping %1 may leave some of its processes running.", a(0));
    }
    if (code == QLatin1String("S33")) {
        return i18nc("safety finding S33", "%1 usually refuses to run as administrator.", a(0));
    }
    if (code == QLatin1String("S34")) {
        return i18nc("safety finding S34", "The working folder %1 does not exist.", a(0));
    }
    if (code == QLatin1String("S35")) {
        return i18nc("safety finding S35", "The folder settings file %1 belongs to %2, so its settings are not used.", a(0), whoText(a(1)));
    }
    if (code == QLatin1String("S36")) {
        return i18nc("safety finding S36", "The folder settings file %1 can be changed by %2, so its settings are not used.", a(0), whoText(a(1)));
    }
    if (code == QLatin1String("S37")) {
        return i18nc("safety finding S37", "The folder settings suggest running %1 as administrator.", a(0));
    }
    if (code == QLatin1String("S38")) {
        if (a(1).isEmpty()) {
            return i18nc("safety finding S38", "The command for %1 has changed since you approved it.", a(0));
        }
        return i18nc("safety finding S38", "The command for %1 has changed since you approved it. Changed: %2.", a(0), a(1));
    }
    if (code == QLatin1String("S39")) {
        return i18nc("safety finding S39", "%1 is not marked as executable. It runs through %2.", a(0), a(1));
    }
    if (code == QLatin1String("S40")) {
        return i18nc("safety finding S40", "%1 has changed since its protected copy was made. The copy (%2) still runs the old version until you update it.", a(0), a(1));
    }
    if (code == QLatin1String("S41")) {
        return i18nc("safety finding S41", "The protected copy %1 is missing or no longer protected. Update the copy, or stop using it.", a(0));
    }
    if (code == QLatin1String("S42")) {
        return i18nc("safety finding S42",
                     "Passwordless sudo is turned off in Super Launchbox. Set it up or turn it on in the settings under Security → Passwordless sudo, or "
                     "choose another way to ask for the password.");
    }
    if (code == QLatin1String("S43")) {
        // no arguments: the text points to the Security page, never to a rule to copy
        return i18nc("safety finding S43",
                     "sudo still asks for a password for Super Launchbox. Set up passwordless sudo in the settings under Security → Passwordless sudo, "
                     "or choose another way to ask for the password.");
    }
    if (code == QLatin1String("S44") || code == QLatin1String("S45") || code == QLatin1String("S46")) {
        // helper codes: the CHECK detail arrives as one argument with '\n' between the values
        const QStringList parts = args.size() == 1 ? args.first().split(QLatin1Char('\n')) : args;
        if (code == QLatin1String("S44")) {
            return i18nc("safety finding S44",
                         "%1 is not approved yet to start without a password. Start it on its own once and approve it with your password; "
                         "after that it starts without asking.",
                         parts.value(0));
        }
        if (code == QLatin1String("S45")) {
            const QString changed = changedForApprovalText(parts.value(1), parts.value(2));
            if (changed.isEmpty()) {
                return i18nc("safety finding S45",
                             "%1 changed since you approved it to start without a password. Start it on its own once and approve it again with "
                             "your password.",
                             parts.value(0));
            }
            return i18nc("safety finding S45, %2 = what changed",
                         "%1 changed since you approved it to start without a password (changed: %2). Start it on its own once and approve it "
                         "again with your password.",
                         parts.value(0), changed);
        }
        if (parts.value(1) == QLatin1String("folder")) {
            return i18nc("safety finding S46 for a working folder",
                         "The working folder %1 can be changed without the administrator password, so a program started in it cannot be "
                         "approved to start without a password. Set the item's working folder to one that only the administrator can "
                         "change, such as /, or choose another way to ask for the password.",
                         parts.value(0));
        }
        if (parts.value(1) == QLatin1String("environment")) {
            return i18nc("safety finding S46 for variables, %1 = variable names",
                         "The variables %1 can change what any program does, so a program started with them cannot be approved to start "
                         "without a password. Turn off \"Pass every environment variable\" for this item, or choose another way to ask for the password.",
                         QString(parts.value(0)).replace(QLatin1Char(','), QStringLiteral(", ")));
        }
        return i18nc("safety finding S46",
                     "%1 can be changed without the administrator password, so nothing that uses it can be approved to start without a "
                     "password. Choose another way to ask for the password for this program.",
                     parts.value(0));
    }
    return i18nc("safety finding with an unknown code", "Unknown security check %1", code);
}

QString RunOptions::changedForApprovalText(const QString &fields, const QString &variables)
{
    QStringList out;
    for (const QString &f : fields.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        QString t;
        if (f == QLatin1String("program")) {
            t = i18nc("what changed since a passwordless approval", "the program");
        } else if (f == QLatin1String("file")) {
            t = i18nc("what changed since a passwordless approval", "the file");
        } else if (f == QLatin1String("content")) {
            t = i18nc("what changed since a passwordless approval", "the file's content");
        } else if (f == QLatin1String("interpreter")) {
            t = i18nc("what changed since a passwordless approval", "the program that runs the script");
        } else if (f == QLatin1String("arguments")) {
            t = i18nc("what changed since a passwordless approval", "the arguments");
        } else if (f == QLatin1String("folder")) {
            t = i18nc("what changed since a passwordless approval", "the working folder");
        } else if (f == QLatin1String("environment")) {
            // the names that differ ("*": whether dangerous variables are passed), when the helper sent them
            QStringList names;
            bool dangerous = false;
            for (const QString &n : variables.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
                if (n == QLatin1String("*")) {
                    dangerous = true;
                } else {
                    names << n;
                }
            }
            if (!names.isEmpty()) {
                t = i18nc("what changed since a passwordless approval, %1 = variable names", "the environment variables %1",
                          names.join(i18nc("separator of a list in a sentence", ", ")));
            } else if (!dangerous) {
                t = i18nc("what changed since a passwordless approval", "the environment variables");
            }
            if (dangerous) {
                out << i18nc("what changed since a passwordless approval", "whether variables that can change what any program does are passed");
            }
            if (t.isEmpty()) {
                continue;
            }
        } else if (f == QLatin1String("window")) {
            t = i18nc("what changed since a passwordless approval", "whether it may open windows");
        } else if (f == QLatin1String("terminal")) {
            t = i18nc("what changed since a passwordless approval", "whether it runs in a terminal");
        } else if (f == QLatin1String("limits")) {
            t = i18nc("what changed since a passwordless approval", "the resource limits");
        } else if (f == QLatin1String("protection")) {
            t = i18nc("what changed since a passwordless approval", "who can change it");
        } else {
            t = f;
        }
        out << t;
    }
    return out.join(i18nc("separator of a list in a sentence", ", "));
}

QString RunOptions::noteText(const QString &code) const
{
    static const QHash<QString, std::function<QString()>> texts = {
        {u"N01"_s, [] { return i18nc("coercion note N01", "Terminal output is not saved to a log."); }},
        {u"N02"_s, [] { return i18nc("coercion note N02", "sudo asks for the password in a terminal window, and this run has none: another administrator method is used."); }},
        {u"N03"_s, [] { return i18nc("coercion note N03", "The chosen way to ask for the administrator password is not available; another one is used."); }},
        {u"N04"_s,
         [] {
             return i18nc("coercion note N04",
                          "Several items: one password prompt covers all items that run as administrator; those set to run in a terminal window run in the background instead.");
         }},
        {u"N05"_s, [] { return i18nc("coercion note N05", "The AppImage is unpacked before it runs (needed as administrator, or when FUSE is missing)."); }},
        {u"N06"_s, [] { return i18nc("coercion note N06", "This older AppImage (type 1) cannot be unpacked first; it is started normally."); }},
        {u"N07"_s, [] { return i18nc("coercion note N07", "The first line of the script is broken, so it runs through its interpreter (such as bash or python) instead."); }},
        {u"N08"_s, [] { return i18nc("coercion note N08", "The file is not marked as executable, so it is started through the system's program loader."); }},
        {u"N09"_s, [] { return i18nc("coercion note N09", "A higher CPU priority (a negative value) needs administrator rights; normal priority is used."); }},
        {u"N10"_s, [] { return i18nc("coercion note N10", "Real-time disk priority needs administrator rights; normal disk priority is used."); }},
        {u"N11"_s, [] { return i18nc("coercion note N11", "A resource limit is ignored: this system does not let programs started by users limit it (cgroup controller missing)."); }},
        {u"N12"_s, [] { return i18nc("coercion note N12", "Automatic restart is not available for programs run as administrator."); }},
        {u"N13"_s, [] { return i18nc("coercion note N13", "Output of programs run as administrator cannot go to the system log; it is saved in a log file."); }},
        {u"N14"_s, [] { return i18nc("coercion note N14", "Opening windows as administrator does not apply to runs without a window."); }},
        {u"N15"_s, [] { return i18nc("coercion note N15", "Arguments cannot be asked for here; the last ones you used are used."); }},
        {u"N16"_s, [] { return i18nc("coercion note N16", "No terminal program was found; the program runs in the background and its output is saved in a log."); }},
        {u"N17"_s, [] { return i18nc("coercion note N17", "A step set to run in a terminal window runs in the background here, and its output is saved in a log."); }},
        {u"N18"_s,
         [] {
             return i18nc("coercion note N18",
                          "Arguments are ignored: this launcher does not accept them. A launcher accepts only files and addresses, not options that begin with “-”, and some accept just one, or none.");
         }},
        {u"N19"_s, [] { return i18nc("coercion note N19", "This launcher is not marked as trusted, so you are asked before it runs."); }},
        {u"N20"_s, [] { return i18nc("coercion note N20", "kdesu in a terminal window: what you type may not reach the program."); }},
        {u"N21"_s, [] { return i18nc("coercion note N21", "With “Restart automatically: Always”, whether a run succeeded is recorded only while the widget is running."); }},
        {u"N22"_s, [] { return i18nc("coercion note N22", "No Steam installation found; Proton may fail without it."); }},
        {u"N23"_s,
         [] {
             return i18nc("coercion note N23", "As administrator, the Python of the virtual environment is used directly, without the environment's variables.");
         }},
        {u"N24"_s, [] { return i18nc("coercion note N24", "Output is shown at once only for Python programs: the tool stdbuf, needed for the others, is not installed."); }},
        {u"N25"_s, [] { return i18nc("coercion note N25", "Automatic restart does not apply to runs in a terminal window or to steps of a chain."); }},
        {u"N26"_s, [] { return i18nc("coercion note N26", "This launcher opens a link with its default application; run settings do not apply."); }},
        {u"N27"_s,
         [] {
             return i18nc("coercion note N27",
                          "Passwordless sudo is turned off in Super Launchbox (settings: Security → Passwordless sudo), so another way to ask for the "
                          "password is used.");
         }},
        {u"N28"_s,
         [] {
             return i18nc("coercion note N28", "Arguments that begin with “-” are ignored: a launcher accepts only files and addresses, not options.");
         }},
        {u"E01"_s, [] { return i18nc("launch error E01", "The file is missing."); }},
        {u"E02"_s, [] { return i18nc("launch error E02", "This file cannot be run."); }},
        {u"E03"_s, [] { return i18nc("launch error E03", "The file is not marked as executable."); }},
        {u"E04"_s, [] { return i18nc("launch error E04", "The script's first line does not name the program that runs it, and no program is set for its file type."); }},
        {u"E05"_s, [] { return i18nc("launch error E05", "A program needed to run this item is not installed."); }},
        {u"E06"_s, [] { return i18nc("launch error E06", "This Java archive does not say which part of it to start, so it cannot be run."); }},
        {u"E07"_s, [] { return i18nc("launch error E07", "The folder to start in does not exist."); }},
        {u"E08"_s, [] { return i18nc("launch error E08", "The Flatpak app is not installed."); }},
        {u"E09"_s, [] { return i18nc("launch error E09", "This needs a terminal, and no terminal is installed."); }},
        {u"E10"_s, [] { return i18nc("launch error E10", "No way to run programs as administrator is available."); }},
        {u"E11"_s, [] { return i18nc("launch error E11", "This item cannot run as administrator."); }},
        {u"E12"_s, [] { return i18nc("launch error E12", "The command of this desktop launcher could not be read."); }},
        {u"E13"_s, [] { return i18nc("launch error E13", "The custom command or the terminal command is empty or not valid."); }},
        {u"E14"_s, [] { return i18nc("launch error E14", "A folder Super Launchbox needs for this run has a name a terminal window cannot handle."); }},
        {u"E15"_s, [] { return i18nc("launch error E15", "An environment variable of this item is invalid."); }},
        {u"E16"_s, [] { return i18nc("launch error E16", "Programs cannot be started: Super Launchbox needs systemd version 254 or later for your login session, and it is not running."); }},
        {u"E17"_s, [] { return i18nc("launch error E17", "A chain with administrator steps cannot run this way."); }},
        {u"E18"_s, [] { return i18nc("launch error E18", "This item cannot start at login: its path contains characters the startup file cannot hold."); }},
        {u"kind"_s, [] { return i18nc("disabled option reason", "Not available for this kind of file."); }},
    };
    const auto it = texts.constFind(code);
    if (it == texts.constEnd()) {
        return i18nc("unknown note code", "Unknown note %1", code);
    }
    return (*it)();
}

QString RunOptions::loginErrorText(const QString &error) const
{
    static const QRegularExpression errorCode(u"^E[0-9]{2}$"_s);
    static const QRegularExpression dbusName(u"^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+$"_s);
    if (errorCode.match(error).hasMatch()) {
        return noteText(error);
    }
    if (error == QLatin1String("write")) {
        return i18nc("start at login failed", "The startup file could not be saved.");
    }
    if (error == QLatin1String("remove")) {
        return i18nc("start at login failed", "The old startup file could not be removed.");
    }
    if (error == QLatin1String("missing")) {
        return i18nc("start at login failed", "The item could not be found.");
    }
    if (error == QLatin1String("E-unitname")) {
        return i18nc("start at login failed", "The startup file could not be created.");
    }
    if (dbusName.match(error).hasMatch()) {
        return i18nc("start at login failed, %1 = technical name of the error", "systemd, which starts items at login, reported an error (%1).", error);
    }
    return error;
}

QString RunOptions::newId() const
{
    return QString::number(QRandomGenerator::system()->generate(), 16).rightJustified(8, QLatin1Char('0'));
}

QString RunOptions::portableShortcut(const QVariant &keySequence) const
{
    if (keySequence.metaType() == QMetaType::fromType<QKeySequence>()) {
        return keySequence.value<QKeySequence>().toString(QKeySequence::PortableText);
    }
    const QString text = keySequence.toString();
    if (text.isEmpty()) {
        return {};
    }
    return QKeySequence::fromString(text, QKeySequence::NativeText).toString(QKeySequence::PortableText);
}

QString RunOptions::nativeShortcut(const QString &portable) const
{
    return QKeySequence::fromString(portable, QKeySequence::PortableText).toString(QKeySequence::NativeText);
}
}
