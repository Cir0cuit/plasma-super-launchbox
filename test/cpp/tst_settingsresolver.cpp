// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tests of the pure run-settings resolver: every row of the settings table (type, built-in, valid
// values, layers), the sanitize rules, the merge order and the per-variable env merge, every "auto"
// rule, the coercion notes the resolver owns, validity, provenance, the root command digest, the
// sidecar layer that can never grant root and the built-in extension table with its merge.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QObject>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTest>

#include "apicheck.h"
#include "fixtures.h"
#include "jsonutil.h"
#include "settingsresolver.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
QJsonValue json(const QString &text)
{
    return QJsonDocument::fromJson(("[" + text + "]").toUtf8()).array().at(0);
}

Settings::Layers onlyItem(const QJsonObject &item)
{
    return Settings::Layers{{}, {}, {}, item, {}};
}

EffectiveSettings resolveItem(const QJsonObject &item, const ItemInfo &info, const ToolSnapshot &tools = fakeTools())
{
    return Settings::resolve(onlyItem(item), info, tools);
}

ItemInfo script(const QString &path, bool executable = true, const QString &interp = u"/usr/bin/bash"_s, const QString &program = u"bash"_s)
{
    ItemInfo info = item(path, Kind::Shell);
    info.executable = executable;
    info.hints.interpreter = interp;
    info.hints.interpreterProgram = program;
    info.hints.extension = QFileInfo(path).suffix();
    return info;
}

bool hasDisabled(const Validity &v, const QString &field, const QString &value, const QString &reason = {})
{
    for (const DisabledOption &o : v.disabled) {
        if (o.field == field && o.value == value && (reason.isEmpty() || o.reason == reason)) {
            return true;
        }
    }
    return false;
}

bool hasProblem(const Validity &v, const QString &code)
{
    for (const Finding &f : v.problems) {
        if (f.code == code) {
            return true;
        }
    }
    return false;
}
}

class TestSettingsResolver : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    // ---- settings table ----------------------------------------------------------------------
    void schemaRow_data()
    {
        QTest::addColumn<QString>("type");
        QTest::addColumn<QString>("builtin");
        QTest::addColumn<QString>("layers");
        QTest::addColumn<QString>("valid");
        QTest::addColumn<QString>("invalid");
        // name, type, built-in, layers (G P S I A), a valid value, an invalid value
        QTest::newRow("runMode") << "string" << R"("auto")" << "GPSIA" << R"("headless")" << R"("scope")";
        QTest::newRow("terminalApp") << "string" << R"("default")" << "GPSIA" << R"("foot")" << R"("tilix")";
        QTest::newRow("terminalCustom") << "string" << R"("")" << "GPSI" << R"("konsole -e {cmd}")" << "5";
        QTest::newRow("terminalHold") << "string" << R"("keepOnError")" << "GPSIA" << R"("keep")" << R"("onerror")";
        QTest::newRow("terminalHoldAction") << "string" << R"("prompt")" << "GPSI" << R"("shell")" << R"("bash")";
        QTest::newRow("headlessXvfb") << "bool" << "false" << "GPSIA" << "true" << "1";
        QTest::newRow("headlessXvfbScreen") << "string" << R"("1920x1080x24")" << "GPSI" << R"("800x600x16")" << R"("800x600x12")";
        QTest::newRow("headlessOffscreenToolkits") << "bool" << "false" << "GPSI" << "true" << R"("true")";
        QTest::newRow("serviceRestart") << "string" << R"("no")" << "GPSI" << R"("on-failure")" << R"("on-abort")";
        QTest::newRow("serviceRestartSec") << "int" << "5" << "GPSI" << "3600" << "0";
        QTest::newRow("logOutput") << "string" << R"("auto")" << "GPSIA" << R"("journal")" << R"("syslog")";
        QTest::newRow("unbufferedOutput") << "string" << R"("auto")" << "GPSI" << R"("on")" << "true";
        QTest::newRow("runAsRoot") << "bool" << "false" << "IA" << "true" << R"("yes")";
        QTest::newRow("elevationMethod") << "string" << R"("pkexec")" << "GPIA" << R"("run0")" << R"("doas")";
        QTest::newRow("rootDisplay") << "bool" << "false" << "I" << "true" << "0";
        QTest::newRow("allowDangerousEnv") << "bool" << "false" << "I" << "true" << "null";
        QTest::newRow("workingDir") << "string" << R"("")" << "GPSI" << R"("~")" << R"("relative/dir")";
        QTest::newRow("args") << "stringlist" << "[]" << "PSI" << R"(["--full","-v"])" << R"(["a",1])";
        QTest::newRow("promptArgs") << "bool" << "false" << "PSI" << "true" << "1";
        QTest::newRow("env") << "envmap" << "{}" << "GPSI" << R"({"LANG":null,"A_1":"x"})" << R"(["A=1"])";
        QTest::newRow("inheritEnv") << "bool" << "true" << "GPSI" << "false" << R"("false")";
        QTest::newRow("runner") << "string" << R"("auto")" << "PSI" << R"("umu")" << R"("bottles")";
        QTest::newRow("interpreter") << "string" << R"("")" << "PSI" << R"("python3.13")" << R"("bin/python")";
        QTest::newRow("interpreterArgs") << "stringlist" << "[]" << "PSI" << R"(["-u"])" << R"("-u")";
        QTest::newRow("pythonVenv") << "string" << R"("auto")" << "GPSI" << R"("/home/u/.venv")" << R"(".venv")";
        QTest::newRow("wineBinary") << "string" << R"("")" << "GPSI" << R"("/opt/wine/bin/wine")" << R"("wine")";
        QTest::newRow("protonPath") << "string" << R"("")" << "GPSI" << R"("GE-Proton9-20")" << R"("Proton 9")";
        QTest::newRow("winePrefix") << "string" << R"("")" << "GPSI" << R"("/home/u/.wine-x")" << R"("~/.wine")";
        QTest::newRow("wineDebug") << "string" << R"("-all")" << "GPSI" << R"("+relay,-heap")" << R"("a b")";
        QTest::newRow("javaBinary") << "string" << R"("")" << "GPSI" << R"("/usr/lib/jvm/j/bin/java")" << R"("java")";
        QTest::newRow("appImageMode") << "string" << R"("auto")" << "GPSI" << R"("extract")" << R"("mount")";
        QTest::newRow("customCommand") << "string" << R"("")" << "PSI" << R"("gamemoderun {file}")" << "[]";
        QTest::newRow("flatpakBranch") << "string" << R"("")" << "PSI" << R"("stable")" << R"("a b")";
        QTest::newRow("flatpakCommand") << "string" << R"("")" << "PSI" << R"("/app/bin/x")" << R"("x;y")";
        QTest::newRow("nice") << "int" << "0" << "GPSI" << "19" << "-5";
        QTest::newRow("ioClass") << "string" << R"("default")" << "GPSI" << R"("idle")" << R"("realtime")";
        QTest::newRow("ioPriority") << "int" << "4" << "GPSI" << "7" << "8";
        QTest::newRow("cpuQuota") << "int" << "0" << "GPSI" << "10000" << "10001";
        QTest::newRow("memoryMax") << "string" << R"("")" << "GPSI" << R"("512M")" << R"("0M")";
        QTest::newRow("memoryHigh") << "string" << R"("")" << "GPSI" << R"("1536M")" << R"("50%")";
        QTest::newRow("cpuWeight") << "int" << "0" << "GPSI" << "10000" << "4.5";
        QTest::newRow("stopTimeoutSec") << "int" << "10" << "GPSI" << "600" << "601";
        QTest::newRow("singleInstance") << "bool" << "false" << "GPSI" << "true" << "1";
        QTest::newRow("singleInstanceAction") << "string" << R"("ask")" << "GPSI" << R"("notify")" << R"("ignore")";
        QTest::newRow("confirmBeforeRun") << "bool" << "false" << "GPSI" << "true" << "1";
        QTest::newRow("notify") << "string" << R"("failure")" << "GPSI" << R"("always")" << R"("success")";
        QTest::newRow("notifyMinDurationSec") << "int" << "0" << "GPSI" << "86400" << "86401";
    }

    void schemaRow()
    {
        QFETCH(QString, type);
        QFETCH(QString, builtin);
        QFETCH(QString, layers);
        QFETCH(QString, valid);
        QFETCH(QString, invalid);
        const QString name = QString::fromLatin1(QTest::currentDataTag());
        const Settings::FieldSpec *spec = nullptr;
        for (const Settings::FieldSpec &f : Settings::schema()) {
            if (f.name == name) {
                spec = &f;
            }
        }
        QVERIFY2(spec, qPrintable(name));
        QCOMPARE(spec->type, type);
        QCOMPARE(spec->builtin, json(builtin));
        QCOMPARE(Settings::builtinDefaults().value(name), json(builtin));
        QCOMPARE(spec->globalAllowed, layers.contains(u'G'));
        QCOMPARE(spec->presetAllowed, layers.contains(u'P'));
        QCOMPARE(spec->sidecarAllowed, layers.contains(u'S'));
        QCOMPARE(spec->itemAllowed, layers.contains(u'I'));
        QCOMPARE(spec->adhocAllowed, layers.contains(u'A'));

        const QList<QPair<Layer, QChar>> all = {{Layer::Global, u'G'}, {Layer::Preset, u'P'}, {Layer::Sidecar, u'S'}, {Layer::Item, u'I'}, {Layer::Adhoc, u'A'}};
        for (const auto &[layer, letter] : all) {
            QStringList dropped;
            const QJsonObject out = Settings::sanitize(QJsonObject{{name, json(valid)}}, layer, &dropped);
            if (layers.contains(letter)) {
                QVERIFY2(out.contains(name), qPrintable(name + u" at "_s + letter));
                QVERIFY(dropped.isEmpty());
                // dropped, never clamped
                QStringList bad;
                QVERIFY2(!Settings::sanitize(QJsonObject{{name, json(invalid)}}, layer, &bad).contains(name), qPrintable(name + u" invalid at "_s + letter));
                QCOMPARE(bad, QStringList{name});
            } else {
                QVERIFY2(!out.contains(name), qPrintable(name + u" not allowed at "_s + letter));
                QCOMPARE(dropped, QStringList{name});
            }
        }
    }

    void schemaOrderAndCount()
    {
        const QStringList expected = {u"runMode"_s, u"terminalApp"_s, u"terminalCustom"_s, u"terminalHold"_s, u"terminalHoldAction"_s,
                                      u"headlessXvfb"_s, u"headlessXvfbScreen"_s, u"headlessOffscreenToolkits"_s, u"serviceRestart"_s,
                                      u"serviceRestartSec"_s, u"logOutput"_s, u"unbufferedOutput"_s, u"runAsRoot"_s, u"elevationMethod"_s,
                                      u"rootDisplay"_s, u"allowDangerousEnv"_s, u"workingDir"_s, u"args"_s, u"promptArgs"_s, u"env"_s,
                                      u"inheritEnv"_s, u"runner"_s, u"interpreter"_s, u"interpreterArgs"_s, u"pythonVenv"_s, u"wineBinary"_s,
                                      u"protonPath"_s, u"winePrefix"_s, u"wineDebug"_s, u"javaBinary"_s, u"appImageMode"_s, u"customCommand"_s,
                                      u"flatpakBranch"_s, u"flatpakCommand"_s, u"nice"_s, u"ioClass"_s, u"ioPriority"_s, u"cpuQuota"_s,
                                      u"memoryMax"_s, u"memoryHigh"_s, u"cpuWeight"_s, u"stopTimeoutSec"_s, u"singleInstance"_s,
                                      u"singleInstanceAction"_s, u"confirmBeforeRun"_s, u"notify"_s, u"notifyMinDurationSec"_s};
        QStringList names;
        for (const Settings::FieldSpec &f : Settings::schema()) {
            names.append(f.name);
            QCOMPARE(f.maxLength, 4096);
        }
        QCOMPARE(names, expected);
        QCOMPARE(Settings::builtinDefaults().size(), 47);
    }

    // ---- sanitize ----------------------------------------------------------------------------
    void sanitizeRules()
    {
        QStringList dropped;
        const QJsonObject in{{u"nice"_s, 5.5},
                             {u"cpuQuota"_s, u"50"_s},
                             {u"stopTimeoutSec"_s, 20.0},
                             {u"promptArgs"_s, 1},
                             {u"notify"_s, QJsonValue::Null},
                             {u"bogus"_s, true},
                             {u"runModeConfigured"_s, u"auto"_s},
                             {u"notes"_s, QJsonArray{u"N01"_s}}};
        const QJsonObject out = Settings::sanitize(in, Layer::Item, &dropped);
        QCOMPARE(out, (QJsonObject{{u"stopTimeoutSec"_s, 20}}));
        dropped.sort();
        QCOMPARE(dropped, (QStringList{u"bogus"_s, u"cpuQuota"_s, u"nice"_s, u"notes"_s, u"notify"_s, u"promptArgs"_s, u"runModeConfigured"_s}));
        // idempotent and pure
        QCOMPARE(Settings::sanitize(out, Layer::Item), out);
    }

    void sanitizeEnv()
    {
        QJsonObject env{{u"GOOD"_s, u"1"_s}, {u"UNSET_ME"_s, QJsonValue::Null}, {u"1BAD"_s, u"x"_s}, {u"SLB_RUN"_s, u"x"_s}, {u"NUM"_s, 3},
                        {u"BIG"_s, QString(32769, u'x')}, {u"OK_BIG"_s, QString(32768, u'x')}};
        QStringList dropped;
        const QJsonObject out = Settings::sanitize(QJsonObject{{u"env"_s, env}}, Layer::Global, &dropped);
        const QJsonObject clean = out.value(u"env"_s).toObject();
        QCOMPARE(clean.keys(), (QStringList{u"GOOD"_s, u"OK_BIG"_s, u"UNSET_ME"_s}));
        QVERIFY(clean.value(u"UNSET_ME"_s).isNull());
        dropped.sort();
        QCOMPARE(dropped, (QStringList{u"env.1BAD"_s, u"env.BIG"_s, u"env.NUM"_s, u"env.SLB_RUN"_s}));

        QJsonObject many;
        for (int i = 0; i < 257; ++i) {
            many.insert(u"V%1"_s.arg(i), u"x"_s);
        }
        dropped.clear();
        QVERIFY(!Settings::sanitize(QJsonObject{{u"env"_s, many}}, Layer::Item, &dropped).contains(u"env"_s));
        QCOMPARE(dropped, QStringList{u"env"_s});
    }

    void sanitizeStringLists()
    {
        QJsonArray big;
        for (int i = 0; i < 257; ++i) {
            big.append(u"a"_s);
        }
        QVERIFY(!Settings::sanitize(QJsonObject{{u"args"_s, big}}, Layer::Item).contains(u"args"_s));
        QVERIFY(!Settings::sanitize(QJsonObject{{u"args"_s, QJsonArray{QString(4097, u'a')}}}, Layer::Item).contains(u"args"_s));
        QVERIFY(Settings::sanitize(QJsonObject{{u"args"_s, QJsonArray{QString(4096, u'a')}}}, Layer::Item).contains(u"args"_s));
        QVERIFY(!Settings::sanitize(QJsonObject{{u"customCommand"_s, QString(4097, u'a')}}, Layer::Item).contains(u"customCommand"_s));
    }

    // ---- layers ------------------------------------------------------------------------------
    void mergeOrderAndPresence()
    {
        const ItemInfo info = script(u"/home/alice/bin/a.sh"_s);
        Settings::Layers l;
        l.global = {{u"notify"_s, u"always"_s}, {u"nice"_s, 1}, {u"confirmBeforeRun"_s, true}};
        l.preset = {{u"nice"_s, 2}, {u"args"_s, QJsonArray{u"p"_s}}};
        l.sidecar = {{u"nice"_s, 3}, {u"args"_s, QJsonArray{u"s1"_s, u"s2"_s}}};
        l.item = {{u"nice"_s, 4}, {u"confirmBeforeRun"_s, false}};
        l.adhoc = {{u"runMode"_s, u"detached"_s}};
        const EffectiveSettings e = Settings::resolve(l, info, fakeTools());
        QCOMPARE(e.nice, 4);
        QCOMPARE(e.notify, u"always"_s);
        QCOMPARE(e.confirmBeforeRun, false); // presence, not value, decides
        QCOMPARE(e.args, (QStringList{u"s1"_s, u"s2"_s})); // lists replace
        QCOMPARE(e.runMode, u"detached"_s);
        QCOMPARE(e.runModeConfigured, u"detached"_s);
        // fields that may not be set ad hoc are dropped
        l.adhoc = {{u"nice"_s, 9}, {u"args"_s, QJsonArray{u"x"_s}}};
        QCOMPARE(Settings::resolve(l, info, fakeTools()).nice, 4);
    }

    void envPerVariable()
    {
        Settings::Layers l;
        l.global = {{u"env"_s, QJsonObject{{u"A"_s, u"g"_s}, {u"B"_s, u"g"_s}, {u"LANG"_s, u"de"_s}}}};
        l.preset = {{u"env"_s, QJsonObject{{u"B"_s, u"p"_s}}}};
        l.sidecar = {{u"env"_s, QJsonObject{{u"C"_s, u"s"_s}}}};
        l.item = {{u"env"_s, QJsonObject{{u"LANG"_s, QJsonValue::Null}, {u"D"_s, u"i"_s}}}};
        const EffectiveSettings e = Settings::resolve(l, script(u"/home/alice/a.sh"_s), fakeTools());
        QCOMPARE(e.env.value(u"A"_s), std::optional<QString>(u"g"_s));
        QCOMPARE(e.env.value(u"B"_s), std::optional<QString>(u"p"_s));
        QCOMPARE(e.env.value(u"C"_s), std::optional<QString>(u"s"_s));
        QCOMPARE(e.env.value(u"D"_s), std::optional<QString>(u"i"_s));
        QVERIFY(e.env.contains(u"LANG"_s));
        QVERIFY(!e.env.value(u"LANG"_s).has_value()); // null unsets
        QCOMPARE(Settings::mergeLayers({QJsonObject{{u"env"_s, QJsonObject{{u"X"_s, u"1"_s}}}}, QJsonObject{{u"env"_s, QJsonObject{{u"Y"_s, u"2"_s}}}}})
                     .value(u"env"_s)
                     .toObject()
                     .keys(),
                 (QStringList{u"X"_s, u"Y"_s}));
    }

    void fourObjectFormEqualsLayers()
    {
        const ItemInfo info = script(u"/home/alice/a.sh"_s);
        const QJsonObject g{{u"nice"_s, 3}}, p{{u"args"_s, QJsonArray{u"a"_s}}}, i{{u"notify"_s, u"never"_s}}, a{{u"runMode"_s, u"headless"_s}};
        QCOMPARE(Settings::toJson(Settings::resolve(g, p, i, a, info, fakeTools())),
                 Settings::toJson(Settings::resolve(Settings::Layers{g, p, {}, i, a}, info, fakeTools())));
        // inherited() ignores item and adhoc
        const EffectiveSettings inh = Settings::inherited(Settings::Layers{g, p, {}, i, a}, info, fakeTools());
        QCOMPARE(inh.notify, u"failure"_s);
        QCOMPARE(inh.nice, 3);
        QCOMPARE(Settings::toJson(Settings::inherited(g, p, info, fakeTools())), Settings::toJson(inh));
    }

    void sidecarNeverGrantsRoot()
    {
        // a hostile sidecar layer cannot set the four root fields.
        Settings::Layers l;
        l.sidecar = {{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo"_s}, {u"rootDisplay"_s, true}, {u"allowDangerousEnv"_s, true}};
        const EffectiveSettings e = Settings::resolve(l, script(u"/home/alice/a.sh"_s), fakeTools());
        QVERIFY(!e.runAsRoot);
        QCOMPARE(e.elevationMethod, u"pkexec"_s);
        QVERIFY(!e.rootDisplay);
        QVERIFY(!e.allowDangerousEnv);
        const QHash<QString, Layer> prov = Settings::provenance(l);
        QVERIFY(prov.isEmpty());
        // nor can a preset or the global layer (root is per item)
        l.sidecar = {};
        l.global = {{u"runAsRoot"_s, true}};
        l.preset = {{u"runAsRoot"_s, true}, {u"rootDisplay"_s, true}};
        QVERIFY(!Settings::resolve(l, script(u"/home/alice/a.sh"_s), fakeTools()).runAsRoot);
    }

    void provenance()
    {
        Settings::Layers l;
        l.global = {{u"nice"_s, 1}, {u"env"_s, QJsonObject{{u"A"_s, u"1"_s}}}};
        l.preset = {{u"nice"_s, 2}};
        l.sidecar = {{u"args"_s, QJsonArray{}}, {u"env"_s, QJsonObject{{u"B"_s, u"1"_s}}}};
        l.item = {{u"notify"_s, u"always"_s}, {u"runAsRoot"_s, true}};
        l.adhoc = {{u"runMode"_s, u"terminal"_s}, {u"nice"_s, 7}};
        const QHash<QString, Layer> p = Settings::provenance(l);
        QCOMPARE(p.value(u"nice"_s), Layer::Preset); // adhoc nice is not allowed and does not count
        QCOMPARE(p.value(u"args"_s), Layer::Sidecar);
        QCOMPARE(p.value(u"notify"_s), Layer::Item);
        QCOMPARE(p.value(u"runAsRoot"_s), Layer::Item);
        QCOMPARE(p.value(u"runMode"_s), Layer::Adhoc);
        QCOMPARE(p.value(u"env.A"_s), Layer::Global);
        QCOMPARE(p.value(u"env.B"_s), Layer::Sidecar);
        QCOMPARE(p.value(u"env"_s), Layer::Sidecar);
        QVERIFY(!p.contains(u"terminalApp"_s)); // absent = Builtin
    }

    // ---- auto rules --------------------------------------------------------------------------
    void autoRunMode()
    {
        ItemInfo info = item(u"/home/alice/Apps/x.AppImage"_s, Kind::AppImage);
        info.hints.defaultMode = u"detached"_s;
        QCOMPARE(resolveItem({}, info).runMode, u"detached"_s);
        info.hints.defaultMode.clear();
        QCOMPARE(resolveItem({}, info).runMode, u"terminal"_s);
        ItemInfo chain;
        chain.key = u"chain:0011aabb"_s;
        chain.kind = Kind::Chain;
        QCOMPARE(resolveItem({}, chain).runMode, u"detached"_s);
        chain.hints.defaultMode = u"terminal"_s; // the chain's window "terminal"
        QCOMPARE(resolveItem({}, chain).runMode, u"terminal"_s);
        QCOMPARE(resolveItem({{u"runMode"_s, u"service"_s}}, info).runMode, u"service"_s);
    }

    void autoLogOutput()
    {
        const ItemInfo info = script(u"/home/alice/a.sh"_s);
        QCOMPARE(resolveItem({{u"runMode"_s, u"terminal"_s}}, info).logOutput, u"none"_s);
        QCOMPARE(resolveItem({{u"runMode"_s, u"service"_s}}, info).logOutput, u"journal"_s);
        QCOMPARE(resolveItem({{u"runMode"_s, u"detached"_s}}, info).logOutput, u"file"_s);
        QCOMPARE(resolveItem({{u"runMode"_s, u"headless"_s}}, info).logOutput, u"file"_s);
        QVERIFY(resolveItem({{u"runMode"_s, u"detached"_s}}, info).notes.isEmpty());
        // N13: root never uses the journal
        const EffectiveSettings root = resolveItem({{u"runMode"_s, u"service"_s}, {u"runAsRoot"_s, true}}, info);
        QCOMPARE(root.logOutput, u"file"_s);
        QVERIFY(root.notes.contains(u"N13"_s));
        // N01: terminal + an explicit log choice
        const EffectiveSettings term = resolveItem({{u"runMode"_s, u"terminal"_s}, {u"logOutput"_s, u"file"_s}}, info);
        QCOMPARE(term.logOutput, u"none"_s);
        QCOMPARE(term.logOutputConfigured, u"file"_s);
        QVERIFY(term.notes.contains(u"N01"_s));
        QVERIFY(!resolveItem({{u"runMode"_s, u"terminal"_s}}, info).notes.contains(u"N01"_s));
    }

    void autoRunner_data()
    {
        QTest::addColumn<int>("kind");
        QTest::addColumn<bool>("executable");
        QTest::addColumn<QString>("expected");
        QTest::newRow("elf") << int(Kind::Elf) << true << "direct";
        QTest::newRow("appimage") << int(Kind::AppImage) << true << "direct";
        QTest::newRow("shell +x shebang") << int(Kind::Shell) << true << "direct";
        QTest::newRow("shell -x") << int(Kind::Shell) << false << "interpreter";
        QTest::newRow("jar") << int(Kind::Jar) << true << "java";
        QTest::newRow("desktop") << int(Kind::Desktop) << true << "desktop";
        QTest::newRow("flatpakref") << int(Kind::FlatpakRef) << true << "flatpak";
        QTest::newRow("flatpak bundle") << int(Kind::FlatpakBundle) << true << "flatpak";
        QTest::newRow("chain") << int(Kind::Chain) << true << "chain";
        QTest::newRow("unknown") << int(Kind::Unknown) << true << "interpreter";
    }

    void autoRunner()
    {
        QFETCH(int, kind);
        QFETCH(bool, executable);
        QFETCH(QString, expected);
        ItemInfo info = script(u"/home/alice/a.sh"_s, executable);
        info.kind = Kind(kind);
        QCOMPARE(resolveItem({}, info).runner, expected);
        QCOMPARE(resolveItem({}, info).runnerConfigured, u"auto"_s);
    }

    void scriptRunnerDetails()
    {
        ItemInfo info = script(u"/home/alice/a.sh"_s);
        // own interpreter → interpreter run
        QCOMPARE(resolveItem({{u"interpreter"_s, u"zsh"_s}}, info).runner, u"interpreter"_s);
        // broken shebang
        info.hints.shebangProblem = u"crlf"_s;
        QCOMPARE(resolveItem({}, info).runner, u"interpreter"_s);
        // no shebang at all
        info.hints.shebangProblem.clear();
        info.hints.interpreter.clear();
        QCOMPARE(resolveItem({}, info).runner, u"interpreter"_s);
        // a value the kind does not allow is coerced back to auto
        info = script(u"/home/alice/a.sh"_s, false);
        QCOMPARE(resolveItem({{u"runner"_s, u"direct"_s}}, info).runner, u"interpreter"_s);
        QCOMPARE(resolveItem({{u"runner"_s, u"custom"_s}, {u"customCommand"_s, u"x {file}"_s}}, info).runner, u"custom"_s);
        ItemInfo elf = item(u"/home/alice/bin/tool"_s, Kind::Elf);
        QCOMPARE(resolveItem({{u"runner"_s, u"wine"_s}}, elf).runner, u"direct"_s);
        QCOMPARE(resolveItem({{u"runner"_s, u"wine"_s}}, elf).runnerConfigured, u"wine"_s);
    }

    void directRunWouldIgnoreASetting()
    {
        // interpreterArgs and a chosen venv reach an executable script only through its interpreter
        ItemInfo py = script(u"/home/alice/p/run.py"_s, true, u"/usr/bin/python3"_s, u"python3"_s);
        py.kind = Kind::Script;
        QCOMPARE(resolveItem({}, py).runner, u"direct"_s);
        QCOMPARE(resolveItem({{u"interpreterArgs"_s, QJsonArray{u"-u"_s}}}, py).runner, u"interpreter"_s);
        QCOMPARE(resolveItem({{u"interpreterArgs"_s, QJsonArray{u"-x"_s}}}, script(u"/home/alice/a.sh"_s)).runner, u"interpreter"_s);
        QCOMPARE(resolveItem({{u"interpreterArgs"_s, QJsonArray{u"-u"_s}}, {u"runner"_s, u"direct"_s}}, py).runner, u"direct"_s); // the user's word
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"/opt/venv"_s}}, py).runner, u"interpreter"_s);
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"/opt/venv"_s}, {u"runAsRoot"_s, true}}, py).runner, u"interpreter"_s);
        // a venv that was only found changes nothing
        py.hints.venvPath = u"/home/alice/p/.venv"_s;
        QCOMPARE(resolveItem({}, py).runner, u"direct"_s);
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"none"_s}}, py).runner, u"direct"_s);
        // the first line names the chosen venv's own python
        py.hints.interpreter = u"/opt/venv/bin/python3"_s;
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"/opt/venv/"_s}}, py).runner, u"direct"_s);
        // env finds the venv's python in PATH, but root runs get no such PATH
        py.hints.interpreter = u"/usr/bin/env"_s;
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"/opt/venv"_s}}, py).runner, u"direct"_s);
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"/opt/venv"_s}, {u"runAsRoot"_s, true}}, py).runner, u"interpreter"_s);
        // no python, no venv
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"/opt/venv"_s}}, script(u"/home/alice/a.sh"_s)).runner, u"direct"_s);
    }

    /// resolve() with the row of `extensions` (a fileKinds.extensions object) and shNoShebang.
    static EffectiveSettings withRows(const QJsonObject &extensions, const QJsonObject &itemLayer, const ItemInfo &info, const ToolSnapshot &tools = fakeTools(),
                                      const QString &sh = u"bash"_s)
    {
        Settings::Layers l = onlyItem(itemLayer);
        l.extension = Settings::extensionRow(info, Settings::kindConfigFrom({{u"extensions"_s, extensions}, {u"shNoShebang"_s, sh}}), tools);
        return Settings::resolve(l, info, tools);
    }

    void extensionRowOfWindowsPrograms()
    {
        ItemInfo exe = item(u"/home/alice/Games/setup.exe"_s, Kind::Exe);
        exe.hints.extension = u"exe"_s;
        const ToolSnapshot t = fakeTools(); // umu and wine
        QCOMPARE(withRows({}, {}, exe, t).runner, u"umu"_s);
        const QJsonObject wine{{u"exe"_s, QJsonObject{{u"runner"_s, u"wine"_s}}}};
        const EffectiveSettings e = withRows(wine, {}, exe, t);
        QCOMPARE(e.runner, u"wine"_s);
        QCOMPARE(e.runnerConfigured, u"auto"_s);
        QCOMPARE(e.wineBinary, u"/usr/bin/wine"_s); // binary and prefix follow the row's runner
        QCOMPARE(e.winePrefix, u"/home/alice/.wine"_s);
        QVERIFY(e.protonPath.isEmpty());
        // the item's own choice wins; another extension keeps its own row; no extension is .exe
        QCOMPARE(withRows(wine, {{u"runner"_s, u"umu"_s}}, exe, t).runner, u"umu"_s);
        ItemInfo msi = exe;
        msi.hints.extension = u"msi"_s;
        QCOMPARE(withRows(wine, {}, msi, t).runner, u"umu"_s);
        ItemInfo bare = exe;
        bare.hints.extension.clear();
        QCOMPARE(withRows(wine, {}, bare, t).runner, u"wine"_s);
        // a row changed in another field only
        QCOMPARE(withRows({{u"exe"_s, QJsonObject{{u"mode"_s, u"terminal"_s}}}}, {}, exe, t).runner, u"umu"_s);
        // a command of the user's own, also for Java programs
        const EffectiveSettings custom = withRows({{u"exe"_s, QJsonObject{{u"runner"_s, u"custom"_s}, {u"program"_s, u"bottles {file}"_s}}}}, {}, exe, t);
        QCOMPARE(custom.runner, u"custom"_s);
        QCOMPARE(custom.customCommand, u"bottles {file}"_s);
        ItemInfo jar = item(u"/home/alice/a.jar"_s, Kind::Jar);
        jar.hints.extension = u"jar"_s;
        const QJsonObject jarRow{{u"jar"_s, QJsonObject{{u"runner"_s, u"custom"_s}, {u"program"_s, u"java -Xmx2g -jar {file}"_s}}}};
        QCOMPARE(withRows(jarRow, {}, jar, t).customCommand, u"java -Xmx2g -jar {file}"_s);
        QCOMPARE(withRows(jarRow, {}, jar, t).runner, u"custom"_s);
        QCOMPARE(withRows(jarRow, {{u"runner"_s, u"java"_s}}, jar, t).runner, u"java"_s);
        // the row belongs to its kind: a script named .exe is none of its business
        QCOMPARE(withRows(wine, {}, [&exe] { ItemInfo s = exe; s.kind = Kind::Script; return s; }(), t).runner, u"interpreter"_s);
    }

    void extensionRowOfScripts()
    {
        ItemInfo foo = script(u"/home/alice/x.foo"_s, true, QString(), QString());
        const QJsonObject custom{{u"foo"_s, QJsonObject{{u"runner"_s, u"custom"_s}, {u"program"_s, u"my-runner --option {file}"_s}}}};
        EffectiveSettings e = withRows(custom, {}, foo);
        QCOMPARE(e.runner, u"custom"_s);
        QCOMPARE(e.customCommand, u"my-runner --option {file}"_s);
        QVERIFY(e.interpreter.isEmpty());
        QVERIFY(!hasProblem(Settings::validity(e, foo, fakeTools()), u"E13"_s));
        // an interpreter of the item, or its first line, wins
        QCOMPARE(withRows(custom, {{u"interpreter"_s, u"sh"_s}}, foo).runner, u"interpreter"_s);
        QCOMPARE(withRows(custom, {}, script(u"/home/alice/x.foo"_s)).runner, u"direct"_s);
        // interpreter rows: program and arguments, each below the item's own
        const QJsonObject row{{u"foo"_s, QJsonObject{{u"runner"_s, u"interpreter"_s}, {u"program"_s, u"foosh"_s}, {u"args"_s, QJsonArray{u"-e"_s}}}}};
        e = withRows(row, {}, foo);
        QCOMPARE(e.runner, u"interpreter"_s);
        QCOMPARE(e.interpreter, u"foosh"_s);
        QCOMPARE(e.interpreterArgs, QStringList{u"-e"_s});
        QCOMPARE(withRows(row, {{u"interpreterArgs"_s, QJsonArray{u"-x"_s}}}, foo).interpreterArgs, QStringList{u"-x"_s});
        // the layers an item inherits show the row, too
        Settings::Layers l;
        l.extension = Settings::extensionRow(foo, Settings::kindConfigFrom({{u"extensions"_s, custom}}), fakeTools());
        QCOMPARE(Settings::inherited(l, foo, fakeTools()).runner, u"custom"_s);
    }

    void shellOfFilesThatNameNone()
    {
        const ItemInfo sh = script(u"/home/alice/a.sh"_s, true, QString(), QString());
        ToolSnapshot t = fakeTools();
        // default: ProgramResolver's rule, so nothing is set (and no approval changes)
        QCOMPARE(withRows({}, {}, sh, t).interpreter, QString());
        QCOMPARE(withRows({}, {}, sh, t, u"sh"_s).interpreter, u"sh"_s);
        // another change of the row keeps the chosen shell
        const QJsonObject mode{{u"sh"_s, QJsonObject{{u"mode"_s, u"detached"_s}, {u"args"_s, QJsonArray{u"-e"_s}}}}};
        QCOMPARE(withRows(mode, {}, sh, t).interpreter, u"bash"_s);
        QCOMPARE(withRows(mode, {}, sh, t).interpreterArgs, QStringList{u"-e"_s});
        QCOMPARE(withRows(mode, {}, sh, t, u"sh"_s).interpreter, u"sh"_s);
        // a program of the row's own wins over the option
        QCOMPARE(withRows({{u"sh"_s, QJsonObject{{u"program"_s, u"dash"_s}}}}, {}, sh, t).interpreter, u"dash"_s);
        QCOMPARE(withRows({{u"sh"_s, QJsonObject{{u"program"_s, u"bash"_s}}}}, {}, sh, t, u"sh"_s).interpreter, u"bash"_s);
        // a first line decides alone
        QCOMPARE(withRows({}, {}, script(u"/home/alice/a.sh"_s), t, u"sh"_s).interpreter, QString());
        t.bash.clear();
        QCOMPARE(withRows(mode, {}, sh, t).interpreter, u"sh"_s);
    }

    void exeRunnerOrder()
    {
        ItemInfo exe = item(u"/home/alice/Games/setup.exe"_s, Kind::Exe);
        exe.hints.extension = u"exe"_s;
        ToolSnapshot t = fakeTools();
        QCOMPARE(resolveItem({}, exe, t).runner, u"umu"_s);
        t.umuRun.clear();
        QCOMPARE(resolveItem({}, exe, t).runner, u"wine"_s);
        t.wine.clear();
        QCOMPARE(resolveItem({}, exe, t).runner, u"wine"_s); // a wine entry of wineRunners
        t.wineRunners = {WineRunnerInfo{u"proton:Proton 8.0"_s, u"proton"_s, u"Proton 8.0"_s, u"/s/Proton 8.0"_s, u"8.0-5"_s},
                         WineRunnerInfo{u"proton:Proton 10.0"_s, u"proton"_s, u"Proton 10.0"_s, u"/s/Proton 10.0"_s, u"10.0-1"_s},
                         WineRunnerInfo{u"proton:Proton 9.0"_s, u"proton"_s, u"Proton 9.0"_s, u"/s/Proton 9.0"_s, u"9.0-4"_s}};
        const EffectiveSettings proton = resolveItem({}, exe, t);
        QCOMPARE(proton.runner, u"proton"_s);
        QCOMPARE(proton.protonPath, u"/s/Proton 10.0"_s); // natural order: 10 > 9 > 8
        t.wineRunners.clear();
        const EffectiveSettings none = resolveItem({}, exe, t);
        QCOMPARE(none.runner, u"wine"_s);
        QVERIFY(none.wineBinary.isEmpty());
        QVERIFY(hasProblem(Settings::validity(none, exe, t), u"E05"_s)); // runner missing
    }

    void workingDir()
    {
        const ItemInfo info = script(u"/home/alice/bin/sub/a.sh"_s);
        QCOMPARE(resolveItem({}, info).workingDir, u"/home/alice/bin/sub"_s);
        QCOMPARE(resolveItem({}, info).workingDirConfigured, QString());
        QCOMPARE(resolveItem({{u"workingDir"_s, u"~"_s}}, info).workingDir, u"/home/alice"_s);
        QCOMPARE(resolveItem({{u"workingDir"_s, u"/tmp//x/../y"_s}}, info).workingDir, u"/tmp/y"_s);
        for (Kind k : {Kind::Desktop, Kind::FlatpakRef, Kind::FlatpakBundle, Kind::Chain}) {
            ItemInfo other = info;
            other.kind = k;
            QCOMPARE(resolveItem({}, other).workingDir, u"/home/alice"_s);
        }
    }

    void pythonVenv()
    {
        ItemInfo py = script(u"/home/alice/p/run.py"_s, true, u"/usr/bin/env"_s, u"python3"_s);
        py.kind = Kind::Script;
        py.hints.venvPath = u"/home/alice/p/.venv"_s;
        QCOMPARE(resolveItem({}, py).pythonVenv, u"/home/alice/p/.venv"_s);
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"none"_s}}, py).pythonVenv, QString());
        QCOMPARE(resolveItem({{u"pythonVenv"_s, u"/opt/venv"_s}}, py).pythonVenv, u"/opt/venv"_s);
        ItemInfo sh = script(u"/home/alice/p/run.sh"_s);
        sh.hints.venvPath = u"/home/alice/p/.venv"_s;
        QCOMPARE(resolveItem({}, sh).pythonVenv, QString());
        // own interpreter python3.13 normalises to python3
        QCOMPARE(resolveItem({{u"interpreter"_s, u"python3.13"_s}}, sh).pythonVenv, u"/home/alice/p/.venv"_s);
    }

    void pythonVenvNeedsPyvenvCfg()
    {
        // an absolute venv path must contain pyvenv.cfg, else problem (E05, Block)
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString good = dir.path() + u"/good"_s;
        const QString bad = dir.path() + u"/bad"_s;
        QVERIFY(QDir().mkpath(good + u"/bin"_s) && QDir().mkpath(bad + u"/bin"_s));
        QFile cfg(good + u"/pyvenv.cfg"_s);
        QVERIFY(cfg.open(QIODevice::WriteOnly) && cfg.write("home = /usr/bin\n") > 0);
        cfg.close();
        const ToolSnapshot t = fakeTools();
        ItemInfo py = script(u"/home/alice/p/run.py"_s, true, u"/usr/bin/env"_s, u"python3"_s);
        py.kind = Kind::Script;

        // the venv's E05 (argument <venv>/bin/python), or a Finding with an empty code
        auto venvFinding = [&t](const EffectiveSettings &eff, const ItemInfo &info) {
            const Validity v = Settings::validity(eff, info, t);
            for (const Finding &f : v.problems) {
                if (f.code == QLatin1String("E05") && f.args.value(0).endsWith(u"/bin/python"_s)) {
                    return f;
                }
            }
            return Finding{};
        };
        auto venvProblem = [&venvFinding](const EffectiveSettings &eff, const ItemInfo &info) {
            return !venvFinding(eff, info).code.isEmpty();
        };
        QVERIFY(!venvProblem(resolveItem({{u"pythonVenv"_s, good}}, py, t), py));
        const EffectiveSettings badEff = resolveItem({{u"pythonVenv"_s, bad}}, py, t);
        QCOMPARE(badEff.pythonVenv, bad); // resolve keeps the path; validity reports it
        const Finding f = venvFinding(badEff, py);
        QCOMPARE(f.code, u"E05"_s);
        QCOMPARE(f.severity, Severity::Block);
        QCOMPARE(f.args, (QStringList{bad + u"/bin/python"_s, QString()}));
        QVERIFY(venvProblem(resolveItem({{u"pythonVenv"_s, dir.path() + u"/missing"_s}}, py, t), py));
        // through the interpreter runner as well
        QVERIFY(venvProblem(resolveItem({{u"pythonVenv"_s, bad}, {u"runner"_s, u"interpreter"_s}}, py, t), py));
        // the auto value (a detected venv that lost its pyvenv.cfg) is checked the same way
        ItemInfo detected = py;
        detected.hints.venvPath = bad;
        QVERIFY(venvProblem(resolveItem({}, detected, t), detected));
        detected.hints.venvPath = good;
        QVERIFY(!venvProblem(resolveItem({}, detected, t), detected));
        // "none" and items the venv does not apply to: no problem
        QVERIFY(!venvProblem(resolveItem({{u"pythonVenv"_s, u"none"_s}}, py, t), py));
        const ItemInfo sh = script(u"/home/alice/p/run.sh"_s);
        QVERIFY(!venvProblem(resolveItem({{u"pythonVenv"_s, bad}}, sh, t), sh));
        ItemInfo exe = item(u"/home/alice/Games/a.exe"_s, Kind::Exe);
        QVERIFY(!venvProblem(resolveItem({{u"pythonVenv"_s, bad}}, exe, t), exe));
    }

    void winePrefixAndBinaries()
    {
        ItemInfo exe = item(u"/home/alice/Games/a.exe"_s, Kind::Exe);
        ToolSnapshot t = fakeTools();
        QCOMPARE(resolveItem({{u"runner"_s, u"wine"_s}}, exe, t).winePrefix, u"/home/alice/.wine"_s);
        QCOMPARE(resolveItem({{u"runner"_s, u"wine"_s}}, exe, t).wineBinary, u"/usr/bin/wine"_s);
        QCOMPARE(resolveItem({{u"runner"_s, u"umu"_s}}, exe, t).winePrefix, u"/home/alice/Games/umu/umu-default"_s);
        QVERIFY(resolveItem({{u"runner"_s, u"proton"_s}}, exe, t).winePrefix.endsWith(u"/superlaunchbox/prefixes/proton-default"_s));
        exe.hints.winePrefix = u"/home/alice/pfx"_s;
        QCOMPARE(resolveItem({{u"runner"_s, u"wine"_s}}, exe, t).winePrefix, u"/home/alice/pfx"_s);
        QCOMPARE(resolveItem({{u"runner"_s, u"wine"_s}, {u"winePrefix"_s, u"/x"_s}}, exe, t).winePrefix, u"/x"_s);
        // runner-specific values stay empty for other runners
        const EffectiveSettings sh = resolveItem({}, script(u"/home/alice/a.sh"_s), t);
        QVERIFY(sh.winePrefix.isEmpty() && sh.wineBinary.isEmpty() && sh.javaBinary.isEmpty() && sh.protonPath.isEmpty());

        ItemInfo jar = item(u"/home/alice/a.jar"_s, Kind::Jar);
        t.javas = {JavaInfo{u"/jvm/headless/bin/java"_s, u"/jvm/headless"_s, false}, JavaInfo{u"/jvm/full/bin/java"_s, u"/jvm/full"_s, true}};
        QCOMPARE(resolveItem({}, jar, t).javaBinary, u"/jvm/full/bin/java"_s);
        t.javas = {JavaInfo{u"/jvm/headless/bin/java"_s, u"/jvm/headless"_s, false}};
        QCOMPARE(resolveItem({}, jar, t).javaBinary, u"/jvm/headless/bin/java"_s);
        t.javas.clear();
        QVERIFY(hasProblem(Settings::validity(resolveItem({}, jar, t), jar, t), u"E05"_s));

        // root: no runner binary is filled in (ProgramResolver uses tools.rootPath); a configured path
        // stays; "missing" (E05) only when ToolProbe found no runtime at all
        t.javas = {JavaInfo{u"/jvm/full/bin/java"_s, u"/jvm/full"_s, true}};
        const EffectiveSettings rootJar = resolveItem({{u"runAsRoot"_s, true}}, jar, t);
        QCOMPARE(rootJar.runner, u"java"_s);
        QVERIFY(rootJar.javaBinary.isEmpty());
        QVERIFY(!hasProblem(Settings::validity(rootJar, jar, t), u"E05"_s));
        QCOMPARE(resolveItem({{u"runAsRoot"_s, true}, {u"javaBinary"_s, u"/opt/jdk/bin/java"_s}}, jar, t).javaBinary, u"/opt/jdk/bin/java"_s);
        t.javas.clear();
        QVERIFY(hasProblem(Settings::validity(resolveItem({{u"runAsRoot"_s, true}}, jar, t), jar, t), u"E05"_s));
        t = fakeTools();
        const EffectiveSettings rootWine = resolveItem({{u"runAsRoot"_s, true}, {u"runner"_s, u"wine"_s}}, exe, t);
        QVERIFY(rootWine.wineBinary.isEmpty() && rootWine.protonPath.isEmpty());
        const Validity rootWineV = Settings::validity(rootWine, exe, t);
        QVERIFY(hasProblem(rootWineV, u"E11"_s)); // blocked as root, not reported as "wine missing"
        QVERIFY(!hasProblem(rootWineV, u"E05"_s));
    }

    void appImageMode()
    {
        ItemInfo app = item(u"/home/alice/A.AppImage"_s, Kind::AppImage);
        app.hints.appImageRuntime = u"static"_s;
        ToolSnapshot t = fakeTools();
        QCOMPARE(resolveItem({}, app, t).appImageMode, u"fuse"_s);
        QCOMPARE(resolveItem({{u"runAsRoot"_s, true}}, app, t).appImageMode, u"extract"_s);
        t.fusermount = false;
        QCOMPARE(resolveItem({}, app, t).appImageMode, u"extract"_s);
        t.fusermount = true;
        app.hints.appImageRuntime = u"dynamic"_s;
        app.hints.appImageNeedsLibfuse2 = true;
        t.libfuse2 = false;
        QCOMPARE(resolveItem({}, app, t).appImageMode, u"extract"_s);
        QCOMPARE(resolveItem({{u"appImageMode"_s, u"fuse"_s}}, app, t).appImageMode, u"fuse"_s); // explicit wins (S24 elsewhere)
    }

    void autoValuesStay()
    {
        const EffectiveSettings e = resolveItem({}, script(u"/home/alice/a.sh"_s));
        QCOMPARE(e.terminalApp, u"default"_s); // resolved by Terminals::argv
        QCOMPARE(e.unbufferedOutput, u"auto"_s); // interpreted by EnvBuilder
    }

    // ---- coercions applied by the resolver ---------------------------------------------------
    void coercionElevation()
    {
        const ItemInfo info = script(u"/home/alice/a.sh"_s);
        ToolSnapshot t = fakeTools();
        // N02: sudo needs a terminal; the global default is the first substitute
        EffectiveSettings e = Settings::resolve(Settings::Layers{{{u"elevationMethod"_s, u"run0"_s}}, {}, {},
                                                                 {{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo"_s}, {u"runMode"_s, u"detached"_s}}, {}},
                                                info, t);
        QCOMPARE(e.elevationMethod, u"run0"_s);
        QVERIFY(e.notes.contains(u"N02"_s));
        // sudo in a terminal stays
        e = resolveItem({{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo"_s}, {u"runMode"_s, u"terminal"_s}}, info, t);
        QCOMPARE(e.elevationMethod, u"sudo"_s);
        QVERIFY(!e.notes.contains(u"N02"_s));
        // N03: an inherited unavailable method is substituted
        t.pkexecSetuid = false;
        e = Settings::resolve(Settings::Layers{{{u"elevationMethod"_s, u"pkexec"_s}}, {}, {}, {{u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}}, {}}, info, t);
        QCOMPARE(e.elevationMethod, u"run0"_s);
        QVERIFY(e.notes.contains(u"N03"_s));
        // own unavailable method is kept and shown as a problem with its reason (S29)
        e = resolveItem({{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"pkexec"_s}, {u"runMode"_s, u"detached"_s}}, info, t);
        QCOMPARE(e.elevationMethod, u"pkexec"_s);
        QVERIFY(!e.notes.contains(u"N03"_s));
        Validity v = Settings::validity(e, info, t);
        QVERIFY(hasProblem(v, u"S29"_s));
        QVERIFY(hasDisabled(v, u"elevationMethod"_s, u"pkexec"_s, u"S29"_s));
        // sudo in the background without a substitute: sudo stays, validity blocks with E10
        {
            ToolSnapshot only = fakeTools();
            only.pkexec.clear();
            only.run0.clear();
            only.kdesu.clear();
            const EffectiveSettings bg = resolveItem({{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo"_s}, {u"runMode"_s, u"detached"_s}}, info, only);
            QCOMPARE(bg.elevationMethod, u"sudo"_s);
            QCOMPARE(bg.runMode, u"detached"_s);
            QVERIFY(!bg.notes.contains(u"N02"_s));
            const Validity bgV = Settings::validity(bg, info, only);
            QVERIFY(hasProblem(bgV, u"E10"_s));
            for (const Finding &f : bgV.problems) {
                if (f.code == QLatin1String("E10")) {
                    QCOMPARE(f.severity, Severity::Block);
                    QCOMPARE(f.args, QStringList{u"S20"_s}); // pkexec, the first method in the order of substitutes
                }
            }
            // the same item in a terminal is fine
            const EffectiveSettings term = resolveItem({{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo"_s}, {u"runMode"_s, u"terminal"_s}}, info, only);
            QVERIFY(Settings::validity(term, info, only).problems.isEmpty());
            // and with a substitute there is no problem
            const EffectiveSettings sub = resolveItem({{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo"_s}, {u"runMode"_s, u"detached"_s}}, info);
            QVERIFY(!hasProblem(Settings::validity(sub, info, fakeTools()), u"E10"_s));
        }
        // nothing available at all → E10
        t.run0.clear();
        t.kdesu.clear();
        t.sudo.clear();
        v = Settings::validity(resolveItem({{u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}}, info, t), info, t);
        QVERIFY(hasProblem(v, u"E10"_s));
        // N20: kdesu in a terminal
        e = resolveItem({{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"kdesu"_s}, {u"runMode"_s, u"terminal"_s}}, info);
        QVERIFY(e.notes.contains(u"N20"_s));
        // no elevation coercion for user runs
        QVERIFY(resolveItem({{u"elevationMethod"_s, u"sudo"_s}, {u"runMode"_s, u"detached"_s}}, info).notes.isEmpty());
    }

    // S12: the item's variables that a root run leaves out are listed, for the environment editor.
    void validityDroppedVariables()
    {
        const ItemInfo info = script(u"/home/alice/a.sh"_s);
        const QJsonObject env{{u"LD_PRELOAD"_s, u"/x.so"_s}, {u"PATH"_s, u"/bin"_s}, {u"FOO"_s, u"1"_s}, {u"LD_AUDIT"_s, QJsonValue::Null}};
        const auto names = [&](const QJsonObject &item) {
            QStringList out;
            for (const DisabledOption &o : Settings::validity(resolveItem(item, info), info, fakeTools()).disabled) {
                if (o.field == u"env"_s) {
                    out << o.value;
                    if (o.reason != u"S12"_s) {
                        out << o.reason;
                    }
                }
            }
            return out;
        };
        QCOMPARE(names({{u"env"_s, env}}), QStringList());
        QCOMPARE(names({{u"env"_s, env}, {u"runAsRoot"_s, true}}), (QStringList{u"LD_PRELOAD"_s, u"PATH"_s}));
        // "Pass every environment variable": only the fixed names are still left out
        QCOMPARE(names({{u"env"_s, env}, {u"runAsRoot"_s, true}, {u"allowDangerousEnv"_s, true}}), QStringList{u"PATH"_s});
    }

    // sudo-nopasswd is used only while the widget allows it (ToolSnapshot::sudoNoPasswdAllowed);
    // otherwise an item set to it falls back with N27, also when set by the item.
    void coercionSudoNoPasswd()
    {
        const ItemInfo info = script(u"/home/alice/a.sh"_s);
        ToolSnapshot t = fakeTools();
        t.sudoNoPasswd = u"available"_s;
        t.sudoersLine = u"alice ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper"_s;
        const QJsonObject own{{u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo-nopasswd"_s}, {u"runMode"_s, u"detached"_s}};
        // setting off (the default): own sudo-nopasswd falls back to another method with N27
        EffectiveSettings e = resolveItem(own, info, t);
        QCOMPARE(e.elevationMethod, u"pkexec"_s);
        QVERIFY(e.notes.contains(u"N27"_s));
        QVERIFY(!e.notes.contains(u"N03"_s));
        Validity v = Settings::validity(e, info, t);
        QVERIFY(hasDisabled(v, u"elevationMethod"_s, u"sudo-nopasswd"_s, u"S42"_s)); // not offered
        QVERIFY(v.problems.isEmpty());
        // the global default sudo-nopasswd falls back the same way
        e = Settings::resolve(Settings::Layers{{{u"elevationMethod"_s, u"sudo-nopasswd"_s}}, {}, {}, {{u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}}, {}},
                              info, t);
        QCOMPARE(e.elevationMethod, u"pkexec"_s);
        QVERIFY(e.notes.contains(u"N27"_s));
        // no background substitute (only sudo, which needs a terminal): it stays and validity blocks
        // with S42 (sudo is still available for terminal runs) or E10 when nothing is available
        {
            ToolSnapshot none = t;
            none.pkexec.clear();
            none.run0.clear();
            none.kdesu.clear();
            const EffectiveSettings stuck = resolveItem(own, info, none);
            QCOMPARE(stuck.elevationMethod, u"sudo-nopasswd"_s);
            QVERIFY(hasProblem(Settings::validity(stuck, info, none), u"S42"_s));
            none.sudo.clear();
            QVERIFY(hasProblem(Settings::validity(resolveItem(own, info, none), info, none), u"E10"_s));
        }
        // setting on, rule present: used in every mode, terminal included, no note
        t.sudoNoPasswdAllowed = true;
        for (const QString &mode : {u"detached"_s, u"headless"_s, u"service"_s, u"terminal"_s}) {
            QJsonObject layer = own;
            layer.insert(u"runMode"_s, mode);
            e = resolveItem(layer, info, t);
            QCOMPARE(e.elevationMethod, u"sudo-nopasswd"_s);
            QCOMPARE(e.runMode, mode);
            QVERIFY2(!e.notes.contains(u"N02"_s) && !e.notes.contains(u"N03"_s) && !e.notes.contains(u"N27"_s), qPrintable(e.notes.join(u' ')));
            v = Settings::validity(e, info, t);
            QVERIFY(!hasDisabled(v, u"elevationMethod"_s, u"sudo-nopasswd"_s, u"S42"_s));
            QVERIFY2(v.problems.isEmpty(), qPrintable(mode));
        }
        // setting on, no NOPASSWD rule: own method stays and blocks with S43 (no arguments: its
        // text points to the Security page)
        t.sudoNoPasswd = u"needs-password"_s;
        e = resolveItem(own, info, t);
        QCOMPARE(e.elevationMethod, u"sudo-nopasswd"_s);
        v = Settings::validity(e, info, t);
        QVERIFY(hasDisabled(v, u"elevationMethod"_s, u"sudo-nopasswd"_s, u"S43"_s));
        bool found = false;
        for (const Finding &f : v.problems) {
            if (f.code == QLatin1String("S43")) {
                found = true;
                QCOMPARE(f.severity, Severity::Block);
                QVERIFY(f.args.isEmpty());
            }
        }
        QVERIFY(found);
        // … and an inherited one is substituted with N03
        e = Settings::resolve(Settings::Layers{{{u"elevationMethod"_s, u"sudo-nopasswd"_s}}, {}, {}, {{u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}}, {}},
                              info, t);
        QCOMPARE(e.elevationMethod, u"pkexec"_s);
        QVERIFY(e.notes.contains(u"N03"_s));
        // never a substitute, also as the widget default: an item set to sudo (which asks for the
        // password in a terminal) that runs in the background gets a method that asks (N02)
        t.sudoNoPasswd = u"available"_s;
        e = Settings::resolve(Settings::Layers{{{u"elevationMethod"_s, u"sudo-nopasswd"_s}},
                                               {},
                                               {},
                                               {{u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}, {u"elevationMethod"_s, u"sudo"_s}},
                                               {}},
                              info, t);
        QCOMPARE(e.elevationMethod, u"pkexec"_s);
        QVERIFY(e.notes.contains(u"N02"_s));
        // … and a preset's method that is not installed is not replaced by it either (N03)
        {
            ToolSnapshot noRun0 = t;
            noRun0.run0.clear();
            e = Settings::resolve(Settings::Layers{{{u"elevationMethod"_s, u"sudo-nopasswd"_s}},
                                                   {{u"elevationMethod"_s, u"run0"_s}},
                                                   {},
                                                   {{u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}},
                                                   {}},
                                  info, noRun0);
            QCOMPARE(e.elevationMethod, u"pkexec"_s);
            QVERIFY(e.notes.contains(u"N03"_s));
        }
        // never a substitute: pkexec unavailable and nothing else → E10, not sudo-nopasswd
        t.pkexecSetuid = false;
        t.run0.clear();
        t.kdesu.clear();
        e = Settings::resolve(Settings::Layers{{{u"elevationMethod"_s, u"pkexec"_s}}, {}, {}, {{u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}}, {}}, info, t);
        QCOMPARE(e.elevationMethod, u"pkexec"_s);
        // the schema accepts the value on the global, preset and item layers, never from a sidecar
        QCOMPARE(Settings::sanitize({{u"elevationMethod"_s, u"sudo-nopasswd"_s}}, Layer::Global).value(u"elevationMethod"_s).toString(), u"sudo-nopasswd"_s);
        QVERIFY(!Settings::sanitize({{u"elevationMethod"_s, u"sudo-nopasswd"_s}}, Layer::Sidecar).contains(u"elevationMethod"_s));
    }

    void coercionTerminal()
    {
        const ItemInfo info = script(u"/home/alice/a.sh"_s);
        ToolSnapshot t = fakeTools();
        t.terminals.clear();
        t.defaultTerminalId.clear();
        // N16: no terminal → background with a log
        EffectiveSettings e = resolveItem({{u"runMode"_s, u"terminal"_s}}, info, t);
        QCOMPARE(e.runMode, u"detached"_s);
        QCOMPARE(e.logOutput, u"file"_s);
        QVERIFY(e.notes.contains(u"N16"_s));
        QVERIFY(hasProblem(Settings::validity(e, info, t), u"S30"_s));
        // a custom template counts as a terminal
        e = resolveItem({{u"runMode"_s, u"terminal"_s}, {u"terminalApp"_s, u"custom"_s}, {u"terminalCustom"_s, u"st -e {cmd}"_s}}, info, t);
        QCOMPARE(e.runMode, u"terminal"_s);
        // an empty custom template is an invalid template (E13 at build), not N16
        e = resolveItem({{u"runMode"_s, u"terminal"_s}, {u"terminalApp"_s, u"custom"_s}}, info, t);
        QCOMPARE(e.runMode, u"terminal"_s);
        QVERIFY(!e.notes.contains(u"N16"_s));
        // root + sudo + no terminal: no substitution, E09
        e = resolveItem({{u"runMode"_s, u"terminal"_s}, {u"runAsRoot"_s, true}, {u"elevationMethod"_s, u"sudo"_s}}, info, t);
        QCOMPARE(e.runMode, u"terminal"_s);
        QVERIFY(hasProblem(Settings::validity(e, info, t), u"E09"_s));
        // an explicitly chosen terminal that is not installed
        e = resolveItem({{u"runMode"_s, u"terminal"_s}, {u"terminalApp"_s, u"kitty"_s}}, info);
        QVERIFY(e.notes.contains(u"N16"_s));
    }

    void coercionRestartDisplayLimits()
    {
        const ItemInfo info = script(u"/home/alice/a.sh"_s);
        // N25 terminal + restart
        EffectiveSettings e = resolveItem({{u"runMode"_s, u"terminal"_s}, {u"serviceRestart"_s, u"always"_s}}, info);
        QCOMPARE(e.serviceRestart, u"no"_s);
        QVERIFY(e.notes.contains(u"N25"_s));
        // N12 service + restart + root
        e = resolveItem({{u"runMode"_s, u"service"_s}, {u"serviceRestart"_s, u"on-failure"_s}, {u"runAsRoot"_s, true}}, info);
        QCOMPARE(e.serviceRestart, u"no"_s);
        QVERIFY(e.notes.contains(u"N12"_s));
        e = resolveItem({{u"runMode"_s, u"service"_s}, {u"serviceRestart"_s, u"on-failure"_s}}, info);
        QCOMPARE(e.serviceRestart, u"on-failure"_s);
        QVERIFY(e.notes.isEmpty());
        // N14 headless + rootDisplay
        e = resolveItem({{u"runMode"_s, u"headless"_s}, {u"rootDisplay"_s, true}, {u"runAsRoot"_s, true}}, info);
        QVERIFY(!e.rootDisplay);
        QVERIFY(e.notes.contains(u"N14"_s));
        // N11 limits without a delegated controller
        ToolSnapshot t = fakeTools();
        t.userCgroupControllers = {u"memory"_s, u"pids"_s};
        e = resolveItem({{u"cpuQuota"_s, 50}, {u"memoryMax"_s, u"1G"_s}}, info, t);
        QCOMPARE(e.cpuQuota, 0);
        QCOMPARE(e.memoryMax, u"1G"_s);
        QVERIFY(e.notes.contains(u"N11"_s));
        // root runs keep their limits; an unknown (empty) controller set changes nothing
        QCOMPARE(resolveItem({{u"cpuQuota"_s, 50}, {u"runAsRoot"_s, true}, {u"runMode"_s, u"detached"_s}}, info, t).cpuQuota, 50);
        t.userCgroupControllers.clear();
        QCOMPARE(resolveItem({{u"cpuQuota"_s, 50}}, info, t).cpuQuota, 50);
    }

    void coercionUntrustedDesktop()
    {
        ItemInfo desk = item(u"/home/alice/x.desktop"_s, Kind::Desktop);
        desk.hints.desktopUntrusted = true;
        const EffectiveSettings e = resolveItem({{u"confirmBeforeRun"_s, false}}, desk);
        QVERIFY(e.confirmBeforeRun);
        QVERIFY(e.notes.contains(u"N19"_s));
        desk.hints.desktopUntrusted = false;
        QVERIFY(!resolveItem({}, desk).notes.contains(u"N19"_s));
    }

    // ---- validity -----------------------------------------------------------------------------
    void validityDisabled()
    {
        const ToolSnapshot t = fakeTools();
        ItemInfo sh = script(u"/home/alice/a.sh"_s, false);
        Validity v = Settings::validity(resolveItem({}, sh), sh, t);
        QVERIFY(hasDisabled(v, u"runner"_s, u"direct"_s, u"S39"_s));
        QVERIFY(hasDisabled(v, u"runner"_s, u"wine"_s, u"kind"_s));
        QVERIFY(!hasDisabled(v, u"runner"_s, u"interpreter"_s));
        QVERIFY(hasDisabled(v, u"terminalApp"_s, u"kitty"_s, u"S30"_s));
        QVERIFY(!hasDisabled(v, u"terminalApp"_s, u"konsole"_s));
        QVERIFY(!hasDisabled(v, u"runAsRoot"_s, u"true"_s));
        ItemInfo exe = item(u"/home/alice/a.exe"_s, Kind::Exe);
        v = Settings::validity(resolveItem({}, exe), exe, t);
        QVERIFY(hasDisabled(v, u"runAsRoot"_s, u"true"_s, u"E11"_s));
        QVERIFY(hasDisabled(v, u"runner"_s, u"direct"_s));
        ToolSnapshot noXvfb = t;
        noXvfb.xvfbRun.clear();
        v = Settings::validity(resolveItem({{u"runMode"_s, u"headless"_s}, {u"headlessXvfb"_s, true}}, sh, noXvfb), sh, noXvfb);
        QVERIFY(hasDisabled(v, u"headlessXvfb"_s, u"true"_s, u"E05"_s));
        QVERIFY(hasProblem(v, u"E05"_s));
    }

    void validityProblems()
    {
        ToolSnapshot t = fakeTools();
        ItemInfo unknown = item(u"/home/alice/x.bin"_s, Kind::Unknown);
        QVERIFY(hasProblem(Settings::validity(resolveItem({}, unknown), unknown, t), u"E02"_s));
        ItemInfo sh = script(u"/home/alice/a.sh"_s);
        QVERIFY(Settings::validity(resolveItem({}, sh), sh, t).problems.isEmpty());
        QVERIFY(hasProblem(Settings::validity(resolveItem({{u"runner"_s, u"custom"_s}}, sh), sh, t), u"E13"_s));
        sh.findings.append(Finding{u"S17"_s, Severity::Error, {u"zsh"_s}});
        QVERIFY(hasProblem(Settings::validity(resolveItem({}, sh), sh, t), u"S17"_s));
        QVERIFY(!hasProblem(Settings::validity(resolveItem({{u"interpreter"_s, u"bash"_s}}, sh), sh, t), u"S17"_s));
        ItemInfo exe = item(u"/home/alice/a.exe"_s, Kind::Exe);
        QVERIFY(hasProblem(Settings::validity(resolveItem({{u"runAsRoot"_s, true}}, exe), exe, t), u"E11"_s));
        t.systemdUser = false;
        QVERIFY(hasProblem(Settings::validity(resolveItem({}, sh), sh, t), u"E16"_s));
        t.systemdUser = true;
        t.systemdVersion = 250;
        QVERIFY(hasProblem(Settings::validity(resolveItem({}, sh), sh, t), u"E16"_s));
    }

    void toJsonHasEveryField()
    {
        const QJsonObject j = Settings::toJson(resolveItem({}, script(u"/home/alice/a.sh"_s)));
        for (const Settings::FieldSpec &f : Settings::schema()) {
            QVERIFY2(j.contains(f.name), qPrintable(f.name));
        }
        for (const QString &k : {u"runModeConfigured"_s, u"logOutputConfigured"_s, u"runnerConfigured"_s, u"workingDirConfigured"_s, u"notes"_s}) {
            QVERIFY2(j.contains(k), qPrintable(k));
        }
        // output-only keys never pass sanitize
        QCOMPARE(Settings::sanitize(j, Layer::Item).contains(u"runModeConfigured"_s), false);
    }

    // ---- root command digest ------------------------------------------------------------------
    void rootDigest()
    {
        const ItemInfo info = script(u"/home/alice/fix.sh"_s);
        const QJsonObject base{{u"runAsRoot"_s, true}, {u"args"_s, QJsonArray{u"-v"_s}}, {u"env"_s, QJsonObject{{u"A"_s, u"1"_s}, {u"B"_s, QJsonValue::Null}}}};
        const QString d0 = Settings::rootCommandDigest(resolveItem(base, info), info, {});
        QCOMPARE(d0.size(), 64);
        QVERIFY(QRegularExpression(u"^[0-9a-f]{64}$"_s).match(d0).hasMatch());
        // stable: same values from other layers / other insertion order
        Settings::Layers split;
        split.global = {{u"env"_s, QJsonObject{{u"B"_s, QJsonValue::Null}}}};
        split.item = {{u"env"_s, QJsonObject{{u"A"_s, u"1"_s}}}, {u"args"_s, QJsonArray{u"-v"_s}}, {u"runAsRoot"_s, true}};
        QCOMPARE(Settings::rootCommandDigest(Settings::resolve(split, info, fakeTools()), info, {}), d0);

        // included fields change it
        const QList<QJsonObject> included = {
            {{u"args"_s, QJsonArray{u"-x"_s}}},
            {{u"env"_s, QJsonObject{{u"A"_s, u"2"_s}}}},
            {{u"env"_s, QJsonObject{{u"C"_s, u"1"_s}}}},
            {{u"promptArgs"_s, true}},
            {{u"inheritEnv"_s, false}},
            {{u"workingDir"_s, u"/tmp"_s}},
            {{u"interpreter"_s, u"zsh"_s}},
            {{u"interpreterArgs"_s, QJsonArray{u"-e"_s}}},
            {{u"runner"_s, u"custom"_s}, {u"customCommand"_s, u"x {file}"_s}},
            {{u"rootDisplay"_s, true}},
            {{u"allowDangerousEnv"_s, true}},
            {{u"appImageMode"_s, u"fuse"_s}},
            {{u"pythonVenv"_s, u"/opt/v"_s}},
        };
        for (const QJsonObject &change : included) {
            QJsonObject layer = base;
            for (auto it = change.constBegin(); it != change.constEnd(); ++it) {
                layer.insert(it.key(), it.value());
            }
            QVERIFY2(Settings::rootCommandDigest(resolveItem(layer, info), info, {}) != d0, qPrintable(compactJson(change)));
        }
        QVERIFY(Settings::rootCommandDigest(resolveItem(base, info), info, u"edit"_s) != d0);
        // excluded fields do not
        const QList<QJsonObject> excluded = {
            {{u"runMode"_s, u"detached"_s}},
            {{u"terminalApp"_s, u"xterm"_s}},
            {{u"nice"_s, 5}},
            {{u"notify"_s, u"always"_s}},
            {{u"elevationMethod"_s, u"run0"_s}},
            {{u"stopTimeoutSec"_s, 30}},
            {{u"cpuQuota"_s, 20}},
        };
        for (const QJsonObject &change : excluded) {
            QJsonObject layer = base;
            for (auto it = change.constBegin(); it != change.constEnd(); ++it) {
                layer.insert(it.key(), it.value());
            }
            QVERIFY2(Settings::rootCommandDigest(resolveItem(layer, info), info, {}) == d0, qPrintable(compactJson(change)));
        }
        // runner binaries found by ToolProbe are not part of it: a new JVM keeps the approval,
        // a configured path is part of it
        {
            const ItemInfo jar = item(u"/home/alice/tool.jar"_s, Kind::Jar);
            const QJsonObject root{{u"runAsRoot"_s, true}};
            ToolSnapshot one = fakeTools();
            one.javas = {JavaInfo{u"/usr/lib/jvm/a/bin/java"_s, u"/usr/lib/jvm/a"_s, true}};
            ToolSnapshot two = fakeTools();
            two.javas = {JavaInfo{u"/home/alice/jdk/bin/java"_s, u"/home/alice/jdk"_s, true}, one.javas.constFirst()};
            const QString j0 = Settings::rootCommandDigest(resolveItem(root, jar, one), jar, {});
            QCOMPARE(Settings::rootCommandDigest(resolveItem(root, jar, two), jar, {}), j0);
            two.javas.clear();
            QCOMPARE(Settings::rootCommandDigest(resolveItem(root, jar, two), jar, {}), j0);
            QJsonObject own = root;
            own.insert(u"javaBinary"_s, u"/opt/jdk/bin/java"_s);
            QVERIFY(Settings::rootCommandDigest(resolveItem(own, jar, one), jar, {}) != j0);
        }
        // the adopted copy's path (the caller passes the ItemInfo with the copy's path)
        ItemInfo adopted = info;
        adopted.canonicalPath = u"/usr/local/libexec/superlaunchbox/adopted/alice/fix.sh-0123456789ab"_s;
        QVERIFY(Settings::rootCommandDigest(resolveItem(base, adopted), adopted, {}) != d0);
        // the kind is part of the input
        ItemInfo other = info;
        other.kind = Kind::Script;
        QVERIFY(Settings::rootCommandDigest(resolveItem(base, other), other, {}) != d0);
    }

    void rootDigestDesktopArgv()
    {
        // An edit of Exec= changes the digest.
        TempTree tree;
        const QString path = tree.write(u"tool.desktop"_s, desktopFile({{u"Type"_s, u"Application"_s}, {u"Name"_s, u"Tool"_s}, {u"Exec"_s, u"/bin/sh -c true"_s}}), 0755);
        ItemInfo desk = item(path, Kind::Desktop);
        const EffectiveSettings e = resolveItem({{u"runAsRoot"_s, true}}, desk);
        const QString before = Settings::rootCommandDigest(e, desk, {});
        tree.write(u"tool.desktop"_s, desktopFile({{u"Type"_s, u"Application"_s}, {u"Name"_s, u"Tool"_s}, {u"Exec"_s, u"/bin/sh -c false"_s}}), 0755);
        QVERIFY(Settings::rootCommandDigest(e, desk, {}) != before);
    }

    // ---- extension table ----------------------------------------------------------------------
    void builtinExtensionTable_data()
    {
        QTest::addColumn<QString>("kind");
        QTest::addColumn<QString>("runner");
        QTest::addColumn<QString>("program");
        QTest::addColumn<QStringList>("args");
        QTest::addColumn<QString>("mode");
        QTest::addColumn<bool>("enabled");
        const QStringList none;
        for (const char *e : {"sh", "bash", "zsh", "ksh", "csh", "tcsh", "fish"}) {
            QTest::newRow(e) << "shell" << "interpreter" << QString::fromLatin1(e) << none << "" << true;
        }
        QTest::newRow("py") << "script" << "interpreter" << "python3" << none << "" << true;
        QTest::newRow("pyw") << "script" << "interpreter" << "python3" << none << "detached" << true;
        QTest::newRow("pl") << "script" << "interpreter" << "perl" << none << "" << true;
        QTest::newRow("pm") << "script" << "interpreter" << "perl" << none << "" << false;
        QTest::newRow("rb") << "script" << "interpreter" << "ruby" << none << "" << true;
        for (const char *e : {"js", "mjs", "cjs"}) {
            QTest::newRow(e) << "script" << "interpreter" << "node" << none << "" << true;
        }
        QTest::newRow("ts") << "script" << "interpreter" << "" << none << "" << true;
        QTest::newRow("lua") << "script" << "interpreter" << "lua" << none << "" << true;
        QTest::newRow("php") << "script" << "interpreter" << "php" << none << "" << true;
        QTest::newRow("tcl") << "script" << "interpreter" << "tclsh" << none << "" << true;
        QTest::newRow("awk") << "script" << "interpreter" << "awk" << QStringList{u"-f"_s} << "" << true;
        QTest::newRow("r") << "script" << "interpreter" << "Rscript" << none << "" << true;
        QTest::newRow("jl") << "script" << "interpreter" << "julia" << none << "" << true;
        QTest::newRow("nu") << "script" << "interpreter" << "nu" << none << "" << true;
        QTest::newRow("ps1") << "script" << "interpreter" << "pwsh" << QStringList{u"-File"_s} << "" << true;
        QTest::newRow("go") << "script" << "interpreter" << "go" << QStringList{u"run"_s} << "" << true;
        QTest::newRow("exe") << "exe" << "auto" << "" << none << "" << true;
        QTest::newRow("msi") << "exe" << "auto" << "" << QStringList{u"msiexec"_s, u"/i"_s} << "detached" << true;
        QTest::newRow("bat") << "exe" << "auto" << "" << QStringList{u"cmd"_s, u"/c"_s} << "terminal" << true;
        QTest::newRow("cmd") << "exe" << "auto" << "" << QStringList{u"cmd"_s, u"/c"_s} << "terminal" << true;
        QTest::newRow("jar") << "jar" << "java" << "" << QStringList{u"-jar"_s} << "detached" << true;
    }

    void builtinExtensionTable()
    {
        QFETCH(QString, kind);
        QFETCH(QString, runner);
        QFETCH(QString, program);
        QFETCH(QStringList, args);
        QFETCH(QString, mode);
        QFETCH(bool, enabled);
        const QJsonObject row = Settings::builtinFileKinds().value(u"extensions"_s).toObject().value(QString::fromLatin1(QTest::currentDataTag())).toObject();
        QCOMPARE(row.keys(), (QStringList{u"args"_s, u"enabled"_s, u"kind"_s, u"mode"_s, u"program"_s, u"runner"_s}));
        QCOMPARE(row.value(u"kind"_s).toString(), kind);
        QCOMPARE(row.value(u"runner"_s).toString(), runner);
        QCOMPARE(row.value(u"program"_s).toString(), program);
        QStringList gotArgs;
        for (const QJsonValue &a : row.value(u"args"_s).toArray()) {
            gotArgs.append(a.toString());
        }
        QCOMPARE(gotArgs, args);
        QCOMPARE(row.value(u"mode"_s).toString(), mode);
        QCOMPARE(row.value(u"enabled"_s).toBool(), enabled);
    }

    void builtinFileKindsShape()
    {
        const QJsonObject b = Settings::builtinFileKinds();
        QCOMPARE(b.value(u"extensions"_s).toObject().size(), 30);
        QCOMPARE(b.value(u"kinds"_s).toObject().keys(),
                 (QStringList{u"appimage"_s, u"desktop"_s, u"elf"_s, u"exe"_s, u"flatpak"_s, u"jar"_s, u"script"_s, u"shell"_s}));
        QCOMPARE(b.value(u"shNoShebang"_s).toString(), u"bash"_s);
        QCOMPARE(b.value(u"showNonExecutable"_s).toBool(), true);
        QCOMPARE(b.value(u"showSharedLibs"_s).toBool(), false);
        const KindConfig k = Settings::kindConfigFrom({});
        QCOMPARE(k.enabledKinds.size(), 8);
        QCOMPARE(k.extensions.size(), 30);
    }

    void kindConfigMerge()
    {
        const QJsonObject stored = QJsonDocument::fromJson(R"({"kinds":{"exe":false,"bogus":true},
            "extensions":{"py":{"program":"/usr/bin/python3.13"},"pyw":{"mode":"terminal"},"pm":{"enabled":true},
                          "sh":{"kind":"script","runner":"java"},
                          "xsh":{"enabled":true,"kind":"script","runner":"interpreter","program":"xonsh","args":[],"mode":""},
                          "nop":{"runner":"interpreter"},"noc":{"runner":"custom","program":" "},"yesc":{"runner":"custom","program":"x {file}"},"BAD.EXT":{"enabled":true},"cx":{"kind":"exe","runner":"wine"},
                          "foo":{"kind":"exe","runner":"interpreter","program":"foo-interp"},
                          "kn":{"kind":7,"runner":"interpreter","program":"kn"},
                          "shx":{"kind":"shell","runner":"interpreter","program":"bash"}},
            "shNoShebang":"sh","showNonExecutable":false,"showSharedLibs":true})")
                                       .object();
        const KindConfig k = Settings::kindConfigFrom(stored);
        QVERIFY(!k.enabledKinds.contains(u"exe"_s));
        QVERIFY(k.enabledKinds.contains(u"elf"_s));
        QVERIFY(!k.enabledKinds.contains(u"bogus"_s));
        QCOMPARE(k.extensions.value(u"py"_s).value(u"program"_s).toString(), u"/usr/bin/python3.13"_s);
        QCOMPARE(k.extensions.value(u"py"_s).value(u"runner"_s).toString(), u"interpreter"_s); // other fields from the built-in row
        QCOMPARE(k.extensions.value(u"pyw"_s).value(u"mode"_s).toString(), u"terminal"_s);
        QCOMPARE(k.extensions.value(u"pm"_s).value(u"enabled"_s).toBool(), true);
        QCOMPARE(k.extensions.value(u"sh"_s).value(u"kind"_s).toString(), u"shell"_s); // kind of a built-in row cannot change
        QCOMPARE(k.extensions.value(u"sh"_s).value(u"runner"_s).toString(), u"interpreter"_s); // java is not a shell runner
        QCOMPARE(k.extensions.value(u"xsh"_s).value(u"program"_s).toString(), u"xonsh"_s);
        QCOMPARE(k.extensions.value(u"xsh"_s).value(u"kind"_s).toString(), u"script"_s);
        QVERIFY(!k.extensions.contains(u"nop"_s)); // user extension with interpreter needs a program
        QVERIFY(!k.extensions.contains(u"noc"_s)); // ... and one with a command of its own the command
        QCOMPARE(k.extensions.value(u"yesc"_s).value(u"runner"_s).toString(), u"custom"_s);
        QVERIFY(!k.extensions.contains(u"BAD.EXT"_s));
        // a bad kind loses only that field and the row is a script
        QCOMPARE(k.extensions.value(u"foo"_s).value(u"kind"_s).toString(), u"script"_s);
        QCOMPARE(k.extensions.value(u"foo"_s).value(u"runner"_s).toString(), u"interpreter"_s);
        QCOMPARE(k.extensions.value(u"foo"_s).value(u"program"_s).toString(), u"foo-interp"_s);
        QCOMPARE(k.extensions.value(u"kn"_s).value(u"kind"_s).toString(), u"script"_s);
        QCOMPARE(k.extensions.value(u"kn"_s).value(u"program"_s).toString(), u"kn"_s);
        QCOMPARE(k.extensions.value(u"shx"_s).value(u"kind"_s).toString(), u"shell"_s);
        // kind exe is dropped; runner wine is not a script runner either, so the row is incomplete
        QVERIFY(!k.extensions.contains(u"cx"_s));
        QCOMPARE(k.shNoShebang, u"sh"_s);
        QCOMPARE(k.showNonExecutable, false);
        QCOMPARE(k.showSharedLibs, true);
    }
};

QTEST_GUILESS_MAIN(TestSettingsResolver)
#include "tst_settingsresolver.moc"
