// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tests of the RunOptions QML singleton: the QML maps equal the C++ results (schema, defaults,
// extension table, resolve, validity, sanitize, resolveLayers with provenance), findingText for
// every S code with every who/reason encoding, noteText for N01–N28, newId and the shortcut
// conversions. The tool snapshot is injected with ToolProbe::setSnapshotForTesting, so nothing is
// probed.

#include <QJsonArray>
#include <QKeySequence>
#include <QObject>
#include <QRegularExpression>
#include <QSet>
#include <QTest>

#include "apicheck.h"
#include "fixtures.h"
#include "runoptions.h"
#include "settingsresolver.h"
#include "toolprobe.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

class TestRunOptions : public QObject
{
    Q_OBJECT

private:
    ToolProbe m_probe;
    RunOptions m_options;

private Q_SLOTS:
    void initTestCase()
    {
        m_probe.setSnapshotForTesting(fakeTools());
        ToolProbe::setSharedForTesting(&m_probe);
    }

    void cleanupTestCase()
    {
        ToolProbe::setSharedForTesting(nullptr);
    }

    void schemaMaps()
    {
        const QVariantList schema = m_options.schema();
        QCOMPARE(schema.size(), Settings::schema().size());
        for (int i = 0; i < schema.size(); ++i) {
            const QVariantMap m = schema.at(i).toMap();
            const Settings::FieldSpec &f = Settings::schema().at(i);
            QCOMPARE(m.value(u"name"_s).toString(), f.name);
            QCOMPARE(m.value(u"type"_s).toString(), f.type);
            QCOMPARE(m.value(u"builtin"_s), f.builtin.toVariant());
            QCOMPARE(m.value(u"allowed"_s).toStringList(), f.allowed);
            QCOMPARE(m.value(u"min"_s).toInt(), f.min);
            QCOMPARE(m.value(u"max"_s).toInt(), f.max);
            QCOMPARE(m.value(u"globalAllowed"_s).toBool(), f.globalAllowed);
            QCOMPARE(m.value(u"presetAllowed"_s).toBool(), f.presetAllowed);
            QCOMPARE(m.value(u"sidecarAllowed"_s).toBool(), f.sidecarAllowed);
            QCOMPARE(m.value(u"itemAllowed"_s).toBool(), f.itemAllowed);
            QCOMPARE(m.value(u"adhocAllowed"_s).toBool(), f.adhocAllowed);
            QCOMPARE(m.value(u"pattern"_s).toString(), f.pattern);
            QCOMPARE(m.value(u"maxLength"_s).toInt(), f.maxLength);
        }
        QCOMPARE(m_options.builtinDefaults(), Settings::builtinDefaults().toVariantMap());
        QCOMPARE(m_options.builtinExtensions(), Settings::builtinFileKinds().toVariantMap());
    }

    void terminalTemplates()
    {
        const QVariantList t = m_options.terminalTemplates();
        QCOMPARE(t.size(), 10);
        QCOMPARE(t.at(0).toMap().value(u"id"_s).toString(), u"konsole"_s);
        QCOMPARE(t.at(0).toMap().value(u"tested"_s).toBool(), true);
        QVERIFY(t.at(0).toMap().value(u"template"_s).toString().contains(u"{CMD}"_s));
        QCOMPARE(t.at(2).toMap().value(u"tested"_s).toBool(), false);
    }

    void resolveEqualsCpp()
    {
        const QVariantMap global{{u"nice"_s, 3}, {u"env"_s, QVariantMap{{u"A"_s, u"1"_s}}}};
        const QVariantMap preset{{u"args"_s, QVariantList{u"--fast"_s}}};
        const QVariantMap item{{u"runMode"_s, u"detached"_s}, {u"env"_s, QVariantMap{{u"B"_s, QVariant::fromValue(nullptr)}}}};
        const QVariantMap result = m_options.resolve(global, preset, item, u"shell"_s);
        ItemInfo info;
        info.kind = Kind::Shell;
        info.executable = true;
        const EffectiveSettings eff = Settings::resolve(QJsonObject::fromVariantMap(global), QJsonObject::fromVariantMap(preset),
                                                        QJsonObject::fromVariantMap(item), {}, info, fakeTools());
        QCOMPARE(QJsonObject::fromVariantMap(result), Settings::toJson(eff));
        QCOMPARE(result.value(u"runMode"_s).toString(), u"detached"_s);
        QCOMPARE(result.value(u"nice"_s).toInt(), 3);
        QVERIFY(result.value(u"env"_s).toMap().contains(u"B"_s));
        // configuration pages pass "" (no kind-specific rules): unknown kind, still a full object
        QCOMPARE(m_options.resolve({}, {}, {}, QString()).size(), Settings::toJson(EffectiveSettings()).size());
    }

    // kind "" = no kind-specific rules (configuration pages)
    void noKindRules()
    {
        ToolSnapshot t = fakeTools();
        t.wineRunners.append(WineRunnerInfo{u"proton-9"_s, u"proton"_s, u"Proton 9.0"_s, u"/home/alice/.steam/root/steamapps/common/Proton 9.0"_s, u"9.0"_s});
        t.javas = {JavaInfo{u"/jvm/headless/bin/java"_s, u"/jvm/headless"_s, false}, JavaInfo{u"/jvm/full/bin/java"_s, u"/jvm/full"_s, true}};
        m_probe.setSnapshotForTesting(t);
        const auto codes = [](const QVariantMap &v) {
            QStringList out;
            for (const QVariant &p : v.value(u"problems"_s).toList()) {
                out.append(p.toMap().value(u"code"_s).toString());
            }
            return out;
        };
        const auto disabledRunners = [](const QVariantMap &v) {
            QStringList out;
            for (const QVariant &d : v.value(u"disabled"_s).toList()) {
                if (d.toMap().value(u"field"_s) == u"runner"_s) {
                    out.append(d.toMap().value(u"value"_s).toString());
                }
            }
            return out;
        };
        // a preset "Games (Proton)": the runner stays proton, its own rules apply
        const QVariantMap preset{{u"runner"_s, u"proton"_s}};
        const QVariantMap eff = m_options.resolve({}, preset, {}, QString());
        QCOMPARE(eff.value(u"runner"_s).toString(), u"proton"_s);
        QCOMPARE(eff.value(u"runnerConfigured"_s).toString(), u"proton"_s);
        QCOMPARE(eff.value(u"protonPath"_s).toString(), u"/home/alice/.steam/root/steamapps/common/Proton 9.0"_s);
        QVERIFY(eff.value(u"winePrefix"_s).toString().endsWith(u"/superlaunchbox/prefixes/proton-default"_s));
        QVariantMap v = m_options.validity(eff, QString());
        QVERIFY2(codes(v).isEmpty(), qPrintable(codes(v).join(u',')));
        QVERIFY(disabledRunners(v).isEmpty());
        // resolveLayers gives the same effective object
        QCOMPARE(m_options.resolveLayers({{u"preset"_s, preset}}, QString()).value(u"effective"_s).toMap(), eff);
        // "auto" stays "auto"
        const QVariantMap autoEff = m_options.resolve({}, {}, {}, QString());
        QCOMPARE(autoEff.value(u"runner"_s).toString(), u"auto"_s);
        v = m_options.validity(autoEff, QString());
        QVERIFY(!codes(v).contains(u"E02"_s));
        QVERIFY(disabledRunners(v).isEmpty());
        // every explicit runner is kept; tool rules (E05) still apply
        for (const QString &r : {u"direct"_s, u"interpreter"_s, u"wine"_s, u"umu"_s, u"java"_s, u"flatpak"_s, u"desktop"_s}) {
            const QVariantMap e = m_options.resolve({}, {{u"runner"_s, r}}, {}, QString());
            QCOMPARE(e.value(u"runner"_s).toString(), r);
            QVERIFY2(!codes(m_options.validity(e, QString())).contains(u"E02"_s), qPrintable(r));
        }
        // java: no Jar-only preference for a GUI runtime, the first runtime as for other kinds
        QCOMPARE(m_options.resolve({}, {{u"runner"_s, u"java"_s}}, {}, QString()).value(u"javaBinary"_s).toString(), u"/jvm/headless/bin/java"_s);
        t.wineRunners.removeLast();
        m_probe.setSnapshotForTesting(t);
        QVERIFY(codes(m_options.validity(m_options.resolve({}, preset, {}, QString()), QString())).contains(u"E05"_s));
        // a real kind keeps its rules
        v = m_options.validity(m_options.resolve({}, preset, {}, u"shell"_s), u"shell"_s);
        QVERIFY(disabledRunners(v).contains(u"proton"_s));
        m_probe.setSnapshotForTesting(fakeTools());
    }

    void validityEqualsCpp()
    {
        const QVariantMap eff = m_options.resolve({}, {}, {{u"runner"_s, u"custom"_s}, {u"runAsRoot"_s, true}}, u"exe"_s);
        const QVariantMap v = m_options.validity(eff, u"exe"_s);
        QCOMPARE(v.keys(), (QStringList{u"disabled"_s, u"notes"_s, u"problems"_s}));
        bool rootDisabled = false;
        for (const QVariant &d : v.value(u"disabled"_s).toList()) {
            const QVariantMap m = d.toMap();
            QCOMPARE(m.keys(), (QStringList{u"field"_s, u"reason"_s, u"value"_s}));
            rootDisabled |= m.value(u"field"_s) == u"runAsRoot"_s && m.value(u"reason"_s) == u"E11"_s;
        }
        QVERIFY(rootDisabled);
        QStringList codes;
        for (const QVariant &p : v.value(u"problems"_s).toList()) {
            const QVariantMap m = p.toMap();
            codes.append(m.value(u"code"_s).toString());
            QVERIFY(!m.value(u"text"_s).toString().isEmpty());
            QVERIFY(QStringList({u"info"_s, u"warning"_s, u"error"_s, u"block"_s}).contains(m.value(u"severity"_s).toString()));
        }
        QVERIFY(codes.contains(u"E11"_s));
        QVERIFY(codes.contains(u"E13"_s));
    }

    void sanitizeByLayerName()
    {
        const QVariantMap layer{{u"runAsRoot"_s, true}, {u"nice"_s, 4}, {u"bogus"_s, 1}};
        QCOMPARE(m_options.sanitize(layer, u"item"_s), (QVariantMap{{u"runAsRoot"_s, true}, {u"nice"_s, 4}}));
        QCOMPARE(m_options.sanitize(layer, u"sidecar"_s), (QVariantMap{{u"nice"_s, 4}}));
        QCOMPARE(m_options.sanitize(layer, u"global"_s), (QVariantMap{{u"nice"_s, 4}}));
        QCOMPARE(m_options.sanitize(layer, u"adhoc"_s), (QVariantMap{{u"runAsRoot"_s, true}}));
        QCOMPARE(m_options.sanitize(layer, u"nonsense"_s), QVariantMap());
    }

    void resolveLayers()
    {
        const QVariantMap layers{{u"global"_s, QVariantMap{{u"nice"_s, 1}}},
                                 {u"preset"_s, QVariantMap{{u"notify"_s, u"always"_s}}},
                                 {u"sidecar"_s, QVariantMap{{u"args"_s, QVariantList{u"x"_s}}, {u"runAsRoot"_s, true}}},
                                 {u"item"_s, QVariantMap{{u"env"_s, QVariantMap{{u"K"_s, u"v"_s}}}}}};
        const QVariantMap r = m_options.resolveLayers(layers, u"script"_s);
        const QVariantMap eff = r.value(u"effective"_s).toMap();
        QCOMPARE(eff.value(u"nice"_s).toInt(), 1);
        QCOMPARE(eff.value(u"notify"_s).toString(), u"always"_s);
        QCOMPARE(eff.value(u"args"_s).toStringList(), QStringList{u"x"_s});
        QCOMPARE(eff.value(u"runAsRoot"_s).toBool(), false); // never from a sidecar
        const QVariantMap prov = r.value(u"provenance"_s).toMap();
        QCOMPARE(prov.value(u"nice"_s).toString(), u"global"_s);
        QCOMPARE(prov.value(u"notify"_s).toString(), u"preset"_s);
        QCOMPARE(prov.value(u"args"_s).toString(), u"sidecar"_s);
        QCOMPARE(prov.value(u"env.K"_s).toString(), u"item"_s);
        QCOMPARE(prov.value(u"runAsRoot"_s).toString(), u"builtin"_s);
        QCOMPARE(prov.value(u"terminalApp"_s).toString(), u"builtin"_s);
        for (const Settings::FieldSpec &f : Settings::schema()) {
            QVERIFY2(prov.contains(f.name), qPrintable(f.name));
        }
    }

    void findingTextPathReasons()
    {
        // a reason in the "who" place gets its own sentence, never "changed by missing"
        QCOMPARE(m_options.findingText(u"S01"_s, {u"/opt/x"_s, u"missing"_s}), u"/opt/x does not exist."_s);
        QCOMPARE(m_options.findingText(u"S01"_s, {u"/opt/x"_s, u"not-executable"_s}), u"/opt/x is not executable."_s);
        QCOMPARE(m_options.findingText(u"S01"_s, {u"/opt/x"_s, u"hidden-text"_s}),
                 u"/opt/x leads to a file or folder whose name has invisible or direction-changing characters, so it cannot be shown as written."_s);
        // the helper names a runner whose own "#!" line keeps an item from being approved
        QCOMPARE(m_options.findingText(u"S01"_s, {u"/usr/local/bin/mytool"_s, u"unclear-script"_s}),
                 u"The first line of /usr/local/bin/mytool does not say clearly which program runs it."_s);
        QCOMPARE(m_options.findingText(u"S01"_s, {u"/usr/local/bin/wrap5"_s, u"too-many-scripts"_s}),
                 u"/usr/local/bin/wrap5 is started through too many scripts in a row."_s);
        QCOMPARE(m_options.findingText(u"S02"_s, {u"/opt/x"_s, u"/opt"_s, u"cannot-check:EACCES"_s}), u"/opt could not be checked (EACCES)."_s);
        QCOMPARE(m_options.findingText(u"S22"_s, {u"/opt/l"_s, u"too-many-links"_s}), u"/opt/l goes through too many symbolic links."_s);
        QCOMPARE(m_options.findingText(u"S23"_s, {u"/opt/x"_s, u"bad-acl"_s}), u"/opt/x has extra access rules (ACL) that could not be read."_s);
        QVERIFY(m_options.findingText(u"S01"_s, {u"/opt/x"_s, u"others"_s}).contains(u"every user"_s));
    }

    void findingTextNamesNoMethodId()
    {
        // S20 names the missing tool; for passwordless sudo that is sudo, never "sudo-nopasswd"
        QCOMPARE(m_options.findingText(u"S20"_s, {u"sudo-nopasswd"_s}), u"sudo is not installed or too old."_s);
        QCOMPARE(m_options.findingText(u"S20"_s, {u"run0"_s}), u"run0 is not installed or too old."_s);
    }

    void findingTextEveryCode()
    {
        QSet<QString> texts;
        for (int n = 1; n <= 41; ++n) {
            const QString code = u"S%1"_s.arg(n, 2, 10, QLatin1Char('0'));
            if (code == u"S27"_s) {
                // reserved, never emitted in v1: it renders as an unknown check (tst_catalogue)
                QCOMPARE(m_options.findingText(code, {}), u"Unknown security check S27"_s);
                continue;
            }
            const QString text = m_options.findingText(code, {u"/arg/zero"_s, u"others"_s, u"user:bob"_s});
            QVERIFY2(!text.isEmpty(), qPrintable(code));
            QVERIFY2(!text.contains(u"Unknown security check"_s), qPrintable(code));
            QVERIFY2(!text.contains(u'{') && !text.contains(u'%'), qPrintable(code + u": "_s + text));
            texts.insert(text);
        }
        QCOMPARE(texts.size(), 40);
        QCOMPARE(m_options.findingText(u"S99"_s, {}), u"Unknown security check S99"_s);
    }

    void findingTextArguments()
    {
        QCOMPARE(m_options.findingText(u"S01"_s, {u"/opt/t.sh"_s, u"user:bob"_s}),
                 u"/opt/t.sh can be changed by the user bob, not only by you or the administrator."_s);
        QCOMPARE(m_options.findingText(u"S02"_s, {u"/opt/t.sh"_s, u"/opt"_s, u"others"_s}),
                 u"/opt, a folder that contains /opt/t.sh, can be changed by every user. They could replace the program."_s);
        QVERIFY(m_options.findingText(u"S23"_s, {u"/x"_s, u"acl-user:eve"_s}).contains(u"the user eve (through extra access rules)"_s));
        QVERIFY(m_options.findingText(u"S23"_s, {u"/x"_s, u"acl-group:staff"_s}).contains(u"the group staff (through extra access rules)"_s));
        QVERIFY(m_options.findingText(u"S36"_s, {u"/x"_s, u"group:users"_s}).contains(u"the group users"_s));
        const QList<QPair<QString, QString>> reasons = {{u"size"_s, u"its size changed"_s},           {u"mtime"_s, u"it was modified"_s},
                                                        {u"ctime"_s, u"its attributes changed"_s},    {u"inode"_s, u"it was replaced"_s},
                                                        {u"hash"_s, u"its content changed"_s},        {u"race"_s, u"it changed while it was being checked"_s}};
        for (const auto &[reason, words] : reasons) {
            QCOMPARE(m_options.findingText(u"S06"_s, {u"/x"_s, reason}),
                     u"/x has changed since you approved it to run as administrator (%1)."_s.arg(words));
        }
        QVERIFY(m_options.findingText(u"S12"_s, {u"dropped"_s, u"LD_PRELOAD"_s}).startsWith(u"These variables are not passed"_s));
        QVERIFY(m_options.findingText(u"S12"_s, {u"allowed"_s, u"LD_PRELOAD"_s}).startsWith(u"Variables that can change"_s));
        QCOMPARE(m_options.findingText(u"S38"_s, {u"/x"_s, QString()}), u"The command for /x has changed since you approved it."_s);
        QCOMPARE(m_options.findingText(u"S38"_s, {u"/x"_s, u"args,env"_s}), u"The command for /x has changed since you approved it. Changed: args,env."_s);
        QVERIFY(m_options.findingText(u"S16"_s, {u"/x"_s, u"crlf"_s, u"bash"_s}).contains(u"Windows line endings"_s));
        QVERIFY(m_options.findingText(u"S16"_s, {u"/x"_s, u"bom"_s, u"bash"_s}).contains(u"a byte order mark"_s));
        QVERIFY(m_options.findingText(u"S16"_s, {u"/x"_s, u"too-long"_s, u"bash"_s}).contains(u"more than 255 characters"_s));
        // S42, S43 and N27 point to Security → Passwordless sudo; S43 never carries a rule to copy
        const QString line = u"alice ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper"_s;
        const QString where = u"Security → Passwordless sudo"_s;
        QVERIFY(!m_options.findingText(u"S43"_s, {line}).contains(u"NOPASSWD"_s));
        QCOMPARE(m_options.findingText(u"S43"_s, {line}), m_options.findingText(u"S43"_s, {}));
        QVERIFY(m_options.findingText(u"S43"_s, {}).contains(where));
        QVERIFY(!m_options.findingText(u"S43"_s, {u"sudo-nopasswd"_s}).contains(u"sudo-nopasswd"_s));
        QVERIFY(m_options.findingText(u"S42"_s, {}).contains(where));
        QVERIFY(m_options.noteText(u"N27"_s).contains(where));
        // S42 and N27 follow from the widget's setting alone, a sudo rule may be there
        for (const QString &text : {m_options.findingText(u"S42"_s, {}), m_options.noteText(u"N27"_s)}) {
            QVERIFY2(text.contains(u"turned off"_s) && !text.contains(u"is not set up"_s), qPrintable(text));
        }
        // S44/S45 also fit a batch, which offers no approval: start the program on its own once
        QVERIFY(m_options.findingText(u"S44"_s, {u"/x"_s}).contains(u"Start it on its own once"_s));
        QVERIFY(m_options.findingText(u"S45"_s, {u"/x\nargv"_s}).contains(u"Start it on its own once"_s));
        // non-S codes (validity problems) fall back to noteText
        QCOMPARE(m_options.findingText(u"E13"_s, {}), m_options.noteText(u"E13"_s));
    }

    // The texts are read by every Plasma user: no internal names (the component that runs programs
    // as administrator, polkit, units, the journal by its systemd name, …) in what they say.
    void textsAvoidInternalNames()
    {
        const QStringList words = {u"helper"_s, u"polkit"_s, u"elevation"_s, u"login unit"_s, u"unit file"_s, u"root-owned"_s,
                                   u"extract-and-run"_s, u"journal"_s, u"run directory"_s, u"Exec line"_s, u"NOPASSWD rule"_s, u"visudo"_s};
        QStringList texts;
        for (int n = 1; n <= 28; ++n) {
            texts << m_options.noteText(u"N%1"_s.arg(n, 2, 10, QLatin1Char('0')));
        }
        for (int n = 1; n <= 18; ++n) {
            texts << m_options.noteText(u"E%1"_s.arg(n, 2, 10, QLatin1Char('0')));
        }
        for (int n = 1; n <= 43; ++n) {
            texts << m_options.findingText(u"S%1"_s.arg(n, 2, 10, QLatin1Char('0')), {u"/arg/zero"_s, u"others"_s, u"user:bob"_s});
        }
        for (const QString &text : std::as_const(texts)) {
            for (const QString &word : words) {
                QVERIFY2(!text.contains(word, Qt::CaseInsensitive), qPrintable(text));
            }
            QVERIFY2(!text.startsWith(u"Root "_s), qPrintable(text));
        }
    }

    void noteTextEveryCode()
    {
        QSet<QString> texts;
        for (int n = 1; n <= 28; ++n) {
            const QString code = u"N%1"_s.arg(n, 2, 10, QLatin1Char('0'));
            const QString text = m_options.noteText(code);
            QVERIFY2(!text.isEmpty() && !text.startsWith(u"Unknown note"_s), qPrintable(code));
            texts.insert(text);
        }
        QCOMPARE(texts.size(), 28);
        for (int n = 1; n <= 18; ++n) {
            const QString code = u"E%1"_s.arg(n, 2, 10, QLatin1Char('0'));
            QVERIFY2(!m_options.noteText(code).startsWith(u"Unknown note"_s), qPrintable(code));
        }
        QVERIFY(!m_options.noteText(u"kind"_s).startsWith(u"Unknown note"_s));
        QCOMPARE(m_options.noteText(u"N99"_s), u"Unknown note N99"_s);
    }

    // LoginManager's state "error": a sentence for every code, other texts as they are.
    void loginErrorText()
    {
        QCOMPARE(m_options.loginErrorText(u"E18"_s), m_options.noteText(u"E18"_s));
        QCOMPARE(m_options.loginErrorText(u"E05"_s), m_options.noteText(u"E05"_s));
        QSet<QString> texts;
        for (const QString &code : {u"write"_s, u"remove"_s, u"missing"_s, u"E-unitname"_s}) {
            const QString text = m_options.loginErrorText(code);
            QVERIFY2(text.contains(u' ') && text.endsWith(u'.') && text != code, qPrintable(text));
            texts.insert(text);
        }
        QCOMPARE(texts.size(), 4);
        const QString dbus = m_options.loginErrorText(u"org.freedesktop.systemd1.UnitMasked"_s);
        QVERIFY2(dbus.contains(u"systemd, which starts items at login"_s) && dbus.contains(u"org.freedesktop.systemd1.UnitMasked"_s), qPrintable(dbus));
        QCOMPARE(m_options.loginErrorText(u"Something else went wrong."_s), u"Something else went wrong."_s);
        QCOMPARE(m_options.loginErrorText(QString()), QString());
    }

    void newId()
    {
        QSet<QString> ids;
        const QRegularExpression re(u"^[0-9a-f]{8}$"_s);
        for (int i = 0; i < 200; ++i) {
            const QString id = m_options.newId();
            QVERIFY2(re.match(id).hasMatch(), qPrintable(id));
            ids.insert(id);
        }
        QVERIFY(ids.size() > 190);
    }

    void shortcuts()
    {
        const QKeySequence seq(Qt::META | Qt::ALT | Qt::Key_B);
        const QString portable = m_options.portableShortcut(QVariant::fromValue(seq));
        QCOMPARE(portable, u"Meta+Alt+B"_s);
        QCOMPARE(m_options.portableShortcut(QVariant(m_options.nativeShortcut(portable))), portable);
        QCOMPARE(QKeySequence::fromString(m_options.nativeShortcut(portable), QKeySequence::NativeText), seq);
        QCOMPARE(m_options.portableShortcut(QVariant()), QString());
        QCOMPARE(m_options.nativeShortcut(QString()), QString());
    }
};

QTEST_MAIN(TestRunOptions) // QKeySequence native text needs a QGuiApplication (offscreen)
#include "tst_runoptions.moc"
