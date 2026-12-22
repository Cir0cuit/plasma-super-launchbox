// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_envbuilder: the layer order (base environment, runner, output buffering, item, run mode,
// activation token), forced vs soft mode variables, dropList(), the minimal list with inheritEnv =
// false (other names land in `unset`), invalid names and values (silent for the base, E15 for item
// and runner entries through CommandBuilder, runner entries also dropped by EnvBuilder itself),
// root filtering (dangerous names as src/safety/envfilter defines them), and $ % ~ passed literally.

#include <QObject>
#include <QTest>

#include "apicheck.h"
#include "commandbuilder.h"
#include "envbuilder.h"
#include "fixtures.h"

using namespace SLB;

namespace
{
QProcessEnvironment base()
{
    QProcessEnvironment e;
    e.insert(QStringLiteral("HOME"), QStringLiteral("/home/alice"));
    e.insert(QStringLiteral("PATH"), QStringLiteral("/usr/local/bin:/usr/bin:/bin"));
    e.insert(QStringLiteral("LANG"), QStringLiteral("en_US.UTF-8"));
    e.insert(QStringLiteral("LC_TIME"), QStringLiteral("de_DE.UTF-8"));
    e.insert(QStringLiteral("DISPLAY"), QStringLiteral(":0"));
    e.insert(QStringLiteral("WAYLAND_DISPLAY"), QStringLiteral("wayland-0"));
    e.insert(QStringLiteral("XAUTHORITY"), QStringLiteral("/run/user/1000/xauth_AbCdEf"));
    e.insert(QStringLiteral("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("unix:path=/run/user/1000/bus"));
    e.insert(QStringLiteral("EDITOR"), QStringLiteral("vim"));
    e.insert(QStringLiteral("TERM"), QStringLiteral("xterm-256color"));
    e.insert(QStringLiteral("COLORTERM"), QStringLiteral("truecolor"));
    e.insert(QStringLiteral("INVOCATION_ID"), QStringLiteral("abc"));
    e.insert(QStringLiteral("JOURNAL_STREAM"), QStringLiteral("8:123"));
    e.insert(QStringLiteral("PWD"), QStringLiteral("/home/alice"));
    e.insert(QStringLiteral("SHLVL"), QStringLiteral("1"));
    e.insert(QStringLiteral("_"), QStringLiteral("/usr/bin/plasmashell"));
    e.insert(QStringLiteral("XDG_ACTIVATION_TOKEN"), QStringLiteral("stale"));
    e.insert(QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("stale"));
    e.insert(QStringLiteral("BAD-NAME"), QStringLiteral("x"));
    e.insert(QStringLiteral("BADVALUE"), QStringLiteral("a\nb"));
    e.insert(QStringLiteral("TABVALUE"), QStringLiteral("a\tb"));
    return e;
}

EffectiveSettings settings(const char *mode = "detached")
{
    EffectiveSettings s;
    s.runMode = QString::fromLatin1(mode);
    s.inheritEnv = true;
    s.unbufferedOutput = QStringLiteral("auto");
    return s;
}

QMap<QString, QString> asMap(const QStringList &set)
{
    QMap<QString, QString> m;
    for (const QString &e : set) {
        const qsizetype eq = e.indexOf(QLatin1Char('='));
        m.insert(e.left(eq), e.mid(eq + 1));
    }
    return m;
}

ProgramResolver::Result prog(const QStringList &argv = {QStringLiteral("/usr/bin/tool")}, int idx = 0)
{
    ProgramResolver::Result r;
    r.argv = argv;
    r.itemArgIndex = idx;
    return r;
}
}

class TestEnvBuilder : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void dropList()
    {
        const QStringList d = EnvBuilder::dropList();
        for (const char *n : {"INVOCATION_ID", "JOURNAL_STREAM", "SYSTEMD_EXEC_PID", "MANAGERPID", "NOTIFY_SOCKET", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES",
                              "WATCHDOG_PID", "WATCHDOG_USEC", "MEMORY_PRESSURE_WATCH", "MEMORY_PRESSURE_WRITE", "CREDENTIALS_DIRECTORY", "RUNTIME_DIRECTORY",
                              "STATE_DIRECTORY", "CACHE_DIRECTORY", "LOGS_DIRECTORY", "CONFIGURATION_DIRECTORY", "PIDFILE", "TRIGGER_UNIT", "TRIGGER_PATH",
                              "TRIGGER_TIMER_REALTIME_USEC", "TRIGGER_TIMER_MONOTONIC_USEC", "PWD", "OLDPWD", "SHLVL", "_", "DESKTOP_STARTUP_ID",
                              "XDG_ACTIVATION_TOKEN"}) {
            QVERIFY2(d.contains(QString::fromLatin1(n)), n);
        }
        QCOMPARE(d.size(), 29);
    }

    void inheritAndDrop()
    {
        const auto r = EnvBuilder::build(settings(), prog(), base(), QStringLiteral("tok-1"), false);
        const auto m = asMap(r.set);
        // sorted, unique names
        QStringList names = m.keys();
        QStringList fromSet;
        for (const QString &e : r.set) {
            fromSet << e.section(QLatin1Char('='), 0, 0);
        }
        QCOMPARE(fromSet, names);
        for (const QString &n : EnvBuilder::dropList()) {
            if (n != QLatin1String("XDG_ACTIVATION_TOKEN")) {
                QVERIFY2(!m.contains(n), qPrintable(n));
            }
        }
        QCOMPARE(m.value(QStringLiteral("XDG_ACTIVATION_TOKEN")), QStringLiteral("tok-1")); // the launch's token, not the stale base value
        QCOMPARE(m.value(QStringLiteral("EDITOR")), QStringLiteral("vim"));
        QCOMPARE(m.value(QStringLiteral("TERM")), QStringLiteral("xterm-256color"));
        QCOMPARE(m.value(QStringLiteral("TABVALUE")), QStringLiteral("a\tb"));
        QVERIFY(!m.contains(QStringLiteral("BAD-NAME")));
        QVERIFY(!m.contains(QStringLiteral("BADVALUE")));
        QVERIFY(r.unset.isEmpty());
    }

    void noTokenUnsetsActivation()
    {
        const auto r = EnvBuilder::build(settings(), prog(), base(), QString(), false);
        QCOMPARE(r.unset, QStringList({QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("XDG_ACTIVATION_TOKEN")}));
        QVERIFY(!asMap(r.set).contains(QStringLiteral("XDG_ACTIVATION_TOKEN")));
    }

    void minimalList()
    {
        EffectiveSettings s = settings();
        s.inheritEnv = false;
        const auto r = EnvBuilder::build(s, prog(), base(), QStringLiteral("t"), false);
        const auto m = asMap(r.set);
        QCOMPARE(m.keys(),
                 QStringList({QStringLiteral("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("DISPLAY"), QStringLiteral("HOME"), QStringLiteral("LANG"),
                              QStringLiteral("LC_TIME"), QStringLiteral("PATH"), QStringLiteral("WAYLAND_DISPLAY"), QStringLiteral("XAUTHORITY"),
                              QStringLiteral("XDG_ACTIVATION_TOKEN")}));
        // every other valid base name is unset; drop-list names are not (the manager does not have them)
        QCOMPARE(r.unset, QStringList({QStringLiteral("COLORTERM"), QStringLiteral("EDITOR"), QStringLiteral("TABVALUE"), QStringLiteral("TERM")}));
    }

    void layerOrder()
    {
        EffectiveSettings s = settings("headless");
        s.headlessOffscreenToolkits = true;
        ProgramResolver::Result p = prog();
        p.setEnv = {QStringLiteral("EDITOR=nano"), QStringLiteral("WINEDEBUG=-all"), QStringLiteral("QT_QPA_PLATFORM=wayland")};
        p.unsetEnv = {QStringLiteral("LC_TIME")};
        s.env.insert(QStringLiteral("WINEDEBUG"), QStringLiteral("+relay")); // item beats runner
        s.env.insert(QStringLiteral("SDL_VIDEODRIVER"), QStringLiteral("wayland")); // item beats a soft mode variable
        s.env.insert(QStringLiteral("XDG_SESSION_TYPE"), QStringLiteral("wayland")); // a forced mode variable beats the item
        s.env.insert(QStringLiteral("EDITOR"), std::nullopt); // item unset beats runner
        s.env.insert(QStringLiteral("NEW"), QStringLiteral("$HOME %h ~ `x`")); // literal
        const auto r = EnvBuilder::build(s, p, base(), QStringLiteral("tok"), false);
        const auto m = asMap(r.set);
        QCOMPARE(m.value(QStringLiteral("WINEDEBUG")), QStringLiteral("+relay"));
        QCOMPARE(m.value(QStringLiteral("SDL_VIDEODRIVER")), QStringLiteral("wayland"));
        QCOMPARE(m.value(QStringLiteral("XDG_SESSION_TYPE")), QStringLiteral("tty"));
        QCOMPARE(m.value(QStringLiteral("QT_QPA_PLATFORM")), QStringLiteral("offscreen")); // a soft mode variable beats the runner
        QCOMPARE(m.value(QStringLiteral("WAYLAND_DISPLAY")), QStringLiteral("superlaunchbox-no-display"));
        QCOMPARE(m.value(QStringLiteral("NEW")), QStringLiteral("$HOME %h ~ `x`"));
        QVERIFY(!m.contains(QStringLiteral("EDITOR")));
        QVERIFY(!m.contains(QStringLiteral("LC_TIME")));
        QVERIFY(!m.contains(QStringLiteral("DISPLAY")));
        QVERIFY(!m.contains(QStringLiteral("XAUTHORITY")));
        QVERIFY(!m.contains(QStringLiteral("XDG_ACTIVATION_TOKEN"))); // headless: never a token
        QCOMPARE(r.unset,
                 QStringList({QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("DISPLAY"), QStringLiteral("EDITOR"), QStringLiteral("LC_TIME"),
                              QStringLiteral("XAUTHORITY"), QStringLiteral("XDG_ACTIVATION_TOKEN")}));
    }

    void headlessVariants()
    {
        EffectiveSettings s = settings("headless");
        auto m = asMap(EnvBuilder::build(s, prog(), base(), QString(), false).set);
        QVERIFY(!m.contains(QStringLiteral("QT_QPA_PLATFORM")));
        QVERIFY(!m.contains(QStringLiteral("SDL_VIDEODRIVER")));
        QVERIFY(!m.contains(QStringLiteral("GDK_BACKEND")));
        s.headlessXvfb = true;
        s.headlessOffscreenToolkits = true; // ignored with Xvfb
        m = asMap(EnvBuilder::build(s, prog(), base(), QString(), false).set);
        QCOMPARE(m.value(QStringLiteral("XDG_SESSION_TYPE")), QStringLiteral("x11"));
        QCOMPARE(m.value(QStringLiteral("QT_QPA_PLATFORM")), QStringLiteral("xcb"));
        QCOMPARE(m.value(QStringLiteral("GDK_BACKEND")), QStringLiteral("x11"));
        QCOMPARE(m.value(QStringLiteral("SDL_VIDEODRIVER")), QStringLiteral("x11"));
        QCOMPARE(m.value(QStringLiteral("ELECTRON_OZONE_PLATFORM_HINT")), QStringLiteral("x11"));
        QCOMPARE(m.value(QStringLiteral("WAYLAND_DISPLAY")), QStringLiteral("superlaunchbox-no-display"));
        // Xvfb outside headless is ignored
        s.runMode = QStringLiteral("detached");
        m = asMap(EnvBuilder::build(s, prog(), base(), QString(), false).set);
        QCOMPARE(m.value(QStringLiteral("WAYLAND_DISPLAY")), QStringLiteral("wayland-0"));
        QVERIFY(!m.contains(QStringLiteral("GDK_BACKEND")));
    }

    void buffering()
    {
        EffectiveSettings s = settings();
        QVERIFY(!asMap(EnvBuilder::build(s, prog(), base(), QString(), false).set).contains(QStringLiteral("PYTHONUNBUFFERED")));
        // auto: python interpreter before the item, or a .py item
        auto py = prog({QStringLiteral("/usr/bin/python3.13"), QStringLiteral("/x/run")}, 1);
        QCOMPARE(asMap(EnvBuilder::build(s, py, base(), QString(), false).set).value(QStringLiteral("PYTHONUNBUFFERED")), QStringLiteral("1"));
        auto pyfile = prog({QStringLiteral("/x/tool.PY")}, 0);
        QCOMPARE(asMap(EnvBuilder::build(s, pyfile, base(), QString(), false).set).value(QStringLiteral("PYTHONUNBUFFERED")), QStringLiteral("1"));
        // soft: the item's own value wins
        s.env.insert(QStringLiteral("PYTHONUNBUFFERED"), QStringLiteral("0"));
        QCOMPARE(asMap(EnvBuilder::build(s, py, base(), QString(), false).set).value(QStringLiteral("PYTHONUNBUFFERED")), QStringLiteral("0"));
        s.env.clear();
        // on: every program; off: nothing; terminal: nothing
        s.unbufferedOutput = QStringLiteral("on");
        QCOMPARE(asMap(EnvBuilder::build(s, prog(), base(), QString(), false).set).value(QStringLiteral("PYTHONUNBUFFERED")), QStringLiteral("1"));
        s.unbufferedOutput = QStringLiteral("off");
        QVERIFY(!asMap(EnvBuilder::build(s, py, base(), QString(), false).set).contains(QStringLiteral("PYTHONUNBUFFERED")));
        s.unbufferedOutput = QStringLiteral("on");
        s.runMode = QStringLiteral("terminal");
        QVERIFY(!asMap(EnvBuilder::build(s, py, base(), QString(), false).set).contains(QStringLiteral("PYTHONUNBUFFERED")));
    }

    void terminalDropsTermVariables()
    {
        const auto m = asMap(EnvBuilder::build(settings("terminal"), prog(), base(), QStringLiteral("t"), false).set);
        QVERIFY(!m.contains(QStringLiteral("TERM")));
        QVERIFY(!m.contains(QStringLiteral("COLORTERM")));
        QVERIFY(m.contains(QStringLiteral("EDITOR")));
    }

    void terminalNeverUnsetsTermVariables_data()
    {
        QTest::addColumn<bool>("inheritEnv");
        QTest::addColumn<bool>("itemUnsets");
        QTest::addColumn<bool>("runnerUnsets");
        QTest::newRow("inherit") << true << false << false;
        QTest::newRow("no-inherit") << false << false << false;
        QTest::newRow("no-inherit, item unsets") << false << true << false;
        QTest::newRow("inherit, runner unsets") << true << false << true;
        QTest::newRow("all three") << false << true << true;
    }

    void terminalNeverUnsetsTermVariables()
    {
        QFETCH(bool, inheritEnv);
        QFETCH(bool, itemUnsets);
        QFETCH(bool, runnerUnsets);
        EffectiveSettings s = settings("terminal");
        s.inheritEnv = inheritEnv;
        if (itemUnsets) {
            s.env.insert(QStringLiteral("TERM"), std::nullopt);
            s.env.insert(QStringLiteral("COLORTERM"), QStringLiteral("24bit"));
        }
        ProgramResolver::Result p = prog();
        if (runnerUnsets) {
            p.unsetEnv << QStringLiteral("TERM") << QStringLiteral("COLORTERM");
        }
        QProcessEnvironment b = base();
        b.insert(QStringLiteral("TERM"), QStringLiteral("dumb")); // what plasmashell's environment carries
        const auto r = EnvBuilder::build(s, p, b, QStringLiteral("t"), false);
        const auto m = asMap(r.set);
        for (const QString &n : {QStringLiteral("TERM"), QStringLiteral("COLORTERM")}) {
            QVERIFY2(!m.contains(n), qPrintable(n));
            QVERIFY2(!r.unset.contains(n), qPrintable(n));
        }
        // other names still follow inheritEnv
        QCOMPARE(r.unset.contains(QStringLiteral("EDITOR")), !inheritEnv);
        // outside terminal mode a base TERM is unset as any other name
        s.runMode = QStringLiteral("detached");
        s.env.clear();
        s.inheritEnv = false;
        QVERIFY(EnvBuilder::build(s, prog(), b, QString(), false).unset.contains(QStringLiteral("TERM")));
    }

    void rootBase()
    {
        EffectiveSettings s = settings();
        s.runAsRoot = true;
        ProgramResolver::Result p = prog();
        p.setEnv = {QStringLiteral("APPIMAGE_EXTRACT_AND_RUN=1"), QStringLiteral("PATH=/evil")};
        s.env.insert(QStringLiteral("FOO"), QStringLiteral("bar"));
        s.env.insert(QStringLiteral("HOME"), QStringLiteral("/tmp/evil"));
        s.env.insert(QStringLiteral("DISPLAY"), QStringLiteral(":9"));
        s.env.insert(QStringLiteral("SUDO_USER"), QStringLiteral("x"));
        s.env.insert(QStringLiteral("GONE"), std::nullopt);
        s.allowDangerousEnv = true; // never lifts the fixed names
        const auto r = EnvBuilder::build(s, p, base(), QStringLiteral("tok"), true);
        QCOMPARE(r.set,
                 QStringList({QStringLiteral("APPIMAGE_EXTRACT_AND_RUN=1"), QStringLiteral("FOO=bar"), QStringLiteral("LANG=en_US.UTF-8"),
                              QStringLiteral("LC_TIME=de_DE.UTF-8")}));
        QVERIFY(r.unset.isEmpty()); // the root environment starts empty
        // the token goes along only with rootDisplay
        s.rootDisplay = true;
        QVERIFY(asMap(EnvBuilder::build(s, p, base(), QStringLiteral("tok"), true).set).contains(QStringLiteral("XDG_ACTIVATION_TOKEN")));
        s.runMode = QStringLiteral("headless");
        QVERIFY(!asMap(EnvBuilder::build(s, p, base(), QStringLiteral("tok"), true).set).contains(QStringLiteral("XDG_ACTIVATION_TOKEN")));
        // headless root: no display variables from the run mode (fixed names), session type
        // still forced
        const auto hm = asMap(EnvBuilder::build(s, p, base(), QString(), true).set);
        QVERIFY(!hm.contains(QStringLiteral("WAYLAND_DISPLAY")));
        QCOMPARE(hm.value(QStringLiteral("XDG_SESSION_TYPE")), QStringLiteral("tty"));
    }

    void rootDangerous()
    {
        EffectiveSettings s = settings();
        s.runAsRoot = true;
        s.env.insert(QStringLiteral("LD_PRELOAD"), QStringLiteral("/tmp/x.so"));
        s.env.insert(QStringLiteral("PYTHONPATH"), QStringLiteral("/tmp"));
        s.env.insert(QStringLiteral("PYTHONUNBUFFERED"), QStringLiteral("1"));
        s.env.insert(QStringLiteral("OK"), QStringLiteral("1"));
        auto m = asMap(EnvBuilder::build(s, prog(), base(), QString(), true).set);
        QVERIFY(!m.contains(QStringLiteral("LD_PRELOAD")));
        QVERIFY(!m.contains(QStringLiteral("PYTHONPATH")));
        QVERIFY(m.contains(QStringLiteral("PYTHONUNBUFFERED")));
        QVERIFY(m.contains(QStringLiteral("OK")));
        s.allowDangerousEnv = true;
        m = asMap(EnvBuilder::build(s, prog(), base(), QString(), true).set);
        QVERIFY(m.contains(QStringLiteral("LD_PRELOAD")));
        QVERIFY(m.contains(QStringLiteral("PYTHONPATH")));
    }

    void invalidItemEntryIsE15()
    {
        LaunchInput in;
        in.item = Test::item(QStringLiteral("/home/alice/bin/tool"), Kind::Elf);
        in.settings = settings();
        in.settings.env.insert(QStringLiteral("GOOD"), QStringLiteral("1"));
        in.settings.env.insert(QStringLiteral("BAD"), QStringLiteral("line\nbreak"));
        BuildContext ctx;
        ctx.token = QStringLiteral("k3x9q2ma");
        ctx.runId = QStringLiteral("0123456789abcdef");
        ctx.tools = Test::fakeTools();
        ctx.paths.runtimeBase = QStringLiteral("/run/user/1000/superlaunchbox");
        LaunchPlan p = CommandBuilder::build(in, ctx);
        QCOMPARE(p.kind, LaunchPlan::Kind::Invalid);
        QCOMPARE(p.error, QStringLiteral("E15"));
        QCOMPARE(p.errorArgs, QStringList{QStringLiteral("BAD")});
        in.settings.env.remove(QStringLiteral("BAD"));
        in.settings.env.insert(QStringLiteral("1BAD"), QStringLiteral("x"));
        p = CommandBuilder::build(in, ctx);
        QCOMPARE(p.error, QStringLiteral("E15"));
        QCOMPARE(p.errorArgs, QStringList{QStringLiteral("1BAD")});
        in.settings.env.remove(QStringLiteral("1BAD"));
        in.settings.env.insert(QStringLiteral("TAB"), QStringLiteral("a\tb"));
        QCOMPARE(CommandBuilder::build(in, ctx).kind, LaunchPlan::Kind::UserUnit);
    }

    // Runner entries are checked too: their values come from item settings (winePrefix,
    // pythonVenv, …)
    void invalidRunnerEntryIsDropped()
    {
        ProgramResolver::Result p = prog();
        p.setEnv = {QStringLiteral("WINEPREFIX=/home/alice/G/x\nExecStartPost=/tmp/evil"), QStringLiteral("CR=a\rb"), QStringLiteral("DEL=a\x7f"),
                    QStringLiteral("1BAD=x"), QStringLiteral("=x"), QStringLiteral("GOOD=a\tb")};
        p.unsetEnv = {QStringLiteral("BAD\nNAME"), QStringLiteral("PYTHONHOME")};
        const auto r = EnvBuilder::build(settings(), p, QProcessEnvironment(), QString(), false);
        const auto m = asMap(r.set);
        QCOMPARE(m.value(QStringLiteral("GOOD")), QStringLiteral("a\tb"));
        for (const char *n : {"WINEPREFIX", "CR", "DEL", "1BAD", ""}) {
            QVERIFY2(!m.contains(QString::fromLatin1(n)), n);
        }
        QVERIFY(r.unset.contains(QStringLiteral("PYTHONHOME")));
        QVERIFY(!r.unset.contains(QStringLiteral("BAD\nNAME")));
        for (const QString &e : r.set + r.unset) {
            QVERIFY2(!e.contains(QLatin1Char('\n')) && !e.contains(QLatin1Char('\r')), qPrintable(e));
        }
    }

    void invalidRunnerEntryIsE15_data()
    {
        QTest::addColumn<QString>("what");
        QTest::addColumn<QString>("value");
        QTest::addColumn<QString>("name");
        QTest::newRow("winePrefix LF") << "wine" << "/home/alice/G/x\nExecStartPost=/tmp/evil\n#" << "WINEPREFIX";
        QTest::newRow("winePrefix CR") << "wine" << "/home/alice/G/x\r" << "WINEPREFIX";
        QTest::newRow("wineDebug LF") << "winedebug" << "-all\nX=1" << "WINEDEBUG";
        QTest::newRow("venv LF") << "venv" << "/home/alice/p\nExecStartPost=/tmp/evil2\n#/.venv" << "VIRTUAL_ENV";
        QTest::newRow("umu protonPath LF") << "umu" << "/opt/GE\nExecStartPost=/tmp/evil3" << "PROTONPATH";
        QTest::newRow("winePrefix TAB ok") << "wine" << "/home/alice/G/a\tb" << "";
    }

    void invalidRunnerEntryIsE15()
    {
        QFETCH(QString, what);
        QFETCH(QString, value);
        QFETCH(QString, name);
        LaunchInput in;
        in.settings = settings();
        in.settings.runner = QStringLiteral("auto");
        if (what == QLatin1String("venv")) {
            in.item = Test::item(QStringLiteral("/home/alice/p/run.py"), Kind::Script);
            in.item.executable = false;
            in.item.hints.interpreter = QStringLiteral("/usr/bin/env");
            in.item.hints.interpreterArg = QStringLiteral("python3");
            in.item.hints.interpreterProgram = QStringLiteral("python3");
            in.item.hints.extension = QStringLiteral("py");
            in.settings.pythonVenv = value;
        } else {
            in.item = Test::item(QStringLiteral("/home/alice/G/x.exe"), Kind::Exe);
            in.item.executable = false;
            in.item.hints.peExtensionRole = QStringLiteral("exe");
            if (what == QLatin1String("wine")) {
                in.item.hints.winePrefix = value;
            } else if (what == QLatin1String("winedebug")) {
                in.settings.wineDebug = value;
            } else {
                in.settings.runner = QStringLiteral("umu");
                in.settings.protonPath = value;
            }
        }
        BuildContext ctx;
        ctx.token = QStringLiteral("k3x9q2ma");
        ctx.runId = QStringLiteral("0123456789abcdef");
        ctx.tools = Test::fakeTools();
        ctx.paths.runtimeBase = QStringLiteral("/run/user/1000/superlaunchbox");
        QProcessEnvironment e;
        e.insert(QStringLiteral("PATH"), QStringLiteral("/usr/bin:/bin"));
        ctx.baseEnv = e;
        const LaunchPlan p = CommandBuilder::build(in, ctx);
        if (name.isEmpty()) {
            QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
            return;
        }
        QCOMPARE(p.kind, LaunchPlan::Kind::Invalid);
        QCOMPARE(p.error, QStringLiteral("E15"));
        QCOMPARE(p.errorArgs.value(0), name);
    }
};

QTEST_GUILESS_MAIN(TestEnvBuilder)
#include "tst_envbuilder.moc"
