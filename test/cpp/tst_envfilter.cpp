// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_envfilter: isDangerous and buildRootEnv.

#include <QObject>
#include <QTest>

#include <algorithm>

#include "envfilter.h"
#include "pathcheck.h"

using slbsafety::buildRootEnv;
using slbsafety::isDangerous;

namespace
{
using Env = std::vector<std::string>;

std::vector<std::string> build(const Env &req, bool allow = false, std::vector<std::string> *dropped = nullptr, const std::string &wl = {},
                               const std::string &x11 = {}, const std::string &xa = {}, const std::string &rt = {})
{
    return buildRootEnv(req, allow, wl, x11, xa, rt, dropped);
}

bool has(const Env &env, const std::string &entry)
{
    return std::find(env.begin(), env.end(), entry) != env.end();
}

bool hasName(const Env &env, const std::string &name)
{
    return std::any_of(env.begin(), env.end(), [&](const std::string &e) {
        return e.compare(0, name.size() + 1, name + "=") == 0;
    });
}

const Env kBase = {std::string("PATH=") + slbsafety::kRootPath, "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/sh"};
}

class TestEnvFilter : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void exactNames()
    {
        for (const char *n : {"GCONV_PATH", "PERL5LIB", "PERLLIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "NODE_PATH", "BASH_ENV",
                              "ENV", "GIO_MODULE_DIR", "GIO_EXTRA_MODULES", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "LUA_PATH",
                              "LUA_CPATH", "GTK_PATH", "GTK_MODULES", "GST_PLUGIN_PATH", "GLIBC_TUNABLES", "PATH", "IFS", "SHELLOPTS", "PS4",
                              "TMPDIR", "QML2_IMPORT_PATH", "QML_IMPORT_PATH", "GDK_PIXBUF_MODULE_FILE", "GDK_PIXBUF_MODULEDIR",
                              "GTK_IM_MODULE_FILE", "OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
                              "JDK_JAVA_OPTIONS", "CLASSPATH", "ZDOTDIR", "LESSOPEN", "LESSCLOSE", "SYSTEMD_PAGER", "PAGER", "KDEDIRS",
                              // glibc's UNSECURE_ENVVARS (honoured in a root program started by sudo), and bash's options
                              "LOCPATH", "NLSPATH", "GETCONF_DIR", "TZDIR", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS", "RESOLV_HOST_CONF",
                              "NIS_PATH", "BASHOPTS",
                              // driver, helper, hook and library paths of graphics stacks, the web engine, .NET, Wine, PHP, Guile, Tcl
                              // and Perl, the terminal database and the system bus address
                              "GBM_BACKENDS_PATH", "GBM_BACKEND", "LIBVA_DRIVERS_PATH", "LIBVA_DRIVER_NAME", "VDPAU_DRIVER_PATH", "VDPAU_DRIVER",
                              "QTWEBENGINEPROCESS_PATH", "DOTNET_STARTUP_HOOKS", "WINELOADER", "WINESERVER", "WINEDLLPATH", "PHPRC",
                              "PHP_INI_SCAN_DIR", "GUILE_LOAD_PATH", "GUILE_LOAD_COMPILED_PATH", "TCLLIBPATH", "PERL5DB", "TERMINFO",
                              "TERMINFO_DIRS", "TERMCAP", "DBUS_SYSTEM_BUS_ADDRESS"}) {
            QVERIFY2(isDangerous(n), n);
        }
    }

    void driverAndHelperPathsAreDropped()
    {
        // a root program must not load a driver, start a helper or talk to a bus the caller names
        std::vector<std::string> dropped;
        Env env = build({"GBM_BACKENDS_PATH=/home/u/evil", "QTWEBENGINEPROCESS_PATH=/home/u/evil/x", "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/home/u/bus",
                         "TERMINFO=/home/u/.terminfo", "FOO=bar"},
                        false, &dropped);
        QCOMPARE(env.size(), kBase.size() + 1);
        QVERIFY(has(env, "FOO=bar"));
        QCOMPARE(dropped, (std::vector<std::string>{"GBM_BACKENDS_PATH", "QTWEBENGINEPROCESS_PATH", "DBUS_SYSTEM_BUS_ADDRESS", "TERMINFO"}));
        // only "pass every variable" lets them through (and an approval then lists them as dangerous)
        env = build({"GBM_BACKENDS_PATH=/home/u/evil", "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/home/u/bus"}, true);
        QVERIFY(has(env, "GBM_BACKENDS_PATH=/home/u/evil"));
        QVERIFY(has(env, "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/home/u/bus"));
        QVERIFY(slbsafety::isDangerousEntry("WINESERVER", "/home/u/wineserver"));
    }

    void timeZoneFile()
    {
        // TZ names a zone (fine) or a file (glibc reads it): only the zone passes without the flag
        std::vector<std::string> dropped;
        Env env = build({"TZ=Europe/Amsterdam", "LC_TIME=C"}, false, &dropped);
        QVERIFY(has(env, "TZ=Europe/Amsterdam"));
        QVERIFY(dropped.empty());
        for (const char *value : {"/home/u/zone", ":/home/u/zone", "../../home/u/zone", ":Europe/../../../tmp/x"}) {
            dropped.clear();
            env = build({std::string("TZ=") + value}, false, &dropped);
            QVERIFY2(!hasName(env, "TZ"), value);
            QCOMPARE(dropped, std::vector<std::string>{"TZ"});
            QVERIFY(slbsafety::isDangerousEntry("TZ", value));
            // with every variable passed it reaches the program (and an approval sees it as dangerous)
            QVERIFY(has(build({std::string("TZ=") + value}, true), std::string("TZ=") + value));
        }
        QVERIFY(!slbsafety::isDangerousEntry("TZ", ":Europe/Amsterdam"));
        QVERIFY(!slbsafety::isDangerousEntry("TZ", "CET-1CEST"));
        QVERIFY(!isDangerous("TZ"));
        QVERIFY(slbsafety::isDangerousEntry("LD_PRELOAD", "x"));
        QVERIFY(!slbsafety::isDangerousEntry("EDITOR", "/usr/bin/vim"));
    }

    void prefixes()
    {
        for (const char *n : {"LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "LD_", "MALLOC_CHECK_", "MALLOC_PERTURB_", "PYTHONPATH", "PYTHONSTARTUP",
                              "PYTHON", "PYTHONHOME", "LIBGL_DRIVERS_PATH", "__EGL_VENDOR_LIBRARY_FILENAMES",
                              "__GLX_VENDOR_LIBRARY_NAME", "VK_ICD_FILENAMES", "VK_LAYER_PATH", "GST_PLUGIN_PATH_1_0", "GST_PLUGIN_SYSTEM_PATH",
                              "LUA_INIT", "LUA_INIT_5_4", "GIT_EXEC_PATH", "GIT_CONFIG_GLOBAL"}) {
            QVERIFY2(isDangerous(n), n);
        }
    }

    void notDangerous()
    {
        for (const char *n : {"PYTHONUNBUFFERED", "LDFLAGS", "LD", "ld_preload", "MY_PATH", "path", "LANG", "TERM", "COLORTERM", "QT_QPA_PLATFORM",
                              "GDK_BACKEND", "MALLOC", "ENVIRONMENT", "GITHUB_TOKEN", "VKD3D", "XDG_DATA_DIRS", "EDITOR"}) {
            QVERIFY2(!isDangerous(n), n);
        }
    }

    void emptyRequest()
    {
        std::vector<std::string> dropped;
        const Env env = build({}, false, &dropped);
        QCOMPARE(env, kBase);
        QVERIFY(dropped.empty());
        QVERIFY(!hasName(env, "XDG_RUNTIME_DIR"));
        QVERIFY(!hasName(env, "DBUS_SESSION_BUS_ADDRESS"));
    }

    void localeAndTerm()
    {
        std::vector<std::string> dropped;
        Env env = build({"LANG=de_DE.UTF-8", "LC_ALL=C.UTF-8", "LANGUAGE=de:en", "TERM=xterm-256color", "LC_TIME=en_GB.UTF-8"}, false, &dropped);
        QVERIFY(has(env, "LANG=de_DE.UTF-8"));
        QVERIFY(has(env, "LC_ALL=C.UTF-8"));
        QVERIFY(has(env, "LANGUAGE=de:en"));
        QVERIFY(has(env, "TERM=xterm-256color"));
        QVERIFY(has(env, "LC_TIME=en_GB.UTF-8"));
        QVERIFY(dropped.empty());

        dropped.clear();
        env = build({"LANG=/tmp/evil", "LC_ALL=a%n", "LANGUAGE=..", "TERM=../../x", "LC_CTYPE=x..y"}, true, &dropped);
        QCOMPARE(env, kBase);
        QCOMPARE(dropped, (std::vector<std::string>{"LANG", "LC_ALL", "LANGUAGE", "TERM", "LC_CTYPE"}));
    }

    void fixedNames()
    {
        const Env req = {"PATH=/evil", "HOME=/home/u", "USER=u", "LOGNAME=u", "SHELL=/bin/zsh", "XDG_RUNTIME_DIR=/run/user/1000",
                         "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "SUPERLAUNCHBOX_INVOKING_UID=0", "SUPERLAUNCHBOX_RUN_ID=x",
                         "PKEXEC_UID=0", "SUDO_UID=0", "SUDO_GID=0", "SUDO_USER=root", "SUDO_COMMAND=/bin/sh", "WAYLAND_DISPLAY=/run/user/1000/wayland-0",
                         "DISPLAY=:0", "XAUTHORITY=/home/u/.Xauthority"};
        for (bool allow : {false, true}) {
            std::vector<std::string> dropped;
            const Env env = build(req, allow, &dropped);
            QCOMPARE(env, kBase);
            QCOMPARE(dropped.size(), req.size());
            for (const std::string &entry : req) {
                const std::string name = entry.substr(0, entry.find('='));
                QVERIFY2(std::find(dropped.begin(), dropped.end(), name) != dropped.end(), name.c_str());
            }
        }
    }

    void dangerousAllowed()
    {
        std::vector<std::string> dropped;
        Env env = build({"LD_PRELOAD=x", "FOO=bar"}, false, &dropped);
        QVERIFY(!hasName(env, "LD_PRELOAD"));
        QVERIFY(has(env, "FOO=bar"));
        QCOMPARE(dropped, std::vector<std::string>{"LD_PRELOAD"});

        dropped.clear();
        env = build({"LD_PRELOAD=x", "PATH=/evil"}, true, &dropped);
        QVERIFY(has(env, "LD_PRELOAD=x"));
        QCOMPARE(env.front(), std::string("PATH=") + slbsafety::kRootPath);
        QCOMPARE(std::count_if(env.begin(), env.end(), [](const std::string &e) { return e.rfind("PATH=", 0) == 0; }), 1);
        QCOMPARE(dropped, std::vector<std::string>{"PATH"});
    }

    void display()
    {
        Env env = build({}, false, nullptr, "/run/user/1000/wayland-0", ":0", "/run/user/1000/xauth_abc", "/run/superlaunchbox/runtime-root");
        QVERIFY(has(env, "WAYLAND_DISPLAY=/run/user/1000/wayland-0"));
        QVERIFY(has(env, "DISPLAY=:0"));
        QVERIFY(has(env, "XAUTHORITY=/run/user/1000/xauth_abc"));
        QVERIFY(has(env, "XDG_RUNTIME_DIR=/run/superlaunchbox/runtime-root"));
        // order: base, requested, then display names
        QCOMPARE(std::vector<std::string>(env.begin(), env.begin() + 5), kBase);

        env = build({}, false, nullptr, "", "", "", "");
        for (const char *n : {"WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR"}) {
            QVERIFY(!hasName(env, n));
        }
    }

    void invalidNames()
    {
        std::vector<std::string> dropped;
        const Env env = build({"1A=x", "A-B=y", "A=B=C", "=empty", "NOEQUALS", "_ok=1", "a1=2"}, false, &dropped);
        QVERIFY(has(env, "A=B=C"));
        QVERIFY(has(env, "_ok=1"));
        QVERIFY(has(env, "a1=2"));
        QVERIFY(!hasName(env, "1A"));
        QVERIFY(!hasName(env, "A-B"));
        QCOMPARE(env.size(), kBase.size() + 3);
        QCOMPARE(dropped, (std::vector<std::string>{"1A", "A-B", "NOEQUALS"}));
    }

    void duplicates()
    {
        const Env env = build({"FOO=1", "BAR=2", "FOO=3"});
        QCOMPARE(env.size(), kBase.size() + 2);
        QCOMPARE(env[kBase.size()], std::string("FOO=3"));
        QCOMPARE(env[kBase.size() + 1], std::string("BAR=2"));
    }

    void controlCharacters()
    {
        std::vector<std::string> dropped;
        std::string withNul = "NUL=a";
        withNul.push_back('\0');
        withNul.append("b");
        const Env env = build({"NL=line1\nline2", withNul}, false, &dropped);
        QVERIFY(has(env, "NL=line1\nline2"));
        QVERIFY(!hasName(env, "NUL"));
        QCOMPARE(dropped, std::vector<std::string>{"NUL"});
    }

    void nullDroppedPointer()
    {
        const Env env = build({"LD_PRELOAD=x", "PATH=/x", "1=bad"}, false, nullptr);
        QCOMPARE(env, kBase);
    }
};

QTEST_GUILESS_MAIN(TestEnvFilter)
#include "tst_envfilter.moc"
