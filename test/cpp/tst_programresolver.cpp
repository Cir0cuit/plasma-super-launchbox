// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_programresolver: one case per row of the runner table, root PATH lookup (a ~/bin/python3
// shadow is not picked for root), venv with env and absolute shebangs, BOM/CRLF substitution, the
// AppImage mode decision table, Proton compat-path rules and custom placeholders. Program lookups
// search a scratch bin directory given as the base PATH; nothing is executed.

#include <QObject>
#include <QTest>

#include "fixtures.h"
#include "programresolver.h"

using namespace SLB;

namespace
{
const QString kHome = QStringLiteral("/home/alice");

struct Env {
    Test::TempTree tree;
    QString userBin, rootBin;
    Env()
    {
        userBin = tree.mkdir(QStringLiteral("userbin"));
        rootBin = tree.mkdir(QStringLiteral("rootbin"));
        for (const char *n : {"bash", "python3", "node", "perl", "java", "flatpak", "wine", "umu-run", "sh", "deno"}) {
            tree.write(QStringLiteral("userbin/") + QString::fromLatin1(n), "#!/bin/sh\nexit 0\n", 0755);
        }
        for (const char *n : {"python3", "java", "sh"}) {
            tree.write(QStringLiteral("rootbin/") + QString::fromLatin1(n), "#!/bin/sh\nexit 0\n", 0755);
        }
        tree.write(QStringLiteral("userbin/notexec"), "x", 0644);
    }
    QProcessEnvironment base() const
    {
        QProcessEnvironment e;
        e.insert(QStringLiteral("PATH"), userBin + QStringLiteral(":/nonexistent"));
        e.insert(QStringLiteral("HOME"), kHome);
        return e;
    }
    ToolSnapshot tools() const
    {
        ToolSnapshot t = Test::fakeTools();
        t.rootPath = rootBin;
        return t;
    }
};

EffectiveSettings defaults()
{
    EffectiveSettings s;
    s.runMode = QStringLiteral("detached");
    s.runner = QStringLiteral("auto");
    s.appImageMode = QStringLiteral("auto");
    s.wineDebug = QStringLiteral("-all");
    s.inheritEnv = true;
    return s;
}

LaunchInput input(const QString &path, Kind kind, bool exec = true)
{
    LaunchInput in;
    in.item = Test::item(path, kind);
    in.item.executable = exec;
    in.settings = defaults();
    return in;
}

ProgramResolver::Result run(const Env &env, const LaunchInput &in)
{
    return ProgramResolver::resolve(in, env.tools(), env.base(), kHome);
}

LaunchInput shebang(const QString &path, const QString &interp, const QString &arg, const QString &program, bool exec)
{
    LaunchInput in = input(path, Kind::Script, exec);
    in.item.hints.interpreter = interp;
    in.item.hints.interpreterArg = arg;
    in.item.hints.interpreterProgram = program;
    in.item.hints.extension = path.section(QLatin1Char('.'), -1) == path ? QString() : path.section(QLatin1Char('.'), -1);
    return in;
}
}

class TestProgramResolver : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void elf()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/Apps/tool"), Kind::Elf);
        in.settings.args = {QStringLiteral("--a")};
        in.extraArgs = {QStringLiteral("b c")};
        auto r = run(env, in);
        QVERIFY(r.error.isEmpty());
        QCOMPARE(r.argv, QStringList({QStringLiteral("/home/alice/Apps/tool"), QStringLiteral("--a"), QStringLiteral("b c")}));
        QCOMPARE(r.itemArgIndex, 0);
        QCOMPARE(r.runner, QStringLiteral("direct"));
        QCOMPARE(r.workDirDefault, QStringLiteral("/home/alice/Apps"));
        QVERIFY(r.notes.isEmpty());

        in.item.hints.foreignArch = true;
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("S18")});

        // not executable, dynamic: through the loader (N08)
        in = input(QStringLiteral("/home/alice/Apps/tool"), Kind::Elf, false);
        in.item.hints.elfInterp = QStringLiteral("/lib64/ld-linux-x86-64.so.2");
        r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/lib64/ld-linux-x86-64.so.2"), QStringLiteral("/home/alice/Apps/tool")}));
        QCOMPARE(r.itemArgIndex, 1);
        QCOMPARE(r.runner, QStringLiteral("interpreter"));
        QCOMPARE(r.notes, QStringList{QStringLiteral("N08")});

        // not executable, static: E03
        in.item.hints.elfInterp.clear();
        r = run(env, in);
        QCOMPARE(r.error, QStringLiteral("E03"));
        QVERIFY(r.argv.isEmpty());
    }

    void shellDirect()
    {
        Env env;
        LaunchInput in = shebang(QStringLiteral("/home/alice/bin/backup.sh"), QStringLiteral("/usr/bin/bash"), QString(), QStringLiteral("bash"), true);
        in.item.kind = Kind::Shell;
        in.settings.args = {QStringLiteral("--full")};
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/home/alice/bin/backup.sh"), QStringLiteral("--full")}));
        QCOMPARE(r.itemArgIndex, 0);
        QCOMPARE(r.runner, QStringLiteral("direct"));
    }

    void brokenShebang_data()
    {
        QTest::addColumn<QString>("problem");
        QTest::addColumn<bool>("exec");
        QTest::newRow("crlf +x") << QStringLiteral("crlf") << true;
        QTest::newRow("bom +x") << QStringLiteral("bom") << true;
        QTest::newRow("too-long +x") << QStringLiteral("too-long") << true;
        QTest::newRow("crlf not +x") << QStringLiteral("crlf") << false;
    }

    void brokenShebang()
    {
        QFETCH(QString, problem);
        QFETCH(bool, exec);
        Env env;
        LaunchInput in = shebang(QStringLiteral("/home/alice/bin/win.sh"), QStringLiteral("/bin/bash"), QString(), QStringLiteral("bash"), exec);
        in.item.hints.shebangProblem = problem;
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({env.userBin + QStringLiteral("/bash"), QStringLiteral("/home/alice/bin/win.sh")}));
        QCOMPARE(r.itemArgIndex, 1);
        QVERIFY(r.notes.contains(QStringLiteral("N07")));
        QCOMPARE(r.notes.contains(QStringLiteral("S16")), exec);
        // nothing usable from the shebang: extension map
        in.item.hints.interpreterProgram.clear();
        r = run(env, in);
        QCOMPARE(r.argv.first(), QStringLiteral("/usr/bin/bash")); // .sh without shebang: tools.bash
    }

    void shebangNotExecutable()
    {
        Env env;
        LaunchInput in = shebang(QStringLiteral("/home/alice/bin/t.sh"), QStringLiteral("/bin/bash"), QStringLiteral("-e -u"), QStringLiteral("bash"), false);
        in.settings.args = {QStringLiteral("x")};
        auto r = run(env, in);
        // kernel semantics: the shebang argument is ONE word
        QCOMPARE(r.argv, QStringList({QStringLiteral("/bin/bash"), QStringLiteral("-e -u"), QStringLiteral("/home/alice/bin/t.sh"), QStringLiteral("x")}));
        QCOMPARE(r.itemArgIndex, 2);
        QCOMPARE(r.runner, QStringLiteral("interpreter"));
        in.item.hints.interpreterArg.clear();
        r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/bin/bash"), QStringLiteral("/home/alice/bin/t.sh"), QStringLiteral("x")}));
        QCOMPARE(r.itemArgIndex, 1);
        // interpreterArgs replace the shebang argument
        in.settings.interpreterArgs = {QStringLiteral("-x")};
        QCOMPARE(run(env, in).argv, QStringList({QStringLiteral("/bin/bash"), QStringLiteral("-x"), QStringLiteral("/home/alice/bin/t.sh"), QStringLiteral("x")}));
    }

    void envShebangKeepsTheProgram()
    {
        // interpreterArgs replace the options of the first line, never the program env starts
        Env env;
        LaunchInput in = shebang(QStringLiteral("/home/alice/bin/t.py"), QStringLiteral("/usr/bin/env"), QStringLiteral("python3"), QStringLiteral("python3"), false);
        in.settings.interpreterArgs = {QStringLiteral("-u")};
        in.extraArgs = {QStringLiteral("x")};
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({env.userBin + QStringLiteral("/python3"), QStringLiteral("-u"), QStringLiteral("/home/alice/bin/t.py"), QStringLiteral("x")}));
        QCOMPARE(r.itemArgIndex, 2);
        QCOMPARE(r.runner, QStringLiteral("interpreter"));
        // env -S: the program's own options go, the program stays
        in.item.hints.interpreterArg = QStringLiteral("-S python3 -I -B");
        QCOMPARE(run(env, in).argv, r.argv);
        in.item.hints.interpreterArg = QStringLiteral("-Spython3 -I");
        QCOMPARE(run(env, in).argv, r.argv);
        // ... and so does what env itself is told
        in.item.hints.interpreterArg = QStringLiteral("-S -u LANG MODE=fast python3 -I");
        r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/usr/bin/env"), QStringLiteral("-u"), QStringLiteral("LANG"), QStringLiteral("MODE=fast"),
                                      QStringLiteral("python3"), QStringLiteral("-u"), QStringLiteral("/home/alice/bin/t.py"), QStringLiteral("x")}));
        QCOMPARE(r.itemArgIndex, 6);
        // a program that is not installed is named
        in.item.hints.interpreterArg = QStringLiteral("no-such-program");
        in.item.hints.interpreterProgram = QStringLiteral("no-such-program");
        r = run(env, in);
        QCOMPARE(r.error, QStringLiteral("E05"));
        QCOMPARE(r.errorArgs.value(0), QStringLiteral("no-such-program"));
        // without interpreterArgs the line runs as the kernel would run it
        in.settings.interpreterArgs.clear();
        in.item.hints.interpreterArg = QStringLiteral("python3");
        QCOMPARE(run(env, in).argv.mid(0, 2), QStringList({QStringLiteral("/usr/bin/env"), QStringLiteral("python3")}));
    }

    void noShebang()
    {
        Env env;
        LaunchInput in = shebang(QStringLiteral("/home/alice/bin/t.sh"), QString(), QString(), QString(), false);
        in.item.kind = Kind::Shell;
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/usr/bin/bash"), QStringLiteral("/home/alice/bin/t.sh")}));
        ToolSnapshot t = env.tools();
        t.bash.clear(); // shNoShebang falls back to sh
        r = ProgramResolver::resolve(in, t, env.base(), kHome);
        QCOMPARE(r.argv.first(), env.userBin + QStringLiteral("/sh"));
        // extension rows with arguments
        in = shebang(QStringLiteral("/home/alice/x.awk"), QString(), QString(), QString(), false);
        ToolSnapshot withAwk = env.tools();
        env.tree.write(QStringLiteral("userbin/awk"), "#!/bin/sh\n", 0755);
        r = ProgramResolver::resolve(in, withAwk, env.base(), kHome);
        QCOMPARE(r.argv, QStringList({env.userBin + QStringLiteral("/awk"), QStringLiteral("-f"), QStringLiteral("/home/alice/x.awk")}));
        QCOMPARE(r.itemArgIndex, 2);
        // .ts: first found of deno run, bun, npx tsx
        in = shebang(QStringLiteral("/home/alice/x.ts"), QString(), QString(), QString(), false);
        r = run(env, in);
        QCOMPARE(r.argv, QStringList({env.userBin + QStringLiteral("/deno"), QStringLiteral("run"), QStringLiteral("/home/alice/x.ts")}));
        // unknown extension and the disabled .pm row: E04
        in = shebang(QStringLiteral("/home/alice/x.zzz"), QString(), QString(), QString(), false);
        QCOMPARE(run(env, in).error, QStringLiteral("E04"));
        in = shebang(QStringLiteral("/home/alice/Mod.pm"), QString(), QString(), QString(), false);
        QCOMPARE(run(env, in).error, QStringLiteral("E04"));
        // interpreter not installed: E05 with the name
        in = shebang(QStringLiteral("/home/alice/x.rb"), QString(), QString(), QString(), false);
        r = run(env, in);
        QCOMPARE(r.error, QStringLiteral("E05"));
        QCOMPARE(r.errorArgs, QStringList({QStringLiteral("ruby"), QString()}));
    }

    void explicitInterpreter()
    {
        Env env;
        LaunchInput in = shebang(QStringLiteral("/home/alice/x.js"), QStringLiteral("/usr/bin/env"), QStringLiteral("node"), QStringLiteral("node"), true);
        in.settings.runner = QStringLiteral("interpreter");
        in.settings.interpreter = QStringLiteral("node");
        in.settings.interpreterArgs = {QStringLiteral("--inspect"), QStringLiteral("--x")};
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({env.userBin + QStringLiteral("/node"), QStringLiteral("--inspect"), QStringLiteral("--x"), QStringLiteral("/home/alice/x.js")}));
        QCOMPARE(r.itemArgIndex, 3);
        // relative path with a slash is refused
        in.settings.interpreter = QStringLiteral("bin/node");
        QCOMPARE(run(env, in).error, QStringLiteral("E05"));
        // a non-executable file on PATH is not a program
        in.settings.interpreter = QStringLiteral("notexec");
        QCOMPARE(run(env, in).error, QStringLiteral("E05"));
        // absolute: taken as given
        in.settings.interpreter = QStringLiteral("/opt/node/bin/node");
        QCOMPARE(run(env, in).argv.first(), QStringLiteral("/opt/node/bin/node"));
    }

    void rootPathLookup()
    {
        Env env;
        LaunchInput in = shebang(QStringLiteral("/srv/tool.py"), QString(), QString(), QString(), false);
        auto r = run(env, in);
        QCOMPARE(r.argv.first(), env.userBin + QStringLiteral("/python3"));
        in.settings.runAsRoot = true;
        r = run(env, in);
        QCOMPARE(r.argv.first(), env.rootBin + QStringLiteral("/python3")); // the user's shadow is never consulted
        // root uses the canonical path; the working directory stays the link's directory
        in.item.path = QStringLiteral("/home/alice/link/tool.py");
        in.item.canonicalPath = QStringLiteral("/srv/real/tool.py");
        r = run(env, in);
        QCOMPARE(r.argv.at(1), QStringLiteral("/srv/real/tool.py"));
        QCOMPARE(r.workDirDefault, QStringLiteral("/home/alice/link"));
        in.settings.runAsRoot = false;
        QCOMPARE(run(env, in).argv.at(1), QStringLiteral("/home/alice/link/tool.py"));
    }

    void venv()
    {
        Env env;
        const QString venv = QStringLiteral("/home/alice/tools/scrape/.venv");
        // shebang through env, not executable
        LaunchInput in = shebang(QStringLiteral("/home/alice/tools/scrape/scrape.py"), QStringLiteral("/usr/bin/env"), QStringLiteral("python3"),
                                 QStringLiteral("python3"), false);
        in.settings.pythonVenv = venv;
        in.extraArgs = {QStringLiteral("--pages"), QStringLiteral("3"), QStringLiteral("new items")};
        auto r = run(env, in);
        QCOMPARE(r.argv,
                 QStringList({venv + QStringLiteral("/bin/python"), QStringLiteral("/home/alice/tools/scrape/scrape.py"), QStringLiteral("--pages"),
                              QStringLiteral("3"), QStringLiteral("new items")}));
        QCOMPARE(r.itemArgIndex, 1);
        QCOMPARE(r.setEnv, QStringList({QStringLiteral("VIRTUAL_ENV=") + venv, QStringLiteral("PATH=") + venv + QStringLiteral("/bin:") + env.userBin
                                                                                  + QStringLiteral(":/nonexistent")}));
        QCOMPARE(r.unsetEnv, QStringList{QStringLiteral("PYTHONHOME")});
        // env -S keeps the words after the program; plain env drops them
        in.item.hints.interpreterArg = QStringLiteral("-S python3 -u -X dev");
        QCOMPARE(run(env, in).argv.mid(0, 4),
                 QStringList({venv + QStringLiteral("/bin/python"), QStringLiteral("-u"), QStringLiteral("-X"), QStringLiteral("dev")}));
        in.item.hints.interpreterArg = QStringLiteral("-S VAR=1 python3 -u");
        QCOMPARE(run(env, in).argv.mid(0, 2), QStringList({venv + QStringLiteral("/bin/python"), QStringLiteral("-u")}));
        // absolute shebang: the argument is kept
        in.item.hints.interpreter = QStringLiteral("/usr/bin/python3");
        in.item.hints.interpreterArg = QStringLiteral("-u");
        QCOMPARE(run(env, in).argv.mid(0, 3), QStringList({venv + QStringLiteral("/bin/python"), QStringLiteral("-u"), QStringLiteral("/home/alice/tools/scrape/scrape.py")}));
        // executable with a good shebang: run directly with its arguments, only the venv env
        in.item.executable = true;
        r = run(env, in);
        QCOMPARE(r.argv,
                 QStringList({QStringLiteral("/home/alice/tools/scrape/scrape.py"), QStringLiteral("--pages"), QStringLiteral("3"), QStringLiteral("new items")}));
        QCOMPARE(r.itemArgIndex, 0);
        QCOMPARE(r.runner, QStringLiteral("direct"));
        QCOMPARE(r.setEnv, QStringList({QStringLiteral("VIRTUAL_ENV=") + venv, QStringLiteral("PATH=") + venv + QStringLiteral("/bin:") + env.userBin
                                                                                  + QStringLiteral(":/nonexistent")}));
        QCOMPARE(r.unsetEnv, QStringList{QStringLiteral("PYTHONHOME")});
        QVERIFY(r.notes.isEmpty());
        // ... also with an env shebang
        in.item.hints.interpreter = QStringLiteral("/usr/bin/env");
        in.item.hints.interpreterArg = QStringLiteral("python3");
        r = run(env, in);
        QCOMPARE(r.argv.first(), QStringLiteral("/home/alice/tools/scrape/scrape.py"));
        QCOMPARE(r.runner, QStringLiteral("direct"));
        QCOMPARE(r.setEnv.size(), 2);
        // ... and as root: argv[0] is the script, so nothing changes and no N23
        in.settings.runAsRoot = true;
        r = run(env, in);
        QCOMPARE(r.argv.first(), QStringLiteral("/home/alice/tools/scrape/scrape.py"));
        QCOMPARE(r.runner, QStringLiteral("direct"));
        QVERIFY(r.setEnv.isEmpty());
        QVERIFY(r.unsetEnv.isEmpty());
        QVERIFY(!r.notes.contains(QStringLiteral("N23")));
        in.settings.runAsRoot = false;
        // ... a non-python shebang gets no venv env
        in.item.hints.interpreter = QStringLiteral("/bin/bash");
        in.item.hints.interpreterArg.clear();
        in.item.hints.interpreterProgram = QStringLiteral("bash");
        QVERIFY(run(env, in).setEnv.isEmpty());
        // "auto" takes the detected venv, "none" none
        in.item.executable = false;
        in.item.hints.interpreter = QStringLiteral("/usr/bin/env");
        in.item.hints.interpreterArg = QStringLiteral("python3");
        in.item.hints.interpreterProgram = QStringLiteral("python3");
        in.settings.pythonVenv = QStringLiteral("auto");
        in.item.hints.venvPath = venv;
        QCOMPARE(run(env, in).argv.first(), venv + QStringLiteral("/bin/python"));
        in.settings.pythonVenv = QStringLiteral("none");
        QCOMPARE(run(env, in).argv.first(), QStringLiteral("/usr/bin/env"));
        // extension-map interpreter python3 → venv
        in = shebang(QStringLiteral("/home/alice/x.py"), QString(), QString(), QString(), false);
        in.settings.pythonVenv = venv;
        QCOMPARE(run(env, in).argv.first(), venv + QStringLiteral("/bin/python"));
        // a non-python interpreter ignores the venv
        in = shebang(QStringLiteral("/home/alice/x.sh"), QStringLiteral("/bin/bash"), QString(), QStringLiteral("bash"), false);
        in.settings.pythonVenv = venv;
        r = run(env, in);
        QCOMPARE(r.argv.first(), QStringLiteral("/bin/bash"));
        QVERIFY(r.setEnv.isEmpty());
        // root: only argv[0] changes (N23)
        in = shebang(QStringLiteral("/srv/x.py"), QStringLiteral("/usr/bin/env"), QStringLiteral("python3"), QStringLiteral("python3"), false);
        in.settings.pythonVenv = venv;
        in.settings.runAsRoot = true;
        r = run(env, in);
        QCOMPARE(r.argv.first(), venv + QStringLiteral("/bin/python"));
        QVERIFY(r.setEnv.isEmpty());
        QVERIFY(r.unsetEnv.isEmpty());
        QCOMPARE(r.notes, QStringList{QStringLiteral("N23")});
    }

    void appImageModes_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<bool>("root");
        QTest::addColumn<bool>("needsLibfuse2");
        QTest::addColumn<bool>("libfuse2");
        QTest::addColumn<QString>("runtime");
        QTest::addColumn<bool>("fusermount");
        QTest::addColumn<int>("type");
        QTest::addColumn<bool>("extract");
        QTest::addColumn<QStringList>("notes");
        QTest::newRow("auto ok") << "auto" << false << false << true << "static" << true << 2 << false << QStringList();
        QTest::newRow("auto root") << "auto" << true << false << true << "static" << true << 2 << true << QStringList{QStringLiteral("N05")};
        QTest::newRow("auto libfuse2 missing") << "auto" << false << true << false << "dynamic" << true << 2 << true << QStringList{QStringLiteral("N05")};
        QTest::newRow("auto libfuse2 present") << "auto" << false << true << true << "dynamic" << false << 2 << false << QStringList();
        QTest::newRow("auto static no fusermount") << "auto" << false << false << true << "static" << false << 2 << true << QStringList{QStringLiteral("N05")};
        QTest::newRow("extract chosen") << "extract" << false << false << true << "static" << true << 2 << true << QStringList();
        QTest::newRow("fuse forced, missing") << "fuse" << false << false << true << "static" << false << 2 << false << QStringList{QStringLiteral("S24")};
        QTest::newRow("type 1 root") << "auto" << true << false << true << "" << true << 1 << false << QStringList{QStringLiteral("N06")};
    }

    void appImageModes()
    {
        QFETCH(QString, mode);
        QFETCH(bool, root);
        QFETCH(bool, needsLibfuse2);
        QFETCH(bool, libfuse2);
        QFETCH(QString, runtime);
        QFETCH(bool, fusermount);
        QFETCH(int, type);
        QFETCH(bool, extract);
        QFETCH(QStringList, notes);
        Env env;
        LaunchInput in = input(QStringLiteral("/opt/apps/X-x86_64.AppImage"), Kind::AppImage);
        in.settings.appImageMode = mode;
        in.settings.runAsRoot = root;
        in.item.hints.appImageNeedsLibfuse2 = needsLibfuse2;
        in.item.hints.appImageRuntime = runtime;
        in.item.hints.appImageType = type;
        ToolSnapshot t = env.tools();
        t.libfuse2 = libfuse2;
        t.fusermount = fusermount;
        const auto r = ProgramResolver::resolve(in, t, env.base(), kHome);
        QVERIFY(r.error.isEmpty());
        QCOMPARE(r.argv, QStringList{QStringLiteral("/opt/apps/X-x86_64.AppImage")});
        QCOMPARE(r.setEnv.contains(QStringLiteral("APPIMAGE_EXTRACT_AND_RUN=1")), extract);
        QCOMPARE(r.notes, notes);
    }

    void appImageNotExecutable()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/opt/apps/X.AppImage"), Kind::AppImage, false);
        QCOMPARE(run(env, in).error, QStringLiteral("E03"));
        in.item.executable = true;
        in.item.hints.appImageTruncated = true;
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("S19")});
    }

    void desktop()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/Desktop/htop.desktop"), Kind::Desktop);
        in.desktopArgv = {QStringLiteral("/usr/bin/htop"), QStringLiteral("-d"), QStringLiteral("10")};
        in.desktopWorkDir = QStringLiteral("/tmp");
        auto r = run(env, in);
        QCOMPARE(r.argv, in.desktopArgv);
        QCOMPARE(r.itemArgIndex, 0);
        QCOMPARE(r.runner, QStringLiteral("desktop"));
        QCOMPARE(r.workDirDefault, QStringLiteral("/tmp"));
        in.desktopWorkDir.clear();
        QCOMPARE(run(env, in).workDirDefault, kHome);
        // N18: arguments the Exec line did not take, as DesktopEntry::expandExec recorded it
        in.settings.args = {QStringLiteral("/home/alice/file.txt")};
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("N18")});
        in.desktopArgv << QStringLiteral("--open=/home/alice/file.txt"); // Exec=… --open=%f
        in.desktopArgsPassed = true;
        QVERIFY(run(env, in).notes.isEmpty());
        // the words of the line do not decide it: a fixed word that contains a dropped argument
        // (Exec=… --profile=/home/alice/.app, argument /home/alice), or an empty argument
        in.desktopArgv.last() = QStringLiteral("--profile=/home/alice/.app");
        in.desktopArgsPassed = false;
        in.settings.args = {QStringLiteral("/home/alice")};
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("N18")});
        in.settings.args = {QString()};
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("N18")});
        // prompted arguments count like the fixed ones, and no arguments means no note
        in.settings.args.clear();
        in.extraArgs = {QStringLiteral("notes.txt")};
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("N18")});
        in.extraArgs.clear();
        QVERIFY(run(env, in).notes.isEmpty());
        // N28: the line took the files, and options given with them were left out; when it took
        // nothing, N18 alone says so
        in.settings.args = {QStringLiteral("/home/alice/file.txt"), QStringLiteral("--new-window")};
        in.desktopArgsPassed = true;
        in.desktopOptionsLeftOut = true;
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("N28")});
        in.desktopArgsPassed = false;
        in.desktopOptionsLeftOut = false;
        QCOMPARE(run(env, in).notes, QStringList{QStringLiteral("N18")});
        in.settings.args.clear();
        // a bare Exec program is looked up on PATH
        in.desktopArgv = {QStringLiteral("node"), QStringLiteral("x")};
        QCOMPARE(run(env, in).argv.first(), env.userBin + QStringLiteral("/node"));
        // SubstituteUID: hint only
        in.item.hints.desktopSubstituteUid = true;
        QVERIFY(run(env, in).notes.contains(QStringLiteral("S28")));
        // nothing expanded: E12
        in.desktopArgv.clear();
        QCOMPARE(run(env, in).error, QStringLiteral("E12"));
    }

    void wine()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/Games/drive_c/Program Files/Tool/tool.exe"), Kind::Exe);
        in.item.hints.winePrefix = QStringLiteral("/home/alice/Games");
        in.item.hints.peExtensionRole = QStringLiteral("exe");
        ToolSnapshot t = env.tools();
        t.umuRun.clear(); // auto → wine
        auto r = ProgramResolver::resolve(in, t, env.base(), kHome);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/usr/bin/wine"), QStringLiteral("/home/alice/Games/drive_c/Program Files/Tool/tool.exe")}));
        QCOMPARE(r.itemArgIndex, 1);
        QCOMPARE(r.runner, QStringLiteral("wine"));
        QCOMPARE(r.setEnv, QStringList({QStringLiteral("WINEPREFIX=/home/alice/Games"), QStringLiteral("WINEDEBUG=-all")}));
        QCOMPARE(r.workDirDefault, QStringLiteral("/home/alice/Games/drive_c/Program Files/Tool"));
        // msi and bat roles
        in.item.hints.peExtensionRole = QStringLiteral("msi");
        r = ProgramResolver::resolve(in, t, env.base(), kHome);
        QCOMPARE(r.argv.mid(0, 3), QStringList({QStringLiteral("/usr/bin/wine"), QStringLiteral("msiexec"), QStringLiteral("/i")}));
        QCOMPARE(r.itemArgIndex, 3);
        in.item.hints.peExtensionRole = QStringLiteral("bat");
        r = ProgramResolver::resolve(in, t, env.base(), kHome);
        QCOMPARE(r.argv.mid(0, 3), QStringList({QStringLiteral("/usr/bin/wine"), QStringLiteral("cmd"), QStringLiteral("/c")}));
        // the setting beats the detected prefix; no prefix, no WINEPREFIX; empty WINEDEBUG not set
        in.item.hints.peExtensionRole = QStringLiteral("exe");
        in.settings.winePrefix = QStringLiteral("/home/alice/.wine-x");
        QVERIFY(ProgramResolver::resolve(in, t, env.base(), kHome).setEnv.contains(QStringLiteral("WINEPREFIX=/home/alice/.wine-x")));
        in.settings.winePrefix.clear();
        in.item.hints.winePrefix.clear();
        in.settings.wineDebug.clear();
        QVERIFY(ProgramResolver::resolve(in, t, env.base(), kHome).setEnv.isEmpty());
        // wineBinary is looked up on PATH; missing wine → E05 with the install hint id
        in.settings.wineBinary = QStringLiteral("wine");
        QCOMPARE(ProgramResolver::resolve(in, t, env.base(), kHome).argv.first(), env.userBin + QStringLiteral("/wine"));
        in.settings.wineBinary = QStringLiteral("wine64");
        r = ProgramResolver::resolve(in, t, env.base(), kHome);
        QCOMPARE(r.error, QStringLiteral("E05"));
        QCOMPARE(r.errorArgs, QStringList({QStringLiteral("wine64"), QStringLiteral("wine")}));
        // root: E11 when wine exists, E05 first when it does not
        in.settings.wineBinary.clear();
        in.settings.runAsRoot = true;
        QCOMPARE(ProgramResolver::resolve(in, t, env.base(), kHome).error, QStringLiteral("E11"));
        in.settings.wineBinary = QStringLiteral("wine64");
        QCOMPARE(ProgramResolver::resolve(in, t, env.base(), kHome).error, QStringLiteral("E05"));
    }

    void proton()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/Downloads/setup.exe"), Kind::Exe);
        in.settings.runner = QStringLiteral("proton");
        in.settings.protonPath = QStringLiteral("/home/alice/.steam/root/steamapps/common/Proton 9.0");
        in.settings.winePrefix = QStringLiteral("/home/alice/Games/prefixes/setup");
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/home/alice/.steam/root/steamapps/common/Proton 9.0/proton"), QStringLiteral("waitforexitandrun"),
                                      QStringLiteral("/home/alice/Downloads/setup.exe")}));
        QCOMPARE(r.itemArgIndex, 2);
        QCOMPARE(r.setEnv, QStringList({QStringLiteral("STEAM_COMPAT_DATA_PATH=/home/alice/Games/prefixes/setup"),
                                        QStringLiteral("STEAM_COMPAT_CLIENT_INSTALL_PATH=/home/alice/.local/share/Steam"), QStringLiteral("WINEDEBUG=-all")}));
        // the proton script itself may be given
        in.settings.protonPath = QStringLiteral("/opt/Proton/proton");
        QCOMPARE(run(env, in).argv.first(), QStringLiteral("/opt/Proton/proton"));
        // a pfx prefix: compat data is its parent
        in.settings.winePrefix = QStringLiteral("/home/alice/compat/game/pfx");
        QCOMPARE(run(env, in).setEnv.first(), QStringLiteral("STEAM_COMPAT_DATA_PATH=/home/alice/compat/game"));
        // no prefix: the data location default
        in.settings.winePrefix.clear();
        QCOMPARE(run(env, in).setEnv.first(), QStringLiteral("STEAM_COMPAT_DATA_PATH=/home/alice/.local/share/superlaunchbox/prefixes/proton-default"));
        QProcessEnvironment b = env.base();
        b.insert(QStringLiteral("XDG_DATA_HOME"), QStringLiteral("/data/alice"));
        QCOMPARE(ProgramResolver::resolve(in, env.tools(), b, kHome).setEnv.first(),
                 QStringLiteral("STEAM_COMPAT_DATA_PATH=/data/alice/superlaunchbox/prefixes/proton-default"));
        // no Steam: N22 and no client path
        ToolSnapshot t = env.tools();
        t.steamRoot.clear();
        r = ProgramResolver::resolve(in, t, env.base(), kHome);
        QCOMPARE(r.notes, QStringList{QStringLiteral("N22")});
        for (const QString &e : r.setEnv) {
            QVERIFY(!e.startsWith(QLatin1String("STEAM_COMPAT_CLIENT_INSTALL_PATH")));
        }
        // no Proton directory: E05
        in.settings.protonPath.clear();
        QCOMPARE(run(env, in).error, QStringLiteral("E05"));
    }

    void umu()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/Downloads/setup.exe"), Kind::Exe);
        in.settings.runner = QStringLiteral("umu");
        in.settings.protonPath = QStringLiteral("/home/alice/.steam/root/compatibilitytools.d/GE-Proton10-4");
        in.settings.winePrefix = QStringLiteral("/home/alice/Games/prefixes/setup");
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/usr/bin/umu-run"), QStringLiteral("/home/alice/Downloads/setup.exe")}));
        QCOMPARE(r.itemArgIndex, 1);
        QCOMPARE(r.setEnv, QStringList({QStringLiteral("GAMEID=umu-default"), QStringLiteral("WINEPREFIX=/home/alice/Games/prefixes/setup"),
                                        QStringLiteral("PROTONPATH=/home/alice/.steam/root/compatibilitytools.d/GE-Proton10-4"), QStringLiteral("WINEDEBUG=-all")}));
        in.settings.protonPath = QStringLiteral("GE-Proton");
        in.settings.winePrefix.clear();
        QCOMPARE(run(env, in).setEnv, QStringList({QStringLiteral("GAMEID=umu-default"), QStringLiteral("PROTONPATH=GE-Proton"), QStringLiteral("WINEDEBUG=-all")}));
        // auto prefers umu-run when installed
        in.settings.runner = QStringLiteral("auto");
        QCOMPARE(run(env, in).runner, QStringLiteral("umu"));
    }

    void java()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/apps/tool.jar"), Kind::Jar, false);
        in.item.hints.jarRunnable = true;
        in.settings.args = {QStringLiteral("-v")};
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({env.userBin + QStringLiteral("/java"), QStringLiteral("-jar"), QStringLiteral("/home/alice/apps/tool.jar"), QStringLiteral("-v")}));
        QCOMPARE(r.itemArgIndex, 2);
        // $JAVA_HOME/bin/java when executable
        const QString jdk = env.tree.mkdir(QStringLiteral("jdk/bin"));
        env.tree.write(QStringLiteral("jdk/bin/java"), "#!/bin/sh\n", 0755);
        QProcessEnvironment b = env.base();
        b.insert(QStringLiteral("JAVA_HOME"), env.tree.path(QStringLiteral("jdk")));
        QCOMPARE(ProgramResolver::resolve(in, env.tools(), b, kHome).argv.first(), jdk + QStringLiteral("/java"));
        // root ignores JAVA_HOME and uses the root PATH
        in.settings.runAsRoot = true;
        QCOMPARE(ProgramResolver::resolve(in, env.tools(), b, kHome).argv.first(), env.rootBin + QStringLiteral("/java"));
        in.settings.runAsRoot = false;
        // javaBinary setting
        in.settings.javaBinary = QStringLiteral("/usr/lib/jvm/java-21/bin/java");
        QCOMPARE(run(env, in).argv.first(), QStringLiteral("/usr/lib/jvm/java-21/bin/java"));
        // no Main-Class: E06
        in.item.hints.jarRunnable = false;
        QCOMPARE(run(env, in).error, QStringLiteral("E06"));
    }

    void flatpak()
    {
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/Downloads/org.example.Notes.flatpakref"), Kind::FlatpakRef, false);
        in.item.hints.flatpakAppId = QStringLiteral("org.example.Notes");
        in.item.hints.flatpakBranch = QStringLiteral("stable");
        in.item.hints.flatpakInstalled = true;
        in.settings.args = {QStringLiteral("--new")};
        auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({QStringLiteral("/usr/bin/flatpak"), QStringLiteral("run"), QStringLiteral("--branch=stable"),
                                      QStringLiteral("org.example.Notes"), QStringLiteral("--new")}));
        QCOMPARE(r.itemArgIndex, -1);
        QCOMPARE(r.workDirDefault, kHome);
        in.settings.flatpakBranch = QStringLiteral("beta");
        in.settings.flatpakCommand = QStringLiteral("notes-cli");
        QCOMPARE(run(env, in).argv.mid(1, 4), QStringList({QStringLiteral("run"), QStringLiteral("--branch=beta"), QStringLiteral("--command=notes-cli"),
                                                           QStringLiteral("org.example.Notes")}));
        in.settings.flatpakBranch.clear();
        in.item.hints.flatpakBranch.clear();
        in.settings.flatpakCommand.clear();
        QCOMPARE(run(env, in).argv.mid(1, 2), QStringList({QStringLiteral("run"), QStringLiteral("org.example.Notes")}));
        // installed according to the tool snapshot only
        in.item.hints.flatpakInstalled = false;
        QCOMPARE(run(env, in).error, QStringLiteral("E08"));
        ToolSnapshot t = env.tools();
        t.flatpakApps.insert(QStringLiteral("org.example.Notes"));
        QVERIFY(ProgramResolver::resolve(in, t, env.base(), kHome).error.isEmpty());
        // bundle without an app id
        in = input(QStringLiteral("/home/alice/x.flatpak"), Kind::FlatpakBundle, false);
        QCOMPARE(run(env, in).error, QStringLiteral("E08"));
        // root: E11
        in.item.hints.flatpakAppId = QStringLiteral("org.example.Notes");
        in.item.hints.flatpakInstalled = true;
        in.settings.runAsRoot = true;
        QCOMPARE(run(env, in).error, QStringLiteral("E11"));
    }

    void custom_data()
    {
        QTest::addColumn<QString>("cmd");
        QTest::addColumn<QStringList>("argv");
        QTest::addColumn<int>("index");
        QTest::addColumn<QString>("error");
        const QString F = QStringLiteral("/home/alice/My Files/run me.sh");
        const QString D = QStringLiteral("/home/alice/My Files");
        QTest::newRow("file and args") << QStringLiteral("/opt/x/tool --in {file} {args} --end")
                                       << QStringList{QStringLiteral("/opt/x/tool"), QStringLiteral("--in"), F, QStringLiteral("a"), QStringLiteral("b c"),
                                                      QStringLiteral("--end")}
                                       << 2 << QString();
        QTest::newRow("no file") << QStringLiteral("/opt/x/tool -v") << QStringList{QStringLiteral("/opt/x/tool"), QStringLiteral("-v"), F, QStringLiteral("a"),
                                                                                    QStringLiteral("b c")}
                                 << 2 << QString();
        QTest::newRow("file, no args") << QStringLiteral("/opt/x/tool {file} -q")
                                       << QStringList{QStringLiteral("/opt/x/tool"), F, QStringLiteral("-q"), QStringLiteral("a"), QStringLiteral("b c")} << 1
                                       << QString();
        QTest::newRow("substring") << QStringLiteral("/opt/x/tool --input={file} --cwd={dir}")
                                   << QStringList{QStringLiteral("/opt/x/tool"), QStringLiteral("--input=") + F, QStringLiteral("--cwd=") + D,
                                                  QStringLiteral("a"), QStringLiteral("b c")}
                                   << 1 << QString();
        QTest::newRow("quoted placeholder") << QStringLiteral("/opt/x/tool '{file}'")
                                            << QStringList{QStringLiteral("/opt/x/tool"), F, QStringLiteral("a"), QStringLiteral("b c")} << 1 << QString();
        QTest::newRow("args in word") << QStringLiteral("/opt/x/tool --args={args}") << QStringList() << 0 << QStringLiteral("E13");
        QTest::newRow("meta") << QStringLiteral("/opt/x/tool {file} | tee x") << QStringList() << 0 << QStringLiteral("E13");
        QTest::newRow("bad quoting") << QStringLiteral("/opt/x/tool \"{file}") << QStringList() << 0 << QStringLiteral("E13");
        QTest::newRow("empty") << QString() << QStringList() << 0 << QStringLiteral("E13");
        QTest::newRow("user shell") << QStringLiteral("sh -c 'exec \"$0\" \"$@\"' {file} {args}")
                                    << QStringList{QStringLiteral("@BIN@/sh"), QStringLiteral("-c"), QStringLiteral("exec \"$0\" \"$@\""), F,
                                                   QStringLiteral("a"), QStringLiteral("b c")}
                                    << 3 << QString();
        QTest::newRow("program missing") << QStringLiteral("nosuchprog {file}") << QStringList() << 0 << QStringLiteral("E05");
    }

    void custom()
    {
        QFETCH(QString, cmd);
        QFETCH(QStringList, argv);
        QFETCH(int, index);
        QFETCH(QString, error);
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/My Files/run me.sh"), Kind::Shell);
        in.settings.runner = QStringLiteral("custom");
        in.settings.customCommand = cmd;
        in.settings.args = {QStringLiteral("a")};
        in.extraArgs = {QStringLiteral("b c")};
        const auto r = run(env, in);
        QCOMPARE(r.error, error);
        argv.replaceInStrings(QStringLiteral("@BIN@"), env.userBin);
        QCOMPARE(r.argv, argv);
        if (error.isEmpty()) {
            QCOMPARE(r.itemArgIndex, index);
            QCOMPARE(r.runner, QStringLiteral("custom"));
        }
    }

    void flatpakInstallCommand()
    {
        // "Install" is a custom-runner terminal run of the same item
        Env env;
        LaunchInput in = input(QStringLiteral("/home/alice/Downloads/org.example.Notes.flatpakref"), Kind::FlatpakRef, false);
        in.settings.runner = QStringLiteral("custom");
        in.settings.customCommand = QStringLiteral("flatpak install --user --from {file}");
        const auto r = run(env, in);
        QCOMPARE(r.argv, QStringList({env.userBin + QStringLiteral("/flatpak"), QStringLiteral("install"), QStringLiteral("--user"), QStringLiteral("--from"),
                                      QStringLiteral("/home/alice/Downloads/org.example.Notes.flatpakref")}));
        QCOMPARE(r.itemArgIndex, 4);
        QCOMPARE(r.workDirDefault, kHome);
    }

    void unknownKinds()
    {
        Env env;
        QCOMPARE(run(env, input(QStringLiteral("/x"), Kind::Unknown)).error, QStringLiteral("E02"));
        QCOMPARE(run(env, input(QStringLiteral("/x"), Kind::Chain)).error, QStringLiteral("E02"));
    }
};

QTEST_GUILESS_MAIN(TestProgramResolver)
#include "tst_programresolver.moc"
