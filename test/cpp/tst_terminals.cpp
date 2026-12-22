// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_terminals: every built-in template expanded with a working directory and title containing
// spaces, sanitizeTitle, custom templates with and without {cmd}, custom-kde, an uninstalled
// terminal (S30), the msg.* files, and an unsafe run directory (E14) through CommandBuilder. Pure:
// tool paths come from a hand-made ToolSnapshot.

#include <QObject>
#include <QTest>

#include "commandbuilder.h"
#include "fixtures.h"
#include "terminals.h"

using namespace SLB;

namespace
{
const QStringList kCmd = {QStringLiteral("/usr/local/libexec/superlaunchbox/slb-run"), QStringLiteral("/run/user/1000/superlaunchbox/k3x9q2ma/runs/0123456789abcdef")};
const QString kWd = QStringLiteral("/home/alice/My Scripts");
const QString kTitle = QStringLiteral("Back up all");

ToolSnapshot allTerminals()
{
    ToolSnapshot t = Test::fakeTools();
    t.terminals.clear();
    for (const Terminals::Template &tpl : Terminals::builtins()) {
        t.terminals << TerminalInfo{tpl.id, tpl.name, QStringLiteral("/usr/bin/") + tpl.binary, tpl.tested};
    }
    return t;
}
}

class TestTerminals : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void builtinTable()
    {
        const auto &b = Terminals::builtins();
        QStringList ids;
        for (const auto &t : b) {
            ids << t.id;
            QCOMPARE(t.argv.first(), t.binary);
            QCOMPARE(t.argv.count(QStringLiteral("{CMD}")), 1);
        }
        QCOMPARE(ids,
                 QStringList({QStringLiteral("konsole"), QStringLiteral("xterm"), QStringLiteral("kitty"), QStringLiteral("alacritty"), QStringLiteral("foot"),
                              QStringLiteral("wezterm"), QStringLiteral("gnome-terminal"), QStringLiteral("kgx"), QStringLiteral("ptyxis"),
                              QStringLiteral("xdg-terminal-exec")}));
        QVERIFY(b.at(0).tested);
        QVERIFY(b.at(1).tested);
        for (int i = 2; i < b.size(); ++i) {
            QVERIFY(!b.at(i).tested);
        }
    }

    void expandBuiltin_data()
    {
        QTest::addColumn<QString>("id");
        QTest::addColumn<QStringList>("expected");
        const QString W = kWd, T = kTitle;
        QTest::newRow("konsole") << QStringLiteral("konsole")
                                 << QStringList{QStringLiteral("/usr/bin/konsole"), QStringLiteral("--separate"), QStringLiteral("--workdir"), W,
                                                QStringLiteral("-p"), QStringLiteral("tabtitle=") + T, QStringLiteral("-e")} + kCmd;
        QTest::newRow("xterm") << QStringLiteral("xterm") << QStringList{QStringLiteral("/usr/bin/xterm"), QStringLiteral("-T"), T, QStringLiteral("-e")} + kCmd;
        QTest::newRow("kitty") << QStringLiteral("kitty")
                               << QStringList{QStringLiteral("/usr/bin/kitty"), QStringLiteral("--directory"), W, QStringLiteral("--title"), T} + kCmd;
        QTest::newRow("alacritty") << QStringLiteral("alacritty")
                                   << QStringList{QStringLiteral("/usr/bin/alacritty"), QStringLiteral("--working-directory"), W, QStringLiteral("-T"), T,
                                                  QStringLiteral("-e")} + kCmd;
        QTest::newRow("foot") << QStringLiteral("foot")
                              << QStringList{QStringLiteral("/usr/bin/foot"), QStringLiteral("--working-directory=") + W, QStringLiteral("--title=") + T} + kCmd;
        QTest::newRow("wezterm") << QStringLiteral("wezterm")
                                 << QStringList{QStringLiteral("/usr/bin/wezterm"), QStringLiteral("start"), QStringLiteral("--always-new-process"),
                                                QStringLiteral("--cwd"), W, QStringLiteral("--")} + kCmd;
        QTest::newRow("gnome-terminal") << QStringLiteral("gnome-terminal")
                                        << QStringList{QStringLiteral("/usr/bin/gnome-terminal"), QStringLiteral("--working-directory=") + W,
                                                       QStringLiteral("--title=") + T, QStringLiteral("--")} + kCmd;
        QTest::newRow("kgx") << QStringLiteral("kgx")
                             << QStringList{QStringLiteral("/usr/bin/kgx"), QStringLiteral("--working-directory=") + W, QStringLiteral("-T"), T,
                                            QStringLiteral("-e")} + kCmd;
        QTest::newRow("ptyxis") << QStringLiteral("ptyxis")
                                << QStringList{QStringLiteral("/usr/bin/ptyxis"), QStringLiteral("--new-window"), QStringLiteral("--working-directory=") + W,
                                               QStringLiteral("--title=") + T, QStringLiteral("--")} + kCmd;
        QTest::newRow("xdg-terminal-exec") << QStringLiteral("xdg-terminal-exec")
                                           << QStringList{QStringLiteral("/usr/bin/xdg-terminal-exec"), QStringLiteral("--dir=") + W, QStringLiteral("--title=") + T}
                + kCmd;
    }

    void expandBuiltin()
    {
        QFETCH(QString, id);
        QFETCH(QStringList, expected);
        QString err = QStringLiteral("x");
        QCOMPARE(Terminals::argv(id, QString(), allTerminals(), kWd, kTitle, kCmd, &err), expected);
        QVERIFY(err.isEmpty());
    }

    void defaultTerminal()
    {
        ToolSnapshot t = allTerminals();
        t.defaultTerminalId = QStringLiteral("xterm");
        QString err;
        const QStringList a = Terminals::argv(QStringLiteral("default"), QString(), t, kWd, kTitle, kCmd, &err);
        QCOMPARE(a.first(), QStringLiteral("/usr/bin/xterm"));
        QVERIFY(err.isEmpty());
        // the installed entry's path wins over the template's bare binary
        t.terminals[1].path = QStringLiteral("/opt/x11/bin/xterm");
        QCOMPARE(Terminals::argv(QStringLiteral("xterm"), QString(), t, kWd, kTitle, kCmd, &err).first(), QStringLiteral("/opt/x11/bin/xterm"));
    }

    void notInstalled()
    {
        ToolSnapshot t = Test::fakeTools(); // konsole and xterm only
        QString err;
        QVERIFY(Terminals::argv(QStringLiteral("kitty"), QString(), t, kWd, kTitle, kCmd, &err).isEmpty());
        QCOMPARE(err, QStringLiteral("S30"));
        t.defaultTerminalId.clear();
        QVERIFY(Terminals::argv(QStringLiteral("default"), QString(), t, kWd, kTitle, kCmd, &err).isEmpty());
        QCOMPARE(err, QStringLiteral("S30"));
        QVERIFY(Terminals::argv(QStringLiteral("no-such"), QString(), t, kWd, kTitle, kCmd, &err).isEmpty());
        QCOMPARE(err, QStringLiteral("S30"));
    }

    void custom_data()
    {
        QTest::addColumn<QString>("tpl");
        QTest::addColumn<QStringList>("expected");
        QTest::addColumn<QString>("error");
        QTest::newRow("with cmd") << QStringLiteral("/opt/t/term --cwd {workdir} --name '{title}' -x {cmd} --tail")
                                  << QStringList{QStringLiteral("/opt/t/term"), QStringLiteral("--cwd"), kWd, QStringLiteral("--name"), kTitle,
                                                 QStringLiteral("-x")} + kCmd + QStringList{QStringLiteral("--tail")}
                                  << QString();
        QTest::newRow("without cmd") << QStringLiteral("myterm -e") << QStringList{QStringLiteral("myterm"), QStringLiteral("-e")} + kCmd << QString();
        QTest::newRow("substring") << QStringLiteral("t --title=\"[{title}]\" --dir={workdir}")
                                   << QStringList{QStringLiteral("t"), QStringLiteral("--title=[") + kTitle + QStringLiteral("]"),
                                                  QStringLiteral("--dir=") + kWd} + kCmd
                                   << QString();
        QTest::newRow("cmd in word") << QStringLiteral("t --run={cmd}") << QStringList() << QStringLiteral("E13");
        QTest::newRow("meta") << QStringLiteral("t -e {cmd}; rm x") << QStringList() << QStringLiteral("E13");
        QTest::newRow("quoting") << QStringLiteral("t 'unbalanced") << QStringList() << QStringLiteral("E13");
        QTest::newRow("empty") << QStringLiteral("   ") << QStringList() << QStringLiteral("E13");
        QTest::newRow("sentinel") << QStringLiteral("t ") + QChar(0xE000) << QStringList() << QStringLiteral("E13");
    }

    void custom()
    {
        QFETCH(QString, tpl);
        QFETCH(QStringList, expected);
        QFETCH(QString, error);
        QString err;
        QCOMPARE(Terminals::argv(QStringLiteral("custom"), tpl, Test::fakeTools(), kWd, kTitle, kCmd, &err), expected);
        QCOMPARE(err, error);
    }

    void customKde()
    {
        ToolSnapshot t = Test::fakeTools();
        t.kdeTerminalApplication = QStringLiteral("myterm --single-instance=true \"--class=My Term\""); // a command line, as Plasma stores it
        t.defaultTerminalId = QStringLiteral("custom-kde");
        QString err;
        QCOMPARE(Terminals::argv(QStringLiteral("default"), QString(), t, kWd, kTitle, kCmd, &err),
                 (QStringList{QStringLiteral("myterm"), QStringLiteral("--single-instance=true"), QStringLiteral("--class=My Term"), QStringLiteral("-e")} + kCmd));
        QVERIFY(err.isEmpty());
        t.terminals << TerminalInfo{QStringLiteral("custom-kde"), QStringLiteral("myterm"), QStringLiteral("/opt/bin/myterm"), false};
        QCOMPARE(Terminals::argv(QStringLiteral("default"), QString(), t, kWd, kTitle, kCmd, &err),
                 (QStringList{QStringLiteral("/opt/bin/myterm"), QStringLiteral("--single-instance=true"), QStringLiteral("--class=My Term"), QStringLiteral("-e")} + kCmd));
        t.kdeTerminalApplication.clear();
        QVERIFY(Terminals::argv(QStringLiteral("custom-kde"), QString(), t, kWd, kTitle, kCmd, &err).isEmpty());
        QCOMPARE(err, QStringLiteral("S30"));
    }

    void idForBinary()
    {
        QCOMPARE(Terminals::idForBinary(QStringLiteral("konsole")), QStringLiteral("konsole"));
        QCOMPARE(Terminals::idForBinary(QStringLiteral("/usr/bin/gnome-terminal")), QStringLiteral("gnome-terminal"));
        QCOMPARE(Terminals::idForBinary(QStringLiteral("footclient")), QString());
        QCOMPARE(Terminals::idForBinary(QStringLiteral("myterm")), QString());
    }

    void sanitizeTitle_data()
    {
        QTest::addColumn<QString>("in");
        QTest::addColumn<QString>("out");
        QTest::newRow("plain") << QStringLiteral("backup.sh") << QStringLiteral("backup.sh");
        QTest::newRow("controls removed") << QStringLiteral("a\nb\tc\x7f") + QChar(0x85) + QStringLiteral("d") << QStringLiteral("abcd");
        QTest::newRow("specials") << QStringLiteral("a;b$c`d\\e") << QStringLiteral("a b c d e");
        QTest::newRow("collapse") << QStringLiteral("  a   ;; b  ") << QStringLiteral("a b");
        QTest::newRow("empty") << QString() << QStringLiteral("Super Launchbox");
        QTest::newRow("only specials") << QStringLiteral(";$`\\\n") << QStringLiteral("Super Launchbox");
        QTest::newRow("cut") << QString(100, QLatin1Char('x')) << QString(80, QLatin1Char('x'));
        QTest::newRow("cut code points") << QString::fromUtf8("𝄞").repeated(90) << QString::fromUtf8("𝄞").repeated(80);
        QTest::newRow("non-ascii") << QStringLiteral("Bücher – Übersicht") << QStringLiteral("Bücher – Übersicht");
    }

    void sanitizeTitle()
    {
        QFETCH(QString, in);
        QFETCH(QString, out);
        QCOMPARE(Terminals::sanitizeTitle(in), out);
    }

    void holdMessages()
    {
        const QList<FileToWrite> files = Terminals::holdMessageFiles();
        QStringList names;
        for (const FileToWrite &f : files) {
            names << f.name;
            QCOMPARE(f.mode, 0600);
            QVERIFY(f.content.endsWith('\n'));
            QCOMPARE(f.content.count('\n'), 1);
        }
        QCOMPARE(names,
                 QStringList({QStringLiteral("msg.ok"), QStringLiteral("msg.fail"), QStringLiteral("msg.signal"), QStringLiteral("msg.killed"),
                              QStringLiteral("msg.press"), QStringLiteral("msg.shell")}));
        QCOMPARE(files.at(0).content, QByteArray("Finished (exit code @CODE@).\n"));
        QCOMPARE(files.at(1).content, QByteArray("Failed with exit code @CODE@.\n"));
        QCOMPARE(files.at(2).content, QByteArray("Exit code @CODE@ (signal @SIGNAL@).\n"));
        QCOMPARE(files.at(3).content, QByteArray("Killed (exit code @CODE@).\n"));
        QCOMPARE(files.at(4).content, QByteArray("Press Enter to close.\n"));
        QCOMPARE(files.at(5).content, QByteArray("Type exit to close this window.\n"));
    }

    void unsafeRunDir()
    {
        // The run directory reaches the terminal's command line, so it must be plain.
        LaunchInput in;
        in.item = Test::item(QStringLiteral("/home/alice/bin/backup.sh"), Kind::Shell);
        in.item.hints.interpreter = QStringLiteral("/usr/bin/bash");
        in.item.hints.interpreterProgram = QStringLiteral("bash");
        in.settings.runMode = QStringLiteral("terminal");
        in.settings.inheritEnv = true;
        BuildContext ctx;
        ctx.token = QStringLiteral("k3x9q2ma");
        ctx.runId = QStringLiteral("0123456789abcdef");
        ctx.tools = Test::fakeTools();
        ctx.paths.runtimeBase = QStringLiteral("/run/user/1000/my runtime/superlaunchbox");
        ctx.paths.stateBase = QStringLiteral("/home/alice/.local/state/superlaunchbox");
        ctx.paths.runWrapper = QStringLiteral("/usr/local/libexec/superlaunchbox/slb-run");
        LaunchPlan p = CommandBuilder::build(in, ctx);
        QCOMPARE(p.kind, LaunchPlan::Kind::Invalid);
        QCOMPARE(p.error, QStringLiteral("E14"));
        ctx.paths.runtimeBase = QStringLiteral("/run/user/1000/$HOME/superlaunchbox");
        QCOMPARE(CommandBuilder::build(in, ctx).error, QStringLiteral("E14"));
        // the same item in the background does not pass the run directory to a terminal
        in.settings.runMode = QStringLiteral("detached");
        QCOMPARE(CommandBuilder::build(in, ctx).kind, LaunchPlan::Kind::UserUnit);
        // a safe directory works in a terminal
        in.settings.runMode = QStringLiteral("terminal");
        ctx.paths.runtimeBase = QStringLiteral("/run/user/1000/superlaunchbox");
        p = CommandBuilder::build(in, ctx);
        QCOMPARE(p.kind, LaunchPlan::Kind::Terminal);
        QCOMPARE(p.primary.execArgv.mid(p.primary.execArgv.size() - 2),
                 QStringList({QStringLiteral("/usr/local/libexec/superlaunchbox/slb-run"),
                              QStringLiteral("/run/user/1000/superlaunchbox/k3x9q2ma/runs/0123456789abcdef")}));
    }
};

QTEST_GUILESS_MAIN(TestTerminals)
#include "tst_terminals.moc"
