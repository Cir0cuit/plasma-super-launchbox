// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_shebang: parseShebang against every rule of a "#!" line — "#!" first, spaces/tabs after it,
// interpreter up to the first blank, the rest as ONE argument, BOM, CRLF, the 256-byte kernel buffer,
// no newline, env with and without -S (KShell-compatible splitting, options with values, NAME=value
// assignments), and common lines (env -S python3 -u, perl -w, node/php/pwsh/lua/ruby/fish, tclsh) —
// plus the normaliseProgram table. A mutation loop feeds 2000 mutations of every sample line.

#include <QObject>
#include <QTest>

#include "formatfixtures.h"
#include "shebang.h"

using namespace SLB::Formats;

class TestShebang : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void parse_data()
    {
        QTest::addColumn<QByteArray>("head");
        QTest::addColumn<QString>("interp");
        QTest::addColumn<QString>("arg");
        QTest::addColumn<QString>("program");
        QTest::addColumn<QString>("problem");

        QTest::newRow("sh") << QByteArray("#!/bin/sh\necho hi\n") << "/bin/sh" << "" << "sh" << "";
        QTest::newRow("space after #!") << QByteArray("#! /usr/bin/python3\n") << "/usr/bin/python3" << "" << "python3" << "";
        QTest::newRow("tabs and spaces") << QByteArray("#!\t /usr/bin/perl \t -w \t\nprint 1;\n") << "/usr/bin/perl" << "-w" << "perl" << "";
        QTest::newRow("perl -w") << QByteArray("#!/usr/bin/perl -w\n") << "/usr/bin/perl" << "-w" << "perl" << "";
        QTest::newRow("one argument with blanks") << QByteArray("#!/usr/bin/python3 -c import\tsys; x y\n") << "/usr/bin/python3"
                                                  << "-c import\tsys; x y" << "python3" << "";
        QTest::newRow("no newline") << QByteArray("#!/bin/bash") << "/bin/bash" << "" << "bash" << "";
        QTest::newRow("versioned python") << QByteArray("#!/usr/bin/python3.14\n") << "/usr/bin/python3.14" << "" << "python3" << "";
        QTest::newRow("tclsh") << QByteArray("#!/usr/bin/tclsh\n") << "/usr/bin/tclsh" << "" << "tclsh" << "";
        QTest::newRow("env python3") << QByteArray("#!/usr/bin/env python3\n") << "/usr/bin/env" << "python3" << "python3" << "";
        for (const char *p : {"node", "php", "lua", "ruby", "fish", "bash"}) {
            QTest::addRow("env %s", p) << QByteArray("#!/usr/bin/env ") + p + "\n" << "/usr/bin/env" << QString::fromLatin1(p) << QString::fromLatin1(p) << "";
        }
        QTest::newRow("env pwsh") << QByteArray("#!/usr/bin/env pwsh\n") << "/usr/bin/env" << "pwsh" << "powershell" << "";
        QTest::newRow("env nodejs") << QByteArray("#!/usr/bin/env nodejs\n") << "/usr/bin/env" << "nodejs" << "node" << "";
        QTest::newRow("env -S python3 -u") << QByteArray("#!/usr/bin/env -S python3 -u\n") << "/usr/bin/env" << "-S python3 -u" << "python3" << "";
        QTest::newRow("env -S quoted") << QByteArray("#!/usr/bin/env -S python3 -c \"print(1)\" extra\n") << "/usr/bin/env"
                                       << "-S python3 -c \"print(1)\" extra" << "python3" << "";
        QTest::newRow("env -S -i -u X") << QByteArray("#!/usr/bin/env -S -i -u X LANG=C /opt/ruby3.3 -w\n") << "/usr/bin/env"
                                        << "-S -i -u X LANG=C /opt/ruby3.3 -w" << "ruby" << "";
        QTest::newRow("env -S --unset --chdir") << QByteArray("#!/usr/bin/env -S --unset X --chdir /tmp -- node --flag\n") << "/usr/bin/env"
                                                << "-S --unset X --chdir /tmp -- node --flag" << "node" << "";
        QTest::newRow("env -S -C value") << QByteArray("#!/usr/bin/env -S -C /srv perl\n") << "/usr/bin/env" << "-S -C /srv perl" << "perl" << "";
        QTest::newRow("env -S quoted program") << QByteArray("#!/usr/bin/env -S 'my prog' a\n") << "/usr/bin/env" << "-S 'my prog' a" << "my prog" << "";
        QTest::newRow("env -S backslash") << QByteArray("#!/usr/bin/env -S my\\ prog\n") << "/usr/bin/env" << "-S my\\ prog" << "my prog" << "";
        QTest::newRow("env -S $'..'") << QByteArray("#!/usr/bin/env -S $'py\\x74hon3'\n") << "/usr/bin/env" << "-S $'py\\x74hon3'" << "python3" << "";
        QTest::newRow("env -S bad quoting") << QByteArray("#!/usr/bin/env -S 'python3\n") << "/usr/bin/env" << "-S 'python3" << "" << "";
        QTest::newRow("env -S uv run --script") << QByteArray("#!/usr/bin/env -S uv run --script\n") << "/usr/bin/env" << "-S uv run --script" << "uv"
                                                << "";
        // Without -S the kernel passes the whole rest as one word: env gets "-i -u X prog".
        QTest::newRow("env -i without -S") << QByteArray("#!/usr/bin/env -i -u X prog\n") << "/usr/bin/env" << "-i -u X prog" << "" << "";
        QTest::newRow("env python3 -u without -S") << QByteArray("#!/usr/bin/env python3 -u\n") << "/usr/bin/env" << "python3 -u" << "python3 -u" << "";
        QTest::newRow("env assignment only") << QByteArray("#!/usr/bin/env A=1\n") << "/usr/bin/env" << "A=1" << "" << "";
        QTest::newRow("env alone") << QByteArray("#!/usr/bin/env\n") << "/usr/bin/env" << "" << "env" << "";
        QTest::newRow("empty interpreter") << QByteArray("#!\n") << "" << "" << "" << "";

        // Problems: the fields are filled from the cleaned line.
        QTest::newRow("bom") << QByteArray("\xEF\xBB\xBF#!/bin/sh\n") << "/bin/sh" << "" << "sh" << "bom";
        QTest::newRow("crlf") << QByteArray("#!/bin/sh\r\necho\r\n") << "/bin/sh" << "" << "sh" << "crlf";
        QTest::newRow("crlf with argument") << QByteArray("#!/usr/bin/perl -w\r\n") << "/usr/bin/perl" << "-w" << "perl" << "crlf";
        QTest::newRow("bom and crlf") << QByteArray("\xEF\xBB\xBF#!/bin/sh\r\n") << "/bin/sh" << "" << "sh" << "bom";
        const QByteArray longArg(300, 'a');
        QTest::newRow("too long") << QByteArray("#!/bin/sh ") + longArg + "\n" << "/bin/sh" << QString::fromLatin1(longArg) << "sh" << "too-long";
        QTest::newRow("too long without newline") << QByteArray("#!/bin/sh ") + QByteArray(400, 'b') << "/bin/sh" << QString(400, QLatin1Char('b'))
                                                  << "sh" << "too-long";
        QTest::newRow("too long and crlf") << QByteArray("#!/bin/sh ") + longArg + "\r\n" << "/bin/sh" << QString::fromLatin1(longArg) << "sh"
                                           << "too-long";
        // The boundary: a newline at index 255 still fits the 256-byte buffer, at 256 it does not.
        const QByteArray fits = QByteArray("#!/bin/sh ") + QByteArray(255 - 10, 'c') + "\n";
        QTest::newRow("255 fits") << fits << "/bin/sh" << QString(245, QLatin1Char('c')) << "sh" << "";
        const QByteArray over = QByteArray("#!/bin/sh ") + QByteArray(256 - 10, 'c') + "\n";
        QTest::newRow("256 too long") << over << "/bin/sh" << QString(246, QLatin1Char('c')) << "sh" << "too-long";
        QTest::newRow("short head without newline") << QByteArray("#!/bin/sh ") + QByteArray(200, 'd') << "/bin/sh" << QString(200, QLatin1Char('d'))
                                                    << "sh" << "";
    }

    void parse()
    {
        QFETCH(QByteArray, head);
        QFETCH(QString, interp);
        QFETCH(QString, arg);
        QFETCH(QString, program);
        QFETCH(QString, problem);
        const std::optional<Shebang> s = parseShebang(head);
        QVERIFY(s);
        QCOMPARE(s->interp, interp);
        QCOMPARE(s->arg, arg);
        QCOMPARE(s->program, program);
        QCOMPARE(s->problem, problem);
    }

    void notShebang_data()
    {
        QTest::addColumn<QByteArray>("head");
        QTest::newRow("empty") << QByteArray();
        QTest::newRow("text") << QByteArray("echo hi\n");
        QTest::newRow("space first") << QByteArray(" #!/bin/sh\n");
        QTest::newRow("single #") << QByteArray("#/bin/sh\n");
        QTest::newRow("bom only") << QByteArray("\xEF\xBB\xBF" "echo\n");
        QTest::newRow("elf") << QByteArray("\x7f" "ELF\x02\x01");
    }

    void notShebang()
    {
        QFETCH(QByteArray, head);
        QVERIFY(!parseShebang(head));
    }

    void normalise_data()
    {
        QTest::addColumn<QString>("in");
        QTest::addColumn<QString>("out");
        const QList<QPair<const char *, const char *>> table{
            {"python3.14", "python3"}, {"python3.14t", "python3"}, {"python3", "python3"}, {"python2.7", "python2"}, {"python", "python"},
            {"pwsh", "powershell"},    {"pwsh-preview", "powershell"}, {"powershell", "powershell"}, {"nodejs", "node"}, {"node", "node"},
            {"node18", "node"},        {"ruby3.3", "ruby"},       {"lua5.4", "lua"},          {"php8.3", "php"},       {"perl5.38", "perl"},
            {"tclsh8.6", "tclsh"},     {"wish8.6", "wish"},       {"julia-1.10", "julia"},    {"guile3.0", "guile"},   {"bash", "bash"},
            {"Rscript", "Rscript"},    {"luajit", "luajit"},      {"pypy3", "pypy3"},         {"", ""},
        };
        for (const auto &row : table) {
            QTest::newRow(row.first[0] ? row.first : "empty") << QString::fromLatin1(row.first) << QString::fromLatin1(row.second);
        }
    }

    void normalise()
    {
        QFETCH(QString, in);
        QFETCH(QString, out);
        QCOMPARE(normaliseProgram(in), out);
    }

    void mutationLoop()
    {
        const QList<QByteArray> samples{"#!/usr/bin/env -S python3 -c \"x y\" 'z' $'\\x41' w\\ v\n",
                                        "\xEF\xBB\xBF#!/bin/sh -e\r\n",
                                        QByteArray("#!/bin/sh ") + QByteArray(500, 'x'),
                                        "#!/usr/bin/env -S -i -u X -C /tmp A=1 -- prog\n"};
        for (const QByteArray &s : samples) {
            for (quint32 i = 0; i < 2000; ++i) {
                const QByteArray m = SLB::Test::FormatFixtures::mutate(s, 0x5b000000u + i).left(512);
                const std::optional<Shebang> r = parseShebang(m);
                if (r) {
                    QVERIFY(r->interp.size() <= 512);
                    QVERIFY(r->arg.size() <= 512);
                }
            }
        }
    }
};

QTEST_GUILESS_MAIN(TestShebang)
#include "tst_shebang.moc"
