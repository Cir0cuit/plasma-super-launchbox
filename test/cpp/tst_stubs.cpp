// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_stubs — the stub tools of test/stubs and their protocol: the call record (tool, pid, cwd,
// every argument exactly, empty arguments included), every behaviour mode, environment recording,
// concurrent calls that never interleave, the stubtools.h helpers, and that a stub never runs the
// real tool of the same name (every tool is a two-line wrapper of stubcommon.sh, and with no mode
// set each exits 0 after recording — a real pkexec, sudo or systemd-run would not).

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QObject>
#include <QProcess>
#include <QTest>

#include "fixtures.h"
#include "stubtools.h"

using namespace Qt::StringLiterals;
using namespace SLB::Test;

namespace
{
const QStringList kTools = {
    u"pkexec"_s,        u"sudo"_s,        u"kdesu"_s,     u"run0"_s,  u"systemd-run"_s,       u"systemctl"_s, u"journalctl"_s, u"konsole"_s,
    u"xterm"_s,         u"kitty"_s,       u"alacritty"_s, u"foot"_s,  u"wezterm"_s,           u"gnome-terminal"_s, u"kgx"_s,  u"ptyxis"_s,
    u"xdg-terminal-exec"_s, u"fake-term"_s, u"xhost"_s,   u"xvfb-run"_s, u"Xvfb"_s,           u"wine"_s,      u"umu-run"_s,    u"java"_s,
    u"flatpak"_s,       u"gpg"_s,         u"unsquashfs"_s, u"stdbuf"_s, u"fake-open"_s,
};

QString stub(const QString &tool)
{
    return qEnvironmentVariable("SLB_TEST_STUBS") + u'/' + tool;
}

struct Result {
    int exitCode = -1;
    QProcess::ExitStatus status = QProcess::CrashExit;
    QByteArray out;
};

Result run(const QString &program, const QStringList &args, const QString &cwd = {})
{
    QProcess p;
    p.setProgram(program);
    p.setArguments(args);
    if (!cwd.isEmpty()) {
        p.setWorkingDirectory(cwd);
    }
    p.setProcessChannelMode(QProcess::SeparateChannels);
    p.start();
    Result r;
    if (!p.waitForFinished(20000)) {
        p.kill();
        p.waitForFinished();
        return r;
    }
    r.exitCode = p.exitCode();
    r.status = p.exitStatus();
    r.out = p.readAllStandardOutput();
    return r;
}
}

class TestStubs : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void init()
    {
        resetStubLog();
        for (const QString &tool : kTools) {
            setStubMode(tool, {});
        }
        qunsetenv("SLB_STUB_RECORD_ENV");
    }

    void everyToolIsAWrapper()
    {
        for (const QString &tool : kTools) {
            const QFileInfo info(stub(tool));
            QVERIFY2(info.isFile() && info.isExecutable(), qPrintable(tool));
            QFile file(info.filePath());
            QVERIFY(file.open(QIODevice::ReadOnly));
            const QByteArray text = file.readAll();
            QVERIFY2(text.startsWith("#!/bin/sh\n"), qPrintable(tool));
            QVERIFY2(text.contains("stubcommon.sh\"; slb_stub " + tool.toUtf8() + " \"$@\""), qPrintable(tool));
        }
        const QFileInfo probe(qEnvironmentVariable("SLB_TEST_STUBS") + u"/libexec/slb-probe"_s);
        QVERIFY(probe.isExecutable());
    }

    void noRealToolRuns()
    {
        // With no mode set every stub exits 0 and records one call; none of them reaches the real
        // tool (a real pkexec without an agent, a real systemd-run without a user manager, … would not).
        for (const QString &tool : kTools) {
            const Result r = run(stub(tool), {u"--version"_s});
            QCOMPARE(r.status, QProcess::NormalExit);
            QVERIFY2(r.exitCode == 0, qPrintable(tool));
            QVERIFY2(r.out.isEmpty(), qPrintable(tool + u": "_s + QString::fromUtf8(r.out)));
        }
        const QList<StubCall> calls = stubCalls();
        QCOMPARE(calls.size(), kTools.size());
        for (int i = 0; i < kTools.size(); ++i) {
            QCOMPARE(calls.at(i).tool, kTools.at(i));
            QCOMPARE(calls.at(i).argv, QStringList{u"--version"_s});
        }
    }

    void recordsArgumentsExactly()
    {
        TempTree tree;
        const QString cwd = tree.mkdir(u"work dir"_s);
        const QStringList args = {u"--disable-internal-agent"_s, u"a b"_s, QString(), u"-n"_s, u"quote'\"$x`"_s, u"line\nbreak"_s, u"ünïcødé"_s};
        const Result r = run(stub(u"pkexec"_s), args, cwd);
        QCOMPARE(r.exitCode, 0);
        const QList<StubCall> calls = stubCalls(u"pkexec"_s);
        QCOMPARE(calls.size(), 1);
        QCOMPARE(calls.first().argv, args);
        QCOMPARE(calls.first().cwd, cwd);
        QVERIFY(calls.first().pid > 0);
        QVERIFY(calls.first().env.isEmpty());
        QVERIFY(stubCalls(u"sudo"_s).isEmpty());
    }

    void recordsEnvironment()
    {
        qputenv("SLB_STUB_RECORD_ENV", "SLB_STUB_TEST_A SLB_STUB_TEST_B SLB_STUB_TEST_UNSET");
        qputenv("SLB_STUB_TEST_A", "value with spaces=and=equals");
        qputenv("SLB_STUB_TEST_B", "");
        qunsetenv("SLB_STUB_TEST_UNSET");
        QCOMPARE(run(stub(u"run0"_s), {u"--pipe"_s}).exitCode, 0);
        const QList<StubCall> calls = stubCalls(u"run0"_s);
        QCOMPARE(calls.size(), 1);
        QCOMPARE(calls.first().env, (QStringList{u"SLB_STUB_TEST_A=value with spaces=and=equals"_s, u"SLB_STUB_TEST_B="_s}));
        qunsetenv("SLB_STUB_RECORD_ENV");
    }

    void modes()
    {
        setStubMode(u"systemd-run"_s, u"exit:3"_s);
        QCOMPARE(qEnvironmentVariable("SLB_STUB_SYSTEMD_RUN"), u"exit:3"_s);
        QCOMPARE(run(stub(u"systemd-run"_s), {}).exitCode, 3);

        setStubMode(u"xhost"_s, u"print:access control enabled"_s);
        Result r = run(stub(u"xhost"_s), {});
        QCOMPARE(r.exitCode, 0);
        QCOMPARE(r.out, QByteArray("access control enabled\n"));

        TempTree tree;
        const QString file = tree.write(u"status.txt"_s, "[GNUPG:] VALIDSIG ABC\n");
        setStubMode(u"gpg"_s, u"printfile:"_s + file);
        r = run(stub(u"gpg"_s), {u"--verify"_s});
        QCOMPARE(r.out, QByteArray("[GNUPG:] VALIDSIG ABC\n"));

        const QString script = writeStubScript(u"echo-args"_s, "printf '%s|' \"$@\"\nexit 5\n");
        QVERIFY(QFileInfo(script).isExecutable());
        setStubMode(u"kdesu"_s, u"script:"_s + script);
        r = run(stub(u"kdesu"_s), {u"-n"_s, u"x y"_s});
        QCOMPARE(r.exitCode, 5);
        QCOMPARE(r.out, QByteArray("-n|x y|"));

        setStubMode(u"fake-term"_s, u"exec"_s);
        r = run(stub(u"fake-term"_s), {u"/bin/sh"_s, u"-c"_s, u"echo from-term"_s});
        QCOMPARE(r.out, QByteArray("from-term\n"));

        setStubMode(u"konsole"_s, u"exec"_s);
        r = run(stub(u"konsole"_s), {u"--separate"_s, u"--workdir"_s, u"/tmp"_s, u"-p"_s, u"tabtitle=x"_s, u"-e"_s, u"/bin/sh"_s, u"-c"_s, u"echo konsole"_s});
        QCOMPARE(r.out, QByteArray("konsole\n"));

        setStubMode(u"kitty"_s, u"exec"_s);
        r = run(stub(u"kitty"_s), {u"--directory"_s, u"/tmp"_s, u"--title"_s, u"t"_s, u"/bin/echo"_s, u"kitty"_s});
        QCOMPARE(r.out, QByteArray("kitty\n"));

        setStubMode(u"xvfb-run"_s, u"exec"_s);
        r = run(stub(u"xvfb-run"_s), {u"-a"_s, u"-s"_s, u"-screen 0 1280x1024x24"_s, u"/bin/echo"_s, u"xvfb"_s});
        QCOMPARE(r.out, QByteArray("xvfb\n"));

        setStubMode(u"systemd-run"_s, u"exec"_s);
        r = run(stub(u"systemd-run"_s), {u"--user"_s, u"--pty"_s, u"--unit=x.service"_s, u"--"_s, u"/bin/echo"_s, u"inner"_s});
        QCOMPARE(r.out, QByteArray("inner\n"));

        setStubMode(u"stdbuf"_s, u"exec"_s);
        r = run(stub(u"stdbuf"_s), {u"-oL"_s, u"-e"_s, u"L"_s, u"/bin/echo"_s, u"buffered"_s});
        QCOMPARE(r.out, QByteArray("buffered\n"));

        setStubMode(u"java"_s, u"no-such-mode"_s);
        QCOMPARE(run(stub(u"java"_s), {}).exitCode, 2);

        setStubMode(u"wine"_s, u"exit:0"_s);
        QCOMPARE(run(stub(u"wine"_s), {}).exitCode, 0);
        setStubMode(u"wine"_s, {});
        QVERIFY(!qEnvironmentVariableIsSet("SLB_STUB_WINE"));
    }

    void sleepModeRunsUntilKilled()
    {
        setStubMode(u"pkexec"_s, u"sleep"_s);
        QProcess p;
        p.start(stub(u"pkexec"_s), {u"--disable-internal-agent"_s});
        QVERIFY(p.waitForStarted());
        QVERIFY(!p.waitForFinished(500));
        p.kill();
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitStatus(), QProcess::CrashExit);
        QTRY_COMPARE(stubCalls(u"pkexec"_s).size(), 1);
    }

    void concurrentCallsDoNotInterleave()
    {
        const int n = 24;
        QList<QProcess *> procs;
        for (int i = 0; i < n; ++i) {
            auto *p = new QProcess(this);
            p->start(stub(u"systemctl"_s), {u"--user"_s, u"argument-%1-"_s.arg(i) + QString(200, u'x')});
            procs.append(p);
        }
        for (QProcess *p : std::as_const(procs)) {
            QVERIFY(p->waitForFinished(20000));
            QCOMPARE(p->exitCode(), 0);
        }
        qDeleteAll(procs);
        const QList<StubCall> calls = stubCalls(u"systemctl"_s);
        QCOMPARE(calls.size(), n);
        QSet<QString> seen;
        for (const StubCall &call : calls) {
            QCOMPARE(call.argv.size(), 2);
            QCOMPARE(call.argv.first(), u"--user"_s);
            QVERIFY(call.argv.at(1).endsWith(QString(200, u'x')));
            seen.insert(call.argv.at(1));
        }
        QCOMPARE(seen.size(), n);
    }

    void resetLog()
    {
        QCOMPARE(run(stub(u"xterm"_s), {}).exitCode, 0);
        QCOMPARE(stubCalls().size(), 1);
        resetStubLog();
        QVERIFY(stubCalls().isEmpty());
        QVERIFY(stubLogPath().startsWith(QFileInfo(qEnvironmentVariable("HOME")).absolutePath()));
    }
};

QTEST_GUILESS_MAIN(TestStubs)
#include "tst_stubs.moc"
