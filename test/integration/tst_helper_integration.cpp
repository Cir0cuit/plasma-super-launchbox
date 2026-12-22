// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_helper_integration (label root-manual, DISABLED in ctest).
//
// Run by hand, as root, on a test machine:
//     sudo <build>/test/tst_helper_integration
// It drives a slbhelper::Session in-process with the real Runner (no elevator, no channel socket
// to the widget, no dialog) and checks what only a real systemd can show:
//   * a real scope in superlaunchbox.slice (the default --slice), or the fallback without
//     --slice;
//   * stop reaches a setsid grandchild (the whole scope is signalled);
//   * MemoryMax lands on the scope's cgroup;
//   * nice and the I/O priority are set in the child before exec;
//   * EXIT comes only after the cgroup is empty (ExitType=cgroup semantics).
// Units are named superlaunchbox-zztest-…; leftovers are stopped at the start and at the end.
// Without root every case is skipped.

#include <QElapsedTimer>
#include <QFile>
#include <QObject>
#include <QProcess>
#include <QTest>

#include <atomic>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#include "pathcheck.h"
#include "protocol.h"
#include "runner.h"
#include "session.h"

using namespace slbhelper;
using slbproto::b64decode;
using slbproto::b64encode;
using slbproto::Message;

namespace
{
std::string line(const std::string &verb, const std::vector<std::string> &fields)
{
    return slbproto::formatLine(Message{verb, fields});
}

struct Run {
    std::unique_ptr<Runner> runner = makeRealRunner();
    slbsafety::FsOps ops = slbsafety::FsOps::real();
    int sv[2] = {-1, -1};
    std::unique_ptr<Session> session;
    std::thread thread;
    std::atomic<bool> done{false};
    slbproto::LineBuffer buf;

    void start(const std::string &script, const std::string &suffix, const std::vector<std::string> &limits = {})
    {
        CommandLine cmd;
        cmd.method = "sudo";
        cmd.channel = "/run/user/0/superlaunchbox/root-0000000000000000.sock";
        ItemArgs a;
        a.argv = {"/bin/sh", "-c", script};
        cmd.items = {a};
        Invoker who;
        who.uid = qEnvironmentVariableIsSet("SUDO_UID") ? qEnvironmentVariable("SUDO_UID").toUInt() : 65534u;
        who.gid = static_cast<unsigned>(-1);
        who.name = "zztest";
        who.unitUser = "zztest";
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv);
        session = std::make_unique<Session>(cmd, who, sv[0], *runner, ops);
        thread = std::thread([this] {
            session->run();
            done = true;
        });
        next();
        send(line("UNIT", {"0", suffix, b64encode("Super Launchbox: integration")}));
        send(line("CWD", {"0", b64encode("/")}));
        send(line("ITEMARG", {"0", "0"}));
        for (std::size_t i = 0; i + 1 < limits.size(); i += 2) {
            send(line("LIMIT", {"0", limits[i], limits[i + 1]}));
        }
        send(line("OPT", {"0", "allowDangerousEnv", "0"}));
        send(line("RUN", {"0"}));
    }
    void send(const std::string &l)
    {
        (void)!::write(sv[1], l.data(), l.size());
    }
    std::optional<Message> next(int timeoutMs = 20000)
    {
        QElapsedTimer t;
        t.start();
        while (true) {
            if (const auto l = buf.next()) {
                return slbproto::parseLine(*l);
            }
            const int left = timeoutMs - static_cast<int>(t.elapsed());
            struct pollfd p{sv[1], POLLIN, 0};
            if (left <= 0 || ::poll(&p, 1, left) <= 0) {
                return std::nullopt;
            }
            char data[65536];
            const ssize_t n = ::read(sv[1], data, sizeof data);
            if (n <= 0) {
                return std::nullopt;
            }
            buf.feed(std::string_view(data, static_cast<std::size_t>(n)));
        }
    }
    std::optional<Message> until(const std::string &verb, std::string *out = nullptr, int timeoutMs = 20000)
    {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            const auto m = next(timeoutMs - static_cast<int>(t.elapsed()));
            if (!m) {
                return std::nullopt;
            }
            if (out && m->verb == "OUT") {
                *out += b64decode(m->fields[2]).value_or("");
            }
            if (m->verb == verb) {
                return m;
            }
        }
        return std::nullopt;
    }
    ~Run()
    {
        if (sv[1] >= 0) {
            send(line("BYE", {}));
            ::close(sv[1]);
        }
        if (thread.joinable()) {
            thread.join();
        }
        if (sv[0] >= 0) {
            ::close(sv[0]);
        }
    }
};

void stopLeftovers()
{
    QProcess::execute(QStringLiteral("/usr/bin/systemctl"), {QStringLiteral("stop"), QStringLiteral("superlaunchbox-zztest-*.scope")});
}
}

class TestHelperIntegration : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        if (::geteuid() != 0) {
            QSKIP("run as root by hand: sudo <build>/test/tst_helper_integration");
        }
        QVERIFY(QFile::exists(QStringLiteral("/run/systemd/system")));
        setRealRunnerTools("/usr/bin/systemd-run", "/usr/bin/systemctl");
        stopLeftovers();
    }

    void cleanupTestCase()
    {
        if (::geteuid() == 0) {
            stopLeftovers();
        }
    }

    void scopeInSlice()
    {
        Run r;
        r.start("cat /proc/self/cgroup; sleep 1", "zztest00_000000000001-0000000000000001");
        const auto started = r.until("STARTED");
        QVERIFY(started);
        QCOMPARE(started->fields[1], std::string("superlaunchbox-zztest-zztest00_000000000001-0000000000000001.scope"));
        std::string out;
        const auto exit = r.until("EXIT", &out);
        QVERIFY(exit);
        QCOMPARE(exit->fields[1], std::string("exited"));
        // in superlaunchbox.slice (or, after the fallback, in system.slice)
        QVERIFY2(out.find("/superlaunchbox.slice/superlaunchbox-zztest-") != std::string::npos
                     || out.find("/system.slice/superlaunchbox-zztest-") != std::string::npos,
                 out.c_str());
        if (out.find("/superlaunchbox.slice/") == std::string::npos) {
            qWarning("the slice could not be used; the helper fell back to the default slice");
        }
    }

    void stopReachesGrandchild()
    {
        Run r;
        r.start("setsid sleep 300 & echo $!; sleep 300", "zztest00_000000000002-0000000000000002");
        std::string out;
        QVERIFY(r.until("STARTED", &out));
        QTest::qWait(500);
        const auto pidLine = r.next(2000);
        if (pidLine && pidLine->verb == "OUT") {
            out += b64decode(pidLine->fields[2]).value_or("");
        }
        const pid_t grandchild = static_cast<pid_t>(std::atol(out.c_str()));
        QVERIFY(grandchild > 0);
        QCOMPARE(::kill(grandchild, 0), 0);
        r.send(line("STOP", {"0", "TERM"}));
        const auto exit = r.until("EXIT");
        QVERIFY(exit);
        QCOMPARE(exit->fields[1], std::string("killed"));
        QTRY_VERIFY_WITH_TIMEOUT(::kill(grandchild, 0) != 0, 5000);
    }

    void memoryMax()
    {
        Run r;
        r.start("cat /sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/memory.max", "zztest00_000000000003-0000000000000003",
                {"memorymax", "104857600"});
        std::string out;
        QVERIFY(r.until("EXIT", &out));
        QCOMPARE(QByteArray::fromStdString(out).trimmed(), QByteArray("104857600"));
    }

    void niceAndIoPriority()
    {
        Run r;
        r.start("cut -d' ' -f19 /proc/self/stat; ionice -p $$", "zztest00_000000000004-0000000000000004", {"nice", "7", "ioclass", "3"});
        std::string out;
        QVERIFY(r.until("EXIT", &out));
        const QList<QByteArray> lines = QByteArray::fromStdString(out).trimmed().split('\n');
        QCOMPARE(lines.value(0).trimmed(), QByteArray("7"));
        QVERIFY2(lines.value(1).contains("idle"), out.c_str());
    }

    void exitAfterCgroupEmpty()
    {
        Run r;
        QElapsedTimer t;
        t.start();
        r.start("(sleep 2 &) ; exit 0", "zztest00_000000000005-0000000000000005");
        const auto exit = r.until("EXIT");
        QVERIFY(exit);
        QCOMPARE(exit->fields[1], std::string("exited"));
        QVERIFY2(t.elapsed() >= 1800, qPrintable(QString::number(t.elapsed()))); // the background child kept the scope populated
    }
};

QTEST_GUILESS_MAIN(TestHelperIntegration)
#include "tst_helper_integration.moc"
