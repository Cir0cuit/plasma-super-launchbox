// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_helper_e2e: runs the built slb-root-helper-test (through $SLB_TEST_LIBEXEC/slb-root-helper)
// against a listening Unix socket in the test's runtime directory, with the systemd-run and
// systemctl stubs in script mode emulating scopes: --version, usage and channel exit codes, a full
// session (HELLO, checks, STARTED, OUT, EXIT), the systemd-run argv byte for byte and the item
// environment from the stub log, stop through `systemctl kill`, channel EOF, SIGTERM of the helper,
// adopt/unadopt, the terminal mode with hold through a pty (but no hold for a passwordless start
// refused as not approved), the refusal of a name with an escape sequence without sending it to the
// terminal, and that the helper writes nothing below $HOME (0500 during the run).
// The passwordless copy (slb-root-helper-nopasswd) refuses --approve, and --adopt /
// --unadopt unless "any program" is chosen (exit 7), removes approvals without a channel; one
// approval session with a password makes the protected copy and records it, after which the copy
// starts without a password, the unapproved original is refused (S44) and a changed copy too (S45).
//
// The socket server is plain POSIX (this test links only QtCore); tst_rootsession covers the
// QLocalServer side.

#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QObject>
#include <QProcess>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QTest>

#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <sys/personality.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "fakefs.h"
#include "pathcheck.h"
#include "protocol.h"
#include "stubtools.h"
#include "unituser.h"

using slbproto::b64decode;
using slbproto::b64encode;
using slbproto::Message;

namespace
{
const QString kRand = QStringLiteral("0123456789abcdef");
const std::string kSuffix = "e2etest0_0123456789ab-fedcba9876543210";

QString helperPath()
{
    return qEnvironmentVariable("SLB_TEST_LIBEXEC") + QStringLiteral("/slb-root-helper");
}

/// The same test helper started as the passwordless copy (the name decides in test builds).
QString nopasswdPath()
{
    return qEnvironmentVariable("SLB_TEST_LIBEXEC") + QStringLiteral("/slb-root-helper-nopasswd");
}

QString runtimeDir()
{
    return qEnvironmentVariable("XDG_RUNTIME_DIR") + QStringLiteral("/superlaunchbox");
}

QString socketPath()
{
    return runtimeDir() + QStringLiteral("/root-") + kRand + QStringLiteral(".sock");
}

std::string unitUser()
{
    const struct passwd *pw = getpwuid(getuid());
    return slbsafety::unitUser(pw ? pw->pw_name : "", getuid());
}

std::string line(const std::string &verb, const std::vector<std::string> &fields)
{
    std::string l = slbproto::formatLine(Message{verb, fields});
    return l;
}

QString describe(const Message &m)
{
    QStringList parts{QString::fromStdString(m.verb)};
    for (const std::string &f : m.fields) {
        parts << QString::fromStdString(f);
    }
    return parts.join(u' ');
}

// A listening socket at socketPath(); one accepted client.
struct Server {
    int listenFd = -1;
    int client = -1;
    slbproto::LineBuffer buf;

    bool listen(int dirMode = 0700)
    {
        QDir().mkpath(runtimeDir());
        ::chmod(QFile::encodeName(runtimeDir()).constData(), static_cast<mode_t>(dirMode));
        const QByteArray path = QFile::encodeName(socketPath());
        ::unlink(path.constData());
        listenFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, path.constData(), static_cast<size_t>(path.size()) + 1);
        return ::bind(listenFd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) == 0 && ::listen(listenFd, 2) == 0;
    }
    bool accept(int timeoutMs = 5000)
    {
        struct pollfd p{listenFd, POLLIN, 0};
        if (::poll(&p, 1, timeoutMs) != 1) {
            return false;
        }
        client = ::accept4(listenFd, nullptr, nullptr, SOCK_CLOEXEC);
        return client >= 0;
    }
    void send(const std::string &l)
    {
        (void)!::write(client, l.data(), l.size());
    }
    std::optional<Message> next(int timeoutMs = 5000)
    {
        QElapsedTimer t;
        t.start();
        while (true) {
            if (const auto l = buf.next()) {
                return slbproto::parseLine(*l);
            }
            const int left = timeoutMs - static_cast<int>(t.elapsed());
            struct pollfd p{client, POLLIN, 0};
            if (left <= 0 || ::poll(&p, 1, left) <= 0) {
                return std::nullopt;
            }
            char data[65536];
            const ssize_t n = ::read(client, data, sizeof data);
            if (n <= 0) {
                return std::nullopt;
            }
            buf.feed(std::string_view(data, static_cast<std::size_t>(n)));
        }
    }
    std::vector<Message> until(const std::string &verb, int timeoutMs = 8000)
    {
        std::vector<Message> seen;
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            const auto m = next(timeoutMs - static_cast<int>(t.elapsed()));
            if (!m) {
                break;
            }
            seen.push_back(*m);
            if (m->verb == verb) {
                return seen;
            }
        }
        QStringList all;
        for (const Message &m : seen) {
            all << describe(m);
        }
        qWarning() << "did not see" << verb.c_str() << "in" << all;
        return {};
    }
    bool eof(int timeoutMs = 5000)
    {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            struct pollfd p{client, POLLIN, 0};
            if (::poll(&p, 1, 100) > 0) {
                char data[4096];
                if (::read(client, data, sizeof data) <= 0) {
                    return true;
                }
            }
        }
        return false;
    }
    ~Server()
    {
        if (client >= 0) {
            ::close(client);
        }
        if (listenFd >= 0) {
            ::close(listenFd);
        }
        ::unlink(QFile::encodeName(socketPath()).constData());
    }
};

QStringList helperArgs(const QStringList &item, int argIdx = 0, const QString &flags = QStringLiteral("-"))
{
    QStringList args{QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                     socketPath(), QStringLiteral("--item"), QStringLiteral("0"), flags, QString::number(argIdx), QString::number(item.size())};
    return args + item;
}

void sendSpec(Server &s, const std::string &cwd, const std::vector<std::string> &env = {})
{
    s.send(line("UNIT", {"0", kSuffix, b64encode("Super Launchbox: e2e")}));
    s.send(line("CWD", {"0", b64encode(cwd)}));
    s.send(line("ITEMARG", {"0", "0"}));
    for (const std::string &e : env) {
        s.send(line("ENV", {"0", b64encode(e)}));
    }
    s.send(line("LIMIT", {"0", "memorymax", "104857600"}));
    s.send(line("LIMIT", {"0", "cpuweight", "50"}));
    s.send(line("OPT", {"0", "allowDangerousEnv", "0"}));
}

std::string outText(const std::vector<Message> &msgs, const std::string &stream)
{
    std::string out;
    for (const Message &m : msgs) {
        if (m.verb == "OUT" && m.fields[1] == stream) {
            out += b64decode(m.fields[2]).value_or("?");
        }
    }
    return out;
}

const Message *find(const std::vector<Message> &msgs, const std::string &verb)
{
    for (const Message &m : msgs) {
        if (m.verb == verb) {
            return &m;
        }
    }
    return nullptr;
}
}

class TestHelperE2e : public QObject
{
    Q_OBJECT

    QString m_items;

    QString script(const QString &name, const QByteArray &body)
    {
        const QString path = m_items + QLatin1Char('/') + name;
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            qWarning() << "cannot write" << path;
            return path;
        }
        f.write(body);
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner | QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther);
        return path;
    }

    void startHelper(QProcess &p, const QStringList &args)
    {
        p.setProgram(helperPath());
        p.setArguments(args);
        p.setProcessChannelMode(QProcess::SeparateChannels);
        p.start();
        QVERIFY(p.waitForStarted());
    }

private Q_SLOTS:
    void initTestCase()
    {
        // files and directories the tests make stand in for root's: never group-writable, whatever
        // the session's umask (0002 with Debian's private user groups)
        ::umask(022);
        QVERIFY(QFileInfo::exists(helperPath()));
        QVERIFY(socketPath().toUtf8().size() < 108); // the length limit of a Unix socket path
        m_items = qEnvironmentVariable("TMPDIR") + QStringLiteral("/items");
        QDir().mkpath(m_items);
        const QString runEmu = SLB::Test::writeStubScript(QStringLiteral("systemd-run-emulator"), SLB::Test::systemdRunEmulator());
        const QString ctlEmu = SLB::Test::writeStubScript(QStringLiteral("systemctl-emulator"), SLB::Test::systemctlEmulator());
        SLB::Test::setStubMode(QStringLiteral("systemd-run"), QStringLiteral("script:") + runEmu);
        SLB::Test::setStubMode(QStringLiteral("systemctl"), QStringLiteral("script:") + ctlEmu);
        qputenv("SLB_STUB_RECORD_ENV", "PATH HOME USER SHELL FOO LD_PRELOAD SUPERLAUNCHBOX_RUN_ID SUPERLAUNCHBOX_INVOKING_UID DBUS_SESSION_BUS_ADDRESS");
    }

    void init()
    {
        SLB::Test::resetStubLog();
    }

    void cleanup()
    {
        ::chmod(QFile::encodeName(qEnvironmentVariable("HOME")).constData(), 0700); // in case fullSession failed half-way
    }

    void version()
    {
        QProcess p;
        p.start(helperPath(), {QStringLiteral("--version")});
        QVERIFY(p.waitForFinished());
        QCOMPARE(p.exitCode(), 0);
        QVERIFY(QString::fromUtf8(p.readAllStandardOutput()).contains(QRegularExpression(QStringLiteral("^slb-root-helper \\S+ proto 1\\n$"))));
    }

    void usageError()
    {
        QProcess p;
        p.start(helperPath(), {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--frobnicate")});
        QVERIFY(p.waitForFinished());
        QCOMPARE(p.exitCode(), 2);
        QVERIFY(p.readAllStandardError().contains("usage error"));
        QVERIFY(SLB::Test::stubCalls().isEmpty());
    }

    void channelUnreachable()
    {
        const QString item = script(QStringLiteral("noop.sh"), "#!/bin/sh\nexit 0\n");
        {
            QDir().mkpath(runtimeDir());
            ::chmod(QFile::encodeName(runtimeDir()).constData(), 0700);
            QProcess p;
            p.start(helperPath(), helperArgs({item}));
            QVERIFY(p.waitForFinished());
            QCOMPARE(p.exitCode(), 4); // no socket
        }
        {
            Server s;
            QVERIFY(s.listen(0755)); // the directory must be 0700
            QProcess p;
            p.start(helperPath(), helperArgs({item}));
            QVERIFY(p.waitForFinished());
            QCOMPARE(p.exitCode(), 4);
            QVERIFY(p.readAllStandardError().contains("private directory"));
        }
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
    }

    void fullSession()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        const QString item = script(QStringLiteral("item.sh"), "#!/bin/sh\necho \"out-$1 $FOO\"\necho err >&2\nexit 4\n");
        Server s;
        QVERIFY(s.listen());
        const QString home = qEnvironmentVariable("HOME");
        const QStringList homeBefore = QDir(home).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot);
        ::chmod(QFile::encodeName(home).constData(), 0500); // nothing may be written below $HOME
        QProcess p;
        startHelper(p, helperArgs({item, QStringLiteral("a b")}));
        QVERIFY(s.accept());
        const auto hello = s.next();
        QVERIFY(hello);
        QCOMPARE(hello->verb, std::string("HELLO"));
        QCOMPARE(hello->fields[2], std::string("1"));
        QCOMPARE(hello->fields[3], unitUser());
        sendSpec(s, m_items.toStdString(), {"FOO=bar", "LD_PRELOAD=/tmp/evil.so"});
        s.send(line("RUN", {"0"}));
        const auto msgs = s.until("EXIT");
        ::chmod(QFile::encodeName(home).constData(), 0700);
        QVERIFY(!msgs.empty());
        const std::string unit = "superlaunchbox-" + unitUser() + "-" + kSuffix;
        const Message *started = find(msgs, "STARTED");
        QVERIFY(started);
        QCOMPARE(started->fields[1], unit + ".scope");
        QCOMPARE(outText(msgs, "1"), std::string("out-a b bar\n"));
        QCOMPARE(outText(msgs, "2"), std::string("err\n"));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 4"));
        s.send(line("BYE", {}));
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitCode(), 0);
        QVERIFY(s.eof());

        // systemd-run argv byte for byte
        const auto calls = SLB::Test::stubCalls(QStringLiteral("systemd-run"));
        QCOMPARE(calls.size(), 1);
        QCOMPARE(calls[0].argv,
                 (QStringList{QStringLiteral("--scope"), QStringLiteral("--quiet"), QStringLiteral("--collect"), QStringLiteral("--expand-environment=no"),
                              QStringLiteral("--unit=") + QString::fromStdString(unit), QStringLiteral("--slice=superlaunchbox.slice"),
                              QStringLiteral("--description=Super Launchbox: e2e"), QStringLiteral("-p"), QStringLiteral("MemoryMax=104857600"),
                              QStringLiteral("-p"), QStringLiteral("CPUWeight=50"), QStringLiteral("--"), item, QStringLiteral("a b")}));
        QCOMPARE(calls[0].cwd, m_items);
        // the item environment: root's fixed names, filtered request
        QStringList env = calls[0].env;
        QVERIFY(env.contains(QStringLiteral("PATH=") + QLatin1String(slbsafety::kRootPath)));
        QVERIFY(env.contains(QStringLiteral("HOME=/root")));
        QVERIFY(env.contains(QStringLiteral("USER=root")));
        QVERIFY(env.contains(QStringLiteral("SHELL=/bin/sh")));
        QVERIFY(env.contains(QStringLiteral("FOO=bar")));
        QVERIFY(env.contains(QStringLiteral("SUPERLAUNCHBOX_RUN_ID=fedcba9876543210")));
        QVERIFY(env.contains(QStringLiteral("SUPERLAUNCHBOX_INVOKING_UID=") + QString::number(getuid())));
        for (const QString &e : env) {
            QVERIFY2(!e.startsWith(QLatin1String("LD_PRELOAD=")) && !e.startsWith(QLatin1String("DBUS_SESSION_BUS_ADDRESS=")), qPrintable(e));
        }
        // $HOME unchanged
        QCOMPARE(QDir(home).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), homeBefore);
        // the helper executed nothing but the systemd-run stub (no systemctl without a STOP)
        QCOMPARE(SLB::Test::stubCalls().size(), 1);
    }

    void stopThroughSystemctl()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        const QString item = script(QStringLiteral("sleeper.sh"), "#!/bin/sh\nexec sleep 30\n");
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, helperArgs({item}));
        QVERIFY(s.accept());
        QVERIFY(s.next());
        sendSpec(s, m_items.toStdString());
        s.send(line("RUN", {"0"}));
        QVERIFY(!s.until("STARTED").empty());
        s.send(line("STOP", {"0", "TERM"}));
        const auto msgs = s.until("EXIT");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 killed 15"));
        const auto calls = SLB::Test::stubCalls(QStringLiteral("systemctl"));
        QCOMPARE(calls.size(), 1);
        const std::string unit = "superlaunchbox-" + unitUser() + "-" + kSuffix + ".scope";
        QCOMPARE(calls[0].argv, (QStringList{QStringLiteral("kill"), QStringLiteral("--signal=15"), QStringLiteral("--"), QString::fromStdString(unit)}));
        s.send(line("BYE", {}));
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitCode(), 0);
    }

    void eofLetsItemFinish()
    {
        const QString marker = qEnvironmentVariable("TMPDIR") + QStringLiteral("/eof-marker");
        QFile::remove(marker);
        const QString item = script(QStringLiteral("late.sh"), QByteArray("#!/bin/sh\nsleep 0.5\necho done > ") + QFile::encodeName(marker) + "\n");
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, helperArgs({item}));
        QVERIFY(s.accept());
        QVERIFY(s.next());
        sendSpec(s, m_items.toStdString());
        s.send(line("RUN", {"0"}));
        QVERIFY(!s.until("STARTED").empty());
        ::close(s.client); // the widget is gone
        s.client = -1;
        QVERIFY(p.waitForFinished(8000));
        QCOMPARE(p.exitCode(), 0);
        QVERIFY(QFileInfo::exists(marker)); // the item was not stopped
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemctl")).isEmpty());
    }

    void sigtermStopsScopes()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        const QString item = script(QStringLiteral("sleeper2.sh"), "#!/bin/sh\nexec sleep 30\n");
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, helperArgs({item}));
        QVERIFY(s.accept());
        QVERIFY(s.next());
        sendSpec(s, m_items.toStdString());
        s.send(line("RUN", {"0"}));
        QVERIFY(!s.until("STARTED").empty());
        ::kill(static_cast<pid_t>(p.processId()), SIGTERM);
        const auto msgs = s.until("EXIT");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 killed 15"));
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitStatus(), QProcess::NormalExit);
        QCOMPARE(SLB::Test::stubCalls(QStringLiteral("systemctl")).size(), 1);
    }

    void refusedItem()
    {
        // a program in a world-writable directory is refused as root (S02)
        const QString dir = qEnvironmentVariable("TMPDIR") + QStringLiteral("/open");
        QDir().mkpath(dir);
        ::chmod(QFile::encodeName(dir).constData(), 0777);
        const QString item = dir + QStringLiteral("/x.sh");
        QFile f(item);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\n");
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, helperArgs({item}));
        QVERIFY(s.accept());
        QVERIFY(s.next());
        sendSpec(s, m_items.toStdString());
        s.send(line("RUN", {"0"}));
        const auto msgs = s.until("EXIT");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        bool s02 = false;
        for (const Message &m : msgs) {
            if (m.verb == "CHECK" && m.fields[1] == "refuse" && m.fields[2] == "S02") {
                s02 = true;
                QCOMPARE(QString::fromStdString(b64decode(m.fields[3]).value()), item + QLatin1Char('\n') + dir + QStringLiteral("\nothers"));
            }
        }
        QVERIFY(s02);
        s.send(line("BYE", {}));
        QVERIFY(p.waitForFinished(5000));
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
        ::chmod(QFile::encodeName(dir).constData(), 0700);
    }

    void adoptAndUnadopt()
    {
        const QString src = script(QStringLiteral("fix-dns.sh"), "#!/bin/sh\necho fixed\n");
        const QString name = QStringLiteral("fix-dns.sh-0123456789ab");
        const QString adoptDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        QDir(adoptDir).removeRecursively();
        {
            Server s;
            QVERIFY(s.listen());
            QProcess p;
            startHelper(p, {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                            socketPath(), QStringLiteral("--adopt"), src, name});
            QVERIFY(s.accept());
            const auto hello = s.next();
            QVERIFY(hello);
            QCOMPARE(hello->fields[2], std::string("0"));
            const auto msgs = s.until("ADOPTED");
            QVERIFY(!msgs.empty());
            const Message &a = msgs.back();
            const QString dest = adoptDir + QLatin1Char('/') + QString::fromStdString(unitUser()) + QLatin1Char('/') + name;
            QCOMPARE(QString::fromStdString(b64decode(a.fields[0]).value()), dest);
            QVERIFY(s.eof());
            QVERIFY(p.waitForFinished(5000));
            QCOMPARE(p.exitCode(), 0);
            QFile copy(dest);
            QVERIFY(copy.open(QIODevice::ReadOnly));
            QCOMPARE(copy.readAll(), QByteArray("#!/bin/sh\necho fixed\n"));
            QCOMPARE(copy.permissions() & (QFile::WriteGroup | QFile::WriteOther), QFile::Permissions());
            struct stat st{};
            QCOMPARE(::stat(QFile::encodeName(dest).constData(), &st), 0);
            // 0755 only when everyone can reach the source; the test directory may sit below a private home
            if (everyoneReaches(QFileInfo(src).path())) {
                QCOMPARE(st.st_mode & 07777, mode_t(0755));
            } else {
                QVERIFY((st.st_mode & 07777) == 0750 || (st.st_mode & 07777) == 0700);
            }
            QCOMPARE(a.fields[2], std::to_string(st.st_dev));
            QCOMPARE(a.fields[3], std::to_string(st.st_ino));
            QCOMPARE(a.fields[4], std::to_string(st.st_size));
            const int fd = ::open(QFile::encodeName(dest).constData(), O_RDONLY | O_CLOEXEC);
            QCOMPARE(a.fields[1], slbsafety::sha256File(fd));
            ::close(fd);
            // no temporary file left behind
            QCOMPARE(QDir(QFileInfo(dest).path()).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), QStringList{name});
        }
        {
            Server s;
            QVERIFY(s.listen());
            QProcess p;
            startHelper(p, {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                            socketPath(), QStringLiteral("--unadopt"), name});
            QVERIFY(s.accept());
            QVERIFY(s.next());
            const auto msgs = s.until("EXIT");
            QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 0"));
            QVERIFY(p.waitForFinished(5000));
            QVERIFY(!QFileInfo::exists(adoptDir + QLatin1Char('/') + QString::fromStdString(unitUser()) + QLatin1Char('/') + name));
        }
    }

    void adoptRefusesUnsafeSource_data()
    {
        // never follow a link, never copy what the invoking user could not read and run
        QTest::addColumn<QString>("kind");
        QTest::newRow("link to a root file") << QStringLiteral("link-file");
        QTest::newRow("link to a root-only file") << QStringLiteral("link-shadow");
        QTest::newRow("link in a directory") << QStringLiteral("link-dir");
        QTest::newRow("root file the user cannot read") << QStringLiteral("root-private");
        QTest::newRow("directory") << QStringLiteral("dir");
        QTest::newRow("not canonical") << QStringLiteral("dotdot");
    }
    void adoptRefusesUnsafeSource()
    {
        QFETCH(QString, kind);
        const QString adoptDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        QDir(adoptDir).removeRecursively();
        const QString base = m_items + QStringLiteral("/adopt-") + kind;
        QDir(base).removeRecursively();
        QVERIFY(QDir().mkpath(base + QStringLiteral("/real")));
        QString src;
        if (kind == QLatin1String("link-file")) {
            src = base + QStringLiteral("/backup.sh");
            QVERIFY(QFile::link(QStringLiteral("/etc/passwd"), src));
        } else if (kind == QLatin1String("link-shadow")) {
            src = base + QStringLiteral("/backup.sh");
            QVERIFY(QFile::link(QStringLiteral("/etc/shadow"), src));
        } else if (kind == QLatin1String("link-dir")) {
            QFile f(base + QStringLiteral("/real/tool.sh"));
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write("#!/bin/sh\n");
            f.close();
            f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner | QFile::ReadOther | QFile::ExeOther);
            QVERIFY(QFile::link(base + QStringLiteral("/real"), base + QStringLiteral("/via")));
            src = base + QStringLiteral("/via/tool.sh");
        } else if (kind == QLatin1String("root-private")) {
            if (!QFileInfo::exists(QStringLiteral("/etc/shadow")) || ::access("/etc/shadow", R_OK) == 0) {
                QSKIP("no unreadable /etc/shadow on this system");
            }
            src = QStringLiteral("/etc/shadow");
        } else if (kind == QLatin1String("dir")) {
            src = base + QStringLiteral("/real");
        } else {
            src = script(QStringLiteral("dotdot.sh"), "#!/bin/sh\n");
            src = base + QStringLiteral("/real/../../") + QFileInfo(src).fileName();
        }
        const QString name = QStringLiteral("backup.sh-0123456789ab");
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                        socketPath(), QStringLiteral("--adopt"), src, name});
        QVERIFY(s.accept());
        QVERIFY(s.next());
        std::vector<Message> msgs;
        while (const auto m = s.next(3000)) {
            msgs.push_back(*m);
        }
        QVERIFY(!find(msgs, "ADOPTED"));
        bool refused = false;
        for (const Message &m : msgs) {
            refused = refused || (m.verb == "CHECK" && m.fields.size() > 1 && m.fields[1] == "refuse");
        }
        QVERIFY(refused);
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitCode(), 1);
        const QString userDir = adoptDir + QLatin1Char('/') + QString::fromStdString(unitUser());
        QCOMPARE(QDir(userDir).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), QStringList());
    }

    // Whether every user may search every directory down to `dir` (other and group x bits, no
    // extended ACL): the test's own view of "reachable by everyone".
    static bool everyoneReaches(const QString &dir)
    {
        QString cur = QFileInfo(dir).canonicalFilePath();
        while (true) {
            struct stat st{};
            if (::stat(QFile::encodeName(cur).constData(), &st) != 0 || (st.st_mode & 0011) != 0011
                || ::getxattr(QFile::encodeName(cur).constData(), "system.posix_acl_access", nullptr, 0) >= 0) {
                return false;
            }
            if (cur == QLatin1String("/")) {
                return true;
            }
            cur = QFileInfo(cur).path();
        }
    }

    void adoptCopyModeFollowsSource_data()
    {
        // the copy is never readable by more people than the source, counting the
        // directories above it too
        QTest::addColumn<int>("srcMode");
        QTest::addColumn<int>("dirMode"); // 0: the items directory itself
        QTest::addColumn<bool>("worldReadable"); // when every directory above is reachable
        QTest::newRow("0755") << 0755 << 0 << true;
        QTest::newRow("0644 script without exec bit") << 0644 << 0 << true;
        QTest::newRow("0700") << 0700 << 0 << false;
        QTest::newRow("0750") << 0750 << 0 << false;
        QTest::newRow("0705, the group is shut out") << 0705 << 0 << false;
        QTest::newRow("0755 in a 0700 directory") << 0755 << 0700 << false;
        QTest::newRow("0755 in a 0750 directory") << 0755 << 0750 << false;
        QTest::newRow("0755 in a 0711 directory") << 0755 << 0711 << true;
    }
    void adoptCopyModeFollowsSource()
    {
        QFETCH(int, srcMode);
        QFETCH(int, dirMode);
        QFETCH(bool, worldReadable);
        const QString adoptDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        QDir(adoptDir).removeRecursively();
        QString src = script(QStringLiteral("mode-%1.sh").arg(srcMode, 0, 8), "#!/bin/sh\necho mode\n");
        const QString sub = m_items + QStringLiteral("/dir-%1").arg(dirMode, 0, 8);
        if (dirMode) {
            QVERIFY(QDir().mkpath(sub));
            const QString moved = sub + QLatin1Char('/') + QFileInfo(src).fileName();
            QFile::remove(moved);
            QVERIFY(QFile::rename(src, moved));
            src = moved;
            QCOMPARE(::chmod(QFile::encodeName(sub).constData(), static_cast<mode_t>(dirMode)), 0);
        }
        auto restore = qScopeGuard([&] {
            if (dirMode) {
                ::chmod(QFile::encodeName(sub).constData(), 0755);
            }
        });
        // the test directory may itself sit below a private home
        worldReadable = worldReadable && everyoneReaches(QFileInfo(src).path());
        QCOMPARE(::chmod(QFile::encodeName(src).constData(), static_cast<mode_t>(srcMode)), 0);
        const QString name = QStringLiteral("mode.sh-0123456789ab");
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                        socketPath(), QStringLiteral("--adopt"), src, name});
        QVERIFY(s.accept());
        QVERIFY(s.next());
        const auto msgs = s.until("ADOPTED");
        QVERIFY(find(msgs, "ADOPTED"));
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitCode(), 0);
        struct stat st{};
        const QString dest = adoptDir + QLatin1Char('/') + QString::fromStdString(unitUser()) + QLatin1Char('/') + name;
        QCOMPARE(::stat(QFile::encodeName(dest).constData(), &st), 0);
        if (worldReadable) {
            QCOMPARE(st.st_mode & 07777, mode_t(0755));
        } else {
            QCOMPARE(st.st_mode & 0007, mode_t(0));
            QVERIFY((st.st_mode & 07777) == 0750 || (st.st_mode & 07777) == 0700);
        }
    }

    void adoptOnlyApprovedContent()
    {
        // with --sha256 only the approved content is copied; a source changed since the
        // approval leaves no copy and never replaces the one already there
        const QString src = script(QStringLiteral("approved.sh"), "#!/bin/sh\necho approved\n");
        const QString name = QStringLiteral("approved.sh-0123456789ab");
        const QString adoptDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        const QString dest = adoptDir + QLatin1Char('/') + QString::fromStdString(unitUser()) + QLatin1Char('/') + name;
        QDir(adoptDir).removeRecursively();
        const int fd = ::open(QFile::encodeName(src).constData(), O_RDONLY | O_CLOEXEC);
        const std::string approved = slbsafety::sha256File(fd);
        ::close(fd);
        QCOMPARE(approved.size(), std::size_t(64));
        auto adopt = [&](const std::string &sha, std::vector<Message> *msgs) {
            Server s;
            if (!s.listen()) {
                return -1;
            }
            QProcess p;
            startHelper(p, {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                            socketPath(), QStringLiteral("--adopt"), src, name, QStringLiteral("--sha256"), QString::fromStdString(sha)});
            if (!s.accept() || !s.next()) {
                return -1;
            }
            while (const auto m = s.next(3000)) {
                msgs->push_back(*m);
            }
            return p.waitForFinished(5000) ? p.exitCode() : -1;
        };
        std::vector<Message> msgs;
        QCOMPARE(adopt(approved, &msgs), 0);
        const auto adopted = find(msgs, "ADOPTED");
        QVERIFY(adopted);
        QCOMPARE(adopted->fields[1], approved);
        // the original changes after the approval
        QFile f(src);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("#!/bin/sh\necho changed\n");
        f.close();
        msgs.clear();
        QCOMPARE(adopt(approved, &msgs), 1);
        QVERIFY(!find(msgs, "ADOPTED"));
        bool refused = false;
        for (const Message &m : msgs) {
            refused = refused || (m.verb == "CHECK" && m.fields.size() > 3 && m.fields[1] == "refuse"
                                  && b64decode(m.fields[3]).value_or("").find("not the file you approved") != std::string::npos);
        }
        QVERIFY(refused);
        QFile copy(dest);
        QVERIFY(copy.open(QIODevice::ReadOnly));
        QCOMPARE(copy.readAll(), QByteArray("#!/bin/sh\necho approved\n"));
        QCOMPARE(QDir(QFileInfo(dest).path()).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), QStringList{name});
    }

    void adoptRootScriptWithoutExecBit()
    {
        // a root-owned script without an exec bit runs through its interpreter (N08, S39), so the
        // user may adopt it as long as they can read it; /etc/profile is one
        const QString src = QFileInfo(QStringLiteral("/etc/profile")).canonicalFilePath();
        struct stat sst{};
        if (src.isEmpty() || ::stat(QFile::encodeName(src).constData(), &sst) != 0 || sst.st_uid != 0 || (sst.st_mode & 0111)
            || ::access(QFile::encodeName(src).constData(), R_OK) != 0) {
            QSKIP("no readable root-owned /etc/profile without an exec bit");
        }
        const QString adoptDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        QDir(adoptDir).removeRecursively();
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                        socketPath(), QStringLiteral("--adopt"), src, QStringLiteral("profile-0123456789ab")});
        QVERIFY(s.accept());
        QVERIFY(s.next());
        QVERIFY(find(s.until("ADOPTED"), "ADOPTED"));
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitCode(), 0);
    }

    void adoptRootProgram()
    {
        // a root-owned program the user can read and run anyway may be adopted
        const QString src = QFileInfo(QStringLiteral("/usr/bin/true")).canonicalFilePath();
        struct stat sst{};
        if (src.isEmpty() || ::stat(QFile::encodeName(src).constData(), &sst) != 0 || sst.st_uid != 0 || !(sst.st_mode & S_IROTH)
            || !(sst.st_mode & S_IXOTH)) {
            QSKIP("no world-readable root-owned true(1)");
        }
        const QString adoptDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        QDir(adoptDir).removeRecursively();
        Server s;
        QVERIFY(s.listen());
        QProcess p;
        startHelper(p, {QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                        socketPath(), QStringLiteral("--adopt"), src, QStringLiteral("true-0123456789ab")});
        QVERIFY(s.accept());
        QVERIFY(s.next());
        QVERIFY(find(s.until("ADOPTED"), "ADOPTED"));
        QVERIFY(p.waitForFinished(5000));
        QCOMPARE(p.exitCode(), 0);
        // world-readable below directories everyone can search: so is the copy
        struct stat st{};
        const QString dest = adoptDir + QLatin1Char('/') + QString::fromStdString(unitUser()) + QStringLiteral("/true-0123456789ab");
        QCOMPARE(::stat(QFile::encodeName(dest).constData(), &st), 0);
        if (everyoneReaches(QFileInfo(src).path()) && (sst.st_mode & 0044) == 0044) {
            QCOMPARE(st.st_mode & 07777, mode_t(0755));
        } else {
            QCOMPARE(st.st_mode & 0007, mode_t(0));
        }
    }

    void ttyHold()
    {
        // in a terminal the output goes to the tty, the helper prints the result and holds
        const QString item = script(QStringLiteral("tty.sh"), "#!/bin/sh\necho tty-out\nexit 3\n");
        Server s;
        QVERIFY(s.listen());
        const QByteArray program = QFile::encodeName(helperPath());
        std::vector<QByteArray> args = {program, "--proto", "1", "--method", "sudo", "--channel", QFile::encodeName(socketPath()), "--tty", "--hold",
                                        "onerror", "--item", "0", "-", "0", "1", QFile::encodeName(item)};
        std::vector<char *> argv;
        for (QByteArray &a : args) {
            argv.push_back(a.data());
        }
        argv.push_back(nullptr);
        int master = -1;
        const pid_t pid = forkpty(&master, nullptr, nullptr, nullptr);
        QVERIFY(pid >= 0);
        if (pid == 0) {
            ::execv(argv[0], argv.data());
            ::_exit(127);
        }
        QVERIFY(s.accept());
        QVERIFY(s.next());
        sendSpec(s, m_items.toStdString());
        s.send(line("RUN", {"0"}));
        const auto msgs = s.until("EXIT");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 3"));
        QVERIFY(!find(msgs, "OUT"));
        s.send(line("BYE", {}));
        QByteArray tty;
        QElapsedTimer t;
        t.start();
        while (!tty.contains("Press Enter to close this window.") && t.elapsed() < 8000) {
            struct pollfd p{master, POLLIN, 0};
            if (::poll(&p, 1, 200) > 0) {
                char buf[4096];
                const ssize_t n = ::read(master, buf, sizeof buf);
                if (n > 0) {
                    tty.append(buf, n);
                }
            }
        }
        QVERIFY2(tty.contains("tty-out"), tty.constData());
        QVERIFY2(tty.contains("[tty.sh exited with 3]"), tty.constData());
        QVERIFY2(tty.contains("Press Enter to close this window."), tty.constData());
        // still holding
        int status = 0;
        QCOMPARE(::waitpid(pid, &status, WNOHANG), 0);
        (void)!::write(master, "\n", 1);
        QElapsedTimer w;
        w.start();
        pid_t r = 0;
        while ((r = ::waitpid(pid, &status, WNOHANG)) == 0 && w.elapsed() < 5000) {
            QTest::qWait(20);
        }
        QCOMPARE(r, pid);
        QVERIFY(WIFEXITED(status));
        QCOMPARE(WEXITSTATUS(status), 3); // the item's exit code
        ::close(master);
    }

    void ttyRefusesNameWithEscapes_data()
    {
        QTest::addColumn<QByteArray>("name");
        QTest::addColumn<QByteArray>("shown"); // the note's text for it
        QTest::addColumn<QByteArray>("never"); // what must not reach the terminal
        QTest::newRow("escape") << QByteArray("clear\x1b[2Jscreen.sh") << QByteArray("clear?[2Jscreen.sh hidden-text") << QByteArray("\x1b");
        // a line break would put the rest of the name on a line of its own, as if the helper said it
        QTest::newRow("line break") << QByteArray("x\nslb-root-helper: anything.sh") << QByteArray("x?slb-root-helper: anything.sh hidden-text")
                                    << QByteArray("\nslb-root-helper: anything");
        // U+009B, the one-character form of ESC [ for some terminals
        QTest::newRow("C1 control") << QByteArray("csi\xc2\x9b" "2Jscreen.sh") << QByteArray("csi?2Jscreen.sh hidden-text") << QByteArray("\x9b");
    }

    void ttyRefusesNameWithEscapes()
    {
        // an item file whose name holds an escape sequence is refused, and the note about it
        // never carries the sequence to the terminal
        QFETCH(QByteArray, name);
        QFETCH(QByteArray, shown);
        QFETCH(QByteArray, never);
        const QString item = script(QString::fromUtf8(name), "#!/bin/sh\necho ran\n");
        Server s;
        QVERIFY(s.listen());
        const QByteArray program = QFile::encodeName(helperPath());
        std::vector<QByteArray> args = {program, "--proto", "1", "--method", "sudo", "--channel", QFile::encodeName(socketPath()), "--tty", "--hold",
                                        "never", "--item", "0", "-", "0", "1", QFile::encodeName(item)};
        std::vector<char *> argv;
        for (QByteArray &a : args) {
            argv.push_back(a.data());
        }
        argv.push_back(nullptr);
        int master = -1;
        const pid_t pid = forkpty(&master, nullptr, nullptr, nullptr);
        QVERIFY(pid >= 0);
        if (pid == 0) {
            ::execv(argv[0], argv.data());
            ::_exit(127);
        }
        QVERIFY(s.accept());
        QVERIFY(s.next());
        sendSpec(s, m_items.toStdString());
        s.send(line("RUN", {"0"}));
        const auto msgs = s.until("EXIT");
        QVERIFY(!msgs.empty());
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        const Message *check = find(msgs, "CHECK");
        QVERIFY(check);
        QCOMPARE(check->fields[2], std::string("S01"));
        QCOMPARE(b64decode(check->fields[3]).value_or(""), item.toStdString() + "\nhidden-text");
        s.send(line("BYE", {}));
        QByteArray tty;
        int status = 0;
        pid_t r = 0;
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < 8000) {
            struct pollfd p{master, POLLIN, 0};
            if (::poll(&p, 1, 50) > 0) {
                char buf[4096];
                const ssize_t n = ::read(master, buf, sizeof buf);
                if (n > 0) {
                    tty.append(buf, n);
                    continue;
                }
            }
            if (r == pid) {
                break; // exited, and the terminal has nothing more
            }
            r = ::waitpid(pid, &status, WNOHANG);
        }
        QCOMPARE(r, pid);
        QVERIFY(WIFEXITED(status));
        QCOMPARE(WEXITSTATUS(status), 125);
        QVERIFY2(tty.contains("refused (S01)"), tty.constData());
        QVERIFY2(tty.contains(shown), tty.constData());
        QVERIFY2(!tty.contains(never), tty.constData());
        QVERIFY(!tty.contains('\x1b'));
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
        ::close(master);
    }

    // ---- the passwordless copy (the test helper started as slb-root-helper-nopasswd) ----

    void passwordlessRefusals()
    {
        const QString state = m_items + QStringLiteral("/sudoers-root");
        QDir(state).removeRecursively();
        QDir().mkpath(state + QStringLiteral("/var/lib/superlaunchbox"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(state));
        auto guard = qScopeGuard([] {
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
        });
        const QString item = script(QStringLiteral("noop2.sh"), "#!/bin/sh\nexit 0\n");
        const QStringList head{QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("sudo-nopasswd"),
                               QStringLiteral("--channel"), socketPath()};
        auto run = [](const QStringList &args, QByteArray *err = nullptr) {
            QProcess p;
            p.start(nopasswdPath(), args);
            p.waitForFinished();
            if (err) {
                *err = p.readAllStandardError();
            }
            return p.exitCode();
        };
        QByteArray err;
        // approving needs a password: refused before anything else (exit 7)
        const QStringList approveArgs = QStringList{QStringLiteral("--approve"), QStringLiteral("k")} + head
            + QStringList{QStringLiteral("--cwd"), QStringLiteral("/"), QStringLiteral("--item"), QStringLiteral("0"), QStringLiteral("-"), QStringLiteral("0"),
                          QStringLiteral("1"), item};
        QCOMPARE(run(approveArgs, &err), 7);
        QVERIFY2(err.contains("needs a password"), err.constData());
        // a protected copy too, while only approved programs may start
        QCOMPARE(run(head + QStringList{QStringLiteral("--adopt"), item, QStringLiteral("noop2.sh-0123456789ab")}, &err), 7);
        QCOMPARE(run(head + QStringList{QStringLiteral("--unadopt"), QStringLiteral("noop2.sh-0123456789ab")}), 7);
        // with "any program" chosen the copy is not refused (no widget listens here: exit 4)
        QFile mode(state + QStringLiteral("/var/lib/superlaunchbox/sudo-mode-") + QString::number(::getuid()));
        QVERIFY(mode.open(QIODevice::WriteOnly));
        mode.write("any\n");
        mode.close();
        QCOMPARE(run(head + QStringList{QStringLiteral("--adopt"), item, QStringLiteral("noop2.sh-0123456789ab")}), 4);
        // the helper itself (a password was asked) may approve: it gets as far as the channel
        QProcess p;
        p.start(helperPath(), approveArgs);
        QVERIFY(p.waitForFinished());
        QCOMPARE(p.exitCode(), 4);
        // removing approvals needs no channel and no password; a bad id is a usage error
        QCOMPARE(run({QStringLiteral("--unapprove"), QStringLiteral("nonsense")}), 2);
        QCOMPARE(run({QStringLiteral("--unapprove"), QStringLiteral("all"), QStringLiteral("x")}), 2);
        QProcess u;
        u.start(nopasswdPath(), {QStringLiteral("--unapprove"), QStringLiteral("all")});
        QVERIFY(u.waitForFinished());
        QCOMPARE(u.exitCode(), 0);
        QCOMPARE(u.readAllStandardOutput(), QByteArray("slb-root-helper: removed 0\n"));
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
    }

    void passwordlessRefusalInTerminalDoesNotHold_data()
    {
        QTest::addColumn<QByteArray>("name");
        QTest::addColumn<QByteArray>("shown");
        QTest::newRow("plain name") << QByteArray("notapproved.sh") << QByteArray("notapproved.sh is not approved to start without a password");
        // the refusal comes before the checks of a start: its line is made safe for the terminal too
        QTest::newRow("name with an escape") << QByteArray("clear\x1b[2Jscreen.sh") << QByteArray("clear?[2Jscreen.sh is not approved to start without a password");
        QTest::newRow("name with a line break") << QByteArray("x\nslb-root-helper: anything.sh")
                                                << QByteArray("x?slb-root-helper: anything.sh is not approved to start without a password");
    }

    void passwordlessRefusalInTerminalDoesNotHold()
    {
        QFETCH(QByteArray, name);
        QFETCH(QByteArray, shown);
        // in a terminal, a passwordless start that is not approved is refused before
        // anything starts; the line says why, but the helper does not wait for Enter: the widget
        // shows the approval and closes the window (an ordinary refusal still holds, ttyHold above)
        const QString state = m_items + QStringLiteral("/sudoers-root-tty");
        QDir(state).removeRecursively();
        QDir().mkpath(state + QStringLiteral("/var/lib/superlaunchbox"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(state));
        auto guard = qScopeGuard([] {
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
        });
        const QString item = script(QString::fromUtf8(name), "#!/bin/sh\necho must-not-run\n");
        Server s;
        QVERIFY(s.listen());
        const QByteArray program = QFile::encodeName(nopasswdPath());
        std::vector<QByteArray> args = {program, "--proto", "1", "--method", "sudo-nopasswd", "--channel", QFile::encodeName(socketPath()), "--tty", "--hold",
                                        "always", "--item", "0", "-", "0", "1", QFile::encodeName(item)};
        std::vector<char *> argv;
        for (QByteArray &a : args) {
            argv.push_back(a.data());
        }
        argv.push_back(nullptr);
        int master = -1;
        const pid_t pid = forkpty(&master, nullptr, nullptr, nullptr);
        QVERIFY(pid >= 0);
        if (pid == 0) {
            ::setenv("SUDO_UID", std::to_string(::getuid()).c_str(), 1);
            ::execv(argv[0], argv.data());
            ::_exit(127);
        }
        QVERIFY(s.accept());
        QVERIFY(s.next());
        sendSpec(s, m_items.toStdString());
        s.send(line("RUN", {"0"}));
        const auto msgs = s.until("EXIT");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        bool s44 = false;
        for (const Message &m : msgs) {
            s44 = s44 || (m.verb == "CHECK" && m.fields[2] == "S44");
        }
        QVERIFY(s44);
        s.send(line("BYE", {}));
        // it ends by itself, without anybody pressing Enter
        QByteArray tty;
        QElapsedTimer w;
        w.start();
        int status = 0;
        pid_t r = 0;
        while ((r = ::waitpid(pid, &status, WNOHANG)) == 0 && w.elapsed() < 5000) {
            struct pollfd p{master, POLLIN, 0};
            if (::poll(&p, 1, 50) > 0) {
                char buf[4096];
                const ssize_t n = ::read(master, buf, sizeof buf);
                if (n > 0) {
                    tty.append(buf, n);
                }
            }
        }
        QCOMPARE(r, pid);
        QVERIFY(WIFEXITED(status));
        QCOMPARE(WEXITSTATUS(status), 125); // nothing ran
        for (int i = 0; i < 20; ++i) {
            struct pollfd p{master, POLLIN, 0};
            if (::poll(&p, 1, 20) <= 0) {
                break;
            }
            char buf[4096];
            const ssize_t n = ::read(master, buf, sizeof buf);
            if (n <= 0) {
                break;
            }
            tty.append(buf, n);
        }
        QVERIFY2(tty.contains("slb-root-helper: refused (S44)"), tty.constData());
        QVERIFY2(tty.contains(shown), tty.constData());
        QVERIFY2(!tty.contains('\x1b') && !tty.contains("\nslb-root-helper: anything"), tty.constData());
        QVERIFY2(!tty.contains("Press Enter"), tty.constData());
        QVERIFY2(!tty.contains("must-not-run"), tty.constData());
        ::close(master);
    }

    void linkedCopyIsRefused()
    {
        // sudo started the passwordless copy's path, but the process is the helper itself
        // (the copy is a link to it): the rule would hand out every right a password gives (exit 6)
        const QStringList args{QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("sudo-nopasswd"),
                               QStringLiteral("--channel"), socketPath(), QStringLiteral("--item"), QStringLiteral("0"), QStringLiteral("-"),
                               QStringLiteral("0"), QStringLiteral("1"), QStringLiteral("/bin/true")};
        auto run = [&args](const QString &sudoCommand, QByteArray *err) {
            QProcess p;
            QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
            env.insert(QStringLiteral("SUDO_UID"), QString::number(::getuid()));
            env.insert(QStringLiteral("SUDO_GID"), QString::number(::getgid()));
            env.insert(QStringLiteral("SUDO_COMMAND"), sudoCommand + QLatin1Char(' ') + args.join(QLatin1Char(' ')));
            p.setProcessEnvironment(env);
            p.start(helperPath(), args);
            p.waitForFinished();
            *err = p.readAllStandardError();
            return p.exitCode();
        };
        QByteArray err;
        QCOMPARE(run(nopasswdPath(), &err), 6);
        QVERIFY2(err.contains("must be a file of its own"), err.constData());
        QCOMPARE(run(QStringLiteral("/usr/local/libexec/superlaunchbox/./slb-root-helper-nopasswd"), &err), 6);
        // sudo with a password, naming the helper itself: on to the channel (none listens: exit 4)
        QCOMPARE(run(helperPath(), &err), 4);
    }

    void passwordlessResetsLimits()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        // sudo keeps the caller's limits; a tiny file size limit must not reach a
        // program started without a password (it would fail half-way through a write)
        const QString state = m_items + QStringLiteral("/sudoers-root3");
        QDir(state).removeRecursively();
        QDir().mkpath(state + QStringLiteral("/var/lib/superlaunchbox"));
        QFile mode(state + QStringLiteral("/var/lib/superlaunchbox/sudo-mode-") + QString::number(::getuid()));
        QVERIFY(mode.open(QIODevice::WriteOnly));
        mode.write("any\n");
        mode.close();
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(state));
        auto guard = qScopeGuard([] {
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
        });
        const QString item = script(QStringLiteral("limits.sh"), "#!/bin/sh\nulimit -f\nulimit -t\nulimit -n\n");
        auto output = [&](const QString &program, const QString &method, bool tinyFiles) {
            Server s;
            s.listen();
            QProcess p;
            p.setProgram(program);
            QStringList args = helperArgs({item});
            args[3] = method;
            p.setArguments(args);
            p.setChildProcessModifier([tinyFiles] {
                if (tinyFiles) {
                    struct rlimit fsize{512, RLIM_INFINITY};
                    ::setrlimit(RLIMIT_FSIZE, &fsize);
                }
                struct rlimit cpu{1000, RLIM_INFINITY};
                ::setrlimit(RLIMIT_CPU, &cpu);
                struct rlimit nofile{64, 64};
                ::setrlimit(RLIMIT_NOFILE, &nofile);
            });
            p.start();
            std::string out;
            if (s.accept() && s.next()) {
                sendSpec(s, m_items.toStdString());
                s.send(line("RUN", {"0"}));
                out = outText(s.until("EXIT"), "1");
                s.send(line("BYE", {}));
            }
            p.waitForFinished(8000);
            return out;
        };
        // a hard limit stays as it is (the test helper is not root)
        QCOMPARE(output(nopasswdPath(), QStringLiteral("sudo-nopasswd"), true), std::string("unlimited\nunlimited\n64\n"));
        // with a password the caller chose its own limits
        QCOMPARE(output(helperPath(), QStringLiteral("pkexec"), false), std::string("unlimited\n1000\n64\n"));
    }

    void passwordlessResetsStarvation()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        // sudo keeps the caller's other limits too: no signals queued, no locked memory, no message
        // queues, one CPU. The unprivileged test helper can raise a soft limit to its hard one and
        // widen the CPUs, which is what a root helper does too (it takes PID 1's limits)
        const QString state = m_items + QStringLiteral("/sudoers-root4");
        QDir(state).removeRecursively();
        QDir().mkpath(state + QStringLiteral("/var/lib/superlaunchbox"));
        QFile mode(state + QStringLiteral("/var/lib/superlaunchbox/sudo-mode-") + QString::number(::getuid()));
        QVERIFY(mode.open(QIODevice::WriteOnly));
        mode.write("any\n");
        mode.close();
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(state));
        auto guard = qScopeGuard([] {
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
        });
        cpu_set_t mine;
        CPU_ZERO(&mine);
        QCOMPARE(::sched_getaffinity(0, sizeof mine, &mine), 0);
        if (CPU_COUNT(&mine) < 2) {
            QSKIP("needs two CPUs");
        }
        const QString item = script(QStringLiteral("starve.sh"),
                                    "#!/bin/sh\ngrep -E '^(Max pending signals|Max locked memory|Max msgqueue size) ' /proc/self/limits\n"
                                    "grep '^Cpus_allowed_list:' /proc/self/status\n");
        auto output = [&](const QString &program, const QString &method) {
            Server s;
            s.listen();
            QProcess p;
            p.setProgram(program);
            QStringList args = helperArgs({item});
            args[3] = method;
            p.setArguments(args);
            p.setChildProcessModifier([] {
                for (const int r : {RLIMIT_SIGPENDING, RLIMIT_MEMLOCK, RLIMIT_MSGQUEUE}) {
                    struct rlimit cur{};
                    ::getrlimit(r, &cur);
                    cur.rlim_cur = 0;
                    ::setrlimit(r, &cur);
                }
                cpu_set_t one;
                CPU_ZERO(&one);
                CPU_SET(0, &one);
                ::sched_setaffinity(0, sizeof one, &one);
            });
            p.start();
            std::string out;
            if (s.accept() && s.next()) {
                sendSpec(s, m_items.toStdString());
                s.send(line("RUN", {"0"}));
                out = outText(s.until("EXIT"), "1");
                s.send(line("BYE", {}));
            }
            p.waitForFinished(8000);
            return QString::fromStdString(out);
        };
        // soft == hard for each limit, and the CPUs this test may use
        auto softEqualsHard = [](const QString &out) {
            int seen = 0;
            for (const QString &l : out.split(u'\n')) {
                if (!l.startsWith(QLatin1String("Max "))) {
                    continue;
                }
                const QStringList w = l.mid(26).split(u' ', Qt::SkipEmptyParts);
                if (w.size() < 2 || w[0] != w[1]) {
                    return false;
                }
                ++seen;
            }
            return seen == 3;
        };
        QFile status(QStringLiteral("/proc/self/status"));
        QVERIFY(status.open(QIODevice::ReadOnly));
        QString allowed;
        for (const QByteArray &l : status.readAll().split('\n')) {
            if (l.startsWith("Cpus_allowed_list:")) {
                allowed = QString::fromLatin1(l).simplified();
            }
        }
        const QString passwordless = output(nopasswdPath(), QStringLiteral("sudo-nopasswd"));
        QVERIFY2(softEqualsHard(passwordless), qPrintable(passwordless));
        QVERIFY2(passwordless.simplified().contains(allowed), qPrintable(passwordless + QStringLiteral(" / ") + allowed));
        // with a password the caller chose them
        const QString withPassword = output(helperPath(), QStringLiteral("pkexec"));
        QVERIFY2(!softEqualsHard(withPassword), qPrintable(withPassword));
        QVERIFY2(withPassword.contains(QStringLiteral("Cpus_allowed_list:\t0\n")), qPrintable(withPassword));
    }

    void passwordlessResetsPersonality()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        // `setarch i686 --uname-2.6` survives sudo's setuid exec (PER_LINUX32 and UNAME26 are not
        // cleared on it), so an approved installer would see another machine and kernel; the
        // passwordless copy starts items with the default personality
        const QString state = m_items + QStringLiteral("/sudoers-root5");
        QDir(state).removeRecursively();
        QDir().mkpath(state + QStringLiteral("/var/lib/superlaunchbox"));
        QFile mode(state + QStringLiteral("/var/lib/superlaunchbox/sudo-mode-") + QString::number(::getuid()));
        QVERIFY(mode.open(QIODevice::WriteOnly));
        mode.write("any\n");
        mode.close();
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(state));
        auto guard = qScopeGuard([] {
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
        });
        const QString item = script(QStringLiteral("personality.sh"), "#!/bin/sh\ncat /proc/self/personality\n");
        auto output = [&](const QString &program, const QString &method) {
            Server s;
            s.listen();
            QProcess p;
            p.setProgram(program);
            QStringList args = helperArgs({item});
            args[3] = method;
            p.setArguments(args);
            p.setChildProcessModifier([] {
                ::personality(static_cast<unsigned long>(PER_LINUX32) | static_cast<unsigned long>(UNAME26));
            });
            p.start();
            std::string out;
            if (s.accept() && s.next()) {
                sendSpec(s, m_items.toStdString());
                s.send(line("RUN", {"0"}));
                out = outText(s.until("EXIT"), "1");
                s.send(line("BYE", {}));
            }
            p.waitForFinished(8000);
            return QString::fromStdString(out).trimmed();
        };
        QCOMPARE(output(nopasswdPath(), QStringLiteral("sudo-nopasswd")), QStringLiteral("00000000"));
        // with a password the caller chose it
        QCOMPARE(output(helperPath(), QStringLiteral("pkexec")), QStringLiteral("00020008"));
    }

    void approveWithCopyThenStartWithoutPassword()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        const QString state = m_items + QStringLiteral("/sudoers-root2");
        QDir(state).removeRecursively();
        QDir().mkpath(state + QStringLiteral("/var/lib")); // the helper creates only its own directory
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(state));
        auto guard = qScopeGuard([] {
            qunsetenv("SLB_TEST_SUDOERS_ROOT");
        });
        const QString adoptDir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        QDir(adoptDir).removeRecursively();
        // An approved working folder must be protected with every folder above it, and for an
        // approval only its owner counts, never a group. The scratch folders below the build
        // tree are not that when the tree was made with umask 0002 (group-writable folders above
        // them), so the source and the working folder lie in the runtime directory: below /tmp,
        // where prepare_dirs makes every folder 0700, wherever the build tree is
        const QString base = qEnvironmentVariable("XDG_RUNTIME_DIR") + QStringLiteral("/approve");
        QDir(base).removeRecursively();
        const QString work = base + QStringLiteral("/work");
        const QString shared = base + QStringLiteral("/shared");
        QVERIFY(QDir().mkpath(work) && QDir().mkpath(shared));
        QCOMPARE(::chmod(QFile::encodeName(work).constData(), 0755), 0);
        QCOMPARE(::chmod(QFile::encodeName(shared).constData(), 0775), 0);
        const QString src = base + QStringLiteral("/backup.sh");
        {
            QFile f(src);
            QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
            f.write("#!/bin/sh\necho backed-up\n");
            f.close();
            QCOMPARE(::chmod(QFile::encodeName(src).constData(), 0755), 0);
        }
        const QString sha = QString::fromLatin1(QCryptographicHash::hash("#!/bin/sh\necho backed-up\n", QCryptographicHash::Sha256).toHex());
        const QString name = QStringLiteral("backup.sh-0123456789ab");
        const QString dest = adoptDir + QLatin1Char('/') + QString::fromStdString(unitUser()) + QLatin1Char('/') + name;
        std::string cwd = shared.toStdString();
        auto session = [&](const QString &program, const QString &method, const QStringList &mode, const QString &file) {
            Server s;
            s.listen();
            QProcess p;
            p.setProgram(program);
            // an approval names itself first
            const bool approving = !mode.isEmpty() && mode.first() == QLatin1String("--approve");
            p.setArguments((approving ? mode.mid(0, 2) : QStringList())
                           + QStringList{QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), method, QStringLiteral("--channel"), socketPath()}
                           + (approving ? mode.mid(2) : mode)
                           + QStringList{QStringLiteral("--item"), QStringLiteral("0"), QStringLiteral("-"), QStringLiteral("0"), QStringLiteral("1"), file});
            p.start();
            std::vector<Message> msgs;
            if (s.accept() && s.next()) {
                sendSpec(s, cwd, {"FOO=1"});
                s.send(line("RUN", {"0"}));
                msgs = s.until("EXIT");
                s.send(line("BYE", {}));
            }
            p.waitForFinished(8000);
            return msgs;
        };
        auto approve = [&] {
            return session(helperPath(), QStringLiteral("pkexec"),
                           {QStringLiteral("--approve"), src, QStringLiteral("--cwd"), QString::fromStdString(cwd), QStringLiteral("--env"),
                            QStringLiteral("FOO=1"), QStringLiteral("--limit"), QStringLiteral("memorymax=104857600"), QStringLiteral("--limit"),
                            QStringLiteral("cpuweight=50"), QStringLiteral("--adopt"), src, name, QStringLiteral("--sha256"), sha},
                           dest);
        };
        // a working folder that a group may write to is not protected: nothing is approved
        auto msgs = approve();
        QVERIFY(!msgs.empty());
        QVERIFY(!find(msgs, "APPROVED"));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        bool s46 = false;
        for (const Message &m : msgs) {
            s46 = s46 || (m.verb == "CHECK" && m.fields[2] == "S46" && b64decode(m.fields[3]).value_or("") == cwd + "\nfolder");
        }
        QVERIFY(s46);
        QVERIFY(!QFileInfo::exists(state + QStringLiteral("/var/lib/superlaunchbox/sudo-approved-") + QString::number(::getuid())));
        // one password: the copy and the approval in the same session, nothing started
        cwd = work.toStdString();
        msgs = approve();
        QVERIFY(!msgs.empty());
        const Message *adopted = find(msgs, "ADOPTED");
        QVERIFY(adopted);
        QCOMPARE(QString::fromStdString(b64decode(adopted->fields[0]).value()), dest);
        const Message *approved = find(msgs, "APPROVED");
        if (!approved) {
            for (const Message &m : msgs) {
                qWarning() << describe(m) << (m.verb == "CHECK" ? QString::fromStdString(b64decode(m.fields[3]).value_or("")) : QString());
            }
        }
        QVERIFY(approved);
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 0"));
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
        QFile list(state + QStringLiteral("/var/lib/superlaunchbox/sudo-approved-") + QString::number(::getuid()));
        QVERIFY(list.open(QIODevice::ReadOnly));
        QVERIFY(list.readAll().contains(QByteArray("id=") + QByteArray::fromStdString(approved->fields[1])));
        // after that: the copy starts without a password, exactly as approved
        msgs = session(nopasswdPath(), QStringLiteral("sudo-nopasswd"), {}, dest);
        QVERIFY(find(msgs, "STARTED"));
        // the original was never approved itself
        msgs = session(nopasswdPath(), QStringLiteral("sudo-nopasswd"), {}, src);
        QVERIFY(!msgs.empty());
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        bool s44 = false;
        for (const Message &m : msgs) {
            s44 = s44 || (m.verb == "CHECK" && m.fields[2] == "S44");
        }
        QVERIFY(s44);
        // a changed copy (an update of the protected copy) needs a new approval
        QFile copy(dest);
        QVERIFY(copy.setPermissions(copy.permissions() | QFile::WriteOwner));
        QVERIFY(copy.open(QIODevice::Append));
        copy.write("echo more\n");
        copy.close();
        msgs = session(nopasswdPath(), QStringLiteral("sudo-nopasswd"), {}, dest);
        QVERIFY(!msgs.empty());
        bool s45 = false;
        for (const Message &m : msgs) {
            s45 = s45 || (m.verb == "CHECK" && m.fields[2] == "S45" && b64decode(m.fields[3]).value_or("").find("content") != std::string::npos);
        }
        QVERIFY(s45);
        QDir(adoptDir).removeRecursively();
    }
};

QTEST_GUILESS_MAIN(TestHelperE2e)
#include "tst_helper_e2e.moc"
