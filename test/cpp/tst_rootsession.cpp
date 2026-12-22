// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_rootsession: RootSession with the pkexec / run0 / kdesu / sudo stubs in script mode. The
// scripts emulate the elevators and exec the built slb-root-helper-test, whose
// systemd-run/systemctl stubs emulate scopes. Covered: the happy path per method, the end reason
// for each way an elevator can end, the runtime directory, the limits, the authentication queue,
// the peer check, a unit user mismatch, lost items, stop and abort, Manual policy, destruction
// time, adopt, tty, endReasonText and liveSessionCount; passwordless sudo: `sudo -n --` end to end,
// its failure mapping, tty Denied and the queue bypass; an approval session (ADOPTED before
// APPROVED, nothing started, Completed) and the helper's exit 7. No real elevator is ever run.

#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QLocalSocket>
#include <QObject>
#include <QPointer>
#include <QProcess>
#include <QSignalSpy>
#include <QTest>

#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fakefs.h"
#include "fixtures.h"
#include "rootsession.h"
#include "stubtools.h"
#include "unituser.h"

using namespace SLB;
using SLB::Test::StubCall;

namespace
{
QString unitUser()
{
    const struct passwd *pw = getpwuid(getuid());
    return QString::fromStdString(slbsafety::unitUser(pw ? pw->pw_name : "", getuid()));
}

// Records every signal in order.
struct Recorder {
    QStringList events;
    QString adoptedPath;
    RootItemSpec::Pin pin;
    std::optional<RootSession::EndReason> reason;
    QString detail;
    QList<quint32> pids;

    void attach(RootSession *s)
    {
        QObject::connect(s, &RootSession::authenticated, s, [this](const QString &u) {
            events << QStringLiteral("authenticated ") + u;
        });
        QObject::connect(s, &RootSession::checkResult, s, [this](int i, const QString &v, const QString &code, const QString &) {
            events << QStringLiteral("check %1 %2 %3").arg(i).arg(v, code);
        });
        QObject::connect(s, &RootSession::itemStarted, s, [this](int i, const QString &scope, quint32 pid) {
            events << QStringLiteral("started %1 %2").arg(i).arg(scope);
            pids << pid;
        });
        QObject::connect(s, &RootSession::itemOutput, s, [this](int i, int stream, const QByteArray &bytes) {
            events << QStringLiteral("out %1 %2 %3").arg(i).arg(stream).arg(QString::fromUtf8(bytes).trimmed());
        });
        QObject::connect(s, &RootSession::itemExited, s, [this](int i, const QString &how, int value) {
            events << QStringLiteral("exit %1 %2 %3").arg(i).arg(how).arg(value);
        });
        QObject::connect(s, &RootSession::adopted, s, [this](const QString &path, const RootItemSpec::Pin &p) {
            events << QStringLiteral("adopted");
            adoptedPath = path;
            pin = p;
        });
        QObject::connect(s, &RootSession::approved, s, [this](int i, const QString &id) {
            events << QStringLiteral("approved %1 %2").arg(i).arg(id.size());
        });
        QObject::connect(s, &RootSession::finished, s, [this](RootSession::EndReason r, const QString &d) {
            if (reason) {
                events << QStringLiteral("finished twice");
            }
            reason = r;
            detail = d;
            events << QStringLiteral("finished %1").arg(int(r));
        });
    }
    bool waitFinished(int ms = 15000)
    {
        QElapsedTimer t;
        t.start();
        while (!reason && t.elapsed() < ms) {
            QTest::qWait(20);
        }
        return reason.has_value();
    }
    bool waitFor(const QString &prefix, int ms = 10000)
    {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < ms) {
            for (const QString &e : std::as_const(events)) {
                if (e.startsWith(prefix)) {
                    return true;
                }
            }
            QTest::qWait(20);
        }
        qWarning() << "missing" << prefix << "in" << events;
        return false;
    }
    QStringList matching(const QString &prefix) const
    {
        QStringList out;
        for (const QString &e : events) {
            if (e.startsWith(prefix)) {
                out << e;
            }
        }
        return out;
    }
};

QByteArray elevatorScript(const QByteArray &checks, const QByteArray &before)
{
    return QByteArray("#!/bin/sh\n# SPDX-License-Identifier: GPL-2.0-or-later\n") + checks + before + "\nexec \"$@\"\n";
}

const QByteArray kPkexecChecks = R"SH(
[ "$1" = "--disable-internal-agent" ] || { echo "pkexec emulation: missing --disable-internal-agent" >&2; exit 127; }
shift
[ "$1" = "$SLB_TEST_LIBEXEC/slb-root-helper" ] || { echo "pkexec emulation: not the helper: $1" >&2; exit 127; }
for v in SHELL LANG LANGUAGE TERM COLORTERM; do
    val=$(printenv "$v")
    case $val in */*|*%*|*..*) echo "pkexec emulation: refused $v" >&2; exit 127 ;; esac
done
PKEXEC_UID=$(id -u)
export PKEXEC_UID
)SH";

const QByteArray kRun0Checks = R"SH(
[ "$1" = "--pipe" ] || { echo "run0 emulation: no --pipe" >&2; exit 99; }
case $2 in --unit=superlaunchbox-*-session-????????????????) ;; *) echo "run0 emulation: bad unit $2" >&2; exit 99 ;; esac
while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
SUDO_UID=$(id -u); SUDO_GID=$(id -g); SUDO_USER=$(id -un)
export SUDO_UID SUDO_GID SUDO_USER
)SH";

// `sudo -n -- HELPER …`, never -k; sudo sets SUDO_UID for the helper
const QByteArray kSudoNoPasswdChecks = R"SH(
[ "$1 $2" = "-n --" ] || { echo "sudo emulation: expected -n --, got $1 $2" >&2; exit 99; }
shift 2
for a in "$@"; do [ "$a" = "-k" ] && { echo "sudo emulation: -k" >&2; exit 99; }; done
SUDO_UID=$(id -u); SUDO_GID=$(id -g); SUDO_USER=$(id -un)
export SUDO_UID SUDO_GID SUDO_USER
)SH";

QString toolFor(const QString &method)
{
    return method == QLatin1String("sudo-nopasswd") ? QStringLiteral("sudo") : method;
}

const QByteArray kKdesuChecks = R"SH(
[ "$1 $2 $3 $4 $5 $6" = "--noignorebutton -n -t -i system-run --" ] || { echo "kdesu emulation: bad options" >&2; exit 99; }
shift 6
)SH";
}

QByteArray checksFor(const QString &method)
{
    if (method == QLatin1String("pkexec")) {
        return kPkexecChecks;
    }
    if (method == QLatin1String("run0")) {
        return kRun0Checks;
    }
    if (method == QLatin1String("sudo-nopasswd")) {
        return kSudoNoPasswdChecks;
    }
    return kKdesuChecks;
}

class TestRootSession : public QObject
{
    Q_OBJECT

    Paths m_paths;
    ToolSnapshot m_tools;
    QString m_items;
    int m_rand = 0;
    QList<qint64> m_kill; // process groups to clean up

    QString nextRand()
    {
        return QStringLiteral("%1").arg(++m_rand + 0xabc000, 16, 16, QLatin1Char('0'));
    }

    QString item(const QString &name, const QByteArray &body)
    {
        const QString path = m_items + QLatin1Char('/') + name;
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            return path;
        }
        f.write(body);
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner | QFile::ReadGroup | QFile::ExeGroup);
        return path;
    }

    void useElevator(const QString &tool, const QByteArray &checks, const QByteArray &before = {})
    {
        const QString script = SLB::Test::writeStubScript(tool + QStringLiteral("-emulation-") + QString::number(++m_rand), elevatorScript(checks, before));
        SLB::Test::setStubMode(tool, QStringLiteral("script:") + script);
    }

    ElevatedRequest request(const QString &method, const QStringList &items, const QStringList &extraHelperArgs = {}, bool tty = false)
    {
        const QString rand = nextRand();
        ElevatedRequest r;
        r.method = method;
        r.tty = tty;
        r.socketPath = m_paths.socketPath(rand);
        // an approval names itself first
        const bool approving = !extraHelperArgs.isEmpty() && extraHelperArgs.first() == QLatin1String("--approve");
        QStringList helperArgs = approving ? extraHelperArgs.mid(0, 2) : QStringList();
        helperArgs << QStringList{QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), method, QStringLiteral("--channel"), r.socketPath};
        if (tty) {
            helperArgs << QStringLiteral("--tty") << QStringLiteral("--hold") << QStringLiteral("never");
        }
        helperArgs << (approving ? extraHelperArgs.mid(2) : extraHelperArgs);
        for (int i = 0; i < items.size(); ++i) {
            RootItemSpec spec;
            spec.argv = {items[i]};
            spec.cwd = m_items;
            spec.env = {QStringLiteral("FOO=bar")};
            spec.unitSuffix = QStringLiteral("tst00000_%1-%2").arg(i, 12, 16, QLatin1Char('0')).arg(rand);
            spec.description = QStringLiteral("Super Launchbox: test %1").arg(i);
            r.items.append(spec);
            helperArgs << QStringLiteral("--item") << QString::number(i) << QStringLiteral("-") << QStringLiteral("0") << QStringLiteral("1") << items[i];
        }
        const QString helper = qEnvironmentVariable("SLB_TEST_LIBEXEC") + QStringLiteral("/slb-root-helper");
        const QString stubs = qEnvironmentVariable("SLB_TEST_STUBS");
        if (method == QLatin1String("pkexec")) {
            r.elevatorArgv = QStringList{stubs + QStringLiteral("/pkexec"), QStringLiteral("--disable-internal-agent"), helper} + helperArgs;
        } else if (method == QLatin1String("run0")) {
            r.elevatorArgv = QStringList{stubs + QStringLiteral("/run0"), QStringLiteral("--pipe"),
                                         QStringLiteral("--unit=superlaunchbox-%1-session-%2").arg(unitUser(), rand),
                                         QStringLiteral("--description=Super Launchbox root session"), QStringLiteral("--"), helper}
                + helperArgs;
        } else if (method == QLatin1String("sudo")) {
            r.elevatorArgv = QStringList{stubs + QStringLiteral("/sudo"), QStringLiteral("-k"), QStringLiteral("--"), helper} + helperArgs;
        } else if (method == QLatin1String("sudo-nopasswd")) {
            r.elevatorArgv = QStringList{stubs + QStringLiteral("/sudo"), QStringLiteral("-n"), QStringLiteral("--"), helper} + helperArgs;
        } else if (method == QLatin1String("kdesu")) {
            r.elevatorArgv = QStringList{stubs + QStringLiteral("/kdesu"), QStringLiteral("--noignorebutton"), QStringLiteral("-n"), QStringLiteral("-t"),
                                         QStringLiteral("-i"), QStringLiteral("system-run"), QStringLiteral("--"), helper}
                + helperArgs;
        }
        r.elevatorEnv = {QStringLiteral("LANG=C.UTF-8")};
        return r;
    }

    qint64 helperPidFromLog(const QString &tool)
    {
        const QList<StubCall> calls = SLB::Test::stubCalls(tool);
        return calls.isEmpty() ? 0 : calls.last().pid;
    }

private Q_SLOTS:
    void initTestCase()
    {
        m_paths = SLB::Test::scratchPaths();
        QVERIFY(m_paths.socketPath(QStringLiteral("0123456789abcdef")).toUtf8().size() < 108); // sun_path limit
        m_tools = SLB::Test::fakeTools();
        m_tools.unitUser = unitUser();
        m_items = qEnvironmentVariable("TMPDIR") + QStringLiteral("/items");
        QDir().mkpath(m_items);
        const QString runEmu = SLB::Test::writeStubScript(QStringLiteral("systemd-run-emulator"), SLB::Test::systemdRunEmulator());
        const QString ctlEmu = SLB::Test::writeStubScript(QStringLiteral("systemctl-emulator"), SLB::Test::systemctlEmulator());
        SLB::Test::setStubMode(QStringLiteral("systemd-run"), QStringLiteral("script:") + runEmu);
        SLB::Test::setStubMode(QStringLiteral("systemctl"), QStringLiteral("script:") + ctlEmu);
    }

    void init()
    {
        SLB::Test::resetStubLog();
        QDir(m_paths.runtimeBase).removeRecursively();
    }

    void cleanup()
    {
        for (qint64 pid : std::as_const(m_kill)) {
            if (pid > 0) {
                ::kill(static_cast<pid_t>(-pid), SIGKILL);
            }
        }
        m_kill.clear();
        QTest::qWait(50);
        QCOMPARE(RootSession::liveSessionCount(), 0);
    }

    void happyPath_data()
    {
        QTest::addColumn<QString>("method");
        QTest::newRow("pkexec") << "pkexec";
        QTest::newRow("run0") << "run0";
        QTest::newRow("kdesu") << "kdesu";
        QTest::newRow("sudo-nopasswd") << "sudo-nopasswd";
    }
    void happyPath()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        QFETCH(QString, method);
        useElevator(toolFor(method), checksFor(method));
        const QString script = item(QStringLiteral("hello.sh"), "#!/bin/sh\necho \"hello $FOO\"\nexit 3\n");
        const ElevatedRequest req = request(method, {script});
        auto session = std::make_unique<RootSession>(req, m_paths, m_tools);
        RootSession *s = session.get();
        Recorder r;
        r.attach(s);
        QSignalSpy states(s, &RootSession::stateChanged);
        s->start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        QCOMPARE(r.matching(QStringLiteral("authenticated")), QStringList{QStringLiteral("authenticated ") + unitUser()});
        const QString scope = QStringLiteral("superlaunchbox-%1-%2.scope").arg(unitUser(), req.items[0].unitSuffix);
        QCOMPARE(r.matching(QStringLiteral("started")), QStringList{QStringLiteral("started 0 ") + scope});
        QCOMPARE(s->scopeName(0), scope);
        QCOMPARE(s->unitUser(), unitUser());
        QCOMPARE(r.matching(QStringLiteral("out")), QStringList{QStringLiteral("out 0 1 hello bar")});
        QCOMPARE(r.matching(QStringLiteral("exit")), QStringList{QStringLiteral("exit 0 exited 3")});
        QVERIFY(r.matching(QStringLiteral("check 0 warn S14")).size() == 1);
        QCOMPARE(r.events.last(), QStringLiteral("finished 0"));
        QCOMPARE(s->state(), RootSession::State::Finished);
        QCOMPARE(s->pendingCount(), 0);
        // Listening → Authenticating → Connected → Finished
        QList<RootSession::State> seen;
        for (const auto &args : states) {
            seen << args.at(0).value<RootSession::State>();
        }
        QCOMPARE(seen, (QList<RootSession::State>{RootSession::State::Listening, RootSession::State::Authenticating, RootSession::State::Connected,
                                                  RootSession::State::Finished}));
        // the elevator stub saw only the request's argv (it runs the helper, never the item directly)
        const QList<StubCall> calls = SLB::Test::stubCalls(toolFor(method));
        QCOMPARE(calls.size(), 1);
        QCOMPARE(calls[0].argv, req.elevatorArgv.mid(1));
        QCOMPARE(calls[0].cwd, QStringLiteral("/"));
        QVERIFY(!QFileInfo::exists(req.socketPath)); // unlinked after the connection
        // the runtime directory was created 0700
        struct stat st{};
        QCOMPARE(::stat(QFile::encodeName(m_paths.runtimeBase).constData(), &st), 0);
        QCOMPARE(st.st_mode & 07777, mode_t(0700));
    }

    void elevatorExitCodes_data()
    {
        QTest::addColumn<QString>("method");
        QTest::addColumn<QByteArray>("before");
        QTest::addColumn<int>("reason");
        QTest::addColumn<QString>("detailPart");
        QTest::newRow("pkexec cancel") << "pkexec" << QByteArray("exit 126") << int(RootSession::EndReason::Cancelled) << "";
        QTest::newRow("pkexec deny") << "pkexec" << QByteArray("echo 'Error executing command as another user: Not authorized' >&2; exit 127")
                                     << int(RootSession::EndReason::Denied) << "Not authorized";
        QTest::newRow("kdesu cancel") << "kdesu" << QByteArray("exit 1") << int(RootSession::EndReason::Cancelled) << "";
        QTest::newRow("run0 denied") << "run0" << QByteArray("echo 'Failed to start transient service unit: Access denied' >&2; exit 1")
                                     << int(RootSession::EndReason::Denied) << "Access denied";
        QTest::newRow("helper code") << "pkexec" << QByteArray("echo 'slb-root-helper: invoking user: unknown' >&2; exit 3") << int(RootSession::EndReason::HelperError)
                                     << "invoking user";
        QTest::newRow("other code") << "pkexec" << QByteArray("echo boom >&2; exit 9") << int(RootSession::EndReason::ElevatorFailed) << "boom";
        QTest::newRow("zero without hello") << "kdesu" << QByteArray("exit 0") << int(RootSession::EndReason::HelperError) << "without contacting";
        QTest::newRow("crash") << "pkexec" << QByteArray("kill -KILL $$") << int(RootSession::EndReason::ElevatorFailed) << "";
        QTest::newRow("run0 other") << "run0" << QByteArray("exit 1") << int(RootSession::EndReason::ElevatorFailed) << "";
        // sudo -n never prompts; "a password is required" → not authorized, with the hint to set
        // passwordless sudo up again on the Security page
        QTest::newRow("sudo-nopasswd password") << "sudo-nopasswd" << QByteArray("echo 'sudo: a password is required' >&2; exit 1")
                                                << int(RootSession::EndReason::Denied) << "Set up passwordless sudo again";
        QTest::newRow("sudo-rs password") << "sudo-nopasswd" << QByteArray("echo 'sudo: interactive authentication is required' >&2; exit 1")
                                          << int(RootSession::EndReason::Denied) << "Set up passwordless sudo again";
        QTest::newRow("sudo-nopasswd no rule")
            << "sudo-nopasswd" << QByteArray("echo 'Sorry, user alice is not allowed to execute this as root.' >&2; exit 1")
            << int(RootSession::EndReason::Denied) << "not allowed";
        QTest::newRow("sudo-nopasswd other") << "sudo-nopasswd" << QByteArray("echo 'sudo: /x: command not found' >&2; exit 1")
                                             << int(RootSession::EndReason::ElevatorFailed) << "command not found";
        // the passwordless helper refuses what needs a password (exit 7): its own words
        QTest::newRow("passwordless refusal") << "sudo-nopasswd"
                                              << QByteArray("echo 'slb-root-helper: approving a program needs a password; started without one' >&2; exit 7")
                                              << int(RootSession::EndReason::HelperError) << "needs a password";
    }
    void elevatorExitCodes()
    {
        QFETCH(QString, method);
        QFETCH(QByteArray, before);
        QFETCH(int, reason);
        QFETCH(QString, detailPart);
        useElevator(toolFor(method), checksFor(method), before);
        const QString script = item(QStringLiteral("never.sh"), "#!/bin/sh\nexit 0\n");
        RootSession s(request(method, {script}), m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(int(*r.reason), reason);
        QVERIFY2(r.detail.contains(detailPart), qPrintable(r.detail));
        QVERIFY(r.matching(QStringLiteral("authenticated")).isEmpty());
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
        QVERIFY(!RootSession::endReasonText(*r.reason, r.detail).isEmpty());
    }

    void helperRefusesChannel()
    {
        // the real helper's own exit code (4: channel) before HELLO → HelperError
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString script = item(QStringLiteral("never2.sh"), "#!/bin/sh\nexit 0\n");
        ElevatedRequest req = request(QStringLiteral("pkexec"), {script});
        // point the helper at another channel than the session listens on
        const qsizetype at = req.elevatorArgv.indexOf(QStringLiteral("--channel"));
        req.elevatorArgv[at + 1] = m_paths.socketPath(QStringLiteral("ffffffffffffffff"));
        RootSession s(req, m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::HelperError);
        QVERIFY2(r.detail.contains(QLatin1String("channel")), qPrintable(r.detail));
    }

    void missingElevator()
    {
        const QString script = item(QStringLiteral("never3.sh"), "#!/bin/sh\nexit 0\n");
        ElevatedRequest req = request(QStringLiteral("pkexec"), {script});
        req.elevatorArgv[0] = qEnvironmentVariable("TMPDIR") + QStringLiteral("/no-such-elevator");
        RootSession s(req, m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::ElevatorFailed);
    }

    void unsafeRuntimeDirectory()
    {
        const QString script = item(QStringLiteral("never4.sh"), "#!/bin/sh\nexit 0\n");
        // a directory made by someone else with 0755: refused, not repaired
        QDir().mkpath(m_paths.runtimeBase);
        QFile::setPermissions(m_paths.runtimeBase, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner | QFile::ReadGroup | QFile::ExeGroup
                                                       | QFile::ReadOther | QFile::ExeOther);
        {
            RootSession s(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
            Recorder r;
            r.attach(&s);
            s.start(RootSession::RunPolicy::All);
            QVERIFY(r.waitFinished());
            QCOMPARE(*r.reason, RootSession::EndReason::HelperError);
            QCOMPARE(r.detail, QStringLiteral("unsafe runtime directory"));
            QCOMPARE(QFileInfo(m_paths.runtimeBase).permissions() & QFile::ReadOther, QFile::ReadOther); // not chmod'ed
        }
        // a symlink
        QDir(m_paths.runtimeBase).removeRecursively();
        const QString elsewhere = qEnvironmentVariable("TMPDIR") + QStringLiteral("/elsewhere");
        QDir().mkpath(elsewhere);
        QFile::setPermissions(elsewhere, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        QVERIFY(QFile::link(elsewhere, m_paths.runtimeBase));
        {
            RootSession s(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
            Recorder r;
            r.attach(&s);
            s.start(RootSession::RunPolicy::All);
            QVERIFY(r.waitFinished());
            QCOMPARE(*r.reason, RootSession::EndReason::HelperError);
        }
        QFile::remove(m_paths.runtimeBase);
        // no XDG_RUNTIME_DIR
        Paths noRuntime = m_paths;
        noRuntime.runtimeBase.clear();
        RootSession s(request(QStringLiteral("pkexec"), {script}), noRuntime, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::ElevatorFailed);
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("pkexec")).isEmpty());
    }

    void limits()
    {
        // more than 32 items, or a tty request with two
        const QString script = item(QStringLiteral("never5.sh"), "#!/bin/sh\nexit 0\n");
        QStringList many;
        for (int i = 0; i < 33; ++i) {
            many << script;
        }
        RootSession s(request(QStringLiteral("pkexec"), many), m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QCOMPARE(s.state(), RootSession::State::Idle); // reported queued, never re-entrant
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::ElevatorFailed);
        QCOMPARE(r.detail, QStringLiteral("batch too large"));
        ElevatedRequest two = request(QStringLiteral("sudo"), {script, script});
        two.tty = true;
        RootSession t(two, m_paths, m_tools);
        Recorder rt;
        rt.attach(&t);
        t.listenOnly(RootSession::RunPolicy::All);
        QVERIFY(rt.waitFinished());
        QCOMPARE(*rt.reason, RootSession::EndReason::ElevatorFailed);
        QVERIFY(SLB::Test::stubCalls().isEmpty());
    }

    void unitUserMismatch()
    {
        // HELLO from a helper that runs for someone else
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString script = item(QStringLiteral("never6.sh"), "#!/bin/sh\nexit 0\n");
        ToolSnapshot other = m_tools;
        other.unitUser = QStringLiteral("somebodyelse");
        RootSession s(request(QStringLiteral("pkexec"), {script}), m_paths, other);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::ProtocolError);
        QVERIFY(r.matching(QStringLiteral("authenticated")).isEmpty());
        QTest::qWait(300);
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty()); // BYE: nothing ran
    }

    void peerCheck()
    {
        // a connection that is not the elevator's process is rejected; the session goes on
        useElevator(QStringLiteral("pkexec"), kPkexecChecks, "sleep 0.7");
        const QString script = item(QStringLiteral("peer.sh"), "#!/bin/sh\nexit 0\n");
        const ElevatedRequest req = request(QStringLiteral("pkexec"), {script});
        RootSession s(req, m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QLocalSocket rogue;
        rogue.connectToServer(req.socketPath);
        QTRY_VERIFY_WITH_TIMEOUT(rogue.state() == QLocalSocket::UnconnectedState, 3000);
        QVERIFY(r.matching(QStringLiteral("authenticated")).isEmpty());
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
    }

    void authenticationQueue()
    {
        // one Authenticating session per process, FIFO
        useElevator(QStringLiteral("pkexec"), kPkexecChecks, "sleep 0.5");
        const QString a = item(QStringLiteral("qa.sh"), "#!/bin/sh\nexit 0\n");
        const QString b = item(QStringLiteral("qb.sh"), "#!/bin/sh\nexit 0\n");
        RootSession first(request(QStringLiteral("pkexec"), {a}), m_paths, m_tools);
        RootSession second(request(QStringLiteral("pkexec"), {b}), m_paths, m_tools);
        Recorder ra, rb;
        ra.attach(&first);
        rb.attach(&second);
        QStringList order;
        connect(&first, &RootSession::authenticated, this, [&order]() {
            order << QStringLiteral("first");
        });
        connect(&second, &RootSession::stateChanged, this, [&order](RootSession::State st) {
            if (st == RootSession::State::Authenticating) {
                order << QStringLiteral("second prompts");
            }
        });
        first.start(RootSession::RunPolicy::All);
        second.start(RootSession::RunPolicy::All);
        QCOMPARE(first.state(), RootSession::State::Authenticating);
        QCOMPARE(second.state(), RootSession::State::Queued);
        QVERIFY(ra.waitFinished());
        QVERIFY(rb.waitFinished());
        QCOMPARE(*ra.reason, RootSession::EndReason::Completed);
        QCOMPARE(*rb.reason, RootSession::EndReason::Completed);
        QCOMPARE(order, (QStringList{QStringLiteral("first"), QStringLiteral("second prompts")}));
        QCOMPARE(SLB::Test::stubCalls(QStringLiteral("pkexec")).size(), 2);
    }

    void noPasswdSkipsQueue()
    {
        // a sudo-nopasswd session shows no dialog, so it neither waits behind nor blocks a prompt
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        useElevator(QStringLiteral("pkexec"), kPkexecChecks, "sleep 1");
        useElevator(QStringLiteral("sudo"), kSudoNoPasswdChecks);
        const QString a = item(QStringLiteral("qn1.sh"), "#!/bin/sh\nexit 0\n");
        const QString b = item(QStringLiteral("qn2.sh"), "#!/bin/sh\nexit 0\n");
        RootSession prompt(request(QStringLiteral("pkexec"), {a}), m_paths, m_tools);
        RootSession quiet(request(QStringLiteral("sudo-nopasswd"), {b}), m_paths, m_tools);
        RootSession third(request(QStringLiteral("pkexec"), {a}), m_paths, m_tools);
        Recorder rp, rq, rt;
        rp.attach(&prompt);
        rq.attach(&quiet);
        rt.attach(&third);
        prompt.start(RootSession::RunPolicy::All);
        quiet.start(RootSession::RunPolicy::All);
        QCOMPARE(prompt.state(), RootSession::State::Authenticating);
        QCOMPARE(quiet.state(), RootSession::State::Authenticating); // not Queued
        third.start(RootSession::RunPolicy::All);
        QCOMPARE(third.state(), RootSession::State::Queued); // still behind the pkexec dialog, not behind sudo -n
        QVERIFY(rq.waitFinished());
        QCOMPARE(*rq.reason, RootSession::EndReason::Completed);
        QVERIFY(!rp.reason.has_value()); // the dialog is still open
        QVERIFY(rp.waitFinished());
        QVERIFY(rt.waitFinished());
        QCOMPARE(*rp.reason, RootSession::EndReason::Completed);
        QCOMPARE(*rt.reason, RootSession::EndReason::Completed);
    }

    void cancelledSessionDoesNotBlockQueue()
    {
        useElevator(QStringLiteral("pkexec"), kPkexecChecks, "exit 126");
        const QString a = item(QStringLiteral("qc.sh"), "#!/bin/sh\nexit 0\n");
        RootSession first(request(QStringLiteral("pkexec"), {a}), m_paths, m_tools);
        RootSession second(request(QStringLiteral("pkexec"), {a}), m_paths, m_tools);
        Recorder ra, rb;
        ra.attach(&first);
        rb.attach(&second);
        first.start(RootSession::RunPolicy::All);
        second.start(RootSession::RunPolicy::All);
        QVERIFY(ra.waitFinished());
        QVERIFY(rb.waitFinished()); // queued sessions still prompt
        QCOMPARE(*ra.reason, RootSession::EndReason::Cancelled);
        QCOMPARE(*rb.reason, RootSession::EndReason::Cancelled);
    }

    void lostItems()
    {
        // the helper dies while an item runs → "lost" + HelperError; the item keeps running
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString script = item(QStringLiteral("long.sh"), "#!/bin/sh\nexec sleep 30\n");
        RootSession s(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFor(QStringLiteral("started 0")));
        m_kill << r.pids.value(0);
        const qint64 helperPid = helperPidFromLog(QStringLiteral("pkexec"));
        QVERIFY(helperPid > 0);
        ::kill(static_cast<pid_t>(helperPid), SIGKILL);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::HelperError);
        QCOMPARE(r.matching(QStringLiteral("exit")), QStringList{QStringLiteral("exit 0 lost 0")});
        QCOMPARE(::kill(static_cast<pid_t>(r.pids.value(0)), 0), 0); // still running in its "scope"
    }

    void stopItem()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        // stop after STARTED needs no authentication; the later EXIT is the result
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString script = item(QStringLiteral("stop.sh"), "#!/bin/sh\nexec sleep 30\n");
        RootSession s(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFor(QStringLiteral("started 0")));
        m_kill << r.pids.value(0);
        s.stop(0);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        QCOMPARE(r.matching(QStringLiteral("exit")), QStringList{QStringLiteral("exit 0 killed 15")});
        QCOMPARE(SLB::Test::stubCalls(QStringLiteral("pkexec")).size(), 1); // no second prompt
        QCOMPARE(SLB::Test::stubCalls(QStringLiteral("systemctl")).size(), 1);
    }

    void manualPolicy()
    {
        // run(i) before HELLO is replayed; finishInput() sends BYE; un-run items are "failed 125"
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString a = item(QStringLiteral("ma.sh"), "#!/bin/sh\necho a\n");
        const QString b = item(QStringLiteral("mb.sh"), "#!/bin/sh\necho b\n");
        const QString c = item(QStringLiteral("mc.sh"), "#!/bin/sh\necho c\n");
        RootSession s(request(QStringLiteral("pkexec"), {a, b, c}), m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::Manual);
        s.run(1);
        s.stop(2); // before HELLO: never RUN
        QVERIFY(r.waitFor(QStringLiteral("exit 1")));
        s.finishInput();
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        QStringList exits = r.matching(QStringLiteral("exit"));
        exits.sort();
        QCOMPARE(exits, (QStringList{QStringLiteral("exit 0 failed 125"), QStringLiteral("exit 1 exited 0"), QStringLiteral("exit 2 failed 125")}));
        QCOMPARE(r.matching(QStringLiteral("out")), QStringList{QStringLiteral("out 1 1 b")});
    }

    void abortBeforeHello()
    {
        useElevator(QStringLiteral("pkexec"), kPkexecChecks, "sleep 20");
        const QString script = item(QStringLiteral("abort.sh"), "#!/bin/sh\nexit 0\n");
        RootSession s(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QTRY_VERIFY_WITH_TIMEOUT(!SLB::Test::stubCalls(QStringLiteral("pkexec")).isEmpty(), 5000);
        s.abort();
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Aborted);
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
    }

    void abortQueued()
    {
        useElevator(QStringLiteral("pkexec"), kPkexecChecks, "sleep 0.3");
        const QString script = item(QStringLiteral("abortq.sh"), "#!/bin/sh\nexit 0\n");
        RootSession first(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        RootSession second(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        Recorder ra, rb;
        ra.attach(&first);
        rb.attach(&second);
        first.start(RootSession::RunPolicy::All);
        second.start(RootSession::RunPolicy::All);
        QCOMPARE(second.state(), RootSession::State::Queued);
        second.abort();
        QVERIFY(rb.waitFinished());
        QCOMPARE(*rb.reason, RootSession::EndReason::Aborted);
        QVERIFY(ra.waitFinished());
        QCOMPARE(SLB::Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
    }

    void abortAfterHello()
    {
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString script = item(QStringLiteral("abort2.sh"), "#!/bin/sh\nexec sleep 30\n");
        RootSession s(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFor(QStringLiteral("started 0")));
        m_kill << r.pids.value(0);
        s.abort(); // STOP TERM all + BYE
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        QCOMPARE(r.matching(QStringLiteral("exit")), QStringList{QStringLiteral("exit 0 killed 15")});
    }

    void destroyWhileRunning()
    {
        if (!SLB::Test::systemdBooted()) {
            QSKIP(SLB::Test::kNoSystemdSkip);
        }
        // never blocks (< 100 ms); the helper sees EOF and the item keeps running
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString script = item(QStringLiteral("destroy.sh"), "#!/bin/sh\nexec sleep 30\n");
        const ElevatedRequest req = request(QStringLiteral("pkexec"), {script});
        auto *s = new RootSession(req, m_paths, m_tools);
        Recorder r;
        r.attach(s);
        s->start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFor(QStringLiteral("started 0")));
        m_kill << r.pids.value(0);
        const qint64 helperPid = helperPidFromLog(QStringLiteral("pkexec"));
        QElapsedTimer t;
        t.start();
        delete s;
        QVERIFY2(t.elapsed() < 100, qPrintable(QString::number(t.elapsed())));
        QTest::qWait(300);
        QCOMPARE(::kill(static_cast<pid_t>(r.pids.value(0)), 0), 0); // the item was not stopped
        QCOMPARE(::kill(static_cast<pid_t>(helperPid), 0), 0); // the helper supervises it
        // end the item the way the scope's own stop would (the emulator then reports an empty scope)
        QFile pidFile(qEnvironmentVariable("SLB_TEST_CGROUP_STATE") + QStringLiteral("/superlaunchbox-%1-%2.scope.pid").arg(unitUser(), req.items[0].unitSuffix));
        QVERIFY(pidFile.open(QIODevice::ReadOnly));
        ::kill(static_cast<pid_t>(pidFile.readAll().trimmed().toLongLong()), SIGTERM);
        QTRY_VERIFY_WITH_TIMEOUT(::kill(static_cast<pid_t>(helperPid), 0) != 0, 5000); // then exits; the orphaned QProcess reaps it
    }

    void destroyWhileAuthenticating()
    {
        useElevator(QStringLiteral("pkexec"), kPkexecChecks, "sleep 2");
        const QString script = item(QStringLiteral("destroy2.sh"), "#!/bin/sh\nexit 0\n");
        auto *s = new RootSession(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        s->start(RootSession::RunPolicy::All);
        QTRY_VERIFY_WITH_TIMEOUT(!SLB::Test::stubCalls(QStringLiteral("pkexec")).isEmpty(), 5000);
        QElapsedTimer t;
        t.start();
        delete s;
        QVERIFY2(t.elapsed() < 100, qPrintable(QString::number(t.elapsed())));
        // a new session is not blocked by the destroyed one (its place in the queue is released)
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        RootSession next(request(QStringLiteral("pkexec"), {script}), m_paths, m_tools);
        Recorder r;
        r.attach(&next);
        next.start(RootSession::RunPolicy::All);
        QCOMPARE(next.state(), RootSession::State::Authenticating);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        QTest::qWait(2200); // let the orphaned elevator stub end before the next test
    }

    void adopt()
    {
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString src = item(QStringLiteral("adoptme.sh"), "#!/bin/sh\necho adopted\n");
        QDir(qEnvironmentVariable("SLB_TEST_ADOPT_DIR")).removeRecursively();
        ElevatedRequest req = request(QStringLiteral("pkexec"), {}, {QStringLiteral("--adopt"), src, QStringLiteral("adoptme.sh-0123456789ab")});
        RootSession s(req, m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        const QString dest = qEnvironmentVariable("SLB_TEST_ADOPT_DIR") + QLatin1Char('/') + unitUser() + QStringLiteral("/adoptme.sh-0123456789ab");
        QCOMPARE(r.adoptedPath, dest);
        QCOMPARE(r.pin.sha256.size(), 64);
        QCOMPARE(r.pin.size, qint64(QFileInfo(dest).size()));
        QVERIFY(r.pin.ino != 0);
    }

    void approveSession()
    {
        // one session with a password makes the protected copy and records the approval;
        // ADOPTED comes before APPROVED, the item is never started, the session completes
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString state = qEnvironmentVariable("TMPDIR") + QStringLiteral("/sudoers-root");
        QDir(state).removeRecursively();
        QDir().mkpath(state + QStringLiteral("/var/lib"));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(state));
        const QString src = item(QStringLiteral("approveme.sh"), "#!/bin/sh\necho approved\n");
        const QString name = QStringLiteral("approveme.sh-0123456789ab");
        QDir(qEnvironmentVariable("SLB_TEST_ADOPT_DIR")).removeRecursively();
        const QString dest = qEnvironmentVariable("SLB_TEST_ADOPT_DIR") + QLatin1Char('/') + unitUser() + QLatin1Char('/') + name;
        ElevatedRequest req = request(QStringLiteral("pkexec"), {dest},
                                      {QStringLiteral("--approve"), src, QStringLiteral("--cwd"), QFileInfo(dest).absolutePath(), QStringLiteral("--env"),
                                       QStringLiteral("FOO=bar"), QStringLiteral("--adopt"), src, name, QStringLiteral("--sha256"),
                                       QString::fromLatin1(QCryptographicHash::hash("#!/bin/sh\necho approved\n", QCryptographicHash::Sha256).toHex())});
        req.approveKey = src;
        // the working folder the widget sends for a protected copy: the copy's own, which
        // the helper makes; the test's items folder may be writable by the user's group (umask 0002)
        req.items[0].cwd = QFileInfo(dest).absolutePath();
        RootSession s(req, m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        qunsetenv("SLB_TEST_SUDOERS_ROOT");
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        QCOMPARE(r.adoptedPath, dest);
        const int adopted = r.events.indexOf(QStringLiteral("adopted"));
        const int approved = r.events.indexOf(QStringLiteral("approved 0 16"));
        QVERIFY2(adopted >= 0 && approved > adopted, qPrintable(r.events.join(u", ")));
        QCOMPARE(r.matching(QStringLiteral("exit 0")), QStringList{QStringLiteral("exit 0 exited 0")});
        QVERIFY(r.matching(QStringLiteral("started")).isEmpty());
        QVERIFY(SLB::Test::stubCalls(QStringLiteral("systemd-run")).isEmpty());
        QVERIFY(QFileInfo::exists(state + QStringLiteral("/var/lib/superlaunchbox/sudo-approved-") + QString::number(::getuid())));
    }

    void adoptRefused()
    {
        useElevator(QStringLiteral("pkexec"), kPkexecChecks);
        const QString dir = qEnvironmentVariable("TMPDIR") + QStringLiteral("/public");
        QDir().mkpath(dir);
        ::chmod(QFile::encodeName(dir).constData(), 0777);
        const QString src = dir + QStringLiteral("/x.sh");
        QFile f(src);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\n");
        f.close();
        ElevatedRequest req = request(QStringLiteral("pkexec"), {}, {QStringLiteral("--adopt"), src, QStringLiteral("x.sh-0123456789ab")});
        RootSession s(req, m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.start(RootSession::RunPolicy::All);
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::HelperError);
        QVERIFY2(r.detail.startsWith(QLatin1String("S02: ")), qPrintable(r.detail));
        QVERIFY(r.matching(QStringLiteral("adopted")).isEmpty());
        ::chmod(QFile::encodeName(dir).constData(), 0700);
    }

    void ttySession()
    {
        // listenOnly; "the terminal" runs the helper; externalElevatorFinished after it ended
        const QString script = item(QStringLiteral("tty.sh"), "#!/bin/sh\necho in-terminal\nexit 7\n");
        ElevatedRequest req = request(QStringLiteral("sudo"), {script}, {}, true);
        RootSession s(req, m_paths, m_tools);
        Recorder r;
        r.attach(&s);
        s.listenOnly(RootSession::RunPolicy::All);
        QCOMPARE(s.state(), RootSession::State::Authenticating);
        QProcess terminal;
        terminal.setProgram(qEnvironmentVariable("SLB_TEST_LIBEXEC") + QStringLiteral("/slb-root-helper"));
        const qsizetype at = req.elevatorArgv.indexOf(QStringLiteral("--proto"));
        terminal.setArguments(req.elevatorArgv.mid(at));
        terminal.start();
        QTRY_VERIFY_WITH_TIMEOUT(terminal.state() == QProcess::NotRunning, 10000); // the session needs the event loop
        QCOMPARE(terminal.exitCode(), 7); // tty: the item's exit code
        const QByteArray termOut = terminal.readAllStandardOutput();
        QVERIFY2(termOut.contains("in-terminal"), (termOut + terminal.readAllStandardError()).constData());
        s.externalElevatorFinished(terminal.exitCode());
        QVERIFY(r.waitFinished());
        QCOMPARE(*r.reason, RootSession::EndReason::Completed);
        QCOMPARE(r.matching(QStringLiteral("exit")), QStringList{QStringLiteral("exit 0 exited 7")});
        QVERIFY(r.matching(QStringLiteral("out")).isEmpty()); // the output stays in the terminal
    }

    void ttyCancelledBeforeHello()
    {
        const QString script = item(QStringLiteral("tty2.sh"), "#!/bin/sh\nexit 0\n");
        for (const auto &[code, reason] : {std::pair{1, RootSession::EndReason::Cancelled}, std::pair{0, RootSession::EndReason::Cancelled},
                                           std::pair{143, RootSession::EndReason::Cancelled}, std::pair{4, RootSession::EndReason::HelperError},
                                           std::pair{77, RootSession::EndReason::ElevatorFailed}}) {
            RootSession s(request(QStringLiteral("sudo"), {script}, {}, true), m_paths, m_tools);
            Recorder r;
            r.attach(&s);
            s.listenOnly(RootSession::RunPolicy::All);
            s.externalElevatorFinished(code);
            QVERIFY(r.waitFinished());
            QCOMPARE(*r.reason, reason);
            if (code == 4) {
                // the helper's documented exit code is explained, not only numbered
                QVERIFY2(r.detail.contains(QLatin1String("could not reach the widget")) && r.detail.contains(QLatin1String("4")), qPrintable(r.detail));
            }
        }
    }

    void ttyNoPasswdDenied()
    {
        // in a terminal, sudo -n exits 1 before HELLO when it would need a password → Denied with
        // the hint (never Cancelled: no dialog was shown); the helper's own codes keep their meaning
        const QString script = item(QStringLiteral("tty3.sh"), "#!/bin/sh\nexit 0\n");
        for (const auto &[code, reason] : {std::pair{1, RootSession::EndReason::Denied}, std::pair{143, RootSession::EndReason::Cancelled},
                                           std::pair{4, RootSession::EndReason::HelperError}}) {
            RootSession s(request(QStringLiteral("sudo-nopasswd"), {script}, {}, true), m_paths, m_tools);
            Recorder r;
            r.attach(&s);
            s.listenOnly(RootSession::RunPolicy::All);
            s.externalElevatorFinished(code);
            QVERIFY(r.waitFinished());
            QCOMPARE(*r.reason, reason);
            if (reason == RootSession::EndReason::Denied) {
                QVERIFY2(r.detail.contains(QLatin1String("Set up passwordless sudo again")), qPrintable(r.detail));
            }
        }
    }

    void texts()
    {
        for (int r = int(RootSession::EndReason::Completed); r <= int(RootSession::EndReason::Aborted); ++r) {
            QVERIFY(!RootSession::endReasonText(RootSession::EndReason(r), {}).isEmpty());
        }
        QVERIFY(RootSession::endReasonText(RootSession::EndReason::Denied, QStringLiteral("Not authorized")).contains(QLatin1String("Not authorized")));
        // passwordless sudo shows no dialog, so its denial never speaks of one, and the method
        // is named, never its id
        const QString quiet = RootSession::endReasonText(RootSession::EndReason::Denied, {}, QStringLiteral("sudo-nopasswd"));
        QVERIFY2(quiet.startsWith(QLatin1String("sudo did not allow Super Launchbox to start this without a password.")), qPrintable(quiet));
        QVERIFY2(quiet.contains(QStringLiteral("Security → Passwordless sudo")), qPrintable(quiet));
        QVERIFY2(!quiet.contains(QLatin1String("helper")), qPrintable(quiet));
        QVERIFY2(!quiet.contains(QLatin1String("dialog")), qPrintable(quiet));
        QCOMPARE(RootSession::endReasonText(RootSession::EndReason::Denied, QStringLiteral("x"), QStringLiteral("sudo-nopasswd")), QStringLiteral("x"));
        QCOMPARE(RootSession::methodLabel(QStringLiteral("sudo-nopasswd")), QStringLiteral("passwordless sudo"));
        QCOMPARE(RootSession::methodLabel(QStringLiteral("pkexec")), QStringLiteral("pkexec"));
    }

    void liveCount()
    {
        const int before = RootSession::liveSessionCount();
        {
            RootSession a(ElevatedRequest{}, m_paths, m_tools);
            RootSession b(ElevatedRequest{}, m_paths, m_tools);
            QCOMPARE(RootSession::liveSessionCount(), before + 2);
        }
        QCOMPARE(RootSession::liveSessionCount(), before);
    }
};

QTEST_GUILESS_MAIN(TestRootSession)
#include "tst_rootsession.moc"
