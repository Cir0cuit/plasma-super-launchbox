// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_testguard — the tripwire of the harness and the safety net itself.
//
//  * Death cases: a child process (this binary run with "-tripwire <case>") must die with the
//    TestGuard qFatal message for a real program (/usr/bin/pkexec), the system bus, and a session
//    bus that is not the test's private bus. The child's message handler turns the fatal message
//    into _exit(70), so no core dump is written.
//  * Allowed programs pass: stub tools, the test libexec directory, the test home, /bin/sh.
//  * HOME, the XDG base directories and XDG_RUNTIME_DIR are scratch directories of this test
//    (mode 0700, below <build>/test/homes/ and SLB_TEST_RUNTIME_ROOT), PATH starts with the stubs,
//    the buses are unreachable, the display variables are empty, the platform is offscreen.
//  * Everything this test writes lands below its scratch home (checked for the files the
//    test creates), and the tests do not run as root.
//  * Independent of the build umask: the adopt directory's chain up to / passes the test helper's
//    trustedDirChain (owner root or the user, no group/other write unless sticky) and the targets
//    of the test libexec links are not group- or world-writable, also in a tree built under 0002.

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QObject>
#include <QProcess>
#include <QTest>

#include <sys/stat.h>
#include <unistd.h>

#include "testguard.h"

using namespace Qt::StringLiterals;

namespace
{
int modeOf(const QString &path)
{
    struct stat st;
    if (::stat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

// The tripwire child must not crash for real: a qFatal normally aborts, and an abort would leave a
// core dump in the system's crash log. This handler prints the message and leaves with _exit(70).
void tripwireHandler(QtMsgType type, const QMessageLogContext &, const QString &message)
{
    const QByteArray text = message.toLocal8Bit() + '\n';
    (void)!::write(STDERR_FILENO, text.constData(), size_t(text.size()));
    if (type == QtFatalMsg) {
        ::_exit(70);
    }
}

int runTripwire(const QByteArray &which)
{
    qInstallMessageHandler(tripwireHandler);
    if (which == "pkexec") {
        SLB::TestGuard::checkProgram(u"/usr/bin/pkexec"_s);
    } else if (which == "relative") {
        SLB::TestGuard::checkProgram(u"pkexec"_s);
    } else if (which == "escape") {
        SLB::TestGuard::checkProgram(qEnvironmentVariable("SLB_TEST_STUBS") + u"/../../../../../usr/bin/pkexec"_s);
    } else if (which == "systembus") {
        SLB::TestGuard::checkBus(true, u"superlaunchbox-x.scope"_s);
    } else if (which == "sessionbus") {
        SLB::TestGuard::checkBus(false, u"app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@x.service"_s);
    }
    return 0; // not reached when the tripwire works
}
}

class TestTestGuard : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void tripwires_data()
    {
        QTest::addColumn<QString>("which");
        QTest::newRow("real program") << u"pkexec"_s;
        QTest::newRow("relative program") << u"relative"_s;
        QTest::newRow("path escaping the stubs") << u"escape"_s;
        QTest::newRow("system bus") << u"systembus"_s;
        QTest::newRow("live session bus") << u"sessionbus"_s;
    }

    void tripwires()
    {
        QFETCH(QString, which);
        QProcess child;
        child.setProgram(QCoreApplication::applicationFilePath());
        child.setArguments({u"-tripwire"_s, which});
        child.setProcessChannelMode(QProcess::MergedChannels);
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.insert(u"QT_FORCE_STDERR_LOGGING"_s, u"1"_s); // qFatal text on stderr, never in the journal
        child.setProcessEnvironment(env);
        child.start();
        QVERIFY(child.waitForFinished(20000));
        const QByteArray output = child.readAll();
        QCOMPARE(child.exitStatus(), QProcess::NormalExit);
        QVERIFY2(child.exitCode() == 70, output.constData());
        QVERIFY2(output.contains("SLB TestGuard"), output.constData());
    }

    void allowedPrograms()
    {
        // These return normally (a qFatal would abort the whole test).
        SLB::TestGuard::checkProgram(u"/bin/sh"_s);
        SLB::TestGuard::checkProgram(u"/usr/bin/sh"_s);
        SLB::TestGuard::checkProgram(qEnvironmentVariable("SLB_TEST_STUBS") + u"/pkexec"_s);
        SLB::TestGuard::checkProgram(qEnvironmentVariable("SLB_TEST_STUBS") + u"/libexec/slb-probe"_s);
        SLB::TestGuard::checkProgram(qEnvironmentVariable("SLB_TEST_LIBEXEC") + u"/slb-root-helper"_s);
        SLB::TestGuard::checkProgram(QFileInfo(qEnvironmentVariable("HOME")).absolutePath() + u"/stub-scripts/x"_s);
        SLB::TestGuard::checkProgram(QCoreApplication::applicationFilePath()); // a binary of the build tree
    }

    void privateBusAllowed()
    {
        qputenv("SLB_TEST_PRIVATE_BUS", "unix:path=/nonexistent/private");
        const QByteArray saved = qgetenv("DBUS_SESSION_BUS_ADDRESS");
        qputenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/private");
        SLB::TestGuard::checkBus(false, u"app-superlaunchbox-x.service"_s);
        qputenv("DBUS_SESSION_BUS_ADDRESS", saved);
        qunsetenv("SLB_TEST_PRIVATE_BUS");
        qputenv("SLB_TEST_INTEGRATION", "1");
        SLB::TestGuard::checkBus(false, u"app-superlaunchbox-zztest00_abc@1.service"_s);
        SLB::TestGuard::checkBus(false, QString());
        qunsetenv("SLB_TEST_INTEGRATION");
    }

    void scratchEnvironment()
    {
        const QString build = qEnvironmentVariable("SLB_BUILD_DIR");
        QVERIFY(!build.isEmpty());
        const QString homes = build + u"/test/homes/"_s;
        const QString home = qEnvironmentVariable("HOME");
        QVERIFY2(home.startsWith(homes), qPrintable(home));
        for (const char *var : {"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "TMPDIR", "GNUPGHOME"}) {
            const QString dir = qEnvironmentVariable(var);
            QVERIFY2(dir.startsWith(homes), var);
            QVERIFY2(QFileInfo(dir).isDir(), var);
            QCOMPARE(modeOf(dir), 0700);
        }
        const QString runtime = qEnvironmentVariable("XDG_RUNTIME_DIR");
        QVERIFY2(QFileInfo(runtime).absolutePath().contains(u"/slbt-"_s), qPrintable(runtime));
        QCOMPARE(modeOf(runtime), 0700);
        QVERIFY(qEnvironmentVariable("PATH").startsWith(qEnvironmentVariable("SLB_TEST_STUBS") + u':'));
        QVERIFY(qEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS").contains(u"no-such-bus"_s));
        QVERIFY(qEnvironmentVariable("DBUS_SYSTEM_BUS_ADDRESS").contains(u"no-such-bus"_s));
        QVERIFY(qEnvironmentVariable("DISPLAY").isEmpty());
        QVERIFY(qEnvironmentVariable("WAYLAND_DISPLAY").isEmpty());
        QVERIFY(qEnvironmentVariable("XAUTHORITY").isEmpty());
        QCOMPARE(qEnvironmentVariable("QT_QPA_PLATFORM"), u"offscreen"_s);
        QCOMPARE(qEnvironmentVariable("TZ"), u"CET-1CEST,M3.5.0,M10.5.0/3"_s);
        QCOMPARE(qEnvironmentVariable("QT_FORCE_STDERR_LOGGING"), u"1"_s); // test output never goes to the user's journal
        QVERIFY(qEnvironmentVariable("SLB_STUB_LOG").startsWith(QFileInfo(home).absolutePath()));
    }

    void umaskIndependent()
    {
        const QString adopt = qEnvironmentVariable("SLB_TEST_ADOPT_DIR");
        QVERIFY2(QFileInfo(adopt).isDir(), qPrintable(adopt));
        QVERIFY2(QFileInfo(adopt).absolutePath().contains(u"/slbt-"_s), qPrintable(adopt));
        QCOMPARE(modeOf(adopt), 0700);
        QString dir = QFileInfo(adopt).absoluteFilePath();
        while (true) {
            struct stat st;
            QVERIFY2(::lstat(QFile::encodeName(dir).constData(), &st) == 0 && S_ISDIR(st.st_mode), qPrintable(dir));
            QVERIFY2(st.st_uid == 0 || st.st_uid == ::getuid(), qPrintable(dir));
            QVERIFY2((st.st_mode & (S_IWGRP | S_IWOTH)) == 0 || (st.st_mode & S_ISVTX) != 0, qPrintable(dir + u" is writable by others"_s));
            if (dir == u"/"_s) {
                break;
            }
            dir = QFileInfo(dir).absolutePath();
        }
        const QString libexec = qEnvironmentVariable("SLB_TEST_LIBEXEC");
        for (const QString &tool : {u"slb-probe"_s, u"slb-root-helper"_s}) {
            const QString link = libexec + u'/' + tool;
            if (tool == u"slb-root-helper"_s && !QFileInfo::exists(link)) {
                continue; // built only with SLB_HELPER_TESTING
            }
            const int mode = modeOf(link);
            QVERIFY2(mode >= 0, qPrintable(link));
            QVERIFY2((mode & (S_IWGRP | S_IWOTH)) == 0, qPrintable(u"%1: mode %2"_s.arg(link).arg(mode, 0, 8)));
        }
    }

    void writesStayInTheTestHome()
    {
        // What the standard locations resolve to is inside the scratch home.
        const QString testHome = QFileInfo(qEnvironmentVariable("HOME")).absolutePath();
        QFile file(QDir::tempPath() + u"/probe.txt"_s);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("x");
        file.close();
        QVERIFY(QFileInfo(file.fileName()).absoluteFilePath().startsWith(testHome));
        QVERIFY(QDir::homePath().startsWith(testHome));
    }

    void notRoot()
    {
        QVERIFY(::geteuid() != 0); // the slb_not_root fixture refuses earlier
    }
};

int main(int argc, char **argv)
{
    if (argc == 3 && qstrcmp(argv[1], "-tripwire") == 0) {
        return runTripwire(argv[2]);
    }
    QCoreApplication app(argc, argv);
    TestTestGuard test;
    QTEST_SET_MAIN_SOURCE_PATH
    return QTest::qExec(&test, argc, argv);
}

#include "tst_testguard.moc"
