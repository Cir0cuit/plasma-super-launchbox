// SPDX-License-Identifier: GPL-2.0-or-later
//
// Outcome mapping of the run side: every row of the outcome table through Outcome::fromUnit /
// fromHelperExit / fromStatusFile, the stop rules (stopRequested + 143/130/129, killSent +
// SIGKILL), oom, Fedora's abort-on-stop core dump, the class of every id and the translated texts.

#include <QObject>
#include <QTest>

#include <csignal>

#include "runtracker.h"

using namespace SLB;
using UnitState = SystemdClient::UnitState;

namespace
{
UnitState unit(int code, int status, const QString &result = QStringLiteral("success"))
{
    UnitState st;
    st.name = QStringLiteral("app-superlaunchbox-tok12345_aaaaaaaaaaaa@0000000000000001.service");
    st.loaded = true;
    st.activeState = code == 1 && status == 0 ? QStringLiteral("active") : QStringLiteral("failed");
    st.subState = code == 1 && status == 0 ? QStringLiteral("exited") : QStringLiteral("failed");
    st.result = result;
    st.execMainCode = code;
    st.execMainStatus = status;
    return st;
}
}

class TestOutcome : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void table()
    {
        const QStringList ids = Outcome::all();
        QCOMPARE(ids,
                 QStringList({QStringLiteral("success"),
                              QStringLiteral("opened"),
                              QStringLiteral("handedOff"),
                              QStringLiteral("failed"),
                              QStringLiteral("signal"),
                              QStringLiteral("coredump"),
                              QStringLiteral("oom"),
                              QStringLiteral("startFailed"),
                              QStringLiteral("refused"),
                              QStringLiteral("denied"),
                              QStringLiteral("stopped"),
                              QStringLiteral("killed"),
                              QStringLiteral("cancelled"),
                              QStringLiteral("closed"),
                              QStringLiteral("unknown")}));
    }

    void classes_data()
    {
        QTest::addColumn<QString>("outcome");
        QTest::addColumn<QString>("cls");
        for (const char *id : {"success", "opened", "handedOff"}) {
            QTest::newRow(id) << QString::fromLatin1(id) << QStringLiteral("success");
        }
        for (const char *id : {"failed", "signal", "coredump", "oom", "startFailed", "refused", "denied"}) {
            QTest::newRow(id) << QString::fromLatin1(id) << QStringLiteral("failure");
        }
        for (const char *id : {"stopped", "killed", "cancelled", "closed", "unknown"}) {
            QTest::newRow(id) << QString::fromLatin1(id) << QStringLiteral("neutral");
        }
        QTest::newRow("unknown id") << QStringLiteral("lost") << QStringLiteral("neutral");
        QTest::newRow("empty") << QString() << QStringLiteral("neutral");
    }

    void classes()
    {
        QFETCH(QString, outcome);
        QFETCH(QString, cls);
        QCOMPARE(Outcome::classOf(outcome), cls);
        QCOMPARE(Outcome::isFailure(outcome), cls == QLatin1String("failure"));
    }

    void fromUnit_data()
    {
        QTest::addColumn<int>("code");
        QTest::addColumn<int>("status");
        QTest::addColumn<QString>("result");
        QTest::addColumn<bool>("stopRequested");
        QTest::addColumn<bool>("killSent");
        QTest::addColumn<QString>("outcome");
        QTest::addColumn<int>("exitCode");
        QTest::addColumn<int>("signal");
        QTest::addColumn<QString>("detail");

        const QString ok = QStringLiteral("success");
        // exited
        QTest::newRow("exit 0") << 1 << 0 << ok << false << false << QStringLiteral("success") << 0 << 0 << QString();
        QTest::newRow("exit 2") << 1 << 2 << QStringLiteral("exit-code") << false << false << QStringLiteral("failed") << 2 << 0 << QString();
        QTest::newRow("exit 203 (Type=exec)") << 1 << 203 << QStringLiteral("exit-code") << false << false << QStringLiteral("failed") << 203 << 0
                                              << QString();
        // killed by a signal
        QTest::newRow("segv") << 2 << int(SIGSEGV) << QStringLiteral("signal") << false << false << QStringLiteral("signal") << -1 << int(SIGSEGV)
                              << QString();
        QTest::newRow("term by stop") << 2 << int(SIGTERM) << ok << true << false << QStringLiteral("stopped") << -1 << int(SIGTERM) << QString();
        QTest::newRow("kill sent") << 2 << int(SIGKILL) << QStringLiteral("signal") << true << true << QStringLiteral("killed") << -1 << int(SIGKILL)
                                   << QString();
        QTest::newRow("kill not ours") << 2 << int(SIGKILL) << QStringLiteral("signal") << false << false << QStringLiteral("signal") << -1
                                       << int(SIGKILL) << QString();
        // core dump (Fedora's abort drop-in: the 90 s stop timeout produces one)
        QTest::newRow("dumped") << 3 << int(SIGABRT) << QStringLiteral("core-dump") << false << false << QStringLiteral("coredump") << -1
                                << int(SIGABRT) << QString();
        QTest::newRow("dumped while stopping") << 3 << int(SIGABRT) << QStringLiteral("core-dump") << true << false << QStringLiteral("coredump")
                                               << -1 << int(SIGABRT) << QStringLiteral("stop-timeout-abort");
        // out of memory
        QTest::newRow("oom killed") << 2 << int(SIGKILL) << QStringLiteral("oom-kill") << false << false << QStringLiteral("oom") << -1
                                    << int(SIGKILL) << QString();
        QTest::newRow("oom exited") << 1 << 137 << QStringLiteral("oom-kill") << false << false << QStringLiteral("oom") << -1 << 0 << QString();
        // no exec status
        QTest::newRow("no exec status") << 0 << 0 << QStringLiteral("timeout") << false << false << QStringLiteral("unknown") << -1 << 0
                                        << QStringLiteral("timeout");
        // 143, 130 and 129 count as stopped only after a stop request
        QTest::newRow("143 after stop") << 1 << 143 << QStringLiteral("exit-code") << true << false << QStringLiteral("stopped") << 143 << 0
                                        << QString();
        QTest::newRow("130 after stop") << 1 << 130 << QStringLiteral("exit-code") << true << false << QStringLiteral("stopped") << 130 << 0
                                        << QString();
        QTest::newRow("129 after stop") << 1 << 129 << QStringLiteral("exit-code") << true << false << QStringLiteral("stopped") << 129 << 0
                                        << QString();
        QTest::newRow("143 without stop") << 1 << 143 << QStringLiteral("exit-code") << false << false << QStringLiteral("failed") << 143 << 0
                                          << QString();
        QTest::newRow("2 after stop") << 1 << 2 << QStringLiteral("exit-code") << true << false << QStringLiteral("failed") << 2 << 0 << QString();
        QTest::newRow("0 after stop") << 1 << 0 << ok << true << false << QStringLiteral("success") << 0 << 0 << QString();
    }

    void fromUnit()
    {
        QFETCH(int, code);
        QFETCH(int, status);
        QFETCH(QString, result);
        QFETCH(bool, stopRequested);
        QFETCH(bool, killSent);
        const Outcome::Mapped m = Outcome::fromUnit(unit(code, status, result), stopRequested, killSent);
        QTEST(m.outcome, "outcome");
        QTEST(m.exitCode, "exitCode");
        QTEST(m.signal, "signal");
        QTEST(m.detail, "detail");
    }

    void fromHelperExit_data()
    {
        QTest::addColumn<QString>("how");
        QTest::addColumn<int>("value");
        QTest::addColumn<bool>("stopRequested");
        QTest::addColumn<bool>("killSent");
        QTest::addColumn<QString>("outcome");
        QTest::addColumn<int>("exitCode");
        QTest::addColumn<int>("signal");
        QTest::addColumn<QString>("detail");
        QTest::newRow("exited 0") << QStringLiteral("exited") << 0 << false << false << QStringLiteral("success") << 0 << 0 << QString();
        QTest::newRow("exited 4") << QStringLiteral("exited") << 4 << false << false << QStringLiteral("failed") << 4 << 0 << QString();
        QTest::newRow("exited 143 stop") << QStringLiteral("exited") << 143 << true << false << QStringLiteral("stopped") << 143 << 0 << QString();
        QTest::newRow("killed term stop") << QStringLiteral("killed") << int(SIGTERM) << true << false << QStringLiteral("stopped") << -1
                                          << int(SIGTERM) << QString();
        QTest::newRow("killed kill") << QStringLiteral("killed") << int(SIGKILL) << true << true << QStringLiteral("killed") << -1 << int(SIGKILL)
                                     << QString();
        QTest::newRow("killed other") << QStringLiteral("killed") << int(SIGHUP) << false << false << QStringLiteral("signal") << -1 << int(SIGHUP)
                                      << QString();
        QTest::newRow("dumped") << QStringLiteral("dumped") << int(SIGSEGV) << false << false << QStringLiteral("coredump") << -1 << int(SIGSEGV)
                                << QString();
        QTest::newRow("failed errno") << QStringLiteral("failed") << 13 << false << false << QStringLiteral("startFailed") << -1 << 0
                                      << QStringLiteral("errno:13");
        QTest::newRow("refused") << QStringLiteral("refused") << 0 << false << false << QStringLiteral("refused") << -1 << 0 << QString();
    }

    void fromHelperExit()
    {
        QFETCH(QString, how);
        QFETCH(int, value);
        QFETCH(bool, stopRequested);
        QFETCH(bool, killSent);
        const Outcome::Mapped m = Outcome::fromHelperExit(how, value, stopRequested, killSent);
        QTEST(m.outcome, "outcome");
        QTEST(m.exitCode, "exitCode");
        QTEST(m.signal, "signal");
        QTEST(m.detail, "detail");
    }

    void fromStatusFile_data()
    {
        QTest::addColumn<int>("rc");
        QTest::addColumn<bool>("stopRequested");
        QTest::addColumn<bool>("killSent");
        QTest::addColumn<QString>("outcome");
        QTest::addColumn<int>("exitCode");
        QTest::addColumn<int>("signal");
        QTest::addColumn<QString>("detail");
        QTest::newRow("0") << 0 << false << false << QStringLiteral("success") << 0 << 0 << QString();
        QTest::newRow("3") << 3 << false << false << QStringLiteral("failed") << 3 << 0 << QString();
        QTest::newRow("127 exec failed") << 127 << false << false << QStringLiteral("failed") << 127 << 0 << QString();
        QTest::newRow("255") << 255 << false << false << QStringLiteral("signal") << -1 << 0 << QStringLiteral("status-255");
        QTest::newRow("255 kill") << 255 << true << true << QStringLiteral("killed") << -1 << int(SIGKILL) << QString();
        QTest::newRow("255 stop") << 255 << true << false << QStringLiteral("stopped") << -1 << 0 << QString();
        QTest::newRow("143 stop") << 143 << true << false << QStringLiteral("stopped") << 143 << 0 << QString();
    }

    void fromStatusFile()
    {
        QFETCH(int, rc);
        QFETCH(bool, stopRequested);
        QFETCH(bool, killSent);
        const Outcome::Mapped m = Outcome::fromStatusFile(rc, stopRequested, killSent);
        QTEST(m.outcome, "outcome");
        QTEST(m.exitCode, "exitCode");
        QTEST(m.signal, "signal");
        QTEST(m.detail, "detail");
    }

    void texts()
    {
        RunTracker tracker(nullptr, nullptr, nullptr, nullptr);
        QSet<QString> seen;
        for (const QString &id : Outcome::all()) {
            const QString text = tracker.outcomeText(id, 3, SIGSEGV, QString());
            QVERIFY2(!text.isEmpty(), qPrintable(id));
            seen.insert(text);
        }
        QCOMPARE(seen.size(), Outcome::all().size()); // one distinct text per outcome
        QVERIFY(tracker.outcomeText(QStringLiteral("failed"), 3, 0).contains(QLatin1String("3")));
        QVERIFY(tracker.outcomeText(QStringLiteral("signal"), -1, SIGSEGV).contains(QLatin1String("SIGSEGV")));
        QVERIFY(tracker.outcomeText(QStringLiteral("refused"), -1, 0, QStringLiteral("S03")).contains(QLatin1String("S03")));
    }
};

QTEST_GUILESS_MAIN(TestOutcome)
#include "tst_outcome.moc"
