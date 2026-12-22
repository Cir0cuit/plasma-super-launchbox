// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_notifier: Notifier sends through KNotification to a fake org.freedesktop.Notifications that
// this test registers on the private session bus (its own connection, so every call is a real bus
// round trip). The notifyrc is found through the harness's XDG_DATA_DIRS
// (test/data/knotifications6 → data/notifications). The test checks event ids (hint
// x-kde-eventId), component (x-kde-appname), titles, texts, actions and their signals, coalescing,
// the viewingRunId suppression, closeFor and the fallback component when the notifyrc is absent.
// Timers run with SLB_TEST_TIME_SCALE=0.01.
//
// The outcome classes (Outcome::isFailure) and LogStore::lastLines are the real ones.

#include <KConfig>
#include <KConfigGroup>

#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusPendingCall>
#include <QDir>
#include <QFile>
#include <QObject>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>
#include <QVariantMap>

#include "apicheck.h"
#include "fixtures.h"
#include "launchplan.h"
#include "logstore.h"
#include "notifier.h"
#include "runoptions.h"
#include "slbglobal.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
const QString kFakeConnection = u"slb-fake-notifications"_s;
}

/// A minimal notification server (Desktop Notifications spec 1.2).
class FakeNotifications : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.Notifications")
public:
    using QObject::QObject;

    struct Call {
        uint id = 0;
        QString appName, appIcon, summary, body;
        QStringList actions;
        QVariantMap hints;
    };
    QList<Call> calls;
    QList<uint> closed;
    uint next = 1;

    QString actionKey(const Call &call, const QString &label) const
    {
        for (qsizetype i = 0; i + 1 < call.actions.size(); i += 2) {
            if (call.actions.at(i + 1) == label) {
                return call.actions.at(i);
            }
        }
        return {};
    }
    QStringList labels(const Call &call) const
    {
        QStringList out;
        for (qsizetype i = 0; i + 1 < call.actions.size(); i += 2) {
            if (call.actions.at(i) != QLatin1String("default")) {
                out.append(call.actions.at(i + 1));
            }
        }
        return out;
    }
    bool hasDefault(const Call &call) const
    {
        for (qsizetype i = 0; i + 1 < call.actions.size(); i += 2) {
            if (call.actions.at(i) == QLatin1String("default")) {
                return true;
            }
        }
        return false;
    }
    void invoke(const Call &call, const QString &key)
    {
        Q_EMIT ActionInvoked(call.id, key);
    }

public Q_SLOTS:
    QStringList GetCapabilities()
    {
        return {u"actions"_s, u"body"_s, u"body-markup"_s, u"icon-static"_s, u"persistence"_s};
    }
    uint Notify(const QString &appName,
                uint replacesId,
                const QString &appIcon,
                const QString &summary,
                const QString &body,
                const QStringList &actions,
                const QVariantMap &hints,
                int timeout)
    {
        Q_UNUSED(timeout)
        Call call;
        call.id = replacesId != 0 ? replacesId : next++;
        call.appName = appName;
        call.appIcon = appIcon;
        call.summary = summary;
        call.body = body;
        call.actions = actions;
        call.hints = hints;
        if (replacesId != 0) {
            // An update replaces the popup it names: it is not a new notification. KNotifications
            // before 6.29 sends one ~100 ms after every notification, which may arrive after
            // init() cleared the list; an id no longer held is dropped like a closed popup.
            for (Call &held : calls) {
                if (held.id == replacesId) {
                    held = call;
                    break;
                }
            }
            return replacesId;
        }
        calls.append(call);
        return call.id;
    }
    void CloseNotification(uint id)
    {
        closed.append(id);
        Q_EMIT NotificationClosed(id, 3);
    }
    QString GetServerInformation(QString &vendor, QString &version, QString &specVersion)
    {
        vendor = u"test"_s;
        version = u"1"_s;
        specVersion = u"1.2"_s;
        return u"fake"_s;
    }

Q_SIGNALS:
    void NotificationClosed(uint id, uint reason);
    void ActionInvoked(uint id, const QString &actionKey);
};

class TestNotifier : public QObject
{
    Q_OBJECT

    FakeNotifications *m_server = nullptr;
    QByteArray m_dataDirs;

    static RunRecord record(const QString &runId, const QString &name = u"Editor"_s)
    {
        RunRecord rec;
        rec.runId = runId;
        rec.token = u"abcd1234"_s;
        rec.itemKey = u"/home/alice/bin/editor"_s;
        rec.itemId = u"0123456789ab"_s;
        rec.itemName = name;
        rec.itemKind = u"elf"_s;
        rec.iconName = u"accessories-text-editor"_s;
        rec.extraArgs = {u"--fast"_s};
        return rec;
    }

    static QString eventOf(const FakeNotifications::Call &call)
    {
        return call.hints.value(u"x-kde-eventId"_s).toString();
    }

    static QString componentOf(const FakeNotifications::Call &call)
    {
        return call.hints.value(u"x-kde-appname"_s).toString();
    }

    void outcomeTexts(Notifier &n)
    {
        n.setOutcomeTexts([](const QString &outcome, int exitCode, int, const QString &) {
            return outcome == QLatin1String("success") ? u"Exited normally"_s : u"Exited with code %1"_s.arg(exitCode);
        });
    }

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.01");
        m_dataDirs = qgetenv("XDG_DATA_DIRS");
        QDBusConnection server = QDBusConnection::connectToBus(QDBusConnection::SessionBus, kFakeConnection);
        QVERIFY2(server.isConnected(), "private session bus");
        m_server = new FakeNotifications(this);
        QVERIFY(server.registerObject(u"/org/freedesktop/Notifications"_s, m_server, QDBusConnection::ExportAllSlots | QDBusConnection::ExportAllSignals));
        QVERIFY(server.registerService(u"org.freedesktop.Notifications"_s));
    }

    void init()
    {
        qputenv("XDG_DATA_DIRS", m_dataDirs);
        m_server->calls.clear();
        m_server->closed.clear();
    }

    void cleanupTestCase()
    {
        QDBusConnection::disconnectFromBus(kFakeConnection);
    }

    // The notifyrc parses and has every event Notifier and InstanceRegistry send.
    void notifyrcEvents()
    {
        const QString path = QStandardPaths::locate(QStandardPaths::GenericDataLocation, u"knotifications6/"_s + kComponentName + u".notifyrc"_s);
        QVERIFY2(!path.isEmpty(), "notifyrc not found through XDG_DATA_DIRS");
        KConfig rc(path, KConfig::SimpleConfig);
        const KConfigGroup global = rc.group(u"Global"_s);
        QCOMPARE(global.readEntry("IconName", QString()), kComponentName);
        QCOMPARE(global.readEntry("Name", QString()), u"Super Launchbox"_s);
        const QStringList events = {u"itemFinished"_s,      u"itemFailed"_s,    u"batchFinished"_s,  u"finishedWhileAway"_s,
                                    u"alreadyRunning"_s,    u"safetyWarning"_s, u"orphanLoginItems"_s};
        QStringList groups;
        for (const QString &g : rc.groupList()) {
            if (g.startsWith(u"Event/"_s)) {
                groups.append(g.mid(6));
            }
        }
        groups.sort();
        QStringList expected = events;
        expected.sort();
        QCOMPARE(groups, expected); // no stale event such as loginItems
        for (const QString &id : events) {
            const KConfigGroup g = rc.group(u"Event/"_s + id);
            QCOMPARE(g.readEntry("Action", QString()), u"Popup"_s);
            QVERIFY2(!g.readEntry("Name", QString()).isEmpty(), qPrintable(id));
            QVERIFY2(!g.readEntry("Comment", QString()).isEmpty(), qPrintable(id));
        }
        QCOMPARE(rc.group(u"Event/safetyWarning"_s).readEntry("Urgency", QString()), u"High"_s);
        QCOMPARE(rc.group(u"Event/itemFailed"_s).readEntry("Urgency", QString()), u"Normal"_s);
        QCOMPARE(rc.group(u"Event/itemFinished"_s).readEntry("Urgency", QString()), u"Low"_s);
    }

    // The component is our own while the notifyrc is found, plasma_workspace otherwise.
    void componentAndAvailability()
    {
        Notifier n;
        QVERIFY(n.available());
        QCOMPARE(n.errorText(), QString());
        QCOMPARE(Notifier::componentName(), kComponentName);

        QSignalSpy available(&n, &Notifier::availableChanged);
        QSignalSpy error(&n, &Notifier::errorTextChanged);
        qputenv("XDG_DATA_DIRS", "/nonexistent-slb-test");
        n.refresh();
        QVERIFY(!n.available());
        QCOMPARE(n.errorText(), u"notifyrc missing"_s);
        QCOMPARE(available.count(), 1);
        QCOMPARE(error.count(), 1);
        QCOMPARE(Notifier::componentName(), u"plasma_workspace"_s);

        qputenv("XDG_DATA_DIRS", m_dataDirs);
        n.refresh();
        QVERIFY(n.available());
        QCOMPARE(available.count(), 2);
    }

    // Fallback: plasma_workspace / notification for every message.
    void fallbackComponentSends()
    {
        // A data dir with the system's plasma_workspace.notifyrc but never our own (which is in
        // /usr/share once the widget is installed on the test machine).
        QTemporaryDir fallbackData;
        QVERIFY(fallbackData.isValid());
        QDir().mkpath(fallbackData.filePath(u"knotifications6"_s));
        const QString systemRc = QStringLiteral("/usr/share/knotifications6/plasma_workspace.notifyrc");
        if (QFile::exists(systemRc)) {
            QVERIFY(QFile::copy(systemRc, fallbackData.filePath(u"knotifications6/plasma_workspace.notifyrc"_s)));
        }
        qputenv("XDG_DATA_DIRS", QFile::encodeName(fallbackData.path()));
        Notifier n;
        QVERIFY(!n.available());
        const bool workspaceRc = !QStandardPaths::locate(QStandardPaths::GenericDataLocation, u"knotifications6/plasma_workspace.notifyrc"_s).isEmpty();
        n.alreadyRunning(u"/k"_s, u"Editor"_s, u"r-fallback"_s);
        if (!workspaceRc) {
            // Without plasma_workspace.notifyrc KNotification drops the event; nothing to inspect.
            QTest::qWait(50);
            QCOMPARE(m_server->calls.size(), 0);
            return;
        }
        QTRY_COMPARE(m_server->calls.size(), 1);
        QCOMPARE(componentOf(m_server->calls.at(0)), u"plasma_workspace"_s);
        QCOMPARE(eventOf(m_server->calls.at(0)), u"notification"_s);
    }

    // Success notification with title, icon, text, actions.
    void runFinishedSuccess()
    {
        Notifier n;
        outcomeTexts(n);
        RunRecord rec = record(u"r-success"_s);
        rec.logPath = u"/nonexistent/log.log"_s;
        n.runFinished(rec, u"success"_s, 0, 0, QString(), 2000);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QCOMPARE(componentOf(call), kComponentName);
        QCOMPARE(call.summary, u"Editor"_s);
        QCOMPARE(call.appIcon, u"accessories-text-editor"_s);
        QVERIFY2(call.body.startsWith(u"Exited normally · "_s), qPrintable(call.body));
        QVERIFY2(call.body.contains(u"2 seconds"_s), qPrintable(call.body));
        QCOMPARE(m_server->labels(call), (QStringList{u"Show Log"_s, u"Run Again"_s}));
        QVERIFY(m_server->hasDefault(call));

        QSignalSpy again(&n, &Notifier::runAgainRequested);
        m_server->invoke(call, m_server->actionKey(call, u"Run Again"_s));
        QTRY_COMPARE(again.count(), 1);
        QCOMPARE(again.at(0).at(0).toString(), rec.itemKey);
        QCOMPARE(again.at(0).at(1).toStringList(), QStringList{u"--fast"_s});
        QCOMPARE(again.at(0).at(2).toString(), QString()); // the main entry

        // a run started through a launcher action: "Run Again" names that action
        m_server->calls.clear();
        RunRecord action = record(u"r-action"_s);
        action.desktopAction = u"new-private-window"_s;
        n.runFinished(action, u"success"_s, 0, 0, QString(), 2000);
        QTRY_COMPARE(m_server->calls.size(), 1);
        m_server->invoke(m_server->calls.at(0), m_server->actionKey(m_server->calls.at(0), u"Run Again"_s));
        QTRY_COMPARE(again.count(), 2);
        QCOMPARE(again.at(1).at(2).toString(), u"new-private-window"_s);
    }

    void runFinishedSuccessEvent()
    {
        Notifier n;
        n.runFinished(record(u"r-ev"_s), u"success"_s, 0, 0, QString(), 10);
        QTRY_COMPARE(m_server->calls.size(), 1);
        QCOMPARE(eventOf(m_server->calls.at(0)), u"itemFinished"_s);
    }

    // No log → no Show Log; the body click shows the runs; root runs say so; a path icon
    // is replaced by the kind's icon.
    void runFinishedWithoutLog()
    {
        Notifier n;
        outcomeTexts(n);
        RunRecord rec = record(u"r-nolog"_s);
        rec.root = true;
        rec.iconName = u"/home/alice/icon.png"_s;
        rec.itemKind = u"appimage"_s;
        rec.itemKey.clear();
        n.runFinished(rec, u"success"_s, 0, 0, QString(), -1);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QVERIFY(m_server->labels(call).isEmpty());
        QCOMPARE(call.appIcon, u"application-vnd.appimage"_s);
        QVERIFY2(call.body.endsWith(u" · as administrator"_s), qPrintable(call.body));

        QSignalSpy runs(&n, &Notifier::showRunsRequested);
        m_server->invoke(call, u"default"_s);
        QTRY_COMPARE(runs.count(), 1);
    }

    // Show Log and the default action open the log of a run with a journal id.
    void runFinishedShowLog()
    {
        Notifier n;
        RunRecord rec = record(u"r-journal"_s);
        rec.journalIdentifier = u"slb-0123456789ab"_s;
        n.runFinished(rec, u"success"_s, 0, 0, QString(), 5);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QSignalSpy log(&n, &Notifier::showLogRequested);
        m_server->invoke(call, m_server->actionKey(call, u"Show Log"_s));
        QTRY_COMPARE(log.count(), 1);
        QCOMPARE(log.at(0).at(0).toString(), u"r-journal"_s);

        // An activated notification is closed by KNotification: the body click needs a new one.
        rec.runId = u"r-journal-2"_s;
        n.runFinished(rec, u"success"_s, 0, 0, QString(), 5);
        QTRY_COMPARE(m_server->calls.size(), 2);
        m_server->invoke(m_server->calls.at(1), u"default"_s);
        QTRY_COMPARE(log.count(), 2);
        QCOMPARE(log.at(1).at(0).toString(), u"r-journal-2"_s);
    }

    // Failures use itemFailed and carry the last output lines (escaped).
    void runFinishedFailure()
    {
        Test::TempTree tree;
        const QString log = tree.write(u"run.log"_s, "# header\nfirst line\n<b>bad</b> & worse\n", 0600);
        LogStore logs;
        Notifier n;
        n.setLogStore(&logs);
        outcomeTexts(n);
        RunRecord rec = record(u"r-fail"_s);
        rec.logPath = log;
        n.runFinished(rec, u"failed"_s, 3, 0, QString(), 1000);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QCOMPARE(eventOf(call), u"itemFailed"_s);
        QVERIFY2(call.body.startsWith(u"Exited with code 3 · "_s), qPrintable(call.body));
        QVERIFY2(call.body.contains(u"&lt;b&gt;bad&lt;/b&gt; &amp; worse"_s), qPrintable(call.body));
    }

    // Three or more within the window become one summary; fewer are sent one by one.
    void coalescing()
    {
        Notifier n;
        n.runFinished(record(u"c1"_s, u"A"_s), u"success"_s, 0, 0, QString(), 1);
        n.runFinished(record(u"c2"_s, u"B"_s), u"success"_s, 0, 0, QString(), 1);
        n.runFinished(record(u"c3"_s, u"C"_s), u"success"_s, 0, 0, QString(), 1);
        QTRY_COMPARE(m_server->calls.size(), 1);
        QTest::qWait(60);
        QCOMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QCOMPARE(call.summary, u"Super Launchbox"_s);
        QCOMPARE(call.body, u"3 items finished, 0 failed"_s);
        QCOMPARE(m_server->labels(call), QStringList{u"Show"_s});
        QSignalSpy runs(&n, &Notifier::showRunsRequested);
        m_server->invoke(call, m_server->actionKey(call, u"Show"_s));
        QTRY_COMPARE(runs.count(), 1);

        m_server->calls.clear();
        n.runFinished(record(u"c4"_s, u"D"_s), u"success"_s, 0, 0, QString(), 1);
        n.runFinished(record(u"c5"_s, u"E"_s), u"success"_s, 0, 0, QString(), 1);
        QTRY_COMPARE(m_server->calls.size(), 2);
        QCOMPARE(m_server->calls.at(0).summary, u"D"_s);
        QCOMPARE(m_server->calls.at(1).summary, u"E"_s);
    }

    void coalescingCountsFailures()
    {
        Notifier n;
        n.runFinished(record(u"f1"_s), u"failed"_s, 1, 0, QString(), 1);
        n.runFinished(record(u"f2"_s), u"success"_s, 0, 0, QString(), 1);
        n.runFinished(record(u"f3"_s), u"signal"_s, -1, 9, QString(), 1);
        QTRY_COMPARE(m_server->calls.size(), 1);
        QCOMPARE(m_server->calls.at(0).body, u"3 items finished, 2 failed"_s);
        QCOMPARE(eventOf(m_server->calls.at(0)), u"itemFailed"_s);
    }

    // The run shown in the open LogFlyout is never notified.
    void viewingRunIdSuppression()
    {
        Notifier n;
        n.setViewingRunId(u"watched"_s);
        n.runFinished(record(u"watched"_s), u"success"_s, 0, 0, QString(), 1);
        n.runFinished(record(u"other"_s, u"Other"_s), u"success"_s, 0, 0, QString(), 1);
        QTRY_COMPARE(m_server->calls.size(), 1);
        QTest::qWait(60);
        QCOMPARE(m_server->calls.size(), 1);
        QCOMPARE(m_server->calls.at(0).summary, u"Other"_s);

        // Opened while the run waits in the coalescing window: dropped too.
        m_server->calls.clear();
        n.setViewingRunId(QString());
        n.runFinished(record(u"late"_s), u"success"_s, 0, 0, QString(), 1);
        n.setViewingRunId(u"late"_s);
        QTest::qWait(80);
        QCOMPARE(m_server->calls.size(), 0);
    }

    // The fake server itself: an update (replaces_id != 0, as KNotifications before 6.29 sends
    // after every notification) changes the popup it names and is never counted as a new one;
    // an update for an id cleared by init() is dropped.
    void serverMergesUpdates()
    {
        Notifier n;
        n.runFinished(record(u"u1"_s, u"Updated"_s), u"success"_s, 0, 0, QString(), 1);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const uint id = m_server->calls.at(0).id;
        auto update = [](uint replaces, const QString &summary) {
            QDBusMessage msg = QDBusMessage::createMethodCall(u"org.freedesktop.Notifications"_s, u"/org/freedesktop/Notifications"_s,
                                                              u"org.freedesktop.Notifications"_s, u"Notify"_s);
            msg << u"superlaunchbox"_s << replaces << QString() << summary << u"body"_s << QStringList() << QVariantMap() << -1;
            return QDBusConnection::sessionBus().asyncCall(msg);
        };
        QDBusPendingCall reply = update(id, u"Second text"_s);
        QTRY_VERIFY(reply.isFinished());
        QVERIFY(!reply.isError());
        QCOMPARE(reply.reply().arguments().value(0).toUInt(), id);
        QCOMPARE(m_server->calls.size(), 1);
        QCOMPARE(m_server->calls.at(0).id, id);
        QCOMPARE(m_server->calls.at(0).summary, u"Second text"_s);

        m_server->calls.clear(); // what init() does before the next test
        reply = update(id, u"Late"_s);
        QTRY_VERIFY(reply.isFinished());
        QVERIFY(!reply.isError());
        QCOMPARE(m_server->calls.size(), 0);
    }

    void batchFinished()
    {
        Notifier n;
        BatchSummary s;
        s.name = u"Morning"_s;
        s.chainId = u"c0ffee00"_s;
        s.total = 4;
        s.succeeded = 2;
        s.failed = 1;
        s.skipped = 1;
        s.stoppedEarly = true;
        s.failedNames = {u"Sync <files> (Exited with code 2)"_s};

        s.notify = u"never"_s;
        n.batchFinished(s);
        BatchSummary ok = s;
        ok.failed = 0;
        ok.notify = u"failure"_s;
        n.batchFinished(ok);
        QTest::qWait(50);
        QCOMPARE(m_server->calls.size(), 0);

        s.notify = u"failure"_s;
        n.batchFinished(s);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QCOMPARE(eventOf(call), u"batchFinished"_s);
        QCOMPARE(call.summary, u"Morning"_s);
        QCOMPARE(call.body, u"2 of 4 succeeded · stopped after a failure · 1 skipped\nSync &lt;files&gt; (Exited with code 2)"_s);
        QCOMPARE(m_server->labels(call), (QStringList{u"Show"_s, u"Run Again"_s}));
        QSignalSpy again(&n, &Notifier::runAgainRequested);
        m_server->invoke(call, m_server->actionKey(call, u"Run Again"_s));
        QTRY_COMPARE(again.count(), 1);
        QCOMPARE(again.at(0).at(0).toString(), u"chain:c0ffee00"_s);
        QCOMPARE(again.at(0).at(1).toStringList(), QStringList());

        m_server->calls.clear();
        BatchSummary plain;
        plain.total = 2;
        plain.succeeded = 2;
        plain.notify = u"always"_s;
        n.batchFinished(plain);
        QTRY_COMPARE(m_server->calls.size(), 1);
        QCOMPARE(m_server->calls.at(0).summary, u"Batch"_s);
        QCOMPARE(m_server->calls.at(0).body, u"2 of 2 succeeded"_s);
        QCOMPARE(m_server->labels(m_server->calls.at(0)), QStringList{u"Show"_s});
    }

    void finishedWhileAway()
    {
        Notifier n;
        n.finishedWhileAway(3, 1, {u"a"_s, u"b"_s, u"c"_s});
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QCOMPARE(eventOf(call), u"finishedWhileAway"_s);
        QCOMPARE(call.body, u"3 items finished while the widget was not running; 1 failed"_s);
        QSignalSpy history(&n, &Notifier::showHistoryRequested);
        m_server->invoke(call, m_server->actionKey(call, u"Show History"_s));
        QTRY_COMPARE(history.count(), 1);
        QCOMPARE(history.at(0).at(0).toString(), QString());
    }

    void alreadyRunning()
    {
        Notifier n;
        n.alreadyRunning(u"/k"_s, u"Editor"_s, u"r-single"_s);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QCOMPARE(eventOf(call), u"alreadyRunning"_s);
        QCOMPARE(call.body, u"Editor is already running"_s);
        QCOMPARE(m_server->labels(call), (QStringList{u"Show Log"_s, u"Stop"_s}));
        QSignalSpy stop(&n, &Notifier::stopRequested);
        QSignalSpy log(&n, &Notifier::showLogRequested);
        m_server->invoke(call, m_server->actionKey(call, u"Stop"_s));
        m_server->invoke(call, m_server->actionKey(call, u"Show Log"_s));
        QTRY_COMPARE(stop.count(), 1);
        QTRY_COMPARE(log.count(), 1);
        QCOMPARE(stop.at(0).at(0).toString(), u"r-single"_s);
        QCOMPARE(log.at(0).at(0).toString(), u"r-single"_s);
    }

    // Never coalesced; Show Details goes to the history (refused) or the runs (warning).
    void safety()
    {
        Notifier n;
        RunRecord rec = record(u"r-refused"_s);
        n.safetyRefused(rec, u"S03"_s, u"/home/alice/bin/editor"_s);
        n.safetyWarning(u"/k"_s, u"Root tool"_s, {{u"S01"_s, Severity::Warning, {u"/opt/x"_s}}, {u"S09"_s, Severity::Warning, {}}});
        QTRY_COMPARE(m_server->calls.size(), 2);
        const FakeNotifications::Call refused = m_server->calls.at(0);
        const FakeNotifications::Call warning = m_server->calls.at(1);
        QCOMPARE(eventOf(refused), u"safetyWarning"_s);
        QCOMPARE(eventOf(warning), u"safetyWarning"_s);
        QCOMPARE(refused.summary, u"Editor"_s);
        QVERIFY(!refused.body.isEmpty());
        QCOMPARE(warning.body.count(QLatin1Char('\n')), 1); // two findings, one per line
        QSignalSpy history(&n, &Notifier::showHistoryRequested);
        QSignalSpy runs(&n, &Notifier::showRunsRequested);
        m_server->invoke(refused, m_server->actionKey(refused, u"Show Details"_s));
        m_server->invoke(warning, m_server->actionKey(warning, u"Show Details"_s));
        QTRY_COMPARE(history.count(), 1);
        QTRY_COMPARE(runs.count(), 1);
        QCOMPARE(history.at(0).at(0).toString(), rec.itemKey);
    }

    // The helper joins a finding's arguments with '\n' (CHECK detail): the refusal shows the same
    // sentence as the widget's own finding, not the joined detail in the place of the first argument.
    void safetyRefusedSplitsTheArguments()
    {
        Notifier n;
        const RunRecord rec = record(u"r-refused-2"_s);
        n.safetyRefused(rec, u"S06"_s, u"/home/alice/bin/editor\nhash"_s);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call refused = m_server->calls.at(0);
        const QString expected = RunOptions().findingText(u"S06"_s, {u"/home/alice/bin/editor"_s, u"hash"_s});
        QVERIFY(!expected.isEmpty());
        QCOMPARE(refused.body, expected.toHtmlEscaped());
        QVERIFY(!refused.body.contains(QLatin1Char('\n')));
    }

    // "Needs your approval" → reopenRequested; the notification approves nothing.
    void interactionWaiting()
    {
        Notifier n;
        n.interactionWaiting(u"req-7"_s, u"/k"_s, u"Root tool"_s);
        QTRY_COMPARE(m_server->calls.size(), 1);
        const FakeNotifications::Call call = m_server->calls.at(0);
        QCOMPARE(call.body, u"Needs your approval"_s);
        QSignalSpy reopen(&n, &Notifier::reopenRequested);
        m_server->invoke(call, m_server->actionKey(call, u"Review…"_s));
        QTRY_COMPARE(reopen.count(), 1);
        QCOMPARE(reopen.at(0).at(0).toString(), u"req-7"_s);
    }

    // closeFor closes the shown notification of that run; a pending one is dropped.
    void closeFor()
    {
        Notifier n;
        n.runFinished(record(u"r-close"_s), u"success"_s, 0, 0, QString(), 1);
        QTRY_COMPARE(m_server->calls.size(), 1);
        n.closeFor(u"r-close"_s);
        QTRY_COMPARE(m_server->closed.size(), 1);
        QCOMPARE(m_server->closed.at(0), m_server->calls.at(0).id);

        m_server->calls.clear();
        n.runFinished(record(u"r-pending"_s), u"success"_s, 0, 0, QString(), 1);
        n.closeFor(u"r-pending"_s);
        QTest::qWait(80);
        QCOMPARE(m_server->calls.size(), 0);
    }

    // At most 32 runs are remembered; the oldest is forgotten, not closed.
    void closeForRemembers32()
    {
        Notifier n;
        for (int i = 0; i < 33; ++i) {
            n.runFinished(record(u"m%1"_s.arg(i)), u"success"_s, 0, 0, QString(), 1);
            QTRY_COMPARE(m_server->calls.size(), i + 1); // one at a time: no coalescing
        }
        QCOMPARE(m_server->closed.size(), 0);
        n.closeFor(u"m0"_s);
        QTest::qWait(50);
        QCOMPARE(m_server->closed.size(), 0);
        n.closeFor(u"m32"_s);
        QTRY_COMPARE(m_server->closed.size(), 1);
        QCOMPARE(m_server->closed.at(0), m_server->calls.at(32).id);
    }
};

QTEST_GUILESS_MAIN(TestNotifier)
#include "tst_notifier.moc"
