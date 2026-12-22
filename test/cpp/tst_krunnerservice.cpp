// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_krunnerservice: KRunnerService on the private session bus, called from a second
// connection (a real bus round trip, as KRunner does):
//
//  * no bus access before the first addInstance; name and object follow the instance list;
//  * Config / Actions / Match / Run through D-Bus with the krunner1 signatures (a{sv}, a(sss),
//    a(sssida{sv}));
//  * Run accepts only ids Match returned; the launch goes to LaunchboxInstance::requestLaunch
//    (the QML flow) with source "krunner", the ad-hoc layer of the action and the activation
//    token handed over once;
//  * per-match actions, icon-data shape, subtext and urls of real items.
//
// The cases with real items use a ready LaunchboxInstance with its scanner, store and model.

#include <KConfig>
#include <KConfigGroup>

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusPendingCall>
#include <QDeadlineTimer>
#include <QDir>
#include <QFileInfo>
#include <QFile>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>

#include "apicheck.h"
#include "fixtures.h"
#include "itemmodel.h"
#include "krunnerservice.h"
#include "launchboxinstance.h"
#include "slbglobal.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
const QString kClient = u"slb-krunner-client"_s;

QDBusMessage call(const QString &method, const QVariantList &args = {})
{
    QDBusMessage msg = QDBusMessage::createMethodCall(KRunnerService::serviceName(), KRunnerService::objectPath(), u"org.kde.krunner1"_s, method);
    msg.setArguments(args);
    QDBusPendingCall pending = QDBusConnection(kClient).asyncCall(msg);
    // The service lives in this process: keep the event loop running while the call travels.
    QDeadlineTimer deadline(10000);
    while (!pending.isFinished() && !deadline.hasExpired()) {
        QTest::qWait(5);
    }
    return pending.reply();
}

bool nameHasOwner(const QString &name)
{
    QDBusMessage msg = QDBusMessage::createMethodCall(u"org.freedesktop.DBus"_s, u"/org/freedesktop/DBus"_s, u"org.freedesktop.DBus"_s, u"NameHasOwner"_s);
    msg << name;
    QDBusPendingCall pending = QDBusConnection(kClient).asyncCall(msg);
    pending.waitForFinished(); // the bus daemon answers; nothing in this process has to run
    return pending.reply().arguments().value(0).toBool();
}

RemoteMatches matchesOf(const QDBusMessage &reply)
{
    return qdbus_cast<RemoteMatches>(reply.arguments().value(0).value<QDBusArgument>());
}

const RemoteMatch *findText(const RemoteMatches &matches, const QString &text)
{
    for (const RemoteMatch &m : matches) {
        if (m.text == text) {
            return &m;
        }
    }
    return nullptr;
}
}

class TestKRunnerService : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.01");
        QDBusConnection client = QDBusConnection::connectToBus(QDBusConnection::SessionBus, kClient);
        QVERIFY2(client.isConnected(), "private session bus");
        qDBusRegisterMetaType<RemoteAction>();
        qDBusRegisterMetaType<RemoteActions>();
        qDBusRegisterMetaType<RemoteImage>();
        qDBusRegisterMetaType<RemoteMatch>();
        qDBusRegisterMetaType<RemoteMatches>();
    }

    void cleanupTestCase()
    {
        QDBusConnection::disconnectFromBus(kClient);
    }

    // The KRunner desktop file has the required keys.
    void desktopFile()
    {
        const QString path = QStandardPaths::locate(QStandardPaths::GenericDataLocation, u"krunner/dbusplugins/io.github.cir0cuit.superlaunchbox.desktop"_s);
        QVERIFY2(!path.isEmpty(), "KRunner desktop file not found through XDG_DATA_DIRS");
        KConfig file(path, KConfig::SimpleConfig);
        const KConfigGroup g = file.group(u"Desktop Entry"_s);
        QCOMPARE(g.readEntry("Type", QString()), u"Service"_s);
        QCOMPARE(g.readEntry("Name", QString()), u"Super Launchbox"_s);
        QVERIFY(!g.readEntry("Comment", QString()).isEmpty());
        QCOMPARE(g.readEntry("X-Plasma-API", QString()), u"DBus2"_s);
        QCOMPARE(g.readEntry("X-Plasma-DBusRunner-Service", QString()), u"io.github.cir0cuit.superlaunchbox.runner*"_s);
        QCOMPARE(g.readEntry("X-Plasma-DBusRunner-Path", QString()), KRunnerService::objectPath());
        QCOMPARE(g.readEntry("X-Plasma-Request-Actions-Once", false), true);
        QCOMPARE(g.readEntry("X-Plasma-Runner-Min-Letter-Count", 0), 2);
        QCOMPARE(g.readEntry("X-KDE-PluginInfo-Name", QString()), kComponentName);
        QVERIFY(KRunnerService::serviceName().startsWith(u"io.github.cir0cuit.superlaunchbox.runner"_s));
    }

    void names()
    {
        QCOMPARE(KRunnerService::serviceName(), u"io.github.cir0cuit.superlaunchbox.runner.pid%1"_s.arg(QCoreApplication::applicationPid()));
        QCOMPARE(KRunnerService::objectPath(), u"/runner"_s);
    }

    // The constructor does not touch the bus; the first instance registers, the last
    // one going releases the name and unexports the object.
    void registration()
    {
        KRunnerService svc;
        QVERIFY(!svc.registered());
        QTest::qWait(20);
        QVERIFY(!nameHasOwner(KRunnerService::serviceName()));

        LaunchboxInstance a, b;
        QSignalSpy changed(&svc, &KRunnerService::registeredChanged);
        svc.addInstance(&a);
        svc.addInstance(&a); // idempotent
        svc.addInstance(&b);
        QTRY_VERIFY(svc.registered());
        QCOMPARE(changed.count(), 1);
        QVERIFY(nameHasOwner(KRunnerService::serviceName()));

        svc.removeInstance(&a);
        QVERIFY(svc.registered());
        svc.removeInstance(&b);
        QVERIFY(!svc.registered());
        QCOMPARE(changed.count(), 2);
        QTRY_VERIFY(!nameHasOwner(KRunnerService::serviceName()));
    }

    // A destroyed instance counts as removed.
    void destroyedInstance()
    {
        KRunnerService svc;
        auto a = std::make_unique<LaunchboxInstance>();
        svc.addInstance(a.get());
        QTRY_VERIFY(svc.registered());
        a.reset();
        QVERIFY(!svc.registered());
        QTRY_VERIFY(!nameHasOwner(KRunnerService::serviceName()));
    }

    // Config, Actions and Match with the krunner1 signatures over the bus.
    void configActionsMatchSignatures()
    {
        KRunnerService svc;
        LaunchboxInstance a;
        svc.addInstance(&a);
        QTRY_VERIFY(svc.registered());

        const QDBusMessage config = call(u"Config"_s);
        QCOMPARE(config.type(), QDBusMessage::ReplyMessage);
        QCOMPARE(config.signature(), u"a{sv}"_s);
        const QVariantMap map = qdbus_cast<QVariantMap>(config.arguments().value(0));
        QCOMPARE(map.value(u"MinLetterCount"_s).toInt(), 2);

        const QDBusMessage actions = call(u"Actions"_s);
        QCOMPARE(actions.type(), QDBusMessage::ReplyMessage);
        QCOMPARE(actions.signature(), u"a(sss)"_s);
        const RemoteActions list = qdbus_cast<RemoteActions>(actions.arguments().value(0).value<QDBusArgument>());
        QStringList ids;
        for (const RemoteAction &act : list) {
            ids.append(act.id);
            QVERIFY(!act.text.isEmpty());
        }
        QCOMPARE(ids, (QStringList{u"terminal"_s, u"root"_s, u"folder"_s, u"log"_s}));
        QCOMPARE(list.at(0).iconName, u"utilities-terminal"_s);
        QCOMPARE(list.at(1).iconName, u"dialog-password"_s);
        QCOMPARE(list.at(2).iconName, u"document-open-folder"_s);
        QCOMPARE(list.at(3).iconName, u"view-list-text"_s);

        const QDBusMessage match = call(u"Match"_s, {u"x"_s});
        QCOMPARE(match.type(), QDBusMessage::ReplyMessage);
        QCOMPARE(match.signature(), u"a(sssida{sv})"_s);
        QVERIFY(matchesOf(match).isEmpty()); // fewer than 2 letters

        // An instance that is not ready serves nothing.
        QVERIFY(matchesOf(call(u"Match"_s, {u"anything"_s})).isEmpty());
        QVERIFY(svc.matchesFor(u"anything"_s).isEmpty());

        QCOMPARE(call(u"Teardown"_s).type(), QDBusMessage::ReplyMessage);
        QCOMPARE(call(u"SetActivationToken"_s, {u"tok"_s}).type(), QDBusMessage::ReplyMessage);

        // krunnerrc is never written by the module.
        QVERIFY(!QFileInfo::exists(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + u"/krunnerrc"_s));
    }

    // A failed RequestName (the name is taken) is retried once, 30 s (scaled) later.
    void retryOnce()
    {
        const QString blocker = u"slb-krunner-blocker"_s;
        QDBusConnection other = QDBusConnection::connectToBus(QDBusConnection::SessionBus, blocker);
        QVERIFY(other.registerService(KRunnerService::serviceName()));
        KRunnerService svc;
        LaunchboxInstance a;
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"KRunner: cannot own"_s));
        svc.addInstance(&a);
        QTest::qWait(50);
        QVERIFY(!svc.registered());
        QVERIFY(other.unregisterService(KRunnerService::serviceName()));
        QTRY_VERIFY(svc.registered()); // the retry after the scaled 30 s
        QDBusConnection::disconnectFromBus(blocker);
        svc.removeInstance(&a);
        QTRY_VERIFY(!nameHasOwner(KRunnerService::serviceName()));
    }

    // Run ignores ids it never returned.
    void runRejectsUnknownIds()
    {
        KRunnerService svc;
        LaunchboxInstance a;
        QSignalSpy launch(&a, &LaunchboxInstance::launchRequested);
        QSignalSpy log(&a, &LaunchboxInstance::showLogRequested);
        svc.addInstance(&a);
        QTRY_VERIFY(svc.registered());
        QCOMPARE(call(u"Run"_s, {u"abcd1234/0123456789ab"_s, QString()}).type(), QDBusMessage::ReplyMessage);
        QCOMPARE(call(u"Run"_s, {u"abcd1234/0123456789ab"_s, u"log"_s}).type(), QDBusMessage::ReplyMessage);
        QCOMPARE(call(u"Run"_s, {u"../../etc"_s, u"root"_s}).type(), QDBusMessage::ReplyMessage);
        svc.Run(u"abcd1234/0123456789ab"_s, QString());
        QTest::qWait(20);
        QCOMPARE(launch.count(), 0);
        QCOMPARE(log.count(), 0);
    }

    // With real items: matches, actions, icon-data, Run, activation token.
    void matchAndRun()
    {
        Test::TempTree tree;
        const QString dir = tree.mkdir(u"tools"_s);
        const QString script = tree.write(u"tools/hello-world.sh"_s, Test::script("#!/bin/sh"), 0755);
        QImage icon(64, 64, QImage::Format_ARGB32);
        icon.fill(Qt::red);
        const QString png = tree.path(u"hello.png"_s);
        QVERIFY(icon.save(png));
        tree.write(u"tools/hello.desktop"_s,
                   Test::desktopFile({{u"Type"_s, u"Application"_s}, {u"Name"_s, u"Hello Desktop"_s}, {u"Exec"_s, u"/bin/true"_s}, {u"Icon"_s, png}}),
                   0755);

        KRunnerService svc;
        KRunnerService::setSharedForTesting(&svc);
        LaunchboxInstance inst;
        inst.classBegin();
        inst.setAppletId(3);
        inst.setInstanceToken(u"kr000001"_s);
        inst.setTitle(u"Desk"_s);
        inst.setKrunnerEnabled(true);
        const QJsonArray folders{QJsonObject{{u"id"_s, u"0000abcd"_s}, {u"path"_s, dir}, {u"enabled"_s, true}, {u"depth"_s, 0}}};
        inst.setCfgFolders(QString::fromUtf8(QJsonDocument(folders).toJson(QJsonDocument::Compact)));
        inst.componentComplete();
        QTRY_VERIFY_WITH_TIMEOUT(inst.ready(), 10000);
        QTRY_VERIFY_WITH_TIMEOUT(inst.model()->rowCount() >= 2, 10000);
        QTRY_VERIFY(svc.registered());

        const RemoteMatches matches = matchesOf(call(u"Match"_s, {u"hello"_s}));
        QCOMPARE(matches.size(), 2);
        const RemoteMatch *sh = findText(matches, inst.model()->displayName(script));
        QVERIFY(sh);
        QCOMPARE(sh->id, u"kr000001/"_s + inst.model()->info(script)->itemId);
        QVERIFY(sh->relevance >= 0.4 && sh->relevance <= 1.05);
        QVERIFY(sh->categoryRelevance == 70 || sh->categoryRelevance == 50);
        QCOMPARE(sh->properties.value(u"category"_s).toString(), u"Super Launchbox"_s);
        const QString subtext = sh->properties.value(u"subtext"_s).toString();
        // The path with the home directory shown as "~" (the scratch tree lies outside the test home).
        const QString home = QDir::homePath() + u'/';
        const QString expected = script.startsWith(home) ? u"~/"_s + script.mid(home.size()) : script;
        QVERIFY2(subtext == expected, qPrintable(subtext));
        QCOMPARE(qdbus_cast<QStringList>(sh->properties.value(u"urls"_s)), QStringList{QUrl::fromLocalFile(script).toString()});
        const QStringList actions = qdbus_cast<QStringList>(sh->properties.value(u"actions"_s));
        QVERIFY(actions.contains(u"folder"_s));
        QVERIFY(!actions.contains(u"log"_s)); // never run

        const RemoteMatch *desktop = findText(matches, u"Hello Desktop"_s);
        QVERIFY(desktop);
        QCOMPARE(desktop->iconName, QString());
        const RemoteImage image = qdbus_cast<RemoteImage>(desktop->properties.value(u"icon-data"_s).value<QDBusArgument>());
        QCOMPARE(image.width, 48);
        QCOMPARE(image.height, 48);
        QCOMPARE(image.rowStride, 48 * 4);
        QVERIFY(image.hasAlpha);
        QCOMPARE(image.bitsPerSample, 8);
        QCOMPARE(image.channels, 4);
        QCOMPARE(image.data.size(), 48 * 48 * 4);

        QSignalSpy launch(&inst, &LaunchboxInstance::launchRequested);
        QSignalSpy log(&inst, &LaunchboxInstance::showLogRequested);
        call(u"Run"_s, {sh->id, QString()});
        QTRY_COMPARE(launch.count(), 1);
        QCOMPARE(launch.at(0).at(0).toString(), script);
        QVariantMap options = launch.at(0).at(1).toMap();
        QCOMPARE(options.value(u"source"_s).toString(), u"krunner"_s);
        QVERIFY(options.value(u"activationToken"_s).toString().isEmpty());

        // The activation token goes to the next Run only.
        call(u"SetActivationToken"_s, {u"xdg-token-1"_s});
        call(u"Run"_s, {sh->id, u"terminal"_s});
        QTRY_COMPARE(launch.count(), 2);
        options = launch.at(1).at(1).toMap();
        QCOMPARE(options.value(u"activationToken"_s).toString(), u"xdg-token-1"_s);
        QCOMPARE(options.value(u"adhoc"_s).toMap().value(u"runMode"_s).toString(), u"terminal"_s);
        call(u"Run"_s, {sh->id, u"root"_s});
        QTRY_COMPARE(launch.count(), 3);
        options = launch.at(2).at(1).toMap();
        QVERIFY(options.value(u"activationToken"_s).toString().isEmpty());
        QCOMPARE(options.value(u"adhoc"_s).toMap().value(u"runAsRoot"_s).toBool(), true);

        call(u"Run"_s, {sh->id, u"log"_s});
        QTRY_COMPARE(log.count(), 1);
        QCOMPARE(log.at(0).at(0).toString(), script);

        // The remembered ids survive Teardown; unknown ids stay rejected.
        call(u"Teardown"_s);
        call(u"Run"_s, {sh->id, QString()});
        QTRY_COMPARE(launch.count(), 4);
        call(u"Run"_s, {u"kr000001/ffffffffffff"_s, QString()});
        QTest::qWait(30);
        QCOMPARE(launch.count(), 4);

        // An instance with krunnerEnabled off is not served.
        inst.setKrunnerEnabled(false);
        QVERIFY(svc.matchesFor(u"hello"_s).isEmpty());
        KRunnerService::setSharedForTesting(nullptr);
    }
};

QTEST_GUILESS_MAIN(TestKRunnerService)
#include "tst_krunnerservice.moc"
