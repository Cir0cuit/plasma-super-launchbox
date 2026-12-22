// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tests of the configuration schema migration: ConfigMigration::migrate (steps from every older
// version, idempotence, log lines, unknown and newer versions left untouched) and the rules
// ItemStore::loadConfig applies around it: a new widget, version-0 data, a corrupt entry, a config
// from a newer version (read-only until acceptNewerConfig) and the order of the writes
// (schemaVersion last).

#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QObject>
#include <QSignalSpy>
#include <QTest>

#include "configmigration.h"
#include "fixtures.h"
#include "itemstore.h"
#include "truststore.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
ConfigMigration::Entries sampleEntries()
{
    ConfigMigration::Entries e;
    e.insert(u"runDefaults"_s, QJsonObject{{u"nice"_s, 3}});
    e.insert(u"itemOverrides"_s, QJsonObject{{u"/a"_s, QJsonObject{{u"pinned"_s, true}}}});
    e.insert(u"folders"_s, QJsonArray{QJsonObject{{u"id"_s, u"0011aabb"_s}, {u"path"_s, u"/home/u/bin"_s}}});
    return e;
}

/// Records configWriteRequested and schemaVersionWriteRequested in one ordered list.
struct WriteLog {
    QStringList order;
    QHash<QString, QString> values;
    void attach(ItemStore &store)
    {
        QObject::connect(&store, &ItemStore::configWriteRequested, &store, [this](const QString &key, const QString &json) {
            order.append(key);
            values.insert(key, json);
        });
        QObject::connect(&store, &ItemStore::schemaVersionWriteRequested, &store, [this](int v) {
            order.append(u"schemaVersion=%1"_s.arg(v));
        });
    }
};

bool anyStartsWith(const QStringList &list, const QString &prefix)
{
    return std::any_of(list.cbegin(), list.cend(), [&prefix](const QString &s) {
        return s.startsWith(prefix);
    });
}

QStringList backups(const QString &stateDir)
{
    return QDir(stateDir + u"/config-backup"_s).entryList(QDir::Files, QDir::Name);
}
}

class TestConfigMigration : public QObject
{
    Q_OBJECT

private:
    Paths m_paths;
    int m_counter = 0;

    QString freshToken()
    {
        const QString token = u"cfgmig%1"_s.arg(++m_counter, 2, 10, QLatin1Char('0'));
        QDir(m_paths.stateDir(token)).removeRecursively(); // fresh also under ctest --repeat
        return token;
    }

private Q_SLOTS:
    void initTestCase()
    {
        m_paths = scratchPaths();
    }

    void currentVersionIsANoOp()
    {
        ConfigMigration::Entries e = sampleEntries();
        const ConfigMigration::Entries before = e;
        QStringList log;
        QVERIFY(ConfigMigration::migrate(ConfigMigration::kCurrent, e, &log));
        QCOMPARE(e, before);
        QVERIFY(log.isEmpty());
    }

    void everyOlderVersionMigratesAndIsIdempotent()
    {
        // Every version from 1 up to kCurrent is migrated, and a second run over the result changes
        // nothing (a crash before schemaVersion is written runs the steps again).
        for (int from = 1; from <= ConfigMigration::kCurrent; ++from) {
            ConfigMigration::Entries e = sampleEntries();
            QStringList log;
            QVERIFY(ConfigMigration::migrate(from, e, &log));
            QCOMPARE(log.size(), ConfigMigration::kCurrent - from); // one line per step
            ConfigMigration::Entries again = e;
            QVERIFY(ConfigMigration::migrate(from, again, nullptr));
            QCOMPARE(again, e);
        }
    }

    void unknownOrNewerVersionsAreRefused_data()
    {
        QTest::addColumn<int>("from");
        QTest::newRow("zero") << 0;
        QTest::newRow("negative") << -3;
        QTest::newRow("newer") << ConfigMigration::kCurrent + 1;
        QTest::newRow("much newer") << 99;
    }

    void unknownOrNewerVersionsAreRefused()
    {
        QFETCH(int, from);
        ConfigMigration::Entries e = sampleEntries();
        const ConfigMigration::Entries before = e;
        QStringList log;
        QVERIFY(!ConfigMigration::migrate(from, e, &log));
        QCOMPARE(e, before);
        QCOMPARE(log.size(), 1);
    }

    // ---- ItemStore::loadConfig ------------------------------------------------------------------
    void newWidgetWritesOnlyTheVersion()
    {
        const QString token = freshToken();
        TrustStore trust(m_paths.trustFile(token));
        ItemStore store;
        store.setTrustStore(&trust);
        store.setPaths(m_paths, token); // backups go to Paths::configBackupDir(token)
        WriteLog log;
        log.attach(store);
        store.loadConfig({}, 0);
        QCOMPARE(log.order, (QStringList{u"schemaVersion=%1"_s.arg(ConfigMigration::kCurrent)}));
        QCOMPARE(store.schemaVersion(), ConfigMigration::kCurrent);
        QVERIFY(store.available());
        QVERIFY(!store.readOnly());
        QVERIFY(backups(m_paths.stateDir(token)).isEmpty());
    }

    void versionZeroDataIsBackedUpAndWrittenBack()
    {
        const QString token = freshToken();
        TrustStore trust(m_paths.trustFile(token));
        ItemStore store;
        store.setTrustStore(&trust);
        store.setPaths(m_paths, token); // backups go to Paths::configBackupDir(token)
        WriteLog log;
        log.attach(store);
        const QString runDefaults = uR"({"nice":2,"bogus":1})"_s;
        store.loadConfig({{u"runDefaults"_s, runDefaults}, {u"groups"_s, uR"([{"id":"0011aabb","name":"Net"}])"_s}}, 0);
        QVERIFY(log.order.contains(u"runDefaults"_s));
        QVERIFY(log.order.contains(u"groups"_s));
        QCOMPARE(log.order.last(), u"schemaVersion=%1"_s.arg(ConfigMigration::kCurrent)); // written last
        QCOMPARE(log.values.value(u"runDefaults"_s), uR"({"nice":2})"_s); // sanitized
        const QStringList files = backups(m_paths.stateDir(token));
        QCOMPARE(files.size(), 2);
        QVERIFY(files.at(0).startsWith(u"groups-v0-"_s));
        QVERIFY(files.at(1).startsWith(u"runDefaults-v0-"_s));
        QFile raw(m_paths.stateDir(token) + u"/config-backup/"_s + files.at(1));
        QVERIFY(raw.open(QIODevice::ReadOnly));
        QCOMPARE(QString::fromUtf8(raw.readAll()), runDefaults); // the raw string, unchanged
        QCOMPARE(QFileInfo(raw).permissions() & (QFileDevice::ReadOther | QFileDevice::ReadGroup), QFileDevice::Permissions());
    }

    void currentVersionIsUsedWithoutWrites()
    {
        ItemStore store;
        WriteLog log;
        log.attach(store);
        store.loadConfig({{u"runDefaults"_s, uR"({"nice":2})"_s}}, ConfigMigration::kCurrent);
        QVERIFY(log.order.isEmpty());
        QCOMPARE(store.globalLayer().value(u"nice"_s).toInt(), 2);
    }

    void corruptEntryIsBackedUpAndReset()
    {
        const QString token = freshToken();
        TrustStore trust(m_paths.trustFile(token));
        ItemStore store;
        store.setTrustStore(&trust);
        store.setPaths(m_paths, token); // backups go to Paths::configBackupDir(token)
        WriteLog log;
        log.attach(store);
        store.loadConfig({{u"presets"_s, u"[{not json"_s}, {u"runDefaults"_s, uR"({"nice":1})"_s}}, ConfigMigration::kCurrent);
        QVERIFY(store.errorText().contains(u"presets"_s));
        QCOMPARE(store.presets(), QVariantList());
        QCOMPARE(store.globalLayer().value(u"nice"_s).toInt(), 1); // siblings unaffected
        const QStringList files = backups(m_paths.stateDir(token));
        QCOMPARE(files.size(), 1);
        QVERIFY(files.at(0).startsWith(u"presets-corrupt-"_s));
        QVERIFY(log.order.isEmpty()); // nothing is written over it by loading
        // a later setConfig with an unparsable string is backed up too
        store.setConfig(u"groups"_s, u"{oops"_s);
        QCOMPARE(backups(m_paths.stateDir(token)).size(), 2);
        QVERIFY(store.errorText().contains(u"groups"_s));
    }

    void newerConfigIsReadOnly()
    {
        const QString token = freshToken();
        TrustStore trust(m_paths.trustFile(token));
        ItemStore store;
        store.setTrustStore(&trust);
        store.setPaths(m_paths, token); // backups go to Paths::configBackupDir(token)
        WriteLog log;
        log.attach(store);
        const int newer = ConfigMigration::kCurrent + 1;
        store.loadConfig({{u"runDefaults"_s, uR"({"nice":4,"futureField":true})"_s}, {u"groups"_s, uR"([{"id":"0011aabb","name":"Net"}])"_s}}, newer);
        QVERIFY(store.readOnly());
        QCOMPARE(store.schemaVersion(), newer);
        QCOMPARE(store.globalLayer().value(u"nice"_s).toInt(), 4); // used in memory
        QVERIFY(store.errorText().contains(u"newer version"_s));
        // every mutating call is refused, nothing is written
        store.setOverrideField(u"/home/u/a.sh"_s, u"pinned"_s, true);
        QVERIFY(store.addGroup(u"Other"_s).isEmpty());
        store.setManualOrder(u"all"_s, {u"/home/u/a.sh"_s});
        QVERIFY(log.order.isEmpty());
        QVERIFY(store.overrideObject(u"/home/u/a.sh"_s).isEmpty());
        QVERIFY(store.errorText().contains(u"newer version"_s));

        QSignalSpy readOnly(&store, &ItemStore::readOnlyChanged);
        store.acceptNewerConfig();
        QVERIFY(!store.readOnly());
        QCOMPARE(readOnly.size(), 1);
        QCOMPARE(log.order.last(), u"schemaVersion=%1"_s.arg(ConfigMigration::kCurrent));
        QVERIFY(log.order.contains(u"runDefaults"_s));
        QCOMPARE(log.values.value(u"runDefaults"_s), uR"({"nice":4})"_s); // written in the current schema
        QCOMPARE(store.schemaVersion(), ConfigMigration::kCurrent);
        const QStringList files = backups(m_paths.stateDir(token));
        QVERIFY(anyStartsWith(files, u"runDefaults-v%1-"_s.arg(newer)));
        QVERIFY(anyStartsWith(files, u"groups-v%1-"_s.arg(newer)));
        // and the store is writable again
        QVERIFY(!store.addGroup(u"Other"_s).isEmpty());
    }

    void backupsAreCappedPerEntry()
    {
        const QString token = freshToken();
        TrustStore trust(m_paths.trustFile(token));
        ItemStore store;
        store.setTrustStore(&trust);
        store.setPaths(m_paths, token); // backups go to Paths::configBackupDir(token)
        store.loadConfig({}, ConfigMigration::kCurrent);
        for (int i = 0; i < 8; ++i) {
            store.setConfig(u"chains"_s, u"{broken %1"_s.arg(i));
            QTest::qWait(5);
        }
        const QStringList files = backups(m_paths.stateDir(token));
        QCOMPARE(files.size(), 5);
    }
};

QTEST_GUILESS_MAIN(TestConfigMigration)
#include "tst_configmigration.moc"
