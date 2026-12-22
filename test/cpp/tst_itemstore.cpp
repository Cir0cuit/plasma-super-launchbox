// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tests of ItemStore: every config entry round trip with deterministic compactJson (equal strings
// are no-ops), sanitize drops, every invokable, kept overrides of missing items, root approvals
// revoked with the settings, forgetItems, the sidecar modes off / read / sync (routing of travelling
// fields, unknown keys kept, field-level writes, a failed write kept locally, two stores syncing one
// folder, re-reads after a scan and after an in-place edit, our own write never hidden by a racing
// read), import and export filters, a sidecar can never grant root, and import / sidecar reads /
// presets never approve root.

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLockFile>
#include <QObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>
#include <QThread>

#include <cstdio>

#include <sys/stat.h>

#include "apicheck.h"
#include "configmigration.h"
#include "fixtures.h"
#include "itemstore.h"
#include "jsonutil.h"
#include "sidecar.h"
#include "slbglobal.h"
#include "truststore.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
QJsonObject readSidecarFile(const QString &root)
{
    QFile f(root + u"/.launchbox.json"_s);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QJsonDocument::fromJson(f.readAll()).object();
}

QJsonObject sidecarItems(const QString &root)
{
    return readSidecarFile(root).value(u"items"_s).toObject();
}

QByteArray sidecarDoc(const QJsonObject &items, const QJsonObject &extra = {})
{
    QJsonObject doc{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 1}, {u"items"_s, items}};
    for (auto it = extra.constBegin(); it != extra.constEnd(); ++it) {
        doc.insert(it.key(), it.value());
    }
    return QJsonDocument(doc).toJson();
}

QString folderJson(const QString &id, const QString &path, const QString &mode)
{
    const QJsonArray folders{QJsonObject{{u"id"_s, id}, {u"path"_s, path}, {u"sidecar"_s, mode}}};
    return QString::fromUtf8(QJsonDocument(folders).toJson(QJsonDocument::Compact));
}

/// Last value written for each key, and the order.
struct Writes {
    QHash<QString, QString> last;
    QStringList keys;
    void attach(ItemStore &s)
    {
        QObject::connect(&s, &ItemStore::configWriteRequested, &s, [this](const QString &k, const QString &v) {
            keys.append(k);
            last.insert(k, v);
        });
    }
};
}

class TestItemStore : public QObject
{
    Q_OBJECT

private:
    Paths m_paths;
    int m_counter = 0;

    QString freshTrustFile()
    {
        const QString file = m_paths.trustFile(u"store%1"_s.arg(++m_counter, 3, 10, QLatin1Char('0')));
        QDir(QFileInfo(file).absolutePath()).removeRecursively(); // fresh also under ctest --repeat
        QFile::remove(QFileInfo(file).absolutePath()); // a symlink left by an earlier run
        return file;
    }

    /// One folder `root` (id "3f9a01c2") with items a.sh, sub/b.sh and c.sh, in the given sidecar mode.
    struct Fixture {
        TempTree tree;
        QString root;
        QList<ItemInfo> items;
        std::unique_ptr<TrustStore> trust;
        std::unique_ptr<ItemStore> store;
    };

    std::unique_ptr<Fixture> folderFixture(const QString &mode, const QByteArray &sidecar = {}, const QString &trustFile = {})
    {
        auto f = std::make_unique<Fixture>();
        f->root = f->tree.mkdir(u"tools"_s);
        f->tree.mkdir(u"tools/sub"_s);
        for (const QString &rel : {u"a.sh"_s, u"sub/b.sh"_s, u"c.sh"_s}) {
            const QString path = f->tree.write(u"tools/"_s + rel, script("#!/bin/sh"), 0755);
            ItemInfo info = item(path, Kind::Shell);
            info.folderId = u"3f9a01c2"_s;
            info.relPath = rel;
            f->items.append(info);
        }
        if (!sidecar.isEmpty()) {
            f->tree.write(u"tools/.launchbox.json"_s, sidecar, 0644);
        }
        f->trust = std::make_unique<TrustStore>(trustFile.isEmpty() ? freshTrustFile() : trustFile);
        f->store = std::make_unique<ItemStore>();
        f->store->setTrustStore(f->trust.get());
        f->store->loadConfig({{u"folders"_s, folderJson(u"3f9a01c2"_s, f->root, mode)}}, ConfigMigration::kCurrent);
        f->store->setScannedItems(&f->items);
        return f;
    }

    static QString stateOf(const ItemStore &s, const QString &folderId = u"3f9a01c2"_s)
    {
        return s.sidecarStatus().value(folderId).toMap().value(u"state"_s).toString();
    }

private Q_SLOTS:
    void initTestCase()
    {
        m_paths = scratchPaths();
        qputenv("SLB_TEST_TIME_SCALE", "0.2"); // the 500 ms sync debounce and the lock timeouts
    }

    // ---- entries ------------------------------------------------------------------------------
    void roundTrip_data()
    {
        QTest::addColumn<QString>("key");
        QTest::addColumn<QString>("json");
        QTest::newRow("folders") << "folders"
                                 << R"([{"depth":1,"enabled":true,"exclude":[],"followSymlinks":true,"id":"3f9a01c2","include":["*.sh","tools/run-*.py"],"kinds":["shell","script"],"label":"My tools","path":"/home/u/bin","showHidden":false,"sidecar":"read"}])";
        QTest::newRow("extraFiles") << "extraFiles" << R"(["/home/u/a.sh","/opt/b"])";
        QTest::newRow("fileKinds") << "fileKinds" << R"({"extensions":{"py":{"program":"/usr/bin/python3.13"}},"kinds":{"exe":false},"shNoShebang":"sh"})";
        QTest::newRow("runDefaults") << "runDefaults" << R"({"env":{"A":"1","B":null},"nice":3,"runMode":"terminal"})";
        QTest::newRow("presets") << "presets" << R"([{"icon":"input-gaming","id":"9f8e7d6c","name":"Games","settings":{"nice":5,"runner":"proton"}}])";
        QTest::newRow("itemOverrides") << "itemOverrides"
                                       << R"({"/home/u/bin/backup.sh":{"groups":["a1b2c3d4"],"name":"Backup","pinned":true,"runAtLogin":{"delaySec":10,"enabled":true,"restart":"on-failure","restartSec":5},"settings":{"args":["--full"],"env":{"LANG":null}},"shortcut":"Meta+Alt+B"},"chain:5be0c1aa":{"pinned":true,"settings":{"notify":"always"}}})";
        QTest::newRow("groups") << "groups" << R"([{"icon":"network-wired","id":"a1b2c3d4","name":"Network"}])";
        QTest::newRow("chains") << "chains"
                                << R"([{"icon":"","id":"5be0c1aa","mode":"sequential","name":"Morning","steps":[{"key":"/home/u/bin/vpn.sh"},{"args":["--fast"],"key":"/home/u/bin/sync.sh"}],"stopOnFailure":true,"window":"background"}])";
        QTest::newRow("manualOrder") << "manualOrder" << R"({"all":["/home/u/bin/b.sh","chain:5be0c1aa"],"group:a1b2c3d4":["/home/u/bin/vpn.sh"]})";
    }

    void roundTrip()
    {
        QFETCH(QString, key);
        QFETCH(QString, json);
        ItemStore store;
        store.loadConfig({}, ConfigMigration::kCurrent);
        QSignalSpy any(&store, &ItemStore::configWriteRequested);
        store.setConfig(key, json);
        QCOMPARE(store.configString(key), json); // deterministic canonical form
        QVERIFY(any.isEmpty()); // reading never writes
        // equal strings are no-ops: no change signal at all
        QSignalSpy folders(&store, &ItemStore::foldersChanged);
        QSignalSpy overrides(&store, &ItemStore::overridesChanged);
        QSignalSpy presets(&store, &ItemStore::presetsChanged);
        store.setConfig(key, json);
        store.setConfig(key, store.configString(key));
        QVERIFY(folders.isEmpty() && overrides.isEmpty() && presets.isEmpty());
        // an empty string is the entry's default
        store.setConfig(key, QString());
        QVERIFY(store.configString(key) == u"[]"_s || store.configString(key) == u"{}"_s);
    }

    void loadAndAccessors()
    {
        ItemStore store;
        QSignalSpy available(&store, &ItemStore::availableChanged);
        store.loadConfig({{u"folders"_s, uR"([{"id":"3f9a01c2","path":"/home/u/bin/","depth":2,"kinds":["shell","bogus"]}])"_s},
                          {u"chains"_s, uR"([{"id":"5be0c1aa","name":"M","steps":[{"key":"/a"},{"key":"chain:00000000"}],"mode":"parallel","window":"terminal"}])"_s},
                          {u"extraFiles"_s, uR"(["/x","relative","/x"])"_s}},
                         1);
        QVERIFY(store.available());
        QCOMPARE(available.size(), 1);
        const QList<FolderDef> defs = store.folderDefs();
        QCOMPARE(defs.size(), 1);
        QCOMPARE(defs.at(0).path, u"/home/u/bin"_s);
        QCOMPARE(defs.at(0).depth, 2);
        QCOMPARE(defs.at(0).kinds, std::optional<QStringList>(QStringList{u"shell"_s}));
        QCOMPARE(defs.at(0).sidecar, u"off"_s);
        QVERIFY(defs.at(0).followSymlinks);
        const QList<ChainDef> chains = store.chainDefs();
        QCOMPARE(chains.size(), 1);
        QCOMPARE(chains.at(0).steps.size(), 1); // chain steps are never chains
        QCOMPARE(chains.at(0).window, u"background"_s); // terminal + parallel is read as background
        QCOMPARE(store.extraFiles(), QStringList{u"/x"_s});
        QCOMPARE(store.folders().size(), 1);
        QCOMPARE(store.kindConfig().enabledKinds.size(), 8);
    }

    void sanitizeDrops()
    {
        ItemStore store;
        store.loadConfig({}, ConfigMigration::kCurrent);
        store.setConfig(u"itemOverrides"_s,
                        uR"({"relative/key":{"pinned":true},
                             "/a":{"name":"","icon":"x","hidden":"yes","bogus":1,"settings":{"nice":99,"runner":"wine"},"runAtLogin":{"delaySec":601,"enabled":true}},
                             "chain:5be0c1aa":{"name":"Chain","icon":"x","pinned":true,"settings":{"nice":3,"notify":"always","runMode":"terminal"}},
                             "/empty":{"bogus":true}})"_s);
        QCOMPARE(store.overrideKeys(), (QStringList{u"/a"_s, u"chain:5be0c1aa"_s}));
        QCOMPARE(store.overrideObject(u"/a"_s),
                 (QJsonObject{{u"icon"_s, u"x"_s}, {u"settings"_s, QJsonObject{{u"runner"_s, u"wine"_s}}}, {u"runAtLogin"_s, QJsonObject{{u"enabled"_s, true}}}}));
        // chains: only hidden, pinned, groups, shortcut, runAtLogin and the terminal, stop,
        // single-instance, confirmation and notification settings
        QCOMPARE(store.overrideObject(u"chain:5be0c1aa"_s), (QJsonObject{{u"pinned"_s, true}, {u"settings"_s, QJsonObject{{u"notify"_s, u"always"_s}}}}));
        // presets never hold root
        store.setConfig(u"presets"_s, uR"([{"id":"9f8e7d6c","name":"P","settings":{"runAsRoot":true,"rootDisplay":true,"nice":2}},{"id":"bad","name":"X"}])"_s);
        QCOMPARE(store.presets().size(), 1);
        QCOMPARE(store.presets().at(0).toMap().value(u"settings"_s).toMap(), (QVariantMap{{u"nice"_s, 2}}));
        // global layer
        store.setConfig(u"runDefaults"_s, uR"({"runAsRoot":true,"args":["x"],"nice":1})"_s);
        QCOMPARE(store.globalLayer(), (QJsonObject{{u"nice"_s, 1}}));
        // fileKinds is kept sparse: a built-in value is not stored
        store.setConfig(u"fileKinds"_s, uR"({"kinds":{"elf":true,"exe":false},"extensions":{"py":{"program":"python3","mode":"terminal"}},"showSharedLibs":false})"_s);
        QCOMPARE(store.configString(u"fileKinds"_s), uR"({"extensions":{"py":{"mode":"terminal"}},"kinds":{"exe":false}})"_s);
        // limits: at most 64 folders
        QJsonArray many;
        for (int i = 0; i < 70; ++i) {
            many.append(QJsonObject{{u"id"_s, u"%1"_s.arg(i, 8, 16, QLatin1Char('0'))}, {u"path"_s, u"/f%1"_s.arg(i)}});
        }
        store.setConfig(u"folders"_s, QString::fromUtf8(QJsonDocument(many).toJson(QJsonDocument::Compact)));
        QCOMPARE(store.folderDefs().size(), 64);
    }

    // ---- invokables ---------------------------------------------------------------------------
    void overrideEditing()
    {
        ItemStore store;
        Writes w;
        w.attach(store);
        store.loadConfig({}, ConfigMigration::kCurrent);
        QSignalSpy changed(&store, &ItemStore::overridesChanged);
        store.setOverrideField(u"/a.sh"_s, u"name"_s, u"Alpha"_s);
        QCOMPARE(w.last.value(u"itemOverrides"_s), uR"({"/a.sh":{"name":"Alpha"}})"_s);
        QCOMPARE(changed.last().at(0).toStringList(), QStringList{u"/a.sh"_s});
        store.setOverrideField(u"/a.sh"_s, u"settings.args"_s, QStringList{u"-v"_s});
        store.setOverrideField(u"/a.sh"_s, u"settings.env.LANG"_s, QVariant::fromValue(nullptr)); // null = unset this variable
        store.setOverrideField(u"/a.sh"_s, u"settings.env.FOO"_s, u"bar"_s);
        QCOMPARE(store.itemLayer(u"/a.sh"_s),
                 (QJsonObject{{u"args"_s, QJsonArray{u"-v"_s}}, {u"env"_s, QJsonObject{{u"FOO"_s, u"bar"_s}, {u"LANG"_s, QJsonValue::Null}}}}));
        store.setOverrideField(u"/a.sh"_s, u"settings.env.FOO"_s, QVariant()); // undefined removes it from the layer
        QCOMPARE(store.itemLayer(u"/a.sh"_s).value(u"env"_s).toObject().keys(), QStringList{u"LANG"_s});
        // an invalid value is refused, not stored
        store.setOverrideField(u"/a.sh"_s, u"settings.nice"_s, 42);
        QVERIFY(!store.errorText().isEmpty());
        QVERIFY(!store.itemLayer(u"/a.sh"_s).contains(u"nice"_s));
        store.setOverrideField(u"/a.sh"_s, u"settings.nice"_s, 5);
        QVERIFY(store.errorText().isEmpty());
        // null/undefined removes a field; an override that becomes {} is deleted
        store.setOverrideField(u"/a.sh"_s, u"name"_s, QVariant::fromValue(nullptr));
        store.setOverride(u"/a.sh"_s, {});
        QVERIFY(store.overrideKeys().isEmpty());
        QCOMPARE(w.last.value(u"itemOverrides"_s), u"{}"_s);
        // setOverride replaces as a whole (sanitized)
        store.setOverride(u"/b.sh"_s, {{u"pinned"_s, true}, {u"bogus"_s, 1}, {u"settings"_s, QVariantMap{{u"runMode"_s, u"detached"_s}}}});
        QCOMPARE(store.override(u"/b.sh"_s), (QVariantMap{{u"pinned"_s, true}, {u"settings"_s, QVariantMap{{u"runMode"_s, u"detached"_s}}}}));
        // overrides of keys no scan knows are kept
        QVERIFY(store.overrideKeys().contains(u"/b.sh"_s));
    }

    void pinnedHiddenGroups()
    {
        ItemStore store;
        Writes w;
        w.attach(store);
        store.loadConfig({}, ConfigMigration::kCurrent);
        store.setPinned({u"/a"_s, u"/b"_s}, true);
        store.setHidden({u"/b"_s}, true);
        QCOMPARE(store.overrideObject(u"/a"_s), (QJsonObject{{u"pinned"_s, true}}));
        store.setPinned({u"/a"_s}, false); // sparse: false is the default and no sidecar sets it
        QVERIFY(!store.overrideKeys().contains(u"/a"_s));
        const QString g1 = store.addGroup(u"Network"_s, u"network-wired"_s);
        const QString g2 = store.addGroup(u"Games"_s);
        QVERIFY(QRegularExpression(u"^[0-9a-f]{8}$"_s).match(g1).hasMatch());
        QVERIFY(store.addGroup(u"network"_s).isEmpty()); // names are unique, case-insensitive
        QVERIFY(!store.errorText().isEmpty());
        store.setGroupMembership({u"/a"_s, u"/b"_s}, g1, true);
        store.setItemGroups(u"/c"_s, {g2, g2, u"deadbeef"_s});
        QCOMPARE(store.overrideObject(u"/c"_s).value(u"groups"_s).toArray(), QJsonArray{g2});
        store.setManualOrder(u"group:"_s + g1, {u"/b"_s, u"/a"_s, u"/b"_s});
        QCOMPARE(store.manualOrder(u"group:"_s + g1), (QStringList{u"/b"_s, u"/a"_s}));
        store.renameGroup(g2, u"Play"_s, u"input-gaming"_s);
        QCOMPARE(store.groups().at(1).toMap().value(u"name"_s).toString(), u"Play"_s);
        store.moveGroup(1, 0);
        QCOMPARE(store.groups().at(0).toMap().value(u"id"_s).toString(), g2);
        store.removeGroup(g1); // memberships and the group's manual order go too
        QVERIFY(!store.overrideObject(u"/a"_s).contains(u"groups"_s));
        QVERIFY(store.manualOrder(u"group:"_s + g1).isEmpty());
        QVERIFY(w.keys.contains(u"groups"_s) && w.keys.contains(u"manualOrder"_s));
        // a group id that no longer exists is ignored on read and removed on the next write
        store.setConfig(u"itemOverrides"_s, uR"({"/z":{"groups":["0000dead"],"pinned":true}})"_s);
        QVERIFY(!store.overrideObject(u"/z"_s).contains(u"groups"_s));
        store.setHidden({u"/z"_s}, true);
        QVERIFY(!w.last.value(u"itemOverrides"_s).contains(u"0000dead"_s));
    }

    void pinnedHiddenManyItems()
    {
        // One write and one overridesChanged for a selection, and a refusal is not hidden by the
        // items after it.
        QJsonObject many;
        for (int i = 0; i < 4999; ++i) {
            many.insert(u"/i%1"_s.arg(i), QJsonObject{{u"pinned"_s, true}});
        }
        ItemStore store;
        store.loadConfig({{u"itemOverrides"_s, QString::fromUtf8(QJsonDocument(many).toJson(QJsonDocument::Compact))}}, ConfigMigration::kCurrent);
        Writes w;
        w.attach(store);
        QSignalSpy changed(&store, &ItemStore::overridesChanged);
        store.setHidden({u"/i1"_s, u"/i2"_s, u"/i3"_s}, true);
        QCOMPARE(w.keys, QStringList{u"itemOverrides"_s});
        QCOMPARE(changed.size(), 1);
        QCOMPARE(changed.at(0).at(0).toStringList(), (QStringList{u"/i1"_s, u"/i2"_s, u"/i3"_s}));
        QCOMPARE(store.overrideObject(u"/i2"_s), (QJsonObject{{u"hidden"_s, true}, {u"pinned"_s, true}}));
        store.setHidden({u"/new1"_s, u"/new2"_s, u"/i4"_s}, true); // the limit is 5000 items
        QVERIFY(store.overrideKeys().contains(u"/new1"_s));
        QVERIFY(!store.overrideKeys().contains(u"/new2"_s));
        QCOMPARE(store.overrideObject(u"/i4"_s).value(u"hidden"_s).toBool(), true);
        QVERIFY(store.errorText().contains(u"5000"_s));
        w.keys.clear();
        store.setHidden({u"/i1"_s, u"/new1"_s}, false);
        QVERIFY(store.errorText().isEmpty());
        QCOMPARE(w.keys, QStringList{u"itemOverrides"_s});
        QVERIFY(!store.overrideKeys().contains(u"/new1"_s));
        QCOMPARE(store.overrideObject(u"/i1"_s), (QJsonObject{{u"pinned"_s, true}}));
    }

    void removedFolderTakesItsOrderAlong()
    {
        ItemStore store;
        const auto folders = [](bool enabled, bool both) {
            QJsonArray list{QJsonObject{{u"id"_s, u"0000000a"_s}, {u"path"_s, u"/x/a"_s}, {u"enabled"_s, enabled}}};
            if (both) {
                list.append(QJsonObject{{u"id"_s, u"0000000b"_s}, {u"path"_s, u"/x/b"_s}});
            }
            return QString::fromUtf8(QJsonDocument(list).toJson(QJsonDocument::Compact));
        };
        store.loadConfig({{u"folders"_s, folders(true, true)},
                          {u"manualOrder"_s, uR"({"all":["/x/b/1","/x/a/1"],"folder:0000000a":["/x/a/1"],"folder:0000000b":["/x/b/1"]})"_s}},
                         ConfigMigration::kCurrent);
        Writes w;
        w.attach(store);
        store.setConfig(u"folders"_s, folders(false, true)); // only disabled: the order stays
        QCOMPARE(store.manualOrder(u"folder:0000000a"_s), QStringList{u"/x/a/1"_s});
        QVERIFY(w.keys.isEmpty());
        store.setConfig(u"folders"_s, folders(false, false));
        QVERIFY(store.manualOrder(u"folder:0000000b"_s).isEmpty());
        QVERIFY(!w.last.value(u"manualOrder"_s).contains(u"folder:0000000b"_s));
        QCOMPARE(w.keys, QStringList{u"manualOrder"_s});
        QCOMPARE(store.manualOrder(u"folder:0000000a"_s), QStringList{u"/x/a/1"_s});
        QCOMPARE(store.manualOrder(u"all"_s).size(), 2);
        // An unreadable entry resets the folders, but says nothing about their orders.
        store.setConfig(u"folders"_s, u"[broken"_s);
        QCOMPARE(store.manualOrder(u"folder:0000000a"_s), QStringList{u"/x/a/1"_s});
    }

    void presets()
    {
        ItemStore store;
        Writes w;
        w.attach(store);
        store.loadConfig({}, ConfigMigration::kCurrent);
        const QString p = store.addPreset(u"Games"_s, u"input-gaming"_s, {{u"nice"_s, 5}, {u"runAsRoot"_s, true}});
        const QString p2 = store.addPreset(u"games"_s, QString(), {});
        QCOMPARE(store.presets().at(1).toMap().value(u"name"_s).toString(), u"games (2)"_s);
        QCOMPARE(store.presets().at(0).toMap().value(u"settings"_s).toMap(), (QVariantMap{{u"nice"_s, 5}}));
        store.applyPreset({u"/a"_s, u"/b"_s, u"chain:5be0c1aa"_s}, p);
        QCOMPARE(store.overrideObject(u"/a"_s), (QJsonObject{{u"preset"_s, p}})); // only the link, no values
        QVERIFY(!store.overrideKeys().contains(u"chain:5be0c1aa"_s));
        QCOMPARE(store.presetLayer(u"/a"_s), (QJsonObject{{u"nice"_s, 5}}));
        store.updatePreset(p, u"Games"_s, u"x"_s, {{u"nice"_s, 7}});
        QCOMPARE(store.presetLayer(u"/b"_s).value(u"nice"_s).toInt(), 7); // editing the preset changes every linked item
        store.applyPreset({u"/b"_s}, QString()); // "" unlinks
        QVERIFY(!store.overrideKeys().contains(u"/b"_s));
        store.removePreset(p); // items linking it are unlinked
        QVERIFY(!store.overrideKeys().contains(u"/a"_s));
        QCOMPARE(store.presets().size(), 1);
        QCOMPARE(store.presets().at(0).toMap().value(u"id"_s).toString(), p2);
        store.applyPreset({u"/a"_s}, u"deadbeef"_s);
        QVERIFY(!store.errorText().isEmpty());
    }

    void chainsAndExtraFiles()
    {
        TempTree tree;
        const QString file = tree.write(u"x.sh"_s, script("#!/bin/sh"), 0755);
        const QString link = tree.symlink(u"link.sh"_s, file);
        ItemStore store;
        Writes w;
        w.attach(store);
        store.loadConfig({}, ConfigMigration::kCurrent);
        const QString id = store.addChain(u"Morning"_s, {u"/a"_s, u"/b"_s}, u"parallel"_s, false);
        QVERIFY(!id.isEmpty());
        QCOMPARE(store.chainDefs().at(0).mode, u"parallel"_s);
        QVERIFY(!store.chainDefs().at(0).stopOnFailure);
        QVERIFY(store.addChain(u"Nested"_s, {u"chain:"_s + id}, u"sequential"_s, true).isEmpty());
        QVariantMap chain = store.chains().at(0).toMap();
        chain.insert(u"name"_s, u"Evening"_s);
        chain.insert(u"steps"_s, QVariantList{QVariantMap{{u"key"_s, u"/c"_s}, {u"args"_s, QStringList{u"-q"_s}}}});
        chain.insert(u"mode"_s, u"sequential"_s);
        chain.insert(u"window"_s, u"terminal"_s);
        store.updateChain(id, chain);
        const ChainDef def = store.chainDefs().at(0);
        QCOMPARE(def.name, u"Evening"_s);
        QVERIFY(def.steps.at(0).hasArgs);
        QCOMPARE(def.window, u"terminal"_s);
        store.setOverrideField(u"chain:"_s + id, u"pinned"_s, true);
        store.removeChain(id); // also removes override "chain:<id>"
        QVERIFY(store.chainDefs().isEmpty());
        QVERIFY(!store.overrideKeys().contains(u"chain:"_s + id));

        store.addExtraFiles({file, link, u"relative.sh"_s, file});
        QCOMPARE(store.extraFiles(), QStringList{file}); // same canonical path once
        QCOMPARE(w.last.value(u"extraFiles"_s), QString::fromUtf8(QJsonDocument(QJsonArray{file}).toJson(QJsonDocument::Compact)));
        store.removeExtraFile(link); // same canonical path
        QVERIFY(store.extraFiles().isEmpty());
    }

    void shortcuts()
    {
        ItemStore store;
        QSignalSpy entries(&store, &ItemStore::shortcutEntriesChanged);
        store.loadConfig({}, ConfigMigration::kCurrent);
        entries.clear();
        store.setOverrideField(u"/a"_s, u"shortcut"_s, u"Meta+Alt+B"_s);
        QCOMPARE(entries.size(), 1);
        store.setOverrideField(u"/b"_s, u"shortcut"_s, u"Meta+Alt+B"_s); // already used: the first keeps it
        QVERIFY(!store.errorText().isEmpty());
        QVERIFY(!store.overrideKeys().contains(u"/b"_s));
        const QVariantList list = store.shortcutEntries();
        QCOMPARE(list.size(), 1);
        const QVariantMap e = list.at(0).toMap();
        QCOMPARE(e.value(u"key"_s).toString(), u"/a"_s);
        QCOMPARE(e.value(u"sequence"_s).toString(), u"Meta+Alt+B"_s);
        QCOMPARE(e.value(u"name"_s).toString(), u"a"_s);
        QCOMPARE(e.value(u"itemId"_s).toString().size(), 12);
    }

    void shortcutDuplicateRefused()
    {
        ItemStore store;
        store.loadConfig({}, ConfigMigration::kCurrent);
        store.setOverrideField(u"/a"_s, u"shortcut"_s, u"Meta+X"_s);
        store.setOverrideField(u"/b"_s, u"shortcut"_s, u"Meta+X"_s);
        QVERIFY(!store.errorText().isEmpty());
        QCOMPARE(store.overrideKeys(), QStringList{u"/a"_s});
    }

    // Changes made in System Settings: written together, so a swap is no duplicate; they win over
    // another item that still holds the shortcut; an invalid one leaves the item as it was.
    void setShortcutsTogether()
    {
        ItemStore store;
        store.loadConfig({}, ConfigMigration::kCurrent);
        store.setOverrideField(u"/a"_s, u"shortcut"_s, u"Meta+F1"_s);
        store.setOverrideField(u"/a"_s, u"pinned"_s, true);
        store.setOverrideField(u"/b"_s, u"shortcut"_s, u"Meta+F2"_s);
        const auto shortcutOf = [&store](const QString &key) {
            return store.overrideObject(key).value(u"shortcut"_s).toString();
        };
        QSignalSpy entries(&store, &ItemStore::shortcutEntriesChanged);
        QSignalSpy overrides(&store, &ItemStore::overridesChanged);
        store.setShortcuts({{u"/a"_s, u"Meta+F2"_s}, {u"/b"_s, u"Meta+F1"_s}});
        QCOMPARE(store.errorText(), QString());
        QCOMPARE(shortcutOf(u"/a"_s), u"Meta+F2"_s);
        QCOMPARE(shortcutOf(u"/b"_s), u"Meta+F1"_s);
        QVERIFY(store.overrideObject(u"/a"_s).value(u"pinned"_s).toBool());
        QCOMPARE(entries.size(), 1); // the ShortcutManager sees one change
        QCOMPARE(overrides.size(), 1);

        store.setShortcuts({{u"/a"_s, u"Meta+F1"_s}}); // B still holds it
        QCOMPARE(shortcutOf(u"/a"_s), u"Meta+F1"_s);
        QCOMPARE(store.overrideKeys(), QStringList{u"/a"_s});

        store.setShortcuts({{u"/a"_s, QString(300, u'x')}, {u"/b"_s, u"Meta+F3"_s}});
        QVERIFY(!store.errorText().isEmpty());
        QCOMPARE(shortcutOf(u"/a"_s), u"Meta+F1"_s);
        QCOMPARE(shortcutOf(u"/b"_s), u"Meta+F3"_s);

        entries.clear();
        store.setShortcuts({{u"/a"_s, u"Meta+F1"_s}}); // nothing new
        QCOMPARE(entries.size(), 0);
        store.setShortcuts({{u"/a"_s, QString()}});
        QCOMPARE(shortcutOf(u"/a"_s), QString());
        QVERIFY(store.overrideObject(u"/a"_s).value(u"pinned"_s).toBool());
    }

    void limits()
    {
        // Beyond a limit the store refuses the change and sets errorText.
        ItemStore store;
        store.loadConfig({}, ConfigMigration::kCurrent);
        QJsonObject overrides;
        for (int i = 0; i < 5000; ++i) {
            overrides.insert(u"/i%1"_s.arg(i), QJsonObject{{u"pinned"_s, true}});
        }
        store.setConfig(u"itemOverrides"_s, compactJson(overrides));
        QCOMPARE(store.overrideKeys().size(), 5000);
        store.setOverrideField(u"/one-more"_s, u"pinned"_s, true);
        QVERIFY(!store.errorText().isEmpty());
        QCOMPARE(store.overrideKeys().size(), 5000);
        store.setOverrideField(u"/i1"_s, u"hidden"_s, true); // changing an existing entry is fine
        QVERIFY(store.errorText().isEmpty());

        for (int i = 0; i < 100; ++i) {
            QVERIFY(!store.addGroup(u"G%1"_s.arg(i)).isEmpty());
            QVERIFY(!store.addPreset(u"P%1"_s.arg(i), QString(), {}).isEmpty());
        }
        QVERIFY(store.addGroup(u"G100"_s).isEmpty());
        QVERIFY(store.addPreset(u"P100"_s, QString(), {}).isEmpty());
        QStringList steps;
        for (int i = 0; i < 65; ++i) {
            steps.append(u"/s%1"_s.arg(i));
        }
        QVERIFY(store.addChain(u"Too long"_s, steps, u"sequential"_s, true).isEmpty());
        QVERIFY(!store.addChain(u"Fits"_s, steps.mid(0, 64), u"sequential"_s, true).isEmpty());
        QStringList files;
        for (int i = 0; i < 1001; ++i) {
            files.append(u"/nowhere/f%1"_s.arg(i));
        }
        store.addExtraFiles(files);
        QVERIFY(!store.errorText().isEmpty());
        QVERIFY(store.extraFiles().isEmpty());
        QStringList order;
        for (int i = 0; i < 5001; ++i) {
            order.append(u"/o%1"_s.arg(i));
        }
        store.setManualOrder(u"all"_s, order);
        QVERIFY(!store.errorText().isEmpty());
        QVERIFY(store.manualOrder(u"all"_s).isEmpty());
    }

    void rootApprovalRevocation()
    {
        TrustStore trust(freshTrustFile());
        ItemStore store;
        store.setTrustStore(&trust);
        store.loadConfig({}, ConfigMigration::kCurrent);
        RootItemSpec::Pin pin;
        pin.sha256 = QString(64, u'0');
        store.setOverrideField(u"/r"_s, u"settings.runAsRoot"_s, true);
        trust.approveRootPinned(u"/r"_s, u"/r"_s, u"d"_s, {}, pin);
        store.setOverrideField(u"/r"_s, u"settings.nice"_s, 3);
        QVERIFY(trust.rootPin(u"/r"_s)); // unrelated edit keeps it
        store.setOverrideField(u"/r"_s, u"settings.runAsRoot"_s, false);
        QVERIFY(!trust.rootPin(u"/r"_s));
        store.setOverrideField(u"/r"_s, u"settings.runAsRoot"_s, true);
        trust.approveRootPinned(u"/r"_s, u"/r"_s, u"d"_s, {}, pin);
        store.setOverride(u"/r"_s, {}); // deleting the override revokes too
        QVERIFY(!trust.rootPin(u"/r"_s));
    }

    void forgetItems()
    {
        TrustStore trust(freshTrustFile());
        ItemStore store;
        store.setTrustStore(&trust);
        store.loadConfig({{u"itemOverrides"_s, uR"({"/a":{"pinned":true,"adopted":{"path":"/usr/local/libexec/superlaunchbox/adopted/u/a-0","name":"a-0","srcSize":"1","srcMtimeNs":"2","adoptedMs":3},"settings":{"runAsRoot":true}},"/b":{"pinned":true}})"_s},
                          {u"manualOrder"_s, uR"({"all":["/a","/b"],"folder:x":["/a"]})"_s}},
                         1);
        RootItemSpec::Pin pin;
        trust.approveRootPinned(u"/a"_s, u"/a"_s, u"d"_s, {}, pin);
        trust.acknowledgeWarning(u"/a"_s, u"S05"_s);
        QSignalSpy forgotten(&store, &ItemStore::itemsForgotten);
        store.forgetItems({u"/a"_s});
        QCOMPARE(forgotten.size(), 1);
        QCOMPARE(forgotten.at(0).at(0).toStringList(), QStringList{u"/a"_s});
        QCOMPARE(store.overrideKeys(), QStringList{u"/b"_s});
        QCOMPARE(store.manualOrder(u"all"_s), QStringList{u"/b"_s});
        QVERIFY(store.manualOrder(u"folder:x"_s).isEmpty());
        QVERIFY(!trust.rootPin(u"/a"_s));
        QVERIFY(!trust.warningAcknowledged(u"/a"_s, u"S05"_s));
    }

    void removeOverrides()
    {
        // The settings of items and their places in manual orders, and nothing else: no
        // itemsForgotten (history, counts and remembered arguments stay). The approval of an item
        // goes with its settings, exactly as when one override is deleted.
        TrustStore trust(freshTrustFile());
        ItemStore store;
        store.setTrustStore(&trust);
        store.loadConfig({{u"itemOverrides"_s, uR"({"/a":{"pinned":true,"shortcut":"Meta+A","settings":{"runAsRoot":true}},"/b":{"pinned":true}})"_s},
                          {u"manualOrder"_s, uR"({"all":["/a","/b","/c"],"folder:x":["/a"]})"_s}},
                         1);
        RootItemSpec::Pin pin;
        trust.approveRootPinned(u"/a"_s, u"/a"_s, u"d"_s, {}, pin);
        trust.approveRootPinned(u"/c"_s, u"/c"_s, u"d"_s, {}, pin);
        trust.acknowledgeWarning(u"/c"_s, u"S05"_s);
        QSignalSpy forgotten(&store, &ItemStore::itemsForgotten);
        QSignalSpy changed(&store, &ItemStore::overridesChanged);
        QSignalSpy shortcuts(&store, &ItemStore::shortcutEntriesChanged);
        QSignalSpy order(&store, &ItemStore::manualOrderChanged);
        store.removeOverrides({u"/a"_s, u"/c"_s}); // "/c" has no settings: only its place in the order goes
        QCOMPARE(forgotten.size(), 0);
        QCOMPARE(changed.size(), 1);
        QCOMPARE(changed.at(0).at(0).toStringList(), QStringList{u"/a"_s});
        QCOMPARE(shortcuts.size(), 1);
        QCOMPARE(order.size(), 1);
        QCOMPARE(store.overrideKeys(), QStringList{u"/b"_s});
        QCOMPARE(store.manualOrder(u"all"_s), QStringList{u"/b"_s});
        QVERIFY(store.manualOrder(u"folder:x"_s).isEmpty());
        QVERIFY(!trust.rootPin(u"/a"_s)); // no settings, no approval
        QVERIFY(trust.rootPin(u"/c"_s)); // nothing of it was removed here
        QVERIFY(trust.warningAcknowledged(u"/c"_s, u"S05"_s));
        store.removeOverrides({});
        store.removeOverrides({u"/nowhere"_s});
        QCOMPARE(changed.size(), 1);
    }

    void layersFor()
    {
        ItemStore store;
        store.loadConfig({{u"runDefaults"_s, uR"({"nice":1})"_s},
                          {u"presets"_s, uR"([{"id":"9f8e7d6c","name":"P","settings":{"notify":"always"}}])"_s},
                          {u"itemOverrides"_s, uR"({"/a":{"preset":"9f8e7d6c","settings":{"args":["x"]}}})"_s}},
                         1);
        const QVariantMap l = store.layersFor(u"/a"_s);
        QCOMPARE(l.value(u"global"_s).toMap(), (QVariantMap{{u"nice"_s, 1}}));
        QCOMPARE(l.value(u"preset"_s).toMap(), (QVariantMap{{u"notify"_s, u"always"_s}}));
        QCOMPARE(l.value(u"sidecar"_s).toMap(), QVariantMap());
        QCOMPARE(l.value(u"item"_s).toMap().value(u"args"_s).toStringList(), QStringList{u"x"_s});
        const Settings::Layers layers = store.layers(u"/a"_s, QJsonObject{{u"runMode"_s, u"terminal"_s}});
        QCOMPARE(layers.adhoc.value(u"runMode"_s).toString(), u"terminal"_s);
        QCOMPARE(layers.preset.value(u"notify"_s).toString(), u"always"_s);
    }

    // ---- sidecars -----------------------------------------------------------------------------
    void sidecarOff()
    {
        auto f = folderFixture(u"off"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 3}}}}}}));
        QTest::qWait(100);
        QCOMPARE(stateOf(*f->store), u"off"_s);
        QVERIFY(f->store->sidecarLayer(f->items.at(0).key).isEmpty());
    }

    void sidecarReadLayer()
    {
        const QByteArray doc = sidecarDoc({{u"a.sh"_s, QJsonObject{{u"name"_s, u"Alpha"_s},
                                                                  {u"rootSuggested"_s, true},
                                                                  {u"settings"_s, QJsonObject{{u"nice"_s, 3}, {u"runAsRoot"_s, true}, {u"workingDir"_s, u"./sub"_s}}}}},
                                           {u"gone.sh"_s, QJsonObject{{u"pinned"_s, true}}}},
                                          {{u"vendor"_s, 1}});
        auto f = folderFixture(u"read"_s, doc);
        QTRY_COMPARE(stateOf(*f->store), u"ok"_s);
        const QString a = f->items.at(0).key;
        const QJsonObject layer = f->store->sidecarLayer(a);
        QCOMPARE(layer.value(u"nice"_s).toInt(), 3);
        QCOMPARE(layer.value(u"workingDir"_s).toString(), f->root + u"/sub"_s); // "./rel" converted
        QVERIFY(!layer.contains(u"runAsRoot"_s)); // a sidecar never grants root
        QVERIFY(f->store->sidecarSuggestsRoot(a));
        QCOMPARE(f->store->sidecarEntry(a).value(u"name"_s).toString(), u"Alpha"_s);
        QCOMPARE(f->store->layers(a).sidecar, layer);
        const QVariantMap status = f->store->sidecarStatus().value(u"3f9a01c2"_s).toMap();
        QCOMPARE(status.value(u"items"_s).toInt(), 1);
        QCOMPARE(status.value(u"unmatched"_s).toInt(), 1);
        QCOMPARE(status.value(u"version"_s).toInt(), 1);
        // read mode: edits stay local and win over the sidecar
        f->store->setOverrideField(a, u"settings.nice"_s, 7);
        QCOMPARE(f->store->itemLayer(a).value(u"nice"_s).toInt(), 7);
        QTest::qWait(slbInterval(800));
        QCOMPARE(sidecarItems(f->root).value(u"a.sh"_s).toObject().value(u"settings"_s).toObject().value(u"nice"_s).toInt(), 3);
        // ignoreSidecar
        f->store->setOverrideField(a, u"ignoreSidecar"_s, true);
        QVERIFY(f->store->sidecarLayer(a).isEmpty());
        QVERIFY(!f->store->sidecarSuggestsRoot(a));
        // other items and extra files have no layer
        QVERIFY(f->store->sidecarLayer(f->items.at(2).key).isEmpty());
        QVERIFY(f->store->sidecarLayer(u"/elsewhere"_s).isEmpty());
        // nothing was approved
        QVERIFY(f->trust->rootEntries().isEmpty());
    }

    void sidecarExternalEditIsReRead()
    {
        auto f = folderFixture(u"read"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 3}}}}}}));
        QTRY_COMPARE(stateOf(*f->store), u"ok"_s);
        QSignalSpy overrides(f->store.get(), &ItemStore::overridesChanged);
        f->tree.write(u"tools/.launchbox.json"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 9}}}}}}), 0644);
        f->store->refresh();
        QTRY_COMPARE(f->store->sidecarLayer(f->items.at(0).key).value(u"nice"_s).toInt(), 9);
        QVERIFY(!overrides.isEmpty());
        // an equal re-read is a no-op
        overrides.clear();
        f->store->refresh();
        QTest::qWait(200);
        QVERIFY(overrides.isEmpty());
    }

    // A sidecar edited in place (no rename, so the folder's directory watch sees nothing) is
    // re-read by the store's own watch on the file, without refresh().
    void sidecarInPlaceEditIsReRead()
    {
        auto f = folderFixture(u"read"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 3}}}}}}));
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(*f->store), u"ok"_s, 20000); // a first read can be slow on a loaded machine
        const QString key = f->items.at(0).key;
        QCOMPARE(f->store->sidecarLayer(key).value(u"nice"_s).toInt(), 3);
        QSignalSpy overrides(f->store.get(), &ItemStore::overridesChanged);
        QFile file(f->root + u"/.launchbox.json"_s);
        QVERIFY(file.open(QIODevice::ReadWrite | QIODevice::Truncate)); // same inode, like nano
        file.write(sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 7}}}}}}));
        file.close();
        QTRY_COMPARE(f->store->sidecarLayer(key).value(u"nice"_s).toInt(), 7);
        QVERIFY(!overrides.isEmpty());
        // A second edit is seen as well (the watch stays armed), and after an atomic replace too.
        QVERIFY(file.open(QIODevice::ReadWrite | QIODevice::Truncate));
        file.write(sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 8}}}}}}));
        file.close();
        QTRY_COMPARE(f->store->sidecarLayer(key).value(u"nice"_s).toInt(), 8);
        const QString tmp = f->root + u"/.launchbox.json.new"_s;
        f->tree.write(u"tools/.launchbox.json.new"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 11}}}}}}), 0644);
        QVERIFY(::rename(QFile::encodeName(tmp).constData(), QFile::encodeName(file.fileName()).constData()) == 0);
        QTRY_COMPARE(f->store->sidecarLayer(key).value(u"nice"_s).toInt(), 11);
        QVERIFY(file.open(QIODevice::ReadWrite | QIODevice::Truncate)); // the new inode is watched
        file.write(sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 12}}}}}}));
        file.close();
        QTRY_COMPARE(f->store->sidecarLayer(key).value(u"nice"_s).toInt(), 12);
    }

    // rereadSidecar (FolderScanner::scanFinished) re-reads without refresh(); a read of the
    // folder that starts first (setScannedItems of the same scan) makes it a no-op.
    void rereadSidecarAfterScan()
    {
        auto f = folderFixture(u"read"_s);
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(*f->store), u"none"_s, 20000);
        const QString key = f->items.at(0).key;
        // A new file: no file watch exists yet, and this test has no directory watch, so only the
        // scan's re-read can bring it in.
        f->tree.write(u"tools/.launchbox.json"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 5}}}}}}), 0644);
        QTest::qWait(slbInterval(500) + 50);
        QCOMPARE(stateOf(*f->store), u"none"_s);
        QSignalSpy overrides(f->store.get(), &ItemStore::overridesChanged);
        f->store->rereadSidecar(u"3f9a01c2"_s);
        QTRY_COMPARE(f->store->sidecarLayer(key).value(u"nice"_s).toInt(), 5);
        QCOMPARE(stateOf(*f->store), u"ok"_s);
        QVERIFY(!overrides.isEmpty());
        // Equal content: no signal; repeated calls are coalesced.
        QSignalSpy status(f->store.get(), &ItemStore::sidecarStatusChanged);
        overrides.clear();
        f->store->rereadSidecar(u"3f9a01c2"_s);
        f->store->rereadSidecar(u"3f9a01c2"_s);
        QTest::qWait(200);
        QVERIFY(overrides.isEmpty());
        QVERIFY(status.isEmpty());
        // Now the file is watched: an in-place edit needs no scan.
        QFile file(f->root + u"/.launchbox.json"_s);
        QVERIFY(file.open(QIODevice::ReadWrite | QIODevice::Truncate));
        file.write(sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 6}}}}}}));
        file.close();
        QTRY_COMPARE(f->store->sidecarLayer(key).value(u"nice"_s).toInt(), 6);
    }

    // While our own write waits for the lock, a read of the old file (another widget's write,
    // a scan) must not hide the edit that is being written.
    void ownWriteSurvivesRacingRead()
    {
        auto f = folderFixture(u"sync"_s, sidecarDoc({}));
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(*f->store), u"ok"_s, 20000); // a first read can be slow on a loaded machine
        const QString key = f->items.at(0).key;
        const QString canonical = QFileInfo(f->root).canonicalFilePath();
        const QString lockPath = Paths::fromEnvironment().runtimeBase + u"/sidecar-"_s
            + QString::fromLatin1(QCryptographicHash::hash(canonical.toUtf8(), QCryptographicHash::Sha1).toHex()) + u".lock"_s;
        QDir().mkpath(QFileInfo(lockPath).absolutePath());
        QLockFile lock(lockPath);
        QVERIFY(lock.tryLock(0));
        QSignalSpy overrides(f->store.get(), &ItemStore::overridesChanged);
        f->store->setOverrideField(key, u"settings.env.MINE"_s, u"1"_s);
        QVERIFY(f->store->sidecarLayer(key).value(u"env"_s).toObject().contains(u"MINE"_s));
        QTest::qWait(slbInterval(500) + 20); // the write has started and waits for the lock (≤ 400 ms)
        overrides.clear();
        f->store->refresh(); // reads the file without MINE
        QTest::qWait(50);
        QVERIFY(f->store->sidecarLayer(key).value(u"env"_s).toObject().contains(u"MINE"_s));
        QVERIFY(overrides.isEmpty()); // the layer never changed
        lock.unlock();
        QTRY_VERIFY(sidecarItems(f->root).value(u"a.sh"_s).toObject().value(u"settings"_s).toObject().value(u"env"_s).toObject().contains(u"MINE"_s));
        QTest::qWait(slbInterval(500) + 50);
        QVERIFY(f->store->sidecarLayer(key).value(u"env"_s).toObject().contains(u"MINE"_s));
        QVERIFY(overrides.isEmpty());
    }

    void sidecarSyncRouting()
    {
        auto f = folderFixture(u"sync"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"futureField"_s, 1}}}}, {{u"vendor"_s, u"keep"_s}}));
        QTRY_COMPARE(stateOf(*f->store), u"ok"_s);
        const QString a = f->items.at(0).key;
        const QString b = f->items.at(1).key;
        Writes w;
        w.attach(*f->store);
        f->store->setOverrideField(a, u"settings.nice"_s, 5);
        f->store->setOverrideField(a, u"settings.args"_s, QStringList{u"--full"_s});
        f->store->setOverrideField(a, u"settings.workingDir"_s, f->root + u"/sub"_s);
        f->store->setOverrideField(a, u"settings.env.TOKEN"_s, u"x"_s);
        f->store->setOverrideField(a, u"name"_s, u"Alpha"_s);
        f->store->setOverrideField(b, u"pinned"_s, true);
        f->store->setOverrideField(a, u"settings.runAsRoot"_s, true); // never travels
        // the edit shows at once through the layer
        QCOMPARE(f->store->sidecarLayer(a).value(u"args"_s).toArray(), QJsonArray{u"--full"_s});
        QTRY_VERIFY(sidecarItems(f->root).value(u"a.sh"_s).toObject().contains(u"name"_s));
        const QJsonObject doc = readSidecarFile(f->root);
        QCOMPARE(doc.value(u"vendor"_s).toString(), u"keep"_s); // unknown top-level keys kept
        const QJsonObject entryA = doc.value(u"items"_s).toObject().value(u"a.sh"_s).toObject();
        QCOMPARE(entryA.value(u"futureField"_s).toInt(), 1); // unknown fields kept
        QCOMPARE(entryA.value(u"name"_s).toString(), u"Alpha"_s);
        const QJsonObject settings = entryA.value(u"settings"_s).toObject();
        QCOMPARE(settings.value(u"nice"_s).toInt(), 5);
        QCOMPARE(settings.value(u"workingDir"_s).toString(), u"./sub"_s);
        QCOMPARE(settings.value(u"env"_s).toObject().value(u"TOKEN"_s).toString(), u"x"_s);
        QVERIFY(!settings.contains(u"runAsRoot"_s));
        QCOMPARE(doc.value(u"items"_s).toObject().value(u"sub/b.sh"_s).toObject().value(u"pinned"_s).toBool(), true);
        // travelling fields left the local override; root stays local
        QCOMPARE(f->store->itemLayer(a), (QJsonObject{{u"runAsRoot"_s, true}}));
        QVERIFY(!f->store->overrideObject(a).contains(u"name"_s));
        QVERIFY(!f->store->overrideKeys().contains(b));
        // removing a travelling field removes it from the file
        f->store->setOverrideField(a, u"settings.nice"_s, QVariant());
        QTRY_VERIFY(!sidecarItems(f->root).value(u"a.sh"_s).toObject().value(u"settings"_s).toObject().contains(u"nice"_s));
        QVERIFY(f->trust->rootEntries().isEmpty());
        // the editor's Reset All: every field of the entry is removed, the variables as a whole, then
        // the local override; a field this version does not know stays in the file
        const QVariantMap entry = f->store->sidecarEntry(a);
        QVERIFY(entry.contains(u"name"_s));
        const QStringList settingNames = entry.value(u"settings"_s).toMap().keys();
        QVERIFY(settingNames.contains(u"env"_s));
        for (const QString &name : settingNames) {
            f->store->setOverrideField(a, u"settings."_s + name, QVariant());
        }
        for (const QString &field : entry.keys()) {
            if (field != u"settings"_s) {
                f->store->setOverrideField(a, field, QVariant());
            }
        }
        f->store->setOverride(a, {});
        QCOMPARE(f->store->sidecarEntry(a), QVariantMap());
        QCOMPARE(f->store->override(a), QVariantMap());
        QTRY_COMPARE(sidecarItems(f->root).value(u"a.sh"_s).toObject(), (QJsonObject{{u"futureField"_s, 1}}));
    }

    void sidecarSyncPinsManyItems()
    {
        auto f = folderFixture(u"sync"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"pinned"_s, true}}}}));
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(*f->store), u"ok"_s, 20000);
        const QString a = f->items.at(0).key;
        const QString b = f->items.at(1).key;
        f->store->setOverride(b, {{u"pinned"_s, true}, {u"shortcut"_s, u"Meta+B"_s}}); // from before the folder was synced
        QSignalSpy changed(f->store.get(), &ItemStore::overridesChanged);
        f->store->setPinned({a, b}, false);
        QCOMPARE(changed.size(), 1);
        QCOMPARE(changed.at(0).at(0).toStringList(), (QStringList{a, b}));
        QCOMPARE(f->store->overrideObject(b), (QJsonObject{{u"shortcut"_s, u"Meta+B"_s}}));
        QTRY_COMPARE(sidecarItems(f->root).value(u"a.sh"_s).toObject().value(u"pinned"_s), QJsonValue(false)); // the file sets it: presence decides
        f->store->setPinned({a, b}, true);
        QTRY_COMPARE(sidecarItems(f->root).value(u"sub/b.sh"_s).toObject().value(u"pinned"_s), QJsonValue(true));
        QVERIFY(!f->store->overrideKeys().contains(a));
    }

    void sidecarSyncCreatesFile()
    {
        auto f = folderFixture(u"sync"_s);
        QTRY_COMPARE(stateOf(*f->store), u"none"_s);
        f->store->setOverrideField(f->items.at(2).key, u"comment"_s, u"made here"_s);
        QTRY_COMPARE(sidecarItems(f->root).value(u"c.sh"_s).toObject().value(u"comment"_s).toString(), u"made here"_s);
        QTRY_COMPARE(stateOf(*f->store), u"ok"_s);
    }

    void sidecarFailedWriteStaysLocal()
    {
        auto f = folderFixture(u"sync"_s, sidecarDoc({}));
        QTRY_COMPARE(stateOf(*f->store), u"ok"_s);
        QCOMPARE(::chmod(QFile::encodeName(f->root).constData(), 0555), 0); // the folder becomes read-only
        const QString a = f->items.at(0).key;
        f->store->setOverrideField(a, u"settings.nice"_s, 4);
        QTRY_COMPARE(stateOf(*f->store), u"error"_s);
        QCOMPARE(f->store->itemLayer(a).value(u"nice"_s).toInt(), 4); // no edit is lost
        QVERIFY(!f->store->sidecarStatus().value(u"3f9a01c2"_s).toMap().value(u"message"_s).toString().isEmpty());
        ::chmod(QFile::encodeName(f->root).constData(), 0755);
    }

    void sidecarUntrustedAndNewer()
    {
        auto f = folderFixture(u"sync"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"nice"_s, 3}}}}}}));
        QTRY_COMPARE(stateOf(*f->store), u"ok"_s);
        const QString file = f->root + u"/.launchbox.json"_s;
        QCOMPARE(::chmod(QFile::encodeName(file).constData(), 0666), 0); // others can write it → S36
        f->store->refresh();
        QTRY_COMPARE(stateOf(*f->store), u"untrusted"_s);
        QVERIFY(f->store->sidecarLayer(f->items.at(0).key).isEmpty());
        const QVariantList findings = f->store->sidecarStatus().value(u"3f9a01c2"_s).toMap().value(u"findings"_s).toList();
        QCOMPARE(findings.at(0).toMap().value(u"code"_s).toString(), u"S36"_s);
        const QByteArray before = [&file] {
            QFile in(file);
            return in.open(QIODevice::ReadOnly) ? in.readAll() : QByteArray();
        }();
        f->store->setOverrideField(f->items.at(0).key, u"settings.nice"_s, 8); // goes local
        f->store->exportSidecar(u"3f9a01c2"_s); // refused
        QVERIFY(!f->store->errorText().isEmpty());
        QTest::qWait(slbInterval(800));
        QFile in(file);
        QVERIFY(in.open(QIODevice::ReadOnly));
        QCOMPARE(in.readAll(), before); // never written
        QCOMPARE(f->store->itemLayer(f->items.at(0).key).value(u"nice"_s).toInt(), 8);
        // newer file: read, never written
        ::chmod(QFile::encodeName(file).constData(), 0644);
        f->tree.write(u"tools/.launchbox.json"_s,
                      QJsonDocument(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s},
                                                {u"version"_s, 2},
                                                {u"items"_s, QJsonObject{{u"a.sh"_s, QJsonObject{{u"settings"_s, QJsonObject{{u"notify"_s, u"always"_s}}}}}}}})
                          .toJson(),
                      0644);
        f->store->refresh();
        QTRY_COMPARE(stateOf(*f->store), u"newer"_s);
        QCOMPARE(f->store->sidecarLayer(f->items.at(0).key).value(u"notify"_s).toString(), u"always"_s);
        f->store->setOverrideField(f->items.at(1).key, u"name"_s, u"Local"_s);
        QCOMPARE(f->store->overrideObject(f->items.at(1).key).value(u"name"_s).toString(), u"Local"_s);
        QTest::qWait(slbInterval(800));
        QCOMPARE(readSidecarFile(f->root).value(u"version"_s).toInt(), 2);
    }

    void importSidecar()
    {
        const QByteArray doc = sidecarDoc({{u"a.sh"_s, QJsonObject{{u"name"_s, u"FromFile"_s},
                                                                  {u"pinned"_s, true},
                                                                  {u"rootSuggested"_s, true},
                                                                  {u"groups"_s, QJsonArray{u"a1b2c3d4"_s}},
                                                                  {u"settings"_s, QJsonObject{{u"nice"_s, 3},
                                                                                              {u"args"_s, QJsonArray{u"--file"_s}},
                                                                                              {u"runAsRoot"_s, true},
                                                                                              {u"allowDangerousEnv"_s, true},
                                                                                              {u"env"_s, QJsonObject{{u"A"_s, u"file"_s}, {u"B"_s, u"file"_s}}}}}}}});
        auto f = folderFixture(u"off"_s, doc); // import works in any mode
        const QString a = f->items.at(0).key;
        f->store->setOverride(a, {{u"name"_s, u"Mine"_s}, {u"shortcut"_s, u"Meta+M"_s}, {u"settings"_s, QVariantMap{{u"args"_s, QStringList{u"--mine"_s}}, {u"env"_s, QVariantMap{{u"A"_s, u"mine"_s}}}}}});
        QSignalSpy changed(f->store.get(), &ItemStore::overridesChanged);
        f->store->importSidecar(u"3f9a01c2"_s, false);
        QVERIFY(changed.wait());
        QJsonObject o = f->store->overrideObject(a);
        QCOMPARE(o.value(u"name"_s).toString(), u"Mine"_s); // existing fields kept
        QCOMPARE(o.value(u"pinned"_s).toBool(), true); // missing fields added
        QCOMPARE(o.value(u"shortcut"_s).toString(), u"Meta+M"_s); // local-only fields untouched
        QVERIFY(!o.contains(u"groups"_s));
        QVERIFY(!o.contains(u"rootSuggested"_s));
        QJsonObject s = o.value(u"settings"_s).toObject();
        QCOMPARE(s.value(u"args"_s).toArray(), QJsonArray{u"--mine"_s});
        QCOMPARE(s.value(u"nice"_s).toInt(), 3);
        QCOMPARE(s.value(u"env"_s).toObject(), (QJsonObject{{u"A"_s, u"mine"_s}, {u"B"_s, u"file"_s}})); // per variable
        QVERIFY(!s.contains(u"runAsRoot"_s));
        QVERIFY(!s.contains(u"allowDangerousEnv"_s));
        f->store->importSidecar(u"3f9a01c2"_s, true);
        QVERIFY(changed.wait());
        o = f->store->overrideObject(a);
        QCOMPARE(o.value(u"name"_s).toString(), u"FromFile"_s);
        QCOMPARE(o.value(u"settings"_s).toObject().value(u"args"_s).toArray(), QJsonArray{u"--file"_s});
        QCOMPARE(o.value(u"settings"_s).toObject().value(u"env"_s).toObject().value(u"A"_s).toString(), u"file"_s);
        QCOMPARE(o.value(u"shortcut"_s).toString(), u"Meta+M"_s);
        QVERIFY(f->trust->rootEntries().isEmpty()); // an import approves nothing
    }

    void exportSidecar()
    {
        auto f = folderFixture(u"off"_s, sidecarDoc({{u"a.sh"_s, QJsonObject{{u"comment"_s, u"old"_s}, {u"futureField"_s, 1}}},
                                                     {u"c.sh"_s, QJsonObject{{u"name"_s, u"Untouched"_s}}}}));
        const QString a = f->items.at(0).key;
        f->store->setOverride(a, {{u"name"_s, u"Alpha"_s},
                                  {u"icon"_s, f->root + u"/icon.png"_s},
                                  {u"shortcut"_s, u"Meta+A"_s},
                                  {u"adopted"_s, QVariantMap{{u"path"_s, u"/usr/local/libexec/superlaunchbox/adopted/u/a-0"_s}, {u"name"_s, u"a-0"_s},
                                                             {u"srcSize"_s, u"1"_s}, {u"srcMtimeNs"_s, u"2"_s}, {u"adoptedMs"_s, 3}}},
                                  {u"settings"_s, QVariantMap{{u"runAsRoot"_s, true}, {u"args"_s, QStringList{u"-x"_s}}, {u"elevationMethod"_s, u"sudo"_s}}}});
        QVERIFY(f->store->overrideObject(a).contains(u"adopted"_s));
        f->store->exportSidecar(u"3f9a01c2"_s);
        QTRY_VERIFY(sidecarItems(f->root).value(u"a.sh"_s).toObject().contains(u"name"_s));
        const QJsonObject items = sidecarItems(f->root);
        const QJsonObject entry = items.value(u"a.sh"_s).toObject();
        QCOMPARE(entry.value(u"name"_s).toString(), u"Alpha"_s);
        QCOMPARE(entry.value(u"icon"_s).toString(), u"./icon.png"_s);
        QCOMPARE(entry.value(u"rootSuggested"_s).toBool(), true);
        QCOMPARE(entry.value(u"futureField"_s).toInt(), 1); // unknown fields kept
        QVERIFY(!entry.contains(u"comment"_s)); // absent travelling fields are removed
        QVERIFY(!entry.contains(u"shortcut"_s));
        QVERIFY(!entry.contains(u"adopted"_s)); // never travels
        QCOMPARE(entry.value(u"settings"_s).toObject(), (QJsonObject{{u"args"_s, QJsonArray{u"-x"_s}}}));
        QCOMPARE(items.value(u"c.sh"_s).toObject().value(u"name"_s).toString(), u"Untouched"_s); // no override: left as is
    }

    /// "Export Now" in the modes that use the file: the fields that are only there stay there.
    void exportSidecarKeepsSharedFields_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::newRow("read") << u"read"_s;
        QTest::newRow("sync") << u"sync"_s;
    }

    void exportSidecarKeepsSharedFields()
    {
        QFETCH(QString, mode);
        const QJsonObject shared{{u"name"_s, u"Backup"_s},
                                 {u"rootSuggested"_s, true},
                                 {u"settings"_s, QJsonObject{{u"args"_s, QJsonArray{u"--full"_s}}, {u"nice"_s, 3}, {u"env"_s, QJsonObject{{u"A"_s, u"file"_s}, {u"B"_s, u"file"_s}}}}}};
        auto f = folderFixture(mode, sidecarDoc({{u"a.sh"_s, shared}}));
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(*f->store), u"ok"_s, 20000);
        const QString a = f->items.at(0).key;
        // Local settings of the item: one that never travels, and shared ones (setOverride stores them here in every mode).
        f->store->setOverride(a, {{u"shortcut"_s, u"Meta+B"_s},
                                  {u"comment"_s, u"mine"_s},
                                  {u"settings"_s, QVariantMap{{u"nice"_s, 7}, {u"env"_s, QVariantMap{{u"B"_s, u"mine"_s}, {u"C"_s, u"mine"_s}}}}}});
        f->store->exportSidecar(u"3f9a01c2"_s);
        QTRY_COMPARE(sidecarItems(f->root).value(u"a.sh"_s).toObject().value(u"comment"_s).toString(), u"mine"_s);
        QCOMPARE(sidecarItems(f->root).value(u"a.sh"_s).toObject(),
                 (QJsonObject{{u"name"_s, u"Backup"_s},
                              {u"comment"_s, u"mine"_s},
                              {u"rootSuggested"_s, true},
                              {u"settings"_s, QJsonObject{{u"args"_s, QJsonArray{u"--full"_s}},
                                                          {u"nice"_s, 7},
                                                          {u"env"_s, QJsonObject{{u"A"_s, u"file"_s}, {u"B"_s, u"mine"_s}, {u"C"_s, u"mine"_s}}}}}}));
    }

    void twoStoresSyncOneFolder()
    {
        // Two widgets syncing one folder keep each other's fields (read-merge-write under the same
        // lock file).
        auto f = folderFixture(u"sync"_s, sidecarDoc({}));
        QTRY_COMPARE(stateOf(*f->store), u"ok"_s);
        TrustStore trust2(freshTrustFile());
        ItemStore second;
        second.setTrustStore(&trust2);
        second.loadConfig({{u"folders"_s, folderJson(u"3f9a01c2"_s, f->root, u"sync"_s)}}, ConfigMigration::kCurrent);
        second.setScannedItems(&f->items);
        QTRY_COMPARE(stateOf(second), u"ok"_s);
        for (int i = 0; i < 5; ++i) {
            f->store->setOverrideField(f->items.at(0).key, u"settings.env.FIRST%1"_s.arg(i), u"1"_s);
            second.setOverrideField(f->items.at(0).key, u"settings.env.SECOND%1"_s.arg(i), u"2"_s);
            QTest::qWait(slbInterval(600));
        }
        QTRY_COMPARE(sidecarItems(f->root).value(u"a.sh"_s).toObject().value(u"settings"_s).toObject().value(u"env"_s).toObject().size(), 10);
    }
};

QTEST_GUILESS_MAIN(TestItemStore)
#include "tst_itemstore.moc"
