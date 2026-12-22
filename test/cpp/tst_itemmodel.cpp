// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_itemmodel — ItemModel and Match: folding and ranks, the role table, diffing (no signal for
// an unchanged list, removal runs from the highest row down, appended inserts, dataChanged with
// exactly the changed roles, reset above half), chain rows (after the scanned rows, missing steps),
// merged info with extracted metadata, the effective-role cache and its invalidation, the selection
// (survives changes, drops removed keys), per-key state for keys without a row, change coalescing,
// match() ordering, the tabs and tabsOf(), get(), and a performance guard (20 000 rows; timings
// printed).
//
// Overrides, groups, presets and effective roles come from a real ItemStore and the real resolver.

#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QIcon>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTest>
#include <QUrl>

#include "apicheck.h"
#include "configmigration.h"
#include "fixtures.h"
#include "iconprovider.h"
#include "itemmodel.h"
#include "itemstore.h"
#include "settingsresolver.h"
#include "slbglobal.h"
#include "toolprobe.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
constexpr int kRelevantRole = Qt::UserRole + 903;

ItemInfo info(const QString &path, Kind kind = Kind::Shell, const QString &folderId = u"f1"_s)
{
    ItemInfo i = Test::item(path, kind);
    i.folderId = folderId;
    i.relPath = QFileInfo(path).fileName();
    return i;
}

/// Items /root/<folder>/<name> for folder ids f1, f2, …
ItemInfo inFolder(const QString &folderId, const QString &name, Kind kind = Kind::Shell)
{
    return info(u"/root/"_s + folderId + u'/' + name, kind, folderId);
}

ChainDef chain(const QString &id, const QString &name, const QStringList &stepKeys)
{
    ChainDef c;
    c.id = id;
    c.name = name;
    c.icon = u"media-playlist-play"_s;
    for (const QString &k : stepKeys) {
        ChainStep s;
        s.key = k;
        c.steps.append(s);
    }
    return c;
}

QList<int> publicRoles(const QVariant &rolesArg)
{
    QList<int> roles;
    for (int r : rolesArg.value<QList<int>>()) {
        if (r <= ItemModel::ShortcutConflictRole) {
            roles.append(r);
        }
    }
    std::sort(roles.begin(), roles.end());
    return roles;
}

QStringList tabIds(const ItemModel &m)
{
    QStringList ids;
    for (const QVariant &t : m.tabs()) {
        ids.append(t.toMap().value(u"id"_s).toString());
    }
    return ids;
}

QVariantMap tabById(const ItemModel &m, const QString &id)
{
    for (const QVariant &t : m.tabs()) {
        if (t.toMap().value(u"id"_s).toString() == id) {
            return t.toMap();
        }
    }
    return {};
}

QVariant role(const ItemModel &m, const QString &key, int r)
{
    return m.data(m.index(m.rowOf(key)), r);
}

void loadStore(ItemStore &store, const QHash<QString, QString> &entries)
{
    QHash<QString, QString> all = {{u"folders"_s, u"[]"_s},      {u"extraFiles"_s, u"[]"_s}, {u"fileKinds"_s, u"{}"_s},
                                   {u"runDefaults"_s, u"{}"_s},  {u"presets"_s, u"[]"_s},    {u"itemOverrides"_s, u"{}"_s},
                                   {u"groups"_s, u"[]"_s},       {u"chains"_s, u"[]"_s},     {u"manualOrder"_s, u"{}"_s}};
    for (auto it = entries.cbegin(); it != entries.cend(); ++it) {
        all.insert(it.key(), it.value());
    }
    store.loadConfig(all, ConfigMigration::kCurrent);
    QTRY_VERIFY(store.available());
}
}

class TestItemModel : public QObject
{
    Q_OBJECT

    std::unique_ptr<IconProvider> m_icons;
    std::unique_ptr<ToolProbe> m_tools;

private Q_SLOTS:
    void initTestCase()
    {
        const QString build = qEnvironmentVariable("SLB_BUILD_DIR");
        if (build.isEmpty() || !qEnvironmentVariable("HOME").startsWith(build + u'/')) {
            qFatal("tst_itemmodel must run under ctest (scratch HOME below SLB_BUILD_DIR)");
        }
        const QString home = QFileInfo(qEnvironmentVariable("HOME")).absolutePath();
        m_icons = std::make_unique<IconProvider>(home + u"/icon-cache"_s, home + u"/no-probe"_s);
        IconProvider::setSharedForTesting(m_icons.get());
        m_tools = std::make_unique<ToolProbe>();
        m_tools->setSnapshotForTesting(Test::fakeTools());
        ToolProbe::setSharedForTesting(m_tools.get());
    }

    void cleanupTestCase()
    {
        IconProvider::setSharedForTesting(nullptr);
        ToolProbe::setSharedForTesting(nullptr);
    }

    void foldAndTokens()
    {
        QCOMPARE(Match::fold(u"Ünïcödé"), u"unicode"_s);
        QCOMPARE(Match::fold(u"ﬁle"), u"file"_s); // NFKD: the "fi" ligature
        QCOMPARE(Match::fold(u"STRASSE"), u"strasse"_s);
        QCOMPARE(Match::fold(u"Straße"), u"straße"_s); // QString::toCaseFolded is the simple (1:1) folding
        QCOMPARE(Match::fold(u"ABC"), u"abc"_s);
        QCOMPARE(Match::tokens(u"  Foo \t  Bär "), (QStringList{u"foo"_s, u"bar"_s}));
        QCOMPARE(Match::tokens(u"   "), QStringList());
    }

    void ranks()
    {
        const QString name = Match::fold(u"Firefox Web-Browser");
        const QString other = Match::fold(u"firefox.desktop\nnet/firefox.desktop\nBrowse the web\nInternet");
        bool exact = true;
        QCOMPARE(Match::rank(Match::tokens(u"fire"), name, other, &exact), 0);
        QCOMPARE(exact, false);
        QCOMPARE(Match::rank(Match::tokens(u"fir bro"), name, other), 0);
        QCOMPARE(Match::rank(Match::tokens(u"firefox web-browser"), name, other, &exact), 0);
        QCOMPARE(exact, true);
        QCOMPARE(Match::rank(Match::tokens(u"FIREFOX"), Match::fold(u"Firefox"), {}, &exact), 0);
        QCOMPARE(exact, true);
        QCOMPARE(Match::rank(Match::tokens(u"web"), name, other), 1); // starts a word, not the name
        QCOMPARE(Match::rank(Match::tokens(u"browser fire"), name, other), 1); // first token not the name's prefix
        QCOMPARE(Match::rank(Match::tokens(u"fox"), name, other), 2);
        QCOMPARE(Match::rank(Match::tokens(u"internet"), name, other), 3);
        QCOMPARE(Match::rank(Match::tokens(u"fire internet"), name, other), 3);
        QCOMPARE(Match::rank(Match::tokens(u"chrome"), name, other), -1);
        QCOMPARE(Match::rank(Match::tokens(u"fire chrome"), name, other), -1);
        QCOMPARE(Match::rank({}, name, other), 0);
    }

    void roleNamesTable()
    {
        ItemModel m(nullptr);
        const auto names = m.roleNames();
        QCOMPARE(names.size(), ItemModel::ShortcutConflictRole - ItemModel::KeyRole + 1);
        QCOMPARE(names.value(ItemModel::KeyRole), QByteArray("key"));
        QCOMPARE(names.value(ItemModel::RootRole), QByteArray("runAsRoot"));
        QCOMPARE(names.value(ItemModel::ConfirmRole), QByteArray("confirmBeforeRun"));
        QCOMPARE(names.value(ItemModel::LastStartRole), QByteArray("lastStartMs"));
        QCOMPARE(names.value(ItemModel::UntrustedRole), QByteArray("untrustedLauncher"));
        QCOMPARE(names.value(ItemModel::ChainMissingRole), QByteArray("chainMissingSteps"));
        QCOMPARE(names.value(ItemModel::DesktopActionsRole), QByteArray("desktopActions"));
        QCOMPARE(names.value(ItemModel::InterpreterProgramRole), QByteArray("interpreterProgram"));
        QCOMPARE(names.value(ItemModel::ShortcutConflictRole), QByteArray("shortcutConflict"));
        QVERIFY(!names.contains(kRelevantRole));
    }

    void diffing()
    {
        ItemModel m(nullptr);
        QSignalSpy available(&m, &ItemModel::availableChanged);
        QSignalSpy reset(&m, &QAbstractItemModel::modelReset);
        QSignalSpy inserted(&m, &QAbstractItemModel::rowsInserted);
        QSignalSpy removed(&m, &QAbstractItemModel::rowsRemoved);
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        QSignalSpy count(&m, &ItemModel::countChanged);
        QSignalSpy keysRemoved(&m, &ItemModel::rowsKeysRemoved);
        QVERIFY(!m.available());

        m.setScanned({}); // available even when empty
        QVERIFY(m.available());
        QCOMPARE(available.count(), 1);
        QCOMPARE(reset.count(), 1);

        QList<ItemInfo> items;
        for (int i = 0; i < 10; ++i) {
            items.append(inFolder(u"f1"_s, u"item%1.sh"_s.arg(i)));
        }
        m.setScanned(items); // 10 new rows of 0: more than half → reset
        QCOMPARE(m.rowCount(), 10);
        QCOMPARE(reset.count(), 2);
        QCOMPARE(count.count(), 1);
        QCOMPARE(available.count(), 1);
        QCOMPARE(m.keys().constFirst(), items.at(0).key);

        // unchanged list: nothing at all
        QCoreApplication::processEvents();
        reset.clear();
        count.clear();
        changed.clear();
        inserted.clear();
        removed.clear();
        m.setScanned(items);
        QCoreApplication::processEvents();
        QCOMPARE(reset.count() + inserted.count() + removed.count() + changed.count() + count.count(), 0);

        // one field changes: exactly that role (plus the internal relevance marker for a filter input)
        QList<ItemInfo> next = items;
        next[3].comment = u"new comment"_s;
        m.setScanned(next);
        QCOMPARE(changed.count(), 1);
        QCOMPARE(changed.at(0).at(0).value<QModelIndex>().row(), 3);
        QCOMPARE(changed.at(0).at(1).value<QModelIndex>().row(), 3);
        QCOMPARE(publicRoles(changed.at(0).at(2)), QList<int>{ItemModel::CommentRole});
        QVERIFY(changed.at(0).at(2).value<QList<int>>().contains(kRelevantRole));
        changed.clear();
        next[4].executable = false; // two roles; not a filter input
        m.setScanned(next);
        QCOMPARE(changed.count(), 1);
        QCOMPARE(publicRoles(changed.at(0).at(2)), (QList<int>{ItemModel::ExecutableRole, ItemModel::CanMakeExecutableRole}));
        QVERIFY(!changed.at(0).at(2).value<QList<int>>().contains(kRelevantRole));
        changed.clear();
        next[5].scannedName = u"Renamed"_s;
        m.setScanned(next);
        QCOMPARE(publicRoles(changed.at(0).at(2)), (QList<int>{ItemModel::NameRole, ItemModel::ScannedNameRole}));
        changed.clear();

        // removals (rows 1, 2, 3 and 7): runs from the highest row down; appended inserts
        QList<ItemInfo> fewer;
        for (int i = 0; i < next.size(); ++i) {
            if (i != 1 && i != 2 && i != 3 && i != 7) {
                fewer.append(next.at(i));
            }
        }
        fewer.append(inFolder(u"f1"_s, u"new1.sh"_s));
        fewer.append(inFolder(u"f1"_s, u"new2.sh"_s));
        fewer.append(inFolder(u"f1"_s, u"new1.sh"_s)); // duplicate key: the first wins
        reset.clear();
        m.setScanned(fewer); // 4 removed + 2 added = 6 of 10: more than half → reset
        QCOMPARE(reset.count(), 1);
        QCOMPARE(m.rowCount(), 8);

        reset.clear();
        removed.clear();
        inserted.clear();
        keysRemoved.clear();
        QList<ItemInfo> again = fewer.mid(0, 8);
        const QString gone1 = again.at(1).key, gone2 = again.at(2).key, gone3 = again.at(5).key;
        again.removeAt(5);
        again.removeAt(2);
        again.removeAt(1);
        again.append(inFolder(u"f1"_s, u"new3.sh"_s));
        // 3 removed + 1 added of 8 = 4: not more than half → incremental
        m.setScanned(again);
        QCOMPARE(reset.count(), 0);
        QCOMPARE(removed.count(), 2);
        QCOMPARE(removed.at(0).at(1).toInt(), 5); // highest run first
        QCOMPARE(removed.at(0).at(2).toInt(), 5);
        QCOMPARE(removed.at(1).at(1).toInt(), 1);
        QCOMPARE(removed.at(1).at(2).toInt(), 2);
        QCOMPARE(inserted.count(), 1);
        QCOMPARE(inserted.at(0).at(1).toInt(), 5);
        QCOMPARE(inserted.at(0).at(2).toInt(), 5);
        QCOMPARE(m.keys(), (QStringList{again.at(0).key, again.at(1).key, again.at(2).key, again.at(3).key, again.at(4).key, again.at(5).key}));
        QCOMPARE(keysRemoved.count(), 1);
        QStringList goneKeys = keysRemoved.at(0).at(0).toStringList();
        goneKeys.sort();
        QStringList expectedGone{gone1, gone2, gone3};
        expectedGone.sort();
        QCOMPARE(goneKeys, expectedGone);
        QCOMPARE(m.rowOf(gone1), -1);
        QVERIFY(!m.contains(gone1));
        QVERIFY(!m.info(gone1));
        QCOMPARE(m.rowOf(again.at(5).key), 5);
        QCOMPARE(m.keyForItemId(again.at(5).itemId), again.at(5).key);
        QCOMPARE(m.keyForItemId(u"000000000000"_s), QString());
    }

    void chainRows()
    {
        ItemModel m(nullptr);
        const ItemInfo a = inFolder(u"f1"_s, u"a.sh"_s);
        const ItemInfo b = inFolder(u"f1"_s, u"b.sh"_s);
        m.setChains({chain(u"5be0c1aa"_s, u"Morning"_s, {a.key, b.key, u"/missing.sh"_s})});
        m.setScanned({a});
        QCOMPARE(m.rowCount(), 2);
        QCOMPARE(m.keys(), (QStringList{a.key, u"chain:5be0c1aa"_s}));
        const QString ck = u"chain:5be0c1aa"_s;
        QCOMPARE(role(m, ck, ItemModel::IsChainRole).toBool(), true);
        QCOMPARE(role(m, ck, ItemModel::KindRole).toString(), u"chain"_s);
        QCOMPARE(role(m, ck, ItemModel::KindToggleRole).toString(), u"chain"_s);
        QCOMPARE(role(m, ck, ItemModel::NameRole).toString(), u"Morning"_s);
        QCOMPARE(role(m, ck, ItemModel::IconFallbackRole).toString(), u"media-playlist-play"_s);
        QCOMPARE(role(m, ck, ItemModel::PathRole).toString(), QString());
        QCOMPARE(role(m, ck, ItemModel::FolderIdRole).toString(), QString());
        QCOMPARE(role(m, ck, ItemModel::FolderLabelRole).toString(), QString());
        QCOMPARE(role(m, ck, ItemModel::ExecutableRole).toBool(), true);
        QCOMPARE(role(m, ck, ItemModel::CanMakeExecutableRole).toBool(), false);
        QCOMPARE(role(m, ck, ItemModel::ChainStepsRole).toInt(), 3);
        QCOMPARE(role(m, ck, ItemModel::ChainMissingRole).toInt(), 2);
        QCOMPARE(role(m, a.key, ItemModel::ChainStepsRole).toInt(), 0);
        const QString itemId = QString::fromLatin1(QCryptographicHash::hash(ck.toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
        QCOMPARE(role(m, ck, ItemModel::ItemIdRole).toString(), itemId);
        QCOMPARE(m.keyForItemId(itemId), ck);
        const ItemInfo *ci = m.info(ck);
        QVERIFY(ci);
        QCOMPARE(ci->kind, Kind::Chain);
        QCOMPARE(ci->scannedName, u"Morning"_s);

        // a scanned insert goes before the chain rows; the missing count follows (coalesced)
        QSignalSpy inserted(&m, &QAbstractItemModel::rowsInserted);
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        m.setScanned({a, b});
        QCOMPARE(inserted.count(), 1);
        QCOMPARE(inserted.at(0).at(1).toInt(), 1);
        QCOMPARE(m.keys(), (QStringList{a.key, b.key, ck}));
        QCOMPARE(role(m, ck, ItemModel::ChainMissingRole).toInt(), 1);
        QTRY_VERIFY(!changed.isEmpty());
        QCOMPARE(changed.constLast().at(0).value<QModelIndex>().row(), 2);
        QCOMPARE(publicRoles(changed.constLast().at(2)), QList<int>{ItemModel::ChainMissingRole});

        // chains diff the same way: rename = dataChanged, add = appended, remove = removed
        changed.clear();
        m.setChains({chain(u"5be0c1aa"_s, u"Evening"_s, {a.key}), chain(u"11111111"_s, u"Other"_s, {})});
        QCOMPARE(m.rowCount(), 4);
        QCOMPARE(role(m, ck, ItemModel::NameRole).toString(), u"Evening"_s);
        QCOMPARE(role(m, ck, ItemModel::ChainStepsRole).toInt(), 1);
        QCOMPARE(m.keys().constLast(), u"chain:11111111"_s);
        m.setChains({chain(u"11111111"_s, u"Other"_s, {})});
        QCOMPARE(m.keys(), (QStringList{a.key, b.key, u"chain:11111111"_s}));
    }

    void mergedInfoWithExtracted()
    {
        Test::TempTree tree;
        const QString path = tree.write(u"Tool.AppImage"_s, "app", 0755);
        ItemInfo app = info(path, Kind::AppImage);
        app.hints.appImageType = 2;
        app.size = 3;
        app.mtimeNs = 1234;
        app.inode = 99;
        app.comment = QString();
        app.scannedName = u"Tool.AppImage"_s;
        // a valid cache entry on disk: the provider answers without a probe
        const QString dir = QFileInfo(qEnvironmentVariable("HOME")).absolutePath() + u"/icon-cache"_s;
        QDir().mkpath(dir);
        const QString key = IconProvider::cacheKey(app);
        QJsonObject probe{{u"v"_s, 1}, {u"name"_s, u"C Tool"_s}, {u"comment"_s, u"C comment"_s}, {u"version"_s, u"2.0"_s}, {u"terminal"_s, true}};
        QJsonObject entry{{u"v"_s, 1}, {u"extractor"_s, kExtractorVersion}, {u"path"_s, path}, {u"size"_s, u"3"_s}, {u"mtimeNs"_s, u"1234"_s},
                          {u"inode"_s, u"99"_s}, {u"probe"_s, probe}, {u"error"_s, QString()}, {u"icon"_s, true}, {u"desktop"_s, true}};
        QFile json(dir + u'/' + key + u".json"_s);
        QVERIFY(json.open(QIODevice::WriteOnly));
        json.write(QJsonDocument(entry).toJson());
        json.close();
        QFile png(dir + u'/' + key + u".png"_s);
        QVERIFY(png.open(QIODevice::WriteOnly));
        png.write("png");
        png.close();
        QFile desktop(dir + u'/' + key + u".desktop"_s);
        QVERIFY(desktop.open(QIODevice::WriteOnly));
        desktop.write("[Desktop Entry]\nType=Application\nName=Tool Deluxe\nComment=Does things\nIcon=tool\nTerminal=true\n");
        desktop.close();

        ItemModel m(nullptr);
        connect(m_icons.get(), &IconProvider::extracted, &m, [&m](const QString &itemKey) {
            m.applyExtracted(itemKey); // LaunchboxInstance's wiring
        });
        m.setScanned({app});
        QCOMPARE(role(m, app.key, ItemModel::NameRole).toString(), u"Tool.AppImage"_s);
        const QString iconBefore = role(m, app.key, ItemModel::IconSourceRole).toString(); // cached → reported later
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        QTRY_COMPARE(role(m, app.key, ItemModel::NameRole).toString(), u"Tool Deluxe"_s);
        QCOMPARE(role(m, app.key, ItemModel::ScannedNameRole).toString(), u"Tool Deluxe"_s);
        QCOMPARE(role(m, app.key, ItemModel::CommentRole).toString(), u"Does things"_s);
        QCOMPARE(role(m, app.key, ItemModel::VersionRole).toString(), u"2.0"_s);
        QCOMPARE(role(m, app.key, ItemModel::TerminalHintRole).toBool(), true);
        QCOMPARE(role(m, app.key, ItemModel::IconSourceRole).toString(), QUrl::fromLocalFile(dir + u'/' + key + u".png"_s).toString());
        QVERIFY(role(m, app.key, ItemModel::IconSourceRole).toString() != iconBefore);
        const ItemInfo *merged = m.info(app.key);
        QVERIFY(merged);
        QCOMPARE(merged->scannedName, u"Tool Deluxe"_s);
        QCOMPARE(merged->hints.defaultMode, u"terminal"_s);
        QCOMPARE(merged->version, u"2.0"_s);
        QCOMPARE(m.displayName(app.key), u"Tool Deluxe"_s);
        QTRY_VERIFY(!changed.isEmpty());
        QList<int> all;
        for (const auto &args : std::as_const(changed)) {
            all += publicRoles(args.at(2));
        }
        for (int r : {ItemModel::NameRole, ItemModel::ScannedNameRole, ItemModel::CommentRole, ItemModel::VersionRole, ItemModel::IconSourceRole,
                      ItemModel::TerminalHintRole}) {
            QVERIFY2(all.contains(r), qPrintable(QString::number(r)));
        }
    }

    void iconTriedAgainWhenItsToolAppears()
    {
        const QString probe = QFileInfo(qEnvironmentVariable("HOME")).absolutePath() + u"/no-probe"_s;
        const auto cleanup = qScopeGuard([&probe] {
            QFile::remove(probe);
        });
        Test::TempTree tree;
        for (const bool viaRefresh : {false, true}) {
            ItemInfo app = info(tree.write(viaRefresh ? u"b.AppImage"_s : u"a.AppImage"_s, "app", 0755), Kind::AppImage);
            app.hints.appImageType = 2;
            ItemModel m(nullptr);
            QSignalSpy extracted(m_icons.get(), &IconProvider::extracted);
            m.setScanned({app});
            QTRY_COMPARE(extracted.count(), 1); // "no-probe"
            m.invalidateEffective();
            m.refresh();
            QTest::qWait(50);
            QCOMPARE(extracted.count(), 1); // the tool is still missing: not asked again
            QFile script(probe);
            QVERIFY(script.open(QIODevice::WriteOnly));
            script.write("#!/bin/sh\nprintf '{\"v\":1,\"name\":\"Later\",\"error\":\"\"}'\n");
            script.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
            script.close();
            if (viaRefresh) {
                m.refresh();
            } else {
                m.invalidateEffective(); // what ToolProbe::changed calls
            }
            QTRY_COMPARE(extracted.count(), 2);
            QCOMPARE(m_icons->cached(IconProvider::cacheKey(app))->name, u"Later"_s);
            QVERIFY(script.remove());
        }
    }

    void refreshLooksForNewThemeIcons()
    {
        const QString icons = QFileInfo(qEnvironmentVariable("HOME")).absolutePath() + u"/late-icons"_s;
        auto write = [](const QString &path, const QByteArray &data) {
            QDir().mkpath(QFileInfo(path).absolutePath());
            QFile f(path);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(data);
        };
        write(icons + u"/slblate/index.theme"_s, "[Icon Theme]\nName=slblate\nDirectories=apps\n\n[apps]\nSize=48\nType=Fixed\n");
        QDir().mkpath(icons + u"/slblate/apps"_s);
        const QString themeBefore = QIcon::themeName();
        const QStringList pathsBefore = QIcon::themeSearchPaths();
        const auto restore = qScopeGuard([&] {
            QIcon::setThemeSearchPaths(pathsBefore);
            QIcon::setThemeName(themeBefore);
        });
        QIcon::setThemeSearchPaths({icons});
        QIcon::setThemeName(u"slblate"_s);
        ItemInfo launcher = info(u"/late/app.desktop"_s, Kind::Desktop);
        launcher.themeIcon = u"slb-late-app"_s;
        ItemModel m(nullptr);
        m.setScanned({launcher});
        QVERIFY(role(m, launcher.key, ItemModel::IconSourceRole).toString() != u"slb-late-app"_s);
        QImage image(48, 48, QImage::Format_ARGB32);
        image.fill(Qt::red);
        QVERIFY(image.save(icons + u"/slblate/apps/slb-late-app.png"_s));
        m.refresh();
        QCOMPARE(role(m, launcher.key, ItemModel::IconSourceRole).toString(), u"slb-late-app"_s);
    }

    void effectiveRoles()
    {
        ItemModel m(nullptr);
        const ItemInfo a = inFolder(u"f1"_s, u"a.sh"_s);
        m.setScanned({a});
        const EffectiveSettings expected = Settings::resolve(Settings::Layers(), a, Test::fakeTools());
        QCOMPARE(role(m, a.key, ItemModel::ModeRole).toString(), expected.runMode);
        QCOMPARE(role(m, a.key, ItemModel::RootRole).toBool(), expected.runAsRoot);
        QCOMPARE(role(m, a.key, ItemModel::ElevationMethodRole).toString(), expected.elevationMethod);
        QCOMPARE(role(m, a.key, ItemModel::ConfirmRole).toBool(), expected.confirmBeforeRun);
        QCOMPARE(role(m, a.key, ItemModel::PromptArgsRole).toBool(), expected.promptArgs);
        QCOMPARE(role(m, a.key, ItemModel::SingleInstanceRole).toBool(), expected.singleInstance);
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        m.invalidateEffective();
        QCOMPARE(changed.count(), 1);
        QCOMPARE(changed.at(0).at(0).value<QModelIndex>().row(), 0);
        QCOMPARE(changed.at(0).at(1).value<QModelIndex>().row(), 0);
        QCOMPARE(publicRoles(changed.at(0).at(2)), (QList<int>{ItemModel::ModeRole, ItemModel::RootRole, ItemModel::ElevationMethodRole,
                                                               ItemModel::ConfirmRole, ItemModel::PromptArgsRole, ItemModel::SingleInstanceRole}));
    }

    void effectiveRolesFollowTheStore()
    {
        ItemStore store;
        const ItemInfo a = inFolder(u"f1"_s, u"a.sh"_s);
        loadStore(store, {{u"runDefaults"_s, uR"({"runMode":"detached"})"_s}});
        ItemModel m(&store);
        m.setScanned({a});
        QCOMPARE(role(m, a.key, ItemModel::ModeRole).toString(), u"detached"_s);
        store.setConfig(u"runDefaults"_s, uR"({"runMode":"terminal"})"_s);
        QCOMPARE(role(m, a.key, ItemModel::ModeRole).toString(), u"detached"_s); // cached until invalidated
        m.invalidateEffective();
        QCOMPARE(role(m, a.key, ItemModel::ModeRole).toString(), u"terminal"_s);
        // an item override changes the cached value through overridesChanged
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        store.setOverrideField(a.key, u"settings.runMode"_s, u"detached"_s);
        m.overridesChanged({a.key});
        QTRY_VERIFY(!changed.isEmpty());
        QCOMPARE(role(m, a.key, ItemModel::ModeRole).toString(), u"detached"_s);
        QList<int> all;
        for (const auto &args : std::as_const(changed)) {
            all += publicRoles(args.at(2));
        }
        QVERIFY(all.contains(ItemModel::ModeRole));
        QVERIFY(all.contains(ItemModel::HasOverrideRole));
    }

    void selection()
    {
        ItemModel m(nullptr);
        QList<ItemInfo> items;
        for (int i = 0; i < 5; ++i) {
            items.append(inFolder(u"f1"_s, u"s%1.sh"_s.arg(i)));
        }
        m.setScanned(items);
        QSignalSpy sel(&m, &ItemModel::selectionChanged);
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        m.setSelected({items.at(3).key, items.at(1).key, u"/unknown"_s}, true);
        QCOMPARE(sel.count(), 1);
        QCOMPARE(m.selectedCount(), 2);
        QCOMPARE(m.selectedKeys(), (QStringList{items.at(1).key, items.at(3).key})); // model order
        QVERIFY(m.isSelected(items.at(1).key));
        QCOMPARE(role(m, items.at(3).key, ItemModel::SelectedRole).toBool(), true);
        QTRY_COMPARE(changed.count(), 2); // rows 1 and 3, not contiguous
        m.setSelected({items.at(3).key}, true); // no change → no signal
        QCOMPARE(sel.count(), 1);
        // survives other changes, drops removed keys
        QList<ItemInfo> next = items;
        next[0].comment = u"x"_s;
        m.setScanned(next);
        QCOMPARE(m.selectedCount(), 2);
        next.removeAt(3);
        m.setScanned(next);
        QCOMPARE(m.selectedKeys(), QStringList{items.at(1).key});
        QCOMPARE(sel.count(), 2);
        // re-added: not selected again
        m.setScanned(items);
        QCOMPARE(m.selectedKeys(), QStringList{items.at(1).key});
        m.setSelectedKeys({items.at(0).key, items.at(4).key});
        QCOMPARE(m.selectedKeys(), (QStringList{items.at(0).key, items.at(4).key}));
        m.clearSelection();
        QCOMPARE(m.selectedCount(), 0);
        QCOMPARE(sel.count(), 4);
        m.clearSelection();
        QCOMPARE(sel.count(), 4);
    }

    void perKeyStateAndCoalescing()
    {
        ItemModel m(nullptr);
        QList<ItemInfo> items;
        for (int i = 0; i < 6; ++i) {
            items.append(inFolder(u"f1"_s, u"c%1.sh"_s.arg(i)));
        }
        items[5] = info(u"/root/f1/c5.AppImage"_s, Kind::AppImage);
        m.setScanned(items);
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        ItemStats stats;
        stats.count = 3;
        stats.lastStartMs = 1000;
        stats.lastDurationMs = 50;
        stats.lastExitCode = 1;
        stats.lastOutcome = u"failed"_s;
        m.setRunning(items.at(1).key, 2, u"running"_s);
        m.setStats(items.at(2).key, stats);
        m.setFindings(items.at(3).key, u"safety"_s, {Finding{u"S05"_s, Severity::Warning, {u"/x"_s}}});
        m.setFindings(items.at(3).key, u"signature"_s, {Finding{u"S36"_s, Severity::Block, {}}});
        m.setLoginState(items.at(5).key, u"active"_s);
        m.setSignatureState(items.at(5).key, u"valid"_s);
        m.setSignatureState(items.at(0).key, u"valid"_s); // not an AppImage: the role stays ""
        m.setShortcutState(items.at(0).key, u"ok"_s); // no shortcut: the role stays ""
        m.setRunning(u"/unknown"_s, 1, u"running"_s);
        QCOMPARE(changed.count(), 0); // coalesced on a zero timer
        QTRY_COMPARE(changed.count(), 2); // rows 1–3 and row 5
        QCOMPARE(changed.at(0).at(0).value<QModelIndex>().row(), 1);
        QCOMPARE(changed.at(0).at(1).value<QModelIndex>().row(), 3);
        const QList<int> roles = publicRoles(changed.at(0).at(2));
        for (int r : {ItemModel::RunningRole, ItemModel::RunningCountRole, ItemModel::RunStateRole, ItemModel::RunCountRole, ItemModel::LastStartRole,
                      ItemModel::LastDurationRole, ItemModel::LastExitCodeRole, ItemModel::LastOutcomeRole, ItemModel::FindingsRole,
                      ItemModel::SeverityRole, ItemModel::BlockedRole}) {
            QVERIFY2(roles.contains(r), qPrintable(QString::number(r)));
        }
        QCOMPARE(changed.at(1).at(0).value<QModelIndex>().row(), 5);
        QCOMPARE(publicRoles(changed.at(1).at(2)), (QList<int>{ItemModel::LoginStateRole, ItemModel::SignatureRole}));

        QCOMPARE(role(m, items.at(1).key, ItemModel::RunningRole).toBool(), true);
        QCOMPARE(role(m, items.at(1).key, ItemModel::RunningCountRole).toInt(), 2);
        QCOMPARE(role(m, items.at(1).key, ItemModel::RunStateRole).toString(), u"running"_s);
        QCOMPARE(role(m, items.at(0).key, ItemModel::RunStateRole).toString(), QString());
        QCOMPARE(role(m, items.at(2).key, ItemModel::RunCountRole).toInt(), 3);
        QCOMPARE(role(m, items.at(2).key, ItemModel::LastStartRole).toDouble(), 1000.0);
        QCOMPARE(role(m, items.at(2).key, ItemModel::LastExitCodeRole).toInt(), 1);
        QCOMPARE(role(m, items.at(0).key, ItemModel::LastExitCodeRole).toInt(), -1);
        QCOMPARE(m.stats(items.at(2).key), stats);
        const QVariantList findings = role(m, items.at(3).key, ItemModel::FindingsRole).toList();
        QCOMPARE(findings.size(), 2);
        QCOMPARE(findings.at(0).toMap().value(u"code"_s).toString(), u"S05"_s);
        QCOMPARE(findings.at(0).toMap().value(u"severity"_s).toString(), u"warning"_s);
        QCOMPARE(findings.at(0).toMap().value(u"source"_s).toString(), u"safety"_s);
        QCOMPARE(findings.at(0).toMap().value(u"args"_s).toStringList(), QStringList{u"/x"_s});
        QCOMPARE(findings.at(1).toMap().value(u"source"_s).toString(), u"signature"_s);
        QCOMPARE(role(m, items.at(3).key, ItemModel::SeverityRole).toString(), u"block"_s);
        QCOMPARE(role(m, items.at(3).key, ItemModel::BlockedRole).toBool(), true);
        QCOMPARE(role(m, items.at(0).key, ItemModel::SeverityRole).toString(), QString());
        QCOMPARE(role(m, items.at(5).key, ItemModel::SignatureRole).toString(), u"valid"_s);
        QCOMPARE(role(m, items.at(0).key, ItemModel::SignatureRole).toString(), QString());
        QCOMPARE(role(m, items.at(5).key, ItemModel::LoginStateRole).toString(), u"active"_s);
        QCOMPARE(role(m, items.at(0).key, ItemModel::ShortcutStateRole).toString(), QString());

        // classification findings come first
        QList<ItemInfo> next = items;
        next[3].findings = {Finding{u"S15"_s, Severity::Info, {}}};
        m.setScanned(next);
        QCOMPARE(role(m, items.at(3).key, ItemModel::FindingsRole).toList().at(0).toMap().value(u"source"_s).toString(), u"classify"_s);

        // equal values: no signal
        changed.clear();
        m.setStats(items.at(2).key, stats);
        m.setRunning(items.at(1).key, 2, u"running"_s);
        QCoreApplication::processEvents();
        QCOMPARE(changed.count(), 0);

        // state for a key without a row is applied when the row appears; a removed row keeps it
        const ItemInfo late = inFolder(u"f1"_s, u"late.sh"_s);
        m.setStats(late.key, stats);
        m.setRunning(late.key, 1, u"starting"_s);
        QCOMPARE(m.stats(late.key), stats);
        next.append(late);
        m.setScanned(next);
        QCOMPARE(role(m, late.key, ItemModel::RunCountRole).toInt(), 3);
        QCOMPARE(role(m, late.key, ItemModel::RunStateRole).toString(), u"starting"_s);
        next.removeLast();
        m.setScanned(next);
        next.append(late);
        m.setScanned(next);
        QCOMPARE(role(m, late.key, ItemModel::RunCountRole).toInt(), 3);
    }

    void desktopRoles()
    {
        ItemModel m(nullptr);
        ItemInfo d = info(u"/root/f1/app.desktop"_s, Kind::Desktop);
        d.hints.desktopActions = {u"new-window"_s, u"private"_s};
        d.hints.desktopActionNames = {u"New Window"_s, u"Private Window"_s};
        d.hints.desktopTerminal = true;
        d.hints.desktopUntrusted = true;
        d.executable = false;
        ItemInfo link = info(u"/root/f1/site.desktop"_s, Kind::Desktop);
        link.hints.desktopIsLink = true;
        ItemInfo jar = info(u"/root/f1/tool.jar"_s, Kind::Jar);
        jar.executable = false;
        jar.fallbackIcon.clear();
        // a launcher the system installed: trusted without the execute bit (root-owned, 0644)
        ItemInfo system = info(u"/usr/share/applications/org.example.app.desktop"_s, Kind::Desktop);
        system.executable = false;
        system.hints.desktopUntrusted = false;
        ItemInfo tool = info(u"/root/f1/mytool"_s, Kind::Script);
        tool.hints.interpreterProgram = u"python3"_s;
        m.setScanned({d, link, jar, system, tool});
        const QVariantList actions = role(m, d.key, ItemModel::DesktopActionsRole).toList();
        QCOMPARE(actions.size(), 2);
        QCOMPARE(actions.at(1).toMap().value(u"id"_s).toString(), u"private"_s);
        QCOMPARE(actions.at(1).toMap().value(u"name"_s).toString(), u"Private Window"_s);
        QCOMPARE(role(m, d.key, ItemModel::TerminalHintRole).toBool(), true);
        QCOMPARE(role(m, d.key, ItemModel::UntrustedRole).toBool(), true);
        QCOMPARE(role(m, d.key, ItemModel::CanMakeExecutableRole).toBool(), true);
        QCOMPARE(role(m, system.key, ItemModel::CanMakeExecutableRole).toBool(), false); // nothing to fix, and not the user's file
        QCOMPARE(role(m, system.key, ItemModel::UntrustedRole).toBool(), false);
        QCOMPARE(role(m, link.key, ItemModel::IsLinkRole).toBool(), true);
        QCOMPARE(role(m, jar.key, ItemModel::CanMakeExecutableRole).toBool(), false); // not an executable kind
        QCOMPARE(role(m, jar.key, ItemModel::DesktopActionsRole).toList().size(), 0);
        QCOMPARE(role(m, tool.key, ItemModel::InterpreterProgramRole).toString(), u"python3"_s);
        QCOMPARE(role(m, jar.key, ItemModel::InterpreterProgramRole).toString(), QString());
        QCOMPARE(role(m, jar.key, ItemModel::IconFallbackRole).toString(), u"application-x-executable"_s);
        QCOMPARE(role(m, d.key, ItemModel::KindRole).toString(), u"desktop"_s);

        const QVariantMap all = m.get(d.key);
        QCOMPARE(all.size(), m.roleNames().size());
        QCOMPARE(all.value(u"name"_s).toString(), u"app.desktop"_s);
        QCOMPARE(all.value(u"desktopActions"_s).toList().size(), 2);
        QVERIFY(m.get(u"/nope"_s).isEmpty());
    }

    void matchOrder()
    {
        ItemModel m(nullptr);
        const ItemInfo ff = info(u"/root/f1/firefox"_s, Kind::Elf);
        const ItemInfo ffdev = info(u"/root/f1/firefox-dev"_s, Kind::Elf);
        const ItemInfo fire = info(u"/root/f1/firewall"_s, Kind::Elf);
        const ItemInfo web = info(u"/root/f1/my-firestarter"_s, Kind::Elf);
        const ItemInfo sub = info(u"/root/f1/campfire"_s, Kind::Elf);
        ItemInfo other = info(u"/root/f1/zzz"_s, Kind::Elf);
        other.comment = u"Starts a fire"_s;
        m.setScanned({other, sub, web, fire, ffdev, ff});
        ItemStats used;
        used.count = 9;
        m.setStats(fire.key, used);
        const QList<ItemModel::MatchHit> hits = m.match(Match::tokens(u"fire"), -1);
        QStringList keys;
        for (const auto &h : hits) {
            keys.append(m.keys().at(h.row));
        }
        // rank 0 (exact none; runCount desc, then name), rank 1, rank 2, rank 3
        QCOMPARE(keys, (QStringList{fire.key, ff.key, ffdev.key, web.key, sub.key, other.key}));
        QCOMPARE(hits.at(0).rank, 0);
        QCOMPARE(hits.at(3).rank, 1);
        QCOMPARE(hits.at(4).rank, 2);
        QCOMPARE(hits.at(5).rank, 3);
        const auto exact = m.match(Match::tokens(u"firefox"), 10);
        QCOMPARE(m.keys().at(exact.at(0).row), ff.key);
        QVERIFY(exact.at(0).exact);
        QCOMPARE(m.match(Match::tokens(u"fire"), 2).size(), 2);
        QCOMPARE(m.match(Match::tokens(u"nothing"), 5).size(), 0);
    }

    void folderAndKindTabs()
    {
        ItemModel m(nullptr);
        QCOMPARE(m.autoTabs(), u"folder"_s);
        QSignalSpy tabs(&m, &ItemModel::tabsChanged);
        const ItemInfo a = inFolder(u"f1"_s, u"a.sh"_s);
        const ItemInfo b = inFolder(u"f2"_s, u"b"_s, Kind::Elf);
        const ItemInfo c = inFolder(u"f2"_s, u"c.sh"_s);
        ItemInfo x = info(u"/elsewhere/x.sh"_s, Kind::Shell, u"extra"_s);
        x.relPath.clear();
        m.setScanned({a});
        QCOMPARE(tabIds(m), QStringList{u"all"_s}); // one folder: no folder tabs
        const QVariantMap all = tabById(m, u"all"_s);
        QCOMPARE(all.value(u"type"_s).toString(), u"all"_s);
        QCOMPARE(all.value(u"icon"_s).toString(), u"view-list-icons"_s);
        QCOMPARE(all.value(u"count"_s).toInt(), 1);
        QCOMPARE(all.value(u"editable"_s).toBool(), false);
        QVERIFY(all.contains(u"kindId"_s) && all.contains(u"name"_s));

        m.setScanned({a, b, c, x});
        m.setChains({chain(u"c0c0c0c0"_s, u"Chain"_s, {})});
        QCOMPARE(tabIds(m), (QStringList{u"all"_s, u"folder:f1"_s, u"folder:f2"_s, u"folder:extra"_s, u"chains"_s}));
        QCOMPARE(tabById(m, u"folder:f2"_s).value(u"count"_s).toInt(), 2);
        QCOMPARE(tabById(m, u"folder:f2"_s).value(u"name"_s).toString(), u"f2"_s); // directory name of the folder root
        QCOMPARE(tabById(m, u"folder:f2"_s).value(u"icon"_s).toString(), u"folder"_s);
        QCOMPARE(tabById(m, u"folder:extra"_s).value(u"type"_s).toString(), u"folder"_s);
        QCOMPARE(tabById(m, u"chains"_s).value(u"icon"_s).toString(), u"media-playlist-play"_s);
        QCOMPARE(tabById(m, u"chains"_s).value(u"count"_s).toInt(), 1);
        QCOMPARE(tabById(m, u"all"_s).value(u"count"_s).toInt(), 5);
        QCOMPARE(role(m, b.key, ItemModel::FolderLabelRole).toString(), u"f2"_s);
        QCOMPARE(m.tabsOf(m.rowOf(b.key)), (QStringList{u"all"_s, u"folder:f2"_s}));
        QCOMPARE(m.tabsOf(m.rowOf(x.key)), (QStringList{u"all"_s, u"folder:extra"_s}));
        QCOMPARE(m.tabsOf(m.rowOf(u"chain:c0c0c0c0"_s)), (QStringList{u"all"_s, u"chains"_s}));
        QCOMPARE(m.tabsOf(99), QStringList());
        // at most once per event-loop turn, and only on a difference
        tabs.clear();
        QTRY_COMPARE(tabs.count(), 1);
        QTest::qWait(20);
        QCOMPARE(tabs.count(), 1);
        m.setScanned({a, b, c, x});
        QTest::qWait(20);
        QCOMPARE(tabs.count(), 1);

        QSignalSpy autoTabs(&m, &ItemModel::autoTabsChanged);
        m.setAutoTabs(u"kind"_s);
        QCOMPARE(autoTabs.count(), 1);
        // kinds in enum order (elf, shell), chain last
        QCOMPARE(tabIds(m), (QStringList{u"all"_s, u"kind:elf"_s, u"kind:shell"_s, u"kind:chain"_s}));
        const QVariantMap kindTab = tabById(m, u"kind:shell"_s);
        QCOMPARE(kindTab.value(u"type"_s).toString(), u"kind"_s);
        QCOMPARE(kindTab.value(u"kindId"_s).toString(), u"shell"_s);
        QCOMPARE(kindTab.value(u"name"_s).toString(), QString());
        QCOMPARE(kindTab.value(u"icon"_s).toString(), QString());
        QCOMPARE(kindTab.value(u"count"_s).toInt(), 3);
        QCOMPARE(m.tabsOf(m.rowOf(b.key)), (QStringList{u"all"_s, u"kind:elf"_s}));
        QTRY_COMPARE(tabs.count(), 2);
        m.setAutoTabs(u"none"_s);
        QCOMPARE(tabIds(m), QStringList{u"all"_s});
        QCOMPARE(m.tabsOf(m.rowOf(b.key)), QStringList{u"all"_s});
        m.setAutoTabs(u"bogus"_s);
        QCOMPARE(m.autoTabs(), u"folder"_s);
        m.setAutoTabs(u"kind"_s);
        m.setScanned({a, c});
        m.setChains({});
        QCOMPARE(tabIds(m), QStringList{u"all"_s}); // one kind left: no kind tabs
    }

    void duplicateFolderLabels()
    {
        ItemModel m(nullptr);
        const QString home = QDir::homePath();
        ItemInfo a = info(home + u"/one/bin/a.sh"_s, Kind::Shell, u"d1"_s);
        ItemInfo b = info(u"/opt/two/bin/b.sh"_s, Kind::Shell, u"d2"_s);
        a.relPath = u"a.sh"_s;
        b.relPath = u"b.sh"_s;
        m.setScanned({a, b});
        QCOMPARE(role(m, a.key, ItemModel::FolderLabelRole).toString(), u"bin (~/one)"_s);
        QCOMPARE(role(m, b.key, ItemModel::FolderLabelRole).toString(), u"bin (/opt/two)"_s);
        ItemInfo x = info(u"/x/y.sh"_s, Kind::Shell, u"extra"_s);
        m.setScanned({a, b, x});
        QCOMPARE(role(m, x.key, ItemModel::FolderLabelRole).toString(), QStringLiteral("Added Files"));
    }

    void overridesFromTheStore()
    {
        Test::TempTree tree;
        const QString f1 = tree.mkdir(u"tools"_s);
        const ItemInfo a = info(tree.write(u"tools/a.sh"_s, "#!/bin/sh\n", 0755), Kind::Shell, u"3f9a01c2"_s);
        const ItemInfo b = info(tree.write(u"tools/b.sh"_s, "#!/bin/sh\n", 0755), Kind::Shell, u"3f9a01c2"_s);
        const ItemInfo c = info(tree.write(u"tools/c.sh"_s, "#!/bin/sh\n", 0755), Kind::Shell, u"3f9a01c2"_s);
        ItemStore store;
        const QString overrides = QString::fromUtf8(QJsonDocument(QJsonObject{
            {a.key, QJsonObject{{u"name"_s, u"Alpha"_s}, {u"icon"_s, u"document-save"_s}, {u"pinned"_s, true},
                                {u"groups"_s, QJsonArray{u"a1b2c3d4"_s, u"deadbeef"_s}}, {u"preset"_s, u"9f8e7d6c"_s},
                                {u"shortcut"_s, u"Meta+Alt+B"_s}, {u"runAtLogin"_s, QJsonObject{{u"enabled"_s, true}}}}},
            {b.key, QJsonObject{{u"hidden"_s, true}}},
            {u"/missing/key.sh"_s, QJsonObject{{u"pinned"_s, true}}},
        }).toJson(QJsonDocument::Compact));
        loadStore(store, {
            {u"folders"_s, uR"([{"id":"3f9a01c2","path":"%1","label":"My tools"}])"_s.arg(f1)},
            {u"groups"_s, uR"([{"id":"a1b2c3d4","name":"Network","icon":""},{"id":"0badc0de","name":"Empty","icon":"star"}])"_s},
            {u"presets"_s, uR"([{"id":"9f8e7d6c","name":"Games","icon":"","settings":{}}])"_s},
            {u"itemOverrides"_s, overrides},
        });
        ItemModel m(&store);
        m.setScanned({a, b, c});
        QCOMPARE(role(m, a.key, ItemModel::NameRole).toString(), u"Alpha"_s);
        QCOMPARE(role(m, a.key, ItemModel::ScannedNameRole).toString(), u"a.sh"_s);
        QCOMPARE(role(m, a.key, ItemModel::IconSourceRole).toString(), u"document-save"_s);
        QCOMPARE(role(m, a.key, ItemModel::PinnedRole).toBool(), true);
        QCOMPARE(role(m, a.key, ItemModel::GroupsRole).toStringList(), QStringList{u"a1b2c3d4"_s}); // unknown group dropped
        QCOMPARE(role(m, a.key, ItemModel::PresetIdRole).toString(), u"9f8e7d6c"_s);
        QCOMPARE(role(m, a.key, ItemModel::HasOverrideRole).toBool(), true);
        QCOMPARE(role(m, a.key, ItemModel::ShortcutRole).toString(), u"Meta+Alt+B"_s);
        QCOMPARE(role(m, a.key, ItemModel::RunAtLoginRole).toBool(), true);
        QCOMPARE(role(m, a.key, ItemModel::FolderLabelRole).toString(), u"My tools"_s);
        QCOMPARE(role(m, b.key, ItemModel::HiddenRole).toBool(), true);
        QCOMPARE(role(m, c.key, ItemModel::HasOverrideRole).toBool(), false);
        m.setShortcutState(a.key, u"conflict"_s);
        QCOMPARE(role(m, a.key, ItemModel::ShortcutStateRole).toString(), u"conflict"_s);
        m.setShortcutConflict(a.key, u"Overview (KWin)"_s);
        QCOMPARE(role(m, a.key, ItemModel::ShortcutConflictRole).toString(), u"Overview (KWin)"_s);
        QCOMPARE(m.get(a.key).value(u"shortcutConflict"_s).toString(), u"Overview (KWin)"_s);

        // tabs: custom groups always (even empty), after All; hidden rows not counted
        QCOMPARE(tabIds(m), (QStringList{u"all"_s, u"group:a1b2c3d4"_s, u"group:0badc0de"_s}));
        QCOMPARE(tabById(m, u"all"_s).value(u"count"_s).toInt(), 2);
        const QVariantMap group = tabById(m, u"group:a1b2c3d4"_s);
        QCOMPARE(group.value(u"type"_s).toString(), u"group"_s);
        QCOMPARE(group.value(u"name"_s).toString(), u"Network"_s);
        QCOMPARE(group.value(u"icon"_s).toString(), u"tag"_s);
        QCOMPARE(group.value(u"editable"_s).toBool(), true);
        QCOMPARE(group.value(u"count"_s).toInt(), 1);
        QCOMPARE(tabById(m, u"group:0badc0de"_s).value(u"count"_s).toInt(), 0);
        QCOMPARE(tabById(m, u"group:0badc0de"_s).value(u"icon"_s).toString(), u"star"_s);
        QCOMPARE(m.tabsOf(m.rowOf(a.key)), (QStringList{u"all"_s, u"group:a1b2c3d4"_s, u"folder:3f9a01c2"_s}));

        // hidden rows are not matched; group names are match text
        QCOMPARE(m.match(Match::tokens(u"b.sh"), 5).size(), 0);
        QCOMPARE(m.match(Match::tokens(u"network"), 5).size(), 1);

        // overridesChanged(keys): exactly the changed roles, coalesced
        QCoreApplication::processEvents(); // deliver the shortcut-state change above first
        QSignalSpy changed(&m, &QAbstractItemModel::dataChanged);
        store.setPinned({c.key}, true);
        m.overridesChanged({c.key});
        QTRY_COMPARE(changed.count(), 1);
        QCOMPARE(publicRoles(changed.at(0).at(2)), (QList<int>{ItemModel::PinnedRole, ItemModel::HasOverrideRole}));

        // group removal: membership disappears, tab goes
        store.removeGroup(u"a1b2c3d4"_s);
        m.groupsChanged();
        QCOMPARE(role(m, a.key, ItemModel::GroupsRole).toStringList(), QStringList());
        QCOMPARE(tabIds(m), (QStringList{u"all"_s, u"group:0badc0de"_s}));
        // preset removal: presetId empties on invalidateEffective (presetsChanged wiring)
        store.removePreset(u"9f8e7d6c"_s);
        m.invalidateEffective();
        QCOMPARE(role(m, a.key, ItemModel::PresetIdRole).toString(), QString());
    }

    void performanceGuard()
    {
        // 20 000 rows; setScanned without a change < 50 ms and match() < 10 ms on the build
        // machine, asserted ×10 as a regression guard. Timings go to the test log.
        ItemModel m(nullptr);
        QList<ItemInfo> items;
        items.reserve(20000);
        for (int i = 0; i < 20000; ++i) {
            ItemInfo it = info(u"/root/f%1/tool-%2.sh"_s.arg(i % 40).arg(i), Kind::Shell, u"f%1"_s.arg(i % 40));
            it.comment = u"Comment number %1"_s.arg(i);
            items.append(it);
        }
        QElapsedTimer t;
        t.start();
        m.setScanned(items);
        const qint64 first = t.elapsed();
        t.restart();
        m.setScanned(items);
        const qint64 unchanged = t.elapsed();
        const QStringList tokens = Match::tokens(u"tool 19"_s);
        t.restart();
        const auto hits = m.match(tokens, 50);
        const qint64 matchMs = t.elapsed();
        t.restart();
        const auto all = m.match(Match::tokens(u"comment"_s), -1);
        const qint64 matchAllMs = t.elapsed();
        qInfo("performance: first setScanned %lld ms, unchanged setScanned %lld ms, match(limit 50) %lld ms, match(all 20000 hits) %lld ms",
              first, unchanged, matchMs, matchAllMs);
        QCOMPARE(m.rowCount(), 20000);
        QCOMPARE(hits.size(), 50);
        QCOMPARE(all.size(), 20000);
        QVERIFY2(unchanged < 500, qPrintable(QString::number(unchanged)));
        QVERIFY2(matchMs < 100, qPrintable(QString::number(matchMs)));
    }
};

QTEST_MAIN(TestItemModel)
#include "tst_itemmodel.moc"
