// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_itemfiltermodel — ItemFilterModel: filtering by tab, kind and text (and hidden rows with a
// real store), every sort mode with the tie-breakers and the filter-text rank, live re-sorting when
// the source changes, pinned-first, manual order with new items appended, live move() with clamping
// into the pinned block, commitOrder() keeping invisible keys, cancelOrder(), moveToGroup(), live
// moves as row moves that keep the delegates of a real GridView (the dragged one owns the QDrag)
// through a drag-like move sequence, commit and cancel, a pending order across a hinted re-sort and
// an insert, the fallback of an unknown tab (not before the first scan), the four selection modes
// with the anchor, selectAll/selectedInOrder/selectedVisibleCount, and matchCounts.
//
// Pinned and hidden rows, groups and the stored manual order come from the real ItemStore.

#include <QAbstractItemModelTester>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QQmlComponent>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickWindow>
#include <QSignalSpy>
#include <QTest>

#include "apicheck.h"
#include "configmigration.h"
#include "fixtures.h"
#include "iconprovider.h"
#include "itemfiltermodel.h"
#include "itemmodel.h"
#include "itemstore.h"
#include "toolprobe.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
ItemInfo item(const QString &folderId, const QString &name, Kind kind = Kind::Shell)
{
    ItemInfo i = Test::item(u"/root/"_s + folderId + u'/' + name, kind);
    i.folderId = folderId;
    i.relPath = name;
    return i;
}

ChainDef chain(const QString &id, const QString &name)
{
    ChainDef c;
    c.id = id;
    c.name = name;
    return c;
}

QStringList names(const ItemFilterModel &f)
{
    QStringList out;
    for (int row = 0; row < f.rowCount(); ++row) {
        out.append(f.index(row, 0).data(ItemModel::NameRole).toString());
    }
    return out;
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

class TestItemFilterModel : public QObject
{
    Q_OBJECT

    std::unique_ptr<IconProvider> m_icons;
    std::unique_ptr<ToolProbe> m_tools;

    /// a.sh b.sh (f1), c (elf, f2), d.sh (f2), e.sh (extra), chain "Zed chain"
    QList<ItemInfo> basic() const
    {
        ItemInfo e = item(u"x"_s, u"e.sh"_s);
        e.folderId = u"extra"_s;
        e.relPath.clear();
        return {item(u"f1"_s, u"b.sh"_s), item(u"f2"_s, u"c"_s, Kind::Elf), item(u"f1"_s, u"a.sh"_s), item(u"f2"_s, u"d.sh"_s), e};
    }

private Q_SLOTS:
    void initTestCase()
    {
        const QString build = qEnvironmentVariable("SLB_BUILD_DIR");
        if (build.isEmpty() || !qEnvironmentVariable("HOME").startsWith(build + u'/')) {
            qFatal("tst_itemfiltermodel must run under ctest (scratch HOME below SLB_BUILD_DIR)");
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

    void defaultsAndAccessors()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        QCOMPARE(f.tabId(), u"all"_s);
        QCOMPARE(f.sortMode(), u"manual"_s);
        QCOMPARE(f.pinnedFirst(), true);
        QCOMPARE(f.showHidden(), false);
        QCOMPARE(f.kindFilter(), QStringList());
        QCOMPARE(f.canReorder(), true);
        QCOMPARE(f.reordering(), false);
        QCOMPARE(f.matchCounts(), QVariantMap());
        QCOMPARE(f.errorText(), QString());
        QVERIFY(!f.available());
        QSignalSpy available(&f, &ItemFilterModel::availableChanged);
        QSignalSpy count(&f, &ItemFilterModel::countChanged);
        m.setScanned(basic());
        QVERIFY(f.available());
        QCOMPARE(available.count(), 1);
        QCOMPARE(f.rowCount(), 5);
        QTRY_COMPARE(count.count(), 1); // once per event-loop turn
        QTest::qWait(10);
        QCOMPARE(count.count(), 1);
        f.setSortMode(u"name"_s);
        QCOMPARE(f.keyAt(0), u"/root/f1/a.sh"_s);
        QCOMPARE(f.firstKey(), u"/root/f1/a.sh"_s);
        QCOMPARE(f.keyAt(99), QString());
        QCOMPARE(f.keyAt(-1), QString());
        QCOMPARE(f.rowOf(u"/root/f2/c"_s), 2);
        QCOMPARE(f.rowOf(u"/nope"_s), -1);
        QCOMPARE(f.get(2).value(u"kind"_s).toString(), u"elf"_s);
        QVERIFY(f.get(42).isEmpty());
        QCOMPARE(f.visibleKeys().size(), 5);
        f.setSortMode(u"bogus"_s);
        QCOMPARE(f.sortMode(), u"name"_s);
    }

    void filterByTabKindText()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        f.setSortMode(u"name"_s);
        m.setScanned(basic());
        m.setChains({chain(u"c0c0c0c0"_s, u"Zed chain"_s)});
        QCOMPARE(names(f), (QStringList{u"a.sh"_s, u"b.sh"_s, u"c"_s, u"d.sh"_s, u"e.sh"_s, u"Zed chain"_s}));
        QSignalSpy tab(&f, &ItemFilterModel::tabIdChanged);
        f.setTabId(u"folder:f2"_s);
        QCOMPARE(tab.count(), 1);
        QCOMPARE(names(f), (QStringList{u"c"_s, u"d.sh"_s}));
        f.setTabId(u"folder:extra"_s);
        QCOMPARE(names(f), QStringList{u"e.sh"_s});
        f.setTabId(u"chains"_s);
        QCOMPARE(names(f), QStringList{u"Zed chain"_s});
        f.setTabId(u"all"_s);

        QSignalSpy kind(&f, &ItemFilterModel::kindFilterChanged);
        QSignalSpy reorder(&f, &ItemFilterModel::canReorderChanged);
        f.setKindFilter({u"elf"_s, u"chain"_s});
        QCOMPARE(kind.count(), 1);
        QCOMPARE(names(f), (QStringList{u"c"_s, u"Zed chain"_s}));
        f.setSortMode(u"manual"_s);
        QCOMPARE(f.canReorder(), false);
        f.setKindFilter({});
        QCOMPARE(f.canReorder(), true);
        QVERIFY(reorder.count() >= 1);

        f.setSortMode(u"name"_s);
        QSignalSpy text(&f, &ItemFilterModel::filterTextChanged);
        f.setFilterText(u"  D.SH "_s);
        QCOMPARE(text.count(), 1);
        QCOMPARE(names(f), QStringList{u"d.sh"_s});
        f.setFilterText(u"sh"_s); // rank 1 for every .sh name (after the dot)
        QCOMPARE(names(f), (QStringList{u"a.sh"_s, u"b.sh"_s, u"d.sh"_s, u"e.sh"_s}));
        f.setTabId(u"folder:f1"_s);
        QCOMPARE(names(f), (QStringList{u"a.sh"_s, u"b.sh"_s}));
        f.setFilterText({});
        f.setTabId(u"all"_s);
        QCOMPARE(f.rowCount(), 6);
    }

    void textRankOrdersFirst()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        f.setSortMode(u"name"_s);
        m.setScanned({item(u"f1"_s, u"campfire"_s, Kind::Elf), item(u"f1"_s, u"my-fire"_s, Kind::Elf), item(u"f1"_s, u"firewall"_s, Kind::Elf),
                      item(u"f1"_s, u"fire"_s, Kind::Elf), item(u"f1"_s, u"afire"_s, Kind::Elf)});
        f.setFilterText(u"fire"_s);
        // rank 0 with the exact name first, rank 1 (word start), rank 2 (substring) by name
        QCOMPARE(names(f), (QStringList{u"fire"_s, u"firewall"_s, u"my-fire"_s, u"afire"_s, u"campfire"_s}));
        QCOMPARE(f.firstKey(), u"/root/f1/fire"_s);
    }

    void sortModesAndLiveResort()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        QList<ItemInfo> items{item(u"f1"_s, u"b.sh"_s), item(u"f1"_s, u"c"_s, Kind::Elf), item(u"f1"_s, u"a.desktop"_s, Kind::Desktop),
                              item(u"f1"_s, u"d.sh"_s)};
        m.setScanned(items);
        m.setChains({chain(u"c0c0c0c0"_s, u"A chain"_s)});
        f.setSortMode(u"name"_s);
        QCOMPARE(names(f), (QStringList{u"A chain"_s, u"a.desktop"_s, u"b.sh"_s, u"c"_s, u"d.sh"_s}));
        f.setSortMode(u"kind"_s); // Kind enum order (elf, shell, desktop), chains last; then name
        QCOMPARE(names(f), (QStringList{u"c"_s, u"b.sh"_s, u"d.sh"_s, u"a.desktop"_s, u"A chain"_s}));

        auto stats = [](int count, qint64 last) {
            ItemStats s;
            s.count = count;
            s.lastStartMs = last;
            return s;
        };
        m.setStats(items.at(0).key, stats(5, 100)); // b.sh
        m.setStats(items.at(3).key, stats(5, 200)); // d.sh
        m.setStats(items.at(1).key, stats(9, 50)); // c
        f.setSortMode(u"mostUsed"_s); // count desc, then lastStartMs desc, then name
        QTRY_COMPARE(names(f), (QStringList{u"c"_s, u"d.sh"_s, u"b.sh"_s, u"A chain"_s, u"a.desktop"_s}));
        f.setSortMode(u"recent"_s); // lastStartMs desc, never run last (by name)
        QCOMPARE(names(f), (QStringList{u"d.sh"_s, u"b.sh"_s, u"c"_s, u"A chain"_s, u"a.desktop"_s}));
        // a run updates the order live (dynamic sort through the source's dataChanged)
        m.setStats(items.at(2).key, stats(1, 999)); // a.desktop
        QTRY_COMPARE(names(f).constFirst(), u"a.desktop"_s);
        f.setSortMode(u"mostUsed"_s);
        m.setStats(items.at(0).key, stats(20, 100));
        QTRY_COMPARE(names(f).constFirst(), u"b.sh"_s);
        // a rename re-sorts in name mode
        f.setSortMode(u"name"_s);
        QList<ItemInfo> renamed = items;
        renamed[3].scannedName = u"0 first"_s;
        m.setScanned(renamed);
        QTRY_COMPARE(names(f).constFirst(), u"0 first"_s);
        // numbers compare by value, case is ignored (also in the C locale of the tests)
        ItemModel m3(nullptr);
        ItemFilterModel f3(&m3, nullptr);
        f3.setSortMode(u"name"_s);
        m3.setScanned({item(u"f1"_s, u"Item10"_s), item(u"f1"_s, u"item2"_s), item(u"f1"_s, u"ITEM1"_s), item(u"f1"_s, u"b"_s)});
        QCOMPARE(names(f3), (QStringList{u"b"_s, u"ITEM1"_s, u"item2"_s, u"Item10"_s}));
        QLocale::setDefault(QLocale(QLocale::English, QLocale::UnitedStates)); // the ICU path
        ItemModel m4(nullptr);
        ItemFilterModel f4(&m4, nullptr);
        f4.setSortMode(u"name"_s);
        m4.setScanned({item(u"f1"_s, u"Item10"_s), item(u"f1"_s, u"item2"_s), item(u"f1"_s, u"ITEM1"_s), item(u"f1"_s, u"b"_s)});
        QLocale::setDefault(QLocale::system());
        QCOMPARE(names(f4), (QStringList{u"b"_s, u"ITEM1"_s, u"item2"_s, u"Item10"_s}));
        // equal names: the key decides
        QList<ItemInfo> same{item(u"f2"_s, u"x"_s), item(u"f1"_s, u"x"_s)};
        same[0].scannedName = same[1].scannedName = u"Same"_s;
        ItemModel m2(nullptr);
        ItemFilterModel f2(&m2, nullptr);
        f2.setSortMode(u"name"_s);
        m2.setScanned(same);
        QCOMPARE(f2.visibleKeys(), (QStringList{u"/root/f1/x"_s, u"/root/f2/x"_s}));
    }

    void liveMoveWithoutStore()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        m.setScanned(basic());
        // manual mode with no stored order = name order
        QCOMPARE(names(f), (QStringList{u"a.sh"_s, u"b.sh"_s, u"c"_s, u"d.sh"_s, u"e.sh"_s}));
        QSignalSpy reordering(&f, &ItemFilterModel::reorderingChanged);
        QSignalSpy removed(&f, &QAbstractItemModel::rowsRemoved);
        QVERIFY(f.move(0, 2));
        QCOMPARE(f.reordering(), true);
        QCOMPARE(reordering.count(), 1);
        QCOMPARE(names(f), (QStringList{u"b.sh"_s, u"c"_s, u"a.sh"_s, u"d.sh"_s, u"e.sh"_s}));
        QVERIFY(f.move(4, -10)); // clamped to 0
        QCOMPARE(names(f), (QStringList{u"e.sh"_s, u"b.sh"_s, u"c"_s, u"a.sh"_s, u"d.sh"_s}));
        QCOMPARE(reordering.count(), 1);
        QVERIFY(!f.move(1, 1));
        QVERIFY(!f.move(9, 1));
        QCOMPARE(removed.count(), 0); // row moves keep the delegates
        f.cancelOrder();
        QCOMPARE(f.reordering(), false);
        QCOMPARE(names(f), (QStringList{u"a.sh"_s, u"b.sh"_s, u"c"_s, u"d.sh"_s, u"e.sh"_s}));
        QVERIFY(f.move(0, 4));
        f.commitOrder(); // the committed order stays in effect
        QCOMPARE(f.reordering(), false);
        QCOMPARE(names(f), (QStringList{u"b.sh"_s, u"c"_s, u"d.sh"_s, u"e.sh"_s, u"a.sh"_s}));
        // not allowed with a filter text or another sort mode
        f.setFilterText(u"sh"_s);
        QVERIFY(!f.move(0, 1));
        f.setFilterText({});
        f.setSortMode(u"name"_s);
        QVERIFY(!f.canReorder());
        QVERIFY(!f.move(0, 1));
        // a pending order is cancelled by a tab or sort change and by a source reset
        f.setSortMode(u"manual"_s);
        QVERIFY(f.move(0, 1));
        f.setTabId(u"folder:f1"_s);
        QCOMPARE(f.reordering(), false);
        f.setTabId(u"all"_s);
        QVERIFY(f.move(0, 1));
        m.setScanned({item(u"f9"_s, u"q.sh"_s), item(u"f9"_s, u"r.sh"_s)}); // all rows change → reset
        QCOMPARE(f.reordering(), false);
        // moveToGroup on a non-group tab only reorders
        QVERIFY(!f.moveToGroup({u"/root/f9/r.sh"_s}, u"folder:f9"_s, 0)); // not the current tab
        QVERIFY(f.moveToGroup({u"/root/f9/r.sh"_s}, u"all"_s, 0));
        QCOMPARE(f.visibleKeys(), (QStringList{u"/root/f9/r.sh"_s, u"/root/f9/q.sh"_s}));
        f.setSortMode(u"name"_s);
        QVERIFY(!f.moveToGroup({u"/root/f9/r.sh"_s}, u"all"_s, 0)); // reordering not allowed
    }

    void liveMoveIsARowMove()
    {
        ItemStore store;
        loadStore(store, {});
        ItemModel m(&store);
        ItemFilterModel f(&m, &store);
        QAbstractItemModelTester tester(&f, QAbstractItemModelTester::FailureReportingMode::QtTest);
        connect(&store, &ItemStore::manualOrderChanged, &f, &ItemFilterModel::refresh); // as LaunchboxInstance does
        m.setScanned(basic());
        QCOMPARE(names(f), (QStringList{u"a.sh"_s, u"b.sh"_s, u"c"_s, u"d.sh"_s, u"e.sh"_s}));
        QPersistentModelIndex held(f.index(0, 0)); // a.sh

        QSignalSpy moved(&f, &QAbstractItemModel::rowsMoved);
        QSignalSpy layout(&f, &QAbstractItemModel::layoutChanged);
        QSignalSpy reset(&f, &QAbstractItemModel::modelReset);
        QSignalSpy removed(&f, &QAbstractItemModel::rowsRemoved);
        // what a drag over three cells does: every step is one row move
        QVERIFY(f.move(0, 1));
        QVERIFY(f.move(1, 3));
        QVERIFY(f.move(3, 2));
        QCOMPARE(moved.count(), 3);
        QCOMPARE(moved.at(1).at(1).toInt(), 1); // source row
        QCOMPARE(moved.at(1).at(4).toInt(), 4); // destination row (Qt's "before" convention)
        QCOMPARE(names(f), (QStringList{u"b.sh"_s, u"c"_s, u"a.sh"_s, u"d.sh"_s, u"e.sh"_s}));
        QCOMPARE(f.rowOf(u"/root/f1/a.sh"_s), 2);
        QCOMPARE(f.keyAt(2), u"/root/f1/a.sh"_s);
        QCOMPARE(held.row(), 2); // persistent indexes follow the row
        QCOMPARE(f.reordering(), true);

        // commit: the order is written and stays, without a layout change or reset
        f.commitOrder();
        QCOMPARE(f.reordering(), false);
        QCOMPARE(names(f), (QStringList{u"b.sh"_s, u"c"_s, u"a.sh"_s, u"d.sh"_s, u"e.sh"_s}));
        QCOMPARE(store.manualOrder(u"all"_s).mid(0, 3), (QStringList{u"/root/f1/b.sh"_s, u"/root/f2/c"_s, u"/root/f1/a.sh"_s}));
        QCOMPARE(held.row(), 2);
        QCOMPARE(layout.count(), 0);
        QCOMPARE(reset.count(), 0);
        QCOMPARE(removed.count(), 0);

        // cancel: the rows move back, again without a reset
        QVERIFY(f.move(4, 0));
        QCOMPARE(names(f).constFirst(), u"e.sh"_s);
        moved.clear();
        f.cancelOrder();
        QCOMPARE(f.reordering(), false);
        QCOMPARE(names(f), (QStringList{u"b.sh"_s, u"c"_s, u"a.sh"_s, u"d.sh"_s, u"e.sh"_s}));
        QCOMPARE(moved.count(), 1);
        QCOMPARE(layout.count(), 0);
        QCOMPARE(reset.count(), 0);

        // a hinted re-sort of the inner proxy (a sort input changed: e.sh pinned) keeps the pending
        // order with the delegates; cancelling then moves the rows into the new order
        QVERIFY(f.move(0, 3)); // b.sh after d.sh
        QSignalSpy changed(&f, &QAbstractItemModel::dataChanged);
        store.setPinned({u"/root/x/e.sh"_s}, true);
        m.overridesChanged({u"/root/x/e.sh"_s});
        QTRY_VERIFY(!changed.isEmpty()); // passed on after the inner re-sort
        QCOMPARE(changed.constFirst().at(0).toModelIndex().row(), 4);
        QVERIFY(f.index(4, 0).data(ItemModel::PinnedRole).toBool());
        QCOMPARE(f.reordering(), true);
        QCOMPARE(names(f), (QStringList{u"c"_s, u"a.sh"_s, u"d.sh"_s, u"b.sh"_s, u"e.sh"_s}));
        QCOMPARE(layout.count(), 0);
        QCOMPARE(reset.count(), 0);
        f.cancelOrder();
        QCOMPARE(names(f), (QStringList{u"e.sh"_s, u"b.sh"_s, u"c"_s, u"a.sh"_s, u"d.sh"_s}));
        QCOMPARE(reset.count(), 0);
        // a row added while a drag order is pending cancels it: the rows move back first
        QVERIFY(f.move(1, 4));
        QSignalSpy reordering(&f, &ItemFilterModel::reorderingChanged);
        QList<ItemInfo> more = basic();
        more.append(item(u"f1"_s, u"0.sh"_s));
        m.setScanned(more);
        QTRY_COMPARE(f.rowCount(), 6);
        QCOMPARE(f.reordering(), false);
        QCOMPARE(reordering.count(), 1);
        QCOMPARE(names(f), (QStringList{u"e.sh"_s, u"b.sh"_s, u"c"_s, u"a.sh"_s, u"d.sh"_s, u"0.sh"_s}));
    }

    void draggedDelegateSurvivesMoves()
    {
        ItemStore store;
        loadStore(store, {});
        ItemModel m(&store);
        ItemFilterModel f(&m, &store);
        connect(&store, &ItemStore::manualOrderChanged, &f, &ItemFilterModel::refresh);
        m.setScanned(basic());

        // the views' setup: a GridView whose delegates are created from the model, as ItemGridView
        QQmlEngine engine;
        QQmlComponent component(&engine);
        component.setData(R"(
            import QtQuick
            Window {
                id: win
                width: 400; height: 300; visible: true
                property alias view: grid
                property int created: 0
                property int destroyed: 0
                function delegateAt(row) { return grid.itemAtIndex(row); }
                GridView {
                    id: grid
                    anchors.fill: parent
                    cellWidth: 100; cellHeight: 100
                    delegate: Item {
                        required property int index
                        required property string key
                        width: 100; height: 100
                        Component.onCompleted: win.created++
                        Component.onDestruction: win.destroyed++
                    }
                }
            })"_ba,
                          QUrl());
        std::unique_ptr<QObject> root(component.createWithInitialProperties({}));
        QVERIFY2(root, qPrintable(component.errorString()));
        auto *window = qobject_cast<QQuickWindow *>(root.get());
        QVERIFY(window);
        root->property("view").value<QObject *>()->setProperty("model", QVariant::fromValue(static_cast<QObject *>(&f)));
        QVERIFY(QTest::qWaitForWindowExposed(window));
        QTRY_COMPARE(root->property("created").toInt(), 5);

        auto delegateAt = [&root](int row) {
            QVariant result;
            QMetaObject::invokeMethod(root.get(), "delegateAt", Q_RETURN_ARG(QVariant, result), Q_ARG(QVariant, row));
            return qobject_cast<QQuickItem *>(result.value<QObject *>());
        };
        auto settle = []() {
            QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete); // a released delegate would go here
            QTest::qWait(20);
        };
        QPointer<QQuickItem> dragged = delegateAt(0); // a.sh
        QVERIFY(dragged);
        QCOMPARE(dragged->property("key").toString(), u"/root/f1/a.sh"_s);

        // the moves of a drag: the dragged delegate moves along and is never recreated
        for (const auto &[from, to] : {std::pair{0, 1}, std::pair{1, 3}, std::pair{3, 2}}) {
            QVERIFY(f.move(from, to));
            settle();
            QVERIFY(dragged);
            QCOMPARE(dragged->property("index").toInt(), to);
            QCOMPARE(delegateAt(to), dragged.data());
        }
        f.commitOrder(); // inside the drop handler, while QDrag::exec() is still running
        settle();
        QVERIFY(dragged);
        QCOMPARE(dragged->property("index").toInt(), 2);
        QCOMPARE(dragged->property("key").toString(), u"/root/f1/a.sh"_s);

        QVERIFY(f.move(2, 4));
        settle();
        f.cancelOrder();
        settle();
        QVERIFY(dragged);
        QCOMPARE(dragged->property("index").toInt(), 2);
        QCOMPARE(root->property("destroyed").toInt(), 0);
        QCOMPARE(root->property("created").toInt(), 5);
    }

    void unknownTabFallsBack()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        QSignalSpy tab(&f, &ItemFilterModel::tabIdChanged);
        f.setTabId(u"folder:f2"_s); // before the first scan: kept (restored from ui.json)
        QCOMPARE(f.tabId(), u"folder:f2"_s);
        m.setScanned(basic());
        QCOMPARE(f.tabId(), u"folder:f2"_s);
        QCOMPARE(f.rowCount(), 2);
        f.setTabId(u"group:nope"_s);
        QCOMPARE(f.tabId(), u"all"_s);
        QCOMPARE(f.rowCount(), 5);
        f.setTabId(u"folder:f1"_s);
        tab.clear();
        m.setAutoTabs(u"kind"_s); // the folder tab disappears
        QTRY_COMPARE(f.tabId(), u"all"_s);
        QCOMPARE(tab.count(), 1);
        QCOMPARE(f.rowCount(), 5);
        f.setTabId(u"kind:elf"_s);
        QCOMPARE(f.rowCount(), 1);
        f.setTabId({});
        QCOMPARE(f.tabId(), u"all"_s);
    }

    void selectionModes()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        f.setSortMode(u"name"_s);
        m.setScanned(basic());
        const QStringList keys = f.visibleKeys(); // a b c d e
        QSignalSpy sel(&f, &ItemFilterModel::selectionChanged);
        f.select(keys.at(1), u"replace"_s);
        QCOMPARE(m.selectedKeys(), QStringList{keys.at(1)});
        QCOMPARE(f.anchorKey(), keys.at(1));
        QVERIFY(sel.count() >= 1);
        f.select(keys.at(3), u"range"_s); // b..d, anchor kept
        QCOMPARE(f.selectedInOrder(), (QStringList{keys.at(1), keys.at(2), keys.at(3)}));
        QCOMPARE(f.anchorKey(), keys.at(1));
        f.select(keys.at(0), u"range"_s); // a..b replaces
        QCOMPARE(f.selectedInOrder(), (QStringList{keys.at(0), keys.at(1)}));
        f.select(keys.at(4), u"toggle"_s);
        QCOMPARE(f.selectedInOrder(), (QStringList{keys.at(0), keys.at(1), keys.at(4)}));
        QCOMPARE(f.anchorKey(), keys.at(4));
        f.select(keys.at(3), u"rangeAdd"_s); // d..e added
        QCOMPARE(f.selectedInOrder(), (QStringList{keys.at(0), keys.at(1), keys.at(3), keys.at(4)}));
        f.select(keys.at(0), u"toggle"_s);
        QCOMPARE(f.selectedInOrder(), (QStringList{keys.at(1), keys.at(3), keys.at(4)}));
        // the anchor alone changes → selectionChanged
        sel.clear();
        f.select(keys.at(1), u"toggle"_s);
        f.select(keys.at(1), u"toggle"_s);
        QCOMPARE(f.anchorKey(), keys.at(1));
        QVERIFY(sel.count() >= 2);

        // selection survives a tab change; visible ones first in display order, then the rest in model order
        f.setTabId(u"folder:f2"_s); // c, d
        QCOMPARE(f.selectedVisibleCount(), 1);
        QCOMPARE(f.selectedInOrder(), (QStringList{keys.at(3), keys.at(1), keys.at(4)}));
        f.select(keys.at(2), u"range"_s); // anchor b not visible → replace
        QCOMPARE(m.selectedKeys(), QStringList{keys.at(2)});
        QCOMPARE(f.anchorKey(), keys.at(2));
        f.selectAll(); // adds the visible rows
        QCOMPARE(m.selectedCount(), 2);
        f.setTabId(u"all"_s);
        f.select(keys.at(0), u"toggle"_s);
        QCOMPARE(m.selectedCount(), 3);
        QCOMPARE(f.selectedVisibleCount(), 3);
        f.clearSelection();
        QCOMPARE(m.selectedCount(), 0);
        QCOMPARE(f.anchorKey(), QString());
        // with a range anchor that disappears from the view, range acts as replace
        f.select(keys.at(4), u"replace"_s);
        f.setFilterText(u"a.sh"_s);
        f.select(keys.at(0), u"range"_s);
        QCOMPARE(m.selectedKeys(), QStringList{keys.at(0)});
        QCOMPARE(f.selectedVisibleCount(), 1);
    }

    void matchCountsPerTab()
    {
        ItemModel m(nullptr);
        ItemFilterModel f(&m, nullptr);
        m.setScanned(basic());
        m.setChains({chain(u"c0c0c0c0"_s, u"shell chain"_s)});
        QCOMPARE(f.matchCounts(), QVariantMap());
        QSignalSpy counts(&f, &ItemFilterModel::matchCountsChanged);
        f.setFilterText(u"sh"_s);
        QTRY_COMPARE(counts.count(), 1);
        const QVariantMap c = f.matchCounts();
        QCOMPARE(c.value(u"all"_s).toInt(), 5);
        QCOMPARE(c.value(u"folder:f1"_s).toInt(), 2);
        QCOMPARE(c.value(u"folder:f2"_s).toInt(), 1);
        QCOMPARE(c.value(u"folder:extra"_s).toInt(), 1);
        QCOMPARE(c.value(u"chains"_s).toInt(), 1);
        f.setKindFilter({u"chain"_s});
        QTRY_COMPARE(f.matchCounts().value(u"all"_s).toInt(), 1);
        f.setKindFilter({});
        f.setFilterText({});
        QTRY_COMPARE(f.matchCounts(), QVariantMap());
        // the source changes while searching
        f.setFilterText(u"sh"_s);
        QList<ItemInfo> more = basic();
        more.append(item(u"f1"_s, u"z.sh"_s));
        m.setScanned(more);
        QTRY_COMPARE(f.matchCounts().value(u"folder:f1"_s).toInt(), 3);
    }

    void storeBacked()
    {
        const QList<ItemInfo> items = basic(); // b c a d e
        const QString a = items.at(2).key, b = items.at(0).key, c = items.at(1).key, d = items.at(3).key, e = items.at(4).key;
        const QString overrides = QString::fromUtf8(QJsonDocument(QJsonObject{
            {d, QJsonObject{{u"pinned"_s, true}}},
            {e, QJsonObject{{u"hidden"_s, true}}},
            {c, QJsonObject{{u"groups"_s, QJsonArray{u"a1b2c3d4"_s}}}},
        }).toJson(QJsonDocument::Compact));
        const QString order = QString::fromUtf8(QJsonDocument(QJsonObject{
            {u"all"_s, QJsonArray{c, u"/offline/k.sh"_s, b, e}},
        }).toJson(QJsonDocument::Compact));
        ItemStore store;
        loadStore(store, {{u"groups"_s, uR"([{"id":"a1b2c3d4","name":"Network","icon":""}])"_s},
                          {u"itemOverrides"_s, overrides},
                          {u"manualOrder"_s, order}});
        ItemModel m(&store);
        ItemFilterModel f(&m, &store);
        m.setScanned(items);
        // hidden excluded; pinned first; then the stored order (c, b), then the rest by name (a)
        QCOMPARE(f.visibleKeys(), (QStringList{d, c, b, a}));
        f.setShowHidden(true);
        QCOMPARE(f.visibleKeys(), (QStringList{d, c, b, e, a}));
        f.setShowHidden(false);
        f.setPinnedFirst(false);
        QCOMPARE(f.visibleKeys(), (QStringList{c, b, a, d}));
        f.setPinnedFirst(true);

        // move clamps into the pinned / unpinned block and never pins
        QVERIFY(!f.move(1, 0)); // c into the pinned block → clamped to 1 = no-op
        QVERIFY(f.move(0, 3) == false); // d is the only pinned row
        QVERIFY(f.move(3, 1)); // a before b... clamped inside the unpinned block
        QCOMPARE(f.visibleKeys(), (QStringList{d, a, c, b}));
        f.commitOrder();
        // visible order first, then the invisible keys of the old list (offline key, hidden e) in their order
        QCOMPARE(store.manualOrder(u"all"_s), (QStringList{d, a, c, b, u"/offline/k.sh"_s, e}));
        QCOMPARE(f.visibleKeys(), (QStringList{d, a, c, b}));

        // a group tab has its own order; moveToGroup adds membership and places the keys
        f.setTabId(u"group:a1b2c3d4"_s);
        QCOMPARE(f.visibleKeys(), QStringList{c});
        QVERIFY(f.moveToGroup({b}, u"group:a1b2c3d4"_s, 0));
        m.overridesChanged({b});
        QTRY_COMPARE(f.visibleKeys(), (QStringList{b, c}));
        QCOMPARE(store.manualOrder(u"group:a1b2c3d4"_s).mid(0, 2), (QStringList{b, c}));
        QVERIFY(store.override(b).value(u"groups"_s).toStringList().contains(u"a1b2c3d4"_s));

        // hidden rows are not counted while searching
        f.setTabId(u"all"_s);
        f.setFilterText(u"sh"_s);
        QTRY_COMPARE(f.matchCounts().value(u"all"_s).toInt(), 3); // a b d; e hidden; c has no "sh"
    }
};

QTEST_MAIN(TestItemFilterModel)
#include "tst_itemfiltermodel.moc"
