// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemFilterModel — the model the views use: one tab, the filter text, sorting with pinned-first,
// manual order per tab, live drag reorder, and the selection operations that need the visible
// order.
//
//  * Filter: tab membership (ItemModel::tabsOf), hidden rows only with showHidden, kindFilter,
//    filterText through Match::rank (tokens computed once per change).
//  * Order: rank with a filter text → pinned first → sortMode (name, manual, mostUsed, recent,
//    kind) → collation key of the name → key. Manual order comes from ItemStore::manualOrder(tabId)
//    with unknown keys after the listed ones in name order.
//  * Live drag: move(from, to) keeps a pending order (clamped into the pinned/unpinned block) and
//    reports it as a row move, so the views move their delegates instead of recreating them (the
//    dragged delegate owns the running QDrag); commitOrder() writes it with the invisible keys
//    kept; cancelOrder() moves the rows back.
//  * Structure: a QAbstractProxyModel over an internal QSortFilterProxyModel that filters and
//    sorts. The outer layer only permutes rows while a drag order is pending (identity otherwise).
//  * An unknown tab id falls back to "all" (tabIdChanged), checked on tabsChanged and setTabId.
//  * Selection modes replace / toggle / range / rangeAdd; the set lives in ItemModel.

#pragma once

#include <QObject>
#include <QQmlEngine>
#include <QAbstractProxyModel>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <memory>

namespace SLB
{
class ItemModel;
class ItemStore;

class ItemFilterModel : public QAbstractProxyModel
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: == source available.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    /// STATE: always "".
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: number of visible rows.
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)
    /// INPUT: tab id; unknown id → "all".
    Q_PROPERTY(QString tabId READ tabId WRITE setTabId NOTIFY tabIdChanged)
    /// INPUT: search text (session state).
    Q_PROPERTY(QString filterText READ filterText WRITE setFilterText NOTIFY filterTextChanged)
    /// INPUT: "name" | "manual" | "mostUsed" | "recent" | "kind".
    Q_PROPERTY(QString sortMode READ sortMode WRITE setSortMode NOTIFY sortModeChanged)
    /// INPUT, default true.
    Q_PROPERTY(bool pinnedFirst READ pinnedFirst WRITE setPinnedFirst NOTIFY pinnedFirstChanged)
    /// INPUT, default false.
    Q_PROPERTY(bool showHidden READ showHidden WRITE setShowHidden NOTIFY showHiddenChanged)
    /// INPUT: kind toggle ids; [] = all.
    Q_PROPERTY(QStringList kindFilter READ kindFilter WRITE setKindFilter NOTIFY kindFilterChanged)
    /// STATE: sortMode manual && filterText empty && kindFilter empty.
    Q_PROPERTY(bool canReorder READ canReorder NOTIFY canReorderChanged)
    /// STATE: a drag order is pending (move() called, not committed).
    Q_PROPERTY(bool reordering READ reordering NOTIFY reorderingChanged)
    /// STATE: tabId → rows passing filterText+kindFilter+hidden; {} when filterText is empty.
    Q_PROPERTY(QVariantMap matchCounts READ matchCounts NOTIFY matchCountsChanged)
    /// STATE: selected rows that are visible.
    Q_PROPERTY(int selectedVisibleCount READ selectedVisibleCount NOTIFY selectionChanged)
    /// STATE: range anchor key.
    Q_PROPERTY(QString anchorKey READ anchorKey NOTIFY selectionChanged)

public:
    explicit ItemFilterModel(ItemModel *source, ItemStore *store, QObject *parent = nullptr);
    ~ItemFilterModel() override;

    bool available() const;
    QString errorText() const;
    QString tabId() const;
    void setTabId(const QString &tabId);
    QString filterText() const;
    void setFilterText(const QString &filterText);
    QString sortMode() const;
    void setSortMode(const QString &sortMode);
    bool pinnedFirst() const;
    void setPinnedFirst(bool pinnedFirst);
    bool showHidden() const;
    void setShowHidden(bool showHidden);
    QStringList kindFilter() const;
    void setKindFilter(const QStringList &kindFilter);
    bool canReorder() const;
    bool reordering() const;
    QVariantMap matchCounts() const;
    int selectedVisibleCount() const;
    QString anchorKey() const;

    Q_INVOKABLE QString keyAt(int row) const; // "" if out of range
    Q_INVOKABLE int rowOf(const QString &key) const; // -1 if not visible
    Q_INVOKABLE QVariantMap get(int row) const; // ItemModel::get(keyAt(row))
    Q_INVOKABLE QString firstKey() const; // Enter in the filter field
    Q_INVOKABLE QStringList visibleKeys() const; // current order
    // reorder (manual mode)
    Q_INVOKABLE bool move(int from, int to); // live, while dragging; false when !canReorder or clamped to no-op
    Q_INVOKABLE void commitOrder(); // → ItemStore::setManualOrder(tabId, …)
    Q_INVOKABLE void cancelOrder(); // drop the pending drag order
    Q_INVOKABLE bool moveToGroup(const QStringList &keys, const QString &groupTabId, int beforeRow); // drop on a group tab / position
    // selection
    Q_INVOKABLE void select(const QString &key, const QString &mode); // mode: "replace" | "toggle" | "range" | "rangeAdd"
    Q_INVOKABLE void selectAll(); // all visible rows (adds)
    Q_INVOKABLE void clearSelection();
    Q_INVOKABLE QStringList selectedInOrder() const; // selected keys: visible ones in display order, then the others in model order
    Q_INVOKABLE void refresh(); // re-sort and re-filter

    // QAbstractProxyModel: a flat list over the internal sort/filter proxy
    QModelIndex index(int row, int column, const QModelIndex &parent = QModelIndex()) const override;
    QModelIndex parent(const QModelIndex &child) const override;
    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QModelIndex mapToSource(const QModelIndex &proxyIndex) const override; // → the internal proxy
    QModelIndex mapFromSource(const QModelIndex &sourceIndex) const override;
    void setSourceModel(QAbstractItemModel *model) override; // sets the source of the internal proxy

Q_SIGNALS:
    void availableChanged();
    void errorTextChanged();
    void countChanged();
    void tabIdChanged();
    void filterTextChanged();
    void sortModeChanged();
    void pinnedFirstChanged();
    void showHiddenChanged();
    void kindFilterChanged();
    void canReorderChanged();
    void reorderingChanged();
    void matchCountsChanged();
    void selectionChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
