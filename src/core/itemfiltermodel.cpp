// SPDX-License-Identifier: GPL-2.0-or-later
//
// See itemfiltermodel.h. The proxy the views use: one tab, the filter text, the sort order with
// pinned-first, manual order per tab, live drag reorder and the selection operations that need the
// visible order.
//
// Implementation notes:
//  * Two layers. An internal QSortFilterProxyModel (SortFilter) filters and sorts; ItemFilterModel
//    is a flat QAbstractProxyModel over it that forwards its signals. While a drag order is
//    pending, the outer layer holds a permutation (outer row → inner row) and reports every live
//    move() as beginMoveRows/endMoveRows: a re-sort of the inner proxy would be a layoutChanged
//    without hint, which QQmlDelegateModel treats as a reset, destroying the dragged delegate
//    together with its DragArea and the running QDrag.
//  * commitOrder() writes the order and re-sorts the inner proxy while the permutation is dropped
//    in the same step; the visible order does not change, so the outer layer emits nothing.
//    cancelOrder(), and any inner insert/remove or unhinted layout change while a drag order is
//    pending, first move the rows back (no reset). A hinted inner re-sort (VerticalSortHint, from
//    a sort input's dataChanged) keeps the pending order: the permutation is rebuilt by key.
//  * The inner proxy's sortRole and filterRole are an internal marker role (Qt::UserRole + 903) that
//    ItemModel adds to every dataChanged touching a filter or sort input (name, match text, kind,
//    pinned, hidden, groups, run count, last start). Dynamic sorting then re-sorts and re-filters
//    exactly those changes. The folded strings and the collation position come from ItemModel's
//    internal roles (+900 folded name, +901 folded match text, +902 collation position), so no
//    string is folded per comparison.
//  * The manual order of the current tab is kept as key → position; keys not listed get INT_MAX
//    and fall through to the name order.
//  * The fallback of an unknown tab to "all" is checked only once the source is available: a tab
//    restored from ui.json before the first scan would otherwise be dropped.
//  * countChanged, matchCountsChanged and the selection signal for visibility changes are
//    coalesced on zero timers.

#include "itemfiltermodel.h"

#include <QPointer>
#include <QSet>
#include <QSortFilterProxyModel>
#include <QTimer>

#include <algorithm>
#include <climits>
#include <set>
#include <utility>

#include "itemmodel.h"
#include "itemstore.h"

using namespace Qt::StringLiterals;

namespace SLB
{
namespace
{
// Internal roles of ItemModel (itemmodel.cpp uses the same numbers).
constexpr int kFoldedNameRole = Qt::UserRole + 900;
constexpr int kFoldedOtherRole = Qt::UserRole + 901;
constexpr int kNameOrderRole = Qt::UserRole + 902;
constexpr int kRelevantRole = Qt::UserRole + 903;

constexpr int kMaxManualOrder = 5000;

bool validSortMode(const QString &mode)
{
    return mode == QLatin1String("name") || mode == QLatin1String("manual") || mode == QLatin1String("mostUsed") || mode == QLatin1String("recent")
        || mode == QLatin1String("kind");
}
}

struct ItemFilterModel::Private {
    /// The inner layer: filter and order by the state in Private.
    class SortFilter : public QSortFilterProxyModel
    {
    public:
        explicit SortFilter(const Private *owner)
            : p(owner)
        {
        }

    protected:
        bool filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const override;
        bool lessThan(const QModelIndex &left, const QModelIndex &right) const override;

    private:
        const Private *p;
    };

    /// How the outer layer passes on the inner layout change in progress.
    enum class Layout {
        Forward, // the same signals, persistent indexes remapped
        Keep, // hinted re-sort while a drag order is pending: the outer rows stay, by key
        Commit, // commitOrder(): the permutation goes, the outer rows stay
    };

    ItemFilterModel *q = nullptr;
    QPointer<ItemModel> source;
    QPointer<ItemStore> store;
    std::unique_ptr<SortFilter> inner;

    QString tabId = u"all"_s;
    QString filterText;
    QStringList tokens;
    QString sortMode = u"manual"_s; // main.xml default
    bool pinnedFirst = true;
    bool showHidden = false;
    QStringList kindFilter;
    QSet<QString> kindSet;

    mutable QHash<QString, int> manualPos; // loaded lazily for the current tab
    mutable bool manualDirty = true;
    // the pending drag order as outer row → inner row, and inner row → outer row; empty
    // when no drag order is pending
    QList<int> perm;
    QList<int> inv;
    bool committing = false;
    bool resetDropped = false;
    Layout layout = Layout::Forward;
    QStringList layoutKeys;
    QModelIndexList layoutProxy;
    QList<QPersistentModelIndex> layoutInner;
    QString anchor;

    mutable QVariantMap matchCounts;
    mutable bool matchDirty = true;
    QVariantMap matchEmitted;
    QTimer matchTimer;

    int lastCount = -1;
    int lastSelectedVisible = -1;
    QTimer countTimer;

    bool canReorder() const
    {
        return sortMode == QLatin1String("manual") && filterText.isEmpty() && kindFilter.isEmpty();
    }

    void loadManual() const
    {
        manualPos.clear();
        manualDirty = false;
        if (!store) {
            return;
        }
        const QStringList order = store->manualOrder(tabId);
        manualPos.reserve(order.size());
        for (qsizetype i = 0; i < order.size(); ++i) {
            if (!manualPos.contains(order.at(i))) {
                manualPos.insert(order.at(i), int(i));
            }
        }
    }

    void setManualFrom(const QStringList &order)
    {
        manualDirty = false;
        manualPos.clear();
        for (qsizetype i = 0; i < order.size(); ++i) {
            if (!manualPos.contains(order.at(i))) {
                manualPos.insert(order.at(i), int(i));
            }
        }
    }

    bool pending() const
    {
        return !perm.isEmpty();
    }

    int toInner(int outerRow) const
    {
        return perm.isEmpty() ? outerRow : perm.value(outerRow, -1);
    }

    int toOuter(int innerRow) const
    {
        return inv.isEmpty() ? innerRow : inv.value(innerRow, -1);
    }

    void startPending()
    {
        const int n = inner->rowCount();
        perm.resize(n);
        inv.resize(n);
        for (int i = 0; i < n; ++i) {
            perm[i] = inv[i] = i;
        }
    }

    void updateInverse(int from, int to)
    {
        for (int i = std::min(from, to); i <= std::max(from, to); ++i) {
            inv[perm.at(i)] = i;
        }
    }

    /// Moves the outer rows back into the inner order with beginMoveRows/endMoveRows, so the views
    /// keep their delegates, and drops the permutation (no signal of its own). The rows of a longest
    /// increasing run stay; each other row moves once (one move after a drag of one row).
    void unwind()
    {
        const int n = int(perm.size());
        // longest increasing subsequence of perm (patience sorting), as a set of inner rows
        QList<int> tails; // tails[k] = outer row ending the best run of length k + 1
        QList<int> prev(n, -1);
        for (int i = 0; i < n; ++i) {
            const auto it = std::lower_bound(tails.begin(), tails.end(), perm.at(i), [this](int outer, int value) {
                return perm.at(outer) < value;
            });
            const qsizetype k = it - tails.begin();
            prev[i] = k > 0 ? tails.at(k - 1) : -1;
            if (it == tails.end()) {
                tails.append(i);
            } else {
                *it = i;
            }
        }
        std::set<int> settled; // inner rows that are in order relative to each other
        for (int i = tails.isEmpty() ? -1 : tails.constLast(); i >= 0; i = prev.at(i)) {
            settled.insert(perm.at(i));
        }
        for (int row = 0; row < n; ++row) {
            if (settled.count(row)) {
                continue;
            }
            const auto next = settled.upper_bound(row);
            const int at = inv.at(row);
            const int before = next == settled.end() ? n : inv.at(*next); // Qt's destination: the row to insert before
            if (before != at && before != at + 1) {
                const int to = before > at ? before - 1 : before;
                q->beginMoveRows(QModelIndex(), at, at, QModelIndex(), before);
                perm.move(at, to);
                updateInverse(at, to);
                q->endMoveRows();
            }
            settled.insert(row);
        }
        Q_ASSERT(std::is_sorted(perm.cbegin(), perm.cend()));
        perm.clear();
        inv.clear();
    }

    bool dropPending()
    {
        if (perm.isEmpty()) {
            return false;
        }
        unwind();
        Q_EMIT q->reorderingChanged();
        return true;
    }

    /// The pending order again after a hinted inner re-sort: the same keys at the same outer rows.
    bool rebuildPerm(const QStringList &keys)
    {
        const int n = inner->rowCount();
        if (!source || keys.size() != n) {
            return false;
        }
        QList<int> next(n, -1);
        QList<int> back(n, -1);
        for (int row = 0; row < n; ++row) {
            const int sourceRow = source->rowOf(keys.at(row));
            const QModelIndex idx = sourceRow < 0 ? QModelIndex() : inner->mapFromSource(source->index(sourceRow));
            if (!idx.isValid() || back.at(idx.row()) >= 0) {
                return false;
            }
            next[row] = idx.row();
            back[idx.row()] = row;
        }
        perm = std::move(next);
        inv = std::move(back);
        return true;
    }

    void invalidate()
    {
        inner->invalidate();
    }

    void scheduleCounts()
    {
        if (!countTimer.isActive()) {
            countTimer.start(0);
        }
    }

    void scheduleMatchCounts()
    {
        matchDirty = true;
        if (!matchTimer.isActive()) {
            matchTimer.start(0);
        }
    }

    /// Everything the filter checks but the tab.
    bool passesExceptTab(int sourceRow) const
    {
        const QModelIndex idx = source->index(sourceRow);
        if (!showHidden && idx.data(ItemModel::HiddenRole).toBool()) {
            return false;
        }
        if (!kindSet.isEmpty() && !kindSet.contains(idx.data(ItemModel::KindToggleRole).toString())) {
            return false;
        }
        if (!tokens.isEmpty() && Match::rank(tokens, idx.data(kFoldedNameRole).toString(), idx.data(kFoldedOtherRole).toString()) < 0) {
            return false;
        }
        return true;
    }

    QVariantMap computeMatchCounts() const
    {
        QVariantMap counts;
        if (filterText.isEmpty() || !source) {
            return counts;
        }
        QHash<QString, int> n;
        const int rows = source->rowCount();
        for (int row = 0; row < rows; ++row) {
            if (!passesExceptTab(row)) {
                continue;
            }
            const QStringList tabs = source->tabsOf(row);
            for (const QString &t : tabs) {
                n[t] += 1;
            }
        }
        for (auto it = n.constBegin(); it != n.constEnd(); ++it) {
            counts.insert(it.key(), it.value());
        }
        return counts;
    }

    /// An unknown tab id switches to "all" (only once the source has scanned).
    void checkTab()
    {
        if (!source || !source->available() || tabId == QLatin1String("all")) {
            return;
        }
        const QVariantList tabs = source->tabs();
        for (const QVariant &t : tabs) {
            if (t.toMap().value(u"id"_s).toString() == tabId) {
                return;
            }
        }
        tabId = u"all"_s;
        dropPending();
        loadManual();
        invalidate();
        scheduleCounts();
        Q_EMIT q->tabIdChanged();
    }

    int manualPosition(const QString &key) const
    {
        if (manualDirty) {
            loadManual();
        }
        return manualPos.value(key, INT_MAX);
    }

    /// Writes `order` (visible keys in their new order) followed by the stored keys that are not in
    /// it, in their old relative order, capped at kMaxManualOrder.
    void writeOrder(QStringList order)
    {
        const QSet<QString> listed(order.cbegin(), order.cend());
        if (store) {
            const QStringList old = store->manualOrder(tabId);
            for (const QString &k : old) {
                if (!listed.contains(k)) {
                    order.append(k);
                }
            }
        }
        if (order.size() > kMaxManualOrder) {
            order.resize(kMaxManualOrder);
        }
        setManualFrom(order); // first: the store's manualOrderChanged may re-sort right away
        if (store) {
            store->setManualOrder(tabId, order);
        }
    }
};

ItemFilterModel::ItemFilterModel(ItemModel *source, ItemStore *store, QObject *parent)
    : QAbstractProxyModel(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->source = source;
    d->store = store;
    d->countTimer.setSingleShot(true);
    d->matchTimer.setSingleShot(true);

    d->inner = std::make_unique<Private::SortFilter>(d.get());
    Private::SortFilter *inner = d->inner.get();
    inner->setSortRole(kRelevantRole);
    inner->setFilterRole(kRelevantRole);
    inner->setDynamicSortFilter(true);
    inner->setSourceModel(source);
    inner->sort(0);
    QAbstractProxyModel::setSourceModel(inner);

    // the inner layer's changes, passed on through the permutation (see the notes at the top)
    connect(inner, &QAbstractItemModel::rowsAboutToBeInserted, this, [this](const QModelIndex &parent, int first, int last) {
        if (!parent.isValid()) {
            d->dropPending();
            beginInsertRows(QModelIndex(), first, last);
        }
    });
    connect(inner, &QAbstractItemModel::rowsInserted, this, [this](const QModelIndex &parent) {
        if (!parent.isValid()) {
            endInsertRows();
        }
    });
    connect(inner, &QAbstractItemModel::rowsAboutToBeRemoved, this, [this](const QModelIndex &parent, int first, int last) {
        if (!parent.isValid()) {
            d->dropPending();
            beginRemoveRows(QModelIndex(), first, last);
        }
    });
    connect(inner, &QAbstractItemModel::rowsRemoved, this, [this](const QModelIndex &parent) {
        if (!parent.isValid()) {
            endRemoveRows();
        }
    });
    connect(inner, &QAbstractItemModel::modelAboutToBeReset, this, [this]() {
        d->resetDropped = d->pending(); // a source reset cancels a pending drag order
        d->perm.clear();
        d->inv.clear();
        beginResetModel();
    });
    connect(inner, &QAbstractItemModel::modelReset, this, [this]() {
        endResetModel();
        if (d->resetDropped) {
            d->resetDropped = false;
            Q_EMIT reorderingChanged();
        }
    });
    connect(inner,
            &QAbstractItemModel::layoutAboutToBeChanged,
            this,
            [this](const QList<QPersistentModelIndex> &, QAbstractItemModel::LayoutChangeHint hint) {
                if (d->pending() && d->committing) {
                    d->layout = Private::Layout::Commit;
                    d->layoutKeys = visibleKeys();
                    return;
                }
                if (d->pending() && hint == QAbstractItemModel::VerticalSortHint) {
                    d->layout = Private::Layout::Keep;
                    d->layoutKeys = visibleKeys();
                    return;
                }
                d->dropPending();
                d->layout = Private::Layout::Forward;
                Q_EMIT layoutAboutToBeChanged({}, hint);
                d->layoutProxy = persistentIndexList();
                d->layoutInner.clear();
                d->layoutInner.reserve(d->layoutProxy.size());
                for (const QModelIndex &idx : std::as_const(d->layoutProxy)) {
                    d->layoutInner.append(QPersistentModelIndex(mapToSource(idx)));
                }
            });
    connect(inner,
            &QAbstractItemModel::layoutChanged,
            this,
            [this](const QList<QPersistentModelIndex> &, QAbstractItemModel::LayoutChangeHint hint) {
                const Private::Layout layout = std::exchange(d->layout, Private::Layout::Forward);
                if (layout != Private::Layout::Forward) {
                    const QStringList keys = std::exchange(d->layoutKeys, {});
                    bool kept = false;
                    if (layout == Private::Layout::Keep) {
                        kept = d->rebuildPerm(keys);
                    } else { // Commit
                        d->perm.clear();
                        d->inv.clear();
                        kept = visibleKeys() == keys;
                    }
                    if (!kept) { // not expected: the rows themselves changed; start over without the drag order
                        beginResetModel();
                        d->perm.clear();
                        d->inv.clear();
                        endResetModel();
                        if (layout == Private::Layout::Keep) {
                            Q_EMIT reorderingChanged();
                        }
                    }
                    return; // the outer rows did not change (row-only persistent indexes stay valid)
                }
                QModelIndexList to;
                to.reserve(d->layoutInner.size());
                for (const QPersistentModelIndex &idx : std::as_const(d->layoutInner)) {
                    to.append(mapFromSource(idx));
                }
                changePersistentIndexList(d->layoutProxy, to);
                d->layoutProxy.clear();
                d->layoutInner.clear();
                Q_EMIT layoutChanged({}, hint);
            });
    connect(inner,
            &QAbstractItemModel::dataChanged,
            this,
            [this](const QModelIndex &topLeft, const QModelIndex &bottomRight, const QList<int> &roles) {
                if (!topLeft.isValid() || !bottomRight.isValid() || topLeft.parent().isValid()) {
                    return;
                }
                int first = topLeft.row();
                int last = bottomRight.row();
                if (d->pending()) {
                    int lo = INT_MAX, hi = -1;
                    for (int row = first; row <= last; ++row) {
                        const int outer = d->toOuter(row);
                        lo = std::min(lo, outer);
                        hi = std::max(hi, outer);
                    }
                    if (hi < 0) {
                        return;
                    }
                    first = lo;
                    last = hi;
                }
                Q_EMIT dataChanged(index(first, topLeft.column()), index(last, bottomRight.column()), roles);
            });

    connect(&d->countTimer, &QTimer::timeout, this, [this]() {
        const int count = rowCount();
        if (count != d->lastCount) {
            d->lastCount = count;
            Q_EMIT countChanged();
        }
        const int selectedVisible = selectedVisibleCount();
        if (selectedVisible != d->lastSelectedVisible) {
            d->lastSelectedVisible = selectedVisible;
            Q_EMIT selectionChanged();
        }
    });
    connect(&d->matchTimer, &QTimer::timeout, this, [this]() {
        const QVariantMap counts = matchCounts();
        if (counts != d->matchEmitted) {
            d->matchEmitted = counts;
            Q_EMIT matchCountsChanged();
        }
    });

    auto structural = [this]() {
        d->scheduleCounts();
        d->scheduleMatchCounts();
    };
    connect(this, &QAbstractItemModel::rowsInserted, this, structural);
    connect(this, &QAbstractItemModel::rowsRemoved, this, structural);
    connect(this, &QAbstractItemModel::modelReset, this, structural);
    connect(this, &QAbstractItemModel::layoutChanged, this, structural);

    if (source) {
        connect(source, &ItemModel::availableChanged, this, [this]() {
            Q_EMIT availableChanged();
            d->checkTab();
        });
        connect(source, &ItemModel::tabsChanged, this, [this]() {
            d->checkTab();
            d->scheduleMatchCounts();
        });
        connect(source, &ItemModel::autoTabsChanged, this, [this]() {
            d->invalidate(); // tab membership of every row changed
            d->scheduleCounts();
            d->scheduleMatchCounts();
        });
        connect(source, &ItemModel::selectionChanged, this, [this]() {
            d->lastSelectedVisible = selectedVisibleCount();
            Q_EMIT selectionChanged();
        });
        connect(source, &QAbstractItemModel::dataChanged, this, [this]() {
            if (!d->filterText.isEmpty()) {
                d->scheduleMatchCounts();
            }
        });
        connect(source, &QAbstractItemModel::rowsInserted, this, [this]() {
            d->scheduleMatchCounts();
        });
        connect(source, &QAbstractItemModel::rowsRemoved, this, [this]() {
            d->scheduleMatchCounts();
        });
    }
    if (store) {
        connect(store, &ItemStore::manualOrderChanged, this, [this]() {
            if (!d->pending()) {
                d->loadManual();
                if (d->sortMode == QLatin1String("manual")) {
                    d->invalidate();
                }
            }
        });
    }
}

ItemFilterModel::~ItemFilterModel() = default;

bool ItemFilterModel::available() const
{
    return d->source && d->source->available();
}

QString ItemFilterModel::errorText() const
{
    return {};
}

QString ItemFilterModel::tabId() const
{
    return d->tabId;
}

void ItemFilterModel::setTabId(const QString &tabId)
{
    const QString value = tabId.isEmpty() ? u"all"_s : tabId;
    if (value != d->tabId) {
        d->tabId = value;
        d->dropPending();
        d->loadManual();
        d->invalidate();
        d->scheduleCounts();
        Q_EMIT tabIdChanged();
    }
    d->checkTab();
}

QString ItemFilterModel::filterText() const
{
    return d->filterText;
}

void ItemFilterModel::setFilterText(const QString &filterText)
{
    if (filterText == d->filterText) {
        return;
    }
    const bool couldReorder = d->canReorder();
    d->filterText = filterText;
    d->tokens = Match::tokens(filterText);
    if (couldReorder != d->canReorder()) {
        d->dropPending();
    }
    d->invalidate();
    d->scheduleCounts();
    d->scheduleMatchCounts();
    Q_EMIT filterTextChanged();
    if (couldReorder != d->canReorder()) {
        Q_EMIT canReorderChanged();
    }
}

QString ItemFilterModel::sortMode() const
{
    return d->sortMode;
}

void ItemFilterModel::setSortMode(const QString &sortMode)
{
    const QString value = validSortMode(sortMode) ? sortMode : u"name"_s;
    if (value == d->sortMode) {
        return;
    }
    const bool couldReorder = d->canReorder();
    d->sortMode = value;
    d->dropPending(); // a sort change cancels a pending drag order
    d->loadManual();
    d->invalidate();
    Q_EMIT sortModeChanged();
    if (couldReorder != d->canReorder()) {
        Q_EMIT canReorderChanged();
    }
}

bool ItemFilterModel::pinnedFirst() const
{
    return d->pinnedFirst;
}

void ItemFilterModel::setPinnedFirst(bool pinnedFirst)
{
    if (pinnedFirst == d->pinnedFirst) {
        return;
    }
    d->pinnedFirst = pinnedFirst;
    d->dropPending();
    d->invalidate();
    Q_EMIT pinnedFirstChanged();
}

bool ItemFilterModel::showHidden() const
{
    return d->showHidden;
}

void ItemFilterModel::setShowHidden(bool showHidden)
{
    if (showHidden == d->showHidden) {
        return;
    }
    d->showHidden = showHidden;
    d->dropPending();
    d->invalidate();
    d->scheduleCounts();
    d->scheduleMatchCounts();
    Q_EMIT showHiddenChanged();
}

QStringList ItemFilterModel::kindFilter() const
{
    return d->kindFilter;
}

void ItemFilterModel::setKindFilter(const QStringList &kindFilter)
{
    if (kindFilter == d->kindFilter) {
        return;
    }
    const bool couldReorder = d->canReorder();
    d->kindFilter = kindFilter;
    d->kindSet = QSet<QString>(kindFilter.cbegin(), kindFilter.cend());
    if (couldReorder != d->canReorder()) {
        d->dropPending();
    }
    d->invalidate();
    d->scheduleCounts();
    d->scheduleMatchCounts();
    Q_EMIT kindFilterChanged();
    if (couldReorder != d->canReorder()) {
        Q_EMIT canReorderChanged();
    }
}

bool ItemFilterModel::canReorder() const
{
    return d->canReorder();
}

bool ItemFilterModel::reordering() const
{
    return d->pending();
}

QVariantMap ItemFilterModel::matchCounts() const
{
    if (d->matchDirty) {
        d->matchCounts = d->computeMatchCounts();
        d->matchDirty = false;
    }
    return d->matchCounts;
}

int ItemFilterModel::selectedVisibleCount() const
{
    if (!d->source) {
        return 0;
    }
    int n = 0;
    const QStringList selected = d->source->selectedKeys();
    for (const QString &key : selected) {
        if (rowOf(key) >= 0) {
            ++n;
        }
    }
    return n;
}

QString ItemFilterModel::anchorKey() const
{
    return d->anchor;
}

QString ItemFilterModel::keyAt(int row) const
{
    if (row < 0 || row >= rowCount()) {
        return {};
    }
    return index(row, 0).data(ItemModel::KeyRole).toString();
}

int ItemFilterModel::rowOf(const QString &key) const
{
    if (!d->source) {
        return -1;
    }
    const int sourceRow = d->source->rowOf(key);
    if (sourceRow < 0) {
        return -1;
    }
    const QModelIndex proxy = mapFromSource(d->inner->mapFromSource(d->source->index(sourceRow)));
    return proxy.isValid() ? proxy.row() : -1;
}

QVariantMap ItemFilterModel::get(int row) const
{
    return d->source ? d->source->get(keyAt(row)) : QVariantMap();
}

QString ItemFilterModel::firstKey() const
{
    return keyAt(0);
}

QStringList ItemFilterModel::visibleKeys() const
{
    QStringList keys;
    const int n = rowCount();
    keys.reserve(n);
    for (int row = 0; row < n; ++row) {
        keys.append(keyAt(row));
    }
    return keys;
}

bool ItemFilterModel::move(int from, int to)
{
    const int n = rowCount();
    if (!d->canReorder() || from < 0 || from >= n || n < 2) {
        return false;
    }
    to = std::clamp(to, 0, n - 1);
    if (d->pinnedFirst) {
        int pinnedRows = 0;
        while (pinnedRows < n && index(pinnedRows, 0).data(ItemModel::PinnedRole).toBool()) {
            ++pinnedRows;
        }
        const bool pinned = index(from, 0).data(ItemModel::PinnedRole).toBool();
        to = pinned ? std::clamp(to, 0, std::max(0, pinnedRows - 1)) : std::clamp(to, std::min(pinnedRows, n - 1), n - 1);
    }
    if (to == from) {
        return false;
    }
    // a row move, not a re-sort: the views move the delegates (the dragged one owns the QDrag)
    const bool was = d->pending();
    if (!was) {
        d->startPending();
    }
    beginMoveRows(QModelIndex(), from, from, QModelIndex(), to > from ? to + 1 : to);
    d->perm.move(from, to);
    d->updateInverse(from, to);
    endMoveRows();
    if (!was) {
        Q_EMIT reorderingChanged();
    }
    return true;
}

void ItemFilterModel::commitOrder()
{
    if (!d->pending()) {
        return;
    }
    const QStringList order = visibleKeys();
    d->committing = true;
    d->writeOrder(order); // the store's manualOrderChanged may re-sort already (LaunchboxInstance → refresh())
    if (d->pending()) {
        d->invalidate(); // the stored order now gives the same result; the rows stay where they are
    }
    d->committing = false;
    Q_EMIT reorderingChanged();
}

void ItemFilterModel::cancelOrder()
{
    d->dropPending(); // the rows move back
}

bool ItemFilterModel::moveToGroup(const QStringList &keys, const QString &groupTabId, int beforeRow)
{
    if (keys.isEmpty()) {
        return false;
    }
    const bool group = groupTabId.startsWith(QLatin1String("group:"));
    if (group) {
        if (d->store) {
            d->store->setGroupMembership(keys, groupTabId.mid(6), true);
        }
    } else if (groupTabId != d->tabId || !d->canReorder()) {
        return false; // an automatic tab or All: only a reorder, and only when allowed
    }
    if (beforeRow < 0 || groupTabId != d->tabId) {
        return group;
    }
    // insert the keys before `beforeRow` in this tab's manual order
    const QSet<QString> moving(keys.cbegin(), keys.cend());
    QStringList order = visibleKeys();
    QString anchor;
    for (int row = beforeRow; row < order.size(); ++row) {
        if (!moving.contains(order.at(row))) {
            anchor = order.at(row);
            break;
        }
    }
    order.removeIf([&moving](const QString &k) {
        return moving.contains(k);
    });
    qsizetype pos = anchor.isEmpty() ? order.size() : order.indexOf(anchor);
    for (const QString &k : keys) {
        order.insert(pos++, k);
    }
    d->dropPending();
    d->writeOrder(order);
    d->invalidate();
    return true;
}

void ItemFilterModel::select(const QString &key, const QString &mode)
{
    if (!d->source || key.isEmpty()) {
        return;
    }
    const QStringList current = d->source->selectedKeys();
    QSet<QString> set(current.cbegin(), current.cend());
    const QString oldAnchor = d->anchor;
    const int a = d->anchor.isEmpty() ? -1 : rowOf(d->anchor);
    const int b = rowOf(key);
    const bool range = mode == QLatin1String("range") || mode == QLatin1String("rangeAdd");
    if (range && a >= 0 && b >= 0) {
        QSet<QString> span;
        for (int row = std::min(a, b); row <= std::max(a, b); ++row) {
            span.insert(keyAt(row));
        }
        if (mode == QLatin1String("range")) {
            set = span;
        } else {
            set.unite(span);
        }
    } else if (mode == QLatin1String("toggle")) {
        if (set.contains(key)) {
            set.remove(key);
        } else {
            set.insert(key);
        }
        d->anchor = key;
    } else { // "replace", or a range without a visible anchor
        set = {key};
        d->anchor = key;
    }
    const QStringList before = current;
    d->source->setSelectedKeys(set);
    if (d->anchor != oldAnchor && d->source->selectedKeys() == before) {
        Q_EMIT selectionChanged(); // only the anchor changed
    }
}

void ItemFilterModel::selectAll()
{
    if (!d->source) {
        return;
    }
    const QStringList current = d->source->selectedKeys();
    QSet<QString> set(current.cbegin(), current.cend());
    const QStringList visible = visibleKeys();
    for (const QString &k : visible) {
        set.insert(k);
    }
    d->source->setSelectedKeys(set);
}

void ItemFilterModel::clearSelection()
{
    const bool anchorChanged = !d->anchor.isEmpty();
    d->anchor.clear();
    const bool hadSelection = d->source && d->source->selectedCount() > 0;
    if (d->source) {
        d->source->clearSelection();
    }
    if (anchorChanged && !hadSelection) {
        Q_EMIT selectionChanged();
    }
}

QStringList ItemFilterModel::selectedInOrder() const
{
    QStringList out;
    if (!d->source) {
        return out;
    }
    const QStringList selected = d->source->selectedKeys(); // model order
    if (selected.isEmpty()) {
        return out;
    }
    const QSet<QString> set(selected.cbegin(), selected.cend());
    QSet<QString> visible;
    const int n = rowCount();
    for (int row = 0; row < n; ++row) {
        const QString key = keyAt(row);
        if (set.contains(key)) {
            out.append(key);
            visible.insert(key);
        }
    }
    for (const QString &key : selected) {
        if (!visible.contains(key)) {
            out.append(key);
        }
    }
    return out;
}

void ItemFilterModel::refresh()
{
    if (!d->pending()) {
        d->loadManual();
    }
    d->invalidate();
    d->scheduleCounts();
    d->scheduleMatchCounts();
}

QModelIndex ItemFilterModel::index(int row, int column, const QModelIndex &parent) const
{
    if (parent.isValid() || row < 0 || column < 0 || row >= rowCount() || column >= columnCount()) {
        return {};
    }
    return createIndex(row, column);
}

QModelIndex ItemFilterModel::parent(const QModelIndex &) const
{
    return {};
}

int ItemFilterModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : d->inner->rowCount();
}

int ItemFilterModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : d->inner->columnCount();
}

QModelIndex ItemFilterModel::mapToSource(const QModelIndex &proxyIndex) const
{
    if (!proxyIndex.isValid() || proxyIndex.model() != this) {
        return {};
    }
    return d->inner->index(d->toInner(proxyIndex.row()), proxyIndex.column());
}

QModelIndex ItemFilterModel::mapFromSource(const QModelIndex &sourceIndex) const
{
    if (!sourceIndex.isValid() || sourceIndex.model() != d->inner.get()) {
        return {};
    }
    return index(d->toOuter(sourceIndex.row()), sourceIndex.column());
}

void ItemFilterModel::setSourceModel(QAbstractItemModel *model)
{
    if (!d || !d->inner || model == d->inner.get()) {
        QAbstractProxyModel::setSourceModel(model);
        return;
    }
    if (model == d->inner->sourceModel()) {
        return;
    }
    d->dropPending();
    d->source = qobject_cast<ItemModel *>(model);
    d->inner->setSourceModel(d->source);
}

bool ItemFilterModel::Private::SortFilter::filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const
{
    const Private *d = p;
    if (sourceParent.isValid() || !d->source) {
        return false;
    }
    if (d->tabId != QLatin1String("all") && !d->source->tabsOf(sourceRow).contains(d->tabId)) {
        return false;
    }
    return d->passesExceptTab(sourceRow);
}

bool ItemFilterModel::Private::SortFilter::lessThan(const QModelIndex &left, const QModelIndex &right) const
{
    const Private *d = p;
    // 1. rank of the filter text (exact name first within rank 0)
    if (!d->tokens.isEmpty()) {
        bool exactL = false, exactR = false;
        const int rl = Match::rank(d->tokens, left.data(kFoldedNameRole).toString(), left.data(kFoldedOtherRole).toString(), &exactL);
        const int rr = Match::rank(d->tokens, right.data(kFoldedNameRole).toString(), right.data(kFoldedOtherRole).toString(), &exactR);
        if (rl != rr) {
            return rl < rr;
        }
        if (exactL != exactR) {
            return exactL;
        }
    }
    // 2. pinned first
    if (d->pinnedFirst) {
        const bool pl = left.data(ItemModel::PinnedRole).toBool();
        const bool pr = right.data(ItemModel::PinnedRole).toBool();
        if (pl != pr) {
            return pl;
        }
    }
    // 3. sort mode
    const QString &mode = d->sortMode;
    if (mode == QLatin1String("manual")) {
        const int ml = d->manualPosition(left.data(ItemModel::KeyRole).toString());
        const int mr = d->manualPosition(right.data(ItemModel::KeyRole).toString());
        if (ml != mr) {
            return ml < mr;
        }
    } else if (mode == QLatin1String("mostUsed")) {
        const int cl = left.data(ItemModel::RunCountRole).toInt();
        const int cr = right.data(ItemModel::RunCountRole).toInt();
        if (cl != cr) {
            return cl > cr;
        }
        const double sl = left.data(ItemModel::LastStartRole).toDouble();
        const double sr = right.data(ItemModel::LastStartRole).toDouble();
        if (sl != sr) {
            return sl > sr;
        }
    } else if (mode == QLatin1String("recent")) {
        const double sl = left.data(ItemModel::LastStartRole).toDouble();
        const double sr = right.data(ItemModel::LastStartRole).toDouble();
        if (sl != sr) {
            return sl > sr; // never run (0) sorts last
        }
    } else if (mode == QLatin1String("kind")) {
        const int kl = int(kindFromId(left.data(ItemModel::KindRole).toString()));
        const int kr = int(kindFromId(right.data(ItemModel::KindRole).toString()));
        if (kl != kr) {
            return kl < kr;
        }
    }
    // 4. collation order of the name, 5. key
    const int nl = left.data(kNameOrderRole).toInt();
    const int nr = right.data(kNameOrderRole).toInt();
    if (nl != nr) {
        return nl < nr;
    }
    return left.data(ItemModel::KeyRole).toString() < right.data(ItemModel::KeyRole).toString();
}
}
