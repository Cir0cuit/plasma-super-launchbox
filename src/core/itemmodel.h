// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemModel — the source model: one row per scanned item plus one row per chain. It merges
// the scanner's ItemInfo, the item's override (ItemStore), extracted metadata (IconProvider), run
// state, statistics, findings and the selection. No filtering or sorting (ItemFilterModel does
// that). One per LaunchboxInstance.
//
//  * Rows are identified by key only; setScanned/setChains diff by key with minimal signals
//    (insert/remove runs, dataChanged with exactly the changed roles; a reset only for the first
//    call or when more than half of the rows change). Chain rows follow the scanned rows.
//  * info(key) is the merged ItemInfo every other unit must use.
//  * Effective roles (mode, runAsRoot, elevationMethod, confirmBeforeRun, promptArgs,
//    singleInstance) come from Settings::resolve and are cached per row.
//  * Single-row setters coalesce into one dataChanged per contiguous run on a zero timer.
//  * The selection is a set of keys inside the model, independent of tab, filter and sort.
//  * Match:: folds text (NFKD, marks removed, case-folded) and ranks query tokens;
//    performance budget 20 000 rows.

#pragma once

#include <QAbstractListModel>
#include <QHash>
#include <QList>
#include <QQmlEngine>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QStringView>
#include <QVariantList>
#include <QVariantMap>

#include <memory>

#include "itemtypes.h"

namespace SLB
{
class ItemStore;

namespace Match
{
/// NFKD, combining marks removed, QString::toCaseFolded(); used for every comparison below.
QString fold(QStringView text);
/// Splits trimmed text on whitespace and folds each token; empty tokens dropped.
QStringList tokens(QStringView query);
/// 0 = every token is a prefix of the display name's words and the first token a prefix of the name,
/// 1 = every token starts a word of the display name, 2 = every token is a substring of the display name,
/// 3 = every token is a substring of name ∪ scannedName ∪ file name ∪ relPath ∪ comment ∪ group names,
/// -1 = no match. Exact (folded) name equality is reported as 0 with *exact = true.
int rank(const QStringList &foldedTokens, const QString &foldedName, const QString &foldedOther, bool *exact = nullptr);
}

class ItemModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: the first scan result was applied.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    /// STATE: always "" (kept for the convention).
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: number of rows.
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)
    /// STATE: tabs [{id, type, name, kindId, icon, count, editable}].
    Q_PROPERTY(QVariantList tabs READ tabs NOTIFY tabsChanged)
    /// INPUT: "folder" | "kind" | "none" (other → "folder").
    Q_PROPERTY(QString autoTabs READ autoTabs WRITE setAutoTabs NOTIFY autoTabsChanged)
    /// STATE: number of selected keys.
    Q_PROPERTY(int selectedCount READ selectedCount NOTIFY selectionChanged)
    /// STATE: selected keys in model order; use ItemFilterModel.selectedInOrder() for display order.
    Q_PROPERTY(QStringList selectedKeys READ selectedKeys NOTIFY selectionChanged)

public:
    enum Role {
        KeyRole = Qt::UserRole + 1,
        ItemIdRole,
        NameRole,
        ScannedNameRole,
        PathRole,
        CanonicalPathRole,
        RelPathRole,
        FolderIdRole,
        FolderLabelRole,
        KindRole,
        KindToggleRole,
        IsChainRole,
        IsLinkRole,
        ExecutableRole,
        CanMakeExecutableRole,
        CommentRole,
        VersionRole,
        IconSourceRole,
        IconFallbackRole,
        PinnedRole,
        HiddenRole,
        GroupsRole,
        PresetIdRole,
        HasOverrideRole,
        ModeRole,
        RootRole,
        ElevationMethodRole,
        ConfirmRole,
        PromptArgsRole,
        SingleInstanceRole,
        TerminalHintRole,
        ShortcutRole,
        ShortcutStateRole,
        RunAtLoginRole,
        LoginStateRole,
        RunningRole,
        RunningCountRole,
        RunStateRole,
        RunCountRole,
        LastStartRole,
        LastDurationRole,
        LastExitCodeRole,
        LastOutcomeRole,
        FindingsRole,
        SeverityRole,
        BlockedRole,
        SignatureRole,
        UntrustedRole,
        SelectedRole,
        ChainStepsRole,
        ChainMissingRole,
        DesktopActionsRole,
        InterpreterProgramRole,
        ShortcutConflictRole
    };
    Q_ENUM(Role)

    QHash<int, QByteArray> roleNames() const override;
    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;

    explicit ItemModel(ItemStore *store, QObject *parent = nullptr);
    ~ItemModel() override;

    bool available() const;
    QString errorText() const;
    QVariantList tabs() const;
    QString autoTabs() const;
    void setAutoTabs(const QString &autoTabs);
    int selectedCount() const;
    QStringList selectedKeys() const;

    // ---- inputs from LaunchboxInstance's wiring (C++ only) ----
    void setScanned(const QList<ItemInfo> &items); // diff by key
    void setChains(const QList<ChainDef> &chains); // rows "chain:<id>"
    void overridesChanged(const QStringList &keys); // [] = all rows
    void groupsChanged(); // group names in tabs + match text
    void foldersChanged(); // folder labels + tabs
    void invalidateEffective(); // global/preset/tools changed → effective roles of all rows
    void setSudoNoPasswdAllowed(bool on); // main.xml allowPasswordlessSudo → effective method roles
    void applyExtracted(const QString &itemKey); // reads IconProvider::shared()->cached(cacheKey of the row)
    void setRunning(const QString &key, int runningCount, const QString &runState); // RunSummary::active / ::state
    void setStats(const QString &key, const ItemStats &stats);
    void setFindings(const QString &key, const QString &source, const QList<Finding> &findings); // source: "safety" | "signature"
    void setSignatureState(const QString &key, const QString &state);
    void setLoginState(const QString &key, const QString &state);
    void setShortcutState(const QString &key, const QString &state);
    void setShortcutConflict(const QString &key, const QString &holder); // who has the shortcut, "" unknown

    // ---- C++ API for other units ----
    const ItemInfo *info(const QString &key) const; // merged info; nullptr if unknown
    QString keyForItemId(const QString &itemId) const; // "" if unknown (RunTracker orphans, KRunner)
    QString displayName(const QString &key) const;
    QString iconSource(const QString &key) const;
    ItemStats stats(const QString &key) const;
    int rowOf(const QString &key) const; // -1 if unknown
    QStringList keys() const; // model order
    QStringList tabsOf(int row) const; // tab ids the row belongs to
    struct MatchHit {
        int row;
        int rank;
        bool exact;
    };
    /// Rows (not hidden) matching the folded tokens, best rank first, then runCount desc, then name.
    QList<MatchHit> match(const QStringList &foldedTokens, int limit) const;
    using QAbstractItemModel::match; // keeps the base overload visible (-Woverloaded-virtual)
    bool isSelected(const QString &key) const;
    void setSelectedKeys(const QSet<QString> &keys); // used by ItemFilterModel; emits selectionChanged once

    // ---- QML API ----
    Q_INVOKABLE QVariantMap get(const QString &key) const; // every role of one row by role name; {} if unknown
    Q_INVOKABLE bool contains(const QString &key) const;
    Q_INVOKABLE void setSelected(const QStringList &keys, bool selected);
    Q_INVOKABLE void clearSelection();
    Q_INVOKABLE void refresh(); // recompute icons and effective roles of all rows

Q_SIGNALS:
    void availableChanged();
    void errorTextChanged();
    void countChanged();
    void tabsChanged();
    void autoTabsChanged();
    void selectionChanged();
    void rowsKeysRemoved(const QStringList &keys); // after rows are removed (selection, KRunner id cache)

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
