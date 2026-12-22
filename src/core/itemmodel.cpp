// SPDX-License-Identifier: GPL-2.0-or-later
//
// See itemmodel.h. The source model of one widget: scanned rows, then chain rows.
//
// Implementation notes:
//  * Rows live in a vector of unique_ptr (info(key) pointers stay valid while the row exists); a
//    key → row hash and an itemId → key hash are rebuilt after structural changes.
//  * setScanned/setChains diff by key. A row whose ItemInfo is unchanged costs one field
//    comparison; for a changed row the eagerly computed role values before and after are compared,
//    so dataChanged carries exactly the roles whose value changed. Two roles groups are computed
//    lazily and cached per row: the effective settings and iconSource (its MIME lookup
//    reads the file). They are reported as changed when their cache existed and the recomputed
//    value differs; an uncached value has no reader to notify.
//  * Per-key state that arrives for a key without a row (stats, run state, findings, signature,
//    login and shortcut state) is kept and applied when the row appears, and a removed row's
//    state is kept for its key (a folder that goes offline and comes back keeps its badges and
//    statistics). Nothing is emitted for such keys, but the value is not lost.
//  * Sorting support for ItemFilterModel: besides the public roles, data() answers internal roles
//    that are not in roleNames() (Qt::UserRole + 900…903: folded name, folded match text, position
//    in the collation order of all names, and a marker role added to every dataChanged that
//    touches a filter or sort input — the proxy's sortRole/filterRole). The collation order is computed from cached
//    QCollatorSortKeys once after any name change and reused by every comparison.
//  * comment/version: the extracted (localised) value wins when non-empty, in the roles and in
//    info() alike, so the view and a launch agree. The comment role (the tooltip line) shows the
//    override's (or sidecar's) `comment` first.
//  * name, icon, comment, hidden and pinned fall back to the item's sidecar entry when the local
//    override lacks them (read/sync folders); hasOverride is about the local override only.
//  * In the C locale QCollator ignores case-insensitivity and numeric mode; both are emulated there
//    (case-folded text, digit runs padded) before the sort key is taken.
//  * Effective roles use Settings::resolve(store->layers(key), info, tools), i.e. with the
//    sidecar layer that a launch uses as well.
//  * Folder labels for folders the store does not list (an offline or just removed folder) use
//    the folder root derived from path and relPath. Folder tabs list the folders that have a
//    non-hidden row (empty automatic tabs are not shown).

#include "itemmodel.h"

#include <QCollator>
#include <QCollatorSortKey>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QLocale>
#include <QPointer>
#include <QTimer>

#include <KLocalizedString>

#include <algorithm>
#include <functional>
#include <optional>
#include <unordered_map>
#include <vector>

#include "folderscanner.h"
#include "iconprovider.h"
#include "itemstore.h"
#include "settingsresolver.h"
#include "toolprobe.h"

using namespace Qt::StringLiterals;

namespace SLB::Match
{
QString fold(QStringView text)
{
    bool ascii = true;
    for (const QChar c : text) {
        if (c.unicode() >= 0x80) {
            ascii = false;
            break;
        }
    }
    if (ascii) {
        return text.toString().toCaseFolded();
    }
    const QString decomposed = text.toString().normalized(QString::NormalizationForm_KD);
    QString out;
    out.reserve(decomposed.size());
    for (const QChar c : decomposed) {
        const QChar::Category cat = c.category();
        if (cat == QChar::Mark_NonSpacing || cat == QChar::Mark_SpacingCombining || cat == QChar::Mark_Enclosing) {
            continue;
        }
        out.append(c);
    }
    return out.toCaseFolded();
}

QStringList tokens(QStringView query)
{
    QStringList out;
    const QString folded = fold(query.trimmed());
    qsizetype start = -1;
    for (qsizetype i = 0; i <= folded.size(); ++i) {
        const bool space = i == folded.size() || folded.at(i).isSpace();
        if (space) {
            if (start >= 0) {
                out.append(folded.mid(start, i - start));
                start = -1;
            }
        } else if (start < 0) {
            start = i;
        }
    }
    return out;
}

namespace
{
/// The token occurs at the start of the text or right after a character that is not a letter or digit.
bool startsWord(const QString &text, const QString &token)
{
    qsizetype from = 0;
    while (true) {
        const qsizetype pos = text.indexOf(token, from);
        if (pos < 0) {
            return false;
        }
        if (pos == 0 || !text.at(pos - 1).isLetterOrNumber()) {
            return true;
        }
        from = pos + 1;
    }
}
}

int rank(const QStringList &foldedTokens, const QString &foldedName, const QString &foldedOther, bool *exact)
{
    if (exact) {
        *exact = false;
    }
    if (foldedTokens.isEmpty()) {
        return 0;
    }
    bool allInName = true;
    for (const QString &t : foldedTokens) {
        if (!foldedName.contains(t)) {
            allInName = false;
            break;
        }
    }
    if (allInName) {
        bool allWords = true;
        for (const QString &t : foldedTokens) {
            if (!startsWord(foldedName, t)) {
                allWords = false;
                break;
            }
        }
        if (!allWords) {
            return 2;
        }
        if (!foldedName.startsWith(foldedTokens.constFirst())) {
            return 1;
        }
        if (exact) {
            *exact = foldedTokens.join(u' ') == foldedName.simplified();
        }
        return 0;
    }
    for (const QString &t : foldedTokens) {
        if (!foldedName.contains(t) && !foldedOther.contains(t)) {
            return -1;
        }
    }
    return 3;
}
}

namespace SLB
{
namespace
{
// Internal roles for ItemFilterModel (not in roleNames(), so QML never sees them). itemfiltermodel.cpp
// uses the same numbers.
constexpr int kFoldedNameRole = Qt::UserRole + 900;
constexpr int kFoldedOtherRole = Qt::UserRole + 901;
constexpr int kNameOrderRole = Qt::UserRole + 902;
/// Added to every dataChanged that touches an input of ItemFilterModel's filter or sort; the proxy
/// uses it as its sortRole and filterRole, so it re-sorts and re-filters exactly those changes.
constexpr int kRelevantRole = Qt::UserRole + 903;

bool isRelevantRole(int role)
{
    switch (role) {
    case ItemModel::NameRole:
    case ItemModel::ScannedNameRole:
    case ItemModel::PathRole:
    case ItemModel::RelPathRole:
    case ItemModel::CommentRole:
    case ItemModel::FolderIdRole:
    case ItemModel::KindRole:
    case ItemModel::KindToggleRole:
    case ItemModel::PinnedRole:
    case ItemModel::HiddenRole:
    case ItemModel::GroupsRole:
    case ItemModel::RunCountRole:
    case ItemModel::LastStartRole:
        return true;
    default:
        return false;
    }
}

const QList<int> &effectiveRoles()
{
    static const QList<int> roles = {ItemModel::ModeRole,    ItemModel::RootRole,      ItemModel::ElevationMethodRole,
                                     ItemModel::ConfirmRole, ItemModel::PromptArgsRole, ItemModel::SingleInstanceRole};
    return roles;
}

bool isEffectiveRole(int role)
{
    return role >= ItemModel::ModeRole && role <= ItemModel::SingleInstanceRole;
}

QString severityId(Severity s)
{
    switch (s) {
    case Severity::Info:
        return u"info"_s;
    case Severity::Warning:
        return u"warning"_s;
    case Severity::Error:
        return u"error"_s;
    case Severity::Block:
        return u"block"_s;
    }
    return u"info"_s;
}

/// UnitNames::itemId's contract (unitnames.h): the first 12 hex chars of sha1(key).
QString itemIdOf(const QString &key)
{
    return QString::fromLatin1(QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
}

bool sameHints(const KindHints &a, const KindHints &b)
{
    return a.defaultMode == b.defaultMode && a.interpreter == b.interpreter && a.interpreterArg == b.interpreterArg
        && a.interpreterProgram == b.interpreterProgram && a.extension == b.extension && a.shebangProblem == b.shebangProblem
        && a.elfMachine == b.elfMachine && a.foreignArch == b.foreignArch && a.elfGui == b.elfGui && a.elfStatic == b.elfStatic
        && a.appImageType == b.appImageType && a.appImageRuntime == b.appImageRuntime && a.appImageTruncated == b.appImageTruncated
        && a.appImageNeedsLibfuse2 == b.appImageNeedsLibfuse2 && a.appImageUpdateInfo == b.appImageUpdateInfo && a.peSubsystem == b.peSubsystem
        && a.peDotNet == b.peDotNet && a.peExtensionRole == b.peExtensionRole && a.winePrefix == b.winePrefix && a.desktopTerminal == b.desktopTerminal
        && a.desktopIsLink == b.desktopIsLink && a.desktopUrl == b.desktopUrl && a.desktopUntrusted == b.desktopUntrusted
        && a.desktopSubstituteUid == b.desktopSubstituteUid && a.desktopTryExecMissing == b.desktopTryExecMissing
        && a.desktopActions == b.desktopActions && a.desktopActionNames == b.desktopActionNames && a.elfInterp == b.elfInterp
        && a.flatpakAppId == b.flatpakAppId && a.flatpakBranch == b.flatpakBranch && a.flatpakInstalled == b.flatpakInstalled
        && a.jarRunnable == b.jarRunnable && a.venvPath == b.venvPath;
}

bool sameInfo(const ItemInfo &a, const ItemInfo &b)
{
    return a.key == b.key && a.itemId == b.itemId && a.path == b.path && a.canonicalPath == b.canonicalPath && a.folderId == b.folderId
        && a.relPath == b.relPath && a.kind == b.kind && a.executable == b.executable && a.hiddenFile == b.hiddenFile && a.size == b.size
        && a.mtimeNs == b.mtimeNs && a.inode == b.inode && a.dev == b.dev && a.scannedName == b.scannedName && a.comment == b.comment
        && a.version == b.version && a.themeIcon == b.themeIcon && a.fallbackIcon == b.fallbackIcon && a.findings == b.findings
        && sameHints(a.hints, b.hints);
}

bool sameChain(const ChainDef &a, const ChainDef &b)
{
    if (a.id != b.id || a.name != b.name || a.icon != b.icon || a.mode != b.mode || a.stopOnFailure != b.stopOnFailure || a.window != b.window
        || a.steps.size() != b.steps.size()) {
        return false;
    }
    for (qsizetype i = 0; i < a.steps.size(); ++i) {
        const ChainStep &x = a.steps.at(i);
        const ChainStep &y = b.steps.at(i);
        if (x.key != y.key || x.args != y.args || x.hasArgs != y.hasArgs) {
            return false;
        }
    }
    return true;
}

/// The synthesised ItemInfo of a chain row.
ItemInfo chainInfo(const ChainDef &chain)
{
    ItemInfo info;
    info.key = u"chain:"_s + chain.id;
    info.itemId = itemIdOf(info.key);
    info.kind = Kind::Chain;
    info.scannedName = chain.name;
    info.themeIcon = chain.icon;
    info.fallbackIcon = u"media-playlist-play"_s;
    info.executable = true;
    return info;
}

/// The C locale's QCollator compares code points and ignores case-insensitivity and numeric mode,
/// so for it both are emulated: case-folded text with every digit run padded to 20 digits.
QString cLocaleSortText(const QString &name)
{
    const QString folded = name.toCaseFolded();
    QString out;
    out.reserve(folded.size() + 8);
    qsizetype i = 0;
    while (i < folded.size()) {
        if (folded.at(i).isDigit()) {
            qsizetype j = i;
            while (j < folded.size() && folded.at(j).isDigit()) {
                ++j;
            }
            const qsizetype len = j - i;
            if (len < 20) {
                out += QString(20 - len, u'0');
            }
            out += QStringView(folded).mid(i, len);
            i = j;
        } else {
            out += folded.at(i);
            ++i;
        }
    }
    return out;
}

QString abbreviateHome(const QString &path)
{
    const QString home = QDir::homePath();
    if (!home.isEmpty() && (path == home || path.startsWith(home + u'/'))) {
        return u"~"_s + path.mid(home.size());
    }
    return path;
}

struct Effective {
    QString mode, elevationMethod;
    bool root = false, confirm = false, promptArgs = false, single = false;
};

/// Per-key state set by the instance's wiring (setStats, setRunning, setFindings, ...).
struct Dyn {
    ItemStats stats;
    int runningCount = 0;
    QString runState;
    QList<Finding> safety, signatureFindings;
    QString signatureState, loginState, shortcutState, shortcutConflict;
};

struct GroupInfo {
    QString id, name, icon;
};

struct Row {
    ItemInfo scanned; // as given (or the synthesised chain info)
    ItemInfo merged; // scanned info + extracted metadata
    bool isChain = false;
    ChainDef chain;
    int chainMissing = 0;
    QString cacheKey; // icon cache key, "" when not extracted
    bool extractedTerminal = false;

    bool hasOverride = false;
    QString overrideName, overrideIcon, overrideComment;
    bool pinned = false, hidden = false;
    QStringList groups;
    QString presetId, shortcut;
    bool runAtLogin = false;

    QString name; // display name
    QString foldedName, foldedOther;
    Dyn dyn;

    mutable std::optional<Effective> eff;
    mutable std::optional<QString> icon;
    mutable std::optional<QCollatorSortKey> sortKey;
};
}

struct ItemModel::Private {
    ItemModel *q = nullptr;
    QPointer<ItemStore> store;

    std::vector<std::unique_ptr<Row>> rows;
    int scannedCount = 0; // rows [0, scannedCount) are scanned items, the rest chains
    mutable QHash<QString, int> rowOfKey; // rebuilt lazily after structural changes (ensureIndex)
    mutable QHash<QString, QString> keyOfItemId;
    mutable bool indexDirty = true;
    QHash<QString, Dyn> parked; // per-key state of keys without a row

    bool available = false;
    bool firstScan = true;
    QString autoTabs = u"folder"_s;

    QSet<QString> selected;
    mutable std::optional<QStringList> selectedList;

    QList<GroupInfo> groupList;
    QHash<QString, int> groupIndex;
    QSet<QString> presetIds;
    QList<FolderDef> folders;
    QHash<QString, QString> folderLabels; // folderId → label
    bool metaLoaded = false;

    mutable QVariantList tabsCache;
    mutable bool tabsDirty = true;
    QVariantList tabsEmitted;
    bool tabsEmittedOnce = false;
    QTimer tabsTimer;

    mutable std::vector<int> nameOrder; // row → position in the collation order
    mutable bool nameOrderDirty = true;
    mutable std::optional<QCollator> collator;
    mutable bool collatorIsC = false;

    QHash<QString, QSet<int>> dirty; // key → roles
    QTimer flushTimer;

    mutable std::optional<ToolSnapshot> tools;
    bool sudoNoPasswdAllowed = false;

    // ---- helpers ----------------------------------------------------------

    const ToolSnapshot &toolSnapshot() const
    {
        if (!tools) {
            tools = ToolProbe::shared()->snapshot();
            tools->sudoNoPasswdAllowed = sudoNoPasswdAllowed; // this widget's setting
        }
        return *tools;
    }

    void ensureIndex() const
    {
        if (!indexDirty) {
            return;
        }
        rowOfKey.clear();
        keyOfItemId.clear();
        rowOfKey.reserve(qsizetype(rows.size()));
        for (size_t i = 0; i < rows.size(); ++i) {
            const Row &r = *rows[i];
            rowOfKey.insert(r.scanned.key, int(i));
            if (!r.merged.itemId.isEmpty()) {
                keyOfItemId.insert(r.merged.itemId, r.scanned.key);
            }
        }
        indexDirty = false;
    }

    int rowIndex(const QString &key) const
    {
        ensureIndex();
        return rowOfKey.value(key, -1);
    }

    Row *rowFor(const QString &key) const
    {
        const int row = rowIndex(key);
        return row < 0 ? nullptr : rows[size_t(row)].get();
    }

    void reindex()
    {
        indexDirty = true;
        nameOrderDirty = true;
    }

    void loadGroups()
    {
        groupList.clear();
        groupIndex.clear();
        if (!store) {
            return;
        }
        const QVariantList groups = store->groups();
        for (const QVariant &g : groups) {
            const QVariantMap m = g.toMap();
            GroupInfo info{m.value(u"id"_s).toString(), m.value(u"name"_s).toString(), m.value(u"icon"_s).toString()};
            if (info.id.isEmpty() || groupIndex.contains(info.id)) {
                continue;
            }
            groupIndex.insert(info.id, int(groupList.size()));
            groupList.append(info);
        }
    }

    void loadPresets()
    {
        presetIds.clear();
        if (!store) {
            return;
        }
        const QVariantList presets = store->presets();
        for (const QVariant &p : presets) {
            const QString id = p.toMap().value(u"id"_s).toString();
            if (!id.isEmpty()) {
                presetIds.insert(id);
            }
        }
    }

    void loadFolders()
    {
        folders = store ? store->folderDefs() : QList<FolderDef>();
    }

    void loadMeta()
    {
        loadGroups();
        loadPresets();
        loadFolders();
        metaLoaded = true;
    }

    void ensureMeta()
    {
        if (!metaLoaded) {
            loadMeta();
        }
    }

    /// folderId → label for every folder the store lists or a row uses.
    QHash<QString, QString> computeFolderLabels() const
    {
        QList<std::pair<QString, QString>> roots; // id, root path
        QSet<QString> seen;
        QHash<QString, QString> configured;
        for (const FolderDef &f : folders) {
            if (seen.contains(f.id)) {
                continue;
            }
            seen.insert(f.id);
            roots.append({f.id, QDir::cleanPath(f.path)});
            if (!f.label.isEmpty()) {
                configured.insert(f.id, f.label);
            }
        }
        for (int i = 0; i < scannedCount; ++i) {
            const ItemInfo &info = rows[size_t(i)]->scanned;
            if (info.folderId.isEmpty() || info.folderId == QLatin1String("extra") || seen.contains(info.folderId)) {
                continue;
            }
            seen.insert(info.folderId);
            QString root = QFileInfo(info.path).absolutePath();
            if (!info.relPath.isEmpty() && info.path.endsWith(u'/' + info.relPath)) {
                root = info.path.left(info.path.size() - info.relPath.size() - 1);
            }
            roots.append({info.folderId, QDir::cleanPath(root)});
        }
        QHash<QString, QString> labels;
        QHash<QString, int> uses;
        for (const auto &[id, root] : std::as_const(roots)) {
            QString label = configured.value(id);
            if (label.isEmpty()) {
                label = QFileInfo(root).fileName();
                if (label.isEmpty()) {
                    label = root;
                }
            }
            labels.insert(id, label);
            uses[label] += 1;
        }
        for (const auto &[id, root] : std::as_const(roots)) {
            const QString label = labels.value(id);
            if (uses.value(label) > 1) {
                labels.insert(id, label + u" ("_s + abbreviateHome(QFileInfo(root).absolutePath()) + u')');
            }
        }
        labels.insert(u"extra"_s, i18n("Added Files"));
        return labels;
    }

    const ExtractedMeta *metaOf(const Row &r) const
    {
        return r.cacheKey.isEmpty() ? nullptr : IconProvider::shared()->cached(r.cacheKey);
    }

    /// Scanned info + extracted metadata.
    void computeMerged(Row &r)
    {
        r.merged = r.scanned;
        r.extractedTerminal = false;
        if (const ExtractedMeta *meta = metaOf(r)) {
            if (!meta->name.isEmpty()) {
                r.merged.scannedName = meta->name;
            }
            if (!meta->comment.isEmpty()) {
                r.merged.comment = meta->comment;
            }
            if (!meta->version.isEmpty()) {
                r.merged.version = meta->version;
            }
            if (meta->terminal.value_or(false)) {
                r.extractedTerminal = true;
                if (r.scanned.kind == Kind::AppImage) {
                    r.merged.hints.defaultMode = u"terminal"_s;
                }
            }
        }
    }

    /// The override-derived fields. The travelling top-level fields (name, icon, comment,
    /// hidden, pinned) fall back to the folder's sidecar entry when the local override lacks them
    /// (the local override wins; `ignoreSidecar` turns the sidecar off for the item).
    void applyOverride(Row &r)
    {
        const QJsonObject o = store ? store->overrideObject(r.scanned.key) : QJsonObject();
        QVariantMap side;
        if (store && !r.isChain && !o.value(u"ignoreSidecar"_s).toBool()) {
            side = store->sidecarEntry(r.scanned.key);
        }
        auto travelling = [&o, &side](const QString &field) -> QJsonValue {
            if (o.contains(field)) {
                return o.value(field);
            }
            const auto it = side.constFind(field);
            return it == side.constEnd() ? QJsonValue() : QJsonValue::fromVariant(it.value());
        };
        r.hasOverride = !o.isEmpty();
        r.overrideName = travelling(u"name"_s).toString();
        r.overrideIcon = travelling(u"icon"_s).toString();
        r.overrideComment = travelling(u"comment"_s).toString();
        r.pinned = travelling(u"pinned"_s).toBool();
        r.hidden = travelling(u"hidden"_s).toBool();
        r.groups.clear();
        const QJsonArray groups = o.value(u"groups"_s).toArray();
        for (const QJsonValue &g : groups) {
            const QString id = g.toString();
            if (groupIndex.contains(id) && !r.groups.contains(id)) {
                r.groups.append(id);
            }
        }
        const QString preset = o.value(u"preset"_s).toString();
        r.presetId = presetIds.contains(preset) ? preset : QString();
        r.shortcut = o.value(u"shortcut"_s).toString();
        r.runAtLogin = o.value(u"runAtLogin"_s).toObject().value(u"enabled"_s).toBool();
    }

    void computeDerived(Row &r)
    {
        const QString newName = !r.overrideName.isEmpty() ? r.overrideName : r.merged.scannedName;
        if (newName != r.name) {
            r.name = newName;
            r.sortKey.reset();
            nameOrderDirty = true;
        }
        r.foldedName = Match::fold(r.name);
        QString other = r.merged.scannedName;
        other += u'\n';
        other += r.merged.path.section(u'/', -1);
        other += u'\n';
        other += r.merged.relPath;
        other += u'\n';
        other += r.overrideComment.isEmpty() ? r.merged.comment : r.overrideComment;
        for (const QString &g : std::as_const(r.groups)) {
            const auto it = groupIndex.constFind(g);
            if (it != groupIndex.constEnd()) {
                other += u'\n';
                other += groupList.at(it.value()).name;
            }
        }
        r.foldedOther = Match::fold(other);
    }

    void build(Row &r)
    {
        r.cacheKey = IconProvider::wantsExtraction(r.scanned) ? IconProvider::cacheKey(r.scanned) : QString();
        computeMerged(r);
        applyOverride(r);
        computeDerived(r);
        r.eff.reset();
        r.icon.reset();
    }

    Effective effective(const Row &r) const
    {
        if (!r.eff) {
            const Settings::Layers layers = store ? store->layers(r.scanned.key) : Settings::Layers();
            const EffectiveSettings e = Settings::resolve(layers, r.merged, toolSnapshot());
            Effective out;
            out.mode = e.runMode;
            out.elevationMethod = e.elevationMethod;
            out.root = e.runAsRoot;
            out.confirm = e.confirmBeforeRun;
            out.promptArgs = e.promptArgs;
            out.single = e.singleInstance;
            r.eff = out;
        }
        return *r.eff;
    }

    QString iconSource(const Row &r) const
    {
        if (!r.icon) {
            r.icon = IconProvider::shared()->iconSource(r.merged, r.overrideIcon, metaOf(r), toolSnapshot());
        }
        return *r.icon;
    }

    QVariantList findings(const Row &r) const
    {
        QVariantList list;
        auto add = [&list](const QList<Finding> &fs, const QString &source) {
            for (const Finding &f : fs) {
                list.append(QVariantMap{{u"code"_s, f.code}, {u"severity"_s, severityId(f.severity)}, {u"args"_s, f.args}, {u"source"_s, source}});
            }
        };
        add(r.merged.findings, u"classify"_s);
        add(r.dyn.safety, u"safety"_s);
        add(r.dyn.signatureFindings, u"signature"_s);
        return list;
    }

    std::optional<Severity> worst(const Row &r) const
    {
        std::optional<Severity> w;
        for (const QList<Finding> *fs : {&r.merged.findings, &r.dyn.safety, &r.dyn.signatureFindings}) {
            for (const Finding &f : *fs) {
                if (!w || int(f.severity) > int(*w)) {
                    w = f.severity;
                }
            }
        }
        return w;
    }

    int nameOrderOf(int row) const
    {
        if (nameOrderDirty || nameOrder.size() != rows.size()) {
            if (!collator) {
                collator.emplace(QLocale());
                collatorIsC = collator->locale().language() == QLocale::C;
                if (!collatorIsC) {
                    collator->setNumericMode(true);
                }
                collator->setCaseSensitivity(Qt::CaseInsensitive);
            }
            std::vector<int> idx(rows.size());
            for (size_t i = 0; i < rows.size(); ++i) {
                idx[i] = int(i);
                const Row &r = *rows[i];
                if (!r.sortKey) {
                    r.sortKey.emplace(collator->sortKey(collatorIsC ? cLocaleSortText(r.name) : r.name));
                }
            }
            std::sort(idx.begin(), idx.end(), [this](int a, int b) {
                const Row &ra = *rows[size_t(a)];
                const Row &rb = *rows[size_t(b)];
                const int c = ra.sortKey->compare(*rb.sortKey);
                if (c != 0) {
                    return c < 0;
                }
                return ra.scanned.key < rb.scanned.key;
            });
            nameOrder.assign(rows.size(), 0);
            for (size_t pos = 0; pos < idx.size(); ++pos) {
                nameOrder[size_t(idx[pos])] = int(pos);
            }
            nameOrderDirty = false;
        }
        return nameOrder[size_t(row)];
    }

    QVariant value(const Row &r, int role) const
    {
        switch (role) {
        case KeyRole:
            return r.scanned.key;
        case ItemIdRole:
            return r.merged.itemId;
        case NameRole:
            return r.name;
        case ScannedNameRole:
            return r.merged.scannedName;
        case PathRole:
            return r.merged.path;
        case CanonicalPathRole:
            return r.merged.canonicalPath;
        case RelPathRole:
            return r.merged.relPath;
        case FolderIdRole:
            return r.merged.folderId;
        case FolderLabelRole:
            return r.isChain || r.merged.folderId.isEmpty() ? QString() : folderLabels.value(r.merged.folderId);
        case KindRole:
            return kindId(r.merged.kind);
        case KindToggleRole:
            return kindToggleId(r.merged.kind);
        case IsChainRole:
            return r.isChain;
        case IsLinkRole:
            return r.merged.hints.desktopIsLink;
        case ExecutableRole:
            return r.merged.executable;
        case CanMakeExecutableRole: {
            // A launcher needs the bit only while it is not trusted (S15): the ones the system
            // installs are trusted without it, and belong to the administrator.
            const Kind k = r.merged.kind;
            return !r.isChain && !r.merged.executable
                && (k == Kind::Elf || k == Kind::AppImage || k == Kind::Shell || k == Kind::Script
                    || (k == Kind::Desktop && r.merged.hints.desktopUntrusted));
        }
        case CommentRole:
            return r.overrideComment.isEmpty() ? r.merged.comment : r.overrideComment;
        case VersionRole:
            return r.merged.version;
        case IconSourceRole:
            return iconSource(r);
        case IconFallbackRole:
            if (r.isChain) {
                return u"media-playlist-play"_s;
            }
            return r.merged.fallbackIcon.isEmpty() ? u"application-x-executable"_s : r.merged.fallbackIcon;
        case PinnedRole:
            return r.pinned;
        case HiddenRole:
            return r.hidden;
        case GroupsRole:
            return r.groups;
        case PresetIdRole:
            return r.presetId;
        case HasOverrideRole:
            return r.hasOverride;
        case ModeRole:
            return effective(r).mode;
        case RootRole:
            return effective(r).root;
        case ElevationMethodRole:
            return effective(r).elevationMethod;
        case ConfirmRole:
            return effective(r).confirm;
        case PromptArgsRole:
            return effective(r).promptArgs;
        case SingleInstanceRole:
            return effective(r).single;
        case TerminalHintRole:
            return r.merged.hints.desktopTerminal || r.extractedTerminal;
        case ShortcutRole:
            return r.shortcut;
        case ShortcutStateRole:
            return r.shortcut.isEmpty() ? QString() : r.dyn.shortcutState;
        case RunAtLoginRole:
            return r.runAtLogin;
        case LoginStateRole:
            return r.dyn.loginState;
        case RunningRole:
            return r.dyn.runningCount > 0;
        case RunningCountRole:
            return r.dyn.runningCount;
        case RunStateRole:
            return r.dyn.runState;
        case RunCountRole:
            return r.dyn.stats.count;
        case LastStartRole:
            return double(r.dyn.stats.lastStartMs);
        case LastDurationRole:
            return double(r.dyn.stats.lastDurationMs);
        case LastExitCodeRole:
            return r.dyn.stats.lastExitCode;
        case LastOutcomeRole:
            return r.dyn.stats.lastOutcome;
        case FindingsRole:
            return findings(r);
        case SeverityRole: {
            const auto w = worst(r);
            return w ? severityId(*w) : QString();
        }
        case BlockedRole: {
            const auto w = worst(r);
            return w && *w == Severity::Block;
        }
        case SignatureRole:
            return r.merged.kind == Kind::AppImage ? r.dyn.signatureState : QString();
        case UntrustedRole:
            return r.merged.hints.desktopUntrusted;
        case SelectedRole:
            return selected.contains(r.scanned.key);
        case ChainStepsRole:
            return r.isChain ? int(r.chain.steps.size()) : 0;
        case ChainMissingRole:
            return r.isChain ? r.chainMissing : 0;
        case DesktopActionsRole: {
            QVariantList actions;
            if (r.merged.kind == Kind::Desktop) {
                const QStringList &ids = r.merged.hints.desktopActions;
                const QStringList &names = r.merged.hints.desktopActionNames;
                for (qsizetype i = 0; i < ids.size(); ++i) {
                    actions.append(QVariantMap{{u"id"_s, ids.at(i)}, {u"name"_s, i < names.size() ? names.at(i) : ids.at(i)}});
                }
            }
            return actions;
        }
        case InterpreterProgramRole: // what a script runs with, from its first line or its extension
            return r.merged.hints.interpreterProgram;
        case ShortcutConflictRole:
            return r.shortcut.isEmpty() ? QString() : r.dyn.shortcutConflict;
        case kFoldedNameRole:
            return r.foldedName;
        case kFoldedOtherRole:
            return r.foldedOther;
        default:
            return {};
        }
    }

    /// Roles whose value differs between two states of one row. Lazy roles (effective settings,
    /// iconSource) are compared only when `before` had them cached; `after` gets them recomputed then.
    QList<int> changedRoles(const Row &before, const Row &after) const
    {
        QList<int> roles;
        for (int role = KeyRole; role <= ShortcutConflictRole; ++role) {
            if (role == IconSourceRole || isEffectiveRole(role)) {
                continue;
            }
            if (value(before, role) != value(after, role)) {
                roles.append(role);
            }
        }
        if (before.icon && iconSource(after) != *before.icon) {
            roles.append(IconSourceRole);
        }
        if (before.eff) {
            const Effective a = *before.eff;
            const Effective b = effective(after);
            if (a.mode != b.mode) {
                roles.append(ModeRole);
            }
            if (a.root != b.root) {
                roles.append(RootRole);
            }
            if (a.elevationMethod != b.elevationMethod) {
                roles.append(ElevationMethodRole);
            }
            if (a.confirm != b.confirm) {
                roles.append(ConfirmRole);
            }
            if (a.promptArgs != b.promptArgs) {
                roles.append(PromptArgsRole);
            }
            if (a.single != b.single) {
                roles.append(SingleInstanceRole);
            }
        }
        std::sort(roles.begin(), roles.end());
        return roles;
    }

    void emitData(int first, int last, QList<int> roles)
    {
        if (roles.isEmpty() || first > last) {
            return;
        }
        if (std::any_of(roles.cbegin(), roles.cend(), isRelevantRole)) {
            roles.append(kRelevantRole);
        }
        Q_EMIT q->dataChanged(q->index(first), q->index(last), roles);
    }

    // ---- coalesced single-row changes --------------------------------------

    void markDirty(const QString &key, const QList<int> &roles)
    {
        if (roles.isEmpty()) {
            return;
        }
        QSet<int> &set = dirty[key];
        for (int r : roles) {
            set.insert(r);
        }
        if (!flushTimer.isActive()) {
            flushTimer.start(0);
        }
    }

    void flush()
    {
        if (dirty.isEmpty()) {
            return;
        }
        QList<std::pair<int, QSet<int>>> items;
        for (auto it = dirty.constBegin(); it != dirty.constEnd(); ++it) {
            const int row = rowIndex(it.key());
            if (row >= 0) {
                items.append({row, it.value()});
            }
        }
        dirty.clear();
        std::sort(items.begin(), items.end(), [](const auto &a, const auto &b) {
            return a.first < b.first;
        });
        qsizetype i = 0;
        while (i < items.size()) {
            const int first = items.at(i).first;
            int last = first;
            QSet<int> roles = items.at(i).second;
            qsizetype j = i + 1;
            while (j < items.size() && items.at(j).first == last + 1) {
                last = items.at(j).first;
                roles.unite(items.at(j).second);
                ++j;
            }
            QList<int> list(roles.begin(), roles.end());
            std::sort(list.begin(), list.end());
            emitData(first, last, list);
            i = j;
        }
    }

    /// Applies a change to one row and marks the roles whose value changed (coalesced).
    template<typename F>
    void changeRow(const QString &key, F &&mutate)
    {
        Row *r = rowFor(key);
        if (!r) {
            return;
        }
        const Row before = *r;
        mutate(*r);
        markDirty(key, changedRoles(before, *r));
    }

    // ---- tabs --------------------------------------------------------------

    QString autoTabOf(const Row &r) const
    {
        if (autoTabs == QLatin1String("folder")) {
            if (r.isChain) {
                return u"chains"_s;
            }
            return u"folder:"_s + (r.merged.folderId.isEmpty() ? u"extra"_s : r.merged.folderId);
        }
        if (autoTabs == QLatin1String("kind")) {
            return u"kind:"_s + kindToggleId(r.merged.kind);
        }
        return {};
    }

    static QVariantMap tab(const QString &id, const QString &type, const QString &name, const QString &kindId, const QString &icon, int count, bool editable)
    {
        return QVariantMap{{u"id"_s, id},     {u"type"_s, type},   {u"name"_s, name},         {u"kindId"_s, kindId},
                           {u"icon"_s, icon}, {u"count"_s, count}, {u"editable"_s, editable}};
    }

    QVariantList computeTabs() const
    {
        QVariantList list;
        int all = 0;
        QHash<QString, int> groupCounts, autoCounts;
        bool anyChain = false;
        for (const auto &ptr : rows) {
            const Row &r = *ptr;
            anyChain = anyChain || r.isChain;
            if (r.hidden) {
                continue;
            }
            ++all;
            for (const QString &g : r.groups) {
                groupCounts[g] += 1;
            }
            const QString autoTab = autoTabOf(r);
            if (!autoTab.isEmpty()) {
                autoCounts[autoTab] += 1;
            }
        }
        list.append(tab(u"all"_s, u"all"_s, i18n("All"), {}, u"view-list-icons"_s, all, false));
        for (const GroupInfo &g : groupList) {
            list.append(tab(u"group:"_s + g.id, u"group"_s, g.name, {}, g.icon.isEmpty() ? u"tag"_s : g.icon, groupCounts.value(g.id), true));
        }
        if (autoTabs == QLatin1String("folder")) {
            QStringList ids;
            for (const FolderDef &f : folders) {
                if (!ids.contains(f.id)) {
                    ids.append(f.id);
                }
            }
            for (int i = 0; i < scannedCount; ++i) {
                const QString &id = rows[size_t(i)]->merged.folderId;
                if (!id.isEmpty() && id != QLatin1String("extra") && !ids.contains(id)) {
                    ids.append(id);
                }
            }
            ids.append(u"extra"_s);
            QStringList shown;
            for (const QString &id : std::as_const(ids)) {
                if (autoCounts.value(u"folder:"_s + id) > 0) {
                    shown.append(id);
                }
            }
            if (shown.size() >= 2) {
                for (const QString &id : std::as_const(shown)) {
                    list.append(tab(u"folder:"_s + id, u"folder"_s, folderLabels.value(id), {}, u"folder"_s, autoCounts.value(u"folder:"_s + id), false));
                }
            }
            if (anyChain) {
                list.append(tab(u"chains"_s, u"chains"_s, i18n("Chains"), {}, u"media-playlist-play"_s, autoCounts.value(u"chains"_s), false));
            }
        } else if (autoTabs == QLatin1String("kind")) {
            static const Kind order[] = {Kind::Unknown, Kind::Elf, Kind::AppImage, Kind::Shell,      Kind::Script,       Kind::Desktop,
                                         Kind::Exe,     Kind::Jar, Kind::FlatpakRef, Kind::FlatpakBundle, Kind::Chain};
            QStringList shown;
            for (Kind k : order) {
                const QString id = kindToggleId(k);
                if (!shown.contains(id) && autoCounts.value(u"kind:"_s + id) > 0) {
                    shown.append(id);
                }
            }
            if (shown.size() >= 2) {
                for (const QString &id : std::as_const(shown)) {
                    list.append(tab(u"kind:"_s + id, u"kind"_s, {}, id, {}, autoCounts.value(u"kind:"_s + id), false));
                }
            }
        }
        return list;
    }

    const QVariantList &currentTabs() const
    {
        if (tabsDirty) {
            tabsCache = computeTabs();
            tabsDirty = false;
        }
        return tabsCache;
    }

    void markTabsDirty()
    {
        tabsDirty = true;
        if (!tabsTimer.isActive()) {
            tabsTimer.start(0);
        }
    }

    void emitTabsIfChanged()
    {
        const QVariantList &now = currentTabs();
        if (!tabsEmittedOnce || now != tabsEmitted) {
            tabsEmitted = now;
            tabsEmittedOnce = true;
            Q_EMIT q->tabsChanged();
        }
    }

    // ---- structural changes ------------------------------------------------

    void updateFolderLabels(bool emitChange)
    {
        QHash<QString, QString> labels = computeFolderLabels();
        if (labels == folderLabels) {
            return;
        }
        folderLabels = std::move(labels);
        if (emitChange && !rows.empty()) {
            emitData(0, int(rows.size()) - 1, {FolderLabelRole});
        }
        markTabsDirty();
    }

    void updateChainMissing()
    {
        for (int i = scannedCount; i < int(rows.size()); ++i) {
            Row &r = *rows[size_t(i)];
            int missing = 0;
            for (const ChainStep &s : std::as_const(r.chain.steps)) {
                if (rowIndex(s.key) < 0) {
                    ++missing;
                }
            }
            if (missing != r.chainMissing) {
                r.chainMissing = missing;
                markDirty(r.scanned.key, {ChainMissingRole});
            }
        }
    }

    std::unique_ptr<Row> makeRow(const ItemInfo &info, const ChainDef *chain)
    {
        auto r = std::make_unique<Row>();
        r->scanned = info;
        if (chain) {
            r->isChain = true;
            r->chain = *chain;
        }
        const auto parkedIt = parked.find(info.key);
        if (parkedIt != parked.end()) {
            r->dyn = parkedIt.value();
            parked.erase(parkedIt);
        }
        build(*r);
        return r;
    }

    void requestIcon(const Row &r)
    {
        if (!r.cacheKey.isEmpty()) {
            IconProvider::shared()->request(r.scanned);
        }
    }

    /// The diff by key for one block of rows [begin, end): removal runs from the highest row down,
    /// appended inserts, field-wise changes; a reset when more than half of the rows change (or
    /// `forceReset`).
    void diffBlock(int begin, int end, const QList<ItemInfo> &infos, const QList<ChainDef> *chains, bool forceReset)
    {
        QHash<QString, qsizetype> wanted;
        wanted.reserve(infos.size());
        for (qsizetype i = 0; i < infos.size(); ++i) {
            if (!wanted.contains(infos.at(i).key)) {
                wanted.insert(infos.at(i).key, i);
            }
        }
        QList<int> removed;
        qsizetype changedCount = 0;
        std::vector<char> present(size_t(infos.size()), 0);
        for (int row = begin; row < end; ++row) {
            const Row &r = *rows[size_t(row)];
            const auto it = wanted.constFind(r.scanned.key);
            if (it == wanted.constEnd()) {
                removed.append(row);
                continue;
            }
            present[size_t(it.value())] = 1;
            const bool same = chains ? sameChain(r.chain, chains->at(it.value())) : sameInfo(r.scanned, infos.at(it.value()));
            if (!same) {
                ++changedCount;
            }
        }
        QList<qsizetype> added;
        for (qsizetype i = 0; i < infos.size(); ++i) {
            if (!present[size_t(i)] && wanted.value(infos.at(i).key) == i) {
                added.append(i);
            }
        }
        const qsizetype changes = removed.size() + added.size() + changedCount;
        const qsizetype blockSize = std::max<qsizetype>(end - begin, infos.size());
        const bool reset = forceReset || (changes > 0 && changes * 2 > blockSize);
        QStringList removedKeys;

        if (reset) {
            q->beginResetModel();
            std::vector<std::unique_ptr<Row>> old;
            for (int row = begin; row < end; ++row) {
                old.push_back(std::move(rows[size_t(row)]));
            }
            std::unordered_map<QString, std::unique_ptr<Row>> byKey;
            for (auto &r : old) {
                QString key = r->scanned.key;
                byKey.emplace(std::move(key), std::move(r));
            }
            std::vector<std::unique_ptr<Row>> block;
            for (qsizetype i = 0; i < infos.size(); ++i) {
                if (wanted.value(infos.at(i).key) != i) {
                    continue; // duplicate key in the input
                }
                const ChainDef *chain = chains ? &chains->at(i) : nullptr;
                auto existing = byKey.find(infos.at(i).key);
                std::unique_ptr<Row> r;
                if (existing != byKey.end() && existing->second) {
                    r = std::move(existing->second);
                    byKey.erase(existing);
                    const QString oldCacheKey = r->cacheKey;
                    r->scanned = infos.at(i);
                    if (chain) {
                        r->chain = *chain;
                    }
                    build(*r);
                    if (r->cacheKey != oldCacheKey) {
                        requestIcon(*r);
                    }
                } else {
                    r = makeRow(infos.at(i), chain);
                    requestIcon(*r);
                }
                block.push_back(std::move(r));
            }
            for (auto it = byKey.begin(); it != byKey.end(); ++it) {
                if (it->second) {
                    parked.insert(it->first, it->second->dyn);
                    removedKeys.append(it->first);
                }
            }
            rows.erase(rows.begin() + begin, rows.begin() + end);
            const int newSize = int(block.size());
            rows.insert(rows.begin() + begin, std::make_move_iterator(block.begin()), std::make_move_iterator(block.end()));
            if (!chains) {
                scannedCount = newSize;
            }
            reindex();
            q->endResetModel();
        } else {
            // removals, highest row first, in contiguous runs
            std::sort(removed.begin(), removed.end(), std::greater<int>());
            qsizetype i = 0;
            while (i < removed.size()) {
                const int last = removed.at(i);
                int first = last;
                qsizetype j = i + 1;
                while (j < removed.size() && removed.at(j) == first - 1) {
                    first = removed.at(j);
                    ++j;
                }
                q->beginRemoveRows({}, first, last);
                for (int row = first; row <= last; ++row) {
                    const Row &r = *rows[size_t(row)];
                    parked.insert(r.scanned.key, r.dyn);
                    removedKeys.append(r.scanned.key);
                }
                rows.erase(rows.begin() + first, rows.begin() + last + 1);
                if (!chains) {
                    scannedCount -= last - first + 1;
                }
                end -= last - first + 1;
                reindex();
                q->endRemoveRows();
                i = j;
            }
            // changed rows (positions shifted by the removals, so they are found by key again)
            for (int row = begin; row < end; ++row) {
                Row &r = *rows[size_t(row)];
                const auto it = wanted.constFind(r.scanned.key);
                if (it == wanted.constEnd()) {
                    continue;
                }
                const bool same = chains ? sameChain(r.chain, chains->at(it.value())) : sameInfo(r.scanned, infos.at(it.value()));
                if (same) {
                    continue;
                }
                const Row before = r;
                r.scanned = infos.at(it.value());
                if (chains) {
                    r.chain = chains->at(it.value());
                }
                build(r);
                if (r.cacheKey != before.cacheKey) {
                    requestIcon(r);
                }
                if (r.merged.itemId != before.merged.itemId) {
                    indexDirty = true;
                }
                const QList<int> roles = changedRoles(before, r);
                emitData(row, row, roles);
            }
            // inserts, appended at the end of the block in the given order
            if (!added.isEmpty()) {
                q->beginInsertRows({}, end, end + int(added.size()) - 1);
                std::vector<std::unique_ptr<Row>> block;
                for (qsizetype idx : std::as_const(added)) {
                    block.push_back(makeRow(infos.at(idx), chains ? &chains->at(idx) : nullptr));
                }
                for (const auto &r : block) {
                    requestIcon(*r);
                }
                rows.insert(rows.begin() + end, std::make_move_iterator(block.begin()), std::make_move_iterator(block.end()));
                if (!chains) {
                    scannedCount += int(added.size());
                }
                reindex();
                q->endInsertRows();
            }
        }
        if (!removedKeys.isEmpty()) {
            bool selectionTouched = false;
            for (const QString &k : std::as_const(removedKeys)) {
                if (rowIndex(k) >= 0) {
                    continue; // re-added in the same reset
                }
                selectionTouched = selected.remove(k) || selectionTouched;
                dirty.remove(k);
            }
            if (selectionTouched) {
                selectedList.reset();
                Q_EMIT q->selectionChanged();
            }
            Q_EMIT q->rowsKeysRemoved(removedKeys);
        }
        if (reset) {
            selectedList.reset(); // model order of the selection may have changed
        }
        if (changes > 0 || reset) {
            nameOrderDirty = true;
            updateChainMissing();
            markTabsDirty();
        }
    }
};

ItemModel::ItemModel(ItemStore *store, QObject *parent)
    : QAbstractListModel(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->store = store;
    d->flushTimer.setSingleShot(true);
    connect(&d->flushTimer, &QTimer::timeout, this, [this]() {
        d->flush();
    });
    d->tabsTimer.setSingleShot(true);
    connect(&d->tabsTimer, &QTimer::timeout, this, [this]() {
        d->emitTabsIfChanged();
    });
}

ItemModel::~ItemModel() = default;

QHash<int, QByteArray> ItemModel::roleNames() const
{
    static const QHash<int, QByteArray> names = [] {
        QHash<int, QByteArray> n;
        int role = Qt::UserRole + 1;
        for (const char *name : {
                 "key",          "itemId",       "name",          "scannedName",    "path",        "canonicalPath",     "relPath",
                 "folderId",     "folderLabel",  "kind",          "kindToggle",     "isChain",     "isLink",            "executable",
                 "canMakeExecutable", "comment", "version",       "iconSource",     "iconFallback", "pinned",           "hidden",
                 "groups",       "presetId",     "hasOverride",   "mode",           "runAsRoot",   "elevationMethod",   "confirmBeforeRun",
                 "promptArgs",   "singleInstance", "terminalHint", "shortcut",      "shortcutState", "runAtLogin",      "loginState",
                 "running",      "runningCount", "runState",      "runCount",       "lastStartMs", "lastDurationMs",    "lastExitCode",
                 "lastOutcome",  "findings",     "severity",      "blocked",        "signature",   "untrustedLauncher", "selected",
                 "chainSteps",   "chainMissingSteps", "desktopActions", "interpreterProgram", "shortcutConflict",
             }) {
            n.insert(role++, name);
        }
        return n;
    }();
    return names;
}

int ItemModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : int(d->rows.size());
}

QVariant ItemModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || size_t(index.row()) >= d->rows.size()) {
        return {};
    }
    if (role == kNameOrderRole) {
        return d->nameOrderOf(index.row());
    }
    return d->value(*d->rows[size_t(index.row())], role);
}

bool ItemModel::available() const
{
    return d->available;
}

QString ItemModel::errorText() const
{
    return {};
}

QVariantList ItemModel::tabs() const
{
    return d->currentTabs();
}

QString ItemModel::autoTabs() const
{
    return d->autoTabs;
}

void ItemModel::setAutoTabs(const QString &autoTabs)
{
    const QString value = (autoTabs == QLatin1String("kind") || autoTabs == QLatin1String("none")) ? autoTabs : u"folder"_s;
    if (value == d->autoTabs) {
        return;
    }
    d->autoTabs = value;
    d->markTabsDirty();
    Q_EMIT autoTabsChanged();
}

int ItemModel::selectedCount() const
{
    return int(d->selected.size());
}

QStringList ItemModel::selectedKeys() const
{
    if (!d->selectedList) {
        QStringList list;
        if (!d->selected.isEmpty()) {
            for (const auto &r : d->rows) {
                if (d->selected.contains(r->scanned.key)) {
                    list.append(r->scanned.key);
                }
            }
        }
        d->selectedList = list;
    }
    return *d->selectedList;
}

void ItemModel::setScanned(const QList<ItemInfo> &items)
{
    const int before = rowCount();
    const bool first = d->firstScan;
    if (first) {
        d->loadMeta();
    }
    d->firstScan = false;
    d->diffBlock(0, d->scannedCount, items, nullptr, first);
    d->updateFolderLabels(!first);
    if (!d->rows.empty()) {
        d->nameOrderOf(0); // the collation order is built here, after a scan, not on the first keystroke
    }
    if (rowCount() != before) {
        Q_EMIT countChanged();
    }
    if (!d->available) {
        d->available = true;
        Q_EMIT availableChanged();
    }
}

void ItemModel::setChains(const QList<ChainDef> &chains)
{
    d->ensureMeta();
    const int before = rowCount();
    QList<ItemInfo> infos;
    infos.reserve(chains.size());
    for (const ChainDef &c : chains) {
        infos.append(chainInfo(c));
    }
    d->diffBlock(d->scannedCount, int(d->rows.size()), infos, &chains, false);
    if (rowCount() != before) {
        Q_EMIT countChanged();
    }
}

void ItemModel::overridesChanged(const QStringList &keys)
{
    d->ensureMeta();
    if (keys.isEmpty()) {
        if (d->rows.empty()) {
            return;
        }
        QSet<int> roles;
        for (auto &ptr : d->rows) {
            const Row before = *ptr;
            d->applyOverride(*ptr);
            d->computeDerived(*ptr);
            ptr->eff.reset();
            ptr->icon.reset();
            for (int role : d->changedRoles(before, *ptr)) {
                roles.insert(role);
            }
        }
        roles.insert(IconSourceRole);
        for (int role : effectiveRoles()) {
            roles.insert(role);
        }
        QList<int> list(roles.begin(), roles.end());
        std::sort(list.begin(), list.end());
        d->emitData(0, rowCount() - 1, list);
    } else {
        for (const QString &key : keys) {
            d->changeRow(key, [this](Row &r) {
                d->applyOverride(r);
                d->computeDerived(r);
                r.eff.reset(); // recomputed by changedRoles() when it was cached before
                r.icon.reset();
            });
        }
    }
    d->markTabsDirty();
}

void ItemModel::groupsChanged()
{
    d->ensureMeta();
    d->loadGroups();
    bool changed = false;
    for (auto &ptr : d->rows) {
        const QStringList oldGroups = ptr->groups;
        d->applyOverride(*ptr);
        d->computeDerived(*ptr);
        changed = changed || oldGroups != ptr->groups;
    }
    if (changed && !d->rows.empty()) {
        d->emitData(0, rowCount() - 1, {GroupsRole});
    }
    d->markTabsDirty();
}

void ItemModel::foldersChanged()
{
    d->ensureMeta();
    d->loadFolders();
    d->updateFolderLabels(true);
    d->markTabsDirty();
}

void ItemModel::setSudoNoPasswdAllowed(bool on)
{
    if (d->sudoNoPasswdAllowed == on) {
        return;
    }
    d->sudoNoPasswdAllowed = on;
    d->tools.reset();
    if (!d->rows.empty()) {
        invalidateEffective();
    }
}

void ItemModel::invalidateEffective()
{
    d->ensureMeta();
    d->loadPresets(); // presetsChanged is wired here
    d->tools.reset();
    bool presetChanged = false;
    for (auto &ptr : d->rows) {
        ptr->eff.reset();
        if (IconProvider::shared()->canRetry(ptr->cacheKey)) {
            d->requestIcon(*ptr); // e.g. unsquashfs was installed (ToolProbe::changed)
        }
        const QString oldPreset = ptr->presetId;
        d->applyOverride(*ptr);
        presetChanged = presetChanged || oldPreset != ptr->presetId;
    }
    if (d->rows.empty()) {
        return;
    }
    QList<int> roles = effectiveRoles();
    if (presetChanged) {
        roles.append(PresetIdRole);
        std::sort(roles.begin(), roles.end());
    }
    d->emitData(0, rowCount() - 1, roles);
}

void ItemModel::applyExtracted(const QString &itemKey)
{
    d->changeRow(itemKey, [this](Row &r) {
        d->computeMerged(r);
        d->computeDerived(r);
        r.eff.reset(); // recomputed by changedRoles() when it was cached before
        r.icon.reset();
    });
}

void ItemModel::setRunning(const QString &key, int runningCount, const QString &runState)
{
    if (Row *r = d->rowFor(key)) {
        QList<int> roles;
        if ((r->dyn.runningCount > 0) != (runningCount > 0)) {
            roles.append(RunningRole);
        }
        if (r->dyn.runningCount != runningCount) {
            roles.append(RunningCountRole);
        }
        if (r->dyn.runState != runState) {
            roles.append(RunStateRole);
        }
        r->dyn.runningCount = runningCount;
        r->dyn.runState = runState;
        d->markDirty(key, roles);
    } else {
        Dyn &dyn = d->parked[key];
        dyn.runningCount = runningCount;
        dyn.runState = runState;
    }
}

void ItemModel::setStats(const QString &key, const ItemStats &stats)
{
    Row *r = d->rowFor(key);
    if (!r) {
        d->parked[key].stats = stats;
        return;
    }
    if (r->dyn.stats == stats) {
        return;
    }
    d->changeRow(key, [&stats](Row &row) {
        row.dyn.stats = stats;
    });
}

void ItemModel::setFindings(const QString &key, const QString &source, const QList<Finding> &findings)
{
    const bool signature = source == QLatin1String("signature");
    if (!signature && source != QLatin1String("safety")) {
        return;
    }
    Row *r = d->rowFor(key);
    if (!r) {
        Dyn &dyn = d->parked[key];
        (signature ? dyn.signatureFindings : dyn.safety) = findings;
        return;
    }
    if ((signature ? r->dyn.signatureFindings : r->dyn.safety) == findings) {
        return;
    }
    d->changeRow(key, [signature, &findings](Row &row) {
        (signature ? row.dyn.signatureFindings : row.dyn.safety) = findings;
    });
}

void ItemModel::setSignatureState(const QString &key, const QString &state)
{
    Row *r = d->rowFor(key);
    if (!r) {
        d->parked[key].signatureState = state;
        return;
    }
    if (r->dyn.signatureState == state) {
        return;
    }
    d->changeRow(key, [&state](Row &row) {
        row.dyn.signatureState = state;
    });
}

void ItemModel::setLoginState(const QString &key, const QString &state)
{
    Row *r = d->rowFor(key);
    if (!r) {
        d->parked[key].loginState = state;
        return;
    }
    if (r->dyn.loginState == state) {
        return;
    }
    d->changeRow(key, [&state](Row &row) {
        row.dyn.loginState = state;
    });
}

void ItemModel::setShortcutState(const QString &key, const QString &state)
{
    Row *r = d->rowFor(key);
    if (!r) {
        d->parked[key].shortcutState = state;
        return;
    }
    if (r->dyn.shortcutState == state) {
        return;
    }
    d->changeRow(key, [&state](Row &row) {
        row.dyn.shortcutState = state;
    });
}

void ItemModel::setShortcutConflict(const QString &key, const QString &holder)
{
    Row *r = d->rowFor(key);
    if (!r) {
        d->parked[key].shortcutConflict = holder;
        return;
    }
    if (r->dyn.shortcutConflict == holder) {
        return;
    }
    d->changeRow(key, [&holder](Row &row) {
        row.dyn.shortcutConflict = holder;
    });
}

const ItemInfo *ItemModel::info(const QString &key) const
{
    const Row *r = d->rowFor(key);
    return r ? &r->merged : nullptr;
}

QString ItemModel::keyForItemId(const QString &itemId) const
{
    d->ensureIndex();
    return d->keyOfItemId.value(itemId);
}

QString ItemModel::displayName(const QString &key) const
{
    const Row *r = d->rowFor(key);
    return r ? r->name : QString();
}

QString ItemModel::iconSource(const QString &key) const
{
    const Row *r = d->rowFor(key);
    return r ? d->iconSource(*r) : QString();
}

ItemStats ItemModel::stats(const QString &key) const
{
    if (const Row *r = d->rowFor(key)) {
        return r->dyn.stats;
    }
    return d->parked.value(key).stats;
}

int ItemModel::rowOf(const QString &key) const
{
    return d->rowIndex(key);
}

QStringList ItemModel::keys() const
{
    QStringList list;
    list.reserve(qsizetype(d->rows.size()));
    for (const auto &r : d->rows) {
        list.append(r->scanned.key);
    }
    return list;
}

QStringList ItemModel::tabsOf(int row) const
{
    if (row < 0 || size_t(row) >= d->rows.size()) {
        return {};
    }
    const Row &r = *d->rows[size_t(row)];
    QStringList tabs{u"all"_s};
    for (const QString &g : r.groups) {
        tabs.append(u"group:"_s + g);
    }
    const QString autoTab = d->autoTabOf(r);
    if (!autoTab.isEmpty()) {
        tabs.append(autoTab);
    }
    return tabs;
}

QList<ItemModel::MatchHit> ItemModel::match(const QStringList &foldedTokens, int limit) const
{
    QList<MatchHit> hits;
    for (size_t i = 0; i < d->rows.size(); ++i) {
        const Row &r = *d->rows[i];
        if (r.hidden) {
            continue;
        }
        bool exact = false;
        const int rank = Match::rank(foldedTokens, r.foldedName, r.foldedOther, &exact);
        if (rank >= 0) {
            hits.append({int(i), rank, exact});
        }
    }
    std::sort(hits.begin(), hits.end(), [this](const MatchHit &a, const MatchHit &b) {
        if (a.rank != b.rank) {
            return a.rank < b.rank;
        }
        if (a.exact != b.exact) {
            return a.exact;
        }
        const int ca = d->rows[size_t(a.row)]->dyn.stats.count;
        const int cb = d->rows[size_t(b.row)]->dyn.stats.count;
        if (ca != cb) {
            return ca > cb;
        }
        return d->nameOrderOf(a.row) < d->nameOrderOf(b.row);
    });
    if (limit >= 0 && hits.size() > limit) {
        hits.resize(limit);
    }
    return hits;
}

bool ItemModel::isSelected(const QString &key) const
{
    return d->selected.contains(key);
}

void ItemModel::setSelectedKeys(const QSet<QString> &keys)
{
    QSet<QString> next;
    for (const QString &k : keys) {
        if (d->rowIndex(k) >= 0) {
            next.insert(k);
        }
    }
    if (next == d->selected) {
        return;
    }
    for (const QString &k : std::as_const(d->selected)) {
        if (!next.contains(k)) {
            d->markDirty(k, {SelectedRole});
        }
    }
    for (const QString &k : std::as_const(next)) {
        if (!d->selected.contains(k)) {
            d->markDirty(k, {SelectedRole});
        }
    }
    d->selected = std::move(next);
    d->selectedList.reset();
    Q_EMIT selectionChanged();
}

QVariantMap ItemModel::get(const QString &key) const
{
    QVariantMap map;
    const Row *r = d->rowFor(key);
    if (!r) {
        return map;
    }
    const auto names = roleNames();
    for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
        map.insert(QString::fromLatin1(it.value()), d->value(*r, it.key()));
    }
    return map;
}

bool ItemModel::contains(const QString &key) const
{
    return d->rowIndex(key) >= 0;
}

void ItemModel::setSelected(const QStringList &keys, bool selected)
{
    QSet<QString> next = d->selected;
    for (const QString &k : keys) {
        if (selected) {
            next.insert(k);
        } else {
            next.remove(k);
        }
    }
    setSelectedKeys(next);
}

void ItemModel::clearSelection()
{
    setSelectedKeys({});
}

void ItemModel::refresh()
{
    d->tools.reset();
    IconProvider::shared()->forgetMissingThemeIcons();
    for (auto &ptr : d->rows) {
        ptr->eff.reset();
        ptr->icon.reset();
        if (!ptr->cacheKey.isEmpty() && (!IconProvider::shared()->cached(ptr->cacheKey) || IconProvider::shared()->canRetry(ptr->cacheKey))) {
            d->requestIcon(*ptr);
        }
    }
    if (d->rows.empty()) {
        return;
    }
    QList<int> roles = effectiveRoles();
    roles.append(IconSourceRole);
    std::sort(roles.begin(), roles.end());
    d->emitData(0, rowCount() - 1, roles);
}
}
