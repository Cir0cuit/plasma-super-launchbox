// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemStore — owner of every JSON configuration entry of one widget. QML-facing, uncreatable
// (owned by LaunchboxInstance).
//
// Inputs are the config strings LaunchboxInstance forwards: loadConfig() once (all entries plus
// schemaVersion, migration), then setConfig() per change; equal strings are no-ops. Keys:
// folders extraFiles fileKinds runDefaults presets itemOverrides groups chains manualOrder.
//
// Rules: every stored JSON passes Settings::sanitize for its layer before use; the store never
// keeps an invalid value (it logs and drops it). Writes are deterministic (compactJson). The store
// never writes Plasmoid.configuration itself: every change emits configWriteRequested(key, json)
// and QML writes it immediately (no debounce here). Override entries that become {} are deleted;
// overrides of keys that no longer exist are kept (a folder may be offline). Sidecar sync
// happens here through Sidecar; edits of travelling fields of items in `sync` folders go to the
// sidecar. A config written by a newer version makes the store read-only until
// acceptNewerConfig(). Import, sidecar reads, presets and migration never approve root.
// setOverrideField also accepts "settings.env.<NAME>".

#pragma once

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>

#include <memory>

#include "fileclassifier.h"
#include "folderscanner.h"
#include "paths.h"
#include "itemtypes.h"
#include "settingsresolver.h"

namespace SLB
{
class TrustStore;

class ItemStore : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: the configuration was loaded (loadConfig called).
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    /// STATE: last parse error of a config entry (or the read-only explanation).
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: folder objects.
    Q_PROPERTY(QVariantList folders READ folders NOTIFY foldersChanged)
    /// STATE: presets.
    Q_PROPERTY(QVariantList presets READ presets NOTIFY presetsChanged)
    /// STATE: custom groups, in tab order.
    Q_PROPERTY(QVariantList groups READ groups NOTIFY groupsChanged)
    /// STATE: chains.
    Q_PROPERTY(QVariantList chains READ chains NOTIFY chainsChanged)
    /// STATE: sparse global layer.
    Q_PROPERTY(QVariantMap runDefaults READ runDefaults NOTIFY runDefaultsChanged)
    /// STATE: [{key,itemId,name,sequence}] of overrides with a shortcut.
    Q_PROPERTY(QVariantList shortcutEntries READ shortcutEntries NOTIFY shortcutEntriesChanged)
    /// STATE: the extraFiles entry.
    Q_PROPERTY(QStringList extraFiles READ extraFiles NOTIFY extraFilesChanged)
    /// STATE: schemaVersion of the loaded configuration.
    Q_PROPERTY(int schemaVersion READ schemaVersion NOTIFY schemaVersionChanged)
    /// STATE: a newer configuration is used read-only.
    Q_PROPERTY(bool readOnly READ readOnly NOTIFY readOnlyChanged)
    /// STATE: per-folder sidecar status {"<folderId>": {state, message, items, unmatched, version}}.
    Q_PROPERTY(QVariantMap sidecarStatus READ sidecarStatus NOTIFY sidecarStatusChanged)

public:
    explicit ItemStore(QObject *parent = nullptr);
    ~ItemStore() override;

    bool available() const;
    QString errorText() const;
    QVariantList folders() const;
    QVariantList presets() const;
    QVariantList groups() const;
    QVariantList chains() const;
    QVariantMap runDefaults() const;
    QVariantList shortcutEntries() const;
    int schemaVersion() const;
    bool readOnly() const;
    QVariantMap sidecarStatus() const;

    // INPUTS (LaunchboxInstance forwards the config strings; equal strings are no-ops)
    void loadConfig(const QHash<QString, QString> &entries, int schemaVersion); // first load; then setConfig per change
    void setConfig(const QString &key, const QString &json); // key ∈ folders extraFiles fileKinds runDefaults presets itemOverrides groups chains manualOrder
    QString configString(const QString &key) const; // canonical serialisation (compactJson)
    void setScannedItems(const QList<ItemInfo> *items); // read-only view for sidecar/name lookups
    /// A scan of the folder finished (FolderScanner::scanFinished), changed or not;
    /// re-reads its sidecar on the next event-loop turn unless a read of it starts before that.
    void rereadSidecar(const QString &folderId);
    void setTrustStore(TrustStore *trust);
    /// The instance's paths and token (config backups to Paths::configBackupDir(token)).
    /// Called by LaunchboxInstance before loadConfig.
    void setPaths(const Paths &paths, const QString &token);

    // C++ API for other units
    QJsonObject itemLayer(const QString &key) const; // override.settings (sparse)
    QJsonObject presetLayer(const QString &key) const; // settings of the linked preset, {} if none/missing
    QJsonObject globalLayer() const;
    QJsonObject overrideObject(const QString &key) const; // whole override
    QJsonObject sidecarLayer(const QString &key) const; // sanitized sidecar layer ({} when not applicable)
    Settings::Layers layers(const QString &key, const QJsonObject &adhoc = {}) const; // what Launcher passes to resolve
    QStringList overrideKeys() const; // all keys of itemOverrides
    QList<FolderDef> folderDefs() const;
    QStringList extraFiles() const;
    KindConfig kindConfig() const;
    QList<ChainDef> chainDefs() const;
    QStringList manualOrder(const QString &tabId) const;

    // QML API (each change emits configWriteRequested for the touched entry; never writes Plasmoid.configuration itself)
    Q_INVOKABLE QVariantMap override(const QString &key) const;
    Q_INVOKABLE void setOverride(const QString &key, const QVariantMap &obj); // replace; {} removes the entry
    /// field: top-level, "settings.<name>" or "settings.env.<NAME>"; undefined/null removes
    Q_INVOKABLE void setOverrideField(const QString &key, const QString &field, const QVariant &value);
    /// key → shortcut ("" clears it), written together; for changes made in System Settings, which
    /// count: another item that still holds one of the shortcuts loses it.
    Q_INVOKABLE void setShortcuts(const QVariantMap &shortcuts);
    Q_INVOKABLE void setPinned(const QStringList &keys, bool pinned);
    Q_INVOKABLE void setHidden(const QStringList &keys, bool hidden);
    Q_INVOKABLE void setItemGroups(const QString &key, const QStringList &groupIds);
    Q_INVOKABLE void setGroupMembership(const QStringList &keys, const QString &groupId, bool member);
    Q_INVOKABLE QString addGroup(const QString &name, const QString &icon = {}); // returns id
    Q_INVOKABLE void renameGroup(const QString &id, const QString &name, const QString &icon);
    Q_INVOKABLE void removeGroup(const QString &id); // also removes memberships and manualOrder["group:<id>"]
    Q_INVOKABLE void moveGroup(int from, int to);
    Q_INVOKABLE QString addPreset(const QString &name, const QString &icon, const QVariantMap &settings);
    Q_INVOKABLE void updatePreset(const QString &id, const QString &name, const QString &icon, const QVariantMap &settings);
    Q_INVOKABLE void removePreset(const QString &id); // items linking it are unlinked
    Q_INVOKABLE void applyPreset(const QStringList &keys, const QString &presetId); // "" unlinks
    Q_INVOKABLE QString addChain(const QString &name, const QStringList &keys, const QString &mode, bool stopOnFailure);
    Q_INVOKABLE void updateChain(const QString &id, const QVariantMap &chain);
    Q_INVOKABLE void removeChain(const QString &id); // also removes override "chain:<id>"
    Q_INVOKABLE void setManualOrder(const QString &tabId, const QStringList &keys);
    Q_INVOKABLE void addExtraFiles(const QStringList &paths);
    Q_INVOKABLE void removeExtraFile(const QString &path);
    Q_INVOKABLE void importSidecar(const QString &folderId, bool replaceExisting);
    Q_INVOKABLE void exportSidecar(const QString &folderId);
    Q_INVOKABLE QVariantMap layersFor(const QString &key) const; // {global, preset, sidecar, item} for the editor
    Q_INVOKABLE QVariantMap sidecarEntry(const QString &key) const; // the item's travelling fields from the sidecar
    Q_INVOKABLE bool sidecarSuggestsRoot(const QString &key) const;
    Q_INVOKABLE void forgetItems(const QStringList &keys); // overrides, manual order, trust revoke; emits itemsForgotten (stats/lastargs)
    /// The stored settings of `keys` and their places in every manual order; the approval of an item goes with its
    /// settings, as in setOverride(key, {}). Unlike forgetItems(): no itemsForgotten, so run history, counts and
    /// remembered arguments stay (LaunchboxInstance::removeMissingOverrides: the files may come back).
    void removeOverrides(const QStringList &keys);
    Q_INVOKABLE void acceptNewerConfig();
    Q_INVOKABLE void refresh(); // re-read sidecars

Q_SIGNALS:
    void configWriteRequested(const QString &key, const QString &json);
    void overridesChanged(const QStringList &keys); // keys whose override changed ([] = many)
    void foldersChanged();
    void presetsChanged();
    void groupsChanged();
    void chainsChanged();
    void runDefaultsChanged();
    void kindConfigChanged();
    void extraFilesChanged();
    void manualOrderChanged();
    void shortcutEntriesChanged();
    void availableChanged();
    void errorTextChanged();
    void schemaVersionWriteRequested(int version);
    void itemsForgotten(const QStringList &keys);
    void schemaVersionChanged();
    void readOnlyChanged();
    void sidecarStatusChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
