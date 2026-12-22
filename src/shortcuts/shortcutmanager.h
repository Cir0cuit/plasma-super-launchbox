// SPDX-License-Identifier: GPL-2.0-or-later
//
// ShortcutManager — per-item global shortcuts through KGlobalAccel, in the optional QML module
// io.github.cir0cuit.superlaunchbox.shortcuts. One per widget, created by ShortcutsBridge.qml; it
// does not link the core module and talks to the instance only through QML properties and signals.
//
//  * One QAction per entry (objectName "launch-<token>_<itemId>", component kComponentName),
//    owned by the manager; nothing is registered before `token` is set and componentComplete ran.
//  * entries are diffed by key: new → apply; changed sequence or name → apply again; gone →
//    unregister (also when the item was missing and has no action); present=false → delete
//    without unregister (inactive in System Settings).
//  * Read-back after every apply: requested but empty, or the key going to another owner (the
//    one kglobalacceld triggers, see keyTakenBy()) → conflict with that owner's name.
//  * External changes (System Settings) → shortcutChanged(key, sequence).
//  * Backend calls are queued, at most 10 per zero-timer turn (KGlobalAccel's synchronous API
//    is the only accepted blocking call).
//  * Destruction with removalPending unregisters every action and, as the last manager of the
//    process, cleans the component; otherwise actions are only deleted.
//  * removeOrphans() works on the kglobalaccel bus API, all calls asynchronous; tokens passed
//    while kglobalaccel is not available wait until it appears.
// ShortcutBackend is the seam over KGlobalAccel; tests use a fake backend.

#pragma once

#include <QKeySequence>
#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QQmlParserStatus>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

#include <memory>

class QAction;

namespace SLB
{
/// One action that holds a key, as kglobalacceld lists it (globalShortcutsByKey).
struct ShortcutHolder {
    QString component; // component unique name
    QString action; // action unique name
    QString text; // "<friendly action> (<friendly component>)"
    bool active = true; // grabbed: its program is running (for our own component: a live QAction of this process)
};

/// The owner() rule of the real backend, separate so tests can use it.
/// kglobalacceld 6 triggers the holder with the lowest serial (the earliest registered): on X11
/// among all holders, inactive ones included (then nothing fires), elsewhere among the active
/// ones. `lowest` indexes that holder in `holders` (actionList), -1 if unknown. Returns the text
/// of the holder that gets the key instead of `selfAction` of our component, "" if it is ours or
/// free. When the order is unknown (no `lowest`, or an inactive one off X11), any other holder
/// that could be triggered counts.
QString keyTakenBy(const QList<ShortcutHolder> &holders, qsizetype lowest, const QString &selfAction, bool x11);

/// Seam over KGlobalAccel so the logic is testable without kglobalacceld.
class ShortcutBackend
{
public:
    virtual ~ShortcutBackend() = default;
    /// First call per action: setDefaultShortcut(a, {}, NoAutoloading); then setShortcut(a, {seq} or {}, NoAutoloading).
    virtual void apply(QAction *a, const QKeySequence &seq) = 0;
    virtual QKeySequence actual(const QAction *a) const = 0; // KGlobalAccel::self()->shortcut(a).value(0)
    virtual void unregister(QAction *a) = 0; // KGlobalAccel::self()->removeAllShortcuts(a)
    /// "<friendly action> (<friendly component>)" of the holder triggered by seq instead of exceptActionId (keyTakenBy()), "" if none.
    virtual QString owner(const QKeySequence &seq, const QString &exceptActionId) const = 0;
    virtual bool cleanComponent() = 0; // KGlobalAccel::cleanComponent(kComponentName)
};

class ShortcutManager : public QObject, public QQmlParserStatus
{
    Q_OBJECT
    QML_ELEMENT
    Q_INTERFACES(QQmlParserStatus)

    /// STATE: org.kde.kglobalaccel has an owner (async NameHasOwner + QDBusServiceWatcher).
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// INPUT: LaunchboxInstance.instanceToken; first non-empty value wins.
    Q_PROPERTY(QString token READ token WRITE setToken NOTIFY tokenChanged)
    /// INPUT: LaunchboxInstance.shortcutEntries ([{key, itemId, name, sequence, present}]).
    Q_PROPERTY(QVariantList entries READ entries WRITE setEntries NOTIFY entriesChanged)
    /// INPUT: LaunchboxInstance.pendingRemoval; Services.qml also sets it when the shortcuts are switched off.
    Q_PROPERTY(bool removalPending READ removalPending WRITE setRemovalPending NOTIFY removalPendingChanged)
    /// STATE: key → {state: "ok"|"conflict"|"unavailable", requested, actual, conflictWith}.
    Q_PROPERTY(QVariantMap states READ states NOTIFY statesChanged)

public:
    explicit ShortcutManager(QObject *parent = nullptr); // real KGlobalAccel backend
    ShortcutManager(std::unique_ptr<ShortcutBackend> backend, QObject *parent); // tests
    ~ShortcutManager() override;

    bool available() const;
    QString errorText() const;
    QString token() const;
    void setToken(const QString &token);
    QVariantList entries() const;
    void setEntries(const QVariantList &entries);
    bool removalPending() const;
    void setRemovalPending(bool removalPending);
    QVariantMap states() const;

    static QString actionId(const QString &token, const QString &itemId); // "launch-<token>_<itemId>"
    Q_INVOKABLE QString conflictFor(const QString &sequence, const QString &key) const; // editor check before applying; "" if free
    Q_INVOKABLE void removeOrphans(const QStringList &tokens); // unregister actions of removed widgets
    Q_INVOKABLE void refresh(); // re-read actual shortcuts of all actions
    void classBegin() override;
    void componentComplete() override;

Q_SIGNALS:
    void triggered(const QString &key); // the global shortcut was pressed
    void shortcutChanged(const QString &key, const QString &sequence); // changed in System Settings; "" = cleared
    void availableChanged();
    void errorTextChanged();
    void tokenChanged();
    void entriesChanged();
    void removalPendingChanged();
    void statesChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
