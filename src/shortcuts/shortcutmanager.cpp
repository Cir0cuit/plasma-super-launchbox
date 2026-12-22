// SPDX-License-Identifier: GPL-2.0-or-later
//
// See shortcutmanager.h. Implementation notes:
//
//  * KGlobalAccel is reached only through ShortcutBackend; the real backend (below) touches
//    KGlobalAccel::self() on its first call, never in a constructor. Its calls are synchronous by
//    design, so every backend call goes through one queue that a zero timer drains, at most 10
//    operations per turn; an apply and its read-back count as one operation.
//  * The manager registers nothing until token, componentComplete and org.kde.kglobalaccel are
//    all there; `available` follows the bus name (an asynchronous NameHasOwner at
//    componentComplete, then a QDBusServiceWatcher). When kglobalaccel appears later, every entry
//    is applied again.
//  * External changes: the real backend forwards KGlobalAccel::globalShortcutChanged; refresh()
//    (the bridge calls it when a page that shows the states opens, and with the widget's refresh)
//    reads every action back. Either way a non-empty actual sequence that differs from the
//    requested one is an external change: the requested sequence follows it and shortcutChanged is
//    emitted once (the next comparison is equal). A requested sequence is a conflict when the
//    read-back is empty or the key goes to another action: kglobalacceld 6 stores a clashing key
//    and returns it, but only one of the actions is triggered. An empty sequence announced by
//    globalShortcutChanged is the user clearing it.
//  * owner() of the real backend asks kglobalacceld for every holder of the key
//    (globalShortcutsByKey) and for the one with the lowest serial (actionList, the same choice
//    kglobalacceld makes on a key press); keyTakenBy() decides. Holders of our own component are
//    active only while a QAction of this process carries their id (KGlobalAccel sets an action
//    inactive when its QAction is deleted). X11 is told by the platform plugin (xcb), as
//    kglobalacceld does.
//  * Every key seen with a sequence is remembered with its itemId. When it leaves the list and
//    has no action (the item was missing), its registration is removed over the bus
//    (org.kde.KGlobalAccel.unregister, asynchronous), as for any other gone entry.
//  * removeOrphans() talks to org.kde.kglobalaccel with asynchronous calls only (getComponent →
//    Component.shortcutNames → unregister); each token is handled once per process. Tokens
//    passed while kglobalaccel is not available are kept and handled when it appears.
//
// Implementation choices:
//  * An entry with present=false is removed from `states` while its action is gone.
//  * errorText is "kglobalaccel is not running" while `available` is false after the first check.
//  * conflictFor() answers "" while kglobalaccel is not available (a synchronous call to a missing
//    service would wait for the D-Bus timeout).
//  * Destruction with removalPending calls the backend only while kglobalaccel is available.

#include "shortcutmanager.h"

#include <KGlobalAccel>
#include <KGlobalShortcutInfo>
#include <KLocalizedString>

#include <QAction>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QGuiApplication>
#include <QHash>
#include <QPointer>
#include <QRegularExpression>
#include <QSet>
#include <QTimer>

#include <algorithm>
#include <utility>

#include "slbglobal.h"

namespace SLB
{
namespace
{
const QString kKglobalaccelService = QStringLiteral("org.kde.kglobalaccel");
constexpr int kOpsPerTurn = 10;

int s_liveManagers = 0;

/// Ids of the QActions of this process (refcounted: a QML reload may briefly hold two managers
/// of one widget). Our component's holders with other ids are inactive in kglobalacceld.
QHash<QString, int> &liveActions()
{
    static QHash<QString, int> ids;
    return ids;
}

/// Asynchronous org.kde.KGlobalAccel.unregister(kComponentName, name); the reply is not needed.
void busUnregister(const QString &name)
{
    QDBusMessage call = QDBusMessage::createMethodCall(kKglobalaccelService,
                                                       QStringLiteral("/kglobalaccel"),
                                                       QStringLiteral("org.kde.KGlobalAccel"),
                                                       QStringLiteral("unregister"));
    call << kComponentName << name;
    QDBusConnection::sessionBus().send(call);
}

QSet<QString> &handledOrphanTokens()
{
    static QSet<QString> tokens;
    return tokens;
}

QKeySequence sequenceOf(const QString &portable)
{
    return QKeySequence::fromString(portable, QKeySequence::PortableText);
}

QString textOf(const QKeySequence &seq)
{
    return seq.toString(QKeySequence::PortableText);
}

/// The production backend over KGlobalAccel.
class KGlobalAccelBackend : public ShortcutBackend
{
public:
    void apply(QAction *a, const QKeySequence &seq) override
    {
        KGlobalAccel *accel = KGlobalAccel::self();
        if (!a->property("slbDefaultSet").toBool()) {
            accel->setDefaultShortcut(a, {}, KGlobalAccel::NoAutoloading);
            a->setProperty("slbDefaultSet", true);
        }
        accel->setShortcut(a, seq.isEmpty() ? QList<QKeySequence>() : QList<QKeySequence>{seq}, KGlobalAccel::NoAutoloading);
    }

    QKeySequence actual(const QAction *a) const override
    {
        return KGlobalAccel::self()->shortcut(a).value(0);
    }

    void unregister(QAction *a) override
    {
        KGlobalAccel::self()->removeAllShortcuts(a);
    }

    QString owner(const QKeySequence &seq, const QString &exceptActionId) const override
    {
        const QList<KGlobalShortcutInfo> infos = KGlobalAccel::globalShortcutsByKey(seq);
        if (infos.isEmpty()) {
            return {};
        }
        QList<ShortcutHolder> holders;
        for (const KGlobalShortcutInfo &info : infos) {
            const bool ours = info.componentUniqueName() == kComponentName;
            holders.append({info.componentUniqueName(),
                            info.uniqueName(),
                            QStringLiteral("%1 (%2)").arg(info.friendlyName(), info.componentFriendlyName()),
                            !ours || liveActions().contains(info.uniqueName())});
        }
        const QStringList first = lowestSerial(seq); // {component, action, friendly component, friendly action}
        qsizetype lowest = -1;
        for (qsizetype i = 0; first.size() >= 2 && i < holders.size(); ++i) {
            if (holders.at(i).component == first.at(0) && holders.at(i).action == first.at(1)) {
                lowest = i;
                break;
            }
        }
        return keyTakenBy(holders, lowest, exceptActionId, QGuiApplication::platformName() == QLatin1String("xcb"));
    }

    /// org.kde.KGlobalAccel.actionList(key): the holder with the lowest serial; {} on error.
    static QStringList lowestSerial(const QKeySequence &seq)
    {
        QDBusArgument key; // QKeySequence as kglobalaccel marshals it: (ai), four combined keys
        key.beginStructure();
        key.beginArray(QMetaType::fromType<int>());
        for (int i = 0; i < 4; ++i) {
            key << (i < seq.count() ? seq[i].toCombined() : 0);
        }
        key.endArray();
        key.endStructure();
        QDBusMessage call = QDBusMessage::createMethodCall(kKglobalaccelService,
                                                           QStringLiteral("/kglobalaccel"),
                                                           QStringLiteral("org.kde.KGlobalAccel"),
                                                           QStringLiteral("actionList"));
        call << QVariant::fromValue(key);
        // Synchronous like the KGlobalAccel API it complements, within the queue.
        const QDBusMessage reply = QDBusConnection::sessionBus().call(call); // slb-allow: kglobalaccel, synchronous like KGlobalAccel
        if (reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty()) {
            return {};
        }
        return reply.arguments().constFirst().toStringList();
    }

    bool cleanComponent() override
    {
        return KGlobalAccel::cleanComponent(kComponentName);
    }
};
}

QString keyTakenBy(const QList<ShortcutHolder> &holders, qsizetype lowest, const QString &selfAction, bool x11)
{
    const auto isSelf = [&selfAction](const ShortcutHolder &h) {
        return h.component == kComponentName && h.action == selfAction;
    };
    if (lowest >= 0 && lowest < holders.size()) {
        const ShortcutHolder &first = holders.at(lowest);
        if (isSelf(first)) {
            return {}; // registered before every other holder: ours is triggered
        }
        if (x11 || first.active) {
            return first.text;
        }
        // Off X11 an inactive holder is skipped; the order of the rest is unknown.
    }
    for (const ShortcutHolder &h : holders) {
        if (!isSelf(h) && (x11 || h.active)) {
            return h.text;
        }
    }
    return {};
}

struct ShortcutManager::Private {
    struct Entry {
        QString key, itemId, name, sequence;
        bool present = true;
    };
    struct Act {
        QString key, itemId, name;
        QString requested; // PortableText
        QString actual;
        QString state; // ok | conflict | unavailable
        QString conflictWith;
        QPointer<QAction> action;
    };
    struct Op {
        enum class Type { Apply, ReadBack, Unregister } type;
        QString key;
        QPointer<QAction> action;
    };

    ShortcutManager *q = nullptr;
    std::unique_ptr<ShortcutBackend> backend;
    bool realBackend = false;
    bool accelConnected = false;
    QString token;
    QVariantList entries;
    bool removalPending = false;
    bool complete = false;
    bool available = false;
    QString errorText;
    QHash<QString, Act> acts;
    QHash<QString, QString> known; // key → itemId of every entry with a sequence (present or not)
    QStringList pendingOrphans; // removeOrphans() while kglobalaccel was not available
    QVariantMap states;
    QList<Op> queue;
    QTimer pump;
    QDBusServiceWatcher *watcher = nullptr;

    bool ready() const
    {
        return complete && !token.isEmpty() && available;
    }

    QList<Entry> parsedEntries() const
    {
        QList<Entry> list;
        for (const QVariant &v : entries) {
            const QVariantMap m = v.toMap();
            Entry e;
            e.key = m.value(QStringLiteral("key")).toString();
            e.itemId = m.value(QStringLiteral("itemId")).toString();
            e.name = m.value(QStringLiteral("name")).toString();
            e.sequence = m.value(QStringLiteral("sequence")).toString();
            e.present = m.value(QStringLiteral("present"), true).toBool();
            if (!e.key.isEmpty() && !e.itemId.isEmpty()) {
                list.append(e);
            }
        }
        return list;
    }

    static QString actionText(const QString &name)
    {
        QString escapedName = name;
        escapedName.replace(QLatin1Char('&'), QStringLiteral("&&"));
        return i18nc("@action global shortcut", "Launch %1", escapedName);
    }

    void connectAccel()
    {
        if (!realBackend || accelConnected) {
            return;
        }
        accelConnected = true;
        QObject::connect(KGlobalAccel::self(), &KGlobalAccel::globalShortcutChanged, q, [this](QAction *a, const QKeySequence &seq) {
            for (auto it = acts.begin(); it != acts.end(); ++it) {
                if (it->action == a) {
                    externalChange(it.key(), textOf(seq), true);
                    publishStates();
                    return;
                }
            }
        });
    }

    QAction *createAction(const Entry &e)
    {
        auto *a = new QAction(q);
        const QString id = ShortcutManager::actionId(token, e.itemId);
        a->setObjectName(id);
        ++liveActions()[id];
        QObject::connect(a, &QObject::destroyed, [id]() {
            if (--liveActions()[id] <= 0) {
                liveActions().remove(id);
            }
        });
        a->setProperty("componentName", kComponentName);
        a->setProperty("componentDisplayName", i18n("Super Launchbox"));
        a->setText(actionText(e.name));
        const QString key = e.key;
        QObject::connect(a, &QAction::triggered, q, [this, key]() {
            Q_EMIT q->triggered(key);
        });
        return a;
    }

    void enqueue(Op::Type type, const QString &key, QAction *action)
    {
        queue.append({type, key, QPointer<QAction>(action)});
        if (!pump.isActive()) {
            pump.start(0);
        }
    }

    /// Diffs the entries (by key) against the actions.
    void diff()
    {
        if (!complete || token.isEmpty()) {
            return;
        }
        const QList<Entry> list = parsedEntries();
        if (!available) {
            QVariantMap next;
            for (const Entry &e : list) {
                if (e.present && !e.sequence.isEmpty()) {
                    next.insert(e.key,
                                QVariantMap{{QStringLiteral("state"), QStringLiteral("unavailable")},
                                            {QStringLiteral("requested"), e.sequence},
                                            {QStringLiteral("actual"), QString()},
                                            {QStringLiteral("conflictWith"), QString()}});
                }
            }
            setStates(next);
            return;
        }
        connectAccel();
        QHash<QString, QString> listed; // key → itemId; an entry without a shortcut counts as gone
        for (const Entry &e : list) {
            if (!e.sequence.isEmpty()) {
                listed.insert(e.key, e.itemId);
            }
        }
        // Entries gone from the list (shortcut cleared or override removed): unregister + delete,
        // queued before the applies below so a key moving to another item is free first. An entry
        // without an action (its item was missing) is unregistered on the bus by its id.
        for (auto it = known.cbegin(); it != known.cend(); ++it) {
            if (!listed.contains(it.key()) && !acts.contains(it.key())) {
                busUnregister(ShortcutManager::actionId(token, it.value()));
            }
        }
        for (auto it = acts.begin(); it != acts.end();) {
            if (!listed.contains(it.key())) {
                enqueue(Op::Type::Unregister, it.key(), it->action);
                it = acts.erase(it);
            } else {
                ++it;
            }
        }
        known = listed;
        for (const Entry &e : list) {
            if (e.sequence.isEmpty()) {
                continue;
            }
            auto it = acts.find(e.key);
            if (!e.present) {
                // The item has no row: delete the action without unregistering (inactive in System Settings).
                if (it != acts.end()) {
                    delete it->action.data();
                    acts.erase(it);
                }
                continue;
            }
            if (it == acts.end()) {
                Act act;
                act.key = e.key;
                act.itemId = e.itemId;
                act.name = e.name;
                act.requested = e.sequence;
                act.state = QStringLiteral("ok");
                act.action = createAction(e);
                acts.insert(e.key, act);
                enqueue(Op::Type::Apply, e.key, act.action);
                continue;
            }
            bool changed = false;
            if (it->name != e.name) {
                it->name = e.name;
                if (it->action) {
                    it->action->setText(actionText(e.name)); // the friendly name is sent on registration
                }
                changed = true;
            }
            if (it->requested != e.sequence) {
                it->requested = e.sequence;
                changed = true;
            }
            if (changed) {
                enqueue(Op::Type::Apply, e.key, it->action);
            }
        }
        publishStates();
    }

    void readBack(Act &act, bool afterApply)
    {
        if (!act.action) {
            return;
        }
        const QKeySequence actual = backend->actual(act.action);
        const QString actualText = textOf(actual);
        if (!afterApply && !actualText.isEmpty() && actualText != act.requested) {
            externalChange(act.key, actualText, false);
            return;
        }
        act.actual = actualText;
        // kglobalacceld keeps a clashing key (only the holder with the lowest serial is
        // triggered), older versions drop it: either way the key going to another holder, or no
        // key at all, is a conflict.
        const QString other = act.requested.isEmpty() ? QString() : backend->owner(sequenceOf(act.requested), act.action->objectName());
        if (!act.requested.isEmpty() && (actualText.isEmpty() || !other.isEmpty())) {
            act.state = QStringLiteral("conflict");
            act.conflictWith = other;
        } else {
            act.state = QStringLiteral("ok");
            act.conflictWith.clear();
        }
    }

    /// The shortcut was changed outside (System Settings).
    void externalChange(const QString &key, const QString &sequence, bool fromSignal)
    {
        auto it = acts.find(key);
        if (it == acts.end()) {
            return;
        }
        if (sequence == it->requested) {
            return; // our own apply echoing back
        }
        if (sequence.isEmpty() && !fromSignal) {
            return; // an empty read-back is a conflict, not a change
        }
        it->requested = sequence;
        it->actual = sequence;
        it->state = QStringLiteral("ok");
        it->conflictWith.clear();
        Q_EMIT q->shortcutChanged(key, sequence);
    }

    void runQueue()
    {
        int done = 0;
        while (!queue.isEmpty() && done < kOpsPerTurn) {
            const Op op = queue.takeFirst();
            switch (op.type) {
            case Op::Type::Apply: {
                auto it = acts.find(op.key);
                if (it == acts.end() || !it->action || it->action != op.action || !available) {
                    continue;
                }
                backend->apply(it->action, sequenceOf(it->requested));
                readBack(*it, true);
                ++done;
                break;
            }
            case Op::Type::ReadBack: {
                auto it = acts.find(op.key);
                if (it == acts.end() || !it->action || !available) {
                    continue;
                }
                if (std::any_of(queue.cbegin(), queue.cend(), [&op](const Op &later) {
                        return later.type == Op::Type::Apply && later.key == op.key;
                    })) {
                    continue; // the shortcut was changed here since: what is stored now is no change made outside
                }
                readBack(*it, false);
                ++done;
                break;
            }
            case Op::Type::Unregister:
                if (op.action) {
                    if (available) {
                        backend->unregister(op.action);
                        ++done;
                    }
                    delete op.action.data();
                }
                break;
            }
        }
        publishStates();
        if (!queue.isEmpty()) {
            pump.start(0);
        }
    }

    void publishStates()
    {
        if (!available) {
            return;
        }
        QVariantMap next;
        for (auto it = acts.cbegin(); it != acts.cend(); ++it) {
            next.insert(it.key(),
                        QVariantMap{{QStringLiteral("state"), it->state},
                                    {QStringLiteral("requested"), it->requested},
                                    {QStringLiteral("actual"), it->actual},
                                    {QStringLiteral("conflictWith"), it->conflictWith}});
        }
        setStates(next);
    }

    void setStates(const QVariantMap &next)
    {
        if (next != states) {
            states = next;
            Q_EMIT q->statesChanged();
        }
    }

    void setAvailable(bool value)
    {
        const QString error = value ? QString() : QStringLiteral("kglobalaccel is not running");
        if (errorText != error) {
            errorText = error;
            Q_EMIT q->errorTextChanged();
        }
        if (available == value) {
            return;
        }
        available = value;
        Q_EMIT q->availableChanged();
        if (value) {
            // kglobalaccel (re)appeared: apply everything again.
            for (auto it = acts.cbegin(); it != acts.cend(); ++it) {
                enqueue(Op::Type::Apply, it.key(), it->action);
            }
        }
        diff();
        if (value && !pendingOrphans.isEmpty()) {
            q->removeOrphans(std::exchange(pendingOrphans, {}));
        }
    }

    void watchKglobalaccel()
    {
        if (watcher) {
            return;
        }
        QDBusConnection bus = QDBusConnection::sessionBus();
        watcher = new QDBusServiceWatcher(kKglobalaccelService, bus, QDBusServiceWatcher::WatchForOwnerChange, q);
        QObject::connect(watcher, &QDBusServiceWatcher::serviceRegistered, q, [this]() {
            setAvailable(true);
        });
        QObject::connect(watcher, &QDBusServiceWatcher::serviceUnregistered, q, [this]() {
            setAvailable(false);
        });
        QDBusMessage call = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
                                                           QStringLiteral("/org/freedesktop/DBus"),
                                                           QStringLiteral("org.freedesktop.DBus"),
                                                           QStringLiteral("NameHasOwner"));
        call << kKglobalaccelService;
        auto *pending = new QDBusPendingCallWatcher(bus.asyncCall(call), q);
        QObject::connect(pending, &QDBusPendingCallWatcher::finished, q, [this](QDBusPendingCallWatcher *w) {
            w->deleteLater();
            const QDBusPendingReply<bool> reply = *w;
            setAvailable(!reply.isError() && reply.value());
        });
    }

    void unregisterOrphanNames(const QStringList &tokens, const QDBusObjectPath &component)
    {
        QDBusConnection bus = QDBusConnection::sessionBus();
        QDBusMessage call = QDBusMessage::createMethodCall(kKglobalaccelService,
                                                           component.path(),
                                                           QStringLiteral("org.kde.kglobalaccel.Component"),
                                                           QStringLiteral("shortcutNames"));
        auto *pending = new QDBusPendingCallWatcher(bus.asyncCall(call), q);
        QObject::connect(pending, &QDBusPendingCallWatcher::finished, q, [this, tokens](QDBusPendingCallWatcher *w) {
            w->deleteLater();
            const QDBusPendingReply<QStringList> reply = *w;
            if (reply.isError()) {
                return;
            }
            static const QRegularExpression re(QStringLiteral("^launch-([a-z0-9]{8})_[0-9a-f]{12}$"));
            const QStringList names = reply.value();
            for (const QString &name : names) {
                const QRegularExpressionMatch m = re.match(name);
                if (!m.hasMatch() || !tokens.contains(m.captured(1)) || m.captured(1) == token) {
                    continue;
                }
                busUnregister(name);
            }
        });
    }
};

ShortcutManager::ShortcutManager(QObject *parent)
    : ShortcutManager(std::make_unique<KGlobalAccelBackend>(), parent)
{
    d->realBackend = true;
}

ShortcutManager::ShortcutManager(std::unique_ptr<ShortcutBackend> backend, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->backend = std::move(backend);
    d->pump.setSingleShot(true);
    connect(&d->pump, &QTimer::timeout, this, [this]() {
        d->runQueue();
    });
    ++s_liveManagers;
}

ShortcutManager::~ShortcutManager()
{
    --s_liveManagers;
    d->pump.stop();
    d->queue.clear();
    if (d->removalPending && d->available && d->backend) {
        // Final removal of the widget; entries of missing items have no action.
        for (auto it = d->acts.begin(); it != d->acts.end(); ++it) {
            if (it->action) {
                d->backend->unregister(it->action);
            }
        }
        for (auto it = d->known.cbegin(); it != d->known.cend(); ++it) {
            if (!d->acts.contains(it.key())) {
                busUnregister(actionId(d->token, it.value()));
            }
        }
        if (s_liveManagers == 0) {
            d->backend->cleanComponent();
        }
    }
    // Shutdown, reload: the actions are only deleted; KGlobalAccel marks them inactive.
    for (auto it = d->acts.begin(); it != d->acts.end(); ++it) {
        delete it->action.data();
    }
    d->acts.clear();
}

bool ShortcutManager::available() const
{
    return d->available;
}

QString ShortcutManager::errorText() const
{
    return d->errorText;
}

QString ShortcutManager::token() const
{
    return d->token;
}

void ShortcutManager::setToken(const QString &token)
{
    if (!d->token.isEmpty() || token.isEmpty()) {
        return; // the first non-empty value wins
    }
    d->token = token;
    Q_EMIT tokenChanged();
    d->diff();
}

QVariantList ShortcutManager::entries() const
{
    return d->entries;
}

void ShortcutManager::setEntries(const QVariantList &entries)
{
    if (d->entries == entries) {
        return;
    }
    d->entries = entries;
    Q_EMIT entriesChanged();
    d->diff();
}

bool ShortcutManager::removalPending() const
{
    return d->removalPending;
}

void ShortcutManager::setRemovalPending(bool removalPending)
{
    if (d->removalPending == removalPending) {
        return;
    }
    d->removalPending = removalPending;
    Q_EMIT removalPendingChanged();
}

QVariantMap ShortcutManager::states() const
{
    return d->states;
}

QString ShortcutManager::actionId(const QString &token, const QString &itemId)
{
    return QStringLiteral("launch-") + token + QLatin1Char('_') + itemId;
}

QString ShortcutManager::conflictFor(const QString &sequence, const QString &key) const
{
    if (sequence.isEmpty() || !d->available || !d->backend) {
        return {};
    }
    const QKeySequence seq = sequenceOf(sequence);
    if (seq.isEmpty() || seq[0].key() == Qt::Key_unknown) {
        return {};
    }
    QString itemId;
    const QList<Private::Entry> list = d->parsedEntries();
    for (const Private::Entry &e : list) {
        if (e.key == key) {
            itemId = e.itemId;
            break;
        }
    }
    const QString except = (d->token.isEmpty() || itemId.isEmpty()) ? QString() : actionId(d->token, itemId);
    return d->backend->owner(seq, except);
}

void ShortcutManager::removeOrphans(const QStringList &tokens)
{
    if (!d->available) {
        for (const QString &t : tokens) {
            if (!d->pendingOrphans.contains(t)) {
                d->pendingOrphans.append(t); // handled when kglobalaccel appears
            }
        }
        return;
    }
    static const QRegularExpression tokenRe(QStringLiteral("^[a-z0-9]{8}$"));
    QStringList todo;
    for (const QString &t : tokens) {
        if (t != d->token && tokenRe.match(t).hasMatch() && !handledOrphanTokens().contains(t)) {
            todo.append(t);
            handledOrphanTokens().insert(t);
        }
    }
    if (todo.isEmpty()) {
        return;
    }
    QDBusMessage call = QDBusMessage::createMethodCall(kKglobalaccelService,
                                                       QStringLiteral("/kglobalaccel"),
                                                       QStringLiteral("org.kde.KGlobalAccel"),
                                                       QStringLiteral("getComponent"));
    call << kComponentName;
    auto *pending = new QDBusPendingCallWatcher(QDBusConnection::sessionBus().asyncCall(call), this);
    connect(pending, &QDBusPendingCallWatcher::finished, this, [this, todo](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        const QDBusPendingReply<QDBusObjectPath> reply = *w;
        if (reply.isError()) {
            return; // no component: nothing registered under our name
        }
        d->unregisterOrphanNames(todo, reply.value());
    });
}

void ShortcutManager::refresh()
{
    if (!d->ready()) {
        return;
    }
    for (auto it = d->acts.cbegin(); it != d->acts.cend(); ++it) {
        d->enqueue(Private::Op::Type::ReadBack, it.key(), it->action);
    }
}

void ShortcutManager::classBegin()
{
}

void ShortcutManager::componentComplete()
{
    d->complete = true;
    d->watchKglobalaccel();
    d->diff();
}
}
