// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_shortcutmanager: ShortcutManager with a fake ShortcutBackend, on the private session bus where
// this test owns org.kde.kglobalaccel (through its own connection) so `available` becomes true, and
// serves fake KGlobalAccel and Component objects for removeOrphans().
//
//  * nothing registered before token + componentComplete + kglobalaccel; unavailable states;
//  * diffing: new → apply, changed sequence → apply, renamed → text + apply, removed → unregister,
//    not present → deleted without unregister; action identity and properties; triggered;
//  * an entry of a missing item (no action) that leaves the list is unregistered over the bus,
//    also when the item was missing from the start and on final removal of the widget;
//  * read-back: a key that goes to another holder is a conflict naming it, whether kglobalaccel
//    drops the key (empty read-back) or keeps it next to the other holder's; a holder registered
//    after ours does not take it; two widgets with one key: the earlier one keeps it; a leftover
//    of ours (inactive) keeps the key on X11 only;
//  * keyTakenBy(), the owner() rule of the real backend;
//  * an external change emits shortcutChanged once;
//  * rate limit: at most 10 backend operations per zero-timer turn;
//  * destruction with and without removalPending (cleanComponent only for the last manager);
//  * kglobalaccel appearing later applies everything; conflictFor; removeOrphans over D-Bus,
//    also when called before kglobalaccel is available.

#include <QAction>
#include <QDBusConnection>
#include <QDBusObjectPath>
#include <QObject>
#include <QSignalSpy>
#include <QTest>
#include <QTimer>

#include <memory>

#include "shortcutmanager.h"
#include "slbglobal.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
const QString kKga = u"org.kde.kglobalaccel"_s;
const QString kFakeConnection = u"slb-fake-kglobalaccel"_s;
const QString kToken = u"tok00001"_s;

/// An action as the fake kglobalacceld stores it; serial = registration order.
struct FakeHolder {
    ShortcutHolder holder;
    QString sequence;
    quint64 serial = 0;
};

struct FakeState {
    QStringList log; // "apply <id> <seq>", "unregister <id>", "clean"
    QHash<QString, QString> actual; // action id → actual sequence (PortableText)
    QSet<QString> clashing; // sequences an older kglobalaccel drops on apply: actual stays empty
    QList<FakeHolder> holders; // every registered action, ours and other programs'
    quint64 serial = 0;
    bool x11 = false;
    QList<int> perTurn; // backend operations per event-loop turn
    bool turnOpen = false;
    QObject context; // the end-of-turn timer dies with the state

    void count()
    {
        if (!turnOpen) {
            turnOpen = true;
            perTurn.append(0);
            QTimer::singleShot(0, &context, [this]() {
                turnOpen = false;
            });
        }
        ++perTurn.last();
    }

    /// Another program registers `action` with `sequence` now (after everything before it).
    void other(const QString &sequence, const QString &text, const QString &action = u"other-action"_s, bool active = true)
    {
        holders.append({{u"otherapp"_s, action, text, active}, sequence, ++serial});
    }

    FakeHolder *find(const QString &component, const QString &action)
    {
        for (FakeHolder &h : holders) {
            if (h.holder.component == component && h.holder.action == action) {
                return &h;
            }
        }
        return nullptr;
    }
};

class FakeBackend : public ShortcutBackend
{
public:
    explicit FakeBackend(std::shared_ptr<FakeState> state)
        : m_state(std::move(state))
    {
    }
    void apply(QAction *a, const QKeySequence &seq) override
    {
        m_state->count();
        const QString text = seq.toString(QKeySequence::PortableText);
        m_state->log.append(u"apply %1 %2"_s.arg(a->objectName(), text));
        const QString stored = m_state->clashing.contains(text) ? QString() : text;
        m_state->actual.insert(a->objectName(), stored);
        // Like kglobalacceld: the serial is given on the first registration and kept; deleting
        // the QAction leaves the action inactive.
        if (FakeHolder *h = m_state->find(kComponentName, a->objectName())) {
            h->sequence = stored;
            h->holder.active = true;
            return;
        }
        m_state->holders.append({{kComponentName, a->objectName(), a->text() + u" (Super Launchbox)"_s, true}, stored, ++m_state->serial});
        const std::weak_ptr<FakeState> weak = m_state;
        QObject::connect(a, &QObject::destroyed, [weak, id = a->objectName()]() {
            if (const auto state = weak.lock()) {
                if (FakeHolder *h = state->find(kComponentName, id)) {
                    h->holder.active = false;
                }
            }
        });
    }
    QKeySequence actual(const QAction *a) const override
    {
        return QKeySequence::fromString(m_state->actual.value(a->objectName()), QKeySequence::PortableText);
    }
    void unregister(QAction *a) override
    {
        m_state->count();
        m_state->log.append(u"unregister "_s + a->objectName());
        m_state->actual.remove(a->objectName());
        m_state->holders.removeIf([a](const FakeHolder &h) {
            return h.holder.component == kComponentName && h.holder.action == a->objectName();
        });
    }
    QString owner(const QKeySequence &seq, const QString &exceptActionId) const override
    {
        QList<ShortcutHolder> list;
        qsizetype lowest = -1;
        quint64 lowestSerial = 0;
        for (const FakeHolder &h : std::as_const(m_state->holders)) {
            if (!h.sequence.isEmpty() && h.sequence == seq.toString(QKeySequence::PortableText)) {
                if (lowest < 0 || h.serial < lowestSerial) {
                    lowest = list.size();
                    lowestSerial = h.serial;
                }
                list.append(h.holder);
            }
        }
        return keyTakenBy(list, lowest, exceptActionId, m_state->x11);
    }
    bool cleanComponent() override
    {
        m_state->log.append(u"clean"_s);
        return true;
    }

private:
    std::shared_ptr<FakeState> m_state;
};

QVariantMap entry(const QString &key, const QString &itemId, const QString &name, const QString &sequence, bool present = true)
{
    return {{u"key"_s, key}, {u"itemId"_s, itemId}, {u"name"_s, name}, {u"sequence"_s, sequence}, {u"present"_s, present}};
}
}

/// org.kde.KGlobalAccel at /kglobalaccel.
class FakeKGlobalAccel : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.kde.KGlobalAccel")
public:
    using QObject::QObject;
    QStringList unregistered;
    QStringList components;
public Q_SLOTS:
    QDBusObjectPath getComponent(const QString &componentUnique)
    {
        components.append(componentUnique);
        return QDBusObjectPath(u"/component/io_github_cir0cuit_superlaunchbox"_s);
    }
    bool unregister(const QString &componentUnique, const QString &shortcutUnique)
    {
        unregistered.append(componentUnique + u'|' + shortcutUnique);
        return true;
    }
};

/// org.kde.kglobalaccel.Component of our component.
class FakeComponent : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.kde.kglobalaccel.Component")
public:
    using QObject::QObject;
public Q_SLOTS:
    QStringList shortcutNames()
    {
        return {u"launch-old00001_0123456789ab"_s, u"launch-old00001_ba9876543210"_s, u"launch-tok00001_0123456789ab"_s,
                u"launch-keep0002_0123456789ab"_s, u"some-other-action"_s};
    }
};

class TestShortcutManager : public QObject
{
    Q_OBJECT

    FakeKGlobalAccel *m_kga = nullptr;

    std::unique_ptr<ShortcutManager> make(const std::shared_ptr<FakeState> &state)
    {
        return std::make_unique<ShortcutManager>(std::make_unique<FakeBackend>(state), nullptr);
    }

    static void ready(ShortcutManager &m, const QVariantList &entries, const QString &token = kToken)
    {
        m.classBegin();
        m.setToken(token);
        m.setEntries(entries);
        m.componentComplete();
        QTRY_VERIFY(m.available());
    }

    static QString stateOf(const ShortcutManager &m, const QString &key)
    {
        return m.states().value(key).toMap().value(u"state"_s).toString();
    }

    static QAction *actionOf(ShortcutManager &m, const QString &itemId)
    {
        return m.findChild<QAction *>(ShortcutManager::actionId(kToken, itemId));
    }

    static bool own(bool owned)
    {
        QDBusConnection fake(kFakeConnection);
        return owned ? fake.registerService(kKga) : fake.unregisterService(kKga);
    }

private Q_SLOTS:
    void initTestCase()
    {
        QDBusConnection fake = QDBusConnection::connectToBus(QDBusConnection::SessionBus, kFakeConnection);
        QVERIFY2(fake.isConnected(), "private session bus");
        m_kga = new FakeKGlobalAccel(this);
        QVERIFY(fake.registerObject(u"/kglobalaccel"_s, m_kga, QDBusConnection::ExportAllSlots));
        QVERIFY(fake.registerObject(u"/component/io_github_cir0cuit_superlaunchbox"_s, new FakeComponent(this), QDBusConnection::ExportAllSlots));
        QVERIFY(own(true));
    }

    void cleanupTestCase()
    {
        QDBusConnection::disconnectFromBus(kFakeConnection);
    }

    void actionIdFormat()
    {
        QCOMPARE(ShortcutManager::actionId(u"abcd1234"_s, u"0123456789ab"_s), u"launch-abcd1234_0123456789ab"_s);
    }

    // Nothing is registered before token and componentComplete.
    void nothingBeforeReady()
    {
        auto state = std::make_shared<FakeState>();
        auto m = make(state);
        m->classBegin();
        m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s)});
        m->setToken(kToken);
        QTest::qWait(30);
        QVERIFY(state->log.isEmpty());
        QVERIFY(!m->available());
        m->componentComplete();
        QTRY_VERIFY(m->available());
        QTRY_COMPARE(state->log, QStringList{u"apply launch-tok00001_aaaaaaaaaaaa Meta+A"_s});

        // Token: the first non-empty value wins.
        QSignalSpy token(m.get(), &ShortcutManager::tokenChanged);
        m->setToken(u"other999"_s);
        QCOMPARE(m->token(), kToken);
        QCOMPARE(token.count(), 0);
    }

    // Action identity, diffing, triggered.
    void diffing()
    {
        auto state = std::make_shared<FakeState>();
        auto m = make(state);
        ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A & B"_s, u"Meta+A"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"Bee"_s, u"Meta+B"_s)});
        QTRY_COMPARE(state->log.size(), 2);
        QCOMPARE(stateOf(*m, u"/a"_s), u"ok"_s);
        QCOMPARE(m->states().value(u"/b"_s).toMap().value(u"actual"_s).toString(), u"Meta+B"_s);

        QAction *a = actionOf(*m, u"aaaaaaaaaaaa"_s);
        QVERIFY(a);
        QCOMPARE(a->property("componentName").toString(), kComponentName);
        QCOMPARE(a->property("componentDisplayName").toString(), u"Super Launchbox"_s);
        QCOMPARE(a->text(), u"Launch A && B"_s);
        QSignalSpy triggered(m.get(), &ShortcutManager::triggered);
        a->trigger();
        QCOMPARE(triggered.count(), 1);
        QCOMPARE(triggered.at(0).at(0).toString(), u"/a"_s);

        // Changed sequence and renamed item → applied again.
        state->log.clear();
        m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A & B"_s, u"Meta+Shift+A"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"Bumble"_s, u"Meta+B"_s)});
        QTRY_COMPARE(state->log.size(), 2);
        QVERIFY(state->log.contains(u"apply launch-tok00001_aaaaaaaaaaaa Meta+Shift+A"_s));
        QVERIFY(state->log.contains(u"apply launch-tok00001_bbbbbbbbbbbb Meta+B"_s));
        QCOMPARE(actionOf(*m, u"bbbbbbbbbbbb"_s)->text(), u"Launch Bumble"_s);
        QCOMPARE(actionOf(*m, u"aaaaaaaaaaaa"_s), a); // same action: the id never changes

        // Not present → deleted without unregister; gone from the list → unregister + delete.
        state->log.clear();
        m->setEntries({entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"Bumble"_s, u"Meta+B"_s, false)});
        QTRY_COMPARE(state->log, QStringList{u"unregister launch-tok00001_aaaaaaaaaaaa"_s});
        QTRY_VERIFY(!actionOf(*m, u"aaaaaaaaaaaa"_s));
        QVERIFY(!actionOf(*m, u"bbbbbbbbbbbb"_s));
        QTest::qWait(20);
        QCOMPARE(state->log.size(), 1);
        QVERIFY(m->states().isEmpty());

        // Present again → a new action is applied.
        state->log.clear();
        m->setEntries({entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"Bumble"_s, u"Meta+B"_s)});
        QTRY_COMPARE(state->log, QStringList{u"apply launch-tok00001_bbbbbbbbbbbb Meta+B"_s});
    }

    // A clashing key leaves the action without a shortcut: conflict with the owner's name.
    void conflictReadBack()
    {
        auto state = std::make_shared<FakeState>();
        state->clashing.insert(u"Meta+E"_s);
        state->other(u"Meta+E"_s, u"Launch Dolphin (KWin)"_s);
        auto m = make(state);
        QSignalSpy states(m.get(), &ShortcutManager::statesChanged);
        ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+E"_s)});
        QTRY_COMPARE(stateOf(*m, u"/a"_s), u"conflict"_s);
        const QVariantMap st = m->states().value(u"/a"_s).toMap();
        QCOMPARE(st.value(u"requested"_s).toString(), u"Meta+E"_s);
        QCOMPARE(st.value(u"actual"_s).toString(), QString());
        QCOMPARE(st.value(u"conflictWith"_s).toString(), u"Launch Dolphin (KWin)"_s);
        QVERIFY(states.count() >= 1);
    }

    // With kglobalacceld 6 the clashing key is stored and read back, but the other program's
    // action, registered earlier, keeps it: a conflict too.
    void conflictKeptKey()
    {
        auto state = std::make_shared<FakeState>();
        state->other(u"Meta+Alt+K"_s, u"Other Action (Other App)"_s);
        auto m = make(state);
        ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+Alt+K"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+B"_s)});
        QTRY_COMPARE(stateOf(*m, u"/a"_s), u"conflict"_s);
        const QVariantMap st = m->states().value(u"/a"_s).toMap();
        QCOMPARE(st.value(u"requested"_s).toString(), u"Meta+Alt+K"_s);
        QCOMPARE(st.value(u"actual"_s).toString(), u"Meta+Alt+K"_s);
        QCOMPARE(st.value(u"conflictWith"_s).toString(), u"Other Action (Other App)"_s);
        QTRY_COMPARE(stateOf(*m, u"/b"_s), u"ok"_s);

        // The other program gives the key up: refresh() reads it back as ok.
        state->holders.removeFirst();
        m->refresh();
        QTRY_COMPARE(stateOf(*m, u"/a"_s), u"ok"_s);
        QCOMPARE(m->states().value(u"/a"_s).toMap().value(u"conflictWith"_s).toString(), QString());

        // A program that takes our key later is not triggered by it (ours has the lower serial):
        // still ok after refresh(), on X11 and elsewhere.
        for (const bool x11 : {false, true}) {
            state->x11 = x11;
            state->other(u"Meta+B"_s, u"Late Action (Late App)"_s, u"late-action"_s);
            m->refresh();
            QTest::qWait(30);
            QCOMPARE(stateOf(*m, u"/b"_s), u"ok"_s);
            QCOMPARE(m->states().value(u"/b"_s).toMap().value(u"conflictWith"_s).toString(), QString());
            QCOMPARE(m->conflictFor(u"Meta+B"_s, u"/b"_s), QString());
            state->holders.removeLast();
        }
    }

    // Two widgets ask for one key. The one registered first keeps it; the other is in conflict with
    // it. When the first widget's actions are deleted (shutdown) its action stays registered but
    // inactive: off X11 the key goes to the second widget, on X11 kglobalacceld still picks the
    // inactive one and nothing fires.
    void twoWidgetsOneKey()
    {
        for (const bool x11 : {false, true}) {
            auto state = std::make_shared<FakeState>();
            state->x11 = x11;
            auto m1 = make(state);
            ready(*m1, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"a.sh"_s, u"Ctrl+Alt+F2"_s)}, u"tok0000e"_s);
            QTRY_COMPARE(stateOf(*m1, u"/a"_s), u"ok"_s);
            auto m2 = make(state);
            ready(*m2, {entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"b.sh"_s, u"Ctrl+Alt+F2"_s)}, u"tok0000f"_s);
            QTRY_COMPARE(stateOf(*m2, u"/b"_s), u"conflict"_s);
            QCOMPARE(m2->states().value(u"/b"_s).toMap().value(u"conflictWith"_s).toString(), u"Launch a.sh (Super Launchbox)"_s);
            m1->refresh();
            QTest::qWait(30);
            QCOMPARE(stateOf(*m1, u"/a"_s), u"ok"_s);

            m1.reset(); // shutdown: actions deleted, not unregistered
            m2->refresh();
            if (x11) {
                QTest::qWait(30);
                QCOMPARE(stateOf(*m2, u"/b"_s), u"conflict"_s);
                QCOMPARE(m2->states().value(u"/b"_s).toMap().value(u"conflictWith"_s).toString(), u"Launch a.sh (Super Launchbox)"_s);
                QCOMPARE(m2->conflictFor(u"Ctrl+Alt+F2"_s, u"/b"_s), u"Launch a.sh (Super Launchbox)"_s);
            } else {
                QTRY_COMPARE(stateOf(*m2, u"/b"_s), u"ok"_s);
                QCOMPARE(m2->conflictFor(u"Ctrl+Alt+F2"_s, u"/b"_s), QString());
            }
        }
    }

    // The owner() rule of the real backend: the holder with the lowest serial is triggered, on
    // X11 also when inactive; off X11 inactive holders are skipped.
    void keyTakenByRule()
    {
        const QString self = u"launch-tok00001_aaaaaaaaaaaa"_s;
        const ShortcutHolder ours{kComponentName, self, u"Launch A (Super Launchbox)"_s, true};
        const ShortcutHolder other{u"otherapp"_s, u"other-action"_s, u"Other Action (Other App)"_s, true};
        const ShortcutHolder otherOff{u"otherapp"_s, u"other-action"_s, u"Other Action (Other App)"_s, false};
        const ShortcutHolder leftover{kComponentName, u"launch-tok00002_bbbbbbbbbbbb"_s, u"Launch B (Super Launchbox)"_s, false};
        const ShortcutHolder sibling{kComponentName, u"launch-tok00003_cccccccccccc"_s, u"Launch C (Super Launchbox)"_s, true};
        for (const bool x11 : {false, true}) {
            QCOMPARE(keyTakenBy({}, -1, self, x11), QString());
            QCOMPARE(keyTakenBy({ours}, 0, self, x11), QString());
            QCOMPARE(keyTakenBy({ours, other}, 0, self, x11), QString()); // the other came later
            QCOMPARE(keyTakenBy({ours, other}, 1, self, x11), other.text); // the other came first
            QCOMPARE(keyTakenBy({sibling, ours}, 0, self, x11), sibling.text); // another widget came first
            QCOMPARE(keyTakenBy({other}, 0, QString(), x11), other.text); // conflictFor() of a new action
            QCOMPARE(keyTakenBy({ours, other}, -1, self, x11), other.text); // order unknown
        }
        // An inactive holder registered first: kglobalacceld on X11 picks it anyway.
        QCOMPARE(keyTakenBy({leftover, ours}, 0, self, true), leftover.text);
        QCOMPARE(keyTakenBy({ours, otherOff}, 1, self, true), otherOff.text);
        QCOMPARE(keyTakenBy({leftover}, -1, self, true), leftover.text);
        // Off X11 it is skipped; with another holder left the order is unknown.
        QCOMPARE(keyTakenBy({leftover, ours}, 0, self, false), QString());
        QCOMPARE(keyTakenBy({ours, otherOff}, 1, self, false), QString());
        QCOMPARE(keyTakenBy({leftover, ours, other}, 0, self, false), other.text);
        QCOMPARE(keyTakenBy({leftover}, -1, self, false), QString());
    }

    // The registration of a missing item (deleted without unregister) is removed once its entry
    // leaves the list, over the bus because there is no action any more.
    void missingItemUnregistered()
    {
        auto state = std::make_shared<FakeState>();
        auto m = make(state);
        ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+B"_s)});
        QTRY_COMPARE(state->log.size(), 2);
        m_kga->unregistered.clear();
        state->log.clear();

        // A goes missing: deleted, not unregistered.
        m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s, false), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+B"_s)});
        QTRY_VERIFY(!actionOf(*m, u"aaaaaaaaaaaa"_s));
        QTest::qWait(50);
        QVERIFY(state->log.isEmpty());
        QVERIFY(m_kga->unregistered.isEmpty());

        // Its override is removed ("Remove settings of missing items"): unregistered by id.
        m->setEntries({entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+B"_s)});
        QTRY_COMPARE(m_kga->unregistered, QStringList{kComponentName + u"|launch-tok00001_aaaaaaaaaaaa"_s});
        QTest::qWait(30);
        QVERIFY(state->log.isEmpty()); // B untouched
        QCOMPARE(m_kga->unregistered.size(), 1); // once
    }

    // The same when the item is already missing when the widget starts (no action ever made),
    // and for a cleared shortcut; final removal unregisters missing items too.
    void missingFromStartUnregistered()
    {
        auto state = std::make_shared<FakeState>();
        m_kga->unregistered.clear();
        {
            auto m = make(state);
            ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s, false), entry(u"/c"_s, u"cccccccccccc"_s, u"C"_s, u"Meta+C"_s, false)});
            QTest::qWait(50);
            QVERIFY(state->log.isEmpty());
            QVERIFY(m_kga->unregistered.isEmpty());
            m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, QString(), false), entry(u"/c"_s, u"cccccccccccc"_s, u"C"_s, u"Meta+C"_s, false)});
            QTRY_COMPARE(m_kga->unregistered, QStringList{kComponentName + u"|launch-tok00001_aaaaaaaaaaaa"_s});
            m->setRemovalPending(true);
        }
        QTRY_COMPARE(m_kga->unregistered.size(), 2);
        QCOMPARE(m_kga->unregistered.at(1), kComponentName + u"|launch-tok00001_cccccccccccc"_s);
        QVERIFY(!state->log.contains(u"unregister launch-tok00001_cccccccccccc"_s)); // no action to pass

        // Without removalPending (shutdown) the registration of a missing item stays.
        m_kga->unregistered.clear();
        {
            auto m = make(state);
            ready(*m, {entry(u"/c"_s, u"cccccccccccc"_s, u"C"_s, u"Meta+C"_s, false)});
            QTest::qWait(30);
        }
        QTest::qWait(50);
        QVERIFY(m_kga->unregistered.isEmpty());
    }

    // A change made in System Settings emits once and becomes the requested sequence.
    void externalChangeEmitsOnce()
    {
        auto state = std::make_shared<FakeState>();
        auto m = make(state);
        ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s)});
        QTRY_COMPARE(stateOf(*m, u"/a"_s), u"ok"_s);
        QSignalSpy changed(m.get(), &ShortcutManager::shortcutChanged);
        state->actual.insert(u"launch-tok00001_aaaaaaaaaaaa"_s, u"Meta+Z"_s);
        m->refresh();
        QTRY_COMPARE(changed.count(), 1);
        QCOMPARE(changed.at(0).at(0).toString(), u"/a"_s);
        QCOMPARE(changed.at(0).at(1).toString(), u"Meta+Z"_s);
        m->refresh();
        QTest::qWait(30);
        QCOMPARE(changed.count(), 1);
        QCOMPARE(m->states().value(u"/a"_s).toMap().value(u"requested"_s).toString(), u"Meta+Z"_s);

        // The bridge writes it back; the echo is a no-op (no apply).
        state->log.clear();
        m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+Z"_s)});
        QTest::qWait(30);
        QVERIFY(state->log.isEmpty());
        QCOMPARE(changed.count(), 1);
    }

    // Two shortcuts swapped in System Settings, written back by the bridge in one go: the manager
    // applies nothing again. A read-back queued before a change made here does not undo that change.
    void swapAndRefreshRace()
    {
        auto state = std::make_shared<FakeState>();
        auto m = make(state);
        ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+F1"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+F2"_s)});
        QTRY_COMPARE(state->log.size(), 2);
        QSignalSpy changed(m.get(), &ShortcutManager::shortcutChanged);
        state->actual.insert(u"launch-tok00001_aaaaaaaaaaaa"_s, u"Meta+F2"_s);
        state->actual.insert(u"launch-tok00001_bbbbbbbbbbbb"_s, u"Meta+F1"_s);
        m->refresh();
        QTRY_COMPARE(changed.count(), 2);
        state->log.clear();
        m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+F2"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+F1"_s)});
        QTest::qWait(30);
        QCOMPARE(state->log, QStringList());

        changed.clear();
        m->refresh();
        m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+F5"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+F1"_s)});
        QTRY_COMPARE(state->log, QStringList{u"apply launch-tok00001_aaaaaaaaaaaa Meta+F5"_s});
        QTest::qWait(30);
        QCOMPARE(changed.count(), 0);
        QCOMPARE(m->states().value(u"/a"_s).toMap().value(u"requested"_s).toString(), u"Meta+F5"_s);
    }

    // At most 10 backend operations per zero-timer turn.
    void rateLimit()
    {
        auto state = std::make_shared<FakeState>();
        auto m = make(state);
        QVariantList entries;
        for (int i = 0; i < 25; ++i) {
            const QString id = u"%1"_s.arg(i, 12, 16, QLatin1Char('0'));
            entries.append(entry(u"/k%1"_s.arg(i), id, u"Item %1"_s.arg(i), u"Meta+F%1"_s.arg(i % 12 + 1)));
        }
        ready(*m, entries);
        QTRY_COMPARE(state->log.size(), 25);
        QVERIFY2(state->perTurn.size() >= 3, qPrintable(u"turns: %1"_s.arg(state->perTurn.size())));
        for (int n : std::as_const(state->perTurn)) {
            QVERIFY(n <= 10);
        }
        QCOMPARE(m->states().size(), 25);
    }

    // Destruction with and without removalPending.
    void destruction()
    {
        auto state = std::make_shared<FakeState>();
        {
            auto m = make(state);
            ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s)});
            QTRY_COMPARE(state->log.size(), 1);
            state->log.clear();
        }
        QVERIFY(state->log.isEmpty()); // shutdown / reload: actions only deleted

        auto other = make(std::make_shared<FakeState>()); // another widget of the process
        {
            auto m = make(state);
            ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s), entry(u"/b"_s, u"bbbbbbbbbbbb"_s, u"B"_s, u"Meta+B"_s)});
            QTRY_COMPARE(state->log.size(), 2);
            state->log.clear();
            m->setRemovalPending(true);
        }
        QCOMPARE(state->log.size(), 2);
        QVERIFY(state->log.contains(u"unregister launch-tok00001_aaaaaaaaaaaa"_s));
        QVERIFY(state->log.contains(u"unregister launch-tok00001_bbbbbbbbbbbb"_s));
        other.reset();

        {
            auto m = make(state);
            ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s)});
            QTRY_COMPARE(state->log.size(), 3);
            state->log.clear();
            m->setRemovalPending(true);
        }
        QCOMPARE(state->log, (QStringList{u"unregister launch-tok00001_aaaaaaaaaaaa"_s, u"clean"_s})); // the last manager cleans
    }

    // Without kglobalaccel every entry is unavailable; when it appears, everything is applied.
    void kglobalaccelAppearsLater()
    {
        QVERIFY(own(false));
        auto state = std::make_shared<FakeState>();
        auto m = make(state);
        m->classBegin();
        m->setToken(kToken);
        m->setEntries({entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s)});
        m->componentComplete();
        QTRY_COMPARE(stateOf(*m, u"/a"_s), u"unavailable"_s);
        QTest::qWait(30);
        QVERIFY(!m->available());
        QVERIFY(!m->errorText().isEmpty());
        QVERIFY(state->log.isEmpty());
        QCOMPARE(m->conflictFor(u"Meta+A"_s, u"/a"_s), QString());

        QSignalSpy available(m.get(), &ShortcutManager::availableChanged);
        QVERIFY(own(true));
        QTRY_VERIFY(m->available());
        QCOMPARE(available.count(), 1);
        QTRY_COMPARE(state->log, QStringList{u"apply launch-tok00001_aaaaaaaaaaaa Meta+A"_s});
        QCOMPARE(stateOf(*m, u"/a"_s), u"ok"_s);
        QCOMPARE(m->errorText(), QString());
    }

    void conflictFor()
    {
        auto state = std::make_shared<FakeState>();
        state->other(u"Meta+E"_s, u"Launch Dolphin (KWin)"_s);
        auto m = make(state);
        ready(*m, {entry(u"/a"_s, u"aaaaaaaaaaaa"_s, u"A"_s, u"Meta+A"_s)});
        QCOMPARE(m->conflictFor(u"Meta+E"_s, u"/a"_s), u"Launch Dolphin (KWin)"_s);
        QCOMPARE(m->conflictFor(u"Meta+Q"_s, u"/a"_s), QString());
        QCOMPARE(m->conflictFor(QString(), u"/a"_s), QString());
    }

    // removeOrphans() over the kglobalaccel bus API, each token once.
    void removeOrphans()
    {
        auto m = make(std::make_shared<FakeState>());
        ready(*m, {});
        m_kga->unregistered.clear();
        m->removeOrphans({u"old00001"_s, kToken, u"bad token"_s});
        QTRY_COMPARE(m_kga->unregistered.size(), 2);
        QCOMPARE(m_kga->components, QStringList{kComponentName});
        QCOMPARE(m_kga->unregistered,
                 (QStringList{kComponentName + u"|launch-old00001_0123456789ab"_s, kComponentName + u"|launch-old00001_ba9876543210"_s}));
        m->removeOrphans({u"old00001"_s});
        QTest::qWait(50);
        QCOMPARE(m_kga->components.size(), 1); // handled once per process
    }

    // removeOrphans() before kglobalaccel is available (the bridge calls it on creation): the
    // tokens wait and are handled when it appears.
    void removeOrphansBeforeAvailable()
    {
        QVERIFY(own(false));
        auto m = make(std::make_shared<FakeState>());
        m->classBegin();
        m->setToken(kToken);
        m->componentComplete();
        m->removeOrphans({u"keep0002"_s});
        QTest::qWait(50);
        QVERIFY(!m->available());
        m_kga->unregistered.clear();
        m_kga->components.clear();
        QVERIFY(own(true));
        QTRY_VERIFY(m->available());
        QTRY_COMPARE(m_kga->unregistered, QStringList{kComponentName + u"|launch-keep0002_0123456789ab"_s});
        QCOMPARE(m_kga->components, QStringList{kComponentName});
    }
};

QTEST_MAIN(TestShortcutManager)
#include "tst_shortcutmanager.moc"
