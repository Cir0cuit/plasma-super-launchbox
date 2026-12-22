// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_api_shortcuts — freezes the API of the optional .shortcuts module: the QML-facing members of
// ShortcutManager from its static meta-object, and every public C++ signature of shortcutmanager.h
// (SLB_FREEZE_*, as tst_api_cpp does for the other headers).
// Registered only when the module is built (KGlobalAccel found).

#include <QObject>
#include <QTest>

#include <type_traits>

#include "apicheck.h"
#include "shortcutmanager.h"

using namespace Qt::StringLiterals;

namespace SLB
{
[[maybe_unused]] void freeze_shortcuts_shortcutmanager()
{
    SLB_FREEZE_MEMBER(ShortcutBackend, apply, void (ShortcutBackend::*)(QAction *, const QKeySequence &));
    SLB_FREEZE_MEMBER(ShortcutBackend, actual, QKeySequence (ShortcutBackend::*)(const QAction *) const);
    SLB_FREEZE_MEMBER(ShortcutBackend, unregister, void (ShortcutBackend::*)(QAction *));
    SLB_FREEZE_MEMBER(ShortcutBackend, owner, QString (ShortcutBackend::*)(const QKeySequence &, const QString &) const);
    SLB_FREEZE_MEMBER(ShortcutBackend, cleanComponent, bool (ShortcutBackend::*)());
    static_assert(std::is_constructible_v<ShortcutManager, QObject *>);
    static_assert(std::is_constructible_v<ShortcutManager, std::unique_ptr<ShortcutBackend>, QObject *>);
    SLB_FREEZE_MEMBER(ShortcutManager, available, bool (ShortcutManager::*)() const);
    SLB_FREEZE_MEMBER(ShortcutManager, errorText, QString (ShortcutManager::*)() const);
    SLB_FREEZE_MEMBER(ShortcutManager, token, QString (ShortcutManager::*)() const);
    SLB_FREEZE_MEMBER(ShortcutManager, setToken, void (ShortcutManager::*)(const QString &));
    SLB_FREEZE_MEMBER(ShortcutManager, entries, QVariantList (ShortcutManager::*)() const);
    SLB_FREEZE_MEMBER(ShortcutManager, setEntries, void (ShortcutManager::*)(const QVariantList &));
    SLB_FREEZE_MEMBER(ShortcutManager, removalPending, bool (ShortcutManager::*)() const);
    SLB_FREEZE_MEMBER(ShortcutManager, setRemovalPending, void (ShortcutManager::*)(bool));
    SLB_FREEZE_MEMBER(ShortcutManager, states, QVariantMap (ShortcutManager::*)() const);
    SLB_FREEZE_FREE(ShortcutManager::actionId, QString (*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ShortcutManager, conflictFor, QString (ShortcutManager::*)(const QString &, const QString &) const);
    SLB_FREEZE_MEMBER(ShortcutManager, removeOrphans, void (ShortcutManager::*)(const QStringList &));
    SLB_FREEZE_MEMBER(ShortcutManager, refresh, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, classBegin, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, componentComplete, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, triggered, void (ShortcutManager::*)(const QString &));
    SLB_FREEZE_MEMBER(ShortcutManager, shortcutChanged, void (ShortcutManager::*)(const QString &, const QString &));
    SLB_FREEZE_MEMBER(ShortcutManager, availableChanged, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, errorTextChanged, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, tokenChanged, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, entriesChanged, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, removalPendingChanged, void (ShortcutManager::*)());
    SLB_FREEZE_MEMBER(ShortcutManager, statesChanged, void (ShortcutManager::*)());
}
}


class TestApiShortcuts : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void shortcutManager()
    {
        const QMetaObject &mo = SLB::ShortcutManager::staticMetaObject;
        SLB_REQUIRE_CONVENTIONS(mo);
        SLB_REQUIRE_PROPERTIES(mo,
                               QStringList({u"available"_s,
                                            u"errorText"_s,
                                            u"token rw"_s,
                                            u"entries rw"_s,
                                            u"removalPending rw"_s,
                                            u"states"_s}));
        SLB_REQUIRE_METHODS(mo,
                            "conflictFor(QString,QString)",
                            "removeOrphans(QStringList)",
                            "refresh()",
                            "triggered(QString)",
                            "shortcutChanged(QString,QString)",
                            "availableChanged()",
                            "errorTextChanged()",
                            "tokenChanged()",
                            "entriesChanged()",
                            "removalPendingChanged()",
                            "statesChanged()");
    }

    void freezeSignatures()
    {
        SLB::freeze_shortcuts_shortcutmanager();
        QVERIFY(true);
    }
};

QTEST_GUILESS_MAIN(TestApiShortcuts)
#include "tst_api_shortcuts.moc"
