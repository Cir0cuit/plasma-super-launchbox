// SPDX-License-Identifier: GPL-2.0-or-later
//
// C++ stand-ins for SudoersSetup and ToolProbe in the QML tests (module SlbTestFakes 1.0), for the
// tests that depend on how the real classes notify, which a QML fake cannot copy:
//
//  * one NOTIFY signal, changed(), for every state property (as both real classes declare it), so
//    every binding that reads any of them is evaluated again on every change;
//  * lists and maps are QVariantList / QVariantMap properties: each read is a fresh JS value;
//  * the invokables emit changed() synchronously where the real ones do: refresh() (after applying
//    refreshState, what the real one reads from the status files);
//    findOutsideRules() when it starts ("looking") and again when its process ends (after
//    findDelayMs, from the event loop); probeSudoNoPasswd() at once ("checking") and again when
//    the probe ends (after probeDelayMs), followed by one more changed() after extraDelayMs (the
//    flatpak listing of the real probe).
//
// Test control (no NOTIFY, never emits): setFake(name, value) sets one property's value, `calls`
// records the invokables, emitChanged() emits changed().

#pragma once

#include <QObject>
#include <QString>
#include <QVariantList>
#include <QVariantMap>

namespace SlbFake
{
class SudoersSetup : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool toolInstalled READ toolInstalled NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString busyRequest READ busyRequest NOTIFY changed)
    Q_PROPERTY(QVariantMap helperRule READ helperRule NOTIFY changed)
    Q_PROPERTY(QVariantMap accountRule READ accountRule NOTIFY changed)
    Q_PROPERTY(bool likelySudoUser READ likelySudoUser NOTIFY changed)
    Q_PROPERTY(QString helperMode READ helperMode NOTIFY changed)
    Q_PROPERTY(QVariantList approvals READ approvals NOTIFY changed)
    Q_PROPERTY(QVariantMap stopRule READ stopRule NOTIFY changed)
    Q_PROPERTY(bool stopRuleApplies READ stopRuleApplies NOTIFY changed)
    Q_PROPERTY(QVariantList outsideRules READ outsideRules NOTIFY changed)
    Q_PROPERTY(QString outsideState READ outsideState NOTIFY changed)
    Q_PROPERTY(QString backupDir READ backupDir CONSTANT)
    // ---- test control ----
    Q_PROPERTY(QVariantList calls READ calls CONSTANT)
    /// What a find reports when its process ends: the rules (outsideState "done").
    Q_PROPERTY(QVariantList foundRules MEMBER m_foundRules)
    Q_PROPERTY(int findDelayMs MEMBER m_findDelayMs)
    /// What refresh() reads from the status files: these values (as setFake) are applied before its
    /// changed(). The real singleton reads nothing in its constructor, so in a fresh plasmashell
    /// the page's first refresh() is what turns toolInstalled and the rest from their defaults.
    Q_PROPERTY(QVariantMap refreshState MEMBER m_refreshState)

public:
    explicit SudoersSetup(QObject *parent = nullptr);

    bool toolInstalled() const { return m_toolInstalled; }
    bool busy() const { return !m_busyRequest.isEmpty(); }
    QString busyRequest() const { return m_busyRequest; }
    QVariantMap helperRule() const { return m_helperRule; }
    QVariantMap accountRule() const { return m_accountRule; }
    bool likelySudoUser() const { return m_likelySudoUser; }
    QString helperMode() const { return m_helperMode; }
    QVariantList approvals() const { return m_approvals; }
    QVariantMap stopRule() const { return m_stopRule; }
    bool stopRuleApplies() const { return m_stopRuleApplies; }
    QVariantList outsideRules() const { return m_outsideRules; }
    QString outsideState() const { return m_outsideState; }
    QString backupDir() const { return QStringLiteral("/var/lib/superlaunchbox/removed-sudoers"); }
    QVariantList calls() const { return m_calls; }

    Q_INVOKABLE void refresh();
    Q_INVOKABLE QString ruleFile(const QString &kind) const;
    Q_INVOKABLE QString ruleText(const QString &kind) const;
    Q_INVOKABLE QString ruleLine(const QString &kind) const;
    Q_INVOKABLE bool setUp(const QString &kind);
    Q_INVOKABLE bool remove(const QString &kind);
    Q_INVOKABLE bool setMode(const QString &mode);
    Q_INVOKABLE bool removeApproval(const QString &id);
    Q_INVOKABLE QVariantList approvalsFor(const QString &key) const;
    Q_INVOKABLE bool findOutsideRules(bool asked);
    Q_INVOKABLE bool removeOutsideRule(const QString &covers, const QString &name);
    Q_INVOKABLE bool setStopRule(bool on);

    /// Test control: one state property's value (its name as above), without changed().
    Q_INVOKABLE void setFake(const QString &name, const QVariant &value);
    Q_INVOKABLE void emitChanged() { Q_EMIT changed(); }
    Q_INVOKABLE int callCount(const QString &name) const;

Q_SIGNALS:
    void changed();
    void finished(const QString &kind, const QString &action, bool ok, const QString &code, const QString &text);

private:
    void record(const QString &name, const QVariantList &args = {});
    bool m_toolInstalled = true;
    QString m_busyRequest;
    QVariantMap m_helperRule, m_accountRule;
    bool m_likelySudoUser = false;
    QString m_helperMode = QStringLiteral("approved");
    QVariantList m_approvals;
    QVariantMap m_stopRule;
    bool m_stopRuleApplies = true;
    QVariantList m_outsideRules;
    QString m_outsideState;
    QVariantList m_calls;
    QVariantList m_foundRules;
    QVariantMap m_refreshState;
    int m_findDelayMs = 5;
    bool m_finding = false;
};

class ToolProbe : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    Q_PROPERTY(QVariantList terminals READ terminals NOTIFY changed)
    Q_PROPERTY(QString defaultTerminal READ defaultTerminal NOTIFY changed)
    Q_PROPERTY(QVariantList elevators READ elevators NOTIFY changed)
    Q_PROPERTY(QVariantList wineRunners READ wineRunners NOTIFY changed)
    Q_PROPERTY(QVariantList javaRuntimes READ javaRuntimes NOTIFY changed)
    Q_PROPERTY(QVariantMap tools READ toolsMap NOTIFY changed)
    Q_PROPERTY(QVariantMap sudoNoPasswd READ sudoNoPasswdInfo NOTIFY changed)
    // ---- test control ----
    Q_PROPERTY(QVariantList calls READ calls CONSTANT)
    /// The probe's result once it ends: {state, sudoersLine, sudoRs, helperRule, accountRule, mainHelperRule}.
    Q_PROPERTY(QVariantMap sudoResult MEMBER m_sudoResult)
    Q_PROPERTY(QVariantList elevatorList MEMBER m_elevators)
    Q_PROPERTY(int probeDelayMs MEMBER m_probeDelayMs)
    Q_PROPERTY(int extraDelayMs MEMBER m_extraDelayMs)
    /// True once probeSudoNoPasswd() was called (a page opened on a probe already made sets it).
    Q_PROPERTY(bool sudoWanted MEMBER m_wanted)
    /// True once a probe ended (a page opened on a probe already made sets it with sudoWanted).
    Q_PROPERTY(bool sudoDone MEMBER m_done)

public:
    explicit ToolProbe(QObject *parent = nullptr);

    bool available() const { return true; }
    QString errorText() const { return {}; }
    QVariantList terminals() const { return {}; }
    QString defaultTerminal() const { return {}; }
    QVariantList elevators() const { return m_elevators; }
    QVariantList wineRunners() const { return {}; }
    QVariantList javaRuntimes() const { return {}; }
    QVariantMap toolsMap() const;
    QVariantMap sudoNoPasswdInfo() const;
    QVariantList calls() const { return m_calls; }

    Q_INVOKABLE void refresh();
    Q_INVOKABLE void probeSudoNoPasswd();
    Q_INVOKABLE QString installHint(const QString &toolId) const;
    Q_INVOKABLE int callCount(const QString &name) const;
    Q_INVOKABLE bool running() const { return m_running; }

Q_SIGNALS:
    void changed();
    void availableChanged();
    void errorTextChanged();
    void flatpakAppsChanged();

private:
    void startProbe();
    void finish();
    QVariantList m_calls;
    QVariantMap m_sudoResult;
    QVariantList m_elevators;
    int m_probeDelayMs = 20;
    int m_extraDelayMs = 3;
    bool m_wanted = false;
    bool m_running = false;
    bool m_rerun = false;
    bool m_done = false;
};

/// Registers both as SlbTestFakes 1.0 FakeSudoersSetup / FakeToolProbe.
void registerBackendFakes();
}
