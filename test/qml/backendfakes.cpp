// SPDX-License-Identifier: GPL-2.0-or-later

#include "backendfakes.h"

#include <QQmlEngine>
#include <QTimer>

namespace SlbFake
{
SudoersSetup::SudoersSetup(QObject *parent)
    : QObject(parent)
{
    m_helperRule = m_accountRule = {{QStringLiteral("setUp"), false},
                                    {QStringLiteral("file"), QString()},
                                    {QStringLiteral("rule"), QString()},
                                    {QStringLiteral("installedMs"), 0.0}};
    m_stopRule = {{QStringLiteral("installed"), false}, {QStringLiteral("known"), true}, {QStringLiteral("file"), QString()}, {QStringLiteral("installedMs"), 0.0}};
}

void SudoersSetup::record(const QString &name, const QVariantList &args)
{
    m_calls.append(QVariant(QVariantList{name} + args));
}

int SudoersSetup::callCount(const QString &name) const
{
    int n = 0;
    for (const QVariant &c : m_calls) {
        n += c.toList().value(0).toString() == name ? 1 : 0;
    }
    return n;
}

void SudoersSetup::refresh()
{
    record(QStringLiteral("refresh"));
    for (auto it = m_refreshState.cbegin(); it != m_refreshState.cend(); ++it) {
        setFake(it.key(), it.value());
    }
    Q_EMIT changed(); // the real one re-reads the status files and always emits
}

QString SudoersSetup::ruleFile(const QString &kind) const
{
    return QStringLiteral("/etc/sudoers.d/90-superlaunchbox-%1-1000").arg(kind);
}

QString SudoersSetup::ruleText(const QString &kind) const
{
    return QStringLiteral("# superlaunchbox-sudoers-marker: %1 1000\n%2\n").arg(kind, ruleLine(kind));
}

QString SudoersSetup::ruleLine(const QString &kind) const
{
    return kind == QLatin1String("helper") ? QStringLiteral("#1000 ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd")
                                           : QStringLiteral("#1000 ALL=(ALL:ALL) NOPASSWD: ALL");
}

bool SudoersSetup::setUp(const QString &kind)
{
    record(QStringLiteral("setUp"), {kind});
    return false;
}

bool SudoersSetup::remove(const QString &kind)
{
    record(QStringLiteral("remove"), {kind});
    return false;
}

bool SudoersSetup::setMode(const QString &mode)
{
    record(QStringLiteral("setMode"), {mode});
    return false;
}

bool SudoersSetup::removeApproval(const QString &id)
{
    record(QStringLiteral("removeApproval"), {id});
    return false;
}

QVariantList SudoersSetup::approvalsFor(const QString &key) const
{
    QVariantList out;
    for (const QVariant &v : m_approvals) {
        if (v.toMap().value(QStringLiteral("key")).toString() == key) {
            out.append(v);
        }
    }
    return out;
}

bool SudoersSetup::findOutsideRules(bool asked)
{
    record(QStringLiteral("findOutsideRules"), {asked});
    if (m_finding || (!asked && m_outsideState == QLatin1String("refused"))) {
        return false;
    }
    m_finding = true;
    QTimer::singleShot(m_findDelayMs, this, [this] {
        m_finding = false;
        m_outsideState = QStringLiteral("done");
        m_outsideRules = m_foundRules;
        Q_EMIT changed();
    });
    m_outsideState = QStringLiteral("looking");
    Q_EMIT changed();
    return true;
}

bool SudoersSetup::removeOutsideRule(const QString &covers, const QString &name)
{
    record(QStringLiteral("removeOutsideRule"), {covers, name});
    return false;
}

bool SudoersSetup::setStopRule(bool on)
{
    record(QStringLiteral("setStopRule"), {on});
    return false;
}

void SudoersSetup::setFake(const QString &name, const QVariant &value)
{
    if (name == QLatin1String("toolInstalled")) {
        m_toolInstalled = value.toBool();
    } else if (name == QLatin1String("busyRequest")) {
        m_busyRequest = value.toString();
    } else if (name == QLatin1String("helperRule")) {
        m_helperRule = value.toMap();
    } else if (name == QLatin1String("accountRule")) {
        m_accountRule = value.toMap();
    } else if (name == QLatin1String("likelySudoUser")) {
        m_likelySudoUser = value.toBool();
    } else if (name == QLatin1String("helperMode")) {
        m_helperMode = value.toString();
    } else if (name == QLatin1String("approvals")) {
        m_approvals = value.toList();
    } else if (name == QLatin1String("stopRule")) {
        m_stopRule = value.toMap();
    } else if (name == QLatin1String("stopRuleApplies")) {
        m_stopRuleApplies = value.toBool();
    } else if (name == QLatin1String("outsideRules")) {
        m_outsideRules = value.toList();
    } else if (name == QLatin1String("outsideState")) {
        m_outsideState = value.toString();
    } else {
        qWarning("FakeSudoersSetup::setFake: unknown property %s", qPrintable(name));
    }
}

ToolProbe::ToolProbe(QObject *parent)
    : QObject(parent)
{
}

QVariantMap ToolProbe::toolsMap() const
{
    return {{QStringLiteral("gpg"), true}, {QStringLiteral("helperInstalled"), true}, {QStringLiteral("policyInstalled"), true}};
}

QVariantMap ToolProbe::sudoNoPasswdInfo() const
{
    // as ToolProbe::sudoNoPasswdInfo: "checking" while a wanted probe runs, its listing withheld
    if (m_wanted && (m_running || !m_done)) {
        return {{QStringLiteral("state"), QStringLiteral("checking")},
                {QStringLiteral("sudoersLine"), QString()},
                {QStringLiteral("sudoRs"), false},
                {QStringLiteral("helperRule"), QString()},
                {QStringLiteral("accountRule"), QString()},
                {QStringLiteral("mainHelperRule"), QString()}};
    }
    if (!m_done) {
        return {{QStringLiteral("state"), QStringLiteral("unknown")}};
    }
    return m_sudoResult;
}

int ToolProbe::callCount(const QString &name) const
{
    int n = 0;
    for (const QVariant &c : m_calls) {
        n += c.toString() == name ? 1 : 0;
    }
    return n;
}

void ToolProbe::refresh()
{
    m_calls.append(QStringLiteral("refresh"));
    startProbe();
}

void ToolProbe::probeSudoNoPasswd()
{
    m_calls.append(QStringLiteral("probeSudoNoPasswd"));
    m_wanted = true;
    startProbe();
    Q_EMIT changed(); // "checking"
}

QString ToolProbe::installHint(const QString &) const
{
    return {};
}

void ToolProbe::startProbe()
{
    if (m_running) {
        m_rerun = true;
        return;
    }
    m_running = true;
    m_rerun = false;
    QTimer::singleShot(m_probeDelayMs, this, &ToolProbe::finish);
}

void ToolProbe::finish()
{
    m_running = false;
    m_done = true;
    Q_EMIT changed();
    // the real probe's flatpak listing ends on its own and emits changed() once more
    QTimer::singleShot(m_extraDelayMs, this, [this] {
        Q_EMIT flatpakAppsChanged();
        Q_EMIT changed();
    });
    if (m_rerun) {
        startProbe();
    }
}

void registerBackendFakes()
{
    qmlRegisterType<SudoersSetup>("SlbTestFakes", 1, 0, "FakeSudoersSetup");
    qmlRegisterType<ToolProbe>("SlbTestFakes", 1, 0, "FakeToolProbe");
}
}
