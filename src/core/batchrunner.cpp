// SPDX-License-Identifier: GPL-2.0-or-later
//
// See batchrunner.h. Implementation notes:
//
//  * A batch goes through: prepare every member one after another through Launcher::prepare
//    (prompts appear in member order; a cancelled prompt ends the batch) → choose the shared root
//    method → one `batchSafety` interaction for blocked members and unacknowledged warnings
//    (with a per-member approve, which re-prepares that member with the internal option
//    "_approve" so the Launcher shows its root confirmation) → one `batchConfirm` when any user
//    member has confirmBeforeRun (root members are confirmed by the elevator's dialog; with
//    sudo-nopasswd, which shows none, their confirmBeforeRun counts too) → a
//    driver. stopBatch while preparing cancels the member's open prepare request (internal option
//    "_requestId" names it), so its prompt closes and the batch ends at once.
//  * Drivers: "parallel" (root sessions first, RunPolicy::All, so the one prompt comes before
//    anything runs; then every user member — after the sessions started, also when a session first
//    waits for its xhost grant), "unit" (sequential without root, Link or invalid
//    members: one chain run from CommandBuilder::buildChain), "memory" (sequential otherwise: root
//    sessions opened up front with RunPolicy::Manual, members started one by one on runFinished).
//  * Root members share one ElevatedRequest per at most 32 members. When one session of a
//    split batch ends Cancelled or Denied before HELLO, the batch's other sessions that have not
//    authenticated are aborted, so the user is asked only once.
//  * The memory driver keeps runtimeBase/<token>/batches/<batchId>.json (0600) up to date at each
//    member start; setToken() turns leftovers into one batchFinished notification each (R19).
//  * The summary goes to Notifier::batchFinished once; member runs never notify.
//    For the unit driver it comes from the chain run's `steps` file when the chain ends.
//
// Implementation choices:
//  * batchFailed(batchId, "", "") means the user cancelled before anything started (no error text).
//  * runBatch/runChain emit their early failures (R13, R10) on a zero timer, after the batchId was
//    returned; for a chain launched through the Launcher this is the only report.
//    saveAsChain's R16 sets errorText (there is no failure signal for it).
//  * Members with a different own method keep their RunRecord unchanged (RunRecord has no detail
//    field for R20); the batch method appears in the batchConfirm data and the N04 note of the plan.
//  * A sequential batch with an Invalid member uses the memory driver, so the member fails at its
//    turn instead of the whole chain being refused.
//  * Type=Link members are opened here with FileOps::openUrl at their turn and recorded as
//    "opened" with the batch id (RunTracker::recordInstant); they were prepared with the batch, so
//    nothing is asked again.
//  * Passwordless sudo: when every root member resolved to sudo-nopasswd and it is available, the
//    batch uses it (one session, no prompt) before the usual order (the global default unless it
//    is sudo, then pkexec, run0, kdesu); sudo-nopasswd is never picked for a mixed batch unless it
//    is the global default.
//  * No batch method: each root member is blocked with the reason code itself (S20 with the
//    first candidate method as its argument, S21, S29), so batchSafety shows that code's text; a
//    member's block code is listed next to its warnings too.

#include "batchrunner.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QRandomGenerator>
#include <QScopeGuard>
#include <QTimer>

#include <KLocalizedString>

#include <algorithm>

#include "commandbuilder.h"
#include "desktopentry.h"
#include "fileops.h"
#include "itemstore.h"
#include "jsonutil.h"
#include "notifier.h"
#include "rootsession.h"
#include "runtracker.h"
#include "settingsresolver.h"
#include "slbglobal.h"
#include "toolprobe.h"
#include "unitnames.h"
#include "xhostguard.h"

namespace SLB
{
namespace
{
constexpr int kMaxMembers = 64;
constexpr int kSessionItems = 32; // root members per session

/// Batch ids: 16 lower-case hex, independent of UnitNames.
QString newBatchId()
{
    static const char hex[] = "0123456789abcdef";
    QString id;
    id.reserve(16);
    for (int i = 0; i < 16; ++i) {
        id.append(QLatin1Char(hex[QRandomGenerator::system()->bounded(16)]));
    }
    return id;
}

bool countsAsStop(const QString &outcome)
{
    // user-stopped members count as failures for stopOnFailure
    return Outcome::isFailure(outcome) || outcome == QLatin1String("stopped") || outcome == QLatin1String("killed");
}

QString planKindId(LaunchPlan::Kind kind)
{
    switch (kind) {
    case LaunchPlan::Kind::UserUnit:
        return QStringLiteral("unit");
    case LaunchPlan::Kind::Terminal:
        return QStringLiteral("terminal");
    case LaunchPlan::Kind::Elevated:
        return QStringLiteral("elevated");
    case LaunchPlan::Kind::ElevatedTerminal:
        return QStringLiteral("elevatedTerminal");
    case LaunchPlan::Kind::Chain:
        return QStringLiteral("chain");
    case LaunchPlan::Kind::OpenUrl:
        return QStringLiteral("openUrl");
    case LaunchPlan::Kind::Invalid:
        break;
    }
    return QStringLiteral("invalid");
}
}

struct BatchRunner::Private {
    BatchRunner *q = nullptr;
    QPointer<Launcher> launcher;
    QPointer<RunTracker> runs;
    QPointer<ItemStore> store;
    QPointer<Notifier> notifier;
    QPointer<FileOps> fileOps;
    QString token;
    ItemLookup lookup;
    QString errorText;

    struct Member {
        QString key;
        QStringList stepArgs;
        bool hasArgs = false;
        PreparedLaunch prep;
        bool prepared = false;
        bool skipped = false; // blocked / not reached / cancelled
        bool started = false;
        bool finished = false;
        bool failed = false;
        bool success = false;
        QString runId, outcome, code;
        int exitCode = -1;
        int session = -1, item = -1; // root members: session index, item index in it
        bool isRoot() const
        {
            return prep.settings.runAsRoot;
        }
        bool isLink() const
        {
            return prep.info.kind == Kind::Desktop && prep.info.hints.desktopIsLink;
        }
        QString name() const
        {
            return prep.info.scannedName.isEmpty() ? key : prep.info.scannedName;
        }
    };
    struct Session {
        QPointer<RootSession> session;
        bool authenticated = false;
        bool ended = false;
        QList<int> members; // member index per item index
        bool inputFinished = false;
    };
    struct Batch {
        QString id, chainId, name, icon, mode, source, notify;
        bool stopOnFailure = true;
        bool isChain = false;
        bool confirmBeforeRun = false; // "ask before running" set on the chain itself (not inherited)
        int notifyMinDurationSec = 0; // set on the chain itself: a shorter complete success is not announced
        QList<Member> members;
        QString state = QStringLiteral("preparing");
        QString driver;
        QString method;
        int prepIndex = 0;
        int current = -1;
        QList<Session> sessions;
        QString chainRunId;
        QStringList chainStepKeys;
        qint64 startMs = 0;
        QString interactionId;
        QString prepareId; // the Launcher::prepare request in flight (stopBatch cancels it)
        bool stopping = false;
        bool startedAny = false;
        int sessionsWaiting = 0; // root sessions still waiting for their xhost grants
        QList<int> deferredUsers; // parallel user members that start once every session started
    };
    using BatchPtr = std::shared_ptr<Batch>;
    QList<BatchPtr> batches;
    QHash<QString, QString> runToBatch; // runId → batchId

    BatchPtr find(const QString &id) const
    {
        for (const BatchPtr &b : batches) {
            if (b->id == id) {
                return b;
            }
        }
        return {};
    }

    Paths paths() const
    {
        return launcher ? launcher->buildContext(QString()).paths : Paths();
    }

    ToolSnapshot tools() const
    {
        return launcher ? launcher->tools() : ToolProbe::shared()->snapshot(); // with the widget's allowPasswordlessSudo
    }

    QString text(const QString &code, const QStringList &args = {}) const
    {
        return launcher ? launcher->codeText(code, args) : code;
    }

    void changed()
    {
        Q_EMIT q->batchesChanged();
    }

    // ---- lifecycle ----
    void begin(const BatchPtr &b)
    {
        batches.append(b);
        changed();
        QPointer<BatchRunner> self(q);
        const QString id = b->id;
        QTimer::singleShot(0, q, [self, this, id]() {
            if (!self) {
                return;
            }
            if (BatchPtr cur = find(id)) {
                prepareNext(cur);
            }
        });
    }

    void remove(const BatchPtr &b)
    {
        for (const Member &m : std::as_const(b->members)) {
            if (!m.runId.isEmpty()) {
                runToBatch.remove(m.runId);
            }
        }
        if (!b->chainRunId.isEmpty()) {
            runToBatch.remove(b->chainRunId);
        }
        deleteBatchFile(b);
        batches.removeAll(b);
        changed();
    }

    /// Nothing started: batchFailed (code "" = the user cancelled).
    void failBatch(const BatchPtr &b, const QString &code, const QStringList &args = {})
    {
        if (!batches.contains(b)) {
            return; // ended already
        }
        const QString interaction = b->interactionId;
        b->interactionId.clear();
        const QString id = b->id;
        remove(b);
        if (!interaction.isEmpty() && launcher) {
            launcher->cancel(interaction); // its handler finds no batch any more
        }
        Q_EMIT q->batchFailed(id, code, code.isEmpty() ? QString() : text(code, args));
    }

    void prepareNext(const BatchPtr &b)
    {
        if (b->stopping) {
            failBatch(b, QString());
            return;
        }
        if (b->prepIndex >= b->members.size()) {
            afterPrepare(b);
            return;
        }
        prepareMember(b, b->prepIndex, false);
    }

    void prepareMember(const BatchPtr &b, int index, bool approve)
    {
        if (!launcher) {
            failBatch(b, QStringLiteral("R01"));
            return;
        }
        const Member &m = b->members.at(index);
        QVariantMap options{{QStringLiteral("source"), b->isChain ? QStringLiteral("chain") : QStringLiteral("batch")}};
        if (m.hasArgs) {
            options.insert(QStringLiteral("args"), m.stepArgs);
        }
        if (approve) {
            options.insert(QStringLiteral("_approve"), true);
        }
        // internal option (like _approve): the request id, so stopBatch can cancel an open prompt
        const QString prepareId = newBatchId();
        options.insert(QStringLiteral("_requestId"), prepareId);
        b->prepareId = prepareId;
        QPointer<BatchRunner> self(q);
        const QString id = b->id;
        launcher->prepare(m.key, options, [self, this, id, index, approve, prepareId](const PreparedLaunch &p) {
            if (!self) {
                return;
            }
            BatchPtr cur = find(id);
            if (!cur || index >= cur->members.size()) {
                return;
            }
            if (cur->prepareId == prepareId) {
                cur->prepareId.clear();
            }
            if (cur->stopping) {
                failBatch(cur, QString());
                return;
            }
            Member &m = cur->members[index];
            if (p.blocked && p.errorCode.isEmpty()) {
                if (approve) { // the member's root confirmation was cancelled: back to the list
                    afterPrepare(cur);
                    return;
                }
                failBatch(cur, QString()); // a cancelled prompt cancels the whole batch
                return;
            }
            m.prep = p;
            m.prepared = true;
            if (m.prep.info.key.isEmpty()) {
                m.prep.info.key = m.key;
            }
            if (m.hasArgs) { // the step's args replace the item's fixed args
                m.prep.input.settings.args = m.stepArgs;
                m.prep.settings.args = m.stepArgs;
                m.prep.input.extraArgs.clear();
                // A launcher takes the arguments in its Exec line (N18): expanded again with the
                // step's. An Exec line that cannot be used fails the member at its turn (E12).
                // One that is no longer the line the Launcher checked was never checked, as
                // administrator never approved: the member is blocked.
                const QStringList checked = m.prep.input.desktopPlainArgv;
                DesktopEntry::expandExec(m.prep.input, nullptr);
                if (!m.prep.blocked && !m.prep.input.desktopArgv.isEmpty() && m.prep.input.desktopPlainArgv != checked) {
                    m.prep.blocked = true;
                    m.prep.errorCode = QStringLiteral("E12");
                    m.prep.errorArgs = {i18nc("@info reason of E12", "The launcher was changed while it was being checked.")};
                }
            }
            if (approve) {
                afterPrepare(cur);
                return;
            }
            ++cur->prepIndex;
            prepareNext(cur);
        });
    }

    QString chooseMethod(const BatchPtr &b, const ToolSnapshot &tools, QString *reason, QString *reasonMethod) const
    {
        QString global;
        if (store) {
            global = store->globalLayer().value(QStringLiteral("elevationMethod")).toString();
        }
        if (global.isEmpty()) {
            global = Settings::builtinDefaults().value(QStringLiteral("elevationMethod")).toString();
        }
        QStringList candidates;
        // sudo-nopasswd asks nothing and needs no terminal, so it serves a batch whose root members
        // all use it, before the usual order
        bool allNoPasswd = false;
        for (const Member &m : std::as_const(b->members)) {
            if (!m.prep.blocked && m.isRoot()) {
                if (m.prep.settings.elevationMethod != QLatin1String("sudo-nopasswd")) {
                    allNoPasswd = false;
                    break;
                }
                allNoPasswd = true;
            }
        }
        if (allNoPasswd) {
            candidates << QStringLiteral("sudo-nopasswd");
        }
        if (!global.isEmpty() && global != QLatin1String("sudo") && !candidates.contains(global)) {
            candidates << global;
        }
        for (const char *m : {"pkexec", "run0", "kdesu"}) {
            const QString s = QString::fromLatin1(m);
            if (!candidates.contains(s)) {
                candidates << s;
            }
        }
        QString firstReason, firstMethod;
        for (const QString &m : std::as_const(candidates)) {
            QString why;
            if (tools.elevationAvailable(m, &why)) {
                return m;
            }
            if (firstReason.isEmpty()) {
                firstReason = why;
                firstMethod = m;
            }
        }
        *reason = firstReason.isEmpty() ? QStringLiteral("S20") : firstReason;
        *reasonMethod = firstMethod.isEmpty() ? candidates.value(0) : firstMethod;
        return {};
    }

    void afterPrepare(const BatchPtr &b)
    {
        // one method for every root member
        const ToolSnapshot t = tools();
        bool anyRoot = false;
        for (const Member &m : std::as_const(b->members)) {
            anyRoot = anyRoot || (!m.prep.blocked && m.isRoot());
        }
        if (anyRoot) {
            QString reason, reasonMethod;
            b->method = chooseMethod(b, t, &reason, &reasonMethod);
            if (b->method.isEmpty()) {
                // listed in batchSafety with the reason code itself (S20 takes the method)
                const QStringList args = reason == QLatin1String("S20") ? QStringList{reasonMethod} : QStringList{};
                for (Member &m : b->members) {
                    if (!m.prep.blocked && m.isRoot()) {
                        m.prep.blocked = true;
                        m.prep.errorCode = reason;
                        m.prep.errorArgs = args;
                    }
                }
            }
        }
        int blocked = 0;
        bool issues = false;
        QString firstCode;
        QStringList firstArgs;
        QVariantList members;
        for (const Member &m : std::as_const(b->members)) {
            if (m.prep.blocked) {
                ++blocked;
                if (firstCode.isEmpty()) {
                    firstCode = m.prep.errorCode;
                    firstArgs = m.prep.errorArgs;
                }
            }
            if (!m.prep.blocked && m.prep.findings.isEmpty()) {
                continue;
            }
            issues = true;
            QVariantList findings;
            bool approve = false, reapprove = false;
            for (const Finding &f : m.prep.findings) {
                findings.append(QVariantMap{{QStringLiteral("code"), f.code},
                                            {QStringLiteral("severity"), f.severity == Severity::Block ? QStringLiteral("block")
                                                                             : f.severity == Severity::Error ? QStringLiteral("error")
                                                                             : f.severity == Severity::Warning ? QStringLiteral("warning")
                                                                                                                : QStringLiteral("info")},
                                            {QStringLiteral("args"), f.args},
                                            {QStringLiteral("text"), text(f.code, f.args)}});
                approve = approve || f.code == QLatin1String("S14");
                reapprove = reapprove || f.code == QLatin1String("S06") || f.code == QLatin1String("S38");
            }
            const bool listed = std::any_of(m.prep.findings.cbegin(), m.prep.findings.cend(), [&m](const Finding &f) {
                return f.code == m.prep.errorCode;
            });
            if (m.prep.blocked && !m.prep.errorCode.isEmpty() && !listed) { // the block reason, also next to warnings
                findings.append(QVariantMap{{QStringLiteral("code"), m.prep.errorCode},
                                            {QStringLiteral("severity"), QStringLiteral("block")},
                                            {QStringLiteral("args"), m.prep.errorArgs},
                                            {QStringLiteral("text"), text(m.prep.errorCode, m.prep.errorArgs)}});
            }
            QStringList actions;
            if (m.isRoot() && approve) {
                actions << QStringLiteral("approve");
            } else if (m.isRoot() && reapprove) {
                actions << QStringLiteral("reapprove");
            }
            members.append(QVariantMap{{QStringLiteral("key"), m.key},
                                       {QStringLiteral("name"), m.name()},
                                       {QStringLiteral("root"), m.isRoot()},
                                       {QStringLiteral("blocked"), m.prep.blocked},
                                       {QStringLiteral("findings"), findings},
                                       {QStringLiteral("actions"), actions},
                                       {QStringLiteral("canApprove"), !actions.isEmpty()}});
        }
        if (blocked == b->members.size()) {
            failBatch(b, firstCode.isEmpty() ? QStringLiteral("R10") : firstCode, firstArgs);
            return;
        }
        if (!issues) {
            confirm(b);
            return;
        }
        QVariantMap data{{QStringLiteral("name"), b->name},
                         {QStringLiteral("icon"), b->icon},
                         {QStringLiteral("members"), members},
                         {QStringLiteral("canRunRest"), blocked < b->members.size()}};
        const QString id = b->id;
        QPointer<BatchRunner> self(q);
        b->interactionId = launcher->requestInteraction(QStringLiteral("batchSafety"), data, [self, this, id](const QString &answer, const QVariantMap &ad) {
            if (!self) {
                return;
            }
            BatchPtr cur = find(id);
            if (!cur) {
                return;
            }
            cur->interactionId.clear();
            if (answer == QLatin1String("runRest")) {
                for (Member &m : cur->members) {
                    if (m.prep.blocked) {
                        m.skipped = true;
                    }
                }
                confirm(cur);
                return;
            }
            if (answer == QLatin1String("approve") || answer == QLatin1String("reapprove")) {
                // one member's root confirmation, never a bulk approve
                const QString key = ad.value(QStringLiteral("key")).toString();
                for (int i = 0; i < cur->members.size(); ++i) {
                    if (cur->members.at(i).key == key && cur->members.at(i).isRoot()) {
                        prepareMember(cur, i, true);
                        return;
                    }
                }
                afterPrepare(cur);
                return;
            }
            if (answer != QLatin1String("cancel")) {
                qCWarning(SLB_LOG) << "batchSafety: unknown answer" << answer;
            }
            failBatch(cur, QString());
        });
        changed();
    }

    QList<int> runnable(const BatchPtr &b) const
    {
        QList<int> list;
        for (int i = 0; i < b->members.size(); ++i) {
            if (!b->members.at(i).skipped && !b->members.at(i).prep.blocked) {
                list.append(i);
            }
        }
        return list;
    }

    void confirm(const BatchPtr &b)
    {
        bool need = b->confirmBeforeRun; // a chain set to ask asks, whatever its steps say
        QVariantList members;
        for (int i : runnable(b)) {
            const Member &m = b->members.at(i);
            const bool root = m.isRoot();
            // Root members do not need it — the elevator's dialog is their confirmation. With
            // sudo-nopasswd there is no such dialog, so their "ask before running" asks here.
            need = need || (m.prep.settings.confirmBeforeRun && (!root || b->method == QLatin1String("sudo-nopasswd")));
            QString mode = m.prep.settings.runMode;
            if (root && mode == QLatin1String("terminal")) {
                mode = QStringLiteral("detached"); // as startDrivers() sets it
            }
            members.append(QVariantMap{{QStringLiteral("key"), m.key},
                                       {QStringLiteral("name"), m.name()},
                                       {QStringLiteral("root"), root},
                                       {QStringLiteral("method"), root ? b->method : QString()},
                                       {QStringLiteral("mode"), mode}});
        }
        if (!need) {
            startDrivers(b);
            return;
        }
        QVariantMap data{{QStringLiteral("name"), b->name},
                         {QStringLiteral("icon"), b->icon},
                         {QStringLiteral("mode"), b->mode},
                         {QStringLiteral("stopOnFailure"), b->stopOnFailure},
                         {QStringLiteral("members"), members},
                         {QStringLiteral("method"), b->method}};
        const QString id = b->id;
        QPointer<BatchRunner> self(q);
        b->interactionId = launcher->requestInteraction(QStringLiteral("batchConfirm"), data, [self, this, id](const QString &answer, const QVariantMap &) {
            if (!self) {
                return;
            }
            BatchPtr cur = find(id);
            if (!cur) {
                return;
            }
            cur->interactionId.clear();
            if (answer == QLatin1String("run")) {
                startDrivers(cur);
                return;
            }
            failBatch(cur, QString());
        });
    }

    // ---- drivers ----
    BuildContext context(const BatchPtr &b, const QString &runId) const
    {
        BuildContext ctx = launcher->buildContext(runId, b->id, b->chainId);
        return ctx;
    }

    RunRecord makeRecord(const BatchPtr &b, const Member &m, const LaunchPlan &plan, const ToolSnapshot &t) const
    {
        const EffectiveSettings &eff = m.prep.input.settings;
        RunRecord rec;
        rec.runId = plan.runId;
        rec.token = token;
        rec.itemKey = m.key;
        rec.itemId = plan.itemId.isEmpty() ? UnitNames::itemId(m.key) : plan.itemId;
        rec.itemName = plan.itemName.isEmpty() ? m.name() : plan.itemName;
        rec.kind = planKindId(plan.kind);
        rec.mode = plan.mode;
        rec.method = m.isRoot() ? b->method : QString();
        rec.root = m.isRoot();
        rec.primaryUnit = plan.primary.name;
        rec.trackedUnit = plan.trackedUnit;
        rec.chainUnitPattern = plan.stepUnitPattern.join(QLatin1Char(' '));
        rec.logPath = plan.logPath;
        rec.journalIdentifier = plan.journalIdentifier;
        rec.startMs = QDateTime::currentMSecsSinceEpoch();
        rec.batchId = b->id;
        rec.chainId = b->chainId;
        rec.displayArgv = plan.displayArgv;
        rec.itemKind = kindId(m.prep.info.kind);
        rec.iconName = m.prep.info.themeIcon.isEmpty() ? m.prep.info.fallbackIcon : m.prep.info.themeIcon;
        rec.unitUser = t.unitUser;
        rec.source = b->isChain ? QStringLiteral("chain") : QStringLiteral("batch");
        rec.extraArgs = m.prep.input.extraArgs;
        rec.desktopAction = m.prep.input.desktopAction;
        rec.runDir = plan.runDir.isEmpty() ? paths().runDir(token, plan.runId) : plan.runDir;
        rec.singleInstance = eff.singleInstance ? QStringLiteral("single") : QString();
        rec.stopTimeoutSec = eff.stopTimeoutSec;
        rec.notify = eff.notify;
        rec.notifyMinDurationSec = eff.notifyMinDurationSec;
        return rec;
    }

    void startDrivers(const BatchPtr &b)
    {
        if (b->stopping) {
            failBatch(b, QString());
            return;
        }
        // Root members use the batch method; terminal mode becomes background with a log
        bool anyRoot = false, anyLink = false, anyTerminal = false;
        for (int i : runnable(b)) {
            Member &m = b->members[i];
            if (m.isRoot()) {
                anyRoot = true;
                EffectiveSettings &s = m.prep.input.settings;
                s.elevationMethod = b->method;
                if (s.runMode == QLatin1String("terminal")) {
                    s.runMode = QStringLiteral("detached");
                    s.logOutput = QStringLiteral("file");
                }
                if (!s.notes.contains(QLatin1String("N04"))) {
                    s.notes.append(QStringLiteral("N04"));
                }
                m.prep.settings = s;
            }
            anyLink = anyLink || m.isLink();
            anyTerminal = anyTerminal || m.prep.input.settings.runMode == QLatin1String("terminal");
        }
        for (Member &m : b->members) {
            if (m.prep.blocked) {
                m.skipped = true;
            }
        }
        b->startMs = QDateTime::currentMSecsSinceEpoch();
        b->state = anyRoot ? QStringLiteral("authorizing") : QStringLiteral("running");
        if (b->mode == QLatin1String("parallel")) {
            b->driver = QStringLiteral("memory");
            Q_EMIT q->batchStarted(b->id);
            runParallel(b);
            return;
        }
        bool anyInvalid = false;
        if (!anyRoot && !anyLink) {
            for (int i : runnable(b)) {
                const LaunchPlan probe = CommandBuilder::build(b->members.at(i).prep.input, context(b, UnitNames::newRunId()));
                anyInvalid = anyInvalid || probe.kind == LaunchPlan::Kind::Invalid;
            }
        }
        if (!anyRoot && !anyLink && !anyInvalid) {
            b->driver = QStringLiteral("unit");
            runUnit(b, anyTerminal);
            return;
        }
        b->driver = QStringLiteral("memory");
        Q_EMIT q->batchStarted(b->id);
        runMemory(b);
    }

    void markFailed(const BatchPtr &b, int index, const QString &code, const QStringList &args = {})
    {
        Member &m = b->members[index];
        m.started = true;
        m.finished = true;
        m.failed = true;
        m.code = code;
        m.outcome = QStringLiteral("startFailed");
        qCDebug(SLB_LOG) << "batch" << b->id << "member" << index << "failed:" << code << args.size();
    }

    /// A Type=Link member opens its URL at its turn and counts as "opened". It was prepared with the
    /// batch, so nothing is asked again; the record carries the batch id.
    void openLink(const BatchPtr &b, int index)
    {
        Member &m = b->members[index];
        const QString url = m.prep.info.hints.desktopUrl;
        if (!fileOps || url.isEmpty()) {
            markFailed(b, index, QStringLiteral("E12"), {url});
            return;
        }
        m.runId = UnitNames::newRunId();
        m.started = true;
        m.finished = true;
        m.success = true;
        m.outcome = QStringLiteral("opened");
        fileOps->openUrl(url);
        if (!runs) {
            return;
        }
        RunRecord rec;
        rec.runId = m.runId;
        rec.token = token;
        rec.itemKey = m.key;
        rec.itemId = m.prep.info.itemId.isEmpty() ? UnitNames::itemId(m.key) : m.prep.info.itemId;
        rec.itemName = m.name();
        rec.kind = QStringLiteral("openUrl");
        rec.mode = m.prep.settings.runMode;
        rec.startMs = QDateTime::currentMSecsSinceEpoch();
        rec.batchId = b->id;
        rec.chainId = b->chainId;
        rec.itemKind = kindId(m.prep.info.kind);
        rec.iconName = m.prep.info.themeIcon.isEmpty() ? m.prep.info.fallbackIcon : m.prep.info.themeIcon;
        rec.unitUser = tools().unitUser;
        rec.source = b->isChain ? QStringLiteral("chain") : QStringLiteral("batch");
        rec.notify = m.prep.settings.notify;
        runs->recordInstant(rec, QStringLiteral("opened"));
    }

    void startUser(const BatchPtr &b, int index)
    {
        Member &m = b->members[index];
        if (m.isLink()) {
            openLink(b, index);
            return;
        }
        const ToolSnapshot t = tools();
        const QString runId = UnitNames::newRunId();
        const LaunchPlan plan = CommandBuilder::build(m.prep.input, context(b, runId));
        if (plan.kind == LaunchPlan::Kind::Invalid) {
            markFailed(b, index, plan.error, plan.errorArgs);
            return;
        }
        const RunRecord rec = makeRecord(b, m, plan, t);
        m.runId = rec.runId;
        m.started = true;
        b->startedAny = true;
        runToBatch.insert(m.runId, b->id);
        const QString id = b->id;
        QPointer<BatchRunner> self(q);
        runs->start(plan, rec, [self, this, id, index](bool ok, const QString &code, const QStringList &args) {
            if (!self || ok) {
                return;
            }
            BatchPtr cur = find(id);
            if (!cur || index >= cur->members.size() || cur->members.at(index).finished) {
                return;
            }
            markFailed(cur, index, code, args);
            memberEnded(cur, index);
        });
    }

    /// Opens the root sessions of the given members (≤ 32 each). Members whose plan is Invalid fail.
    void openSessions(const BatchPtr &b, const QList<int> &rootMembers, RootSession::RunPolicy policy)
    {
        const ToolSnapshot t = tools();
        const Paths p = paths();
        for (qsizetype from = 0; from < rootMembers.size(); from += kSessionItems) {
            const QList<int> group = rootMembers.mid(from, kSessionItems);
            QList<LaunchInput> inputs;
            QList<QString> runIds;
            QList<LaunchPlan> plans;
            QList<RunRecord> records;
            QList<int> members;
            for (int index : group) {
                Member &m = b->members[index];
                const QString runId = UnitNames::newRunId();
                const LaunchPlan plan = CommandBuilder::build(m.prep.input, context(b, runId));
                if (plan.kind == LaunchPlan::Kind::Invalid) {
                    markFailed(b, index, plan.error, plan.errorArgs);
                    continue;
                }
                inputs.append(m.prep.input);
                runIds.append(runId);
                plans.append(plan);
                RunRecord rec = makeRecord(b, m, plan, t);
                rec.kind = QStringLiteral("elevated");
                records.append(rec);
                members.append(index);
            }
            if (inputs.isEmpty()) {
                continue;
            }
            // One request for the group; the per-member plans keep their unit names, logs and records
            const ElevatedRequest request =
                CommandBuilder::buildElevated(inputs, runIds, context(b, runIds.first()), b->method, false, p.socketPath(UnitNames::newRunId()));
            for (int i = 0; i < request.items.size() && i < records.size(); ++i) {
                records[i].xhost = request.items.at(i).display.needsXhost;
            }
            Session s;
            s.members = members;
            const int sessionIndex = int(b->sessions.size());
            for (int i = 0; i < members.size(); ++i) {
                Member &m = b->members[members.at(i)];
                m.session = sessionIndex;
                m.item = i;
                m.runId = runIds.at(i);
                runToBatch.insert(m.runId, b->id);
            }
            auto *session = new RootSession(request, p, t); // RunTracker takes ownership
            s.session = session;
            b->sessions.append(s);
            watchSession(b, sessionIndex);
            startSession(b, sessionIndex, plans, records, policy);
        }
    }

    void startSession(const BatchPtr &b, int sessionIndex, const QList<LaunchPlan> &plans, const QList<RunRecord> &records, RootSession::RunPolicy policy)
    {
        const QString id = b->id;
        QPointer<BatchRunner> self(q);
        // The xhost fallback is acquired before the session can run the members
        QStringList scopes;
        for (const RunRecord &rec : records) {
            if (rec.xhost) {
                const QString instance = rec.singleInstance.isEmpty() ? rec.runId : rec.singleInstance;
                scopes << UnitNames::rootScope(rec.unitUser, UnitNames::rootSuffix(token, rec.itemId, instance));
            }
        }
        auto go = [self, this, id, sessionIndex, plans, records, policy, scopes]() {
            // a session that never starts registers no run that would release its grants at the end
            auto releaseScopes = [scopes]() {
                XhostGuard *guard = scopes.isEmpty() ? nullptr : XhostGuard::shared();
                for (const QString &scope : scopes) {
                    if (guard) {
                        guard->release(scope);
                    }
                }
            };
            if (!self) {
                releaseScopes();
                return;
            }
            BatchPtr cur = find(id);
            if (!cur) {
                releaseScopes();
                return;
            }
            // Parallel user members wait until every root session has started (its prompt first)
            const auto releaseUsers = qScopeGuard([this, cur]() {
                sessionStarted(cur);
            });
            if (sessionIndex >= cur->sessions.size() || !cur->sessions.at(sessionIndex).session) {
                releaseScopes();
                return;
            }
            if (cur->stopping) {
                // stopBatch arrived while the xhost grant was pending: the session never starts
                // (nothing was asked and nothing ran). Its members are skipped, also one that
                // advance() had already queued a RUN for; the grants go back.
                Session &s = cur->sessions[sessionIndex];
                for (int index : std::as_const(s.members)) {
                    Member &m = cur->members[index];
                    if (!m.finished) {
                        m.started = false;
                        m.skipped = true;
                    }
                }
                s.ended = true;
                s.inputFinished = true;
                if (s.session) {
                    s.session->deleteLater(); // never handed to RunTracker
                }
                releaseScopes();
                changed();
                advanceOrFinish(cur);
                return;
            }
            // All: every member starts with the session. Manual: advance() marks a member started
            // when it sends RUN, which can happen before this point when go() waited for xhost —
            // never reset that mark here.
            if (policy == RootSession::RunPolicy::All) {
                for (int index : cur->sessions.at(sessionIndex).members) {
                    cur->members[index].started = true;
                }
            }
            cur->startedAny = true;
            runs->startElevated(plans, records, cur->sessions.at(sessionIndex).session, policy,
                                [self, this, id, sessionIndex](bool ok, const QString &code, const QStringList &args) {
                                    if (!self || ok) {
                                        return;
                                    }
                                    BatchPtr b2 = find(id);
                                    if (!b2 || sessionIndex >= b2->sessions.size()) {
                                        return;
                                    }
                                    for (int index : b2->sessions.at(sessionIndex).members) {
                                        if (!b2->members.at(index).finished) {
                                            markFailed(b2, index, code, args);
                                        }
                                    }
                                    b2->sessions[sessionIndex].ended = true;
                                    advanceOrFinish(b2);
                                });
        };
        auto remaining = std::make_shared<int>(0);
        ++b->sessionsWaiting;
        if (scopes.isEmpty() || !XhostGuard::shared()) {
            go();
            return;
        }
        *remaining = int(scopes.size());
        for (const QString &scope : std::as_const(scopes)) {
            XhostGuard::shared()->acquire(scope, [remaining, go](bool, const QString &) {
                if (--*remaining == 0) {
                    go();
                }
            });
        }
    }

    void watchSession(const BatchPtr &b, int sessionIndex)
    {
        RootSession *session = b->sessions.at(sessionIndex).session;
        const QString id = b->id;
        QPointer<BatchRunner> self(q);
        QObject::connect(session, &RootSession::authenticated, q, [self, this, id, sessionIndex]() {
            if (!self) {
                return;
            }
            if (BatchPtr cur = find(id); cur && sessionIndex < cur->sessions.size()) {
                cur->sessions[sessionIndex].authenticated = true;
                if (cur->state == QLatin1String("authorizing")) {
                    cur->state = QStringLiteral("running");
                    changed();
                }
            }
        });
        QObject::connect(session, &RootSession::finished, q, [self, this, id, sessionIndex](RootSession::EndReason reason, const QString &) {
            if (!self) {
                return;
            }
            BatchPtr cur = find(id);
            if (!cur || sessionIndex >= cur->sessions.size()) {
                return;
            }
            Session &s = cur->sessions[sessionIndex];
            s.ended = true;
            const bool refused = reason == RootSession::EndReason::Cancelled || reason == RootSession::EndReason::Denied;
            if (refused && !s.authenticated) {
                // do not ask again for a batch the user just cancelled
                for (int i = 0; i < cur->sessions.size(); ++i) {
                    Session &other = cur->sessions[i];
                    if (i != sessionIndex && !other.ended && !other.authenticated && other.session) {
                        other.session->abort();
                    }
                }
                if (cur->driver == QLatin1String("memory") && cur->mode != QLatin1String("parallel")) {
                    stopRemaining(cur); // no further member starts
                }
            }
        });
    }

    /// One root session was handed to RunTracker (or dropped); when none is left waiting, the
    /// deferred user members of a parallel batch start (the one prompt comes first).
    void sessionStarted(const BatchPtr &b)
    {
        if (b->sessionsWaiting > 0) {
            --b->sessionsWaiting;
        }
        if (b->sessionsWaiting > 0 || b->deferredUsers.isEmpty()) {
            return;
        }
        const QList<int> users = std::exchange(b->deferredUsers, {});
        for (int i : users) {
            if (b->stopping) {
                b->members[i].skipped = true;
            } else {
                startUser(b, i);
            }
        }
        changed();
        advanceOrFinish(b);
    }

    void runParallel(const BatchPtr &b)
    {
        QList<int> roots, users;
        for (int i : runnable(b)) {
            (b->members.at(i).isRoot() ? roots : users).append(i);
        }
        openSessions(b, roots, RootSession::RunPolicy::All); // the one prompt comes first
        if (b->sessionsWaiting > 0) {
            b->deferredUsers = users; // a session waits for its xhost grant: start after it
        } else {
            for (int i : std::as_const(users)) {
                startUser(b, i);
            }
        }
        changed();
        advanceOrFinish(b);
    }

    void runMemory(const BatchPtr &b)
    {
        QList<int> roots;
        for (int i : runnable(b)) {
            if (b->members.at(i).isRoot()) {
                roots.append(i);
            }
        }
        openSessions(b, roots, RootSession::RunPolicy::Manual); // opened up front; idles between root members
        b->current = -1;
        advance(b);
    }

    void advance(const BatchPtr &b)
    {
        if (!batches.contains(b)) {
            return;
        }
        if (b->stopping) {
            stopRemaining(b);
            advanceOrFinish(b);
            return;
        }
        int next = -1;
        for (int i = b->current + 1; i < b->members.size(); ++i) {
            const Member &m = b->members.at(i);
            if (!m.skipped && !m.prep.blocked && !m.finished) {
                next = i;
                break;
            }
        }
        if (next < 0) {
            finishSessionInputs(b);
            advanceOrFinish(b);
            return;
        }
        b->current = next;
        Member &m = b->members[next];
        if (m.isRoot()) {
            if (m.session < 0 || m.session >= b->sessions.size() || !b->sessions.at(m.session).session) {
                if (!m.finished) {
                    markFailed(b, next, QStringLiteral("R08"));
                }
                memberEnded(b, next);
                return;
            }
            m.started = true;
            b->sessions.at(m.session).session->run(m.item);
            // after the last root member of a session, BYE
            bool moreInSession = false;
            for (int i = next + 1; i < b->members.size(); ++i) {
                const Member &o = b->members.at(i);
                moreInSession = moreInSession || (o.session == m.session && !o.skipped && !o.prep.blocked);
            }
            if (!moreInSession) {
                finishInput(b, m.session);
            }
        } else {
            startUser(b, next);
        }
        writeBatchFile(b); // rewritten at each member start
        changed();
        if (m.finished) { // Link opened, or failed to build/start synchronously
            memberEnded(b, next);
        }
    }

    void finishInput(const BatchPtr &b, int sessionIndex)
    {
        Session &s = b->sessions[sessionIndex];
        if (s.inputFinished || !s.session) {
            return;
        }
        s.inputFinished = true;
        s.session->finishInput();
    }

    void finishSessionInputs(const BatchPtr &b)
    {
        for (int i = 0; i < b->sessions.size(); ++i) {
            finishInput(b, i);
        }
    }

    /// Members not started are skipped; their root items are stopped before RUN.
    void stopRemaining(const BatchPtr &b)
    {
        for (Member &m : b->members) {
            if (m.started || m.finished || m.skipped) {
                continue;
            }
            m.skipped = true;
            if (m.isRoot() && m.session >= 0 && m.session < b->sessions.size() && b->sessions.at(m.session).session) {
                b->sessions.at(m.session).session->stop(m.item);
            }
        }
        finishSessionInputs(b);
        changed();
    }

    void memberEnded(const BatchPtr &b, int index)
    {
        if (!batches.contains(b)) {
            return;
        }
        const Member &m = b->members.at(index);
        if (b->driver == QLatin1String("memory") && b->mode != QLatin1String("parallel") && index == b->current) {
            if (b->stopOnFailure && (m.failed || countsAsStop(m.outcome))) {
                stopRemaining(b);
                advanceOrFinish(b);
                return;
            }
            advance(b);
            return;
        }
        changed();
        advanceOrFinish(b);
    }

    void onRunFinished(const QString &runId, const QString &outcome, int exitCode)
    {
        const QString batchId = runToBatch.value(runId);
        if (batchId.isEmpty()) {
            return;
        }
        BatchPtr b = find(batchId);
        if (!b) {
            runToBatch.remove(runId);
            return;
        }
        if (runId == b->chainRunId) {
            finishUnitDriver(b, outcome);
            return;
        }
        for (int i = 0; i < b->members.size(); ++i) {
            Member &m = b->members[i];
            if (m.runId != runId || m.finished) {
                continue;
            }
            m.started = true;
            m.finished = true;
            m.outcome = outcome;
            m.exitCode = exitCode;
            m.failed = Outcome::isFailure(outcome);
            m.success = Outcome::classOf(outcome) == QLatin1String("success");
            memberEnded(b, i);
            return;
        }
    }

    void runUnit(const BatchPtr &b, bool anyTerminal)
    {
        ChainDef def;
        if (b->isChain && store) {
            const auto defs = store->chainDefs();
            for (const ChainDef &c : defs) {
                if (c.id == b->chainId) {
                    def = c;
                    break;
                }
            }
        }
        if (def.id.isEmpty()) {
            def.id = b->id.left(8);
            def.name = b->name;
            def.icon = b->icon;
            def.mode = QStringLiteral("sequential");
            def.stopOnFailure = b->stopOnFailure;
            def.window = anyTerminal ? QStringLiteral("terminal") : QStringLiteral("background");
        }
        def.steps.clear();
        QList<LaunchInput> inputs;
        b->chainStepKeys.clear();
        for (int i : runnable(b)) {
            const Member &m = b->members.at(i);
            ChainStep step;
            step.key = m.key;
            step.hasArgs = m.hasArgs;
            step.args = m.stepArgs;
            def.steps.append(step);
            inputs.append(m.prep.input);
            b->chainStepKeys.append(m.key);
        }
        const QString runId = UnitNames::newRunId();
        const LaunchPlan plan = CommandBuilder::buildChain(def, inputs, context(b, runId));
        if (plan.kind == LaunchPlan::Kind::Invalid) {
            failBatch(b, plan.error.isEmpty() ? QStringLiteral("E17") : plan.error, plan.errorArgs);
            return;
        }
        const ToolSnapshot t = tools();
        RunRecord rec;
        rec.runId = plan.runId.isEmpty() ? runId : plan.runId;
        rec.token = token;
        rec.itemKey = plan.itemKey.isEmpty() ? QStringLiteral("chain:") + def.id : plan.itemKey;
        rec.itemId = plan.itemId.isEmpty() ? UnitNames::itemId(rec.itemKey) : plan.itemId;
        rec.itemName = plan.itemName.isEmpty() ? b->name : plan.itemName;
        rec.kind = QStringLiteral("chain");
        rec.mode = plan.mode;
        rec.primaryUnit = plan.primary.name;
        rec.trackedUnit = plan.trackedUnit;
        rec.chainUnitPattern = plan.stepUnitPattern.join(QLatin1Char(' '));
        rec.logPath = plan.logPath;
        rec.journalIdentifier = plan.journalIdentifier;
        rec.startMs = QDateTime::currentMSecsSinceEpoch();
        rec.batchId = b->id;
        rec.chainId = b->chainId;
        rec.displayArgv = plan.displayArgv;
        rec.itemKind = QStringLiteral("chain");
        rec.iconName = b->icon;
        rec.unitUser = t.unitUser;
        rec.source = b->source;
        rec.stepKeys = b->chainStepKeys;
        rec.runDir = plan.runDir.isEmpty() ? paths().runDir(token, rec.runId) : plan.runDir;
        rec.notify = b->notify;
        b->chainRunId = rec.runId;
        runToBatch.insert(rec.runId, b->id);
        for (int i : runnable(b)) {
            b->members[i].started = true;
        }
        b->startedAny = true;
        Q_EMIT q->batchStarted(b->id);
        changed();
        const QString id = b->id;
        QPointer<BatchRunner> self(q);
        runs->start(plan, rec, [self, this, id](bool ok, const QString &code, const QStringList &args) {
            if (!self || ok) {
                return;
            }
            BatchPtr cur = find(id);
            if (!cur) {
                return;
            }
            for (int i : runnable(cur)) {
                markFailed(cur, i, code, args);
            }
            cur->chainRunId.clear();
            advanceOrFinish(cur);
        });
    }

    void finishUnitDriver(const BatchPtr &b, const QString &chainOutcome)
    {
        // runDir/steps holds "<k> <rc>" or "<k> stopped" per finished step
        const QList<int> members = runnable(b);
        QHash<int, QString> steps;
        QFile file(paths().runDir(token, b->chainRunId) + QStringLiteral("/steps"));
        if (file.open(QIODevice::ReadOnly)) {
            const QList<QByteArray> lines = file.read(64 * 1024).split('\n');
            for (const QByteArray &line : lines) {
                const QList<QByteArray> f = line.simplified().split(' ');
                if (f.size() >= 2) {
                    bool ok = false;
                    const int k = f.at(0).toInt(&ok);
                    if (ok) {
                        steps.insert(k, QString::fromLatin1(f.at(1)));
                    }
                }
            }
        }
        for (int k = 1; k <= members.size(); ++k) {
            Member &m = b->members[members.at(k - 1)];
            m.finished = true;
            if (!steps.contains(k)) {
                if (steps.isEmpty() && k == 1) { // no step file: the chain's own outcome
                    m.outcome = chainOutcome;
                    m.failed = Outcome::isFailure(chainOutcome);
                    m.success = Outcome::classOf(chainOutcome) == QLatin1String("success");
                    continue;
                }
                m.skipped = true;
                continue;
            }
            const QString v = steps.value(k);
            if (v == QLatin1String("stopped")) {
                m.outcome = QStringLiteral("stopped");
            } else if (v == QLatin1String("0")) {
                m.outcome = QStringLiteral("success");
                m.success = true;
                m.exitCode = 0;
            } else {
                m.outcome = QStringLiteral("failed");
                m.failed = true;
                m.exitCode = v.toInt();
            }
        }
        b->chainRunId.clear();
        advanceOrFinish(b);
    }

    /// Summary once every member finished or was skipped.
    void advanceOrFinish(const BatchPtr &b)
    {
        if (!batches.contains(b)) {
            return; // summarised already
        }
        if (!b->chainRunId.isEmpty()) {
            return; // the unit driver finishes with its chain run
        }
        for (const Member &m : std::as_const(b->members)) {
            if (!m.skipped && !m.prep.blocked && !m.finished) {
                return;
            }
        }
        BatchSummary s;
        s.batchId = b->id;
        s.chainId = b->chainId;
        s.name = b->name;
        s.iconName = b->icon;
        s.total = int(b->members.size());
        for (const Member &m : std::as_const(b->members)) {
            if (m.skipped || m.prep.blocked || !m.started) {
                ++s.skipped;
                continue;
            }
            if (m.success) {
                ++s.succeeded;
            }
            if (m.failed) {
                ++s.failed;
                if (s.failedNames.size() < 5) {
                    const QString why = !m.code.isEmpty() ? text(m.code)
                        : runs                           ? runs->outcomeText(m.outcome, m.exitCode, 0)
                                                         : m.outcome;
                    s.failedNames.append(i18nc("batch member: name (outcome)", "%1 (%2)", m.name(), why));
                }
            }
            if (!m.runId.isEmpty()) {
                s.runIds.append(m.runId);
            }
        }
        s.durationMs = b->startMs > 0 ? QDateTime::currentMSecsSinceEpoch() - b->startMs : -1;
        s.stoppedEarly = b->stopping || (b->stopOnFailure && s.failed > 0 && s.skipped > 0);
        s.notify = b->notify;
        // As for a single run: a success shorter than the chain's own minimum is not announced. Only
        // a complete success: a summary that reports a failed step, or steps that were left out or
        // stopped, is never held back for being short.
        const bool complete = s.failed == 0 && s.skipped == 0 && !s.stoppedEarly && s.succeeded == s.total;
        const bool tooShort = complete && s.durationMs >= 0 && s.durationMs < qint64(b->notifyMinDurationSec) * 1000;
        if (notifier && !tooShort) {
            notifier->batchFinished(s);
        }
        const QString id = b->id;
        const int total = s.total, failed = s.failed;
        remove(b);
        Q_EMIT q->batchFinished(id, total, failed);
    }

    // ---- leftover batch files (memory driver) ----
    QString batchDir() const
    {
        const Paths p = paths();
        if (p.runtimeBase.isEmpty() || token.isEmpty()) {
            return {};
        }
        return p.runtimeBase + QLatin1Char('/') + token + QStringLiteral("/batches");
    }

    void writeBatchFile(const BatchPtr &b)
    {
        if (b->driver != QLatin1String("memory") || b->mode == QLatin1String("parallel")) {
            return;
        }
        const QString dir = batchDir();
        if (dir.isEmpty()) {
            return;
        }
        if (!QFileInfo::exists(dir)) {
            QDir().mkpath(dir);
            QFile::setPermissions(dir, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        }
        QJsonArray keys, started;
        for (const Member &m : std::as_const(b->members)) {
            keys.append(m.key);
            if (m.started && !m.runId.isEmpty()) {
                started.append(m.runId);
            }
        }
        const QJsonObject o{{QStringLiteral("v"), 1},
                            {QStringLiteral("name"), b->name},
                            {QStringLiteral("total"), int(b->members.size())},
                            {QStringLiteral("keys"), keys},
                            {QStringLiteral("started"), started}};
        writeFileAtomic(dir + QLatin1Char('/') + b->id + QStringLiteral(".json"), QJsonDocument(o).toJson(QJsonDocument::Compact), 0600);
    }

    void deleteBatchFile(const BatchPtr &b)
    {
        const QString dir = batchDir();
        if (!dir.isEmpty()) {
            QFile::remove(dir + QLatin1Char('/') + b->id + QStringLiteral(".json"));
        }
    }

    void reportLeftovers()
    {
        const QString dir = batchDir();
        if (dir.isEmpty()) {
            return;
        }
        const QStringList files = QDir(dir).entryList({QStringLiteral("*.json")}, QDir::Files);
        for (const QString &name : files) {
            const QString path = dir + QLatin1Char('/') + name;
            const auto doc = readJsonFile(path, 1024 * 1024);
            if (doc && doc->isObject() && doc->object().value(QStringLiteral("v")).toInt() == 1) {
                const QJsonObject o = doc->object();
                BatchSummary s;
                s.batchId = name.chopped(5);
                s.name = o.value(QStringLiteral("name")).toString();
                s.total = o.value(QStringLiteral("total")).toInt();
                const QJsonArray started = o.value(QStringLiteral("started")).toArray();
                for (const QJsonValue &v : started) {
                    s.runIds.append(v.toString());
                }
                s.skipped = std::max(0, s.total - int(started.size()));
                s.stoppedEarly = true;
                s.failedNames.append(text(QStringLiteral("R19"))); // the R19 text as the last line
                if (notifier) {
                    notifier->batchFinished(s);
                }
            }
            QFile::remove(path);
        }
    }

    /// The settings of the chain item `key`, or of the global layer for "" (a plain batch).
    /// `ownOnly`: what the chain item sets itself, over the built-in defaults, without the widget
    /// defaults or a preset.
    EffectiveSettings resolvedSettings(const QString &key, bool ownOnly = false) const
    {
        Settings::Layers layers;
        ItemInfo info;
        if (store) {
            if (key.isEmpty()) {
                layers.global = store->globalLayer();
            } else if (ownOnly) {
                layers.item = store->layers(key).item;
            } else {
                layers = store->layers(key);
            }
        }
        if (!key.isEmpty()) {
            if (lookup) {
                if (auto i = lookup(key)) {
                    info = *i;
                }
            }
            info.key = key;
            info.kind = Kind::Chain;
        }
        return Settings::resolve(layers, info, tools());
    }
};

BatchRunner::BatchRunner(Launcher *launcher, RunTracker *runs, ItemStore *store, Notifier *notifier, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->launcher = launcher;
    d->runs = runs;
    d->store = store;
    d->notifier = notifier;
    if (launcher) {
        connect(launcher, &Launcher::availableChanged, this, &BatchRunner::availableChanged);
    }
    if (runs) {
        connect(runs, &RunTracker::runFinished, this, [this](const QString &runId, const QString &, const QString &outcome, int exitCode) {
            d->onRunFinished(runId, outcome, exitCode);
        });
    }
}

BatchRunner::~BatchRunner() = default;

bool BatchRunner::available() const
{
    return d->launcher && d->launcher->available();
}

QString BatchRunner::errorText() const
{
    if (!d->errorText.isEmpty()) {
        return d->errorText;
    }
    return d->launcher ? d->launcher->errorText() : QString();
}

QVariantList BatchRunner::batches() const
{
    QVariantList list;
    for (const auto &b : d->batches) {
        int done = 0, failed = 0, skipped = 0;
        QString currentKey;
        QStringList runIds;
        for (const auto &m : b->members) {
            if (m.skipped || m.prep.blocked) {
                ++skipped;
            } else if (m.finished) {
                ++done;
            }
            failed += m.failed ? 1 : 0;
            if (!m.runId.isEmpty() && m.started) {
                runIds.append(m.runId);
            }
        }
        if (b->current >= 0 && b->current < b->members.size()) {
            currentKey = b->members.at(b->current).key;
        }
        if (!b->chainRunId.isEmpty()) {
            runIds = QStringList{b->chainRunId};
        }
        list.append(QVariantMap{{QStringLiteral("batchId"), b->id},
                                {QStringLiteral("chainId"), b->chainId},
                                {QStringLiteral("name"), b->name},
                                {QStringLiteral("mode"), b->mode},
                                {QStringLiteral("stopOnFailure"), b->stopOnFailure},
                                {QStringLiteral("total"), int(b->members.size())},
                                {QStringLiteral("done"), done},
                                {QStringLiteral("failed"), failed},
                                {QStringLiteral("skipped"), skipped},
                                {QStringLiteral("state"), b->stopping ? QStringLiteral("stopping") : b->state},
                                {QStringLiteral("currentKey"), currentKey},
                                {QStringLiteral("runIds"), runIds},
                                {QStringLiteral("driver"), b->driver}});
    }
    return list;
}

void BatchRunner::setToken(const QString &token)
{
    d->token = token;
    d->reportLeftovers();
}

void BatchRunner::setItemLookup(ItemLookup fn)
{
    d->lookup = std::move(fn);
}

void BatchRunner::setFileOps(FileOps *fileOps)
{
    d->fileOps = fileOps;
}

QString BatchRunner::runBatch(const QStringList &keys, const QVariantMap &options)
{
    auto b = std::make_shared<Private::Batch>();
    b->id = newBatchId();
    b->mode = options.value(QStringLiteral("mode")).toString() == QLatin1String("parallel") ? QStringLiteral("parallel") : QStringLiteral("sequential");
    b->stopOnFailure = options.value(QStringLiteral("stopOnFailure"), true).toBool();
    b->source = options.value(QStringLiteral("source"), QStringLiteral("ui")).toString();
    b->name = i18ncp("ad-hoc batch name", "Batch of %1 item", "Batch of %1 items", int(keys.size()));
    if (keys.isEmpty() || keys.size() > kMaxMembers) {
        const QString id = b->id;
        QPointer<BatchRunner> self(this);
        QTimer::singleShot(0, this, [self, id]() {
            if (self) {
                Q_EMIT self->batchFailed(id, QStringLiteral("R13"), self->d->text(QStringLiteral("R13"), {QString::number(kMaxMembers)}));
            }
        });
        return b->id;
    }
    for (const QString &key : keys) {
        Private::Member m;
        m.key = key;
        b->members.append(m);
    }
    b->notify = d->resolvedSettings(QString()).notify;
    d->begin(b);
    return b->id;
}

QString BatchRunner::runChain(const QString &chainId, const QVariantMap &options)
{
    ChainDef def;
    bool found = false;
    if (d->store) {
        const auto defs = d->store->chainDefs();
        for (const ChainDef &c : defs) {
            if (c.id == chainId) {
                def = c;
                found = true;
                break;
            }
        }
    }
    if (!found || def.steps.isEmpty() || def.steps.size() > kMaxMembers) {
        const QString code = !found ? QStringLiteral("R10") : QStringLiteral("R13");
        const QStringList args = !found ? QStringList{QStringLiteral("chain:") + chainId} : QStringList{QString::number(kMaxMembers)};
        QPointer<BatchRunner> self(this);
        QTimer::singleShot(0, this, [self, code, args]() {
            if (self) {
                Q_EMIT self->batchFailed(QString(), code, self->d->text(code, args));
            }
        });
        return {};
    }
    auto b = std::make_shared<Private::Batch>();
    b->id = newBatchId();
    b->chainId = def.id;
    b->isChain = true;
    b->name = def.name;
    b->icon = def.icon;
    b->mode = def.mode == QLatin1String("parallel") ? QStringLiteral("parallel") : QStringLiteral("sequential");
    b->stopOnFailure = def.stopOnFailure;
    b->source = options.value(QStringLiteral("source"), QStringLiteral("ui")).toString();
    for (const ChainStep &step : std::as_const(def.steps)) {
        Private::Member m;
        m.key = step.key;
        m.hasArgs = step.hasArgs;
        m.stepArgs = step.args;
        b->members.append(m);
    }
    // When to notify is the chain's setting as an item's is: its own, else the widget defaults.
    // "Ask before running" and the minimum duration count only where the chain sets them itself:
    // inherited, a widget default meant for single items would make every chain ask (its steps
    // ask for themselves, confirm()) and hide the summaries of short chains. The chain editor
    // shows them that way (ChainEditorWindow: ownFields). Terminal, hold, time to stop and single
    // instance are its steps' own (CommandBuilder::buildChain, the members' records).
    const QString chainKey = QStringLiteral("chain:") + def.id;
    b->notify = d->resolvedSettings(chainKey).notify;
    const EffectiveSettings own = d->resolvedSettings(chainKey, true);
    b->notifyMinDurationSec = own.notifyMinDurationSec;
    b->confirmBeforeRun = own.confirmBeforeRun;
    d->begin(b);
    return b->id;
}

QString BatchRunner::saveAsChain(const QStringList &keys, const QString &name, const QString &mode, bool stopOnFailure)
{
    for (const QString &key : keys) {
        bool chain = key.startsWith(QLatin1String("chain:"));
        QString itemName = key;
        if (d->lookup) {
            if (auto info = d->lookup(key)) {
                chain = chain || info->kind == Kind::Chain;
                itemName = info->scannedName.isEmpty() ? key : info->scannedName;
            }
        }
        if (chain) {
            d->errorText = d->text(QStringLiteral("R16"), {itemName});
            Q_EMIT errorTextChanged();
            return {};
        }
    }
    if (!d->errorText.isEmpty()) {
        d->errorText.clear();
        Q_EMIT errorTextChanged();
    }
    if (!d->store || keys.isEmpty()) {
        return {};
    }
    // keys only, no args and no settings (a step runs with the item's own settings)
    return d->store->addChain(name, keys, mode == QLatin1String("parallel") ? QStringLiteral("parallel") : QStringLiteral("sequential"), stopOnFailure);
}

void BatchRunner::stopBatch(const QString &batchId)
{
    auto b = d->find(batchId);
    if (!b) {
        return;
    }
    b->stopping = true;
    d->changed();
    if (b->driver.isEmpty()) { // still preparing / asking: nothing started
        if (!b->interactionId.isEmpty()) {
            d->failBatch(b, QString());
            return;
        }
        // A member's args/safety prompt (or a check it waits for) is cancelled; its callback
        // sees `stopping` and ends the batch (batchFailed with no code).
        const QString prepareId = b->prepareId;
        if (!prepareId.isEmpty() && d->launcher) {
            d->launcher->cancel(prepareId);
        }
        return;
    }
    if (b->driver == QLatin1String("unit")) {
        if (!b->chainRunId.isEmpty() && d->runs) {
            d->runs->stop(b->chainRunId);
        }
        return;
    }
    // memory (sequential) and parallel: running members are stopped, pending ones skipped
    for (const auto &m : b->members) {
        if (m.started && !m.finished && !m.runId.isEmpty() && d->runs) {
            d->runs->stop(m.runId);
        }
    }
    d->stopRemaining(b);
    d->advanceOrFinish(b);
}

void BatchRunner::refresh()
{
    Q_EMIT batchesChanged();
    Q_EMIT availableChanged();
}
}
