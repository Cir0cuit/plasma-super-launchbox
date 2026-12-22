// SPDX-License-Identifier: GPL-2.0-or-later
//
// Launcher — orchestration of one launch request. It holds no run state of its own (RunTracker
// does), only pending requests and the last prompted arguments (lastargs.json).
//
// launch(key, options): lookup → readiness → resolve (through the input builder of
// LaunchboxInstance) → single instance → elevation availability → safety (SafetyChecker,
// root AppImages wait for the signature) → desktop entries → arguments → build (CommandBuilder) →
// confirm → record → start (RunTracker::start, or a RootSession through RunTracker::startElevated)
// → result (launched / launchFailed with codeText). Interactions are emitted as
// interactionRequested(requestId, type, data) and answered with respond()/cancel(); types:
// singleInstance, safety, args, confirm, approveNoPasswd (also the one dialog of a first
// passwordless start) (and batchSafety, batchConfirm for BatchRunner). At most 8 pending requests.
// Nothing bypasses the safety step or the confirmation, whatever the source.
//
// options (the same shape as LaunchboxInstance::requestLaunch): {source, adhoc, args,
// activationToken, skipConfirm, forcePrompt, desktopAction}. preview() is synchronous and pure:
// no files, no D-Bus, no SafetyChecker. codeText() gives the translated text of R.., S.., E.. and
// N.. codes (not named errorText: QML would see only the convention property).

#pragma once

#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

#include <functional>
#include <memory>
#include <optional>

#include "itemtypes.h"
#include "launchplan.h"
#include "paths.h"
#include "settingstypes.h"

namespace SLB
{
class ItemStore;
class TrustStore;
class SafetyChecker;
class SignatureChecker;
class XhostGuard;
class FileOps;
class BatchRunner;
class Notifier;
class RunTracker;

/// Result of the pre-start pipeline for one item (also used by BatchRunner for members).
struct PreparedLaunch {
    QString key;
    ItemInfo info;
    EffectiveSettings settings;
    LaunchInput input; // item + settings + extraArgs + desktopArgv/desktopWorkDir + pin
    QList<Finding> findings; // safety + classification findings that were shown or acknowledged
    bool blocked = false; // a Block finding, or the user refused
    QString errorCode; // R../S../E.. when blocked or failed
    QStringList errorArgs;
};

class Launcher : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("owned by LaunchboxInstance")

    /// STATE: RunTracker available and the first ToolProbe snapshot exists.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: open interactions [{requestId, type, key, name, foreign}] (for a panel badge / re-opening a closed flyout).
    /// foreign: the question of a batch member or of requestInteraction(), which launch(key) does not bring back.
    Q_PROPERTY(QVariantList pending READ pending NOTIFY pendingChanged)

public:
    Launcher(RunTracker *runs, ItemStore *store, TrustStore *trust, SafetyChecker *safety, XhostGuard *xhost, FileOps *fileOps,
             QObject *parent = nullptr); // xhost = XhostGuard::shared()
    ~Launcher() override;

    bool available() const;
    QString errorText() const;
    QVariantList pending() const;

    void setPaths(const Paths &paths);
    void setToken(const QString &token); // loads Paths::lastArgsFile(token)
    void setBatchRunner(BatchRunner *batch);
    void setSignatureChecker(SignatureChecker *sig); // root AppImages wait for whenReady
    void setNotifier(Notifier *notifier); // singleInstanceAction "notify" → Notifier::alreadyRunning
    void setRememberPromptedArgs(bool on); // main.xml rememberPromptedArgs
    void setSudoNoPasswdAllowed(bool on); // main.xml allowPasswordlessSudo: ToolSnapshot::sudoNoPasswdAllowed of every launch
    ToolSnapshot tools() const; // ToolProbe's snapshot with this widget's sudoNoPasswdAllowed
    using ItemLookup = std::function<std::optional<ItemInfo>(const QString &key)>; // LaunchboxInstance adapts ItemModel::info()
    void setItemLookup(ItemLookup fn);
    /// Every LaunchInput comes from LaunchboxInstance::buildInput (resolve, desktop argv, pin) through this.
    using InputBuilder = std::function<std::optional<LaunchInput>(const QString &key, const QJsonObject &adhoc, QString *errorCode)>;
    void setInputBuilder(InputBuilder fn);

    // C++ API for BatchRunner
    using Prepared = std::function<void(const PreparedLaunch &)>;
    /// The steps before the confirmation for a batch member: no single-instance prompt (running
    /// members are reported as blocked with R05), no per-item confirm; prompts args unless
    /// options["args"] is given.
    void prepare(const QString &key, const QVariantMap &options, Prepared done);
    using Answer = std::function<void(const QString &answer, const QVariantMap &data)>;
    /// Opens an interaction on behalf of another unit; returns the requestId.
    QString requestInteraction(const QString &type, const QVariantMap &data, Answer answer);
    BuildContext buildContext(const QString &runId, const QString &batchId = {}, const QString &chainId = {}) const;
    /// A launch of a Type=Link launcher waits for FileOps to say whether `url` was opened. A failure of that
    /// "open-url" ends the request with launchFailed (R21), so it needs no other report.
    bool waitsForLink(const QString &url) const;
    /// LaunchPlan::warnings of `item` as [{code, text}]. An S-code whose finding (with the names its text needs) the item does not
    /// have is left out.
    QVariantList warningsData(const QStringList &codes, const ItemInfo &item) const;

    // QML API
    /// options (the same shape as LaunchboxInstance::requestLaunch): {source (RunRecord::source ids),
    ///   adhoc: {…} (Layer::Adhoc settings), args: [string] (explicit extra args, skip the prompt), activationToken,
    ///   skipConfirm (set by LaunchFlow only), forcePrompt, desktopAction}. Returns the requestId.
    Q_INVOKABLE QString launch(const QString &key, const QVariantMap &options = {});
    /// Answer to interactionRequested. answer ∈ the type's answers; data per type.
    Q_INVOKABLE void respond(const QString &requestId, const QString &answer, const QVariantMap &data = {});
    Q_INVOKABLE void cancel(const QString &requestId);
    Q_INVOKABLE void reopen(const QString &requestId); // re-emits interactionRequested (flyout was closed)
    /// Pure preview for CommandPreview.qml: {argv:[…], commandLine, mode, root, method, workingDir, unit, logPath,
    /// error, errorArgs, errorText, warnings:[…], argsError} built with a dummy runId; no files, no D-Bus. Option argsText.
    Q_INVOKABLE QVariantMap preview(const QString &key, const QVariantMap &options = {}) const;
    Q_INVOKABLE QStringList lastArgs(const QString &key) const;
    void forgetLastArgs(const QStringList &keys); // ItemStore::itemsForgotten
    /// Translated text of a code: R.., S.. (RunOptions::findingText), E.. and N.. codes. Not named
    /// errorText, because that is the convention property and QML would shadow the method.
    Q_INVOKABLE QString codeText(const QString &code, const QStringList &args) const;
    Q_INVOKABLE void refresh();
#if defined(SLB_TESTING)
    /// Tests only: what the check before a passwordless start finds for `key` now: the input as the
    /// resolve step reads it, the plan as the build step builds it and the check of that step
    /// (stepPasswordless). -1 when the plan is not one passwordless item, else the
    /// SudoersSetup::PasswordlessCheck::State.
    int passwordlessStateForTesting(const QString &key) const;
#endif

Q_SIGNALS:
    void interactionRequested(const QString &requestId, const QString &type, const QVariantMap &data);
    void interactionClosed(const QString &requestId); // answered, cancelled or superseded
    void launched(const QString &requestId, const QString &key, const QStringList &runIds);
    void launchFailed(const QString &requestId, const QString &key, const QString &code, const QString &text);
    void availableChanged();
    void errorTextChanged();
    void pendingChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
