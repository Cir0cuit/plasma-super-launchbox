// SPDX-License-Identifier: GPL-2.0-or-later
//
// SudoersSetup — QML singleton behind the "Passwordless sudo" part of the Security settings.
// It shows what slb-sudoers set up for this user and starts it through pkexec to set up or remove
// one of the two rules:
//   "helper"   only the Super Launchbox administrator helper runs without a password (recommended);
//   "account"  every command of the user's account runs as administrator without a password.
//
// State comes from the tool's world-readable status files (/var/lib/superlaunchbox/
// sudoers-<kind>-<uid>.json); whether sudo itself lets the user run without a password (also for
// rules made outside Super Launchbox) is ToolProbe's `sudo -n -l` check (sudoNoPasswd), which the
// page asks for again after every change. The constructor does no I/O: refresh()
// reads the status files, the page calls it when it opens.
//
// setUp(kind) / remove(kind) start `pkexec <slb-sudoers> install-<kind>|remove-<kind>` (one at a
// time; false when busy, the kind is unknown or the tool is missing) and end with finished(kind,
// action, ok, code, text): code "" on success, else one of cancelled, not-authorized, no-pkexec,
// no-tool, invoker, no-includedir, no-visudo, invalid, foreign, no-sudo, unsafe-helper,
// not-recognised, restored, sudo-broken, no-polkit, polkit-unsafe, failed; text is the translated
// sentence for the page, in plain words (never a command line, nor the words "visudo" or
// "polkit"), with the tool's own line as detail where that helps. The rule texts (ruleText,
// ruleLine, ruleFile) come from slb_sudoers.
//
// Rules made outside Super Launchbox: findOutsideRules() runs `pkexec <slb-sudoers-find>
// find-outside-rules`, the one request polkit allows without a password (it only reads; a program
// of its own that takes nothing else; not run unless the installed policy names it), and keeps
// what it reports in outsideRules / outsideState; removeOutsideRule(covers, name) removes one
// recognised file (a password; the tool keeps a copy in backupDir) and ends with finished("outside",
// "remove", …), then looks again.
//
// The polkit stop rule: stopRule says whether it is in place (the tool's status file, which
// install.sh writes too; else the file itself when the user may look into polkit's rules folder;
// else what the last find saw); setStopRule(on) runs `pkexec <slb-sudoers> install-stop-rule |
// remove-stop-rule` and ends with finished("stop-rule", "install" | "remove", …).
//
// Passwordless starts: helperMode is the user's choice the root-owned mode file records
// ("approved", also when the file is missing, or "any"), approvals the programs the passwordless
// helper may start (the root-owned list, read as the user). setMode(mode) runs `pkexec <slb-sudoers>
// mode-<mode>` (a password, like every change of what may run); removeApproval(id | "all") runs
// `sudo -n -- <slb-root-helper-nopasswd> --unapprove <id | all>`, without a password, because it
// only takes rights away. Both end with finished(): kind "mode" (action "approved" | "any") or
// "approval" (action "remove" | "remove-all").
//
// Test builds (SLB_TESTING): the tool is $SLB_TEST_LIBEXEC/slb-sudoers (a link to
// slb-sudoers-test; slb-sudoers-find likewise to slb-sudoers-find-test), the passwordless helper $SLB_TEST_LIBEXEC/slb-root-helper-nopasswd, the
// status directory lies below $SLB_TEST_SUDOERS_ROOT and its files belong to the test user, and
// the polkit policy is not required for toolInstalled; findOutsideRules reads the policy named by
// $SLB_TEST_SUDOERS_POLICY_FILE (else the build tree's, $SLB_BUILD_DIR/data/…), polkit's rules
// folder lies below $SLB_TEST_SUDOERS_ROOT too; pkexec and sudo are the stubs found first on PATH
// (TestGuard::checkProgram).

#pragma once

#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QVariantMap>

#include <memory>

#include "launchplan.h"

namespace SLB
{
class SudoersSetup : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    /// STATE: slb-sudoers and its polkit policy are installed (re-read by refresh()).
    Q_PROPERTY(bool toolInstalled READ toolInstalled NOTIFY changed)
    /// STATE: a setUp() or remove() is running (the password dialog may be open).
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    /// STATE: the request word while busy ("install-helper" …), else "".
    Q_PROPERTY(QString busyRequest READ busyRequest NOTIFY changed)
    /// STATE: {setUp, file, rule, installedMs} of the helper rule as the tool recorded it.
    Q_PROPERTY(QVariantMap helperRule READ helperRule NOTIFY changed)
    /// STATE: the same for the account-wide rule.
    Q_PROPERTY(QVariantMap accountRule READ accountRule NOTIFY changed)
    /// STATE: the user is in a group that usually may use sudo (wheel, sudo, admin), so asking sudo
    /// what it allows (`sudo -n -l`) does not log a "not in sudoers" incident.
    Q_PROPERTY(bool likelySudoUser READ likelySudoUser NOTIFY changed)
    /// STATE: "approved" (only approved programs start without a password; also when nothing was
    /// chosen) or "any".
    Q_PROPERTY(QString helperMode READ helperMode NOTIFY changed)
    /// STATE: the approved programs [{id, key, name, file, program, commandLine, approvedMs, gui, terminal}],
    /// newest first.
    Q_PROPERTY(QVariantList approvals READ approvals NOTIFY changed)
    /// STATE: the polkit stop rule {installed, known, file, installedMs}: known false while nothing
    /// tells (no status file, the rules folder not searchable, no find yet); shown as not installed.
    Q_PROPERTY(QVariantMap stopRule READ stopRule NOTIFY changed)
    /// STATE: the stop rule can work for this user: the name matches ^[a-z_][a-z0-9_]{0,31}$.
    Q_PROPERTY(bool stopRuleApplies READ stopRuleApplies NOTIFY changed)
    /// STATE: what the last find reported: [{file, name, covers, removable, reason, ours, otherAccess}]
    /// (file: the full path, "" when it could not be shown; covers "all" | "main-helper" | "helper";
    /// reason "" when removable, else "shape" | "group" | "main-file" | "file"; ours: a rule file of
    /// Super Launchbox whose status file is gone, removed with remove(); otherAccess "yes" | "no" |
    /// "unknown": whether another rule still lets the account use sudo).
    Q_PROPERTY(QVariantList outsideRules READ outsideRules NOTIFY changed)
    /// STATE: "" (not looked yet) | "looking" | "done" | "failed" | "refused" (the find was not
    /// allowed: no automatic look again until findOutsideRules(true)).
    Q_PROPERTY(QString outsideState READ outsideState NOTIFY changed)
    /// STATE: where the tool keeps copies of removed rule files (for the page's texts).
    Q_PROPERTY(QString backupDir READ backupDir CONSTANT)

public:
    explicit SudoersSetup(QObject *parent = nullptr);
    ~SudoersSetup() override;

    bool toolInstalled() const;
    bool busy() const;
    QString busyRequest() const;
    QVariantMap helperRule() const;
    QVariantMap accountRule() const;
    bool likelySudoUser() const;
    QString helperMode() const;
    QVariantList approvals() const;
    QVariantMap stopRule() const;
    bool stopRuleApplies() const;
    QVariantList outsideRules() const;
    QString outsideState() const;
    QString backupDir() const;

    Q_INVOKABLE void refresh(); // re-reads the status files and the tool check; emits changed
    Q_INVOKABLE QString ruleFile(const QString &kind) const; // /etc/sudoers.d/90-superlaunchbox-<kind>-<uid>; "" for an unknown kind
    Q_INVOKABLE QString ruleText(const QString &kind) const; // the whole file the tool writes
    Q_INVOKABLE QString ruleLine(const QString &kind) const; // just the rule ("#<uid> ALL=…")
    Q_INVOKABLE bool setUp(const QString &kind);
    Q_INVOKABLE bool remove(const QString &kind);
    /// "approved" | "any": pkexec slb-sudoers mode-<mode>; false when busy or the mode is unknown.
    Q_INVOKABLE bool setMode(const QString &mode);
    /// One approval (its id) or "all": sudo -n slb-root-helper-nopasswd --unapprove; false when busy.
    Q_INVOKABLE bool removeApproval(const QString &id);
    /// The approvals of one item key (the same maps as `approvals`).
    Q_INVOKABLE QVariantList approvalsFor(const QString &key) const;
    /// Looks for passwordless rules for this user (pkexec slb-sudoers-find find-outside-rules, no
    /// password), in a process of its own (not `busy`). `asked`: the user asked (Check Again), the
    /// only way past "refused". False, without looking, while one runs, without the tool or pkexec,
    /// with `asked` false in state "refused", and when the installed policy lacks the find action
    /// (outsideState "failed": pkexec would ask for the administrator password).
    Q_INVOKABLE bool findOutsideRules(bool asked);
    /// covers "all" | "main-helper" | "helper", name a file name from outsideRules:
    /// pkexec slb-sudoers remove-outside-<account | main-helper | helper>-rule <name>; false when
    /// busy or either is not valid. finished("outside", "remove", …), then a new find.
    Q_INVOKABLE bool removeOutsideRule(const QString &covers, const QString &name);
    /// pkexec slb-sudoers install-stop-rule | remove-stop-rule; finished("stop-rule", "install" | "remove", …).
    Q_INVOKABLE bool setStopRule(bool on);

    /// For the Launcher's one dialog for a first passwordless start: true when a passwordless
    /// start of `key` would be refused because it is not approved yet — the mode is "approved" and
    /// the root-owned list holds no approval for the key. Reads the two files directly (no process).
    static bool passwordlessApprovalNeeded(const QString &key);

    /// What the passwordless helper would answer for this start, found out without
    /// starting anything. Reads the mode file and the root-owned list of approved programs (readable
    /// by the user through its group or an ACL entry) and compares an approval record made as the
    /// helper makes it (slbhelper::describeItem: real paths of the program, the item file and the
    /// working folder, the item file's SHA-256 and its shebang interpreter, argv, the variables as
    /// the program gets them, the window and terminal flags, the limits) with the same rules
    /// (slbsudoers::matchApprovals). Whether every file is protected is left to the helper: a start
    /// predicted as approved can still be refused, and the refusal then opens the approval.
    struct PasswordlessCheck {
        enum class State {
            Approved, // an approval matches: start without asking
            NotApproved, // S44: nothing approved for this item
            Changed, // S45: approved, but something changed since (`detail` says what)
            AnyProgram, // the user chose "Any program": nothing to approve
            Unknown, // the list cannot be read by the user (or the item file is too large to hash
                     // here): start as before and let the helper decide
        };
        State state = State::Unknown;
        QString code; // "S44" | "S45" for NotApproved / Changed
        QString detail; // the helper's CHECK detail for that code: its arguments joined by '\n'
    };
    /// `hashLimit`: item files larger than this are not hashed (Unknown), so a call on the GUI
    /// thread stays short; the helper itself hashes up to 2 GiB. Thread-safe (reads files only).
    static PasswordlessCheck checkPasswordless(const RootItemSpec &item, bool terminal, qint64 hashLimit);

    /// The page text of a result (finished's text). kind "helper" | "account" with action "install" |
    /// "remove"; kind "mode" with action "approved" | "any"; kind "approval" with "remove" | "remove-all";
    /// kind "outside" with "remove"; kind "stop-rule" with "install" | "remove".
    /// `mode`: the choice in place (helperMode), for the text of a successful helper set-up.
    static QString resultText(const QString &kind, const QString &action, const QString &code, const QString &detail, const QString &mode = {});
    /// pkexec / tool exit code → finished's code ("" for 0).
    static QString codeForExit(int exitCode);

Q_SIGNALS:
    void changed();
    void finished(const QString &kind, const QString &action, bool ok, const QString &code, const QString &text);

private:
    bool start(const QString &kind, const QString &action);
    bool startWord(const QString &kind, const QString &action, const QStringList &words);
    bool run(const QString &program, const QStringList &arguments, const QString &kind, const QString &action, const QString &busyRequest,
             const QString &detailPrefix);
    struct Private;
    std::unique_ptr<Private> d;
};
}
