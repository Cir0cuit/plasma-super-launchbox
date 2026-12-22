// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_sudoerssetup: SudoersSetup end to end with stand-ins only. pkexec is the harness stub in
// script mode (it records the call, then runs the tool with PKEXEC_UID set like the real pkexec
// would), the tool is slb-sudoers-test through the test libexec link, and every location of the
// tool lies below $SLB_TEST_SUDOERS_ROOT in the test home, with a visudo stub.
// Covered: the rule texts the page shows, refresh() from the status files (and a status file of
// another uid or kind is ignored), setUp/remove with finished(), busy while running and a second
// request refused, pkexec's "dismissed" (126) and "not authorised" (127), a tool refusal mapped to
// its code (no include directory, a helper others could change), a missing tool, and the code /
// text table. The passwordless helper: the rule names the passwordless copy of the helper;
// helperMode from the mode file ("approved" when missing), setMode through pkexec and the tool, the
// approvals read from their file (newest first, per key), removeApproval through the sudo stub and
// the passwordless test helper (one, all, sudo refusing, a bad id), and the texts of both.
// checkPasswordless: not approved, approved (a new activation token does not count), changed (each
// field named), the content changed, too large to hash here, a damaged or unsafe list, a list the
// user cannot read, and "Any program". Rules made outside Super Launchbox: findOutsideRules through
// the pkexec stub and slb-sudoers-find (the list parsed, "looking" → "done", never busy), a failing
// tool, output that is not exactly one JSON object, an entry with an unknown value, pkexec's 126 /
// 127 → "refused" (no automatic look again, an asked one runs), a policy without the find action or
// whose find action names slb-sudoers (no pkexec at all); removeOutsideRule for each kind (the file
// moved to the backup folder, finished("outside", "remove"), then a new find; a bad name or kind
// refused before pkexec); setStopRule both ways and stopRule from the folder, from the status file
// alone, and from a find; stopRuleApplies; and the texts of the new results, none of which names a
// command, visudo or polkit.

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTest>

#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fixtures.h"
#include "slbglobal.h"
#include "stubtools.h"
#include "approvals.h"
#include "sudoers.h"
#include "sudoerssetup.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
QString uidText()
{
    return QString::number(::getuid());
}

struct Finished {
    QString kind, action, code, text;
    bool ok = false;
};

Finished waitFinished(SudoersSetup &setup, QSignalSpy &spy)
{
    if (spy.isEmpty()) {
        spy.wait(10000);
    }
    Finished f;
    if (spy.isEmpty()) {
        return f;
    }
    const QList<QVariant> args = spy.takeFirst();
    f.kind = args.at(0).toString();
    f.action = args.at(1).toString();
    f.ok = args.at(2).toBool();
    f.code = args.at(3).toString();
    f.text = args.at(4).toString();
    Q_UNUSED(setup);
    return f;
}
}

class TestSudoersSetup : public QObject
{
    Q_OBJECT

    std::unique_ptr<TempTree> m_tree;
    QString m_root;

    void writeMainFile(const QByteArray &text)
    {
        m_tree->write(u"root/etc/sudoers"_s, text, 0640); // rewritten by the tests
    }

private Q_SLOTS:
    void initTestCase()
    {
        // the status files the tests make stand in for root's, which readProtectedFile refuses when
        // group-writable: never so, whatever the session's umask (0002 with private user groups)
        ::umask(022);
    }

    void init()
    {
        m_tree = std::make_unique<TempTree>();
        m_root = m_tree->mkdir(u"root"_s);
        m_tree->mkdir(u"root/var/lib"_s);
        writeMainFile("@includedir /etc/sudoers.d\n");
        m_tree->write(u"root/usr/sbin/visudo"_s, "#!/bin/sh\nexit 0\n", 0755);
        m_tree->write(u"root"_s + kHelperNoPasswdPath, "#!/bin/sh\nexit 0\n", 0755); // the helper the rule names
        m_tree->mkdir(u"root/etc/polkit-1"_s);
        m_tree->mkdir(u"root"_s + QString::fromLatin1(slbsudoers::kPolkitRulesDir));
        qputenv("SLB_TEST_SUDOERS_ROOT", QFile::encodeName(m_root));
        // the real pkexec sets PKEXEC_UID for the program it starts
        const QString script = writeStubScript(u"pkexec-as-root"_s, "#!/bin/sh\nPKEXEC_UID=$(id -u)\nexport PKEXEC_UID\nexec \"$@\"\n");
        setStubMode(u"pkexec"_s, u"script:"_s + script);
        resetStubLog();
    }

    void cleanup()
    {
        setStubMode(u"pkexec"_s, {});
        setStubMode(u"sudo"_s, {});
        qunsetenv("SLB_TEST_SUDOERS_ROOT");
        qunsetenv("SLB_TEST_SUDOERS_POLICY_FILE");
        m_tree.reset();
    }

    void texts()
    {
        SudoersSetup setup;
        const QString uid = uidText();
        QCOMPARE(setup.ruleFile(u"helper"_s), u"/etc/sudoers.d/90-superlaunchbox-helper-"_s + uid);
        QCOMPARE(setup.ruleFile(u"account"_s), u"/etc/sudoers.d/90-superlaunchbox-account-"_s + uid);
        // the installed helper path, also in a test build (the rule names what sudo will run)
        QCOMPARE(setup.ruleLine(u"helper"_s), u"#"_s + uid + u" ALL=(root) NOPASSWD: "_s + kHelperNoPasswdPath);
        QVERIFY(kHelperNoPasswdPath != kHelperPath); // sudo without a password never reaches the helper itself
        QCOMPARE(setup.ruleLine(u"account"_s), u"#"_s + uid + u" ALL=(ALL:ALL) NOPASSWD: ALL"_s);
        QVERIFY(setup.ruleText(u"helper"_s).endsWith(setup.ruleLine(u"helper"_s) + u"\n"_s));
        QVERIFY(setup.ruleText(u"helper"_s).contains(u"# superlaunchbox-sudoers-marker: helper "_s + uid));
        for (const QString &bad : {u""_s, u"Helper"_s, u"root"_s}) {
            QVERIFY(setup.ruleFile(bad).isEmpty());
            QVERIFY(setup.ruleText(bad).isEmpty());
            QVERIFY(setup.ruleLine(bad).isEmpty());
            QVERIFY(!setup.setUp(bad));
        }
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
    }

    void statusFiles()
    {
        SudoersSetup setup;
        QSignalSpy changed(&setup, &SudoersSetup::changed);
        setup.refresh();
        QCOMPARE(changed.size(), 1);
        QVERIFY(setup.toolInstalled()); // the test libexec link to slb-sudoers-test
        QCOMPARE(setup.helperRule().value(u"setUp"_s).toBool(), false);
        QCOMPARE(setup.accountRule().value(u"setUp"_s).toBool(), false);
        const QString uid = uidText();
        m_tree->write(u"root/var/lib/superlaunchbox/sudoers-account-"_s + uid + u".json"_s,
                      QByteArray::fromStdString(slbsudoers::statusJson(slbsudoers::Kind::Account, unsigned(::getuid()), "/etc/sudoers.d/x", "rule", 1700000000)));
        // another uid, and a file whose kind does not match its name, are ignored
        m_tree->write(u"root/var/lib/superlaunchbox/sudoers-helper-"_s + uid + u".json"_s,
                      QByteArray::fromStdString(slbsudoers::statusJson(slbsudoers::Kind::Account, unsigned(::getuid()), "/etc/sudoers.d/y", "rule", 1)));
        m_tree->write(u"root/var/lib/superlaunchbox/sudoers-account-"_s + QString::number(::getuid() + 1) + u".json"_s, "{}");
        setup.refresh();
        QCOMPARE(setup.accountRule().value(u"setUp"_s).toBool(), true);
        QCOMPARE(setup.accountRule().value(u"file"_s).toString(), u"/etc/sudoers.d/x"_s);
        QCOMPARE(setup.accountRule().value(u"installedMs"_s).toDouble(), 1700000000000.0);
        QCOMPARE(setup.helperRule().value(u"setUp"_s).toBool(), false);
        m_tree->write(u"root/var/lib/superlaunchbox/sudoers-helper-"_s + uid + u".json"_s, "not json");
        setup.refresh();
        QCOMPARE(setup.helperRule().value(u"setUp"_s).toBool(), false);
    }

    void setUpAndRemove()
    {
        SudoersSetup setup;
        setup.refresh();
        QSignalSpy finished(&setup, &SudoersSetup::finished);
        QVERIFY(setup.setUp(u"helper"_s));
        QVERIFY(setup.busy());
        QCOMPARE(setup.busyRequest(), u"install-helper"_s);
        QVERIFY(!setup.setUp(u"account"_s)); // one at a time
        QVERIFY(!setup.remove(u"helper"_s));
        Finished f = waitFinished(setup, finished);
        QVERIFY2(f.ok, qPrintable(f.code + u" "_s + f.text));
        QCOMPARE(f.kind, u"helper"_s);
        QCOMPARE(f.action, u"install"_s);
        QVERIFY(f.code.isEmpty());
        QCOMPARE(f.text, SudoersSetup::resultText(u"helper"_s, u"install"_s, {}, {}, u"approved"_s));
        // only programs set to that method, each after its approval (not every "Run as administrator")
        QVERIFY(f.text.contains(u"Programs set to \"sudo without a password\""_s));
        QVERIFY(f.text.contains(u"approved it once"_s));
        QVERIFY(!SudoersSetup::resultText(u"helper"_s, u"install"_s, {}, {}, u"any"_s).contains(u"approved"_s));
        QVERIFY(!setup.busy());
        QVERIFY(setup.busyRequest().isEmpty());
        // finished comes after the status files were read again
        QCOMPARE(setup.helperRule().value(u"setUp"_s).toBool(), true);
        QCOMPARE(setup.helperRule().value(u"file"_s).toString(), setup.ruleFile(u"helper"_s));
        QCOMPARE(setup.helperRule().value(u"rule"_s).toString(), setup.ruleLine(u"helper"_s));
        QVERIFY(QFileInfo::exists(m_root + setup.ruleFile(u"helper"_s)));
        // pkexec got the tool and exactly one request word
        const QList<StubCall> calls = stubCalls(u"pkexec"_s);
        QCOMPARE(calls.size(), 1);
        QCOMPARE(calls.at(0).argv, (QStringList{qEnvironmentVariable("SLB_TEST_LIBEXEC") + u"/slb-sudoers"_s, u"install-helper"_s}));

        QVERIFY(setup.remove(u"helper"_s));
        f = waitFinished(setup, finished);
        QVERIFY2(f.ok, qPrintable(f.text));
        QCOMPARE(f.action, u"remove"_s);
        QCOMPARE(setup.helperRule().value(u"setUp"_s).toBool(), false);
        QVERIFY(!QFileInfo::exists(m_root + setup.ruleFile(u"helper"_s)));
    }

    void failures()
    {
        SudoersSetup setup;
        setup.refresh();
        QSignalSpy finished(&setup, &SudoersSetup::finished);
        // the password dialog was dismissed
        setStubMode(u"pkexec"_s, u"exit:126"_s);
        QVERIFY(setup.setUp(u"account"_s));
        Finished f = waitFinished(setup, finished);
        QVERIFY(!f.ok);
        QCOMPARE(f.code, u"cancelled"_s);
        QVERIFY(f.text.contains(u"Nothing was changed"_s));
        // not authorised
        setStubMode(u"pkexec"_s, u"exit:127"_s);
        QVERIFY(setup.setUp(u"account"_s));
        f = waitFinished(setup, finished);
        QCOMPARE(f.code, u"not-authorized"_s);
        QCOMPARE(setup.accountRule().value(u"setUp"_s).toBool(), false);
        // the tool refuses: sudo does not read /etc/sudoers.d
        const QString script = writeStubScript(u"pkexec-as-root"_s, "#!/bin/sh\nPKEXEC_UID=$(id -u)\nexport PKEXEC_UID\nexec \"$@\"\n");
        setStubMode(u"pkexec"_s, u"script:"_s + script);
        writeMainFile("#@includedir /etc/sudoers.d\n");
        QVERIFY(setup.setUp(u"account"_s));
        f = waitFinished(setup, finished);
        QCOMPARE(f.code, u"no-includedir"_s);
        QCOMPARE(f.text, SudoersSetup::resultText(u"account"_s, u"install"_s, u"no-includedir"_s, {}));
        QVERIFY(!QFileInfo::exists(m_root + setup.ruleFile(u"account"_s)));
        // a foreign file: the tool's own line is the detail
        writeMainFile("@includedir /etc/sudoers.d\n");
        m_tree->mkdir(u"root/etc/sudoers.d"_s, 0750);
        m_tree->write(u"root"_s + setup.ruleFile(u"account"_s), "bob ALL=(ALL) ALL\n", 0440);
        QVERIFY(setup.setUp(u"account"_s));
        f = waitFinished(setup, finished);
        QCOMPARE(f.code, u"foreign"_s);
        QVERIFY2(f.text.contains(u"Details: "_s + setup.ruleFile(u"account"_s)), qPrintable(f.text));
        // a helper others could change is never handed out without a password
        QVERIFY(::chmod(QFile::encodeName(m_root + kHelperNoPasswdPath).constData(), 0757) == 0);
        QVERIFY(setup.setUp(u"helper"_s));
        f = waitFinished(setup, finished);
        QCOMPARE(f.code, u"unsafe-helper"_s);
        QVERIFY2(f.text.contains(u"Details: "_s), qPrintable(f.text));
        QVERIFY(!QFileInfo::exists(m_root + setup.ruleFile(u"helper"_s)));
        QCOMPARE(setup.helperRule().value(u"setUp"_s).toBool(), false);
    }

    // ---- the mode and the approvals ----

    void modes()
    {
        SudoersSetup setup;
        setup.refresh();
        QCOMPARE(setup.helperMode(), u"approved"_s); // nothing chosen yet
        QSignalSpy finished(&setup, &SudoersSetup::finished);
        QVERIFY(!setup.setMode(u"all"_s));
        QVERIFY(!setup.setMode(QString()));
        QVERIFY(setup.setMode(u"any"_s));
        QVERIFY(setup.busy());
        QCOMPARE(setup.busyRequest(), u"mode-any"_s);
        QVERIFY(!setup.setMode(u"approved"_s)); // one at a time
        Finished f = waitFinished(setup, finished);
        QVERIFY2(f.ok, qPrintable(f.code + u" "_s + f.text));
        QCOMPARE(f.kind, u"mode"_s);
        QCOMPARE(f.action, u"any"_s);
        QCOMPARE(setup.helperMode(), u"any"_s); // read again before finished
        QCOMPARE(f.text, SudoersSetup::resultText(u"mode"_s, u"any"_s, {}, {}));
        QCOMPARE(stubCalls(u"pkexec"_s).last().argv, (QStringList{qEnvironmentVariable("SLB_TEST_LIBEXEC") + u"/slb-sudoers"_s, u"mode-any"_s}));
        QVERIFY(setup.setMode(u"approved"_s));
        f = waitFinished(setup, finished);
        QVERIFY(f.ok);
        QCOMPARE(setup.helperMode(), u"approved"_s);
        // the password dialog dismissed: nothing changes
        setStubMode(u"pkexec"_s, u"exit:126"_s);
        QVERIFY(setup.setMode(u"any"_s));
        f = waitFinished(setup, finished);
        QCOMPARE(f.code, u"cancelled"_s);
        QCOMPARE(setup.helperMode(), u"approved"_s);
        // a mode file others may change counts as "approved"
        m_tree->write(u"root/var/lib/superlaunchbox/sudo-mode-"_s + uidText(), "any\n", 0666);
        setup.refresh();
        QCOMPARE(setup.helperMode(), u"approved"_s);
        QVERIFY(SudoersSetup::resultText(u"mode"_s, u"any"_s, {}, {}) != SudoersSetup::resultText(u"mode"_s, u"approved"_s, {}, {}));
    }

    void approvals()
    {
        slbsudoers::Approval older;
        older.id = "0123456789abcdef";
        older.approvedSec = 1700000000;
        older.key = "/home/u/backup.sh";
        older.name = "Backup";
        older.argv = {"/bin/sh", "/opt/copy/backup.sh", "--all files"};
        older.itemArgIndex = 1;
        older.program = "/usr/bin/bash";
        older.file = "/opt/copy/backup.sh";
        older.sha256 = std::string(64, 'a');
        older.cwd = "/";
        older.gui = true;
        slbsudoers::Approval newer = older;
        newer.id = "fedcba9876543210";
        newer.approvedSec = 1700000500;
        newer.key = "/usr/bin/fwupdmgr";
        newer.name = "Firmware";
        newer.argv = {"/usr/bin/fwupdmgr", "refresh"};
        newer.itemArgIndex = 0;
        newer.file = newer.program = "/usr/bin/fwupdmgr";
        newer.gui = false;
        newer.terminal = true;
        const QString rel = u"root/var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::approvalsFileName(unsigned(::getuid())));
        m_tree->write(rel, QByteArray::fromStdString(slbsudoers::approvalsText({older, newer})), 0644);
        SudoersSetup setup;
        setup.refresh();
        const QVariantList list = setup.approvals();
        QCOMPARE(list.size(), 2);
        const QVariantMap first = list.at(0).toMap();
        QCOMPARE(first.value(u"id"_s).toString(), u"fedcba9876543210"_s); // newest first
        QCOMPARE(first.value(u"name"_s).toString(), u"Firmware"_s);
        QCOMPARE(first.value(u"commandLine"_s).toString(), u"/usr/bin/fwupdmgr refresh"_s);
        QCOMPARE(first.value(u"terminal"_s).toBool(), true);
        QCOMPARE(first.value(u"approvedMs"_s).toDouble(), 1700000500000.0);
        const QVariantMap second = list.at(1).toMap();
        QCOMPARE(second.value(u"commandLine"_s).toString(), u"/bin/sh /opt/copy/backup.sh '--all files'"_s);
        QCOMPARE(second.value(u"gui"_s).toBool(), true);
        QCOMPARE(setup.approvalsFor(u"/home/u/backup.sh"_s).size(), 1);
        QVERIFY(setup.approvalsFor(u"/home/u/other.sh"_s).isEmpty());

        // removal: sudo -n starts the passwordless helper (the stub runs the test helper, like a
        // NOPASSWD rule would), no password
        const QString sudoScript = writeStubScript(u"sudo-nopasswd-runs"_s, R"SH(#!/bin/sh
[ "$1" = "-n" ] && [ "$2" = "--" ] || exit 64
shift 2
SUDO_UID=$(id -u)
export SUDO_UID
exec "$@"
)SH");
        setStubMode(u"sudo"_s, u"script:"_s + sudoScript);
        QSignalSpy finished(&setup, &SudoersSetup::finished);
        QVERIFY(!setup.removeApproval(u"nonsense"_s));
        QVERIFY(!setup.removeApproval(u"0123456789ABCDEF"_s));
        QVERIFY(setup.removeApproval(u"0123456789abcdef"_s));
        QCOMPARE(setup.busyRequest(), u"unapprove"_s);
        Finished f = waitFinished(setup, finished);
        QVERIFY2(f.ok, qPrintable(f.code + u" "_s + f.text));
        QCOMPARE(f.kind, u"approval"_s);
        QCOMPARE(f.action, u"remove"_s);
        QCOMPARE(setup.approvals().size(), 1);
        QCOMPARE(setup.approvals().at(0).toMap().value(u"id"_s).toString(), u"fedcba9876543210"_s);
        const QList<StubCall> calls = stubCalls(u"sudo"_s);
        QCOMPARE(calls.last().argv, (QStringList{u"-n"_s, u"--"_s, qEnvironmentVariable("SLB_TEST_LIBEXEC") + u"/slb-root-helper-nopasswd"_s, u"--unapprove"_s,
                                                 u"0123456789abcdef"_s}));
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty()); // never a password for taking rights away
        // all of them
        QVERIFY(setup.removeApproval(u"all"_s));
        f = waitFinished(setup, finished);
        QVERIFY(f.ok);
        QCOMPARE(f.action, u"remove-all"_s);
        QVERIFY(setup.approvals().isEmpty());
        // sudo refuses (no rule): nothing removed, said so
        m_tree->write(rel, QByteArray::fromStdString(slbsudoers::approvalsText({older})), 0644);
        setup.refresh();
        setStubMode(u"sudo"_s, u"exit:1"_s);
        QVERIFY(setup.removeApproval(u"all"_s));
        f = waitFinished(setup, finished);
        QVERIFY(!f.ok);
        QCOMPARE(f.code, u"not-allowed"_s);
        QVERIFY(f.text.contains(u"nothing was removed"_s));
        QCOMPARE(setup.approvals().size(), 1);
        QCOMPARE(SudoersSetup::resultText(u"approval"_s, u"remove"_s, u"no-sudo"_s, {}), u"sudo is not installed, so nothing was removed."_s);
    }

    void checkPasswordless()
    {
        // what the passwordless helper would answer, found out without starting
        // anything: the record made as the helper makes it, compared with the list by the same rules
        using State = SudoersSetup::PasswordlessCheck::State;
        const QByteArray body = "#!/bin/sh\necho backed-up\n";
        const QString script = m_tree->write(u"opt/backup.sh"_s, body, 0755);
        const QString real = QFileInfo(script).canonicalFilePath();
        RootItemSpec item;
        item.argv = {script, u"--all"_s};
        item.itemArgIndex = 0;
        item.cwd = u"/"_s;
        item.env = {u"FOO=1"_s, u"XDG_ACTIVATION_TOKEN=abc"_s};
        item.nice = 5;
        const QString rel = u"root/var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::approvalsFileName(unsigned(::getuid())));
        constexpr qint64 kAll = 2LL * 1024 * 1024 * 1024;

        // nothing approved (no list at all): new, with the helper's arguments
        SudoersSetup::PasswordlessCheck c = SudoersSetup::checkPasswordless(item, false, kAll);
        QCOMPARE(int(c.state), int(State::NotApproved));
        QCOMPARE(c.code, u"S44"_s);
        QCOMPARE(c.detail, script);

        // the approval the helper would record for exactly this start
        slbsudoers::Approval a;
        a.id = "0123456789abcdef";
        a.approvedSec = 1700000000;
        a.key = script.toStdString();
        a.name = "Backup";
        a.argv = {script.toStdString(), "--all"};
        a.itemArgIndex = 0;
        a.program = a.file = real.toStdString();
        a.sha256 = QCryptographicHash::hash(body, QCryptographicHash::Sha256).toHex().toStdString();
        a.runners = {QFileInfo(u"/bin/sh"_s).canonicalFilePath().toStdString()};
        a.cwd = "/";
        a.env = slbsudoers::approvalEnv({"FOO=1"}, false);
        a.limits = {"nice=5"};
        m_tree->write(rel, QByteArray::fromStdString(slbsudoers::approvalsText({a})), 0640);
        c = SudoersSetup::checkPasswordless(item, false, kAll);
        QCOMPARE(int(c.state), int(State::Approved));
        QVERIFY(c.code.isEmpty());
        // a new activation token every start does not count
        item.env = {u"FOO=1"_s, u"XDG_ACTIVATION_TOKEN=other"_s};
        QCOMPARE(int(SudoersSetup::checkPasswordless(item, false, kAll).state), int(State::Approved));

        // changed: arguments, a variable, the terminal flag, the limits — each named
        RootItemSpec changed = item;
        changed.argv = {script, u"--some"_s};
        c = SudoersSetup::checkPasswordless(changed, false, kAll);
        QCOMPARE(int(c.state), int(State::Changed));
        QCOMPARE(c.code, u"S45"_s);
        QCOMPARE(c.detail, script + u"\narguments"_s);
        changed = item;
        changed.env = {u"FOO=2"_s};
        c = SudoersSetup::checkPasswordless(changed, false, kAll);
        QCOMPARE(c.detail, script + u"\nenvironment\nFOO"_s);
        c = SudoersSetup::checkPasswordless(item, true, kAll);
        QCOMPARE(c.detail, script + u"\nterminal"_s);
        changed = item;
        changed.nice.reset();
        QCOMPARE(SudoersSetup::checkPasswordless(changed, false, kAll).detail, script + u"\nlimits"_s);

        // the content changed since: S45 "content"
        m_tree->write(u"opt/backup.sh"_s, body + "echo more\n", 0755);
        c = SudoersSetup::checkPasswordless(item, false, kAll);
        QCOMPARE(int(c.state), int(State::Changed));
        QCOMPARE(c.detail, script + u"\ncontent"_s);
        // too large to hash here (the GUI thread's limit): left to the helper
        QCOMPARE(int(SudoersSetup::checkPasswordless(item, false, 8).state), int(State::Unknown));
        m_tree->write(u"opt/backup.sh"_s, body, 0755);

        // another item file: new, without hashing anything
        RootItemSpec other = item;
        other.argv = {QFileInfo(u"/bin/sh"_s).canonicalFilePath()};
        c = SudoersSetup::checkPasswordless(other, false, 8);
        QCOMPARE(int(c.state), int(State::NotApproved));

        // a list that does not parse, or that others may change, approves nothing (as the helper reads it)
        m_tree->write(rel, "superlaunchbox-sudo-approved 1\nentry nonsense\n", 0640);
        QCOMPARE(int(SudoersSetup::checkPasswordless(item, false, kAll).state), int(State::NotApproved));
        m_tree->write(rel, QByteArray::fromStdString(slbsudoers::approvalsText({a})), 0666);
        QVERIFY(QFile::setPermissions(m_tree->path(rel), QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup | QFileDevice::WriteGroup
                                                             | QFileDevice::ReadOther | QFileDevice::WriteOther));
        QCOMPARE(int(SudoersSetup::checkPasswordless(item, false, kAll).state), int(State::NotApproved));

        // a list this user may not read (root's, 0600 without ACLs): the helper decides
        m_tree->write(rel, QByteArray::fromStdString(slbsudoers::approvalsText({a})), 0640);
        QVERIFY(QFile::setPermissions(m_tree->path(rel), QFileDevice::WriteOwner));
        if (::getuid() != 0) {
            QCOMPARE(int(SudoersSetup::checkPasswordless(item, false, kAll).state), int(State::Unknown));
        }
        QVERIFY(QFile::setPermissions(m_tree->path(rel), QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup));
        QCOMPARE(int(SudoersSetup::checkPasswordless(item, false, kAll).state), int(State::Approved));

        // "Any program": nothing to approve
        m_tree->write(u"root/var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::modeFileName(unsigned(::getuid()))), "any\n", 0644);
        QCOMPARE(int(SudoersSetup::checkPasswordless(other, false, kAll).state), int(State::AnyProgram));
    }

    void toolMissing()
    {
        // a libexec directory without slb-sudoers
        const QString empty = m_tree->mkdir(u"libexec-empty"_s);
        const QByteArray saved = qgetenv("SLB_TEST_LIBEXEC");
        qputenv("SLB_TEST_LIBEXEC", QFile::encodeName(empty));
        SudoersSetup setup;
        setup.refresh();
        QVERIFY(!setup.toolInstalled());
        QSignalSpy finished(&setup, &SudoersSetup::finished);
        QVERIFY(!setup.setUp(u"helper"_s));
        QCOMPARE(finished.size(), 1);
        QCOMPARE(finished.at(0).at(3).toString(), u"no-tool"_s);
        QVERIFY(!setup.busy());
        qputenv("SLB_TEST_LIBEXEC", saved);
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
    }

    void codes()
    {
        QCOMPARE(SudoersSetup::codeForExit(0), QString());
        QCOMPARE(SudoersSetup::codeForExit(126), u"cancelled"_s);
        QCOMPARE(SudoersSetup::codeForExit(127), u"not-authorized"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitInvoker), u"invoker"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitNoIncludeDir), u"no-includedir"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitNoVisudo), u"no-visudo"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitInvalid), u"invalid"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitForeign), u"foreign"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitNoSudoers), u"no-sudo"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitUnsafeHelper), u"unsafe-helper"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitFailed), u"failed"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitUsage), u"failed"_s);
        QCOMPARE(SudoersSetup::codeForExit(255), u"failed"_s);
        // every result has its own plain sentence; nothing names sudoers syntax or exit codes
        QStringList texts;
        for (const QString &code : {u"cancelled"_s, u"not-authorized"_s, u"no-pkexec"_s, u"no-tool"_s, u"invoker"_s, u"no-includedir"_s, u"no-visudo"_s,
                                    u"invalid"_s, u"foreign"_s, u"no-sudo"_s, u"unsafe-helper"_s, u"failed"_s}) {
            const QString text = SudoersSetup::resultText(u"helper"_s, u"install"_s, code, {});
            QVERIFY(!text.isEmpty());
            QVERIFY2(!texts.contains(text), qPrintable(code));
            QVERIFY(!text.contains(u"exit"_s));
            texts << text;
        }
        for (const QString &kind : {u"helper"_s, u"account"_s}) {
            for (const QString &action : {u"install"_s, u"remove"_s}) {
                const QString text = SudoersSetup::resultText(kind, action, {}, {});
                QVERIFY2(!texts.contains(text), qPrintable(kind + action));
                texts << text;
            }
        }
        QVERIFY(SudoersSetup::resultText(u"helper"_s, u"install"_s, u"invalid"_s, u"line 1: syntax error"_s).endsWith(u"Details: line 1: syntax error"_s));
        // no include directory: no pointer to doing it by hand any more
        QVERIFY(!SudoersSetup::resultText(u"helper"_s, u"install"_s, u"no-includedir"_s, {}).contains(u"by Hand"_s));
        QVERIFY(!SudoersSetup::resultText(u"helper"_s, u"install"_s, u"no-includedir"_s, {}).contains(u"visudo -f"_s));
        // a failure is never claimed to have changed nothing (a removal may have got half-way)
        QVERIFY(!SudoersSetup::resultText(u"helper"_s, u"remove"_s, u"failed"_s, {}).contains(u"Nothing was changed"_s));
        // a removal never says sudo "asks again" for Super Launchbox: it runs sudo -n, which never asks
        QVERIFY(!SudoersSetup::resultText(u"helper"_s, u"remove"_s, {}, {}).contains(u"asks"_s));
        // a removal never promises its effect outright: the other rule, or one made outside Super
        // Launchbox, may still let programs start without a password
        QVERIFY(SudoersSetup::resultText(u"helper"_s, u"remove"_s, {}, {}).endsWith(u"unless another rule still allows it."_s));
        QVERIFY(SudoersSetup::resultText(u"account"_s, u"remove"_s, {}, {}).endsWith(u"unless another rule still allows it."_s));
        QVERIFY(!SudoersSetup::resultText(u"helper"_s, u"install"_s, u"cancelled"_s, u"noise"_s).contains(u"noise"_s));
    }

    // ---- rules made outside Super Launchbox, the stop rule ----

    void newCodes()
    {
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitNotRecognised), u"not-recognised"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitRestored), u"restored"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitSudoBroken), u"sudo-broken"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitNoPolkit), u"no-polkit"_s);
        QCOMPARE(SudoersSetup::codeForExit(slbsudoers::kExitPolkitUnsafe), u"polkit-unsafe"_s);
        // nothing the page shows names a command line, visudo or polkit (prose that starts with
        // "sudo" is fine)
        const QRegularExpression forbidden(
            u"visudo|polkit|install\\.sh|\\bsudo -[A-Za-z]|\\bsudo (visudo|tee|cp|mv|rm|nano|vi|vim|sh|bash)\\b|^\\s*pkexec\\b|\\bdnf\\b|\\bapt\\b|pacman|\\./"_s,
            QRegularExpression::MultilineOption | QRegularExpression::CaseInsensitiveOption);
        QVERIFY(forbidden.match(u"sudo visudo -f /etc/sudoers.d/x"_s).hasMatch()); // the check itself works
        QVERIFY(forbidden.match(u"./install.sh --polkit-stop-rule"_s).hasMatch());
        QVERIFY(!forbidden.match(u"sudo asks for your password again."_s).hasMatch());
        QStringList seen;
        const QStringList codes = {u""_s, u"cancelled"_s, u"not-authorized"_s, u"no-pkexec"_s, u"no-tool"_s, u"invoker"_s, u"no-includedir"_s,
                                   u"no-visudo"_s, u"invalid"_s, u"foreign"_s, u"no-sudo"_s, u"unsafe-helper"_s, u"not-recognised"_s,
                                   u"restored"_s, u"sudo-broken"_s, u"no-polkit"_s, u"polkit-unsafe"_s, u"failed"_s};
        const QList<QStringList> kinds = {{u"helper"_s, u"install"_s}, {u"account"_s, u"remove"_s}, {u"outside"_s, u"remove"_s},
                                          {u"stop-rule"_s, u"install"_s}, {u"stop-rule"_s, u"remove"_s}};
        for (const QStringList &ka : kinds) {
            for (const QString &code : codes) {
                const QString text = SudoersSetup::resultText(ka.at(0), ka.at(1), code, {});
                QVERIFY2(!text.isEmpty(), qPrintable(ka.join(QLatin1Char(' ')) + u" "_s + code));
                QVERIFY2(!forbidden.match(text).hasMatch(), qPrintable(text));
            }
        }
        QCOMPARE(SudoersSetup::resultText(u"outside"_s, u"remove"_s, {}, {}),
                 u"Removed. A copy of the file is kept in /var/lib/superlaunchbox/removed-sudoers, which only the administrator can read."_s);
        QCOMPARE(SudoersSetup::resultText(u"stop-rule"_s, u"install"_s, {}, {}), u"Done."_s);
        QVERIFY(SudoersSetup::resultText(u"outside"_s, u"remove"_s, u"not-recognised"_s, {}).contains(u"left alone"_s));
        QVERIFY(SudoersSetup::resultText(u"outside"_s, u"remove"_s, u"restored"_s, {}).contains(u"put back"_s));
        // the tool's own line only as the details of the failures it explains
        QVERIFY(SudoersSetup::resultText(u"outside"_s, u"remove"_s, u"restored"_s, u"line 3"_s).endsWith(u"Details: line 3"_s));
        QVERIFY(SudoersSetup::resultText(u"outside"_s, u"remove"_s, u"sudo-broken"_s, u"line 3"_s).endsWith(u"Details: line 3"_s));
        QVERIFY(SudoersSetup::resultText(u"stop-rule"_s, u"install"_s, u"polkit-unsafe"_s, u"mode 0777"_s).endsWith(u"Details: mode 0777"_s));
        QVERIFY(!SudoersSetup::resultText(u"stop-rule"_s, u"install"_s, u"no-polkit"_s, u"noise"_s).contains(u"noise"_s));
        // a foreign stop rule file is not said to be in /etc/sudoers.d
        QVERIFY(!SudoersSetup::resultText(u"stop-rule"_s, u"install"_s, u"foreign"_s, {}).contains(u"sudoers"_s));
    }

    void findOutside()
    {
        const QString uid = uidText();
        m_tree->mkdir(u"root/etc/sudoers.d"_s, 0750);
        m_tree->write(u"root/etc/sudoers.d/alex-nopasswd"_s, "#" + uid.toLatin1() + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
        SudoersSetup setup;
        setup.refresh();
        QCOMPARE(setup.outsideState(), QString());
        QSignalSpy changed(&setup, &SudoersSetup::changed);
        QVERIFY(setup.findOutsideRules(false));
        QCOMPARE(setup.outsideState(), u"looking"_s);
        QVERIFY(!setup.busy()); // a process of its own: the buttons stay usable
        QVERIFY(!setup.findOutsideRules(true)); // one at a time
        QTRY_COMPARE_WITH_TIMEOUT(setup.outsideState(), u"done"_s, 10000);
        QCOMPARE(setup.outsideRules().size(), 1);
        const QVariantMap rule = setup.outsideRules().at(0).toMap();
        QCOMPARE(rule.value(u"file"_s).toString(), u"/etc/sudoers.d/alex-nopasswd"_s);
        QCOMPARE(rule.value(u"name"_s).toString(), u"alex-nopasswd"_s);
        QCOMPARE(rule.value(u"covers"_s).toString(), u"all"_s);
        QCOMPARE(rule.value(u"removable"_s).toBool(), true);
        QCOMPARE(rule.value(u"reason"_s).toString(), QString());
        QCOMPARE(rule.value(u"ours"_s).toBool(), false);
        QCOMPARE(rule.value(u"otherAccess"_s).toString(), u"no"_s);
        // the read-only program of its own, never slb-sudoers
        QCOMPARE(stubCalls(u"pkexec"_s).last().argv, (QStringList{qEnvironmentVariable("SLB_TEST_LIBEXEC") + u"/slb-sudoers-find"_s, u"find-outside-rules"_s}));

        // the tool fails: nothing is shown
        setStubMode(u"pkexec"_s, u"exit:8"_s);
        QVERIFY(setup.findOutsideRules(false));
        QTRY_COMPARE_WITH_TIMEOUT(setup.outsideState(), u"failed"_s, 10000);
        QVERIFY(setup.outsideRules().isEmpty());

        // only exactly one JSON object counts, and only entries with known values
        const QJsonObject good{{u"file"_s, u"/etc/sudoers.d/a"_s}, {u"name"_s, u"a"_s},       {u"covers"_s, u"all"_s},     {u"removable"_s, true},
                               {u"reason"_s, u""_s},                {u"ours"_s, false},        {u"otherAccess"_s, u"yes"_s}};
        const auto json = [](const QList<QJsonObject> &entries) {
            QJsonArray rules;
            for (const QJsonObject &e : entries) {
                rules.append(e);
            }
            return QJsonDocument(QJsonObject{{u"rules"_s, rules}, {u"complete"_s, true}, {u"stopRule"_s, false}}).toJson(QJsonDocument::Compact);
        };
        const auto with = [](QJsonObject o, const QString &key, const QJsonValue &value) {
            o.insert(key, value);
            return o;
        };
        const auto answer = [&](const QByteArray &out) {
            const QString script = writeStubScript(u"pkexec-find"_s, "#!/bin/sh\ncat <<'EOF'\n" + out + "\nEOF\necho 'pkexec noise' >&2\n");
            setStubMode(u"pkexec"_s, u"script:"_s + script);
            if (!setup.findOutsideRules(true)) {
                return QString();
            }
            (void)QTest::qWaitFor([&setup] { return setup.outsideState() != QLatin1String("looking"); }, 10000);
            return setup.outsideState();
        };
        QCOMPARE(answer(json({good})), u"done"_s);
        QCOMPARE(setup.outsideRules().size(), 1); // standard error is not read
        QCOMPARE(answer(json({good}) + " trailing"), u"failed"_s);
        QVERIFY(setup.outsideRules().isEmpty());
        QCOMPARE(answer(json({}) + json({})), u"failed"_s);
        QCOMPARE(answer("not json"), u"failed"_s);
        QCOMPARE(answer("[]"), u"failed"_s);
        // the unknown kind is dropped, the good entry stays
        QCOMPARE(answer(json({with(good, u"covers"_s, u"everything"_s), good})), u"done"_s);
        QCOMPARE(setup.outsideRules().size(), 1);
        QCOMPARE(answer(json({with(with(good, u"removable"_s, false), u"reason"_s, u"odd"_s)})), u"done"_s);
        QVERIFY(setup.outsideRules().isEmpty());
        QCOMPARE(answer(json({with(good, u"reason"_s, u"shape"_s)})), u"done"_s); // removable, yet a reason
        QVERIFY(setup.outsideRules().isEmpty());
        QCOMPARE(answer(json({with(good, u"name"_s, u"-rf"_s)})), u"done"_s);
        QVERIFY(setup.outsideRules().isEmpty()); // a name the tool would refuse
        QCOMPARE(answer(json({with(good, u"otherAccess"_s, u"maybe"_s)})), u"done"_s);
        QVERIFY(setup.outsideRules().isEmpty());
        QCOMPARE(answer(json({with(good, u"removable"_s, u"true"_s)})), u"done"_s);
        QVERIFY(setup.outsideRules().isEmpty());
        QCOMPARE(answer(json({with(good, u"file"_s, u"relative/a"_s)})), u"done"_s);
        QVERIFY(setup.outsideRules().isEmpty());
        // a rule file of ours whose status file is gone: named as the tool names it, or dropped
        const QString ourName = u"90-superlaunchbox-helper-"_s + uid;
        const QJsonObject ours = with(with(with(with(good, u"file"_s, u"/etc/sudoers.d/"_s + ourName), u"name"_s, ourName), u"covers"_s, u"helper"_s), u"ours"_s, true);
        QCOMPARE(answer(json({ours})), u"done"_s);
        QCOMPARE(setup.outsideRules().size(), 1);
        QCOMPARE(setup.outsideRules().at(0).toMap().value(u"ours"_s).toBool(), true);
        QCOMPARE(answer(json({with(ours, u"covers"_s, u"all"_s)})), u"done"_s);
        QVERIFY(setup.outsideRules().isEmpty());

        // the password dialog of a "no" from polkit: no automatic look again, an asked one runs
        for (const char *code : {"exit:126", "exit:127"}) {
            setStubMode(u"pkexec"_s, QString::fromLatin1(code));
            QVERIFY(setup.findOutsideRules(true));
            QTRY_COMPARE_WITH_TIMEOUT(setup.outsideState(), u"refused"_s, 10000);
            QVERIFY(!setup.findOutsideRules(false));
        }
        resetStubLog();
        QVERIFY(!setup.findOutsideRules(false));
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
        QVERIFY(setup.findOutsideRules(true));
        QTRY_VERIFY_WITH_TIMEOUT(setup.outsideState() != QLatin1String("looking"), 10000);
        QCOMPARE(stubCalls(u"pkexec"_s).size(), 1);
    }

    void findNeedsThePolicy()
    {
        // an installed policy without the find action (a partial update): pkexec would ask for the
        // administrator password, so nothing runs
        const QString policy = m_tree->write(u"old.policy"_s, "<policyconfig><action id=\"io.github.cir0cuit.superlaunchbox.sudoers-install-helper\"/></policyconfig>");
        qputenv("SLB_TEST_SUDOERS_POLICY_FILE", QFile::encodeName(policy));
        SudoersSetup setup;
        setup.refresh();
        QVERIFY(!setup.findOutsideRules(true));
        QCOMPARE(setup.outsideState(), u"failed"_s);
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
        // a policy from before slb-sudoers-find: its find action names slb-sudoers, so pkexec would
        // find no action for slb-sudoers-find and ask for the password
        const QByteArray older = "<policyconfig><action id=\"io.github.cir0cuit.superlaunchbox.sudoers-find-outside-rules\">"
                                 "<annotate key=\"org.freedesktop.policykit.exec.path\">"
            + QFile::encodeName(kSudoersToolPath) + "</annotate></action></policyconfig>";
        qputenv("SLB_TEST_SUDOERS_POLICY_FILE", QFile::encodeName(m_tree->write(u"older.policy"_s, older)));
        QVERIFY(!setup.findOutsideRules(true));
        QCOMPARE(setup.outsideState(), u"failed"_s);
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
        qputenv("SLB_TEST_SUDOERS_POLICY_FILE", QFile::encodeName(m_tree->path(u"missing.policy"_s)));
        QVERIFY(!setup.findOutsideRules(true));
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
        // without the tool there is nothing to ask
        qunsetenv("SLB_TEST_SUDOERS_POLICY_FILE");
        const QByteArray saved = qgetenv("SLB_TEST_LIBEXEC");
        qputenv("SLB_TEST_LIBEXEC", QFile::encodeName(m_tree->mkdir(u"libexec-empty"_s)));
        QVERIFY(!setup.findOutsideRules(true));
        qputenv("SLB_TEST_LIBEXEC", saved);
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
    }

    void removeOutside()
    {
        const QString uid = uidText();
        m_tree->mkdir(u"root/etc/sudoers.d"_s, 0750);
        const QByteArray rule = "# made by hand\n#" + uid.toLatin1() + " ALL=(ALL:ALL) NOPASSWD: ALL\n";
        m_tree->write(u"root/etc/sudoers.d/alex-nopasswd"_s, rule, 0440);
        SudoersSetup setup;
        setup.refresh();
        QSignalSpy finished(&setup, &SudoersSetup::finished);
        // refused before pkexec: a name the tool would refuse, an unknown kind
        for (const QString &name : {u""_s, u"-x"_s, u"a.b"_s, u"../x"_s, u"90-superlaunchbox-helper-1000"_s, QString(65, QLatin1Char('a')), u"a b"_s}) {
            QVERIFY2(!setup.removeOutsideRule(u"all"_s, name), qPrintable(name));
        }
        QVERIFY(!setup.removeOutsideRule(u"account"_s, u"alex-nopasswd"_s));
        QVERIFY(!setup.removeOutsideRule(u"ALL"_s, u"alex-nopasswd"_s));
        QVERIFY(stubCalls(u"pkexec"_s).isEmpty());
        QVERIFY(finished.isEmpty());

        QVERIFY(setup.removeOutsideRule(u"all"_s, u"alex-nopasswd"_s));
        QVERIFY(setup.busy());
        QCOMPARE(setup.busyRequest(), u"remove-outside-account-rule"_s);
        Finished f = waitFinished(setup, finished);
        QVERIFY2(f.ok, qPrintable(f.code + u" "_s + f.text));
        QCOMPARE(f.kind, u"outside"_s);
        QCOMPARE(f.action, u"remove"_s);
        QCOMPARE(f.text, SudoersSetup::resultText(u"outside"_s, u"remove"_s, {}, {}));
        QVERIFY(!QFileInfo::exists(m_root + u"/etc/sudoers.d/alex-nopasswd"_s));
        const QStringList copies = QDir(m_root + u"/var/lib/superlaunchbox/removed-sudoers"_s).entryList(QDir::Files);
        QCOMPARE(copies.size(), 1);
        QVERIFY2(copies.at(0).startsWith(u"alex-nopasswd-"_s), qPrintable(copies.at(0)));
        QFile copy(m_root + u"/var/lib/superlaunchbox/removed-sudoers/"_s + copies.at(0));
        QVERIFY(copy.open(QIODevice::ReadOnly));
        QCOMPARE(copy.readAll(), rule);
        // then a new look at what is in place
        QCOMPARE(setup.outsideState(), u"looking"_s);
        QTRY_COMPARE_WITH_TIMEOUT(setup.outsideState(), u"done"_s, 10000);
        QVERIFY(setup.outsideRules().isEmpty());
        const QList<StubCall> calls = stubCalls(u"pkexec"_s);
        QCOMPARE(calls.size(), 2);
        QCOMPARE(calls.at(0).argv, (QStringList{qEnvironmentVariable("SLB_TEST_LIBEXEC") + u"/slb-sudoers"_s, u"remove-outside-account-rule"_s, u"alex-nopasswd"_s}));
        QCOMPARE(calls.at(1).argv.last(), u"find-outside-rules"_s);

        // the other two kinds, each with its own request word
        setStubMode(u"pkexec"_s, u"exit:11"_s);
        resetStubLog();
        for (const QString &covers : {u"main-helper"_s, u"helper"_s}) {
            QTRY_VERIFY_WITH_TIMEOUT(setup.outsideState() != QLatin1String("looking"), 10000);
            QVERIFY(setup.removeOutsideRule(covers, u"old-rule"_s));
            f = waitFinished(setup, finished);
            QCOMPARE(f.kind, u"outside"_s);
            QCOMPARE(f.code, u"not-recognised"_s);
            QCOMPARE(stubCalls(u"pkexec"_s).at(0).argv.mid(1), (QStringList{u"remove-outside-"_s + covers + u"-rule"_s, u"old-rule"_s}));
            QTRY_VERIFY_WITH_TIMEOUT(setup.outsideState() != QLatin1String("looking"), 10000);
            resetStubLog();
        }
    }

    void stopRule()
    {
        const QString file = m_root + QString::fromLatin1(slbsudoers::kPolkitRulesDir) + u"/"_s + QString::fromLatin1(slbsudoers::kStopRuleFileName);
        const QString status = m_root + u"/var/lib/superlaunchbox/polkit-stop-rule.json"_s;
        SudoersSetup setup;
        setup.refresh();
        // the folder can be searched here: the file itself tells
        QCOMPARE(setup.stopRule().value(u"known"_s).toBool(), true);
        QCOMPARE(setup.stopRule().value(u"installed"_s).toBool(), false);
        QCOMPARE(setup.stopRule().value(u"file"_s).toString(),
                 QString::fromLatin1(slbsudoers::kPolkitRulesDir) + u"/50-io.github.cir0cuit.superlaunchbox-stop.rules"_s);
        QSignalSpy finished(&setup, &SudoersSetup::finished);
        QVERIFY(setup.setStopRule(true));
        QCOMPARE(setup.busyRequest(), u"install-stop-rule"_s);
        Finished f = waitFinished(setup, finished);
        QVERIFY2(f.ok, qPrintable(f.code + u" "_s + f.text));
        QCOMPARE(f.kind, u"stop-rule"_s);
        QCOMPARE(f.action, u"install"_s);
        QCOMPARE(setup.stopRule().value(u"installed"_s).toBool(), true);
        QVERIFY(setup.stopRule().value(u"installedMs"_s).toDouble() > 0);
        QFile rule(file);
        QVERIFY(rule.open(QIODevice::ReadOnly));
        QCOMPARE(rule.readAll(), QByteArray(slbsudoers::kStopRuleText));
        QVERIFY(QFileInfo::exists(status));

        // the folder cannot be searched (Fedora: 0750 root:polkitd): the status file tells
        const auto searchable = QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner | QFileDevice::ReadGroup
            | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::ExeOther;
        // searchable again however this ends, or prepare_dirs cannot empty the test home next time
        const auto unlock = qScopeGuard([this, searchable] {
            QFile::setPermissions(m_root + QString::fromLatin1(slbsudoers::kPolkitRulesDir), searchable);
        });
        QVERIFY(QFile::setPermissions(m_root + QString::fromLatin1(slbsudoers::kPolkitRulesDir), QFileDevice::WriteOwner));
        setup.refresh();
        // a page opened later knows only what the files and its own finds tell
        SudoersSetup later;
        QSignalSpy laterFinished(&later, &SudoersSetup::finished);
        if (::getuid() != 0) {
            QCOMPARE(setup.stopRule().value(u"known"_s).toBool(), true);
            QCOMPARE(setup.stopRule().value(u"installed"_s).toBool(), true);
            // a status file for another path does not count; then only this page's own request tells
            m_tree->write(u"root/var/lib/superlaunchbox/polkit-stop-rule.json"_s,
                          QJsonDocument(QJsonObject{{u"kind"_s, u"polkit-stop-rule"_s}, {u"file"_s, u"/elsewhere/x.rules"_s}, {u"installed"_s, 1}}).toJson());
            setup.refresh();
            QCOMPARE(setup.stopRule().value(u"known"_s).toBool(), true);
            QCOMPARE(setup.stopRule().value(u"installed"_s).toBool(), true);
            later.refresh();
            QCOMPARE(later.stopRule().value(u"known"_s).toBool(), false);
            QCOMPARE(later.stopRule().value(u"installed"_s).toBool(), false);
            // until a find says so
            const QString script = writeStubScript(u"pkexec-find"_s, "#!/bin/sh\necho '{\"rules\":[],\"complete\":true,\"stopRule\":true}'\n");
            setStubMode(u"pkexec"_s, u"script:"_s + script);
            QVERIFY(later.findOutsideRules(true));
            QTRY_COMPARE_WITH_TIMEOUT(later.outsideState(), u"done"_s, 10000);
            QCOMPARE(later.stopRule().value(u"known"_s).toBool(), true);
            QCOMPARE(later.stopRule().value(u"installed"_s).toBool(), true);
        }
        QVERIFY(QFile::setPermissions(m_root + QString::fromLatin1(slbsudoers::kPolkitRulesDir), searchable));

        // and removed again: the rule and its status file. The tool reaches the folder; afterwards this
        // user cannot search it again and the last find said the rule was there: the removal still tells
        const QByteArray rulesDir = QFile::encodeName(m_root + QString::fromLatin1(slbsudoers::kPolkitRulesDir));
        const QString script = writeStubScript(u"pkexec-as-root-then-lock"_s,
                                               "#!/bin/sh\nPKEXEC_UID=$(id -u)\nexport PKEXEC_UID\n\"$@\"\nrc=$?\nchmod 0200 '" + rulesDir
                                                   + "'\nexit $rc\n");
        setStubMode(u"pkexec"_s, u"script:"_s + script);
        QVERIFY(later.setStopRule(false));
        f = waitFinished(later, laterFinished);
        QVERIFY2(f.ok, qPrintable(f.code + u" "_s + f.text));
        QCOMPARE(f.action, u"remove"_s);
        QCOMPARE(later.stopRule().value(u"installed"_s).toBool(), false);
        QCOMPARE(later.stopRule().value(u"known"_s).toBool(), true);
        QVERIFY(QFile::setPermissions(m_root + QString::fromLatin1(slbsudoers::kPolkitRulesDir), searchable));
        QVERIFY(!QFileInfo::exists(file));
        QVERIFY(!QFileInfo::exists(status));
        later.refresh();
        QCOMPARE(later.stopRule().value(u"installed"_s).toBool(), false);
        QCOMPARE(later.stopRule().value(u"known"_s).toBool(), true);

        // allowed again while the folder cannot be searched: installed, also after the status file is gone
        QVERIFY(later.setStopRule(true));
        f = waitFinished(later, laterFinished);
        QVERIFY2(f.ok, qPrintable(f.code + u" "_s + f.text));
        QCOMPARE(later.stopRule().value(u"installed"_s).toBool(), true);
        QVERIFY(QFile::remove(status));
        later.refresh();
        QCOMPARE(later.stopRule().value(u"installed"_s).toBool(), true);
    }

    void stopRuleApplies()
    {
        SudoersSetup setup;
        QCOMPARE(setup.stopRuleApplies(), false); // nothing read yet
        setup.refresh();
        const struct passwd *pw = ::getpwuid(::getuid());
        QVERIFY(pw);
        const bool plain = QRegularExpression(u"^[a-z_][a-z0-9_]{0,31}$"_s).match(QString::fromLocal8Bit(pw->pw_name)).hasMatch();
        QCOMPARE(setup.stopRuleApplies(), plain);
    }
};

QTEST_GUILESS_MAIN(TestSudoersSetup)
#include "tst_sudoerssetup.moc"
