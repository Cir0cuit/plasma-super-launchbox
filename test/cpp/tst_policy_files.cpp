// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_policy_files: the configured polkit policy is well-formed XML with two actions (a session,
// exec.argv1 "--proto"; an approval to start without a password, exec.argv1 "--approve"), each
// auth_admin in all three default slots, no "_keep", no exec.allow_gui, a $(command_line) message,
// and exec.path equal to the compiled-in helper path (SLB_HELPER_PATH). The optional stop rule
// parses as JavaScript and, evaluated with node against a fake polkit object, grants exactly stop
// (never kill) of the user's own .scope units of manage-units for an active local subject; without
// node those cases are skipped (the static text checks still run). The sudoers policy has exactly
// the twelve actions of slb-sudoers, each auth_admin in all three slots (never kept) except
// find-outside-rules, the one read-only request, which is exactly no / no / yes; exec.path = the
// compiled-in tool path (slb-sudoers-find for find-outside-rules, slb-sudoers for the eleven
// others) and exec.argv1 = its request word, and a plain message without $(…) substitutions. The
// configured stop rule is exactly the text slb-sudoers install-stop-rule writes (stoprule.h), and
// its second line is the marker both look for.

#include <QFile>
#include <QObject>
#include <QProcess>
#include <QStandardPaths>
#include <QTest>
#include <QXmlStreamReader>

#include "slbglobal.h"
#include "stoprule.h"
#include "unituser.h"

#ifndef SLB_TEST_POLICY_FILE
#error "SLB_TEST_POLICY_FILE must name the configured .policy"
#endif
#ifndef SLB_TEST_SUDOERS_POLICY_FILE
#error "SLB_TEST_SUDOERS_POLICY_FILE must name the configured sudoers .policy"
#endif

namespace
{
QByteArray readAll(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

// Evaluates the rule for one request; returns "yes", "nh" or an error text.
QString evalRule(const QString &node, const QByteArray &rule, const QString &actionId, const QString &verb, const QString &unit, const QString &user,
                 bool local, bool active)
{
    const QString script = QStringLiteral(R"JS(
const fs = require('fs');
const vm = require('vm');
let rule = null;
const polkit = { Result: { YES: 'yes', NO: 'no', NOT_HANDLED: 'nh', AUTH_ADMIN: 'auth_admin' }, addRule: f => { rule = f; } };
vm.runInNewContext(fs.readFileSync(0, 'utf8'), { polkit });
const a = %1;
const action = { id: a.id, lookup: k => a[k] };
const subject = { user: a.user, local: a.local, active: a.active };
process.stdout.write(String(rule(action, subject)));
)JS")
                               .arg(QStringLiteral("{\"id\":\"%1\",\"verb\":\"%2\",\"unit\":\"%3\",\"user\":\"%4\",\"local\":%5,\"active\":%6}")
                                        .arg(actionId, verb, unit, user, local ? QStringLiteral("true") : QStringLiteral("false"),
                                             active ? QStringLiteral("true") : QStringLiteral("false")));
    QProcess p;
    p.start(node, {QStringLiteral("-e"), script});
    p.write(rule);
    p.closeWriteChannel();
    if (!p.waitForFinished(10000) || p.exitCode() != 0) {
        return QStringLiteral("error: ") + QString::fromUtf8(p.readAllStandardError());
    }
    return QString::fromUtf8(p.readAllStandardOutput());
}
}

class TestPolicyFiles : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void policy()
    {
        const QByteArray xml = readAll(QStringLiteral(SLB_TEST_POLICY_FILE));
        QVERIFY(!xml.isEmpty());
        QVERIFY(!xml.contains("_keep"));
        QVERIFY(!xml.contains("allow_gui"));
        QVERIFY(!xml.contains("@SLB_HELPER_PATH@")); // configured
        QXmlStreamReader r(xml);
        struct Action {
            QString id, message, execPath, argv1;
            QStringList defaults;
        };
        QList<Action> actions;
        bool sawDoctype = false;
        while (!r.atEnd()) {
            r.readNext();
            if (r.isDTD()) {
                sawDoctype = r.text().contains(QLatin1String("PolicyKit Policy Configuration 1.0"));
            }
            if (!r.isStartElement()) {
                continue;
            }
            const auto name = r.name();
            if (name == QLatin1String("action")) {
                actions.append(Action{r.attributes().value(QStringLiteral("id")).toString(), {}, {}, {}, {}});
            } else if (actions.isEmpty()) {
                continue;
            } else if (name == QLatin1String("allow_any") || name == QLatin1String("allow_inactive") || name == QLatin1String("allow_active")) {
                actions.last().defaults << name.toString() + QLatin1Char('=') + r.readElementText();
            } else if (name == QLatin1String("annotate")) {
                const QString key = r.attributes().value(QStringLiteral("key")).toString();
                if (key == QLatin1String("org.freedesktop.policykit.exec.path")) {
                    actions.last().execPath = r.readElementText();
                } else if (key == QLatin1String("org.freedesktop.policykit.exec.argv1")) {
                    actions.last().argv1 = r.readElementText();
                } else {
                    QFAIL(qPrintable(QStringLiteral("unexpected annotation ") + key));
                }
            } else if (name == QLatin1String("message")) {
                actions.last().message = r.readElementText();
            }
        }
        QVERIFY2(!r.hasError(), qPrintable(r.errorString()));
        QVERIFY(sawDoctype);
        // two actions, picked by the first argument: a session ("--proto …") and an approval to
        // start without a password ("--approve …"), which says so in its own message
        QCOMPARE(actions.size(), 2);
        QCOMPARE(actions[0].id, QStringLiteral("io.github.cir0cuit.superlaunchbox.run-as-root"));
        QCOMPARE(actions[0].argv1, QStringLiteral("--proto"));
        QCOMPARE(actions[1].id, QStringLiteral("io.github.cir0cuit.superlaunchbox.approve"));
        QCOMPARE(actions[1].argv1, QStringLiteral("--approve"));
        QVERIFY(actions[1].message.contains(QLatin1String("without a password from now on")));
        // a "--proto" session also makes, updates and removes protected copies (adopt, unadopt), and
        // starts nothing then: its dialog must not say only that programs will run
        QVERIFY(actions[0].message.contains(QLatin1String("run programs as administrator")));
        QVERIFY(actions[0].message.contains(QLatin1String("make, update or remove the protected copy")));
        QCOMPARE(xml.count("auth_admin"), 6);
        for (const Action &a : std::as_const(actions)) {
            QCOMPARE(a.defaults, (QStringList{QStringLiteral("allow_any=auth_admin"), QStringLiteral("allow_inactive=auth_admin"), QStringLiteral("allow_active=auth_admin")}));
            QCOMPARE(a.execPath, SLB::kHelperPath); // the same CMake variable
            QVERIFY(a.execPath.startsWith(QLatin1Char('/')));
            QVERIFY(a.message.contains(QLatin1String("$(command_line)"))); // the dialog shows what runs
        }
    }

    void sudoersPolicy()
    {
        const QByteArray xml = readAll(QStringLiteral(SLB_TEST_SUDOERS_POLICY_FILE));
        QVERIFY(!xml.isEmpty());
        QVERIFY(!xml.contains("_keep"));
        QVERIFY(!xml.contains("allow_gui"));
        QVERIFY(!xml.contains("@SLB_"));
        QVERIFY(!xml.contains("$("));
        QXmlStreamReader r(xml);
        struct Action {
            QString id, message, execPath, argv1;
            QStringList defaults;
        };
        QList<Action> actions;
        while (!r.atEnd()) {
            r.readNext();
            if (!r.isStartElement()) {
                continue;
            }
            const auto name = r.name();
            if (name == QLatin1String("action")) {
                actions.append(Action{r.attributes().value(QStringLiteral("id")).toString(), {}, {}, {}, {}});
            } else if (actions.isEmpty()) {
                continue;
            } else if (name == QLatin1String("allow_any") || name == QLatin1String("allow_inactive") || name == QLatin1String("allow_active")) {
                actions.last().defaults << name.toString() + QLatin1Char('=') + r.readElementText();
            } else if (name == QLatin1String("annotate")) {
                const QString key = r.attributes().value(QStringLiteral("key")).toString();
                if (key == QLatin1String("org.freedesktop.policykit.exec.path")) {
                    actions.last().execPath = r.readElementText();
                } else if (key == QLatin1String("org.freedesktop.policykit.exec.argv1")) {
                    actions.last().argv1 = r.readElementText();
                } else {
                    QFAIL(qPrintable(QStringLiteral("unexpected annotation ") + key));
                }
            } else if (name == QLatin1String("message")) {
                actions.last().message = r.readElementText();
            }
        }
        QVERIFY2(!r.hasError(), qPrintable(r.errorString()));
        const QStringList words = {QStringLiteral("install-helper"),
                                   QStringLiteral("remove-helper"),
                                   QStringLiteral("install-account"),
                                   QStringLiteral("remove-account"),
                                   QStringLiteral("mode-approved"),
                                   QStringLiteral("mode-any"),
                                   QStringLiteral("install-stop-rule"),
                                   QStringLiteral("remove-stop-rule"),
                                   QStringLiteral("find-outside-rules"),
                                   QStringLiteral("remove-outside-account-rule"),
                                   QStringLiteral("remove-outside-main-helper-rule"),
                                   QStringLiteral("remove-outside-helper-rule")};
        QCOMPARE(actions.size(), words.size());
        QCOMPARE(xml.count("auth_admin"), 3 * int(words.size() - 1));
        for (int i = 0; i < actions.size(); ++i) {
            const Action &a = actions.at(i);
            QCOMPARE(a.id, QStringLiteral("io.github.cir0cuit.superlaunchbox.sudoers-") + words.at(i));
            QCOMPARE(a.argv1, words.at(i));
            if (words.at(i) == QLatin1String("find-outside-rules")) {
                // the one action without a password: it only reads, and only for the active local
                // session; its program is slb-sudoers-find, which takes nothing else, so no request
                // that writes can ever match it, with or without exec.argv1 support
                QCOMPARE(a.execPath, SLB::kSudoersFindPath);
                QCOMPARE(a.defaults, (QStringList{QStringLiteral("allow_any=no"), QStringLiteral("allow_inactive=no"), QStringLiteral("allow_active=yes")}));
            } else {
                QCOMPARE(a.execPath, SLB::kSudoersToolPath);
                QCOMPARE(a.defaults,
                         (QStringList{QStringLiteral("allow_any=auth_admin"), QStringLiteral("allow_inactive=auth_admin"), QStringLiteral("allow_active=auth_admin")}));
            }
            QVERIFY(!a.message.isEmpty());
            QVERIFY(!a.message.contains(QLatin1String("visudo")));
        }
        // every removal of a file made outside Super Launchbox says a copy is kept
        for (int i = 9; i < 12; ++i) {
            QVERIFY2(actions.at(i).message.endsWith(QLatin1String("A copy of the file is kept.")), qPrintable(actions.at(i).id));
        }
        QCOMPARE(actions.at(0).message, QStringLiteral("Allow Super Launchbox to start programs as administrator without a password"));
        QVERIFY(actions.at(2).message.startsWith(QStringLiteral("Allow your account to use sudo without a password")));
        // the two choices, said in plain words; "any" says what it lets other programs do
        QCOMPARE(actions.at(4).message, QStringLiteral("Allow Super Launchbox to start only the programs you approved as administrator without a password"));
        QCOMPARE(actions.at(5).message, QStringLiteral("Allow Super Launchbox to start any program as administrator without a password"));
        // the run-as-root action is a different program: pkexec never mixes them up
        QVERIFY(SLB::kSudoersToolPath != SLB::kHelperPath);
    }

    void stopRuleText()
    {
        const QByteArray rule = readAll(QStringLiteral(SLB_TEST_STOP_RULES_FILE));
        QVERIFY(!rule.isEmpty());
        QVERIFY(rule.startsWith("// SPDX-License-Identifier: GPL-2.0-or-later"));
        QVERIFY(rule.contains("\"stop\""));
        QVERIFY(rule.contains("verb === \"stop\" &&")); // stop only: "kill" carries any signal
        QVERIFY(rule.contains("\\.scope$"));
        QVERIFY(rule.contains("org.freedesktop.systemd1.manage-units"));
        for (const char *forbidden : {"\"start\"", "\"restart\"", ".service", "\"reload\"", "polkit.Result.AUTH_ADMIN_KEEP"}) {
            QVERIFY2(!rule.contains(forbidden), forbidden);
        }
        QCOMPARE(rule.count("polkit.Result.YES"), 1);
        // slb-sudoers install-stop-rule writes exactly this file (an @-variable added to the .in
        // later would make them differ), and both find it by its second line
        QCOMPARE(rule, QByteArray(slbsudoers::kStopRuleText));
        QCOMPARE(rule.split('\n').value(1), QByteArray(slbsudoers::kStopRuleMarker));
        QVERIFY(QByteArray(slbsudoers::kStopRuleMarker).startsWith("// Super Launchbox: "));
    }

    void stopRuleBehaviour_data()
    {
        QTest::addColumn<QString>("action");
        QTest::addColumn<QString>("verb");
        QTest::addColumn<QString>("unit");
        QTest::addColumn<QString>("user");
        QTest::addColumn<bool>("local");
        QTest::addColumn<bool>("active");
        QTest::addColumn<QString>("expected");
        const QString mu = QStringLiteral("org.freedesktop.systemd1.manage-units");
        const QString own = QStringLiteral("superlaunchbox-alice-k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f.scope");
        QTest::newRow("stop own scope") << mu << "stop" << own << "alice" << true << true << "yes";
        // polkit is not told the signal: "kill" would let any program of the user send SIGSTOP or
        // SIGUSR1 to the user's root programs (passwordless ones too), so it keeps asking
        QTest::newRow("kill own scope") << mu << "kill" << own << "alice" << true << true << "nh";
        QTest::newRow("start own scope") << mu << "start" << own << "alice" << true << true << "nh";
        QTest::newRow("restart own scope") << mu << "restart" << own << "alice" << true << true << "nh";
        QTest::newRow("other user's scope") << mu << "stop" << own << "bob" << true << true << "nh";
        QTest::newRow("prefix of another user") << mu << "stop" << QStringLiteral("superlaunchbox-alicex-k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f.scope")
                                                << "alice" << true << true << "nh";
        QTest::newRow("service") << mu << "stop" << QStringLiteral("superlaunchbox-alice-session-0123456789abcdef.service") << "alice" << true << true
                                 << "nh";
        QTest::newRow("not local") << mu << "stop" << own << "alice" << false << true << "nh";
        QTest::newRow("inactive") << mu << "stop" << own << "alice" << true << false << "nh";
        QTest::newRow("other action") << "org.freedesktop.systemd1.manage-unit-files" << "stop" << own << "alice" << true << true << "nh";
        QTest::newRow("odd user name") << mu << "stop" << QStringLiteral("superlaunchbox-John.Doe-x.scope") << "John.Doe" << true << true << "nh";
        QTest::newRow("unrelated scope") << mu << "stop" << QStringLiteral("session-3.scope") << "alice" << true << true << "nh";
        // john.doe (uid 1002) gets U1002 units; an account literally named u1002 is not their owner
        const QString fallback = QString::fromStdString(slbsafety::unitUser("john.doe", 1002)) + QStringLiteral("-k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f.scope");
        QTest::newRow("uid fallback vs literal name") << mu << "stop" << QStringLiteral("superlaunchbox-") + fallback << "u1002" << true << true << "nh";
        QTest::newRow("uid fallback vs upper name") << mu << "kill" << QStringLiteral("superlaunchbox-") + fallback << "U1002" << true << true << "nh";
    }
    void stopRuleBehaviour()
    {
        QFETCH(QString, action);
        QFETCH(QString, verb);
        QFETCH(QString, unit);
        QFETCH(QString, user);
        QFETCH(bool, local);
        QFETCH(bool, active);
        QFETCH(QString, expected);
        const QString node = QStandardPaths::findExecutable(QStringLiteral("node"));
        if (node.isEmpty()) {
            QSKIP("node is not installed (the rule's behaviour is checked only with node)");
        }
        const QByteArray rule = readAll(QStringLiteral(SLB_TEST_STOP_RULES_FILE));
        QCOMPARE(evalRule(node, rule, action, verb, unit, user, local, active), expected);
    }
};

QTEST_GUILESS_MAIN(TestPolicyFiles)
#include "tst_policy_files.moc"
