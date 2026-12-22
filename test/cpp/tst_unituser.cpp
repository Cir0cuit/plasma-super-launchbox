// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_unituser: both name forms, the regex boundary (32 characters, leading digit, '-', upper case,
// UTF-8, empty), the uid fallback and that the fallback never collides with a real name of the
// first form. The private group rule (a group named like the user with another member is not
// private), on given values and against this system's databases, also from several threads at once.

#include <QObject>
#include <QTest>

#include <atomic>
#include <grp.h>
#include <pwd.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "unituser.h"

class TestUnitUser : public QObject
{
    Q_OBJECT

    /// Walking the account database lists this user, with `gid` as the primary group.
    static bool listsThisUser(unsigned gid)
    {
        bool listed = false;
        ::setpwent();
        while (const struct passwd *e = ::getpwent()) {
            if (e->pw_uid == ::getuid() && static_cast<unsigned>(e->pw_gid) == gid) {
                listed = true;
                break;
            }
        }
        ::endpwent();
        return listed;
    }

private Q_SLOTS:
    void forms_data()
    {
        QTest::addColumn<QByteArray>("name");
        QTest::addColumn<uint>("uid");
        QTest::addColumn<QByteArray>("expected");
        QTest::newRow("plain") << QByteArray("alice") << 1000u << QByteArray("alice");
        QTest::newRow("underscore start") << QByteArray("_svc") << 990u << QByteArray("_svc");
        QTest::newRow("digits inside") << QByteArray("user42") << 1001u << QByteArray("user42");
        QTest::newRow("single letter") << QByteArray("a") << 1002u << QByteArray("a");
        QTest::newRow("32 chars") << QByteArray(32, 'a') << 1003u << QByteArray(32, 'a');
        QTest::newRow("33 chars") << QByteArray(33, 'a') << 1004u << QByteArray("U1004");
        QTest::newRow("leading digit") << QByteArray("1user") << 1005u << QByteArray("U1005");
        QTest::newRow("dash") << QByteArray("john-doe") << 1006u << QByteArray("U1006");
        QTest::newRow("dot") << QByteArray("john.doe") << 1007u << QByteArray("U1007");
        QTest::newRow("upper case") << QByteArray("Alice") << 1008u << QByteArray("U1008");
        QTest::newRow("utf8") << QByteArray("j\xc3\xbcrgen") << 1009u << QByteArray("U1009");
        QTest::newRow("empty") << QByteArray() << 1010u << QByteArray("U1010");
        QTest::newRow("dollar (samba machine)") << QByteArray("host$") << 1011u << QByteArray("U1011");
        QTest::newRow("big uid") << QByteArray("X") << 4294967294u << QByteArray("U4294967294");
        QTest::newRow("literal u<uid> name") << QByteArray("u1002") << 1500u << QByteArray("u1002");
    }
    void forms()
    {
        QFETCH(QByteArray, name);
        QFETCH(uint, uid);
        QFETCH(QByteArray, expected);
        QCOMPARE(QByteArray::fromStdString(slbsafety::unitUser(name.toStdString(), uid)), expected);
    }

    void fallbackNeverCollides()
    {
        // john.doe (uid 1002) and a different account literally named "u1002" must not share
        // a unit prefix or an adopt directory, and the polkit stop rule regex must reject the fallback.
        const std::string fallback = slbsafety::unitUser("john.doe", 1002);
        QVERIFY(fallback != slbsafety::unitUser("u1002", 1500));
        QVERIFY(fallback != slbsafety::unitUser("U1002", 1500));
        QVERIFY(fallback[0] < 'a' || fallback[0] > 'z');
        QVERIFY(fallback[0] != '_');
    }

    void neverContainsDash()
    {
        // A unit user is never a prefix of another one's units: no '-' in either form.
        for (const char *n : {"a-b", "-", "x--", "ok"}) {
            QVERIFY(slbsafety::unitUser(n, 77).find('-') == std::string::npos);
        }
    }

    void privateGroupRule()
    {
        // The group whose write access the path checks accept must be the user's alone: the name
        // says nothing once an administrator has added a member (usermod -aG alice www-data)
        using slbsafety::isPrivateGroup;
        QVERIFY(isPrivateGroup("alice", "alice", {}, false));
        QVERIFY(isPrivateGroup("alice", "alice", {"alice"}, false)); // some systems list the user itself
        QVERIFY(!isPrivateGroup("alice", "alice", {"www-data"}, false));
        QVERIFY(!isPrivateGroup("alice", "alice", {"alice", "www-data"}, false));
        QVERIFY(!isPrivateGroup("alice", "alice", {}, true)); // another account's primary group
        QVERIFY(!isPrivateGroup("alice", "users", {}, false));
        QVERIFY(!isPrivateGroup("alice", "Alice", {}, false));
        QVERIFY(!isPrivateGroup("", "", {}, false));
    }

    void privateGroupOfThisUser()
    {
        // against the real databases: whatever this system has, the answer follows the rule
        const unsigned none = static_cast<unsigned>(-1);
        const struct passwd *pw = ::getpwuid(::getuid());
        if (!pw || !pw->pw_name) {
            QSKIP("this user has no entry in the account database");
        }
        const std::string user = pw->pw_name;
        const unsigned gid = static_cast<unsigned>(pw->pw_gid);
        const struct group *gr = ::getgrgid(pw->pw_gid);
        std::vector<std::string> members;
        for (char **m = gr ? gr->gr_mem : nullptr; m && *m; ++m) {
            members.emplace_back(*m);
        }
        const unsigned found = slbsafety::privateGroup(user, ::getuid(), gid);
        QVERIFY(found == gid || found == none);
        if (!gr || !slbsafety::isPrivateGroup(user, gr->gr_name, members, false)) {
            QCOMPARE(found, none);
        }
        // a group of another name, or one that does not exist, is never private
        QCOMPARE(slbsafety::privateGroup(user + "-someone-else", ::getuid(), gid), none);
        QCOMPARE(slbsafety::privateGroup(user, ::getuid(), 4000000u), none);
        // the same gid seen from another account: that account's primary group is shared with this
        // user. Only where walking the accounts lists this user: a directory service may answer
        // for a name or a number without listing its accounts.
        if (found == gid && listsThisUser(gid)) {
            QCOMPARE(slbsafety::privateGroup(user, ::getuid() + 1, gid), none);
        }
    }

    void privateGroupFromSeveralThreads()
    {
        // The widget asks from its worker threads. The reading position of the account database
        // is one for the whole process: every walk must still see every account, here the one
        // (this user) that makes the group shared for the account asked about.
        const unsigned none = static_cast<unsigned>(-1);
        const struct passwd *pw = ::getpwuid(::getuid());
        if (!pw || !pw->pw_name) {
            QSKIP("this user has no entry in the account database");
        }
        const std::string user = pw->pw_name;
        const unsigned uid = ::getuid();
        const unsigned gid = static_cast<unsigned>(pw->pw_gid);
        if (slbsafety::privateGroup(user, uid, gid) != gid || !listsThisUser(gid)) {
            QSKIP("this user has no private group that the account database lists");
        }
        std::atomic<int> wrong{0};
        std::vector<std::thread> threads;
        for (int t = 0; t < 8; ++t) {
            threads.emplace_back([&] {
                for (int n = 0; n < 300; ++n) {
                    if (slbsafety::privateGroup(user, uid + 1, gid) != none) {
                        ++wrong;
                    }
                }
            });
        }
        for (std::thread &t : threads) {
            t.join();
        }
        QCOMPARE(wrong.load(), 0);
    }
};

QTEST_GUILESS_MAIN(TestUnitUser)
#include "tst_unituser.moc"
