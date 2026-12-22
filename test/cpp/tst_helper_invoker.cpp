// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_helper_invoker: slbhelper::resolveInvoker with a fake environment, a fake passwd lookup and
// FakeFs.

#include <QObject>
#include <QTest>

#include "fakefs.h"
#include "session.h"

using slbhelper::InheritedEnv;
using slbhelper::Invoker;
using slbhelper::resolveInvoker;
using SLB::Test::FakeFs;

namespace
{
const std::string kSock = "/run/user/1000/superlaunchbox/root-0123456789abcdef.sock";

struct Users {
    std::string name = "alice";
    std::string dir = "/home/alice";
    std::string shell = "/bin/bash";
    struct passwd pw{};
};

std::function<std::optional<struct passwd>(unsigned)> lookup(Users &u)
{
    return [&u](unsigned uid) -> std::optional<struct passwd> {
        if (uid != 1000 && uid != 1234) {
            return std::nullopt;
        }
        u.pw = {};
        u.pw.pw_name = u.name.data();
        u.pw.pw_dir = u.dir.data();
        u.pw.pw_shell = u.shell.data();
        u.pw.pw_uid = uid;
        u.pw.pw_gid = uid;
        return u.pw;
    };
}

void runtimeTree(FakeFs &fs, unsigned owner = 1000)
{
    fs.addDir("/run", 0, 0, 0755);
    fs.addDir("/run/user", 0, 0, 0755);
    fs.addDir("/run/user/1000", owner, owner, 0700);
    fs.addDir("/run/user/1000/superlaunchbox", owner, owner, 0700);
}
}

class TestHelperInvoker : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void pkexecUid()
    {
        FakeFs fs;
        Users u;
        InheritedEnv env;
        env.pkexecUid = "1000";
        std::string error;
        const auto who = resolveInvoker(env, kSock, fs.ops(), lookup(u), &error);
        QVERIFY2(who, error.c_str());
        QCOMPARE(who->uid, 1000u);
        QCOMPARE(who->gid, 1000u);
        QCOMPARE(who->name, std::string("alice"));
        QCOMPARE(who->home, std::string("/home/alice"));
        QCOMPARE(who->unitUser, std::string("alice"));
        QCOMPARE(who->source, std::string("PKEXEC_UID"));
    }

    void sudoUid()
    {
        FakeFs fs;
        Users u;
        InheritedEnv env;
        env.sudoUid = "1000";
        env.sudoGid = "1000";
        std::string error;
        const auto who = resolveInvoker(env, kSock, fs.ops(), lookup(u), &error);
        QVERIFY(who);
        QCOMPARE(who->source, std::string("SUDO_UID"));
        // both set and equal: PKEXEC_UID wins
        env.pkexecUid = "1000";
        QCOMPARE(resolveInvoker(env, kSock, fs.ops(), lookup(u), &error)->source, std::string("PKEXEC_UID"));
    }

    void bothDiffer()
    {
        FakeFs fs;
        Users u;
        InheritedEnv env;
        env.pkexecUid = "1000";
        env.sudoUid = "1234";
        std::string error;
        QVERIFY(!resolveInvoker(env, kSock, fs.ops(), lookup(u), &error));
        QVERIFY(!error.empty());
    }

    void badNumbers_data()
    {
        QTest::addColumn<QByteArray>("value");
        QTest::newRow("empty") << QByteArray("");
        QTest::newRow("sign") << QByteArray("+1000");
        QTest::newRow("negative") << QByteArray("-1");
        QTest::newRow("hex") << QByteArray("0x3e8");
        QTest::newRow("space") << QByteArray("1000 ");
        QTest::newRow("too big") << QByteArray("4294967296");
        QTest::newRow("leading zero") << QByteArray("01000");
    }
    void badNumbers()
    {
        QFETCH(QByteArray, value);
        FakeFs fs;
        runtimeTree(fs);
        Users u;
        for (bool pk : {true, false}) {
            InheritedEnv env;
            (pk ? env.pkexecUid : env.sudoUid) = value.toStdString();
            std::string error;
            QVERIFY(!resolveInvoker(env, kSock, fs.ops(), lookup(u), &error));
        }
    }

    void socketDirectory()
    {
        FakeFs fs;
        runtimeTree(fs);
        Users u;
        std::string error;
        const auto who = resolveInvoker(InheritedEnv{}, kSock, fs.ops(), lookup(u), &error);
        QVERIFY2(who, error.c_str());
        QCOMPARE(who->uid, 1000u);
        QCOMPARE(who->source, std::string("socket-dir"));
    }

    void socketDirectoryRejections_data()
    {
        QTest::addColumn<QString>("path");
        QTest::addColumn<uint>("owner");
        QTest::newRow("wrong owner") << QString::fromStdString(kSock) << 1234u;
        QTest::newRow("root owner") << QString::fromStdString(kSock) << 0u;
        QTest::newRow("other place") << "/tmp/superlaunchbox/root-0123456789abcdef.sock" << 1000u;
        QTest::newRow("short rand") << "/run/user/1000/superlaunchbox/root-0123.sock" << 1000u;
        QTest::newRow("upper hex") << "/run/user/1000/superlaunchbox/root-0123456789ABCDEF.sock" << 1000u;
        QTest::newRow("other dir name") << "/run/user/1000/other/root-0123456789abcdef.sock" << 1000u;
        QTest::newRow("deeper") << "/run/user/1000/superlaunchbox/x/root-0123456789abcdef.sock" << 1000u;
        QTest::newRow("uid not a number") << "/run/user/abc/superlaunchbox/root-0123456789abcdef.sock" << 1000u;
        QTest::newRow("dot dot") << "/run/user/1000/../1000/superlaunchbox/root-0123456789abcdef.sock" << 1000u;
    }
    void socketDirectoryRejections()
    {
        QFETCH(QString, path);
        QFETCH(uint, owner);
        FakeFs fs;
        runtimeTree(fs, owner);
        Users u;
        std::string error;
        QVERIFY(!resolveInvoker(InheritedEnv{}, path.toStdString(), fs.ops(), lookup(u), &error));
        QVERIFY(!error.empty());
    }

    void socketDirectoryIsLink()
    {
        // lstat: a symlink owned by the user does not count
        FakeFs fs;
        fs.addDir("/run", 0, 0, 0755);
        fs.addDir("/run/user", 0, 0, 0755);
        fs.addDir("/run/user/1000", 1000, 1000, 0700);
        fs.addDir("/run/user/1000/real", 1000, 1000, 0700);
        fs.addSymlink("/run/user/1000/superlaunchbox", "real", 1000, 1000);
        Users u;
        std::string error;
        QVERIFY(!resolveInvoker(InheritedEnv{}, kSock, fs.ops(), lookup(u), &error));
    }

    void rootRefused()
    {
        FakeFs fs;
        Users u;
        InheritedEnv env;
        env.pkexecUid = "0";
        std::string error;
        QVERIFY(!resolveInvoker(env, kSock, fs.ops(), lookup(u), &error));
        QCOMPARE(error, std::string("the widget must run as a normal user"));
        env = {};
        env.sudoUid = "0";
        QVERIFY(!resolveInvoker(env, kSock, fs.ops(), lookup(u), &error));
    }

    void unknownUser()
    {
        FakeFs fs;
        Users u;
        InheritedEnv env;
        env.pkexecUid = "4242";
        std::string error;
        QVERIFY(!resolveInvoker(env, kSock, fs.ops(), lookup(u), &error));
        QVERIFY(!resolveInvoker(env, kSock, fs.ops(), {}, &error));
    }

    void unitUserFallback()
    {
        FakeFs fs;
        Users u;
        u.name = "John.Doe";
        InheritedEnv env;
        env.pkexecUid = "1234";
        std::string error;
        const auto who = resolveInvoker(env, kSock, fs.ops(), lookup(u), &error);
        QVERIFY(who);
        QCOMPARE(who->unitUser, std::string("U1234"));
    }

    void neverFromChannelWhenEnvSet()
    {
        // PKEXEC_UID decides even when the socket directory belongs to someone else
        FakeFs fs;
        runtimeTree(fs, 1234);
        Users u;
        InheritedEnv env;
        env.pkexecUid = "1000";
        std::string error;
        const auto who = resolveInvoker(env, kSock, fs.ops(), lookup(u), &error);
        QVERIFY(who);
        QCOMPARE(who->uid, 1000u);
    }
};

QTEST_GUILESS_MAIN(TestHelperInvoker)
#include "tst_helper_invoker.moc"
