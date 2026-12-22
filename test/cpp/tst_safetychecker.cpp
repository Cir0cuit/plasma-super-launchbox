// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_safetychecker: SafetyChecker::evaluate with FakeFs trees and tool snapshots — one row per code
// that raises it and one where the cause is absent [S01–S14 S17 S20–S23 S29 S31 S33 S34 S41 S42 S43],
// the severities for user items, the approval order (no approval → changed command → changed file),
// sorting, confirmCodes and the never-acknowledged codes, the actions and their conditions, neutral
// signature states, cannot-check:EACCES dropped, mergeHelperChecks with unknown codes, and the
// asynchronous check()/checkFolder()/acknowledge()/refresh() API. The changed command (S38) is tested
// with a real TrustStore and SettingsResolver.

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>

#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fakefs.h"
#include "fixtures.h"
#include "safetychecker.h"
#include "settingsresolver.h"
#include "truststore.h"

using namespace SLB;
using SLB::Test::FakeFs;

namespace
{
constexpr unsigned U = 1000;
constexpr unsigned G = 1000;
const QString kTool = QStringLiteral("/usr/local/bin/tool");

// Root-owned system tree plus a user home.
void baseTree(FakeFs &fs)
{
    fs.addDir("/usr", 0, 0, 0755);
    fs.addDir("/usr/bin", 0, 0, 0755);
    fs.addDir("/usr/local", 0, 0, 0755);
    fs.addDir("/usr/local/bin", 0, 0, 0755);
    fs.addFile("/usr/local/bin/tool", 0, 0, 0755);
    fs.addFile("/usr/bin/python3", 0, 0, 0755);
    fs.addFile("/usr/bin/konsole", 0, 0, 0755);
    fs.addDir("/home", 0, 0, 0755);
    fs.addDir("/home/u", U, G, 0700);
    fs.addDir("/home/u/bin", U, G, 0755);
    fs.addDir("/tmp", 0, 0, 01777);
}

RootItemSpec::Pin pinOf(const FakeFs &fs, const QString &path)
{
    struct stat st{};
    fs.ops().stat(path.toStdString(), &st);
    RootItemSpec::Pin p;
    p.sha256 = QString(64, QLatin1Char('a'));
    p.dev = st.st_dev;
    p.ino = st.st_ino;
    p.size = st.st_size;
    p.mtimeNs = 0;
    p.ctimeNs = 0;
    return p;
}

SafetyInput rootInput(const FakeFs &fs, const QString &path = kTool)
{
    SafetyInput in;
    in.item = SLB::Test::item(path, Kind::Elf);
    in.settings.runAsRoot = true;
    in.settings.elevationMethod = QStringLiteral("pkexec");
    in.settings.workingDir = QStringLiteral("/");
    in.argv = {path};
    in.itemArgIndex = 0;
    in.pin = pinOf(fs, path);
    in.tools = SLB::Test::fakeTools();
    return in;
}

SafetyInput userInput(const QString &path)
{
    SafetyInput in;
    in.item = SLB::Test::item(path, Kind::Elf);
    in.settings.runAsRoot = false;
    in.settings.workingDir = QStringLiteral("/");
    in.argv = {path};
    in.tools = SLB::Test::fakeTools();
    return in;
}

SafetyReport eval(const SafetyInput &in, const FakeFs &fs, const QStringList &acked = {})
{
    return SafetyChecker::evaluate(in, fs.ops(), U, G, [acked](const QString &code) {
        return acked.contains(code);
    });
}

QStringList codes(const SafetyReport &r)
{
    QStringList out;
    for (const Finding &f : r.findings) {
        out << f.code;
    }
    return out;
}

const Finding *find(const SafetyReport &r, const QString &code)
{
    for (const Finding &f : r.findings) {
        if (f.code == code) {
            return &f;
        }
    }
    return nullptr;
}

Severity severityOf(const SafetyReport &r, const QString &code)
{
    const Finding *f = find(r, code);
    return f ? f->severity : Severity::Info;
}
}

class TestSafetyChecker : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void cleanRootItem()
    {
        FakeFs fs;
        baseTree(fs);
        const SafetyReport r = eval(rootInput(fs), fs);
        QVERIFY2(r.findings.isEmpty(), qPrintable(codes(r).join(u' ')));
        QVERIFY(!r.blocked);
        QVERIFY(r.confirmCodes.isEmpty());
        QVERIFY(r.actions.isEmpty());
        QCOMPARE(r.itemKey, kTool);
    }

    void c1_elevation()
    {
        FakeFs fs;
        baseTree(fs);
        SafetyInput in = rootInput(fs);
        in.tools.pkexec.clear();
        SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S20")});
        QCOMPARE(find(r, QStringLiteral("S20"))->args, QStringList{QStringLiteral("pkexec")});
        QVERIFY(r.blocked);
        QVERIFY(r.actions.contains(QStringLiteral("use-method:run0")));

        in = rootInput(fs);
        in.tools.helperInstalled = false;
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S21")});
        QCOMPARE(r.actions, QStringList{QStringLiteral("install-helper")});

        in = rootInput(fs);
        in.tools.pkexecSetuid = false;
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S29")});
        QVERIFY(r.actions.contains(QStringLiteral("use-method:run0")));

        in = rootInput(fs);
        in.settings.elevationMethod = QStringLiteral("kdesu");
        in.tools.kdesu.clear();
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S20")});
        QVERIFY(r.actions.contains(QStringLiteral("install:kdesu")));
        QVERIFY(r.actions.contains(QStringLiteral("use-method:pkexec")));

        // run0 with systemd < 257
        in = rootInput(fs);
        in.settings.elevationMethod = QStringLiteral("run0");
        in.tools.systemdVersion = 256;
        QCOMPARE(codes(eval(in, fs)), QStringList{QStringLiteral("S20")});

        // sudo-nopasswd — S42 while the widget does not allow it, S43 without a NOPASSWD rule
        // (no arguments and no "copy-command": the text points to the Security page),
        // nothing when both are fine
        in = rootInput(fs);
        in.settings.elevationMethod = QStringLiteral("sudo-nopasswd");
        in.tools.sudoNoPasswd = QStringLiteral("available");
        in.tools.sudoersLine = QStringLiteral("alice ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper");
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S42")});
        QVERIFY(r.blocked);
        QVERIFY(r.actions.contains(QStringLiteral("use-method:pkexec")));
        in.tools.sudoNoPasswdAllowed = true;
        QVERIFY2(eval(in, fs).findings.isEmpty(), qPrintable(codes(eval(in, fs)).join(u' ')));
        in.tools.sudoNoPasswd = QStringLiteral("needs-password");
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S43")});
        QCOMPARE(find(r, QStringLiteral("S43"))->args, QStringList{});
        QVERIFY(!r.actions.contains(QStringLiteral("copy-command")));
        QVERIFY(r.actions.contains(QStringLiteral("use-method:pkexec")));

        // a missing elevation method blocks, the path checks still run
        fs.addFile("/usr/local/bin/foreign", 4000001, 4000001, 0755);
        in = rootInput(fs, QStringLiteral("/usr/local/bin/foreign"));
        in.tools.pkexec.clear();
        QCOMPARE(codes(eval(in, fs)), (QStringList{QStringLiteral("S01"), QStringLiteral("S20")}));
    }

    void c2_c3_approval()
    {
        FakeFs fs;
        baseTree(fs);
        SafetyInput in = rootInput(fs);
        in.pin.reset();
        SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S14")});
        QCOMPARE(find(r, QStringLiteral("S14"))->args, QStringList{kTool});
        QCOMPARE(r.actions, QStringList{QStringLiteral("approve")});

        in = rootInput(fs);
        in.pin->size = 99;
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S06")});
        QCOMPARE(find(r, QStringLiteral("S06"))->args, (QStringList{kTool, QStringLiteral("size")}));
        QCOMPARE(r.actions, QStringList{QStringLiteral("reapprove")});

        in = rootInput(fs);
        in.pin->ino += 1;
        QCOMPARE(find(eval(in, fs), QStringLiteral("S06"))->args.value(1), QStringLiteral("inode"));
        // another device number alone (the file system was mounted again): the file is unchanged
        in = rootInput(fs);
        in.pin->dev += 1;
        QVERIFY(!codes(eval(in, fs)).contains(QStringLiteral("S06")));
        in = rootInput(fs);
        in.pin->mtimeNs = 5;
        QCOMPARE(find(eval(in, fs), QStringLiteral("S06"))->args.value(1), QStringLiteral("mtime"));
        in = rootInput(fs);
        in.pin->ctimeNs = 5;
        QCOMPARE(find(eval(in, fs), QStringLiteral("S06"))->args.value(1), QStringLiteral("ctime"));

        // only the first approval row is reported: no pin and a changed file → S14 alone
        in = rootInput(fs);
        in.pin.reset();
        QVERIFY(!codes(eval(in, fs)).contains(QStringLiteral("S06")));
    }

    void c4_rootPathChecks()
    {
        FakeFs fs;
        baseTree(fs);
        // S01 foreign owner: Block, adopt (readable) + open-folder
        fs.addFile("/usr/local/bin/foreign", 4000001, 4000001, 0755);
        SafetyReport r = eval(rootInput(fs, QStringLiteral("/usr/local/bin/foreign")), fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S01")});
        QCOMPARE(find(r, QStringLiteral("S01"))->args, (QStringList{QStringLiteral("/usr/local/bin/foreign"), QStringLiteral("user:#4000001")}));
        QCOMPARE(severityOf(r, QStringLiteral("S01")), Severity::Block);
        QVERIFY(r.actions.contains(QStringLiteral("adopt")));
        QVERIFY(r.actions.contains(QStringLiteral("open-folder")));
        QVERIFY(!r.actions.contains(QStringLiteral("chmod-go-w"))); // not the user's file

        // S02 + chmod-go-w on a directory the user owns; S05 for the user's file
        fs.addDir("/home/u/open", U, G, 0777);
        fs.addFile("/home/u/open/x", U, G, 0755);
        r = eval(rootInput(fs, QStringLiteral("/home/u/open/x")), fs);
        QCOMPARE(codes(r), (QStringList{QStringLiteral("S02"), QStringLiteral("S05")}));
        QCOMPARE(find(r, QStringLiteral("S02"))->args, (QStringList{QStringLiteral("/home/u/open/x"), QStringLiteral("/home/u/open"), QStringLiteral("others")}));
        QCOMPARE(severityOf(r, QStringLiteral("S05")), Severity::Warning);
        QVERIFY(r.actions.contains(QStringLiteral("chmod-go-w")));
        QVERIFY(r.actions.contains(QStringLiteral("adopt")));
        QVERIFY(r.blocked);
        QCOMPARE(r.confirmCodes, QStringList{QStringLiteral("S05")});

        // S03 sticky /tmp, S22 link, S23 ACL (copy-command when owned), S07 noexec, S08 fuse
        fs.addFile("/tmp/mine", U, G, 0755);
        r = eval(rootInput(fs, QStringLiteral("/tmp/mine")), fs);
        QCOMPARE(codes(r), (QStringList{QStringLiteral("S03"), QStringLiteral("S05")}));
        QCOMPARE(severityOf(r, QStringLiteral("S03")), Severity::Warning);

        fs.addSymlink("/usr/local/bin/link", "tool");
        r = eval(rootInput(fs, QStringLiteral("/usr/local/bin/link")), fs);
        QVERIFY(codes(r).contains(QStringLiteral("S22")));
        QCOMPARE(severityOf(r, QStringLiteral("S22")), Severity::Warning);

        fs.addFile("/home/u/bin/acl", U, G, 0755);
        fs.setAcl("/home/u/bin/acl", FakeFs::aclWith(7, 5, 7, 5, {{0x02, 7, 4000003}}));
        r = eval(rootInput(fs, QStringLiteral("/home/u/bin/acl")), fs);
        QVERIFY(codes(r).contains(QStringLiteral("S23")));
        QCOMPARE(find(r, QStringLiteral("S23"))->args.value(1), QStringLiteral("acl-user:#4000003"));
        QVERIFY(r.actions.contains(QStringLiteral("copy-command")));

        fs.addDir("/media", 0, 0, 0755);
        fs.addFile("/media/x", 0, 0, 0755);
        fs.addMount("/media", "vfat", true);
        r = eval(rootInput(fs, QStringLiteral("/media/x")), fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S07")});
        QCOMPARE(severityOf(r, QStringLiteral("S07")), Severity::Block);

        fs.addDir("/net", 0, 0, 0755);
        fs.addFile("/net/x", 0, 0, 0755);
        fs.addMount("/net", "fuse.sshfs");
        r = eval(rootInput(fs, QStringLiteral("/net/x")), fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S08")});
        QCOMPARE(severityOf(r, QStringLiteral("S08")), Severity::Warning);
        QVERIFY(r.actions.contains(QStringLiteral("adopt")));
    }

    void sc2_cannotCheckDropped()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/root", 0, 0, 0700);
        fs.addFile("/root/x", 0, 0, 0755);
        fs.failPath("/root", EACCES);
        SafetyInput in = rootInput(fs, QStringLiteral("/root/x"));
        in.pin.reset();
        const SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S14")}); // the helper decides about /root
    }

    void c5_runnerAndShebang()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt", 0, 0, 0755);
        fs.addFile("/opt/python3", 4000002, 4000002, 0755);
        fs.addFile("/home/u/bin/x.py", U, G, 0644);
        SafetyInput in = rootInput(fs, QStringLiteral("/home/u/bin/x.py"));
        in.argv = {QStringLiteral("/opt/python3"), QStringLiteral("/home/u/bin/x.py")};
        in.itemArgIndex = 1;
        SafetyReport r = eval(in, fs);
        QVERIFY(codes(r).contains(QStringLiteral("S04")));
        QCOMPARE(find(r, QStringLiteral("S04"))->args,
                 (QStringList{QStringLiteral("/opt/python3"), QStringLiteral("/home/u/bin/x.py"), QStringLiteral("user:#4000002")}));
        QCOMPARE(severityOf(r, QStringLiteral("S04")), Severity::Block);
        QVERIFY(r.actions.contains(QStringLiteral("edit-item")));
        // the system interpreter: no S04
        in.argv[0] = QStringLiteral("/usr/bin/python3");
        QVERIFY(!codes(eval(in, fs)).contains(QStringLiteral("S04")));

        // shebang: a real file read (256 bytes), mirrored in the FakeFs
        QTemporaryDir tmp;
        const QString script = tmp.filePath(QStringLiteral("s.sh"));
        QFile f(script);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/usr/bin/env nosuchthing\n");
        f.close();
        fs.addParents(script.toStdString());
        fs.addFile(script.toStdString(), 0, 0, 0755);
        fs.addFile("/usr/bin/env", 0, 0, 0755);
        in = rootInput(fs, script);
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S17")});
        QCOMPARE(find(r, QStringLiteral("S17"))->args, QStringList{QStringLiteral("nosuchthing")});
        QVERIFY(r.blocked);
        // a foreign interpreter in the shebang
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("#!/opt/python3\n");
        f.close();
        r = eval(rootInput(fs, script), fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S04")});
    }

    void c5_runnerThatIsAScript()
    {
        // As in the helper: a runner, an interpreter or env's program that is a script itself is
        // started through the interpreter of its own "#!" line, which runs as root too.
        // (in the runtime directory: a "#!" line below names a file and must fit in 255 bytes; in
        // the fake tree every folder above the files is one only root can write)
        FakeFs fs;
        baseTree(fs);
        fs.setMode("/tmp", 0755);
        fs.addDir("/opt", 0, 0, 0755);
        fs.addFile("/opt/python3", 4000002, 4000002, 0755);
        fs.addFile("/usr/bin/env", 0, 0, 0755);
        QTemporaryDir tmp(qEnvironmentVariable("XDG_RUNTIME_DIR") + QStringLiteral("/sc-XXXXXX"));
        QVERIFY(tmp.isValid());
        fs.setRealRoot(tmp.path().toStdString());
        auto write = [&](const QString &name, const QByteArray &content) {
            const QString path = tmp.filePath(name);
            QFile f(path);
            if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate) || f.write(content) != content.size()) {
                return QString();
            }
            fs.addParents(path.toStdString());
            fs.addFile(path.toStdString(), 0, 0, 0755);
            return path;
        };
        const QString item = write(QStringLiteral("item.txt"), "x\n");
        // a root-owned runner whose own line names another user's file
        const QString tool = write(QStringLiteral("tool"), "#!/opt/python3\n");
        QVERIFY(!item.isEmpty() && !tool.isEmpty());
        SafetyInput in = rootInput(fs, item);
        in.argv = {tool, item};
        in.itemArgIndex = 1;
        SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S04")});
        QCOMPARE(find(r, QStringLiteral("S04"))->args.value(0), QStringLiteral("/opt/python3"));
        QCOMPARE(severityOf(r, QStringLiteral("S04")), Severity::Block);
        QVERIFY(r.blocked);
        // the same file as the interpreter of the item's line, and one level further
        const QString script = write(QStringLiteral("s.sh"), "#!" + tool.toUtf8() + "\n");
        QCOMPARE(codes(eval(rootInput(fs, script), fs)), QStringList{QStringLiteral("S04")});
        const QString outer = write(QStringLiteral("outer.sh"), "#!" + script.toUtf8() + "\n");
        QCOMPARE(codes(eval(rootInput(fs, outer), fs)), QStringList{QStringLiteral("S04")});
        // env's program on the runner's line is not in root's PATH
        QVERIFY(!write(QStringLiteral("tool"), "#!/usr/bin/env nosuchthing\n").isEmpty());
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S17")});
        QCOMPARE(find(r, QStringLiteral("S17"))->args, QStringList{QStringLiteral("nosuchthing")});
        // every file of the chain is protected, and two scripts that name each other: nothing
        QVERIFY(!write(QStringLiteral("tool"), "#!/usr/bin/python3\n").isEmpty());
        QVERIFY(codes(eval(in, fs)).isEmpty());
        QVERIFY(codes(eval(rootInput(fs, outer), fs)).isEmpty());
        QVERIFY(!write(QStringLiteral("tool"), "#!" + script.toUtf8() + "\n").isEmpty());
        QVERIFY(codes(eval(rootInput(fs, script), fs)).isEmpty());
        // an item that runs as the user: only its own line counts
        QVERIFY(!write(QStringLiteral("tool"), "#!/opt/python3\n").isEmpty());
        SafetyInput user = userInput(item);
        user.argv = {tool, item};
        user.itemArgIndex = 1;
        QVERIFY(!codes(eval(user, fs)).contains(QStringLiteral("S04")));
    }

    void hiddenTextInProgramOrItem()
    {
        // As in the helper: the program and the item file of an administrator start are shown in
        // one line (password dialog, log); a name that breaks or reorders that line is refused
        FakeFs fs;
        baseTree(fs);
        for (const QString &name : {QStringLiteral("to\nol"), QStringLiteral("to\u001bol"), QStringLiteral("to\u202eol"), QStringLiteral("to\u2066ol")}) {
            const QString path = QStringLiteral("/usr/local/bin/") + name;
            fs.addFile(path.toStdString(), 0, 0, 0755);
            // the item itself
            SafetyReport r = eval(rootInput(fs, path), fs);
            QCOMPARE(codes(r), QStringList{QStringLiteral("S01")});
            QCOMPARE(find(r, QStringLiteral("S01"))->args, (QStringList{path, QStringLiteral("hidden-text")}));
            QCOMPARE(severityOf(r, QStringLiteral("S01")), Severity::Block);
            QVERIFY(r.blocked);
            // the file a runner opens, and the runner
            SafetyInput in = rootInput(fs, path);
            in.argv = {QStringLiteral("/usr/bin/python3"), path};
            in.itemArgIndex = 1;
            QCOMPARE(codes(eval(in, fs)), QStringList{QStringLiteral("S01")});
            in = rootInput(fs);
            in.argv = {path, kTool};
            in.itemArgIndex = 1;
            QCOMPARE(find(eval(in, fs), QStringLiteral("S01"))->args, (QStringList{path, QStringLiteral("hidden-text")}));
            // an item that runs as the user is not the helper's business
            QVERIFY(!codes(eval(userInput(path), fs)).contains(QStringLiteral("S01")));
        }
        // a joiner (names with emoji) is no such character
        const QString joined = QStringLiteral("/usr/local/bin/a\u200db");
        fs.addFile(joined.toStdString(), 0, 0, 0755);
        QVERIFY(codes(eval(rootInput(fs, joined), fs)).isEmpty());
    }

    void c6_environment()
    {
        FakeFs fs;
        baseTree(fs);
        SafetyInput in = rootInput(fs);
        in.settings.env.insert(QStringLiteral("LD_PRELOAD"), QStringLiteral("/tmp/x.so"));
        in.settings.env.insert(QStringLiteral("FOO"), QStringLiteral("bar"));
        in.settings.env.insert(QStringLiteral("PYTHONPATH"), std::nullopt); // unset: nothing is sent
        SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S12")});
        QCOMPARE(find(r, QStringLiteral("S12"))->args, (QStringList{QStringLiteral("dropped"), QStringLiteral("LD_PRELOAD")}));
        QCOMPARE(severityOf(r, QStringLiteral("S12")), Severity::Info);
        QVERIFY(r.confirmCodes.isEmpty()); // Info never prompts

        in.settings.allowDangerousEnv = true;
        in.settings.env.insert(QStringLiteral("PATH"), QStringLiteral("/evil")); // dropped even now
        r = eval(in, fs);
        QCOMPARE(r.findings.size(), 2);
        QCOMPARE(r.findings[0], (Finding{QStringLiteral("S12"), Severity::Warning, {QStringLiteral("allowed"), QStringLiteral("LD_PRELOAD")}}));
        QCOMPARE(r.findings[1], (Finding{QStringLiteral("S12"), Severity::Info, {QStringLiteral("dropped"), QStringLiteral("PATH")}}));
        QCOMPARE(r.confirmCodes, QStringList{QStringLiteral("S12")});

        // clean env: nothing
        in = rootInput(fs);
        in.settings.env.insert(QStringLiteral("FOO"), QStringLiteral("bar"));
        QVERIFY(eval(in, fs).findings.isEmpty());
    }

    void c7_c8_c9()
    {
        FakeFs fs;
        baseTree(fs);
        SafetyInput in = rootInput(fs);
        in.display.needsXhost = true;
        in.tools.xhost.clear();
        SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S31")});
        QCOMPARE(r.actions, QStringList{QStringLiteral("install:xhost")});
        in.tools.xhost = QStringLiteral("/usr/bin/xhost");
        QVERIFY(eval(in, fs).findings.isEmpty());

        in = rootInput(fs);
        in.settings.elevationMethod = QStringLiteral("kdesu");
        in.tools.kdesuMaySu = true;
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S13")});
        QCOMPARE(severityOf(r, QStringLiteral("S13")), Severity::Info);
        QCOMPARE(r.actions, QStringList{QStringLiteral("use-method:pkexec")});
        in.tools.kdesuMaySu = false;
        QVERIFY(eval(in, fs).findings.isEmpty());

        in = rootInput(fs, QStringLiteral("/usr/bin/konsole"));
        in.display.enabled = true;
        r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S33")});
        QCOMPARE(find(r, QStringLiteral("S33"))->args, QStringList{QStringLiteral("konsole")});
        in.display.enabled = false;
        QVERIFY(eval(in, fs).findings.isEmpty());
    }

    void c10_c11_signatures()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/local/bin/app.AppImage", 0, 0, 0755);
        const QString path = QStringLiteral("/usr/local/bin/app.AppImage");
        SafetyInput in = rootInput(fs, path);
        in.item.kind = Kind::AppImage;
        in.signature.status = SignatureState::Status::Bad;
        SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), QStringList{QStringLiteral("S10")});
        QCOMPARE(severityOf(r, QStringLiteral("S10")), Severity::Block);

        SafetyInput user = userInput(path);
        user.item.kind = Kind::AppImage;
        user.signature.status = SignatureState::Status::Bad;
        r = eval(user, fs, {QStringLiteral("S10")});
        QCOMPARE(severityOf(r, QStringLiteral("S10")), Severity::Warning);
        QCOMPARE(r.confirmCodes, QStringList{QStringLiteral("S10")}); // never acknowledged for user items

        const QString fpNew = QStringLiteral("0A1B2C3D4E5F60718293A4B5C6D7E8F901234567");
        const QString fpOld = QStringLiteral("FFFF2C3D4E5F60718293A4B5C6D7E8F901234567");
        user.signature = SignatureState{SignatureState::Status::Valid, fpNew};
        user.knownSigner = fpOld;
        r = eval(user, fs, {QStringLiteral("S11")});
        QCOMPARE(codes(r), QStringList{QStringLiteral("S11")});
        QCOMPARE(find(r, QStringLiteral("S11"))->args,
                 (QStringList{path, QStringLiteral("0A1B 2C3D 4E5F 6071 8293 A4B5 C6D7 E8F9 0123 4567"),
                              QStringLiteral("FFFF 2C3D 4E5F 6071 8293 A4B5 C6D7 E8F9 0123 4567")}));
        QCOMPARE(r.confirmCodes, QStringList{QStringLiteral("S11")});
        QCOMPARE(r.actions, QStringList{QStringLiteral("trust-new-key")});
        user.knownSigner = fpNew;
        QVERIFY(eval(user, fs).findings.isEmpty());
        user.knownSigner.clear(); // first sight (TOFU): no finding
        QVERIFY(eval(user, fs).findings.isEmpty());

        // neutral states
        for (auto st : {SignatureState::Status::Unsigned, SignatureState::Status::Pending, SignatureState::Status::CannotVerify}) {
            user.signature = SignatureState{st, {}};
            user.knownSigner = fpOld;
            QVERIFY(eval(user, fs).findings.isEmpty());
        }
    }

    void c12_folder()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/home/u/shared", U, G, 0777);
        fs.addFile("/home/u/shared/x", 0, 0, 0755);
        SafetyInput in = rootInput(fs, QStringLiteral("/home/u/shared/x"));
        in.folderRoot = QStringLiteral("/home/u/shared");
        SafetyReport r = eval(in, fs);
        QVERIFY(codes(r).contains(QStringLiteral("S09")));
        QCOMPARE(severityOf(r, QStringLiteral("S09")), Severity::Warning);
        QCOMPARE(find(r, QStringLiteral("S09"))->args, QStringList{QStringLiteral("/home/u/shared")});
        QVERIFY(r.actions.contains(QStringLiteral("chmod-go-w")));

        SafetyInput user = userInput(QStringLiteral("/home/u/shared/x"));
        user.folderRoot = in.folderRoot;
        r = eval(user, fs);
        QCOMPARE(severityOf(r, QStringLiteral("S09")), Severity::Info);
        // the check of the item itself reports the folder as S02 for user items
        QCOMPARE(severityOf(r, QStringLiteral("S02")), Severity::Warning);

        fs.setMode("/home/u/shared", 01777); // sticky: no S09
        QVERIFY(!codes(eval(in, fs)).contains(QStringLiteral("S09")));
    }

    void c13_classificationFindings()
    {
        FakeFs fs;
        baseTree(fs);
        SafetyInput in = userInput(kTool);
        in.item.findings = {Finding{QStringLiteral("S16"), Severity::Warning, {kTool, QStringLiteral("crlf"), QStringLiteral("/bin/sh")}},
                            Finding{QStringLiteral("S26"), Severity::Info, {QStringLiteral("foo")}}};
        const SafetyReport r = eval(in, fs);
        QCOMPARE(codes(r), (QStringList{QStringLiteral("S16"), QStringLiteral("S26")}));
        QCOMPARE(r.confirmCodes, QStringList{QStringLiteral("S16")});
        QVERIFY(r.actions.contains(QStringLiteral("open-folder")));
        // acknowledged once
        QVERIFY(eval(in, fs, {QStringLiteral("S16")}).confirmCodes.isEmpty());
    }

    void c14_workingDirectory()
    {
        FakeFs fs;
        baseTree(fs);
        for (bool root : {true, false}) {
            SafetyInput in = root ? rootInput(fs) : userInput(kTool);
            in.settings.workingDir = QStringLiteral("/no/such/dir");
            SafetyReport r = eval(in, fs);
            QCOMPARE(codes(r), QStringList{QStringLiteral("S34")});
            QCOMPARE(severityOf(r, QStringLiteral("S34")), Severity::Block);
            QCOMPARE(r.actions, QStringList{QStringLiteral("edit-item")});
            in.settings.workingDir = QStringLiteral("/usr/local/bin/tool"); // a file is not a directory
            QCOMPARE(codes(eval(in, fs)), QStringList{QStringLiteral("S34")});
            in.settings.workingDir = QStringLiteral("/home/u");
            QVERIFY(eval(in, fs).findings.isEmpty());
        }
    }

    void c15_userItems()
    {
        FakeFs fs;
        baseTree(fs);
        // S05 and S03 are normal for user items
        fs.addFile("/tmp/mine", U, G, 0755);
        QVERIFY(eval(userInput(QStringLiteral("/tmp/mine")), fs).findings.isEmpty());
        QVERIFY(eval(userInput(QStringLiteral("/home/u/bin/missing")), fs).findings.size() == 1); // S01 missing → Warning
        // S01 foreign owner → Warning (ack once)
        fs.addFile("/usr/local/bin/foreign", 4000001, 4000001, 0755);
        SafetyReport r = eval(userInput(QStringLiteral("/usr/local/bin/foreign")), fs);
        QCOMPARE(severityOf(r, QStringLiteral("S01")), Severity::Warning);
        QVERIFY(!r.blocked);
        QCOMPARE(r.confirmCodes, QStringList{QStringLiteral("S01")});
        QVERIFY(eval(userInput(QStringLiteral("/usr/local/bin/foreign")), fs, {QStringLiteral("S01")}).confirmCodes.isEmpty());
        QVERIFY(!r.actions.contains(QStringLiteral("adopt"))); // adopt is for root items
        // S07: Error when executed directly, Info through an interpreter
        fs.addDir("/media", 0, 0, 0755);
        fs.addFile("/media/x", 0, 0, 0755);
        fs.addMount("/media", "vfat", true);
        r = eval(userInput(QStringLiteral("/media/x")), fs);
        QCOMPARE(severityOf(r, QStringLiteral("S07")), Severity::Error);
        QCOMPARE(r.confirmCodes, QStringList{QStringLiteral("S07")});
        SafetyInput viaInterp = userInput(QStringLiteral("/media/x"));
        viaInterp.argv = {QStringLiteral("/usr/bin/python3"), QStringLiteral("/media/x")};
        viaInterp.itemArgIndex = 1;
        QCOMPARE(severityOf(eval(viaInterp, fs), QStringLiteral("S07")), Severity::Info);
        // S08 and S22: Info
        fs.addSymlink("/usr/local/bin/link", "tool");
        QCOMPARE(severityOf(eval(userInput(QStringLiteral("/usr/local/bin/link")), fs), QStringLiteral("S22")), Severity::Info);
        // S04: Warning
        fs.addDir("/opt", 0, 0, 0755);
        fs.addFile("/opt/python3", 4000002, 4000002, 0755);
        SafetyInput runner = userInput(kTool);
        runner.argv = {QStringLiteral("/opt/python3"), kTool};
        runner.itemArgIndex = 1;
        QCOMPARE(severityOf(eval(runner, fs), QStringLiteral("S04")), Severity::Warning);
    }

    void c16_adoptedCopy()
    {
        const std::string dir = qEnvironmentVariable("SLB_TEST_ADOPT_DIR").toStdString();
        QVERIFY(!dir.empty());
        FakeFs fs;
        baseTree(fs);
        fs.addParents(dir + "/u/x");
        fs.addDir(dir + "/u", 0, 0, 0755);
        fs.addFile(dir + "/u/x", 0, 0, 0755);
        const QString copy = QString::fromStdString(dir + "/u/x");
        QVERIFY(!codes(eval(rootInput(fs, copy), fs)).contains(QStringLiteral("S41")));
        fs.setOwner(dir + "/u/x", U, G); // no longer protected
        SafetyReport r = eval(rootInput(fs, copy), fs);
        QVERIFY(codes(r).contains(QStringLiteral("S41")));
        QCOMPARE(severityOf(r, QStringLiteral("S41")), Severity::Block);
        QVERIFY(r.actions.contains(QStringLiteral("readopt")));
        QVERIFY(r.actions.contains(QStringLiteral("unadopt")));
        QVERIFY(!r.actions.contains(QStringLiteral("adopt"))); // already a copy
        fs.remove(dir + "/u/x");
        QVERIFY(codes(eval(rootInput(fs, copy), fs)).contains(QStringLiteral("S41")));
    }

    void sortingAndConfirmCodes()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/tmp/mine", U, G, 0755);
        SafetyInput in = rootInput(fs, QStringLiteral("/tmp/mine"));
        in.settings.env.insert(QStringLiteral("LD_AUDIT"), QStringLiteral("x"));
        in.settings.workingDir = QStringLiteral("/missing");
        in.item.findings = {Finding{QStringLiteral("S18"), Severity::Warning, {QStringLiteral("/tmp/mine"), QStringLiteral("aarch64"), QStringLiteral("x86_64")}}};
        const SafetyReport r = eval(in, fs, {QStringLiteral("S05")});
        // Block → Error → Warning → Info, then code
        QCOMPARE(codes(r), (QStringList{QStringLiteral("S34"), QStringLiteral("S03"), QStringLiteral("S05"), QStringLiteral("S18"), QStringLiteral("S12")}));
        QVERIFY(r.blocked);
        QCOMPARE(r.confirmCodes, (QStringList{QStringLiteral("S03"), QStringLiteral("S18")})); // S05 acknowledged
    }

    void mergeHelperChecks()
    {
        SafetyChecker checker(nullptr);
        QSignalSpy ready(&checker, &SafetyChecker::reportReady);
        checker.mergeHelperChecks(kTool,
                                  {Finding{QStringLiteral("S01"), Severity::Block, {kTool, QStringLiteral("user:bob")}},
                                   Finding{QStringLiteral("S14"), Severity::Warning, {kTool}},
                                   Finding{QStringLiteral("S99"), Severity::Block, {QStringLiteral("detail")}}});
        QCOMPARE(ready.count(), 1);
        const auto r = checker.report(kTool);
        QVERIFY(r);
        QVERIFY(r->blocked);
        QCOMPARE(codes(*r), (QStringList{QStringLiteral("S01"), QStringLiteral("S99"), QStringLiteral("S14")}));
        QVERIFY(r->actions.contains(QStringLiteral("adopt")));
        QVERIFY(r->actions.contains(QStringLiteral("approve")));
        QVERIFY(r->actions.contains(QStringLiteral("open-folder")));
        QCOMPARE(r->confirmCodes, QStringList{QStringLiteral("S14")});
        QCOMPARE(checker.findings(kTool).size(), 3);
        // merged again: no duplicates
        checker.mergeHelperChecks(kTool, {Finding{QStringLiteral("S01"), Severity::Block, {kTool, QStringLiteral("user:bob")}}});
        QCOMPARE(checker.report(kTool)->findings.size(), 3);
    }

    void asyncCheckAndCache()
    {
        QTemporaryDir tmp;
        const QString file = tmp.filePath(QStringLiteral("x"));
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\n");
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        SafetyChecker checker(nullptr);
        QVERIFY(checker.available());
        QVERIFY(checker.errorText().isEmpty());
        QSignalSpy ready(&checker, &SafetyChecker::reportReady);
        SafetyInput in = userInput(file);
        in.settings.workingDir = QStringLiteral("/no/such/dir");
        std::optional<SafetyReport> got;
        checker.check(in, [&got](SafetyReport r) {
            got = r;
        });
        QVERIFY(!got); // asynchronous
        QTRY_VERIFY(got.has_value());
        QCOMPARE(ready.count(), 1);
        QCOMPARE(codes(*got), QStringList{QStringLiteral("S34")});
        QVERIFY(checker.report(file).has_value());
        const QVariantList list = checker.findings(file);
        QCOMPARE(list.size(), 1);
        const QVariantMap m = list[0].toMap();
        QCOMPARE(m.value(QStringLiteral("code")).toString(), QStringLiteral("S34"));
        QCOMPARE(m.value(QStringLiteral("severity")).toString(), QStringLiteral("block"));
        QCOMPARE(m.value(QStringLiteral("args")).toStringList(), QStringList{QStringLiteral("/no/such/dir")});
        QVERIFY(m.contains(QStringLiteral("text")));
        QCOMPARE(checker.actions(file), QStringList{QStringLiteral("edit-item")});
        checker.refresh();
        QVERIFY(!checker.report(file).has_value());
        QVERIFY(checker.findings(file).isEmpty());
    }

    void acknowledgeUpdatesCache()
    {
        FakeFs fs;
        SafetyChecker checker(nullptr);
        checker.mergeHelperChecks(kTool, {Finding{QStringLiteral("S05"), Severity::Warning, {kTool}},
                                          Finding{QStringLiteral("S11"), Severity::Warning, {kTool, QStringLiteral("a"), QStringLiteral("b")}},
                                          Finding{QStringLiteral("S06"), Severity::Block, {kTool, QStringLiteral("hash")}}});
        QCOMPARE(checker.report(kTool)->confirmCodes, (QStringList{QStringLiteral("S05"), QStringLiteral("S11")}));
        QSignalSpy ready(&checker, &SafetyChecker::reportReady);
        checker.acknowledge(kTool, {QStringLiteral("S05"), QStringLiteral("S11"), QStringLiteral("S06")});
        QCOMPARE(ready.count(), 1);
        QCOMPARE(checker.report(kTool)->confirmCodes, QStringList{QStringLiteral("S11")}); // S11 is never acknowledged
        QVERIFY(checker.report(kTool)->blocked);
    }

    void checkFolderAsync()
    {
        QTemporaryDir tmp;
        const QString open = tmp.filePath(QStringLiteral("open"));
        QDir().mkpath(open);
        QFile::setPermissions(open, QFileDevice::Permissions(0x7777));
        ::chmod(QFile::encodeName(open).constData(), 0777);
        SafetyChecker checker(nullptr);
        QSignalSpy spy(&checker, &SafetyChecker::folderChecked);
        checker.checkFolder(QStringLiteral("f1"), open);
        QVERIFY(spy.wait(5000));
        QCOMPARE(spy.at(0).at(0).toString(), QStringLiteral("f1"));
        const QVariantList list = spy.at(0).at(1).toList();
        QCOMPARE(list.size(), 1);
        QCOMPARE(list[0].toMap().value(QStringLiteral("code")).toString(), QStringLiteral("S09"));
        ::chmod(QFile::encodeName(open).constData(), 0755);
        checker.checkFolder(QStringLiteral("f1"), open);
        QVERIFY(spy.wait(5000));
        QVERIFY(spy.at(1).at(1).toList().isEmpty());
    }

    void c17_commandDigest()
    {
        // S38 with the real TrustStore and SettingsResolver; the approval binds path and command
        QTemporaryDir tmp;
        const QString file = tmp.filePath(QStringLiteral("tool"));
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\n");
        f.close();
        TrustStore trust(tmp.filePath(QStringLiteral("trust.json")));
        SafetyInput in = userInput(file);
        in.settings.runAsRoot = true;
        in.settings.elevationMethod = QStringLiteral("pkexec");
        in.settings.args = {QStringLiteral("--one")};
        QSignalSpy approved(&trust, &TrustStore::rootApproved);
        trust.approveRoot(file, file, Settings::rootCommandDigest(in.settings, in.item, QString()), QJsonObject{{QStringLiteral("args"), QJsonArray{QStringLiteral("--one")}}});
        QVERIFY(approved.wait(5000));
        in.pin = trust.rootPin(file);
        QVERIFY(in.pin);
        SafetyChecker checker(&trust);
        std::optional<SafetyReport> got;
        checker.check(in, [&got](SafetyReport r) {
            got = r;
        });
        QTRY_VERIFY(got.has_value());
        QVERIFY2(!codes(*got).contains(QStringLiteral("S38")) && !codes(*got).contains(QStringLiteral("S14")), qPrintable(codes(*got).join(u' ')));
        in.settings.args = {QStringLiteral("--two")};
        got.reset();
        checker.check(in, [&got](SafetyReport r) {
            got = r;
        });
        QTRY_VERIFY(got.has_value());
        QVERIFY(codes(*got).contains(QStringLiteral("S38")));
        QVERIFY(!codes(*got).contains(QStringLiteral("S06"))); // the changed command before the changed file, only one reported
        QVERIFY(find(*got, QStringLiteral("S38"))->args.value(1).contains(QLatin1String("args")));
        QVERIFY(got->actions.contains(QStringLiteral("reapprove")));
    }
};

QTEST_GUILESS_MAIN(TestSafetyChecker)
#include "tst_safetychecker.moc"
