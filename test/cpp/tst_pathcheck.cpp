// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_pathcheck: checkExecutablePath, checkRunnerPath, checkDirectoryPath, checkFolder and
// shebangTarget over FakeFs trees, plus sha256File/compareFingerprint and a smoke run of
// FsOps::real(). U = 1000, G = 1000 (private group) unless a case says otherwise.

#include <QObject>
#include <QTemporaryDir>
#include <QTest>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "fakefs.h"
#include "pathcheck.h"

using namespace slbsafety;
using SLB::Test::FakeFs;

namespace
{
constexpr unsigned U = 1000;
constexpr unsigned G = 1000;
constexpr unsigned NoGroup = static_cast<unsigned>(-1);

// "code:verdict:path:detail" per issue, so a failure prints the whole list.
QStringList describe(const std::vector<Issue> &issues)
{
    QStringList out;
    for (const Issue &i : issues) {
        const char *v = i.verdict == Verdict::Refuse ? "refuse" : (i.verdict == Verdict::Warn ? "warn" : "ok");
        out << QStringLiteral("%1:%2:%3:%4").arg(QString::fromStdString(i.code), QLatin1String(v), QString::fromStdString(i.path),
                                                  QString::fromStdString(i.detail));
    }
    return out;
}

QStringList codes(const std::vector<Issue> &issues)
{
    QStringList out;
    for (const Issue &i : issues) {
        out << QString::fromStdString(i.code);
    }
    return out;
}

// A small system: / /usr /usr/bin /usr/lib /opt /home (root 0755), /home/u (U 0700), /tmp (1777).
void baseTree(FakeFs &fs)
{
    fs.addDir("/usr", 0, 0, 0755);
    fs.addDir("/usr/bin", 0, 0, 0755);
    fs.addDir("/usr/lib", 0, 0, 0755);
    fs.addDir("/opt", 0, 0, 0755);
    fs.addDir("/home", 0, 0, 0755);
    fs.addDir("/home/u", U, G, 0700);
    fs.addDir("/home/u/bin", U, G, 0755);
    fs.addDir("/tmp", 0, 0, 01777);
    fs.addFile("/usr/bin/tool", 0, 0, 0755);
    fs.addFile("/usr/bin/python3.14", 0, 0, 0755);
    fs.addSymlink("/usr/bin/python3", "python3.14");
}

int memfdWith(const QByteArray &content)
{
    const int fd = memfd_create("shebang", MFD_CLOEXEC);
    if (fd >= 0) {
        (void)::write(fd, content.constData(), static_cast<size_t>(content.size()));
    }
    return fd;
}
}

#define EXPECT_ISSUES(actual, ...)                                                                                                                             \
    do {                                                                                                                                                       \
        const QStringList got_ = describe(actual);                                                                                                             \
        const QStringList want_ = QStringList{__VA_ARGS__};                                                                                                    \
        if (got_ != want_) {                                                                                                                                   \
            qWarning() << "got " << got_;                                                                                                                       \
            qWarning() << "want" << want_;                                                                                                                      \
        }                                                                                                                                                      \
        QCOMPARE(got_, want_);                                                                                                                                 \
    } while (0)

class TestPathCheck : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void t01_rootOwned()
    {
        FakeFs fs;
        baseTree(fs);
        QVERIFY(checkExecutablePath("/usr/bin/tool", U, G, fs.ops()).empty());
        QVERIFY(checkRunnerPath("/usr/bin/tool", U, G, fs.ops()).empty());
    }

    void t02_userOwned()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/home/u/bin/x", U, G, 0755);
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/x", U, G, fs.ops()), "S05:warn:/home/u/bin/x:");
    }

    void t03_foreignOwner()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/opt/x", 1001, 1001, 0755);
        EXPECT_ISSUES(checkExecutablePath("/opt/x", U, G, fs.ops()), "S01:refuse:/opt/x:user:1001");
    }

    void t04_worldWritableFile()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/home/u/bin/x", U, G, 0757);
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/x", U, G, fs.ops()), "S01:refuse:/home/u/bin/x:others", "S05:warn:/home/u/bin/x:");
    }

    void t05_groupWritablePrivateGroup()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/home/u/bin/x", U, 1000, 0775);
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/x", U, G, fs.ops()), "S05:warn:/home/u/bin/x:");
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/x", U, NoGroup, fs.ops()), "S01:refuse:/home/u/bin/x:group:1000", "S05:warn:/home/u/bin/x:");
    }

    void t06_groupWritableRootGroup()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/home/u/bin/x", U, 0, 0775);
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/x", U, NoGroup, fs.ops()), "S05:warn:/home/u/bin/x:");
    }

    void t07_parentForeignOwner()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/d", 1001, 1001, 0755);
        fs.addFile("/opt/d/x", 0, 0, 0755);
        EXPECT_ISSUES(checkExecutablePath("/opt/d/x", U, G, fs.ops()), "S02:refuse:/opt/d:user:1001");
    }

    void t08_parentWorldWritable()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/d", 0, 0, 0777);
        fs.addFile("/opt/d/x", 0, 0, 0755);
        EXPECT_ISSUES(checkExecutablePath("/opt/d/x", U, G, fs.ops()), "S02:refuse:/opt/d:others");
        // group-writable by a shared group
        fs.setMode("/opt/d", 0775);
        fs.setOwner("/opt/d", 0, 100);
        EXPECT_ISSUES(checkExecutablePath("/opt/d/x", U, G, fs.ops()), "S02:refuse:/opt/d:group:100");
    }

    void t09_stickyTmp()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/tmp/mine", U, G, 0755);
        fs.addFile("/tmp/theirs", 1001, 1001, 0755);
        EXPECT_ISSUES(checkExecutablePath("/tmp/mine", U, G, fs.ops()), "S03:warn:/tmp:", "S05:warn:/tmp/mine:");
        EXPECT_ISSUES(checkExecutablePath("/tmp/theirs", U, G, fs.ops()), "S03:warn:/tmp:", "S01:refuse:/tmp/theirs:user:1001");
    }

    void t10_stickySubdirForeign()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/tmp/sub", 1001, 1001, 0755);
        fs.addFile("/tmp/sub/x", 0, 0, 0755);
        EXPECT_ISSUES(checkExecutablePath("/tmp/sub/x", U, G, fs.ops()), "S03:warn:/tmp:", "S02:refuse:/tmp/sub:user:1001");
    }

    void stickyForeignSymlink()
    {
        // a link in a sticky directory can be retargeted by its owner
        FakeFs fs;
        baseTree(fs);
        fs.addSymlink("/tmp/link", "/usr/bin/tool", 1001, 1001);
        EXPECT_ISSUES(checkExecutablePath("/tmp/link", U, G, fs.ops()), "S03:warn:/tmp:", "S01:refuse:/tmp/link:user:1001",
                      "S22:warn:/tmp/link:/usr/bin/tool");
    }

    void t11_aclUser()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/bin/acl", 0, 0, 0775);
        fs.setAcl("/usr/bin/acl", FakeFs::aclWith(7, 5, 7, 5, {{0x02, 7, 1001}}));
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/acl", U, G, fs.ops()), "S23:refuse:/usr/bin/acl:acl-user:1001");
        fs.setAcl("/usr/bin/acl", FakeFs::aclWith(7, 5, 5, 5, {{0x02, 7, 1001}}));
        QVERIFY(checkExecutablePath("/usr/bin/acl", U, G, fs.ops()).empty());
        // the same on a directory of the chain
        fs.addDir("/opt/acldir", 0, 0, 0775);
        fs.addFile("/opt/acldir/x", 0, 0, 0755);
        fs.setAcl("/opt/acldir", FakeFs::aclWith(7, 5, 7, 5, {{0x02, 7, 1001}}));
        EXPECT_ISSUES(checkExecutablePath("/opt/acldir/x", U, G, fs.ops()), "S23:refuse:/opt/acldir:acl-user:1001");
    }

    void t12_maskIsNotGroup()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/bin/m", 0, 50, 0775); // g+w shown in the mode is the ACL mask
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/m", U, G, fs.ops()), "S01:refuse:/usr/bin/m:group:50"); // without an ACL it is group write
        fs.setAcl("/usr/bin/m", FakeFs::aclWith(7, 5, 7, 5, {}));
        QVERIFY(checkExecutablePath("/usr/bin/m", U, G, fs.ops()).empty());
    }

    void t13_aclGroups()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/bin/g", 0, 0, 0775);
        fs.setAcl("/usr/bin/g", FakeFs::aclWith(7, 5, 6, 5, {{0x08, 6, 50}}));
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/g", U, G, fs.ops()), "S23:refuse:/usr/bin/g:acl-group:50");
        fs.setAcl("/usr/bin/g", FakeFs::aclWith(7, 5, 7, 5, {{0x02, 7, U}}));
        QVERIFY(checkExecutablePath("/usr/bin/g", U, G, fs.ops()).empty());
        fs.setAcl("/usr/bin/g", FakeFs::aclWith(7, 5, 7, 5, {{0x08, 7, G}}));
        QVERIFY(checkExecutablePath("/usr/bin/g", U, G, fs.ops()).empty());
        // the user's group without a private group is a shared group
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/g", U, NoGroup, fs.ops()), "S23:refuse:/usr/bin/g:acl-group:1000");
    }

    void t14_badAcl()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/bin/b", 0, 0, 0755);
        std::vector<unsigned char> blob = FakeFs::aclWith(7, 5, 7, 5, {});
        blob.pop_back(); // truncated entry
        fs.setAcl("/usr/bin/b", blob);
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/b", U, G, fs.ops()), "S23:refuse:/usr/bin/b:bad-acl");
        fs.setAcl("/usr/bin/b", {1, 0, 0, 0}); // wrong version
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/b", U, G, fs.ops()), "S23:refuse:/usr/bin/b:bad-acl");
        fs.setAcl("/usr/bin/b", FakeFs::aclBlob({{0x40, 7, 0}})); // unknown tag
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/b", U, G, fs.ops()), "S23:refuse:/usr/bin/b:bad-acl");
    }

    void t15_linkToRootTool()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/tool", 0, 0, 0755);
        fs.addDir("/opt/tool/bin", 0, 0, 0755);
        fs.addFile("/opt/tool/bin/x", 0, 0, 0755);
        fs.addSymlink("/home/u/bin/link", "/opt/tool/bin/x", U, G);
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/link", U, G, fs.ops()), "S22:warn:/home/u/bin/link:/opt/tool/bin/x");
        // the target chain is checked: make /opt/tool foreign
        fs.setOwner("/opt/tool", 1001, 1001);
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/link", U, G, fs.ops()), "S22:warn:/home/u/bin/link:/opt/tool/bin/x",
                      "S02:refuse:/opt/tool:user:1001");
    }

    void t16_linkInWorldWritableDir()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/pub", 0, 0, 0777);
        fs.addSymlink("/opt/pub/link", "/usr/bin/tool");
        EXPECT_ISSUES(checkExecutablePath("/opt/pub/link", U, G, fs.ops()), "S02:refuse:/opt/pub:others", "S22:warn:/opt/pub/link:/usr/bin/tool");
    }

    void t17_threeHops()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/a", 1001, 1001, 0755);
        fs.addSymlink("/home/u/bin/l1", "/opt/a/l2", U, G);
        fs.addSymlink("/opt/a/l2", "../../usr/lib/l3", 1001, 1001);
        fs.addSymlink("/usr/lib/l3", "/usr/bin/tool");
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/l1", U, G, fs.ops()), "S22:warn:/home/u/bin/l1:/usr/bin/tool", "S02:refuse:/opt/a:user:1001");
    }

    void t18_tooManyLinks()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/chain", 0, 0, 0755);
        for (int i = 0; i < 41; ++i) {
            fs.addSymlink("/opt/chain/l" + std::to_string(i), "l" + std::to_string(i + 1));
        }
        fs.addFile("/opt/chain/l41", 0, 0, 0755);
        EXPECT_ISSUES(checkExecutablePath("/opt/chain/l0", U, G, fs.ops()), "S22:warn:/opt/chain/l0:", "S22:refuse:/opt/chain/l0:too-many-links");
        // 40 hops are fine
        EXPECT_ISSUES(checkExecutablePath("/opt/chain/l1", U, G, fs.ops()), "S22:warn:/opt/chain/l1:/opt/chain/l41");
        // a loop
        fs.addSymlink("/opt/la", "lb");
        fs.addSymlink("/opt/lb", "la");
        EXPECT_ISSUES(checkExecutablePath("/opt/la", U, G, fs.ops()), "S22:warn:/opt/la:", "S22:refuse:/opt/la:too-many-links");
    }

    void t19_race()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/bin/other", 0, 0, 0755);
        fs.addSymlink("/opt/l", "/usr/bin/tool");
        fs.setRealpath("/opt/l", "/usr/bin/other");
        EXPECT_ISSUES(checkExecutablePath("/opt/l", U, G, fs.ops()), "S22:warn:/opt/l:/usr/bin/other", "S22:refuse:/opt/l:race");
    }

    void t20_homeLink()
    {
        FakeFs fs;
        fs.addDir("/var", 0, 0, 0755);
        fs.addDir("/var/home", 0, 0, 0755);
        fs.addDir("/var/home/u", U, G, 0700);
        fs.addDir("/var/home/u/bin", U, G, 0755);
        fs.addFile("/var/home/u/bin/x", U, G, 0755);
        fs.addSymlink("/home", "var/home");
        EXPECT_ISSUES(checkExecutablePath("/home/u/bin/x", U, G, fs.ops()), "S05:warn:/var/home/u/bin/x:");
    }

    void t21_mounts()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/mnt", 0, 0, 0755);
        fs.addDir("/mnt/usb", 0, 0, 0755);
        fs.addFile("/mnt/usb/x", 0, 0, 0755);
        fs.addMount("/mnt/usb", "vfat", true);
        EXPECT_ISSUES(checkExecutablePath("/mnt/usb/x", U, G, fs.ops()), "S07:refuse:/mnt/usb/x:/mnt/usb");

        fs.addDir("/mnt/ssh", U, G, 0755);
        fs.addDir("/mnt/ssh/a", U, G, 0755);
        fs.addDir("/mnt/ssh/a/b", U, G, 0755);
        fs.addFile("/mnt/ssh/a/b/x", U, G, 0755);
        fs.addMount("/mnt/ssh", "fuse.sshfs");
        EXPECT_ISSUES(checkExecutablePath("/mnt/ssh/a/b/x", U, G, fs.ops()), "S05:warn:/mnt/ssh/a/b/x:", "S08:warn:/mnt/ssh:fuse.sshfs");

        fs.addDir("/net", 0, 0, 0755);
        fs.addDir("/net/share", 0, 0, 0755);
        fs.addFile("/net/share/x", 0, 0, 0755);
        fs.addMount("/net", "nfs4");
        EXPECT_ISSUES(checkExecutablePath("/net/share/x", U, G, fs.ops()), "S08:warn:/net:nfs4");

        // fuseblk (ntfs-3g, local disk) is not a network/FUSE-remote type
        fs.addMount("/net", "fuseblk");
        QVERIFY(checkExecutablePath("/net/share/x", U, G, fs.ops()).empty());
    }

    void t22_eaccesParent()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/secret", 0, 0, 0700);
        fs.addFile("/opt/secret/x", 0, 0, 0755);
        fs.failPath("/opt/secret", EACCES);
        const auto issues = checkExecutablePath("/opt/secret/x", U, G, fs.ops());
        QVERIFY2(describe(issues).contains("S02:refuse:/opt/secret:cannot-check:EACCES"), qPrintable(describe(issues).join(u' ')));
        for (const Issue &i : issues) {
            QVERIFY2(i.detail.rfind("cannot-check:EACCES", 0) == 0, i.detail.c_str());
        }
    }

    void t23_missingDirRelative()
    {
        FakeFs fs;
        baseTree(fs);
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/nothing", U, G, fs.ops()), "S01:refuse:/usr/bin/nothing:missing");
        EXPECT_ISSUES(checkExecutablePath("/usr/bin", U, G, fs.ops()), "S01:refuse:/usr/bin:not-regular");
        EXPECT_ISSUES(checkExecutablePath("bin/tool", U, G, fs.ops()), "S01:refuse:bin/tool:not-absolute");
        EXPECT_ISSUES(checkExecutablePath("", U, G, fs.ops()), "S01:refuse::not-absolute");
        fs.addFifo("/tmp/fifo", U, G, 0644);
        EXPECT_ISSUES(checkExecutablePath("/tmp/fifo", U, G, fs.ops()), "S03:warn:/tmp:", "S01:refuse:/tmp/fifo:not-regular");
        // a missing parent
        EXPECT_ISSUES(checkExecutablePath("/no/such/dir/x", U, G, fs.ops()), "S01:refuse:/no/such/dir/x:missing");
        // a dangling link
        fs.addSymlink("/opt/dangling", "/usr/bin/gone");
        EXPECT_ISSUES(checkExecutablePath("/opt/dangling", U, G, fs.ops()), "S22:warn:/opt/dangling:", "S01:refuse:/opt/dangling:missing");
    }

    void t24_runnerSystemLink()
    {
        FakeFs fs;
        baseTree(fs);
        QVERIFY(checkRunnerPath("/usr/bin/python3", U, G, fs.ops()).empty());
        // the executable variant reports the link
        EXPECT_ISSUES(checkExecutablePath("/usr/bin/python3", U, G, fs.ops()), "S22:warn:/usr/bin/python3:/usr/bin/python3.14");
    }

    void t25_runnerVenv()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/home/u/venv", U, G, 0755);
        fs.addDir("/home/u/venv/bin", U, G, 0755);
        fs.addSymlink("/home/u/venv/bin/python", "/usr/bin/python3.14", U, G);
        EXPECT_ISSUES(checkRunnerPath("/home/u/venv/bin/python", U, G, fs.ops()), "S05:warn:/home/u:");
    }

    void t26_runnerForeign()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/opt/runner", 1001, 1001, 0755);
        EXPECT_ISSUES(checkRunnerPath("/opt/runner", U, G, fs.ops()), "S04:refuse:/opt/runner:user:1001");
        fs.addDir("/opt/w", 0, 0, 0777);
        fs.addFile("/opt/w/r", 0, 0, 0755);
        EXPECT_ISSUES(checkRunnerPath("/opt/w/r", U, G, fs.ops()), "S04:refuse:/opt/w:others");
        // runners keep S03/S05/S23
        fs.addFile("/tmp/r", U, G, 0755);
        EXPECT_ISSUES(checkRunnerPath("/tmp/r", U, G, fs.ops()), "S03:warn:/tmp:", "S05:warn:/tmp/r:");
        // a runner link loop is S04, never S22
        fs.addSymlink("/opt/la", "lb");
        fs.addSymlink("/opt/lb", "la");
        EXPECT_ISSUES(checkRunnerPath("/opt/la", U, G, fs.ops()), "S04:refuse:/opt/la:too-many-links");
    }

    void t27_tooDeep()
    {
        FakeFs fs;
        std::string path;
        for (int i = 0; i < 65; ++i) {
            path += "/d";
        }
        EXPECT_ISSUES(checkExecutablePath(path, U, G, fs.ops()), QStringLiteral("S02:refuse:%1:too-deep").arg(QString::fromStdString(path)));
        // 64 components are walked
        std::string ok = "";
        for (int i = 0; i < 63; ++i) {
            ok += "/d";
            fs.addDir(ok, 0, 0, 0755);
        }
        ok += "/f";
        fs.addFile(ok, 0, 0, 0755);
        QVERIFY(checkExecutablePath(ok, U, G, fs.ops()).empty());
    }

    void t28_checkFolder()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/a", 0, 0, 0777);
        fs.addDir("/opt/b", 0, 0, 01777);
        fs.addDir("/opt/c", 0, 0, 0755);
        EXPECT_ISSUES(checkFolder("/opt/a", fs.ops()), "S09:warn:/opt/a:");
        QVERIFY(checkFolder("/opt/b", fs.ops()).empty());
        QVERIFY(checkFolder("/opt/c", fs.ops()).empty());
        QVERIFY(checkFolder("/opt/missing", fs.ops()).empty());
        // links are followed
        fs.addSymlink("/opt/linkToA", "a");
        EXPECT_ISSUES(checkFolder("/opt/linkToA", fs.ops()), "S09:warn:/opt/linkToA:");
    }

    void t29_deterministicOrder()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/a", 1001, 1001, 0777);
        fs.addDir("/opt/a/b", 0, 50, 0775);
        fs.addSymlink("/opt/a/b/l", "/tmp/x");
        fs.addFile("/tmp/x", 1002, 1002, 0757);
        fs.setAcl("/tmp/x", FakeFs::aclWith(7, 5, 7, 7, {{0x02, 7, 1003}}));
        const auto first = describe(checkExecutablePath("/opt/a/b/l", U, G, fs.ops()));
        const auto second = describe(checkExecutablePath("/opt/a/b/l", U, G, fs.ops()));
        QCOMPARE(first, second);
        // written chain first, then link hops, target chain, file, mounts
        QCOMPARE(first,
                 (QStringList{"S02:refuse:/opt/a:user:1001", "S02:refuse:/opt/a/b:group:50", "S22:warn:/opt/a/b/l:/tmp/x", "S03:warn:/tmp:",
                              "S01:refuse:/tmp/x:user:1002", "S23:refuse:/tmp/x:acl-user:1003"}));
    }

    void t31_directoryPath()
    {
        // checkDirectoryPath: the directory rules on a folder and every parent
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/data", 0, 0, 0755);
        QVERIFY(checkDirectoryPath("/opt/data", 0, NoGroup, fs.ops()).empty());
        EXPECT_ISSUES(checkDirectoryPath("/home/u/bin", 0, NoGroup, fs.ops()), "S02:refuse:/home/u:user:1000", "S02:refuse:/home/u/bin:user:1000");
        EXPECT_ISSUES(checkDirectoryPath("/tmp", 0, NoGroup, fs.ops()), "S03:warn:/tmp:");
        EXPECT_ISSUES(checkDirectoryPath("/opt/gone", 0, NoGroup, fs.ops()), "S02:refuse:/opt/gone:missing");
        EXPECT_ISSUES(checkDirectoryPath("/usr/bin/tool", 0, NoGroup, fs.ops()), "S02:refuse:/usr/bin/tool:not-directory");
        // a network or FUSE file system on the way is S08, named by its first folder as for a file;
        // what it shows as root's can be changed from outside this computer
        fs.addDir("/net", 0, 0, 0755);
        fs.addDir("/net/share", 0, 0, 0755);
        fs.addDir("/net/share/tools", 0, 0, 0755);
        fs.addMount("/net/share", "cifs");
        EXPECT_ISSUES(checkDirectoryPath("/net/share/tools", 0, NoGroup, fs.ops()), "S08:warn:/net/share:cifs");
        EXPECT_ISSUES(checkDirectoryPath("/net/share", 0, NoGroup, fs.ops()), "S08:warn:/net/share:cifs");
        QVERIFY(checkDirectoryPath("/net", 0, NoGroup, fs.ops()).empty());
        fs.addSymlink("/opt/tools", "/net/share/tools");
        EXPECT_ISSUES(checkDirectoryPath("/opt/tools", 0, NoGroup, fs.ops()), "S08:warn:/net/share:cifs");
        // a noexec mount says nothing about a folder, and a local file system is none
        fs.addMount("/net/share", "ext4", true);
        QVERIFY(checkDirectoryPath("/net/share/tools", 0, NoGroup, fs.ops()).empty());
    }

    void t32_linkAmongDirectories()
    {
        // a link among the directories that leads through another link: every place it passes
        // through is examined, not only the folder it ends in
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/opt/app", 0, 0, 0755);
        fs.addDir("/opt/app-1.2", 0, 0, 0755);
        fs.addFile("/opt/app-1.2/tool", 0, 0, 0755);
        fs.addDir("/home/bob", 1001, 1001, 0755);
        fs.addSymlink("/home/bob/rel", "/opt/app-1.2", 1001, 1001);
        fs.addSymlink("/opt/app/current", "/home/bob/rel");
        EXPECT_ISSUES(checkExecutablePath("/opt/app/current/tool", U, G, fs.ops()), "S02:refuse:/home/bob:user:1001");
        EXPECT_ISSUES(checkRunnerPath("/opt/app/current/tool", U, G, fs.ops()), "S04:refuse:/home/bob:user:1001");
        // the same through the user's own folder: fine for a start with a password (the runner
        // variant says whose folder it is), refused where only root counts (an approval)
        fs.addSymlink("/home/u/rel", "/opt/app-1.2", U, G);
        fs.addSymlink("/opt/app/mine", "/home/u/rel");
        QVERIFY(checkExecutablePath("/opt/app/mine/tool", U, G, fs.ops()).empty());
        EXPECT_ISSUES(checkRunnerPath("/opt/app/mine/tool", U, G, fs.ops()), "S05:warn:/home/u:");
        EXPECT_ISSUES(checkRunnerPath("/opt/app/mine/tool", 0, NoGroup, fs.ops()), "S04:refuse:/home/u:user:1000");
        // a hop whose own directories are reached through a link
        fs.addSymlink("/opt/bobs", "/home/bob");
        fs.addSymlink("/opt/app/indirect", "/opt/bobs/rel");
        EXPECT_ISSUES(checkExecutablePath("/opt/app/indirect/tool", U, G, fs.ops()), "S02:refuse:/home/bob:user:1001");
        // a hop in a folder where everybody can create files, made by somebody else
        fs.addSymlink("/tmp/rel", "/opt/app-1.2", 1001, 1001);
        fs.addSymlink("/opt/app/shared", "/tmp/rel");
        EXPECT_ISSUES(checkExecutablePath("/opt/app/shared/tool", U, G, fs.ops()), "S03:warn:/tmp:", "S02:refuse:/tmp/rel:user:1001");
        // the same below a link to that folder: what a hop finds in a sticky folder must be trusted
        fs.addSymlink("/opt/scratch", "/tmp");
        fs.addSymlink("/opt/app/nested", "/opt/scratch/rel");
        EXPECT_ISSUES(checkExecutablePath("/opt/app/nested/tool", U, G, fs.ops()), "S03:warn:/tmp:", "S02:refuse:/opt/scratch/rel:user:1001");
        // chains that only root can change stay quiet, relative targets included
        fs.addSymlink("/opt/app/stable", "direct");
        fs.addSymlink("/opt/app/direct", "../app-1.2");
        QVERIFY(checkExecutablePath("/opt/app/stable/tool", U, G, fs.ops()).empty());
        QVERIFY(checkRunnerPath("/opt/app/stable/tool", 0, NoGroup, fs.ops()).empty());
        // a loop and a dangling link among the directories
        fs.addSymlink("/opt/la", "lb");
        fs.addSymlink("/opt/lb", "la");
        const QStringList loop = describe(checkExecutablePath("/opt/la/tool", U, G, fs.ops()));
        QVERIFY2(loop.contains(QStringLiteral("S02:refuse:/opt/la:too-many-links")), qPrintable(loop.join(u' ')));
        fs.addSymlink("/opt/app/broken", "/opt/nowhere");
        EXPECT_ISSUES(checkExecutablePath("/opt/app/broken/tool", U, G, fs.ops()), "S01:refuse:/opt/app/broken/tool:missing");
    }

    void costBound()
    {
        // lstat/stat calls stay bounded (a few per component)
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/home/u/bin/x", U, G, 0755);
        const int before = fs.calls();
        (void)checkExecutablePath("/home/u/bin/x", U, G, fs.ops());
        QVERIFY2(fs.calls() - before < 64, qPrintable(QString::number(fs.calls() - before)));
    }

    void t30_shebang_data()
    {
        QTest::addColumn<QByteArray>("content");
        QTest::addColumn<bool>("hasShebang");
        QTest::addColumn<QString>("interpreter");
        QTest::addColumn<QString>("program");
        QTest::addColumn<bool>("found");
        QTest::newRow("sh") << QByteArray("#!/bin/sh\necho\n") << true << "/bin/sh" << "" << true;
        QTest::newRow("sh with arg") << QByteArray("#! /bin/bash -e\n") << true << "/bin/bash" << "" << true;
        QTest::newRow("env python3") << QByteArray("#!/usr/bin/env python3\n") << true << "/usr/bin/env" << "/usr/bin/python3" << true;
        QTest::newRow("env -S") << QByteArray("#!/usr/bin/env -S python3 -u\n") << true << "/usr/bin/env" << "/usr/bin/python3" << true;
        QTest::newRow("env -i -u X --") << QByteArray("#!/usr/bin/env -i -u X -- prog\n") << true << "/usr/bin/env" << "/usr/local/bin/prog" << true;
        QTest::newRow("env assignment") << QByteArray("#!/usr/bin/env -S FOO=1 python3\n") << true << "/usr/bin/env" << "/usr/bin/python3" << true;
        QTest::newRow("env absolute") << QByteArray("#!/usr/bin/env /opt/x/run\n") << true << "/usr/bin/env" << "/opt/x/run" << false;
        QTest::newRow("crlf") << QByteArray("#!/bin/bash\r\necho\r\n") << true << "/bin/bash" << "" << true;
        QTest::newRow("crlf env") << QByteArray("#!/usr/bin/env python3\r\n") << true << "/usr/bin/env" << "/usr/bin/python3" << true;
        QTest::newRow("no shebang") << QByteArray("echo hi\n") << false << "" << "" << true;
        QTest::newRow("elf") << QByteArray("\x7f" "ELF\x02\x01\x01", 7) << false << "" << "" << true;
        QTest::newRow("empty file") << QByteArray() << false << "" << "" << true;
        QTest::newRow("not in path") << QByteArray("#!/usr/bin/env nosuch\n") << true << "/usr/bin/env" << "nosuch" << false;
        QTest::newRow("env only") << QByteArray("#!/usr/bin/env\n") << true << "/usr/bin/env" << "" << false;
        QTest::newRow("hash bang only") << QByteArray("#!\n") << true << "" << "" << true;
        QTest::newRow("300 bytes") << (QByteArray("#!/usr/bin/env ") + QByteArray(285, 'a') + "\n") << true << "/usr/bin/env" << QString(241, QLatin1Char('a'))
                                   << false;
    }
    void t30_shebang()
    {
        QFETCH(QByteArray, content);
        QFETCH(bool, hasShebang);
        QFETCH(QString, interpreter);
        QFETCH(QString, program);
        QFETCH(bool, found);
        FakeFs fs;
        baseTree(fs);
        fs.addDir("/usr/local", 0, 0, 0755);
        fs.addDir("/usr/local/bin", 0, 0, 0755);
        fs.addFile("/usr/local/bin/prog", 0, 0, 0755);
        fs.addFile("/usr/bin/notexec", 0, 0, 0644);
        const int fd = memfdWith(content);
        QVERIFY(fd >= 0);
        QCOMPARE(::lseek(fd, 3, SEEK_SET), off_t(3));
        const auto t = shebangTarget(fd, kRootPath, fs.ops());
        QCOMPARE(::lseek(fd, 0, SEEK_CUR), off_t(3)); // pread: offset unchanged
        ::close(fd);
        QCOMPARE(t.has_value(), hasShebang);
        if (!t) {
            return;
        }
        QCOMPARE(QString::fromStdString(t->interpreter), interpreter);
        QCOMPARE(QString::fromStdString(t->program), program);
        QCOMPARE(t->programFound, found);
    }

    void envArguments()
    {
        // how GNU env reads its arguments: assignments, -C and -S forms included
        using V = std::vector<std::string>;
        auto parse = [](const V &args) {
            return parseEnvArguments(args);
        };
        auto e = parse({"-i", "-u", "X", "A=1", "B=/x", "prog", "C=2", "-v"});
        QCOMPARE(e.assignments, (V{"A=1", "B=/x"}));
        QVERIFY(e.folders.empty());
        QCOMPARE(e.words.at(e.program), std::string("prog"));
        QVERIFY(!e.split && !e.unclear);
        e = parse({"-C", "/srv", "--chdir=/a", "--chdir", "/b", "-iC/c", "--ch=/d", "prog"});
        QCOMPARE(e.folders, (V{"/srv", "/a", "/b", "/c", "/d"}));
        QCOMPARE(e.words.at(e.program), std::string("prog"));
        // -S splits its text and reads options on in it, attached or not, short or long
        e = parse({"-S", "-i -C /srv PYTHONPATH=/x python3 -u", "script"});
        QVERIFY(e.split && !e.unclear);
        QCOMPARE(e.folders, V{"/srv"});
        QCOMPARE(e.assignments, V{"PYTHONPATH=/x"});
        QCOMPARE(e.words.at(e.program), std::string("python3"));
        QCOMPARE(V(e.words.begin() + static_cast<std::ptrdiff_t>(e.program) + 1, e.words.end()), (V{"-u", "script"}));
        e = parse({"-SPYTHONPATH=/x python3"});
        QCOMPARE(e.assignments, V{"PYTHONPATH=/x"});
        QCOMPARE(e.words.at(e.program), std::string("python3"));
        e = parse({"--split-string=A=1 prog"});
        QCOMPARE(e.assignments, V{"A=1"});
        e = parse({"-vS", "A=1 prog"});
        QCOMPARE(e.assignments, V{"A=1"});
        // "--" ends the options, assignments may still follow; "-" is -i
        e = parse({"--", "-C", "x"});
        QCOMPARE(e.words.at(e.program), std::string("-C"));
        e = parse({"-", "A=1", "prog"});
        QCOMPARE(e.assignments, V{"A=1"});
        // after the first assignment nothing is an option any more
        e = parse({"A=1", "-C", "/x"});
        QVERIFY(e.folders.empty());
        QCOMPARE(e.words.at(e.program), std::string("-C"));
        // no program: env prints the environment, or --help / --version
        QCOMPARE(parse({"A=1"}).program, std::size_t(1));
        QCOMPARE(parse({"--version", "prog"}).program, std::size_t(2));
        QCOMPARE(parse({"--he", "prog"}).program, std::size_t(2));
        // what is not modelled: unknown and ambiguous options, -S text with quotes, escapes, $, '#'
        for (const V &unclear : {V{"--frob", "p"}, V{"--d", "p"}, V{"--i", "p"}, V{"-x", "p"}, V{"-C"}, V{"--chdir"}, V{"-S", "p 'a b'"},
                                 V{"-S", "p \"a\""}, V{"-S", "p a\\_b"}, V{"-S", "p ${HOME}/x"}, V{"-S", "p #c"}, V{"--null=1", "p"}}) {
            const auto u = parse(unclear);
            QVERIFY2(u.unclear, unclear.front().c_str());
            QCOMPARE(u.program, u.words.size());
        }
        // unique prefixes of long options
        e = parse({"--ignore-e", "--un=X", "--c", "/srv", "prog"});
        QVERIFY(!e.unclear);
        QCOMPARE(e.folders, V{"/srv"});
        QCOMPARE(e.words.at(e.program), std::string("prog"));
        e = parse({"--block-signal", "--default-signal=INT", "prog"});
        QVERIFY(!e.unclear);
        QCOMPARE(e.words.at(e.program), std::string("prog"));
    }

    void shebangWordsForTheApproval()
    {
        // what a shebang line hands on besides the program: env's variables and folders, the
        // options, and whether env would read it in a way not modelled
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/bin/python3", 0, 0, 0755);
        fs.addFile("/usr/bin/perl", 0, 0, 0755);
        auto target = [&fs](const QByteArray &content) {
            const int fd = memfdWith(content);
            const auto t = shebangTarget(fd, kRootPath, fs.ops());
            ::close(fd);
            return t.value_or(ShebangTarget());
        };
        auto t = target("#!/usr/bin/env -S -C /home/u PYTHONPATH=/home/u/m python3 -X dev\n");
        QCOMPARE(t.program, std::string("/usr/bin/python3"));
        QCOMPARE(t.envAssignments, std::vector<std::string>{"PYTHONPATH=/home/u/m"});
        QCOMPARE(t.envFolders, std::vector<std::string>{"/home/u"});
        QCOMPARE(t.options, (std::vector<std::string>{"-X", "dev"}));
        QVERIFY(!t.unclear);
        t = target("#!/usr/bin/perl -w -I/home/u/lib\n");
        QCOMPARE(t.interpreter, std::string("/usr/bin/perl"));
        QCOMPARE(t.options, (std::vector<std::string>{"-w", "-I/home/u/lib"}));
        QVERIFY(t.envAssignments.empty());
        t = target("#!/usr/bin/env -S python3 -c 'import mod'\n");
        QVERIFY(t.unclear);
        QCOMPARE(t.program, std::string("/usr/bin/python3"));
        t = target("#!/usr/bin/env --frob python3\n");
        QVERIFY(t.unclear);
        QVERIFY(!t.programFound);
    }

    void shebangNotExecutableInPath()
    {
        FakeFs fs;
        baseTree(fs);
        fs.addFile("/usr/bin/data", 0, 0, 0644);
        const int fd = memfdWith("#!/usr/bin/env data\n");
        const auto t = shebangTarget(fd, kRootPath, fs.ops());
        ::close(fd);
        QVERIFY(t);
        QVERIFY(!t->programFound);
    }

    void sha256()
    {
        const int empty = memfdWith(QByteArray());
        QCOMPARE(QString::fromStdString(sha256File(empty)), QStringLiteral("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        ::close(empty);
        const int abc = memfdWith("abc");
        QCOMPARE(QString::fromStdString(sha256File(abc)), QStringLiteral("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        ::close(abc);
        const int two = memfdWith("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        QCOMPARE(QString::fromStdString(sha256File(two)), QStringLiteral("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
        ::close(two);
        // one million 'a' (crosses many blocks and the read buffer)
        const int big = memfdWith(QByteArray(1000000, 'a'));
        QCOMPARE(QString::fromStdString(sha256File(big)), QStringLiteral("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
        ::close(big);
    }

    void fingerprint()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QByteArray path = dir.filePath(QStringLiteral("f")).toLocal8Bit();
        {
            const int w = ::open(path.constData(), O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
            QVERIFY(w >= 0);
            QCOMPARE(::write(w, "hello", 5), ssize_t(5));
            ::close(w);
        }
        const int fd = ::open(path.constData(), O_RDONLY | O_CLOEXEC);
        struct stat st{};
        QCOMPARE(::fstat(fd, &st), 0);
        const std::string hash = sha256File(fd);
        const long long mt = static_cast<long long>(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec;
        const long long ct = static_cast<long long>(st.st_ctim.tv_sec) * 1000000000LL + st.st_ctim.tv_nsec;
        const auto dev = static_cast<unsigned long long>(st.st_dev);
        const auto ino = static_cast<unsigned long long>(st.st_ino);
        QCOMPARE(compareFingerprint(fd, st, hash, dev, ino, 5, mt, ct), std::string());
        QCOMPARE(compareFingerprint(fd, st, hash, dev, ino + 1, 5, mt, ct), std::string("inode"));
        // the device number changes with the mount (reboot, replug): not a change of the file
        QCOMPARE(compareFingerprint(fd, st, hash, dev + 1, ino, 5, mt, ct), std::string());
        QCOMPARE(compareFingerprint(fd, st, std::string(64, '0'), dev + 1, ino, 5, mt, ct), std::string("hash"));
        QCOMPARE(compareFingerprint(fd, st, hash, dev, ino, 6, mt, ct), std::string("size"));
        QCOMPARE(compareFingerprint(fd, st, hash, dev, ino, 5, mt + 1, ct), std::string("mtime"));
        QCOMPARE(compareFingerprint(fd, st, hash, dev, ino, 5, mt, ct + 1), std::string("ctime"));
        QCOMPARE(compareFingerprint(fd, st, std::string(64, '0'), dev, ino, 5, mt, ct), std::string("hash"));
        ::close(fd);
    }

    void realOps()
    {
        // FsOps::real on the test home: user-owned files give S05, nothing crashes
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString file = dir.filePath(QStringLiteral("x"));
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\n");
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        const FsOps ops = FsOps::real();
        const auto issues = checkExecutablePath(file.toStdString(), ::getuid(), NoGroup, ops);
        QVERIFY2(codes(issues).contains(QStringLiteral("S05")), qPrintable(describe(issues).join(u' ')));
        QVERIFY(!ops.mountFsType("/").empty());
        QVERIFY(checkExecutablePath("/bin/sh", ::getuid(), NoGroup, ops).size() <= 1); // at most the /bin → usr/bin link
        QVERIFY(checkRunnerPath("/bin/sh", ::getuid(), NoGroup, ops).empty());
        QCOMPARE(ops.readlink(file.toStdString()), std::string());
        QVERIFY(ops.aclAccess(file.toStdString()).empty());
    }
};

QTEST_GUILESS_MAIN(TestPathCheck)
#include "tst_pathcheck.moc"
