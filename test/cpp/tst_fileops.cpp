// SPDX-License-Identifier: GPL-2.0-or-later
//
// FileOps (runs on the private session bus):
//  * makeExecutable: u+x always, g+x / o+x only where g+r / o+r is set, one finished() per path;
//  * removeWriteForOthers: o-w always, g-w unless the group is the private group, only the owner,
//    never through a symlink, never recursive, directories too;
//  * copyInto / moveInto through KIO into a scratch folder (name clashes renamed, missing folder,
//    names that are not valid UTF-8 refused);
//  * openContainingFolder / openUrl / openFile reach only the fake-open stub: initTestCase
//    registers $XDG_DATA_HOME/applications/slb-fake-open.desktop as the default handler for
//    inode/directory, text/plain and http(s) in $XDG_CONFIG_HOME/mimeapps.list, and writes an
//    applications menu with every application to $XDG_CONFIG_HOME/menus (KService of KF 6.13,
//    Debian 13, finds desktop files only through that menu, and a host without Plasma has none).
//    Each of these tests first asks KService for the handler of its MIME type and is skipped,
//    with the reason, unless that is the fake opener: a host where the registration does not take
//    (no handler at all, or a real application winning) neither fails nor opens a real window;
//  * copyToClipboard.

#include <QClipboard>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>
#include <QUrl>

#include <KApplicationTrader>
#include <KService>
#include <KSycoca>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fileops.h"
#include "fixtures.h"
#include "stubtools.h"

using namespace SLB;
using SLB::Test::TempTree;

namespace
{
int modeOf(const QString &path)
{
    struct stat st{};
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0) {
        return -1;
    }
    return int(st.st_mode & 07777);
}

void setMode(const QString &path, int mode)
{
    ::chmod(QFile::encodeName(path).constData(), mode_t(mode));
}

gid_t groupOf(const QString &path)
{
    struct stat st{};
    ::stat(QFile::encodeName(path).constData(), &st);
    return st.st_gid;
}

QList<QVariantList> results(const QSignalSpy &spy)
{
    QList<QVariantList> out;
    for (const QList<QVariant> &args : spy) {
        out << args;
    }
    return out;
}

/// Waits for `count` finished() signals (fails the test function on timeout).
#define WAIT_FINISHED(watched, wanted) QTRY_VERIFY_WITH_TIMEOUT((watched).size() >= (wanted), 15000)

/// Why KIO would not reach the fake opener for `mimeType` ("" when it would).
QString handlerProblem(const QString &mimeType)
{
    KSycoca::self()->ensureCacheValid();
    const KService::Ptr service = KApplicationTrader::preferredService(mimeType);
    if (!service) {
        return QStringLiteral("no application handles %1 on this host (KService found no handler)").arg(mimeType);
    }
    if (service->storageId() != QLatin1String("slb-fake-open.desktop")) {
        return QStringLiteral("%1 resolves to %2, not the fake opener").arg(mimeType, service->storageId());
    }
    return QString();
}

/// Skips the test function, with the reason, unless `mimeType` opens with the fake opener.
#define SKIP_WITHOUT_FAKE_HANDLER(mimeType)                                                                                                          \
    do {                                                                                                                                             \
        const QString problem = handlerProblem(QStringLiteral(mimeType));                                                                            \
        if (!problem.isEmpty()) {                                                                                                                    \
            QSKIP(qPrintable(QStringLiteral("needs a handler for %1 (the fake opener): %2").arg(QStringLiteral(mimeType), problem)));                \
        }                                                                                                                                            \
    } while (false)
}

class TestFileOps : public QObject
{
    Q_OBJECT

private:
    TempTree m_tree;

private Q_SLOTS:
    void initTestCase()
    {
        QVERIFY(!qEnvironmentVariable("SLB_TEST_PRIVATE_BUS").isEmpty()); // DBUS test: private bus only
        const QString stubs = qEnvironmentVariable("SLB_TEST_STUBS");
        QVERIFY(QFileInfo(stubs + QStringLiteral("/fake-open")).isExecutable());
        const QString apps = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/applications");
        QVERIFY(QDir().mkpath(apps));
        QFile desktop(apps + QStringLiteral("/slb-fake-open.desktop"));
        QVERIFY(desktop.open(QIODevice::WriteOnly | QIODevice::Truncate));
        desktop.write("[Desktop Entry]\nType=Application\nName=Fake Open\nExec=" + QFile::encodeName(stubs)
                      + "/fake-open %u\nMimeType=inode/directory;text/plain;x-scheme-handler/http;x-scheme-handler/https;\nNoDisplay=true\n");
        desktop.close();
        const QString config = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
        QVERIFY(QDir().mkpath(config));
        QFile mimeapps(config + QStringLiteral("/mimeapps.list"));
        QVERIFY(mimeapps.open(QIODevice::WriteOnly | QIODevice::Truncate));
        mimeapps.write("[Default Applications]\ninode/directory=slb-fake-open.desktop\ntext/plain=slb-fake-open.desktop\n"
                       "x-scheme-handler/http=slb-fake-open.desktop\nx-scheme-handler/https=slb-fake-open.desktop\n\n"
                       "[Added Associations]\ninode/directory=slb-fake-open.desktop;\ntext/plain=slb-fake-open.desktop;\n"
                       "x-scheme-handler/http=slb-fake-open.desktop;\nx-scheme-handler/https=slb-fake-open.desktop;\n");
        mimeapps.close();
        // Under the name KService looks for ($XDG_MENU_PREFIX, e.g. "plasma-" in a Plasma session).
        QVERIFY(QDir().mkpath(config + QStringLiteral("/menus")));
        QFile menu(config + QStringLiteral("/menus/") + qEnvironmentVariable("XDG_MENU_PREFIX") + QStringLiteral("applications.menu"));
        QVERIFY(menu.open(QIODevice::WriteOnly | QIODevice::Truncate));
        menu.write("<!DOCTYPE Menu PUBLIC \"-//freedesktop//DTD Menu 1.0//EN\"\n"
                   " \"http://www.freedesktop.org/standards/menu-spec/1.0/menu.dtd\">\n"
                   "<Menu>\n <Name>Applications</Name>\n <DefaultAppDirs/>\n <DefaultDirectoryDirs/>\n"
                   " <Include><All/></Include>\n</Menu>\n");
        menu.close();
        Test::resetStubLog();
    }

    void cleanupTestCase()
    {
        // Only the fake opener ever ran: no real file manager, browser or editor.
        for (const Test::StubCall &call : Test::stubCalls()) {
            QCOMPARE(call.tool, QStringLiteral("fake-open"));
        }
    }

    void makeExecutable_data()
    {
        QTest::addColumn<int>("before");
        QTest::addColumn<int>("after");
        QTest::newRow("0644") << 0644 << 0755;
        QTest::newRow("0600") << 0600 << 0700;
        QTest::newRow("0640") << 0640 << 0750;
        QTest::newRow("0604") << 0604 << 0705;
        QTest::newRow("0700") << 0700 << 0700;
        QTest::newRow("0755") << 0755 << 0755;
    }

    void makeExecutable()
    {
        QFETCH(int, before);
        QFETCH(int, after);
        const QString path = m_tree.write(QStringLiteral("mx/%1.sh").arg(QString::fromLatin1(QTest::currentDataTag())), "echo\n", before);
        setMode(path, before);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.makeExecutable({path});
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> got = results(spy);
        QCOMPARE(got.size(), 1);
        QCOMPARE(got.first().at(0).toString(), QStringLiteral("make-executable"));
        QCOMPARE(got.first().at(1).toStringList(), QStringList{path});
        QVERIFY(got.first().at(2).toBool());
        QCOMPARE(modeOf(path), after);
    }

    void makeExecutable_perPathAndErrors()
    {
        const QString a = m_tree.write(QStringLiteral("mx2/a.sh"), "echo\n", 0644);
        const QString b = m_tree.write(QStringLiteral("mx2/b.sh"), "echo\n", 0644);
        const QString dir = m_tree.mkdir(QStringLiteral("mx2/dir"), 0755);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.makeExecutable({a, b, dir, m_tree.path(QStringLiteral("mx2/missing.sh"))});
        WAIT_FINISHED(spy, 4);
        const QList<QVariantList> got = results(spy);
        QTest::qWait(20);
        QCOMPARE(spy.count(), 4); // one per path
        int ok = 0;
        for (const QVariantList &r : got) {
            ok += r.at(2).toBool() ? 1 : 0;
            if (!r.at(2).toBool()) {
                QVERIFY(!r.at(3).toString().isEmpty());
            }
        }
        QCOMPARE(ok, 2);
        QCOMPARE(modeOf(a), 0755);
        QCOMPARE(modeOf(dir), 0755);
    }

    void removeWriteForOthers()
    {
        const QString file = m_tree.write(QStringLiteral("gow/file"), "x\n", 0666);
        setMode(file, 0666);
        const gid_t own = groupOf(file);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        // The file's group is the private group: g+w stays.
        ops.removeWriteForOthers(file, own);
        WAIT_FINISHED(spy, 1);
        QList<QVariantList> r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("chmod-go-w"));
        QVERIFY(r.first().at(2).toBool());
        QCOMPARE(modeOf(file), 0664);
        // Another private group: g-w too.
        spy.clear();
        ops.removeWriteForOthers(file, uint(own) + 4242);
        WAIT_FINISHED(spy, 1);
        r = results(spy);
        QVERIFY(r.first().at(2).toBool());
        QCOMPARE(modeOf(file), 0644);
    }

    void removeWriteForOthers_directoryNotRecursive()
    {
        const QString dir = m_tree.mkdir(QStringLiteral("gowd"), 0777);
        const QString child = m_tree.write(QStringLiteral("gowd/child"), "x\n", 0666);
        setMode(dir, 0777);
        setMode(child, 0666);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.removeWriteForOthers(dir, uint(groupOf(dir)) + 4242);
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> r = results(spy);
        QVERIFY(r.first().at(2).toBool());
        QCOMPARE(modeOf(dir), 0755);
        QCOMPARE(modeOf(child), 0666);
    }

    void removeWriteForOthers_neverFollowsSymlinks()
    {
        const QString target = m_tree.write(QStringLiteral("gowl/target"), "x\n", 0666);
        setMode(target, 0666);
        const QString link = m_tree.symlink(QStringLiteral("gowl/link"), target);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.removeWriteForOthers(link, 0);
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> r = results(spy);
        QVERIFY(!r.first().at(2).toBool());
        QVERIFY(!r.first().at(3).toString().isEmpty());
        QCOMPARE(modeOf(target), 0666);
    }

    void removeWriteForOthers_onlyTheOwner()
    {
        // A file of another user (root): refused with the advice to ask the owner, nothing changed.
        const QString foreign = QStringLiteral("/etc/passwd");
        struct stat st{};
        if (::stat("/etc/passwd", &st) != 0 || st.st_uid == ::getuid()) {
            QSKIP("needs a readable file owned by another user");
        }
        const int before = modeOf(foreign);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.removeWriteForOthers(foreign, 0);
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> r = results(spy);
        QVERIFY(!r.first().at(2).toBool());
        QVERIFY(r.first().at(3).toString().contains(QLatin1String("Ask the owner")));
        QCOMPARE(modeOf(foreign), before);
        // Missing path.
        spy.clear();
        ops.removeWriteForOthers(m_tree.path(QStringLiteral("nothing-here")), 0);
        WAIT_FINISHED(spy, 1);
        QVERIFY(!results(spy).first().at(2).toBool());
    }

    void copyAndMove()
    {
        TempTree drop;
        const QString a = drop.write(QStringLiteral("a.sh"), "echo a\n", 0755);
        const QString b = drop.write(QStringLiteral("b.sh"), "echo b\n", 0644);
        const QString target = m_tree.mkdir(QStringLiteral("watched"), 0755);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.copyInto({QUrl::fromLocalFile(a)}, target);
        WAIT_FINISHED(spy, 1);
        QList<QVariantList> r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("copy"));
        QVERIFY2(r.first().at(2).toBool(), qPrintable(r.first().at(3).toString()));
        QCOMPARE(r.first().at(1).toStringList(), QStringList{target + QStringLiteral("/a.sh")});
        QVERIFY(QFileInfo::exists(a));
        QVERIFY(QFileInfo::exists(target + QStringLiteral("/a.sh")));

        // A clash is renamed, nothing is overwritten.
        spy.clear();
        ops.copyInto({QUrl::fromLocalFile(a)}, target);
        WAIT_FINISHED(spy, 1);
        r = results(spy);
        QVERIFY(r.first().at(2).toBool());
        QCOMPARE(QDir(target).entryList(QDir::Files).size(), 2);
        QVERIFY(r.first().at(1).toStringList().value(0) != target + QStringLiteral("/a.sh"));

        spy.clear();
        ops.moveInto({QUrl::fromLocalFile(b)}, target);
        WAIT_FINISHED(spy, 1);
        r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("move"));
        QVERIFY(r.first().at(2).toBool());
        QVERIFY(!QFileInfo::exists(b));
        QVERIFY(QFileInfo::exists(target + QStringLiteral("/b.sh")));
    }

    void filesOfTheFolderStayAsTheyAre()
    {
        // A drop from the folder itself: moving would rename the file to "keep (1).sh".
        TempTree drop;
        const QString other = drop.write(QStringLiteral("other.sh"), "echo\n", 0755);
        const QString target = m_tree.mkdir(QStringLiteral("own"), 0755);
        const QString keep = m_tree.write(QStringLiteral("own/keep.sh"), "echo\n", 0755);
        const QString link = m_tree.symlink(QStringLiteral("own-link"), target);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.moveInto({QUrl::fromLocalFile(keep)}, target);
        WAIT_FINISHED(spy, 1);
        QList<QVariantList> r = results(spy);
        QVERIFY2(r.first().at(2).toBool(), qPrintable(r.first().at(3).toString()));
        QCOMPARE(r.first().at(1).toStringList(), QStringList{keep});
        QCOMPARE(QDir(target).entryList(QDir::Files), QStringList{QStringLiteral("keep.sh")});
        // The same through a link to the folder, and for a copy.
        spy.clear();
        ops.copyInto({QUrl::fromLocalFile(link + QStringLiteral("/keep.sh"))}, target);
        ops.moveInto({QUrl::fromLocalFile(keep)}, link);
        WAIT_FINISHED(spy, 2);
        for (const QVariantList &args : results(spy)) {
            QVERIFY(args.at(2).toBool());
        }
        QCOMPARE(QDir(target).entryList(QDir::Files), QStringList{QStringLiteral("keep.sh")});
        // Together with a file from elsewhere: only that one is moved.
        spy.clear();
        ops.moveInto({QUrl::fromLocalFile(keep), QUrl::fromLocalFile(other)}, target);
        WAIT_FINISHED(spy, 1);
        r = results(spy);
        QVERIFY(r.first().at(2).toBool());
        QCOMPARE(QDir(target).entryList(QDir::Files, QDir::Name), QStringList({QStringLiteral("keep.sh"), QStringLiteral("other.sh")}));
        QVERIFY(!QFileInfo::exists(other));
    }

    void copyErrors()
    {
        TempTree drop;
        const QString a = drop.write(QStringLiteral("a.sh"), "echo a\n", 0755);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.copyInto({QUrl::fromLocalFile(a)}, m_tree.path(QStringLiteral("no-such-folder")));
        WAIT_FINISHED(spy, 1);
        QList<QVariantList> r = results(spy);
        QVERIFY(!r.first().at(2).toBool());
        QVERIFY(!r.first().at(3).toString().isEmpty());

        // A dropped file whose name is not valid UTF-8 is refused.
        const QByteArray raw = QFile::encodeName(drop.root()) + "/caf\xe9.sh";
        const int fd = ::open(raw.constData(), O_CREAT | O_WRONLY | O_CLOEXEC, 0755);
        QVERIFY(fd >= 0);
        ::close(fd);
        spy.clear();
        ops.moveInto({QUrl::fromLocalFile(QFile::decodeName(raw))}, m_tree.mkdir(QStringLiteral("watched2"), 0755));
        WAIT_FINISHED(spy, 1);
        r = results(spy);
        QVERIFY(!r.first().at(2).toBool());
        QVERIFY(r.first().at(3).toString().contains(QLatin1String("UTF-8")));
        QVERIFY(r.first().at(3).toString().contains(QLatin1String("not copied or moved"))); // not the scanner's "is not shown"
        QVERIFY(QDir(m_tree.path(QStringLiteral("watched2"))).isEmpty());

        // A drop that mixes a refused name with a valid file: one finished() for the operation,
        // listing the copy, not ok, the refusal in the error text.
        spy.clear();
        const QString into = m_tree.mkdir(QStringLiteral("mixed"), 0755);
        ops.copyInto({QUrl::fromLocalFile(QFile::decodeName(raw)), QUrl::fromLocalFile(a)}, into);
        WAIT_FINISHED(spy, 1);
        QTest::qWait(200);
        QCOMPARE(spy.count(), 1);
        r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("copy"));
        QCOMPARE(r.first().at(1).toStringList(), QStringList{into + QStringLiteral("/a.sh")});
        QVERIFY(!r.first().at(2).toBool());
        QVERIFY(r.first().at(3).toString().contains(QLatin1String("UTF-8")));
        QVERIFY(QFileInfo::exists(into + QStringLiteral("/a.sh")));
        ::unlink(raw.constData());
    }

    void openContainingFolder()
    {
        SKIP_WITHOUT_FAKE_HANDLER("inode/directory");
        Test::resetStubLog();
        const QString file = m_tree.write(QStringLiteral("show/item.sh"), "echo\n", 0755);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.openContainingFolder(file);
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("open-folder"));
        QCOMPARE(r.first().at(1).toStringList(), QStringList{file});
        QTRY_VERIFY_WITH_TIMEOUT(!Test::stubCalls(QStringLiteral("fake-open")).isEmpty(), 15000);
        const QString arg = Test::stubCalls(QStringLiteral("fake-open")).first().argv.join(QLatin1Char(' '));
        QVERIFY2(arg.contains(m_tree.path(QStringLiteral("show"))), qPrintable(arg));
    }

    void openUrl()
    {
        SKIP_WITHOUT_FAKE_HANDLER("x-scheme-handler/https");
        Test::resetStubLog();
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.openUrl(QStringLiteral("https://example.org/slb-test"));
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("open-url"));
        QVERIFY2(r.first().at(2).toBool(), qPrintable(r.first().at(3).toString()));
        QTRY_VERIFY_WITH_TIMEOUT(!Test::stubCalls(QStringLiteral("fake-open")).isEmpty(), 15000);
        QCOMPARE(Test::stubCalls(QStringLiteral("fake-open")).first().argv, QStringList{QStringLiteral("https://example.org/slb-test")});

        spy.clear();
        ops.openUrl(QString());
        WAIT_FINISHED(spy, 1);
        QVERIFY(!results(spy).first().at(2).toBool());
    }

    void openFile()
    {
        SKIP_WITHOUT_FAKE_HANDLER("text/plain");
        Test::resetStubLog();
        const QString log = m_tree.write(QStringLiteral("logs/run.log"), "output\n", 0600);
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.openFile(log);
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("open-file"));
        QVERIFY2(r.first().at(2).toBool(), qPrintable(r.first().at(3).toString()));
        QTRY_VERIFY_WITH_TIMEOUT(!Test::stubCalls(QStringLiteral("fake-open")).isEmpty(), 15000);
        QVERIFY(Test::stubCalls(QStringLiteral("fake-open")).first().argv.join(QLatin1Char(' ')).contains(QLatin1String("run.log")));
    }

    void copyToClipboard()
    {
        FileOps ops;
        QSignalSpy spy(&ops, &FileOps::finished);
        ops.copyToClipboard(QStringLiteral("setfacl -x u:bob /tmp/x"));
        QCOMPARE(spy.count(), 0); // finished() is queued
        WAIT_FINISHED(spy, 1);
        const QList<QVariantList> r = results(spy);
        QCOMPARE(r.first().at(0).toString(), QStringLiteral("copy-text"));
        QVERIFY(r.first().at(2).toBool());
        QCOMPARE(QGuiApplication::clipboard()->text(), QStringLiteral("setfacl -x u:bob /tmp/x"));
    }
};

QTEST_MAIN(TestFileOps)
#include "tst_fileops.moc"
