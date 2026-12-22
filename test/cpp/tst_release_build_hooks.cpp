// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_release_build_hooks — test hooks never reach what users install:
//
//  * the core plugin, slb-root-helper and slb-probe built for installation contain no "SLB_TEST_"
//    byte string (test hooks exist only in the *_test libraries, the test executables and
//    slb-root-helper-test, which are compiled with SLB_TESTING);
//  * slb-root-helper-test is not installed: no install script of the build tree names it;
//  * slb-root-helper links no Qt library (its dynamic string table names no libQt6).
//
// The paths of the built files come from the build system (compile definitions).

#include <QDirIterator>
#include <QFile>
#include <QObject>
#include <QTest>

using namespace Qt::StringLiterals;

namespace
{
QByteArray readAll(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    return file.readAll();
}
}

class TestReleaseBuildHooks : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void noTestHooksInInstalledBinaries_data()
    {
        QTest::addColumn<QString>("path");
        QTest::newRow("core plugin") << QStringLiteral(SLB_HOOKS_CORE_PLUGIN);
        QTest::newRow("slb-root-helper") << QStringLiteral(SLB_HOOKS_HELPER);
        QTest::newRow("slb-probe") << QStringLiteral(SLB_HOOKS_PROBE);
    }

    void noTestHooksInInstalledBinaries()
    {
        QFETCH(QString, path);
        const QByteArray bytes = readAll(path);
        QVERIFY2(!bytes.isEmpty(), qPrintable(u"cannot read "_s + path));
        QVERIFY2(!bytes.contains("SLB_TEST_"), qPrintable(path + u" contains a test hook (SLB_TEST_)"_s));
    }

    void testHelperIsNotInstalled()
    {
        const QString build = qEnvironmentVariable("SLB_BUILD_DIR");
        QVERIFY(!build.isEmpty());
        int scripts = 0;
        QDirIterator it(build, {u"cmake_install.cmake"_s}, QDir::Files, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            const QString script = it.next();
            ++scripts;
            QVERIFY2(!readAll(script).contains("slb-root-helper-test"), qPrintable(script + u" installs slb-root-helper-test"_s));
        }
        QVERIFY(scripts > 0);
        // and the real helper is installed
        const QByteArray src = readAll(build + u"/src/cmake_install.cmake"_s);
        QVERIFY(src.contains("slb-root-helper\""));
    }

    void helperLinksNoQt()
    {
        const QByteArray bytes = readAll(QStringLiteral(SLB_HOOKS_HELPER));
        QVERIFY(bytes.startsWith("\x7f" "ELF"));
        QVERIFY2(!bytes.contains("libQt6"), "slb-root-helper links a Qt library");
    }
};

QTEST_GUILESS_MAIN(TestReleaseBuildHooks)
#include "tst_release_build_hooks.moc"
