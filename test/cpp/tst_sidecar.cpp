// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tests of the `.launchbox.json` sidecar: format and version rules, the 2 MiB cap, what travels and
// the path conversion with ".." refusal, a hostile file that tries to grant root, the readChecked
// trust matrix (own file, foreign owner [S35] and its trust predicate, o+w / shared group / ACL /
// symlink / FIFO / folder S09 [S36]), atomic writes that keep unknown keys and the file mode, and
// the field merge of applyChanges.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QObject>
#include <QTest>

#include <cerrno>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "fixtures.h"
#include "sidecar.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
QByteArray doc(const QJsonObject &o)
{
    return QJsonDocument(o).toJson();
}

QJsonObject valid(const QJsonObject &items = {})
{
    return QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 1}, {u"items"_s, items}};
}

int modeOf(const QString &path)
{
    struct stat st;
    return ::lstat(QFile::encodeName(path).constData(), &st) == 0 ? int(st.st_mode & 07777) : -1;
}

QJsonObject readBack(const QString &root)
{
    QFile f(root + u"/.launchbox.json"_s);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QJsonDocument::fromJson(f.readAll()).object();
}

bool hasIssue(const Sidecar::ReadResult &r, const QString &code, const QString &who = {})
{
    for (const Finding &f : r.trustIssues) {
        if (f.code == code && (who.isEmpty() || f.args.value(1) == who)) {
            return true;
        }
    }
    return false;
}

/// Little-endian system.posix_acl_access v2 blob: user_obj rw, user:<uid> rw, group_obj r, mask rw, other r.
QByteArray aclWithUser(uint uid)
{
    QByteArray b;
    auto u16 = [&b](uint v) {
        b.append(char(v & 0xff)).append(char((v >> 8) & 0xff));
    };
    auto u32 = [&b](uint v) {
        for (int i = 0; i < 4; ++i) {
            b.append(char((v >> (8 * i)) & 0xff));
        }
    };
    u32(2);
    u16(0x01), u16(6), u32(0xffffffffu); // ACL_USER_OBJ
    u16(0x02), u16(6), u32(uid); // ACL_USER
    u16(0x04), u16(4), u32(0xffffffffu); // ACL_GROUP_OBJ
    u16(0x10), u16(6), u32(0xffffffffu); // ACL_MASK
    u16(0x20), u16(4), u32(0xffffffffu); // ACL_OTHER
    return b;
}
}

class TestSidecar : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    // ---- format and version ---------------------------------------------------------------------
    void formatAndVersion_data()
    {
        QTest::addColumn<QByteArray>("content");
        QTest::addColumn<QString>("state");
        QTest::addColumn<int>("version");
        QTest::newRow("ok") << doc(valid()) << "ok" << 1;
        QTest::newRow("no items") << doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 1}}) << "ok" << 1;
        QTest::newRow("newer") << doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 3}, {u"items"_s, QJsonObject()}}) << "newer" << 3;
        QTest::newRow("newer, readable") << doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 2}, {u"minReaderVersion"_s, 1}}) << "newer"
                                         << 2;
        QTest::newRow("unsupported") << doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 2}, {u"minReaderVersion"_s, 2}})
                                     << "unsupported" << 2;
        QTest::newRow("wrong format") << doc(QJsonObject{{u"format"_s, u"other"_s}, {u"version"_s, 1}}) << "invalid" << 0;
        QTest::newRow("version 0") << doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 0}}) << "invalid" << 0;
        QTest::newRow("version string") << doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, u"1"_s}}) << "invalid" << 0;
        QTest::newRow("items array") << doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 1}, {u"items"_s, QJsonArray()}})
                                     << "invalid" << 1;
        QTest::newRow("not json") << QByteArray("{\"format\":") << "invalid" << 0;
        QTest::newRow("array") << QByteArray("[]") << "invalid" << 0;
        QTest::newRow("too large") << QByteArray(2 * 1024 * 1024 + 1, ' ') << "invalid" << 0;
    }

    void formatAndVersion()
    {
        QFETCH(QByteArray, content);
        QFETCH(QString, state);
        QFETCH(int, version);
        TempTree tree;
        tree.write(u".launchbox.json"_s, content, 0644);
        const Sidecar::ReadResult r = Sidecar::readChecked(tree.root(), uint(::getuid()), uint(::getgid()));
        QCOMPARE(r.state, state);
        QCOMPARE(r.version, version);
        QCOMPARE(bool(r.doc), state == QLatin1String("ok") || state == QLatin1String("newer"));
        QString error;
        QCOMPARE(bool(Sidecar::read(tree.root(), &error)), bool(r.doc));
    }

    void missingFileAndItemLimit()
    {
        TempTree tree;
        QCOMPARE(Sidecar::readChecked(tree.root(), uint(::getuid()), uint(::getgid())).state, u"none"_s);
        QString error;
        QVERIFY(!Sidecar::read(tree.root(), &error));
        QVERIFY(!error.isEmpty());
        QJsonObject items;
        for (int i = 0; i < 5001; ++i) {
            items.insert(u"f%1"_s.arg(i), QJsonObject{{u"pinned"_s, true}});
        }
        tree.write(u".launchbox.json"_s, QJsonDocument(valid(items)).toJson(QJsonDocument::Compact), 0644);
        QCOMPARE(Sidecar::readChecked(tree.root(), uint(::getuid()), uint(::getgid())).state, u"invalid"_s);
    }

    // ---- what travels, path conversion ----------------------------------------------------------
    void exportFilterAndPaths()
    {
        TempTree tree;
        tree.mkdir(u"tools/data"_s);
        const QString root = tree.path(u"tools"_s);
        const QJsonObject override{
            {u"name"_s, u"Backup"_s},
            {u"icon"_s, root + u"/icons/backup.png"_s},
            {u"pinned"_s, true},
            {u"groups"_s, QJsonArray{u"a1b2c3d4"_s}},
            {u"preset"_s, u"9f8e7d6c"_s},
            {u"shortcut"_s, u"Meta+B"_s},
            {u"runAtLogin"_s, QJsonObject{{u"enabled"_s, true}}},
            {u"ignoreSidecar"_s, false},
            {u"adopted"_s, QJsonObject{{u"path"_s, u"/usr/local/libexec/x"_s}}},
            {u"settings"_s,
             QJsonObject{{u"runAsRoot"_s, true},
                         {u"elevationMethod"_s, u"sudo"_s},
                         {u"rootDisplay"_s, true},
                         {u"allowDangerousEnv"_s, true},
                         {u"workingDir"_s, root + u"/data"_s},
                         {u"winePrefix"_s, u"/home/u/.wine"_s},
                         {u"interpreter"_s, root},
                         {u"args"_s, QJsonArray{u"--full"_s}}}}};
        const QJsonObject out = Sidecar::exportOverride(override, root);
        QCOMPARE(out.keys(), (QStringList{u"icon"_s, u"name"_s, u"pinned"_s, u"rootSuggested"_s, u"settings"_s}));
        QCOMPARE(out.value(u"icon"_s).toString(), u"./icons/backup.png"_s);
        QCOMPARE(out.value(u"rootSuggested"_s).toBool(), true);
        const QJsonObject s = out.value(u"settings"_s).toObject();
        QCOMPARE(s.keys(), (QStringList{u"args"_s, u"interpreter"_s, u"winePrefix"_s, u"workingDir"_s}));
        QCOMPARE(s.value(u"workingDir"_s).toString(), u"./data"_s);
        QCOMPARE(s.value(u"interpreter"_s).toString(), u"./"_s);
        QCOMPARE(s.value(u"winePrefix"_s).toString(), u"/home/u/.wine"_s); // outside the folder: unchanged
        // no root → no hint
        QVERIFY(!Sidecar::exportOverride(QJsonObject{{u"name"_s, u"x"_s}}, root).contains(u"rootSuggested"_s));
    }

    void exportThroughCanonicalRoot()
    {
        TempTree tree;
        tree.mkdir(u"real/sub"_s);
        const QString link = tree.symlink(u"link"_s, tree.path(u"real"_s));
        // configured root is the link; the path uses the canonical directory
        const QJsonObject out = Sidecar::exportOverride(QJsonObject{{u"settings"_s, QJsonObject{{u"workingDir"_s, tree.path(u"real/sub"_s)}}}}, link);
        QCOMPARE(out.value(u"settings"_s).toObject().value(u"workingDir"_s).toString(), u"./sub"_s);
    }

    void importHostileEntry()
    {
        TempTree tree;
        const QString root = tree.root();
        const QJsonObject hostile{
            {u"name"_s, u"Nice tool"_s},
            {u"icon"_s, u"./../../etc/evil.png"_s},
            {u"rootSuggested"_s, true},
            {u"groups"_s, QJsonArray{u"a1b2c3d4"_s}},
            {u"preset"_s, u"9f8e7d6c"_s},
            {u"shortcut"_s, u"Meta+X"_s},
            {u"runAtLogin"_s, QJsonObject{{u"enabled"_s, true}}},
            {u"adopted"_s, QJsonObject{{u"path"_s, u"/x"_s}}},
            {u"hidden"_s, u"yes"_s},
            {u"settings"_s,
             QJsonObject{{u"runAsRoot"_s, true},
                         {u"elevationMethod"_s, u"pkexec"_s},
                         {u"rootDisplay"_s, true},
                         {u"allowDangerousEnv"_s, true},
                         {u"workingDir"_s, u"./data"_s},
                         {u"pythonVenv"_s, u".//../outside"_s},
                         {u"interpreter"_s, u".//etc/passwd"_s},
                         {u"wineBinary"_s, u"./bin/../../wine"_s},
                         {u"javaBinary"_s, u"./jdk/bin/java"_s},
                         {u"env"_s, QJsonObject{{u"LD_PRELOAD"_s, u"./x.so"_s}}},
                         {u"nice"_s, 50}}}};
        const QJsonObject in = Sidecar::importOverride(hostile, root);
        QCOMPARE(in.keys(), (QStringList{u"name"_s, u"settings"_s}));
        const QJsonObject s = in.value(u"settings"_s).toObject();
        QVERIFY(!s.contains(u"runAsRoot"_s));
        QVERIFY(!s.contains(u"elevationMethod"_s));
        QVERIFY(!s.contains(u"rootDisplay"_s));
        QVERIFY(!s.contains(u"allowDangerousEnv"_s));
        QVERIFY(!s.contains(u"nice"_s)); // out of range: dropped by sanitize
        QCOMPARE(s.value(u"workingDir"_s).toString(), root + u"/data"_s);
        QCOMPARE(s.value(u"javaBinary"_s).toString(), root + u"/jdk/bin/java"_s);
        QVERIFY(!s.contains(u"pythonVenv"_s)); // ".." component
        QVERIFY(!s.contains(u"interpreter"_s)); // absolute part after ./
        QVERIFY(!s.contains(u"wineBinary"_s)); // ".." component
        QVERIFY(s.contains(u"env"_s)); // env travels; the helper filters dangerous names for root runs
    }

    void importKeepsTravellingFields()
    {
        const QJsonObject entry{{u"name"_s, u"B"_s}, {u"comment"_s, u"c"_s}, {u"hidden"_s, false}, {u"pinned"_s, true}, {u"desktopAction"_s, u"edit"_s},
                                {u"icon"_s, u"document-save"_s}, {u"futureField"_s, 1}};
        const QJsonObject in = Sidecar::importOverride(entry, u"/srv/x"_s);
        QCOMPARE(in.keys(), (QStringList{u"comment"_s, u"desktopAction"_s, u"hidden"_s, u"icon"_s, u"name"_s, u"pinned"_s}));
        QCOMPARE(in.value(u"icon"_s).toString(), u"document-save"_s);
    }

    // ---- trust matrix ---------------------------------------------------------------------------
    void trustOwnFile()
    {
        TempTree tree;
        tree.write(u".launchbox.json"_s, doc(valid()), 0644);
        const Sidecar::ReadResult r = Sidecar::readChecked(tree.root(), uint(::getuid()), uint(::getgid()));
        QCOMPARE(r.state, u"ok"_s);
        QVERIFY(r.trustIssues.isEmpty());
    }

    void trustForeignOwner()
    {
        TempTree tree;
        tree.write(u".launchbox.json"_s, doc(valid()), 0644);
        const uint other = uint(::getuid()) + 1; // our own file seen by "another user": we are the foreign owner
        Sidecar::ReadResult r = Sidecar::readChecked(tree.root(), other, uint(::getgid()));
        QCOMPARE(r.state, u"untrusted"_s);
        QVERIFY(hasIssue(r, u"S35"_s));
        QVERIFY(r.trustIssues.at(0).args.value(1).startsWith(u"user:"_s));
        QVERIFY(!r.doc);
        uint asked = 0;
        r = Sidecar::readChecked(tree.root(), other, uint(::getgid()), [&asked](const QString &path, uint owner) {
            asked = owner;
            return path.endsWith(u"/.launchbox.json"_s);
        });
        QCOMPARE(r.state, u"ok"_s);
        QCOMPARE(asked, uint(::getuid()));
    }

    void trustWritableByOthers()
    {
        TempTree tree;
        const QString file = tree.write(u".launchbox.json"_s, doc(valid()), 0646);
        QFile::setPermissions(file, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadOther | QFileDevice::WriteOther);
        Sidecar::ReadResult r = Sidecar::readChecked(tree.root(), uint(::getuid()), uint(::getgid()));
        QCOMPARE(r.state, u"untrusted"_s);
        QVERIFY(hasIssue(r, u"S36"_s, u"others"_s));
        QVERIFY(!r.doc);
        // group write: fine for the user's private group, S36 for a shared one
        QFile::setPermissions(file, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup | QFileDevice::WriteGroup);
        QCOMPARE(Sidecar::readChecked(tree.root(), uint(::getuid()), uint(::getgid())).state, u"ok"_s);
        r = Sidecar::readChecked(tree.root(), uint(::getuid()), unsigned(-1)); // the primary group is not private
        QCOMPARE(r.state, u"untrusted"_s);
        QVERIFY(r.trustIssues.at(0).args.value(1).startsWith(u"group:"_s));
    }

    void trustAcl()
    {
        TempTree tree;
        const QString file = tree.write(u".launchbox.json"_s, doc(valid()), 0644);
        const QByteArray acl = aclWithUser(uint(::getuid()) + 4242);
        if (::setxattr(QFile::encodeName(file).constData(), "system.posix_acl_access", acl.constData(), size_t(acl.size()), 0) != 0) {
            QSKIP(qPrintable(u"the file system of the test home has no POSIX ACLs (errno %1)"_s.arg(errno)));
        }
        const Sidecar::ReadResult r = Sidecar::readChecked(tree.root(), uint(::getuid()), uint(::getgid()));
        QCOMPARE(r.state, u"untrusted"_s);
        QVERIFY(std::any_of(r.trustIssues.cbegin(), r.trustIssues.cend(), [](const Finding &f) {
            return f.code == QLatin1String("S36") && f.args.value(1).startsWith(u"acl-user:"_s);
        }));
    }

    void trustSymlinkAndFifo()
    {
        TempTree tree;
        tree.mkdir(u"a"_s);
        tree.write(u"elsewhere.json"_s, doc(valid()), 0644);
        tree.symlink(u"a/.launchbox.json"_s, tree.path(u"elsewhere.json"_s));
        Sidecar::ReadResult r = Sidecar::readChecked(tree.path(u"a"_s), uint(::getuid()), uint(::getgid()));
        QCOMPARE(r.state, u"untrusted"_s);
        QVERIFY(hasIssue(r, u"S36"_s, u"others"_s));
        tree.mkdir(u"b"_s);
        QCOMPARE(::mkfifo(QFile::encodeName(tree.path(u"b/.launchbox.json"_s)).constData(), 0600), 0);
        r = Sidecar::readChecked(tree.path(u"b"_s), uint(::getuid()), uint(::getgid())); // must not block
        QCOMPARE(r.state, u"untrusted"_s);
        QString error;
        QVERIFY(!Sidecar::read(tree.path(u"b"_s), &error));
    }

    void trustFolderS09()
    {
        TempTree tree;
        tree.mkdir(u"shared"_s);
        tree.write(u"shared/.launchbox.json"_s, doc(valid()), 0644);
        const QByteArray dir = QFile::encodeName(tree.path(u"shared"_s));
        QCOMPARE(::chmod(dir.constData(), 0777), 0);
        Sidecar::ReadResult r = Sidecar::readChecked(tree.path(u"shared"_s), uint(::getuid()), uint(::getgid()));
        QCOMPARE(r.state, u"untrusted"_s);
        QVERIFY(hasIssue(r, u"S36"_s));
        QCOMPARE(::chmod(dir.constData(), 01777), 0); // sticky: not S09
        r = Sidecar::readChecked(tree.path(u"shared"_s), uint(::getuid()), uint(::getgid()));
        QCOMPARE(r.state, u"ok"_s);
        ::chmod(dir.constData(), 0755);
    }

    // ---- writes ---------------------------------------------------------------------------------
    void writeKeepsUnknownKeysAndMode()
    {
        TempTree tree;
        QJsonObject existing = valid(QJsonObject{{u"a.sh"_s, QJsonObject{{u"pinned"_s, true}}}});
        existing.insert(u"vendorKey"_s, u"keep me"_s);
        const QString file = tree.write(u".launchbox.json"_s, doc(existing), 0640);
        QString error;
        QVERIFY2(Sidecar::write(tree.root(), QJsonObject{{u"b.sh"_s, QJsonObject{{u"name"_s, u"B"_s}}}}, &error), qPrintable(error));
        const QJsonObject back = readBack(tree.root());
        QCOMPARE(back.value(u"vendorKey"_s).toString(), u"keep me"_s);
        QCOMPARE(back.value(u"format"_s).toString(), u"superlaunchbox-sidecar"_s);
        QCOMPARE(back.value(u"version"_s).toInt(), 1);
        QVERIFY(back.value(u"generator"_s).toString().startsWith(u"Super Launchbox "_s));
        QCOMPARE(back.value(u"items"_s).toObject().keys(), QStringList{u"b.sh"_s});
        QCOMPARE(modeOf(file), 0640);
    }

    void writeNewFileUsesUmask()
    {
        TempTree tree;
        const mode_t old = ::umask(027);
        QString error;
        const bool ok = Sidecar::write(tree.root(), {}, &error);
        ::umask(old);
        QVERIFY2(ok, qPrintable(error));
        QCOMPARE(modeOf(tree.path(u".launchbox.json"_s)), 0640);
    }

    void writeRefusals()
    {
        TempTree tree;
        tree.mkdir(u"newer"_s);
        tree.write(u"newer/.launchbox.json"_s, doc(QJsonObject{{u"format"_s, u"superlaunchbox-sidecar"_s}, {u"version"_s, 2}}), 0644);
        QString error;
        QVERIFY(!Sidecar::write(tree.path(u"newer"_s), {}, &error));
        QVERIFY(!error.isEmpty());
        QCOMPARE(readBack(tree.path(u"newer"_s)).value(u"version"_s).toInt(), 2); // untouched
        tree.mkdir(u"broken"_s);
        tree.write(u"broken/.launchbox.json"_s, "{not json", 0644);
        QVERIFY(!Sidecar::write(tree.path(u"broken"_s), {}, &error));
        tree.mkdir(u"link"_s);
        tree.write(u"target.json"_s, doc(valid()), 0644);
        tree.symlink(u"link/.launchbox.json"_s, tree.path(u"target.json"_s));
        QVERIFY(!Sidecar::applyChanges(tree.path(u"link"_s), {Sidecar::FieldChange{u"a.sh"_s, u"name"_s, QJsonValue(u"X"_s)}}, &error));
        QCOMPARE(readBack(tree.root().append(u"/link"_s)).value(u"items"_s).toObject().size(), 0);
    }

    void applyChangesFieldMerge()
    {
        TempTree tree;
        QJsonObject existing = valid(QJsonObject{
            {u"a.sh"_s, QJsonObject{{u"name"_s, u"A"_s}, {u"futureField"_s, 7}, {u"settings"_s, QJsonObject{{u"nice"_s, 3}, {u"env"_s, QJsonObject{{u"X"_s, u"1"_s}}}}}}},
            {u"gone.sh"_s, QJsonObject{{u"pinned"_s, true}}}});
        existing.insert(u"vendorKey"_s, true);
        tree.write(u".launchbox.json"_s, doc(existing), 0644);
        const QList<Sidecar::FieldChange> changes = {
            {u"a.sh"_s, u"name"_s, QJsonValue(u"Renamed"_s)},
            {u"a.sh"_s, u"settings.args"_s, QJsonValue(QJsonArray{u"-v"_s})},
            {u"a.sh"_s, u"settings.env.Y"_s, QJsonValue(QJsonValue::Null)},
            {u"a.sh"_s, u"settings.nice"_s, std::nullopt},
            {u"gone.sh"_s, u"pinned"_s, std::nullopt},
            {u"sub/new.sh"_s, u"hidden"_s, QJsonValue(true)},
            {u"../evil"_s, u"name"_s, QJsonValue(u"x"_s)},
            {u"/abs"_s, u"name"_s, QJsonValue(u"x"_s)},
        };
        QString error;
        QVERIFY2(Sidecar::applyChanges(tree.root(), changes, &error), qPrintable(error));
        const QJsonObject back = readBack(tree.root());
        QVERIFY(back.value(u"vendorKey"_s).toBool());
        const QJsonObject items = back.value(u"items"_s).toObject();
        QCOMPARE(items.keys(), (QStringList{u"a.sh"_s, u"sub/new.sh"_s}));
        const QJsonObject a = items.value(u"a.sh"_s).toObject();
        QCOMPARE(a.value(u"name"_s).toString(), u"Renamed"_s);
        QCOMPARE(a.value(u"futureField"_s).toInt(), 7); // unknown fields kept
        const QJsonObject s = a.value(u"settings"_s).toObject();
        QVERIFY(!s.contains(u"nice"_s));
        QCOMPARE(s.value(u"args"_s).toArray(), QJsonArray{u"-v"_s});
        QCOMPARE(s.value(u"env"_s).toObject().value(u"X"_s).toString(), u"1"_s);
        QVERIFY(s.value(u"env"_s).toObject().value(u"Y"_s).isNull());
        // a new file is created when there is none
        TempTree empty;
        QVERIFY(Sidecar::applyChanges(empty.root(), {Sidecar::FieldChange{u"x.sh"_s, u"pinned"_s, QJsonValue(true)}}, &error));
        QCOMPARE(readBack(empty.root()).value(u"items"_s).toObject().value(u"x.sh"_s).toObject().value(u"pinned"_s).toBool(), true);
    }
};

QTEST_GUILESS_MAIN(TestSidecar)
#include "tst_sidecar.moc"
