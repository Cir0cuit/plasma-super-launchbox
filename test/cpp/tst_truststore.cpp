// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tests of TrustStore: the trust.json format with decimal strings and mode 0600, the asynchronous
// approval that hashes with O_NOFOLLOW (a symlink or a FIFO is refused, nothing stored),
// approveRootPinned, the stored command object, revocation (which also drops the item's
// acknowledgements), signer TOFU, sidecar trust and its lapse, acknowledgements including folder
// keys, never-acknowledgeable codes, a damaged / too large / newer / non-regular file (renamed
// aside, empty store), and no I/O before first use.

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>

#include <sys/stat.h>
#include <unistd.h>

#include "fixtures.h"
#include "truststore.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
int modeOf(const QString &path)
{
    struct stat st;
    return ::lstat(QFile::encodeName(path).constData(), &st) == 0 ? int(st.st_mode & 07777) : -1;
}

QJsonObject readFile(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QJsonDocument::fromJson(f.readAll()).object();
}

RootItemSpec::Pin samplePin()
{
    RootItemSpec::Pin pin;
    pin.sha256 = QString(64, u'a');
    pin.dev = 66306;
    pin.ino = 4194877;
    pin.size = 1834;
    pin.mtimeNs = 1792390000123456789LL; // > 2^53: must survive as a decimal string
    pin.ctimeNs = 1792390000123456790LL;
    return pin;
}
}

class TestTrustStore : public QObject
{
    Q_OBJECT

private:
    Paths m_paths;
    int m_counter = 0;

    QString freshFile()
    {
        const QString file = m_paths.trustFile(u"trust%1"_s.arg(++m_counter, 3, 10, QLatin1Char('0')));
        QDir(QFileInfo(file).absolutePath()).removeRecursively(); // fresh also under ctest --repeat
        QFile::remove(QFileInfo(file).absolutePath()); // a symlink left by an earlier run
        return file;
    }

private Q_SLOTS:
    void initTestCase()
    {
        m_paths = scratchPaths();
    }

    void noIoBeforeFirstUse()
    {
        const QString file = freshFile();
        {
            TrustStore trust(file);
        }
        QVERIFY(!QFileInfo::exists(QFileInfo(file).absolutePath()));
    }

    void fileFormatAndMode()
    {
        const QString file = freshFile();
        TrustStore trust(file);
        QSignalSpy changed(&trust, &TrustStore::changed);
        const QJsonObject command{{u"v"_s, 1}, {u"path"_s, u"/home/u/fix.sh"_s}};
        trust.approveRootPinned(u"/home/u/fix.sh"_s, u"/home/u/fix.sh"_s, u"5f2b"_s, command, samplePin());
        QCOMPARE(changed.size(), 1);
        QCOMPARE(changed.at(0).at(0).toString(), u"/home/u/fix.sh"_s);
        QCOMPARE(modeOf(file), 0600);
        QCOMPARE(modeOf(QFileInfo(file).absolutePath()), 0700);
        const QJsonObject doc = readFile(file);
        QCOMPARE(doc.value(u"v"_s).toInt(), 1);
        const QJsonObject root = doc.value(u"roots"_s).toObject().value(u"/home/u/fix.sh"_s).toObject();
        QCOMPARE(root.value(u"path"_s).toString(), u"/home/u/fix.sh"_s);
        QCOMPARE(root.value(u"sha256"_s).toString(), QString(64, u'a'));
        QCOMPARE(root.value(u"dev"_s).toString(), u"66306"_s);
        QCOMPARE(root.value(u"ino"_s).toString(), u"4194877"_s);
        QCOMPARE(root.value(u"size"_s).toString(), u"1834"_s);
        QCOMPARE(root.value(u"mtimeNs"_s).toString(), u"1792390000123456789"_s);
        QCOMPARE(root.value(u"ctimeNs"_s).toString(), u"1792390000123456790"_s);
        QCOMPARE(root.value(u"commandDigest"_s).toString(), u"5f2b"_s);
        QCOMPARE(root.value(u"command"_s).toObject(), command);
        QVERIFY(root.value(u"approvedMs"_s).toDouble() > 1.7e12);

        QCOMPARE(trust.rootCommandDigest(u"/home/u/fix.sh"_s), u"5f2b"_s);
        QVERIFY(trust.rootEntries().contains(u"/home/u/fix.sh"_s));
        const std::optional<RootItemSpec::Pin> pin = trust.rootPin(u"/home/u/fix.sh"_s);
        QVERIFY(pin);
        QCOMPARE(pin->mtimeNs, samplePin().mtimeNs);
        QCOMPARE(pin->dev, samplePin().dev);
        QVERIFY(!trust.rootPin(u"/other"_s));

        // a second store reads what the first wrote
        TrustStore again(file);
        QCOMPARE(again.rootCommandDigest(u"/home/u/fix.sh"_s), u"5f2b"_s);
        QCOMPARE(again.rootPin(u"/home/u/fix.sh"_s)->ctimeNs, samplePin().ctimeNs);
    }

    void approveRootHashesInAWorker()
    {
        TempTree tree;
        const QByteArray content = "#!/bin/sh\necho approved\n";
        const QString path = tree.write(u"fix.sh"_s, content, 0755);
        TrustStore trust(freshFile());
        QSignalSpy approved(&trust, &TrustStore::rootApproved);
        const QJsonObject command{{u"path"_s, path}, {u"args"_s, QJsonArray{u"-v"_s}}};
        trust.approveRoot(path, path, u"digest1"_s, command);
        QVERIFY(approved.isEmpty()); // asynchronous
        QVERIFY(approved.wait());
        QCOMPARE(approved.at(0).at(0).toString(), path);
        QCOMPARE(approved.at(0).at(1).toBool(), true);
        QVERIFY(approved.at(0).at(2).toString().isEmpty());
        struct stat st;
        QCOMPARE(::stat(QFile::encodeName(path).constData(), &st), 0);
        const std::optional<RootItemSpec::Pin> pin = trust.rootPin(path);
        QVERIFY(pin);
        QCOMPARE(pin->sha256, QString::fromLatin1(QCryptographicHash::hash(content, QCryptographicHash::Sha256).toHex()));
        QCOMPARE(pin->size, qint64(content.size()));
        QCOMPARE(pin->ino, quint64(st.st_ino));
        QCOMPARE(pin->dev, quint64(st.st_dev));
        QCOMPARE(pin->mtimeNs, qint64(st.st_mtim.tv_sec) * 1000000000LL + st.st_mtim.tv_nsec);
        QCOMPARE(trust.rootEntries().value(path).toObject().value(u"command"_s).toObject(), command);
    }

    void approveRootRefusesLinksAndSpecialFiles()
    {
        TempTree tree;
        const QString target = tree.write(u"real.sh"_s, "#!/bin/sh\n", 0755);
        const QString link = tree.symlink(u"link.sh"_s, target);
        const QString fifo = tree.path(u"fifo"_s);
        QCOMPARE(::mkfifo(QFile::encodeName(fifo).constData(), 0600), 0);
        TrustStore trust(freshFile());
        QSignalSpy approved(&trust, &TrustStore::rootApproved);
        trust.approveRoot(link, link, u"d"_s, {});
        QVERIFY(approved.wait());
        QCOMPARE(approved.at(0).at(1).toBool(), false);
        QVERIFY(!approved.at(0).at(2).toString().isEmpty());
        QVERIFY(!trust.rootPin(link));
        trust.approveRoot(fifo, fifo, u"d"_s, {}); // O_NONBLOCK: never hangs on a FIFO
        QVERIFY(approved.wait());
        QCOMPARE(approved.at(1).at(1).toBool(), false);
        QVERIFY(!trust.rootPin(fifo));
        trust.approveRoot(tree.path(u"missing"_s), tree.path(u"missing"_s), u"d"_s, {});
        QVERIFY(approved.wait());
        QCOMPARE(approved.at(2).at(1).toBool(), false);
        QVERIFY(trust.rootEntries().isEmpty());
    }

    void revokeDropsApprovalAndAcknowledgements()
    {
        TrustStore trust(freshFile());
        trust.approveRootPinned(u"/a"_s, u"/a"_s, u"d"_s, {}, samplePin());
        trust.approveRootPinned(u"/b"_s, u"/b"_s, u"d"_s, {}, samplePin());
        trust.approveRootPinned(u"/c"_s, u"/c"_s, u"d"_s, {}, samplePin());
        trust.acknowledgeWarning(u"/a"_s, u"S05"_s);
        QSignalSpy changed(&trust, &TrustStore::changed);
        trust.revokeRoot(u"/a"_s);
        QVERIFY(!trust.rootPin(u"/a"_s));
        QVERIFY(!trust.warningAcknowledged(u"/a"_s, u"S05"_s)); // revoking drops the acknowledgements too
        QCOMPARE(changed.size(), 1);
        trust.revokeRoots({u"/b"_s, u"/c"_s, u"/never"_s});
        QVERIFY(trust.rootEntries().isEmpty());
        QCOMPARE(changed.size(), 3);
    }

    void signerTofu()
    {
        const QString file = freshFile();
        TrustStore trust(file);
        QVERIFY(trust.appImageSigner(u"/A.AppImage"_s).isEmpty());
        const QString fp1 = u"0A1B2C3D4E5F60718293A4B5C6D7E8F901234567"_s;
        const QString fp2 = u"FFFF2C3D4E5F60718293A4B5C6D7E8F901234567"_s;
        trust.setAppImageSigner(u"/A.AppImage"_s, fp1);
        QCOMPARE(trust.appImageSigner(u"/A.AppImage"_s), fp1);
        const QJsonObject first = readFile(file).value(u"appImageSigners"_s).toObject().value(u"/A.AppImage"_s).toObject();
        QCOMPARE(first.value(u"fingerprint"_s).toString(), fp1);
        QVERIFY(first.value(u"firstSeenMs"_s).toDouble() > 0);
        QVERIFY(first.value(u"lastSeenMs"_s).toDouble() >= first.value(u"firstSeenMs"_s).toDouble());
        QTest::qWait(5);
        trust.setAppImageSigner(u"/A.AppImage"_s, fp2); // "Trust new key"
        QCOMPARE(trust.appImageSigner(u"/A.AppImage"_s), fp2);
        const QJsonObject second = readFile(file).value(u"appImageSigners"_s).toObject().value(u"/A.AppImage"_s).toObject();
        QVERIFY(second.value(u"firstSeenMs"_s).toDouble() > first.value(u"firstSeenMs"_s).toDouble());
    }

    void sidecarTrustAndLapse()
    {
        const QString file = freshFile();
        TrustStore trust(file);
        QSignalSpy changed(&trust, &TrustStore::changed);
        const QString path = u"/srv/shared/tools/.launchbox.json"_s;
        QVERIFY(!trust.sidecarTrusted(u"3f9a01c2"_s, path, 1001));
        trust.trustSidecar(u"3f9a01c2"_s, path, 1001);
        QCOMPARE(changed.at(0).at(0).toString(), u"folder:3f9a01c2"_s);
        QVERIFY(trust.sidecarTrusted(u"3f9a01c2"_s, path, 1001));
        QVERIFY(!trust.sidecarTrusted(u"3f9a01c2"_s, path, 1002)); // owner changed
        QVERIFY(!trust.sidecarTrusted(u"3f9a01c2"_s, path + u"x"_s, 1001)); // path changed
        QVERIFY(!trust.sidecarTrusted(u"00000000"_s, path, 1001)); // another folder
        const QJsonObject stored = readFile(file).value(u"sidecars"_s).toObject().value(u"3f9a01c2"_s).toObject();
        QCOMPARE(stored.value(u"path"_s).toString(), path);
        QCOMPARE(stored.value(u"ownerUid"_s).toInt(), 1001);
        QVERIFY(stored.value(u"trustedMs"_s).toDouble() > 0);
        trust.revokeSidecar(u"3f9a01c2"_s);
        QVERIFY(!trust.sidecarTrusted(u"3f9a01c2"_s, path, 1001));
    }

    void acknowledgements()
    {
        const QString file = freshFile();
        TrustStore trust(file);
        trust.acknowledgeWarning(u"/a"_s, u"S05"_s);
        trust.acknowledgeWarning(u"folder:3f9a01c2"_s, u"S09"_s);
        QVERIFY(trust.warningAcknowledged(u"/a"_s, u"S05"_s));
        QVERIFY(trust.warningAcknowledged(u"folder:3f9a01c2"_s, u"S09"_s));
        QVERIFY(!trust.warningAcknowledged(u"/a"_s, u"S09"_s));
        const QJsonObject acks = readFile(file).value(u"acknowledged"_s).toObject();
        QVERIFY(acks.value(u"/a"_s).toObject().value(u"S05"_s).toDouble() > 0);
        QVERIFY(acks.contains(u"folder:3f9a01c2"_s));
        // never-acknowledgeable codes are refused with a warning
        for (const QString &code : {u"S06"_s, u"S10"_s, u"S11"_s, u"S14"_s, u"S15"_s, u"S20"_s, u"S21"_s, u"S29"_s, u"S34"_s, u"S35"_s, u"S36"_s,
                                    u"S38"_s, u"S41"_s, u"S42"_s, u"S43"_s}) {
            QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"refusing to acknowledge.*"_s + code));
            trust.acknowledgeWarning(u"/a"_s, code);
            QVERIFY2(!trust.warningAcknowledged(u"/a"_s, code), qPrintable(code));
        }
        trust.clearAcknowledged(u"/a"_s);
        QVERIFY(!trust.warningAcknowledged(u"/a"_s, u"S05"_s));
        QVERIFY(trust.warningAcknowledged(u"folder:3f9a01c2"_s, u"S09"_s));
        trust.acknowledgeWarning(u"/b"_s, u"S01"_s);
        trust.clearAcknowledged(QString()); // "" = all (resetAcknowledgements)
        QVERIFY(!trust.warningAcknowledged(u"folder:3f9a01c2"_s, u"S09"_s));
        QVERIFY(!trust.warningAcknowledged(u"/b"_s, u"S01"_s));
    }

    void damagedFilesAreMovedAside_data()
    {
        QTest::addColumn<QByteArray>("content");
        QTest::addColumn<QString>("suffix");
        QTest::newRow("not json") << QByteArray("{roots: nope") << u".corrupt-"_s;
        QTest::newRow("not an object") << QByteArray("[1,2]") << u".corrupt-"_s;
        QTest::newRow("too large") << QByteArray(1024 * 1024 + 1, ' ') << u".corrupt-"_s;
        QTest::newRow("newer") << QByteArray(R"({"v":2,"roots":{"/a":{}}})") << u".v2.bak"_s;
    }

    void damagedFilesAreMovedAside()
    {
        QFETCH(QByteArray, content);
        QFETCH(QString, suffix);
        const QString file = freshFile();
        QDir().mkpath(QFileInfo(file).absolutePath());
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(content);
        f.close();
        TrustStore trust(file);
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"trust store: moved.*"_s));
        QVERIFY(trust.rootEntries().isEmpty()); // first use: the file is moved aside, empty store
        QVERIFY(!QFileInfo::exists(file));
        const QStringList aside = QDir(QFileInfo(file).absolutePath()).entryList({u"trust.json*"_s}, QDir::Files);
        QCOMPARE(aside.size(), 1);
        QVERIFY2(aside.at(0).startsWith(u"trust.json"_s + suffix), qPrintable(aside.at(0)));
        // the next change writes a fresh file
        trust.acknowledgeWarning(u"/a"_s, u"S05"_s);
        QCOMPARE(readFile(file).value(u"v"_s).toInt(), 1);
    }

    void nonRegularFileIsMovedAside()
    {
        const QString file = freshFile();
        QDir().mkpath(file); // a directory where the file should be
        TrustStore trust(file);
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"trust store: moved.*"_s));
        QVERIFY(trust.rootEntries().isEmpty());
        QVERIFY(!QFileInfo(file).isDir());
    }

    void symlinkedStateDirIsNotWritten()
    {
        TempTree elsewhere;
        const QString file = freshFile();
        const QString stateDir = QFileInfo(file).absolutePath();
        QDir().mkpath(QFileInfo(stateDir).absolutePath());
        QVERIFY(QFile::link(elsewhere.root(), stateDir));
        TrustStore trust(file);
        QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"trust store: refusing to write.*"_s));
        trust.acknowledgeWarning(u"/a"_s, u"S05"_s);
        QVERIFY(!QFileInfo::exists(elsewhere.path(u"trust.json"_s)));
        QVERIFY(trust.warningAcknowledged(u"/a"_s, u"S05"_s)); // kept in memory for this session
    }
};

QTEST_GUILESS_MAIN(TestTrustStore)
#include "tst_truststore.moc"
