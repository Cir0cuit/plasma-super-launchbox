// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_signaturechecker:
//  * slb-probe and gpg are scripts written into the test home (the job gives gpg an environment of
//    exactly PATH/LANG/LC_ALL, so the PATH stubs' SLB_STUB_* modes cannot reach them); they record
//    their arguments, environment and the files they were given;
//  * every state from the gpg status lines; [S10] for BADSIG and no finding for unsigned, valid
//    and every CannotVerify case; [S11] and TOFU with a real TrustStore;
//  * the exact gpg argv and environment, files 0600 in a 0700 directory below runtimeBase,
//    the directory removed afterwards; the digest file holds the hex digest without a newline;
//  * the .sig.json cache: written for verdicts, not for machine problems; a second instance takes
//    the result from the cache without starting anything; a new identity (mtime) checks again;
//    refresh() ignores the cache;
//  * probe and gpg timeouts kill the process and give "error"; one verification at a time across
//    instances; whenReady (queued answer, waiting, timeout); disabled → "" and no process; the
//    2 s debounce after setItems; forget and items that disappear;
//  * one end-to-end case with the real slb-probe and the real gpg: a key generated in the test
//    home signs a fixture AppImage (skipped when gpg is not installed).

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QProcess>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>

#include <sys/stat.h>

#include "apicheck.h"
#include "fixtures.h"
#include "formatfixtures.h"
#include "signaturechecker.h"
#include "truststore.h"

using namespace SLB;
using namespace SLB::Test;

namespace
{
constexpr int kWait = 15000;
const QString kFpr = QStringLiteral("0A1B2C3D4E5F60718293A4B5C6D7E8F901234567");
const QString kOtherFpr = QStringLiteral("FFFFEEEEDDDDCCCCBBBBAAAA9999888877776666");
const QByteArray kDigest = "5d41402abc4b2a76b9719d911017c592aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

QByteArray readAll(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

int lineCount(const QString &path)
{
    return int(readAll(path).count('\n'));
}

QString cacheKey(const ItemInfo &i)
{
    const QString material = i.canonicalPath + QChar(0) + QString::number(i.size) + QChar(0) + QString::number(i.mtimeNs) + QChar(0) + QString::number(i.inode);
    return QString::fromLatin1(QCryptographicHash::hash(material.toUtf8(), QCryptographicHash::Sha1).toHex());
}

QString validsig(const QString &fpr)
{
    return QStringLiteral("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1234 Someone\n[GNUPG:] VALIDSIG 8293A4B5C6D7E8F901234567AAAAAAAAAAAAAAAA 2026-10-19 1792396800 0 4 0 22 8 00 ")
        + fpr + QStringLiteral("\n[GNUPG:] TRUST_UNDEFINED 0 pgp\n");
}
}

class TestSignatureChecker : public QObject
{
    Q_OBJECT

    std::unique_ptr<TempTree> m_tree;
    QString m_log; // directory for the stubs' records
    QString m_probe, m_gpg;
    int m_fileCounter = 0;

    QString script(const QString &name, const QByteArray &body)
    {
        const QString path = m_tree->write(QStringLiteral("bin/") + name, "#!/bin/sh\n" + body, 0755);
        return path;
    }

    /// Probe stub: logs its arguments, detects overlapping runs, sleeps, prints `json`, exits `code`.
    /// sleep "hang" replaces the shell by `sleep 8`, so a kill leaves no orphan behind.
    void setProbe(const QByteArray &json, int code = 0, const QByteArray &sleep = "0")
    {
        const QByteArray log = m_log.toUtf8();
        m_tree->write(QStringLiteral("probe-response.json"), json);
        m_probe = script(QStringLiteral("probe"),
                         "printf '%s\\n' \"$*\" >> '" + log + "/probe.calls'\n"
                         "if ! mkdir '" + log + "/lock' 2>/dev/null; then echo overlap >> '" + log + "/overlap'; fi\n"
                         + (sleep == "hang" ? QByteArray("exec sleep 8\n") : "sleep " + sleep + "\n") +
                         "rmdir '" + log + "/lock'\n"
                         "cat '" + m_tree->path(QStringLiteral("probe-response.json")).toUtf8() + "'\n"
                         "echo " + QByteArray::number(code) + " > '" + log + "/probe.done'\n"
                         "exit " + QByteArray::number(code) + "\n");
    }

    void setSignedProbe()
    {
        setProbe(QByteArray("{\"signed\":true,\"digest\":\"") + kDigest + "\",\"signature\":\"SIGNATURE\\n\",\"key\":\"PUBLIC KEY\\n\"}");
    }

    /// gpg stub: records argv, environment, the homedir and its files; prints `status` for --verify.
    void setGpg(const QString &status, int verifyCode = 0, const QByteArray &verifySleep = "0", int importCode = 0)
    {
        const QByteArray log = m_log.toUtf8();
        m_tree->write(QStringLiteral("gpg-status.txt"), status.toUtf8());
        m_gpg = script(QStringLiteral("gpg"),
                       "L='" + log + "'\n"
                       "printf '%s\\n' \"$*\" >> \"$L/gpg.calls\"\n"
                       "env | sort > \"$L/gpg.env\"\n"
                       "case \" $* \" in\n"
                       "*\" --import \"*)\n"
                       "  echo \"$2\" > \"$L/gpg.home\"\n"
                       "  stat -c '%a' \"$2\" \"$2/key.asc\" \"$2/sig.asc\" \"$2/digest.txt\" > \"$L/gpg.modes\"\n"
                       "  cat \"$2/digest.txt\" > \"$L/gpg.digest\"; cat \"$2/key.asc\" > \"$L/gpg.key\"; cat \"$2/sig.asc\" > \"$L/gpg.sig\"\n"
                       "  exit " + QByteArray::number(importCode) + " ;;\n"
                       "esac\n"
                       + (verifySleep == "hang" ? QByteArray("exec sleep 8\n") : "sleep " + verifySleep + "\n") +
                       "cat '" + m_tree->path(QStringLiteral("gpg-status.txt")).toUtf8() + "'\n"
                       "exit " + QByteArray::number(verifyCode) + "\n");
    }

    Paths paths() const
    {
        Paths p = scratchPaths();
        p.probe = m_probe;
        return p;
    }

    ToolSnapshot tools() const
    {
        ToolSnapshot t;
        t.gpg = m_gpg;
        return t;
    }

    ItemInfo appItem(const QByteArray &bytes = "fake appimage")
    {
        const QString path = m_tree->write(QStringLiteral("apps/app%1.AppImage").arg(++m_fileCounter), bytes, 0755);
        ItemInfo i = item(path, Kind::AppImage);
        struct stat st{};
        ::stat(QFile::encodeName(path).constData(), &st);
        i.size = st.st_size;
        i.mtimeNs = qint64(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec;
        i.inode = st.st_ino;
        i.hints.appImageType = 2;
        return i;
    }

    std::unique_ptr<SignatureChecker> checker(TrustStore *trust = nullptr)
    {
        auto c = std::make_unique<SignatureChecker>(trust);
        c->setPaths(paths());
        c->setTools(tools());
        return c;
    }

    QString sigJson(const ItemInfo &i) const
    {
        return paths().iconCacheDir() + QLatin1Char('/') + cacheKey(i) + QStringLiteral(".sig.json");
    }

    void clearLogs()
    {
        QDir(m_log).removeRecursively();
        QDir().mkpath(m_log);
    }

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.25"); // debounce 0.5 s, probe 2.5 s, gpg 3.75 s
        m_tree = std::make_unique<TempTree>();
        m_log = m_tree->mkdir(QStringLiteral("log"), 0700);
        QVERIFY(!paths().runtimeBase.isEmpty());
    }

    void init()
    {
        clearLogs();
        setProbe(R"({"signed":false,"digest":"","signature":"","key":""})");
        setGpg(validsig(kFpr));
    }

    void availableAndErrorText()
    {
        SignatureChecker c(nullptr);
        QVERIFY(!c.available());
        QCOMPARE(c.errorText(), QStringLiteral("gpg"));
        QSignalSpy avail(&c, &SignatureChecker::availableChanged);
        QSignalSpy err(&c, &SignatureChecker::errorTextChanged);
        c.setTools(tools());
        QVERIFY(c.available());
        QCOMPARE(c.errorText(), QString());
        QCOMPARE(avail.count(), 1);
        QCOMPARE(err.count(), 1);
        c.setEnabled(false);
        QVERIFY(!c.available());
        QCOMPARE(c.errorText(), QString());
        QCOMPARE(avail.count(), 2);
        c.setTools(ToolSnapshot());
        QCOMPARE(c.errorText(), QString()); // disabled: no error
        c.setEnabled(true);
        QCOMPARE(c.errorText(), QStringLiteral("gpg"));
    }

    void notApplicable()
    {
        auto c = checker();
        ItemInfo elf = item(m_tree->write(QStringLiteral("x/tool"), "\x7f" "ELF", 0755), Kind::Elf);
        ItemInfo type1 = appItem();
        type1.hints.appImageType = 1;
        c->setItems({elf, type1});
        c->check(elf);
        c->check(type1);
        QTest::qWait(800);
        for (const ItemInfo &i : {elf, type1}) {
            QCOMPARE(c->state(i.key), QString());
            QCOMPARE(c->signature(i.key).status, SignatureState::Status::NotApplicable);
            QVERIFY(c->findings(i.key).isEmpty());
        }
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 0);
    }

    void unsignedAfterDebounce()
    {
        auto c = checker();
        const ItemInfo i = appItem();
        QSignalSpy spy(c.get(), &SignatureChecker::stateChanged);
        c->setItems({i});
        QCOMPARE(c->state(i.key), QStringLiteral("checking"));
        QCOMPARE(c->signature(i.key).status, SignatureState::Status::Pending);
        QCOMPARE(spy.count(), 1);
        QTest::qWait(200); // inside the (scaled) 2 s debounce: nothing started yet
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 0);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("unsigned"), kWait);
        QCOMPARE(readAll(m_log + QStringLiteral("/probe.calls")), QByteArray("digest ") + i.canonicalPath.toUtf8() + "\n");
        QVERIFY(c->findings(i.key).isEmpty());
        QVERIFY(!QFile::exists(m_log + QStringLiteral("/gpg.calls"))); // unsigned needs no gpg
        QCOMPARE(spy.count(), 2);
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(sigJson(i)), kWait);
        const QJsonObject cached = QJsonDocument::fromJson(readAll(sigJson(i))).object();
        QCOMPARE(cached.value(QStringLiteral("v")).toInt(), 1);
        QCOMPARE(cached.value(QStringLiteral("state")).toString(), QStringLiteral("unsigned"));
        struct stat st{};
        QCOMPARE(::stat(QFile::encodeName(sigJson(i)).constData(), &st), 0);
        QCOMPARE(int(st.st_mode & 0777), 0600);
        // A second setItems with the same identity does not check again.
        c->setItems({i});
        QTest::qWait(800);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 1);
    }

    void validGpgArgvEnvAndFiles()
    {
        setSignedProbe();
        auto c = checker();
        const ItemInfo i = appItem();
        c->check(i); // no debounce
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("valid"), kWait);
        QCOMPARE(c->signature(i.key).status, SignatureState::Status::Valid);
        QCOMPARE(c->signature(i.key).fingerprint, kFpr);
        QVERIFY(c->findings(i.key).isEmpty());
        const QVariantMap det = c->details(i.key);
        QCOMPARE(det.value(QStringLiteral("state")).toString(), QStringLiteral("valid"));
        QCOMPARE(det.value(QStringLiteral("fingerprint")).toString(), kFpr);
        QCOMPARE(det.value(QStringLiteral("reason")).toString(), QString());
        QVERIFY(det.contains(QStringLiteral("knownFingerprint")) && det.contains(QStringLiteral("firstSeenMs")));

        // argv, exactly.
        const QString home = QString::fromUtf8(readAll(m_log + QStringLiteral("/gpg.home"))).trimmed();
        QVERIFY(home.startsWith(paths().runtimeBase + QStringLiteral("/gpg-")));
        const QStringList calls = QString::fromUtf8(readAll(m_log + QStringLiteral("/gpg.calls"))).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        QCOMPARE(calls.size(), 2);
        QCOMPARE(calls[0], QStringLiteral("--homedir %1 --batch --no-tty --quiet --no-autostart --no-auto-key-retrieve --import %1/key.asc").arg(home));
        QCOMPARE(calls[1],
                 QStringLiteral("--homedir %1 --batch --no-tty --no-autostart --no-auto-key-retrieve --status-fd 1 --verify %1/sig.asc %1/digest.txt").arg(home));
        // Environment exactly PATH, LANG, LC_ALL (the shell adds PWD, SHLVL and _ itself).
        QStringList env = QString::fromUtf8(readAll(m_log + QStringLiteral("/gpg.env"))).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        env.removeIf([](const QString &l) {
            return l.startsWith(QLatin1String("PWD=")) || l.startsWith(QLatin1String("SHLVL=")) || l.startsWith(QLatin1String("_=")) || l.startsWith(QLatin1String("OLDPWD="));
        });
        QCOMPARE(env, QStringList({QStringLiteral("LANG=C"), QStringLiteral("LC_ALL=C"), QStringLiteral("PATH=/usr/bin:/bin")}));
        // Files and modes; the digest without a newline.
        QCOMPARE(QString::fromUtf8(readAll(m_log + QStringLiteral("/gpg.modes"))).split(QLatin1Char('\n'), Qt::SkipEmptyParts),
                 QStringList({QStringLiteral("700"), QStringLiteral("600"), QStringLiteral("600"), QStringLiteral("600")}));
        QCOMPARE(readAll(m_log + QStringLiteral("/gpg.digest")), kDigest);
        QCOMPARE(readAll(m_log + QStringLiteral("/gpg.key")), QByteArray("PUBLIC KEY\n"));
        QCOMPARE(readAll(m_log + QStringLiteral("/gpg.sig")), QByteArray("SIGNATURE\n"));
        // The temporary GNUPGHOME is gone.
        QTRY_VERIFY_WITH_TIMEOUT(!QFileInfo::exists(home), kWait);
        QVERIFY(QDir(paths().runtimeBase).entryList({QStringLiteral("gpg-*")}, QDir::AllEntries | QDir::Hidden).isEmpty());
        // Cached with the fingerprint.
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(sigJson(i)), kWait);
        const QJsonObject cached = QJsonDocument::fromJson(readAll(sigJson(i))).object();
        QCOMPARE(cached.value(QStringLiteral("state")).toString(), QStringLiteral("valid"));
        QCOMPARE(cached.value(QStringLiteral("fingerprint")).toString(), kFpr);
    }

    void badSignature()
    {
        setSignedProbe();
        setGpg(QStringLiteral("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 627B95DCF0F8DD5D Test\n") + validsig(kFpr), 1);
        auto c = checker();
        const ItemInfo i = appItem();
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("invalid"), kWait);
        QCOMPARE(c->signature(i.key).status, SignatureState::Status::Bad);
        QCOMPARE(c->findings(i.key), QList<Finding>({{QStringLiteral("S10"), Severity::Warning, {i.canonicalPath}}}));
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(sigJson(i)), kWait);
        QCOMPARE(QJsonDocument::fromJson(readAll(sigJson(i))).object().value(QStringLiteral("state")).toString(), QStringLiteral("bad"));
    }

    void cannotVerify_data()
    {
        QTest::addColumn<QString>("status");
        QTest::addColumn<int>("code");
        QTest::addColumn<QString>("reason");
        QTest::newRow("NO_PUBKEY") << "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 627B 22 8 00 1792396800 9 -\n[GNUPG:] NO_PUBKEY 627B95DCF0F8DD5D\n" << 2
                                   << "no-pubkey";
        QTest::newRow("ERRSIG") << "[GNUPG:] ERRSIG 627B 22 8 00 1792396800 4 -\n" << 2 << "errsig";
        QTest::newRow("no status line") << "gpg: something odd\n" << 2 << "no-status";
        QTest::newRow("VALIDSIG but exit 1") << validsig(kFpr) << 1 << "gpg-exit-1";
        QTest::newRow("malformed fingerprint") << QStringLiteral("[GNUPG:] VALIDSIG ABC xyz\n") << 0 << "bad-status";
    }

    void cannotVerify()
    {
        QFETCH(QString, status);
        QFETCH(int, code);
        QFETCH(QString, reason);
        setSignedProbe();
        setGpg(status, code);
        auto c = checker();
        const ItemInfo i = appItem();
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("error"), kWait);
        QCOMPARE(c->signature(i.key).status, SignatureState::Status::CannotVerify);
        QVERIFY(c->findings(i.key).isEmpty());
        QCOMPARE(c->details(i.key).value(QStringLiteral("reason")).toString(), reason);
        // A verdict about the file is cached.
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(sigJson(i)), kWait);
        const QJsonObject cached = QJsonDocument::fromJson(readAll(sigJson(i))).object();
        QCOMPARE(cached.value(QStringLiteral("state")).toString(), QStringLiteral("error"));
        QCOMPARE(cached.value(QStringLiteral("error")).toString(), reason);
    }

    void probeProblems_data()
    {
        QTest::addColumn<QByteArray>("json");
        QTest::addColumn<int>("code");
        QTest::addColumn<QByteArray>("sleep");
        QTest::addColumn<QString>("reason");
        QTest::newRow("exit 3") << QByteArray() << 3 << QByteArray("0") << "probe-exit-3";
        QTest::newRow("garbage") << QByteArray("not json") << 0 << QByteArray("0") << "probe-output";
        QTest::newRow("bad digest") << QByteArray(R"({"signed":true,"digest":"XYZ","signature":"s","key":"k"})") << 0 << QByteArray("0") << "probe-output";
        QTest::newRow("timeout") << QByteArray(R"({"signed":false})") << 0 << QByteArray("hang") << "probe-timeout";
    }

    void probeProblems()
    {
        QFETCH(QByteArray, json);
        QFETCH(int, code);
        QFETCH(QByteArray, sleep);
        QFETCH(QString, reason);
        setProbe(json, code, sleep);
        auto c = checker();
        const ItemInfo i = appItem();
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("error"), kWait);
        QCOMPARE(c->details(i.key).value(QStringLiteral("reason")).toString(), reason);
        QVERIFY(c->findings(i.key).isEmpty());
        QVERIFY(!QFile::exists(m_log + QStringLiteral("/gpg.calls")));
        if (reason == QLatin1String("probe-timeout")) {
            QTest::qWait(300);
            QVERIFY(!QFile::exists(m_log + QStringLiteral("/probe.done"))); // killed, never finished
        }
        // Machine problems are not cached.
        QTest::qWait(300);
        QVERIFY(!QFile::exists(sigJson(i)));
    }

    void largeFileGetsMoreTime()
    {
        // 400 MB: 30 s for the digest (scaled 7.5 s); 10 s (scaled 2.5 s) would not do here.
        setProbe(R"({"signed":false,"digest":"","signature":"","key":""})", 0, "3.5");
        auto c = checker();
        ItemInfo i = appItem();
        i.size = 400'000'000;
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("unsigned"), kWait);
    }

    void probeMissing()
    {
        auto c = std::make_unique<SignatureChecker>(nullptr);
        Paths p = paths();
        p.probe = m_tree->path(QStringLiteral("bin/no-such-probe"));
        c->setPaths(p);
        c->setTools(tools());
        const ItemInfo i = appItem();
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("error"), kWait);
        QCOMPARE(c->details(i.key).value(QStringLiteral("reason")).toString(), QStringLiteral("probe-missing"));
    }

    void gpgMissingThenInstalled()
    {
        setSignedProbe();
        auto c = std::make_unique<SignatureChecker>(nullptr);
        c->setPaths(paths());
        const ItemInfo signedItem = appItem();
        c->check(signedItem);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(signedItem.key), QStringLiteral("error"), kWait);
        QCOMPARE(c->details(signedItem.key).value(QStringLiteral("reason")).toString(), QStringLiteral("gpg-missing"));
        QTest::qWait(300);
        QVERIFY(!QFile::exists(sigJson(signedItem)));
        // gpg appears: the item is checked again.
        c->setTools(tools());
        QTRY_COMPARE_WITH_TIMEOUT(c->state(signedItem.key), QStringLiteral("valid"), kWait);
    }

    void gpgTimeout()
    {
        setSignedProbe();
        setGpg(validsig(kFpr), 0, "hang");
        auto c = checker();
        const ItemInfo i = appItem();
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("error"), kWait);
        QCOMPARE(c->details(i.key).value(QStringLiteral("reason")).toString(), QStringLiteral("gpg-timeout"));
        const QString home = QString::fromUtf8(readAll(m_log + QStringLiteral("/gpg.home"))).trimmed();
        QVERIFY(!home.isEmpty());
        QTRY_VERIFY_WITH_TIMEOUT(!QFileInfo::exists(home), kWait);
    }

    void gpgImportFailureStillVerifies()
    {
        // The import's exit code is ignored; the verification decides (here: no public key).
        setSignedProbe();
        setGpg(QStringLiteral("[GNUPG:] ERRSIG x\n[GNUPG:] NO_PUBKEY 627B95DCF0F8DD5D\n"), 2, "0", 2);
        auto c = checker();
        const ItemInfo i = appItem();
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("error"), kWait);
        QCOMPARE(c->details(i.key).value(QStringLiteral("reason")).toString(), QStringLiteral("no-pubkey"));
        QCOMPARE(lineCount(m_log + QStringLiteral("/gpg.calls")), 2);
    }

    void cacheHitInvalidationAndRefresh()
    {
        setSignedProbe();
        ItemInfo i = appItem();
        {
            auto c = checker();
            c->check(i);
            QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("valid"), kWait);
            QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(sigJson(i)), kWait);
        }
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 1);
        // A new instance (re-created widget) takes the result from the cache.
        auto c2 = checker();
        c2->check(i);
        QCOMPARE(c2->state(i.key), QStringLiteral("checking"));
        QTRY_COMPARE_WITH_TIMEOUT(c2->state(i.key), QStringLiteral("valid"), kWait);
        QCOMPARE(c2->signature(i.key).fingerprint, kFpr);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 1);
        QCOMPARE(lineCount(m_log + QStringLiteral("/gpg.calls")), 2);
        // refresh() ignores the cache.
        c2->refresh();
        QCOMPARE(c2->state(i.key), QStringLiteral("checking"));
        QTRY_COMPARE_WITH_TIMEOUT(c2->state(i.key), QStringLiteral("valid"), kWait);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 2);
        // A changed mtime is a new identity: checked again, through setItems as well.
        ItemInfo changed = i;
        changed.mtimeNs += 1;
        setProbe(R"({"signed":false})");
        c2->setItems({changed});
        QCOMPARE(c2->state(i.key), QStringLiteral("checking"));
        QTRY_COMPARE_WITH_TIMEOUT(c2->state(i.key), QStringLiteral("unsigned"), kWait);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 3);
        // A corrupt cache file is ignored.
        auto c3 = checker();
        ItemInfo other = appItem();
        QDir().mkpath(paths().iconCacheDir());
        QFile f(sigJson(other));
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(R"({"v":1,"state":"valid","fingerprint":""})"); // valid without fingerprint
        f.close();
        c3->check(other);
        QTRY_COMPARE_WITH_TIMEOUT(c3->state(other.key), QStringLiteral("unsigned"), kWait);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 4);
    }

    void oneAtATime()
    {
        setProbe(R"({"signed":false})", 0, "0.15");
        auto a = checker();
        auto b = checker();
        QList<ItemInfo> ia, ib;
        for (int k = 0; k < 3; ++k) {
            ia.append(appItem());
            ib.append(appItem());
        }
        a->setItems(ia);
        b->setItems(ib);
        for (const ItemInfo &i : ib) {
            b->check(i);
        }
        auto allDone = [&]() {
            for (const ItemInfo &i : ia) {
                if (a->state(i.key) != QLatin1String("unsigned")) {
                    return false;
                }
            }
            for (const ItemInfo &i : ib) {
                if (b->state(i.key) != QLatin1String("unsigned")) {
                    return false;
                }
            }
            return true;
        };
        QTRY_VERIFY_WITH_TIMEOUT(allDone(), 30000);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 6);
        QVERIFY2(!QFile::exists(m_log + QStringLiteral("/overlap")), "two verifications ran at the same time");
    }

    void destroyedWhileRunning()
    {
        setProbe(R"({"signed":false})", 0, "hang");
        const ItemInfo i = appItem();
        {
            auto c = checker();
            c->check(i);
            QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(m_log + QStringLiteral("/probe.calls")), kWait);
        } // destroyed with the probe running: killed, the queue moves on
        setProbe(R"({"signed":false})");
        auto c2 = checker();
        const ItemInfo j = appItem();
        c2->check(j);
        QTRY_COMPARE_WITH_TIMEOUT(c2->state(j.key), QStringLiteral("unsigned"), kWait);
    }

    void whenReady()
    {
        setProbe(R"({"signed":false})", 0, "0.3");
        auto c = checker();
        const ItemInfo i = appItem();
        c->setItems({i}); // debounced; whenReady starts it at once
        bool called = false;
        SignatureState got;
        c->whenReady(i.key, 60000, [&](SignatureState s) {
            called = true;
            got = s;
        });
        QVERIFY(!called);
        QTRY_VERIFY_WITH_TIMEOUT(called, kWait);
        QCOMPARE(got.status, SignatureState::Status::Unsigned);

        // Not pending: answered on the next event loop turn, never synchronously.
        bool second = false;
        c->whenReady(i.key, 60000, [&](SignatureState s) {
            second = true;
            got = s;
        });
        QVERIFY(!second);
        QTRY_VERIFY(second);
        QCOMPARE(got.status, SignatureState::Status::Unsigned);

        // Unknown key → NotApplicable.
        bool third = false;
        c->whenReady(QStringLiteral("/nowhere"), 100, [&](SignatureState s) {
            third = true;
            got = s;
        });
        QTRY_VERIFY(third);
        QCOMPARE(got.status, SignatureState::Status::NotApplicable);

        // Timeout: still Pending.
        setProbe(R"({"signed":false})", 0, "hang");
        const ItemInfo slow = appItem();
        c->check(slow);
        bool timedOut = false;
        c->whenReady(slow.key, 200, [&](SignatureState s) {
            timedOut = true;
            got = s;
        });
        QTRY_VERIFY_WITH_TIMEOUT(timedOut, kWait);
        QCOMPARE(got.status, SignatureState::Status::Pending);
        c->forget({slow.key});
    }

    // A launch waits a limited time for its file's result and goes on unchecked without one.
    // A check of another file that nobody waits for (it may read a large AppImage for minutes)
    // gives way to it and is done afterwards; a check that a launch waits for itself is left alone.
    void waitingLaunchInterruptsAnotherFilesCheck_data()
    {
        QTest::addColumn<bool>("sameWidget");
        QTest::newRow("same widget") << true;
        QTest::newRow("another widget") << false; // the queue is one for the process
    }

    void waitingLaunchInterruptsAnotherFilesCheck()
    {
        QFETCH(bool, sameWidget);
        setProbe(R"({"signed":false})", 0, "hang");
        auto a = checker();
        auto other = sameWidget ? nullptr : checker();
        SignatureChecker *b = sameWidget ? a.get() : other.get();
        const ItemInfo large = appItem();
        const ItemInfo wanted = appItem();
        a->check(large);
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(m_log + QStringLiteral("/probe.calls")), kWait); // its check hangs in the probe
        clearLogs();
        setProbe(R"({"signed":false})"); // every later probe answers at once
        QList<ItemInfo> items{wanted};
        if (sameWidget) {
            items.prepend(large);
        }
        b->setItems(items);
        bool called = false;
        SignatureState got;
        b->whenReady(wanted.key, 8000, [&](SignatureState s) { // 2 s here; the hanging probe is given 2.5 s
            called = true;
            got = s;
        });
        QTRY_VERIFY_WITH_TIMEOUT(called, kWait);
        QCOMPARE(got.status, SignatureState::Status::Unsigned); // its own result, not "still checking"
        // the interrupted check is done afterwards, from its start
        QTRY_COMPARE_WITH_TIMEOUT(a->state(large.key), QStringLiteral("unsigned"), kWait);
        QFile calls(m_log + QStringLiteral("/probe.calls"));
        QVERIFY(calls.open(QIODevice::ReadOnly));
        const QList<QByteArray> lines = calls.readAll().trimmed().split('\n');
        QCOMPARE(lines.size(), 2);
        QVERIFY2(lines.at(0).contains(QFile::encodeName(wanted.path)), lines.at(0).constData());
        QVERIFY2(lines.at(1).contains(QFile::encodeName(large.path)), lines.at(1).constData());

        // a check that a launch waits for is not interrupted by another launch
        setProbe(R"({"signed":false})", 0, "hang");
        clearLogs();
        const ItemInfo first = appItem();
        const ItemInfo second = appItem();
        a->check(first);
        b->check(second);
        bool firstCalled = false, secondCalled = false;
        SignatureState secondGot;
        a->whenReady(first.key, 60000, [&](SignatureState) {
            firstCalled = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(m_log + QStringLiteral("/probe.calls")), kWait);
        b->whenReady(second.key, 800, [&](SignatureState s) { // 200 ms
            secondCalled = true;
            secondGot = s;
        });
        QTRY_VERIFY_WITH_TIMEOUT(secondCalled, kWait);
        QCOMPARE(secondGot.status, SignatureState::Status::Pending);
        QVERIFY(!firstCalled);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 1); // still the first file's probe
        a->forget({first.key});
        b->forget({second.key});
        QVERIFY(firstCalled);
    }

    void disabled()
    {
        setSignedProbe();
        auto c = checker();
        c->setEnabled(false);
        const ItemInfo i = appItem();
        c->setItems({i});
        c->check(i);
        QCOMPARE(c->state(i.key), QString());
        QCOMPARE(c->signature(i.key).status, SignatureState::Status::NotApplicable);
        bool called = false;
        SignatureState got;
        got.status = SignatureState::Status::Pending;
        c->whenReady(i.key, 1000, [&](SignatureState s) {
            called = true;
            got = s;
        });
        QTRY_VERIFY(called);
        QCOMPARE(got.status, SignatureState::Status::NotApplicable);
        QTest::qWait(800);
        QCOMPARE(lineCount(m_log + QStringLiteral("/probe.calls")), 0);
        // Enabling schedules the remembered items.
        QSignalSpy spy(c.get(), &SignatureChecker::stateChanged);
        c->setEnabled(true);
        QVERIFY(spy.count() >= 1);
        QCOMPARE(c->state(i.key), QStringLiteral("checking"));
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("valid"), kWait);
        // Disabling hides the result.
        c->setEnabled(false);
        QCOMPARE(c->state(i.key), QString());
        QVERIFY(c->findings(i.key).isEmpty());
        QCOMPARE(c->details(i.key).value(QStringLiteral("state")).toString(), QString());
    }

    void forgetAndRemovedItems()
    {
        auto c = checker();
        const ItemInfo a = appItem();
        const ItemInfo b = appItem();
        c->setItems({a, b});
        QTRY_VERIFY_WITH_TIMEOUT(c->state(a.key) == QLatin1String("unsigned") && c->state(b.key) == QLatin1String("unsigned"), kWait);
        QSignalSpy spy(c.get(), &SignatureChecker::stateChanged);
        c->setItems({a});
        QCOMPARE(c->state(b.key), QString());
        QCOMPARE(spy.count(), 1);
        QCOMPARE(spy.at(0).at(0).toString(), b.key);
        c->forget({a.key});
        QCOMPARE(c->state(a.key), QString());
        QCOMPARE(spy.count(), 2);
    }

    void tofuAndSignerChanged()
    {
        setSignedProbe();
        TrustStore trust(scratchPaths().trustFile(QStringLiteral("tsttoken01")));
        auto c = checker(&trust);
        const ItemInfo i = appItem();
        // First sight: the signer is recorded silently.
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("valid"), kWait);
        QCOMPARE(trust.appImageSigner(i.key), kFpr);
        QVERIFY(c->findings(i.key).isEmpty());
        const qint64 firstSeen = c->details(i.key).value(QStringLiteral("firstSeenMs")).toLongLong();
        QVERIFY(firstSeen > 0); // "first seen {date}"
        QCOMPARE(firstSeen, trust.appImageSignerFirstSeenMs(i.key));
        // Same signer again (new file version): still valid.
        ItemInfo v2 = i;
        v2.mtimeNs += 7;
        c->check(v2);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("valid"), kWait);
        // Another signer: signer-changed + S11 with both fingerprints, until the user trusts the new key.
        setGpg(validsig(kOtherFpr));
        ItemInfo v3 = i;
        v3.mtimeNs += 9;
        c->check(v3);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("signer-changed"), kWait);
        QCOMPARE(trust.appImageSigner(i.key), kFpr); // not overwritten
        QCOMPARE(c->findings(i.key),
                 QList<Finding>({{QStringLiteral("S11"),
                                  Severity::Warning,
                                  {i.canonicalPath, QStringLiteral("FFFF EEEE DDDD CCCC BBBB AAAA 9999 8888 7777 6666"),
                                   QStringLiteral("0A1B 2C3D 4E5F 6071 8293 A4B5 C6D7 E8F9 0123 4567")}}}));
        QCOMPARE(c->details(i.key).value(QStringLiteral("knownFingerprint")).toString(), kFpr);
        QSignalSpy spy(c.get(), &SignatureChecker::stateChanged);
        c->trustNewKey(i.key);
        QVERIFY(spy.count() >= 1);
        QCOMPARE(trust.appImageSigner(i.key), kOtherFpr);
        QCOMPARE(c->state(i.key), QStringLiteral("valid"));
        QVERIFY(c->findings(i.key).isEmpty());
    }

    void withoutTrustStoreNoSignerChange()
    {
        // Without a TrustStore a valid signature stays "valid".
        setSignedProbe();
        auto c = checker(nullptr);
        const ItemInfo i = appItem();
        c->check(i);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(i.key), QStringLiteral("valid"), kWait);
        c->trustNewKey(i.key); // no crash without a store
        QVERIFY(c->findings(i.key).isEmpty());
    }

    void realGpg()
    {
        const QString gpg = QStandardPaths::findExecutable(QStringLiteral("gpg"), {QStringLiteral("/usr/bin"), QStringLiteral("/bin")});
        if (gpg.isEmpty()) {
            QSKIP("gpg is not installed: the end-to-end verification is not tested");
        }
        const QString gpgconf = QStandardPaths::findExecutable(QStringLiteral("gpgconf"), {QStringLiteral("/usr/bin"), QStringLiteral("/bin")});
        const QString keyHome = m_tree->mkdir(QStringLiteral("signer-gnupg"), 0700);
        auto runGpg = [&](const QStringList &args, const QByteArray &input = {}) {
            QProcess p;
            p.start(gpg, QStringList{QStringLiteral("--homedir"), keyHome, QStringLiteral("--batch"), QStringLiteral("--pinentry-mode"),
                                     QStringLiteral("loopback"), QStringLiteral("--passphrase"), QString()}
                             + args);
            p.write(input);
            p.closeWriteChannel();
            p.waitForFinished(60000);
            return QPair<int, QByteArray>(p.exitCode(), p.readAllStandardOutput());
        };
        auto cleanup = qScopeGuard([&]() {
            if (!gpgconf.isEmpty()) {
                QProcess::execute(gpgconf, {QStringLiteral("--homedir"), keyHome, QStringLiteral("--kill"), QStringLiteral("all")});
                QProcess::execute(gpgconf, {QStringLiteral("--homedir"), keyHome, QStringLiteral("--remove-socketdir")});
            }
        });
        // Making the signing key needs gpg-agent. Some containers cannot start it (no usable socket
        // directory: gpg then says "No agent running"); that is the environment, not the checker,
        // so the test is skipped there. Wherever the agent starts, every step below must pass.
        if (!gpgconf.isEmpty()) {
            QProcess launch;
            launch.start(gpgconf, {QStringLiteral("--homedir"), keyHome, QStringLiteral("--launch"), QStringLiteral("gpg-agent")});
            launch.waitForFinished(30000);
            if (launch.exitStatus() != QProcess::NormalExit || launch.exitCode() != 0) {
                const QByteArray why = launch.readAllStandardError().trimmed().split('\n').value(0); // gpgconf's first line
                QSKIP(qPrintable(QStringLiteral("gpg-agent cannot be started here, so no signing key can be made for the end-to-end test (%1)")
                                     .arg(QString::fromLocal8Bit(why.isEmpty() ? QByteArrayLiteral("gpgconf --launch failed") : why))));
            }
        }
        QCOMPARE(runGpg({QStringLiteral("--quick-gen-key"), QStringLiteral("SLB Test <slb-test@example.invalid>"), QStringLiteral("ed25519"),
                         QStringLiteral("sign"), QStringLiteral("never")})
                     .first,
                 0);
        const QByteArray colons = runGpg({QStringLiteral("--with-colons"), QStringLiteral("--list-keys")}).second;
        QString fpr;
        for (const QByteArray &line : colons.split('\n')) {
            if (line.startsWith("fpr:")) {
                fpr = QString::fromLatin1(line.split(':').value(9));
                break;
            }
        }
        QCOMPARE(fpr.size(), 40);
        const QByteArray key = runGpg({QStringLiteral("--armor"), QStringLiteral("--export")}).second;
        QVERIFY(key.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"));

        using namespace SLB::Test::FormatFixtures;
        AppImageLayout l;
        const QByteArray file = appImage({.squashfs = squashfs({.nodes = appTree(png(16, 16))})}, &l);
        const QString digest = signedDigest(file, l);
        const auto sig = runGpg({QStringLiteral("--armor"), QStringLiteral("--detach-sign")}, digest.toLatin1());
        QCOMPARE(sig.first, 0);
        const QByteArray signedFile = embedSignature(file, l, sig.second, key);

        qputenv("SLB_TEST_ALLOW_GPG", "1");
        qputenv("SLB_TEST_TIME_SCALE", "1");
        auto restore = qScopeGuard([]() {
            qunsetenv("SLB_TEST_ALLOW_GPG");
            qputenv("SLB_TEST_TIME_SCALE", "0.25");
        });
        auto c = std::make_unique<SignatureChecker>(nullptr);
        c->setPaths(scratchPaths()); // the real slb-probe of the build ($SLB_TEST_LIBEXEC)
        ToolSnapshot t;
        t.gpg = gpg;
        c->setTools(t);
        const ItemInfo good = appItem(signedFile);
        c->check(good);
        QTRY_VERIFY_WITH_TIMEOUT(c->state(good.key) != QLatin1String("checking"), 30000);
        QCOMPARE(c->details(good.key).value(QStringLiteral("reason")).toString(), QString());
        QCOMPARE(c->state(good.key), QStringLiteral("valid"));
        QCOMPARE(c->signature(good.key).fingerprint, fpr);

        QByteArray tampered = signedFile;
        tampered[l.squashfsOffset + 10] = char(tampered[l.squashfsOffset + 10] ^ 0x01);
        const ItemInfo bad = appItem(tampered);
        c->check(bad);
        QTRY_VERIFY_WITH_TIMEOUT(c->state(bad.key) != QLatin1String("checking"), 30000);
        QCOMPARE(c->state(bad.key), QStringLiteral("invalid"));
        QCOMPARE(c->findings(bad.key).value(0).code, QStringLiteral("S10"));

        const ItemInfo plain = appItem(file);
        c->check(plain);
        QTRY_COMPARE_WITH_TIMEOUT(c->state(plain.key), QStringLiteral("unsigned"), 30000);
        QVERIFY(QDir(scratchPaths().runtimeBase).entryList({QStringLiteral("gpg-*")}, QDir::AllEntries | QDir::Hidden).isEmpty());
    }
};

QTEST_GUILESS_MAIN(TestSignatureChecker)
#include "tst_signaturechecker.moc"
