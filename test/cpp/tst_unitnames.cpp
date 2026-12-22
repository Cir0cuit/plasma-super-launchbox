// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_unitnames: every name builder of UnitNames, parse() as their exact inverse, foreign names
// (including the run0 session unit) giving nullopt, and the alphabet and length of
// newToken()/newRunId(). Pure; no file system, no D-Bus.

#include <QCryptographicHash>
#include <QObject>
#include <QRegularExpression>
#include <QTest>

#include "unitnames.h"

using namespace SLB;

namespace
{
const QString kTok = QStringLiteral("k3x9q2ma");
const QString kIid = QStringLiteral("5d0c2e9a71b4");
const QString kRid = QStringLiteral("8f3a1c27d94e0b65");
}

class TestUnitNames : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void itemId()
    {
        const QString key = QStringLiteral("/home/alice/Apps/inkview/inkview");
        const QString expected = QString::fromLatin1(QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
        QCOMPARE(UnitNames::itemId(key), expected);
        QCOMPARE(UnitNames::itemId(key).size(), 12);
        QCOMPARE(UnitNames::itemId(QStringLiteral("chain:5c1e9a3f")), QStringLiteral("6882e046018d"));
        // non-ASCII keys hash their UTF-8 bytes
        const QString umlaut = QStringLiteral("/home/alice/Bücher/x.sh");
        QCOMPARE(UnitNames::itemId(umlaut), QString::fromLatin1(QCryptographicHash::hash(umlaut.toUtf8(), QCryptographicHash::Sha1).toHex().left(12)));
    }

    void randomIds()
    {
        static const QRegularExpression runRe(QStringLiteral("^[0-9a-f]{16}$"));
        static const QRegularExpression tokRe(QStringLiteral("^[a-z0-9]{8}$"));
        QSet<QString> runs, tokens;
        for (int i = 0; i < 500; ++i) {
            const QString r = UnitNames::newRunId();
            const QString t = UnitNames::newToken();
            QVERIFY2(runRe.match(r).hasMatch(), qPrintable(r));
            QVERIFY2(tokRe.match(t).hasMatch(), qPrintable(t));
            runs.insert(r);
            tokens.insert(t);
        }
        QCOMPARE(runs.size(), 500);
        QVERIFY(tokens.size() > 495);
    }

    void builders()
    {
        QCOMPARE(UnitNames::runUnit(kTok, kIid, kRid), QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@8f3a1c27d94e0b65.service"));
        QCOMPARE(UnitNames::runUnit(kTok, kIid, QStringLiteral("single")), QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@single.service"));
        QCOMPARE(UnitNames::terminalOuterUnit(kTok, kIid, kRid), QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@8f3a1c27d94e0b65-term.service"));
        QCOMPARE(UnitNames::terminalOuterUnit(kTok, kIid, QStringLiteral("single")),
                 QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@single-term.service"));
        QCOMPARE(UnitNames::chainStepUnit(kTok, kIid, kRid, 2), QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@8f3a1c27d94e0b65-s2.service"));
        QCOMPARE(UnitNames::loginUnit(kTok, kIid), QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4.service"));
        QCOMPARE(UnitNames::rootSessionUnit(QStringLiteral("alice"), kRid), QStringLiteral("superlaunchbox-alice-session-8f3a1c27d94e0b65"));
        QCOMPARE(UnitNames::rootSuffix(kTok, kIid, kRid), QStringLiteral("k3x9q2ma_5d0c2e9a71b4-8f3a1c27d94e0b65"));
        QCOMPARE(UnitNames::rootScope(QStringLiteral("alice"), UnitNames::rootSuffix(kTok, kIid, kRid)),
                 QStringLiteral("superlaunchbox-alice-k3x9q2ma_5d0c2e9a71b4-8f3a1c27d94e0b65.scope"));
        QCOMPARE(UnitNames::userPattern(kTok), QStringLiteral("app-superlaunchbox-k3x9q2ma_*"));
        QCOMPARE(UnitNames::rootPattern(QStringLiteral("alice"), kTok), QStringLiteral("superlaunchbox-alice-k3x9q2ma_*"));
        QCOMPARE(UnitNames::anyUserPattern(), QStringLiteral("app-superlaunchbox-*"));
    }

    void parseRoundTrip_data()
    {
        QTest::addColumn<QString>("name");
        QTest::addColumn<int>("type");
        QTest::addColumn<QString>("instance");
        QTest::addColumn<QString>("runId");
        QTest::addColumn<int>("step");
        using T = UnitNames::Parsed::Type;
        QTest::newRow("run") << UnitNames::runUnit(kTok, kIid, kRid) << int(T::Run) << kRid << kRid << -1;
        QTest::newRow("run single") << UnitNames::runUnit(kTok, kIid, QStringLiteral("single")) << int(T::Run) << QStringLiteral("single") << QString() << -1;
        QTest::newRow("run login") << UnitNames::runUnit(kTok, kIid, QStringLiteral("login")) << int(T::Run) << QStringLiteral("login") << QString() << -1;
        QTest::newRow("outer") << UnitNames::terminalOuterUnit(kTok, kIid, kRid) << int(T::TerminalOuter) << kRid << kRid << -1;
        QTest::newRow("outer single") << UnitNames::terminalOuterUnit(kTok, kIid, QStringLiteral("single")) << int(T::TerminalOuter)
                                      << QStringLiteral("single") << QString() << -1;
        QTest::newRow("step 1") << UnitNames::chainStepUnit(kTok, kIid, kRid, 1) << int(T::ChainStep) << kRid << kRid << 1;
        QTest::newRow("step 12") << UnitNames::chainStepUnit(kTok, kIid, kRid, 12) << int(T::ChainStep) << kRid << kRid << 12;
        QTest::newRow("login step") << UnitNames::chainStepUnit(kTok, kIid, QStringLiteral("login"), 3) << int(T::ChainStep) << QStringLiteral("login")
                                    << QString() << 3;
        QTest::newRow("login") << UnitNames::loginUnit(kTok, kIid) << int(T::Login) << QString() << QString() << -1;
        QTest::newRow("root") << UnitNames::rootScope(QStringLiteral("alice"), UnitNames::rootSuffix(kTok, kIid, kRid)) << int(T::RootScope) << kRid << kRid
                              << -1;
        QTest::newRow("root single") << UnitNames::rootScope(QStringLiteral("u1000"), UnitNames::rootSuffix(kTok, kIid, QStringLiteral("single")))
                                     << int(T::RootScope) << QStringLiteral("single") << QString() << -1;
        QTest::newRow("root uid fallback") << UnitNames::rootScope(QStringLiteral("U1000"), UnitNames::rootSuffix(kTok, kIid, kRid)) << int(T::RootScope)
                                           << kRid << kRid << -1;
        QTest::newRow("root underscore user") << UnitNames::rootScope(QStringLiteral("_svc_1"), UnitNames::rootSuffix(kTok, kIid, kRid))
                                              << int(T::RootScope) << kRid << kRid << -1;
    }

    void parseRoundTrip()
    {
        QFETCH(QString, name);
        QFETCH(int, type);
        QFETCH(QString, instance);
        QFETCH(QString, runId);
        QFETCH(int, step);
        const auto p = UnitNames::parse(name);
        QVERIFY2(p.has_value(), qPrintable(name));
        QCOMPARE(int(p->type), type);
        QCOMPARE(p->token, kTok);
        QCOMPARE(p->itemId, kIid);
        QCOMPARE(p->instance, instance);
        QCOMPARE(p->runId, runId);
        QCOMPARE(p->step, step);
    }

    void parseForeign_data()
    {
        QTest::addColumn<QString>("name");
        QTest::newRow("run0 session") << UnitNames::rootSessionUnit(QStringLiteral("alice"), kRid);
        QTest::newRow("run0 session service") << UnitNames::rootSessionUnit(QStringLiteral("alice"), kRid) + QStringLiteral(".service");
        QTest::newRow("other app") << QStringLiteral("app-org.kde.konsole@1234.service");
        QTest::newRow("slice") << QStringLiteral("app-superlaunchbox.slice");
        QTest::newRow("short token") << QStringLiteral("app-superlaunchbox-k3x9q2m_5d0c2e9a71b4@8f3a1c27d94e0b65.service");
        QTest::newRow("upper token") << QStringLiteral("app-superlaunchbox-K3X9Q2MA_5d0c2e9a71b4@8f3a1c27d94e0b65.service");
        QTest::newRow("short iid") << QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b@8f3a1c27d94e0b65.service");
        QTest::newRow("bad instance") << QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@notarun.service");
        QTest::newRow("short run") << QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@8f3a1c27.service");
        QTest::newRow("step 0") << QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@8f3a1c27d94e0b65-s0.service");
        QTest::newRow("single step") << QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@single-s1.service");
        QTest::newRow("scope as service") << QStringLiteral("superlaunchbox-alice-k3x9q2ma_5d0c2e9a71b4-8f3a1c27d94e0b65.service");
        QTest::newRow("user scope") << QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4-8f3a1c27d94e0b65.scope");
        QTest::newRow("upper-case user that is no uid") << QStringLiteral("superlaunchbox-U1x-k3x9q2ma_5d0c2e9a71b4-8f3a1c27d94e0b65.scope");
        QTest::newRow("dash user") << QStringLiteral("superlaunchbox-al-ice-k3x9q2ma_5d0c2e9a71b4-8f3a1c27d94e0b65.scope");
        QTest::newRow("empty") << QString();
        QTest::newRow("trailing") << UnitNames::runUnit(kTok, kIid, kRid) + QStringLiteral("x");
        QTest::newRow("newline") << UnitNames::runUnit(kTok, kIid, kRid) + QStringLiteral("\n");
    }

    void parseForeign()
    {
        QFETCH(QString, name);
        QVERIFY2(!UnitNames::parse(name).has_value(), qPrintable(name));
    }

    void patternsMatchOwnNames()
    {
        const QRegularExpression user(QRegularExpression::wildcardToRegularExpression(UnitNames::userPattern(kTok)));
        const QRegularExpression root(QRegularExpression::wildcardToRegularExpression(UnitNames::rootPattern(QStringLiteral("alice"), kTok)));
        const QRegularExpression any(QRegularExpression::wildcardToRegularExpression(UnitNames::anyUserPattern()));
        QVERIFY(user.match(UnitNames::runUnit(kTok, kIid, kRid)).hasMatch());
        QVERIFY(user.match(UnitNames::terminalOuterUnit(kTok, kIid, kRid)).hasMatch());
        QVERIFY(user.match(UnitNames::chainStepUnit(kTok, kIid, kRid, 1)).hasMatch());
        QVERIFY(user.match(UnitNames::loginUnit(kTok, kIid)).hasMatch());
        QVERIFY(!user.match(UnitNames::runUnit(QStringLiteral("zzzzzzzz"), kIid, kRid)).hasMatch());
        QVERIFY(any.match(UnitNames::runUnit(QStringLiteral("zzzzzzzz"), kIid, kRid)).hasMatch());
        QVERIFY(root.match(UnitNames::rootScope(QStringLiteral("alice"), UnitNames::rootSuffix(kTok, kIid, kRid))).hasMatch());
        QVERIFY(!root.match(UnitNames::rootSessionUnit(QStringLiteral("alice"), kRid)).hasMatch());
    }
};

QTEST_GUILESS_MAIN(TestUnitNames)
#include "tst_unitnames.moc"
