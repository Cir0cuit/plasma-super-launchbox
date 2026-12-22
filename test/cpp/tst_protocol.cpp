// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_protocol: slbproto base64 (round trip, strictness), parseLine and formatLine (verb and field
// charset, empty fields, kMaxLine), LineBuffer (splitting across feeds, overflow at kMaxLine,
// sticky overflow) and every verb of the protocol including ADOPTED.

#include <QObject>
#include <QTest>

#include <string>

#include "protocol.h"

using namespace slbproto;

class TestProtocol : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void b64RoundTrip_data()
    {
        QTest::addColumn<QByteArray>("raw");
        QTest::addColumn<QByteArray>("encoded");
        QTest::newRow("empty") << QByteArray() << QByteArray("");
        QTest::newRow("f") << QByteArray("f") << QByteArray("Zg==");
        QTest::newRow("fo") << QByteArray("fo") << QByteArray("Zm8=");
        QTest::newRow("foo") << QByteArray("foo") << QByteArray("Zm9v");
        QTest::newRow("foobar") << QByteArray("foobar") << QByteArray("Zm9vYmFy");
        QTest::newRow("binary") << QByteArray("\x00\xff\xfe\n \r", 6) << QByteArray("AP/+CiAN");
    }
    void b64RoundTrip()
    {
        QFETCH(QByteArray, raw);
        QFETCH(QByteArray, encoded);
        const std::string enc = b64encode(std::string_view(raw.constData(), static_cast<std::size_t>(raw.size())));
        QCOMPARE(QByteArray::fromStdString(enc), encoded);
        const auto dec = b64decode(enc);
        QVERIFY(dec.has_value());
        QCOMPARE(QByteArray::fromStdString(*dec), raw);
        // agrees with Qt's encoder
        QCOMPARE(QByteArray::fromStdString(enc), raw.toBase64());
    }

    void b64AllBytes()
    {
        std::string all;
        for (int i = 0; i < 256; ++i) {
            all.push_back(static_cast<char>(i));
        }
        for (std::size_t len = 0; len <= all.size(); len += 7) {
            const std::string part = all.substr(0, len);
            QCOMPARE(b64decode(b64encode(part)).value(), part);
        }
    }

    void b64Strict_data()
    {
        QTest::addColumn<QByteArray>("text");
        QTest::newRow("length") << QByteArray("Zg=");
        QTest::newRow("bad char") << QByteArray("Zm9*");
        QTest::newRow("space") << QByteArray("Zm 9");
        QTest::newRow("newline") << QByteArray("Zm9v\n");
        QTest::newRow("url alphabet") << QByteArray("AP_-");
        QTest::newRow("pad in middle") << QByteArray("Zg==Zm9v");
        QTest::newRow("pad first") << QByteArray("=Zm9");
        QTest::newRow("three pads") << QByteArray("Z===");
        QTest::newRow("char after pad") << QByteArray("Zm=v");
        QTest::newRow("non-canonical 1") << QByteArray("Zh==");
        QTest::newRow("non-canonical 2") << QByteArray("Zm9=");
    }
    void b64Strict()
    {
        QFETCH(QByteArray, text);
        QVERIFY(!b64decode(text.toStdString()).has_value());
    }

    void parseValid()
    {
        auto m = parseLine("HELLO 1 0.1.0 2 alice");
        QVERIFY(m);
        QCOMPARE(m->verb, std::string("HELLO"));
        QCOMPARE(m->fields.size(), std::size_t(4));
        QCOMPARE(m->fields[3], std::string("alice"));

        m = parseLine("BYE");
        QVERIFY(m);
        QVERIFY(m->fields.empty());

        // empty b64 field (trailing) and empty fields in the middle
        m = parseLine("CHECK 0 ok - ");
        QVERIFY(m);
        QCOMPARE(m->fields.size(), std::size_t(4));
        QCOMPARE(m->fields[3], std::string());
        m = parseLine("DISPLAY 0  Ojk5 ");
        QVERIFY(m);
        QCOMPARE(m->fields.size(), std::size_t(4));
        QCOMPARE(m->fields[1], std::string());
        QCOMPARE(m->fields[2], std::string("Ojk5"));

        // token characters and base64 characters
        m = parseLine("STARTED 3 superlaunchbox-u1000-k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f.scope 4242");
        QVERIFY(m);
        m = parseLine("OUT 0 1 AP/+CiAN");
        QVERIFY(m);
        m = parseLine("X a:b@c.d_e-f+g/h=");
        QVERIFY(m);
    }

    void parseInvalid_data()
    {
        QTest::addColumn<QByteArray>("line");
        QTest::newRow("empty") << QByteArray();
        QTest::newRow("lower verb") << QByteArray("hello 1");
        QTest::newRow("leading space") << QByteArray(" HELLO");
        QTest::newRow("digit verb") << QByteArray("H3LLO");
        QTest::newRow("cr") << QByteArray("BYE\r");
        QTest::newRow("cr in field") << QByteArray("RUN 0\r");
        QTest::newRow("newline") << QByteArray("RUN 0\nRUN 1");
        QTest::newRow("tab") << QByteArray("RUN\t0");
        QTest::newRow("nul") << QByteArray("RUN 0\0", 6);
        QTest::newRow("quote") << QByteArray("CHECK 0 ok - \"\"");
        QTest::newRow("utf8") << QByteArray("UNIT 0 caf\xc3\xa9");
        QTest::newRow("comma") << QByteArray("OPT 0 a,b 1");
    }
    void parseInvalid()
    {
        QFETCH(QByteArray, line);
        QVERIFY(!parseLine(std::string_view(line.constData(), static_cast<std::size_t>(line.size()))).has_value());
    }

    void parseMaxLine()
    {
        std::string line = "OUT 0 1 ";
        line.append(kMaxLine - line.size(), 'A');
        QCOMPARE(line.size(), kMaxLine);
        QVERIFY(parseLine(line).has_value());
        line.push_back('A');
        QVERIFY(!parseLine(line).has_value());
    }

    void formatLine_()
    {
        QCOMPARE(formatLine(Message{"RUN", {"0"}}), std::string("RUN 0\n"));
        QCOMPARE(formatLine(Message{"BYE", {}}), std::string("BYE\n"));
        QCOMPARE(formatLine(Message{"CHECK", {"0", "ok", "-", ""}}), std::string("CHECK 0 ok - \n"));
        // charset assertions: nothing is produced for a field or verb that would split the line
        QCOMPARE(formatLine(Message{"RUN", {"0 1"}}), std::string());
        QCOMPARE(formatLine(Message{"RUN", {"a\nb"}}), std::string());
        QCOMPARE(formatLine(Message{"ENV", {"0", "A=B"}}), std::string("ENV 0 A=B\n")); // '=' is a base64 character
        QCOMPARE(formatLine(Message{"ENV", {"0", "A B"}}), std::string());
        QCOMPARE(formatLine(Message{"run", {"0"}}), std::string());
        QCOMPARE(formatLine(Message{"", {}}), std::string());
        std::string big(kMaxLine, 'A');
        QCOMPARE(formatLine(Message{"OUT", {big}}), std::string());
    }

    void catalogueRoundTrip_data()
    {
        QTest::addColumn<QString>("verb");
        QTest::addColumn<QStringList>("fields");
        const QString b = QString::fromStdString(b64encode("x y\nz"));
        QTest::newRow("HELLO") << "HELLO" << QStringList{"1", "0.1.0", "2", "alice"};
        QTest::newRow("ENV") << "ENV" << QStringList{"0", QString::fromStdString(b64encode("NAME=va lue"))};
        QTest::newRow("CWD") << "CWD" << QStringList{"0", QString::fromStdString(b64encode("/home/u/My Dir"))};
        QTest::newRow("UNIT") << "UNIT" << QStringList{"0", "k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f", b};
        QTest::newRow("DISPLAY") << "DISPLAY" << QStringList{"0", "", QString::fromStdString(b64encode(":0")), ""};
        QTest::newRow("LIMIT") << "LIMIT" << QStringList{"0", "nice", "-5"};
        QTest::newRow("PIN") << "PIN" << QStringList{"0", QString(64, QLatin1Char('a')), "66306", "4194877", "1834", "1792390000123456789", "1792390000123456789"};
        QTest::newRow("ITEMARG") << "ITEMARG" << QStringList{"0", "1"};
        QTest::newRow("OPT") << "OPT" << QStringList{"0", "allowDangerousEnv", "1"};
        QTest::newRow("RUN") << "RUN" << QStringList{"0"};
        QTest::newRow("CHECK") << "CHECK" << QStringList{"0", "refuse", "S01", b};
        QTest::newRow("CHECK ok") << "CHECK" << QStringList{"0", "ok", "-", ""};
        QTest::newRow("STARTED") << "STARTED" << QStringList{"0", "superlaunchbox-alice-k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f.scope", "1234"};
        QTest::newRow("STARTED noscope") << "STARTED" << QStringList{"0", "-", "1234"};
        QTest::newRow("OUT") << "OUT" << QStringList{"0", "2", b};
        QTest::newRow("EXIT") << "EXIT" << QStringList{"0", "exited", "0"};
        QTest::newRow("EXIT refused") << "EXIT" << QStringList{"0", "refused", "0"};
        QTest::newRow("STOP") << "STOP" << QStringList{"0", "TERM"};
        QTest::newRow("BYE") << "BYE" << QStringList{};
        QTest::newRow("ERROR") << "ERROR" << QStringList{"proto", b};
        QTest::newRow("ADOPTED") << "ADOPTED"
                                 << QStringList{QString::fromStdString(b64encode("/usr/local/libexec/superlaunchbox/adopted/alice/x")),
                                                QString(64, QLatin1Char('0')), "1", "2", "3", "4", "5"};
    }
    void catalogueRoundTrip()
    {
        QFETCH(QString, verb);
        QFETCH(QStringList, fields);
        Message m;
        m.verb = verb.toStdString();
        for (const QString &f : fields) {
            m.fields.push_back(f.toStdString());
        }
        const std::string line = formatLine(m);
        QVERIFY(!line.empty());
        QCOMPARE(line.back(), '\n');
        const auto parsed = parseLine(std::string_view(line).substr(0, line.size() - 1));
        QVERIFY(parsed);
        QCOMPARE(parsed->verb, m.verb);
        QCOMPARE(parsed->fields, m.fields);
    }

    void lineBufferSplits()
    {
        LineBuffer buf;
        buf.feed("HEL");
        QVERIFY(!buf.next());
        buf.feed("LO 1\nRUN 0\nRU");
        QCOMPARE(buf.next().value(), std::string("HELLO 1"));
        QCOMPARE(buf.next().value(), std::string("RUN 0"));
        QVERIFY(!buf.next());
        buf.feed("N 1\n\n");
        QCOMPARE(buf.next().value(), std::string("RUN 1"));
        QCOMPARE(buf.next().value(), std::string()); // an empty line is returned (parseLine rejects it)
        QVERIFY(!buf.next());
        QVERIFY(!buf.overflow());
    }

    void lineBufferOverflowTail()
    {
        LineBuffer buf;
        std::string chunk(64 * 1024, 'A');
        std::size_t fed = 0;
        while (fed <= kMaxLine) {
            buf.feed(chunk);
            fed += chunk.size();
        }
        QVERIFY(buf.overflow());
        QVERIFY(!buf.next());
        buf.feed("\nRUN 0\n");
        QVERIFY(!buf.next()); // sticky
        QVERIFY(buf.overflow());
    }

    void lineBufferExactlyMax()
    {
        LineBuffer buf;
        std::string line(kMaxLine, 'A');
        buf.feed(line);
        QVERIFY(!buf.overflow());
        buf.feed("\n");
        QCOMPARE(buf.next().value().size(), kMaxLine);
        LineBuffer buf2;
        buf2.feed(line + "A\n");
        QVERIFY(!buf2.next());
        QVERIFY(buf2.overflow());
    }
};

QTEST_GUILESS_MAIN(TestProtocol)
#include "tst_protocol.moc"
