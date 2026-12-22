// SPDX-License-Identifier: GPL-2.0-or-later
//
// LogTail: start offset at a line start, appends while following, truncation and replacement →
// reset, UTF-8 split across reads, CR handling, ANSI stripping (also split across reads), the live
// partial row, the ring buffer, a missing file that appears, hideMeta, loadEarlier (without a gap
// after the ring buffer dropped rows), clearView (what was cleared is not loaded again; a log cut
// afterwards is loaded in full), read-once without following, the last lines when following stops,
// and the journal source through the stub journalctl (argv, follow, kill when following stops,
// journalctl missing).

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSignalSpy>
#include <QTest>

#include <csignal>
#include <memory>
#include <sys/types.h>

#include "apicheck.h"
#include "fixtures.h"
#include "logtail.h"
#include "stubtools.h"

using namespace SLB;

namespace
{
void appendTo(const QString &path, const QByteArray &bytes)
{
    QFile f(path);
    QVERIFY(f.open(QIODevice::Append));
    QCOMPARE(f.write(bytes), bytes.size());
}

QStringList lines(const LogTail &tail)
{
    QStringList out;
    for (int i = 0; i < tail.rowCount(); ++i) {
        out.append(tail.data(tail.index(i), LogTail::LineRole).toString());
    }
    return out;
}
}

class TestLogTail : public QObject
{
    Q_OBJECT

private:
    Test::TempTree m_tree;

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.1"); // 200 ms coalescing and the 1 s poll become 20 / 100 ms
    }

    void conventions()
    {
        SLB_REQUIRE_CONVENTIONS(LogTail::staticMetaObject);
        LogTail tail;
        QCOMPARE(tail.roleNames().value(LogTail::LineRole), QByteArray("line"));
        QCOMPARE(tail.roleNames().value(LogTail::MetaRole), QByteArray("meta"));
        QCOMPARE(tail.maxLines(), 5000);
        QVERIFY(!tail.follow());
    }

    void startOffsetAtLineStart()
    {
        const QString path = m_tree.write(QStringLiteral("big.log"), QByteArray());
        QByteArray content;
        int n = 0;
        while (content.size() < 300 * 1024) {
            content += "row " + QByteArray::number(n++) + " " + QByteArray(40, 'x') + '\n';
        }
        appendTo(path, content);
        LogTail tail;
        tail.setMaxLines(100000);
        tail.setPath(path);
        QTRY_VERIFY(tail.available());
        QTRY_VERIFY(tail.rowCount() > 0);
        QVERIFY(tail.truncated());
        QCOMPARE(tail.fileSize(), content.size());
        const QString first = lines(tail).constFirst();
        QVERIFY2(first.startsWith(QLatin1String("row ")), qPrintable(first)); // a whole line, not a fragment
        QCOMPARE(lines(tail).constLast(), QStringLiteral("row %1 %2").arg(n - 1).arg(QString(40, QLatin1Char('x'))));
        // the window is 256 KiB
        int bytes = 0;
        for (const QString &l : lines(tail)) {
            bytes += int(l.size()) + 1;
        }
        QVERIFY(bytes <= 256 * 1024);
        QVERIFY(bytes > 250 * 1024);

        // loadEarlier: the rest, up to the start of the file
        tail.loadEarlier();
        QCOMPARE(lines(tail).constFirst(), QStringLiteral("row 0 %1").arg(QString(40, QLatin1Char('x'))));
        QCOMPARE(tail.rowCount(), n);
        QVERIFY(!tail.truncated());
    }

    void appendsWhileFollowing()
    {
        const QString path = m_tree.write(QStringLiteral("follow.log"), "one\n");
        LogTail tail;
        QSignalSpy appended(&tail, &LogTail::linesAppended);
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(lines(tail), QStringList{QStringLiteral("one")});
        appendTo(path, "two\nthree\n");
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("one"), QStringLiteral("two"), QStringLiteral("three")}));
        QVERIFY(appended.size() >= 2);
        QCOMPARE(appended.constLast().at(1).toInt(), 2);
        QCOMPARE(tail.allText(), QStringLiteral("one\ntwo\nthree"));
    }

    void truncationResets()
    {
        const QString path = m_tree.write(QStringLiteral("trunc.log"), "a\nb\nc\n");
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(tail.rowCount(), 3);
        QSignalSpy reset(&tail, &LogTail::reset);
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
        f.write("x\n");
        f.close();
        QTRY_COMPARE(lines(tail), QStringList{QStringLiteral("x")});
        QVERIFY(reset.size() >= 1);
    }

    void replacedFileResets()
    {
        const QString path = m_tree.write(QStringLiteral("replaced.log"), "old\n");
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(lines(tail), QStringList{QStringLiteral("old")});
        const QString other = m_tree.write(QStringLiteral("replacement.tmp"), "new 1\nnew 2 longer than before\n");
        QVERIFY(::rename(QFile::encodeName(other).constData(), QFile::encodeName(path).constData()) == 0);
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("new 1"), QStringLiteral("new 2 longer than before")}));
    }

    void utf8SplitAcrossReads()
    {
        const QString path = m_tree.write(QStringLiteral("utf8.log"), QByteArray());
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_VERIFY(tail.available());
        const QByteArray e = QStringLiteral("é").toUtf8();
        QCOMPARE(e.size(), 2);
        appendTo(path, "caf" + e.left(1));
        QTRY_COMPARE(tail.fileSize(), 4);
        QTest::qWait(150);
        appendTo(path, e.mid(1) + "\n");
        QTRY_COMPARE(lines(tail), QStringList{QStringLiteral("café")});
    }

    void carriageReturns()
    {
        const QString path = m_tree.write(QStringLiteral("cr.log"), "dos line\r\nprogress 10%\rprogress 50%\rprogress 100%\ndone\n");
        LogTail tail;
        tail.setPath(path);
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("dos line"), QStringLiteral("progress 100%"), QStringLiteral("done")}));
    }

    void ansiAndControls()
    {
        const QString path = m_tree.write(QStringLiteral("ansi.log"),
                                          "\x1b[1;31mred\x1b[0m text\n"
                                          "\x1b]0;window title\x07osc bel\n"
                                          "\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\ st\n"
                                          "two\x1b" "Cbyte\n"
                                          "tab\there\x01\x02 bell\x07\n");
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(lines(tail),
                     QStringList({QStringLiteral("red text"), QStringLiteral("osc bel"), QStringLiteral("link st"), QStringLiteral("twobyte"),
                                  QStringLiteral("tab\there bell")}));
        // an escape sequence split across two reads
        appendTo(path, "split \x1b[3");
        QTRY_COMPARE(tail.fileSize(), QFileInfo(path).size());
        QTest::qWait(150);
        appendTo(path, "2mgreen\n");
        QTRY_COMPARE(lines(tail).constLast(), QStringLiteral("split green"));
    }

    void liveRow()
    {
        const QString path = m_tree.write(QStringLiteral("live.log"), "before\nPassword:");
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("before"), QStringLiteral("Password:")}));
        QSignalSpy changed(&tail, &LogTail::dataChanged);
        appendTo(path, " secret");
        QTRY_COMPARE(lines(tail).constLast(), QStringLiteral("Password: secret"));
        QCOMPARE(tail.rowCount(), 2);
        appendTo(path, "\nnext\n");
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("before"), QStringLiteral("Password: secret"), QStringLiteral("next")}));
        QVERIFY(!changed.isEmpty());
        // a lone CR on the live row replaces it in place
        appendTo(path, "50%");
        QTRY_COMPARE(lines(tail).constLast(), QStringLiteral("50%"));
        appendTo(path, "\r100%");
        QTRY_COMPARE(lines(tail).constLast(), QStringLiteral("100%"));
        QCOMPARE(tail.rowCount(), 4);
    }

    void ringBuffer()
    {
        QByteArray content;
        for (int i = 0; i < 101; ++i) {
            content += QByteArray::number(i) + '\n';
        }
        const QString path = m_tree.write(QStringLiteral("ring.log"), content);
        LogTail tail;
        tail.setMaxLines(100);
        QSignalSpy truncated(&tail, &LogTail::truncatedChanged);
        tail.setPath(path);
        // 101 rows → one block of maxLines/10 = 10 removed from the front
        QTRY_COMPARE(tail.rowCount(), 91);
        QCOMPARE(lines(tail).constFirst(), QStringLiteral("10"));
        QCOMPARE(lines(tail).constLast(), QStringLiteral("100"));
        QVERIFY(tail.truncated());
        tail.setMaxLines(5); // clamped to 100
        QCOMPARE(tail.maxLines(), 100);
    }

    // The rows the ring buffer dropped come back first: no line is skipped, none is doubled.
    void loadEarlierAfterTrimming()
    {
        QByteArray content;
        QStringList expected;
        while (content.size() < 600 * 1024) {
            const QString line = QStringLiteral("Zeile %1 — \u00e4\u20ac\U0001F600 xxxxxxxx").arg(expected.size());
            expected.append(line);
            content += (expected.size() % 3 == 0 ? QByteArray("\x1b[1m") : QByteArray()) + line.toUtf8() + (expected.size() % 5 == 0 ? "\r\n" : "\n");
        }
        const QString path = m_tree.write(QStringLiteral("gap.log"), content);
        LogTail tail;
        tail.setMaxLines(1000);
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_VERIFY(tail.rowCount() > 900);
        QVERIFY(tail.rowCount() <= 1000);
        QCOMPARE(lines(tail), expected.mid(expected.size() - tail.rowCount()));
        for (int clicks = 0; tail.truncated(); ++clicks) {
            QVERIFY(clicks < 10);
            const int before = tail.rowCount();
            tail.loadEarlier();
            QVERIFY(tail.rowCount() > before);
            QCOMPARE(lines(tail), expected.mid(expected.size() - tail.rowCount()));
        }
        QCOMPARE(tail.rowCount(), expected.size());
        // new output goes on at the end and does not push out what was just loaded
        appendTo(path, "more\n");
        QTRY_COMPARE(tail.rowCount(), int(expected.size()) + 1);
        QCOMPARE(lines(tail).constFirst(), expected.constFirst());
    }

    // Followed from its first byte: Load Earlier has to bring back what the ring buffer dropped.
    void loadEarlierWhenFollowedFromTheStart()
    {
        const QString path = m_tree.write(QStringLiteral("fromstart.log"), "# Super Launchbox · x\n# ----\n");
        LogTail tail;
        tail.setMaxLines(100);
        tail.setHideMeta(true);
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_VERIFY(tail.available());
        QByteArray content;
        QStringList expected;
        for (int i = 0; i < 350; ++i) {
            expected.append(QString::number(i));
            content += QByteArray::number(i) + '\n';
        }
        appendTo(path, content);
        QTRY_VERIFY(tail.truncated());
        QCOMPARE(lines(tail).constLast(), QStringLiteral("349"));
        QVERIFY(tail.rowCount() <= 100);
        tail.loadEarlier();
        QCOMPARE(lines(tail), expected);
        QVERIFY(!tail.truncated());
    }

    void missingFileAppears()
    {
        const QString path = m_tree.path(QStringLiteral("later.log"));
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(tail.errorText(), QStringLiteral("missing"));
        QVERIFY(!tail.available());
        m_tree.write(QStringLiteral("later.log"), "here now\n");
        QTRY_VERIFY(tail.available());
        QTRY_COMPARE(lines(tail), QStringList{QStringLiteral("here now")});
        QCOMPARE(tail.errorText(), QString());
    }

    void permissionDenied()
    {
        const QString path = m_tree.write(QStringLiteral("secret.log"), "x\n", 0000);
        LogTail tail;
        tail.setPath(path);
        QTRY_COMPARE(tail.errorText(), QStringLiteral("permission"));
        QVERIFY(!tail.available());
    }

    void hideMeta()
    {
        const QString path = m_tree.write(QStringLiteral("meta.log"),
                                          "# Super Launchbox · Backup\n# run 1 · started x · mode detached\n# command: /bin/x\n"
                                          "# working directory: /tmp\n# ----\n"
                                          "# program output that starts with a hash\n"
                                          "body\n"
                                          "# output after the widget restart was not recorded\n"
                                          "# ---- 2026-10-19 12:00:00 · Failed with exit code 2 · after 1 second\n");
        LogTail tail;
        tail.setPath(path);
        QTRY_COMPARE(tail.rowCount(), 9);
        QList<bool> meta;
        for (int i = 0; i < tail.rowCount(); ++i) {
            meta.append(tail.data(tail.index(i), LogTail::MetaRole).toBool());
        }
        QCOMPARE(meta, QList<bool>({true, true, true, true, true, false, false, true, true}));
        QSignalSpy reset(&tail, &LogTail::reset);
        tail.setHideMeta(true);
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("# program output that starts with a hash"), QStringLiteral("body")}));
        QCOMPARE(reset.size(), 1);
    }

    void readOnceWithoutFollowing()
    {
        const QString path = m_tree.write(QStringLiteral("once.log"), "one\n");
        LogTail tail;
        tail.setPath(path);
        QTRY_COMPARE(tail.rowCount(), 1);
        appendTo(path, "two\n");
        QTest::qWait(300);
        QCOMPARE(tail.rowCount(), 1);
        tail.setFollow(true); // following from here on
        QTRY_COMPARE(tail.rowCount(), 2);
    }

    void clearView()
    {
        const QString path = m_tree.write(QStringLiteral("clear.log"), "a\nb\n");
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(tail.rowCount(), 2);
        tail.clearView();
        QCOMPARE(tail.rowCount(), 0);
        // what was cleared is not "earlier output": Load Earlier is not offered for it, and does nothing
        QVERIFY(!tail.truncated());
        tail.loadEarlier();
        QCOMPARE(tail.rowCount(), 0);
        appendTo(path, "c\n");
        QTRY_COMPARE(lines(tail), QStringList{QStringLiteral("c")});
        QVERIFY(!tail.truncated());
        tail.loadEarlier();
        QCOMPARE(lines(tail), QStringList{QStringLiteral("c")});
        // a line that was being written when the view was cleared goes on as before
        appendTo(path, "par");
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("c"), QStringLiteral("par")}));
        tail.clearView();
        QVERIFY(!tail.truncated());
        appendTo(path, "tial\nd\n");
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("partial"), QStringLiteral("d")}));
        QVERIFY(!tail.truncated());
        // opening the source again shows its whole output
        tail.refresh();
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("a"), QStringLiteral("b"), QStringLiteral("c"), QStringLiteral("partial"), QStringLiteral("d")}));
    }

    // A log longer than the window: Load Earlier was offered before the view was cleared, and is
    // not afterwards. Output that comes after the clearing and is dropped by the ring buffer can be
    // loaded again, and loading stops where the view was cleared.
    void clearViewThenLoadEarlier()
    {
        QByteArray old;
        while (old.size() < 300 * 1024) {
            old += "old " + QByteArray::number(old.size()) + ' ' + QByteArray(60, 'x') + '\n';
        }
        const QString path = m_tree.write(QStringLiteral("clearlong.log"), old);
        LogTail tail;
        tail.setMaxLines(100);
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_VERIFY(tail.rowCount() > 0);
        QVERIFY(tail.truncated());
        tail.clearView();
        QCOMPARE(tail.rowCount(), 0);
        QVERIFY(!tail.truncated());
        tail.loadEarlier();
        QCOMPARE(tail.rowCount(), 0);
        QByteArray content;
        QStringList expected;
        for (int i = 0; i < 350; ++i) {
            expected.append(QStringLiteral("new %1").arg(i));
            content += "new " + QByteArray::number(i) + '\n';
        }
        appendTo(path, content);
        QTRY_VERIFY(tail.truncated());
        QTRY_COMPARE(lines(tail).constLast(), QStringLiteral("new 349"));
        QVERIFY(tail.rowCount() <= 100);
        for (int clicks = 0; tail.truncated(); ++clicks) {
            QVERIFY(clicks < 10);
            tail.loadEarlier();
        }
        QCOMPARE(lines(tail), expected); // every new line, none of the cleared ones
        tail.loadEarlier();
        QCOMPARE(lines(tail), expected);
    }

    // The log is cut after the view was cleared (LogStore keeps the end of a log that passed its
    // size limit, and writes that into the emptied file): the place of the clearing was an offset
    // in the old content. Load Earlier, offered for the new content, loads all of it.
    void clearViewThenTheLogIsCut()
    {
        const auto row = [](const char *word, int n) {
            return QByteArray(word) + ' ' + QByteArray::number(n) + ' ' + QByteArray(60, 'x') + '\n';
        };
        QByteArray old;
        for (int n = 0; old.size() < 700 * 1024; ++n) {
            old += row("old", n);
        }
        const QString path = m_tree.write(QStringLiteral("clearcut.log"), old);
        LogTail tail;
        tail.setMaxLines(100000);
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_VERIFY(tail.rowCount() > 0);
        tail.clearView(); // at about 700 KiB
        QVERIFY(!tail.truncated());
        QByteArray kept;
        QStringList expected;
        for (int n = 0; kept.size() < 400 * 1024; ++n) {
            kept += row("kept", n);
            expected.append(QString::fromLatin1(row("kept", n).chopped(1)));
        }
        QSignalSpy reset(&tail, &LogTail::reset);
        {
            QFile f(path);
            QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate)); // the same file, shorter than before
            QCOMPARE(f.write(kept), kept.size());
        }
        QTRY_VERIFY(!reset.isEmpty());
        QTRY_COMPARE(lines(tail).constLast(), expected.constLast());
        QVERIFY(tail.truncated()); // more than the 256 KiB window
        QVERIFY(tail.rowCount() < expected.size());
        for (int clicks = 0; tail.truncated(); ++clicks) {
            QVERIFY2(clicks < 10, "Load Earlier is offered and does nothing");
            tail.loadEarlier();
        }
        QCOMPARE(lines(tail), expected); // from the first line of the new content, whole lines only
        // and clearing works in the new content as before
        tail.clearView();
        QVERIFY(!tail.truncated());
        tail.loadEarlier();
        QCOMPARE(tail.rowCount(), 0);
    }

    // The run ends (the viewer stops following) before the next wake-up.
    void lastLinesWhenFollowingStops()
    {
        const QString path = m_tree.write(QStringLiteral("last.log"), "one\n");
        LogTail tail;
        tail.setFollow(true);
        tail.setPath(path);
        QTRY_COMPARE(tail.rowCount(), 1);
        appendTo(path, "error: the reason\n# ---- 2026-10-19 12:00:00 · Failed (error code 2) · after 1 second\n");
        tail.setFollow(false);
        QTRY_COMPARE(tail.rowCount(), 3);
        QCOMPARE(lines(tail).at(1), QStringLiteral("error: the reason"));
        appendTo(path, "later\n"); // no longer followed
        QTest::qWait(300);
        QCOMPARE(tail.rowCount(), 3);
    }

    void journalSource()
    {
        Test::resetStubLog();
        const QString script = Test::writeStubScript(QStringLiteral("journal-print.sh"),
                                                     "#!/bin/sh\nprintf 'first\\nsecond \\033[1mbold\\033[0m\\n'\n");
        Test::setStubMode(QStringLiteral("journalctl"), QStringLiteral("script:") + script);
        LogTail tail;
        tail.setJournalId(QStringLiteral("slb-aaaaaaaaaa01-0000000000000001"));
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("first"), QStringLiteral("second bold")}));
        const QList<Test::StubCall> calls = Test::stubCalls(QStringLiteral("journalctl"));
        QCOMPARE(calls.size(), 1);
        QCOMPARE(calls.constFirst().argv,
                 QStringList({QStringLiteral("--user"), QStringLiteral("--no-pager"), QStringLiteral("-o"), QStringLiteral("cat"), QStringLiteral("-n"),
                              QStringLiteral("5000"), QStringLiteral("SYSLOG_IDENTIFIER=slb-aaaaaaaaaa01-0000000000000001")}));
        tail.loadEarlier(); // no-op for the journal
        QCOMPARE(tail.rowCount(), 2);
        Test::setStubMode(QStringLiteral("journalctl"), QString());
    }

    void journalFollowAndKill()
    {
        Test::resetStubLog();
        const QString pidFile = m_tree.path(QStringLiteral("journal.pid"));
        const QString script = Test::writeStubScript(QStringLiteral("journal-follow.sh"),
                                                     "#!/bin/sh\necho $$ > '" + pidFile.toUtf8() + "'\necho live line\nexec sleep 60\n");
        Test::setStubMode(QStringLiteral("journalctl"), QStringLiteral("script:") + script);
        LogTail tail;
        tail.setFollow(true);
        tail.setJournalId(QStringLiteral("slb-x"));
        QTRY_COMPARE(lines(tail), QStringList{QStringLiteral("live line")});
        QVERIFY(tail.available());
        QCOMPARE(Test::stubCalls(QStringLiteral("journalctl")).constFirst().argv.constLast(), QStringLiteral("-f"));
        QFile f(pidFile);
        QVERIFY(f.open(QIODevice::ReadOnly));
        const pid_t pid = pid_t(f.readAll().trimmed().toInt());
        QVERIFY(pid > 0);
        QVERIFY(::kill(pid, 0) == 0);
        tail.setFollow(false); // the process is killed
        QTRY_VERIFY(::kill(pid, 0) != 0);
        Test::setStubMode(QStringLiteral("journalctl"), QString());
    }

    void journalLastLinesWhenFollowingStops()
    {
        qputenv("SLB_TEST_TIME_SCALE", "1");
        const QString script = Test::writeStubScript(QStringLiteral("journal-last.sh"),
                                                     "#!/bin/sh\necho first\nsleep 0.2\necho 'error: the reason'\nexec sleep 60\n");
        Test::setStubMode(QStringLiteral("journalctl"), QStringLiteral("script:") + script);
        LogTail tail;
        tail.setFollow(true);
        tail.setJournalId(QStringLiteral("slb-v"));
        QTRY_COMPARE(tail.rowCount(), 1);
        tail.setFollow(false);
        QTRY_COMPARE(lines(tail), QStringList({QStringLiteral("first"), QStringLiteral("error: the reason")}));
        Test::setStubMode(QStringLiteral("journalctl"), QString());
        qputenv("SLB_TEST_TIME_SCALE", "0.1");
    }

    void journalKilledOnDestruction()
    {
        const QString pidFile = m_tree.path(QStringLiteral("journal2.pid"));
        const QString script = Test::writeStubScript(QStringLiteral("journal-follow2.sh"),
                                                     "#!/bin/sh\necho $$ > '" + pidFile.toUtf8() + "'\nexec sleep 60\n");
        Test::setStubMode(QStringLiteral("journalctl"), QStringLiteral("script:") + script);
        auto tail = std::make_unique<LogTail>();
        tail->setFollow(true);
        tail->setJournalId(QStringLiteral("slb-y"));
        auto readPid = [&pidFile]() {
            QFile f(pidFile);
            return f.open(QIODevice::ReadOnly) ? pid_t(f.readAll().trimmed().toInt()) : pid_t(0);
        };
        QTRY_VERIFY(readPid() > 0);
        const pid_t pid = readPid();
        QVERIFY(pid > 0);
        tail.reset(); // never waits for the process
        QTRY_VERIFY(::kill(pid, 0) != 0);
        Test::setStubMode(QStringLiteral("journalctl"), QString());
    }

    void journalctlMissing()
    {
        const QByteArray oldPath = qgetenv("PATH");
        qputenv("PATH", QFile::encodeName(m_tree.mkdir(QStringLiteral("emptybin"))));
        LogTail tail;
        tail.setJournalId(QStringLiteral("slb-z"));
        QTRY_COMPARE(tail.errorText(), QStringLiteral("journalctl"));
        QVERIFY(!tail.available());
        qputenv("PATH", oldPath);
    }

    void journalctlError()
    {
        const QString script = Test::writeStubScript(QStringLiteral("journal-fail.sh"), "#!/bin/sh\necho 'No journal files were found.' >&2\nexit 1\n");
        Test::setStubMode(QStringLiteral("journalctl"), QStringLiteral("script:") + script);
        LogTail tail;
        tail.setJournalId(QStringLiteral("slb-w"));
        QTRY_COMPARE(tail.errorText(), QStringLiteral("No journal files were found."));
        QVERIFY(!tail.available());
        Test::setStubMode(QStringLiteral("journalctl"), QString());
    }

    void noSource()
    {
        LogTail tail;
        tail.setPath(QStringLiteral("/nonexistent-dir-slb/x.log"));
        QTRY_COMPARE(tail.errorText(), QStringLiteral("missing"));
        tail.setPath(QString());
        QTRY_COMPARE(tail.errorText(), QString());
        QVERIFY(!tail.available());
        QCOMPARE(tail.rowCount(), 0);
    }
};

QTEST_GUILESS_MAIN(TestLogTail)
#include "tst_logtail.moc"
