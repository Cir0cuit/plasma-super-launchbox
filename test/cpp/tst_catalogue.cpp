// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_catalogue: the safety-finding catalogue.
//
//  * sourceScan: every string literal "Snn" under src/ names a code of the table below (S01–S46)
//    and never the reserved S27.
//  * catalogueTable: the table below (code → user severity, root severity, actions; "-" = not
//    raised) covers every code exactly once, and its acknowledgement rules match what
//    SafetyChecker applies (Block never confirmable, S10/S15 user and S11 never acknowledged).
//  * findingText: every code has a text for every arity it uses; an unknown code gives
//    "Unknown security check …" (needs the real RunOptions).

#include <QDirIterator>
#include <QFile>
#include <QObject>
#include <QRegularExpression>
#include <QSet>
#include <QTest>

#include <sys/stat.h>

#include "apicheck.h"
#include "fakefs.h"
#include "runoptions.h"
#include "safetychecker.h"

using namespace SLB;
using SLB::Test::FakeFs;

namespace
{
struct Entry {
    const char *code;
    const char *user; // "-" | "I" | "W" | "E" | "B"
    const char *root;
    int arity; // number of message arguments
    QStringList actions;
};

// S27 is reserved and not emitted.
const QList<Entry> &catalogue()
{
    static const QList<Entry> table = {
        {"S01", "W", "B", 2, {QStringLiteral("chmod-go-w"), QStringLiteral("adopt"), QStringLiteral("open-folder")}},
        {"S02", "W", "B", 3, {QStringLiteral("chmod-go-w"), QStringLiteral("adopt"), QStringLiteral("open-folder")}},
        {"S03", "-", "W", 2, {QStringLiteral("adopt"), QStringLiteral("open-folder")}},
        {"S04", "W", "B", 3, {QStringLiteral("chmod-go-w"), QStringLiteral("edit-item")}},
        {"S05", "-", "W", 1, {QStringLiteral("adopt")}},
        {"S06", "-", "B", 2, {QStringLiteral("reapprove")}},
        {"S07", "E", "B", 2, {QStringLiteral("open-folder")}},
        {"S08", "I", "W", 2, {QStringLiteral("adopt")}},
        {"S09", "I", "W", 1, {QStringLiteral("chmod-go-w"), QStringLiteral("open-folder")}},
        {"S10", "W", "B", 1, {QStringLiteral("open-folder")}},
        {"S11", "W", "W", 3, {QStringLiteral("trust-new-key")}},
        {"S12", "-", "I", 2, {QStringLiteral("edit-item")}},
        {"S13", "-", "I", 0, {QStringLiteral("use-method:pkexec")}},
        {"S14", "-", "B", 1, {QStringLiteral("approve")}},
        {"S15", "W", "B", 1, {QStringLiteral("make-executable")}},
        {"S16", "W", "W", 3, {QStringLiteral("open-folder")}},
        {"S17", "E", "B", 1, {QStringLiteral("edit-item")}},
        {"S18", "W", "W", 3, {}},
        {"S19", "W", "W", 1, {QStringLiteral("open-folder")}},
        {"S20", "-", "B", 1, {QStringLiteral("use-method:run0")}},
        {"S21", "-", "B", 0, {QStringLiteral("install-helper")}},
        {"S22", "I", "W", 2, {QStringLiteral("open-folder")}},
        {"S23", "W", "B", 2, {QStringLiteral("copy-command"), QStringLiteral("open-folder")}},
        {"S24", "W", "-", 1, {QStringLiteral("install:libfuse2")}},
        {"S25", "W", "W", 0, {QStringLiteral("install:java")}},
        {"S26", "I", "I", 1, {}},
        {"S28", "I", "I", 1, {QStringLiteral("enable-root")}},
        {"S29", "-", "B", 0, {QStringLiteral("use-method:run0")}},
        {"S30", "I", "I", 0, {QStringLiteral("choose-terminal")}},
        {"S31", "-", "W", 0, {QStringLiteral("install:xhost")}},
        {"S32", "-", "W", 1, {}},
        {"S33", "-", "I", 1, {}},
        {"S34", "B", "B", 1, {QStringLiteral("edit-item")}},
        {"S35", "W", "W", 2, {QStringLiteral("trust-sidecar"), QStringLiteral("open-folder")}},
        {"S36", "W", "W", 2, {QStringLiteral("chmod-go-w"), QStringLiteral("open-folder")}},
        {"S37", "I", "-", 1, {QStringLiteral("enable-root")}},
        {"S38", "-", "B", 2, {QStringLiteral("reapprove")}},
        {"S39", "I", "I", 2, {QStringLiteral("make-executable")}},
        {"S40", "-", "I", 2, {QStringLiteral("readopt")}},
        {"S41", "-", "B", 1, {QStringLiteral("readopt"), QStringLiteral("unadopt")}},
        {"S42", "-", "B", 0, {QStringLiteral("use-method:pkexec")}}, // passwordless sudo turned off
        {"S43", "-", "B", 0, {QStringLiteral("use-method:pkexec")}}, // no NOPASSWD rule (set up on the Security page)
        {"S44", "-", "B", 1, {}}, // not approved to start without a password (the approval interaction)
        {"S45", "-", "B", 2, {}}, // changed since it was approved to start without a password
        {"S46", "-", "B", 1, {}}, // a file that is not protected cannot be approved
    };
    return table;
}

QSet<QString> catalogueCodes()
{
    QSet<QString> codes;
    for (const Entry &e : catalogue()) {
        codes.insert(QString::fromLatin1(e.code));
    }
    return codes;
}

Severity severityFor(const char *s)
{
    switch (s[0]) {
    case 'B':
        return Severity::Block;
    case 'E':
        return Severity::Error;
    case 'W':
        return Severity::Warning;
    default:
        return Severity::Info;
    }
}
}

class TestCatalogue : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void catalogueTable()
    {
        QSet<QString> seen;
        for (const Entry &e : catalogue()) {
            const QString code = QString::fromLatin1(e.code);
            QVERIFY2(!seen.contains(code), e.code);
            seen.insert(code);
            QVERIFY2(QString::fromLatin1(e.user) != QLatin1String("-") || QString::fromLatin1(e.root) != QLatin1String("-"), e.code);
        }
        for (int n = 1; n <= 46; ++n) {
            const QString code = QStringLiteral("S%1").arg(n, 2, 10, QLatin1Char('0'));
            QCOMPARE(seen.contains(code), n != 27);
        }
    }

    void acknowledgementRules()
    {
        // The rules as SafetyChecker applies them, every code with every severity it has: everything
        // is acknowledged, yet Block blocks and S10/S15 (user items) and S11 still ask every time.
        FakeFs fs;
        fs.addDir("/usr", 0, 0, 0755);
        fs.addDir("/usr/bin", 0, 0, 0755);
        fs.addFile("/usr/bin/tool", 0, 0, 0755);
        struct stat st{};
        fs.ops().stat("/usr/bin/tool", &st);
        for (bool root : {false, true}) {
            for (const Entry &e : catalogue()) {
                const char *sev = root ? e.root : e.user;
                if (QString::fromLatin1(sev) == QLatin1String("-")) {
                    continue;
                }
                const QString code = QString::fromLatin1(e.code);
                SafetyInput in;
                in.item.key = in.item.path = in.item.canonicalPath = QStringLiteral("/usr/bin/tool");
                in.argv = {in.item.path};
                in.settings.runAsRoot = root;
                in.settings.elevationMethod = QStringLiteral("pkexec");
                in.tools.pkexec = QStringLiteral("/usr/bin/pkexec");
                in.tools.pkexecSetuid = in.tools.helperInstalled = in.tools.policyInstalled = true;
                in.pin = RootItemSpec::Pin{QString(64, QLatin1Char('a')), quint64(st.st_dev), quint64(st.st_ino), 0, 0, 0};
                in.item.findings = {Finding{code, severityFor(sev), QStringList(e.arity, QStringLiteral("x"))}};
                const SafetyReport r = SafetyChecker::evaluate(in, fs.ops(), 1000, 1000, [](const QString &) {
                    return true;
                });
                const Severity s = severityFor(sev);
                QCOMPARE(r.blocked, s == Severity::Block);
                const bool never = code == QLatin1String("S11") || (!root && (code == QLatin1String("S10") || code == QLatin1String("S15")));
                const bool stays = (s == Severity::Warning || s == Severity::Error) && never;
                QVERIFY2(r.confirmCodes.contains(code) == stays, qPrintable(code + (root ? QStringLiteral(" root") : QStringLiteral(" user"))));
            }
        }
    }

    void sourceScan()
    {
        const QString src = qEnvironmentVariable("SLB_SOURCE_DIR") + QStringLiteral("/src");
        QVERIFY(QFile::exists(src));
        const QSet<QString> known = catalogueCodes();
        static const QRegularExpression literal(QStringLiteral("\"(S\\d\\d)\""));
        QStringList failures;
        int found = 0;
        QDirIterator it(src, {QStringLiteral("*.cpp"), QStringLiteral("*.h")}, QDir::Files, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            const QString path = it.next();
            const QString rel = path.mid(qEnvironmentVariable("SLB_SOURCE_DIR").size() + 1);
            QFile f(path);
            if (!f.open(QIODevice::ReadOnly)) {
                continue;
            }
            int lineNo = 0;
            while (!f.atEnd()) {
                const QString line = QString::fromUtf8(f.readLine());
                ++lineNo;
                auto m = literal.globalMatch(line);
                while (m.hasNext()) {
                    const QString code = m.next().captured(1);
                    ++found;
                    if (!known.contains(code)) {
                        const QString msg = QStringLiteral("%1:%2: %3 is %4").arg(rel).arg(lineNo).arg(code, code == QLatin1String("S27") ? QStringLiteral("reserved") : QStringLiteral("not in the catalogue"));
                        failures << msg;
                    }
                }
            }
        }
        QVERIFY2(failures.isEmpty(), qPrintable(failures.join(u'\n')));
        QVERIFY(found > 0);
    }

    void findingText()
    {
        RunOptions options;
        for (const Entry &e : catalogue()) {
            QStringList args;
            for (int i = 0; i < e.arity; ++i) {
                args << QStringLiteral("/path/arg%1").arg(i);
            }
            const QString text = options.findingText(QString::fromLatin1(e.code), args);
            QVERIFY2(!text.isEmpty(), e.code);
            QVERIFY2(!text.contains(QLatin1String("Unknown security check")), e.code);
            QVERIFY2(!text.contains(QLatin1String("{0}")) && !text.contains(QLatin1String("%1")), qPrintable(text));
        }
        // the helper's detail arrives as one argument with '\n' between the values; the
        // changed fields are named in words, never by their ids
        QCOMPARE(options.findingText(QStringLiteral("S44"), {QStringLiteral("/opt/tool")}),
                 QStringLiteral("/opt/tool is not approved yet to start without a password. Start it on its own once and approve it with your password; "
                                "after that it starts without asking."));
        QCOMPARE(options.findingText(QStringLiteral("S45"), {QStringLiteral("/opt/tool\ncontent,arguments,protection")}),
                 QStringLiteral("/opt/tool changed since you approved it to start without a password (changed: the file's content, the arguments, who "
                                "can change it). Start it on its own once and approve it again with your password."));
        // which variables differ, and whether dangerous ones are passed now
        QVERIFY(options.findingText(QStringLiteral("S45"), {QStringLiteral("/opt/tool\nenvironment\nEDITOR,XDG_CONFIG_HOME")})
                    .contains(QLatin1String("(changed: the environment variables EDITOR, XDG_CONFIG_HOME)")));
        QVERIFY(options.findingText(QStringLiteral("S45"), {QStringLiteral("/opt/tool\nenvironment\n*")})
                    .contains(QLatin1String("(changed: whether variables that can change what any program does are passed)")));
        // S46 for a working folder and for variables
        QVERIFY(options.findingText(QStringLiteral("S46"), {QStringLiteral("/home/u\nfolder")}).startsWith(QLatin1String("The working folder /home/u can be changed")));
        QVERIFY(options.findingText(QStringLiteral("S46"), {QStringLiteral("LD_PRELOAD,PYTHONPATH\nenvironment")})
                    .startsWith(QLatin1String("The variables LD_PRELOAD, PYTHONPATH can change what any program does")));
        QVERIFY(!options.findingText(QStringLiteral("S45"), {QStringLiteral("/opt/tool")}).contains(QLatin1String("changed:")));
        QVERIFY(options.findingText(QStringLiteral("S46"), {QStringLiteral("/home/u/venv/bin/python")}).startsWith(QLatin1String("/home/u/venv/bin/python can be changed")));
        QVERIFY(options.findingText(QStringLiteral("S99"), {}).contains(QLatin1String("Unknown security check")));
        QVERIFY(options.findingText(QStringLiteral("S27"), {}).contains(QLatin1String("Unknown security check")));
    }
};

QTEST_GUILESS_MAIN(TestCatalogue)
#include "tst_catalogue.moc"
