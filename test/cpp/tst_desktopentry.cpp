// SPDX-License-Identifier: GPL-2.0-or-later
//
// DesktopEntry: read() (absolute paths only, Link, actions, TryExec, SubstituteUID, Hidden,
// untrusted file, a launcher that begins with "#!", a FIFO never blocks), execArgv() (field codes,
// URLs dropped without a URL code or when they do not fit it (N18), actions, Terminal=true not
// wrapped, the missing program error, stripping of the user switch KIO inserts), argUrls() /
// expandExec() (the user's arguments as the files and addresses of the Exec line) and
// readFlatpakRef().
// Fixture files live in a TempTree under the test home; no program is started.

#include <QFileInfo>
#include <QElapsedTimer>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>
#include <QUrl>

#include <sys/stat.h>

#include <KIO/DesktopExecParser>
#include <KService>

#include "apicheck.h"
#include "desktopentry.h"
#include "fixtures.h"
#include "launchplan.h"

using namespace SLB;
using SLB::Test::TempTree;

class TestDesktopEntry : public QObject
{
    Q_OBJECT

private:
    TempTree m_tree;

    QString write(const QString &name, const QByteArray &bytes, int mode = 0755)
    {
        return m_tree.write(name, bytes, mode);
    }

private Q_SLOTS:
    void read_relativePathIsInvalid()
    {
        write(QStringLiteral("rel.desktop"), "[Desktop Entry]\nType=Application\nName=Rel\nExec=true\n");
        QVERIFY(!DesktopEntry::read(QStringLiteral("rel.desktop")).valid);
        QVERIFY(!DesktopEntry::read(QString()).valid);
    }

    void read_application()
    {
        const QString path = write(QStringLiteral("app.desktop"),
                                   "[Desktop Entry]\nType=Application\nName=My App\nComment=Does things\nIcon=utilities-terminal\n"
                                   "Exec=env FOO=1 BAR=2 /usr/bin/printf %f\nPath=/tmp\nTerminal=true\nNoDisplay=true\nActions=one;two;\n\n"
                                   "[Desktop Action one]\nName=First\nExec=echo one\n\n[Desktop Action two]\nName=Second\nExec=echo two\n");
        const DesktopEntry::Info info = DesktopEntry::read(path);
        QVERIFY(info.valid);
        QCOMPARE(info.type, QStringLiteral("Application"));
        QCOMPARE(info.name, QStringLiteral("My App"));
        QCOMPARE(info.comment, QStringLiteral("Does things"));
        QCOMPARE(info.icon, QStringLiteral("utilities-terminal"));
        QCOMPARE(info.workDir, QStringLiteral("/tmp"));
        QVERIFY(info.terminal);
        QVERIFY(info.noDisplay);
        QVERIFY(info.authorized); // 0755
        QVERIFY(!info.tryExecMissing);
        QVERIFY(!info.substituteUid);
        QCOMPARE(info.actions, QStringList({QStringLiteral("one"), QStringLiteral("two")}));
        QCOMPARE(info.execProgram, QStringLiteral("/usr/bin/printf")); // past the env prefix
        QVERIFY(info.url.isEmpty());
    }

    void read_untrustedWithoutExecBit()
    {
        const QString path = write(QStringLiteral("untrusted.desktop"), "[Desktop Entry]\nType=Application\nName=U\nExec=true\n", 0644);
        const DesktopEntry::Info info = DesktopEntry::read(path);
        QVERIFY(info.valid);
        QVERIFY(!info.authorized); // → S15
        ::chmod(QFile::encodeName(path).constData(), 0755);
        QVERIFY(DesktopEntry::read(path).authorized);
    }

    void read_link()
    {
        const QString path = write(QStringLiteral("link.desktop"), "[Desktop Entry]\nType=Link\nName=Docs\nURL=https://example.org/docs\n");
        const DesktopEntry::Info info = DesktopEntry::read(path);
        QVERIFY(info.valid);
        QCOMPARE(info.type, QStringLiteral("Link"));
        QCOMPARE(info.url, QStringLiteral("https://example.org/docs"));
        // a folder or file given as a plain path is a file: URL, which KIO can open
        const QString local = write(QStringLiteral("local.desktop"), "[Desktop Entry]\nType=Link\nName=Docs\nURL=/home/alice/My Documents\n");
        QCOMPARE(DesktopEntry::read(local).url, QStringLiteral("file:///home/alice/My Documents"));
        QVERIFY(QUrl(DesktopEntry::read(local).url, QUrl::StrictMode).isLocalFile());
    }

    void read_hidden()
    {
        QVERIFY(DesktopEntry::read(write(QStringLiteral("hidden.desktop"), "[Desktop Entry]\nType=Application\nName=H\nExec=true\nHidden=true\n")).hidden);
        QVERIFY(!DesktopEntry::read(write(QStringLiteral("shown.desktop"), "[Desktop Entry]\nType=Application\nName=H\nExec=true\n")).hidden);
        const DesktopEntry::Info noExec = DesktopEntry::read(write(QStringLiteral("noexec.desktop"), "[Desktop Entry]\nType=Application\nName=N\n"));
        QVERIFY(noExec.valid);
        QVERIFY(noExec.execProgram.isEmpty());
    }

    void read_andExec_launcherThatStartsWithShebang()
    {
        // The shape of the Tor Browser's launcher: "#!" first, comments, then the group; %k is the file itself.
        const QByteArray script = "\"$(dirname \"$*\")\"/Browser/start-tor-browser --detach || ([ ! -x \"$(dirname \"$*\")\"/Browser/start-tor-browser ] && "
                                  "\"$(dirname \"$*\")\"/start-tor-browser --detach)";
        const QString path = write(QStringLiteral("start-tor-browser.desktop"),
                                   "#!/usr/bin/env ./Browser/execdesktop\n#\n# This file is a self-modifying .desktop file that can be run from the shell.\n#\n"
                                   "[Desktop Entry]\nType=Application\nName=Tor Browser\nExec=sh -c '"
                                       + script + "' dummy %k\nIcon=web-browser\n",
                                   0700);
        const DesktopEntry::Info info = DesktopEntry::read(path);
        QVERIFY(info.valid);
        QCOMPARE(info.type, QStringLiteral("Application"));
        QCOMPARE(info.name, QStringLiteral("Tor Browser"));
        QCOMPARE(info.icon, QStringLiteral("web-browser"));
        QCOMPARE(info.execProgram, QStringLiteral("sh"));
        QVERIFY(info.authorized);
        QString error;
        const QStringList argv = DesktopEntry::execArgv(path, {}, QString(), &error);
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QCOMPARE(argv, QStringList({QStandardPaths::findExecutable(QStringLiteral("sh")), QStringLiteral("-c"), QString::fromUtf8(script), QStringLiteral("dummy"), path}));
    }

    void read_tryExecAndSubstituteUid()
    {
        const QString missing = write(QStringLiteral("tryexec.desktop"),
                                      "[Desktop Entry]\nType=Application\nName=T\nExec=true\nTryExec=slb-no-such-program-xyz\n");
        QVERIFY(DesktopEntry::read(missing).tryExecMissing);
        const QString present = write(QStringLiteral("tryexec2.desktop"), "[Desktop Entry]\nType=Application\nName=T\nExec=true\nTryExec=sh\n");
        QVERIFY(!DesktopEntry::read(present).tryExecMissing);
        const QString suid = write(QStringLiteral("suid.desktop"), "[Desktop Entry]\nType=Application\nName=S\nExec=true\nX-KDE-SubstituteUID=true\n");
        QVERIFY(DesktopEntry::read(suid).substituteUid);
        QVERIFY(!DesktopEntry::read(present).substituteUid);
    }

    void read_notADesktopFile()
    {
        QVERIFY(!DesktopEntry::read(write(QStringLiteral("plain.desktop"), "just text\n")).valid);
        QVERIFY(!DesktopEntry::read(m_tree.path(QStringLiteral("missing.desktop"))).valid);
        QVERIFY(!DesktopEntry::read(m_tree.root()).valid); // a directory
    }

    void read_fifoNeverBlocks()
    {
        // A FIFO in place of the file is refused without opening it for a blocking read.
        const QString fifo = m_tree.path(QStringLiteral("fifo.desktop"));
        QCOMPARE(::mkfifo(QFile::encodeName(fifo).constData(), 0644), 0);
        QElapsedTimer t;
        t.start();
        QVERIFY(!DesktopEntry::read(fifo).valid);
        QVERIFY(!DesktopEntry::readFlatpakRef(fifo).valid);
        QVERIFY(t.elapsed() < 2000);
    }

    void execArgv_fieldCodes()
    {
        // An Exec line with quotes and field codes (`%%` → `%`, the `\n` escape unescaped, env
        // resolved).
        const QString path = write(QStringLiteral("codes.desktop"),
                                   "[Desktop Entry]\nType=Application\nName=Test One\nIcon=utilities-terminal\n"
                                   "Exec=env FOO=\"a b\" /usr/bin/printf '%%s\\n' %F %i %c %k \"quoted arg\"\n");
        const QString env = QStandardPaths::findExecutable(QStringLiteral("env"));
        QVERIFY(!env.isEmpty());
        QString error;
        const QStringList argv = DesktopEntry::execArgv(path, {QUrl::fromLocalFile(QStringLiteral("/tmp/a file.txt")), QUrl::fromLocalFile(QStringLiteral("/tmp/b"))},
                                                        QString(), &error);
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QCOMPARE(argv,
                 QStringList({env,
                              QStringLiteral("FOO=a b"),
                              QStringLiteral("/usr/bin/printf"),
                              QStringLiteral("%s\n"),
                              QStringLiteral("/tmp/a file.txt"),
                              QStringLiteral("/tmp/b"),
                              QStringLiteral("--icon"),
                              QStringLiteral("utilities-terminal"),
                              QStringLiteral("Test One"),
                              path,
                              QStringLiteral("quoted arg")}));
    }

    void execArgv_urlsDroppedWithoutUrlCode()
    {
        // N18: KIO would append the URLs; they are dropped when Exec has no %f %F %u %U.
        const QString path = write(QStringLiteral("nourl.desktop"), "[Desktop Entry]\nType=Application\nName=N\nExec=echo hi %%f\n");
        QString error;
        const QStringList argv = DesktopEntry::execArgv(path, {QUrl::fromLocalFile(QStringLiteral("/tmp/x"))}, QString(), &error);
        QCOMPARE(argv.mid(1), QStringList({QStringLiteral("hi"), QStringLiteral("%f")}));
        QVERIFY(QFileInfo(argv.first()).isAbsolute()); // argv[0] absolute
        QCOMPARE(QFileInfo(argv.first()).fileName(), QStringLiteral("echo"));
    }

    void execArgv_urlsThatDoNotFitAreDropped()
    {
        // N18: KIO would start a single-file program once per file, fetch an address a program
        // cannot open itself (kioexec) or mount it (KIOFuse). Here one command runs, so such
        // arguments are left out and the caller notes it.
        const QUrl a = QUrl::fromLocalFile(QStringLiteral("/tmp/a.txt"));
        const QUrl b = QUrl::fromLocalFile(QStringLiteral("/tmp/b.txt"));
        const QUrl web(QStringLiteral("https://example.org/page"));
        QString error;
        const QString oneFile = write(QStringLiteral("onefile.desktop"), "[Desktop Entry]\nType=Application\nName=F\nExec=echo %f\n");
        QCOMPARE(DesktopEntry::execArgv(oneFile, {a}, QString(), &error).mid(1), QStringList{QStringLiteral("/tmp/a.txt")});
        QCOMPARE(DesktopEntry::execArgv(oneFile, {a, b}, QString(), &error).mid(1), QStringList()); // two files, one place
        QCOMPARE(DesktopEntry::execArgv(oneFile, {web}, QString(), &error).mid(1), QStringList()); // takes files only
        QVERIFY2(error.isEmpty(), qPrintable(error));
        const QString files = write(QStringLiteral("files.desktop"), "[Desktop Entry]\nType=Application\nName=F\nExec=echo %F\n");
        QCOMPARE(DesktopEntry::execArgv(files, {a, b}, QString(), &error).mid(1), QStringList({QStringLiteral("/tmp/a.txt"), QStringLiteral("/tmp/b.txt")}));
        QCOMPARE(DesktopEntry::execArgv(files, {a, web}, QString(), &error).mid(1), QStringList());
        const QString oneUrl = write(QStringLiteral("oneurl.desktop"), "[Desktop Entry]\nType=Application\nName=U\nExec=echo %u\n");
        QCOMPARE(DesktopEntry::execArgv(oneUrl, {web}, QString(), &error).mid(1), QStringList{QStringLiteral("https://example.org/page")});
        QCOMPARE(DesktopEntry::execArgv(oneUrl, {a}, QString(), &error).mid(1), QStringList{QStringLiteral("/tmp/a.txt")});
        QCOMPARE(DesktopEntry::execArgv(oneUrl, {web, a}, QString(), &error).mid(1), QStringList());
        // an address of a kind the program does not name (no X-KDE-Protocols: http, https and ftp)
        QCOMPARE(DesktopEntry::execArgv(oneUrl, {QUrl(QStringLiteral("smb://server/share/file"))}, QString(), &error).mid(1), QStringList());
        QCOMPARE(DesktopEntry::execArgv(oneUrl, {QUrl()}, QString(), &error).mid(1), QStringList());
        const QString urls = write(QStringLiteral("urls.desktop"), "[Desktop Entry]\nType=Application\nName=U\nExec=echo --open %U\n");
        QCOMPARE(DesktopEntry::execArgv(urls, {web, a}, QString(), &error).mid(1),
                 QStringList({QStringLiteral("--open"), QStringLiteral("https://example.org/page"), QStringLiteral("/tmp/a.txt")}));
        QVERIFY2(error.isEmpty(), qPrintable(error));
    }

    void argUrls()
    {
        const QList<QUrl> urls = DesktopEntry::argUrls({QStringLiteral("/etc/hosts"), QStringLiteral("notes.txt"), QStringLiteral("https://example.org/a b"),
                                                        QStringLiteral("--verbose"), QStringLiteral("file:///tmp/x"), QStringLiteral("-"),
                                                        QStringLiteral("./-name"), QStringLiteral("/srv/-name")},
                                                       QStringLiteral("/home/alice/work"));
        QCOMPARE(urls.size(), 8);
        QCOMPARE(urls.at(0), QUrl::fromLocalFile(QStringLiteral("/etc/hosts")));
        QCOMPARE(urls.at(1), QUrl::fromLocalFile(QStringLiteral("/home/alice/work/notes.txt"))); // relative to the working folder
        QCOMPARE(urls.at(2).scheme(), QStringLiteral("https"));
        // a launcher takes no options: a word that begins with "-" is not a file in the working
        // folder (the program would be told to open "/home/alice/work/--verbose")
        QVERIFY(urls.at(3).isEmpty());
        QCOMPARE(urls.at(4), QUrl::fromLocalFile(QStringLiteral("/tmp/x")));
        QVERIFY(urls.at(5).isEmpty());
        // a file whose name really begins with "-": as ./-name or by its full path
        QVERIFY(urls.at(6).isLocalFile());
        QCOMPARE(QDir::cleanPath(urls.at(6).toLocalFile()), QStringLiteral("/home/alice/work/-name"));
        QCOMPARE(urls.at(7), QUrl::fromLocalFile(QStringLiteral("/srv/-name")));
        QVERIFY(DesktopEntry::argUrls({}, QStringLiteral("/tmp")).isEmpty());
    }

    void expandExec_optionsAreNotFiles()
    {
        // An option typed as an argument of a launcher is not turned into a path below the
        // working folder, whatever field code the line has: it is left out. Alone, nothing is
        // passed and the line reports that it did not take the arguments (N18). Next to files
        // and addresses, those are passed as without it, and the line reports that options were
        // left out (N28).
        const QString echo = QStandardPaths::findExecutable(QStringLiteral("echo"));
        QString error;
        for (const char *code : {"%u", "%U", "%f", "%F"}) {
            LaunchInput in;
            in.item = Test::item(write(QStringLiteral("browser.desktop"), QByteArray("[Desktop Entry]\nType=Application\nName=B\nExec=echo ") + code + "\n"),
                                 Kind::Desktop);
            in.settings.workingDir = QStringLiteral("/home/alice");
            in.settings.args = {QStringLiteral("--private-window")};
            QVERIFY2(DesktopEntry::expandExec(in, &error), code);
            QCOMPARE(in.desktopArgv, QStringList{echo});
            QCOMPARE(in.desktopPlainArgv, in.desktopArgv);
            QVERIFY2(!in.desktopArgsPassed, code);
            QVERIFY2(!in.desktopOptionsLeftOut, code); // N18 says it all
            // next to a file: the file is passed, the option is not
            in.extraArgs = {QStringLiteral("/tmp/page.html")};
            QVERIFY2(DesktopEntry::expandExec(in, &error), code);
            QCOMPARE(in.desktopArgv, QStringList({echo, QStringLiteral("/tmp/page.html")}));
            QCOMPARE(in.desktopPlainArgv, QStringList{echo});
            QVERIFY2(in.desktopArgsPassed, code);
            QVERIFY2(in.desktopOptionsLeftOut, code);
        }
        LaunchInput in;
        in.item = Test::item(write(QStringLiteral("editor.desktop"), "[Desktop Entry]\nType=Application\nName=E\nExec=echo %F\n"), Kind::Desktop);
        in.settings.workingDir = QStringLiteral("/home/alice");
        in.settings.args = {QStringLiteral("notes.txt")};
        in.extraArgs = {QStringLiteral("--new-window"), QStringLiteral("-")}; // typed for this run, next to a stored file
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QCOMPARE(in.desktopArgv, QStringList({echo, QStringLiteral("/home/alice/notes.txt")})); // the file as without the options
        QVERIFY(in.desktopArgsPassed);
        QVERIFY(in.desktopOptionsLeftOut);
        // without the options the same, and nothing was left out
        in.extraArgs.clear();
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QCOMPARE(in.desktopArgv, QStringList({echo, QStringLiteral("/home/alice/notes.txt")}));
        QVERIFY(in.desktopArgsPassed);
        QVERIFY(!in.desktopOptionsLeftOut);
        // the files that are left do not fit the line (two for %f): nothing is passed, as without the option
        in.item = Test::item(write(QStringLiteral("viewer.desktop"), "[Desktop Entry]\nType=Application\nName=V\nExec=echo %f\n"), Kind::Desktop);
        in.extraArgs = {QStringLiteral("--zoom"), QStringLiteral("other.txt")};
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QCOMPARE(in.desktopArgv, QStringList{echo});
        QVERIFY(!in.desktopArgsPassed);
        QVERIFY(!in.desktopOptionsLeftOut);
        in.item = Test::item(write(QStringLiteral("editor.desktop"), "[Desktop Entry]\nType=Application\nName=E\nExec=echo %F\n"), Kind::Desktop);
        in.extraArgs.clear();
        // a file whose name begins with "-" is passed when it is written as a path
        in.settings.args = {QStringLiteral("./-draft.txt"), QStringLiteral("/srv/-old.txt")};
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QCOMPARE(in.desktopArgv.size(), 3);
        QCOMPARE(QDir::cleanPath(in.desktopArgv.at(1)), QStringLiteral("/home/alice/-draft.txt"));
        QCOMPARE(in.desktopArgv.at(2), QStringLiteral("/srv/-old.txt"));
        QVERIFY(in.desktopArgsPassed);
        QVERIFY(!in.desktopOptionsLeftOut);
    }

    void expandExec()
    {
        const QString path = write(QStringLiteral("expand.desktop"),
                                   "[Desktop Entry]\nType=Application\nName=E\nExec=echo main %F\nActions=one;\n\n"
                                   "[Desktop Action one]\nName=One\nExec=echo one %u\n");
        const QString echo = QStandardPaths::findExecutable(QStringLiteral("echo"));
        LaunchInput in;
        in.item = Test::item(path, Kind::Desktop);
        in.settings.workingDir = QStringLiteral("/srv/data");
        in.settings.args = {QStringLiteral("fixed.txt")};
        in.extraArgs = {QStringLiteral("/tmp/asked.txt")};
        QString error = QStringLiteral("stale");
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QVERIFY(error.isEmpty());
        QCOMPARE(in.desktopArgv, QStringList({echo, QStringLiteral("main"), QStringLiteral("/srv/data/fixed.txt"), QStringLiteral("/tmp/asked.txt")}));
        // with it, from the same read: the line without the arguments (what an approval covers),
        // and whether the line took them (N18 when not)
        QCOMPARE(in.desktopPlainArgv, QStringList({echo, QStringLiteral("main")}));
        QCOMPARE(in.desktopPlainArgv, DesktopEntry::execArgv(path, {}, QString(), &error));
        QVERIFY(in.desktopArgsPassed);
        // the action's Exec line takes one address: two arguments do not fit, none is passed
        in.desktopAction = QStringLiteral("one");
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QCOMPARE(in.desktopArgv, QStringList({echo, QStringLiteral("one")}));
        QCOMPARE(in.desktopPlainArgv, in.desktopArgv);
        QVERIFY(!in.desktopArgsPassed);
        in.settings.args.clear();
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QCOMPARE(in.desktopArgv, QStringList({echo, QStringLiteral("one"), QStringLiteral("/tmp/asked.txt")}));
        QCOMPARE(in.desktopPlainArgv, QStringList({echo, QStringLiteral("one")}));
        QVERIFY(in.desktopArgsPassed);
        // no arguments: nothing to pass
        in.extraArgs.clear();
        QVERIFY(DesktopEntry::expandExec(in, &error));
        QVERIFY(!in.desktopArgsPassed);
        // an action the launcher does not have: no argv, and the reason
        in.extraArgs = {QStringLiteral("/tmp/asked.txt")};
        in.desktopAction = QStringLiteral("gone");
        QVERIFY(!DesktopEntry::expandExec(in, &error));
        QVERIFY(in.desktopArgv.isEmpty());
        QVERIFY(in.desktopPlainArgv.isEmpty());
        QVERIFY(!in.desktopArgsPassed);
        QVERIFY(!error.isEmpty());
        // a field code inside a word takes the argument; a fixed word that happens to contain a
        // dropped argument, or an empty argument, does not count as taking it
        LaunchInput word;
        word.item = Test::item(write(QStringLiteral("word.desktop"), "[Desktop Entry]\nType=Application\nName=W\nExec=echo --open=%f\n"), Kind::Desktop);
        word.settings.workingDir = QStringLiteral("/srv/data");
        word.settings.args = {QStringLiteral("notes.txt")}; // relative: a file in the working folder
        QVERIFY(DesktopEntry::expandExec(word, &error));
        QCOMPARE(word.desktopArgv, QStringList({echo, QStringLiteral("--open=/srv/data/notes.txt")}));
        QVERIFY(word.desktopArgsPassed);
        word.settings.args = {QStringLiteral("file:///home/alice/file.txt")}; // a file given as an address is the file
        QVERIFY(DesktopEntry::expandExec(word, &error));
        QCOMPARE(word.desktopArgv, QStringList({echo, QStringLiteral("--open=/home/alice/file.txt")}));
        QVERIFY(word.desktopArgsPassed);
        QCOMPARE(word.desktopPlainArgv.first(), echo);
        QVERIFY(!word.desktopPlainArgv.join(QLatin1Char(' ')).contains(QLatin1String("alice")));
        LaunchInput fixedWord;
        fixedWord.item = Test::item(write(QStringLiteral("fixedword.desktop"), "[Desktop Entry]\nType=Application\nName=P\nExec=echo --profile=/home/alice/.app\n"),
                                    Kind::Desktop);
        fixedWord.settings.args = {QStringLiteral("/home/alice")};
        QVERIFY(DesktopEntry::expandExec(fixedWord, &error));
        QCOMPARE(fixedWord.desktopArgv, QStringList({echo, QStringLiteral("--profile=/home/alice/.app")}));
        QVERIFY(!fixedWord.desktopArgsPassed);
        word.settings.args = {QString()};
        QVERIFY(DesktopEntry::expandExec(word, &error));
        QVERIFY(!word.desktopArgsPassed);
        // links and other kinds are left alone
        LaunchInput link;
        link.item = Test::item(path, Kind::Desktop);
        link.item.hints.desktopIsLink = true;
        link.desktopArgv = {QStringLiteral("kept")};
        QVERIFY(DesktopEntry::expandExec(link, &error));
        QCOMPARE(link.desktopArgv, QStringList{QStringLiteral("kept")});
        LaunchInput elf;
        elf.item = Test::item(QStringLiteral("/bin/tool"), Kind::Elf);
        QVERIFY(DesktopEntry::expandExec(elf, nullptr));
        QVERIFY(elf.desktopArgv.isEmpty());
    }

    void execArgv_terminalIsNotWrapped()
    {
        const QString path = write(QStringLiteral("term.desktop"), "[Desktop Entry]\nType=Application\nName=T\nExec=echo t\nTerminal=true\n");
        QString error;
        const QStringList argv = DesktopEntry::execArgv(path, {}, QString(), &error);
        QCOMPARE(argv.size(), 2);
        QCOMPARE(QFileInfo(argv.first()).fileName(), QStringLiteral("echo")); // no konsole in front
    }

    void execArgv_actions()
    {
        const QString path = write(QStringLiteral("actions.desktop"),
                                   "[Desktop Entry]\nType=Application\nName=A\nExec=echo main\nActions=one;\n\n"
                                   "[Desktop Action one]\nName=One\nExec=echo one %u\n");
        QString error;
        const QStringList argv = DesktopEntry::execArgv(path, {QUrl(QStringLiteral("https://example.org/"))}, QStringLiteral("one"), &error);
        QCOMPARE(argv.mid(1), QStringList({QStringLiteral("one"), QStringLiteral("https://example.org/")}));
        QVERIFY(DesktopEntry::execArgv(path, {}, QStringLiteral("nope"), &error).isEmpty());
        QVERIFY(!error.isEmpty());
    }

    void execArgv_missingProgram()
    {
        const QString path = write(QStringLiteral("miss.desktop"), "[Desktop Entry]\nType=Application\nName=M\nExec=slb-no-such-program-xyz %f\n");
        QString error;
        QVERIFY(DesktopEntry::execArgv(path, {}, QString(), &error).isEmpty());
        QVERIFY2(error.contains(QLatin1String("Could not find the program")), qPrintable(error));
    }

    void execArgv_badInput()
    {
        QString error;
        QVERIFY(DesktopEntry::execArgv(QStringLiteral("relative.desktop"), {}, QString(), &error).isEmpty());
        QVERIFY(!error.isEmpty());
        error.clear();
        const QString link = write(QStringLiteral("l.desktop"), "[Desktop Entry]\nType=Link\nName=L\nURL=https://example.org/\n");
        QVERIFY(DesktopEntry::execArgv(link, {}, QString(), &error).isEmpty());
        QVERIFY(!error.isEmpty());
    }

    void execArgv_substituteUidIsStripped_data()
    {
        QTest::addColumn<QByteArray>("extra");
        QTest::newRow("root") << QByteArray();
        QTest::newRow("other user") << QByteArray("X-KDE-Username=bob\n");
    }

    void execArgv_substituteUidIsStripped()
    {
        // KIO inserts "<libexec>/kdesu -u <user> -c '<joined command>'"; never returned.
        QFETCH(QByteArray, extra);
        const QByteArray body = "[Desktop Entry]\nType=Application\nName=S\nExec=/usr/bin/printf %%s \"two words\" %f\n";
        const QString plain = write(QStringLiteral("plain-suid.desktop"), body);
        const QString suid = write(QStringLiteral("suid-strip.desktop"), body + "X-KDE-SubstituteUID=true\n" + extra);
        const QList<QUrl> urls{QUrl::fromLocalFile(QStringLiteral("/tmp/it's here"))};
        QString error;
        const QStringList expected = DesktopEntry::execArgv(plain, urls, QString(), &error);
        QVERIFY(!expected.isEmpty());
        const QStringList argv = DesktopEntry::execArgv(suid, urls, QString(), &error);
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QCOMPARE(argv, expected);
        for (const QString &word : argv) {
            QVERIFY(!word.endsWith(QLatin1String("kdesu")));
        }
    }

    void execArgv_kioUserSwitchShape()
    {
        // This is the prefix KIO inserts (KF 6.31), and what execArgv removes.
        const QString path = write(QStringLiteral("shape.desktop"),
                                   "[Desktop Entry]\nType=Application\nName=S\nExec=/usr/bin/printf %%s\nX-KDE-SubstituteUID=true\nX-KDE-Username=bob\n");
        KService service(path);
        service.setTerminal(false);
        const QStringList raw = KIO::DesktopExecParser(service, {}).resultingArguments();
        QCOMPARE(raw.size(), 5);
        QCOMPARE(QFileInfo(raw.at(0)).fileName(), QStringLiteral("kdesu"));
        QCOMPARE(raw.mid(1, 3), QStringList({QStringLiteral("-u"), QStringLiteral("bob"), QStringLiteral("-c")}));
        QCOMPARE(raw.at(4), QStringLiteral("/usr/bin/printf %s"));
        QString error;
        QCOMPARE(DesktopEntry::execArgv(path, {}, QString(), &error), QStringList({QStringLiteral("/usr/bin/printf"), QStringLiteral("%s")}));
    }

    void execArgv_elevatorExecIsKept()
    {
        // The launcher's own Exec program is an elevator: nothing is stripped (it is what it says).
        // The sudo stub, not /usr/bin/sudo: KIO drops an Exec program that does not exist, and
        // minimal systems have no sudo.
        const QString sudo = qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/sudo");
        QVERIFY(QFileInfo(sudo).isExecutable());
        const QString path = write(QStringLiteral("own.desktop"), "[Desktop Entry]\nType=Application\nName=O\nExec=\"" + QFile::encodeName(sudo) + "\" -k true\n");
        QString error;
        const QStringList argv = DesktopEntry::execArgv(path, {}, QString(), &error);
        QCOMPARE(argv, QStringList({sudo, QStringLiteral("-k"), QStringLiteral("true")}));
    }

    void readFlatpakRef()
    {
        const QString path = write(QStringLiteral("app.flatpakref"),
                                   "[Flatpak Ref]\nName=org.example.App\nBranch=stable\nTitle=Example App\n"
                                   "Url=https://dl.example.org/repo/\nIcon=https://example.org/icon.png\nComment=An app\n",
                                   0644);
        const DesktopEntry::Info info = DesktopEntry::readFlatpakRef(path);
        QVERIFY(info.valid);
        QCOMPARE(info.type, QStringLiteral("Application"));
        QCOMPARE(info.name, QStringLiteral("Example App"));
        QCOMPARE(info.execProgram, QStringLiteral("org.example.App"));
        QCOMPARE(info.icon, QStringLiteral("https://example.org/icon.png"));
        QCOMPARE(info.url, QStringLiteral("https://dl.example.org/repo/"));
        QCOMPARE(info.comment, QStringLiteral("An app"));

        const QString noTitle = write(QStringLiteral("nt.flatpakref"), "[Flatpak Ref]\nName=org.example.Other\n", 0644);
        QCOMPARE(DesktopEntry::readFlatpakRef(noTitle).name, QStringLiteral("org.example.Other"));
        const QString runtime = write(QStringLiteral("rt.flatpakref"), "[Flatpak Ref]\nName=org.example.Platform\nIsRuntime=true\n", 0644);
        QCOMPARE(DesktopEntry::readFlatpakRef(runtime).type, QStringLiteral("Runtime"));
        QVERIFY(!DesktopEntry::readFlatpakRef(write(QStringLiteral("bad.flatpakref"), "[Flatpak Ref]\nTitle=No name\n", 0644)).valid);
        QVERIFY(!DesktopEntry::readFlatpakRef(QStringLiteral("app.flatpakref")).valid); // relative
    }
};

QTEST_GUILESS_MAIN(TestDesktopEntry)
#include "tst_desktopentry.moc"
