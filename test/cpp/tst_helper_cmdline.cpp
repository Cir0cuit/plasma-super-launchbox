// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_helper_cmdline: slbhelper::parseCommandLine — every valid form, every rejection, item words
// equal to "--item" or "--", and the size limits. The approval form "--approve KEY <head>
// [--terminal] --cwd DIR [--env N=V]… [--limit K=V]… [--adopt SRC NAME [--sha256 HEX]] <one item>",
// --approve only as the first argument.

#include <QChar>
#include <QObject>
#include <QTest>

#include <string>
#include <vector>

#include "session.h"
#include "textcheck.h"

using slbhelper::CommandLine;
using slbhelper::Hold;
using slbhelper::parseCommandLine;

namespace
{
using Args = std::vector<std::string>;

std::optional<CommandLine> parse(const Args &args, std::string *error = nullptr)
{
    std::vector<const char *> argv = {"slb-root-helper"};
    for (const std::string &a : args) {
        argv.push_back(a.c_str());
    }
    std::string dummy;
    return parseCommandLine(static_cast<int>(argv.size()), argv.data(), error ? error : &dummy);
}

Args head(const char *method = "pkexec")
{
    return {"--proto", "1", "--method", method, "--channel", "/run/user/1000/superlaunchbox/root-0123456789abcdef.sock"};
}

Args operator+(Args a, const Args &b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// "--approve KEY" and the usual head
Args approveHead(const std::string &key, const char *method = "pkexec")
{
    return Args{"--approve", key} + head(method);
}
}

class TestHelperCmdline : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void oneItem()
    {
        const auto cmd = parse(head() + Args{"--item", "0", "-", "0", "1", "/usr/bin/tool"});
        QVERIFY(cmd);
        QCOMPARE(cmd->mode, CommandLine::Mode::Run);
        QCOMPARE(cmd->method, std::string("pkexec"));
        QCOMPARE(cmd->channel, std::string("/run/user/1000/superlaunchbox/root-0123456789abcdef.sock"));
        QVERIFY(!cmd->tty);
        QCOMPARE(cmd->items.size(), std::size_t(1));
        QCOMPARE(cmd->items[0].index, 0);
        QVERIFY(!cmd->items[0].gui);
        QVERIFY(!cmd->items[0].dangerousEnv);
        QCOMPARE(cmd->items[0].itemArgIndex, 0);
        QCOMPARE(cmd->items[0].argv, std::vector<std::string>{"/usr/bin/tool"});
    }

    void batchWithFlags()
    {
        const auto cmd = parse(head("run0")
                               + Args{"--item", "0", "gui", "1", "2", "/usr/bin/python3", "/home/u/x.py", "--item", "1", "dangerous-env", "0", "3",
                                      "/opt/a b/run", "--item", "--", "--item", "2", "gui,dangerous-env", "0", "1", "/usr/bin/tool"});
        QVERIFY(cmd);
        QCOMPARE(cmd->items.size(), std::size_t(3));
        QVERIFY(cmd->items[0].gui && !cmd->items[0].dangerousEnv);
        QCOMPARE(cmd->items[0].itemArgIndex, 1);
        QVERIFY(!cmd->items[1].gui && cmd->items[1].dangerousEnv);
        // words equal to "--item" and "--" are taken verbatim
        QCOMPARE(cmd->items[1].argv, (std::vector<std::string>{"/opt/a b/run", "--item", "--"}));
        QVERIFY(cmd->items[2].gui && cmd->items[2].dangerousEnv);
        QCOMPARE(cmd->method, std::string("run0"));
    }

    void everyMethodName()
    {
        // logging only (never trusted), but the set is closed; sudo-nopasswd is `sudo -n`
        for (const char *m : {"pkexec", "sudo", "kdesu", "run0", "sudo-nopasswd"}) {
            const auto cmd = parse(head(m) + Args{"--item", "0", "-", "0", "1", "/usr/bin/tool"});
            QVERIFY2(cmd, m);
            QCOMPARE(cmd->method, std::string(m));
        }
        QVERIFY(!parse(head("sudo-nopassword") + Args{"--item", "0", "-", "0", "1", "/usr/bin/tool"}));
    }

    void wordsWithSpecialCharacters()
    {
        const std::string nl = "line1\nline2";
        const auto cmd = parse(head("kdesu") + Args{"--item", "0", "-", "0", "5", "/usr/bin/tool", "", "-x", "a=b", nl});
        QVERIFY(cmd);
        QCOMPARE(cmd->items[0].argv, (std::vector<std::string>{"/usr/bin/tool", "", "-x", "a=b", nl}));
    }

    void tty()
    {
        for (const auto &[text, hold] : {std::pair{"always", Hold::Always}, std::pair{"never", Hold::Never}, std::pair{"onerror", Hold::OnError}}) {
            const auto cmd = parse(head("sudo") + Args{"--tty", "--hold", text, "--item", "0", "-", "0", "1", "/usr/bin/tool"});
            QVERIFY(cmd);
            QVERIFY(cmd->tty);
            QCOMPARE(cmd->hold, hold);
        }
    }

    void adopt()
    {
        auto cmd = parse(head() + Args{"--adopt", "/home/u/bin/fix", "fix-0123456789ab"});
        QVERIFY(cmd);
        QCOMPARE(cmd->mode, CommandLine::Mode::Adopt);
        QCOMPARE(cmd->adoptSrc, std::string("/home/u/bin/fix"));
        QCOMPARE(cmd->adoptName, std::string("fix-0123456789ab"));
        QCOMPARE(cmd->adoptSha256, std::string());
        QVERIFY(cmd->items.empty());
        // the approved content
        const std::string sha(64, 'a');
        cmd = parse(head() + Args{"--adopt", "/home/u/bin/fix", "fix-0123456789ab", "--sha256", sha});
        QVERIFY(cmd);
        QCOMPARE(cmd->mode, CommandLine::Mode::Adopt);
        QCOMPARE(cmd->adoptName, std::string("fix-0123456789ab"));
        QCOMPARE(cmd->adoptSha256, sha);
        cmd = parse(head() + Args{"--unadopt", "fix-0123456789ab"});
        QVERIFY(cmd);
        QCOMPARE(cmd->mode, CommandLine::Mode::Unadopt);
        QCOMPARE(cmd->adoptName, std::string("fix-0123456789ab"));
    }

    void approve()
    {
        const Args item = {"--item", "0", "gui", "1", "3", "/bin/sh", "/opt/x.sh", "--all"};
        auto cmd = parse(approveHead("/home/u/x.sh") + Args{"--cwd", "/"} + item);
        QVERIFY(cmd);
        QCOMPARE(cmd->mode, CommandLine::Mode::Approve);
        QCOMPARE(cmd->approveKey, std::string("/home/u/x.sh"));
        QCOMPARE(cmd->approveCwd, std::string("/"));
        QVERIFY(cmd->approveEnv.empty());
        QVERIFY(cmd->approveLimits.empty());
        QVERIFY(!cmd->approveTerminal);
        QVERIFY(cmd->adoptSrc.empty());
        QVERIFY(!cmd->tty);
        QCOMPARE(cmd->items.size(), std::size_t(1));
        QCOMPARE(cmd->items[0].argv, (std::vector<std::string>{"/bin/sh", "/opt/x.sh", "--all"}));
        QVERIFY(cmd->items[0].gui);
        const std::string sha(64, 'b');
        cmd = parse(approveHead("key with spaces/ünï", "kdesu")
                    + Args{"--terminal", "--cwd", "/srv/data", "--env", "BORG_REPO=/srv/b", "--env", "EMPTY=", "--limit", "nice=-5", "--limit",
                           "memorymax=104857600", "--adopt", "/home/u/x.sh", "x.sh-0123456789ab", "--sha256", sha}
                    + item);
        QVERIFY(cmd);
        QCOMPARE(cmd->mode, CommandLine::Mode::Approve);
        QCOMPARE(cmd->approveKey, std::string("key with spaces/ünï"));
        QCOMPARE(cmd->method, std::string("kdesu"));
        QCOMPARE(cmd->approveCwd, std::string("/srv/data"));
        QCOMPARE(cmd->approveEnv, (std::vector<std::string>{"BORG_REPO=/srv/b", "EMPTY="}));
        QCOMPARE(cmd->approveLimits, (std::vector<std::string>{"nice=-5", "memorymax=104857600"}));
        QVERIFY(cmd->approveTerminal);
        QCOMPARE(cmd->adoptSrc, std::string("/home/u/x.sh"));
        QCOMPARE(cmd->adoptName, std::string("x.sh-0123456789ab"));
        QCOMPARE(cmd->adoptSha256, sha);
        cmd = parse(approveHead("k", "sudo-nopasswd") + Args{"--cwd", "/", "--adopt", "/home/u/x.sh", "x", "--sha256", sha} + item);
        QVERIFY(cmd); // the grammar allows it; the passwordless copy refuses it at startup (exit 7)
        // the name the approval is listed under, shown in the dialog (never the channel's)
        cmd = parse(approveHead("k") + Args{"--terminal", "--name", "Super Launchbox: Backup ünï", "--cwd", "/"} + item);
        QVERIFY(cmd);
        QCOMPARE(cmd->approveName, std::string("Super Launchbox: Backup ünï"));
        QVERIFY(cmd->approveTerminal);
        QVERIFY(parse(approveHead("k") + Args{"--name", std::string(256, 'n'), "--cwd", "/"} + item));
        // invalid UTF-8 anywhere (the rejection rows go through QString, which cannot hold it)
        QVERIFY(!parse(approveHead("k") + Args{"--cwd", "/", "--env", "A=\xff"} + item));
        QVERIFY(!parse(approveHead("k") + Args{"--cwd", "/"} + Args{"--item", "0", "-", "0", "2", "/usr/bin/tool", "\xc0\xaf"}));
        // words with spaces and non-ASCII letters are fine (paths, values)
        QVERIFY(parse(approveHead("k") + Args{"--cwd", "/opt/My App", "--env", "EDITOR=kate --new"} + Args{"--item", "0", "-", "0", "2", "/usr/bin/tool", "a b ünï"}));
    }

    void dialogTextAndPkexecSpelling()
    {
        QVERIFY(slbhelper::dialogText("plain /opt/My App ünï 日本"));
        QVERIFY(slbhelper::dialogText(""));
        for (const char *bad : {"a\nb", "a\x1b[2Jb", "\x7f", "\xc2\x85", "\xd8\x9c", "\xe2\x80\x8e", "\xe2\x80\x8f", "\xe2\x80\xa8",
                                "\xe2\x80\xa9", "\xe2\x80\xaa", "\xe2\x80\xae", "\xe2\x81\xa6", "\xe2\x81\xa9", "\xff", "\xc0\xaf",
                                // every other format character (Unicode Cf): U+200B, U+00AD, U+2060, U+FEFF,
                                // U+200C, U+200D, U+2061, U+2064, U+206A, U+206F, U+0600, U+180E, U+FFF9, U+1D173,
                                // U+E0001, U+E0041, U+E007F; and U+2065
                                "a\xe2\x80\x8b" "b", "\xc2\xad", "\xe2\x81\xa0", "\xef\xbb\xbf", "\xe2\x80\x8c", "\xe2\x80\x8d",
                                "\xe2\x81\xa1", "\xe2\x81\xa4", "\xe2\x81\xaa", "\xe2\x81\xaf", "\xd8\x80", "\xe1\xa0\x8e",
                                "\xef\xbf\xb9", "\xf0\x9d\x85\xb3", "\xf3\xa0\x80\x81", "\xf3\xa0\x81\x81", "\xf3\xa0\x81\xbf",
                                "\xe2\x81\xa5"}) {
            QVERIFY2(!slbhelper::dialogText(bad), bad);
        }
        // their neighbours show: U+00AC, U+00AE, U+200A (hair space), U+2010 (hyphen), U+2070, U+FEFE,
        // U+FFFC, U+E0080, an emoji (no joiner)
        for (const char *good : {"\xc2\xac", "\xc2\xae", "\xe2\x80\x8a", "\xe2\x80\x90", "\xe2\x81\xb0", "\xef\xbb\xbe", "\xef\xbf\xbc",
                                 "\xf3\xa0\x82\x80", "\xf0\x9f\x98\x80"}) {
            QVERIFY2(slbhelper::dialogText(good), good);
        }
        // every format character Qt's Unicode tables know is in the table
        for (char32_t c = 0; c <= 0x10ffff; ++c) {
            if (QChar::category(c) == QChar::Other_Format || QChar::category(c) == QChar::Other_Control) {
                QVERIFY2(slbsafety::hiddenCharacter(c), qPrintable(QString::number(c, 16)));
            }
        }
        // an --approve word with a zero-width space is refused before anything else
        std::string error;
        QVERIFY(!parse(approveHead("k") + Args{"--cwd", "/"} + Args{"--item", "0", "-", "0", "2", "/usr/bin/tool", "rm\xe2\x80\x8b-rf"}, &error));
        QVERIFY2(error.find("format") != std::string::npos, error.c_str());
        // pkexec matched its action by the path as given and passes that spelling as argv[0]
        const std::string helper = "/usr/local/libexec/superlaunchbox/slb-root-helper";
        QVERIFY(slbhelper::pkexecNamedHelper(helper, helper));
        QVERIFY(!slbhelper::pkexecNamedHelper("/usr/local/libexec/superlaunchbox//slb-root-helper", helper));
        QVERIFY(!slbhelper::pkexecNamedHelper("/usr/local/libexec/superlaunchbox/./slb-root-helper", helper));
        QVERIFY(!slbhelper::pkexecNamedHelper("/usr/local/libexec/../libexec/superlaunchbox/slb-root-helper", helper));
        QVERIFY(!slbhelper::pkexecNamedHelper("slb-root-helper", helper));
        QVERIFY(!slbhelper::pkexecNamedHelper("", ""));
    }

    // What the helper writes to the user's terminal about a refused name: one line, whatever the
    // name holds.
    void textForOneTerminalLine()
    {
        using slbsafety::onOneLine;
        QCOMPARE(onOneLine("/opt/tools/backup.sh"), std::string("/opt/tools/backup.sh"));
        QCOMPARE(onOneLine(""), std::string());
        // names in other scripts, with accents or emoji stay as they are (their bytes 0x80–0x9f are
        // parts of characters, not controls)
        for (const char *kept : {"gr\xc3\xbc\xc3\x9f" "e.sh", "\xe2\x82\xac.sh", "\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82", "\xf0\x9f\x98\x80", "a b\"'$`\\"}) {
            QCOMPARE(onOneLine(kept), std::string(kept));
        }
        // escapes, line breaks, tabs, DEL
        QCOMPARE(onOneLine("clear\x1b[2Jscreen.sh"), std::string("clear?[2Jscreen.sh"));
        QCOMPARE(onOneLine("x\nslb-root-helper: y"), std::string("x?slb-root-helper: y"));
        QCOMPARE(onOneLine("a\r\tb\x7f" "c"), std::string("a??b?c"));
        QCOMPARE(onOneLine(std::string_view("a\0b", 3)), std::string("a?b"));
        // the C1 controls in UTF-8 (U+0080, U+009B, U+009F) are one '?' each; U+00A0 is not one
        QCOMPARE(onOneLine("a\xc2\x80" "b\xc2\x9b" "c\xc2\x9f" "d\xc2\xa0" "e"), std::string("a?b?c?d\xc2\xa0" "e"));
        // U+2028, U+2029 and the direction controls (U+202E, U+2066)
        QCOMPARE(onOneLine("a\xe2\x80\xa8" "b\xe2\x80\xa9" "c\xe2\x80\xae" "d\xe2\x81\xa6" "e"), std::string("a?b?c?d?e"));
        // bytes that are not UTF-8: a lone 0x9b is an escape for some terminals, a cut-off or
        // overlong character has no reading
        QCOMPARE(onOneLine("a\x9b" "2J"), std::string("a?2J"));
        QCOMPARE(onOneLine("a\xc3"), std::string("a?"));
        QCOMPARE(onOneLine("a\xe2\x82"), std::string("a??"));
        QCOMPARE(onOneLine("\xc0\x9b"), std::string("??")); // overlong ESC
        QCOMPARE(onOneLine("\xff\xfe"), std::string("??"));
        // whatever goes in, nothing that breaks the line comes out
        for (int c = 0; c < 256; ++c) {
            const std::string one(1, static_cast<char>(c));
            QVERIFY2(!slbsafety::breaksOrReordersLine(onOneLine("a" + one + "b")), qPrintable(QString::number(c)));
        }
    }

    void rejections_data()
    {
        QTest::addColumn<QStringList>("args");
        auto row = [](const char *name, const Args &args) {
            QStringList l;
            for (const std::string &a : args) {
                l << QString::fromStdString(a);
            }
            QTest::newRow(name) << l;
        };
        const Args item = {"--item", "0", "-", "0", "1", "/usr/bin/tool"};
        row("empty", {});
        row("version among others", Args{"--version"} + item);
        row("no proto", Args{"--method", "pkexec", "--channel", "/x/root-0123456789abcdef.sock"} + item);
        row("proto 2", Args{"--proto", "2", "--method", "pkexec", "--channel", "/x/root-0123456789abcdef.sock"} + item);
        row("unknown method", head("doas") + item);
        row("relative channel", Args{"--proto", "1", "--method", "pkexec", "--channel", "root.sock"} + item);
        row("order", Args{"--method", "pkexec", "--proto", "1", "--channel", "/x/r.sock"} + item);
        row("duplicate option", head() + Args{"--method", "pkexec"} + item);
        row("unknown option", head() + Args{"--verbose"} + item);
        row("no items", head());
        row("hold without tty", head() + Args{"--hold", "always"} + item);
        row("tty without hold", head() + Args{"--tty"} + item);
        row("tty bad hold", head() + Args{"--tty", "--hold", "sometimes"} + item);
        row("tty two items", head() + Args{"--tty", "--hold", "never"} + item + Args{"--item", "1", "-", "0", "1", "/usr/bin/tool"});
        row("index gap", head() + Args{"--item", "1", "-", "0", "1", "/usr/bin/tool"});
        row("index repeat", head() + item + item);
        row("index leading zero", head() + Args{"--item", "00", "-", "0", "1", "/usr/bin/tool"});
        row("bad flag", head() + Args{"--item", "0", "root", "0", "1", "/usr/bin/tool"});
        row("flags wrong order", head() + Args{"--item", "0", "dangerous-env,gui", "0", "1", "/usr/bin/tool"});
        row("flags repeat", head() + Args{"--item", "0", "gui,gui", "0", "1", "/usr/bin/tool"});
        row("empty flags", head() + Args{"--item", "0", "", "0", "1", "/usr/bin/tool"});
        row("argidx = n", head() + Args{"--item", "0", "-", "1", "1", "/usr/bin/tool"});
        row("n = 0", head() + Args{"--item", "0", "-", "0", "0"});
        row("n too large", head() + Args{"--item", "0", "-", "0", "1025", "/usr/bin/tool"});
        row("n negative", head() + Args{"--item", "0", "-", "0", "-1", "/usr/bin/tool"});
        row("count mismatch short", head() + Args{"--item", "0", "-", "0", "3", "/usr/bin/tool", "a"});
        row("count mismatch long", head() + Args{"--item", "0", "-", "0", "1", "/usr/bin/tool", "extra"});
        row("relative program", head() + Args{"--item", "0", "-", "0", "1", "tool"});
        row("adopt relative", head() + Args{"--adopt", "bin/x", "x"});
        row("adopt missing name", head() + Args{"--adopt", "/bin/x"});
        row("adopt extra", head() + Args{"--adopt", "/bin/x", "x", "y"});
        row("adopt sha256 missing", head() + Args{"--adopt", "/bin/x", "x", "--sha256"});
        row("adopt sha256 short", head() + Args{"--adopt", "/bin/x", "x", "--sha256", std::string(63, 'a')});
        row("adopt sha256 upper case", head() + Args{"--adopt", "/bin/x", "x", "--sha256", std::string(64, 'A')});
        row("adopt sha256 not hex", head() + Args{"--adopt", "/bin/x", "x", "--sha256", std::string(63, 'a') + "g"});
        row("adopt sha256 extra", head() + Args{"--adopt", "/bin/x", "x", "--sha256", std::string(64, 'a'), "y"});
        row("unadopt sha256", head() + Args{"--unadopt", "x", "--sha256", std::string(64, 'a')});
        row("adopt with items", head() + Args{"--adopt", "/bin/x", "x"} + item);
        row("unadopt extra", head() + Args{"--unadopt", "x", "y"});
        row("tty with adopt", head() + Args{"--tty", "--hold", "never", "--adopt", "/bin/x", "x"});
        // approvals: exactly one item, a key, no --tty, options in order
        const Args cwd = {"--cwd", "/"};
        row("approve without key", Args{"--approve"});
        row("approve empty key", approveHead("") + cwd + item);
        row("approve key with a newline", approveHead("a\nb") + cwd + item);
        row("approve key too long", approveHead(std::string(4097, 'k')) + cwd + item);
        row("approve no item", approveHead("k") + cwd);
        row("approve two items", approveHead("k") + cwd + item + Args{"--item", "1", "-", "0", "1", "/usr/bin/tool"});
        row("approve tty", approveHead("k") + Args{"--tty", "--hold", "never"} + cwd + item);
        row("approve tty after cwd", approveHead("k") + cwd + Args{"--tty", "--hold", "never"} + item);
        row("tty then approve", head() + Args{"--tty", "--hold", "never", "--approve", "k"} + cwd + item);
        row("approve terminal after adopt", approveHead("k") + cwd + Args{"--adopt", "/bin/x", "x", "--terminal"} + item);
        row("approve adopt relative", approveHead("k") + cwd + Args{"--adopt", "bin/x", "x"} + item);
        row("approve adopt missing name", approveHead("k") + cwd + Args{"--adopt", "/bin/x"});
        row("approve adopt bad sha256", approveHead("k") + cwd + Args{"--adopt", "/bin/x", "x", "--sha256", "abc"} + item);
        row("approve twice", approveHead("k") + Args{"--approve", "k"} + cwd + item);
        row("adopt then approve", head() + Args{"--adopt", "/bin/x", "x", "--approve", "k"} + item);
        // only as the first argument: polkit picks the approval's own action and message by it
        row("approve after the head", head() + Args{"--approve", "k"} + cwd + item);
        row("approve without a folder", approveHead("k") + item);
        row("approve relative folder", approveHead("k") + Args{"--cwd", "srv"} + item);
        row("approve variable without =", approveHead("k") + cwd + Args{"--env", "FOO"} + item);
        row("approve bad variable name", approveHead("k") + cwd + Args{"--env", "1A=x"} + item);
        row("approve unknown limit", approveHead("k") + cwd + Args{"--limit", "files=5"} + item);
        row("approve limit without number", approveHead("k") + cwd + Args{"--limit", "nice=five"} + item);
        row("approve limit twice", approveHead("k") + cwd + Args{"--limit", "nice=1", "--limit", "nice=2"} + item);
        row("approve variables after limits", approveHead("k") + cwd + Args{"--limit", "nice=1", "--env", "A=1"} + item);
        // the copy that becomes approved only with the content the widget approved
        row("approve adopt without sha256", approveHead("k") + cwd + Args{"--adopt", "/home/u/x.sh", "x"} + item);
        // the dialog shows the words joined by spaces: each must show as written, and a variable once
        row("approve variable twice", approveHead("k") + cwd + Args{"--env", "FOO=a", "--env", "FOO=evil"} + item);
        row("approve variable value with newlines", approveHead("k") + cwd + Args{"--env", "FOO=a\n\n\nshown"} + item);
        row("approve folder with a tab", approveHead("k") + Args{"--cwd", "/srv/a\tb"} + item);
        row("approve item word with a newline", approveHead("k") + cwd + Args{"--item", "0", "-", "0", "2", "/usr/bin/tool", "a\nb"});
        row("approve item word with RLO", approveHead("k") + cwd + Args{"--item", "0", "-", "0", "2", "/usr/bin/tool", "x\xe2\x80\xae" "exe.txt"});
        row("approve adopt source with LRI", approveHead("k") + cwd + Args{"--adopt", "/home/u/\xe2\x81\xa6x", "x", "--sha256", std::string(64, 'a')} + item);
        row("approve line separator", approveHead("k") + cwd + Args{"--env", "A=\xe2\x80\xa8"} + item);
        row("approve C1 control", approveHead("k") + cwd + Args{"--env", "A=\xc2\x9b"} + item);
        row("approve name too long", approveHead("k") + Args{"--name", std::string(257, 'n')} + cwd + item);
        row("approve empty name", approveHead("k") + Args{"--name", ""} + cwd + item);
        row("approve name with a newline", approveHead("k") + Args{"--name", "Tool\nTotally harmless"} + cwd + item);
        row("approve name after the folder", approveHead("k") + cwd + Args{"--name", "Tool"} + item);
    }
    void rejections()
    {
        QFETCH(QStringList, args);
        Args a;
        for (const QString &s : args) {
            a.push_back(s.toStdString());
        }
        std::string error;
        QVERIFY(!parse(a, &error));
        QVERIFY(!error.empty());
    }

    void limits()
    {
        // 32 items fine, 33 refused
        Args a = head();
        for (int i = 0; i < 33; ++i) {
            a = a + Args{"--item", std::to_string(i), "-", "0", "1", "/usr/bin/tool"};
            if (i == 31) {
                QVERIFY(parse(a));
            }
        }
        QVERIFY(!parse(a));

        // 1024 words per item fine
        Args words = head() + Args{"--item", "0", "-", "0", "1024", "/usr/bin/tool"};
        for (int i = 1; i < 1024; ++i) {
            words.push_back("w");
        }
        QVERIFY(parse(words));

        // a word of 128 KiB is fine, one byte more is not
        const std::string big(128 * 1024, 'x');
        QVERIFY(parse(head() + Args{"--item", "0", "-", "0", "2", "/usr/bin/tool", big}));
        QVERIFY(!parse(head() + Args{"--item", "0", "-", "0", "2", "/usr/bin/tool", big + "x"}));

        // the whole command line: at most 512 KiB
        Args total = head() + Args{"--item", "0", "-", "0", "5", "/usr/bin/tool", big, big, big, big};
        QVERIFY(!parse(total));
    }

    void nullArgv()
    {
        std::string error;
        QVERIFY(!parseCommandLine(0, nullptr, &error));
        const char *argv[] = {"x", nullptr};
        QVERIFY(!parseCommandLine(2, argv, &error));
    }
};

QTEST_GUILESS_MAIN(TestHelperCmdline)
#include "tst_helper_cmdline.moc"
