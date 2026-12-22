// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_sudoers: slbsudoers, the library of slb-sudoers. The argument grammar, the uid parser, the
// fixed templates (file names without '.' or '~', "#<uid>" instead of a user name), the marker, the
// include-directory check against the main sudoers files of Fedora, Debian / Ubuntu, Arch and
// openSUSE (and a commented-out include), the status file, the parser of `sudo -n -l` (sudo and
// sudo-rs output as captured from the real tools), and runTool / perform in a scratch root: the
// refusals (no PKEXEC_UID, bad uid, root, unknown user, bad arguments, and with findOnly every
// request but find-outside-rules), install and remove of both kinds with their status files, a
// foreign file of the same name, a rejecting and a missing visudo, a missing main file, a main file
// without the include, a rules directory others may write, and a helper that is missing or not
// protected. visudo is a stub script in the scratch root; nothing real is run and nothing outside
// the scratch root is touched.
// Also the mode words, the mode file (written by mode-approved / mode-any, read fail-safe: missing,
// foreign, writable by others, a link or unknown text → "approved"), remove-helper taking the mode
// and the approvals along (remove-account leaving them), and the approvals format: round trip, the
// strict parser, the readers' ownership checks, approvalDifferences for every field and
// matchApprovals (the passwordless start's decision, shared by the helper and the widget).

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QTemporaryDir>
#include <QTest>

#include <csignal>
#include <functional>
#include <numeric>
#include <string>
#include <vector>

#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "approvals.h"
#include "fixtures.h"
#include "sudoers.h"

using namespace Qt::StringLiterals;
using slbsudoers::Action;
using slbsudoers::Kind;

namespace
{
// The helper the rule names: the passwordless copy, never slb-root-helper itself.
constexpr const char *kHelper = "/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd";
constexpr const char *kMainHelper = "/usr/local/libexec/superlaunchbox/slb-root-helper";

std::optional<slbsudoers::Request> parse(const std::vector<std::string> &args, std::string *error = nullptr)
{
    std::vector<const char *> argv = {"slb-sudoers"};
    for (const std::string &a : args) {
        argv.push_back(a.c_str());
    }
    std::string dummy;
    return slbsudoers::parseArguments(static_cast<int>(argv.size()), argv.data(), error ? error : &dummy);
}

QByteArray readFile(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
}

int modeOf(const QString &path)
{
    struct stat st{};
    return ::lstat(QFile::encodeName(path).constData(), &st) == 0 ? int(st.st_mode & 07777) : -1;
}

/// A scratch root with sudo's main file, the visudo stub and /var/lib.
struct Root {
    SLB::Test::TempTree tree;
    slbsudoers::Config config;
    unsigned uid = unsigned(::getuid());

    explicit Root(const QByteArray &sudoers = "root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
    {
        tree.mkdir(u"etc"_s);
        tree.mkdir(u"var/lib"_s);
        if (!sudoers.isNull()) {
            tree.write(u"etc/sudoers"_s, sudoers, 0440);
        }
        // the stub logs its arguments and fails when visudo.mode says "fail" (every check),
        // "fail-check" (every check of the main file, i.e. of sudo's whole configuration) or
        // "fail-second-check" (the second such check and later)
        tree.write(u"usr/sbin/visudo"_s, R"SH(#!/bin/sh
root=$(cd "$(dirname "$0")/../.." && pwd)
printf '%s\n' "$*" >> "$root/visudo.log"
mode=$(cat "$root/visudo.mode" 2>/dev/null)
if [ "$mode" = "fail" ]; then
    echo ">>> $3: syntax error near line 5 <<<"
    exit 1
fi
case "$3" in
*/etc/sudoers)
    n=$(( $(cat "$root/visudo.count" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$root/visudo.count"
    if [ "$mode" = "fail-check" ] || { [ "$mode" = "fail-second-check" ] && [ "$n" -ge 2 ]; }; then
        echo ">>> $3: syntax error near line 2 <<<"
        exit 1
    fi
    ;;
esac
echo "$3: parsed OK"
exit 0
)SH",
                   0755);
        // the helper the rule names, protected like an installed one (owned by the test user here)
        tree.write(QString::fromLatin1(kHelper).mid(1), "#!/bin/sh\nexit 0\n", 0755);
        config.root = tree.root().toStdString();
        config.rootOwned = false;
        config.helperPath = QString::fromLatin1(kHelper).toStdString();
        config.now = [] {
            return 1700000000LL;
        };
    }
    QString path(const QString &rel) const
    {
        return tree.path(rel);
    }
    /// tree.write, also over a file that is read-only (the rule files are 0440)
    QString write(const QString &rel, const QByteArray &bytes, int mode = 0644)
    {
        QFile::remove(tree.path(rel));
        return tree.write(rel, bytes, mode);
    }
    slbsudoers::Outcome run(const char *word, const std::optional<std::string> &pkexecUid = std::string()) const
    {
        const std::optional<std::string> who = pkexecUid && pkexecUid->empty() ? std::optional<std::string>(std::to_string(uid)) : pkexecUid;
        const char *const argv[] = {"slb-sudoers", word, nullptr};
        return slbsudoers::runTool(2, argv, who, config);
    }
    slbsudoers::Outcome runArgs(const std::vector<std::string> &args) const
    {
        std::vector<const char *> argv = {"slb-sudoers"};
        for (const std::string &a : args) {
            argv.push_back(a.c_str());
        }
        argv.push_back(nullptr);
        return slbsudoers::runTool(static_cast<int>(argv.size()) - 1, argv.data(), std::to_string(uid), config);
    }
    QString ruleFile(Kind kind) const
    {
        return path(u"etc/sudoers.d/"_s + QString::fromStdString(slbsudoers::ruleFileName(kind, uid)));
    }
    QString statusFile(Kind kind) const
    {
        return path(u"var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::statusFileName(kind, uid)));
    }
    QStringList rulesDirEntries() const
    {
        return QDir(path(u"etc/sudoers.d"_s)).entryList(QDir::Files | QDir::Hidden | QDir::System, QDir::Name);
    }
};

// What sudo 1.9.17 (Fedora 44) and sudo-rs (Arch) print for `LC_ALL=C COLUMNS=4096 sudo -n -l`.
const char *const kFedoraHelperOnly = R"(Matching Defaults entries for alice on host:
    !visiblepw, always_set_home, match_group_by_gid, always_query_group_plugin, env_reset, env_keep="COLORS DISPLAY HOSTNAME", secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin

User alice may run the following commands on host:
    (ALL) ALL
    (root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd
)";
const char *const kFedoraBoth = R"(Matching Defaults entries for alice on host:
    !visiblepw, always_set_home, env_reset

User alice may run the following commands on host:
    (ALL) ALL
    (ALL : ALL) NOPASSWD: ALL
    (root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd
)";
const char *const kSudoRsHelperOnly = R"(User alice may run the following commands on host:
    (ALL : ALL) ALL
    (root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd
)";
}

class TestSudoers : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void arguments()
    {
        auto r = parse({"install-helper"});
        QVERIFY(r);
        QCOMPARE(r->action, Action::Install);
        QCOMPARE(r->kind, Kind::Helper);
        r = parse({"remove-helper"});
        QVERIFY(r && r->action == Action::Remove && r->kind == Kind::Helper);
        r = parse({"install-account"});
        QVERIFY(r && r->action == Action::Install && r->kind == Kind::Account);
        r = parse({"remove-account"});
        QVERIFY(r && r->action == Action::Remove && r->kind == Kind::Account);
        r = parse({"mode-approved"});
        QVERIFY(r && r->action == Action::Mode && r->mode == slbsudoers::SudoMode::Approved);
        r = parse({"mode-any"});
        QVERIFY(r && r->action == Action::Mode && r->mode == slbsudoers::SudoMode::Any);
        QCOMPARE(slbsudoers::requestWord(*r), std::string("mode-any"));
        // the twelve words, each round-tripping; the remove-outside words with exactly one file name
        const QStringList words = {u"install-helper"_s,     u"remove-helper"_s,      u"install-account"_s,    u"remove-account"_s,
                                   u"mode-approved"_s,      u"mode-any"_s,           u"install-stop-rule"_s,  u"remove-stop-rule"_s,
                                   u"find-outside-rules"_s, u"remove-outside-account-rule"_s, u"remove-outside-main-helper-rule"_s,
                                   u"remove-outside-helper-rule"_s};
        for (const QString &word : words) {
            const bool named = word.startsWith(u"remove-outside-"_s);
            std::vector<std::string> args = {word.toStdString()};
            if (named) {
                args.push_back("alex-nopasswd");
            }
            const auto back = parse(args);
            QVERIFY2(back, qPrintable(word));
            QCOMPARE(QString::fromStdString(slbsudoers::requestWord(*back)), word);
            QCOMPARE(QString::fromStdString(back->name), named ? u"alex-nopasswd"_s : QString());
            // a further argument (or, for the remove-outside words, none or two) is refused
            args.push_back("x");
            QVERIFY2(!parse(args), qPrintable(word));
            QVERIFY2(!parse({word.toStdString(), ""}), qPrintable(word)); // an empty one too
        }
        r = parse({"find-outside-rules"});
        QVERIFY(r && r->action == Action::FindOutside);
        r = parse({"remove-outside-main-helper-rule", "old"});
        QVERIFY(r && r->action == Action::RemoveOutside && r->covers == slbsudoers::Covers::MainHelper && r->name == "old");
        r = parse({"remove-outside-account-rule", "a_b+c-1"});
        QVERIFY(r && r->covers == slbsudoers::Covers::All);
        // file names: no path, no '.', no leading '-', not ours, at most 64
        for (const std::string &name : {std::string(""), std::string("-rf"), std::string("a.b"), std::string("../x"), std::string("a/b"), std::string("a b"),
                                        std::string("90-superlaunchbox-helper-1000"), std::string(65, 'a'), std::string("a~"), std::string("caf\xc3\xa9")}) {
            QVERIFY2(!parse({"remove-outside-account-rule", name}), name.c_str());
            QVERIFY(!slbsudoers::validOutsideName(name));
        }
        QVERIFY(slbsudoers::validOutsideName(std::string(64, 'a')));
        QVERIFY(!parse({"remove-outside-account-rule"}));
        QVERIFY(!parse({"remove-outside-rule", "x"}));
        QVERIFY(!parse({"remove-outside-all-rule", "x"}));
        // exactly one known word, nothing else
        const std::vector<std::vector<std::string>> bad = {{},
                                                           {"install"},
                                                           {"helper"},
                                                           {"install", "helper"},
                                                           {"install-helper", "remove-helper"},
                                                           {"install-helper", "--uid=0"},
                                                           {"--install-helper"},
                                                           {"INSTALL-HELPER"},
                                                           {"install-helper "},
                                                           {"install-helper\n"},
                                                           {"install-users"},
                                                           {"mode-"},
                                                           {"mode-all"},
                                                           {"mode-any", "x"},
                                                           {"mode"},
                                                           {"find-outside-rules", ""},
                                                           {"find-outside-rules "},
                                                           {"find-outside-rules", "--all"},
                                                           {"install-stop-rule", "now"},
                                                           {""}};
        for (const auto &args : bad) {
            std::string error;
            QVERIFY2(!parse(args, &error), args.empty() ? "no args" : args.front().c_str());
            QVERIFY(!error.empty());
        }
    }

    void uids()
    {
        QCOMPARE(slbsudoers::parseUid("1000"), std::optional<unsigned>(1000));
        QCOMPARE(slbsudoers::parseUid("0"), std::optional<unsigned>(0));
        QCOMPARE(slbsudoers::parseUid("4294967294"), std::optional<unsigned>(4294967294U));
        for (const char *bad : {"", "01000", "-1", "+5", "4294967295", "99999999999", " 1000", "1000 ", "1e3", "10a", "0x10"}) {
            QVERIFY2(!slbsudoers::parseUid(bad), bad);
        }
    }

    void names()
    {
        // sudo skips files in an include directory whose name contains '.' or ends in '~'
        for (const unsigned uid : {1U, 1000U, 60001U, 4294967294U}) {
            for (const Kind kind : {Kind::Helper, Kind::Account}) {
                const std::string name = slbsudoers::ruleFileName(kind, uid);
                QVERIFY2(name.find('.') == std::string::npos && name.back() != '~', name.c_str());
                QVERIFY(name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string::npos);
                QCOMPARE(QString::fromStdString(name), u"90-superlaunchbox-%1-%2"_s.arg(QLatin1String(slbsudoers::kindName(kind))).arg(uid));
            }
        }
        QCOMPARE(QString::fromStdString(slbsudoers::statusFileName(Kind::Account, 1000)), u"sudoers-account-1000.json"_s);
        QCOMPARE(QString::fromStdString(slbsudoers::markerLine(Kind::Helper, 1000)), u"# superlaunchbox-sudoers-marker: helper 1000"_s);
        QCOMPARE(slbsudoers::kindFromName("account"), std::optional<Kind>(Kind::Account));
        QVERIFY(!slbsudoers::kindFromName("Account"));
    }

    void templates()
    {
        QCOMPARE(QString::fromStdString(slbsudoers::ruleLine(Kind::Helper, 1000, kHelper)),
                 u"#1000 ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd"_s);
        QCOMPARE(QString::fromStdString(slbsudoers::ruleLine(Kind::Account, 1000, kHelper)), u"#1000 ALL=(ALL:ALL) NOPASSWD: ALL"_s);
        QCOMPARE(QString::fromStdString(slbsudoers::ruleFileText(Kind::Helper, 1000, kHelper)),
                 u"# Super Launchbox: lets the user with uid 1000 start the passwordless copy of the Super Launchbox\n"
                 "# administrator helper without a password. It starts only the programs the user approved\n"
                 "# with a password, unless the user chose \"any program\" in Super Launchbox; sudo itself\n"
                 "# keeps asking.\n"
                 "# Set up from the Security settings of Super Launchbox, which can also remove it.\n"
                 "# superlaunchbox-sudoers-marker: helper 1000\n"
                 "#1000 ALL=(root) NOPASSWD: /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd\n"_s);
        QCOMPARE(QString::fromStdString(slbsudoers::ruleFileText(Kind::Account, 1000, kHelper)),
                 u"# Super Launchbox: lets the user with uid 1000 run every command as administrator without a password.\n"
                 "# Set up from the Security settings of Super Launchbox, which can also remove it.\n"
                 "# superlaunchbox-sudoers-marker: account 1000\n"
                 "#1000 ALL=(ALL:ALL) NOPASSWD: ALL\n"_s);
        // no user name ever reaches a rule: odd names (dots, spaces, backslashes, '#') cannot break it
        struct passwd *pw = ::getpwuid(::getuid());
        QVERIFY(pw);
        const std::string text = slbsudoers::ruleFileText(Kind::Account, unsigned(::getuid()), kHelper);
        QVERIFY(text.find(std::string(" ") + pw->pw_name + " ") == std::string::npos);
        QVERIFY(text.find("#" + std::to_string(::getuid()) + " ALL=") != std::string::npos);

        QVERIFY(slbsudoers::plainSudoersPath(kHelper));
        for (const char *bad : {"", "/", "relative/slb-root-helper", "/opt/my apps/slb", "/opt/a,b/slb", "/opt/a:b", "/opt/x=y", "/opt/(x)", "/opt/!x",
                                "/opt/#x", "/opt/back\\slash", "/opt/ünï"}) {
            QVERIFY2(!slbsudoers::plainSudoersPath(bad), bad);
        }
    }

    void marker()
    {
        const std::string text = slbsudoers::ruleFileText(Kind::Helper, 1000, kHelper);
        QVERIFY(slbsudoers::carriesMarker(text, Kind::Helper, 1000));
        QVERIFY(!slbsudoers::carriesMarker(text, Kind::Account, 1000));
        QVERIFY(!slbsudoers::carriesMarker(text, Kind::Helper, 1001));
        QVERIFY(!slbsudoers::carriesMarker(text, Kind::Helper, 100));
        QVERIFY(slbsudoers::carriesMarker("x\r\n# superlaunchbox-sudoers-marker: helper 1000\r\n", Kind::Helper, 1000));
        QVERIFY(!slbsudoers::carriesMarker("## superlaunchbox-sudoers-marker: helper 1000\n", Kind::Helper, 1000));
        QVERIFY(!slbsudoers::carriesMarker("# superlaunchbox-sudoers-marker: helper 1000 extra\n", Kind::Helper, 1000));
        QVERIFY(!slbsudoers::carriesMarker("alice ALL=(ALL) NOPASSWD: ALL\n", Kind::Account, 1000));
    }

    void includeDir_data()
    {
        QTest::addColumn<QByteArray>("text");
        QTest::addColumn<QString>("file");
        QTest::addColumn<bool>("included");
        const QString etc = u"/etc/sudoers"_s;
        QTest::newRow("fedora #includedir") << QByteArray("root ALL=(ALL) ALL\n## Read drop-in files from /etc/sudoers.d (the # here does not mean a comment)\n#includedir /etc/sudoers.d\n") << etc << true;
        QTest::newRow("debian @includedir") << QByteArray("@includedir /etc/sudoers.d\n") << etc << true;
        QTest::newRow("arch @includedir") << QByteArray("## Read drop-in files from /etc/sudoers.d\n@includedir /etc/sudoers.d\n") << etc << true;
        QTest::newRow("arch commented out") << QByteArray("## Read drop-in files from /etc/sudoers.d\n#@includedir /etc/sudoers.d\n") << etc << false;
        QTest::newRow("comment with space") << QByteArray("# includedir /etc/sudoers.d\n") << etc << false;
        QTest::newRow("double hash") << QByteArray("##includedir /etc/sudoers.d\n") << etc << false;
        QTest::newRow("missing") << QByteArray("root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n") << etc << false;
        QTest::newRow("empty") << QByteArray() << etc << false;
        QTest::newRow("no space") << QByteArray("#includedir/etc/sudoers.d\n") << etc << false;
        QTest::newRow("other directory") << QByteArray("@includedir /etc/sudoers.d.bak\n") << etc << false;
        QTest::newRow("indented, trailing slash") << QByteArray("  @includedir   /etc/sudoers.d/  \n") << etc << true;
        QTest::newRow("quoted") << QByteArray("@includedir \"/etc/sudoers.d\"\n") << etc << true;
        QTest::newRow("relative") << QByteArray("@includedir sudoers.d\n") << etc << true;
        QTest::newRow("opensuse /usr/etc") << QByteArray("@includedir /usr/etc/sudoers.d\n@includedir /etc/sudoers.d\n") << u"/usr/etc/sudoers"_s << true;
        QTest::newRow("opensuse vendor only") << QByteArray("@includedir /usr/etc/sudoers.d\n") << u"/usr/etc/sudoers"_s << false;
        QTest::newRow("relative from /usr/etc") << QByteArray("@includedir sudoers.d\n") << u"/usr/etc/sudoers"_s << false;
        QTest::newRow("single include only") << QByteArray("@include /etc/sudoers.d/local\n") << etc << false;
    }

    void includeDir()
    {
        QFETCH(QByteArray, text);
        QFETCH(QString, file);
        QFETCH(bool, included);
        QCOMPARE(slbsudoers::includesDir(text.toStdString(), file.toStdString(), "/etc/sudoers.d"), included);
    }

    void statusJson()
    {
        const std::string json = slbsudoers::statusJson(Kind::Helper, 1000, "/etc/sudoers.d/90-superlaunchbox-helper-1000",
                                                        slbsudoers::ruleLine(Kind::Helper, 1000, kHelper), 1700000000);
        const QJsonObject o = QJsonDocument::fromJson(QByteArray::fromStdString(json)).object();
        QCOMPARE(o.value(u"kind"_s).toString(), u"helper"_s);
        QCOMPARE(o.value(u"uid"_s).toInt(), 1000);
        QCOMPARE(o.value(u"file"_s).toString(), u"/etc/sudoers.d/90-superlaunchbox-helper-1000"_s);
        QCOMPARE(o.value(u"rule"_s).toString(), QString::fromStdString(slbsudoers::ruleLine(Kind::Helper, 1000, kHelper)));
        QCOMPARE(o.value(u"installed"_s).toDouble(), 1700000000.0);
        const QJsonObject odd = QJsonDocument::fromJson(QByteArray::fromStdString(slbsudoers::statusJson(Kind::Account, 1, "a\"b\\c\nd", "", 0))).object();
        QCOMPARE(odd.value(u"file"_s).toString(), u"a\"b\\c\nd"_s);
    }

    void sudoList_data()
    {
        QTest::addColumn<QByteArray>("output");
        QTest::addColumn<bool>("parsed");
        QTest::addColumn<bool>("helper");
        QTest::addColumn<bool>("account");
        QTest::newRow("fedora helper") << QByteArray(kFedoraHelperOnly) << true << true << false;
        QTest::newRow("fedora both") << QByteArray(kFedoraBoth) << true << true << true;
        QTest::newRow("sudo-rs helper") << QByteArray(kSudoRsHelperOnly) << true << true << false;
        QTest::newRow("password rules only") << QByteArray("User alice may run the following commands on host:\n    (ALL) ALL\n") << true << false << false;
        QTest::newRow("refused") << QByteArray("sudo: a password is required\n") << false << false << false;
        QTest::newRow("sudo-rs refused") << QByteArray("sudo: interactive authentication is required\n") << false << false << false;
        QTest::newRow("not root") << QByteArray("User alice may run the following commands on host:\n    (bob) NOPASSWD: ALL\n") << true << false << false;
        QTest::newRow("group only") << QByteArray("User alice may run the following commands on host:\n    (: wheel) NOPASSWD: ALL\n") << true << false << false;
        QTest::newRow("runas list with root") << QByteArray("User alice may run the following commands on host:\n    (bob, root) NOPASSWD: ALL\n") << true << true << true;
        QTest::newRow("PASSWD later") << QByteArray("User alice may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/true, PASSWD: ALL\n")
                                      << true << false << false;
        QTest::newRow("tag carries on") << QByteArray("User alice may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/true, "
                                                      "/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd\n")
                                        << true << true << false;
        QTest::newRow("other tags and options") << QByteArray("User alice may run the following commands on host:\n    (ALL : ALL) ROLE=unconfined_r SETENV: NOPASSWD: ALL\n")
                                                << true << true << true;
        QTest::newRow("helper with arguments") << QByteArray("User alice may run the following commands on host:\n    (root) NOPASSWD: "
                                                             "/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd --version\n")
                                               << true << false << false;
        QTest::newRow("wrapped") << QByteArray("User alice may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/true,\n        "
                                               "/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd\n")
                                 << true << true << false;
        QTest::newRow("runas changes") << QByteArray("User alice may run the following commands on host:\n    (bob) NOPASSWD: /usr/bin/a, (root) ALL\n")
                                       << true << true << true;
        QTest::newRow("defaults only") << QByteArray("Matching Defaults entries for alice on host:\n    (root) NOPASSWD: ALL\n") << false << false << false;
        // a rule for slb-root-helper itself is not the passwordless helper
        QTest::newRow("main helper") << QByteArray("User alice may run the following commands on host:\n    (root) NOPASSWD: "
                                                   "/usr/local/libexec/superlaunchbox/slb-root-helper\n")
                                     << true << false << false;
        QTest::newRow("main helper with arguments") << QByteArray("User alice may run the following commands on host:\n    (ALL) NOPASSWD: "
                                                                  "/usr/local/libexec/superlaunchbox/slb-root-helper --proto 1\n")
                                                    << true << false << false;
        QTest::newRow("helper itself with a password") << QByteArray("User alice may run the following commands on host:\n    (root) "
                                                                   "/usr/local/libexec/superlaunchbox/slb-root-helper\n")
                                                     << true << false << false;
        // sudo's matching: a folder covers the files directly in it, wildcards as fnmatch, quoting
        const QByteArray head("User alice may run the following commands on host:\n    (root) NOPASSWD: ");
        QTest::newRow("main helper by its folder") << head + "/usr/local/libexec/superlaunchbox/\n" << true << true << false;
        QTest::newRow("main helper by a wildcard in its folder") << head + "/usr/local/libexec/superlaunchbox/*\n" << true << true << false;
        QTest::newRow("main helper by a name pattern") << head + "/usr/local/libexec/superlaunchbox/slb-root-helper*\n" << true << true << false;
        QTest::newRow("main helper by a folder pattern") << head + "/usr/local/libexec/*/slb-root-helper\n" << true << false << false;
        QTest::newRow("main helper quoted") << head + "\"/usr/local/libexec/superlaunchbox/slb-root-helper\" --proto 1\n" << true << false << false;
        QTest::newRow("main helper escaped") << head + "/usr/local/libexec/superlaunchbox/slb\\-root-helper\n" << true << false << false;
        QTest::newRow("negated helper") << head + "!/usr/local/libexec/superlaunchbox/slb-root-helper\n" << true << false << false;
        QTest::newRow("the folder above only") << head + "/usr/local/libexec/\n" << true << false << false;
        QTest::newRow("a pattern for other programs") << head + "/usr/local/libexec/superlaunchbox/slb-sudoers*\n" << true << false << false;
        // options before the command, whatever their value (a folder too)
        QTest::newRow("main helper after CWD") << head + "CWD=/ /usr/local/libexec/superlaunchbox/slb-root-helper\n" << true << false << false;
        QTest::newRow("main helper after CHROOT") << head + "CHROOT=/ /usr/local/libexec/superlaunchbox/slb-root-helper --proto 1\n" << true << false << false;
        QTest::newRow("main helper after CWD=*") << head + "CWD=* /usr/local/libexec/superlaunchbox/slb-root-helper\n" << true << false << false;
        QTest::newRow("helper after CWD") << head + "CWD=/srv /usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd\n" << true << true << false;
        QTest::newRow("a folder option for another program") << head + "CWD=/srv /usr/bin/true\n" << true << false << false;
        // sudo >= 1.9.10: a command starting with '^' is a regular expression
        QTest::newRow("main helper by a regular expression") << head + "^/usr/local/libexec/superlaunchbox/slb-root-helper.*$\n" << true << true << false;
        QTest::newRow("main helper by a regular expression with arguments") << head + "^/usr/local/libexec/[a-z]+/slb-root-helper$ --proto 1\n" << true << false
                                                                               << false;
        QTest::newRow("helper by a regular expression") << head + "^/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd$\n" << true << true << false;
        QTest::newRow("a regular expression for other programs") << head + "^/usr/bin/(true|false)$\n" << true << false << false;
        QTest::newRow("a broken regular expression") << head + "^/usr/local/libexec/superlaunchbox/slb-root-helper[$\n" << true << false << false;
    }

    void sudoCommandCoversLinks()
    {
        // sudo also matches by device and inode: another name for the helper is the helper
        QTemporaryDir tmp;
        const std::string dir = tmp.path().toStdString();
        const std::string helper = dir + "/slb-root-helper";
        QFile f(QString::fromStdString(helper));
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.close();
        QVERIFY(QDir().mkpath(QString::fromStdString(dir + "/rules")));
        QCOMPARE(::symlink(helper.c_str(), (dir + "/rules/x").c_str()), 0);
        QCOMPARE(::link(helper.c_str(), (dir + "/hard").c_str()), 0);
        QVERIFY(slbsudoers::sudoCommandCovers(dir + "/rules/x", helper));
        QVERIFY(slbsudoers::sudoCommandCovers(dir + "/hard", helper));
        QVERIFY(slbsudoers::sudoCommandCovers(dir + "/rules/", helper));
        QVERIFY(slbsudoers::sudoCommandCovers(dir + "/rules/*", helper));
        QVERIFY(slbsudoers::sudoCommandCovers(dir + "/r?les/x", helper));
        QVERIFY(!slbsudoers::sudoCommandCovers(dir + "/", helper + "/x"));
        QVERIFY(!slbsudoers::sudoCommandCovers(dir + "/other", helper));
        QVERIFY(!slbsudoers::sudoCommandCovers(dir + "/rules/y*", helper));
        QVERIFY(!slbsudoers::sudoCommandCovers("relative", helper));
        // the listed rule names the link: the helper itself is reached
        const std::string out = "User alice may run the following commands on host:\n    (root) NOPASSWD: " + dir + "/rules/x\n";
        QVERIFY(slbsudoers::parseSudoList(out, kHelper, helper).mainHelper);
    }

    void sudoList()
    {
        QFETCH(QByteArray, output);
        QFETCH(bool, parsed);
        QFETCH(bool, helper);
        QFETCH(bool, account);
        const slbsudoers::ListedRules r = slbsudoers::parseSudoList(output.toStdString(), kHelper, kMainHelper);
        QCOMPARE(r.parsed, parsed);
        QCOMPARE(r.helper, helper);
        QCOMPARE(r.account, account);
        // a rule for the helper itself (an earlier version's hand-made rule) is named
        QCOMPARE(r.mainHelper, QByteArray(QTest::currentDataTag()).startsWith("main helper"));
    }

    void refusals()
    {
        Root root;
        // started without pkexec: no PKEXEC_UID
        auto o = root.run("install-account", std::nullopt);
        QCOMPARE(o.exitCode, slbsudoers::kExitInvoker);
        QVERIFY(QString::fromStdString(o.message).contains(u"PKEXEC_UID"_s));
        for (const char *bad : {"abc", "-1", "01000", "4294967295"}) {
            o = root.run("install-account", std::string(bad));
            QCOMPARE(o.exitCode, slbsudoers::kExitInvoker);
        }
        o = root.run("install-account", std::string("0"));
        QCOMPARE(o.exitCode, slbsudoers::kExitInvoker); // root needs no rule
        o = root.run("install-account", std::string("4294967000"));
        QCOMPARE(o.exitCode, slbsudoers::kExitInvoker); // no such user
        o = root.run("install-everything");
        QCOMPARE(o.exitCode, slbsudoers::kExitUsage);
        const char *const none[] = {"slb-sudoers", nullptr};
        QCOMPARE(slbsudoers::runTool(1, none, std::to_string(root.uid), root.config).exitCode, slbsudoers::kExitUsage);
        // slb-sudoers-find (findOnly): every request that changes something is a usage error,
        // before the user is even looked at
        Root findOnly;
        findOnly.config.findOnly = true;
        findOnly.config.mainHelperPath = kMainHelper;
        findOnly.tree.mkdir(u"etc/sudoers.d"_s, 0750);
        findOnly.write(u"etc/sudoers.d/alex-nopasswd"_s, "#" + QByteArray::number(findOnly.uid) + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
        for (const char *word : {"install-helper", "remove-helper", "install-account", "remove-account", "mode-approved", "mode-any",
                                 "install-stop-rule", "remove-stop-rule"}) {
            o = findOnly.run(word);
            QCOMPARE(o.exitCode, slbsudoers::kExitUsage);
            QVERIFY(QString::fromStdString(o.message).contains(u"only takes find-outside-rules"_s));
            o = findOnly.run(word, std::nullopt);
            QCOMPARE(o.exitCode, slbsudoers::kExitUsage);
        }
        for (const char *covers : {"remove-outside-account-rule", "remove-outside-main-helper-rule", "remove-outside-helper-rule"}) {
            QCOMPARE(findOnly.runArgs({covers, "alex-nopasswd"}).exitCode, slbsudoers::kExitUsage);
        }
        QVERIFY(QFileInfo::exists(findOnly.path(u"etc/sudoers.d/alex-nopasswd"_s)));
        QVERIFY(!QFileInfo::exists(findOnly.path(u"var/lib/superlaunchbox"_s)));
        o = findOnly.run("find-outside-rules");
        QVERIFY2(o.exitCode == slbsudoers::kExitOk, o.message.c_str());
        QVERIFY(QString::fromStdString(o.stdoutPayload).contains(u"alex-nopasswd"_s));
        // nothing was written, visudo never ran
        QVERIFY(!QFileInfo::exists(root.path(u"etc/sudoers.d"_s)));
        QVERIFY(!QFileInfo::exists(root.path(u"var/lib/superlaunchbox"_s)));
        QVERIFY(!QFileInfo::exists(root.path(u"visudo.log"_s)));
    }

    void installAndRemove()
    {
        Root root;
        auto o = root.run("install-helper");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        QCOMPARE(readFile(root.ruleFile(Kind::Helper)), QByteArray::fromStdString(slbsudoers::ruleFileText(Kind::Helper, root.uid, kHelper)));
        QCOMPARE(modeOf(root.ruleFile(Kind::Helper)), 0440);
        QCOMPARE(modeOf(root.path(u"etc/sudoers.d"_s)), 0750);
        QCOMPARE(modeOf(root.statusFile(Kind::Helper)), 0644);
        QCOMPARE(modeOf(root.path(u"var/lib/superlaunchbox"_s)), 0755);
        const QJsonObject status = QJsonDocument::fromJson(readFile(root.statusFile(Kind::Helper))).object();
        QCOMPARE(status.value(u"kind"_s).toString(), u"helper"_s);
        QCOMPARE(status.value(u"uid"_s).toDouble(), double(root.uid));
        // the real path, not the scratch root
        QCOMPARE(status.value(u"file"_s).toString(), u"/etc/sudoers.d/"_s + QString::fromStdString(slbsudoers::ruleFileName(Kind::Helper, root.uid)));
        QCOMPARE(status.value(u"installed"_s).toDouble(), 1700000000.0);
        // visudo checked the file under a name sudo skips, before it got its final name
        const QList<QByteArray> calls = readFile(root.path(u"visudo.log"_s)).trimmed().split('\n');
        QCOMPARE(calls.size(), 1);
        QVERIFY2(calls.at(0).startsWith("-c -f " + QFile::encodeName(root.path(u"etc/sudoers.d/.slb-90-superlaunchbox-helper-"_s))), calls.at(0).constData());
        QCOMPARE(root.rulesDirEntries(), QStringList{QString::fromStdString(slbsudoers::ruleFileName(Kind::Helper, root.uid))});

        // again: our own file is replaced, not refused
        o = root.run("install-helper");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        o = root.run("install-account");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        QVERIFY(readFile(root.ruleFile(Kind::Account)).endsWith("#" + QByteArray::number(root.uid) + " ALL=(ALL:ALL) NOPASSWD: ALL\n"));
        QVERIFY(QFileInfo::exists(root.statusFile(Kind::Account)));

        // remove one kind: the other one stays
        o = root.run("remove-helper");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        QVERIFY(!QFileInfo::exists(root.ruleFile(Kind::Helper)));
        QVERIFY(!QFileInfo::exists(root.statusFile(Kind::Helper)));
        QVERIFY(QFileInfo::exists(root.ruleFile(Kind::Account)));
        QVERIFY(QFileInfo::exists(root.statusFile(Kind::Account)));
        // removing what is not there is fine
        o = root.run("remove-helper");
        QCOMPARE(o.exitCode, 0);
        o = root.run("remove-account");
        QCOMPARE(o.exitCode, 0);
        QVERIFY(root.rulesDirEntries().isEmpty());
        QVERIFY(!QFileInfo::exists(root.path(u"var/lib/superlaunchbox"_s))); // removed once empty
    }

    void foreignFile()
    {
        Root root;
        root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
        const QByteArray mine = "alice ALL=(ALL) NOPASSWD: ALL\n";
        root.tree.write(u"etc/sudoers.d/"_s + QString::fromStdString(slbsudoers::ruleFileName(Kind::Account, root.uid)), mine, 0440);
        auto o = root.run("install-account");
        QCOMPARE(o.exitCode, slbsudoers::kExitForeign);
        QCOMPARE(readFile(root.ruleFile(Kind::Account)), mine);
        QVERIFY(!QFileInfo::exists(root.statusFile(Kind::Account)));
        o = root.run("remove-account");
        QCOMPARE(o.exitCode, slbsudoers::kExitForeign);
        QCOMPARE(readFile(root.ruleFile(Kind::Account)), mine);
        // a marker of the other kind or another uid is not ours either
        root.tree.write(u"etc/sudoers.d/"_s + QString::fromStdString(slbsudoers::ruleFileName(Kind::Helper, root.uid)),
                        QByteArray::fromStdString(slbsudoers::ruleFileText(Kind::Helper, root.uid + 1, kHelper)), 0440);
        QCOMPARE(root.run("remove-helper").exitCode, slbsudoers::kExitForeign);
        // a symlink of that name is never followed
        QFile::remove(root.ruleFile(Kind::Helper));
        root.tree.symlink(u"etc/sudoers.d/"_s + QString::fromStdString(slbsudoers::ruleFileName(Kind::Helper, root.uid)), root.path(u"etc/sudoers"_s));
        QCOMPARE(root.run("install-helper").exitCode, slbsudoers::kExitForeign);
        QCOMPARE(root.run("remove-helper").exitCode, slbsudoers::kExitForeign);
        QVERIFY(QFileInfo::exists(root.path(u"etc/sudoers"_s)));
    }

    void visudoRejects()
    {
        Root root;
        root.tree.write(u"visudo.mode"_s, "fail");
        const auto o = root.run("install-helper");
        QCOMPARE(o.exitCode, slbsudoers::kExitInvalid);
        QVERIFY2(QString::fromStdString(o.message).contains(u"syntax error"_s), o.message.c_str()); // visudo's own words
        QVERIFY(root.rulesDirEntries().isEmpty()); // neither the rule nor the temporary file
        QVERIFY(!QFileInfo::exists(root.statusFile(Kind::Helper)));
    }

    void visudoMissing()
    {
        Root root;
        QFile::remove(root.path(u"usr/sbin/visudo"_s));
        const auto o = root.run("install-account");
        QCOMPARE(o.exitCode, slbsudoers::kExitNoVisudo);
        QVERIFY(!QFileInfo::exists(root.ruleFile(Kind::Account)));
        // a later candidate is used (Arch keeps it in /usr/bin, sudo-rs names it visudo-rs)
        Root other;
        QFile::rename(other.path(u"usr/sbin/visudo"_s), other.path(u"usr/sbin/visudo-rs"_s));
        QCOMPARE(other.run("install-account").exitCode, 0);
        // a non-executable file does not count
        Root third;
        QFile::setPermissions(third.path(u"usr/sbin/visudo"_s), QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        QCOMPARE(third.run("install-account").exitCode, slbsudoers::kExitNoVisudo);
    }

    void mainFile()
    {
        // no main file at all: sudo is not installed
        Root none(QByteArray{});
        QCOMPARE(none.run("install-helper").exitCode, slbsudoers::kExitNoSudoers);
        // Arch-style commented-out include: refused, and /etc/sudoers is never edited
        const QByteArray commented = "root ALL=(ALL:ALL) ALL\n## Read drop-in files from /etc/sudoers.d\n#@includedir /etc/sudoers.d\n";
        Root arch(commented);
        const auto o = arch.run("install-helper");
        QCOMPARE(o.exitCode, slbsudoers::kExitNoIncludeDir);
        QCOMPARE(readFile(arch.path(u"etc/sudoers"_s)), commented);
        QVERIFY(!QFileInfo::exists(arch.path(u"etc/sudoers.d"_s)));
        QVERIFY(!QFileInfo::exists(arch.path(u"visudo.log"_s)));
        // openSUSE: no /etc/sudoers, the vendor file in /usr/etc includes /etc/sudoers.d
        Root suse(QByteArray{});
        suse.tree.write(u"usr/etc/sudoers"_s, "@includedir /usr/etc/sudoers.d\n@includedir /etc/sudoers.d\n", 0440);
        QCOMPARE(suse.run("install-helper").exitCode, 0);
        // removing needs neither the include nor visudo
        QFile::remove(suse.path(u"usr/etc/sudoers"_s));
        QFile::remove(suse.path(u"usr/sbin/visudo"_s));
        QCOMPARE(suse.run("remove-helper").exitCode, 0);
        QVERIFY(!QFileInfo::exists(suse.ruleFile(Kind::Helper)));
    }

    void unsafeDirectory()
    {
        Root root;
        root.tree.mkdir(u"etc/sudoers.d"_s, 0770); // writable by the group
        QCOMPARE(root.run("install-helper").exitCode, slbsudoers::kExitFailed);
        QVERIFY(root.rulesDirEntries().isEmpty());
        Root link;
        link.tree.mkdir(u"elsewhere"_s, 0750);
        link.tree.symlink(u"etc/sudoers.d"_s, link.path(u"elsewhere"_s)); // not a real directory
        QCOMPARE(link.run("install-helper").exitCode, slbsudoers::kExitFailed);
        QVERIFY(QDir(link.path(u"elsewhere"_s)).isEmpty());
    }

    void helperMustBeProtected()
    {
        const QString helper = QString::fromLatin1(kHelper).mid(1);
        // missing
        Root missing;
        QFile::remove(missing.path(helper));
        auto o = missing.run("install-helper");
        QCOMPARE(o.exitCode, slbsudoers::kExitUnsafeHelper);
        QVERIFY(!QFileInfo::exists(missing.path(u"etc/sudoers.d"_s)));
        QVERIFY(!QFileInfo::exists(missing.path(u"visudo.log"_s)));
        QCOMPARE(missing.run("install-account").exitCode, 0); // the account rule does not name it
        // writable by others
        Root writable;
        QVERIFY(::chmod(QFile::encodeName(writable.path(helper)).constData(), 0757) == 0);
        o = writable.run("install-helper");
        QCOMPARE(o.exitCode, slbsudoers::kExitUnsafeHelper);
        QVERIFY2(QString::fromStdString(o.message).contains(u"not protected"_s), o.message.c_str());
        QVERIFY(writable.rulesDirEntries().isEmpty());
        // a parent directory others may change (a prefix below a shared folder)
        Root parent;
        QVERIFY(::chmod(QFile::encodeName(parent.path(u"usr/local/libexec"_s)).constData(), 0777) == 0);
        QCOMPARE(parent.run("install-helper").exitCode, slbsudoers::kExitUnsafeHelper);
        QVERIFY(!QFileInfo::exists(parent.statusFile(Kind::Helper)));
        // not executable, or not a regular file
        Root plain;
        QVERIFY(::chmod(QFile::encodeName(plain.path(helper)).constData(), 0644) == 0);
        QCOMPARE(plain.run("install-helper").exitCode, slbsudoers::kExitUnsafeHelper);
        Root dir;
        QFile::remove(dir.path(helper));
        dir.tree.mkdir(helper, 0755);
        QCOMPARE(dir.run("install-helper").exitCode, slbsudoers::kExitUnsafeHelper);
        // a soft link to the helper itself (packaging that links duplicate files) or a
        // second name of its file would let the rule start the helper itself
        const QString mainHelper = QString::fromLatin1(kMainHelper).mid(1);
        Root soft;
        soft.tree.write(mainHelper, "#!/bin/sh\nexit 0\n", 0755);
        soft.config.mainHelperPath = kMainHelper;
        QVERIFY(QFile::remove(soft.path(helper)));
        QVERIFY(::symlink("slb-root-helper", QFile::encodeName(soft.path(helper)).constData()) == 0);
        o = soft.run("install-helper");
        QCOMPARE(o.exitCode, slbsudoers::kExitUnsafeHelper);
        QVERIFY2(QString::fromStdString(o.message).contains(u"is a link"_s), o.message.c_str());
        QVERIFY(soft.rulesDirEntries().isEmpty());
        Root hard;
        hard.tree.write(mainHelper, "#!/bin/sh\nexit 0\n", 0755);
        hard.config.mainHelperPath = kMainHelper;
        QVERIFY(QFile::remove(hard.path(helper)));
        QVERIFY(::link(QFile::encodeName(hard.path(mainHelper)).constData(), QFile::encodeName(hard.path(helper)).constData()) == 0);
        o = hard.run("install-helper");
        QCOMPARE(o.exitCode, slbsudoers::kExitUnsafeHelper);
        QVERIFY2(QString::fromStdString(o.message).contains(u"same file"_s), o.message.c_str());
        QVERIFY(hard.rulesDirEntries().isEmpty());
        // a copy of its own (what the installation makes) is fine
        Root copy;
        copy.tree.write(mainHelper, "#!/bin/sh\nexit 0\n", 0755);
        copy.config.mainHelperPath = kMainHelper;
        QCOMPARE(copy.run("install-helper").exitCode, 0);
        // removing never needs the helper
        Root gone;
        QCOMPARE(gone.run("install-helper").exitCode, 0);
        QFile::remove(gone.path(helper));
        QCOMPARE(gone.run("remove-helper").exitCode, 0);
        QVERIFY(!QFileInfo::exists(gone.ruleFile(Kind::Helper)));
    }

    void helperPathMustBePlain()
    {
        Root root;
        root.config.helperPath = "/opt/my apps/slb-root-helper";
        QCOMPARE(root.run("install-helper").exitCode, slbsudoers::kExitFailed);
        QCOMPARE(root.run("install-account").exitCode, 0); // the account rule does not name it
    }

    // ---- the mode and the approvals ----

    void modeFile()
    {
        Root root;
        const QString state = root.path(u"var/lib/superlaunchbox"_s);
        const std::string dir = state.toStdString();
        const QString rel = u"var/lib/superlaunchbox/sudo-mode-"_s + QString::number(root.uid);
        const QString file = root.path(rel);
        QCOMPARE(QString::fromStdString(slbsudoers::modeFileName(1000)), u"sudo-mode-1000"_s);
        // nothing chosen: only approved programs
        QCOMPARE(slbsudoers::readMode(dir, root.uid, root.uid), slbsudoers::SudoMode::Approved);
        auto o = root.run("mode-any");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        QCOMPARE(readFile(file), QByteArray("any\n"));
        QCOMPARE(modeOf(file), 0644);
        QCOMPARE(modeOf(state), 0755);
        QCOMPARE(slbsudoers::readMode(dir, root.uid, root.uid), slbsudoers::SudoMode::Any);
        // a mode change needs neither sudo's files nor visudo nor the rule
        QVERIFY(!QFileInfo::exists(root.path(u"visudo.log"_s)));
        QVERIFY(!QFileInfo::exists(root.ruleFile(Kind::Helper)));
        // fail safe: another user's file name, another owner, writable by others, a link, unknown text
        QCOMPARE(slbsudoers::readMode(dir, root.uid + 1, root.uid), slbsudoers::SudoMode::Approved);
        QCOMPARE(slbsudoers::readMode(dir, root.uid, root.uid + 1), slbsudoers::SudoMode::Approved);
        QVERIFY(::chmod(QFile::encodeName(file).constData(), 0666) == 0);
        QCOMPARE(slbsudoers::readMode(dir, root.uid, root.uid), slbsudoers::SudoMode::Approved);
        QVERIFY(::chmod(QFile::encodeName(file).constData(), 0644) == 0);
        QVERIFY(::chmod(QFile::encodeName(state).constData(), 0777) == 0);
        QCOMPARE(slbsudoers::readMode(dir, root.uid, root.uid), slbsudoers::SudoMode::Approved);
        QVERIFY(::chmod(QFile::encodeName(state).constData(), 0755) == 0);
        root.tree.write(u"elsewhere"_s, "any\n", 0644);
        QFile::remove(file);
        root.tree.symlink(rel, root.path(u"elsewhere"_s));
        QCOMPARE(slbsudoers::readMode(dir, root.uid, root.uid), slbsudoers::SudoMode::Approved);
        QFile::remove(file);
        for (const QByteArray &text : {QByteArray("ANY\n"), QByteArray("any\n\n"), QByteArray(" any"), QByteArray("approved\n"), QByteArray("")}) {
            root.tree.write(rel, text, 0644);
            QCOMPARE(slbsudoers::readMode(dir, root.uid, root.uid), slbsudoers::SudoMode::Approved);
        }
        QCOMPARE(slbsudoers::parseMode("any"), slbsudoers::SudoMode::Any);
        // back to approved programs
        o = root.run("mode-approved");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        QCOMPARE(readFile(file), QByteArray("approved\n"));
        // only through pkexec, for a real user
        QCOMPARE(root.run("mode-any", std::nullopt).exitCode, slbsudoers::kExitInvoker);
        QCOMPARE(root.run("mode-any", std::string("0")).exitCode, slbsudoers::kExitInvoker);
        QCOMPARE(readFile(file), QByteArray("approved\n"));
    }

    void removeTakesModeAndApprovals()
    {
        Root root;
        QCOMPARE(root.run("install-helper").exitCode, 0);
        QCOMPARE(root.run("install-account").exitCode, 0);
        QCOMPARE(root.run("mode-any").exitCode, 0);
        const QString approvals = u"var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::approvalsFileName(root.uid));
        const QString mode = u"var/lib/superlaunchbox/sudo-mode-"_s + QString::number(root.uid);
        root.tree.write(approvals, "superlaunchbox-sudo-approved 1\n", 0640);
        const QString lock = u"var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::lockFileName(root.uid));
        root.tree.write(lock, "", 0600);
        // the account rule goes alone
        QCOMPARE(root.run("remove-account").exitCode, 0);
        QVERIFY(QFileInfo::exists(root.path(approvals)));
        QVERIFY(QFileInfo::exists(root.path(mode)));
        // the helper rule takes the choice and the approved programs along; a new set-up starts afresh
        QCOMPARE(root.run("remove-helper").exitCode, 0);
        QVERIFY(!QFileInfo::exists(root.path(approvals)));
        QVERIFY(!QFileInfo::exists(root.path(mode)));
        QVERIFY(!QFileInfo::exists(root.path(lock))); // the helper's lock goes too, so the directory can
        QVERIFY(!QFileInfo::exists(root.path(u"var/lib/superlaunchbox"_s)));
    }

    void approvalsLock()
    {
        // one change of the list at a time; a lock file removed while someone waited
        // for it is locked again (remove-helper removes it while holding it); the wait is bounded;
        // a missing lock file is not made when not asked to
        QTemporaryDir tmp;
        const std::string dir = tmp.path().toStdString();
        const unsigned uid = unsigned(::getuid());
        const std::string lockPath = dir + "/" + slbsudoers::lockFileName(uid);
        {
            const slbsudoers::ApprovalsLock none(dir, uid, false, 100, false);
            QVERIFY(!none.ok());
            QCOMPARE(none.error(), ENOENT);
            QVERIFY(!QFileInfo::exists(QString::fromStdString(lockPath)));
        }
        auto holder = [&](int holdMs, bool removeLockFile) {
            int fds[2];
            if (::pipe(fds) != 0) {
                return pid_t(-1);
            }
            const pid_t pid = ::fork();
            if (pid == 0) {
                ::close(fds[0]);
                {
                    const slbsudoers::ApprovalsLock lock(dir, uid, false, 1000);
                    (void)!::write(fds[1], lock.ok() ? "y" : "n", 1);
                    ::usleep(static_cast<useconds_t>(holdMs) * 1000);
                    if (removeLockFile) {
                        ::unlink(lockPath.c_str());
                    }
                }
                ::_exit(0);
            }
            ::close(fds[1]);
            char c = 0;
            const bool locked = ::read(fds[0], &c, 1) == 1 && c == 'y';
            ::close(fds[0]);
            return locked ? pid : pid_t(-1);
        };
        auto reap = [](pid_t pid) {
            int status = 0;
            return ::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        };
        // held elsewhere: waits, then times out
        pid_t pid = holder(1500, false);
        QVERIFY(pid > 0);
        QElapsedTimer t;
        t.start();
        {
            const slbsudoers::ApprovalsLock busy(dir, uid, false, 300);
            QVERIFY(!busy.ok());
            QCOMPARE(busy.error(), ETIMEDOUT);
            QVERIFY(t.elapsed() >= 250 && t.elapsed() < 1400);
        }
        QVERIFY(reap(pid));
        // the holder removes the lock file before it lets go: the waiter locks the new one
        pid = holder(400, true);
        QVERIFY(pid > 0);
        {
            const slbsudoers::ApprovalsLock waited(dir, uid, false, 5000);
            QVERIFY(waited.ok());
            QVERIFY(QFileInfo::exists(QString::fromStdString(lockPath)));
            // nobody else gets it now, whatever file they open
            const pid_t other = ::fork();
            if (other == 0) {
                const slbsudoers::ApprovalsLock second(dir, uid, false, 200);
                ::_exit(second.ok() ? 1 : 0);
            }
            QVERIFY(reap(other));
        }
        QVERIFY(reap(pid));
        // a lock file that others could open is replaced
        QCOMPARE(::chmod(lockPath.c_str(), 0644), 0);
        {
            const slbsudoers::ApprovalsLock fresh(dir, uid, false, 1000);
            QVERIFY(fresh.ok());
            struct stat st{};
            QCOMPARE(::stat(lockPath.c_str(), &st), 0);
            QCOMPARE(int(st.st_mode & 07777), 0600);
        }
    }

    void approvalsLockHolderCannotBeStopped()
    {
        // sudo passes on what its caller sends, ^Z included: while the lock is held, SIGTSTP is
        // ignored and the other catchable signals wait until it is released
        QTemporaryDir tmp;
        const std::string dir = tmp.path().toStdString();
        const std::string marker = dir + "/held-on";
        const pid_t pid = ::fork();
        if (pid == 0) {
            ::signal(SIGTERM, SIG_DFL); // not the test framework's handler
            {
                const slbsudoers::ApprovalsLock lock(dir, unsigned(::getuid()), false, 1000);
                if (!lock.ok()) {
                    ::_exit(3);
                }
                ::raise(SIGTSTP);
                ::raise(SIGTERM);
                const int fd = ::open(marker.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
                ::close(fd);
            }
            ::_exit(0); // never reached: the SIGTERM that waited ends it on release
        }
        int status = 0;
        QCOMPARE(::waitpid(pid, &status, WUNTRACED), pid);
        QVERIFY2(!WIFSTOPPED(status), "stopped while holding the lock");
        QVERIFY(WIFSIGNALED(status));
        QCOMPARE(WTERMSIG(status), SIGTERM);
        QVERIFY(QFileInfo::exists(QString::fromStdString(marker)));
        // the dispositions and the mask are back as they were in this process
        struct sigaction now{};
        ::sigaction(SIGTSTP, nullptr, &now);
        const auto handlerBefore = now.sa_handler;
        sigset_t maskBefore;
        ::pthread_sigmask(SIG_SETMASK, nullptr, &maskBefore);
        {
            const slbsudoers::ApprovalsLock lock(dir, unsigned(::getuid()), false, 1000);
            QVERIFY(lock.ok());
        }
        ::sigaction(SIGTSTP, nullptr, &now);
        QVERIFY(now.sa_handler == handlerBefore);
        sigset_t maskAfter;
        ::pthread_sigmask(SIG_SETMASK, nullptr, &maskAfter);
        QCOMPARE(sigismember(&maskAfter, SIGTERM), sigismember(&maskBefore, SIGTERM));
    }

    void removeWaitsForTheLock()
    {
        // a helper that read the list before remove-helper removed it could write it back (the
        // approvals would return once the rule is set up again), so remove-helper takes the lock
        Root root;
        QCOMPARE(root.run("install-helper").exitCode, 0);
        const QString approvals = u"var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::approvalsFileName(root.uid));
        const QString lock = u"var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::lockFileName(root.uid));
        root.tree.write(approvals, "superlaunchbox-sudo-approved 1\n", 0640);
        root.tree.write(lock, "", 0600);
        const std::string stateDir = root.path(u"var/lib/superlaunchbox"_s).toStdString();
        const std::string listPath = root.path(approvals).toStdString();
        int fds[2];
        QCOMPARE(::pipe(fds), 0);
        const pid_t pid = ::fork();
        if (pid == 0) {
            // a helper in the middle of --unapprove: it read the list, and writes it back later
            ::close(fds[0]);
            const slbsudoers::ApprovalsLock held(stateDir, root.uid, false, 1000);
            (void)!::write(fds[1], held.ok() ? "y" : "n", 1);
            ::usleep(500 * 1000);
            const int fd = ::open(listPath.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0640);
            (void)!::write(fd, "superlaunchbox-sudo-approved 1\n", 31);
            ::close(fd);
            ::_exit(0);
        }
        ::close(fds[1]);
        char c = 0;
        QCOMPARE(::read(fds[0], &c, 1), ssize_t(1));
        ::close(fds[0]);
        QCOMPARE(c, 'y');
        QElapsedTimer t;
        t.start();
        QCOMPARE(root.run("remove-helper").exitCode, 0);
        QVERIFY(t.elapsed() >= 300); // it waited for the holder
        int status = 0;
        QCOMPARE(::waitpid(pid, &status, 0), pid);
        QVERIFY(!QFileInfo::exists(root.path(approvals)));
        QVERIFY(!QFileInfo::exists(root.path(lock)));
    }

    void approvalsFormat()
    {
        slbsudoers::Approval a;
        a.id = "0123456789abcdef";
        a.approvedSec = 1700000000;
        a.key = "/home/alice/bin/odd name,=x";
        a.name = "Backup ünï \"quoted\"";
        a.argv = {"/bin/sh", "/usr/local/libexec/superlaunchbox/adopted/alice/backup.sh-x", "", "a b", "--x=1,2"};
        a.itemArgIndex = 1;
        a.program = "/usr/bin/bash";
        a.file = "/usr/local/libexec/superlaunchbox/adopted/alice/backup.sh-x";
        a.sha256 = std::string(64, 'c');
        a.runners = {"/usr/bin/bash"};
        a.cwd = "/home/alice";
        a.env = {"LANG=de_DE.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "X=a b,c"};
        a.gui = true;
        a.terminal = true;
        a.limits = {"nice=5", "memorymax=1048576"};
        slbsudoers::Approval b = a;
        b.id = "fedcba9876543210";
        b.argv = {"/usr/bin/fwupdmgr"};
        b.itemArgIndex = 0;
        b.runners.clear();
        b.env.clear();
        b.limits.clear();
        b.gui = b.terminal = false;
        b.dangerousEnv = true;
        const std::string text = slbsudoers::approvalsText({a, b});
        QVERIFY(text.rfind("superlaunchbox-sudo-approved 1\n", 0) == 0);
        const auto back = slbsudoers::parseApprovals(text);
        QVERIFY(back);
        QCOMPARE(back->size(), std::size_t(2));
        for (std::size_t i = 0; i < 2; ++i) {
            const slbsudoers::Approval &x = back->at(i);
            const slbsudoers::Approval &y = i == 0 ? a : b;
            QCOMPARE(x.id, y.id);
            QCOMPARE(x.approvedSec, y.approvedSec);
            QCOMPARE(x.key, y.key);
            QCOMPARE(x.name, y.name);
            QVERIFY(x.argv == y.argv);
            QCOMPARE(x.itemArgIndex, y.itemArgIndex);
            QVERIFY(x.runners == y.runners);
            QVERIFY(x.env == y.env);
            QVERIFY(x.limits == y.limits);
            QCOMPARE(x.gui, y.gui);
            QCOMPARE(x.dangerousEnv, y.dangerousEnv);
            QCOMPARE(x.terminal, y.terminal);
            QVERIFY(slbsudoers::approvalDifferences(x, y).empty());
        }
        QVERIFY(slbsudoers::parseApprovals("superlaunchbox-sudo-approved 1\n"));
        QVERIFY(slbsudoers::parseApprovals("superlaunchbox-sudo-approved 1\n")->empty());
        // strict: anything unexpected counts as nothing approved
        const std::size_t first = text.find('\n') + 1;
        const std::string entry = text.substr(first, text.find('\n', first) - first);
        const std::string head = "superlaunchbox-sudo-approved 1\n";
        auto replaced = [&entry](const std::string &from, const std::string &to) {
            std::string e = entry;
            const auto at = e.find(from);
            return at == std::string::npos ? std::string("missing ") + from : e.replace(at, from.size(), to);
        };
        const std::vector<std::string> bad = {
            "",
            "superlaunchbox-sudo-approved 2\n" + entry + "\n",
            entry + "\n",
            head + entry + " extra=1\n",
            head + entry + " \n",
            head + replaced(" gui=1", "") + "\n",
            head + replaced("id=0123456789abcdef", "id=0123456789ABCDEF") + "\n",
            head + replaced("id=0123456789abcdef", "id=0123") + "\n",
            head + replaced("gui=1", "gui=2") + "\n",
            head + replaced("argidx=1", "argidx=5") + "\n",
            head + replaced("argidx=1", "argidx=01") + "\n",
            head + replaced("sha256=" + std::string(64, 'c'), "sha256=xyz") + "\n",
            head + replaced("cwd=", "cwd=!!") + "\n",
            head + replaced("tty=1", "tty=1 tty=1") + "\n",
            head + entry + "\n" + entry + "\n", // the same id twice
            head + "entr " + entry.substr(6) + "\n",
        };
        for (const std::string &t : bad) {
            QVERIFY2(!slbsudoers::parseApprovals(t), t.c_str());
        }
    }

    void approvalDifferences()
    {
        slbsudoers::Approval a;
        a.argv = {"/bin/sh", "/opt/x.sh", "--all"};
        a.itemArgIndex = 1;
        a.program = "/usr/bin/bash";
        a.file = "/opt/x.sh";
        a.sha256 = std::string(64, 'a');
        a.runners = {"/usr/bin/bash"};
        a.cwd = "/root";
        a.env = {"A=1"};
        a.limits = {"nice=5"};
        auto diff = [&a](const std::function<void(slbsudoers::Approval &)> &change) {
            slbsudoers::Approval b = a;
            change(b);
            const auto d = slbsudoers::approvalDifferences(a, b);
            return QString::fromStdString(std::accumulate(d.begin(), d.end(), std::string(), [](const std::string &x, const std::string &y) {
                return x.empty() ? y : x + "," + y;
            }));
        };
        QCOMPARE(diff([](slbsudoers::Approval &b) {
                     b.id = "x";
                     b.key = "k";
                     b.name = "n";
                     b.approvedSec = 5;
                 }),
                 QString());
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.program = "/usr/bin/dash"; }), u"program"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.file = "/opt/y.sh"; }), u"file"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.sha256 = std::string(64, 'b'); }), u"content"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.runners = {"/usr/bin/python3"}; }), u"interpreter"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.argv.push_back("--force"); }), u"arguments"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.itemArgIndex = 2; }), u"arguments"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.cwd = "/tmp"; }), u"folder"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.env = {"A=2"}; }), u"environment"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.dangerousEnv = true; }), u"environment"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.gui = true; }), u"window"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.terminal = true; }), u"terminal"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) { b.limits = {"nice=6"}; }), u"limits"_s);
        QCOMPARE(diff([](slbsudoers::Approval &b) {
                     b.sha256 = std::string(64, 'b');
                     b.argv = {"/bin/sh", "/opt/x.sh"};
                 }),
                 u"content,arguments"_s);
    }

    void matchApprovals()
    {
        // the one decision the helper makes at a passwordless start and the widget
        // predicts before it starts anything
        slbsudoers::Approval a;
        a.id = "0123456789abcdef";
        a.argv = {"/bin/sh", "/opt/x.sh"};
        a.itemArgIndex = 1;
        a.program = "/usr/bin/bash";
        a.file = "/opt/x.sh";
        a.sha256 = std::string(64, 'a');
        a.cwd = "/";
        a.env = {"A=1", "B=2"};
        slbsudoers::Approval other = a;
        other.id = "fedcba9876543210";
        other.argv = {"/usr/bin/true"};
        other.itemArgIndex = 0;
        other.program = other.file = "/usr/bin/true";
        const std::vector<slbsudoers::Approval> list{other, a};
        slbsudoers::Approval now = a;
        now.id.clear();
        auto verdict = [&list](const slbsudoers::Approval &n, bool sound) {
            const auto v = slbsudoers::matchApprovals(list, n, n.argv[static_cast<std::size_t>(n.itemArgIndex)], sound);
            QStringList out{v.allowed ? u"allowed"_s : QString::fromStdString(v.code)};
            for (const std::string &x : v.args) {
                out << QString::fromStdString(x);
            }
            return out.join(u'|');
        };
        QCOMPARE(verdict(now, true), u"allowed"_s);
        QCOMPARE(verdict(now, false), u"S45|/opt/x.sh|protection"_s);
        slbsudoers::Approval changed = now;
        changed.env = {"A=1", "B=3", "C=4"};
        changed.dangerousEnv = true;
        changed.argv.push_back("--x");
        QCOMPARE(verdict(changed, true), u"S45|/opt/x.sh|arguments,environment|*,B,C"_s);
        // a file that was not read: its content is unknown, not changed
        changed = now;
        changed.sha256.clear();
        QCOMPARE(verdict(changed, false), u"S45|/opt/x.sh|protection"_s);
        // the file is gone: the item argument names the approval
        changed = now;
        changed.file.clear();
        changed.sha256.clear();
        QCOMPARE(verdict(changed, false), u"S45|/opt/x.sh|file,protection"_s);
        // another item file
        changed = now;
        changed.argv = {"/bin/sh", "/opt/y.sh"};
        changed.file = "/opt/y.sh";
        QCOMPARE(verdict(changed, true), u"S44|/opt/y.sh"_s);
        QCOMPARE(QString::fromStdString(slbsudoers::matchApprovals({}, now, "/opt/x.sh", true).code), u"S44"_s);
        // the environment an approval compares: the activation names never count, sorted
        QCOMPARE(slbsudoers::approvalEnv({"Z=1", "XDG_ACTIVATION_TOKEN=a", "DESKTOP_STARTUP_ID=b", "A=2"}, false),
                 slbsudoers::approvalEnv({"A=2", "Z=1"}, false));
        QCOMPARE(slbsudoers::envDifferences({"A=1", "B=2"}, {"B=3", "C=1"}), (std::vector<std::string>{"A", "B", "C"}));
    }

    void approvalsReader()
    {
        Root root;
        root.tree.mkdir(u"var/lib/superlaunchbox"_s, 0755);
        const std::string dir = root.path(u"var/lib/superlaunchbox"_s).toStdString();
        const QString rel = u"var/lib/superlaunchbox/"_s + QString::fromStdString(slbsudoers::approvalsFileName(root.uid));
        QVERIFY(slbsudoers::readApprovals(dir, root.uid, root.uid).empty()); // missing
        slbsudoers::Approval a;
        a.id = "0123456789abcdef";
        a.argv = {"/usr/bin/x"};
        a.program = a.file = "/usr/bin/x";
        a.sha256 = std::string(64, 'a');
        a.cwd = "/";
        root.tree.write(rel, QByteArray::fromStdString(slbsudoers::approvalsText({a})), 0644);
        QCOMPARE(slbsudoers::readApprovals(dir, root.uid, root.uid).size(), std::size_t(1));
        // only a protected file of the expected owner counts
        QVERIFY(slbsudoers::readApprovals(dir, root.uid, root.uid + 1).empty());
        QVERIFY(::chmod(QFile::encodeName(root.path(rel)).constData(), 0664) == 0);
        QVERIFY(slbsudoers::readApprovals(dir, root.uid, root.uid).empty());
        QVERIFY(::chmod(QFile::encodeName(root.path(rel)).constData(), 0644) == 0);
        root.tree.write(rel, "superlaunchbox-sudo-approved 1\nentry nonsense\n", 0644);
        QVERIFY(slbsudoers::readApprovals(dir, root.uid, root.uid).empty());
        bool missing = false;
        QVERIFY(!slbsudoers::readProtectedFile(dir, "nope", root.uid, 100, &missing));
        QVERIFY(missing);
        root.tree.write(u"var/lib/superlaunchbox/big"_s, QByteArray(200, 'x'), 0644);
        QVERIFY(!slbsudoers::readProtectedFile(dir, "big", root.uid, 100, &missing));
        QVERIFY(!missing);
    }

    // ---- rules made outside Super Launchbox ----

    void recognition_data()
    {
        QTest::addColumn<QByteArray>("text");
        QTest::addColumn<QString>("user");
        QTest::addColumn<QString>("expected"); // "" = not recognised
        const QByteArray main = kMainHelper;
        const QByteArray helper = kHelper;
        // accepted
        QTest::newRow("name") << QByteArray("alex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << u"all"_s;
        QTest::newRow("uid, no final newline") << QByteArray("#1000 ALL=(ALL:ALL) NOPASSWD: ALL") << u"alex"_s << u"all"_s;
        QTest::newRow("blanks") << QByteArray(" alex\tALL = ( ALL : ALL ) NOPASSWD : ALL \t\n") << u"alex"_s << u"all"_s;
        QTest::newRow("crlf") << QByteArray("# made by hand\r\nalex ALL=(ALL) NOPASSWD: ALL\r\n") << u"alex"_s << u"all"_s;
        QTest::newRow("comments and blank lines")
            << QByteArray("#\n# a comment\n#\tanother\n## Allows people\n\n   \nalex ALL=(ALL) NOPASSWD: ALL\n\n# end\n") << u"alex"_s << u"all"_s;
        QTest::newRow("dotted name") << QByteArray("john.doe ALL=(ALL) NOPASSWD: ALL\n") << u"john.doe"_s << u"all"_s;
        QTest::newRow("main helper root") << QByteArray("alex ALL=(root) NOPASSWD: " + main + "\n") << u"alex"_s << u"main-helper"_s;
        QTest::newRow("main helper ALL") << QByteArray("#1000 ALL=(ALL) NOPASSWD: " + main + "\n") << u"alex"_s << u"main-helper"_s;
        QTest::newRow("main helper ALL:ALL") << QByteArray("alex ALL=(ALL : ALL) NOPASSWD: " + main) << u"alex"_s << u"main-helper"_s;
        QTest::newRow("helper root") << QByteArray("#1000 ALL=(root) NOPASSWD: " + helper + "\n") << u"alex"_s << u"helper"_s;
        QTest::newRow("helper ALL:ALL") << QByteArray("alex ALL=(ALL:ALL) NOPASSWD:" + helper + "\n") << u"alex"_s << u"helper"_s;
        // a name sudoers would need escaped is matched by uid only
        QTest::newRow("odd name by uid") << QByteArray("#1000 ALL=(ALL) NOPASSWD: ALL\n") << u"John"_s << u"all"_s;
        QTest::newRow("odd name by name") << QByteArray("John ALL=(ALL) NOPASSWD: ALL\n") << u"John"_s << QString();
        QTest::newRow("name with +") << QByteArray("a+b ALL=(ALL) NOPASSWD: ALL\n") << u"a+b"_s << QString();
        // refused
        QTest::newRow("dot is literal") << QByteArray("aXb ALL=(ALL) NOPASSWD: ALL\n") << u"a.b"_s << QString();
        QTest::newRow("empty") << QByteArray("") << u"alex"_s << QString();
        QTest::newRow("only comments") << QByteArray("# alex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("two rules") << QByteArray("alex ALL=(ALL) NOPASSWD: ALL\n#1000 ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("Defaults") << QByteArray("Defaults:alex !authenticate\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("other user") << QByteArray("bob ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("other uid") << QByteArray("#1001 ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("upper-case name") << QByteArray("ALEX ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        for (const char *alias : {"User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Cmd_Alias"}) {
            QTest::newRow(alias) << QByteArray(alias) + " X = alex\nalex ALL=(ALL) NOPASSWD: ALL\n" << u"alex"_s << QString();
        }
        QTest::newRow("#include") << QByteArray("#include /etc/sudoers.local\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("#includedir") << QByteArray("#includedir /etc/more\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("#include no blank") << QByteArray("#include/etc/x\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("@include") << QByteArray("@include /etc/x\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("#-1 next to it") << QByteArray("#-1 ALL=(ALL) NOPASSWD: ALL\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("#x") << QByteArray("#x\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("trailing comment") << QByteArray("alex ALL=(ALL) NOPASSWD: ALL # mine\n") << u"alex"_s << QString();
        QTest::newRow("continuation") << QByteArray("alex ALL=(ALL) \\\nNOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("root runas for all") << QByteArray("alex ALL=(root) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("no runas") << QByteArray("alex ALL=NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("PASSWD") << QByteArray("alex ALL=(ALL) PASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("SETENV") << QByteArray("alex ALL=(ALL) NOPASSWD: SETENV: ALL\n") << u"alex"_s << QString();
        QTest::newRow("second command") << QByteArray("alex ALL=(ALL) NOPASSWD: ALL, /bin/x\n") << u"alex"_s << QString();
        QTest::newRow("ALL users") << QByteArray("ALL ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("group") << QByteArray("%wheel ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("other host") << QByteArray("alex myhost=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("helper with arguments") << QByteArray("alex ALL=(root) NOPASSWD: " + helper + " --x\n") << u"alex"_s << QString();
        QTest::newRow("helper as other user") << QByteArray("alex ALL=(bob) NOPASSWD: " + helper + "\n") << u"alex"_s << QString();
        QTest::newRow("NUL") << QByteArray("alex ALL=(ALL) NOPASSWD: ALL\0x\n", 32) << u"alex"_s << QString();
        QTest::newRow("BOM") << QByteArray("\xEF\xBB\xBF" "alex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("NBSP") << QByteArray("alex\xC2\xA0" "ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("mid-line CR") << QByteArray("alex ALL=(ALL)\r NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("DEL") << QByteArray("alex ALL=(ALL) NOPASSWD: ALL\x7f\n") << u"alex"_s << QString();
        QTest::newRow("high byte in a comment") << QByteArray("# caf\xE9\nalex ALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
        QTest::newRow("vertical tab") << QByteArray("alex\vALL=(ALL) NOPASSWD: ALL\n") << u"alex"_s << QString();
    }
    void recognition()
    {
        QFETCH(QByteArray, text);
        QFETCH(QString, user);
        QFETCH(QString, expected);
        std::string why;
        const auto covers = slbsudoers::recogniseOutsideRule(text.toStdString(), 1000, user.toStdString(), kHelper, kMainHelper, &why);
        QCOMPARE(covers ? QString::fromLatin1(slbsudoers::coversName(*covers)) : QString(), expected);
        QCOMPARE(why.empty(), bool(covers));
    }

    void reader()
    {
        SLB::Test::TempTree tree;
        const int dir = ::open(QFile::encodeName(tree.root()).constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        QVERIFY(dir >= 0);
        struct stat st{};
        std::string error;
        tree.write(u"rule"_s, "alex ALL=(ALL) NOPASSWD: ALL\n", 0440);
        auto text = slbsudoers::readRegularFileAt(dir, "rule", 64, &st, &error);
        QVERIFY2(text, error.c_str());
        QCOMPARE(QByteArray::fromStdString(*text), QByteArray("alex ALL=(ALL) NOPASSWD: ALL\n"));
        QVERIFY(S_ISREG(st.st_mode));
        // larger than the limit
        QVERIFY(!slbsudoers::readRegularFileAt(dir, "rule", 8, &st, &error));
        // a link is not followed, a FIFO is never opened (it would block)
        tree.symlink(u"link"_s, tree.path(u"rule"_s));
        QVERIFY(!slbsudoers::readRegularFileAt(dir, "link", 64, &st, &error));
        QVERIFY(::mkfifo(QFile::encodeName(tree.path(u"fifo"_s)).constData(), 0600) == 0);
        QElapsedTimer timer;
        timer.start();
        QVERIFY(!slbsudoers::readRegularFileAt(dir, "fifo", 64, &st, &error));
        QVERIFY(timer.elapsed() < 2000);
        // replaced between the look and the open: another file now
        tree.write(u"other"_s, "bob ALL=(ALL) NOPASSWD: ALL\n", 0440);
        auto swap = [&tree](int stage) {
            if (stage == 0) {
                QFile::remove(tree.path(u"rule"_s));
                QFile::rename(tree.path(u"other"_s), tree.path(u"rule"_s));
            }
        };
        QVERIFY(!slbsudoers::readRegularFileAt(dir, "rule", 64, &st, &error, swap));
        QVERIFY2(QString::fromStdString(error).contains(u"changed"_s), error.c_str());
        // grown while it was read: more bytes than its size said, or past the limit
        auto grow = [&tree](const QByteArray &more) {
            return [&tree, more](int stage) {
                if (stage == 1) {
                    QFile f(tree.path(u"rule"_s));
                    if (f.open(QIODevice::Append)) {
                        f.write(more);
                    }
                }
            };
        };
        QFile::remove(tree.path(u"rule"_s));
        tree.write(u"rule"_s, "alex ALL=(ALL) NOPASSWD: ALL\n", 0640);
        QVERIFY(!slbsudoers::readRegularFileAt(dir, "rule", 64, &st, &error, grow("x")));
        QFile::remove(tree.path(u"rule"_s));
        tree.write(u"rule"_s, "alex ALL=(ALL) NOPASSWD: ALL\n", 0640);
        QVERIFY(!slbsudoers::readRegularFileAt(dir, "rule", 64, &st, &error, grow(QByteArray(100, 'x'))));
        ::close(dir);
    }

    void findOutsideRules()
    {
        Root root;
        const QByteArray uid = QByteArray::number(root.uid);
        root.config.mainHelperPath = kMainHelper;
        root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
        root.write(u"etc/sudoers.d/alex-nopasswd"_s, "#" + uid + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
        auto o = root.run("find-outside-rules");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        // exactly the object, nothing else; the log line has no file content
        QCOMPARE(QString::fromStdString(o.stdoutPayload),
                 uR"({"rules":[{"file":"/etc/sudoers.d/alex-nopasswd","name":"alex-nopasswd","covers":"all","removable":true,"reason":"","ours":false,)"
                 uR"("otherAccess":"no"}],"complete":true,"stopRule":false})"
                 "\n"_s);
        QCOMPARE(QString::fromStdString(o.message), u"looked for passwordless rules of uid %1: 1 found"_s.arg(root.uid));
        // nothing was written, visudo never ran
        QVERIFY(!QFileInfo::exists(root.path(u"var/lib/superlaunchbox"_s)));
        QVERIFY(!QFileInfo::exists(root.path(u"visudo.log"_s)));

        // every other shape: one entry each, with its reason
        const QByteArray rule = "#" + uid + " ALL=(ALL) NOPASSWD: ALL\n";
        root.write(u"etc/sudoers.d/b-shape"_s, "Defaults:#" + uid + " !lecture\n" + rule, 0440);
        root.write(u"etc/sudoers.d/c-writable"_s, rule, 0664);
        root.write(u"etc/sudoers.d/d-hard"_s, rule, 0440);
        QVERIFY(::link(QFile::encodeName(root.path(u"etc/sudoers.d/d-hard"_s)).constData(), QFile::encodeName(root.path(u"elsewhere-hard"_s)).constData()) == 0);
        root.write(u"etc/sudoers.d/e-main-helper"_s, "#" + uid + " ALL=(root) NOPASSWD: " + QByteArray(kMainHelper) + "\n", 0440);
        root.write(u"etc/sudoers.d/f-helper-args"_s, "#" + uid + " ALL=(root) NOPASSWD: " + QByteArray(kHelper) + " --x\n", 0440);
        root.write(u"etc/sudoers.d/g-nothing"_s, "#" + uid + " ALL=(ALL) ALL\n", 0440); // with a password: not reported
        root.write(u"etc/sudoers.d/\xC3\xA9t\xC3\xA9"_s, rule, 0440);
        // skipped: links, names sudo skips, rules of ours for another uid
        root.tree.symlink(u"etc/sudoers.d/h-link"_s, root.path(u"etc/sudoers.d/alex-nopasswd"_s));
        root.write(u"etc/sudoers.d/i.bak"_s, rule, 0440);
        root.write(u"etc/sudoers.d/j~"_s, rule, 0440);
        root.write(u"etc/sudoers.d/"_s + QString::fromStdString(slbsudoers::ruleFileName(Kind::Helper, root.uid + 1)),
                        QByteArray::fromStdString(slbsudoers::ruleFileText(Kind::Helper, root.uid + 1, kHelper)), 0440);
        // ours, for this uid, without its status file
        root.write(u"etc/sudoers.d/"_s + QString::fromStdString(slbsudoers::ruleFileName(Kind::Account, root.uid)),
                        QByteArray::fromStdString(slbsudoers::ruleFileText(Kind::Account, root.uid, kHelper)), 0440);
        o = root.run("find-outside-rules");
        QVERIFY2(o.exitCode == 0, o.message.c_str());
        QJsonObject top = QJsonDocument::fromJson(QByteArray::fromStdString(o.stdoutPayload)).object();
        QCOMPARE(top.value(u"complete"_s).toBool(), true);
        QMap<QString, QJsonObject> byName;
        QJsonObject nonAscii;
        for (const QJsonValue &v : top.value(u"rules"_s).toArray()) {
            const QJsonObject e = v.toObject();
            if (e.value(u"file"_s).toString().isEmpty()) {
                nonAscii = e;
            } else {
                byName.insert(e.value(u"name"_s).toString(), e);
            }
        }
        const QString ours = QString::fromStdString(slbsudoers::ruleFileName(Kind::Account, root.uid));
        QCOMPARE(byName.keys(), (QStringList{ours, u"alex-nopasswd"_s, u"b-shape"_s, u"c-writable"_s, u"d-hard"_s, u"e-main-helper"_s, u"f-helper-args"_s}));
        // the passwordless copy with arguments: a rule for it, but not the one shape that is removed
        QCOMPARE(byName.value(u"f-helper-args"_s).value(u"covers"_s).toString(), u"helper"_s);
        QCOMPARE(byName.value(u"f-helper-args"_s).value(u"reason"_s).toString(), u"shape"_s);
        QCOMPARE(byName.value(u"alex-nopasswd"_s).value(u"removable"_s).toBool(), true);
        QCOMPARE(byName.value(u"b-shape"_s).value(u"reason"_s).toString(), u"shape"_s);
        QCOMPARE(byName.value(u"c-writable"_s).value(u"reason"_s).toString(), u"file"_s);
        QCOMPARE(byName.value(u"d-hard"_s).value(u"reason"_s).toString(), u"file"_s);
        QCOMPARE(byName.value(u"e-main-helper"_s).value(u"covers"_s).toString(), u"main-helper"_s);
        QCOMPARE(byName.value(u"e-main-helper"_s).value(u"removable"_s).toBool(), true);
        QCOMPARE(byName.value(ours).value(u"ours"_s).toBool(), true);
        QCOMPARE(byName.value(ours).value(u"covers"_s).toString(), u"all"_s);
        QCOMPARE(byName.value(ours).value(u"removable"_s).toBool(), true);
        QCOMPARE(nonAscii.value(u"name"_s).toString(), QString());
        QCOMPARE(nonAscii.value(u"removable"_s).toBool(), false);
        QCOMPARE(nonAscii.value(u"reason"_s).toString(), u"file"_s);
        // every other file still lets the account use sudo for everything
        QCOMPARE(byName.value(u"alex-nopasswd"_s).value(u"otherAccess"_s).toString(), u"yes"_s);
        // nothing from the files but their names and fixed words
        QVERIFY(!o.stdoutPayload.empty() && o.stdoutPayload.find("NOPASSWD") == std::string::npos && o.stdoutPayload.find("Defaults") == std::string::npos);
    }

    void findOutsideRulesSources()
    {
        const QByteArray uid = QByteArray::number(::getuid());
        const struct group *gr = ::getgrgid(::getgid());
        QVERIFY(gr);
        const QByteArray group = gr->gr_name;
        auto entries = [](const slbsudoers::Outcome &o) {
            return QJsonDocument::fromJson(QByteArray::fromStdString(o.stdoutPayload)).object().value(u"rules"_s).toArray();
        };
        // a group rule: in the main file "main-file", in the directory "group"
        {
            Root root("root ALL=(ALL:ALL) ALL\n%" + group + " ALL=(ALL) NOPASSWD: ALL\n@includedir /etc/sudoers.d\n");
            root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
            root.write(u"etc/sudoers.d/team"_s, "%" + group + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
            const QJsonArray list = entries(root.run("find-outside-rules"));
            QCOMPARE(list.size(), 2);
            QCOMPARE(list.at(0).toObject().value(u"file"_s).toString(), u"/etc/sudoers"_s);
            QCOMPARE(list.at(0).toObject().value(u"reason"_s).toString(), u"main-file"_s);
            QCOMPARE(list.at(0).toObject().value(u"name"_s).toString(), QString());
            QCOMPARE(list.at(1).toObject().value(u"reason"_s).toString(), u"group"_s);
            QCOMPARE(list.at(1).toObject().value(u"otherAccess"_s).toString(), u"yes"_s); // the main file's rule
        }
        // otherAccess: another rule with a password says yes; none says no; an include not followed says unknown
        {
            Root root("%" + group + " ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n");
            root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
            root.write(u"etc/sudoers.d/mine"_s, "#" + uid + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
            QCOMPARE(entries(root.run("find-outside-rules")).at(0).toObject().value(u"otherAccess"_s).toString(), u"yes"_s);
            root.write(u"etc/sudoers"_s, "root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n", 0440);
            QCOMPARE(entries(root.run("find-outside-rules")).at(0).toObject().value(u"otherAccess"_s).toString(), u"no"_s);
            root.write(u"etc/sudoers"_s, "root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n@include /etc/sudoers.local\n", 0440);
            QCOMPARE(entries(root.run("find-outside-rules")).at(0).toObject().value(u"otherAccess"_s).toString(), u"unknown"_s);
            // sudo does not read the directory: nothing in it can be removed
            root.write(u"etc/sudoers"_s, "root ALL=(ALL) ALL\n", 0440);
            const QJsonObject e = entries(root.run("find-outside-rules")).at(0).toObject();
            QCOMPARE(e.value(u"removable"_s).toBool(), false);
            QCOMPARE(e.value(u"reason"_s).toString(), u"file"_s);
        }
        // the run-as list: a rule that lets the account act as another account only is neither a
        // passwordless rule for administrator rights nor a rule that keeps sudo usable for them
        {
            Root root("root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n");
            root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
            root.write(u"etc/sudoers.d/mine"_s, "#" + uid + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
            auto byName = [&]() {
                QMap<QString, QJsonObject> out;
                for (const QJsonValue &v : entries(root.run("find-outside-rules"))) {
                    out.insert(v.toObject().value(u"name"_s).toString(), v.toObject());
                }
                return out;
            };
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(postgres) NOPASSWD: ALL\n", 0440);
            QMap<QString, QJsonObject> found = byName();
            QCOMPARE(found.keys(), QStringList{u"mine"_s});
            QCOMPARE(found.value(u"mine"_s).value(u"otherAccess"_s).toString(), u"no"_s);
            // a user and a group to run as, neither of them root
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(postgres : postgres) NOPASSWD: ALL\n", 0440);
            found = byName();
            QCOMPARE(found.keys(), QStringList{u"mine"_s});
            QCOMPARE(found.value(u"mine"_s).value(u"otherAccess"_s).toString(), u"no"_s);
            // the list carries on to the commands after it …
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(postgres) NOPASSWD: /usr/bin/psql, ALL\n", 0440);
            found = byName();
            QCOMPARE(found.keys(), QStringList{u"mine"_s});
            QCOMPARE(found.value(u"mine"_s).value(u"otherAccess"_s).toString(), u"no"_s);
            // … until another one: ALL as root counts, with the tag carried on
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(postgres) NOPASSWD: /usr/bin/psql, (root) ALL\n", 0440);
            found = byName();
            QCOMPARE(found.keys(), (QStringList{u"db"_s, u"mine"_s}));
            QCOMPARE(found.value(u"db"_s).value(u"covers"_s).toString(), u"all"_s);
            QCOMPARE(found.value(u"mine"_s).value(u"otherAccess"_s).toString(), u"yes"_s);
            // the helper as another account is no rule for it either
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(postgres) NOPASSWD: " + QByteArray(kHelper) + "\n", 0440);
            QCOMPARE(byName().keys(), QStringList{u"mine"_s});
            // a run-as alias or group may include root: the rule is still listed, and whether sudo
            // stays usable is not known
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(DBA) ALL\n", 0440);
            found = byName();
            QCOMPARE(found.keys(), QStringList{u"mine"_s});
            QCOMPARE(found.value(u"mine"_s).value(u"otherAccess"_s).toString(), u"unknown"_s);
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(%wheel) NOPASSWD: ALL\n", 0440);
            found = byName();
            QCOMPARE(found.keys(), (QStringList{u"db"_s, u"mine"_s}));
            QCOMPARE(found.value(u"mine"_s).value(u"otherAccess"_s).toString(), u"unknown"_s);
            // root by number, and the forms without a list, count as before
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=(#0) ALL\n", 0440);
            QCOMPARE(byName().value(u"mine"_s).value(u"otherAccess"_s).toString(), u"yes"_s);
            root.write(u"etc/sudoers.d/db"_s, "#" + uid + " ALL=ALL\n", 0440);
            QCOMPARE(byName().value(u"mine"_s).value(u"otherAccess"_s).toString(), u"yes"_s);
        }
        // the cap: at most 16 entries, then complete is false
        {
            Root root;
            root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
            for (int i = 0; i < 20; ++i) {
                root.write(u"etc/sudoers.d/r%1"_s.arg(i, 2, 10, QLatin1Char('0')), "#" + uid + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
            }
            const auto o = root.run("find-outside-rules");
            const QJsonObject top = QJsonDocument::fromJson(QByteArray::fromStdString(o.stdoutPayload)).object();
            QCOMPARE(top.value(u"rules"_s).toArray().size(), 16);
            QCOMPARE(top.value(u"complete"_s).toBool(), false);
        }
        // more than 256 files: the rest is not read, so whether other rules exist is unknown
        {
            Root root;
            root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
            root.write(u"etc/sudoers.d/a-mine"_s, "#" + uid + " ALL=(ALL) NOPASSWD: ALL\n", 0440);
            for (int i = 0; i < 260; ++i) {
                root.write(u"etc/sudoers.d/z%1"_s.arg(i, 3, 10, QLatin1Char('0')), "# nothing\n", 0440);
            }
            const QJsonObject top = QJsonDocument::fromJson(QByteArray::fromStdString(root.run("find-outside-rules").stdoutPayload)).object();
            QCOMPARE(top.value(u"complete"_s).toBool(), false);
            QCOMPARE(top.value(u"rules"_s).toArray().at(0).toObject().value(u"otherAccess"_s).toString(), u"unknown"_s);
        }
        // the stop rule: seen only with its marker
        {
            Root root;
            const QString rel = QString::fromLatin1(slbsudoers::kPolkitRulesDir).mid(1) + u"/"_s + QString::fromLatin1(slbsudoers::kStopRuleFileName);
            root.write(rel, "// x\n// y\n", 0644);
            QVERIFY(QByteArray::fromStdString(root.run("find-outside-rules").stdoutPayload).endsWith("\"stopRule\":false}\n"));
            root.write(rel, slbsudoers::kStopRuleText, 0644);
            QVERIFY(QByteArray::fromStdString(root.run("find-outside-rules").stdoutPayload).endsWith("\"stopRule\":true}\n"));
        }
    }

    void removeOutsideRule()
    {
        const QByteArray text = "# made by hand\n#" + QByteArray::number(::getuid()) + " ALL=(ALL:ALL) NOPASSWD: ALL\n";
        auto prepared = [&text](Root &root) {
            root.config.mainHelperPath = kMainHelper;
            root.tree.mkdir(u"etc/sudoers.d"_s, 0750);
            root.write(u"etc/sudoers.d/alex-nopasswd"_s, text, 0440);
        };
        auto visudoCalls = [](const Root &root) {
            const QByteArray log = readFile(root.path(u"visudo.log"_s)).trimmed();
            return log.isEmpty() ? QList<QByteArray>() : log.split('\n');
        };
        const QString file = u"etc/sudoers.d/alex-nopasswd"_s;
        const QString backups = u"var/lib/superlaunchbox/removed-sudoers"_s;
        {
            Root root;
            prepared(root);
            const auto o = root.runArgs({"remove-outside-account-rule", "alex-nopasswd"});
            QVERIFY2(o.exitCode == 0, o.message.c_str());
            QVERIFY(!QFileInfo::exists(root.path(file)));
            QVERIFY(root.rulesDirEntries().isEmpty()); // no hidden file left behind
            QCOMPARE(modeOf(root.path(backups)), 0700);
            // 1700000000 is 2023-11-14 22:13:20 UTC
            const QString copy = backups + u"/alex-nopasswd-20231114T221320Z"_s;
            QCOMPARE(readFile(root.path(copy)), text);
            QCOMPARE(modeOf(root.path(copy)), 0600);
            QVERIFY2(QString::fromStdString(o.message).contains(u"/var/lib/superlaunchbox/removed-sudoers/alex-nopasswd-20231114T221320Z"_s), o.message.c_str());
            // sudo's whole configuration checked before and after
            const QList<QByteArray> calls = visudoCalls(root);
            QCOMPARE(calls.size(), 2);
            for (const QByteArray &c : calls) {
                QCOMPARE(c, "-c -f " + QFile::encodeName(root.path(u"etc/sudoers"_s)));
            }
            // a second file of the same name later: the copy gets "-2"
            root.write(file, text, 0440);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, 0);
            QCOMPARE(readFile(root.path(copy + u"-2"_s)), text);
        }
        {
            // the other kinds, each with its own word only
            Root root;
            prepared(root);
            root.write(u"etc/sudoers.d/old-helper"_s, "#" + QByteArray::number(root.uid) + " ALL=(root) NOPASSWD: " + kMainHelper + "\n", 0440);
            root.write(u"etc/sudoers.d/copy-rule"_s, "#" + QByteArray::number(root.uid) + " ALL=(root) NOPASSWD: " + kHelper + "\n", 0440);
            QCOMPARE(root.runArgs({"remove-outside-helper-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QCOMPARE(root.runArgs({"remove-outside-main-helper-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "old-helper"}).exitCode, slbsudoers::kExitNotRecognised);
            QVERIFY(visudoCalls(root).isEmpty());
            QCOMPARE(readFile(root.path(file)), text);
            QCOMPARE(root.runArgs({"remove-outside-main-helper-rule", "old-helper"}).exitCode, 0);
            QCOMPARE(root.runArgs({"remove-outside-helper-rule", "copy-rule"}).exitCode, 0);
            QCOMPARE(root.rulesDirEntries(), QStringList{u"alex-nopasswd"_s});
        }
        {
            // shapes and files it does not recognise are left alone
            Root root;
            prepared(root);
            const QByteArray shaped = "Defaults !lecture\n" + text;
            root.write(file, shaped, 0440);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QCOMPARE(readFile(root.path(file)), shaped);
            root.write(file, text, 0660);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "missing"}).exitCode, slbsudoers::kExitNotRecognised);
            root.write(file, text, 0440);
            QVERIFY(::link(QFile::encodeName(root.path(file)).constData(), QFile::encodeName(root.path(u"second-name"_s)).constData()) == 0);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QFile::remove(root.path(u"second-name"_s));
            QFile::remove(root.path(file));
            root.tree.symlink(file, root.path(u"elsewhere"_s));
            root.write(u"elsewhere"_s, text, 0440);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QVERIFY(QFileInfo(root.path(file)).isSymLink());
            QVERIFY(visudoCalls(root).isEmpty());
            QVERIFY(!QFileInfo::exists(root.path(backups)));
            // sudo does not read the directory
            Root arch("root ALL=(ALL:ALL) ALL\n#@includedir /etc/sudoers.d\n");
            prepared(arch);
            QCOMPARE(arch.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QCOMPARE(readFile(arch.path(file)), text);
        }
        {
            // sudo's settings fail the check already: nothing changes, no copy
            Root root;
            prepared(root);
            root.write(u"visudo.mode"_s, "fail-check");
            const auto o = root.runArgs({"remove-outside-account-rule", "alex-nopasswd"});
            QCOMPARE(o.exitCode, slbsudoers::kExitSudoBroken);
            QVERIFY2(QString::fromStdString(o.message).contains(u"syntax error"_s), o.message.c_str());
            QCOMPARE(readFile(root.path(file)), text);
            QVERIFY(!QFileInfo::exists(root.path(backups)));
        }
        {
            // the check fails without the file: it is put back as it was, the copy goes
            Root root;
            prepared(root);
            root.write(u"visudo.mode"_s, "fail-second-check");
            const auto o = root.runArgs({"remove-outside-account-rule", "alex-nopasswd"});
            QCOMPARE(o.exitCode, slbsudoers::kExitRestored);
            QCOMPARE(readFile(root.path(file)), text);
            QCOMPARE(modeOf(root.path(file)), 0440);
            QCOMPARE(root.rulesDirEntries(), QStringList{u"alex-nopasswd"_s});
            QVERIFY(QDir(root.path(backups)).entryList(QDir::Files).isEmpty());
        }
        {
            // a backup folder others could read: refused before anything moves
            Root root;
            prepared(root);
            root.tree.mkdir(u"var/lib/superlaunchbox"_s, 0755);
            root.tree.mkdir(backups, 0755);
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitFailed);
            QCOMPARE(readFile(root.path(file)), text);
        }
        {
            // a hidden name left over from before never blocks a removal
            Root root;
            prepared(root);
            root.write(u"etc/sudoers.d/.slb-removed-alex-nopasswd-deadbeef"_s, "old\n", 0440);
            int n = 0;
            root.config.randomHex = [&n] {
                return ++n == 1 ? std::string("deadbeef") : std::string("cafebabe");
            };
            const auto o = root.runArgs({"remove-outside-account-rule", "alex-nopasswd"});
            QVERIFY2(o.exitCode == 0, o.message.c_str());
            QCOMPARE(n, 2);
            QCOMPARE(root.rulesDirEntries(), QStringList{u".slb-removed-alex-nopasswd-deadbeef"_s});
            QCOMPARE(readFile(root.path(u"etc/sudoers.d/.slb-removed-alex-nopasswd-deadbeef"_s)), QByteArray("old\n"));
        }
        {
            // replaced after it was read: left alone
            Root root;
            prepared(root);
            root.config.readHook = [&root](int stage) {
                if (stage == 1) {
                    root.write(u"etc/sudoers.d/alex-nopasswd"_s, "bob ALL=(ALL) ALL\n", 0440);
                }
            };
            QCOMPARE(root.runArgs({"remove-outside-account-rule", "alex-nopasswd"}).exitCode, slbsudoers::kExitNotRecognised);
            QVERIFY(QFileInfo::exists(root.path(file)));
        }
    }

    // ---- the polkit stop rule ----

    void stopRuleTexts()
    {
        QVERIFY(slbsudoers::carriesStopRuleMarker(slbsudoers::kStopRuleText));
        QVERIFY(QByteArray(slbsudoers::kStopRuleText).split('\n').value(1) == QByteArray(slbsudoers::kStopRuleMarker));
        QVERIFY(slbsudoers::carriesStopRuleMarker(std::string("// x\r\n") + slbsudoers::kStopRuleMarker + "\r\n"));
        QVERIFY(!slbsudoers::carriesStopRuleMarker(std::string(slbsudoers::kStopRuleMarker) + "\n// x\n"));
        QVERIFY(!slbsudoers::carriesStopRuleMarker(""));
        QCOMPARE(QString::fromStdString(slbsudoers::stopRuleStatusJson("/etc/polkit-1/rules.d/x.rules", 1700000000)),
                 u"{\"kind\":\"polkit-stop-rule\",\"file\":\"/etc/polkit-1/rules.d/x.rules\",\"installed\":1700000000}\n"_s);
        // the folder: root (the test user here) or polkitd, never writable by others
        struct stat st{};
        st.st_mode = S_IFDIR | 0750;
        st.st_uid = 0;
        std::string error;
        QVERIFY(slbsudoers::polkitRulesFolderSafe(st, 0, std::nullopt, &error));
        st.st_uid = 998;
        QVERIFY(!slbsudoers::polkitRulesFolderSafe(st, 0, std::nullopt, &error));
        QVERIFY(slbsudoers::polkitRulesFolderSafe(st, 0, 998U, &error)); // Fedora's older 0700 polkitd folder
        QVERIFY(!slbsudoers::polkitRulesFolderSafe(st, 0, 997U, &error));
        QVERIFY2(QString::fromStdString(error).contains(u"998"_s) && QString::fromStdString(error).contains(u"0750"_s), error.c_str());
        st.st_uid = 0;
        st.st_mode = S_IFDIR | 0757;
        QVERIFY(!slbsudoers::polkitRulesFolderSafe(st, 0, std::nullopt, &error));
        st.st_mode = S_IFDIR | 0775; // writable by its group (polkitd's) is fine
        QVERIFY(slbsudoers::polkitRulesFolderSafe(st, 0, std::nullopt, &error));
        st.st_mode = S_IFREG | 0755;
        QVERIFY(!slbsudoers::polkitRulesFolderSafe(st, 0, std::nullopt, &error));
    }

    void stopRule()
    {
        const QString rulesDir = QString::fromLatin1(slbsudoers::kPolkitRulesDir).mid(1);
        const QString rel = rulesDir + u"/"_s + QString::fromLatin1(slbsudoers::kStopRuleFileName);
        const QString status = u"var/lib/superlaunchbox/polkit-stop-rule.json"_s;
        const QString shown = QString::fromLatin1(slbsudoers::kPolkitRulesDir) + u"/"_s + QString::fromLatin1(slbsudoers::kStopRuleFileName);
        {
            Root root;
            root.tree.mkdir(rulesDir, 0750);
            auto o = root.run("install-stop-rule");
            QVERIFY2(o.exitCode == 0, o.message.c_str());
            QCOMPARE(readFile(root.path(rel)), QByteArray(slbsudoers::kStopRuleText));
            QCOMPARE(modeOf(root.path(rel)), 0644);
            QCOMPARE(readFile(root.path(status)), QByteArray::fromStdString(slbsudoers::stopRuleStatusJson(shown.toStdString(), 1700000000)));
            QCOMPARE(modeOf(root.path(status)), 0644);
            QCOMPARE(QDir(root.path(rulesDir)).entryList(QDir::Files | QDir::Hidden), QStringList{QString::fromLatin1(slbsudoers::kStopRuleFileName)});
            QVERIFY(!QFileInfo::exists(root.path(u"visudo.log"_s))); // sudo is not involved
            // again: ours is replaced (an older text with the same marker too)
            root.write(rel, "// SPDX-License-Identifier: GPL-2.0-or-later\n" + QByteArray(slbsudoers::kStopRuleMarker) + "\n// old\n", 0644);
            QCOMPARE(root.run("install-stop-rule").exitCode, 0);
            QCOMPARE(readFile(root.path(rel)), QByteArray(slbsudoers::kStopRuleText));
            // removed: the rule, its status file and the empty state directory
            o = root.run("remove-stop-rule");
            QVERIFY2(o.exitCode == 0, o.message.c_str());
            QVERIFY(!QFileInfo::exists(root.path(rel)));
            QVERIFY(!QFileInfo::exists(root.path(u"var/lib/superlaunchbox"_s)));
            QVERIFY(QFileInfo(root.path(rulesDir)).isDir()); // never the folder itself
            // a status file whose rule is gone already goes too
            root.write(status, "{}", 0644);
            QCOMPARE(root.run("remove-stop-rule").exitCode, 0);
            QVERIFY(!QFileInfo::exists(root.path(status)));
            // a file of that name that is not ours stays
            root.write(rel, "polkit.addRule(function () {});\n", 0644);
            QCOMPARE(root.run("install-stop-rule").exitCode, slbsudoers::kExitForeign);
            QCOMPARE(root.run("remove-stop-rule").exitCode, slbsudoers::kExitForeign);
            QCOMPARE(readFile(root.path(rel)), QByteArray("polkit.addRule(function () {});\n"));
            QFile::remove(root.path(rel));
            root.tree.symlink(rel, root.path(u"etc/sudoers"_s));
            QCOMPARE(root.run("install-stop-rule").exitCode, slbsudoers::kExitForeign);
            QVERIFY(QFileInfo(root.path(rel)).isSymLink());
        }
        {
            // polkit is not installed: no /etc/polkit-1, no /usr/share/polkit-1
            Root root;
            QCOMPARE(root.run("install-stop-rule").exitCode, slbsudoers::kExitNoPolkit);
            QVERIFY(!QFileInfo::exists(root.path(u"etc/polkit-1"_s)));
            // installed, but its rules folder is missing: never created
            root.tree.mkdir(u"usr/share/polkit-1"_s);
            QCOMPARE(root.run("install-stop-rule").exitCode, slbsudoers::kExitNoPolkit);
            QVERIFY(!QFileInfo::exists(root.path(rulesDir)));
            QVERIFY(!QFileInfo::exists(root.path(status)));
            // removing needs neither
            QCOMPARE(root.run("remove-stop-rule").exitCode, 0);
        }
        {
            // a rules folder others could change
            Root root;
            root.tree.mkdir(rulesDir, 0757);
            const auto o = root.run("install-stop-rule");
            QCOMPARE(o.exitCode, slbsudoers::kExitPolkitUnsafe);
            QVERIFY2(QString::fromStdString(o.message).contains(u"0757"_s), o.message.c_str());
            QVERIFY(!QFileInfo::exists(root.path(rel)));
            QVERIFY(!QFileInfo::exists(root.path(status)));
        }
    }
};

QTEST_GUILESS_MAIN(TestSudoers)
#include "tst_sudoers.moc"
