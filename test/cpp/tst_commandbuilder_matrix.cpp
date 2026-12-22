// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_commandbuilder_matrix: a generated, deterministic case space and the invariants I-1…I-14
// checked for every case. Space: kind (12) × run mode (5) × elevation (5) = 300 cases with the
// other fields at their defaults, then a pairwise set over the secondary fields (generated here
// with a fixed seed: greedy until every value pair is covered, then filled up with random cases to
// 400). A failing invariant prints the case as JSON.
//
// I-4: the helper words are checked twice, with a strict reading of the helper's grammar written
// here and with the helper's own parser (slbhelper::parseCommandLine, linked from slb_helper_core).

#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QRandomGenerator>
#include <QSet>
#include <QTest>
#include <QTimeZone>

#include <KShell>

#include "commandbuilder.h"
#include "envbuilder.h"
#include "fixtures.h"
#include "session.h"
#include "unitnames.h"

#include <string>
#include <vector>

using namespace SLB;

namespace
{
const QString kTok = QStringLiteral("m4tr1x00");
const QString kRid = QStringLiteral("00112233445566ff");
const QString kCanary = QStringLiteral("c4n4ry-$v'al ue");
const QString kToken = QStringLiteral("activation-canary");

const QStringList kKinds = {QStringLiteral("elf"),          QStringLiteral("elf-not-exec"),      QStringLiteral("appimage-static"), QStringLiteral("appimage-dynamic"),
                            QStringLiteral("shell"),        QStringLiteral("script-py"),         QStringLiteral("script-no-shebang"), QStringLiteral("desktop-app"),
                            QStringLiteral("desktop-link"), QStringLiteral("exe"),               QStringLiteral("jar"),             QStringLiteral("flatpakref")};
const QStringList kModes = {QStringLiteral("terminal"), QStringLiteral("detached"), QStringLiteral("headless"), QStringLiteral("headless+xvfb"), QStringLiteral("service")};
const QStringList kElev = {QStringLiteral("none"), QStringLiteral("pkexec"), QStringLiteral("sudo"), QStringLiteral("kdesu"), QStringLiteral("run0")};

// secondary parameters for the pairwise set: name → values
const QList<QPair<QString, QStringList>> &secondary()
{
    static const QList<QPair<QString, QStringList>> p = {
        {QStringLiteral("terminalHold"), {QStringLiteral("close"), QStringLiteral("keep"), QStringLiteral("keepOnError")}},
        {QStringLiteral("terminalHoldAction"), {QStringLiteral("prompt"), QStringLiteral("shell")}},
        {QStringLiteral("logOutput"), {QStringLiteral("file"), QStringLiteral("journal"), QStringLiteral("none")}},
        {QStringLiteral("unbufferedOutput"), {QStringLiteral("auto"), QStringLiteral("on"), QStringLiteral("off")}},
        {QStringLiteral("inheritEnv"), {QStringLiteral("true"), QStringLiteral("false")}},
        {QStringLiteral("promptArgs"), {QStringLiteral("true"), QStringLiteral("false")}},
        {QStringLiteral("singleInstance"), {QStringLiteral("true"), QStringLiteral("false")}},
        {QStringLiteral("rootDisplay"), {QStringLiteral("true"), QStringLiteral("false")}},
        {QStringLiteral("allowDangerousEnv"), {QStringLiteral("true"), QStringLiteral("false")}},
        {QStringLiteral("serviceRestart"), {QStringLiteral("no"), QStringLiteral("on-failure"), QStringLiteral("always")}},
        {QStringLiteral("limits"), {QStringLiteral("set"), QStringLiteral("unset")}},
        {QStringLiteral("tools"),
         {QStringLiteral("all"), QStringLiteral("no-terminal"), QStringLiteral("no-xvfb"), QStringLiteral("no-stdbuf"), QStringLiteral("pkexec-no-setuid"),
          QStringLiteral("run0-256")}},
    };
    return p;
}

using Case = QMap<QString, QString>;

QString json(const Case &c)
{
    QJsonObject o;
    for (auto it = c.constBegin(); it != c.constEnd(); ++it) {
        o.insert(it.key(), it.value());
    }
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}

Case defaultsCase(const QString &kind, const QString &mode, const QString &elev)
{
    Case c{{QStringLiteral("kind"), kind}, {QStringLiteral("mode"), mode}, {QStringLiteral("elevation"), elev}};
    c.insert(QStringLiteral("terminalHold"), QStringLiteral("keepOnError"));
    c.insert(QStringLiteral("terminalHoldAction"), QStringLiteral("prompt"));
    c.insert(QStringLiteral("logOutput"), QStringLiteral("auto"));
    c.insert(QStringLiteral("unbufferedOutput"), QStringLiteral("auto"));
    c.insert(QStringLiteral("inheritEnv"), QStringLiteral("true"));
    c.insert(QStringLiteral("promptArgs"), QStringLiteral("false"));
    c.insert(QStringLiteral("singleInstance"), QStringLiteral("false"));
    c.insert(QStringLiteral("rootDisplay"), QStringLiteral("false"));
    c.insert(QStringLiteral("allowDangerousEnv"), QStringLiteral("false"));
    c.insert(QStringLiteral("serviceRestart"), QStringLiteral("no"));
    c.insert(QStringLiteral("limits"), QStringLiteral("unset"));
    c.insert(QStringLiteral("tools"), QStringLiteral("all"));
    return c;
}

QList<Case> generate()
{
    QList<Case> cases;
    for (const QString &k : kKinds) {
        for (const QString &m : kModes) {
            for (const QString &e : kElev) {
                cases << defaultsCase(k, m, e);
            }
        }
    }
    // pairwise over the secondary parameters (greedy, fixed seed), then random to 400 more
    QRandomGenerator rng(20261019);
    const auto &params = secondary();
    QSet<QString> missing;
    for (int a = 0; a < params.size(); ++a) {
        for (int b = a + 1; b < params.size(); ++b) {
            for (const QString &va : params.at(a).second) {
                for (const QString &vb : params.at(b).second) {
                    missing.insert(params.at(a).first + QLatin1Char('=') + va + QLatin1Char('&') + params.at(b).first + QLatin1Char('=') + vb);
                }
            }
        }
    }
    auto pairsOf = [&params](const Case &c) {
        QSet<QString> s;
        for (int a = 0; a < params.size(); ++a) {
            for (int b = a + 1; b < params.size(); ++b) {
                s.insert(params.at(a).first + QLatin1Char('=') + c.value(params.at(a).first) + QLatin1Char('&') + params.at(b).first + QLatin1Char('=')
                         + c.value(params.at(b).first));
            }
        }
        return s;
    };
    int added = 0;
    int attempts = 0;
    while (added < 400 && attempts < 200000) {
        ++attempts;
        Case c = defaultsCase(kKinds.at(int(rng.bounded(kKinds.size()))), kModes.at(int(rng.bounded(kModes.size()))), kElev.at(int(rng.bounded(kElev.size()))));
        for (const auto &p : params) {
            c.insert(p.first, p.second.at(int(rng.bounded(p.second.size()))));
        }
        const QSet<QString> covers = pairsOf(c);
        if (!missing.isEmpty() && !covers.intersects(missing)) {
            continue;
        }
        missing.subtract(covers);
        cases << c;
        ++added;
    }
    Q_ASSERT(missing.isEmpty());
    return cases;
}

struct Built {
    LaunchInput in;
    BuildContext ctx;
};

Built make(const Case &c, const QString &binDir)
{
    const QString kind = c.value(QStringLiteral("kind"));
    const QString mode = c.value(QStringLiteral("mode"));
    const QString elev = c.value(QStringLiteral("elevation"));
    Built b;
    LaunchInput &in = b.in;
    EffectiveSettings &s = in.settings;
    const bool xvfb = mode == QLatin1String("headless+xvfb");
    s.runMode = xvfb ? QStringLiteral("headless") : mode;
    s.headlessXvfb = xvfb;
    s.terminalApp = QStringLiteral("default");
    s.terminalHold = c.value(QStringLiteral("terminalHold"));
    s.terminalHoldAction = c.value(QStringLiteral("terminalHoldAction"));
    s.logOutput = c.value(QStringLiteral("logOutput"));
    s.unbufferedOutput = c.value(QStringLiteral("unbufferedOutput"));
    s.inheritEnv = c.value(QStringLiteral("inheritEnv")) == QLatin1String("true");
    s.promptArgs = c.value(QStringLiteral("promptArgs")) == QLatin1String("true");
    s.singleInstance = c.value(QStringLiteral("singleInstance")) == QLatin1String("true");
    s.rootDisplay = c.value(QStringLiteral("rootDisplay")) == QLatin1String("true");
    s.allowDangerousEnv = c.value(QStringLiteral("allowDangerousEnv")) == QLatin1String("true");
    s.serviceRestart = c.value(QStringLiteral("serviceRestart"));
    s.runAsRoot = elev != QLatin1String("none");
    s.elevationMethod = s.runAsRoot ? elev : QStringLiteral("pkexec");
    s.runner = QStringLiteral("auto");
    s.wineDebug = QStringLiteral("-all");
    s.appImageMode = QStringLiteral("auto");
    s.ioClass = QStringLiteral("default");
    s.args = {QStringLiteral("--fixed"), QStringLiteral("two words")};
    s.env.insert(QStringLiteral("CANARY"), kCanary);
    s.env.insert(QStringLiteral("LD_PRELOAD"), QStringLiteral("/tmp/evil.so"));
    s.env.insert(QStringLiteral("HOME"), QStringLiteral("/tmp/fake-home"));
    if (c.value(QStringLiteral("limits")) == QLatin1String("set")) {
        s.nice = 7;
        s.ioClass = QStringLiteral("best-effort");
        s.ioPriority = 6;
        s.cpuQuota = 30;
        s.memoryMax = QStringLiteral("1G");
        s.memoryHigh = QStringLiteral("768M");
        s.cpuWeight = 200;
    }
    if (s.promptArgs) {
        in.extraArgs = {QStringLiteral("--prompted"), QStringLiteral("it's")};
    }

    const QString home = QStringLiteral("/home/alice");
    auto item = [&](const QString &path, Kind k, bool exec) {
        ItemInfo it = Test::item(path, k);
        it.executable = exec;
        return it;
    };
    if (kind == QLatin1String("elf")) {
        in.item = item(home + QStringLiteral("/bin/tool"), Kind::Elf, true);
        in.item.hints.elfInterp = QStringLiteral("/lib64/ld-linux-x86-64.so.2");
    } else if (kind == QLatin1String("elf-not-exec")) {
        in.item = item(home + QStringLiteral("/bin/tool-noexec"), Kind::Elf, false);
        in.item.hints.elfInterp = QStringLiteral("/lib64/ld-linux-x86-64.so.2");
    } else if (kind == QLatin1String("appimage-static") || kind == QLatin1String("appimage-dynamic")) {
        in.item = item(home + QStringLiteral("/Apps/App.AppImage"), Kind::AppImage, true);
        in.item.hints.appImageType = 2;
        in.item.hints.appImageRuntime = kind == QLatin1String("appimage-static") ? QStringLiteral("static") : QStringLiteral("dynamic");
        in.item.hints.appImageNeedsLibfuse2 = kind == QLatin1String("appimage-dynamic");
    } else if (kind == QLatin1String("shell")) {
        in.item = item(home + QStringLiteral("/bin/run.sh"), Kind::Shell, true);
        in.item.hints.interpreter = QStringLiteral("/bin/bash");
        in.item.hints.interpreterProgram = QStringLiteral("bash");
        in.item.hints.extension = QStringLiteral("sh");
    } else if (kind == QLatin1String("script-py")) {
        in.item = item(home + QStringLiteral("/py/run.py"), Kind::Script, false);
        in.item.hints.interpreter = QStringLiteral("/usr/bin/env");
        in.item.hints.interpreterArg = QStringLiteral("python3");
        in.item.hints.interpreterProgram = QStringLiteral("python3");
        in.item.hints.extension = QStringLiteral("py");
        s.pythonVenv = home + QStringLiteral("/py/.venv");
    } else if (kind == QLatin1String("script-no-shebang")) {
        in.item = item(home + QStringLiteral("/bin/plain.sh"), Kind::Shell, false);
        in.item.hints.extension = QStringLiteral("sh");
    } else if (kind == QLatin1String("desktop-app")) {
        in.item = item(home + QStringLiteral("/Desktop/app.desktop"), Kind::Desktop, true);
        in.desktopArgv = {QStringLiteral("/usr/bin/app"), QStringLiteral("--x")};
    } else if (kind == QLatin1String("desktop-link")) {
        in.item = item(home + QStringLiteral("/Desktop/link.desktop"), Kind::Desktop, true);
        in.item.hints.desktopIsLink = true;
        in.item.hints.desktopUrl = QStringLiteral("https://example.org/");
    } else if (kind == QLatin1String("exe")) {
        in.item = item(home + QStringLiteral("/Games/x.exe"), Kind::Exe, false);
        in.item.hints.peExtensionRole = QStringLiteral("exe");
    } else if (kind == QLatin1String("jar")) {
        in.item = item(home + QStringLiteral("/apps/x.jar"), Kind::Jar, false);
        in.item.hints.jarRunnable = true;
    } else if (kind == QLatin1String("flatpakref")) {
        in.item = item(home + QStringLiteral("/x.flatpakref"), Kind::FlatpakRef, false);
        in.item.hints.flatpakAppId = QStringLiteral("org.example.App");
        in.item.hints.flatpakInstalled = true;
    }

    BuildContext &ctx = b.ctx;
    ctx.token = kTok;
    ctx.runId = kRid;
    ctx.paths.runtimeBase = QStringLiteral("/run/user/1000/superlaunchbox");
    ctx.paths.stateBase = QStringLiteral("/home/alice/.local/state/superlaunchbox");
    ctx.paths.cacheBase = QStringLiteral("/home/alice/.cache/superlaunchbox");
    ctx.paths.helper = QStringLiteral("/usr/local/libexec/superlaunchbox/slb-root-helper");
    ctx.paths.runWrapper = QStringLiteral("/usr/local/libexec/superlaunchbox/slb-run");
    ctx.tools = Test::fakeTools();
    ctx.tools.rootPath = binDir;
    ctx.activationToken = kToken;
    QProcessEnvironment e;
    e.insert(QStringLiteral("PATH"), binDir);
    e.insert(QStringLiteral("HOME"), home);
    e.insert(QStringLiteral("LANG"), QStringLiteral("C.UTF-8"));
    e.insert(QStringLiteral("DISPLAY"), QStringLiteral(":0"));
    e.insert(QStringLiteral("WAYLAND_DISPLAY"), QStringLiteral("wayland-0"));
    e.insert(QStringLiteral("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("unix:path=/run/user/1000/bus"));
    e.insert(QStringLiteral("INVOCATION_ID"), QStringLiteral("x"));
    e.insert(QStringLiteral("SHLVL"), QStringLiteral("2"));
    e.insert(QStringLiteral("EDITOR"), QStringLiteral("vi"));
    ctx.baseEnv = e;
    ctx.nowUtc = QDateTime(QDate(2026, 10, 19), QTime(12, 30, 5), QTimeZone::UTC);

    const QString tools = c.value(QStringLiteral("tools"));
    if (tools == QLatin1String("no-terminal")) {
        ctx.tools.terminals.clear();
    } else if (tools == QLatin1String("no-xvfb")) {
        ctx.tools.xvfbRun.clear();
    } else if (tools == QLatin1String("no-stdbuf")) {
        ctx.tools.stdbuf.clear();
    } else if (tools == QLatin1String("pkexec-no-setuid")) {
        ctx.tools.pkexecSetuid = false;
    } else if (tools == QLatin1String("run0-256")) {
        ctx.tools.systemdVersion = 256;
    }
    return b;
}

bool knownCode(const QString &code)
{
    static const QRegularExpression re(QStringLiteral("^(N(0[1-9]|1[0-9]|2[0-6])|S(0[1-9]|[1-3][0-9]|4[01]))\\z"));
    return re.match(code).hasMatch();
}

bool knownError(const QString &code)
{
    static const QRegularExpression re(QStringLiteral("^E(0[1-9]|1[0-8])\\z"));
    return re.match(code).hasMatch();
}

/// Words of the exec line of a launch.sh, "$@" kept as a word.
QStringList execWords(const QByteArray &script)
{
    const QString s = QString::fromUtf8(script);
    const qsizetype at = s.indexOf(QLatin1String("\nexec "));
    if (at < 0) {
        return {};
    }
    QString line = s.mid(at + 6);
    line.chop(1);
    KShell::Errors err;
    const qsizetype dollar = line.indexOf(QLatin1String(" \"$@\" -- "));
    if (dollar >= 0) {
        return KShell::splitArgs(line.left(dollar), KShell::NoOptions, &err) + QStringList{QStringLiteral("\"$@\""), QStringLiteral("--")}
        + KShell::splitArgs(line.mid(dollar + 9), KShell::NoOptions, &err);
    }
    return KShell::splitArgs(line, KShell::NoOptions, &err);
}

QStringList unitNamesIn(const QStringList &words)
{
    QStringList names;
    for (const QString &w : words) {
        if (w.startsWith(QLatin1String("--unit="))) {
            names << w.mid(7);
        }
    }
    return names;
}

/// Strict reading of the helper's command line; returns the items or nullopt.
std::optional<QList<RootItemSpec>> parseHelper(const QStringList &w, const QString &method, bool tty)
{
    int i = 0;
    if (w.size() < 6 || w.at(0) != QLatin1String("--proto") || w.at(1) != QLatin1String("1") || w.at(2) != QLatin1String("--method") || w.at(3) != method
        || w.at(4) != QLatin1String("--channel") || !w.at(5).startsWith(QLatin1Char('/'))) {
        return std::nullopt;
    }
    i = 6;
    if (tty) {
        if (i + 3 > w.size() || w.at(i) != QLatin1String("--tty") || w.at(i + 1) != QLatin1String("--hold")
            || !QStringList({QStringLiteral("never"), QStringLiteral("always"), QStringLiteral("onerror")}).contains(w.at(i + 2))) {
            return std::nullopt;
        }
        i += 3;
    }
    QList<RootItemSpec> items;
    while (i < w.size()) {
        if (i + 5 > w.size() || w.at(i) != QLatin1String("--item") || w.at(i + 1) != QString::number(items.size())) {
            return std::nullopt;
        }
        RootItemSpec r;
        const QString flags = w.at(i + 2);
        if (flags == QLatin1String("gui") || flags == QLatin1String("gui,dangerous-env")) {
            r.display.enabled = true;
        }
        if (flags == QLatin1String("dangerous-env") || flags == QLatin1String("gui,dangerous-env")) {
            r.allowDangerousEnv = true;
        }
        if (flags != QLatin1String("-") && !r.display.enabled && !r.allowDangerousEnv) {
            return std::nullopt;
        }
        r.itemArgIndex = w.at(i + 3).toInt();
        const int n = w.at(i + 4).toInt();
        if (n < 1 || n > 1024 || r.itemArgIndex < 0 || r.itemArgIndex >= n || i + 5 + n > w.size()) {
            return std::nullopt;
        }
        r.argv = w.mid(i + 5, n);
        i += 5 + n;
        items << r;
    }
    if (items.isEmpty() || (tty && items.size() != 1)) {
        return std::nullopt;
    }
    return items;
}
}

class TestCommandBuilderMatrix : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void invariants()
    {
        Test::TempTree tree;
        const QString bin = tree.mkdir(QStringLiteral("bin"));
        for (const char *n : {"bash", "sh", "java", "python3"}) {
            tree.write(QStringLiteral("bin/") + QString::fromLatin1(n), "#!/bin/sh\n", 0755);
        }
        const QList<Case> cases = generate();
        QVERIFY(cases.size() >= 600);
        int invalid = 0;
        QHash<int, int> kinds;
        for (const Case &c : cases) {
            const QString j = json(c);
            const Built b = make(c, bin);
            const LaunchPlan p = CommandBuilder::build(b.in, b.ctx);
            kinds[int(p.kind)]++;
            const bool root = b.in.settings.runAsRoot;
            const QString kind = c.value(QStringLiteral("kind"));

            // I-13 determinism
            const LaunchPlan again = CommandBuilder::build(b.in, b.ctx);
            QVERIFY2(again.kind == p.kind && again.error == p.error && again.primary == p.primary && again.displayArgv == p.displayArgv
                         && again.warnings == p.warnings && again.logHeader == p.logHeader,
                     qPrintable(j));
            QCOMPARE(again.runDirFiles.size(), p.runDirFiles.size());
            for (int i = 0; i < p.runDirFiles.size(); ++i) {
                QVERIFY2(again.runDirFiles.at(i).content == p.runDirFiles.at(i).content, qPrintable(j));
            }
            QVERIFY2(again.elevated.has_value() == p.elevated.has_value(), qPrintable(j));
            if (p.elevated) {
                QVERIFY2(again.elevated->elevatorArgv == p.elevated->elevatorArgv && again.elevated->elevatorEnv == p.elevated->elevatorEnv, qPrintable(j));
            }

            // I-12 codes
            for (const QString &w : p.warnings) {
                QVERIFY2(knownCode(w), qPrintable(j + QStringLiteral(" warning ") + w));
            }

            if (kind == QLatin1String("desktop-link")) {
                QVERIFY2(p.kind == LaunchPlan::Kind::OpenUrl, qPrintable(j));
                continue;
            }

            // I-1 kind
            if (p.kind == LaunchPlan::Kind::Invalid) {
                ++invalid;
                QVERIFY2(knownError(p.error), qPrintable(j + QStringLiteral(" error ") + p.error));
                // I-14: kinds that cannot run as root
                if (root && (kind == QLatin1String("exe") || kind == QLatin1String("flatpakref"))) {
                    QVERIFY2(p.error == QLatin1String("E11") || p.error == QLatin1String("E05"), qPrintable(j));
                }
                continue;
            }
            QVERIFY2(!(root && (kind == QLatin1String("exe") || kind == QLatin1String("flatpakref"))), qPrintable(j + QStringLiteral(" must be E11")));
            const bool term = p.mode == QLatin1String("terminal");
            const LaunchPlan::Kind expected = root ? (term ? LaunchPlan::Kind::ElevatedTerminal : LaunchPlan::Kind::Elevated)
                                                   : (term ? LaunchPlan::Kind::Terminal : LaunchPlan::Kind::UserUnit);
            QVERIFY2(p.kind == expected, qPrintable(j));
            const QString caseMode = c.value(QStringLiteral("mode")) == QLatin1String("headless+xvfb") ? QStringLiteral("headless") : c.value(QStringLiteral("mode"));
            QVERIFY2(p.mode == caseMode || (caseMode == QLatin1String("terminal") && p.mode == QLatin1String("detached") && p.warnings.contains(QStringLiteral("N16"))),
                     qPrintable(j));

            // I-2 absolute argv[0]
            QVERIFY2(p.displayArgv.value(0).startsWith(QLatin1Char('/')), qPrintable(j));
            if (!p.primary.execArgv.isEmpty()) {
                QVERIFY2(p.primary.execArgv.first().startsWith(QLatin1Char('/')), qPrintable(j));
            }
            if (p.elevated) {
                QVERIFY2(p.elevated->elevatorArgv.value(0).startsWith(QLatin1Char('/')), qPrintable(j));
                for (const RootItemSpec &r : p.elevated->items) {
                    QVERIFY2(r.argv.value(0).startsWith(QLatin1Char('/')), qPrintable(j));
                }
            }
            QByteArray launch;
            for (const FileToWrite &f : p.runDirFiles) {
                if (f.name == QLatin1String("launch.sh")) {
                    launch = f.content;
                }
            }
            const QStringList words = execWords(launch);
            if (!launch.isEmpty()) {
                QVERIFY2(words.value(0).startsWith(QLatin1Char('/')), qPrintable(j));
            }

            // I-3 canary: only as -E CANARY=… of a user launch.sh
            auto noCanary = [&](const QStringList &list, const char *where) {
                for (const QString &w : list) {
                    QVERIFY2(!w.contains(kCanary), qPrintable(j + QLatin1Char(' ') + QString::fromLatin1(where)));
                }
            };
            noCanary(p.displayArgv, "displayArgv");
            noCanary(p.primary.execArgv, "execArgv");
            QVERIFY2(!QString::fromUtf8(p.logHeader).contains(kCanary), qPrintable(j));
            if (p.elevated) {
                noCanary(p.elevated->elevatorArgv, "elevatorArgv");
                noCanary(p.elevated->elevatorEnv, "elevatorEnv");
                for (const RootItemSpec &r : p.elevated->items) {
                    noCanary(r.argv, "root argv");
                }
            }
            for (const FileToWrite &f : p.runDirFiles) {
                const QString text = QString::fromUtf8(f.content);
                if (root || f.name != QLatin1String("launch.sh")) {
                    QVERIFY2(!text.contains(QStringLiteral("c4n4ry")), qPrintable(j + QLatin1Char(' ') + f.name));
                }
            }
            if (!root && term) {
                const qsizetype at = words.indexOf(QStringLiteral("CANARY=") + kCanary);
                QVERIFY2(at > 0 && words.at(at - 1) == QLatin1String("-E"), qPrintable(j));
            }

            // I-4 helper words
            if (p.elevated) {
                const ElevatedRequest &r = *p.elevated;
                QCOMPARE(r.elevatorArgv.count(b.ctx.paths.helper), 1);
                const int h = int(r.elevatorArgv.indexOf(b.ctx.paths.helper));
                QVERIFY2(h >= 2 && h <= 7, qPrintable(j));
                const auto items = parseHelper(r.elevatorArgv.mid(h + 1), r.method, r.tty);
                QVERIFY2(items.has_value(), qPrintable(j));
                QCOMPARE(items->size(), r.items.size());
                for (int i = 0; i < items->size(); ++i) {
                    QVERIFY2(items->at(i).argv == r.items.at(i).argv, qPrintable(j));
                    QVERIFY2(items->at(i).itemArgIndex == r.items.at(i).itemArgIndex, qPrintable(j));
                    QVERIFY2(items->at(i).display.enabled == r.items.at(i).display.enabled, qPrintable(j));
                    QVERIFY2(items->at(i).allowDangerousEnv == r.items.at(i).allowDangerousEnv, qPrintable(j));
                }
                // ... and the helper's own parser accepts the same words (argv[0] is the helper)
                std::vector<std::string> storage;
                for (const QString &w : r.elevatorArgv.mid(h)) {
                    storage.push_back(w.toStdString());
                }
                std::vector<const char *> cargv;
                for (const std::string &w : storage) {
                    cargv.push_back(w.c_str());
                }
                std::string parseError;
                const auto parsed = slbhelper::parseCommandLine(int(cargv.size()), cargv.data(), &parseError);
                QVERIFY2(parsed.has_value(), qPrintable(j + QLatin1Char(' ') + QString::fromStdString(parseError)));
                QCOMPARE(int(parsed->items.size()), int(r.items.size()));
                QCOMPARE(parsed->tty, r.tty);
                QCOMPARE(QString::fromStdString(parsed->method), r.method);
                for (int i = 0; i < int(parsed->items.size()); ++i) {
                    QStringList argv;
                    for (const std::string &w : parsed->items.at(size_t(i)).argv) {
                        argv << QString::fromStdString(w);
                    }
                    QVERIFY2(argv == r.items.at(i).argv, qPrintable(j));
                    QVERIFY2(parsed->items.at(size_t(i)).itemArgIndex == r.items.at(i).itemArgIndex, qPrintable(j));
                    QVERIFY2(parsed->items.at(size_t(i)).gui == r.items.at(i).display.enabled, qPrintable(j));
                    QVERIFY2(parsed->items.at(size_t(i)).dangerousEnv == r.items.at(i).allowDangerousEnv, qPrintable(j));
                }
                QVERIFY2(r.method != QLatin1String("sudo") || r.tty, qPrintable(j));
                if (r.tty) {
                    QVERIFY2(words == r.elevatorArgv, qPrintable(j));
                }
            }

            // I-5 unit names
            QStringList names;
            if (!p.primary.name.isEmpty()) {
                names << p.primary.name;
            }
            if (!root) {
                names << p.trackedUnit;
            }
            names << unitNamesIn(words).filter(QStringLiteral("app-superlaunchbox-"));
            const QString iid = b.in.item.itemId;
            for (const QString &n : names) {
                const auto parsed = UnitNames::parse(n);
                QVERIFY2(parsed.has_value(), qPrintable(j + QLatin1Char(' ') + n));
                QVERIFY2(parsed->token == kTok && parsed->itemId == iid, qPrintable(j + QLatin1Char(' ') + n));
                QVERIFY2(parsed->runId == (b.in.settings.singleInstance ? QString() : kRid), qPrintable(j + QLatin1Char(' ') + n));
            }
            if (root) {
                const auto parsed = UnitNames::parse(p.trackedUnit);
                QVERIFY2(parsed && parsed->type == UnitNames::Parsed::Type::RootScope && parsed->itemId == iid, qPrintable(j));
            }

            // I-6 locations
            QVERIFY2(p.runDir.startsWith(b.ctx.paths.runtimeBase + QLatin1Char('/') + kTok + QStringLiteral("/runs/")), qPrintable(j));
            if (!p.logPath.isEmpty()) {
                QVERIFY2(p.logPath.startsWith(b.ctx.paths.stateBase + QLatin1Char('/') + kTok + QStringLiteral("/logs/") + iid + QLatin1Char('/')), qPrintable(j));
            }

            // I-7 unit basics
            if (!p.primary.name.isEmpty()) {
                QCOMPARE(p.primary.type, QStringLiteral("exec"));
                QCOMPARE(p.primary.exitType, QStringLiteral("cgroup"));
            }
            if (!launch.isEmpty() && !root) {
                QVERIFY2(words.contains(QStringLiteral("Type=exec")) && words.contains(QStringLiteral("ExitType=cgroup"))
                             && words.contains(QStringLiteral("--expand-environment=no")),
                         qPrintable(j));
            }

            // I-8 no "sh -c" from the builder
            for (const QStringList &argv : {p.displayArgv, p.primary.execArgv, p.elevated ? p.elevated->elevatorArgv : QStringList()}) {
                for (int i = 0; i + 1 < argv.size(); ++i) {
                    const QString base = argv.at(i).section(QLatin1Char('/'), -1);
                    QVERIFY2(!((base == QLatin1String("sh") || base == QLatin1String("bash")) && argv.at(i + 1) == QLatin1String("-c")), qPrintable(j));
                }
            }

            // I-9 root plans
            if (root) {
                QVERIFY2(p.primary.restart.isEmpty(), qPrintable(j));
                QVERIFY2(p.journalIdentifier.isEmpty(), qPrintable(j));
                for (const RootItemSpec &r : p.elevated->items) {
                    for (const QString &e : r.env) {
                        const QString n = e.section(QLatin1Char('='), 0, 0);
                        QVERIFY2(n != QLatin1String("DBUS_SESSION_BUS_ADDRESS") && n != QLatin1String("PATH") && n != QLatin1String("HOME"), qPrintable(j + QLatin1Char(' ') + e));
                    }
                }
            }

            // I-10 user plans: no drop-list name (the activation token is the one EnvBuilder sets)
            const QStringList drop = EnvBuilder::dropList();
            QStringList envs = p.primary.environment;
            if (!root && term) {
                for (int i = 0; i + 1 < words.size(); ++i) {
                    if (words.at(i) == QLatin1String("-E")) {
                        envs << words.at(i + 1);
                    }
                }
            }
            for (const QString &e : envs) {
                const QString n = e.section(QLatin1Char('='), 0, 0);
                if (n == QLatin1String("XDG_ACTIVATION_TOKEN")) {
                    QVERIFY2(e == QStringLiteral("XDG_ACTIVATION_TOKEN=") + kToken, qPrintable(j));
                    continue;
                }
                QVERIFY2(!drop.contains(n), qPrintable(j + QLatin1Char(' ') + n));
            }

            // I-11 headless: no display variables (unless Xvfb provides them) and no token
            if (p.mode == QLatin1String("headless")) {
                QStringList env = root ? p.elevated->items.first().env : p.primary.environment;
                for (const QString &e : env) {
                    QVERIFY2(!e.startsWith(QLatin1String("DISPLAY=")) && !e.startsWith(QLatin1String("XDG_ACTIVATION_TOKEN=")), qPrintable(j + QLatin1Char(' ') + e));
                    QVERIFY2(!e.startsWith(QLatin1String("WAYLAND_DISPLAY=")) || e == QLatin1String("WAYLAND_DISPLAY=superlaunchbox-no-display"), qPrintable(j));
                }
                if (!root) {
                    QVERIFY2(p.primary.unsetEnvironment.contains(QStringLiteral("DISPLAY")), qPrintable(j));
                }
                if (root) {
                    QVERIFY2(!p.elevated->items.first().display.enabled, qPrintable(j));
                }
            }
        }
        // the space reaches every plan kind and a fair share of valid plans
        QVERIFY(kinds.value(int(LaunchPlan::Kind::UserUnit)) > 50);
        QVERIFY(kinds.value(int(LaunchPlan::Kind::Terminal)) > 20);
        QVERIFY(kinds.value(int(LaunchPlan::Kind::Elevated)) > 50);
        QVERIFY(kinds.value(int(LaunchPlan::Kind::ElevatedTerminal)) > 10);
        QVERIFY(kinds.value(int(LaunchPlan::Kind::OpenUrl)) > 10);
        QVERIFY(invalid < cases.size() / 2);
    }
};

QTEST_GUILESS_MAIN(TestCommandBuilderMatrix)
#include "tst_commandbuilder_matrix.moc"
