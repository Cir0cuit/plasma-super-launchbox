// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_commandbuilder: Examples 1–13 as golden data (the UnitSpec that FakeSystemdClient records,
// launch.sh / chain.sh bytes, elevator argv and environment), a matrix with one row per invalid or
// adjusted combination plus two-cause rows proving "first Block wins", the elevation forms,
// quoting through every plan kind (generated scripts parsed back with KShell::splitArgs),
// runOptions, single-instance names and activation-token placement.
//
// The examples use alice (uid 1000, home /home/alice) through fakeTools() and fixed Paths. The
// tests set the item ids on the ItemInfo, except Example 13's chain id, which is computed
// (sha1("chain:5c1e9a3f") = 6882e046018d).

#include <QObject>
#include <QTest>
#include <QTimeZone>

#include <KShell>

#include <functional>
#include <vector>

#include "apicheck.h"
#include "chainscript.h"
#include "commandbuilder.h"
#include "fakesystemd.h"
#include "fixtures.h"
#include "loginunit.h"
#include "systemdclient.h"
#include "unitnames.h"

using namespace SLB;

namespace
{
const QString kTok = QStringLiteral("k3x9q2ma");
const QString kActivation = QStringLiteral("act-token-42");
const QString kHelper = QStringLiteral("/usr/local/libexec/superlaunchbox/slb-root-helper");
const QString kHelperNoPasswd = QStringLiteral("/usr/local/libexec/superlaunchbox/slb-root-helper-nopasswd");
const QString kWrap = QStringLiteral("/usr/local/libexec/superlaunchbox/slb-run");
const QString kState = QStringLiteral("/home/alice/.local/state/superlaunchbox");
const QString kRB = QStringLiteral("/run/user/1000/superlaunchbox");

Paths alicePaths()
{
    Paths p;
    p.runtimeBase = kRB;
    p.stateBase = kState;
    p.cacheBase = QStringLiteral("/home/alice/.cache/superlaunchbox");
    p.unitDir = QStringLiteral("/home/alice/.config/systemd/user");
    p.dataBase = QStringLiteral("/home/alice/.local/share/superlaunchbox");
    p.helper = kHelper;
    p.helperNoPasswd = kHelperNoPasswd;
    p.runWrapper = kWrap;
    p.probe = QStringLiteral("/usr/local/libexec/superlaunchbox/slb-probe");
    return p;
}

QProcessEnvironment aliceEnv()
{
    QProcessEnvironment e;
    e.insert(QStringLiteral("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("unix:path=/run/user/1000/bus"));
    e.insert(QStringLiteral("DISPLAY"), QStringLiteral(":0"));
    e.insert(QStringLiteral("HOME"), QStringLiteral("/home/alice"));
    e.insert(QStringLiteral("LANG"), QStringLiteral("en_US.UTF-8"));
    e.insert(QStringLiteral("PATH"), QStringLiteral("/usr/local/bin:/usr/bin:/bin"));
    e.insert(QStringLiteral("USER"), QStringLiteral("alice"));
    e.insert(QStringLiteral("WAYLAND_DISPLAY"), QStringLiteral("wayland-0"));
    e.insert(QStringLiteral("XAUTHORITY"), QStringLiteral("/run/user/1000/xauth_AbCdEf"));
    e.insert(QStringLiteral("XDG_RUNTIME_DIR"), QStringLiteral("/run/user/1000"));
    // never passed on to programs
    e.insert(QStringLiteral("INVOCATION_ID"), QStringLiteral("0f1e2d3c"));
    e.insert(QStringLiteral("JOURNAL_STREAM"), QStringLiteral("8:4242"));
    e.insert(QStringLiteral("SHLVL"), QStringLiteral("0"));
    e.insert(QStringLiteral("PWD"), QStringLiteral("/home/alice"));
    return e;
}

/// The environment a program gets from aliceEnv(), with additions ("NAME=value") and removals
/// (names), sorted by name.
QStringList envWith(const QStringList &add = {}, const QStringList &remove = {})
{
    QMap<QString, QString> m;
    const QProcessEnvironment e = aliceEnv();
    for (const QString &k : e.keys()) {
        if (!QStringList({QStringLiteral("INVOCATION_ID"), QStringLiteral("JOURNAL_STREAM"), QStringLiteral("SHLVL"), QStringLiteral("PWD")}).contains(k)) {
            m.insert(k, e.value(k));
        }
    }
    for (const QString &a : add) {
        m.insert(a.section(QLatin1Char('='), 0, 0), a.section(QLatin1Char('='), 1));
    }
    for (const QString &r : remove) {
        m.remove(r);
    }
    QStringList out;
    for (auto it = m.constBegin(); it != m.constEnd(); ++it) {
        out << it.key() + QLatin1Char('=') + it.value();
    }
    return out;
}

QDateTime utc(int y, int mo, int d, int h, int mi, int s)
{
    return QDateTime(QDate(y, mo, d), QTime(h, mi, s), QTimeZone::UTC);
}

BuildContext ctxFor(const QString &rid, const QDateTime &now = utc(2026, 10, 19, 12, 30, 5))
{
    BuildContext c;
    c.token = kTok;
    c.runId = rid;
    c.paths = alicePaths();
    c.tools = Test::fakeTools();
    c.baseEnv = aliceEnv();
    c.activationToken = kActivation;
    c.nowUtc = now;
    return c;
}

EffectiveSettings defaults(const QString &mode = QStringLiteral("detached"))
{
    EffectiveSettings s;
    s.runModeConfigured = QStringLiteral("auto");
    s.runMode = mode;
    s.terminalApp = QStringLiteral("default");
    s.terminalHold = QStringLiteral("keepOnError");
    s.terminalHoldAction = QStringLiteral("prompt");
    s.headlessXvfbScreen = QStringLiteral("1920x1080x24");
    s.serviceRestart = QStringLiteral("no");
    s.logOutputConfigured = QStringLiteral("auto");
    s.logOutput = mode == QLatin1String("terminal") ? QStringLiteral("none") : mode == QLatin1String("service") ? QStringLiteral("journal") : QStringLiteral("file");
    s.unbufferedOutput = QStringLiteral("auto");
    s.elevationMethod = QStringLiteral("pkexec");
    s.inheritEnv = true;
    s.runner = QStringLiteral("auto");
    s.runnerConfigured = QStringLiteral("auto");
    s.wineDebug = QStringLiteral("-all");
    s.appImageMode = QStringLiteral("auto");
    s.ioClass = QStringLiteral("default");
    s.singleInstanceAction = QStringLiteral("ask");
    s.notify = QStringLiteral("failure");
    return s;
}

ItemInfo itemAt(const QString &path, Kind kind, const QString &iid, bool exec = true)
{
    ItemInfo it = Test::item(path, kind);
    it.itemId = iid;
    it.executable = exec;
    return it;
}

LaunchInput inputFor(const ItemInfo &it, const EffectiveSettings &s)
{
    LaunchInput in;
    in.item = it;
    in.settings = s;
    return in;
}

QString logOf(const QString &iid, const QString &stamp, const QString &rid)
{
    return kState + QStringLiteral("/k3x9q2ma/logs/") + iid + QLatin1Char('/') + stamp + QLatin1Char('-') + rid + QStringLiteral(".log");
}

QByteArray fileOf(const LaunchPlan &p, const QString &name)
{
    for (const FileToWrite &f : p.runDirFiles) {
        if (f.name == name) {
            return f.content;
        }
    }
    return QByteArray("<missing>");
}

/// What FakeSystemdClient records for a start: the tests assert these UnitSpec fields.
UnitSpec recorded(const UnitSpec &spec)
{
    Test::FakeSystemdClient fake;
    fake.startTransientUnit(spec, [](bool, const QString &, const QString &) {});
    return fake.calls.last().spec;
}

void compareSpec(const UnitSpec &actual, const UnitSpec &expected)
{
    const UnitSpec a = recorded(actual);
    QCOMPARE(a.name, expected.name);
    QCOMPARE(a.description, expected.description);
    QCOMPARE(a.slice, expected.slice);
    QCOMPARE(a.execArgv, expected.execArgv);
    QCOMPARE(a.type, expected.type);
    QCOMPARE(a.exitType, expected.exitType);
    QCOMPARE(a.remainAfterExit, expected.remainAfterExit);
    QCOMPARE(a.workingDirectory, expected.workingDirectory);
    QCOMPARE(a.environment, expected.environment);
    QCOMPARE(a.unsetEnvironment, expected.unsetEnvironment);
    QCOMPARE(a.standardInput, expected.standardInput);
    QCOMPARE(a.outputMode, expected.outputMode);
    QCOMPARE(a.outputFile, expected.outputFile);
    QCOMPARE(a.syslogIdentifier, expected.syslogIdentifier);
    QCOMPARE(a.timeoutStopUSec, expected.timeoutStopUSec);
    QCOMPARE(a.nice, expected.nice);
    QCOMPARE(a.ioClass, expected.ioClass);
    QCOMPARE(a.ioPriority, expected.ioPriority);
    QCOMPARE(a.cpuQuotaPerSecUSec, expected.cpuQuotaPerSecUSec);
    QCOMPARE(a.memoryMax, expected.memoryMax);
    QCOMPARE(a.memoryHigh, expected.memoryHigh);
    QCOMPARE(a.cpuWeight, expected.cpuWeight);
    QCOMPARE(a.restart, expected.restart);
    QCOMPARE(a.restartUSec, expected.restartUSec);
    QCOMPARE(a.startLimitIntervalUSec, expected.startLimitIntervalUSec);
    QCOMPARE(a.startLimitBurst, expected.startLimitBurst);
    QVERIFY(a == expected);
}

UnitSpec baseSpec(const QString &iid, const QString &rid, const QString &title)
{
    UnitSpec u;
    u.name = UnitNames::runUnit(kTok, iid, rid);
    u.description = QStringLiteral("Super Launchbox: ") + title;
    u.slice = QStringLiteral("app-superlaunchbox.slice");
    u.syslogIdentifier = QStringLiteral("slb-") + iid + QLatin1Char('-') + rid;
    return u;
}

/// The words after `"$@" -- ` (user terminal) or after the elevator line of launch.sh, parsed back.
QStringList execWords(const QByteArray &script)
{
    const QString s = QString::fromUtf8(script);
    const qsizetype at = s.indexOf(QLatin1String("\nexec "));
    if (at < 0) {
        return {};
    }
    QString line = s.mid(at + 6);
    if (line.endsWith(QLatin1Char('\n'))) {
        line.chop(1);
    }
    const qsizetype dollar = line.indexOf(QLatin1String("\"$@\" -- "));
    if (dollar >= 0) {
        KShell::Errors err;
        QStringList before = KShell::splitArgs(line.left(dollar), KShell::NoOptions, &err);
        before << QStringLiteral("\"$@\"") << QStringLiteral("--");
        return before + KShell::splitArgs(line.mid(dollar + 8), KShell::NoOptions, &err);
    }
    KShell::Errors err;
    return KShell::splitArgs(line, KShell::NoOptions, &err);
}

QString launchSh(const QString &rid, const QString &iid, const QString &prompt, const QString &cmd)
{
    return QStringLiteral("#!/bin/sh\n# Generated by Super Launchbox for run ") + rid + QStringLiteral(" of ") + iid
        + QStringLiteral(". Do not edit.\nexport SYSTEMD_ADJUST_TERMINAL_TITLE=0 SYSTEMD_TINT_BACKGROUND=0\nset --\n"
                         "if [ -n \"${COLORTERM-}\" ]; then set -- -E \"COLORTERM=$COLORTERM\"; fi\n")
        + (prompt.isEmpty() ? QString() : prompt + QLatin1Char('\n')) + QStringLiteral("exec ") + cmd + QLatin1Char('\n');
}

QString envOptions(const QStringList &set, const QStringList &unset)
{
    QStringList w;
    for (const QString &e : set) {
        w << QStringLiteral("-E") << e;
    }
    for (const QString &n : unset) {
        w << QStringLiteral("-p") << QStringLiteral("UnsetEnvironment=") + n;
    }
    return KShell::joinArgs(w);
}

LaunchInput example2()
{
    ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/backup.sh"), Kind::Shell, QStringLiteral("2b7e40f1c9a3"));
    it.hints.interpreter = QStringLiteral("/usr/bin/bash");
    it.hints.interpreterProgram = QStringLiteral("bash");
    it.hints.extension = QStringLiteral("sh");
    EffectiveSettings s = defaults(QStringLiteral("terminal"));
    s.terminalApp = QStringLiteral("konsole");
    s.args = {QStringLiteral("--full")};
    return inputFor(it, s);
}

LaunchInput example5()
{
    ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/indexer"), Kind::Elf, QStringLiteral("3f9a0c6e1d27"));
    EffectiveSettings s = defaults(QStringLiteral("service"));
    s.args = {QStringLiteral("--watch"), QStringLiteral("/home/alice/Documents")};
    s.nice = 10;
    s.ioClass = QStringLiteral("idle");
    s.cpuQuota = 50;
    s.memoryMax = QStringLiteral("2G");
    s.memoryHigh = QStringLiteral("1536M");
    s.serviceRestart = QStringLiteral("on-failure");
    s.serviceRestartSec = 5;
    return inputFor(it, s);
}

/// A strict reading of the helper's command-line grammar (the helper has its own parser).
bool parseHelperWords(const QStringList &w, QString *method, QString *socket, bool *tty, QString *hold, QList<RootItemSpec> *items)
{
    int i = 0;
    auto take = [&](const char *expected) {
        return i < w.size() && w.at(i++) == QLatin1String(expected);
    };
    if (!take("--proto") || i >= w.size() || w.at(i++) != QLatin1String("1") || !take("--method") || i >= w.size()) {
        return false;
    }
    *method = w.at(i++);
    if (!take("--channel") || i >= w.size()) {
        return false;
    }
    *socket = w.at(i++);
    *tty = false;
    if (i < w.size() && w.at(i) == QLatin1String("--tty")) {
        ++i;
        if (!take("--hold") || i >= w.size()) {
            return false;
        }
        *tty = true;
        *hold = w.at(i++);
    }
    int n = 0;
    while (i < w.size()) {
        if (!take("--item") || i + 4 > w.size() || w.at(i++) != QString::number(n)) {
            return false;
        }
        RootItemSpec r;
        const QString flags = w.at(i++);
        if (flags != QLatin1String("-")) {
            const QStringList f = flags.split(QLatin1Char(','));
            if (f != QStringList{QStringLiteral("gui")} && f != QStringList{QStringLiteral("dangerous-env")}
                && f != QStringList({QStringLiteral("gui"), QStringLiteral("dangerous-env")})) {
                return false;
            }
            r.display.enabled = f.contains(QStringLiteral("gui"));
            r.allowDangerousEnv = f.contains(QStringLiteral("dangerous-env"));
        }
        bool ok1 = false, ok2 = false;
        r.itemArgIndex = w.at(i++).toInt(&ok1);
        const int count = w.at(i++).toInt(&ok2);
        if (!ok1 || !ok2 || count < 1 || count > 1024 || r.itemArgIndex >= count || i + count > w.size()) {
            return false;
        }
        r.argv = w.mid(i, count);
        i += count;
        items->append(r);
        ++n;
    }
    return n > 0 && (!*tty || n == 1);
}

struct Row {
    const char *name;
    std::function<void(LaunchInput &, BuildContext &)> setup;
    LaunchPlan::Kind kind;
    QString error;
    QStringList notes;
};
}

class TestCommandBuilder : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    // ---------------------------------------------------------------- golden examples

    void example1DetachedElf()
    {
        LaunchInput in = inputFor(itemAt(QStringLiteral("/home/alice/Apps/inkview/inkview"), Kind::Elf, QStringLiteral("5d0c2e9a71b4")), defaults());
        in.item.scannedName = QStringLiteral("Inkview");
        in.item.hints.elfGui = true;
        const LaunchPlan p = CommandBuilder::build(in, ctxFor(QStringLiteral("8f3a1c27d94e0b65")));
        QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
        UnitSpec e = baseSpec(QStringLiteral("5d0c2e9a71b4"), QStringLiteral("8f3a1c27d94e0b65"), QStringLiteral("Inkview"));
        e.execArgv = {QStringLiteral("/home/alice/Apps/inkview/inkview")};
        e.remainAfterExit = true;
        e.workingDirectory = QStringLiteral("/home/alice/Apps/inkview");
        e.environment = envWith({QStringLiteral("XDG_ACTIVATION_TOKEN=") + kActivation});
        e.outputMode = QStringLiteral("file");
        e.outputFile = logOf(QStringLiteral("5d0c2e9a71b4"), QStringLiteral("20261019-143005"), QStringLiteral("8f3a1c27d94e0b65"));
        compareSpec(p.primary, e);
        QCOMPARE(p.trackedUnit, e.name);
        QCOMPARE(p.logPath, e.outputFile);
        QCOMPARE(p.journalIdentifier, QString());
        QCOMPARE(p.runDir, kRB + QStringLiteral("/k3x9q2ma/runs/8f3a1c27d94e0b65"));
        QCOMPARE(p.logHeader,
                 QByteArray("# Super Launchbox · Inkview\n# run 8f3a1c27d94e0b65 · started 2026-10-19 14:30:05 CEST · mode detached\n"
                            "# command: /home/alice/Apps/inkview/inkview\n# working directory: /home/alice/Apps/inkview\n# ----\n"));
        QCOMPARE(p.stopTimeoutSec, 10);
        QCOMPARE(p.hold, QString());
        QCOMPARE(p.outerUnit, QString());
        QVERIFY(p.runDirFiles.isEmpty());
        QVERIFY(!p.elevated);
        QVERIFY(!p.elevatedRun);
        QCOMPARE(p.itemName, QStringLiteral("Inkview"));
        QCOMPARE(p.mode, QStringLiteral("detached"));
        QVERIFY(p.warnings.isEmpty());
    }

    void example1Properties()
    {
        // The D-Bus mapping (UnitProperties::fromSpec).
        LaunchInput in = inputFor(itemAt(QStringLiteral("/home/alice/Apps/inkview/inkview"), Kind::Elf, QStringLiteral("5d0c2e9a71b4")), defaults());
        const LaunchPlan p = CommandBuilder::build(in, ctxFor(QStringLiteral("8f3a1c27d94e0b65")));
        QStringList names;
        for (const auto &prop : UnitProperties::fromSpec(p.primary)) {
            names << prop.name;
        }
        QCOMPARE(names,
                 QStringList({QStringLiteral("Description"), QStringLiteral("Slice"), QStringLiteral("ExecStartEx"), QStringLiteral("Type"),
                              QStringLiteral("ExitType"), QStringLiteral("RemainAfterExit"), QStringLiteral("WorkingDirectory"), QStringLiteral("Environment"),
                              QStringLiteral("StandardInput"), QStringLiteral("StandardOutputFileToAppend"), QStringLiteral("StandardErrorFileToAppend"),
                              QStringLiteral("SyslogIdentifier"), QStringLiteral("TimeoutStopUSec")}));
    }

    void example2Terminal()
    {
        const QString rid = QStringLiteral("41d09e6b7a2c58f3");
        const QString iid = QStringLiteral("2b7e40f1c9a3");
        const QString runDir = kRB + QStringLiteral("/k3x9q2ma/runs/") + rid;
        const LaunchPlan p = CommandBuilder::build(example2(), ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::Terminal);
        UnitSpec outer;
        outer.name = UnitNames::terminalOuterUnit(kTok, iid, rid);
        outer.description = QStringLiteral("Super Launchbox: backup.sh (terminal)");
        outer.slice = QStringLiteral("app-superlaunchbox.slice");
        outer.execArgv = {QStringLiteral("/usr/bin/konsole"), QStringLiteral("--separate"), QStringLiteral("--workdir"), QStringLiteral("/home/alice/bin"),
                          QStringLiteral("-p"), QStringLiteral("tabtitle=backup.sh"), QStringLiteral("-e"), kWrap, runDir};
        outer.remainAfterExit = false;
        outer.workingDirectory = QStringLiteral("/home/alice/bin");
        outer.environment = envWith({QStringLiteral("XDG_ACTIVATION_TOKEN=") + kActivation});
        outer.outputMode = QStringLiteral("file");
        outer.outputFile = runDir + QStringLiteral("/term.log");
        outer.syslogIdentifier = QStringLiteral("slb-2b7e40f1c9a3-41d09e6b7a2c58f3-term");
        compareSpec(p.primary, outer);
        QCOMPARE(p.outerUnit, outer.name);
        QCOMPARE(p.trackedUnit, UnitNames::runUnit(kTok, iid, rid));
        QCOMPARE(p.hold, QStringLiteral("onerror"));
        QCOMPARE(p.logPath, QString());
        QCOMPARE(p.logHeader, QByteArray());
        QCOMPARE(p.runDir, runDir);
        QCOMPARE(p.runDirFiles.size(), 3);
        QCOMPARE(p.runDirFiles.at(0).name, QStringLiteral("hold"));
        QCOMPARE(p.runDirFiles.at(0).content, QByteArray("onerror\n"));
        QCOMPARE(p.runDirFiles.at(1).name, QStringLiteral("holdaction"));
        QCOMPARE(p.runDirFiles.at(1).content, QByteArray("prompt\n"));
        QCOMPARE(p.runDirFiles.at(2).name, QStringLiteral("launch.sh"));
        for (const FileToWrite &f : p.runDirFiles) {
            QCOMPARE(f.mode, 0600);
        }
        const QString cmd = QStringLiteral("/usr/bin/systemd-run --user --pty --quiet --expand-environment=no "
                                           "--unit=app-superlaunchbox-k3x9q2ma_2b7e40f1c9a3@41d09e6b7a2c58f3.service "
                                           "'--description=Super Launchbox: backup.sh' --slice=app-superlaunchbox.slice --working-directory=/home/alice/bin "
                                           "-p Type=exec -p ExitType=cgroup -p TimeoutStopSec=90 ")
            + envOptions(envWith(), {QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("XDG_ACTIVATION_TOKEN")})
            + QStringLiteral(" -p SyslogIdentifier=slb-2b7e40f1c9a3-41d09e6b7a2c58f3 \"$@\" -- /home/alice/bin/backup.sh --full");
        QCOMPARE(QString::fromUtf8(fileOf(p, QStringLiteral("launch.sh"))), launchSh(rid, iid, QString(), cmd));
        QVERIFY(cmd.contains(QStringLiteral("-E DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus -E DISPLAY=:0 -E HOME=/home/alice ")));
        QCOMPARE(p.displayArgv, QStringList({QStringLiteral("/home/alice/bin/backup.sh"), QStringLiteral("--full")}));
    }

    void example3HeadlessVenv()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/tools/scrape/scrape.py"), Kind::Script, QStringLiteral("a41c7e2d9b03"), false);
        it.hints.interpreter = QStringLiteral("/usr/bin/env");
        it.hints.interpreterArg = QStringLiteral("python3");
        it.hints.interpreterProgram = QStringLiteral("python3");
        it.hints.extension = QStringLiteral("py");
        it.hints.venvPath = QStringLiteral("/home/alice/tools/scrape/.venv");
        EffectiveSettings s = defaults(QStringLiteral("headless"));
        s.headlessOffscreenToolkits = true;
        s.pythonVenv = QStringLiteral("/home/alice/tools/scrape/.venv");
        LaunchInput in = inputFor(it, s);
        in.extraArgs = {QStringLiteral("--pages"), QStringLiteral("3"), QStringLiteral("new items")};
        const QString rid = QStringLiteral("0d5b8e1f2a4c6973");
        const LaunchPlan p = CommandBuilder::build(in, ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
        UnitSpec e = baseSpec(QStringLiteral("a41c7e2d9b03"), rid, QStringLiteral("scrape.py"));
        e.execArgv = {QStringLiteral("/home/alice/tools/scrape/.venv/bin/python"), QStringLiteral("/home/alice/tools/scrape/scrape.py"), QStringLiteral("--pages"),
                      QStringLiteral("3"), QStringLiteral("new items")};
        e.workingDirectory = QStringLiteral("/home/alice/tools/scrape");
        e.environment = envWith({QStringLiteral("PATH=/home/alice/tools/scrape/.venv/bin:/usr/local/bin:/usr/bin:/bin"), QStringLiteral("PYTHONUNBUFFERED=1"),
                                 QStringLiteral("QT_QPA_PLATFORM=offscreen"), QStringLiteral("SDL_VIDEODRIVER=dummy"),
                                 QStringLiteral("VIRTUAL_ENV=/home/alice/tools/scrape/.venv"), QStringLiteral("WAYLAND_DISPLAY=superlaunchbox-no-display"),
                                 QStringLiteral("XDG_SESSION_TYPE=tty")},
                                {QStringLiteral("DISPLAY"), QStringLiteral("XAUTHORITY")});
        e.unsetEnvironment = {QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("DISPLAY"), QStringLiteral("PYTHONHOME"), QStringLiteral("XAUTHORITY"),
                              QStringLiteral("XDG_ACTIVATION_TOKEN")};
        e.outputMode = QStringLiteral("file");
        e.outputFile = logOf(QStringLiteral("a41c7e2d9b03"), QStringLiteral("20261019-143005"), rid);
        compareSpec(p.primary, e);
    }

    void example4Xvfb()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/Apps/Shotwise-2.1-x86_64.AppImage"), Kind::AppImage, QStringLiteral("c8e2f05b7a91"));
        it.hints.appImageType = 2;
        it.hints.appImageRuntime = QStringLiteral("static");
        EffectiveSettings s = defaults(QStringLiteral("headless"));
        s.headlessXvfb = true;
        s.args = {QStringLiteral("--export"), QStringLiteral("/home/alice/Pictures/in")};
        BuildContext c = ctxFor(QStringLiteral("7b3d9f0e2c1a4856"));
        c.tools.fusermount = false;
        const LaunchPlan p = CommandBuilder::build(inputFor(it, s), c);
        QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
        const QStringList argv = {QStringLiteral("/usr/bin/xvfb-run"), QStringLiteral("-a"), QStringLiteral("-s"), QStringLiteral("-screen 0 1920x1080x24 -nolisten tcp"),
                                  QStringLiteral("/home/alice/Apps/Shotwise-2.1-x86_64.AppImage"), QStringLiteral("--export"),
                                  QStringLiteral("/home/alice/Pictures/in")};
        QCOMPARE(p.primary.execArgv, argv);
        QCOMPARE(p.displayArgv, argv);
        QCOMPARE(p.primary.workingDirectory, QStringLiteral("/home/alice/Apps"));
        QCOMPARE(p.primary.environment,
                 envWith({QStringLiteral("APPIMAGE_EXTRACT_AND_RUN=1"), QStringLiteral("ELECTRON_OZONE_PLATFORM_HINT=x11"), QStringLiteral("GDK_BACKEND=x11"),
                          QStringLiteral("QT_QPA_PLATFORM=xcb"), QStringLiteral("SDL_VIDEODRIVER=x11"), QStringLiteral("WAYLAND_DISPLAY=superlaunchbox-no-display"),
                          QStringLiteral("XDG_SESSION_TYPE=x11")},
                         {QStringLiteral("DISPLAY"), QStringLiteral("XAUTHORITY")}));
        QCOMPARE(p.primary.unsetEnvironment,
                 QStringList({QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("DISPLAY"), QStringLiteral("XAUTHORITY"), QStringLiteral("XDG_ACTIVATION_TOKEN")}));
        QCOMPARE(p.warnings, QStringList{QStringLiteral("N05")});
    }

    void example5Service()
    {
        const QString rid = QStringLiteral("e1a7c3954b0d2f68");
        BuildContext c = ctxFor(rid);
        c.activationToken.clear();
        const LaunchPlan p = CommandBuilder::build(example5(), c);
        QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
        UnitSpec e = baseSpec(QStringLiteral("3f9a0c6e1d27"), rid, QStringLiteral("indexer"));
        e.execArgv = {QStringLiteral("/home/alice/bin/indexer"), QStringLiteral("--watch"), QStringLiteral("/home/alice/Documents")};
        e.workingDirectory = QStringLiteral("/home/alice/bin");
        e.environment = envWith();
        e.unsetEnvironment = {QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("XDG_ACTIVATION_TOKEN")};
        e.outputMode = QStringLiteral("journal");
        e.nice = 10;
        e.ioClass = 3;
        e.cpuQuotaPerSecUSec = 500000;
        e.memoryMax = 2147483648ULL;
        e.memoryHigh = 1610612736ULL;
        e.restart = QStringLiteral("on-failure");
        e.restartUSec = 5000000;
        e.startLimitIntervalUSec = 60000000;
        e.startLimitBurst = 3;
        compareSpec(p.primary, e);
        QCOMPARE(p.journalIdentifier, QStringLiteral("slb-3f9a0c6e1d27-e1a7c3954b0d2f68"));
        QCOMPARE(p.logPath, QString());
        QCOMPARE(p.logHeader, QByteArray());
    }

    void example6RootPkexec()
    {
        ItemInfo it = itemAt(QStringLiteral("/usr/local/sbin/fix-perms.sh"), Kind::Shell, QStringLiteral("9e1f3a7c0b52"));
        it.hints.interpreter = QStringLiteral("/bin/sh");
        it.hints.interpreterProgram = QStringLiteral("sh");
        EffectiveSettings s = defaults();
        s.runAsRoot = true;
        s.args = {QStringLiteral("/srv/share")};
        LaunchInput in = inputFor(it, s);
        in.pin = RootItemSpec::Pin{QStringLiteral("ab12"), 2049, 77, 512, 1, 2};
        const QString rid = QStringLiteral("c2a8f0e14d6b3975");
        const LaunchPlan p = CommandBuilder::build(in, ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::Elevated);
        QVERIFY(p.elevatedRun);
        QCOMPARE(p.trackedUnit, QStringLiteral("superlaunchbox-alice-k3x9q2ma_9e1f3a7c0b52-c2a8f0e14d6b3975.scope"));
        QVERIFY(p.elevated.has_value());
        const ElevatedRequest &r = *p.elevated;
        QCOMPARE(r.method, QStringLiteral("pkexec"));
        QVERIFY(!r.tty);
        QCOMPARE(r.socketPath, QStringLiteral("/run/user/1000/superlaunchbox/root-c2a8f0e14d6b3975.sock"));
        QCOMPARE(r.elevatorArgv,
                 QStringList({QStringLiteral("/usr/bin/pkexec"), QStringLiteral("--disable-internal-agent"), kHelper, QStringLiteral("--proto"), QStringLiteral("1"),
                              QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"),
                              QStringLiteral("/run/user/1000/superlaunchbox/root-c2a8f0e14d6b3975.sock"), QStringLiteral("--item"), QStringLiteral("0"),
                              QStringLiteral("-"), QStringLiteral("0"), QStringLiteral("2"), QStringLiteral("/usr/local/sbin/fix-perms.sh"),
                              QStringLiteral("/srv/share")}));
        QCOMPARE(r.elevatorEnv, QStringList{QStringLiteral("LANG=en_US.UTF-8")});
        QCOMPARE(r.items.size(), 1);
        const RootItemSpec &i = r.items.first();
        QCOMPARE(i.argv, QStringList({QStringLiteral("/usr/local/sbin/fix-perms.sh"), QStringLiteral("/srv/share")}));
        QCOMPARE(i.itemArgIndex, 0);
        QCOMPARE(i.env, QStringList{QStringLiteral("LANG=en_US.UTF-8")});
        QCOMPARE(i.cwd, QStringLiteral("/usr/local/sbin"));
        QCOMPARE(i.unitSuffix, QStringLiteral("k3x9q2ma_9e1f3a7c0b52-c2a8f0e14d6b3975"));
        QCOMPARE(i.description, QStringLiteral("Super Launchbox: fix-perms.sh"));
        QVERIFY(!i.display.enabled);
        QVERIFY(i.pin.has_value());
        QCOMPARE(i.pin->sha256, QStringLiteral("ab12"));
        QCOMPARE(i.runId, rid);
        QCOMPARE(i.itemKey, it.key);
        QVERIFY(!i.allowDangerousEnv);
        QCOMPARE(p.logPath, logOf(QStringLiteral("9e1f3a7c0b52"), QStringLiteral("20261019-143005"), rid));
        QCOMPARE(p.logHeader,
                 QByteArray("# Super Launchbox · fix-perms.sh\n# run c2a8f0e14d6b3975 · started 2026-10-19 14:30:05 CEST · mode detached · as root via pkexec\n"
                            "# command: /usr/local/sbin/fix-perms.sh /srv/share\n# working directory: /usr/local/sbin\n# ----\n"));
        QVERIFY(p.runDirFiles.isEmpty());
    }

    void example7RootSudoTerminal()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/disk-health.sh"), Kind::Shell, QStringLiteral("61b0d4e8f2a7"));
        it.hints.interpreter = QStringLiteral("/bin/bash");
        it.hints.interpreterProgram = QStringLiteral("bash");
        EffectiveSettings s = defaults(QStringLiteral("terminal"));
        s.runAsRoot = true;
        s.elevationMethod = QStringLiteral("sudo");
        s.terminalApp = QStringLiteral("xterm");
        s.terminalHold = QStringLiteral("keep");
        s.args = {QStringLiteral("/dev/nvme0n1")};
        const QString rid = QStringLiteral("5a9c2e7f1b3d4068");
        const LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::ElevatedTerminal);
        QCOMPARE(p.trackedUnit, QStringLiteral("superlaunchbox-alice-k3x9q2ma_61b0d4e8f2a7-5a9c2e7f1b3d4068.scope"));
        QCOMPARE(p.primary.name, QStringLiteral("app-superlaunchbox-k3x9q2ma_61b0d4e8f2a7@5a9c2e7f1b3d4068-term.service"));
        QCOMPARE(p.primary.execArgv,
                 QStringList({QStringLiteral("/usr/bin/xterm"), QStringLiteral("-T"), QStringLiteral("disk-health.sh"), QStringLiteral("-e"), kWrap,
                              QStringLiteral("/run/user/1000/superlaunchbox/k3x9q2ma/runs/5a9c2e7f1b3d4068")}));
        QCOMPARE(p.primary.workingDirectory, QStringLiteral("/home/alice/bin"));
        QVERIFY(!p.primary.remainAfterExit);
        QCOMPARE(p.hold, QStringLiteral("always"));
        QCOMPARE(fileOf(p, QStringLiteral("hold")), QByteArray("always\n"));
        const QByteArray expected = "#!/bin/sh\n"
                                    "# Generated by Super Launchbox for run 5a9c2e7f1b3d4068 of 61b0d4e8f2a7. Do not edit.\n"
                                    "export SYSTEMD_ADJUST_TERMINAL_TITLE=0 SYSTEMD_TINT_BACKGROUND=0\n"
                                    "set --\n"
                                    "if [ -n \"${COLORTERM-}\" ]; then set -- -E \"COLORTERM=$COLORTERM\"; fi\n"
                                    "printf '%s\\n' 'Super Launchbox: disk-health.sh needs administrator rights.'\n"
                                    "exec /usr/bin/sudo -k -- /usr/local/libexec/superlaunchbox/slb-root-helper --proto 1 --method sudo --channel "
                                    "/run/user/1000/superlaunchbox/root-5a9c2e7f1b3d4068.sock --tty --hold always --item 0 - 0 2 "
                                    "/home/alice/bin/disk-health.sh /dev/nvme0n1\n";
        QCOMPARE(fileOf(p, QStringLiteral("launch.sh")), expected);
        QVERIFY(p.elevated->tty);
        QVERIFY(p.elevated->elevatorEnv.isEmpty());
        QCOMPARE(p.elevated->elevatorArgv.first(), QStringLiteral("/usr/bin/sudo"));
        QCOMPARE(p.logPath, QString());
    }

    void example8Wine()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/Games/drive_c/Program Files/Tool/tool.exe"), Kind::Exe, QStringLiteral("0c4f8a2e6b19"), false);
        it.hints.peSubsystem = QStringLiteral("gui");
        it.hints.peExtensionRole = QStringLiteral("exe");
        it.hints.winePrefix = QStringLiteral("/home/alice/Games");
        BuildContext c = ctxFor(QStringLiteral("2e6a0d4c8f1b3957"));
        c.tools.umuRun.clear();
        const LaunchPlan p = CommandBuilder::build(inputFor(it, defaults()), c);
        QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
        QCOMPARE(p.primary.execArgv,
                 QStringList({QStringLiteral("/usr/bin/wine"), QStringLiteral("/home/alice/Games/drive_c/Program Files/Tool/tool.exe")}));
        QCOMPARE(p.primary.workingDirectory, QStringLiteral("/home/alice/Games/drive_c/Program Files/Tool"));
        QCOMPARE(p.primary.environment, envWith({QStringLiteral("WINEDEBUG=-all"), QStringLiteral("WINEPREFIX=/home/alice/Games"),
                                                 QStringLiteral("XDG_ACTIVATION_TOKEN=") + kActivation}));
        QCOMPARE(p.primary.outputFile, logOf(QStringLiteral("0c4f8a2e6b19"), QStringLiteral("20261019-143005"), QStringLiteral("2e6a0d4c8f1b3957")));
    }

    void example9UmuAndProton()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/Downloads/setup.exe"), Kind::Exe, QStringLiteral("7d2b9f4a1c60"), false);
        it.hints.peExtensionRole = QStringLiteral("exe");
        EffectiveSettings s = defaults();
        s.runner = QStringLiteral("umu");
        s.protonPath = QStringLiteral("/home/alice/.steam/root/compatibilitytools.d/GE-Proton10-4");
        s.winePrefix = QStringLiteral("/home/alice/Games/prefixes/setup");
        LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("9f1c5a3e7b2d0864")));
        QCOMPARE(p.primary.execArgv, QStringList({QStringLiteral("/usr/bin/umu-run"), QStringLiteral("/home/alice/Downloads/setup.exe")}));
        QCOMPARE(p.primary.workingDirectory, QStringLiteral("/home/alice/Downloads"));
        QCOMPARE(p.primary.environment,
                 envWith({QStringLiteral("GAMEID=umu-default"), QStringLiteral("PROTONPATH=/home/alice/.steam/root/compatibilitytools.d/GE-Proton10-4"),
                          QStringLiteral("WINEDEBUG=-all"), QStringLiteral("WINEPREFIX=/home/alice/Games/prefixes/setup"),
                          QStringLiteral("XDG_ACTIVATION_TOKEN=") + kActivation}));
        s.runner = QStringLiteral("proton");
        s.protonPath = QStringLiteral("/home/alice/.steam/root/steamapps/common/Proton 9.0");
        p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("9f1c5a3e7b2d0864")));
        QCOMPARE(p.primary.execArgv, QStringList({QStringLiteral("/home/alice/.steam/root/steamapps/common/Proton 9.0/proton"), QStringLiteral("waitforexitandrun"),
                                                  QStringLiteral("/home/alice/Downloads/setup.exe")}));
        QCOMPARE(p.primary.environment,
                 envWith({QStringLiteral("STEAM_COMPAT_CLIENT_INSTALL_PATH=/home/alice/.local/share/Steam"),
                          QStringLiteral("STEAM_COMPAT_DATA_PATH=/home/alice/Games/prefixes/setup"), QStringLiteral("WINEDEBUG=-all"),
                          QStringLiteral("XDG_ACTIVATION_TOKEN=") + kActivation}));
        // Proton does not create that folder itself: RunTracker (or the login unit's sync) does
        QCOMPARE(p.neededDirs, QStringList{QStringLiteral("/home/alice/Games/prefixes/setup")});
        const LaunchInput background = inputFor(it, s);
        s.runMode = QStringLiteral("terminal");
        const LaunchInput terminal = inputFor(it, s);
        p = CommandBuilder::build(terminal, ctxFor(QStringLiteral("9f1c5a3e7b2d0864")));
        QCOMPARE(p.kind, LaunchPlan::Kind::Terminal);
        QCOMPARE(p.neededDirs, QStringList{QStringLiteral("/home/alice/Games/prefixes/setup")});
        ChainDef chain;
        chain.id = QStringLiteral("5c1e9a3f");
        chain.name = QStringLiteral("Install");
        for (const QString &window : {QStringLiteral("background"), QStringLiteral("terminal")}) {
            chain.window = window;
            p = CommandBuilder::buildChain(chain, {example2(), background}, ctxFor(QStringLiteral("0a2c4e6f8b1d3957")));
            QCOMPARE(p.kind, LaunchPlan::Kind::Chain);
            QCOMPARE(p.neededDirs, QStringList{QStringLiteral("/home/alice/Games/prefixes/setup")});
        }
        // the variable alone, without Proton, asks for nothing
        s.runner = QStringLiteral("wine");
        s.env.insert(QStringLiteral("STEAM_COMPAT_DATA_PATH"), QStringLiteral("/home/alice/x"));
        QVERIFY(CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("9f1c5a3e7b2d0864"))).neededDirs.isEmpty());
    }

    void example10DesktopTerminal()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/Desktop/htop.desktop"), Kind::Desktop, QStringLiteral("e5a3c1f7092b"));
        it.scannedName = QStringLiteral("htop");
        it.hints.desktopTerminal = true;
        it.hints.defaultMode = QStringLiteral("terminal");
        EffectiveSettings s = defaults(QStringLiteral("terminal"));
        s.terminalHold = QStringLiteral("close");
        LaunchInput in = inputFor(it, s);
        in.desktopArgv = {QStringLiteral("/usr/bin/htop"), QStringLiteral("-d"), QStringLiteral("10")};
        in.desktopWorkDir = QStringLiteral("/tmp");
        const QString rid = QStringLiteral("3c7e1a5f9d0b2846");
        const LaunchPlan p = CommandBuilder::build(in, ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::Terminal);
        QCOMPARE(p.primary.execArgv,
                 QStringList({QStringLiteral("/usr/bin/konsole"), QStringLiteral("--separate"), QStringLiteral("--workdir"), QStringLiteral("/tmp"), QStringLiteral("-p"),
                              QStringLiteral("tabtitle=htop"), QStringLiteral("-e"), kWrap, QStringLiteral("/run/user/1000/superlaunchbox/k3x9q2ma/runs/3c7e1a5f9d0b2846")}));
        QCOMPARE(p.primary.workingDirectory, QStringLiteral("/tmp"));
        QCOMPARE(fileOf(p, QStringLiteral("hold")), QByteArray("never\n"));
        const QString cmd = QStringLiteral("/usr/bin/systemd-run --user --pty --quiet --expand-environment=no "
                                           "--unit=app-superlaunchbox-k3x9q2ma_e5a3c1f7092b@3c7e1a5f9d0b2846.service "
                                           "'--description=Super Launchbox: htop' --slice=app-superlaunchbox.slice --working-directory=/tmp "
                                           "-p Type=exec -p ExitType=cgroup -p TimeoutStopSec=90 ")
            + envOptions(envWith(), {QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("XDG_ACTIVATION_TOKEN")})
            + QStringLiteral(" -p SyslogIdentifier=slb-e5a3c1f7092b-3c7e1a5f9d0b2846 \"$@\" -- /usr/bin/htop -d 10");
        QCOMPARE(QString::fromUtf8(fileOf(p, QStringLiteral("launch.sh"))), launchSh(rid, QStringLiteral("e5a3c1f7092b"), QString(), cmd));
    }

    void example11Flatpak()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/Downloads/org.example.Notes.flatpakref"), Kind::FlatpakRef, QStringLiteral("4a8e2c6f0d13"), false);
        it.hints.flatpakAppId = QStringLiteral("org.example.Notes");
        it.hints.flatpakBranch = QStringLiteral("stable");
        it.hints.flatpakInstalled = true;
        const QString rid = QStringLiteral("6d0b4f8a2c1e5379");
        LaunchPlan p = CommandBuilder::build(inputFor(it, defaults()), ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
        QCOMPARE(p.primary.execArgv,
                 QStringList({QStringLiteral("/usr/bin/flatpak"), QStringLiteral("run"), QStringLiteral("--branch=stable"), QStringLiteral("org.example.Notes")}));
        QCOMPARE(p.primary.workingDirectory, QStringLiteral("/home/alice"));
        // root is not possible for this kind (E11)
        EffectiveSettings root = defaults();
        root.runAsRoot = true;
        QCOMPARE(CommandBuilder::build(inputFor(it, root), ctxFor(rid)).error, QStringLiteral("E11"));
        // not installed: E08; "Install" = terminal run of the custom install command
        it.hints.flatpakInstalled = false;
        QCOMPARE(CommandBuilder::build(inputFor(it, defaults()), ctxFor(rid)).error, QStringLiteral("E08"));
        Test::TempTree tree;
        tree.write(QStringLiteral("bin/flatpak"), "#!/bin/sh\n", 0755);
        BuildContext c = ctxFor(rid);
        c.baseEnv.insert(QStringLiteral("PATH"), tree.path(QStringLiteral("bin")));
        EffectiveSettings install = defaults(QStringLiteral("terminal"));
        install.terminalHold = QStringLiteral("keepOnError");
        install.terminalHoldAction = QStringLiteral("prompt");
        install.runner = QStringLiteral("custom");
        install.customCommand = QStringLiteral("flatpak install --user --from {file}");
        p = CommandBuilder::build(inputFor(it, install), c);
        QCOMPARE(p.kind, LaunchPlan::Kind::Terminal);
        QCOMPARE(p.displayArgv, QStringList({tree.path(QStringLiteral("bin/flatpak")), QStringLiteral("install"), QStringLiteral("--user"), QStringLiteral("--from"),
                                             QStringLiteral("/home/alice/Downloads/org.example.Notes.flatpakref")}));
        QCOMPARE(p.hold, QStringLiteral("onerror"));
    }

    void example12RootRun0Display()
    {
        ItemInfo it = itemAt(QStringLiteral("/opt/apps/PartitionTool-x86_64.AppImage"), Kind::AppImage, QStringLiteral("b2f6a0e4c8d1"));
        it.hints.appImageType = 2;
        it.hints.appImageRuntime = QStringLiteral("static");
        EffectiveSettings s = defaults();
        s.runAsRoot = true;
        s.rootDisplay = true;
        s.elevationMethod = QStringLiteral("run0");
        const QString rid = QStringLiteral("1f5b9d3a7e0c2648");
        const LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::Elevated);
        const ElevatedRequest &r = *p.elevated;
        QCOMPARE(r.elevatorArgv,
                 QStringList({QStringLiteral("/usr/bin/run0"), QStringLiteral("--pipe"), QStringLiteral("--unit=superlaunchbox-alice-session-1f5b9d3a7e0c2648"),
                              QStringLiteral("--description=Super Launchbox root session"), QStringLiteral("--"), kHelper, QStringLiteral("--proto"),
                              QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("run0"), QStringLiteral("--channel"),
                              QStringLiteral("/run/user/1000/superlaunchbox/root-1f5b9d3a7e0c2648.sock"), QStringLiteral("--item"), QStringLiteral("0"),
                              QStringLiteral("gui"), QStringLiteral("0"), QStringLiteral("1"), QStringLiteral("/opt/apps/PartitionTool-x86_64.AppImage")}));
        QCOMPARE(r.elevatorEnv, QStringList({QStringLiteral("LANG=en_US.UTF-8"), QStringLiteral("PATH=/usr/local/bin:/usr/bin:/bin")}));
        const RootItemSpec &i = r.items.first();
        QCOMPARE(i.cwd, QStringLiteral("/opt/apps"));
        QCOMPARE(i.env, QStringList({QStringLiteral("APPIMAGE_EXTRACT_AND_RUN=1"), QStringLiteral("LANG=en_US.UTF-8"),
                                     QStringLiteral("XDG_ACTIVATION_TOKEN=") + kActivation}));
        QVERIFY(i.display.enabled);
        QCOMPARE(i.display.waylandAbs, QStringLiteral("/run/user/1000/wayland-0"));
        QCOMPARE(i.display.x11Display, QStringLiteral(":0"));
        QCOMPARE(i.display.xauthority, QStringLiteral("/run/user/1000/xauth_AbCdEf"));
        QVERIFY(!i.display.needsXhost);
        QCOMPARE(i.unitSuffix, QStringLiteral("k3x9q2ma_b2f6a0e4c8d1-1f5b9d3a7e0c2648"));
        QCOMPARE(p.trackedUnit, QStringLiteral("superlaunchbox-alice-k3x9q2ma_b2f6a0e4c8d1-1f5b9d3a7e0c2648.scope"));
        QVERIFY(p.warnings.contains(QStringLiteral("N05")));
        // no cookie file: xhost is needed
        BuildContext c = ctxFor(rid);
        c.tools.xauthority.clear();
        QVERIFY(CommandBuilder::build(inputFor(it, s), c).elevated->items.first().display.needsXhost);
        // an absolute WAYLAND_DISPLAY is kept; no Wayland gives ""
        c.tools.waylandDisplay = QStringLiteral("/run/user/1000/wl-sock");
        QCOMPARE(CommandBuilder::build(inputFor(it, s), c).elevated->items.first().display.waylandAbs, QStringLiteral("/run/user/1000/wl-sock"));
        c.tools.waylandDisplay.clear();
        QCOMPARE(CommandBuilder::build(inputFor(it, s), c).elevated->items.first().display.waylandAbs, QString());
    }

    void example13Chain()
    {
        ChainDef chain;
        chain.id = QStringLiteral("5c1e9a3f");
        chain.name = QStringLiteral("Nightly");
        chain.stopOnFailure = true;
        chain.window = QStringLiteral("background");
        LaunchInput step1 = example2(); // terminal → background with a log (N17)
        LaunchInput step2 = example5(); // restart dropped (N25), journal kept
        step2.settings.args = {QStringLiteral("--once")}; // ChainStep::hasArgs: the step's args replace the item's
        const QString rid = QStringLiteral("0a2c4e6f8b1d3957");
        BuildContext c = ctxFor(rid, utc(2026, 10, 20, 0, 0, 0));
        const LaunchPlan p = CommandBuilder::buildChain(chain, {step1, step2}, c);
        QCOMPARE(p.kind, LaunchPlan::Kind::Chain);
        const QString chainIid = UnitNames::itemId(QStringLiteral("chain:5c1e9a3f"));
        QCOMPARE(chainIid, QStringLiteral("6882e046018d"));
        const QString runDir = kRB + QStringLiteral("/k3x9q2ma/runs/") + rid;
        QCOMPARE(p.primary.name, UnitNames::runUnit(kTok, chainIid, rid));
        QCOMPARE(p.primary.execArgv, QStringList({QStringLiteral("/bin/sh"), runDir + QStringLiteral("/chain.sh")}));
        QVERIFY(p.primary.remainAfterExit);
        QCOMPARE(p.primary.outputFile, logOf(chainIid, QStringLiteral("20261020-020000"), rid));
        QCOMPARE(p.trackedUnit, p.primary.name);
        QCOMPARE(p.stepUnitPattern, QStringList{QStringLiteral("app-superlaunchbox-k3x9q2ma_*@0a2c4e6f8b1d3957-s*.service")});
        QVERIFY(p.warnings.contains(QStringLiteral("N17")));
        QVERIFY(p.warnings.contains(QStringLiteral("N25")));
        QCOMPARE(p.itemKey, QStringLiteral("chain:5c1e9a3f"));
        const QString unset = envOptions({}, {QStringLiteral("DESKTOP_STARTUP_ID"), QStringLiteral("XDG_ACTIVATION_TOKEN")});
        const QString s1log = logOf(QStringLiteral("2b7e40f1c9a3"), QStringLiteral("20261020-020000"), rid + QStringLiteral("-s1"));
        const QString expected = QStringLiteral("#!/bin/sh\n# Generated by Super Launchbox for chain 5c1e9a3f, run 0a2c4e6f8b1d3957. Do not edit.\n"
                                                "d=/run/user/1000/superlaunchbox/k3x9q2ma/runs/0a2c4e6f8b1d3957\n"
                                                "fail=0\n"
                                                "step() {  # step K NAME CMD...\n"
                                                "    k=$1; n=$2; shift 2\n"
                                                "    if [ -e \"$d/stop\" ]; then printf '%s stopped\\n' \"$k\" >> \"$d/steps\"; exit 130; fi\n"
                                                "    printf '[%s] %s\\n' \"$k\" \"$n\"\n"
                                                "    \"$@\"\n"
                                                "    rc=$?\n"
                                                "    printf '%s %s\\n' \"$k\" \"$rc\" >> \"$d/steps\"\n"
                                                "    printf '[%s] %s: exit %s\\n' \"$k\" \"$n\" \"$rc\"\n"
                                                "    [ \"$rc\" -eq 0 ] || fail=$rc\n"
                                                "}\n"
                                                "step 1 backup.sh /usr/bin/systemd-run --user --wait --quiet --expand-environment=no "
                                                "--unit=app-superlaunchbox-k3x9q2ma_2b7e40f1c9a3@0a2c4e6f8b1d3957-s1.service '--description=Super Launchbox: backup.sh' "
                                                "--slice=app-superlaunchbox.slice --working-directory=/home/alice/bin -p Type=exec -p ExitType=cgroup -p TimeoutStopSec=90 ")
            + envOptions(envWith(), {}) + QLatin1Char(' ') + unset + QStringLiteral(" -p StandardInput=null -p StandardOutput=append:") + s1log
            + QStringLiteral(" -p StandardError=append:") + s1log
            + QStringLiteral(" -p SyslogIdentifier=slb-2b7e40f1c9a3-0a2c4e6f8b1d3957-s1 -- /home/alice/bin/backup.sh --full\n"
                             "[ \"$fail\" -eq 0 ] || exit \"$fail\"\n"
                             "step 2 indexer /usr/bin/systemd-run --user --wait --quiet --expand-environment=no "
                             "--unit=app-superlaunchbox-k3x9q2ma_3f9a0c6e1d27@0a2c4e6f8b1d3957-s2.service '--description=Super Launchbox: indexer' "
                             "--slice=app-superlaunchbox.slice --working-directory=/home/alice/bin -p Type=exec -p ExitType=cgroup -p TimeoutStopSec=90 ")
            + envOptions(envWith(), {}) + QLatin1Char(' ') + unset
            + QStringLiteral(" -p StandardInput=null -p StandardOutput=journal -p StandardError=journal -p SyslogIdentifier=slb-3f9a0c6e1d27-0a2c4e6f8b1d3957-s2 "
                             "-p Nice=10 -p IOSchedulingClass=idle -p CPUQuota=50% -p MemoryMax=2147483648 -p MemoryHigh=1610612736 -- /home/alice/bin/indexer --once\n"
                             "[ \"$fail\" -eq 0 ] || exit \"$fail\"\n"
                             "exit \"$fail\"\n");
        QCOMPARE(QString::fromUtf8(fileOf(p, QStringLiteral("chain.sh"))), expected);
        // the file-logging step's own log is handed to RunTracker; the journal step has none
        QCOMPARE(p.stepLogPaths, QStringList{s1log});
        // login rendering: the step logs live in loginDir (LoginManager keeps them), not in the plan
        BuildContext lc = c;
        lc.runId = QStringLiteral("login");
        const LaunchPlan login = CommandBuilder::buildChain(chain, {step1, step2}, lc);
        QCOMPARE(login.kind, LaunchPlan::Kind::Chain);
        QVERIFY(login.stepLogPaths.isEmpty());
        QVERIFY(QString::fromUtf8(fileOf(login, QStringLiteral("chain.sh"))).contains(QStringLiteral("/output-s1.log")));
        // root steps never reach a chain unit
        LaunchInput rootStep = step2;
        rootStep.settings.runAsRoot = true;
        QCOMPARE(CommandBuilder::buildChain(chain, {step1, rootStep}, c).error, QStringLiteral("E17"));
    }

    void terminalChain()
    {
        ChainDef chain;
        chain.id = QStringLiteral("5c1e9a3f");
        chain.name = QStringLiteral("Nightly");
        chain.window = QStringLiteral("terminal");
        const QString rid = QStringLiteral("0a2c4e6f8b1d3957");
        const LaunchPlan p = CommandBuilder::buildChain(chain, {example2(), example5()}, ctxFor(rid));
        QCOMPARE(p.kind, LaunchPlan::Kind::Chain);
        const QString chainIid = UnitNames::itemId(QStringLiteral("chain:5c1e9a3f"));
        QCOMPARE(p.primary.name, UnitNames::terminalOuterUnit(kTok, chainIid, rid));
        QCOMPARE(p.trackedUnit, p.primary.name);
        QCOMPARE(p.outerUnit, p.primary.name);
        QCOMPARE(p.primary.execArgv.first(), QStringLiteral("/usr/bin/konsole"));
        QCOMPARE(p.hold, QStringLiteral("onerror"));
        const QString runDir = kRB + QStringLiteral("/k3x9q2ma/runs/") + rid;
        QCOMPARE(QString::fromUtf8(fileOf(p, QStringLiteral("launch.sh"))),
                 launchSh(rid, chainIid, QString(), QStringLiteral("/bin/sh ") + runDir + QStringLiteral("/chain.sh")));
        const QString script = QString::fromUtf8(fileOf(p, QStringLiteral("chain.sh")));
        QVERIFY(script.contains(QStringLiteral("/usr/bin/systemd-run --user --pty ")));
        QVERIFY(!script.contains(QStringLiteral("StandardOutput")));
        QVERIFY(!script.contains(QStringLiteral("[ \"$fail\" -eq 0 ] || exit")) == !chain.stopOnFailure);
        QCOMPARE(p.logPath, QString());
        QVERIFY(p.stepLogPaths.isEmpty()); // the steps write into the window
    }

    // ---------------------------------------------------------------- matrix

    void matrixRows()
    {
        auto elf = [](LaunchInput &in, BuildContext &) {
            in.item = itemAt(QStringLiteral("/home/alice/bin/tool"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        };
        auto script = [](LaunchInput &in, BuildContext &) {
            in.item = itemAt(QStringLiteral("/home/alice/bin/s.sh"), Kind::Shell, QStringLiteral("bbbbbbbbbbbb"));
            in.item.hints.interpreter = QStringLiteral("/bin/sh");
            in.item.hints.interpreterProgram = QStringLiteral("sh");
            in.item.hints.extension = QStringLiteral("sh");
        };
        auto appimage = [](LaunchInput &in, BuildContext &) {
            in.item = itemAt(QStringLiteral("/home/alice/Apps/A.AppImage"), Kind::AppImage, QStringLiteral("cccccccccccc"));
            in.item.hints.appImageType = 2;
            in.item.hints.appImageRuntime = QStringLiteral("static");
        };
        auto exe = [](LaunchInput &in, BuildContext &) {
            in.item = itemAt(QStringLiteral("/home/alice/w/x.exe"), Kind::Exe, QStringLiteral("dddddddddddd"), false);
            in.item.hints.peExtensionRole = QStringLiteral("exe");
        };
        auto desktop = [](LaunchInput &in, BuildContext &) {
            in.item = itemAt(QStringLiteral("/home/alice/d.desktop"), Kind::Desktop, QStringLiteral("eeeeeeeeeeee"));
            in.desktopArgv = {QStringLiteral("/usr/bin/true")};
        };
        auto root = [](LaunchInput &in, BuildContext &) {
            in.settings.runAsRoot = true;
        };
        auto terminal = [](LaunchInput &in, BuildContext &) {
            in.settings.runMode = QStringLiteral("terminal");
            in.settings.logOutput = QStringLiteral("none");
        };
        using K = LaunchPlan::Kind;
        auto all = [](std::initializer_list<std::function<void(LaunchInput &, BuildContext &)>> list) {
            // a copy: the initializer_list's array ends with the full expression that built it
            const std::vector<std::function<void(LaunchInput &, BuildContext &)>> fs(list);
            return [fs](LaunchInput &in, BuildContext &c) {
                for (const auto &f : fs) {
                    f(in, c);
                }
            };
        };
        const QList<Row> rows = {
            {"1 unknown", all({elf, [](LaunchInput &in, BuildContext &) { in.item.kind = Kind::Unknown; }}), K::Invalid, QStringLiteral("E02"), {}},
            {"2 link", all({desktop, [](LaunchInput &in, BuildContext &) {
                                in.item.hints.desktopIsLink = true;
                                in.item.hints.desktopUrl = QStringLiteral("https://kde.org");
                            }}),
             K::OpenUrl, QString(), {QStringLiteral("N26")}},
            {"3 appimage not +x", all({appimage, [](LaunchInput &in, BuildContext &) { in.item.executable = false; }}), K::Invalid, QStringLiteral("E03"), {}},
            {"3 static elf not +x", all({elf, [](LaunchInput &in, BuildContext &) { in.item.executable = false; }}), K::Invalid, QStringLiteral("E03"), {}},
            {"4 dynamic elf not +x", all({elf, [](LaunchInput &in, BuildContext &) {
                                              in.item.executable = false;
                                              in.item.hints.elfInterp = QStringLiteral("/lib64/ld-linux-x86-64.so.2");
                                          }}),
             K::UserUnit, QString(), {QStringLiteral("N08")}},
            {"5 no shebang no runner", all({script, [](LaunchInput &in, BuildContext &) {
                                                in.item.executable = false;
                                                in.item.hints.interpreter.clear();
                                                in.item.hints.extension = QStringLiteral("qqq");
                                            }}),
             K::Invalid, QStringLiteral("E04"), {}},
            {"6 broken shebang", all({script, [](LaunchInput &in, BuildContext &) {
                                          in.item.hints.shebangProblem = QStringLiteral("crlf");
                                      }}),
             K::UserUnit, QString(), {QStringLiteral("N07"), QStringLiteral("S16")}},
            {"7 interpreter missing", all({script, [](LaunchInput &in, BuildContext &) {
                                               in.settings.runner = QStringLiteral("interpreter");
                                               in.settings.interpreter = QStringLiteral("no-such-interpreter-slb");
                                           }}),
             K::Invalid, QStringLiteral("E05"), {}},
            {"8 foreign elf", all({elf, [](LaunchInput &in, BuildContext &) { in.item.hints.foreignArch = true; }}), K::UserUnit, QString(), {QStringLiteral("S18")}},
            {"9 truncated appimage", all({appimage, [](LaunchInput &in, BuildContext &) { in.item.hints.appImageTruncated = true; }}), K::UserUnit, QString(),
             {QStringLiteral("S19")}},
            {"10 fuse missing", all({appimage, [](LaunchInput &, BuildContext &c) { c.tools.fusermount = false; }}), K::UserUnit, QString(), {QStringLiteral("N05")}},
            {"11 fuse forced", all({appimage, [](LaunchInput &in, BuildContext &c) {
                                        c.tools.fusermount = false;
                                        in.settings.appImageMode = QStringLiteral("fuse");
                                    }}),
             K::UserUnit, QString(), {QStringLiteral("S24")}},
            {"12 type 1", all({appimage, [](LaunchInput &in, BuildContext &) {
                                   in.item.hints.appImageType = 1;
                                   in.settings.appImageMode = QStringLiteral("extract");
                               }}),
             K::UserUnit, QString(), {QStringLiteral("N06")}},
            {"13 jar without main", [](LaunchInput &in, BuildContext &) { in.item = itemAt(QStringLiteral("/home/alice/x.jar"), Kind::Jar, QStringLiteral("ffffffffffff"), false); },
             K::Invalid, QStringLiteral("E06"), {}},
            {"14 gui jar headless jre", [](LaunchInput &in, BuildContext &) {
                 in.item = itemAt(QStringLiteral("/home/alice/x.jar"), Kind::Jar, QStringLiteral("ffffffffffff"), false);
                 in.item.hints.jarRunnable = true;
                 in.item.findings << Finding{QStringLiteral("S25"), Severity::Warning, {}};
                 in.settings.javaBinary = QStringLiteral("/usr/bin/java");
             },
             K::UserUnit, QString(), {QStringLiteral("S25")}},
            {"15 flatpak not installed", [](LaunchInput &in, BuildContext &) {
                 in.item = itemAt(QStringLiteral("/home/alice/x.flatpakref"), Kind::FlatpakRef, QStringLiteral("abababababab"), false);
                 in.item.hints.flatpakAppId = QStringLiteral("org.x.Y");
             },
             K::Invalid, QStringLiteral("E08"), {}},
            {"16 root wine", all({exe, root}), K::Invalid, QStringLiteral("E11"), {}},
            {"19 pkexec without setuid", all({script, root, [](LaunchInput &, BuildContext &c) { c.tools.pkexecSetuid = false; }}), K::Elevated, QString(),
             {QStringLiteral("N03")}},
            {"19 no method at all", all({script, root, [](LaunchInput &, BuildContext &c) {
                                             c.tools.pkexecSetuid = false;
                                             c.tools.run0.clear();
                                             c.tools.kdesu.clear();
                                         }}),
             K::Invalid, QStringLiteral("E10"), {}},
            {"19 helper missing", all({script, root, [](LaunchInput &, BuildContext &c) { c.tools.helperInstalled = false; }}), K::Invalid, QStringLiteral("E10"), {}},
            {"20 sudo background", all({script, root, [](LaunchInput &in, BuildContext &) { in.settings.elevationMethod = QStringLiteral("sudo"); }}), K::Elevated,
             QString(), {QStringLiteral("N02")}},
            {"21 sudo without terminal", all({script, root, terminal, [](LaunchInput &in, BuildContext &c) {
                                                  in.settings.elevationMethod = QStringLiteral("sudo");
                                                  c.tools.terminals.clear();
                                              }}),
             K::Invalid, QStringLiteral("E09"), {}},
            {"23 kdesu terminal", all({script, root, terminal, [](LaunchInput &in, BuildContext &) { in.settings.elevationMethod = QStringLiteral("kdesu"); }}),
             K::ElevatedTerminal, QString(), {QStringLiteral("N20")}},
            {"24 no terminal, user", all({script, terminal, [](LaunchInput &, BuildContext &c) { c.tools.terminals.clear(); }}), K::UserUnit, QString(),
             {QStringLiteral("N16")}},
            {"24 no terminal, root pkexec", all({script, root, terminal, [](LaunchInput &, BuildContext &c) { c.tools.terminals.clear(); }}), K::Elevated, QString(),
             {QStringLiteral("N16")}},
            {"25 terminal with log", all({script, terminal, [](LaunchInput &in, BuildContext &) { in.settings.logOutput = QStringLiteral("file"); }}), K::Terminal,
             QString(), {QStringLiteral("N01")}},
            {"26 terminal with restart", all({script, terminal, [](LaunchInput &in, BuildContext &) { in.settings.serviceRestart = QStringLiteral("always"); }}),
             K::Terminal, QString(), {QStringLiteral("N25")}},
            {"28 xvfb missing", all({elf, [](LaunchInput &in, BuildContext &c) {
                                         in.settings.runMode = QStringLiteral("headless");
                                         in.settings.headlessXvfb = true;
                                         c.tools.xvfbRun.clear();
                                     }}),
             K::Invalid, QStringLiteral("E05"), {}},
            {"29 headless root display", all({script, root, [](LaunchInput &in, BuildContext &) {
                                                  in.settings.runMode = QStringLiteral("headless");
                                                  in.settings.rootDisplay = true;
                                              }}),
             K::Elevated, QString(), {QStringLiteral("N14")}},
            {"30 service restart root", all({script, root, [](LaunchInput &in, BuildContext &) {
                                                 in.settings.runMode = QStringLiteral("service");
                                                 in.settings.logOutput = QStringLiteral("file");
                                                 in.settings.serviceRestart = QStringLiteral("on-failure");
                                             }}),
             K::Elevated, QString(), {QStringLiteral("N12")}},
            {"31 root journal", all({script, root, [](LaunchInput &in, BuildContext &) { in.settings.logOutput = QStringLiteral("journal"); }}), K::Elevated, QString(),
             {QStringLiteral("N13")}},
            {"32 restart always", all({elf, [](LaunchInput &in, BuildContext &) {
                                           in.settings.runMode = QStringLiteral("service");
                                           in.settings.serviceRestart = QStringLiteral("always");
                                       }}),
             K::UserUnit, QString(), {QStringLiteral("N21")}},
            {"33 negative nice", all({elf, [](LaunchInput &in, BuildContext &) { in.settings.nice = -5; }}), K::UserUnit, QString(), {QStringLiteral("N09")}},
            {"34 realtime io", all({elf, [](LaunchInput &in, BuildContext &) { in.settings.ioClass = QStringLiteral("realtime"); }}), K::UserUnit, QString(),
             {QStringLiteral("N10")}},
            {"35 no memory controller", all({elf, [](LaunchInput &in, BuildContext &c) {
                                                 in.settings.memoryMax = QStringLiteral("1G");
                                                 c.tools.userCgroupControllers.remove(QStringLiteral("memory"));
                                             }}),
             K::UserUnit, QString(), {QStringLiteral("N11")}},
            {"37 untrusted desktop (resolver note carried)", all({desktop, [](LaunchInput &in, BuildContext &) {
                                                                      in.item.hints.desktopUntrusted = true;
                                                                      in.settings.notes = {QStringLiteral("N19")};
                                                                  }}),
             K::UserUnit, QString(), {QStringLiteral("N19")}},
            {"38 substitute uid", all({desktop, [](LaunchInput &in, BuildContext &) { in.item.hints.desktopSubstituteUid = true; }}), K::UserUnit, QString(),
             {QStringLiteral("S28")}},
            {"39 exec takes no files", all({desktop, [](LaunchInput &in, BuildContext &) { in.settings.args = {QStringLiteral("/home/alice/f.txt")}; }}),
             K::UserUnit, QString(), {QStringLiteral("N18")}},
            {"40 proton without steam", all({exe, [](LaunchInput &in, BuildContext &c) {
                                                 in.settings.runner = QStringLiteral("proton");
                                                 in.settings.protonPath = QStringLiteral("/opt/proton");
                                                 c.tools.steamRoot.clear();
                                             }}),
             K::UserUnit, QString(), {QStringLiteral("N22")}},
            {"41 root venv", [](LaunchInput &in, BuildContext &) {
                 in.item = itemAt(QStringLiteral("/srv/t.py"), Kind::Script, QStringLiteral("acacacacacac"), false);
                 in.item.hints.extension = QStringLiteral("py");
                 in.settings.runAsRoot = true;
                 in.settings.interpreter = QStringLiteral("/usr/bin/python3");
                 in.settings.pythonVenv = QStringLiteral("/srv/.venv");
             },
             K::Elevated, QString(), {QStringLiteral("N23")}},
            {"42 no stdbuf", all({elf, [](LaunchInput &in, BuildContext &c) {
                                      in.settings.unbufferedOutput = QStringLiteral("on");
                                      c.tools.stdbuf.clear();
                                  }}),
             K::UserUnit, QString(), {QStringLiteral("N24")}},
            {"43 last args (launcher note carried)", all({elf, [](LaunchInput &in, BuildContext &) { in.settings.notes = {QStringLiteral("N15")}; }}), K::UserUnit,
             QString(), {QStringLiteral("N15")}},
            {"44 missing work dir is the launcher's check", all({elf, [](LaunchInput &in, BuildContext &) {
                                                                     in.settings.workingDir = QStringLiteral("/no/such/dir/slb");
                                                                 }}),
             K::UserUnit, QString(), {}},
            {"45 invalid env", all({elf, [](LaunchInput &in, BuildContext &) { in.settings.env.insert(QStringLiteral("X"), QStringLiteral("a\rb")); }}),
             K::Invalid, QStringLiteral("E15"), {}},
            {"46 invalid custom", all({elf, [](LaunchInput &in, BuildContext &) {
                                           in.settings.runner = QStringLiteral("custom");
                                           in.settings.customCommand = QStringLiteral("x 'y");
                                       }}),
             K::Invalid, QStringLiteral("E13"), {}},
            {"46 invalid terminal template", all({elf, terminal, [](LaunchInput &in, BuildContext &) {
                                                      in.settings.terminalApp = QStringLiteral("custom");
                                                      in.settings.terminalCustom = QStringLiteral("t -e {cmd} &");
                                                  }}),
             K::Invalid, QStringLiteral("E13"), {}},
            {"46 empty terminal template", all({elf, terminal, [](LaunchInput &in, BuildContext &) {
                                                    in.settings.terminalApp = QStringLiteral("custom");
                                                    in.settings.terminalCustom.clear();
                                                }}),
             K::Invalid, QStringLiteral("E13"), {}},
            {"47 no systemd", all({elf, [](LaunchInput &, BuildContext &c) { c.tools.systemdUser = false; }}), K::Invalid, QStringLiteral("E16"), {}},
            {"49 xvfb outside headless", all({elf, [](LaunchInput &in, BuildContext &c) {
                                                  in.settings.headlessXvfb = true;
                                                  c.tools.xvfbRun.clear();
                                              }}),
             K::UserUnit, QString(), {}},
            // two-cause rows: the row with the lower number wins
            {"1 before 47", all({elf, [](LaunchInput &in, BuildContext &c) {
                                     in.item.kind = Kind::Unknown;
                                     c.tools.systemdUser = false;
                                 }}),
             K::Invalid, QStringLiteral("E02"), {}},
            {"3 before 47", all({appimage, [](LaunchInput &in, BuildContext &c) {
                                     in.item.executable = false;
                                     c.tools.systemdUser = false;
                                 }}),
             K::Invalid, QStringLiteral("E03"), {}},
            {"7 before 16", all({exe, root, [](LaunchInput &in, BuildContext &) {
                                     in.settings.runner = QStringLiteral("wine");
                                     in.settings.wineBinary = QStringLiteral("no-such-wine-slb");
                                 }}),
             K::Invalid,
             QStringLiteral("E05"), {}},
            {"16 before 19", all({exe, root, [](LaunchInput &, BuildContext &c) { c.tools.helperInstalled = false; }}), K::Invalid, QStringLiteral("E11"), {}},
            {"19 before 45", all({script, root, [](LaunchInput &in, BuildContext &c) {
                                      c.tools.helperInstalled = false;
                                      in.settings.env.insert(QStringLiteral("9X"), QStringLiteral("y"));
                                  }}),
             K::Invalid, QStringLiteral("E10"), {}},
            {"28 before 45", all({elf, [](LaunchInput &in, BuildContext &c) {
                                      in.settings.runMode = QStringLiteral("headless");
                                      in.settings.headlessXvfb = true;
                                      c.tools.xvfbRun.clear();
                                      in.settings.env.insert(QStringLiteral("9X"), QStringLiteral("y"));
                                  }}),
             K::Invalid, QStringLiteral("E05"), {}},
            {"45 before 46", all({elf, [](LaunchInput &in, BuildContext &) {
                                      in.settings.runner = QStringLiteral("custom");
                                      in.settings.customCommand = QStringLiteral("x 'y");
                                      in.settings.env.insert(QStringLiteral("9X"), QStringLiteral("y"));
                                  }}),
             K::Invalid, QStringLiteral("E15"), {}},
            {"46 before 47", all({elf, [](LaunchInput &in, BuildContext &c) {
                                      in.settings.runner = QStringLiteral("custom");
                                      in.settings.customCommand = QStringLiteral("x 'y");
                                      c.tools.systemdUser = false;
                                  }}),
             K::Invalid, QStringLiteral("E13"), {}},
        };
        for (const Row &row : rows) {
            LaunchInput in;
            in.settings = defaults();
            BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
            row.setup(in, c);
            const LaunchPlan p = CommandBuilder::build(in, c);
            QVERIFY2(p.kind == row.kind, row.name);
            QVERIFY2(p.error == row.error, qPrintable(QStringLiteral("%1: %2").arg(QString::fromLatin1(row.name), p.error)));
            for (const QString &n : row.notes) {
                QVERIFY2(p.warnings.contains(n), qPrintable(QStringLiteral("%1: %2 not in %3").arg(QString::fromLatin1(row.name), n, p.warnings.join(QLatin1Char(',')))));
            }
        }
    }

    void matrixDetails()
    {
        // row 10: TMPDIR below the cache base when $TMPDIR is noexec
        ItemInfo ai = itemAt(QStringLiteral("/home/alice/Apps/A.AppImage"), Kind::AppImage, QStringLiteral("cccccccccccc"));
        ai.hints.appImageType = 2;
        ai.hints.appImageRuntime = QStringLiteral("static");
        BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.fusermount = false;
        c.tools.tmpNoexec = true;
        LaunchPlan p = CommandBuilder::build(inputFor(ai, defaults()), c);
        QVERIFY(p.primary.environment.contains(QStringLiteral("TMPDIR=/home/alice/.cache/superlaunchbox/appimage-tmp")));
        EffectiveSettings rs = defaults();
        rs.runAsRoot = true;
        p = CommandBuilder::build(inputFor(ai, rs), c);
        for (const QString &e : p.elevated->items.first().env) {
            QVERIFY(!e.startsWith(QLatin1String("TMPDIR=")));
        }
        // row 20: sudo in the background is replaced by the first available of pkexec, run0, kdesu
        ItemInfo sh = itemAt(QStringLiteral("/home/alice/bin/s.sh"), Kind::Shell, QStringLiteral("bbbbbbbbbbbb"));
        sh.hints.interpreter = QStringLiteral("/bin/sh");
        rs = defaults();
        rs.runAsRoot = true;
        rs.elevationMethod = QStringLiteral("sudo");
        p = CommandBuilder::build(inputFor(sh, rs), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.elevated->method, QStringLiteral("pkexec"));
        c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.pkexecSetuid = false;
        p = CommandBuilder::build(inputFor(sh, rs), c);
        QCOMPARE(p.elevated->method, QStringLiteral("run0"));
        c.tools.run0.clear();
        p = CommandBuilder::build(inputFor(sh, rs), c);
        QCOMPARE(p.elevated->method, QStringLiteral("kdesu"));
        c.tools.kdesu.clear();
        p = CommandBuilder::build(inputFor(sh, rs), c);
        QCOMPARE(p.error, QStringLiteral("E10"));
        QCOMPARE(p.errorArgs, QStringList{QStringLiteral("S29")});
        // run0 with systemd 256 is not available
        c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.systemdVersion = 256;
        rs.elevationMethod = QStringLiteral("run0");
        p = CommandBuilder::build(inputFor(sh, rs), c);
        QCOMPARE(p.elevated->method, QStringLiteral("pkexec"));
        QVERIFY(p.warnings.contains(QStringLiteral("N03")));
        // row 24 (root): background with a log file
        c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.terminals.clear();
        rs = defaults(QStringLiteral("terminal"));
        rs.runAsRoot = true;
        p = CommandBuilder::build(inputFor(sh, rs), c);
        QCOMPARE(p.kind, LaunchPlan::Kind::Elevated);
        QVERIFY(!p.logPath.isEmpty());
        QCOMPARE(p.mode, QStringLiteral("detached"));
        // row 25: no log in a terminal
        EffectiveSettings ts = defaults(QStringLiteral("terminal"));
        ts.logOutput = QStringLiteral("journal");
        p = CommandBuilder::build(inputFor(sh, ts), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.logPath, QString());
        QCOMPARE(p.journalIdentifier, QString());
        // row 29: display disabled when headless
        rs = defaults(QStringLiteral("headless"));
        rs.runAsRoot = true;
        rs.rootDisplay = true;
        p = CommandBuilder::build(inputFor(sh, rs), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(!p.elevated->items.first().display.enabled);
        QCOMPARE(p.elevated->elevatorArgv.at(p.elevated->elevatorArgv.indexOf(QStringLiteral("--item")) + 2), QStringLiteral("-"));
        // row 31: root journal → file
        rs = defaults();
        rs.runAsRoot = true;
        rs.logOutput = QStringLiteral("journal");
        p = CommandBuilder::build(inputFor(sh, rs), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(p.logPath.endsWith(QLatin1String(".log")));
        QCOMPARE(p.journalIdentifier, QString());
        // root with logOutput none: no log at all
        rs.logOutput = QStringLiteral("none");
        QCOMPARE(CommandBuilder::build(inputFor(sh, rs), ctxFor(QStringLiteral("0123456789abcdef"))).logPath, QString());
        // row 32: always → RemainAfterExit=no; on-failure keeps yes
        ItemInfo elf = itemAt(QStringLiteral("/home/alice/bin/tool"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        EffectiveSettings ss = defaults(QStringLiteral("service"));
        ss.serviceRestart = QStringLiteral("always");
        p = CommandBuilder::build(inputFor(elf, ss), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(!p.primary.remainAfterExit);
        QCOMPARE(p.primary.restart, QStringLiteral("always"));
        // restart is service-only
        EffectiveSettings ds = defaults();
        ds.serviceRestart = QStringLiteral("always");
        p = CommandBuilder::build(inputFor(elf, ds), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.primary.restart, QString());
        QVERIFY(p.primary.remainAfterExit);
        QVERIFY(!p.primary.startLimitBurst);
        // rows 33–35: coerced values
        ds = defaults();
        ds.nice = -5;
        ds.ioClass = QStringLiteral("realtime");
        ds.ioPriority = 1;
        ds.cpuQuota = 20;
        ds.cpuWeight = 300;
        ds.memoryHigh = QStringLiteral("512K");
        c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.userCgroupControllers = {QStringLiteral("memory")};
        p = CommandBuilder::build(inputFor(elf, ds), c);
        QVERIFY(!p.primary.nice);
        QCOMPARE(p.primary.ioClass, std::optional<int>(2));
        QCOMPARE(p.primary.ioPriority, std::optional<int>(1));
        QVERIFY(!p.primary.cpuQuotaPerSecUSec);
        QVERIFY(!p.primary.cpuWeight);
        QCOMPARE(p.primary.memoryHigh, std::optional<quint64>(524288));
        // percent memory limits cannot be expressed in bytes
        ds = defaults();
        ds.memoryMax = QStringLiteral("80%");
        QVERIFY(!CommandBuilder::build(inputFor(elf, ds), ctxFor(QStringLiteral("0123456789abcdef"))).primary.memoryMax);
        // dangerous variables on root items (helper filters again)
        rs = defaults();
        rs.runAsRoot = true;
        rs.env.insert(QStringLiteral("HOME"), QStringLiteral("/tmp")); // a fixed name: no request can set it
        rs.allowDangerousEnv = true;
        p = CommandBuilder::build(inputFor(sh, rs), ctxFor(QStringLiteral("0123456789abcdef")));
        for (const QString &e : p.elevated->items.first().env) {
            QVERIFY(!e.startsWith(QLatin1String("HOME=")));
        }
        QCOMPARE(p.elevated->elevatorArgv.at(p.elevated->elevatorArgv.indexOf(QStringLiteral("--item")) + 2), QStringLiteral("dangerous-env"));
    }

    void matrixRootLoginAndChain()
    {
        // root + run at login is refused
        ItemInfo sh = itemAt(QStringLiteral("/home/alice/bin/s.sh"), Kind::Shell, QStringLiteral("bbbbbbbbbbbb"));
        sh.hints.interpreter = QStringLiteral("/bin/sh");
        EffectiveSettings rs = defaults();
        rs.runAsRoot = true;
        LoginUnit::Options o;
        o.enabled = true;
        QCOMPARE(LoginUnit::render(inputFor(sh, rs), o, ctxFor(QStringLiteral("0123456789abcdef"))).error, QStringLiteral("E11"));
        // a chain with a root step is not a chain unit
        ChainDef chain;
        chain.id = QStringLiteral("deadbeef");
        QCOMPARE(CommandBuilder::buildChain(chain, {inputFor(sh, rs)}, ctxFor(QStringLiteral("0123456789abcdef"))).error, QStringLiteral("E17"));
        // chain steps lose restart (N25), terminal steps go to the background (N17)
        EffectiveSettings ts = defaults(QStringLiteral("terminal"));
        EffectiveSettings ss = defaults(QStringLiteral("service"));
        ss.serviceRestart = QStringLiteral("on-failure");
        const LaunchPlan p = CommandBuilder::buildChain(chain, {inputFor(sh, ts), inputFor(sh, ss)}, ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.kind, LaunchPlan::Kind::Chain);
        QVERIFY(p.warnings.contains(QStringLiteral("N17")));
        QVERIFY(p.warnings.contains(QStringLiteral("N25")));
        QVERIFY(!QString::fromUtf8(fileOf(p, QStringLiteral("chain.sh"))).contains(QStringLiteral("Restart")));
        // batch root members in terminal mode run in the background (one helper session)
        EffectiveSettings rt = defaults(QStringLiteral("terminal"));
        rt.runAsRoot = true;
        const ElevatedRequest r = CommandBuilder::buildElevated({inputFor(sh, rt), inputFor(sh, rs)},
                                                                {QStringLiteral("1111111111111111"), QStringLiteral("2222222222222222")},
                                                                ctxFor(QStringLiteral("0123456789abcdef")), QStringLiteral("pkexec"), true,
                                                                alicePaths().socketPath(QStringLiteral("abcdefabcdefabcd")));
        QVERIFY(!r.tty);
        QVERIFY(!r.elevatorArgv.contains(QStringLiteral("--tty")));
        QCOMPARE(r.items.size(), 2);
        QCOMPARE(r.items.at(1).unitSuffix, QStringLiteral("k3x9q2ma_bbbbbbbbbbbb-2222222222222222"));
    }

    // ---------------------------------------------------------------- elevation forms

    void elevationForms_data()
    {
        QTest::addColumn<QString>("method");
        QTest::addColumn<bool>("tty");
        QTest::addColumn<QStringList>("prefix");
        QTest::addColumn<QStringList>("envNames");
        const QString sess = QStringLiteral("--unit=superlaunchbox-alice-session-abcdefabcdefabcd");
        const QString desc = QStringLiteral("--description=Super Launchbox root session");
        QTest::newRow("pkexec") << "pkexec" << false << QStringList{QStringLiteral("/usr/bin/pkexec"), QStringLiteral("--disable-internal-agent")}
                                << QStringList{QStringLiteral("LANG"), QStringLiteral("LC_TIME")};
        QTest::newRow("pkexec tty") << "pkexec" << true << QStringList{QStringLiteral("/usr/bin/pkexec"), QStringLiteral("--disable-internal-agent")}
                                    << QStringList();
        QTest::newRow("run0") << "run0" << false << QStringList{QStringLiteral("/usr/bin/run0"), QStringLiteral("--pipe"), sess, desc, QStringLiteral("--")}
                              << QStringList{QStringLiteral("LANG"), QStringLiteral("LC_TIME"), QStringLiteral("PATH")};
        QTest::newRow("run0 tty") << "run0" << true << QStringList{QStringLiteral("/usr/bin/run0"), sess, desc, QStringLiteral("--")} << QStringList();
        QTest::newRow("kdesu") << "kdesu" << false
                               << QStringList{QStringLiteral("/usr/lib64/libexec/kf6/kdesu"), QStringLiteral("--noignorebutton"), QStringLiteral("-n"),
                                              QStringLiteral("-t"), QStringLiteral("-i"), QStringLiteral("system-run"), QStringLiteral("--")}
                               << QStringList{QStringLiteral("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("DISPLAY"), QStringLiteral("HOME"),
                                              QStringLiteral("KDE_FULL_SESSION"), QStringLiteral("KDE_SESSION_VERSION"), QStringLiteral("LANG"),
                                              QStringLiteral("LC_TIME"), QStringLiteral("LOGNAME"), QStringLiteral("PATH"), QStringLiteral("USER"),
                                              QStringLiteral("WAYLAND_DISPLAY"), QStringLiteral("XAUTHORITY"), QStringLiteral("XDG_CURRENT_DESKTOP"),
                                              QStringLiteral("XDG_RUNTIME_DIR"), QStringLiteral("XDG_SESSION_TYPE")};
        QTest::newRow("sudo tty") << "sudo" << true << QStringList{QStringLiteral("/usr/bin/sudo"), QStringLiteral("-k"), QStringLiteral("--")} << QStringList();
        // `sudo -n --` (never -k) in both forms; the pkexec locale set in the background
        QTest::newRow("sudo-nopasswd") << "sudo-nopasswd" << false << QStringList{QStringLiteral("/usr/bin/sudo"), QStringLiteral("-n"), QStringLiteral("--")}
                                       << QStringList{QStringLiteral("LANG"), QStringLiteral("LC_TIME")};
        QTest::newRow("sudo-nopasswd tty") << "sudo-nopasswd" << true
                                           << QStringList{QStringLiteral("/usr/bin/sudo"), QStringLiteral("-n"), QStringLiteral("--")} << QStringList();
    }

    void elevationForms()
    {
        QFETCH(QString, method);
        QFETCH(bool, tty);
        QFETCH(QStringList, prefix);
        QFETCH(QStringList, envNames);
        BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.baseEnv.insert(QStringLiteral("LC_TIME"), QStringLiteral("de_DE.UTF-8"));
        c.baseEnv.insert(QStringLiteral("LC_MESSAGES"), QStringLiteral("../evil")); // pkexec aborts on these: dropped
        c.baseEnv.insert(QStringLiteral("LC_PAPER"), QStringLiteral("a%b"));
        c.baseEnv.insert(QStringLiteral("LOGNAME"), QStringLiteral("alice"));
        c.baseEnv.insert(QStringLiteral("XDG_SESSION_TYPE"), QStringLiteral("wayland"));
        c.baseEnv.insert(QStringLiteral("XDG_CURRENT_DESKTOP"), QStringLiteral("KDE"));
        c.baseEnv.insert(QStringLiteral("KDE_FULL_SESSION"), QStringLiteral("true"));
        c.baseEnv.insert(QStringLiteral("KDE_SESSION_VERSION"), QStringLiteral("6"));
        c.baseEnv.insert(QStringLiteral("SHELL"), QStringLiteral("/bin/zsh"));
        ItemInfo it = itemAt(QStringLiteral("/usr/local/sbin/x"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        EffectiveSettings s = defaults(tty ? QStringLiteral("terminal") : QStringLiteral("detached"));
        s.runAsRoot = true;
        s.args = {QStringLiteral("--item"), QStringLiteral("--"), QStringLiteral("a b")};
        const QString socket = alicePaths().socketPath(QStringLiteral("abcdefabcdefabcd"));
        const ElevatedRequest r = CommandBuilder::buildElevated({inputFor(it, s)}, {QStringLiteral("abcdefabcdefabcd")}, c, method, tty, socket);
        QCOMPARE(r.method, method);
        QCOMPARE(r.tty, tty);
        QCOMPARE(r.socketPath, QStringLiteral("/run/user/1000/superlaunchbox/root-abcdefabcdefabcd.sock"));
        QCOMPARE(r.elevatorArgv.mid(0, prefix.size()), prefix);
        // sudo -n starts only the passwordless copy, every other method the helper itself
        const QString helper = method == QLatin1String("sudo-nopasswd") ? kHelperNoPasswd : kHelper;
        QCOMPARE(r.elevatorArgv.at(prefix.size()), helper);
        QCOMPARE(r.elevatorArgv.count(helper), 1);
        QCOMPARE(r.elevatorArgv.count(method == QLatin1String("sudo-nopasswd") ? kHelper : kHelperNoPasswd), 0);
        QStringList names;
        for (const QString &e : r.elevatorEnv) {
            names << e.section(QLatin1Char('='), 0, 0);
        }
        QCOMPARE(names, envNames);
        if (r.elevatorEnv.contains(QStringLiteral("PATH=/usr/local/bin:/usr/bin:/bin")) == false) {
            QVERIFY(!names.contains(QStringLiteral("PATH")));
        }
        QString m, sock, hold;
        bool t = false;
        QList<RootItemSpec> items;
        QVERIFY(parseHelperWords(r.elevatorArgv.mid(prefix.size() + 1), &m, &sock, &t, &hold, &items));
        QCOMPARE(m, method);
        QCOMPARE(sock, socket);
        QCOMPARE(t, tty);
        QCOMPARE(items.size(), 1);
        QCOMPARE(items.first().argv, (QStringList{QStringLiteral("/usr/local/sbin/x"), QStringLiteral("--item"), QStringLiteral("--"), QStringLiteral("a b")}));
        QCOMPARE(items.first().argv, r.items.first().argv);
        QCOMPARE(items.first().itemArgIndex, r.items.first().itemArgIndex);
        if (tty) {
            QCOMPARE(hold, QStringLiteral("onerror"));
        }
    }

    void elevationFlagsAndLimits()
    {
        ItemInfo it = itemAt(QStringLiteral("/usr/local/sbin/x"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        EffectiveSettings s = defaults();
        s.runAsRoot = true;
        BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        const QString socket = alicePaths().socketPath(QStringLiteral("abcdefabcdefabcd"));
        // flags in the fixed order
        s.rootDisplay = true;
        s.allowDangerousEnv = true;
        ElevatedRequest r = CommandBuilder::buildElevated({inputFor(it, s)}, {}, c, QStringLiteral("pkexec"), false, socket);
        QCOMPARE(r.elevatorArgv.at(r.elevatorArgv.indexOf(QStringLiteral("--item")) + 2), QStringLiteral("gui,dangerous-env"));
        s.rootDisplay = false;
        s.allowDangerousEnv = false;
        // 32 items accepted, 33 refused
        QList<LaunchInput> many;
        QStringList ids;
        for (int i = 0; i < 33; ++i) {
            many << inputFor(it, s);
            ids << QStringLiteral("%1").arg(i, 16, 16, QLatin1Char('0'));
        }
        r = CommandBuilder::buildElevated(many.mid(0, 32), ids.mid(0, 32), c, QStringLiteral("pkexec"), false, socket);
        QCOMPARE(r.items.size(), 32);
        QCOMPARE(r.elevatorArgv.count(QStringLiteral("--item")), 32);
        QCOMPARE(r.items.at(31).runId, ids.at(31));
        r = CommandBuilder::buildElevated(many, ids, c, QStringLiteral("pkexec"), false, socket);
        QVERIFY(r.elevatorArgv.isEmpty());
        QVERIFY(r.items.isEmpty());
        // tty only with exactly one item
        r = CommandBuilder::buildElevated(many.mid(0, 2), ids.mid(0, 2), c, QStringLiteral("pkexec"), true, socket);
        QVERIFY(!r.tty);
        // words over 128 KiB are refused; 1025 words are refused
        EffectiveSettings big = s;
        big.args = {QString(128 * 1024 + 1, QLatin1Char('x'))};
        QVERIFY(CommandBuilder::buildElevated({inputFor(it, big)}, {}, c, QStringLiteral("pkexec"), false, socket).elevatorArgv.isEmpty());
        QCOMPARE(CommandBuilder::build(inputFor(it, big), c).error, QStringLiteral("E10"));
        big.args.clear();
        for (int i = 0; i < 1024; ++i) {
            big.args << QStringLiteral("a");
        }
        QVERIFY(CommandBuilder::buildElevated({inputFor(it, big)}, {}, c, QStringLiteral("pkexec"), false, socket).elevatorArgv.isEmpty());
        big.args.removeLast();
        QVERIFY(!CommandBuilder::buildElevated({inputFor(it, big)}, {}, c, QStringLiteral("pkexec"), false, socket).elevatorArgv.isEmpty());
    }

    void elevationPaths()
    {
        // root argv uses the canonical path; user runs keep the path as found
        ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/link.sh"), Kind::Shell, QStringLiteral("aaaaaaaaaaaa"));
        it.canonicalPath = QStringLiteral("/opt/tools/real.sh");
        it.hints.interpreter = QStringLiteral("/bin/sh");
        EffectiveSettings s = defaults();
        s.runAsRoot = true;
        LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.elevated->items.first().argv.first(), QStringLiteral("/opt/tools/real.sh"));
        QCOMPARE(p.displayArgv.first(), QStringLiteral("/opt/tools/real.sh"));
        s.runAsRoot = false;
        QCOMPARE(CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef"))).primary.execArgv.first(),
                 QStringLiteral("/home/alice/bin/link.sh"));
        // buildInput puts the adopted copy into path and canonicalPath
        it.path = it.canonicalPath = QStringLiteral("/usr/local/libexec/superlaunchbox/adopted/real.sh");
        s.runAsRoot = true;
        p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.elevated->items.first().argv.first(), QStringLiteral("/usr/local/libexec/superlaunchbox/adopted/real.sh"));
        // interpreter runs: ARGIDX points at the item, prefixes counted
        ItemInfo py = itemAt(QStringLiteral("/srv/x.py"), Kind::Script, QStringLiteral("abababababab"), false);
        py.hints.interpreter = QStringLiteral("/usr/bin/python3");
        py.hints.interpreterProgram = QStringLiteral("python3");
        EffectiveSettings ps = defaults(QStringLiteral("headless"));
        ps.runAsRoot = true;
        ps.headlessXvfb = true;
        ps.unbufferedOutput = QStringLiteral("on");
        p = CommandBuilder::build(inputFor(py, ps), ctxFor(QStringLiteral("0123456789abcdef")));
        const RootItemSpec &r = p.elevated->items.first();
        QCOMPARE(r.argv.at(r.itemArgIndex), QStringLiteral("/srv/x.py"));
        QCOMPARE(r.itemArgIndex, 1 + 3 + 4);
        QCOMPARE(r.argv.first(), QStringLiteral("/usr/bin/xvfb-run"));
        // RootItemSpec.env: no fixed name (one no request can set), nothing from the user's session
        for (const QString &e : r.env) {
            const QString n = e.section(QLatin1Char('='), 0, 0);
            for (const char *fixed : {"PATH", "HOME", "USER", "LOGNAME", "SHELL", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY", "DISPLAY",
                                      "XAUTHORITY"}) {
                QVERIFY2(n != QLatin1String(fixed), fixed);
            }
        }
        // description cut at a character boundary to at most 200 UTF-8 bytes
        it.scannedName = QString(70, QChar(0x4E2D)); // 3 bytes each
        p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        const QByteArray d = p.elevated->items.first().description.toUtf8();
        QVERIFY(d.size() <= 200);
        QVERIFY(d.size() > 195);
        QCOMPARE(QString::fromUtf8(d), p.elevated->items.first().description);
    }

    void rootDangerousEnvFiltered()
    {
        ItemInfo it = itemAt(QStringLiteral("/usr/local/sbin/x"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        EffectiveSettings s = defaults();
        s.runAsRoot = true;
        s.env.insert(QStringLiteral("LD_PRELOAD"), QStringLiteral("/tmp/x.so"));
        s.env.insert(QStringLiteral("SAFE"), QStringLiteral("1"));
        LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(!p.elevated->items.first().env.contains(QStringLiteral("LD_PRELOAD=/tmp/x.so")));
        QVERIFY(p.elevated->items.first().env.contains(QStringLiteral("SAFE=1")));
        s.allowDangerousEnv = true;
        p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(p.elevated->items.first().env.contains(QStringLiteral("LD_PRELOAD=/tmp/x.so")));
    }

    // ---------------------------------------------------------------- quoting

    void quoting_data()
    {
        QTest::addColumn<QString>("path");
        QTest::addColumn<QStringList>("args");
        QTest::newRow("space") << QStringLiteral("/home/alice/My Apps/run me") << QStringList{QStringLiteral("a b")};
        QTest::newRow("quotes") << QStringLiteral("/home/alice/it's \"x\"") << QStringList{QStringLiteral("'"), QStringLiteral("\"")};
        QTest::newRow("dollar backquote") << QStringLiteral("/home/alice/$HOME/`id`") << QStringList{QStringLiteral("$(id)"), QStringLiteral("${PATH}")};
        QTest::newRow("backslash percent") << QStringLiteral("/home/alice/a\\b%c") << QStringList{QStringLiteral("%h%%"), QStringLiteral("\\n")};
        QTest::newRow("newline tab") << QStringLiteral("/home/alice/new\nline") << QStringList{QStringLiteral("a\nb"), QStringLiteral("t\tt")};
        QTest::newRow("dash equals") << QStringLiteral("/home/alice/-x=y") << QStringList{QStringLiteral("-rf"), QStringLiteral("--"), QStringLiteral("A=B"),
                                                                                          QStringLiteral("--item")};
        QTest::newRow("unicode") << QStringLiteral("/home/alice/Bücher/�中文") << QStringList{QStringLiteral("ü"), QString()};
        QTest::newRow("meta") << QStringLiteral("/home/alice/a;b|c&d") << QStringList{QStringLiteral("*"), QStringLiteral("~"), QStringLiteral("#x"),
                                                                                       QStringLiteral("<>")};
    }

    void quoting()
    {
        QFETCH(QString, path);
        QFETCH(QStringList, args);
        ItemInfo it = itemAt(path, Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        it.scannedName = QFileInfo(path).fileName();
        const QStringList argv = QStringList{path} + args;
        // user terminal: launch.sh parsed back gives the argv
        EffectiveSettings s = defaults(QStringLiteral("terminal"));
        s.args = args;
        s.env.insert(QStringLiteral("CANARY"), QStringLiteral("v$al 'u\"e"));
        LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.kind, LaunchPlan::Kind::Terminal);
        QStringList words = execWords(fileOf(p, QStringLiteral("launch.sh")));
        QCOMPARE(words.mid(words.indexOf(QStringLiteral("--")) + 1), argv);
        QVERIFY(words.contains(QStringLiteral("CANARY=v$al 'u\"e")));
        // the window title and the unit description never carry control characters or ; $ ` "
        QVERIFY(!p.primary.description.contains(QLatin1Char('\n')));
        // elevated terminal: the helper argv parsed back
        s.runAsRoot = true;
        p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.kind, LaunchPlan::Kind::ElevatedTerminal);
        words = execWords(fileOf(p, QStringLiteral("launch.sh")));
        QCOMPARE(words, p.elevated->elevatorArgv);
        QCOMPARE(p.elevated->items.first().argv, argv);
        QVERIFY(!QString::fromUtf8(fileOf(p, QStringLiteral("launch.sh"))).contains(QStringLiteral("CANARY"))); // root env never in argv
        // background root: argv verbatim, env only in RootItemSpec
        s.runMode = QStringLiteral("detached");
        p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.elevated->items.first().argv, argv);
        for (const QString &w : p.elevated->elevatorArgv) {
            QVERIFY(!w.contains(QStringLiteral("v$al")));
        }
        // chain: chain.sh parsed back
        s.runAsRoot = false;
        ChainDef chain;
        chain.id = QStringLiteral("0badcafe");
        chain.name = QStringLiteral("q\n'\"$`");
        p = CommandBuilder::buildChain(chain, {inputFor(it, s)}, ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.kind, LaunchPlan::Kind::Chain);
        const QString script = QString::fromUtf8(fileOf(p, QStringLiteral("chain.sh")));
        const qsizetype from = script.indexOf(QStringLiteral("\nstep 1 ")) + 8;
        const qsizetype to = script.indexOf(QStringLiteral("\n[ \"$fail\" -eq 0 ]"), from);
        KShell::Errors err;
        words = KShell::splitArgs(script.mid(from, to - from), KShell::NoOptions, &err);
        QCOMPARE(err, KShell::NoError);
        QCOMPARE(words.first(), it.scannedName);
        QCOMPARE(words.mid(words.indexOf(QStringLiteral("--")) + 1), argv);
        // login unit file: one directive per line
        s.runMode = QStringLiteral("detached");
        LoginUnit::Options o;
        o.enabled = true;
        const LoginUnit::Rendered lu = LoginUnit::render(inputFor(it, s), o, ctxFor(QStringLiteral("0123456789abcdef")));
        if (lu.error.isEmpty()) {
            for (const QByteArray &line : lu.unitFile.split('\n')) {
                QVERIFY2(line.isEmpty() || line.startsWith('#') || line.startsWith('[') || line.contains('='), line.constData());
            }
        } else {
            QCOMPARE(lu.error, QStringLiteral("E18")); // a working directory with a control character
        }
    }

    // ---------------------------------------------------------------- runOptions, names, token

    void runOptions()
    {
        UnitSpec u;
        u.name = QStringLiteral("app-superlaunchbox-k3x9q2ma_aaaaaaaaaaaa@0123456789abcdef.service");
        u.description = QStringLiteral("Super Launchbox: x y");
        u.slice = QStringLiteral("app-superlaunchbox.slice");
        u.remainAfterExit = false;
        u.environment = {QStringLiteral("A=1"), QStringLiteral("B=x y")};
        u.unsetEnvironment = {QStringLiteral("C")};
        u.outputMode = QStringLiteral("file");
        u.outputFile = QStringLiteral("/l/x.log");
        u.syslogIdentifier = QStringLiteral("slb-x");
        u.timeoutStopUSec = 1500000;
        u.nice = 5;
        u.ioClass = 2;
        u.ioPriority = 7;
        u.cpuQuotaPerSecUSec = 1500000;
        u.memoryMax = 1024;
        u.memoryHigh = 512;
        u.cpuWeight = 50;
        u.restart = QStringLiteral("always"); // never rendered
        u.startLimitBurst = 3;
        const QStringList wait = CommandBuilder::runOptions(u, CommandBuilder::CliStyle::Wait);
        QCOMPARE(wait,
                 QStringList({QStringLiteral("--user"), QStringLiteral("--wait"), QStringLiteral("--quiet"), QStringLiteral("--expand-environment=no"),
                              QStringLiteral("--unit=") + u.name, QStringLiteral("--description=Super Launchbox: x y"),
                              QStringLiteral("--slice=app-superlaunchbox.slice"), QStringLiteral("-p"), QStringLiteral("Type=exec"), QStringLiteral("-p"),
                              QStringLiteral("ExitType=cgroup"), QStringLiteral("-p"), QStringLiteral("TimeoutStopSec=1500000us"), QStringLiteral("-E"),
                              QStringLiteral("A=1"), QStringLiteral("-E"), QStringLiteral("B=x y"), QStringLiteral("-p"), QStringLiteral("UnsetEnvironment=C"),
                              QStringLiteral("-p"), QStringLiteral("StandardInput=null"), QStringLiteral("-p"), QStringLiteral("StandardOutput=append:/l/x.log"),
                              QStringLiteral("-p"), QStringLiteral("StandardError=append:/l/x.log"), QStringLiteral("-p"), QStringLiteral("SyslogIdentifier=slb-x"),
                              QStringLiteral("-p"), QStringLiteral("Nice=5"), QStringLiteral("-p"), QStringLiteral("IOSchedulingClass=best-effort"),
                              QStringLiteral("-p"), QStringLiteral("IOSchedulingPriority=7"), QStringLiteral("-p"), QStringLiteral("CPUQuota=150%"),
                              QStringLiteral("-p"), QStringLiteral("MemoryMax=1024"), QStringLiteral("-p"), QStringLiteral("MemoryHigh=512"), QStringLiteral("-p"),
                              QStringLiteral("CPUWeight=50")}));
        const QStringList pty = CommandBuilder::runOptions(u, CommandBuilder::CliStyle::Pty);
        QCOMPARE(pty.at(1), QStringLiteral("--pty"));
        QVERIFY(!pty.contains(QStringLiteral("StandardInput=null")));
        QVERIFY(!pty.contains(QStringLiteral("StandardOutput=append:/l/x.log")));
        u.outputMode = QStringLiteral("null");
        QVERIFY(CommandBuilder::runOptions(u, CommandBuilder::CliStyle::Wait).contains(QStringLiteral("StandardOutput=null")));
        u.workingDirectory = QStringLiteral("/w d");
        QVERIFY(CommandBuilder::runOptions(u, CommandBuilder::CliStyle::Wait).contains(QStringLiteral("--working-directory=/w d")));
        QCOMPARE(CommandBuilder::shellQuoteJoin({QStringLiteral("/bin/x"), QStringLiteral("a b"), QStringLiteral("it's")}), QByteArray("/bin/x 'a b' 'it'\\''s'"));
        // every unit a plan renders with runOptions has RemainAfterExit=no
        const LaunchPlan p = CommandBuilder::build(example2(), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(!p.primary.remainAfterExit);
    }

    // Base 1024; values the setting's pattern allows beyond 64 bits must never wrap.
    void memoryLimits_data()
    {
        QTest::addColumn<QString>("value");
        QTest::addColumn<qint64>("bytes"); // -1 = no limit
        const qint64 cap = qint64(1) << 62;
        QTest::newRow("bytes") << QStringLiteral("1") << qint64(1);
        QTest::newRow("K") << QStringLiteral("512K") << qint64(512) * 1024;
        QTest::newRow("M") << QStringLiteral("1536M") << qint64(1536) * 1024 * 1024;
        QTest::newRow("G") << QStringLiteral("2G") << qint64(2) * 1024 * 1024 * 1024;
        QTest::newRow("13 digits") << QStringLiteral("9999999999999") << qint64(9999999999999);
        QTest::newRow("2^62 as T") << QStringLiteral("4194304T") << cap;
        QTest::newRow("2^62 as G") << QStringLiteral("4294967296G") << cap;
        QTest::newRow("just over, T") << QStringLiteral("4194305T") << cap;
        QTest::newRow("2^64 as T (wrapped to 0)") << QStringLiteral("16777216T") << cap;
        QTest::newRow("17000000T") << QStringLiteral("17000000T") << cap;
        QTest::newRow("max T") << QStringLiteral("9999999999999T") << cap;
        QTest::newRow("max G") << QStringLiteral("9999999999999G") << cap;
        QTest::newRow("max M") << QStringLiteral("9999999999999M") << cap;
        QTest::newRow("percent") << QStringLiteral("80%") << qint64(-1);
    }

    void memoryLimits()
    {
        QFETCH(QString, value);
        QFETCH(qint64, bytes);
        const std::optional<quint64> expected = bytes < 0 ? std::nullopt : std::optional<quint64>(quint64(bytes));
        ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/indexer"), Kind::Elf, QStringLiteral("3f9a0c6e1d27"));
        EffectiveSettings s = defaults();
        s.memoryMax = value;
        s.memoryHigh = value;
        const LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.kind, LaunchPlan::Kind::UserUnit);
        QCOMPARE(p.primary.memoryMax, expected);
        QCOMPARE(p.primary.memoryHigh, expected);
        if (expected) {
            QVERIFY(*expected > 0);
            QVERIFY(*expected <= (quint64(1) << 62)); // the root helper's upper bound
            UnitSpec rendered = p.primary;
            rendered.remainAfterExit = false; // runOptions renders only units without RemainAfterExit
            QVERIFY(CommandBuilder::runOptions(rendered, CommandBuilder::CliStyle::Wait).contains(QStringLiteral("MemoryMax=") + QString::number(*expected)));
        }
        // root items carry the same value to the helper
        s.runAsRoot = true;
        const LaunchPlan r = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(r.elevated);
        QCOMPARE(r.elevated->items.size(), 1);
        QCOMPARE(r.elevated->items.first().memoryMax, expected);
        QCOMPARE(r.elevated->items.first().memoryHigh, expected);
    }

    // sudo-nopasswd in every run mode — background modes are Kind::Elevated with `sudo -n --`,
    // terminal mode runs the same prefix inside launch.sh (no prompt line, no -k); the widget's
    // allowPasswordlessSudo off → the first available of pkexec, run0 and kdesu with N27; no
    // NOPASSWD rule → N03.
    void sudoNoPasswdEveryMode_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::newRow("detached") << "detached";
        QTest::newRow("headless") << "headless";
        QTest::newRow("service") << "service";
        QTest::newRow("terminal") << "terminal";
    }
    void sudoNoPasswdEveryMode()
    {
        QFETCH(QString, mode);
        ItemInfo it = itemAt(QStringLiteral("/usr/local/sbin/x"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        EffectiveSettings s = defaults(mode);
        s.runAsRoot = true;
        s.elevationMethod = QStringLiteral("sudo-nopasswd");
        s.terminalApp = QStringLiteral("xterm");
        BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.sudoNoPasswd = QStringLiteral("available");
        c.tools.sudoNoPasswdAllowed = true;
        const QStringList prefix{QStringLiteral("/usr/bin/sudo"), QStringLiteral("-n"), QStringLiteral("--"), kHelperNoPasswd};
        LaunchPlan p = CommandBuilder::build(inputFor(it, s), c);
        QVERIFY2(p.error.isEmpty(), qPrintable(p.error));
        QVERIFY(p.elevated);
        QCOMPARE(p.elevated->method, QStringLiteral("sudo-nopasswd"));
        QCOMPARE(p.elevated->elevatorArgv.mid(0, prefix.size()), prefix);
        QVERIFY(!p.elevated->elevatorArgv.contains(QStringLiteral("-k")));
        const int m = p.elevated->elevatorArgv.indexOf(QStringLiteral("--method"));
        QCOMPARE(p.elevated->elevatorArgv.value(m + 1), QStringLiteral("sudo-nopasswd"));
        QVERIFY(!p.warnings.contains(QStringLiteral("N02")));
        QVERIFY(!p.warnings.contains(QStringLiteral("N03")));
        if (mode == QLatin1String("terminal")) {
            QCOMPARE(p.kind, LaunchPlan::Kind::ElevatedTerminal);
            QVERIFY(p.elevated->tty);
            QVERIFY(p.elevated->elevatorEnv.isEmpty());
            const QByteArray script = fileOf(p, QStringLiteral("launch.sh"));
            QVERIFY2(script.contains("'/usr/bin/sudo' -n --") || script.contains("/usr/bin/sudo -n --"), script.constData());
            QVERIFY2(!script.contains("needs administrator rights"), script.constData()); // nothing to type
            QVERIFY2(script.contains(kHelperNoPasswd.toUtf8()), script.constData());
            QVERIFY(p.elevated->elevatorArgv.contains(QStringLiteral("--tty")));
        } else {
            QCOMPARE(p.kind, LaunchPlan::Kind::Elevated);
            QVERIFY(!p.elevated->tty);
            QVERIFY(!p.logPath.isEmpty());
            QVERIFY(!p.elevated->elevatorArgv.contains(QStringLiteral("--tty")));
            QCOMPARE(p.elevated->elevatorEnv, QStringList{QStringLiteral("LANG=en_US.UTF-8")});
        }
        // the widget does not allow passwordless sudo → substitute, N27
        c.tools.sudoNoPasswdAllowed = false;
        p = CommandBuilder::build(inputFor(it, s), c);
        QCOMPARE(p.elevated->method, QStringLiteral("pkexec"));
        QVERIFY(p.warnings.contains(QStringLiteral("N27")));
        QVERIFY(!p.elevated->elevatorArgv.contains(QStringLiteral("/usr/bin/sudo")));
        // allowed, but sudo wants a password → substitute, N03
        c.tools.sudoNoPasswdAllowed = true;
        c.tools.sudoNoPasswd = QStringLiteral("needs-password");
        p = CommandBuilder::build(inputFor(it, s), c);
        QCOMPARE(p.elevated->method, QStringLiteral("pkexec"));
        QVERIFY(p.warnings.contains(QStringLiteral("N03")));
        // never a substitute for another method
        c.tools.sudoNoPasswd = QStringLiteral("available");
        c.tools.pkexecSetuid = false;
        c.tools.run0.clear();
        c.tools.kdesu.clear();
        s.elevationMethod = QStringLiteral("pkexec");
        p = CommandBuilder::build(inputFor(it, s), c);
        QCOMPARE(p.error, QStringLiteral("E10"));
    }

    // A passwordless start without a folder of its own runs in the folder of the file that runs (a
    // protected copy's folder, not the original's the resolver filled in), and in "/" where the
    // default would be the home folder; a configured folder stays as it is
    void sudoNoPasswdWorkingFolder()
    {
        BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.sudoNoPasswd = QStringLiteral("available");
        c.tools.sudoNoPasswdAllowed = true;
        EffectiveSettings s = defaults();
        s.runAsRoot = true;
        s.elevationMethod = QStringLiteral("sudo-nopasswd");
        // the copy of ~/bin/backup runs; the resolver resolved the folder from the original
        ItemInfo copy = itemAt(QStringLiteral("/usr/local/libexec/superlaunchbox/adopted/u/backup-aaaaaaaaaaaa"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        s.workingDir = QStringLiteral("/home/u/bin");
        LaunchPlan p = CommandBuilder::build(inputFor(copy, s), c);
        QVERIFY2(p.error.isEmpty(), qPrintable(p.error));
        QCOMPARE(p.elevated->items.first().cwd, QStringLiteral("/usr/local/libexec/superlaunchbox/adopted/u"));
        // a .desktop item (home folder by default): "/"
        ItemInfo app = itemAt(QStringLiteral("/usr/share/applications/gparted.desktop"), Kind::Desktop, QStringLiteral("bbbbbbbbbbbb"));
        LaunchInput in = inputFor(app, s);
        in.settings.workingDir = c.tools.homeDir;
        in.desktopArgv = {QStringLiteral("/usr/bin/gparted")};
        p = CommandBuilder::build(in, c);
        QVERIFY2(p.error.isEmpty(), qPrintable(p.error));
        QCOMPARE(p.elevated->items.first().cwd, QStringLiteral("/"));
        // a folder the user chose stays (the helper refuses it when it is not protected, S46)
        s.workingDirConfigured = QStringLiteral("/srv/data");
        s.workingDir = QStringLiteral("/srv/data");
        p = CommandBuilder::build(inputFor(copy, s), c);
        QCOMPARE(p.elevated->items.first().cwd, QStringLiteral("/srv/data"));
        // a batch or chain (buildElevated, the method is given) sends the same folders as the start
        // of the item alone: the approval recorded them, and the helper refuses another one (S45)
        s.workingDirConfigured.clear();
        s.workingDir = QStringLiteral("/home/u/bin");
        in.settings = s;
        in.settings.workingDir = c.tools.homeDir;
        const QString sock = c.paths.socketPath(QStringLiteral("fedcba9876543210"));
        ElevatedRequest r = CommandBuilder::buildElevated({inputFor(copy, s), in}, {QStringLiteral("1111111111111111"), QStringLiteral("2222222222222222")}, c,
                                                          QStringLiteral("sudo-nopasswd"), false, sock);
        QCOMPARE(r.items.size(), 2);
        QCOMPARE(r.items.at(0).cwd, QStringLiteral("/usr/local/libexec/superlaunchbox/adopted/u"));
        QCOMPARE(r.items.at(1).cwd, QStringLiteral("/"));
        // other methods keep the resolved folder
        s.elevationMethod = QStringLiteral("pkexec");
        p = CommandBuilder::build(inputFor(copy, s), c);
        QCOMPARE(p.elevated->items.first().cwd, QStringLiteral("/home/u/bin"));
        r = CommandBuilder::buildElevated({inputFor(copy, s)}, {QStringLiteral("1111111111111111")}, c, QStringLiteral("pkexec"), false, sock);
        QCOMPARE(r.items.size(), 1);
        QCOMPARE(r.items.at(0).cwd, QStringLiteral("/home/u/bin"));
    }

    void sudoNoPasswdAdoptAndBatch()
    {
        BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.sudoNoPasswd = QStringLiteral("available");
        c.tools.sudoNoPasswdAllowed = true;
        const QString sock = c.paths.socketPath(QStringLiteral("fedcba9876543210"));
        // adopt runs in the background: sudo -n works there, plain sudo does not
        const ElevatedRequest a = CommandBuilder::buildAdopt(QStringLiteral("/home/alice/bin/fix"), QStringLiteral("fix-2b7e40f1c9a3"), c,
                                                             QStringLiteral("sudo-nopasswd"), sock);
        QCOMPARE(a.elevatorArgv.mid(0, 4), (QStringList{QStringLiteral("/usr/bin/sudo"), QStringLiteral("-n"), QStringLiteral("--"), c.paths.helperNoPasswd}));
        // one batch session for several items: one non-interactive helper, no terminal (no substitute
        // method needed)
        ItemInfo a1 = itemAt(QStringLiteral("/usr/local/sbin/x"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        ItemInfo a2 = itemAt(QStringLiteral("/usr/local/sbin/y"), Kind::Elf, QStringLiteral("bbbbbbbbbbbb"));
        EffectiveSettings s = defaults();
        s.runAsRoot = true;
        s.elevationMethod = QStringLiteral("sudo-nopasswd");
        const ElevatedRequest r = CommandBuilder::buildElevated({inputFor(a1, s), inputFor(a2, s)},
                                                                {QStringLiteral("1111111111111111"), QStringLiteral("2222222222222222")}, c,
                                                                QStringLiteral("sudo-nopasswd"), false, sock);
        QCOMPARE(r.items.size(), 2);
        QVERIFY(!r.tty);
        QCOMPARE(r.elevatorArgv.mid(0, 4), (QStringList{QStringLiteral("/usr/bin/sudo"), QStringLiteral("-n"), QStringLiteral("--"), c.paths.helperNoPasswd}));
        QCOMPARE(r.elevatorArgv.count(QStringLiteral("--item")), 2);
    }

    // The approval session asks for a password, runs the helper itself (never the passwordless
    // copy) with --approve first (polkit's own action and message for it), names the item key, the
    // terminal flag, the working folder, the variables and limits (the password dialog shows what
    // is recorded) and the protected copy, and sends the item without its pin.
    void buildApprove()
    {
        BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        c.tools.sudoNoPasswd = QStringLiteral("available");
        c.tools.sudoNoPasswdAllowed = true;
        const QString sock = c.paths.socketPath(QStringLiteral("fedcba9876543210"));
        RootItemSpec item;
        item.argv = {QStringLiteral("/bin/sh"), QStringLiteral("/usr/local/libexec/superlaunchbox/adopted/alice/fix-2b7e40f1c9a3"), QStringLiteral("--all")};
        item.itemArgIndex = 1;
        item.cwd = QStringLiteral("/home/alice");
        item.unitSuffix = QStringLiteral("k3x9q2ma_2b7e40f1c9a3-0123456789abcdef");
        item.display.enabled = true;
        item.pin = RootItemSpec::Pin{QString(64, QLatin1Char('a')), 1, 2, 3, 4, 5};
        item.env = {QStringLiteral("BORG_REPO=/srv/backup"), QStringLiteral("LANG=C")};
        item.nice = 5;
        item.memoryMax = 104857600;
        CommandBuilder::ApproveOptions o;
        o.key = QStringLiteral("/home/alice/bin/fix");
        o.terminal = true;
        o.adoptSource = QStringLiteral("/home/alice/bin/fix");
        o.adoptName = QStringLiteral("fix-2b7e40f1c9a3");
        o.adoptSha256 = QString(64, QLatin1Char('b'));
        const ElevatedRequest r = CommandBuilder::buildApprove(item, o, c, QStringLiteral("pkexec"), sock);
        QCOMPARE(r.elevatorArgv,
                 (QStringList{QStringLiteral("/usr/bin/pkexec"), QStringLiteral("--disable-internal-agent"), kHelper, QStringLiteral("--approve"),
                              QStringLiteral("/home/alice/bin/fix"), QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"),
                              QStringLiteral("pkexec"), QStringLiteral("--channel"), sock, QStringLiteral("--terminal"), QStringLiteral("--cwd"),
                              QStringLiteral("/home/alice"), QStringLiteral("--env"), QStringLiteral("BORG_REPO=/srv/backup"), QStringLiteral("--env"),
                              QStringLiteral("LANG=C"), QStringLiteral("--limit"), QStringLiteral("nice=5"), QStringLiteral("--limit"),
                              QStringLiteral("memorymax=104857600"), QStringLiteral("--adopt"), QStringLiteral("/home/alice/bin/fix"),
                              QStringLiteral("fix-2b7e40f1c9a3"), QStringLiteral("--sha256"), QString(64, QLatin1Char('b')), QStringLiteral("--item"),
                              QStringLiteral("0"), QStringLiteral("gui"), QStringLiteral("1"), QStringLiteral("3")}
                  + item.argv));
        QCOMPARE(r.approveKey, o.key);
        QCOMPARE(r.items.size(), 1);
        QVERIFY(!r.items.first().pin); // the approval hashes the file itself
        QVERIFY(!r.tty);
        QVERIFY(!r.elevatorEnv.isEmpty());
        // without a copy, not in a terminal, no variables or limits: the key and the folder
        CommandBuilder::ApproveOptions plain;
        plain.key = QStringLiteral("/usr/bin/fwupdmgr");
        RootItemSpec bare = item;
        bare.env.clear();
        bare.nice.reset();
        bare.memoryMax.reset();
        const ElevatedRequest p = CommandBuilder::buildApprove(bare, plain, c, QStringLiteral("run0"), sock);
        const int at = p.elevatorArgv.indexOf(QStringLiteral("--approve"));
        QVERIFY(at > 0);
        QCOMPARE(p.elevatorArgv.at(at - 1), kHelper);
        QCOMPARE(p.elevatorArgv.mid(at, 2), (QStringList{QStringLiteral("--approve"), QStringLiteral("/usr/bin/fwupdmgr")}));
        QCOMPARE(p.elevatorArgv.mid(at + 8, 3), (QStringList{QStringLiteral("--cwd"), QStringLiteral("/home/alice"), QStringLiteral("--item")}));
        QCOMPARE(p.elevatorArgv.count(kHelper), 1);
        // no working folder: no approval (the helper needs one)
        bare.cwd.clear();
        QVERIFY(CommandBuilder::buildApprove(bare, plain, c, QStringLiteral("pkexec"), sock).elevatorArgv.isEmpty());
        // never without a password, never in a terminal, never without a key
        for (const char *method : {"sudo-nopasswd", "sudo"}) {
            QVERIFY(CommandBuilder::buildApprove(item, o, c, QString::fromLatin1(method), sock).elevatorArgv.isEmpty());
        }
        QVERIFY(CommandBuilder::buildApprove(item, CommandBuilder::ApproveOptions(), c, QStringLiteral("pkexec"), sock).elevatorArgv.isEmpty());
        // a protected copy only with the content the user approved: the helper copies nothing else
        CommandBuilder::ApproveOptions unhashed = o;
        unhashed.adoptSha256.clear();
        QVERIFY(CommandBuilder::buildApprove(item, unhashed, c, QStringLiteral("pkexec"), sock).elevatorArgv.isEmpty());
        // the name the approval is listed under is on the command line the dialog shows, without
        // bidirectional controls, other format characters (soft hyphen, zero-width characters, word
        // joiner, byte order mark, tags) or line separators (the helper refuses those there)
        RootItemSpec named = bare;
        named.cwd = QStringLiteral("/");
        named.description = QStringLiteral("Super Launchbox: Back\u202Eup \u2066x\u2069\u2028\u200B\u00AD\u2060\uFEFF\u200D")
            + QString::fromUcs4(U"\U000E0041", 1);
        const ElevatedRequest n = CommandBuilder::buildApprove(named, plain, c, QStringLiteral("pkexec"), sock);
        const int nameAt = n.elevatorArgv.indexOf(QStringLiteral("--name"));
        QVERIFY(nameAt > 0);
        QCOMPARE(n.elevatorArgv.mid(nameAt, 4),
                 (QStringList{QStringLiteral("--name"), QStringLiteral("Super Launchbox: Backup x"), QStringLiteral("--cwd"), QStringLiteral("/")}));
    }

    // The prompt names the item (itemName), not the sanitised window title.
    void sudoPromptUsesItemName()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/a;b $x `y` \\z.sh"), Kind::Shell, QStringLiteral("61b0d4e8f2a7"));
        it.hints.interpreter = QStringLiteral("/bin/bash");
        it.hints.interpreterProgram = QStringLiteral("bash");
        EffectiveSettings s = defaults(QStringLiteral("terminal"));
        s.runAsRoot = true;
        s.terminalApp = QStringLiteral("xterm");
        for (const char *method : {"sudo", "run0"}) {
            s.elevationMethod = QString::fromLatin1(method);
            const LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("5a9c2e7f1b3d4068")));
            QCOMPARE(p.kind, LaunchPlan::Kind::ElevatedTerminal);
            const QByteArray script = fileOf(p, QStringLiteral("launch.sh"));
            const QByteArray line = "printf '%s\\n' 'Super Launchbox: a;b $x `y` \\z.sh needs administrator rights.'\n";
            QVERIFY2(script.contains(line), script.constData());
            QCOMPARE(p.itemName, QStringLiteral("a;b $x `y` \\z.sh"));
        }
    }

    // TERM and COLORTERM reach the inner unit from the terminal and launch.sh, so the inner unit
    // never sets or unsets them, also with inheritEnv off and TERM=dumb in the session
    // (plasmashell's environment has that).
    void terminalKeepsTermVariables()
    {
        LaunchInput in = example2();
        in.settings.inheritEnv = false;
        BuildContext c = ctxFor(QStringLiteral("41d09e6b7a2c58f3"));
        c.baseEnv.insert(QStringLiteral("TERM"), QStringLiteral("dumb"));
        c.baseEnv.insert(QStringLiteral("COLORTERM"), QStringLiteral("truecolor"));
        c.baseEnv.insert(QStringLiteral("EDITOR"), QStringLiteral("vim"));
        const LaunchPlan p = CommandBuilder::build(in, c);
        QCOMPARE(p.kind, LaunchPlan::Kind::Terminal);
        const QString script = QString::fromUtf8(fileOf(p, QStringLiteral("launch.sh")));
        QVERIFY2(!script.contains(QStringLiteral("-E TERM=")), qPrintable(script));
        QVERIFY2(!script.contains(QStringLiteral("-E COLORTERM=")), qPrintable(script)); // only the quoted forwarding line
        QVERIFY2(!script.contains(QStringLiteral("UnsetEnvironment=TERM")), qPrintable(script));
        QVERIFY2(!script.contains(QStringLiteral("UnsetEnvironment=COLORTERM")), qPrintable(script));
        QVERIFY2(script.contains(QStringLiteral("UnsetEnvironment=EDITOR")), qPrintable(script)); // inheritEnv off still applies
        QVERIFY(script.contains(QStringLiteral("set -- -E \"COLORTERM=$COLORTERM\"")));
        QVERIFY(!p.primary.unsetEnvironment.contains(QStringLiteral("TERM")));
        QVERIFY(!p.primary.unsetEnvironment.contains(QStringLiteral("COLORTERM")));
    }

    void adoptRequests()
    {
        // Adopt grammar: elevator prefix + HELPER + proto/method/channel + --adopt SRC NAME |
        // --unadopt NAME; never a terminal; no items.
        const BuildContext c = ctxFor(QStringLiteral("0123456789abcdef"));
        const QString sock = c.paths.socketPath(QStringLiteral("fedcba9876543210"));
        const ElevatedRequest a = CommandBuilder::buildAdopt(QStringLiteral("/home/alice/bin/fix tool.sh"), QStringLiteral("fix_tool.sh-2b7e40f1c9a3"), c,
                                                             QStringLiteral("pkexec"), sock);
        QCOMPARE(a.elevatorArgv,
                 (QStringList{c.tools.pkexec, QStringLiteral("--disable-internal-agent"), c.paths.helper, QStringLiteral("--proto"), QStringLiteral("1"),
                              QStringLiteral("--method"), QStringLiteral("pkexec"), QStringLiteral("--channel"), sock, QStringLiteral("--adopt"),
                              QStringLiteral("/home/alice/bin/fix tool.sh"), QStringLiteral("fix_tool.sh-2b7e40f1c9a3")}));
        QVERIFY(a.items.isEmpty());
        QVERIFY(!a.tty);
        QCOMPARE(a.socketPath, sock);
        const ElevatedRequest u = CommandBuilder::buildAdopt(QString(), QStringLiteral("fix_tool.sh-2b7e40f1c9a3"), c, QStringLiteral("run0"), sock, true);
        QCOMPARE(u.elevatorArgv.mid(u.elevatorArgv.indexOf(c.paths.helper)),
                 (QStringList{c.paths.helper, QStringLiteral("--proto"), QStringLiteral("1"), QStringLiteral("--method"), QStringLiteral("run0"),
                              QStringLiteral("--channel"), sock, QStringLiteral("--unadopt"), QStringLiteral("fix_tool.sh-2b7e40f1c9a3")}));
        QVERIFY(u.elevatorArgv.contains(QStringLiteral("--pipe"))); // run0 without a terminal
        QVERIFY(CommandBuilder::buildAdopt(QStringLiteral("/x"), QStringLiteral("x-1"), c, QStringLiteral("sudo"), sock).elevatorArgv.isEmpty());
        QVERIFY(CommandBuilder::buildAdopt(QStringLiteral("/x"), QString(), c, QStringLiteral("pkexec"), sock).elevatorArgv.isEmpty());
        // the approved content follows the name
        const QString sha(64, QLatin1Char('a'));
        const ElevatedRequest pinned = CommandBuilder::buildAdopt(QStringLiteral("/home/alice/bin/fix"), QStringLiteral("fix-2b7e40f1c9a3"), sha, c,
                                                                  QStringLiteral("pkexec"), sock);
        QCOMPARE(pinned.elevatorArgv.mid(pinned.elevatorArgv.indexOf(QStringLiteral("--adopt"))),
                 (QStringList{QStringLiteral("--adopt"), QStringLiteral("/home/alice/bin/fix"), QStringLiteral("fix-2b7e40f1c9a3"), QStringLiteral("--sha256"), sha}));
        const ElevatedRequest unpinned = CommandBuilder::buildAdopt(QStringLiteral("/home/alice/bin/fix"), QStringLiteral("fix-2b7e40f1c9a3"), QString(), c,
                                                                    QStringLiteral("pkexec"), sock);
        QVERIFY(!unpinned.elevatorArgv.contains(QStringLiteral("--sha256")));
        QVERIFY(!CommandBuilder::buildAdopt(QString(), QStringLiteral("x-1"), sha, c, QStringLiteral("pkexec"), sock, true).elevatorArgv.contains(sha));
    }

    void terminalChainStepsKeepTermVariables()
    {
        // The steps of a terminal chain run in the chain's window, so chain.sh neither sets nor
        // unsets TERM and COLORTERM, whatever inheritEnv says.
        for (const bool inherit : {true, false}) {
            ChainDef chain;
            chain.id = QStringLiteral("5c1e9a3f");
            chain.name = QStringLiteral("Nightly");
            chain.window = QStringLiteral("terminal");
            LaunchInput a = example2();
            LaunchInput b = example5();
            a.settings.inheritEnv = inherit;
            b.settings.inheritEnv = inherit;
            BuildContext c = ctxFor(QStringLiteral("0a2c4e6f8b1d3958"));
            c.baseEnv.insert(QStringLiteral("TERM"), QStringLiteral("dumb"));
            c.baseEnv.insert(QStringLiteral("COLORTERM"), QStringLiteral("truecolor"));
            c.baseEnv.insert(QStringLiteral("EDITOR"), QStringLiteral("vim"));
            const LaunchPlan p = CommandBuilder::buildChain(chain, {a, b}, c);
            QCOMPARE(p.kind, LaunchPlan::Kind::Chain);
            const QString script = QString::fromUtf8(fileOf(p, QStringLiteral("chain.sh")));
            QVERIFY2(!script.contains(QStringLiteral("TERM=")), qPrintable(script));
            QVERIFY2(!script.contains(QStringLiteral("UnsetEnvironment=TERM")), qPrintable(script));
            QVERIFY2(!script.contains(QStringLiteral("UnsetEnvironment=COLORTERM")), qPrintable(script));
            QCOMPARE(script.contains(QStringLiteral("UnsetEnvironment=EDITOR")), !inherit); // inheritEnv still applies
        }
    }

    void singleInstanceNames()
    {
        LaunchInput in = example2();
        in.settings.singleInstance = true;
        LaunchPlan p = CommandBuilder::build(in, ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.primary.name, QStringLiteral("app-superlaunchbox-k3x9q2ma_2b7e40f1c9a3@single-term.service"));
        QCOMPARE(p.trackedUnit, QStringLiteral("app-superlaunchbox-k3x9q2ma_2b7e40f1c9a3@single.service"));
        QCOMPARE(p.runDir, kRB + QStringLiteral("/k3x9q2ma/runs/0123456789abcdef")); // RID still names the run dir
        QVERIFY(QString::fromUtf8(fileOf(p, QStringLiteral("launch.sh"))).contains(QStringLiteral("--unit=app-superlaunchbox-k3x9q2ma_2b7e40f1c9a3@single.service")));
        in.settings.runMode = QStringLiteral("detached");
        in.settings.logOutput = QStringLiteral("file");
        p = CommandBuilder::build(in, ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.primary.name, QStringLiteral("app-superlaunchbox-k3x9q2ma_2b7e40f1c9a3@single.service"));
        QVERIFY(p.logPath.endsWith(QLatin1String("-0123456789abcdef.log")));
        QCOMPARE(p.primary.syslogIdentifier, QStringLiteral("slb-2b7e40f1c9a3-0123456789abcdef"));
        in.settings.runAsRoot = true;
        p = CommandBuilder::build(in, ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.trackedUnit, QStringLiteral("superlaunchbox-alice-k3x9q2ma_2b7e40f1c9a3-single.scope"));
        QCOMPARE(p.elevated->socketPath, kRB + QStringLiteral("/root-0123456789abcdef.sock"));
    }

    void activationToken()
    {
        auto has = [](const QStringList &env) {
            for (const QString &e : env) {
                if (e.startsWith(QLatin1String("XDG_ACTIVATION_TOKEN="))) {
                    return true;
                }
            }
            return false;
        };
        // terminal: on the outer unit (the window), not the program
        LaunchPlan p = CommandBuilder::build(example2(), ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(has(p.primary.environment));
        QVERIFY(!QString::fromUtf8(fileOf(p, QStringLiteral("launch.sh"))).contains(QStringLiteral("XDG_ACTIVATION_TOKEN=")));
        // detached: on the program's unit
        LaunchInput in = example2();
        in.settings.runMode = QStringLiteral("detached");
        in.settings.logOutput = QStringLiteral("file");
        p = CommandBuilder::build(in, ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(has(p.primary.environment));
        // headless: never, and unset
        in.settings.runMode = QStringLiteral("headless");
        p = CommandBuilder::build(in, ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(!has(p.primary.environment));
        QVERIFY(p.primary.unsetEnvironment.contains(QStringLiteral("XDG_ACTIVATION_TOKEN")));
        // root: only with display pass-through
        in.settings.runMode = QStringLiteral("detached");
        in.settings.runAsRoot = true;
        p = CommandBuilder::build(in, ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(!has(p.elevated->items.first().env));
        in.settings.rootDisplay = true;
        p = CommandBuilder::build(in, ctxFor(QStringLiteral("0123456789abcdef")));
        QVERIFY(has(p.elevated->items.first().env));
    }

    void openUrlShortcut()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/Desktop/kde.desktop"), Kind::Desktop, QStringLiteral("eeeeeeeeeeee"));
        it.hints.desktopIsLink = true;
        it.hints.desktopUrl = QStringLiteral("https://kde.org/");
        EffectiveSettings s = defaults();
        s.runAsRoot = true; // run settings do not apply
        const LaunchPlan p = CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef")));
        QCOMPARE(p.kind, LaunchPlan::Kind::OpenUrl);
        QCOMPARE(p.openUrl, QStringLiteral("https://kde.org/"));
        QVERIFY(!p.elevated);
        QVERIFY(p.primary.name.isEmpty());
        QCOMPARE(p.warnings, QStringList{QStringLiteral("N26")});
    }

    void workingDirectory()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/tool"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        EffectiveSettings s = defaults();
        s.workingDirConfigured = QStringLiteral("~");
        QCOMPARE(CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef"))).primary.workingDirectory, QStringLiteral("/home/alice"));
        s.workingDirConfigured = QStringLiteral("/srv//data/../work/");
        QCOMPARE(CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef"))).primary.workingDirectory, QStringLiteral("/srv/work"));
        s.workingDir = QStringLiteral("/opt/x/");
        QCOMPARE(CommandBuilder::build(inputFor(it, s), ctxFor(QStringLiteral("0123456789abcdef"))).primary.workingDirectory, QStringLiteral("/opt/x"));
    }

    void logHeaderEscapes()
    {
        ItemInfo it = itemAt(QStringLiteral("/home/alice/bin/a\nb\x01"), Kind::Elf, QStringLiteral("aaaaaaaaaaaa"));
        it.scannedName = QStringLiteral("evil\nname\t\r\x7f");
        const LaunchPlan p = CommandBuilder::build(inputFor(it, defaults()), ctxFor(QStringLiteral("0123456789abcdef")));
        const QList<QByteArray> lines = p.logHeader.split('\n');
        QCOMPARE(lines.size(), 6); // five lines and the empty rest after the last \n
        for (int i = 0; i < 5; ++i) {
            QVERIFY(lines.at(i).startsWith("# "));
        }
        QCOMPARE(lines.at(0), QByteArray("# Super Launchbox · evil\\nname\\t\\r\\x7f"));
        QVERIFY(lines.at(2).contains("\\n") && lines.at(2).contains("\\x01"));
    }
};

QTEST_GUILESS_MAIN(TestCommandBuilder)
#include "tst_commandbuilder.moc"
