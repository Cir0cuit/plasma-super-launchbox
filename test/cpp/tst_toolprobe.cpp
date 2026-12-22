// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tests of ToolProbe. Everything is detected through the harness: the stub tools on PATH (versions
// in `print:` mode) and a scratch root for the fixed candidate paths ($SLB_TEST_ROOTFS points into
// this test's home for the duration of a case): terminals, elevators with their reason codes, the
// run0 version gate, pkexec's setuid bit, kdesu's su backend, Wine/Proton/umu, Java GUI runtimes,
// the other tools, the Flatpak app list, the distribution install hints, the user manager's cgroup
// controllers from a fixture file, the systemd session state through FakeSystemdClient, `available`
// after the first probe and no probe before the first use, and passwordless sudo:
// `sudo -n -l <slb-root-helper-nopasswd>` and `sudo -n -l` only on request, the three states,
// helperRule / accountRule from the listing, the sudoers line and the reason order
// S20 → S42 → S21 → S43.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>

#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "fakesystemd.h"
#include "fixtures.h"
#include "instanceregistry.h"
#include "paths.h"
#include "stubtools.h"
#include "toolprobe.h"

using namespace Qt::StringLiterals;
using namespace SLB;
using namespace SLB::Test;

namespace
{
void writeFile(const QString &path, const QByteArray &content, int mode = 0644)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    f.write(content);
    f.close();
    QVERIFY(::chmod(QFile::encodeName(path).constData(), mode_t(mode)) == 0);
}

ToolSnapshot probeNow(ToolProbe &probe)
{
    QSignalSpy changed(&probe, &ToolProbe::changed);
    probe.refresh();
    if (!changed.wait(10000)) {
        qWarning() << "probe did not finish";
    }
    return probe.snapshot();
}

const TerminalInfo *terminal(const ToolSnapshot &s, const QString &id)
{
    for (const TerminalInfo &t : s.terminals) {
        if (t.id == id) {
            return &t;
        }
    }
    return nullptr;
}
}

class TestToolProbe : public QObject
{
    Q_OBJECT

private:
    QString m_rootfs;
    QByteArray m_path;
    std::unique_ptr<TempTree> m_tree;

private Q_SLOTS:
    void init()
    {
        m_tree = std::make_unique<TempTree>();
        m_rootfs = m_tree->path(u"rootfs"_s);
        QDir().mkpath(m_rootfs);
        qputenv("SLB_TEST_ROOTFS", QFile::encodeName(m_rootfs));
        m_path = qgetenv("PATH");
        resetStubLog();
        for (const char *tool : {"systemctl", "run0", "sudo", "wine", "flatpak"}) {
            setStubMode(QString::fromLatin1(tool), {});
        }
        writeFile(m_rootfs + u"/etc/os-release"_s, "NAME=\"Fedora Linux\"\nID=fedora\n");
    }

    void cleanup()
    {
        qputenv("PATH", m_path);
        m_tree.reset();
    }

    void noProbeBeforeFirstUse()
    {
        ToolProbe probe;
        QTest::qWait(100);
        QVERIFY(stubCalls().isEmpty()); // the constructor starts nothing
        QSignalSpy available(&probe, &ToolProbe::availableChanged);
        QVERIFY(!probe.available()); // first use starts the probe
        QVERIFY(available.wait(10000));
        QVERIFY(probe.available());
        QCOMPARE(available.size(), 1);
        QVERIFY(!stubCalls(u"systemctl"_s).isEmpty());
        // a second probe emits changed only
        QSignalSpy changed(&probe, &ToolProbe::changed);
        probe.refresh();
        QVERIFY(changed.wait(10000));
        QCOMPARE(available.size(), 1);
    }

    void detectsStubTools()
    {
        setStubMode(u"systemctl"_s, u"print:systemd 259 (259.9-1.fc44)"_s);
        setStubMode(u"wine"_s, u"print:wine-10.0"_s);
        ToolProbe probe;
        const ToolSnapshot s = probeNow(probe);
        const QString stubs = qEnvironmentVariable("SLB_TEST_STUBS");
        QCOMPARE(s.systemctl, stubs + u"/systemctl"_s);
        QCOMPARE(s.systemdRun, stubs + u"/systemd-run"_s);
        QCOMPARE(s.journalctl, stubs + u"/journalctl"_s);
        QCOMPARE(s.systemdVersion, 259);
        QCOMPARE(s.xvfbRun, stubs + u"/xvfb-run"_s);
        QCOMPARE(s.xhost, stubs + u"/xhost"_s);
        QCOMPARE(s.gpg, stubs + u"/gpg"_s);
        QCOMPARE(s.unsquashfs, stubs + u"/unsquashfs"_s);
        QCOMPARE(s.flatpak, stubs + u"/flatpak"_s);
        QCOMPARE(s.stdbuf, stubs + u"/stdbuf"_s);
        QCOMPARE(s.wine, stubs + u"/wine"_s);
        QCOMPARE(s.umuRun, stubs + u"/umu-run"_s);
        QCOMPARE(s.sudo, stubs + u"/sudo"_s);
        QCOMPARE(s.kdesu, stubs + u"/kdesu"_s);
        QCOMPARE(s.pkexec, stubs + u"/pkexec"_s);
        QVERIFY(!s.sleep.isEmpty());
        QCOMPARE(s.uid, uint(::getuid()));
        QCOMPARE(s.homeDir, QDir::homePath());
        QCOMPARE(s.distroId, u"fedora"_s);
        QVERIFY(!s.fusermount); // no /dev/fuse below the scratch root
        // terminals: every built-in id has a stub; konsole and xterm are the tested ones
        QCOMPARE(s.terminals.size(), 10);
        QVERIFY(terminal(s, u"konsole"_s) && terminal(s, u"konsole"_s)->tested);
        QVERIFY(terminal(s, u"xterm"_s) && terminal(s, u"xterm"_s)->tested);
        QVERIFY(terminal(s, u"kitty"_s) && !terminal(s, u"kitty"_s)->tested);
        QCOMPARE(terminal(s, u"foot"_s)->path, stubs + u"/foot"_s);
        QCOMPARE(s.defaultTerminalId, u"konsole"_s); // nothing in kdeglobals → konsole
        // wine runners: wine with its version, umu
        QCOMPARE(s.wineRunners.size(), 2);
        QCOMPARE(s.wineRunners.at(0).kind, u"wine"_s);
        QCOMPARE(s.wineRunners.at(0).version, u"10.0"_s);
        QCOMPARE(s.wineRunners.at(1).kind, u"umu"_s);
        // QML views
        QCOMPARE(probe.terminals().size(), 10);
        QCOMPARE(probe.defaultTerminal(), u"konsole"_s);
        const QVariantMap tools = probe.toolsMap();
        QCOMPARE(tools.keys(), (QStringList{u"flatpak"_s, u"gpg"_s, u"graphicalSessionActive"_s, u"helperInstalled"_s, u"policyInstalled"_s,
                                            u"stdbuf"_s, u"systemdUser"_s, u"unsquashfs"_s, u"xhost"_s, u"xvfbRun"_s}));
        QCOMPARE(tools.value(u"xvfbRun"_s).toBool(), true);
        QCOMPARE(probe.wineRunners().size(), 2);
        // only trusted tools were run, for versions
        for (const StubCall &c : stubCalls()) {
            QVERIFY2(QStringList({u"systemctl"_s, u"sudo"_s, u"wine"_s, u"flatpak"_s, u"run0"_s}).contains(c.tool), qPrintable(c.tool));
        }
        QCOMPARE(stubCalls(u"systemctl"_s).at(0).argv, QStringList{u"--version"_s});
        QCOMPARE(stubCalls(u"sudo"_s).at(0).argv, QStringList{u"-V"_s});
        QCOMPARE(stubCalls(u"wine"_s).at(0).argv, QStringList{u"--version"_s});
    }

    void kdeDefaultTerminal()
    {
        const QString globals = qEnvironmentVariable("XDG_CONFIG_HOME") + u"/kdeglobals"_s;
        writeFile(globals, "[General]\nTerminalApplication=xterm\n");
        ToolProbe probe;
        QCOMPARE(probeNow(probe).defaultTerminalId, u"xterm"_s);
        writeFile(globals, "[General]\nTerminalApplication=sh -l\n"); // a binary that exists but is no built-in
        QCOMPARE(probeNow(probe).defaultTerminalId, u"custom-kde"_s);
        QCOMPARE(probe.snapshot().kdeTerminalApplication, u"sh -l"_s);
        // the words are split as a command line, so a quoted program is found ...
        writeFile(globals, "[General]\nTerminalApplication='sh' -l\n");
        QCOMPARE(probeNow(probe).defaultTerminalId, u"custom-kde"_s);
        // ... and a line that cannot be one is not offered as a terminal
        writeFile(globals, "[General]\nTerminalApplication=sh -c 'x\n");
        QCOMPARE(probeNow(probe).defaultTerminalId, u"konsole"_s);
        writeFile(globals, "[General]\nTerminalApplication=no-such-terminal-xyz\n");
        QCOMPARE(probeNow(probe).defaultTerminalId, u"konsole"_s);
        QFile::remove(globals);
    }

    void run0VersionGate()
    {
        setStubMode(u"systemctl"_s, u"print:systemd 256 (256.1-1)"_s);
        setStubMode(u"run0"_s, u"print:systemd 256 (256.1-1)"_s);
        writeFile(m_rootfs + QStringLiteral(SLB_POLICY_FILE), "<policyconfig/>\n");
        ToolProbe probe;
        ToolSnapshot s = probeNow(probe);
        QCOMPARE(s.systemdVersion, 256);
        QVERIFY(s.run0.isEmpty()); // not offered below 257
        QString reason;
        QVERIFY(!s.elevationAvailable(u"run0"_s, &reason));
        QCOMPARE(reason, u"S20"_s);
        setStubMode(u"systemctl"_s, u"print:systemd 257 (257.2-1)"_s);
        setStubMode(u"run0"_s, u"print:systemd 257 (257.2-1)"_s);
        s = probeNow(probe);
        QCOMPARE(s.run0, qEnvironmentVariable("SLB_TEST_STUBS") + u"/run0"_s);
        QVERIFY2(s.elevationAvailable(u"run0"_s, &reason), qPrintable(reason)); // helper (test libexec) and policy (scratch root) too
    }

    void elevatorsAndPkexecSetuid()
    {
        ToolProbe probe;
        ToolSnapshot s = probeNow(probe);
        QString reason;
        // no policy below the scratch root yet → S21
        QVERIFY(!s.policyInstalled);
        QVERIFY(!s.elevationAvailable(u"sudo"_s, &reason));
        QCOMPARE(reason, u"S21"_s);
        writeFile(m_rootfs + QStringLiteral(SLB_POLICY_FILE), "<policyconfig/>\n");
        s = probeNow(probe);
        QVERIFY(s.policyInstalled);
        QVERIFY2(s.helperInstalled, "the test libexec helper link (slb_test_libexec) is missing");
        // the pkexec stub has no setuid bit → S29
        QVERIFY(!s.pkexecSetuid);
        QVERIFY(!s.elevationAvailable(u"pkexec"_s, &reason));
        QCOMPARE(reason, u"S29"_s);
        QVERIFY(s.elevationAvailable(u"sudo"_s, &reason));
        QVERIFY(s.elevationAvailable(u"kdesu"_s, &reason));
        // a setuid pkexec found first on PATH
        const QString bin = m_rootfs + u"/usr/bin"_s;
        writeFile(bin + u"/pkexec"_s, "#!/bin/sh\nexit 0\n", 04755);
        qputenv("PATH", QFile::encodeName(bin) + ':' + m_path);
        s = probeNow(probe);
        QCOMPARE(s.pkexec, bin + u"/pkexec"_s);
        QVERIFY(s.pkexecSetuid);
        QVERIFY(s.elevationAvailable(u"pkexec"_s, &reason));
        // the QML list
        const QVariantList elevators = probe.elevators();
        QCOMPARE(elevators.size(), 5);
        QCOMPARE(elevators.at(0).toMap().value(u"id"_s).toString(), u"pkexec"_s);
        QCOMPARE(elevators.at(0).toMap().value(u"available"_s).toBool(), true);
        QCOMPARE(elevators.at(3).toMap().value(u"id"_s).toString(), u"run0"_s);
        QCOMPARE(elevators.at(3).toMap().value(u"reason"_s).toString(), u"S20"_s);
        // listed as the probe found it (never checked yet → S43), not with a widget's setting (S42)
        QCOMPARE(elevators.at(4).toMap().value(u"id"_s).toString(), u"sudo-nopasswd"_s);
        QCOMPARE(elevators.at(4).toMap().value(u"available"_s).toBool(), false);
        QCOMPARE(elevators.at(4).toMap().value(u"reason"_s).toString(), u"S43"_s);
    }

    void sudoNoPasswd()
    {
        // `sudo -n -l <helper>` only after probeSudoNoPasswd(); it lists and never runs anything.
        // The helper sudo starts without a password is the passwordless copy, never the helper
        writeFile(m_rootfs + QStringLiteral(SLB_POLICY_FILE), "<policyconfig/>\n");
        const QString helper = Paths::fromEnvironment().helperNoPasswd;
        QVERIFY(helper.endsWith(u"/slb-root-helper-nopasswd"_s));
        QVERIFY(helper != Paths::fromEnvironment().helper);
        const QString sudoScript = writeStubScript(u"sudo-list-emulation"_s, R"SH(#!/bin/sh
if [ "$1" = "-n" ] && [ "$2" = "-l" ]; then
    if [ "$(cat "$SLB_TEST_SUDO_RULE" 2>/dev/null)" = "nopasswd" ]; then
        if [ $# -eq 2 ]; then
            printf 'User alice may run the following commands on host:\n    (ALL) ALL\n    (root) NOPASSWD: %s\n' "$SLB_TEST_SUDO_HELPER"
        else
            printf '%s\n' "$3"
        fi
        exit 0
    fi
    echo "sudo: a password is required" >&2
    exit 1
fi
echo "Sudo version 1.9.17"
)SH");
        setStubMode(u"sudo"_s, u"script:"_s + sudoScript);
        const QString ruleFile = m_tree->path(u"sudo-rule"_s);
        qputenv("SLB_TEST_SUDO_RULE", QFile::encodeName(ruleFile));
        qputenv("SLB_TEST_SUDO_HELPER", QFile::encodeName(helper));

        ToolProbe probe;
        ToolSnapshot s = probeNow(probe);
        QVERIFY(s.sudoNoPasswd.isEmpty()); // not asked for: no list request
        for (const StubCall &c : stubCalls(u"sudo"_s)) {
            QCOMPARE(c.argv, QStringList{u"-V"_s});
        }
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"state"_s).toString(), u"unknown"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"helperRule"_s).toString(), QString()); // not asked: not known
        QVERIFY(s.sudoersLine.startsWith(s.userName + u" ALL=(root) NOPASSWD: "_s));
        QVERIFY(s.sudoersLine.endsWith(helper));
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"sudoersLine"_s).toString(), s.sudoersLine);

        auto checkNow = [&probe] {
            QSignalSpy changed(&probe, &ToolProbe::changed);
            probe.probeSudoNoPasswd();
            for (int i = 0; i < 500 && probe.sudoNoPasswdInfo().value(u"state"_s).toString() == u"checking"_s; ++i) {
                changed.wait(20);
            }
            return probe.snapshot();
        };
        // a password is required → needs-password, S43 once the widget allows it, S42 before
        resetStubLog();
        s = checkNow();
        QCOMPARE(s.sudoNoPasswd, u"needs-password"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"state"_s).toString(), u"needs-password"_s);
        // the listing was refused: no NOPASSWD rule at all
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"helperRule"_s).toString(), u"no"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"accountRule"_s).toString(), u"no"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"mainHelperRule"_s).toString(), u"no"_s);
        bool listed = false, listedAll = false;
        for (const StubCall &c : stubCalls(u"sudo"_s)) {
            if (c.argv.value(0) == u"-n"_s) {
                if (c.argv.size() == 2) {
                    QCOMPARE(c.argv, (QStringList{u"-n"_s, u"-l"_s}));
                    listedAll = true;
                } else {
                    QCOMPARE(c.argv, (QStringList{u"-n"_s, u"-l"_s, helper}));
                    listed = true;
                }
            }
            QVERIFY(!c.argv.contains(u"-k"_s)); // never forgets the user's sudo timestamp
        }
        QVERIFY(listed);
        QVERIFY(listedAll);
        QString reason;
        QVERIFY(!s.elevationAvailable(u"sudo-nopasswd"_s, &reason));
        QCOMPARE(reason, u"S42"_s); // the snapshot ToolProbe hands out is fail-closed
        s.sudoNoPasswdAllowed = true;
        QVERIFY(!s.elevationAvailable(u"sudo-nopasswd"_s, &reason));
        QCOMPARE(reason, u"S43"_s);
        QVERIFY(s.elevationAvailable(u"sudo"_s, &reason)); // plain sudo is unaffected

        // a NOPASSWD rule → available; the listing shows it covers the helper, not every command
        writeFile(ruleFile, "nopasswd");
        s = checkNow();
        QCOMPARE(s.sudoNoPasswd, u"available"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"state"_s).toString(), u"available"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"helperRule"_s).toString(), u"yes"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"accountRule"_s).toString(), u"no"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"mainHelperRule"_s).toString(), u"no"_s); // the copy's rule is not the helper's
        QVERIFY(!s.elevationAvailable(u"sudo-nopasswd"_s, &reason));
        QCOMPARE(reason, u"S42"_s);
        s.sudoNoPasswdAllowed = true;
        QVERIFY2(s.elevationAvailable(u"sudo-nopasswd"_s, &reason), qPrintable(reason));
        // while it checks again, the old listing is not reported (the page would show a removed
        // rule as "set up outside Super Launchbox" until the check ends)
        probe.probeSudoNoPasswd();
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"state"_s).toString(), u"checking"_s);
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"helperRule"_s).toString(), QString());
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"accountRule"_s).toString(), QString());
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"mainHelperRule"_s).toString(), QString());
        s = checkNow();
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"helperRule"_s).toString(), u"yes"_s);
        // the check stays on: a plain refresh lists again
        resetStubLog();
        s = probeNow(probe);
        QCOMPARE(s.sudoNoPasswd, u"available"_s);

        // no sudo at all → missing, S20 first
        const QString noSudo = m_tree->path(u"bin-without-sudo"_s);
        QDir().mkpath(noSudo);
        for (const QString &tool : {u"systemctl"_s, u"systemd-run"_s}) {
            QFile::link(qEnvironmentVariable("SLB_TEST_STUBS") + QLatin1Char('/') + tool, noSudo + QLatin1Char('/') + tool);
        }
        qputenv("PATH", QFile::encodeName(noSudo)); // the stubs only: never a real tool (TestGuard)
        s = checkNow();
        QVERIFY(s.sudo.isEmpty());
        QCOMPARE(probe.sudoNoPasswdInfo().value(u"state"_s).toString(), u"missing"_s);
        s.sudoNoPasswdAllowed = true;
        QVERIFY(!s.elevationAvailable(u"sudo-nopasswd"_s, &reason));
        QCOMPARE(reason, u"S20"_s);
        qunsetenv("SLB_TEST_SUDO_RULE");
        setStubMode(u"sudo"_s, {});
    }

    void sudoNoPasswdReasonOrder()
    {
        ToolSnapshot t;
        t.sudo = u"/usr/bin/sudo"_s;
        t.helperInstalled = t.policyInstalled = true;
        t.sudoNoPasswd = u"available"_s;
        QString reason;
        QVERIFY(!t.elevationAvailable(u"sudo-nopasswd"_s, &reason));
        QCOMPARE(reason, u"S42"_s); // default: fail-closed
        t.sudoNoPasswdAllowed = true;
        t.helperInstalled = false;
        QVERIFY(!t.elevationAvailable(u"sudo-nopasswd"_s, &reason));
        QCOMPARE(reason, u"S21"_s);
        t.helperInstalled = true;
        QVERIFY(t.elevationAvailable(u"sudo-nopasswd"_s, &reason));
        QVERIFY(reason.isEmpty());
    }

    void sudoRsAndKdesu()
    {
        setStubMode(u"sudo"_s, u"print:sudo-rs 0.2.4"_s);
        ToolProbe probe;
        ToolSnapshot s = probeNow(probe);
        QVERIFY(s.sudoRs);
        QVERIFY(!s.kdesuMaySu);
        writeFile(m_rootfs + u"/etc/os-release"_s, "ID=arch\n");
        s = probeNow(probe);
        QVERIFY(s.kdesuMaySu); // Arch builds kdesu with the su backend
        writeFile(m_rootfs + u"/etc/os-release"_s, "ID=fedora\n");
        const QString kdesurc = qEnvironmentVariable("XDG_CONFIG_HOME") + u"/kdesurc"_s;
        writeFile(kdesurc, "[super-user-command]\nsuper-user-command=su\n");
        QVERIFY(probeNow(probe).kdesuMaySu);
        QFile::remove(kdesurc);
        // kdesu found only under a fixed libexec path
        const QString noKdesu = m_tree->path(u"bin-without-kdesu"_s);
        QDir().mkpath(noKdesu);
        for (const QString &tool : {u"systemctl"_s, u"sudo"_s}) {
            QFile::link(qEnvironmentVariable("SLB_TEST_STUBS") + QLatin1Char('/') + tool, noKdesu + QLatin1Char('/') + tool);
        }
        qputenv("PATH", QFile::encodeName(noKdesu) + ":/nonexistent");
        QVERIFY(probeNow(probe).kdesu.isEmpty());
        writeFile(m_rootfs + u"/usr/libexec/kf6/kdesu"_s, "#!/bin/sh\n", 0755);
        QCOMPARE(probeNow(probe).kdesu, m_rootfs + u"/usr/libexec/kf6/kdesu"_s);
    }

    void protonAndSteam()
    {
        const QString steam = QDir::homePath() + u"/.local/share/Steam"_s;
        writeFile(steam + u"/steamapps/common/Proton 9.0/proton"_s, "#!/usr/bin/env python3\n", 0755);
        writeFile(steam + u"/steamapps/common/Proton 9.0/version"_s, "1712345678 proton-9.0-4\n");
        writeFile(steam + u"/compatibilitytools.d/GE-Proton9-20/proton"_s, "#!/usr/bin/env python3\n", 0755);
        writeFile(m_rootfs + u"/usr/share/steam/compatibilitytools.d/GE-Proton10-1/proton"_s, "#!/usr/bin/env python3\n", 0755);
        ToolProbe probe;
        const ToolSnapshot s = probeNow(probe);
        QCOMPARE(s.steamRoot, QFileInfo(steam).canonicalFilePath());
        QStringList protons;
        for (const WineRunnerInfo &w : s.wineRunners) {
            if (w.kind == QLatin1String("proton")) {
                protons.append(w.id + u"="_s + w.version);
                QVERIFY(QFileInfo(w.path + u"/proton"_s).isFile());
            }
        }
        QCOMPARE(protons, (QStringList{u"proton:Proton 9.0=proton-9.0-4"_s, u"proton:GE-Proton9-20=GE-Proton9-20"_s, u"proton:GE-Proton10-1=GE-Proton10-1"_s}));
        QDir(QDir::homePath() + u"/.local/share/Steam"_s).removeRecursively();
    }

    void javaRuntimes()
    {
        writeFile(m_rootfs + u"/usr/lib/jvm/java-21-openjdk/bin/java"_s, "#!/bin/sh\n", 0755);
        writeFile(m_rootfs + u"/usr/lib/jvm/java-21-openjdk/lib/libawt_xawt.so"_s, "");
        writeFile(m_rootfs + u"/usr/lib/jvm/java-25-headless/bin/java"_s, "#!/bin/sh\n", 0755);
        writeFile(m_rootfs + u"/usr/lib/jvm/java-8-openjdk/bin/java"_s, "#!/bin/sh\n", 0755);
        writeFile(m_rootfs + u"/usr/lib/jvm/java-8-openjdk/jre/lib/amd64/libawt_xawt.so"_s, "");
        ToolProbe probe;
        const ToolSnapshot s = probeNow(probe);
        QCOMPARE(s.javas.size(), 4); // the stub on PATH plus the three JVMs
        QCOMPARE(s.javas.at(0).path, qEnvironmentVariable("SLB_TEST_STUBS") + u"/java"_s);
        QCOMPARE(s.javas.at(1).home, m_rootfs + u"/usr/lib/jvm/java-21-openjdk"_s);
        QVERIFY(s.javas.at(1).gui);
        QVERIFY(!s.javas.at(2).gui);
        QVERIFY(s.javas.at(3).gui);
        QCOMPARE(probe.javaRuntimes().size(), 4);
    }

    void libfuse2()
    {
        ToolProbe probe;
        QVERIFY(!probeNow(probe).libfuse2);
        writeFile(m_rootfs + u"/usr/lib64/libfuse.so.2"_s, "");
        QVERIFY(probeNow(probe).libfuse2);
    }

    void flatpakApps()
    {
        setStubMode(u"flatpak"_s, u"print:org.kde.kate"_s);
        ToolProbe probe;
        QSignalSpy apps(&probe, &ToolProbe::flatpakAppsChanged);
        probeNow(probe);
        QTRY_VERIFY(probe.snapshot().flatpakApps.contains(u"org.kde.kate"_s));
        QVERIFY(apps.size() >= 1);
        const QList<StubCall> calls = stubCalls(u"flatpak"_s);
        QVERIFY(!calls.isEmpty());
        QCOMPARE(calls.at(0).argv, (QStringList{u"list"_s, u"--app"_s, u"--columns=application"_s}));
        setStubMode(u"flatpak"_s, u"print:org.gimp.GIMP"_s);
        probe.refreshFlatpakApps();
        QVERIFY(apps.wait(10000));
        QCOMPARE(probe.snapshot().flatpakApps, QSet<QString>{u"org.gimp.GIMP"_s});
    }

    void installHints_data()
    {
        QTest::addColumn<QByteArray>("osRelease");
        QTest::addColumn<QString>("tool");
        QTest::addColumn<QString>("hint");
        QTest::newRow("fedora xvfb") << QByteArray("ID=fedora\n") << "xvfb" << "sudo dnf install xorg-x11-server-Xvfb";
        QTest::newRow("fedora java") << QByteArray("ID=fedora\n") << "java" << "sudo dnf install java-latest-openjdk";
        QTest::newRow("fedora libfuse2") << QByteArray("ID=fedora\n") << "libfuse2" << "sudo dnf install fuse-libs";
        QTest::newRow("fedora gpg") << QByteArray("ID=fedora\n") << "gpg" << "sudo dnf install gnupg2";
        QTest::newRow("debian xhost") << QByteArray("ID=debian\n") << "xhost" << "sudo apt install x11-xserver-utils";
        QTest::newRow("debian libfuse2") << QByteArray("ID=debian\n") << "libfuse2" << "sudo apt install libfuse2t64";
        QTest::newRow("ubuntu java") << QByteArray("ID=ubuntu\nID_LIKE=debian\n") << "java" << "sudo apt install default-jre";
        QTest::newRow("mint via ID_LIKE") << QByteArray("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n") << "kdesu" << "sudo apt install kde-cli-tools";
        QTest::newRow("arch xvfb") << QByteArray("ID=arch\n") << "xvfb" << "sudo pacman -S xorg-server-xvfb";
        QTest::newRow("arch squashfs") << QByteArray("ID=arch\n") << "squashfs" << "sudo pacman -S squashfs-tools";
        QTest::newRow("arch wine") << QByteArray("ID=arch\n") << "wine" << "sudo pacman -S wine";
        QTest::newRow("arch kdesu") << QByteArray("ID=arch\n") << "kdesu" << "sudo pacman -S kde-cli-tools";
        QTest::newRow("unknown distro") << QByteArray("ID=gentoo\n") << "xvfb" << "";
        QTest::newRow("unknown tool") << QByteArray("ID=fedora\n") << "frobnicator" << "";
    }

    void installHints()
    {
        QFETCH(QByteArray, osRelease);
        QFETCH(QString, tool);
        QFETCH(QString, hint);
        writeFile(m_rootfs + u"/etc/os-release"_s, osRelease);
        ToolProbe probe;
        probeNow(probe);
        QCOMPARE(probe.installHint(tool), hint);
    }

    void cgroupControllers()
    {
        QFile self(u"/proc/self/cgroup"_s);
        QVERIFY(self.open(QIODevice::ReadOnly));
        const QString line = QString::fromUtf8(self.readAll()).split(QLatin1Char('\n')).filter(QRegularExpression(u"^0::"_s)).value(0);
        const QString marker = u"/user@"_s + QString::number(::getuid()) + u".service"_s;
        const qsizetype at = line.indexOf(marker);
        if (at < 0) {
            QSKIP("the test does not run below the systemd user manager");
        }
        const QString prefix = line.mid(3, at - 3 + marker.size());
        writeFile(m_rootfs + u"/sys/fs/cgroup"_s + prefix + u"/cgroup.controllers"_s, "cpu io memory pids\n");
        ToolProbe probe;
        QCOMPARE(probeNow(probe).userCgroupControllers, (QSet<QString>{u"cpu"_s, u"io"_s, u"memory"_s, u"pids"_s}));
    }

    void displayValues()
    {
        qputenv("WAYLAND_DISPLAY", "wayland-slbtest");
        qputenv("DISPLAY", ":99");
        ToolProbe probe;
        const ToolSnapshot s = probeNow(probe);
        QCOMPARE(s.waylandDisplay, u"wayland-slbtest"_s);
        QCOMPARE(s.display, u":99"_s);
        QCOMPARE(s.xdgRuntimeDir, qEnvironmentVariable("XDG_RUNTIME_DIR"));
        qputenv("WAYLAND_DISPLAY", "");
        qputenv("DISPLAY", "");
    }

    void unitUser()
    {
        ToolProbe probe;
        const ToolSnapshot s = probeNow(probe);
        QVERIFY(!s.userName.isEmpty());
        QVERIFY(!s.unitUser.isEmpty());
    }

    void systemdSession()
    {
        auto *registry = new InstanceRegistry(scratchPaths(), qEnvironmentVariable("XDG_CONFIG_HOME"));
        InstanceRegistry::setSharedForTesting(registry);
        FakeSystemdClient fake;
        registry->setSystemdForTesting(&fake);
        fake.setAvailable(SystemdClient::Bus::Session, true);
        SystemdClient::UnitState state;
        state.name = u"graphical-session.target"_s;
        state.loaded = true;
        state.activeState = u"inactive"_s;
        fake.setUnit(SystemdClient::Bus::Session, state);
        ToolProbe probe;
        ToolSnapshot s = probeNow(probe);
        QVERIFY(s.systemdUser);
        QVERIFY(!s.graphicalSessionActive);
        // At login the target is reached only after plasmashell started: no new probe is needed.
        QSignalSpy changed(&probe, &ToolProbe::changed);
        state.activeState = u"active"_s;
        fake.setUnit(SystemdClient::Bus::Session, state);
        QCOMPARE(changed.size(), 1);
        QVERIFY(probe.snapshot().graphicalSessionActive);
        fake.setUnit(SystemdClient::Bus::Session, state);
        QCOMPARE(changed.size(), 1);
        QVERIFY(probeNow(probe).graphicalSessionActive);
        fake.setAvailable(SystemdClient::Bus::Session, false);
        QVERIFY(!probeNow(probe).systemdUser);
        InstanceRegistry::setSharedForTesting(nullptr);
        delete registry;
    }

    void snapshotForTesting()
    {
        ToolProbe probe;
        QSignalSpy available(&probe, &ToolProbe::availableChanged);
        ToolSnapshot fake = fakeTools();
        probe.setSnapshotForTesting(fake);
        QCOMPARE(available.size(), 1);
        QVERIFY(probe.available());
        QCOMPARE(probe.snapshot().userName, u"alice"_s);
        probe.refresh(); // no probing afterwards
        QTest::qWait(200);
        QCOMPARE(probe.snapshot().userName, u"alice"_s);
        QVERIFY(stubCalls().isEmpty());
    }

    void sharedInstance()
    {
        ToolProbe own;
        ToolProbe::setSharedForTesting(&own);
        QCOMPARE(ToolProbe::shared(), &own);
        ToolProbe::setSharedForTesting(nullptr);
        ToolProbe *created = ToolProbe::shared();
        QVERIFY(created && created != &own);
        QCOMPARE(ToolProbe::shared(), created);
    }
};

QTEST_GUILESS_MAIN(TestToolProbe)
#include "tst_toolprobe.moc"
