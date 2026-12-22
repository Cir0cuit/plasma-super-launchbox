// SPDX-License-Identifier: GPL-2.0-or-later
//
// UnitProperties::fromSpec: every row of the property table with its D-Bus signature and value
// type, the table order, omission of unset fields (never a default value), RemainAfterExit always
// present, and the three output modes.

#include <QObject>
#include <QTest>

#include "systemdclient.h"

using namespace SLB;

namespace
{
using Props = QList<UnitProperties::Property>;

UnitSpec fullSpec()
{
    UnitSpec s;
    s.name = QStringLiteral("app-superlaunchbox-k3x9q2ma_5d0c2e9a71b4@8f3a1c27d94e0b65.service");
    s.description = QStringLiteral("Super Launchbox: Inkview");
    s.slice = QStringLiteral("app-superlaunchbox.slice");
    s.execArgv = {QStringLiteral("/home/alice/Apps/inkview/inkview"), QStringLiteral("--x"), QStringLiteral("a b")};
    s.type = QStringLiteral("exec");
    s.exitType = QStringLiteral("cgroup");
    s.remainAfterExit = true;
    s.workingDirectory = QStringLiteral("/home/alice/Apps/inkview");
    s.environment = {QStringLiteral("A=1"), QStringLiteral("B=$HOME")};
    s.unsetEnvironment = {QStringLiteral("DISPLAY")};
    s.standardInput = QStringLiteral("null");
    s.outputMode = QStringLiteral("file");
    s.outputFile = QStringLiteral("/home/alice/.local/state/superlaunchbox/k3x9q2ma/logs/5d0c2e9a71b4/20261019-143005-8f3a1c27d94e0b65.log");
    s.syslogIdentifier = QStringLiteral("slb-5d0c2e9a71b4-8f3a1c27d94e0b65");
    s.timeoutStopUSec = 90'000'000;
    s.nice = 5;
    s.ioClass = 3;
    s.ioPriority = 7;
    s.cpuQuotaPerSecUSec = 500'000;
    s.memoryMax = 512ULL * 1024 * 1024;
    s.memoryHigh = 256ULL * 1024 * 1024;
    s.cpuWeight = 50;
    s.restart = QStringLiteral("on-failure");
    s.restartUSec = 5'000'000;
    s.startLimitIntervalUSec = 60'000'000;
    s.startLimitBurst = 3;
    return s;
}

QStringList names(const Props &props)
{
    QStringList out;
    for (const auto &p : props) {
        out.append(p.name);
    }
    return out;
}

const UnitProperties::Property *find(const Props &props, const QString &name)
{
    for (const auto &p : props) {
        if (p.name == name) {
            return &p;
        }
    }
    return nullptr;
}

/// The QVariant type matches the D-Bus signature (what DBusSystemdClient puts on the wire).
bool typeMatches(const UnitProperties::Property &p)
{
    const int id = p.value.metaType().id();
    if (p.signature == QLatin1String("s")) {
        return id == QMetaType::QString;
    }
    if (p.signature == QLatin1String("b")) {
        return id == QMetaType::Bool;
    }
    if (p.signature == QLatin1String("as")) {
        return id == QMetaType::QStringList;
    }
    if (p.signature == QLatin1String("i")) {
        return id == QMetaType::Int;
    }
    if (p.signature == QLatin1String("u")) {
        return id == QMetaType::UInt;
    }
    if (p.signature == QLatin1String("t")) {
        return id == QMetaType::ULongLong;
    }
    if (p.signature == QLatin1String("a(sasas)")) {
        return id == QMetaType::QVariantList;
    }
    return false;
}
}

class TestUnitProperties : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void fullTableInOrder()
    {
        const Props props = UnitProperties::fromSpec(fullSpec());
        QCOMPARE(names(props),
                 QStringList({QStringLiteral("Description"),
                              QStringLiteral("Slice"),
                              QStringLiteral("ExecStartEx"),
                              QStringLiteral("Type"),
                              QStringLiteral("ExitType"),
                              QStringLiteral("RemainAfterExit"),
                              QStringLiteral("WorkingDirectory"),
                              QStringLiteral("Environment"),
                              QStringLiteral("UnsetEnvironment"),
                              QStringLiteral("StandardInput"),
                              QStringLiteral("StandardOutputFileToAppend"),
                              QStringLiteral("StandardErrorFileToAppend"),
                              QStringLiteral("SyslogIdentifier"),
                              QStringLiteral("TimeoutStopUSec"),
                              QStringLiteral("Nice"),
                              QStringLiteral("IOSchedulingClass"),
                              QStringLiteral("IOSchedulingPriority"),
                              QStringLiteral("CPUQuotaPerSecUSec"),
                              QStringLiteral("MemoryMax"),
                              QStringLiteral("MemoryHigh"),
                              QStringLiteral("CPUWeight"),
                              QStringLiteral("Restart"),
                              QStringLiteral("RestartUSec"),
                              QStringLiteral("StartLimitIntervalUSec"),
                              QStringLiteral("StartLimitBurst")}));
    }

    void signaturesAndValues_data()
    {
        QTest::addColumn<QString>("name");
        QTest::addColumn<QString>("signature");
        QTest::addColumn<QVariant>("value");
        const UnitSpec s = fullSpec();
        QTest::newRow("Description") << QStringLiteral("Description") << QStringLiteral("s") << QVariant(s.description);
        QTest::newRow("Slice") << QStringLiteral("Slice") << QStringLiteral("s") << QVariant(QStringLiteral("app-superlaunchbox.slice"));
        QTest::newRow("Type") << QStringLiteral("Type") << QStringLiteral("s") << QVariant(QStringLiteral("exec"));
        QTest::newRow("ExitType") << QStringLiteral("ExitType") << QStringLiteral("s") << QVariant(QStringLiteral("cgroup"));
        QTest::newRow("RemainAfterExit") << QStringLiteral("RemainAfterExit") << QStringLiteral("b") << QVariant(true);
        QTest::newRow("WorkingDirectory") << QStringLiteral("WorkingDirectory") << QStringLiteral("s") << QVariant(s.workingDirectory);
        QTest::newRow("Environment") << QStringLiteral("Environment") << QStringLiteral("as") << QVariant(s.environment);
        QTest::newRow("UnsetEnvironment") << QStringLiteral("UnsetEnvironment") << QStringLiteral("as") << QVariant(s.unsetEnvironment);
        QTest::newRow("StandardInput") << QStringLiteral("StandardInput") << QStringLiteral("s") << QVariant(QStringLiteral("null"));
        QTest::newRow("StandardOutputFileToAppend") << QStringLiteral("StandardOutputFileToAppend") << QStringLiteral("s") << QVariant(s.outputFile);
        QTest::newRow("StandardErrorFileToAppend") << QStringLiteral("StandardErrorFileToAppend") << QStringLiteral("s") << QVariant(s.outputFile);
        QTest::newRow("SyslogIdentifier") << QStringLiteral("SyslogIdentifier") << QStringLiteral("s") << QVariant(s.syslogIdentifier);
        QTest::newRow("TimeoutStopUSec") << QStringLiteral("TimeoutStopUSec") << QStringLiteral("t") << QVariant::fromValue<qulonglong>(90'000'000);
        QTest::newRow("Nice") << QStringLiteral("Nice") << QStringLiteral("i") << QVariant(5);
        QTest::newRow("IOSchedulingClass") << QStringLiteral("IOSchedulingClass") << QStringLiteral("i") << QVariant(3);
        QTest::newRow("IOSchedulingPriority") << QStringLiteral("IOSchedulingPriority") << QStringLiteral("i") << QVariant(7);
        QTest::newRow("CPUQuotaPerSecUSec") << QStringLiteral("CPUQuotaPerSecUSec") << QStringLiteral("t") << QVariant::fromValue<qulonglong>(500'000);
        QTest::newRow("MemoryMax") << QStringLiteral("MemoryMax") << QStringLiteral("t") << QVariant::fromValue<qulonglong>(512ULL * 1024 * 1024);
        QTest::newRow("MemoryHigh") << QStringLiteral("MemoryHigh") << QStringLiteral("t") << QVariant::fromValue<qulonglong>(256ULL * 1024 * 1024);
        QTest::newRow("CPUWeight") << QStringLiteral("CPUWeight") << QStringLiteral("t") << QVariant::fromValue<qulonglong>(50);
        QTest::newRow("Restart") << QStringLiteral("Restart") << QStringLiteral("s") << QVariant(QStringLiteral("on-failure"));
        QTest::newRow("RestartUSec") << QStringLiteral("RestartUSec") << QStringLiteral("t") << QVariant::fromValue<qulonglong>(5'000'000);
        QTest::newRow("StartLimitIntervalUSec") << QStringLiteral("StartLimitIntervalUSec") << QStringLiteral("t")
                                                << QVariant::fromValue<qulonglong>(60'000'000);
        QTest::newRow("StartLimitBurst") << QStringLiteral("StartLimitBurst") << QStringLiteral("u") << QVariant::fromValue<uint>(3);
    }

    void signaturesAndValues()
    {
        QFETCH(QString, name);
        QFETCH(QString, signature);
        QFETCH(QVariant, value);
        const Props props = UnitProperties::fromSpec(fullSpec());
        const auto *p = find(props, name);
        QVERIFY2(p, qPrintable(name));
        QCOMPARE(p->signature, signature);
        QVERIFY2(typeMatches(*p), qPrintable(name + QLatin1Char(' ') + QString::fromLatin1(p->value.typeName())));
        QCOMPARE(p->value, value);
    }

    void execStartEx()
    {
        const UnitSpec s = fullSpec();
        const auto props = UnitProperties::fromSpec(s); // kept: find() points into it
        const auto *p = find(props, QStringLiteral("ExecStartEx"));
        QVERIFY(p);
        QCOMPARE(p->signature, QStringLiteral("a(sasas)"));
        QVERIFY(typeMatches(*p));
        const QVariantList list = p->value.toList();
        QCOMPARE(list.size(), 1);
        const QVariantList command = list.constFirst().toList();
        QCOMPARE(command.size(), 3);
        QCOMPARE(command.at(0).toString(), s.execArgv.constFirst()); // path
        QCOMPARE(command.at(1).toStringList(), s.execArgv); // argv[0] included
        QCOMPARE(command.at(2).toStringList(), QStringList{QStringLiteral("no-env-expand")});
    }

    void unsetFieldsOmitted()
    {
        UnitSpec s;
        s.name = QStringLiteral("x.service");
        s.type.clear();
        s.exitType.clear();
        s.standardInput.clear();
        s.outputMode.clear();
        s.timeoutStopUSec = 0;
        s.remainAfterExit = false;
        const Props props = UnitProperties::fromSpec(s);
        QCOMPARE(names(props), QStringList{QStringLiteral("RemainAfterExit")}); // always sent, even false
        QCOMPARE(props.constFirst().value, QVariant(false));
    }

    void defaultsOfAPlainSpec()
    {
        UnitSpec s; // UnitSpec defaults: exec, cgroup, RemainAfterExit, stdin null, file output without a file, 90 s
        s.execArgv = {QStringLiteral("/bin/true")};
        const Props props = UnitProperties::fromSpec(s);
        QCOMPARE(names(props),
                 QStringList({QStringLiteral("ExecStartEx"),
                              QStringLiteral("Type"),
                              QStringLiteral("ExitType"),
                              QStringLiteral("RemainAfterExit"),
                              QStringLiteral("StandardInput"),
                              QStringLiteral("TimeoutStopUSec")}));
        for (const auto &p : props) {
            QVERIFY2(typeMatches(p), qPrintable(p.name));
        }
    }

    void outputModes_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<QString>("file");
        QTest::addColumn<QStringList>("expectNames");
        QTest::addColumn<QString>("expectValue");
        QTest::newRow("file") << QStringLiteral("file") << QStringLiteral("/tmp/x.log")
                              << QStringList({QStringLiteral("StandardOutputFileToAppend"), QStringLiteral("StandardErrorFileToAppend")})
                              << QStringLiteral("/tmp/x.log");
        QTest::newRow("journal") << QStringLiteral("journal") << QString()
                                 << QStringList({QStringLiteral("StandardOutput"), QStringLiteral("StandardError")}) << QStringLiteral("journal");
        QTest::newRow("null") << QStringLiteral("null") << QString() << QStringList({QStringLiteral("StandardOutput"), QStringLiteral("StandardError")})
                              << QStringLiteral("null");
        QTest::newRow("file without a file") << QStringLiteral("file") << QString() << QStringList() << QString();
    }

    void outputModes()
    {
        QFETCH(QString, mode);
        QFETCH(QString, file);
        QFETCH(QStringList, expectNames);
        QFETCH(QString, expectValue);
        UnitSpec s;
        s.outputMode = mode;
        s.outputFile = file;
        const Props props = UnitProperties::fromSpec(s);
        QStringList outputNames;
        for (const auto &p : props) {
            if (p.name.startsWith(QLatin1String("StandardOutput")) || p.name.startsWith(QLatin1String("StandardError"))) {
                outputNames.append(p.name);
                QCOMPARE(p.signature, QStringLiteral("s"));
                QCOMPARE(p.value.toString(), expectValue);
            }
        }
        QCOMPARE(outputNames, expectNames);
    }

    void optionalZeroValuesAreSent()
    {
        // an optional that is set is sent even when its value is 0 (Nice=0 is a choice, not "unset")
        UnitSpec s;
        s.nice = 0;
        s.ioPriority = 0;
        const Props props = UnitProperties::fromSpec(s);
        QVERIFY(find(props, QStringLiteral("Nice")));
        QVERIFY(find(props, QStringLiteral("IOSchedulingPriority")));
        QVERIFY(!find(props, QStringLiteral("IOSchedulingClass")));
        QVERIFY(!find(props, QStringLiteral("Restart")));
        QVERIFY(!find(props, QStringLiteral("RestartUSec")));
        QVERIFY(!find(props, QStringLiteral("StartLimitBurst")));
    }
};

QTEST_GUILESS_MAIN(TestUnitProperties)
#include "tst_unitproperties.moc"
