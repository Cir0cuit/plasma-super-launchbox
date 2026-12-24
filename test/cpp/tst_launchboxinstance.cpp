// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_launchboxinstance — LaunchboxInstance. Runs on a private session bus (DBUS).
//
// The instance is driven like Services.qml does: classBegin(), input setters, componentComplete().
// A FakeSystemdClient is injected into the process-wide InstanceRegistry, so nothing reaches a real
// systemd. Covered against the stubs: unit creation without I/O and in dependency order, the
// destruction order (QObject::destroyed of every unit), token generation and write-back, the echo
// no-op, emptyReason "no-folders", preview writing nothing, currentTab in ui.json (never in the
// widget config), requestLaunch never launching, the wiring that is visible as signals,
// registry collisions, final removal, model rows, KRunner, adopt / unadopt, the ConfigSecurity lists,
// the writes of ItemStore::loadConfig, a sidecar written by another instance being seen and "link"
// drops ignoring directories.

#include <QDir>
#include <QCryptographicHash>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QQmlEngine>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTest>
#include <QUrl>

#include <algorithm>
#include <functional>

#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "apicheck.h"
#include "configmigration.h"
#include "fakesystemd.h"
#include "fixtures.h"
#include "instanceregistry.h"
#include "jsonutil.h"
#include "krunnerservice.h"
#include "launchboxinstance.h"
#include "safetychecker.h"
#include "stubtools.h"
#include "toolprobe.h"
#include "truststore.h"
#include "unitnames.h"
#include "unituser.h"

using namespace SLB;

namespace
{
const QRegularExpression kTokenRe(QStringLiteral("^[a-z0-9]{8}$"));

using Configure = std::function<void(LaunchboxInstance &)>;

std::unique_ptr<LaunchboxInstance> makeInstance(const QString &token, const Configure &configure = {}, bool complete = true)
{
    auto inst = std::make_unique<LaunchboxInstance>();
    inst->classBegin();
    inst->setAppletId(7);
    inst->setInstanceToken(token);
    inst->setKrunnerEnabled(false);
    if (configure) {
        configure(*inst);
    }
    if (complete) {
        inst->componentComplete();
    }
    return inst;
}

QList<QObject *> unitsOf(const LaunchboxInstance &inst)
{
    return {inst.store(), inst.model(), inst.items(), inst.login(), inst.runs(), inst.launcher(), inst.batches(),
            inst.history(), inst.logs(), inst.safety(), inst.notifier(), inst.signatures()};
}

QStringList filesBelow(const QString &dir)
{
    QStringList out;
    QDirIterator it(dir, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        out << it.next();
    }
    out.sort();
    return out;
}

/// One folder with the id "0000f01d".
QString foldersJson(const QString &path, bool enabled = true)
{
    const QJsonArray folders{QJsonObject{{QStringLiteral("id"), QStringLiteral("0000f01d")}, {QStringLiteral("path"), path}, {QStringLiteral("enabled"), enabled}}};
    return QString::fromUtf8(QJsonDocument(folders).toJson(QJsonDocument::Compact));
}

QStringList problemTexts(const LaunchboxInstance &inst)
{
    QStringList out;
    const QVariantList problems = inst.folderProblems();
    for (const QVariant &p : problems) {
        out << p.toMap().value(QStringLiteral("message")).toString();
    }
    return out;
}

QString chainsJson(const QString &id, const QString &name)
{
    const QJsonArray chains{QJsonObject{{QStringLiteral("id"), id},
                                        {QStringLiteral("name"), name},
                                        {QStringLiteral("icon"), QString()},
                                        {QStringLiteral("steps"), QJsonArray{QJsonObject{{QStringLiteral("key"), QStringLiteral("/k/step")}}}},
                                        {QStringLiteral("mode"), QStringLiteral("sequential")},
                                        {QStringLiteral("stopOnFailure"), true}}};
    return QString::fromUtf8(QJsonDocument(chains).toJson(QJsonDocument::Compact));
}
}

class TestLaunchboxInstance : public QObject
{
    Q_OBJECT

    Test::FakeSystemdClient *m_systemd = nullptr;
    Paths m_paths;

private Q_SLOTS:
    void initTestCase()
    {
        qputenv("SLB_TEST_TIME_SCALE", "0.02"); // ui.json debounce 2 s → 40 ms
        m_paths = Test::scratchPaths();
        m_systemd = new Test::FakeSystemdClient(this);
        auto *registry = new InstanceRegistry(m_paths, qEnvironmentVariable("XDG_CONFIG_HOME"), this);
        registry->setSystemdForTesting(m_systemd);
        InstanceRegistry::setSharedForTesting(registry);
        auto *probe = new ToolProbe(this);
        ToolSnapshot tools = Test::fakeTools();
        tools.homeDir = QDir::homePath();
        probe->setSnapshotForTesting(tools);
        ToolProbe::setSharedForTesting(probe);
    }

    void constructionCreatesUnitsWithoutIo()
    {
        const QStringList before = filesBelow(m_paths.stateBase);
        auto inst = makeInstance(QStringLiteral("lbi00001"), {}, false);
        QVERIFY(!inst->ready());
        QVERIFY(inst->store() && inst->model() && inst->items() && inst->login());
        QVERIFY(inst->runs() && inst->logs() && inst->history() && inst->notifier());
        // every CONSTANT unit exists from the constructor (TrustStore gets its file later)
        QVERIFY(inst->safety() && inst->signatures() && inst->launcher() && inst->batches());
        QVERIFY(inst->tools() == ToolProbe::shared());
        for (QObject *unit : unitsOf(*inst)) {
            QCOMPARE(QQmlEngine::objectOwnership(unit), QQmlEngine::CppOwnership);
            QVERIFY(unit->parent() != inst.get());
        }
        QCOMPARE(inst->property("_slb_unitOrder").toStringList(),
                 (QStringList{QStringLiteral("store"), QStringLiteral("trust"), QStringLiteral("scanner"), QStringLiteral("fileOps"), QStringLiteral("model"),
                              QStringLiteral("items"), QStringLiteral("login"), QStringLiteral("logs"), QStringLiteral("history"), QStringLiteral("notifier"),
                              QStringLiteral("runs"), QStringLiteral("safety"), QStringLiteral("signatures"), QStringLiteral("launcher"),
                              QStringLiteral("batches")}));
        // input setters before componentComplete only store values
        inst->setCurrentTab(QStringLiteral("kind:elf"));
        inst->setCfgFolders(QStringLiteral("[]"));
        QCOMPARE(filesBelow(m_paths.stateBase), before);
        QCOMPARE(m_systemd->calls.size(), 0);
    }

    void componentCompleteInitialisesInOrder()
    {
        auto inst = makeInstance(QStringLiteral("lbi00002"), {}, false);
        QSignalSpy ready(inst.get(), &LaunchboxInstance::readyChanged);
        // instancesChanged is announced once the instance is ready (lookups return only ready ones)
        QList<bool> readyAtInstancesChanged;
        const auto conn = connect(InstanceRegistry::shared(), &InstanceRegistry::instancesChanged, this, [&readyAtInstancesChanged, &inst]() {
            readyAtInstancesChanged << inst->ready();
        });
        inst->componentComplete();
        disconnect(conn);
        QCOMPARE(ready.size(), 1);
        QVERIFY(inst->ready());
        QVERIFY(!readyAtInstancesChanged.isEmpty());
        QVERIFY(readyAtInstancesChanged.last());
        QCOMPARE(inst->instanceToken(), QStringLiteral("lbi00002"));
        const QStringList order = inst->property("_slb_unitOrder").toStringList();
        QCOMPARE(order.size(), 15); // nothing is created at componentComplete any more
        QVERIFY(inst->launcher() && inst->batches() && inst->safety() && inst->signatures());
        for (QObject *unit : unitsOf(*inst)) {
            QCOMPARE(QQmlEngine::objectOwnership(unit), QQmlEngine::CppOwnership);
        }
        const QVariantMap units = inst->property("_slb_units").toMap();
        QCOMPARE(units.size(), 15);
        for (const QVariant &v : units) { // trust, scanner and fileOps too (no property)
            QObject *unit = v.value<QObject *>();
            QVERIFY(unit);
            QCOMPARE(QQmlEngine::objectOwnership(unit), QQmlEngine::CppOwnership);
            QVERIFY(unit->parent() != inst.get());
        }
        const QFileInfo state(m_paths.stateDir(QStringLiteral("lbi00002")));
        QVERIFY(state.isDir());
        QCOMPARE(state.permissions() & (QFileDevice::ReadGroup | QFileDevice::ReadOther | QFileDevice::WriteGroup | QFileDevice::WriteOther | QFileDevice::ExeGroup
                                        | QFileDevice::ExeOther),
                 QFileDevice::Permissions());
        QCOMPARE(inst->paths().stateBase, m_paths.stateBase);
        QCOMPARE(inst->buildContext(QStringLiteral("0123456789abcdef")).token, QStringLiteral("lbi00002"));
    }

    void destructionOrderIsReverseDependencyOrder()
    {
        // Every owned unit, observed through QObject::destroyed, goes in the reverse of the
        // dependency order (store, trust, scanner, fileOps, model, items, login, then the
        // launch pipeline): launch pipeline first, ItemStore last.
        auto inst = makeInstance(QStringLiteral("lbi00003"));
        const QStringList dependency{QStringLiteral("store"),   QStringLiteral("trust"),   QStringLiteral("scanner"),   QStringLiteral("fileOps"),
                                     QStringLiteral("model"),   QStringLiteral("items"),   QStringLiteral("login"),     QStringLiteral("logs"),
                                     QStringLiteral("history"), QStringLiteral("notifier"), QStringLiteral("runs"),     QStringLiteral("safety"),
                                     QStringLiteral("signatures"), QStringLiteral("launcher"), QStringLiteral("batches")};
        const QVariantMap units = inst->property("_slb_units").toMap();
        QCOMPARE(QStringList(units.keys()).size(), dependency.size());
        // the published objects are the ones behind the properties
        QCOMPARE(units.value(QStringLiteral("store")).value<QObject *>(), static_cast<QObject *>(inst->store()));
        QCOMPARE(units.value(QStringLiteral("launcher")).value<QObject *>(), static_cast<QObject *>(inst->launcher()));
        for (QObject *unit : unitsOf(*inst)) {
            QVERIFY(units.values().contains(QVariant::fromValue<QObject *>(unit)));
        }
        QStringList destroyed;
        for (const QString &name : dependency) {
            QObject *unit = units.value(name).value<QObject *>();
            QVERIFY2(unit, qPrintable(name));
            QCOMPARE(unit->objectName(), QStringLiteral("slb-") + name);
            connect(unit, &QObject::destroyed, this, [&destroyed, name]() {
                destroyed << name;
            });
        }
        inst.reset();
        QStringList expected = dependency;
        std::reverse(expected.begin(), expected.end());
        QCOMPARE(destroyed, expected);
    }

    void tokenIsGeneratedAndWrittenBack()
    {
        for (const QString &bound : {QString(), QStringLiteral("NOT-OK"), QStringLiteral("abc")}) {
            auto inst = makeInstance(bound, {}, false);
            QSignalSpy writes(inst.get(), &LaunchboxInstance::configWriteRequested);
            inst->componentComplete();
            const QString token = inst->instanceToken();
            QVERIFY2(kTokenRe.match(token).hasMatch(), qPrintable(token));
            bool written = false;
            for (const auto &w : std::as_const(writes)) {
                if (w.at(0).toString() == QLatin1String("instanceToken")) {
                    QCOMPARE(w.at(1).toString(), token);
                    written = true;
                }
            }
            QVERIFY(written);
        }
        // a valid, free token is kept and not written
        auto inst = makeInstance(QStringLiteral("lbi00004"), {}, false);
        QSignalSpy writes(inst.get(), &LaunchboxInstance::configWriteRequested);
        inst->componentComplete();
        QCOMPARE(inst->instanceToken(), QStringLiteral("lbi00004"));
        for (const auto &w : std::as_const(writes)) {
            QVERIFY(w.at(0).toString() != QLatin1String("instanceToken"));
        }
    }

    void tokenCollisionIsWrittenBack()
    {
        auto first = makeInstance(QStringLiteral("lbi00005"));
        auto second = makeInstance(QStringLiteral("lbi00005"), {}, false);
        QSignalSpy writes(second.get(), &LaunchboxInstance::configWriteRequested);
        second->componentComplete();
        QVERIFY(second->instanceToken() != QStringLiteral("lbi00005"));
        QVERIFY(kTokenRe.match(second->instanceToken()).hasMatch());
        QCOMPARE(writes.size() >= 1, true);
        bool written = false;
        for (const auto &w : std::as_const(writes)) {
            written = written || (w.at(0).toString() == QLatin1String("instanceToken") && w.at(1).toString() == second->instanceToken());
        }
        QVERIFY(written);
        QCOMPARE(InstanceRegistry::shared()->instance(QStringLiteral("lbi00005")), first.get());
        QCOMPARE(InstanceRegistry::shared()->instance(second->instanceToken()), second.get());
    }

    void echoOfOwnWritesIsANoOp()
    {
        auto inst = makeInstance(QString());
        const QString token = inst->instanceToken();
        QSignalSpy writes(inst.get(), &LaunchboxInstance::configWriteRequested);
        QSignalSpy tokenChanged(inst.get(), &LaunchboxInstance::instanceTokenChanged);
        inst->setInstanceToken(token); // the echo of our own write
        QCOMPARE(writes.size(), 0);
        QCOMPARE(tokenChanged.size(), 0);
        inst->setInstanceToken(QStringLiteral("zzzz9999")); // edited by hand: ignored until the next start
        QCOMPARE(inst->instanceToken(), token);
        QSignalSpy folders(inst.get(), &LaunchboxInstance::cfgFoldersChanged);
        inst->setCfgFolders(QStringLiteral("[]"));
        inst->setCfgFolders(QStringLiteral("[]"));
        QCOMPARE(folders.size(), 1);
        inst->setAppletId(99); // ignored after ready
        QCOMPARE(inst->appletId(), 7);
    }

    void emptyReasonWithoutFolders()
    {
        auto inst = makeInstance(QStringLiteral("lbi00006"));
        QCOMPARE(inst->emptyReason(), QStringLiteral("no-folders"));
        QVERIFY(!inst->scanning());
        QVERIFY(inst->folderProblems().isEmpty());
    }

    void rememberPromptedArgsOffAtStartDeletesTheFile()
    {
        // rememberPromptedArgs false → the file is deleted and never written, also when
        // the setting is already off when the widget starts (a file left from an earlier session)
        const QString token = QStringLiteral("lbi00020");
        QDir().mkpath(m_paths.stateDir(token));
        const QString file = m_paths.lastArgsFile(token);
        QVERIFY(writeFileAtomic(file, R"({"v":1,"items":{"/k/old":{"usedMs":1,"recent":[["-x"]]}}})", 0600));
        auto inst = makeInstance(token, [](LaunchboxInstance &i) {
            i.setRememberPromptedArgs(false);
        });
        QVERIFY(inst->ready());
        QVERIFY(!QFileInfo::exists(file));
        QVERIFY(inst->launcher()->lastArgs(QStringLiteral("/k/old")).isEmpty());
    }

    void previewWritesNothing()
    {
        auto inst = makeInstance(QStringLiteral("lbi00007"));
        const QStringList state = filesBelow(m_paths.stateBase);
        const QStringList runtime = filesBelow(m_paths.runtimeBase);
        const int calls = int(m_systemd->calls.size());
        const QVariantMap p = inst->preview(QStringLiteral("/no/such/item"), {});
        QCOMPARE(p.value(QStringLiteral("error")).toString(), QStringLiteral("R10"));
        inst->preview(QStringLiteral("/no/such/item"), {{QStringLiteral("runMode"), QStringLiteral("terminal")}});
        QVERIFY(inst->effectiveSettings(QStringLiteral("/no/such/item"), {}).isEmpty());
        QVERIFY(inst->validity(QStringLiteral("/no/such/item"), {}).isEmpty());
        QCOMPARE(filesBelow(m_paths.stateBase), state);
        QCOMPARE(filesBelow(m_paths.runtimeBase), runtime);
        QCOMPARE(int(m_systemd->calls.size()), calls);
    }

    void launcherPathDefaultActionAndArguments()
    {
        // buildInput for a Type=Application launcher: Path= is the working folder unless the user
        // chose one, the item's "Default action" is the Exec line that runs, and the arguments go
        // into that line as its files (relative to the working folder).
        Test::TempTree tree;
        const QString work = tree.mkdir(QStringLiteral("game"));
        const QByteArray entry = "[Desktop Entry]\nType=Application\nName=Game\nExec=true --main %F\nPath=" + QFile::encodeName(work)
            + "\nActions=new;\n\n[Desktop Action new]\nName=New Game\nExec=true --new %F\n";
        const QString path = tree.write(QStringLiteral("game.desktop"), entry, 0755);
        const QString plain = tree.write(QStringLiteral("plain.desktop"), "[Desktop Entry]\nType=Application\nName=Plain\nExec=true --plain\nActions=x;\n\n"
                                                                          "[Desktop Action x]\nName=X\nExec=true --x\n", 0755);
        const QJsonObject overrides{
            {path, QJsonObject{{QStringLiteral("desktopAction"), QStringLiteral("new")}, {QStringLiteral("settings"), QJsonObject{{QStringLiteral("args"), QJsonArray{QStringLiteral("save 1.dat")}}}}}},
            {plain, QJsonObject{{QStringLiteral("desktopAction"), QStringLiteral("gone")}}}}; // an action the launcher no longer has
        auto inst = makeInstance(QStringLiteral("lbi00042"), [&](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{path, plain}).toJson(QJsonDocument::Compact)));
            i.setCfgItemOverrides(QString::fromUtf8(QJsonDocument(overrides).toJson(QJsonDocument::Compact)));
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(path) && inst->model()->contains(plain), 5000);
        const QString program = QStandardPaths::findExecutable(QStringLiteral("true"));
        QString err;
        const auto in = inst->buildInput(path, {}, &err);
        QVERIFY(in.has_value());
        QCOMPARE(in->desktopWorkDir, work);
        QCOMPARE(in->settings.workingDir, work); // Path=, not the home folder
        QCOMPARE(in->desktopAction, QStringLiteral("new"));
        QCOMPARE(in->desktopArgv, QStringList({program, QStringLiteral("--new"), work + QStringLiteral("/save 1.dat")}));
        // the command that runs, as the editor and the confirmation show it
        const QVariantMap shown = inst->launcher()->preview(path, {});
        QCOMPARE(shown.value(QStringLiteral("workingDir")).toString(), work);
        const QStringList argv = shown.value(QStringLiteral("argv")).toStringList();
        QVERIFY2(argv.contains(QStringLiteral("--new")) && argv.contains(work + QStringLiteral("/save 1.dat")), qPrintable(argv.join(u' ')));
        for (const QVariant &w : shown.value(QStringLiteral("warnings")).toList()) {
            QVERIFY(w.toMap().value(QStringLiteral("code")).toString() != QLatin1String("N18")); // the arguments are used
        }
        // Run With > Main Entry: the launcher's own command, in spite of the default action
        const QStringList mainArgv = inst->launcher()->preview(path, {{QStringLiteral("desktopAction"), QString()}}).value(QStringLiteral("argv")).toStringList();
        QVERIFY2(mainArgv.contains(QStringLiteral("--main")) && !mainArgv.contains(QStringLiteral("--new")), qPrintable(mainArgv.join(u' ')));
        // arguments typed for this run are files of the Exec line too
        const QStringList asked = inst->launcher()->preview(path, {{QStringLiteral("args"), QStringList{QStringLiteral("/tmp/other.dat")}}}).value(QStringLiteral("argv")).toStringList();
        QVERIFY2(asked.contains(QStringLiteral("/tmp/other.dat")) && asked.contains(work + QStringLiteral("/save 1.dat")), qPrintable(asked.join(u' ')));
        // an option typed for this run is not a file of the Exec line: no path is made of it and
        // it is left out, the stored file is passed as without it, and the note says what was ignored
        const auto noteCodes = [](const QVariantMap &shownPlan) {
            QStringList codes;
            for (const QVariant &w : shownPlan.value(QStringLiteral("warnings")).toList()) {
                codes << w.toMap().value(QStringLiteral("code")).toString();
            }
            return codes;
        };
        const QVariantMap option = inst->launcher()->preview(path, {{QStringLiteral("args"), QStringList{QStringLiteral("--fullscreen")}}});
        const QStringList optionArgv = option.value(QStringLiteral("argv")).toStringList();
        QVERIFY2(optionArgv.contains(QStringLiteral("--new")) && optionArgv.contains(work + QStringLiteral("/save 1.dat")), qPrintable(optionArgv.join(u' ')));
        QVERIFY2(optionArgv.filter(QStringLiteral("fullscreen")).isEmpty(), qPrintable(optionArgv.join(u' ')));
        QVERIFY2(noteCodes(option).contains(QStringLiteral("N28")) && !noteCodes(option).contains(QStringLiteral("N18")), qPrintable(noteCodes(option).join(u' ')));
        // a launcher whose command takes no files: with an option alone nothing is passed either,
        // and the note says that the arguments are ignored
        const QVariantMap alone = inst->launcher()->preview(plain, {{QStringLiteral("args"), QStringList{QStringLiteral("--fullscreen")}}});
        QVERIFY2(alone.value(QStringLiteral("argv")).toStringList().filter(QStringLiteral("fullscreen")).isEmpty(), qPrintable(alone.value(QStringLiteral("argv")).toStringList().join(u' ')));
        QVERIFY2(noteCodes(alone).contains(QStringLiteral("N18")) && !noteCodes(alone).contains(QStringLiteral("N28")), qPrintable(noteCodes(alone).join(u' ')));
        // a folder of the user's choosing wins over Path=
        const QJsonObject draft{{QStringLiteral("args"), QJsonArray{QStringLiteral("save 1.dat")}}, {QStringLiteral("workingDir"), QStringLiteral("/tmp")}};
        const auto chosen = inst->buildInput(path, {}, &err, &draft);
        QVERIFY(chosen.has_value());
        QCOMPARE(chosen->settings.workingDir, QStringLiteral("/tmp"));
        QCOMPARE(chosen->desktopArgv.last(), QStringLiteral("/tmp/save 1.dat"));
        // no Path=: the home folder; a default action that is gone: the main entry
        const auto other = inst->buildInput(plain, {}, &err);
        QVERIFY(other.has_value());
        QCOMPARE(other->settings.workingDir, QDir::homePath());
        QCOMPARE(other->desktopAction, QString());
        QCOMPARE(other->desktopArgv, QStringList({program, QStringLiteral("--plain")}));
        // the login unit of the launcher starts the same command
        const LoginSource login = inst->loginSource(path);
        QVERIFY(login.item.has_value());
        QCOMPARE(login.item->desktopArgv, in->desktopArgv);
        QCOMPARE(login.item->settings.workingDir, work);
    }

    void userExtensionRowRunsTheScript()
    {
        // A script without a shebang runs with its extension row; a row the user added in
        // fileKinds reaches CommandBuilder through buildInput (the builder knows the built-in rows).
        Test::TempTree tree;
        const QString dir = tree.mkdir(QStringLiteral("jobs"));
        const QString path = tree.write(QStringLiteral("jobs/nightly.job"), "echo nightly\n", 0644);
        const QString folders = QString::fromUtf8(QJsonDocument(QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("0000beef")},
                                                                                        {QStringLiteral("path"), dir},
                                                                                        {QStringLiteral("enabled"), true},
                                                                                        {QStringLiteral("depth"), 0}}})
                                                      .toJson(QJsonDocument::Compact));
        const QString kinds = QStringLiteral(R"({"extensions":{"job":{"kind":"script","runner":"interpreter","program":"sh","args":["-e"]}}})");
        auto inst = makeInstance(QStringLiteral("lbi00018"), [&](LaunchboxInstance &i) {
            i.setCfgFolders(folders);
            i.setCfgFileKinds(kinds);
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(path), 5000);
        const QStringList argv = inst->preview(path, {}).value(QStringLiteral("argv")).toStringList();
        QVERIFY2(argv.size() >= 3, qPrintable(argv.join(u' ')));
        QCOMPARE(QFileInfo(argv.at(0)).fileName(), QStringLiteral("sh"));
        QCOMPARE(argv.mid(1, 2), (QStringList{QStringLiteral("-e"), path}));
    }

    void extensionTableDecidesHowFilesStart()
    {
        // The whole way from the File Types page to the command line.
        Test::TempTree tree;
        const QString dir = tree.mkdir(QStringLiteral("jobs"));
        const QString foo = tree.write(QStringLiteral("jobs/a.foo"), "x\n", 0644);
        const QString sh = tree.write(QStringLiteral("jobs/plain.sh"), "echo 1\n", 0644);
        const QString exe = tree.write(QStringLiteral("jobs/setup.exe"), Test::pe({}), 0644);
        const QString folders = QString::fromUtf8(QJsonDocument(QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("0000beef")},
                                                                                        {QStringLiteral("path"), dir},
                                                                                        {QStringLiteral("enabled"), true},
                                                                                        {QStringLiteral("depth"), 0}}})
                                                      .toJson(QJsonDocument::Compact));
        auto inst = makeInstance(QStringLiteral("lbi00019"), [&](LaunchboxInstance &i) {
            i.setCfgFolders(folders);
            i.setCfgFileKinds(QStringLiteral(R"({"extensions":{"foo":{"kind":"script","runner":"custom","program":"sh -e {file} --end"},
                                                               "exe":{"runner":"wine"},"sh":{"mode":"detached"}}})"));
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(foo) && inst->model()->contains(sh) && inst->model()->contains(exe), 5000);
        auto argvOf = [&inst](const QString &key) {
            return inst->preview(key, {}).value(QStringLiteral("argv")).toStringList();
        };
        // a command of the user's own
        QStringList argv = argvOf(foo);
        QVERIFY2(argv.size() == 4, qPrintable(inst->preview(foo, {}).value(QStringLiteral("errorText")).toString()));
        QCOMPARE(QFileInfo(argv.at(0)).fileName(), QStringLiteral("sh"));
        QCOMPARE(argv.mid(1), (QStringList{QStringLiteral("-e"), foo, QStringLiteral("--end")}));
        // the runner of Windows programs, with umu-launcher installed; the item's own choice wins
        QCOMPARE(argvOf(exe), (QStringList{QStringLiteral("/usr/bin/wine"), exe}));
        QCOMPARE(inst->effectiveSettings(exe, {}).value(QStringLiteral("runner")).toString(), QStringLiteral("wine"));
        QCOMPARE(inst->inheritedSettings(exe).value(QStringLiteral("runner")).toString(), QStringLiteral("wine"));
        QCOMPARE(inst->preview(exe, {{QStringLiteral("runner"), QStringLiteral("umu")}}).value(QStringLiteral("argv")).toStringList().value(0),
                 QStringLiteral("/usr/bin/umu-run"));
        // a changed .sh row keeps the shell of the option above the table
        QCOMPARE(QFileInfo(argvOf(sh).value(0)).fileName(), QStringLiteral("bash"));
        inst->setCfgFileKinds(QStringLiteral(R"({"shNoShebang":"sh"})"));
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(sh) && QFileInfo(argvOf(sh).value(0)).fileName() == QLatin1String("sh"), 5000);
    }

    void currentTabLivesInUiJson()
    {
        // ui.json, debounced, never configWriteRequested("currentTab", …)
        const QString token = QStringLiteral("lbi00008");
        const QString groups = QStringLiteral(R"([{"id":"a1b2c3d4","name":"Tools","icon":""}])");
        {
            auto inst = makeInstance(token, [&groups](LaunchboxInstance &i) {
                i.setCfgGroups(groups);
            });
            QSignalSpy writes(inst.get(), &LaunchboxInstance::configWriteRequested);
            QCOMPARE(inst->currentTab(), QStringLiteral("all")); // missing ui.json → all
            inst->setCurrentTab(QStringLiteral("group:a1b2c3d4"));
            QCOMPARE(inst->currentTab(), QStringLiteral("group:a1b2c3d4"));
            QTRY_VERIFY(QFileInfo::exists(m_paths.uiStateFile(token)));
            const auto doc = readJsonFile(m_paths.uiStateFile(token));
            QVERIFY(doc.has_value());
            QCOMPARE(doc->object().value(QStringLiteral("v")).toInt(), 1);
            QCOMPARE(doc->object().value(QStringLiteral("currentTab")).toString(), QStringLiteral("group:a1b2c3d4"));
            for (const auto &w : std::as_const(writes)) {
                QVERIFY(w.at(0).toString() != QLatin1String("currentTab"));
            }
            inst->setShowTabs(false); // items show "all", currentTab is kept
            QCOMPARE(inst->currentTab(), QStringLiteral("group:a1b2c3d4"));
        }
        auto again = makeInstance(token, [&groups](LaunchboxInstance &i) {
            i.setCfgGroups(groups);
        });
        QCOMPARE(again->currentTab(), QStringLiteral("group:a1b2c3d4"));
    }

    void folderTabSurvivesTheFirstScan()
    {
        // Folder tabs are listed once two folders have items: neither the end of the first folder nor
        // that of the last one (whose items the scanner reports a moment later) may drop the saved tab.
        const QString token = QStringLiteral("lbi00040");
        Test::TempTree tree;
        QJsonArray folders;
        for (const QString &name : {QStringLiteral("one"), QStringLiteral("two")}) {
            const QString dir = tree.mkdir(name);
            tree.write(name + QStringLiteral("/tool.sh"), "#!/bin/sh\n", 0755);
            folders.append(QJsonObject{{QStringLiteral("id"), name == QLatin1String("one") ? QStringLiteral("00000001") : QStringLiteral("00000002")},
                                       {QStringLiteral("path"), dir},
                                       {QStringLiteral("enabled"), true},
                                       {QStringLiteral("depth"), 0}});
        }
        const auto configure = [&folders](LaunchboxInstance &i) {
            i.setAutoTabs(QStringLiteral("folder"));
            i.setCfgFolders(QString::fromUtf8(QJsonDocument(folders).toJson(QJsonDocument::Compact)));
        };
        const auto scanned = [](const LaunchboxInstance &i) {
            return !i.scanning() && i.model()->rowCount() == 2;
        };
        const auto savedTab = [&token, this]() { // "" until the file has been written
            const std::optional<QJsonDocument> ui = readJsonFile(m_paths.uiStateFile(token));
            return ui ? ui->object().value(QStringLiteral("currentTab")).toString() : QString();
        };
        for (const QString &tab : {QStringLiteral("folder:00000001"), QStringLiteral("folder:00000002")}) {
            {
                auto inst = makeInstance(token, configure);
                QTRY_VERIFY(scanned(*inst));
                inst->setCurrentTab(tab);
                QCOMPARE(inst->currentTab(), tab);
                QTRY_COMPARE(savedTab(), tab);
            }
            auto again = makeInstance(token, configure);
            QCOMPARE(again->currentTab(), tab);
            QTRY_VERIFY(scanned(*again));
            QTest::qWait(100); // the coalesced signals and the ui.json write
            QCOMPARE(again->currentTab(), tab);
            QCOMPARE(again->items()->tabId(), tab);
            QCOMPARE(savedTab(), tab);
        }
    }

    void requestLaunchOnlyEmits()
    {
        // Unknown keys and pendingRemoval emit nothing; the C++ never launches itself
        auto inst = makeInstance(QStringLiteral("lbi00009"));
        QSignalSpy requested(inst.get(), &LaunchboxInstance::launchRequested);
        QSignalSpy asked(inst->launcher(), &Launcher::interactionRequested);
        QSignalSpy launched(inst->launcher(), &Launcher::launched);
        inst->requestLaunch(QStringLiteral("/no/such/item"), {{QStringLiteral("source"), QStringLiteral("krunner")}});
        QCOMPARE(requested.size(), 0);
        QTest::qWait(20);
        QCOMPARE(asked.size(), 0);
        QCOMPARE(launched.size(), 0);
        QCOMPARE(m_systemd->callsOf(QStringLiteral("startTransientUnit")).size(), 0);
    }

    void rescanLooksForIconsAgain()
    {
        // An icon that was installed meanwhile changes no file of the folder: the rescan asks for it.
        auto inst = makeInstance(QStringLiteral("lbi00039"), [](LaunchboxInstance &i) {
            i.setCfgChains(chainsJson(QStringLiteral("c0ffee31"), QStringLiteral("Morning")));
        });
        QTRY_VERIFY(inst->model()->contains(QStringLiteral("chain:c0ffee31")));
        QTest::qWait(50);
        QSignalSpy changed(inst->model(), &QAbstractItemModel::dataChanged);
        inst->rescan(QString());
        QTRY_VERIFY(std::any_of(changed.cbegin(), changed.cend(), [](const QList<QVariant> &args) {
            return args.at(2).value<QList<int>>().contains(int(ItemModel::IconSourceRole));
        }));
    }

    void requestLaunchForAKnownItem()
    {
        auto inst = makeInstance(QStringLiteral("lbi00010"), [](LaunchboxInstance &i) {
            i.setCfgChains(chainsJson(QStringLiteral("c0ffee01"), QStringLiteral("Morning")));
        });
        const QString key = QStringLiteral("chain:c0ffee01");
        QTRY_VERIFY(inst->model()->contains(key));
        QSignalSpy requested(inst.get(), &LaunchboxInstance::launchRequested);
        QSignalSpy asked(inst->launcher(), &Launcher::interactionRequested);
        inst->setPendingRemoval(true); // the widget was removed: nothing opens
        inst->requestLaunch(key, {{QStringLiteral("source"), QStringLiteral("shortcut")}});
        Q_EMIT inst->notifier()->runAgainRequested(key, {}, QString()); // notification "Run Again" too
        QCOMPARE(requested.size(), 0);
        QTest::qWait(20);
        QCOMPARE(asked.size(), 0);
        inst->setPendingRemoval(false); // Undo
        Q_EMIT inst->notifier()->runAgainRequested(key, {QStringLiteral("--full")}, QString());
        QCOMPARE(requested.size(), 1);
        QCOMPARE(requested.at(0).at(1).toMap().value(QStringLiteral("source")).toString(), QStringLiteral("notification"));
        QCOMPARE(requested.at(0).at(1).toMap().value(QStringLiteral("args")).toStringList(), QStringList{QStringLiteral("--full")});
        requested.clear();
        inst->requestLaunch(key, {{QStringLiteral("source"), QStringLiteral("shortcut")}, {QStringLiteral("skipConfirm"), true}});
        QCOMPARE(requested.size(), 1);
        QCOMPARE(requested.at(0).at(0).toString(), key);
        const QVariantMap options = requested.at(0).at(1).toMap();
        QCOMPARE(options.value(QStringLiteral("source")).toString(), QStringLiteral("shortcut"));
        QVERIFY(!options.contains(QStringLiteral("skipConfirm"))); // set only by LaunchFlow itself
        QTest::qWait(20);
        QCOMPARE(asked.size(), 0);
        QVERIFY(inst->missingOverrideKeys().isEmpty());
        QCOMPARE(inst->emptyReason(), QString());
    }

    void storeAndNotifierSignalsAreForwarded()
    {
        // The wiring that is observable as signals (the senders' signals are emitted by the test)
        const QString token = QStringLiteral("lbi00011");
        QDir().mkpath(m_paths.stateDir(token));
        QVERIFY(writeFileAtomic(m_paths.lastArgsFile(token), R"({"v":1,"items":{"/k/old":{"usedMs":1,"recent":[["-x"]]}}})", 0600));
        auto inst = makeInstance(token);
        QSignalSpy writes(inst.get(), &LaunchboxInstance::configWriteRequested);
        Q_EMIT inst->store()->configWriteRequested(QStringLiteral("presets"), QStringLiteral("[]"));
        Q_EMIT inst->store()->schemaVersionWriteRequested(3);
        QCOMPARE(writes.size(), 2);
        QCOMPARE(writes.at(0).at(0).toString(), QStringLiteral("presets"));
        QCOMPARE(writes.at(0).at(1).toString(), QStringLiteral("[]"));
        QCOMPARE(writes.at(1).at(0).toString(), QStringLiteral("schemaVersion"));
        QCOMPARE(writes.at(1).at(1).toInt(), 3);

        QCOMPARE(inst->launcher()->lastArgs(QStringLiteral("/k/old")), QStringList{QStringLiteral("-x")});
        Q_EMIT inst->store()->itemsForgotten({QStringLiteral("/k/old")}); // → Launcher::forgetLastArgs
        QVERIFY(inst->launcher()->lastArgs(QStringLiteral("/k/old")).isEmpty());

        QSignalSpy showLog(inst.get(), &LaunchboxInstance::showLogRequested);
        QSignalSpy showRuns(inst.get(), &LaunchboxInstance::showRunsRequested);
        QSignalSpy showHistory(inst.get(), &LaunchboxInstance::showHistoryRequested);
        Q_EMIT inst->notifier()->showLogRequested(QStringLiteral("0123456789abcdef"));
        Q_EMIT inst->notifier()->showRunsRequested();
        Q_EMIT inst->notifier()->showHistoryRequested(QStringLiteral("/k/h"));
        QCOMPARE(showLog.size(), 1);
        QCOMPARE(showLog.at(0).at(1).toString(), QStringLiteral("0123456789abcdef"));
        QCOMPARE(showRuns.size(), 1);
        QCOMPARE(showHistory.size(), 1);
        QCOMPARE(showHistory.at(0).at(0).toString(), QStringLiteral("/k/h"));

        // runAgainRequested → requestLaunch: an unknown key emits nothing and the C++
        // never starts the pipeline itself
        QSignalSpy failed(inst->launcher(), &Launcher::launchFailed);
        QSignalSpy requested(inst.get(), &LaunchboxInstance::launchRequested);
        Q_EMIT inst->notifier()->runAgainRequested(QStringLiteral("/k/again"), {QStringLiteral("--full")}, QString());
        QTest::qWait(20);
        QCOMPARE(requested.size(), 0);
        QCOMPARE(failed.size(), 0);

        // reopenRequested → Launcher::reopen
        QSignalSpy asked(inst->launcher(), &Launcher::interactionRequested);
        const QString id = inst->launcher()->requestInteraction(QStringLiteral("batchConfirm"), {}, [](const QString &, const QVariantMap &) {});
        Q_EMIT inst->notifier()->reopenRequested(id);
        QCOMPARE(asked.size(), 2);
        inst->launcher()->cancel(id);

        inst->showLog(QStringLiteral("/k/s"), QStringLiteral("feedfacecafebeef"));
        QCOMPARE(showLog.size(), 2);
        QCOMPARE(showLog.at(1).at(0).toString(), QStringLiteral("/k/s"));
    }

    void loadConfigWritesReachTheWidgetConfig()
    {
        // ItemStore::loadConfig requests writes from inside componentComplete. They are emitted once,
        // after ready, schemaVersion last, and the next start with the written values writes nothing.
        struct Write {
            QString key;
            QVariant value;
            bool ready;
        };
        auto complete = [](LaunchboxInstance &inst) {
            QList<Write> out;
            QObject::connect(&inst, &LaunchboxInstance::configWriteRequested, &inst, [&inst, &out](const QString &key, const QVariant &value) {
                out.append({key, value, inst.ready()});
            });
            inst.componentComplete();
            QObject::disconnect(&inst, &LaunchboxInstance::configWriteRequested, &inst, nullptr);
            return out;
        };
        // a new widget: every entry empty, schemaVersion 0 → schemaVersion = kCurrent only
        {
            auto inst = makeInstance(QStringLiteral("lbi00031"), {}, false);
            const QList<Write> writes = complete(*inst);
            QStringList keys;
            for (const Write &w : writes) {
                QVERIFY2(w.ready, qPrintable(w.key));
                keys << w.key;
            }
            QCOMPARE(keys, QStringList{QStringLiteral("schemaVersion")});
            QCOMPARE(writes.first().value.toInt(), ConfigMigration::kCurrent);
            QCOMPARE(inst->store()->schemaVersion(), ConfigMigration::kCurrent);
        }

        // pre-release v0 data with one entry that does not parse: everything is written back,
        // the corrupt entry as its default, schemaVersion last
        QHash<QString, QVariant> written;
        {
            auto inst = makeInstance(QStringLiteral("lbi00032"), [](LaunchboxInstance &i) {
                i.setCfgChains(chainsJson(QStringLiteral("c1"), QStringLiteral("Chain one")));
                i.setCfgPresets(QStringLiteral("{oops"));
            }, false);
            const QList<Write> writes = complete(*inst);
            QStringList keys;
            for (const Write &w : writes) {
                QVERIFY2(w.ready, qPrintable(w.key));
                QVERIFY2(!keys.contains(w.key), qPrintable(w.key)); // each entry once
                keys << w.key;
                written.insert(w.key, w.value);
            }
            QVERIFY2(keys.contains(QStringLiteral("chains")), qPrintable(keys.join(u' ')));
            QVERIFY2(keys.contains(QStringLiteral("presets")), qPrintable(keys.join(u' ')));
            QCOMPARE(keys.last(), QStringLiteral("schemaVersion"));
            QCOMPARE(written.value(QStringLiteral("schemaVersion")).toInt(), ConfigMigration::kCurrent);
            QVERIFY(QJsonDocument::fromJson(written.value(QStringLiteral("presets")).toString().toUtf8()).isArray());
        }

        // the next start reads what was written: current version, nothing to write
        {
            auto inst = makeInstance(QStringLiteral("lbi00033"), [&written](LaunchboxInstance &i) {
                i.setCfgSchemaVersion(written.value(QStringLiteral("schemaVersion")).toInt());
                const QHash<QString, std::function<void(const QString &)>> setters{
                    {QStringLiteral("folders"), [&i](const QString &v) { i.setCfgFolders(v); }},
                    {QStringLiteral("extraFiles"), [&i](const QString &v) { i.setCfgExtraFiles(v); }},
                    {QStringLiteral("fileKinds"), [&i](const QString &v) { i.setCfgFileKinds(v); }},
                    {QStringLiteral("runDefaults"), [&i](const QString &v) { i.setCfgRunDefaults(v); }},
                    {QStringLiteral("presets"), [&i](const QString &v) { i.setCfgPresets(v); }},
                    {QStringLiteral("itemOverrides"), [&i](const QString &v) { i.setCfgItemOverrides(v); }},
                    {QStringLiteral("groups"), [&i](const QString &v) { i.setCfgGroups(v); }},
                    {QStringLiteral("chains"), [&i](const QString &v) { i.setCfgChains(v); }},
                    {QStringLiteral("manualOrder"), [&i](const QString &v) { i.setCfgManualOrder(v); }},
                };
                for (auto it = written.cbegin(); it != written.cend(); ++it) {
                    if (setters.contains(it.key())) {
                        setters.value(it.key())(it.value().toString());
                    }
                }
            }, false);
            const QList<Write> writes = complete(*inst);
            QStringList keys;
            for (const Write &w : writes) {
                keys << w.key;
            }
            QVERIFY2(keys.isEmpty(), qPrintable(keys.join(u' ')));
            QCOMPARE(inst->store()->schemaVersion(), ConfigMigration::kCurrent);
            QVERIFY(!inst->store()->readOnly());
        }
    }

    void missingOverridesAreListedAndRemoved()
    {
        const QString overrides = QStringLiteral(R"({"/gone/tool":{"pinned":true}})");
        auto inst = makeInstance(QStringLiteral("lbi00012"), [&overrides](LaunchboxInstance &i) {
            i.setCfgItemOverrides(overrides);
        });
        QTRY_COMPARE(inst->missingOverrideKeys(), QStringList{QStringLiteral("/gone/tool")});
        QSignalSpy writes(inst.get(), &LaunchboxInstance::configWriteRequested);
        inst->removeMissingOverrides();
        QTRY_VERIFY(!writes.isEmpty());
        QCOMPARE(writes.last().at(0).toString(), QStringLiteral("itemOverrides"));
        QTRY_VERIFY(inst->missingOverrideKeys().isEmpty());
        // chains feed the model (chainsChanged → setChains)
        inst->setCfgChains(chainsJson(QStringLiteral("c0ffee02"), QStringLiteral("Evening")));
        QTRY_VERIFY(inst->model()->contains(QStringLiteral("chain:c0ffee02")));
    }

    void removingMissingItemsForgetsTheirOrder()
    {
        auto inst = makeInstance(QStringLiteral("itm00041"), [](LaunchboxInstance &i) {
            i.setCfgItemOverrides(QStringLiteral(R"({"/gone/tool":{"pinned":true}})"));
            i.setCfgManualOrder(QStringLiteral(R"({"all":["/gone/tool","/gone/plain"]})"));
        });
        QTRY_COMPARE(inst->missingOverrideKeys(), QStringList{QStringLiteral("/gone/tool")});
        inst->removeMissingOverrides();
        QVERIFY(inst->store()->overrideKeys().isEmpty());
        QCOMPARE(inst->store()->manualOrder(QStringLiteral("all")), QStringList{QStringLiteral("/gone/plain")});
    }

    void removingMissingSettingsKeepsHistoryAndArguments()
    {
        // "Remove Their Settings…" removes what it names. The run history, the counts and the
        // remembered arguments of a missing item stay: its files may be on a drive that is
        // unplugged now, and they are there again when it comes back.
        const QString token = QStringLiteral("itm00043");
        const QString key = QStringLiteral("/gone/tool");
        QDir().mkpath(m_paths.stateDir(token));
        QVERIFY(writeFileAtomic(m_paths.lastArgsFile(token), R"({"v":1,"items":{"/gone/tool":{"usedMs":1,"recent":[["--fast"]]}}})", 0600));
        auto inst = makeInstance(token, [](LaunchboxInstance &i) {
            i.setCfgItemOverrides(QStringLiteral(R"({"/gone/tool":{"pinned":true,"settings":{"nice":5}}})"));
            i.setCfgManualOrder(QStringLiteral(R"({"all":["/gone/tool"]})"));
        });
        QTRY_COMPARE(inst->missingOverrideKeys(), QStringList{key});
        QTRY_VERIFY(inst->history()->available());
        HistoryRecord rec;
        rec.runId = QStringLiteral("00000000000000aa");
        rec.key = key;
        rec.name = QStringLiteral("tool");
        rec.mode = QStringLiteral("background");
        rec.startMs = 1000;
        rec.endMs = 2000;
        rec.durationMs = 1000;
        rec.outcome = QStringLiteral("success");
        rec.exitCode = 0;
        inst->history()->append(rec);
        QTRY_COMPARE(inst->history()->stats(key).value(QStringLiteral("count")).toInt(), 1);
        QCOMPARE(inst->launcher()->lastArgs(key), QStringList{QStringLiteral("--fast")});
        QSignalSpy forgotten(inst->store(), &ItemStore::itemsForgotten);

        inst->removeMissingOverrides();
        QVERIFY(inst->store()->overrideKeys().isEmpty()); // the settings are gone
        QVERIFY(inst->store()->manualOrder(QStringLiteral("all")).isEmpty()); // and the place in the manual order
        QTRY_VERIFY(inst->missingOverrideKeys().isEmpty());
        QTest::qWait(50);
        QCOMPARE(forgotten.size(), 0);
        QCOMPARE(inst->history()->stats(key).value(QStringLiteral("count")).toInt(), 1);
        QCOMPARE(inst->history()->recordFor(rec.runId).value(QStringLiteral("key")).toString(), key);
        QCOMPARE(inst->launcher()->lastArgs(key), QStringList{QStringLiteral("--fast")});
    }

    void folderProblemsGoWhenTheFolderIsBack()
    {
        Test::TempTree tree;
        const QString dir = tree.path(QStringLiteral("drive"));
        auto inst = makeInstance(QStringLiteral("itm00042"), [&dir](LaunchboxInstance &i) {
            i.setCfgFolders(foldersJson(dir));
        });
        QTRY_COMPARE(problemTexts(*inst), QStringList{QStringLiteral("Folder not found or not readable")});
        QSignalSpy changed(inst.get(), &LaunchboxInstance::folderProblemsChanged);
        const QString file = tree.write(QStringLiteral("drive/a.sh"), "#!/bin/sh\n", 0755);
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(QFileInfo(file).canonicalFilePath()), 5000);
        QTRY_VERIFY(inst->folderProblems().isEmpty());
        QVERIFY(!changed.isEmpty());
        // gone again: reported again
        QVERIFY(QDir(dir).removeRecursively());
        QTRY_COMPARE_WITH_TIMEOUT(inst->folderProblems().size(), 1, 5000);
    }

    void folderProblemsGoWithTheFolder_data()
    {
        QTest::addColumn<bool>("removed");
        QTest::newRow("removed") << true;
        QTest::newRow("disabled") << false;
    }

    void folderProblemsGoWithTheFolder()
    {
        QFETCH(bool, removed);
        Test::TempTree tree;
        const QString dir = tree.path(QStringLiteral("nowhere"));
        auto inst = makeInstance(removed ? QStringLiteral("itm00043") : QStringLiteral("itm00044"), [&dir](LaunchboxInstance &i) {
            i.setCfgFolders(foldersJson(dir));
        });
        QTRY_COMPARE(inst->folderProblems().size(), 1);
        QSignalSpy changed(inst.get(), &LaunchboxInstance::folderProblemsChanged);
        inst->setCfgFolders(removed ? QStringLiteral("[]") : foldersJson(dir, false));
        QVERIFY(inst->folderProblems().isEmpty());
        QCOMPARE(changed.size(), 1);
    }

    void folderLimitTextNamesTheLimit()
    {
        // The walk stops after 50 000 files although there are hardly any items.
        Test::TempTree tree;
        tree.write(QStringLiteral("a0.sh"), "#!/bin/sh\n", 0755);
        const QByteArray prefix = QFile::encodeName(tree.root()) + "/n";
        for (int i = 0; i <= 50000; ++i) {
            const int fd = ::open((prefix + QByteArray::number(i) + ".txt").constData(), O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
            QVERIFY(fd >= 0);
            ::close(fd);
        }
        auto inst = makeInstance(QStringLiteral("itm00045"), [&tree](LaunchboxInstance &i) {
            i.setCfgFolders(foldersJson(tree.root()));
        });
        QTRY_COMPARE_WITH_TIMEOUT(inst->folderProblems().size(), 1, 50000);
        const QString text = problemTexts(*inst).first();
        QVERIFY2(text.contains(QLatin1String("Too many files")) && !text.contains(QLatin1String("5000 items")), qPrintable(text));
    }

    void failedFileOperationsAreAnnounced()
    {
        Test::TempTree tree;
        const QString dir = tree.mkdir(QStringLiteral("tools"));
        QStringList files;
        for (int i = 0; i < 5; ++i) {
            files << tree.write(QStringLiteral("tools/t%1.sh").arg(i), "#!/bin/sh\n", 0644);
        }
        const QString dropped = tree.write(QStringLiteral("dropped.sh"), "#!/bin/sh\n", 0755);
        auto inst = makeInstance(QStringLiteral("itm00046"), [&dir](LaunchboxInstance &i) {
            i.setCfgFolders(foldersJson(dir));
        });
        QStringList keys;
        for (const QString &f : std::as_const(files)) {
            keys << QFileInfo(f).canonicalFilePath();
            QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(keys.last()), 5000);
        }
        QSignalSpy failed(inst.get(), &LaunchboxInstance::fileOperationFailed);
        inst->makeExecutable({keys.first()}); // works: nothing is said
        QTRY_VERIFY(QFileInfo(files.first()).isExecutable());
        QTest::qWait(50);
        QVERIFY(failed.isEmpty());

        // The files vanish before the scanner notices: one message for the whole selection.
        for (const QString &f : std::as_const(files)) {
            QVERIFY(QFile::remove(f));
        }
        inst->makeExecutable(keys);
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.first().at(0).toString(), QStringLiteral("make-executable"));
        QStringList paths = failed.first().at(1).toStringList();
        paths.sort();
        QCOMPARE(paths, keys);
        const QStringList lines = failed.first().at(2).toString().split(QLatin1Char('\n'));
        QCOMPARE(lines.size(), 4); // three errors and how many more
        QVERIFY2(lines.last().contains(QLatin1String("2 more files")), qPrintable(lines.last()));

        // The folder of a drop is not there.
        QVERIFY(QDir(dir).removeRecursively());
        failed.clear();
        inst->addFiles({QUrl::fromLocalFile(dropped)}, QStringLiteral("move"), QStringLiteral("0000f01d"));
        QTRY_COMPARE(failed.size(), 1);
        QCOMPARE(failed.first().at(0).toString(), QStringLiteral("move"));
        QVERIFY(failed.first().at(2).toString().contains(dir));
        QVERIFY(QFileInfo::exists(dropped));
    }

    // A link launcher that cannot be opened is one failure and gets one report: the launch error
    // (R21), not also the general report of a failed file operation. A link opened outside a
    // launch has no other report and keeps that one.
    void linkThatCannotBeOpenedIsReportedOnce()
    {
        qputenv("SLB_TEST_TIME_SCALE", "1"); // the wait for KIO's answer must not run out before it comes
        const auto restore = qScopeGuard([] {
            qputenv("SLB_TEST_TIME_SCALE", "0.02");
        });
        Test::TempTree tree;
        const QString url = QStringLiteral("slb-no-such-scheme://nowhere/");
        const QString link = tree.write(QStringLiteral("links/broken.desktop"),
                                        Test::desktopFile({{QStringLiteral("Type"), QStringLiteral("Link")}, {QStringLiteral("Name"), QStringLiteral("Broken")}, {QStringLiteral("URL"), url}}),
                                        0755); // executable: a launcher the user trusts, so nothing asks first
        auto inst = makeInstance(QStringLiteral("lbi00048"), [&link](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{link}).toJson(QJsonDocument::Compact)));
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(link), 5000);
        QSignalSpy launchFailed(inst->launcher(), &Launcher::launchFailed);
        QSignalSpy launched(inst->launcher(), &Launcher::launched);
        QSignalSpy fileFailed(inst.get(), &LaunchboxInstance::fileOperationFailed);
        QVERIFY(!inst->launcher()->waitsForLink(url));
        inst->launcher()->launch(link);
        QTRY_VERIFY_WITH_TIMEOUT(inst->launcher()->waitsForLink(url) || !launchFailed.isEmpty(), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(launchFailed.size(), 1, 20000);
        QCOMPARE(launchFailed.at(0).at(2).toString(), QStringLiteral("R21"));
        QVERIFY(!inst->launcher()->waitsForLink(url));
        QTest::qWait(100);
        QCOMPARE(fileFailed.size(), 0);
        QCOMPARE(launched.size(), 0);
        // the same address opened without a launch (a help link, "Open Folder")
        inst->openUrl(url);
        QTRY_COMPARE_WITH_TIMEOUT(fileFailed.size(), 1, 20000);
        QCOMPARE(fileFailed.at(0).at(0).toString(), QStringLiteral("open-url"));
        QCOMPARE(fileFailed.at(0).at(1).toStringList(), QStringList{url});
        QVERIFY(!fileFailed.at(0).at(2).toString().isEmpty());
        QCOMPARE(launchFailed.size(), 1);
    }

    void adoptedCopyIsUsedForRootRunsOnly()
    {
        // buildInput substitutes adopted.path only when the run is root
        Test::TempTree tree;
        const QString path = tree.write(QStringLiteral("tool.sh"), Test::script("#!/bin/sh"), 0755);
        const QString copy = QStringLiteral("/usr/local/libexec/superlaunchbox/adopted/alice/tool.sh-0123456789ab");
        const QJsonObject overrides{{path,
                                     QJsonObject{{QStringLiteral("adopted"),
                                                  QJsonObject{{QStringLiteral("path"), copy},
                                                              {QStringLiteral("name"), QStringLiteral("tool.sh-0123456789ab")},
                                                              {QStringLiteral("srcSize"), QStringLiteral("10")},
                                                              {QStringLiteral("srcMtimeNs"), QStringLiteral("1")},
                                                              {QStringLiteral("adoptedMs"), 1.0}}}}}};
        auto inst = makeInstance(QStringLiteral("lbi00013"), [&](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{path}).toJson(QJsonDocument::Compact)));
            i.setCfgItemOverrides(QString::fromUtf8(QJsonDocument(overrides).toJson(QJsonDocument::Compact)));
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(path), 5000);
        QString err;
        const auto user = inst->buildInput(path, {}, &err);
        QVERIFY(user.has_value());
        QCOMPARE(user->item.canonicalPath, path);
        const auto root = inst->buildInput(path, QJsonObject{{QStringLiteral("runAsRoot"), true}}, &err);
        QVERIFY(root.has_value());
        QVERIFY(root->settings.runAsRoot);
        QCOMPARE(root->item.canonicalPath, copy);
        QCOMPARE(root->item.path, copy);
        QCOMPARE(root->item.kind, user->item.kind); // kind and hints unchanged
    }

    void passwordlessSudoIsPerWidget()
    {
        // allowPasswordlessSudo is per widget and fail-closed: off, an item set to sudo-nopasswd
        // resolves to the first available of pkexec, run0 and kdesu with N27, and the method is greyed
        // out with S42; on, it is used
        ToolProbe *probe = ToolProbe::shared();
        ToolSnapshot tools = probe->snapshot();
        tools.sudoNoPasswd = QStringLiteral("available");
        probe->setSnapshotForTesting(tools);
        auto restore = qScopeGuard([probe]() {
            ToolSnapshot t = probe->snapshot();
            t.sudoNoPasswd.clear();
            probe->setSnapshotForTesting(t);
        });
        Test::TempTree tree;
        const QString path = tree.write(QStringLiteral("quiet.sh"), Test::script("#!/bin/sh"), 0755);
        const QJsonObject overrides{{path,
                                     QJsonObject{{QStringLiteral("settings"),
                                                  QJsonObject{{QStringLiteral("runAsRoot"), true},
                                                              {QStringLiteral("elevationMethod"), QStringLiteral("sudo-nopasswd")},
                                                              {QStringLiteral("runMode"), QStringLiteral("detached")}}}}}};
        auto configure = [&](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{path}).toJson(QJsonDocument::Compact)));
            i.setCfgItemOverrides(QString::fromUtf8(QJsonDocument(overrides).toJson(QJsonDocument::Compact)));
        };
        auto off = makeInstance(QStringLiteral("lbi00031"), configure);
        auto on = makeInstance(QStringLiteral("lbi00032"), [&](LaunchboxInstance &i) {
            configure(i);
            i.setAllowPasswordlessSudo(true);
        });
        QVERIFY(!off->allowPasswordlessSudo());
        QVERIFY(on->allowPasswordlessSudo());
        QTRY_VERIFY_WITH_TIMEOUT(off->model()->contains(path) && on->model()->contains(path), 5000);
        QString err;
        const auto a = off->buildInput(path, {}, &err);
        QVERIFY(a.has_value());
        QVERIFY(a->settings.runAsRoot);
        QCOMPARE(a->settings.elevationMethod, QStringLiteral("pkexec"));
        QVERIFY(a->settings.notes.contains(QStringLiteral("N27")));
        const auto b = on->buildInput(path, {}, &err);
        QVERIFY(b.has_value());
        QCOMPARE(b->settings.elevationMethod, QStringLiteral("sudo-nopasswd"));
        QVERIFY(!b->settings.notes.contains(QStringLiteral("N27")));
        QCOMPARE(off->launcher()->tools().sudoNoPasswdAllowed, false);
        QCOMPARE(on->launcher()->tools().sudoNoPasswdAllowed, true);
        auto greyed = [&path](LaunchboxInstance &i) {
            for (const QVariant &d : i.validity(path, {}).value(QStringLiteral("disabled")).toList()) {
                const QVariantMap m = d.toMap();
                if (m.value(QStringLiteral("field")) == QStringLiteral("elevationMethod") && m.value(QStringLiteral("value")) == QStringLiteral("sudo-nopasswd")) {
                    return m.value(QStringLiteral("reason")).toString();
                }
            }
            return QString();
        };
        QCOMPARE(greyed(*off), QStringLiteral("S42"));
        QCOMPARE(greyed(*on), QString());
        // turning it off again applies at once
        QSignalSpy changed(on.get(), &LaunchboxInstance::allowPasswordlessSudoChanged);
        on->setAllowPasswordlessSudo(false);
        QCOMPARE(changed.size(), 1);
        QCOMPARE(on->buildInput(path, {}, &err)->settings.elevationMethod, QStringLiteral("pkexec"));
        QCOMPARE(greyed(*on), QStringLiteral("S42"));
    }

    void krunnerServesOnlyWhileEnabledAndNotRemoved()
    {
        auto inst = makeInstance(QStringLiteral("lbi00014"), [](LaunchboxInstance &i) {
            i.setKrunnerEnabled(true);
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->krunnerActive(), 5000);
        inst->setPendingRemoval(true);
        QTRY_VERIFY(!inst->krunnerActive());
        inst->setPendingRemoval(false);
        QTRY_VERIFY_WITH_TIMEOUT(inst->krunnerActive(), 5000);
        inst->setKrunnerEnabled(false);
        QTRY_VERIFY(!inst->krunnerActive());
    }

    void finalRemovalReleasesWithTrue()
    {
        // pendingRemoval at destruction → InstanceRegistry::release(…, true) removes the state
        const QString token = QStringLiteral("lbi00015");
        {
            auto inst = makeInstance(token);
            QVERIFY(QFileInfo(m_paths.stateDir(token)).isDir());
        }
        QTest::qWait(100);
        QVERIFY(QFileInfo(m_paths.stateDir(token)).isDir()); // shutdown or reload: everything kept
        {
            auto inst = makeInstance(token);
            inst->setPendingRemoval(true);
        }
        QTRY_VERIFY_WITH_TIMEOUT(!QFileInfo::exists(m_paths.trustFile(token)), 5000);
        QVERIFY(InstanceRegistry::shared()->instance(token) == nullptr);
    }

    void adoptRunsOneElevatorAndWritesOverrideAndPin()
    {
        // Adopting with the stubs: one elevator call (the pkexec stub execs the test helper), the
        // override field `adopted` and the helper's pin are written
        Test::resetStubLog();
        // the pkexec stub checks nothing itself: this script drops --disable-internal-agent, sets
        // PKEXEC_UID like pkexec and execs the helper (the test build, as the user)
        const QString elevator = Test::writeStubScript(QStringLiteral("pkexec-adopt"),
                                                       "[ \"$1\" = --disable-internal-agent ] || exit 127\nshift\nPKEXEC_UID=$(id -u)\nexport PKEXEC_UID\nexec \"$@\"\n");
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + elevator);
        auto *probe = new ToolProbe(this);
        ToolSnapshot tools = Test::fakeTools();
        tools.pkexec = qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/pkexec");
        tools.homeDir = QDir::homePath();
        tools.uid = uint(getuid());
        const struct passwd *pw = getpwuid(getuid());
        tools.userName = pw ? QString::fromLocal8Bit(pw->pw_name) : QStringLiteral("alice");
        tools.unitUser = QString::fromStdString(slbsafety::unitUser(tools.userName.toStdString(), tools.uid)); // the helper's HELLO
        probe->setSnapshotForTesting(tools);
        ToolProbe *previous = ToolProbe::shared();
        ToolProbe::setSharedForTesting(probe);
        Test::TempTree tree;
        const QString path = tree.write(QStringLiteral("fix.sh"), Test::script("#!/bin/sh"), 0755);
        auto inst = makeInstance(QStringLiteral("lbi00016"), [&](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{path}).toJson(QJsonDocument::Compact)));
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(path), 5000);
        QSignalSpy done(inst.get(), &LaunchboxInstance::adoptFinished);
        inst->adoptItem(path);
        QTRY_COMPARE_WITH_TIMEOUT(done.size(), 1, 10000);
        QVERIFY2(done.at(0).at(1).toBool(), qPrintable(done.at(0).at(2).toString()));
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 1);
        const QVariantMap adopted = inst->store()->override(path).value(QStringLiteral("adopted")).toMap();
        QVERIFY(!adopted.value(QStringLiteral("path")).toString().isEmpty());
        QVERIFY(adopted.value(QStringLiteral("name")).toString().endsWith(UnitNames::itemId(path)));
        // The source stat at the scanner's precision (ItemInfo::mtimeNs, st_mtim in ns),
        // so S40 does not see a fresh adopt as "original changed"
        const ItemInfo *orig = inst->model()->info(path);
        QVERIFY(orig);
        QCOMPARE(adopted.value(QStringLiteral("srcMtimeNs")).toString(), QString::number(orig->mtimeNs));
        QCOMPARE(adopted.value(QStringLiteral("srcSize")).toString(), QString::number(orig->size));
        QCOMPARE(inst->rootApproval(path).value(QStringLiteral("state")).toString(), QStringLiteral("approved"));
        // ConfigSecurity's list: fingerprint and the root-owned copy
        const QVariantList approvals = inst->rootApprovals();
        QCOMPARE(approvals.size(), 1);
        const QVariantMap entry = approvals.first().toMap();
        QCOMPARE(entry.value(QStringLiteral("fingerprint")).toString().size(), 16);
        QCOMPARE(entry.value(QStringLiteral("adoptedPath")).toString(), adopted.value(QStringLiteral("path")).toString());
        QCOMPARE(entry.value(QStringLiteral("adoptedSize")).toLongLong(), orig->size);

        // unadopt: one more elevator call; `adopted` goes and the approval with it
        QSignalSpy trustChanged(inst.get(), &LaunchboxInstance::trustChanged);
        inst->unadoptItem(path);
        QTRY_COMPARE_WITH_TIMEOUT(done.size(), 2, 10000);
        QVERIFY2(done.at(1).at(1).toBool(), qPrintable(done.at(1).at(2).toString()));
        QCOMPARE(Test::stubCalls(QStringLiteral("pkexec")).size(), 2);
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).at(1).argv.contains(QStringLiteral("--unadopt")));
        QVERIFY(!inst->store()->override(path).contains(QStringLiteral("adopted")));
        QCOMPARE(inst->rootApproval(path).value(QStringLiteral("state")).toString(), QStringLiteral("none"));
        QVERIFY(!QFileInfo::exists(adopted.value(QStringLiteral("path")).toString()));
        QVERIFY(!trustChanged.isEmpty());
        Test::setStubMode(QStringLiteral("pkexec"), QString());
        inst.reset();
        ToolProbe::setSharedForTesting(previous);
    }

    void adoptCopiesOnlyTheApprovedContent()
    {
        // When the original is approved, the helper gets its sha256 and copies only that content;
        // a file changed since the approval is neither copied nor approved
        Test::resetStubLog();
        const QString elevator = Test::writeStubScript(QStringLiteral("pkexec-adopt"),
                                                       "[ \"$1\" = --disable-internal-agent ] || exit 127\nshift\nPKEXEC_UID=$(id -u)\nexport PKEXEC_UID\nexec \"$@\"\n");
        Test::setStubMode(QStringLiteral("pkexec"), QStringLiteral("script:") + elevator);
        auto *probe = new ToolProbe(this);
        ToolSnapshot tools = Test::fakeTools();
        tools.pkexec = qEnvironmentVariable("SLB_TEST_STUBS") + QStringLiteral("/pkexec");
        tools.homeDir = QDir::homePath();
        tools.uid = uint(getuid());
        const struct passwd *pw = getpwuid(getuid());
        tools.userName = pw ? QString::fromLocal8Bit(pw->pw_name) : QStringLiteral("alice");
        tools.unitUser = QString::fromStdString(slbsafety::unitUser(tools.userName.toStdString(), tools.uid));
        probe->setSnapshotForTesting(tools);
        ToolProbe *previous = ToolProbe::shared();
        ToolProbe::setSharedForTesting(probe);
        Test::TempTree tree;
        const QString path = tree.write(QStringLiteral("approved.sh"), Test::script("#!/bin/sh"), 0755);
        auto inst = makeInstance(QStringLiteral("lbi00041"), [&](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{path}).toJson(QJsonDocument::Compact)));
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(path), 5000);
        const QString key = path;
        auto approvalOf = [&inst](const QString &k) {
            for (const QVariant &v : inst->rootApprovals()) {
                if (v.toMap().value(QStringLiteral("key")).toString() == k) {
                    return v.toMap();
                }
            }
            return QVariantMap();
        };
        auto shaOf = [](const QString &file) {
            QFile f(file);
            return f.open(QIODevice::ReadOnly) ? QString::fromLatin1(QCryptographicHash::hash(f.readAll(), QCryptographicHash::Sha256).toHex()) : QString();
        };
        const QString approvedSha = shaOf(path);
        inst->approveRoot(key);
        QTRY_COMPARE_WITH_TIMEOUT(inst->rootApproval(key).value(QStringLiteral("state")).toString(), QStringLiteral("approved"), 5000);

        // changed after the approval: refused, nothing adopted, the approval untouched
        {
            QFile f(path);
            QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
            f.write(Test::script("#!/bin/sh", "echo changed\n"));
        }
        QSignalSpy done(inst.get(), &LaunchboxInstance::adoptFinished);
        inst->adoptItem(key);
        QTRY_COMPARE_WITH_TIMEOUT(done.size(), 1, 10000);
        QVERIFY(!done.at(0).at(1).toBool());
        QVERIFY2(done.at(0).at(2).toString().contains(QStringLiteral("not the file you approved")), qPrintable(done.at(0).at(2).toString()));
        const QStringList argv = Test::stubCalls(QStringLiteral("pkexec")).at(0).argv;
        QCOMPARE(argv.mid(argv.indexOf(QStringLiteral("--adopt"))).mid(3), (QStringList{QStringLiteral("--sha256"), approvedSha}));
        QVERIFY(!inst->store()->override(key).contains(QStringLiteral("adopted")));
        QCOMPARE(approvalOf(key).value(QStringLiteral("path")).toString(), path);
        QCOMPARE(approvalOf(key).value(QStringLiteral("fingerprint")).toString(), approvedSha.left(16));

        // approved again: the copy is made and approved
        inst->approveRoot(key);
        QTRY_COMPARE_WITH_TIMEOUT(approvalOf(key).value(QStringLiteral("fingerprint")).toString(), shaOf(path).left(16), 5000);
        inst->adoptItem(key);
        QTRY_COMPARE_WITH_TIMEOUT(done.size(), 2, 10000);
        QVERIFY2(done.at(1).at(1).toBool(), qPrintable(done.at(1).at(2).toString()));
        QVERIFY(Test::stubCalls(QStringLiteral("pkexec")).at(1).argv.contains(shaOf(path)));
        const QVariantMap adopted = inst->store()->override(key).value(QStringLiteral("adopted")).toMap();
        QCOMPARE(approvalOf(key).value(QStringLiteral("path")).toString(), adopted.value(QStringLiteral("path")).toString());

        // readopt: the approval belongs to the copy, so no --sha256 (S40 offers it for a changed original)
        inst->adoptItem(key);
        QTRY_COMPARE_WITH_TIMEOUT(done.size(), 3, 10000);
        QVERIFY2(done.at(2).at(1).toBool(), qPrintable(done.at(2).at(2).toString()));
        QVERIFY(!Test::stubCalls(QStringLiteral("pkexec")).at(2).argv.contains(QStringLiteral("--sha256")));

        inst->unadoptItem(key);
        QTRY_COMPARE_WITH_TIMEOUT(done.size(), 4, 10000);
        Test::setStubMode(QStringLiteral("pkexec"), QString());
        inst.reset();
        ToolProbe::setSharedForTesting(previous);
    }

    // From the security dialog: "Remove Write Access for Others" acts on the path it was
    // offered for (one of the user's own that its group or others may write to, or the watched
    // folder), not on the first finding's path whatever its cause or owner.
    void fixPermissionsActsOnThePathItWasOfferedFor()
    {
        Test::TempTree tree;
        const QString dir = tree.mkdir(QStringLiteral("shared"));
        const QString file = tree.write(QStringLiteral("shared/tool.sh"), Test::script("#!/bin/sh"), 0755);
        QCOMPARE(::chmod(QFile::encodeName(dir).constData(), 0777), 0);
        QCOMPARE(::chmod(QFile::encodeName(file).constData(), 0755), 0);
        auto inst = makeInstance(QStringLiteral("lbi00021"), [&](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{file}).toJson(QJsonDocument::Compact)));
        });
        QTRY_VERIFY_WITH_TIMEOUT(inst->model()->contains(file), 5000);
        // the report: a finding about the file with another cause (somebody else owns a part of its
        // path), one about a program of the administrator's, and the folder everybody can write to
        inst->safety()->mergeHelperChecks(file, {Finding{QStringLiteral("S01"), Severity::Warning, {file, QStringLiteral("user:bob")}},
                                                 Finding{QStringLiteral("S04"), Severity::Warning, {QStringLiteral("/usr/bin/env"), file, QStringLiteral("others")}},
                                                 Finding{QStringLiteral("S09"), Severity::Warning, {dir}}});
        QSignalSpy fixed(inst.get(), &LaunchboxInstance::permissionsFixed);
        inst->fixPermissions(file);
        QTRY_COMPARE_WITH_TIMEOUT(fixed.size(), 1, 5000);
        QCOMPARE(fixed.at(0).at(0).toString(), file);
        QVERIFY2(fixed.at(0).at(1).toBool(), qPrintable(fixed.at(0).at(2).toString()));
        struct stat st {};
        QCOMPARE(::stat(QFile::encodeName(dir).constData(), &st), 0);
        QVERIFY2((st.st_mode & S_IWOTH) == 0, "the folder the button was offered for lost its write access for others");
        QCOMPARE(::stat(QFile::encodeName(file).constData(), &st), 0);
        QCOMPARE(st.st_mode & 07777, mode_t(0755));
    }

    void configSafetyListsAndTheirActions()
    {
        // Acknowledged warnings, AppImage signer keys and trusted foreign sidecars are listed;
        // Forget / Stop trusting change them and emit trustChanged.
        auto inst = makeInstance(QStringLiteral("lbi00017"));
        auto *trust = qobject_cast<TrustStore *>(inst->property("_slb_units").toMap().value(QStringLiteral("trust")).value<QObject *>());
        QVERIFY(trust);
        QSignalSpy changed(inst.get(), &LaunchboxInstance::trustChanged);
        trust->acknowledgeWarning(QStringLiteral("/opt/tool"), QStringLiteral("S05"));
        trust->setAppImageSigner(QStringLiteral("/opt/App.AppImage"), QStringLiteral("0A1B2C3D4E5F60718293A4B5C6D7E8F901234567"));
        trust->trustSidecar(QStringLiteral("f00dbabe"), QStringLiteral("/srv/shared/.launchbox.json"), 0);
        QVERIFY(changed.size() >= 3);

        const QVariantList acks = inst->acknowledgements();
        QCOMPARE(acks.size(), 1);
        QCOMPARE(acks.first().toMap().value(QStringLiteral("key")).toString(), QStringLiteral("/opt/tool"));
        QCOMPARE(acks.first().toMap().value(QStringLiteral("code")).toString(), QStringLiteral("S05"));
        QVERIFY(!acks.first().toMap().value(QStringLiteral("text")).toString().isEmpty());
        QVERIFY(acks.first().toMap().value(QStringLiteral("ackMs")).toDouble() > 0);

        const QVariantList keys = inst->signerKeys();
        QCOMPARE(keys.size(), 1);
        QCOMPARE(keys.first().toMap().value(QStringLiteral("fingerprint")).toString(), QStringLiteral("0A1B2C3D4E5F60718293A4B5C6D7E8F901234567"));
        QVERIFY(keys.first().toMap().value(QStringLiteral("firstSeenMs")).toDouble() > 0);
        changed.clear();
        inst->forgetSignerKey(QStringLiteral("/opt/App.AppImage"));
        QVERIFY(inst->signerKeys().isEmpty());
        QVERIFY(!changed.isEmpty());

        const QVariantList sidecars = inst->trustedSidecars();
        QCOMPARE(sidecars.size(), 1);
        const QVariantMap sc = sidecars.first().toMap();
        QCOMPARE(sc.value(QStringLiteral("folderId")).toString(), QStringLiteral("f00dbabe"));
        QCOMPARE(sc.value(QStringLiteral("path")).toString(), QStringLiteral("/srv/shared/.launchbox.json"));
        QCOMPARE(sc.value(QStringLiteral("ownerName")).toString(), QStringLiteral("root"));
        changed.clear();
        inst->untrustSidecar(QStringLiteral("/srv/shared/.launchbox.json"));
        QVERIFY(inst->trustedSidecars().isEmpty());
        QVERIFY(!changed.isEmpty());
    }

    // Two widgets syncing one folder. The sidecar A creates is excluded from the items, so B's scan
    // changes nothing; B still re-reads it (FolderScanner::scanFinished).
    void sidecarWrittenByOtherInstanceIsSeen()
    {
        Test::TempTree tree;
        const QString dir = tree.mkdir(QStringLiteral("shared"));
        const QString key = tree.write(QStringLiteral("shared/a.sh"), "#!/bin/sh\necho a\n", 0755);
        const QString folders = QString::fromUtf8(QJsonDocument(QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("0000cafe")},
                                                                                        {QStringLiteral("path"), dir},
                                                                                        {QStringLiteral("enabled"), true},
                                                                                        {QStringLiteral("depth"), 0},
                                                                                        {QStringLiteral("sidecar"), QStringLiteral("sync")}}})
                                                      .toJson(QJsonDocument::Compact));
        const auto configure = [&folders](int appletId) {
            return [&folders, appletId](LaunchboxInstance &i) {
                i.setAppletId(appletId);
                i.setCfgFolders(folders);
                // what Services.qml does: the write comes back as the new input
                QObject::connect(&i, &LaunchboxInstance::configWriteRequested, &i, [&i](const QString &k, const QVariant &v) {
                    if (k == QLatin1String("itemOverrides")) {
                        i.setCfgItemOverrides(v.toString());
                    }
                });
            };
        };
        auto a = makeInstance(QStringLiteral("lbi00034"), configure(34));
        auto b = makeInstance(QStringLiteral("lbi00035"), configure(35));
        QTRY_VERIFY_WITH_TIMEOUT(a->model()->contains(key) && b->model()->contains(key), 5000);
        QTRY_COMPARE(b->store()->sidecarStatus().value(QStringLiteral("0000cafe")).toMap().value(QStringLiteral("state")).toString(), QStringLiteral("none"));
        QVERIFY(!QFileInfo::exists(dir + QStringLiteral("/.launchbox.json")));

        a->store()->setOverrideField(key, QStringLiteral("settings.env.FROM_A"), QStringLiteral("1"));
        QTRY_VERIFY_WITH_TIMEOUT(QFileInfo::exists(dir + QStringLiteral("/.launchbox.json")), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(b->store()->sidecarLayer(key).value(QStringLiteral("env")).toObject().contains(QStringLiteral("FROM_A")), 5000);

        // and back: B's edit reaches A, and A's field stays (field-level merge)
        b->store()->setOverrideField(key, QStringLiteral("settings.env.FROM_B"), QStringLiteral("2"));
        QTRY_VERIFY_WITH_TIMEOUT(a->store()->sidecarLayer(key).value(QStringLiteral("env")).toObject().contains(QStringLiteral("FROM_B")), 5000);
        QVERIFY(a->store()->sidecarLayer(key).value(QStringLiteral("env")).toObject().contains(QStringLiteral("FROM_A")));
        QVERIFY(b->store()->sidecarLayer(key).value(QStringLiteral("env")).toObject().contains(QStringLiteral("FROM_A")));
    }

    // Every edit that changes what a login item runs reaches its unit file, not only a
    // change of the login options: the item's settings, the steps of a chain, administrator rights.
    void loginUnitsFollowEdits()
    {
        Test::TempTree tree;
        const QString key = tree.write(QStringLiteral("a.sh"), "#!/bin/sh\necho a\n", 0755);
        const QString other = tree.write(QStringLiteral("b.sh"), "#!/bin/sh\necho b\n", 0755);
        const QString chainKey = QStringLiteral("chain:c0ffee11");
        const QJsonObject login{{QStringLiteral("runAtLogin"), QJsonObject{{QStringLiteral("enabled"), true}}},
                                {QStringLiteral("settings"), QJsonObject{{QStringLiteral("runMode"), QStringLiteral("detached")}}}};
        const QJsonObject chainLogin{{QStringLiteral("runAtLogin"), QJsonObject{{QStringLiteral("enabled"), true}}}};
        QString chains = chainsJson(QStringLiteral("c0ffee11"), QStringLiteral("Morning"));
        chains.replace(QStringLiteral("/k/step"), key);
        auto inst = makeInstance(QStringLiteral("lbi00045"), [&](LaunchboxInstance &i) {
            i.setCfgExtraFiles(QString::fromUtf8(QJsonDocument(QJsonArray{key, other}).toJson(QJsonDocument::Compact)));
            i.setCfgChains(chains);
            i.setCfgItemOverrides(QString::fromUtf8(QJsonDocument(QJsonObject{{key, login}, {chainKey, chainLogin}}).toJson(QJsonDocument::Compact)));
        });
        const auto stateOf = [&inst](const QString &k) {
            return inst->login()->state(k).value(QStringLiteral("state")).toString();
        };
        const auto read = [](const QString &path) {
            QFile f(path);
            return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
        };
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(key), QStringLiteral("enabled"), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(chainKey), QStringLiteral("enabled"), 5000);
        const QString unit = m_paths.unitDir + QLatin1Char('/') + inst->login()->unitNameFor(key);
        const QString chainScript = m_paths.loginDir(QStringLiteral("lbi00045"), UnitNames::itemId(chainKey)) + QStringLiteral("/chain.sh");
        QVERIFY(!read(unit).contains("--fast"));
        QVERIFY(read(chainScript).contains("a.sh"));
        QVERIFY(!read(chainScript).contains("b.sh"));

        inst->store()->setOverrideField(key, QStringLiteral("settings.args"), QStringList{QStringLiteral("--fast")});
        QTRY_VERIFY_WITH_TIMEOUT(read(unit).contains("--fast"), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(read(chainScript).contains("--fast"), 5000); // the step runs with it too

        inst->store()->updateChain(QStringLiteral("c0ffee11"),
                                   {{QStringLiteral("name"), QStringLiteral("Morning")},
                                    {QStringLiteral("steps"), QVariantList{QVariantMap{{QStringLiteral("key"), other}}}},
                                    {QStringLiteral("mode"), QStringLiteral("sequential")},
                                    {QStringLiteral("stopOnFailure"), true}});
        QTRY_VERIFY_WITH_TIMEOUT(read(chainScript).contains("b.sh"), 5000);
        QVERIFY(!read(chainScript).contains("a.sh"));

        inst->store()->setOverrideField(key, QStringLiteral("settings.runAsRoot"), true);
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(key), QStringLiteral("root-unsupported"), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!QFileInfo::exists(unit), 5000);
    }

    // The shortcut list (and so System Settings) follows the name of a chain.
    void renamedChainRenamesItsShortcut()
    {
        auto inst = makeInstance(QStringLiteral("lbi00046"), [](LaunchboxInstance &i) {
            i.setCfgChains(chainsJson(QStringLiteral("c0ffee12"), QStringLiteral("Morning")));
            i.setCfgItemOverrides(QStringLiteral(R"({"chain:c0ffee12":{"shortcut":"Meta+F9"}})"));
        });
        QCOMPARE(inst->shortcutEntries().size(), 1);
        QCOMPARE(inst->shortcutEntries().at(0).toMap().value(QStringLiteral("name")).toString(), QStringLiteral("Morning"));
        QSignalSpy entries(inst.get(), &LaunchboxInstance::shortcutEntriesChanged);
        inst->setCfgChains(chainsJson(QStringLiteral("c0ffee12"), QStringLiteral("Work day")));
        QCOMPARE(entries.size(), 1);
        QCOMPARE(inst->shortcutEntries().at(0).toMap().value(QStringLiteral("name")).toString(), QStringLiteral("Work day"));
    }

    // What the bridge reports reaches the rows, with the holder of a taken shortcut; refresh() and
    // refreshShortcutStates() ask the bridge to read the shortcuts again.
    void shortcutStatesReachTheRows()
    {
        const QString key = QStringLiteral("chain:c0ffee13");
        auto inst = makeInstance(QStringLiteral("lbi00047"), [&key](LaunchboxInstance &i) {
            i.setCfgChains(chainsJson(key.mid(6), QStringLiteral("Morning")));
            i.setCfgItemOverrides(QStringLiteral(R"({"chain:c0ffee13":{"shortcut":"Meta+T"}})"));
        });
        QVERIFY(inst->model()->contains(key));
        const QString holder = QStringLiteral("Launch backup.sh (Super Launchbox)");
        inst->setShortcutStates({{key, QVariantMap{{QStringLiteral("state"), QStringLiteral("conflict")}, {QStringLiteral("conflictWith"), holder}}}});
        QCOMPARE(inst->itemInfo(key).value(QStringLiteral("shortcutState")).toString(), QStringLiteral("conflict"));
        QCOMPARE(inst->itemInfo(key).value(QStringLiteral("shortcutConflict")).toString(), holder);
        inst->setShortcutStates({{key, QVariantMap{{QStringLiteral("state"), QStringLiteral("ok")}, {QStringLiteral("conflictWith"), QString()}}}});
        QCOMPARE(inst->itemInfo(key).value(QStringLiteral("shortcutConflict")).toString(), QString());

        QSignalSpy wanted(inst.get(), &LaunchboxInstance::shortcutStatesRefreshRequested);
        inst->refreshShortcutStates();
        QCOMPARE(wanted.size(), 1);
        inst->refresh();
        QCOMPARE(wanted.size(), 2);
    }

    // "duplicate": the hint follows what the other widget does, in both directions.
    void loginDuplicateFollowsTheOtherWidget()
    {
        const QString key = QStringLiteral("/x/backup.sh");
        const QString login = QStringLiteral(R"({"/x/backup.sh":{"runAtLogin":{"enabled":true}}})");
        auto a = makeInstance(QStringLiteral("lbi00043"));
        auto b = makeInstance(QStringLiteral("lbi00044"), [&login](LaunchboxInstance &i) {
            i.setCfgItemOverrides(login);
        });
        const auto duplicate = [&key](const LaunchboxInstance &i) {
            return i.login()->state(key).value(QStringLiteral("duplicate")).toBool();
        };
        QTRY_COMPARE(b->login()->state(key).value(QStringLiteral("state")).toString(), QStringLiteral("item-missing")); // its sync is over
        QVERIFY(!duplicate(*b));
        a->setCfgItemOverrides(login);
        QVERIFY(duplicate(*b));
        QVERIFY(duplicate(*a));
        a->setCfgItemOverrides(QStringLiteral("{}"));
        QVERIFY(!duplicate(*b));
        a->setCfgItemOverrides(login);
        QVERIFY(duplicate(*b));
        a.reset(); // the other widget is gone
        QVERIFY(!duplicate(*b));
    }

    // "link" ignores directories (and non-local URLs); files are added.
    void linkIgnoresDirectories()
    {
        Test::TempTree tree;
        const QString file = tree.write(QStringLiteral("ext/x6.sh"), "#!/bin/sh\n", 0755);
        const QString sub = tree.mkdir(QStringLiteral("ext/sub"));
        QString extra;
        auto inst = makeInstance(QStringLiteral("lbi00036"), [&extra](LaunchboxInstance &i) {
            QObject::connect(&i, &LaunchboxInstance::configWriteRequested, &i, [&extra](const QString &k, const QVariant &v) {
                if (k == QLatin1String("extraFiles")) {
                    extra = v.toString();
                }
            });
        });
        inst->addFiles({QUrl::fromLocalFile(file), QUrl::fromLocalFile(sub), QUrl(QStringLiteral("https://example.org/y.sh"))}, QStringLiteral("link"), QString());
        const QJsonArray written = QJsonDocument::fromJson(extra.toUtf8()).array();
        QCOMPARE(written.size(), 1);
        QCOMPARE(written.first().toString(), file);
        // only directories: nothing is written
        extra.clear();
        inst->addFiles({QUrl::fromLocalFile(sub)}, QStringLiteral("link"), QString());
        QVERIFY(extra.isEmpty());
    }
};

QTEST_GUILESS_MAIN(TestLaunchboxInstance)
#include "tst_launchboxinstance.moc"
