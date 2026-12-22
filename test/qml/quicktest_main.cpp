// SPDX-License-Identifier: GPL-2.0-or-later
//
// slb_qmltest — the QuickTest runner of the QML tests.
//
//  * KLocalization::setupLocalizedContext() puts i18n()/i18nd()/… on the root context, so package
//    files that translate their strings load under the test runner as they do in plasmashell.
//  * The context property `slbTestMeta` is the meta-object helper of tst_fakes_match.qml:
//    members("SLB::LaunchboxInstance") lists the properties, invokable methods and signals that the
//    SLB classes of that type declare (QObject's and Qt's base-class members are left out), read
//    from the meta-object of the built module, so the QML fakes cannot drift from the C++ API;
//    declaredMembers(object) lists what a QML object declares itself (its extra members);
//    renderDir() is $SLB_RENDER_DIR (absolute only), where tst_securityrender saves its pictures;
//    sendDrag() delivers the steps of a drag to a window of the test, since a real one cannot run
//    offscreen.
//  * Plasma floor, preflight(): before Plasma 6.5, libplasma registers
//    org.kde.plasma.plasmoid and org.kde.plasma.configuration only inside plasmashell, so they cannot
//    be imported here. Each one that is missing is replaced by the stand-ins of plasmashellstubs.h
//    (registered the way libplasma 6.3 registers the real types), so every test file runs on the
//    floor too; slbTestMeta.stubbedPlasmaModules() lists them. Kirigami's platform plugin is looked
//    up there as well, so Kirigami 6.13's one-time "Failed to find a Kirigami platform plugin for
//    style" warning comes before the tests, not inside one.
//  * Known upstream warnings: the engine's warnings pass through forwardWarnings(). The one
//    tolerated today is the implicitWidth binding loop inside Plasma 6.8's PC3 ComboBox.qml (it shows
//    for a bare ComboBox); it is logged as QINFO, so failOnWarning() in the tests does not trip on it.
//    Every other warning reaches QtTest unchanged.

#include <QCoreApplication>
#include <QDragEnterEvent>
#include <QDragLeaveEvent>
#include <QDragMoveEvent>
#include <QDropEvent>
#include <QGuiApplication>
#include <QMetaMethod>
#include <QMetaProperty>
#include <QMetaType>
#include <QMimeData>
#include <QObject>
#include <QQmlComponent>
#include <QQmlContext>
#include <QQmlEngine>
#include <QQmlError>
#include <QQuickItem>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QUrl>
#include <QVariantMap>
#include <QtQuickTest>

#include <KLocalizedQmlContext>

#include "backendfakes.h"
#include "plasmashellstubs.h"

#include <cstdio>

namespace
{
const QStringList plasmaShellModules = {QStringLiteral("org.kde.plasma.plasmoid"), QStringLiteral("org.kde.plasma.configuration")};

/// The modules of plasmaShellModules that `engine` cannot import (empty on Plasma >= 6.5).
QStringList missingPlasmaModules(QQmlEngine *engine)
{
    QStringList missing;
    for (const QString &module : plasmaShellModules) {
        QQmlComponent probe(engine);
        probe.setData(QStringLiteral("import %1\nimport QtQml\nQtObject {}\n").arg(module).toUtf8(), QUrl());
        if (!probe.isReady()) {
            missing.append(module);
        }
    }
    return missing;
}

/// True for an engine warning that comes from upstream code the widget does not control.
bool isToleratedUpstreamWarning(const QString &description)
{
    // Plasma 6.8 (libplasma 6.8.0, Qt 6.12): a bare PC3 ComboBox reports a binding loop on its
    // implicitWidth, located only in its own ComboBox.qml. A loop that involves a binding of ours
    // names our file as well and is not matched.
    static const QRegularExpression comboLoop(
        QStringLiteral(R"(Binding loop detected for property "implicitWidth":\n[^\n]*/org/kde/plasma/components/ComboBox\.qml:\d+:\d+$)"));
    return comboLoop.match(description).hasMatch();
}

int toleratedCount = 0;

/// What the engine would print itself (QQmlEnginePrivate's dumpwarning), except for tolerated warnings.
void forwardWarnings(const QList<QQmlError> &warnings)
{
    for (const QQmlError &error : warnings) {
        const QByteArray file = error.url().toString().toLatin1();
        QMessageLogger logger(file.constData(), error.line(), nullptr);
        if (isToleratedUpstreamWarning(error.description())) {
            ++toleratedCount;
            logger.info().noquote().nospace() << "tolerated upstream warning: " << error.toString();
            continue;
        }
        switch (error.messageType()) {
        case QtDebugMsg:
            logger.debug().noquote().nospace() << error.toString();
            break;
        case QtInfoMsg:
            logger.info().noquote().nospace() << error.toString();
            break;
        case QtCriticalMsg:
            logger.critical().noquote().nospace() << error.toString();
            break;
        default:
            logger.warning().noquote().nospace() << error.toString();
            break;
        }
    }
}

/// The value after `option` in the arguments (QuickTest's own -import / -input options).
QStringList optionValues(const QStringList &args, const QString &option)
{
    QStringList values;
    for (qsizetype i = 0; i + 1 < args.size(); ++i) {
        if (args.at(i) == option) {
            values.append(args.at(i + 1));
        }
    }
    return values;
}

/// The Plasma shell modules preflight() replaced by the stand-ins of plasmashellstubs.h.
QStringList stubbedModules;

/// Before QtTest starts logging: looks up Kirigami's platform plugin once (Kirigami 6.13 warns
/// once per process when none matches the Qt Quick Controls style, Fusion under the test
/// environment; later versions log it as debug), so that warning does not fail whichever test
/// touches Kirigami first. Then registers the stand-ins of the Plasma shell modules this
/// libplasma does not install.
void preflight()
{
    const QStringList args = QCoreApplication::arguments();
    {
        QQmlEngine engine;
        for (const QString &path : optionValues(args, QStringLiteral("-import"))) {
            engine.addImportPath(path);
        }
        QQmlComponent kirigami(&engine);
        kirigami.setData("import QtQuick\nimport org.kde.kirigami as Kirigami\nItem { property color c: Kirigami.Theme.textColor }\n", QUrl());
        delete kirigami.create();
        stubbedModules = missingPlasmaModules(&engine);
    }
    if (!stubbedModules.isEmpty()) {
        PlasmaStub::registerPlasmaShellStubs(stubbedModules);
        std::printf("NOTE   : %s replaced by the test stand-ins (this libplasma registers them only inside plasmashell)\n",
                    qPrintable(stubbedModules.join(QStringLiteral(" and "))));
        std::fflush(stdout);
    }
}
}

class SlbTestMeta : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;

    /// {found, properties: [name], methods: [name], signals: [name]} declared by the SLB:: classes of the type.
    Q_INVOKABLE QVariantMap members(const QString &cppTypeName) const
    {
        QVariantMap result;
        const QMetaType type = QMetaType::fromName((cppTypeName + QLatin1Char('*')).toLatin1());
        const QMetaObject *mo = type.isValid() ? type.metaObject() : nullptr;
        result.insert(QStringLiteral("found"), mo != nullptr);
        if (!mo) {
            return result;
        }
        QStringList properties, methods, signalNames;
        for (const QMetaObject *m = mo; m && QByteArray(m->className()).startsWith("SLB::"); m = m->superClass()) {
            for (int i = m->propertyOffset(); i < m->propertyCount(); ++i) {
                properties.append(QString::fromLatin1(m->property(i).name()));
            }
            for (int i = m->methodOffset(); i < m->methodCount(); ++i) {
                const QMetaMethod method = m->method(i);
                if (method.access() != QMetaMethod::Public) {
                    continue;
                }
                const QString name = QString::fromLatin1(method.name());
                if (method.methodType() == QMetaMethod::Signal) {
                    signalNames.append(name);
                } else if (method.methodType() == QMetaMethod::Method || method.methodType() == QMetaMethod::Slot) {
                    methods.append(name);
                }
            }
        }
        properties.removeDuplicates();
        methods.removeDuplicates();
        signalNames.removeDuplicates();
        result.insert(QStringLiteral("properties"), properties);
        result.insert(QStringLiteral("methods"), methods);
        result.insert(QStringLiteral("signals"), signalNames);
        return result;
    }

    /// Members a QML object declares itself (its own meta-object part, without the base type's):
    /// {properties: [name], methods: [name], signals: [name]}.
    Q_INVOKABLE QVariantMap declaredMembers(QObject *object) const
    {
        QVariantMap result;
        if (!object) {
            return result;
        }
        const QMetaObject *m = object->metaObject();
        QStringList properties, methods, signalNames;
        for (int i = m->propertyOffset(); i < m->propertyCount(); ++i) {
            properties.append(QString::fromLatin1(m->property(i).name()));
        }
        for (int i = m->methodOffset(); i < m->methodCount(); ++i) {
            const QMetaMethod method = m->method(i);
            const QString name = QString::fromLatin1(method.name());
            if (method.methodType() == QMetaMethod::Signal) {
                signalNames.append(name);
            } else {
                methods.append(name);
            }
        }
        properties.removeDuplicates();
        methods.removeDuplicates();
        signalNames.removeDuplicates();
        result.insert(QStringLiteral("properties"), properties);
        result.insert(QStringLiteral("methods"), methods);
        result.insert(QStringLiteral("signals"), signalNames);
        return result;
    }

    /// The Plasma shell modules (org.kde.plasma.plasmoid, .configuration) served by the stand-ins of
    /// plasmashellstubs.h in this run; empty when libplasma installs both.
    Q_INVOKABLE QStringList stubbedPlasmaModules() const
    {
        return stubbedModules;
    }

    /// $SLB_RENDER_DIR when it is set and absolute, else "": where tst_securityrender saves its
    /// pictures (only then does it render anything).
    Q_INVOKABLE QString renderDir() const
    {
        const QString dir = qEnvironmentVariable("SLB_RENDER_DIR");
        return dir.startsWith(QLatin1Char('/')) ? dir : QString();
    }

    /// Delivers one step of a drag ("enter", "move", "leave" or "drop") at (x, y) of `item` to its
    /// window, as the platform does. mimeData is a DragArea's. Returns the action the window would
    /// carry out, or -1 when nothing took the step.
    Q_INVOKABLE int sendDrag(QQuickItem *item, const QString &step, qreal x, qreal y, QObject *mimeData) const
    {
        auto *mime = qobject_cast<QMimeData *>(mimeData);
        if (!item || !item->window() || !mime) {
            return -1;
        }
        const QPointF pos = item->mapToScene(QPointF(x, y));
        const auto send = [item](auto event) {
            QCoreApplication::sendEvent(item->window(), &event);
            return event.isAccepted() ? int(event.dropAction()) : -1;
        };
        if (step == QLatin1String("enter")) {
            return send(QDragEnterEvent(pos.toPoint(), Qt::CopyAction, mime, Qt::LeftButton, Qt::NoModifier));
        }
        if (step == QLatin1String("move")) {
            return send(QDragMoveEvent(pos.toPoint(), Qt::CopyAction, mime, Qt::LeftButton, Qt::NoModifier));
        }
        if (step == QLatin1String("drop")) {
            return send(QDropEvent(pos, Qt::CopyAction, mime, Qt::LeftButton, Qt::NoModifier));
        }
        QDragLeaveEvent leave;
        QCoreApplication::sendEvent(item->window(), &leave);
        return -1;
    }

    /// Number of engine warnings tolerated as upstream ones so far.
    Q_INVOKABLE int toleratedWarnings() const
    {
        return toleratedCount;
    }
};

class Setup : public QObject
{
    Q_OBJECT
public Q_SLOTS:
    void qmlEngineAvailable(QQmlEngine *engine)
    {
        KLocalization::setupLocalizedContext(engine);
        engine->rootContext()->setContextProperty(QStringLiteral("slbTestMeta"), new SlbTestMeta(engine));
        engine->setOutputWarningsToStandardError(false);
        QObject::connect(engine, &QQmlEngine::warnings, engine, &forwardWarnings);
    }
};

// QUICK_TEST_MAIN_WITH_SETUP, with preflight() before the tests run.
int main(int argc, char **argv)
{
    QTEST_SET_MAIN_SOURCE_PATH
    QGuiApplication app(argc, argv); // quick_test_main_with_setup uses an existing application
    preflight();
    SlbFake::registerBackendFakes(); // SlbTestFakes 1.0: SudoersSetup / ToolProbe with their real notification
    Setup setup;
#ifdef QUICK_TEST_SOURCE_DIR
    return quick_test_main_with_setup(argc, argv, "slb_qmltest", QUICK_TEST_SOURCE_DIR, &setup);
#else
    return quick_test_main_with_setup(argc, argv, "slb_qmltest", nullptr, &setup);
#endif
}

#include "quicktest_main.moc"
