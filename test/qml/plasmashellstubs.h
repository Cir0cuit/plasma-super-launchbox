// SPDX-License-Identifier: GPL-2.0-or-later
//
// Stand-ins for org.kde.plasma.plasmoid and org.kde.plasma.configuration, used by slb_qmltest
// only when the real module cannot be imported: before Plasma 6.5, libplasma registers both from C++
// inside plasmashell (AppletQuickItem::itemForApplet, ConfigView), and no qmldir is installed.
// registerPlasmaShellStubs() registers the same type names the same way, version 2.0.
//
// They copy the API of libplasma 6.3 (the floor) that the package uses, so the package files
// compile and run under the tests as they do against the real modules outside plasmashell:
//  * Plasmoid: uncreatable, attached type PlasmaStub::Applet. Like PlasmoidAttached outside an
//    applet's context, the attached object is null, so Plasmoid.configuration, .immutable,
//    .formFactor and .internalAction read as undefined.
//  * PlasmoidItem: an Item with the properties of AppletQuickItem and PlasmoidItem (6.3), no
//    badgeText (6.4+, feature-tested by main.qml). Nothing is ever shown.
//  * ConfigModel (default property categories, count) and ConfigCategory.
// They hold values only; nothing reaches a shell, a config file or the session. A package binding
// to a Plasmoid.* or PlasmoidItem property that is missing here fails tst_compile on the floor: add
// the property only after checking that libplasma 6.3 has it.

#pragma once

#include <QAbstractListModel>
#include <QAction>
#include <QHash>
#include <QKeySequence>
#include <QList>
#include <QObject>
#include <QQmlComponent>
#include <QQmlListProperty>
#include <QQuickItem>
#include <QRect>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <qqml.h>

namespace PlasmaStub
{

/// The Plasma::Applet properties, invokables and signals that Plasmoid.* offers the package.
class Applet : public QObject
{
    Q_OBJECT
    Q_PROPERTY(uint id READ id CONSTANT FINAL)
    Q_PROPERTY(QString title MEMBER m_title NOTIFY titleChanged FINAL)
    Q_PROPERTY(QString icon MEMBER m_icon NOTIFY iconChanged FINAL)
    Q_PROPERTY(int formFactor READ formFactor NOTIFY formFactorChanged)
    Q_PROPERTY(int location READ location NOTIFY locationChanged)
    Q_PROPERTY(int status MEMBER m_status NOTIFY statusChanged)
    Q_PROPERTY(bool immutable READ immutable NOTIFY immutabilityChanged)
    Q_PROPERTY(bool busy MEMBER m_busy NOTIFY busyChanged FINAL)
    Q_PROPERTY(bool userConfiguring READ userConfiguring NOTIFY userConfiguringChanged)
    Q_PROPERTY(int backgroundHints MEMBER m_backgroundHints NOTIFY backgroundHintsChanged FINAL)
    Q_PROPERTY(int userBackgroundHints MEMBER m_userBackgroundHints NOTIFY userBackgroundHintsChanged FINAL)
    Q_PROPERTY(QObject *configuration READ configuration CONSTANT FINAL)
    Q_PROPERTY(QKeySequence globalShortcut MEMBER m_globalShortcut NOTIFY globalShortcutChanged)
    Q_PROPERTY(bool configurationRequired MEMBER m_configurationRequired NOTIFY configurationRequiredChanged)
    Q_PROPERTY(QQmlListProperty<QAction> contextualActions READ contextualActions NOTIFY contextualActionsChanged)
    Q_PROPERTY(QString pluginName READ pluginName CONSTANT FINAL)

public:
    using QObject::QObject;

    uint id() const
    {
        return 0;
    }
    int formFactor() const
    {
        return 0; // Plasma::Types::Planar
    }
    int location() const
    {
        return 0; // Plasma::Types::Floating
    }
    bool immutable() const
    {
        return false;
    }
    bool userConfiguring() const
    {
        return false;
    }
    QObject *configuration() const
    {
        return nullptr;
    }
    QString pluginName() const
    {
        return {};
    }
    QQmlListProperty<QAction> contextualActions()
    {
        return QQmlListProperty<QAction>(this, &m_actions);
    }

    Q_INVOKABLE QAction *internalAction(const QString &name) const;
    Q_INVOKABLE void setInternalAction(const QString &name, QAction *action);
    Q_INVOKABLE void removeInternalAction(const QString &name);

Q_SIGNALS:
    void activated();
    void titleChanged();
    void iconChanged();
    void formFactorChanged();
    void locationChanged();
    void statusChanged();
    void immutabilityChanged();
    void busyChanged();
    void userConfiguringChanged();
    void backgroundHintsChanged();
    void userBackgroundHintsChanged();
    void globalShortcutChanged();
    void configurationRequiredChanged();
    void contextualActionsChanged();

private:
    QString m_title;
    QString m_icon;
    int m_status = 0;
    bool m_busy = false;
    int m_backgroundHints = 0;
    int m_userBackgroundHints = 0;
    QKeySequence m_globalShortcut;
    bool m_configurationRequired = false;
    QList<QAction *> m_actions;
    QHash<QString, QAction *> m_internalActions;
};

/// The type behind the name "Plasmoid": its attached object is the applet of the calling context,
/// which a test never has (PlasmaQuick::PlasmoidAttached outside plasmashell).
class PlasmoidAttached : public QObject
{
    Q_OBJECT
public:
    enum ActionPriority {
        LowPriorityAction = QAction::LowPriority,
        NormalPriorityAction = QAction::NormalPriority,
        HighPriorityAction = QAction::HighPriority,
    };
    Q_ENUM(ActionPriority)

    using QObject::QObject;

    static Applet *qmlAttachedProperties(QObject *object)
    {
        Q_UNUSED(object)
        return nullptr;
    }
};

/// PlasmaQuick::PlasmoidItem (with AppletQuickItem's properties) as of libplasma 6.3.
class PlasmoidItem : public QQuickItem
{
    Q_OBJECT
    Q_PROPERTY(int switchWidth MEMBER m_switchWidth NOTIFY switchWidthChanged)
    Q_PROPERTY(int switchHeight MEMBER m_switchHeight NOTIFY switchHeightChanged)
    Q_PROPERTY(QQmlComponent *compactRepresentation MEMBER m_compactRepresentation NOTIFY compactRepresentationChanged)
    Q_PROPERTY(QQuickItem *compactRepresentationItem READ compactRepresentationItem NOTIFY compactRepresentationItemChanged)
    Q_PROPERTY(QQmlComponent *fullRepresentation MEMBER m_fullRepresentation NOTIFY fullRepresentationChanged)
    Q_PROPERTY(QQuickItem *fullRepresentationItem READ fullRepresentationItem NOTIFY fullRepresentationItemChanged)
    Q_PROPERTY(bool preloadFullRepresentation MEMBER m_preloadFullRepresentation NOTIFY preloadFullRepresentationChanged)
    Q_PROPERTY(QQmlComponent *preferredRepresentation MEMBER m_preferredRepresentation NOTIFY preferredRepresentationChanged)
    Q_PROPERTY(bool expanded MEMBER m_expanded NOTIFY expandedChanged)
    Q_PROPERTY(bool activationTogglesExpanded MEMBER m_activationTogglesExpanded NOTIFY activationTogglesExpandedChanged)
    Q_PROPERTY(bool hideOnWindowDeactivate MEMBER m_hideOnWindowDeactivate NOTIFY hideOnWindowDeactivateChanged)
    Q_PROPERTY(bool expandedOnDragHover MEMBER m_expandedOnDragHover NOTIFY expandedOnDragHoverChanged)
    Q_PROPERTY(QObject *plasmoid READ plasmoid CONSTANT)
    Q_PROPERTY(QString toolTipMainText MEMBER m_toolTipMainText NOTIFY toolTipMainTextChanged)
    Q_PROPERTY(QString toolTipSubText MEMBER m_toolTipSubText NOTIFY toolTipSubTextChanged)
    Q_PROPERTY(int toolTipTextFormat MEMBER m_toolTipTextFormat NOTIFY toolTipTextFormatChanged)
    Q_PROPERTY(QQuickItem *toolTipItem MEMBER m_toolTipItem NOTIFY toolTipItemChanged)
    Q_PROPERTY(int screen READ screen NOTIFY screenChanged)
    Q_PROPERTY(QRect screenGeometry READ screenGeometry NOTIFY screenGeometryChanged)
    Q_PROPERTY(QRect availableScreenRect READ screenGeometry NOTIFY availableScreenRectChanged)
    Q_PROPERTY(QVariantList availableScreenRegion READ availableScreenRegion NOTIFY availableScreenRegionChanged)

public:
    using QQuickItem::QQuickItem;

    QQuickItem *compactRepresentationItem() const
    {
        return nullptr;
    }
    QQuickItem *fullRepresentationItem() const
    {
        return nullptr;
    }
    QObject *plasmoid() const
    {
        return nullptr;
    }
    int screen() const
    {
        return -1;
    }
    QRect screenGeometry() const
    {
        return {};
    }
    QVariantList availableScreenRegion() const
    {
        return {};
    }

Q_SIGNALS:
    void switchWidthChanged();
    void switchHeightChanged();
    void compactRepresentationChanged();
    void compactRepresentationItemChanged();
    void fullRepresentationChanged();
    void fullRepresentationItemChanged();
    void preloadFullRepresentationChanged();
    void preferredRepresentationChanged();
    void expandedChanged(bool expanded);
    void activationTogglesExpandedChanged();
    void hideOnWindowDeactivateChanged();
    void expandedOnDragHoverChanged();
    void toolTipMainTextChanged();
    void toolTipSubTextChanged();
    void toolTipTextFormatChanged();
    void toolTipItemChanged();
    void screenChanged();
    void screenGeometryChanged();
    void availableScreenRectChanged();
    void availableScreenRegionChanged();

private:
    int m_switchWidth = -1;
    int m_switchHeight = -1;
    QQmlComponent *m_compactRepresentation = nullptr;
    QQmlComponent *m_fullRepresentation = nullptr;
    bool m_preloadFullRepresentation = false;
    QQmlComponent *m_preferredRepresentation = nullptr;
    bool m_expanded = false;
    bool m_activationTogglesExpanded = true;
    bool m_hideOnWindowDeactivate = true;
    bool m_expandedOnDragHover = false;
    QString m_toolTipMainText;
    QString m_toolTipSubText;
    int m_toolTipTextFormat = 0;
    QQuickItem *m_toolTipItem = nullptr;
};

/// PlasmaQuick::ConfigCategory.
class ConfigCategory : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString name MEMBER m_name NOTIFY nameChanged)
    Q_PROPERTY(QString icon MEMBER m_icon NOTIFY iconChanged)
    Q_PROPERTY(QString source MEMBER m_source NOTIFY sourceChanged)
    Q_PROPERTY(QString pluginName MEMBER m_pluginName NOTIFY pluginNameChanged)
    Q_PROPERTY(bool includeMargins MEMBER m_includeMargins NOTIFY includeMarginsChanged)
    Q_PROPERTY(bool visible MEMBER m_visible NOTIFY visibleChanged)

public:
    using QObject::QObject;

Q_SIGNALS:
    void nameChanged();
    void iconChanged();
    void sourceChanged();
    void pluginNameChanged();
    void includeMarginsChanged();
    void visibleChanged();

private:
    QString m_name;
    QString m_icon;
    QString m_source;
    QString m_pluginName;
    bool m_includeMargins = true;
    bool m_visible = true;
};

/// PlasmaQuick::ConfigModel: the categories, one row each.
class ConfigModel : public QAbstractListModel
{
    Q_OBJECT
    Q_CLASSINFO("DefaultProperty", "categories")
    Q_PROPERTY(QQmlListProperty<PlasmaStub::ConfigCategory> categories READ categories CONSTANT)
    Q_PROPERTY(int count READ count NOTIFY countChanged)

public:
    using QAbstractListModel::QAbstractListModel;

    QQmlListProperty<ConfigCategory> categories();
    int count() const
    {
        return int(m_categories.size());
    }
    int rowCount(const QModelIndex &parent = {}) const override
    {
        return parent.isValid() ? 0 : count();
    }
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    Q_INVOKABLE void appendCategory(PlasmaStub::ConfigCategory *category);
    Q_INVOKABLE QVariant get(int row) const;

Q_SIGNALS:
    void countChanged();

private:
    QList<ConfigCategory *> m_categories;
};

/// Registers the stand-ins of `modules` (org.kde.plasma.plasmoid, org.kde.plasma.configuration).
void registerPlasmaShellStubs(const QStringList &modules);

}

QML_DECLARE_TYPEINFO(PlasmaStub::PlasmoidAttached, QML_HAS_ATTACHED_PROPERTIES)
