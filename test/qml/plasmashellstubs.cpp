// SPDX-License-Identifier: GPL-2.0-or-later
//
// Stand-ins for the Plasma shell modules (plasmashellstubs.h).

#include "plasmashellstubs.h"

namespace PlasmaStub
{

QAction *Applet::internalAction(const QString &name) const
{
    return m_internalActions.value(name);
}

void Applet::setInternalAction(const QString &name, QAction *action)
{
    m_internalActions.insert(name, action);
}

void Applet::removeInternalAction(const QString &name)
{
    m_internalActions.remove(name);
}

namespace
{
enum Roles {
    NameRole = Qt::UserRole + 1,
    IconRole,
    SourceRole,
    PluginNameRole,
    IncludeMarginsRole,
    VisibleRole,
};

void appendCategory(QQmlListProperty<ConfigCategory> *list, ConfigCategory *category)
{
    static_cast<ConfigModel *>(list->object)->appendCategory(category);
}

qsizetype categoryCount(QQmlListProperty<ConfigCategory> *list)
{
    return static_cast<ConfigModel *>(list->object)->count();
}

ConfigCategory *categoryAt(QQmlListProperty<ConfigCategory> *list, qsizetype index)
{
    const QVariant row = static_cast<ConfigModel *>(list->object)->get(int(index));
    return qobject_cast<ConfigCategory *>(row.value<QObject *>());
}
}

QQmlListProperty<ConfigCategory> ConfigModel::categories()
{
    return QQmlListProperty<ConfigCategory>(this, nullptr, &PlasmaStub::appendCategory, &categoryCount, &categoryAt, nullptr);
}

QVariant ConfigModel::data(const QModelIndex &index, int role) const
{
    if (!checkIndex(index, CheckIndexOption::IndexIsValid | CheckIndexOption::ParentIsInvalid)) {
        return {};
    }
    const ConfigCategory *category = m_categories.at(index.row());
    switch (role) {
    case NameRole:
        return category->property("name");
    case IconRole:
        return category->property("icon");
    case SourceRole:
        return category->property("source");
    case PluginNameRole:
        return category->property("pluginName");
    case IncludeMarginsRole:
        return category->property("includeMargins");
    case VisibleRole:
        return category->property("visible");
    default:
        return {};
    }
}

QHash<int, QByteArray> ConfigModel::roleNames() const
{
    return {
        {NameRole, "name"},
        {IconRole, "icon"},
        {SourceRole, "source"},
        {PluginNameRole, "pluginName"},
        {IncludeMarginsRole, "includeMargins"},
        {VisibleRole, "visible"},
    };
}

void ConfigModel::appendCategory(ConfigCategory *category)
{
    if (!category) {
        return;
    }
    beginInsertRows({}, count(), count());
    m_categories.append(category);
    endInsertRows();
    Q_EMIT countChanged();
}

QVariant ConfigModel::get(int row) const
{
    if (row < 0 || row >= count()) {
        return {};
    }
    return QVariant::fromValue<QObject *>(m_categories.at(row));
}

void registerPlasmaShellStubs(const QStringList &modules)
{
    // The URIs, versions and names libplasma 6.3 registers (AppletQuickItem::itemForApplet, ConfigView).
    if (modules.contains(QLatin1String("org.kde.plasma.plasmoid"))) {
        const char *uri = "org.kde.plasma.plasmoid";
        qmlRegisterExtendedUncreatableType<Applet, PlasmoidAttached>(uri, 2, 0, "Plasmoid", QStringLiteral("Plasmoid is an attached property"));
        qmlRegisterType<PlasmoidItem>(uri, 2, 0, "PlasmoidItem");
    }
    if (modules.contains(QLatin1String("org.kde.plasma.configuration"))) {
        const char *uri = "org.kde.plasma.configuration";
        qmlRegisterType<ConfigModel>(uri, 2, 0, "ConfigModel");
        qmlRegisterType<ConfigCategory>(uri, 2, 0, "ConfigCategory");
    }
}

}
