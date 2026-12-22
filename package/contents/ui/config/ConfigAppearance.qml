// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigAppearance — layout, sorting, tabs, activation and panel options.
//
// Contract:
//  * Declares exactly the cfg_ keys this page edits (plus their *Default twins) and nothing
//    else. Every control assigns a new value to its cfg_ property.
//  * viewMode and sortMode are also written by the widget's view menu. While the page has no
//    unsaved edit of one of them (cfg_ equals the value it last took from the configuration), an
//    outside change is copied into the page; with an unsaved edit, the page keeps it and Apply wins.
//  * The value spellings are main.xml's: autoTabs "folder" | "kind" | "none" is the only spelling.
//  * `configuration` defaults to Plasmoid.configuration (the page runs in the applet's QML
//    context); the tests pass their own object with a valueChanged(key, value) signal.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils
import org.kde.iconthemes as KIconThemes
import org.kde.plasma.plasmoid

import "../kinds.js" as K

KCMUtils.SimpleKCM {
    id: page

    property string cfg_viewMode
    property string cfg_viewModeDefault
    property string cfg_iconSize
    property string cfg_iconSizeDefault
    property int cfg_labelLines
    property int cfg_labelLinesDefault
    property string cfg_sortMode
    property string cfg_sortModeDefault
    property bool cfg_pinnedFirst
    property bool cfg_pinnedFirstDefault
    property bool cfg_showTabs
    property bool cfg_showTabsDefault
    property string cfg_autoTabs
    property string cfg_autoTabsDefault
    property bool cfg_showAllTab
    property bool cfg_showAllTabDefault
    property bool cfg_showFilterBar
    property bool cfg_showFilterBarDefault
    property bool cfg_showHiddenItems
    property bool cfg_showHiddenItemsDefault
    property bool cfg_showRunningBadge
    property bool cfg_showRunningBadgeDefault
    property string cfg_activation
    property string cfg_activationDefault
    property string cfg_panelIcon
    property string cfg_panelIconDefault
    property bool cfg_panelBadge
    property bool cfg_panelBadgeDefault
    property bool cfg_closePopupOnLaunch
    property bool cfg_closePopupOnLaunchDefault

    /// Plasmoid.configuration, or what a test passes.
    property var configuration: d.attachedConfiguration()

    QtObject {
        id: d

        property string loadedViewMode
        property string loadedSortMode

        function attachedConfiguration() {
            try {
                const c = Plasmoid.configuration;
                return c ? c : null;
            } catch (e) {
                return null;
            }
        }
    }

    Component.onCompleted: {
        d.loadedViewMode = cfg_viewMode;
        d.loadedSortMode = cfg_sortMode;
    }

    // Follow the widget's view menu while there is no unsaved edit.
    Connections {
        target: page.configuration
        ignoreUnknownSignals: true
        function onValueChanged(key, value) {
            if (key === "viewMode") {
                if (page.cfg_viewMode === d.loadedViewMode) {
                    page.cfg_viewMode = value;
                }
                d.loadedViewMode = value;
            } else if (key === "sortMode") {
                if (page.cfg_sortMode === d.loadedSortMode) {
                    page.cfg_sortMode = value;
                }
                d.loadedSortMode = value;
            }
        }
    }

    Kirigami.FormLayout {
        QQC2.RadioButton {
            objectName: "viewGrid"
            Kirigami.FormData.label: i18nd(K.domain, "Layout:")
            text: i18ndc(K.domain, "@option:radio layout", "Icons")
            checked: page.cfg_viewMode === "grid"
            onToggled: if (checked) page.cfg_viewMode = "grid"
        }
        QQC2.RadioButton {
            objectName: "viewList"
            text: i18ndc(K.domain, "@option:radio layout", "List")
            checked: page.cfg_viewMode === "list"
            onToggled: if (checked) page.cfg_viewMode = "list"
        }
        QQC2.RadioButton {
            objectName: "viewTiles"
            text: i18ndc(K.domain, "@option:radio layout", "Compact tiles")
            checked: page.cfg_viewMode === "tiles"
            onToggled: if (checked) page.cfg_viewMode = "tiles"
        }

        QQC2.ComboBox {
            id: iconSizeCombo
            objectName: "iconSize"
            Kirigami.FormData.label: i18nd(K.domain, "Icon size:")
            textRole: "text"
            valueRole: "value"
            model: [
                { value: "small", text: i18ndc(K.domain, "@item:inlistbox icon size", "Small") },
                { value: "medium", text: i18ndc(K.domain, "@item:inlistbox icon size", "Medium") },
                { value: "large", text: i18ndc(K.domain, "@item:inlistbox icon size", "Large") },
                { value: "huge", text: i18ndc(K.domain, "@item:inlistbox icon size", "Huge") }
            ]
            currentIndex: K.indexIn(model, page.cfg_iconSize)
            onActivated: index => page.cfg_iconSize = model[index].value
        }

        QQC2.SpinBox {
            objectName: "labelLines"
            Kirigami.FormData.label: i18nd(K.domain, "Lines of the name:")
            enabled: page.cfg_viewMode === "grid"
            from: 1
            to: 3
            value: page.cfg_labelLines
            onValueModified: page.cfg_labelLines = value
        }

        Item {
            Kirigami.FormData.isSection: true
        }

        QQC2.ComboBox {
            objectName: "sortMode"
            Kirigami.FormData.label: i18nd(K.domain, "Sort by:")
            textRole: "text"
            valueRole: "value"
            model: [
                { value: "manual", text: i18ndc(K.domain, "@item:inlistbox sort", "Manual order") },
                { value: "name", text: i18ndc(K.domain, "@item:inlistbox sort", "Name") },
                { value: "mostUsed", text: i18ndc(K.domain, "@item:inlistbox sort", "Most used") },
                { value: "recent", text: i18ndc(K.domain, "@item:inlistbox sort", "Recently used") },
                { value: "kind", text: i18ndc(K.domain, "@item:inlistbox sort", "Kind") }
            ]
            currentIndex: K.indexIn(model, page.cfg_sortMode)
            onActivated: index => page.cfg_sortMode = model[index].value
        }

        QQC2.CheckBox {
            objectName: "pinnedFirst"
            text: i18nd(K.domain, "Pinned items first")
            checked: page.cfg_pinnedFirst
            onToggled: page.cfg_pinnedFirst = checked
        }

        Item {
            Kirigami.FormData.isSection: true
        }

        QQC2.CheckBox {
            objectName: "showTabs"
            Kirigami.FormData.label: i18nd(K.domain, "Tabs:")
            text: i18nd(K.domain, "Show tabs")
            checked: page.cfg_showTabs
            onToggled: page.cfg_showTabs = checked
        }
        QQC2.CheckBox {
            objectName: "showAllTab"
            text: i18nd(K.domain, "Show the “All” tab")
            enabled: page.cfg_showTabs
            checked: page.cfg_showAllTab
            onToggled: page.cfg_showAllTab = checked
        }
        QQC2.ComboBox {
            objectName: "autoTabs"
            Kirigami.FormData.label: i18nd(K.domain, "Automatic tabs:")
            enabled: page.cfg_showTabs
            textRole: "text"
            valueRole: "value"
            model: [
                { value: "folder", text: i18ndc(K.domain, "@item:inlistbox automatic tabs", "One per folder") },
                { value: "kind", text: i18ndc(K.domain, "@item:inlistbox automatic tabs", "One per file kind") },
                { value: "none", text: i18ndc(K.domain, "@item:inlistbox automatic tabs", "None") }
            ]
            currentIndex: K.indexIn(model, page.cfg_autoTabs)
            onActivated: index => page.cfg_autoTabs = model[index].value
        }

        Item {
            Kirigami.FormData.isSection: true
        }

        QQC2.CheckBox {
            objectName: "showFilterBar"
            Kirigami.FormData.label: i18nd(K.domain, "Show:")
            text: i18nd(K.domain, "Show the search bar")
            checked: page.cfg_showFilterBar
            onToggled: page.cfg_showFilterBar = checked
        }
        QQC2.CheckBox {
            objectName: "showHiddenItems"
            text: i18nd(K.domain, "Show hidden items")
            checked: page.cfg_showHiddenItems
            onToggled: page.cfg_showHiddenItems = checked
        }
        QQC2.CheckBox {
            objectName: "showRunningBadge"
            text: i18nd(K.domain, "Show running badges")
            checked: page.cfg_showRunningBadge
            onToggled: page.cfg_showRunningBadge = checked
        }

        QQC2.ComboBox {
            objectName: "activation"
            Kirigami.FormData.label: i18nd(K.domain, "Launch with:")
            textRole: "text"
            valueRole: "value"
            model: [
                { value: "system", text: Qt.styleHints.singleClickActivation
                                         ? i18nd(K.domain, "Like the rest of Plasma (%1)", i18ndc(K.domain, "@item:inlistbox click", "a single click"))
                                         : i18nd(K.domain, "Like the rest of Plasma (%1)", i18ndc(K.domain, "@item:inlistbox click", "a double click")) },
                { value: "single", text: i18ndc(K.domain, "@item:inlistbox", "A single click") },
                { value: "double", text: i18ndc(K.domain, "@item:inlistbox", "A double click") }
            ]
            currentIndex: K.indexIn(model, page.cfg_activation)
            onActivated: index => page.cfg_activation = model[index].value
        }

        Item {
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18nd(K.domain, "In a panel")
        }

        RowLayout {
            Kirigami.FormData.label: i18nd(K.domain, "Panel icon:")
            QQC2.Button {
                objectName: "panelIconButton"
                icon.name: page.cfg_panelIcon !== "" ? page.cfg_panelIcon : "io.github.cir0cuit.superlaunchbox"
                text: i18ndc(K.domain, "@action:button", "Choose…")
                onClicked: iconDialog.open()
            }
            QQC2.Button {
                objectName: "panelIconDefault"
                text: i18ndc(K.domain, "@action:button", "Default")
                enabled: page.cfg_panelIcon !== ""
                onClicked: page.cfg_panelIcon = ""
            }
        }

        QQC2.CheckBox {
            objectName: "panelBadge"
            text: i18nd(K.domain, "Running count on the panel icon")
            checked: page.cfg_panelBadge
            onToggled: page.cfg_panelBadge = checked
        }
        QQC2.Label {
            text: i18nd(K.domain, "Needs Plasma 6.4 or later.")
            font: Kirigami.Theme.smallFont
            color: Kirigami.Theme.disabledTextColor
        }
        QQC2.CheckBox {
            objectName: "closePopupOnLaunch"
            text: i18nd(K.domain, "Close the popup after launching")
            checked: page.cfg_closePopupOnLaunch
            onToggled: page.cfg_closePopupOnLaunch = checked
        }
    }

    KIconThemes.IconDialog {
        id: iconDialog
        onIconNameChanged: iconName => {
            if (iconName) {
                page.cfg_panelIcon = iconName;
            }
        }
    }
}
