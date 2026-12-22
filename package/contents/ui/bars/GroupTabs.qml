// SPDX-License-Identifier: GPL-2.0-or-later
//
// GroupTabs — the tab bar of the widget's tabs.
//
//  * Tabs are model.tabs (All, custom groups, then folder / chains / kind tabs), without All when
//    cfg.showAllTab is off. Kind tabs are labelled from kinds.js. While a filter text is set each
//    tab shows its match count, tabs without matches are dimmed (not hidden). Folder tabs with a
//    problem show a warning icon and the problem as tooltip.
//  * The checked tab is instance.currentTab; clicking a tab sets it (the instance keeps it in
//    ui.json). When the current tab is not shown (All hidden), the first shown tab is selected, but
//    not before the folders are scanned: folder and kind tabs do not exist until then.
//  * Right click on a tab opens its menu (custom group: rename / icon, move left / right, remove;
//    folder: rescan, open folder, the problem; every tab: New Group…). Nothing changes the
//    configuration while the widget is immutable. The "+" button after the tabs adds a group.
//  * Internal item drags may be dropped on a custom group tab (items.moveToGroup); hovering a tab
//    for 700 ms during such a drag switches to it. Every tab takes the drag, so that it is told when
//    the drag leaves; the other tabs refuse the drop.
//  * `trailing`: an item (the filter bar's chips) shown at the right end of the row.

import QtQuick
import QtQuick.Layouts
import org.kde.draganddrop as DragDrop
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasmoid

import "../layout.js" as L
import "../kinds.js" as K

RowLayout {
    id: groupTabs

    objectName: "groupTabs"

    required property var instance
    required property var flow
    property var cfg: Plasmoid.configuration ?? ({})
    property bool immutable: Plasmoid.immutable === true
    /// An item shown at the right end of the row (reparented here).
    property Item trailing: null

    readonly property var visibleTabs: shownTabs()
    readonly property int currentTabIndex: visibleTabs.findIndex(t => t.id === instance.currentTab)
    readonly property alias tabBar: tabBar
    readonly property alias trailingSlot: trailingSlot

    spacing: Kirigami.Units.smallSpacing

    onTrailingChanged: {
        if (trailing) {
            trailing.parent = trailingSlot;
        }
    }

    // When the current tab is not shown, select the first shown tab.
    onVisibleTabsChanged: Qt.callLater(ensureCurrent)
    Component.onCompleted: Qt.callLater(ensureCurrent)
    Connections {
        target: groupTabs.instance
        function onReadyChanged() {
            Qt.callLater(groupTabs.ensureCurrent);
        }
        function onScanningChanged() {
            Qt.callLater(groupTabs.ensureCurrent);
        }
    }
    Connections {
        target: groupTabs.instance.model
        function onAvailableChanged() {
            Qt.callLater(groupTabs.ensureCurrent);
        }
    }

    function shownTabs() {
        return L.toArray(instance.model.tabs).filter(t => t && (t.id !== "all" || cfg.showAllTab !== false));
    }

    function ensureCurrent() {
        // Until the scan ends a tab may only not be listed yet; leaving it would overwrite ui.json.
        if (!instance.ready || !instance.model.available || instance.scanning) {
            return;
        }
        const tabs = shownTabs(); // visibleTabs waits for the model's change signal, which comes later
        if (tabs.length > 0 && !tabs.some(t => t.id === instance.currentTab)) {
            instance.currentTab = tabs[0].id;
        }
    }

    function folderProblem(tab) {
        if (tab.type !== "folder") {
            return null;
        }
        const folderId = String(tab.id).replace(/^folder:/, "");
        return L.toArray(instance.folderProblems).find(p => p && p.folderId === folderId) || null;
    }

    function tabText(tab) {
        const name = tab.type === "kind" || (tab.name === "" && tab.kindId)
                     ? i18nd(K.domain, K.kindLabel(tab.kindId || String(tab.id).replace(/^kind:/, "")))
                     : String(tab.name);
        if (instance.items.filterText !== "") {
            const counts = instance.items.matchCounts || {};
            return i18ndc(K.domain, "@title:tab name (number of matches)", "%1 (%2)", name, Number(counts[tab.id]) || 0);
        }
        return name;
    }

    function tabIcon(tab) {
        if (folderProblem(tab)) {
            return "dialog-warning";
        }
        if (tab.icon) {
            return tab.icon;
        }
        return tab.type === "kind" ? K.kindIcon(tab.kindId || String(tab.id).replace(/^kind:/, "")) : "";
    }

    function select(tabId) {
        instance.currentTab = tabId;
    }

    // ---- tab menu ----

    function tabMenuEntries(tab) {
        const out = [];
        if (immutable) {
            return out;                 // no tab menu at all when immutable
        }
        if (tab.type === "group") {
            const groups = L.toArray(instance.store.groups);
            const index = groups.findIndex(g => "group:" + g.id === tab.id);
            out.push({ id: "rename", text: i18ndc(K.domain, "@action:inmenu", "Rename…"), icon: "edit-rename" });
            out.push({ id: "changeIcon", text: i18ndc(K.domain, "@action:inmenu", "Change Icon…"), icon: "preferences-desktop-icons" });
            out.push({ id: "moveLeft", text: i18ndc(K.domain, "@action:inmenu", "Move Left"), icon: "go-previous", enabled: index > 0 });
            out.push({ id: "moveRight", text: i18ndc(K.domain, "@action:inmenu", "Move Right"), icon: "go-next", enabled: index >= 0 && index < groups.length - 1 });
            out.push({ id: "removeGroup", text: i18ndc(K.domain, "@action:inmenu", "Remove Group…"), icon: "edit-delete" });
            out.push({ separator: true });
        } else if (tab.type === "folder") {
            out.push({ id: "rescan", text: i18ndc(K.domain, "@action:inmenu", "Rescan"), icon: "view-refresh" });
            out.push({ id: "openFolder", text: i18ndc(K.domain, "@action:inmenu", "Open Folder"), icon: "document-open-folder" });
            const problem = folderProblem(tab);
            if (problem) {
                out.push({ id: "problem", text: String(problem.message || ""), plain: true, icon: "dialog-warning", enabled: false });
            }
            out.push({ separator: true });
        }
        out.push({ id: "newGroup", text: i18ndc(K.domain, "@action:inmenu", "New Group…"), icon: "tag-new" });
        return out;
    }

    function triggerTabEntry(tab, id) {
        const store = instance.store;
        const groupId = String(tab.id).replace(/^group:/, "");
        const folderId = String(tab.id).replace(/^folder:/, "");
        const groups = L.toArray(store.groups);
        const index = groups.findIndex(g => g.id === groupId);
        switch (id) {
        case "rename":
            flow.editGroup(groupId, false);
            break;
        case "changeIcon":
            flow.editGroup(groupId, true);
            break;
        case "moveLeft":
            if (index > 0) {
                store.moveGroup(index, index - 1);
            }
            break;
        case "moveRight":
            if (index >= 0 && index < groups.length - 1) {
                store.moveGroup(index, index + 1);
            }
            break;
        case "removeGroup":
            flow.confirm(i18nd(K.domain, "Remove Group"),
                         i18nd(K.domain, "Remove the group “%1”? The items stay; only the group and its order are removed.", String(tab.name)),
                         i18ndc(K.domain, "@action:button", "Remove"),
                         () => store.removeGroup(groupId), true);
            break;
        case "rescan":
            instance.rescan(folderId);
            break;
        case "openFolder": {
            const folder = L.toArray(store.folders).find(f => f && f.id === folderId);
            if (folder && folder.path) {
                instance.openUrl("file://" + encodeURI(String(folder.path)).replace(/#/g, "%23").replace(/\?/g, "%3F"));
            }
            break;
        }
        case "newGroup":
            flow.newGroup([]);
            break;
        }
    }

    function openTabMenu(tab, visualParent, x, y) {
        const entries = tabMenuEntries(tab);
        if (entries.length === 0 || !flow.popupMenus) {
            return;
        }
        flow.populateMenu(tabMenu, entries, id => groupTabs.triggerTabEntry(tab, id));
        tabMenu.visualParent = visualParent;
        tabMenu.open(x, y);
    }

    // ---- drops ----

    /// Keys of an internal drag of this instance, or null.
    function internalKeys(mimeData) {
        const source = mimeData ? mimeData.source : null;
        if (source && source.instance !== undefined && source.instance === instance && source.behaviour) {
            return source.behaviour.dragKeys();
        }
        return null;
    }

    function dropOnTab(tab, keys) {
        if (immutable || !keys || keys.length === 0 || tab.type !== "group") {
            return false;
        }
        instance.items.moveToGroup(keys, tab.id, -1);
        return true;
    }

    PlasmaExtras.Menu {
        id: tabMenu
    }

    PlasmaComponents3.TabBar {
        id: tabBar
        objectName: "tabBar"
        Layout.fillWidth: true

        Binding on currentIndex {
            value: groupTabs.currentTabIndex
        }

        Repeater {
            model: groupTabs.visibleTabs
            delegate: PlasmaComponents3.TabButton {
                id: tabButton
                required property var modelData
                required property int index
                readonly property var problem: groupTabs.folderProblem(modelData)

                /// The width the label needs on one line. The tab bar gives every tab an equal share;
                /// a share narrower than this shows only the icon (name in the tooltip) instead of
                /// breaking the name mid-word.
                readonly property real fullWidth: labelMetrics.advanceWidth + leftPadding + rightPadding
                                                  + (icon.name !== "" ? icon.width + spacing : 0)
                readonly property bool iconOnly: icon.name !== "" && width > 0 && width < fullWidth

                // the width it asks for never depends on `display`, which follows the width it gets
                implicitWidth: fullWidth

                objectName: "tab-" + modelData.id
                text: L.buttonText(groupTabs.tabText(modelData))
                Accessible.name: groupTabs.tabText(modelData)
                icon.name: groupTabs.tabIcon(modelData)
                display: iconOnly ? PlasmaComponents3.AbstractButton.IconOnly : PlasmaComponents3.AbstractButton.TextBesideIcon
                checked: modelData.id === groupTabs.instance.currentTab
                opacity: groupTabs.instance.items.filterText !== "" && (Number((groupTabs.instance.items.matchCounts || {})[modelData.id]) || 0) === 0 ? 0.6 : 1
                onClicked: groupTabs.select(modelData.id)

                PlasmaComponents3.ToolTip.text: problem ? L.plainForAutoText(String(problem.message || ""))
                                                : iconOnly ? L.plainForAutoText(groupTabs.tabText(modelData)) : ""
                PlasmaComponents3.ToolTip.visible: (problem !== null || iconOnly) && hovered

                TextMetrics {
                    id: labelMetrics
                    font: tabButton.font
                    text: groupTabs.tabText(tabButton.modelData)
                }
                PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay

                TapHandler {
                    acceptedButtons: Qt.RightButton
                    onTapped: eventPoint => groupTabs.openTabMenu(tabButton.modelData, tabButton, eventPoint.position.x, eventPoint.position.y)
                }

                Timer {
                    id: springTimer
                    interval: 700
                    onTriggered: groupTabs.select(tabButton.modelData.id)
                }

                DragDrop.DropArea {
                    anchors.fill: parent
                    enabled: !groupTabs.immutable
                    property var keys: null
                    /// IgnoreAction: the tab gets the drag's moves and leave, and the pointer shows
                    /// that nothing can be dropped here.
                    readonly property int dropAction: tabButton.modelData.type === "group" ? Qt.CopyAction : Qt.IgnoreAction
                    onDragEnter: event => {
                        keys = groupTabs.internalKeys(event.mimeData);
                        if (keys === null) {
                            event.ignore();
                            return;
                        }
                        springTimer.restart();
                        event.accept(dropAction);
                    }
                    onDragMove: event => event.accept(dropAction)
                    onDragLeave: event => {
                        springTimer.stop();
                        keys = null;
                    }
                    onDrop: event => {
                        springTimer.stop();
                        if (groupTabs.dropOnTab(tabButton.modelData, keys)) {
                            event.accept(Qt.CopyAction);
                        } else {
                            event.ignore();
                        }
                        keys = null;
                    }
                }
            }
        }
    }

    PlasmaComponents3.ToolButton {
        objectName: "newGroupButton"
        visible: !groupTabs.immutable
        icon.name: "list-add"
        display: PlasmaComponents3.AbstractButton.IconOnly
        text: i18ndc(K.domain, "@action:button", "New Group")
        Accessible.name: text
        PlasmaComponents3.ToolTip.text: text
        PlasmaComponents3.ToolTip.visible: hovered
        PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay
        onClicked: groupTabs.flow.newGroup([])
    }

    RowLayout {
        id: trailingSlot
        objectName: "trailingSlot"
        spacing: 0
        visible: groupTabs.trailing !== null
    }
}
