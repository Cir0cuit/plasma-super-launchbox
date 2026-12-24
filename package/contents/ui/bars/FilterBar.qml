// SPDX-License-Identifier: GPL-2.0-or-later
//
// FilterBar — search field, kind filter, view menu and the status chips.
//
//  * The search field sets items.filterText on every change (matching is in C++, no debounce).
//    Enter launches the first match (without a text it moves into the item view, like Down), Esc
//    clears the text (or passes on when it is empty). startSearch(text) shows the field, focuses it
//    and appends the text (typing on the widget). A field that is switched off stays while the
//    focus is in the bar or its menu is open, and while a search text or a kind filter is active.
//  * The kind filter is session state on items.kindFilter (a new array every time); the view menu
//    writes cfg.viewMode / cfg.sortMode (the only configuration the widget writes itself).
//    Its two exclusive choices are radio items: entries with a `group` get an action in that
//    exclusive PlasmaCore.ActionGroup (exclusiveGroups), which QMenu draws with a radio indicator.
//  * Chips (`chips`): running count (or an icon-only "Recent Runs" button when only finished runs
//    remain), pending interactions (one → reopen it, several → a menu), folder problems (→ the
//    settings). Text is beside the icon unless the bar is narrower than 20 grid units. The chips
//    can move to the tab row when the search field is hidden (LaunchboxView): reclaimChips() takes
//    them back.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasmoid

import "../layout.js" as L
import "../kinds.js" as K

RowLayout {
    id: filterBar

    objectName: "filterBar"

    required property var instance
    required property var flow
    property var cfg: Plasmoid.configuration ?? ({})
    property bool immutable: Plasmoid.immutable === true

    /// The search field is shown.
    readonly property bool searchVisible: cfg.showFilterBar !== false || instance.items.filterText !== "" || d.forced
                                         || L.toArray(instance.items.kindFilter).length > 0
    // The chip conditions are computed here, not read from the chips' `visible`: that is the
    // effective visibility, false while the bar itself is hidden, and LaunchboxView shows the bar
    // because of hasChips.
    readonly property bool showRunningChip: instance.runs.runningCount > 0
    readonly property bool showRecentChip: instance.runs.runningCount === 0 && instance.runs.finishedCount > 0
    readonly property bool showPendingChip: pending.length > 0
    readonly property bool showProblemsChip: problems.length > 0
    readonly property bool hasChips: showRunningChip || showRecentChip || showPendingChip || showProblemsChip
    readonly property alias chips: chipsRow
    readonly property alias searchField: searchField
    readonly property bool compact: width > 0 && width < Kirigami.Units.gridUnit * 20
    readonly property var pending: instance.ready && instance.launcher ? L.toArray(instance.launcher.pending) : []
    readonly property var problems: L.toArray(instance.folderProblems)

    /// Emitted when Down, or Enter without a text, is pressed in the search field.
    signal moveToItems()

    spacing: Kirigami.Units.smallSpacing

    QtObject {
        id: d
        property bool forced: false

        /// The switched-off field goes away when the focus leaves the whole bar. Pressing one of the
        /// bar's buttons only moves the focus inside it, and an open menu takes it from the window.
        function releaseForced() {
            if (!forced || barMenu.status === PlasmaExtras.Menu.Open) {
                return;
            }
            for (let item = filterBar.focusedItem; item; item = item.parent) {
                if (item === filterBar) {
                    return;
                }
            }
            forced = false;
        }
    }

    readonly property Item focusedItem: Window.activeFocusItem
    onFocusedItemChanged: Qt.callLater(d.releaseForced)

    function startSearch(text) {
        d.forced = true;
        searchField.forceActiveFocus();
        // the field follows items.filterText: assigning its text would end that binding
        instance.items.filterText = instance.items.filterText + text;
        searchField.cursorPosition = searchField.text.length;
    }

    function focusSearch() {
        d.forced = true;
        searchField.forceActiveFocus();
        searchField.selectAll();
    }

    function reclaimChips() {
        chipsRow.parent = chipSlot;
    }

    // ---- kind filter ----

    function kindEntries() {
        const active = L.toArray(instance.items.kindFilter).map(k => String(k));
        const out = [{ id: "kind:", text: i18ndc(K.domain, "@action:inmenu", "All Kinds"), checkable: true, checked: active.length === 0 }];
        out.push({ separator: true });
        for (const id of K.kindToggles) {
            out.push({ id: "kind:" + id, text: i18nd(K.domain, K.kindLabel(id)), icon: K.kindIcon(id), checkable: true,
                       checked: active.indexOf(id) >= 0 });
        }
        return out;
    }

    function toggleKind(id) {
        if (id === "") {
            instance.items.kindFilter = [];
            return;
        }
        const active = L.toArray(instance.items.kindFilter).map(k => String(k));
        const index = active.indexOf(id);
        instance.items.kindFilter = index >= 0 ? active.filter(k => k !== id) : active.concat([id]);
    }

    function kindTooltip() {
        const active = L.toArray(instance.items.kindFilter).map(k => i18nd(K.domain, K.kindLabel(String(k))));
        return active.length > 0 ? i18nd(K.domain, "Showing: %1", active.join(i18ndc(K.domain, "@info list separator", ", ")))
                                 : i18nd(K.domain, "Filter by Kind");
    }

    // ---- view menu ----

    function viewEntries() {
        const out = [];
        if (!immutable) {
            const viewMode = cfg.viewMode === "list" || cfg.viewMode === "tiles" ? cfg.viewMode : "grid";
            const sortMode = cfg.sortMode || "manual";
            out.push({ id: "viewMode:grid", text: i18ndc(K.domain, "@action:inmenu", "Icons"), icon: "view-list-icons", checkable: true, group: "viewMode", checked: viewMode === "grid" });
            out.push({ id: "viewMode:list", text: i18ndc(K.domain, "@action:inmenu", "List"), icon: "view-list-details", checkable: true, group: "viewMode", checked: viewMode === "list" });
            out.push({ id: "viewMode:tiles", text: i18ndc(K.domain, "@action:inmenu", "Compact Tiles"), icon: "view-list-text", checkable: true, group: "viewMode", checked: viewMode === "tiles" });
            out.push({ section: true, text: i18ndc(K.domain, "@action:inmenu", "Sort By") });
            out.push({ id: "sortMode:manual", text: i18ndc(K.domain, "@action:inmenu", "Manual Order"), checkable: true, group: "sortMode", checked: sortMode === "manual" });
            out.push({ id: "sortMode:name", text: i18ndc(K.domain, "@action:inmenu", "Name"), checkable: true, group: "sortMode", checked: sortMode === "name" });
            out.push({ id: "sortMode:mostUsed", text: i18ndc(K.domain, "@action:inmenu", "Most Used"), checkable: true, group: "sortMode", checked: sortMode === "mostUsed" });
            out.push({ id: "sortMode:recent", text: i18ndc(K.domain, "@action:inmenu", "Recently Used"), checkable: true, group: "sortMode", checked: sortMode === "recent" });
            out.push({ id: "sortMode:kind", text: i18ndc(K.domain, "@action:inmenu", "Kind"), checkable: true, group: "sortMode", checked: sortMode === "kind" });
            out.push({ separator: true });
        }
        out.push({ id: "selectAll", text: i18ndc(K.domain, "@action:inmenu", "Select All"), icon: "edit-select-all" });
        if (!immutable) {
            out.push({ id: "configure", text: i18ndc(K.domain, "@action:inmenu", "Configure…"), icon: "configure" });
        }
        return out;
    }

    function triggerView(id) {
        if (id.startsWith("viewMode:")) {
            flow.writeConfig("viewMode", id.slice(9));
        } else if (id.startsWith("sortMode:")) {
            flow.writeConfig("sortMode", id.slice(9));
        } else if (id === "selectAll") {
            instance.items.selectAll();
        } else if (id === "configure") {
            flow.configure();
        }
    }

    // ---- pending chip ----

    function pendingEntries() {
        return pending.map(p => ({
            id: String(p.requestId),
            text: i18ndc(K.domain, "@action:inmenu name of the item — kind of question", "%1 — %2", String(p.name || p.key),
                         i18nd(K.domain, K.interactionLabel(String(p.type)))),
            plain: false
        }));
    }

    function pendingClicked(visualParent) {
        if (pending.length === 1) {
            instance.launcher.reopen(String(pending[0].requestId));
        } else if (pending.length > 1) {
            showMenu(pendingEntries(), id => instance.launcher.reopen(id), visualParent);
        }
    }

    function showMenu(entries, trigger, visualParent) {
        if (!flow.popupMenus) {
            return;
        }
        flow.populateMenu(barMenu, entries, trigger);
        exclusiveGroups(barMenu, entries);
        barMenu.visualParent = visualParent;
        barMenu.openRelative();
    }

    /// Puts the items of entries with a `group` (matched by text among the checkable items) into
    /// that exclusive action group, so QMenu draws them as radio items. LaunchFlow builds plain
    /// QActions, so each such item gets a PlasmaCore.Action in the group and is put back in place.
    function exclusiveGroups(menu, entries) {
        const groups = { viewMode: viewModeGroup, sortMode: sortModeGroup };
        const grouped = entries.filter(e => e.group && groups[e.group]);
        const items = [];
        for (let i = 0; i < menu.content.length; ++i) {
            items.push(menu.content[i]);
        }
        for (let i = 0; i < items.length; ++i) {
            const item = items[i];
            const entry = item.checkable ? grouped.find(e => String(e.text).replace(/&/g, "&&") === item.text) : undefined;
            if (!entry) {
                continue;
            }
            const text = item.text;
            const icon = item.icon;
            const checked = item.checked;
            const enabled = item.enabled;
            menu.removeMenuItem(item);
            item.action = radioActionComponent.createObject(item, { checkable: true, actionGroup: groups[entry.group] });
            item.text = text;
            item.icon = icon;
            item.enabled = enabled;
            item.checked = checked;
            menu.addMenuItem(item, i + 1 < items.length ? items[i + 1] : null);
        }
    }

    PlasmaExtras.Menu {
        id: barMenu
    }
    PlasmaCore.ActionGroup {
        id: viewModeGroup
    }
    PlasmaCore.ActionGroup {
        id: sortModeGroup
    }
    Component {
        id: radioActionComponent
        PlasmaCore.Action {}
    }

    PlasmaExtras.SearchField {
        id: searchField
        objectName: "searchField"
        // LaunchboxView handles Ctrl+F, also while this field is hidden. Up to Plasma 6.3 the field's own
        // shortcut takes the key even then, and nothing happens.
        focusSequence: ""
        visible: filterBar.searchVisible
        placeholderText: i18ndc(K.domain, "@info:placeholder", "Search…")
        text: filterBar.instance.items.filterText
        Layout.fillWidth: true
        onTextChanged: {
            if (filterBar.instance.items.filterText !== text) {
                filterBar.instance.items.filterText = text;
            }
        }
        Keys.onReturnPressed: event => filterBar.activateFirst(event)
        Keys.onEnterPressed: event => filterBar.activateFirst(event)
        Keys.onDownPressed: event => {
            event.accepted = true;
            filterBar.moveToItems();
        }
        Keys.onEscapePressed: event => {
            if (text !== "") {
                event.accepted = true;
                filterBar.instance.items.filterText = "";
            } else {
                event.accepted = false;
            }
        }
        onActiveFocusChanged: {
            if (activeFocus && visible) {
                d.forced = true;    // clearing the text must not hide the field under the cursor
            }
        }
    }

    function activateFirst(event) {
        event.accepted = true;
        if (instance.items.filterText.trim() === "") {
            moveToItems();          // nothing was searched: no item is marked as the one to start
            return;
        }
        const first = instance.items.firstKey();
        if (first !== "") {
            const area = flow.view ? flow.view.itemArea : null;
            flow.activate(first, area ? area.delegateFor(first) : null, undefined);
        }
    }

    Item {
        visible: !filterBar.searchVisible
        Layout.fillWidth: true
    }

    PlasmaComponents3.ToolButton {
        id: kindButton
        objectName: "kindFilterButton"
        visible: filterBar.searchVisible
        icon.name: "view-filter"
        checkable: true
        checked: L.toArray(filterBar.instance.items.kindFilter).length > 0
        display: PlasmaComponents3.AbstractButton.IconOnly
        text: filterBar.kindTooltip()
        Accessible.name: i18ndc(K.domain, "@action:button", "Filter by Kind")
        PlasmaComponents3.ToolTip.text: text
        PlasmaComponents3.ToolTip.visible: hovered
        PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay
        onClicked: {
            checked = Qt.binding(() => L.toArray(filterBar.instance.items.kindFilter).length > 0);
            filterBar.showMenu(filterBar.kindEntries(), id => filterBar.toggleKind(id.slice(5)), kindButton);
        }
    }

    PlasmaComponents3.ToolButton {
        id: viewButton
        objectName: "viewMenuButton"
        visible: filterBar.searchVisible
        icon.name: "view-list-icons"
        display: PlasmaComponents3.AbstractButton.IconOnly
        text: i18ndc(K.domain, "@action:button", "View Options")
        Accessible.name: text
        PlasmaComponents3.ToolTip.text: text
        PlasmaComponents3.ToolTip.visible: hovered
        PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay
        onClicked: filterBar.showMenu(filterBar.viewEntries(), id => filterBar.triggerView(id), viewButton)
    }

    Item {
        id: chipSlot
        objectName: "chipSlot"
        implicitWidth: chipsRow.parent === chipSlot ? chipsRow.implicitWidth : 0
        implicitHeight: chipsRow.parent === chipSlot ? chipsRow.implicitHeight : 0

        RowLayout {
            id: chipsRow
            objectName: "chips"
            spacing: 0

            PlasmaComponents3.ToolButton {
                id: runningChip
                objectName: "runningChip"
                visible: filterBar.showRunningChip
                flat: true
                icon.name: "media-playback-start"
                text: i18ndp(K.domain, "%1 running", "%1 running", filterBar.instance.runs.runningCount)
                display: filterBar.compact ? PlasmaComponents3.AbstractButton.IconOnly : PlasmaComponents3.AbstractButton.TextBesideIcon
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered && filterBar.compact
                onClicked: filterBar.flow.showRuns()
            }
            PlasmaComponents3.ToolButton {
                id: recentChip
                objectName: "recentChip"
                visible: filterBar.showRecentChip
                flat: true
                icon.name: "view-history"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Recent Runs")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                onClicked: filterBar.flow.showRuns()
            }
            PlasmaComponents3.ToolButton {
                id: pendingChip
                objectName: "pendingChip"
                visible: filterBar.showPendingChip
                flat: true
                icon.name: "dialog-question"
                text: i18ndp(K.domain, "%1 waiting", "%1 waiting", filterBar.pending.length)
                display: filterBar.compact ? PlasmaComponents3.AbstractButton.IconOnly : PlasmaComponents3.AbstractButton.TextBesideIcon
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered && filterBar.compact
                onClicked: filterBar.pendingClicked(pendingChip)
            }
            PlasmaComponents3.ToolButton {
                id: problemsChip
                objectName: "problemsChip"
                visible: filterBar.showProblemsChip
                flat: true
                icon.name: "dialog-warning"
                text: String(filterBar.problems.length)
                display: PlasmaComponents3.AbstractButton.TextBesideIcon
                Accessible.name: i18ndp(K.domain, "%1 folder problem", "%1 folder problems", filterBar.problems.length)
                PlasmaComponents3.ToolTip.text: L.plainForAutoText(filterBar.problems.map(p => i18ndc(K.domain, "folder label: problem", "%1: %2", String(p.label || ""), String(p.message || ""))).join("\n"))
                PlasmaComponents3.ToolTip.visible: hovered
                onClicked: filterBar.flow.configure()
            }
        }
    }
}
