// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemArea — the item area of the full representation.
//
//  * Chooses the view: grid or compact tiles (ItemGridView) or list (ItemListView) from
//    cfg.viewMode (unknown → grid). The view is the only element of the widget that scrolls; its
//    cells are computed to fill the width (no horizontal scrolling).
//  * Shows one placeholder instead of the view when there is nothing to show (the first that
//    applies wins): a busy indicator while the instance is not ready, no folders, scanning, nothing
//    found, no matches for the filter text, no items of the chosen kinds, an empty custom group,
//    everything hidden.
//  * Handles the view's keys (handleKey), background clicks (clear the selection / area menu),
//    and drops: external URL drops by cfg.dropAction (ask → DropMenu), internal single-key drags
//    reorder live with items.move / commitOrder / cancelOrder when items.canReorder and the widget
//    is not immutable; otherwise a short hint explains why nothing moves. Nothing is ever launched
//    by a drop.
//  * API: delegateFor(key), positionAt(key), pulse(key) (+ pulseKey), focusView(), handleKey(event).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.draganddrop as DragDrop
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasmoid

import "../layout.js" as L
import "../kinds.js" as K

FocusScope {
    id: area

    objectName: "itemArea"

    required property var instance
    required property var flow
    property string pulseKey

    /// The widget configuration (Plasmoid.configuration, or a plain object in tests).
    property var cfg: Plasmoid.configuration ?? ({})
    property bool immutable: Plasmoid.immutable === true

    readonly property string viewMode: {
        const m = cfg ? cfg.viewMode : undefined;
        return m === "list" || m === "tiles" ? m : "grid";
    }
    readonly property int iconPx: L.iconPx(viewMode, cfg ? cfg.iconSize : "medium", Kirigami.Units.iconSizes)
    readonly property Item view: viewLoader.item
    readonly property bool showsPlaceholder: placeholderReason !== ""
    readonly property bool internalDragActive: d.internalKeys.length > 0

    /// The placeholder shown: "" (none, the view is shown) | "busy" | "no-folders" | "scanning" |
    /// "nothing-found" | "no-matches" | "no-kind-matches" | "empty-group" | "all-hidden".
    readonly property string placeholderReason: {
        if (!instance || !instance.ready || !instance.model.available) {
            return "busy";
        }
        const reason = instance.emptyReason;
        if (reason === "no-folders" || reason === "scanning" || reason === "nothing-found") {
            return reason;
        }
        if (instance.items.count > 0) {
            return "";
        }
        if (instance.items.filterText !== "") {
            return "no-matches";
        }
        if (kindFiltered) {
            return "no-kind-matches";
        }
        if (String(instance.currentTab).startsWith("group:")) {
            return "empty-group";
        }
        return "all-hidden";
    }

    readonly property bool kindFiltered: instance ? L.toArray(instance.items.kindFilter).length > 0 : false

    /// Matches of the filter text in other tabs (for the "no matches" explanation): the All tab
    /// holds every match, so this is its count when another tab is current (with the tabs switched
    /// off, the view shows everything already).
    readonly property int otherTabMatches: {
        if (placeholderReason !== "no-matches" || instance.currentTab === "all" || cfg.showTabs === false) {
            return 0;
        }
        const counts = instance.items.matchCounts || {};
        return Number(counts.all) || 0;
    }

    signal searchRequested()

    QtObject {
        id: d
        property string currentKey: ""
        property var internalKeys: []
        property bool reorderHint: false
    }

    // ---- API ----

    function keyAtRow(row) {
        if (row < 0) {
            return "";
        }
        const k = instance.items.keyAt(row);
        if (k) {
            return k;
        }
        const r = instance.items.get(row);
        return r && r.key ? r.key : "";
    }

    function delegateFor(key) {
        if (!view || !key) {
            return null;
        }
        const row = instance.items.rowOf(key);
        return row >= 0 ? view.itemAtIndex(row) : null;
    }

    function positionAt(key) {
        if (!view) {
            return;
        }
        const row = instance.items.rowOf(key);
        if (row >= 0) {
            view.positionViewAtIndex(row, GridView.Contain);
            view.currentIndex = row;
        }
    }

    function pulse(key) {
        pulseKey = key;
        if (view) {
            view.pulseRequested(key);
        }
    }

    function focusView() {
        if (view) {
            if (view.currentIndex < 0 && view.count > 0) {
                view.currentIndex = 0;
            }
            view.forceActiveFocus();
        }
    }

    function currentDelegate() {
        return view && view.currentIndex >= 0 ? view.itemAtIndex(view.currentIndex) : null;
    }

    function currentKey() {
        const item = currentDelegate();
        if (item && item.key !== undefined) {
            return item.key;
        }
        return view ? keyAtRow(view.currentIndex) : "";
    }

    /// Escape when no menu or flyout takes it: clears the selection, else the filter text;
    /// false = not handled.
    function escapePressed() {
        if (instance.model.selectedCount > 0) {
            instance.items.clearSelection();
            return true;
        }
        if (instance.items.filterText !== "") {
            instance.items.filterText = "";
            return true;
        }
        return false;
    }

    function moveCurrent(delta) {
        const count = view.count;
        if (count === 0) {
            return -1;
        }
        let row = view.currentIndex < 0 ? 0 : view.currentIndex + delta;
        row = Math.max(0, Math.min(count - 1, row));
        view.currentIndex = row;
        view.positionViewAtIndex(row, GridView.Contain);
        return row;
    }

    /// Keyboard handling. Called by the view's Keys.onPressed.
    function handleKey(event) {
        if (!view) {
            return;
        }
        const columns = Math.max(1, view.columns || 1);
        const ctrl = (event.modifiers & Qt.ControlModifier) !== 0;
        const shift = (event.modifiers & Qt.ShiftModifier) !== 0;
        const alt = (event.modifiers & Qt.AltModifier) !== 0;
        const pageRows = Math.max(1, Math.floor(view.height / Math.max(1, view.cellHeight)));
        let delta = 0;
        switch (event.key) {
        case Qt.Key_Left:
            delta = columns > 1 ? -1 : 0;
            break;
        case Qt.Key_Right:
            delta = columns > 1 ? 1 : 0;
            break;
        case Qt.Key_Up:
            delta = -columns;
            break;
        case Qt.Key_Down:
            delta = columns;
            break;
        case Qt.Key_PageUp:
            delta = -columns * pageRows;
            break;
        case Qt.Key_PageDown:
            delta = columns * pageRows;
            break;
        case Qt.Key_Home:
            delta = -view.count;
            break;
        case Qt.Key_End:
            delta = view.count;
            break;
        }
        const isArrow = event.key === Qt.Key_Left || event.key === Qt.Key_Right || event.key === Qt.Key_Up || event.key === Qt.Key_Down;
        if (isArrow && alt && shift) {
            event.accepted = true;
            if (delta !== 0 && instance.items.canReorder && !immutable && view.currentIndex >= 0) {
                const from = view.currentIndex;
                const to = Math.max(0, Math.min(view.count - 1, from + delta));
                if (to !== from) {
                    const movedKey = currentKey();
                    instance.items.move(from, to);      // false = clamped to a no-op; nothing pending then
                    instance.items.commitOrder();
                    const row = instance.items.rowOf(movedKey);
                    view.currentIndex = row >= 0 ? row : to;
                }
            }
            return;
        }
        if (delta !== 0 || event.key === Qt.Key_Home || event.key === Qt.Key_End
                || event.key === Qt.Key_PageUp || event.key === Qt.Key_PageDown || isArrow) {
            event.accepted = true;
            if (event.key === Qt.Key_Up && !shift && view.currentIndex >= 0 && view.currentIndex < columns) {
                area.searchRequested();
                return;
            }
            if (delta === 0) {
                return;
            }
            moveCurrent(delta);
            if (shift) {
                const k = currentKey();
                if (k !== "") {
                    instance.items.select(k, "range");
                }
            }
            return;
        }
        switch (event.key) {
        case Qt.Key_Return:
        case Qt.Key_Enter: {
            event.accepted = true;
            const k = currentKey();
            if (k !== "") {
                flow.activate(k, currentDelegate(), shift ? { forcePrompt: true } : undefined);
            }
            return;
        }
        case Qt.Key_Space: {
            event.accepted = true;
            const k = currentKey();
            if (k !== "") {
                instance.items.select(k, "toggle");
            }
            return;
        }
        case Qt.Key_A:
            if (ctrl) {
                event.accepted = true;
                instance.items.selectAll();
            }
            return;
        case Qt.Key_Menu:
        case Qt.Key_F10:
            if (event.key === Qt.Key_Menu || shift) {
                event.accepted = true;
                const item = currentDelegate();
                if (item && item.behaviour) {
                    item.behaviour.openMenu(0, 0, true);
                } else if (currentKey() !== "") {
                    flow.openItemMenu(currentKey(), view, -1, -1);
                }
            }
            return;
        case Qt.Key_F2:
            if (!immutable) {
                const k = currentKey();
                if (k !== "") {
                    event.accepted = true;
                    flow.editItem(k, "");
                }
            }
            return;
        case Qt.Key_Escape:
            event.accepted = escapePressed();
            return;
        }
    }

    /// Background left click clears the selection; right click / press-and-hold → area menu.
    function backgroundClicked(mouse, menu, pos) {
        if (menu) {
            flow.openAreaMenu(view, pos.x, pos.y);
        } else {
            instance.items.clearSelection();
            focusView();
        }
    }

    // ---- drops ----

    /// {internal, keys, hasUrls, urls} of a drag's mime data (internal only with our token).
    function classifyDrag(mimeData) {
        const out = { internal: false, keys: [], fromRow: -1, hasUrls: false, urls: [] };
        if (!mimeData) {
            return out;
        }
        const source = mimeData.source;
        if (source && source.instance !== undefined && source.instance === instance && source.behaviour) {
            out.internal = true;
            out.keys = source.behaviour.dragKeys();
            out.fromRow = typeof source.index === "number" ? source.index : -1;
            return out;
        }
        const formats = L.toArray(mimeData.formats);
        if (formats.indexOf("application/x-superlaunchbox-items") >= 0) {
            try {
                const bytes = new Uint8Array(mimeData.getDataAsByteArray("application/x-superlaunchbox-items"));
                let text = "";
                for (let i = 0; i < bytes.length; ++i) {
                    text += String.fromCharCode(bytes[i]);
                }
                const payload = JSON.parse(decodeURIComponent(escape(text)));
                if (payload && payload.token === instance.instanceToken && Array.isArray(payload.keys)) {
                    out.internal = true;
                    out.keys = payload.keys;
                    return out;
                }
            } catch (e) {
                // not ours: an ordinary URL drop
            }
        }
        out.hasUrls = mimeData.hasUrls === true;
        out.urls = L.toArray(mimeData.urls).map(u => String(u));
        return out;
    }

    /// Whether an external drop is accepted at all.
    function acceptsExternal(info) {
        return info.hasUrls && info.urls.length > 0 && instance.ready && !immutable;
    }

    /// What happens with dropped URLs, by cfg.dropAction (unknown → ask).
    function dropUrls(urls, x, y) {
        if (!instance.ready || immutable || urls.length === 0) {
            return;
        }
        const action = cfg ? cfg.dropAction : undefined;
        if (action === "link") {
            instance.addFiles(urls, "link", "");
            return;
        }
        if (action === "copy" || action === "move") {
            const folderId = cfg.dropFolderId || "";
            const folder = (L.toArray(instance.store.folders)).find(f => f && f.id === folderId && f.enabled !== false);
            if (folder) {
                instance.addFiles(urls, action, folderId);
                return;
            }
        }
        flow.openDropMenu(urls, area, x, y);
    }

    /// While an internal drag moves over the area: reorders live or shows the hint (x, y in
    /// area coordinates; fromRow = the dragged delegate's current row, or -1 to look it up).
    function internalDragMove(keys, x, y, fromRow) {
        d.internalKeys = keys;
        if (keys.length !== 1) {
            d.reorderHint = false;
            return;
        }
        if (!instance.items.canReorder || immutable) {
            d.reorderHint = !immutable;
            return;
        }
        d.reorderHint = false;
        if (!view) {
            return;
        }
        const p = area.mapToItem(view, x, y);
        const to = view.indexAt(p.x + view.contentX, p.y + view.contentY);
        const from = fromRow !== undefined && fromRow >= 0 ? fromRow : instance.items.rowOf(keys[0]);
        if (to >= 0 && from >= 0 && to !== from) {
            instance.items.move(from, to);
        }
    }

    function internalDragEnd(dropped) {
        if (d.internalKeys.length === 1 && instance.items.reordering) {
            if (dropped) {
                instance.items.commitOrder();
            } else {
                instance.items.cancelOrder();
            }
        }
        d.internalKeys = [];
        d.reorderHint = false;
    }

    // Keep the current row by key across model changes.
    Connections {
        target: area.instance ? area.instance.items : null
        ignoreUnknownSignals: true
        function onCountChanged() {
            area.restoreCurrent();
        }
        function onLayoutChanged() {
            area.restoreCurrent();
        }
        function onRowsMoved() {
            area.restoreCurrent();
        }
        function onModelReset() {
            area.restoreCurrent();
        }
    }
    // Layout decisions in the journal when cfg.debug is set.
    Connections {
        target: area.view
        ignoreUnknownSignals: true
        function onCellsChanged() {
            if (area.cfg && area.cfg.debug === true && area.view) {
                console.info("SLB layout", area.viewMode, "width", area.view.width, "columns", area.view.columns,
                             "cell", area.view.cellWidth + "x" + area.view.cellHeight, "icon", area.iconPx);
            }
        }
    }
    function restoreCurrent() {
        if (!view) {
            return;
        }
        if (d.currentKey !== "") {
            const row = instance.items.rowOf(d.currentKey);
            view.currentIndex = row >= 0 ? row : (view.count > 0 ? 0 : -1);
        }
    }
    Connections {
        target: area.view
        ignoreUnknownSignals: true
        function onCurrentIndexChanged() {
            const k = area.currentKey();
            if (k !== "") {
                d.currentKey = k;
            }
        }
    }

    FontMetrics {
        id: fontMetrics
        font: Kirigami.Theme.defaultFont
    }

    Loader {
        id: viewLoader
        anchors.fill: parent
        visible: !area.showsPlaceholder
        focus: true
        sourceComponent: area.viewMode === "list" ? listComponent : gridComponent
        onLoaded: {
            if (d.currentKey !== "") {
                area.restoreCurrent();
            }
        }
    }

    Component {
        id: gridComponent
        ItemGridView {
            instance: area.instance
            launchFlow: area.flow
            tiles: area.viewMode === "tiles"
            cfg: area.cfg
            immutable: area.immutable
            iconPx: area.iconPx
            lineHeight: fontMetrics.height
            keyHandler: event => area.handleKey(event)
            backgroundHandler: (mouse, menu, pos) => area.backgroundClicked(mouse, menu, pos)
            focus: true
        }
    }
    Component {
        id: listComponent
        ItemListView {
            instance: area.instance
            flow: area.flow
            cfg: area.cfg
            immutable: area.immutable
            iconPx: area.iconPx
            lineHeight: fontMetrics.height
            keyHandler: event => area.handleKey(event)
            backgroundHandler: (mouse, menu, pos) => area.backgroundClicked(mouse, menu, pos)
            focus: true
        }
    }

    // Why an internal drag does not reorder.
    PlasmaComponents3.Label {
        objectName: "reorderHint"
        visible: d.reorderHint
        anchors.top: parent.top
        anchors.horizontalCenter: parent.horizontalCenter
        width: Math.min(implicitWidth, parent.width - 2 * Kirigami.Units.largeSpacing)
        z: 2
        text: area.instance && area.instance.items.filterText !== ""
              ? i18nd(K.domain, "Clear the search to arrange items.")
              : area.kindFiltered && area.instance.items.sortMode === "manual"
              ? i18nd(K.domain, "Show all kinds to arrange items.")
              : i18nd(K.domain, "Choose “Manual Order” to arrange items by dragging.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        horizontalAlignment: Text.AlignHCenter
        padding: Kirigami.Units.smallSpacing
        background: Rectangle {
            color: Kirigami.Theme.backgroundColor
            radius: Kirigami.Units.cornerRadius
            opacity: 0.9
        }
    }

    PlasmaComponents3.BusyIndicator {
        objectName: "busyIndicator"
        anchors.centerIn: parent
        visible: area.placeholderReason === "busy"
        running: visible
    }

    ColumnLayout {
        id: placeholderColumn
        objectName: "placeholderColumn"
        anchors.centerIn: parent
        // a grid unit at each side: the explanation's lines keep the margin of the centred title
        width: parent.width - 2 * Kirigami.Units.gridUnit
        visible: area.showsPlaceholder && area.placeholderReason !== "busy"
        spacing: Kirigami.Units.largeSpacing

        // Scanning: the indicator sits above the message, not centred under its text.
        PlasmaComponents3.BusyIndicator {
            objectName: "scanningIndicator"
            visible: area.placeholderReason === "scanning"
            running: visible
            Layout.alignment: Qt.AlignHCenter
        }

        PlasmaExtras.PlaceholderMessage {
            id: placeholder
            objectName: "placeholder"
            Layout.fillWidth: true
            readonly property string reason: area.placeholderReason
            // A short area (a small widget or panel popup) drops the icon first, then the explanation
            // (it stays in the buttons' tooltips): the title and the buttons always fit. Stacked
            // buttons need more height.
            readonly property bool stacked: emptyButtons.visible && emptyButtons.columns === 1
            readonly property bool roomy: area.height >= Kirigami.Units.gridUnit * (stacked ? 21 : 16)
            readonly property bool explains: reason !== "no-folders" || area.height >= Kirigami.Units.gridUnit * (stacked ? 14 : 12)
            // %1 is a path with a word joiner after "~/", so it never wraps inside it
            readonly property string firstRunText: i18nd(K.domain, "“Add Folder…” opens the settings, where you add a folder with your scripts and programs, such as %1. They then appear here as icons you click to run. You can also drop files here.", "~/\u2060bin")
            iconName: !roomy ? ""
                    : reason === "no-folders" ? "folder-add"
                    : reason === "nothing-found" ? "edit-none"
                    : reason === "no-matches" ? "edit-find"
                    : reason === "no-kind-matches" ? "view-filter"
                    : reason === "empty-group" ? "tag"
                    : reason === "all-hidden" ? "view-hidden"
                    : ""
            text: reason === "no-folders" ? i18nd(K.domain, "Add your scripts and programs")
                : reason === "scanning" ? i18nd(K.domain, "Looking for programs…")
                : reason === "nothing-found" ? i18nd(K.domain, "No programs found")
                : reason === "no-matches" ? L.plainForAutoText(i18nd(K.domain, "No matches for “%1”", area.instance ? area.instance.items.filterText : ""))
                : reason === "no-kind-matches" ? i18nd(K.domain, "No items of the chosen kinds")
                : reason === "empty-group" ? i18nd(K.domain, "This group is empty")
                : reason === "all-hidden" ? i18nd(K.domain, "Every item here is hidden")
                : ""
            explanation: !explains ? ""
                       : reason === "no-folders" ? firstRunText
                       : reason === "nothing-found" ? i18nd(K.domain, "Your folders contain nothing Super Launchbox can run. Check the folders and the file types in the settings.")
                       : reason === "no-matches" && area.otherTabMatches > 0
                         ? i18ndp(K.domain, "%1 match in other tabs", "%1 matches in other tabs", area.otherTabMatches)
                       : reason === "empty-group" ? i18nd(K.domain, "Drag items onto this tab, or use “Add to Group” in an item's menu.")
                       : reason === "all-hidden" ? i18nd(K.domain, "Hidden items can be shown in the Appearance settings.")
                       : ""
            // "no-folders" has two actions of equal rank: they are the buttons below, side by side,
            // and the message keeps the prominent look of a message with an action.
            type: reason === "no-folders" || (helpfulAction && helpfulAction.enabled) ? PlasmaExtras.PlaceholderMessage.Type.Actionable
                                                                                     : PlasmaExtras.PlaceholderMessage.Type.Informational
            helpfulAction: reason === "nothing-found" || reason === "all-hidden" ? configureAction
                         : reason === "no-matches" && area.otherTabMatches > 0 ? showAllAction
                         : reason === "no-kind-matches" ? showAllKindsAction
                         : null
            // The message's button row is an inactive Loader when there is no helpfulAction, yet it
            // keeps its spacing and top margin (two grid units) in the column: in a short widget that
            // gap pushed "Add Files…" out at the bottom. Hidden while inactive, it takes no room.
            // Its icon is hidden by an empty iconName only in newer libplasma ("|| undefined"); in
            // Plasma 6.3 the icon's source becomes null, it stays visible and takes 96 px, which
            // pushed the buttons out of a small widget. So the icon follows iconName itself.
            Component.onCompleted: {
                for (const child of children) {
                    if (child && child.sourceComponent !== undefined && child.active !== undefined) {
                        child.visible = Qt.binding(() => child.active);
                    } else if (child && child.isMask !== undefined && child.fallback !== undefined && child.placeholder !== undefined) {
                        child.visible = Qt.binding(() => !!placeholder.iconName);
                    }
                }
            }
        }
        // "Add Folder…" and "Add Files…": the same width, centred; side by side when both fit,
        // otherwise one above the other. The test uses the column's own width (set from the area):
        // the placeholder's width grows with a two-column row and would keep it side by side.
        GridLayout {
            id: emptyButtons
            objectName: "emptyButtons"
            readonly property real buttonWidth: Math.max(addFoldersButton.implicitWidth, addFilesButton.visible ? addFilesButton.implicitWidth : 0)
            visible: area.placeholderReason === "no-folders"
            columns: addFilesButton.visible && 2 * buttonWidth + columnSpacing <= placeholderColumn.width ? 2 : 1
            columnSpacing: Kirigami.Units.smallSpacing
            rowSpacing: Kirigami.Units.smallSpacing
            Layout.alignment: Qt.AlignHCenter

            PlasmaComponents3.Button {
                id: addFoldersButton
                objectName: "addFoldersButton"
                action: addFoldersAction
                Layout.preferredWidth: emptyButtons.buttonWidth
                PlasmaComponents3.ToolTip.text: placeholder.firstRunText
                PlasmaComponents3.ToolTip.visible: hovered && !placeholder.explains
            }
            PlasmaComponents3.Button {
                id: addFilesButton
                objectName: "addFilesButton"
                visible: area.placeholderReason === "no-folders" && !area.immutable
                icon.name: "list-add"
                text: i18ndc(K.domain, "@action:button", "Add Files…")
                Layout.preferredWidth: emptyButtons.buttonWidth
                PlasmaComponents3.ToolTip.text: i18nd(K.domain, "Pick single programs or scripts to show here. You can also drop files onto the widget.")
                PlasmaComponents3.ToolTip.visible: hovered
                onClicked: area.flow.addFiles()
            }
        }
    }

    QQC2.Action {
        id: addFoldersAction
        icon.name: "folder-add"
        text: i18ndc(K.domain, "@action:button", "Add Folder…")
        onTriggered: area.flow.configure()
    }
    QQC2.Action {
        id: configureAction
        icon.name: "configure"
        text: i18ndc(K.domain, "@action:button", "Configure…")
        onTriggered: area.flow.configure()
    }
    QQC2.Action {
        id: showAllAction
        icon.name: "view-list-icons"
        text: i18ndc(K.domain, "@action:button", "Show All Matches")
        onTriggered: area.instance.currentTab = "all"
    }
    QQC2.Action {
        id: showAllKindsAction
        icon.name: "view-filter"
        text: i18ndc(K.domain, "@action:button", "Show All Kinds")
        onTriggered: area.instance.items.kindFilter = []
    }

    DragDrop.DropArea {
        id: dropArea
        objectName: "dropArea"
        anchors.fill: parent
        enabled: area.instance !== null && area.instance.ready
        preventStealing: true

        property var info: null

        onDragEnter: event => {
            info = area.classifyDrag(event.mimeData);
            if (info.internal) {
                area.internalDragMove(info.keys, event.x, event.y, info.fromRow);
                event.accept(Qt.CopyAction);
            } else if (!area.acceptsExternal(info)) {
                event.ignore();
            } else {
                event.accept(Qt.CopyAction);
            }
        }
        onDragMove: event => {
            if (info && info.internal) {
                info.fromRow = event.mimeData.source && typeof event.mimeData.source.index === "number" ? event.mimeData.source.index : -1;
                area.internalDragMove(info.keys, event.x, event.y, info.fromRow);
            }
        }
        onDragLeave: event => {
            if (info && info.internal) {
                area.internalDragEnd(false);
            }
            info = null;
        }
        onDrop: event => {
            const current = info || area.classifyDrag(event.mimeData);
            info = null;
            if (current.internal) {
                area.internalDragEnd(true);
                event.accept(Qt.CopyAction);
                return;
            }
            if (!area.acceptsExternal(current)) {
                event.ignore();
                return;
            }
            event.accept(Qt.CopyAction);
            area.dropUrls(current.urls, event.x, event.y);
        }
    }
}
