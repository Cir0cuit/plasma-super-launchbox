// SPDX-License-Identifier: GPL-2.0-or-later
//
// LaunchboxView — the full representation.
//
// One column that fills the representation: a read-only warning (newer configuration), an error line
// and a note about modules of version 1.0.0 (the only banners of the widget), the group tabs (shown when there is
// more than one tab), the filter bar (search field and/or chips), the item area (takes all
// remaining height; the only scrolling element) and the batch bar (two or more selected). When the
// tabs are shown and the search field is not, the chips move to the right end of the tab row, so no
// row only repeats another one. Nothing here has a size bound to the number of items.
//
// Keys: printable text typed while no text field has the focus starts a search; Ctrl+F focuses the
// search field; Esc closes nothing itself (menus and flyouts handle it), else clears the selection,
// else the filter text, else lets Plasma close the popup. The view registers itself with the
// LaunchFlow (flow.view) so flyouts can anchor to it and its delegates.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.plasmoid

import "bars"
import "views"
import "layout.js" as L
import "kinds.js" as K

FocusScope {
    id: launchboxView

    objectName: "launchboxView"

    required property var instance
    required property var flow
    required property var plasmoidItem
    /// The compiled modules are of version 1.0.0 (Services.modulesOutdated).
    property bool modulesOutdated: false

    property var cfg: Plasmoid.configuration ?? ({})
    property bool immutable: Plasmoid.immutable === true

    readonly property bool tabsVisible: cfg.showTabs !== false && groupTabs.visibleTabs.length > 1
    readonly property bool filterBarVisible: filterBar.searchVisible || filterBar.hasChips
    /// The chips sit in the tab row when the search field is hidden.
    readonly property bool chipsInTabs: tabsVisible && !filterBar.searchVisible
    readonly property alias itemArea: itemArea
    readonly property alias groupTabs: groupTabs
    readonly property alias filterBar: filterBar
    readonly property alias batchBar: batchBar

    function focusSearch() {
        filterBar.focusSearch();
    }

    /// The panel popup opened: a search field that is switched off stays hidden until the user types.
    function focusOpened() {
        if (filterBar.searchVisible) {
            focusSearch();
        } else {
            itemArea.forceActiveFocus();
        }
    }

    function delegateFor(key) {
        return itemArea.delegateFor(key);
    }

    onChipsInTabsChanged: placeChips()
    Component.onCompleted: {
        placeChips();
        flow.view = launchboxView;
    }
    Component.onDestruction: {
        if (flow && flow.view === launchboxView) {
            flow.view = null;
        }
    }

    function placeChips() {
        if (chipsInTabs) {
            groupTabs.trailing = filterBar.chips;
        } else {
            groupTabs.trailing = null;
            filterBar.reclaimChips();
        }
    }

    function textFieldHasFocus() {
        const item = launchboxView.Window.activeFocusItem;
        return item !== null && item !== undefined && "selectAll" in item && "cursorPosition" in item;
    }

    Keys.onPressed: event => {
        if ((event.modifiers & Qt.ControlModifier) && event.key === Qt.Key_F) {
            event.accepted = true;
            focusSearch();
            return;
        }
        const plain = (event.modifiers & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier)) === 0;
        if (plain && event.text !== "" && event.text.trim() !== "" && event.text.charCodeAt(0) >= 32
                && event.text.charCodeAt(0) !== 127 && !textFieldHasFocus()) {
            event.accepted = true;
            filterBar.startSearch(event.text);
            return;
        }
        if (event.key === Qt.Key_Escape) {
            event.accepted = itemArea.escapePressed();
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: Kirigami.Units.smallSpacing

        Kirigami.InlineMessage {
            objectName: "readOnlyMessage"
            visible: launchboxView.instance.store.readOnly === true
            type: Kirigami.MessageType.Warning
            text: L.plainForAutoText(String(launchboxView.instance.store.errorText || ""))
            Layout.fillWidth: true
            actions: [
                Kirigami.Action {
                    icon.name: "configure"
                    text: i18ndc(K.domain, "@action:button", "Configure…")
                    onTriggered: launchboxView.flow.configure()
                }
            ]
        }

        Kirigami.InlineMessage {
            id: errorMessage
            objectName: "errorMessage"
            property string dismissedText: ""
            readonly property string currentText: String(launchboxView.instance.errorText || "")
            readonly property bool wanted: currentText !== "" && currentText !== dismissedText
            visible: wanted
            type: Kirigami.MessageType.Error
            text: L.plainForAutoText(currentText)
            showCloseButton: true
            Layout.fillWidth: true
            // Closing hides the message until its text changes or the error comes back.
            onCurrentTextChanged: {
                if (currentText === "") {
                    dismissedText = "";
                }
            }
            onVisibleChanged: {
                if (!visible && wanted) {
                    dismissedText = currentText;
                    visible = Qt.binding(() => errorMessage.wanted);
                }
            }
        }

        Kirigami.InlineMessage {
            id: fileErrorMessage
            objectName: "fileErrorMessage"
            readonly property string currentText: String(launchboxView.flow.fileErrorText || "")
            visible: currentText !== ""
            type: Kirigami.MessageType.Error
            text: L.plainForAutoText(currentText)
            showCloseButton: true
            Layout.fillWidth: true
            // Closing forgets the error; the same one shows again when it happens again.
            onVisibleChanged: {
                if (!visible && currentText !== "" && launchboxView.visible) {
                    launchboxView.flow.fileErrorText = "";
                    visible = Qt.binding(() => fileErrorMessage.currentText !== "");
                }
            }
        }

        Kirigami.InlineMessage {
            objectName: "outdatedMessage"
            // Closing hides it until Plasma starts again: it matters until the commands have been run.
            visible: launchboxView.modulesOutdated
            type: Kirigami.MessageType.Information
            text: i18nd(K.domain, "The compiled part of Super Launchbox is still version 1.0.0, which can stop working after a system upgrade. Run “git pull” and “./install.sh” once in its source folder, then restart Plasma. From then on it adapts to upgrades by itself.")
            showCloseButton: true
            Layout.fillWidth: true
            actions: [
                Kirigami.Action {
                    icon.name: "internet-services"
                    text: i18ndc(K.domain, "@action:button", "Open the Steps")
                    onTriggered: Qt.openUrlExternally("https://github.com/Cir0cuit/plasma-super-launchbox#updating")
                }
            ]
        }

        GroupTabs {
            id: groupTabs
            visible: launchboxView.tabsVisible
            instance: launchboxView.instance
            flow: launchboxView.flow
            cfg: launchboxView.cfg
            immutable: launchboxView.immutable
            Layout.fillWidth: true
        }

        FilterBar {
            id: filterBar
            visible: launchboxView.filterBarVisible && !launchboxView.chipsInTabs
            instance: launchboxView.instance
            flow: launchboxView.flow
            cfg: launchboxView.cfg
            immutable: launchboxView.immutable
            Layout.fillWidth: true
            onMoveToItems: itemArea.focusView()
        }

        ItemArea {
            id: itemArea
            instance: launchboxView.instance
            flow: launchboxView.flow
            cfg: launchboxView.cfg
            immutable: launchboxView.immutable
            focus: true
            Layout.fillWidth: true
            Layout.fillHeight: true
            onSearchRequested: {
                if (filterBar.searchVisible) {
                    filterBar.focusSearch();
                }
            }
        }

        BatchBar {
            id: batchBar
            instance: launchboxView.instance
            flow: launchboxView.flow
            cfg: launchboxView.cfg
            immutable: launchboxView.immutable
            Layout.fillWidth: true
            Layout.preferredHeight: implicitHeight
        }
    }
}
