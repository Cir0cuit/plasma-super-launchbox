// SPDX-License-Identifier: GPL-2.0-or-later
//
// BatchBar — the selection bar at the bottom of the view: one row of fixed height, shown while
// two or more items are selected; the item area shrinks (no overlay, no second row).
//
// Count ("n selected", and "m not shown here" when part of the selection is in other tabs), mode
// (All at Once / One After Another) and Stop at the first failure (sequential) are
// LaunchFlow.batchMode and LaunchFlow.batchStopOnFailure: session state that follows cfg.batchMode / cfg.batchStopOnFailure
// until the user picks here, never written to cfg, shared with the batch menu. The bar only reads
// them and writes a user's pick back, so the flow's bindings to the settings stay intact at load
// and whenever the bar is recreated. Run (refused above 64 items, R13),
// Save as Chain… (not when immutable), More (the batch menu) and Clear. Below 24 grid units every
// button shows only its icon with a tooltip. A batch started here clears the selection when it
// starts (LaunchFlow); a batch that cannot start opens the error flyout.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.plasmoid

import "../kinds.js" as K

Item {
    id: batchBar

    objectName: "batchBar"

    required property var instance
    required property var flow
    property var cfg: Plasmoid.configuration ?? ({})
    property bool immutable: Plasmoid.immutable === true

    readonly property string mode: flow.batchMode === "sequential" ? "sequential" : "parallel"
    readonly property bool stopOnFailure: flow.batchStopOnFailure
    readonly property int selectedCount: instance.model.selectedCount
    readonly property int hiddenCount: Math.max(0, selectedCount - instance.items.selectedVisibleCount)
    readonly property bool tooMany: selectedCount > 64
    readonly property bool compact: width > 0 && width < Kirigami.Units.gridUnit * 24
    readonly property int buttonDisplay: compact ? PlasmaComponents3.AbstractButton.IconOnly : PlasmaComponents3.AbstractButton.TextBesideIcon

    visible: selectedCount >= 2
    implicitHeight: visible ? row.implicitHeight + Kirigami.Units.smallSpacing : 0
    implicitWidth: row.implicitWidth


    function run() {
        if (tooMany) {
            return;
        }
        flow.runBatch(instance.items.selectedInOrder(), mode, mode === "sequential" && stopOnFailure);
    }

    RowLayout {
        id: row
        anchors.fill: parent
        anchors.topMargin: Kirigami.Units.smallSpacing
        spacing: Kirigami.Units.smallSpacing

        ColumnLayout {
            spacing: 0
            Layout.fillWidth: true
            // The buttons have inner padding; the bare label gets the same inset.
            Layout.leftMargin: Kirigami.Units.smallSpacing
            PlasmaComponents3.Label {
                objectName: "selectedLabel"
                text: i18ndp(K.domain, "%1 selected", "%1 selected", batchBar.selectedCount)
                textFormat: Text.PlainText
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
            PlasmaComponents3.Label {
                objectName: "notShownLabel"
                visible: batchBar.hiddenCount > 0
                text: i18ndp(K.domain, "%1 not shown here", "%1 not shown here", batchBar.hiddenCount)
                textFormat: Text.PlainText
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
        }

        PlasmaComponents3.ToolButton {
            objectName: "parallelButton"
            checkable: true
            checked: batchBar.mode === "parallel"
            icon.name: "media-playlist-play"
            text: i18ndc(K.domain, "@option:radio", "All at Once")
            display: batchBar.buttonDisplay
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: text
            PlasmaComponents3.ToolTip.visible: hovered && batchBar.compact
            onClicked: batchBar.flow.batchMode = "parallel"
        }
        PlasmaComponents3.ToolButton {
            objectName: "sequentialButton"
            checkable: true
            checked: batchBar.mode === "sequential"
            icon.name: "media-playlist-repeat"
            text: i18ndc(K.domain, "@option:radio", "One After Another")
            display: batchBar.buttonDisplay
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: text
            PlasmaComponents3.ToolTip.visible: hovered && batchBar.compact
            onClicked: batchBar.flow.batchMode = "sequential"
        }
        PlasmaComponents3.CheckBox {
            objectName: "stopOnFailureBox"
            visible: batchBar.mode === "sequential"
            checked: batchBar.stopOnFailure
            text: batchBar.compact ? "" : i18ndc(K.domain, "@option:check", "Stop at the first failure")
            Accessible.name: i18ndc(K.domain, "@option:check", "Stop at the first failure")
            PlasmaComponents3.ToolTip.text: i18ndc(K.domain, "@option:check", "Stop at the first failure")
            PlasmaComponents3.ToolTip.visible: hovered && (batchBar.compact || width < Math.floor(implicitWidth))
            // the longest text of the bar: it is cut short before a button is pushed out
            Layout.fillWidth: true
            Layout.minimumWidth: implicitIndicatorWidth + leftPadding + rightPadding
            Layout.maximumWidth: implicitWidth
            onToggled: batchBar.flow.batchStopOnFailure = checked
        }
        PlasmaComponents3.Button {
            objectName: "runButton"
            icon.name: "media-playback-start"
            text: i18ndc(K.domain, "@action:button", "Run")
            display: batchBar.buttonDisplay
            enabled: !batchBar.tooMany
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: batchBar.tooMany ? batchBar.flow.codeText("R13", ["64"]) : text
            PlasmaComponents3.ToolTip.visible: hovered && (batchBar.tooMany || batchBar.compact)
            onClicked: batchBar.run()
        }
        PlasmaComponents3.ToolButton {
            objectName: "saveChainButton"
            visible: !batchBar.immutable
            icon.name: "media-playlist-append"
            text: i18ndc(K.domain, "@action:button", "Save as Chain…")
            display: PlasmaComponents3.AbstractButton.IconOnly
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: text
            PlasmaComponents3.ToolTip.visible: hovered
            onClicked: batchBar.flow.saveChain(batchBar.instance.items.selectedInOrder(), batchBar.mode, batchBar.stopOnFailure)
        }
        PlasmaComponents3.ToolButton {
            id: moreButton
            objectName: "moreButton"
            icon.name: "overflow-menu"
            text: i18ndc(K.domain, "@action:button", "More Actions")
            display: PlasmaComponents3.AbstractButton.IconOnly
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: text
            PlasmaComponents3.ToolTip.visible: hovered
            onClicked: batchBar.flow.openBatchMenu(moreButton, -1, -1)
        }
        PlasmaComponents3.ToolButton {
            objectName: "clearButton"
            icon.name: "edit-select-none"
            text: i18ndc(K.domain, "@action:button", "Clear Selection")
            display: PlasmaComponents3.AbstractButton.IconOnly
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: text
            PlasmaComponents3.ToolTip.visible: hovered
            onClicked: batchBar.instance.items.clearSelection()
        }
    }
}
