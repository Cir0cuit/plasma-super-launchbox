// SPDX-License-Identifier: GPL-2.0-or-later
//
// ListDelegate — one row of the list view: icon; name and a subtitle (comment, else the path with
// the home directory as "~"); on the right the run-state text while running, else "last run …" with
// an outcome icon when that run failed; while hovered or current two icon buttons, Stop (while
// running) and the item menu (also reachable without a mouse). Pinned rows are shown by their
// position only. Badges are inline icons after the name (small icons), except the failed-run badge
// while the outcome icon beside "last run …" already shows that failure. Input: DelegateBehaviour;
// tooltip as GridDelegate.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras

import "../controls"
import "../layout.js" as L
import "../kinds.js" as K

Item {
    id: delegate

    required property var instance
    required property var flow
    required property int index
    required property string key
    required property string name
    required property string comment
    required property string path
    required property string relPath
    required property string kind
    required property bool isChain
    required property bool isLink
    required property string iconSource
    required property string iconFallback
    required property bool hidden
    required property bool pinned
    required property bool selected
    required property bool running
    required property int runningCount
    required property string runState
    required property bool runAsRoot
    required property string mode
    required property string lastOutcome
    required property int lastExitCode
    required property real lastStartMs
    required property string severity
    required property bool blocked
    required property var findings
    required property string signature
    required property bool untrustedLauncher
    required property int chainMissingSteps
    required property string shortcut

    property Item view: null
    property var cfg: ({})
    property bool immutable: false
    property int iconPx: Kirigami.Units.iconSizes.smallMedium

    /// Subtitle and right-hand text.
    readonly property string subtitle: comment !== "" ? comment : L.homeTilde(path, flow.homePath)
    readonly property string rightText: running ? flow.runStateText(runState, runningCount)
                                      : lastStartMs > 0 ? flow.lastRunText(lastStartMs) : ""
    readonly property bool showButtons: behaviour.containsMouse || isCurrent
    readonly property bool lastRunFailed: !running && lastStartMs > 0 && K.outcomeClass(lastOutcome) === "failure"

    readonly property bool isCurrent: view !== null && view.currentIndex === index
    readonly property alias dragIcon: itemIcon
    readonly property alias behaviour: behaviour
    readonly property alias itemIcon: itemIcon
    readonly property alias toolTip: toolTip

    width: view ? view.width - (view.scrollBarReserve || 0) : Kirigami.Units.gridUnit * 20
    height: view && view.cellHeight !== undefined ? view.cellHeight : Kirigami.Units.gridUnit * 2
    opacity: hidden ? 0.5 : 1

    Accessible.role: Accessible.ListItem
    Accessible.name: name
    Accessible.description: behaviour.stateWords()
    Accessible.onPressAction: flow.activate(key, delegate)

    Connections {
        target: delegate.view
        ignoreUnknownSignals: true
        function onPulseRequested(pulseKey) {
            if (pulseKey === delegate.key) {
                itemIcon.pulse();
            }
        }
    }

    PlasmaExtras.Highlight {
        anchors.fill: parent
        visible: behaviour.containsMouse || delegate.isCurrent || delegate.selected
        hovered: behaviour.containsMouse
        pressed: delegate.selected
        active: delegate.view === null || delegate.view.activeFocus || behaviour.containsMouse || delegate.selected
    }

    RowLayout {
        id: content
        anchors.fill: parent
        anchors.leftMargin: Kirigami.Units.smallSpacing
        anchors.rightMargin: Kirigami.Units.smallSpacing
        spacing: Kirigami.Units.smallSpacing

        ItemIcon {
            id: itemIcon
            Layout.alignment: Qt.AlignVCenter
            Layout.preferredWidth: delegate.iconPx
            Layout.preferredHeight: delegate.iconPx
            iconPx: delegate.iconPx
            iconSource: delegate.iconSource
            iconFallback: delegate.iconFallback
            hovered: behaviour.containsMouse
            running: delegate.running
            runningCount: delegate.runningCount
            runState: delegate.runState
            runAsRoot: delegate.runAsRoot
            blocked: delegate.blocked
            severity: delegate.severity
            signature: delegate.signature
            chainMissingSteps: delegate.chainMissingSteps
            untrustedLauncher: delegate.untrustedLauncher
            lastOutcome: delegate.lastOutcome
            showRunningBadge: delegate.cfg.showRunningBadge !== false
            showSafetyBadges: delegate.cfg.showSafetyBadges !== false
            showFailedRunBadge: !delegate.lastRunFailed
        }

        ColumnLayout {
            spacing: 0
            Layout.fillWidth: true
            Layout.alignment: Qt.AlignVCenter

            RowLayout {
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true

                PlasmaComponents3.Label {
                    objectName: "nameLabel"
                    text: delegate.name
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    maximumLineCount: 1
                    Layout.fillWidth: true
                }
                Repeater {
                    model: itemIcon.badgesOnIcon ? [] : itemIcon.badges
                    delegate: Kirigami.Icon {
                        required property var modelData
                        objectName: "inlineBadge-" + modelData.slot
                        source: modelData.icon
                        Layout.preferredWidth: Kirigami.Units.iconSizes.small
                        Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        Accessible.name: modelData.name
                    }
                }
            }
            PlasmaComponents3.Label {
                objectName: "subtitleLabel"
                text: delegate.subtitle
                textFormat: Text.PlainText
                elide: Text.ElideMiddle
                maximumLineCount: 1
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                visible: text !== ""
                Layout.fillWidth: true
            }
        }

        OutcomeLabel {
            objectName: "lastOutcome"
            visible: delegate.lastRunFailed
            outcome: delegate.lastOutcome
            iconOnly: true
            text: delegate.lastRunFailed ? delegate.instance.runs.outcomeText(delegate.lastOutcome, delegate.lastExitCode, 0, "") : ""
        }
        PlasmaComponents3.Label {
            objectName: "rightLabel"
            text: delegate.rightText
            textFormat: Text.PlainText
            font: Kirigami.Theme.smallFont
            color: Kirigami.Theme.disabledTextColor
            visible: text !== "" && !(delegate.showButtons && content.width < Kirigami.Units.gridUnit * 16)
            elide: Text.ElideRight
            Layout.maximumWidth: Kirigami.Units.gridUnit * 10
        }
        // Placeholders keep the layout steady; the real buttons are above the mouse area (below).
        Item {
            Layout.preferredWidth: buttons.implicitWidth
            Layout.preferredHeight: 1
            visible: delegate.showButtons
        }
    }

    PlasmaCore.ToolTipArea {
        id: toolTip
        anchors.fill: parent
        readonly property bool plain: "textFormat" in toolTip
        mainText: plain ? delegate.name : L.escapeHtml(delegate.name)
        subText: containsMouse ? (plain ? behaviour.tooltipSubText() : L.escapeHtml(behaviour.tooltipSubText())) : ""
        icon: delegate.iconSource !== "" ? delegate.iconSource : delegate.iconFallback

        Binding {
            target: toolTip
            property: "textFormat"
            value: Text.PlainText
            when: "textFormat" in toolTip
        }

        DelegateBehaviour {
            id: behaviour
            anchors.fill: parent
            instance: delegate.instance
            flow: delegate.flow
            key: delegate.key
            index: delegate.index
            visualItem: delegate
            view: delegate.view
            cfg: delegate.cfg
            immutable: delegate.immutable
        }
    }

    RowLayout {
        id: buttons
        objectName: "hoverButtons"
        anchors.right: parent.right
        anchors.rightMargin: Kirigami.Units.smallSpacing
        anchors.verticalCenter: parent.verticalCenter
        spacing: 0
        visible: delegate.showButtons

        PlasmaComponents3.ToolButton {
            objectName: "stopButton"
            visible: delegate.running
            icon.name: "process-stop"
            display: PlasmaComponents3.AbstractButton.IconOnly
            text: i18ndc(K.domain, "@action:button", "Stop")
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: text
            PlasmaComponents3.ToolTip.visible: hovered
            PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay
            onClicked: delegate.instance.runs.stopItem(delegate.key)
        }
        PlasmaComponents3.ToolButton {
            objectName: "menuButton"
            icon.name: "overflow-menu"
            display: PlasmaComponents3.AbstractButton.IconOnly
            text: i18ndc(K.domain, "@action:button", "More Actions")
            Accessible.name: text
            PlasmaComponents3.ToolTip.text: text
            PlasmaComponents3.ToolTip.visible: hovered
            PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay
            onClicked: behaviour.openMenu(0, 0, true)
        }
    }
}
