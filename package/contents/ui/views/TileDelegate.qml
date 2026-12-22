// SPDX-License-Identifier: GPL-2.0-or-later
//
// TileDelegate — one compact tile: a small icon on the left, on the right the name (one line,
// elided) and one status line in the small font and the disabled text colour: the run-state text
// while running, else the comment, else the relative path, else the kind label. Icons below
// iconSizes.medium carry no badges on the icon; the same badges follow the name as small inline
// icons. Input: DelegateBehaviour; tooltip as GridDelegate.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras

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

    /// The status line.
    readonly property string statusText: running ? flow.runStateText(runState, runningCount)
                                       : comment !== "" ? comment
                                       : relPath !== "" ? relPath
                                       : i18nd(K.domain, K.kindLabel(kind))

    readonly property bool isCurrent: view !== null && view.currentIndex === index
    readonly property alias dragIcon: itemIcon
    readonly property alias behaviour: behaviour
    readonly property alias itemIcon: itemIcon
    readonly property alias toolTip: toolTip

    width: view ? view.cellWidth : Kirigami.Units.gridUnit * 5
    height: view ? view.cellHeight : Kirigami.Units.gridUnit * 5
    opacity: hidden ? 0.5 : 1

    Accessible.role: Accessible.Button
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
        anchors.margins: Kirigami.Units.smallSpacing / 2
        visible: behaviour.containsMouse || delegate.isCurrent || delegate.selected
        hovered: behaviour.containsMouse
        pressed: delegate.selected
        active: delegate.view === null || delegate.view.activeFocus || behaviour.containsMouse || delegate.selected
    }

    RowLayout {
        anchors.fill: parent
        anchors.margins: Kirigami.Units.smallSpacing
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
                objectName: "statusLabel"
                text: delegate.statusText
                textFormat: Text.PlainText
                elide: Text.ElideRight
                maximumLineCount: 1
                font: Kirigami.Theme.smallFont
                color: Kirigami.Theme.disabledTextColor
                visible: text !== ""
                Layout.fillWidth: true
            }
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
}
