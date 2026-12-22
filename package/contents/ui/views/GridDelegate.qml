// SPDX-License-Identifier: GPL-2.0-or-later
//
// GridDelegate — one cell of the icon grid: the icon with its badges centred at the top, the name
// below (centred, wrapped to cfg.labelLines lines, elided, plain text). Hidden rows are dimmed.
// Input is handled by DelegateBehaviour, the tooltip by a PlasmaCore.ToolTipArea whose texts are
// plain text (on Plasma 6.3, where the tooltip has no textFormat, the texts are HTML-escaped
// instead).
//
// Roles arrive as required properties; instance and flow are set by the view, as are view (the
// GridView), cfg, immutable and iconPx.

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
    property int iconPx: Kirigami.Units.iconSizes.large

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

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Kirigami.Units.smallSpacing
        spacing: Kirigami.Units.smallSpacing

        ItemIcon {
            id: itemIcon
            Layout.alignment: Qt.AlignHCenter | Qt.AlignTop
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

        PlasmaComponents3.Label {
            id: label
            objectName: "nameLabel"
            Layout.fillWidth: true
            Layout.fillHeight: true
            text: delegate.name
            textFormat: Text.PlainText
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignTop
            wrapMode: Text.Wrap
            maximumLineCount: {
                const n = Number(delegate.cfg.labelLines);
                return n >= 1 && n <= 3 ? n : 2;
            }
            elide: Text.ElideRight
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
