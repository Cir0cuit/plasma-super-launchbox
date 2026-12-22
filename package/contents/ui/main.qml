// SPDX-License-Identifier: GPL-2.0-or-later
//
// main.qml — root of the widget: representations, panel icon, badge, tooltip, contextual actions.
//
// Does not import the core module: Services.qml (instance, LaunchFlow, shortcuts) is
// loaded by a Loader, so an install without the C++ modules shows an explanation instead of an
// empty widget. preferredRepresentation is not set: Plasma shows the full view on the desktop and
// in plasmawindowed, the default compact icon (with badgeText on 6.4+ and drag-hover expand) in a
// panel; a desktop widget shrunk below 10 × 8 grid units becomes an icon with a popup. The size
// hints of the full representation are constants in grid units, never bound to content.
// Features newer than the Plasma 6.3 floor are used through feature tests (badgeText).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.plasmoid
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.extras as PlasmaExtras

import "kinds.js" as K

PlasmoidItem {
    id: root

    readonly property var services: servicesLoader.status === Loader.Ready ? servicesLoader.item : null   // null when the module is missing
    readonly property var instance: services ? services.instance : null
    readonly property bool backendOk: services !== null && services.apiOk
    readonly property int runningCount: backendOk ? instance.runs.runningCount : 0
    // the launch requests count only once the instance is ready
    readonly property int pendingCount: backendOk && instance.ready && instance.launcher ? instance.launcher.pending.length : 0
    readonly property bool moduleMissing: servicesLoader.status === Loader.Error
    readonly property string placeholderText: moduleMissing ? i18nd(K.domain, "Super Launchbox needs its system components")
                                            : !backendOk ? i18nd(K.domain, "Super Launchbox components do not match")
                                            : ""
    readonly property string placeholderExplanation: moduleMissing
        ? i18nd(K.domain, "The widget is installed, but the part of Super Launchbox that is installed for the whole system is missing. Install it with the install script from the project page on GitHub, then restart Plasma.")
        : i18nd(K.domain, "The part of Super Launchbox installed for the whole system belongs to another version of this widget. Install this version again with its install script, then restart Plasma.")

    Plasmoid.icon: Plasmoid.configuration.panelIcon !== "" ? Plasmoid.configuration.panelIcon
                                                         : "io.github.cir0cuit.superlaunchbox"
    Plasmoid.backgroundHints: PlasmaCore.Types.DefaultBackground | PlasmaCore.Types.ConfigurableBackground
    Plasmoid.busy: backendOk && instance.scanning && instance.model.count === 0
    Plasmoid.status: !backendOk ? PlasmaCore.Types.PassiveStatus
                   : pendingCount > 0 ? PlasmaCore.Types.NeedsAttentionStatus
                   : runningCount > 0 ? PlasmaCore.Types.ActiveStatus : PlasmaCore.Types.PassiveStatus
    switchWidth: Kirigami.Units.gridUnit * 10
    switchHeight: Kirigami.Units.gridUnit * 8
    expandedOnDragHover: true
    toolTipMainText: Plasmoid.title
    toolTipSubText: !backendOk ? placeholderText
                  : runningCount > 0 ? i18ndp(K.domain, "%1 item running", "%1 items running", runningCount)
                  : pendingCount > 0 ? i18ndp(K.domain, "%1 item waits for an answer", "%1 items wait for an answer", pendingCount)
                  : ""

    Binding {                                                                   // 6.4+ only
        target: root
        property: "badgeText"
        when: "badgeText" in root
        value: (Plasmoid.configuration.panelBadge && root.runningCount > 0) ? String(root.runningCount) : ""
    }

    // The view behind a Loader; a placeholder when the backend is missing or does not match.
    fullRepresentation: Loader {
        id: fullLoader
        Layout.minimumWidth: Kirigami.Units.gridUnit * 12
        Layout.minimumHeight: Kirigami.Units.gridUnit * 10
        Layout.preferredWidth: Plasmoid.formFactor === PlasmaCore.Types.Vertical ? Kirigami.Units.gridUnit * 22 : Kirigami.Units.gridUnit * 28
        Layout.preferredHeight: Kirigami.Units.gridUnit * 22
        focus: true

        Component.onCompleted: update()
        Connections {
            target: root
            function onBackendOkChanged() {
                fullLoader.update();
            }
        }
        function update() {
            if (root.backendOk) {
                setSource("LaunchboxView.qml", { instance: root.instance, flow: root.services.flow, plasmoidItem: root });
            } else {
                source = "";
                sourceComponent = placeholderComponent;
            }
        }
    }

    Component {
        id: placeholderComponent
        Item {
            // The widget's own icon, system-run when the icon theme does not have it (the
            // widget installed without its data files).
            Kirigami.Icon {
                id: ownIcon
                source: "io.github.cir0cuit.superlaunchbox"
                visible: false
            }
            PlasmaExtras.PlaceholderMessage {
                objectName: "backendMissing"
                anchors.centerIn: parent
                width: parent.width - Kirigami.Units.gridUnit * 2
                iconName: ownIcon.valid ? "io.github.cir0cuit.superlaunchbox" : "system-run"
                text: root.placeholderText
                explanation: root.placeholderExplanation
                visible: root.placeholderText !== ""
                // The widget alone (from Get New Widgets) cannot install the system part: the
                // button leads to the steps that do.
                helpfulAction: QQC2.Action {
                    icon.name: "internet-services"
                    text: i18nd(K.domain, "Open the Installation Steps")
                    onTriggered: Qt.openUrlExternally("https://github.com/Cir0cuit/plasma-super-launchbox#install")
                }
            }
        }
    }

    // Services live for the whole widget.
    Loader {
        id: servicesLoader
        Component.onCompleted: setSource("Services.qml", { plasmoidItem: root })
    }

    Plasmoid.contextualActions: [
        PlasmaCore.Action {
            text: i18ndc(K.domain, "@action:inmenu", "Add Files…")
            icon.name: "list-add"
            visible: root.backendOk && !Plasmoid.immutable
            onTriggered: root.services.flow.addFiles()
        },
        PlasmaCore.Action {
            text: i18ndc(K.domain, "@action:inmenu", "Rescan Folders")
            icon.name: "view-refresh"
            visible: root.backendOk
            onTriggered: root.instance.rescan("")
        },
        PlasmaCore.Action {
            text: i18ndc(K.domain, "@action:inmenu", "Recent Runs…")
            icon.name: "media-playback-start"
            visible: root.backendOk
            onTriggered: root.services.flow.showRuns()
        },
        PlasmaCore.Action {
            text: i18ndc(K.domain, "@action:inmenu", "History…")
            icon.name: "view-history"
            visible: root.backendOk
            onTriggered: root.services.flow.showHistory("")
        },
        PlasmaCore.Action {
            text: i18ndc(K.domain, "@action:inmenu", "Stop All Running")
            icon.name: "process-stop"
            visible: root.backendOk
            enabled: root.runningCount > 0
            onTriggered: root.instance.runs.stopAll()
        }
    ]

    function focusSearch() {
        const view = root.fullRepresentationItem ? root.fullRepresentationItem.item : null;
        if (view && view.focusSearch) {
            view.focusSearch();
        }
    }

    function focusOpened() {
        const view = root.fullRepresentationItem ? root.fullRepresentationItem.item : null;
        if (view && view.focusOpened) {
            view.focusOpened();
        }
    }

    // The widget's own shortcut. In a panel Plasma toggles the popup; on the desktop the
    // search field takes the focus. The popup takes the focus when it opens (Plasma 6.5+): the
    // search field, or the items while the search bar is switched off.
    Connections {
        target: Plasmoid
        function onActivated() {
            if (Plasmoid.formFactor !== PlasmaCore.Types.Horizontal && Plasmoid.formFactor !== PlasmaCore.Types.Vertical) {
                root.focusSearch();
            }
        }
    }
    onExpandedChanged: {
        if (root.expanded) {
            Qt.callLater(root.focusOpened);
        }
    }
}
