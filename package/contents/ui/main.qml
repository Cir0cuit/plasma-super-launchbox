// SPDX-License-Identifier: GPL-2.0-or-later
//
// main.qml — root of the widget: representations, panel icon, badge, tooltip, contextual actions.
//
// Does not import the core module: BackendLoader loads it, and Services.qml (instance, LaunchFlow,
// shortcuts) follows when that worked. Until then the widget says what is missing, or that the
// modules are being compiled again after a system upgrade, and continues by itself.
// preferredRepresentation is not set: Plasma shows the full view on the desktop and in plasmawindowed,
// the default compact icon (with badgeText on 6.4+ and drag-hover expand) in a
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

    readonly property var services: servicesLoader.status === Loader.Ready ? servicesLoader.item : null   // null until the modules are loaded
    readonly property var instance: services ? services.instance : null
    readonly property bool backendOk: services !== null && instance !== null
    readonly property int runningCount: backendOk ? instance.runs.runningCount : 0
    // the launch requests count only once the instance is ready
    readonly property int pendingCount: backendOk && instance.ready && instance.launcher ? instance.launcher.pending.length : 0
    /// BackendLoader's state; "broken" when the modules are there but a file of the package does not load.
    readonly property string backendState: servicesLoader.status === Loader.Error ? "broken" : backend.state
    readonly property bool packagesMissing: backendState === "failed" && backend.installCommand !== ""
    /// The full view says what is going on: Plasma's busy indicator would cover the text.
    readonly property bool placeholderShown: fullRepresentationItem !== null && fullRepresentationItem.visible
    readonly property string placeholderText: {
        if (backendOk) {
            return "";
        }
        switch (backendState) {
        case "checking":
        case "ready":
            return i18nd(K.domain, "Starting…");
        case "building":
            return i18nd(K.domain, "Rebuilding for this system…");
        case "failed":
            return packagesMissing ? i18nd(K.domain, "Super Launchbox needs packages to rebuild itself")
                                   : i18nd(K.domain, "Super Launchbox could not rebuild itself");
        case "mismatch":
            return i18nd(K.domain, "Super Launchbox components do not match");
        case "broken":
            return i18nd(K.domain, "Super Launchbox cannot start");
        }
        return i18nd(K.domain, "Super Launchbox needs its system components");
    }
    readonly property string placeholderExplanation: {
        if (backendOk) {
            return "";
        }
        switch (backendState) {
        case "checking":
        case "ready":
            return "";
        case "building":
            return i18nd(K.domain, "Qt or the KDE libraries have changed, so a part of Super Launchbox is compiled again. This can take a few minutes. The items then appear by themselves.");
        case "failed":
            if (packagesMissing) {
                return i18nd(K.domain, "Qt or the KDE libraries have changed, and a package that is needed to compile a part of Super Launchbox again is not installed. Run this command, then log out and in again:")
                       + "\n\n" + backend.installCommand;
            }
            if (backend.problem === "tools") {
                return i18nd(K.domain, "Qt or the KDE libraries have changed, and a part of Super Launchbox has to be compiled again. These programs are missing for that: %1. Install them, then log out and in again.", backend.missing);
            }
            if (backend.problem === "interrupted") {
                return i18nd(K.domain, "The build was interrupted. It starts again at the next login.");
            }
            return i18nd(K.domain, "Qt or the KDE libraries have changed, and compiling a part of Super Launchbox again failed. Install its current version with the install script. The reason is in %1.", backend.logFile);
        case "mismatch":
            return i18nd(K.domain, "The compiled part of Super Launchbox belongs to another version of this widget. Install the current version with its install script, then restart Plasma.");
        case "broken":
            return i18nd(K.domain, "A file of the widget cannot be loaded, usually because a package it needs is not installed. Install the packages and the current version as described on the project page, then restart Plasma. Plasma's log names the reason.");
        }
        return i18nd(K.domain, "The compiled part of Super Launchbox is not installed, or it no longer fits this system after an upgrade. Install it with the install script from the project page on GitHub. The items then appear by themselves.");
    }

    Plasmoid.icon: Plasmoid.configuration.panelIcon !== "" ? Plasmoid.configuration.panelIcon
                                                         : "io.github.cir0cuit.superlaunchbox"
    Plasmoid.backgroundHints: PlasmaCore.Types.DefaultBackground | PlasmaCore.Types.ConfigurableBackground
    Plasmoid.busy: backendOk ? instance.scanning && instance.model.count === 0
                             : (backendState === "checking" || backendState === "building") && !placeholderShown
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

    // The view behind a Loader; a placeholder while the backend is not there.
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
                // From services itself: this runs as soon as backendOk changes, before every binding has followed.
                const services = root.services;
                setSource("LaunchboxView.qml", { instance: services.instance, flow: services.flow, plasmoidItem: root,
                                                    modulesOutdated: services.modulesOutdated });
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
            QQC2.Action {
                id: openSteps
                icon.name: "internet-services"
                text: i18nd(K.domain, "Open the Installation Steps")
                onTriggered: Qt.openUrlExternally("https://github.com/Cir0cuit/plasma-super-launchbox#install")
            }
            QQC2.Action {
                id: copyCommand
                icon.name: "edit-copy"
                text: i18nd(K.domain, "Copy the Command")
                onTriggered: {
                    clipboard.text = root.backend.installCommand;
                    clipboard.selectAll();
                    clipboard.copy();
                }
            }
            TextEdit { // the clipboard without the compiled part
                id: clipboard
                visible: false
            }
            // The package command is long: it scrolls where the widget is too small for it.
            Flickable {
                id: scroller
                anchors.fill: parent
                contentWidth: width
                contentHeight: Math.max(message.implicitHeight + Kirigami.Units.gridUnit, height)
                interactive: contentHeight > height
                boundsBehavior: Flickable.StopAtBounds
                clip: true
                QQC2.ScrollBar.vertical: QQC2.ScrollBar {}

                Item {
                    width: scroller.width
                    height: scroller.contentHeight

                    PlasmaExtras.PlaceholderMessage {
                        id: message
                        objectName: "backendMissing"
                        anchors.centerIn: parent
                        width: parent.width - Kirigami.Units.gridUnit * 3 // clear of the scroll bar
                        iconName: scroller.height < Kirigami.Units.gridUnit * 18 ? ""
                                : ownIcon.valid ? "io.github.cir0cuit.superlaunchbox" : "system-run"
                        text: root.placeholderText
                        explanation: root.placeholderExplanation
                        visible: root.placeholderText !== ""
                        // The widget alone (from Get New Widgets) cannot install the compiled part: the
                        // button leads to the steps that do.
                        helpfulAction: ["checking", "ready", "building"].includes(root.backendState) ? null
                                     : root.packagesMissing ? copyCommand : openSteps
                    }
                }
            }
        }
    }

    readonly property BackendLoader backend: BackendLoader {
        onReadyChanged: root.startServices()
    }
    Component.onCompleted: startServices()

    /// The user has removed the widget. Services.qml may be created after that, while Plasma still offers to
    /// undo it, and Plasmoid.destroyed cannot be read later.
    property bool removing: false
    Connections {
        target: Plasmoid
        function onDestroyedChanged(destroyed) {
            root.removing = destroyed;
        }
    }

    // Services live for the whole widget, from the moment the modules are loaded.
    Loader {
        id: servicesLoader
    }

    function startServices() {
        if (backend.ready && servicesLoader.status === Loader.Null) {
            servicesLoader.setSource("Services.qml", { plasmoidItem: root, backend: backend });
        }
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
