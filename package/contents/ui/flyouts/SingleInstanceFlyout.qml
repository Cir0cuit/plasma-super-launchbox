// SPDX-License-Identifier: GPL-2.0-or-later
//
// SingleInstanceFlyout — the `singleInstance` interaction: the item is already running.
// Show Output → respond("showLog"); Stop → runs.stop(runId) and cancel the request;
// Restart (default) → respond("restart"); Cancel / Esc / close → cancel.
// data: requestId, key, name, icon, runId, state, startMs.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3

import "../kinds.js" as K

FlyoutDialog {
    id: singleFlyout

    objectName: "SingleInstanceFlyout"

    required property var instance
    required property var flow
    property string requestId
    property string type
    property var data: ({})

    readonly property string name: data && data.name ? String(data.name) : ""

    title: name
    iconName: data && data.icon ? String(data.icon) : "media-playback-start"
    widthUnits: 22
    maxHeightUnits: 12

    function stop() {
        instance.runs.stop(String(data.runId || ""));
        instance.launcher.cancel(requestId);
        close();
    }

    function cancel() {
        instance.launcher.cancel(requestId);
        close();
    }

    contentItem: ColumnLayout {
        PlasmaComponents3.Label {
            objectName: "singleText"
            text: i18nd(K.domain, "%1 is already running (started %2).", singleFlyout.name,
                        new Date(Number(singleFlyout.data.startMs) || 0).toLocaleTimeString(Qt.locale(), Locale.ShortFormat))
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }

    footer: RowLayout {
        PlasmaComponents3.Button {
            objectName: "showLogButton"
            text: i18ndc(K.domain, "@action:button", "Show Output")
            icon.name: "utilities-log-viewer"
            onClicked: {
                // the Launcher ends the request; the log is opened here
                singleFlyout.instance.launcher.respond(singleFlyout.requestId, "showLog", {});
                singleFlyout.flow.showLog(String(singleFlyout.data.key || ""), String(singleFlyout.data.runId || ""));
            }
        }
        PlasmaComponents3.Button {
            objectName: "stopButton"
            text: i18ndc(K.domain, "@action:button", "Stop")
            icon.name: "process-stop"
            onClicked: singleFlyout.stop()
        }
        PlasmaComponents3.Button {
            objectName: "restartButton"
            text: i18ndc(K.domain, "@action:button", "Restart")
            icon.name: "view-refresh"
            highlighted: true
            onClicked: singleFlyout.instance.launcher.respond(singleFlyout.requestId, "restart", {})
        }
        PlasmaComponents3.Button {
            objectName: "cancelButton"
            text: i18ndc(K.domain, "@action:button", "Cancel")
            icon.name: "dialog-cancel"
            onClicked: singleFlyout.cancel()
        }
    }
}
