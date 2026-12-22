// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunningFlyout — the live and recently finished runs of the widget.
//
// One line per unfinished batch (name, "n of m done", failures, Stop Batch), then the rows of
// runs.model: icon, name, the run-state text (or, finished, the outcome), the elapsed time (a 1 s
// timer runs only while the flyout is visible and a run is active), an administrator marker, the
// chain step, "main program ended" with the remaining process count, and the run's error as a
// warning line. Row buttons: Stop (canStop), Force Stop (stopping), Show Output, Dismiss
// (canDismiss). Footer: Stop All, Clear Finished. "Nothing is running." when empty.
//
// Title: "Recent Runs" (view-history, as the header's Recent Runs button) while finished runs are
// listed, "Running Items" only while every row is still running. The row icon is the grid's icon
// of the item (iconSource: override → extracted → metadata → MIME, then iconFallback); the run's
// launch-time theme icon only when the item is no longer in the model.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras

import "../controls"
import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: runningFlyout

    objectName: "RunningFlyout"

    required property var instance
    required property var flow

    property real now: Date.now()
    readonly property int rowCount: instance.runs.model ? (instance.runs.model.count || 0) : 0
    readonly property var batchList: instance.batches ? L.toArray(instance.batches.batches) : []

    readonly property bool listsFinished: (instance.runs.finishedCount || 0) > 0

    title: listsFinished ? i18nd(K.domain, "Recent Runs") : i18nd(K.domain, "Running Items")
    iconName: listsFinished ? "view-history" : "media-playback-start"
    widthUnits: 30
    maxHeightUnits: 28

    function elapsedText(startMs, endMs) {
        if (!(startMs > 0)) {
            return "";
        }
        const end = endMs > 0 ? endMs : now;
        return flow.durationText(Math.max(0, end - startMs));
    }

    property Timer clock: Timer {
        interval: 1000
        repeat: true
        running: runningFlyout.visible && runningFlyout.instance.runs.runningCount > 0
        onTriggered: runningFlyout.now = Date.now()
    }

    contentItem: ColumnLayout {
        spacing: Kirigami.Units.smallSpacing

        Repeater {
            model: runningFlyout.batchList
            delegate: RowLayout {
                required property var modelData
                objectName: "batch-" + modelData.batchId
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true
                Kirigami.Icon {
                    source: "media-playlist-play"
                    Layout.preferredWidth: Kirigami.Units.iconSizes.small
                    Layout.preferredHeight: Kirigami.Units.iconSizes.small
                }
                PlasmaComponents3.Label {
                    text: String(modelData.name || "")
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    font.bold: true
                    Layout.fillWidth: true
                }
                PlasmaComponents3.Label {
                    text: i18nd(K.domain, "%1 of %2 done", Number(modelData.done) || 0, Number(modelData.total) || 0)
                    textFormat: Text.PlainText
                }
                PlasmaComponents3.Label {
                    visible: Number(modelData.failed) > 0
                    text: i18ndp(K.domain, "%1 failed", "%1 failed", Number(modelData.failed) || 0)
                    textFormat: Text.PlainText
                    color: Kirigami.Theme.negativeTextColor
                }
                PlasmaComponents3.Button {
                    objectName: "stopBatchButton"
                    text: i18ndc(K.domain, "@action:button", "Stop Batch")
                    icon.name: "process-stop"
                    onClicked: runningFlyout.instance.batches.stopBatch(String(modelData.batchId))
                }
            }
        }

        PlasmaExtras.PlaceholderMessage {
            objectName: "runsEmpty"
            visible: runningFlyout.rowCount === 0 && runningFlyout.batchList.length === 0
            iconName: runningFlyout.iconName
            text: i18nd(K.domain, "Nothing is running.")
            explanation: i18nd(K.domain, "Programs you start from the widget are listed here while they run, so you can stop them or see their output.")
            Layout.fillWidth: true
        }

        ListView {
            id: runList
            objectName: "runList"
            visible: runningFlyout.rowCount > 0
            model: runningFlyout.instance.runs.model
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            spacing: Kirigami.Units.smallSpacing
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredHeight: Math.min(contentHeight, Kirigami.Units.gridUnit * 20)
            // The Plasma scroll bar is drawn over the content: the rows end before it, so the row
            // buttons on the right stay clickable.
            readonly property real scrollBarReserve: runScrollBar.visible ? runScrollBar.width : 0
            PlasmaComponents3.ScrollBar.vertical: PlasmaComponents3.ScrollBar {
                id: runScrollBar
                objectName: "runScrollBar"
            }

            delegate: ColumnLayout {
                id: runRow
                required property string runId
                required property string itemKey
                required property string itemName
                required property string icon
                required property var model           // "state" role (Item.state exists)
                required property bool root
                required property real startMs
                required property real endMs
                required property bool mainExited
                required property int processCount
                required property int exitCode
                required property string outcome
                required property string outcomeText
                required property int step
                required property int stepCount
                required property bool canStop
                required property bool canDismiss
                required property string errorText

                readonly property string runState: String(model.state || "")
                readonly property bool finished: runState === "finished"
                readonly property var itemRow: runningFlyout.instance.model.get(itemKey) || ({})
                readonly property string iconShown: {
                    const source = String(itemRow.iconSource || "");
                    const fallback = String(itemRow.iconFallback || "");
                    return source !== "" ? source : (fallback !== "" ? fallback : (icon !== "" ? icon : "application-x-executable"));
                }
                readonly property string iconFallback: itemRow.iconFallback ? String(itemRow.iconFallback) : "application-x-executable"

                objectName: "run-" + runId
                width: runList.width - runList.scrollBarReserve
                spacing: 0

                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    Kirigami.Icon {
                        objectName: "runIcon"
                        source: runRow.iconShown
                        fallback: runRow.iconFallback
                        Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                        Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                    }
                    ColumnLayout {
                        spacing: 0
                        Layout.fillWidth: true
                        RowLayout {
                            spacing: Kirigami.Units.smallSpacing
                            Layout.fillWidth: true
                            PlasmaComponents3.Label {
                                text: runRow.itemName
                                textFormat: Text.PlainText
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                            Kirigami.Icon {
                                visible: runRow.root
                                source: "dialog-password"
                                Accessible.name: i18nd(K.domain, "Runs as administrator")
                                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                            }
                        }
                        RowLayout {
                            spacing: Kirigami.Units.smallSpacing
                            Layout.fillWidth: true
                            PlasmaComponents3.Label {
                                objectName: "runState"
                                visible: !runRow.finished
                                text: runningFlyout.flow.runStateText(runRow.runState, 1)
                                textFormat: Text.PlainText
                                font: Kirigami.Theme.smallFont
                            }
                            OutcomeLabel {
                                objectName: "runOutcome"
                                visible: runRow.finished
                                outcome: runRow.outcome
                                text: runRow.outcomeText
                            }
                            PlasmaComponents3.Label {
                                text: runningFlyout.elapsedText(runRow.startMs, runRow.finished ? runRow.endMs : 0)
                                textFormat: Text.PlainText
                                font: Kirigami.Theme.smallFont
                                color: Kirigami.Theme.disabledTextColor
                            }
                            PlasmaComponents3.Label {
                                visible: runRow.stepCount > 0
                                text: i18nd(K.domain, "Step %1 of %2", runRow.step, runRow.stepCount)
                                textFormat: Text.PlainText
                                font: Kirigami.Theme.smallFont
                            }
                            Item {
                                Layout.fillWidth: true
                            }
                        }
                        PlasmaComponents3.Label {
                            objectName: "mainExited"
                            visible: runRow.mainExited && !runRow.finished
                            text: i18ndp(K.domain, "The program itself has ended, but %1 program it started is still running.",
                                         "The program itself has ended, but %1 programs it started are still running.", runRow.processCount)
                            textFormat: Text.PlainText
                            font: Kirigami.Theme.smallFont
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                        }
                    }
                    PlasmaComponents3.ToolButton {
                        objectName: "stopRunButton"
                        visible: runRow.canStop && runRow.runState !== "stopping"
                        icon.name: "process-stop"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Stop")
                        Accessible.name: text
                        PlasmaComponents3.ToolTip.text: text
                        PlasmaComponents3.ToolTip.visible: hovered
                        onClicked: runningFlyout.instance.runs.stop(runRow.runId)
                    }
                    PlasmaComponents3.ToolButton {
                        objectName: "killRunButton"
                        visible: runRow.runState === "stopping"
                        icon.name: "edit-bomb"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Force Stop")
                        Accessible.name: text
                        PlasmaComponents3.ToolTip.text: text
                        PlasmaComponents3.ToolTip.visible: hovered
                        onClicked: runningFlyout.instance.runs.kill(runRow.runId)
                    }
                    PlasmaComponents3.ToolButton {
                        objectName: "runOutputButton"
                        icon.name: "view-list-text"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Show Output")
                        Accessible.name: text
                        PlasmaComponents3.ToolTip.text: text
                        PlasmaComponents3.ToolTip.visible: hovered
                        onClicked: runningFlyout.flow.showLog(runRow.itemKey, runRow.runId)
                    }
                    PlasmaComponents3.ToolButton {
                        objectName: "dismissRunButton"
                        visible: runRow.canDismiss
                        icon.name: "window-close"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Dismiss")
                        Accessible.name: text
                        PlasmaComponents3.ToolTip.text: text
                        PlasmaComponents3.ToolTip.visible: hovered
                        onClicked: runningFlyout.instance.runs.dismiss(runRow.runId)
                    }
                }
                HintMessage {
                    visible: runRow.errorText !== ""
                    type: "warning"
                    text: runRow.errorText
                }
            }
        }
    }

    footer: RowLayout {
        PlasmaComponents3.Button {
            objectName: "stopAllButton"
            enabled: runningFlyout.instance.runs.runningCount > 0
            text: i18ndc(K.domain, "@action:button", "Stop All")
            icon.name: "process-stop"
            onClicked: runningFlyout.instance.runs.stopAll()
        }
        PlasmaComponents3.Button {
            objectName: "clearFinishedButton"
            enabled: runningFlyout.instance.runs.finishedCount > 0
            text: i18ndc(K.domain, "@action:button", "Clear Finished")
            icon.name: "edit-clear-history"
            onClicked: runningFlyout.instance.runs.dismissFinished("")
        }
    }
}
