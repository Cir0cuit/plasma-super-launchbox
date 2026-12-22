// SPDX-License-Identifier: GPL-2.0-or-later
//
// HistoryFlyout — the run history of one item, or of the whole widget.
//
// A HistoryModel over instance.history (itemKey, outcome filter All / Failed / Successful, chain
// steps always for one item and on request for all items, at most 200 rows). For one item a
// summary line gives the run count, the failures and the average duration (parts without data are
// left out); it follows the store's statistics. Rows are grouped by day; each shows the outcome
// icon, the item name (all items), the local time, the duration, the outcome text, an administrator
// marker and the prompted arguments.
// Hover/current buttons: Show Output (when a log or journal entry exists), Run Again (with the same
// prompted arguments; through instance.requestLaunch, source "history"), Copy Command. Footer:
// Clear History… and, for one item, Delete Logs… (both confirmed). Messages when history is off
// or empty. `historyModel` is the HistoryModel by default; tests may set a ListModel instead.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../controls"
import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: historyFlyout

    objectName: "HistoryFlyout"

    required property var instance
    required property var flow
    property string itemKey
    property var cfg: Plasmoid.configuration ?? ({})
    property string outcomeFilter: "all"
    property bool showSteps: false

    /// The rows: a HistoryModel created on first use (tests may set any list model instead).
    property QtObject historyModel: null
    property Component historyModelComponent: Component {
        HistoryModel {
            store: historyFlyout.instance.history
            itemKey: historyFlyout.itemKey
            outcomeFilter: historyFlyout.outcomeFilter
            includeSteps: historyFlyout.itemKey !== "" || historyFlyout.showSteps
            limit: 200
        }
    }
    Component.onCompleted: {
        if (!historyModel && instance.history instanceof HistoryStore) {
            historyModel = historyModelComponent.createObject(historyFlyout);
        }
    }

    readonly property var itemRow: itemKey !== "" ? (instance.model.get(itemKey) || {}) : ({})
    /// Counts the changes of the statistics: stats() is a call and does not notify.
    property int statsRevision: 0
    property Connections statsConnections: Connections {
        target: historyFlyout.instance.history
        function onStatsChanged(keys) {
            const changed = L.toArray(keys);
            if (changed.length === 0 || changed.indexOf(historyFlyout.itemKey) >= 0) {
                historyFlyout.statsRevision++;
            }
        }
    }
    readonly property var stats: statsRevision >= 0 && itemKey !== "" ? (instance.history.stats(itemKey) || {}) : ({})
    readonly property int rowCount: historyModel ? (historyModel.count || 0) : 0
    /// There is something to clear, also when the filter shows none of it.
    readonly property bool hasRecords: rowCount > 0 || (itemKey !== "" ? stats.count > 0 : instance.history.recordCount > 0)

    title: itemKey !== "" && itemRow.name ? String(itemRow.name) : i18nd(K.domain, "History")
    iconName: "view-history"
    widthUnits: 30
    maxHeightUnits: 30

    function summaryText() {
        const parts = [];
        if (stats.count > 0) {
            parts.push(i18ndp(K.domain, "%1 run", "%1 runs", stats.count));
        }
        if (stats.failureCount > 0) {
            parts.push(i18ndp(K.domain, "%1 failed", "%1 failed", stats.failureCount));
        }
        if (stats.avgDurationMs > 0) {
            parts.push(i18nd(K.domain, "average %1", flow.durationText(stats.avgDurationMs)));
        }
        return parts.join(" · ");
    }

    function rowAt(index) {
        return historyModel && index >= 0 ? historyModel.get(index) : null;
    }

    function showOutput(r) {
        flow.showLog(String(r.key), String(r.runId), { runId: String(r.runId), logPath: String(r.logPath || ""),
                                                       journalId: String(r.journalId || ""), startMs: Number(r.startMs) || 0 });
    }

    function runAgain(r) {
        const extra = L.toArray(r.extraArgs).map(a => String(a));
        const options = extra.length > 0 ? { source: "history", args: extra } : { source: "history" };
        if (String(r.itemKind) === "desktop") {
            // the same entry of the launcher as that run: its action, or the main entry ("")
            options.desktopAction = String(r.desktopAction || "");
        }
        instance.requestLaunch(String(r.key), options);
    }

    function clearHistory() {
        flow.confirm(i18nd(K.domain, "Clear History"),
                     itemKey !== "" ? i18nd(K.domain, "Remove the recorded runs of “%1”?", String(itemRow.name || itemKey))
                                    : i18nd(K.domain, "Remove every recorded run of this widget?"),
                     i18ndc(K.domain, "@action:button", "Clear"),
                     () => itemKey !== "" ? instance.history.clear(itemKey) : instance.history.clearAll(), true);
    }

    function deleteLogs() {
        flow.confirm(i18nd(K.domain, "Delete Logs"),
                     i18nd(K.domain, "Delete the saved output of “%1”? The output of running programs is kept.", String(itemRow.name || itemKey)),
                     i18ndc(K.domain, "@action:button", "Delete"),
                     () => instance.logs.clearLogs(itemKey), true);
    }

    contentItem: ColumnLayout {
        spacing: Kirigami.Units.smallSpacing

        RowLayout {
            spacing: Kirigami.Units.smallSpacing
            Layout.fillWidth: true
            PlasmaComponents3.ComboBox {
                objectName: "outcomeFilterBox"
                textRole: "text"
                valueRole: "value"
                model: [
                    { value: "all", text: i18ndc(K.domain, "@item:inlistbox", "All") },
                    { value: "failure", text: i18ndc(K.domain, "@item:inlistbox", "Failed") },
                    { value: "success", text: i18ndc(K.domain, "@item:inlistbox", "Successful") }
                ]
                Component.onCompleted: currentIndex = indexOfValue(historyFlyout.outcomeFilter)
                onActivated: historyFlyout.outcomeFilter = currentValue
            }
            PlasmaComponents3.CheckBox {
                objectName: "stepsBox"
                visible: historyFlyout.itemKey === ""
                text: i18ndc(K.domain, "@option:check", "Show Chain Steps")
                checked: historyFlyout.showSteps
                onToggled: historyFlyout.showSteps = checked
            }
            Item {
                Layout.fillWidth: true
            }
        }
        PlasmaComponents3.Label {
            objectName: "historySummary"
            visible: historyFlyout.itemKey !== "" && text !== ""
            text: historyFlyout.itemKey !== "" ? historyFlyout.summaryText() : ""
            textFormat: Text.PlainText
            color: Kirigami.Theme.disabledTextColor
            Layout.fillWidth: true
        }

        PlasmaExtras.PlaceholderMessage {
            objectName: "historyEmpty"
            visible: historyFlyout.rowCount === 0
            iconName: "view-history"
            text: historyFlyout.cfg.historyEnabled === false ? i18nd(K.domain, "History is turned off in the settings.")
                  : historyFlyout.outcomeFilter === "failure" ? i18nd(K.domain, "No failed runs.")
                  : historyFlyout.outcomeFilter === "success" ? i18nd(K.domain, "No successful runs.")
                  : i18nd(K.domain, "No runs recorded yet.")
            explanation: historyFlyout.cfg.historyEnabled === false ? i18nd(K.domain, "Turn it on in the settings, on the page “Shortcuts and KRunner”.")
                         : historyFlyout.outcomeFilter !== "all" ? ""
                         : i18nd(K.domain, "Every run is listed here when it ends, with how long it took and whether it succeeded.")
            Layout.fillWidth: true
        }

        ListView {
            id: historyList
            objectName: "historyList"
            visible: historyFlyout.rowCount > 0
            model: historyFlyout.historyModel
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            currentIndex: -1
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredHeight: Kirigami.Units.gridUnit * 20
            // The Plasma scroll bar is drawn over the content: the rows end before it.
            readonly property real scrollBarReserve: historyScrollBar.visible ? historyScrollBar.width : 0
            PlasmaComponents3.ScrollBar.vertical: PlasmaComponents3.ScrollBar {
                id: historyScrollBar
                objectName: "historyScrollBar"
            }

            delegate: ColumnLayout {
                id: historyRow
                required property int index
                required property string runId
                required property string key
                required property string name
                required property bool root
                required property real startMs
                required property real durationMs
                required property string outcome
                required property int exitCode
                required property var model           // for the "signal" role (a QML keyword)
                required property string detail
                required property var argv
                required property var extraArgs
                required property bool logExists
                required property string journalId

                readonly property var previous: index > 0 ? historyFlyout.rowAt(index - 1) : null
                readonly property bool newDay: !previous || L.dayKey(previous.startMs) !== L.dayKey(startMs)
                readonly property bool hovered: rowHover.hovered || ListView.isCurrentItem
                readonly property var argsList: L.toArray(extraArgs).map(a => String(a))

                width: historyList.width - historyList.scrollBarReserve
                spacing: 0

                PlasmaExtras.ListSectionHeader {
                    objectName: "dayHeader"
                    visible: historyRow.newDay
                    text: new Date(historyRow.startMs).toLocaleDateString(Qt.locale(), Locale.LongFormat)
                    Layout.fillWidth: true
                }
                Item {
                    implicitHeight: rowLayout.implicitHeight + Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    HoverHandler {
                        id: rowHover
                    }
                    TapHandler {
                        onTapped: historyList.currentIndex = historyRow.index
                    }

                    RowLayout {
                        id: rowLayout
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: Kirigami.Units.smallSpacing

                        OutcomeLabel {
                            iconOnly: true
                            outcome: historyRow.outcome
                            text: historyFlyout.instance.runs.outcomeText(historyRow.outcome, historyRow.exitCode, Number(historyRow.model.signal) || 0, historyRow.detail)
                        }
                        ColumnLayout {
                            spacing: 0
                            Layout.fillWidth: true
                            RowLayout {
                                spacing: Kirigami.Units.smallSpacing
                                Layout.fillWidth: true
                                PlasmaComponents3.Label {
                                    visible: historyFlyout.itemKey === ""
                                    text: historyRow.name
                                    textFormat: Text.PlainText
                                    elide: Text.ElideRight
                                    font.bold: true
                                    Layout.maximumWidth: Kirigami.Units.gridUnit * 10
                                }
                                PlasmaComponents3.Label {
                                    text: historyFlyout.flow.timeText(historyRow.startMs)
                                    textFormat: Text.PlainText
                                }
                                PlasmaComponents3.Label {
                                    visible: historyRow.durationMs >= 0
                                    text: historyFlyout.flow.durationText(historyRow.durationMs)
                                    textFormat: Text.PlainText
                                    color: Kirigami.Theme.disabledTextColor
                                }
                                PlasmaComponents3.Label {
                                    objectName: "historyOutcome"
                                    text: historyFlyout.instance.runs.outcomeText(historyRow.outcome, historyRow.exitCode, Number(historyRow.model.signal) || 0, historyRow.detail)
                                    textFormat: Text.PlainText
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                                Kirigami.Icon {
                                    visible: historyRow.root
                                    source: "dialog-password"
                                    Accessible.name: i18nd(K.domain, "Runs as administrator")
                                    Layout.preferredWidth: Kirigami.Units.iconSizes.small
                                    Layout.preferredHeight: Kirigami.Units.iconSizes.small
                                }
                            }
                            PlasmaComponents3.Label {
                                visible: historyRow.argsList.length > 0
                                text: L.shellQuote(historyRow.argsList)
                                textFormat: Text.PlainText
                                font: Kirigami.Theme.smallFont
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                        }
                        PlasmaComponents3.ToolButton {
                            objectName: "historyShowOutput"
                            visible: historyRow.hovered && (historyRow.logExists || historyRow.journalId !== "")
                            icon.name: "view-list-text"
                            display: PlasmaComponents3.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Show Output")
                            Accessible.name: text
                            PlasmaComponents3.ToolTip.text: text
                            PlasmaComponents3.ToolTip.visible: hovered
                            onClicked: historyFlyout.showOutput(historyFlyout.rowAt(historyRow.index))
                        }
                        PlasmaComponents3.ToolButton {
                            objectName: "historyRunAgain"
                            visible: historyRow.hovered && historyRow.key !== "" && historyFlyout.instance.model.contains(historyRow.key)
                            icon.name: "media-playback-start"
                            display: PlasmaComponents3.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Run Again")
                            Accessible.name: text
                            PlasmaComponents3.ToolTip.text: text
                            PlasmaComponents3.ToolTip.visible: hovered
                            onClicked: historyFlyout.runAgain(historyFlyout.rowAt(historyRow.index))
                        }
                        PlasmaComponents3.ToolButton {
                            objectName: "historyCopy"
                            visible: historyRow.hovered && L.toArray(historyRow.argv).length > 0
                            icon.name: "edit-copy"
                            display: PlasmaComponents3.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Copy Command")
                            Accessible.name: text
                            PlasmaComponents3.ToolTip.text: text
                            PlasmaComponents3.ToolTip.visible: hovered
                            onClicked: historyFlyout.instance.copyText(L.shellQuote(L.toArray(historyRow.argv).map(a => String(a))))
                        }
                    }
                }
            }
        }
    }

    footer: RowLayout {
        PlasmaComponents3.Button {
            objectName: "clearHistoryButton"
            enabled: historyFlyout.hasRecords
            text: i18ndc(K.domain, "@action:button", "Clear History…")
            icon.name: "edit-clear-history"
            onClicked: historyFlyout.clearHistory()
        }
        PlasmaComponents3.Button {
            objectName: "deleteLogsButton"
            visible: historyFlyout.itemKey !== ""
            text: i18ndc(K.domain, "@action:button", "Delete Logs…")
            icon.name: "edit-delete"
            onClicked: historyFlyout.deleteLogs()
        }
    }
}
