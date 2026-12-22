// SPDX-License-Identifier: GPL-2.0-or-later
//
// LogFlyout — the live output viewer of one item.
//
// Sources, newest first, rebuilt on open and whenever a run of this key is added, changes state or
// finishes, and when the item's logs change: the rows of runs.model with this item key (exact
// comparison; a bounded list, finishedRunsKept), the log files of logs.logFiles(key) whose run is
// not listed yet, the history row's source given as extraSource, and the login unit's output
// (login.state(key) with logPath or journalId). The selection is runId when listed, else the first
// active source, else the first.
//
// The viewer is a LogTail (C++: tails the file, or journalctl for journal sources) shown in a
// ListView of plain-text lines in the fixed-width font (meta lines dimmed); it sticks to the end
// while the user is at the end. Toolbar: source, Follow (active sources), Load Earlier (truncated
// file sources), Show Header, Wrap Lines, Copy All, Open in Editor (file sources), Clear View, Stop
// (active sources). Follow, Open in Editor and Stop are disabled, not hidden, when they do not apply:
// a run that ends while the pointer is on Stop must not move Clear View under it. Messages replace
// the list when there is nothing to show. While open, flow.viewingRunId is the selected run (so its
// exit notification is not shown); "" on close and while the panel popup around the viewer is closed.
//
// `tail` is the LogTail by default; tests may set any object with the same members.

import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras

import io.github.cir0cuit.superlaunchbox.core

import "../layout.js" as L
import "../kinds.js" as K

FlyoutDialog {
    id: logFlyout

    objectName: "LogFlyout"

    required property var instance
    required property var flow
    property string key
    property string runId
    property var extraSource: null

    /// [{runId, logPath, journalId, active, mode, startMs, label, state, outcome, kind}]
    property var sources: []
    property int currentIndex: -1
    readonly property var source: currentIndex >= 0 && currentIndex < sources.length ? sources[currentIndex] : null
    property bool followOn: true
    property bool showHeader: false
    property bool wrapLines: true
    /// The run whose lines "Clear View" emptied on purpose (for the empty-view text); "" with another source.
    property string clearedRunId: ""
    readonly property bool viewCleared: clearedRunId !== "" && source !== null && source.runId === clearedRunId
    /// Really on screen: a flyout inside the panel popup stays `visible` while that popup is closed.
    readonly property bool onScreen: visible && (!inPopup || !flow.plasmoidItem || flow.plasmoidItem.expanded === true)

    /// The tail model (LogTail unless a test replaced it).
    property QtObject tail: defaultTail
    property LogTail defaultTail: LogTail {
        maxLines: 5000
    }

    readonly property string itemName: {
        const row = key !== "" ? instance.model.get(key) : null;
        return row && row.name ? String(row.name) : "";
    }

    title: itemName !== "" ? i18nd(K.domain, "Output of %1", itemName) : i18nd(K.domain, "Output")
    iconName: "utilities-log-viewer"
    widthUnits: 40
    maxHeightUnits: 28

    /// The message shown instead of the lines, "" when the lines are shown.
    readonly property string message: {
        if (sources.length === 0) {
            return i18nd(K.domain, "Nothing recorded yet. The output of a run appears here, unless it ran in a terminal window.");
        }
        const s = source;
        if (!s) {
            return "";
        }
        if (s.logPath === "" && s.journalId === "") {
            return s.mode === "terminal" ? i18nd(K.domain, "This run was in a terminal window, so its output was shown there and not saved.")
                                         : i18nd(K.domain, "The output of this run was not saved (its settings say “Not saved”).");
        }
        const err = tail ? String(tail.errorText || "") : "";
        if (err === "missing") {
            return i18nd(K.domain, "The log file no longer exists.");
        }
        if (err === "permission") {
            return i18nd(K.domain, "The log file cannot be read.");
        }
        if (err === "journalctl") {
            return i18nd(K.domain, "This output is in the system log, but the program that reads it (journalctl) is not installed.");
        }
        return "";
    }

    function sourceLabel(s) {
        const when = s.startMs > 0 ? flow.timeText(s.startMs) : "";
        let state = "";
        if (s.runId === "login") {
            state = i18nd(K.domain, "At login");
        } else if (s.active) {
            state = flow.runStateText(s.state || "running", 1);
        } else if (s.outcomeText) {
            state = s.outcomeText;
        } else if (s.outcome) {
            state = instance.runs.outcomeText(s.outcome, s.exitCode !== undefined ? s.exitCode : -1, s.signal || 0, s.detail || "");
        }
        if (when === "") {
            return state;
        }
        return state !== "" ? i18nd(K.domain, "%1 · %2", when, state) : when;
    }

    function rebuild() {
        const out = [];
        const seen = {};
        const model = instance.runs.model;
        const n = model ? model.count : 0;
        for (let i = 0; i < n; ++i) {
            const r = model.get(i);
            if (!r || r.itemKey !== key) {
                continue;
            }
            seen[r.runId] = true;
            out.push({
                runId: String(r.runId), logPath: String(r.logPath || ""), journalId: String(r.journalId || ""),
                active: r.state !== "finished", mode: String(r.mode || ""), startMs: Number(r.startMs) || 0,
                state: String(r.state || ""), outcome: String(r.outcome || ""), outcomeText: String(r.outcomeText || ""),
                exitCode: r.exitCode, signal: r.signal, detail: r.detail
            });
        }
        for (const f of L.toArray(instance.logs.logFiles(key))) {
            if (!f || seen[f.runId]) {
                continue;
            }
            seen[f.runId] = true;
            out.push({ runId: String(f.runId || ""), logPath: String(f.path || ""), journalId: "", active: f.active === true,
                       mode: "", startMs: Number(f.startMs) || 0, state: "", outcome: "" });
        }
        if (extraSource && extraSource.runId !== undefined && !seen[extraSource.runId]) {
            seen[extraSource.runId] = true;
            out.push({ runId: String(extraSource.runId || ""), logPath: String(extraSource.logPath || ""),
                       journalId: String(extraSource.journalId || ""), active: false, mode: "",
                       startMs: Number(extraSource.startMs) || 0, state: "", outcome: "" });
        }
        out.sort((a, b) => b.startMs - a.startMs);
        const login = instance.login.state(key) || {};
        if (login.logPath || login.journalId) {
            out.push({ runId: "login", logPath: String(login.logPath || ""), journalId: String(login.journalId || ""),
                       active: login.state === "active", mode: "", startMs: 0, state: "", outcome: "" });
        }
        for (const s of out) {
            s.label = sourceLabel(s);
        }
        const previous = source ? source.runId : runId;
        sources = out;
        let index = out.findIndex(s => s.runId === previous && previous !== "");
        if (index < 0) {
            index = out.findIndex(s => s.active);
        }
        if (index < 0 && out.length > 0) {
            index = 0;
        }
        currentIndex = index;
        updateViewing();
    }

    function updateViewing() {
        if (!onScreen) {
            return;
        }
        const s = source;
        flow.viewingRunId = s && s.runId !== "login" && !String(s.runId).startsWith("history") ? s.runId : "";
    }

    onOpened: {
        rebuild();
        updateViewing();
    }
    onOnScreenChanged: {
        if (!onScreen) {
            flow.viewingRunId = "";
        } else {
            updateViewing();
        }
    }
    onSourceChanged: {
        if (!source || source.runId !== clearedRunId) {
            clearedRunId = "";      // choosing the run again reads its output again
        }
        updateViewing();
    }
    Component.onDestruction: {
        if (flow) {
            flow.viewingRunId = "";
        }
    }

    property Binding pathBinding: Binding {
        target: logFlyout.tail
        property: "path"
        value: logFlyout.source ? logFlyout.source.logPath : ""
    }
    property Binding journalBinding: Binding {
        target: logFlyout.tail
        property: "journalId"
        value: logFlyout.source && logFlyout.source.logPath === "" ? logFlyout.source.journalId : ""
    }
    property Binding followBinding: Binding {
        target: logFlyout.tail
        property: "follow"
        value: logFlyout.source !== null && logFlyout.source.active && logFlyout.followOn
    }
    property Binding metaBinding: Binding {
        target: logFlyout.tail
        property: "hideMeta"
        value: !logFlyout.showHeader
    }

    property Connections runConnections: Connections {
        target: logFlyout.instance.runs
        function onRunAdded(runId, itemKey) {
            if (itemKey === logFlyout.key) {
                logFlyout.rebuild();
            }
        }
        function onRunStateChanged(runId, state) {
            if (logFlyout.sources.some(s => s.runId === runId) || logFlyout.instance.runs.run(runId).itemKey === logFlyout.key) {
                logFlyout.rebuild();
            }
        }
        function onRunFinished(runId, itemKey, outcome, exitCode) {
            if (itemKey === logFlyout.key) {
                logFlyout.rebuild();
            }
        }
    }
    property Connections logConnections: Connections {
        target: logFlyout.instance.logs
        function onLogsChanged(itemId) {
            logFlyout.rebuild();
        }
    }
    property Connections tailConnections: Connections {
        target: logFlyout.tail
        ignoreUnknownSignals: true
        function onLinesAppended(first, last) {
            if (!lineScrollBar.pressed && (lineView.atYEnd || lineView.stick)) {
                Qt.callLater(lineView.positionViewAtEnd);
            }
        }
        function onReset() {
            Qt.callLater(lineView.positionViewAtEnd);
        }
    }

    contentItem: ColumnLayout {
        spacing: Kirigami.Units.smallSpacing

        RowLayout {
            objectName: "logToolbar"
            spacing: Kirigami.Units.smallSpacing
            Layout.fillWidth: true

            PlasmaComponents3.ComboBox {
                id: sourceBox
                objectName: "sourceBox"
                model: logFlyout.sources
                textRole: "label"
                currentIndex: logFlyout.currentIndex
                visible: logFlyout.sources.length > 0
                Layout.fillWidth: true
                // a new model puts the box on its first entry; the flyout's index may not change then
                onModelChanged: currentIndex = Qt.binding(() => logFlyout.currentIndex)
                onActivated: index => logFlyout.currentIndex = index
            }
            Item {
                // keeps the buttons at the right end while there is no source box
                visible: !sourceBox.visible
                Layout.fillWidth: true
            }
            PlasmaComponents3.ToolButton {
                objectName: "followButton"
                enabled: logFlyout.source !== null && logFlyout.source.active
                checkable: true
                checked: logFlyout.followOn
                icon.name: "go-bottom"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Follow")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                onToggled: logFlyout.followOn = checked
            }
            PlasmaComponents3.ToolButton {
                objectName: "loadEarlierButton"
                visible: logFlyout.tail !== null && logFlyout.tail.truncated === true && logFlyout.source !== null && logFlyout.source.logPath !== ""
                icon.name: "go-top"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Load Earlier")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                onClicked: logFlyout.tail.loadEarlier()
            }
            PlasmaComponents3.ToolButton {
                objectName: "headerButton"
                checkable: true
                checked: logFlyout.showHeader
                icon.name: "documentinfo"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Show Header")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                onToggled: logFlyout.showHeader = checked
            }
            PlasmaComponents3.ToolButton {
                objectName: "wrapButton"
                checkable: true
                checked: logFlyout.wrapLines
                icon.name: "format-text-wrap"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Wrap Lines")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                onToggled: logFlyout.wrapLines = checked
            }
            PlasmaComponents3.ToolButton {
                objectName: "copyAllButton"
                icon.name: "edit-copy"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Copy All")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                enabled: logFlyout.tail !== null
                onClicked: logFlyout.instance.copyText(logFlyout.tail.allText())
            }
            PlasmaComponents3.ToolButton {
                objectName: "openEditorButton"
                enabled: logFlyout.source !== null && logFlyout.source.logPath !== ""
                icon.name: "document-open"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Open in Editor")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                onClicked: logFlyout.instance.openFile(logFlyout.source.logPath)
            }
            PlasmaComponents3.ToolButton {
                objectName: "clearButton"
                icon.name: "edit-clear-history"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Clear View")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                enabled: logFlyout.tail !== null
                onClicked: {
                    logFlyout.tail.clearView();
                    logFlyout.clearedRunId = logFlyout.source ? logFlyout.source.runId : "";
                }
            }
            PlasmaComponents3.ToolButton {
                objectName: "stopButton"
                enabled: logFlyout.source !== null && logFlyout.source.active && logFlyout.source.runId !== "login"
                icon.name: "process-stop"
                display: PlasmaComponents3.AbstractButton.IconOnly
                text: i18ndc(K.domain, "@action:button", "Stop")
                Accessible.name: text
                PlasmaComponents3.ToolTip.text: text
                PlasmaComponents3.ToolTip.visible: hovered
                onClicked: logFlyout.instance.runs.stop(logFlyout.source.runId)
            }
        }

        PlasmaExtras.PlaceholderMessage {
            objectName: "logMessage"
            visible: logFlyout.message !== ""
            text: logFlyout.message
            iconName: "utilities-log-viewer"
            Layout.fillWidth: true
            Layout.preferredHeight: implicitHeight
        }

        ListView {
            id: lineView
            objectName: "logLines"
            property bool stick: true
            visible: logFlyout.message === ""
            model: logFlyout.tail
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredHeight: Kirigami.Units.gridUnit * 20
            // The Plasma scroll bar is drawn over the content: the lines end before it.
            readonly property real scrollBarReserve: lineScrollBar.visible ? lineScrollBar.width : 0
            PlasmaComponents3.ScrollBar.vertical: PlasmaComponents3.ScrollBar {
                id: lineScrollBar
                objectName: "lineScrollBar"
                // dragging the bar is no movement of the view
                onPressedChanged: {
                    if (!pressed) {
                        lineView.stick = lineView.atYEnd;
                    }
                }
            }
            // A readable source without lines (or with only hidden header lines) says so
            // instead of showing a blank pane.
            PlasmaExtras.PlaceholderMessage {
                objectName: "noLinesMessage"
                parent: lineView
                anchors.centerIn: parent
                width: parent.width - Kirigami.Units.gridUnit * 4
                visible: logFlyout.tail !== null && logFlyout.tail.count === 0
                text: logFlyout.viewCleared && logFlyout.source && logFlyout.source.active ? i18nd(K.domain, "The view was cleared. New output appears here.")
                    : logFlyout.viewCleared ? i18nd(K.domain, "The view was cleared.")
                    : logFlyout.source && logFlyout.source.active ? i18nd(K.domain, "No output yet.")
                    : i18nd(K.domain, "This run printed nothing.")
            }
            onMovementEnded: stick = atYEnd
            delegate: PlasmaComponents3.Label {
                required property string line
                required property bool meta
                width: lineView.width - lineView.scrollBarReserve
                text: line
                textFormat: Text.PlainText
                font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
                color: meta ? Kirigami.Theme.disabledTextColor : Kirigami.Theme.textColor
                wrapMode: logFlyout.wrapLines ? Text.WrapAnywhere : Text.NoWrap
                elide: logFlyout.wrapLines ? Text.ElideNone : Text.ElideRight
            }
        }
    }
}
