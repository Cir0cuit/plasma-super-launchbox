// SPDX-License-Identifier: GPL-2.0-or-later
//
// CommandPreview — the command line of a launch, read-only and selectable, with a copy button and
// one line per note, warning and error. Used by the Args, Confirm, Safety and Info flyouts and by
// the item editor.
//
// API: preview — a map from instance.preview() or launcher.preview():
// {text | commandLine, notes: [code | {code, text}], warnings: [code | {code, text}], error, errorArgs}
// (instance.preview gives the notes as {code, text} maps, the resolver's validity as codes);
// showCopy (default true); showCommand (default true; false shows only the notes, warnings and
// error, for a host that shows the command line or the file elsewhere). Optional: instance — when
// set, "Copy" goes through instance.copyText() and errors are rendered with
// instance.launcher.codeText(); without it the codes are rendered with RunOptions and Copy emits
// copyRequested(text) only.
//
// Every text here is plain text: command lines carry paths and arguments verbatim.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K

ColumnLayout {
    id: commandPreview

    property var preview
    property bool showCopy: true
    property bool showCommand: true
    property var instance: null

    signal copyRequested(string text)

    readonly property string commandText: {
        if (!preview) {
            return "";
        }
        const t = preview.commandLine !== undefined && preview.commandLine !== "" ? preview.commandLine : preview.text;
        return t === undefined || t === null ? "" : String(t);
    }
    readonly property var noteLines: {
        const out = [];
        if (!preview) {
            return out;
        }
        // The resolver and the command builder can both report the same code, once as a note and
        // once as a warning: each text is shown once, as a warning when it is one.
        const warningTexts = d.list(preview.warnings).map(w => d.warningText(w)).filter(t => t !== "");
        const seen = new Set(warningTexts);
        for (const n of d.list(preview.notes)) {
            const text = d.noteText(n);
            if (text !== "" && !seen.has(text)) {
                seen.add(text);
                out.push({ type: "info", text: text });
            }
        }
        const shown = new Set();
        for (const text of warningTexts) {
            if (!shown.has(text)) {
                shown.add(text);
                out.push({ type: "warning", text: text });
            }
        }
        return out;
    }
    readonly property string errorLine: {
        if (!preview || !preview.error) {
            return "";
        }
        const args = d.list(preview.errorArgs).map(a => String(a));
        if (instance && instance.launcher) {
            const t = instance.launcher.codeText(preview.error, args);
            if (t) {
                return t;
            }
        }
        if (preview.errorText) {
            return String(preview.errorText);
        }
        return String(preview.error);
    }

    spacing: Kirigami.Units.smallSpacing

    QtObject {
        id: d

        function list(v) {
            if (v === undefined || v === null) {
                return [];
            }
            if (Array.isArray(v)) {
                return v;
            }
            const out = [];
            const n = v.length !== undefined ? v.length : 0;
            for (let i = 0; i < n; ++i) {
                out.push(v[i]);
            }
            return out;
        }
        /// A note is a code or a {code, text} map (instance.preview): the text when given, else the
        /// code's text; never the map itself.
        function noteText(n) {
            if (n && typeof n === "object") {
                if (n.text) {
                    return String(n.text);
                }
                n = n.code;
            }
            const code = String(n || "");
            if (code === "") {
                return "";
            }
            const t = RunOptions.noteText(code);
            return t !== "" ? t : code;
        }
        function warningText(w) {
            if (w && typeof w === "object") {
                if (w.text) {
                    return String(w.text);
                }
                w = w.code;
            }
            const code = String(w || "");
            if (code === "") {
                return "";
            }
            const t = code.startsWith("N") ? RunOptions.noteText(code) : RunOptions.findingText(code, []);
            return t !== "" ? t : code;
        }
    }

    RowLayout {
        spacing: Kirigami.Units.smallSpacing
        Layout.fillWidth: true
        visible: commandPreview.showCommand && commandPreview.commandText !== ""

        QQC2.TextArea {
            id: commandArea
            objectName: "commandText"
            text: commandPreview.commandText
            textFormat: TextEdit.PlainText
            readOnly: true
            selectByMouse: true
            wrapMode: TextEdit.WrapAnywhere
            font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
            Layout.fillWidth: true
            Accessible.name: i18ndc(K.domain, "@label", "Command line")
        }
        QQC2.ToolButton {
            objectName: "copyCommand"
            visible: commandPreview.showCopy
            icon.name: "edit-copy"
            display: QQC2.AbstractButton.IconOnly
            text: i18ndc(K.domain, "@action:button", "Copy")
            Accessible.name: text
            QQC2.ToolTip.text: i18ndc(K.domain, "@info:tooltip", "Copy the command line")
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            Layout.alignment: Qt.AlignTop
            onClicked: {
                if (commandPreview.instance) {
                    commandPreview.instance.copyText(commandPreview.commandText);
                }
                commandPreview.copyRequested(commandPreview.commandText);
            }
        }
    }

    Repeater {
        model: commandPreview.noteLines
        delegate: HintMessage {
            required property var modelData
            type: modelData.type
            text: modelData.text
            Layout.fillWidth: true
        }
    }

    HintMessage {
        objectName: "previewError"
        visible: commandPreview.errorLine !== ""
        type: "error"
        text: commandPreview.errorLine
        Layout.fillWidth: true
    }
}
