// SPDX-License-Identifier: GPL-2.0-or-later
//
// PathField — a path text field with a browse button, used by the item editor and the
// configuration pages.
//
// API: value (shown text; the field follows it while not being edited), folder (FolderDialog
// instead of FileDialog), keepTilde (a lone "~" stays "~"), placeholder, signal edited(string path).
// On editingFinished (and after a dialog choice) the text is normalised: a leading "~/" (and "~"
// alone unless keepTilde) is expanded with the home directory, file:// URLs become local paths, a
// trailing "/" is removed. A result that is not absolute shows an inline error and nothing is
// emitted. An empty text emits "".
// showValue() drops a refused text: a form that is used again for another object calls it.
// The placeholder (often an effective path from a file or the configuration) renders as AutoText
// in the style's TextField, so text with markup characters is escaped.

import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K
import "../layout.js" as L

RowLayout {
    id: pathField

    property string value
    property bool folder
    property bool keepTilde
    property string placeholder

    signal edited(string path)

    readonly property string errorText: d.errorText
    readonly property alias textField: field

    spacing: Kirigami.Units.smallSpacing
    onValueChanged: d.errorText = ""

    QtObject {
        id: d
        property string errorText: ""

        function homeDir() {
            return pathField.urlToPath(String(StandardPaths.writableLocation(StandardPaths.HomeLocation)));
        }
    }

    /// file:// URL → local path (percent-decoded); other strings unchanged.
    function urlToPath(text) {
        let s = String(text);
        if (s.startsWith("file://")) {
            s = decodeURIComponent(s.slice(7));
        }
        return s;
    }

    /// The normalised path of `text`, or null when it is not acceptable (d.errorText says why).
    function normalise(text) {
        let s = urlToPath(text.trim());
        if (s === "") {
            return "";
        }
        if (s === "~") {
            if (keepTilde) {
                return "~";
            }
            s = d.homeDir();
        } else if (s.startsWith("~/")) {
            s = d.homeDir() + s.slice(1);
        }
        if (!s.startsWith("/")) {
            return null;
        }
        while (s.length > 1 && s.endsWith("/")) {
            s = s.slice(0, -1);
        }
        return s;
    }

    function commit(text) {
        const result = normalise(text);
        if (result === null) {
            d.errorText = i18nd(K.domain, "Enter a full path that starts with / or ~/.");
            return;
        }
        if (result !== value) {
            edited(result);
        }
        showValue();
    }

    /// The field shows `value` and follows it again (typed text and an error are dropped).
    function showValue() {
        d.errorText = "";
        field.text = Qt.binding(() => pathField.value);
    }

    function startDirectory() {
        const current = normalise(field.text);
        if (!current) {
            return "file://" + d.homeDir();
        }
        if (current === "~") {
            return "file://" + d.homeDir();
        }
        const dir = folder ? current : current.slice(0, Math.max(1, current.lastIndexOf("/")));
        return "file://" + dir;
    }

    ColumnLayout {
        spacing: 0
        Layout.fillWidth: true

        QQC2.TextField {
            id: field
            objectName: "pathText"
            text: pathField.value
            placeholderText: /[<&]/.test(pathField.placeholder) ? L.plainForAutoText(pathField.placeholder) : pathField.placeholder
            Layout.fillWidth: true
            onEditingFinished: pathField.commit(text)
        }
        QQC2.Label {
            objectName: "pathError"
            visible: d.errorText !== ""
            text: d.errorText
            textFormat: Text.PlainText
            color: Kirigami.Theme.negativeTextColor
            font: Kirigami.Theme.smallFont
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }

    QQC2.ToolButton {
        objectName: "browseButton"
        icon.name: pathField.folder ? "folder-open" : "document-open"
        display: QQC2.AbstractButton.IconOnly
        text: pathField.folder ? i18ndc(K.domain, "@action:button", "Choose a Folder…")
                               : i18ndc(K.domain, "@action:button", "Choose a File…")
        Accessible.name: text
        QQC2.ToolTip.text: text
        QQC2.ToolTip.visible: hovered
        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        Layout.alignment: Qt.AlignTop
        onClicked: {
            if (pathField.folder) {
                folderDialog.currentFolder = pathField.startDirectory();
                folderDialog.open();
            } else {
                fileDialog.currentFolder = pathField.startDirectory();
                fileDialog.open();
            }
        }
    }

    FileDialog {
        id: fileDialog
        fileMode: FileDialog.OpenFile
        onAccepted: pathField.commit(String(selectedFile))
    }
    FolderDialog {
        id: folderDialog
        onAccepted: pathField.commit(String(selectedFolder))
    }
}
