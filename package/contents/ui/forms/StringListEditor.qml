// SPDX-License-Identifier: GPL-2.0-or-later
//
// StringListEditor — an ordered list of strings: arguments, interpreter arguments, glob patterns.
//
// Contract:
//  * `value` is never changed; every change emits edited() with a NEW array (cfgjson.js list
//    helpers). Rows are a TextField each with Move Up, Move Down and Remove; "Add" appends a row.
//  * Empty strings are kept: an empty argument is a valid argument. A caller that refuses some
//    texts passes `validate(text)` → error text or ""; a refused row shows the error inline and
//    nothing is emitted. When `validate` refuses the empty string, "Add" opens a pending row that
//    is emitted only once it holds an accepted text.
//  * At most `maxCount` rows. `monospace` for arguments. `readOnly` disables all.
//  * Rows are a Repeater over the row COUNT, so editing a text does not recreate the rows (focus
//    stays where it is); text edits are emitted on editingFinished.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls

ColumnLayout {
    id: root

    property var value: []
    property string placeholder
    property bool monospace: false
    property var validate: null
    property int maxCount: 256
    property bool readOnly: false

    signal edited(var newList)

    readonly property var list: J.toArray(value)
    /// The first row, or the Add button when there is none: a form label lines up with it.
    readonly property Item firstRow: rows.count > 0 && rows.itemAt(0) ? rows.itemAt(0) : addButton
    readonly property int count: list.length + (d.pending ? 1 : 0)

    function errorFor(text) {
        return typeof validate === "function" ? (validate(text) || "") : "";
    }

    /// Appends a row (pending when the empty text is refused) and focuses it.
    function addRow() {
        if (list.length >= maxCount || d.pending) {
            return;
        }
        if (errorFor("") !== "") {
            d.pending = true;
        } else {
            edited(list.concat([""]));
        }
        d.focusLast = true;
    }

    function commitRow(index, text) {
        const err = errorFor(text);
        d.errors = J.set(d.errors, String(index), err === "" ? undefined : err);
        if (err !== "") {
            return;
        }
        if (index >= list.length) {
            d.pending = false;
            edited(list.concat([text]));
        } else if (list[index] !== text) {
            edited(J.replaceAt(list, index, text));
        }
    }

    function removeRow(index) {
        d.errors = ({});
        if (index >= list.length) {
            d.pending = false;
            return;
        }
        edited(J.removeAt(list, index));
    }

    function moveRow(from, to) {
        if (to < 0 || to >= list.length || from >= list.length) {
            return;
        }
        d.errors = ({});
        edited(J.move(list, from, to));
    }

    spacing: Kirigami.Units.smallSpacing
    // Explicit width bounds: for an unset Layout.minimumWidth / maximumWidth, Qt asks the layout's
    // engine, which can still hold rows the Repeater has just destroyed. Kirigami's FormLayout reads
    // both from JS while it re-measures, so a change that empties two lists in one frame can crash
    // plasmashell. With both set, nothing reads the stale engine.
    Layout.minimumWidth: Kirigami.Units.gridUnit * 8
    Layout.maximumWidth: Number.POSITIVE_INFINITY

    QtObject {
        id: d
        property bool pending: false
        property var errors: ({})
        property bool focusLast: false
    }

    onCountChanged: {
        if (d.focusLast) {
            d.focusLast = false;
            Qt.callLater(() => {
                const row = rows.itemAt(rows.count - 1);
                if (row) {
                    row.focusText();
                }
            });
        }
    }

    Repeater {
        id: rows
        model: root.count

        delegate: ColumnLayout {
            id: row

            required property int index
            readonly property bool isPending: index >= root.list.length
            readonly property string error: d.errors[String(index)] || ""

            function focusText() {
                textField.forceActiveFocus();
            }

            objectName: "row-" + index
            spacing: 0
            Layout.fillWidth: true

            RowLayout {
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true

                QQC2.TextField {
                    id: textField
                    objectName: "rowText"
                    text: row.isPending ? "" : String(root.list[row.index])
                    placeholderText: J.plainForAutoText(root.placeholder)
                    enabled: !root.readOnly
                    font: root.monospace ? (Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })) : Kirigami.Theme.defaultFont
                    Layout.fillWidth: true
                    onEditingFinished: root.commitRow(row.index, textField.text)
                }
                QQC2.ToolButton {
                    objectName: "rowUp"
                    icon.name: "go-up"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Move Up")
                    enabled: !root.readOnly && !row.isPending && row.index > 0
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    onClicked: root.moveRow(row.index, row.index - 1)
                }
                QQC2.ToolButton {
                    objectName: "rowDown"
                    icon.name: "go-down"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Move Down")
                    enabled: !root.readOnly && !row.isPending && row.index < root.list.length - 1
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    onClicked: root.moveRow(row.index, row.index + 1)
                }
                QQC2.ToolButton {
                    objectName: "rowRemove"
                    icon.name: "list-remove"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Remove")
                    enabled: !root.readOnly
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    onClicked: root.removeRow(row.index)
                }
            }

            Controls.HintMessage {
                objectName: "rowError"
                visible: row.error !== ""
                type: "error"
                text: row.error
                Layout.fillWidth: true
            }
        }
    }

    QQC2.Button {
        id: addButton
        objectName: "addRow"
        icon.name: "list-add"
        text: i18ndc(K.domain, "@action:button", "Add")
        enabled: !root.readOnly && !d.pending && root.list.length < root.maxCount
        onClicked: root.addRow()
    }
}
