// SPDX-License-Identifier: GPL-2.0-or-later
//
// EnvEditor — the environment of one settings layer, shown together with what the lower layers
// set (env merges per variable).
//
// Contract:
//  * `value` is this layer's env object ({NAME: "value" | null}) or undefined; it is never
//    changed. Every change emits edited() with a NEW object, or undefined when the layer holds no
//    variable any more (the caller then removes the "env" key).
//  * EV-1 rows = this layer's names ∪ inherited names, sorted. Own rows: name, value (single line),
//    "Unset" (value null: the variable is removed even if Plasma's environment has it) and Remove
//    (the name leaves this layer; the inherited value applies again). Inherited rows: name and
//    value greyed, the source caption, "Override" (copy into this layer) and "Unset" (NAME: null).
//  * EV-2 names match ^[A-Za-z_][A-Za-z0-9_]*$, do not start with SLB_ and are unique; otherwise an
//    inline error and nothing is emitted. At most 256 variables in this layer.
//  * EV-3 names in `disabledNames` (validity "env" entries) carry a warning icon with the S12 text;
//    for root items a line explains that such variables are removed, unless `allowDangerous`
//    ("Pass every environment variable") lets them through.
//  * EV-4 "Add Variable" adds an empty row with the focus on its name; the row is emitted on Enter
//    or when the focus leaves the row, once the name is accepted. Going from the name to the value
//    only checks the name.
//  * Names and values are plain text. The rows are rebuilt only when the set of names changes, so
//    typing a value does not recreate the rows.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls

ColumnLayout {
    id: root

    property var value                          // this layer's env object or undefined
    property var inherited: ({})                // env of the lower layers: {NAME: "value" | null}
    property var provenance: ({})               // "env.<NAME>" → layer id
    property var disabledNames: []              // validity.disabled entries with field "env" (value = NAME)
    property bool rootItem: false
    property bool allowDangerous: false
    property bool readOnly: false

    property var options: RunOptions
    property string presetName: ""
    property bool globalLayer: false

    signal edited(var newEnv)

    readonly property var own: J.isObject(value) ? value : ({})
    readonly property var lower: J.isObject(inherited) ? inherited : ({})
    readonly property int ownCount: Object.keys(own).length
    readonly property int maxCount: 256
    readonly property var namePattern: /^[A-Za-z_][A-Za-z0-9_]*$/
    /// The first row, or "Add Variable" when there is none: a form label lines up with it.
    readonly property Item firstRow: rows.count > 0 && rows.itemAt(0) ? rows.itemAt(0) : addButton

    /// EV-2: error text for a new name, "" when it is acceptable.
    function nameError(name) {
        if (!namePattern.test(name)) {
            return i18nd(K.domain, "A variable name uses only letters, digits and _, and does not start with a digit.");
        }
        if (name.startsWith("SLB_")) {
            return i18nd(K.domain, "Names starting with SLB_ are reserved for Super Launchbox.");
        }
        if (own[name] !== undefined) {
            return i18nd(K.domain, "%1 is already in the list.", name);
        }
        return "";
    }

    function emitEnv(obj) {
        edited(Object.keys(obj).length === 0 ? undefined : obj);
    }

    function setVar(name, v) {
        if (own[name] === undefined && ownCount >= maxCount) {
            return;
        }
        emitEnv(J.set(own, name, v === undefined ? null : v));
    }

    function removeVar(name) {
        emitEnv(J.remove(own, name));
    }

    /// EV-4: a new row; the focus goes to its name field.
    function addVariable() {
        if (ownCount + d.newRows >= maxCount) {
            return;
        }
        d.newRows += 1;
        Qt.callLater(() => {
            const row = rows.itemAt(rows.count - 1);
            if (row && row.isNew) {
                row.focusName();
            }
        });
    }

    function commitNew(name, text) {
        const err = nameError(name);
        if (err !== "") {
            return err;
        }
        d.newRows = Math.max(0, d.newRows - 1);
        emitEnv(J.set(own, name, text));
        return "";
    }

    function sourceText(name) {
        switch ((provenance || {})["env." + name]) {
        case "global":
            return i18nd(K.domain, "From the widget defaults");
        case "preset":
            return presetName !== "" ? i18nd(K.domain, "From preset “%1”", presetName) : i18nd(K.domain, "From the preset");
        case "sidecar":
            return i18nd(K.domain, "From the folder settings (.launchbox.json)");
        }
        return i18nd(K.domain, "Inherited");
    }

    spacing: Kirigami.Units.smallSpacing
    // Explicit width bounds, as in StringListEditor (the rows themselves are in a Column below).
    Layout.minimumWidth: Kirigami.Units.gridUnit * 8
    Layout.maximumWidth: Number.POSITIVE_INFINITY

    QtObject {
        id: d
        property int newRows: 0
        property var names: []

        function rebuild() {
            const set = {};
            for (const n in root.own) {
                set[n] = true;
            }
            for (const n in root.lower) {
                set[n] = true;
            }
            const sorted = Object.keys(set).sort();
            if (J.stable(sorted) !== J.stable(names)) {
                names = sorted;
            }
        }
    }

    onOwnChanged: d.rebuild()
    onLowerChanged: d.rebuild()
    Component.onCompleted: d.rebuild()

    // The rows in a Column, not in this ColumnLayout: an EnvEditor sits inside a form row, and a
    // Repeater whose parent is a Layout below a form row can leave a deleted row in that layout's
    // engine, which the FormLayout then reads (controls/FormColumn.qml says more).
    Column {
        objectName: "envRows"
        spacing: root.spacing
        visible: rows.count > 0
        Layout.fillWidth: true

        Repeater {
            id: rows
            // Rebuilt when a name is added or removed (not on value edits), so typed text never
            // stays behind in a row that now shows another variable.
            model: d.names.concat(new Array(d.newRows).fill(""))

            delegate: ColumnLayout {
                id: row

                required property int index
                required property string modelData
                readonly property bool isNew: modelData === ""
                readonly property string name: modelData
                readonly property bool isOwn: !isNew && root.own[name] !== undefined
                readonly property var ownValue: isOwn ? root.own[name] : undefined
                readonly property var lowerValue: root.lower[name]
                readonly property bool dangerous: !isNew && root.disabledNames.indexOf(name) !== -1
                property string error: ""
                /// EV-4: the focus is in this new row.
                readonly property bool editing: isNew && (nameField.activeFocus || newValueField.activeFocus || removeButton.activeFocus)
                property bool committed: false

                function focusName() {
                    nameField.forceActiveFocus();
                }

                function commit() {
                    if (!isNew || committed || nameField.text === "") {
                        return;
                    }
                    committed = true; // commitNew() rebuilds the rows, which takes the focus from this one
                    error = root.commitNew(nameField.text, newValueField.text);
                    committed = error === "";
                }

                onEditingChanged: {
                    if (!editing) {
                        commit();
                    }
                }

                objectName: isNew ? "newRow" : "env-" + name
                spacing: 0
                width: parent ? parent.width : 0

                RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    Kirigami.Icon {
                        objectName: "dangerIcon"
                        visible: row.dangerous
                        source: "dialog-warning"
                        Layout.preferredWidth: Kirigami.Units.iconSizes.small
                        Layout.preferredHeight: Kirigami.Units.iconSizes.small
                        QQC2.ToolTip.text: J.plainForAutoText(root.options.findingText("S12", ["dropped", row.name]))
                        QQC2.ToolTip.visible: dangerHover.hovered
                        HoverHandler {
                            id: dangerHover
                        }
                    }

                    QQC2.TextField {
                        id: nameField
                        objectName: "nameField"
                        visible: row.isNew
                        placeholderText: i18ndc(K.domain, "@info:placeholder", "NAME")
                        font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
                        enabled: !root.readOnly
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 10
                        onEditingFinished: {
                            if (activeFocus) { // Enter
                                row.commit();
                            } else if (row.editing && text !== "") {
                                row.error = root.nameError(text);
                            }
                        }
                    }

                    QQC2.Label {
                        objectName: "nameLabel"
                        visible: !row.isNew
                        text: row.name
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
                        color: row.isOwn ? Kirigami.Theme.textColor : Kirigami.Theme.disabledTextColor
                        elide: Text.ElideRight
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 10
                    }

                    QQC2.TextField {
                        id: newValueField
                        objectName: "newValueField"
                        visible: row.isNew
                        placeholderText: i18ndc(K.domain, "@info:placeholder", "value")
                        enabled: !root.readOnly
                        Layout.fillWidth: true
                        onEditingFinished: {
                            if (activeFocus) { // Enter
                                row.commit();
                            }
                        }
                    }

                    // Own row: value, Unset, Remove.
                    QQC2.TextField {
                        objectName: "valueField"
                        visible: row.isOwn
                        text: row.ownValue === null || row.ownValue === undefined ? "" : String(row.ownValue)
                        enabled: !root.readOnly && row.ownValue !== null
                        Layout.fillWidth: true
                        onEditingFinished: {
                            if (row.isOwn && row.ownValue !== null && text !== row.ownValue) {
                                root.setVar(row.name, text);
                            }
                        }
                    }
                    QQC2.CheckBox {
                        objectName: "unsetCheck"
                        visible: row.isOwn
                        text: i18ndc(K.domain, "@option:check environment variable", "Unset")
                        checked: row.ownValue === null
                        enabled: !root.readOnly
                        onToggled: {
                            root.setVar(row.name, checked ? null : (typeof row.lowerValue === "string" ? row.lowerValue : ""));
                            checked = Qt.binding(() => row.ownValue === null);
                        }
                    }
                    QQC2.ToolButton {
                        id: removeButton
                        objectName: "removeVar"
                        visible: row.isOwn || row.isNew
                        icon.name: "list-remove"
                        display: QQC2.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Remove")
                        enabled: !root.readOnly
                        Accessible.name: text
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                        onClicked: {
                            if (row.isNew) {
                                d.newRows = Math.max(0, d.newRows - 1);
                            } else {
                                root.removeVar(row.name);
                            }
                        }
                    }

                    // Inherited row: value (greyed), Override, Unset.
                    QQC2.Label {
                        objectName: "inheritedValue"
                        visible: !row.isNew && !row.isOwn
                        text: row.lowerValue === null ? i18nd(K.domain, "(unset)") : String(row.lowerValue)
                        textFormat: Text.PlainText
                        color: Kirigami.Theme.disabledTextColor
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                    QQC2.Button {
                        objectName: "overrideVar"
                        visible: !row.isNew && !row.isOwn
                        text: i18ndc(K.domain, "@action:button", "Override")
                        enabled: !root.readOnly && root.ownCount < root.maxCount
                        onClicked: root.setVar(row.name, row.lowerValue === undefined ? "" : row.lowerValue)
                    }
                    QQC2.Button {
                        objectName: "unsetVar"
                        visible: !row.isNew && !row.isOwn && row.lowerValue !== null
                        text: i18ndc(K.domain, "@action:button", "Unset")
                        enabled: !root.readOnly && root.ownCount < root.maxCount
                        onClicked: root.setVar(row.name, null)
                    }
                }

                QQC2.Label {
                    objectName: "sourceCaption"
                    visible: !row.isNew && !row.isOwn
                    text: root.sourceText(row.name)
                    textFormat: Text.PlainText
                    font: Kirigami.Theme.smallFont
                    color: Kirigami.Theme.disabledTextColor
                    Layout.fillWidth: true
                }

                Controls.HintMessage {
                    objectName: "nameError"
                    visible: row.error !== ""
                    type: "error"
                    text: row.error
                    Layout.fillWidth: true
                }
            }
        }
    }

    QQC2.Button {
        id: addButton
        objectName: "addVariable"
        icon.name: "list-add"
        text: i18ndc(K.domain, "@action:button", "Add Variable")
        enabled: !root.readOnly && root.ownCount + d.newRows < root.maxCount
        onClicked: root.addVariable()
    }

    Controls.HintMessage {
        objectName: "rootEnvNote"
        visible: root.rootItem && !root.allowDangerous
        type: "info"
        text: i18nd(K.domain, "Variables that change how programs load code are removed for programs run as administrator.")
        Layout.fillWidth: true
    }
}
