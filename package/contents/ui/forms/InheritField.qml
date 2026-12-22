// SPDX-License-Identifier: GPL-2.0-or-later
//
// InheritField — one row of a run-settings section: exactly one control for one field, plus where
// its value comes from and a way back to the inherited value.
//
// Contract:
//  * `form` is the RunSettingsForm; the row is visible only when form.shown(field) (schema,
//    layer and the optional field whitelist) and `condition` holds (the section's rule,
//    e.g. "terminalCustom only with terminalApp = custom").
//  * isSet = the field is present in this layer's sparse object (form.value). shownValue is this
//    layer's value when set, else the inherited one (form.inheritedValue: configured, not resolved,
//    so "auto" shows "Automatic (%1)" with the resolution that includes this layer).
//  * Not set: a small caption names the source (provenance); set: an edit-reset button removes the
//    key again (reset(): presence decides). Editing while not set stores the value in this layer
//    (set()). Hints from validity (disabled value, problems) and input errors are shown under the
//    control.
//  * The control is built from the schema (`editor: "auto"`): an enum string → ComboBox of the
//    allowed values in schema order (form.entries, disabled entries greyed with the reason as
//    tooltip), bool → CheckBox (or Switch), int → SpinBox over min…max, string → TextField checked
//    against the field's pattern and maxLength (an invalid entry shows an error and is not
//    emitted), stringlist → StringListEditor. `editor: "custom"` puts the children given
//    to this item in place of the generated control (they call set()/reset() themselves).
//  * runAsRoot on the item layer never reaches the draft directly: switching it on emits
//    form.rootConfirmRequested(), switching it off removes the key (the store then revokes the
//    approval).
//  * hiddenByAdvanced (the row would be shown with the advanced settings) is reported to the
//    form, which says that settings are hidden and offers to show them.
//  * Every text that comes from the user (values, paths) is plain text.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls

ColumnLayout {
    id: root

    required property string field
    required property var form
    default property alias control: holder.data

    readonly property bool isSet: d.layerValue[field] !== undefined
    readonly property var shownValue: isSet ? d.layerValue[field] : d.inheritedValue

    /// "auto" | "custom" | "combo" | "check" | "switch" | "spin" | "text" | "list"
    property string editor: "auto"
    /// The section's own visibility rule for this row.
    property bool condition: true
    property string checkText: ""
    property string placeholder: ""
    property string helpText: ""
    property string warningText: ""
    property string suffix: ""
    property string zeroText: ""
    property bool monospace: false
    property bool showCaption: true
    /// Extra hints from the section: [{type, text, actionText?, action?}].
    property var extraHints: []
    /// What the section's label lines up with: the control row, or the first row of a list editor
    /// (its `firstRow`); custom editors with several rows name their first row here.
    property Item labelBuddy: loader.item && loader.item.firstRow ? loader.item.firstRow : controlRow

    readonly property string effectiveEditor: editor !== "auto" ? editor : d.autoEditor()
    readonly property string errorText: d.inputError
    readonly property Item loadedControl: loader.item

    function set(v) {
        d.inputError = "";
        form.edited(J.set(d.layerValue, field, v));
    }
    function reset() {
        d.inputError = "";
        form.edited(J.remove(d.layerValue, field));
    }

    /// Preferred width of the caption, help, warning and hint lines (they still fill the row and
    /// wrap). Unbounded, one long sentence made a FormLayout think it needs that much width, so a
    /// page of normal width put every label above its field and stayed that way (Kirigami only
    /// re-measures in wide mode).
    readonly property real textWidth: Kirigami.Units.gridUnit * 16

    /// The row is left out only because the advanced settings are hidden (the form shows a
    /// hint with a button that shows them).
    readonly property bool hiddenByAdvanced: form.hiddenByAdvanced !== undefined && form.hiddenByAdvanced(field) && condition

    objectName: "field-" + field
    visible: form.shown(field) && condition
    onHiddenByAdvancedChanged: {
        if (form.noteHiddenAdvanced !== undefined) {
            form.noteHiddenAdvanced(field, hiddenByAdvanced);
        }
    }
    Component.onCompleted: {
        if (hiddenByAdvanced && form.noteHiddenAdvanced !== undefined) {
            form.noteHiddenAdvanced(field, true);
        }
    }
    // The section's label lines up with the control, not with the middle of control + caption + hints.
    // Kirigami < 6.26 (Debian 13, Ubuntu 26.04) takes only a direct child of this item as buddy and
    // warns about any other, so a nested labelBuddy falls back to the control row there.
    Kirigami.FormData.buddyFor: labelBuddy && (labelBuddy.parent === root || d.nestedBuddies) ? labelBuddy : controlRow
    spacing: 0
    Layout.fillWidth: true

    QtObject {
        id: d

        property string inputError: ""

        // Nested FormData.buddyFor items arrived with Kirigami 6.26, together with its .forms module.
        readonly property bool nestedBuddies: {
            try {
                Qt.createQmlObject("import org.kde.kirigami.forms\nimport QtQml\nQtObject {}", d).destroy();
                return true;
            } catch (e) {
                return false;
            }
        }

        readonly property var layerValue: root.form.value || ({})
        readonly property var inheritedValue: root.form.inheritedValue(root.field)
        readonly property var spec: root.form.spec(root.field) || ({})

        function autoEditor() {
            const s = spec;
            if (s.type === "bool") {
                return "check";
            }
            if (s.type === "int") {
                return "spin";
            }
            if (s.type === "stringlist") {
                return "list";
            }
            if (s.type === "string") {
                return (s.allowed && s.allowed.length > 0) ? "combo" : "text";
            }
            return "custom";
        }

        /// True when `text` passes the field's pattern and maxLength.
        function textValid(text) {
            const s = spec;
            if (s.maxLength !== undefined && s.maxLength > 0 && text.length > s.maxLength) {
                return false;
            }
            if (s.pattern) {
                try {
                    return new RegExp("^(?:" + s.pattern + ")$").test(text);
                } catch (e) {
                    return true;
                }
            }
            return true;
        }

        function commitText(text) {
            if (!textValid(text)) {
                inputError = i18nd(K.domain, "“%1” is not a valid value here.", text);
                return;
            }
            inputError = "";
            const current = root.shownValue === undefined || root.shownValue === null ? "" : String(root.shownValue);
            if (text !== current) {
                root.set(text);
            }
        }

        function setBool(v) {
            if (root.field === "runAsRoot" && root.form.formLayer === "item") {
                if (v) {
                    root.form.rootConfirmRequested();
                } else if (root.isSet) {
                    root.reset();
                }
                return;
            }
            root.set(v);
        }

        readonly property var hints: {
            const out = root.form.fieldHints(root.field, root.shownValue).slice();
            for (const h of root.extraHints || []) {
                out.push(h);
            }
            return out;
        }

        readonly property string caption: {
            if (root.isSet || !root.showCaption) {
                return "";
            }
            return root.form.sourceText(root.field);
        }
    }

    RowLayout {
        id: controlRow
        spacing: Kirigami.Units.smallSpacing
        Layout.fillWidth: true

        RowLayout {
            id: holder
            spacing: Kirigami.Units.smallSpacing
            Layout.fillWidth: true

            Loader {
                id: loader
                active: root.effectiveEditor !== "custom"
                visible: active
                Layout.fillWidth: root.effectiveEditor === "text" || root.effectiveEditor === "list"
                sourceComponent: {
                    switch (root.effectiveEditor) {
                    case "combo":
                        return comboComponent;
                    case "check":
                        return checkComponent;
                    case "switch":
                        return switchComponent;
                    case "spin":
                        return spinComponent;
                    case "text":
                        return textComponent;
                    case "list":
                        return listComponent;
                    }
                    return null;
                }
            }
        }

        QQC2.ToolButton {
            objectName: "resetButton"
            visible: root.isSet && !root.form.readOnly
            icon.name: "edit-reset"
            display: QQC2.AbstractButton.IconOnly
            text: i18nd(K.domain, "Undo this setting and use the default again: %1", root.form.valueText(root.field, d.inheritedValue))
            Accessible.name: text
            QQC2.ToolTip.text: J.plainForAutoText(text)
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            Layout.alignment: Qt.AlignTop
            onClicked: root.reset()
        }
    }

    QQC2.Label {
        objectName: "caption"
        visible: text !== ""
        text: d.caption
        textFormat: Text.PlainText
        font: Kirigami.Theme.smallFont
        color: Kirigami.Theme.disabledTextColor
        wrapMode: Text.Wrap
        Layout.fillWidth: true
        Layout.preferredWidth: root.textWidth
    }

    QQC2.Label {
        objectName: "help"
        visible: root.helpText !== ""
        text: root.helpText
        textFormat: Text.PlainText
        font: Kirigami.Theme.smallFont
        wrapMode: Text.Wrap
        Layout.fillWidth: true
        Layout.preferredWidth: root.textWidth
    }

    Controls.HintMessage {
        objectName: "warning"
        visible: root.warningText !== ""
        type: "warning"
        text: root.warningText
        Layout.fillWidth: true
        Layout.preferredWidth: root.textWidth
    }

    Controls.HintMessage {
        objectName: "inputError"
        visible: d.inputError !== ""
        type: "error"
        text: d.inputError
        Layout.fillWidth: true
        Layout.preferredWidth: root.textWidth
    }

    // The hints in a Column, not in this ColumnLayout: this item is a row of a Kirigami.FormLayout,
    // and a Repeater whose parent is a Layout inside a form row can leave a deleted hint in that
    // layout's engine, which the FormLayout then reads (controls/FormColumn.qml says more).
    Column {
        objectName: "hints"
        visible: hintRepeater.count > 0
        Layout.fillWidth: true
        Layout.preferredWidth: root.textWidth

        Repeater {
            id: hintRepeater
            model: d.hints
            delegate: Controls.HintMessage {
                required property var modelData
                objectName: "hint"
                type: modelData.type || "info"
                text: modelData.text || ""
                actionText: modelData.actionText || ""
                width: parent ? parent.width : 0
                Layout.preferredWidth: root.textWidth // caps the implicit width (HintMessage)
                onActionTriggered: {
                    if (typeof modelData.action === "function") {
                        modelData.action();
                    }
                }
            }
        }
    }

    Component {
        id: comboComponent

        QQC2.ComboBox {
            id: combo

            readonly property var entries: root.form.entries(root.field, root.shownValue)

            function currentFromValue() {
                for (let i = 0; i < entries.length; ++i) {
                    if (entries[i].value === root.shownValue) {
                        return i;
                    }
                }
                return -1;
            }

            objectName: "combo"
            enabled: !root.form.readOnly
            // As wide as its longest entry, so "Automatic (…)" and long values are not cut off.
            implicitContentWidthPolicy: QQC2.ComboBox.WidestText
            model: entries
            textRole: "text"
            valueRole: "value"
            currentIndex: currentFromValue()
            delegate: QQC2.ItemDelegate {
                id: entryRow
                required property var modelData
                required property int index
                width: combo.width
                text: modelData.text
                enabled: modelData.enabled
                highlighted: combo.highlightedIndex === index
                // A stored value outside the allowed list is shown as it is: plain text.
                contentItem: QQC2.Label {
                    text: entryRow.text
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    verticalAlignment: Text.AlignVCenter
                    color: entryRow.enabled ? Kirigami.Theme.textColor : Kirigami.Theme.disabledTextColor
                }
                QQC2.ToolTip.text: J.plainForAutoText(modelData.reason || "")
                QQC2.ToolTip.visible: hovered && (modelData.reason || "") !== ""
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            }
            onActivated: index => {
                const e = entries[index];
                if (e && e.enabled && e.value !== root.shownValue) {
                    root.set(e.value);
                } else if (e && e.enabled && !root.isSet) {
                    root.set(e.value);
                }
                currentIndex = Qt.binding(() => combo.currentFromValue());
            }
        }
    }

    Component {
        id: checkComponent

        QQC2.CheckBox {
            id: check
            readonly property string reason: root.form.disabledReason(root.field, true)
            objectName: "check"
            text: root.checkText
            checked: root.shownValue === true
            enabled: !root.form.readOnly && (reason === "" || checked)
            QQC2.ToolTip.text: J.plainForAutoText(reason)
            QQC2.ToolTip.visible: hovered && reason !== ""
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onToggled: {
                d.setBool(checked);
                checked = Qt.binding(() => root.shownValue === true);
            }
        }
    }

    Component {
        id: switchComponent

        QQC2.Switch {
            id: sw
            readonly property string reason: root.form.disabledReason(root.field, true)
            objectName: "switch"
            text: root.checkText
            checked: root.shownValue === true
            enabled: !root.form.readOnly && (reason === "" || checked)
            QQC2.ToolTip.text: J.plainForAutoText(reason)
            QQC2.ToolTip.visible: hovered && reason !== ""
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            onToggled: {
                d.setBool(checked);
                checked = Qt.binding(() => root.shownValue === true);
            }
        }
    }

    Component {
        id: spinComponent

        QQC2.SpinBox {
            id: spin
            objectName: "spin"
            enabled: !root.form.readOnly
            editable: true
            from: d.spec.min !== undefined ? d.spec.min : 0
            to: d.spec.max !== undefined && d.spec.max > from ? d.spec.max : 1000000
            value: typeof root.shownValue === "number" ? root.shownValue : from
            textFromValue: (v, locale) => {
                if (v === 0 && root.zeroText !== "") {
                    return root.zeroText;
                }
                return Number(v).toLocaleString(locale, "f", 0) + root.suffix;
            }
            valueFromText: (text, locale) => {
                if (root.zeroText !== "" && text === root.zeroText) {
                    return 0;
                }
                const n = parseInt(String(text).replace(/[^0-9-]/g, ""), 10);
                return isNaN(n) ? spin.value : n;
            }
            onValueModified: {
                if (value !== root.shownValue || !root.isSet) {
                    root.set(value);
                }
                value = Qt.binding(() => typeof root.shownValue === "number" ? root.shownValue : spin.from);
            }
        }
    }

    Component {
        id: textComponent

        QQC2.TextField {
            id: textField
            objectName: "text"
            enabled: !root.form.readOnly
            text: root.shownValue === undefined || root.shownValue === null ? "" : String(root.shownValue)
            placeholderText: J.plainForAutoText(root.placeholder)
            font: root.monospace ? (Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })) : Kirigami.Theme.defaultFont
            onEditingFinished: d.commitText(text)
        }
    }

    Component {
        id: listComponent

        StringListEditor {
            objectName: "list"
            value: J.toArray(root.shownValue)
            monospace: root.monospace
            placeholder: root.placeholder
            readOnly: root.form.readOnly
            onEdited: newList => root.set(newList)
        }
    }
}
