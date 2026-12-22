// SPDX-License-Identifier: GPL-2.0-or-later
//
// ExtensionSheet — edit one row of the extension table.
//
// Contract:
//  * openWith(ext, entry, builtinRow, existing): `entry` is the merged row (built-in ⊕ stored);
//    `builtinRow` is the built-in row or null for a user extension; `existing` lists the extensions
//    already in the table (a new extension must not be one of them).
//  * Fields: extension (new rows only, ^[a-z0-9_+-]{1,16}$), kind (user rows: shell or script;
//    built-in rows: shown, fixed), runner (scripts: interpreter, custom; exe: auto, wine, proton,
//    umu, custom; jar: java, custom), program (scripts, and the command of custom; required for
//    interpreter on a user row and for custom), arguments (scripts, hidden for custom), mode
//    ("" automatic, terminal, detached) and enabled. Windows and Java programs have no program and
//    arguments of their own: which Wine, Proton or Java is used is a run setting.
//  * OK emits extensionAccepted(ext, entry, builtinRow); the page stores it sparsely with
//    J.setExtension (only fields that differ from the built-in row).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../forms" as Forms

Kirigami.Dialog {
    id: sheet

    property string ext: ""
    property bool isNew: true
    property var builtinRow: null
    property var existing: []
    property var draft: ({})

    readonly property bool userRow: builtinRow === null || builtinRow === undefined
    readonly property string kindValue: String(draft.kind || "script")
    readonly property bool scriptRow: kindValue === "shell" || kindValue === "script"
    readonly property bool custom: draft.runner === "custom"
    readonly property var runnerValues: {
        if (kindValue === "exe") {
            return ["auto", "wine", "proton", "umu", "custom"];
        }
        if (kindValue === "jar") {
            return ["java", "custom"];
        }
        return ["interpreter", "custom"];
    }
    readonly property string extError: {
        if (!isNew) {
            return "";
        }
        if (!/^[a-z0-9_+-]{1,16}$/.test(ext)) {
            return i18nd(K.domain, "Use 1 to 16 lower-case letters, digits, _, + or -, without the dot.");
        }
        if (J.toArray(existing).indexOf(ext) !== -1) {
            return i18nd(K.domain, ".%1 is already in the table.", ext);
        }
        if (["desktop", "flatpakref", "flatpak"].indexOf(ext) !== -1) {
            // Recognised by the extension alone, before the table is looked at: a row would do nothing.
            return i18nd(K.domain, ".%1 files have their own check box under “List these files” and need no entry here.", ext);
        }
        return "";
    }
    readonly property bool programMissing: (custom || (userRow && draft.runner === "interpreter")) && String(draft.program || "").trim() === ""
    readonly property bool valid: extError === "" && !programMissing

    signal extensionAccepted(string ext, var entry, var builtinRow)

    function openWith(extension, entry, builtin, existingList) {
        ext = extension;
        isNew = extension === "";
        builtinRow = builtin ? J.clone(builtin) : null;
        existing = J.toArray(existingList);
        const base = { enabled: true, kind: "script", runner: "interpreter", program: "", args: [], mode: "" };
        draft = Object.assign(base, J.clone(entry || {}));
        open();
    }

    function setField(name, v) {
        let next = J.set(draft, name, v);
        if (name === "kind") {
            const runners = v === "exe" ? ["auto", "wine", "proton", "umu", "custom"] : v === "jar" ? ["java", "custom"] : ["interpreter", "custom"];
            if (runners.indexOf(next.runner) === -1) {
                next = J.set(next, "runner", runners[0]);
            }
        }
        draft = next;
    }

    function commit() {
        if (!valid) {
            return false;
        }
        // A command left over from "Custom command" means nothing for the other choices of such a row.
        const entry = J.clone(draft);
        if (!scriptRow && !custom) {
            entry.program = builtinRow ? String(builtinRow.program || "") : "";
        }
        extensionAccepted(ext, entry, builtinRow);
        return true;
    }

    function runnerText(v) {
        const label = K.valueLabel("runner", v);
        return label ? i18nd(K.domain, label) : v;
    }

    objectName: "extensionSheet"
    // A stored extension is shown in the AutoText dialog heading: escaped.
    title: isNew ? i18ndc(K.domain, "@title:window", "Add Extension") : J.plainForAutoText(i18ndc(K.domain, "@title:window", "Edit .%1", ext))
    preferredWidth: Kirigami.Units.gridUnit * 28
    padding: Kirigami.Units.largeSpacing
    standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel

    Component.onCompleted: {
        const ok = standardButton(QQC2.Dialog.Ok);
        if (ok) {
            ok.enabled = Qt.binding(() => sheet.valid);
        }
    }
    onAccepted: sheet.commit()

    Kirigami.FormLayout {
        QQC2.TextField {
            objectName: "extField"
            visible: sheet.isNew
            Kirigami.FormData.label: i18nd(K.domain, "Extension:")
            text: sheet.ext
            placeholderText: "xsh"
            onTextEdited: sheet.ext = text.trim().toLowerCase().replace(/^\./, "")
        }
        QQC2.Label {
            objectName: "extError"
            visible: sheet.isNew && sheet.ext !== "" && sheet.extError !== ""
            text: sheet.extError
            color: Kirigami.Theme.negativeTextColor
            font: Kirigami.Theme.smallFont
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }

        QQC2.ComboBox {
            objectName: "kindCombo"
            visible: sheet.userRow
            Kirigami.FormData.label: i18nd(K.domain, "Kind:")
            textRole: "text"
            valueRole: "value"
            model: ["shell", "script"].map(k => ({ value: k, text: (K.kindLabel(k) ? i18nd(K.domain, K.kindLabel(k)) : k) }))
            currentIndex: K.indexIn(model, sheet.kindValue)
            onActivated: index => sheet.setField("kind", model[index].value)
        }
        QQC2.Label {
            visible: !sheet.userRow
            Kirigami.FormData.label: i18nd(K.domain, "Kind:")
            text: K.kindLabel(sheet.kindValue) ? i18nd(K.domain, K.kindLabel(sheet.kindValue)) : sheet.kindValue
        }

        QQC2.ComboBox {
            objectName: "runnerCombo"
            Kirigami.FormData.label: i18nd(K.domain, "Run with:")
            textRole: "text"
            valueRole: "value"
            model: sheet.runnerValues.map(v => ({ value: v, text: sheet.runnerText(v) }))
            currentIndex: K.indexIn(model, String(sheet.draft.runner))
            onActivated: index => sheet.setField("runner", model[index].value)
        }

        QQC2.TextField {
            objectName: "programField"
            visible: sheet.scriptRow || sheet.custom
            Kirigami.FormData.label: sheet.custom ? i18nd(K.domain, "Command:") : i18nd(K.domain, "Program:")
            text: String(sheet.draft.program || "")
            placeholderText: sheet.custom ? "my-runner --option {file}" : i18nd(K.domain, "automatic")
            font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
            onTextEdited: sheet.setField("program", text) // while typing: OK depends on it
            onEditingFinished: sheet.setField("program", text)
        }
        QQC2.Label {
            objectName: "programError"
            visible: sheet.programMissing
            text: sheet.custom ? i18nd(K.domain, "Enter the command that starts these files.")
                               : i18nd(K.domain, "An interpreter is needed for a new extension.")
            color: Kirigami.Theme.negativeTextColor
            font: Kirigami.Theme.smallFont
        }

        Forms.StringListEditor {
            objectName: "argsList"
            visible: sheet.scriptRow && !sheet.custom
            Kirigami.FormData.label: i18nd(K.domain, "Arguments:")
            value: J.toArray(sheet.draft.args)
            monospace: true
            Layout.fillWidth: true
            onEdited: newList => sheet.setField("args", newList)
        }

        QQC2.ComboBox {
            objectName: "modeCombo"
            Kirigami.FormData.label: i18nd(K.domain, "Run:")
            textRole: "text"
            valueRole: "value"
            model: [
                { value: "", text: i18ndc(K.domain, "@item:inlistbox run mode hint", "Automatic") },
                { value: "terminal", text: i18ndc(K.domain, "@item:inlistbox run mode hint", "In a terminal") },
                { value: "detached", text: i18ndc(K.domain, "@item:inlistbox run mode hint", "In the background") }
            ]
            currentIndex: K.indexIn(model, String(sheet.draft.mode || ""))
            onActivated: index => sheet.setField("mode", model[index].value)
        }

        QQC2.CheckBox {
            objectName: "enabledCheck"
            text: i18nd(K.domain, "Enabled")
            checked: sheet.draft.enabled !== false
            onToggled: sheet.setField("enabled", checked)
        }
    }
}
