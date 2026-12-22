// SPDX-License-Identifier: GPL-2.0-or-later
//
// PresetSheet — edit one preset: name, icon and its run settings.
//
// Contract:
//  * openWith(preset, isNew, otherNames): `preset` is {id, name, icon, settings} (copied);
//    `otherNames` are the names of the other presets (a name must be 1…100 characters and unique
//    ignoring case; OK is disabled otherwise).
//  * The settings are a RunSettingsForm on the preset layer: inherited = options.resolve(global),
//    effective = options.resolve(global, settings), validity = options.validity(effective, ""),
//    with `global` = the saved runDefaults (read only). runAsRoot, rootDisplay and
//    allowDangerousEnv are not shown (not allowed in a preset).
//  * Like the Run Defaults page, "sudo without a password" is greyed out (S42) while
//    `sudoNoPasswdAllowed` (the widget's allowPasswordlessSudo, set by ConfigPresets) is false.
//  * OK emits presetAccepted({id, name, icon, settings: options.sanitize(settings, "preset")}).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.iconthemes as KIconThemes

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../forms" as Forms

Kirigami.Dialog {
    id: sheet

    property var options: RunOptions
    property var tools: null
    property var instance: null
    /// The saved runDefaults object (read only).
    property var globalLayer: ({})
    property bool isNew: true
    property var otherNames: []
    property var draft: ({ id: "", name: "", icon: "", settings: {} })
    /// The Security page's allowPasswordlessSudo as saved (off: S42 greys the method out).
    property bool sudoNoPasswdAllowed: false

    readonly property var settings: J.isObject(draft.settings) ? draft.settings : ({})
    readonly property var effective: options ? options.resolve(globalLayer, settings, {}, "") : ({})
    /// RunOptions.validity plus S42 for sudo-nopasswd while the widget does not allow it (as ConfigRunning).
    readonly property var validity: {
        const v = options ? options.validity(effective, "") : ({ disabled: [], notes: [], problems: [] });
        if (sudoNoPasswdAllowed) {
            return v;
        }
        const disabled = J.toArray(v.disabled).filter(e => !(e.field === "elevationMethod" && e.value === "sudo-nopasswd"));
        disabled.push({ field: "elevationMethod", value: "sudo-nopasswd", reason: "S42" });
        return Object.assign({}, v, { disabled: disabled });
    }
    readonly property string nameError: {
        const n = String(draft.name || "").trim();
        if (n.length < 1 || n.length > 100) {
            return i18nd(K.domain, "Enter a name of 1 to 100 characters.");
        }
        const lower = n.toLowerCase();
        if (J.toArray(otherNames).some(o => String(o).toLowerCase() === lower)) {
            return i18nd(K.domain, "Another preset already has this name.");
        }
        return "";
    }
    readonly property var globalProvenance: {
        const out = {};
        for (const k in globalLayer) {
            if (k === "env" && J.isObject(globalLayer.env)) {
                for (const n in globalLayer.env) {
                    out["env." + n] = "global";
                }
            } else {
                out[k] = "global";
            }
        }
        return out;
    }

    signal presetAccepted(var preset)

    function openWith(preset, newPreset, names) {
        draft = Object.assign({ id: "", name: "", icon: "", settings: {} }, J.clone(preset || {}));
        isNew = newPreset;
        otherNames = J.toArray(names);
        open();
    }

    function commit() {
        if (nameError !== "") {
            return false;
        }
        presetAccepted({
            id: draft.id,
            name: String(draft.name).trim(),
            icon: String(draft.icon || ""),
            settings: options.sanitize(settings, "preset")
        });
        return true;
    }

    objectName: "presetSheet"
    title: isNew ? i18ndc(K.domain, "@title:window", "Add Preset") : i18ndc(K.domain, "@title:window", "Edit Preset")
    preferredWidth: Kirigami.Units.gridUnit * 34
    padding: Kirigami.Units.largeSpacing
    standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel

    Component.onCompleted: {
        const ok = standardButton(QQC2.Dialog.Ok);
        if (ok) {
            ok.enabled = Qt.binding(() => sheet.nameError === "");
        }
    }
    onAccepted: sheet.commit()

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.FormLayout {
            Layout.fillWidth: true

            QQC2.TextField {
                objectName: "presetName"
                Kirigami.FormData.label: i18nd(K.domain, "Name:")
                text: String(sheet.draft.name || "")
                maximumLength: 100
                onTextEdited: sheet.draft = J.set(sheet.draft, "name", text)
            }
            QQC2.Label {
                objectName: "nameError"
                visible: sheet.nameError !== "" && String(sheet.draft.name || "") !== ""
                text: sheet.nameError
                color: Kirigami.Theme.negativeTextColor
                font: Kirigami.Theme.smallFont
            }
            RowLayout {
                Kirigami.FormData.label: i18nd(K.domain, "Icon:")
                QQC2.Button {
                    objectName: "presetIcon"
                    icon.name: sheet.draft.icon ? String(sheet.draft.icon) : "bookmarks"
                    text: i18ndc(K.domain, "@action:button", "Choose…")
                    onClicked: iconDialog.open()
                }
                QQC2.Button {
                    text: i18ndc(K.domain, "@action:button", "Default")
                    enabled: String(sheet.draft.icon || "") !== ""
                    onClicked: sheet.draft = J.set(sheet.draft, "icon", "")
                }
            }
        }

        Forms.RunSettingsForm {
            objectName: "presetForm"
            formLayer: "preset"
            options: sheet.options
            tools: sheet.tools
            instance: sheet.instance
            value: sheet.settings
            inherited: sheet.options ? sheet.options.resolve(sheet.globalLayer, {}, {}, "") : ({})
            effective: sheet.effective
            validity: sheet.validity
            provenance: sheet.globalProvenance
            Layout.fillWidth: true
            onEdited: newValue => sheet.draft = J.set(sheet.draft, "settings", newValue)
        }
    }

    KIconThemes.IconDialog {
        id: iconDialog
        onIconNameChanged: iconName => {
            if (iconName) {
                sheet.draft = J.set(sheet.draft, "icon", iconName);
            }
        }
    }
}
