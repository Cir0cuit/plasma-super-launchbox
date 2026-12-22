// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigPresets — named run-setting presets.
//
// Contract:
//  * Declares cfg_presets (+ Default) only. The list is J.parse(cfg_presets, []); every change
//    assigns cfg_presets = J.stringify(newArray); new ids from options.newId().
//  * The item editor's "Save Settings as Preset…" writes presets from the widget. While this
//    page has no unsaved edit (cfg_presets equals the value it last took from the configuration),
//    such an outside change is copied into the page; with an unsaved edit the page keeps it and
//    Apply wins.
//  * Each row: icon, name, a summary of up to four set fields, Edit, Duplicate
//    (new id, "%1 (copy)"), Move Up / Move Down, Remove (asks; linked items keep running with their
//    own settings). "Add Preset…" is disabled at 100 presets. It and Edit open the PresetSheet.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J

KCMUtils.ScrollViewKCM {
    id: page

    property string cfg_presets
    property string cfg_presetsDefault

    // ---- backends ----
    property var options: RunOptions
    property var configuration: d.attachedConfiguration()
    property bool lookupInstance: true
    property var instance: null
    readonly property bool hasInstance: instance !== null && instance !== undefined

    readonly property var presets: J.parse(cfg_presets, [])
    readonly property int maxPresets: 100

    function findInstance() {
        if (!lookupInstance) {
            return;
        }
        let found = null;
        const appletId = d.attachedAppletId();
        if (appletId > 0) {
            found = ModuleInfo.instanceForApplet(appletId);
        }
        if (!found && configuration && configuration.instanceToken) {
            found = ModuleInfo.instanceFor(String(configuration.instanceToken));
        }
        instance = found;
    }

    function writePresets(list) {
        cfg_presets = J.stringify(list);
    }

    function indexOfId(id) {
        for (let i = 0; i < presets.length; ++i) {
            if (presets[i].id === id) {
                return i;
            }
        }
        return -1;
    }

    function namesExcept(id) {
        return presets.filter(p => p.id !== id).map(p => String(p.name));
    }

    function globalLayer() {
        const cfg = configuration;
        return J.parse(cfg && typeof cfg.runDefaults === "string" ? cfg.runDefaults : "", {});
    }

    function tl(label) {
        return label ? i18nd(K.domain, label) : "";
    }

    /// Up to four set fields, e.g. "In the background · Proton · Priority 5".
    function summary(preset) {
        const s = J.isObject(preset.settings) ? preset.settings : {};
        const parts = [];
        for (const name of Object.keys(s)) {
            if (parts.length >= 4) {
                break;
            }
            const v = s[name];
            const fieldText = tl(K.fieldLabel(name)) || name;
            if (typeof v === "string" && tl(K.valueLabel(name, v)) !== "") {
                parts.push(tl(K.valueLabel(name, v)));
            } else if (typeof v === "boolean") {
                parts.push(v ? fieldText : i18ndc(K.domain, "preset summary: a switched-off setting", "%1: off", fieldText));
            } else if (J.isList(v) || J.isObject(v)) {
                parts.push(fieldText);
            } else {
                parts.push(i18ndc(K.domain, "preset summary: field and value", "%1 %2", fieldText, String(v)));
            }
        }
        return parts.length > 0 ? parts.join(" · ") : i18nd(K.domain, "No settings yet");
    }

    function addPreset() {
        if (presets.length >= maxPresets) {
            return;
        }
        presetSheet.openWith({ id: options.newId(), name: "", icon: "", settings: {} }, true, namesExcept(""));
    }

    function editPreset(index) {
        const p = presets[index];
        if (p) {
            presetSheet.openWith(p, false, namesExcept(p.id));
        }
    }

    function savePreset(preset) {
        const i = indexOfId(preset.id);
        if (i === -1) {
            if (presets.length < maxPresets) {
                writePresets(presets.concat([preset]));
            }
        } else {
            writePresets(J.replaceAt(presets, i, preset));
        }
    }

    function duplicatePreset(index) {
        const p = presets[index];
        if (!p || presets.length >= maxPresets) {
            return;
        }
        const names = presets.map(x => String(x.name).toLowerCase());
        let name = i18nd(K.domain, "%1 (copy)", p.name);
        for (let n = 2; names.indexOf(name.toLowerCase()) !== -1 && n < 1000; ++n) {
            name = i18nd(K.domain, "%1 (copy %2)", p.name, n);
        }
        writePresets(J.insertAt(presets, index + 1, { id: options.newId(), name: name.slice(0, 100), icon: p.icon || "",
                                                      settings: J.clone(p.settings || {}) }));
    }

    function movePreset(from, to) {
        if (to >= 0 && to < presets.length) {
            writePresets(J.move(presets, from, to));
        }
    }

    function removePreset(index) {
        const p = presets[index];
        if (!p) {
            return;
        }
        removeDialog.presetId = p.id;
        removeDialog.message = i18nd(K.domain, "Remove the preset “%1”? Items that use it keep running with their own settings.", p.name);
        removeDialog.open();
    }

    objectName: "configPresets"

    QtObject {
        id: d

        property string loaded

        function attachedConfiguration() {
            try {
                const c = Plasmoid.configuration;
                return c ? c : null;
            } catch (e) {
                return null;
            }
        }
        function attachedAppletId() {
            try {
                const id = Plasmoid.id;
                return typeof id === "number" ? id : 0;
            } catch (e) {
                return 0;
            }
        }
    }

    Component.onCompleted: {
        d.loaded = cfg_presets;
        findInstance();
    }

    Connections {
        target: ModuleInfo
        function onInstancesChanged() {
            page.findInstance();
        }
    }

    // Follow presets written by the widget while there is no unsaved edit.
    Connections {
        target: page.configuration
        ignoreUnknownSignals: true
        function onValueChanged(key, value) {
            if (key !== "presets") {
                return;
            }
            if (page.cfg_presets === d.loaded) {
                page.cfg_presets = String(value);
            }
            d.loaded = String(value);
        }
    }

    header: RowLayout {
        QQC2.Button {
            objectName: "addPreset"
            icon.name: "list-add"
            text: i18ndc(K.domain, "@action:button", "Add Preset…")
            enabled: page.presets.length < page.maxPresets
            onClicked: page.addPreset()
        }
        Item {
            Layout.fillWidth: true
        }
    }

    view: ListView {
        id: presetList
        objectName: "presetList"
        model: page.presets
        clip: true

        delegate: QQC2.ItemDelegate {
            id: row

            required property var modelData
            required property int index

            objectName: "preset-" + index
            width: ListView.view.width
            hoverEnabled: false
            down: false

            contentItem: RowLayout {
                spacing: Kirigami.Units.largeSpacing

                Kirigami.Icon {
                    source: row.modelData.icon ? String(row.modelData.icon) : "bookmarks"
                    Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                    Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                }
                ColumnLayout {
                    spacing: 0
                    Layout.fillWidth: true
                    QQC2.Label {
                        text: String(row.modelData.name)
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                    QQC2.Label {
                        objectName: "summary"
                        text: page.summary(row.modelData)
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        color: Kirigami.Theme.disabledTextColor
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                }
                QQC2.ToolButton {
                    objectName: "editPreset"
                    icon.name: "document-edit"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Edit…")
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.editPreset(row.index)
                }
                QQC2.ToolButton {
                    objectName: "duplicatePreset"
                    icon.name: "edit-copy"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Duplicate")
                    enabled: page.presets.length < page.maxPresets
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.duplicatePreset(row.index)
                }
                QQC2.ToolButton {
                    objectName: "moveUp"
                    icon.name: "go-up"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Move Up")
                    enabled: row.index > 0
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.movePreset(row.index, row.index - 1)
                }
                QQC2.ToolButton {
                    objectName: "moveDown"
                    icon.name: "go-down"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Move Down")
                    enabled: row.index < page.presets.length - 1
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.movePreset(row.index, row.index + 1)
                }
                QQC2.ToolButton {
                    objectName: "removePreset"
                    icon.name: "list-remove"
                    display: QQC2.AbstractButton.IconOnly
                    text: i18ndc(K.domain, "@action:button", "Remove…")
                    Accessible.name: text
                    QQC2.ToolTip.text: text
                    QQC2.ToolTip.visible: hovered
                    onClicked: page.removePreset(row.index)
                }
            }
        }

        Kirigami.PlaceholderMessage {
            anchors.centerIn: parent
            width: parent.width - Kirigami.Units.gridUnit * 4
            visible: presetList.count === 0
            icon.name: "bookmarks"
            text: i18nd(K.domain, "No presets yet")
            explanation: i18nd(K.domain, "A preset is a named set of run settings that several items can share.")
        }
    }

    PresetSheet {
        id: presetSheet
        options: page.options
        tools: page.hasInstance ? page.instance.tools : null
        instance: page.instance
        globalLayer: page.globalLayer()
        sudoNoPasswdAllowed: page.configuration !== null && page.configuration !== undefined && page.configuration.allowPasswordlessSudo === true
        onPresetAccepted: preset => page.savePreset(preset)
    }

    Kirigami.PromptDialog {
        id: removeDialog
        objectName: "removeDialog"
        property string presetId
        property string message
        title: i18ndc(K.domain, "@title:window", "Remove Preset")
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAccepted: {
            const i = page.indexOfId(presetId);
            if (i !== -1) {
                page.writePresets(J.removeAt(page.presets, i));
            }
        }
        // The text holds a path or name: plain text; the subtitle label is AutoText.
        QQC2.Label {
            objectName: "removeText"
            text: removeDialog.message
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }
}
