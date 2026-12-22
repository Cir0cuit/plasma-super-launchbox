// SPDX-License-Identifier: GPL-2.0-or-later
//
// ArgsEnvSection — arguments, working directory and environment.
// Arguments are a monospace StringListEditor (empty arguments are valid); the working directory is
// three choices: automatic (""), the home folder ("~") or a folder typed or chosen with the
// PathField (absolute after "~/" expansion; a lone "~" typed there means the home folder). The
// environment is an EnvEditor that merges per variable with the inherited layers; dangerous names
// are marked for root items (validity "env" entries, S12).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../../kinds.js" as K
import "../../controls" as Controls
import ".."

Kirigami.FormLayout {
    id: section

    property var form

    /// The "Automatic (<path>)" choice shows a path: its label is plain text; the style's
    /// radio button label is AutoText.
    component PlainRadioButton: QQC2.RadioButton {
        id: plainRadio
        contentItem: QQC2.Label {
            leftPadding: plainRadio.indicator && !plainRadio.mirrored ? plainRadio.indicator.width + plainRadio.spacing : 0
            rightPadding: plainRadio.indicator && plainRadio.mirrored ? plainRadio.indicator.width + plainRadio.spacing : 0
            text: plainRadio.text
            textFormat: Text.PlainText
            elide: Text.ElideMiddle
            verticalAlignment: Text.AlignVCenter
        }
    }

    QtObject {
        id: d
        // The "This folder" choice was picked but no path has been entered yet.
        property bool customChosen: false
        readonly property string wdText: String(section.form.current("workingDir") || "")
        readonly property string choice: {
            if (customChosen) {
                return "folder";
            }
            if (wdText === "~") {
                return "home";
            }
            return wdText !== "" ? "folder" : "auto";
        }
        // Reset, or changed elsewhere: the choice follows the value again.
        onWdTextChanged: customChosen = false
        readonly property string automaticText: {
            const eff = section.form.effective || {};
            const dir = eff.workingDir;
            if (section.form.formLayer === "item" && dir) {
                return i18nd(K.domain, "Automatic (%1)", dir);
            }
            return i18nd(K.domain, "Automatic");
        }
    }

    Item {
        visible: section.form.formLayer !== "item"
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "Arguments and environment")
    }

    InheritField {
        field: "args"
        form: section.form
        monospace: true
        Kirigami.FormData.label: i18nd(K.domain, "Arguments:")
    }

    InheritField {
        field: "promptArgs"
        form: section.form
        checkText: i18nd(K.domain, "Ask for more arguments at every launch")
        Kirigami.FormData.label: ""
    }

    InheritField {
        id: wdField
        field: "workingDir"
        form: section.form
        editor: "custom"
        labelBuddy: wdAuto
        onIsSetChanged: d.customChosen = false
        // Bounded like the other rows: "Automatic (<path>)" made the whole form (and its twins on
        // the other pages) think it needs the path's width, so the labels went above the fields.
        Layout.preferredWidth: Kirigami.Units.gridUnit * 20
        Kirigami.FormData.label: i18nd(K.domain, "Working folder:")

        ColumnLayout {
            spacing: 0
            Layout.fillWidth: true

            // The third button is in a row with its field, so the three need a group to exclude
            // each other.
            QQC2.ButtonGroup {
                id: wdGroup
            }
            PlainRadioButton {
                id: wdAuto
                objectName: "wdAuto"
                QQC2.ButtonGroup.group: wdGroup
                text: d.automaticText
                Layout.fillWidth: true // may shrink: the path elides in the middle
                checked: d.choice === "auto"
                enabled: !section.form.readOnly
                onToggled: {
                    if (checked) {
                        d.customChosen = false;
                        wdField.set("");
                    }
                }
            }
            QQC2.RadioButton {
                objectName: "wdHome"
                QQC2.ButtonGroup.group: wdGroup
                text: i18nd(K.domain, "Home folder")
                checked: d.choice === "home"
                enabled: !section.form.readOnly
                onToggled: {
                    if (checked) {
                        d.customChosen = false;
                        wdField.set("~");
                    }
                }
            }
            RowLayout {
                Layout.fillWidth: true
                QQC2.RadioButton {
                    objectName: "wdFolder"
                    QQC2.ButtonGroup.group: wdGroup
                    text: i18nd(K.domain, "This folder:")
                    checked: d.choice === "folder"
                    enabled: !section.form.readOnly
                    onToggled: {
                        if (checked) {
                            d.customChosen = true;
                        }
                    }
                }
                Controls.PathField {
                    objectName: "wdPath"
                    folder: true
                    keepTilde: true
                    enabled: d.choice === "folder" && !section.form.readOnly
                    value: d.choice === "folder" && d.wdText !== "~" ? d.wdText : ""
                    Layout.fillWidth: true
                    onEdited: path => {
                        d.customChosen = false;
                        wdField.set(path);
                    }
                }
            }
        }
    }

    InheritField {
        id: envField
        field: "env"
        form: section.form
        editor: "custom"
        showCaption: false
        labelBuddy: envEditor.firstRow
        Layout.preferredWidth: Kirigami.Units.gridUnit * 20 // bounded, see workingDir; the rows still fill
        Kirigami.FormData.label: i18nd(K.domain, "Environment:")

        EnvEditor {
            id: envEditor
            objectName: "envEditor"
            value: (section.form.value || {}).env
            inherited: (section.form.inherited || {}).env || ({})
            provenance: section.form.provenance || ({})
            presetName: section.form.presetName
            options: section.form.options
            globalLayer: section.form.formLayer === "global"
            disabledNames: {
                const list = section.form.validity && section.form.validity.disabled ? section.form.validity.disabled : [];
                return list.filter(e => e.field === "env").map(e => String(e.value));
            }
            rootItem: section.form.formLayer === "item" && section.form.effectiveRoot
            allowDangerous: section.form.current("allowDangerousEnv") === true
            readOnly: section.form.readOnly
            Layout.fillWidth: true
            onEdited: newEnv => {
                if (newEnv === undefined) {
                    envField.reset();
                } else {
                    envField.set(newEnv);
                }
            }
        }
    }

    InheritField {
        field: "inheritEnv"
        form: section.form
        checkText: i18nd(K.domain, "Start from Plasma's environment")
        Kirigami.FormData.label: ""
    }
}
