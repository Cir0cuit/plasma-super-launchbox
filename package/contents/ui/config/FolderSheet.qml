// SPDX-License-Identifier: GPL-2.0-or-later
//
// FolderSheet — edit one watched folder.
//
// Contract:
//  * open(entry, isNew, saved): `entry` is a folder object (copied, never changed); OK emits
//    folderAccepted(newEntry) with a NEW object, Cancel emits nothing.
//  * Fields: folder (absolute path, required), label (≤ 200, placeholder = basename), enabled,
//    depth 0…8, include/exclude globs (empty entries refused), "Use its own file kinds" with one
//    check box per kind toggle (an empty list warns that the folder lists nothing), hidden files,
//    symbolic links, and the sidecar mode off / read / sync.
//  * For folders the store already knows (`saved`), "Import Now…" and "Export Now" act at
//    once through `store`.
//  * Paths, labels and patterns are plain text.
//  * Sizing: the dialog takes the form's implicit width (no preferredWidth); the wrapping texts and
//    wide fields declare fieldWidth as their preferred width. Their own implicit width is the
//    unwrapped text, which pushed the FormLayout into its narrow mode (centred, fields wider than
//    the dialog and under the scroll bar). A style that draws the scroll bar over the content gets
//    scrollBarReserve as the form's right margin.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls
import "../forms" as Forms

Kirigami.Dialog {
    id: sheet

    /// ItemStore of the instance, or null (then the sidecar actions are hidden).
    property var store: null
    property bool isNew: true
    property bool saved: false
    property var draft: ({})

    /// Preferred width of the field column: wrapping texts fill it and wrap inside it.
    readonly property real fieldWidth: Kirigami.Units.gridUnit * 20
    /// Room for a scroll bar the style draws over the content (the desktop style pads the view).
    readonly property real scrollBarReserve: {
        const view = contentItem;
        const bar = view ? view.QQC2.ScrollBar.vertical : null;
        return bar && bar.visible && view.rightPadding < bar.width ? bar.width : 0;
    }
    readonly property var kindToggles: ["elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpak"]
    readonly property bool pathValid: typeof draft.path === "string" && draft.path.startsWith("/")
    readonly property bool ownKinds: J.isList(draft.kinds)
    readonly property string baseName: {
        const p = String(draft.path || "");
        const i = p.lastIndexOf("/");
        return i >= 0 ? p.slice(i + 1) : p;
    }

    signal folderAccepted(var entry)

    function openWith(entry, newEntry, isSaved) {
        draft = J.clone(entry);
        isNew = newEntry;
        saved = isSaved;
        folderPath.showValue();
        open();
    }

    function setField(name, v) {
        draft = J.set(draft, name, v);
    }

    /// OK: emits the edited entry (only with a valid path).
    function commit() {
        if (!pathValid || String(draft.label || "").length > 200) {
            return false;
        }
        folderAccepted(J.clone(draft));
        return true;
    }

    function tl(label) {
        return label ? i18nd(K.domain, label) : "";
    }

    objectName: "folderSheet"
    title: isNew ? i18ndc(K.domain, "@title:window", "Add Folder") : i18ndc(K.domain, "@title:window", "Edit Folder")
    // Kirigami.Dialog slides in from 2 gridUnits below its place. A dialog of full height then
    // reaches past the window, the popup shrinks it to fit, the centring y moves with the height
    // and QML reports a binding loop on y for every animation frame; this keeps the slide inside.
    maximumHeight: absoluteMaximumHeight - Kirigami.Units.gridUnit * 4
    padding: Kirigami.Units.largeSpacing
    standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel

    Component.onCompleted: {
        const ok = standardButton(QQC2.Dialog.Ok);
        if (ok) {
            ok.enabled = Qt.binding(() => sheet.pathValid);
        }
    }
    onAccepted: sheet.commit()

    // The dialog sets this item's width; the form inside keeps clear of the scroll bar.
    ColumnLayout {
        spacing: 0

        Kirigami.FormLayout {
            Layout.rightMargin: sheet.scrollBarReserve

            Controls.PathField {
                id: folderPath
                objectName: "folderPath"
                Kirigami.FormData.label: i18nd(K.domain, "Folder:")
                folder: true
                value: String(sheet.draft.path || "")
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
                onEdited: path => sheet.setField("path", path)
            }

            QQC2.TextField {
                objectName: "folderLabel"
                Kirigami.FormData.label: i18nd(K.domain, "Label:")
                text: String(sheet.draft.label || "")
                placeholderText: J.plainForAutoText(sheet.baseName)
                maximumLength: 200
                onEditingFinished: sheet.setField("label", text)
            }

            QQC2.CheckBox {
                objectName: "folderEnabled"
                text: i18nd(K.domain, "Enabled")
                checked: sheet.draft.enabled !== false
                onToggled: sheet.setField("enabled", checked)
            }

            QQC2.SpinBox {
                objectName: "folderDepth"
                Kirigami.FormData.label: i18nd(K.domain, "Subfolder depth:")
                from: 0
                to: 8
                value: Number(sheet.draft.depth || 0)
                onValueModified: sheet.setField("depth", value)
            }
            QQC2.Label {
                text: i18nd(K.domain, "0 lists only the files directly in the folder.")
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
            }

            Forms.StringListEditor {
                objectName: "includeList"
                Kirigami.FormData.label: i18nd(K.domain, "Include patterns:")
                value: J.toArray(sheet.draft.include)
                placeholder: "*.sh"
                validate: text => text === "" ? i18nd(K.domain, "A pattern cannot be empty.") : ""
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
                onEdited: newList => sheet.setField("include", newList)
            }
            Forms.StringListEditor {
                objectName: "excludeList"
                Kirigami.FormData.label: i18nd(K.domain, "Exclude patterns:")
                value: J.toArray(sheet.draft.exclude)
                placeholder: "old/*"
                validate: text => text === "" ? i18nd(K.domain, "A pattern cannot be empty.") : ""
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
                onEdited: newList => sheet.setField("exclude", newList)
            }
            QQC2.Label {
                text: i18nd(K.domain, "A pattern without “/” matches the file name, one with “/” the path inside the folder. * and ? do not cross folders.")
                      + "\n" + i18nd(K.domain, "Always excluded: %1", "*~ *.bak *.orig *.swp .launchbox.json")
                font: Kirigami.Theme.smallFont
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
            }

            QQC2.CheckBox {
                objectName: "ownKinds"
                Kirigami.FormData.label: i18nd(K.domain, "File kinds:")
                text: i18nd(K.domain, "Use its own file kinds")
                checked: sheet.ownKinds
                onToggled: sheet.setField("kinds", checked ? sheet.kindToggles.slice() : undefined)
            }
            Repeater {
                model: sheet.kindToggles
                delegate: QQC2.CheckBox {
                    required property string modelData
                    objectName: "kind-" + modelData
                    visible: sheet.ownKinds
                    text: sheet.tl(K.kindLabel(modelData)) || modelData
                    icon.name: K.kindIcon(modelData)
                    checked: sheet.ownKinds && J.toArray(sheet.draft.kinds).indexOf(modelData) !== -1
                    onToggled: {
                        const list = J.toArray(sheet.draft.kinds).filter(k => k !== modelData);
                        if (checked) {
                            list.push(modelData);
                        }
                        sheet.setField("kinds", sheet.kindToggles.filter(k => list.indexOf(k) !== -1));
                    }
                }
            }
            Controls.HintMessage {
                objectName: "noKindsWarning"
                visible: sheet.ownKinds && J.toArray(sheet.draft.kinds).length === 0
                type: "warning"
                text: i18nd(K.domain, "This folder will list nothing.")
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
            }

            QQC2.CheckBox {
                objectName: "showHidden"
                Kirigami.FormData.label: i18nd(K.domain, "Options:")
                text: i18nd(K.domain, "Show hidden files")
                checked: sheet.draft.showHidden === true
                onToggled: sheet.setField("showHidden", checked)
            }
            QQC2.CheckBox {
                objectName: "followSymlinks"
                text: i18nd(K.domain, "Follow symbolic links")
                checked: sheet.draft.followSymlinks !== false
                onToggled: sheet.setField("followSymlinks", checked)
            }
            QQC2.Label {
                text: i18nd(K.domain, "When this is off, linked files and folders are not listed.")
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
            }

            QQC2.RadioButton {
                objectName: "sidecarOff"
                Kirigami.FormData.label: i18nd(K.domain, "Folder settings file:")
                text: i18ndc(K.domain, "@option:radio folder settings file", "Off")
                checked: (sheet.draft.sidecar || "off") === "off"
                onToggled: if (checked) sheet.setField("sidecar", "off")
            }
            QQC2.Label {
                text: i18nd(K.domain, "A .launchbox.json file in the folder is ignored.")
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
            }
            QQC2.RadioButton {
                objectName: "sidecarRead"
                text: i18ndc(K.domain, "@option:radio folder settings file", "Read")
                checked: sheet.draft.sidecar === "read"
                onToggled: if (checked) sheet.setField("sidecar", "read")
            }
            QQC2.Label {
                text: i18nd(K.domain, "Names, icons and run settings from .launchbox.json are used; changes made here stay in this widget.")
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
            }
            QQC2.RadioButton {
                objectName: "sidecarSync"
                text: i18ndc(K.domain, "@option:radio folder settings file", "Read and write")
                checked: sheet.draft.sidecar === "sync"
                onToggled: if (checked) sheet.setField("sidecar", "sync")
            }
            QQC2.Label {
                text: i18nd(K.domain, "Changes to shared fields are also saved in the folder's .launchbox.json file. A folder settings file never makes a program run as administrator.")
                font: Kirigami.Theme.smallFont
                wrapMode: Text.Wrap
                Layout.fillWidth: true
                Layout.preferredWidth: sheet.fieldWidth
            }

            RowLayout {
                visible: sheet.saved && sheet.store !== null
                Kirigami.FormData.label: i18nd(K.domain, "Folder settings file:")
                QQC2.Button {
                    objectName: "importSidecar"
                    text: i18ndc(K.domain, "@action:button", "Import Now…")
                    onClicked: importDialog.open()
                }
                QQC2.Button {
                    objectName: "exportSidecar"
                    text: i18ndc(K.domain, "@action:button", "Export Now")
                    onClicked: sheet.store.exportSidecar(sheet.draft.id)
                }
            }
            QQC2.Label {
                visible: sheet.saved && sheet.store !== null
                text: i18nd(K.domain, "Changes here apply at once.")
                font: Kirigami.Theme.smallFont
            }
        }
    }

    Kirigami.PromptDialog {
        id: importDialog
        objectName: "importDialog"
        title: i18ndc(K.domain, "@title:window", "Import Folder Settings")
        subtitle: i18nd(K.domain, "Settings in .launchbox.json are copied into this widget. What should happen to settings you already made here?")
        standardButtons: QQC2.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: i18ndc(K.domain, "@action:button", "Keep Settings Made Here")
                onTriggered: {
                    sheet.store.importSidecar(sheet.draft.id, false);
                    importDialog.close();
                }
            },
            Kirigami.Action {
                text: i18ndc(K.domain, "@action:button", "Replace Them")
                onTriggered: {
                    sheet.store.importSidecar(sheet.draft.id, true);
                    importDialog.close();
                }
            }
        ]
    }
}
