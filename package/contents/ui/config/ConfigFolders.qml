// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigFolders — the watched folders, the files added one by one, and what dropping files does.
//
// Contract:
//  * Declares cfg_folders, cfg_dropAction, cfg_dropFolderId (+ *Default) only. The folder list is
//    J.parse(cfg_folders, []); every change assigns cfg_folders = J.stringify(newArray), so an
//    unchanged page writes back an equal string. New ids come from options.newId().
//  * One row per folder with its summary, an Enabled switch, Edit / Move Up / Move Down /
//    Remove, and its problems: the instance's folderProblems, the sidecar status of the store
//    (untrusted, invalid, newer, unsupported, error), the folder findings of the safety checker
//    (S09, S35, S36; safety.checkFolder is called for every folder once the instance is known) and a
//    second entry with the same path.
//  * "Add Folder…" (disabled at 64 folders) → folder dialog → FolderSheet. Remove asks
//    first; for saved folders in read/sync mode it first asks whether to keep the settings of the
//    .launchbox.json file (Keep → store.importSidecar(id, false) right before the change).
//    The same question comes when a saved folder is switched from read/sync to off.
//  * The added files of the store (immediate: store.addExtraFiles / removeExtraFile).
//  * cfg_dropAction and cfg_dropFolderId (folder choice only for copy / move). The folder choice
//    shows the stored folder, else the first enabled folder; choosing copy / move (or changing the
//    folder list while it is chosen) stores that default.
//  * The live parts need the widget's instance (ModuleInfo.instanceForApplet(Plasmoid.id),
//    else instanceFor(instanceToken), again on instancesChanged); without it a message says the
//    widget is still starting and the cfg_ editing keeps working. Tests set lookupInstance: false
//    and pass `instance`, `options` and `configuration` themselves.

import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls

KCMUtils.ScrollViewKCM {
    id: page

    property string cfg_folders
    property string cfg_foldersDefault
    property string cfg_dropAction
    property string cfg_dropActionDefault
    property string cfg_dropFolderId
    property string cfg_dropFolderIdDefault

    // ---- backends ----
    property var options: RunOptions
    property var configuration: d.attachedConfiguration()
    property bool lookupInstance: true
    property var instance: null
    readonly property bool hasInstance: instance !== null && instance !== undefined
    readonly property var store: hasInstance ? instance.store : null

    readonly property var folders: J.parse(cfg_folders, [])
    readonly property int maxFolders: 64
    readonly property string homeDir: {
        const url = String(StandardPaths.writableLocation(StandardPaths.HomeLocation));
        return url.startsWith("file://") ? decodeURIComponent(url.slice(7)) : url;
    }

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

    /// The folder copy / move drops go into: the stored one while it is listed, else the first
    /// enabled folder, else the first folder ("" without folders).
    function dropFolderFor(list, storedId) {
        if (list.some(f => f && f.id === storedId)) {
            return storedId;
        }
        const enabled = list.find(f => f && f.enabled !== false);
        return enabled ? String(enabled.id) : (list.length > 0 ? String(list[0].id) : "");
    }

    /// Copy / move need a stored folder: when the choice shows the default, store it.
    function settleDropFolder(list) {
        if (cfg_dropAction === "copy" || cfg_dropAction === "move") {
            const id = dropFolderFor(list, cfg_dropFolderId);
            if (id !== cfg_dropFolderId) {
                cfg_dropFolderId = id;
            }
        }
    }

    function writeFolders(list) {
        cfg_folders = J.stringify(list);
        settleDropFolder(list);
    }

    function indexOfId(id) {
        for (let i = 0; i < folders.length; ++i) {
            if (folders[i].id === id) {
                return i;
            }
        }
        return -1;
    }

    /// The store already knows the folder (it was applied before).
    function isSaved(id) {
        if (!store) {
            return false;
        }
        const list = J.toArray(store.folders);
        return list.some(f => f && f.id === id);
    }

    function tilde(path) {
        const p = String(path || "");
        if (homeDir !== "" && (p === homeDir || p.startsWith(homeDir + "/"))) {
            return "~" + p.slice(homeDir.length);
        }
        return p;
    }

    /// The path as the scanner compares it: "//" collapsed, "." and ".." resolved, no trailing "/".
    function cleanPath(path) {
        const out = [];
        for (const part of String(path || "").split("/")) {
            if (part === "" || part === ".") {
                continue;
            }
            if (part === "..") {
                out.pop();
            } else {
                out.push(part);
            }
        }
        return "/" + out.join("/");
    }

    function baseName(path) {
        const p = String(path || "");
        const i = p.lastIndexOf("/");
        return i >= 0 ? p.slice(i + 1) : p;
    }

    function folderLabel(entry) {
        return entry.label ? String(entry.label) : baseName(entry.path);
    }

    function tl(label) {
        return label ? i18nd(K.domain, label) : "";
    }

    function sidecarModeText(mode) {
        switch (mode) {
        case "read":
            return i18ndc(K.domain, "folder settings file mode", "read");
        case "sync":
            return i18ndc(K.domain, "folder settings file mode", "read and write");
        }
        return i18ndc(K.domain, "folder settings file mode", "off");
    }

    function summary(entry) {
        let kinds;
        if (J.isList(entry.kinds)) {
            const labels = J.toArray(entry.kinds).map(k => tl(K.kindLabel(k)) || k);
            kinds = labels.length > 0 ? labels.join(i18ndc(K.domain, "@info list separator", ", ")) : i18nd(K.domain, "no kinds");
        } else {
            kinds = i18nd(K.domain, "all enabled kinds");
        }
        return i18nd(K.domain, "Depth %1 · %2 · folder settings: %3", Number(entry.depth || 0), kinds, sidecarModeText(entry.sidecar));
    }

    /// [{type, text}] for the folder at `index`.
    function problemsOf(index) {
        const entry = folders[index];
        const out = [];
        if (!entry) {
            return out;
        }
        for (let i = 0; i < index; ++i) {
            // An entry that is switched off lists nothing; another one may list less than this one.
            if (folders[i].enabled !== false && cleanPath(folders[i].path) === cleanPath(entry.path)) {
                out.push({ type: "warning", text: i18nd(K.domain, "This folder is already in the list; files listed there are not added twice.") });
                break;
            }
        }
        if (hasInstance) {
            for (const p of J.toArray(instance.folderProblems)) {
                if (p && p.folderId === entry.id) {
                    out.push({ type: "warning", text: String(p.message || p.code) });
                }
            }
            const status = store && store.sidecarStatus ? store.sidecarStatus[entry.id] : undefined;
            if (status && ["untrusted", "invalid", "newer", "unsupported", "error"].indexOf(status.state) !== -1) {
                out.push({ type: status.state === "untrusted" ? "warning" : "error",
                           text: String(status.message || tl(K.sidecarStateLabel(status.state)) || status.state) });
            }
            for (const f of J.toArray(d.folderFindings[entry.id])) {
                const text = f.text ? String(f.text) : page.options.findingText(f.code, J.toArray(f.args));
                out.push({ type: f.severity === "info" ? "info" : "warning", text: text || String(f.code) });
            }
        }
        return out;
    }

    function checkFolders() {
        if (!hasInstance || !instance.safety) {
            return;
        }
        for (const f of folders) {
            if (f && f.id && f.path) {
                instance.safety.checkFolder(f.id, f.path);
            }
        }
    }

    // ---- actions ----

    function startAdd(path) {
        if (folders.length >= maxFolders) {
            return;
        }
        folderSheet.openWith({ id: options.newId(), path: String(path || ""), enabled: true, depth: 0, include: [], exclude: [],
                               showHidden: false, followSymlinks: true, label: "", sidecar: "off" }, true, false);
    }

    function editFolder(index) {
        const entry = folders[index];
        if (entry) {
            folderSheet.openWith(entry, false, isSaved(entry.id));
        }
    }

    /// FolderSheet OK: append or replace; leaving read/sync first asks whether to keep the sidecar's
    /// settings.
    function saveFolder(entry) {
        const index = indexOfId(entry.id);
        if (index === -1) {
            if (folders.length < maxFolders) {
                writeFolders(folders.concat([entry]));
            }
            return;
        }
        const old = folders[index];
        const apply = () => writeFolders(J.replaceAt(page.folders, page.indexOfId(entry.id), entry));
        if (isSaved(entry.id) && (old.sidecar === "read" || old.sidecar === "sync") && (entry.sidecar || "off") === "off") {
            askKeepSidecar(entry.id, apply);
        } else {
            apply();
        }
    }

    function setEnabled(index, on) {
        const entry = folders[index];
        if (entry) {
            writeFolders(J.replaceAt(folders, index, J.set(entry, "enabled", on)));
        }
    }

    function moveFolder(from, to) {
        if (to >= 0 && to < folders.length) {
            writeFolders(J.move(folders, from, to));
        }
    }

    /// Remove: the keep question (saved read/sync folders), then the confirmation, then the change.
    function removeFolder(index) {
        const entry = folders[index];
        if (!entry) {
            return;
        }
        const id = entry.id;
        const confirmRemove = keep => {
            removeDialog.message = i18nd(K.domain, "Stop watching %1? Its items disappear from the widget; their settings are kept.",
                                         page.tilde(entry.path));
            removeDialog.action = () => {
                if (keep && page.store) {
                    page.store.importSidecar(id, false);
                }
                const i = page.indexOfId(id);
                if (i !== -1) {
                    page.writeFolders(J.removeAt(page.folders, i));
                }
            };
            removeDialog.open();
        };
        if (isSaved(id) && (entry.sidecar === "read" || entry.sidecar === "sync")) {
            keepDialog.ask(keep => confirmRemove(keep));
        } else {
            confirmRemove(false);
        }
    }

    /// The keep question for a mode change: Keep imports at once, then the change; Do Not Keep
    /// only changes.
    function askKeepSidecar(id, apply) {
        keepDialog.ask(keep => {
            if (keep && page.store) {
                page.store.importSidecar(id, false);
            }
            apply();
        });
    }

    objectName: "configFolders"

    QtObject {
        id: d

        property var folderFindings: ({})
        property bool completed: false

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
        findInstance();
        d.completed = true;
        checkFolders();
    }
    onInstanceChanged: {
        if (d.completed) {
            checkFolders();
        }
    }

    Connections {
        target: ModuleInfo
        function onInstancesChanged() {
            page.findInstance();
        }
    }

    Connections {
        target: page.hasInstance ? page.instance.safety : null
        ignoreUnknownSignals: true
        function onFolderChecked(folderId, findings) {
            d.folderFindings = J.set(d.folderFindings, folderId, J.toArray(findings).map(f => ({
                code: f.code, severity: f.severity, args: J.toArray(f.args), text: f.text
            })));
        }
    }

    header: ColumnLayout {
        spacing: Kirigami.Units.smallSpacing

        Kirigami.InlineMessage {
            objectName: "noInstance"
            visible: !page.hasInstance
            type: Kirigami.MessageType.Information
            text: i18nd(K.domain, "The widget is still starting; some information is not shown yet.")
            Layout.fillWidth: true
        }

        RowLayout {
            Layout.fillWidth: true
            QQC2.Button {
                objectName: "addFolder"
                icon.name: "folder-new"
                text: i18ndc(K.domain, "@action:button", "Add Folder…")
                enabled: page.folders.length < page.maxFolders
                onClicked: folderDialog.open()
            }
            Item {
                Layout.fillWidth: true
            }
        }
    }

    view: ListView {
        id: folderList
        objectName: "folderList"
        model: page.folders
        reuseItems: false
        clip: true

        delegate: QQC2.ItemDelegate {
            id: row

            required property var modelData
            required property int index
            readonly property var problems: page.problemsOf(index)

            objectName: "folder-" + index
            width: ListView.view.width
            hoverEnabled: false
            down: false

            contentItem: ColumnLayout {
                spacing: Kirigami.Units.smallSpacing

                RowLayout {
                    spacing: Kirigami.Units.largeSpacing
                    Layout.fillWidth: true

                    Kirigami.Icon {
                        source: row.problems.length > 0 ? "dialog-warning" : "folder"
                        Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                        Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                    }
                    ColumnLayout {
                        spacing: 0
                        Layout.fillWidth: true
                        QQC2.Label {
                            text: page.folderLabel(row.modelData)
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                        QQC2.Label {
                            text: page.tilde(row.modelData.path)
                            textFormat: Text.PlainText
                            font: Kirigami.Theme.smallFont
                            elide: Text.ElideMiddle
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
                    QQC2.Switch {
                        objectName: "folderEnabled"
                        checked: row.modelData.enabled !== false
                        Accessible.name: i18ndc(K.domain, "@option:check", "Enabled")
                        QQC2.ToolTip.text: Accessible.name
                        QQC2.ToolTip.visible: hovered
                        onToggled: page.setEnabled(row.index, checked)
                    }
                    QQC2.ToolButton {
                        objectName: "editFolder"
                        icon.name: "document-edit"
                        display: QQC2.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Edit…")
                        Accessible.name: text
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.editFolder(row.index)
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
                        onClicked: page.moveFolder(row.index, row.index - 1)
                    }
                    QQC2.ToolButton {
                        objectName: "moveDown"
                        icon.name: "go-down"
                        display: QQC2.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Move Down")
                        enabled: row.index < page.folders.length - 1
                        Accessible.name: text
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.moveFolder(row.index, row.index + 1)
                    }
                    QQC2.ToolButton {
                        objectName: "removeFolder"
                        icon.name: "list-remove"
                        display: QQC2.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Remove…")
                        Accessible.name: text
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.removeFolder(row.index)
                    }
                }

                Repeater {
                    model: row.problems
                    delegate: Controls.HintMessage {
                        required property var modelData
                        objectName: "folderProblem"
                        type: modelData.type
                        text: modelData.text
                        Layout.fillWidth: true
                    }
                }
            }
        }

        footer: ColumnLayout {
            width: folderList.width
            spacing: Kirigami.Units.smallSpacing

            // Stands in for the rows: part of the footer, so it takes room in the flow and the
            // sections below move down (centred over the list it covered the drop settings).
            Kirigami.PlaceholderMessage {
                objectName: "noFolders"
                visible: folderList.count === 0
                icon.name: "folder"
                text: i18nd(K.domain, "Add a folder to get started")
                explanation: i18nd(K.domain, "Click “Add Folder…” and pick a folder with your scripts or programs, for example ~/bin or ~/Applications. Everything in it that can run appears in the widget as an icon.")
                Layout.fillWidth: true
                Layout.topMargin: Kirigami.Units.gridUnit * 2
                Layout.bottomMargin: Kirigami.Units.gridUnit
                Layout.leftMargin: Kirigami.Units.gridUnit * 2
                Layout.rightMargin: Kirigami.Units.gridUnit * 2
            }

            Kirigami.Separator {
                Layout.fillWidth: true
                Layout.topMargin: Kirigami.Units.largeSpacing
            }

            // ---- added files (immediate) ----
            // Styled like the FormLayout section titles on the same page (left-aligned list headings
            // next to centred form titles look like two different pages).
            Kirigami.Heading {
                level: 3
                type: Kirigami.Heading.Type.Primary
                Layout.alignment: Qt.AlignHCenter
                Layout.topMargin: Kirigami.Units.largeSpacing
                text: i18nd(K.domain, "Added files")
            }
            QQC2.Label {
                visible: page.hasInstance
                text: i18nd(K.domain, "Changes here apply at once.")
                font: Kirigami.Theme.smallFont
                Layout.leftMargin: Kirigami.Units.largeSpacing
            }
            Repeater {
                objectName: "extraFiles"
                model: page.hasInstance && page.store ? J.toArray(page.store.extraFiles) : []
                delegate: RowLayout {
                    required property string modelData
                    objectName: "extraFile"
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.largeSpacing
                    Kirigami.Icon {
                        source: "document-new"
                        Layout.preferredWidth: Kirigami.Units.iconSizes.small
                        Layout.preferredHeight: Kirigami.Units.iconSizes.small
                    }
                    QQC2.Label {
                        text: page.tilde(modelData)
                        textFormat: Text.PlainText
                        elide: Text.ElideMiddle
                        Layout.fillWidth: true
                    }
                    QQC2.ToolButton {
                        objectName: "removeExtraFile"
                        icon.name: "list-remove"
                        display: QQC2.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Remove")
                        Accessible.name: text
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.store.removeExtraFile(modelData)
                    }
                }
            }
            QQC2.Button {
                objectName: "addFiles"
                visible: page.hasInstance
                icon.name: "list-add"
                text: i18ndc(K.domain, "@action:button", "Add Files…")
                Layout.leftMargin: Kirigami.Units.largeSpacing
                onClicked: filesDialog.open()
            }

            // ---- dropping files ----
            Kirigami.FormLayout {
                Layout.fillWidth: true

                Item {
                    Kirigami.FormData.isSection: true
                    Kirigami.FormData.label: i18nd(K.domain, "Dropping files on the widget")
                }
                QQC2.ComboBox {
                    objectName: "dropAction"
                    Kirigami.FormData.label: i18nd(K.domain, "When files are dropped:")
                    textRole: "text"
                    valueRole: "value"
                    model: [
                        { value: "ask", text: i18ndc(K.domain, "@item:inlistbox drop action", "Ask") },
                        { value: "link", text: i18ndc(K.domain, "@item:inlistbox drop action", "Add in place") },
                        { value: "copy", text: i18ndc(K.domain, "@item:inlistbox drop action", "Copy into a folder") },
                        { value: "move", text: i18ndc(K.domain, "@item:inlistbox drop action", "Move into a folder") }
                    ]
                    currentIndex: K.indexIn(model, page.cfg_dropAction)
                    onActivated: index => {
                        page.cfg_dropAction = model[index].value;
                        page.settleDropFolder(page.folders);
                    }
                }
                QQC2.ComboBox {
                    id: dropFolderCombo
                    objectName: "dropFolder"
                    Kirigami.FormData.label: i18nd(K.domain, "Into:")
                    enabled: page.cfg_dropAction === "copy" || page.cfg_dropAction === "move"
                    textRole: "text"
                    valueRole: "value"
                    model: page.folders.map(f => ({ value: f.id, text: page.folderLabel(f) }))
                    // Without a stored (or with a removed) folder the choice shows the default one.
                    currentIndex: K.indexIn(model, page.dropFolderFor(page.folders, page.cfg_dropFolderId))
                    onActivated: index => page.cfg_dropFolderId = model[index].value
                    // Folder labels and paths are plain text; the style's popup rows are AutoText.
                    delegate: QQC2.ItemDelegate {
                        id: dropRow
                        required property var modelData
                        required property int index
                        width: ListView.view ? ListView.view.width : implicitWidth
                        highlighted: dropFolderCombo.highlightedIndex === index
                        text: String(modelData.text)
                        contentItem: QQC2.Label {
                            text: dropRow.text
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            verticalAlignment: Text.AlignVCenter
                        }
                    }
                }
            }
        }
    }

    FolderDialog {
        id: folderDialog
        onAccepted: {
            const url = String(selectedFolder);
            page.startAdd(url.startsWith("file://") ? decodeURIComponent(url.slice(7)) : url);
        }
    }

    FileDialog {
        id: filesDialog
        fileMode: FileDialog.OpenFiles
        onAccepted: {
            const paths = [];
            for (const u of selectedFiles) {
                const s = String(u);
                paths.push(s.startsWith("file://") ? decodeURIComponent(s.slice(7)) : s);
            }
            if (paths.length > 0 && page.store) {
                page.store.addExtraFiles(paths);
            }
        }
    }

    FolderSheet {
        id: folderSheet
        store: page.store
        onFolderAccepted: entry => page.saveFolder(entry)
    }

    Kirigami.PromptDialog {
        id: removeDialog
        objectName: "removeDialog"
        property var action: null
        property string message
        title: i18ndc(K.domain, "@title:window", "Remove Folder")
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAccepted: {
            if (action) {
                action();
            }
            action = null;
        }
        onRejected: action = null
        // The text holds a path or name: plain text; the subtitle label is AutoText.
        QQC2.Label {
            objectName: "removeText"
            text: removeDialog.message
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }

    Kirigami.PromptDialog {
        id: keepDialog
        objectName: "keepDialog"
        property var answer: null
        function ask(callback) {
            answer = callback;
            open();
        }
        function reply(keep) {
            const cb = answer;
            answer = null;
            close();
            if (cb) {
                cb(keep);
            }
        }
        title: i18ndc(K.domain, "@title:window", "Folder Settings File")
        subtitle: i18nd(K.domain, "Keep the settings from .launchbox.json in this widget?")
        standardButtons: QQC2.Dialog.Cancel
        customFooterActions: [
            Kirigami.Action {
                text: i18ndc(K.domain, "@action:button", "Keep")
                onTriggered: keepDialog.reply(true)
            },
            Kirigami.Action {
                text: i18ndc(K.domain, "@action:button", "Do Not Keep")
                onTriggered: keepDialog.reply(false)
            }
        ]
        onRejected: answer = null
    }
}
