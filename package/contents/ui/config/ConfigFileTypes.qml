// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigFileTypes — which file kinds are listed and how each extension runs.
//
// Contract:
//  * Declares cfg_fileKinds (+ Default) only. fk = J.parse(cfg_fileKinds, {}) is SPARSE against
//    the built-ins (RunOptions.builtinExtensions): a kind that is on is not stored (J.setKind), an
//    extension field equal to the built-in row is not stored (J.setExtension), an option equal to
//    its default is removed. Every change assigns cfg_fileKinds = J.stringify(fk).
//  * One check box per kind toggle, the other options, and the extension table (objectName
//    "extensionTable"): built-in ∪ stored extensions, sorted, with kind, runner, program,
//    mode, an enabled switch, "changed" + Reset for edited built-in rows and Remove for user rows;
//    Edit and "Add Extension…" open the ExtensionSheet.
//  * With the instance: detected Wine/Proton runners and Java runtimes, flatpak and
//    unsquashfs, copyable install commands for missing tools, "Detect Again" (tools.refresh()).
//  * builtinExtensions may be the extension table itself or the whole built-in fileKinds object
//    with an `extensions` member; both are read.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../controls" as Controls

KCMUtils.SimpleKCM {
    id: page

    property string cfg_fileKinds
    property string cfg_fileKindsDefault

    // ---- backends ----
    property var options: RunOptions
    property var configuration: d.attachedConfiguration()
    property bool lookupInstance: true
    property var instance: null
    readonly property bool hasInstance: instance !== null && instance !== undefined
    readonly property var tools: hasInstance ? instance.tools : null
    property var installHints: ({})
    onToolsChanged: refreshHints()

    readonly property var fk: J.parse(cfg_fileKinds, {})
    readonly property var builtinAll: options ? (options.builtinExtensions || {}) : ({})
    readonly property var builtinTable: J.isObject(builtinAll.extensions) ? builtinAll.extensions : builtinAll
    readonly property var kindToggles: ["elf", "appimage", "shell", "script", "desktop", "exe", "jar", "flatpak"]
    readonly property var optionDefaults: ({
        showNonExecutable: builtinAll.showNonExecutable !== undefined ? builtinAll.showNonExecutable : true,
        showSharedLibs: builtinAll.showSharedLibs !== undefined ? builtinAll.showSharedLibs : false,
        shNoShebang: builtinAll.shNoShebang !== undefined ? builtinAll.shNoShebang : "bash"
    })

    /// Rows of the extension table: [{ext, builtin, stored, merged, changed, user}].
    readonly property var rows: {
        const stored = J.isObject(fk.extensions) ? fk.extensions : {};
        const keys = {};
        for (const k in builtinTable) {
            if (J.isObject(builtinTable[k])) {
                keys[k] = true;
            }
        }
        for (const k in stored) {
            keys[k] = true;
        }
        return Object.keys(keys).sort().map(ext => {
            const builtin = J.isObject(builtinTable[ext]) ? builtinTable[ext] : null;
            const own = J.isObject(stored[ext]) ? stored[ext] : null;
            const merged = Object.assign({ enabled: true, kind: "script", runner: "interpreter", program: "", args: [], mode: "" },
                                         J.clone(builtin || {}), J.clone(own || {}));
            if (builtin) {
                merged.kind = builtin.kind;
            }
            return { ext: ext, builtin: builtin, stored: own, merged: merged, changed: builtin !== null && own !== null, user: builtin === null };
        });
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

    function write(next) {
        cfg_fileKinds = J.stringify(next);
    }

    function kindOn(id) {
        return !(J.isObject(fk.kinds) && fk.kinds[id] === false);
    }

    function setKind(id, on) {
        write(J.setKind(fk, id, on));
    }

    function setOption(name, v) {
        write(J.set(fk, name, v === optionDefaults[name] ? undefined : v));
    }

    function option(name) {
        return fk[name] !== undefined ? fk[name] : optionDefaults[name];
    }

    /// The program of a row as it is used: the built-in .sh row stands for the shell chosen in shNoShebang.
    function programOf(row) {
        const program = String(row.merged.program || "");
        const own = row.builtin ? String(row.builtin.program || "") : "";
        return row.ext === "sh" && row.merged.runner !== "custom" && (program === "" || program === own) ? String(option("shNoShebang")) : program;
    }

    function saveExtension(ext, entry, builtinRow) {
        let next = fk;
        let row = entry;
        if (ext === "sh" && builtinRow && entry.runner !== "custom") {
            // The row shows the shell of the option: choosing sh or bash there changes the option.
            const program = String(entry.program || "").trim();
            if (program === "sh" || program === "bash") {
                next = J.set(next, "shNoShebang", program === optionDefaults.shNoShebang ? undefined : program);
            }
            if (program === "" || program === "sh" || program === "bash") {
                row = J.set(entry, "program", builtinRow.program);
            }
        }
        write(J.setExtension(next, ext, row, builtinRow));
    }

    function resetExtension(ext) {
        write(J.resetExtension(fk, ext));
    }

    function setExtensionEnabled(row, on) {
        write(J.setExtension(fk, row.ext, J.set(row.merged, "enabled", on), row.builtin));
    }

    function editExtension(row) {
        extensionSheet.openWith(row.ext, J.set(row.merged, "program", programOf(row)), row.builtin, rows.map(r => r.ext));
    }

    function addExtension() {
        extensionSheet.openWith("", null, null, rows.map(r => r.ext));
    }

    function tl(label) {
        return label ? i18nd(K.domain, label) : "";
    }

    function kindDescription(id) {
        switch (id) {
        case "elf":
            return i18nd(K.domain, "Compiled programs.");
        case "appimage":
            return i18nd(K.domain, "Portable applications in one file.");
        case "shell":
            return i18nd(K.domain, "Scripts for sh, bash, zsh, fish and other shells.");
        case "script":
            return i18nd(K.domain, "Python, Perl, Ruby, JavaScript and other scripts.");
        case "desktop":
            return i18nd(K.domain, "Application launchers (.desktop files).");
        case "exe":
            return i18nd(K.domain, "Windows programs, run with Wine, Proton or umu-launcher (tools that run Windows programs on Linux).");
        case "jar":
            return i18nd(K.domain, "Java programs, run with java -jar.");
        case "flatpak":
            return i18nd(K.domain, "Flatpak references and bundles.");
        }
        return "";
    }

    function modeText(mode) {
        switch (mode) {
        case "terminal":
            return i18ndc(K.domain, "@item:inlistbox run mode hint", "In a terminal");
        case "detached":
            return i18ndc(K.domain, "@item:inlistbox run mode hint", "In the background");
        }
        return i18ndc(K.domain, "@item:inlistbox run mode hint", "Automatic");
    }

    function runnerText(v) {
        return tl(K.valueLabel("runner", String(v))) || String(v);
    }

    objectName: "configFileTypes"

    QtObject {
        id: d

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
        refreshHints();
    }

    Connections {
        target: ModuleInfo
        function onInstancesChanged() {
            page.findInstance();
        }
    }

    Connections {
        target: page.tools
        ignoreUnknownSignals: true
        function onChanged() {
            page.refreshHints();
        }
    }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        Kirigami.InlineMessage {
            objectName: "noInstance"
            visible: !page.hasInstance
            type: Kirigami.MessageType.Information
            text: i18nd(K.domain, "The widget is still starting; some information is not shown yet.")
            Layout.fillWidth: true
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            // ---- kinds ----
            Repeater {
                model: page.kindToggles
                delegate: RowLayout {
                    required property string modelData
                    required property int index
                    Layout.fillWidth: true
                    Kirigami.FormData.label: index === 0 ? i18nd(K.domain, "List these files:") : ""
                    QQC2.CheckBox {
                        objectName: "kind-" + modelData
                        icon.name: K.kindIcon(modelData)
                        text: page.tl(K.kindLabel(modelData)) || modelData
                        checked: page.kindOn(modelData)
                        onToggled: page.setKind(modelData, checked)
                    }
                    QQC2.Label {
                        objectName: "kindDescription"
                        text: page.kindDescription(modelData)
                        font: Kirigami.Theme.smallFont
                        color: Kirigami.Theme.disabledTextColor
                        // Wraps on narrow pages instead of being cut off.
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 16
                    }
                }
            }
            QQC2.Label {
                text: i18nd(K.domain, "After you apply, every folder is scanned again.")
                font: Kirigami.Theme.smallFont
            }

            // ---- options ----
            QQC2.CheckBox {
                objectName: "showNonExecutable"
                Kirigami.FormData.label: i18nd(K.domain, "Options:")
                text: i18nd(K.domain, "Also list matching files that are not executable")
                checked: page.option("showNonExecutable") === true
                onToggled: page.setOption("showNonExecutable", checked)
            }
            QQC2.CheckBox {
                objectName: "showSharedLibs"
                text: i18nd(K.domain, "List shared libraries")
                checked: page.option("showSharedLibs") === true
                onToggled: page.setOption("showSharedLibs", checked)
            }
            QQC2.ComboBox {
                objectName: "shNoShebang"
                Kirigami.FormData.label: i18nd(K.domain, "Run .sh files that name no shell with:")
                model: ["sh", "bash"]
                currentIndex: Math.max(0, model.indexOf(String(page.option("shNoShebang"))))
                onActivated: index => page.setOption("shNoShebang", model[index])
            }
        }

        // ---- extension table ----
        // Styled like the FormLayout section titles on the same page (left-aligned list headings
        // next to centred form titles look like two different pages).
        Kirigami.Heading {
            level: 3
            type: Kirigami.Heading.Type.Primary
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.largeSpacing
            text: i18nd(K.domain, "File extensions")
        }
        QQC2.Label {
            objectName: "extensionsHint"
            Layout.fillWidth: true
            text: i18nd(K.domain, "A switch that is off only stops files from being listed because of their extension. Files recognised by their content stay listed: scripts whose first line starts with “#!”, Windows programs and Java archives. The check boxes above hide those.")
            font: Kirigami.Theme.smallFont
            color: Kirigami.Theme.disabledTextColor
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
        }

        ColumnLayout {
            id: extensionTable
            objectName: "extensionTable"
            spacing: 0
            Layout.fillWidth: true

            // Narrow pages drop the columns the edit sheet shows anyway, so the switch and the
            // buttons stay on the page (at 420 px they would be cut off).
            // Measured on the parent: the table's own width follows its columns' minimum widths.
            readonly property real roomWidth: parent ? parent.width : width
            readonly property bool showRunner: roomWidth >= Kirigami.Units.gridUnit * 34
            readonly property bool showMode: roomWidth >= Kirigami.Units.gridUnit * 24
            /// The changed / Reset / Remove slot has one width on every row, so the columns line up.
            readonly property real statusWidth: statusMetrics.advanceWidth + Kirigami.Units.iconSizes.smallMedium
                                                + Kirigami.Units.largeSpacing * 3

            TextMetrics {
                id: statusMetrics
                font: Kirigami.Theme.smallFont
                text: i18nd(K.domain, "changed")
            }

            Repeater {
                model: page.rows
                delegate: RowLayout {
                    required property var modelData
                    objectName: "ext-" + modelData.ext
                    spacing: Kirigami.Units.largeSpacing
                    Layout.fillWidth: true

                    QQC2.Label {
                        text: "." + modelData.ext
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 4
                    }
                    QQC2.Label {
                        text: page.tl(K.kindLabel(modelData.merged.kind)) || String(modelData.merged.kind)
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 6
                        elide: Text.ElideRight
                    }
                    QQC2.Label {
                        objectName: "extRunner"
                        visible: extensionTable.showRunner
                        text: page.runnerText(modelData.merged.runner)
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 5
                        elide: Text.ElideRight
                    }
                    QQC2.Label {
                        objectName: "extProgram"
                        visible: extensionTable.showRunner
                        text: page.programOf(modelData) ? page.programOf(modelData)
                                                        : i18ndc(K.domain, "@item the program is chosen automatically", "Automatic")
                        textFormat: Text.PlainText
                        elide: Text.ElideMiddle
                        Layout.fillWidth: true
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 6
                    }
                    QQC2.Label {
                        objectName: "extMode"
                        visible: extensionTable.showMode
                        text: page.modeText(modelData.merged.mode)
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 6
                        elide: Text.ElideRight
                    }
                    // Without the program column, the space goes here, so the switch and the
                    // buttons stay at the right edge.
                    Item {
                        visible: !extensionTable.showRunner
                        Layout.fillWidth: true
                    }
                    QQC2.Switch {
                        objectName: "extEnabled"
                        checked: modelData.merged.enabled !== false
                        Accessible.name: i18ndc(K.domain, "@option:check", "Enabled")
                        onToggled: page.setExtensionEnabled(modelData, checked)
                    }
                    RowLayout {
                        objectName: "extStatus"
                        spacing: 0
                        Layout.preferredWidth: extensionTable.statusWidth
                        Layout.minimumWidth: extensionTable.statusWidth
                        Layout.maximumWidth: extensionTable.statusWidth
                        QQC2.Label {
                            objectName: "changedMark"
                            visible: modelData.changed
                            text: i18nd(K.domain, "changed")
                            font: Kirigami.Theme.smallFont
                            color: Kirigami.Theme.neutralTextColor
                            Layout.fillWidth: true
                        }
                        Item {
                            visible: !modelData.changed
                            Layout.fillWidth: true
                        }
                        QQC2.ToolButton {
                            objectName: "resetExt"
                            visible: modelData.changed
                            icon.name: "edit-reset"
                            display: QQC2.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Reset")
                            Accessible.name: text
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            onClicked: page.resetExtension(modelData.ext)
                        }
                        QQC2.ToolButton {
                            objectName: "removeExt"
                            visible: modelData.user
                            icon.name: "list-remove"
                            display: QQC2.AbstractButton.IconOnly
                            text: i18ndc(K.domain, "@action:button", "Remove")
                            Accessible.name: text
                            QQC2.ToolTip.text: text
                            QQC2.ToolTip.visible: hovered
                            onClicked: page.resetExtension(modelData.ext)
                        }
                    }
                    QQC2.ToolButton {
                        objectName: "editExt"
                        icon.name: "document-edit"
                        display: QQC2.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Edit…")
                        Accessible.name: text
                        QQC2.ToolTip.text: text
                        QQC2.ToolTip.visible: hovered
                        onClicked: page.editExtension(modelData)
                    }
                }
            }
        }

        QQC2.Button {
            objectName: "addExtension"
            icon.name: "list-add"
            text: i18ndc(K.domain, "@action:button", "Add Extension…")
            onClicked: page.addExtension()
        }

        // ---- detected runners ----
        Kirigami.FormLayout {
            objectName: "detectedRunners"
            visible: page.hasInstance
            Layout.fillWidth: true

            Item {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: i18nd(K.domain, "Found on this system")
            }

            Repeater {
                model: page.tools ? J.toArray(page.tools.wineRunners) : []
                delegate: QQC2.Label {
                    required property var modelData
                    required property int index
                    Kirigami.FormData.label: index === 0 ? i18nd(K.domain, "Windows support:") : ""
                    text: modelData.version ? i18nd(K.domain, "%1 %2 (%3)", String(modelData.name || modelData.kind), String(modelData.version), String(modelData.path))
                                            : i18nd(K.domain, "%1 (%2)", String(modelData.name || modelData.kind), String(modelData.path))
                    textFormat: Text.PlainText
                }
            }
            Controls.HintMessage {
                visible: page.tools !== null && J.toArray(page.tools.wineRunners).length === 0
                Kirigami.FormData.label: i18nd(K.domain, "Windows support:")
                type: "info"
                text: i18nd(K.domain, "Wine is not installed.")
                actionText: page.installCommand("wine") !== "" ? i18ndc(K.domain, "@action:button", "Copy Install Command") : ""
                onActionTriggered: page.instance.copyText(page.installCommand("wine"))
            }

            Repeater {
                model: page.tools ? J.toArray(page.tools.javaRuntimes) : []
                delegate: QQC2.Label {
                    required property var modelData
                    required property int index
                    Kirigami.FormData.label: index === 0 ? i18nd(K.domain, "Java runtimes:") : ""
                    text: modelData.gui === false ? i18nd(K.domain, "%1 (no windows)", String(modelData.path)) : String(modelData.path)
                    textFormat: Text.PlainText
                }
            }
            Controls.HintMessage {
                visible: page.tools !== null && J.toArray(page.tools.javaRuntimes).length === 0
                Kirigami.FormData.label: i18nd(K.domain, "Java runtimes:")
                type: "info"
                text: i18nd(K.domain, "No Java runtime is installed.")
                actionText: page.installCommand("java") !== "" ? i18ndc(K.domain, "@action:button", "Copy Install Command") : ""
                onActionTriggered: page.instance.copyText(page.installCommand("java"))
            }

            Controls.HintMessage {
                Kirigami.FormData.label: i18nd(K.domain, "Flatpak:")
                type: page.toolFlag("flatpak") ? "positive" : "info"
                text: page.toolFlag("flatpak") ? i18nd(K.domain, "Installed.") : i18nd(K.domain, "Not installed.")
            }
            Controls.HintMessage {
                Kirigami.FormData.label: i18nd(K.domain, "AppImage icons:")
                type: page.toolFlag("unsquashfs") ? "positive" : "info"
                text: page.toolFlag("unsquashfs") ? i18nd(K.domain, "Installed.")
                                                  : i18nd(K.domain, "Icons of some AppImages need the tool unsquashfs, which is not installed.")
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                actionText: !page.toolFlag("unsquashfs") && page.installCommand("squashfs") !== "" ? i18ndc(K.domain, "@action:button", "Copy Install Command") : ""
                onActionTriggered: page.instance.copyText(page.installCommand("squashfs"))
            }

            QQC2.Button {
                objectName: "detectAgain"
                icon.name: "view-refresh"
                text: i18ndc(K.domain, "@action:button", "Detect Again")
                onClicked: page.tools.refresh()
            }
        }
    }

    function toolFlag(name) {
        return tools !== null && tools.tools !== undefined && tools.tools[name] === true;
    }

    function installCommand(toolId) {
        return String(installHints[toolId] || "");
    }

    /// Install commands are read when the tools change, not from bindings (they are invokables).
    function refreshHints() {
        const out = {};
        if (tools) {
            for (const id of ["wine", "java", "squashfs"]) {
                out[id] = String(tools.installHint(id) || "");
            }
        }
        installHints = out;
    }

    ExtensionSheet {
        id: extensionSheet
        onExtensionAccepted: (ext, entry, builtinRow) => page.saveExtension(ext, entry, builtinRow)
    }
}
