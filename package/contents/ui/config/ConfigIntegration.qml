// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigIntegration ("Shortcuts and KRunner") — KRunner, global shortcuts, login items, leftovers
// of removed widgets, history and maintenance.
//
// Contract:
//  * Declares cfg_krunnerEnabled, cfg_shortcutsEnabled, cfg_historyEnabled, cfg_historyStoreArgs,
//    cfg_historyMaxRecords, cfg_rememberPromptedArgs (+ Default) only.
//  * KRunner state; the shortcut table of instance.shortcutEntries with "Change…" (item editor at
//    page "shortcut", created here with a null flow) and the System Settings buttons;
//    login items from login.states with Show Startup File / Enable Again / Stop / Edit;
//    leftovers (instance.orphanLogin) with Remove / Keep and "Check for Leftovers";
//    history options and "Clear History…" (asks; history.clearAll() at once);
//    maintenance: settings of missing items (asks, listing the paths), the newer-config
//    downgrade (store.acceptNewerConfig()), and diagnostics with "Copy Diagnostics" (no environment
//    values and no item paths).
//  * Everything that acts on the instance acts at once.
//  * Progressive disclosure: the number of runs kept, the leftovers check and the diagnostics
//    are shown with "Show Advanced Settings" (the switch and its remembered state as on the Run
//    Defaults page); leftovers that were found and maintenance messages that ask for an
//    action are always shown.

import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../kinds.js" as K
import "../cfgjson.js" as J
import "../layout.js" as L
import "../controls" as Controls

KCMUtils.SimpleKCM {
    id: page

    property bool cfg_historyEnabled
    property bool cfg_historyEnabledDefault
    property bool cfg_historyStoreArgs
    property bool cfg_historyStoreArgsDefault
    property int cfg_historyMaxRecords
    property int cfg_historyMaxRecordsDefault
    property bool cfg_rememberPromptedArgs
    property bool cfg_rememberPromptedArgsDefault
    property bool cfg_krunnerEnabled
    property bool cfg_krunnerEnabledDefault
    property bool cfg_shortcutsEnabled
    property bool cfg_shortcutsEnabledDefault

    // ---- backends ----
    property var options: RunOptions
    property var moduleInfo: ModuleInfo
    property var configuration: d.attachedConfiguration()
    property bool lookupInstance: true

    /// Rarely needed settings are shown (as on the Run Defaults page).
    property bool showAdvanced: false
    property bool rememberAdvanced: true
    // Written only after the remembered value was read (Component.onCompleted): the initial property
    // values arrive before the Settings object has its location.
    property bool uiPrefsRead: false
    onShowAdvancedChanged: {
        if (rememberAdvanced && uiPrefsRead) {
            uiPrefs.setValue("showAdvanced", showAdvanced);
        }
    }

    Settings {
        id: uiPrefs
        location: StandardPaths.writableLocation(StandardPaths.GenericConfigLocation) + "/superlaunchbox-ui.conf"
        category: "SettingsDialog"
    }
    property var instance: null
    readonly property bool hasInstance: instance !== null && instance !== undefined
    readonly property var login: hasInstance ? instance.login : null
    readonly property bool shortcutsBuilt: J.toArray(moduleInfo.builtModules).indexOf("shortcuts") !== -1
    readonly property var loginKeys: login && login.states ? Object.keys(login.states).sort() : []

    /// The editor windows opened from this page (kept so they are not collected while open).
    property var openEditors: []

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

    function itemName(key) {
        const row = d.rows[key];
        return row && row.name ? String(row.name) : key;
    }

    function shortcutState(key) {
        const row = d.rows[key];
        return row ? String(row.shortcutState || "") : "";
    }

    function shortcutConflict(key) {
        const row = d.rows[key];
        return row ? String(row.shortcutConflict || "") : "";
    }

    /// Names and shortcut states of the listed keys, read from the model when something changes
    /// (model.get is an invokable, so it is not called from bindings).
    function refreshRows() {
        const out = {};
        if (hasInstance && instance.model) {
            const keys = J.toArray(instance.shortcutEntries).map(e => String(e.key)).concat(loginKeys);
            for (const key of keys) {
                const row = J.modelRow(instance.model, key);
                if (row) {
                    out[key] = { name: String(row.name || ""), shortcutState: String(row.shortcutState || ""),
                                 shortcutConflict: String(row.shortcutConflict || "") };
                }
            }
        }
        d.rows = out;
    }

    /// Another program may have taken or freed a shortcut since the states were read.
    function refreshShortcutStates() {
        if (hasInstance) {
            instance.refreshShortcutStates();
        }
    }

    function shortcutStateText(state, holder) {
        switch (state) {
        case "ok":
            return i18nd(K.domain, "Active");
        case "conflict":
            return holder ? i18nd(K.domain, "Used by %1", holder) : i18nd(K.domain, "Used by another program");
        case "unavailable":
            return i18nd(K.domain, "Not available");
        }
        return "";
    }

    /// "Change…" and "Edit…": the item editor at page "shortcut". The window is a
    /// QObject child of the instance, so it outlives this page (the dialog may close first) and is
    /// never garbage-collected while open; it destroys itself when closed.
    function openEditor(key) {
        if (!hasInstance) {
            return null;
        }
        const open = openEditors.find(w => w.key === key);
        if (open) {
            open.showPage("shortcut");
            open.raise();
            open.requestActivate();
            return open;
        }
        const component = Qt.createComponent(Qt.resolvedUrl("../windows/ItemEditorWindow.qml"));
        if (component.status !== Component.Ready) {
            console.warn("SLB config: cannot open the item editor:", component.errorString());
            return null;
        }
        const win = component.createObject(instance, { instance: instance, flow: null, key: key, page: "shortcut", shortcutsEnabled: page.cfg_shortcutsEnabled,
                                                        shortcutsApplied: Qt.binding(() => !page || !page.configuration || page.configuration.shortcutsEnabled !== false),
                                                        readOnly: (instance.store ? instance.store.readOnly === true : false) || d.attachedImmutable() });
        if (!win) {
            return null;
        }
        openEditors = openEditors.concat([win]);
        win.visibleChanged.connect(() => {
            if (!win.visible) {
                page.openEditors = page.openEditors.filter(w => w !== win);
            }
        });
        win.show();
        win.requestActivate();
        return win;
    }

    function showUnitFile(key) {
        unitDialog.text = login ? String(login.unitFileText(key) || "") : "";
        unitDialog.open();
    }

    function diagnostics() {
        const lines = [];
        lines.push("Super Launchbox " + String(moduleInfo.version));
        lines.push("modules: " + J.toArray(moduleInfo.builtModules).join(","));
        lines.push("helper installed: " + moduleInfo.helperInstalled + ", policy: " + moduleInfo.policyInstalled);
        lines.push("probe installed: " + moduleInfo.probeInstalled + ", run wrapper: " + moduleInfo.runWrapperInstalled);
        if (hasInstance) {
            lines.push("instance: " + String(instance.instanceToken));
            if (instance.logs) {
                lines.push("logs: " + Number(instance.logs.totalBytes) + " bytes");
            }
            lines.push("krunner active: " + instance.krunnerActive);
            if (instance.store) {
                lines.push("config schema: " + instance.store.schemaVersion + (instance.store.readOnly ? " (read-only, newer)" : ""));
            }
        }
        return lines.join("\n");
    }

    objectName: "configIntegration"

    QtObject {
        id: d

        property var rows: ({})
        property bool completed: false

        function attachedConfiguration() {
            try {
                const c = Plasmoid.configuration;
                return c ? c : null;
            } catch (e) {
                return null;
            }
        }
        /// Plasmoid.immutable (a locked widget); false outside a widget (tests).
        function attachedImmutable() {
            try {
                return Plasmoid.immutable === true;
            } catch (e) {
                return false;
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
        if (rememberAdvanced) {
            const v = uiPrefs.value("showAdvanced", false);
            showAdvanced = v === true || v === "true";
        }
        uiPrefsRead = true;
        findInstance();
        d.completed = true;
        refreshRows();
        refreshShortcutStates();
    }
    onInstanceChanged: {
        if (d.completed) {
            refreshRows();
            refreshShortcutStates();
        }
    }
    onLoginKeysChanged: {
        if (d.completed) {
            refreshRows();
        }
    }

    Connections {
        target: ModuleInfo
        function onInstancesChanged() {
            page.findInstance();
        }
    }

    Connections {
        target: page.hasInstance ? page.instance : null
        ignoreUnknownSignals: true
        function onShortcutEntriesChanged() {
            page.refreshRows();
        }
    }

    Connections {
        target: page.hasInstance ? page.instance.model : null
        ignoreUnknownSignals: true
        function onDataChanged() {
            page.refreshRows();
        }
        function onRowsInserted() {
            page.refreshRows();
        }
        function onRowsRemoved() {
            page.refreshRows();
        }
        function onModelReset() {
            page.refreshRows();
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

        QQC2.Switch {
            objectName: "showAdvancedSwitch"
            text: i18nd(K.domain, "Show Advanced Settings")
            checked: page.showAdvanced
            onToggled: page.showAdvanced = checked
            QQC2.ToolTip.text: i18nd(K.domain, "Also show settings that are rarely needed: the size of the history, the check for leftovers of removed widgets and the diagnostics.")
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
            Layout.alignment: Qt.AlignRight
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            // ---- KRunner ----
            QQC2.CheckBox {
                objectName: "krunnerEnabled"
                Kirigami.FormData.label: i18nd(K.domain, "KRunner:")
                text: i18nd(K.domain, "Offer the items in KRunner and in the launcher search")
                checked: page.cfg_krunnerEnabled
                onToggled: page.cfg_krunnerEnabled = checked
            }
            Controls.HintMessage {
                objectName: "krunnerState"
                visible: page.hasInstance
                type: page.hasInstance && page.instance.krunnerActive ? "positive" : "info"
                text: page.hasInstance && page.instance.krunnerActive ? i18nd(K.domain, "Active.") : i18nd(K.domain, "Not active.")
            }
            QQC2.Label {
                text: i18nd(K.domain, "Results are available while this widget is loaded.")
                font: Kirigami.Theme.smallFont
            }

            // ---- shortcuts ----
            Item {
                Kirigami.FormData.isSection: true
            }
            QQC2.CheckBox {
                objectName: "shortcutsEnabled"
                Kirigami.FormData.label: i18nd(K.domain, "Global shortcuts:")
                text: i18nd(K.domain, "Use the shortcuts of the items")
                enabled: page.shortcutsBuilt
                checked: page.cfg_shortcutsEnabled
                onToggled: page.cfg_shortcutsEnabled = checked
            }
            Controls.HintMessage {
                objectName: "shortcutsMissing"
                visible: !page.shortcutsBuilt
                type: "info"
                text: i18nd(K.domain, "Global shortcuts are not available: Super Launchbox was installed without its optional shortcuts part.")
                Layout.preferredWidth: Kirigami.Units.gridUnit * 20
            }
            Repeater {
                model: page.hasInstance ? J.toArray(page.instance.shortcutEntries) : []
                delegate: RowLayout {
                    required property var modelData
                    objectName: "shortcut-" + modelData.key
                    QQC2.Label {
                        text: String(modelData.name || page.itemName(modelData.key))
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 10
                    }
                    QQC2.Label {
                        text: page.options.nativeShortcut(String(modelData.sequence || "")) || String(modelData.sequence || "")
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
                    }
                    QQC2.Label {
                        objectName: "shortcutStateLabel"
                        text: page.shortcutStateText(page.shortcutState(modelData.key), page.shortcutConflict(modelData.key))
                        textFormat: Text.PlainText
                        font: Kirigami.Theme.smallFont
                        color: Kirigami.Theme.disabledTextColor
                    }
                    QQC2.Button {
                        objectName: "changeShortcut"
                        text: i18ndc(K.domain, "@action:button", "Change…")
                        onClicked: page.openEditor(modelData.key)
                    }
                }
            }
            RowLayout {
                QQC2.Button {
                    objectName: "openKeys"
                    icon.name: "preferences-desktop-keyboard"
                    text: i18ndc(K.domain, "@action:button", "Open System Settings")
                    onClicked: KCMUtils.KCMLauncher.openSystemSettings("kcm_keys")
                }
                QQC2.Button {
                    objectName: "openNotifications"
                    icon.name: "preferences-desktop-notification"
                    text: i18ndc(K.domain, "@action:button", "Configure Notifications…")
                    onClicked: KCMUtils.KCMLauncher.openSystemSettings("kcm_notifications")
                }
            }

            // ---- history ----
            Item {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: i18nd(K.domain, "History")
            }
            QQC2.CheckBox {
                objectName: "historyEnabled"
                text: i18nd(K.domain, "Keep a history of finished runs")
                checked: page.cfg_historyEnabled
                onToggled: page.cfg_historyEnabled = checked
            }
            QQC2.CheckBox {
                objectName: "historyStoreArgs"
                text: i18nd(K.domain, "Keep the command line of each run")
                enabled: page.cfg_historyEnabled
                checked: page.cfg_historyStoreArgs
                onToggled: page.cfg_historyStoreArgs = checked
            }
            QQC2.SpinBox {
                objectName: "historyMaxRecords"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "Runs kept:")
                enabled: page.cfg_historyEnabled
                from: 100
                to: 100000
                stepSize: 100
                editable: true
                value: page.cfg_historyMaxRecords
                onValueModified: page.cfg_historyMaxRecords = value
            }
            QQC2.CheckBox {
                objectName: "rememberPromptedArgs"
                text: i18nd(K.domain, "Remember the arguments typed at launch")
                checked: page.cfg_rememberPromptedArgs
                onToggled: page.cfg_rememberPromptedArgs = checked
            }
            QQC2.Button {
                objectName: "clearHistory"
                visible: page.hasInstance
                icon.name: "edit-clear-history"
                text: i18ndc(K.domain, "@action:button", "Clear History…")
                onClicked: clearDialog.open()
            }
        }

        // ---- login items ----
        // Styled like the FormLayout section titles on the same page (left-aligned list headings
        // next to centred form titles look like two different pages).
        Kirigami.Heading {
            level: 3
            type: Kirigami.Heading.Type.Primary
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.largeSpacing
            visible: page.hasInstance
            text: i18nd(K.domain, "Items that start at login")
        }
        QQC2.BusyIndicator {
            objectName: "loginBusy"
            visible: page.login !== null && page.login.busy === true
            running: visible
        }
        Controls.HintMessage {
            objectName: "loginUnavailable"
            visible: page.login !== null && page.login.available === false
            type: "warning"
            text: i18nd(K.domain, "Starting items at login is not possible on this system: it needs systemd user services.")
            Layout.fillWidth: true
        }
        Controls.HintMessage {
            objectName: "sessionTargetInactive"
            visible: page.login !== null && page.login.sessionTargetInactive === true
            type: "warning"
            text: i18nd(K.domain, "Plasma was started without systemd, so login items may not start.")
            Layout.fillWidth: true
        }
        QQC2.Label {
            visible: page.hasInstance && page.loginKeys.length === 0
            text: i18nd(K.domain, "No item starts at login.")
        }
        Repeater {
            model: page.loginKeys
            delegate: ColumnLayout {
                id: loginRow
                required property string modelData
                readonly property var st: page.login.states[modelData] || ({})
                objectName: "login-" + modelData
                spacing: 0
                Layout.fillWidth: true
                RowLayout {
                    Layout.fillWidth: true
                    QQC2.Label {
                        text: page.itemName(loginRow.modelData)
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                    QQC2.Label {
                        text: K.loginStateLabel(String(loginRow.st.state || "")) ? i18nd(K.domain, K.loginStateLabel(String(loginRow.st.state)))
                                                                                       : String(loginRow.st.state || "")
                        font: Kirigami.Theme.smallFont
                    }
                    QQC2.Button {
                        objectName: "showUnit"
                        text: i18ndc(K.domain, "@action:button", "Show Startup File…")
                        onClicked: page.showUnitFile(loginRow.modelData)
                    }
                    QQC2.Button {
                        objectName: "reenable"
                        visible: loginRow.st.state === "disabled"
                        text: i18ndc(K.domain, "@action:button", "Enable Again")
                        onClicked: page.login.reenable(loginRow.modelData)
                    }
                    QQC2.Button {
                        objectName: "stopLogin"
                        visible: loginRow.st.state === "active"
                        text: i18ndc(K.domain, "@action:button", "Stop")
                        onClicked: page.login.stop(loginRow.modelData)
                    }
                    QQC2.Button {
                        objectName: "editLogin"
                        text: i18ndc(K.domain, "@action:button", "Edit…")
                        onClicked: page.openEditor(loginRow.modelData)
                    }
                }
                Controls.HintMessage {
                    objectName: "loginError"
                    visible: String(loginRow.st.error || "") !== ""
                    type: "error"
                    text: page.options.loginErrorText(String(loginRow.st.error || ""))
                    Layout.fillWidth: true
                }
                Controls.HintMessage {
                    visible: loginRow.st.duplicate === true
                    type: "warning"
                    text: i18nd(K.domain, "This item also starts at login from another Super Launchbox widget.")
                    Layout.fillWidth: true
                }
            }
        }

        // ---- leftovers ----
        Kirigami.Heading {
            level: 3
            type: Kirigami.Heading.Type.Primary
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.largeSpacing
            visible: page.hasInstance && (page.showAdvanced || J.toArray(page.instance.orphanLogin).length > 0)
            text: i18nd(K.domain, "Login items of removed widgets")
        }
        Repeater {
            model: page.hasInstance ? J.toArray(page.instance.orphanLogin) : []
            delegate: RowLayout {
                required property var modelData
                objectName: "orphan"
                Layout.fillWidth: true
                // The item's name; the technical name of the login entry only in the tooltip.
                QQC2.Label {
                    text: String(modelData.itemName || modelData.description || modelData.unitName || "")
                    textFormat: Text.PlainText
                    elide: Text.ElideMiddle
                    Layout.fillWidth: true
                    QQC2.ToolTip.text: L.plainForAutoText(String(modelData.unitName || ""))
                    QQC2.ToolTip.visible: hovered && QQC2.ToolTip.text !== ""
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    HoverHandler {
                        id: orphanHover
                    }
                    readonly property bool hovered: orphanHover.hovered
                }
                QQC2.Button {
                    objectName: "removeOrphan"
                    text: i18ndc(K.domain, "@action:button", "Remove")
                    onClicked: page.instance.removeOrphanLogin([String(modelData.token)])
                }
                QQC2.Button {
                    objectName: "keepOrphan"
                    text: i18ndc(K.domain, "@action:button", "Keep")
                    onClicked: page.instance.keepOrphanLogin([String(modelData.token)])
                }
            }
        }
        QQC2.Button {
            objectName: "checkLeftovers"
            visible: page.hasInstance && page.showAdvanced
            text: i18ndc(K.domain, "@action:button", "Check for Leftovers")
            onClicked: page.instance.checkLeftovers()
        }

        // ---- maintenance ----
        Kirigami.Heading {
            level: 3
            type: Kirigami.Heading.Type.Primary
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Kirigami.Units.largeSpacing
            visible: page.hasInstance && (page.showAdvanced || J.toArray(page.instance.missingOverrideKeys).length > 0
                                          || (page.instance.store && page.instance.store.readOnly === true))
            text: i18nd(K.domain, "Maintenance")
        }
        Controls.HintMessage {
            objectName: "missingOverrides"
            visible: page.hasInstance && J.toArray(page.instance.missingOverrideKeys).length > 0
            type: "info"
            text: page.hasInstance ? i18ndp(K.domain, "%1 item has settings but is not found now.", "%1 items have settings but are not found now.",
                                            J.toArray(page.instance.missingOverrideKeys).length) : ""
            actionText: i18ndc(K.domain, "@action:button", "Remove Their Settings…")
            onActionTriggered: missingDialog.open()
            Layout.fillWidth: true
        }
        QQC2.Label {
            objectName: "missingOverridesAtOnce"
            visible: page.hasInstance && J.toArray(page.instance.missingOverrideKeys).length > 0
            text: i18nd(K.domain, "Changes here apply at once.")
            font: Kirigami.Theme.smallFont
            Layout.fillWidth: true
        }
        Controls.HintMessage {
            objectName: "newerConfig"
            visible: page.hasInstance && page.instance.store && page.instance.store.readOnly === true
            type: "warning"
            text: i18nd(K.domain, "These settings were written by a newer version of Super Launchbox, so they are read-only here.")
            actionText: i18ndc(K.domain, "@action:button", "Use These Settings with This Version…")
            onActionTriggered: newerDialog.open()
            Layout.fillWidth: true
        }
        QQC2.Label {
            objectName: "diagnostics"
            visible: page.showAdvanced
            text: page.diagnostics()
            textFormat: Text.PlainText
            font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
            wrapMode: Text.WrapAnywhere
            Layout.fillWidth: true
        }
        QQC2.Button {
            objectName: "copyDiagnostics"
            visible: page.hasInstance && page.showAdvanced
            icon.name: "edit-copy"
            text: i18ndc(K.domain, "@action:button", "Copy Diagnostics")
            onClicked: page.instance.copyText(page.diagnostics())
        }
    }

    Kirigami.PromptDialog {
        id: clearDialog
        objectName: "clearDialog"
        title: i18ndc(K.domain, "@title:window", "Clear History")
        subtitle: i18nd(K.domain, "Remove the history of every item of this widget? Run counts are removed too.")
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAccepted: page.instance.history.clearAll()
    }

    Kirigami.PromptDialog {
        id: missingDialog
        objectName: "missingDialog"
        title: i18ndc(K.domain, "@title:window", "Remove Settings of Missing Items")
        readonly property string message: page.hasInstance ? i18nd(K.domain, "Remove the settings of these items? Their administrator approvals are removed too; their run history is kept.")
                                                               + "\n\n" + J.toArray(page.instance.missingOverrideKeys).join("\n") : ""
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAccepted: page.instance.removeMissingOverrides()
        // The text holds a path or name: plain text; the subtitle label is AutoText.
        QQC2.Label {
            objectName: "missingText"
            text: missingDialog.message
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }

    Kirigami.PromptDialog {
        id: newerDialog
        objectName: "newerDialog"
        title: i18ndc(K.domain, "@title:window", "Use Newer Settings")
        subtitle: i18nd(K.domain, "Settings this version does not know are lost when it writes them. Continue?")
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        onAccepted: page.instance.store.acceptNewerConfig()
    }

    Kirigami.Dialog {
        id: unitDialog
        objectName: "unitDialog"
        property string text
        title: i18ndc(K.domain, "@title:window", "Startup File")
        preferredWidth: Kirigami.Units.gridUnit * 36
        standardButtons: QQC2.Dialog.Close
        customFooterActions: [
            Kirigami.Action {
                icon.name: "edit-copy"
                text: i18ndc(K.domain, "@action:button", "Copy")
                onTriggered: page.instance.copyText(unitDialog.text)
            }
        ]
        QQC2.TextArea {
            text: unitDialog.text
            textFormat: TextEdit.PlainText
            readOnly: true
            selectByMouse: true
            font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
            wrapMode: TextEdit.NoWrap
        }
    }
}
