// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigRunning ("Run Defaults") — the global run settings, batches, logs and the tools found on
// this system.
//
// Contract:
//  * Declares cfg_runDefaults, cfg_batchMode, cfg_batchStopOnFailure, cfg_logKeepRuns,
//    cfg_logRunCapMiB, cfg_logTotalCapMiB and cfg_finishedRunsKept (+ Default) only.
//  * Run settings: a RunSettingsForm on the global layer: value g = J.parse(cfg_runDefaults, {}),
//    inherited = the built-in defaults (provenance: all built-in), effective = options.resolve(g),
//    validity = options.validity(effective, ""). edited(v) assigns
//    cfg_runDefaults = J.stringify(options.sanitize(v, "global")) — sorted keys, so an unchanged
//    page writes back an equal string.
//  * Batches, log limits (with the current total from the instance) and the tools of this system
//    (terminals with "untested" marks, elevation methods with reasons, xvfb-run, xhost, stdbuf with
//    copyable install commands; an error when the systemd user manager is unreachable).
//  * Progressive disclosure: "Show Advanced Settings" shows the form's rarely needed fields, the
//    log limits and the tools found on this system. The choice is remembered for the settings
//    window (QtCore Settings, `superlaunchbox-ui.conf`, group "SettingsDialog", shared with the
//    other pages that have the switch); `rememberAdvanced` false (tests) neither reads nor writes
//    it.
//  * "sudo without a password" is offered only while the Security page's allowPasswordlessSudo is
//    on (the saved value). RunOptions cannot know that per-widget setting, so this page adds the S42
//    entry to the validity it passes to the form, and lists the method with that reason.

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
import "../controls" as Controls
import "../forms" as Forms

KCMUtils.SimpleKCM {
    id: page

    property string cfg_runDefaults
    property string cfg_runDefaultsDefault
    property string cfg_batchMode
    property string cfg_batchModeDefault
    property bool cfg_batchStopOnFailure
    property bool cfg_batchStopOnFailureDefault
    property int cfg_logKeepRuns
    property int cfg_logKeepRunsDefault
    property int cfg_logRunCapMiB
    property int cfg_logRunCapMiBDefault
    property int cfg_logTotalCapMiB
    property int cfg_logTotalCapMiBDefault
    property int cfg_finishedRunsKept
    property int cfg_finishedRunsKeptDefault

    // ---- backends ----
    property var options: RunOptions
    property var configuration: d.attachedConfiguration()
    property bool lookupInstance: true
    property var instance: null
    readonly property bool hasInstance: instance !== null && instance !== undefined
    readonly property var tools: hasInstance ? instance.tools : null
    property var installHints: ({})
    onToolsChanged: refreshHints()

    /// Rarely needed settings are shown; remembered unless rememberAdvanced is false.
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

    readonly property var globalLayer: J.parse(cfg_runDefaults, {})
    readonly property var effective: options ? options.resolve(globalLayer, {}, {}, "") : ({})
    /// The Security page's setting as saved.
    readonly property bool sudoNoPasswdAllowed: configuration !== null && configuration !== undefined && configuration.allowPasswordlessSudo === true
    readonly property var validity: {
        const v = options ? options.validity(effective, "") : ({ disabled: [], notes: [], problems: [] });
        if (sudoNoPasswdAllowed) {
            return v;
        }
        const disabled = J.toArray(v.disabled).filter(e => !(e.field === "elevationMethod" && e.value === "sudo-nopasswd"));
        disabled.push({ field: "elevationMethod", value: "sudo-nopasswd", reason: "S42" });
        return Object.assign({}, v, { disabled: disabled });
    }

    /// A method as the method lists show it (the combo box label, never the id "sudo-nopasswd").
    function methodLabel(id) {
        const label = K.valueLabel("elevationMethod", String(id || ""));
        return label !== "" ? i18nd(K.domain, label) : String(id || "");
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

    function saveDefaults(v) {
        cfg_runDefaults = J.stringify(options.sanitize(v, "global"));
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
            for (const id of ["xvfb", "xhost", "stdbuf"]) {
                out[id] = String(tools.installHint(id) || "");
            }
        }
        installHints = out;
    }

    objectName: "configRunning"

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
        if (rememberAdvanced) {
            const v = uiPrefs.value("showAdvanced", false);
            showAdvanced = v === true || v === "true";
        }
        uiPrefsRead = true;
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

        Kirigami.InlineMessage {
            objectName: "noSystemd"
            visible: page.tools !== null && page.tools.available === true && page.tools.tools !== undefined && page.tools.tools.systemdUser === false
            type: Kirigami.MessageType.Error
            text: i18nd(K.domain, "Programs cannot be started: Super Launchbox needs systemd for your login session, and it does not answer.")
            Layout.fillWidth: true
        }

        RowLayout {
            spacing: Kirigami.Units.largeSpacing
            Layout.fillWidth: true
            QQC2.Label {
                text: i18nd(K.domain, "These settings apply to every item unless a preset or the item itself sets them.")
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            QQC2.Switch {
                objectName: "showAdvancedSwitch"
                text: i18nd(K.domain, "Show Advanced Settings")
                checked: page.showAdvanced
                onToggled: page.showAdvanced = checked
                QQC2.ToolTip.text: i18nd(K.domain, "Also show settings that are rarely needed: resource limits and priorities, which environment variables are passed on, interpreter and Wine details, log limits and the tools found on this system.")
                QQC2.ToolTip.visible: hovered
                QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                Layout.alignment: Qt.AlignTop
            }
        }

        // ---- run settings ----
        Forms.RunSettingsForm {
            id: defaultsForm
            objectName: "defaultsForm"
            formLayer: "global"
            options: page.options
            tools: page.tools
            instance: page.instance
            value: page.globalLayer
            inherited: page.options ? page.options.builtinDefaults : ({})
            provenance: ({})
            effective: page.effective
            validity: page.validity
            showAdvanced: page.showAdvanced
            Layout.fillWidth: true
            onEdited: newValue => page.saveDefaults(newValue)
            onShowAdvancedRequested: page.showAdvanced = true
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            // ---- batches ----
            Item {
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: i18nd(K.domain, "Several selected items")
            }
            QQC2.RadioButton {
                objectName: "batchParallel"
                Kirigami.FormData.label: i18nd(K.domain, "Run them:")
                text: i18ndc(K.domain, "@option:radio batch mode", "All at once")
                checked: page.cfg_batchMode === "parallel"
                onToggled: if (checked) page.cfg_batchMode = "parallel"
            }
            QQC2.RadioButton {
                objectName: "batchSequential"
                text: i18ndc(K.domain, "@option:radio batch mode", "One after another")
                checked: page.cfg_batchMode === "sequential"
                onToggled: if (checked) page.cfg_batchMode = "sequential"
            }
            QQC2.CheckBox {
                objectName: "batchStopOnFailure"
                text: i18nd(K.domain, "Stop at the first failure")
                enabled: page.cfg_batchMode === "sequential"
                checked: page.cfg_batchStopOnFailure
                onToggled: page.cfg_batchStopOnFailure = checked
            }

            // ---- log limits (advanced) ----
            Item {
                visible: page.showAdvanced
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: i18nd(K.domain, "Logs")
            }
            QQC2.SpinBox {
                objectName: "logKeepRuns"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "Logs kept per item:")
                from: 1
                to: 200
                value: page.cfg_logKeepRuns
                onValueModified: page.cfg_logKeepRuns = value
            }
            QQC2.SpinBox {
                objectName: "logRunCapMiB"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "Largest log of one run (MiB):")
                from: 1
                to: 1024
                value: page.cfg_logRunCapMiB
                onValueModified: page.cfg_logRunCapMiB = value
            }
            QQC2.SpinBox {
                objectName: "logTotalCapMiB"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "All logs together (MiB):")
                from: 10
                to: 102400
                editable: true
                value: page.cfg_logTotalCapMiB
                onValueModified: page.cfg_logTotalCapMiB = value
            }
            QQC2.Label {
                objectName: "logsUsage"
                visible: page.showAdvanced && page.hasInstance && page.instance.logs !== null && page.instance.logs !== undefined
                text: visible ? i18nd(K.domain, "Logs use %1 now.", Qt.locale().formattedDataSize(Number(page.instance.logs.totalBytes))) : ""
                font: Kirigami.Theme.smallFont
            }
            QQC2.SpinBox {
                objectName: "finishedRunsKept"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "Finished runs in the list:")
                from: 5
                to: 200
                value: page.cfg_finishedRunsKept
                onValueModified: page.cfg_finishedRunsKept = value
            }

            // ---- tools of this system (advanced) ----
            Item {
                visible: page.showAdvanced && page.hasInstance
                Kirigami.FormData.isSection: true
                Kirigami.FormData.label: i18nd(K.domain, "Tools on this system")
            }
            // One form row per list: FormLayout appends rows a Repeater creates later (the tool
            // probe answers after the page is built) at the end of the form. Each is a
            // Controls.FormColumn: a new probe result can replace the rows of a Repeater, and a
            // form row that is a Layout must not lose child items (FormColumn.qml says why).
            Controls.FormColumn {
                objectName: "terminals"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "Terminals:")
                spacing: 0
                Repeater {
                    model: page.tools ? J.toArray(page.tools.terminals) : []
                    delegate: RowLayout {
                        required property var modelData
                        QQC2.Label {
                            text: String(modelData.name || modelData.id)
                            textFormat: Text.PlainText
                        }
                        QQC2.Label {
                            visible: modelData.tested === false
                            text: i18nd(K.domain, "untested")
                            font: Kirigami.Theme.smallFont
                            color: Kirigami.Theme.neutralTextColor
                        }
                    }
                }
            }
            Controls.FormColumn {
                objectName: "methods"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "Administrator methods:")
                spacing: 0
                Repeater {
                    // sudo-nopasswd with the widget's setting applied (S42 while it is off)
                    model: page.tools ? J.toArray(page.tools.elevators).map(e => e.id === "sudo-nopasswd" && !page.sudoNoPasswdAllowed
                                                                            ? Object.assign({}, e, { available: false, reason: "S42" }) : e) : []
                    delegate: Controls.HintMessage {
                        required property var modelData
                        type: modelData.available ? "positive" : "info"
                        text: modelData.available ? page.methodLabel(modelData.id)
                                                  : i18nd(K.domain, "%1: %2", page.methodLabel(modelData.id),
                                                          page.options.findingText(String(modelData.reason || ""), [String(modelData.id)]) || String(modelData.reason || ""))
                    }
                }
            }
            Controls.FormColumn {
                objectName: "helpers"
                visible: page.showAdvanced
                Kirigami.FormData.label: i18nd(K.domain, "Optional tools:")
                spacing: 0
                Repeater {
                    model: page.hasInstance ? [
                        { id: "xvfbRun", hint: "xvfb", name: "xvfb-run", purpose: i18nd(K.domain, "runs on an invisible virtual screen") },
                        { id: "xhost", hint: "xhost", name: "xhost", purpose: i18nd(K.domain, "windows of programs run as administrator") },
                        { id: "stdbuf", hint: "stdbuf", name: "stdbuf", purpose: i18nd(K.domain, "output shown at once") }
                    ] : []
                    delegate: Controls.HintMessage {
                        required property var modelData
                        type: page.toolFlag(modelData.id) ? "positive" : "info"
                        text: page.toolFlag(modelData.id) ? i18nd(K.domain, "%1 (for %2) is installed.", modelData.name, modelData.purpose)
                                                          : i18nd(K.domain, "%1 (for %2) is not installed.", modelData.name, modelData.purpose)
                        Layout.preferredWidth: Kirigami.Units.gridUnit * 20
                        actionText: !page.toolFlag(modelData.id) && page.installCommand(modelData.hint) !== ""
                                    ? i18ndc(K.domain, "@action:button", "Copy Install Command") : ""
                        onActionTriggered: page.instance.copyText(page.installCommand(modelData.hint))
                    }
                }
            }
        }
    }
}
