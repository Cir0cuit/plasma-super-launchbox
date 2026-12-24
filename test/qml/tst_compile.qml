// SPDX-License-Identifier: GPL-2.0-or-later
//
// Every QML file of the package compiles against the built modules (-import <build>/qml): catches
// import typos and API drift between a file and the C++ types. Compile only: components are
// created, nothing is instantiated, so no backend starts and nothing is launched. Files that import
// the optional .shortcuts module are skipped when it was not built (ModuleInfo.builtModules). Below
// Plasma 6.5 org.kde.plasma.plasmoid and .configuration exist only inside plasmashell; slb_qmltest
// then serves them from its stand-ins, so every file is compiled on the floor as well.

import QtQuick
import QtTest

import io.github.cir0cuit.superlaunchbox.core

TestCase {
    name: "Compile"

    readonly property string contents: Qt.resolvedUrl("../../package/contents/")

    // Files that need an optional module.
    readonly property var needs: ({
        "ui/ShortcutsBridge.qml": "shortcuts"
    })

    function test_compile_data() {
        return [
            "config/config.qml",
            "ui/main.qml",
            "ui/BackendLoader.qml",
            "ui/LaunchboxView.qml",
            "ui/Services.qml",
            "ui/LaunchFlow.qml",
            "ui/ShortcutsBridge.qml",
            "ui/views/ItemArea.qml",
            "ui/views/ItemGridView.qml",
            "ui/views/ItemListView.qml",
            "ui/views/GridDelegate.qml",
            "ui/views/TileDelegate.qml",
            "ui/views/ListDelegate.qml",
            "ui/views/DelegateBehaviour.qml",
            "ui/views/ItemIcon.qml",
            "ui/views/StatusBadge.qml",
            "ui/bars/GroupTabs.qml",
            "ui/bars/FilterBar.qml",
            "ui/bars/BatchBar.qml",
            "ui/menus/ItemMenu.qml",
            "ui/menus/BatchMenu.qml",
            "ui/menus/DropMenu.qml",
            "ui/flyouts/FlyoutDialog.qml",
            "ui/flyouts/LogFlyout.qml",
            "ui/flyouts/HistoryFlyout.qml",
            "ui/flyouts/RunningFlyout.qml",
            "ui/flyouts/ArgsFlyout.qml",
            "ui/flyouts/ApproveNoPasswdFlyout.qml",
            "ui/flyouts/ConfirmFlyout.qml",
            "ui/flyouts/SafetyFlyout.qml",
            "ui/flyouts/InfoFlyout.qml",
            "ui/flyouts/SingleInstanceFlyout.qml",
            "ui/controls/KindChip.qml",
            "ui/controls/OutcomeLabel.qml",
            "ui/controls/PathField.qml",
            "ui/controls/FormColumn.qml",
            "ui/controls/HintMessage.qml",
            "ui/controls/WrapCheckBox.qml",
            "ui/controls/CommandPreview.qml",
            "ui/windows/ItemEditorWindow.qml",
            "ui/windows/ChainEditorWindow.qml",
            "ui/forms/RunSettingsForm.qml",
            "ui/forms/InheritField.qml",
            "ui/forms/EnvEditor.qml",
            "ui/forms/StringListEditor.qml",
            "ui/forms/sections/ModeSection.qml",
            "ui/forms/sections/TerminalSection.qml",
            "ui/forms/sections/HeadlessSection.qml",
            "ui/forms/sections/ServiceSection.qml",
            "ui/forms/sections/RootSection.qml",
            "ui/forms/sections/ArgsEnvSection.qml",
            "ui/forms/sections/RunnerSection.qml",
            "ui/forms/sections/ResourcesSection.qml",
            "ui/forms/sections/BehaviourSection.qml",
            "ui/config/ConfigFolders.qml",
            "ui/config/ConfigFileTypes.qml",
            "ui/config/ConfigRunning.qml",
            "ui/config/ConfigPresets.qml",
            "ui/config/ConfigAppearance.qml",
            "ui/config/ConfigSecurity.qml",
            "ui/config/ConfigIntegration.qml",
            "ui/config/ConfigUnavailable.qml",
            "ui/config/FolderSheet.qml",
            "ui/config/PresetSheet.qml",
            "ui/config/ExtensionSheet.qml",
            "ui/dialogs/SudoSetupDialog.qml"
        ].map(file => ({ tag: file, file: file, needs: needs[file] || "core" }));
    }

    function test_compile(data) {
        if (ModuleInfo.builtModules.indexOf(data.needs) === -1) {
            skip("the ." + data.needs + " module was not built");
        }
        const component = Qt.createComponent(contents + data.file, Component.PreferSynchronous);
        tryVerify(() => component.status !== Component.Loading, 5000);
        verify(component.status === Component.Ready, data.file + ": " + component.errorString());
    }
}
