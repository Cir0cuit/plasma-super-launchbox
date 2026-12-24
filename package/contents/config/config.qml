// SPDX-License-Identifier: GPL-2.0-or-later
//
// The widget's configuration dialog: seven categories. `source` is relative to contents/ui/; each
// page declares exactly the cfg_ keys it edits. The shell adds "Keyboard Shortcuts" (widget
// activation) and "About" by itself. Category names use the widget's translation domain because the
// dialog is created outside the applet's item tree. The Folders icon is folder-grey: Breeze's plain
// "folder" is filled with the accent colour, so on the highlighted (selected) sidebar entry only its
// bottom edge stayed visible.
//
// Every page but Appearance imports the compiled modules. The widget has loaded them before the dialog
// opens (BackendLoader.qml); when it could not, the first category shows an explanation and the
// other ones are hidden. Plasma opens the first category even when it is hidden, so it stays.

import QtQuick
import org.kde.plasma.configuration

import "../ui/kinds.js" as K

ConfigModel {
    id: configModel

    readonly property bool modulesLoaded: {
        try {
            const module = Qt.createQmlObject("import QtQml\nimport io.github.cir0cuit.superlaunchbox.core\n"
                                              + "QtObject { readonly property int api: ModuleInfo.apiVersion }", configModel);
            const fits = module.api === K.moduleApiVersion;
            module.destroy();
            return fits;
        } catch (e) {
            return false;
        }
    }

    ConfigCategory {
        name: i18nd(K.domain, "Folders")
        icon: "folder-grey"
        source: configModel.modulesLoaded ? "config/ConfigFolders.qml" : "config/ConfigUnavailable.qml"
    }
    ConfigCategory {
        name: i18nd(K.domain, "File Types")
        icon: "application-x-executable"
        source: "config/ConfigFileTypes.qml"
        visible: configModel.modulesLoaded
    }
    ConfigCategory {
        name: i18nd(K.domain, "Run Defaults")
        icon: "system-run"
        source: "config/ConfigRunning.qml"
        visible: configModel.modulesLoaded
    }
    ConfigCategory {
        name: i18nd(K.domain, "Presets")
        icon: "bookmarks"
        source: "config/ConfigPresets.qml"
        visible: configModel.modulesLoaded
    }
    ConfigCategory {
        name: i18nd(K.domain, "Appearance")
        icon: "preferences-desktop-color"
        source: "config/ConfigAppearance.qml"
    }
    ConfigCategory {
        name: i18nd(K.domain, "Security")
        icon: "security-medium"
        source: "config/ConfigSecurity.qml"
        visible: configModel.modulesLoaded
    }
    ConfigCategory {
        name: i18nd(K.domain, "Shortcuts and KRunner")
        icon: "preferences-desktop-keyboard"
        source: "config/ConfigIntegration.qml"
        visible: configModel.modulesLoaded
    }
}
