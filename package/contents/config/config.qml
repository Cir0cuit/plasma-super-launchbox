// SPDX-License-Identifier: GPL-2.0-or-later
//
// The widget's configuration dialog: seven categories. `source` is relative to contents/ui/; each
// page declares exactly the cfg_ keys it edits. The shell adds "Keyboard Shortcuts" (widget
// activation) and "About" by itself. Category names use the widget's translation domain because the
// dialog is created outside the applet's item tree. The Folders icon is folder-grey: Breeze's plain
// "folder" is filled with the accent colour, so on the highlighted (selected) sidebar entry only its
// bottom edge stayed visible.

import QtQuick
import org.kde.plasma.configuration

import "../ui/kinds.js" as K

ConfigModel {
    ConfigCategory {
        name: i18nd(K.domain, "Folders")
        icon: "folder-grey"
        source: "config/ConfigFolders.qml"
    }
    ConfigCategory {
        name: i18nd(K.domain, "File Types")
        icon: "application-x-executable"
        source: "config/ConfigFileTypes.qml"
    }
    ConfigCategory {
        name: i18nd(K.domain, "Run Defaults")
        icon: "system-run"
        source: "config/ConfigRunning.qml"
    }
    ConfigCategory {
        name: i18nd(K.domain, "Presets")
        icon: "bookmarks"
        source: "config/ConfigPresets.qml"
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
    }
    ConfigCategory {
        name: i18nd(K.domain, "Shortcuts and KRunner")
        icon: "preferences-desktop-keyboard"
        source: "config/ConfigIntegration.qml"
    }
}
