// SPDX-License-Identifier: GPL-2.0-or-later
//
// ConfigUnavailable — shown instead of the settings pages while the compiled modules are not loaded
// (config.qml): the pages import them and would stay empty. The widget itself says what is wrong.

import QtQuick
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCMUtils

import "../kinds.js" as K

KCMUtils.SimpleKCM {
    objectName: "configUnavailable"

    Kirigami.PlaceholderMessage {
        objectName: "settingsUnavailable"
        width: parent ? parent.width : implicitWidth
        icon.name: "configure"
        text: i18nd(K.domain, "The settings are not available now")
        explanation: i18nd(K.domain, "The compiled part of Super Launchbox is not loaded. The widget shows the reason. Open the settings again when the items are back.")
    }
}
