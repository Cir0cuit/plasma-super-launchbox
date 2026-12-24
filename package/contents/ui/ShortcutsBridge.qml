// SPDX-License-Identifier: GPL-2.0-or-later
//
// ShortcutsBridge — connects the widget's LaunchboxInstance with the optional
// io.github.cir0cuit.superlaunchbox.shortcuts module. It is the only file that imports that module;
// Services.qml loads it, after the module, through a Loader that is active only when the module was built, the
// instance is ready and shortcuts are enabled. A pressed global shortcut goes through
// instance.requestLaunch(key, {source: "shortcut"}) and so through LaunchFlow like any other
// launch; changes made in System Settings are written back into the items' overrides; the shortcut
// states reach the model, and are read again when the instance asks for it; the actions of removed
// widgets are unregistered (the orphan list the bridge starts with too, not only later changes of
// it).
//
// System Settings reports one action at a time, also when two items swap their shortcuts. The
// changes of one Apply are collected and written together (ItemStore.setShortcuts): alone, each half
// of a swap would be a duplicate.

import QtQml
import io.github.cir0cuit.superlaunchbox.shortcuts

ShortcutManager {
    id: manager
    required property var instance                  // the LaunchboxInstance
    token: instance.ready ? instance.instanceToken : ""
    entries: instance.shortcutEntries
    removalPending: instance.pendingRemoval
    onTriggered: key => instance.requestLaunch(key, { source: "shortcut" })
    onShortcutChanged: (key, sequence) => {
        changes[key] = sequence;
        changesTimer.restart();
    }
    onStatesChanged: instance.setShortcutStates(states)
    readonly property var orphans: instance.orphanTokens
    onOrphansChanged: if (orphans.length > 0) removeOrphans(orphans)
    Component.onCompleted: if (orphans.length > 0) removeOrphans(orphans)
    Component.onDestruction: writeChanges()

    /// Changes from System Settings that are not written yet: key → shortcut ("" cleared).
    property var changes: ({})
    readonly property Timer changesTimer: Timer {
        interval: 200
        onTriggered: manager.writeChanges()
    }
    readonly property Connections instanceSignals: Connections {
        target: manager.instance
        function onShortcutStatesRefreshRequested() {
            manager.refresh();
        }
    }

    function writeChanges() {
        const collected = changes;
        changes = {};
        if (Object.keys(collected).length > 0 && instance && instance.store) {
            instance.store.setShortcuts(collected);
        }
    }
}
