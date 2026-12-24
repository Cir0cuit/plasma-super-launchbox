// SPDX-License-Identifier: GPL-2.0-or-later
//
// Services — the non-visual half of the widget.
//
// Creates the widget's one LaunchboxInstance (no other file creates or looks one up), binds every
// configuration entry it needs, forwards its configuration writes (the only place the instance's
// writes reach Plasmoid.configuration), follows the widget's removal (pendingRemoval), hosts the
// LaunchFlow and the shortcuts bridge. It lives for the whole widget, also while a panel popup is
// closed, because KRunner, global shortcuts and notifications launch through the instance with no
// view. The current tab is the instance's (ui.json) and is not bound here.
//
// main.qml loads this file only after BackendLoader has loaded the core module and found it to be of
// the right version. When the shortcuts bridge is not there (module not built or not loadable, or
// shortcutsEnabled off), every shortcut entry is reported as "unavailable"; the editor derives the
// reason itself.

import QtQuick
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

Item {
    id: services

    required property var plasmoidItem                 // set by main.qml's setSource
    required property var backend                      // the BackendLoader, also set there
    readonly property alias instance: instance
    readonly property alias flow: flow
    /// Version 1.0.0 of the modules has no service that compiles them again after a system upgrade, and an
    /// update of the widget from the KDE Store does not replace them.
    readonly property bool modulesOutdated: ModuleInfo.version === "1.0.0"

    LaunchboxInstance {
        id: instance
        appletId: Plasmoid.id
        instanceToken: Plasmoid.configuration.instanceToken
        title: Plasmoid.title
        cfgSchemaVersion: Plasmoid.configuration.schemaVersion               // → ItemStore::loadConfig
        cfgFolders: Plasmoid.configuration.folders
        cfgExtraFiles: Plasmoid.configuration.extraFiles
        cfgFileKinds: Plasmoid.configuration.fileKinds
        cfgRunDefaults: Plasmoid.configuration.runDefaults
        cfgPresets: Plasmoid.configuration.presets
        cfgItemOverrides: Plasmoid.configuration.itemOverrides
        cfgGroups: Plasmoid.configuration.groups
        cfgChains: Plasmoid.configuration.chains
        cfgManualOrder: Plasmoid.configuration.manualOrder
        autoTabs: Plasmoid.configuration.autoTabs
        sortMode: Plasmoid.configuration.sortMode
        pinnedFirst: Plasmoid.configuration.pinnedFirst
        showHiddenItems: Plasmoid.configuration.showHiddenItems
        showTabs: Plasmoid.configuration.showTabs                            // currentTab itself: ui.json
        krunnerEnabled: Plasmoid.configuration.krunnerEnabled
        logKeepRuns: Plasmoid.configuration.logKeepRuns                      // run-side limits
        logRunCapMiB: Plasmoid.configuration.logRunCapMiB
        logTotalCapMiB: Plasmoid.configuration.logTotalCapMiB
        historyEnabled: Plasmoid.configuration.historyEnabled
        historyStoreArgs: Plasmoid.configuration.historyStoreArgs
        historyMaxRecords: Plasmoid.configuration.historyMaxRecords
        finishedRunsKept: Plasmoid.configuration.finishedRunsKept
        rememberPromptedArgs: Plasmoid.configuration.rememberPromptedArgs
        appImageSignatureCheck: Plasmoid.configuration.appImageSignatureCheck
        allowPasswordlessSudo: Plasmoid.configuration.allowPasswordlessSudo
        viewingRunId: flow.viewingRunId
        pendingRemoval: services.plasmoidItem.removing === true              // main.qml has watched it from the start
        onConfigWriteRequested: (key, value) => Plasmoid.configuration[key] = value
        onShortcutEntriesChanged: services.reportShortcutsUnavailable()
        onReadyChanged: services.reportShortcutsUnavailable()
    }

    LaunchFlow {
        id: flow
        instance: instance
        plasmoidItem: services.plasmoidItem
    }

    /// The shortcuts bridge should be there.
    readonly property bool shortcutsWanted: ModuleInfo.builtModules.indexOf("shortcuts") >= 0 && instance.ready
                                            && Plasmoid.configuration.shortcutsEnabled
    onShortcutsWantedChanged: updateShortcuts()

    Loader {
        id: shortcutsLoader
        active: false                                                         // set by updateShortcuts()
        Component.onCompleted: {
            setSource("ShortcutsBridge.qml", { instance: instance });
            services.updateShortcuts();
        }
        onActiveChanged: services.reportShortcutsUnavailable()
        onStatusChanged: services.reportShortcutsUnavailable()
    }

    /// Switching the option off frees the keys: the bridge unregisters its actions as for a removed
    /// widget (the shortcuts stay in the settings of the items). A plain end of the bridge (shutdown,
    /// reload) leaves them registered.
    function updateShortcuts() {
        if (!shortcutsWanted && shortcutsLoader.item) {
            shortcutsLoader.item.removalPending = true;
        }
        let loadable = shortcutsWanted;
        if (shortcutsWanted && !shortcutsLoader.active) {
            const error = backend.load("shortcuts");
            if (error !== "") {
                console.warn("Super Launchbox: the shortcuts module cannot be loaded:", error);
                loadable = false;
            }
        }
        shortcutsLoader.active = loadable;
        reportShortcutsUnavailable();
    }

    /// Without the bridge every shortcut entry is "unavailable".
    function reportShortcutsUnavailable() {
        if ((shortcutsLoader.active && shortcutsLoader.status !== Loader.Error) || !instance.ready) {
            return;
        }
        const states = {};
        for (const entry of instance.shortcutEntries) {
            if (entry && entry.key) {
                states[entry.key] = { state: "unavailable" };
            }
        }
        instance.setShortcutStates(states);
    }
}
