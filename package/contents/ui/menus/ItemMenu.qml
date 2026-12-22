// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemMenu — the menu of one item and, with mode "area", the menu of the item area's background.
//
// The menu is data-driven: prepare() reads the row once (model.get(key)) plus the item's validity,
// entries() turns them into a list of entry descriptors {id, text, icon, enabled, checkable,
// checked, reason, separator, section, children}, and trigger(id) performs an entry. popup() lets
// LaunchFlow build the real PlasmaExtras menu items from the descriptors and open the menu (a real
// window: never clipped by the panel popup). Entries that change the configuration are left out
// when the widget is immutable; running, stopping, logs and history stay. A disabled entry whose
// reason is known is followed by a disabled line with that reason (menus show no tooltips).
// The view entries of "area" are those of FilterBar's view menu: layout and a "Sort By" section,
// each an exclusive choice drawn as radio items (exclusiveGroups, as there: actions in an exclusive
// PlasmaCore.ActionGroup; a section rather than a submenu, whose items LaunchFlow keeps to itself).
//
// Root availability (rootBlock): the validity entry that disables runAsRoot = true, else S21 when
// the helper or the polkit policy is not installed, else S20 when no elevation method is available.

import QtQuick
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasmoid

import io.github.cir0cuit.superlaunchbox.core

import "../layout.js" as L
import "../kinds.js" as K

PlasmaExtras.Menu {
    id: menu

    required property var instance
    required property var flow
    property string mode: "item"
    property string key
    /// The delegate the menu belongs to (anchor for launches started from the menu).
    property Item delegate: null
    property bool immutable: Plasmoid.immutable === true
    property var cfg: Plasmoid.configuration ?? ({})

    /// The row as read when the menu was prepared ({} before).
    property var row: ({})
    property var validity: ({})

    // Exclusive groups of the view entries (the menu's default property takes only menu items).
    readonly property QtObject viewModeGroup: PlasmaCore.ActionGroup {}
    readonly property QtObject sortModeGroup: PlasmaCore.ActionGroup {}
    readonly property Component radioActionComponent: Component {
        PlasmaCore.Action {}
    }

    function prepare() {
        if (mode === "item") {
            row = instance.model.get(key) || {};
            validity = instance.validity(key, {}) || {};
        } else {
            row = {};
            validity = {};
        }
    }

    function reasonText(code, args) {
        if (!code) {
            return "";
        }
        const t = code.startsWith("N") ? RunOptions.noteText(code) : RunOptions.findingText(code, args || []);
        return t !== "" ? t : code;
    }

    /// "" when "Run as Administrator" is possible, else the translated reason.
    function rootBlockReason() {
        for (const entry of L.toArray(validity.disabled)) {
            if (entry && entry.field === "runAsRoot" && entry.value === true) {
                return reasonText(String(entry.reason || ""), []);
            }
        }
        if (!ModuleInfo.helperInstalled || !ModuleInfo.policyInstalled) {
            return reasonText("S21", []);
        }
        const elevators = L.toArray(instance.tools.elevators);
        // Passwordless sudo only counts while this widget allows it.
        const usable = e => e && e.available === true
                         && (e.id !== "sudo-nopasswd" || instance.allowPasswordlessSudo === true);
        if (!elevators.some(usable)) {
            return reasonText("S20", [String(row.elevationMethod || "pkexec")]);
        }
        return "";
    }

    function viewEntries() {
        const viewMode = cfg.viewMode === "list" || cfg.viewMode === "tiles" ? cfg.viewMode : "grid";
        const sortMode = cfg.sortMode || "manual";
        return [
            { id: "viewMode:grid", text: i18ndc(K.domain, "@action:inmenu", "Icons"), icon: "view-list-icons", checkable: true, group: "viewMode", checked: viewMode === "grid" },
            { id: "viewMode:list", text: i18ndc(K.domain, "@action:inmenu", "List"), icon: "view-list-details", checkable: true, group: "viewMode", checked: viewMode === "list" },
            { id: "viewMode:tiles", text: i18ndc(K.domain, "@action:inmenu", "Compact Tiles"), icon: "view-list-text", checkable: true, group: "viewMode", checked: viewMode === "tiles" },
            { section: true, text: i18ndc(K.domain, "@action:inmenu", "Sort By") },
            { id: "sortMode:manual", text: i18ndc(K.domain, "@action:inmenu", "Manual Order"), checkable: true, group: "sortMode", checked: sortMode === "manual" },
            { id: "sortMode:name", text: i18ndc(K.domain, "@action:inmenu", "Name"), checkable: true, group: "sortMode", checked: sortMode === "name" },
            { id: "sortMode:mostUsed", text: i18ndc(K.domain, "@action:inmenu", "Most Used"), checkable: true, group: "sortMode", checked: sortMode === "mostUsed" },
            { id: "sortMode:recent", text: i18ndc(K.domain, "@action:inmenu", "Recently Used"), checkable: true, group: "sortMode", checked: sortMode === "recent" },
            { id: "sortMode:kind", text: i18ndc(K.domain, "@action:inmenu", "Kind"), checkable: true, group: "sortMode", checked: sortMode === "kind" },
            { separator: true }
        ];
    }

    function areaEntries() {
        const out = [];
        if (!immutable) {
            out.push({ id: "addFiles", text: i18ndc(K.domain, "@action:inmenu", "Add Files…"), icon: "list-add" });
            out.push({ id: "newGroup", text: i18ndc(K.domain, "@action:inmenu", "New Group…"), icon: "tag-new" });
            out.push({ id: "newChain", text: i18ndc(K.domain, "@action:inmenu", "New Chain…"), icon: "media-playlist-append" });
            out.push({ separator: true });
            for (const e of viewEntries()) {
                out.push(e);
            }
        }
        out.push({ id: "selectAll", text: i18ndc(K.domain, "@action:inmenu", "Select All"), icon: "edit-select-all" });
        out.push({ separator: true });
        out.push({ id: "rescan", text: i18ndc(K.domain, "@action:inmenu", "Rescan Folders"), icon: "view-refresh" });
        if (!immutable) {
            out.push({ id: "configure", text: i18ndc(K.domain, "@action:inmenu", "Configure…"), icon: "configure" });
        }
        return out;
    }

    function entries() {
        if (mode === "area") {
            return areaEntries();
        }
        const r = row || {};
        if (!r.key) {
            return [];
        }
        const chain = r.isChain === true;
        const link = r.isLink === true;
        const file = !chain;
        const extra = r.folderId === "extra";
        const out = [];

        out.push({ id: "run", text: link ? i18ndc(K.domain, "@action:inmenu", "Open") : chain ? i18ndc(K.domain, "@action:inmenu", "Run Chain") : i18ndc(K.domain, "@action:inmenu", "Run"), icon: link ? "document-open" : "media-playback-start", isDefault: true });

        if (!chain && !link) {
            const runWith = [];
            if (r.mode !== "terminal") {
                runWith.push({ id: "terminal", text: i18ndc(K.domain, "@action:inmenu", "In a Terminal Window"), icon: "utilities-terminal" });
            }
            runWith.push({ id: "terminalKeep", text: i18ndc(K.domain, "@action:inmenu", "In a Terminal Window, Keep It Open"), icon: "utilities-terminal" });
            if (r.mode !== "detached") {
                runWith.push({ id: "background", text: i18ndc(K.domain, "@action:inmenu", "In the Background"), icon: "view-process-own" });
            }
            if (r.mode !== "headless") {
                runWith.push({ id: "headless", text: i18ndc(K.domain, "@action:inmenu", "Without a Window (Headless)"), icon: "computer" });
            }
            const xvfb = instance.tools.tools ? instance.tools.tools.xvfbRun : "";
            runWith.push({ id: "xvfb", text: i18ndc(K.domain, "@action:inmenu", "On an Invisible Virtual Screen"), icon: "video-display", enabled: !!xvfb,
                           reason: xvfb ? "" : instance.tools.installHint("xvfb") });
            if (r.mode !== "service") {
                runWith.push({ id: "service", text: i18ndc(K.domain, "@action:inmenu", "As a Background Service"), icon: "preferences-system-services" });
            }
            runWith.push({ id: "withArgs", text: i18ndc(K.domain, "@action:inmenu", "With Arguments…"), icon: "edit-rename" });
            const actions = L.toArray(r.desktopActions);
            if (r.kind === "desktop" && actions.length > 0) {
                runWith.push({ section: true, text: i18ndc(K.domain, "@action:inmenu", "Actions") });
                // The launcher's own command, also when the item has a default action.
                runWith.push({ id: "desktopAction:", text: i18ndc(K.domain, "@action:inmenu desktop action", "Main Entry") });
                for (const a of actions) {
                    runWith.push({ id: "desktopAction:" + a.id, text: String(a.name || a.id), plain: true });
                }
            }
            out.push({ id: "runWith", text: i18ndc(K.domain, "@action:inmenu", "Run With"), icon: "system-run", children: runWith });

            if (!r.runAsRoot) {
                const reason = rootBlockReason();
                out.push({ id: "runAsRoot", text: i18ndc(K.domain, "@action:inmenu", "Run as Administrator"), icon: "dialog-password", enabled: reason === "", reason: reason });
            } else {
                out.push({ id: "runAsUser", text: i18ndc(K.domain, "@action:inmenu", "Run as Normal User"), icon: "system-users" });
            }
            out.push({ separator: true });
        }

        if (r.running) {
            out.push({ id: "stop", text: i18ndc(K.domain, "@action:inmenu", "Stop"), icon: "process-stop" });
            out.push({ id: "forceStop", text: i18ndc(K.domain, "@action:inmenu", "Force Stop"), icon: "edit-bomb" });
            out.push({ separator: true });
        }

        out.push({ id: "showOutput", text: i18ndc(K.domain, "@action:inmenu", "Show Output"), icon: "utilities-log-viewer",
                   enabled: r.running === true || r.runCount > 0 || (r.loginState || "") !== "" });
        out.push({ id: "history", text: i18ndc(K.domain, "@action:inmenu", "History…"), icon: "view-history", enabled: r.runCount > 0 });
        out.push({ id: "details", text: i18ndc(K.domain, "@action:inmenu", "Details…"), icon: "documentinfo" });
        out.push({ separator: true });

        if (!immutable) {
            out.push({ id: "edit", text: chain ? i18ndc(K.domain, "@action:inmenu", "Edit Chain…") : i18ndc(K.domain, "@action:inmenu", "Edit…"), icon: "document-edit" });
            if (r.canMakeExecutable === true) {
                // A launcher becomes trusted by this (S15); the safety flyout names it the same way.
                out.push({ id: "makeExecutable", text: r.kind === "desktop" ? i18ndc(K.domain, "@action:inmenu", "Trust This Launcher")
                                                                            : i18ndc(K.domain, "@action:inmenu", "Make Executable"), icon: "system-run" });
            }
            out.push({ id: "pin", text: r.pinned ? i18ndc(K.domain, "@action:inmenu", "Unpin") : i18ndc(K.domain, "@action:inmenu", "Pin"), icon: r.pinned ? "window-unpin" : "window-pin" });
            out.push({ id: "hide", text: r.hidden ? i18ndc(K.domain, "@action:inmenu", "Show") : i18ndc(K.domain, "@action:inmenu", "Hide"), icon: r.hidden ? "view-visible" : "view-hidden" });

            const memberOf = L.toArray(r.groups).map(g => String(g));
            const groupEntries = L.toArray(instance.store.groups).map(g => ({
                id: "group:" + g.id, text: String(g.name), plain: true, icon: g.icon || "tag", checkable: true,
                checked: memberOf.indexOf(String(g.id)) >= 0
            }));
            if (groupEntries.length > 0) {
                groupEntries.push({ separator: true });
            }
            groupEntries.push({ id: "newGroup", text: i18ndc(K.domain, "@action:inmenu", "New Group…"), icon: "tag-new" });
            out.push({ id: "groups", text: i18ndc(K.domain, "@action:inmenu", "Add to Group"), icon: "tag", children: groupEntries });

            const presets = L.toArray(instance.store.presets);
            if (!chain && !link && presets.length > 0) {
                const presetEntries = [{ id: "preset:", text: i18ndc(K.domain, "@action:inmenu", "None"), checkable: true, checked: !r.presetId }];
                for (const p of presets) {
                    presetEntries.push({ id: "preset:" + p.id, text: String(p.name), plain: true, icon: p.icon || "", checkable: true,
                                         checked: r.presetId === p.id });
                }
                presetEntries.push({ separator: true });
                presetEntries.push({ id: "managePresets", text: i18ndc(K.domain, "@action:inmenu", "Manage Presets…"), icon: "configure" });
                out.push({ id: "preset", text: i18ndc(K.domain, "@action:inmenu", "Preset"), icon: "bookmarks", children: presetEntries });
            }
            out.push({ separator: true });
        }

        if (file) {
            out.push({ id: "openFolder", text: i18ndc(K.domain, "@action:inmenu", "Open Containing Folder"), icon: "document-open-folder" });
            out.push({ id: "copyPath", text: i18ndc(K.domain, "@action:inmenu", "Copy Path"), icon: "edit-copy" });
            out.push({ separator: true });
        }
        if (!immutable && extra) {
            out.push({ id: "removeExtra", text: i18ndc(K.domain, "@action:inmenu", "Remove from Widget"), icon: "list-remove" });
        }
        if (!immutable && chain) {
            out.push({ id: "deleteChain", text: i18ndc(K.domain, "@action:inmenu", "Delete Chain…"), icon: "edit-delete" });
        }
        // no trailing separator
        while (out.length > 0 && out[out.length - 1].separator) {
            out.pop();
        }
        return out;
    }

    function launch(extra) {
        flow.activate(key, delegate, extra);
    }

    function trigger(id) {
        const r = row || {};
        const runs = instance.runs;
        const store = instance.store;
        if (id.startsWith("viewMode:")) {
            flow.writeConfig("viewMode", id.slice(9));
            return;
        }
        if (id.startsWith("sortMode:")) {
            flow.writeConfig("sortMode", id.slice(9));
            return;
        }
        if (id.startsWith("desktopAction:")) {
            launch({ desktopAction: id.slice(14) });
            return;
        }
        if (id.startsWith("group:")) {
            const groupId = id.slice(6);
            const member = L.toArray(r.groups).map(g => String(g)).indexOf(groupId) >= 0;
            store.setGroupMembership([key], groupId, !member);
            return;
        }
        if (id.startsWith("preset:")) {
            store.applyPreset([key], id.slice(7));
            return;
        }
        switch (id) {
        case "run":
            launch(undefined);
            break;
        case "terminal":
            launch({ adhoc: { runMode: "terminal" } });
            break;
        case "terminalKeep":
            launch({ adhoc: { runMode: "terminal", terminalHold: K.holdValue("keep", flow.allowedValues("terminalHold")) } });
            break;
        case "background":
            launch({ adhoc: { runMode: "detached" } });
            break;
        case "headless":
            launch({ adhoc: { runMode: "headless" } });
            break;
        case "xvfb":
            launch({ adhoc: { runMode: "headless", headlessXvfb: true } });
            break;
        case "service":
            launch({ adhoc: { runMode: "service" } });
            break;
        case "withArgs":
            launch({ forcePrompt: true });
            break;
        case "runAsRoot":
            launch({ adhoc: { runAsRoot: true } });
            break;
        case "runAsUser":
            launch({ adhoc: { runAsRoot: false } });
            break;
        case "stop":
            runs.stopItem(key);
            break;
        case "forceStop":
            for (let i = 0; i < runs.model.count; ++i) {
                const run = runs.model.get(i);
                if (run && run.itemKey === key && run.canStop) {
                    runs.kill(run.runId);
                }
            }
            break;
        case "showOutput":
            instance.showLog(key, "");
            break;
        case "history":
            flow.showHistory(key);
            break;
        case "details":
            flow.showInfo(key);
            break;
        case "edit":
            flow.editItem(key, "");
            break;
        case "makeExecutable":
            instance.makeExecutable([key]);
            break;
        case "pin":
            store.setPinned([key], !r.pinned);
            break;
        case "hide":
            store.setHidden([key], !r.hidden);
            break;
        case "newGroup":
            flow.newGroup(mode === "item" ? [key] : []);
            break;
        case "managePresets":
        case "configure":
            flow.configure();
            break;
        case "openFolder":
            instance.openContainingFolder(key);
            break;
        case "copyPath":
            instance.copyText(r.path);
            break;
        case "removeExtra":
            store.removeExtraFile(r.path);
            break;
        case "deleteChain":
            flow.confirm(i18nd(K.domain, "Delete Chain"),
                         i18nd(K.domain, "Delete the chain “%1”? The items it runs are not changed.", r.name),
                         i18ndc(K.domain, "@action:button", "Delete"),
                         () => store.removeChain(String(key).replace(/^chain:/, "")), true);
            break;
        case "addFiles":
            flow.addFiles();
            break;
        case "newChain":
            flow.newChain();
            break;
        case "selectAll":
            instance.items.selectAll();
            break;
        case "rescan":
            instance.rescan("");
            break;
        }
    }

    /// Builds the menu items and opens the menu at (x, y) of visualParent, or below it when x < 0.
    /// Puts the items of entries with a `group` (matched by text among the checkable items) into
    /// that exclusive action group, so QMenu draws them as radio items. LaunchFlow builds plain
    /// QActions, so each such item gets a PlasmaCore.Action in the group and is put back in place.
    function exclusiveGroups(target, list) {
        const groups = { viewMode: viewModeGroup, sortMode: sortModeGroup };
        const grouped = list.filter(e => e.group && groups[e.group]);
        const items = [];
        for (let i = 0; i < target.content.length; ++i) {
            items.push(target.content[i]);
        }
        for (let i = 0; i < items.length; ++i) {
            const item = items[i];
            const entry = item.checkable ? grouped.find(e => String(e.text).replace(/&/g, "&&") === item.text) : undefined;
            if (!entry) {
                continue;
            }
            const text = item.text;
            const icon = item.icon;
            const checked = item.checked;
            const enabled = item.enabled;
            target.removeMenuItem(item);
            item.action = radioActionComponent.createObject(item, { checkable: true, actionGroup: groups[entry.group] });
            item.text = text;
            item.icon = icon;
            item.enabled = enabled;
            item.checked = checked;
            target.addMenuItem(item, i + 1 < items.length ? items[i + 1] : null);
        }
    }

    function popup(visualParentItem, x, y) {
        prepare();
        const list = entries();
        flow.populateMenu(menu, list, id => menu.trigger(id));
        exclusiveGroups(menu, list);
        visualParent = visualParentItem;
        if (x < 0 || y < 0) {
            openRelative();
        } else {
            open(x, y);
        }
    }
}
