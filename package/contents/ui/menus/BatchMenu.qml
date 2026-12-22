// SPDX-License-Identifier: GPL-2.0-or-later
//
// BatchMenu — the menu of a multi-selection.
//
// keys = items.selectedInOrder() (visible rows in display order, then the selected rows of other
// tabs). "Any/all" flags are computed from model.get() of at most the first 500 keys; with more
// keys both forms of a toggle entry are offered. Batches of more than 64 items cannot run (R13).
// Data-driven like ItemMenu: prepare(), entries(), trigger(id), popup(visualParent, x, y).
// Configuration entries are left out when the widget is immutable.

import QtQuick
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasmoid

import "../layout.js" as L
import "../kinds.js" as K

PlasmaExtras.Menu {
    id: menu

    required property var instance
    required property var flow
    property bool immutable: Plasmoid.immutable === true
    /// Mode of the batch bar (Save as Chain… starts with it).
    property string mode: "parallel"
    /// Stop-on-failure of the batch bar (sequential runs and Save as Chain… use it).
    property bool stopOnFailure: true

    property var keys: []
    /// Flags over the inspected rows: {all, anyPinned, allPinned, anyHidden, allHidden, chains:[names],
    /// fileKeys, executableKeys, runningKeys, members: {groupId: count}, inspected, complete}.
    property var flags: ({})

    readonly property int maxBatch: 64
    readonly property int maxInspected: 500

    function prepare() {
        keys = L.toArray(instance.items.selectedInOrder()).map(k => String(k));
        const f = {
            anyPinned: false, allPinned: true, anyHidden: false, allHidden: true, chains: [], fileKeys: [],
            executableKeys: [], runningKeys: [], members: {}, inspected: 0, complete: keys.length <= maxInspected
        };
        const n = Math.min(keys.length, maxInspected);
        for (let i = 0; i < n; ++i) {
            const row = instance.model.get(keys[i]);
            if (!row || !row.key) {
                continue;
            }
            f.inspected++;
            f.anyPinned = f.anyPinned || row.pinned === true;
            f.allPinned = f.allPinned && row.pinned === true;
            f.anyHidden = f.anyHidden || row.hidden === true;
            f.allHidden = f.allHidden && row.hidden === true;
            if (row.isChain) {
                f.chains.push(String(row.name));
            }
            if (!row.isChain && !row.isLink) {
                f.fileKeys.push(row.key);
            }
            if (row.canMakeExecutable === true) {
                f.executableKeys.push(row.key);
            }
            if (row.running === true) {
                f.runningKeys.push(row.key);
            }
            for (const g of L.toArray(row.groups)) {
                f.members[g] = (f.members[g] || 0) + 1;
            }
        }
        if (f.inspected === 0) {
            f.allPinned = false;
            f.allHidden = false;
        }
        flags = f;
    }

    function entries() {
        const f = flags;
        const out = [];
        const tooMany = keys.length > maxBatch;
        const tooManyText = tooMany ? flow.codeText("R13", [String(maxBatch)]) : "";
        out.push({ id: "runParallel", text: i18ndc(K.domain, "@action:inmenu", "Run All at Once"), icon: "media-playback-start", enabled: !tooMany, reason: tooManyText });
        out.push({ id: "runSequential", text: i18ndc(K.domain, "@action:inmenu", "Run One After Another"), icon: "media-playlist-play", enabled: !tooMany, reason: tooManyText });
        if (!immutable) {
            const chainReason = f.chains && f.chains.length > 0 ? flow.codeText("R16", [f.chains[0]]) : "";
            out.push({ id: "saveChain", text: i18ndc(K.domain, "@action:inmenu", "Save as Chain…"), icon: "media-playlist-append", enabled: chainReason === "", reason: chainReason });
        }
        out.push({ separator: true });
        if (!immutable) {
            if (!f.complete || !f.allPinned) {
                out.push({ id: "pinAll", text: i18ndc(K.domain, "@action:inmenu", "Pin All"), icon: "window-pin" });
            }
            if (!f.complete || f.anyPinned) {
                out.push({ id: "unpinAll", text: i18ndc(K.domain, "@action:inmenu", "Unpin All"), icon: "window-unpin" });
            }
            if (!f.complete || !f.allHidden) {
                out.push({ id: "hideAll", text: i18ndc(K.domain, "@action:inmenu", "Hide All"), icon: "view-hidden" });
            }
            if (!f.complete || f.anyHidden) {
                out.push({ id: "showAll", text: i18ndc(K.domain, "@action:inmenu", "Show All"), icon: "view-visible" });
            }
            const groupEntries = L.toArray(instance.store.groups).map(g => ({
                id: "group:" + g.id, text: String(g.name), plain: true, icon: g.icon || "tag", checkable: true,
                checked: f.complete && f.inspected > 0 && (f.members[g.id] || 0) === f.inspected
            }));
            if (groupEntries.length > 0) {
                groupEntries.push({ separator: true });
            }
            groupEntries.push({ id: "newGroup", text: i18ndc(K.domain, "@action:inmenu", "New Group…"), icon: "tag-new" });
            out.push({ id: "groups", text: i18ndc(K.domain, "@action:inmenu", "Add to Group"), icon: "tag", children: groupEntries });

            const presets = L.toArray(instance.store.presets);
            if (presets.length > 0 && f.fileKeys.length > 0) {
                const presetEntries = [{ id: "preset:", text: i18ndc(K.domain, "@action:inmenu", "None") }];
                for (const p of presets) {
                    presetEntries.push({ id: "preset:" + p.id, text: String(p.name), plain: true, icon: p.icon || "" });
                }
                out.push({ id: "preset", text: i18ndc(K.domain, "@action:inmenu", "Preset"), icon: "bookmarks", children: presetEntries });
            }
            if (f.executableKeys.length > 0) {
                out.push({ id: "makeExecutable", text: i18ndc(K.domain, "@action:inmenu", "Make Executable"), icon: "system-run" });
            }
            out.push({ separator: true });
        }
        if (f.runningKeys.length > 0) {
            out.push({ id: "stop", text: i18ndc(K.domain, "@action:inmenu", "Stop"), icon: "process-stop" });
            out.push({ separator: true });
        }
        out.push({ id: "selectAll", text: i18ndc(K.domain, "@action:inmenu", "Select All"), icon: "edit-select-all" });
        out.push({ id: "clearSelection", text: i18ndc(K.domain, "@action:inmenu", "Clear Selection"), icon: "edit-select-none" });
        return out;
    }

    function trigger(id) {
        const store = instance.store;
        if (id.startsWith("group:")) {
            const groupId = id.slice(6);
            const allMembers = flags.complete && flags.inspected > 0 && (flags.members[groupId] || 0) === flags.inspected;
            store.setGroupMembership(keys, groupId, !allMembers);
            return;
        }
        if (id.startsWith("preset:")) {
            store.applyPreset(flags.fileKeys, id.slice(7));
            return;
        }
        switch (id) {
        case "runParallel":
            flow.runBatch(keys, "parallel", false);
            break;
        case "runSequential":
            flow.runBatch(keys, "sequential", stopOnFailure);
            break;
        case "saveChain":
            flow.saveChain(keys, mode, stopOnFailure);
            break;
        case "pinAll":
            store.setPinned(keys, true);
            break;
        case "unpinAll":
            store.setPinned(keys, false);
            break;
        case "hideAll":
            store.setHidden(keys, true);
            break;
        case "showAll":
            store.setHidden(keys, false);
            break;
        case "newGroup":
            flow.newGroup(keys);
            break;
        case "makeExecutable":
            instance.makeExecutable(flags.executableKeys);
            break;
        case "stop":
            for (const k of flags.runningKeys) {
                instance.runs.stopItem(k);
            }
            break;
        case "selectAll":
            instance.items.selectAll();
            break;
        case "clearSelection":
            instance.items.clearSelection();
            break;
        }
    }

    function popup(visualParentItem, x, y) {
        prepare();
        flow.populateMenu(menu, entries(), id => menu.trigger(id));
        visualParent = visualParentItem;
        if (x < 0 || y < 0) {
            openRelative();
        } else {
            open(x, y);
        }
    }
}
