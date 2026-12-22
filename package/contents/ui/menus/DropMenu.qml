// SPDX-License-Identifier: GPL-2.0-or-later
//
// DropMenu — what to do with dropped files: add them in place (link, only when every URL is a
// local file), or copy / move them into one of the enabled watched folders (one entry per action
// when there is one folder, a submenu per action otherwise; the folder's path is shown with its
// label because menus have no tooltips), or cancel. Nothing is launched by a drop. Data-driven
// like ItemMenu: entries(), trigger(id), popup().

import QtQuick
import org.kde.plasma.extras as PlasmaExtras

import "../layout.js" as L
import "../kinds.js" as K

PlasmaExtras.Menu {
    id: menu

    required property var instance
    required property var flow
    property var urls: []

    readonly property bool allLocal: L.toArray(urls).length > 0 && L.toArray(urls).every(u => String(u).startsWith("file:"))
    readonly property var folders: L.toArray(instance.store.folders).filter(f => f && f.enabled !== false)

    function folderLabel(f) {
        if (f.label) {
            return String(f.label);
        }
        const p = String(f.path || "");
        const parts = p.split("/").filter(s => s !== "");
        return parts.length > 0 ? parts[parts.length - 1] : p;
    }

    function entries() {
        const n = L.toArray(urls).length;
        const out = [{ section: true, text: i18ndp(K.domain, "%1 file", "%1 files", n) }];
        out.push({ id: "link", text: i18ndc(K.domain, "@action:inmenu", "Add Here (Link in Place)"), icon: "insert-link", enabled: allLocal,
                   reason: allLocal ? "" : i18nd(K.domain, "Only local files can be listed where they are.") });
        if (folders.length === 1) {
            const f = folders[0];
            out.push({ id: "copy:" + f.id, text: i18ndc(K.domain, "@action:inmenu", "Copy into %1", folderLabel(f)), icon: "edit-copy" });
            out.push({ id: "move:" + f.id, text: i18ndc(K.domain, "@action:inmenu", "Move into %1", folderLabel(f)), icon: "go-jump" });
        } else if (folders.length > 1) {
            const copyEntries = folders.map(f => ({ id: "copy:" + f.id, text: i18ndc(K.domain, "@action:inmenu folder label and path", "%1 (%2)", folderLabel(f), String(f.path || "")), plain: true, icon: "folder" }));
            const moveEntries = folders.map(f => ({ id: "move:" + f.id, text: i18ndc(K.domain, "@action:inmenu folder label and path", "%1 (%2)", folderLabel(f), String(f.path || "")), plain: true, icon: "folder" }));
            out.push({ id: "copyInto", text: i18ndc(K.domain, "@action:inmenu", "Copy Into"), icon: "edit-copy", children: copyEntries });
            out.push({ id: "moveInto", text: i18ndc(K.domain, "@action:inmenu", "Move Into"), icon: "go-jump", children: moveEntries });
        }
        out.push({ separator: true });
        out.push({ id: "cancel", text: i18ndc(K.domain, "@action:inmenu", "Cancel"), icon: "dialog-cancel" });
        return out;
    }

    function trigger(id) {
        const list = L.toArray(urls).map(u => String(u));
        if (id === "link") {
            instance.addFiles(list, "link", "");
        } else if (id.startsWith("copy:")) {
            instance.addFiles(list, "copy", id.slice(5));
        } else if (id.startsWith("move:")) {
            instance.addFiles(list, "move", id.slice(5));
        }
    }

    function popup(visualParentItem, x, y) {
        flow.populateMenu(menu, entries(), id => menu.trigger(id));
        visualParent = visualParentItem;
        if (x < 0 || y < 0) {
            openRelative();
        } else {
            open(x, y);
        }
    }
}
