// SPDX-License-Identifier: GPL-2.0-or-later
//
// cfgjson.js — immutable edits of the JSON configuration values for the configuration pages and
// the editor windows.
//
// Contract:
//  * Pure: no QML context, no translation calls, no Qt.* calls. Every function returns a NEW value
//    and never changes its input, so a page can assign the result to a cfg_ property (a new string
//    or object is what marks the page dirty) and the editor can compare its draft with the
//    original.
//  * stringify/stable write JSON with object keys sorted recursively and no whitespace, so equal
//    content gives an equal string (like the C++ compactJson): an unchanged page writes back the
//    same string and Apply changes nothing.
//  * Paths are dot-separated: "name", "settings.nice", "settings.env.NAME" (environment names
//    cannot contain dots). Setting a value of `undefined` removes the key; parent objects that
//    become empty are removed too (sparse layers).
//  * overrideDiff lists what Apply has to write with ItemStore.setOverrideField: top-level fields
//    as a whole (runAtLogin and groups included), run settings per field, environment variables
//    per name (`null` = unset is a value, `undefined` = remove the name from the layer).
//  * setKind / setExtension / resetExtension keep `fileKinds` sparse against the built-ins:
//    a kind toggle that is on is not stored, an extension field equal to the built-in row is not
//    stored, and empty containers are dropped.
//  * plainForAutoText is the one text helper: for the few places that render AutoText and cannot be
//    switched to plain text (tooltips, text field placeholders, Kirigami InlineMessage), text with
//    markup characters is escaped and wrapped so it shows literally.
.pragma library

// ---- helpers ----

/// true for JS arrays and for the list wrappers QML gives for C++ lists and for lists passed as
/// creation properties (V4Sequence, where Array.isArray is false).
function isList(v) {
    return Array.isArray(v)
        || (v !== null && typeof v === "object" && typeof v.length === "number" && Object.prototype.toString.call(v) !== "[object Object]");
}

/// A real JS array copy of a list (empty for anything else).
function toArray(v) {
    if (!isList(v)) {
        return [];
    }
    const out = [];
    for (let i = 0; i < v.length; ++i) {
        out.push(v[i]);
    }
    return out;
}

function isObject(v) {
    return v !== null && typeof v === "object" && !isList(v);
}

/// The row of `key` in an item model as an object, or null when the model has no such row.
/// ItemModel::get returns an empty map ({} in QML, which is truthy) for an unknown key, so a row
/// counts only when it has at least one role.
function modelRow(model, key) {
    if (!model || typeof model.get !== "function") {
        return null;
    }
    const r = model.get(key);
    if (!isObject(r) || Object.keys(r).length === 0) {
        return null;
    }
    return r;
}

/// Deep copy of plain JSON data (objects, arrays, scalars, null). `undefined` stays `undefined`.
function clone(v) {
    if (isList(v)) {
        return toArray(v).map(clone);
    }
    if (isObject(v)) {
        const out = {};
        for (const k in v) {
            if (v[k] !== undefined) {
                out[k] = clone(v[k]);
            }
        }
        return out;
    }
    return v;
}

/// true when a and b have the same JSON content (object key order does not matter).
function equal(a, b) {
    return stable(a) === stable(b);
}

function sortedValue(v) {
    if (isList(v)) {
        return toArray(v).map(e => (e === undefined ? null : sortedValue(e)));
    }
    if (isObject(v)) {
        const out = {};
        for (const k of Object.keys(v).sort()) {
            if (v[k] !== undefined && typeof v[k] !== "function") {
                out[k] = sortedValue(v[k]);
            }
        }
        return out;
    }
    return v;
}

function splitPath(path) {
    return String(path).split(".").filter(p => p.length > 0);
}

// ---- parse / stringify ----

/// JSON.parse(text) when the result has the type of `fallback` (array or object), else a copy of
/// `fallback`. Empty or non-string text gives the fallback.
function parse(text, fallback) {
    if (typeof text !== "string" || text.length === 0) {
        return clone(fallback);
    }
    let v;
    try {
        v = JSON.parse(text);
    } catch (e) {
        return clone(fallback);
    }
    if (isList(fallback)) {
        return Array.isArray(v) ? v : clone(fallback);
    }
    if (isObject(fallback)) {
        return isObject(v) ? v : clone(fallback);
    }
    return v === undefined ? fallback : v;
}

/// Compact JSON with recursively sorted object keys. `undefined` gives "".
function stringify(v) {
    if (v === undefined) {
        return "";
    }
    return JSON.stringify(sortedValue(v));
}

/// Same as stringify; the name used where the string is only compared (dirty checks).
function stable(v) {
    return stringify(v);
}

// ---- object paths ----

function setIn(obj, parts, v) {
    const out = isObject(obj) ? clone(obj) : {};
    const head = parts[0];
    if (parts.length === 1) {
        if (v === undefined) {
            delete out[head];
        } else {
            out[head] = clone(v);
        }
        return out;
    }
    const child = setIn(out[head], parts.slice(1), v);
    if (Object.keys(child).length === 0) {
        delete out[head];
    } else {
        out[head] = child;
    }
    return out;
}

/// New object with `path` set to `v` (`undefined` removes it; empty parents are removed).
function set(obj, path, v) {
    const parts = splitPath(path);
    if (parts.length === 0) {
        return isObject(obj) ? clone(obj) : {};
    }
    return setIn(obj, parts, v);
}

/// New object without `path` (empty parents are removed).
function remove(obj, path) {
    return set(obj, path, undefined);
}

/// Value at `path`, or undefined.
function get(obj, path) {
    let cur = obj;
    for (const p of splitPath(path)) {
        if (!isObject(cur)) {
            return undefined;
        }
        cur = cur[p];
    }
    return cur;
}

/// Copy of `obj` without the keys in `names`.
function withoutFields(obj, names) {
    const out = isObject(obj) ? clone(obj) : {};
    for (const n of names || []) {
        delete out[n];
    }
    return out;
}

// ---- override diff ----

function unionKeys(a, b) {
    const keys = {};
    for (const k in (isObject(a) ? a : {})) {
        keys[k] = true;
    }
    for (const k in (isObject(b) ? b : {})) {
        keys[k] = true;
    }
    return Object.keys(keys).sort();
}

/// [{field, value}] that turn `orig` into `draft`: top-level fields (except settings) as whole
/// values, "settings.<name>" per run setting, "settings.env.<NAME>" per variable. `value` is
/// `undefined` where the field has to be removed; `null` env values are kept (unset).
function overrideDiff(orig, draft) {
    const o = isObject(orig) ? orig : {};
    const n = isObject(draft) ? draft : {};
    const changes = [];
    for (const k of unionKeys(o, n)) {
        if (k === "settings") {
            continue;
        }
        const nv = n[k];
        if (stable(o[k]) !== stable(nv)) {
            changes.push({ field: k, value: clone(nv) });
        }
    }
    const os = isObject(o.settings) ? o.settings : {};
    const ns = isObject(n.settings) ? n.settings : {};
    for (const k of unionKeys(os, ns)) {
        if (k === "env") {
            const oe = isObject(os.env) ? os.env : {};
            const ne = isObject(ns.env) ? ns.env : {};
            for (const name of unionKeys(oe, ne)) {
                const had = name in oe && oe[name] !== undefined;
                const has = name in ne && ne[name] !== undefined;
                if (had !== has || stable(oe[name]) !== stable(ne[name])) {
                    changes.push({ field: "settings.env." + name, value: has ? ne[name] : undefined });
                }
            }
            continue;
        }
        if (stable(os[k]) !== stable(ns[k])) {
            changes.push({ field: "settings." + k, value: clone(ns[k]) });
        }
    }
    return changes;
}

// ---- lists ----

function asList(list) {
    return toArray(list);
}

/// New array with element `index` replaced by `v` (out of range: unchanged copy).
function replaceAt(list, index, v) {
    const out = asList(list);
    if (index >= 0 && index < out.length) {
        out[index] = v;
    }
    return out;
}

/// New array with `v` inserted before `index` (clamped to 0…length).
function insertAt(list, index, v) {
    const out = asList(list);
    const i = Math.max(0, Math.min(out.length, index));
    out.splice(i, 0, v);
    return out;
}

/// New array without element `index` (out of range: unchanged copy).
function removeAt(list, index) {
    const out = asList(list);
    if (index >= 0 && index < out.length) {
        out.splice(index, 1);
    }
    return out;
}

/// New array with the element at `from` moved to position `to` (both clamped).
function move(list, from, to) {
    const out = asList(list);
    if (from < 0 || from >= out.length) {
        return out;
    }
    const t = Math.max(0, Math.min(out.length - 1, to));
    const e = out.splice(from, 1)[0];
    out.splice(t, 0, e);
    return out;
}

// ---- fileKinds ----

/// New fileKinds with the kind toggle `id` on (key removed) or off (false).
function setKind(fk, id, on) {
    const out = isObject(fk) ? clone(fk) : {};
    const kinds = isObject(out.kinds) ? out.kinds : {};
    if (on) {
        delete kinds[id];
    } else {
        kinds[id] = false;
    }
    if (Object.keys(kinds).length === 0) {
        delete out.kinds;
    } else {
        out.kinds = kinds;
    }
    return out;
}

const extensionFields = ["enabled", "kind", "runner", "program", "args", "mode"];

/// New fileKinds with the extension entry stored sparsely: for a built-in row only the fields that
/// differ from `builtinRow` (never `kind`), for a user row (`builtinRow` empty) every field given.
function setExtension(fk, ext, entry, builtinRow) {
    const out = isObject(fk) ? clone(fk) : {};
    const exts = isObject(out.extensions) ? out.extensions : {};
    const stored = {};
    const builtin = isObject(builtinRow) ? builtinRow : null;
    for (const f of extensionFields) {
        if (!isObject(entry) || entry[f] === undefined) {
            continue;
        }
        if (builtin) {
            if (f === "kind" || stable(entry[f]) === stable(builtin[f])) {
                continue;
            }
        }
        stored[f] = clone(entry[f]);
    }
    if (Object.keys(stored).length === 0) {
        delete exts[ext];
    } else {
        exts[ext] = stored;
    }
    if (Object.keys(exts).length === 0) {
        delete out.extensions;
    } else {
        out.extensions = exts;
    }
    return out;
}

/// New fileKinds without the stored entry of `ext` (a built-in row goes back to the built-ins,
/// a user row disappears).
function resetExtension(fk, ext) {
    const out = isObject(fk) ? clone(fk) : {};
    if (isObject(out.extensions)) {
        delete out.extensions[ext];
        if (Object.keys(out.extensions).length === 0) {
            delete out.extensions;
        }
    }
    return out;
}

// ---- displayed text ----

/// Text for a control that renders AutoText and has no textFormat to set (QQC2 tooltips, text
/// field placeholders, Kirigami InlineMessage): text without "<" or "&" is returned as it is
/// (AutoText shows it as plain text); otherwise every character is escaped inside <html>, with
/// line breaks kept, so markup in names and paths shows literally (StyledText and rich text alike).
function plainForAutoText(text) {
    if (text === undefined || text === null) {
        return "";
    }
    const s = String(text);
    if (!/[<&]/.test(s)) {
        return s;
    }
    return "<html>" + s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\n/g, "<br>") + "</html>";
}
