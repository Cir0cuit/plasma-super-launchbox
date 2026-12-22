// SPDX-License-Identifier: GPL-2.0-or-later
//
// cfgjson.js: parse fallbacks; stringify/stable sort keys recursively and give equal strings for
// equal content; set/remove never change their input and drop empty parents; overrideDiff
// (top-level, per setting, env per variable incl. null, runAtLogin whole); list helpers return new
// arrays; setKind/setExtension/resetExtension stay sparse; unknown keys are kept; plainForAutoText
// makes markup in names show literally in AutoText controls; modelRow treats ItemModel::get's empty
// map for an unknown key as no row.

import QtQuick
import QtTest

import "../../package/contents/ui/cfgjson.js" as J

TestCase {
    name: "Cfgjson"

    function init() {
        failOnWarning(/.?/);
    }

    function test_parseFallbacks() {
        compare(J.parse("", []), []);
        compare(J.parse(undefined, {}), {});
        compare(J.parse("not json", { a: 1 }), { a: 1 });
        compare(J.parse("{\"a\":1}", []), [], "object where an array is expected");
        compare(J.parse("[1,2]", {}), {}, "array where an object is expected");
        compare(J.parse("null", {}), {});
        compare(J.parse("[1,2]", []), [1, 2]);
        compare(J.parse("{\"b\":{\"x\":null}}", {}), { b: { x: null } });
        // The fallback is copied, never shared.
        const fb = { k: [] };
        const r = J.parse("", fb);
        r.k.push(1);
        compare(fb, { k: [] });
    }

    function test_stableSortsRecursively() {
        compare(J.stable({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null } }), "{\"a\":{\"c\":null,\"d\":[3,{\"y\":2,\"z\":1}]},\"b\":1}");
        compare(J.stringify({ b: 1, a: 2 }), J.stringify({ a: 2, b: 1 }));
        compare(J.stringify([]), "[]");
        compare(J.stringify({ a: undefined, b: 1 }), "{\"b\":1}");
        verify(J.equal({ x: [1, 2] }, { x: [1, 2] }));
        verify(!J.equal({ x: [1, 2] }, { x: [2, 1] }));
        // Round trip: parse(stringify(x)) gives the same string again.
        const text = J.stringify({ z: "ü", a: [{ q: true }] });
        compare(J.stringify(J.parse(text, {})), text);
    }

    function test_setAndRemoveAreImmutable() {
        const input = { name: "x", settings: { nice: 3, env: { A: "1" } }, unknownKey: 7 };
        const copy = JSON.stringify(input);
        const a = J.set(input, "settings.nice", 5);
        compare(a.settings.nice, 5);
        compare(a.unknownKey, 7, "unknown keys are kept");
        const b = J.set(input, "settings.env.B", null);
        compare(b.settings.env, { A: "1", B: null });
        const c = J.set(input, "pinned", true);
        compare(c.pinned, true);
        const d = J.remove(input, "settings.env.A");
        compare(d.settings, { nice: 3 }, "the emptied env object is dropped");
        const e = J.remove(J.remove(input, "settings.env.A"), "settings.nice");
        compare(e, { name: "x", unknownKey: 7 }, "empty parents are dropped");
        const f = J.set(input, "settings.nice", undefined);
        compare(f.settings, { env: { A: "1" } });
        compare(JSON.stringify(input), copy, "the input is never changed");
        verify(a.settings !== input.settings);
        verify(a.settings.env !== input.settings.env, "nested objects are copies");
        compare(J.set(undefined, "a.b", 1), { a: { b: 1 } });
        compare(J.get(input, "settings.env.A"), "1");
        compare(J.get(input, "settings.missing.x"), undefined);
    }

    function test_withoutFields() {
        const input = { runAsRoot: true, nice: 2, rootDisplay: false };
        compare(J.withoutFields(input, ["runAsRoot", "rootDisplay", "allowDangerousEnv"]), { nice: 2 });
        compare(input, { runAsRoot: true, nice: 2, rootDisplay: false });
        compare(J.withoutFields(undefined, ["a"]), {});
    }

    function test_overrideDiff() {
        const orig = { name: "Old", groups: ["a"], runAtLogin: { enabled: true, delaySec: 0 },
                       settings: { nice: 3, args: ["-x"], env: { A: "1", B: "2", C: null } } };
        const draft = { name: "New", groups: ["a", "b"], runAtLogin: { enabled: true, delaySec: 5 }, pinned: true,
                        settings: { nice: 3, args: ["-x", "-y"], runAsRoot: true, env: { A: "1", B: null, D: "4" } } };
        const diff = J.overrideDiff(orig, draft);
        const byField = {};
        for (const c of diff) {
            byField[c.field] = c;
        }
        compare(Object.keys(byField).sort(), ["groups", "name", "pinned", "runAtLogin", "settings.args", "settings.env.B",
                                              "settings.env.C", "settings.env.D", "settings.runAsRoot"]);
        compare(byField["name"].value, "New");
        compare(byField["groups"].value, ["a", "b"], "groups as a whole");
        compare(byField["runAtLogin"].value, { enabled: true, delaySec: 5 }, "runAtLogin as a whole");
        compare(byField["settings.args"].value, ["-x", "-y"]);
        verify(byField["settings.env.B"].value === null, "null (unset) is kept as a value");
        verify(byField["settings.env.C"].value === undefined, "a removed variable is undefined");
        compare(byField["settings.env.D"].value, "4");
        verify("value" in byField["settings.env.C"]);
        // Removing a top-level field and the whole settings object.
        const removed = J.overrideDiff({ comment: "c", settings: { nice: 1, env: { X: "1" } } }, {});
        compare(removed.map(c => c.field), ["comment", "settings.env.X", "settings.nice"]);
        verify(removed.every(c => c.value === undefined));
        // Equal content in another key order is no change.
        compare(J.overrideDiff({ settings: { a: 1, b: { y: 1, x: 2 } } }, { settings: { b: { x: 2, y: 1 }, a: 1 } }), []);
    }

    function test_listHelpers() {
        const input = ["a", "b", "c"];
        compare(J.replaceAt(input, 1, "B"), ["a", "B", "c"]);
        compare(J.insertAt(input, 0, "z"), ["z", "a", "b", "c"]);
        compare(J.insertAt(input, 99, "z"), ["a", "b", "c", "z"]);
        compare(J.removeAt(input, 2), ["a", "b"]);
        compare(J.removeAt(input, 5), ["a", "b", "c"]);
        compare(J.move(input, 0, 2), ["b", "c", "a"]);
        compare(J.move(input, 2, 0), ["c", "a", "b"]);
        compare(J.move(input, 1, 9), ["a", "c", "b"]);
        compare(input, ["a", "b", "c"], "the input is never changed");
        verify(J.replaceAt(input, 9, "x") !== input);
        compare(J.move(undefined, 0, 1), []);
    }

    function test_setKindIsSparse() {
        const input = { kinds: { exe: false }, showSharedLibs: true };
        const off = J.setKind(input, "jar", false);
        compare(off.kinds, { exe: false, jar: false });
        const on = J.setKind(input, "exe", true);
        compare(on, { showSharedLibs: true }, "an empty kinds object is removed");
        compare(input, { kinds: { exe: false }, showSharedLibs: true });
        compare(J.setKind({}, "elf", true), {});
    }

    function test_setExtensionIsSparse() {
        const builtin = { enabled: true, kind: "script", runner: "interpreter", program: "python3", args: [], mode: "" };
        // Only fields that differ from the built-in row are stored; kind never for built-in rows.
        let fk = J.setExtension({}, "py", { enabled: true, kind: "shell", runner: "interpreter", program: "/usr/bin/python3.13", args: [], mode: "" }, builtin);
        compare(fk, { extensions: { py: { program: "/usr/bin/python3.13" } } });
        // Back to the built-in values: the row and the empty map disappear.
        const back = J.setExtension(fk, "py", builtin, builtin);
        compare(back, {});
        compare(fk, { extensions: { py: { program: "/usr/bin/python3.13" } } }, "input unchanged");
        // A user row stores every field it is given.
        const user = { enabled: true, kind: "script", runner: "interpreter", program: "xonsh", args: [], mode: "" };
        fk = J.setExtension({ kinds: { exe: false } }, "xsh", user, null);
        compare(fk, { kinds: { exe: false }, extensions: { xsh: user } });
        compare(J.resetExtension(fk, "xsh"), { kinds: { exe: false } });
        compare(J.resetExtension({}, "nothing"), {});
    }

    Component {
        id: holderComponent
        QtObject {
            property var v
        }
    }

    function test_sequenceLists() {
        // Lists that come from C++ or from creation properties are not JS arrays in QML
        // (Array.isArray is false for them); the helpers treat them as lists.
        const holder = createTemporaryObject(holderComponent, null, { v: ["x", { b: 1, a: 2 }] });
        verify(!Array.isArray(holder.v) || J.isList(holder.v));
        verify(J.isList(holder.v));
        verify(J.isList(["a"]));
        verify(!J.isList({ length: 1 }));
        compare(J.toArray("abc"), []);
        compare(J.stable({ l: holder.v }), "{\"l\":[\"x\",{\"a\":2,\"b\":1}]}");
        compare(J.parse(J.stringify(holder.v), []), ["x", { a: 2, b: 1 }]);
        compare(J.insertAt(holder.v, 1, "y").length, 3);
        compare(J.overrideDiff({ groups: holder.v }, { groups: ["x", { a: 2, b: 1 }] }), []);
    }

    // Text for AutoText-only controls shows literally.
    Text {
        id: plainText
        textFormat: Text.PlainText
    }
    Text {
        id: autoText
    }
    TextEdit {
        id: autoEdit
        textFormat: TextEdit.AutoText
    }

    function test_modelRow() {
        const rows = { "/a.sh": { key: "/a.sh", name: "A" } };
        const model = { get: key => rows[key] !== undefined ? rows[key] : {} };
        compare(J.modelRow(model, "/a.sh"), { key: "/a.sh", name: "A" });
        verify(J.modelRow(model, "/gone.sh") === null, "{} is no row");
        verify(J.modelRow({ get: key => null }, "/a.sh") === null);
        verify(J.modelRow({ get: key => undefined }, "/a.sh") === null);
        verify(J.modelRow(null, "/a.sh") === null);
        verify(J.modelRow({}, "/a.sh") === null, "no get()");
    }

    function test_plainForAutoText() {
        compare(J.plainForAutoText(undefined), "");
        compare(J.plainForAutoText(null), "");
        compare(J.plainForAutoText("Backup"), "Backup", "text without < or & is unchanged");
        compare(J.plainForAutoText("a > b\nc"), "a > b\nc");
        compare(J.plainForAutoText("<b>VPN</b> & co"), "<html>&lt;b&gt;VPN&lt;/b&gt; &amp; co</html>");
        compare(J.plainForAutoText("a&b\n<i>"), "<html>a&amp;b<br>&lt;i&gt;</html>");
        // Rendered: the same width as the literal plain text; the rich text editor shows the literal text.
        for (const t of ["<b>VPN</b> & co", "Tom & Jerry", "<img src=\"file:///etc/passwd\">x"]) {
            plainText.text = t;
            autoText.text = J.plainForAutoText(t);
            compare(autoText.contentWidth, plainText.contentWidth, t);
            autoEdit.text = J.plainForAutoText(t);
            compare(autoEdit.getText(0, autoEdit.length), t);
        }
    }
}
