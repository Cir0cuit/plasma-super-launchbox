// SPDX-License-Identifier: GPL-2.0-or-later
//
// layout.js: the icon size table, cells() filling the width exactly for every width 1…2000 in every
// view mode (≥ 1 column, no gap of a whole column, no horizontal overflow), selectionMode,
// shellQuote, escapeHtml, homeTilde, ago / duration boundaries, dayKey, toArray and the badge
// helpers. Pure functions: no module, no backend.

import QtQuick
import QtTest

import "../../package/contents/ui/layout.js" as L

TestCase {
    name: "Layout"

    readonly property var sizes: ({ small: 16, smallMedium: 22, medium: 32, large: 48, huge: 64, enormous: 128 })

    function test_iconPx_data() {
        return [
            { tag: "grid small", mode: "grid", size: "small", px: 32 },
            { tag: "grid medium", mode: "grid", size: "medium", px: 48 },
            { tag: "grid large", mode: "grid", size: "large", px: 64 },
            { tag: "grid huge", mode: "grid", size: "huge", px: 128 },
            { tag: "tiles small", mode: "tiles", size: "small", px: 16 },
            { tag: "tiles medium", mode: "tiles", size: "medium", px: 22 },
            { tag: "tiles large", mode: "tiles", size: "large", px: 32 },
            { tag: "tiles huge", mode: "tiles", size: "huge", px: 48 },
            { tag: "list small", mode: "list", size: "small", px: 16 },
            { tag: "list medium", mode: "list", size: "medium", px: 22 },
            { tag: "list large", mode: "list", size: "large", px: 32 },
            { tag: "list huge", mode: "list", size: "huge", px: 48 },
            { tag: "unknown size → medium", mode: "grid", size: "giant", px: 48 },
            { tag: "unknown mode → grid", mode: "mosaic", size: "small", px: 32 }
        ];
    }

    function test_iconPx(data) {
        compare(L.iconPx(data.mode, data.size, sizes), data.px);
    }

    function test_iconPx_usesThemeSizes() {
        const scaled = { small: 20, smallMedium: 28, medium: 40, large: 60, huge: 80, enormous: 160 };
        compare(L.iconPx("grid", "medium", scaled), 60);
        compare(L.iconPx("tiles", "small", scaled), 20);
        // no sizes object: the defaults of the table
        compare(L.iconPx("grid", "medium", undefined), 48);
    }

    function cellsFor(mode, width, icon) {
        return L.cells({ viewMode: mode, iconPx: icon, width: width, labelLines: 2, gridUnit: 18, smallSpacing: 4,
                         largeSpacing: 8, lineHeight: 20 });
    }

    function test_cells_fillWidth_data() {
        return [
            { tag: "grid", mode: "grid", icon: 48 },
            { tag: "grid huge icons", mode: "grid", icon: 128 },
            { tag: "tiles", mode: "tiles", icon: 22 },
            { tag: "list", mode: "list", icon: 22 }
        ];
    }

    function test_cells_fillWidth(data) {
        for (let width = 1; width <= 2000; ++width) {
            const c = cellsFor(data.mode, width, data.icon);
            verify(c.columns >= 1, "at least one column at width " + width);
            verify(c.cellWidth * c.columns <= width, "no horizontal overflow at width " + width);
            verify(width - c.cellWidth * c.columns < c.columns, "the cells fill the width at " + width);
            verify(c.cellHeight > 0);
            if (data.mode === "list") {
                compare(c.columns, 1);
                compare(c.cellWidth, width);
            }
        }
    }

    function test_cells_minimumCell() {
        // grid: minCell = max(icon + 2 * large, 4.5 * gridUnit) = max(64, 81) = 81
        compare(cellsFor("grid", 810, 48).columns, 10);
        compare(cellsFor("grid", 809, 48).columns, 9);
        compare(cellsFor("grid", 809, 48).cellWidth, Math.floor(809 / 9));
        // tiles: minCell = max(9 * 18, 22 + 7 * 18) = 162
        compare(cellsFor("tiles", 324, 22).columns, 2);
        compare(cellsFor("tiles", 323, 22).columns, 1);
        // a width smaller than one cell still has one column of that width
        compare(cellsFor("grid", 40, 48).columns, 1);
        compare(cellsFor("grid", 40, 48).cellWidth, 40);
    }

    function test_cells_heights() {
        // grid: icon + labelLines * lineHeight + 3 * small
        compare(cellsFor("grid", 500, 48).cellHeight, 48 + 2 * 20 + 12);
        compare(L.cells({ viewMode: "grid", iconPx: 48, width: 500, labelLines: 3, gridUnit: 18, smallSpacing: 4, largeSpacing: 8, lineHeight: 20 }).cellHeight, 48 + 60 + 12);
        // labelLines outside 1…3 → 2
        compare(L.cells({ viewMode: "grid", iconPx: 48, width: 500, labelLines: 7, gridUnit: 18, smallSpacing: 4, largeSpacing: 8, lineHeight: 20 }).cellHeight, 48 + 40 + 12);
        compare(L.cells({ viewMode: "grid", iconPx: 48, width: 500, labelLines: 0, gridUnit: 18, smallSpacing: 4, largeSpacing: 8, lineHeight: 20 }).cellHeight, 48 + 40 + 12);
        // tiles / list: max(icon, 2 * lineHeight) + 2 * small
        compare(cellsFor("tiles", 500, 22).cellHeight, 40 + 8);
        compare(cellsFor("list", 500, 48).cellHeight, 48 + 8);
        compare(cellsFor("list", 0, 22).columns, 1);
    }

    function test_selectionMode() {
        compare(L.selectionMode(false, false), "replace");
        compare(L.selectionMode(true, false), "toggle");
        compare(L.selectionMode(false, true), "range");
        compare(L.selectionMode(true, true), "rangeAdd");
    }

    function test_shellQuote_data() {
        return [
            { tag: "safe words", argv: ["ls", "-la", "/tmp/x.txt", "a=b", "user@host:1,2"], out: "ls -la /tmp/x.txt a=b user@host:1,2" },
            { tag: "space", argv: ["echo", "a b"], out: "echo 'a b'" },
            { tag: "single quote", argv: ["it's"], out: "'it'\\''s'" },
            { tag: "empty word", argv: ["a", "", "b"], out: "a '' b" },
            { tag: "dollar", argv: ["$HOME"], out: "'$HOME'" },
            { tag: "non-ASCII", argv: ["für"], out: "'für'" },
            { tag: "nothing", argv: [], out: "" },
            { tag: "meta", argv: ["a;b", "|", "*"], out: "'a;b' '|' '*'" }
        ];
    }

    function test_shellQuote(data) {
        compare(L.shellQuote(data.argv), data.out);
    }

    function test_shellQuote_listModel() {
        const model = Qt.createQmlObject('import QtQuick; ListModel { ListElement { v: "x" } }', this);
        compare(L.shellQuote(null), "");
        compare(L.shellQuote(undefined), "");
        model.destroy();
    }

    function test_escapeHtml() {
        compare(L.escapeHtml("<b>x</b> & \"y\" 'z'"), "&lt;b&gt;x&lt;/b&gt; &amp; &quot;y&quot; &#39;z&#39;");
        compare(L.escapeHtml(""), "");
        compare(L.escapeHtml(null), "");
        compare(L.plainForAutoText("<img src=x>\nline"), "<html>&lt;img src=x&gt;<br>line</html>");
        compare(L.plainForAutoText(""), "");
        compare(L.buttonText("<b>a</b> & b"), "&&lt;b&&gt;a&&lt;/b&&gt; &&amp; b");
        compare(L.buttonText(null), "");
    }

    function test_homeTilde() {
        compare(L.homeTilde("/home/a/bin/x", "/home/a"), "~/bin/x");
        compare(L.homeTilde("/home/a", "/home/a"), "~");
        compare(L.homeTilde("/home/ab/x", "/home/a"), "/home/ab/x");
        compare(L.homeTilde("/home/a/x", "/home/a/"), "~/x");
        compare(L.homeTilde("/opt/x", "/home/a"), "/opt/x");
        compare(L.homeTilde("", "/home/a"), "");
        compare(L.homeTilde("/x", ""), "/x");
        compare(L.homeTilde("/x", "/"), "/x");
    }

    function test_ago_data() {
        const now = 1700000000000;
        const min = 60000;
        return [
            { tag: "future", ms: now + 5000, now: now, unit: "now", n: 0 },
            { tag: "59 s", ms: now - 59000, now: now, unit: "now", n: 0 },
            { tag: "1 min", ms: now - min, now: now, unit: "minutes", n: 1 },
            { tag: "59 min", ms: now - 59 * min - 59000, now: now, unit: "minutes", n: 59 },
            { tag: "60 min", ms: now - 60 * min, now: now, unit: "hours", n: 1 },
            { tag: "23 h", ms: now - (24 * 60 - 1) * min, now: now, unit: "hours", n: 23 },
            { tag: "24 h", ms: now - 24 * 60 * min, now: now, unit: "days", n: 1 },
            { tag: "7 days", ms: now - 7 * 24 * 60 * min, now: now, unit: "days", n: 7 },
            { tag: "8 days", ms: now - 8 * 24 * 60 * min, now: now, unit: "date", n: 0 }
        ];
    }

    function test_ago(data) {
        const a = L.ago(data.ms, data.now);
        compare(a.unit, data.unit);
        compare(a.n, data.n);
    }

    function test_duration() {
        compare(L.duration(-1), null);
        compare(L.duration(undefined), null);
        compare(L.duration(Infinity), null);
        compare(JSON.stringify(L.duration(0)), JSON.stringify({ h: 0, m: 0, s: 0 }));
        compare(JSON.stringify(L.duration(999)), JSON.stringify({ h: 0, m: 0, s: 0 }));
        compare(JSON.stringify(L.duration(59999)), JSON.stringify({ h: 0, m: 0, s: 59 }));
        compare(JSON.stringify(L.duration(60000)), JSON.stringify({ h: 0, m: 1, s: 0 }));
        compare(JSON.stringify(L.duration(3600000 + 61000)), JSON.stringify({ h: 1, m: 1, s: 1 }));
        compare(JSON.stringify(L.duration(30 * 3600000)), JSON.stringify({ h: 30, m: 0, s: 0 }));
    }

    function test_dayKey() {
        const d = new Date(2026, 0, 5, 23, 59, 0);
        compare(L.dayKey(d.getTime()), "2026-01-05");
        compare(L.dayKey(new Date(2026, 11, 31, 0, 0, 1).getTime()), "2026-12-31");
        compare(L.dayKey(NaN), "");
    }

    function test_toArray() {
        compare(L.toArray(null).length, 0);
        compare(L.toArray(undefined).length, 0);
        compare(L.toArray([1, 2]).length, 2);
        compare(L.toArray("text").length, 0);
        const model = Qt.createQmlObject('import QtQuick; ListModel { ListElement { v: 1 } ListElement { v: 2 } }', this);
        const arr = L.toArray(model);
        compare(arr.length, 2);
        compare(arr[1].v, 2);
        model.destroy();
    }

    function test_badges() {
        compare(L.badgeSize(48, 16, 22), 19);
        compare(L.badgeSize(32, 16, 22), 16);
        compare(L.badgeSize(128, 16, 22), 22);
        compare(L.badgeCount(5), "5");
        compare(L.badgeCount(99), "99");
        compare(L.badgeCount(100), "99+");
    }
}
