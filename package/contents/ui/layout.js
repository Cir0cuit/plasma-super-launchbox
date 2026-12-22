// SPDX-License-Identifier: GPL-2.0-or-later
//
// layout.js — pure helpers of the widget: icon and cell sizes of the item views, the
// selection mode of a modified click, POSIX quoting for display and copy, HTML escaping for tooltips
// on Plasma 6.3, "~" abbreviation, relative times, durations and day keys.
//
// Contract: `.pragma library`, no QML context, no translation call, no Qt.* call. Every size is
// computed from the units the caller passes in, so the functions are unit-tested in
// tst_layout.qml without a theme. Callers translate the results ({unit, n}, {h, m, s}) with plural
// strings at the display site.
.pragma library

// View mode → icon size name → Kirigami.Units.iconSizes member.
var iconSizeNames = {
    grid: { small: "medium", medium: "large", large: "huge", huge: "enormous" },
    tiles: { small: "small", medium: "smallMedium", large: "medium", huge: "large" },
    list: { small: "small", medium: "smallMedium", large: "medium", huge: "large" }
};

// Fallback pixel sizes when the caller passes no iconSizes object (tests, odd themes).
var defaultIconSizes = { small: 16, smallMedium: 22, medium: 32, large: 48, huge: 64, enormous: 128 };

function normalViewMode(viewMode) {
    return viewMode === "list" || viewMode === "tiles" ? viewMode : "grid";
}

/// Icon size in pixels for a view mode and the `iconSize` setting (unknown → medium).
function iconPx(viewMode, iconSize, iconSizes) {
    const table = iconSizeNames[normalViewMode(viewMode)];
    const name = table[iconSize] !== undefined ? table[iconSize] : table.medium;
    const sizes = iconSizes || defaultIconSizes;
    const px = sizes[name];
    return typeof px === "number" && px > 0 ? px : defaultIconSizes[name];
}

/// {columns, cellWidth, cellHeight} for p = {viewMode, iconPx, width, labelLines, gridUnit,
/// smallSpacing, largeSpacing, lineHeight}. The cells always fill the width exactly.
function cells(p) {
    const viewMode = normalViewMode(p.viewMode);
    const icon = Math.max(0, Number(p.iconPx) || 0);
    const gridUnit = Math.max(1, Number(p.gridUnit) || 18);
    const small = Math.max(0, Number(p.smallSpacing) || 0);
    const large = Math.max(0, Number(p.largeSpacing) || 0);
    const lineHeight = Math.max(1, Number(p.lineHeight) || gridUnit);
    let labelLines = Math.round(Number(p.labelLines));
    if (!(labelLines >= 1 && labelLines <= 3)) {
        labelLines = 2;
    }
    const width = Math.max(0, Math.floor(Number(p.width) || 0));

    let minCell;
    let cellHeight;
    if (viewMode === "grid") {
        minCell = Math.max(icon + 2 * large, 4.5 * gridUnit);
        cellHeight = icon + labelLines * lineHeight + 3 * small;
    } else if (viewMode === "tiles") {
        minCell = Math.max(9 * gridUnit, icon + 7 * gridUnit);
        cellHeight = Math.max(icon, 2 * lineHeight) + 2 * small;
    } else {
        minCell = width;
        cellHeight = Math.max(icon, 2 * lineHeight) + 2 * small;
    }
    const columns = viewMode === "list" ? 1 : Math.max(1, Math.floor(width / Math.max(1, minCell)));
    return {
        columns: columns,
        cellWidth: Math.floor(width / columns),
        cellHeight: Math.ceil(cellHeight)
    };
}

/// Selection mode of a click with modifiers: Ctrl → toggle, Shift → range,
/// Ctrl+Shift → rangeAdd, none → replace (only used by the double-click mode).
function selectionMode(ctrl, shift) {
    if (ctrl && shift) {
        return "rangeAdd";
    }
    if (ctrl) {
        return "toggle";
    }
    if (shift) {
        return "range";
    }
    return "replace";
}

var safeWord = /^[A-Za-z0-9_@%+=:,.\/-]+$/;

/// POSIX quoting of an argv for display and copy: safe words unquoted, others in single quotes
/// with ' written as '\'' , the empty word as '' ; words joined by spaces.
function shellQuote(argv) {
    if (argv === undefined || argv === null) {
        return "";
    }
    const words = [];
    const count = argv.length !== undefined ? argv.length : (argv.count || 0);
    for (let i = 0; i < count; ++i) {
        const word = argv[i] !== undefined ? argv[i] : (argv.get ? argv.get(i) : "");
        const text = word === undefined || word === null ? "" : String(word);
        if (text === "") {
            words.push("''");
        } else if (safeWord.test(text)) {
            words.push(text);
        } else {
            words.push("'" + text.replace(/'/g, "'\\''") + "'");
        }
    }
    return words.join(" ");
}

/// & < > " ' escaped, for tooltips that cannot be set to plain text (Plasma 6.3).
function escapeHtml(text) {
    if (text === undefined || text === null) {
        return "";
    }
    return String(text)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

/// Text for a control that renders AutoText (QQC2 tooltips): wrapped as HTML with every character
/// escaped and line breaks kept, so markup in names and paths shows literally.
function plainForAutoText(text) {
    if (text === undefined || text === null || text === "") {
        return "";
    }
    return "<html>" + escapeHtml(text).replace(/\n/g, "<br>") + "</html>";
}

/// Text for a Plasma/Kirigami button, tab or check box label: those render their text as StyledText
/// after mnemonic processing, so markup is escaped and every "&" doubled (no accidental mnemonic);
/// the label then shows the text literally.
function buttonText(text) {
    if (text === undefined || text === null) {
        return "";
    }
    return escapeHtml(text).replace(/&/g, "&&");
}

/// The home directory prefix replaced by "~" ("/home/a" itself → "~", "/home/ab" untouched).
function homeTilde(path, home) {
    if (!path || !home) {
        return path || "";
    }
    let base = String(home);
    while (base.length > 1 && base.endsWith("/")) {
        base = base.slice(0, -1);
    }
    if (base === "/" || base === "") {
        return path;
    }
    if (path === base) {
        return "~";
    }
    if (path.startsWith(base + "/")) {
        return "~" + path.slice(base.length);
    }
    return path;
}

/// {unit, n} of the time between ms and nowMs: "now" (< 1 minute or in the future), "minutes",
/// "hours", "days" (up to 7 days), "date" beyond that (n = 0; the caller formats ms).
function ago(ms, nowMs) {
    const diff = Number(nowMs) - Number(ms);
    if (!(diff >= 60 * 1000)) {
        return { unit: "now", n: 0 };
    }
    const minutes = Math.floor(diff / 60000);
    if (minutes < 60) {
        return { unit: "minutes", n: minutes };
    }
    const hours = Math.floor(minutes / 60);
    if (hours < 24) {
        return { unit: "hours", n: hours };
    }
    const days = Math.floor(hours / 24);
    if (days <= 7) {
        return { unit: "days", n: days };
    }
    return { unit: "date", n: 0 };
}

/// {h, m, s} of a duration in ms (s rounded down), or null for ms < 0 or no number.
function duration(ms) {
    const value = Number(ms);
    if (!(value >= 0) || !isFinite(value)) {
        return null;
    }
    const total = Math.floor(value / 1000);
    return { h: Math.floor(total / 3600), m: Math.floor((total % 3600) / 60), s: total % 60 };
}

function pad2(n) {
    return n < 10 ? "0" + n : String(n);
}

/// Local "YYYY-MM-DD" of ms (history day headers).
function dayKey(ms) {
    const date = new Date(Number(ms));
    if (isNaN(date.getTime())) {
        return "";
    }
    return date.getFullYear() + "-" + pad2(date.getMonth() + 1) + "-" + pad2(date.getDate());
}

/// A list role value as a JS array: arrays pass through, ListModel-like objects (count/get) and
/// QVariantList wrappers are copied; anything else is [].
function toArray(value) {
    if (value === undefined || value === null) {
        return [];
    }
    if (Array.isArray(value)) {
        return value;
    }
    if (typeof value === "object") {
        if (typeof value.count === "number" && typeof value.get === "function") {
            const out = [];
            for (let i = 0; i < value.count; ++i) {
                out.push(value.get(i));
            }
            return out;
        }
        if (typeof value.length === "number") {
            const out = [];
            for (let i = 0; i < value.length; ++i) {
                out.push(value[i]);
            }
            return out;
        }
    }
    return [];
}

/// The clamped badge diameter: round(iconPx * 0.4) within [small, smallMedium].
function badgeSize(iconPx, small, smallMedium) {
    return Math.min(Math.max(Math.round(iconPx * 0.4), small), smallMedium);
}

/// "99+" for counts ≥ 100.
function badgeCount(n) {
    return n >= 100 ? "99+" : String(n);
}
