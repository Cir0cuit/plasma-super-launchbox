// SPDX-License-Identifier: GPL-2.0-or-later
//
// StringListEditor: every change emits a NEW array and never changes the input; empty strings are
// kept (an empty argument is valid); a caller's validate() refuses rows inline without emitting,
// and a refused empty text makes "Add" open a pending row; Move Up / Move Down / Remove; the row
// limit; read-only.

import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

import "../../package/contents/ui/forms" as Forms
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "StringListEditor"
    when: windowShown
    visible: true
    width: 600
    height: 800

    Component {
        id: editorComponent
        Forms.StringListEditor {
            width: 500
        }
    }

    SignalSpy {
        id: spy
        signalName: "edited"
    }

    function init() {
        if (K.kindLabel("elf") !== "") {
            failOnWarning(/.?/);
        } else {
            failOnWarning(/^(?![\s\S]*needs at least two parameters)[\s\S]+/);
        }
        spy.clear();
    }

    function make(props) {
        const editor = createTemporaryObject(editorComponent, testCase, props || {});
        verify(editor !== null);
        spy.target = editor;
        return editor;
    }

    function row(editor, i) {
        return findChild(editor, "row-" + i);
    }

    function last() {
        return spy.signalArguments[spy.count - 1][0];
    }

    function test_addKeepsEmptyStrings() {
        const input = ["-v"];
        const editor = make({ value: input });
        mouseClick(findChild(editor, "addRow"));
        compare(spy.count, 1);
        compare(last(), ["-v", ""]);
        compare(input, ["-v"], "the input array is unchanged");
        verify(last() !== input);
    }

    function test_editMoveRemove() {
        const input = ["a", "b", "c"];
        const editor = make({ value: input });
        compare(editor.count, 3);
        const text = findChild(row(editor, 1), "rowText");
        compare(text.text, "b");
        text.text = "B B";
        text.editingFinished();
        compare(last(), ["a", "B B", "c"]);
        // An unchanged text emits nothing.
        findChild(row(editor, 0), "rowText").editingFinished();
        compare(spy.count, 1);
        mouseClick(findChild(row(editor, 0), "rowDown"));
        compare(last(), ["b", "a", "c"]);
        mouseClick(findChild(row(editor, 2), "rowUp"));
        compare(last(), ["a", "c", "b"]);
        verify(!findChild(row(editor, 0), "rowUp").enabled);
        verify(!findChild(row(editor, 2), "rowDown").enabled);
        mouseClick(findChild(row(editor, 1), "rowRemove"));
        compare(last(), ["a", "c"]);
        compare(input, ["a", "b", "c"]);
        // An empty text is a valid argument.
        const t = findChild(row(editor, 0), "rowText");
        t.text = "";
        t.editingFinished();
        compare(last(), ["", "b", "c"]);
    }

    function test_validateRefusesInline() {
        const editor = make({ value: ["*.sh"], validate: text => text === "" ? "empty" : (text.indexOf("**") !== -1 ? "no **" : "") });
        const t = findChild(row(editor, 0), "rowText");
        t.text = "a/**/b";
        t.editingFinished();
        compare(spy.count, 0);
        verify(findChild(row(editor, 0), "rowError").visible);
        compare(findChild(row(editor, 0), "rowError").text, "no **");
        // Add opens a pending row; nothing is emitted until it holds an accepted text.
        mouseClick(findChild(editor, "addRow"));
        compare(spy.count, 0);
        compare(editor.count, 2);
        verify(!findChild(editor, "addRow").enabled);
        const pending = findChild(row(editor, 1), "rowText");
        pending.text = "";
        pending.editingFinished();
        compare(spy.count, 0);
        pending.text = "*.py";
        pending.editingFinished();
        compare(spy.count, 1);
        compare(last(), ["*.sh", "*.py"]);
    }

    function test_rowLimit() {
        const editor = make({ value: ["a", "b"], maxCount: 2 });
        verify(!findChild(editor, "addRow").enabled);
        editor.addRow();
        compare(spy.count, 0);
    }

    function test_readOnly() {
        const editor = make({ value: ["a"], readOnly: true });
        verify(!findChild(editor, "addRow").enabled);
        verify(!findChild(row(editor, 0), "rowText").enabled);
        verify(!findChild(row(editor, 0), "rowRemove").enabled);
    }

    function test_monospace() {
        const editor = make({ value: ["a"], monospace: true });
        // Kirigami 6.13 (Debian 13) has no Theme.fixedWidthFont: the editor falls back to "monospace".
        const fixed = Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" });
        compare(findChild(row(editor, 0), "rowText").font.family, fixed.family);
    }
}
