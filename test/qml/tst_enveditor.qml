// SPDX-License-Identifier: GPL-2.0-or-later
//
// EnvEditor: inherited rows with their source and the Override / Unset buttons, own rows with
// value, Unset (null) and Remove, undefined when the layer becomes empty, name rules (pattern, SLB_
// reserved, unique), the 256-variable limit, warning icons for dangerous names and the root note.
// The input object is never changed.

import QtQuick
import QtQuick.Controls as QQC2
import QtTest

import "../../package/contents/ui/forms" as Forms
import "../../package/contents/ui/kinds.js" as K

TestCase {
    id: testCase
    name: "EnvEditor"
    when: windowShown
    visible: true
    width: 700
    height: 900

    QtObject {
        id: fakeOptions
        function findingText(code, args) {
            return "finding " + code + " " + args.join(",");
        }
        function noteText(code) {
            return "note " + code;
        }
    }

    Component {
        id: editorComponent
        Forms.EnvEditor {
            width: 650
            options: fakeOptions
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
        // the rows are in a Column, which places them when it is polished (before the first frame)
        verify(waitForItemPolished(findChild(editor, "envRows")));
        return editor;
    }

    function last() {
        return spy.signalArguments[spy.count - 1][0];
    }

    function test_rowsAreUnionSorted() {
        const editor = make({ value: { ZED: "1", ALPHA: null }, inherited: { BETA: "b", ZED: "0" },
                              provenance: { "env.BETA": "preset", "env.ZED": "global" }, presetName: "Games" });
        verify(findChild(editor, "env-ALPHA") !== null);
        verify(findChild(editor, "env-BETA") !== null);
        verify(findChild(editor, "env-ZED") !== null);
        // Inherited row: greyed value, source caption, Override and Unset.
        const beta = findChild(editor, "env-BETA");
        verify(findChild(beta, "inheritedValue").visible);
        compare(findChild(beta, "inheritedValue").text, "b");
        compare(findChild(beta, "sourceCaption").text, "From preset “Games”");
        verify(findChild(beta, "overrideVar").visible);
        verify(!findChild(beta, "valueField").visible);
        // Own rows: value field, unset check box (ALPHA is unset), no caption.
        const alpha = findChild(editor, "env-ALPHA");
        verify(findChild(alpha, "unsetCheck").checked);
        verify(!findChild(alpha, "valueField").enabled);
        verify(!findChild(alpha, "sourceCaption").visible);
        compare(findChild(findChild(editor, "env-ZED"), "valueField").text, "1");
    }

    function test_overrideAndUnsetInherited() {
        const input = { A: "1" };
        const editor = make({ value: input, inherited: { B: "b" } });
        mouseClick(findChild(findChild(editor, "env-B"), "overrideVar"));
        compare(last(), { A: "1", B: "b" });
        mouseClick(findChild(findChild(editor, "env-B"), "unsetVar"));
        compare(last(), { A: "1", B: null });
        compare(input, { A: "1" });
    }

    function test_ownRowEdits() {
        const editor = make({ value: { A: "1" }, inherited: {} });
        const row = findChild(editor, "env-A");
        const field = findChild(row, "valueField");
        field.text = "two words";
        field.editingFinished();
        compare(last(), { A: "two words" });
        const unset = findChild(row, "unsetCheck");
        unset.checked = true;
        unset.toggled();
        compare(last(), { A: null });
        mouseClick(findChild(row, "removeVar"));
        compare(last(), undefined, "an empty layer is undefined");
    }

    function test_addVariableAndNameRules() {
        const editor = make({ value: { A: "1" }, inherited: {} });
        mouseClick(findChild(editor, "addVariable"));
        const row = findChild(editor, "newRow");
        verify(row !== null);
        const name = findChild(row, "nameField");
        const value = findChild(row, "newValueField");
        tryVerify(() => name.activeFocus, 1000, "the new name field has the focus");
        value.text = "v";
        for (const bad of ["1ABC", "A-B", "SLB_RUN", "A"]) {
            name.text = bad;
            name.editingFinished();
            compare(spy.count, 0, bad);
            verify(findChild(row, "nameError").visible, bad);
        }
        name.text = "GOOD_NAME";
        name.editingFinished();
        compare(spy.count, 1);
        compare(last(), { A: "1", GOOD_NAME: "v" });
    }

    // Tab goes from the name to the value without storing the half-filled row.
    function test_tabFromNameToValue() {
        const editor = make({ value: { A: "1" }, inherited: {} });
        mouseClick(findChild(editor, "addVariable"));
        const row = findChild(editor, "newRow");
        const name = findChild(row, "nameField");
        const value = findChild(row, "newValueField");
        tryVerify(() => name.activeFocus);
        keyClick("F");
        keyClick("O");
        keyClick(Qt.Key_Tab);
        verify(value.activeFocus);
        compare(spy.count, 0, "nothing stored yet");
        keyClick("v");
        keyClick("a");
        keyClick(Qt.Key_Return);
        compare(spy.count, 1);
        compare(last(), { A: "1", FO: "va" });
    }

    // The row is stored once when the focus leaves it, from either field.
    function test_leavingTheNewRowStoresIt() {
        const editor = make({ value: {}, inherited: {} });
        editor.addVariable();
        tryVerify(() => findChild(editor, "newRow") !== null && findChild(findChild(editor, "newRow"), "nameField").activeFocus);
        keyClick("X");
        testCase.forceActiveFocus(); // as the editors' commitEdits(): before Apply reads the draft
        compare(spy.count, 1);
        compare(last(), { X: "" });
        // An unusable name is said when Tab leaves it, and nothing is stored.
        spy.clear();
        editor.addVariable();
        tryVerify(() => findChild(editor, "newRow") !== null && findChild(findChild(editor, "newRow"), "nameField").activeFocus);
        const row = findChild(editor, "newRow");
        keyClick("1");
        keyClick(Qt.Key_Tab);
        verify(findChild(row, "nameError").visible);
        testCase.forceActiveFocus();
        compare(spy.count, 0);
    }

    function test_limit256() {
        const many = {};
        for (let i = 0; i < 256; ++i) {
            many["V" + i] = "x";
        }
        const editor = make({ value: many, inherited: { OTHER: "o" } });
        verify(!findChild(editor, "addVariable").enabled);
        verify(!findChild(findChild(editor, "env-OTHER"), "overrideVar").enabled);
        editor.setVar("NEW", "1");
        compare(spy.count, 0);
    }

    function test_dangerousNamesAndRootNote() {
        const editor = make({ value: { LD_PRELOAD: "/x.so", PATH: "/bin" }, inherited: {}, disabledNames: ["LD_PRELOAD"], rootItem: true });
        verify(findChild(findChild(editor, "env-LD_PRELOAD"), "dangerIcon").visible);
        compare(findChild(findChild(editor, "env-LD_PRELOAD"), "dangerIcon").QQC2.ToolTip.text, "finding S12 dropped,LD_PRELOAD", "the mode, then the name");
        verify(!findChild(findChild(editor, "env-PATH"), "dangerIcon").visible);
        verify(findChild(editor, "rootEnvNote").visible);
        // "Pass every environment variable" lets them through: the note would be wrong
        editor.allowDangerous = true;
        verify(!findChild(editor, "rootEnvNote").visible);
        editor.allowDangerous = false;
        editor.rootItem = false;
        verify(!findChild(editor, "rootEnvNote").visible);
    }

    function test_readOnly() {
        const editor = make({ value: { A: "1" }, inherited: { B: "2" }, readOnly: true });
        verify(!findChild(editor, "addVariable").enabled);
        verify(!findChild(findChild(editor, "env-A"), "valueField").enabled);
        verify(!findChild(findChild(editor, "env-B"), "overrideVar").enabled);
    }
}
