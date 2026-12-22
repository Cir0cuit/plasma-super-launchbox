// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunnerSection — which program runs the item and how.
//
// Item layer: the runner entries depend on the kind (elf/appimage: direct, custom; shell/script:
// direct only for executable files, interpreter, custom; exe: wine, proton, umu, custom; jar:
// java, custom; desktop, flatpak and chains have a fixed runner and no runner row), limited to the
// schema's `allowed` (the form). The other rows follow the kind and the chosen runner ("auto" is
// read as the resolved runner from `effective`): interpreter rows for scripts, the Python venv only
// when the interpreter is Python (the setting, else what the item's first line or extension names),
// Wine binary / prefix / debug for wine, Proton path and prefix for proton and umu, the Java runtime
// for java, the AppImage mode for AppImages, Flatpak branch and command for Flatpaks, and the custom
// command for "custom".
//
// Global and preset layers: every group is shown (the form hides the fields the layer may not set)
// under the headings "Windows programs", "Java programs", "AppImages", "Python scripts" and
// "Custom runner".
//
// Detected runners (tools.wineRunners, tools.javaRuntimes) are offered in combo boxes with
// "Other…" for a path of the user's choice; paths are absolute (PathField).

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

import "../../kinds.js" as K
import "../../cfgjson.js" as J
import "../../controls" as Controls
import ".."

Kirigami.FormLayout {
    id: section

    property var form

    readonly property bool itemLayer: section.form.formLayer === "item"
    readonly property string kind: section.form.kind
    readonly property bool fixedRunner: itemLayer && ["desktop", "chain", "flatpakref", "flatpak"].indexOf(kind) !== -1
    readonly property string runnerValue: {
        const v = section.form.current("runner");
        if (v === "auto" || v === undefined) {
            const eff = (section.form.effective || {}).runner;
            return eff ? String(eff) : "auto";
        }
        return String(v);
    }
    readonly property bool scriptKind: kind === "shell" || kind === "script" || kind === "unknown"
    readonly property bool isPython: {
        const eff = section.form.effective || {};
        const interp = String(eff.interpreter || section.form.current("interpreter")
                              || (section.form.item ? section.form.item.interpreterProgram : "") || "");
        if (interp !== "") {
            return /python/i.test(interp);
        }
        const path = section.form.item ? String(section.form.item.path || "") : "";
        return /\.pyw?$/i.test(path);
    }

    function show(group) {
        if (!itemLayer) {
            return true;
        }
        switch (group) {
        case "runner":
            return !fixedRunner;
        case "interpreter":
            return scriptKind;
        case "python":
            return scriptKind && isPython;
        case "custom":
            return !fixedRunner && runnerValue === "custom";
        case "appimage":
            return kind === "appimage";
        case "wine":
            return kind === "exe" && runnerValue === "wine";
        case "proton":
            return kind === "exe" && (runnerValue === "proton" || runnerValue === "umu");
        case "prefix":
            return kind === "exe" && (runnerValue === "wine" || runnerValue === "proton" || runnerValue === "umu");
        case "java":
            return kind === "jar" && runnerValue === "java";
        case "flatpak":
            return kind === "flatpakref" || kind === "flatpak";
        }
        return false;
    }

    function anyShown(names) {
        return names.some(n => section.form.shown(n));
    }

    function runnersOf(kindName) {
        const list = section.form.tools && section.form.tools.wineRunners ? section.form.tools.wineRunners : [];
        const out = [];
        for (let i = 0; i < list.length; ++i) {
            if (list[i].kind === kindName) {
                const name = list[i].name || list[i].path;
                out.push({ value: list[i].path, text: list[i].version ? i18nd(K.domain, "%1 (%2)", name, list[i].version) : name });
            }
        }
        return out;
    }

    /// A combo box of known choices plus "Other…", which shows a path field (or a free text field
    /// with `allowNames`, for umu's GE-Proton names).
    component PathChoice: ColumnLayout {
        id: pc

        required property var ifield
        property var choices: []
        property bool folder: false
        property bool allowNames: false
        property string otherText: i18ndc(K.domain, "@item:inlistbox", "Other…")
        property string placeholder: ""
        property bool otherChosen: false
        property string error: ""

        readonly property var shown: ifield.shownValue
        readonly property int choiceIndex: {
            for (let i = 0; i < choices.length; ++i) {
                if (choices[i].value === shown) {
                    return i;
                }
            }
            return -1;
        }
        readonly property bool otherShown: choiceIndex === -1 || otherChosen
        /// The form label lines up with the combo box, not with combo + path field.
        readonly property Item firstRow: pcCombo

        spacing: 0
        Layout.fillWidth: true

        QQC2.ComboBox {
            id: pcCombo
            objectName: "choiceCombo"
            model: pc.choices.map(c => c.text).concat([pc.otherText])
            currentIndex: pc.otherShown ? pc.choices.length : pc.choiceIndex
            enabled: !pc.ifield.form.readOnly
            // Runner and runtime paths come from the file system: plain text.
            delegate: QQC2.ItemDelegate {
                id: choiceRow
                required property var modelData
                required property int index
                width: ListView.view ? ListView.view.width : implicitWidth
                highlighted: pcCombo.highlightedIndex === index
                text: String(modelData)
                contentItem: QQC2.Label {
                    text: choiceRow.text
                    textFormat: Text.PlainText
                    elide: Text.ElideMiddle
                    verticalAlignment: Text.AlignVCenter
                }
            }
            onActivated: index => {
                if (index < pc.choices.length) {
                    pc.otherChosen = false;
                    pc.ifield.set(pc.choices[index].value);
                } else {
                    pc.otherChosen = true;
                }
                currentIndex = Qt.binding(() => pc.otherShown ? pc.choices.length : pc.choiceIndex);
            }
        }
        Controls.PathField {
            objectName: "choicePath"
            visible: pc.otherShown && !pc.allowNames
            folder: pc.folder
            placeholder: pc.placeholder
            enabled: !pc.ifield.form.readOnly
            value: pc.choiceIndex === -1 && pc.shown ? String(pc.shown) : ""
            Layout.fillWidth: true
            onEdited: path => {
                pc.otherChosen = false;
                pc.ifield.set(path);
            }
        }
        QQC2.TextField {
            objectName: "choiceText"
            visible: pc.otherShown && pc.allowNames
            placeholderText: J.plainForAutoText(pc.placeholder)
            enabled: !pc.ifield.form.readOnly
            text: pc.choiceIndex === -1 && pc.shown ? String(pc.shown) : ""
            Layout.fillWidth: true
            onEditingFinished: {
                const t = text.trim();
                if (t === "" || t.startsWith("/") || /^GE-Proton[A-Za-z0-9._-]*$/.test(t)) {
                    pc.error = "";
                    pc.otherChosen = false;
                    pc.ifield.set(t);
                } else {
                    pc.error = i18nd(K.domain, "Enter a full path, or the name of a GE-Proton version.");
                }
            }
        }
        Controls.HintMessage {
            visible: pc.error !== ""
            type: "error"
            text: pc.error
            Layout.fillWidth: true
        }
    }

    // ---- program (item layer, and the preset layer) ----

    Item {
        visible: !section.itemLayer && section.anyShown(["runner", "interpreter", "interpreterArgs"])
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "Program")
    }

    InheritField {
        field: "runner"
        form: section.form
        condition: section.show("runner")
        Kirigami.FormData.label: i18nd(K.domain, "Run with:")
    }

    InheritField {
        field: "interpreter"
        form: section.form
        condition: section.show("interpreter")
        placeholder: String((section.form.effective || {}).interpreter || "")
        helpText: i18nd(K.domain, "The program that runs the script, such as bash or python3. Leave it empty to use the one named in the script's first line.")
        Kirigami.FormData.label: i18nd(K.domain, "Interpreter:")
    }

    InheritField {
        field: "interpreterArgs"
        form: section.form
        condition: section.show("interpreter")
        monospace: true
        helpText: i18nd(K.domain, "When set, these replace the options the script's first line (#!…) or the file type gives the interpreter.")
        Kirigami.FormData.label: i18nd(K.domain, "Interpreter arguments:")
    }

    // ---- Python ----

    Item {
        visible: !section.itemLayer && section.anyShown(["pythonVenv"])
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "Python scripts")
    }

    InheritField {
        id: venvField
        field: "pythonVenv"
        form: section.form
        editor: "custom"
        labelBuddy: venvChoice.firstRow
        condition: section.show("python")
        helpText: i18nd(K.domain, "A Python virtual environment (venv) folder whose packages the script needs.")
        Kirigami.FormData.label: i18nd(K.domain, "Python environment:")

        PathChoice {
            id: venvChoice
            ifield: venvField
            folder: true
            otherText: i18ndc(K.domain, "@item:inlistbox", "Folder…")
            choices: [
                { value: "auto", text: section.form.valueText("pythonVenv", "auto") },
                { value: "none", text: section.form.plainValueText("pythonVenv", "none") || i18ndc(K.domain, "@item:inlistbox", "None") }
            ]
        }
    }

    // ---- Windows programs ----

    Item {
        visible: !section.itemLayer && section.anyShown(["wineBinary", "protonPath", "winePrefix", "wineDebug"])
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "Windows programs")
    }

    InheritField {
        id: wineField
        field: "wineBinary"
        form: section.form
        editor: "custom"
        labelBuddy: wineChoice.firstRow
        condition: section.show("wine")
        Kirigami.FormData.label: i18nd(K.domain, "Wine:")

        PathChoice {
            id: wineChoice
            ifield: wineField
            choices: [{ value: "", text: i18ndc(K.domain, "@item:inlistbox", "Automatic") }].concat(section.runnersOf("wine"))
        }
    }

    InheritField {
        id: protonField
        field: "protonPath"
        form: section.form
        editor: "custom"
        labelBuddy: protonChoice.firstRow
        condition: section.show("proton")
        Kirigami.FormData.label: i18nd(K.domain, "Proton:")

        PathChoice {
            id: protonChoice
            ifield: protonField
            folder: true
            allowNames: section.runnerValue === "umu"
            placeholder: section.runnerValue === "umu" ? "GE-Proton9-20" : ""
            choices: [{ value: "", text: i18ndc(K.domain, "@item:inlistbox", "Automatic") }].concat(section.runnersOf("proton"))
        }
    }

    InheritField {
        id: prefixField
        field: "winePrefix"
        form: section.form
        editor: "custom"
        condition: section.show("prefix")
        helpText: i18nd(K.domain, "The folder that holds the Windows settings and drive C: of the program (the Wine prefix).")
        Kirigami.FormData.label: i18nd(K.domain, "Windows folder:")

        Controls.PathField {
            objectName: "prefixPath"
            folder: true
            enabled: !section.form.readOnly
            value: String(prefixField.shownValue || "")
            placeholder: String((section.form.effective || {}).winePrefix || "")
            Layout.fillWidth: true
            onEdited: path => prefixField.set(path)
        }
    }

    InheritField {
        field: "wineDebug"
        form: section.form
        condition: section.show("wine")
        monospace: true
        helpText: i18nd(K.domain, "Which Wine messages are written to the output (the value of WINEDEBUG); empty leaves it unset.")
        Kirigami.FormData.label: i18nd(K.domain, "Wine debug output:")
    }

    // ---- Java ----

    Item {
        visible: !section.itemLayer && section.anyShown(["javaBinary"])
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "Java programs")
    }

    InheritField {
        id: javaField
        field: "javaBinary"
        form: section.form
        editor: "custom"
        labelBuddy: javaChoice.firstRow
        condition: section.show("java")
        Kirigami.FormData.label: i18nd(K.domain, "Java runtime:")

        PathChoice {
            id: javaChoice
            ifield: javaField
            choices: {
                const list = section.form.tools && section.form.tools.javaRuntimes ? section.form.tools.javaRuntimes : [];
                const out = [{ value: "", text: i18ndc(K.domain, "@item:inlistbox", "Automatic") }];
                for (let i = 0; i < list.length; ++i) {
                    out.push({ value: list[i].path, text: list[i].gui === false ? i18nd(K.domain, "%1 (no windows)", list[i].path) : list[i].path });
                }
                return out;
            }
        }
    }

    // ---- AppImages ----

    Item {
        visible: !section.itemLayer && section.anyShown(["appImageMode"])
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "AppImages")
    }

    InheritField {
        field: "appImageMode"
        form: section.form
        condition: section.show("appimage")
        Kirigami.FormData.label: i18nd(K.domain, "Start AppImages:")
    }

    // ---- Flatpak ----

    InheritField {
        field: "flatpakBranch"
        form: section.form
        condition: section.show("flatpak")
        Kirigami.FormData.label: i18nd(K.domain, "Branch:")
    }

    InheritField {
        field: "flatpakCommand"
        form: section.form
        condition: section.show("flatpak")
        monospace: true
        Kirigami.FormData.label: i18nd(K.domain, "Command:")
    }

    // ---- Custom command ----

    Item {
        visible: !section.itemLayer && section.anyShown(["customCommand"])
        Kirigami.FormData.isSection: true
        Kirigami.FormData.label: i18nd(K.domain, "Custom command")
    }

    InheritField {
        field: "customCommand"
        form: section.form
        condition: section.show("custom")
        monospace: true
        placeholder: "my-runner --option {file}"
        helpText: i18nd(K.domain, "{file} is replaced by the item's path; without it the path is added at the end.")
        Kirigami.FormData.label: i18nd(K.domain, "Command:")
    }
}
