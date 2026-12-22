# SPDX-License-Identifier: GPL-2.0-or-later
#
# check_forbidden_selftest: runs check_forbidden over a made-up package in the build tree and
# checks that its QML rules report exactly the lines they should: reserved words of Qt <= 6.10's
# QML parser used as names (variables, parameters, case labels, declared properties and signals,
# bindings to such properties), and Kirigami.Theme.fixedWidthFont without its fallback.
#
# Inputs: SLB_SOURCE_DIR (for check_forbidden.cmake), SLB_BUILD_DIR.

set(root "${SLB_BUILD_DIR}/test/forbidden-selftest")
file(REMOVE_RECURSE "${root}")
file(MAKE_DIRECTORY "${root}/src/package/contents/ui" "${root}/build")

# One finding per line, in this order.
file(WRITE "${root}/src/package/contents/ui/Bad.qml" [=[
const native = RunOptions.nativeShortcut(row.shortcut);
function f(int) { return int; }
const shown = cond ? native : other;
font: Kirigami.Theme.fixedWidthFont
const g = (abstract) => abstract + 1;
for (const package of list) {}
property var native: 1
readonly property string public: "x"
property alias interface: inner.text
signal native(string why)
interface: inner.text
Rectangle { id: r; native: 2 }
Kirigami.Icon { public: 1 }
case native:
property list<Item> private
required property int final
const m = obj.public;
const k = ({ public: 1 });
]=])
set(expected
    "Bad.qml:1: \"native\""
    "Bad.qml:2: \"int\""
    "Bad.qml:3: \"native\""
    "Bad.qml:4: Kirigami.Theme.fixedWidthFont"
    "Bad.qml:5: \"abstract\""
    "Bad.qml:6: \"package\""
    "Bad.qml:7: \"native\""
    "Bad.qml:8: \"public\""
    "Bad.qml:9: \"interface\""
    "Bad.qml:10: \"native\""
    "Bad.qml:11: \"interface\""
    "Bad.qml:12: \"native\""
    "Bad.qml:13: \"public\""
    "Bad.qml:14: \"native\""
    "Bad.qml:15: \"private\""
    "Bad.qml:16: \"final\""
    "Bad.qml:17: \"public\""
    "Bad.qml:18: \"public\"")

# Nothing to report.
file(WRITE "${root}/src/package/contents/ui/Good.qml" [=[
required property int index
readonly property double ratio: 1.5
text: i18nd(K.domain, "a long and final note, private or public")
const t = 'native "int" code';
const s = "say \"native\" twice";
const n = row.native + obj.final;
const o = ({ native: 1, private: 2 });
function g(a: int): double { return a; }
const nativeText = RunOptions.nativeShortcut(row.shortcut);
font: Kirigami.Theme.fixedWidthFont ?? Qt.font({ family: "monospace" })
// const native = 1;
const c = x ? a : b;
property list<int> counts
property var nativeText: 1
signal nativeChanged()
anchors.native: 1
const o2 = {
    native: 1,
    "public": 2
};
function h() { return { native: 1 }; }
switch (k) { case nativeKey: break; }
Item { native2: 1 }
]=])

file(WRITE "${root}/build/listed-files.txt" "package/contents/ui/Bad.qml\npackage/contents/ui/Good.qml\n")
execute_process(
    COMMAND ${CMAKE_COMMAND} -DSLB_SOURCE_DIR=${root}/src -DSLB_BUILD_DIR=${root}/build
            -P ${CMAKE_CURRENT_LIST_DIR}/check_forbidden.cmake
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err)
string(APPEND out "${err}")
# CMake wraps long messages at whitespace: compare with every whitespace run as one space.
string(REGEX REPLACE "[ \t\n]+" " " flat "${out}")

set(errors 0)
if(rc EQUAL 0)
    message(SEND_ERROR "check_forbidden_selftest: check_forbidden passed the made-up package")
    math(EXPR errors "${errors} + 1")
endif()
foreach(e IN LISTS expected)
    string(FIND "${flat}" "${e}" pos)
    if(pos EQUAL -1)
        message(SEND_ERROR "check_forbidden_selftest: no finding \"${e}\"")
        math(EXPR errors "${errors} + 1")
    endif()
endforeach()
string(REGEX MATCHALL "Good\\.qml:[0-9]+:" good "${flat}")
foreach(g IN LISTS good)
    message(SEND_ERROR "check_forbidden_selftest: unexpected ${g}")
    math(EXPR errors "${errors} + 1")
endforeach()
string(REGEX MATCHALL "Bad\\.qml:[0-9]+:" bad "${flat}")
list(LENGTH bad nbad)
list(LENGTH expected nexpected)
if(NOT nbad EQUAL nexpected)
    message(SEND_ERROR "check_forbidden_selftest: ${nbad} findings in Bad.qml, expected ${nexpected}")
    math(EXPR errors "${errors} + 1")
endif()
file(REMOVE_RECURSE "${root}")
if(errors GREATER 0)
    message(FATAL_ERROR "check_forbidden_selftest: ${errors} problem(s); check_forbidden said:\n${out}")
endif()
message(STATUS "check_forbidden_selftest: the rules for reserved words report exactly the expected lines")
