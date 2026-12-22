# SPDX-License-Identifier: GPL-2.0-or-later
#
# check_forbidden
#
# src/core/ and src/shortcuts/ must not contain:
#   waitForFinished waitForStarted waitForReadyRead waitForBytesWritten QProcess::execute
#   startDetached QDBus::Block(WithGui) a synchronous ".call(" / "->call(" QNetworkAccessManager
#   QThreadPool::globalInstance  QtConcurrent::run( whose first argument is not SLB::workerPool()
#   or SLB::scanPool()   "-c" next to "sh" outside programresolver.cpp (custom shell runner)
#   QProcess outside rootsession.cpp xhostguard.cpp signaturechecker.cpp iconprovider.cpp
#   toolprobe.cpp logtail.cpp sudoerssetup.cpp (pkexec slb-sudoers)
#   approveRoot / approveRootPinned calls outside launcher.cpp, launchboxinstance.cpp and
#   truststore.cpp
# Every file under src/: SLB_TEST_ only inside "#if defined(SLB_TESTING)" /
#   "#ifdef SLB_TESTING" / "#ifdef SLB_HELPER_TESTING" blocks.
# package/: PlasmaCore.Theme, org.kde.plasma.private, org.kde.kquickcontrolsaddons,
#   org.kde.taskmanager, and i18n( i18nc( i18np( i18ncp( (the package uses i18nd* with K.domain).
#   Q-14: a word that Qt <= 6.10's QML parser still reserves (abstract boolean byte char double final
#   float goto implements int interface long native package private protected public short
#   synchronized throws transient volatile) used as a name: "const native = …" does not parse on
#   Debian 13 / Ubuntu 26.04. Names are variables, parameters, functions, case labels, declared
#   properties and signals ("property var native", "signal public()"), and in .qml files bindings
#   to such a property: "native:" at the start of a line that does not end with "," (a line that
#   does is an object-literal key), or after "Type {" (upper-case type name) or ";". Allowed: in
#   strings, after "." (member), other object-literal keys, and "int" / "double" as a QML property
#   type, list<…> element type or type annotation. "public" only in strings: Qt 6.8 rejects it as
#   a member and as a key too. Also Q-14: Kirigami.Theme.fixedWidthFont without the
#   "?? Qt.font(…)" fallback (Kirigami 6.13 lacks it).
#
# Text after "//" and block-comment lines are ignored. A line may carry "// slb-allow: <reason>"
# (C++) or "// slb-allow" (QML); every such line is reviewed.

include(${CMAKE_CURRENT_LIST_DIR}/checkutil.cmake)

slb_listed_files(listed)
set(errors 0)

function(slb_finding file line what)
    message(SEND_ERROR "check_forbidden: ${file}:${line}: ${what}")
    math(EXPR e "${errors} + 1")
    set(errors ${e} PARENT_SCOPE)
endfunction()

set(qprocess_allow rootsession.cpp xhostguard.cpp signaturechecker.cpp iconprovider.cpp toolprobe.cpp logtail.cpp sudoerssetup.cpp)
set(approve_allow launcher.cpp launchboxinstance.cpp truststore.cpp)

foreach(f IN LISTS listed)
    set(path "${SLB_SOURCE_DIR}/${f}")
    if(NOT EXISTS "${path}")
        continue()
    endif()
    set(core FALSE)
    set(src FALSE)
    set(pkg FALSE)
    if(f MATCHES "^src/(core|shortcuts)/.*\\.(cpp|h)$")
        set(core TRUE)
    endif()
    if(f MATCHES "^src/.*\\.(cpp|h)$")
        set(src TRUE)
    endif()
    if(f MATCHES "^package/.*\\.(qml|js)$")
        set(pkg TRUE)
    endif()
    if(NOT core AND NOT src AND NOT pkg)
        continue()
    endif()
    get_filename_component(base "${f}" NAME)
    slb_read_lines(lines "${path}")
    set(n 0)
    set(stack) # preprocessor blocks: 1 = SLB_TESTING branch, 0 = other
    set(pending_run FALSE)
    foreach(line IN LISTS lines)
        math(EXPR n "${n} + 1")
        slb_code_part(code "${line}")

        # --- preprocessor tracking for SLB_TEST_ ---
        if(src)
            if(code MATCHES "^[ \t]*#[ \t]*if(def)?[ \t]+(defined[ \t]*\\(?[ \t]*)?SLB_(HELPER_)?TESTING")
                list(APPEND stack 1)
            elseif(code MATCHES "^[ \t]*#[ \t]*if")
                list(APPEND stack 0)
            elseif(code MATCHES "^[ \t]*#[ \t]*(else|elif)")
                list(LENGTH stack depth)
                if(depth GREATER 0)
                    list(POP_BACK stack)
                    list(APPEND stack 0)
                endif()
            elseif(code MATCHES "^[ \t]*#[ \t]*endif")
                list(LENGTH stack depth)
                if(depth GREATER 0)
                    list(POP_BACK stack)
                endif()
            endif()
        endif()

        if(line MATCHES "slb-allow")
            continue()
        endif()

        if(src AND code MATCHES "SLB_TEST_")
            list(FIND stack 1 inside)
            if(inside EQUAL -1)
                slb_finding("${f}" ${n} "SLB_TEST_ outside an SLB_TESTING block (SEC-22)")
            endif()
        endif()

        if(core)
            foreach(word waitForFinished waitForStarted waitForReadyRead waitForBytesWritten "QProcess::execute" startDetached "QDBus::Block"
                         QNetworkAccessManager "QThreadPool::globalInstance")
                string(FIND "${code}" "${word}" pos)
                if(NOT pos EQUAL -1)
                    slb_finding("${f}" ${n} "${word}")
                endif()
            endforeach()
            if(code MATCHES "(\\.|->)call[ \t]*\\(")
                slb_finding("${f}" ${n} "synchronous D-Bus call (use asyncCall)")
            endif()
            if(code MATCHES "\"-c\"" AND code MATCHES "sh\"" AND NOT base STREQUAL "programresolver.cpp")
                slb_finding("${f}" ${n} "\"sh -c\" outside programresolver.cpp (SEC-1)")
            endif()
            if(code MATCHES "QProcess([^A-Za-z]|$)" AND base MATCHES "\\.cpp$")
                list(FIND qprocess_allow "${base}" allowed)
                if(allowed EQUAL -1)
                    slb_finding("${f}" ${n} "QProcess outside the allowed files (SEC-2)")
                endif()
            endif()
            if(code MATCHES "approveRoot(Pinned)?[ \t]*\\(" AND base MATCHES "\\.cpp$")
                list(FIND approve_allow "${base}" allowed)
                if(allowed EQUAL -1)
                    slb_finding("${f}" ${n} "approveRoot outside launcher.cpp / launchboxinstance.cpp / truststore.cpp")
                endif()
            endif()
            # QtConcurrent::run(<pool>, …): the first argument may sit on the next line.
            set(check_run "")
            if(pending_run)
                set(check_run "${code}")
                set(pending_run FALSE)
            endif()
            string(FIND "${code}" "QtConcurrent::run(" run_pos)
            if(NOT run_pos EQUAL -1)
                math(EXPR after "${run_pos} + 18")
                string(SUBSTRING "${code}" ${after} -1 rest)
                string(STRIP "${rest}" rest)
                if(rest STREQUAL "")
                    set(pending_run TRUE)
                else()
                    set(check_run "${rest}")
                endif()
            endif()
            if(NOT check_run STREQUAL "")
                string(STRIP "${check_run}" check_run)
                if(NOT check_run MATCHES "^(SLB::)?(workerPool|scanPool)[ \t]*\\([ \t]*\\)")
                    slb_finding("${f}" ${n} "QtConcurrent::run without SLB::workerPool()/SLB::scanPool()")
                endif()
            endif()
        endif()

        if(pkg)
            foreach(word "PlasmaCore.Theme" "org.kde.plasma.private" "org.kde.kquickcontrolsaddons" "org.kde.taskmanager")
                string(FIND "${code}" "${word}" pos)
                if(NOT pos EQUAL -1)
                    slb_finding("${f}" ${n} "${word} must not be used in the package")
                endif()
            endforeach()
            if(code MATCHES "(^|[^A-Za-z0-9_.])i18n(c|p|cp)?[ \t]*\\(")
                slb_finding("${f}" ${n} "i18n/i18nc/i18np/i18ncp: use i18nd* with K.domain")
            endif()
            # Q-14: strings out (escaped quotes first), then the allowed places, then any reserved word left.
            set(reserved "abstract|boolean|byte|char|double|final|float|goto|implements|int|interface|long|native|package|private|protected|public|short|synchronized|throws|transient|volatile")
            string(REPLACE "<BS>\"" "" names "${code}")
            string(REPLACE "<BS>'" "" names "${names}")
            string(REGEX REPLACE "\"[^\"]*\"|'[^']*'|`[^`]*`" "\"\"" names "${names}")
            set(anywhere "${names}") # "public" fails even as a member or an object-literal key
            string(REGEX REPLACE "property[ \t]+(int|double)([^A-Za-z0-9_$]|$)" "property T\\2" names "${names}")
            string(REGEX REPLACE "<[ \t]*(int|double)[ \t]*>" "<T>" names "${names}")
            string(REGEX REPLACE "\\.[ \t]*[A-Za-z_$][A-Za-z0-9_$]*" ".m" names "${names}")
            string(REGEX REPLACE "\\?[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*:" "? \\1 ~" names "${names}")
            string(REGEX REPLACE "(^|[^A-Za-z0-9_$])case[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*:" "\\1case \\2 ~" names "${names}")
            set(q14 "") # each MATCHES that runs resets CMAKE_MATCH_<n>: the capturing one comes last
            if(anywhere MATCHES "(^|[^A-Za-z0-9_$])(public)([^A-Za-z0-9_$]|$)")
                set(q14 "${CMAKE_MATCH_2}")
            elseif(names MATCHES "(^|[^A-Za-z0-9_$])(property[ \t]+[A-Za-z_$][A-Za-z0-9_$.<>]*|signal)[ \t]+(${reserved})([^A-Za-z0-9_$]|$)")
                set(q14 "${CMAKE_MATCH_3}")
            elseif(f MATCHES "\\.qml$" AND NOT names MATCHES ",[ \t]*$" AND names MATCHES "^[ \t]*(${reserved})[ \t]*:")
                set(q14 "${CMAKE_MATCH_1}")
            elseif(f MATCHES "\\.qml$" AND names MATCHES "((^|[^A-Za-z0-9_$.])[A-Z][A-Za-z0-9_$]*(\\.m)*[ \t]*\\{|<SC>)[ \t]*(${reserved})[ \t]*:")
                set(q14 "${CMAKE_MATCH_4}")
            else()
                string(REGEX REPLACE "[A-Za-z_$][A-Za-z0-9_$]*[ \t]*:" "k:" names "${names}")
                string(REGEX REPLACE ":[ \t]*(int|double)([^A-Za-z0-9_$]|$)" ":t\\2" names "${names}")
                if(" ${names} " MATCHES "[^A-Za-z0-9_$](${reserved})[^A-Za-z0-9_$]")
                    set(q14 "${CMAKE_MATCH_1}")
                endif()
            endif()
            if(NOT q14 STREQUAL "")
                slb_finding("${f}" ${n} "\"${q14}\" as a name: reserved in the QML parser of Qt <= 6.10")
            endif()
            if(code MATCHES "Kirigami\\.Theme\\.fixedWidthFont" AND NOT code MATCHES "Kirigami\\.Theme\\.fixedWidthFont[ \t]*\\?\\?[ \t]*Qt\\.font\\(")
                slb_finding("${f}" ${n} "Kirigami.Theme.fixedWidthFont without the \"?? Qt.font(…)\" fallback (Kirigami 6.13 lacks it)")
            endif()
        endif()
    endforeach()
endforeach()
if(errors GREATER 0)
    message(FATAL_ERROR "check_forbidden: ${errors} finding(s)")
endif()
message(STATUS "check_forbidden: no forbidden call found")
