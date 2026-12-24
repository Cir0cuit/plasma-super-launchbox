# SPDX-License-Identifier: GPL-2.0-or-later
#
# The C++ half: two QML modules, three static libraries and four helper programs.
#
#   slb_common        INTERFACE  src/common (header-only, namespace SLB) + the common definitions
#   slb_safety        STATIC     src/safety: plain C++20, NO Qt (used by the root helper and core)
#   slb_sudoers       STATIC     src/sudoers: plain C++20, NO Qt: the passwordless sudo rules
#                                (used by slb-sudoers and, for the rule texts and `sudo -l`, by core)
#   slb_formats       STATIC     src/formats: hostile-input parsers (QtCore + zlib/lzma/zstd)
#   slb_helper_core   OBJECT     src/helper session/runner/adopt (+ slb_helper_core_test for the test helper)
#   slb-root-helper   program    the root helper (no Qt: checked by check_noqt and ldd); also
#                                installed as slb-root-helper-nopasswd, the passwordless copy
#   slb-root-helper-test program the same, built for non-root tests, never installed
#   slb-probe         program    format parsing outside plasmashell (QtGui, slb_formats)
#   slb-sudoers       program    sets up / removes the sudoers rules, started through pkexec (no Qt)
#   slb-sudoers-find  program    the same, built to take find-outside-rules only (the password-free action)
#   slb-sudoers-test  program    the same, built for non-root tests, never installed (and -find-test)
#   slb_core          QML module io.github.cir0cuit.superlaunchbox.core
#   slb_shortcuts     QML module io.github.cir0cuit.superlaunchbox.shortcuts (only with KGlobalAccel)
# SLB_BUILD_MODULES: slb_formats, slb-probe, slb_core, slb_shortcuts. SLB_BUILD_HELPERS: the root
# helper, the sudoers tools and slb-run. slb_safety and slb_sudoers belong to both.
#   slb_core_test, slb_shortcuts_test   the same sources as static libraries with SLB_TESTING, for QtTest
#
# Every source is named once, in the lists below (no globbing; check_sources compares them with
# the tree).

# ---------------------------------------------------------------------------
# Source lists (the single place where a source file is named)
# ---------------------------------------------------------------------------
set(SLB_COMMON_HEADERS
    common/slbglobal.h
    common/itemtypes.h
    common/settingstypes.h
    common/toolinfo.h
    common/launchplan.h
    common/paths.h
    common/jsonutil.h
    common/testguard.h
)

set(SLB_SAFETY_HEADERS safety/protocol.h safety/pathcheck.h safety/envfilter.h safety/unituser.h safety/elfload.h safety/textcheck.h)
set(SLB_SAFETY_FILES protocol.cpp pathcheck.cpp envfilter.cpp unituser.cpp elfload.cpp textcheck.cpp)

set(SLB_FORMATS_HEADERS formats/elf.h formats/pe.h formats/squashfs.h formats/appimage.h formats/shebang.h formats/zipmanifest.h)
set(SLB_FORMATS_FILES elf.cpp pe.cpp squashfs.cpp appimage.cpp shebang.cpp zipmanifest.cpp)
set(SLB_PROBE_FILES main.cpp)

set(SLB_HELPER_HEADERS helper/session.h helper/runner.h helper/adopt.h helper/approve.h)
set(SLB_HELPER_FILES session.cpp runner.cpp adopt.cpp approve.cpp)
set(SLB_HELPER_MAIN_FILES main.cpp)

set(SLB_SUDOERS_HEADERS sudoers/sudoers.h sudoers/approvals.h)
set(SLB_SUDOERS_FILES sudoers.cpp approvals.cpp)
set(SLB_SUDOERS_MAIN_FILES main.cpp)

set(SLB_CORE_HEADERS
    core/moduleinfo.h
    core/systemdclient.h
    core/settingsresolver.h
    core/runoptions.h
    core/toolprobe.h
    core/itemstore.h
    core/sidecar.h
    core/truststore.h
    core/configmigration.h
    core/fileclassifier.h
    core/desktopentry.h
    core/folderscanner.h
    core/fileops.h
    core/programresolver.h
    core/envbuilder.h
    core/terminals.h
    core/unitnames.h
    core/commandbuilder.h
    core/chainscript.h
    core/loginunit.h
    core/dbussystemdclient.h
    core/runtracker.h
    core/logstore.h
    core/logtail.h
    core/rootsession.h
    core/xhostguard.h
    core/safetychecker.h
    core/signaturechecker.h
    core/itemmodel.h
    core/itemfiltermodel.h
    core/history.h
    core/iconprovider.h
    core/instanceregistry.h
    core/notifier.h
    core/krunnerservice.h
    core/loginmanager.h
    core/launchboxinstance.h
    core/launcher.h
    core/batchrunner.h
    core/sudoerssetup.h
)
set(SLB_CORE_FILES
    slbglobal.cpp moduleinfo.cpp
    signaturechecker.cpp
    fileclassifier.cpp desktopentry.cpp folderscanner.cpp fileops.cpp
    settingsresolver.cpp runoptions.cpp toolprobe.cpp itemstore.cpp sidecar.cpp truststore.cpp configmigration.cpp
    programresolver.cpp envbuilder.cpp terminals.cpp unitnames.cpp commandbuilder.cpp chainscript.cpp loginunit.cpp
    dbussystemdclient.cpp runtracker.cpp logstore.cpp logtail.cpp
    rootsession.cpp xhostguard.cpp safetychecker.cpp
    itemmodel.cpp itemfiltermodel.cpp history.cpp iconprovider.cpp
    instanceregistry.cpp notifier.cpp krunnerservice.cpp loginmanager.cpp
    launchboxinstance.cpp launcher.cpp batchrunner.cpp
    sudoerssetup.cpp
)

set(SLB_SHORTCUTS_HEADERS shortcuts/shortcutmanager.h)
set(SLB_SHORTCUTS_FILES shortcutmanager.cpp)

set(SLB_RUN_SCRIPT ${CMAKE_CURRENT_SOURCE_DIR}/scripts/slb-run)
set(SLB_REBUILD_SCRIPT ${CMAKE_CURRENT_SOURCE_DIR}/scripts/slb-rebuild) # started from the source folder, not installed by CMake

# Every repository file of src/ for check_sources.
foreach(h ${SLB_COMMON_HEADERS} ${SLB_SAFETY_HEADERS} ${SLB_FORMATS_HEADERS} ${SLB_HELPER_HEADERS} ${SLB_SUDOERS_HEADERS} ${SLB_CORE_HEADERS} ${SLB_SHORTCUTS_HEADERS})
    slb_list_files(${CMAKE_CURRENT_SOURCE_DIR}/${h})
endforeach()
foreach(pair "safety;${SLB_SAFETY_FILES}" "formats;${SLB_FORMATS_FILES}" "probe;${SLB_PROBE_FILES}" "helper;${SLB_HELPER_FILES};${SLB_HELPER_MAIN_FILES}" "sudoers;${SLB_SUDOERS_FILES};${SLB_SUDOERS_MAIN_FILES}"
             "core;${SLB_CORE_FILES}" "shortcuts;${SLB_SHORTCUTS_FILES}")
    list(POP_FRONT pair dir)
    foreach(f ${pair})
        slb_list_files(${CMAKE_CURRENT_SOURCE_DIR}/${dir}/${f})
    endforeach()
endforeach()
slb_list_files(${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt ${SLB_RUN_SCRIPT} ${SLB_REBUILD_SCRIPT})

list(TRANSFORM SLB_COMMON_HEADERS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
list(TRANSFORM SLB_SAFETY_HEADERS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
list(TRANSFORM SLB_FORMATS_HEADERS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
list(TRANSFORM SLB_HELPER_HEADERS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
list(TRANSFORM SLB_SUDOERS_HEADERS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
list(TRANSFORM SLB_CORE_HEADERS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
list(TRANSFORM SLB_SHORTCUTS_HEADERS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")

# ---------------------------------------------------------------------------
# Optional module
# ---------------------------------------------------------------------------
set(SLB_BUILT_MODULES "core")
if(KF6GlobalAccel_FOUND)
    set(SLB_BUILD_SHORTCUTS ON)
    list(APPEND SLB_BUILT_MODULES "shortcuts")
else()
    set(SLB_BUILD_SHORTCUTS OFF)
endif()
if(SLB_BUILD_MODULES AND NOT SLB_BUILD_SHORTCUTS)
    message(WARNING "KGlobalAccel development files not found - per-item global shortcuts are disabled. "
                    "Install kf6-kglobalaccel-devel / libkf6globalaccel-dev / kglobalaccel.")
endif()
string(REPLACE ";" "," SLB_BUILT_MODULES_CSV "${SLB_BUILT_MODULES}")
set(SLB_BUILD_SHORTCUTS ${SLB_BUILD_SHORTCUTS} PARENT_SCOPE)

# ---------------------------------------------------------------------------
# slb_common: definitions every Qt target needs (slbglobal.h)
# ---------------------------------------------------------------------------
add_library(slb_common INTERFACE)
target_include_directories(slb_common INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/common)
target_compile_definitions(slb_common INTERFACE
    SLB_API_VERSION=${SLB_API_VERSION}
    SLB_VERSION_STRING="${PROJECT_VERSION}"
    SLB_HELPER_PATH="${SLB_HELPER_PATH}"
    SLB_HELPER_NOPASSWD_PATH="${SLB_HELPER_NOPASSWD_PATH}"
    SLB_RUN_PATH="${SLB_RUN_PATH}"
    SLB_PROBE_PATH="${SLB_PROBE_PATH}"
    SLB_POLICY_FILE="${SLB_POLICY_FILE}"
    SLB_ADOPT_DIR="${SLB_ADOPT_DIR}"
    SLB_SUDOERS_TOOL_PATH="${SLB_SUDOERS_TOOL_PATH}"
    SLB_SUDOERS_FIND_PATH="${SLB_SUDOERS_FIND_PATH}"
    SLB_SUDOERS_POLICY_FILE="${SLB_SUDOERS_POLICY_FILE}"
    SLB_BUILT_MODULES="${SLB_BUILT_MODULES_CSV}"
)
if(SLB_BUILD_MODULES)
    target_link_libraries(slb_common INTERFACE Qt6::Core)
endif()

# Hardening for the code that runs as root or parses hostile input. _FORTIFY_SOURCE needs an
# optimising build (glibc warns otherwise), so it is only added for the optimising configurations.
set(SLB_HARDENING_FLAGS -fstack-protector-strong $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-U_FORTIFY_SOURCE>
                        $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-D_FORTIFY_SOURCE=3>)

# ---------------------------------------------------------------------------
# slb_safety: plain C++20, no Qt
# ---------------------------------------------------------------------------
list(TRANSFORM SLB_SAFETY_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/safety/" OUTPUT_VARIABLE SLB_SAFETY_SOURCES)
add_library(slb_safety STATIC ${SLB_SAFETY_SOURCES} ${SLB_SAFETY_HEADERS})
set_target_properties(slb_safety PROPERTIES POSITION_INDEPENDENT_CODE ON CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON AUTOMOC OFF)
target_include_directories(slb_safety PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/safety)
target_compile_options(slb_safety PRIVATE -Wall -Wextra -Wconversion ${SLB_HARDENING_FLAGS})

# ---------------------------------------------------------------------------
# slb_formats: QtCore + zlib + liblzma + libzstd
# ---------------------------------------------------------------------------
if(SLB_BUILD_MODULES)
list(TRANSFORM SLB_FORMATS_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/formats/" OUTPUT_VARIABLE SLB_FORMATS_SOURCES)
add_library(slb_formats STATIC ${SLB_FORMATS_SOURCES} ${SLB_FORMATS_HEADERS})
set_target_properties(slb_formats PROPERTIES POSITION_INDEPENDENT_CODE ON CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(slb_formats PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/formats)
target_compile_options(slb_formats PRIVATE -Wall -Wextra ${SLB_HARDENING_FLAGS})
target_link_libraries(slb_formats PUBLIC slb_common Qt6::Core ZLIB::ZLIB PkgConfig::LZMA PkgConfig::ZSTD)
endif()

# ---------------------------------------------------------------------------
# Root helper: plain C++20 + slb_safety, PIE, full RELRO
# ---------------------------------------------------------------------------
list(TRANSFORM SLB_HELPER_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/helper/" OUTPUT_VARIABLE SLB_HELPER_CORE_SOURCES)
list(TRANSFORM SLB_HELPER_MAIN_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/helper/" OUTPUT_VARIABLE SLB_HELPER_MAIN_SOURCES)

function(slb_add_helper_core target)
    add_library(${target} OBJECT ${SLB_HELPER_CORE_SOURCES} ${SLB_HELPER_HEADERS})
    set_target_properties(${target} PROPERTIES POSITION_INDEPENDENT_CODE ON AUTOMOC OFF)
    target_include_directories(${target} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/helper)
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/common)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wconversion ${SLB_HARDENING_FLAGS})
    target_compile_definitions(${target} PRIVATE SLB_VERSION_STRING="${PROJECT_VERSION}" SLB_ADOPT_DIR="${SLB_ADOPT_DIR}"
                                                 SLB_HELPER_PATH="${SLB_HELPER_PATH}" SLB_HELPER_NOPASSWD_PATH="${SLB_HELPER_NOPASSWD_PATH}" ${ARGN})
    target_link_libraries(${target} PUBLIC slb_safety slb_sudoers)
endfunction()

function(slb_add_helper target core)
    add_executable(${target} ${SLB_HELPER_MAIN_SOURCES} $<TARGET_OBJECTS:${core}>)
    set_target_properties(${target} PROPERTIES POSITION_INDEPENDENT_CODE ON AUTOMOC OFF)
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/helper ${CMAKE_CURRENT_SOURCE_DIR}/common)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wconversion -fPIE ${SLB_HARDENING_FLAGS})
    target_compile_definitions(${target} PRIVATE SLB_VERSION_STRING="${PROJECT_VERSION}" SLB_ADOPT_DIR="${SLB_ADOPT_DIR}"
                                                 SLB_HELPER_PATH="${SLB_HELPER_PATH}" SLB_HELPER_NOPASSWD_PATH="${SLB_HELPER_NOPASSWD_PATH}" ${ARGN})
    target_link_options(${target} PRIVATE -pie -Wl,-z,relro,-z,now)
    target_link_libraries(${target} PRIVATE slb_safety slb_sudoers)
endfunction()

if(SLB_BUILD_HELPERS)
slb_add_helper_core(slb_helper_core)
slb_add_helper(slb-root-helper slb_helper_core)
install(TARGETS slb-root-helper
        RUNTIME DESTINATION ${SLB_LIBEXEC_DIR}
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
# The passwordless copy: the same program as a file of its own, so the sudoers rule that names it
# (sudo also compares inodes) never covers slb-root-helper itself. Started as this file, the helper
# knows that no password was asked and allows only what the user's mode allows.
install(PROGRAMS $<TARGET_FILE:slb-root-helper>
        DESTINATION ${SLB_LIBEXEC_DIR}
        RENAME slb-root-helper-nopasswd
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)

if(SLB_HELPER_TESTING)
    slb_add_helper_core(slb_helper_core_test SLB_HELPER_TESTING=1 SLB_TESTING=1)
    slb_add_helper(slb-root-helper-test slb_helper_core_test SLB_HELPER_TESTING=1 SLB_TESTING=1)
    # never installed
endif()
endif() # SLB_BUILD_HELPERS

# ---------------------------------------------------------------------------
# Passwordless sudo set-up: slb_sudoers (plain C++20, no Qt) and slb-sudoers, started through
# pkexec with the actions of the sudoers policy. PIE, full RELRO, like the root helper.
# ---------------------------------------------------------------------------
list(TRANSFORM SLB_SUDOERS_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/sudoers/" OUTPUT_VARIABLE SLB_SUDOERS_SOURCES)
list(TRANSFORM SLB_SUDOERS_MAIN_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/sudoers/" OUTPUT_VARIABLE SLB_SUDOERS_MAIN_SOURCES)
# The polkit stop rule as a header (stoprule.h): slb-sudoers install-stop-rule writes exactly the
# file install.sh --polkit-stop-rule copies (the configured .in, which has no @-variables), to the
# same path (SLB_POLKIT_RULES_DIR), so either finds the other's rule by its second line, the marker.
set(SLB_STOP_RULE_SOURCE "${PROJECT_SOURCE_DIR}/data/polkit/50-io.github.cir0cuit.superlaunchbox-stop.rules.in")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${SLB_STOP_RULE_SOURCE}")
file(READ "${SLB_STOP_RULE_SOURCE}" SLB_STOP_RULE_TEXT)
string(CONFIGURE "${SLB_STOP_RULE_TEXT}" SLB_STOP_RULE_TEXT @ONLY)
string(FIND "${SLB_STOP_RULE_TEXT}" ")SLBSTOPRULE" slb_stop_rule_delimiter)
if(NOT slb_stop_rule_delimiter EQUAL -1)
    message(FATAL_ERROR "the stop rule contains the raw-string delimiter of stoprule.h")
endif()
if(NOT SLB_STOP_RULE_TEXT MATCHES "^[^\n]*\n([^\n\"\\\\]+)\n")
    message(FATAL_ERROR "the stop rule's second line (its marker) is missing or holds a quote or backslash")
endif()
set(SLB_STOP_RULE_MARKER "${CMAKE_MATCH_1}")
string(REGEX REPLACE "/+$" "" SLB_POLKIT_RULES_DIR_PLAIN "${SLB_POLKIT_RULES_DIR}")
slb_list_files(${CMAKE_CURRENT_SOURCE_DIR}/sudoers/stoprule.h.in)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/sudoers/stoprule.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/stoprule.h @ONLY)

add_library(slb_sudoers STATIC ${SLB_SUDOERS_SOURCES} ${SLB_SUDOERS_HEADERS})
set_target_properties(slb_sudoers PROPERTIES POSITION_INDEPENDENT_CODE ON CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON AUTOMOC OFF)
target_include_directories(slb_sudoers PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/sudoers ${CMAKE_CURRENT_BINARY_DIR}/generated)
target_link_libraries(slb_sudoers PUBLIC slb_safety) # protectedHelper: the root helper's own path check
target_compile_options(slb_sudoers PRIVATE -Wall -Wextra -Wconversion ${SLB_HARDENING_FLAGS})

function(slb_add_sudoers_tool target)
    add_executable(${target} ${SLB_SUDOERS_MAIN_SOURCES})
    set_target_properties(${target} PROPERTIES POSITION_INDEPENDENT_CODE ON AUTOMOC OFF)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wconversion -fPIE ${SLB_HARDENING_FLAGS})
    target_compile_definitions(${target} PRIVATE SLB_VERSION_STRING="${PROJECT_VERSION}" SLB_HELPER_PATH="${SLB_HELPER_PATH}"
                                                 SLB_HELPER_NOPASSWD_PATH="${SLB_HELPER_NOPASSWD_PATH}" ${ARGN})
    target_link_options(${target} PRIVATE -pie -Wl,-z,relro,-z,now)
    target_link_libraries(${target} PRIVATE slb_sudoers)
endfunction()

if(SLB_BUILD_HELPERS)
slb_add_sudoers_tool(slb-sudoers)
# slb-sudoers-find: built to take find-outside-rules only, the program of the one password-free
# polkit action. A program of its own (not a copy or link of slb-sudoers): pkexec tells the actions
# apart by the program, so no request that writes can ever be matched to the password-free action.
slb_add_sudoers_tool(slb-sudoers-find SLB_SUDOERS_FIND_ONLY=1)
install(TARGETS slb-sudoers slb-sudoers-find
        RUNTIME DESTINATION ${SLB_LIBEXEC_DIR}
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
if(SLB_HELPER_TESTING)
    slb_add_sudoers_tool(slb-sudoers-test SLB_HELPER_TESTING=1)
    slb_add_sudoers_tool(slb-sudoers-find-test SLB_HELPER_TESTING=1 SLB_SUDOERS_FIND_ONLY=1)
    # never installed
endif()
endif() # SLB_BUILD_HELPERS

# ---------------------------------------------------------------------------
# slb-probe
# ---------------------------------------------------------------------------
if(SLB_BUILD_MODULES)
list(TRANSFORM SLB_PROBE_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/probe/" OUTPUT_VARIABLE SLB_PROBE_SOURCES)
add_executable(slb-probe ${SLB_PROBE_SOURCES} ${CMAKE_CURRENT_SOURCE_DIR}/core/slbglobal.cpp ${SLB_COMMON_HEADERS})
target_compile_options(slb-probe PRIVATE -Wall -Wextra ${SLB_HARDENING_FLAGS})
target_link_libraries(slb-probe PRIVATE slb_common Qt6::Gui slb_formats)
target_link_options(slb-probe PRIVATE "LINKER:-z,now")
get_filename_component(slb_probe_dir "${SLB_PROBE_PATH}" DIRECTORY)
install(TARGETS slb-probe
        RUNTIME DESTINATION ${slb_probe_dir}
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endif()

# ---------------------------------------------------------------------------
# slb-run
# ---------------------------------------------------------------------------
if(SLB_BUILD_HELPERS)
    install(PROGRAMS ${SLB_RUN_SCRIPT} DESTINATION ${SLB_LIBEXEC_DIR})
endif()

# ---------------------------------------------------------------------------
# QML modules
# ---------------------------------------------------------------------------
# slb_add_qml_module(<suffix> SOURCES <files...> LIBS <targets...> [DEFINES <defs...>])
#   Builds URI ${SLB_QML_URI_BASE}.<suffix> as plugin target slb_<suffix> into build/qml/<uri path>,
#   so that QML_IMPORT_PATH=build/qml works without installing anything, and installs it into Qt's
#   qml directory. With BUILD_TESTING it also builds slb_<suffix>_test, a static library of the same
#   sources (no QML registration) compiled with SLB_TESTING, for the C++ tests.
function(slb_add_qml_module suffix)
    cmake_parse_arguments(ARG "" "" "SOURCES;LIBS;DEFINES;INCLUDES" ${ARGN})
    set(uri "${SLB_QML_URI_BASE}.${suffix}")
    string(REPLACE "." "/" uri_path "${uri}")
    set(out_dir "${CMAKE_BINARY_DIR}/qml/${uri_path}")
    set(target slb_${suffix})

    qt_add_qml_module(${target}
        URI ${uri}
        VERSION 1.0
        PLUGIN_TARGET ${target}
        OUTPUT_DIRECTORY ${out_dir}
        NO_PLUGIN_OPTIONAL
        SOURCES ${ARG_SOURCES} ${SLB_COMMON_HEADERS}
    )
    # Hidden visibility keeps the header-only helpers of src/common private to each plugin, so two
    # modules loaded into the same plasmashell never interpose each other's copies.
    set_target_properties(${target} PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/${suffix} ${CMAKE_CURRENT_SOURCE_DIR}/common ${ARG_INCLUDES})
    target_compile_definitions(${target} PRIVATE TRANSLATION_DOMAIN="${SLB_TRANSLATION_DOMAIN}" ${ARG_DEFINES})
    target_compile_options(${target} PRIVATE -Wall -Wextra)
    target_link_libraries(${target} PRIVATE slb_common Qt6::Core Qt6::Qml ${ARG_LIBS})
    # now: a function a library no longer has makes the import fail, which the package handles. With
    # lazy binding the import succeeds and the first call ends plasmashell. defs: such a function is a
    # link error here instead of a module that cannot be loaded.
    target_link_options(${target} PRIVATE "LINKER:-z,now" "LINKER:-z,defs")

    # Fixed modes, not the build tree's: a builder's umask 0002 must not leave the plugin
    # group-writable in Qt's qml directory (0755 directories and libraries, 0644 the rest).
    install(DIRECTORY ${out_dir}/
        DESTINATION ${SLB_QMLDIR}/${uri_path}
        DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
        FILE_PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ
        PATTERN "*.qrc" EXCLUDE
        PATTERN "*.so" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
    )

    if(BUILD_TESTING)
        add_library(${target}_test STATIC ${ARG_SOURCES} ${SLB_COMMON_HEADERS})
        set_target_properties(${target}_test PROPERTIES POSITION_INDEPENDENT_CODE ON)
        target_include_directories(${target}_test PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/${suffix} ${CMAKE_CURRENT_SOURCE_DIR}/common ${ARG_INCLUDES})
        target_compile_definitions(${target}_test PUBLIC SLB_TESTING=1 TRANSLATION_DOMAIN="${SLB_TRANSLATION_DOMAIN}" ${ARG_DEFINES})
        target_compile_options(${target}_test PRIVATE -Wall -Wextra)
        target_link_libraries(${target}_test PUBLIC slb_common Qt6::Core Qt6::Qml ${ARG_LIBS})
    endif()

    message(STATUS "Building QML module ${uri}")
endfunction()

if(SLB_BUILD_MODULES)
# .core
list(TRANSFORM SLB_CORE_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/core/" OUTPUT_VARIABLE SLB_CORE_SOURCES)

slb_add_qml_module(core
    SOURCES ${SLB_CORE_SOURCES} ${SLB_CORE_HEADERS}
    INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/safety ${CMAKE_CURRENT_SOURCE_DIR}/formats ${CMAKE_CURRENT_SOURCE_DIR}/sudoers
    LIBS
        Qt6::Gui Qt6::Quick Qt6::DBus Qt6::Network Qt6::Concurrent
        KF6::CoreAddons KF6::ConfigCore KF6::I18n KF6::Service KF6::KIOCore KF6::KIOGui KF6::Notifications
        slb_formats slb_safety slb_sudoers
)

# .shortcuts (optional; does not link .core)
if(SLB_BUILD_SHORTCUTS)
    list(TRANSFORM SLB_SHORTCUTS_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/shortcuts/" OUTPUT_VARIABLE SLB_SHORTCUTS_SOURCES)
    list(PREPEND SLB_SHORTCUTS_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/core/slbglobal.cpp)
    slb_add_qml_module(shortcuts
        SOURCES ${SLB_SHORTCUTS_SOURCES} ${SLB_SHORTCUTS_HEADERS}
        LIBS Qt6::Gui Qt6::DBus KF6::GlobalAccel KF6::I18n
    )
endif()

message(STATUS "Super Launchbox modules: ${SLB_BUILT_MODULES}")
endif() # SLB_BUILD_MODULES
