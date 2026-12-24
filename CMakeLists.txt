# SPDX-License-Identifier: GPL-2.0-or-later
#
# Super Launchbox - a KDE Plasma 6 widget that lists the programs and scripts of chosen folders
# and launches them with configurable run modes, globally and per item.
#
# Three parts:
#   * package/   the KPackage (QML UI, configuration schema), installed per user with
#                kpackagetool6 by install.sh;
#   * the modules (SLB_BUILD_MODULES): the QML modules io.github.cir0cuit.superlaunchbox.core and
#                (optional, needs KGlobalAccel) .shortcuts, and slb-probe (parses untrusted file
#                formats outside plasmashell). They link Qt and KDE Frameworks and have to be
#                compiled again when those change: src/scripts/slb-rebuild builds them into the
#                user's data folder and repeats that by itself after a system upgrade;
#   * the helpers (SLB_BUILD_HELPERS), installed system-wide in <libexecdir>/superlaunchbox:
#                slb-run (terminal wrapper), slb-root-helper (runs items as root after an elevator
#                such as pkexec authenticated the user) and slb-sudoers (sets up or removes the
#                passwordless sudo rules from the Security settings, through pkexec), with the
#                polkit, KRunner, notification and icon files. They link neither Qt nor KDE.
# Without options both are built and installed system-wide, the modules on Qt's own QML import path
# (a distribution package).
#
# Paths that other programs must find (polkit action, KRunner plugin, notification config, app
# icon) always go to /usr/share (SLB_SYSTEM_DATADIR). The helper paths are baked into the
# modules and the polkit policy as compile definitions, never guessed at run time.
#
# Every source, header, test, script and data file is listed explicitly (no globbing); a file
# that is not listed fails the check_sources test.

cmake_minimum_required(VERSION 3.20)

project(plasma-super-launchbox VERSION 1.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_AUTOMOC ON)

option(BUILD_TESTING "Build the unit tests" ON)
option(SLB_BUILD_MODULES "Build the QML modules and slb-probe (Qt, KDE Frameworks)" ON)
option(SLB_BUILD_HELPERS "Build the root helpers and install the system-wide data files (no Qt)" ON)
if(BUILD_TESTING AND NOT (SLB_BUILD_MODULES AND SLB_BUILD_HELPERS))
    message(FATAL_ERROR "The tests need both SLB_BUILD_MODULES and SLB_BUILD_HELPERS (or use -DBUILD_TESTING=OFF)")
endif()

# Plasma 6.3's own floors (Debian 13): Qt 6.7, KF 6.10.
set(SLB_QT_MIN_VERSION "6.7.0")
set(SLB_KF_MIN_VERSION "6.10.0")

if(SLB_BUILD_MODULES)
    find_package(Qt6 ${SLB_QT_MIN_VERSION} REQUIRED COMPONENTS Core Gui Qml Quick DBus Network Concurrent)

    # Modules use the :/qt/qml/ resource prefix (the Qt 6.5+ default).
    qt_policy(SET QTP0001 NEW)

    # Each framework on its own (no umbrella "KF6" package config is needed).
    foreach(slb_kf CoreAddons Config I18n Service KIO Notifications)
        find_package(KF6${slb_kf} ${SLB_KF_MIN_VERSION} REQUIRED)
    endforeach()
    find_package(KF6GlobalAccel ${SLB_KF_MIN_VERSION} QUIET) # optional → .shortcuts
    find_package(ZLIB REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LZMA REQUIRED IMPORTED_TARGET liblzma)
    pkg_check_modules(ZSTD REQUIRED IMPORTED_TARGET libzstd)
endif()

# The applet id and the QML module URIs. Keep them in sync with package/metadata.json and the
# imports in package/contents/ui/**.qml. Never renamed (stored in users' configurations).
set(SLB_APPLET_ID "io.github.cir0cuit.superlaunchbox")
set(SLB_QML_URI_BASE "io.github.cir0cuit.superlaunchbox")
set(SLB_TRANSLATION_DOMAIN "plasma_applet_${SLB_APPLET_ID}")

# Bumped with every release whose package uses something of the modules that the release before did
# not have (a new type, property or method too), and when something is removed or changes.
# BackendLoader.qml compares it with ModuleInfo.apiVersion before any other file of the package uses
# the modules, and shows a placeholder on a mismatch.
set(SLB_API_VERSION 1)

option(SLB_INSTALL_PACKAGE_SYSTEMWIDE "Also install the applet package with cmake --install (install.sh uses kpackagetool6 per user instead)" OFF)

include(GNUInstallDirs)

# Helper programs: <libexecdir>/superlaunchbox, /usr/local/libexec/superlaunchbox with
# install.sh's default prefix. The absolute paths are compiled into the modules and the policy.
set(SLB_LIBEXEC_DIR "${CMAKE_INSTALL_FULL_LIBEXECDIR}/superlaunchbox")
set(SLB_HELPER_PATH "${SLB_LIBEXEC_DIR}/slb-root-helper")
set(SLB_HELPER_NOPASSWD_PATH "${SLB_LIBEXEC_DIR}/slb-root-helper-nopasswd") # the copy sudo starts without a password
set(SLB_RUN_PATH "${SLB_LIBEXEC_DIR}/slb-run")
set(SLB_PROBE_PATH "${SLB_LIBEXEC_DIR}/slb-probe" CACHE FILEPATH "Where slb-probe is installed (slb-rebuild: next to the modules)")
set(SLB_ADOPT_DIR "${SLB_LIBEXEC_DIR}/adopted")
set(SLB_SUDOERS_TOOL_PATH "${SLB_LIBEXEC_DIR}/slb-sudoers")
set(SLB_SUDOERS_FIND_PATH "${SLB_LIBEXEC_DIR}/slb-sudoers-find") # the read-only look, its own program
set(SLB_SYSTEM_DATADIR "/usr/share" CACHE PATH "Data dir other programs search (polkit, KRunner, notifications, icon)")
set(SLB_POLKIT_ACTIONS_DIR "${SLB_SYSTEM_DATADIR}/polkit-1/actions" CACHE PATH "Directory of polkit action files")
set(SLB_POLICY_FILE "${SLB_POLKIT_ACTIONS_DIR}/io.github.cir0cuit.superlaunchbox.policy")
set(SLB_SUDOERS_POLICY_FILE "${SLB_POLKIT_ACTIONS_DIR}/io.github.cir0cuit.superlaunchbox.sudoers.policy")
set(SLB_POLKIT_RULES_DIR "/etc/polkit-1/rules.d" CACHE PATH "Directory of polkit rules (install.sh --polkit-stop-rule)")
option(SLB_HELPER_TESTING "Also build slb-root-helper-test (non-root test build, never installed)" ON)
option(SLB_INTEGRATION_TESTS "Register the opt-in systemd integration test" OFF)
option(SLB_FUZZ "Build the fuzz targets with libFuzzer (clang only)" OFF)

# slb_list_files(<path>...): records repository files (relative to the source dir) for
# check_sources (written to ${CMAKE_BINARY_DIR}/listed-files.txt at the end of configure).
function(slb_list_files)
    foreach(f ${ARGN})
        file(RELATIVE_PATH rel "${PROJECT_SOURCE_DIR}" "${f}")
        if(rel MATCHES "^\\.\\./" OR IS_ABSOLUTE "${rel}")
            set(rel "${f}")
        endif()
        set_property(GLOBAL APPEND PROPERTY SLB_LISTED_FILES "${rel}")
    endforeach()
endfunction()

# The modules have to end up on plasmashell's QML import path, which is Qt's own qml directory -
# ask Qt where that is rather than guessing lib vs lib64 (override with -DSLB_QMLDIR=...).
if(SLB_BUILD_MODULES AND NOT SLB_QMLDIR)
    get_target_property(SLB_QMAKE Qt6::qmake IMPORTED_LOCATION)
    execute_process(
        COMMAND ${SLB_QMAKE} -query QT_INSTALL_QML
        OUTPUT_VARIABLE SLB_QMLDIR
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE SLB_QMAKE_RESULT
    )
    if(NOT SLB_QMAKE_RESULT EQUAL 0 OR SLB_QMLDIR STREQUAL "")
        set(SLB_QMLDIR "${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR}/qt6/qml")
    endif()
endif()

if(BUILD_TESTING)
    find_package(Qt6 ${SLB_QT_MIN_VERSION} REQUIRED COMPONENTS Test QuickTest)
endif()

slb_list_files(
    ${PROJECT_SOURCE_DIR}/CMakeLists.txt
    ${PROJECT_SOURCE_DIR}/.gitignore
    ${PROJECT_SOURCE_DIR}/.github/workflows/build.yml
    ${PROJECT_SOURCE_DIR}/LICENSE
    ${PROJECT_SOURCE_DIR}/install.sh
    ${PROJECT_SOURCE_DIR}/uninstall.sh
    ${PROJECT_SOURCE_DIR}/po/Messages.sh
)

add_subdirectory(src)

if(BUILD_TESTING)
    enable_testing()
    add_subdirectory(test)
endif()

# ---------------------------------------------------------------------------
# Data files that other programs read: polkit actions (running as root; the passwordless sudo
# set-up), optional polkit stop rule, KRunner D-Bus plugin, notification configuration,
# application icon.
# ---------------------------------------------------------------------------
set(SLB_POLICY_IN "${PROJECT_SOURCE_DIR}/data/polkit/io.github.cir0cuit.superlaunchbox.policy.in")
set(SLB_SUDOERS_POLICY_IN "${PROJECT_SOURCE_DIR}/data/polkit/io.github.cir0cuit.superlaunchbox.sudoers.policy.in")
set(SLB_STOP_RULES_IN "${PROJECT_SOURCE_DIR}/data/polkit/50-io.github.cir0cuit.superlaunchbox-stop.rules.in")
set(SLB_KRUNNER_DESKTOP "${PROJECT_SOURCE_DIR}/data/krunner/io.github.cir0cuit.superlaunchbox.desktop")
set(SLB_NOTIFYRC "${PROJECT_SOURCE_DIR}/data/notifications/io.github.cir0cuit.superlaunchbox.notifyrc")
set(SLB_APP_ICON "${PROJECT_SOURCE_DIR}/data/icons/io.github.cir0cuit.superlaunchbox.svg")
slb_list_files(${SLB_POLICY_IN} ${SLB_SUDOERS_POLICY_IN} ${SLB_STOP_RULES_IN} ${SLB_KRUNNER_DESKTOP} ${SLB_NOTIFYRC} ${SLB_APP_ICON})

configure_file(${SLB_POLICY_IN} ${CMAKE_BINARY_DIR}/data/io.github.cir0cuit.superlaunchbox.policy @ONLY)
configure_file(${SLB_SUDOERS_POLICY_IN} ${CMAKE_BINARY_DIR}/data/io.github.cir0cuit.superlaunchbox.sudoers.policy @ONLY)
# The stop rule is only configured into the build tree; install.sh --polkit-stop-rule copies it.
configure_file(${SLB_STOP_RULES_IN} ${CMAKE_BINARY_DIR}/data/50-io.github.cir0cuit.superlaunchbox-stop.rules @ONLY)
if(SLB_BUILD_HELPERS)
    install(FILES ${CMAKE_BINARY_DIR}/data/io.github.cir0cuit.superlaunchbox.policy DESTINATION ${SLB_POLKIT_ACTIONS_DIR})
    install(FILES ${CMAKE_BINARY_DIR}/data/io.github.cir0cuit.superlaunchbox.sudoers.policy DESTINATION ${SLB_POLKIT_ACTIONS_DIR})
    install(FILES ${SLB_KRUNNER_DESKTOP} DESTINATION ${SLB_SYSTEM_DATADIR}/krunner/dbusplugins)
    install(FILES ${SLB_NOTIFYRC} DESTINATION ${SLB_SYSTEM_DATADIR}/knotifications6)
    install(FILES ${SLB_APP_ICON} DESTINATION ${SLB_SYSTEM_DATADIR}/icons/hicolor/scalable/apps)
endif()
# SLB_ADOPT_DIR is not installed: the helper creates it (root, 0755) on the first adopt.

# ---------------------------------------------------------------------------
# The applet package. Listed file by file (check_sources); installed system-wide only on request.
# ---------------------------------------------------------------------------
set(SLB_PACKAGE_FILES
    package/metadata.json
    package/contents/config/main.xml
    package/contents/config/config.qml
    package/contents/ui/main.qml
    package/contents/ui/BackendLoader.qml
    package/contents/ui/LaunchboxView.qml
    package/contents/ui/Services.qml
    package/contents/ui/LaunchFlow.qml
    package/contents/ui/ShortcutsBridge.qml
    package/contents/ui/layout.js
    package/contents/ui/kinds.js
    package/contents/ui/cfgjson.js
    package/contents/ui/views/ItemArea.qml
    package/contents/ui/views/ItemGridView.qml
    package/contents/ui/views/ItemListView.qml
    package/contents/ui/views/GridDelegate.qml
    package/contents/ui/views/TileDelegate.qml
    package/contents/ui/views/ListDelegate.qml
    package/contents/ui/views/DelegateBehaviour.qml
    package/contents/ui/views/ItemIcon.qml
    package/contents/ui/views/StatusBadge.qml
    package/contents/ui/bars/GroupTabs.qml
    package/contents/ui/bars/FilterBar.qml
    package/contents/ui/bars/BatchBar.qml
    package/contents/ui/menus/ItemMenu.qml
    package/contents/ui/menus/BatchMenu.qml
    package/contents/ui/menus/DropMenu.qml
    package/contents/ui/flyouts/FlyoutDialog.qml
    package/contents/ui/flyouts/LogFlyout.qml
    package/contents/ui/flyouts/HistoryFlyout.qml
    package/contents/ui/flyouts/RunningFlyout.qml
    package/contents/ui/flyouts/ArgsFlyout.qml
    package/contents/ui/flyouts/ApproveNoPasswdFlyout.qml
    package/contents/ui/flyouts/ConfirmFlyout.qml
    package/contents/ui/flyouts/SafetyFlyout.qml
    package/contents/ui/flyouts/InfoFlyout.qml
    package/contents/ui/flyouts/SingleInstanceFlyout.qml
    package/contents/ui/controls/KindChip.qml
    package/contents/ui/controls/OutcomeLabel.qml
    package/contents/ui/controls/PathField.qml
    package/contents/ui/controls/FormColumn.qml
    package/contents/ui/controls/HintMessage.qml
    package/contents/ui/controls/WrapCheckBox.qml
    package/contents/ui/controls/CommandPreview.qml
    package/contents/ui/windows/ItemEditorWindow.qml
    package/contents/ui/windows/ChainEditorWindow.qml
    package/contents/ui/forms/RunSettingsForm.qml
    package/contents/ui/forms/InheritField.qml
    package/contents/ui/forms/EnvEditor.qml
    package/contents/ui/forms/StringListEditor.qml
    package/contents/ui/forms/sections/ModeSection.qml
    package/contents/ui/forms/sections/TerminalSection.qml
    package/contents/ui/forms/sections/HeadlessSection.qml
    package/contents/ui/forms/sections/ServiceSection.qml
    package/contents/ui/forms/sections/RootSection.qml
    package/contents/ui/forms/sections/ArgsEnvSection.qml
    package/contents/ui/forms/sections/RunnerSection.qml
    package/contents/ui/forms/sections/ResourcesSection.qml
    package/contents/ui/forms/sections/BehaviourSection.qml
    package/contents/ui/config/ConfigFolders.qml
    package/contents/ui/config/ConfigFileTypes.qml
    package/contents/ui/config/ConfigRunning.qml
    package/contents/ui/config/ConfigPresets.qml
    package/contents/ui/config/ConfigAppearance.qml
    package/contents/ui/config/ConfigSecurity.qml
    package/contents/ui/config/ConfigIntegration.qml
    package/contents/ui/config/ConfigUnavailable.qml
    package/contents/ui/config/FolderSheet.qml
    package/contents/ui/config/PresetSheet.qml
    package/contents/ui/config/ExtensionSheet.qml
    package/contents/ui/dialogs/SudoSetupDialog.qml
)
foreach(f ${SLB_PACKAGE_FILES})
    slb_list_files(${PROJECT_SOURCE_DIR}/${f})
endforeach()

if(SLB_INSTALL_PACKAGE_SYSTEMWIDE)
    foreach(f ${SLB_PACKAGE_FILES})
        string(REPLACE "package/" "" rel "${f}")
        get_filename_component(reldir "${rel}" DIRECTORY)
        install(FILES ${f} DESTINATION ${CMAKE_INSTALL_DATADIR}/plasma/plasmoids/${SLB_APPLET_ID}/${reldir})
    endforeach()
endif()

# ---------------------------------------------------------------------------
# Translations: po/<lang>.po -> package/contents/locale/<lang>/LC_MESSAGES/*.mo. The .mo files are
# generated into the source package (gitignored), because kpackagetool6 installs that directory
# as-is. There is no .po file yet; the target exists so release builds can rely on it.
# ---------------------------------------------------------------------------
file(GLOB SLB_PO_FILES "${PROJECT_SOURCE_DIR}/po/*.po")
set(SLB_MO_FILES)
if(SLB_PO_FILES)
    slb_list_files(${SLB_PO_FILES})
    find_program(SLB_MSGFMT msgfmt)
    if(SLB_MSGFMT)
        foreach(po ${SLB_PO_FILES})
            get_filename_component(lang ${po} NAME_WE)
            set(mo "${PROJECT_SOURCE_DIR}/package/contents/locale/${lang}/LC_MESSAGES/${SLB_TRANSLATION_DOMAIN}.mo")
            add_custom_command(OUTPUT ${mo}
                COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_SOURCE_DIR}/package/contents/locale/${lang}/LC_MESSAGES"
                COMMAND ${SLB_MSGFMT} -o ${mo} ${po}
                DEPENDS ${po}
                COMMENT "Compiling ${lang} translation")
            list(APPEND SLB_MO_FILES ${mo})
        endforeach()
    else()
        message(WARNING "msgfmt (gettext) not found - translations are not compiled")
    endif()
endif()
add_custom_target(slb_translations ALL DEPENDS ${SLB_MO_FILES})

# The list check_sources compares with the tree.
get_property(SLB_ALL_LISTED GLOBAL PROPERTY SLB_LISTED_FILES)
list(REMOVE_DUPLICATES SLB_ALL_LISTED)
list(SORT SLB_ALL_LISTED)
string(REPLACE ";" "\n" SLB_LISTED_TEXT "${SLB_ALL_LISTED}")
file(WRITE ${CMAKE_BINARY_DIR}/listed-files.txt "${SLB_LISTED_TEXT}\n")

if(SLB_BUILD_MODULES)
    message(STATUS "QML modules '${SLB_QML_URI_BASE}.*' install to ${SLB_QMLDIR}, slb-probe to ${SLB_PROBE_PATH}")
endif()
file(WRITE ${CMAKE_BINARY_DIR}/helper-dir.cmake "set(SLB_LIBEXEC_DIR_INSTALLED \"${SLB_LIBEXEC_DIR}\")\n") # read by install.sh
if(SLB_BUILD_HELPERS)
    message(STATUS "Helper programs install to ${SLB_LIBEXEC_DIR}")
endif()
