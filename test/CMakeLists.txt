# SPDX-License-Identifier: GPL-2.0-or-later
#
# Tests. Run with: ctest --test-dir build --output-on-failure
#
#   cpp/          QtTest, one executable per test. tst_api_* freeze the public API.
#   qml/          QuickTest files run by slb_qmltest (QUICK_TEST_MAIN_WITH_SETUP with
#                 KLocalization::setupLocalizedContext, so i18nd() exists) against build/qml.
#   shell/        POSIX sh tests; exit 77 = skipped.
#   cmake/        CMake script checks (sources, SPDX, no-Qt, forbidden calls).
#   fuzz/         fuzz targets; without SLB_FUZZ each runs over its corpus as a regression test.
#   integration/  opt-in tests against the real user manager (SLB_INTEGRATION_TESTS).
#
# Safety net: every test gets its own scratch home under <build>/test/homes/<name>/ (HOME and every
# XDG base), its own 0700 XDG_RUNTIME_DIR below SLB_TEST_RUNTIME_ROOT, a PATH that starts with the
# stub tools of test/stubs (fake pkexec, systemd-run, terminals, xhost, gpg, …: they record their
# calls and never run the real tool), no reachable system bus, no session bus except the private one
# of DBUS tests (a dbus-daemon without any activatable service), the offscreen platform and empty
# display variables. The fixture slb_dirs (test prepare_dirs) recreates all of these directories
# empty before the tests run and refuses to run as root (slb_not_root). Nothing a test does may
# reach the live session.
#
# Registration (files are listed for check_sources as well):
#   slb_add_cpp_test(<name> [CORE|SHORTCUTS|HELPER|FORMATS] [DBUS] [SOURCES <extra>…] [AREA <label>]
#                    [TIMEOUT <s>] [LABELS <l>…] [DIR <subdir>] [INTEGRATION] [DISABLED] [DEPENDS <target>…])
#   slb_add_qml_test(<name>)
#   slb_add_shell_test(<name> COMMAND <argv>…)
#   slb_add_fuzz_target(<target> [CORE] [HELPER] [FORMATS] [SAFETY] [AREA <label>] [SOURCES <extra>…])
# Every test has one area label: formats, safety, helper, core, shortcuts, qml, shell or checks
# (AREA overrides the default taken from the libraries it links); dbus, api, integration and
# fuzz-corpus are added where they apply.
#
# Host tools beyond the build dependencies (install.sh): dbus-run-session for the DBUS tests (Fedora
# dbus-daemon, Debian / Ubuntu dbus-daemon, Arch dbus; without it they are reported as skipped).
# tst_install_tree also runs readelf (binutils) and shellcheck when they are installed (the check
# is left out when not) and cmp / diff (diffutils) when installed (a shell fallback when not).
# The QML tests also need Plasma's own QML modules (org.kde.plasma.core, .components, .extras:
# Fedora libplasma, Debian / Ubuntu plasma-desktoptheme, Arch libplasma), which every Plasma desktop
# has but a bare build host may not, and at least one installed font (layout checks measure text).

find_program(SLB_DBUS_RUN_SESSION dbus-run-session)
if(NOT SLB_DBUS_RUN_SESSION)
    message(WARNING "dbus-run-session not found: the tests labelled dbus need a private session bus and are "
                    "reported as skipped (install dbus-daemon on Fedora / Debian / Ubuntu, dbus on Arch)")
endif()

set(SLB_TEST_BUILD "${CMAKE_CURRENT_BINARY_DIR}")
set(SLB_TEST_SRC "${CMAKE_CURRENT_SOURCE_DIR}")
set(SLB_TEST_HOMES "${SLB_TEST_BUILD}/homes")
string(MD5 SLB_BUILD_HASH "${CMAKE_BINARY_DIR}")
string(SUBSTRING "${SLB_BUILD_HASH}" 0 8 SLB_BUILD_HASH8)
set(SLB_TEST_RUNTIME_ROOT "/tmp/slbt-${SLB_BUILD_HASH8}" CACHE PATH "Root of the per-test XDG_RUNTIME_DIRs (short, so socket paths stay below 108 bytes)")
set(SLB_NO_BUS "unix:path=${SLB_TEST_BUILD}/no-such-bus")
set(SLB_TEST_LIBEXEC "${SLB_TEST_BUILD}/libexec")
set(SLB_TEST_DATA "${SLB_TEST_BUILD}/data")
set(SLB_TEST_ROOTFS "${SLB_TEST_BUILD}/rootfs")
set(SLB_TEST_STUBS "${SLB_TEST_SRC}/stubs")
set(SLB_TEST_LIST_FILE "${SLB_TEST_BUILD}/test-homes.txt")
file(WRITE ${SLB_TEST_LIST_FILE} "")
set_property(GLOBAL PROPERTY SLB_TEST_INDEX 0)

# A private session bus without service directories, so nothing real is ever activated on it.
file(WRITE ${SLB_TEST_BUILD}/private-session-bus.conf
"<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context=\"default\">
    <allow send_destination=\"*\" eavesdrop=\"true\"/>
    <allow eavesdrop=\"true\"/>
    <allow own=\"*\"/>
  </policy>
</busconfig>
")

# test/data: what XDG_DATA_DIRS points at first (symlinks, so source edits apply without reconfiguring).
file(MAKE_DIRECTORY ${SLB_TEST_DATA}/knotifications6 ${SLB_TEST_DATA}/krunner/dbusplugins ${SLB_TEST_ROOTFS} ${SLB_TEST_LIBEXEC})
file(CREATE_LINK ${PROJECT_SOURCE_DIR}/data/notifications/io.github.cir0cuit.superlaunchbox.notifyrc
     ${SLB_TEST_DATA}/knotifications6/io.github.cir0cuit.superlaunchbox.notifyrc SYMBOLIC)
file(CREATE_LINK ${PROJECT_SOURCE_DIR}/data/krunner/io.github.cir0cuit.superlaunchbox.desktop
     ${SLB_TEST_DATA}/krunner/dbusplugins/io.github.cir0cuit.superlaunchbox.desktop SYMBOLIC)

# test/libexec: slb-probe → the built probe, slb-root-helper and slb-root-helper-nopasswd →
# slb-root-helper-test (started under the second name it is the passwordless copy),
# slb-sudoers → slb-sudoers-test, slb-sudoers-find → slb-sudoers-find-test, slb-run → the script.
file(CREATE_LINK ${PROJECT_SOURCE_DIR}/src/scripts/slb-run ${SLB_TEST_LIBEXEC}/slb-run SYMBOLIC)
set(SLB_LIBEXEC_LINKS COMMAND ${CMAKE_COMMAND} -E create_symlink $<TARGET_FILE:slb-probe> ${SLB_TEST_LIBEXEC}/slb-probe)
if(SLB_HELPER_TESTING)
    list(APPEND SLB_LIBEXEC_LINKS COMMAND ${CMAKE_COMMAND} -E create_symlink $<TARGET_FILE:slb-root-helper-test> ${SLB_TEST_LIBEXEC}/slb-root-helper
                                  COMMAND ${CMAKE_COMMAND} -E create_symlink $<TARGET_FILE:slb-root-helper-test> ${SLB_TEST_LIBEXEC}/slb-root-helper-nopasswd
                                  COMMAND ${CMAKE_COMMAND} -E create_symlink $<TARGET_FILE:slb-sudoers-test> ${SLB_TEST_LIBEXEC}/slb-sudoers
                                  COMMAND ${CMAKE_COMMAND} -E create_symlink $<TARGET_FILE:slb-sudoers-find-test> ${SLB_TEST_LIBEXEC}/slb-sudoers-find)
endif()
add_custom_target(slb_test_libexec ALL ${SLB_LIBEXEC_LINKS} COMMENT "Linking the test libexec directory")
add_dependencies(slb_test_libexec slb-probe)
if(SLB_HELPER_TESTING)
    add_dependencies(slb_test_libexec slb-root-helper-test slb-sudoers-test slb-sudoers-find-test)
endif()

# ---------------------------------------------------------------------------
# Files of the harness (listed for check_sources)
# ---------------------------------------------------------------------------
set(SLB_STUB_TOOLS
    pkexec sudo kdesu run0 systemd-run systemctl journalctl konsole xterm kitty alacritty foot wezterm gnome-terminal kgx ptyxis
    xdg-terminal-exec fake-term xhost xvfb-run Xvfb wine umu-run java flatpak gpg unsquashfs stdbuf fake-open)
foreach(tool ${SLB_STUB_TOOLS})
    slb_list_files(${SLB_TEST_STUBS}/${tool})
endforeach()
slb_list_files(
    ${SLB_TEST_SRC}/CMakeLists.txt
    ${SLB_TEST_STUBS}/stubcommon.sh
    ${SLB_TEST_STUBS}/libexec/slb-probe
    ${SLB_TEST_SRC}/cmake/check_sources.cmake
    ${SLB_TEST_SRC}/cmake/check_spdx.cmake
    ${SLB_TEST_SRC}/cmake/check_noqt.cmake
    ${SLB_TEST_SRC}/cmake/check_forbidden.cmake
    ${SLB_TEST_SRC}/cmake/check_forbidden_selftest.cmake
    ${SLB_TEST_SRC}/cmake/prepare_dirs.cmake
    ${SLB_TEST_SRC}/cmake/checkutil.cmake
    ${SLB_TEST_SRC}/cpp/apicheck.h
    ${SLB_TEST_SRC}/cpp/stubtools.h
    ${SLB_TEST_SRC}/cpp/fakesystemd.h
    ${SLB_TEST_SRC}/cpp/fakesystemd.cpp
    ${SLB_TEST_SRC}/cpp/fixtures.h
    ${SLB_TEST_SRC}/cpp/fixtures.cpp
    ${SLB_TEST_SRC}/cpp/formatfixtures.h
    ${SLB_TEST_SRC}/cpp/formatfixtures.cpp
    ${SLB_TEST_SRC}/cpp/fakefs.h
    ${SLB_TEST_SRC}/cpp/fakefs.cpp
    ${SLB_TEST_SRC}/cpp/fakerunner.h
    ${SLB_TEST_SRC}/fuzz/fuzzmain.cpp
    ${SLB_TEST_SRC}/qml/quicktest_main.cpp
    ${SLB_TEST_SRC}/qml/plasmashellstubs.h
    ${SLB_TEST_SRC}/qml/plasmashellstubs.cpp
    ${SLB_TEST_SRC}/qml/backendfakes.h
    ${SLB_TEST_SRC}/qml/backendfakes.cpp
    ${SLB_TEST_SRC}/qml/fakes/FakeInstance.qml
    ${SLB_TEST_SRC}/manual/make-samples.sh
)

# ---------------------------------------------------------------------------
# Test support libraries
# ---------------------------------------------------------------------------
add_library(slb_fixtures STATIC cpp/fixtures.cpp cpp/fixtures.h cpp/stubtools.h)
target_include_directories(slb_fixtures PUBLIC ${SLB_TEST_SRC}/cpp)
target_compile_definitions(slb_fixtures PUBLIC SLB_TESTING=1)
target_compile_options(slb_fixtures PRIVATE -Wall -Wextra)
target_link_libraries(slb_fixtures PUBLIC slb_common Qt6::Core Qt6::Test ZLIB::ZLIB)

add_library(slb_fakesystemd STATIC cpp/fakesystemd.cpp cpp/fakesystemd.h)
target_include_directories(slb_fakesystemd PUBLIC ${SLB_TEST_SRC}/cpp)
target_compile_options(slb_fakesystemd PRIVATE -Wall -Wextra)
target_link_libraries(slb_fakesystemd PUBLIC slb_core_test)

# ---------------------------------------------------------------------------
# Registration functions
# ---------------------------------------------------------------------------

# slb_test_env(<out> <name> [INTEGRATION]): the environment of one test, and its scratch directories.
function(slb_test_env out name)
    cmake_parse_arguments(ARG "INTEGRATION" "" "" ${ARGN})
    get_property(k GLOBAL PROPERTY SLB_TEST_INDEX)
    math(EXPR next "${k} + 1")
    set_property(GLOBAL PROPERTY SLB_TEST_INDEX ${next})
    file(APPEND ${SLB_TEST_LIST_FILE} "${name} ${k}\n")
    set(h "${SLB_TEST_HOMES}/${name}")
    set(env
        "QT_QPA_PLATFORM=offscreen"
        "QT_FORCE_STDERR_LOGGING=1"
        "LANG=C.UTF-8"
        "LC_ALL=C.UTF-8"
        "LANGUAGE="
        "TZ=CET-1CEST,M3.5.0,M10.5.0/3"
        "TMPDIR=${h}/tmp"
        "GNUPGHOME=${h}/home/.gnupg"
        "XDG_CURRENT_DESKTOP=KDE"
        "KDE_FULL_SESSION=true"
        "XDG_SESSION_TYPE="
        "HOME=${h}/home"
        "XDG_CONFIG_HOME=${h}/config"
        "XDG_DATA_HOME=${h}/data"
        "XDG_CACHE_HOME=${h}/cache"
        "XDG_STATE_HOME=${h}/state"
        "XDG_DATA_DIRS=${SLB_TEST_DATA}:/usr/local/share:/usr/share"
        "DBUS_SYSTEM_BUS_ADDRESS=${SLB_NO_BUS}"
        "DISPLAY="
        "WAYLAND_DISPLAY="
        "XAUTHORITY="
        "SLB_TEST_LIBEXEC=${SLB_TEST_LIBEXEC}"
        "SLB_TEST_SYSTEMD_RUN=${SLB_TEST_STUBS}/systemd-run"
        "SLB_TEST_SYSTEMCTL=${SLB_TEST_STUBS}/systemctl"
        "SLB_TEST_ADOPT_DIR=${SLB_TEST_RUNTIME_ROOT}/adopt-${k}"
        "SLB_TEST_CGROUP_STATE=${h}/tmp/cgroup"
        "SLB_TEST_ROOTFS=${SLB_TEST_ROOTFS}"
        "SLB_TEST_STUBS=${SLB_TEST_STUBS}"
        "SLB_STUB_LOG=${h}/stub.log"
        "SLB_SOURCE_DIR=${PROJECT_SOURCE_DIR}"
        "SLB_BUILD_DIR=${CMAKE_BINARY_DIR}"
    )
    if(ARG_INTEGRATION)
        list(APPEND env "SLB_TEST_INTEGRATION=1")
    else()
        list(APPEND env
            "XDG_RUNTIME_DIR=${SLB_TEST_RUNTIME_ROOT}/${k}"
            "PATH=${SLB_TEST_STUBS}:/usr/local/bin:/usr/bin:/bin")
    endif()
    set(${out} ${env} PARENT_SCOPE)
endfunction()

# slb_finish_test(<name> <timeout> <labels> <env>…): common test properties.
function(slb_finish_test name timeout labels)
    set(env ${ARGN})
    set_tests_properties(${name} PROPERTIES
        ENVIRONMENT "${env}"
        TIMEOUT ${timeout}
        LABELS "${labels}"
        FIXTURES_REQUIRED "slb_dirs;slb_not_root"
        SKIP_RETURN_CODE 77)
endfunction()

function(slb_add_cpp_test name)
    cmake_parse_arguments(ARG "CORE;SHORTCUTS;HELPER;FORMATS;DBUS;INTEGRATION;DISABLED" "AREA;TIMEOUT;DIR" "SOURCES;LABELS;DEPENDS" ${ARGN})
    if(NOT ARG_DIR)
        set(ARG_DIR cpp)
    endif()
    set(src "${SLB_TEST_SRC}/${ARG_DIR}/${name}.cpp")
    slb_list_files(${src})
    foreach(s ${ARG_SOURCES})
        slb_list_files(${SLB_TEST_SRC}/${s})
    endforeach()
    if(ARG_SHORTCUTS AND NOT SLB_BUILD_SHORTCUTS)
        return()
    endif()

    list(TRANSFORM ARG_SOURCES PREPEND "${SLB_TEST_SRC}/")
    add_executable(${name} ${src} ${ARG_SOURCES} cpp/apicheck.h)
    target_include_directories(${name} PRIVATE ${SLB_TEST_SRC}/cpp)
    target_compile_definitions(${name} PRIVATE SLB_TESTING=1)
    target_compile_options(${name} PRIVATE -Wall -Wextra)
    if(ARG_SHORTCUTS)
        target_link_libraries(${name} PRIVATE slb_shortcuts_test slb_fixtures)
    elseif(ARG_HELPER)
        target_link_libraries(${name} PRIVATE slb_helper_core slb_safety slb_fixtures)
    elseif(ARG_FORMATS)
        target_link_libraries(${name} PRIVATE slb_formats slb_fixtures)
    else()
        target_link_libraries(${name} PRIVATE slb_core_test slb_fakesystemd slb_fixtures)
    endif()
    target_link_libraries(${name} PRIVATE Qt6::Test Qt6::Core)
    foreach(dep ${ARG_DEPENDS})
        if(TARGET ${dep})
            add_dependencies(${name} ${dep})
        endif()
    endforeach()

    set(timeout 60)
    if(ARG_AREA)
        set(area ${ARG_AREA})
    elseif(ARG_SHORTCUTS)
        set(area shortcuts)
    elseif(ARG_HELPER)
        set(area helper)
    elseif(ARG_FORMATS)
        set(area formats)
    else()
        set(area core)
    endif()
    set(labels ${area} ${ARG_LABELS})
    if(ARG_DBUS)
        set(timeout 120)
        list(APPEND labels dbus)
    endif()
    if(ARG_INTEGRATION)
        set(timeout 300)
        list(APPEND labels integration)
    endif()
    if(ARG_TIMEOUT)
        set(timeout ${ARG_TIMEOUT})
    endif()

    if(ARG_INTEGRATION)
        slb_test_env(env ${name} INTEGRATION)
    else()
        slb_test_env(env ${name})
    endif()
    if(ARG_DBUS AND NOT SLB_DBUS_RUN_SESSION)
        # Built, but reported as skipped (the warning above says why once).
        add_test(NAME ${name}
                 COMMAND /bin/sh -c "echo 'skip: dbus-run-session not found (Fedora: dbus-daemon, Debian / Ubuntu: dbus-daemon, Arch: dbus)'; exit 77")
    elseif(ARG_DBUS)
        add_test(NAME ${name}
                 COMMAND ${SLB_DBUS_RUN_SESSION} --config-file=${SLB_TEST_BUILD}/private-session-bus.conf --
                         /bin/sh -c "SLB_TEST_PRIVATE_BUS=\"\$DBUS_SESSION_BUS_ADDRESS\"; export SLB_TEST_PRIVATE_BUS; exec \"\$0\" \"\$@\""
                         $<TARGET_FILE:${name}>)
    elseif(ARG_INTEGRATION)
        add_test(NAME ${name} COMMAND ${name})
    else()
        add_test(NAME ${name} COMMAND ${name})
        list(APPEND env "DBUS_SESSION_BUS_ADDRESS=${SLB_NO_BUS}")
    endif()
    slb_finish_test(${name} ${timeout} "${labels}" ${env})
    if(ARG_DISABLED)
        set_tests_properties(${name} PROPERTIES DISABLED TRUE)
    endif()
endfunction()

# slb_qmltest: QuickTest main with KLocalization::setupLocalizedContext, the meta-object helper
# that tst_fakes_match uses, and the stand-ins for the Plasma shell modules.
add_executable(slb_qmltest qml/quicktest_main.cpp qml/plasmashellstubs.h qml/plasmashellstubs.cpp qml/backendfakes.h qml/backendfakes.cpp)
target_compile_options(slb_qmltest PRIVATE -Wall -Wextra)
target_compile_definitions(slb_qmltest PRIVATE TRANSLATION_DOMAIN="${SLB_TRANSLATION_DOMAIN}")
target_link_libraries(slb_qmltest PRIVATE Qt6::QuickTest Qt6::Qml Qt6::Quick KF6::I18n KF6::I18nQml)
add_dependencies(slb_qmltest slb_core)
if(SLB_BUILD_SHORTCUTS)
    add_dependencies(slb_qmltest slb_shortcuts)
endif()

function(slb_add_qml_test name)
    slb_list_files(${SLB_TEST_SRC}/qml/${name}.qml)
    slb_test_env(env qml_${name})
    list(APPEND env "DBUS_SESSION_BUS_ADDRESS=${SLB_NO_BUS}")
    add_test(NAME qml_${name}
             COMMAND $<TARGET_FILE:slb_qmltest> -input ${SLB_TEST_SRC}/qml/${name}.qml -import ${CMAKE_BINARY_DIR}/qml)
    slb_finish_test(qml_${name} 60 "qml" ${env})
endfunction()

function(slb_add_shell_test name)
    cmake_parse_arguments(ARG "" "" "COMMAND" ${ARGN})
    slb_list_files(${SLB_TEST_SRC}/shell/${name}.sh)
    slb_test_env(env ${name})
    list(APPEND env "DBUS_SESSION_BUS_ADDRESS=${SLB_NO_BUS}")
    add_test(NAME ${name} COMMAND ${ARG_COMMAND})
    slb_finish_test(${name} 60 "shell" ${env})
endfunction()

# Fuzz targets: with SLB_FUZZ=ON (clang) real libFuzzer binaries, otherwise corpus
# runners over test/fuzz/corpus/<target>/ registered as regression tests (label fuzz-corpus).
if(SLB_FUZZ AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "SLB_FUZZ needs clang (libFuzzer)")
endif()
function(slb_add_fuzz_target name)
    cmake_parse_arguments(ARG "CORE;HELPER;FORMATS;SAFETY" "AREA" "SOURCES" ${ARGN})
    set(src "${SLB_TEST_SRC}/fuzz/${name}.cpp")
    slb_list_files(${src})
    list(TRANSFORM ARG_SOURCES PREPEND "${SLB_TEST_SRC}/")
    if(SLB_FUZZ)
        add_executable(${name} ${src} ${ARG_SOURCES})
        target_compile_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(${name} PRIVATE -fsanitize=fuzzer,address,undefined)
    else()
        add_executable(${name} ${src} ${ARG_SOURCES} ${SLB_TEST_SRC}/fuzz/fuzzmain.cpp)
    endif()
    target_include_directories(${name} PRIVATE ${SLB_TEST_SRC}/cpp)
    target_compile_definitions(${name} PRIVATE SLB_TESTING=1)
    target_compile_options(${name} PRIVATE -Wall -Wextra)
    if(ARG_CORE)
        target_link_libraries(${name} PRIVATE slb_core_test)
    endif()
    if(ARG_HELPER)
        target_link_libraries(${name} PRIVATE slb_helper_core slb_safety)
    endif()
    if(ARG_FORMATS)
        target_link_libraries(${name} PRIVATE slb_formats)
    endif()
    if(ARG_SAFETY)
        target_link_libraries(${name} PRIVATE slb_safety)
    endif()
    target_link_libraries(${name} PRIVATE Qt6::Core)
    if(NOT SLB_FUZZ)
        set(test fuzz_corpus_${name})
        slb_test_env(env ${test})
        list(APPEND env "DBUS_SESSION_BUS_ADDRESS=${SLB_NO_BUS}")
        add_test(NAME ${test} COMMAND ${name} ${SLB_TEST_SRC}/fuzz/corpus/${name})
        if(ARG_AREA)
            set(area ${ARG_AREA})
        elseif(ARG_FORMATS)
            set(area formats)
        elseif(ARG_HELPER)
            set(area helper)
        elseif(ARG_SAFETY)
            set(area safety)
        else()
            set(area core)
        endif()
        slb_finish_test(${test} 60 "${area};fuzz-corpus" ${env})
    endif()
endfunction()

# CMake script checks.
function(slb_add_check name)
    add_test(NAME ${name}
             COMMAND ${CMAKE_COMMAND}
                 -DSLB_SOURCE_DIR=${PROJECT_SOURCE_DIR}
                 -DSLB_BUILD_DIR=${CMAKE_BINARY_DIR}
                 -P ${SLB_TEST_SRC}/cmake/${name}.cmake)
    set_tests_properties(${name} PROPERTIES LABELS "checks" TIMEOUT 120)
endfunction()

# ---------------------------------------------------------------------------
# Fixture: recreate every scratch directory empty (0700); refuse to run as root; give the test
# libexec helpers fixed modes whatever the build umask was.
# ---------------------------------------------------------------------------
add_test(NAME prepare_dirs
         COMMAND ${CMAKE_COMMAND}
             -DSLB_TEST_HOMES=${SLB_TEST_HOMES}
             -DSLB_TEST_RUNTIME_ROOT=${SLB_TEST_RUNTIME_ROOT}
             -DSLB_TEST_LIST_FILE=${SLB_TEST_LIST_FILE}
             -DSLB_TEST_LIBEXEC=${SLB_TEST_LIBEXEC}
             -P ${SLB_TEST_SRC}/cmake/prepare_dirs.cmake)
set_tests_properties(prepare_dirs PROPERTIES FIXTURES_SETUP "slb_dirs;slb_not_root" LABELS "checks" TIMEOUT 60)

# ---------------------------------------------------------------------------
# Harness, API and shared code
# ---------------------------------------------------------------------------
slb_add_check(check_sources)
slb_add_check(check_spdx)
slb_add_check(check_noqt)
slb_add_check(check_forbidden)
slb_add_check(check_forbidden_selftest)

slb_add_cpp_test(tst_api_core LABELS api)
slb_add_cpp_test(tst_api_shortcuts SHORTCUTS LABELS api)
slb_add_cpp_test(tst_api_cpp LABELS api)
if(TARGET tst_api_cpp)
    # freezes the helper and slb_safety signatures as well
    target_link_libraries(tst_api_cpp PRIVATE slb_helper_core slb_safety)
endif()
slb_add_cpp_test(tst_common)
slb_add_cpp_test(tst_stubs)
slb_add_cpp_test(tst_testguard)
slb_add_cpp_test(tst_release_build_hooks DEPENDS slb_core slb-root-helper slb-probe)
if(TARGET tst_release_build_hooks)
    target_compile_definitions(tst_release_build_hooks PRIVATE
        SLB_HOOKS_CORE_PLUGIN="$<TARGET_FILE:slb_core>"
        SLB_HOOKS_HELPER="$<TARGET_FILE:slb-root-helper>"
        SLB_HOOKS_PROBE="$<TARGET_FILE:slb-probe>")
endif()
slb_add_cpp_test(tst_paths_modes)

slb_add_qml_test(tst_compile)
slb_add_qml_test(tst_fakes_match)
slb_add_qml_test(tst_backendloader)
slb_add_qml_test(tst_harness)

# ---------------------------------------------------------------------------
# Formats, slb-probe, SignatureChecker
# ---------------------------------------------------------------------------
set(SLB_FORMAT_FIXTURES cpp/formatfixtures.cpp)
slb_add_cpp_test(tst_elf FORMATS SOURCES ${SLB_FORMAT_FIXTURES})
slb_add_cpp_test(tst_pe FORMATS SOURCES ${SLB_FORMAT_FIXTURES})
slb_add_cpp_test(tst_squashfs FORMATS SOURCES ${SLB_FORMAT_FIXTURES})
slb_add_cpp_test(tst_appimage FORMATS SOURCES ${SLB_FORMAT_FIXTURES})
slb_add_cpp_test(tst_shebang FORMATS SOURCES ${SLB_FORMAT_FIXTURES})
slb_add_cpp_test(tst_zipmanifest FORMATS SOURCES ${SLB_FORMAT_FIXTURES})
slb_add_cpp_test(tst_probe FORMATS SOURCES ${SLB_FORMAT_FIXTURES} DEPENDS slb-probe slb_test_libexec)
slb_add_cpp_test(tst_signaturechecker SOURCES ${SLB_FORMAT_FIXTURES} DEPENDS slb_test_libexec)

# ---------------------------------------------------------------------------
# Classification, scanning, file operations
# ---------------------------------------------------------------------------
slb_add_cpp_test(tst_fileclassifier)
slb_add_cpp_test(tst_desktopentry)
slb_add_cpp_test(tst_folderscanner)
slb_add_cpp_test(tst_fileops DBUS)
target_link_libraries(tst_fileops PRIVATE KF6::Service) # KApplicationTrader: skip without the fake opener

# ---------------------------------------------------------------------------
# Settings, configuration store, tools probe
# ---------------------------------------------------------------------------
slb_add_cpp_test(tst_settingsresolver)
slb_add_cpp_test(tst_runoptions)
slb_add_cpp_test(tst_itemstore)
slb_add_cpp_test(tst_sidecar)
slb_add_cpp_test(tst_truststore)
slb_add_cpp_test(tst_toolprobe)
slb_add_cpp_test(tst_configmigration)

# ---------------------------------------------------------------------------
# Command builder group, slb-run
# ---------------------------------------------------------------------------
slb_add_cpp_test(tst_unitnames)
slb_add_cpp_test(tst_programresolver)
slb_add_cpp_test(tst_envbuilder)
slb_add_cpp_test(tst_terminals)
slb_add_cpp_test(tst_commandbuilder)
slb_add_cpp_test(tst_commandbuilder_matrix)
if(TARGET tst_commandbuilder_matrix)
    # the helper's own parser accepts every elevator argv the builder emits
    target_link_libraries(tst_commandbuilder_matrix PRIVATE slb_helper_core slb_safety)
endif()
slb_add_cpp_test(tst_chainscript)
slb_add_cpp_test(tst_loginunit)
slb_add_shell_test(tst_slbrun COMMAND /bin/sh ${SLB_TEST_SRC}/shell/tst_slbrun.sh ${PROJECT_SOURCE_DIR}/src/scripts/slb-run)

# ---------------------------------------------------------------------------
# systemd client, run tracking, logs
# ---------------------------------------------------------------------------
slb_add_cpp_test(tst_outcome)
slb_add_cpp_test(tst_runtracker_start)
slb_add_cpp_test(tst_runtracker_live)
slb_add_cpp_test(tst_runtracker_stop)
slb_add_cpp_test(tst_runtracker_reattach)
slb_add_cpp_test(tst_runtracker_root DEPENDS slb_test_libexec)
slb_add_cpp_test(tst_logstore)
slb_add_cpp_test(tst_logtail)
slb_add_cpp_test(tst_unitproperties)
slb_add_cpp_test(tst_dbussystemdclient DBUS)
# opt-in: talks to the real user manager on purpose (units app-superlaunchbox-zztest00_*)
slb_list_files(${SLB_TEST_SRC}/integration/tst_systemd_integration.cpp)
if(SLB_INTEGRATION_TESTS)
    slb_add_cpp_test(tst_systemd_integration DIR integration INTEGRATION)
endif()

# ---------------------------------------------------------------------------
# Safety library, root helper, elevation units
# ---------------------------------------------------------------------------
set(SLB_FAKEFS cpp/fakefs.cpp cpp/fakefs.h cpp/fakerunner.h)
slb_add_cpp_test(tst_protocol HELPER AREA safety SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_pathcheck HELPER AREA safety SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_envfilter HELPER AREA safety SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_unituser HELPER AREA safety SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_helper_cmdline HELPER SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_helper_invoker HELPER SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_helper_session HELPER SOURCES ${SLB_FAKEFS})
# A real program whose DT_NEEDED entry is "$ORIGIN.so": built by the tool chain against
# a library with that soname, without a RUNPATH, as elfdst/app/app next to the library elfdst/app.so
slb_list_files(${SLB_TEST_SRC}/cpp/elfdst_lib.c ${SLB_TEST_SRC}/cpp/elfdst_prog.c)
add_library(slb_test_elfdst_lib SHARED ${SLB_TEST_SRC}/cpp/elfdst_lib.c)
set_target_properties(slb_test_elfdst_lib PROPERTIES AUTOMOC OFF PREFIX "" OUTPUT_NAME app SUFFIX ".so" NO_SONAME ON
                      LIBRARY_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/elfdst)
target_link_options(slb_test_elfdst_lib PRIVATE "LINKER:-soname,$ORIGIN.so")
add_executable(slb_test_elfdst ${SLB_TEST_SRC}/cpp/elfdst_prog.c)
target_link_libraries(slb_test_elfdst PRIVATE slb_test_elfdst_lib)
set_target_properties(slb_test_elfdst PROPERTIES AUTOMOC OFF OUTPUT_NAME app SKIP_BUILD_RPATH ON RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/elfdst/app)
target_compile_definitions(tst_helper_session PRIVATE SLB_ELFDST_PROGRAM="${CMAKE_CURRENT_BINARY_DIR}/elfdst/app/app")
add_dependencies(tst_helper_session slb_test_elfdst)
if(SLB_HELPER_TESTING)
    slb_add_cpp_test(tst_helper_e2e HELPER SOURCES ${SLB_FAKEFS} DEPENDS slb-root-helper-test slb_test_libexec)
else()
    slb_list_files(${SLB_TEST_SRC}/cpp/tst_helper_e2e.cpp)
endif()
slb_add_cpp_test(tst_rootsession AREA safety SOURCES ${SLB_FAKEFS} DEPENDS slb_test_libexec)
slb_add_cpp_test(tst_xhostguard AREA safety SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_safetychecker AREA safety SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_catalogue AREA safety SOURCES ${SLB_FAKEFS})
slb_add_cpp_test(tst_policy_files AREA safety SOURCES ${SLB_FAKEFS})
if(TARGET tst_policy_files)
    target_compile_definitions(tst_policy_files PRIVATE
        SLB_TEST_POLICY_FILE="${CMAKE_BINARY_DIR}/data/io.github.cir0cuit.superlaunchbox.policy"
        SLB_TEST_SUDOERS_POLICY_FILE="${CMAKE_BINARY_DIR}/data/io.github.cir0cuit.superlaunchbox.sudoers.policy"
        SLB_TEST_STOP_RULES_FILE="${CMAKE_BINARY_DIR}/data/50-io.github.cir0cuit.superlaunchbox-stop.rules")
endif()
# passwordless sudo set-up: the library and tool, and SudoersSetup through the pkexec stub
slb_add_cpp_test(tst_sudoers HELPER)
if(TARGET tst_sudoers)
    target_link_libraries(tst_sudoers PRIVATE slb_sudoers)
endif()
if(SLB_HELPER_TESTING)
    slb_add_cpp_test(tst_sudoerssetup AREA safety DEPENDS slb-sudoers-test slb-sudoers-find-test slb_test_libexec)
else()
    slb_list_files(${SLB_TEST_SRC}/cpp/tst_sudoerssetup.cpp)
endif()
# built, never run by ctest: run as root by hand
slb_add_cpp_test(tst_helper_integration HELPER DIR integration DISABLED SOURCES ${SLB_FAKEFS})

# ---------------------------------------------------------------------------
# Item model, filter model, history, icons
# ---------------------------------------------------------------------------
slb_add_cpp_test(tst_itemmodel)
slb_add_cpp_test(tst_itemfiltermodel)
slb_add_cpp_test(tst_history)
slb_add_cpp_test(tst_iconprovider DEPENDS slb_test_libexec)

# ---------------------------------------------------------------------------
# Registry, notifications, KRunner, login units, shortcuts
# ---------------------------------------------------------------------------
slb_add_cpp_test(tst_instanceregistry)
slb_add_cpp_test(tst_notifier DBUS)
slb_add_cpp_test(tst_krunnerservice DBUS)
slb_add_cpp_test(tst_loginmanager)
slb_add_cpp_test(tst_shortcutmanager SHORTCUTS DBUS)

# ---------------------------------------------------------------------------
# Widget QML
# ---------------------------------------------------------------------------
foreach(t tst_layout tst_kinds tst_delegatebehaviour tst_delegates tst_itemarea tst_menus tst_launchflow tst_flyouts tst_safetyflyout tst_qml_plaintext tst_shortcutsbridge)
    slb_add_qml_test(${t})
endforeach()

# ---------------------------------------------------------------------------
# Configuration pages and editors
# ---------------------------------------------------------------------------
foreach(t tst_cfgjson tst_configpages tst_runsettingsform tst_enveditor tst_stringlisteditor tst_itemeditor tst_chaineditor tst_securitysudo tst_securityrender
        tst_securitycheckagain)
    slb_add_qml_test(${t})
endforeach()

# ---------------------------------------------------------------------------
# Install tree
# ---------------------------------------------------------------------------
slb_add_shell_test(tst_install_tree COMMAND /bin/sh ${SLB_TEST_SRC}/shell/tst_install_tree.sh ${CMAKE_BINARY_DIR})
slb_add_shell_test(tst_uninstall COMMAND /bin/sh ${SLB_TEST_SRC}/shell/tst_uninstall.sh)
slb_add_shell_test(tst_install_rebuild COMMAND /bin/sh ${SLB_TEST_SRC}/shell/tst_install_rebuild.sh)
slb_add_shell_test(tst_install_user COMMAND /bin/sh ${SLB_TEST_SRC}/shell/tst_install_user.sh)
slb_add_shell_test(tst_rebuild COMMAND /bin/sh ${SLB_TEST_SRC}/shell/tst_rebuild.sh)
set_tests_properties(tst_rebuild PROPERTIES TIMEOUT 240)

# Every module and slb-probe resolves its functions when it is loaded (src/CMakeLists.txt says why).
find_program(SLB_READELF readelf)
if(SLB_READELF)
    set(slb_bound_targets slb_core slb-probe)
    if(SLB_BUILD_SHORTCUTS)
        list(APPEND slb_bound_targets slb_shortcuts)
    endif()
    foreach(t ${slb_bound_targets})
        add_test(NAME bind_now_${t} COMMAND ${SLB_READELF} -d $<TARGET_FILE:${t}>)
        set_tests_properties(bind_now_${t} PROPERTIES PASS_REGULAR_EXPRESSION "BIND_NOW|FLAGS_1.*NOW" ENVIRONMENT "LC_ALL=C" LABELS "checks" TIMEOUT 60)
    endforeach()
endif()

# ---------------------------------------------------------------------------
# LaunchboxInstance, Launcher, BatchRunner
# ---------------------------------------------------------------------------
slb_add_cpp_test(tst_launcher)
slb_add_cpp_test(tst_batchrunner)
slb_add_cpp_test(tst_launchboxinstance DBUS)
slb_add_cpp_test(tst_secret_leak DEPENDS slb_test_libexec)

# ---------------------------------------------------------------------------
# Fuzz targets (corpus runners)
# ---------------------------------------------------------------------------
slb_add_fuzz_target(fuzz_elf FORMATS)
slb_add_fuzz_target(fuzz_pe FORMATS)
slb_add_fuzz_target(fuzz_squashfs FORMATS)
slb_add_fuzz_target(fuzz_appimage FORMATS)
slb_add_fuzz_target(fuzz_zipmanifest FORMATS)
slb_add_fuzz_target(fuzz_sidecar CORE)
slb_add_fuzz_target(fuzz_protocol SAFETY)
slb_add_fuzz_target(fuzz_elfload SAFETY)
slb_add_fuzz_target(fuzz_helper_cmdline HELPER)
slb_add_fuzz_target(fuzz_helper_session HELPER SOURCES cpp/fakefs.cpp)
slb_add_fuzz_target(fuzz_acl HELPER AREA safety SOURCES cpp/fakefs.cpp)
slb_add_fuzz_target(fuzz_shebang HELPER FORMATS SOURCES cpp/fakefs.cpp)
