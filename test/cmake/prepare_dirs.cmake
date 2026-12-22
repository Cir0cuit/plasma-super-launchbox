# SPDX-License-Identifier: GPL-2.0-or-later
#
# Fixture setup of every test: refuses to run as root, then recreates the scratch homes
# (<build>/test/homes/<name>/{home,home/.gnupg,config,data,cache,state,tmp}), the per-test runtime
# directories (<SLB_TEST_RUNTIME_ROOT>/<k>) and adopt directories
# (<SLB_TEST_RUNTIME_ROOT>/adopt-<k>) empty, mode 0700.
#
# The tests must not depend on the developer's umask (with 0002 the build tree is group-writable):
# the adopt directories sit below /tmp, whose chain the test helper's trustedDirChain accepts
# wherever the build tree lives, and the targets of the test libexec links (slb-probe,
# slb-root-helper-test), which ToolProbe::helperInstalled refuses when group-writable, get 0755.
#
# Inputs: SLB_TEST_HOMES, SLB_TEST_RUNTIME_ROOT, SLB_TEST_LIST_FILE (lines "<name> <k>"),
# SLB_TEST_LIBEXEC.

execute_process(COMMAND id -u OUTPUT_VARIABLE slb_uid OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE slb_rc)
if(NOT slb_rc EQUAL 0)
    message(FATAL_ERROR "prepare_dirs: could not determine the user id")
endif()
if(slb_uid STREQUAL "0")
    message(FATAL_ERROR "Run the tests as a normal user")
endif()

# Never delete anything outside the two scratch roots.
get_filename_component(slb_homes_name "${SLB_TEST_HOMES}" NAME)
if(NOT slb_homes_name STREQUAL "homes" OR NOT IS_ABSOLUTE "${SLB_TEST_HOMES}")
    message(FATAL_ERROR "prepare_dirs: unexpected SLB_TEST_HOMES '${SLB_TEST_HOMES}'")
endif()
get_filename_component(slb_runtime_name "${SLB_TEST_RUNTIME_ROOT}" NAME)
if(NOT IS_ABSOLUTE "${SLB_TEST_RUNTIME_ROOT}" OR NOT slb_runtime_name MATCHES "^slbt-")
    message(FATAL_ERROR "prepare_dirs: SLB_TEST_RUNTIME_ROOT must be an absolute path whose last component starts with 'slbt-', got '${SLB_TEST_RUNTIME_ROOT}'")
endif()

file(REMOVE_RECURSE "${SLB_TEST_HOMES}")
file(REMOVE_RECURSE "${SLB_TEST_RUNTIME_ROOT}")

set(slb_private OWNER_READ OWNER_WRITE OWNER_EXECUTE)
function(slb_private_dir dir)
    file(MAKE_DIRECTORY "${dir}")
    file(CHMOD "${dir}" DIRECTORY_PERMISSIONS ${slb_private})
endfunction()

slb_private_dir("${SLB_TEST_HOMES}")
slb_private_dir("${SLB_TEST_RUNTIME_ROOT}")
file(STRINGS "${SLB_TEST_LIST_FILE}" slb_lines)
foreach(slb_line IN LISTS slb_lines)
    string(REGEX MATCH "^([^ ]+) ([0-9]+)$" slb_match "${slb_line}")
    if(NOT slb_match)
        continue()
    endif()
    set(slb_name "${CMAKE_MATCH_1}")
    set(slb_k "${CMAKE_MATCH_2}")
    set(slb_h "${SLB_TEST_HOMES}/${slb_name}")
    foreach(slb_sub "" home home/.gnupg config data cache state tmp)
        slb_private_dir("${slb_h}/${slb_sub}")
    endforeach()
    slb_private_dir("${SLB_TEST_RUNTIME_ROOT}/${slb_k}")
    slb_private_dir("${SLB_TEST_RUNTIME_ROOT}/adopt-${slb_k}")
endforeach()

foreach(slb_tool slb-probe slb-root-helper)
    set(slb_link "${SLB_TEST_LIBEXEC}/${slb_tool}")
    if(NOT IS_SYMLINK "${slb_link}")
        continue() # slb-root-helper only with SLB_HELPER_TESTING; the tests report a missing link
    endif()
    file(REAL_PATH "${slb_link}" slb_target)
    if(NOT EXISTS "${slb_target}")
        continue()
    endif()
    file(CHMOD "${slb_target}" FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endforeach()
