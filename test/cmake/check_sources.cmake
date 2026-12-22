# SPDX-License-Identifier: GPL-2.0-or-later
#
# check_sources: every file of the repository is listed in the CMake lists (written by
# configure to <build>/listed-files.txt) and every listed file exists. Not examined: build trees,
# .git (a directory, or the file that stands for it in a linked worktree or a submodule),
# test/fuzz/corpus/, the documentation (README.md, doc/) and what .gitignore excludes (generated
# translations, editor files).

include(${CMAKE_CURRENT_LIST_DIR}/checkutil.cmake)

slb_listed_files(listed)
file(GLOB_RECURSE tree LIST_DIRECTORIES false RELATIVE "${SLB_SOURCE_DIR}" "${SLB_SOURCE_DIR}/*")
set(present)
foreach(f IN LISTS tree)
    if(f MATCHES "^(build[^/]*|\\.git|doc|test/fuzz/corpus|package/contents/locale|\\.vscode|\\.idea)/"
       OR f STREQUAL ".git" OR f STREQUAL "README.md" OR f MATCHES "\\.(mo|pot|user)$")
        continue()
    endif()
    list(APPEND present "${f}")
endforeach()

set(errors 0)
foreach(f IN LISTS present)
    list(FIND listed "${f}" idx)
    if(idx EQUAL -1)
        message(SEND_ERROR "check_sources: ${f} is not listed in any CMakeLists.txt")
        math(EXPR errors "${errors} + 1")
    endif()
endforeach()
foreach(f IN LISTS listed)
    if(NOT EXISTS "${SLB_SOURCE_DIR}/${f}")
        message(SEND_ERROR "check_sources: ${f} is listed but missing")
        math(EXPR errors "${errors} + 1")
    endif()
endforeach()
list(LENGTH present npresent)
list(LENGTH listed nlisted)
if(errors GREATER 0)
    message(FATAL_ERROR "check_sources: ${errors} problem(s)")
endif()
message(STATUS "check_sources: ${npresent} files in the tree, ${nlisted} listed, all consistent")
