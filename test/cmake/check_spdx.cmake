# SPDX-License-Identifier: GPL-2.0-or-later
#
# check_spdx: every listed text file carries "SPDX-License-Identifier: GPL-2.0-or-later" on its
# first line — the second line for scripts that start with "#!", the line after the XML declaration
# for XML. Exempt: LICENSE, .gitignore, *.svg and JSON files (metadata.json carries the licence in
# KPlugin.License).

cmake_policy(SET CMP0007 NEW) # list() keeps empty elements (CMake 3.x warns in script mode)
include(${CMAKE_CURRENT_LIST_DIR}/checkutil.cmake)

# One line with its newline, or the last line without one. The pattern must never match the empty
# string: CMake before 4.1 stops with an error on a zero-length REGEX MATCHALL match (Debian 13 has
# 3.31), while 4.1 and later accept it silently.
set(line_re "[^\n]*\n|[^\n]+")
if("" MATCHES "${line_re}")
    message(FATAL_ERROR "check_spdx: the line pattern matches the empty string")
endif()

slb_listed_files(listed)
set(errors 0)
set(checked 0)
foreach(f IN LISTS listed)
    get_filename_component(name "${f}" NAME)
    if(name STREQUAL "LICENSE" OR name STREQUAL ".gitignore" OR name MATCHES "\\.(svg|json)$")
        continue()
    endif()
    set(path "${SLB_SOURCE_DIR}/${f}")
    if(NOT EXISTS "${path}")
        continue() # check_sources reports it
    endif()
    file(READ "${path}" head LIMIT 512)
    # A ";" in the text would split a line into several list elements (and ";;" into empty ones).
    string(REPLACE ";" "<SC>" head "${head}")
    string(REGEX MATCHALL "${line_re}" head_lines "${head}")
    list(LENGTH head_lines nlines)
    set(line "")
    if(nlines GREATER 0)
        list(GET head_lines 0 line)
    endif()
    if((line MATCHES "^#!" OR line MATCHES "^<\\?xml") AND nlines GREATER 1)
        list(GET head_lines 1 line)
    endif()
    math(EXPR checked "${checked} + 1")
    if(NOT line MATCHES "SPDX-License-Identifier: GPL-2\\.0-or-later")
        message(SEND_ERROR "check_spdx: ${f} does not start with the SPDX line")
        math(EXPR errors "${errors} + 1")
    endif()
endforeach()
if(errors GREATER 0)
    message(FATAL_ERROR "check_spdx: ${errors} file(s) without the SPDX line")
endif()
message(STATUS "check_spdx: ${checked} files carry the SPDX line")
