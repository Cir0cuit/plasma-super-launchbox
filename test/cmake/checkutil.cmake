# SPDX-License-Identifier: GPL-2.0-or-later
#
# checkutil.cmake — helpers the CMake script checks share: the list of files the CMake
# lists name, and line-wise reading of source files.
#
# Inputs of the including script: SLB_SOURCE_DIR, SLB_BUILD_DIR.

# slb_listed_files(<out>): the files the CMake lists name (written by configure).
function(slb_listed_files out)
    set(file "${SLB_BUILD_DIR}/listed-files.txt")
    if(NOT EXISTS "${file}")
        message(FATAL_ERROR "${file} is missing: configure the build first")
    endif()
    file(STRINGS "${file}" files)
    set(${out} ${files} PARENT_SCOPE)
endfunction()

# slb_read_lines(<out> <path>): the file as a list of lines. ";", "[", "]" and "\" are replaced by
# <SC>, <LB>, <RB> and <BS> so that CMake's list handling keeps every line intact.
function(slb_read_lines out path)
    file(READ "${path}" content)
    string(REPLACE "\\" "<BS>" content "${content}")
    string(REPLACE ";" "<SC>" content "${content}")
    string(REPLACE "[" "<LB>" content "${content}")
    string(REPLACE "]" "<RB>" content "${content}")
    string(REPLACE "\n" ";" content "${content}")
    set(${out} "${content}" PARENT_SCOPE)
endfunction()

# slb_code_part(<out> <line>): the line without a "//" comment; "" for block-comment lines.
function(slb_code_part out line)
    if(line MATCHES "^[ \t]*(/\\*|\\*)")
        set(${out} "" PARENT_SCOPE)
        return()
    endif()
    string(FIND "${line}" "//" pos)
    if(NOT pos EQUAL -1)
        string(SUBSTRING "${line}" 0 ${pos} line)
    endif()
    set(${out} "${line}" PARENT_SCOPE)
endfunction()
