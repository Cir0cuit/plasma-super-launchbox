# SPDX-License-Identifier: GPL-2.0-or-later
#
# Common part of the test stub tools. Sourced by every two-line wrapper in test/stubs/ (pkexec,
# systemd-run, konsole, xhost, gpg, …), which the test harness puts first on PATH. A stub never
# runs the real tool of the same name.
#
# Recording: one line per call appended to $SLB_STUB_LOG with a single printf, so concurrent calls
# do not interleave:
#     CALL <tool> <pid> <b64(cwd)> <b64(arg1)> …
# then one line per name in $SLB_STUB_RECORD_ENV (space separated) that is set:
#     ENV <tool> <pid> <b64(NAME=value)>
# An empty argument is an empty field (two spaces in a row). Standard input is not read unless
# the mode reads it.
#
# Behaviour from $SLB_STUB_<NAME> (<NAME> = tool name upper-cased, "-" → "_"):
#     unset | exit:0     exit 0 silently
#     exit:<n>           exit n
#     print:<text>       text + newline on stdout, exit 0
#     printfile:<path>   the file on stdout, exit 0
#     script:<path>      exec <path> with the original arguments
#     exec               exec the command line in the arguments (fake-term, xvfb-run, terminals,
#                        stdbuf, systemd-run: the tool's own options are skipped)
#     sleep              sleep until killed

slb_b64() {
    printf '%s' "$1" | base64 -w0
}

slb_exec() {
    slb_exec_tool=$1
    shift
    case $slb_exec_tool in
    fake-term)
        exec "$@"
        ;;
    xvfb-run)
        while [ $# -gt 0 ]; do
            case $1 in
            -a | --auto-servernum) shift ;;
            -s | -n | -e | -f | -p | -w) shift 2 ;;
            --*=*) shift ;;
            --) shift; break ;;
            *) break ;;
            esac
        done
        exec "$@"
        ;;
    stdbuf)
        while [ $# -gt 0 ]; do
            case $1 in
            -i | -o | -e) shift 2 ;;
            --) shift; break ;;
            -*) shift ;;
            *) break ;;
            esac
        done
        exec "$@"
        ;;
    kitty | foot | xdg-terminal-exec)
        # the template ends with {CMD}: the last two words
        while [ $# -gt 2 ]; do
            shift
        done
        exec "$@"
        ;;
    esac
    # Terminals with -e and every tool with "--": the command follows the first separator.
    slb_exec_i=0
    for slb_exec_a in "$@"; do
        slb_exec_i=$((slb_exec_i + 1))
        case $slb_exec_a in
        -- | -e)
            shift "$slb_exec_i"
            exec "$@"
            ;;
        esac
    done
    exec "$@"
}

slb_stub() {
    slb_tool=$1
    shift
    if [ -n "${SLB_STUB_LOG:-}" ]; then
        slb_line="CALL $slb_tool $$ $(slb_b64 "$(pwd)")"
        for slb_arg in "$@"; do
            slb_line="$slb_line $(slb_b64 "$slb_arg")"
        done
        slb_text="$slb_line
"
        for slb_name in ${SLB_STUB_RECORD_ENV:-}; do
            case $slb_name in
            '' | *[!A-Za-z0-9_]*) continue ;;
            esac
            if eval "[ \"\${$slb_name+set}\" = set ]"; then
                slb_value=
                eval "slb_value=\${$slb_name}"
                slb_text="${slb_text}ENV $slb_tool $$ $(slb_b64 "$slb_name=$slb_value")
"
            fi
        done
        printf '%s' "$slb_text" >>"$SLB_STUB_LOG"
    fi
    slb_var=SLB_STUB_$(printf '%s' "$slb_tool" | tr 'a-z-' 'A-Z_')
    slb_mode=
    eval "slb_mode=\${$slb_var:-}"
    case $slb_mode in
    '' | exit:0) exit 0 ;;
    exit:*) exit "${slb_mode#exit:}" ;;
    print:*)
        printf '%s\n' "${slb_mode#print:}"
        exit 0
        ;;
    printfile:*)
        cat "${slb_mode#printfile:}"
        exit 0
        ;;
    script:*) exec "${slb_mode#script:}" "$@" ;;
    exec) slb_exec "$slb_tool" "$@" ;;
    sleep) exec sleep 2147483647 ;;
    *)
        echo "stub $slb_tool: unknown mode '$slb_mode'" >&2
        exit 2
        ;;
    esac
}
