#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# tst_slbrun: the terminal wrapper slb-run, run under /bin/sh and, when installed, under dash and
# busybox sh (otherwise a logged skip for that shell).
#
# Usage: tst_slbrun.sh <path of slb-run>
#
# Every run happens in a scratch run directory below $TMPDIR, in a new session (setsid), so the
# hold prompt can never read from a real terminal: it falls back to standard input, which the
# test feeds. Covered: launch.sh exiting 0 / 3 / 255; hold never | always | onerror with the
# actions prompt and shell; nohold; the contents of started / status / held and that no .tmp
# file is left behind; invalid and foreign-owned run directories → 127; translated msg.* files
# with @CODE@ / @SIGNAL@; SIGHUP during launch.sh → closed, no prompt.
#
# Exit 0 = passed, 1 = failed, 77 = skipped (setsid missing).

slbrun=${1-}
if [ -z "$slbrun" ] || [ ! -f "$slbrun" ]; then
    echo "usage: tst_slbrun.sh <slb-run>" >&2
    exit 1
fi
if ! command -v setsid >/dev/null 2>&1; then
    echo "SKIP: setsid not found (needed to keep the hold prompt away from a real terminal)"
    exit 77
fi

base=${TMPDIR:-/tmp}/tst_slbrun.$$
rm -rf "$base"
mkdir -p "$base" || exit 1
chmod 700 "$base"
trap 'rm -rf "$base"' EXIT

failures=0
checks=0
n=0

fail() {
    failures=$((failures + 1))
    printf 'FAIL [%s] %s\n' "$current" "$1"
}

check() { # check DESCRIPTION COMMAND...
    checks=$((checks + 1))
    desc=$1
    shift
    if ! "$@"; then
        fail "$desc"
    fi
}

contains() { # contains FILE TEXT
    grep -F -- "$2" "$1" >/dev/null 2>&1
}

# newdir LAUNCH-BODY [HOLD] [ACTION]: a fresh run directory with launch.sh, hold and holdaction
newdir() {
    n=$((n + 1))
    d=$base/run$n
    mkdir "$d" && chmod 700 "$d"
    printf '%s\n' "$1" >"$d/launch.sh"
    if [ -n "${2-}" ]; then printf '%s\n' "$2" >"$d/hold"; fi
    if [ -n "${3-}" ]; then printf '%s\n' "$3" >"$d/holdaction"; fi
}

# run INPUT: slb-run in $d with INPUT on stdin; sets rc and writes $d.out
run() {
    printf '%b' "$1" | SHELL=/bin/sh setsid -w $sh "$slbrun" "$d" >"$d.out" 2>&1
    rc=$?
}

started_ok() {
    grep -E '^[0-9]+ [0-9]+$' "$d/started" >/dev/null 2>&1
}

status_is() {
    [ "$(cat "$d/status" 2>/dev/null)" = "$1" ]
}

no_tmp() {
    ! ls "$d"/*.tmp >/dev/null 2>&1
}

suite() {
    # ---- hold never
    current="$sh: never, exit 3"
    newdir 'exit 3' never prompt
    run ''
    check "exit code 3 (got $rc)" [ "$rc" -eq 3 ]
    check "status 3" status_is 3
    check "started written" started_ok
    check "no hold prompt" eval '! contains "$d.out" "[Super Launchbox]"'
    check "held not created" [ ! -e "$d/held" ]
    check "no .tmp left" no_tmp

    # ---- hold onerror, success: closes without prompt
    current="$sh: onerror, exit 0"
    newdir 'exit 0' onerror prompt
    run ''
    check "exit code 0 (got $rc)" [ "$rc" -eq 0 ]
    check "status 0" status_is 0
    check "no prompt" eval '! contains "$d.out" "[Super Launchbox]"'
    check "held not created" [ ! -e "$d/held" ]

    # ---- hold onerror, failure: prompt, Enter closes
    current="$sh: onerror, exit 3"
    newdir 'echo program-output; exit 3' onerror prompt
    run '\n'
    check "exit code 3 (got $rc)" [ "$rc" -eq 3 ]
    check "program output shown" contains "$d.out" "program-output"
    check "fallback failure text" contains "$d.out" "[Super Launchbox] Failed with exit code 3."
    check "press text" contains "$d.out" "Press Enter to close."
    check "held created" [ -f "$d/held" ]
    check "held is empty" [ ! -s "$d/held" ]

    # ---- hold always, success
    current="$sh: always, exit 0"
    newdir 'exit 0' always prompt
    run '\n'
    check "exit code 0 (got $rc)" [ "$rc" -eq 0 ]
    check "finished text" contains "$d.out" "[Super Launchbox] Finished (exit code 0)."
    check "held created" [ -f "$d/held" ]

    # ---- killed (255) and signals (> 128)
    current="$sh: always, exit 255"
    newdir 'exit 255' always prompt
    run '\n'
    check "exit code 255 (got $rc)" [ "$rc" -eq 255 ]
    check "killed text" contains "$d.out" "[Super Launchbox] Killed (exit code 255)."
    check "status 255" status_is 255

    current="$sh: always, exit 130"
    newdir 'exit 130' always prompt
    run '\n'
    check "exit code 130 (got $rc)" [ "$rc" -eq 130 ]
    check "signal text" contains "$d.out" "[Super Launchbox] Exit code 130 (signal 2)."

    # ---- translated messages, @CODE@ and @SIGNAL@ replaced
    current="$sh: translated messages"
    newdir 'exit 3' always prompt
    printf '%s\n' 'Fehler mit Code @CODE@.' >"$d/msg.fail"
    printf '%s\n' 'Eingabetaste schliesst.' >"$d/msg.press"
    run '\n'
    check "translated failure" contains "$d.out" "[Super Launchbox] Fehler mit Code 3."
    check "translated press" contains "$d.out" "Eingabetaste schliesst."
    newdir 'exit 137' always prompt
    printf '%s\n' 'Signal @SIGNAL@ / Code @CODE@' >"$d/msg.signal"
    run '\n'
    check "translated signal" contains "$d.out" "[Super Launchbox] Signal 9 / Code 137"

    # ---- hold action shell: an interactive shell takes over the window
    current="$sh: always, shell"
    newdir 'exit 4' always shell
    run 'echo shell-ran-here\nexit 6\n'
    check "shell text" contains "$d.out" "Type exit to close this window."
    check "shell ran" contains "$d.out" "shell-ran-here"
    check "shell exit code is the window's (got $rc)" [ "$rc" -eq 6 ]
    check "held created" [ -f "$d/held" ]
    check "status keeps the program's code" status_is 4

    # ---- nohold: RunTracker asked to skip the hold (user Stop)
    current="$sh: nohold"
    newdir 'exit 3' always prompt
    : >"$d/nohold"
    run ''
    check "exit code 3 (got $rc)" [ "$rc" -eq 3 ]
    check "no prompt" eval '! contains "$d.out" "[Super Launchbox]"'
    check "held not created" [ ! -e "$d/held" ]

    # ---- invalid hold values fall back to never / prompt
    current="$sh: invalid hold"
    newdir 'exit 3' 'sometimes' 'dance'
    run ''
    check "exit code 3 (got $rc)" [ "$rc" -eq 3 ]
    check "no prompt" eval '! contains "$d.out" "[Super Launchbox]"'
    current="$sh: missing hold files"
    newdir 'exit 2'
    run ''
    check "exit code 2 (got $rc)" [ "$rc" -eq 2 ]

    # ---- SIGHUP while launch.sh runs: closed, no prompt even with hold always
    current="$sh: SIGHUP"
    newdir 'kill -HUP $PPID; exit 0' always prompt
    run ''
    check "exit code 0 (got $rc)" [ "$rc" -eq 0 ]
    check "closed created" [ -f "$d/closed" ]
    check "status 0" status_is 0
    check "no prompt" eval '! contains "$d.out" "[Super Launchbox]"'
    check "held not created" [ ! -e "$d/held" ]

    # ---- launch.sh cannot exec its command: 127 passes through
    current="$sh: exec failure"
    newdir 'exec /nonexistent/slb-test-program' never prompt
    run ''
    check "exit code 127 (got $rc)" [ "$rc" -eq 127 ]
    check "status 127" status_is 127

    # ---- invalid run directories → 127
    current="$sh: invalid run directories"
    for bad in '' 'relative/dir' "$base/missing" / "$base"; do
        printf '' | setsid -w $sh "$slbrun" "$bad" >"$base/bad.out" 2>&1
        brc=$?
        check "'$bad' → 127 (got $brc)" [ "$brc" -eq 127 ]
        check "'$bad' message" contains "$base/bad.out" "slb-run: invalid run directory"
    done
    printf '' | setsid -w $sh "$slbrun" >"$base/bad.out" 2>&1
    brc=$?
    check "no argument → 127 (got $brc)" [ "$brc" -eq 127 ]
    # a directory without launch.sh
    n=$((n + 1))
    mkdir "$base/run$n"
    printf '' | setsid -w $sh "$slbrun" "$base/run$n" >"$base/bad.out" 2>&1
    brc=$?
    check "no launch.sh → 127 (got $brc)" [ "$brc" -eq 127 ]
    # a directory owned by someone else (root-owned /etc has no launch.sh, but -O fails first)
    if [ "$(id -u)" -ne 0 ]; then
        printf '' | setsid -w $sh "$slbrun" /etc >"$base/bad.out" 2>&1
        brc=$?
        check "foreign-owned → 127 (got $brc)" [ "$brc" -eq 127 ]
    fi
}

ran=0
for candidate in "/bin/sh" "dash" "busybox sh"; do
    set -- $candidate
    if [ "$1" = /bin/sh ] || command -v "$1" >/dev/null 2>&1; then
        sh=$candidate
        suite
        ran=$((ran + 1))
        echo "ran the suite under: $candidate"
    else
        echo "SKIP: $candidate not installed"
    fi
done

echo "$checks checks under $ran shell(s), $failures failed"
[ "$failures" -eq 0 ] || exit 1
exit 0
