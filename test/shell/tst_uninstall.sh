#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# tst_uninstall: the run-at-login and passwordless sudo parts of uninstall.sh, run on a copy of the
# script in a scratch tree. Nothing of the system is touched: kpackagetool6, sudo, su, pkexec,
# systemctl, busctl and kwriteconfig6 are stubs first in PATH
# (checked before every start of the script); the fake sudo runs the script's real root step as the test user, but only with the targets inside the
# scratch tree and the sudoers targets; the copy's sudoers directory and status directory are
# moved into the scratch tree; HOME and the XDG directories point into it.
#
# The scratch build directory names a helper directory in the scratch tree. Three generated
# login units: a terminal-mode unit whose ExecStart= runs slb-run from that directory, a
# background unit, and a unit whose login directory holds a script that names a helper.
#
# 1. --keep-login-units: the helper directory is removed; the two units that need it are marked
#    as failing at every login and kept, the script says how to remove them, the background
#    unit is listed without a mark.
# 2. The root step fails (helpers still there): no unit is marked; all keep running; the script
#    says the system part is still installed and exits 1. The same when only a removal inside the
#    root step fails. After a complete removal it ends with "Done." and exits 0.
# 3. Interactive (python3 provides the terminal): "no" to removing all, "yes" to removing only
#    those that no longer work → exactly those two units, their .wants links and login
#    directories are removed; the background unit stays.
# 4. --remove-login-units: every unit and login directory is removed.
# 5. Passwordless sudo, kept by default (no terminal): the helper rules carrying the marker are
#    removed with their status files (and a stale status file), a hand-made rule of the same name
#    pattern is kept and named, the account-wide rule and its status file stay, the script says
#    how to remove it later. The stop rule's status file goes; copies of rule files removed on
#    the Security page stay and are named. 6. --remove-account-sudo removes the account rule and
#    the empty status directory. 7. The same without the status file; another user's account-wide
#    rule stays and is named.
#
# Exit 0 = passed, 1 = failed, 77 = skipped (bash missing or running as root).

src=${SLB_SOURCE_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}
if ! command -v bash >/dev/null 2>&1; then
    echo "SKIP: bash not found"
    exit 77
fi
if [ "$(id -u)" -eq 0 ]; then
    echo "SKIP: uninstall.sh refuses to run as root"
    exit 77
fi

base=$(mktemp -d "${TMPDIR:-/tmp}/tst_uninstall.XXXXXX") || exit 1
base=$(cd "$base" && pwd -P) # uninstall.sh resolves the helper directory
trap 'chmod -R u+w "$base"; rm -rf "$base"' EXIT
failures=0

fail() {
    echo "FAIL [$current]: $*"
    failures=$((failures + 1))
}

# Stubs: everything that could reach the system or the user's session.
mkdir -p "$base/stubs"
for tool in kpackagetool6 su pkexec systemctl busctl kwriteconfig6; do
    cat > "$base/stubs/$tool" <<EOF
#!/bin/sh
echo "$tool \$*" >> "$base/calls.log"
[ "$tool" = busctl ] && exit 1
exit 0
EOF
done
# The root step: the script's own root shell, with only the targets inside the scratch tree and
# the sudoers ones ("h:", "a:<uid>", "n:<uid>"); the directories it is given must be the scratch ones (below).
cat > "$base/stubs/sudo" <<'EOF'
#!/bin/bash
echo "sudo" >> "$TST_BASE/calls.log"
[ -e "$TST_BASE/root-fails" ] && exit 1
[ "$1" = sh ] && [ "$2" = -c ] || exit 0
script=$3
shift 3
args=("$1" "$2" "$3" "$4")
shift 4
for a in "$@"; do
    case "$a" in
        h:* | a:* | n:* | [fde]:"$TST_BASE"/*) args+=("$a"); echo "target $a" >> "$TST_BASE/calls.log" ;;
    esac
done
case "${args[2]}" in "$TST_BASE"/*) ;; *) echo "sudoers directory outside the scratch tree" >&2; exit 1 ;; esac
case "${args[3]}" in "$TST_BASE"/*) ;; *) echo "status directory outside the scratch tree" >&2; exit 1 ;; esac
exec sh -c "$script" "${args[@]}"
EOF
TST_BASE="$base"
export TST_BASE
# uninstall.sh starts only when sudo is the stub.
cat > "$base/stubs/run-guarded" <<'EOF'
#!/bin/sh
[ "$(command -v sudo)" = "$TST_BASE/stubs/sudo" ] && exec bash "$@"
echo "sudo is not the stub" >&2
exit 99
EOF
chmod +x "$base/stubs/"*

# The script copy with a build directory that installed to the scratch prefix.
mkdir -p "$base/tree/build"
sed -e "s#^SUDOERS_DIR=.*#SUDOERS_DIR=\"$base/etc/sudoers.d\"#" \
    -e "s#^SUDOERS_STATE=.*#SUDOERS_STATE=\"$base/var/lib/superlaunchbox\"#" \
    "$src/uninstall.sh" > "$base/tree/uninstall.sh"
for v in "SUDOERS_DIR=\"$base/etc/sudoers.d\"" "SUDOERS_STATE=\"$base/var/lib/superlaunchbox\""; do
    grep -qxF "$v" "$base/tree/uninstall.sh" || { echo "FAIL: uninstall.sh has no ${v%%=*}= line to move"; exit 1; }
done
cat > "$base/tree/build/CMakeCache.txt" <<EOF
CMAKE_INSTALL_PREFIX:PATH=$base/prefix
CMAKE_INSTALL_LIBEXECDIR:PATH=libexec
SLB_SYSTEM_DATADIR:PATH=$base/prefix/share
EOF

helper="$base/prefix/libexec/superlaunchbox"
units="$base/config/systemd/user"
login="$base/state/superlaunchbox/tok00001/login"
term=app-superlaunchbox-tok00001_aaaaaaaaaaaa.service
back=app-superlaunchbox-tok00001_bbbbbbbbbbbb.service
script=app-superlaunchbox-tok00001_cccccccccccc.service

setup() {
    [ -d "$helper" ] && chmod 755 "$helper"
    rm -rf "${base:?}/config" "$base/state" "$base/prefix" "$base/root-fails" "$base/calls.log" "${base:?}/etc" "${base:?}/var"
    mkdir -p "$helper" "$units/default.target.wants" "$login/aaaaaaaaaaaa" "$login/bbbbbbbbbbbb" \
        "$login/cccccccccccc" "$base/home" "$base/data" "$base/cache"
    : > "$helper/slb-run"
    : > "$helper/slb-root-helper"
    printf '# Generated by Super Launchbox\n[Service]\nExecStart="/usr/bin/konsole" "-e" "%s/slb-run" "%s/aaaaaaaaaaaa"\n' \
        "$helper" "$login" > "$units/$term"
    printf '# Generated by Super Launchbox\n[Service]\nExecStart="/home/alice/bin/indexer" "--watch"\n' > "$units/$back"
    printf '# Generated by Super Launchbox\n[Service]\nExecStart="/bin/sh" "%s/cccccccccccc/chain.sh"\n' "$login" > "$units/$script"
    printf '#!/bin/sh\nexec "%s/slb-root-helper" --run step\n' "$helper" > "$login/cccccccccccc/chain.sh"
    : > "$login/bbbbbbbbbbbb/output.log"
    printf '[ItemEditor]\nshowAdvanced=true\n' > "$base/config/superlaunchbox-ui.conf"
    for u in "$term" "$back" "$script"; do
        ln -s "../$u" "$units/default.target.wants/$u"
    done
}

run() {
    env PATH="$base/stubs:$PATH" HOME="$base/home" XDG_CONFIG_HOME="$base/config" \
        XDG_STATE_HOME="$base/state" XDG_DATA_HOME="$base/data" XDG_CACHE_HOME="$base/cache" \
        run-guarded "$base/tree/uninstall.sh" "$@"
}

has_line() {
    grep -qxF -- "$2" "$1" || fail "output has no line '$2'"
}

ends_done() { # $1 = exit status
    [ "$1" -eq 0 ] || fail "exit status $1 after a complete removal"
    has_line "$base/out" "Done. Restart plasmashell: systemctl --user restart plasma-plasmashell.service"
}

ends_incomplete() { # $1 = exit status
    [ "$1" -eq 1 ] || fail "exit status $1, not 1, although the system part is still installed"
    grep -q 'Done\.' "$base/out" && fail "'Done.' although the system part is still installed"
    grep -qF 'Run uninstall.sh again' "$base/out" || fail "the script does not say to run it again"
}

# 1. Kept: the units that need the removed helpers are marked.
current="keep"
setup
run --keep-login-units --keep-shortcuts < /dev/null > "$base/out" 2>&1
ends_done $?
[ -e "$helper" ] && fail "the helper directory was not removed by the root step"
has_line "$base/out" "3 item(s) are set to run at login:"
has_line "$base/out" "  $term (fails at every login: its helper program was removed)"
has_line "$base/out" "  $script (fails at every login: its helper program was removed)"
has_line "$base/out" "  $back"
has_line "$base/out" "The others keep running at login without the widget."
has_line "$base/out" "Kept. The 2 marked above fail at every login until you remove them:"
for u in "$term" "$back" "$script"; do
    [ -f "$units/$u" ] || fail "$u was removed"
done
grep -q '^systemctl' "$base/calls.log" && fail "systemctl was called although every unit is kept"
[ -e "$base/config/superlaunchbox-ui.conf" ] && fail "superlaunchbox-ui.conf (Show Advanced Settings) was not removed"
[ "$failures" -eq 0 ] || cat "$base/out"

# 2. The root step failed: the helpers are still there, nothing is marked.
current="root step failed"
before=$failures
setup
: > "$base/root-fails"
run --keep-login-units --keep-shortcuts < /dev/null > "$base/out" 2>&1
ends_incomplete $?
[ -e "$helper/slb-run" ] || fail "the helper directory is gone"
grep -q 'fails at every login' "$base/out" && fail "a unit is marked although the helpers are still installed"
has_line "$base/out" "They keep running at login without the widget."
has_line "$base/out" "Kept. To remove them later: uninstall.sh --remove-login-units"
[ "$failures" -eq "$before" ] || cat "$base/out"

current="a removal inside the root step failed"
before=$failures
setup
chmod 555 "$helper" # its files cannot be deleted
run --keep-login-units --keep-shortcuts < /dev/null > "$base/out" 2>&1
ends_incomplete $?
[ -e "$helper/slb-run" ] || fail "the helper directory is gone"
grep -q 'fails at every login' "$base/out" && fail "a unit is marked although the helpers are still installed"
[ "$failures" -eq "$before" ] || cat "$base/out"

# 3. Interactive: remove all? no; remove only those that no longer work? yes.
current="remove broken only"
before=$failures
if command -v python3 >/dev/null 2>&1; then
    setup
    # A terminal for the questions: python's pty answers each "[y/N]" prompt in turn.
    env PATH="$base/stubs:$PATH" HOME="$base/home" XDG_CONFIG_HOME="$base/config" \
        XDG_STATE_HOME="$base/state" XDG_DATA_HOME="$base/data" XDG_CACHE_HOME="$base/cache" \
        python3 -I -c '
import os, pty, sys
answers = [b"n\n", b"y\n"]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("run-guarded", ["run-guarded"] + sys.argv[1:])
out = b""
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
    if out.count(b"[y/N]") > 2 - len(answers) and answers:
        os.write(fd, answers.pop(0))
sys.stdout.buffer.write(out)
sys.exit(os.waitpid(pid, 0)[1] != 0)
' "$base/tree/uninstall.sh" --keep-shortcuts > "$base/out" 2>&1
    for u in "$term" "$script"; do
        [ -e "$units/$u" ] && fail "$u was kept"
        [ -L "$units/default.target.wants/$u" ] && fail "the .wants link of $u was kept"
    done
    [ -f "$units/$back" ] || fail "$back was removed"
    [ -L "$units/default.target.wants/$back" ] || fail "the .wants link of $back was removed"
    [ -d "$login/aaaaaaaaaaaa" ] && fail "the login directory of $term was kept"
    [ -d "$login/cccccccccccc" ] && fail "the login directory of $script was kept"
    [ -f "$login/bbbbbbbbbbbb/output.log" ] || fail "the login directory of $back was removed"
    grep -q "^systemctl --user disable -- $term $script\$" "$base/calls.log" \
        || fail "systemctl disable was not called with exactly the two failing units"
    grep -q 'Removed the 2 that no longer work' "$base/out" || fail "no message about the removed units"
    [ "$failures" -eq "$before" ] || { cat "$base/out"; cat "$base/calls.log"; }
else
    echo "note: python3 not found - the interactive case is skipped"
fi

# 4. Remove all.
current="remove all"
before=$failures
setup
run --remove-login-units --keep-shortcuts < /dev/null > "$base/out" 2>&1
for u in "$term" "$back" "$script"; do
    [ -e "$units/$u" ] && fail "$u was kept"
    [ -L "$units/default.target.wants/$u" ] && fail "the .wants link of $u was kept"
done
[ -d "$login" ] && fail "the login directories were kept"
has_line "$base/out" "Removed. Items started at this login keep running until they end or you log out."
[ "$failures" -eq "$before" ] || cat "$base/out"

# 5. Passwordless sudo: the helper rules go, and with them every user's choice and approved
#    programs; the account-wide rule stays unless asked.
uid=$(id -u)
rules="$base/etc/sudoers.d"
status="$base/var/lib/superlaunchbox"
sudo_setup() {
    mkdir -p "$rules" "$status"
    for u in 1000 1001; do
        printf '# superlaunchbox-sudoers-marker: helper %s\n#%s ALL=(root) NOPASSWD: %s/slb-root-helper-nopasswd\n' "$u" "$u" "$helper" \
            > "$rules/90-superlaunchbox-helper-$u"
        echo '{}' > "$status/sudoers-helper-$u.json"
        echo any > "$status/sudo-mode-$u"
        echo 'superlaunchbox-sudo-approved 1' > "$status/sudo-approved-$u"
        : > "$status/.approvals-lock-$u"
    done
    echo approved > "$status/sudo-mode-$uid" # a choice without a rule
    echo '{}' > "$status/sudoers-helper-1003.json" # its rule was deleted by hand
    printf 'bob ALL=(root) NOPASSWD: %s/slb-root-helper\n' "$helper" > "$rules/90-superlaunchbox-helper-1002"
    printf '# superlaunchbox-sudoers-marker: account %s\n#%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$uid" "$uid" \
        > "$rules/90-superlaunchbox-account-$uid"
    echo '{}' > "$status/sudoers-account-$uid.json"
    echo '{"kind":"polkit-stop-rule"}' > "$status/polkit-stop-rule.json"
}
current="sudo rules kept"
before=$failures
setup
sudo_setup
mkdir -p -m 0700 "$status/removed-sudoers"
echo 'alice ALL=(ALL) NOPASSWD: ALL' > "$status/removed-sudoers/alice-nopasswd-20231114T221320Z"
run --keep-login-units --keep-shortcuts < /dev/null > "$base/out" 2>&1
[ -e "$status/polkit-stop-rule.json" ] && fail "the stop rule's status file was kept"
[ -f "$status/removed-sudoers/alice-nopasswd-20231114T221320Z" ] || fail "a copy of a removed rule file was deleted"
grep -qF "kept $status/removed-sudoers" "$base/out" || fail "the kept copies of removed rule files are not named"
for u in 1000 1001; do
    [ -e "$rules/90-superlaunchbox-helper-$u" ] && fail "the helper rule of $u was kept"
    [ -e "$status/sudoers-helper-$u.json" ] && fail "the helper status of $u was kept"
done
[ -e "$status/sudoers-helper-1003.json" ] && fail "the stale helper status was kept"
for f in sudo-mode-1000 sudo-mode-1001 "sudo-mode-$uid" sudo-approved-1000 sudo-approved-1001 .approvals-lock-1000 .approvals-lock-1001; do
    [ -e "$status/$f" ] && fail "$f was kept although the passwordless helper is gone"
done
[ -f "$rules/90-superlaunchbox-helper-1002" ] || fail "the hand-made rule without the marker was removed"
grep -qF "$rules/90-superlaunchbox-helper-1002" "$base/out" || fail "the hand-made rule is not named"
[ -f "$rules/90-superlaunchbox-account-$uid" ] || fail "the account rule was removed without asking"
[ -f "$status/sudoers-account-$uid.json" ] || fail "the account status was removed"
has_line "$base/out" "Kept. To remove it later: uninstall.sh --remove-account-sudo,"
grep -q 'whole account of' "$base/out" && fail "the caller's own rule is named twice"
grep -q "^target a:" "$base/calls.log" && fail "the root step was asked to remove the account rule"
grep -q "^target h:" "$base/calls.log" || fail "the root step was not asked to remove the helper rules"
[ "$failures" -eq "$before" ] || { cat "$base/out"; cat "$base/calls.log"; }

# 6. --remove-account-sudo: the account rule, its status file and the empty status directory go.
current="sudo rules removed"
before=$failures
setup
sudo_setup
rm -f "$rules/90-superlaunchbox-helper-1002"
run --keep-login-units --keep-shortcuts --remove-account-sudo < /dev/null > "$base/out" 2>&1
[ -e "$rules/90-superlaunchbox-account-$uid" ] && fail "the account rule was kept"
[ -e "$status" ] && fail "the status directory was kept"
has_line "$base/out" "It will be removed with the system part."
has_line "$base/out" "  removed $rules/90-superlaunchbox-account-$uid (sudo asks for your password again)"
[ "$failures" -eq "$before" ] || { cat "$base/out"; cat "$base/calls.log"; }

# 7. The same with /var/lib cleaned (no status file), and a rule of another user.
current="sudo rule without its status file"
before=$failures
other=$((uid + 1))
setup
sudo_setup
rm -rf "$status"
printf '# superlaunchbox-sudoers-marker: account %s\n#%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$other" "$other" \
    > "$rules/90-superlaunchbox-account-$other"
printf 'bob ALL=(ALL:ALL) NOPASSWD: ALL\n' > "$rules/90-superlaunchbox-account-$((uid + 2))"
run --keep-login-units --keep-shortcuts --remove-account-sudo < /dev/null > "$base/out" 2>&1
ends_done $?
[ -e "$rules/90-superlaunchbox-account-$uid" ] && fail "the account rule was kept"
has_line "$base/out" "  removed $rules/90-superlaunchbox-account-$uid (sudo asks for your password again)"
[ -f "$rules/90-superlaunchbox-account-$other" ] || fail "the account rule of another user was removed"
has_line "$base/out" "        to turn it off, delete $rules/90-superlaunchbox-account-$other as root"
[ "$(grep -c 'whole account of' "$base/out")" -eq 1 ] || fail "not exactly the one rule left is named"
# Without the option it is kept, and named because the script did not ask about it.
setup
sudo_setup
rm -rf "$status"
run --keep-login-units --keep-shortcuts < /dev/null > "$base/out" 2>&1
[ -f "$rules/90-superlaunchbox-account-$uid" ] || fail "the account rule was removed without asking"
has_line "$base/out" "        to turn it off, delete $rules/90-superlaunchbox-account-$uid as root"
[ "$failures" -eq "$before" ] || { cat "$base/out"; cat "$base/calls.log"; }

if [ "$failures" -gt 0 ]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "ok: uninstall.sh login unit and passwordless sudo handling"
exit 0
