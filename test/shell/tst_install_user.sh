#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# tst_install_user: what install.sh does around the build, and what uninstall.sh takes back, run from
# a copy in a scratch tree. cmake, slb-rebuild, sudo, su, pkexec, systemctl, kpackagetool6,
# kwriteconfig6 and the Qt tools are stubs first in PATH (checked before every start). The fake sudo
# runs the script's own root step as the test user, after checking that every folder it is to delete
# lies in the scratch tree; HOME and the XDG directories point into it.
#
# 1. The modules are built with the paths of the helper programs, before the root step. The modules
#    and the slb-probe of version 1.0.0 are removed with their empty parent folders; the module of
#    another widget next to them stays. The user service is written for this folder (with a space, a
#    quote, a percent sign and a dollar sign; systemd-analyze verifies it when it is there) and turned on.
# 2. When the modules cannot be built nothing is installed: no root step, no service, no widget.
#    The same when root is refused (the new modules are not switched to), and when the modules in Qt's
#    folder belong to a distribution package, which is named.
# 3. A user manager that does not answer gives a warning; the rest is installed.
# 4. uninstall.sh removes the service and the modules and keeps the other data of the user.
#
# Exit 0 = passed, 1 = failed, 77 = skipped (bash missing or running as root).

src=${SLB_SOURCE_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}
command -v bash >/dev/null 2>&1 || { echo "SKIP: bash not found"; exit 77; }
[ "$(id -u)" -ne 0 ] || { echo "SKIP: install.sh refuses to run as root"; exit 77; }

base=$(mktemp -d "${TMPDIR:-/tmp}/tst_install_user.XXXXXX") || exit 1
base=$(cd "$base" && pwd -P)
trap 'rm -rf "$base"' EXIT
failures=0
current=""
fail() {
    echo "FAIL [$current]: $*"
    failures=$((failures + 1))
}

tree=$base/tree
stubs=$base/stubs
log=$base/calls.log
qml=$base/sys/qt6/qml
ours=$qml/io/github/cir0cuit/superlaunchbox
libexec=$base/sys/libexec/superlaunchbox
data="$base/da ta\"%h\$x"
config=$base/config
service=superlaunchbox-rebuild.service
export STUB_BASE="$base"
mkdir -p "$tree/src/scripts" "$tree/package" "$stubs" "$base/home"
cp "$src/install.sh" "$src/uninstall.sh" "$tree/"
echo 'project(x)' >"$tree/CMakeLists.txt"
# The copies know only the scratch QML folder, not the usual ones of a real system.
sed -i "s#/usr/lib64/qt6/qml /usr/lib/qt6/qml .*#\"$qml\"#" "$tree/install.sh" "$tree/uninstall.sh"
if grep -q '/usr/lib64/qt6\|/usr/lib/qt6' "$tree/install.sh"; then
    echo "FAIL: install.sh names QML folders this test does not replace"
    exit 1
fi
# The passwordless sudo folders of uninstall.sh move into the scratch tree.
sed -i -e "s#^SUDOERS_DIR=.*#SUDOERS_DIR=\"$base/etc\"#" -e "s#^SUDOERS_STATE=.*#SUDOERS_STATE=\"$base/var\"#" "$tree/uninstall.sh"

cat >"$tree/src/scripts/slb-rebuild" <<'EOF'
#!/bin/bash
[ "$1" != --deps ] || { echo "install the packages"; exit 0; }
printf 'rebuild' >>"$STUB_BASE/calls.log"
printf ' [%s]' "$@" >>"$STUB_BASE/calls.log"
echo >>"$STUB_BASE/calls.log"
[ ! -e "$STUB_BASE/fail-rebuild" ] || exit 1
case " $* " in
    *" --hold "*) mkdir -p "$2/source"; echo "$2/builds/1" >"$2/held-build" ;;
esac
EOF
cat >"$stubs/cmake" <<'EOF'
#!/bin/bash
echo "cmake $1" >>"$STUB_BASE/calls.log"
case "$1" in
    -S) mkdir -p build; [ -f build/CMakeCache.txt ] || printf 'CMAKE_INSTALL_PREFIX:PATH=%s\nSLB_SYSTEM_DATADIR:PATH=%s\n' "$STUB_BASE/sys" "$STUB_BASE/sys/share" >build/CMakeCache.txt
        printf '%s\n' "$@" >"$STUB_BASE/configure-args" ;;
    --install) echo "$STUB_BASE/sys/share/x" >"$2/install_manifest.txt" ;;
esac
exit 0
EOF
# Folders to delete are the arguments after the seventh of the script ("$8" and on here).
cat >"$stubs/sudo" <<'EOF'
#!/bin/bash
echo "sudo" >>"$STUB_BASE/calls.log"
[ "$1" = sh ] && [ "$2" = -c ] || exit 1
[ ! -e "$STUB_BASE/refuse-root" ] || exit 1
if [ -e "$STUB_BASE/uninstalling" ]; then exit 0; fi
n=0
for a in "${@:5}"; do
    n=$((n + 1))
    if [ "$n" -gt 7 ]; then
        case "$a" in "$STUB_BASE"/sys/*) ;; *) echo "would delete $a" >>"$STUB_BASE/calls.log"; exit 1 ;; esac
    fi
done
script=$3
args=("${@:5}")
args[6]="$STUB_BASE/var"
exec sh -c "$script" sh "${args[@]}"
EOF
cat >"$stubs/systemctl" <<'EOF'
#!/bin/bash
echo "systemctl $*" >>"$STUB_BASE/calls.log"
[ ! -e "$STUB_BASE/no-manager" ]
EOF
# shellcheck disable=SC2016 # expanded by the stub
printf '#!/bin/sh\necho "kpackagetool6 $3" >>"$STUB_BASE/calls.log"\n' >"$stubs/kpackagetool6"
printf '#!/bin/sh\necho "%s"\n' "$qml" >"$stubs/qtpaths6"
for tool in su pkexec busctl; do printf '#!/bin/sh\nexit 1\n' >"$stubs/$tool"; done
cat >"$stubs/rpm" <<'EOF'
#!/bin/bash
if [ -e "$STUB_BASE/packaged" ]; then echo superlaunchbox-package; else echo "file ${!#} is not owned by any package"; exit 1; fi
EOF
for tool in dpkg pacman; do printf '#!/bin/sh\nexit 1\n' >"$stubs/$tool"; done
for tool in make c++ pkg-config kwriteconfig6 kreadconfig6 qmake6 qtpaths qmake; do printf '#!/bin/sh\nexit 0\n' >"$stubs/$tool"; done
chmod +x "$stubs"/*

start() { # script, arguments; the exit code in $rc
    : >"$log"
    (cd "$tree" && PATH="$stubs:$PATH" && [ "$(command -v sudo)" = "$stubs/sudo" ] && [ "$(command -v systemctl)" = "$stubs/systemctl" ] \
        && env HOME="$base/home" XDG_DATA_HOME="$data" XDG_CONFIG_HOME="$config" XDG_CACHE_HOME="$base/cache" XDG_STATE_HOME="$base/state" \
            USER=tester bash "./$1" >"$base/out.txt" 2>&1)
    rc=$?
}
old_version() { # what 1.0.0 left behind
    mkdir -p "$ours/core" "$ours/shortcuts" "$libexec" "$tree/build/qml/old" "$base/sys/share"
    : >"$ours/core/libslb_core.so"
    : >"$ours/shortcuts/libslb_shortcuts.so"
    : >"$libexec/slb-probe"
    : >"$libexec/slb-run"
    printf '%s\n' "$ours/core/libslb_core.so" "$libexec/slb-probe" "$libexec/slb-run" >"$tree/build/install_manifest.txt"
}

current="update from 1.0.0"
old_version
mkdir -p "$qml/io/github/cir0cuit/otherwidget"
start install.sh
[ "$rc" -eq 0 ] || fail "exit code $rc: $(cat "$base/out.txt")"
if [ -e "$ours" ] || [ ! -d "$qml/io/github/cir0cuit/otherwidget" ]; then fail "modules of 1.0.0 or of another widget: $(find "$qml")"; fi
if [ -e "$libexec/slb-probe" ] || [ ! -e "$libexec/slb-run" ]; then fail "old programs: $(ls "$libexec")"; fi
[ ! -e "$tree/build/qml" ] || fail "the old modules stayed in build/"
grep -qxF "rebuild [--root] [$data/superlaunchbox/modules] [--from] [.] [--hold] [--cmake-arg] [-DCMAKE_INSTALL_PREFIX=$base/sys] [--cmake-arg] [-DSLB_SYSTEM_DATADIR=$base/sys/share]" "$log" \
    || fail "slb-rebuild was not started as expected: $(cat "$log")"
grep -qxF -- "-DSLB_BUILD_MODULES=OFF" "$base/configure-args" || fail "the modules are part of the system build"
order=$(sed -n 's/^rebuild.*\[--hold\].*/build/p; s/^rebuild.*\[--activate\]$/switch/p; s/^sudo$/root/p; s/^kpackagetool6 .*install$/widget/p' "$log" | tr '\n' ' ')
[ "$order" = "build root switch " ] || [ "$order" = "build root switch widget " ] || fail "order: $order"
grep -qxF "systemctl --user daemon-reload" "$log" || fail "the user manager was not told about the service"
grep -q 'other users of this computer' "$base/out.txt" || fail "no note for the other users"
grep -qxF "systemctl --user enable $service" "$log" || fail "the service was not turned on"
unit=$config/systemd/user/$service
grep -qxF "ExecStart=/bin/bash \"$base/da ta\\\"%%h\$\$x/superlaunchbox/modules/source/src/scripts/slb-rebuild\" --root \"$base/da ta\\\"%%h\$\$x/superlaunchbox/modules\"" "$unit" \
    || fail "ExecStart: $(grep ExecStart "$unit")"
grep -qxF "WantedBy=plasma-plasmashell.service" "$unit" || fail "WantedBy: $(cat "$unit")"
if command -v systemd-analyze >/dev/null 2>&1; then
    problems=$(env HOME="$base/home" XDG_RUNTIME_DIR="$base" systemd-analyze --user verify "$unit" 2>&1 | grep -F "$service")
    [ -z "$problems" ] || fail "systemd-analyze: $problems"
fi

current="a second run"
start install.sh
[ "$rc" -eq 0 ] || fail "exit code $rc: $(cat "$base/out.txt")"
if grep -q 'Removed' "$base/out.txt"; then fail "something was removed: $(cat "$base/out.txt")"; fi

current="the modules cannot be built"
rm -rf "$config" "$tree/build"
old_version
: >"$base/fail-rebuild"
start install.sh
[ "$rc" -eq 1 ] || fail "exit code $rc"
if grep -q '^sudo\|^systemctl\|^kpackagetool6' "$log" || [ -e "$config/systemd" ] || [ ! -e "$ours/core/libslb_core.so" ]; then
    fail "something was installed or removed: $(cat "$log")"
fi
rm "$base/fail-rebuild"

current="root refused"
: >"$base/refuse-root"
start install.sh
[ "$rc" -eq 1 ] || fail "exit code $rc"
if grep -q 'activate\|^systemctl\|^kpackagetool6' "$log" || [ ! -e "$ours/core/libslb_core.so" ]; then fail "went on: $(cat "$log")"; fi
rm -rf "$ours" "$libexec/slb-probe"
mkdir -p "$tree/build/src"
printf '#!/bin/sh\necho "slb-root-helper 2"\n' >"$tree/build/src/slb-root-helper"
printf '#!/bin/sh\necho "slb-root-helper 1"\n' >"$libexec/slb-root-helper"
chmod +x "$tree/build/src/slb-root-helper" "$libexec/slb-root-helper"
echo "set(SLB_LIBEXEC_DIR_INSTALLED \"$libexec\")" >"$tree/build/helper-dir.cmake"
current="root refused, other helper programs installed"
start install.sh
[ "$rc" -eq 1 ] || fail "exit code $rc"
current="root refused, the helper programs are there"
cp "$tree/build/src/slb-root-helper" "$libexec/slb-root-helper"
start install.sh
[ "$rc" -eq 0 ] || fail "exit code $rc: $(cat "$base/out.txt")"
grep -q '\[--activate\]$' "$log" || fail "not switched"
grep -q '^kpackagetool6' "$log" || fail "the widget was not installed"
rm "$base/refuse-root"
rm -rf "$config" "$tree/build"
old_version

current="modules of a distribution package"
: >"$base/packaged"
start install.sh
[ "$rc" -eq 1 ] || fail "exit code $rc"
if grep -q '^sudo\|activate' "$log" || [ ! -e "$ours/core/libslb_core.so" ]; then fail "went on: $(cat "$log")"; fi
grep -q 'the package superlaunchbox-package has installed' "$base/out.txt" || fail "the package was not named: $(cat "$base/out.txt")"
rm "$base/packaged"

current="no user manager"
: >"$base/no-manager"
start install.sh
[ "$rc" -eq 0 ] || fail "exit code $rc: $(cat "$base/out.txt")"
grep -q "^warning: $service could not be turned on" "$base/out.txt" || fail "no warning"
grep -q '^kpackagetool6' "$log" || fail "the widget was not installed"
rm "$base/no-manager"

current="uninstall"
mkdir -p "$config/systemd/user/plasma-plasmashell.service.wants" "$data/superlaunchbox/prefixes/p"
ln -s "../$service" "$config/systemd/user/plasma-plasmashell.service.wants/$service"
: >"$base/uninstalling"
start uninstall.sh
[ "$rc" -eq 0 ] || fail "exit code $rc: $(cat "$base/out.txt")"
if [ -n "$(find "$config/systemd" -name "$service")" ] || [ -d "$config/systemd/user/plasma-plasmashell.service.wants" ]; then
    fail "the service stayed: $(find "$config/systemd")"
fi
if [ -e "$data/superlaunchbox/modules" ] || [ ! -d "$data/superlaunchbox/prefixes/p" ]; then fail "data: $(find "$data")"; fi
grep -qxF "systemctl --user disable --now $service" "$log" || fail "the service was not turned off"

if [ "$failures" -gt 0 ]; then
    echo "$failures failure(s)"
    exit 1
fi
echo "PASS"
exit 0
