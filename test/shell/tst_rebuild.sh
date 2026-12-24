#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# tst_rebuild: src/scripts/slb-rebuild, with cmake, ldd and the compiler as stubs first in PATH and
# "Qt" and "KDE" libraries that are text files in a scratch folder. The stub of ldd says "undefined
# symbol" for a module built with other library contents once the file $base/strict exists.
#
#  1. --from: copies the source, keeps the CMake options, builds and records the build in status.ini
#     (a path with a space and an umlaut).          2. Nothing changed: no build.
#  3. A library with other content and an old date: a build; the build before stays, older ones go.
#  4. A module that no longer links here is built again.      5. A build that fails: the build in use
#     stays, three attempts, then none until a library changes.
#  6. Missing tools and a failing configure step: named with the package command, not counted.
#  7. A library that changes during the build: built twice.   8. A new build that does not link is
#     never used.   9. An interrupted build leaves nothing behind and is repeated.
# 10. A second run gives way; without file locks the script works too.   11. --from that fails leaves
#     source and build as they were.   12. A damaged file of the build in use is noticed.   13. A kept
#     build that fits again is used without compiling.   14. --hold and --activate.   15. A build that
#     lost the shortcuts module.   16. A build that a running program uses is not deleted.   17. A full
#     disk keeps status.ini (needs a user namespace).   18. Attempts without a build in use, and failures
#     that are not counted.   19. Leftovers of a killed run go.   20. Paths that CMake does not take.
#
# Exit 0 = passed, 1 = failed, 77 = skipped (a tool is missing, or running as root).

src=${SLB_SOURCE_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}
for tool in bash sha256sum flock awk; do
    command -v "$tool" >/dev/null 2>&1 || { echo "SKIP: $tool not found"; exit 77; }
done
[ "$(id -u)" -ne 0 ] || { echo "SKIP: slb-rebuild refuses to run as root"; exit 77; }

base=$(mktemp -d "${TMPDIR:-/tmp}/tst_rebuild.XXXXXX") || exit 1
trap 'rm -rf "$base"' EXIT
failures=0
current=""
fail() {
    echo "FAIL [$current]: $*"
    failures=$((failures + 1))
}

root="$base/data ü b/superlaunchbox/modules"
tree=$base/tree
stubs=$base/stubs
libs=$base/libs
log=$base/calls.log
script=$src/src/scripts/slb-rebuild
mkdir -p "$tree/src/scripts" "$tree/data" "$tree/po" "$stubs" "$libs"
cp "$script" "$tree/src/scripts/"
echo 'project(x)' >"$tree/CMakeLists.txt"
echo licence >"$tree/LICENSE"
echo one >"$tree/src/a.cpp"
for l in libQt6Core.so.6 libKF6KIOCore.so.6; do echo "$l 1" >"$libs/$l"; done
export STUB_BASE="$base"

cat >"$stubs/cmake" <<'EOF'
#!/bin/bash
libs=$STUB_BASE/libs
case "$1" in
    --version) echo "cmake 1" ;;
    -S)
        echo "configure" >>"$STUB_BASE/calls.log"
        printf '%s\n' "$@" >"$STUB_BASE/configure-args"
        [ ! -e "$STUB_BASE/fail-configure" ] || { echo "CMake Error at x: package not found"; exit 1; }
        mkdir -p "$4"
        for a in "$@"; do
            case "$a" in -DSLB_QMLDIR=*) echo "${a#*=}" >"$4/qmldir" ;; -DSLB_PROBE_PATH=*) echo "${a#*=}" >"$4/probe" ;; esac
        done
        ;;
    --build)
        echo "build" >>"$STUB_BASE/calls.log"
        cat "$libs"/lib* >"$2/built-with"
        if [ -e "$STUB_BASE/fail-and-change-once" ]; then
            rm "$STUB_BASE/fail-and-change-once"; sleep 0.1; echo "upgraded meanwhile" >"$libs/libQt6Core.so.6"
            echo "make: *** No rule to make target 'libQt6Core.so.6.1'"; exit 1
        fi
        [ ! -e "$STUB_BASE/fail-build" ] || { echo "x.cpp:1: error: $(cat "$STUB_BASE/fail-build")"; exit 1; }
        if [ -e "$STUB_BASE/hang" ]; then : >"$STUB_BASE/hanging"; sleep 30; fi
        if [ -e "$STUB_BASE/change-once" ]; then
            rm "$STUB_BASE/change-once"; sleep 0.1; echo "changed meanwhile" >"$libs/libQt6Core.so.6"
        fi
        ;;
    --install)
        d="$(cat "$2/qmldir")/io/github/cir0cuit/superlaunchbox/core"
        if [ -e "$STUB_BASE/no-core" ]; then mkdir -p "$(cat "$2/qmldir")"; cp "$2/built-with" "$(cat "$2/probe")"; exit 0; fi
        mkdir -p "$d" && echo module >"$d/qmldir"
        cp "$2/built-with" "$d/libslb_core.so"
        if [ -e "$STUB_BASE/with-shortcuts" ]; then mkdir -p "$d/../shortcuts"; cp "$2/built-with" "$d/../shortcuts/libslb_shortcuts.so"; fi
        cp "$2/built-with" "$(cat "$2/probe")"
        ;;
esac
exit 0
EOF
cat >"$stubs/ldd" <<'EOF'
#!/bin/bash
if [ "$1" = -r ]; then
    shift
    if [ -e "$STUB_BASE/strict" ] && [ "$(cat "$STUB_BASE"/libs/lib*)" != "$(cat "$1")" ]; then echo "undefined symbol: gone ($1)"; fi
    if [ -e "$STUB_BASE/never-links" ]; then echo "undefined symbol: never ($1)"; fi
fi
for l in "$STUB_BASE"/libs/lib*; do printf '\t%s => %s (0x00007f0000000000)\n' "$(basename "$l")" "$l"; done
printf '\tlibc.so.6 => /lib64/libc.so.6 (0x00007f0000000000)\n'
EOF
for tool in c++ make pkg-config; do printf '#!/bin/sh\necho "%s 1"\n' "$tool" >"$stubs/$tool"; done
chmod +x "$stubs"/*

run() { # arguments of slb-rebuild; the exit code in $rc, the output in out.txt
    : >"$log"
    PATH="${run_path:-$stubs:$PATH}" CMAKE_GENERATOR='' SLB_REBUILD_SETTLE_S=0 bash "$script" --root "$root" "$@" >"$base/out.txt" 2>&1
    rc=$?
}
raw() { sed -n "s/^$1=\"\(.*\)\"\$/\1/p" "$root/status.ini"; }
value() { raw "$1" | sed 's/\\\(["\\]\)/\1/g'; }
builds() { find "$root/builds" -mindepth 1 -maxdepth 1 | wc -l; }
expect() { # RC CALLS STATE
    [ "$rc" -eq "$1" ] || fail "exit code $rc, not $1: $(cat "$base/out.txt")"
    calls=$(tr '\n' ' ' <"$log")
    [ "$calls" = "$2" ] || fail "calls: '$calls', not '$2'"
    [ "$(value state)" = "$3" ] || fail "state $(value state), not $3"
    if [ -e "$root/work" ] || [ -e "$root/source.new" ]; then fail "working folders were left behind"; fi
}

current="first build"
run --from "$tree" --cmake-arg "-DCMAKE_INSTALL_PREFIX=/opt/a b" --cmake-arg "-DSLB_SYSTEM_DATADIR=/usr/share"
expect 0 "configure build " ready
first=$(value dir)
[ -f "$first/qml/io/github/cir0cuit/superlaunchbox/core/libslb_core.so" ] || fail "no module in '$first'"
[ -f "$first/slb-probe" ] || fail "no probe in '$first'"
[ "$(cat "$root/source/src/a.cpp")" = one ] || fail "the source was not copied"
for a in "-DCMAKE_INSTALL_PREFIX=/opt/a b" -DSLB_SYSTEM_DATADIR=/usr/share -DSLB_BUILD_HELPERS=OFF -DBUILD_TESTING=OFF "-DSLB_PROBE_PATH=$first/slb-probe"; do
    grep -qxF -- "$a" "$base/configure-args" || fail "cmake did not get $a"
done

current="nothing changed"
run
expect 0 "" ready

current="library changed, old date"
echo "libQt6Core.so.6 2" >"$libs/libQt6Core.so.6"
touch -d '2001-01-01' "$libs/libQt6Core.so.6"
rm -rf "$tree/src/a.cpp" # the source folder of the user does not matter any more
run
expect 0 "configure build " ready
second=$(value dir)
[ "$second" != "$first" ] || fail "the build was not replaced"
[ -d "$first" ] || fail "the build a running plasmashell uses was removed"
grep -qxF -- "-DCMAKE_INSTALL_PREFIX=/opt/a b" "$base/configure-args" || fail "the options were not kept"
echo "libQt6Core.so.6 3" >"$libs/libQt6Core.so.6"
run
expect 0 "configure build " ready
if [ -d "$first" ] || [ ! -d "$second" ] || [ "$(builds)" -ne 2 ]; then fail "not exactly the last two builds are kept"; fi

current="does not link here"
echo "libQt6Core.so.6 4" >"$libs/libQt6Core.so.6"
: >"$base/strict"
(cd "$(value dir)" && sha256sum "$libs"/lib* | sort -k 2 >libraries) # as if the contents were known
run
expect 0 "configure build " ready
rm "$base/strict"

current="only a KDE library changed"
echo "libKF6KIOCore.so.6 2" >"$libs/libKF6KIOCore.so.6"
run
expect 0 "configure build " ready

current="the build fails"
good=$(value dir)
echo "libQt6Core.so.6 5" >"$libs/libQt6Core.so.6"
: >"$base/fail-build"
for i in 1 2 3; do
    current="the build fails, attempt $i"
    run
    expect 1 "configure build " failed
    [ "$(value problem)" = compile ] || fail "problem: $(value problem)"
    if [ "$(value dir)" != "$good" ] || [ ! -d "$good" ]; then fail "the build in use was given up"; fi
done
current="no fourth attempt"
run
expect 1 "" failed
for state in building failed; do # what an interrupted --force leaves
    current="no fourth attempt after an interrupted one ($state)"
    sed -i "s/^state=.*/state=\"$state\"/; s/^problem=.*/problem=\"interrupted\"/" "$root/status.ini"
    run
    expect 1 "" failed
    [ "$(value problem)" = compile ] || fail "problem: $(value problem)"
done
current="a library changed after three attempts"
echo "libQt6Core.so.6 6" >"$libs/libQt6Core.so.6"
rm "$base/fail-build"
# The attempts count for the libraries the build in use loads now.
run
expect 0 "configure build " ready

current="missing tool"
echo "libQt6Core.so.6 7" >"$libs/libQt6Core.so.6"
mkdir "$base/tools"
for tool in awk basename bash cat cp cut date dirname find flock grep head id mkdir mv nproc rm sed sha256sum sleep sort sync tee touch tr true xargs; do
    ln -s "$(command -v "$tool")" "$base/tools/$tool"
done
mv "$stubs/make" "$base/make.away"
run_path="$stubs:$base/tools"
for i in 1 2 3 4; do run; done
expect 1 "" failed
[ "$(value problem) $(value missing)" = "tools make" ] || fail "problem '$(value problem)', missing '$(value missing)'"
grep -q 'install \|pacman -S' "$base/out.txt" || fail "no package command: $(cat "$base/out.txt")"
mv "$base/make.away" "$stubs/make"
unset run_path

current="configuring fails"
: >"$base/fail-configure"
for i in 1 2 3 4; do run; done
expect 1 "configure " failed
[ "$(value problem)" = configure ] || fail "problem: $(value problem)"
grep -q 'package not found' "$base/out.txt" || fail "the CMake error was not shown"
rm "$base/fail-configure"
run
expect 0 "configure build " ready

current="library changes during the build"
echo "libQt6Core.so.6 8" >"$libs/libQt6Core.so.6"
sleep 0.1
: >"$base/change-once"
run
expect 0 "configure build configure build " ready
[ "$(builds)" -eq 2 ] || fail "$(builds) builds are kept"
run
expect 0 "" ready

current="an upgrade during the build makes it fail"
echo "libQt6Core.so.6 8b" >"$libs/libQt6Core.so.6"
sleep 0.1
: >"$base/fail-and-change-once"
run
expect 0 "configure build configure build " ready
[ ! -e "$root/failed-attempts" ] || fail "counted as a failed attempt"

current="the new build does not link"
good=$(value dir)
echo "libQt6Core.so.6 9" >"$libs/libQt6Core.so.6"
: >"$base/never-links"
run
expect 1 "configure build " failed
if [ "$(value problem)" != check ] || [ "$(value dir)" != "$good" ]; then fail "problem '$(value problem)', dir '$(value dir)'"; fi
rm "$base/never-links"

current="interrupted"
: >"$base/hang"
PATH="$stubs:$PATH" setsid bash "$script" --root "$root" >"$base/out.txt" 2>&1 &
pid=$!
i=0
while [ ! -e "$base/hanging" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
[ "$(value state)" = building ] || fail "state during the build: $(value state)"
current="second run while one builds"
: >"$log"
PATH="$stubs:$PATH" bash "$script" --root "$root" || fail "the second run did not give way"
[ ! -s "$log" ] || fail "the second run did something"
current="interrupted"
kill -s TERM -- "-$pid" # dash takes "--" only with -s
wait "$pid"
rm "$base/hang"
: >"$log"
rc=0
expect 0 "" failed
[ "$(value problem) $(value dir)" = "interrupted $good" ] || fail "problem '$(value problem)', dir '$(value dir)'"
run
expect 0 "configure build " ready

current="a failing --from"
good=$(value dir)
echo two >"$tree/src/a.cpp"
: >"$base/fail-build"
run --from "$tree"
expect 1 "configure build " failed
[ "$(value dir)" = "$good" ] || fail "the build in use was given up"
[ ! -e "$root/source/src/a.cpp" ] || [ "$(cat "$root/source/src/a.cpp")" = one ] || fail "the source was replaced"
rm "$base/fail-build"
run
expect 0 "" ready

current="damaged build"
damaged=$(value dir)
: >"$damaged/qml/io/github/cir0cuit/superlaunchbox/core/qmldir"
run
expect 0 "configure build " ready
[ "$(value dir)" != "$damaged" ] || fail "the damaged build is still in use"

current="an unfinished build is not used"
rm "$(value dir)/complete"
run
expect 0 "configure build " ready

current="a kept build fits again"
before=$(value dir)
cp "$libs/libQt6Core.so.6" "$base/lib.before"
echo "libQt6Core.so.6 20" >"$libs/libQt6Core.so.6"
run
expect 0 "configure build " ready
after=$(value dir)
cp "$libs/libQt6Core.so.6" "$base/lib.after"
cp "$base/lib.before" "$libs/libQt6Core.so.6"
run
expect 0 "" ready
[ "$(value dir)" = "$before" ] || fail "not switched back"
cp "$base/lib.after" "$libs/libQt6Core.so.6"
run
expect 0 "" ready
[ "$(value dir)" = "$after" ] || fail "not switched forth"

current="hold and activate"
echo three >"$tree/src/a.cpp"
run --from "$tree" --hold
expect 0 "configure build " ready
[ "$(value dir)" = "$after" ] || fail "switched too early"
held=$(cat "$root/held-build")
run
expect 0 "" ready
run --activate
expect 0 "" ready
[ "$(value dir)" = "$held" ] || fail "not switched"
[ "$(cat "$root/source/src/a.cpp")" = three ] || fail "the source was not switched"
run --activate
[ "$rc" -eq 1 ] || fail "activated without a held build"

current="a build in use elsewhere"
used=$(value dir)
python=$(command -v python3 || true)
if [ -n "$python" ]; then
    truncate -s 4096 "$used/mapped"
    "$python" -I -c 'import mmap,sys,time
f = open(sys.argv[1], "rb"); m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ); print("ready", flush=True); time.sleep(30)' "$used/mapped" >"$base/mapped.out" &
    holder=$!
    i=0
    while [ ! -s "$base/mapped.out" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    run --force
    run --force
    run --force
    [ -d "$used" ] || fail "the build of a running program was deleted"
    kill "$holder"
    wait "$holder" 2>/dev/null
    run --force
    [ ! -d "$used" ] || fail "the build is kept for ever"
fi

current="the shortcuts module is lost"
: >"$base/with-shortcuts"
run --force
rm "$base/with-shortcuts"
with=$(value dir)
echo "libQt6Core.so.6 21" >"$libs/libQt6Core.so.6"
run
expect 1 "configure build " failed
[ "$(value problem) $(value dir)" = "configure $with" ] || fail "problem '$(value problem)', dir '$(value dir)'"
: >"$base/strict" # the build in use does not load any more
run
expect 0 "configure build " ready
[ -f "$(value dir)/lost-shortcuts" ] || fail "not remembered"
rm "$base/strict"

current="no core module"
echo "libQt6Core.so.6 22" >"$libs/libQt6Core.so.6"
good=$(value dir)
: >"$base/no-core"
run
expect 1 "configure build " failed
[ "$(value problem) $(value dir)" = "check $good" ] || fail "problem '$(value problem)', dir '$(value dir)'"
rm "$base/no-core"

current="failures that are not counted"
echo "No space left on device" >"$base/fail-build"
for i in 1 2 3 4; do run; done
expect 1 "configure build " failed

current="status.ini deleted: not the same build again"
rm "$base/fail-build"
good=$(value dir)
printf '%s' "$(cat "$good/libraries")" >"$base/unused"
rm "$root/status.ini"
run
expect 0 "configure build " ready
[ "$(value dir)" != "$good" ] || fail "the build the user wanted to be rid of is back"
echo "libQt6Core.so.6 22b" >"$libs/libQt6Core.so.6"

current="attempts without a build in use"
echo "no" >"$base/fail-build"
rm "$root/status.ini"
for i in 1 2 3 4; do run; done
expect 1 "" failed
echo "libQt6Core.so.6 23" >"$libs/libQt6Core.so.6"
rm "$base/fail-build"
run
expect 0 "configure build " ready

current="leftovers of a killed run"
mkdir -p "$root/work/x" "$root/source.new" "$root/builds/half"
run
expect 0 "" ready
[ ! -e "$root/builds/half" ] || fail "an unfinished build stayed"

current="no file locks"
printf '#!/bin/sh\necho "No locks available" >&2\nexit 71\n' >"$stubs/flock"
chmod +x "$stubs/flock"
echo "libQt6Core.so.6 24" >"$libs/libQt6Core.so.6"
run
expect 0 "configure build " ready
rm "$stubs/flock"

current="full disk"
if unshare --user --map-current-user --keep-caps --mount true 2>/dev/null; then
    good=$(value dir)
    cp "$root/status.ini" "$base/status.before"
    echo "libQt6Core.so.6 25" >"$libs/libQt6Core.so.6"
    cat >"$base/full.sh" <<'EOF'
mount -t tmpfs -o size=600k tmpfs "$2" && cp -a "$3/." "$2/" || exit 90
[ "$(df --output=avail -k "$2" | tail -1)" -gt 8 ] || exit 90
dd if=/dev/zero of="$2/fill" bs=1k 2>/dev/null
bash "$1" --root "$2"
echo "rc $?"
cat "$2/status.ini"
EOF
    mkdir -p "$base/disk/superlaunchbox/modules"
    # The status names the folder, so the copy gets its own.
    cp -a "$root" "$base/disk-copy"
    sed -i "s#$root#$base/disk/superlaunchbox/modules#" "$base/disk-copy/status.ini"
    PATH="$stubs:$PATH" unshare --user --map-current-user --keep-caps --mount \
        sh "$base/full.sh" "$script" "$base/disk/superlaunchbox/modules" "$base/disk-copy" >"$base/full.out" 2>&1
    full_rc=$?
    if [ "$full_rc" -eq 90 ]; then
        echo "note: no small file system here - full disk not tested"
    elif ! grep -qF "dir=\"$base/disk/superlaunchbox/modules/builds/$(basename "$good")\"" "$base/full.out"; then
        fail "status.ini lost the build in use: $(cat "$base/full.out")"
    fi
    run
else
    echo "note: no user namespace - full disk not tested"
fi

current="options"
for bad in "$base/a\"b" "$base/a;b" "$base/a#b"; do
    PATH="$stubs:$PATH" bash "$script" --root "$bad/superlaunchbox/modules" >"$base/out.txt" 2>&1
    [ $? -eq 64 ] || fail "$bad was accepted"
    [ ! -e "$bad" ] || fail "$bad was created"
done
PATH="$stubs:$PATH" bash "$script" --root /tmp/elsewhere >/dev/null 2>&1 && fail "a folder that is not ours was accepted"
bash "$script" --help | grep -q '^Usage:' || fail "--help"
bash "$script" --deps | grep -q 'install\|-S' || fail "--deps"

if [ "$failures" -gt 0 ]; then
    echo "$failures failure(s)"
    exit 1
fi
echo "PASS"
exit 0
