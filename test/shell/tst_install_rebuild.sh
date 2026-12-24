#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# tst_install_rebuild: install.sh rebuilds what a source file changed by content, even when the
# file kept an old modification time. make compares times only, so objects built while a header
# was replaced by an older version and kept after the newer one came back with its old time mix
# two layouts of one type (a ToolSnapshot written past the end of a smaller stack copy crashes
# plasmashell at start). install.sh runs from a copy in a scratch tree; cmake, sudo, su,
# pkexec, systemctl and kpackagetool6 are stubs first in PATH, checked before every start of the
# script (cmake logs its arguments, sudo fails, so the script stops right after the build step). Nothing of the system is touched.
#
# 1. A new build directory: configured and built without --clean-first; the hashes are recorded.
# 2. A header whose content changed but whose time was set back: install.sh touches it (newer
#    than the objects) and builds without --clean-first; an unchanged file keeps its time. The
#    same where sha256sum translates its messages (a stub around the real one plays a German one).
# 3. An object newer than the record (built by other means): rebuilt with --clean-first.
# 4. A build directory without a record (an older install.sh, or a first run that failed): rebuilt
#    with --clean-first, and the note does not claim that another program built it.
# 5. Without msgfmt: the note about missing translations only when there is a po/*.po file.
# 6. A build directory from another system (another distribution's record; without a record, a
#    cached tool or library that does not exist here) or for another source folder: moved aside
#    whole, also when build is a link to a directory, then a new build. A directory with this
#    system's record stays when a cached tool is gone, and a missing ninja is reported as before.
#    One without a record whose paths all exist stays and is rebuilt with --clean-first; a cached
#    library the build does not use is not looked at. The record is written by a finished build
#    only, and counts without CMakeCache.txt too.
#
# Exit 0 = passed, 1 = failed, 77 = skipped (bash or sha256sum missing, or running as root).

src=${SLB_SOURCE_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}
for tool in bash sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP: $tool not found"
        exit 77
    fi
done
if [ "$(id -u)" -eq 0 ]; then
    echo "SKIP: install.sh refuses to run as root"
    exit 77
fi

base=$(mktemp -d "${TMPDIR:-/tmp}/tst_install_rebuild.XXXXXX") || exit 1
trap 'rm -rf "$base"' EXIT
failures=0
current=""

fail() {
    echo "FAIL [$current]: $*"
    failures=$((failures + 1))
}

tree=$base/tree
stubs=$base/stubs
log=$base/cmake.log
mkdir -p "$tree/src/common" "$tree/src/scripts" "$tree/package" "$stubs" "$base/home"
# The modules have a script and a test of their own (tst_rebuild).
printf '#!/bin/bash\nexit 0\n' >"$tree/src/scripts/slb-rebuild"
cp "$src/install.sh" "$tree/install.sh"
printf 'project(x)\n' >"$tree/CMakeLists.txt"
printf 'struct T { int a; };\n' >"$tree/src/common/toolinfo.h"
printf '#include "common/toolinfo.h"\n' >"$tree/src/user.cpp"

# cmake: logs "configure" or "build <args>"; configure writes the cache, build an object.
cat >"$stubs/cmake" <<'EOF'
#!/bin/sh
case "$1" in
    --build)
        shift
        dir=$1
        shift
        echo "build $*" >>"$STUB_LOG"
        [ "${STUB_BUILD_FAIL:-}" != 1 ] || exit 1
        mkdir -p "$dir/obj" && : >"$dir/obj/user.cpp.o"
        ;;
    -S)
        echo "configure" >>"$STUB_LOG"
        mkdir -p build && [ -f build/CMakeCache.txt ] || printf 'CMAKE_GENERATOR:INTERNAL=Unix Makefiles\n' >build/CMakeCache.txt
        ;;
esac
exit 0
EOF
for tool in sudo su pkexec systemctl; do
    printf '#!/bin/sh\nexit 1\n' >"$stubs/$tool"
done
printf '#!/bin/sh\nexit 0\n' >"$stubs/kpackagetool6"
for tool in make c++ pkg-config msgfmt; do
    printf '#!/bin/sh\nexit 0\n' >"$stubs/$tool"
done
# sha256sum as in a German locale: it translates FAILED unless the C locale is asked for.
cat >"$stubs/sha256sum" <<EOF
#!/bin/sh
if [ "\${STUB_GERMAN:-}" = 1 ] && [ "\${LC_ALL:-}" != C ]; then
    "$(command -v sha256sum)" "\$@" | sed 's/: FAILED\$/: FEHLSCHLAG/'
else
    exec "$(command -v sha256sum)" "\$@"
fi
EOF
chmod +x "$stubs"/*

# Starts install.sh in the scratch tree, with the stubs first in PATH.
start_install() {
    : >"$log"
    (cd "$tree" && export STUB_LOG="$log" HOME="$base/home" XDG_DATA_HOME="$base/home/data" XDG_CONFIG_HOME="$base/home/config" PATH="${run_path:-$stubs:$PATH}" \
        && [ "$(command -v sudo)" = "$stubs/sudo" ] && bash ./install.sh >"$base/out.txt" 2>&1)
}

run_install() {
    start_install
    if ! grep -q '^configure$' "$log" || ! grep -q '^build ' "$log"; then
        fail "install.sh did not configure and build: $(cat "$base/out.txt")"
        return 1
    fi
}

old_time() { # $1 = file: set its modification time to 2001-01-01
    touch -d '2001-01-01 00:00:00' "$1"
}

mtime() {
    stat -c %Y "$1"
}

current="new build directory"
run_install
if grep -q -- '--clean-first' "$log"; then
    fail "a new build directory was built with --clean-first"
fi
if ! grep -q ' src/common/toolinfo.h$' "$tree/build/source-hashes.sha256" 2>/dev/null; then
    fail "the source hashes were not recorded"
fi
# The ID install.sh records for this distribution ("unknown" without /etc/os-release).
this_os=""
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    this_os=$(. /etc/os-release && echo "${ID:-}")
fi
this_os=${this_os:-unknown}
if [ ! -f "$tree/build/built-on" ] || [ "$(cat "$tree/build/built-on")" != "$this_os" ]; then
    fail "the system was not recorded: $(cat "$tree/build/built-on" 2>&1)"
fi

current="content changed, old time"
printf 'struct T { int a; long b[6]; };\n' >"$tree/src/common/toolinfo.h"
old_time "$tree/src/common/toolinfo.h"
old_time "$tree/src/user.cpp"
run_install
if grep -q -- '--clean-first' "$log"; then
    fail "built with --clean-first although install.sh built the directory last"
fi
if [ "$(mtime "$tree/src/common/toolinfo.h")" -lt "$(date -d '2002-01-01' +%s)" ]; then
    fail "the changed header kept its old time, so make would keep the objects built from it"
fi
if [ "$(mtime "$tree/src/user.cpp")" -ge "$(date -d '2002-01-01' +%s)" ]; then
    fail "an unchanged file was touched"
fi

current="content changed, old time, translated sha256sum"
printf 'struct T { int a; long b[7]; };\n' >"$tree/src/common/toolinfo.h"
old_time "$tree/src/common/toolinfo.h"
export STUB_GERMAN=1
run_install
unset STUB_GERMAN
if [ "$(mtime "$tree/src/common/toolinfo.h")" -lt "$(date -d '2002-01-01' +%s)" ]; then
    fail "the changed header kept its old time, so make would keep the objects built from it"
fi

current="object newer than the record"
touch "$tree/build/obj/user.cpp.o"
run_install
if ! grep -q -- '^build .*--clean-first' "$log"; then
    fail "a build directory built by other means was not rebuilt from scratch"
fi

current="no record"
rm -f "$tree/build/source-hashes.sha256"
run_install
if ! grep -q -- '^build .*--clean-first' "$log"; then
    fail "a build directory without a record was not rebuilt from scratch"
fi
if [ ! -f "$tree/build/source-hashes.sha256" ]; then
    fail "the record was not written again"
fi
if ! grep -qxF 'note: build/ does not hold a finished build by install.sh; building from scratch.' "$base/out.txt"; then
    fail "no note that the build starts from scratch: $(cat "$base/out.txt")"
fi

# $1 = what the note must say. The old directory must be kept: its manifest is the only list of
# what was installed from it.
check_moved_aside() {
    echo "old manifest" >"$tree/build/install_manifest.txt"
    run_install
    if ! grep -qF "note: build/ cannot be used: $1" "$base/out.txt"; then
        fail "no note about the unusable build directory: $(cat "$base/out.txt")"
    fi
    if [ -e "$tree/build/install_manifest.txt" ] || [ -L "$tree/build" ] || grep -q -- '--clean-first' "$log"; then
        fail "the old build directory was used again"
    fi
    if ! grep -qx 'old manifest' "$tree"/build-old-*/install_manifest.txt 2>/dev/null; then
        fail "the old build directory was not kept"
    fi
    if [ "$(find "$tree" -maxdepth 1 -name 'build-old-*' | wc -l)" -ne 1 ]; then
        fail "not exactly one old build directory: $(ls "$tree")"
    fi
    old=$(cd "$tree" && echo build-old-*)
    if ! grep -qxF "      Moved it to $old/ and building from scratch with the default options." "$base/out.txt" \
        || ! grep -qF "      $old/ can be deleted unless you need its list of installed files" "$base/out.txt"; then
        fail "the note does not say where the old build directory is or that it can go: $(cat "$base/out.txt")"
    fi
    rm -rf "$tree"/build-old-*
}

# Without a record the cached paths decide. Every run that moves the directory aside leaves a new
# one, with the stub's one-line cache and this system's record.
for key in CMAKE_MAKE_PROGRAM CMAKE_C_COMPILER CMAKE_CXX_COMPILER; do
    current="no record, cached $key missing"
    rm -f "$tree/build/built-on"
    printf '%s:FILEPATH=%s\n' "$key" "$base/no-such/tool" >>"$tree/build/CMakeCache.txt"
    check_moved_aside "it uses $base/no-such/tool, which does not exist here."
done

# The libraries the project links by path, under the names its CMakeLists.txt gives them.
: >"$base/libpresent.so"
for key in ZLIB_LIBRARY_RELEASE pkgcfg_lib_LZMA_lzma pkgcfg_lib_ZSTD_zstd; do
    current="no record, cached $key missing"
    rm -f "$tree/build/built-on"
    printf 'ZLIB_LIBRARY_DEBUG:FILEPATH=ZLIB_LIBRARY_DEBUG-NOTFOUND\n%s:FILEPATH=%s\n' "$key" "$base/no-such/lib.so" >>"$tree/build/CMakeCache.txt"
    check_moved_aside "it uses $base/no-such/lib.so, which does not exist here."
done

# A library the build does not use (Qt's own dependencies fill the cache with them) says nothing.
current="no record, every path the build uses exists"
rm -f "$tree/build/built-on"
printf 'CMAKE_HOME_DIRECTORY:INTERNAL=%s\nCMAKE_MAKE_PROGRAM:FILEPATH=%s\nCMAKE_CXX_COMPILER:FILEPATH=%s\nZLIB_LIBRARY_RELEASE:FILEPATH=%s\nX11_Xtst_LIB:FILEPATH=%s\n' \
    "$tree" "$stubs/make" "$stubs/c++" "$base/libpresent.so" "$base/no-such/libXtst.so" >>"$tree/build/CMakeCache.txt"
run_install
if grep -q 'cannot be used' "$base/out.txt"; then
    fail "a usable build directory was moved aside: $(cat "$base/out.txt")"
fi
if ! grep -q -- '^build .*--clean-first' "$log"; then
    fail "a build directory of unknown origin was not rebuilt from scratch"
fi
if ! grep -qxF 'note: build/ does not record the system it was built on; building from scratch.' "$base/out.txt"; then
    fail "no note that the build starts from scratch: $(cat "$base/out.txt")"
fi
if [ "$(cat "$tree/build/built-on" 2>/dev/null)" != "$this_os" ]; then
    fail "the system was not recorded after the rebuild"
fi

# The record stands for a finished build: after a failed one the directory is still of unknown
# origin, and the next run starts from scratch again.
current="no record, the build fails"
rm -f "$tree/build/built-on"
export STUB_BUILD_FAIL=1
start_install
unset STUB_BUILD_FAIL
if [ -e "$tree/build/built-on" ]; then
    fail "a failed build was recorded as built here"
fi
if ! grep -qF 'If build/ came from another system, remove it and run install.sh again.' "$base/out.txt"; then
    fail "no hint after the failed build: $(cat "$base/out.txt")"
fi
run_install
if ! grep -q -- '^build .*--clean-first' "$log" || [ "$(cat "$tree/build/built-on" 2>/dev/null)" != "$this_os" ]; then
    fail "the run after a failed build did not start from scratch and record the system"
fi

current="this system's record, cached tool missing"
printf 'CMAKE_C_COMPILER:FILEPATH=%s\n' "$base/no-such/tool" >>"$tree/build/CMakeCache.txt"
run_install
if grep -q 'cannot be used' "$base/out.txt" || [ -n "$(find "$tree" -maxdepth 1 -name 'build-old-*')" ]; then
    fail "a build directory made on this system was moved aside: $(cat "$base/out.txt")"
fi
if grep -q -- '--clean-first' "$log"; then
    fail "a build directory made on this system was rebuilt from scratch"
fi

current="built on another distribution"
echo "some-other-os" >"$tree/build/built-on"
check_moved_aside "it was built on another system (some-other-os)."

# The record counts without the cache too (removing CMakeCache.txt is a common way to start over).
current="built on another distribution, cache removed"
echo "some-other-os" >"$tree/build/built-on"
rm -f "$tree/build/CMakeCache.txt"
check_moved_aside "it was built on another system (some-other-os)."

current="built on another distribution, build is a link"
mv "$tree/build" "$base/linked-build"
ln -s "$base/linked-build" "$tree/build"
echo "some-other-os" >"$tree/build/built-on"
check_moved_aside "it was built on another system (some-other-os)."

# The other folder exists: a copy next to its original is still another source folder.
current="another source folder"
mkdir -p "$base/elsewhere"
printf 'CMAKE_HOME_DIRECTORY:INTERNAL=%s\n' "$base/elsewhere" >>"$tree/build/CMakeCache.txt"
check_moved_aside "it was made for the source folder $base/elsewhere."

current="same system, same folder"
printf 'CMAKE_HOME_DIRECTORY:INTERNAL=%s\nCMAKE_MAKE_PROGRAM:FILEPATH=%s\n' "$tree" "$stubs/make" >>"$tree/build/CMakeCache.txt"
run_install
if grep -q 'cannot be used' "$base/out.txt"; then
    fail "a usable build directory was moved aside"
fi
if grep -q -- '--clean-first' "$log"; then
    fail "a usable build directory was rebuilt from scratch"
fi

# A PATH without msgfmt: the stubs and links to what else install.sh uses.
current="no msgfmt"
rm -f "$stubs/msgfmt"
mkdir "$base/tools"
for tool in awk basename bash cat dirname find grep head id mkdir nproc readlink rm sed sh sha256sum sort stat touch tr uname xargs; do
    ln -s "$(command -v "$tool")" "$base/tools/$tool"
done
run_path="$stubs:$base/tools"
run_install
if grep -q 'msgfmt' "$base/out.txt"; then
    fail "the note about msgfmt although there are no translations"
fi
mkdir "$tree/po"
printf 'msgid ""\nmsgstr ""\n' >"$tree/po/de.po"
run_install
if ! grep -q '^note: msgfmt' "$base/out.txt"; then
    fail "no note about msgfmt although there is a translation"
fi

# Still with the restricted PATH, which has no ninja: a build directory made here for Ninja whose
# ninja is gone stops with the name of the missing tool and stays where it is.
current="this system's record, ninja missing"
printf 'CMAKE_GENERATOR:INTERNAL=Ninja\nCMAKE_MAKE_PROGRAM:FILEPATH=%s\n' "$base/no-such/ninja" >"$tree/build/CMakeCache.txt"
start_install
if ! grep -qxF 'error: missing ninja.' "$base/out.txt"; then
    fail "a missing ninja was not reported: $(cat "$base/out.txt")"
fi
if grep -q '^configure$' "$log" || [ -n "$(find "$tree" -maxdepth 1 -name 'build-old-*')" ]; then
    fail "the build directory was configured again or moved aside although ninja is missing"
fi

# The same without a record: no ninja at all is a missing tool, not a sign of another system.
current="no record, ninja missing"
rm -f "$tree/build/built-on"
start_install
if ! grep -qxF 'error: missing ninja.' "$base/out.txt"; then
    fail "a missing ninja was not reported: $(cat "$base/out.txt")"
fi

if [ "$failures" -gt 0 ]; then
    echo "$failures failure(s)"
    exit 1
fi
echo "PASS"
exit 0
