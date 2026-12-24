#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# tst_install_tree BUILD_DIR: what `cmake --install` puts on a system, checked without installing
# anything for real.
#
# 1. DESTDIR=<scratch> cmake --install BUILD_DIR, then the installed files and their modes must be
#    exactly the expected list: the QML modules (the build tree's module directories without the
#    .qrc files; .shortcuts only when it was built; the .so 0755, the rest 0644), slb-probe,
#    slb-root-helper, its passwordless copy slb-root-helper-nopasswd (a file of its own, the same
#    program), slb-run, slb-sudoers and slb-sudoers-find (0755) in <libexecdir>/superlaunchbox,
#    the two polkit policies (running as root; the passwordless sudo set-up), the KRunner plugin
#    file, the notifyrc and the icon (0644) under SLB_SYSTEM_DATADIR.
#    The install runs under umask 022 like install.sh's root step, with the build tree's module
#    files made group-writable for the duration (a builder's umask 0002), so the modes are the
#    install rules' and not the build tree's. Never installed: slb-root-helper-test,
#    slb-sudoers-test, slb-sudoers-find-test, the polkit stop rule (install.sh --polkit-stop-rule copies it from the
#    build tree), the applet package. Nothing is group- or world-writable or setuid, the
#    helper, slb-sudoers and slb-sudoers-find are regular files (the last two not hard links of
#    each other), the policies name the installed helper / slb-sudoers (eleven actions) /
#    slb-sudoers-find (the find action) with every @VAR@ replaced, and no ELF file carries an RPATH or RUNPATH into the
#    build or source tree.
# 2. install.sh and uninstall.sh: bash -n; --help prints exactly the comment block at the top;
#    also when started by a relative path from another folder; an unknown option exits 1. Of install.sh only its root step's stop-rule part runs, taken out
#    of the script and pointed at a scratch tree (no install): with our rule in place (its
#    second line the marker) and no status file it writes the status file slb-sudoers writes
#    (kind, the rule's path, the time; 0644) and keeps one that exists; with a rule that is not ours
#    it writes none; with the rule gone it removes a stale one.
# 3. po/Messages.sh with a plain XGETTEXT=xgettext writes a catalogue that has the strings of
#    package/ and, once the C++ sources translate anything, of src/.
# 4. shellcheck over the install, uninstall, catalogue and sample scripts and this one, when it is
#    installed (the lint part is skipped otherwise and the output says so).
#
# Exit 0 = pass, 1 = fail, 77 = skipped (no configured build directory).

set -u

build=${1:?usage: tst_install_tree.sh BUILD_DIR}
src=${SLB_SOURCE_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}
base="io/github/cir0cuit/superlaunchbox"
id="io.github.cir0cuit.superlaunchbox"
failures=0

fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

cache_value() {
    sed -n "s/^$1:[A-Z]*=//p" "$build/CMakeCache.txt" | head -n 1
}

if [ ! -f "$build/CMakeCache.txt" ]; then
    echo "skip: $build is not a configured build directory"
    exit 77
fi

scratch=$(mktemp -d "${TMPDIR:-/tmp}/install-tree.XXXXXX") || exit 1
: > "$scratch/made-gw"
# Takes back the group write bit this script added to the build tree (see 1.), then cleans up.
# shellcheck disable=SC2317,SC2329 # run by the EXIT trap (SC2317 before shellcheck 0.11)
restore() {
    while IFS= read -r entry; do
        chmod g-w "$entry" 2>/dev/null
    done < "$scratch/made-gw"
    rm -rf "$scratch"
}
trap restore EXIT
trap 'exit 1' HUP INT TERM
dest="$scratch/root"

# same A B: the files are identical (cmp when installed, else the shell; diffutils is not in
# every minimal system). show_diff A B: the difference, as far as the tools allow.
same() {
    if command -v cmp >/dev/null 2>&1; then
        cmp -s "$1" "$2"
    else
        [ "$(cat "$1"; echo x)" = "$(cat "$2"; echo x)" ]
    fi
}
show_diff() {
    if command -v diff >/dev/null 2>&1; then
        diff -u "$1" "$2" | sed -n '3,$p'
    else
        echo "(diff not installed) expected:"; cat "$1"
        echo "installed:"; cat "$2"
    fi
}

# ---------------------------------------------------------------------------
# 1. The installed tree
# ---------------------------------------------------------------------------
cmake=$(cache_value CMAKE_COMMAND)
# The modes of the build tree must not leak into the installed modules: add the group write bit
# a builder's umask 0002 would have left (restore() takes it back).
if [ -d "$build/qml/$base" ]; then
    find "$build/qml/$base" ! -type l ! -perm -0020 -print > "$scratch/made-gw"
    while IFS= read -r entry; do
        chmod g+w "$entry"
    done < "$scratch/made-gw"
fi
umask 022
if ! DESTDIR="$dest" "${cmake:-cmake}" --install "$build" > "$scratch/install.log" 2>&1; then
    cat "$scratch/install.log"
    fail "cmake --install failed"
    exit 1
fi

prefix=$(cache_value CMAKE_INSTALL_PREFIX)
libexecdir=$(cache_value CMAKE_INSTALL_LIBEXECDIR)
case "${libexecdir:=libexec}" in
    /*) libexec="$libexecdir/superlaunchbox" ;;
    *) libexec="$prefix/$libexecdir/superlaunchbox" ;;
esac
datadir=$(cache_value SLB_SYSTEM_DATADIR)
actions=$(cache_value SLB_POLKIT_ACTIONS_DIR)

# The QML directory: SLB_QMLDIR when it was given, else where the core module landed (CMake asked
# qmake; the same answer is checked against qmake6 when that is on PATH).
qmldir=$(cache_value SLB_QMLDIR)
if [ -z "$qmldir" ]; then
    found=$(cd "$dest" && find . -type f -path "*/$base/core/qmldir" | sed "s#^\.\(.*\)/$base/core/qmldir\$#\1#")
    if [ "$(printf '%s\n' "$found" | grep -c .)" -ne 1 ]; then
        fail "expected exactly one installed core module, found: ${found:-none}"
    fi
    qmldir=$(printf '%s\n' "$found" | head -n 1)
    for tool in qmake6 qmake-qt6; do
        if command -v "$tool" >/dev/null 2>&1; then
            asked=$("$tool" -query QT_INSTALL_QML 2>/dev/null)
            if [ -n "$asked" ] && [ "$asked" != "$qmldir" ]; then
                fail "QML modules installed to $qmldir, but $tool says $asked"
            fi
            break
        fi
    done
fi

{
    printf '755 %s\n' "${libexec#/}/slb-probe" "${libexec#/}/slb-root-helper" "${libexec#/}/slb-root-helper-nopasswd" "${libexec#/}/slb-run" "${libexec#/}/slb-sudoers" "${libexec#/}/slb-sudoers-find"
    printf '644 %s\n' "${actions#/}/$id.policy" "${actions#/}/$id.sudoers.policy" \
        "${datadir#/}/krunner/dbusplugins/$id.desktop" \
        "${datadir#/}/knotifications6/$id.notifyrc" \
        "${datadir#/}/icons/hicolor/scalable/apps/$id.svg"
    for module in core shortcuts; do
        [ -d "$build/qml/$base/$module" ] || continue
        (cd "$build/qml/$base/$module" && find . \( -type f -o -type l \) ! -name '*.qrc' -printf '%P\n') \
            | awk -v dir="${qmldir#/}/$base/$module/" '{ print (/\.so$/ ? "755 " : "644 ") dir $0 }'
    done
} | LC_ALL=C sort > "$scratch/expected"
(cd "$dest" && find . \( -type f -o -type l \) -printf '%m %P\n') | LC_ALL=C sort > "$scratch/actual"

if ! same "$scratch/expected" "$scratch/actual"; then
    fail "installed files differ from the expected list (- expected, + installed):"
    show_diff "$scratch/expected" "$scratch/actual"
fi

[ -f "$dest$qmldir/$base/core/qmldir" ] || fail "the core module has no qmldir"
[ -f "$dest$qmldir/$base/core/libslb_core.so" ] || fail "the core module has no plugin library"
if [ -d "$build/qml/$base/shortcuts" ]; then
    [ -f "$dest$qmldir/$base/shortcuts/qmldir" ] || fail "the shortcuts module was built but not installed"
else
    [ ! -e "$dest$qmldir/$base/shortcuts" ] || fail "a shortcuts module was installed although it was not built"
fi

helper="$dest$libexec/slb-root-helper"
if [ -L "$helper" ] || [ ! -f "$helper" ]; then
    fail "slb-root-helper is not a regular file (polkit matches its real path)"
fi
# the passwordless copy: a regular file of its own (sudo also matches a command by its inode, so a
# link or a hard link would let the rule cover slb-root-helper itself), with the same content
nopasswd="$dest$libexec/slb-root-helper-nopasswd"
if [ -L "$nopasswd" ] || [ ! -f "$nopasswd" ]; then
    fail "slb-root-helper-nopasswd is not a regular file"
elif [ -f "$helper" ]; then
    [ "$(stat -c '%d %i' "$nopasswd")" != "$(stat -c '%d %i' "$helper")" ] || fail "slb-root-helper-nopasswd is a hard link of slb-root-helper"
    cmp -s "$nopasswd" "$helper" || fail "slb-root-helper-nopasswd is not the same program as slb-root-helper"
fi
if find "$dest" -name 'slb-root-helper-test' | grep -q .; then
    fail "slb-root-helper-test was installed"
fi
for name in slb-sudoers slb-sudoers-find; do
    tool="$dest$libexec/$name"
    if [ -L "$tool" ] || [ ! -f "$tool" ]; then
        fail "$name is not a regular file (polkit matches its real path)"
    fi
done
if [ -f "$dest$libexec/slb-sudoers-find" ] && [ -f "$dest$libexec/slb-sudoers" ] \
    && [ "$(stat -c '%d %i' "$dest$libexec/slb-sudoers-find")" = "$(stat -c '%d %i' "$dest$libexec/slb-sudoers")" ]; then
    fail "slb-sudoers-find is a hard link of slb-sudoers"
fi
if find "$dest" -name 'slb-sudoers-test' -o -name 'slb-sudoers-find-test' | grep -q .; then
    fail "slb-sudoers-test or slb-sudoers-find-test was installed"
fi
if find "$dest" -name '*.rules' | grep -q .; then
    fail "a polkit rules file was installed (only install.sh --polkit-stop-rule copies it)"
fi
if find "$dest" -path '*/plasma/plasmoids/*' | grep -q .; then
    fail "the applet package was installed (install.sh uses kpackagetool6)"
fi
if find "$dest" ! -type l -perm /0022 | grep -q .; then
    fail "group- or world-writable entries: $(find "$dest" ! -type l -perm /0022 | tr '\n' ' ')"
fi
if [ -d "$dest$qmldir/$base" ] && find "$dest$qmldir/$base" -type d ! -perm 0755 | grep -q .; then
    fail "QML module directories not 0755: $(find "$dest$qmldir/$base" -type d ! -perm 0755 -printf '%m %p ' )"
fi
if find "$dest" -type f -perm /6000 | grep -q .; then
    fail "setuid or setgid files: $(find "$dest" -type f -perm /6000 | tr '\n' ' ')"
fi

policy="$dest$actions/$id.policy"
if [ -f "$policy" ]; then
    grep -qF "$libexec/slb-root-helper" "$policy" || fail "the policy does not name $libexec/slb-root-helper"
    if grep -q '@[A-Z_]*@' "$policy"; then
        fail "the policy has unreplaced @VAR@ placeholders"
    fi
fi
policy="$dest$actions/$id.sudoers.policy"
if [ -f "$policy" ]; then
    [ "$(grep -cF "<annotate key=\"org.freedesktop.policykit.exec.path\">$libexec/slb-sudoers</annotate>" "$policy")" -eq 11 ] \
        || fail "the sudoers policy does not name $libexec/slb-sudoers in its eleven actions that change something"
    [ "$(grep -cF "<annotate key=\"org.freedesktop.policykit.exec.path\">$libexec/slb-sudoers-find</annotate>" "$policy")" -eq 1 ] \
        || fail "the sudoers policy does not name $libexec/slb-sudoers-find in its find action"
    if grep -q '@[A-Z_]*@' "$policy"; then
        fail "the sudoers policy has unreplaced @VAR@ placeholders"
    fi
fi
rules="$build/data/50-$id-stop.rules"
if [ ! -f "$rules" ]; then
    fail "the stop rule $rules (source of install.sh --polkit-stop-rule) was not configured"
elif grep -q '@[A-Z_]*@' "$rules"; then
    fail "the stop rule has unreplaced @VAR@ placeholders"
fi

if command -v readelf >/dev/null 2>&1; then
    find "$dest" -type f -perm -0100 -o -type f -name '*.so*' | while IFS= read -r f; do
        paths=$(readelf -d "$f" 2>/dev/null | sed -n 's/.*(R\(UN\)\{0,1\}PATH).*\[\(.*\)\]/\2/p')
        case "$paths" in
            *"$build"*|*"$src"*) echo "FAIL: ${f#"$dest"} has RPATH/RUNPATH $paths" ;;
        esac
    done > "$scratch/rpath"
    if [ -s "$scratch/rpath" ]; then
        cat "$scratch/rpath"
        failures=$((failures + 1))
    fi
else
    echo "note: readelf not found - RPATH check skipped"
fi

# ---------------------------------------------------------------------------
# 2. install.sh and uninstall.sh (help and option handling only)
# ---------------------------------------------------------------------------
# Neither script gets past its options here; should one ever, sudo and the other tools that change
# the system are stubs, and the script starts only when they are.
mkdir "$scratch/stubs"
for tool in sudo su pkexec systemctl kpackagetool6 kwriteconfig6 busctl cmake; do
    printf '#!/bin/sh\nexit 1\n' > "$scratch/stubs/$tool"
    chmod +x "$scratch/stubs/$tool"
done
run_script() { # script, arguments
    (PATH="$scratch/stubs:$PATH" && [ "$(command -v sudo)" = "$scratch/stubs/sudo" ] && exec bash "$@")
}
for script in install.sh uninstall.sh; do
    path="$src/$script"
    if ! bash -n "$path"; then
        fail "$script: bash -n"
        continue
    fi
    # The header block: line 3 up to the first line that is not a comment, without "# ".
    sed -n '3,/^[^#]/p' "$path" | sed '$d' | sed 's/^# \{0,1\}//' > "$scratch/header"
    if ! run_script "$path" --help > "$scratch/help" 2>&1; then
        fail "$script --help did not exit 0"
    elif ! same "$scratch/header" "$scratch/help"; then
        fail "$script --help does not print exactly its header block:"
        show_diff "$scratch/header" "$scratch/help"
    fi
    if ! (cd "$(dirname "$src")" && run_script "$(basename "$src")/$script" --help) > "$scratch/help-relative" 2>&1 \
        || ! same "$scratch/header" "$scratch/help-relative"; then
        fail "$script --help started by a relative path from another folder: $(head -n 3 "$scratch/help-relative")"
    fi
    if [ "$(wc -l < "$scratch/help")" -lt 5 ]; then
        fail "$script --help printed less than its header"
    fi
    run_script "$path" --no-such-option > /dev/null 2>&1
    rc=$?
    [ "$rc" -eq 1 ] || fail "$script with an unknown option exited $rc, not 1"
done
grep -q 'unitUser\|letters, digits and "_"' "$src/install.sh" \
    || fail "install.sh --help does not explain which user names the stop rule covers"

# The stop rule's status file, as the root step of install.sh keeps it.
rule_name="50-$id-stop.rules"
sed -n "/^root_script='/,/^fi'\$/p" "$src/install.sh" | sed "1s/^root_script='//; \$s/'\$//" > "$scratch/root-step.sh"
if ! grep -q 'polkit-stop-rule.json' "$scratch/root-step.sh"; then
    fail "install.sh: the root step was not found or does not keep the stop rule's status file"
else
    marker=$(sed -n 2p "$build/data/$rule_name")
    mkdir -p "$scratch/stop/rules.d" "$scratch/stop/data"
    rule="$scratch/stop/rules.d/$rule_name"
    state="$scratch/stop/state"
    status="$state/polkit-stop-rule.json"
    root_step() {
        sh -c "$(cat "$scratch/root-step.sh")" sh true "$build" "" "$rule" "$scratch/stop/data" "$marker" "$state" > /dev/null 2>&1
    }
    cp "$build/data/$rule_name" "$rule"
    root_step || fail "install.sh root step: failed with the rule in place"
    grep -qxE "\{\"kind\":\"polkit-stop-rule\",\"file\":\"$rule\",\"installed\":[0-9]+\}" "$status" 2>/dev/null \
        || fail "install.sh root step: no status file like slb-sudoers writes for the rule in place"
    [ "$(stat -c %a "$status" 2>/dev/null)" = 644 ] || fail "install.sh root step: the status file is not 0644"
    printf '{"kind":"polkit-stop-rule","file":"%s","installed":1}\n' "$rule" > "$status"
    root_step
    grep -q '"installed":1}' "$status" || fail "install.sh root step: an existing status file was rewritten"
    rm -f "$rule"
    root_step
    [ ! -e "$status" ] || fail "install.sh root step: the status file of a rule that is gone stayed"
    printf '// SPDX-License-Identifier: GPL-2.0-or-later\n// not ours\n' > "$rule"
    root_step
    [ ! -e "$status" ] || fail "install.sh root step: a status file was written for a rule that is not ours"
fi

# ---------------------------------------------------------------------------
# 3. po/Messages.sh
# ---------------------------------------------------------------------------
if command -v xgettext >/dev/null 2>&1; then
    mkdir -p "$scratch/po"
    if ! podir="$scratch/po" XGETTEXT=xgettext sh "$src/po/Messages.sh" > "$scratch/messages.log" 2>&1; then
        cat "$scratch/messages.log"
        fail "po/Messages.sh failed"
    else
        pot="$scratch/po/plasma_applet_$id.pot"
        if [ ! -s "$pot" ]; then
            fail "po/Messages.sh wrote no catalogue"
        else
            for dir in package src; do
                if grep -rqE '(^|[^A-Za-z0-9_])(i18n[a-z]*|I18NC?_NOOP)[ \t]*\(' "$src/$dir"; then
                    grep -q "^#: .*$dir/" "$pot" || fail "the catalogue has no string from $dir/"
                fi
            done
        fi
    fi
else
    echo "note: xgettext not found - po/Messages.sh check skipped"
fi

# ---------------------------------------------------------------------------
# 4. shellcheck
# ---------------------------------------------------------------------------
if command -v shellcheck >/dev/null 2>&1; then
    (cd "$src" && shellcheck install.sh uninstall.sh src/scripts/slb-rebuild po/Messages.sh test/shell/tst_install_tree.sh \
        test/manual/make-samples.sh) || fail "shellcheck"
else
    echo "note: shellcheck not found - lint skipped"
fi

if [ "$failures" -gt 0 ]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "ok: $(wc -l < "$scratch/actual") installed files as expected"
exit 0
