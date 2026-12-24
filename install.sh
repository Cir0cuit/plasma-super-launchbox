#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Builds and installs Super Launchbox. For the current user, without root: the
# QML modules, compiled in ~/.local/share/superlaunchbox/modules, a user service
# that compiles them again after an upgrade of Qt or the KDE libraries, and the
# widget package. For the whole system: the helper programs, the polkit
# actions, the KRunner plugin file, the notification settings and the icon; this
# step needs root and asks for a password. QML modules that version 1.0.0
# installed for the whole system are removed.
# Run it as the user who will use the widget, from the source tree.
#
# Options:
#   --polkit-stop-rule     also install the optional polkit rule that lets you
#                          stop your own root runs without a password after
#                          Plasma was restarted (the Security page of the
#                          settings can add or remove it too). It covers user
#                          names made of lowercase letters, digits and "_" (at
#                          most 32, not starting with a digit); other users
#                          still get the password prompt.
#   --no-polkit-stop-rule  do not install the rule (the default)
#   -h, --help             show this help
set -euo pipefail

cd "$(dirname "$0")"

APPLET_ID="io.github.cir0cuit.superlaunchbox"
BASE_PATH="io/github/cir0cuit/superlaunchbox"
BUILD_DIR="build"
RULE_NAME="50-io.github.cir0cuit.superlaunchbox-stop.rules"

stop_rule="no"
for arg in "$@"; do
    case "$arg" in
        --polkit-stop-rule) stop_rule="yes" ;;
        --no-polkit-stop-rule) stop_rule="no" ;;
        -h|--help)
            # The comment block above, from line 3 to the first line that is not a comment.
            awk 'NR > 2 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "./$(basename "$0")"
            exit 0
            ;;
        *)
            echo "error: unknown option $arg (try --help)" >&2
            exit 1
            ;;
    esac
done

# The widget package, the KRunner setting and the build tree belong to the user; only the
# system part needs root, and as_root asks for it.
if [ "$(id -u)" -eq 0 ]; then
    echo "error: run install.sh as the user who will use the widget, not as root." >&2
    echo "       It asks for the password itself for the system-wide part." >&2
    exit 1
fi

# Run a command as root: with sudo, or with su (root password) on a system without sudo.
as_root() {
    if command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    elif command -v su >/dev/null 2>&1 && [ -t 0 ]; then
        echo "sudo is not installed; su asks for the root password." >&2
        su root -c "$(printf '%q ' "$@")"
    else
        echo "error: this step needs root, and neither sudo nor an interactive su is available." >&2
        echo "       Run as root: $(printf '%q ' "$@")" >&2
        exit 1
    fi
}

# Compiles the modules, now and after system upgrades; knows the build packages too.
REBUILD="src/scripts/slb-rebuild"
MODULES_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/superlaunchbox/modules"
SERVICE="superlaunchbox-rebuild.service"

# Prints the package command for this distribution (all three when it is not recognised).
print_deps() {
    echo "       Install the dependencies with:" >&2
    bash "$REBUILD" --deps | sed 's/^/         /' >&2
}

# A value from the CMake cache of the build directory ("" when absent).
cache_value() {
    [ -f "$BUILD_DIR/CMakeCache.txt" ] || return 0
    sed -n "s/^$1:[A-Z]*=//p" "$BUILD_DIR/CMakeCache.txt" | head -n 1
}

# The ID of the running distribution from /etc/os-release ("unknown" without one).
os_id() {
    local id=""
    # shellcheck disable=SC1091
    if [ -r /etc/os-release ]; then id=$(. /etc/os-release && echo "${ID:-}"); fi
    echo "${id:-unknown}"
}

# Why the build directory cannot be used here ("" when it can). CMake keeps the absolute paths of
# the tools and libraries it found, so a source folder copied from another system (or moved) fails
# to configure or to link although every package is installed: Fedora's cache names /usr/bin/gmake,
# which Arch lacks, and /usr/lib64/libz.so, which Debian / Ubuntu keep in another folder. Objects
# built on another distribution must not be linked into this build either.
# A finished build by install.sh records the distribution it was made on (built-on). With this
# distribution's record the directory is taken to be from here, and a tool that went missing since
# is reported as missing below. Without a record (configured by hand, or by an older install.sh)
# the cached paths decide: the make program, the compilers, and the three libraries version 1.0.0
# linked by path in this folder. Other cached libraries are not looked at: the build does not use
# them, so one that was removed here says nothing.
OS_RECORD="$BUILD_DIR/built-on"
stale_build_reason() {
    local key value
    if [ -f "$OS_RECORD" ] && [ "$(cat "$OS_RECORD")" != "$(os_id)" ]; then
        echo "it was built on another system ($(cat "$OS_RECORD"))"
        return 0
    fi
    [ -f "$BUILD_DIR/CMakeCache.txt" ] || return 0
    value=$(cache_value CMAKE_HOME_DIRECTORY)
    if [ -n "$value" ] && ! [ "$value" -ef . ]; then
        echo "it was made for the source folder $value"
        return 0
    fi
    [ ! -f "$OS_RECORD" ] || return 0
    for key in CMAKE_MAKE_PROGRAM CMAKE_C_COMPILER CMAKE_CXX_COMPILER \
               ZLIB_LIBRARY_RELEASE pkgcfg_lib_LZMA_lzma pkgcfg_lib_ZSTD_zstd; do
        # A build made for Ninja where no ninja is installed: the missing tool is reported below.
        if [ "$key" = CMAKE_MAKE_PROGRAM ] && [ "$(cache_value CMAKE_GENERATOR)" = "Ninja" ] \
            && ! command -v ninja >/dev/null 2>&1; then
            continue
        fi
        value=$(cache_value "$key")
        case "$value" in
            /*) [ -e "$value" ] || { echo "it uses $value, which does not exist here"; return 0; } ;;
        esac
    done
}
stale_reason=$(stale_build_reason)

# Tools first, so a missing package fails here with the command that installs it instead of
# somewhere in the middle of a CMake trace.
missing=()
command -v cmake >/dev/null 2>&1 || missing+=("cmake")
if [ -z "$stale_reason" ] && [ "$(cache_value CMAKE_GENERATOR)" = "Ninja" ]; then
    command -v ninja >/dev/null 2>&1 || missing+=("ninja")
else
    command -v make >/dev/null 2>&1 || missing+=("make")
fi
{ command -v c++ >/dev/null 2>&1 || command -v g++ >/dev/null 2>&1; } || missing+=("a C++ compiler")
{ command -v pkg-config >/dev/null 2>&1 || command -v pkgconf >/dev/null 2>&1; } || missing+=("pkg-config")
command -v kpackagetool6 >/dev/null 2>&1 || missing+=("kpackagetool6")
if [ ${#missing[@]} -gt 0 ]; then
    echo "error: missing ${missing[*]}." >&2
    print_deps
    exit 1
fi
if compgen -G 'po/*.po' >/dev/null && ! command -v msgfmt >/dev/null 2>&1; then
    echo "note: msgfmt (gettext) is not installed - the widget is built without translations."
fi

# Moved aside, not deleted: its install_manifest.txt is the only list of what was installed from
# it (uninstall.sh reads the one in build/ only), and its cache holds the options it was made with.
if [ -n "$stale_reason" ]; then
    echo "note: $BUILD_DIR/ cannot be used: $stale_reason."
    # mktemp reserves the name; mv cannot put a link to a directory (build may be one) over a
    # directory, so the placeholder goes first.
    old_build=$(mktemp -d "$BUILD_DIR-old-XXXXXX")
    rmdir "$old_build"
    mv -T "$BUILD_DIR" "$old_build"
    echo "      Moved it to $old_build/ and building from scratch with the default options."
    echo "      $old_build/ can be deleted unless you need its list of installed files (install_manifest.txt)."
fi

# make decides what to rebuild by modification times only. A source file that comes back with an
# older time (restored from a copy, a backup or another checkout that keeps times) does not look
# newer than the objects built while it was away, so those objects are kept although they no
# longer match it; objects built from two versions of one header disagree on its types, and the
# widget crashes at start. The content hashes recorded by the last build of this script catch
# this: every file whose content changed since then is touched first, so make rebuilds everything
# built from it. This is about the helper programs: the modules are always compiled from scratch
# (slb-rebuild). A build directory without that record, or built again since by other means
# (objects newer than the record), is rebuilt once from scratch. So is one without a record of the
# distribution it was built on: its objects may come from another one.
SOURCE_HASHES="$BUILD_DIR/source-hashes.sha256"
source_files() {
    local dir
    for dir in CMakeLists.txt src data po package test; do
        if [ -e "$dir" ]; then
            find "$dir" -type f -print0
        fi
    done | sort -z
}
touch_changed_sources() {
    # LC_ALL=C: sha256sum translates the word FAILED.
    LC_ALL=C sha256sum --check --quiet "$SOURCE_HASHES" 2>/dev/null | sed -n 's/: FAILED$//p' | while IFS= read -r file; do
        if [ -f "$file" ]; then
            touch -- "$file"
        fi
    done || true
}
clean_first=()
if [ -f "$BUILD_DIR/CMakeCache.txt" ]; then
    if [ ! -f "$OS_RECORD" ]; then
        echo "note: $BUILD_DIR/ does not record the system it was built on; building from scratch."
        clean_first=(--clean-first)
    elif [ ! -f "$SOURCE_HASHES" ] \
        || [ -n "$(find "$BUILD_DIR" -name '*.o' -newer "$SOURCE_HASHES" -print -quit 2>/dev/null)" ]; then
        echo "note: $BUILD_DIR/ does not hold a finished build by install.sh; building from scratch."
        clean_first=(--clean-first)
    else
        touch_changed_sources
    fi
fi

# pkexec matches the polkit action against the real path of the helper, so the install prefix
# must not lead through a symlink (/usr/local is one on some image-based systems).
configure_args=()
if [ ! -f "$BUILD_DIR/CMakeCache.txt" ]; then
    prefix=$(readlink -f /usr/local 2>/dev/null || echo /usr/local)
    configure_args=(-DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_TESTING=OFF "-DCMAKE_INSTALL_PREFIX=$prefix")
fi
# What version 1.0.0 installed from here; the installation below replaces the list.
old_manifest=$(cat "$BUILD_DIR/install_manifest.txt" 2>/dev/null || true)
# Configuring an existing tree again is cheap and picks up development packages installed since.
if ! cmake -S . -B "$BUILD_DIR" "${configure_args[@]}" -DSLB_BUILD_MODULES=OFF -DSLB_BUILD_HELPERS=ON -DBUILD_TESTING=OFF; then
    echo "error: configuring the build failed; the CMake error above names the cause." >&2
    echo "       If it is a package that was not found:" >&2
    print_deps
    echo "       If they are all installed already, remove $BUILD_DIR/ and run install.sh again." >&2
    exit 1
fi
# The hashes are taken before the build, so a file edited while it runs counts as changed next time.
hashes=$(source_files | xargs -0 -r sha256sum)
if ! cmake --build "$BUILD_DIR" "${clean_first[@]}" -j"$(nproc)"; then
    echo "error: the build failed." >&2
    echo "       If $BUILD_DIR/ came from another system, remove it and run install.sh again." >&2
    exit 1
fi
printf '%s\n' "$hashes" >"$SOURCE_HASHES"
# Only after a finished build: a directory whose build failed keeps counting as of unknown origin.
os_id >"$OS_RECORD"

# The modules, for this user. They get the paths the helper programs are installed to, and are built
# before anything is installed: when that fails, what is installed stays as it is.
rm -rf "${BUILD_DIR:?}/qml" # of version 1.0.0
module_args=()
for key in CMAKE_INSTALL_PREFIX CMAKE_INSTALL_LIBEXECDIR SLB_SYSTEM_DATADIR SLB_POLKIT_ACTIONS_DIR SLB_POLKIT_RULES_DIR; do
    value=$(cache_value "$key")
    [ -z "$value" ] || module_args+=(--cmake-arg "-D$key=$value")
done
if ! bash "$REBUILD" --root "$MODULES_ROOT" --from . --hold "${module_args[@]}"; then
    echo "error: the modules were not built; nothing was installed." >&2
    exit 1
fi
modules_dir=$(cat "$MODULES_ROOT/held-build" 2>/dev/null || true)
if [ ! -d "$modules_dir/qml/$BASE_PATH/shortcuts" ]; then
    echo "note: the KGlobalAccel development files were not found, so per-item global shortcuts"
    echo "      are disabled (Fedora: kf6-kglobalaccel-devel, Debian / Ubuntu: libkf6globalaccel-dev,"
    echo "      Arch: kglobalaccel). Install it and run install.sh again to enable them."
fi

# Where Qt keeps its QML modules: what version 1.0.0 installed from here, Qt itself, then the known
# layouts. One candidate per line.
qml_dirs() {
    local d tool
    printf '%s\n' "$old_manifest" | sed -n "s#^\(/.*\)/$BASE_PATH/.*#\1#p" | head -n 1
    for tool in qtpaths6 qmake6 qtpaths qmake; do
        if command -v "$tool" >/dev/null 2>&1; then
            d=$("$tool" -query QT_INSTALL_QML 2>/dev/null || true)
            case "$d" in /*qt6*) printf '%s\n' "$d" ;; esac
        fi
    done
    printf '%s\n' /usr/lib64/qt6/qml /usr/lib/qt6/qml "/usr/lib/$(uname -m)-linux-gnu/qt6/qml"
}
# The distribution package a file belongs to ("" for none).
package_of() {
    if command -v rpm >/dev/null 2>&1; then rpm -qf --qf '%{NAME}\n' -- "$1" 2>/dev/null && return 0; fi
    if command -v dpkg >/dev/null 2>&1; then dpkg -S -- "$1" 2>/dev/null | sed 's/: .*//' | grep . && return 0; fi
    if command -v pacman >/dev/null 2>&1; then pacman -Qqo -- "$1" 2>/dev/null && return 0; fi
    return 0
}
# The modules of version 1.0.0 there would be loaded instead of the new ones.
old_modules=()
while IFS= read -r dir; do
    for module in core shortcuts; do
        if [ -f "$dir/$BASE_PATH/$module/libslb_$module.so" ]; then
            owner=$(package_of "$dir/$BASE_PATH/$module/libslb_$module.so" | sed -n '/ /!p' | sed -n 1p)
            if [ -n "$owner" ]; then
                echo "error: the package $owner has installed Super Launchbox on this system." >&2
                echo "       Remove it first; nothing was changed." >&2
                exit 1
            fi
            old_modules+=("$dir/$BASE_PATH/$module")
        fi
    done
done < <(qml_dirs | while IFS= read -r d; do readlink -f "$d" || true; done | sort -u)
old_probe=$(grep -m 1 '/superlaunchbox/slb-probe$' <<<"$old_manifest" || true)
if [ -n "$old_probe" ] && [ -f "$old_probe" ]; then
    old_modules+=("$old_probe")
fi

datadir=$(cache_value SLB_SYSTEM_DATADIR)
datadir=${datadir:-/usr/share}
# The stop rule: the same path and the same marker (its second line) slb-sudoers uses, so the
# settings page sees a rule installed here and this script sees one added there.
rules_dir=$(cache_value SLB_POLKIT_RULES_DIR)
rules_dir=${rules_dir:-/etc/polkit-1/rules.d}
rule_dst="${rules_dir%/}/$RULE_NAME"
rule_marker=$(sed -n 2p "$BUILD_DIR/data/$RULE_NAME" 2>/dev/null || true)
rule_src=""
if [ "$stop_rule" = "yes" ]; then
    if [ -d /usr/share/polkit-1 ] || [ -d /etc/polkit-1 ]; then
        rule_src="$BUILD_DIR/data/$RULE_NAME"
    else
        echo "warning: polkit does not seem to be installed - skipping the stop rule." >&2
    fi
fi

# Everything that needs root in one call, so su (on systems without sudo) asks only once.
# umask 022: directories created by the install must be readable by everyone.
# The stop rule's status file (the settings page reads it; polkit's rules folder is not readable
# by users everywhere) is written when the rule is installed or found without one, and removed
# when the rule is gone, exactly as slb-sudoers writes it.
# shellcheck disable=SC2016 # expanded by the root shell
root_script='set -e
umask 022
"$1" --install "$2"
if [ -n "$3" ]; then
    install -D -m 0644 -o root -g root "$3" "$4"
    echo "Installed $4 (uninstall.sh removes it)."
fi
status=$7/polkit-stop-rule.json
if [ -n "$6" ] && [ -f "$4" ] && [ ! -L "$4" ] && [ "$(sed -n 2p "$4")" = "$6" ]; then
    if [ -n "$3" ] || [ ! -f "$status" ]; then
        mkdir -p -m 0755 "$7"
        printf "{\"kind\":\"polkit-stop-rule\",\"file\":\"%s\",\"installed\":%s}\n" "$4" "$(date +%s)" > "$status.new"
        chmod 0644 "$status.new"
        mv -f "$status.new" "$status"
    fi
elif [ ! -e "$4" ] && [ ! -L "$4" ]; then
    rm -f "$status"
fi
data=$5
shift 7
for dir in "$@"; do
    rm -rf -- "$dir"
    echo "Removed $dir (of version 1.0.0)."
    for parent in "${dir%/*}" "${dir%/*/*}" "${dir%/*/*/*}" "${dir%/*/*/*/*}"; do
        rmdir -- "$parent" 2>/dev/null || break
    done
done
if [ -f "$data/icons/hicolor/icon-theme.cache" ] && command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "$data/icons/hicolor" || true
fi'
echo "Installing the system part (needs root: the helper programs, polkit)..."
if ! as_root sh -c "$root_script" sh "$(command -v cmake)" "$BUILD_DIR" "$rule_src" "$rule_dst" "$datadir" "$rule_marker" /var/lib/superlaunchbox "${old_modules[@]}"; then
    # A user who is not an administrator: the helper programs an administrator has installed do.
    helper_dir=$(sed -n 's/^set(SLB_LIBEXEC_DIR_INSTALLED "\(.*\)")$/\1/p' "$BUILD_DIR/helper-dir.cmake" 2>/dev/null || true)
    if [ ${#old_modules[@]} -eq 0 ] && [ -n "$helper_dir" ] && [ -x "$helper_dir/slb-root-helper" ] \
        && [ "$("$helper_dir/slb-root-helper" --version 2>/dev/null)" = "$("$BUILD_DIR/src/slb-root-helper" --version 2>/dev/null)" ]; then
        echo "note: the helper programs of this version are installed already; going on without root."
    else
        echo "error: the system part was not installed. The widget and its modules stay as they were." >&2
        exit 1
    fi
fi
if [ ${#old_modules[@]} -gt 0 ]; then
    echo "note: other users of this computer who use Super Launchbox have to run install.sh too."
fi
bash "$REBUILD" --root "$MODULES_ROOT" --activate

# The installed helper, its passwordless copy and the passwordless sudo set-up tools: root-owned,
# not writable by others, reached without a symlink (pkexec matches the polkit actions and sudo
# its rule by the real path; the helper checks its own path).
# The passwordless copy must be a file of its own: a link to slb-root-helper would make the
# passwordless sudo rule start the helper itself, with every right a password gives.
main_helper=$(grep -m 1 "/superlaunchbox/slb-root-helper\$" "$BUILD_DIR/install_manifest.txt" 2>/dev/null || true)
for name in slb-root-helper slb-root-helper-nopasswd slb-sudoers slb-sudoers-find; do
    helper=$(grep -m 1 "/superlaunchbox/$name\$" "$BUILD_DIR/install_manifest.txt" 2>/dev/null || true)
    [ -n "$helper" ] || continue
    if [ "$name" = slb-root-helper-nopasswd ] && { [ -L "$helper" ] || { [ -n "$main_helper" ] && [ "$helper" -ef "$main_helper" ]; }; }; then
        echo "error: $helper is a link to $main_helper, not a file of its own." >&2
        echo "       A passwordless sudo rule for it would start the helper itself with full administrator rights." >&2
        echo "       Remove $BUILD_DIR/ and run install.sh again." >&2
        exit 1
    elif [ "$(readlink -f "$helper")" != "$helper" ]; then
        echo "warning: $helper is reached through a symlink, so it will not work." >&2
        echo "         Remove $BUILD_DIR/ and run install.sh again." >&2
    elif [ "$(stat -c '%U %a' "$helper")" != "root 755" ]; then
        if [ "${name#slb-sudoers}" = "$name" ]; then
            echo "warning: $helper is not owned by root with mode 755; it will refuse to run." >&2
        else
            echo "warning: $helper is not owned by root with mode 755, so others could change it." >&2
            echo "         Remove $BUILD_DIR/ and run install.sh again." >&2
        fi
    else
        "$helper" --version || echo "warning: $helper --version failed." >&2
    fi
done

# Run-time QML modules a minimal installation may lack: the widget shows an error without them.
qmldir=$(qml_dirs | while IFS= read -r d; do if [ -d "$d/QtQuick" ]; then echo "$d"; fi; done | sed -n 1p)
if [ -n "$qmldir" ]; then
    absent=()
    for module in org/kde/draganddrop org/kde/kquickcontrols org/kde/kitemmodels org/kde/kcmutils \
                  org/kde/iconthemes QtQuick/Dialogs QtCore; do
        [ -d "$qmldir/$module" ] || absent+=("${module//\//.}")
    done
    if [ ${#absent[@]} -gt 0 ]; then
        echo "warning: the QML modules ${absent[*]} are not installed; the widget needs them." >&2
        print_deps
    fi
fi

# The service that compiles the modules again. plasma-plasmashell.service starts it, so it looks at
# them at every login, and also when plasmashell starts again after a crash; Plasma does not wait.
unit_string() { # a string in a unit file: quotes, backslashes, % and $
    local v=${1//\\/\\\\}
    v=${v//\"/\\\"}
    v=${v//%/%%}
    printf '"%s"' "${v//\$/\$\$}"
}
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
echo "Installing the service that rebuilds the modules after system upgrades..."
mkdir -p "$unit_dir"
cat >"$unit_dir/$SERVICE" <<EOF
# Generated by install.sh of Super Launchbox
[Unit]
Description=Compile the Super Launchbox modules again when Qt or the KDE libraries have changed

[Service]
Type=oneshot
ExecStart=/bin/bash $(unit_string "$MODULES_ROOT/source/$REBUILD") --root $(unit_string "$MODULES_ROOT")
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=plasma-plasmashell.service
EOF
# Turning it on works without a running user manager too; the service then runs from the next login on.
systemctl --user daemon-reload || true
if ! systemctl --user enable "$SERVICE"; then
    echo "warning: $SERVICE could not be turned on, so the modules are not rebuilt by themselves" >&2
    echo "         after a system upgrade. Run install.sh again in your desktop session." >&2
fi

echo "Installing the widget for $USER..."
if grep -qxF "$APPLET_ID" <<<"$(kpackagetool6 --type Plasma/Applet --list 2>/dev/null)"; then
    kpackagetool6 --type Plasma/Applet --upgrade package
else
    kpackagetool6 --type Plasma/Applet --install package
fi

# KRunner reads new D-Bus runner files only when its plugin settings change, so write the
# setting with --notify (keeping a runner the user switched off switched off).
if command -v kwriteconfig6 >/dev/null 2>&1; then
    enabled="true"
    if command -v kreadconfig6 >/dev/null 2>&1 \
        && [ "$(kreadconfig6 --file krunnerrc --group Plugins --key "${APPLET_ID}Enabled")" = "false" ]; then
        enabled="false"
    fi
    kwriteconfig6 --file krunnerrc --group Plugins --key "${APPLET_ID}Enabled" --type bool --notify "$enabled" || true
else
    echo "note: kwriteconfig6 not found; KRunner finds the items after the next login."
fi

echo
echo "Done. Restart plasmashell to load the new version:"
echo "    systemctl --user restart plasma-plasmashell.service"
echo "Then add the widget from the desktop context menu: Add or Manage Widgets… → Super Launchbox"
