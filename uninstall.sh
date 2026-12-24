#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Removes Super Launchbox: the widget package of the current user, the compiled
# QML modules and the service that rebuilds them, the helper programs (with the root-owned copies made for root
# items), the polkit actions, the optional polkit stop rule, the KRunner plugin
# file, the notification settings and the icon. Remove the widgets from the
# desktop and the panels first, then run this as the user who used them.
#
# Passwordless sudo set up on the Security page: the rules "only for Super
# Launchbox" are removed (they name the helper, which is removed too), and with
# them the choice between approved programs and any program and the list of
# approved programs. A rule "for my whole account" is your own choice: the
# script asks whether to remove it and keeps it unless you say yes, or decide
# with the options below. Such rules of other users are kept and named. Copies
# of sudo rule files removed on the Security page stay in
# /var/lib/superlaunchbox/removed-sudoers; delete them as root when you no
# longer need them.
#
# Your history, logs and approvals (~/.local/state/superlaunchbox), the icon
# cache and Wine prefixes created from the editor are kept. The script asks
# whether to remove the items set to run at login and the global shortcut
# entries too, or decide with the options below. Login items that start in a
# terminal or through the helper programs fail once the helpers are removed;
# the script lists them and offers to remove just those. Other login items
# keep running at login. Kept global shortcuts do nothing without the widget.
#
# Options:
#   --remove-login-units  remove the run-at-login units without asking
#   --keep-login-units    keep them without asking
#   --remove-shortcuts    remove the global shortcut entries without asking
#   --keep-shortcuts      keep them without asking
#   --remove-account-sudo remove passwordless sudo for your whole account
#                         (if Super Launchbox set it up) without asking
#   --keep-account-sudo   keep it without asking
#   -h, --help            show this help
set -uo pipefail

cd "$(dirname "$0")" || exit 1

APPLET_ID="io.github.cir0cuit.superlaunchbox"
BASE_PATH="io/github/cir0cuit/superlaunchbox"
MODULES="core shortcuts"
BUILD_DIR="build"
SERVICE="superlaunchbox-rebuild.service"
RULE_NAME="50-io.github.cir0cuit.superlaunchbox-stop.rules"
# Where slb-sudoers keeps the passwordless sudo rules and their status files.
SUDOERS_DIR="/etc/sudoers.d"
SUDOERS_STATE="/var/lib/superlaunchbox"

login_choice="ask"
shortcut_choice="ask"
account_sudo_choice="ask"
for arg in "$@"; do
    case "$arg" in
        --remove-login-units) login_choice="yes" ;;
        --keep-login-units) login_choice="no" ;;
        --remove-shortcuts) shortcut_choice="yes" ;;
        --keep-shortcuts) shortcut_choice="no" ;;
        --remove-account-sudo) account_sudo_choice="yes" ;;
        --keep-account-sudo) account_sudo_choice="no" ;;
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

# The widget package, the units and the shortcuts belong to the user; only the system part
# needs root, and as_root asks for it.
if [ "$(id -u)" -eq 0 ]; then
    echo "error: run uninstall.sh as the user who used the widget, not as root." >&2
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
        return 1
    fi
}

# ask "question": yes when the answer starts with y/Y. Without a terminal the answer is no.
ask() {
    local answer=""
    [ -t 0 ] || return 1
    read -r -p "$1 [y/N] " answer || return 1
    case "$answer" in
        y*|Y*) return 0 ;;
        *) return 1 ;;
    esac
}

# A value from the CMake cache of the build directory ("" when absent).
cache_value() {
    [ -f "$BUILD_DIR/CMakeCache.txt" ] || return 0
    sed -n "s/^$1:[A-Z]*=//p" "$BUILD_DIR/CMakeCache.txt" | head -n 1
}

# Where Qt keeps its QML modules differs between distributions (Fedora /usr/lib64/qt6/qml, Arch
# /usr/lib/qt6/qml, Debian and Ubuntu a multiarch directory), so ask, most reliable first: what
# this build tree installed, Qt itself, then the known layouts. One candidate per line.
qml_dir_candidates() {
    local d tool
    if [ -f "$BUILD_DIR/install_manifest.txt" ]; then
        sed -n "s#^\(.*\)/$BASE_PATH/.*#\1#p" "$BUILD_DIR/install_manifest.txt" | head -n 1
    fi
    for tool in qtpaths6 qmake6 qtpaths qmake; do
        if command -v "$tool" >/dev/null 2>&1; then
            d=$("$tool" -query QT_INSTALL_QML 2>/dev/null)
            case "$d" in /*qt6*) printf '%s\n' "$d" ;; esac
        fi
    done
    printf '%s\n' /usr/lib64/qt6/qml /usr/lib/qt6/qml "/usr/lib/$(uname -m)-linux-gnu/qt6/qml"
}

# The helper directory: what this build installed, its configured prefix, then the prefixes
# install.sh and distribution packages use.
libexec_candidates() {
    local prefix libexecdir
    if [ -f "$BUILD_DIR/install_manifest.txt" ]; then
        sed -n 's#^\(/.*/superlaunchbox\)/slb-[a-z-]*$#\1#p' "$BUILD_DIR/install_manifest.txt" | head -n 1
    fi
    prefix=$(cache_value CMAKE_INSTALL_PREFIX)
    libexecdir=$(cache_value CMAKE_INSTALL_LIBEXECDIR)
    if [ -n "$prefix" ]; then
        case "${libexecdir:-libexec}" in
            /*) printf '%s\n' "$libexecdir/superlaunchbox" ;;
            *) printf '%s\n' "$prefix/${libexecdir:-libexec}/superlaunchbox" ;;
        esac
    fi
    printf '%s\n' "$(readlink -f /usr/local 2>/dev/null || echo /usr/local)/libexec/superlaunchbox" \
        /usr/local/libexec/superlaunchbox /usr/libexec/superlaunchbox
}

# ---------------------------------------------------------------------------
# The widget package (user)
# ---------------------------------------------------------------------------
echo "Removing the widget..."
if command -v kpackagetool6 >/dev/null 2>&1; then
    kpackagetool6 --type Plasma/Applet --remove "$APPLET_ID" || true
else
    echo "  kpackagetool6 not found - skipping (nothing to remove without it)."
fi

# ---------------------------------------------------------------------------
# Passwordless sudo for the whole account (set up on the Security page): asked before the root
# step, so the one root call does everything. Without a terminal the answer is "keep".
# ---------------------------------------------------------------------------
uid=$(id -u)
account_sudo="no"
account_named=""
if [ -f "$SUDOERS_STATE/sudoers-account-$uid.json" ]; then
    echo
    echo "Super Launchbox set up passwordless sudo for your whole account: sudo does not"
    echo "ask for your password for any command."
    case "$account_sudo_choice" in
        yes) account_sudo="yes" ;;
        ask) ask "Remove it, so that sudo asks for your password again?" && account_sudo="yes" ;;
    esac
    if [ "$account_sudo" = "yes" ]; then
        echo "It will be removed with the system part."
    else
        echo "Kept. To remove it later: uninstall.sh --remove-account-sudo,"
        echo "or delete $SUDOERS_DIR/90-superlaunchbox-account-$uid with sudo."
        account_named="$uid"
    fi
elif [ "$account_sudo_choice" = "yes" ]; then
    # The rule can be there without its status file; the root step looks at the rule itself.
    account_sudo="yes"
fi

# ---------------------------------------------------------------------------
# The system part (root). Collected as "h:" (the passwordless sudo rules only for Super
# Launchbox, of every user: they name the helper, which goes too), "a:<uid>" (the account-wide
# rule of this user, when asked for), "f:<file>" (remove), "d:<dir>" (remove with contents),
# "e:<dir>" (remove when empty) and "n:<uid>" (name the account-wide rules that stay, except the
# one of this uid, named already), in that order, and handled in one root call.
# ---------------------------------------------------------------------------
targets=("h:")
[ "$account_sudo" = "yes" ] && targets+=("a:$uid")

# What this build tree installed. Every file Super Launchbox installs has "superlaunchbox" in its
# path; anything else in a manifest is not ours to delete.
if [ -f "$BUILD_DIR/install_manifest.txt" ]; then
    while IFS= read -r f; do
        case "$f" in /*superlaunchbox*) targets+=("f:$f") ;; esac
    done < "$BUILD_DIR/install_manifest.txt"
fi

datadir=$(cache_value SLB_SYSTEM_DATADIR)
datadir=${datadir:-/usr/share}
actionsdir=$(cache_value SLB_POLKIT_ACTIONS_DIR)
rulesdir=$(cache_value SLB_POLKIT_RULES_DIR)
for d in "$datadir" /usr/share; do
    targets+=("f:${actionsdir:-$d/polkit-1/actions}/$APPLET_ID.policy"
              "f:$d/polkit-1/actions/$APPLET_ID.policy"
              "f:${actionsdir:-$d/polkit-1/actions}/$APPLET_ID.sudoers.policy"
              "f:$d/polkit-1/actions/$APPLET_ID.sudoers.policy"
              "f:$d/krunner/dbusplugins/$APPLET_ID.desktop"
              "f:$d/knotifications6/$APPLET_ID.notifyrc"
              "f:$d/icons/hicolor/scalable/apps/$APPLET_ID.svg")
done
# The rules directory is not readable by users on every distribution (Fedora: 0750
# root:polkitd), so the rule is removed without looking first.
for d in "${rulesdir:-/etc/polkit-1/rules.d}" /etc/polkit-1/rules.d; do
    targets+=("f:$d/$RULE_NAME")
done
targets+=("f:$SUDOERS_STATE/polkit-stop-rule.json")

# The helper directory (slb-probe, slb-run, slb-root-helper and the root-owned copies in
# adopted/). Only a directory named superlaunchbox that holds one of our programs. helper_paths
# keeps each one as found and as resolved: login units name the helpers by the configured path.
seen=":"
helper_paths=()
while read -r raw; do
    [ -n "$raw" ] || continue
    dir=$(readlink -f "$raw" 2>/dev/null) || continue
    case "$dir" in /*/superlaunchbox) ;; *) continue ;; esac
    if [ -e "$dir/slb-root-helper" ] || [ -e "$dir/slb-probe" ] || [ -e "$dir/slb-run" ]; then
        helper_paths+=("$raw" "$dir")
        case "$seen" in *":$dir:"*) continue ;; esac
        seen="$seen$dir:"
        targets+=("d:$dir")
    fi
done < <(libexec_candidates)

# QML modules on Qt's import path (version 1.0.0 installed them there). The manifest lists files, not directories, so the module directories are
# removed as a whole, then their parents only when empty (io/github/cir0cuit may hold other
# widgets' modules). On Arch /usr/lib64 is a symlink to /usr/lib, hence readlink.
seen=":"
parents=()
while read -r qmldir; do
    [ -n "$qmldir" ] || continue
    qmldir=$(readlink -f "$qmldir" 2>/dev/null) || continue
    [ -d "$qmldir/$BASE_PATH" ] || continue
    case "$seen" in *":$qmldir:"*) continue ;; esac
    seen="$seen$qmldir:"
    for module in $MODULES; do
        [ -d "$qmldir/$BASE_PATH/$module" ] && targets+=("d:$qmldir/$BASE_PATH/$module")
    done
    parents+=("e:$qmldir/$BASE_PATH" "e:$qmldir/io/github/cir0cuit" "e:$qmldir/io/github" "e:$qmldir/io")
done < <(qml_dir_candidates)
targets+=("${parents[@]}" "e:$SUDOERS_STATE" "n:$account_named")

# shellcheck disable=SC2016 # expanded by the root shell
# Rule files of passwordless sudo are removed only when they carry the marker line slb-sudoers
# writes; a rule written by hand is the user's own file: it is named, never edited. The exit
# status is 1 when something could not be removed.
root_script='datadir=$1
rules=$2
state=$3
shift 3
sudoers=
failed=0
drop() { rm "$@" || { failed=1; return 1; }; }
for t in "$@"; do
    p=${t#?:}
    case "$t" in
        h:*) for f in "$rules"/90-superlaunchbox-helper-*; do
                 if [ ! -f "$f" ] || [ -L "$f" ]; then continue; fi
                 if grep -qxF "# superlaunchbox-sudoers-marker: helper ${f##*-}" "$f"; then
                     drop -f -- "$f" && echo "  removed $f"
                 fi
             done
             for f in "$state"/sudoers-helper-*.json; do
                 u=${f##*-}
                 [ -e "$f" ] && [ ! -e "$rules/90-superlaunchbox-helper-${u%.json}" ] && drop -f -- "$f"
             done
             # the passwordless helper goes, and with it every choice and approved program: each
             # list under the lock of the helper (one that read it before would write it back), the
             # lock files last
             for f in "$state"/sudo-mode-* "$state"/sudo-approved-*; do
                 [ -f "$f" ] || [ -L "$f" ] || continue
                 l=$state/.approvals-lock-${f##*-}
                 if [ -f "$l" ] && [ ! -L "$l" ] && command -v flock >/dev/null 2>&1; then
                     flock -w 10 "$l" rm -f -- "$f" "$l" || drop -f -- "$f"
                 else
                     drop -f -- "$f"
                 fi
             done
             for f in "$state"/.approvals-lock-*; do
                 if [ -f "$f" ] || [ -L "$f" ]; then drop -f -- "$f"; fi
             done ;;
        a:*) f=$rules/90-superlaunchbox-account-$p
             if [ -f "$f" ] && [ ! -L "$f" ] && grep -qxF "# superlaunchbox-sudoers-marker: account $p" "$f"; then
                 drop -f -- "$f" || continue # its status file stays too: the next run asks again
                 echo "  removed $f (sudo asks for your password again)"
             fi
             drop -f -- "$state/sudoers-account-$p.json" ;;
        f:*) if [ -e "$p" ] || [ -L "$p" ]; then drop -f -- "$p" && echo "  removed $p"; fi ;;
        d:*) if [ -d "$p" ] && [ ! -L "$p" ]; then
                 for s in $(grep -l -F -- "$p/slb-root-helper" /etc/sudoers "$rules"/* 2>/dev/null); do sudoers="$sudoers $s"; done
             fi
             if [ -L "$p" ]; then drop -f -- "$p"; elif [ -d "$p" ]; then drop -rf -- "$p" && echo "  removed $p/"; fi ;;
        e:*) [ -d "$p" ] && rmdir -- "$p" 2>/dev/null ;;
        n:*) for f in "$rules"/90-superlaunchbox-account-*; do
                 u=${f##*-}
                 if [ ! -f "$f" ] || [ -L "$f" ] || [ "$u" = "$p" ]; then continue; fi
                 if grep -qxF "# superlaunchbox-sudoers-marker: account $u" "$f"; then
                     echo "  note: passwordless sudo for the whole account of $(id -nu "$u" 2>/dev/null || echo "user $u") stays on;"
                     echo "        to turn it off, delete $f as root"
                 fi
             done ;;
    esac
done
if [ -n "$sudoers" ]; then
    echo "  note: a passwordless sudo rule still names the removed helper in:$sudoers"
    echo "        remove that rule with visudo (or the file, if it holds nothing else)"
fi
if [ -d "$state/removed-sudoers" ]; then
    echo "  kept $state/removed-sudoers: copies of sudo rule files removed on the Security page;"
    echo "        delete them as root when you no longer need them"
fi
if [ -f "$datadir/icons/hicolor/icon-theme.cache" ] && command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "$datadir/icons/hicolor" || true
fi
exit "$failed"'
echo "Removing the system part (needs root)..."
system_part="removed"
if ! as_root sh -c "$root_script" sh "$datadir" "$SUDOERS_DIR" "$SUDOERS_STATE" "${targets[@]}"; then
    echo "warning: the system part could not be removed completely." >&2
    system_part="kept"
fi

# ---------------------------------------------------------------------------
# User settings outside the widget
# ---------------------------------------------------------------------------
if command -v kwriteconfig6 >/dev/null 2>&1; then
    kwriteconfig6 --file krunnerrc --group Plugins --key "${APPLET_ID}Enabled" --delete --notify "" || true
fi

config_home=${XDG_CONFIG_HOME:-$HOME/.config}
state_home=${XDG_STATE_HOME:-$HOME/.local/state}
cache_home=${XDG_CACHE_HOME:-$HOME/.cache}
data_home=${XDG_DATA_HOME:-$HOME/.local/share}
unit_dir="$config_home/systemd/user"

# The modules of this user and the service that compiles them again.
if [ -e "$unit_dir/$SERVICE" ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user disable --now "$SERVICE" >/dev/null 2>&1 || true
    fi
    # The .wants link too, in case the user manager was not reachable.
    rm -f -- "$unit_dir/$SERVICE" "$unit_dir/plasma-plasmashell.service.wants/$SERVICE"
    rmdir -- "$unit_dir/plasma-plasmashell.service.wants" 2>/dev/null || true
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
    fi
fi
if [ -d "$data_home/superlaunchbox/modules" ]; then
    rm -rf -- "$data_home/superlaunchbox/modules" && echo "  removed $data_home/superlaunchbox/modules/"
    rmdir -- "$data_home/superlaunchbox" 2>/dev/null || true
fi

# The settings window's and the item editor's "Show Advanced Settings" choice (Qt's Settings).
rm -f -- "$config_home/superlaunchbox-ui.conf"

# The helper directories that are gone now (the root step can fail or be refused).
removed_helpers=()
for d in "${helper_paths[@]}"; do
    [ -e "$d" ] || removed_helpers+=("$d")
done

# The login directory of a unit: <state>/superlaunchbox/<token>/login/<itemId>.
login_dir_of() {
    local rest=${1#app-superlaunchbox-}
    rest=${rest%.service}
    printf '%s\n' "$state_home/superlaunchbox/${rest%%_*}/login/${rest#*_}"
}

# Whether a unit starts through a removed helper program: terminal-mode units run slb-run, and
# the scripts in the login directory may call the helpers too.
needs_removed_helper() {
    local d dir
    dir=$(login_dir_of "$1")
    for d in "${removed_helpers[@]}"; do
        grep -qsF -- "$d/" "$unit_dir/$1" && return 0
        [ -d "$dir" ] && grep -rqsF -- "$d/" "$dir" && return 0
    done
    return 1
}

# Disables and deletes the given units and their login directories.
remove_units() {
    local u
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user disable -- "$@" >/dev/null 2>&1 || true
    fi
    # The .wants links, in case the user manager was not reachable.
    for u in "$@"; do
        find "$unit_dir" -path '*.wants/*' -name "$u" -type l -delete 2>/dev/null
        rm -f -- "$unit_dir/$u"
        rm -rf -- "$(login_dir_of "$u")"
    done
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
    fi
}

# Run-at-login units: only files that Super Launchbox generated (first line says so).
units=()
broken=()
for f in "$unit_dir"/app-superlaunchbox-*.service; do
    if [ ! -f "$f" ] || [ -L "$f" ]; then continue; fi
    grep -q '^# Generated by Super Launchbox' <<<"$(head -n 1 "$f")" || continue
    units+=("$(basename "$f")")
    needs_removed_helper "$(basename "$f")" && broken+=("$(basename "$f")")
done
if [ ${#units[@]} -gt 0 ]; then
    echo
    echo "${#units[@]} item(s) are set to run at login:"
    for u in "${units[@]}"; do
        case " ${broken[*]} " in
            *" $u "*) echo "  $u (fails at every login: its helper program was removed)" ;;
            *) echo "  $u" ;;
        esac
    done
    if [ ${#broken[@]} -eq 0 ]; then
        echo "They keep running at login without the widget."
    elif [ ${#broken[@]} -lt ${#units[@]} ]; then
        echo "The others keep running at login without the widget."
    fi
    remove="none"
    case "$login_choice" in
        yes) remove="all" ;;
        ask)
            if ask "Remove these login units?"; then
                remove="all"
            elif [ ${#broken[@]} -gt 0 ] && [ ${#broken[@]} -lt ${#units[@]} ] \
                && ask "Remove only the ${#broken[@]} that no longer work?"; then
                remove="broken"
            fi
            ;;
    esac
    case "$remove" in
        all)
            remove_units "${units[@]}"
            rm -rf -- "$state_home"/superlaunchbox/*/login
            echo "Removed. Items started at this login keep running until they end or you log out."
            ;;
        broken)
            remove_units "${broken[@]}"
            echo "Removed the ${#broken[@]} that no longer work. To remove the others later:"
            echo "uninstall.sh --remove-login-units"
            ;;
        *)
            if [ ${#broken[@]} -gt 0 ]; then
                echo "Kept. The ${#broken[@]} marked above fail at every login until you remove them:"
                echo "uninstall.sh --remove-login-units"
            else
                echo "Kept. To remove them later: uninstall.sh --remove-login-units"
            fi
            ;;
    esac
fi

# Global shortcuts live in KGlobalAccel (kglobalshortcutsrc) under the component of the widget.
shortcuts=()
component=""
if command -v busctl >/dev/null 2>&1; then
    component=$(busctl --user call org.kde.kglobalaccel /kglobalaccel org.kde.KGlobalAccel \
        getComponent s "$APPLET_ID" 2>/dev/null | sed -n 's/^o "\(.*\)"$/\1/p')
    if [ -n "$component" ]; then
        while IFS= read -r name; do
            [ -n "$name" ] && shortcuts+=("$name")
        done < <(busctl --user call org.kde.kglobalaccel "$component" org.kde.kglobalaccel.Component \
                     shortcutNames 2>/dev/null | grep -o '"[^"]*"' | tr -d '"')
    fi
elif grep -qF "[$APPLET_ID]" "$config_home/kglobalshortcutsrc" 2>/dev/null; then
    echo
    echo "Global shortcuts of Super Launchbox are still listed; remove them in"
    echo "System Settings -> Shortcuts (busctl, needed to do it here, is not installed)."
fi
if [ ${#shortcuts[@]} -gt 0 ]; then
    echo
    echo "${#shortcuts[@]} global shortcut(s) of Super Launchbox are still registered."
    echo "Without the widget they do nothing; they only stay listed in System Settings."
    if [ "$shortcut_choice" = "ask" ]; then
        if ask "Remove them?"; then shortcut_choice="yes"; else shortcut_choice="no"; fi
    fi
    if [ "$shortcut_choice" = "yes" ]; then
        for name in "${shortcuts[@]}"; do
            busctl --user call org.kde.kglobalaccel /kglobalaccel org.kde.KGlobalAccel \
                unregister ss "$APPLET_ID" "$name" >/dev/null 2>&1 || true
        done
        busctl --user call org.kde.kglobalaccel "$component" org.kde.kglobalaccel.Component \
            cleanUp >/dev/null 2>&1 || true
        echo "Removed."
    else
        echo "Kept. Remove them later in System Settings -> Shortcuts, or: uninstall.sh --remove-shortcuts"
    fi
fi

echo
kept=()
for d in "$state_home/superlaunchbox" "$cache_home/superlaunchbox" "$data_home/superlaunchbox"; do
    [ -e "$d" ] && kept+=("$d")
done
if [ ${#kept[@]} -gt 0 ]; then
    echo "Kept (history, logs, approvals, icon cache, Wine prefixes); delete by hand if no longer needed:"
    printf '  %s\n' "${kept[@]}"
fi
if [ "$system_part" = "kept" ]; then
    echo "error: the system part (helper programs, passwordless sudo rules) is still installed, at least" >&2
    echo "       in part. Run uninstall.sh again to remove it." >&2
    exit 1
fi
echo "Done. Restart plasmashell: systemctl --user restart plasma-plasmashell.service"
