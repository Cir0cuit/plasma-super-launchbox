#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Extracts the translatable strings of Super Launchbox into
#   $podir/plasma_applet_io.github.cir0cuit.superlaunchbox.pot
#
# Sources: the QML and JavaScript files of package/ and the C++ files of src/ (the C++ modules
# translate their own messages in the same domain). The polkit policy is not extracted: polkit
# cannot use these catalogues.
#
# Works standalone (sh po/Messages.sh, writes next to this script) and under KDE's scripty, which
# sets $XGETTEXT (the xgettext command line) and $podir (the output directory). The keywords of
# the domain functions are always added, because the package calls only i18nd, i18ndc, i18ndp
# and i18ndcp with an explicit domain and a plain $XGETTEXT would not know them. JS libraries
# mark strings with I18N_NOOP.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/.." && pwd)
podir=${podir:-$here}
domain="plasma_applet_io.github.cir0cuit.superlaunchbox"

XGETTEXT=${XGETTEXT:-"xgettext --package-name=plasma-super-launchbox --msgid-bugs-address=https://github.com/Cir0cuit/plasma-super-launchbox/issues"}
keywords="-ki18n:1 -ki18nc:1c,2 -ki18np:1,2 -ki18ncp:1c,2,3 \
    -ki18nd:2 -ki18ndc:2c,3 -ki18ndp:2,3 -ki18ndcp:2c,3,4 \
    -kxi18n:1 -kxi18nc:1c,2 -kxi18np:1,2 -kxi18ncp:1c,2,3 \
    -kI18N_NOOP:1 -kI18NC_NOOP:1c,2 -kI18N_NOOP2:1c,2 -kI18N_NOOP2_NOSTRIP:1c,2"
pot="$podir/$domain.pot"

cd "$src"
cxx_files=$(find package src \( -name '*.qml' -o -name '*.cpp' \) -type f | LC_ALL=C sort)
js_files=$(find package -name '*.js' -type f | LC_ALL=C sort)
if [ -z "$cxx_files" ]; then
    echo "Messages.sh: no source files found under $src" >&2
    exit 1
fi

# Two passes into one catalogue: QML and C++ with the C++ parser (the KDE convention for QML),
# then the .pragma library files with the JavaScript parser, which understands their regular
# expression literals. File names in this tree contain no spaces, and the variables are word
# lists by contract.
# shellcheck disable=SC2086
$XGETTEXT --from-code=UTF-8 --force-po -C --kde -ci18n $keywords $cxx_files -o "$pot"
if [ -n "$js_files" ]; then
    # shellcheck disable=SC2086
    $XGETTEXT --from-code=UTF-8 -L JavaScript -ci18n $keywords --join-existing $js_files -o "$pot"
fi
echo "Wrote $pot"
