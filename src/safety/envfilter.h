// SPDX-License-Identifier: GPL-2.0-or-later
//
// Environment rules for items run as root. Plain C++20, no Qt; used by the root helper
// (authoritative) and by the user side (CommandBuilder filters before sending, SafetyChecker
// explains what will be dropped, S12).
//
// buildRootEnv also never forwards PKEXEC_UID, SUDO_UID, SUDO_GID, SUDO_USER and SUDO_COMMAND from
// `requested`, even with allowDangerous, and reports them in `dropped`.

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace slbsafety
{
/// Exact names and prefixes blocked for root items unless allowDangerousEnv:
/// LD_*, GCONV_PATH, PYTHON* (PYTHONUNBUFFERED is allowed), PERL5LIB, PERLLIB, PERL5OPT, RUBYLIB, RUBYOPT,
/// NODE_OPTIONS, NODE_PATH, BASH_ENV, ENV, GIO_MODULE_DIR, GIO_EXTRA_MODULES, QT_PLUGIN_PATH,
/// QT_QPA_PLATFORM_PLUGIN_PATH, LUA_PATH, LUA_CPATH, GTK_PATH, GTK_MODULES, GST_PLUGIN_PATH,
/// MALLOC_*, GLIBC_TUNABLES, PATH, IFS, SHELLOPTS, BASHOPTS, PS4, TMPDIR, the rest of glibc's
/// UNSECURE_ENVVARS (LOCPATH, NLSPATH, GETCONF_DIR, TZDIR, HOSTALIASES, LOCALDOMAIN, RES_OPTIONS,
/// RESOLV_HOST_CONF, NIS_PATH), the driver, helper and library paths of graphics stacks, the web
/// engine, .NET, Wine, PHP, Guile, Tcl and Perl, the terminal database (TERMINFO, TERMINFO_DIRS,
/// TERMCAP), DBUS_SYSTEM_BUS_ADDRESS, and more (envfilter.cpp). buildRootEnv also treats TZ as dangerous
/// when its value names a file (an absolute path after an optional ':', or "..").
bool isDangerous(std::string_view name);
/// isDangerous(name), or TZ with a value that names a file (an absolute path after an optional ':',
/// or one with ".."): glibc then reads that file. What buildRootEnv drops without allowDangerous.
bool isDangerousEntry(std::string_view name, std::string_view value);

/// Builds the final root environment: starts empty; PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin;
/// HOME=/root USER=root LOGNAME=root SHELL=/bin/sh; LANG/LANGUAGE/LC_* and TERM from `requested` if valid;
/// every other requested var unless dangerous (or allowDangerous); display vars from `display` when given;
/// XDG_RUNTIME_DIR = runtimeDirForRoot; DBUS_SESSION_BUS_ADDRESS never set.
std::vector<std::string> buildRootEnv(const std::vector<std::string> &requested, bool allowDangerous, const std::string &waylandAbs,
                                      const std::string &x11Display, const std::string &xauthority, const std::string &runtimeDirForRoot,
                                      std::vector<std::string> *dropped);
}
