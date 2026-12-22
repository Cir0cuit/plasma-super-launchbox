// SPDX-License-Identifier: GPL-2.0-or-later
//
// See envfilter.h. Plain C++20, no Qt.
//
// buildRootEnv output order: PATH, HOME, USER, LOGNAME, SHELL; then the accepted requested
// variables in the order of their first appearance (a later duplicate replaces the value in
// place); then WAYLAND_DISPLAY, DISPLAY, XAUTHORITY and XDG_RUNTIME_DIR when given.
//
// Dropped (each name reported once in `dropped`, in order of first appearance):
//  * entries without '=' or with an invalid name (^[A-Za-z_][A-Za-z0-9_]*$), and entries whose
//    value contains a NUL byte (reported with the text before the first '=', unless that is
//    empty);
//  * the names no request can set (kFixedNames), always, even with allowDangerous;
//  * LANG, LANGUAGE, LC_* and TERM whose value contains '/', '%' or ".." (the same rule pkexec
//    applies to the locale variables);
//  * isDangerous() names unless allowDangerous, and TZ when its value names a file (an absolute
//    path, after an optional ':', or one with "..") unless allowDangerous.

#include "envfilter.h"

#include <algorithm>
#include <array>

namespace slbsafety
{
namespace
{
constexpr const char *kRootPathValue = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

constexpr std::array<std::string_view, 74> kDangerousExact = {
    "GCONV_PATH", "PERL5LIB", "PERLLIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "NODE_PATH",
    "BASH_ENV", "ENV", "GIO_MODULE_DIR", "GIO_EXTRA_MODULES", "QT_PLUGIN_PATH",
    "QT_QPA_PLATFORM_PLUGIN_PATH", "LUA_PATH", "LUA_CPATH", "GTK_PATH", "GTK_MODULES", "GST_PLUGIN_PATH",
    "GLIBC_TUNABLES", "PATH", "IFS", "SHELLOPTS", "PS4", "TMPDIR", "QML2_IMPORT_PATH", "QML_IMPORT_PATH",
    "GDK_PIXBUF_MODULE_FILE", "GDK_PIXBUF_MODULEDIR", "GTK_IM_MODULE_FILE", "OPENSSL_CONF",
    "OPENSSL_ENGINES", "OPENSSL_MODULES", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
    "CLASSPATH", "ZDOTDIR", "LESSOPEN", "LESSCLOSE", "SYSTEMD_PAGER", "PAGER", "KDEDIRS",
    // what glibc itself drops for setuid programs (UNSECURE_ENVVARS) and honours in a root program
    // started by sudo or systemd-run (no secure mode): locale data, message catalogs, getconf
    // helpers, time zone files and the resolver's files and options
    "LOCPATH", "NLSPATH", "GETCONF_DIR", "TZDIR", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS", "RESOLV_HOST_CONF", "NIS_PATH",
    "BASHOPTS",
    // more search paths and names of what a program loads or starts: graphics and video drivers
    // (a driver name is put into a file name), the web engine's helper process, .NET start-up
    // hooks, Wine's loader, server and libraries, PHP's configuration, Guile, Tcl and Perl code,
    // the terminal database, and the bus a root program asks for privileged services
    "GBM_BACKENDS_PATH", "GBM_BACKEND", "LIBVA_DRIVERS_PATH", "LIBVA_DRIVER_NAME", "VDPAU_DRIVER_PATH", "VDPAU_DRIVER",
    "QTWEBENGINEPROCESS_PATH", "DOTNET_STARTUP_HOOKS", "WINELOADER", "WINESERVER", "WINEDLLPATH", "PHPRC", "PHP_INI_SCAN_DIR",
    "GUILE_LOAD_PATH", "GUILE_LOAD_COMPILED_PATH", "TCLLIBPATH", "PERL5DB", "TERMINFO", "TERMINFO_DIRS", "TERMCAP",
    "DBUS_SYSTEM_BUS_ADDRESS",
};

// Names no request can set, not even with allowDangerousEnv.
constexpr std::array<std::string_view, 17> kFixedNames = {
    "PATH",        "HOME",          "USER",          "LOGNAME",          "SHELL",       "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",     "SUPERLAUNCHBOX_INVOKING_UID",       "SUPERLAUNCHBOX_RUN_ID",
    "PKEXEC_UID",  "SUDO_UID",      "SUDO_GID",      "SUDO_USER",        "SUDO_COMMAND",
    "WAYLAND_DISPLAY", "DISPLAY",   "XAUTHORITY",
};

bool startsWith(std::string_view s, std::string_view prefix)
{
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool validName(std::string_view name)
{
    if (name.empty()) {
        return false;
    }
    for (std::size_t i = 0; i < name.size(); ++i) {
        const char c = name[i];
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
        const bool digit = c >= '0' && c <= '9';
        if (!(alpha || (i > 0 && digit))) {
            return false;
        }
    }
    return true;
}

bool isFixed(std::string_view name)
{
    return std::find(kFixedNames.begin(), kFixedNames.end(), name) != kFixedNames.end();
}

bool isLocaleOrTerm(std::string_view name)
{
    return name == "LANG" || name == "LANGUAGE" || name == "TERM" || startsWith(name, "LC_");
}

bool unsafeLocaleValue(std::string_view value)
{
    return value.find('/') != std::string_view::npos || value.find('%') != std::string_view::npos || value.find("..") != std::string_view::npos;
}

// TZ names a file when its value (after an optional ':') is an absolute path or climbs out of the
// zone folder with ".."; glibc then reads that file. A zone name ("Europe/Amsterdam") is fine.
bool tzNamesFile(std::string_view value)
{
    if (!value.empty() && value[0] == ':') {
        value.remove_prefix(1);
    }
    return (!value.empty() && value[0] == '/') || value.find("..") != std::string_view::npos;
}

void addDropped(std::vector<std::string> *dropped, std::string_view name)
{
    if (!dropped || name.empty()) {
        return;
    }
    if (std::find(dropped->begin(), dropped->end(), name) == dropped->end()) {
        dropped->emplace_back(name);
    }
}
}

bool isDangerous(std::string_view name)
{
    if (std::find(kDangerousExact.begin(), kDangerousExact.end(), name) != kDangerousExact.end()) {
        return true;
    }
    if (startsWith(name, "LD_") || startsWith(name, "MALLOC_")) {
        return true;
    }
    // driver and plugin search paths (GL, EGL/GLX vendor libraries, Vulkan, GStreamer), Lua's
    // startup chunk and git's hooks and helpers
    for (std::string_view prefix : {"LIBGL_", "__EGL_", "__GLX_", "VK_", "GST_PLUGIN_", "LUA_INIT", "GIT_"}) {
        if (startsWith(name, prefix)) {
            return true;
        }
    }
    if (startsWith(name, "PYTHON")) {
        return name != "PYTHONUNBUFFERED";
    }
    return false;
}

bool isDangerousEntry(std::string_view name, std::string_view value)
{
    return isDangerous(name) || (name == "TZ" && tzNamesFile(value));
}

std::vector<std::string> buildRootEnv(const std::vector<std::string> &requested, bool allowDangerous, const std::string &waylandAbs,
                                      const std::string &x11Display, const std::string &xauthority, const std::string &runtimeDirForRoot,
                                      std::vector<std::string> *dropped)
{
    std::vector<std::string> env = {
        std::string("PATH=") + kRootPathValue, "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/sh",
    };
    const std::size_t fixedCount = env.size();

    for (const std::string &entry : requested) {
        const std::size_t eq = entry.find('=');
        const std::string_view name = std::string_view(entry).substr(0, eq == std::string::npos ? entry.size() : eq);
        if (eq == std::string::npos || !validName(name)) {
            addDropped(dropped, name);
            continue;
        }
        const std::string_view value = std::string_view(entry).substr(eq + 1);
        if (value.find('\0') != std::string_view::npos) {
            addDropped(dropped, name);
            continue;
        }
        if (isFixed(name)) {
            addDropped(dropped, name);
            continue;
        }
        if (isLocaleOrTerm(name)) {
            if (unsafeLocaleValue(value)) {
                addDropped(dropped, name);
                continue;
            }
        } else if (isDangerousEntry(name, value) && !allowDangerous) {
            addDropped(dropped, name);
            continue;
        }
        // Last one wins, in the position of the first one.
        bool replaced = false;
        for (std::size_t i = fixedCount; i < env.size(); ++i) {
            if (env[i].size() > name.size() && env[i].compare(0, name.size(), name) == 0 && env[i][name.size()] == '=') {
                env[i] = entry;
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            env.push_back(entry);
        }
    }

    if (!waylandAbs.empty()) {
        env.push_back("WAYLAND_DISPLAY=" + waylandAbs);
    }
    if (!x11Display.empty()) {
        env.push_back("DISPLAY=" + x11Display);
    }
    if (!xauthority.empty()) {
        env.push_back("XAUTHORITY=" + xauthority);
    }
    if (!runtimeDirForRoot.empty()) {
        env.push_back("XDG_RUNTIME_DIR=" + runtimeDirForRoot);
    }
    return env;
}
}
