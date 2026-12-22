// SPDX-License-Identifier: GPL-2.0-or-later
//
// See envbuilder.h. The layers L1 (base), L2 (runner), L3 (buffering), L4 (item), L5 (mode) and
// L6 (activation) are applied in order to one name → value map and one set of names to unset (a
// later layer wins; setting a name removes it from `unset` and vice versa). Values are never
// expanded.
//
// Implementation notes:
//  * L1 user, inheritEnv: every valid baseEnv entry except dropList(). !inheritEnv: the minimal
//    list is kept; every other valid name of baseEnv goes to `unset` (dropList names are skipped:
//    the manager does not have them). L1 root: LANG, LANGUAGE, LC_* only.
//  * L3 (buffering) is decided from the program argv (an interpreter or venv python before the
//    item file, or an item file named *.py / *.pyw); CommandBuilder adds the hint-based case
//    (an executable script whose shebang names python) because the hints are not passed here.
//  * L4 for root drops slbsafety::isDangerous names unless allowDangerousEnv, and always the fixed
//    names (rootFixedNames()). Invalid L4 entries are dropped here; CommandBuilder refuses them
//    first with E15. L2 entries get the same check: they carry item settings too (winePrefix,
//    pythonVenv, protonPath), and CommandBuilder refuses invalid ones with E15.
//  * L5 forced values win over L4, soft values apply only when L4 did not name the variable. For
//    root, the display variables (WAYLAND_DISPLAY, DISPLAY, XAUTHORITY) never come from L5: they
//    are fixed names and travel only in the DISPLAY message.
//  * L6: user runs get XDG_ACTIVATION_TOKEN when a token is given and the mode is not headless,
//    else both activation names are unset; root runs get the token only with rootDisplay.
//  * Terminal mode: TERM and COLORTERM are never in `set` and never in `unset`, whatever
//    inheritEnv, L2 or L4 say: an unset would remove what the terminal and launch.sh provide.

#include "envbuilder.h"

#include <QMap>
#include <QRegularExpression>
#include <QSet>

#include "envfilter.h"
#include "slbglobal.h"

namespace SLB::EnvBuilder
{
namespace
{
const QStringList &minimalList()
{
    static const QStringList list = {
        QStringLiteral("HOME"),
        QStringLiteral("USER"),
        QStringLiteral("LOGNAME"),
        QStringLiteral("SHELL"),
        QStringLiteral("PATH"),
        QStringLiteral("LANG"),
        QStringLiteral("LANGUAGE"),
        QStringLiteral("TZ"),
        QStringLiteral("DISPLAY"),
        QStringLiteral("WAYLAND_DISPLAY"),
        QStringLiteral("XAUTHORITY"),
        QStringLiteral("XDG_RUNTIME_DIR"),
        QStringLiteral("XDG_SESSION_TYPE"),
        QStringLiteral("XDG_SESSION_DESKTOP"),
        QStringLiteral("XDG_CURRENT_DESKTOP"),
        QStringLiteral("XDG_DATA_DIRS"),
        QStringLiteral("XDG_CONFIG_DIRS"),
        QStringLiteral("DBUS_SESSION_BUS_ADDRESS"),
    };
    return list;
}

const QSet<QString> &rootFixedNames()
{
    static const QSet<QString> names = {
        QStringLiteral("PATH"),
        QStringLiteral("HOME"),
        QStringLiteral("USER"),
        QStringLiteral("LOGNAME"),
        QStringLiteral("SHELL"),
        QStringLiteral("XDG_RUNTIME_DIR"),
        QStringLiteral("DBUS_SESSION_BUS_ADDRESS"),
        QStringLiteral("SUPERLAUNCHBOX_INVOKING_UID"),
        QStringLiteral("SUPERLAUNCHBOX_RUN_ID"),
        QStringLiteral("PKEXEC_UID"),
        QStringLiteral("SUDO_UID"),
        QStringLiteral("SUDO_GID"),
        QStringLiteral("SUDO_USER"),
        QStringLiteral("SUDO_COMMAND"),
        QStringLiteral("WAYLAND_DISPLAY"),
        QStringLiteral("DISPLAY"),
        QStringLiteral("XAUTHORITY"),
    };
    return names;
}

bool isLocale(const QString &name)
{
    return name == QLatin1String("LANG") || name == QLatin1String("LANGUAGE") || name.startsWith(QLatin1String("LC_"));
}

bool validName(const QString &name)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*\\z"));
    return re.match(name).hasMatch();
}

bool validValue(const QString &value)
{
    for (const QChar c : value) {
        const ushort u = c.unicode();
        if ((u < 0x20 && u != 0x09) || u == 0x7F) {
            return false;
        }
    }
    // unpaired surrogates cannot be encoded as UTF-8
    return QString::fromUtf8(value.toUtf8()) == value;
}

bool isPythonWord(const QString &w)
{
    static const QRegularExpression re(QStringLiteral("^python[0-9.]*\\z"));
    return re.match(w.section(QLatin1Char('/'), -1)).hasMatch();
}

struct Env {
    QMap<QString, QString> set;
    QSet<QString> unset;
    void put(const QString &n, const QString &v)
    {
        set.insert(n, v);
        unset.remove(n);
    }
    void drop(const QString &n)
    {
        set.remove(n);
        unset.insert(n);
    }
};

void applyPairs(Env &e, const QStringList &pairs, bool forRoot, bool allowDangerous)
{
    for (const QString &p : pairs) {
        const qsizetype eq = p.indexOf(QLatin1Char('='));
        if (eq <= 0) {
            continue;
        }
        const QString name = p.left(eq);
        const QString value = p.mid(eq + 1);
        // invalid L2 entries are dropped (CommandBuilder refuses such a plan with E15 first)
        if (!validName(name) || !validValue(value)) {
            continue;
        }
        if (forRoot && (rootFixedNames().contains(name) || (!allowDangerous && slbsafety::isDangerousEntry(name.toStdString(), value.toStdString())))) {
            continue;
        }
        e.put(name, value);
    }
}

/// L3 "auto": the program is python when an interpreter word before the item file is python*
/// or the item file is named *.py / *.pyw.
bool programIsPython(const ProgramResolver::Result &prog)
{
    const int last = prog.itemArgIndex < 0 ? 1 : prog.itemArgIndex;
    for (int i = 0; i < last && i < prog.argv.size(); ++i) {
        if (isPythonWord(prog.argv.at(i))) {
            return true;
        }
    }
    if (prog.itemArgIndex >= 0 && prog.itemArgIndex < prog.argv.size()) {
        const QString f = prog.argv.at(prog.itemArgIndex).toLower();
        return f.endsWith(QLatin1String(".py")) || f.endsWith(QLatin1String(".pyw"));
    }
    return false;
}
}

QStringList dropList()
{
    static const QStringList list = {
        QStringLiteral("INVOCATION_ID"),
        QStringLiteral("JOURNAL_STREAM"),
        QStringLiteral("SYSTEMD_EXEC_PID"),
        QStringLiteral("MANAGERPID"),
        QStringLiteral("NOTIFY_SOCKET"),
        QStringLiteral("LISTEN_PID"),
        QStringLiteral("LISTEN_FDS"),
        QStringLiteral("LISTEN_FDNAMES"),
        QStringLiteral("WATCHDOG_PID"),
        QStringLiteral("WATCHDOG_USEC"),
        QStringLiteral("MEMORY_PRESSURE_WATCH"),
        QStringLiteral("MEMORY_PRESSURE_WRITE"),
        QStringLiteral("CREDENTIALS_DIRECTORY"),
        QStringLiteral("RUNTIME_DIRECTORY"),
        QStringLiteral("STATE_DIRECTORY"),
        QStringLiteral("CACHE_DIRECTORY"),
        QStringLiteral("LOGS_DIRECTORY"),
        QStringLiteral("CONFIGURATION_DIRECTORY"),
        QStringLiteral("PIDFILE"),
        QStringLiteral("TRIGGER_UNIT"),
        QStringLiteral("TRIGGER_PATH"),
        QStringLiteral("TRIGGER_TIMER_REALTIME_USEC"),
        QStringLiteral("TRIGGER_TIMER_MONOTONIC_USEC"),
        QStringLiteral("PWD"),
        QStringLiteral("OLDPWD"),
        QStringLiteral("SHLVL"),
        QStringLiteral("_"),
        QStringLiteral("DESKTOP_STARTUP_ID"),
        QStringLiteral("XDG_ACTIVATION_TOKEN"),
    };
    return list;
}

Result build(const EffectiveSettings &s, const ProgramResolver::Result &prog, const QProcessEnvironment &baseEnv, const QString &activationToken, bool forRoot)
{
    Env e;
    const QStringList drop = dropList();
    const bool terminal = s.runMode == QLatin1String("terminal");
    const bool headless = s.runMode == QLatin1String("headless");

    // L1 base
    for (const QString &name : baseEnv.keys()) {
        if (!validName(name) || drop.contains(name)) {
            continue;
        }
        const QString value = baseEnv.value(name);
        if (!validValue(value)) {
            continue;
        }
        if (forRoot) {
            if (isLocale(name)) {
                e.put(name, value);
            }
        } else if (s.inheritEnv || isLocale(name) || minimalList().contains(name)) {
            e.put(name, value);
        } else {
            e.drop(name);
        }
    }

    // L2 runner
    applyPairs(e, prog.setEnv, forRoot, s.allowDangerousEnv);
    for (const QString &n : prog.unsetEnv) {
        if (!validName(n)) {
            continue;
        }
        e.drop(n);
    }

    // L3 buffering (soft: L4 may override it below)
    if (!terminal && s.unbufferedOutput != QLatin1String("off")) {
        if (s.unbufferedOutput == QLatin1String("on") || programIsPython(prog)) {
            e.put(QStringLiteral("PYTHONUNBUFFERED"), QStringLiteral("1"));
        }
    }

    // L4 item
    for (auto it = s.env.constBegin(); it != s.env.constEnd(); ++it) {
        const QString &name = it.key();
        if (!validName(name)) {
            continue;
        }
        const bool dangerous = it.value().has_value() ? slbsafety::isDangerousEntry(name.toStdString(), it.value()->toStdString())
                                                      : slbsafety::isDangerous(name.toStdString());
        if (forRoot && (rootFixedNames().contains(name) || (!s.allowDangerousEnv && dangerous))) {
            continue;
        }
        if (it.value().has_value()) {
            if (validValue(*it.value())) {
                e.put(name, *it.value());
            }
        } else {
            e.drop(name);
        }
    }

    // L5 mode
    if (headless) {
        const bool xvfb = s.headlessXvfb;
        auto soft = [&](const QString &n, const QString &v) {
            if (!s.env.contains(n)) {
                e.put(n, v);
            }
        };
        if (!forRoot) {
            e.put(QStringLiteral("WAYLAND_DISPLAY"), QStringLiteral("superlaunchbox-no-display"));
            e.drop(QStringLiteral("DISPLAY"));
            e.drop(QStringLiteral("XAUTHORITY"));
        }
        e.drop(QStringLiteral("XDG_ACTIVATION_TOKEN"));
        e.drop(QStringLiteral("DESKTOP_STARTUP_ID"));
        e.put(QStringLiteral("XDG_SESSION_TYPE"), xvfb ? QStringLiteral("x11") : QStringLiteral("tty"));
        if (xvfb) {
            soft(QStringLiteral("QT_QPA_PLATFORM"), QStringLiteral("xcb"));
            soft(QStringLiteral("GDK_BACKEND"), QStringLiteral("x11"));
            soft(QStringLiteral("SDL_VIDEODRIVER"), QStringLiteral("x11"));
            soft(QStringLiteral("ELECTRON_OZONE_PLATFORM_HINT"), QStringLiteral("x11"));
        } else if (s.headlessOffscreenToolkits) {
            soft(QStringLiteral("QT_QPA_PLATFORM"), QStringLiteral("offscreen"));
            soft(QStringLiteral("SDL_VIDEODRIVER"), QStringLiteral("dummy"));
        }
    }

    // L6 activation
    if (forRoot) {
        if (s.rootDisplay && !headless && !activationToken.isEmpty()) {
            e.put(QStringLiteral("XDG_ACTIVATION_TOKEN"), activationToken);
        }
    } else if (!activationToken.isEmpty() && !headless) {
        e.put(QStringLiteral("XDG_ACTIVATION_TOKEN"), activationToken);
    } else {
        e.drop(QStringLiteral("XDG_ACTIVATION_TOKEN"));
        e.drop(QStringLiteral("DESKTOP_STARTUP_ID"));
    }

    // The terminal sets TERM and COLORTERM and launch.sh forwards them, so neither is set nor
    // unset here (UnsetEnvironment= is applied after Environment= and would remove both).
    if (terminal) {
        for (const QString &n : {QStringLiteral("TERM"), QStringLiteral("COLORTERM")}) {
            e.set.remove(n);
            e.unset.remove(n);
        }
    }

    Result r;
    for (auto it = e.set.constBegin(); it != e.set.constEnd(); ++it) {
        r.set << it.key() + QLatin1Char('=') + it.value();
    }
    if (!forRoot) {
        r.unset = QStringList(e.unset.begin(), e.unset.end());
        r.unset.sort();
    }
    return r;
}
}
