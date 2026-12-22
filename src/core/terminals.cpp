// SPDX-License-Identifier: GPL-2.0-or-later
//
// See terminals.h. Implementation notes:
//
//  * Built-in templates are stored as word lists: {W} and {T} are replaced as substrings of a
//    word, {CMD} must be a whole word and expands to the words of `cmd`. argv[0] is
//    always the `path` of the installed TerminalInfo with that id, never the bare binary.
//  * Custom templates (and "custom-kde") are split with KShell::splitArgs(AbortOnMeta |
//    TildeExpand). KShell counts '{' and '}' as shell meta characters, so "{cmd}"
//    would always fail with FoundMeta. The placeholders {cmd}, {workdir} and {title} are
//    therefore swapped for private-use code points before the split and swapped back afterwards; a
//    template that already contains those code points is refused (E13). {cmd} inside a longer word
//    is refused as well (E13): it stands for several words.
//  * "custom-kde": TerminalApplication is a command line, as Plasma itself uses it (a program, its
//    arguments, then -e and the command). argv[0] is the path of the tools.terminals entry with
//    id "custom-kde" when ToolProbe listed one, else the word as written. A custom template's argv[0] is returned as
//    written; CommandBuilder resolves a bare name through the base PATH and reports
//    E05 when it is missing.
//  * sanitizeTitle removes C0/C1 control characters (LoginUnit replaces them with a space instead),
//    maps ; $ ` \ to spaces, collapses spaces, trims and cuts after 80 code points.

#include "terminals.h"

#include <KLocalizedString>
#include <KShell>

#include "slbglobal.h"

namespace SLB::Terminals
{
namespace
{
const QString kCmd = QStringLiteral("{CMD}");
const QString kW = QStringLiteral("{W}");
const QString kT = QStringLiteral("{T}");

// Private-use stand-ins for the custom placeholders while KShell splits the template.
const QChar kSentCmd(0xE000);
const QChar kSentWorkdir(0xE001);
const QChar kSentTitle(0xE002);

Template make(const char *id, const char *name, const char *tpl, bool tested)
{
    const QStringList words = QString::fromLatin1(tpl).split(QLatin1Char(' '));
    return Template{QString::fromLatin1(id), QString::fromLatin1(name), words.first(), words, tested};
}

const TerminalInfo *installed(const ToolSnapshot &tools, const QString &id)
{
    for (const TerminalInfo &t : tools.terminals) {
        if (t.id == id && !t.path.isEmpty()) {
            return &t;
        }
    }
    return nullptr;
}

QStringList expandBuiltin(const Template &tpl, const QString &path, const QString &workDir, const QString &title, const QStringList &cmd)
{
    QStringList out;
    for (int i = 0; i < tpl.argv.size(); ++i) {
        const QString &w = tpl.argv.at(i);
        if (i == 0) {
            out << path;
        } else if (w == kCmd) {
            out << cmd;
        } else {
            QString x = w;
            x.replace(kW, workDir);
            x.replace(kT, title);
            out << x;
        }
    }
    return out;
}

QStringList expandCustom(const QString &tpl, const QString &workDir, const QString &title, const QStringList &cmd, QString *error)
{
    for (const QChar c : tpl) {
        if (c.unicode() >= 0xE000 && c.unicode() <= 0xE00F) {
            *error = QStringLiteral("E13");
            return {};
        }
    }
    QString masked = tpl;
    masked.replace(QStringLiteral("{cmd}"), QString(kSentCmd));
    masked.replace(QStringLiteral("{workdir}"), QString(kSentWorkdir));
    masked.replace(QStringLiteral("{title}"), QString(kSentTitle));
    KShell::Errors err = KShell::NoError;
    const QStringList words = KShell::splitArgs(masked, KShell::AbortOnMeta | KShell::TildeExpand, &err);
    if (err != KShell::NoError || words.isEmpty()) {
        *error = QStringLiteral("E13");
        return {};
    }
    QStringList out;
    bool hadCmd = false;
    for (const QString &w : words) {
        if (w == QString(kSentCmd)) {
            out << cmd;
            hadCmd = true;
            continue;
        }
        if (w.contains(kSentCmd)) {
            *error = QStringLiteral("E13");
            return {};
        }
        QString x = w;
        x.replace(kSentWorkdir, workDir);
        x.replace(kSentTitle, title);
        out << x;
    }
    if (out.isEmpty() || out.first().isEmpty()) {
        *error = QStringLiteral("E13");
        return {};
    }
    if (!hadCmd) {
        out << cmd;
    }
    return out;
}

bool isControl(char32_t c)
{
    return c < 0x20 || (c >= 0x7F && c <= 0x9F);
}
}

const QList<Template> &builtins()
{
    static const QList<Template> list = {
        make("konsole", "Konsole", "konsole --separate --workdir {W} -p tabtitle={T} -e {CMD}", true),
        make("xterm", "XTerm", "xterm -T {T} -e {CMD}", true),
        make("kitty", "kitty", "kitty --directory {W} --title {T} {CMD}", false),
        make("alacritty", "Alacritty", "alacritty --working-directory {W} -T {T} -e {CMD}", false),
        make("foot", "foot", "foot --working-directory={W} --title={T} {CMD}", false),
        make("wezterm", "WezTerm", "wezterm start --always-new-process --cwd {W} -- {CMD}", false),
        make("gnome-terminal", "GNOME Terminal", "gnome-terminal --working-directory={W} --title={T} -- {CMD}", false),
        make("kgx", "GNOME Console", "kgx --working-directory={W} -T {T} -e {CMD}", false),
        make("ptyxis", "Ptyxis", "ptyxis --new-window --working-directory={W} --title={T} -- {CMD}", false),
        make("xdg-terminal-exec", "xdg-terminal-exec", "xdg-terminal-exec --dir={W} --title={T} {CMD}", false),
    };
    return list;
}

QStringList argv(const QString &app, const QString &custom, const ToolSnapshot &tools, const QString &workDir, const QString &title,
                 const QStringList &cmd, QString *error)
{
    QString dummy;
    QString &err = error ? *error : dummy;
    err.clear();

    QString id = app;
    if (id.isEmpty() || id == QLatin1String("default")) {
        id = tools.defaultTerminalId;
    }
    if (id == QLatin1String("custom")) {
        return expandCustom(custom, workDir, title, cmd, &err);
    }
    if (id == QLatin1String("custom-kde")) {
        if (tools.kdeTerminalApplication.isEmpty()) {
            err = QStringLiteral("S30");
            return {};
        }
        QStringList out = expandCustom(tools.kdeTerminalApplication + QStringLiteral(" -e {cmd}"), workDir, title, cmd, &err);
        if (!out.isEmpty()) {
            if (const TerminalInfo *t = installed(tools, id)) {
                out[0] = t->path;
            }
        }
        return out;
    }
    for (const Template &tpl : builtins()) {
        if (tpl.id != id) {
            continue;
        }
        if (const TerminalInfo *t = installed(tools, id)) {
            return expandBuiltin(tpl, t->path, workDir, title, cmd);
        }
        break;
    }
    err = QStringLiteral("S30");
    return {};
}

QString idForBinary(const QString &binaryName)
{
    const QString base = binaryName.section(QLatin1Char('/'), -1);
    for (const Template &tpl : builtins()) {
        if (tpl.binary == base) {
            return tpl.id;
        }
    }
    return QString();
}

QString sanitizeTitle(const QString &name)
{
    QString out;
    out.reserve(name.size());
    bool space = false;
    for (const char32_t c : name.toUcs4()) {
        if (isControl(c)) {
            continue;
        }
        const bool isSpace = c == U' ' || c == U';' || c == U'$' || c == U'`' || c == U'\\';
        if (isSpace) {
            space = true;
            continue;
        }
        if (space && !out.isEmpty()) {
            out.append(QLatin1Char(' '));
        }
        space = false;
        const char32_t buf[1] = {c};
        out.append(QString::fromUcs4(buf, 1));
    }
    const QList<uint> points = out.toUcs4();
    if (points.size() > 80) {
        out = QString::fromUcs4(reinterpret_cast<const char32_t *>(points.constData()), 80).trimmed();
    }
    if (out.isEmpty()) {
        return QStringLiteral("Super Launchbox");
    }
    return out;
}

QList<FileToWrite> holdMessageFiles()
{
    auto file = [](const char *name, const QString &text) {
        QString line = text;
        line.remove(QLatin1Char('\n'));
        line.remove(QLatin1Char('\r'));
        return FileToWrite{QString::fromLatin1(name), (line + QLatin1Char('\n')).toUtf8(), 0600};
    };
    return {
        file("msg.ok", i18nc("terminal wrapper", "Finished (exit code @CODE@).")),
        file("msg.fail", i18nc("terminal wrapper", "Failed with exit code @CODE@.")),
        file("msg.signal", i18nc("terminal wrapper", "Exit code @CODE@ (signal @SIGNAL@).")),
        file("msg.killed", i18nc("terminal wrapper", "Killed (exit code @CODE@).")),
        file("msg.press", i18nc("terminal wrapper", "Press Enter to close.")),
        file("msg.shell", i18nc("terminal wrapper", "Type exit to close this window.")),
    };
}
}
