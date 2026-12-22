// SPDX-License-Identifier: GPL-2.0-or-later
//
// Desktop entries and Flatpak refs. Reads with KDesktopFile and expands Exec with KService +
// KIO::DesktopExecParser. Absolute paths only (a relative path makes KDesktopFile look in the XDG
// application directories).
//
//  * read(): type, names, Terminal=, NoDisplay=, Hidden=, whether the file is authorised
//    (KDesktopFile::isAuthorizedDesktopFile; false → S15), TryExec missing (S26),
//    X-KDE-SubstituteUID (S28, never elevated automatically), actions, the Exec program. The URL of
//    a Type=Link entry is read with KDesktopFile::readUrl(): an absolute path becomes a file: URL.
//  * execArgv(): KService(absPath) + setTerminal(false) + DesktopExecParser(service, urls)
//    .resultingArguments(); action = "" or a [Desktop Action <id>]; argv[0] absolute, or empty with
//    *error ("Could not find the program …"). An inserted elevator (kdesu / su wrapper) is
//    stripped. The URLs are the user's arguments (argUrls()); they are passed only where the Exec
//    line takes them as they are (N18).
//  * readFlatpakRef(): [Flatpak Ref] Name/Branch/Title/Icon → name = Title, execProgram = Name.

#pragma once

#include <QList>
#include <QString>
#include <QStringList>
#include <QUrl>

namespace SLB
{
struct LaunchInput;
}

namespace SLB::DesktopEntry
{
struct Info {
    bool valid = false;
    QString type;
    QString name, comment, icon, url, workDir;
    bool terminal = false;
    bool noDisplay = false;
    bool hidden = false; // Hidden=true: the entry counts as deleted (Desktop Entry Specification)
    bool authorized = false;
    bool tryExecMissing = false;
    bool substituteUid = false;
    QStringList actions;
    QString execProgram;
};

Info read(const QString &absPath); // KDesktopFile; absolute paths only
/// KService(absPath) + setTerminal(false) + KIO::DesktopExecParser(service, urls).resultingArguments().
/// action = "" or a Desktop Action id. Returns argv (argv[0] absolute) or empty + *error ("Could not find the program …").
QStringList execArgv(const QString &absPath, const QList<QUrl> &urls, const QString &action, QString *error);
/// The user's arguments (settings.args + extraArgs) as the URLs of an Exec line: an address stays one, any
/// other word is a file, relative to workDir. A launcher takes files and addresses, never options: a word that
/// begins with "-" becomes an empty URL, which no Exec line takes. `./-name` is the file of that name.
QList<QUrl> argUrls(const QStringList &args, const QString &workDir);
/// Fills in.desktopArgv of a Type=Application launcher: execArgv() of in.desktopAction with the arguments that
/// count now (argUrls() of settings.args + extraArgs without the words that begin with "-", settings.workingDir).
/// To be called again whenever one of these changes. From the same read of the file: in.desktopPlainArgv, the line
/// without those arguments (execArgv() with no URLs), in.desktopArgsPassed, whether the line took them (N18
/// when not), and in.desktopOptionsLeftOut, whether it took them without options that were given too (N28).
/// Other items: true, nothing done. false + *error: the Exec line cannot be used, the fields are empty or false (E12).
bool expandExec(LaunchInput &in, QString *error);
Info readFlatpakRef(const QString &absPath); // [Flatpak Ref] Name/Branch/Title/Icon → name=Title, execProgram=Name (app id)
}
