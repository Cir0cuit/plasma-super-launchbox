// SPDX-License-Identifier: GPL-2.0-or-later
//
// Terminals — the built-in terminal templates and the argv of the outer terminal unit. Pure.
//
// Templates use {W} (working directory), {T} (title) and {CMD} (expands to several arguments).
// Only konsole and xterm are verified; the others are marked tested=false. argv() resolves
// "default" to tools.defaultTerminalId and "custom" to KShell::splitArgs(custom) with {cmd} /
// {workdir} / {title} (the command is appended when {cmd} is missing); an unavailable terminal
// gives an empty list and *error = "S30". sanitizeTitle cleans an item name for window titles
// and unit descriptions. holdMessageFiles() are the six translated msg.* files of the terminal
// wrapper (one source for run dirs and login dirs).

#pragma once

#include <QList>
#include <QString>
#include <QStringList>

#include "launchplan.h"
#include "toolinfo.h"

namespace SLB::Terminals
{
struct Template {
    QString id, name, binary;
    QStringList argv;
    bool tested;
}; // argv with {W} {T} {CMD} placeholders; {CMD} expands to several args

const QList<Template> &builtins();
/// Expands for the outer unit. app "default" → tools.defaultTerminalId; "custom" → splitArgs(custom) with
/// {cmd} (several args) / {workdir} / {title}; when {cmd} is missing the command is appended. Returns empty + *error (S30) if unavailable.
QStringList argv(const QString &app, const QString &custom, const ToolSnapshot &tools, const QString &workDir, const QString &title,
                 const QStringList &cmd, QString *error);
QString idForBinary(const QString &binaryName); // "konsole" → "konsole"; unknown → ""
QString sanitizeTitle(const QString &name);
/// The six translated msg.* files of the terminal wrapper ({"msg.ok", …, 0600}). Single source for
/// RunTracker (run dirs) and LoginUnit::render (login dirs), so the strings exist once.
QList<FileToWrite> holdMessageFiles();
}
