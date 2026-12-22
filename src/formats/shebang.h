// SPDX-License-Identifier: GPL-2.0-or-later
//
// Shebang parsing: the interpreter as written, its single argument, the normalised program (for
// "/usr/bin/env [-S] [options] prog" the program after the env options; `env -S` is split with
// KShell-compatible rules), and the problems that make the kernel refuse or misread the line: a
// UTF-8 BOM, a CRLF line ending, a line longer than the kernel limit. Input is the first bytes of
// the file; nothing is executed.
//
// normaliseProgram maps versioned and alias names to the extension-table program ids
// (python3.14 → python3, pwsh → powershell, …).

#pragma once

#include <QByteArray>
#include <QString>

#include <optional>

namespace SLB::Formats
{
struct Shebang {
    QString interp;
    QString arg;
    QString program;
    QString problem; // problem "" | "bom" | "crlf" | "too-long"
};

std::optional<Shebang> parseShebang(const QByteArray &head); // env -S split with KShell-compatible rules
QString normaliseProgram(const QString &program); // python3.14 → python3, pwsh → powershell, …
}
