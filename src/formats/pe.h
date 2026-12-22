// SPDX-License-Identifier: GPL-2.0-or-later
//
// PE (Windows executable) header reader and icon extractor. Hostile input rules as elf.h:
// bounds-checked offsets, capped output (icon ≤ 4 MiB by default), no recursion on the resource
// tree depth, loops in the resource directory terminate.
//
// readPe: machine, DLL flag, .NET (CLR header present), subsystem GUI/console, whether an icon
// resource exists. extractPeIcon: the .ico bytes of the first RT_GROUP_ICON (byte-identical to
// `wrestool -x -t14`), empty when there is none.

#pragma once

#include <QByteArray>
#include <QIODevice>

namespace SLB::Formats
{
struct PeInfo {
    bool valid = false;
    quint16 machine = 0;
    bool dll = false;
    bool dotNet = false;
    enum class Subsystem { Unknown, Gui, Console } subsystem = Subsystem::Unknown;
    bool hasIcon = false;
};

PeInfo readPe(QIODevice &dev);
QByteArray extractPeIcon(QIODevice &dev, qint64 maxBytes = 4 * 1024 * 1024); // .ico bytes of the first RT_GROUP_ICON; empty if none
}
