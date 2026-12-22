// SPDX-License-Identifier: GPL-2.0-or-later
//
// ELF header reader. Treats the input as hostile: every offset and length is bounds-checked
// against the device size, lists are capped (DT_NEEDED 256, sections 512), and nothing recurses on
// attacker-controlled depth. Reads from a random-access QIODevice opened read-only, so tests feed
// QBuffers. Never executes anything.
//
// Results: validity, class and byte order, file type (executable, PIE, static PIE, shared
// library), machine, PT_INTERP, DT_NEEDED, whether a GUI toolkit library is needed (isGuiLibrary),
// the AppImage magic in e_ident[8..10] ("AI\x01" / "AI\x02") and the section table, whose end is
// where an AppImage's squashfs starts (endOfSectionTable()).

#pragma once

#include <QIODevice>
#include <QList>
#include <QString>
#include <QStringList>
#include <QStringView>

namespace SLB::Formats
{
struct ElfInfo {
    bool valid = false;
    bool is64 = false;
    bool littleEndian = true;
    enum class Type { Other, Exec, Pie, StaticPie, SharedLib } type = Type::Other;
    quint16 machine = 0;
    QString machineName; // "x86_64" "aarch64" "i386" "arm" "riscv64" "riscv32" "loongarch64" "loongarch32" or "0x…"
    QString interp; // PT_INTERP, "" if none
    QStringList needed; // DT_NEEDED (max 256)
    bool gui = false; // needed matches GUI list below
    int appImageType = 0; // bytes 8..10 "AI\x01"/"AI\x02"
    quint64 shoff = 0;
    quint16 shentsize = 0, shnum = 0, shstrndx = 0;
    struct Section {
        QString name;
        quint64 offset = 0, size = 0;
    };
    QList<Section> sections; // max 512
    qint64 endOfSectionTable() const; // shoff + shentsize*shnum (AppImage squashfs offset)
};

ElfInfo readElf(QIODevice &dev);

/// GUI libraries: libX11.so*, libxcb.so*, libwayland-client.so*, libQt5Gui*, libQt6Gui*, libgtk-*, libgdk-*,
/// libSDL2*, libSDL3*, libGL.so*, libEGL*, libvulkan*, libglfw*, libSFML-graphics*.
bool isGuiLibrary(QStringView soname);
}
