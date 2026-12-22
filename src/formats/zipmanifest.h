// SPDX-License-Identifier: GPL-2.0-or-later
//
// Jar manifest reader: finds META-INF/MANIFEST.MF through the zip central directory (stored or
// deflate, zip64 too), reads at most its first 64 KiB, joins the 72-byte continuation lines and
// returns Main-Class, Implementation-Title and Implementation-Version of the main section. Hostile
// input rules as elf.h.

#pragma once

#include <QIODevice>
#include <QString>

namespace SLB::Formats
{
struct JarManifest {
    bool valid = false;
    QString mainClass, title, version;
};

JarManifest readJarManifest(QIODevice &dev); // central directory → META-INF/MANIFEST.MF (stored or deflate), first 64 KiB, 72-byte continuation lines
}
