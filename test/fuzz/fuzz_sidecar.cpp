// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target for the sidecar: the `.launchbox.json` validation of Sidecar::read / readChecked and
// the path conversion of importOverride / exportOverride.
//
// Every input is written as the sidecar of a scratch folder and read back; each item entry is then
// imported, exported and applied again. The input is also used as a raw "./rel" path value. The
// invariants checked (abort on violation, so the corpus runner and libFuzzer both report it):
//  * an imported path value is either dropped or lies inside the folder root (no ".." escape);
//  * an imported entry never carries runAsRoot, elevationMethod, rootDisplay or allowDangerousEnv,
//    nor any local-only field;
//  * read() never returns a document for a state other than ok / newer.

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QJsonObject>
#include <QString>
#include <QTemporaryDir>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>

#include <unistd.h>

#include "sidecar.h"

using namespace Qt::StringLiterals;
using namespace SLB;

namespace
{
std::unique_ptr<QTemporaryDir> s_dir;

void check(bool ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "fuzz_sidecar: invariant violated: %s\n", what);
        abort();
    }
}

void checkInside(const QJsonObject &settings, const QString &root)
{
    for (const QString &field : {u"workingDir"_s, u"pythonVenv"_s, u"winePrefix"_s, u"interpreter"_s, u"wineBinary"_s, u"protonPath"_s, u"javaBinary"_s}) {
        const QString v = settings.value(field).toString();
        if (v.startsWith(root + QLatin1Char('/')) || v == root) {
            check(!QDir::cleanPath(v).contains(u"/../"_s) && QDir::cleanPath(v).startsWith(root), "path outside the folder");
        }
    }
}

void checkImported(const QJsonObject &in, const QString &root)
{
    const QJsonObject s = in.value(u"settings"_s).toObject();
    for (const QString &f : {u"runAsRoot"_s, u"elevationMethod"_s, u"rootDisplay"_s, u"allowDangerousEnv"_s}) {
        check(!s.contains(f), "a root field came through a sidecar");
    }
    for (const QString &f : {u"groups"_s, u"preset"_s, u"shortcut"_s, u"runAtLogin"_s, u"ignoreSidecar"_s, u"adopted"_s, u"rootSuggested"_s}) {
        check(!in.contains(f), "a local-only field came through a sidecar");
    }
    checkInside(s, root);
}
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    s_dir = std::make_unique<QTemporaryDir>(QDir::tempPath() + u"/fuzz-sidecar-XXXXXX"_s);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!s_dir) {
        LLVMFuzzerInitialize(nullptr, nullptr);
    }
    const QString root = QDir::cleanPath(s_dir->path());
    const QByteArray bytes(reinterpret_cast<const char *>(data), qsizetype(size));
    {
        QFile f(root + u"/.launchbox.json"_s);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            return 0;
        }
        f.write(bytes);
    }

    QString error;
    const std::optional<QJsonObject> doc = Sidecar::read(root, &error);
    const Sidecar::ReadResult checked = Sidecar::readChecked(root, unsigned(::getuid()), unsigned(::getgid()));
    check(!checked.doc || checked.state == QLatin1String("ok") || checked.state == QLatin1String("newer"), "document for an unreadable state");
    check(bool(doc) == bool(checked.doc), "read and readChecked disagree");
    if (doc) {
        const QJsonObject items = doc->value(u"items"_s).toObject();
        for (auto it = items.constBegin(); it != items.constEnd(); ++it) {
            const QJsonObject imported = Sidecar::importOverride(it.value().toObject(), root);
            checkImported(imported, root);
            const QJsonObject exported = Sidecar::exportOverride(imported, root);
            checkImported(Sidecar::importOverride(exported, root), root);
        }
    }

    // The raw input as a "./rel" value of every path field.
    const QString rel = u"./"_s + QString::fromUtf8(bytes.left(1024));
    QJsonObject settings;
    for (const QString &field : {u"workingDir"_s, u"pythonVenv"_s, u"winePrefix"_s, u"interpreter"_s, u"wineBinary"_s, u"protonPath"_s, u"javaBinary"_s}) {
        settings.insert(field, rel);
    }
    const QJsonObject imported = Sidecar::importOverride(QJsonObject{{u"icon"_s, rel}, {u"settings"_s, settings}}, root);
    checkImported(imported, root);
    const QJsonObject converted = imported.value(u"settings"_s).toObject();
    for (auto it = converted.constBegin(); it != converted.constEnd(); ++it) {
        const QString v = it.value().toString();
        check(v == root || (v.startsWith(root + QLatin1Char('/')) && !v.contains(u"/../"_s)), "a ./ value left the folder");
    }
    const QString icon = imported.value(u"icon"_s).toString();
    check(icon.isEmpty() || icon == root || (icon.startsWith(root + QLatin1Char('/')) && !QDir::cleanPath(icon).contains(u"/../"_s)), "icon outside the folder");
    return 0;
}
