// SPDX-License-Identifier: GPL-2.0-or-later
//
// See moduleinfo.h. The install checks stat the files baked in at build time when a property is
// read (CONSTANT properties are read once by QML); the constructor only connects to the
// process-wide InstanceRegistry, which does no I/O until an instance claims a token.

#include "moduleinfo.h"

#include <QFileInfo>
#include <QQmlEngine>

#include <sys/stat.h>

#include "instanceregistry.h"
#include "launchboxinstance.h"
#include "slbglobal.h"

namespace SLB
{
struct ModuleInfo::Private {
};

ModuleInfo::ModuleInfo(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    connect(InstanceRegistry::shared(), &InstanceRegistry::instancesChanged, this, &ModuleInfo::instancesChanged);
}

ModuleInfo::~ModuleInfo() = default;

int ModuleInfo::apiVersion() const
{
    return SLB_API_VERSION;
}

QString ModuleInfo::version() const
{
    return QStringLiteral(SLB_VERSION_STRING);
}

QStringList ModuleInfo::builtModules() const
{
    return QStringLiteral(SLB_BUILT_MODULES).split(QLatin1Char(','), Qt::SkipEmptyParts);
}

QString ModuleInfo::helperPath() const
{
    return kHelperPath;
}

bool ModuleInfo::helperInstalled() const
{
    struct stat st;
    if (::stat(QFile::encodeName(kHelperPath).constData(), &st) != 0) {
        return false;
    }
    return S_ISREG(st.st_mode) && st.st_uid == 0 && (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

bool ModuleInfo::policyInstalled() const
{
    return QFileInfo::exists(kPolicyFile);
}

bool ModuleInfo::runWrapperInstalled() const
{
    const QFileInfo info(kRunWrapper);
    return info.isFile() && info.isExecutable();
}

bool ModuleInfo::probeInstalled() const
{
    const QFileInfo info(kProbePath);
    return info.isFile() && info.isExecutable();
}

QObject *ModuleInfo::instanceFor(const QString &token) const
{
    if (token.isEmpty()) {
        return nullptr;
    }
    LaunchboxInstance *instance = InstanceRegistry::shared()->instance(token);
    if (!instance || !instance->ready()) {
        return nullptr;
    }
    QQmlEngine::setObjectOwnership(instance, QQmlEngine::CppOwnership);
    return instance;
}

QObject *ModuleInfo::instanceForApplet(int appletId) const
{
    const QList<LaunchboxInstance *> instances = InstanceRegistry::shared()->instances();
    for (LaunchboxInstance *instance : instances) {
        if (instance && instance->ready() && instance->appletId() == appletId) {
            QQmlEngine::setObjectOwnership(instance, QQmlEngine::CppOwnership);
            return instance;
        }
    }
    return nullptr;
}
}
