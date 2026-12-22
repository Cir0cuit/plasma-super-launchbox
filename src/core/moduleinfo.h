// SPDX-License-Identifier: GPL-2.0-or-later
//
// ModuleInfo — build facts of the installed C++ modules for the QML package, and the lookup of
// a live widget instance for configuration pages and editor windows.
//
//  * apiVersion is SLB_API_VERSION. The package compares it with the value it was written for
//    (Services.qml) and shows a "components do not match" placeholder on a mismatch instead of a
//    half-working view against a stale system-wide module.
//  * builtModules is ["core"] or ["core", "shortcuts"]: QML tells "module not built" (feature
//    hidden) from "module built but import failed" (broken install).
//  * helperInstalled: the root helper exists, is a regular file owned by root and not writable by
//    group or others. policyInstalled: the polkit policy file exists. runWrapperInstalled and
//    probeInstalled: those files exist and are executable. These are read when asked (a few
//    stat calls), never in the constructor.
//  * instanceFor(token) / instanceForApplet(appletId): the live, ready LaunchboxInstance of this
//    process with that token / applet id (C++ ownership), else null; instancesChanged() is
//    forwarded from InstanceRegistry::instancesChanged.

#pragma once

#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>

#include <memory>

namespace SLB
{
class ModuleInfo : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    /// STATE: version of the C++ <-> QML contract (SLB_API_VERSION). Bumped on every incompatible change.
    Q_PROPERTY(int apiVersion READ apiVersion CONSTANT)
    /// STATE: project version string, e.g. "1.0.0".
    Q_PROPERTY(QString version READ version CONSTANT)
    /// STATE: modules built alongside this one: ["core"] or ["core","shortcuts"].
    Q_PROPERTY(QStringList builtModules READ builtModules CONSTANT)
    /// STATE: absolute path of slb-root-helper as baked in at build time.
    Q_PROPERTY(QString helperPath READ helperPath CONSTANT)
    /// STATE: the helper exists, is a regular file, root-owned, not writable by group/other.
    Q_PROPERTY(bool helperInstalled READ helperInstalled CONSTANT)
    /// STATE: the polkit policy file (SLB_POLICY_FILE) exists.
    Q_PROPERTY(bool policyInstalled READ policyInstalled CONSTANT)
    /// STATE: slb-run exists and is executable.
    Q_PROPERTY(bool runWrapperInstalled READ runWrapperInstalled CONSTANT)
    /// STATE: slb-probe exists and is executable.
    Q_PROPERTY(bool probeInstalled READ probeInstalled CONSTANT)

public:
    explicit ModuleInfo(QObject *parent = nullptr);
    ~ModuleInfo() override;

    int apiVersion() const;
    QString version() const;
    QStringList builtModules() const;
    QString helperPath() const;
    bool helperInstalled() const;
    bool policyInstalled() const;
    bool runWrapperInstalled() const;
    bool probeInstalled() const;

    /// The live, ready LaunchboxInstance of this process with that token / applet id (CppOwnership), else null.
    /// Used by configuration pages and editor windows; implemented via InstanceRegistry::shared().
    Q_INVOKABLE QObject *instanceFor(const QString &token) const;
    Q_INVOKABLE QObject *instanceForApplet(int appletId) const;

Q_SIGNALS:
    void instancesChanged(); // forwarded from InstanceRegistry::instancesChanged

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
