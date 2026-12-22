// SPDX-License-Identifier: GPL-2.0-or-later
//
// RunOptions — QML singleton over the pure resolver for configuration pages and editors.
// Every invokable converts QVariantMaps (JSON shapes) to and from the Settings:: functions; nothing
// here stores user state (the d-pointer is there for caches such as the built-in tables).
//
// Uses the process-wide ToolProbe::shared() snapshot. `kind` is a kind id; configuration pages
// pass "" (no kind-specific rules). findingText / noteText are the translated texts of the
// safety findings (S01–S43, "Unknown security check {code}" otherwise) and of the notes (N01–N28).
// resolve/validity treat passwordless sudo as allowed (the setting is per widget).
// newId() returns 8 lower-case hex from QRandomGenerator::system(); portableShortcut /
// nativeShortcut convert between QKeySequence::PortableText and the native text.

#pragma once

#include <QObject>
#include <QQmlEngine>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>

#include <memory>

namespace SLB
{
class RunOptions : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    /// STATE: FieldSpec list as maps ({name, type, builtin, allowed, min, max, globalAllowed, presetAllowed, itemAllowed,
    /// adhocAllowed, sidecarAllowed, pattern, maxLength}).
    Q_PROPERTY(QVariantList schema READ schema CONSTANT)
    /// STATE: the built-in value of every field.
    Q_PROPERTY(QVariantMap builtinDefaults READ builtinDefaults CONSTANT)
    /// STATE: [{id, name, template, tested}] of the built-in terminal templates.
    Q_PROPERTY(QVariantList terminalTemplates READ terminalTemplates CONSTANT)
    /// STATE: the extension table (Settings::builtinFileKinds()).
    Q_PROPERTY(QVariantMap builtinExtensions READ builtinExtensions CONSTANT)

public:
    explicit RunOptions(QObject *parent = nullptr);
    ~RunOptions() override;

    QVariantList schema() const;
    QVariantMap builtinDefaults() const;
    QVariantList terminalTemplates() const;
    QVariantMap builtinExtensions() const;

    Q_INVOKABLE QVariantMap resolve(const QVariantMap &global, const QVariantMap &preset, const QVariantMap &item, const QString &kind) const;
    Q_INVOKABLE QVariantMap validity(const QVariantMap &effective, const QString &kind) const; // {disabled:[{field,value,reason}], notes:[], problems:[]}
    Q_INVOKABLE QVariantMap sanitize(const QVariantMap &layer, const QString &layerName) const;
    Q_INVOKABLE QString findingText(const QString &code, const QStringList &args) const; // translated
    Q_INVOKABLE QString noteText(const QString &code) const; // translated
    /// LoginManager's state "error" as a sentence: the E codes of noteText, the ids write, remove,
    /// missing and E-unitname, and D-Bus error names; any other text is returned as it is.
    Q_INVOKABLE QString loginErrorText(const QString &error) const;
    /// The changed fields of S45 (comma-joined ids) as a translated list in a sentence;
    /// `variables`: S45's third value, the names of the variables that differ ("*": the
    /// dangerous-variables flag), named after "the environment variables".
    static QString changedForApprovalText(const QString &fields, const QString &variables = {});
    Q_INVOKABLE QVariantMap resolveLayers(const QVariantMap &layers, const QString &kind) const;
    Q_INVOKABLE QString newId() const; // 8 lower-case hex
    Q_INVOKABLE QString portableShortcut(const QVariant &keySequence) const;
    Q_INVOKABLE QString nativeShortcut(const QString &portable) const;

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
