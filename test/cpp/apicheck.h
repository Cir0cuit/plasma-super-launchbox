// SPDX-License-Identifier: GPL-2.0-or-later
//
// Helpers for the API freeze tests.
//
//  * SLB_REQUIRE_PROPERTIES / SLB_REQUIRE_METHODS / SLB_REQUIRE_CONVENTIONS check a class's static
//    meta-object for the properties, invokables and signals the QML package relies on, without
//    creating an instance (no backend starts, no D-Bus traffic).
//  * SLB_FREEZE_MEMBER / SLB_FREEZE_FREE / SLB_FREEZE_FIELD freeze C++ signatures:
//    a changed signature no longer compiles, and taking the address makes the linker demand a
//    definition, so the test also proves that the units define everything.

#pragma once

#include <QMetaMethod>
#include <QMetaObject>
#include <QMetaProperty>
#include <QStringList>
#include <QTest>

#include <type_traits>

namespace ApiCheck
{

/// Returns "" when OK, else a description of what is wrong.
inline QString checkProperty(const QMetaObject &mo, const QString &spec)
{
    // spec: "name" (read-only, NOTIFY or CONSTANT) or "name rw" (also writable).
    const QStringList parts = spec.split(QLatin1Char(' '), Qt::SkipEmptyParts);
    const QByteArray name = parts.value(0).toLatin1();
    const bool writable = parts.contains(QLatin1String("rw"));
    const int idx = mo.indexOfProperty(name.constData());
    if (idx < 0) {
        return QStringLiteral("%1: missing property %2").arg(QLatin1String(mo.className()), QString::fromLatin1(name));
    }
    const QMetaProperty prop = mo.property(idx);
    if (!prop.isConstant() && !prop.hasNotifySignal()) {
        return QStringLiteral("%1: property %2 has neither NOTIFY nor CONSTANT").arg(QLatin1String(mo.className()), QString::fromLatin1(name));
    }
    if (writable && !prop.isWritable()) {
        return QStringLiteral("%1: property %2 must be writable").arg(QLatin1String(mo.className()), QString::fromLatin1(name));
    }
    return {};
}

inline QString checkMethod(const QMetaObject &mo, const char *signature)
{
    const QByteArray normalized = QMetaObject::normalizedSignature(signature);
    if (mo.indexOfMethod(normalized.constData()) < 0) {
        return QStringLiteral("%1: missing method/signal %2").arg(QLatin1String(mo.className()), QString::fromLatin1(normalized));
    }
    return {};
}

} // namespace ApiCheck

namespace SlbFreeze
{
/// Stores a function or member-function pointer in a volatile slot, so the address is really taken
/// (ODR-use: the linker needs a definition) and the compiler cannot drop it.
template<typename T>
inline void keep(T pointer)
{
    [[maybe_unused]] static volatile T slot;
    slot = pointer;
}
}

/// Verifies every property spec in @p specs (QStringList) on meta-object @p mo.
#define SLB_REQUIRE_PROPERTIES(mo, specs)                                                                                                                      \
    do {                                                                                                                                                       \
        for (const QString &spec_ : (specs)) {                                                                                                                 \
            const QString err_ = ApiCheck::checkProperty((mo), spec_);                                                                                         \
            QVERIFY2(err_.isEmpty(), qPrintable(err_));                                                                                                        \
        }                                                                                                                                                      \
    } while (false)

/// Verifies every method signature in @p sigs (list of const char*).
#define SLB_REQUIRE_METHODS(mo, ...)                                                                                                                           \
    do {                                                                                                                                                       \
        for (const char *sig_ : {__VA_ARGS__}) {                                                                                                               \
            const QString err_ = ApiCheck::checkMethod((mo), sig_);                                                                                            \
            QVERIFY2(err_.isEmpty(), qPrintable(err_));                                                                                                        \
        }                                                                                                                                                      \
    } while (false)

/// The common backend conventions: available, errorText, refresh().
#define SLB_REQUIRE_CONVENTIONS(mo)                                                                                                                            \
    do {                                                                                                                                                       \
        SLB_REQUIRE_PROPERTIES((mo), QStringList({QStringLiteral("available"), QStringLiteral("errorText")}));                                                 \
        SLB_REQUIRE_METHODS((mo), "refresh()");                                                                                                                \
    } while (false)

/// static_cast<signature>(&Type::name) stored in a volatile slot.
#define SLB_FREEZE_MEMBER(Type, name, ...) ::SlbFreeze::keep(static_cast<__VA_ARGS__>(&Type::name))
/// static_cast<signature>(&fn) stored in a volatile slot.
#define SLB_FREEZE_FREE(fn, ...) ::SlbFreeze::keep(static_cast<__VA_ARGS__>(&fn))
/// The declared type of a data member (the type may contain commas).
#define SLB_FREEZE_FIELD(Struct, field, ...) static_assert(std::is_same_v<decltype(Struct::field), __VA_ARGS__>, #Struct "::" #field " changed its type")

