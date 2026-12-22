// SPDX-License-Identifier: GPL-2.0-or-later
//
// See unitnames.h. Every builder is plain string concatenation over kUnitPrefix / kRootPrefix
// (slbglobal.h); parse() is the strict inverse and accepts only the shapes the builders produce:
//
//   token     [a-z0-9]{8}
//   itemId    [0-9a-f]{12}
//   runId     [0-9a-f]{16}
//   instance  a runId, "single" or "login" (the inner unit of a terminal login item)
//   step      k ≥ 1 after "<runId>-s" or "login-s" (login chains)
//   unitUser  ^[a-z_][a-z0-9_]{0,31}$ or U<uid> (unituser.h), so it never contains '-'
//
// Parsed fields: `instance` is the text after '@' without "-term" / "-s<k>" (chain steps: the
// run id part); `runId` is the instance when it is a 16-hex run id, else "". Login units have
// neither. The run0 session unit (superlaunchbox-<UU>-session-<rand>) and every other name give
// nullopt.

#include "unitnames.h"

#include <QCryptographicHash>
#include <QRandomGenerator>
#include <QRegularExpression>

#include "slbglobal.h"

namespace SLB::UnitNames
{
namespace
{
const QString kService = QStringLiteral(".service");
const QString kScope = QStringLiteral(".scope");

QString userUnitBase(const QString &token, const QString &itemId)
{
    return kUnitPrefix + token + QLatin1Char('_') + itemId;
}

bool isRunId(const QString &s)
{
    static const QRegularExpression re(QStringLiteral("^[0-9a-f]{16}\\z"));
    return re.match(s).hasMatch();
}
}

QString itemId(const QString &itemKey)
{
    return QString::fromLatin1(QCryptographicHash::hash(itemKey.toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
}

QString newRunId()
{
    const quint64 v = QRandomGenerator::system()->generate64();
    return QStringLiteral("%1").arg(v, 16, 16, QLatin1Char('0'));
}

QString newToken()
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    QString token;
    token.reserve(8);
    for (int i = 0; i < 8; ++i) {
        token.append(QLatin1Char(alphabet[QRandomGenerator::system()->bounded(36)]));
    }
    return token;
}

QString runUnit(const QString &token, const QString &itemId, const QString &instance)
{
    return userUnitBase(token, itemId) + QLatin1Char('@') + instance + kService;
}

QString terminalOuterUnit(const QString &token, const QString &itemId, const QString &instance)
{
    return userUnitBase(token, itemId) + QLatin1Char('@') + instance + QStringLiteral("-term") + kService;
}

QString chainStepUnit(const QString &token, const QString &stepItemId, const QString &runId, int step)
{
    return userUnitBase(token, stepItemId) + QLatin1Char('@') + runId + QStringLiteral("-s") + QString::number(step) + kService;
}

QString loginUnit(const QString &token, const QString &itemId)
{
    return userUnitBase(token, itemId) + kService;
}

QString rootSessionUnit(const QString &unitUser, const QString &rand)
{
    return kRootPrefix + unitUser + QStringLiteral("-session-") + rand;
}

QString rootSuffix(const QString &token, const QString &itemId, const QString &runId)
{
    return token + QLatin1Char('_') + itemId + QLatin1Char('-') + runId;
}

QString rootScope(const QString &unitUser, const QString &suffix)
{
    return kRootPrefix + unitUser + QLatin1Char('-') + suffix + kScope;
}

QString userPattern(const QString &token)
{
    return kUnitPrefix + token + QStringLiteral("_*");
}

QString rootPattern(const QString &unitUser, const QString &token)
{
    return kRootPrefix + unitUser + QLatin1Char('-') + token + QStringLiteral("_*");
}

QString anyUserPattern()
{
    return kUnitPrefix + QLatin1Char('*');
}

std::optional<Parsed> parse(const QString &unitName)
{
    // app-superlaunchbox-<token>_<itemId>[@<rest>].service
    static const QRegularExpression user(QStringLiteral("^app-superlaunchbox-([a-z0-9]{8})_([0-9a-f]{12})(?:@([a-z0-9-]+))?\\.service\\z"));
    static const QRegularExpression step(QStringLiteral("^([0-9a-f]{16}|login)-s([1-9][0-9]{0,5})\\z"));
    static const QRegularExpression term(QStringLiteral("^([0-9a-f]{16}|single|login)-term\\z"));
    static const QRegularExpression inst(QStringLiteral("^([0-9a-f]{16}|single|login)\\z"));
    static const QRegularExpression root(
        QStringLiteral("^superlaunchbox-(?:[a-z_][a-z0-9_]{0,31}|U[0-9]{1,10})-([a-z0-9]{8})_([0-9a-f]{12})-([0-9a-f]{16}|single)\\.scope\\z"));

    Parsed p;
    if (const auto m = user.match(unitName); m.hasMatch()) {
        p.token = m.captured(1);
        p.itemId = m.captured(2);
        const QString rest = m.captured(3);
        if (!m.hasCaptured(3) || rest.isEmpty()) {
            p.type = Parsed::Type::Login;
            return p;
        }
        if (const auto s = step.match(rest); s.hasMatch()) {
            p.type = Parsed::Type::ChainStep;
            p.instance = s.captured(1);
            p.runId = isRunId(p.instance) ? p.instance : QString();
            p.step = s.captured(2).toInt();
            return p;
        }
        if (const auto t = term.match(rest); t.hasMatch()) {
            p.type = Parsed::Type::TerminalOuter;
            p.instance = t.captured(1);
            p.runId = isRunId(p.instance) ? p.instance : QString();
            return p;
        }
        if (const auto i = inst.match(rest); i.hasMatch()) {
            p.type = Parsed::Type::Run;
            p.instance = i.captured(1);
            p.runId = isRunId(p.instance) ? p.instance : QString();
            return p;
        }
        return std::nullopt;
    }
    if (const auto m = root.match(unitName); m.hasMatch()) {
        p.type = Parsed::Type::RootScope;
        p.token = m.captured(1);
        p.itemId = m.captured(2);
        p.instance = m.captured(3);
        p.runId = isRunId(p.instance) ? p.instance : QString();
        return p;
    }
    return std::nullopt;
}
}
