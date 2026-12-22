// SPDX-License-Identifier: GPL-2.0-or-later
//
// UnitNames — every systemd unit name Super Launchbox creates or looks for, and their inverse.
// Pure; ids come from QRandomGenerator::system().
//
//   run            app-superlaunchbox-<token>_<itemId>@<instance>.service
//   terminal outer app-superlaunchbox-<token>_<itemId>@<instance>-term.service
//   chain step     app-superlaunchbox-<token>_<stepItemId>@<runId>-s<step>.service
//   login          app-superlaunchbox-<token>_<itemId>.service
//   root scope     superlaunchbox-<unitUser>-<token>_<itemId>-<runId>.scope
//   run0 session   superlaunchbox-<unitUser>-session-<rand>   (never parsed)
//
// itemId = first 12 hex chars of sha1(key); runId = 16 hex; token = 8 [a-z0-9]. parse() returns
// nullopt for every foreign name (including the run0 session unit).

#pragma once

#include <QString>

#include <optional>

namespace SLB::UnitNames
{
QString itemId(const QString &itemKey); // sha1(key) hex, first 12 chars
QString newRunId(); // 16 hex chars, QRandomGenerator::system()
QString newToken(); // 8 chars [a-z0-9]
QString runUnit(const QString &token, const QString &itemId, const QString &instance); // app-superlaunchbox-<token>_<itemId>@<instance>.service
QString terminalOuterUnit(const QString &token, const QString &itemId, const QString &instance); // …@<instance>-term.service
QString chainStepUnit(const QString &token, const QString &stepItemId, const QString &runId, int step); // …_<stepItemId>@<runId>-s<step>.service
QString loginUnit(const QString &token, const QString &itemId); // app-superlaunchbox-<token>_<itemId>.service
QString rootSessionUnit(const QString &unitUser, const QString &rand); // superlaunchbox-<unitUser>-session-<rand> (run0; never parsed)
QString rootSuffix(const QString &token, const QString &itemId, const QString &runId); // <token>_<itemId>-<runId>
QString rootScope(const QString &unitUser, const QString &suffix); // superlaunchbox-<unitUser>-<suffix>.scope
QString userPattern(const QString &token); // app-superlaunchbox-<token>_*
QString rootPattern(const QString &unitUser, const QString &token); // superlaunchbox-<unitUser>-<token>_*
QString anyUserPattern(); // app-superlaunchbox-*   (orphan sweep)

struct Parsed {
    enum class Type { Run, TerminalOuter, ChainStep, Login, RootScope } type;
    QString token, itemId, instance, runId;
    int step = -1;
};
std::optional<Parsed> parse(const QString &unitName); // inverse of the above; nullopt for foreign names
}
