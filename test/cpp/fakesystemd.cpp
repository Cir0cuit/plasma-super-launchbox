// SPDX-License-Identifier: GPL-2.0-or-later
//
// See fakesystemd.h.

#include "fakesystemd.h"

#include <QDateTime>
#include <QPointer>
#include <QRegularExpression>
#include <QTimer>

namespace SLB::Test
{
namespace
{
const QString kNoSuchUnit = QStringLiteral("org.freedesktop.systemd1.NoSuchUnit");
const QString kUnitExists = QStringLiteral("org.freedesktop.systemd1.UnitExists");

int busKey(SystemdClient::Bus bus)
{
    return bus == SystemdClient::Bus::Session ? 0 : 1;
}

quint64 nowUSec()
{
    return quint64(QDateTime::currentMSecsSinceEpoch()) * 1000;
}
}

FakeSystemdClient::FakeSystemdClient(QObject *parent)
    : SystemdClient(parent)
{
}

FakeSystemdClient::~FakeSystemdClient() = default;

QHash<QString, SystemdClient::UnitState> &FakeSystemdClient::table(Bus bus)
{
    return bus == Bus::Session ? m_session : m_system;
}

void FakeSystemdClient::deliver(std::function<void()> reply)
{
    if (deferReplies) {
        m_pending.append(std::move(reply));
        return;
    }
    QTimer::singleShot(0, this, std::move(reply));
}

void FakeSystemdClient::flush()
{
    const QList<std::function<void()>> pending = std::exchange(m_pending, {});
    for (const auto &reply : pending) {
        reply();
    }
}

bool FakeSystemdClient::takeFailure(const QString &method, QString *errorName, QString *message)
{
    auto it = m_failures.find(method);
    if (it == m_failures.end()) {
        return false;
    }
    *errorName = it->first;
    *message = it->second;
    m_failures.erase(it);
    return true;
}

void FakeSystemdClient::setAvailable(Bus bus, bool available)
{
    if (bus == Bus::Session) {
        m_sessionAvailable = available;
    } else {
        m_systemAvailable = available;
    }
    Q_EMIT availableChanged();
}

void FakeSystemdClient::setUnit(Bus bus, const UnitState &state)
{
    table(bus).insert(state.name, state);
    if (isWatched(bus, state.name)) {
        Q_EMIT unitChanged(bus, state);
    }
}

void FakeSystemdClient::removeUnit(Bus bus, const QString &name)
{
    table(bus).remove(name);
    if (isWatched(bus, name)) {
        Q_EMIT unitRemoved(bus, name);
    }
}

void FakeSystemdClient::failNext(const QString &method, const QString &errorName, const QString &message)
{
    m_failures.insert(method, qMakePair(errorName, message));
}

std::optional<SystemdClient::UnitState> FakeSystemdClient::unit(Bus bus, const QString &name) const
{
    const QHash<QString, UnitState> &units = bus == Bus::Session ? m_session : m_system;
    auto it = units.constFind(name);
    if (it == units.constEnd()) {
        return std::nullopt;
    }
    return *it;
}

bool FakeSystemdClient::isWatched(Bus bus, const QString &name) const
{
    return m_watched.contains(qMakePair(busKey(bus), name));
}

QList<FakeSystemdClient::Call> FakeSystemdClient::callsOf(const QString &method) const
{
    QList<Call> result;
    for (const Call &call : calls) {
        if (call.method == method) {
            result.append(call);
        }
    }
    return result;
}

bool FakeSystemdClient::answers(Bus bus) const
{
    return bus == Bus::Session ? m_sessionAvailable : m_systemAvailable;
}

bool FakeSystemdClient::available(Bus bus) const
{
    if (bus == Bus::System && lateSystemBus && !std::exchange(m_systemAsked, true)) {
        return false;
    }
    return bus == Bus::Session ? m_sessionAvailable : m_systemAvailable;
}

void FakeSystemdClient::startTransientUnit(const UnitSpec &spec, Done done)
{
    Call call;
    call.method = QStringLiteral("startTransientUnit");
    call.bus = Bus::Session;
    call.name = spec.name;
    call.spec = spec;
    calls.append(call);
    QString errorName, message;
    if (takeFailure(call.method, &errorName, &message)) {
        deliver([done, errorName, message]() {
            if (done) {
                done(false, errorName, message);
            }
        });
        return;
    }
    if (m_session.contains(spec.name)) {
        deliver([done, name = spec.name]() {
            if (done) {
                done(false, kUnitExists, QStringLiteral("Unit %1 was already loaded or has a fragment file.").arg(name));
            }
        });
        return;
    }
    const bool activate = autoActivate;
    QPointer<FakeSystemdClient> self(this);
    deliver([self, done, spec, activate]() {
        if (done) {
            done(true, QString(), QString());
        }
        if (self && activate) {
            UnitState state;
            state.name = spec.name;
            state.loaded = true;
            state.activeState = QStringLiteral("active");
            state.subState = QStringLiteral("running");
            state.mainPid = 4242;
            state.activeEnterUSec = nowUSec();
            self->setUnit(Bus::Session, state);
        }
    });
}

void FakeSystemdClient::stopUnit(Bus bus, const QString &name, Done done)
{
    Call call;
    call.method = QStringLiteral("stopUnit");
    call.bus = bus;
    call.name = name;
    calls.append(call);
    QString errorName, message;
    if (takeFailure(call.method, &errorName, &message)) {
        deliver([done, errorName, message]() {
            if (done) {
                done(false, errorName, message);
            }
        });
        return;
    }
    if (!table(bus).contains(name)) {
        deliver([done, name]() {
            if (done) {
                done(false, kNoSuchUnit, QStringLiteral("Unit %1 not loaded.").arg(name));
            }
        });
        return;
    }
    QPointer<FakeSystemdClient> self(this);
    deliver([self, done, bus, name]() {
        if (done) {
            done(true, QString(), QString());
        }
        if (!self) {
            return;
        }
        auto state = self->unit(bus, name);
        if (state) {
            state->activeState = QStringLiteral("inactive");
            state->subState = QStringLiteral("dead");
            state->inactiveEnterUSec = nowUSec();
            self->setUnit(bus, *state);
            self->removeUnit(bus, name);
        }
    });
}

void FakeSystemdClient::killUnit(Bus bus, const QString &name, const QString &whom, int signal, Done done, bool mayAsk)
{
    Call call;
    call.method = QStringLiteral("killUnit");
    call.bus = bus;
    call.name = name;
    call.whom = whom;
    call.signal = signal;
    call.mayAsk = mayAsk;
    calls.append(call);
    QString errorName, message;
    if (takeFailure(call.method, &errorName, &message)) {
        deliver([done, errorName, message]() {
            if (done) {
                done(false, errorName, message);
            }
        });
        return;
    }
    const bool known = table(bus).contains(name);
    deliver([done, known, name]() {
        if (done) {
            if (known) {
                done(true, QString(), QString());
            } else {
                done(false, kNoSuchUnit, QStringLiteral("Unit %1 not loaded.").arg(name));
            }
        }
    });
}

void FakeSystemdClient::resetFailedUnit(Bus bus, const QString &name, Done done)
{
    Call call;
    call.method = QStringLiteral("resetFailedUnit");
    call.bus = bus;
    call.name = name;
    calls.append(call);
    QString errorName, message;
    if (takeFailure(call.method, &errorName, &message)) {
        deliver([done, errorName, message]() {
            if (done) {
                done(false, errorName, message);
            }
        });
        return;
    }
    const bool known = table(bus).contains(name);
    deliver([done, known, name]() {
        if (done) {
            if (known) {
                done(true, QString(), QString());
            } else {
                done(false, kNoSuchUnit, QStringLiteral("Unit %1 not loaded.").arg(name));
            }
        }
    });
}

void FakeSystemdClient::listUnits(Bus bus, const QStringList &patterns, std::function<void(QList<UnitState>)> done)
{
    Call call;
    call.method = QStringLiteral("listUnits");
    call.bus = bus;
    call.patterns = patterns;
    calls.append(call);
    QString errorName, message;
    if (takeFailure(call.method, &errorName, &message) || !answers(bus)) {
        deliver([done]() {
            if (done) {
                UnitState none;
                none.answered = false;
                done({none});
            }
        });
        return;
    }
    QList<QRegularExpression> globs;
    for (const QString &pattern : patterns) {
        globs.append(QRegularExpression(QRegularExpression::wildcardToRegularExpression(pattern, QRegularExpression::NonPathWildcardConversion)));
    }
    QList<UnitState> result;
    const QHash<QString, UnitState> &units = table(bus);
    QStringList names = units.keys();
    names.sort();
    for (const QString &name : std::as_const(names)) {
        bool match = globs.isEmpty();
        for (const QRegularExpression &glob : std::as_const(globs)) {
            if (glob.match(name).hasMatch()) {
                match = true;
                break;
            }
        }
        if (match) {
            result.append(units.value(name));
        }
    }
    deliver([done, result]() {
        if (done) {
            done(result);
        }
    });
}

void FakeSystemdClient::getUnitState(Bus bus, const QString &name, std::function<void(std::optional<UnitState>)> done)
{
    Call call;
    call.method = QStringLiteral("getUnitState");
    call.bus = bus;
    call.name = name;
    calls.append(call);
    std::optional<UnitState> state = unit(bus, name);
    QString errorName, message;
    if (takeFailure(call.method, &errorName, &message) || !answers(bus)) {
        state = UnitState();
        state->name = name;
        state->answered = false;
    }
    deliver([done, state]() {
        if (done) {
            done(state);
        }
    });
}

void FakeSystemdClient::watchUnit(Bus bus, const QString &name)
{
    Call call;
    call.method = QStringLiteral("watchUnit");
    call.bus = bus;
    call.name = name;
    calls.append(call);
    ++m_watched[qMakePair(busKey(bus), name)];
}

void FakeSystemdClient::unwatchUnit(Bus bus, const QString &name)
{
    Call call;
    call.method = QStringLiteral("unwatchUnit");
    call.bus = bus;
    call.name = name;
    calls.append(call);
    const auto it = m_watched.find(qMakePair(busKey(bus), name));
    if (it != m_watched.end() && --it.value() <= 0) {
        m_watched.erase(it);
    }
}

void FakeSystemdClient::reload(Done done)
{
    Call call;
    call.method = QStringLiteral("reload");
    calls.append(call);
    QString errorName, message;
    const bool fail = takeFailure(call.method, &errorName, &message);
    deliver([done, fail, errorName, message]() {
        if (done) {
            done(!fail, errorName, message);
        }
    });
}

void FakeSystemdClient::enableUnitFiles(const QStringList &names, Done done)
{
    Call call;
    call.method = QStringLiteral("enableUnitFiles");
    call.names = names;
    calls.append(call);
    QString errorName, message;
    const bool fail = takeFailure(call.method, &errorName, &message);
    if (!fail) {
        for (const QString &name : names) {
            unitFileStates.insert(name, QStringLiteral("enabled"));
        }
    }
    deliver([done, fail, errorName, message]() {
        if (done) {
            done(!fail, errorName, message);
        }
    });
}

void FakeSystemdClient::disableUnitFiles(const QStringList &names, Done done)
{
    Call call;
    call.method = QStringLiteral("disableUnitFiles");
    call.names = names;
    calls.append(call);
    QString errorName, message;
    const bool fail = takeFailure(call.method, &errorName, &message);
    if (!fail) {
        for (const QString &name : names) {
            unitFileStates.insert(name, QStringLiteral("disabled"));
        }
    }
    deliver([done, fail, errorName, message]() {
        if (done) {
            done(!fail, errorName, message);
        }
    });
}

void FakeSystemdClient::getUnitFileState(const QString &name, std::function<void(QString)> done)
{
    Call call;
    call.method = QStringLiteral("getUnitFileState");
    call.name = name;
    calls.append(call);
    const QString state = unitFileStates.value(name);
    deliver([done, state]() {
        if (done) {
            done(state);
        }
    });
}
}
