// SPDX-License-Identifier: GPL-2.0-or-later
//
// RootSession — one elevator invocation running slb-root-helper: one item, one batch, or one adopt.
// Created by Launcher/BatchRunner from an ElevatedRequest; owned by RunTracker after startElevated.
// Not a QML type.
//
// Flow: listen on request.socketPath in a 0700 runtime directory owned by the user (a symlink, a
// wrong owner or mode → HelperError "unsafe runtime directory"); start the elevator with QProcess
// as a live child of plasmashell (never startDetached); at most one session per process is
// Authenticating, others are Queued in FIFO order; accept only a peer with uid 0 (and, for pkexec,
// the elevator's pid), then send the spec of every item (UNIT CWD ITEMARG ENV DISPLAY LIMIT PIN
// OPT) and, with RunPolicy::All, RUN for every item; tty (sudo in a terminal): listenOnly() and
// externalElevatorFinished(); pre-HELLO exit codes → EndReason; helper messages → signals (a
// STARTED scope name must equal UnitNames::rootScope); BYE and the end (EOF with items still open →
// itemExited(i, "lost", 0) + HelperError). Destruction never blocks (the QProcess is orphaned to
// deleteLater); environment values are never logged. An approval session (request.approveKey)
// runs like a one-item session, may report ADOPTED before its CHECK lines and reports APPROVED i
// <id> (→ approved) and EXIT i exited 0 instead of starting the item.
//
// `finished` is emitted exactly once, last. Every timer goes through slbInterval; every
// QProcess start passes TestGuard::checkProgram in test builds.

#pragma once

#include <QObject>
#include <QString>

#include <memory>

#include "launchplan.h"
#include "paths.h"
#include "toolinfo.h"

namespace SLB
{
class RootSession : public QObject
{
    Q_OBJECT
public:
    enum class State { Idle, Queued, Listening, Authenticating, Connected, Finished };
    enum class RunPolicy { All, Manual }; // All: RUN every item right after the spec (single item, parallel batch)
    enum class EndReason {
        Completed, // BYE sent, helper exited after the last EXIT
        Cancelled, // dialog dismissed (pkexec 126, kdesu 1, terminal closed before HELLO)
        Denied, // not authorised (pkexec 127 without HELLO, run0 "Access denied"/non-zero before HELLO)
        ElevatorFailed, // elevator missing/crashed/other code before HELLO; detail = its stderr
        HelperError, // helper exit 2..6 before HELLO, ERROR message, or EOF with items still unreported
        ProtocolError, // protocol version mismatch or an unparsable helper line
        Aborted // abort() before HELLO
    };
    Q_ENUM(State)
    Q_ENUM(EndReason)

    /// paths: for runtimeBase and socketPath(); the request already holds socketPath and elevatorArgv.
    RootSession(const ElevatedRequest &request, const Paths &paths, const ToolSnapshot &tools, QObject *parent = nullptr);
    ~RootSession() override; // never blocks

    const ElevatedRequest &request() const;
    State state() const;
    QString unitUser() const; // from HELLO, "" before
    QString scopeName(int i) const; // from STARTED, "" before
    int pendingCount() const; // items without EXIT

    void start(RunPolicy policy); // QProcess elevator (request.tty == false)
    void listenOnly(RunPolicy policy); // tty: socket only; Launcher starts the terminal unit
    void externalElevatorFinished(int exitCode); // tty: the terminal unit ended (RunTracker → Launcher → here)
    void run(int i); // send RUN i (Manual policy); queued until HELLO+spec
    void stop(int i, const QString &how = QStringLiteral("TERM")); // "TERM" | "KILL" | "<n>"
    void finishInput(); // send BYE once every intended RUN has been sent
    void abort(); // before HELLO: kill the elevator (if permitted) → Aborted; after: STOP TERM all + BYE

    /// Translated one-liner for notifications/flyouts. With `method` sudo-nopasswd, Denied is the
    /// passwordless-sudo sentence in `detail` alone (no "password dialog" wording).
    static QString endReasonText(EndReason r, const QString &detail, const QString &method = QString());
    /// An elevation method as it appears in a sentence: the program for pkexec, sudo, kdesu and
    /// run0, "passwordless sudo" for sudo-nopasswd; never the internal id. Same texts as
    /// kinds.js methodName.
    static QString methodLabel(const QString &method);
    static int liveSessionCount(); // process-wide, for the auth queue and tests

Q_SIGNALS:
    void stateChanged(SLB::RootSession::State state);
    void authenticated(const QString &unitUser); // HELLO accepted
    void checkResult(int i, const QString &verdict, const QString &code, const QString &detail); // verdict "ok"|"warn"|"refuse"
    void itemStarted(int i, const QString &scopeName, quint32 pid);
    void itemOutput(int i, int stream, const QByteArray &bytes); // stream 1 stdout, 2 stderr
    void itemExited(int i, const QString &how, int value); // how: "exited"|"killed"|"dumped"|"failed"|"refused"|"lost"
    void adopted(const QString &path, const SLB::RootItemSpec::Pin &pin);
    void approved(int i, const QString &id); // an approval session recorded item i
    void finished(SLB::RootSession::EndReason reason, const QString &detail); // exactly once, last signal

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
