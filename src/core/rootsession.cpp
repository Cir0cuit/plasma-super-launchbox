// SPDX-License-Identifier: GPL-2.0-or-later
//
// See rootsession.h. One elevator invocation running slb-root-helper. Asynchronous throughout:
// QLocalServer/QLocalSocket and a QProcess child; never a waitFor* call.
//
// Implementation choices:
//  * Failures found in start()/listenOnly() are reported with a queued `finished`, so a caller that
//    connects after calling start() still sees it and nothing re-enters the caller.
//  * The STARTED scope name is checked against "superlaunchbox-<unitUser>-<suffix>.scope" built
//    here (the same string as UnitNames::rootScope), so the check does not depend on another unit.
//  * Terminal sessions (listenOnly) take part in the authentication queue only as holders: they
//    listen at once (the helper in the terminal must find the socket) and count as Authenticating
//    until HELLO, so a background prompt waits for them, but they never wait themselves.
//  * stop(i) before HELLO is remembered: that item gets no RUN, and STOP is sent after the spec (the
//    helper reports EXIT failed 125).
//  * externalElevatorFinished before HELLO: 0, 1, 129, 130, 143 and negative codes are Cancelled
//    (sudo gave up, or the terminal window was closed; konsole exits 0 then), 2…6 HelperError,
//    anything else ElevatorFailed.
//  * After a pre-HELLO elevator exit the session waits 300 ms (scaled) before mapping the exit
//    code: a HELLO that the helper wrote just before it exited still wins.
//  * The protocol-error and EOF paths report every item without EXIT as "lost".
//  * sudo-nopasswd shows no prompt: its sessions skip the authentication queue (they neither wait
//    for nor hold the authentication slot). `sudo -n` exits 1 instead of asking; before HELLO, exit
//    1 with a password, authentication or sudoers message on stderr (sudo: "a password is
//    required", "… is not allowed to execute …", "… is not in the sudoers file"; sudo-rs:
//    "interactive authentication is required") is Denied with the NOPASSWD hint; in a terminal (no
//    stderr here) every exit 1 before HELLO is that Denied.
//  * Test builds (SLB_TESTING) accept the helper's peer uid getuid() instead of 0 (the test helper
//    runs unprivileged) and pass the SLB_* variables of the test environment, and PATH when the
//    request has none, to the elevator stub (compiled out of the installed module).

#include "rootsession.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPointer>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QTimer>

#include <KLocalizedString>

#include <cerrno>
#include <utility>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "protocol.h"
#include "slbglobal.h"
#include "testguard.h"

namespace SLB
{
namespace
{
constexpr qsizetype kMaxStderr = 64 * 1024;
constexpr int kMaxItems = 32;
constexpr int kMaxWords = 1024;
constexpr qsizetype kMaxWordBytes = 128 * 1024;
constexpr qsizetype kMaxArgvBytes = 512 * 1024;

QList<QPointer<RootSession>> s_queue;
QPointer<RootSession> s_authenticating;
int s_live = 0;

std::string b64(const QByteArray &bytes)
{
    return slbproto::b64encode(std::string_view(bytes.constData(), static_cast<std::size_t>(bytes.size())));
}

QByteArray toLine(const std::string &verb, const std::vector<std::string> &fields)
{
    return QByteArray::fromStdString(slbproto::formatLine(slbproto::Message{verb, fields}));
}

QString stateName(RootSession::State s)
{
    switch (s) {
    case RootSession::State::Idle:
        return QStringLiteral("idle");
    case RootSession::State::Queued:
        return QStringLiteral("queued");
    case RootSession::State::Listening:
        return QStringLiteral("listening");
    case RootSession::State::Authenticating:
        return QStringLiteral("authenticating");
    case RootSession::State::Connected:
        return QStringLiteral("connected");
    case RootSession::State::Finished:
        return QStringLiteral("finished");
    }
    return {};
}
}

struct RootSession::Private {
    RootSession *q = nullptr;
    ElevatedRequest request;
    Paths paths;
    ToolSnapshot tools;
    State state = State::Idle;
    RunPolicy policy = RunPolicy::All;
    bool tty = false;

    QString unitUser;
    QStringList scopes;
    QList<bool> exited;
    QList<bool> runSent;
    QList<bool> stoppedEarly;
    QList<int> pendingRuns;
    QList<QPair<int, QString>> pendingStops;
    bool specSent = false;
    bool byeSent = false;
    bool wantBye = false;
    bool helloSeen = false;
    bool eof = false;
    bool finishedEmitted = false;
    bool aborted = false;
    bool adoptedSeen = false;
    bool unadoptDone = false; // EXIT 0 exited 0 of an item-less (--unadopt) session
    bool holdsSlot = false;

    QLocalServer *server = nullptr;
    QPointer<QLocalSocket> socket;
    QPointer<QProcess> process;
    QByteArray stderrText;
    slbproto::LineBuffer lines;
    QString errorDetail; // from ERROR
    QString lastRefusal; // last CHECK refuse (adopt detail)

    void setState(State s)
    {
        if (state == s) {
            return;
        }
        state = s;
        qCDebug(SLB_LOG) << "RootSession" << request.socketPath << "→" << stateName(s);
        Q_EMIT q->stateChanged(s);
    }

    bool promptless() const
    {
        return request.method == QLatin1String("sudo-nopasswd"); // no dialog, nothing to queue behind
    }

    static QString noPasswdDenied(const QString &detail)
    {
        const QString hint = i18nc("@info root session outcome detail",
                                   "sudo did not allow Super Launchbox to start this without a password. Set up passwordless sudo again "
                                   "in the settings under Security → Passwordless sudo, or choose another way to ask for the password.");
        return detail.isEmpty() ? hint : i18nc("@info hint, then sudo's own message", "%1 sudo said: %2", hint, detail);
    }

    /// The helper's own exit codes before HELLO, as a detail for HelperError.
    static QString helperExitText(int code)
    {
        switch (code) {
        case 2:
            return i18nc("@info root helper exit 2", "it was not started with administrator rights (error code 2)");
        case 3:
            return i18nc("@info root helper exit 3", "it could not tell which user started it (error code 3)");
        case 4:
            return i18nc("@info root helper exit 4", "it could not reach the widget (error code 4)");
        case 5:
            return i18nc("@info root helper exit 5", "it received a message it does not understand (error code 5)");
        case 6:
            return i18nc("@info root helper exit 6", "its installation is unsafe, or a system tool it needs is missing (error code 6)");
        case 7:
            return i18nc("@info root helper exit 7", "it does not do this without a password (error code 7)");
        }
        return QStringLiteral("exit code %1").arg(code);
    }

    void takeSlot()
    {
        if (promptless()) {
            return;
        }
        if (!s_authenticating) {
            s_authenticating = q;
            holdsSlot = true;
        }
    }

    void releaseSlot()
    {
        if (s_authenticating == q) {
            s_authenticating = nullptr;
        }
        holdsSlot = false;
        QTimer::singleShot(0, QCoreApplication::instance(), &startNextQueued);
    }

    static void startNextQueued()
    {
        if (s_authenticating) {
            return;
        }
        while (!s_queue.isEmpty()) {
            QPointer<RootSession> next = s_queue.takeFirst();
            if (next && next->d->state == State::Queued) {
                next->d->begin();
                return;
            }
        }
    }

    void finish(EndReason reason, const QString &detail)
    {
        if (finishedEmitted) {
            return;
        }
        finishedEmitted = true;
        s_queue.removeAll(QPointer<RootSession>(q));
        if (server) {
            server->close();
            server->deleteLater();
            server = nullptr;
            QFile::remove(request.socketPath);
        }
        if (socket) {
            socket->disconnect(q);
            socket->abort();
        }
        releaseSlot();
        if (!helloSeen && reason != EndReason::Completed) {
            qCWarning(SLB_LOG) << "root session ended before the helper connected:" << int(reason) << "method" << request.method;
        }
        setState(State::Finished);
        Q_EMIT q->finished(reason, detail);
    }

    void finishLater(EndReason reason, const QString &detail)
    {
        QPointer<RootSession> self(q);
        QTimer::singleShot(0, q, [self, reason, detail]() {
            if (self) {
                self->d->finish(reason, detail);
            }
        });
    }

    bool withinLimits() const
    {
        if (request.items.size() > kMaxItems || (request.tty && request.items.size() != 1)) {
            return false;
        }
        qsizetype total = 0;
        for (const QString &a : request.elevatorArgv) {
            total += QFile::encodeName(a).size() + 1;
        }
        if (total > kMaxArgvBytes) {
            return false;
        }
        for (const RootItemSpec &item : request.items) {
            if (item.argv.isEmpty() || item.argv.size() > kMaxWords) {
                return false;
            }
            for (const QString &w : item.argv) {
                if (QFile::encodeName(w).size() > kMaxWordBytes) {
                    return false;
                }
            }
        }
        return true;
    }

    bool listen()
    {
        const QString base = paths.runtimeBase;
        if (base.isEmpty()) {
            finishLater(EndReason::ElevatorFailed, QStringLiteral("XDG_RUNTIME_DIR is not set"));
            return false;
        }
        if (QFile::encodeName(request.socketPath).size() >= 108) {
            finishLater(EndReason::ElevatorFailed, QStringLiteral("runtime path too long"));
            return false;
        }
        if (QFileInfo(request.socketPath).path() != base) {
            finishLater(EndReason::ElevatorFailed, QStringLiteral("the socket is outside the runtime directory"));
            return false;
        }
        const QByteArray baseName = QFile::encodeName(base);
        struct stat st{};
        if (::lstat(baseName.constData(), &st) != 0) {
            if (errno != ENOENT || ::mkdir(baseName.constData(), 0700) != 0 || ::lstat(baseName.constData(), &st) != 0) {
                finishLater(EndReason::HelperError, QStringLiteral("unsafe runtime directory"));
                return false;
            }
        }
        if (!S_ISDIR(st.st_mode) || st.st_uid != ::getuid() || (st.st_mode & 07777) != 0700) {
            finishLater(EndReason::HelperError, QStringLiteral("unsafe runtime directory"));
            return false;
        }
        QFile::remove(request.socketPath); // a stale socket from a crashed session
        server = new QLocalServer(q);
        server->setSocketOptions(QLocalServer::UserAccessOption);
        server->setMaxPendingConnections(1);
        QObject::connect(server, &QLocalServer::newConnection, q, [this]() {
            onNewConnection();
        });
        if (!server->listen(request.socketPath)) {
            const QString error = server->errorString();
            server->deleteLater();
            server = nullptr;
            finishLater(EndReason::ElevatorFailed, error);
            return false;
        }
        setState(State::Listening);
        return true;
    }

    void launch()
    {
        if (request.elevatorArgv.isEmpty()) {
            finishLater(EndReason::ElevatorFailed, QStringLiteral("no elevator command"));
            return;
        }
        auto *p = new QProcess(q);
        process = p;
        const QString program = request.elevatorArgv.first();
        TestGuard::checkProgram(program);
        p->setProgram(program);
        p->setArguments(request.elevatorArgv.mid(1));
        QProcessEnvironment env;
        for (const QString &entry : request.elevatorEnv) {
            const qsizetype eq = entry.indexOf(QLatin1Char('='));
            if (eq > 0) {
                env.insert(entry.left(eq), entry.mid(eq + 1));
            }
        }
#if defined(SLB_TESTING)
        const QProcessEnvironment system = QProcessEnvironment::systemEnvironment();
        for (const QString &name : system.keys()) {
            if (name.startsWith(QLatin1String("SLB_"))) {
                env.insert(name, system.value(name));
            }
        }
        if (!env.contains(QStringLiteral("PATH"))) {
            env.insert(QStringLiteral("PATH"), system.value(QStringLiteral("PATH")));
        }
#endif
        p->setProcessEnvironment(env);
        p->setWorkingDirectory(QStringLiteral("/"));
        p->setStandardInputFile(QProcess::nullDevice());
        p->setProcessChannelMode(QProcess::SeparateChannels);
        p->setUnixProcessParameters(QProcess::UnixProcessFlag::ResetSignalHandlers | QProcess::UnixProcessFlag::CloseFileDescriptors
                                    | QProcess::UnixProcessFlag::IgnoreSigPipe);
        QObject::connect(p, &QProcess::readyReadStandardError, q, [this, p]() {
            const QByteArray data = p->readAllStandardError();
            if (stderrText.size() < kMaxStderr) {
                stderrText.append(data.left(kMaxStderr - stderrText.size()));
            }
        });
        QObject::connect(p, &QProcess::readyReadStandardOutput, q, [p]() {
            p->readAllStandardOutput(); // the helper writes nothing there outside tty mode
        });
        QObject::connect(p, &QProcess::finished, q, [this](int code, QProcess::ExitStatus status) {
            onElevatorFinished(code, status == QProcess::CrashExit);
        });
        QObject::connect(p, &QProcess::errorOccurred, q, [this, p](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart && !helloSeen) {
                finish(EndReason::ElevatorFailed, p->errorString());
            }
        });
        setState(State::Authenticating);
        p->start();
    }

    void begin()
    {
        takeSlot();
        if (!listen()) {
            return;
        }
        launch();
    }

    void onNewConnection()
    {
        while (server && server->hasPendingConnections()) {
            QLocalSocket *s = server->nextPendingConnection();
            if (!s) {
                break;
            }
            struct ucred cred{};
            socklen_t len = sizeof cred;
            const int fd = static_cast<int>(s->socketDescriptor());
            const bool credOk = ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0;
#if defined(SLB_TESTING)
            const uid_t expectedUid = ::getuid();
#else
            const uid_t expectedUid = 0;
#endif
            bool ok = credOk && cred.uid == expectedUid;
            if (ok && request.method == QLatin1String("pkexec") && process) {
                ok = cred.pid == static_cast<pid_t>(process->processId()); // pkexec execs the helper in place
            }
            if (!ok || socket) {
                qCWarning(SLB_LOG) << "RootSession: rejected a connection from uid" << cred.uid << "pid" << cred.pid;
                s->abort();
                s->deleteLater();
                continue;
            }
            socket = s;
            s->setParent(q);
            server->close();
            server->deleteLater();
            server = nullptr;
            QFile::remove(request.socketPath);
            QObject::connect(s, &QLocalSocket::readyRead, q, [this]() {
                onReadyRead();
            });
            QObject::connect(s, &QLocalSocket::disconnected, q, [this]() {
                onDisconnected();
            });
            if (aborted) {
                write(toLine("BYE", {})); // a helper that connects after abort() runs nothing
                byeSent = true;
                s->disconnectFromServer();
                return;
            }
            onReadyRead();
            if (s->state() != QLocalSocket::ConnectedState) {
                onDisconnected();
            }
        }
    }

    void write(const QByteArray &line)
    {
        if (socket && !line.isEmpty() && socket->state() == QLocalSocket::ConnectedState) {
            socket->write(line);
        }
    }

    void onReadyRead()
    {
        if (!socket) {
            return;
        }
        const QByteArray data = socket->readAll();
        if (data.isEmpty()) {
            return;
        }
        lines.feed(std::string_view(data.constData(), static_cast<std::size_t>(data.size())));
        while (!finishedEmitted) {
            const auto l = lines.next();
            if (!l) {
                break;
            }
            handleLine(*l);
        }
        if (lines.overflow() && !finishedEmitted) {
            protocolFailure(QStringLiteral("a line from the root helper is too long"));
        }
    }

    void sendBye()
    {
        if (!byeSent) {
            byeSent = true;
            write(toLine("BYE", {}));
        }
    }

    void sendRun(int i)
    {
        if (i < 0 || i >= request.items.size() || runSent[i] || stoppedEarly[i] || exited[i]) {
            return;
        }
        runSent[i] = true;
        write(toLine("RUN", {std::to_string(i)}));
    }

    void sendSpec()
    {
        for (int i = 0; i < request.items.size(); ++i) {
            const RootItemSpec &it = request.items[i];
            const std::string n = std::to_string(i);
            write(toLine("UNIT", {n, it.unitSuffix.toStdString(), b64(it.description.toUtf8())}));
            write(toLine("CWD", {n, b64(QFile::encodeName(it.cwd))}));
            write(toLine("ITEMARG", {n, std::to_string(it.itemArgIndex)}));
            for (const QString &e : it.env) {
                write(toLine("ENV", {n, b64(e.toUtf8())}));
            }
            if (it.display.enabled) {
                write(toLine("DISPLAY", {n, b64(QFile::encodeName(it.display.waylandAbs)), b64(it.display.x11Display.toUtf8()),
                                         b64(QFile::encodeName(it.display.xauthority))}));
            }
            if (it.nice) {
                write(toLine("LIMIT", {n, "nice", std::to_string(*it.nice)}));
            }
            if (it.ioClass) {
                write(toLine("LIMIT", {n, "ioclass", std::to_string(*it.ioClass)}));
            }
            if (it.ioPriority) {
                write(toLine("LIMIT", {n, "ioprio", std::to_string(*it.ioPriority)}));
            }
            if (it.cpuQuotaPercent) {
                write(toLine("LIMIT", {n, "cpuquota", std::to_string(*it.cpuQuotaPercent)}));
            }
            if (it.memoryMax) {
                write(toLine("LIMIT", {n, "memorymax", std::to_string(*it.memoryMax)}));
            }
            if (it.memoryHigh) {
                write(toLine("LIMIT", {n, "memoryhigh", std::to_string(*it.memoryHigh)}));
            }
            if (it.cpuWeight) {
                write(toLine("LIMIT", {n, "cpuweight", std::to_string(*it.cpuWeight)}));
            }
            if (it.pin) {
                write(toLine("PIN", {n, it.pin->sha256.toStdString(), std::to_string(it.pin->dev), std::to_string(it.pin->ino), std::to_string(it.pin->size),
                                     std::to_string(it.pin->mtimeNs), std::to_string(it.pin->ctimeNs)}));
            }
            write(toLine("OPT", {n, "allowDangerousEnv", it.allowDangerousEnv ? "1" : "0"}));
        }
        specSent = true;
        for (const auto &[i, how] : std::as_const(pendingStops)) {
            write(toLine("STOP", {std::to_string(i), how.toStdString()}));
        }
        pendingStops.clear();
        if (request.items.isEmpty()) {
            return; // adopt: the helper works on its own
        }
        if (policy == RunPolicy::All) {
            for (int i = 0; i < request.items.size(); ++i) {
                sendRun(i);
            }
            sendBye();
            return;
        }
        for (int i : std::as_const(pendingRuns)) {
            sendRun(i);
        }
        pendingRuns.clear();
        if (wantBye) {
            sendBye();
        }
    }

    void protocolFailure(const QString &detail)
    {
        sendBye();
        if (socket) {
            socket->disconnect(q);
            socket->disconnectFromServer();
        }
        reportLost();
        finish(EndReason::ProtocolError, detail);
    }

    void reportLost()
    {
        for (int i = 0; i < request.items.size(); ++i) {
            if (!exited[i]) {
                exited[i] = true;
                Q_EMIT q->itemExited(i, QStringLiteral("lost"), 0);
            }
        }
    }

    // Item index of a helper message; an item-less (adopt/unadopt) session uses index 0 for its file.
    std::optional<int> index(const std::string &field) const
    {
        bool ok = false;
        const int i = QString::fromStdString(field).toInt(&ok);
        const qsizetype count = request.items.isEmpty() ? 1 : request.items.size();
        if (!ok || i < 0 || i >= count || QString::number(i) != QString::fromStdString(field)) {
            return std::nullopt;
        }
        return i;
    }

    void handleLine(const std::string &text)
    {
        const auto parsed = slbproto::parseLine(text);
        if (!parsed) {
            protocolFailure(QStringLiteral("unreadable message from the root helper"));
            return;
        }
        const slbproto::Message &m = *parsed;
        const auto &f = m.fields;
        if (!helloSeen) {
            if (m.verb != "HELLO" || f.size() != 4) {
                protocolFailure(QStringLiteral("the root helper did not say HELLO"));
                return;
            }
            if (f[0] != std::to_string(kProtocolVersion)) {
                protocolFailure(QStringLiteral("The installed root helper belongs to another version of Super Launchbox. Run install.sh again."));
                return;
            }
            if (f[2] != std::to_string(request.items.size())) {
                protocolFailure(QStringLiteral("the root helper reports a different number of items"));
                return;
            }
            if (QString::fromStdString(f[3]) != tools.unitUser) {
                protocolFailure(QStringLiteral("the root helper runs for another user"));
                return;
            }
            helloSeen = true;
            unitUser = QString::fromStdString(f[3]);
            setState(State::Connected);
            releaseSlot();
            Q_EMIT q->authenticated(unitUser);
            sendSpec();
            return;
        }
        if (m.verb == "CHECK" && f.size() == 4) {
            const auto i = index(f[0]);
            const auto detail = slbproto::b64decode(f[3]);
            if (!i || !detail || (f[1] != "ok" && f[1] != "warn" && f[1] != "refuse")) {
                protocolFailure(QStringLiteral("bad CHECK from the root helper"));
                return;
            }
            const QString text = QString::fromUtf8(QByteArray::fromStdString(*detail));
            if (f[1] == "refuse") {
                lastRefusal = QString::fromStdString(f[2]) + QStringLiteral(": ") + text;
            }
            Q_EMIT q->checkResult(*i, QString::fromStdString(f[1]), QString::fromStdString(f[2]), text);
            return;
        }
        if (m.verb == "STARTED" && f.size() == 3) {
            const auto i = index(f[0]);
            bool ok = false;
            const quint32 pid = QString::fromStdString(f[2]).toUInt(&ok);
            if (!i || !ok || request.items.isEmpty()) {
                protocolFailure(QStringLiteral("bad STARTED from the root helper"));
                return;
            }
            const QString scope = QString::fromStdString(f[1]);
            const QString expected = kRootPrefix + unitUser + QLatin1Char('-') + request.items[*i].unitSuffix + QStringLiteral(".scope");
            if (scope != expected && scope != QLatin1String("-")) {
                write(toLine("STOP", {f[0], "KILL"}));
                protocolFailure(QStringLiteral("the root helper started an unexpected unit"));
                return;
            }
            scopes[*i] = scope;
            Q_EMIT q->itemStarted(*i, scope, pid);
            return;
        }
        if (m.verb == "OUT" && f.size() == 3) {
            const auto i = index(f[0]);
            const auto bytes = slbproto::b64decode(f[2]);
            if (!i || !bytes || (f[1] != "1" && f[1] != "2") || request.items.isEmpty()) {
                protocolFailure(QStringLiteral("bad OUT from the root helper"));
                return;
            }
            Q_EMIT q->itemOutput(*i, f[1] == "1" ? 1 : 2, QByteArray::fromStdString(*bytes));
            return;
        }
        if (m.verb == "EXIT" && f.size() == 3) {
            const auto i = index(f[0]);
            bool ok = false;
            const int value = QString::fromStdString(f[2]).toInt(&ok);
            static const QStringList hows = {QStringLiteral("exited"), QStringLiteral("killed"), QStringLiteral("dumped"), QStringLiteral("failed"),
                                             QStringLiteral("refused")};
            const QString how = QString::fromStdString(f[1]);
            if (!i || !ok || !hows.contains(how)) {
                protocolFailure(QStringLiteral("bad EXIT from the root helper"));
                return;
            }
            if (request.items.isEmpty()) {
                unadoptDone = how == QLatin1String("exited") && value == 0;
                return;
            }
            if (exited[*i]) {
                return;
            }
            exited[*i] = true;
            Q_EMIT q->itemExited(*i, how, value);
            return;
        }
        if (m.verb == "ADOPTED" && f.size() == 7) {
            const auto path = slbproto::b64decode(f[0]);
            RootItemSpec::Pin pin;
            bool ok1 = false, ok2 = false, ok3 = false, ok4 = false, ok5 = false;
            pin.sha256 = QString::fromStdString(f[1]);
            pin.dev = QString::fromStdString(f[2]).toULongLong(&ok1);
            pin.ino = QString::fromStdString(f[3]).toULongLong(&ok2);
            pin.size = QString::fromStdString(f[4]).toLongLong(&ok3);
            pin.mtimeNs = QString::fromStdString(f[5]).toLongLong(&ok4);
            pin.ctimeNs = QString::fromStdString(f[6]).toLongLong(&ok5);
            // an adopt session (no items) or an approval that makes the protected copy
            if (!path || !(ok1 && ok2 && ok3 && ok4 && ok5) || pin.sha256.size() != 64 || (!request.items.isEmpty() && request.approveKey.isEmpty())) {
                protocolFailure(QStringLiteral("bad ADOPTED from the root helper"));
                return;
            }
            adoptedSeen = true;
            Q_EMIT q->adopted(QFile::decodeName(QByteArray::fromStdString(*path)), pin);
            return;
        }
        if (m.verb == "APPROVED" && f.size() == 2) {
            const auto i = index(f[0]);
            const QString id = QString::fromStdString(f[1]);
            static const QRegularExpression hex16(QStringLiteral("^[0-9a-f]{16}$"));
            if (!i || request.approveKey.isEmpty() || !hex16.match(id).hasMatch()) {
                protocolFailure(QStringLiteral("bad APPROVED from the root helper"));
                return;
            }
            Q_EMIT q->approved(*i, id);
            return;
        }
        if (m.verb == "ERROR" && f.size() == 2) {
            const auto detail = slbproto::b64decode(f[1]);
            errorDetail = detail && !detail->empty() ? QString::fromUtf8(QByteArray::fromStdString(*detail)) : QString::fromStdString(f[0]);
            qCWarning(SLB_LOG) << "root helper error:" << QString::fromStdString(f[0]);
            return; // keep reading until EOF
        }
        protocolFailure(QStringLiteral("unknown message from the root helper"));
    }

    void onDisconnected()
    {
        if (eof || finishedEmitted) {
            return;
        }
        if (socket && socket->bytesAvailable() > 0) {
            onReadyRead();
            if (finishedEmitted) {
                return;
            }
        }
        eof = true;
        if (!helloSeen) {
            if (aborted) {
                return; // Aborted when the elevator exits
            }
            if (!process || process->state() == QProcess::NotRunning) {
                if (!tty) {
                    finish(EndReason::HelperError, QStringLiteral("root helper ended unexpectedly"));
                }
            }
            return; // the elevator's exit code decides
        }
        if (request.items.isEmpty()) {
            if (adoptedSeen || unadoptDone) {
                finish(EndReason::Completed, {});
            } else {
                finish(EndReason::HelperError, !lastRefusal.isEmpty() ? lastRefusal : (!errorDetail.isEmpty() ? errorDetail : QStringLiteral("root helper ended unexpectedly")));
            }
            return;
        }
        bool pending = false;
        for (bool e : std::as_const(exited)) {
            pending = pending || !e;
        }
        if (pending) {
            reportLost();
            finish(EndReason::HelperError, errorDetail.isEmpty() ? QStringLiteral("root helper ended unexpectedly") : errorDetail);
            return;
        }
        if (!errorDetail.isEmpty()) {
            finish(EndReason::HelperError, errorDetail);
            return;
        }
        finish(EndReason::Completed, {});
    }

    QString stderrDetail() const
    {
        const QString text = QString::fromUtf8(stderrText).trimmed();
        const QStringList ls = text.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        return ls.isEmpty() ? QString() : ls.last().trimmed();
    }

    void onElevatorFinished(int code, bool crashed)
    {
        if (finishedEmitted || helloSeen) {
            return; // after HELLO the elevator's exit code is ignored
        }
        if (aborted) {
            finish(EndReason::Aborted, {});
            return;
        }
        QPointer<RootSession> self(q);
        QTimer::singleShot(slbInterval(300), q, [self, code, crashed]() {
            if (self && !self->d->finishedEmitted && !self->d->helloSeen) {
                self->d->classifyExit(code, crashed);
            }
        });
    }

    void classifyExit(int code, bool crashed)
    {
        const QString method = request.method;
        const QString err = QString::fromUtf8(stderrText);
        const QString detail = stderrDetail();
        qCWarning(SLB_LOG) << "elevator" << method << "exited before the helper connected, code" << code << (crashed ? "(crashed)" : "");
        if (crashed) {
            finish(EndReason::ElevatorFailed, detail.isEmpty() ? QStringLiteral("the elevator crashed") : detail);
            return;
        }
        if (method == QLatin1String("pkexec") && code == 126) {
            finish(EndReason::Cancelled, detail);
            return;
        }
        if (method == QLatin1String("pkexec") && code == 127) {
            finish(EndReason::Denied, detail);
            return;
        }
        if (method == QLatin1String("kdesu") && code == 1) {
            finish(EndReason::Cancelled, detail);
            return;
        }
        if (method == QLatin1String("run0") && code != 0
            && (err.contains(QLatin1String("Access denied"), Qt::CaseInsensitive) || err.contains(QLatin1String("authentication"), Qt::CaseInsensitive))) {
            finish(EndReason::Denied, detail);
            return;
        }
        if (method == QLatin1String("sudo-nopasswd") && code == 1) {
            static const char *const denials[] = {"password", "authentication", "sudoers", "not allowed", "may not run"};
            for (const char *needle : denials) {
                if (err.contains(QLatin1String(needle), Qt::CaseInsensitive)) {
                    finish(EndReason::Denied, noPasswdDenied(detail));
                    return;
                }
            }
        }
        if (code >= 2 && code <= 7) {
            finish(EndReason::HelperError, detail.isEmpty() ? helperExitText(code) : detail);
            return;
        }
        if (code == 0) {
            finish(EndReason::HelperError, QStringLiteral("helper exited without contacting the widget"));
            return;
        }
        finish(EndReason::ElevatorFailed, detail.isEmpty() ? QStringLiteral("exit code %1").arg(code) : detail);
    }
};

RootSession::RootSession(const ElevatedRequest &request, const Paths &paths, const ToolSnapshot &tools, QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->request = request;
    d->paths = paths;
    d->tools = tools;
    d->tty = request.tty;
    const qsizetype n = request.items.size();
    d->scopes = QStringList(n, QString());
    d->exited = QList<bool>(n, false);
    d->runSent = QList<bool>(n, false);
    d->stoppedEarly = QList<bool>(n, false);
    ++s_live;
}

RootSession::~RootSession()
{
    --s_live;
    s_queue.removeAll(QPointer<RootSession>(this));
    // Never wait for the elevator; a root process may not be signalled by plasmashell.
    if (d->process) {
        QProcess *p = d->process;
        p->disconnect(this);
        if (p->state() != QProcess::NotRunning) {
            p->setParent(nullptr);
            QObject::connect(p, &QProcess::finished, p, &QObject::deleteLater);
            QObject::connect(p, &QProcess::errorOccurred, p, [p](QProcess::ProcessError e) {
                if (e == QProcess::FailedToStart || e == QProcess::Crashed) {
                    p->deleteLater();
                }
            });
        }
    }
    if (d->socket) {
        d->socket->disconnect(this);
        d->socket->abort(); // the helper sees EOF
    }
    if (d->server) {
        d->server->close();
        QFile::remove(d->request.socketPath);
    }
    if (s_authenticating == this) {
        s_authenticating = nullptr;
        QTimer::singleShot(0, QCoreApplication::instance(), &Private::startNextQueued);
    }
}

const ElevatedRequest &RootSession::request() const
{
    return d->request;
}

RootSession::State RootSession::state() const
{
    return d->state;
}

QString RootSession::unitUser() const
{
    return d->unitUser;
}

QString RootSession::scopeName(int i) const
{
    return d->scopes.value(i);
}

int RootSession::pendingCount() const
{
    int n = 0;
    for (bool e : std::as_const(d->exited)) {
        n += e ? 0 : 1;
    }
    return n;
}

void RootSession::start(RunPolicy policy)
{
    if (d->state != State::Idle || d->finishedEmitted) {
        return;
    }
    if (d->request.tty) {
        listenOnly(policy);
        return;
    }
    d->policy = policy;
    if (!d->withinLimits()) {
        d->finishLater(EndReason::ElevatorFailed, QStringLiteral("batch too large"));
        return;
    }
    if (s_authenticating && s_authenticating != this && !d->promptless()) {
        d->setState(State::Queued);
        s_queue.append(QPointer<RootSession>(this));
        return;
    }
    d->begin();
}

void RootSession::listenOnly(RunPolicy policy)
{
    if (d->state != State::Idle || d->finishedEmitted) {
        return;
    }
    d->policy = policy;
    d->tty = true;
    if (!d->withinLimits() || d->request.items.size() != 1) {
        d->finishLater(EndReason::ElevatorFailed, QStringLiteral("batch too large"));
        return;
    }
    d->takeSlot();
    if (!d->listen()) {
        return;
    }
    d->setState(State::Authenticating); // the user types the sudo password in the terminal
}

void RootSession::externalElevatorFinished(int exitCode)
{
    if (d->finishedEmitted) {
        return;
    }
    if (d->helloSeen) {
        if (!d->eof && d->socket && d->socket->state() != QLocalSocket::ConnectedState) {
            d->onDisconnected();
        }
        return; // the channel's EOF ends the session
    }
    if (d->aborted) {
        d->finish(EndReason::Aborted, {});
        return;
    }
    // pkexec inside the terminal (the elevator is not our child here): 126 = dialog dismissed,
    // 127 = not authorized (the KDE agent's Cancel ends up here too), as in classifyExit
    const QString method = d->request.method;
    if (method == QLatin1String("pkexec") && exitCode == 126) {
        d->finish(EndReason::Cancelled, {});
        return;
    }
    if (method == QLatin1String("sudo-nopasswd") && exitCode == 1) {
        d->finish(EndReason::Denied, Private::noPasswdDenied({})); // sudo -n gave up: no NOPASSWD rule
        return;
    }
    if (method == QLatin1String("pkexec") && exitCode == 127) {
        d->finish(EndReason::Denied, {});
        return;
    }
    // 1: sudo gave up / was cancelled; 0, 129, 130, 143, < 0: the terminal was closed or stopped
    // (konsole exits 0 when its window is closed)
    if (exitCode == 0 || exitCode == 1 || exitCode == 129 || exitCode == 130 || exitCode == 143 || exitCode < 0) {
        d->finish(EndReason::Cancelled, {});
    } else if (exitCode >= 2 && exitCode <= 6) {
        d->finish(EndReason::HelperError, Private::helperExitText(exitCode));
    } else {
        d->finish(EndReason::ElevatorFailed, QStringLiteral("exit code %1").arg(exitCode));
    }
}

void RootSession::run(int i)
{
    if (i < 0 || i >= d->request.items.size() || d->finishedEmitted) {
        return;
    }
    if (d->specSent) {
        d->sendRun(i);
    } else if (!d->pendingRuns.contains(i)) {
        d->pendingRuns.append(i);
    }
}

void RootSession::stop(int i, const QString &how)
{
    if (i < 0 || i >= d->request.items.size() || d->exited[i]) {
        return;
    }
    if (!d->helloSeen) {
        if (d->finishedEmitted) {
            return;
        }
        d->stoppedEarly[i] = true; // no RUN for it; STOP after the spec
        d->pendingStops.append({i, how});
        return;
    }
    if (d->eof || !d->socket) {
        return; // the channel is gone: RunTracker's system-bus fallback stops the scope
    }
    if (!d->runSent[i]) {
        d->stoppedEarly[i] = true;
    }
    d->write(toLine("STOP", {std::to_string(i), how.toStdString()}));
}

void RootSession::finishInput()
{
    d->wantBye = true;
    if (d->specSent) {
        d->sendBye();
    }
}

void RootSession::abort()
{
    if (d->finishedEmitted) {
        return;
    }
    if (d->helloSeen) {
        for (int i = 0; i < d->request.items.size(); ++i) {
            if (!d->exited[i] && d->runSent[i]) {
                d->write(toLine("STOP", {std::to_string(i), "TERM"}));
            }
        }
        d->sendBye();
        return;
    }
    d->aborted = true;
    if (d->state == State::Queued || d->state == State::Idle) {
        d->finishLater(EndReason::Aborted, {});
        return;
    }
    if (d->process && d->process->state() != QProcess::NotRunning) {
        d->process->kill(); // may fail with EPERM once pkexec runs as root; Aborted when it exits
        return;
    }
    d->finishLater(EndReason::Aborted, {});
}

QString RootSession::methodLabel(const QString &method)
{
    if (method == QLatin1String("sudo-nopasswd")) {
        return i18n("passwordless sudo");
    }
    return method; // pkexec, sudo, kdesu, run0: the program's own name
}

QString RootSession::endReasonText(EndReason r, const QString &detail, const QString &method)
{
    if (r == EndReason::Denied && method == QLatin1String("sudo-nopasswd")) {
        // nothing was asked, so no "password dialog"; the detail is the full sentence (noPasswdDenied)
        return detail.isEmpty() ? Private::noPasswdDenied({}) : detail;
    }
    QString text;
    switch (r) {
    case EndReason::Completed:
        text = i18nc("@info root session outcome", "Finished.");
        break;
    case EndReason::Cancelled:
        text = i18nc("@info root session outcome", "The password dialog was cancelled.");
        break;
    case EndReason::Denied:
        text = i18nc("@info root session outcome", "Not authorized to run this as administrator: the password dialog was cancelled or the password was not accepted.");
        break;
    case EndReason::ElevatorFailed:
        text = i18nc("@info root session outcome", "Could not ask for administrator rights.");
        break;
    case EndReason::HelperError:
        text = i18nc("@info root session outcome", "The part of Super Launchbox that runs programs as administrator reported an error.");
        break;
    case EndReason::ProtocolError:
        text = i18nc("@info root session outcome", "The part of Super Launchbox that runs programs as administrator does not match this version. Install Super Launchbox again.");
        break;
    case EndReason::Aborted:
        text = i18nc("@info root session outcome", "Cancelled.");
        break;
    }
    if (!detail.isEmpty() && r != EndReason::Completed && r != EndReason::Aborted) {
        text = i18nc("@info outcome sentence, then the technical detail", "%1 (%2)", text, detail);
    }
    return text;
}

int RootSession::liveSessionCount()
{
    return s_live;
}
}
