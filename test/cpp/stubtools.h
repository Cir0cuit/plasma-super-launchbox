// SPDX-License-Identifier: GPL-2.0-or-later
//
// Reading the call log of the stub tools and setting their behaviour. Header-only.
//
// The stubs in test/stubs/ append one CALL line per call (and ENV lines for the names in
// $SLB_STUB_RECORD_ENV) to $SLB_STUB_LOG, base64-encoded fields; their behaviour comes from
// $SLB_STUB_<NAME>. setStubMode() changes that variable for processes started afterwards by this
// test. writeStubScript() writes a 0755 script for "script:<path>" modes into the test home
// (<HOME>/../stub-scripts), where TestGuard allows it to run.
//
// systemdBooted(): /run/systemd/system is a directory, the test helper's own probe of the real
// host. Without it (containers, package-build chroots) the helper runs items without a scope, so
// tests that expect scope names or systemctl calls skip with kNoSystemdSkip; tst_helper_session
// covers that fallback with FakeFs.

#pragma once

#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QList>
#include <QString>
#include <QStringList>

#include <sys/stat.h>

namespace SLB::Test
{
struct StubCall {
    QString tool;
    qint64 pid = 0;
    QString cwd;
    QStringList argv;
    QStringList env; // "NAME=value" for the names in $SLB_STUB_RECORD_ENV that were set
};

inline bool systemdBooted()
{
    struct stat st{};
    return ::lstat("/run/systemd/system", &st) == 0 && S_ISDIR(st.st_mode); // as session.cpp probes it
}
inline constexpr char kNoSystemdSkip[] =
    "no booted systemd on this host (/run/systemd/system is missing): the helper runs items without a scope (S32)";

inline QString stubLogPath() // $SLB_STUB_LOG
{
    return qEnvironmentVariable("SLB_STUB_LOG");
}

inline void resetStubLog()
{
    const QString path = stubLogPath();
    if (!path.isEmpty()) {
        QFile::remove(path);
    }
}

namespace Detail
{
inline QString decodeField(const QByteArray &field)
{
    return QString::fromUtf8(QByteArray::fromBase64(field));
}
}

/// In call order; "" = all tools.
inline QList<StubCall> stubCalls(const QString &tool = {})
{
    QList<StubCall> calls;
    QFile file(stubLogPath());
    if (!file.open(QIODevice::ReadOnly)) {
        return calls;
    }
    const QList<QByteArray> lines = file.readAll().split('\n');
    for (const QByteArray &line : lines) {
        if (line.isEmpty()) {
            continue;
        }
        const QList<QByteArray> fields = line.split(' '); // keeps empty fields (empty arguments)
        if (fields.size() >= 4 && fields.at(0) == "CALL") {
            StubCall call;
            call.tool = QString::fromUtf8(fields.at(1));
            call.pid = fields.at(2).toLongLong();
            call.cwd = Detail::decodeField(fields.at(3));
            for (int i = 4; i < fields.size(); ++i) {
                call.argv.append(Detail::decodeField(fields.at(i)));
            }
            calls.append(call);
        } else if (fields.size() == 4 && fields.at(0) == "ENV") {
            const QString envTool = QString::fromUtf8(fields.at(1));
            const qint64 pid = fields.at(2).toLongLong();
            for (qsizetype i = calls.size() - 1; i >= 0; --i) {
                if (calls[i].tool == envTool && calls[i].pid == pid) {
                    calls[i].env.append(Detail::decodeField(fields.at(3)));
                    break;
                }
            }
        }
    }
    if (tool.isEmpty()) {
        return calls;
    }
    QList<StubCall> filtered;
    for (const StubCall &call : std::as_const(calls)) {
        if (call.tool == tool) {
            filtered.append(call);
        }
    }
    return filtered;
}

/// qputenv("SLB_STUB_<NAME>", mode); "" unsets.
inline void setStubMode(const QString &tool, const QString &mode)
{
    QString name = QStringLiteral("SLB_STUB_") + tool.toUpper();
    name.replace(QLatin1Char('-'), QLatin1Char('_'));
    if (mode.isEmpty()) {
        qunsetenv(name.toLatin1().constData());
    } else {
        qputenv(name.toLatin1().constData(), mode.toUtf8());
    }
}

/// 0755 file in the test home, returns path. A body without "#!" gets "#!/bin/sh" in front.
inline QString writeStubScript(const QString &name, const QByteArray &body)
{
    const QString home = qEnvironmentVariable("HOME");
    const QString dir = QFileInfo(home).absolutePath() + QStringLiteral("/stub-scripts");
    QDir().mkpath(dir);
    const QString path = dir + QLatin1Char('/') + name;
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return {};
    }
    if (!body.startsWith("#!")) {
        file.write("#!/bin/sh\n");
    }
    file.write(body);
    file.close();
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner | QFileDevice::ReadGroup | QFileDevice::ExeGroup
                        | QFileDevice::ReadOther | QFileDevice::ExeOther);
    return path;
}
}
