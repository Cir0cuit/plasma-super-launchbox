// SPDX-License-Identifier: GPL-2.0-or-later
//
// See shebang.h. The rules (verified against the kernel's binfmt_script):
//
//  * "#!" must be the first two bytes. A UTF-8 BOM in front → problem "bom".
//  * The first line must end within the kernel's 256-byte buffer (BINPRM_BUF_SIZE since Linux 5.1):
//    a newline at index > 255, or no newline in a head of 256 bytes or more → "too-long".
//  * A line ending in "\r\n" → "crlf" (the kernel would look for "/bin/sh\r").
//  * Spaces and tabs after "#!" are skipped; the interpreter runs up to the first space or tab;
//    everything after it, with surrounding spaces/tabs removed, is ONE argument.
//  * program: the file name of the interpreter, or for env the first word after env's options
//    and NAME=value assignments (options -u/-C/--unset/--chdir take a value). Without -S, env
//    receives the whole rest as one word, exactly like the kernel passes it. With -S the rest is
//    split with the rules of KShell::splitArgs (no options): whitespace separates words, '…' is
//    literal, "…" honours \" and \\ only, $'…' decodes C escapes, a backslash outside quotes
//    escapes the next character, and unbalanced quoting gives no words. The program is then
//    passed through normaliseProgram.
//
// When a problem is found the fields are still filled from the cleaned line (BOM removed,
// trailing "\r" removed, the whole line for "too-long"), because the item then runs through
// that interpreter (note N07). The precedence of problems is bom, too-long, crlf.

#include "shebang.h"

#include <QFileInfo>
#include <QRegularExpression>
#include <QStringList>

namespace SLB::Formats
{
namespace
{
constexpr int kKernelBuffer = 256;

int hexValue(QChar c)
{
    const char16_t u = c.unicode();
    if (u >= '0' && u <= '9') {
        return u - '0';
    }
    if (u >= 'a' && u <= 'f') {
        return u - 'a' + 10;
    }
    if (u >= 'A' && u <= 'F') {
        return u - 'A' + 10;
    }
    return -1;
}

/// KShell::splitArgs(args, KShell::NoOptions) semantics; nullopt on bad quoting.
std::optional<QStringList> splitArgs(const QString &args)
{
    QStringList ret;
    const int len = int(args.size());
    int pos = 0;
    for (;;) {
        QChar c;
        do {
            if (pos >= len) {
                return ret;
            }
            c = args.at(pos++);
        } while (c.isSpace());
        QString word;
        for (;;) {
            if (c == QLatin1Char('\'')) {
                const int start = pos;
                do {
                    if (pos >= len) {
                        return std::nullopt;
                    }
                    c = args.at(pos++);
                } while (c != QLatin1Char('\''));
                word += args.mid(start, pos - start - 1);
            } else if (c == QLatin1Char('"')) {
                for (;;) {
                    if (pos >= len) {
                        return std::nullopt;
                    }
                    c = args.at(pos++);
                    if (c == QLatin1Char('"')) {
                        break;
                    }
                    if (c == QLatin1Char('\\')) {
                        if (pos >= len) {
                            return std::nullopt;
                        }
                        c = args.at(pos++);
                        if (c != QLatin1Char('"') && c != QLatin1Char('\\')) {
                            word += QLatin1Char('\\');
                        }
                    }
                    word += c;
                }
            } else if (c == QLatin1Char('$') && pos < len && args.at(pos) == QLatin1Char('\'')) {
                ++pos;
                for (;;) {
                    if (pos >= len) {
                        return std::nullopt;
                    }
                    c = args.at(pos++);
                    if (c == QLatin1Char('\'')) {
                        break;
                    }
                    if (c == QLatin1Char('\\')) {
                        if (pos >= len) {
                            return std::nullopt;
                        }
                        c = args.at(pos++);
                        switch (c.toLatin1()) {
                        case 'a':
                            word += QLatin1Char('\a');
                            break;
                        case 'b':
                            word += QLatin1Char('\b');
                            break;
                        case 'e':
                            word += QChar(0x1b);
                            break;
                        case 'f':
                            word += QLatin1Char('\f');
                            break;
                        case 'n':
                            word += QLatin1Char('\n');
                            break;
                        case 'r':
                            word += QLatin1Char('\r');
                            break;
                        case 't':
                            word += QLatin1Char('\t');
                            break;
                        case 'v':
                            word += QLatin1Char('\v');
                            break;
                        case 'x': {
                            int value = 0, digits = 0;
                            while (digits < 2 && pos < len && hexValue(args.at(pos)) >= 0) {
                                value = value * 16 + hexValue(args.at(pos++));
                                ++digits;
                            }
                            if (digits) {
                                word += QChar(value);
                            } else {
                                word += QLatin1String("\\x");
                            }
                            break;
                        }
                        default:
                            if (c >= QLatin1Char('0') && c <= QLatin1Char('7')) {
                                int value = c.unicode() - '0';
                                for (int k = 0; k < 2 && pos < len && args.at(pos) >= QLatin1Char('0') && args.at(pos) <= QLatin1Char('7'); ++k) {
                                    value = value * 8 + (args.at(pos++).unicode() - '0');
                                }
                                word += QChar(value & 0xff);
                            } else {
                                word += c; // \\ \' \" \? and anything else: the character itself
                            }
                            break;
                        }
                    } else {
                        word += c;
                    }
                }
            } else if (c == QLatin1Char('\\')) {
                if (pos >= len) {
                    return std::nullopt;
                }
                word += args.at(pos++);
            } else {
                word += c;
            }
            if (pos >= len) {
                break;
            }
            c = args.at(pos++);
            if (c.isSpace()) {
                break;
            }
        }
        ret += word;
    }
}

QString envProgram(const QString &arg)
{
    QStringList words;
    if (arg.startsWith(QLatin1String("-S"))) {
        const std::optional<QStringList> split = splitArgs(arg.mid(2).trimmed());
        if (!split) {
            return {};
        }
        words = *split;
    } else {
        words = QStringList{arg};
    }
    qsizetype i = 0;
    while (i < words.size()) {
        const QString &w = words.at(i);
        const bool option = w.startsWith(QLatin1Char('-'));
        const bool assignment = w.contains(QLatin1Char('=')) && !w.startsWith(QLatin1Char('/'));
        if (!option && !assignment) {
            break;
        }
        const bool takesValue = w == QLatin1String("-u") || w == QLatin1String("-C") || w == QLatin1String("--unset") || w == QLatin1String("--chdir");
        i += takesValue ? 2 : 1;
    }
    return i < words.size() ? QFileInfo(words.at(i)).fileName() : QString();
}
}

std::optional<Shebang> parseShebang(const QByteArray &head)
{
    static const QByteArray bom("\xEF\xBB\xBF");
    QByteArray h = head;
    Shebang s;
    if (h.startsWith(bom + "#!")) {
        s.problem = QStringLiteral("bom");
        h = h.mid(bom.size());
    } else if (!h.startsWith("#!")) {
        return std::nullopt;
    }
    const qsizetype nl = h.indexOf('\n');
    if (s.problem.isEmpty() && ((nl < 0 && head.size() >= kKernelBuffer) || nl > kKernelBuffer - 1)) {
        s.problem = QStringLiteral("too-long");
    }
    QByteArray line = h.mid(2, nl < 0 ? -1 : nl - 2);
    if (line.endsWith('\r')) {
        if (s.problem.isEmpty()) {
            s.problem = QStringLiteral("crlf");
        }
        line.chop(1);
    }
    // Spaces and tabs around; the kernel treats only ' ' and '\t' as separators.
    auto isBlank = [](char ch) {
        return ch == ' ' || ch == '\t';
    };
    qsizetype a = 0;
    while (a < line.size() && isBlank(line.at(a))) {
        ++a;
    }
    qsizetype b = line.size();
    while (b > a && (isBlank(line.at(b - 1)) || line.at(b - 1) == '\r')) {
        --b;
    }
    line = line.mid(a, b - a);
    qsizetype ws = 0;
    while (ws < line.size() && !isBlank(line.at(ws))) {
        ++ws;
    }
    s.interp = QString::fromUtf8(line.left(ws));
    QByteArray rest = line.mid(ws);
    qsizetype r = 0;
    while (r < rest.size() && isBlank(rest.at(r))) {
        ++r;
    }
    s.arg = QString::fromUtf8(rest.mid(r));
    const QString base = QFileInfo(s.interp).fileName();
    if (base == QLatin1String("env") && !s.arg.isEmpty()) {
        s.program = normaliseProgram(envProgram(s.arg));
    } else {
        s.program = normaliseProgram(base);
    }
    return s;
}

QString normaliseProgram(const QString &program)
{
    if (program == QLatin1String("nodejs")) {
        return QStringLiteral("node");
    }
    if (program == QLatin1String("pwsh") || program.startsWith(QLatin1String("pwsh-")) || program == QLatin1String("powershell")) {
        return QStringLiteral("powershell");
    }
    static const QRegularExpression python(QStringLiteral("^python(\\d*)(?:\\.\\d+)*[a-z]?$"));
    const QRegularExpressionMatch pm = python.match(program);
    if (pm.hasMatch()) {
        return QStringLiteral("python") + pm.captured(1);
    }
    static const QRegularExpression versioned(QStringLiteral("^(ruby|lua|php|perl|tclsh|wish|julia|guile|node)-?\\d+(?:\\.\\d+)*$"));
    const QRegularExpressionMatch vm = versioned.match(program);
    if (vm.hasMatch()) {
        return vm.captured(1);
    }
    return program;
}
}
