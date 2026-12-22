// SPDX-License-Identifier: GPL-2.0-or-later
//
// See protocol.h. The framed line protocol between RootSession and slb-root-helper. Plain
// C++20, no Qt.
//
// Implementation choices:
//  * An empty field is allowed (an empty base64 value: "CHECK 0 ok - " has an empty detail, the
//    DISPLAY message sends empty values for "none"). Fields are separated by exactly one space,
//    so an empty field shows as two spaces in a row or a trailing space.
//  * The verb is one or more upper-case ASCII letters. A field may hold the token characters
//    [A-Za-z0-9_.:@-] and the base64 characters + / =.
//  * formatLine returns "" for a message it cannot encode (bad verb or field). Callers treat an
//    empty result as a programming error and send nothing; it never produces a line that
//    parseLine would split differently.
//  * b64decode is strict: length a multiple of 4, only the standard alphabet, at most two '='
//    and only at the end, and the unused bits of the last group must be zero (one canonical
//    encoding per byte string).
//  * LineBuffer::overflow() is sticky: once more than kMaxLine bytes arrived without a '\n', or a
//    complete line is longer than kMaxLine, no further line is returned.

#include "protocol.h"

#include <array>

namespace slbproto
{
namespace
{
constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int decodeChar(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

bool isFieldChar(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '@'
        || c == '-' || c == '+' || c == '/' || c == '=';
}

bool validVerb(std::string_view verb)
{
    if (verb.empty()) {
        return false;
    }
    for (char c : verb) {
        if (c < 'A' || c > 'Z') {
            return false;
        }
    }
    return true;
}

bool validField(std::string_view field)
{
    for (char c : field) {
        if (!isFieldChar(c)) {
            return false;
        }
    }
    return true;
}
}

std::string b64encode(std::string_view bytes)
{
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    std::size_t i = 0;
    while (i + 3 <= bytes.size()) {
        const unsigned v = (static_cast<unsigned>(static_cast<unsigned char>(bytes[i])) << 16)
            | (static_cast<unsigned>(static_cast<unsigned char>(bytes[i + 1])) << 8) | static_cast<unsigned>(static_cast<unsigned char>(bytes[i + 2]));
        out.push_back(kAlphabet[(v >> 18) & 63]);
        out.push_back(kAlphabet[(v >> 12) & 63]);
        out.push_back(kAlphabet[(v >> 6) & 63]);
        out.push_back(kAlphabet[v & 63]);
        i += 3;
    }
    const std::size_t rest = bytes.size() - i;
    if (rest == 1) {
        const unsigned v = static_cast<unsigned>(static_cast<unsigned char>(bytes[i])) << 16;
        out.push_back(kAlphabet[(v >> 18) & 63]);
        out.push_back(kAlphabet[(v >> 12) & 63]);
        out.append("==");
    } else if (rest == 2) {
        const unsigned v =
            (static_cast<unsigned>(static_cast<unsigned char>(bytes[i])) << 16) | (static_cast<unsigned>(static_cast<unsigned char>(bytes[i + 1])) << 8);
        out.push_back(kAlphabet[(v >> 18) & 63]);
        out.push_back(kAlphabet[(v >> 12) & 63]);
        out.push_back(kAlphabet[(v >> 6) & 63]);
        out.push_back('=');
    }
    return out;
}

std::optional<std::string> b64decode(std::string_view text)
{
    if (text.size() % 4 != 0) {
        return std::nullopt;
    }
    std::string out;
    out.reserve(text.size() / 4 * 3);
    for (std::size_t i = 0; i < text.size(); i += 4) {
        const bool last = i + 4 == text.size();
        std::array<int, 4> v{};
        int pad = 0;
        for (std::size_t k = 0; k < 4; ++k) {
            const char c = text[i + k];
            if (c == '=') {
                // padding only in the last group, only in the last two positions, and nothing after it
                if (!last || k < 2) {
                    return std::nullopt;
                }
                ++pad;
                v[k] = 0;
                continue;
            }
            if (pad > 0) {
                return std::nullopt;
            }
            v[k] = decodeChar(c);
            if (v[k] < 0) {
                return std::nullopt;
            }
        }
        const unsigned group = (static_cast<unsigned>(v[0]) << 18) | (static_cast<unsigned>(v[1]) << 12) | (static_cast<unsigned>(v[2]) << 6)
            | static_cast<unsigned>(v[3]);
        out.push_back(static_cast<char>((group >> 16) & 0xff));
        if (pad == 2) {
            if ((group & 0xffff) != 0) {
                return std::nullopt; // non-canonical: unused bits set
            }
            continue;
        }
        out.push_back(static_cast<char>((group >> 8) & 0xff));
        if (pad == 1) {
            if ((group & 0xff) != 0) {
                return std::nullopt;
            }
            continue;
        }
        out.push_back(static_cast<char>(group & 0xff));
    }
    return out;
}

std::optional<Message> parseLine(std::string_view line)
{
    if (line.empty() || line.size() > kMaxLine) {
        return std::nullopt;
    }
    Message m;
    std::size_t start = 0;
    bool first = true;
    while (true) {
        const std::size_t sp = line.find(' ', start);
        const std::string_view part = line.substr(start, sp == std::string_view::npos ? std::string_view::npos : sp - start);
        if (first) {
            if (!validVerb(part)) {
                return std::nullopt;
            }
            m.verb = std::string(part);
            first = false;
        } else {
            if (!validField(part)) {
                return std::nullopt;
            }
            m.fields.emplace_back(part);
        }
        if (sp == std::string_view::npos) {
            break;
        }
        start = sp + 1;
    }
    return m;
}

std::string formatLine(const Message &m)
{
    if (!validVerb(m.verb)) {
        return {};
    }
    std::string out = m.verb;
    for (const std::string &f : m.fields) {
        if (!validField(f)) {
            return {};
        }
        out.push_back(' ');
        out.append(f);
    }
    if (out.size() > kMaxLine) {
        return {};
    }
    out.push_back('\n');
    return out;
}

void LineBuffer::feed(std::string_view bytes)
{
    if (m_overflow) {
        return;
    }
    m_buf.append(bytes);
    // A pending (incomplete) tail longer than kMaxLine can never become a valid line.
    const std::size_t lastNl = m_buf.rfind('\n');
    const std::size_t tail = lastNl == std::string::npos ? m_buf.size() : m_buf.size() - lastNl - 1;
    if (tail > kMaxLine) {
        m_overflow = true;
        m_buf.clear();
    }
}

std::optional<std::string> LineBuffer::next()
{
    if (m_overflow) {
        return std::nullopt;
    }
    const std::size_t nl = m_buf.find('\n');
    if (nl == std::string::npos) {
        return std::nullopt;
    }
    if (nl > kMaxLine) {
        m_overflow = true;
        m_buf.clear();
        return std::nullopt;
    }
    std::string line = m_buf.substr(0, nl);
    m_buf.erase(0, nl + 1);
    return line;
}

bool LineBuffer::overflow() const
{
    return m_overflow;
}
}
