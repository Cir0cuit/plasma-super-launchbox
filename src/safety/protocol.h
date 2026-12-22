// SPDX-License-Identifier: GPL-2.0-or-later
//
// The framed line protocol between the widget (RootSession) and slb-root-helper. Plain
// C++20, no Qt: the root helper links only slb_safety.
//
// A message is one '\n'-terminated line: VERB SP field (SP field)*. Fields never contain
// SP, CR or LF: free-form fields are base64 (b64encode/b64decode, strict), numbers are decimal,
// tokens match [A-Za-z0-9_.:@-]+. A line longer than kMaxLine is a protocol error
// (LineBuffer::overflow()).
//
// Message catalogue (H = helper, W = widget):
//   H→W HELLO protoVersion helperVersion nItems unitUser
//   W→H ENV i b64("NAME=value") | CWD i b64(path) | UNIT i suffix b64(description)
//       DISPLAY i b64(waylandAbs) b64(x11Display) b64(xauthority) | LIMIT i key value
//       PIN i sha256hex dev ino size mtimeNs ctimeNs | ITEMARG i index | OPT i key value | RUN i
//   H→W CHECK i ok|warn|refuse code b64(detail) | STARTED i unitName pid | OUT i 1|2 b64(bytes)
//       EXIT i exited|killed|dumped|failed|refused value
//   W→H STOP i TERM|KILL|<signal> | BYE
//   H→W ERROR code b64(detail) | ADOPTED b64(path) sha256hex dev ino size mtimeNs ctimeNs
//       APPROVED i id   (an --approve session recorded item i as approval <id>)

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace slbproto
{
inline constexpr int kVersion = 1;
inline constexpr std::size_t kMaxLine = 1 << 20; // 1 MiB per line; longer = protocol error

std::string b64encode(std::string_view bytes);
std::optional<std::string> b64decode(std::string_view text); // strict; nullopt on bad input

/// A message is one '\n'-terminated line: VERB SP field (SP field)*. Fields never contain SP/CR/LF:
/// free-form fields are base64; numbers are decimal; tokens match [A-Za-z0-9_.:@-]+.
struct Message {
    std::string verb;
    std::vector<std::string> fields;
};

std::optional<Message> parseLine(std::string_view line); // without the '\n'
std::string formatLine(const Message &m); // with the '\n'; asserts field charset

/// Incremental splitter: feed bytes, take complete lines.
class LineBuffer
{
public:
    void feed(std::string_view);
    std::optional<std::string> next();
    bool overflow() const;

private:
    std::string m_buf;
    bool m_overflow = false;
};
}
