// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: slbproto::parseLine, formatLine, b64decode/b64encode and LineBuffer over hostile
// bytes. Invariants checked: a line that parses formats back to the same bytes; a decoded base64
// value encodes back to the same text; LineBuffer never returns a line longer than kMaxLine and
// never one containing '\n'.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

#include "protocol.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const std::string_view input(reinterpret_cast<const char *>(data), size);
    if (const auto m = slbproto::parseLine(input)) {
        const std::string again = slbproto::formatLine(*m);
        if (again.empty() || std::string_view(again).substr(0, again.size() - 1) != input) {
            std::abort();
        }
    }
    if (const auto decoded = slbproto::b64decode(input)) {
        if (slbproto::b64encode(*decoded) != input) {
            std::abort();
        }
    }
    slbproto::LineBuffer buf;
    const std::size_t chunk = size > 0 ? (static_cast<std::size_t>(data[0]) % 17) + 1 : 1;
    for (std::size_t off = 0; off < size; off += chunk) {
        buf.feed(input.substr(off, chunk));
        while (const auto line = buf.next()) {
            if (line->size() > slbproto::kMaxLine || line->find('\n') != std::string::npos) {
                std::abort();
            }
            (void)slbproto::parseLine(*line);
        }
    }
    return 0;
}
