// SPDX-License-Identifier: GPL-2.0-or-later
//
// Fuzz target: slbhelper::parseCommandLine over an argv made by splitting the input on NUL bytes.
// Invariants: an accepted command line respects the limits (items 1…32 in index order, 1…1024 words
// each, ARGIDX < N, ARG_0 absolute, --tty with one item).

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "session.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    std::vector<std::string> words = {"slb-root-helper"};
    std::string cur;
    for (size_t i = 0; i < size; ++i) {
        if (data[i] == 0) {
            words.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(static_cast<char>(data[i]));
        }
    }
    if (!cur.empty()) {
        words.push_back(cur);
    }
    std::vector<const char *> argv;
    for (const std::string &w : words) {
        argv.push_back(w.c_str());
    }
    std::string error;
    const auto cmd = slbhelper::parseCommandLine(static_cast<int>(argv.size()), argv.data(), &error);
    if (!cmd) {
        if (error.empty()) {
            std::abort();
        }
        return 0;
    }
    if (cmd->mode == slbhelper::CommandLine::Mode::Run) {
        if (cmd->items.empty() || cmd->items.size() > 32 || (cmd->tty && cmd->items.size() != 1)) {
            std::abort();
        }
        for (std::size_t i = 0; i < cmd->items.size(); ++i) {
            const auto &it = cmd->items[i];
            if (it.index != static_cast<int>(i) || it.argv.empty() || it.argv.size() > 1024 || it.itemArgIndex < 0
                || static_cast<std::size_t>(it.itemArgIndex) >= it.argv.size() || it.argv[0].empty() || it.argv[0][0] != '/') {
                std::abort();
            }
        }
    }
    return 0;
}
