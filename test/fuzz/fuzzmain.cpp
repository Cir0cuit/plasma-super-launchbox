// SPDX-License-Identifier: GPL-2.0-or-later
//
// Corpus runner for the fuzz targets. Without SLB_FUZZ every target in test/fuzz/ is linked with
// this main() and registered in ctest (label fuzz-corpus): it feeds every regular file of the given
// directories (and the given files) to LLVMFuzzerTestOneInput once, plus one empty input, so inputs
// that crashed once stay regression tests. A missing corpus directory means no stored inputs yet.
// Plain C++ (no Qt), so it also links with the helper and slb_safety targets.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern "C" __attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv);

namespace
{
int runOne(const std::filesystem::path &path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::fprintf(stderr, "cannot read %s\n", path.c_str());
        return 1;
    }
    const std::vector<char> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
    return 0;
}
}

int main(int argc, char **argv)
{
    if (LLVMFuzzerInitialize) {
        LLVMFuzzerInitialize(&argc, &argv);
    }
    LLVMFuzzerTestOneInput(nullptr, 0);
    int inputs = 1;
    int failures = 0;
    for (int i = 1; i < argc; ++i) {
        const std::filesystem::path arg(argv[i]);
        std::error_code ec;
        if (std::filesystem::is_directory(arg, ec)) {
            std::vector<std::filesystem::path> files;
            for (const auto &entry : std::filesystem::directory_iterator(arg, ec)) {
                if (entry.is_regular_file(ec)) {
                    files.push_back(entry.path());
                }
            }
            std::sort(files.begin(), files.end());
            for (const auto &file : files) {
                failures += runOne(file);
                ++inputs;
            }
        } else if (std::filesystem::is_regular_file(arg, ec)) {
            failures += runOne(arg);
            ++inputs;
        } else {
            std::printf("no corpus at %s yet\n", argv[i]);
        }
    }
    std::printf("%d input(s) run\n", inputs);
    return failures == 0 ? 0 : 1;
}
