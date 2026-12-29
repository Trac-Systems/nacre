// Link only against a scratch upstream CMake build of the tagged source.
#include "randomx.h"

#include <array>
#include <cstdio>
#include <cstring>

namespace {
using Key = std::array<uint8_t, 32>;

void hex(const uint8_t* bytes, size_t count) {
    for (size_t i = 0; i < count; ++i)
        std::printf("%02x", static_cast<unsigned>(bytes[i]));
}

void row(randomx_vm* vm, const Key& key, const uint8_t* input, size_t length) {
    uint8_t output[RANDOMX_HASH_SIZE];
    randomx_calculate_hash(vm, input, length, output);
    hex(key.data(), key.size());
    std::putchar('\t');
    hex(input, length);
    std::putchar('\t');
    hex(output, sizeof(output));
    std::putchar('\n');
}
}

int main(int argc, char** argv) {
    const bool stock = argc == 2 && std::strcmp(argv[1], "--stock") == 0;
    if (argc != 1 && !stock)
        return 2;

    Key zero{};
    Key counting{};
    for (size_t i = 0; i < counting.size(); ++i)
        counting[i] = static_cast<uint8_t>(i);
    std::array<uint8_t, 530> input{};
    for (size_t i = 0; i < input.size(); ++i)
        input[i] = static_cast<uint8_t>(i);
    const uint8_t one = 0x5a;

    auto* cache = randomx_alloc_cache(RANDOMX_FLAG_DEFAULT);
    if (!cache)
        return 1;
    randomx_init_cache(cache, zero.data(), zero.size());
    auto* vm = randomx_create_vm(RANDOMX_FLAG_V2, cache, nullptr);
    if (!vm) {
        randomx_release_cache(cache);
        return 1;
    }

    row(vm, zero, input.data(), 0);
    if (!stock) {
        row(vm, zero, &one, 1);
        row(vm, zero, input.data(), 76);
    }
    randomx_destroy_vm(vm);

    if (!stock) {
        randomx_init_cache(cache, counting.data(), counting.size());
        vm = randomx_create_vm(RANDOMX_FLAG_V2, cache, nullptr);
        if (!vm) {
            randomx_release_cache(cache);
            return 1;
        }
        row(vm, counting, input.data(), 76);
        input[75] ^= 1;
        row(vm, counting, input.data(), 76);
        input[75] ^= 1;
        row(vm, counting, input.data(), input.size());
        randomx_destroy_vm(vm);
    }
    randomx_release_cache(cache);
}
