#include "randomx.h"

#include <cfenv>
#include <cstring>
#include <new>

#if defined(_WIN32)
#include "dataset.hpp"
#include "vm_interpreted_light.hpp"

#include <memory>
#include <windows.h>
#endif

#if defined(_WIN32) && defined(_M_X64)
#include <xmmintrin.h>
#endif

#if !defined(__SIZEOF_INT128__) || __SIZEOF_INT128__ != 16
#error "Nacre RandomX requires the pinned 128-bit smulh implementation"
#endif

#ifdef __FAST_MATH__
#error "Nacre RandomX requires strict floating-point semantics"
#endif

namespace {

enum class AllocationStatus : uint32_t {
    success,
    refused,
    failed,
};

struct Allocation {
    void* pointer;
    uint64_t bytes;
    AllocationStatus status;
    uint32_t native_error;
};

Allocation allocated(void* pointer) noexcept {
    return {pointer, 0, pointer ? AllocationStatus::success : AllocationStatus::failed, 0};
}

#if defined(_WIN32)
template<class Result = void, class Object>
Allocation commit_payload(
    std::unique_ptr<Object>& object, uint8_t*& payload, size_t bytes) noexcept {
    auto* memory = VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (memory) {
        payload = static_cast<uint8_t*>(memory);
        return allocated(static_cast<Result*>(object.release()));
    }

    const DWORD code = GetLastError();
    switch (code) {
    case ERROR_COMMITMENT_LIMIT:
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
    case ERROR_PAGEFILE_QUOTA:
    case ERROR_PAGEFILE_QUOTA_EXCEEDED:
        return {nullptr, bytes, AllocationStatus::refused, code};
    default:
        return {nullptr, bytes, AllocationStatus::failed, code};
    }
}

void release_pages(void* memory) noexcept {
    if (memory)
        VirtualFree(memory, 0, MEM_RELEASE);
}

struct PageAllocator {
    static void freeMemory(void* memory, size_t) noexcept { release_pages(memory); }
};

// Keep the pinned soft-AES interpreter and use page-backed scratch storage.
template<class Base>
class WindowsVm final : public Base {
public:
    using Base::Base;

    ~WindowsVm() override {
        release_pages(this->scratchpad);
        this->scratchpad = nullptr; // The base destructor uses the CRT allocator.
    }
};

template<class Object, class Create>
Allocation try_allocate(Create create) noexcept {
    size_t request = sizeof(Object);
    try {
        return create(request);
    } catch (const std::bad_alloc&) {
        // CRT object and string allocations only expose the requested size.
        return {nullptr, request, AllocationStatus::refused, 0};
    } catch (...) {
        return allocated(nullptr);
    }
}

template<class Base>
Allocation create_vm(randomx_flags flags, randomx_cache* cache, randomx_dataset* dataset) noexcept {
    using Vm = WindowsVm<Base>;
    return try_allocate<Vm>([&](size_t& request) {
        std::unique_ptr<Vm> vm(new Vm(flags));
        if (cache) {
            vm->setCache(cache);
            request = cache->cacheKey.size() + 1;
            vm->cacheKey = cache->cacheKey;
        } else {
            vm->setDataset(dataset);
        }
        return commit_payload<randomx_vm>(vm, vm->scratchpad, randomx::ScratchpadSize);
    });
}
#endif

} // namespace

extern "C" Allocation nacre_rx_cache_allocate() noexcept {
#if defined(_WIN32)
    return try_allocate<randomx_cache>([](size_t&) {
        std::unique_ptr<randomx_cache> cache(new randomx_cache());
        cache->argonImpl = randomx::selectArgonImpl(RANDOMX_FLAG_DEFAULT);
        cache->jit = nullptr;
        cache->initialize = &randomx::initCache;
        cache->datasetInit = &randomx::initDataset;
        cache->dealloc = [](randomx_cache* owner) { release_pages(owner->memory); };
        return commit_payload(cache, cache->memory, randomx::CacheSize);
    });
#else
    try {
        return allocated(randomx_alloc_cache(RANDOMX_FLAG_DEFAULT));
    } catch (...) {
        return allocated(nullptr);
    }
#endif
}

extern "C" bool nacre_rx_cache_initialize(randomx_cache* cache, const uint8_t* key) noexcept {
    try {
        randomx_init_cache(cache, key, 32);
        return true;
    } catch (...) {
        return false;
    }
}

extern "C" Allocation nacre_rx_dataset_allocate() noexcept {
#if defined(_WIN32)
    return try_allocate<randomx_dataset>([](size_t&) {
        std::unique_ptr<randomx_dataset> dataset(new randomx_dataset());
        dataset->dealloc = &randomx::deallocDataset<PageAllocator>;
        return commit_payload(dataset, dataset->memory, randomx::DatasetSize);
    });
#else
    try {
        return allocated(randomx_alloc_dataset(RANDOMX_FLAG_DEFAULT));
    } catch (...) {
        return allocated(nullptr);
    }
#endif
}

extern "C" bool nacre_rx_dataset_initialize(
    randomx_dataset* dataset, randomx_cache* cache, unsigned long start,
    unsigned long count) noexcept {
    try {
        randomx_init_dataset(dataset, cache, start, count);
        return true;
    } catch (...) {
        return false;
    }
}

extern "C" Allocation nacre_rx_vm_create(
    randomx_cache* cache, randomx_dataset* dataset) noexcept {
    const auto flags = dataset ? RANDOMX_FLAG_FULL_MEM | RANDOMX_FLAG_V2 : RANDOMX_FLAG_V2;
#if defined(_WIN32)
    return dataset
        ? create_vm<randomx::InterpretedVmDefault>(flags, nullptr, dataset)
        : create_vm<randomx::InterpretedLightVmDefault>(flags, cache, nullptr);
#else
    try {
        return allocated(randomx_create_vm(flags, cache, dataset));
    } catch (...) {
        return allocated(nullptr);
    }
#endif
}

namespace {

// Windows' C fenv covers the standard flags and modes. Preserve the native
// control and status bits as well, including subnormal and trap settings.
#if defined(_WIN32) && defined(_M_X64)
static unsigned read_control() noexcept { return _mm_getcsr(); }
static void write_control(unsigned value) noexcept { _mm_setcsr(value); }
constexpr unsigned default_control = 0x1f80;
constexpr unsigned flush_to_zero = 1u << 15;
#elif defined(_WIN32) && defined(_M_ARM64)
static uint64_t read_control() noexcept {
    uint64_t value;
    __asm__ __volatile__("mrs %0, fpcr" : "=r"(value));
    return value;
}
static uint64_t read_status() noexcept {
    uint64_t value;
    __asm__ __volatile__("mrs %0, fpsr" : "=r"(value));
    return value;
}
static void write_control(uint64_t value) noexcept {
    __asm__ __volatile__("msr fpcr, %0" : : "r"(value) : "memory");
}
static void write_status(uint64_t value) noexcept {
    __asm__ __volatile__("msr fpsr, %0" : : "r"(value) : "memory");
}
constexpr uint64_t default_control = 0;
constexpr uint64_t flush_to_zero = 1ull << 24;
#endif

template<class Calculate>
bool isolated_hash(uint8_t* output, Calculate calculate) noexcept {
#if defined(_WIN32)
    const auto control = read_control();
#if defined(_M_ARM64)
    const auto status = read_status();
#endif
#endif
    std::fenv_t host;
    if (std::fegetenv(&host) != 0)
        return false;

    bool ok = false;
    uint8_t result[RANDOMX_HASH_SIZE];
    if (std::fesetenv(FE_DFL_ENV) == 0) {
#if defined(_WIN32)
        write_control(default_control);
#if defined(_M_ARM64)
        write_status(0);
#endif
#endif
        try {
            calculate(result);
            ok = true;
        } catch (...) {
            // Restore the environment even if the native engine throws.
        }
    }

    const int restored = std::fesetenv(&host);
#if defined(_WIN32)
    write_control(control);
#if defined(_M_ARM64)
    write_status(status);
#endif
#endif
    if (restored != 0 || !ok)
        return false;
    std::memcpy(output, result, sizeof(result));
    return true;
}

} // namespace

extern "C" bool nacre_rx_hash(
    randomx_vm* vm, const uint8_t* input, size_t length, uint8_t* output) noexcept {
    if (!vm || (!input && length != 0) || !output)
        return false;
    static constexpr uint8_t empty = 0;
    return isolated_hash(output, [&](uint8_t* result) {
        randomx_calculate_hash(vm, input ? input : &empty, length, result);
    });
}

// The Rust integration test calls this through the static library so its
// perturbations use the floating-point constants from the target CRT headers.
extern "C" int nacre_rx_test_fenv(
    bool upward, bool (*hash)(void*), void* context) noexcept {
    const int rounding = upward ? FE_UPWARD : FE_DOWNWARD;
    const int exception = upward ? FE_INVALID : FE_DIVBYZERO;
    if (std::fesetenv(FE_DFL_ENV) || std::fesetround(rounding) ||
        std::feraiseexcept(exception))
        return 1;
#if defined(_WIN32)
    const auto control = read_control() | flush_to_zero;
    write_control(control);
#if defined(_M_ARM64)
    const auto status = read_status();
#endif
#endif
    const auto intact = [&] {
        return std::fegetround() == rounding &&
               std::fetestexcept(FE_ALL_EXCEPT) == exception
#if defined(_WIN32)
               && read_control() == control
#if defined(_M_ARM64)
               && read_status() == status
#endif
#endif
               ;
    };
    if (!intact())
        return 2;
    if (!hash(context))
        return 3;
    if (!intact())
        return 4;

    uint8_t output[RANDOMX_HASH_SIZE];
    std::memset(output, 0xa5, sizeof(output));
    bool ran = false;
    const bool success = isolated_hash(output, [&](uint8_t* result) {
        ran = true;
        std::memset(result, 0x5a, sizeof(output));
        std::fesetround(FE_TOWARDZERO);
        std::feraiseexcept(FE_OVERFLOW);
        throw 1;
    });
    if (!ran || success)
        return 5;
    for (uint8_t byte : output) {
        if (byte != 0xa5)
            return 6;
    }
    return intact() ? 0 : 7;
}

// The cdylib's light handle owns its cache and VM together.
struct Light {
    randomx_cache* cache;
    randomx_vm* vm;
};

extern "C" void* nacre_rx_light_create(const uint8_t* key) noexcept {
    if (!key)
        return nullptr;
    auto* cache = static_cast<randomx_cache*>(nacre_rx_cache_allocate().pointer);
    if (!cache)
        return nullptr;
    if (nacre_rx_cache_initialize(cache, key)) {
        auto* vm = static_cast<randomx_vm*>(nacre_rx_vm_create(cache, nullptr).pointer);
        if (vm) {
            if (auto* light = new (std::nothrow) Light{cache, vm})
                return light;
            randomx_destroy_vm(vm);
        }
    }
    randomx_release_cache(cache);
    return nullptr;
}

extern "C" bool nacre_rx_light_hash(
    void* handle, const uint8_t* input, size_t length, uint8_t* output) noexcept {
    if (!handle)
        return false;
    return nacre_rx_hash(static_cast<Light*>(handle)->vm, input, length, output);
}

extern "C" void nacre_rx_light_destroy(void* handle) noexcept {
    auto* light = static_cast<Light*>(handle);
    if (light) {
        randomx_destroy_vm(light->vm);
        randomx_release_cache(light->cache);
        delete light;
    }
}
