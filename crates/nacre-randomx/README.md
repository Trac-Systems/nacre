# Nacre RandomX v2

This crate implements the Spec 06 work engine using tevador/RandomX v2.0.1
(`aaafe71322df6602c21a5c72937ac284724ae561`). The build copies the pinned
sources and changes the Argon2d salt to the eight bytes `NacreRX1` and the
program iteration count to 2304. See `third_party/randomx/NACRE.md` for the
pin, license and verification commands.

`Cache::new` takes the raw 32-byte key. Use `Vm::light` with that cache, or
initialize a `Dataset` from the cache and use `Vm::full`. A full dataset takes
2,181,038,016 bytes and can be shared by multiple VMs. The cache and completed
dataset can be moved or shared across threads. Construct each VM on its own
thread and call `hash` with exclusive access. Rust VMs are neither `Send` nor
`Sync`. A completed dataset owns its memory independently of the cache.

`Vm::hash` takes the exact input bytes, including an empty slice, and returns
a 32-byte digest or a local error. The caller handles canonical encoding,
epoch keys and threshold comparison. The native shim installs the default
host floating-point environment, calls the pinned single-input function
with its VM rounding reset, and restores the caller's environment. Builds
disable fast math and floating-point contraction.

The adapters avoid the affected paths of four fixes after the tag.

- They never enable the JIT. The upstream JIT objects satisfy references in
  the stock C API.
- They construct a new VM for each cache and never call
  `randomx_vm_set_cache`, the affected cache reassignment function.
- The build requires `__SIZEOF_INT128__ == 16`, selecting `HAVE_SMULH` in
  `instructions_portable.cpp` and excluding the signed multiply-high fallback.
- All adapter VMs use software AES. Any future hardware-AES adapter must
  confirm CPU support itself before enabling `RANDOMX_FLAG_HARD_AES`.

The light VM flags are `RANDOMX_FLAG_V2` and the full VM flags are
`RANDOMX_FLAG_V2 | RANDOMX_FLAG_FULL_MEM`. The cache uses
`RANDOMX_FLAG_DEFAULT`, which selects reference Argon2d.

## C ABI and Python

This crate is an `rlib` only. `cargo build --locked --offline -p
nacre-randomx-cdylib` builds the light C ABI below as a `cdylib` (the
`nacre-order` tests build it too). The library is named `nacre_randomx.dll` on
Windows, `libnacre_randomx.dylib` on macOS, and `libnacre_randomx.so` on Linux.
Cargo gives a `cdylib` no hash in its file name, so a crate that is both would
be rebuilt, with everything above it, whenever another package selection
changes its dependencies' features.

For `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, use the matching
MSVC tools and Windows SDK with LLVM `clang-cl` (C and C++) and `clang`
(COFF assembly) on PATH. The build uses the dynamic CRT. It copies the
vendor sources into Cargo's output directory, applies exact-context
Windows compatibility edits and selects the pinned interpreter and
reference cache. On Windows the shim also saves and restores MXCSR (x64)
or FPCR and FPSR (ARM64).

The Python reference uses the light ABI below. Set `NACRE_RANDOMX_LIB` to
the absolute path to the built library if using a custom target directory,
target triple, or release profile. The Python process and DLL must have
the same machine type. When building with `--target $T` in PowerShell, use
`$env:NACRE_RANDOMX_LIB = (Resolve-Path "target/$T/debug/nacre_randomx.dll").Path`.

```c
void *nacre_randomx_light_create(const uint8_t *key);
int nacre_randomx_light_hash(void *handle, const uint8_t *input,
                             size_t length, uint8_t *output);
void nacre_randomx_light_destroy(void *handle);
```

Create takes 32 readable key bytes and returns a handle or null on failure.
Hash takes a live handle on its creating thread and writes exactly 32
output bytes on success (status 0). Status 1 leaves the
output untouched. Input may be null when its length is zero. Keep the 32-byte
output buffer and input disjoint. Destroy a live handle once, after its last
use. Destroy accepts null.
