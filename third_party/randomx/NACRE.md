# RandomX source pin

The upstream repository is https://github.com/tevador/RandomX.git. The
lightweight release tag `v2.0.1` (2026-05-10) resolves to
`aaafe71322df6602c21a5c72937ac284724ae561`. The unmodified vendor inputs
are `src/` (including upstream tests), `LICENSE` and `README.md`.

The Nacre build applies two overrides to a copy in Cargo's `OUT_DIR`.

- `RANDOMX_ARGON_SALT = "NacreRX1"` separates Nacre's cache and dataset
  from stock RandomX. The pin uses the eight bytes `4e 61 63 72 65 52 58 31`
  as the salt length excludes the C string terminator.
- `RANDOMX_PROGRAM_ITERATIONS = 2304` selects Nacre's execution schedule
  per Spec 06.

The adapters avoid the affected paths of four fixes after the tag.

- They never enable the JIT. The upstream JIT objects satisfy references
  in the stock C API.
- They construct a fresh VM for its cache and never call
  `randomx_vm_set_cache`, the affected cache reassignment function.
- Compilation requires `__SIZEOF_INT128__ == 16`, selecting `HAVE_SMULH`
  in `instructions_portable.cpp` and excluding the signed multiply-high
  fallback.
- All adapter VMs use software AES. Any future hardware-AES adapter must
  confirm CPU support itself before enabling `RANDOMX_FLAG_HARD_AES`.

From the repository root, verify the bytes listed in `SHA256SUMS` and
optionally compare the complete vendor input set with the local tag.

```sh
python3 third_party/randomx/verify_vendor.py
python3 third_party/randomx/verify_vendor.py /path/to/randomx-src
```
