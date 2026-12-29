use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

const C_SOURCES: &[&str] = &[
    "argon2_ref.c",
    "argon2_ssse3.c",
    "argon2_avx2.c",
    "argon2_core.c",
    "virtual_memory.c",
    "reciprocal.c",
    "blake2/blake2b.c",
];
const CPP_SOURCES: &[&str] = &[
    "aes_hash.cpp",
    "allocator.cpp",
    "blake2_generator.cpp",
    "bytecode_machine.cpp",
    "cpu.cpp",
    "dataset.cpp",
    "instruction.cpp",
    "instructions_portable.cpp",
    "randomx.cpp",
    "soft_aes.cpp",
    "superscalar.cpp",
    "virtual_machine.cpp",
    "vm_compiled.cpp",
    "vm_compiled_light.cpp",
    "vm_interpreted.cpp",
    "vm_interpreted_light.cpp",
];

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &dest)?;
        } else {
            fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

fn replace_define(source: &mut String, name: &str, old: &str, new: &str) {
    assert!(
        source.split('\n').any(|line| line == old),
        "unexpected definition of {name}"
    );
    // Both names occur only on their definition lines in the pin. Count
    // identifier tokens to also reject repeats with different whitespace.
    let occurrences = source
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|token| *token == name)
        .count();
    assert_eq!(occurrences, 1, "multiple occurrences of {name}");
    *source = source.replacen(old, new, 1);
}

// Each edit replaces an exact block from the pin. The listed blocks are the
// complete allow-list for Windows changes to the generated source tree.
fn patch(src: &Path, file: &str, edits: &[(&str, &str, usize)]) {
    let path = src.join(file);
    let mut source = fs::read_to_string(&path).expect("read pinned source");
    for &(old, new, occurrences) in edits {
        assert_eq!(
            source.matches(old).count(),
            occurrences,
            "unexpected patch context in {file}: {old}"
        );
        source = source.replace(old, new);
    }
    fs::write(path, source).expect("write generated source");
}

fn windows_sources(src: &Path, jit: &str) {
    patch(
        src,
        "instructions_portable.cpp",
        &[
            (
                "\t#if EVAL_DEFINE(__MACHINEARM64_X64(1))",
                "\t#if !defined(HAVE_MULH)\n\t#if EVAL_DEFINE(__MACHINEARM64_X64(1))",
                1,
            ),
            (
                "\t#if EVAL_DEFINE(__MACHINEX64(1))",
                "\t#endif\n\n\t#if !defined(HAVE_SMULH)\n\t#if EVAL_DEFINE(__MACHINEX64(1))",
                1,
            ),
            (
                "\tstatic void setRoundMode_(uint32_t mode) {\n\t\t_controlfp(mode, _MCW_RC);",
                "\t#endif\n\n\tstatic void setRoundMode_(uint32_t mode) {\n\t\tfesetround(mode);",
                1,
            ),
        ],
    );
    patch(
        src,
        "argon2_ssse3.c",
        &[(
            "#if defined(_MSC_VER) //MSVC doesn't define SSSE3",
            "#if defined(_MSC_VER) && !defined(__clang__) //MSVC doesn't define SSSE3",
            1,
        )],
    );

    if jit == "x86" {
        patch(
            src,
            "jit_compiler_x86_static.S",
            &[(
                "#if defined(__WIN32__) || defined(__CYGWIN__)\n#define WINABI\n#endif",
                "#if defined(_WIN32) || defined(__WIN32__) || defined(__CYGWIN__)\n#define WINABI\n#endif\n#ifndef WINABI\n#error Expected the Windows assembly ABI\n#endif",
                1,
            )],
        );
    } else {
        patch(
            src,
            "intrin_portable.h",
            &[
                (
                    "#elif defined(__aarch64__)\n\n#include <stdlib.h>",
                    "#elif defined(__aarch64__)\n\n#include <malloc.h>",
                    1,
                ),
                (
                    "inline void* rx_aligned_alloc(size_t size, size_t align) {\n\tvoid* p;\n\tif (posix_memalign(&p, align, size) == 0)\n\t\treturn p;\n\n\treturn 0;\n};\n\n#define rx_aligned_free(a) free(a)",
                    "inline void* rx_aligned_alloc(size_t size, size_t align) {\n\treturn _aligned_malloc(size, align);\n}\n\n#define rx_aligned_free(a) _aligned_free(a)",
                    1,
                ),
                (
                    "asm volatile (\"prfm pldl1strm, [%0]\\n\" : : \"r\" (ptr));",
                    "__asm__ __volatile__ (\"prfm pldl1strm, [%0]\\n\" : : \"r\" (ptr));",
                    2,
                ),
            ],
        );
        patch(
            src,
            "jit_compiler_a64_static.S",
            &[(
                "\t#ifndef __APPLE__\n\t.hidden DECL(randomx_program_aarch64_aes_lut_pointers)\n\t#endif\n",
                "",
                1,
            )],
        );
        patch(
            src,
            "jit_compiler_a64.cpp",
            &[
                (
                    "#include \"soft_aes.h\"",
                    "#include \"soft_aes.h\"\n#include <windows.h>",
                    1,
                ),
                (
                    "#ifdef __GNUC__\n\t__builtin___clear_cache(reinterpret_cast<char*>(code), reinterpret_cast<char*>(code + CodeSize));\n#endif",
                    "\tFlushInstructionCache(GetCurrentProcess(), code, CodeSize);",
                    1,
                ),
                (
                    "#ifdef __GNUC__\n\t__builtin___clear_cache(reinterpret_cast<char*>(code + MainLoopBegin), reinterpret_cast<char*>(code + codePos));\n#endif",
                    "\tFlushInstructionCache(GetCurrentProcess(), code + MainLoopBegin, codePos - MainLoopBegin);",
                    2,
                ),
                (
                    "#ifdef __GNUC__\n\t__builtin___clear_cache(reinterpret_cast<char*>(code + CodeSize), reinterpret_cast<char*>(code + codePos));\n#endif",
                    "\tFlushInstructionCache(GetCurrentProcess(), code + CodeSize, codePos - CodeSize);",
                    1,
                ),
            ],
        );
    }
}

fn ambient_flags(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    let scoped = key
        .strip_prefix("HOST_")
        .or_else(|| key.strip_prefix("TARGET_"))
        .unwrap_or(&key);
    ["CPPFLAGS", "CFLAGS", "CXXFLAGS", "ASFLAGS", "CL", "_CL_"]
        .iter()
        .any(|flag| {
            scoped == *flag
                || scoped
                    .strip_prefix(flag)
                    .is_some_and(|suffix| suffix.starts_with('_'))
        })
        || matches!(
            scoped,
            "CRATE_CC_NO_DEFAULTS" | "CCC_OVERRIDE_OPTIONS" | "CC_SHELL_ESCAPED_FLAGS"
        )
}

fn clean_env() -> impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)> {
    env::vars_os().filter(|(key, _)| !ambient_flags(&key.to_string_lossy()))
}

/// Map the crate and build directories to stable relative names in
/// `__FILE__`, assertion messages and debug information, so the objects carry
/// no build-host path. The output directory comes last so the more specific
/// mapping wins under both GCC and Clang.
fn prefix_maps() -> [String; 2] {
    let root = env::var("CARGO_MANIFEST_DIR").expect("UTF-8 crate directory");
    let out = env::var("OUT_DIR").expect("UTF-8 build directory");
    [
        format!("-ffile-prefix-map={root}=nacre-randomx"),
        format!("-ffile-prefix-map={out}=nacre-randomx/out"),
    ]
}

fn build(src: &Path, target_flag: &str, windows: bool) -> cc::Build {
    let mut build = cc::Build::new();
    build
        .set_envs_snapshot(clean_env())
        .inherit_rustflags(false)
        .include(src)
        .opt_level(2)
        .warnings(false);
    for map in prefix_maps() {
        if windows {
            build.flag(format!("/clang:{map}"));
        } else {
            build.flag(map);
        }
    }
    if windows {
        build
            .prefer_clang_cl_over_msvc(true)
            .static_crt(false)
            .flag("--no-default-config")
            .flag("/fp:strict")
            .flag("/clang:-ffp-contract=off")
            .flag(format!("/clang:{target_flag}"))
            .define("NOMINMAX", None)
            .flag("/FI")
            .flag(src.join("nacre_msvc.h").into_os_string());
    } else {
        build
            .pic(true)
            .define("HAVE_POSIX_MEMALIGN", None)
            .flag(target_flag)
            .flag("-fvisibility=hidden")
            .flag("-fno-fast-math")
            .flag("-ffp-contract=off");
    }
    build
}

fn coff_assembly(src: &Path, jit: &str, target: &str, machine: u16) -> PathBuf {
    let input = src.join(format!("jit_compiler_{jit}_static.S"));
    let object = input.with_extension("obj");
    // Use LLVM's integrated assembler for the upstream GNU-syntax source.
    let status = Command::new("clang")
        .env_clear()
        .envs(clean_env())
        .args([
            &format!("--target={target}"),
            "--no-default-config",
            "-fno-lto",
            "-fintegrated-as",
            "-c",
        ])
        .args(prefix_maps())
        .arg(&input)
        .arg("-o")
        .arg(&object)
        .status()
        .expect("run LLVM clang for RandomX COFF assembly");
    assert!(status.success(), "RandomX COFF assembly failed: {status}");
    let header = fs::read(&object).expect("read RandomX COFF object");
    assert_eq!(
        header.get(..2),
        Some(machine.to_le_bytes().as_slice()),
        "RandomX assembler produced the wrong COFF machine"
    );
    object
}

fn main() {
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let endian = env::var("CARGO_CFG_TARGET_ENDIAN").unwrap();
    let target = env::var("TARGET").unwrap();
    let windows = matches!(
        target.as_str(),
        "x86_64-pc-windows-msvc" | "aarch64-pc-windows-msvc"
    );
    let (jit, target_flag) = match (os.as_str(), arch.as_str(), endian.as_str()) {
        ("linux" | "macos", "aarch64", "little") => ("a64", "-march=armv8-a+crypto"),
        ("windows", "aarch64", "little") if windows => ("a64", "-march=armv8-a+crypto"),
        ("linux", "x86_64", "little") => ("x86", "-maes"),
        ("windows", "x86_64", "little") if windows => ("x86", "-maes"),
        _ => panic!("unsupported RandomX target: {os}/{arch}/{endian}"),
    };

    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let vendor = root.join("../../third_party/randomx/src");
    let src = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("src");
    let shim = root.join("src/shim.cpp");
    println!("cargo:rerun-if-changed={}", vendor.display());
    println!("cargo:rerun-if-changed={}", shim.display());
    copy_tree(&vendor, &src).expect("copy pinned RandomX sources");
    let config = src.join("configuration.h");
    let mut source = fs::read_to_string(&config).expect("read pinned RandomX configuration");
    replace_define(
        &mut source,
        "RANDOMX_ARGON_SALT",
        r#"#define RANDOMX_ARGON_SALT         "RandomX\x03""#,
        r#"#define RANDOMX_ARGON_SALT         "NacreRX1""#,
    );
    replace_define(
        &mut source,
        "RANDOMX_PROGRAM_ITERATIONS",
        "#define RANDOMX_PROGRAM_ITERATIONS 2048",
        "#define RANDOMX_PROGRAM_ITERATIONS 2304",
    );
    fs::write(config, source).expect("write Nacre RandomX configuration");

    let mut assembly = src.join(format!("jit_compiler_{jit}_static.S"));
    if windows {
        assert!(
            !env::var("CARGO_CFG_TARGET_FEATURE")
                .unwrap_or_default()
                .split(',')
                .any(|feature| feature == "crt-static"),
            "Nacre RandomX requires the Windows dynamic CRT"
        );
        windows_sources(&src, jit);
        let (macro_name, machine) = if jit == "x86" {
            ("_M_X64", 0x8664)
        } else {
            ("_M_ARM64", 0xaa64)
        };
        fs::write(
            src.join("nacre_msvc.h"),
            format!(
                "#if !defined(__clang__) || !defined(_MSC_VER) || !defined(_WIN32) || !defined({macro_name}) || defined(_M_ARM64EC) || !defined(_DLL) || __SIZEOF_INT128__ != 16 || defined(__FAST_MATH__)\n#error Expected target clang-cl, the dynamic CRT, int128 and strict FP\n#endif\n"
            ),
        )
        .expect("write RandomX compiler checks");
        assembly = coff_assembly(&src, jit, &target, machine);
    }

    // The pinned C entry points reference compiled VM and cache variants even
    // when the adapter only creates interpreters.
    let mut cpp = build(&src, target_flag, windows);
    cpp.cpp(true)
        .files(CPP_SOURCES.iter().map(|name| src.join(name)))
        .file(src.join(format!("jit_compiler_{jit}.cpp")))
        .file(shim);
    if windows {
        cpp.std("c++14").flag("/EHsc");
        assert!(
            cpp.get_compiler().is_like_clang_cl(),
            "Nacre RandomX requires clang-cl"
        );
    } else {
        cpp.std("c++11").flag("-frounding-math");
    }
    if os == "linux" && arch == "aarch64" {
        cpp.define("HAVE_HWCAP", None);
    }
    cpp.compile("nacre_randomx_cpp");

    // Compile the Argon2 SIMD entry points as their upstream stubs. The
    // default cache always selects Argon2's reference implementation.
    let mut c = build(&src, target_flag, windows);
    if windows {
        assert!(
            c.get_compiler().is_like_clang_cl(),
            "Nacre RandomX requires clang-cl"
        );
        c.object(assembly);
    } else {
        if os == "linux" {
            // The upstream ELF assembly omits .note.GNU-stack.
            c.asm_flag("-Wa,--noexecstack");
        }
        c.file(assembly);
    }
    c.files(C_SOURCES.iter().map(|name| src.join(name)))
        .compile("nacre_randomx_c");
}
