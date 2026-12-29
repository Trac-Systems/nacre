use std::cell::RefCell;

use super::*;

#[derive(Debug, Eq, PartialEq)]
enum Event {
    Open(Library),
    Lookup(Library, &'static str),
    Close(Library),
    Initialize,
}

// Model a temporary lookup handle. Dropping it must be safe even when its
// last symbol is unavailable. The device initialization callback represents
// the earliest point at which a context and submissions could be created.
struct Probe<'a> {
    library: Library,
    missing: Option<(Library, &'static str)>,
    events: &'a RefCell<Vec<Event>>,
}

impl Probe<'_> {
    fn contains(&self, symbol: &'static str) -> bool {
        self.events
            .borrow_mut()
            .push(Event::Lookup(self.library, symbol));
        self.missing != Some((self.library, symbol))
    }
}

impl Drop for Probe<'_> {
    fn drop(&mut self) {
        self.events.borrow_mut().push(Event::Close(self.library));
    }
}

fn simulate(
    missing_library: Option<Library>,
    missing_symbol: Option<(Library, &'static str)>,
) -> (Result<()>, Vec<Event>) {
    let events = RefCell::new(Vec::new());
    let result = initialize_with(
        |library| {
            events.borrow_mut().push(Event::Open(library));
            if missing_library == Some(library) {
                return Err(library.unavailable());
            }
            let probe = Probe {
                library,
                missing: missing_symbol,
                events: &events,
            };
            Ok(move |symbol| probe.contains(symbol))
        },
        || {
            events.borrow_mut().push(Event::Initialize);
            Ok(())
        },
    );
    (result, events.into_inner())
}

fn complete_checks(library: Library) -> Vec<Event> {
    let mut events = vec![Event::Open(library)];
    events.extend(
        library
            .symbols()
            .iter()
            .map(|symbol| Event::Lookup(library, symbol)),
    );
    events.push(Event::Close(library));
    events
}

#[test]
fn both_libraries_are_preflighted_before_initialization() {
    let (result, events) = simulate(None, None);
    result.unwrap();
    let mut expected = complete_checks(Library::Driver);
    expected.extend(complete_checks(Library::Nvrtc));
    expected.push(Event::Initialize);
    assert_eq!(events, expected);
}

#[test]
fn missing_libraries_fail_before_initialization() {
    #[cfg(windows)]
    if native::rerun_fresh("missing_libraries_fail_before_initialization") {
        return;
    }
    let (result, events) = simulate(Some(Library::Driver), None);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("CUDA driver library unavailable")
    );
    assert_eq!(events, [Event::Open(Library::Driver)]);

    let (result, events) = simulate(Some(Library::Nvrtc), None);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("CUDA NVRTC library unavailable")
    );
    let mut expected = complete_checks(Library::Driver);
    expected.push(Event::Open(Library::Nvrtc));
    assert_eq!(events, expected);
}

#[test]
fn finish_exports_are_required_before_initialization() {
    for symbol in ["cuDeviceGetUuid_v2", "cuModuleGetGlobal_v2"] {
        let (result, events) = simulate(None, Some((Library::Driver, symbol)));
        let error = result.unwrap_err();
        assert_eq!(
            error.error,
            nacre_scorer::Error::Projection("CUDA loader preflight")
        );
        assert!(error.to_string().contains(symbol));
        assert!(!events.contains(&Event::Initialize));
        assert_eq!(events.last(), Some(&Event::Close(Library::Driver)));
    }
}

#[test]
fn every_missing_export_including_teardown_fails_before_initialization() {
    #[cfg(windows)]
    if native::rerun_fresh("every_missing_export_including_teardown_fails_before_initialization") {
        return;
    }
    for library in [Library::Driver, Library::Nvrtc] {
        for &symbol in library.symbols() {
            let (result, events) = simulate(None, Some((library, symbol)));
            let message = result.unwrap_err().to_string();
            println!(
                "{} export {symbol}: expected refusal before initialization, observed {message}",
                library.name()
            );
            assert!(message.contains(library.name()), "{message}");
            assert!(message.contains(symbol), "{message}");
            let mut expected = Vec::new();
            if library == Library::Nvrtc {
                expected.extend(complete_checks(Library::Driver));
            }
            expected.push(Event::Open(library));
            for &checked in library.symbols() {
                expected.push(Event::Lookup(library, checked));
                if checked == symbol {
                    break;
                }
            }
            expected.push(Event::Close(library));
            // No CUDA initialization or submission, and the temporary
            // probe is released even when a late destructor export is absent.
            assert_eq!(events, expected, "{message}");
        }
    }
}

#[cfg(windows)]
mod native {
    use std::fs;
    use std::io::{Cursor, ErrorKind};
    use std::path::PathBuf;
    use std::process::Command;

    use super::windows;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(case: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("nacre-cuda-{case}-{}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    pub(super) fn rerun_fresh(test: &str) -> bool {
        const CHILD: &str = "NACRE_TEST_WIN_CUDA_PREFLIGHT_CHILD";
        if std::env::var(CHILD).as_deref() == Ok(test) {
            return false;
        }
        let name = format!("ffi::loader::tests::{test}");
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, test)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("1 passed; 0 failed; 0 ignored"), "{stdout}");
        print!("{stdout}");
        true
    }

    #[test]
    fn win_cuda_machine_and_pe_header_boundaries() {
        let mut pe = vec![0_u8; 64 + 24];
        pe[..2].copy_from_slice(b"MZ");
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[86..88].copy_from_slice(&0x2000_u16.to_le_bytes());
        for (offset, accepted) in [(63_u32, false), (64, true), (65, true)] {
            let mut image = pe.clone();
            image.resize(89, 0);
            image[64..].fill(0);
            image[60..64].copy_from_slice(&offset.to_le_bytes());
            let start = offset as usize;
            image[start..start + 4].copy_from_slice(b"PE\0\0");
            image[start + 22..start + 24].copy_from_slice(&0x2000_u16.to_le_bytes());
            // The offset at 63 overlaps the DOS header's own offset field.
            if offset < 64 {
                image[60..64].copy_from_slice(&offset.to_le_bytes());
            }
            let observed = windows::pe_machine(Cursor::new(image)).is_ok();
            println!(
                "PE header offset {offset} bytes: accept expected={accepted} observed={observed}"
            );
            assert_eq!(observed, accepted);
        }
        pe[60..64].copy_from_slice(&64_u32.to_le_bytes());
        pe.push(0);
        for (len, accepted) in [(87, false), (88, true), (89, true)] {
            let result = windows::pe_machine(Cursor::new(&pe[..len]));
            println!(
                "PE file length {len} bytes: accept expected={accepted} observed={}",
                result.is_ok()
            );
            if !accepted {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
            } else {
                result.unwrap();
            }
        }
        for exact in [0x8664_u16, 0xaa64] {
            for observed in [exact - 1, exact, exact + 1, 0xa641] {
                pe[68..70].copy_from_slice(&observed.to_le_bytes());
                let machine = windows::pe_machine(Cursor::new(&pe)).unwrap();
                let accepted = windows::check_machine(machine, exact).is_ok();
                println!(
                    "COFF machine {machine:#06x} expected {exact:#06x}: accept expected={} observed={accepted}",
                    observed == exact
                );
                assert_eq!(accepted, observed == exact);
            }
        }
        assert!(windows::check_machine(0x8664, 0xaa64).is_err());
        assert!(windows::check_machine(0xaa64, 0x8664).is_err());
    }

    #[test]
    fn win_cuda_utf16_module_path_buffer_neighbors() {
        use std::os::windows::ffi::OsStrExt;

        for units in [259, 260, 261] {
            let path: Vec<u16> = "é".encode_utf16().cycle().take(units).collect();
            for returns_required_length in [false, true] {
                let mut capacities = Vec::new();
                let observed = windows::read_path(|out, capacity| {
                    let capacity = capacity as usize;
                    capacities.push(capacity);
                    if path.len() >= capacity {
                        return if returns_required_length {
                            path.len() as u32 + 1
                        } else {
                            capacity as u32
                        };
                    }
                    // SAFETY: the callback receives capacity writable UTF-16
                    // units and the source plus NUL fits that buffer.
                    unsafe {
                        std::ptr::copy_nonoverlapping(path.as_ptr(), out, path.len());
                        out.add(path.len()).write(0);
                    }
                    path.len() as u32
                })
                .unwrap();
                let expected_capacities: &[_] = if units < 260 { &[260] } else { &[260, 520] };
                let actual = observed.as_os_str().encode_wide().collect::<Vec<_>>();
                println!(
                    "DLL path {units} UTF-16 units: capacities expected={expected_capacities:?} observed={capacities:?}; returned {} units",
                    actual.len()
                );
                assert_eq!(capacities, expected_capacities);
                assert_eq!(actual, path);
            }
        }
    }

    #[test]
    fn win_cuda_toolkit_layout_missing_builtins_and_version() {
        let scratch = Scratch::new("toolkit");
        let official = scratch.0.canonicalize().unwrap().join("official");
        let toolkit = official.join("v13.0");
        let bin = toolkit.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let other = scratch.0.join("decoy").join("v13.0");
        fs::create_dir_all(&other).unwrap();
        assert!(
            windows::toolkit_at(&official, Some(&other))
                .unwrap_err()
                .to_string()
                .contains("expected toolkit")
        );
        assert!(
            windows::toolkit_at(&official, None)
                .unwrap_err()
                .to_string()
                .contains("NVRTC library unavailable")
        );
        fs::write(bin.join("nvrtc64_130_0.dll"), []).unwrap();
        assert!(
            windows::toolkit_at(&official, None)
                .unwrap_err()
                .to_string()
                .contains("builtins library unavailable")
        );
        fs::write(bin.join("nvrtc-builtins64_130.dll"), []).unwrap();
        let selected = windows::toolkit_at(&official, None).unwrap();
        assert_eq!(selected.minor, 0);
        assert_eq!(selected.nvrtc, bin.join("nvrtc64_130_0.dll"));
        assert_eq!(selected.builtins, bin.join("nvrtc-builtins64_130.dll"));
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x64"
        };
        let bin = bin.join(arch);
        fs::create_dir(&bin).unwrap();
        fs::write(bin.join("nvrtc64_130_0.dll"), []).unwrap();
        assert!(
            windows::toolkit_at(&official, None)
                .unwrap_err()
                .to_string()
                .contains("builtins library unavailable")
        );
        fs::write(bin.join("nvrtc-builtins64_130.dll"), []).unwrap();
        assert_eq!(
            windows::toolkit_at(&official, None).unwrap().nvrtc,
            bin.join("nvrtc64_130_0.dll")
        );

        for ((major, minor), accepted) in [
            ((12, 0), false),
            ((13, 0), true),
            ((14, 0), false),
            ((13, -1), false),
            ((13, 1), false),
        ] {
            let observed = windows::check_version((major, minor), 0).is_ok();
            println!(
                "NVRTC version {major}.{minor} for 13.0 builtins: accept expected={accepted} observed={observed}"
            );
            assert_eq!(observed, accepted);
        }
        for (minor, accepted) in [(0, false), (1, true), (2, false)] {
            let observed = windows::check_version((13, minor), 1).is_ok();
            println!(
                "NVRTC version 13.{minor} for 13.1 builtins: accept expected={accepted} observed={observed}"
            );
            assert_eq!(observed, accepted);
        }
    }

    #[test]
    fn win_cuda_native_search_teardown_and_second_open() {
        const CHILD: &str = "NACRE_TEST_WIN_CUDA_LOADER_CHILD";
        if std::env::var_os(CHILD).is_some() {
            windows::probe_system_dll(&std::env::current_dir().unwrap().canonicalize().unwrap())
                .unwrap();
            super::driver_present().unwrap();
            println!("CUDA loader child checked native DLL search and reopen");
            return;
        }
        let scratch = Scratch::new("loader");
        let path_decoys = scratch.0.join("path");
        fs::create_dir(&path_decoys).unwrap();
        for dir in [&scratch.0, &path_decoys] {
            for name in ["version.dll", "cuda.dll", "nvcuda.dll", "nvrtc64_130_0.dll"] {
                fs::write(dir.join(name), b"wrong-directory decoy").unwrap();
            }
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ffi::loader::tests::native::win_cuda_native_search_teardown_and_second_open",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("PATH", &path_decoys)
            .current_dir(&scratch.0)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("CUDA loader child checked native DLL search and reopen"),
            "{stdout}"
        );
    }
}
