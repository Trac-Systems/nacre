//! Preflight for cudarc 0.19.10 with CUDA 13 driver and NVRTC bindings.
//!
//! cudarc searches platform library names for "cuda"/"nvcuda" and "nvrtc",
//! including versioned candidates, via the OS dynamic loader. On Windows we
//! verify and open the installed DLLs before handing off to those bindings.
//! On Linux the
//! installed driver and toolkit libraries must be visible to that loader
//! (e.g. through its normal library paths or LD_LIBRARY_PATH).
//!
//! The presence probes open and release temporary handles. cudarc's actual
//! `culib()` handles and lazily resolved function pointers live in static
//! OnceLocks until process exit. Check the exact cached handles that its
//! wrappers will use, before cuInit, NVRTC program creation, or allocation.
//! A failed preflight therefore has no CUDA resources or submissions to
//! clean up. On success NVRTC destroys its program after compiling PTX;
//! cudarc's RAII owners destroy events, free buffers, unload the PTX module,
//! destroy streams and release the primary context as their references are
//! dropped. The transfer owner waits before releasing staging storage.
//! The shared libraries themselves remain loaded for the process lifetime.
use std::ffi::c_void;

use super::Result;
use crate::CudaError;

// Audit both the explicit calls in ffi.rs and the transitive calls in
// cudarc's driver/safe/core.rs, driver/safe/launch.rs and driver/result.rs.
// Include both allocation paths, dependency tracking, benchmark queries,
// timing events and all reachable destructors. These are the exact exported
// names used with the cuda-13000 feature, including the versioned entry points.
const DRIVER_SYMBOLS: &[&str] = &[
    // Initialization, device and primary context.
    "cuInit",
    "cuDeviceGetCount",
    "cuDeviceGet",
    "cuDeviceGetUuid_v2",
    "cuDeviceGetAttribute",
    "cuDeviceGetUuid_v2",
    "cuDevicePrimaryCtxRetain",
    "cuCtxGetCurrent",
    "cuCtxSetCurrent",
    "cuCtxSynchronize",
    // Stream, allocation, transfer and dependency tracking.
    "cuStreamCreate",
    "cuCtxGetStreamPriorityRange",
    "cuStreamCreateWithPriority",
    "cuMemHostAlloc",
    "cuMemFreeHost",
    "cuMemAllocAsync",
    "cuMemAlloc_v2",
    "cuMemGetInfo_v2",
    "cuMemsetD8Async",
    "cuMemcpyHtoDAsync_v2",
    "cuMemcpyDtoHAsync_v2",
    "cuStreamSynchronize",
    "cuStreamWaitEvent",
    "cuEventCreate",
    "cuEventRecord",
    "cuEventSynchronize",
    // PTX module, launches and optional benchmark instrumentation.
    "cuModuleLoadData",
    "cuModuleGetFunction",
    "cuModuleGetGlobal_v2",
    "cuLaunchKernel",
    "cuEventElapsedTime_v2",
    "cuFuncGetAttribute",
    "cuOccupancyMaxActiveBlocksPerMultiprocessorWithFlags",
    "cuDeviceGetName",
    "cuDriverGetVersion",
    "cuGetErrorString",
    // Cleanup, also required for partially initialized devices.
    "cuEventDestroy_v2",
    "cuMemFreeAsync",
    "cuMemFree_v2",
    "cuModuleUnload",
    "cuStreamDestroy_v2",
    "cuDevicePrimaryCtxRelease_v2",
];

// cudarc nvrtc/safe.rs and nvrtc/result.rs: success, compile diagnostics,
// version reporting and Program::drop even if compilation fails.
const NVRTC_SYMBOLS: &[&str] = &[
    "nvrtcVersion",
    "nvrtcCreateProgram",
    "nvrtcCompileProgram",
    "nvrtcGetPTXSize",
    "nvrtcGetPTX",
    "nvrtcGetProgramLogSize",
    "nvrtcGetProgramLog",
    "nvrtcDestroyProgram",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Library {
    Driver,
    Nvrtc,
}

impl Library {
    fn name(self) -> &'static str {
        match self {
            Self::Driver => "CUDA driver",
            Self::Nvrtc => "CUDA NVRTC",
        }
    }

    fn symbols(self) -> &'static [&'static str] {
        match self {
            Self::Driver => DRIVER_SYMBOLS,
            Self::Nvrtc => NVRTC_SYMBOLS,
        }
    }

    #[cfg(any(not(windows), test))]
    fn unavailable(self) -> CudaError {
        CudaError::diagnostic(
            "CUDA loader preflight",
            format!("{} library unavailable", self.name()),
        )
    }

    fn missing_symbol(self, symbol: &str) -> CudaError {
        CudaError::diagnostic(
            "CUDA loader preflight",
            format!("{} library missing required symbol {symbol}", self.name()),
        )
    }
}

impl Library {
    fn check_symbols(self, mut contains: impl FnMut(&'static str) -> bool) -> Result<()> {
        for &symbol in self.symbols() {
            if !contains(symbol) {
                return Err(self.missing_symbol(symbol));
            }
        }
        Ok(())
    }
}

// Keep lookup separate from device construction so the same gate can be
// exercised with a symbol test double without invoking any CUDA function.
pub(super) fn initialize<T>(load: impl FnOnce() -> Result<T>) -> Result<T> {
    #[cfg(not(windows))]
    return initialize_with(open_library, load);
    #[cfg(windows)]
    {
        windows::prepare(true)?;
        load()
    }
}

#[cfg(windows)]
pub(super) use windows::module_paths;

#[cfg(windows)]
pub(super) fn driver_present() -> Result<bool> {
    windows::prepare(false)
}

#[cfg(not(windows))]
pub(super) fn driver_present() -> Result<bool> {
    // SAFETY: this probes only the fixed CUDA library names used by cudarc.
    if !unsafe { cudarc::driver::sys::is_culib_present() } {
        return Ok(false);
    }
    let mut lookup = open_library(Library::Driver)?;
    for symbol in ["cuInit", "cuDeviceGetCount"] {
        if !lookup(symbol) {
            return Err(Library::Driver.missing_symbol(symbol));
        }
    }
    Ok(true)
}

#[cfg(any(not(windows), test))]
fn initialize_with<T, Lookup: FnMut(&'static str) -> bool>(
    mut open: impl FnMut(Library) -> Result<Lookup>,
    load: impl FnOnce() -> Result<T>,
) -> Result<T> {
    for library in [Library::Driver, Library::Nvrtc] {
        library.check_symbols(open(library)?)?;
    }
    load()
}

#[cfg(not(windows))]
fn open_library(library: Library) -> Result<impl FnMut(&'static str) -> bool> {
    // SAFETY: CUDA requires a trusted, compatible installation and OS loader
    // search path. These cudarc probes open/drop fixed library candidates;
    // their initialization/termination code may execute. No device or
    // program handles have been created, and no scorer input selects a path.
    let present = unsafe {
        match library {
            Library::Driver => cudarc::driver::sys::is_culib_present(),
            Library::Nvrtc => cudarc::nvrtc::sys::is_culib_present(),
        }
    };
    if !present {
        return Err(library.unavailable());
    }

    // A library could disappear between the presence probe and culib().
    // cudarc panics if it cannot open any candidate, so catch that failure
    // locally and retain the failing library's name in the error.
    let handle = std::panic::catch_unwind(|| {
        // SAFETY: same trusted installation/loader assumptions. The handle
        // is the process-lifetime static used by cudarc's generated wrappers.
        unsafe {
            match library {
                Library::Driver => cudarc::driver::sys::culib(),
                Library::Nvrtc => cudarc::nvrtc::sys::culib(),
            }
        }
    })
    .map_err(|_| library.unavailable())?;

    Ok(move |symbol: &'static str| {
        // SAFETY: we resolve only the fixed CUDA API export names above, as
        // opaque addresses. We neither dereference nor call those addresses.
        // The successful lookup borrows the same pinned library that will
        // later resolve and call each function using its typed CUDA ABI.
        unsafe {
            handle
                .get::<*const c_void>(symbol.as_bytes())
                .is_ok_and(|address| !address.is_null())
        }
    })
}

#[cfg(test)]
mod tests;

#[cfg(windows)]
mod windows {
    use std::ffi::{CString, OsStr, OsString};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Seek, SeekFrom};
    use std::os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
    };
    use std::path::{Path, PathBuf};
    use std::ptr::{self, NonNull};
    use std::sync::Mutex;

    use super::{CudaError, Library, Result, c_void};

    const SYSTEM32: u32 = 0x800; // LOAD_LIBRARY_SEARCH_SYSTEM32
    const LOAD_DIR: u32 = 0x100; // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
    const FILE_SHARE_READ: u32 = 1;
    const DRIVER_DLL: &str = "nvcuda.dll";
    const NVRTC_DLL: &str = "nvrtc64_130_0.dll";
    const NVRTC_MAJOR: i32 = 13;
    #[cfg(target_arch = "aarch64")]
    const MACHINE: u16 = 0xaa64;
    #[cfg(target_arch = "x86_64")]
    const MACHINE: u16 = 0x8664;
    #[cfg(target_arch = "aarch64")]
    const BIN_ARCH: &str = "arm64";
    #[cfg(target_arch = "x86_64")]
    const BIN_ARCH: &str = "x64";

    type HModule = *mut c_void;
    type Proc = unsafe extern "system" fn() -> isize;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(path: *mut u16, len: u32) -> u32;
        fn SetDefaultDllDirectories(flags: u32) -> i32;
        fn GetModuleHandleW(name: *const u16) -> HModule;
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> HModule;
        fn GetModuleFileNameW(module: HModule, path: *mut u16, len: u32) -> u32;
        fn GetProcAddress(module: HModule, name: *const u8) -> Option<Proc>;
        fn FreeLibrary(module: HModule) -> i32;
    }

    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);

    const PROGRAM_FILES: Guid = Guid(
        0x905e63b6,
        0xc1bf,
        0x494e,
        [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a],
    );

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetKnownFolderPath(
            id: *const Guid,
            flags: u32,
            token: *mut c_void,
            path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(ptr: *mut c_void);
    }

    fn failure(detail: impl Into<String>) -> CudaError {
        CudaError::diagnostic("CUDA Windows loader", detail.into())
    }

    fn path_error(operation: &str, path: &Path, error: io::Error) -> CudaError {
        failure(format!("{operation} {}: {error}", path.display()))
    }

    fn wide(value: &OsStr) -> Result<Vec<u16>> {
        let mut value: Vec<_> = value.encode_wide().collect();
        if value.contains(&0) {
            return Err(failure("embedded NUL in DLL path"));
        }
        value.push(0);
        Ok(value)
    }

    pub(super) fn read_path(mut get: impl FnMut(*mut u16, u32) -> u32) -> io::Result<PathBuf> {
        let mut buffer = vec![0_u16; 260];
        loop {
            let count = get(
                buffer.as_mut_ptr(),
                buffer.len().try_into().map_err(io::Error::other)?,
            );
            if count == 0 {
                return Err(io::Error::last_os_error());
            }
            if (count as usize) < buffer.len() {
                return Ok(OsString::from_wide(&buffer[..count as usize]).into());
            }
            let next = buffer
                .len()
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("DLL path length overflow"))?;
            buffer.resize(next, 0);
        }
    }

    fn system_directory() -> Result<PathBuf> {
        // SAFETY: read_path supplies a buffer of the stated length.
        let path = read_path(|out, len| unsafe { GetSystemDirectoryW(out, len) })
            .map_err(|error| failure(format!("GetSystemDirectoryW: {error}")))?;
        path.canonicalize()
            .map_err(|error| path_error("resolve system directory", &path, error))
    }

    fn program_files() -> Result<PathBuf> {
        let mut path = ptr::null_mut();
        // SAFETY: valid folder ID and writable output. This call allocates a
        // NUL-terminated UTF-16 string with the COM allocator.
        let hr = unsafe { SHGetKnownFolderPath(&PROGRAM_FILES, 0, ptr::null_mut(), &mut path) };
        let result = if hr >= 0 && !path.is_null() {
            // SAFETY: the successful call guarantees a terminated string.
            let value = unsafe {
                let len = (0..).take_while(|&i| *path.add(i) != 0).count();
                OsString::from_wide(std::slice::from_raw_parts(path, len))
            };
            let value = PathBuf::from(value);
            value
                .canonicalize()
                .map_err(|error| path_error("resolve Program Files", &value, error))
        } else {
            Err(failure(format!(
                "SHGetKnownFolderPath(ProgramFiles): HRESULT {hr:#x}"
            )))
        };
        // SAFETY: SHGetKnownFolderPath transfers ownership even on failure;
        // CoTaskMemFree also accepts NULL.
        unsafe { CoTaskMemFree(path.cast()) };
        result
    }

    #[derive(Debug)]
    struct Module(NonNull<c_void>);

    // SAFETY: a LoadLibraryExW reference may be owned or freed by any thread.
    unsafe impl Send for Module {}

    impl Module {
        fn load(path: &Path, flags: u32) -> Result<Self> {
            let name = wide(path.as_os_str())?;
            // SAFETY: path is a NUL-terminated absolute DLL path checked by
            // the caller, with dependency search limited by the given flags.
            let raw = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), flags) };
            let module = Self(
                NonNull::new(raw)
                    .ok_or_else(|| path_error("load", path, io::Error::last_os_error()))?,
            );
            check_module_path(raw, path)?;
            Ok(module)
        }

        fn address(&self, symbol: &str) -> Option<Proc> {
            let symbol = CString::new(symbol).expect("fixed CUDA export");
            // SAFETY: live module reference and valid name. The caller must
            // use the correct ABI and signature before invoking the address.
            unsafe { GetProcAddress(self.0.as_ptr(), symbol.as_ptr().cast()) }
        }
    }

    impl Drop for Module {
        fn drop(&mut self) {
            // SAFETY: releases this owner's successful LoadLibraryExW call.
            unsafe { FreeLibrary(self.0.as_ptr()) };
        }
    }

    fn check_module_path(module: HModule, expected: &Path) -> Result<()> {
        // SAFETY: module is a Win32 module handle and read_path supplies a
        // buffer of the stated length.
        let mapped = read_path(|out, len| unsafe { GetModuleFileNameW(module, out, len) })
            .map_err(|error| path_error("query loaded module for", expected, error))?;
        let actual = mapped
            .canonicalize()
            .map_err(|error| path_error("resolve loaded module", &mapped, error))?;
        if !actual
            .as_os_str()
            .eq_ignore_ascii_case(expected.as_os_str())
        {
            return Err(failure(format!(
                "expected DLL {}, loaded {}",
                expected.display(),
                actual.display()
            )));
        }
        Ok(())
    }

    fn module_by_name(name: &OsStr) -> Result<HModule> {
        let name = wide(name)?;
        // SAFETY: valid NUL-terminated filename. This observes the process
        // module list and does not search the filesystem or open a DLL.
        Ok(unsafe { GetModuleHandleW(name.as_ptr()) })
    }

    pub(super) fn pe_machine(mut image: impl Read + Seek) -> io::Result<u16> {
        let mut dos = [0; 64];
        image.read_exact(&mut dos)?;
        let offset = u32::from_le_bytes(dos[60..64].try_into().unwrap());
        if &dos[..2] != b"MZ" || offset < dos.len() as u32 {
            return Err(io::Error::other("invalid PE DOS header"));
        }
        image.seek(SeekFrom::Start(u64::from(offset)))?;
        let mut coff = [0; 24];
        image.read_exact(&mut coff)?;
        let flags = u16::from_le_bytes(coff[22..24].try_into().unwrap());
        if &coff[..4] != b"PE\0\0" || flags & 0x2000 == 0 {
            return Err(io::Error::other("invalid PE DLL header"));
        }
        Ok(u16::from_le_bytes([coff[4], coff[5]]))
    }

    pub(super) fn check_machine(actual: u16, expected: u16) -> Result<()> {
        if actual != expected {
            return Err(failure(format!(
                "DLL machine {actual:#06x}, expected {expected:#06x}"
            )));
        }
        Ok(())
    }

    fn verified_image(path: &Path) -> Result<File> {
        // Keep the file open without share-write or share-delete through
        // loading and export checks.
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .map_err(|error| path_error("open DLL image", path, error))?;
        let resolved = path
            .canonicalize()
            .map_err(|error| path_error("resolve DLL", path, error))?;
        if !resolved.as_os_str().eq_ignore_ascii_case(path.as_os_str()) {
            return Err(failure(format!(
                "expected DLL {}, resolved to {}",
                path.display(),
                resolved.display()
            )));
        }
        let machine =
            pe_machine(&mut file).map_err(|error| path_error("read PE headers", path, error))?;
        check_machine(machine, MACHINE)
            .map_err(|error| failure(format!("{}: {error}", path.display())))?;
        Ok(file)
    }

    #[derive(Debug)]
    pub(super) struct Toolkit {
        pub(super) nvrtc: PathBuf,
        pub(super) builtins: PathBuf,
        pub(super) minor: i32,
    }

    fn exists(path: &Path) -> Result<bool> {
        path.try_exists()
            .map_err(|error| path_error("check DLL path", path, error))
    }

    pub(super) fn toolkit_at(official: &Path, configured: Option<&Path>) -> Result<Toolkit> {
        let selected = configured.map_or_else(|| official.join("v13.0"), Path::to_path_buf);
        if !selected.is_absolute() {
            return Err(failure(format!(
                "CUDA toolkit root must be absolute: {}",
                selected.display()
            )));
        }
        let minor = selected
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|v| v.strip_prefix("v13."))
            .and_then(|v| v.parse::<i32>().ok())
            .filter(|&v| v >= 0)
            .ok_or_else(|| {
                failure(format!(
                    "expected a CUDA 13 toolkit root, got {}",
                    selected.display()
                ))
            })?;
        let expected = official.join(format!("v{NVRTC_MAJOR}.{minor}"));
        let actual = selected
            .canonicalize()
            .map_err(|error| path_error("resolve CUDA toolkit", &selected, error))?;
        if !actual
            .as_os_str()
            .eq_ignore_ascii_case(expected.as_os_str())
        {
            return Err(failure(format!(
                "expected toolkit {}, resolved to {}",
                expected.display(),
                actual.display()
            )));
        }

        let bin = actual.join("bin");
        let arch_bin = bin.join(BIN_ARCH);
        let dir = if exists(&arch_bin.join(NVRTC_DLL))? {
            arch_bin
        } else {
            bin
        };
        let nvrtc = dir.join(NVRTC_DLL);
        let builtins = dir.join(format!("nvrtc-builtins64_{NVRTC_MAJOR}{minor}.dll"));
        if !exists(&nvrtc)? {
            return Err(failure(format!(
                "CUDA NVRTC library unavailable: {}",
                nvrtc.display()
            )));
        }
        if !exists(&builtins)? {
            return Err(failure(format!(
                "CUDA NVRTC builtins library unavailable: {}",
                builtins.display()
            )));
        }
        Ok(Toolkit {
            nvrtc,
            builtins,
            minor,
        })
    }

    pub(super) fn check_version(actual: (i32, i32), toolkit_minor: i32) -> Result<()> {
        let expected = (NVRTC_MAJOR, toolkit_minor);
        if actual != expected {
            return Err(failure(format!(
                "NVRTC version {}.{}, expected {}.{} for the selected builtins",
                actual.0, actual.1, expected.0, expected.1
            )));
        }
        Ok(())
    }

    fn check_cudarc_candidates(library: Library, system: &Path, expected: &Path) -> Result<()> {
        let names: &[&str] = match library {
            Library::Driver => &["cuda", "nvcuda"],
            Library::Nvrtc => &["nvrtc"],
        };
        let basename = expected.file_name().expect("fixed CUDA DLL basename");
        // Earlier cudarc candidates can only resolve to an already mapped DLL
        // or to System32. Refuse them before cudarc makes a name-based call.
        for candidate in names
            .iter()
            .flat_map(|name| cudarc::get_lib_name_candidates(name))
        {
            let name = OsStr::new(&candidate);
            let mapped = module_by_name(name)?;
            if name == basename {
                if !mapped.is_null() {
                    check_module_path(mapped, expected)?;
                }
                return Ok(());
            }
            if !mapped.is_null() || exists(&system.join(name))? {
                return Err(failure(format!(
                    "unexpected {} candidate {candidate}",
                    library.name()
                )));
            }
        }
        Err(failure(format!(
            "cudarc has no candidate for {}",
            expected.display()
        )))
    }

    fn pin_cudarc(library: Library, module: &Module) -> Result<()> {
        // SAFETY: the expected DLL is mapped, the candidate search is
        // restricted and earlier candidates have been checked.
        let cached = std::panic::catch_unwind(|| unsafe {
            match library {
                Library::Driver => cudarc::driver::sys::culib(),
                Library::Nvrtc => cudarc::nvrtc::sys::culib(),
            }
        })
        .map_err(|_| {
            failure(format!(
                "cudarc could not open the verified {} module",
                library.name()
            ))
        })?;
        for &symbol in library.symbols() {
            let exact = module.address(symbol).expect("export was preflighted") as *const c_void;
            // SAFETY: fixed export already resolved on the verified DLL.
            // Compare opaque addresses without calling through them.
            let cached_address = unsafe {
                cached
                    .get::<*const c_void>(symbol.as_bytes())
                    .map(|address| *address)
            };
            if !matches!(cached_address, Ok(address) if address == exact) {
                return Err(failure(format!(
                    "cudarc {} export {symbol} differs from the verified module",
                    library.name()
                )));
            }
        }
        Ok(())
    }

    // The CUDA wrappers cache their DLLs and export pointers until process
    // exit. Keep the matching builtins loaded over PTX compilation and reuse.
    struct Loaded {
        driver: Option<PathBuf>,
        nvrtc: Option<(Toolkit, Module)>,
    }

    static LOADED: Mutex<Loaded> = Mutex::new(Loaded {
        driver: None,
        nvrtc: None,
    });

    fn restrict_search() -> Result<()> {
        // SAFETY: called before any CUDA name-based load. The process default
        // excludes application, working, PATH and previously added user dirs.
        // Toolkit DLLs use absolute loads below, so unrelated user dirs
        // cannot enter cudarc's search through LOAD_LIBRARY_SEARCH_USER_DIRS.
        if unsafe { SetDefaultDllDirectories(SYSTEM32) } == 0 {
            return Err(failure(format!(
                "SetDefaultDllDirectories: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    pub(in super::super) fn prepare(need_nvrtc: bool) -> Result<bool> {
        let mut loaded = LOADED
            .lock()
            .map_err(|_| failure("CUDA loader lock poisoned"))?;
        if loaded.driver.is_some() && (!need_nvrtc || loaded.nvrtc.is_some()) {
            return Ok(true);
        }
        let system = system_directory()?;
        let driver = system.join(DRIVER_DLL);
        if !exists(&driver)? {
            return if need_nvrtc {
                Err(failure(format!(
                    "CUDA driver library unavailable: {}",
                    driver.display()
                )))
            } else {
                Ok(false)
            };
        }
        restrict_search()?;
        if loaded.driver.is_none() {
            let _image = verified_image(&driver)?;
            check_cudarc_candidates(Library::Driver, &system, &driver)?;
            let module = Module::load(&driver, SYSTEM32)?;
            Library::Driver.check_symbols(|symbol| module.address(symbol).is_some())?;
            pin_cudarc(Library::Driver, &module)?;
            loaded.driver = Some(driver);
        }
        if need_nvrtc {
            let official = program_files()?
                .join("NVIDIA GPU Computing Toolkit")
                .join("CUDA");
            let configured = std::env::var_os("CUDA_PATH").map(PathBuf::from);
            let toolkit = toolkit_at(&official, configured.as_deref())?;
            let _nvrtc_image = verified_image(&toolkit.nvrtc)?;
            let _builtins_image = verified_image(&toolkit.builtins)?;
            check_cudarc_candidates(Library::Nvrtc, &system, &toolkit.nvrtc)?;
            let mapped = module_by_name(
                toolkit
                    .builtins
                    .file_name()
                    .expect("fixed builtins basename"),
            )?;
            if !mapped.is_null() {
                check_module_path(mapped, &toolkit.builtins)?;
            }
            let builtins = Module::load(&toolkit.builtins, LOAD_DIR | SYSTEM32)?;
            let nvrtc = Module::load(&toolkit.nvrtc, LOAD_DIR | SYSTEM32)?;
            Library::Nvrtc.check_symbols(|symbol| nvrtc.address(symbol).is_some())?;
            type Version =
                unsafe extern "C" fn(*mut i32, *mut i32) -> cudarc::nvrtc::sys::nvrtcResult;
            // SAFETY: the pinned NVIDIA NVRTC DLL exports nvrtcVersion with
            // this C signature. Both output pointers are writable and distinct.
            let version: Version =
                unsafe { std::mem::transmute(nvrtc.address("nvrtcVersion").unwrap()) };
            let (mut major, mut minor) = (0, 0);
            let result = unsafe { version(&mut major, &mut minor) };
            if result != cudarc::nvrtc::sys::nvrtcResult::NVRTC_SUCCESS {
                return Err(failure(format!("nvrtcVersion: {result:?}")));
            }
            check_version((major, minor), toolkit.minor)?;
            pin_cudarc(Library::Nvrtc, &nvrtc)?;
            loaded.nvrtc = Some((toolkit, builtins));
        }
        Ok(true)
    }

    pub(in super::super) fn module_paths() -> Result<[PathBuf; 3]> {
        let loaded = LOADED
            .lock()
            .map_err(|_| failure("CUDA loader lock poisoned"))?;
        let (toolkit, _) = loaded
            .nvrtc
            .as_ref()
            .ok_or_else(|| failure("NVRTC modules have not been opened"))?;
        let driver = loaded
            .driver
            .as_ref()
            .ok_or_else(|| failure("CUDA driver has not been opened"))?;
        Ok([
            driver.clone(),
            toolkit.nvrtc.clone(),
            toolkit.builtins.clone(),
        ])
    }

    #[cfg(test)]
    pub(super) fn probe_system_dll(scratch: &Path) -> Result<()> {
        let dir = system_directory()?;
        let path = dir.join("version.dll");
        let decoy = scratch.join("nacre_cuda_version_probe.dll");
        std::fs::copy(&path, &decoy).map_err(|error| path_error("copy test DLL", &decoy, error))?;
        let decoy_name = decoy.file_name().unwrap();
        let bare = wide(decoy_name)?;
        restrict_search()?;
        // SAFETY: synthetic DLL name in the isolated test child. It must
        // be invisible to the restricted bare-name lookup.
        let raw = unsafe { LoadLibraryExW(bare.as_ptr(), ptr::null_mut(), 0) };
        if let Some(raw) = NonNull::new(raw) {
            drop(Module(raw));
            return Err(failure("wrong-directory DLL was loaded"));
        }

        // Load the same native image explicitly, check a real export, release
        // it, and verify the last reference is gone before a second open.
        for _ in 0..2 {
            let module = Module::load(&decoy, SYSTEM32)?;
            assert!(module.address("GetFileVersionInfoSizeW").is_some());
            assert!(module.address("NacreMissingExportForTest").is_none());
            drop(module);
            assert!(module_by_name(decoy_name)?.is_null());
        }
        // A bare load uses the same process search defaults as cudarc.
        let name = wide(OsStr::new("version.dll"))?;
        // SAFETY: fixed system DLL name after restricting search.
        let raw = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), 0) };
        let module = Module(
            NonNull::new(raw)
                .ok_or_else(|| path_error("load", &path, io::Error::last_os_error()))?,
        );
        check_module_path(raw, &path)?;
        assert!(module.address("GetFileVersionInfoSizeW").is_some());
        Ok(())
    }
}
