//! Reproducible, synthetic, model-side measurements for the Spec 03 gate.

use std::{
    io::{Write, stdout},
    process::Command,
    time::{Duration, Instant, SystemTime},
};

use nacre_codec::{Hash, HashContext, Hasher};
use nacre_model::{AttentionKind, AttentionShape, Config, FeedForward};
use nacre_scorer::{QuantizedWeights, Sequence, V};
use nacre_store::{Manifest, Store};
use serde_json::{Value, json};

pub mod block;
pub mod oracle;
pub mod profile;
pub mod replay;
pub mod safety;
pub mod scoring;
pub mod timing;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub type Result<T> = std::result::Result<T, Error>;

pub const GIB: u128 = 1 << 30;
pub const WEIGHT_SEED: u64 = 0x4e41_4352_455f_5747;
pub const TOKEN_SEED: u64 = 0x4e41_4352_455f_4944;
pub const REPLACE_SEED: u64 = 0x4e41_4352_455f_5250;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    Tiny,
    Launch,
    TenB,
}

impl Shape {
    pub fn config(self) -> Config {
        let mut config = match self {
            Self::Tiny => Config::nacre_tiny(),
            Self::Launch | Self::TenB => Config::nacre(),
        };
        if self == Self::TenB {
            config.h = 2048;
            config.n = 45;
            config.layers = (0..config.n).map(|id| config.initial_layer(id)).collect();
            for layer in config.layers.iter_mut().chain([&mut config.mtp]) {
                layer.h = config.h;
                layer.shape = match layer.attention {
                    AttentionKind::Linear => AttentionShape::Linear { b: 32, c: 128 },
                    AttentionKind::Sparse => AttentionShape::Sparse {
                        a: 16,
                        u: 256,
                        w: 256,
                        q: 768,
                        k: 512,
                        j: 8,
                        i: 128,
                    },
                };
                match &mut layer.feed_forward {
                    FeedForward::Dense { width } => *width = 6144,
                    FeedForward::Moe { width, .. } => *width = 896,
                }
            }
        }
        config
    }
}

/// Conservative allocation allowance for the specific public paths used here.
/// Includes head batches (host/device), live caches, and space for metadata.
pub fn memory_estimate(
    config: &Config,
    length: usize,
    workers: usize,
    metal: bool,
    replay: bool,
) -> Result<Value> {
    let raw = config.parameter_counts()?.bytes;
    // Allow twice the expected launch packing overhead for smaller groups
    // and reserve additional room for metadata and transient allocations.
    let packed = raw * 3 / 8;
    let mut cache = 0u128;
    for layer in config.layers.iter().filter(|layer| !layer.bypass) {
        cache += match layer.shape {
            AttentionShape::Linear { b, c } => (b as u128) * (c as u128) * (8 * c as u128 + 64),
            AttentionShape::Sparse { a, u, w, i, .. } => {
                let expanded = (a as u128) * ((u + w) as u128) * 4;
                // Exact expanded key/value words plus capacity, headers and allocator overhead.
                2 * length as u128 * (expanded + 64)
                    + 2 * (length / 4) as u128 * (i as u128 * 4 + 64)
            }
        };
    }
    let scratch = (cache + 256 * (1 << 20)) * workers as u128;
    let device = if metal { packed + 2 * GIB } else { 0 };
    let cold = raw + packed + 2 * GIB;
    let scoring = packed + device + scratch + 2 * GIB;
    let replay_bytes = if replay {
        3 * raw + 2 * packed + 3 * GIB
    } else {
        0
    };
    Ok(json!({
        "peak_estimate_bytes": cold.max(scoring).max(replay_bytes),
        "raw_weight_bytes": raw,
        "packed_allowance_bytes": packed,
        "cold_allowance_bytes": cold,
        "scoring_allowance_bytes": scoring,
        "causal_cache_allowance_bytes_per_worker": cache,
        "replay_allowance_bytes": replay_bytes,
    }))
}

pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        // SplitMix64. Integer-only and independent of the host RNG.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn weight_bits(&mut self) -> u32 {
        // Uniform sign and binary32 mantissa with magnitude in [1/32, 1/16).
        let bits = self.next_u64() as u32;
        (bits & 0x807f_ffff) | 0x3d00_0000
    }

    pub fn activation(&mut self) -> i32 {
        ((self.next_u64() & 0x1ffff) as i32) - 65536
    }
}

pub fn sequences(count: usize, length: usize) -> Vec<Sequence> {
    let mut rng = Random::new(TOKEN_SEED);
    (0..count)
        .map(|_| Sequence {
            ids: (0..length)
                .map(|_| (rng.next_u64() % V as u64) as u32)
                .collect(),
            first: 1,
        })
        .collect()
}

pub fn store_fixture(store: &Store, config: Config) -> nacre_store::Result<Manifest> {
    let mut rng = Random::new(WEIGHT_SEED);
    let manifest = Manifest::build(config, |_, geometry, chunk| {
        let mut bytes = vec![0; geometry.chunk_elements(chunk)? * 4];
        for word in bytes.as_chunks_mut::<4>().0 {
            *word = rng.weight_bits().to_le_bytes();
        }
        store.put_field(&bytes)
    })?;
    store.put_manifest(&manifest)?;
    Ok(manifest)
}

pub fn cold(store: &Store, id: Hash, shape: Shape) -> Result<(Manifest, QuantizedWeights)> {
    let (manifest, _) = measure("manifest_decode", || {
        let manifest = store.read_manifest(id)?;
        Ok((manifest, json!({"model": hex(&id)})))
    })?;
    let (weights, _) = measure("weight_reads", || {
        let weights = store.materialize(&manifest)?;
        Ok((
            weights,
            json!({"bytes_read": manifest.stats().parameters * 4}),
        ))
    })?;
    let (packed, _) = measure("initial_quantization", || {
        let packed = QuantizedWeights::new(&weights)?;
        if packed.model_hash() != id {
            return Err("quantized model identity differs from fixture".into());
        }
        let mut codes = 0usize;
        let mut scales = 0usize;
        for tensor in manifest.tensors() {
            for block in packed.blocks(tensor.name())? {
                codes += block.codes().len();
                scales += block.scales().len();
            }
        }
        if shape == Shape::Launch && (codes, scales) != (549_913_472, 14_428_448) {
            return Err(format!(
                "launch packing differs from spec: {codes} codes, {scales} scales"
            )
            .into());
        }
        Ok((
            packed,
            json!({"codes": codes, "scales": scales, "packed_bytes": codes + 4 * scales}),
        ))
    })?;
    Ok((manifest, packed))
}

pub fn hex(hash: &Hash) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in hash {
        write!(out, "{byte:02x}").expect("write to string");
    }
    out
}

/// Diagnostic digest of ordered little-endian u64 words. This is a local
/// benchmark identifier computed with the existing score-vector hash domain.
pub fn digest(words: impl IntoIterator<Item = u64>) -> String {
    let mut hasher = Hasher::new(HashContext::ScoreVector);
    for n in words {
        hasher.update(&n.to_le_bytes());
    }
    hex(&hasher.finalize())
}

fn output(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> Option<String> {
    let result = Command::new(program).args(args).output().ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).trim().to_owned())
}

#[cfg(not(windows))]
pub fn machine() -> Value {
    let model = ["/sys/class/dmi/id/product_name", "/proc/device-tree/model"]
        .into_iter()
        .find_map(|path| {
            std::fs::read_to_string(path)
                .ok()
                .map(|name| {
                    name.trim_matches(|c: char| c == '\0' || c.is_whitespace())
                        .to_owned()
                })
                .filter(|name| !name.is_empty())
        });
    json!({
        "os": output("uname", &["-smr"]),
        "hardware": output("sysctl", &["hw.model", "hw.ncpu", "hw.memsize", "machdep.cpu.brand_string"]),
        "model": model,
        "nvidia_gpus": nvidia_gpus(),
        "architecture": std::env::consts::ARCH,
        "swap": output("sysctl", &["vm.swapusage"]),
        "logical_parallelism": std::thread::available_parallelism().ok().map(|n| n.get()),
    })
}

fn nvidia_gpus() -> Option<Vec<String>> {
    #[cfg(windows)]
    let program = windows::system_directory()?.join("nvidia-smi.exe");
    #[cfg(not(windows))]
    let program = "nvidia-smi";
    output(program, &["--query-gpu=name", "--format=csv,noheader"]).map(|names| {
        names
            .lines()
            .map(str::trim)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    })
}

#[cfg(windows)]
pub fn machine() -> Value {
    let (native_arch, emulated) = windows::architecture();
    let cpu = nacre_host::windows::capacity::available_cpu().ok();
    json!({
        "os": "Windows",
        "model": windows::system_product(),
        "architecture": std::env::consts::ARCH,
        "native_architecture": native_arch,
        "emulated": emulated,
        "nvidia_gpus": nvidia_gpus(),
        "logical_parallelism": cpu.as_ref().map(|cpu| cpu.logical_processors()),
        "worker_slots": cpu.as_ref().and_then(|cpu| cpu.workers().ok()).map(|n| n.get()),
        "cpu_rate_per_10000": cpu.as_ref().map(|cpu| cpu.rate_units()),
    })
}

#[cfg(windows)]
pub fn environment() -> Value {
    use nacre_host::windows::capacity::{current_process_usage, memory_headroom};

    let usage = current_process_usage().ok();
    let headroom = memory_headroom().ok().map(|memory| {
        json!({
            "physical_bytes": memory.physical,
            "commit_bytes": memory.commit,
            "address_space_bytes": memory.address_space,
        })
    });
    json!({
        "unix_seconds": SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).ok().map(|t| t.as_secs()),
        "uptime": null,
        "heavy_processes": null,
        "rss_kib": usage.map(|usage| usage.working_set_bytes / 1024),
        "resident_bytes": usage.map(|usage| usage.working_set_bytes),
        "memory_headroom": headroom,
        "process_usage": usage.map(windows_process_usage),
    })
}

#[cfg(windows)]
fn windows_process_usage(usage: nacre_host::windows::capacity::ProcessUsage) -> Value {
    json!({
        "peak_rss_bytes": usage.peak_working_set_bytes,
        "private_commit_bytes": usage.private_commit_bytes,
        "user_100ns": usage.user_100ns,
        "system_100ns": usage.kernel_100ns,
        "user_seconds": usage.user_100ns as f64 / 10_000_000.0,
        "system_seconds": usage.kernel_100ns as f64 / 10_000_000.0,
        "handle_count": usage.handles,
        "page_faults_requiring_io": null,
        "block_inputs": null,
        "block_outputs": null,
    })
}

#[cfg(windows)]
fn process_usage() -> Value {
    nacre_host::windows::capacity::current_process_usage()
        .map_or(Value::Null, windows_process_usage)
}

#[cfg(not(windows))]
pub fn environment() -> Value {
    let pid = std::process::id().to_string();
    let rss_kib = output("ps", &["-p", &pid, "-o", "rss="]).and_then(|s| s.parse::<u64>().ok());
    let ps_args = if cfg!(target_os = "linux") {
        &["-eo", "pid,pcpu,rss,comm", "--sort=-pcpu"][..]
    } else {
        &["-arcwwxo", "pid,pcpu,rss,comm"][..]
    };
    let processes =
        output("ps", ps_args).map(|s| s.lines().take(13).collect::<Vec<_>>().join("\n"));
    json!({
        "unix_seconds": SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).ok().map(|t| t.as_secs()),
        "uptime": output("uptime", &[]),
        "heavy_processes": processes,
        "rss_kib": rss_kib,
        "resident_bytes": resident_bytes(),
        "process_usage": process_usage(),
    })
}

#[cfg(target_os = "macos")]
#[allow(deprecated, unsafe_code)]
fn resident_bytes() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info>::uninit();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    // Query only our own Mach task. The result is initialized by task_info
    // if the status indicates success and the full result was returned.
    unsafe {
        let status = libc::task_info(
            libc::mach_task_self(),
            libc::MACH_TASK_BASIC_INFO as libc::task_flavor_t,
            info.as_mut_ptr().cast(),
            &mut count,
        );
        if status != libc::KERN_SUCCESS || count != libc::MACH_TASK_BASIC_INFO_COUNT {
            return None;
        }
        Some(info.assume_init().resident_size)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn resident_bytes() -> Option<u64> {
    None
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn process_usage() -> Value {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // getrusage writes the whole rusage object on success. Its output lives
    // on this stack, and it only queries the calling process.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return Value::Null;
        }
        usage.assume_init()
    };
    let rss_units = if cfg!(target_vendor = "apple") {
        1
    } else {
        1024
    };
    let cpu_seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
    json!({
        "peak_rss_bytes": usage.ru_maxrss as u64 * rss_units,
        "user_seconds": cpu_seconds(usage.ru_utime),
        "system_seconds": cpu_seconds(usage.ru_stime),
        "page_faults_requiring_io": usage.ru_majflt,
        "block_inputs": usage.ru_inblock,
        "block_outputs": usage.ru_oublock,
    })
}

#[cfg(not(any(unix, windows)))]
fn process_usage() -> Value {
    Value::Null
}

#[cfg(windows)]
fn resident_bytes() -> Option<u64> {
    nacre_host::windows::capacity::current_process_usage()
        .ok()
        .map(|usage| usage.working_set_bytes)
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::{OsString, c_void},
        os::windows::ffi::OsStringExt,
        path::PathBuf,
        ptr::null_mut,
    };

    #[link(name = "kernel32")]
    #[allow(unsafe_code)]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetSystemDirectoryW(path: *mut u16, length: u32) -> u32;
        fn IsWow64Process2(process: *mut c_void, image: *mut u16, native: *mut u16) -> i32;
        fn GetSystemFirmwareTable(provider: u32, table: u32, buffer: *mut c_void, size: u32)
        -> u32;
    }

    #[allow(unsafe_code)]
    pub(super) fn system_directory() -> Option<PathBuf> {
        // Request the count including the terminator, then fill the UTF-16 buffer.
        let size = unsafe { GetSystemDirectoryW(null_mut(), 0) };
        let mut path = Vec::new();
        path.try_reserve_exact(size as usize).ok()?;
        path.resize(size as usize, 0);
        let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), size) };
        (length != 0 && length < size)
            .then(|| PathBuf::from(OsString::from_wide(&path[..length as usize])))
    }

    #[allow(unsafe_code)]
    pub(super) fn architecture() -> (Option<&'static str>, Option<bool>) {
        let mut image = 0;
        let mut native = 0;
        // The pseudo-handle refers to this process and both outputs are USHORTs.
        if unsafe { IsWow64Process2(GetCurrentProcess(), &mut image, &mut native) } == 0 {
            return (None, None);
        }
        let native = match native {
            0x8664 => "x86_64",
            0xaa64 => "aarch64",
            _ => return (None, None),
        };
        // A disagreement with the compiled architecture also catches an x64
        // image on ARM64 if the process-machine output is IMAGE_FILE_MACHINE_UNKNOWN.
        (
            Some(native),
            Some(image != 0 || native != std::env::consts::ARCH),
        )
    }

    #[allow(unsafe_code)]
    pub(super) fn system_product() -> Option<String> {
        const SMBIOS: u32 = u32::from_be_bytes(*b"RSMB");
        // A null buffer requests the byte count. The second call receives exactly
        // that much writable storage. A changed size leaves identity unknown.
        let size = unsafe { GetSystemFirmwareTable(SMBIOS, 0, null_mut(), 0) };
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size as usize).ok()?;
        bytes.resize(size as usize, 0);
        if size == 0
            || unsafe { GetSystemFirmwareTable(SMBIOS, 0, bytes.as_mut_ptr().cast(), size) } != size
        {
            return None;
        }
        product_name(&bytes).map(str::to_owned)
    }

    fn product_name(raw: &[u8]) -> Option<&str> {
        let (header, bytes) = raw.split_at_checked(8)?;
        let length = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
        if bytes.len() != length {
            return None;
        }
        let mut records = bytes;
        while records.len() >= 4 {
            let formatted_length = usize::from(records[1]);
            if formatted_length < 4 || records[0] == 127 {
                return None;
            }
            let (formatted, strings) = records.split_at_checked(formatted_length)?;
            let end = strings.windows(2).position(|pair| pair == [0, 0])?;
            if formatted[0] == 1 {
                // SMBIOS type 1, formatted offset 5, one-based product string.
                let index = usize::from(*formatted.get(5)?).checked_sub(1)?;
                let product = strings[..end].split(|&byte| byte == 0).nth(index)?;
                return std::str::from_utf8(product)
                    .ok()
                    .map(str::trim)
                    .filter(|name| !name.is_empty());
            }
            records = &strings[end + 2..];
        }
        None
    }
}

pub fn emit(record: &Value) -> Result<()> {
    let mut out = stdout().lock();
    serde_json::to_writer(&mut out, record)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

pub fn measure<T>(stage: &str, run: impl FnOnce() -> Result<(T, Value)>) -> Result<(T, Duration)> {
    let before = environment();
    let start = Instant::now();
    let result = run();
    let elapsed = start.elapsed();
    let after = environment();
    match result {
        Ok((value, result)) => {
            emit(
                &json!({"stage": stage, "seconds": elapsed.as_secs_f64(), "elapsed_nanoseconds": elapsed.as_nanos(), "before": before, "after": after, "result": result}),
            )?;
            Ok((value, elapsed))
        }
        Err(error) => {
            emit(
                &json!({"stage": stage, "seconds": elapsed.as_secs_f64(), "elapsed_nanoseconds": elapsed.as_nanos(), "before": before, "after": after, "error": error.to_string()}),
            )?;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_shapes_and_conservative_memory_guard() -> Result<()> {
        for (shape, parameters, chunks) in [
            (Shape::Tiny, 5_020_566, 355),
            (Shape::Launch, 549_913_472, 8666),
            (Shape::TenB, 10_022_888_478, 153_498),
        ] {
            let config = shape.config();
            let stats = Manifest::layout_stats(&config)?;
            assert_eq!(stats.parameters, parameters);
            assert_eq!(stats.chunk_references, chunks);
        }
        let estimate = memory_estimate(&Shape::TenB.config(), 251, 1, false, false)?;
        assert!(u128::from(estimate["peak_estimate_bytes"].as_u64().unwrap()) > 48 * GIB);
        let launch = Shape::Launch.config();
        assert_eq!(nacre_scorer::cost::packed_bytes(&launch)?, 607_627_264);
        let cost = nacre_scorer::cost::WorkCost::new(&launch)?;
        assert_eq!(4000 * cost.prefix(251)?, 211_859_367_552_000);
        Ok(())
    }

    #[test]
    fn synthetic_inputs_are_nonzero_and_repeatable() {
        let a = sequences(2, 8);
        let b = sequences(2, 8);
        assert_eq!(a[0].ids, b[0].ids);
        assert_ne!(a[0].ids, a[1].ids);
        let mut rng = Random::new(WEIGHT_SEED);
        for _ in 0..1000 {
            let value = f32::from_bits(rng.weight_bits());
            assert!((0.03125..0.0625).contains(&value.abs()));
        }
    }
}
