//! Measure each loading entry point in a fresh process.
#![allow(unsafe_code)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    fs::File,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

use nacre_text::{LOAD_PEAK_HEAP_BYTES, LOAD_RETAINED_HEAP_BYTES, TOKENIZER_ID, Tokenizer};

const LOAD_ENTRY_POINT: &str = "NACRE_TEST_TOKENIZER_LOAD";

struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn added(size: usize) {
    PEAK.fetch_max(LIVE.fetch_add(size, SeqCst) + size, SeqCst);
}

// Forward the allocator contract to System and count only successful requests.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            added(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), SeqCst);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let ptr = unsafe { System.realloc(ptr, layout, size) };
        if !ptr.is_null() {
            LIVE.fetch_sub(layout.size(), SeqCst);
            added(size);
        }
        ptr
    }
}

#[test]
fn pinned_tokenizer_fits_recorded_heap_budget() {
    match std::env::var(LOAD_ENTRY_POINT).as_deref() {
        Ok("directory") => measure_load("directory", |path| Tokenizer::load(path)),
        Ok("files") => {
            measure_load("files", |path| {
                Tokenizer::load_files(|file| File::open(path.join(file)))
            });
        }
        _ => {
            for entry_point in ["directory", "files"] {
                let output = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "pinned_tokenizer_fits_recorded_heap_budget",
                        "--show-output",
                    ])
                    .env(LOAD_ENTRY_POINT, entry_point)
                    .env_remove("RUST_TEST_NOCAPTURE")
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    output.status.success(),
                    "{entry_point} load exited with {}: {stdout}{}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
                let measurement = stdout
                    .lines()
                    .find(|line| line.starts_with("Pinned tokenizer heap bytes"))
                    .expect("child did not measure a tokenizer load");
                println!("{measurement}");
            }
        }
    }
}

fn measure_load(entry_point: &str, load: impl FnOnce(&Path) -> nacre_text::Result<Tokenizer>) {
    let path = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer")
        });
    let baseline = LIVE.load(SeqCst);
    PEAK.store(baseline, SeqCst);
    let tokenizer = load(&path).unwrap();
    let peak = PEAK.load(SeqCst) - baseline;
    let retained = LIVE.load(SeqCst) - baseline;
    std::hint::black_box(&tokenizer);
    assert_eq!(tokenizer.id(), TOKENIZER_ID);
    println!("Pinned tokenizer heap bytes ({entry_point}): peak {peak}, retained {retained}");
    for (budget, limit, observed) in [
        ("peak", LOAD_PEAK_HEAP_BYTES, peak),
        ("retained", LOAD_RETAINED_HEAP_BYTES, retained),
    ] {
        assert!(
            within(observed as u128, limit),
            "{budget} {observed} bytes exceeds {limit}"
        );
    }
}

/// The recorded budgets are inclusive maxima.
fn within(observed: u128, limit: u128) -> bool {
    observed <= limit
}

#[test]
fn heap_budgets_are_inclusive_maxima() {
    for (budget, limit) in [
        ("peak", LOAD_PEAK_HEAP_BYTES),
        ("retained", LOAD_RETAINED_HEAP_BYTES),
    ] {
        assert!(limit > 0 && LOAD_RETAINED_HEAP_BYTES <= LOAD_PEAK_HEAP_BYTES);
        for (observed, expected) in [(limit - 1, true), (limit, true), (limit + 1, false)] {
            let result = within(observed, limit);
            println!(
                "tokenizer {budget} heap {observed} bytes against maximum {limit} bytes: \
                 expected {}, observed {}",
                if expected { "pass" } else { "refuse" },
                if result { "pass" } else { "refuse" },
            );
            assert_eq!(result, expected);
        }
    }
}
