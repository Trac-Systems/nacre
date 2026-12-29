use nacre_host::{Budget, Request};
use nacre_randomx::{Cache, Dataset, Vm};
use std::ffi::{c_int, c_void};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

const FIXTURE: &str = include_str!("fixtures/known-answers.tsv");

struct Vector {
    key: [u8; 32],
    input: Vec<u8>,
    output: [u8; 32],
}

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vector(row: &str) -> Vector {
    let columns: Vec<_> = row.split('\t').collect();
    assert_eq!(columns.len(), 3);
    Vector {
        key: hex(columns[0]).try_into().unwrap(),
        input: hex(columns[1]),
        output: hex(columns[2]).try_into().unwrap(),
    }
}

fn vectors() -> Vec<Vector> {
    FIXTURE
        .lines()
        .filter(|row| !row.starts_with('#'))
        .map(vector)
        .collect()
}

#[test]
fn matches_every_nacre_known_answer_and_differs_from_stock() {
    let stock = vector(
        FIXTURE
            .lines()
            .find_map(|row| row.strip_prefix("# stock\t"))
            .unwrap(),
    );
    let rows = vectors();
    assert_eq!(rows.len(), 6);
    let mut compared_stock = false;
    for group in rows.chunk_by(|a, b| a.key == b.key) {
        let cache = Cache::new(&group[0].key).unwrap();
        let mut vm = Vm::light(&cache).unwrap();
        for row in group {
            let actual = vm.hash(&row.input).unwrap();
            assert_eq!(actual, row.output);
            if stock.key == row.key && stock.input == row.input {
                assert_ne!(actual, stock.output);
                compared_stock = true;
            }
        }
    }
    assert!(compared_stock);
}

#[test]
fn repeated_hashes_in_different_orders_from_two_threads() {
    let rows = vectors();
    let rows = &rows[..3];
    let cache = &Cache::new(&rows[0].key).unwrap();
    let barrier = &Barrier::new(2);
    thread::scope(|scope| {
        for order in [[0, 1, 2, 1, 0], [2, 1, 0, 1, 2]] {
            scope.spawn(move || {
                barrier.wait();
                let mut vm = Vm::light(cache).unwrap();
                for index in order {
                    let row = &rows[index];
                    assert_eq!(vm.hash(&row.input).unwrap(), row.output);
                }
            });
        }
    });
}

#[test]
#[allow(unsafe_code)]
fn win_restores_host_floating_point_environment() {
    struct Call<'a, 'work> {
        vm: &'a mut Vm<'work>,
        row: &'a Vector,
    }
    unsafe extern "C" fn hash(context: *mut c_void) -> bool {
        // SAFETY: The caller passes a live Call exclusively for this call.
        let call = unsafe { &mut *context.cast::<Call<'_, '_>>() };
        call.vm.hash(&call.row.input) == Ok(call.row.output)
    }
    unsafe extern "C" {
        fn nacre_rx_test_fenv(
            upward: bool,
            hash: unsafe extern "C" fn(*mut c_void) -> bool,
            context: *mut c_void,
        ) -> c_int;
    }

    let rows = &vectors()[..3];
    let cache = &Cache::new(&rows[0].key).unwrap();
    let barrier = &Barrier::new(2);
    thread::scope(|scope| {
        let threads = [false, true].map(|upward| {
            scope.spawn(move || {
                barrier.wait();
                let mut vm = Vm::light(cache).unwrap();
                for row in rows {
                    let mut call = Call {
                        vm: &mut vm,
                        row,
                    };
                    // SAFETY: The helper invokes hash synchronously, on this thread.
                    let status = unsafe {
                        nacre_rx_test_fenv(upward, hash, (&mut call as *mut Call<'_, '_>).cast())
                    };
                    eprintln!(
                        "fenv upward={upward}, {} input bytes, expected status 0, observed {status}",
                        row.input.len()
                    );
                    assert_eq!(status, 0);
                }
            })
        });
        threads
            .into_iter()
            .for_each(|thread| thread.join().unwrap());
    });
}

#[test]
fn win_randomx_memory_admission_boundaries() {
    use nacre_host::Capacity;
    use std::io::ErrorKind;

    let available = Arc::new(AtomicU64::new(0));
    let limit = Arc::new(AtomicU64::new(0));
    let budget = Budget::new({
        let (available, limit) = (Arc::clone(&available), Arc::clone(&limit));
        move || {
            Ok(Capacity {
                parallelism: NonZeroUsize::new(2).unwrap(),
                available_bytes: available.load(Ordering::Relaxed),
                byte_limit: limit.load(Ordering::Relaxed),
            })
        }
    });
    let request = Request {
        fixed_bytes: Dataset::memory_bytes(),
        setup_bytes: Cache::MEMORY_BYTES,
        workers: NonZeroUsize::new(1).unwrap(),
        max_buffers: 1,
        bytes_per_buffer: Vm::MEMORY_BYTES,
    };
    let demand = request.fixed_bytes + request.setup_bytes.max(request.bytes_per_buffer);
    for bound in ["available", "ceiling"] {
        for existing in [false, true] {
            let committed = u64::from(existing) * demand;
            available.store(u64::MAX, Ordering::Relaxed);
            limit.store(u64::MAX, Ordering::Relaxed);
            let held = existing.then(|| budget.try_reserve(&request).unwrap().unwrap());
            let varying = if bound == "available" {
                &available
            } else {
                &limit
            };
            let needed = committed + demand;
            for supply in [needed - 1, needed, needed + 1] {
                varying.store(supply, Ordering::Relaxed);
                let actual = budget
                    .try_reserve_with_status(&request)
                    .unwrap()
                    .map(|charge| (charge.bytes(), charge.workers(), charge.buffers()));
                let expected = if supply < needed {
                    Err(ErrorKind::OutOfMemory)
                } else {
                    Ok((demand, 1, 1))
                };
                eprintln!(
                    "{bound} {supply} bytes, {committed} pending bytes, expected {expected:?}, observed {actual:?}"
                );
                assert_eq!(actual, expected);
            }
            drop(held);
            varying.store(demand, Ordering::Relaxed);
            assert_eq!(
                budget.try_reserve(&request).unwrap().unwrap().bytes(),
                demand
            );
        }
    }

    #[cfg(windows)]
    dimensional_dataset_boundaries();
}

#[cfg(windows)]
fn dimensional_dataset_boundaries() {
    use nacre_host::windows::capacity::MemoryBytes;
    use std::io::ErrorKind::OutOfMemory;

    let dataset = Dataset::memory_bytes();
    let request = Request {
        fixed_bytes: dataset,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 0,
        bytes_per_buffer: 0,
    };
    for bound in ["commit", "physical", "address space"] {
        for bytes in [dataset - 1, dataset, dataset + 1] {
            let budget = Budget::new_with_memory(move || {
                Ok((
                    MemoryBytes {
                        physical: if bound == "physical" { bytes } else { u64::MAX },
                        commit: if bound == "commit" { bytes } else { u64::MAX },
                        address_space: if bound == "address space" {
                            bytes
                        } else {
                            u64::MAX
                        },
                    },
                    NonZeroUsize::MIN,
                    u64::MAX,
                ))
            });
            let expected = if bytes < dataset {
                Err(OutOfMemory)
            } else {
                Ok(dataset)
            };
            for _ in 0..2 {
                let observed = budget
                    .try_reserve_with_status(&request)
                    .unwrap()
                    .map(|r| r.bytes());
                eprintln!(
                    "dataset {bound} {bytes} bytes, expected {expected:?}, observed {observed:?}"
                );
                assert_eq!(observed, expected);
            }
        }
    }
}

#[test]
fn win_dataset_cancellation_before_and_after_first_range() {
    use std::cell::Cell;

    let cache = Cache::new(&vectors()[0].key).unwrap();
    let workers = NonZeroUsize::new(1).unwrap();
    // Calls before allocation, before the first range and after its completion.
    for permitted_checks in [0, 1, 2] {
        let checks = Cell::new(0);
        let initialized = AtomicU64::new(0);
        let result = Dataset::new_while_with_progress(
            &cache,
            workers,
            || {
                let prior = checks.get();
                checks.set(prior + 1);
                prior < permitted_checks
            },
            |bytes| {
                initialized.fetch_add(bytes, Ordering::Relaxed);
            },
        );
        let expected = if permitted_checks == 2 { 4 * 64 } else { 0 };
        let observed = initialized.load(Ordering::Relaxed);
        eprintln!(
            "after {permitted_checks} permitted polls, expected cancellation and {expected} initialized bytes, observed {} and {observed}",
            matches!(result, Ok(None))
        );
        assert!(result.unwrap().is_none());
        assert_eq!(checks.get(), permitted_checks + 1);
        assert_eq!(observed, expected);
    }
}

#[test]
#[ignore = "initializes the ~2 GiB full-memory dataset"]
fn full_and_light_match_known_answers() {
    let rows = vectors();
    assert_eq!(rows.len(), 6);
    let dataset_bytes = Dataset::memory_bytes();
    assert_eq!(dataset_bytes, 2_181_038_016);
    let workers = NonZeroUsize::new(4).unwrap();
    let slots = NonZeroUsize::new(workers.get() + 1).unwrap();
    let byte_limit = dataset_bytes + Vm::MEMORY_BYTES;
    let available = Arc::new(AtomicU64::new(byte_limit));
    let measure = {
        let available = Arc::clone(&available);
        move || available.load(Ordering::Relaxed)
    };
    #[cfg(windows)]
    let budget = Budget::new_with_memory(move || {
        use nacre_host::windows::capacity::MemoryBytes;
        let available = measure();
        Ok((
            MemoryBytes {
                physical: available,
                commit: available,
                address_space: available,
            },
            slots,
            byte_limit,
        ))
    });
    #[cfg(not(windows))]
    let budget = Budget::new(move || {
        Ok(nacre_host::Capacity {
            parallelism: slots,
            available_bytes: measure(),
            byte_limit,
        })
    });
    let dataset_request = Request {
        fixed_bytes: dataset_bytes,
        setup_bytes: 0,
        workers,
        max_buffers: 0,
        bytes_per_buffer: 0,
    };
    let vm_request = Request {
        fixed_bytes: 0,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 1,
        bytes_per_buffer: Vm::MEMORY_BYTES,
    };
    for rows in rows.chunk_by(|a, b| a.key == b.key) {
        let started = Instant::now();
        let cache = Cache::new(&rows[0].key).unwrap();
        let cache_time = started.elapsed();

        let started = Instant::now();
        available.store(byte_limit, Ordering::Relaxed);
        let dataset_charge = budget.try_reserve(&dataset_request).unwrap().unwrap();
        let dataset = Dataset::new_while_reserved(&cache, workers, || true, &dataset_charge)
            .unwrap()
            .unwrap();
        let dataset_time = started.elapsed();
        // Only a fully credited dataset can admit the VM at the exact limit.
        for bytes in [Vm::MEMORY_BYTES - 1, Vm::MEMORY_BYTES, Vm::MEMORY_BYTES + 1] {
            available.store(bytes, Ordering::Relaxed);
            let observed = budget.try_reserve(&vm_request).unwrap().is_some();
            eprintln!(
                "after crediting {dataset_bytes} dataset bytes, VM at {bytes} bytes: {observed}"
            );
            assert_eq!(observed, bytes >= Vm::MEMORY_BYTES);
        }
        available.store(Vm::MEMORY_BYTES, Ordering::Relaxed);
        let mut light = Vm::light(&cache).unwrap();
        let mut full =
            Vm::full_reserved(&dataset, budget.try_reserve(&vm_request).unwrap().unwrap()).unwrap();
        let mut light_times = Vec::new();
        let mut full_times = Vec::new();
        for row in rows {
            let started = Instant::now();
            let light_hash = light.hash(&row.input).unwrap();
            light_times.push(started.elapsed());
            let started = Instant::now();
            let full_hash = full.hash(&row.input).unwrap();
            full_times.push(started.elapsed());
            assert_eq!(light_hash, row.output);
            assert_eq!(full_hash, row.output);
        }
        eprintln!(
            "cache {cache_time:?}, dataset (4 workers) {dataset_time:?}, \
             light hashes {light_times:?}, full hashes {full_times:?}"
        );
        drop(full);
        drop(dataset);
        drop(dataset_charge);
        available.store(byte_limit, Ordering::Relaxed);
        let recovered = budget.try_reserve(&dataset_request).unwrap().unwrap();
        assert_eq!(recovered.bytes(), dataset_bytes);
        assert!(budget.try_reserve(&vm_request).unwrap().is_some());
    }
    eprintln!(
        "full and light hashes matched all {} known answers",
        rows.len()
    );
}
