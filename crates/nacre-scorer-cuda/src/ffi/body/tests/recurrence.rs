use super::*;

#[test]
#[ignore = "requires a CUDA device and NVRTC"]
fn resident_kda_read_status() {
    const TEST: &str = "resident_kda_read_status";
    let Some(mut device) = device(TEST) else {
        return;
    };
    let mut state = RecurrentState::new(1, 1, 8).unwrap();
    let edge = 274_877_915_136;
    let mut cells = vec![0; 64];
    cells[..4].copy_from_slice(&[edge, edge + 1, -edge, -edge - 1]);
    let normalized = kda::Normalized {
        query: vec![P, 0, 0, 0, 0, 0, 0, 0],
        key: vec![0; 8],
    };
    let mut cpu = kda::HeadState::from_cells(8, cells.clone()).unwrap();
    let mut count = SaturationCounter::default();
    let expected = cpu
        .step(&normalized, &[0; 8], &[P; 8], 0, &mut count)
        .unwrap();
    assert_eq!(expected[..4], [M, M, -M, -M]);
    assert_eq!(count.count(), 2);

    let table = state
        .run_table(
            &[kda::Run {
                sequence: 0,
                rows: 0..1,
            }],
            1,
        )
        .unwrap();
    let (_, host) = device
        .body_recurrent(1, 1, &mut state, |body| {
            // Device recurrence stores each column contiguously.
            let columns = (0..8)
                .flat_map(|column| cells.as_chunks::<8>().0.iter().map(move |row| row[column]))
                .collect();
            let initial = body.upload_wide(columns)?;
            driver(
                "CUDA seeded resident recurrence",
                body.stream
                    .memcpy_dtod(&*initial, &mut body.host.state.as_mut().unwrap().recurrence),
            )?;
            let normalized = body.upload_wide([normalized.query, normalized.key].concat())?;
            let gates = body.upload_wide([&[P; 8][..], &[0]].concat())?;
            let value = body.rows(&[[0; 8]], 8)?;
            let table = body.upload_runs(table)?;
            let output = body.recurrent(&table, &normalized, &gates, &value, 8)?;
            body.download(&output)
        })
        .unwrap();
    assert_eq!(host.values, [expected]);
    assert_eq!(host.counts, [2]);

    for (word, message) in [
        (i32::MIN, "CUDA KDA recurrence overflow"),
        (0x7f7f_7f7f, "invalid CUDA KDA read"),
    ] {
        let mut state = RecurrentState::new(1, 1, 8).unwrap();
        let failure = device.body_recurrent(1, 1, &mut state, |body| {
            let encoded = vec![M, M + 1, -M, -M - 1, word, 0, 0, 0];
            let mut rows = Rows {
                values: body.upload(encoded)?,
                rows: 1,
                width: 8,
                uploaded: true,
                packed: None,
            };
            body.read_recurrent(&mut rows)?;
            body.download(&rows)
        });
        let Err(error) = failure else {
            panic!("failed reader published output")
        };
        assert_eq!(error.error, Error::Projection(message));
        assert!(error.error.is_local_failure());
        assert_eq!(error.error.vector_failure(), None);
        let before = device.transfer_counts();
        let failure: Result<((), _)> = device.body_recurrent(1, 1, &mut state, |_| {
            panic!("poisoned recurrence submitted work")
        });
        let Err(error) = failure else {
            panic!("poisoned recurrence advanced")
        };
        assert!(error.error.is_local_failure());
        assert_eq!(device.transfer_counts(), before);
    }

    resident_kda_context_endpoint(&mut device);
    println!(
        "\n{{\"test\":\"{TEST}\",\"clamps\":2,\"positions\":{}}}",
        nacre_scorer::T - 1
    );
}

fn resident_kda_context_endpoint(device: &mut Device) {
    const WIDTH: usize = 8;
    const SLAB: usize = 64;
    let normalized = kda::Normalized {
        key: vec![1 << 20, 0, 0, 0, 0, 0, 0, 0],
        query: vec![-P, 0, 0, 0, 0, 0, 0, 0],
    };
    let values = [[A, 0, 0, 0, 0, 0, 0, 0]; SLAB];
    let decay = [P; WIDTH];
    let beta = (P / 2) as u32;
    let mut cpu = kda::HeadState::new(WIDTH).unwrap();
    let mut gpu = RecurrentState::new(1, 1, WIDTH).unwrap();
    let positions = nacre_scorer::T - 1;
    for start in (0..positions).step_by(SLAB) {
        let rows = SLAB.min(positions - start);
        let table = gpu
            .run_table(
                &[kda::Run {
                    sequence: 0,
                    rows: 0..rows,
                }],
                rows,
            )
            .unwrap();
        let (_, host) = device
            .body_recurrent(rows, 1, &mut gpu, |body| {
                let table = body.upload_runs(table)?;
                let norm = body.upload_wide(
                    [normalized.query.repeat(rows), normalized.key.repeat(rows)].concat(),
                )?;
                let gates =
                    body.upload_wide([decay.repeat(rows), vec![i64::from(beta); rows]].concat())?;
                let x = body.rows(&values[..rows], WIDTH)?;
                let output = body.recurrent(&table, &norm, &gates, &x, WIDTH)?;
                body.download(&output)
            })
            .unwrap();
        for (row, (&actual_count, actual)) in host
            .counts
            .iter()
            .zip(host.values[0].as_chunks::<WIDTH>().0)
            .enumerate()
        {
            let mut count = SaturationCounter::default();
            let expected = cpu
                .step(&normalized, &values[row], &decay, beta, &mut count)
                .unwrap();
            assert_eq!(actual.as_slice(), expected, "position {}", start + row);
            assert_eq!(u128::from(actual_count), count.count());
        }
    }
    let recurrence = &gpu.storage.as_ref().unwrap().recurrence;
    let actual = device.stream.clone_dtoh(recurrence).unwrap();
    for (row, cells) in cpu.cells().as_chunks::<WIDTH>().0.iter().enumerate() {
        for (col, &cell) in cells.iter().enumerate() {
            assert_eq!(actual[col * WIDTH + row], cell);
        }
    }
}

pub(crate) type LayerTrace = Vec<(&'static str, Vec<i64>)>;

#[derive(Debug)]
pub(crate) struct ProjectionLaunch {
    pub(crate) path: KernelPath,
    pub(crate) rows: usize,
    pub(crate) groups: usize,
    pub(crate) words: usize,
    pub(crate) tokens: usize,
    pub(crate) grid: (u32, u32, u32),
    pub(crate) block: (u32, u32, u32),
}

pub(in crate::ffi::body) enum TraceEntry {
    Rows(&'static str, Vec<i32>),
    Wide(&'static str, Vec<i64>),
    Counts(&'static str, Vec<u64>),
    Packed(&'static str, Vec<u32>),
    Projection(ProjectionLaunch),
}

#[derive(Default)]
pub(crate) struct LayerCapture {
    pub(crate) values: LayerTrace,
    pub(crate) projections: Vec<ProjectionLaunch>,
}

thread_local! {
    static LAYER_TRACE: RefCell<Option<LayerCapture>> = const { RefCell::new(None) };
}

/// Observe the strict path in a separate pass. Diagnostic copies belong to
/// the same submission as their producer and are published only after it waits.
pub(crate) fn trace_layer<T>(run: impl FnOnce() -> T) -> (T, LayerCapture) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            LAYER_TRACE.with_borrow_mut(|trace| *trace = None);
        }
    }

    assert!(LAYER_TRACE.replace(Some(LayerCapture::default())).is_none());
    let _reset = Reset;
    let result = run();
    (result, LAYER_TRACE.take().unwrap())
}

thread_local! {
    static LAYER_INTERVALS: RefCell<Option<Vec<(BodyKernel, Duration)>>> = const { RefCell::new(None) };
}

pub(crate) fn layer_intervals<T>(run: impl FnOnce() -> T) -> (T, Vec<(&'static str, u128)>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            LAYER_INTERVALS.with_borrow_mut(|intervals| *intervals = None);
        }
    }

    assert!(LAYER_INTERVALS.replace(Some(Vec::new())).is_none());
    let _reset = Reset;
    let result = run();
    let intervals = LAYER_INTERVALS
        .take()
        .unwrap()
        .into_iter()
        .map(|(kernel, time)| (BODY_KERNEL_NAMES[kernel as usize], time.as_nanos()))
        .collect();
    (result, intervals)
}

pub(in crate::ffi::body) fn record_layer_interval(kernel: BodyKernel, time: Duration) {
    LAYER_INTERVALS.with_borrow_mut(|intervals| {
        if let Some(intervals) = intervals {
            intervals.push((kernel, time));
        }
    });
}

pub(in crate::ffi::body) fn publish_trace(entries: &mut Vec<TraceEntry>) {
    if entries.is_empty() {
        return;
    }
    LAYER_TRACE.with_borrow_mut(|trace| {
        let trace = trace.as_mut().unwrap();
        for entry in entries.drain(..) {
            let row = match entry {
                TraceEntry::Rows(name, values) => {
                    (name, values.into_iter().map(i64::from).collect())
                }
                TraceEntry::Wide(name, values) => (name, values),
                TraceEntry::Counts(name, values) => (
                    name,
                    values
                        .into_iter()
                        .map(|value| i64::try_from(value).unwrap())
                        .collect(),
                ),
                TraceEntry::Packed(name, values) => {
                    (name, values.into_iter().map(i64::from).collect())
                }
                TraceEntry::Projection(launch) => {
                    trace.projections.push(launch);
                    continue;
                }
            };
            trace.values.push(row);
        }
    });
}

pub(crate) fn trace_enabled() -> bool {
    LAYER_TRACE.with_borrow(Option::is_some)
}

fn trace_wide(
    stream: &Arc<CudaStream>,
    stats: &mut TransferCounts,
    entries: &mut Vec<TraceEntry>,
    name: &'static str,
    values: &CudaSlice<i64>,
) -> Result<()> {
    let mut dst = buffer(values.len())?;
    dst.resize(values.len(), i64::MIN);
    entries.push(TraceEntry::Wide(name, dst));
    let Some(TraceEntry::Wide(_, dst)) = entries.last_mut() else {
        unreachable!()
    };
    stats.download(stream, name, values, dst)
}

impl Body<'_> {
    pub(crate) fn trace_rows(&mut self, name: &'static str, rows: &Rows) -> Result<()> {
        if trace_enabled() {
            let mut dst = buffer(rows.values.len())?;
            dst.resize(rows.values.len(), i32::MIN);
            self.host.layer_trace.push(TraceEntry::Rows(name, dst));
            let Some(TraceEntry::Rows(_, dst)) = self.host.layer_trace.last_mut() else {
                unreachable!()
            };
            self.stats.download(self.stream, name, &*rows.values, dst)?;
        }
        Ok(())
    }

    pub(crate) fn trace_counts(&mut self, name: &'static str) -> Result<()> {
        if trace_enabled() {
            let counts = self.counters.slice(self.count_rows.clone());
            let mut dst = buffer(self.count_rows.len())?;
            dst.resize(self.count_rows.len(), u64::MAX);
            self.host.layer_trace.push(TraceEntry::Counts(name, dst));
            let Some(TraceEntry::Counts(_, dst)) = self.host.layer_trace.last_mut() else {
                unreachable!()
            };
            self.stats.download(self.stream, name, &counts, dst)?;
        }
        Ok(())
    }

    pub(in crate::ffi::body) fn trace_packed(
        &mut self,
        name: &'static str,
        values: &CudaSlice<u32>,
    ) -> Result<()> {
        if trace_enabled() {
            let mut dst = buffer(values.len())?;
            dst.resize(values.len(), u32::MAX);
            self.host.layer_trace.push(TraceEntry::Packed(name, dst));
            let Some(TraceEntry::Packed(_, dst)) = self.host.layer_trace.last_mut() else {
                unreachable!()
            };
            self.stats.download(self.stream, name, values, dst)?;
        }
        Ok(())
    }

    pub(in crate::ffi::body) fn trace_projection(&mut self, launch: ProjectionLaunch) {
        if trace_enabled() {
            self.host.layer_trace.push(TraceEntry::Projection(launch));
        }
    }

    pub(crate) fn trace_wide(&mut self, name: &'static str, value: &CudaSlice<i64>) -> Result<()> {
        if trace_enabled() {
            trace_wide(
                self.stream,
                self.stats,
                &mut self.host.layer_trace,
                name,
                value,
            )?;
        }
        Ok(())
    }

    pub(crate) fn trace_recurrent_state(&mut self) -> Result<()> {
        if !trace_enabled() {
            return Ok(());
        }
        let state = self.host.state.as_ref().unwrap();
        let history = state.convolution.as_ref().unwrap();
        trace_wide(
            self.stream,
            self.stats,
            &mut self.host.layer_trace,
            "kda.state",
            &state.recurrence,
        )?;
        let mut dst = buffer(history.len())?;
        dst.resize(history.len(), i32::MIN);
        self.host
            .layer_trace
            .push(TraceEntry::Rows("kda.history", dst));
        let Some(TraceEntry::Rows(_, dst)) = self.host.layer_trace.last_mut() else {
            unreachable!()
        };
        self.stats
            .download(self.stream, "kda.history", history, dst)
    }
}

pub(crate) fn check_full_linear_snapshots(cuda: bool) {
    super::check_authenticated_expert_snapshots(cuda, true);
}

pub(super) fn seed_linear_layers(weights: &mut nacre_model::Weights) {
    let width = weights.config().h;
    let channels = weights.config().c;
    for layer in [0, 1] {
        let prefix = format!("layers.{layer}");
        for site in ["attn", "ffn"] {
            weights
                .tensor_mut(&format!("{prefix}.hc_{site}_fn"))
                .unwrap()[..2]
                .copy_from_slice(&[0.5, -0.25]);
            weights
                .tensor_mut(&format!("{prefix}.hc_{site}_scale"))
                .unwrap()
                .copy_from_slice(&[1.0, 0.75, 0.5]);
        }
        for name in ["input_layernorm.weight", "post_attention_layernorm.weight"] {
            weights
                .tensor_mut(&format!("{prefix}.{name}"))
                .unwrap()
                .fill(1.0);
        }
        let attention = format!("{prefix}.self_attn");
        for (index, branch) in ["q", "k", "v"].into_iter().enumerate() {
            let qkv = weights
                .tensor_mut(&format!("{attention}.{branch}_proj.weight"))
                .unwrap();
            qkv[..2].copy_from_slice(&[1.0, 0.25]);
            qkv[width..width + 2].copy_from_slice(&[-0.5, 0.75]);
            weights
                .tensor_mut(&format!("{attention}.{branch}_conv1d.weight"))
                .unwrap()[..8]
                .copy_from_slice(&[0.125, -0.25, 0.5, 1.0, 0.0, 0.5, 0.25, 1.0]);
            weights.tensor_mut(&format!("{attention}.dt_bias")).unwrap()[index] = -0.25;
        }
        for (name, coefficient) in [
            ("f_a_proj.weight", 0.5),
            ("f_b_proj.weight", -0.25),
            ("b_proj.weight", 0.75),
            ("g_a_proj.weight", -0.5),
            ("g_b_proj.weight", 0.25),
            ("o_proj.weight", 1.0),
        ] {
            weights.tensor_mut(&format!("{attention}.{name}")).unwrap()[0] = coefficient;
        }
        weights
            .tensor_mut(&format!("{attention}.o_norm.weight"))
            .unwrap()[..channels]
            .fill(1.0);
        weights.tensor_mut(&format!("{attention}.A_log")).unwrap()[0] = -2.0;
    }
    for (prefix, amplitude) in [("layers.0.mlp", 1.0), ("layers.1.mlp.shared_experts", 0.5)] {
        for branch in ["gate_proj", "up_proj", "down_proj"] {
            weights
                .tensor_mut(&format!("{prefix}.{branch}.weight"))
                .unwrap()[0] = amplitude;
        }
    }
}
