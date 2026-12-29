use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::Instant;

use nacre_model::{Config, GrowthAxis, Profile, Weights};
use nacre_scorer::T;
use nacre_scorer::arithmetic::ACTIVATION_MAX;
use nacre_scorer::weights::{DOT_DIVISOR, QuantizedMatrix, WEIGHT_MAX};
use nacre_scorer::{A, Answer, Case, Scorer, Sequence, V, Vector, rn, sat};
use nacre_store::{Geometry, Manifest, Patch, Point, Release, Store};

use super::*;

mod resident_head;

// Independent logical-order dots for the serial linear layer control.
struct LinearLayerCpuOracle;

impl Projector for LinearLayerCpuOracle {
    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        let width = weights.group_width();
        let (codes, peaks) = quantize_activations(input, width)?;
        let mut values = Vec::with_capacity(weights.rows);
        let mut saturations = 0;
        for row in 0..weights.rows {
            let groups = weights
                .row_segments(row)?
                .flat_map(|segment| segment.codes.chunks_exact(width).zip(segment.scales));
            let mut sum = 0i128;
            for (((weights, &scale), activations), &peak) in
                groups.zip(codes.chunks_exact(width)).zip(&peaks)
            {
                let dot = weights
                    .iter()
                    .zip(activations)
                    .map(|(&w, &a)| i32::from(w) * i32::from(a))
                    .sum::<i32>();
                sum += i128::from(dot) * i128::from(scale) * i128::from(peak);
            }
            let [value, clamped] = width_oracle_finish(sum);
            values.push(value);
            saturations += clamped as u64;
        }
        Ok(ProjectionOutput {
            values,
            saturations,
        })
    }

    fn projection_fallback(&self, _: ProjectionWeights<'_>, error: &Error) -> Result<()> {
        Err(error.clone())
    }
}

#[test]
fn linear_layer_cpu_reference() {
    use nacre_model::{AttentionKind, FeedForward};
    use nacre_scorer::weights::{FallbackCounts, count_fallbacks};
    use nacre_scorer::{ScoredLoss, token_loss};

    let jobs = tile_jobs();
    let mut baseline = None;
    for (version, snapshot) in ["original", "patch", "rollback", "reopen"]
        .into_iter()
        .zip(tile_snapshots())
    {
        let oracle = Scorer::with_shared_quantized(snapshot.clone(), LinearLayerCpuOracle);
        let cpu = Scorer::with_shared_quantized(snapshot, GroupProjector);
        let mut expected = Vec::new();
        let mut target_ticks = Vec::new();
        let start = Instant::now();
        let ((), fallback) = count_fallbacks(|| {
            for (sequence, job) in jobs.iter().enumerate() {
                let mut reference = oracle.session().unwrap();
                let mut actual = cpu.session().unwrap();
                let mut ticks = Vec::new();
                for (position, ids) in job.ids.windows(2).enumerate() {
                    let hidden = reference.push_hidden(ids[0]).unwrap();
                    let got = actual.push_hidden(ids[0]).unwrap();
                    assert_eq!(
                        got, hidden,
                        "{version} sequence {sequence} position {position}"
                    );
                    let tick = (position + 1 >= job.first as usize).then(|| {
                        let logits = reference.logits_for(&hidden).unwrap();
                        assert_eq!(
                            actual.logits_for(&got).unwrap(),
                            logits,
                            "{version} sequence {sequence} position {position} logits"
                        );
                        token_loss(&logits, ids[1]).unwrap()
                    });
                    assert_eq!(
                        actual.diagnostics(),
                        reference.diagnostics(),
                        "{version} sequence {sequence} position {position} saturations"
                    );
                    ticks.push(tick);
                }
                expected.push(ScoredLoss {
                    loss: ticks.iter().flatten().sum(),
                    saturations: *reference.diagnostics(),
                });
                target_ticks.push(ticks);
            }
        });
        let elapsed = start.elapsed();
        assert_eq!(fallback, FallbackCounts::default());

        assert_eq!(cpu.score_prefill(&jobs, 2).unwrap(), expected);
        let (reordered, stages) = cpu
            .score_prefill_profiled(&[jobs[1].clone(), jobs[0].clone()], 1)
            .unwrap();
        assert_eq!(reordered, [expected[1], expected[0]]);
        assert_eq!(stages.fallbacks, FallbackCounts::default());
        let mut dense = 0;
        let mut routed = 0;
        for (index, layer) in cpu.config().layers.iter().enumerate() {
            if layer.bypass || layer.attention != AttentionKind::Linear {
                continue;
            }
            let routes = &stages.layers[index].routes;
            match &layer.feed_forward {
                FeedForward::Dense { .. } => {
                    assert!(routes.is_empty());
                    dense += 1;
                }
                FeedForward::Moe { slots, .. } => {
                    let positions = jobs.iter().map(|job| job.ids.len() - 1).sum::<usize>();
                    assert_eq!(routes.values().sum::<u64>(), 8 * positions as u64);
                    assert!(
                        routes
                            .keys()
                            .all(|id| slots.iter().any(|slot| slot.enabled && slot.id == *id))
                    );
                    routed += 1;
                }
            }
        }
        assert!(dense > 0 && routed > 0);
        match version {
            "original" => baseline = Some(target_ticks.clone()),
            "patch" => assert_ne!(baseline.as_ref().unwrap(), &target_ticks),
            _ => assert_eq!(baseline.as_ref().unwrap(), &target_ticks),
        }
        println!(
            "P70MU CPU {version} dense_layers={dense} routed_layers={routed} target_ticks={target_ticks:?} elapsed={elapsed:?} real_device_work=0"
        );
    }
}

#[path = "tests/linear.rs"]
mod linear;

#[test]
fn pilot_metal_linear_layer() -> Result<()> {
    linear::device_gate()
}

fn metal_device_or_skip(test: &str) -> bool {
    if ffi::has_device() {
        return true;
    }
    println!(r#"{{"test":"{test}","status":"skip","reason":"no Metal device available"}}"#);
    false
}

// Rust mirror of projection.metal, deliberately using the same unsigned
// 64-bit operations rather than i128 until the independent comparison.
#[derive(Clone, Copy, Debug, Default)]
struct Wide {
    lo: u64,
    hi: u64,
}

impl Wide {
    fn add(self, b: Self) -> Self {
        let lo = self.lo.wrapping_add(b.lo);
        Self {
            lo,
            hi: self
                .hi
                .wrapping_add(b.hi)
                .wrapping_add(u64::from(lo < self.lo)),
        }
    }

    fn negate(self) -> Self {
        let lo = 0u64.wrapping_sub(self.lo);
        Self {
            lo,
            hi: (!self.hi).wrapping_add(u64::from(lo == 0)),
        }
    }

    fn product(d: i32, m: u32, s: u32) -> Self {
        let a = u64::from(d.unsigned_abs()) * u64::from(m);
        let low = (a & 0xffff_ffff) * u64::from(s);
        let high = (a >> 32) * u64::from(s);
        let lo = low.wrapping_add(high << 32);
        let result = Self {
            lo,
            hi: (high >> 32) + u64::from(lo < low),
        };
        if d < 0 { result.negate() } else { result }
    }

    fn rounded(self) -> (i32, u64) {
        let divisor = DOT_DIVISOR as u64;
        let limit = ACTIVATION_MAX as u64;
        let negative = self.hi >> 63 != 0;
        let magnitude = if negative { self.negate() } else { self };
        if magnitude.hi != 0 || magnitude.lo > divisor * limit + divisor / 2 {
            return (
                if negative {
                    -ACTIVATION_MAX
                } else {
                    ACTIVATION_MAX
                },
                1,
            );
        }
        let mut quotient = magnitude.lo / divisor;
        let remainder = magnitude.lo - quotient * divisor;
        if remainder > divisor - remainder
            || (remainder == divisor - remainder && quotient & 1 != 0)
        {
            quotient += 1;
        }
        (
            if negative {
                -(quotient as i32)
            } else {
                quotient as i32
            },
            0,
        )
    }

    fn as_i128(self) -> i128 {
        ((self.hi as u128) << 64 | self.lo as u128) as i128
    }

    fn from_i128(value: i128) -> Self {
        Self {
            lo: value as u64,
            hi: ((value as u128) >> 64) as u64,
        }
    }
}

fn assert_rounded(wide: Wide, exact: i128) {
    let rounded = rn(exact, DOT_DIVISOR).unwrap();
    assert_eq!(wide.as_i128(), exact);
    assert_eq!(
        wide.rounded(),
        (
            sat(rounded),
            u64::from(rounded.unsigned_abs() > ACTIVATION_MAX as u128)
        )
    );
}

fn random(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

#[test]
fn embedded_source() {
    assert!(MSL_SOURCE.contains("kernel void project_groups("));
    assert!(MSL_SOURCE.contains("ulong lo;"));
    assert!(MSL_SOURCE.contains("ulong hi;"));
    assert!(MSL_SOURCE.contains(&format!("{DOT_DIVISOR}ul")));
    assert!(MSL_SOURCE.contains(&format!("{ACTIVATION_MAX}ul")));
    assert!(MSL_SOURCE.contains("round_and_saturate(projection_sum(sum, mode))"));
}

#[test]
fn two_limb_products_and_sums() {
    let d_max = 64 * 127 * 127;
    let m_max = ACTIVATION_MAX as u32;
    for d in [-d_max, -16129, -1, 0, 1, 16129, d_max] {
        for m in [0, 1, 255, 65_536, m_max - 1, m_max] {
            for s in [0, 1, 254, 4_194_304, WEIGHT_MAX - 1, WEIGHT_MAX] {
                let expected = i128::from(d) * i128::from(m) * i128::from(s);
                let term = Wide::product(d, m, s);
                assert_rounded(term, expected);
                assert_eq!(term.negate().as_i128(), -expected);
                assert_rounded(term.add(term.negate()), 0);
            }
        }
    }
    let maximum = Wide::product(d_max, m_max, WEIGHT_MAX);
    let mut total = Wide::default();
    let mut exact = 0;
    // Maximum legal column count and maximal same-sign partial sums.
    for _ in 0..T / 64 {
        total = total.add(maximum);
        exact += maximum.as_i128();
        assert_eq!(total.as_i128(), exact);
    }
    assert_rounded(total, exact);
    for _ in 0..T / 64 {
        total = total.add(maximum.negate());
        exact -= maximum.as_i128();
        assert_eq!(total.as_i128(), exact);
    }
    assert_rounded(total, 0);

    let mut state = 0x7f12_8245;
    for _ in 0..32 {
        let mut total = Wide::default();
        let mut exact = 0;
        for _ in 0..4096 {
            let d = (random(&mut state) % (2 * d_max as u32 + 1)) as i32 - d_max;
            let m = random(&mut state) % (m_max + 1);
            let s = random(&mut state) % (WEIGHT_MAX + 1);
            let expected = i128::from(d) * i128::from(m) * i128::from(s);
            let term = Wide::product(d, m, s);
            assert_eq!(term.as_i128(), expected);
            total = total.add(term);
            exact += expected;
            assert_eq!(total.as_i128(), exact);
        }
        assert_rounded(total, exact);
    }
}

#[test]
fn two_limb_rounding_and_saturation_boundaries() {
    let divisor = DOT_DIVISOR as i128;
    for quotient in [
        0,
        1,
        2,
        3,
        5,
        6,
        65_535,
        ACTIVATION_MAX as i128 - 1,
        ACTIVATION_MAX as i128,
        ACTIVATION_MAX as i128 + 1,
    ] {
        for remainder in [
            0,
            1,
            divisor / 2 - 1,
            divisor / 2,
            divisor / 2 + 1,
            divisor - 1,
        ] {
            let magnitude = quotient * divisor + remainder;
            for signed in [magnitude, -magnitude] {
                assert_rounded(Wide::from_i128(signed), signed);
            }
        }
    }
    for signed in [i128::from(u64::MAX), 1i128 << 64, 1i128 << 85] {
        assert_rounded(Wide::from_i128(signed), signed);
        assert_rounded(Wide::from_i128(-signed), -signed);
    }
    for s in [4_194_304, 4_194_305] {
        let term = Wide::product(16129, 1, s);
        let exact = 2 * 16129 * i128::from(s);
        assert_rounded(term.add(term), exact);
        assert_rounded(term.negate().add(term.negate()), -exact);
    }
    let mut state = 0x36d2_7718;
    for _ in 0..20_000 {
        let limb = u64::from(random(&mut state)) << 32 | u64::from(random(&mut state));
        for signed in [i128::from(limb), -i128::from(limb)] {
            assert_rounded(Wide::from_i128(signed), signed);
        }
    }
}

fn standalone(name: &str, rows: usize, columns: usize, values: &[f32]) -> QuantizedMatrix {
    QuantizedMatrix::with_profile(
        Profile::NacreTiny,
        name,
        Geometry::linear(&[rows, columns]).unwrap(),
        values,
    )
    .unwrap()
}

#[test]
fn physical_upload_layout_matches_store_geometry() {
    let linear = Geometry::linear(&[1367, 48]).unwrap();
    let tiled = Geometry::tiled_bands(2).unwrap();
    let grown = Geometry::tiled_columns(2, 768).unwrap();
    for (profile, name, geometry, expected_width) in [
        (Profile::NacreTiny, "fixture.down_proj.weight", linear, 16),
        (Profile::Nacre, "embed_tokens.weight", tiled, 64),
        (Profile::Nacre, "embed_tokens.weight", grown, 64),
    ] {
        let rows = geometry.shape()[0];
        let columns = geometry.shape()[1];
        let values = vec![0.25; rows * columns];
        let fixture =
            QuantizedMatrix::with_profile(profile, name, geometry.clone(), &values).unwrap();
        let view = fixture.projection();
        assert!(view.model_hash().is_none());
        let layout = Layout::from_blocks(view.blocks()).unwrap();
        assert_eq!(
            layout,
            Layout {
                rows,
                columns,
                width: expected_width,
                address: match geometry.vocabulary_format() {
                    None => AddressLayout::Linear,
                    Some(1) => AddressLayout::RowBand,
                    Some(2) => AddressLayout::ColumnBand,
                    _ => unreachable!(),
                },
            }
        );
        // Check the kernel's physical index formula for every logical group,
        // including the linear split row and both sides of physical tile boundaries.
        for row in 0..rows {
            for column in (0..columns).step_by(layout.width) {
                let offset = match layout.address {
                    AddressLayout::Linear => row * columns + column,
                    AddressLayout::RowBand => {
                        let tile = row / 256 * (columns / 256) + column / 256;
                        tile * 65_536 + (row % 256) * 256 + column % 256
                    }
                    AddressLayout::ColumnBand => {
                        let tile = column / 256 * (rows / 256) + row / 256;
                        tile * 65_536 + (row % 256) * 256 + column % 256
                    }
                };
                let (chunk, local) = geometry.locate((row * columns + column) as u128).unwrap();
                assert_eq!(offset, chunk * CHUNK_ELEMENTS + local);
                assert!(local.is_multiple_of(layout.width));
                assert_eq!(
                    offset >> layout.width.trailing_zeros(),
                    chunk * (CHUNK_ELEMENTS / layout.width) + local / layout.width
                );
                assert!(local + layout.width <= view.blocks()[chunk].codes().len());
            }
        }
    }
}

fn strict_matrix(device: &ffi::Device, view: ProjectionWeights<'_>) -> ffi::Matrix {
    let blocks = view.blocks();
    device.upload(blocks, None).unwrap()
}

fn compare_batch(
    device: &ffi::Device,
    matrix: &ffi::Matrix,
    view: ProjectionWeights<'_>,
    inputs: &[&[i32]],
) -> Vec<ProjectionOutput> {
    let expected = inputs
        .iter()
        .map(|input| GroupProjector.project(view, input).unwrap())
        .collect::<Vec<_>>();
    let actual = project_resident(device, matrix, view, inputs).unwrap();
    assert_eq!(
        actual,
        expected,
        "{} rows {}..{}, columns {}, group {}",
        view.name,
        view.first_row,
        view.first_row + view.rows,
        view.columns,
        view.group_width()
    );
    actual
}

#[test]
#[ignore = "needs a Metal device"]
fn randomized_projection_and_batch_equality() {
    if !metal_device_or_skip("randomized_projection_and_batch_equality") {
        return;
    }
    let device = ffi::Device::new().unwrap();
    let mut state = 0x1234_5678;
    // All supported short group lengths, all aligned lengths up to 4096
    // for the 64-wide rule, plus the 16-wide growth rule (including 48).
    let normal = [1, 2, 4, 8, 16, 32]
        .into_iter()
        .chain((64..=4096).step_by(64))
        .map(|n| ("fixture.weight", n));
    let down = [16, 32, 48, 80, 112, 256, 896, 2032, 4080, 4096]
        .into_iter()
        .map(|n| ("fixture.down_proj.weight", n));
    for (name, columns) in normal.chain(down) {
        let rows = 3 + (random(&mut state) % 35) as usize;
        let width = if name.ends_with("down_proj.weight") {
            16
        } else {
            columns.min(64)
        };
        let mut values = vec![0.0; rows * columns];
        for row in values.chunks_exact_mut(columns).skip(1) {
            for group in row.chunks_exact_mut(width) {
                if random(&mut state).is_multiple_of(5) {
                    continue;
                }
                for weight in group {
                    let bits = random(&mut state);
                    *weight = match bits % 8 {
                        0 => 16.0,
                        1 => -16.0,
                        2 => 0.0,
                        3 => -0.0,
                        _ => f32::from_bits((bits & 0x807f_ffff) | 0x3e00_0000),
                    };
                }
            }
        }
        let matrix = standalone(name, rows, columns, &values);
        let view = matrix.projection();
        let resident = strict_matrix(&device, view);
        let input = (0..columns)
            .map(|i| {
                let raw = random(&mut state);
                if i / width % 7 == 6 {
                    0
                } else {
                    match raw % 7 {
                        0 => ACTIVATION_MAX,
                        1 => -ACTIVATION_MAX,
                        2 => 0,
                        _ => (raw % (2 * ACTIVATION_MAX as u32 + 1)) as i32 - ACTIVATION_MAX,
                    }
                }
            })
            .collect::<Vec<_>>();
        let positive = vec![ACTIVATION_MAX; columns];
        let negative = vec![-ACTIVATION_MAX; columns];
        let zero = vec![0; columns];
        let inputs = [&input[..], &positive, &negative, &zero];
        let batched = compare_batch(&device, &resident, view, &inputs);
        for (one, expected) in inputs.iter().zip(batched) {
            let actual = project_resident(&device, &resident, view, &[*one]).unwrap();
            assert_eq!(actual, [expected]);
        }
        let mut subrange = view;
        subrange.first_row = 1;
        subrange.rows = rows - 2;
        compare_batch(&device, &resident, subrange, &inputs[..2]);
    }
}

#[test]
#[ignore = "needs a Metal device"]
fn exact_ties_carries_and_saturation() {
    if !metal_device_or_skip("exact_ties_carries_and_saturation") {
        return;
    }
    let device = ffi::Device::new().unwrap();
    check_exact_ties_carries_and_saturation(&device);
}

fn check_exact_ties_carries_and_saturation(device: &ffi::Device) {
    // Odd/even half ties for both signs, exact (unsaturated) limits, and
    // genuine saturation distinguished from merely returning a limit.
    let single = standalone("fixture.weight", 3, 1, &[0.5, 1.0, 16.0]);
    let view = single.projection();
    let resident = strict_matrix(device, view);
    let cases = [
        [1],
        [3],
        [5],
        [7],
        [-1],
        [-3],
        [-5],
        [-7],
        [ACTIVATION_MAX],
        [-ACTIVATION_MAX],
    ];
    let inputs = cases
        .iter()
        .map(|input| input.as_slice())
        .collect::<Vec<_>>();
    let outputs = compare_batch(device, &resident, view, &inputs);
    assert_eq!(
        outputs.iter().map(|out| out.values[0]).collect::<Vec<_>>(),
        [
            0,
            2,
            2,
            4,
            0,
            -2,
            -2,
            -4,
            ACTIVATION_MAX / 2,
            -ACTIVATION_MAX / 2
        ]
    );
    assert_eq!(outputs[8].values[1..], [ACTIVATION_MAX; 2]);
    assert_eq!(outputs[8].saturations, 1);
    assert_eq!(outputs[9].saturations, 1);
    check_width_resident_pair(device, &resident, view, &inputs);

    // Two terms individually above u64, with a sign change and exact
    // cancellation; positive and negative all-max rows really saturate.
    let mut weights = vec![16.0; 3 * 128];
    weights[64..128].fill(-16.0);
    weights[256..].fill(-16.0);
    let wide = standalone("fixture.weight", 3, 128, &weights);
    let view = wide.projection();
    let resident = strict_matrix(device, view);
    let input = [ACTIVATION_MAX; 128];
    let output = compare_batch(device, &resident, view, &[&input]);
    assert_eq!(output[0].values, [0, ACTIVATION_MAX, -ACTIVATION_MAX]);
    assert_eq!(output[0].saturations, 2);

    // Use one rounding point over two groups, both just above a half and
    // exactly at a half. Repeat with negative inputs.
    let mut values = vec![0.0; 2 * 128];
    values[0] = 0.25;
    values[64] = 0.25;
    values[128] = f32::from_bits(0x3e80_0002);
    values[192] = values[128];
    let matrix = standalone("fixture.weight", 2, 128, &values);
    let view = matrix.projection();
    let resident = strict_matrix(device, view);
    let mut input = [0; 128];
    input[0] = 1;
    input[64] = 1;
    let negative = input.map(|a| -a);
    let actual = compare_batch(device, &resident, view, &[&input, &negative]);
    assert_eq!(actual[0].values, [0, 1]);
    assert_eq!(actual[1].values, [0, -1]);
}

#[test]
#[ignore = "needs a Metal device"]
fn physical_chunks_and_tile_row_equality() {
    if !metal_device_or_skip("physical_chunks_and_tile_row_equality") {
        return;
    }
    let device = ffi::Device::new().unwrap();
    // A row crosses a linear canonical field at column 16. The GPU must
    // share the same activation group phase and preserve logical row order.
    let rows = 1367;
    let columns = 48;
    let mut values = (0..rows * columns)
        .map(|i| f32::from_bits(0x3e00_0000 | (((i * 37) as u32) & 0x7f_ffff)))
        .collect::<Vec<_>>();
    let matrix = standalone("fixture.down_proj.weight", rows, columns, &values);
    let view = matrix.projection();
    let resident = strict_matrix(&device, view);
    let mut view = view;
    view.first_row = 1364;
    view.rows = 3;
    compare_batch(&device, &resident, view, &[&[A; 48], &[-A; 48]]);

    // Replace a word in the second block; the first nonzero block must
    // retain its exact uploaded data in the new immutable tensor buffer.
    values[CHUNK_ELEMENTS] = -1.0;
    let changed = standalone("fixture.down_proj.weight", rows, columns, &values);
    let mut changed_view = changed.projection();
    let previous_keys = view
        .blocks()
        .iter()
        .map(|block| block.key().clone())
        .collect::<Vec<_>>();
    assert_eq!(&previous_keys[0], changed_view.blocks()[0].key());
    assert_ne!(&previous_keys[1], changed_view.blocks()[1].key());
    let changed_resident = device
        .upload(changed_view.blocks(), Some((&previous_keys, &resident)))
        .unwrap();
    changed_view.first_row = view.first_row;
    changed_view.rows = view.rows;
    compare_batch(
        &device,
        &changed_resident,
        changed_view,
        &[&[A; 48], &[-A; 48]],
    );
    compare_batch(&device, &resident, view, &[&[A; 48], &[-A; 48]]);

    // Two row bands in each disk order, including a grown 768-wide model.
    for geometry in [
        Geometry::tiled_bands(2).unwrap(),
        Geometry::tiled_columns(2, 768).unwrap(),
    ] {
        let rows = 512;
        let columns = geometry.shape()[1];
        let mut state = 0x1357_2468;
        let values = (0..rows * columns)
            .map(|_| {
                let bits = random(&mut state);
                f32::from_bits((bits & 0x807f_ffff) | 0x3e00_0000)
            })
            .collect::<Vec<_>>();
        let matrix =
            QuantizedMatrix::with_profile(Profile::Nacre, "embed_tokens.weight", geometry, &values)
                .unwrap();
        let view = matrix.projection();
        let resident = strict_matrix(&device, view);
        let input = (0..columns)
            .map(|i| (i as i32 - 913) * 157)
            .collect::<Vec<_>>();
        let reversed = input.iter().rev().copied().collect::<Vec<_>>();
        compare_batch(&device, &resident, view, &[&input, &reversed]);
        let mut boundary = view;
        boundary.first_row = 255;
        boundary.rows = 2;
        compare_batch(&device, &resident, boundary, &[&input, &reversed]);
        for row in [0, 255, 256, 511] {
            let mut view = view;
            view.first_row = row;
            view.rows = 1;
            compare_batch(&device, &resident, view, &[&input]);
        }
    }
}

/// The overlapped projection returns the outputs and counts of
/// `project_batch` and runs its reference exactly once, also when the call
/// stops before any submission.
#[test]
fn projection_beside_matches_batch() -> Result<()> {
    let placement = MetalProjector::system_placement(0)?;
    let meter = Meter::new(
        causal_stack::allowance(),
        nacre_scorer::allowance::Cancellation::default(),
    );
    let snapshot = QuantizedWeights::new(&dense_fixture())?;
    let projector =
        MetalProjector::new_metered(&snapshot, meter, placement, &mut WarmStats::default())?;
    let head = snapshot.matrix("lm_head.weight")?;
    let inputs: Vec<Vec<i32>> = (0..3)
        .map(|token| {
            (0..head.columns)
                .map(|column| (column * 37 + token * 11) as i32 * 1_021 - 9_000)
                .collect()
        })
        .collect();
    let inputs: Vec<&[i32]> = inputs.iter().map(Vec::as_slice).collect();
    let expected = GroupProjector.project_batch(head, &inputs)?;
    projector.take_warm_stats();
    assert_eq!(projector.project_batch(head, &inputs)?, expected);
    let direct = projector.take_warm_stats();
    assert_eq!((direct.submissions, direct.cpu_selections), (2, 0));

    let mut runs = 0;
    let (observed, reference) = projector.project_batch_beside(head, &inputs, || {
        runs += 1;
        GroupProjector.project_batch(head, &inputs)
    });
    assert_eq!(runs, 1);
    assert_eq!(observed?, expected);
    assert_eq!(reference?, expected);
    assert_eq!(projector.take_warm_stats(), direct);

    // A view of another snapshot fails before any submission.
    let other = QuantizedWeights::new(&Weights::zero(Config::nacre_tiny()).unwrap())?;
    let foreign = other.matrix("lm_head.weight")?;
    let mut runs = 0;
    let (observed, reference) = projector.project_batch_beside(foreign, &inputs, || {
        runs += 1;
        7
    });
    assert!(observed.is_err());
    assert_eq!((runs, reference), (1, 7));
    let failed = projector.take_warm_stats();
    assert_eq!((failed.submissions, failed.failed_device_calls), (0, 1));

    let (observed, reference) = projector.project_batch_beside(head, &[], || 8);
    assert_eq!((observed?, reference), (vec![], 8));
    Ok(())
}

fn dense_fixture() -> Weights {
    // Use the deterministic dense fixture from the CPU timing test.
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let names = weights
        .table()
        .iter()
        .map(|spec| spec.name.clone())
        .collect::<Vec<_>>();
    let mut state = 0x1234_5678;
    for name in names {
        let values = weights.tensor_mut(&name).unwrap();
        if name.ends_with("norm.weight") {
            values.fill(1.0);
        } else {
            for value in values {
                let bits = (random(&mut state) & 0x807f_ffff) | 0x3e00_0000;
                *value = f32::from_bits(bits);
            }
        }
    }
    weights
}

fn hex(digest: [u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn vector_id<P: Projector>(scorer: &Scorer<P>, job: &Sequence) -> [u8; 32] {
    let loss = scorer.score(std::slice::from_ref(job)).unwrap()[0];
    Vector {
        manifest: scorer.quantized_weights().model_hash(),
        job: Case::Sequence(job.clone()),
        probes: vec![],
        answer: Answer::Loss { loss },
    }
    .id()
    .unwrap()
}

// Every selected device call must succeed. A zero threshold exercises all
// projections, while the production threshold is used for timing.
struct Strict<'a> {
    projector: &'a MetalProjector,
    minimum_cells: usize,
    audit: bool,
}

impl<'a> Strict<'a> {
    fn audit(projector: &'a MetalProjector) -> Self {
        Self {
            projector,
            minimum_cells: 0,
            audit: true,
        }
    }
}

impl Projector for Strict<'_> {
    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        if weights.rows.saturating_mul(weights.columns) < self.minimum_cells {
            return GroupProjector.project(weights, input);
        }
        let output = self
            .projector
            .project_on_device(weights, &[input])?
            .pop()
            .unwrap();
        if self.audit {
            assert_eq!(
                output,
                GroupProjector.project(weights, input)?,
                "projection {} row {}",
                weights.name,
                weights.first_row
            );
        }
        Ok(output)
    }
}

fn compare_forward(cpu: &Scorer, gpu: &Scorer<Strict<'_>>, job: &Sequence) -> [u8; 32] {
    let mut reference = cpu.session().unwrap();
    let mut device = gpu.session().unwrap();
    let mut reference_draft = cpu.draft_session();
    let mut device_draft = gpu.draft_session();
    for pair in job.ids.windows(2) {
        let hidden = reference.push_hidden(pair[0]).unwrap();
        let device_hidden = device.push_hidden(pair[0]).unwrap();
        assert_eq!(device_hidden, hidden);
        assert_eq!(
            device.logits_for(&device_hidden).unwrap(),
            reference.logits_for(&hidden).unwrap()
        );
        assert_eq!(device.diagnostics(), reference.diagnostics());
        assert_eq!(
            device_draft.push(&device_hidden, pair[1]).unwrap(),
            reference_draft.push(&hidden, pair[1]).unwrap()
        );
        assert_eq!(device_draft.diagnostics(), reference_draft.diagnostics());
    }
    let cpu_loss = cpu
        .score_with_diagnostics(std::slice::from_ref(job))
        .unwrap();
    assert_eq!(
        gpu.score_with_diagnostics(std::slice::from_ref(job))
            .unwrap(),
        cpu_loss
    );
    let id = vector_id(cpu, job);
    assert_eq!(vector_id(gpu, job), id);
    id
}

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "nacre-b10-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn release(manifest: &Manifest, height: u64) -> Release {
    Release::new(
        3,
        0,
        [height as u8; 32],
        Point {
            height,
            model: manifest.model_hash(),
        },
    )
    .unwrap()
}

#[test]
#[ignore = "needs a Metal device"]
fn full_forward_genesis_and_incremental_patch() {
    if !metal_device_or_skip("full_forward_genesis_and_incremental_patch") {
        return;
    }
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let source = store.ingest(&weights).unwrap();
    let genesis = QuantizedWeights::from_store(&store, &source).unwrap();
    let projector = MetalProjector::new(&genesis).unwrap();
    let old_scorer = Scorer::with_quantized(genesis, projector);
    let old = old_scorer.projector();
    assert_eq!(old.model_hash(), source.model_hash());
    let mut pinned_session = old_scorer.session().unwrap();
    let pinned_hidden = pinned_session.push_hidden(0).unwrap();
    for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
        weights.tensor_mut(name).unwrap()[0] = 1.0;
    }
    let target = store.ingest(&weights).unwrap();
    let patch = Patch::build(
        release(&source, 0),
        release(&target, 1),
        &source,
        target.clone(),
    )
    .unwrap();
    let verified = patch.verify(&source, |_, _| Ok(())).unwrap();
    store
        .apply(&verified, |_, _| panic!("already ingested"))
        .unwrap();
    let patched = old_scorer
        .quantized_weights()
        .requantize(&store, &verified)
        .unwrap();
    let new = old.for_snapshot(&patched).unwrap();
    assert_eq!(new.model_hash(), target.model_hash());
    assert_eq!(
        pinned_session.logits_for(&pinned_hidden).unwrap(),
        vec![0; V]
    );
    assert_eq!(pinned_session.push(0).unwrap(), vec![0; V]);
    let unchanged = "layers.0.self_attn.q_proj.weight";
    assert!(Rc::ptr_eq(&old.tensors[unchanged], &new.tensors[unchanged]));
    for name in ["embed_tokens.weight", "lm_head.weight"] {
        assert!(!Rc::ptr_eq(&old.tensors[name], &new.tensors[name]));
    }
    let head = patched.matrix("lm_head.weight").unwrap();
    let input = [A; 16];
    assert!(old.project_on_device(head, &[&input]).is_err());
    assert_eq!(
        old.project(head, &input).unwrap(),
        GroupProjector.project(head, &input).unwrap()
    );
    assert_eq!(
        new.project_batch(head, &[&input, &[0; 16]]).unwrap(),
        [
            GroupProjector.project(head, &input).unwrap(),
            GroupProjector.project(head, &[0; 16]).unwrap()
        ]
    );
    assert_eq!(
        new.read_embedding(patched.row("embed_tokens.weight", 0).unwrap())
            .unwrap(),
        GroupProjector
            .read_embedding(patched.row("embed_tokens.weight", 0).unwrap())
            .unwrap()
    );
    assert!(new.project_batch(head, &[&input[..15]]).is_err());
    assert!(new.project_batch(head, &[&[i32::MAX; 16]]).is_err());
    assert!(new.project_batch(head, &[]).unwrap().is_empty());

    let job = Sequence {
        ids: vec![0, 0],
        first: 1,
    };
    let cpu_genesis = Scorer::from_store(&store, &source).unwrap();
    let gpu_genesis = Scorer::with_quantized(
        QuantizedWeights::from_store(&store, &source).unwrap(),
        Strict::audit(old),
    );
    let cpu_patch = Scorer::from_store(&store, &target).unwrap();
    // An independently rebuilt snapshot of the same model can use the
    // upload too. Binding is by the authenticated canonical model hash.
    let rebuilt_head = cpu_patch
        .quantized_weights()
        .matrix("lm_head.weight")
        .unwrap();
    assert_eq!(
        new.project_on_device(rebuilt_head, &[&input]).unwrap(),
        [GroupProjector.project(rebuilt_head, &input).unwrap()]
    );
    let gpu_patch = Scorer::with_quantized(patched, Strict::audit(&new));
    assert_eq!(
        hex(compare_forward(&cpu_patch, &gpu_patch, &job)),
        "ddcc85e565adf3b2f11c0f7be1bcfa9641536239932d8ba71a9aa62f1064a87a"
    );
    // An old version's actual device results remain correct after the upload.
    assert_eq!(
        hex(compare_forward(&cpu_genesis, &gpu_genesis, &job)),
        "6a17302e401e42c04fff867c6e50baa0d233a8296f76a8561b6a7ae40ba2bcbe"
    );
    let production = Scorer::new(&weights, new).unwrap();
    assert_eq!(vector_id(&production, &job), vector_id(&cpu_patch, &job));
}

fn dense_job() -> Sequence {
    Sequence {
        ids: vec![0, 7, 42, 4, 192, 7919],
        first: 1,
    }
}

const DENSE_SCORE_ID: &str = "82b93a8bdecba212c1a2c68febb15769a053ba46fdc196c9e222b8d0d6114bd6";

#[test]
fn dense_cpu_score_vector() {
    let cpu = Scorer::from_weights(&dense_fixture()).unwrap();
    let id = vector_id(&cpu, &dense_job());
    assert_eq!(hex(id), DENSE_SCORE_ID);
}

#[test]
#[ignore = "needs a Metal device"]
fn full_forward_dense_nonzero_and_cache_resume() {
    if !metal_device_or_skip("full_forward_dense_nonzero_and_cache_resume") {
        return;
    }
    let weights = dense_fixture();
    let cpu = Scorer::from_weights(&weights).unwrap();
    let snapshot = QuantizedWeights::new(&weights).unwrap();
    let projector = MetalProjector::new(&snapshot).unwrap();
    let gpu = Scorer::with_quantized(snapshot, Strict::audit(&projector));
    let job = dense_job();
    let id = compare_forward(&cpu, &gpu, &job);
    assert_eq!(hex(id), DENSE_SCORE_ID);
    let mut a = cpu.session().unwrap();
    let mut b = gpu.session().unwrap();
    let input = &job.ids[..job.ids.len() - 1];
    assert_eq!(
        a.prefill_hidden(input).unwrap(),
        b.prefill_hidden(&input[..2])
            .and_then(|_| b.prefill_hidden(&input[2..]))
            .unwrap()
    );
    assert_eq!(
        a.push(*job.ids.last().unwrap()).unwrap(),
        b.push(*job.ids.last().unwrap()).unwrap()
    );
    assert_eq!(a.diagnostics(), b.diagnostics());
}

#[test]
#[ignore = "needs a Metal device"]
fn time_vocabulary_and_full_tiny_score() {
    if !metal_device_or_skip("time_vocabulary_and_full_tiny_score") {
        return;
    }
    let weights = dense_fixture();
    let start = Instant::now();
    let snapshot = QuantizedWeights::new(&weights).unwrap();
    let quantize = start.elapsed();
    let start = Instant::now();
    let projector = MetalProjector::new(&snapshot).unwrap();
    let upload_and_compile = start.elapsed();
    let cpu = Scorer::from_weights(&weights).unwrap();
    let head = snapshot.matrix("lm_head.weight").unwrap();
    let mut session = cpu.session().unwrap();
    let hidden = session.push_hidden(0).unwrap();
    // Confirm strict device output before recording timings.
    let expected = GroupProjector.project(head, &hidden).unwrap();
    assert_eq!(
        projector.project_on_device(head, &[&hidden]).unwrap(),
        std::slice::from_ref(&expected)
    );
    let mut cpu_times = vec![];
    let mut gpu_times = vec![];
    for _ in 0..5 {
        let start = Instant::now();
        assert_eq!(GroupProjector.project(head, &hidden).unwrap(), expected);
        cpu_times.push(start.elapsed());
        let start = Instant::now();
        assert_eq!(
            projector.project_on_device(head, &[&hidden]).unwrap(),
            std::slice::from_ref(&expected)
        );
        gpu_times.push(start.elapsed());
    }
    cpu_times.sort();
    gpu_times.sort();
    println!(
        "quantize={quantize:?} metal_compile_upload={upload_and_compile:?} vocab_cpu_median={:?} vocab_cpu_worst={:?} vocab_metal_median={:?} vocab_metal_worst={:?}",
        cpu_times[2], cpu_times[4], gpu_times[2], gpu_times[4]
    );
    // Apply the same scheduling threshold as production. Fail if any of the
    // selected device submissions fail, so CPU fallback cannot mask timing.
    let gpu = Scorer::with_quantized(
        snapshot,
        Strict {
            projector: &projector,
            minimum_cells: MIN_DEVICE_CELLS,
            audit: false,
        },
    );
    let job = Sequence {
        ids: (0..2048).map(|i| (i * 7919 % V) as u32).collect(),
        first: 1,
    };
    let warmup = Sequence {
        ids: job.ids[..2].to_vec(),
        first: 1,
    };
    assert_eq!(
        gpu.score(std::slice::from_ref(&warmup)).unwrap(),
        cpu.score(&[warmup]).unwrap()
    );
    let start = Instant::now();
    let expected = cpu
        .score_with_diagnostics(std::slice::from_ref(&job))
        .unwrap();
    assert_eq!(expected[0].loss, 107_517_589_370_443);
    let cpu_time = start.elapsed();
    let start = Instant::now();
    let actual = gpu.score_with_diagnostics(&[job]).unwrap();
    assert_eq!(actual, expected);
    let gpu_time = start.elapsed();
    println!(
        "targets=2047 cpu_full_tiny={cpu_time:?} metal_full_tiny={gpu_time:?} loss={} saturations={:?}",
        actual[0].loss, actual[0].saturations
    );
}

const WIDTH_DIVISOR: i128 = DOT_DIVISOR as i128;

#[derive(Clone, Copy, Debug)]
struct WidthShape {
    rows: usize,
    tokens: usize,
    groups: usize,
    width: usize,
}

impl WidthShape {
    fn cells(self) -> usize {
        self.rows * self.tokens
    }

    fn columns(self) -> usize {
        self.groups * self.width
    }

    fn stages(self) -> usize {
        self.groups.div_ceil(ffi::widths::STAGE_GROUPS)
    }
}

struct WidthFixture {
    shape: WidthShape,
    dots: Vec<i32>,
    peaks: Vec<u32>,
    scales: Vec<u32>,
}

impl WidthFixture {
    fn new(shape: WidthShape) -> Self {
        Self {
            shape,
            dots: vec![0; shape.cells() * shape.groups],
            peaks: vec![0; shape.tokens * shape.groups],
            scales: vec![0; shape.rows * shape.groups],
        }
    }

    fn boundaries() -> Self {
        let mut cases = vec![(0, false)];
        for center in [1_i128 << 32, 1 << 63, 1 << 64] {
            for sign in [-1, 1] {
                for step in -1..=1 {
                    cases.push((sign * center + step, true));
                    cases.push((sign * center + step, false));
                }
            }
        }
        for quotient in [0, 1, 126, 127, i128::from(ACTIVATION_MAX)] {
            let center = quotient * WIDTH_DIVISOR + WIDTH_DIVISOR / 2;
            for sign in [-1, 1] {
                for step in -1..=1 {
                    cases.push((sign * center + step, false));
                }
            }
        }
        let max_dot = 16 * 127_i32.pow(2);
        for dot in [-max_dot, -max_dot + 127, max_dot - 127, max_dot] {
            cases.push((i128::from(dot) << 52, false));
        }
        let shape = WidthShape {
            rows: cases.len(),
            tokens: 9,
            groups: 2 * ffi::widths::STAGE_GROUPS + 6,
            width: 16,
        };
        let mut fixture = Self::new(shape);
        let peak = ACTIVATION_MAX as u32;
        for (row, (target, split)) in cases.into_iter().enumerate() {
            for token in 0..shape.tokens {
                let target = if token % 2 == 0 { target } else { -target };
                for (stage, sum) in [target, -target, target].into_iter().enumerate() {
                    let sign = sum.signum() as i32;
                    let magnitude = sum.abs();
                    let high = (magnitude >> 52) as i32;
                    let first = if split { high / 2 } else { high };
                    let middle = ((magnitude >> 24) & ((1 << 28) - 1)) as u32;
                    let low = (magnitude & ((1 << 24) - 1)) as u32;
                    let base = stage * ffi::widths::STAGE_GROUPS;
                    for (g, (dot, m, s)) in [
                        (sign * first, peak, WEIGHT_MAX),
                        (sign * (high - first), peak, WEIGHT_MAX),
                        (sign, peak, middle),
                        (sign, 1, low),
                        (max_dot, 0, WEIGHT_MAX),
                        (-max_dot, peak, 0),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let group = base + g;
                        fixture.dots[group * shape.cells() + token * shape.rows + row] = dot;
                        fixture.peaks[token * shape.groups + group] = m;
                        fixture.scales[row * shape.groups + group] = s;
                    }
                }
            }
        }
        fixture
    }

    fn oracle(&self) -> WidthOracle {
        let shape = self.shape;
        let mut oracle = WidthOracle {
            output: vec![[0; 2]; shape.cells()],
            trace: vec![0; shape.cells() * (shape.stages() + 1)],
            term_overflows: 0,
            add_overflows: 0,
        };
        for token in 0..shape.tokens {
            for row in 0..shape.rows {
                let cell = token * shape.rows + row;
                let mut sum = 0_i128;
                let mut recovery = shape.groups;
                for g in 0..shape.groups {
                    let dot = self.dots[g * shape.cells() + cell];
                    let m = self.peaks[token * shape.groups + g];
                    let s = self.scales[row * shape.groups + g];
                    assert!(dot.unsigned_abs() as usize <= shape.width * 127 * 127);
                    assert!(m <= ACTIVATION_MAX as u32 && s <= WEIGHT_MAX);
                    let term = i128::from(dot) * i128::from(m) * i128::from(s);
                    sum += term;
                    if recovery == shape.groups {
                        if i64::try_from(term).is_err() {
                            recovery = g;
                            oracle.term_overflows += 1;
                        } else if i64::try_from(sum).is_err() {
                            recovery = g;
                            oracle.add_overflows += 1;
                        }
                    }
                    if (g + 1).is_multiple_of(ffi::widths::STAGE_GROUPS) || g + 1 == shape.groups {
                        oracle.trace[g / ffi::widths::STAGE_GROUPS * shape.cells() + cell] = sum;
                    }
                }
                oracle.trace[shape.stages() * shape.cells() + cell] = recovery as i128;
                oracle.output[cell] = width_oracle_finish(sum);
            }
        }
        oracle
    }
}

// Signed division and signed-remainder rounding form an independent oracle
// for the shader's magnitude path.
fn width_oracle_finish(sum: i128) -> [i32; 2] {
    let mut rounded = sum / WIDTH_DIVISOR;
    let remainder_twice = (sum % WIDTH_DIVISOR).abs() * 2;
    if remainder_twice > WIDTH_DIVISOR || (remainder_twice == WIDTH_DIVISOR && rounded % 2 != 0) {
        rounded += sum.signum();
    }
    let limit = i128::from(ACTIVATION_MAX);
    [
        rounded.clamp(-limit, limit) as i32,
        i32::from(rounded.abs() > limit),
    ]
}

struct WidthOracle {
    output: Vec<[i32; 2]>,
    trace: Vec<i128>,
    term_overflows: usize,
    add_overflows: usize,
}

impl WidthOracle {
    fn wide_continuations(&self, finish: Finish) -> u64 {
        if finish == Finish::Guarded {
            (self.term_overflows + self.add_overflows) as u64
        } else {
            0
        }
    }
}

fn width_scratch_demand(cells: usize, groups: usize) -> usize {
    let checkpoints = groups.div_ceil(ffi::widths::STAGE_GROUPS) + 1;
    cells
        * (groups * size_of::<i32>() + checkpoints * size_of::<[u64; 2]>() + size_of::<[i32; 2]>())
}

#[test]
fn resident_metal_width_fixture_checks() {
    use ffi::widths::{SCRATCH_LIMIT, Scratch};

    for code in [-128_i8, -127, -126, 126, 127] {
        let result = nacre_scorer::weights::direct_read(code, 127 * 256);
        if code == -128 {
            assert_eq!(
                result,
                Err(Error::InvalidWeight("invalid quantized weight"))
            );
        } else {
            assert_eq!(result, Ok(i32::from(code)));
        }
    }
    assert!(i8::try_from(128).is_err());
    let input = WidthFixture::boundaries();
    let oracle = input.oracle();
    assert!(oracle.term_overflows > 0 && oracle.add_overflows > 0);
    let cells = input.shape.cells();
    let [first, second, third, _] = oracle
        .trace
        .chunks_exact(cells)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert!(second.iter().all(|&sum| sum == 0));
    assert_eq!(first, third);
    assert_eq!(Scratch::admit(0, 0, 0).unwrap().bytes, 0);
    for (cells, groups) in [
        (1, 1),
        (cells, input.shape.groups),
        (cells * 2, input.shape.groups),
    ] {
        let demand = width_scratch_demand(cells, groups);
        assert_eq!(
            Scratch::admit(cells, groups, demand - 1),
            Err(SCRATCH_LIMIT)
        );
        let exact = Scratch::admit(cells, groups, demand).unwrap();
        assert_eq!(exact.bytes, demand);
        assert_eq!(Scratch::admit(cells, groups, demand + 1), Ok(exact));
        let mut available = demand * 2;
        for _ in 0..2 {
            available -= Scratch::admit(cells, groups, available).unwrap().bytes;
        }
        assert_eq!(Scratch::admit(cells, groups, available), Err(SCRATCH_LIMIT));
    }
    for (cells, groups) in [(usize::MAX, 1), (1, usize::MAX), (usize::MAX / 8, 1)] {
        assert_eq!(
            Scratch::admit(cells, groups, usize::MAX),
            Err(SCRATCH_LIMIT)
        );
    }
}

fn check_width_values(
    label: &str,
    shape: WidthShape,
    guarded: bool,
    oracle: &WidthOracle,
    output: &[[i32; 2]],
    trace: Option<&[[u64; 2]]>,
) {
    assert_eq!(output.len(), oracle.output.len(), "{label} output cells");
    for (cell, (actual, expected)) in output.iter().zip(&oracle.output).enumerate() {
        assert_eq!(
            actual,
            expected,
            "{label} token {} row {} value/clamp",
            cell / shape.rows,
            cell % shape.rows
        );
    }
    if let Some(trace) = trace {
        assert_eq!(trace.len(), oracle.trace.len(), "{label} trace cells");
        for (index, (&[lo, hi], &expected)) in trace.iter().zip(&oracle.trace).enumerate() {
            let actual = ((u128::from(hi) << 64) | u128::from(lo)) as i128;
            let stage = index / shape.cells();
            let cell = index % shape.cells();
            let expected = if stage == shape.stages() && !guarded {
                shape.groups as i128
            } else {
                expected
            };
            assert_eq!(
                actual,
                expected,
                "{label} token {} row {} checkpoint {stage}",
                cell / shape.rows,
                cell % shape.rows
            );
        }
    }
}

fn checked_gpu_time(label: &str, stats: &ffi::Submission) -> u64 {
    assert_eq!(
        (stats.submissions, stats.completion_waits),
        (1, 1),
        "{label} submission/wait"
    );
    stats.gpu_ns.filter(|&ns| ns > 0).unwrap_or_else(|| {
        panic!(
            "{label} has no positive Metal GPU duration: {:?}",
            stats.gpu_ns
        )
    })
}

fn check_width_finishes(
    label: &str,
    fixture: &WidthFixture,
    resident: &mut ffi::widths::Resident<'_>,
) {
    const VARIANTS: [&str; 3] = ["wide", "guarded_i64", "split_carry"];
    const REPEATS: usize = 5;
    let shape = fixture.shape;
    let oracle = fixture.oracle();
    println!(
        "B50b {label} guard_term_overflows={} guard_add_overflows={} fallback=0",
        oracle.term_overflows, oracle.add_overflows
    );
    let mut launch = |variant: usize, traced, phase: &str| {
        let tag = format!("{label} {} {phase} {shape:?}", VARIANTS[variant]);
        let mut stats = ffi::Submission::default();
        let mut reset = TransferCounts::default();
        let sample = resident
            .run(variant, traced, &mut reset, &mut stats, |output, trace| {
                assert_eq!(trace.is_some(), traced, "{tag} trace enabled");
                check_width_values(&tag, shape, variant == 1, &oracle, output, trace);
            })
            .unwrap_or_else(|error| panic!("{tag}: {error}"));
        let gpu = checked_gpu_time(&tag, &stats);
        let trace_bytes = if traced {
            oracle.trace.len() * size_of::<[u64; 2]>()
        } else {
            0
        };
        let bytes = shape.cells() * size_of::<[i32; 2]>() + trace_bytes;
        let moves = 1 + usize::from(traced);
        assert_eq!(
            reset,
            TransferCounts {
                uploads: moves,
                upload_bytes: bytes,
                ..TransferCounts::default()
            },
            "{tag} prelaunch reset"
        );
        assert_eq!(
            stats.transfers,
            TransferCounts {
                readbacks: moves,
                readback_bytes: bytes,
                ..TransferCounts::default()
            },
            "{tag} result readback"
        );
        let sync = sample.sync.as_nanos();
        let verified = sample.verified.as_nanos();
        println!(
            "B50b {tag} gpu_ns={gpu} sync_ns={sync} verified_ns={verified} submissions=1 waits=1 reset={reset:?} result={:?}",
            stats.transfers
        );
        [u128::from(gpu), sync, verified]
    };
    for variant in 0..VARIANTS.len() {
        launch(variant, true, "trace");
        launch(variant, false, "warmup");
    }
    let mut samples = [[[0; REPEATS]; 3]; 3];
    for repeat in 0..REPEATS {
        for offset in 0..VARIANTS.len() {
            let variant = (repeat + offset) % VARIANTS.len();
            let times = launch(variant, false, &format!("repeat={}", repeat + 1));
            for (series, time) in samples[variant].iter_mut().zip(times) {
                series[repeat] = time;
            }
        }
    }
    for (variant, mut series) in VARIANTS.into_iter().zip(samples) {
        for samples in &mut series {
            samples.sort_unstable();
        }
        println!(
            "B50b {label} {variant} gpu_sync_verified_median_ns={:?} gpu_sync_verified_worst_ns={:?}",
            series.map(|samples| samples[REPEATS / 2]),
            series.map(|samples| samples[REPEATS - 1])
        );
    }
}

fn check_width_resident_pair(
    device: &ffi::Device,
    matrix: &ffi::Matrix,
    view: ProjectionWeights<'_>,
    inputs: &[&[i32]],
) {
    let mut transfers = TransferCounts::default();
    let packed = upload_inputs(
        device,
        inputs,
        view.columns,
        view.group_width(),
        &mut transfers,
    )
    .unwrap();
    assert_eq!(
        transfers,
        TransferCounts {
            uploads: 2,
            upload_bytes: inputs.len() * 5,
            ..TransferCounts::default()
        }
    );
    let mut first = view;
    first.rows = 1;
    let mut second = view;
    second.first_row = 1;
    second.rows = 2;
    let mut pair = device
        .prepare_pair(packed, [first.rows, second.rows])
        .unwrap();
    let mut stats = ffi::Submission::default();
    let views = [first, second].map(|view| ffi::Projection {
        matrix,
        first_row: view.first_row,
        rows: view.rows,
    });
    let actual = device.project_pair(&mut pair, views, &mut stats).unwrap();
    let expected = [first, second].map(|view| GroupProjector.project_batch(view, inputs).unwrap());
    assert_eq!(actual, expected);
    let gpu_ns = checked_gpu_time("resident pair control", &stats);
    assert_eq!(
        stats.transfers,
        TransferCounts {
            readbacks: 1,
            readback_bytes: inputs.len() * view.rows * size_of::<[i32; 2]>(),
            ..TransferCounts::default()
        }
    );
    println!(
        "B50b resident pair control gpu_ns={gpu_ns} submissions=1 waits=1 uploads={transfers:?} result={:?}",
        stats.transfers
    );
}

fn run_width_case(
    device: &ffi::Device,
    kernels: &ffi::widths::Kernels,
    label: &str,
    fixture: &WidthFixture,
    view: ffi::Projection<'_>,
    inputs: &ffi::Inputs,
    synthetic: bool,
) {
    use ffi::widths::{Resident, SCRATCH_LIMIT};

    let shape = fixture.shape;
    let available = device.width_scratch_available();
    let demand = width_scratch_demand(shape.cells(), shape.groups);
    assert!(
        available >= demand,
        "{label} Metal working set remaining {available}, scratch demand {demand}"
    );
    assert_eq!(
        Resident::new(device, kernels, view, inputs, demand - 1).err(),
        Some(SCRATCH_LIMIT),
        "{label} one byte short"
    );
    let mut resident = Resident::new(device, kernels, view, inputs, demand)
        .unwrap_or_else(|error| panic!("{label} exact scratch demand {demand}: {error}"));
    let mut preparation = ffi::Submission::default();
    if synthetic {
        resident
            .upload_dots(&fixture.dots, &mut preparation.transfers)
            .unwrap();
        assert_eq!(
            preparation.transfers,
            TransferCounts {
                uploads: 1,
                upload_bytes: size_of_val(fixture.dots.as_slice()),
                ..TransferCounts::default()
            }
        );
        assert_eq!(
            (preparation.submissions, preparation.completion_waits),
            (0, 0)
        );
        println!(
            "B50b {label} synthetic_dot_upload={:?}",
            preparation.transfers
        );

        let mut rejected = ffi::Submission::default();
        let mut reset = TransferCounts::default();
        device.fail_next.set(true);
        assert_eq!(
            resident
                .run(0, true, &mut reset, &mut rejected, |_, _| panic!(
                    "{label} failed command read results"
                ))
                .err(),
            Some(Error::Projection("injected Metal submission failure")),
        );
        assert_eq!(
            (
                rejected.submissions,
                rejected.completion_waits,
                rejected.gpu_ns
            ),
            (0, 0, None)
        );
        assert_eq!(rejected.transfers, TransferCounts::default());
    } else {
        let timing = resident
            .prepare_dots(&mut preparation, |actual| {
                assert_eq!(actual.len(), fixture.dots.len());
                for (index, (actual, expected)) in actual.iter().zip(&fixture.dots).enumerate() {
                    let cell = index % shape.cells();
                    assert_eq!(
                        actual,
                        expected,
                        "{label} group {} token {} row {} signed dot",
                        index / shape.cells(),
                        cell / shape.rows,
                        cell % shape.rows
                    );
                }
            })
            .unwrap_or_else(|error| panic!("{label} device dots: {error}"));
        let gpu_ns = checked_gpu_time(label, &preparation);
        let bytes = size_of_val(fixture.dots.as_slice());
        assert_eq!(
            preparation.transfers,
            TransferCounts {
                uploads: 1,
                upload_bytes: bytes,
                readbacks: 1,
                readback_bytes: bytes
            }
        );
        println!(
            "B50b {label} device_dots gpu_ns={gpu_ns} sync_ns={} verified_ns={} submissions=1 waits=1 transfers={:?}",
            timing.sync.as_nanos(),
            timing.verified.as_nanos(),
            preparation.transfers
        );
    }
    println!("B50b {label} scratch_bytes={demand} working_set_available={available}");
    check_width_finishes(label, fixture, &mut resident);

    if synthetic {
        // Retry with one extra byte after releasing the exact allocation. The
        // same launch must produce the same output and checkpoint trace.
        drop(resident);
        let available = device.width_scratch_available();
        assert!(
            available > demand,
            "{label} one extra scratch byte needs more working set"
        );
        let mut extra = Resident::new(device, kernels, view, inputs, demand + 1).unwrap();
        let oracle = fixture.oracle();
        let mut stats = ffi::Submission::default();
        extra
            .upload_dots(&fixture.dots, &mut TransferCounts::default())
            .unwrap();
        let timing = extra
            .run(
                0,
                true,
                &mut TransferCounts::default(),
                &mut stats,
                |output, trace| {
                    check_width_values(label, shape, false, &oracle, output, trace);
                },
            )
            .unwrap();
        let gpu_ns = checked_gpu_time("one extra scratch byte", &stats);
        println!(
            "B50b {label} one_extra_scratch_byte gpu_ns={gpu_ns} sync_ns={} verified_ns={} submissions=1 waits=1 result={:?}",
            timing.sync.as_nanos(),
            timing.verified.as_nanos(),
            stats.transfers
        );
    }
}

fn run_width_boundaries(device: &ffi::Device, kernels: &ffi::widths::Kernels) {
    let fixture = WidthFixture::boundaries();
    let shape = fixture.shape;
    let layout = Layout {
        rows: shape.rows,
        columns: shape.columns(),
        width: shape.width,
        address: AddressLayout::Linear,
    };
    let mut uploads = TransferCounts::default();
    let matrix = device
        .upload_width_matrix(
            layout,
            &vec![0; layout.elements()],
            &fixture.scales,
            &mut uploads,
        )
        .unwrap();
    let inputs = device
        .upload_inputs(
            layout.columns,
            shape.width,
            shape.tokens,
            &vec![0; shape.tokens * layout.columns],
            &fixture.peaks,
            &mut uploads,
        )
        .unwrap();
    check_width_input_uploads(layout, shape.tokens, uploads);
    let view = ffi::Projection {
        matrix: &matrix,
        first_row: 0,
        rows: shape.rows,
    };
    println!("B50b arithmetic_boundaries inputs={uploads:?}");
    run_width_case(
        device,
        kernels,
        "arithmetic_boundaries",
        &fixture,
        view,
        &inputs,
        true,
    );
}

fn check_width_input_uploads(layout: Layout, tokens: usize, actual: TransferCounts) {
    let codes = (layout.rows + tokens) * layout.columns;
    assert_eq!(
        actual,
        TransferCounts {
            uploads: 4,
            upload_bytes: codes + codes / layout.width * size_of::<u32>(),
            ..TransferCounts::default()
        }
    );
}

// The CPU uses logical row-major weights. The device receives the same
// fixture packed through the store geometry and uses group_offset in both
// the dot preparation and the timed finishes.
struct PackedWidthFixture {
    layout: Layout,
    weights: Vec<i8>,
    scales: Vec<u32>,
    inputs: Vec<i8>,
    oracle_input: WidthFixture,
}

fn packed_width_fixture(
    shape: WidthShape,
    geometry: &Geometry,
    address: AddressLayout,
    first_row: usize,
) -> PackedWidthFixture {
    let columns = shape.columns();
    let layout = Layout {
        rows: geometry.shape()[0],
        columns,
        width: shape.width,
        address,
    };
    assert_eq!(geometry.shape()[1], columns);
    let groups = shape.groups;
    let scale = |row: usize, g: usize| {
        if (row + g).is_multiple_of(13) {
            0
        } else {
            262_144 + (row * 257 + g * 293) as u32
        }
    };
    let weights: Vec<i8> = (0..layout.elements())
        .map(|i| {
            let (row, column) = (i / columns, i % columns);
            let (g, lane) = (column / shape.width, column % shape.width);
            if scale(row, g) == 0 {
                0
            } else if lane == 0 {
                if (row + g) % 2 == 0 { 127 } else { -127 }
            } else {
                (((row * 13 + g * 7 + lane * 251) % 255) as i32 - 127) as i8
            }
        })
        .collect();
    let mut packed_codes = vec![0; weights.len()];
    let mut packed_scales = vec![0; layout.rows * groups];
    for (logical, values) in weights.chunks_exact(shape.width).enumerate() {
        let (chunk, local) = geometry.locate((logical * shape.width) as u128).unwrap();
        let offset = chunk * CHUNK_ELEMENTS + local;
        packed_codes[offset..offset + shape.width].copy_from_slice(values);
        packed_scales[offset / shape.width] = scale(logical / groups, logical % groups);
    }

    let mut fixture = WidthFixture::new(shape);
    let mut activation_codes = vec![0_i8; shape.tokens * columns];
    for (index, codes) in activation_codes.chunks_exact_mut(shape.width).enumerate() {
        let (token, g) = (index / groups, index % groups);
        if (token + g).is_multiple_of(11) {
            continue;
        }
        fixture.peaks[index] = 8192 + (token * 127 + g * 331) as u32;
        codes[0] = if (token + g).is_multiple_of(3) {
            -127
        } else {
            127
        };
        for (lane, code) in codes.iter_mut().enumerate().skip(1) {
            *code = (((token * 17 + g * 11 + lane * 19) % 255) as i32 - 127) as i8;
        }
    }
    for row in 0..shape.rows {
        for g in 0..groups {
            fixture.scales[row * groups + g] = scale(first_row + row, g);
            for token in 0..shape.tokens {
                let column = g * shape.width;
                let weight = (first_row + row) * columns + column;
                let activation = token * columns + column;
                fixture.dots[g * shape.cells() + token * shape.rows + row] = weights
                    [weight..weight + shape.width]
                    .iter()
                    .zip(&activation_codes[activation..activation + shape.width])
                    .map(|(&w, &a)| i32::from(w) * i32::from(a))
                    .sum();
            }
        }
    }
    PackedWidthFixture {
        layout,
        weights: packed_codes,
        scales: packed_scales,
        inputs: activation_codes,
        oracle_input: fixture,
    }
}

fn run_packed_widths(
    device: &ffi::Device,
    kernels: &ffi::widths::Kernels,
    label: &str,
    shape: WidthShape,
    geometry: &Geometry,
    address: AddressLayout,
    first_row: usize,
) {
    let PackedWidthFixture {
        layout,
        weights,
        scales,
        inputs,
        oracle_input,
    } = packed_width_fixture(shape, geometry, address, first_row);
    let mut uploads = TransferCounts::default();
    let matrix = device
        .upload_width_matrix(layout, &weights, &scales, &mut uploads)
        .unwrap();
    let inputs = device
        .upload_inputs(
            shape.columns(),
            shape.width,
            shape.tokens,
            &inputs,
            &oracle_input.peaks,
            &mut uploads,
        )
        .unwrap();
    check_width_input_uploads(layout, shape.tokens, uploads);
    let view = ffi::Projection {
        matrix: &matrix,
        first_row,
        rows: shape.rows,
    };
    let label = format!("{label} {shape:?} {address:?} first_row={first_row}");
    println!("B50b {label} inputs={uploads:?}");
    run_width_case(device, kernels, &label, &oracle_input, view, &inputs, false);
}

#[test]
fn pilot_resident_metal_widths() {
    resident_metal_width_fixture_checks();
    assert!(
        ffi::has_device(),
        "B50b requires a real Metal device; MTLCreateSystemDefaultDevice returned None"
    );
    let start = Instant::now();
    let device = ffi::Device::new().expect("B50b Metal control initialization failed");
    println!(
        "B50b {} control_setup_ns={}",
        device.width_device_info(),
        start.elapsed().as_nanos()
    );
    check_exact_ties_carries_and_saturation(&device);
    device.check_width_buffer_limits();
    let start = Instant::now();
    let kernels = ffi::widths::Kernels::new(&device)
        .expect("B50b Metal width pipeline initialization failed");
    println!(
        "B50b width_setup_ns={} execution_widths={:?} threads_per_group={}",
        start.elapsed().as_nanos(),
        kernels.lanes,
        kernels.threads
    );
    run_width_boundaries(&device, &kernels);

    let run = |label, rows, tokens, groups, width| {
        let shape = WidthShape {
            rows,
            tokens,
            groups,
            width,
        };
        let geometry = Geometry::linear(&[rows, shape.columns()]).unwrap();
        run_packed_widths(
            &device,
            &kernels,
            label,
            shape,
            &geometry,
            AddressLayout::Linear,
            0,
        );
    };
    for width in [1, 4, 16, 64] {
        for groups in [15, 16, 17] {
            run("stage_edges", 17, 9, groups, width);
        }
    }
    let mut row_edges = vec![16, 32, kernels.threads];
    row_edges.extend(kernels.lanes);
    row_edges.sort_unstable();
    row_edges.dedup();
    for edge in row_edges {
        for rows in [edge - 1, edge, edge + 1] {
            run("row_lane_and_threadgroup_edges", rows, 17, 33, 16);
        }
    }
    for edge in [8, 16, 32, 64, 512] {
        for tokens in [edge - 1, edge, edge + 1] {
            run("token_batch_edges", 33, tokens, 33, 16);
        }
    }
    let row_band = Geometry::tiled_bands(2).unwrap();
    let column_band = Geometry::tiled_columns(2, row_band.shape()[1]).unwrap();
    for (geometry, address) in [
        (&row_band, AddressLayout::RowBand),
        (&column_band, AddressLayout::ColumnBand),
    ] {
        for first_row in [255, 256, 257] {
            let shape = WidthShape {
                rows: 33,
                tokens: 9,
                groups: geometry.shape()[1] / 64,
                width: 64,
            };
            run_packed_widths(
                &device,
                &kernels,
                "tile_edges",
                shape,
                geometry,
                address,
                first_row,
            );
        }
    }
    run("dense_up", 1536, 64, 8, 64);
    run("dense_down", 512, 64, 96, 16);
    run("shared_down", 512, 64, 32, 16);
}

#[test]
fn cooperative_tile_admits_measured_lanes_and_scratch() {
    use ffi::TileGeometry;

    for lanes in [1, 16, 32, 64] {
        for width in [1, 2, 4, 8, 16, 32, 64] {
            let dot_lanes = width.min((lanes / 2_usize).max(1));
            let tokens = lanes / dot_lanes;
            let code_bytes = ((tokens + 1) * width).div_ceil(16) * 16;
            let scale_bytes = ((tokens + 1) * 4).div_ceil(16) * 16;
            let demand = code_bytes + scale_bytes;
            assert_eq!(
                TileGeometry::admit(width, lanes, lanes, demand - 1),
                Err(Error::Allocation("Metal cooperative threadgroup memory"))
            );
            assert_eq!(
                TileGeometry::admit(width, lanes, lanes - 1, demand),
                Err(Error::Allocation("Metal cooperative threadgroup lanes"))
            );
            for memory in [demand, demand + 1] {
                for thread_limit in [lanes, lanes + 1] {
                    assert_eq!(
                        TileGeometry::admit(width, lanes, thread_limit, memory),
                        Ok(TileGeometry {
                            simd_lanes: lanes,
                            dot_lanes,
                            tokens,
                            code_bytes,
                            scale_bytes
                        })
                    );
                }
            }
        }
    }
    for width in [0, 3, 63, 65, 128, usize::MAX] {
        assert_eq!(
            TileGeometry::admit(width, 32, 1024, 32768),
            Err(Error::Projection("Metal cooperative projection geometry"))
        );
    }
    for lanes in [0, 3, usize::MAX] {
        assert_eq!(
            TileGeometry::admit(64, lanes, usize::MAX, usize::MAX),
            Err(Error::Projection("Metal cooperative projection geometry"))
        );
    }
    assert_eq!(
        TileGeometry::admit(64, 1 << 17, usize::MAX, usize::MAX),
        Err(Error::Allocation("Metal cooperative threadgroup lanes"))
    );
    assert_eq!(
        TileGeometry::admit(64, 32, 32, 0),
        Err(Error::Allocation("Metal cooperative threadgroup memory"))
    );
    println!("P70MH CPU admission control device_launches=0");
}

#[test]
fn cooperative_tile_admits_m5_max_projection_shapes() {
    use ffi::TileGeometry;

    let assert_geometry = |shape: WidthShape, expected: TileGeometry, token_tiles| {
        let tile = TileGeometry::admit(shape.width, 32, 1024, 32768).unwrap_or_else(|error| {
            panic!("{shape:?} at M5 Max limits: {error}");
        });
        assert_eq!(tile, expected, "{shape:?}");
        assert_eq!(
            tile.threadgroups(shape.rows, shape.tokens),
            [shape.rows, token_tiles],
            "{shape:?}"
        );
    };

    // The tiny session projects 16 rows from the 8-channel f_a output.
    let matrix = standalone("layers.0.self_attn.f_b_proj.weight", 16, 8, &[1.0; 128]);
    let view = matrix.view();
    let layout = Layout::from_blocks(view.blocks()).unwrap();
    assert_eq!((layout.rows, layout.columns, layout.width), (16, 8, 8));
    let width_8 = TileGeometry {
        simd_lanes: 32,
        dot_lanes: 8,
        tokens: 4,
        code_bytes: 48,
        scale_bytes: 32,
    };
    assert_geometry(
        WidthShape {
            rows: layout.rows,
            tokens: 1,
            groups: layout.columns / layout.width,
            width: layout.width,
        },
        width_8,
        1,
    );
    assert_eq!(
        GroupProjector.project(view, &[A; 8]).unwrap().values,
        [8 * A; 16]
    );

    // Linear H cases at row starts 255/256/257 and the added widths.
    for (width, dot_lanes, tile_tokens, code_bytes, scale_bytes) in [
        (1, 1, 32, 48, 144),
        (2, 2, 16, 48, 80),
        (4, 4, 8, 48, 48),
        (8, 8, 4, 48, 32),
        (16, 16, 2, 48, 16),
        (32, 16, 2, 96, 16),
        (64, 16, 2, 192, 16),
    ] {
        for (tokens, token_tiles) in [(tile_tokens - 1, 1), (tile_tokens, 1), (tile_tokens + 1, 2)]
        {
            assert_geometry(
                WidthShape {
                    rows: 9,
                    tokens,
                    groups: 17,
                    width,
                },
                TileGeometry {
                    simd_lanes: 32,
                    dot_lanes,
                    tokens: tile_tokens,
                    code_bytes,
                    scale_bytes,
                },
                token_tiles,
            );
        }
    }

    // H row-band, column-band, and authenticated launch slices. Row starts
    // and storage order affect weight addressing only.
    for groups in [32, 8, 12] {
        assert_geometry(
            WidthShape {
                rows: 33,
                tokens: 3,
                groups,
                width: 64,
            },
            TileGeometry {
                simd_lanes: 32,
                dot_lanes: 16,
                tokens: 2,
                code_bytes: 192,
                scale_bytes: 16,
            },
            2,
        );
    }
    assert_geometry(
        WidthShape {
            rows: 512,
            tokens: 33,
            groups: 32,
            width: 16,
        },
        TileGeometry {
            simd_lanes: 32,
            dot_lanes: 16,
            tokens: 2,
            code_bytes: 48,
            scale_bytes: 16,
        },
        17,
    );
}

fn assert_tile_groups(fixture: &WidthFixture, trace: &[ffi::TileTrace]) {
    let shape = fixture.shape;
    assert_eq!(trace.len(), shape.cells() * shape.groups);
    for token in 0..shape.tokens {
        for row in 0..shape.rows {
            let cell = token * shape.rows + row;
            let mut sum = 0_i128;
            for group in 0..shape.groups {
                let dot = fixture.dots[group * shape.cells() + cell];
                let peak = fixture.peaks[token * shape.groups + group];
                let scale = fixture.scales[row * shape.groups + group];
                sum += i128::from(dot) * i128::from(peak) * i128::from(scale);
                let words = Wide::from_i128(sum);
                assert_eq!(
                    trace[cell * shape.groups + group],
                    ffi::TileTrace {
                        sum: [words.lo, words.hi],
                        dot,
                        peak,
                        scale,
                        padding: 0
                    },
                    "token {token} row {row} group {group}"
                );
            }
        }
    }
}

fn assert_tile_launches(label: &str, stats: &ffi::Submission, scalar: usize, tile: usize) -> u64 {
    assert_eq!(
        (stats.scalar_launches, stats.tile_launches),
        (scalar, tile),
        "{label}"
    );
    assert_eq!(stats.failed_completions, 0, "{label}");
    checked_gpu_time(label, stats)
}

fn tile_expected_outputs(output: &[[i32; 2]], rows: usize, skip: usize) -> Vec<ProjectionOutput> {
    output
        .chunks_exact(rows)
        .map(|per_token| ProjectionOutput {
            values: per_token[skip..].iter().map(|cell| cell[0]).collect(),
            saturations: per_token[skip..].iter().map(|cell| cell[1] as u64).sum(),
        })
        .collect()
}

fn check_tile_pair(
    device: &ffi::Device,
    pair: &mut ffi::Pair,
    views: [ffi::Projection<'_>; 2],
    expected: &[Vec<ProjectionOutput>; 2],
    shape: WidthShape,
    label: &str,
) {
    let result_bytes = shape.tokens * views.iter().map(|view| view.rows).sum::<usize>() * 8;
    let result_transfers = TransferCounts {
        readbacks: 1,
        readback_bytes: result_bytes,
        ..TransferCounts::default()
    };
    let mut digest = DefaultHasher::new();
    for outputs in expected {
        for output in outputs {
            output.values.hash(&mut digest);
            output.saturations.hash(&mut digest);
        }
    }
    let digest = digest.finish();
    let tile = device.tile.as_ref().unwrap();
    let geometry = tile.geometry(shape.width).unwrap();
    let threadgroups =
        views.iter().map(|view| view.rows).sum::<usize>() * shape.tokens.div_ceil(geometry.tokens);
    let cells = shape.tokens * views.iter().map(|view| view.rows).sum::<usize>();
    let issued_lanes = threadgroups * geometry.simd_lanes;
    let active_lanes = cells * geometry.dot_lanes;
    let staged_code_bytes = (threadgroups + cells) * shape.columns();
    let staged_scale_bytes = (threadgroups + cells) * shape.groups * size_of::<u32>();
    println!(
        "P70MH {label} geometry={geometry:?} issued_lanes={issued_lanes} active_lanes={active_lanes} \
         dot_terms={} staged_code_bytes={staged_code_bytes} staged_scale_bytes={staged_scale_bytes} \
         result_bytes={result_bytes} digest={digest:016x}",
        cells * shape.columns()
    );

    let mut reset = TransferCounts::default();
    pair.poison(&mut reset);
    let mut failed = ffi::Submission::default();
    device.fail_next_completion.set(true);
    assert!(matches!(
        device.project_pair(pair, views, &mut failed),
        Err(Error::Projection("injected Metal completion failure"))
    ));
    assert_eq!((failed.scalar_launches, failed.tile_launches), (0, 2));
    assert_eq!(
        (
            failed.submissions,
            failed.completion_waits,
            failed.failed_completions
        ),
        (1, 1, 1)
    );
    assert_eq!(failed.transfers, TransferCounts::default());
    println!(
        "P70MH {label} failed completion launches=2 submissions=1 waits=1 readbacks=0 reset={reset:?}"
    );

    let variants = [("project_groups", None), ("project_simd_tile", Some(tile))];
    let mut samples = [Vec::new(), Vec::new()];
    for trial in 0..=5 {
        for index in 0..variants.len() {
            let variant = (trial + index + 1) % variants.len();
            let (kernel, pipeline) = variants[variant];
            let mut reset = TransferCounts::default();
            pair.poison(&mut reset);
            assert_eq!(reset.upload_bytes, result_bytes);
            let mut stats = ffi::Submission::default();
            let start = Instant::now();
            let actual = device
                .project_pair_with(pair, views, pipeline, &mut stats)
                .unwrap();
            let sync_ns = start.elapsed().as_nanos();
            for (p, (actual, expected)) in actual.iter().zip(expected).enumerate() {
                assert_eq!(actual.len(), expected.len());
                for (token, (actual, expected)) in actual.iter().zip(expected).enumerate() {
                    for (row, (actual, expected)) in
                        actual.values.iter().zip(&expected.values).enumerate()
                    {
                        assert_eq!(
                            actual, expected,
                            "{label} {kernel} projection {p} token {token} row {row}"
                        );
                    }
                    assert_eq!(actual.values.len(), expected.values.len());
                    assert_eq!(
                        actual.saturations, expected.saturations,
                        "{label} {kernel} projection {p} token {token}"
                    );
                }
            }
            let verified_ns = start.elapsed().as_nanos();
            let gpu_ns = assert_tile_launches(label, &stats, 2 * (1 - variant), 2 * variant);
            assert_eq!(stats.transfers, result_transfers);
            println!(
                "P70MH {label} {kernel} trial={trial} gpu_ns={gpu_ns} sync_decode_ns={sync_ns} \
                 verified_ns={verified_ns} submissions=1 waits=1 reset={reset:?} result={:?}",
                stats.transfers
            );
            if trial != 0 {
                samples[variant].push([u128::from(gpu_ns), sync_ns, verified_ns]);
            }
        }
    }
    for ((kernel, _), samples) in variants.into_iter().zip(&mut samples) {
        let summarize = |samples: &mut Vec<[u128; 3]>, metric: usize| {
            samples.sort_unstable_by_key(|sample| sample[metric]);
            (
                samples[samples.len() / 2][metric],
                samples.last().unwrap()[metric],
            )
        };
        let summary = [0, 1, 2].map(|metric| summarize(samples, metric));
        println!("P70MH {label} {kernel} gpu_sync_verified_median_worst_ns={summary:?}");
    }
}

fn run_tile_case(
    device: &ffi::Device,
    trace_pipeline: &ffi::TilePipeline,
    wide_pipeline: &ffi::widths::Kernels,
    geometry: &Geometry,
    first_row: usize,
    shape: WidthShape,
) {
    let address = match geometry.vocabulary_format() {
        None => AddressLayout::Linear,
        Some(1) => AddressLayout::RowBand,
        Some(2) => AddressLayout::ColumnBand,
        _ => unreachable!(),
    };
    let label = format!("{shape:?} {address:?} first_row={first_row}");
    let started = Instant::now();
    let PackedWidthFixture {
        layout,
        weights,
        scales,
        inputs,
        oracle_input,
    } = packed_width_fixture(shape, geometry, address, first_row);
    let oracle = oracle_input.oracle();
    let packed_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    let mut setup = TransferCounts::default();
    let matrix = device
        .upload_width_matrix(layout, &weights, &scales, &mut setup)
        .unwrap();
    let packed = device
        .upload_inputs(
            shape.columns(),
            shape.width,
            shape.tokens,
            &inputs,
            &oracle_input.peaks,
            &mut setup,
        )
        .unwrap();
    check_width_input_uploads(layout, shape.tokens, setup);
    println!(
        "P70MH {label} packing_and_oracle_ns={packed_ns} upload_setup_ns={} transfers={setup:?}",
        started.elapsed().as_nanos()
    );
    let first = ffi::Projection {
        matrix: &matrix,
        first_row,
        rows: shape.rows,
    };
    let second = ffi::Projection {
        matrix: &matrix,
        first_row: first_row + 1,
        rows: shape.rows - 1,
    };

    let mut wide = ffi::widths::Resident::new(
        device,
        wide_pipeline,
        first,
        &packed,
        device.width_scratch_available(),
    )
    .unwrap();
    let mut dots = ffi::Submission::default();
    wide.prepare_dots(&mut dots, |actual| {
        assert_eq!(actual.len(), oracle_input.dots.len());
        for (index, (actual, expected)) in actual.iter().zip(&oracle_input.dots).enumerate() {
            assert_eq!(
                actual, expected,
                "{label} scalar dot group-major index {index}"
            );
        }
    })
    .unwrap();
    let dots_ns = checked_gpu_time(&label, &dots);
    let mut full_wide = ffi::Submission::default();
    let mut reset = TransferCounts::default();
    wide.run(0, false, &mut reset, &mut full_wide, |actual, _| {
        assert_eq!(actual.len(), oracle.output.len());
        for (index, (actual, expected)) in actual.iter().zip(&oracle.output).enumerate() {
            assert_eq!(actual, expected, "{label} full wide cell {index}");
        }
    })
    .unwrap();
    let full_wide_ns = checked_gpu_time(&label, &full_wide);
    println!(
        "P70MH {label} scalar_dots_gpu_ns={dots_ns} transfers={:?} full_wide_gpu_ns={full_wide_ns} transfers={:?}",
        dots.transfers, full_wide.transfers
    );
    drop(wide);

    let mut trace_stats = ffi::Submission::default();
    let mut trace_reset = TransferCounts::default();
    device
        .trace_tile(
            trace_pipeline,
            first,
            &packed,
            &mut trace_reset,
            &mut trace_stats,
            |actual, trace| {
                assert_tile_groups(&oracle_input, trace);
                assert_eq!(actual.len(), oracle.output.len());
                for (index, (actual, expected)) in actual.iter().zip(&oracle.output).enumerate() {
                    assert_eq!(actual, expected, "{label} cooperative traced cell {index}");
                }
            },
        )
        .unwrap();
    let trace_ns = assert_tile_launches(&label, &trace_stats, 0, 1);
    assert_eq!(
        trace_stats.transfers,
        TransferCounts {
            readbacks: 2,
            readback_bytes: shape.cells() * (8 + shape.groups * size_of::<ffi::TileTrace>()),
            ..TransferCounts::default()
        }
    );
    println!(
        "P70MH {label} project_simd_tile_trace gpu_ns={trace_ns} reset={trace_reset:?} instrumentation={:?}",
        trace_stats.transfers
    );

    let expected = [0, 1].map(|skip| tile_expected_outputs(&oracle.output, shape.rows, skip));
    let mut pair = device
        .prepare_pair(packed, [first.rows, second.rows])
        .unwrap();
    check_tile_pair(device, &mut pair, [first, second], &expected, shape, &label);
}

struct TileScorer<'a> {
    projector: &'a MetalProjector,
    stats: Cell<WarmStats>,
    gpu_ns: Cell<u128>,
}

impl<'a> TileScorer<'a> {
    fn new(projector: &'a MetalProjector) -> Self {
        Self {
            projector,
            stats: Cell::default(),
            gpu_ns: Cell::default(),
        }
    }
}

impl Projector for TileScorer<'_> {
    fn project(&self, weights: ProjectionWeights<'_>, input: &[i32]) -> Result<ProjectionOutput> {
        Ok(self
            .project_batch(weights, &[input])?
            .pop()
            .expect("one Metal result"))
    }

    fn project_batch(
        &self,
        weights: ProjectionWeights<'_>,
        inputs: &[&[i32]],
    ) -> Result<Vec<ProjectionOutput>> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let mut stats = ffi::Submission::default();
        let result = self
            .projector
            .project_on_device_measured(weights, inputs, &mut stats);
        if let Err(error) = &result {
            eprintln!(
                "P70MH projection {} first_row={} rows={} tokens={} groups={} width={} failed: {error}",
                weights.name,
                weights.first_row,
                weights.rows,
                inputs.len(),
                weights.columns / weights.group_width(),
                weights.group_width(),
            );
            self.stats.update(|mut total| {
                total.record_projection(stats, true);
                total
            });
            return result;
        }
        let tile = usize::from(self.projector.device.tile.is_some());
        let gpu_ns = assert_tile_launches(weights.name, &stats, 1 - tile, tile);
        assert_eq!(
            stats.transfers,
            TransferCounts {
                uploads: 2,
                upload_bytes: inputs.len()
                    * (weights.columns + weights.columns / weights.group_width() * 4),
                readbacks: 1,
                readback_bytes: inputs.len() * weights.rows * 8,
            }
        );
        self.gpu_ns.set(self.gpu_ns.get() + u128::from(gpu_ns));
        self.stats.update(|mut total| {
            total.record_projection(stats, false);
            total
        });
        result
    }

    fn projection_fallback(&self, _: ProjectionWeights<'_>, error: &Error) -> Result<()> {
        Err(error.clone())
    }
}

fn tile_jobs() -> [Sequence; 2] {
    [
        Sequence {
            ids: vec![0, 7, 42, 4, 192, 7919],
            first: 3,
        },
        Sequence {
            ids: vec![1, 0, 19, 3],
            first: 1,
        },
    ]
}

fn assert_tile_forward(
    snapshot: &Arc<QuantizedWeights>,
    projector: &MetalProjector,
    scalar: Option<&MetalProjector>,
    label: &str,
) -> Vec<nacre_scorer::forward::ScoredLoss> {
    let jobs = tile_jobs();
    let cpu = Scorer::with_shared_quantized(Arc::clone(snapshot), GroupProjector);
    let device = Scorer::with_shared_quantized(Arc::clone(snapshot), TileScorer::new(projector));
    let expected = cpu.score_with_diagnostics(&jobs).unwrap();
    let (cpu_profiled, cpu_profile) = cpu.score_prefill_profiled(&jobs, 2).unwrap();
    assert_eq!(cpu_profiled, expected);
    assert_eq!(cpu_profile.fallbacks, Default::default());
    println!("P70MH {label} CPU control device_launches=0 scores={expected:?}");
    for (job, expected) in jobs.iter().zip(&expected) {
        let mut reference = cpu.session().unwrap();
        let mut actual = device.session().unwrap();
        let mut loss = 0;
        for (position, ids) in job.ids.windows(2).enumerate() {
            let hidden = reference.push_hidden(ids[0]).unwrap();
            let gpu_hidden = actual.push_hidden(ids[0]).unwrap();
            assert_eq!(gpu_hidden, hidden, "{label} hidden at {position}");
            if position + 1 >= job.first as usize {
                let expected_logits = reference.logits_for(&hidden).unwrap();
                let logits = actual.logits_for(&gpu_hidden).unwrap();
                for (id, (actual, expected)) in logits.iter().zip(&expected_logits).enumerate() {
                    assert_eq!(actual, expected, "{label} position {position} logit {id}");
                }
                assert_eq!(logits.len(), expected_logits.len());
                let actual_loss = nacre_scorer::jobs::token_loss(&logits, ids[1]).unwrap();
                let expected_loss =
                    nacre_scorer::jobs::token_loss(&expected_logits, ids[1]).unwrap();
                assert_eq!(
                    actual_loss, expected_loss,
                    "{label} position {position} target {}",
                    ids[1]
                );
                loss += actual_loss;
            }
            assert_eq!(
                actual.diagnostics(),
                reference.diagnostics(),
                "{label} position {position}"
            );
        }
        assert_eq!(loss, expected.loss);
    }
    let context = &jobs[0].ids[..jobs[0].ids.len() - 1];
    let mut resumed = device.session().unwrap();
    resumed.prefill_hidden(&context[..2]).unwrap();
    let hidden = resumed.prefill_hidden(&context[2..]).unwrap();
    assert_eq!(
        hidden,
        cpu.session().unwrap().prefill_hidden(context).unwrap()
    );
    let alone = device.score_prefill(&jobs[..1], 1).unwrap();
    assert_eq!(alone, expected[..1]);
    let reversed = [jobs[1].clone(), jobs[0].clone()];
    let reversed_result = device.score_prefill(&reversed, 2).unwrap();
    assert_eq!(reversed_result, [expected[1], expected[0]]);
    let (profiled, profile) = device.score_prefill_profiled(&jobs, 2).unwrap();
    assert_eq!(profiled, expected);
    assert_eq!(profile.fallbacks, Default::default());
    assert_eq!(profile.layers.len(), cpu_profile.layers.len());
    for (actual, expected) in profile.layers.iter().zip(&cpu_profile.layers) {
        assert_eq!(actual.routes, expected.routes);
    }
    let audit = device.projector().stats.take();
    assert!(audit.submissions > 0);
    assert_eq!(audit.submissions, audit.completion_waits);
    assert!(!audit.has_fallback());
    println!(
        "P70MH {label} strict counters={audit:?} scorer_fallbacks={:?}",
        profile.fallbacks
    );

    if let Some(scalar) = scalar {
        let scalar = Scorer::with_shared_quantized(Arc::clone(snapshot), TileScorer::new(scalar));
        let variants = [("project_groups", &scalar), ("project_simd_tile", &device)];
        let mut samples = [Vec::new(), Vec::new()];
        for trial in 0..=5 {
            for i in 0..variants.len() {
                let index = (i + trial) % variants.len();
                let (kernel, scorer) = variants[index];
                scorer.projector().stats.take();
                scorer.projector().gpu_ns.take();
                let start = Instant::now();
                let scores = scorer.score_prefill(&jobs, 2).unwrap();
                assert_eq!(scores, expected, "{label} {kernel} ordered scores");
                let wall_ns = start.elapsed().as_nanos();
                let gpu_ns = scorer.projector().gpu_ns.take();
                let stats = scorer.projector().stats.take();
                assert!(stats.submissions > 0);
                assert_eq!(stats.submissions, stats.completion_waits);
                assert!(!stats.has_fallback());
                println!(
                    "P70MH {label} isolated full scoring {kernel} trial={trial} gpu_ns={gpu_ns} verified_wall_ns={wall_ns} {stats:?}"
                );
                if trial != 0 {
                    samples[index].push((wall_ns, gpu_ns));
                }
            }
        }
        for ((kernel, _), samples) in variants.into_iter().zip(&mut samples) {
            samples.sort_unstable_by_key(|sample| sample.0);
            let wall = (samples[samples.len() / 2].0, samples.last().unwrap().0);
            samples.sort_unstable_by_key(|sample| sample.1);
            let gpu = (samples[samples.len() / 2].1, samples.last().unwrap().1);
            println!(
                "P70MH {label} isolated full scoring {kernel} wall_median_worst_ns={wall:?} gpu_median_worst_ns={gpu:?}"
            );
        }
    } else {
        assert_eq!(device.score_prefill(&jobs, 2).unwrap(), expected);
    }
    expected
}

fn tile_snapshots() -> [Arc<QuantizedWeights>; 4] {
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let mut weights = dense_fixture();
    let begin = Instant::now();
    let source = store.ingest(&weights).unwrap();
    let before = Arc::new(QuantizedWeights::from_store(&store, &source).unwrap());
    println!(
        "P70MH tiny store_and_pack_ns={}",
        begin.elapsed().as_nanos()
    );
    weights.tensor_mut("lm_head.weight").unwrap()[0] = 2.0;
    let target = store.ingest(&weights).unwrap();
    let patch = Patch::build(
        release(&source, 0),
        release(&target, 1),
        &source,
        target.clone(),
    )
    .unwrap();
    let verified = patch.verify(&source, |_, _| Ok(())).unwrap();
    store
        .apply(&verified, |_, _| panic!("already ingested"))
        .unwrap();
    let after = Arc::new(before.requantize(&store, &verified).unwrap());
    let rollback = Patch::build(
        release(&target, 1),
        release(&source, 2),
        &target,
        source.clone(),
    )
    .unwrap();
    let verified = rollback.verify(&target, |_, _| Ok(())).unwrap();
    store
        .apply(&verified, |_, _| panic!("original fields retained"))
        .unwrap();
    let rolled = Arc::new(after.requantize(&store, &verified).unwrap());
    drop(store);
    let reopen_start = Instant::now();
    let reopened = Store::open(&scratch.0).unwrap();
    let manifest = reopened.read_manifest(source.model_hash()).unwrap();
    let cold = Arc::new(QuantizedWeights::from_store(&reopened, &manifest).unwrap());
    println!(
        "P70MH tiny cold reopen and packing ns={}",
        reopen_start.elapsed().as_nanos()
    );
    [before, after, rolled, cold]
}

#[test]
fn cooperative_tile_cpu_snapshot_and_growth_fixtures() {
    let scores = tile_snapshots().map(|snapshot| {
        Scorer::with_shared_quantized(snapshot, GroupProjector)
            .score_with_diagnostics(&tile_jobs())
            .unwrap()
    });
    assert_ne!(scores[0], scores[1]);
    assert_eq!(scores[0], scores[2]);
    assert_eq!(scores[0], scores[3]);
    let [before, grown] = [512, 768].map(|columns| {
        packed_width_fixture(
            WidthShape {
                rows: 33,
                tokens: 3,
                groups: columns / 64,
                width: 64,
            },
            &Geometry::tiled_columns(2, columns).unwrap(),
            AddressLayout::ColumnBand,
            255,
        )
    });
    assert_eq!(before.weights, grown.weights[..before.weights.len()]);
    assert_eq!(before.scales, grown.scales[..before.scales.len()]);
    println!("P70MH CPU snapshot and growth controls device_launches=0 scores={scores:?}");
    check_authenticated_launch_slices(None);
}

fn check_tile_snapshots(device: Rc<ffi::Device>) {
    let [before, after, rolled, cold] = tile_snapshots();
    let mut setup = WarmStats::default();
    let start = Instant::now();
    let old = MetalProjector::prepare(device, &before, None, true, &mut setup, None).unwrap();
    println!(
        "P70MH tiny cooperative weights_upload_ns={} setup={setup:?}",
        start.elapsed().as_nanos()
    );
    let scalar = MetalProjector::new_for_warm(&before, true, &mut setup).unwrap();
    println!("P70MH tiny scalar setup={setup:?}");
    let expected = assert_tile_forward(&before, &old, Some(&scalar), "tiny genesis");

    let head = before.matrix("lm_head.weight").unwrap();
    let input = [ACTIVATION_MAX; 16];
    let cpu = GroupProjector.project_batch(head, &[&input]).unwrap();
    let mut resident = old.prepare_resident_batch([head, head], &[&input]).unwrap();
    let mut failed = ffi::Submission::default();
    let mut reset = TransferCounts::default();
    resident.pair.poison(&mut reset);
    old.device.fail_next_completion.set(true);
    assert!(matches!(
        resident.project_pair_measured(head, head, &mut failed),
        Err(Error::Projection("injected Metal completion failure"))
    ));
    assert_eq!(
        (
            failed.tile_launches,
            failed.submissions,
            failed.completion_waits,
            failed.failed_completions
        ),
        (2, 1, 1, 1)
    );
    assert_eq!(failed.transfers, TransferCounts::default());
    resident.pair.poison(&mut reset);
    let mut retried = ffi::Submission::default();
    assert_eq!(
        resident
            .project_pair_measured(head, head, &mut retried)
            .unwrap(),
        [cpu.clone(), cpu.clone()]
    );
    assert_tile_launches("authenticated resident pair retry", &retried, 0, 2);
    assert_eq!(
        retried.transfers,
        TransferCounts {
            readbacks: 1,
            readback_bytes: 2 * head.rows * 8,
            ..TransferCounts::default()
        }
    );

    // Run the public strict/permissive batch entry with the same unchanged input.
    old.device.fail_next_completion.set(true);
    assert!(matches!(
        old.project_batch(head, &[&input]),
        Err(Error::Projection("injected Metal completion failure"))
    ));
    let strict = old.take_warm_stats();
    assert_eq!(
        (
            strict.submissions,
            strict.completion_waits,
            strict.failed_device_calls,
            strict.cpu_selections,
            strict.transfers.readbacks
        ),
        (1, 1, 1, 0, 0)
    );
    let mut permissive = old.for_snapshot(&before).unwrap();
    permissive.strict = false;
    permissive.device.fail_next_completion.set(true);
    assert_eq!(permissive.project_batch(head, &[&input]).unwrap(), cpu);
    let replay = permissive.take_warm_stats();
    assert_eq!(
        (
            replay.submissions,
            replay.completion_waits,
            replay.failed_device_calls,
            replay.cpu_selections,
            replay.transfers.readbacks
        ),
        (1, 1, 1, 1, 0)
    );
    println!("P70MH authenticated strict failed={strict:?} permissive CPU replay={replay:?}");

    let scorer = Scorer::with_shared_quantized(Arc::clone(&before), TileScorer::new(&old));
    let mut interrupted = scorer.session().unwrap();
    old.device.fail_next_completion.set(true);
    assert_eq!(
        interrupted.push_hidden(0),
        Err(Error::Projection("injected Metal completion failure"))
    );
    assert_eq!(
        interrupted.push_hidden(0),
        Err(Error::Projection("invalidated forward cache"))
    );
    let interrupted = scorer.projector().stats.take();
    assert_eq!(
        (
            interrupted.submissions,
            interrupted.completion_waits,
            interrupted.failed_device_calls
        ),
        (1, 1, 1)
    );
    assert_eq!(interrupted.transfers.readbacks, 0);
    assert_eq!(scorer.score_prefill(&tile_jobs(), 2).unwrap(), expected);
    println!("P70MH authenticated interrupted session={interrupted:?} fresh session matched");

    let changed = old.for_snapshot(&after).unwrap();
    let unchanged = "layers.0.self_attn.q_proj.weight";
    assert!(Rc::ptr_eq(
        &old.tensors[unchanged],
        &changed.tensors[unchanged]
    ));
    assert!(!Rc::ptr_eq(
        &old.tensors["lm_head.weight"],
        &changed.tensors["lm_head.weight"]
    ));
    let changed_head = after.matrix("lm_head.weight").unwrap();
    assert!(matches!(
        old.prepare_resident_batch([head, changed_head], &[&input]),
        Err(Error::Projection("Metal snapshot mismatch"))
    ));
    let changed_scores = assert_tile_forward(&after, &changed, None, "tiny changed group");
    assert_ne!(changed_scores, expected);

    let rolled_projector = changed.for_snapshot(&rolled).unwrap();
    assert_eq!(
        assert_tile_forward(&rolled, &rolled_projector, None, "tiny rollback"),
        expected
    );
    let start = Instant::now();
    let cold_projector =
        MetalProjector::new_with_cooperative_projection(&cold, true, &mut setup).unwrap();
    println!(
        "P70MH tiny cold compilation and upload ns={} setup={setup:?}",
        start.elapsed().as_nanos()
    );
    assert_eq!(
        assert_tile_forward(&cold, &cold_projector, None, "tiny cold reopen"),
        expected
    );
}

fn tile_launch_head(store: &Store, columns: usize) -> (Manifest, QuantizedWeights) {
    let launch = Config::nacre();
    let config = if columns == launch.h {
        launch
    } else {
        launch.grown(None, GrowthAxis::Residual, columns).unwrap()
    };
    // Keep only the first two row bands of the two launch columns nonzero.
    // The full canonical manifest binds every chunk, including zero fields.
    let manifest = Manifest::build(config, |spec, geometry, chunk| {
        let rows_per_column_band = V / 256;
        let len = geometry.chunk_elements(chunk)?;
        if spec.name == "lm_head.weight"
            && chunk / rows_per_column_band < 2
            && chunk % rows_per_column_band < 2
        {
            let bytes: Vec<_> = (0..len)
                .flat_map(|i| {
                    let code = ((i * 13 + chunk * 11) % 31) as i32 - 15;
                    (code as f32 * 0.125).to_le_bytes()
                })
                .collect();
            store.put_field(&bytes)
        } else {
            nacre_store::zero_hash(len)
        }
    })
    .unwrap();
    let hash = store.put_manifest(&manifest).unwrap();
    let manifest = store.read_manifest(hash).unwrap();
    let snapshot = QuantizedWeights::from_store(store, &manifest).unwrap();
    assert_eq!(snapshot.model_hash(), hash);
    (manifest, snapshot)
}

fn check_authenticated_launch_slices(metal: Option<(&ffi::Device, &ffi::TilePipeline)>) {
    const HEAD: &str = "lm_head.weight";
    let scratch = Scratch::new();
    let store = Store::open(&scratch.0).unwrap();
    let mut baseline: Option<([nacre_store::Hash; 4], Vec<u64>)> = None;
    for columns in [512, 768] {
        let started = Instant::now();
        let (manifest, snapshot) = tile_launch_head(&store, columns);
        let tensor = manifest
            .tensors()
            .iter()
            .find(|tensor| tensor.name() == HEAD)
            .unwrap();
        let band_stride = V / 256;
        let digests = [0, 1, band_stride, band_stride + 1].map(|chunk| tensor.chunks()[chunk]);
        let mut band = snapshot.matrix(HEAD).unwrap();
        let full = band;
        band.first_row = 255;
        band.rows = 33;
        let width = band.group_width();
        assert_eq!(width, 64);
        let tokens = metal.map_or(3, |(device, _)| {
            device
                .tile
                .as_ref()
                .unwrap()
                .geometry(width)
                .unwrap()
                .tokens
                + 1
        });
        let shape = WidthShape {
            rows: band.rows,
            tokens,
            groups: columns / width,
            width,
        };
        let hidden: Vec<Vec<i32>> = (0..tokens)
            .map(|token| {
                (0..columns)
                    .map(|i| {
                        if i < 512 {
                            (((token * 7 + i) % 23) as i32 - 11) * A
                        } else {
                            0
                        }
                    })
                    .collect()
            })
            .collect();
        let inputs: Vec<_> = hidden.iter().map(Vec::as_slice).collect();
        let mut fixture = WidthFixture::new(shape);
        for (token, input) in inputs.iter().enumerate() {
            let (codes, peaks) = quantize_activations(input, width).unwrap();
            for row in 0..shape.rows {
                for (group, &peak) in peaks.iter().enumerate() {
                    let logical = (band.first_row + row) * columns + group * width;
                    let (chunk, local) = tensor.geometry().locate(logical as u128).unwrap();
                    let block = &band.blocks()[chunk];
                    let scale = block.scales()[local / width];
                    let dot = block.codes()[local..local + width]
                        .iter()
                        .zip(&codes[group * width..][..width])
                        .map(|(&w, &a)| i32::from(w) * i32::from(a))
                        .sum();
                    fixture.dots[group * shape.cells() + token * shape.rows + row] = dot;
                    fixture.scales[row * shape.groups + group] = scale;
                    fixture.peaks[token * shape.groups + group] = peak;
                }
            }
        }
        let oracle = fixture.oracle();
        let cpu_band = GroupProjector.project_batch(band, &inputs).unwrap();
        assert_eq!(
            cpu_band,
            tile_expected_outputs(&oracle.output, shape.rows, 0)
        );
        assert!(
            cpu_band
                .iter()
                .any(|output| output.values.iter().any(|&value| value != 0))
        );
        let mut logits = GroupProjector.project_batch(full, &inputs).unwrap();
        let loss_ticks = |logits: &[ProjectionOutput]| {
            logits
                .iter()
                .enumerate()
                .map(|(token, output)| {
                    let target = (band.first_row + token % band.rows) as u32;
                    nacre_scorer::jobs::token_loss(&output.values, target).unwrap()
                })
                .collect::<Vec<_>>()
        };
        let expected = loss_ticks(&logits);
        println!(
            "P70MH authenticated launch slice columns={columns} model={} cold_and_cpu_ns={} CPU device_launches=0",
            hex(snapshot.model_hash()),
            started.elapsed().as_nanos()
        );
        if let Some((device, trace_pipeline)) = metal {
            let mut setup = TransferCounts::default();
            let matrix = device
                .upload_measured(band.blocks(), None, &mut setup)
                .unwrap();
            let packed = upload_inputs(device, &inputs, columns, width, &mut setup).unwrap();
            let view = ffi::Projection {
                matrix: &matrix,
                first_row: band.first_row,
                rows: band.rows,
            };
            let mut reset = TransferCounts::default();
            let mut stats = ffi::Submission::default();
            device
                .trace_tile(
                    trace_pipeline,
                    view,
                    &packed,
                    &mut reset,
                    &mut stats,
                    |output, trace| {
                        assert_tile_groups(&fixture, trace);
                        assert_eq!(output, oracle.output);
                        for (row, cells) in logits.iter_mut().zip(output.chunks_exact(band.rows)) {
                            let band_end = band.first_row + band.rows;
                            for (logit, cell) in
                                row.values[band.first_row..band_end].iter_mut().zip(cells)
                            {
                                *logit = cell[0];
                            }
                        }
                    },
                )
                .unwrap();
            let gpu_ns = assert_tile_launches("authenticated launch trace", &stats, 0, 1);
            let losses = loss_ticks(&logits);
            assert_eq!(losses, expected);
            println!(
                "P70MH authenticated launch slice columns={columns} gpu_ns={gpu_ns} setup={setup:?} reset={reset:?} result={:?} host_loss_ticks={losses:?}",
                stats.transfers
            );
        }
        if let Some((old_digests, old_losses)) = &baseline {
            assert_eq!(&digests, old_digests);
            assert_eq!(&expected, old_losses);
        } else {
            baseline = Some((digests, expected));
        }
    }
}

#[test]
fn pilot_metal_simd_tile() {
    cooperative_tile_admits_measured_lanes_and_scratch();
    assert!(
        ffi::has_device(),
        "P70MH requires a real Metal device; MTLCreateSystemDefaultDevice returned None"
    );
    let start = Instant::now();
    let device = Rc::new(
        ffi::Device::with_cooperative_projection(true)
            .expect("P70MH cooperative pipeline initialization failed"),
    );
    let tile = device.tile.as_ref().unwrap();
    println!(
        "P70MH {} limits(lanes,thread_limit,dynamic_bytes)={:?} queue_setup_ns={} worker={:?} free_working_set_bytes={}",
        device.width_device_info(),
        tile.limits(),
        start.elapsed().as_nanos(),
        std::thread::current().id(),
        device.width_scratch_available()
    );
    let start = Instant::now();
    let trace =
        ffi::TilePipeline::trace(&device).expect("P70MH trace pipeline initialization failed");
    let wide =
        ffi::widths::Kernels::new(&device).expect("P70MH wide control initialization failed");
    println!(
        "P70MH trace_limits={:?} trace_and_wide_setup_ns={}",
        trace.limits(),
        start.elapsed().as_nanos()
    );
    check_exact_ties_carries_and_saturation(&device);
    device.check_width_buffer_limits();
    for width in [1, 2, 4, 8, 16, 32, 64] {
        let geometry = Geometry::linear(&[320, 17 * width]).unwrap();
        let token_tile = tile.geometry(width).unwrap().tokens;
        for (offset, start) in [255, 256, 257].into_iter().enumerate() {
            let shape = WidthShape {
                rows: 9,
                tokens: (token_tile + offset - 1).max(1),
                groups: 17,
                width,
            };
            run_tile_case(&device, &trace, &wide, &geometry, start, shape);
        }
    }
    for geometry in [
        Geometry::tiled_bands(2).unwrap(),
        Geometry::tiled_columns(2, 512).unwrap(),
        Geometry::tiled_columns(2, 768).unwrap(),
    ] {
        for start in [255, 256, 257] {
            let shape = WidthShape {
                rows: 33,
                tokens: tile.geometry(64).unwrap().tokens + 1,
                groups: geometry.shape()[1] / 64,
                width: 64,
            };
            run_tile_case(&device, &trace, &wide, &geometry, start, shape);
        }
    }
    let down = Geometry::linear(&[512, 512]).unwrap();
    run_tile_case(
        &device,
        &trace,
        &wide,
        &down,
        0,
        WidthShape {
            rows: 512,
            tokens: 33,
            groups: 32,
            width: 16,
        },
    );
    check_authenticated_launch_slices(Some((&device, &trace)));
    check_tile_snapshots(device);
}

fn check_fused_metal_finishes(placement: Placement, meter: &Meter) -> Result<()> {
    for finish in Finish::ALL {
        let mut setup = TransferCounts::default();
        let device = ffi::Device::with_finish(meter.clone(), placement, finish, &mut setup)?;
        for width in [1, 4, 16, 64] {
            for groups in [15, 16, 17] {
                let shape = WidthShape {
                    rows: 17,
                    tokens: 9,
                    groups,
                    width,
                };
                let layout = Layout {
                    rows: shape.rows,
                    columns: shape.columns(),
                    width,
                    address: AddressLayout::Linear,
                };
                let mut reference = WidthFixture::new(shape);
                let mut codes = vec![127i8; layout.elements()];
                let scales = vec![1u32 << 28; shape.rows * groups];
                reference.scales.copy_from_slice(&scales);
                reference.peaks.fill(ACTIVATION_MAX as u32);
                let mut input = vec![127i8; shape.tokens * shape.columns()];
                for row in 0..shape.rows {
                    for g in 0..groups {
                        let negative = (row + g / 16) % 2 == 1;
                        let offset = row * shape.columns() + g * width;
                        if negative {
                            codes[offset..offset + width].fill(-127);
                        }
                    }
                }
                for token in 0..shape.tokens {
                    if token % 2 == 1 {
                        let offset = token * shape.columns();
                        input[offset..offset + shape.columns()].fill(-127);
                    }
                    for row in 0..shape.rows {
                        for g in 0..groups {
                            let magnitude = (width as i32) * 127 * 127;
                            reference.dots[g * shape.cells() + token * shape.rows + row] =
                                if (row + token + g / 16) % 2 == 0 {
                                    magnitude
                                } else {
                                    -magnitude
                                };
                        }
                    }
                }
                let expected = reference.oracle();
                let matrix = device.upload_width_matrix(layout, &codes, &scales, &mut setup)?;
                let inputs = device.upload_inputs(
                    shape.columns(),
                    width,
                    shape.tokens,
                    &input,
                    &reference.peaks,
                    &mut setup,
                )?;
                let view = ffi::Projection {
                    matrix: &matrix,
                    first_row: 0,
                    rows: shape.rows,
                };
                let mut counter_copies = TransferCounts::default();
                let before = device.wide_continuations(&mut counter_copies)?;
                let run = || {
                    let mut stats = ffi::Submission::with_poisoned_projection();
                    let wall = Instant::now();
                    device.project_with(view, &inputs, &mut stats, |output| {
                        assert_eq!(output, expected.output);
                        Ok(())
                    })?;
                    assert_eq!((stats.scalar_launches, stats.tile_launches), (0, 1));
                    assert_eq!(
                        (
                            stats.submissions,
                            stats.completion_waits,
                            stats.failed_completions
                        ),
                        (1, 1, 0)
                    );
                    println!(
                        "Metal fused {finish:?} {shape:?} wall={:?} gpu_ns={} transfers={:?}",
                        wall.elapsed(),
                        checked_gpu_time("fused projection", &stats),
                        stats.transfers
                    );
                    Ok::<_, Error>(())
                };
                run()?;
                let recoveries = device.wide_continuations(&mut counter_copies)? - before;
                assert_eq!(
                    recoveries,
                    expected.wide_continuations(finish),
                    "{finish:?} {shape:?}",
                );
                if width == 16 && groups == 17 {
                    let usage = meter.usage();
                    device.fail_next_completion.set(true);
                    assert!(matches!(run(), Err(Error::Resource(resource))
                        if resource.phase == nacre_scorer::allowance::Phase::Completion));
                    assert!(
                        meter
                            .usage()
                            .failed
                            .get(nacre_scorer::allowance::ResourceKind::Waits)
                            > usage
                                .failed
                                .get(nacre_scorer::allowance::ResourceKind::Waits)
                    );
                    run()?;
                }
            }
        }
        let row_band = Geometry::tiled_bands(2).unwrap();
        let column_band = Geometry::tiled_columns(2, row_band.shape()[1]).unwrap();
        for (geometry, address) in [
            (&row_band, AddressLayout::RowBand),
            (&column_band, AddressLayout::ColumnBand),
        ] {
            let shape = WidthShape {
                rows: 17,
                tokens: 9,
                groups: geometry.shape()[1] / 64,
                width: 64,
            };
            for first_row in [255, 256, 257] {
                let fixture = packed_width_fixture(shape, geometry, address, first_row);
                let matrix = device.upload_width_matrix(
                    fixture.layout,
                    &fixture.weights,
                    &fixture.scales,
                    &mut setup,
                )?;
                let inputs = device.upload_inputs(
                    shape.columns(),
                    shape.width,
                    shape.tokens,
                    &fixture.inputs,
                    &fixture.oracle_input.peaks,
                    &mut setup,
                )?;
                let expected = fixture.oracle_input.oracle();
                let mut stats = ffi::Submission::with_poisoned_projection();
                let view = ffi::Projection {
                    matrix: &matrix,
                    first_row,
                    rows: shape.rows,
                };
                let mut counter_copies = TransferCounts::default();
                let before = device.wide_continuations(&mut counter_copies)?;
                device.project_with(view, &inputs, &mut stats, |output| {
                    assert_eq!(
                        output, expected.output,
                        "{finish:?} {address:?} row {first_row}"
                    );
                    Ok(())
                })?;
                assert_eq!(
                    device.wide_continuations(&mut counter_copies)? - before,
                    expected.wide_continuations(finish),
                    "{finish:?} {address:?} row {first_row}",
                );
                println!(
                    "Metal fused {finish:?} {address:?} row {first_row} gpu_ns={} transfers={:?}",
                    checked_gpu_time("fused projection across tiles", &stats),
                    stats.transfers
                );
                assert_eq!((stats.scalar_launches, stats.tile_launches), (0, 1));
                assert_eq!(
                    (
                        stats.submissions,
                        stats.completion_waits,
                        stats.failed_completions
                    ),
                    (1, 1, 0)
                );
            }
        }
        println!("Metal fused {finish:?} setup transfers {setup:?}");
    }
    Ok(())
}

#[test]
fn pilot_metal_finish_selector() -> Result<()> {
    if std::env::consts::ARCH != "aarch64" {
        return Err(Error::Projection("P70FS requires native Apple M-series"));
    }
    // Match the native discovery requirement of the causal-stack gate.
    let placement = MetalProjector::system_placement(0)?;
    pilot_resident_metal_widths();
    check_fused_metal_finishes(
        placement,
        &Meter::new(causal_stack::allowance(), Default::default()),
    )?;
    let (tiny, launch) = causal_stack::qualify_finish(placement)?;
    causal_stack::qualify(tiny, launch)
}

#[test]
fn pilot_metal_causal_stack() -> Result<()> {
    causal_stack::qualify(Finish::Wide, Finish::Wide)
}

mod causal_stack {
    use std::{collections::BTreeMap, time::Duration};

    use nacre_model::{AttentionKind, AttentionShape, Block, FeedForward};
    use nacre_scorer::{
        SaturationCounter, ScoredLoss,
        allowance::{
            Amounts, Cancellation, Cause, DeviceCall, Outcome, Phase, Placement, PrefillGrant,
            ResourceKind, Usage, strict_attempt,
        },
        forward::{SHARED_CONTEXT_IDS, StageCounters, prefill_memory},
        jobs::token_loss,
        mixing::{STREAMS, head_mean},
        nonlinear::{layer_norm, rms_fixed, softmax},
        sparse::{self, POOL_SIZE},
        weights::{FallbackCounts, count_fallbacks},
    };

    use super::*;

    pub(super) fn reconcile_commands(
        before: Usage,
        after: Usage,
        intervals: &[ffi::CommandInterval],
    ) {
        use ResourceKind::{Submissions, Waits, Work};
        let count = intervals.len() as u128;
        let passed = intervals.iter().filter(|command| command.completed).count() as u128;
        assert_eq!(
            count,
            after.attempted.get(Submissions) - before.attempted.get(Submissions)
        );
        assert_eq!(
            count,
            after.attempted.get(Waits) - before.attempted.get(Waits)
        );
        assert_eq!(
            passed,
            after.completed.get(Waits) - before.completed.get(Waits)
        );
        assert_eq!(
            intervals
                .iter()
                .map(|command| command.issued_work)
                .sum::<u128>(),
            after.attempted.get(Work) - before.attempted.get(Work)
        );
        assert_eq!(
            intervals
                .iter()
                .filter(|command| command.completed)
                .map(|command| command.issued_work)
                .sum::<u128>(),
            after.completed.get(Work) - before.completed.get(Work)
        );
        let mut totals = BTreeMap::<&str, (usize, u128, u128)>::new();
        for command in intervals {
            assert!(!command.completed || command.device_completed);
            assert!(!command.kernels.is_empty());
            let mut work = 0;
            for kernel in &command.kernels {
                assert!(kernel.grid.into_iter().all(|axis| axis > 0));
                let summary = totals.entry(&kernel.name).or_default();
                summary.0 += 1;
                let (useful, issued) = kernel
                    .useful_and_issued
                    .unwrap_or_else(|| panic!("missing work model for {kernel:?}"));
                assert!(useful > 0 && useful <= issued, "{kernel:?}");
                summary.1 += useful;
                summary.2 += issued;
                work += issued;
            }
            assert_eq!(work, command.issued_work, "{command:?}");
        }
        println!(
            "Metal commands={count} completed={passed} kernel dispatches/useful/issued={totals:?}"
        );
    }

    pub(super) fn allowance() -> Amounts {
        use ResourceKind::*;
        [
            Workers,
            HostBytes,
            DeviceBytes,
            PinnedBytes,
            ScratchBytes,
            StorageBytes,
            UploadBytes,
            UploadCalls,
            DownloadBytes,
            DownloadCalls,
            SetupCalls,
            DeviceCopyBytes,
            DeviceCopyCalls,
            Submissions,
            Waits,
            Work,
        ]
        .into_iter()
        .fold(Amounts::default(), |limits, kind| {
            limits.with(kind, u128::MAX)
        })
    }

    fn items() -> [Sequence; 3] {
        let sequence = |len: u32, first: u32, offset: u32| {
            let mut ids = (0..len)
                .map(|pos| (pos * 11 + offset) % 97u32)
                .collect::<Vec<_>>();
            ids[first as usize] = 0;
            *ids.last_mut().unwrap() = (V - 1) as u32;
            Sequence { ids, first }
        };
        [sequence(4, 1, 7), sequence(17, 15, 36), sequence(10, 4, 53)]
    }

    fn grant(scorer: &Scorer<impl Projector>, items: &[Sequence], rows: usize) -> PrefillGrant {
        let state_ids = items.iter().map(|item| item.ids.len()).sum::<usize>();
        let plan = prefill_memory(scorer.config());
        PrefillGrant {
            rows,
            logit_bytes: rows * V * size_of::<i32>(),
            state_ids,
            state_bytes: state_ids as u128 * plan.per_context_id
                + rows.min(items.len()) as u128 * plan.per_sequence,
        }
    }

    fn read_cpu(cpu: &Scorer<LinearLayerCpuOracle>, items: &[Sequence]) -> Result<Reference> {
        let (serial, fallback) = count_fallbacks(|| {
            items
                .iter()
                .map(|item| {
                    let mut session = cpu.session()?;
                    let mut positions = Vec::new();
                    let mut loss = 0;
                    for (offset, pair) in item.ids.windows(2).enumerate() {
                        let hidden = session.push_hidden(pair[0])?;
                        let target = (offset + 1 >= item.first as usize).then_some(pair[1]);
                        let tick = target
                            .map(|id| {
                                let logits = session.logits_for(&hidden)?;
                                token_loss(&logits, id)
                            })
                            .transpose()?;
                        loss += tick.unwrap_or(0);
                        positions.push((hidden, tick));
                    }
                    Ok((
                        ScoredLoss {
                            loss,
                            saturations: *session.diagnostics(),
                        },
                        positions,
                    ))
                })
                .collect::<Result<Vec<_>>>()
        });
        assert_eq!(fallback, FallbackCounts::default());
        let (scores, positions): (Vec<_>, Vec<_>) = serial?.into_iter().unzip();
        let mut counters = StageCounters::default();
        assert_eq!(
            cpu.score_prefill_admitted(items, grant(cpu, items, 1), true, &mut counters)?,
            scores
        );
        assert_eq!(counters.fallbacks, FallbackCounts::default());
        Ok(Reference {
            scores,
            positions,
            routes: counters
                .layers
                .into_iter()
                .map(|layer| layer.routes)
                .collect(),
        })
    }

    type Position = (Vec<i32>, Option<u64>);

    struct Reference {
        scores: Vec<ScoredLoss>,
        positions: Vec<Vec<Position>>,
        routes: Vec<BTreeMap<u32, u64>>,
    }

    fn verify(
        expected: &Reference,
        items: &[Sequence],
        actual: &[ScoredLoss],
        counters: &StageCounters,
    ) {
        assert_eq!(actual.len(), items.len());
        assert_eq!(counters.target_ticks.len(), items.len());
        assert_eq!(counters.fallbacks, FallbackCounts::default());
        for (sequence, item) in items.iter().enumerate() {
            let ticks = &counters.target_ticks[sequence];
            assert_eq!(
                ticks.len(),
                item.ids.len() - item.first as usize,
                "sequence {sequence} mask"
            );
            for (offset, (&actual, expected)) in ticks
                .iter()
                .zip(
                    expected.positions[sequence]
                        .iter()
                        .filter_map(|(_, tick)| *tick),
                )
                .enumerate()
            {
                let position = offset + item.first as usize;
                assert_eq!(
                    actual, expected,
                    "sequence {sequence} position {position}, target {}",
                    item.ids[position]
                );
            }
            assert_eq!(
                actual[sequence], expected.scores[sequence],
                "sequence {sequence} totals and diagnostics"
            );
        }
        assert_eq!(counters.layers.len(), expected.routes.len());
        for (layer, (actual, expected)) in counters.layers.iter().zip(&expected.routes).enumerate()
        {
            assert_eq!(&actual.routes, expected, "layer {layer} route counts");
        }
    }

    fn edit(
        store: &Store,
        old: &QuantizedWeights,
        from: &Manifest,
        to: &Manifest,
        height: u64,
    ) -> QuantizedWeights {
        let patch = Patch::build(
            release(from, height),
            release(to, height + 1),
            from,
            to.clone(),
        )
        .unwrap();
        let patch = patch.verify(from, |_, _| Ok(())).unwrap();
        store
            .apply(&patch, |_, _| panic!("fixture fields are already stored"))
            .unwrap();
        old.requantize(store, &patch).unwrap()
    }

    fn snapshots(mut check: impl FnMut(&str, Arc<QuantizedWeights>) -> Result<()>) -> Result<()> {
        let directory = Scratch::new();
        let store = Store::open(&directory.0).unwrap();
        let genesis = store
            .ingest(&Weights::zero(Config::nacre_tiny()).unwrap())
            .unwrap();
        check(
            "tiny genesis",
            Arc::new(QuantizedWeights::from_store(&store, &genesis)?),
        )?;
        let mut weights = dense_fixture();
        // Keep equal query logits on the sparse branch with nonzero values.
        weights
            .tensor_mut("layers.3.self_attn.q_b_proj.weight")
            .unwrap()
            .fill(0.0);
        let active = store.ingest(&weights).unwrap();
        check(
            "active",
            Arc::new(QuantizedWeights::from_store(&store, &active)?),
        )?;
        weights.append_bypassed_layers(1).unwrap();
        weights
            .tensor_mut("layers.4.self_attn.o_proj.weight")
            .unwrap()
            .fill(2.0);
        let original = store.ingest(&weights).unwrap();
        let before = Arc::new(QuantizedWeights::from_store(&store, &original)?);
        check("bypass", Arc::clone(&before))?;
        let field = "layers.0.self_attn.o_proj.weight";
        weights.tensor_mut(field).unwrap()[..16].fill(3.0);
        let dense = store.ingest(&weights).unwrap();
        let dense_patch = Arc::new(edit(&store, &before, &original, &dense, 0));
        check("dense patch", Arc::clone(&dense_patch))?;
        let field = "layers.1.mlp.experts.0.down_proj.weight";
        weights.tensor_mut(field).unwrap()[..16].fill(-3.0);
        let routed = store.ingest(&weights).unwrap();
        let routed_patch = Arc::new(edit(&store, &dense_patch, &dense, &routed, 1));
        assert_ne!(
            dense_patch
                .matrix(field)?
                .row_segments(0)?
                .next()
                .unwrap()
                .codes,
            routed_patch
                .matrix(field)?
                .row_segments(0)?
                .next()
                .unwrap()
                .codes
        );
        check("routed patch", Arc::clone(&routed_patch))?;
        let rollback = edit(&store, &routed_patch, &routed, &original, 2);
        check("rollback", Arc::new(rollback))?;
        drop(store);
        let store = Store::open(&directory.0).unwrap();
        let original = store.read_manifest(original.model_hash()).unwrap();
        let reopened = Arc::new(QuantizedWeights::from_store(&store, &original)?);
        check("cold reopen", Arc::clone(&reopened))?;
        let mut weights = store.materialize(&original).unwrap();
        weights.allocate_slot(Block::Main(1), 4096).unwrap();
        let grown = store.ingest(&weights).unwrap();
        let growth = edit(&store, &reopened, &original, &grown, 3);
        let old = reopened.blocks(field)?;
        let new = growth.blocks(field)?;
        assert_eq!(old.len(), new.len());
        for (old, new) in old.iter().zip(new) {
            assert_eq!(old.key(), new.key());
            assert!(std::ptr::eq(old.codes(), new.codes()));
        }
        check("slot growth", Arc::new(growth))
    }

    fn launch_snapshots(
        mut check: impl FnMut(&str, Arc<QuantizedWeights>) -> Result<()>,
    ) -> Result<()> {
        let directory = Scratch::new();
        let store = Store::open(&directory.0).unwrap();
        let original = Config::nacre();
        let grown = original.grown(None, GrowthAxis::Residual, 768).unwrap();
        let mut original_weights = None;
        for (label, config) in [("launch", original), ("launch residual growth", grown)] {
            let manifest = Manifest::build(config, |spec, geometry, chunk| {
                let count = geometry.chunk_elements(chunk)?;
                let active = spec.name.starts_with("layers.0.")
                    || spec.name.starts_with("layers.3.")
                    || matches!(
                        spec.name.as_str(),
                        "embed_tokens.weight" | "lm_head.weight" | "norm.weight"
                    );
                if !active || chunk >= 2 {
                    return nacre_store::zero_hash(count);
                }
                let seed = spec.name.bytes().fold(0usize, |seed, byte| {
                    seed.wrapping_mul(31).wrapping_add(byte as usize)
                });
                let data = (0..count)
                    .flat_map(|cell| {
                        let value = if spec.name.ends_with("norm.weight") {
                            1.0
                        } else {
                            (((seed.wrapping_add(cell * 19).wrapping_add(chunk * 37)) % 23) as f32
                                - 11.0)
                                / 32.0
                        };
                        value.to_le_bytes()
                    })
                    .collect::<Vec<_>>();
                store.put_field(&data)
            })
            .unwrap();
            let hash = store.put_manifest(&manifest).unwrap();
            let manifest = store.read_manifest(hash).unwrap();
            let field = manifest
                .tensor("layers.0.self_attn.o_proj.weight")
                .unwrap()
                .chunks()
                .to_vec();
            if let Some(old) = &original_weights {
                assert_eq!(old, &field);
            } else {
                original_weights = Some(field);
            }
            check(
                label,
                Arc::new(QuantizedWeights::from_store(&store, &manifest)?),
            )?;
        }
        Ok(())
    }

    fn long_item() -> Sequence {
        let first = SHARED_CONTEXT_IDS + nacre_scorer::sparse::POOL_SIZE;
        Sequence {
            ids: (0..first + 2).map(|i| (i * 13 % 97) as u32).collect(),
            first: first as u32,
        }
    }

    fn prepare(
        snapshot: &QuantizedWeights,
        placement: Placement,
        meter: &Meter,
        finish: Finish,
    ) -> Result<MetalProjector> {
        let start = Instant::now();
        let mut setup = WarmStats::default();
        let result = MetalProjector::new_metered_with_finish(
            snapshot,
            meter.clone(),
            placement,
            finish,
            &mut setup,
        );
        println!(
            "P70MX {finish:?} upload and projection setup {:?} {setup:?}",
            start.elapsed()
        );
        result
    }

    #[test]
    fn stack_binding_admits_host_storage_before_upload() -> Result<()> {
        let placement = MetalProjector::system_placement(0)?;
        let meter = Meter::new(allowance(), Cancellation::default());
        let snapshot = &tile_snapshots()[0];
        let projector = prepare(snapshot, placement, &meter, Finish::Wide)?;
        let worker = projector.stack_worker(&mut TransferCounts::default())?;
        let host = ResourceKind::HostBytes;
        let blocked = meter.reserve(
            Amounts::default().with(host, meter.remaining(host)),
            Phase::Setup,
            placement,
        )?;
        let before = meter.usage();
        let mut setup = TransferCounts::default();
        assert!(
            matches!(worker.projector(snapshot, &mut setup), Err(Error::Resource(r)) if r.kind == host && r.phase == Phase::Setup)
        );
        assert_eq!(setup, TransferCounts::default());
        assert_eq!(meter.usage(), before);
        drop(blocked);
        let stack = worker.projector(snapshot, &mut setup)?;
        let live = meter.usage().live;
        let device = ResourceKind::DeviceBytes;
        let device_bytes = live.get(device) - before.live.get(device);
        assert!(live.get(host) - before.live.get(host) > device_bytes);
        drop(stack);
        assert_eq!(meter.usage().live.get(host), before.live.get(host));
        Ok(())
    }

    #[test]
    fn stack_update_counts_remain_charged_until_consumed() -> Result<()> {
        use nacre_scorer::forward::device::{MixCollapse, WarmBody, WarmSlab};
        let placement = MetalProjector::system_placement(0)?;
        let meter = Meter::new(allowance(), Cancellation::default());
        let snapshot = &tile_snapshots()[0];
        let projector = prepare(snapshot, placement, &meter, Finish::Wide)?;
        let worker = projector.stack_worker(&mut TransferCounts::default())?;
        let stack = worker.projector(snapshot, &mut TransferCounts::default())?;
        let host = ResourceKind::HostBytes;
        let live = || meter.usage().live.get(host);
        let host_only = || {
            let usage = meter.usage().live;
            usage
                .get(host)
                .saturating_sub(usage.get(ResourceKind::DeviceBytes))
        };
        let baseline = live();
        let baseline_host_only = host_only();
        let rows = 32;
        let bytes = (rows * size_of::<u64>()) as u128;
        let blocked = meter.reserve(
            Amounts::default().with(host, meter.remaining(host)),
            Phase::Forward,
            placement,
        )?;
        let input = || vec![vec![0; snapshot.config().h * 4]; rows];
        assert!(
            matches!(stack.inner.streams(input()), Err(Error::Resource(r)) if r.kind == host && r.phase == Phase::Forward && r.requested == bytes)
        );
        assert_eq!(
            stack.take_stack_stats().commands.transfers,
            TransferCounts::default()
        );
        drop(blocked);
        let scratch = ResourceKind::ScratchBytes;
        let blocked = meter.reserve(
            Amounts::default().with(scratch, meter.remaining(scratch)),
            Phase::Forward,
            placement,
        )?;
        assert!(
            matches!(stack.inner.streams(input()), Err(Error::Resource(r)) if r.kind == scratch && r.phase == Phase::Forward && r.requested == bytes)
        );
        assert_eq!(
            stack.take_stack_stats().commands.transfers,
            TransferCounts::default()
        );
        drop(blocked);
        let mut streams = stack.inner.streams(input())?;
        if projector.device.has_unified_memory() {
            assert_eq!(host_only() - baseline_host_only, bytes);
        }
        let output = streams.collapse(MixCollapse {
            projection: snapshot.matrix("layers.0.hc_attn_fn")?,
            scale: &snapshot.direct("layers.0.hc_attn_scale")?,
            base: &snapshot.direct("layers.0.hc_attn_base")?,
            gain: &snapshot.direct("layers.0.input_layernorm.weight")?,
            initial_width: snapshot.config().initial_h(),
        })?;
        let with_collapse_counts = live();
        drop(output.saturations);
        assert_eq!(with_collapse_counts - live(), bytes);
        streams.update(WarmSlab::Resident(output.storage))?;
        if projector.device.has_unified_memory() {
            assert_eq!(host_only() - baseline_host_only, bytes);
        }
        let (output, mixing) = streams.finish(
            &snapshot.direct("norm.weight")?,
            snapshot.config().initial_h(),
        )?;
        let with_mix_counts = live();
        assert_eq!(mixing.len(), rows);
        drop(mixing);
        assert_eq!(with_mix_counts - live(), bytes);
        let with_head_counts = live();
        drop(output.saturations);
        assert_eq!(with_head_counts - live(), bytes);
        drop(output.storage);
        assert_eq!(live(), baseline);
        Ok(())
    }

    fn reconcile_stats(before: Usage, after: Usage, stats: &MetalStackStats) {
        use ResourceKind::*;
        let delta = |kind| after.attempted.get(kind) - before.attempted.get(kind);
        let completed = |kind| after.completed.get(kind) - before.completed.get(kind);
        assert_eq!(delta(Submissions), stats.commands.submissions as u128);
        assert_eq!(delta(Waits), stats.commands.completion_waits as u128);
        assert_eq!(
            completed(Waits),
            delta(Waits) - stats.failed_completions as u128
        );
        assert_eq!(delta(UploadCalls), stats.commands.transfers.uploads as u128);
        assert_eq!(
            delta(UploadBytes),
            stats.commands.transfers.upload_bytes as u128
        );
        assert_eq!(
            delta(DownloadCalls),
            stats.commands.transfers.readbacks as u128,
            "download calls"
        );
        assert_eq!(
            delta(DownloadBytes),
            stats.commands.transfers.readback_bytes as u128,
            "download bytes"
        );
        assert_eq!(
            completed(DeviceCopyCalls),
            stats.device_copy_calls as u128,
            "completed resident copy calls"
        );
        assert_eq!(
            completed(DeviceCopyBytes),
            stats.device_copy_bytes as u128,
            "completed resident copy bytes"
        );
        assert_eq!(stats.commands.cpu_selections, 0);
        assert!(delta(Work) > 0 && completed(Work) > 0 && delta(Submissions) > 0);
        assert!(stats.active_ns > 0 && stats.launches > 0 && stats.cooperative_launches > 0);
        for kind in ResourceKind::ALL {
            let held = before.held.get(kind);
            let remaining = after.held.get(kind);
            if kind.reusable() {
                assert_eq!(remaining, held, "attempt must release {kind:?}");
            } else {
                assert!(remaining == held || held.checked_sub(delta(kind)) == Some(remaining));
            }
        }
        assert_eq!(after.live, before.live);
        assert_eq!(after.uncertain, before.uncertain);
    }

    fn reconcile(before: Usage, after: Usage, stats: &MetalStackStats, placement: Placement) {
        use ResourceKind::*;
        reconcile_stats(before, after, stats);
        println!(
            "P70MX {placement:?} attempted_work={} completed_work={} active_ns={} peak_unified_bytes={} stats={stats:?}",
            after.attempted.get(Work) - before.attempted.get(Work),
            after.completed.get(Work) - before.completed.get(Work),
            stats.active_ns,
            after.peak_live.get(DeviceBytes)
        );
    }

    fn verify_dispatch(
        scorer: &Scorer<impl Projector>,
        items: &[Sequence],
        stats: &MetalStackStats,
    ) {
        let positions = items.iter().map(|item| item.ids.len() - 1).sum::<usize>();
        let targets = items
            .iter()
            .map(|item| item.ids.len() - item.first as usize)
            .sum::<usize>();
        let layers = scorer.config().layers.iter().filter(|layer| !layer.bypass);
        let linear = layers
            .clone()
            .filter(|l| l.attention == AttentionKind::Linear)
            .count();
        let sparse = layers
            .clone()
            .filter(|l| l.attention == AttentionKind::Sparse)
            .count();
        let dense = layers
            .clone()
            .filter(|l| matches!(l.feed_forward, FeedForward::Dense { .. }))
            .count();
        let routed = layers
            .filter(|l| matches!(l.feed_forward, FeedForward::Moe { .. }))
            .count();
        assert_eq!(stats.linear_rows, positions * linear);
        assert_eq!(stats.sparse_rows, positions * sparse);
        assert_eq!(stats.dense_rows, positions * dense);
        assert_eq!(stats.routed_rows, positions * routed);
        assert_eq!(stats.head_rows, targets);
        assert!(!stats.commands.has_fallback());
        assert_eq!(stats.failed_completions, 0);
        assert!(stats.embedding > Duration::ZERO && stats.exact_log > Duration::ZERO);
    }

    #[derive(Default)]
    struct TraceOracle {
        projections: std::cell::RefCell<BTreeMap<String, Vec<ffi::stack::AuditProjection>>>,
    }

    impl Projector for TraceOracle {
        fn project(
            &self,
            weights: ProjectionWeights<'_>,
            input: &[i32],
        ) -> Result<ProjectionOutput> {
            let output = LinearLayerCpuOracle.project(weights, input)?;
            self.projections
                .borrow_mut()
                .entry(weights.name.to_owned())
                .or_default()
                .push(ffi::stack::AuditProjection {
                    input: input[..weights.columns].to_vec(),
                    output: output.clone(),
                });
            Ok(output)
        }

        fn projection_fallback(&self, _: ProjectionWeights<'_>, error: &Error) -> Result<()> {
            Err(error.clone())
        }
    }

    #[derive(Default)]
    struct SparsePositions {
        keys: Vec<Vec<i32>>,
        gates: Vec<Vec<i32>>,
        pools: Vec<Vec<i32>>,
    }

    impl SparsePositions {
        fn step(
            &mut self,
            snapshot: &QuantizedWeights,
            attention: &str,
            visible: usize,
            projection: impl Fn(&str) -> Vec<i32>,
        ) -> Result<Vec<u32>> {
            let config = snapshot.config();
            let scope = format!("{attention}.indexer");
            let gain = snapshot.direct(&format!("{scope}.k_norm.weight"))?;
            let bias = snapshot.direct(&format!("{scope}.k_norm.bias"))?;
            let mut clamps = SaturationCounter::default();
            let mut key = Vec::new();
            for ((row, gain), bias) in projection("indexer.wk.weight")
                .chunks_exact(config.i)
                .zip(gain.chunks_exact(config.i))
                .zip(bias.chunks_exact(config.i))
            {
                key.extend(layer_norm(row, gain, bias, &mut clamps)?);
            }
            self.keys.push(key);
            self.gates
                .push(projection("indexer.index_kpool_compress_gate"));
            if self.keys.len() == POOL_SIZE {
                let ape = snapshot.direct(&format!("{scope}.index_kpool_compress_ape"))?;
                self.pools.push(sparse::compress_pool(
                    &self.keys,
                    &self.gates,
                    &ape,
                    &mut clamps,
                )?);
                self.keys.clear();
                self.gates.clear();
            }
            let query = projection("indexer.wq_b.weight");
            let weights = sparse::index_weights_scaled(
                &projection("indexer.weights_proj.weight"),
                config.j,
                &mut clamps,
            )?;
            let scores = self
                .pools
                .iter()
                .map(|pool| {
                    sparse::pool_score_scaled(&query, pool, &weights, config.i, &mut clamps)
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(sparse::select_pools(&scores, visible)?
                .positions
                .into_iter()
                .map(|pos| pos as u32)
                .collect())
        }
    }

    fn check_intermediates(
        audit: &ffi::stack::Audit,
        snapshot: &QuantizedWeights,
        oracle: &BTreeMap<String, Vec<ffi::stack::AuditProjection>>,
        items: &[Sequence],
    ) -> Result<()> {
        let config = snapshot.config();
        let mut ordered_row = 0;
        let mut linear_layers = 0;
        let mut sparse_layers = 0;
        for item in items {
            let mut serial = config
                .layers
                .iter()
                .enumerate()
                .map(|(layer, config)| {
                    (!config.bypass && config.attention == AttentionKind::Linear)
                        .then(|| linear::Serial::new(snapshot, layer))
                        .transpose()
                })
                .collect::<Result<Vec<_>>>()?;
            let mut sparse = (0..config.layers.len())
                .map(|_| SparsePositions::default())
                .collect::<Vec<_>>();
            for (position, &id) in item.ids[..item.ids.len() - 1].iter().enumerate() {
                let embedding = LinearLayerCpuOracle
                    .read_embedding(snapshot.row("embed_tokens.weight", id as usize)?)?;
                let mut streams = embedding.values.repeat(STREAMS);
                for (index, layer) in config.layers.iter().enumerate().filter(|(_, l)| !l.bypass) {
                    let scope = format!("layers.{index}");
                    let (first, second) = if let Some(serial) = &mut serial[index] {
                        let output = serial.step(&streams)?;
                        let AttentionShape::Linear { b, c } = layer.shape else {
                            unreachable!()
                        };
                        let actual = &audit.recurrent[&index][ordered_row];
                        assert_eq!(actual.position, position + 1);
                        assert_eq!(
                            actual.history,
                            serial.history(b * c),
                            "layer {index} row {ordered_row} taps"
                        );
                        assert!(
                            actual.cells.iter().copied().eq(serial.cells()),
                            "layer {index} row {ordered_row} recurrence"
                        );
                        (output.first_streams, output.streams)
                    } else {
                        let attention = format!("{scope}.self_attn");
                        let output = format!("{attention}.o_proj.weight");
                        let projection = |suffix: &str| {
                            oracle[&format!("{attention}.{suffix}")][ordered_row]
                                .output
                                .values
                                .clone()
                        };
                        let positions =
                            sparse[index].step(snapshot, &attention, position + 1, projection)?;
                        assert_eq!(
                            audit.sparse_positions[&output][ordered_row], positions,
                            "layer {index} row {ordered_row} original positions"
                        );
                        let mut counts = SaturationCounter::default();
                        let (_, mix) = linear::collapse(
                            snapshot,
                            &scope,
                            "attn",
                            "input_layernorm.weight",
                            &streams,
                            layer.h,
                            &mut counts,
                        )?;
                        let first = mix.update(
                            &streams,
                            &oracle[&output][ordered_row].output.values,
                            &mut counts,
                        )?;
                        let (input, mix) = linear::collapse(
                            snapshot,
                            &scope,
                            "ffn",
                            "post_attention_layernorm.weight",
                            &first,
                            layer.h,
                            &mut counts,
                        )?;
                        let (ff, _) =
                            linear::reference_feed_forward(snapshot, index, &input, &mut counts)?;
                        let second = mix.update(&first, &ff, &mut counts)?;
                        (first, second)
                    };
                    assert_eq!(
                        audit.streams[&format!("{scope}.hc_attn_fn")][ordered_row],
                        first,
                        "layer {index} row {ordered_row} attention streams"
                    );
                    assert_eq!(
                        audit.streams[&format!("{scope}.hc_ffn_fn")][ordered_row],
                        second,
                        "layer {index} row {ordered_row} FF streams"
                    );
                    streams = second;
                }
                let hidden = rms_fixed(
                    &head_mean(&streams)?,
                    Some(&snapshot.direct("norm.weight")?),
                    config.initial_h(),
                    &mut SaturationCounter::default(),
                )?;
                assert_eq!(audit.hidden[ordered_row], hidden);
                ordered_row += 1;
            }
        }
        for layer in config.layers.iter().filter(|layer| !layer.bypass) {
            if layer.attention == AttentionKind::Linear {
                linear_layers += 1;
            } else {
                sparse_layers += 1;
            }
        }
        assert_eq!(audit.streams.len(), 2 * (linear_layers + sparse_layers));
        assert_eq!(audit.recurrent.len(), linear_layers);
        assert_eq!(audit.sparse_positions.len(), sparse_layers);
        assert!(audit.streams.values().all(|rows| rows.len() == ordered_row));
        assert!(
            audit
                .recurrent
                .values()
                .all(|rows| rows.len() == ordered_row)
        );
        assert!(
            audit
                .sparse_positions
                .values()
                .all(|rows| rows.len() == ordered_row)
        );
        Ok(())
    }

    fn check_audit(
        scorer: &Scorer<MetalStackProjector<'_, '_>>,
        snapshot: &Arc<QuantizedWeights>,
        expected: &Reference,
        items: &[Sequence],
        require_underflow: bool,
    ) -> Result<()> {
        let backend = scorer.projector();
        backend.inner.start_audit();
        assert_eq!(scorer.score_prefill(items, 1)?, expected.scores);
        let audit = backend.inner.take_audit();
        let cpu = Scorer::with_shared_quantized(Arc::clone(snapshot), TraceOracle::default());
        for item in items {
            let mut session = cpu.session()?;
            for &id in &item.ids[..item.ids.len() - 1] {
                session.push_hidden(id)?;
            }
        }
        let oracle = cpu.projector().projections.borrow();
        check_intermediates(&audit, snapshot, &oracle, items)?;
        assert!(!audit.projections.is_empty());
        for (tensor, actual) in &audit.projections {
            let expected = oracle
                .get(tensor)
                .unwrap_or_else(|| panic!("unmatched Metal projection {tensor}"));
            assert_eq!(actual.len(), expected.len(), "{tensor} projection rows");
            for (position, (actual, expected)) in actual.iter().zip(expected).enumerate() {
                assert_eq!(actual, expected, "{tensor} at ordered position {position}");
            }
        }
        let mut head = audit.head.into_iter();
        let mut hidden_rows = audit.hidden.into_iter();
        let mut underflow = false;
        let weights = scorer.quantized_weights().matrix("lm_head.weight")?;
        for (sequence, (positions, item)) in expected.positions.iter().zip(items).enumerate() {
            for (offset, (hidden, tick)) in positions.iter().enumerate() {
                assert_eq!(
                    hidden_rows.next().unwrap(),
                    *hidden,
                    "sequence {sequence} position {offset} hidden"
                );
                let Some(tick) = tick else {
                    continue;
                };
                let head = head.next().expect("scored target receipt");
                let logits = LinearLayerCpuOracle.project(weights, hidden)?.values;
                let distribution = softmax(&logits)?;
                assert_eq!(head.target, item.ids[offset + 1]);
                assert_eq!(head.max, *logits.iter().max().unwrap());
                assert_eq!(head.target_logit, logits[head.target as usize]);
                assert_eq!(head.denominator, distribution.sum());
                assert_eq!(head.logits, logits);
                assert!(head.masses == distribution.masses());
                assert_eq!(token_loss(&head.logits, head.target)?, *tick);
                underflow |= head.masses[head.target as usize] == 0;
            }
        }
        assert!(head.next().is_none() && hidden_rows.next().is_none());
        assert!(
            !require_underflow || underflow,
            "fixture must exercise target underflow"
        );
        println!(
            "P70MX ordered hidden and head instrumentation {:?}",
            audit.transfers
        );
        Ok(())
    }

    fn receipts(
        cpu: &Scorer<LinearLayerCpuOracle>,
        gpu: &Scorer<MetalStackProjector<'_, '_>>,
        items: &[Sequence],
        expected: &Reference,
        meter: &Meter,
        placement: Placement,
    ) -> Result<()> {
        let backend = gpu.projector();
        let before = meter.usage();
        let mut counters = StageCounters::default();
        let result = strict_attempt(meter.cancellation(), Phase::Forward, placement, || {
            gpu.score_prefill_admitted(items, grant(gpu, items, 3), true, &mut counters)
        })?;
        verify(expected, items, &result, &counters);
        let stats = backend.take_stack_stats();
        verify_dispatch(gpu, items, &stats);
        reconcile(before, meter.usage(), &stats, placement);
        assert_eq!(gpu.score_prefill(items, 3)?, expected.scores);
        verify_dispatch(gpu, items, &backend.take_stack_stats());
        assert_eq!(gpu.score_prefill(&items[..1], 1)?, expected.scores[..1]);
        backend.take_stack_stats();

        if items.len() > 1 {
            let reversed = items.iter().rev().cloned().collect::<Vec<_>>();
            let reversed_expected = read_cpu(cpu, &reversed)?;
            assert_eq!(
                expected.scores.iter().rev().copied().collect::<Vec<_>>(),
                reversed_expected.scores
            );
            let actual = gpu.score_prefill_admitted(
                &reversed,
                grant(gpu, &reversed, 2),
                true,
                &mut counters,
            )?;
            verify(&reversed_expected, &reversed, &actual, &counters);
            backend.take_stack_stats();
        }
        Ok(())
    }

    fn failure(
        gpu: &Scorer<MetalStackProjector<'_, '_>>,
        snapshot: &Arc<QuantizedWeights>,
        items: &[Sequence],
        expected: &Reference,
        meter: &Meter,
        placement: Placement,
    ) -> Result<()> {
        let backend = gpu.projector();
        let mut counters = StageCounters::default();
        let last = items
            .iter()
            .map(|item| item.ids.len() - item.first as usize)
            .sum::<usize>()
            - 1;
        for completed_heads in [1, last] {
            let before = meter.usage();
            backend.inner.fail_head_after(completed_heads);
            let (result, intervals) = ffi::kernel_commands(|| {
                strict_attempt(meter.cancellation(), Phase::Forward, placement, || {
                    gpu.score_prefill_admitted(items, grant(gpu, items, 1), true, &mut counters)
                })
            });
            assert!(
                matches!(result, Err(Error::Resource(r))
            if r.placement == placement && r.cause == Cause::Device
                && r.phase == Phase::Completion && r.kind == ResourceKind::Waits),
                "{result:?}"
            );
            assert!(counters.target_ticks.is_empty());
            assert_eq!(counters.fallbacks, FallbackCounts::default());
            let failed = backend.take_stack_stats();
            assert_eq!(failed.failed_completions, 1);
            assert_eq!(failed.commands.failed_device_calls, 1);
            assert_eq!(failed.head_rows, completed_heads);
            reconcile(before, meter.usage(), &failed, placement);
            reconcile_commands(before, meter.usage(), &intervals);
        }

        let rows = items.iter().map(|item| item.ids.len() - 1).sum::<usize>();
        let work = snapshot.active_nonzero_coefficients() * rows as u128;
        let mut replay = meter.reserve(
            Amounts::default().with(ResourceKind::Work, work),
            Phase::Replay,
            Placement::Cpu,
        )?;
        let issued = replay.issue(DeviceCall::Work(work))?;
        let cpu = Scorer::with_shared_quantized(Arc::clone(snapshot), GroupProjector);
        let (output, fallbacks) = count_fallbacks(|| cpu.score_with_diagnostics(items));
        issued.finish(if output.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
        assert_eq!(output?, expected.scores);
        assert_eq!(fallbacks, FallbackCounts::default());
        println!(
            "P70MX explicit CPU whole-column replay, device_launches=0, accounted_work={work}"
        );

        let before = meter.usage();
        let output =
            gpu.score_prefill_admitted(items, grant(gpu, items, 1), true, &mut counters)?;
        verify(expected, items, &output, &counters);
        let retried = backend.take_stack_stats();
        verify_dispatch(gpu, items, &retried);
        reconcile(before, meter.usage(), &retried, placement);
        Ok(())
    }

    fn budgets(
        gpu: &Scorer<MetalStackProjector<'_, '_>>,
        meter: &Meter,
        placement: Placement,
    ) -> Result<()> {
        use ResourceKind::*;
        let item = [Sequence {
            ids: vec![1, 0],
            first: 1,
        }];
        let before = meter.usage();
        let (expected, peak) = gpu
            .projector()
            .inner
            .measure_capacity(|| gpu.score_prefill(&item, 1));
        let expected = expected?;
        let after = meter.usage();
        gpu.projector().take_stack_stats();
        assert_eq!(
            after.attempted.get(SetupCalls),
            before.attempted.get(SetupCalls)
        );
        for kind in [
            UploadBytes,
            UploadCalls,
            DownloadBytes,
            DownloadCalls,
            DeviceCopyBytes,
            DeviceCopyCalls,
            Submissions,
            Waits,
            Work,
            HostBytes,
            DeviceBytes,
            ScratchBytes,
        ] {
            let capacity = matches!(kind, HostBytes | DeviceBytes | ScratchBytes);
            let demand = if capacity {
                peak.get(kind)
            } else {
                after.attempted.get(kind) - before.attempted.get(kind)
            };
            assert!(demand > 0, "{kind:?}");
            for available in [0, demand - 1, demand, demand + 1] {
                let remainder = meter.remaining(kind);
                let competing = meter.reserve(
                    Amounts::default().with(kind, remainder - available),
                    Phase::Forward,
                    placement,
                )?;
                let used = meter.usage().attempted.get(kind);
                let (result, used_capacity) = gpu
                    .projector()
                    .inner
                    .measure_capacity(|| gpu.score_prefill(&item, 1));
                let delta = if capacity {
                    used_capacity.get(kind)
                } else {
                    meter.usage().attempted.get(kind) - used
                };
                assert!(delta <= available, "{kind:?} {delta} > {available}");
                if available < demand {
                    assert!(
                        matches!(result, Err(Error::Resource(resource))
                        if resource.kind == kind && resource.cause == Cause::Limit),
                        "{kind:?} {available} {result:?}"
                    );
                } else {
                    assert_eq!(result?, expected);
                    assert_eq!(delta, demand);
                }
                // Release the competing reservation before the next request.
                drop(competing);
                gpu.projector().take_stack_stats();
                println!(
                    "P70MX allowance kind={kind:?} demand={demand} supplied={available} attempted={delta}"
                );
            }
        }
        Ok(())
    }

    fn choices_and_guards(
        cpu: &Scorer<LinearLayerCpuOracle>,
        gpu: &Scorer<MetalStackProjector<'_, '_>>,
        base: &MetalProjector,
    ) -> Result<()> {
        let choices = [0, 7, (V - 1) as u32];
        let (results, fallbacks) =
            count_fallbacks(|| gpu.choices_with_diagnostics(&[3, 5, 7], &choices));
        assert_eq!(
            results?,
            cpu.choices_with_diagnostics(&[3, 5, 7], &choices)?
        );
        assert_eq!(fallbacks, FallbackCounts::default());
        let choice_stats = base.take_warm_stats();
        assert!(choice_stats.submissions > 0 && !choice_stats.has_fallback());

        let mut expected = cpu.session()?;
        let mut actual = gpu.session()?;
        for suffix in [&[1, 2][..], &[3][..], &[4, 5][..]] {
            let (result, fallbacks) =
                count_fallbacks(|| actual.generate_turn(suffix, 1, nacre_scorer::Mode::Greedy));
            assert_eq!(
                result?,
                expected.generate_turn(suffix, 1, nacre_scorer::Mode::Greedy)?
            );
            assert_eq!(actual.diagnostics(), expected.diagnostics());
            assert_eq!(fallbacks, FallbackCounts::default());
        }
        let guard_stats = base.take_warm_stats();
        assert!(guard_stats.submissions > 0 && !guard_stats.has_fallback());
        assert_eq!(guard_stats.submissions, guard_stats.completion_waits);
        let q = gpu
            .quantized_weights()
            .matrix("layers.0.self_attn.q_proj.weight")?;
        assert!(q.rows * q.columns < MIN_DEVICE_CELLS);
        let input = vec![A; q.columns];
        assert_eq!(
            gpu.projector().project(q, &input)?,
            LinearLayerCpuOracle.project(q, &input)?
        );
        let small = base.take_warm_stats();
        assert!(small.submissions > 0 && !small.has_fallback());
        println!(
            "P70MX choice={choice_stats:?} growing_guard={guard_stats:?} subthreshold_projection={small:?}"
        );
        Ok(())
    }

    fn timing(
        gpu: &Scorer<MetalStackProjector<'_, '_>>,
        baseline: &Scorer<Strict<'_>>,
        items: &[Sequence],
        expected: &Reference,
    ) -> Result<()> {
        let mut stack_samples = Vec::new();
        let mut hybrid_samples = Vec::new();
        let mut digest = DefaultHasher::new();
        for row in &expected.scores {
            row.loss.hash(&mut digest);
        }
        let digest = digest.finish();
        for trial in 0usize..4 {
            for turn in 0..2 {
                let is_stack = (trial + turn).is_multiple_of(2);
                let begin = Instant::now();
                let (result, intervals) = ffi::command_intervals(|| {
                    if is_stack {
                        gpu.score_prefill(items, 3)
                    } else {
                        baseline.score_prefill(items, 3)
                    }
                });
                assert_eq!(result?, expected.scores);
                assert!(!intervals.is_empty());
                assert!(
                    intervals
                        .iter()
                        .all(|i| i.completed && i.end_ns >= i.start_ns)
                );
                assert!(
                    intervals
                        .iter()
                        .any(|i| i.start_ns > 0 && i.end_ns > i.start_ns)
                );
                let elapsed = begin.elapsed().as_nanos();
                let intervals = intervals
                    .iter()
                    .map(|interval| (interval.start_ns, interval.end_ns))
                    .collect::<Vec<_>>();
                println!("P70MX trial={trial} stack={is_stack} command_intervals_ns={intervals:?}");
                if is_stack {
                    let stats = gpu.projector().take_stack_stats();
                    verify_dispatch(gpu, items, &stats);
                    println!(
                        "P70MX trial={trial} stack verified_wall_ns={elapsed} digest={digest:016x} {stats:?}"
                    );
                    if trial != 0 {
                        stack_samples.push((elapsed, stats.active_ns));
                    }
                } else {
                    println!(
                        "P70MX trial={trial} hybrid verified_wall_ns={elapsed} digest={digest:016x}"
                    );
                    if trial != 0 {
                        hybrid_samples.push(elapsed);
                    }
                }
            }
        }
        stack_samples.sort_unstable_by_key(|sample| sample.0);
        let mut active = stack_samples
            .iter()
            .map(|sample| sample.1)
            .collect::<Vec<_>>();
        active.sort_unstable();
        hybrid_samples.sort_unstable();
        println!(
            "P70MX median/worst stack_wall_ns={:?} stack_active_ns={:?} hybrid_wall_ns={:?}",
            (stack_samples[1].0, stack_samples[2].0),
            (active[1], active[2]),
            (hybrid_samples[1], hybrid_samples[2])
        );
        Ok(())
    }

    fn profiling_matches_unprofiled(
        gpu: &Scorer<MetalStackProjector<'_, '_>>,
        items: &[Sequence],
        expected: &Reference,
        meter: &Meter,
        placement: Placement,
    ) -> Result<()> {
        let run = |profiling| -> Result<_> {
            let before = meter.usage();
            let (result, trace) = ffi::kernel_commands(|| {
                if profiling {
                    gpu.score_prefill_profiled(items, 3)
                        .map(|(scores, counters)| (scores, Some(counters)))
                } else {
                    gpu.score_prefill(items, 3).map(|scores| (scores, None))
                }
            });
            let (scores, counters) = result?;
            let after = meter.usage();
            let stats = gpu.projector().take_stack_stats();
            assert_eq!(scores, expected.scores);
            verify_dispatch(gpu, items, &stats);
            reconcile(before, after, &stats, placement);
            reconcile_commands(before, after, &trace);
            Ok((counters, stats, trace))
        };
        let (_, off, off_trace) = run(false)?;
        let (counters, on, on_trace) = run(true)?;
        let counters = counters.unwrap();
        assert_eq!(counters.fallbacks, FallbackCounts::default());
        assert!(
            counters
                .layers
                .iter()
                .map(|layer| &layer.routes)
                .eq(&expected.routes)
        );
        let off_transfers = off.commands.transfers;
        let on_transfers = on.commands.transfers;
        let assignment_bytes =
            on.routed_rows * nacre_scorer::routing::WINNERS * size_of::<[u32; 5]>();
        assert!(assignment_bytes > 0);
        assert_eq!(on_transfers.uploads, off_transfers.uploads);
        assert_eq!(on_transfers.upload_bytes, off_transfers.upload_bytes);
        assert_eq!(
            on_transfers.readback_bytes - off_transfers.readback_bytes,
            assignment_bytes
        );
        assert_eq!(
            on.device_copy_bytes - off.device_copy_bytes,
            assignment_bytes
        );
        let downloads = on_transfers.readbacks - off_transfers.readbacks;
        assert!(downloads > 0);
        assert_eq!(on.device_copy_calls - off.device_copy_calls, downloads);
        assert_eq!(
            on.commands.submissions - off.commands.submissions,
            downloads
        );
        let projection_work = |trace: &[ffi::CommandInterval]| {
            trace
                .iter()
                .flat_map(|command| &command.kernels)
                .filter(|kernel| {
                    matches!(kernel.name.as_str(), "project_groups" | "project_simd_tile")
                })
                .map(|kernel| kernel.useful_and_issued.unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(projection_work(&on_trace), projection_work(&off_trace));
        let copy_work = |trace: &[ffi::CommandInterval]| {
            trace
                .iter()
                .flat_map(|command| &command.kernels)
                .filter(|kernel| kernel.name == "copy_linear_words")
                .map(|kernel| kernel.useful_and_issued.unwrap())
                .fold((0, 0), |(useful, issued), work| {
                    (useful + work.0, issued + work.1)
                })
        };
        let (off_useful, off_issued) = copy_work(&off_trace);
        let (on_useful, on_issued) = copy_work(&on_trace);
        assert_eq!(
            (on_useful - off_useful) * size_of::<u32>() as u128,
            assignment_bytes as u128
        );
        let total_work = |trace: &[ffi::CommandInterval]| {
            trace
                .iter()
                .map(|command| command.issued_work)
                .sum::<u128>()
        };
        assert_eq!(
            total_work(&on_trace) - total_work(&off_trace),
            on_issued - off_issued
        );
        Ok(())
    }

    fn file_backed_head(
        gpu: &Scorer<MetalStackProjector<'_, '_>>,
        items: &[Sequence],
        expected: &Reference,
        meter: &Meter,
    ) -> Result<()> {
        use nacre_scorer::forward::{LogitScratch, PrefillWorkspace};
        let directory = Scratch::new();
        let path = directory.0.join("vocabulary-row");
        let io = |_| Error::Allocation("test vocabulary file");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(io)?;
        file.set_len((V * size_of::<i32>()) as u64).map_err(io)?;
        let mut completed = 0;
        let mut counters = StageCounters::default();
        let mut grant = grant(gpu, items, 3);
        let tile_words = V / 3 + 1;
        grant.logit_bytes = tile_words * size_of::<i32>();
        let before = meter.usage();
        let (actual, trace) = ffi::kernel_commands(|| {
            gpu.score_prefill_workspace(
                items,
                grant,
                true,
                &mut counters,
                PrefillWorkspace {
                    logits: Some(LogitScratch {
                        file: &mut file,
                        tile_words,
                        completed_rows: &mut completed,
                    }),
                    ..Default::default()
                },
            )
        });
        let actual = actual?;
        verify(expected, items, &actual, &counters);
        assert_eq!(
            completed,
            items
                .iter()
                .map(|item| item.ids.len() - item.first as usize)
                .sum::<usize>()
        );
        let stats = gpu.projector().take_stack_stats();
        assert!(
            stats.linear_rows > 0
                && stats.sparse_rows > 0
                && stats.dense_rows > 0
                && stats.routed_rows > 0
        );
        assert_eq!(stats.head_rows, completed);
        assert!(!stats.commands.has_fallback());
        reconcile_commands(before, meter.usage(), &trace);
        let width = gpu.config().h as u128;
        let tail = V % tile_words;
        let projected_head_terms = trace
            .iter()
            .flat_map(|command| &command.kernels)
            .filter(|kernel| kernel.name == "project_simd_tile")
            .filter_map(|kernel| kernel.useful_and_issued)
            .map(|work| work.0)
            .filter(|&terms| terms == width * tile_words as u128 || terms == width * tail as u128)
            .sum::<u128>();
        assert_eq!(projected_head_terms, completed as u128 * V as u128 * width);
        Ok(())
    }

    fn stream_weights() -> Result<(
        QuantizedWeights,
        nacre_scorer::QuantizationMeasurement,
        Duration,
    )> {
        let directory = Scratch::new();
        let store = Store::open(&directory.0).unwrap();
        let model = store.ingest(&dense_fixture()).unwrap().model_hash();
        drop(store);
        let start = Instant::now();
        let store = Store::open(&directory.0).unwrap();
        let manifest = store.read_manifest(model).unwrap();
        let manifest_time = start.elapsed();
        let (snapshot, measured) =
            QuantizedWeights::from_store_measured(&store, &manifest, ScorerDefinitions::CURRENT)?;
        assert_eq!(snapshot.model_hash(), model);
        assert!(measured.raw_field_bytes > measured.peak_raw_field_bytes as u128);
        assert!(
            measured.peak_raw_field_bytes
                <= nacre_scorer::weights::CHUNK_ELEMENTS * size_of::<f32>()
        );
        assert!(measured.packed_bytes > 0 && measured.resident_weight_bytes > 0);
        Ok((snapshot, measured, manifest_time))
    }

    #[test]
    fn streamed_weights_cpu_reference() -> Result<()> {
        let (snapshot, _, _) = stream_weights()?;
        let items = items();
        let memory = Scorer::new(&dense_fixture(), LinearLayerCpuOracle)?;
        let streamed = Scorer::with_quantized(snapshot, LinearLayerCpuOracle);
        assert_eq!(
            memory.score_with_diagnostics(&items)?,
            streamed.score_prefill(&items, 3)?
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires native Metal and uncontended performance sampling"]
    fn streamed_resident_stack() -> Result<()> {
        let placement = MetalProjector::system_placement(0)?;
        let (snapshot, measured, manifest_time) = stream_weights()?;
        let snapshot = Arc::new(snapshot);
        let meter = Meter::new(allowance(), Cancellation::default());
        let index = meter.reserve(
            index_bytes(resident_names(&snapshot).count())?,
            Phase::Setup,
            placement,
        )?;
        let demand = rc_bytes::<ffi::Device>()?;
        let mut storage = meter.reserve(demand, Phase::Setup, placement)?;
        let start = Instant::now();
        let device = ffi::Device::new_metered(meter.clone(), placement)?;
        storage.record_allocation(demand)?;
        let device = Rc::new(device);
        let projection_compile = start.elapsed();
        let mut transfers = WarmStats::default();
        let start = Instant::now();
        let (base, upload_memory) = device.allocation_samples(|| {
            MetalProjector::prepare(
                Rc::clone(&device),
                &snapshot,
                None,
                true,
                &mut transfers,
                Some(index),
            )
        });
        let mut base = base?;
        base._device_storage = Some(Rc::new(storage));
        let upload = start.elapsed();
        let mut setup = TransferCounts::default();
        let start = Instant::now();
        let worker = base.stack_worker(&mut setup)?;
        let stack_compile = start.elapsed();
        let linear_start = Instant::now();
        let linear = base.linear_worker(&mut setup)?;
        let linear_compile = linear_start.elapsed();
        let jobs = items();
        let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), LinearLayerCpuOracle);
        let expected = read_cpu(&cpu, &jobs)?;
        let start = Instant::now();
        let stack = worker.projector(&snapshot, &mut setup)?;
        let stack_bind = start.elapsed();
        let gpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), stack);
        let start = Instant::now();
        let (warmed, warmup_memory) = device.allocation_samples(|| gpu.score_prefill(&jobs, 3));
        let warmup = start.elapsed();
        assert_eq!(warmed?, expected.scores);
        gpu.projector().take_stack_stats();
        println!(
            "RF57C manifest={manifest_time:?} field_read={:?} quantization={:?} projection_compile={projection_compile:?} upload={upload:?} stack_compile={stack_compile:?} linear_compile={linear_compile:?} stack_bind={stack_bind:?} warmup={warmup:?} upload_mtl_bytes={upload_memory:?} warmup_mtl_bytes={warmup_memory:?} {measured:?} {transfers:?} {setup:?}",
            measured.field_input, measured.quantization
        );
        linear::streamed_layers(&snapshot, &linear, &meter, &device)?;
        profiling_matches_unprofiled(&gpu, &jobs, &expected, &meter, placement)?;
        file_backed_head(&gpu, &jobs, &expected, &meter)?;
        let hybrid = Scorer::with_shared_quantized(
            Arc::clone(&snapshot),
            Strict {
                projector: &base,
                minimum_cells: 0,
                audit: false,
            },
        );
        timing(&gpu, &hybrid, &jobs, &expected)?;
        Ok(())
    }

    #[test]
    #[ignore = "requires native Metal for cold and launch allocation boundaries"]
    fn resident_cold_and_launch_admission() -> Result<()> {
        use ResourceKind::*;
        let placement = MetalProjector::system_placement(0)?;
        let (snapshot, _, _) = stream_weights()?;
        let cold = |meter: &Meter| -> Result<()> {
            let base = prepare(&snapshot, placement, meter, Finish::Wide)?;
            let mut setup = TransferCounts::default();
            let linear = base.linear_worker(&mut setup)?;
            let stack = base.stack_worker(&mut setup)?;
            let _dense = linear.layer(&snapshot, 0, None, &mut setup)?;
            let _full = stack.projector(&snapshot, &mut setup)?;
            Ok(())
        };
        let meter = Meter::new(allowance(), Cancellation::default());
        cold(&meter)?;
        let measured = meter.usage();
        assert_eq!(measured.live, Amounts::default());
        assert_eq!(measured.held, Amounts::default());
        for kind in [HostBytes, DeviceBytes, SetupCalls, UploadBytes, UploadCalls] {
            let demand = measured
                .peak_held
                .get(kind)
                .max(measured.attempted.get(kind));
            assert!(demand > 0);
            for credit in [0, demand - 1, demand, demand + 1] {
                let meter = Meter::new(allowance().with(kind, credit), Cancellation::default());
                let result = cold(&meter);
                let usage = meter.usage();
                assert_eq!(usage.live, Amounts::default());
                assert_eq!(usage.held, Amounts::default());
                if credit < demand {
                    assert!(
                        matches!(result, Err(Error::Resource(r)) if r.kind == kind && r.cause == Cause::Limit),
                        "{kind:?} credit={credit} {result:?}"
                    );
                } else {
                    result?;
                }
                println!(
                    "RF57C cold kind={kind:?} demand={demand} credit={credit} peak={} attempted={}",
                    usage.peak_held.get(kind),
                    usage.attempted.get(kind)
                );
            }
        }
        launch_snapshots(|label, snapshot| {
            let meter = Meter::new(allowance(), Cancellation::default());
            let base = prepare(&snapshot, placement, &meter, Finish::Wide)?;
            base.device.check_host_extent_overflow()?;
            let mut setup = TransferCounts::default();
            let worker = base.stack_worker(&mut setup)?;
            let stack = worker.projector(&snapshot, &mut setup)?;
            let gpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), stack);
            budgets(&gpu, &meter, placement)?;
            let linear = base.linear_worker(&mut setup)?;
            linear::launch_admission(&snapshot, &linear, &meter)?;
            println!("RF57C {label} resident admission boundaries");
            Ok(())
        })
    }

    #[test]
    #[ignore = "requires two concurrent native Metal queues"]
    fn concurrent_resident_workers() -> Result<()> {
        use std::{sync::Barrier, thread};
        let placements = [
            MetalProjector::system_placement(0)?,
            MetalProjector::system_placement(1)?,
        ];
        let (snapshot, _, _) = stream_weights()?;
        let snapshot = Arc::new(snapshot);
        let jobs = items();
        let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), LinearLayerCpuOracle);
        let expected = read_cpu(&cpu, &jobs)?;
        let resources = Amounts::default().with(ResourceKind::Workers, 1);
        let meter = Meter::new(
            allowance().with(ResourceKind::Workers, placements.len() as u128),
            Cancellation::default(),
        );
        let ready = Barrier::new(placements.len());
        let done = Barrier::new(placements.len());
        thread::scope(|scope| -> Result<()> {
            let mut workers = Vec::new();
            for placement in placements {
                let (meter, snapshot, ready, done, jobs, expected) =
                    (&meter, &snapshot, &ready, &done, &jobs, &expected);
                workers.push(scope.spawn(move || -> Result<()> {
                    let mut worker = meter.reserve(resources, Phase::Setup, placement)?;
                    worker.record_allocation(resources)?;
                    let prepared = prepare(snapshot, placement, meter, Finish::Wide);
                    let mut setup = TransferCounts::default();
                    let kernels = prepared.as_ref().map_err(Clone::clone).and_then(|base| base.stack_worker(&mut setup));
                    let stack = kernels.as_ref().map_err(Clone::clone).and_then(|kernel| kernel.projector(snapshot, &mut setup));
                    ready.wait();
                    let competing = meter.reserve(resources, Phase::Setup, placement);
                    done.wait();
                    assert!(matches!(competing, Err(Error::Resource(r)) if r.kind == ResourceKind::Workers));
                    let gpu = Scorer::with_shared_quantized(Arc::clone(snapshot), stack?);
                    assert_eq!(gpu.score_prefill(jobs, 3)?, expected.scores);
                    verify_dispatch(&gpu, jobs, &gpu.projector().take_stack_stats());
                    Ok(())
                }));
            }
            for worker in workers {
                worker.join().expect("resident worker panicked")?;
            }
            Ok(())
        })?;
        assert_eq!(
            meter.usage().peak_live.get(ResourceKind::Workers),
            placements.len() as u128
        );
        assert_eq!(meter.usage().live, Amounts::default());
        assert_eq!(meter.usage().held, Amounts::default());
        Ok(())
    }

    fn underflow_fixture() -> Result<Arc<QuantizedWeights>> {
        let directory = Scratch::new();
        let store = Store::open(&directory.0).unwrap();
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        weights.tensor_mut("embed_tokens.weight").unwrap()[..16].fill(1.0);
        weights.tensor_mut("norm.weight").unwrap().fill(16.0);
        let head = weights.tensor_mut("lm_head.weight").unwrap();
        head[..16].fill(8.0);
        head[(V - 1) * 16..].fill(-8.0);
        let manifest = store.ingest(&weights).unwrap();
        Ok(Arc::new(QuantizedWeights::from_store(&store, &manifest)?))
    }

    #[test]
    fn causal_stack_cpu_reference() -> Result<()> {
        let mut baseline = None;
        let jobs = items();
        snapshots(|label, snapshot| {
            let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), LinearLayerCpuOracle);
            let expected = read_cpu(&cpu, &jobs)?;
            match label {
                "active" => baseline = Some(expected.scores.clone()),
                "bypass" | "rollback" | "cold reopen" | "slot growth" => {
                    assert_eq!(&expected.scores, baseline.as_ref().unwrap())
                }
                _ => {}
            }
            assert_eq!(
                Scorer::with_shared_quantized(snapshot, GroupProjector).score_prefill(&jobs, 3)?,
                expected.scores
            );
            println!(
                "P70MX {label} CPU i128 oracle device_launches=0 scores={:?}",
                expected.scores
            );
            Ok(())
        })?;
        let fixture = underflow_fixture()?;
        let cpu = Scorer::with_shared_quantized(fixture, LinearLayerCpuOracle);
        let mut session = cpu.session()?;
        let logits = session.push(0)?;
        assert_eq!(softmax(&logits)?.masses()[V - 1], 0);
        assert!(logits[0] > logits[V - 1]);
        println!(
            "P70MX CPU underflow max={} target={} mass=0 device_launches=0",
            logits[0],
            logits[V - 1]
        );
        Ok(())
    }

    #[test]
    #[ignore = "full CPU launch reference in both residual widths"]
    fn causal_stack_launch_cpu_reference() -> Result<()> {
        launch_snapshots(|label, snapshot| {
            let item = [Sequence {
                ids: vec![0, (V - 1) as u32],
                first: 1,
            }];
            let oracle = Scorer::with_shared_quantized(Arc::clone(&snapshot), LinearLayerCpuOracle);
            let expected = oracle.score_with_diagnostics(&item)?;
            let cpu = Scorer::with_shared_quantized(snapshot, GroupProjector);
            assert_eq!(cpu.score_prefill(&item, 1)?, expected);
            println!("P70MX {label} CPU i128 oracle device_launches=0 scores={expected:?}");
            Ok(())
        })
    }

    fn qualify_finish_snapshot(
        placement: Placement,
        snapshot: Arc<QuantizedWeights>,
        items: &[Sequence],
        batch: usize,
    ) -> Result<Finish> {
        use nacre_scorer::finish::{
            Dispatch, FinishKey, Observation, OrderedResult, Rejection, Trial, calibrate,
            check_eligibility,
        };
        use std::hash::{DefaultHasher, Hash, Hasher};

        let capacity = MetalProjector::system_capacity()? as u128;
        let workers = std::thread::available_parallelism()
            .map_err(|_| Error::Allocation("Metal worker capacity measurement"))?
            .get() as u128;
        let probe_credit = capacity * items.iter().map(|job| job.ids.len() as u128).sum::<u128>();
        let limits = ResourceKind::ALL
            .into_iter()
            .fold(Amounts::default(), |limits, kind| {
                limits.with(
                    kind,
                    match kind {
                        ResourceKind::Workers => workers,
                        ResourceKind::StorageBytes | ResourceKind::PinnedBytes => 0,
                        _ if kind.reusable() => capacity,
                        _ => probe_credit,
                    },
                )
            });
        let meter = Meter::new(limits, Cancellation::default());
        let cpu = Scorer::with_shared_quantized(snapshot.clone(), LinearLayerCpuOracle);
        let expected = read_cpu(&cpu, items)?;
        let ticks: Vec<Vec<u64>> = expected
            .positions
            .iter()
            .map(|positions| positions.iter().filter_map(|(_, tick)| *tick).collect())
            .collect();
        let digest = |ticks: &[Vec<u64>]| {
            let mut hash = DefaultHasher::new();
            ticks.hash(&mut hash);
            hash.finish()
        };
        let rows = ticks.iter().map(Vec::len).sum();
        let ordered = OrderedResult {
            digest: digest(&ticks),
            rows,
        };
        let bases = [
            prepare(&snapshot, placement, &meter, Finish::Wide)?,
            prepare(&snapshot, placement, &meter, Finish::Guarded)?,
            prepare(&snapshot, placement, &meter, Finish::SplitCarry)?,
        ];
        let machines = bases
            .iter()
            .map(MetalProjector::finish_device)
            .collect::<Result<Vec<_>>>()?;
        assert!(machines.iter().all(|machine| machine == &machines[0]));
        let head = snapshot.matrix("lm_head.weight")?;
        let mut workload_hash = DefaultHasher::new();
        for job in items {
            job.ids.hash(&mut workload_hash);
            job.first.hash(&mut workload_hash);
        }
        let mut setup = [TransferCounts::default(); 3];
        let workers = [
            bases[0].stack_worker(&mut setup[0])?,
            bases[1].stack_worker(&mut setup[1])?,
            bases[2].stack_worker(&mut setup[2])?,
        ];
        let [first, second, third] = &mut setup;
        let scorers = [
            Scorer::with_shared_quantized(
                snapshot.clone(),
                workers[0].projector(&snapshot, first)?,
            ),
            Scorer::with_shared_quantized(
                snapshot.clone(),
                workers[1].projector(&snapshot, second)?,
            ),
            Scorer::with_shared_quantized(
                snapshot.clone(),
                workers[2].projector(&snapshot, third)?,
            ),
        ];
        println!("Metal selector stack setup {setup:?}");
        let mut run = |finish: Finish, _trial, meter: &Meter| {
            let i = finish.index();
            let gpu = &scorers[i];
            let before = meter.usage();
            let mut counters = StageCounters::default();
            let result = strict_attempt(meter.cancellation(), Phase::Forward, placement, || {
                gpu.score_prefill_admitted(items, grant(gpu, items, batch), true, &mut counters)
            });
            let stats = gpu.projector().take_stack_stats();
            let after = meter.usage();
            let actual = result.inspect_err(|error| {
                assert!(counters.target_ticks.is_empty());
                assert_eq!(counters.fallbacks, FallbackCounts::default());
                eprintln!(
                    "Metal {} attempt failed {error:?}, stats={stats:?}",
                    finish.name()
                );
            })?;
            let parity = actual == expected.scores
                && counters.target_ticks == ticks
                && counters
                    .layers
                    .iter()
                    .map(|layer| &layer.routes)
                    .eq(&expected.routes);
            if parity {
                verify_dispatch(gpu, items, &stats);
                reconcile_stats(before, after, &stats);
            } else {
                eprintln!(
                    "Metal {} {:?} {:?} expected {:?} {ticks:?}",
                    finish.name(),
                    actual,
                    counters.target_ticks,
                    expected.scores
                );
            }
            let fallback = counters.fallbacks;
            let active_ns = u64::try_from(stats.active_ns)
                .map_err(|_| Error::Overflow("Metal finish device interval"))?;
            Ok(Observation {
                result: OrderedResult {
                    digest: if parity {
                        digest(&counters.target_ticks)
                    } else {
                        ordered.digest ^ 1
                    },
                    rows: stats.head_rows,
                },
                actual_finish: bases[i].finish_mode(),
                placement,
                kernel: stats
                    .head_kernel
                    .ok_or(Error::Projection("missing Metal loss kernel"))?,
                completed_work: after.completed.get(ResourceKind::Work)
                    - before.completed.get(ResourceKind::Work),
                fallback_calls: fallback.embeddings
                    + fallback.projections
                    + fallback.batches
                    + fallback.batch_rows,
                submissions: stats.commands.submissions,
                completed_waits: stats.commands.completion_waits - stats.failed_completions,
                failed_waits: stats.failed_completions,
                device_time: Duration::from_nanos(active_ns),
                transfers: Amounts::default()
                    .with(
                        ResourceKind::UploadCalls,
                        stats.commands.transfers.uploads as u128,
                    )
                    .with(
                        ResourceKind::UploadBytes,
                        stats.commands.transfers.upload_bytes as u128,
                    )
                    .with(
                        ResourceKind::DownloadCalls,
                        stats.commands.transfers.readbacks as u128,
                    )
                    .with(
                        ResourceKind::DownloadBytes,
                        stats.commands.transfers.readback_bytes as u128,
                    )
                    .with(
                        ResourceKind::DeviceCopyCalls,
                        stats.device_copy_calls as u128,
                    )
                    .with(
                        ResourceKind::DeviceCopyBytes,
                        stats.device_copy_bytes as u128,
                    ),
            })
        };
        let mut plans = [Amounts::default(); 3];
        let mut dispatch = [Dispatch::default(); 3];
        let mut scratch = [0; 3];
        let available = MetalProjector::system_capacity()? as u128;
        for finish in Finish::ALL {
            let i = finish.index();
            let trial = Trial::Warmup { series: 0 };
            assert_eq!(run(finish, trial, &meter)?.result, ordered);
            let ((trial_result, trace), peak) = bases[i]
                .device
                .measure_finish_demand(|| ffi::command_intervals(|| run(finish, trial, &meter)));
            let observed = trial_result?;
            assert_eq!(observed.result, ordered);
            assert_eq!(trace.len(), observed.submissions);
            assert!(
                trace
                    .iter()
                    .all(|interval| interval.completed && interval.end_ns >= interval.start_ns)
            );
            let mut heads = trace
                .iter()
                .filter(|interval| !interval.head_kernels.is_empty());
            let first = heads.next().expect("completed Metal head kernels");
            assert_eq!(first.head_kernels.first().copied(), Some(observed.kernel));
            assert_eq!(first.head_kernels.len(), 4);
            assert!(heads.all(|interval| interval.head_kernels == first.head_kernels));
            let interval_ns = trace
                .iter()
                .map(|interval| u128::from(interval.end_ns - interval.start_ns))
                .sum::<u128>();
            assert!(
                observed.device_time.as_nanos().abs_diff(interval_ns) <= 2 * trace.len() as u128
            );
            dispatch[i] = observed.dispatch();
            plans[i] = peak.with(ResourceKind::Workers, 1);
            scratch[i] = peak.get(ResourceKind::ScratchBytes);
            println!(
                "Metal {finish:?} kernel={} synchronized trace={trace:?}",
                observed.kernel
            );
        }
        let eligibility = Finish::ALL.map(|finish| {
            check_eligibility(
                head.columns,
                head.group_width(),
                bases[finish.index()]
                    .device
                    .tile
                    .as_ref()
                    .is_some_and(|tile| tile.geometry(head.group_width()).is_ok()),
                scratch[finish.index()],
                available,
            )
        });
        let tile = bases[0].device.tile.as_ref().unwrap();
        let (lanes, _, memory) = tile.limits();
        let unsupported = ffi::TileGeometry::admit(head.group_width(), lanes, lanes - 1, memory);
        assert_eq!(
            unsupported,
            Err(Error::Allocation("Metal cooperative threadgroup lanes"))
        );
        assert_eq!(
            check_eligibility(
                head.columns,
                head.group_width(),
                unsupported.is_ok(),
                0,
                available
            ),
            Err(Rejection::Capability)
        );
        if scratch[0] > 0 {
            assert_eq!(
                check_eligibility(
                    head.columns,
                    head.group_width(),
                    true,
                    scratch[0],
                    scratch[0] - 1
                ),
                Err(Rejection::Scratch)
            );
        }
        let key = FinishKey {
            device: machines[0],
            model: snapshot.model_hash(),
            snapshot: snapshot.binding(),
            definitions: snapshot.definitions(),
            layout: u64::from(head.blocks()[0].key().format),
            workload: workload_hash.finish(),
            rows: head.rows,
            columns: head.columns,
            group_width: head.group_width(),
            batch,
            tail: rows % batch,
            launch_mode: u64::from(snapshot.config().h >= 512),
            resources: plans,
            dispatch,
        };
        bases[Finish::Wide.index()]
            .device
            .fail_next_completion
            .set(true);
        let before_failure = meter.usage();
        let failed = calibrate(
            key.clone(),
            meter.clone(),
            [Ok(()), Err(Rejection::Parity), Err(Rejection::Parity)],
            Finish::Wide,
            ordered,
            &mut run,
        )?;
        assert_eq!(failed.candidates()[0].rejection, Some(Rejection::Execution));
        assert!(failed.resolve(&key, [Ok(()); 3]).is_err());
        assert!(
            meter.usage().failed.get(ResourceKind::Waits)
                > before_failure.failed.get(ResourceKind::Waits)
        );
        println!("Metal failed calibration {:?}", failed.candidates()[0]);
        drop(failed);

        let mut decision = calibrate(
            key.clone(),
            meter.clone(),
            eligibility,
            Finish::Wide,
            ordered,
            &mut run,
        )?;
        println!("Metal qualification key {key:?}");
        for candidate in decision.candidates() {
            println!(
                "{candidate:?} first={:?} second={:?}",
                candidate.summary(0),
                candidate.summary(1)
            );
        }
        let replay = |decision: &mut nacre_scorer::finish::FinishDecision,
                      contested: Option<ResourceKind>| {
            MetalProjector::run_measured(
                bases.each_ref().map(Some),
                &snapshot,
                decision,
                &key,
                eligibility,
                |finish, _| {
                    if let Some(kind) = contested {
                        std::thread::scope(|scope| {
                            let contender = scope.spawn(|| {
                                meter.reserve(
                                    Amounts::default().with(kind, 1),
                                    Phase::Forward,
                                    placement,
                                )
                            });
                            assert!(
                                matches!(contender.join().unwrap(), Err(Error::Resource(resource))
                                if resource.kind == kind && resource.cause == Cause::Limit)
                            );
                        });
                    }
                    let replay = run(finish, Trial::Warmup { series: 0 }, &meter)?;
                    assert_eq!(replay.result, ordered);
                    assert_eq!(replay.actual_finish, finish);
                    assert_eq!(replay.dispatch(), dispatch[finish.index()]);
                    Ok(finish)
                },
            )
        };
        let selected = replay(&mut decision, None)?;
        for kind in ResourceKind::ALL {
            let demand = plans[selected.index()].get(kind);
            if demand == 0 {
                continue;
            }
            for supply in [demand - 1, demand, demand + 1] {
                let remaining = meter.remaining(kind);
                if supply > remaining {
                    println!(
                        "Metal {selected:?} quota {kind:?} supply={supply} exceeds node capacity {remaining}"
                    );
                    continue;
                }
                let competitor = meter.reserve(
                    Amounts::default().with(kind, remaining - supply),
                    Phase::Forward,
                    placement,
                )?;
                let attempted = meter.usage().attempted;
                if supply < demand {
                    assert!(
                        matches!(decision.resolve(&key, eligibility), Err(Error::Resource(resource))
                            if resource.kind == kind && resource.cause == Cause::Limit)
                    );
                    assert_eq!(meter.usage().attempted, attempted);
                } else {
                    assert_eq!(
                        replay(&mut decision, (supply == demand).then_some(kind))?,
                        selected
                    );
                }
                drop(competitor);
                println!(
                    "Metal {selected:?} selected quota {kind:?} demand={demand} supply={supply}"
                );
            }
        }
        bases[selected.index()]
            .device
            .fail_next_completion
            .set(true);
        let failure = MetalProjector::run_measured(
            bases.each_ref().map(Some),
            &snapshot,
            &mut decision,
            &key,
            eligibility,
            |finish, _| run(finish, Trial::Warmup { series: 0 }, &meter),
        );
        assert!(matches!(failure, Err(Error::Resource(resource))
                if resource.phase == Phase::Completion));
        assert!(decision.resolve(&key, [Ok(()); 3]).is_err());
        assert_eq!(
            run(selected, Trial::Warmup { series: 0 }, &meter)?.result,
            ordered
        );
        let mut instrumentation = TransferCounts::default();
        let recoveries = bases[Finish::Guarded.index()].wide_continuations(&mut instrumentation)?;
        println!(
            "Metal selected {selected:?} guarded_continuations={recoveries} {instrumentation:?}"
        );
        Ok(selected)
    }

    pub(super) fn qualify_finish(placement: Placement) -> Result<(Finish, Finish)> {
        let mut tiny = None;
        let mut launch = None;
        snapshots(|label, snapshot| {
            if label == "active" {
                tiny = Some(qualify_finish_snapshot(placement, snapshot, &items(), 3)?);
            }
            Ok(())
        })?;
        launch_snapshots(|label, snapshot| {
            if label == "launch" {
                let items = [Sequence {
                    ids: vec![0, 1, (V - 1) as u32],
                    first: 1,
                }];
                launch = Some(qualify_finish_snapshot(placement, snapshot, &items, 1)?);
            }
            Ok(())
        })?;
        tiny.zip(launch).ok_or(Error::Projection(
            "missing Metal finish calibration snapshot",
        ))
    }

    pub(super) fn qualify(finish: Finish, launch_finish: Finish) -> Result<()> {
        let placement = MetalProjector::system_placement(0)?;
        let items = items();
        let meter = Meter::new(allowance(), Cancellation::default());
        let mut previous: Option<MetalProjector> = None;
        snapshots(|label, snapshot| {
            let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), LinearLayerCpuOracle);
            let expected = read_cpu(&cpu, &items)?;
            let base = if let Some(old) = &previous {
                let mut setup = WarmStats::default();
                let start = Instant::now();
                let index = old.device.reserve(
                    super::index_bytes(super::resident_names(&snapshot).count())?,
                    nacre_scorer::allowance::Phase::Setup,
                )?;
                let prepared = MetalProjector::prepare(
                    Rc::clone(&old.device),
                    &snapshot,
                    Some(old),
                    true,
                    &mut setup,
                    index,
                )?;
                let reused = "layers.0.self_attn.q_proj.weight";
                if label != "active" {
                    assert!(Rc::ptr_eq(&old.tensors[reused], &prepared.tensors[reused]));
                }
                println!(
                    "P70MX {label} incremental setup={:?} {setup:?}",
                    start.elapsed()
                );
                prepared
            } else {
                prepare(&snapshot, placement, &meter, finish)?
            };
            let start = Instant::now();
            let mut setup = TransferCounts::default();
            let worker = base.stack_worker(&mut setup)?;
            let gpu = Scorer::with_shared_quantized(
                Arc::clone(&snapshot),
                worker.projector(&snapshot, &mut setup)?,
            );
            println!("P70MX {label} stack setup={:?} {setup:?}", start.elapsed());
            receipts(&cpu, &gpu, &items, &expected, &meter, placement)?;
            if label == "active" {
                let wrong_snapshot = underflow_fixture()?;
                assert!(matches!(worker.projector(&wrong_snapshot, &mut setup),
                    Err(Error::Resource(r)) if r.cause == Cause::StaleBinding));
                check_audit(&gpu, &snapshot, &expected, &items, false)?;
                gpu.projector().take_stack_stats();
                failure(&gpu, &snapshot, &items, &expected, &meter, placement)?;
                choices_and_guards(&cpu, &gpu, &base)?;
                budgets(&gpu, &meter, placement)?;
                let long = [long_item(), items[0].clone()];
                let expected_long = read_cpu(&cpu, &long)?;
                let mut counters = StageCounters::default();
                let long_result =
                    gpu.score_prefill_admitted(&long, grant(&gpu, &long, 33), true, &mut counters)?;
                verify(&expected_long, &long, &long_result, &counters);
                verify_dispatch(&gpu, &long, &gpu.projector().take_stack_stats());
                let hybrid = Scorer::with_shared_quantized(
                    Arc::clone(&snapshot),
                    Strict {
                        projector: &base,
                        minimum_cells: 0,
                        audit: false,
                    },
                );
                timing(&gpu, &hybrid, &items, &expected)?;
            }
            println!(
                "P70MX {label} ordered results including final row {:?}",
                expected.scores
            );
            drop(gpu);
            drop(worker);
            previous = Some(base);
            Ok(())
        })?;
        launch_snapshots(|label, snapshot| {
            let launch = [Sequence {
                ids: vec![0, 1, (V - 1) as u32],
                first: 1,
            }];
            let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), LinearLayerCpuOracle);
            let expected = read_cpu(&cpu, &launch)?;
            let meter = Meter::new(allowance(), Cancellation::default());
            let base = prepare(&snapshot, placement, &meter, launch_finish)?;
            let mut setup = TransferCounts::default();
            let worker = base.stack_worker(&mut setup)?;
            let gpu = Scorer::with_shared_quantized(
                Arc::clone(&snapshot),
                worker.projector(&snapshot, &mut setup)?,
            );
            receipts(&cpu, &gpu, &launch, &expected, &meter, placement)?;
            println!(
                "P70MX {label} final row {:?}",
                expected.scores.last().unwrap()
            );
            Ok(())
        })?;
        let snapshot = underflow_fixture()?;
        let jobs = [Sequence {
            ids: vec![0, (V - 1) as u32],
            first: 1,
        }];
        let cpu = Scorer::with_shared_quantized(Arc::clone(&snapshot), LinearLayerCpuOracle);
        let expected = read_cpu(&cpu, &jobs)?;
        let meter = Meter::new(allowance(), Cancellation::default());
        let base = prepare(&snapshot, placement, &meter, finish)?;
        let mut setup = TransferCounts::default();
        let worker = base.stack_worker(&mut setup)?;
        let gpu = Scorer::with_shared_quantized(
            Arc::clone(&snapshot),
            worker.projector(&snapshot, &mut setup)?,
        );
        check_audit(&gpu, &snapshot, &expected, &jobs, true)?;
        gpu.projector().take_stack_stats();
        gpu.projector().inner.cancel_at_head();
        let before = meter.usage();
        let mut counters = StageCounters::default();
        let result = strict_attempt(meter.cancellation(), Phase::Forward, placement, || {
            gpu.score_prefill_admitted(&jobs, grant(&gpu, &jobs, 1), true, &mut counters)
        });
        assert!(matches!(result, Err(Error::Resource(r)) if r.cause == Cause::Cancelled));
        assert!(counters.target_ticks.is_empty());
        assert_eq!(counters.fallbacks, FallbackCounts::default());
        let stats = gpu.projector().take_stack_stats();
        assert_eq!(stats.head_rows, 0);
        reconcile(before, meter.usage(), &stats, placement);
        let before = meter.usage().attempted;
        let result = strict_attempt(meter.cancellation(), Phase::Forward, placement, || {
            gpu.score_prefill(&jobs, 3)
        });
        assert!(matches!(result, Err(Error::Resource(r)) if r.cause == Cause::Cancelled));
        assert_eq!(meter.usage().attempted, before);
        Ok(())
    }
}
