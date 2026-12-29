use std::cell::OnceCell;

use nacre_scorer::nonlinear::exp;
use nacre_scorer::{A, P, V};

use super::*;
use crate::{AddressLayout, HeadMax};

const LANES: usize = 128;
const MAX_DELTA: usize = 32 * A as usize;
pub(crate) const COLUMNS: usize = 512;
pub(crate) const GROUP_WIDTH: usize = 64;
pub(crate) const BATCH_LIMIT: usize = 256;

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Maximum,
    Loss,
    #[cfg(test)]
    Audit,
}

impl Mode {
    fn with_mass(self) -> bool {
        !matches!(self, Self::Maximum)
    }

    fn audit(self) -> bool {
        #[cfg(test)]
        if matches!(self, Self::Audit) {
            return true;
        }
        false
    }

    fn words(self) -> usize {
        if self.with_mass() { 6 } else { 4 }
    }
}

#[repr(C)]
struct HeadParams {
    rows: u32,
    tiles: u32,
    words: u32,
    store_logits: u32,
    audit: u32,
}

pub(crate) struct Kernels {
    project: Retained<Pipeline>,
    maximum: Retained<Pipeline>,
    mass_tiles: Retained<Pipeline>,
    mass_total: Retained<Pipeline>,
    exp: OnceCell<Buffer<u32>>,
}

impl Kernels {
    const ENTRIES: [&str; 4] = [
        "head_project",
        "head_maximum",
        "head_mass_tiles",
        "head_mass_total",
    ];
    pub(super) const PIPELINES: u128 = Self::ENTRIES.len() as u128;

    pub(super) fn new(
        device: &ProtocolObject<dyn MTLDevice>,
        library: &Library,
        account: Option<&(Meter, Placement)>,
        setup: &mut Option<Hold>,
    ) -> Result<Self> {
        let mut compile = |name| {
            setup_call(setup, || {
                let pipeline = compile_pipeline(device, library, name, account)?;
                if pipeline.maxTotalThreadsPerThreadgroup() < LANES {
                    return Err(setup_error(
                        account,
                        Cause::Device,
                        "Metal head threadgroup size",
                    ));
                }
                Ok(pipeline)
            })
        };
        let [project, maximum, mass_tiles, mass_total] = Self::ENTRIES;
        Ok(Self {
            project: compile(project)?,
            maximum: compile(maximum)?,
            mass_tiles: compile(mass_tiles)?,
            mass_total: compile(mass_total)?,
            exp: OnceCell::new(),
        })
    }
}

pub(crate) struct Reduction {
    pub peak: HeadMax,
    pub mass_sum: Option<u64>,
}

pub(crate) struct Output {
    pub reductions: Vec<Reduction>,
    #[cfg(test)]
    pub audit: Option<(Vec<i32>, Vec<u32>)>,
}

impl Device {
    pub(crate) fn prepare_exp(&self, counts: &mut TransferCounts) -> Result<()> {
        if self.head.exp.get().is_none() {
            let bytes = ((MAX_DELTA + 1) * size_of::<u32>()) as u128;
            let mut staging = self.reserve(
                Amounts::default().with(ResourceKind::HostBytes, bytes),
                Phase::Setup,
            )?;
            let table = exp_table()?;
            if let Some(hold) = &mut staging {
                hold.record_allocation(Amounts::default().with(
                    ResourceKind::HostBytes,
                    table.capacity() as u128 * size_of::<u32>() as u128,
                ))?;
            }
            let mut buffer = Buffer::allocate(self, table.len(), true, Phase::Setup)?;
            self.upload_weight_block(&mut buffer, 0, &table, counts)?;
            self.head
                .exp
                .set(buffer)
                .map_err(|_| Error::Projection("Metal exp table already set"))?;
        }
        Ok(())
    }

    pub(crate) fn head_batch_limit(&self, mode: Mode) -> Result<usize> {
        if !self.uses_device_packing() {
            return Ok(BATCH_LIMIT);
        }
        let token_bytes = if mode.with_mass() {
            V * size_of::<i32>()
        } else {
            COLUMNS * size_of::<i32>()
        };
        let limit = self
            .max_buffer_bytes
            .min(isize::MAX as usize)
            .min(self.working_set_available(Phase::Forward)?);
        let rows = (limit / token_bytes).min(u32::MAX as usize);
        if rows == 0 {
            return Err(self.resource(
                Phase::Forward,
                ResourceKind::DeviceBytes,
                Cause::Limit,
                token_bytes as u128,
                limit as u128,
            ));
        }
        Ok(rows)
    }

    pub(crate) fn check_head(&self, view: Projection<'_>) -> Result<()> {
        if view.first_row != 0
            || view.rows != V
            || view.matrix.layout
                != (Layout {
                    rows: V,
                    columns: COLUMNS,
                    width: GROUP_WIDTH,
                    address: AddressLayout::ColumnBand,
                })
        {
            return Err(Error::Shape("full format-2 Metal launch head"));
        }
        Ok(())
    }

    pub(super) fn check_full_head(&self, view: Projection<'_>) -> Result<()> {
        if view.first_row != 0 || view.rows != V || view.matrix.layout.rows != V {
            return Err(Error::Shape("full Metal vocabulary head"));
        }
        Ok(())
    }

    pub(crate) fn project_head(
        &self,
        view: Projection<'_>,
        inputs: &Inputs,
        targets: &[u32],
        mode: Mode,
        stats: &mut Submission,
    ) -> Result<Output> {
        self.check_head(view)?;
        self.reduce_head(view, inputs, targets, mode, stats)
    }

    pub(super) fn reduce_head(
        &self,
        view: Projection<'_>,
        inputs: &Inputs,
        targets: &[u32],
        mode: Mode,
        stats: &mut Submission,
    ) -> Result<Output> {
        self.check_full_head(view)?;
        if inputs.tokens == 0
            || (!self.uses_device_packing() && inputs.tokens > BATCH_LIMIT)
            || inputs.tokens != targets.len()
            || targets.iter().any(|&id| id as usize >= V)
        {
            return Err(Error::InvalidInput("Metal head target IDs or batch size"));
        }
        inputs.view(
            self,
            0..inputs.tokens,
            view.matrix.layout.columns,
            view.matrix.layout.width,
        )?;
        self.check_dimensions(
            view.matrix,
            0,
            V,
            inputs.columns,
            inputs.width,
            inputs.tokens,
        )?;
        autoreleasepool(|_| {
            let tokens = inputs.tokens;
            let with_mass = mode.with_mass();
            let audit = mode.audit();
            let tiles = V.div_ceil(LANES);
            let params = HeadParams {
                rows: V as u32,
                tiles: tiles as u32,
                words: mode.words() as u32,
                store_logits: u32::from(with_mass),
                audit: u32::from(audit),
            };
            let lanes = tiles as u128 * LANES as u128;
            // Count projection dot terms, then issued lanes for reductions.
            let work = tokens as u128
                * (lanes * inputs.columns as u128
                    + LANES as u128
                    + if with_mass { lanes + LANES as u128 } else { 0 });
            let target_bytes = size_of_val(targets) as u128;
            let mut hold = self.reserve(
                command_demand(work)
                    .with(ResourceKind::UploadCalls, 1)
                    .with(ResourceKind::UploadBytes, target_bytes)
                    .with(ResourceKind::DownloadCalls, if audit { 3 } else { 1 })
                    .with(
                        ResourceKind::DownloadBytes,
                        tokens as u128
                            * (mode.words() * size_of::<u32>() + if audit { V * 8 } else { 0 })
                                as u128,
                    ),
                Phase::Forward,
            )?;
            let mut ids = Buffer::new(self, targets.len())?;
            ids.upload_metered(0, targets, &mut stats.transfers, &mut hold)?;
            let out: Buffer<u32> = Buffer::new(self, tokens * mode.words())?;
            #[cfg(test)]
            let out = if self.fail_next_completion.get() {
                let mut out = out;
                let data = vec![u32::MAX; out.len];
                let mut poison = self.reserve(
                    Amounts::default()
                        .with(
                            ResourceKind::UploadBytes,
                            size_of_val(data.as_slice()) as u128,
                        )
                        .with(ResourceKind::UploadCalls, 1),
                    Phase::Forward,
                )?;
                out.upload_metered(0, &data, &mut stats.transfers, &mut poison)?;
                out
            } else {
                out
            };
            let peaks: Buffer<[i32; 2]> = Buffer::with_storage(self, tokens * tiles, false)?;
            // A disabled output binds a single unused element to keep the
            // kernel's buffer layout identical across modes.
            let logits: Buffer<i32> =
                Buffer::with_storage(self, if with_mass { tokens * V } else { 1 }, audit)?;
            let mass_buffers = if with_mass {
                self.prepare_exp(&mut stats.transfers)?;
                let table = self
                    .head
                    .exp
                    .get()
                    .ok_or(Error::Projection("missing Metal exp table"))?;
                let sums: Buffer<u64> = Buffer::with_storage(self, tokens * tiles, false)?;
                let masses: Buffer<u32> =
                    Buffer::with_storage(self, if audit { tokens * V } else { 1 }, audit)?;
                table.record_reuse()?;
                Some((table, sums, masses))
            } else {
                None
            };

            view.matrix.record_reuse()?;
            inputs.record_reuse()?;
            self.submit_metered(stats, &mut hold, work, |command, stats| {
                // Tracked resources are visible between successive compute
                // encoders in this single command buffer.
                let project = encoder(command, &self.head.project)?;
                #[cfg(test)]
                project.setLabel(Some(&NSString::from_str(Kernels::ENTRIES[0])));
                // SAFETY: the checked launch shape and batch size bound all
                // cell/tile/target addresses. Scratch capacity and constant
                // layouts match each dispatch. All buffers outlive the submission.
                unsafe {
                    bind(
                        &project,
                        &[
                            &view.matrix.codes.object,
                            &view.matrix.scales.object,
                            &inputs.codes.object,
                            &inputs.scales.object,
                            &logits.object,
                        ],
                    );
                    constant(&project, 5, &view.params(0));
                    project.setBuffer_offset_atIndex(Some(&ids.object), 0, 6);
                    project.setBuffer_offset_atIndex(Some(&peaks.object), 0, 7);
                    project.setBuffer_offset_atIndex(Some(&out.object), 0, 8);
                    constant(&project, 9, &params);
                }
                self.bind_finish_counter(&project);
                dispatch(&project, tiles, tokens, LANES);
                #[cfg(test)]
                trace_lane_work("head_project", V, tokens, inputs.columns as u128);
                project.endEncoding();
                stats.record_launches(false, 1);

                let maximum = encoder(command, &self.head.maximum)?;
                #[cfg(test)]
                maximum.setLabel(Some(&NSString::from_str(Kernels::ENTRIES[1])));
                // SAFETY: one threadgroup per token scans that token's
                // initialized tile peaks and writes its compact peak fields.
                unsafe {
                    bind(&maximum, &[&peaks.object, &out.object]);
                    constant(&maximum, 2, &params);
                }
                dispatch(&maximum, 1, tokens, LANES);
                #[cfg(test)]
                trace_dispatch_work(
                    "head_maximum",
                    tiles.min(LANES) as u128 * tokens as u128,
                    LANES as u128,
                );
                maximum.endEncoding();
                stats.record_launches(false, 1);

                if let Some((table, sums, masses)) = &mass_buffers {
                    let mass_tiles = encoder(command, &self.head.mass_tiles)?;
                    #[cfg(test)]
                    mass_tiles.setLabel(Some(&NSString::from_str(Kernels::ENTRIES[2])));
                    // SAFETY: with_mass enabled every logit was written and
                    // each lane guards the exp index. Audit storage is used
                    // only with a full allocation.
                    unsafe {
                        bind(
                            &mass_tiles,
                            &[
                                &logits.object,
                                &table.object,
                                &out.object,
                                &sums.object,
                                &masses.object,
                            ],
                        );
                        constant(&mass_tiles, 5, &params);
                    }
                    dispatch(&mass_tiles, tiles, tokens, LANES);
                    #[cfg(test)]
                    trace_lane_work("head_mass_tiles", V, tokens, 1);
                    mass_tiles.endEncoding();
                    stats.record_launches(false, 1);

                    let mass_total = encoder(command, &self.head.mass_total)?;
                    #[cfg(test)]
                    mass_total.setLabel(Some(&NSString::from_str(Kernels::ENTRIES[3])));
                    // SAFETY: all tile sums are initialized and the loss
                    // record has space for both 32-bit words of the total.
                    unsafe {
                        bind(&mass_total, &[&sums.object, &out.object]);
                        constant(&mass_total, 2, &params);
                    }
                    dispatch(&mass_total, 1, tokens, LANES);
                    #[cfg(test)]
                    trace_dispatch_work(
                        "head_mass_total",
                        tiles.min(LANES) as u128 * tokens as u128,
                        LANES as u128,
                    );
                    mass_total.endEncoding();
                    stats.record_launches(false, 1);
                }
                #[cfg(test)]
                {
                    stats.head_kernels = &Kernels::ENTRIES[..if with_mass { 4 } else { 2 }];
                }
                Ok(())
            })?;
            #[cfg(test)]
            {
                stats.trace.head_launches += if with_mass { 4 } else { 2 };
                stats.trace.consumer_work += work;
                stats.head_kernel = Some(Kernels::ENTRIES[0]);
            }

            // SAFETY: successful completion wrote all compact fields, with a
            // unique target writer, and there are no pending GPU writers.
            let data = unsafe { out.read_metered(&mut stats.transfers, &mut hold)? };
            let reductions = checked_reductions(data, mode)?;
            #[cfg(test)]
            let audit = if audit {
                let (_, _, masses) = mass_buffers.as_ref().unwrap();
                // SAFETY: audit uses shared, completely written buffers.
                Some(unsafe {
                    (
                        logits
                            .read_metered(&mut stats.transfers, &mut hold)?
                            .to_vec(),
                        masses
                            .read_metered(&mut stats.transfers, &mut hold)?
                            .to_vec(),
                    )
                })
            } else {
                None
            };
            Ok(Output {
                reductions,
                #[cfg(test)]
                audit,
            })
        })
    }
}

fn exp_table() -> Result<Vec<u32>> {
    let mut table = Vec::new();
    table
        .try_reserve_exact(MAX_DELTA + 1)
        .map_err(|_| Error::Allocation("Metal head exp table"))?;
    for delta in 0..=MAX_DELTA {
        table.push(exp(-(delta as i64) * (P / i64::from(A)))? as u32);
    }
    Ok(table)
}

fn checked_reductions(data: &[u32], mode: Mode) -> Result<Vec<Reduction>> {
    let invalid = || Error::Projection("invalid Metal head result");
    if !data.len().is_multiple_of(mode.words()) {
        return Err(invalid());
    }
    let mut reductions = Vec::new();
    reductions
        .try_reserve_exact(data.len() / mode.words())
        .map_err(|_| Error::Allocation("Metal head results"))?;
    for token in data.chunks_exact(mode.words()) {
        let max = token[0] as i32;
        let target = token[1] as i32;
        let clamps = u64::from(token[2]);
        let stage = token[3];
        if max.unsigned_abs() > ACTIVATION_MAX as u32
            || target.unsigned_abs() > ACTIVATION_MAX as u32
            || target > max
            || clamps > V as u64
        {
            return Err(invalid());
        }
        let mass_sum = if mode.with_mass() {
            let sum = u64::from(token[4]) | (u64::from(token[5]) << 32);
            if stage != 2 || !(P as u64..=V as u64 * P as u64).contains(&sum) {
                return Err(invalid());
            }
            Some(sum)
        } else {
            if stage != 1 {
                return Err(invalid());
            }
            None
        };
        reductions.push(Reduction {
            peak: HeadMax {
                max,
                target,
                clamps,
            },
            mass_sum,
        });
    }
    Ok(reductions)
}

#[cfg(test)]
mod tests {
    use nacre_scorer::nonlinear::softmax;

    use super::*;

    #[test]
    fn pinned_exp_table_matches_cpu_distribution() {
        let table = exp_table().unwrap();
        assert_eq!(table.len(), 2_097_153);
        assert_eq!(table[0], P as u32);
        assert_eq!(table[MAX_DELTA], 0);
        for (page, masses) in table.chunks(V - 1).enumerate() {
            let first = page * (V - 1);
            let mut logits = vec![0];
            logits.extend((first..first + masses.len()).map(|delta| -(delta as i32)));
            let cpu = softmax(&logits).unwrap();
            assert_eq!(cpu.masses()[1..], *masses);
            assert_eq!(
                cpu.sum(),
                P as u64 + masses.iter().map(|&x| u64::from(x)).sum::<u64>()
            );
        }
        let cpu = softmax(&[0, -(MAX_DELTA as i32 + 1), -ACTIVATION_MAX]).unwrap();
        assert_eq!(cpu.masses(), [P as u32, 0, 0]);
    }

    #[test]
    fn compact_readback_checks_fields_and_keeps_wide_sum() {
        let sum = V as u64 * P as u64;
        let full = [7, 7, V as u32, 2, sum as u32, (sum >> 32) as u32];
        assert_eq!(
            checked_reductions(&full, Mode::Loss).unwrap()[0].mass_sum,
            Some(sum)
        );
        for (field, invalid) in [(0, 6), (1, 8), (2, V as u32 + 1), (3, 1), (4, 1), (5, 0)] {
            let mut bad = full;
            bad[field] = invalid;
            assert!(checked_reductions(&bad, Mode::Loss).is_err());
        }
        assert!(checked_reductions(&full[..5], Mode::Loss).is_err());
        assert!(checked_reductions(&[0, 0, 0, 2], Mode::Maximum).is_err());
        assert!(checked_reductions(&[ACTIVATION_MAX as u32 + 1, 0, 0, 1], Mode::Maximum).is_err());
        assert_eq!(
            checked_reductions(&[0, (-1i32) as u32, 0, 1], Mode::Maximum).unwrap()[0].peak,
            HeadMax {
                max: 0,
                target: -1,
                clamps: 0
            }
        );
    }
}
