use nacre_scorer::{
    T,
    forward::device::SparseShape,
    kda::Run,
    nonlinear::inverse_root,
    sparse::{POOL_SIZE, SELECTED_POOLS},
};

use super::*;

pub const SPARSE_KERNEL_NAMES: [&str; 6] = [
    "sparse_append",
    "sparse_compress",
    "sparse_pool_score",
    "sparse_select",
    "sparse_attend",
    "sparse_count_runs",
];

#[derive(Clone)]
pub(super) struct Kernels {
    append: CudaFunction,
    compress: CudaFunction,
    score: CudaFunction,
    select: CudaFunction,
    attend: CudaFunction,
    count_runs: CudaFunction,
}

impl Kernels {
    pub(super) fn load(module: &Arc<CudaModule>) -> Result<Self> {
        Ok(Self {
            append: module.load_function(SPARSE_KERNEL_NAMES[0])?,
            compress: module.load_function(SPARSE_KERNEL_NAMES[1])?,
            score: module.load_function(SPARSE_KERNEL_NAMES[2])?,
            select: module.load_function(SPARSE_KERNEL_NAMES[3])?,
            attend: module.load_function(SPARSE_KERNEL_NAMES[4])?,
            count_runs: module.load_function(SPARSE_KERNEL_NAMES[5])?,
        })
    }
}

pub(super) struct Storage {
    kv: CudaSlice<i32>,
    pooled: CudaSlice<i32>,
    pending: CudaSlice<i32>,
}

struct Sequence {
    kv_base: i32,
    pool_base: i32,
    capacity: usize,
    visible: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Dimensions {
    pub(crate) kv: usize,
    pub(crate) q: usize,
    pub(crate) heads_out: usize,
    pub(crate) index_query: usize,
    index_width: usize,
    index_heads: usize,
    key_width: usize,
    value_width: usize,
    heads: usize,
    key_inverse: u32,
    index_inverse: u32,
    weight_inverse: u32,
}

// Every supported dot width fits u32, as do the complete projection rows.
impl Dimensions {
    fn new(shape: SparseShape) -> Result<Self> {
        let channels =
            |n: usize| n == 8 || ((64..=u32::MAX as usize).contains(&n) && n.is_multiple_of(64));
        let product = |a, b| {
            extent(a, b).and_then(|n| {
                u32::try_from(n)
                    .map(|_| n)
                    .map_err(|_| Error::Shape("CUDA sparse row width").into())
            })
        };
        if !channels(shape.key_width)
            || !channels(shape.value_width)
            || !channels(shape.index_width)
            || shape.index_heads < 2
        {
            return Err(Error::Shape("CUDA sparse dimensions").into());
        }
        let stride = shape
            .key_width
            .checked_add(shape.value_width)
            .ok_or(Error::Shape("CUDA sparse head stride"))?;
        Ok(Self {
            kv: product(shape.heads, stride)?,
            q: product(shape.heads, shape.key_width)?,
            heads_out: product(shape.heads, shape.value_width)?,
            index_query: product(shape.index_heads, shape.index_width)?,
            index_width: shape.index_width,
            index_heads: shape.index_heads,
            key_width: shape.key_width,
            value_width: shape.value_width,
            heads: shape.heads,
            key_inverse: inverse_root(shape.initial_key_width)? as u32,
            index_inverse: inverse_root(shape.initial_index_width)? as u32,
            weight_inverse: inverse_root(shape.initial_index_heads)? as u32,
        })
    }
}

pub(crate) struct SparseState {
    pub(crate) dimensions: Dimensions,
    sequences: Vec<Sequence>,
    kv_cells: usize,
    pool_cells: usize,
    pending_cells: usize,
    storage: Option<Storage>,
    poisoned: bool,
}

impl SparseState {
    pub(crate) fn new(lengths: &[usize], shape: SparseShape) -> Result<Self> {
        let dimensions = Dimensions::new(shape)?;
        if lengths.is_empty() || lengths.len() > LAUNCH_TOKENS {
            return Err(Error::Shape("CUDA sparse sequence count").into());
        }
        let mut sequences = buffer(lengths.len())?;
        let (mut kv_rows, mut pools) = (0, 0);
        for &capacity in lengths {
            if !(1..=T).contains(&capacity) {
                return Err(Error::Shape("CUDA sparse sequence length").into());
            }
            sequences.push(Sequence {
                kv_base: kv_rows,
                pool_base: pools,
                capacity,
                visible: 0,
            });
            kv_rows += capacity as i32;
            pools += (capacity / POOL_SIZE) as i32;
        }
        Ok(Self {
            dimensions,
            sequences,
            kv_cells: extent(kv_rows as usize, dimensions.kv)?,
            // A zero-pool sequence still supplies a valid pointer. No kernel reads it.
            pool_cells: extent((pools as usize).max(1), dimensions.index_width)?,
            pending_cells: extent(2 * (POOL_SIZE - 1) * lengths.len(), dimensions.index_width)?,
            storage: None,
            poisoned: false,
        })
    }

    fn plan(&self, runs: &[Run], rows: usize) -> Result<SparsePlan> {
        if !(1..=LAUNCH_TOKENS).contains(&rows) || runs.len() > rows {
            return Err(Error::Shape("CUDA sparse slab size").into());
        }
        let mut words = buffer(3 * (rows + runs.len()))?;
        let mut first = 0;
        let mut last_sequence = None;
        let mut max_pools = 0;
        let mut closes_pool = false;
        for run in runs {
            let sequence = self
                .sequences
                .get(run.sequence)
                .ok_or(Error::Shape("CUDA sparse sequence index"))?;
            if run.rows.start != first
                || run.rows.is_empty()
                || run.rows.end > rows
                || last_sequence.is_some_and(|last| last >= run.sequence)
                || run.rows.len() > sequence.capacity - sequence.visible
            {
                return Err(Error::Shape("CUDA sparse run").into());
            }
            let visible = sequence.visible + run.rows.len();
            max_pools = max_pools.max(visible / POOL_SIZE);
            closes_pool |= visible / POOL_SIZE != sequence.visible / POOL_SIZE;
            for visible in sequence.visible + 1..=visible {
                words.extend([sequence.kv_base, sequence.pool_base, visible as i32]);
            }
            first = run.rows.end;
            last_sequence = Some(run.sequence);
        }
        if first != rows {
            return Err(Error::Shape("CUDA sparse run coverage").into());
        }
        for run in runs {
            words.extend([
                run.sequence as i32,
                run.rows.start as i32,
                run.rows.end as i32,
            ]);
        }
        Ok(SparsePlan {
            words,
            rows,
            runs: runs.len(),
            max_pools,
            closes_pool,
        })
    }
}

pub(crate) struct SparsePlan {
    words: Vec<i32>,
    rows: usize,
    runs: usize,
    max_pools: usize,
    closes_pool: bool,
}

pub(crate) struct SparseInputs<'a> {
    pub(crate) query: &'a Rows,
    pub(crate) kv: &'a Rows,
    pub(crate) index_query: &'a Rows,
    pub(crate) index_key: &'a Rows,
    pub(crate) index_gate: &'a Rows,
    pub(crate) index_weights: &'a Rows,
}

impl Device {
    pub(crate) fn body_sparse<T>(
        &mut self,
        rows: usize,
        runs: &[Run],
        state: &mut SparseState,
        run: impl FnOnce(&mut Body<'_>, SparsePlan) -> Result<T>,
    ) -> Result<(T, Staging)> {
        self.transfers.ready()?;
        let plan = state.plan(runs, rows)?;
        if state.poisoned
            || state
                .storage
                .as_ref()
                .is_some_and(|cache| !Arc::ptr_eq(cache.kv.stream(), &self.stream))
        {
            return Err(Error::Projection(
                "CUDA sparse cache after failed slab or on another stream",
            )
            .into());
        }
        let storage = match state.storage.take() {
            Some(storage) => storage,
            None => Storage {
                kv: write_buffer(&self.stream, state.kv_cells)?,
                pooled: write_buffer(&self.stream, state.pool_cells)?,
                pending: write_buffer(&self.stream, state.pending_cells)?,
            },
        };
        state.poisoned = true;
        let (output, mut host) = self.body_with_staging(
            rows,
            Staging {
                sparse: Some(storage),
                ..Default::default()
            },
            |body| run(body, plan),
        )?;
        for run in runs {
            state.sequences[run.sequence].visible += run.rows.len();
        }
        state.storage = host.sparse.take();
        state.poisoned = false;
        Ok((output, host))
    }
}

pub(crate) struct DevicePlan {
    words: Buffer<i32>,
    rows: usize,
    runs: usize,
    max_pools: usize,
}

impl Body<'_> {
    pub(crate) fn sparse_attention(
        &mut self,
        plan: SparsePlan,
        shape: Dimensions,
        input: SparseInputs<'_>,
        ape: Vec<i32>,
    ) -> Result<(Rows, DevicePlan)> {
        let (output, _, _, table) = self.sparse_pipeline(plan, shape, input, ape, false)?;
        #[cfg(test)]
        if crate::ffi::causal_trace_active() && trace_enabled() {
            use super::tests::recurrence::TraceEntry;
            let mut words = buffer(table.words.len())?;
            words.resize(table.words.len(), i32::MIN);
            self.host
                .layer_trace
                .push(TraceEntry::Rows("sparse.plan", words));
            let Some(TraceEntry::Rows(_, words)) = self.host.layer_trace.last_mut() else {
                unreachable!()
            };
            self.stats
                .download(self.stream, "CUDA sparse plan audit", &*table.words, words)?;
            self.trace_rows("sparse.attended", &output)?;
        }
        Ok((output, table))
    }

    fn sparse_pipeline(
        &mut self,
        plan: SparsePlan,
        shape: Dimensions,
        input: SparseInputs<'_>,
        ape: Vec<i32>,
        capture_scores: bool,
    ) -> Result<(Rows, Option<Rows>, Option<Rows>, DevicePlan)> {
        for (source, width) in [
            (input.query, shape.q),
            (input.kv, shape.kv),
            (input.index_query, shape.index_query),
            (input.index_key, shape.index_width),
            (input.index_gate, shape.index_width),
            (input.index_weights, shape.index_heads),
        ] {
            self.check_rows(source, width)?;
        }
        if plan.rows != self.count_rows.len()
            || self.host.sparse.is_none()
            || ape.len() != POOL_SIZE * shape.index_width
        {
            return Err(Error::Shape("CUDA sparse input or cache").into());
        }
        let table = DevicePlan {
            words: self.upload(plan.words)?,
            rows: plan.rows,
            runs: plan.runs,
            max_pools: plan.max_pools,
        };
        let ape = if plan.closes_pool {
            Some(self.upload(ape)?)
        } else {
            None
        };
        let weights = self.sparse_append(&table, shape, &input)?;
        self.sparse_compress(&table, shape, &input, ape.as_ref())?;
        let scores =
            self.sparse_score(&table, shape, input.index_query, &weights, capture_scores)?;
        let selected = self.sparse_select(&table, scores.as_ref())?;
        let output = self.sparse_attend(&table, shape, input.query, selected.as_ref())?;
        Ok((output, scores, selected, table))
    }

    pub(crate) fn sparse_project_output(
        &mut self,
        table: &DevicePlan,
        heads: &Rows,
        output: Layer<'_>,
    ) -> Result<Rows> {
        let output = self.project_single(heads, output)?;
        let mut totals = self.scratch.counts.get(self.stream, table.runs)?;
        let width = output.rows.width as u64;
        let rows = table.rows as u32;
        let mut args = self.stream.launch_builder(&self.kernels.sparse.count_runs);
        args.arg(&table.words)
            .arg(&self.counters)
            .arg(&output.flags)
            .arg(&mut totals)
            .arg(&rows)
            .arg(&width);
        self.sparse_launches[5] += 1;
        *self.launches += 1;
        enqueue(
            args,
            grid(table.runs, BLOCK)?,
            self.stream,
            self.timing,
            BodyKernel::SparseCountRuns,
        )?;
        self.counters = totals;
        self.read_counts = table.runs;
        Ok(output.rows)
    }

    fn sparse_append(
        &mut self,
        table: &DevicePlan,
        shape: Dimensions,
        input: &SparseInputs<'_>,
    ) -> Result<Rows> {
        let mut weights = self.output(table.rows, shape.index_heads)?;
        let cache = self.host.sparse.as_mut().unwrap();
        let kv = shape.kv as u32;
        let heads = shape.index_heads as u32;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut args = self.stream.launch_builder(&self.kernels.sparse.append);
        args.arg(&table.words)
            .arg(&input.kv.values)
            .arg(&input.index_weights.values)
            .arg(&mut cache.kv)
            .arg(&mut weights.values)
            .arg(&mut counters)
            .arg(&kv)
            .arg(&heads)
            .arg(&shape.weight_inverse);
        self.sparse_launches[0] += 1;
        *self.launches += 1;
        enqueue(
            args,
            row_grid(table.rows, shape.kv.max(shape.index_heads))?,
            self.stream,
            self.timing,
            BodyKernel::SparseAppend,
        )?;
        Ok(weights)
    }

    fn sparse_compress(
        &mut self,
        table: &DevicePlan,
        shape: Dimensions,
        input: &SparseInputs<'_>,
        ape: Option<&Buffer<i32>>,
    ) -> Result<()> {
        let cache = self.host.sparse.as_mut().unwrap();
        let width = shape.index_width as u32;
        let rows = table.rows as u32;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut args = self.stream.launch_builder(&self.kernels.sparse.compress);
        // When the slab closes no pools the kernel only saves the pending tail.
        args.arg(&table.words)
            .arg(&input.index_key.values)
            .arg(&input.index_gate.values)
            .arg(ape.unwrap_or(&input.index_key.values))
            .arg(self.table)
            .arg(&mut cache.pending)
            .arg(&mut cache.pooled)
            .arg(&mut counters)
            .arg(&width)
            .arg(&rows);
        self.sparse_launches[1] += 1;
        *self.launches += 1;
        enqueue(
            args,
            row_grid(table.runs, shape.index_width)?,
            self.stream,
            self.timing,
            BodyKernel::SparseCompress,
        )
    }

    fn sparse_score(
        &mut self,
        table: &DevicePlan,
        shape: Dimensions,
        query: &Rows,
        weights: &Rows,
        capture_scores: bool,
    ) -> Result<Option<Rows>> {
        if table.max_pools == 0 {
            return Ok(None);
        }
        let mut scores = if capture_scores || table.max_pools > SELECTED_POOLS {
            Some(self.output(table.rows, table.max_pools)?)
        } else {
            None
        };
        let store_scores = u8::from(scores.is_some());
        let width = shape.index_width as u32;
        let heads = shape.index_heads as u32;
        let stride = table.max_pools as u32;
        let cache = self.host.sparse.as_ref().unwrap();
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut args = self.stream.launch_builder(&self.kernels.sparse.score);
        args.arg(&table.words)
            .arg(&query.values)
            .arg(&weights.values)
            .arg(&cache.pooled);
        if let Some(scores) = &mut scores {
            args.arg(&mut scores.values);
        } else {
            // Every pool is selected. Calculate the score's saturation
            // count and leave the score table unmaterialized.
            args.arg(&table.words);
        }
        args.arg(&mut counters)
            .arg(&width)
            .arg(&heads)
            .arg(&stride)
            .arg(&shape.index_inverse)
            .arg(&store_scores);
        self.sparse_launches[2] += 1;
        *self.launches += 1;
        enqueue(
            args,
            row_grid(table.rows, table.max_pools * 32)?,
            self.stream,
            self.timing,
            BodyKernel::SparseScore,
        )?;
        Ok(scores)
    }

    fn sparse_select(&mut self, table: &DevicePlan, scores: Option<&Rows>) -> Result<Option<Rows>> {
        if table.max_pools <= SELECTED_POOLS {
            return Ok(None);
        }
        let mut selected = self.output(table.rows, SELECTED_POOLS)?;
        let stride = table.max_pools as u32;
        let mut args = self.stream.launch_builder(&self.kernels.sparse.select);
        args.arg(&table.words)
            .arg(&scores.unwrap().values)
            .arg(&mut selected.values)
            .arg(&stride);
        self.sparse_launches[3] += 1;
        self.launch(args, grid(table.rows, BLOCK)?, BodyKernel::SparseSelect)?;
        Ok(Some(selected))
    }

    fn sparse_attend(
        &mut self,
        table: &DevicePlan,
        shape: Dimensions,
        query: &Rows,
        selected: Option<&Rows>,
    ) -> Result<Rows> {
        let mut output = self.output(table.rows, shape.heads_out)?;
        let cache = self.host.sparse.as_ref().unwrap();
        let width = shape.key_width as u32;
        let values = shape.value_width as u32;
        let heads = shape.heads as u32;
        let mut counters = self.counters.slice_mut(self.count_rows.clone());
        let mut args = self.stream.launch_builder(&self.kernels.sparse.attend);
        args.arg(&table.words)
            .arg(&query.values)
            .arg(&cache.kv)
            .arg(selected.map_or(&table.words, |rows| &rows.values))
            .arg(self.table)
            .arg(&mut output.values)
            .arg(&mut counters)
            .arg(&width)
            .arg(&values)
            .arg(&heads)
            .arg(&shape.key_inverse);
        self.sparse_launches[4] += 1;
        *self.launches += 1;
        enqueue(
            args,
            grid(extent(table.rows, shape.heads)?, BLOCK)?,
            self.stream,
            self.timing,
            BodyKernel::SparseAttend,
        )?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests;
