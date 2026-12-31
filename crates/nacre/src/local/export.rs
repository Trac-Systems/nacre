//! Foreground model derivative operations on checked Releases.

use crate::{failure::input_io_code, status::Objects};
use nacre_exam::Public;
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{BufReader, ErrorKind, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Hash};
use nacre_crypto::Net;
use nacre_export::{ExportIndex, ExportStage, ObjectLimit, RoutingCounts, Slice};
use nacre_order::node::{At, BranchSnapshot, Coordinator, ReadPin, Select};
use nacre_store::{Manifest, Release};
use serde::Deserialize;

use super::{
    admit::{Admission, Authorized, Check, Hosting, Identity, JobBinding, LocalJobPermit},
    auth::{Client, GrantId, Invoker},
    branch,
    capacity::Metrics,
    codec::{OperationCodec, Value},
    daemon::Node,
    geometry,
    head::Intent,
    jobs::{Caps, Collection, operations::local_limits},
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
    roots::Root,
};

pub(super) const PREVIEW: &str = "model/slices-preview";
pub(super) const EXPORT: &str = "model/export";
pub(super) const VERIFY: &str = "verify/export-file";
const MAX_ROUTING_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Exports {
    import: Option<Root>,
    output: Option<(Root, PathBuf)>,
    storage: PathBuf,
    tokenizer: PathBuf,
    pending: VecDeque<Work>,
    ready: Arc<tokio::sync::Notify>,
}

impl Exports {
    pub(super) fn output_root(&self) -> Result<&Root, Code> {
        self.check_output_root()?;
        self.output
            .as_ref()
            .map(|(root, _)| root)
            .ok_or(Code::PermissionDenied)
    }

    pub(super) fn check_output_root(&self) -> Result<(), Code> {
        let (root, path) = self.output.as_ref().ok_or(Code::PermissionDenied)?;
        root.check_export_parent(path).map_err(path_error)
    }

    pub(super) fn new(
        storage: &Path,
        tokenizer: PathBuf,
        import: Option<Root>,
        output: Option<(&Root, &Path)>,
    ) -> Self {
        Self {
            import,
            output: output.map(|(root, path)| (root.clone(), path.to_owned())),
            storage: storage.to_owned(),
            tokenizer,
            ..Self::default()
        }
    }

    fn destination(&self, relative: &str) -> Result<PathBuf, Code> {
        let (root, path) = self.output.as_ref().ok_or(Code::PermissionDenied)?;
        if relative
            .split('/')
            .any(|name| name.eq_ignore_ascii_case(".nacre-export-staging"))
        {
            return Err(Code::InvalidArgument);
        }
        let (parent, _) = root.file_target(relative).map_err(path_error)?;
        let target = path.join(relative);
        parent
            .check_export_parent(target.parent().ok_or(Code::InvalidArgument)?)
            .map_err(path_error)?;
        match target.symlink_metadata() {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(target),
            Err(error) => Err(path_error(error)),
            Ok(_) => Err(Code::Busy),
        }
    }

    fn index(&self, path: &str) -> Result<(Root, String, File, bool), Code> {
        let (root, _) = self.output.as_ref().ok_or(Code::PermissionDenied)?;
        // Validate every component before looking for a containing export.
        root.file_target(path).map_err(path_error)?;
        let mut folder = root.clone();
        let mut rest = path;
        loop {
            let open = |name| match folder.open_read(name) {
                Ok(file) => Ok(Some(file)),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
                Err(error) => Err(path_error(error)),
            };
            let published = open(nacre_export::INDEX_FILE)?;
            let local = open(nacre_export::LOCAL_INDEX_FILE)?;
            match (published, local) {
                (Some(_), Some(_)) => return Err(Code::Unverified),
                (Some(file), None) => return Ok((folder, rest.to_owned(), file, true)),
                (None, Some(file)) => return Ok((folder, rest.to_owned(), file, false)),
                (None, None) => {}
            }
            let (name, tail) = rest.split_once('/').ok_or(Code::MissingData)?;
            folder = folder.open_dir(name).map_err(path_error)?;
            rest = tail;
        }
    }

    pub(super) fn start_worker(
        admission: &Arc<Admission<Node>>,
    ) -> Result<tokio::task::JoinHandle<()>, Code> {
        let (ready, mut stop) =
            admission.update(|_, node| (node.14.ready.clone(), node.6.subscribe()))?;
        let admission = admission.clone();
        Ok(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    () = ready.notified() => {}
                }
                let admission = admission.clone();
                if tokio::task::spawn_blocking(move || Self::run_next(&admission))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }))
    }

    pub(super) fn run_next(admission: &Admission<Node>) -> Option<Result<(), Code>> {
        let work = admission
            .update(|_, node| {
                let work = node.14.pending.pop_front();
                if !node.14.pending.is_empty() {
                    node.14.ready.notify_one();
                }
                work
            })
            .ok()??;
        let result = work.run(admission);
        if let Err(code) = result {
            let _ = admission.update(|_, node| node.7.fail(&work.plan.principal, work.id, code));
        }
        Some(result)
    }

    fn routes(
        &self,
        slice: &Slice,
        release: Release,
        manifest: &Manifest,
    ) -> Result<RoutingCounts, Code> {
        let (name, required) = match slice {
            Slice::Full => return Ok(RoutingCounts::new()),
            Slice::Domain { name } => (name.as_str(), true),
            _ => ("default", false),
        };
        if !valid_sample_name(name) {
            return Err(Code::InvalidArgument);
        }
        let Some(root) = &self.import else {
            return if required {
                Err(Code::MissingData)
            } else {
                Ok(RoutingCounts::new())
            };
        };
        let file = match root.open_read(&format!("routing/{name}.json")) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
                return Ok(RoutingCounts::new());
            }
            Err(error) => return Err(crate::failure::input_io_code(&error)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_ROUTING_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| crate::failure::input_io_code(&error))?;
        if bytes.len() as u64 > MAX_ROUTING_BYTES {
            return Err(Code::TooLarge);
        }
        let sample: Sample = serde_json::from_slice(&bytes).map_err(|_| Code::InvalidArgument)?;
        if sample.release != hex(release.id()) {
            return if required {
                Err(Code::StaleReference)
            } else {
                Ok(RoutingCounts::new())
            };
        }
        let config = manifest.config();
        let mut counts = RoutingCounts::new();
        for [layer, slot, count] in sample.counts {
            let layer = u32::try_from(layer).map_err(|_| Code::InvalidArgument)?;
            let slot = u32::try_from(slot).map_err(|_| Code::InvalidArgument)?;
            let cfg = if layer as usize == config.layers.len() {
                &config.mtp
            } else {
                config
                    .layers
                    .get(layer as usize)
                    .ok_or(Code::InvalidArgument)?
            };
            let nacre_model::FeedForward::Moe { slots, .. } = &cfg.feed_forward else {
                return Err(Code::InvalidArgument);
            };
            if !slots
                .binary_search_by_key(&slot, |slot| slot.id)
                .is_ok_and(|i| slots[i].enabled)
                || counts.insert((layer, slot), count).is_some()
            {
                return Err(Code::InvalidArgument);
            }
        }
        Ok(counts)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    release: String,
    counts: Vec<[u64; 3]>,
}

fn valid_sample_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

#[derive(Clone, PartialEq, Eq)]
enum Operation {
    Preview,
    Export(String),
    Verify { path: String, reference: Reference },
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Plan {
    branch: BranchSnapshot,
    at: At,
    release: Release,
    operation: Operation,
    client: Client,
    handle: GrantId,
    principal: String,
    net: Net,
    slice: Slice,
    score: bool,
}

impl Plan {
    pub(super) fn admit(node: &Node, check: &Check<'_, (), Intent>) -> Result<Self, Code> {
        let Identity::Scoped { invoking, handle } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        let bad = Code::InvalidArgument;
        let text = |value: &Value, field| {
            value
                .get(field)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(bad)
        };
        let (source, operation, slice, score) = if check.operation == VERIFY {
            let path = text(check.input, "path")?;
            let reference =
                Reference::from_value(check.input.get("index").ok_or(bad)?, "ExportIndex")?;
            let (_, _, file, _) = node.14.index(&path)?;
            let release = index_release(&file, reference)?;
            (
                Select::At(release.into()),
                Operation::Verify { path, reference },
                Slice::Full,
                false,
            )
        } else {
            let export = check.input.get("export").ok_or(bad)?;
            if export.get("codec").and_then(Value::as_str) != Some("safetensors") {
                return Err(Code::Unsupported);
            }
            let settings = Reference::from_value(export.get("settings").ok_or(bad)?, "Settings")?;
            if settings.bytes() != 0
                || settings.id() != super::owners::api_hasher("Settings").finalize()
            {
                return Err(Code::Unverified);
            }
            let raw = URL_SAFE_NO_PAD
                .decode(export.get("slice").and_then(Value::as_str).ok_or(bad)?)
                .map_err(|_| bad)?;
            let slice = Slice::decode_exact(&raw).map_err(|_| bad)?;
            match &slice {
                Slice::Fit { bytes: 0 } | Slice::Experts { count: 0..=7 } => return Err(bad),
                Slice::Domain { name } if !valid_sample_name(name.as_str()) => return Err(bad),
                _ => {}
            }
            let score = export.get("score").and_then(Value::as_bool).ok_or(bad)?;
            let operation = if check.operation == EXPORT {
                let path = text(export, "path")?;
                node.14.destination(&path)?;
                if score {
                    return Err(Code::Unsupported);
                }
                Operation::Export(path)
            } else {
                Operation::Preview
            };
            let source = branch::select(export.get("source").ok_or(bad)?)?;
            (source, operation, slice, score)
        };
        let pin = match check.pinned {
            Some(Intent::Export(plan)) => plan.reopen(&node.0)?,
            _ => node
                .0
                .read(source)
                .map_err(|error| branch::read_code(&error))?,
        };
        let at = pin.at();
        if (at.network, at.fork) != (check.net.network_id(), check.net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        Ok(Self {
            branch: pin.snapshot(),
            at,
            release: pin.release(),
            operation,
            client: invoking.client,
            handle: handle.clone(),
            principal: invoking.principal.to_owned(),
            net: check.net,
            slice,
            score,
        })
    }

    pub(super) fn authorize(
        node: &Node,
        check: &Check<'_, (), Intent>,
    ) -> Result<Authorized<Intent, ()>, Code> {
        Ok(Authorized {
            limits: local_limits(check)?,
            intent: Intent::Export(Self::admit(node, check)?),
            authority: (),
            debit: Default::default(),
        })
    }

    pub(super) fn read_live(&self, node: &Node) -> Result<(), Code> {
        self.reopen(&node.0).map(|_| ())
    }

    fn reopen<'a>(&self, chain: &'a Coordinator<Objects>) -> Result<ReadPin<'a, Public>, Code> {
        let pin = chain
            .read_on(self.branch, Select::At(self.at))
            .map_err(|error| branch::read_code(&error))?;
        if pin.release() != self.release {
            return Err(Code::StaleReference);
        }
        Ok(pin)
    }
}

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

fn job_value(id: Hash) -> Value {
    Value::Object(BTreeMap::from([("job_id".into(), Value::String(hex(id)))]))
}

pub(super) fn preview(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let Intent::Export(plan) = intent else {
        return Err(Code::Internal);
    };
    let pin = plan.reopen(&node.0)?;
    let manifest = pin.manifest().map_err(|error| branch::read_code(&error))?;
    let routes = node.14.routes(&plan.slice, pin.release(), &manifest)?;
    let preview =
        nacre_export::preview(&manifest, &plan.slice, &routes).map_err(|error| match error {
            nacre_export::Error::Invalid("domain requires routing measurements") => {
                Code::MissingData
            }
            nacre_export::Error::Invalid(_) => Code::InvalidArgument,
            _ => Code::Unverified,
        })?;
    let mut metrics = Metrics::new(plan.at, 0, usize::MAX);
    metrics.flag("export.local-derivative", plan.slice != Slice::Full);
    metrics.push("export.files", preview.files as u128, "files");
    metrics.push("export.file-bytes", preview.file_bytes, "bytes");
    metrics.push("export.weight-memory", preview.weight_bytes, "bytes");
    if let Slice::Fit { bytes } = plan.slice {
        metrics.push("export.fit-bytes", bytes.into(), "bytes");
    }
    if plan.score {
        metrics.measured("export.score", None, "score");
    }
    if plan.slice != Slice::Full {
        metrics.flag("export.routing-measured", !routes.is_empty());
    }
    geometry::config_metrics(&preview.config, manifest.adapter_version(), &mut metrics);
    for layer in preview.mapping {
        for (row, slot) in layer.rows.as_slice().iter().enumerate() {
            metrics.push(
                format_args!("export.layer.{}.row.{row}.slot", layer.layer),
                slot.slot.into(),
                "slot",
            );
            metrics.flag(
                format_args!("export.layer.{}.row.{row}.enabled", layer.layer),
                slot.enabled,
            );
        }
    }
    let collection = Collection::new(&OperationCodec::new(PREVIEW)?, &input)?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
    let binding = JobBinding {
        id,
        net: plan.net,
        grant: None,
        hosting: Hosting::Standalone,
    };
    let caps = Caps {
        requests: 0,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.7.start_collection(
        (binding, PREVIEW),
        &plan.principal,
        &pin,
        caps,
        1,
        collection,
    )?;
    if let Err(code) = node
        .7
        .finish_collection(&plan.principal, id, &node.0, &metrics.items)
    {
        let _ = node.7.fail(&plan.principal, id, code);
        return Err(code);
    }
    Ok(job_value(id))
}

fn path_error(error: std::io::Error) -> Code {
    // A symlink or junction component is refused like Unix ELOOP below.
    #[cfg(windows)]
    if nacre_host::windows::files::is_reparse_refusal(&error) {
        return Code::InvalidArgument;
    }
    match error.kind() {
        ErrorKind::InvalidInput | ErrorKind::NotADirectory => Code::InvalidArgument,
        ErrorKind::PermissionDenied => Code::PermissionDenied,
        #[cfg(unix)]
        _ if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            Code::InvalidArgument
        }
        _ => input_io_code(&error),
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

/// Positioned reads on Windows move the file cursor. The verify job reads
/// the index sequentially after its prefix, so the cursor is put back, as a
/// Unix positioned read never moves it.
#[cfg(windows)]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};

    let mut cursor = file;
    let position = cursor.stream_position()?;
    let read = seek_read_exact(file, buffer, offset);
    cursor.seek(SeekFrom::Start(position))?;
    read
}

#[cfg(windows)]
fn seek_read_exact(file: &File, mut buffer: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;

    while !buffer.is_empty() {
        match file.seek_read(buffer, offset) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(read) => {
                buffer = &mut buffer[read..];
                offset += read as u64;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn index_release(file: &File, reference: Reference) -> Result<Release, Code> {
    let len = file.metadata().map_err(path_error)?.len();
    if len != reference.bytes() {
        return Err(Code::Unverified);
    }
    let mut prefix = [0; 2 + nacre_store::RELEASE_BYTES];
    read_exact_at(file, &mut prefix, 0).map_err(path_error)?;
    if prefix[..2] != 1u16.to_le_bytes() {
        return Err(Code::Unverified);
    }
    Release::decode(&prefix[2..]).map_err(|_| Code::Unverified)
}

fn export_error(error: nacre_export::Error) -> Code {
    match error {
        nacre_export::Error::Io(error) => path_error(error),
        nacre_export::Error::Store(error) => super::source::store_code(error),
        nacre_export::Error::Node(error) => branch::read_code(&error),
        nacre_export::Error::Invalid("domain requires routing measurements") => Code::MissingData,
        nacre_export::Error::Invalid(_) => Code::InvalidArgument,
        _ => Code::Unverified,
    }
}

struct Work {
    id: Hash,
    plan: Plan,
    permit: Option<LocalJobPermit>,
}

impl Work {
    fn check<T>(
        &self,
        admission: &Admission<Node>,
        action: impl FnOnce(&mut Node) -> Result<T, Code>,
    ) -> Result<T, Code> {
        if let Some(permit) = &self.permit {
            return admission.execute_local_job(permit, action);
        }
        admission.update(|auth, node| {
            node.6.check_open()?;
            if auth.active_net() != self.plan.net {
                return Err(Code::WrongBranch);
            }
            let invoking = Invoker {
                principal: &self.plan.principal,
                client: self.plan.client,
            };
            let deadline = auth.authorize_job(&self.plan.handle, invoking, VERIFY)?;
            auth.check_deadline(Some(deadline))?;
            action(node)
        })?
    }

    fn run(&self, admission: &Admission<Node>) -> Result<(), Code> {
        let (manifest, limit) = self.check(admission, |node| {
            let pin = self.plan.reopen(&node.0)?;
            let manifest = pin.manifest().map_err(|error| branch::read_code(&error))?;
            let limit = crate::local::owners::Context::from_pin(&pin, None).object_limit();
            let limit = ObjectLimit::new(limit).map_err(|_| Code::Unverified)?;
            node.7.begin(&self.plan.principal, self.id)?;
            Ok((manifest, limit))
        })?;
        match &self.plan.operation {
            Operation::Preview => Err(Code::Internal),
            Operation::Verify { path, reference } => {
                let (folder, relative, file, published) =
                    self.check(admission, |node| node.14.index(path))?;
                if index_release(&file, *reference)? != self.plan.release {
                    return Err(Code::Unverified);
                }
                let index = ExportIndex::read_f32(
                    BufReader::new(file),
                    reference.bytes(),
                    limit,
                    &self.plan.release,
                    &manifest,
                )
                .map_err(|_| Code::Unverified)?;
                if index.id() != reference.id() || index.is_published() != published {
                    return Err(Code::Unverified);
                }
                let record = index
                    .files
                    .as_slice()
                    .binary_search_by(|record| record.path.as_str().cmp(&relative))
                    .map(|number| &index.files.as_slice()[number])
                    .map_err(|_| Code::NotFound)?;
                let input = folder.open_read(&relative).map_err(path_error)?;
                let valid = match nacre_export::verify_file(&input, record) {
                    Ok(()) => true,
                    Err(nacre_export::Error::Invalid(_)) => false,
                    Err(error) => return Err(export_error(error)),
                };
                let detail = if valid {
                    "Export file matches its F32 index."
                } else {
                    "Export file length or digest differs from its F32 index."
                };
                let raw =
                    super::source::install::verdict_document(self.plan.release, valid, detail)?;
                self.check(admission, |node| {
                    self.plan.reopen(&node.0)?;
                    node.7
                        .finish_verdict(&self.plan.principal, self.id, &node.0, &raw)?;
                    Ok(())
                })
            }
            Operation::Export(relative) => {
                let (destination, storage, tokenizer, routes) = self.check(admission, |node| {
                    let owner = &node.14;
                    Ok((
                        owner.destination(relative)?,
                        owner.storage.clone(),
                        owner.tokenizer.clone(),
                        owner.routes(&self.plan.slice, self.plan.release, &manifest)?,
                    ))
                })?;
                let store = nacre_store::Store::open(storage.join("model"))
                    .map_err(super::source::store_code)?;
                let live = || {
                    self.check(admission, |node| {
                        self.plan.reopen(&node.0)?;
                        node.7.check_running(&self.plan.principal, self.id)
                    })
                };
                let mut stopped = None;
                let mut checkpoint = || {
                    live().map_err(|code| {
                        stopped = Some(code);
                        std::io::Error::from(ErrorKind::Interrupted)
                    })
                };
                let version = store
                    .pin(&self.plan.release, |_| Ok(()))
                    .map_err(super::source::store_code)?;
                let index = nacre_export::export_slice_with(
                    destination,
                    &version,
                    tokenizer,
                    self.plan.slice.clone(),
                    &routes,
                    limit,
                    |stage| {
                        if !matches!(stage, ExportStage::Renamed | ExportStage::Durable) {
                            checkpoint()?;
                        }
                        Ok(())
                    },
                )
                .map_err(|error| stopped.unwrap_or_else(|| export_error(error)))?;
                self.check(admission, |node| {
                    self.plan.reopen(&node.0)?;
                    node.7.finish_export_index(
                        &self.plan.principal,
                        self.id,
                        &node.0,
                        &index,
                        &manifest,
                    )?;
                    Ok(())
                })
            }
        }
    }
}

pub(super) fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, control) = call.into_control::<Node>()?;
    let Intent::Export(plan) = intent else {
        return Err(Code::Internal);
    };
    let (binding, requests) = if let Some(permit) = &control.local_job {
        (permit.binding(), permit.requests())
    } else {
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
        (
            JobBinding {
                id,
                net: plan.net,
                grant: None,
                hosting: Hosting::Standalone,
            },
            0,
        )
    };
    let pin = plan.reopen(&node.0)?;
    let caps = Caps {
        requests,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.14
        .pending
        .try_reserve(1)
        .map_err(|_| Code::LimitExceeded)?;
    let operation = match plan.operation {
        Operation::Export(_) => EXPORT,
        Operation::Verify { .. } => VERIFY,
        Operation::Preview => return Err(Code::Internal),
    };
    node.7
        .queue((binding, operation), &plan.principal, &pin, caps, 0, None)?;
    node.14.pending.push_back(Work {
        id: binding.id,
        plan: plan.clone(),
        permit: control.local_job,
    });
    node.14.ready.notify_one();
    Ok(job_value(binding.id))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    /// The verify job reads the index prefix at offset 0 and then the
    /// whole index sequentially from the same handle.
    #[test]
    fn positioned_prefix_read_leaves_the_cursor() {
        let path = std::env::temp_dir().join(format!(
            "nacre-export-prefix-{:016x}",
            getrandom::u64().unwrap()
        ));
        let mut file = std::fs::File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(b"0123456789").unwrap();
        drop(file);
        let file = std::fs::File::open(&path).unwrap();
        let mut prefix = [0; 4];
        super::read_exact_at(&file, &mut prefix, 3).unwrap();
        assert_eq!(&prefix, b"3456");
        let mut whole = Vec::new();
        std::io::BufReader::new(&file)
            .read_to_end(&mut whole)
            .unwrap();
        assert_eq!(whole, b"0123456789");
        let mut tail = [0; 8];
        assert!(super::read_exact_at(&file, &mut tail, 4).is_err());
        drop(file);
        std::fs::remove_file(&path).unwrap();
    }
}
