//! Archive promotion and point-in-time claims about locally retained replay inputs.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use nacre_codec::Hash;
use nacre_order::{
    Rejection,
    node::{At, Select},
};
use nacre_text::Tokenizer;

use crate::failure::Failure;

use super::{
    branch::{at, at_value, read_code},
    codec::Value,
    daemon::{Node, object, startup_failure},
    manifest::schema::Code,
    private,
    registry::Start,
    serve, snapshots,
};

pub(super) const CHECK: &str = "archive/check";

pub(super) struct Archive {
    path: PathBuf,
    splits: Vec<Rejection>,
    tokenizer: Arc<Tokenizer>,
}

impl Archive {
    pub(super) fn promote(
        path: &Path,
        splits: Vec<Rejection>,
        tokenizer: Arc<Tokenizer>,
        replayed: At,
        expected: At,
    ) -> Result<Self, Failure> {
        if replayed != expected {
            return Err(Code::Unverified.into());
        }
        Ok(Self {
            path: path.into(),
            splits,
            tokenizer,
        })
    }

    fn split_at(&self, height: u64) -> Option<Hash> {
        self.splits
            .iter()
            .rfind(|split| split.activation <= height)
            .map(|split| split.digest)
    }
}

/// Reclaim obsolete local snapshot copies. The coordinator still needs the
/// original replay inputs, including the lookback and liability evidence,
/// from the genesis journal. That history is outside this cache.
pub(super) fn prune(node: &Node) -> Result<(), Failure> {
    if node.5.has_pending() || node.0.conflict().is_some() {
        return Ok(());
    }
    let cutoff = node.0.checkpoint().0;
    if cutoff == 0 {
        return Ok(());
    }
    let dir = match node.2.open_dir(snapshots::DIRECTORY) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result.map_err(retention_io)?,
    };
    private::check_private_dir(&dir).map_err(retention_io)?;
    let mut obsolete = Vec::new();
    dir.visit_regular_files(usize::MAX, |name| {
        let height = name
            .split_once('-')
            .and_then(|(prefix, _)| prefix.parse::<u64>().ok());
        if let Some(height) = height.filter(|&height| height < cutoff)
            && let Ok(pin) = node.0.read(Select::Height(height))
            && name == snapshots::snapshot_name(pin.at())
        {
            obsolete.push(name.to_owned());
        }
        Ok(())
    })
    .map_err(retention_io)?;
    for name in obsolete {
        snapshots::remove_unpinned(&dir, &name).map_err(retention_io)?;
    }
    Ok(())
}

pub(super) fn publish_snapshot(node: &Node) -> Result<(), Failure> {
    let at = node.0.read(Select::Head).and_then(|head| head.finalized());
    let pin = node.0.read(Select::At(at.map_err(startup_failure)?));
    snapshots::publish(&node.2, &pin.map_err(startup_failure)?)
}

fn retention_io(error: io::Error) -> Failure {
    Failure::startup_io(error, Code::Unavailable.into())
}

pub(in crate::local) fn check(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let archive = node.12.as_ref().ok_or(Code::Unverified)?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| read_code(&error))?;
    let genesis = field(&input, "genesis")?;
    let split = field(&input, "split")?;
    let split_digest = archive.split_at(intent.at.height);
    if hash(genesis)? != pin.genesis().hash()
        || (split != &Value::Null).then(|| hash(split)).transpose()? != split_digest
    {
        return Err(Code::WrongBranch);
    }

    let custody = snapshots::replay(
        &node.2,
        &archive.path,
        Select::At(intent.at),
        &archive.tokenizer,
    )
    .is_ok_and(|replayed| replayed == intent.at);
    let available = custody && serve::available(node, &pin, split_digest);
    Ok(object([
        ("challenge", field(&input, "challenge")?.clone()),
        ("genesis", genesis.clone()),
        ("split", split.clone()),
        ("at", at_value(intent.at)),
        (
            "boundary",
            at_value(pin.ancestor(0).map_err(|error| read_code(&error))?),
        ),
        ("mode", Value::String(node.3.check_label().into())),
        ("checked", Value::Bool(true)),
        ("custody", Value::Bool(custody)),
        ("available", Value::Bool(available)),
    ]))
}

pub(super) fn select(node: &Node, input: &Value) -> Result<Select, Code> {
    if node.12.is_none() {
        return Err(Code::Unverified);
    }
    Ok(Select::At(at(field(input, "at")?)?))
}

fn field<'a>(input: &'a Value, name: &str) -> Result<&'a Value, Code> {
    input.get(name).ok_or(Code::InvalidArgument)
}

fn hash(value: &Value) -> Result<Hash, Code> {
    blake3::Hash::from_hex(value.as_str().ok_or(Code::InvalidArgument)?)
        .map(|digest| *digest.as_bytes())
        .map_err(|_| Code::InvalidArgument)
}
