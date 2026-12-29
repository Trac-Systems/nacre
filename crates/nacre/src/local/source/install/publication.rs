//! Build canonical release and patch job artifacts and publish them locally
//! (spec 02 Local publication).

use super::{branch, store_failure};
use nacre_crypto::Net;
use nacre_order::node::{BranchSnapshot, Coordinator, Failure, ReadPin, Select};
use nacre_store::{Patch, Release};

use crate::{
    local::{
        admit::Check,
        auth::Invoker,
        codec::{Value, decode_document},
        daemon::Node,
        head::Intent,
        manifest::schema::Code,
        private,
        roots::{MODEL_PUBLISHERS_FILE, Root},
    },
    status::Objects,
};

pub(in crate::local) const RELEASE: &str = "model/release";
pub(in crate::local) const PATCH: &str = "model/patch";

type Result<T> = std::result::Result<T, Code>;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Plan {
    publish: bool,
    other: Option<Release>,
    /// True for a patch from the job's higher endpoint back to the other.
    reverse: bool,
}

impl Plan {
    pub(super) fn admit<'a>(
        node: &'a Node,
        check: &Check<'_, (), Intent>,
        invoking: Invoker<'_>,
    ) -> Result<(ReadPin<'a>, Self)> {
        let patch = check.operation == PATCH;
        let mut plan = Self {
            publish: check
                .input
                .get("publish")
                .and_then(Value::as_bool)
                .ok_or(Code::InvalidArgument)?,
            other: None,
            reverse: false,
        };
        plan.check_publisher(&node.2, invoking, check.net)?;
        let (target, other) = if patch {
            ("to", "from")
        } else {
            ("source", "previous")
        };
        let target = node
            .0
            .read(branch::select(
                check.input.get(target).ok_or(Code::InvalidArgument)?,
            )?)
            .map_err(|error| branch::read_code(&error))?;
        let Some(select) = check.input.get(other) else {
            return Ok((target, plan));
        };
        let other = node
            .0
            .read_on(target.snapshot(), branch::select(select)?)
            .map_err(|error| branch::read_code(&error))?;
        let (anchor, other) = if other.at().height > target.at().height {
            if !patch {
                return Err(Code::InvalidArgument);
            }
            plan.reverse = true;
            (other, target)
        } else {
            (target, other)
        };
        other
            .manifest_bytes()
            .map_err(|error| branch::read_code(&error))?;
        plan.other = Some(other.release());
        Ok((anchor, plan))
    }

    pub(super) fn check_publisher(
        &self,
        root: &Root,
        invoking: Invoker<'_>,
        net: Net,
    ) -> Result<()> {
        if !self.publish {
            return Ok(());
        }
        let raw = private::read(root, MODEL_PUBLISHERS_FILE, 16_384)
            .map_err(|_| Code::PermissionDenied)?;
        let policy = decode_document(
            &raw,
            "{version:U,publishers:[{principal:Label,client:Label,network:U,fork:U},64]}",
        )
        .map_err(|_| Code::PermissionDenied)?;
        if policy.get("version").and_then(Value::as_u32) == Some(1)
            && policy
                .get("publishers")
                .and_then(Value::as_array)
                .is_some_and(|publishers| {
                    publishers.iter().any(|entry| {
                        entry.get("principal").and_then(Value::as_str) == Some(invoking.principal)
                            && entry.get("client").and_then(Value::as_str)
                                == Some(invoking.client.as_str())
                            && entry.get("network").and_then(Value::as_u32)
                                == Some(net.network_id())
                            && entry.get("fork").and_then(Value::as_u32) == Some(net.fork_id())
                    })
                })
        {
            Ok(())
        } else {
            Err(Code::PermissionDenied)
        }
    }

    pub(super) fn reopen<'a>(
        &self,
        chain: &'a Coordinator<Objects>,
        snapshot: BranchSnapshot,
    ) -> Result<Option<ReadPin<'a>>> {
        self.other
            .map(|other| reopen(chain, snapshot, other))
            .transpose()
    }

    pub(super) fn build(
        &self,
        chain: &Coordinator<Objects>,
        snapshot: BranchSnapshot,
        release: Release,
        operation: &str,
    ) -> Result<(&'static str, Vec<u8>)> {
        let other = self.reopen(chain, snapshot)?;
        let anchor = reopen(chain, snapshot, release)?;
        if operation == RELEASE {
            anchor
                .manifest()
                .map_err(|error| branch::read_code(&error))?;
            return Ok(("Release", release.encode().to_vec()));
        }
        let other = other.ok_or(Code::Internal)?;
        let (from, to) = if self.reverse {
            (anchor, other)
        } else {
            (other, anchor)
        };
        let source = from.manifest().map_err(|error| branch::read_code(&error))?;
        let target = to.manifest().map_err(|error| branch::read_code(&error))?;
        let patch =
            Patch::build(from.release(), to.release(), &source, target).map_err(store_failure)?;
        Ok(("Patch", patch.encode().map_err(store_failure)?))
    }

    pub(super) fn output_root(&self, data: &Root) -> Result<Option<Root>> {
        self.publish
            .then(|| data.model_publications().map_err(io_code))
            .transpose()
    }
}

fn reopen(
    chain: &Coordinator<Objects>,
    snapshot: BranchSnapshot,
    release: Release,
) -> Result<ReadPin<'_>> {
    let pin = chain
        .read_on(snapshot, Select::At(release.into()))
        .map_err(|error| match error {
            Failure::WrongBranch => Code::StaleReference,
            error => branch::read_code(&error),
        })?;
    if pin.release() != release {
        return Err(Code::Unverified);
    }
    Ok(pin)
}

pub(in crate::local) fn io_code(error: std::io::Error) -> Code {
    store_failure(nacre_store::Error::Io(error))
}
