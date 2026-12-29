//! Follow the selected branch with one publication policy per installation.

use std::num::NonZeroU64;

use super::*;

pub(in crate::local) const OPERATION: &str = "model/follow";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Head,
    Every(NonZeroU64),
    Gain(NonZeroU64),
}

impl Mode {
    fn parse(input: &Value) -> Result<Self> {
        let fields = input.as_object().ok_or(Code::InvalidArgument)?;
        if fields.len() != 1 {
            return Err(Code::InvalidArgument);
        }
        let (key, value) = fields.first_key_value().ok_or(Code::InvalidArgument)?;
        let positive = || {
            value
                .as_str()
                .and_then(|value| value.parse().ok())
                .ok_or(Code::InvalidArgument)
        };
        match key.as_str() {
            "head" if *value == Value::Bool(true) => Ok(Self::Head),
            "every" => positive().map(Self::Every),
            "gain" => positive().map(Self::Gain),
            _ => Err(Code::InvalidArgument),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(in crate::local) struct Plan(Mode);

pub(in crate::local) fn authorize(
    _: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, ()>> {
    Ok(Authorized {
        limits: local_limits(check)?,
        intent: Intent::ModelFollow(Plan(Mode::parse(check.input)?)),
        authority: (),
        debit: Default::default(),
    })
}

pub(super) struct Follower {
    permit: Arc<LocalJobPermit>,
    mode: Mode,
    gain: Option<Gain>,
    installed: Option<Store>,
}

#[derive(Clone, Copy)]
struct Gain {
    base: Release,
    snapshot: BranchSnapshot,
    ticks: u128,
}

impl Follower {
    fn target(
        &mut self,
        head: &ReadPin<'_>,
        installed: Option<Release>,
    ) -> Result<Option<Release>> {
        let tip = head.release();
        if installed == Some(tip) {
            return Ok(None);
        }
        let base = match installed {
            Some(installed) => head.common_release(installed),
            None => head.ancestor_release(0),
        }
        .map_err(|error| branch::read_code(&error))?;
        let ready = match self.mode {
            Mode::Head => true,
            Mode::Every(interval) => tip.point.height - base.point.height >= interval.get(),
            Mode::Gain(threshold) => {
                let snapshot = head.snapshot();
                let (since, carried) = self
                    .gain
                    .filter(|gain| {
                        gain.base == base
                            && gain.snapshot.revision == snapshot.revision
                            && gain.snapshot.split_id == snapshot.split_id
                    })
                    .map_or((base.point.height, 0), |gain| {
                        (gain.snapshot.head.height, gain.ticks)
                    });
                let ticks = carried
                    + head
                        .gain_since(since)
                        .map_err(|error| branch::read_code(&error))?;
                self.gain = Some(Gain {
                    base,
                    snapshot,
                    ticks,
                });
                ticks >= u128::from(threshold.get())
            }
        };
        // After a detach the installed point must switch back to checked
        // ancestry even if the replacement has not earned a scheduled swap.
        let target = if ready { tip } else { base };
        Ok((installed != Some(target)).then_some(target))
    }
}

pub(in crate::local) fn start(call: Start<'_>) -> Result<Value> {
    let (node, intent, control) = call.into_control::<Node>()?;
    let Intent::ModelFollow(Plan(mode)) = intent else {
        return Err(Code::Internal);
    };
    if node.11.following.is_some() {
        return Err(Code::Busy);
    }
    let permit = control.local_job.ok_or(Code::Internal)?;
    let binding = permit.binding();
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| branch::read_code(&error))?;
    let caps = Caps {
        requests: permit.requests(),
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.7
        .start_model_follow(binding, permit.principal(), &pin, caps)?;
    node.11.following = Some(Follower {
        permit: Arc::new(permit),
        mode: *mode,
        gain: None,
        installed: None,
    });
    node.11.ready.notify_one();
    Ok(job_reply(binding.id))
}

pub(in crate::local) fn step(admission: &Admission<Node>) -> Option<Result<()>> {
    let (permit, stores, cached_store) = admission
        .update(|_, node| {
            node.11.following.as_ref().map(|follow| {
                (
                    Arc::clone(&follow.permit),
                    node.11.stores.clone(),
                    follow.installed.clone(),
                )
            })
        })
        .ok()??;
    let principal = permit.principal();
    let id = permit.binding().id;
    let check = |node: &mut Node| node.7.check_running(principal, id);
    let result = (|| {
        admission.execute_local_job(&permit, |node| {
            check(node)?;
            node.7
                .recover_model_update(&stores.installed, Code::Unavailable)?;
            Ok(())
        })?;
        let installed = match &cached_store {
            Some(store) => store.clone(),
            None => open(&stores.installed)?,
        };
        let current = installed.current().map_err(store_failure)?;
        let missing = if let Some(release) = current
            && cached_store.is_none()
        {
            match installed.pin(&release, |_| Ok(())).map_err(store_failure) {
                Ok(_) => false,
                Err(Code::MissingData) => true,
                Err(code) => return Err(code),
            }
        } else {
            false
        };
        let target = admission.execute_local_job(&permit, |node| {
            check(node)?;
            let head = node
                .0
                .read(Select::Head)
                .map_err(|error| branch::read_code(&error))?;
            let follow = node.11.following.as_mut().ok_or(Code::Cancelled)?;
            if !missing {
                follow.installed.get_or_insert_with(|| installed.clone());
            }
            Ok(follow
                .target(&head, current)?
                .or(current.filter(|_| missing))
                .map(|target| (head.snapshot(), target)))
        })?;
        let Some((snapshot, target)) = target else {
            return Ok(());
        };
        let recheck = |node: &mut Node| {
            check(node)?;
            node.0
                .read_on(snapshot, Select::At(target.into()))
                .map_err(|error| match error {
                    Failure::WrongBranch => Code::StaleReference,
                    error => branch::read_code(&error),
                })?;
            Ok(())
        };
        let source = open(&stores.archive)?;
        let mut next = Instant::now();
        let prepared = prepare(&installed, &source, target, || {
            if Instant::now() >= next {
                admission.execute_local_job(&permit, recheck)?;
                next = Instant::now() + Duration::from_millis(250);
            }
            Ok(())
        })?;
        admission.execute_local_job(&permit, |node| {
            recheck(node)?;
            let follow = node.11.following.as_mut().ok_or(Code::Cancelled)?;
            prepared.activate().map_err(store_failure)?;
            follow.installed = Some(installed);
            Ok(())
        })
    })();
    if let Err(code) = result
        && !matches!(code, Code::StaleReference | Code::MissingData)
    {
        let _ = admission.update(|_, node| {
            node.11.following = None;
            if node.6.check_open().is_ok() && code != Code::Cancelled {
                let _ = node.7.fail(principal, id, code);
            }
        });
    }
    Some(result)
}
