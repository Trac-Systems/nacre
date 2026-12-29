//! Guarded shutdown while holding the same commit lock as obligation writes.

use tokio::sync::watch;

use crate::training::recovery;

use super::recovered;
use super::{
    branch::read_code,
    codec::Value,
    daemon::{Node, object},
    head::Intent,
    manifest::schema::Code,
    registry::Start,
    trials::deadline_value,
};

pub(super) struct Stop(watch::Sender<bool>);

impl Stop {
    pub(super) fn new() -> Self {
        Self(watch::Sender::new(false))
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }

    pub(super) fn check_open(&self) -> Result<(), Code> {
        if *self.0.borrow() {
            return Err(Code::Busy);
        }
        Ok(())
    }

    pub(super) fn accept(&self) -> Value {
        self.0.send_replace(true);
        object([("accepted", Value::Bool(true))])
    }
}

pub(super) fn start(call: Start<'_>) -> Result<Value, Code> {
    if call.is_policy::<super::light::Light>() {
        return super::light::stop(call);
    }
    #[cfg(all(test, unix))]
    if !call.is_policy::<Node>() {
        return super::admit::tests::start_node_stop(call);
    }
    let (node, Intent::Stop, control) = call.into_control::<Node>()? else {
        return Err(Code::Internal);
    };
    guarded(node, control.journal, control.deadline)
}

/// The guarded stop of `node/stop`, also requested by the node's own
/// supervision after a failure. Durable duties keep it busy with their
/// deadline in `deadline`.
pub(super) fn guarded(
    node: &mut Node,
    journal: &mut super::journal::Journal,
    deadline: &mut Option<Value>,
) -> Result<Value, Code> {
    if node.5.reopen_required() {
        return Err(Code::Unavailable);
    }
    // The recovery owner decides from every durable edit and exam duty
    // on the checked branch. Only a final checked outcome settles a duty,
    // and an unavailable exam source refuses to claim a safe shutdown.
    let stop = recovered::stop(&mut node.5, &node.0)?;
    node.13.release_settled_openings(&node.5, journal)?;
    match stop {
        recovery::Stop::Busy(due) => {
            *deadline = due.map(deadline_value);
            return Err(Code::Busy);
        }
        recovery::Stop::Accepted => {}
    }
    // Admission remains locked through the flush, the drain and shutdown
    // publication. If a flush fails, the daemon keeps its writer, its queue
    // and reports the failure.
    node.5.flush()?;
    journal.flush().map_err(super::spend::journal_error)?;
    node.0.flush().map_err(|error| read_code(&error))?;
    // Queued imports release their sources and stay durable as queued work
    // that reads as paused after restart. The in-flight import finishes
    // before the daemon releases the stores.
    node.8.drain();
    node.5.freeze();
    Ok(node.6.accept())
}
