//! One reporter cycle on a checked published head, in the specified order:
//! reconcile outstanding effects and service authorized openings first,
//! then scan new landings within the remaining work allowance, then plan
//! any new candidate, and finally refresh the status rows.

use std::{num::NonZeroU32, path::Path};

use nacre_order::node::{ReadPin, safety::scanner::ScanStep};

use crate::{
    Hash, Result,
    accounting::Accounts,
    filing::{Event, Publish, Reporter},
    journal::Journal,
    scan::{PinChain, Scanned, scan_step},
    settings::{Authority, Settings},
    signer::MasterSigner,
    status,
};

/// What one cycle did.
#[derive(Debug, Default)]
pub struct Cycle {
    pub events: Vec<Event>,
    pub scans: Vec<Scanned>,
}

/// The inputs of one cycle. None of them comes from chat, MCP, the trainer,
/// the dashboard or a remote checker.
pub struct Inputs<'a, P> {
    pub state: &'a Path,
    pub settings: &'a Settings,
    pub grant: &'a Authority,
    pub executable: &'a Hash,
    pub signer: &'a MasterSigner,
    pub journal: &'a mut Journal,
    pub publish: &'a mut P,
    /// The last fully scanned height at setup.
    pub from: u64,
    pub rounds: NonZeroU32,
    /// Scanner steps per cycle.
    pub steps: usize,
}

pub fn cycle<D, P: Publish>(pin: &ReadPin<'_, D>, inputs: Inputs<'_, P>) -> Result<Cycle> {
    let Inputs {
        state,
        settings,
        grant,
        executable,
        signer,
        journal,
        publish,
        from,
        rounds,
        steps,
    } = inputs;
    let chain = PinChain(pin);
    let accounts = || Accounts { state, settings };
    let mut done = Cycle::default();
    let step = |journal: &mut Journal, publish: &mut P| {
        Reporter {
            settings,
            accounts: accounts(),
            signer,
            journal,
            chain: &chain,
            publish,
        }
        .step(grant, executable)
    };
    done.events.extend(step(journal, publish)?);
    let scanning = accounts();
    for _ in 0..steps {
        if scanning.stopped() {
            break;
        }
        let scanned = scan_step(
            pin,
            journal,
            &scanning,
            from,
            rounds,
            settings.resources.lookups,
        )?;
        done.scans.push(scanned);
        if scanned.step == ScanStep::CaughtUp {
            break;
        }
    }
    if done.scans.iter().any(|scanned| scanned.candidate.is_some()) {
        done.events.extend(step(journal, publish)?);
    }
    let usage = scanning.usage()?;
    let rows = status::rows(settings.network, settings.fork, journal, &usage)?;
    status::write(state, &rows)?;
    Ok(done)
}
