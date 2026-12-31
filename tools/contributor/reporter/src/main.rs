//! `nacre-reporter`: the separately provisioned safety reporter.
//!
//! Commands take only a protected state directory. No command accepts a
//! trigger, proof, transaction or message to sign, and none prints key
//! material. Any other command, including signing, transfer, relay or key
//! export requests, is refused. The checked chain is opened by the node
//! program, so `run` is hosted only by `nacre reporter run --state DIR`,
//! whose executable digest the grant names.

use std::{path::PathBuf, process::ExitCode};

use nacre_reporter::{Error, Result, runner};

fn usage() -> ExitCode {
    eprintln!("usage: nacre-reporter install-key|check|status|stop|run --state DIR");
    ExitCode::from(2)
}

fn command(name: &str, state: PathBuf) -> Result<()> {
    match name {
        "install-key" => {
            // Only the public account ID is shown, for the operator's grant.
            println!("{}", nacre_reporter::hex(&runner::install_key(&state)?));
            Ok(())
        }
        "check" => {
            runner::Runner::open(&state)?;
            println!("authority, key, journal and usage counters are available");
            Ok(())
        }
        "status" => {
            for row in runner::status(&state)? {
                println!("{row}");
            }
            Ok(())
        }
        "stop" => runner::stop(&state),
        "run" => Err(Error::Refused(
            "the reporter runs inside the node program: nacre reporter run --state DIR",
        )),
        _ => Err(Error::Refused(
            "only the reporter's own commands are accepted",
        )),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [name, flag, state] = args.as_slice() else {
        return usage();
    };
    if flag != "--state" {
        return usage();
    }
    if !runner::COMMANDS.contains(&name.as_str()) {
        eprintln!("refused: only the reporter's own commands are accepted");
        return ExitCode::from(2);
    }
    match command(name, PathBuf::from(state)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
