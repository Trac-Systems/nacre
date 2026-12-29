//! `nacre chat key` and the `--openai-port` node start option.

use std::{ffi::OsString, path::Path, process::ExitCode};

use crate::failure::{self, Failure, JsonString};

use super::super::{
    launcher::{self, RootKind},
    manifest::schema::Code,
    private,
};
use super::key;
use crate::local::stable::Wait;

const USAGE: Failure = Failure::Usage("Usage: nacre [--json] chat key [--rotate] [--data PATH]");
const PORT: Failure = Failure::Usage(
    "--openai-port takes a port from 0 to 65535 (or 127.0.0.1:PORT). The chat endpoint listens on 127.0.0.1 only.",
);
pub(in crate::local) const WAIT: Failure = Failure::Usage(
    "--stable-wait takes a whole number of blocks from 2016 to 4032. Every chat entry selects the stable release that is at least this many blocks old.",
);

/// `nacre chat key` shows the chat key, creating it if needed.
/// `--rotate` replaces it and prints no key. Other commands return `None`.
pub(crate) fn command(args: &[OsString], json: bool) -> Option<ExitCode> {
    let mut data = None;
    let mut words = Vec::new();
    let mut remaining = args.iter();
    while let Some(arg) = remaining.next() {
        if arg == "--data" && data.is_none() {
            data = Some(remaining.next());
        } else {
            words.push(arg.to_str());
        }
    }
    if words.get(..2) != Some(&[Some("chat"), Some("key")]) {
        return None;
    }
    let rotate = match &words[2..] {
        [] => false,
        [Some("--rotate")] => true,
        _ => return Some(USAGE.report(json)),
    };
    let data = match data {
        None => None,
        Some(Some(path)) if !path.is_empty() => Some(Path::new(path)),
        Some(_) => return Some(Failure::Usage("Expected a data directory.").report(json)),
    };
    Some(run(data, rotate, json).unwrap_or_else(|failure| failure.report(json)))
}

fn run(data: Option<&Path>, rotate: bool, json: bool) -> Result<ExitCode, Failure> {
    let launcher = launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let host = |error| Failure::required_io(error, Code::Unavailable);
    private::check_private_dir(root).map_err(host)?;
    if rotate {
        key::rotate(root).map_err(host)?;
        return Ok(if json {
            failure::success_json(r#"{"rotated":true}"#)
        } else {
            failure::success(
                "Chat key rotated. The previous key no longer works. Show the new key with `nacre chat key`.\n",
                false,
            )
        });
    }
    let key = key::ensure(root).map_err(host)?;
    Ok(if json {
        failure::success_json(format_args!(r#"{{"key":{}}}"#, JsonString(&key)))
    } else {
        failure::success(&format!("{key}\n"), false)
    })
}

/// Take `--openai-port PORT` (or `--openai-port=PORT`) out of the node start
/// arguments, falling back to `NACRE_OPENAI_PORT`. The endpoint is off unless
/// one of them is set.
pub(in crate::local) fn take_port<'a>(
    args: &[&'a str],
    env: impl FnOnce() -> Option<OsString>,
) -> Result<(Vec<&'a str>, Option<u16>), Failure> {
    let mut rest = Vec::with_capacity(args.len());
    let mut port = None;
    let mut words = args.iter().copied();
    while let Some(word) = words.next() {
        let value = if word == "--openai-port" {
            words.next().ok_or(PORT)?
        } else if let Some(value) = word.strip_prefix("--openai-port=") {
            value
        } else {
            rest.push(word);
            continue;
        };
        if port.replace(parse_port(value)?).is_some() {
            return Err(Failure::Usage("Repeated --openai-port option."));
        }
    }
    let port = match port {
        Some(port) => Some(port),
        None => env()
            .map(|value| value.to_str().map(parse_port).ok_or(PORT)?)
            .transpose()?,
    };
    Ok((rest, port))
}

/// Take `--stable-wait BLOCKS` (or `--stable-wait=BLOCKS`) out of the node
/// start arguments, falling back to `NACRE_STABLE_WAIT`. The default is
/// 2016 blocks.
pub(in crate::local) fn take_wait<'a>(
    args: &[&'a str],
    env: impl FnOnce() -> Option<OsString>,
) -> Result<(Vec<&'a str>, Option<Wait>), Failure> {
    let mut rest = Vec::with_capacity(args.len());
    let mut wait = None;
    let mut words = args.iter().copied();
    while let Some(word) = words.next() {
        let value = if word == "--stable-wait" {
            words.next().ok_or(WAIT)?
        } else if let Some(value) = word.strip_prefix("--stable-wait=") {
            value
        } else {
            rest.push(word);
            continue;
        };
        if wait
            .replace(Wait::parse(value).map_err(|_| WAIT)?)
            .is_some()
        {
            return Err(Failure::Usage("Repeated --stable-wait option."));
        }
    }
    let wait = match wait {
        Some(wait) => Some(wait),
        None => env()
            .map(|value| {
                value
                    .to_str()
                    .ok_or(WAIT)
                    .and_then(|text| Wait::parse(text).map_err(|_| WAIT))
            })
            .transpose()?,
    };
    Ok((rest, wait))
}

/// A port, or 127.0.0.1:PORT. Any other address is refused.
pub(in crate::local) fn parse_port(value: &str) -> Result<u16, Failure> {
    let port = match value.rsplit_once(':') {
        Some(("127.0.0.1", port)) => port,
        Some(_) => return Err(PORT),
        None => value,
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(PORT);
    }
    port.parse().map_err(|_| PORT)
}
