//! Ownership and dispatch for the local binding controls.

use super::same_name;
use crate::local::{
    auth::{self, Auth, Peer},
    codec::{ControlCodec, Value, encode_error, encode_error_with_text},
    grants,
    manifest::{entries::CONTROLS, schema::Code},
};

type ControlHandler = fn(&mut Auth, Value, Peer<'_>, blake3::Hash) -> Result<Value, Code>;

pub(in crate::local) struct ControlRegistration {
    path: &'static str,
    handler: Option<ControlHandler>,
}

impl ControlRegistration {
    pub(in crate::local) const fn new(path: &'static str, handler: Option<ControlHandler>) -> Self {
        Self { path, handler }
    }
}

const _: () = {
    assert!(auth::OWNERS.len() == CONTROLS.len());
    let mut index = 0;
    while index < CONTROLS.len() {
        assert!(same_name(CONTROLS[index].path, auth::OWNERS[index].path));
        let mut previous = 0;
        while previous < index {
            assert!(!same_name(CONTROLS[previous].path, CONTROLS[index].path));
            previous += 1;
        }
        index += 1;
    }
};

/// The control owners use the same bounded codec and error envelope as
/// operation owners. The HTTP binding runs the browser controls itself.
pub(in crate::local) fn dispatch_control(
    auth: &mut Auth,
    path: &str,
    raw: &[u8],
    peer: Peer<'_>,
    bearer: Option<&str>,
) -> Result<(Option<Code>, Vec<u8>), Code> {
    let mut dispatch = || {
        let index = CONTROLS
            .iter()
            .position(|row| row.path == path)
            .ok_or(Code::NotFound)?;
        let handler = auth::OWNERS[index].handler.ok_or(Code::Unsupported)?;
        let credential = grants::fingerprint(bearer.ok_or(Code::Unauthenticated)?)?;
        let codec = ControlCodec(&CONTROLS[index]);
        let input = codec.decode_request(raw)?;
        let value = match handler(auth, input, peer, credential) {
            Err(Code::TooLarge) => {
                let body = encode_error_with_text(
                    Code::TooLarge,
                    None,
                    (
                        "The host grant policy exceeds a processing limit.",
                        "Check the policy size, individual scopes, and available host memory.",
                    ),
                )?;
                return Ok((Some(Code::TooLarge), body));
            }
            result => result?,
        };
        Ok((None, codec.encode_result(&value)?))
    };
    dispatch().or_else(|code| Ok((Some(code), encode_error(code, None)?)))
}
