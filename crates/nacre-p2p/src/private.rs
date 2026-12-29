//! The gate on private inference sessions (09 §5, 16 Private session
//! requirement).
//!
//! `nacre-infer/1` would carry the exact quote, request, response and
//! serialized tab obligations between Rust endpoints, with only ciphertext
//! in transit. No private version is enabled at genesis. A later release may
//! enable a version only with an immutable, separately published definition
//! for that selector, kept outside the founding inputs, and independent review
//! and bidirectional interoperability evidence for those exact bytes. Until
//! then every negotiation of the protocol and every private frame is rejected
//! before any byte reaches a transport. There is no plaintext fallback, and no
//! public filing, fixture or successful dispute opens the gate.

use std::fmt;

/// The private inference protocol name.
pub const PROTOCOL: &str = "nacre-infer/1";

/// Why a private session or frame was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
    /// No reviewed session definition is pinned for this protocol.
    NoReviewedDefinition,
    /// No independent bidirectional interoperability evidence exists.
    NoInteropEvidence,
    /// The name is not a private protocol this software knows.
    UnknownProtocol,
}

impl fmt::Display for Refused {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::NoReviewedDefinition => "no reviewed private session definition is pinned",
            Self::NoInteropEvidence => "no independent interoperability evidence exists",
            Self::UnknownProtocol => "unknown private protocol",
        })
    }
}

impl std::error::Error for Refused {}

/// A reviewed session definition with its interoperability evidence. No
/// value of this type can be constructed: none is pinned.
pub struct Definition {
    _reviewed: Never,
}

enum Never {}

/// The pinned definition and evidence, if both exist.
pub fn definition() -> Result<&'static Definition, Refused> {
    Err(Refused::NoReviewedDefinition)
}

/// Where an opened session would write its ciphertext.
pub trait Transport {
    fn send(&mut self, frame: &[u8]) -> std::io::Result<()>;
}

/// An authenticated private session. Only a reviewed definition could open
/// one, so none exists.
pub struct Session<'a, T: Transport> {
    _definition: &'a Definition,
    _transport: T,
}

/// Negotiate `protocol` over `transport`. The transport is never used:
/// negotiation is refused before any byte is written.
pub fn negotiate<T: Transport>(
    protocol: &str,
    transport: T,
) -> Result<Session<'static, T>, Refused> {
    if protocol != PROTOCOL {
        return Err(Refused::UnknownProtocol);
    }
    let definition = definition()?;
    Ok(Session {
        _definition: definition,
        _transport: transport,
    })
}

/// Accept one received private frame. Without a session definition no
/// frame is authenticated, so none is released to a caller.
pub fn receive(_frame: &[u8]) -> Result<Vec<u8>, Refused> {
    definition().map(|_| Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Counting {
        frames: usize,
    }

    impl Transport for &mut Counting {
        fn send(&mut self, _frame: &[u8]) -> std::io::Result<()> {
            self.frames += 1;
            Ok(())
        }
    }

    #[test]
    fn no_private_gate_no_traffic() {
        let mut transport = Counting::default();
        assert_eq!(
            negotiate(PROTOCOL, &mut transport).err(),
            Some(Refused::NoReviewedDefinition)
        );
        assert_eq!(
            negotiate("nacre-infer/0", &mut transport).err(),
            Some(Refused::UnknownProtocol)
        );
        assert_eq!(transport.frames, 0, "a refused negotiation sends nothing");
        for frame in [&b""[..], b"\x00", &[7; 64]] {
            assert_eq!(receive(frame), Err(Refused::NoReviewedDefinition));
        }
        assert!(definition().is_err());
    }
}
