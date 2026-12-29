//! The chat-only key: 32 random bytes, unpadded base64url, in
//! `<data>/chat.key` beside `api.token`, with the same owner-only file rules.

use std::io;

use subtle::ConstantTimeEq;

use super::super::{grants, private, roots::Root};

pub(in crate::local) const FILE: &str = "chat.key";
const BYTES: u64 = 43;

/// The current key, or `None` if none was created yet. A file with the wrong
/// owner, mode or shape is an error, never a key.
pub(super) fn read(data: &Root) -> io::Result<Option<String>> {
    let bytes = match private::read(data, FILE, BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let key = String::from_utf8(bytes).map_err(|_| invalid())?;
    grants::fingerprint(&key).map_err(|_| invalid())?;
    Ok(Some(key))
}

/// The existing key, or a new one. Concurrent creators both return the key
/// that won the rename.
pub(super) fn ensure(data: &Root) -> io::Result<String> {
    if let Some(key) = read(data)? {
        return Ok(key);
    }
    write_new(data)?;
    read(data)?.ok_or_else(invalid)
}

/// Replace the key. The old key stops working with the next request.
pub(super) fn rotate(data: &Root) -> io::Result<()> {
    write_new(data)
}

fn write_new(data: &Root) -> io::Result<()> {
    let key = grants::random_secret()?;
    // Staged under the reserved grants entry, as api.token is.
    private::replace_bootstrap(data, FILE, key.as_bytes())
}

/// Compare a presented bearer with the key in constant time.
pub(super) fn matches(expected: &str, presented: &[u8]) -> bool {
    expected.len() == presented.len() && bool::from(expected.as_bytes().ct_eq(presented))
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid chat key file")
}
