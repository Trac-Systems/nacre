//! A test checkpoint acknowledged on one pipe and released on the other.

use std::io::{self, Read};

pub(super) fn at(announce: impl FnOnce(), mut input: impl Read) -> io::Result<()> {
    announce();
    let mut release = [0];
    input.read_exact(&mut release)?;
    if release != [1] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}
