//! Shipping copies of the shader files. Sections behind
//! `#if defined(NACRE_TEST_*)` hold test-only kernels and traces; the copies
//! in OUT_DIR replace each line of such a section with an empty line, so
//! line numbers stay those of the source. Only this crate's own unit tests
//! include the files as written (see `shader!` in lib.rs).

use std::{env, fs, io, path::PathBuf};

const EXTENSION: &str = "metal";
const TEST_PREFIX: &str = "NACRE_TEST_";

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR")).join("shaders");
    fs::create_dir_all(&out)?;
    let mut entries: Vec<_> = fs::read_dir("src")?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<_>>()?;
    entries.sort();
    for path in entries {
        if path
            .extension()
            .is_none_or(|extension| extension != EXTENSION)
        {
            continue;
        }
        let source = fs::read_to_string(&path)?;
        let shipping = strip(&source).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        fs::write(out.join(path.file_name().expect("a file name")), shipping)?;
    }
    Ok(())
}

/// The source without its `NACRE_TEST_*` sections, or why it cannot be split.
fn strip(source: &str) -> Result<String, String> {
    let mut shipping = String::with_capacity(source.len());
    // Open conditional depth inside the test section being removed.
    let mut skipping = 0usize;
    for (index, line) in source.split_inclusive('\n').enumerate() {
        let directive = line.trim_start();
        let directive = directive.strip_prefix('#').map(str::trim_start);
        if skipping > 0 {
            match directive {
                Some(rest) if rest.starts_with("if") => skipping += 1,
                Some(rest) if rest.starts_with("endif") => skipping -= 1,
                Some(rest) if skipping == 1 && rest.starts_with("el") => {
                    return Err(format!(
                        "line {}: a test section has an alternative branch",
                        index + 1
                    ));
                }
                _ => {}
            }
        } else if directive.is_some_and(opens_test_section) {
            skipping = 1;
        } else {
            shipping.push_str(line);
            continue;
        }
        if line.ends_with('\n') {
            shipping.push('\n');
        }
    }
    if skipping > 0 {
        return Err("a test section is not closed".into());
    }
    if let Some(offset) = shipping.find(TEST_PREFIX) {
        let line = shipping[..offset].matches('\n').count() + 1;
        return Err(format!(
            "line {line}: {TEST_PREFIX} outside a removable `#if defined(...)` section"
        ));
    }
    Ok(shipping)
}

/// `if defined(NACRE_TEST_X)` or `ifdef NACRE_TEST_X` with nothing else on
/// the line. Any other condition naming a test macro is left in place, and
/// the final check refuses it.
fn opens_test_section(directive: &str) -> bool {
    let name = if let Some(rest) = directive.strip_prefix("if defined(") {
        rest.trim_end().strip_suffix(')')
    } else {
        directive.strip_prefix("ifdef ").map(str::trim_end)
    };
    name.is_some_and(|name| {
        name.strip_prefix(TEST_PREFIX).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        })
    })
}
