use std::{
    env,
    fmt::Write,
    fs, io,
    path::{Path, PathBuf},
};

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=build.rs");
    // The embedded record of replaced networks (spec 13 §3.1).
    println!("cargo:rerun-if-changed=../../packaging/replaced-networks.json");
    println!("cargo:rustc-check-cfg=cfg(nacre_nt1_cli_test)");
    println!("cargo:rustc-check-cfg=cfg(nacre_debug_profile)");
    // Release builds link the runtime payload with `--cfg nacre_bundle`.
    println!("cargo:rustc-check-cfg=cfg(nacre_bundle)");
    if env::var("PROFILE").as_deref() == Ok("debug") {
        println!("cargo:rustc-cfg=nacre_debug_profile");
    }
    // Watch the existing parent even when there are no production owners yet.
    println!("cargo:rerun-if-changed=src/local");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    println!("cargo:rerun-if-changed=tests/cases");
    fs::write(out.join("interface_cases.rs"), interface_cases_source()?)?;
    fs::write(out.join("local_registry.rs"), registration_source()?)?;
    let mut codecs = String::from("macro_rules! register_codecs { () => {\n");
    let files = rust_files(Path::new("src/local/owners"), true)?;
    for (index, file) in files.iter().enumerate() {
        let path = format!("owners/{file}");
        writeln!(codecs, "#[path = {path:?}] mod owner_{index};").unwrap();
    }
    codecs.push_str("const GROUPS: &[&[Codec]] = &[\n");
    for index in 0..files.len() {
        writeln!(codecs, "owner_{index}::CODECS,").unwrap();
    }
    codecs.push_str("];\n}; }\n");
    fs::write(out.join("local_codecs.rs"), codecs)?;
    application_manifest(&out)
}

fn application_manifest(out: &Path) -> io::Result<()> {
    // The dependency-free registry fixture runs this build script too.
    if env::var("CARGO_PKG_NAME").as_deref() != Ok("nacre")
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return Ok(());
    }

    let path = out.join("nacre.exe.manifest");
    fs::write(
        &path,
        br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#,
    )?;
    println!("cargo:rustc-link-arg-bin=nacre=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bin=nacre=/MANIFESTINPUT:{}",
        path.display()
    );
    Ok(())
}

fn interface_cases_source() -> io::Result<String> {
    let directory = Path::new("tests/cases");
    let mut cards = Vec::new();
    for file in rust_files(directory, false)? {
        let number = file
            .strip_prefix('c')
            .and_then(|stem| stem.strip_suffix(".rs"))
            .and_then(|digits| digits.parse::<u32>().ok())
            .filter(|number| file == format!("c{number:02}.rs"))
            .ok_or_else(|| io::Error::other(format!("expected tests/cases/cNN.rs, got {file}")))?;
        cards.push((number, file));
    }
    cards.sort_unstable();
    let mut source = String::new();
    let mut tables = String::new();
    for (_, file) in cards {
        let card = file.strip_suffix(".rs").unwrap();
        let path = directory.join(&file).canonicalize()?;
        // A card whose owners are Unix hosts declares `#![cfg(unix)]`. Its
        // table row then follows the module out of a Windows build.
        let platform = if fs::read_to_string(&path)?
            .lines()
            .any(|line| line.trim() == "#![cfg(unix)]")
        {
            "#[cfg(unix)] "
        } else {
            ""
        };
        writeln!(source, "{platform}#[path = {path:?}] mod {card};").unwrap();
        writeln!(tables, "    {platform}({card:?}, {card}::CASES),").unwrap();
    }
    writeln!(source, "const CARDS: &[(&str, &[Case])] = &[\n{tables}];").unwrap();
    Ok(source)
}

fn registration_source() -> io::Result<String> {
    let mut source = String::from("macro_rules! register_owners {\n    () => {\n");
    let mut index = 0;
    for (table, cfg, directories) in [
        ("OWNERS", "", &[("operations", "")][..]),
        (
            "TEST_OWNERS",
            "#[cfg(test)] ",
            &[
                ("operations/test", ""),
                ("operations/test/unix", "#[cfg(unix)] "),
            ][..],
        ),
    ] {
        let mut entries = String::new();
        for &(directory, platform) in directories {
            for file in rust_files(&Path::new("src/local").join(directory), false)? {
                // Paths in the macro are relative to registry.rs.
                let path = format!("{directory}/{file}");
                writeln!(
                    source,
                    "        {cfg}{platform}#[path = {path:?}] mod owner_{index};"
                )
                .unwrap();
                writeln!(entries, "            {platform}owner_{index}::OWNER,").unwrap();
                index += 1;
            }
        }
        writeln!(source, "        {cfg}const {table}: &[Registration] = &[").unwrap();
        source.push_str(&entries);
        source.push_str("        ];\n");
    }
    source.push_str("    };\n}\n");
    Ok(source)
}

fn rust_files(directory: &Path, strict: bool) -> io::Result<Vec<String>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if !strict && error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("cannot list {}: {error}", directory.display()),
            ));
        }
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file = entry.file_name();
        if Path::new(&file).extension().is_some_and(|ext| ext == "rs")
            && entry.file_type()?.is_file()
        {
            let file = file.into_string().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "owner filename is not UTF-8")
            })?;
            // Watch the file itself so deletion invalidates the generator
            // even if the directory scan has no newer timestamp.
            println!("cargo:rerun-if-changed={}", directory.join(&file).display());
            files.push(file);
        } else if strict {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unsupported local codec owner layout: {} (expected a regular .rs file)",
                    entry.path().display()
                ),
            ));
        }
    }
    files.sort_unstable();
    Ok(files)
}
