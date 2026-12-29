//! `nacre-founding generate | export | verify`, an offline operator tool.

use std::{collections::BTreeMap, io::Write, path::PathBuf, process::ExitCode};

use nacre_founding::{
    Error, Result,
    derive::{self, Rate, Settings},
    export::{self, Export},
    generate::{self, Generate},
    hex,
    verify::{self, Expectations},
};

const USAGE: &str = "\
nacre-founding generate --sources DIR --objects DIR --tokenizer DIR --spec NAME \\
    --network ID --fork 0 --time-ms MS --profile nacre|nacre-tiny --revision HEX \\
    [--calibration HASHES/SECONDS] --out DIR
nacre-founding export --definition DIR --objects DIR --tokenizer DIR \\
    --bundle DIR/founding --inventory FILE
nacre-founding verify --bundle DIR --inventory FILE [--genesis HEX] [--revision HEX]
";

/// `--name value` pairs: every required name exactly once, each optional
/// name at most once, nothing else.
fn options<'a>(
    args: &'a [String],
    required: &[&str],
    optional: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>> {
    let mut values = BTreeMap::new();
    let mut rest = args.iter();
    while let Some(name) = rest.next() {
        if !required.contains(&name.as_str()) && !optional.contains(&name.as_str()) {
            return Err(Error::Usage(format!("unknown option {name}")));
        }
        let value = rest
            .next()
            .ok_or_else(|| Error::Usage(format!("{name} needs a value")))?;
        if values.insert(name.as_str(), value.as_str()).is_some() {
            return Err(Error::Usage(format!("repeated option {name}")));
        }
    }
    if let Some(name) = required.iter().find(|name| !values.contains_key(*name)) {
        return Err(Error::Usage(format!("missing option {name}")));
    }
    Ok(values)
}

/// A canonical decimal integer: digits only, no sign and no leading zero.
fn number<T: std::str::FromStr>(name: &str, text: &str) -> Result<T> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical
        .then(|| text.parse().ok())
        .flatten()
        .ok_or_else(|| Error::Refused(format!("{name} {text:?} is not an integer in range")))
}

fn hash(name: &str, text: &str) -> Result<nacre_codec::Hash> {
    hex::parse_hash(text)
        .ok_or_else(|| Error::Refused(format!("{name} is not 64 lowercase hex digits")))
}

fn run(args: &[String]) -> Result<String> {
    let (command, rest) = args
        .split_first()
        .ok_or_else(|| Error::Usage("missing command".into()))?;
    match command.as_str() {
        "generate" => {
            let o = options(
                rest,
                &[
                    "--sources",
                    "--objects",
                    "--tokenizer",
                    "--spec",
                    "--network",
                    "--fork",
                    "--time-ms",
                    "--profile",
                    "--revision",
                    "--out",
                ],
                &["--calibration"],
            )?;
            let calibration = o
                .get("--calibration")
                .map(|text| {
                    let (hashes, seconds) = text
                        .split_once('/')
                        .ok_or_else(|| Error::Refused("--calibration is HASHES/SECONDS".into()))?;
                    Ok::<_, Error>(Rate {
                        hashes: number("--calibration hashes", hashes)?,
                        seconds: number("--calibration seconds", seconds)?,
                    })
                })
                .transpose()?;
            let settings = Settings {
                network: number("--network", o["--network"])?,
                fork: number("--fork", o["--fork"])?,
                time_ms: number("--time-ms", o["--time-ms"])?,
                profile: derive::parse_profile(o["--profile"])
                    .ok_or_else(|| Error::Refused("--profile is nacre or nacre-tiny".into()))?,
                revision: hash("--revision", o["--revision"])?,
                spec: o["--spec"].into(),
                calibration,
            };
            let derived = generate::generate(&Generate {
                sources: o["--sources"].into(),
                objects: o["--objects"].into(),
                tokenizer: o["--tokenizer"].into(),
                settings,
                out: o["--out"].into(),
            })?;
            Ok(generate::summary(&derived))
        }
        "export" => {
            let o = options(
                rest,
                &[
                    "--definition",
                    "--objects",
                    "--tokenizer",
                    "--bundle",
                    "--inventory",
                ],
                &[],
            )?;
            let inventory = PathBuf::from(o["--inventory"]);
            let verified = export::export(&Export {
                definition: o["--definition"].into(),
                objects: o["--objects"].into(),
                tokenizer: o["--tokenizer"].into(),
                bundle: o["--bundle"].into(),
                inventory: inventory.clone(),
            })?;
            Ok(export::summary(&verified, &inventory))
        }
        "verify" => {
            let o = options(
                rest,
                &["--bundle", "--inventory"],
                &["--genesis", "--revision"],
            )?;
            let expect = Expectations {
                genesis: o
                    .get("--genesis")
                    .map(|t| hash("--genesis", t))
                    .transpose()?,
                revision: o
                    .get("--revision")
                    .map(|t| hash("--revision", t))
                    .transpose()?,
            };
            let verified = verify::verify(
                &PathBuf::from(o["--bundle"]),
                &PathBuf::from(o["--inventory"]),
                &expect,
            )?;
            Ok(verified.report())
        }
        "--help" | "help" => Ok(USAGE.into()),
        other => Err(Error::Usage(format!("unknown command {other}"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect()
    {
        Ok(args) => args,
        Err(_) => {
            eprintln!("nacre-founding: usage: arguments are UTF-8");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(text) => {
            let mut stdout = std::io::stdout().lock();
            if stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("nacre-founding: {error}");
            if matches!(error, Error::Usage(_)) {
                eprint!("{USAGE}");
            }
            ExitCode::from(error.exit_code())
        }
    }
}
