//! Resumable JSON Lines outputs bound to one header.

use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    path::Path,
};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::Result;

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("not lower-case hexadecimal: {text}").into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?))
        .collect()
}

pub(crate) fn hash32(text: &str) -> Result<[u8; 32]> {
    unhex(text)?
        .try_into()
        .map_err(|_| format!("expected 32 bytes: {text}").into())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// SHA-256 of the IDs as little-endian u32, as the Python adapter computes it.
pub(crate) fn ids_digest(ids: &[u32]) -> String {
    let mut hasher = Sha256::new();
    for id in ids {
        hasher.update(id.to_le_bytes());
    }
    hex(&hasher.finalize())
}

/// An append-only record file. Line one is the header; every later line is
/// one complete record with a string `key`. A partial last line left by an
/// interrupted run is cut off when the file is reopened.
pub(crate) struct Output {
    file: File,
    done: BTreeSet<String>,
}

impl Output {
    pub(crate) fn open(path: &Path, header: &Value) -> Result<Self> {
        if !path.exists() {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            writeln!(file, "{header}")?;
            file.sync_all()?;
            return Ok(Self {
                file,
                done: BTreeSet::new(),
            });
        }
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut reader = BufReader::new(&mut file);
        let mut line = String::new();
        let mut complete = 0u64;
        let mut done = BTreeSet::new();
        let mut first = true;
        loop {
            line.clear();
            let read = reader.read_line(&mut line)?;
            if read == 0 || !line.ends_with('\n') {
                break;
            }
            let value: Value = serde_json::from_str(&line)
                .map_err(|error| format!("{}: unreadable record: {error}", path.display()))?;
            if first {
                if &value != header {
                    return Err(format!(
                        "{} was written for another checkpoint, input or setting; use a new output",
                        path.display()
                    )
                    .into());
                }
                first = false;
            } else {
                let key = value["key"]
                    .as_str()
                    .ok_or_else(|| format!("{}: record without key", path.display()))?;
                if !done.insert(key.to_owned()) {
                    return Err(format!("{}: repeated record {key}", path.display()).into());
                }
            }
            complete += read as u64;
        }
        if first {
            return Err(format!("{}: missing header", path.display()).into());
        }
        file.set_len(complete)?;
        file.seek(SeekFrom::End(0))?;
        Ok(Self { file, done })
    }

    pub(crate) fn done(&self, key: &str) -> bool {
        self.done.contains(key)
    }

    pub(crate) fn append(&mut self, record: &Value) -> Result<()> {
        let key = record["key"].as_str().ok_or("record without key")?;
        if !self.done.insert(key.to_owned()) {
            return Err(format!("repeated record {key}").into());
        }
        writeln!(self.file, "{record}")?;
        self.file.sync_data()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nacre-audit-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resume_keeps_complete_records_and_refuses_another_header() {
        let dir = scratch("resume");
        let path = dir.join("out.jsonl");
        let header = json!({"header": {"run": 1}});
        let mut out = Output::open(&path, &header).unwrap();
        out.append(&json!({"key": "a", "x": 1})).unwrap();
        out.append(&json!({"key": "b", "x": 2})).unwrap();
        assert!(out.append(&json!({"key": "a"})).is_err());
        drop(out);
        // An interrupted write leaves a partial line behind.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"key\": \"c\", \"x\"").unwrap();
        drop(file);
        let mut out = Output::open(&path, &header).unwrap();
        assert!(out.done("a") && out.done("b") && !out.done("c"));
        out.append(&json!({"key": "c", "x": 3})).unwrap();
        drop(out);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 4);
        assert!(
            text.lines()
                .all(|line| serde_json::from_str::<Value>(line).is_ok())
        );
        let other = json!({"header": {"run": 2}});
        assert!(Output::open(&path, &other).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn digests_and_hex() {
        assert_eq!(unhex("00ff10").unwrap(), [0, 255, 16]);
        assert!(unhex("0").is_err() && unhex("zz").is_err() && unhex("FF").is_err());
        // sha256 of the empty input.
        assert_eq!(
            ids_digest(&[]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(ids_digest(&[1]), sha256_hex(&[1, 0, 0, 0]));
    }
}
