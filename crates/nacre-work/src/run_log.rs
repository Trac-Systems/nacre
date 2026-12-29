//! A streamed, ordered run-log format for the `log/nacre-run-v1` recipe.
use std::{
    collections::{BTreeSet, HashMap},
    io::{self, Cursor, Read, Write},
};

use nacre_codec::{Decode, Encode, Hash, HashContext, Hasher, Reader, VarU64};
use nacre_edit::{Limits, Origin, Recipe, recipe_input_hash};

use crate::{Error, Result};

/// The workbench's independent, ordered audit record for a complete run.
/// The caller obtains this from trusted execution, not from the recipe author.
#[derive(Clone, Copy)]
pub enum RunEvidence<'a> {
    Script {
        builder_id: &'a str,
    },
    Model {
        model_id: &'a str,
        requests: &'a [String],
    },
}

/// Commit public workbench metadata for a completed run. The archive receives
/// ordered, content-addressed records. Probe configuration and settings are
/// represented by digests. Private locators, prompts and raw data have no slot
/// in this format.
pub fn commit_run_log(
    mut recipe: Recipe,
    evidence: RunEvidence<'_>,
    limits: &Limits,
    archive: impl FnMut(Hash, &[u8]) -> Result<()>,
) -> Result<Recipe> {
    verify_origin(&recipe.contributor, evidence)?;
    let records = public_records(&mut recipe, limits)?;

    set_inline_recipe(&mut recipe, [0; 32]);
    // Reject invalid inline fields before emitting any archive record.
    recipe.encode(limits)?;
    recipe.settings = write_index(records.as_slice(), limits, archive)?.to_vec();
    Ok(recipe)
}

/// Commit a model run from an independently verified, ordered receipt stream.
/// The input Recipe supplies the model and metadata, with an empty request
/// list. The workbench validates the origin and uniqueness before supplying
/// any IDs to this function.
pub fn commit_model_run_log(
    mut recipe: Recipe,
    count: u64,
    mut requests: impl Iterator<Item = io::Result<String>>,
    limits: &Limits,
    archive: impl FnMut(Hash, &[u8]) -> Result<()>,
) -> Result<Recipe> {
    let Origin::Model {
        requests: inline, ..
    } = &recipe.contributor
    else {
        return Err(Error::Invalid("unverified run origin"));
    };
    if count == 0 || !inline.is_empty() {
        return Err(Error::Invalid("unverified run origin"));
    }
    let mut prefix = public_prefix(&mut recipe, limits)?;
    VarU64(count).encode(&mut prefix);
    let first = requests
        .next()
        .ok_or(Error::Invalid("missing provider request"))??;
    append_request(&first, limits, &mut prefix)?;
    if let Origin::Model { requests, .. } = &mut recipe.contributor {
        requests.push(first);
    }
    set_inline_recipe(&mut recipe, [0; 32]);
    recipe.encode(limits)?;
    let records = RequestReader {
        buffer: Cursor::new(prefix),
        requests,
        remaining: count - 1,
        limits,
    };
    recipe.settings = write_index(records, limits, archive)?.to_vec();
    Ok(recipe)
}

struct RequestReader<'a, I> {
    buffer: Cursor<Vec<u8>>,
    requests: I,
    remaining: u64,
    limits: &'a Limits,
}

impl<I: Iterator<Item = io::Result<String>>> Read for RequestReader<'_, I> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let count = self.buffer.read(output)?;
        if count != 0 {
            return Ok(count);
        }
        let request = self.requests.next().transpose()?;
        match (self.remaining, request) {
            (0, None) => Ok(0),
            (0, Some(_)) | (_, None) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "provider request count",
            )),
            (_, Some(id)) => {
                self.buffer.get_mut().clear();
                self.buffer.set_position(0);
                append_request(&id, self.limits, self.buffer.get_mut())
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                self.remaining -= 1;
                self.buffer.read(output)
            }
        }
    }
}

fn set_inline_recipe(recipe: &mut Recipe, root: Hash) {
    recipe.method = "log/nacre-run-v1".to_owned();
    recipe.settings = root.to_vec();
    recipe.probes.truncate(1);
    recipe.data.truncate(1);
    if let Origin::Model { requests, .. } = &mut recipe.contributor {
        requests.truncate(1);
    }
}

fn token(text: &str, max: u128, punctuation: &[u8]) -> bool {
    !text.is_empty()
        && text.len() as u128 <= max
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

fn verify_origin(origin: &Origin, evidence: RunEvidence<'_>) -> Result<()> {
    match (origin, evidence) {
        (Origin::Script { builder_id }, RunEvidence::Script { builder_id: actual })
            if builder_id == actual =>
        {
            Ok(())
        }
        (
            Origin::Model { model_id, requests },
            RunEvidence::Model {
                model_id: actual_model,
                requests: actual_requests,
            },
        ) if model_id == actual_model && !requests.is_empty() && requests == actual_requests => {
            let distinct: BTreeSet<_> = requests.iter().collect();
            if distinct.len() != requests.len() {
                return Err(Error::Invalid("repeated provider request"));
            }
            Ok(())
        }
        _ => Err(Error::Invalid("unverified run origin")),
    }
}

fn public_records(recipe: &mut Recipe, limits: &Limits) -> Result<Vec<u8>> {
    let mut records = public_prefix(recipe, limits)?;
    if let Origin::Model { requests, .. } = &recipe.contributor {
        VarU64(requests.len() as u64).encode(&mut records);
        for id in requests {
            append_request(id, limits, &mut records)?;
        }
    }
    Ok(records)
}

fn append_request(id: &str, limits: &Limits, output: &mut Vec<u8>) -> Result<()> {
    if !token(id, limits.text_bytes, b"_.:-") {
        return Err(Error::Invalid("public provider ID"));
    }
    text(id, output);
    Ok(())
}

fn public_prefix(recipe: &mut Recipe, limits: &Limits) -> Result<Vec<u8>> {
    limits.validate()?;
    if recipe.method.starts_with("log/")
        || !token(&recipe.method, limits.text_bytes, b"/_.-")
        || !token(&recipe.optimizer, limits.text_bytes, b"/_.-")
    {
        return Err(Error::Invalid("public run metadata"));
    }
    let mut records = vec![1, 0];
    text(&recipe.method, &mut records);
    text(&recipe.optimizer, &mut records);
    recipe.seed.encode(&mut records);
    metadata_hash(&recipe.settings).encode(&mut records);

    VarU64(recipe.probes.len() as u64).encode(&mut records);
    for probe in &mut recipe.probes {
        if !token(&probe.name, limits.text_bytes, b"/_.-") {
            return Err(Error::Invalid("public probe name"));
        }
        text(&probe.name, &mut records);
        let config = metadata_hash(&probe.config);
        config.encode(&mut records);
        probe.result_hash.encode(&mut records);
        // The workbench log format uses a digest for the inline probe too.
        probe.config = config.to_vec();
    }
    VarU64(recipe.data.len() as u64).encode(&mut records);
    for data in &mut recipe.data {
        if !token(&data.license, limits.text_bytes, b"_.-+") {
            return Err(Error::Invalid("public data license"));
        }
        data.content_hash.encode(&mut records);
        text(&data.license, &mut records);
        data.locator = None;
    }
    match &recipe.contributor {
        Origin::Script { builder_id } => {
            if !token(builder_id, limits.text_bytes, b"/_.-") {
                return Err(Error::Invalid("public builder ID"));
            }
            records.push(0);
            text(builder_id, &mut records);
        }
        Origin::Model { model_id, .. } => {
            if !token(model_id, limits.text_bytes, b"/_.-") {
                return Err(Error::Invalid("public provider ID"));
            }
            records.push(1);
            text(model_id, &mut records);
        }
    }
    Ok(records)
}

fn text(value: &str, output: &mut Vec<u8>) {
    VarU64(value.len() as u64).encode(output);
    output.extend_from_slice(value.as_bytes());
}

pub(crate) fn var_len(value: u64) -> u128 {
    u128::from((u64::BITS - value.leading_zeros()).div_ceil(7).max(1))
}

pub(crate) fn sized_len(len: usize) -> u128 {
    var_len(len as u64) + len as u128
}

/// Size the public stream before hashing private metadata or staging records.
pub(crate) fn public_run_log_len(recipe: &Recipe) -> u128 {
    let mut length = 2 + sized_len(recipe.method.len()) + sized_len(recipe.optimizer.len()) + 64;
    length += var_len(recipe.probes.len() as u64);
    for probe in &recipe.probes {
        length += sized_len(probe.name.len()) + 64;
    }
    length += var_len(recipe.data.len() as u64);
    for data in &recipe.data {
        length += 32 + sized_len(data.license.len());
    }
    length += 1;
    length
        + match &recipe.contributor {
            Origin::Script { builder_id } => sized_len(builder_id.len()),
            Origin::Model { model_id, requests } => {
                sized_len(model_id.len())
                    + var_len(requests.len() as u64)
                    + requests.iter().map(|id| sized_len(id.len())).sum::<u128>()
            }
        }
}

/// Raw metadata bytes hashed by one pass through the public prefix.
pub(crate) fn metadata_hash_bytes(recipe: &Recipe) -> u128 {
    recipe.settings.len() as u128
        + recipe
            .probes
            .iter()
            .map(|probe| probe.config.len() as u128)
            .sum::<u128>()
}

fn metadata_hash(bytes: &[u8]) -> Hash {
    let mut hash = Hasher::new(HashContext::RecipeInput);
    hash.update(&[1, 0]);
    hash.update(&VarU64(bytes.len() as u64).encode_to_vec());
    hash.update(bytes);
    hash.finalize()
}

fn write_index(
    mut input: impl Read,
    limits: &Limits,
    mut archive: impl FnMut(Hash, &[u8]) -> Result<()>,
) -> Result<Hash> {
    limits.validate()?;
    // Allow two children even when the object budget is explicitly reduced.
    if limits.ref_bytes < 68 {
        return Err(Error::Limit("run log index record"));
    }
    let leaf_bytes = (limits.ref_bytes.min(1 << 20) - 3) as usize;
    let fanout = ((limits.ref_bytes - 5) / 32).clamp(2, 1024) as usize;
    let mut buffer = vec![0; leaf_bytes + 3];
    buffer[..3].copy_from_slice(&[1, 0, 0]);
    let mut levels = vec![Vec::new()];
    let mut emit = |record: &[u8]| {
        let digest = recipe_input_hash(record, limits)?;
        archive(digest, record)?;
        Ok::<_, Error>(digest)
    };
    loop {
        // Fill across short reads so the commitment is independent of I/O.
        let mut size = 0;
        while size < leaf_bytes {
            let count = input.read(&mut buffer[3 + size..])?;
            if count == 0 {
                break;
            }
            size += count;
        }
        if size == 0 {
            break;
        }
        let mut digest = emit(&buffer[..3 + size])?;
        let mut level = 0;
        loop {
            if level == levels.len() {
                levels.push(Vec::new());
            }
            levels[level].push(digest);
            if levels[level].len() < fanout {
                break;
            }
            digest = emit(&index(&levels[level]))?;
            levels[level].clear();
            level += 1;
        }
    }
    let top = levels.len() - 1;
    let mut tail = None;
    for (level, mut records) in levels.into_iter().enumerate() {
        records.extend(tail);
        if !records.is_empty() || level == top {
            tail = Some(if level == top && level > 0 && records.len() == 1 {
                records[0]
            } else {
                emit(&index(&records))?
            });
        }
    }
    Ok(tail.expect("always emits a root index"))
}

/// Verify the indexed Recipe against a full expected Recipe and independent
/// execution evidence. Compare all public records in order, and require the
/// published inline fields to be the prescribed prefix of those records.
pub fn verify_run_log(
    published: &Recipe,
    expected: &Recipe,
    evidence: RunEvidence<'_>,
    limits: &Limits,
    max_bytes: u64,
    fetch: impl FnMut(Hash) -> Result<Vec<u8>>,
) -> Result<()> {
    verify_origin(&expected.contributor, evidence)?;
    let root = published
        .settings
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid("run log root"))?;
    let mut inline = expected.clone();
    let records = public_records(&mut inline, limits)?;
    set_inline_recipe(&mut inline, root);
    if &inline != published {
        return Err(Error::Invalid("run log inline recipe"));
    }
    published.encode(limits)?;
    let mut remaining = records.as_slice();
    expand_run_log(
        root,
        limits,
        max_bytes.min(records.len() as u64),
        fetch,
        |bytes| {
            remaining = remaining
                .strip_prefix(bytes)
                .ok_or(Error::Invalid("run log public records"))?;
            Ok(())
        },
    )?;
    if !remaining.is_empty() {
        return Err(Error::Invalid("truncated run log public records"));
    }
    Ok(())
}

/// Imports require the canonical root. Its record sizes also bound every
/// reopen, including missing, short and trailing objects.
pub(crate) fn verify_imported_run_log(
    published: &Recipe,
    expected: &Recipe,
    evidence: RunEvidence<'_>,
    limits: &Limits,
    length: u128,
    recipe_error: &'static str,
    mut fetch: impl FnMut(Hash, usize) -> Result<Vec<u8>>,
) -> Result<()> {
    let mut sizes = HashMap::new();
    let canonical = commit_run_log(expected.clone(), evidence, limits, |id, bytes| {
        sizes.insert(id, bytes.len());
        Ok(())
    })?;
    if *published != canonical {
        return Err(Error::Invalid(recipe_error));
    }
    let max_bytes = u64::try_from(length).map_err(|_| Error::Limit("run log output"))?;
    verify_run_log(published, expected, evidence, limits, max_bytes, |id| {
        let size = sizes
            .get(&id)
            .ok_or(Error::Invalid("run log index child"))?;
        fetch(id, *size)
    })
}

/// Verify content addresses and expand an ordered byte stream into a bounded
/// sink. Use [verify_run_log] to bind those bytes to a Recipe and execution.
pub fn read_run_log(
    root: Hash,
    limits: &Limits,
    max_bytes: u64,
    fetch: impl FnMut(Hash) -> Result<Vec<u8>>,
    mut output: impl Write,
) -> Result<()> {
    expand_run_log(root, limits, max_bytes, fetch, |bytes| {
        output.write_all(bytes)?;
        Ok(())
    })
}

fn expand_run_log(
    root: Hash,
    limits: &Limits,
    max_bytes: u64,
    mut fetch: impl FnMut(Hash) -> Result<Vec<u8>>,
    mut append: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    limits.validate()?;
    let mut pending = vec![(root, 0)];
    let mut remaining = max_bytes;
    while let Some((hash, depth)) = pending.pop() {
        let record = fetch(hash)?;
        if depth > 64 || recipe_input_hash(&record, limits)? != hash {
            return Err(Error::Invalid("run log index digest or depth"));
        }
        match record.as_slice() {
            [1, 0, 0, bytes @ ..] if !bytes.is_empty() && depth > 0 => {
                remaining = remaining
                    .checked_sub(bytes.len() as u64)
                    .ok_or(Error::Limit("run log output"))?;
                append(bytes)?;
            }
            [1, 0, 1, children @ ..] => {
                let mut reader = Reader::new(children);
                let count = VarU64::decode(&mut reader)?.0;
                if !(1..=1024).contains(&count) || reader.remaining() as u64 != count * 32 {
                    return Err(Error::Invalid("run log index children"));
                }
                let start = pending.len();
                for _ in 0..count {
                    pending.push((Hash::decode(&mut reader)?, depth + 1));
                }
                pending[start..].reverse();
            }
            _ => return Err(Error::Invalid("run log record")),
        }
    }
    Ok(())
}

fn index(children: &[Hash]) -> Vec<u8> {
    let mut bytes = vec![1, 0, 1];
    VarU64(children.len() as u64).encode(&mut bytes);
    for digest in children {
        digest.encode(&mut bytes);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, io::Cursor};

    fn recipe(origin: Origin) -> Recipe {
        Recipe {
            method: "test".into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "none".into(),
            settings: Vec::new(),
            seed: [0; 32],
            contributor: origin,
        }
    }

    #[test]
    fn run_log_reader_rejects_an_empty_addressed_root() {
        let limits = Limits::default();
        let empty = vec![1, 0, 1, 0];
        let root = recipe_input_hash(&empty, &limits).unwrap();
        assert!(read_run_log(root, &limits, 0, |_| Ok(empty.clone()), std::io::sink()).is_err());
    }

    #[test]
    fn bounded_index_reconstructs_order_through_multiple_levels() {
        let limits = Limits {
            ref_bytes: 68,
            ..Limits::default()
        };
        let data = (0u16..725).flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let mut objects = BTreeMap::new();
        let root = write_index(Cursor::new(&data), &limits, |digest, bytes| {
            assert!(bytes.len() as u128 <= limits.ref_bytes);
            objects.insert(digest, bytes.to_vec());
            Ok(())
        })
        .unwrap();
        let mut rebuilt = Vec::new();
        let fetch = |hash| Ok(objects[&hash].clone());
        read_run_log(root, &limits, data.len() as u64, fetch, &mut rebuilt).unwrap();
        assert_eq!(rebuilt, data);
        assert!(
            read_run_log(root, &limits, data.len() as u64 - 1, fetch, std::io::sink()).is_err()
        );
        assert!(
            read_run_log(
                root,
                &limits,
                u64::MAX,
                |_| Ok(vec![1, 0, 1, 0]),
                std::io::sink()
            )
            .is_err()
        );
    }

    #[test]
    fn archive_extent_matches_leaf_and_fanout_boundaries() {
        struct Short<R>(R);
        impl<R: Read> Read for Short<R> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let count = output.len().min(23);
                self.0.read(&mut output[..count])
            }
        }

        for (reference, fanout) in [(68u128, 2u128), (101, 3), (33_000, 1024), (1 << 21, 1024)] {
            let limits = Limits {
                ref_bytes: reference,
                ..Limits::default()
            };
            let leaf = reference.min(1 << 20) - 3;
            let lengths = [0, 1, 2, leaf - 1, leaf, leaf + 1];
            for length in lengths.into_iter().chain(
                (reference < 1 << 20)
                    .then_some((fanout - 1)..=(fanout + 1))
                    .into_iter()
                    .flatten()
                    .map(|n| n * leaf),
            ) {
                let stream = || io::repeat(7).take(length as u64);
                let mut emitted = Vec::new();
                let root = write_index(stream(), &limits, |id, record| {
                    assert!(record.len() as u128 <= reference);
                    emitted.push((id, record.len() as u128));
                    Ok(())
                })
                .unwrap();
                let bytes = emitted.iter().map(|(_, size)| size).sum();
                assert_eq!(
                    crate::script_log_extent(length, &limits).unwrap(),
                    (bytes, emitted.len() as u128),
                    "{length}, {reference}"
                );
                let mut replayed = Vec::new();
                let replay_root = write_index(Short(stream()), &limits, |id, record| {
                    replayed.push((id, record.len() as u128));
                    Ok(())
                })
                .unwrap();
                assert_eq!(replay_root, root);
                assert_eq!(replayed, emitted);
            }
        }
        assert!(matches!(
            crate::script_log_extent(u128::MAX, &Limits::default()),
            Err(Error::Limit("script log extent"))
        ));
    }

    #[test]
    fn authenticates_the_complete_order_before_archiving() {
        let model = "test/model";
        let expected = ["r1".to_owned(), "r2".to_owned()];
        let evidence = || RunEvidence::Model {
            model_id: model,
            requests: &expected,
        };
        let model_recipe = |requests| {
            recipe(Origin::Model {
                model_id: model.into(),
                requests,
            })
        };
        let limits = Limits::default();
        for list in [vec![], vec!["r1".into()], vec!["r2".into(), "r1".into()]] {
            let result = commit_run_log(model_recipe(list), evidence(), &limits, |_, _| {
                panic!("an unverified run reached the archive")
            });
            assert!(result.is_err());
        }

        let mut input = model_recipe(expected.to_vec());
        input.settings = b"private settings".to_vec();
        let mut objects = BTreeMap::new();
        let indexed = commit_run_log(input.clone(), evidence(), &limits, |hash, bytes| {
            objects.insert(hash, bytes.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            indexed.contributor,
            model_recipe(vec!["r1".into()]).contributor
        );
        let mut reconstructed = Vec::new();
        read_run_log(
            indexed.settings.try_into().unwrap(),
            &limits,
            u64::MAX,
            |hash| Ok(objects[&hash].clone()),
            &mut reconstructed,
        )
        .unwrap();
        assert_eq!(reconstructed, public_records(&mut input, &limits).unwrap());
        assert!(reconstructed.ends_with(b"\x02r1\x02r2"));
        assert!(
            !reconstructed
                .windows(16)
                .any(|window| window == b"private settings")
        );
    }

    #[test]
    fn run_log_verification_binds_independently_encoded_public_records_to_execution() {
        use nacre_codec::h;
        use nacre_edit::{DataRef, Probe};

        let requests = ["r1".to_owned(), "r2".to_owned()];
        let model = "owner/model";
        let evidence = || RunEvidence::Model {
            model_id: model,
            requests: &requests,
        };
        let mut expected = recipe(Origin::Model {
            model_id: model.into(),
            requests: requests.to_vec(),
        });
        expected.seed = [42; 32];
        expected.settings = b"abc".to_vec();
        expected.probes = vec![
            Probe {
                name: "p".into(),
                config: Vec::new(),
                result_hash: [1; 32],
            },
            Probe {
                name: "p2".into(),
                config: b"x".to_vec(),
                result_hash: [2; 32],
            },
        ];
        expected.data = vec![
            DataRef {
                content_hash: [3; 32],
                license: "MIT".into(),
                locator: None,
            },
            DataRef {
                content_hash: [4; 32],
                license: "CC0-1.0".into(),
                locator: None,
            },
        ];

        let first_config = h(HashContext::RecipeInput, b"\x01\x00\x00");
        let mut records = b"\x01\x00\x04test\x04none".to_vec();
        records.extend([42; 32]);
        records.extend(h(HashContext::RecipeInput, b"\x01\x00\x03abc"));
        records.extend(b"\x02\x01p");
        records.extend(first_config);
        records.extend([1; 32]);
        records.extend(b"\x02p2");
        records.extend(h(HashContext::RecipeInput, b"\x01\x00\x01x"));
        records.extend([2; 32]);
        records.push(2);
        records.extend([3; 32]);
        records.extend(b"\x03MIT");
        records.extend([4; 32]);
        records.extend(b"\x07CC0-1.0\x01\x0bowner/model\x02\x02r1\x02r2");

        let limits = Limits::default();
        for payload in [
            &records[..],
            b"arbitrary addressed bytes",
            &records[..records.len() - 3],
        ] {
            let mut objects = BTreeMap::new();
            let hash_object = |object: &[u8]| recipe_input_hash(object, &limits).unwrap();
            let mut root = vec![1, 0, 1, 2];
            let (left, right) = payload.split_at(5);
            for portion in [left, right] {
                let mut leaf = vec![1, 0, 0];
                leaf.extend_from_slice(portion);
                let hash = hash_object(&leaf);
                objects.insert(hash, leaf);
                root.extend(hash);
            }
            let root_hash = hash_object(&root);
            objects.insert(root_hash, root);
            let mut published = Recipe {
                method: "log/nacre-run-v1".into(),
                settings: root_hash.to_vec(),
                probes: vec![Probe {
                    config: first_config.to_vec(),
                    ..expected.probes[0].clone()
                }],
                data: vec![expected.data[0].clone()],
                contributor: Origin::Model {
                    model_id: model.into(),
                    requests: vec![requests[0].clone()],
                },
                ..expected.clone()
            };
            let fetch = |hash| {
                objects
                    .get(&hash)
                    .cloned()
                    .ok_or(Error::Invalid("missing fixture object"))
            };
            let verify = |recipe: &Recipe, evidence: RunEvidence<'_>| {
                verify_run_log(
                    recipe,
                    &expected,
                    evidence,
                    &limits,
                    records.len() as u64,
                    fetch,
                )
            };
            assert_eq!(verify(&published, evidence()).is_ok(), payload == records);
            assert!(
                verify(
                    &published,
                    RunEvidence::Model {
                        model_id: model,
                        requests: &requests[..1]
                    }
                )
                .is_err()
            );
            published.seed = [43; 32];
            assert!(verify(&published, evidence()).is_err());
        }
    }

    #[test]
    fn an_unassisted_script_keeps_its_builder() {
        let origin = Origin::Script {
            builder_id: "fixture-builder".into(),
        };
        let limits = Limits::default();
        let indexed = commit_run_log(
            recipe(origin.clone()),
            RunEvidence::Script {
                builder_id: "fixture-builder",
            },
            &limits,
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(indexed.contributor, origin);
        assert!(
            commit_run_log(
                recipe(origin),
                RunEvidence::Model {
                    model_id: "test/model",
                    requests: &["r1".into()],
                },
                &limits,
                |_, _| panic!("unverified origin")
            )
            .is_err()
        );
    }
}
