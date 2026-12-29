use std::{num::NonZeroUsize, time::Instant};

use nacre_codec::{Decode, Encode, Hash, HashContext, Reader, h};
use nacre_order::{DelayProof, DrawInput, OrderParameters};
use nacre_randomx::{Cache, Dataset, Vm};
use serde_json::json;

use crate::{Result, hex, measure};

// The pinned known-answer fixtures are complete version 6 headers.
const HEADERS: [(&[u8], &str, &str); 2] = [
    (
        include_bytes!("../../nacre-order/tests/fixtures/work-unsigned.nbe"),
        "0ea8ce8c82b4590f82f75abcd1728b1c68ee00142ba6761024ca53f051c9e6ea",
        "a21633244c9e3c33e9a2d5e4039741d2144b6c05387f564170463952299a7624",
    ),
    (
        include_bytes!("../../nacre-order/tests/fixtures/work-signed.nbe"),
        "b415ba249fd9e10b029a78621347cf82a62c9b9fa7bfdae6c06cc098a6f7f3b5",
        "b2a2febf8491d4bcb5214c520ece911027ccf3167e8128e4d4dd815cca12777f",
    ),
];

pub fn headers(hashes: usize, dataset_workers: NonZeroUsize) -> Result<()> {
    if hashes < HEADERS.len() {
        return Err("header timing requires at least two hashes per mode".into());
    }
    let (_, key) = header_fixture(HEADERS[0])?;
    for fixture in HEADERS {
        let (_, genesis) = header_fixture(fixture)?;
        if genesis != key {
            return Err("header fixture genesis differs".into());
        }
    }
    let (cache, _) = measure("header_cache", || {
        Ok((Cache::new(&key)?, json!({"key": hex(&key)})))
    })?;
    let (mut light, _) = measure("header_vm", || {
        Ok((Vm::light(&cache)?, json!({"mode": "light"})))
    })?;
    let light_outputs = header_pass("light", &mut light, hashes, None)?;
    drop(light);
    let (dataset, _) = measure("header_dataset", || {
        Ok((
            Dataset::new(&cache, dataset_workers)?,
            json!({"workers": dataset_workers.get()}),
        ))
    })?;
    let (mut full, _) = measure("header_vm", || {
        Ok((Vm::full(&dataset)?, json!({"mode": "full"})))
    })?;
    header_pass("full", &mut full, hashes, Some(&light_outputs))?;
    Ok(())
}

fn header_pass(
    mode: &str,
    vm: &mut Vm<'_>,
    hashes: usize,
    light: Option<&[Hash; HEADERS.len()]>,
) -> Result<[Hash; HEADERS.len()]> {
    let mut expected = [[0; 32]; HEADERS.len()];
    for (slot, (_, expected_hex, _)) in expected.iter_mut().zip(HEADERS) {
        if expected_hex.len() != 2 * slot.len() {
            return Err("invalid RandomX known-answer length".into());
        }
        for (byte, pair) in slot
            .iter_mut()
            .zip(expected_hex.as_bytes().as_chunks::<2>().0)
        {
            *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
        }
    }
    let (outputs, _) = measure("header_hashing", || {
        let start = Instant::now();
        let mut outputs = [[0; 32]; HEADERS.len()];
        for (index, (wire, _, _)) in HEADERS.iter().cycle().take(hashes).enumerate() {
            let fixture = index % HEADERS.len();
            let hash = vm.hash(wire)?;
            if hash != expected[fixture] || light.is_some_and(|outputs| hash != outputs[fixture]) {
                return Err(format!(
                    "{mode} RandomX output differs at header {index}: {} vs {}",
                    hex(&hash),
                    hex(&expected[fixture])
                )
                .into());
            }
            outputs[fixture] = hash;
        }
        let seconds = start.elapsed().as_secs_f64();
        let lengths = HEADERS.map(|(wire, _, _)| wire.len());
        Ok((
            outputs,
            json!({
                "mode": mode, "hashes": hashes, "header_bytes": lengths, "hash_workers": 1,
                "hashes_per_second": hashes as f64 / seconds, "outputs": outputs.each_ref().map(hex),
                "matched_light": light.is_some(), "matched_known_answers": true,
            }),
        ))
    })?;
    Ok(outputs)
}

pub fn delay(segments: Option<u64>, steps: Option<u64>) -> Result<()> {
    let table = OrderParameters::default();
    let (default_segments, default_steps) = DelayProof::dimensions(&table);
    let table = table.with_values(&[
        (
            6,
            "Segments",
            u128::from(segments.unwrap_or(default_segments as u64)),
        ),
        (6, "Steps", u128::from(steps.unwrap_or(default_steps))),
    ])?;
    let (segments, steps) = DelayProof::dimensions(&table);
    let input = draw_input()?;
    let (generated, _) = measure("delay_generate", || {
        let generated = DelayProof::generate(&input, &table)?;
        let seed = hex(&generated.1.hash());
        Ok((
            generated,
            json!({
                "parameters": hex(&table.hash()), "draw_input": hex(&input.hash()),
                "segments": segments, "steps_per_segment": steps, "serial_steps": segments as u64 * steps,
                "seed": seed,
            }),
        ))
    })?;
    let (proof, seed) = generated;
    let wire = proof.encode_to_vec();
    let decoded = DelayProof::decode_with(&wire, &table)?;
    measure("delay_verify", || {
        let checked = decoded.verify(&input, &table)?;
        if checked != seed {
            return Err("verified delay output differs from generation".into());
        }
        Ok((
            (),
            json!({
                "segments_checked": segments, "steps_per_segment": steps, "serial_steps": segments as u64 * steps,
                "proof_bytes": wire.len(), "seed": hex(&checked.hash()),
            }),
        ))
    })?;
    Ok(())
}

fn draw_input() -> Result<DrawInput> {
    Ok(header_fixture(HEADERS[0])?.0)
}

fn header_fixture((wire, _, expected_id): (&[u8], &str, &str)) -> Result<(DrawInput, Hash)> {
    // The pinned ID verifies the complete wire bytes. Only the v6 prefix
    // supplies benchmark inputs, independent of the current header schema.
    let block_id = h(HashContext::BlockHeader, wire);
    let mut prefix = Reader::new(wire);
    if u16::decode(&mut prefix)? != 6 || hex(&block_id) != expected_id {
        return Err("v6 header fixture differs".into());
    }
    let network = u32::decode(&mut prefix)?;
    let fork = u32::decode(&mut prefix)?;
    let genesis = Hash::decode(&mut prefix)?;
    let s = u64::decode(&mut prefix)?;
    Ok((
        DrawInput {
            network,
            fork,
            s,
            block_id,
        },
        genesis,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pilot_timing_complete_headers_match_in_light_and_full_mode() -> Result<()> {
        headers(2, NonZeroUsize::new(4).unwrap())
    }

    #[test]
    fn pilot_timing_delay_checks_every_segment() -> Result<()> {
        delay(Some(4), Some(32))?;
        let table = OrderParameters::private_tiny();
        let input = draw_input()?;
        let (proof, _) = DelayProof::generate(&input, &table)?;
        let mut ends = proof.ends().to_vec();
        ends.last_mut().unwrap()[31] ^= 1;
        let corrupt = DelayProof::new(ends, &table)?;
        assert!(corrupt.verify(&input, &table).is_err());
        let truncated = &proof.ends()[..proof.ends().len() - 1];
        assert!(DelayProof::new(truncated.to_vec(), &table).is_err());
        Ok(())
    }
}
