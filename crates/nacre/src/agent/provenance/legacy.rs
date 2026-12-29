//! Stream the original inventory into private scratch while preserving its
//! canonical checkpoint digest. Existing checkpoints need no reapproval.
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::File,
    io::{BufReader, Read, Seek, Write},
};

use nacre_codec::Hash;
use serde::{
    Deserializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};

use super::{
    Coverage, History, HistoryCheckpoint, Review, VerifiedInventory, inventory, pages::Rows,
};
use crate::local::{
    agent::{Error, Result, Scheduler, storage},
    roots::Root,
};

const PARTITIONS: [&str; 7] = [
    "active", "retired", "proposed", "openings", "audit", "reserved", "excluded",
];

pub(in crate::local::agent) struct LegacyInventory {
    reviews: BTreeMap<String, Review>,
    catalog_revision: Hash,
    opening_checkpoint: Hash,
    partitions: [Partition; 7],
}

struct Partition {
    file: File,
    count: u64,
}

struct HistorySeed<'a> {
    config: &'a Root,
    scratch_error: &'a Cell<Option<Error>>,
}

impl<'de> DeserializeSeed<'de> for HistorySeed<'_> {
    type Value = (Hash, Hash, [Partition; 7]);

    fn deserialize<D: Deserializer<'de>>(
        self,
        input: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        input.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for HistorySeed<'_> {
    type Value = <Self as DeserializeSeed<'de>>::Value;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("the catalog and seven history partitions")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut revision = None;
        let mut opening = None;
        let mut partitions = [const { None }; 7];
        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "catalog_revision" if revision.is_none() => revision = Some(map.next_value()?),
                "opening_checkpoint" if opening.is_none() => opening = Some(map.next_value()?),
                name => {
                    let index = PARTITIONS
                        .iter()
                        .position(|&partition| partition == name)
                        .ok_or_else(|| de::Error::custom("unexpected history field"))?;
                    if partitions[index].is_some() {
                        return Err(de::Error::custom("repeated history partition"));
                    }
                    partitions[index] = Some(map.next_value_seed(PartitionSeed {
                        config: self.config,
                        scratch_error: self.scratch_error,
                    })?);
                }
            }
        }
        let [
            Some(active),
            Some(retired),
            Some(proposed),
            Some(openings),
            Some(audit),
            Some(reserved),
            Some(excluded),
        ] = partitions
        else {
            return Err(de::Error::custom("missing history partition"));
        };
        Ok((
            revision.ok_or_else(|| de::Error::missing_field("catalog_revision"))?,
            opening.ok_or_else(|| de::Error::missing_field("opening_checkpoint"))?,
            [
                active, retired, proposed, openings, audit, reserved, excluded,
            ],
        ))
    }
}

struct PartitionSeed<'a> {
    config: &'a Root,
    scratch_error: &'a Cell<Option<Error>>,
}

impl PartitionSeed<'_> {
    fn scratch_failure<E: de::Error>(&self, error: Error) -> E {
        self.scratch_error.set(Some(error));
        E::custom("history scratch storage unavailable")
    }
}

impl<'de> DeserializeSeed<'de> for PartitionSeed<'_> {
    type Value = Partition;

    fn deserialize<D: Deserializer<'de>>(
        self,
        input: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        input.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for PartitionSeed<'_> {
    type Value = Partition;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a history partition")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Partition, A::Error> {
        let scheduler = Scheduler(self.config);
        let mut file = scheduler
            .write_scratch(|mut space| {
                space.charge_file(0)?;
                Ok(storage::scratch(self.config)?)
            })
            .map_err(|error| self.scratch_failure(error))?;
        let mut offset = 0u64;
        let mut count = 0u64;
        while let Some(row) = seq.next_element::<History>()? {
            let mut bytes = serde_json::to_vec(&row).map_err(de::Error::custom)?;
            bytes.push(b'\n');
            scheduler
                .write_scratch(|mut space| {
                    space.charge_scratch_write(&file, offset, bytes.len())?;
                    Ok(file.write_all(&bytes)?)
                })
                .map_err(|error| self.scratch_failure(error))?;
            offset = offset
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| de::Error::custom("partition size overflow"))?;
            count = count
                .checked_add(1)
                .ok_or_else(|| de::Error::custom("partition count overflow"))?;
        }
        Ok(Partition { file, count })
    }
}

impl LegacyInventory {
    pub(in crate::local::agent) fn read(
        config: &Root,
        file: impl Read,
        reviews: &BTreeSet<&str>,
    ) -> Result<Self> {
        let scratch_error = Cell::new(None);
        let inventory = inventory::read(
            file,
            inventory::Publication {
                reviews,
                history: HistorySeed {
                    config,
                    scratch_error: &scratch_error,
                },
            },
        )
        .map_err(|error| {
            if cfg!(windows) {
                scratch_error.get().unwrap_or(error)
            } else {
                error
            }
        })?;
        if inventory.version != 2 {
            return Err(Error::Provenance);
        }
        let (catalog_revision, opening_checkpoint, partitions) = inventory.history;
        Ok(Self {
            reviews: inventory.reviews,
            catalog_revision,
            opening_checkpoint,
            partitions,
        })
    }

    pub(in crate::local::agent) fn verify<'a>(
        &'a self,
        config: &'a Root,
        expected: &HistoryCheckpoint,
        encode: &impl Fn(&str) -> Result<Vec<u32>>,
    ) -> Result<VerifiedInventory<'a>> {
        let [
            active,
            retired,
            proposed,
            openings,
            audit,
            reserved,
            excluded,
        ] = self.partitions.each_ref().map(|partition| partition.count);
        let counts = Coverage {
            active,
            retired,
            proposed,
            openings,
            audit,
            reserved,
            excluded,
        };
        if expected.version != 1
            || self.catalog_revision == [0; 32]
            || self.catalog_revision != expected.catalog_revision
            || self.opening_checkpoint == [0; 32]
            || self.opening_checkpoint != expected.opening_checkpoint
            || counts != expected.counts
        {
            return Err(Error::Provenance);
        }

        // Match the exact compact JSON of the previous typed HistoryIndex.
        let mut hash = blake3::Hasher::new();
        hash.update(b"{\"catalog_revision\":");
        serde_json::to_writer(&mut hash, &self.catalog_revision).map_err(|_| Error::Storage)?;
        hash.update(b",\"opening_checkpoint\":");
        serde_json::to_writer(&mut hash, &self.opening_checkpoint).map_err(|_| Error::Storage)?;
        for (name, partition) in PARTITIONS.iter().zip(&self.partitions) {
            hash.update(b",\"").update(name.as_bytes()).update(b"\":[");
            let mut first = true;
            partition.visit(|row| {
                row.original.verify(encode)?;
                row.rendered.verify(encode)?;
                if !first {
                    hash.update(b",");
                }
                first = false;
                serde_json::to_writer(&mut hash, row).map_err(|_| Error::Storage)
            })?;
            hash.update(b"]");
        }
        hash.update(b"}");
        if *hash.finalize().as_bytes() != expected.index_digest {
            return Err(Error::Provenance);
        }
        Ok(VerifiedInventory {
            reviews: &self.reviews,
            catalog_revision: self.catalog_revision,
            opening_checkpoint: self.opening_checkpoint,
            history: Rows::LegacySpool {
                inventory: self,
                config,
            },
        })
    }

    pub(super) fn comparable_count(&self) -> u64 {
        self.partitions[..4]
            .iter()
            .map(|partition| partition.count)
            .fold(0, u64::saturating_add)
    }

    pub(super) fn visit(
        &self,
        held_out: bool,
        mut row: impl FnMut(&History) -> Result<()>,
    ) -> Result<()> {
        let partitions = if held_out {
            &self.partitions[4..]
        } else {
            &self.partitions[..4]
        };
        partitions
            .iter()
            .try_for_each(|partition| partition.visit(&mut row))
    }
}

impl Partition {
    fn visit(&self, mut visit: impl FnMut(&History) -> Result<()>) -> Result<()> {
        let mut file = &self.file;
        file.rewind()?;
        let mut count = 0;
        for row in
            serde_json::Deserializer::from_reader(BufReader::new(file)).into_iter::<History>()
        {
            visit(&row.map_err(|_| Error::Storage)?)?;
            count += 1;
        }
        if count != self.count {
            return Err(Error::Storage);
        }
        Ok(())
    }
}
