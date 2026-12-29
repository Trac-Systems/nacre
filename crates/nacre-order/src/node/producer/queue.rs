//! Bounded, unordered intake for one ordinary template preview.

use super::*;
use nacre_rules::{
    admission::{RegistrationStart, check_registration_groups},
    capacity::ScaledLimit,
    trials::{TrainingVersion, decode_context_for},
};

// Include the queue nodes, parsed records and selection scratch per entry.
const ENTRY_BYTES: usize = 8 * size_of::<body::Registration<'_>>();
const ENTRIES: Failure = Failure::StagingCapacity("registration queue entries");
const BYTES: Failure = Failure::StagingCapacity("registration queue bytes");

pub(in crate::node) struct RegistrationQueue<'a> {
    records: BTreeSet<&'a [u8]>,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

pub(super) fn measure_memory() -> Result<u64> {
    #[cfg(test)]
    if let Some(value) = TEST_MEMORY.get() {
        return value.ok_or_else(|| Failure::Io(std::io::ErrorKind::NotFound.into()));
    }
    nacre_host::available_memory().map_err(Failure::Io)
}

#[cfg(test)]
thread_local! {
    pub(in crate::node) static TEST_MEMORY: std::cell::Cell<Option<Option<u64>>> = const {
        std::cell::Cell::new(None)
    };
}

/// Split an eighth of measured headroom between signed bytes and the
/// per-entry working set. Consensus limits still come from the parent.
pub(super) fn limits_for_memory(available: u64) -> (usize, usize) {
    let bytes = usize::try_from(available / 16).unwrap_or(usize::MAX);
    (bytes / ENTRY_BYTES, bytes)
}

impl<'a> RegistrationQueue<'a> {
    pub(in crate::node) fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            records: BTreeSet::new(),
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    pub(super) fn from_attempts(
        signed: impl IntoIterator<Item = &'a [u8]>,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<Self> {
        let mut queue = Self::new(max_entries, max_bytes);
        let mut entries_left = max_entries;
        let mut bytes_left = max_bytes;
        for record in signed {
            // Charge the raw stream before comparing any signed bytes.
            entries_left = entries_left.checked_sub(1).ok_or(ENTRIES)?;
            bytes_left = bytes_left.checked_sub(record.len()).ok_or(BYTES)?;
            queue.insert(record)?;
        }
        Ok(queue)
    }

    pub(in crate::node) fn insert(&mut self, signed: &'a [u8]) -> Result<bool> {
        if signed.len() > self.max_bytes {
            return Err(BYTES);
        }
        if self.records.contains(signed) {
            return Ok(false);
        }
        if self.records.len() == self.max_entries {
            return Err(ENTRIES);
        }
        if signed.len() > self.max_bytes - self.bytes {
            return Err(BYTES);
        }
        self.records.insert(signed);
        self.bytes += signed.len();
        Ok(true)
    }

    pub(in crate::node) fn select(
        &self,
        rules: &Rules,
        height: u64,
        starts: &BTreeMap<u64, RegistrationStart>,
    ) -> Result<Vec<body::Registration<'a>>> {
        let context = |signed: &[u8]| {
            Ok(decode_context_for(
                &mut Reader::new(signed),
                TrainingVersion::Prepared,
            )?)
        };
        let selected = self.select_for(rules, height, starts, context, |signed| {
            let mut reader = Reader::new(signed);
            let record = body::Registration::read(&mut reader, rules, starts)?;
            require(reader.remaining() == 0, "registration trailing bytes")?;
            Ok(record)
        })?;
        let candidates: Vec<_> = selected.iter().map(body::Registration::candidate).collect();
        check_registration_groups(rules.registrations, height, starts, &candidates)?;
        Ok(selected)
    }

    /// Select Commitment 8 records for a founding body under the same
    /// per-start bounds. Pledged enrollment checks the group limits again.
    pub(in crate::node) fn select_pledged(
        &self,
        rules: &Rules,
        height: u64,
        starts: &BTreeMap<u64, RegistrationStart>,
    ) -> Result<Vec<body::Registration<'a>>> {
        self.select_for(rules, height, starts, body::pledged_context, |signed| {
            let mut reader = Reader::new(signed);
            let record = body::Registration::read_pledged(&mut reader, rules, starts)?;
            require(reader.remaining() == 0, "registration trailing bytes")?;
            Ok(record)
        })
    }
    /// Select bounded v7 bytes for the contextual body parser. It reads the
    /// exact draft records under the same frozen starts used for enrollment.
    pub(super) fn select_active(
        &self,
        rules: &Rules,
        height: u64,
        starts: &BTreeMap<u64, RegistrationStart>,
    ) -> Result<Vec<&'a [u8]>> {
        let context = |signed: &[u8]| {
            Ok(decode_context_for(
                &mut Reader::new(signed),
                TrainingVersion::Active,
            )?)
        };
        self.select_for(rules, height, starts, context, Ok)
    }

    fn select_for<T>(
        &self,
        rules: &Rules,
        height: u64,
        starts: &BTreeMap<u64, RegistrationStart>,
        context: impl Fn(&[u8]) -> Result<nacre_rules::trials::TrainingContext>,
        mut prepare: impl FnMut(&'a [u8]) -> Result<T>,
    ) -> Result<Vec<T>> {
        let params = rules.registrations;
        let mut groups = BTreeMap::<_, (u64, u128)>::new();
        let mut selected = Vec::new();
        for &signed in &self.records {
            let context = context(signed)?;
            let Some(start) = starts
                .get(&context.start)
                .filter(|start| start.context == context && start.heights.registers(height))
            else {
                continue;
            };
            let exponent = start.frozen.registration;
            let bytes = signed.len() as u128;
            require(
                ScaledLimit::new(params.record_bytes, exponent).allows(bytes),
                "registration record bytes",
            )?;
            let record = prepare(signed)?;
            let group = groups.entry(context.start).or_default();
            let count = group.0 + 1;
            let bytes = group.1 + bytes;
            let group_bytes = bytes + u128::from(count.ilog2() / 7 + 1);
            if ScaledLimit::new(params.registrations, exponent).allows(u128::from(count))
                && ScaledLimit::new(params.group_bytes, exponent).allows(group_bytes)
            {
                *group = (count, bytes);
                selected.push(record);
            }
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::VarU64;
    use nacre_ledger::{AuthorityContent, Proof, Signer};
    use nacre_rules::{admission::CommitmentCore, trials::TrainingContext};

    #[test]
    fn pilot_template_measured_queue_boundaries() {
        let (entries, bytes) = limits_for_memory(64 * ENTRY_BYTES as u64);
        assert_eq!((entries, bytes), (4, 4 * ENTRY_BYTES));
        for count in [entries - 1, entries, entries + 1] {
            let attempted = std::iter::repeat_n(&b"x"[..], count);
            let result = RegistrationQueue::from_attempts(attempted, entries, bytes);
            if count > entries {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("registration queue entries"))
                ));
            } else {
                assert!(result.is_ok());
            }
        }
        let signed = vec![0; bytes + 1];
        for len in [bytes - 1, bytes, bytes + 1] {
            let result = RegistrationQueue::from_attempts([&signed[..len]], entries, bytes);
            if len > bytes {
                assert!(matches!(
                    result,
                    Err(Failure::StagingCapacity("registration queue bytes"))
                ));
            } else {
                assert!(result.is_ok());
            }
        }
        let (larger_entries, larger_bytes) = limits_for_memory(128 * ENTRY_BYTES as u64);
        assert_eq!((larger_entries, larger_bytes), (entries * 2, bytes * 2));
        assert!(
            RegistrationQueue::from_attempts([signed.as_slice()], larger_entries, larger_bytes)
                .is_ok()
        );
    }

    #[test]
    fn pilot_template_accepts_two_scaled_registration_groups() {
        let rules = Rules::new(&nacre_rules::ParameterTable::private_tiny()).unwrap();
        let starts: BTreeMap<_, _> = (1..=2)
            .map(|start| {
                let context = TrainingContext {
                    net: (1, 0),
                    anchor: [start as u8; 32],
                    start,
                    trial: 0,
                };
                let heights = rules.order.trials().opening(start).unwrap();
                let frozen = Exponents {
                    registration: 2,
                    ..Exponents::default()
                };
                (
                    start,
                    RegistrationStart {
                        context,
                        heights,
                        frozen,
                    },
                )
            })
            .collect();
        let group_bytes =
            ScaledLimit::new(rules.registrations.group_bytes, 2).charge_limit() as usize;
        assert_eq!(group_bytes, 64 << 20);
        assert!(starts.values().all(|start| start.heights.registers(2)));

        // Fill most of each group with framed declarations. Enrollment and
        // signature checks are covered by the signed preview fixture.
        const USE_BYTES: usize = 47;
        let uses = (group_bytes / 4 - 4096) / USE_BYTES;
        let mut declaration = 2u16.encode_to_vec();
        false.encode(&mut declaration);
        0u64.encode(&mut declaration); // Layout version.
        VarU64(0).encode(&mut declaration); // No structural changes.
        VarU64(uses as u64).encode(&mut declaration);
        for ordinal in 0..uses as u64 {
            declaration.push(0); // Read.
            declaration.extend(ordinal.to_be_bytes()); // Wire-sorted tensor ordinals.
            declaration.extend([1, 0, 0, 0, 0, 3]); // Present slot 0, rank 3.
            declaration.extend([0; 32]); // Coordinate pairs and expected version.
        }
        let authority = AuthorityContent {
            signer: Signer::Master,
            initial: None,
            proof: Proof::new(vec![]).unwrap(),
        }
        .to_nbe(rules.terms.authority_policy().caps)
        .unwrap();
        let mut records = Vec::new();
        for start in starts.values() {
            for index in 0..4 {
                let mut wire = CommitmentCore {
                    context: start.context,
                    rules: [0; 32],
                    pool: [0; 32],
                    author: [index; 32],
                    payer: [index; 32],
                    hidden: [0; 32],
                    bounty: None,
                    expected: None,
                    declaration: &declaration,
                    fee: 0,
                    stamp: 0,
                }
                .wire();
                wire.extend_from_slice(&authority);
                wire.push(0); // No sponsor.
                records.push(wire);
            }
        }
        let bytes: usize = records.iter().map(Vec::len).sum();
        assert!(bytes > 127 << 20);
        let attempted = || records.iter().map(Vec::as_slice);
        let (entries, signed_bytes) = limits_for_memory(1 << 30);
        assert!(matches!(
            RegistrationQueue::from_attempts(attempted(), entries, signed_bytes),
            Err(Failure::StagingCapacity("registration queue bytes"))
        ));
        let queue =
            RegistrationQueue::from_attempts(attempted(), records.len(), 2 * group_bytes).unwrap();
        let selected = queue.select(&rules, 2, &starts).unwrap();
        for start in starts.keys() {
            assert_eq!(
                selected
                    .iter()
                    .filter(|record| record.parsed.context.start == *start)
                    .count(),
                4
            );
        }
    }
}
