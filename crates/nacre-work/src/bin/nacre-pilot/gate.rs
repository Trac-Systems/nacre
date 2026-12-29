//! Local, one-payload trials. Only a passing candidate changes the pinned parent.
#[cfg(unix)]
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nacre_edit::{
    AdmissionLocks, ApplicationMeasurement, Candidate, EditPayload, Error, Limits, Prefix,
    TrialContext,
};
use nacre_model::Profile;
use nacre_scorer::{QuantizationMeasurement, Scorer, Sequence};
use nacre_store::{Hash, Manifest, Patch, PinnedVersion, Point, Release, Store};

use super::Result;
use super::score::{Paired, Scores};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, Name};

struct Scratch {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(windows)]
    directory: Option<Directory>,
}

impl Scratch {
    fn new() -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self::in_directory(&std::env::temp_dir(), || {
            format!(
                "nacre-pilot-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )
        })
    }

    fn in_directory(
        root: &std::path::Path,
        mut name: impl FnMut() -> String,
    ) -> std::io::Result<Self> {
        #[cfg(windows)]
        let parent = Directory::open(root)?;
        loop {
            let name = name();
            let path = root.join(&name);
            #[cfg(unix)]
            let created = fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .and_then(|()| {
                    let meta = fs::symlink_metadata(&path)?;
                    Ok(Self {
                        path,
                        identity: (meta.dev(), meta.ino()),
                    })
                });
            #[cfg(windows)]
            let created = parent
                .create_private_child(&Name::text(&name)?)
                .map(|directory| Self {
                    path,
                    directory: Some(directory),
                });
            match created {
                Ok(scratch) => return Ok(scratch),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(unix)]
    fn remove(&mut self) -> std::io::Result<()> {
        let meta = fs::symlink_metadata(&self.path)?;
        if !meta.is_dir() || (meta.dev(), meta.ino()) != self.identity {
            return Err(std::io::Error::other("trial directory changed"));
        }
        fs::remove_dir_all(&self.path)
    }

    #[cfg(windows)]
    fn remove(&mut self) -> std::io::Result<()> {
        use nacre_host::publish::{Entry, remove_entry};

        fn clear(directory: &Directory) -> std::io::Result<()> {
            directory.entries(|entry| {
                let name = Name::native(&entry.name)?;
                if directory.verify_name(&name, entry.identity)?.directory {
                    let child = directory.open_child(&name)?;
                    if child.identity() != entry.identity {
                        return Err(std::io::Error::other("trial directory changed"));
                    }
                    clear(&child)?;
                }
                remove_entry(Entry::open(directory, &entry.name, entry.identity)?)
            })
        }

        let directory = self.directory.take().expect("live trial directory");
        let parent = Directory::open(self.path.parent().expect("trial parent"))?;
        let name = self.path.file_name().expect("trial directory name");
        let identity = directory.identity();
        clear(&directory)?;
        drop(directory);
        remove_entry(Entry::open(&parent, name, identity)?)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = self.remove() {
            eprintln!("could not remove {} ({e})", self.path.display());
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Comparison {
    pub candidate: Hash,
    pub candidate_sum: u64,
    pub paired: Paired,
    pub accepted: bool,
}

#[derive(Default)]
pub struct GateMeasurement {
    pub input_validation: Duration,
    pub registration_preflight: Duration,
    pub application: ApplicationMeasurement,
    pub overlay_bytes: u128,
    pub quantization: QuantizationMeasurement,
    pub scoring: Duration,
}

pub struct Gate {
    parent: PinnedVersion,
    scorer: Scorer,
    panel: Vec<Sequence>,
    scores: Scores,
    _scratch: Scratch,
}

impl Gate {
    pub fn new(panel: Vec<Sequence>) -> Result<(Self, Duration)> {
        Self::in_scratch(panel, Scratch::new()?)
    }

    fn in_scratch(panel: Vec<Sequence>, scratch: Scratch) -> Result<(Self, Duration)> {
        let store = Store::open(&scratch.path)?;
        let zero = Manifest::genesis(Profile::NacreTiny)?;
        let model = store.put_manifest(&zero)?;
        // Private local identifiers only. No current pointer or publication.
        let release = Release::new(42, 0, model, Point { height: 0, model })?;
        let parent = store.pin(&release, |_| Ok(()))?;
        let start = Instant::now();
        let scorer = Scorer::from_pinned(&parent)?;
        let scores = Scores::measure(&scorer, &panel)?;
        let elapsed = start.elapsed();
        Ok((
            Self {
                parent,
                scorer,
                panel,
                scores,
                _scratch: scratch,
            },
            elapsed,
        ))
    }

    pub fn parent(&self) -> &PinnedVersion {
        &self.parent
    }

    pub fn sum(&self) -> u64 {
        self.scores.sum
    }

    fn stage(
        &self,
        bytes: &[u8],
        measurement: &mut GateMeasurement,
    ) -> nacre_edit::Result<(Prefix, Candidate)> {
        let limits = Limits::default();
        let started = Instant::now();
        let decoded = EditPayload::decode(bytes, &limits);
        measurement.input_validation = started.elapsed();
        let payload = decoded?;
        let anchor = *self.parent.release();
        // Fresh local version here, so later rounds may update the same cells.
        let start = anchor.point.height + 1;
        let context = TrialContext {
            anchor,
            rules: [0; 32],
            start,
            trial: 0,
            first_inclusion: start + 1,
            last_inclusion: start + 1,
        };
        let started = Instant::now();
        let declaration = payload.declaration(anchor.point.height, &limits)?;
        if !declaration.changes.is_empty() {
            return Err(Error::Invalid("fixture has fixed layout"));
        }
        let checked = declaration.check(&self.parent, context, &limits)?;
        // Enforce the zero-layer precondition of score::Scores::measure.
        if checked.accesses().iter().any(|a| {
            !matches!(
                a.binding.name.as_str(),
                "embed_tokens.weight" | "lm_head.weight" | "norm.weight"
            )
        }) {
            return Err(Error::Invalid("outside tiny fixture owners"));
        }
        let admitted = AdmissionLocks::new(context, limits)?
            .admit(checked)?
            .ok_or(Error::Invalid("admission"))?;
        measurement.registration_preflight = started.elapsed();
        let prefix = Prefix::new(
            &self.parent,
            context,
            context.first_inclusion,
            limits,
            self.parent.manifest().stats().parameters,
        )?;
        let candidate = prefix.apply(&admitted, &payload)?;
        Ok((prefix, candidate))
    }

    /// Reject malformed edits without changing the baseline. Propagate
    /// local I/O, allocation and scorer failures instead of counting a loss.
    pub fn consider(&mut self, bytes: &[u8]) -> Result<(Option<Comparison>, GateMeasurement)> {
        let mut measurement = GateMeasurement::default();
        let (mut prefix, candidate) = match self.stage(bytes, &mut measurement) {
            Ok(staged) => staged,
            Err(Error::Encoding(nacre_codec::Error::AllocationFailed)) => {
                return Err(nacre_codec::Error::AllocationFailed.into());
            }
            Err(
                Error::Invalid(_)
                | Error::Stale(_)
                | Error::Limit(_)
                | Error::Encoding(_)
                | Error::Store(nacre_store::Error::Invalid(_) | nacre_store::Error::Limit(_)),
            ) => {
                return Ok((None, measurement));
            }
            Err(e) => return Err(e.into()),
        };
        measurement.application = candidate.measurement();
        measurement.overlay_bytes = candidate.retained_overlay_bytes();
        let store = self.parent.store();
        for field in candidate.fields().values() {
            store.put_field(field)?;
        }
        let model = candidate.manifest().model_hash();
        let source = *self.parent.release();
        let target = Release {
            point: Point {
                height: prefix.inclusion_height(),
                model,
            },
            block_id: model,
            ..source
        };
        let patch = Patch::build(
            source,
            target,
            self.parent.manifest(),
            candidate.manifest().clone(),
        )?;
        let verified = patch.verify(self.parent.manifest(), |_, _| Ok(()))?;
        let (weights, quantization) = self
            .scorer
            .quantized_weights()
            .requantize_measured(store, &verified)?;
        measurement.quantization = quantization;
        let scorer = Scorer::from_quantized(weights);
        let start = Instant::now();
        let scores = Scores::measure(&scorer, &self.panel)?;
        measurement.scoring = start.elapsed();
        let paired = self.scores.paired(&scores)?;
        let comparison = Comparison {
            candidate: model,
            candidate_sum: scores.sum,
            paired,
            accepted: paired.passes(),
        };
        if comparison.accepted {
            prefix.accept(candidate, paired.gain)?;
            store.put_manifest(prefix.manifest())?;
            self.parent = store.pin(&target, |_| Ok(()))?;
            self.scorer = scorer;
            self.scores = scores;
        }
        Ok((Some(comparison), measurement))
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, sync::mpsc, thread};

    use super::{Gate, Scratch};

    #[test]
    fn win_pilot_scratch_collision_interruption_and_concurrent_trials() {
        let root = Scratch::new().unwrap();
        let occupied = Scratch::in_directory(&root.path, || "occupied".into()).unwrap();
        let marker = occupied.path.join("marker");
        fs::write(&marker, b"existing trial").unwrap();

        let acquire = |name: &str| {
            let mut candidates = ["occupied", name].into_iter();
            Scratch::in_directory(&root.path, || candidates.next().unwrap().into()).unwrap()
        };
        let cancelled = acquire("cancelled");
        let completed = acquire("completed");
        let cancelled_path = cancelled.path.clone();
        let completed_path = completed.path.clone();
        let (first_ready, second_wait) = mpsc::channel();
        let (second_ready, first_wait) = mpsc::channel();
        let run = |scratch,
                   cancel,
                   ready: mpsc::Sender<()>,
                   peer: mpsc::Receiver<()>|
         -> super::Result<_> {
            let (_, panel) = crate::fixture::generate(7, 1, 256)?;
            let (gate, _) = Gate::in_scratch(panel, scratch)?;
            // Both stores and scorer pins are live when interruption arrives.
            ready.send(())?;
            peer.recv()?;
            if cancel {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
            }
            Ok((gate.parent().manifest().model_hash(), gate.sum()))
        };
        let (model, sum) = thread::scope(|scope| {
            let first = scope.spawn(|| {
                let error = run(cancelled, true, first_ready, first_wait).unwrap_err();
                assert!(matches!(
                    error.downcast_ref::<std::io::Error>(),
                    Some(error) if error.kind() == std::io::ErrorKind::Interrupted
                ));
            });
            let second = scope.spawn(|| run(completed, false, second_ready, second_wait).unwrap());
            first.join().unwrap();
            second.join().unwrap()
        });
        assert_eq!(
            model,
            nacre_store::Manifest::genesis(nacre_model::Profile::NacreTiny)
                .unwrap()
                .model_hash()
        );
        assert_eq!(sum, 51_326_602_525 * 256);
        for path in [cancelled_path, completed_path] {
            assert!(
                !path.try_exists().unwrap(),
                "stale scratch {}",
                path.display()
            );
        }
        let reused = acquire("cancelled");
        assert_eq!(reused.path, root.path.join("cancelled"));
        assert_eq!(fs::read(marker).unwrap(), b"existing trial");
        println!(
            "2 concurrent trials, 1 occupied name each, 2 removed roots; model {model:02x?}, loss {sum} Q32 ticks"
        );
    }
}
