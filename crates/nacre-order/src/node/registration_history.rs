use super::*;
use nacre_rules::admission::Registration;

/// Registrations on the published branch, including those past their landing.
/// The height key also supports historical pins and repeated enrollments.
#[derive(Default)]
pub(super) struct RegistrationHistory(BTreeMap<(Hash, u64), (Hash, usize)>);

impl RegistrationHistory {
    pub(super) fn attach(&mut self, release: Release, commits: impl IntoIterator<Item = Hash>) {
        for (position, commit) in commits.into_iter().enumerate() {
            self.0
                .insert((commit, release.point.height), (release.block_id, position));
        }
    }

    pub(super) fn detach(&mut self, release: Release, registered: &[Registration]) {
        for registration in registered {
            self.0.remove(&(registration.id, release.point.height));
        }
    }

    pub(super) fn latest(&self, commit: Hash, at: u64) -> Option<(u64, Hash, usize)> {
        let (&(_, height), &(block, position)) =
            self.0.range((commit, 0)..=(commit, at)).next_back()?;
        Some((height, block, position))
    }
}
