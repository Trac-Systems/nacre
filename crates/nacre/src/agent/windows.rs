use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    os::windows::io::{AsHandle, OwnedHandle},
    path::{Path, PathBuf},
};

use nacre_codec::Hash;
use nacre_host::windows::files::{Name, Stamp, stamp};

use crate::{
    failure::Failure,
    local::{
        codec::{Value, decode_document},
        manifest::schema::Code,
        private,
        roots::Root,
    },
};

use super::{Error, FIXTURES, Result, Role, fixture_ids, provenance_io, require_fixture_trees};

pub(super) fn approved_data(
    selected: &Path,
) -> std::result::Result<([Option<Root>; 4], Root), Failure> {
    let config = private::config_dir(false).map_err(|_| Failure::Interface(Code::Unavailable))?;
    let approvals = select_data(&config, selected)?;
    Ok((approvals, config))
}

fn select_data(config: &Root, selected: &Path) -> std::result::Result<[Option<Root>; 4], Failure> {
    let approval_error = |error: io::Error| {
        if error.kind() == io::ErrorKind::Unsupported {
            Failure::Interface(Code::Unavailable)
        } else {
            Failure::DataRootDenied
        }
    };
    let bytes =
        private::read_config(config, "approvals.json", 128 * 1024).map_err(approval_error)?;
    let Ok(Value::Object(approvals)) = decode_document(
        &bytes,
        "{version:U,data?:Text,import?:Text,export?:Text,backup?:Text}",
    ) else {
        return Err(Failure::DataRootDenied);
    };
    let lookup = |key| approvals.get(key).and_then(Value::as_str);
    let data = lookup("data").ok_or(Failure::DataRootDenied)?;
    if approvals.get("version") != Some(&Value::Integer(1))
        || selected.as_os_str() != Path::new(data).as_os_str()
    {
        return Err(Failure::DataRootDenied);
    }
    Root::bind_approvals(config, ["data", "import", "export", "backup"].map(lookup))
        .map_err(approval_error)
}

#[derive(PartialEq, Eq)]
pub(super) struct FileIdentity(Stamp);

impl FileIdentity {
    pub(super) fn read(file: &File) -> Result<Self> {
        Ok(Self(stamp(file.as_handle())?.require_single_link()?))
    }
}

pub(super) struct FixtureTree {
    entries: BTreeMap<PathBuf, Stamp>,
    _directories: Vec<OwnedHandle>,
    _files: Vec<(File, Stamp)>,
}

impl PartialEq for FixtureTree {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

pub(super) fn fixture_tree(
    data: &Root,
    hashes: Option<&mut BTreeSet<Hash>>,
) -> Result<FixtureTree> {
    require_fixture_trees(data)?;
    let base = data.open_dir(FIXTURES).map_err(provenance_io)?;
    let mut entries = BTreeMap::new();
    let mut directories = Vec::new();
    let mut files = Vec::new();
    let mut pending = vec![(PathBuf::new(), base)];
    while let Some((path, root)) = pending.pop() {
        let handle = root.directory().handle();
        let initial = stamp(handle)?;
        directories.try_reserve(1).map_err(|_| Error::Capacity)?;
        directories.push(handle.try_clone_to_owned()?);
        root.directory()
            .entries(|entry| {
                let text = entry.name.to_str().ok_or(io::ErrorKind::InvalidData)?;
                if entry.reparse {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let name = Name::text(text)?;
                let child = path.join(text);
                let evidence = root.directory().verify_name(&name, entry.identity)?;
                if evidence.directory {
                    let dir = root.open_dir(text)?;
                    if dir.directory().identity() != evidence.identity {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    pending
                        .try_reserve(1)
                        .map_err(|_| io::ErrorKind::OutOfMemory)?;
                    pending.push((child, dir));
                } else {
                    let file = root.open_read(text)?;
                    let checked = stamp(file.as_handle())?.require_single_link()?;
                    if checked != evidence {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    entries.insert(child, checked);
                    files
                        .try_reserve(1)
                        .map_err(|_| io::ErrorKind::OutOfMemory)?;
                    files.push((file, checked));
                }
                Ok(())
            })
            .map_err(provenance_io)?;
        if stamp(handle)? != initial {
            return Err(Error::Provenance);
        }
        entries.insert(path, initial);
    }

    for role in [Role::Contributor, Role::Teacher] {
        let relative = role
            .fixtures()
            .strip_prefix("agent-fixtures/")
            .expect("known role");
        let dir = data.open_dir(role.fixtures()).map_err(provenance_io)?;
        let identity = stamp(dir.directory().handle())?;
        if entries.get(Path::new(relative)) != Some(&identity) {
            return Err(Error::Provenance);
        }
    }

    if let Some(hashes) = hashes {
        for (file, evidence) in &files {
            hashes.extend(fixture_ids(file)?);
            if stamp(file.as_handle())? != *evidence {
                return Err(Error::Provenance);
            }
        }
    }
    Ok(FixtureTree {
        entries,
        _directories: directories,
        _files: files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::agent::tests::{TestTree, put};

    #[test]
    fn win_agent_data_approval_uses_the_checked_private_configuration() {
        let tree = TestTree::new();
        let parent = tree.root();
        let config = parent.private_child("config", true).unwrap();
        let data = parent.private_child("data", true).unwrap();
        let path = tree.0.join("data");
        let approvals = serde_json::json!({"version": 1, "data": path});
        put(
            &config,
            "approvals.json",
            &serde_json::to_vec(&approvals).unwrap(),
        );
        let [approved, ..] = select_data(&config, &path).unwrap();
        let approved = approved.unwrap();
        assert_eq!(approved.directory().identity(), data.directory().identity());
        assert!(matches!(
            select_data(&config, &tree.0),
            Err(Failure::DataRootDenied)
        ));
        assert!(matches!(
            select_data(&parent, &path),
            Err(Failure::DataRootDenied)
        ));
    }
}
