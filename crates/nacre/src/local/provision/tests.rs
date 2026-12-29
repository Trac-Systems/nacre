use std::{
    fs,
    path::{Path, PathBuf},
};

use super::*;
#[cfg(windows)]
use crate::local::auth::DATA_LEASE;
use crate::local::{launcher::save_approval, roots::tests::TestTree};

/// A private launcher configuration that approved a private data directory
/// and an import directory beside it.
struct Approved {
    // Fields drop in order: the config handle must close before the tree is
    // removed, since Windows directory handles do not share delete.
    config: Root,
    tree: TestTree,
}

impl Approved {
    fn new() -> Self {
        let tree = TestTree::new();
        let config = private_dir(&tree.0, "config");
        drop(private_dir(&tree.0, "data"));
        fs::create_dir(tree.0.join("import")).unwrap();
        fs::create_dir(tree.0.join("import").join("tiny")).unwrap();
        let approved = Self { tree, config };
        for (kind, path) in [
            (RootKind::Data, approved.data()),
            (RootKind::Import, approved.import()),
        ] {
            save_approval(&approved.config, kind, &path).unwrap();
        }
        approved
    }

    fn data(&self) -> PathBuf {
        self.tree.0.join("data")
    }

    fn import(&self) -> PathBuf {
        self.tree.0.join("import")
    }

    /// The refusal of an install from `member`. Every case here fails before
    /// the bundle's definition is read, or on its missing genesis.
    fn refusal(&self, member: &str) -> Code {
        let result = Launcher::from_config(&self.config, &self.data())
            .and_then(|launcher| install(&launcher, member, [0; 32]));
        match result {
            Ok(()) => panic!("installed from an empty bundle"),
            Err(failure) => failure.details().1,
        }
    }
}

fn private_dir(parent: &Path, name: &str) -> Root {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        let path = parent.join(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Root::test_approved(&path)
    }
    #[cfg(windows)]
    {
        Root::open_native(parent)
            .unwrap()
            .private_child(name, true)
            .unwrap()
    }
}

fn data_root(path: &Path) -> Root {
    Root::approve_data(path.to_str().unwrap()).unwrap()
}

/// A directory symlink on Unix. A junction on Windows, which needs no
/// symlink privilege.
fn link_dir(link: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success(), "create junction: {output:?}");
    }
}

fn remove_link(link: &Path) {
    #[cfg(unix)]
    fs::remove_file(link).unwrap();
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
}

fn listing(path: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The data root holds nothing but, on Windows, the writer's lease.
fn assert_vacant(path: &Path) {
    #[allow(unused_mut)]
    let mut names = listing(path);
    #[cfg(windows)]
    if let Some(index) = names.iter().position(|name| name == "grants") {
        assert_eq!(listing(&path.join("grants")), [DATA_LEASE]);
        names.remove(index);
    }
    assert!(names.is_empty(), "{names:?}");
}

fn assert_private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{}", path.display());
    }
    #[cfg(windows)]
    nacre_host::windows::files::Directory::open_private(path)
        .unwrap_or_else(|error| panic!("private {}: {error}", path.display()));
}

fn fill(stage: &Root) {
    write(stage, "genesis.nbe", b"genesis").unwrap();
    write(stage, "parameters.nbe", b"parameters").unwrap();
    for name in ["objects", "tokenizer"] {
        write(
            &create_private_dir(stage, name).unwrap(),
            "member",
            name.as_bytes(),
        )
        .unwrap();
    }
}

#[test]
fn stage_publishes_one_private_directory_and_removes_the_rest() {
    let tree = TestTree::new();
    drop(private_dir(&tree.0, "data"));
    let path = tree.0.join("data");
    let data = data_root(&path);

    let mut stage = Stage::new(&data).unwrap();
    fill(stage.root());
    stage.publish().unwrap();
    drop(stage);
    assert_eq!(listing(&path), [INITIAL_INPUTS]);
    let inputs = path.join(INITIAL_INPUTS);
    for directory in [&inputs, &inputs.join("objects"), &inputs.join("tokenizer")] {
        assert_private_dir(directory);
    }
    assert_eq!(
        listing(&inputs),
        ["genesis.nbe", "objects", "parameters.nbe", "tokenizer"]
    );
    assert_eq!(fs::read(inputs.join("objects/member")).unwrap(), b"objects");

    // A taken name refuses the move, and the stage removes itself.
    let mut stage = Stage::new(&data).unwrap();
    fill(stage.root());
    assert_eq!(
        stage.publish().err().map(|f| f.details().1),
        Some(Code::Busy)
    );
    drop(stage);
    assert_eq!(listing(&path), [INITIAL_INPUTS]);

    // So does a stage dropped before publication, as on an error return.
    let stage = Stage::new(&data).unwrap();
    fill(stage.root());
    assert_eq!(listing(&path).len(), 2);
    drop(stage);
    assert_eq!(listing(&path), [INITIAL_INPUTS]);
    assert_eq!(fs::read(inputs.join("genesis.nbe")).unwrap(), b"genesis");
}

#[test]
fn install_needs_a_vacant_unlocked_data_root() {
    let approved = Approved::new();
    let data = approved.data();
    // The writer's own lock leaves the root vacant for the next attempt.
    for _ in 0..2 {
        assert_eq!(approved.refusal("tiny"), Code::MissingData);
        assert_vacant(&data);
    }

    // An abandoned stage and an operator's file are kept, and refuse.
    drop(private_dir(&data, ".nacre-provision-0000000000000000"));
    assert_eq!(approved.refusal("tiny"), Code::Busy);
    fs::remove_dir(data.join(".nacre-provision-0000000000000000")).unwrap();
    fs::write(data.join("operator-file"), b"preserve").unwrap();
    assert_eq!(approved.refusal("tiny"), Code::Busy);
    assert_eq!(fs::read(data.join("operator-file")).unwrap(), b"preserve");
    fs::remove_file(data.join("operator-file")).unwrap();
    // Only the lease itself may be in the Windows writer's directory.
    #[cfg(windows)]
    {
        fs::write(data.join("grants").join("other"), b"preserve").unwrap();
        assert_eq!(approved.refusal("tiny"), Code::Busy);
        fs::remove_file(data.join("grants").join("other")).unwrap();
    }

    // A running writer, such as a started node, holds the root.
    let root = data_root(&data);
    let lock = Auth::lock_data_for_start(&root, &approved.config).unwrap();
    assert_eq!(approved.refusal("tiny"), Code::Busy);
    drop(lock);
    assert_eq!(approved.refusal("tiny"), Code::MissingData);
    assert_vacant(&data);
}

/// A link at a bound path is refused with the code Unix gives a symlink
/// (ELOOP), and nothing is written.
fn refuses_linked_bound_paths() {
    let approved = Approved::new();
    let import = approved.import();
    link_dir(&import.join("linked"), &import.join("tiny"));
    assert_eq!(approved.refusal("linked"), Code::Unverified);
    assert_eq!(approved.refusal("tiny"), Code::MissingData);
    assert!(save_approval(&approved.config, RootKind::Import, &import.join("linked")).is_err());

    // An approved directory moved aside and linked back at its path.
    for path in [approved.import(), approved.data()] {
        let target = path.with_extension("target");
        fs::rename(&path, &target).unwrap();
        link_dir(&path, &target);
        assert_eq!(approved.refusal("tiny"), Code::Unverified);
        remove_link(&path);
        fs::rename(&target, &path).unwrap();
    }
    assert_eq!(approved.refusal("tiny"), Code::MissingData);
    assert_vacant(&approved.data());
}

#[cfg(unix)]
#[test]
fn install_refuses_symlinked_bound_paths() {
    refuses_linked_bound_paths();
}

#[cfg(windows)]
#[test]
fn win_install_refuses_junctions_in_bound_paths() {
    refuses_linked_bound_paths();
}

/// A founding home through every startup path: provisioning installs the
/// founding sources with the exact founding table and Pool 4, the node
/// starts, restarts and reopens after an unclean stop on the founding rules
/// only, and the stopped archive (the wallet restore path) opens on the same
/// definition. A mixed or changed definition refuses at each step.
#[cfg(unix)]
#[test]
fn founding_nbe_source_provisions_starts_restarts_and_reopens() {
    use nacre_codec::{Encode, Network};
    use nacre_model::Profile;
    use nacre_order::{BlockVersion, node::Select};

    use crate::local::{
        cli::with_stopped_archive,
        daemon::{Headroom, Options, object, open},
        fixture_daemon::fixture::{copy_node_catalog, copy_tokenizer, write_node_definition},
        founding_home,
    };

    let approved = Approved::new();
    let import = approved.import();
    let network = Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap();
    let create = |path: &Path| fs::create_dir(path).unwrap();
    let member = |name: &str| {
        let path = import.join(name);
        fs::create_dir(&path).unwrap();
        let bundle =
            founding_home::write_founding_definition(&path, network, Profile::NacreTiny, create);
        copy_tokenizer(&path);
        (path, bundle)
    };
    let launcher = || Launcher::from_config(&approved.config, &approved.data()).unwrap();
    let install_member = |name: &str, expected: Hash| {
        install(&launcher(), name, expected).map_err(|failure| failure.details().1)
    };
    let (founding, bundle) = member("founding");
    let genesis = bundle.genesis.hash();
    assert!(bundle.formats().catalog().iter().all(|f| f.version == 10));

    // Mixed definitions refuse before anything is installed: a founding
    // table without its sources, Pool 2 under the founding table, a changed
    // founding document, and an earlier table beside founding sources.
    let (path, _) = member("no-documents");
    fs::remove_dir_all(path.join(founding_home::DOCUMENTS)).unwrap();
    let (path, _) = member("stored-pool");
    let pool = founding_home::write_stored_pool(&path.join("objects"));
    fs::rename(
        path.join("objects")
            .join(blake3::Hash::from_bytes(pool).to_hex().as_str()),
        path.join("objects").join(
            blake3::Hash::from_bytes(bundle.genesis.pool)
                .to_hex()
                .as_str(),
        ),
    )
    .unwrap();
    let (path, _) = member("two-documents");
    fs::write(
        path.join(founding_home::DOCUMENTS).join("other.nbe"),
        b"# Another founding document\n",
    )
    .unwrap();
    let (path, _) = member("changed-document");
    let document = path
        .join(founding_home::DOCUMENTS)
        .join(founding_home::DOCUMENT);
    let mut raw = fs::read(&document).unwrap();
    raw.extend(b"x\n");
    fs::write(&document, raw).unwrap();
    let prepared = import.join("prepared-with-sources");
    fs::create_dir(&prepared).unwrap();
    let prepared_genesis = write_node_definition(&prepared).hash();
    copy_node_catalog(&prepared);
    copy_tokenizer(&prepared);
    create(&prepared.join(founding_home::DOCUMENTS));
    for entry in fs::read_dir(founding.join(founding_home::DOCUMENTS)).unwrap() {
        let entry = entry.unwrap();
        fs::copy(
            entry.path(),
            prepared
                .join(founding_home::DOCUMENTS)
                .join(entry.file_name()),
        )
        .unwrap();
    }
    for (name, expected, code) in [
        ("no-documents", genesis, Code::MissingData),
        ("two-documents", genesis, Code::Unverified),
        ("stored-pool", genesis, Code::Unverified),
        ("changed-document", genesis, Code::WrongBranch),
        ("prepared-with-sources", prepared_genesis, Code::Unverified),
        ("founding", prepared_genesis, Code::WrongBranch),
    ] {
        assert_eq!(install_member(name, expected), Err(code), "{name}");
        assert_vacant(&approved.data());
    }
    // Without the sources the same earlier definition installs as before.
    fs::remove_dir_all(prepared.join(founding_home::DOCUMENTS)).unwrap();

    let source = founding.join(founding_home::DOCUMENTS);
    let name = "founding.nbe";
    fs::rename(source.join(founding_home::DOCUMENT), source.join(name)).unwrap();
    install_member("founding", genesis).unwrap();
    let inputs = approved.data().join(INITIAL_INPUTS);
    assert_eq!(
        listing(&inputs),
        [
            FOUNDING_DEFINITION,
            "genesis.nbe",
            "objects",
            "parameters.nbe",
            "tokenizer"
        ]
    );
    // The seventeen sources, without the typed input beside them.
    let documents = inputs.join(FOUNDING_DEFINITION);
    assert_private_dir(&documents);
    assert_eq!(listing(&documents).len(), 17);
    assert!(!documents.join("parameters.nbe").exists());
    let (document, definitions) = founding_home::founding_sources();
    assert_eq!(fs::read(documents.join(name)).unwrap(), document);
    for (name, raw) in nacre_rules::DEFINITION_FILES.into_iter().zip(&definitions) {
        assert_eq!(&fs::read(documents.join(name)).unwrap(), raw, "{name}");
    }
    assert_eq!(
        fs::read(inputs.join("parameters.nbe")).unwrap(),
        founding_home::founding_table(Profile::NacreTiny).encode_to_vec()
    );
    let installed = crate::status::local_installed(&data_root(&approved.data())).unwrap();
    assert!(installed.founding());
    assert_eq!(installed.table.rows().len(), 189);
    assert_eq!(&installed.formats, bundle.formats());
    assert_eq!(installed.bundle.genesis.hash(), genesis);
    assert_eq!(installed.bundle.rules, bundle.rules);

    // Start, restart and reopen after a stop without the guarded flush.
    let options = Options::from_fields(&object([])).unwrap();
    let start = || open(&launcher(), &options, &Headroom(u128::MAX));
    for _ in 0..3 {
        let (node, lock) = start().unwrap();
        let head = node.0.read(Select::Head).unwrap();
        assert_eq!(head.at().block_id, genesis);
        assert_eq!(head.at().height, 0);
        assert!(head.parameters().is_founding());
        assert_eq!(head.block_version(), BlockVersion::Founding);
        assert_eq!(node.4, bundle.formats().catalog()[6].definition);
        drop(node);
        drop(lock);
    }
    // The stopped archive that wallet restore reads opens on the same
    // founding definition.
    let at = with_stopped_archive(&launcher(), false, |node, same_archive| {
        same_archive()?;
        let head = node.read(Select::Head).unwrap();
        assert!(head.parameters().is_founding());
        Ok(head.at())
    })
    .unwrap();
    assert_eq!(at.block_id, genesis);

    // A changed installed definition refuses every later start.
    let refused = || start().err().map(|failure| failure.details().1);
    let installed_document = documents.join(name);
    fs::write(&installed_document, [document.as_slice(), b"x\n"].concat()).unwrap();
    assert_eq!(refused(), Some(Code::WrongBranch));
    fs::rename(&documents, inputs.join("moved")).unwrap();
    assert_eq!(refused(), Some(Code::MissingData));
    fs::rename(inputs.join("moved"), &documents).unwrap();
    fs::write(&installed_document, &document).unwrap();
    let tiny = nacre_rules::ParameterTable::private_tiny();
    let parameters = fs::read(inputs.join("parameters.nbe")).unwrap();
    fs::write(inputs.join("parameters.nbe"), tiny.encode_to_vec()).unwrap();
    assert_eq!(refused(), Some(Code::WrongBranch));
    fs::write(inputs.join("parameters.nbe"), parameters).unwrap();
    // The earlier definition installed over a founding archive: the home
    // recorded the founding genesis, so the archive refuses it.
    fs::rename(&inputs, approved.data().join("founding-inputs")).unwrap();
    fs::create_dir(&inputs).unwrap();
    write_node_definition(&inputs);
    copy_node_catalog(&inputs);
    copy_tokenizer(&inputs);
    assert_eq!(refused(), Some(Code::WrongBranch));
    fs::remove_dir_all(&inputs).unwrap();
    fs::rename(approved.data().join("founding-inputs"), &inputs).unwrap();
    let (node, _lock) = start().unwrap();
    assert_eq!(node.0.read(Select::Head).unwrap().at().block_id, genesis);
}
