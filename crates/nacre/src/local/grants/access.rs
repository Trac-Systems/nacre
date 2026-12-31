//! Local operation scopes for private wallet review and standalone training.
use super::*;
use crate::{
    failure,
    local::{
        cli::{human_terminal, wallet_failure},
        launcher::{Launcher, RootKind, approved},
        registry::has_owner,
        training_host,
    },
    wallet::{ConsoleTerminal, PrivateTerminal},
};
use serde_json::{Value as Json, json};
use std::{path::Path, process::ExitCode};

pub(in crate::local) const WALLET: &[&str] = &["node/status", "chain/block", "chain/tx"];
pub(in crate::local) const PAGE: &[&str] = &[
    "wallet/training-machines",
    "wallet/training-request",
    "wallet/training-join",
    "wallet/training-cancel",
    "node/status",
    "wallet/accounts",
    "wallet/session-status",
    "work/training-status",
    "wallet/balance",
    "wallet/session-keys",
    "jobs/read",
    "work/training-control",
    "wallet/send",
];

fn description(subject: &Subject) -> String {
    format!(
        "{} {} on network {}, fork {}",
        subject.client.as_str(),
        subject.principal.escape_default(),
        subject.net.network_id(),
        subject.net.fork_id()
    )
}

pub(in crate::local) fn missing(
    config: &Root,
    who: &Subject,
    required: &[&'static str],
) -> Result<Vec<&'static str>, Code> {
    let scope = match approved_scope(config, who) {
        Ok(scope) => Some(scope),
        Err(failure) if failure.details().1 == Code::PermissionDenied => None,
        Err(failure) => return Err(request_code(failure)),
    };
    Ok(required
        .iter()
        .copied()
        .filter(|name| {
            !scope
                .as_ref()
                .is_some_and(|scope| scope.authorize(name).is_ok())
        })
        .collect())
}

pub(in crate::local) fn preflight(
    config: &Root,
    who: &Subject,
    required: &[&'static str],
) -> Result<(), Failure> {
    let absent = required
        .iter()
        .copied()
        .filter(|name| !has_owner(name))
        .collect::<Vec<_>>();
    let missing = missing(config, who, required)?;
    if absent.is_empty() && missing.is_empty() {
        return Ok(());
    }
    let mut hint = description(who);
    if !absent.is_empty() {
        hint.push_str(&format!(" has no handler for {}.", absent.join(", ")));
    }
    if !missing.is_empty() {
        hint.push_str(&format!(
            " lacks {}. Run nacre wallet training-access here, then reopen the dashboard.",
            missing.join(", ")
        ));
    }
    Err(Failure::StatusRead {
        code: if absent.is_empty() {
            Code::PermissionDenied
        } else {
            Code::Unavailable
        },
        message: "Wallet setup needs local access.",
        hint,
    })
}

pub(in crate::local) fn prepare(
    launcher: &Launcher,
    terminal: &mut ConsoleTerminal,
) -> Result<Subject, Failure> {
    let subject = wallet_subject(launcher)?;
    preflight(launcher.config(), &subject, WALLET)?;
    terminal
        .warn("Preparing, this takes about 30 seconds. Wait for the password prompt.")
        .map_err(wallet_failure)?;
    Ok(subject)
}

pub(in crate::local) fn wallet_subject(launcher: &Launcher) -> Result<Subject, Failure> {
    Launcher::subject(launcher.config(), Client::Cli).map_err(|code| Failure::StatusRead {
        code,
        message: "The host refused the CLI selection.",
        hint: "Run nacre wallet training-access here. Check the selected principal and domain."
            .into(),
    })
}

fn read(config: &Root, file: &str) -> Result<Option<Vec<u8>>, Failure> {
    match private::read_config(config, file, policy_budget(config)?) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(host_io(error, Code::PermissionDenied)),
    }
}

fn selector(who: &Subject) -> Json {
    json!({"version":1,"principal":who.principal,"network":who.net.network_id(),"fork":who.net.fork_id()})
}

fn subject(principal: &str, client: Client, net: Net) -> Subject {
    Subject {
        principal: principal.into(),
        client,
        net,
    }
}

fn merge(rows: &mut Vec<Json>, who: &Subject, names: &[&str]) -> Result<Vec<String>, Code> {
    let mut row = selector(who);
    let obj = row.as_object_mut().ok_or(Code::Internal)?;
    obj.remove("version");
    obj.insert("client".into(), json!(who.client.as_str()));
    let index = rows
        .iter()
        .position(|v| obj.iter().all(|(k, f)| v.get(k) == Some(f)));
    let index = index.unwrap_or_else(|| {
        row["operations"] = json!([]);
        rows.push(row);
        rows.len() - 1
    });
    let list = rows[index]["operations"]
        .as_array_mut()
        .ok_or(Code::Unverified)?;
    let mut added = Vec::new();
    for &name in names {
        if !has_owner(name) {
            return Err(Code::Unavailable);
        }
        if !list.iter().any(|old| old.as_str() == Some(name)) {
            list.push(json!(name));
            added.push(name.into());
        }
    }
    if list.len() > 256 {
        return Err(Code::LimitExceeded);
    }
    Ok(added)
}

/// Only a brand new configuration receives the minimal inspection grant.
/// An existing host policy, including an explicit refusal, is left intact.
pub(in crate::local) fn fresh(config: &Root, net: Net) -> Result<(), Failure> {
    if read(config, POLICY_FILE)?.is_some() || read(config, "cli.json")?.is_some() {
        return Ok(());
    }
    let mut rows = vec![];
    merge(&mut rows, &subject("operator", Client::Cli, net), WALLET)?;
    private::publish_new_durable(
        config,
        POLICY_FILE,
        json!({"version":1,"grants":rows}).to_string().as_bytes(),
    )
    .map_err(Failure::input_io)
}

pub(in crate::local) fn run(data: Option<&Path>, json: bool) -> Result<ExitCode, Failure> {
    let mut terminal = human_terminal()?;
    terminal.reserve_confirmation();
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let config = launcher.config();
    let network = crate::status::local_genesis(root)?.0.network.id();
    let prior = read(config, POLICY_FILE)?;
    let mut subjects = vec![];
    let mut policy: Json = if let Some(raw) = &prior {
        visit_policy(
            config,
            PolicyBudget::Measured(policy_budget(config)?),
            |who, _| subjects.push(who),
        )?;
        serde_json::from_slice(raw).map_err(|_| Code::Unverified)?
    } else {
        json!({"version":1,"grants":[]})
    };
    let old_cli = read(config, "cli.json")?;
    let old_page = read(config, "dashboard.json")?;
    let selected = |client, pinned: bool, fallback: &str, net| -> Result<Subject, Failure> {
        if pinned || subjects.iter().any(|who| who.client == client) {
            Launcher::subject_for_start(config, client)
        } else {
            Ok(subject(fallback, client, net))
        }
    };
    let cli = selected(
        Client::Cli,
        old_cli.is_some(),
        "operator",
        Net::new(network, 0).map_err(|_| Code::WrongBranch)?,
    )?;
    let page = selected(Client::Dashboard, old_page.is_some(), "dashboard", cli.net)?;
    if cli.net.network_id() != network || cli.net != page.net {
        return Err(Code::WrongBranch.into());
    }
    let rows = policy["grants"].as_array_mut().ok_or(Code::Unverified)?;
    let mut review = String::from(
        "Host permissions for this computer. Pin the displayed CLI and dashboard selections.\n",
    );
    let services = training_host::services(root, cli.net)?;
    let mut scopes = vec![(cli.clone(), WALLET), (page.clone(), PAGE)];
    for (name, terms) in &services {
        review.push_str(&format!(
            "Standalone service {}. {terms}\n",
            name.escape_default()
        ));
        scopes.push((
            subject(name, Client::Cli, cli.net),
            training_host::teacher::OPERATIONS,
        ));
    }
    if services.is_empty() {
        review.push_str("No service installed. Reserve the training CLI principal for a separately reviewed author and resource limits. No training budget granted here.\n");
        scopes.push((
            subject("training", Client::Cli, cli.net),
            training_host::teacher::OPERATIONS,
        ));
    }
    for (who, names) in &scopes {
        let added = merge(rows, who, names)?;
        review.push_str(&format!(
            "{}  Add {}\n",
            description(who),
            if added.is_empty() {
                "nothing".into()
            } else {
                added.join(", ")
            }
        ));
    }
    review.push_str("Sending requires a separate payments key and page confirmation. No main key, source, model or payout access is granted.");
    terminal.approve(&review).map_err(wallet_failure)?;
    terminal.discard_early_input().map_err(wallet_failure)?;
    root.check_writer_path(launcher.data_path())
        .map_err(Failure::input_io)?;
    if read(config, POLICY_FILE)? != prior
        || read(config, "cli.json")? != old_cli
        || read(config, "dashboard.json")? != old_page
        || training_host::services(root, cli.net)? != services
    {
        return Err(Code::StaleReference.into());
    }
    for (file, value, old) in [
        ("cli.json", selector(&cli), old_cli),
        ("dashboard.json", selector(&page), old_page),
        (POLICY_FILE, policy, prior),
    ] {
        let raw = value.to_string();
        if old.is_none() {
            private::publish_new_durable(config, file, raw.as_bytes())
                .map_err(Failure::input_io)?;
        } else if file == POLICY_FILE {
            private::replace_durable(config, file, raw.as_bytes()).map_err(Failure::input_io)?;
        }
    }
    for (who, names) in scopes {
        preflight(config, &who, names)?;
    }
    super::super::daemon::runtime()?.block_on(launcher.running_status())?;
    Ok(if json {
        failure::success_json(r#"{"accepted":true}"#)
    } else {
        failure::success("Permissions saved. Reopen the dashboard.\n", false)
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::local::roots::tests::TestTree;

    #[test]
    fn fresh_scope_and_repair_are_minimal_and_never_approve_human_signing() {
        let tree = TestTree::new();
        let config = Root::test_approved(&tree.0);
        let net = Net::new(4, 0).unwrap();
        let owner = subject("operator", Client::Cli, net);
        fresh(&config, net).unwrap();
        assert_eq!(
            approved_scope(&config, &owner)
                .unwrap()
                .names()
                .collect::<Vec<_>>(),
            ["chain/block", "chain/tx", "node/status"]
        );
        let before = read(&config, POLICY_FILE).unwrap();
        fresh(&config, Net::new(7, 0).unwrap()).unwrap();
        assert_eq!(before, read(&config, POLICY_FILE).unwrap());

        let mut rows = vec![
            json!({"client":"mcp","principal":"operator","network":4,"fork":0,"operations":["chain/head"]}),
            json!({"client":"cli","principal":"operator","network":4,"fork":0,"operations":["node/status","wallet/session-key-add"]}),
        ];
        let unrelated = rows[0].clone();
        assert_eq!(
            merge(&mut rows, &owner, WALLET).unwrap(),
            ["chain/block", "chain/tx"]
        );
        let page = subject("dashboard", Client::Dashboard, net);
        assert_eq!(merge(&mut rows, &page, PAGE).unwrap().len(), PAGE.len());
        let service = subject("training", Client::Cli, net);
        merge(&mut rows, &service, training_host::teacher::OPERATIONS).unwrap();
        assert_eq!(unrelated, rows[0]);
        assert!(merge(&mut rows, &owner, WALLET).unwrap().is_empty());
        private::replace(
            &config,
            POLICY_FILE,
            json!({"version":1,"grants":rows}).to_string().as_bytes(),
        )
        .unwrap();
        preflight(&config, &owner, WALLET).unwrap();
        preflight(&config, &service, training_host::teacher::OPERATIONS).unwrap();
        preflight(&config, &page, PAGE).unwrap();
        assert_eq!(
            approved_scope(&config, &owner)
                .unwrap()
                .authorize("wallet/session-key-add"),
            Err(Code::HumanActionRequired)
        );
        assert_eq!(
            missing(&config, &owner, &["chain/block", "work/build"]).unwrap(),
            ["work/build"]
        );
    }
}
