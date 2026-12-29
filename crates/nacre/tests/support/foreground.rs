use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use nacre_order::node::At;
use serde_json::{Value, json};

use super::{
    clients::{Endpoints, Fixture},
    daemon_process::{IO_WAIT, STARTUP_WAIT},
    fixture::hash_text,
};

pub(super) struct Foreground(Child);

impl Foreground {
    pub(super) fn spawn(mut command: Command) -> Self {
        Self(command.spawn().expect("start foreground node"))
    }

    pub(super) fn startup_line(&mut self) -> String {
        let stdout = self.0.stdout.take().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let _ = send.send(line);
            let _ = std::io::copy(&mut reader, &mut std::io::sink());
        });
        receive
            .recv_timeout(STARTUP_WAIT)
            .expect("foreground startup")
    }

    #[allow(dead_code, reason = "The Hub lifecycle checks the supervised process.")]
    pub(super) fn assert_running(&mut self) {
        assert!(
            self.0.try_wait().unwrap().is_none(),
            "foreground node exited early"
        );
    }

    #[allow(
        dead_code,
        reason = "The production route matrix verifies graceful shutdown."
    )]
    pub(super) fn wait(mut self) {
        let deadline = Instant::now() + IO_WAIT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "foreground node exited with {status}");
                return;
            }
            assert!(Instant::now() < deadline, "foreground shutdown timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Foreground {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn start(fixture: &Fixture<'_>, at: At) -> Option<(Foreground, Endpoints)> {
    start_finalized(fixture, at, 0)
}

pub(super) fn start_finalized(
    fixture: &Fixture<'_>,
    at: At,
    finalized: u64,
) -> Option<(Foreground, Endpoints)> {
    start_configured(fixture, at, finalized, &[])
}

#[allow(
    dead_code,
    reason = "The production route matrix also starts an archive node."
)]
pub(super) fn start_with(
    fixture: &Fixture<'_>,
    at: At,
    options: &[&str],
) -> Option<(Foreground, Endpoints)> {
    start_configured(fixture, at, 0, options)
}

fn start_configured(
    fixture: &Fixture<'_>,
    at: At,
    finalized: u64,
    options: &[&str],
) -> Option<(Foreground, Endpoints)> {
    let mut command = fixture.cli_command();
    command
        .args(["node", "start", "--json", "--data"])
        .arg(fixture.data())
        .args(options)
        .stdout(Stdio::piped());
    let mut node = Foreground::spawn(command);
    let started: Value = serde_json::from_str(&node.startup_line()).unwrap();
    if started["error"]["message"] == "The operating system denied a local listener bind." {
        assert_eq!(
            std::env::var("NACRE_TEST_ALLOW_BIND_SKIP").as_deref(),
            Ok("1"),
            "{started}"
        );
        assert_eq!(node.0.wait().unwrap().code(), Some(3));
        return None;
    }
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(
        started["data"]["head"],
        point(at.network, at.height, at.block_id)
    );
    assert_eq!(
        started["data"]["finalized"]["height"],
        finalized.to_string()
    );
    let port = fs::read_to_string(fixture.data().join("api.port"))
        .unwrap()
        .parse()
        .unwrap();
    Some((
        node,
        Endpoints {
            tcp: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port),
            unix: Endpoints::private_path(&fixture.data()),
        },
    ))
}

pub(super) fn point(network: u32, height: u64, id: [u8; 32]) -> Value {
    json!({"network":network,"fork":0,"height":height.to_string(),"block_id":hash_text(id)})
}
