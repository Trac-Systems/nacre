use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::Duration,
};

use serde_json::{Value, json};

pub(super) struct Session {
    child: Child,
    input: Option<ChildStdin>,
    frames: Receiver<String>,
    id: u64,
}

impl Session {
    pub(super) fn open(mut command: Command, client: &str) -> Self {
        command.arg("mcp");
        Self::open_stdio(command, client)
    }

    pub(super) fn open_stdio(mut command: Command, client: &str) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start nacre MCP stdio");
        let input = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (writer, frames) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if writer.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let mut session = Self {
            child,
            input,
            frames,
            id: 0,
        };
        let initialize = session.request(
            "initialize",
            &json!({
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": client, "version": "1"},
            })
            .to_string(),
        );
        assert_eq!(initialize["serverInfo"]["name"], "nacre");
        assert!(initialize["capabilities"]["tools"].is_object());
        assert!(initialize["capabilities"]["resources"].is_object());
        session.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        session
    }

    pub(super) fn send(&mut self, frame: &str) {
        writeln!(self.input.as_mut().unwrap(), "{frame}").unwrap();
    }

    pub(super) fn request(&mut self, method: &str, params: &str) -> Value {
        self.request_with_timeout(method, params, Duration::from_secs(10))
    }

    fn request_with_timeout(&mut self, method: &str, params: &str, timeout: Duration) -> Value {
        self.id += 1;
        self.send(&format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"{method}","params":{params}}}"#,
            self.id
        ));
        let line = self
            .frames
            .recv_timeout(timeout)
            .unwrap_or_else(|error| panic!("MCP {method}: {error}"));
        let frame: Value =
            serde_json::from_str(&line).expect("stdout contains only protocol frames");
        assert_eq!(frame["jsonrpc"], "2.0");
        assert_eq!(frame["id"], self.id);
        frame
            .get("result")
            .cloned()
            .unwrap_or_else(|| panic!("protocol error: {frame}"))
    }

    pub(super) fn call(&mut self, name: &str, arguments: &str) -> Value {
        self.request(
            "tools/call",
            &format!(r#"{{"name":"{name}","arguments":{arguments}}}"#),
        )
    }

    #[allow(dead_code, reason = "Used by the launch and approved-call fixtures.")]
    pub(super) fn call_decided(&mut self, name: &str, arguments: &str, decision: &str) -> Value {
        self.call_decided_with_timeout(name, arguments, decision, Duration::from_secs(10))
    }

    pub(super) fn call_decided_with_timeout(
        &mut self,
        name: &str,
        arguments: &str,
        decision: &str,
        timeout: Duration,
    ) -> Value {
        self.request_with_timeout(
            "tools/call",
            &format!(r#"{{"name":"{name}","arguments":{arguments},"_meta":{{"nacre/decision":"{decision}"}}}}"#),
            timeout,
        )
    }

    pub(super) fn close(mut self) {
        drop(self.input.take());
        assert!(
            matches!(
                self.frames.recv_timeout(Duration::from_secs(10)),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ),
            "stdout has traffic after session close"
        );
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
