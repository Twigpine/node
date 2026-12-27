//! `twigpine mcp serve` driven over its real stdin and stdout.
//!
//! MCP's stdio transport carries one JSON-RPC message per line and nothing else
//! on stdout. A server that frames messages any other way hangs every standard
//! client at the handshake, which in-process tests of the reader and writer
//! against each other cannot show.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::Duration;

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
}

impl Server {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_twigpine"))
            // Nothing here needs a node, so point at a port nothing serves.
            .args(["mcp", "serve", "--node", "http://127.0.0.1:1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            lines,
        }
    }

    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn reply(&self) -> Value {
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(20))
            .expect("the server must answer one line per request");
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("stdout must carry only JSON lines ({e}): {line:?}"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_standard_client_completes_the_handshake() {
    let mut server = Server::start();
    server.send(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).to_string(),
    );
    let reply = server.reply();
    assert_eq!(reply["id"], 1);
    assert_eq!(reply["result"]["serverInfo"]["name"], "twigpine");

    // A notification gets no reply, so the next line answers the next request.
    server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string());
    server.send(&json!({"jsonrpc": "2.0", "method": "notifications/unknown"}).to_string());
    server.send(&json!({"jsonrpc": "2.0", "id": "two", "method": "tools/list"}).to_string());
    let reply = server.reply();
    assert_eq!(reply["id"], "two", "a notification was answered: {reply}");
    assert!(!reply["result"]["tools"].as_array().unwrap().is_empty());
}

#[test]
fn a_request_with_a_null_id_is_still_answered() {
    let mut server = Server::start();
    server.send(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#);
    assert_eq!(server.reply()["result"], json!({}));
}

#[test]
fn a_malformed_line_is_reported_and_the_session_continues() {
    let mut server = Server::start();
    server.send("not json");
    let reply = server.reply();
    assert_eq!(reply["error"]["code"], -32700, "got: {reply}");
    assert_eq!(reply["id"], Value::Null);

    server.send("");
    server.send(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    assert_eq!(server.reply()["id"], 2);
}

#[test]
fn an_invalid_request_is_answered_with_invalid_request() {
    let mut server = Server::start();
    for line in [
        "42",
        "{}",
        r#"{"jsonrpc":"2.0"}"#,
        r#"{"jsonrpc":"2.0","method":5}"#,
    ] {
        server.send(line);
        let reply = server.reply();
        assert_eq!(reply["error"]["code"], -32600, "{line} got: {reply}");
        assert_eq!(reply["id"], Value::Null, "{line} got: {reply}");
    }
    // A well-formed id is echoed on an invalid request so the client can
    // match the error to the request it sent.
    server.send(r#"{"jsonrpc":"2.0","id":99,"method":5}"#);
    let reply = server.reply();
    assert_eq!(reply["error"]["code"], -32600, "got: {reply}");
    assert_eq!(reply["id"], 99, "got: {reply}");
    server.send(r#"{"jsonrpc":"1.0","id":"abc","method":"ping"}"#);
    let reply = server.reply();
    assert_eq!(reply["error"]["code"], -32600, "got: {reply}");
    assert_eq!(reply["id"], "abc", "got: {reply}");
    // An id that is not a string, number or null is not a usable JSON-RPC id.
    server.send(r#"{"jsonrpc":"2.0","id":{"nested":1},"method":5}"#);
    let reply = server.reply();
    assert_eq!(reply["error"]["code"], -32600, "got: {reply}");
    assert_eq!(reply["id"], Value::Null, "got: {reply}");
    // A valid notification still gets no reply, so the next line answers the
    // next request.
    server.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    server.send(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#);
    assert_eq!(server.reply()["id"], 3);
}

#[test]
fn closing_stdin_ends_the_server() {
    let mut server = Server::start();
    server.send(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    assert_eq!(server.reply()["id"], 1);
    drop(server.stdin.take());
    assert_eq!(
        server.lines.recv_timeout(Duration::from_secs(20)),
        Err(RecvTimeoutError::Disconnected),
        "the server must exit, and write nothing more, once its input ends"
    );
}
