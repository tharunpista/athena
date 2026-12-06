//! A loopback OpenAI-style server for tests, std only (also included by tests/chunk5_e2e.rs).
//! It routes by path and by the `model` in the request body, so concurrent probes need no script.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How a model answers a chat request.
#[derive(Clone, Copy)]
pub enum Beh {
    Good,
    /// An HTTP error with this body text.
    Status(u16, &'static str),
    /// HTTP 200 whose body is an error in disguise.
    Disguised(&'static str),
}

pub struct Mock {
    pub base: String,
    heads: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
}

fn read_request(conn: &mut std::net::TcpStream) -> Option<(String, String)> {
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let len: usize = head
        .to_ascii_lowercase()
        .lines()
        .find_map(|l| l.strip_prefix("content-length:").map(str::to_owned))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    conn.read_exact(&mut body).ok()?;
    Some((head, String::from_utf8_lossy(&body).into_owned()))
}

fn respond(status: u16, kind: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn answer(models: &[(&str, Beh)], head: &str, body: &str) -> String {
    if head.starts_with("GET /v1/models") {
        let items: Vec<String> = models
            .iter()
            .map(|(id, _)| format!("{{\"id\":\"{id}\"}}"))
            .collect();
        return respond(
            200,
            "application/json",
            &format!("{{\"data\":[{}]}}", items.join(",")),
        );
    }
    let json: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let model = json["model"].as_str().unwrap_or("");
    let beh = models.iter().find(|(id, _)| *id == model).map(|(_, b)| *b);
    match beh {
        Some(Beh::Good) if json["stream"] == true => respond(
            200,
            "text/event-stream",
            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n",
        ),
        Some(Beh::Good) => respond(
            200,
            "application/json",
            "{\"choices\":[{\"message\":{\"content\":\"hi\"}}]}",
        ),
        Some(Beh::Status(code, text)) => respond(
            code,
            "application/json",
            &format!("{{\"error\":{{\"message\":\"{text}\"}}}}"),
        ),
        Some(Beh::Disguised(text)) => respond(
            200,
            "application/json",
            &format!("{{\"error\":{{\"message\":\"{text}\"}}}}"),
        ),
        None => respond(404, "application/json", "{}"),
    }
}

impl Mock {
    pub fn start(models: &'static [(&'static str, Beh)]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let (heads, stop) = (
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicBool::new(false)),
        );
        let (h, s) = (heads.clone(), stop.clone());
        std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let Ok((mut conn, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                if let Some((head, body)) = read_request(&mut conn) {
                    let reply = answer(models, &head, &body);
                    h.lock().unwrap().push(format!("{head}{body}"));
                    let _ = conn.write_all(reply.as_bytes());
                }
            }
        });
        Self { base, heads, stop }
    }

    /// Every request seen so far: head then body.
    pub fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}
