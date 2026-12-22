//! Chunk 5 against the real binary: store a fake key, verify models live against a loopback mock,
//! chat through the broker, log out. The interactive `/connect`, `/models` and `/refresh-models`
//! screens need a TTY (bare `athena` refuses without one, with no bypass), so their round trip
//! runs in-process in src/cmd/interactive/round_trip_tests.rs.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "../src/cmd/interactive/mock.rs"]
mod mock;
use mock::{Beh, Mock};

const KEY: &str = "FAKEKEY-chunk5-bin-0123456789";
const PASSPHRASE: &str = "fake-test-passphrase-chunk5";
static MIX: [(&str, Beh); 6] = [
    ("good-model", Beh::Good),
    ("retired-model", Beh::Status(410, "BODYTEXT-gone")),
    ("unentitled-404", Beh::Status(404, "BODYTEXT-missing")),
    ("unentitled-404b", Beh::Status(404, "BODYTEXT-forbidden")),
    ("text-embed-3", Beh::Good),
    ("disguised-model", Beh::Disguised("BODYTEXT-disguised")),
];

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(base: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Two tests can start within one clock tick, so the time alone is not unique.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("athena-c5-{}-{nanos}-{n}", std::process::id()));
        fs::create_dir_all(root.join("home")).unwrap();
        fs::create_dir_all(root.join("ws")).unwrap();
        let config = format!("[providers.ollama]\nbase_url = \"{base}\"\n");
        fs::write(root.join("home").join("config.toml"), config).unwrap();
        Self(root)
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_athena"));
        cmd.args(args)
            .current_dir(self.0.join("ws"))
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("ATHENA_HOME", self.home())
            .env("ATHENA_VAULT_PASSPHRASE", PASSPHRASE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in ["ATHENA_API_KEY", "OLLAMA_API_KEY", "ATHENA_MODEL"] {
            cmd.env_remove(var);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn read(&self, name: &str) -> String {
        String::from_utf8_lossy(&fs::read(self.home().join(name)).unwrap_or_default()).into_owned()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_clean(label: &str, shown: &str) {
    let lower = shown.to_ascii_lowercase();
    for s in [KEY, "BODYTEXT", "bearer", "authorization"] {
        assert!(
            !lower.contains(&s.to_ascii_lowercase()),
            "{s} leaked in {label}"
        );
    }
}

#[test]
fn store_refresh_chat_and_logout_leak_nothing_and_stay_fast() {
    let started = std::time::Instant::now();
    let mock = Mock::start(&MIX);
    let sb = Sandbox::new(&mock.base);
    let mut shown = Vec::new();

    // The key is for a local-runtime id, which is local-only by default: allow it explicitly.
    let allow = sb.run(&["auth", "policy", "set", "ollama", "any_configured"], "");
    assert!(allow.status.success(), "{}", text(&allow));
    let login = sb.run(&["auth", "login", "ollama"], &format!("{KEY}\n"));
    assert!(login.status.success(), "{}", text(&login));
    let vault = sb.read("credentials.vault");
    assert!(!vault.is_empty() && !vault.contains(KEY));
    shown.push(text(&login));

    let refresh = sb.run(&["models", "ollama", "--refresh"], "");
    assert!(refresh.status.success(), "{}", text(&refresh));
    assert!(
        text(&refresh).contains("ollama: 1 verified, 5 not verified"),
        "{}",
        text(&refresh)
    );
    let cache = sb.read("catalog_cache.json");
    for code in ["ModelRetired", "ModelUnentitled", "NotChat", "Malformed"] {
        assert!(cache.contains(code), "{code} missing from the cache");
    }
    shown.push(text(&refresh));

    // A new process chats through the broker; the mock sees the key as a header, nothing else does.
    let chat = sb.run(&["--model", "ollama/good-model", "exec", "hello"], "");
    assert!(chat.status.success(), "{}", text(&chat));
    assert!(String::from_utf8_lossy(&chat.stdout).contains("hi"));
    let sent: Vec<String> = mock
        .heads()
        .into_iter()
        .filter(|h| h.contains("\"stream\":true"))
        .collect();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].to_ascii_lowercase().contains(&format!(
        "authorization: bearer {}",
        KEY.to_ascii_lowercase()
    )));
    shown.push(text(&chat));

    let logout = sb.run(&["auth", "logout", "ollama"], "");
    assert!(logout.status.success(), "{}", text(&logout));
    let status = sb.run(&["auth", "status"], "");
    assert!(text(&status).contains("ollama: none"), "{}", text(&status));
    assert!(!sb.read("credentials.vault").contains(KEY));
    shown.extend([text(&logout), text(&status)]);

    for (i, s) in shown.iter().enumerate() {
        assert_clean(&format!("output {i}"), s);
    }
    for name in ["credentials.vault", "catalog_cache.json", "config.toml"] {
        assert_clean(name, &sb.read(name));
    }
    assert!(started.elapsed().as_secs() < 60);
    assert!(!Path::new("catalog_cache.json").exists());
}
