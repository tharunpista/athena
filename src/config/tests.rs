use super::*;
use clap::Parser;

fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_owned())
    }
}

fn not_found() -> io::Result<String> {
    Err(io::ErrorKind::NotFound.into())
}

fn load(
    args: &[&str],
    vars: &[(&str, &str)],
    file: Option<&str>,
    flag: Option<u32>,
) -> Result<Config, AppError> {
    let cli = Cli::try_parse_from(args).expect("args parse");
    let read = file.map_or_else(not_found, |text| Ok(text.to_owned()));
    Config::load_with(&cli, flag, &env(vars), Path::new("/x/config.toml"), read).map(|(_, c)| c)
}

const FILE: &str = "model = \"f/m\"\nmode = \"plan\"\nmax_turns = 5\ntimeout_secs = 7\n";
const ENV: &[(&str, &str)] = &[
    ("ATHENA_MODEL", "e/m"),
    ("ATHENA_MODE", "auto"),
    ("ATHENA_MAX_TURNS", "9"),
    ("ATHENA_TIMEOUT_SECS", "11"),
];

fn provider(c: &Config) -> &str {
    c.model.as_ref().map_or("unset", |m| m.provider.as_str())
}

#[test]
fn defaults_apply_without_file_or_env() {
    let c = load(&["athena"], &[], None, None).unwrap();
    assert!(c.model.is_none());
    assert_eq!(
        (c.mode, c.max_turns, c.timeout_secs),
        (WorkMode::Manual, 25, 60)
    );
}

#[test]
fn file_beats_defaults() {
    let c = load(&["athena"], &[], Some(FILE), None).unwrap();
    assert_eq!(provider(&c), "f");
    assert_eq!(
        (c.mode, c.max_turns, c.timeout_secs),
        (WorkMode::Plan, 5, 7)
    );
}

#[test]
fn env_beats_file() {
    let c = load(&["athena"], ENV, Some(FILE), None).unwrap();
    assert_eq!(provider(&c), "e");
    assert_eq!(
        (c.mode, c.max_turns, c.timeout_secs),
        (WorkMode::Auto, 9, 11)
    );
}

#[test]
fn cli_beats_env() {
    let args = ["athena", "--model", "c/m", "--mode", "manual", "doctor"];
    let c = load(&args, ENV, Some(FILE), Some(3)).unwrap();
    assert_eq!(provider(&c), "c");
    assert_eq!((c.mode, c.max_turns), (WorkMode::Manual, 3));
    assert_eq!(c.timeout_secs, 11);
}

#[test]
fn empty_env_value_counts_as_unset() {
    let vars = [("ATHENA_MODE", ""), ("ATHENA_MAX_TURNS", "")];
    let c = load(&["athena"], &vars, Some(FILE), None).unwrap();
    assert_eq!((c.mode, c.max_turns), (WorkMode::Plan, 5));
}

#[test]
fn invalid_env_values_are_config_errors() {
    for (k, v) in [
        ("ATHENA_MODE", "yolo"),
        ("ATHENA_MAX_TURNS", "0"),
        ("ATHENA_MODEL", "bad"),
        ("ATHENA_TIMEOUT_SECS", "0"),
    ] {
        let err = load(&["athena"], &[(k, v)], None, None).unwrap_err();
        assert!(matches!(err, AppError::Config(_)), "{k}={v}");
    }
}

fn config_err(file: &str) -> String {
    match load(&["athena"], &[], Some(file), None) {
        Err(AppError::Config(msg)) => msg,
        other => panic!("expected Config error, got {other:?}"),
    }
}

#[test]
fn unknown_fields_are_rejected_without_echoing_values() {
    for text in [
        "api_key = \"sk-123\"",
        "modle = \"sk-123\"",
        "[providers.x]\nbase_url = \"https://a.b\"\nkey = \"sk-123\"",
    ] {
        let msg = config_err(text);
        assert!(!msg.contains("sk-123"), "{msg}");
        assert!(msg.contains("config.toml"), "{msg}");
    }
}

#[test]
fn non_dashboard_urls_are_checked_at_load_but_dashboards_stay_loadable() {
    for url in ["https://10.0.0.5/v1", "https://10.0.0.5"] {
        let text = format!("[providers.x]\nbase_url = \"{url}\"");
        let msg = config_err(&text);
        assert!(!msg.contains("10.0.0.5"), "{msg}");
    }
    let text = "[providers.nvidia]\nbase_url = \"https://build.nvidia.com/settings/api-keys\"";
    assert!(load(&["athena"], &[], Some(text), None).is_ok());
}

#[test]
fn syntax_errors_and_bad_values_never_echo_contents() {
    for text in [
        "TOPSECRET = = =",
        "model = \"TOPSECRET\"",
        "max_turns = 0\n# TOPSECRET",
        "timeout_secs = 0\n# TOPSECRET",
        "mode = \"TOPSECRET\"",
        "[providers.x]\nbase_url = \"http://TOPSECRET\"",
    ] {
        let msg = config_err(text);
        assert!(!msg.contains("TOPSECRET"), "{text}: {msg}");
    }
}

#[test]
fn unreadable_file_is_a_config_error_naming_the_path() {
    let read = Err(io::ErrorKind::PermissionDenied.into());
    let cli = Cli::try_parse_from(["athena"]).unwrap();
    let err = Config::load_with(&cli, None, &env(&[]), Path::new("/x/config.toml"), read);
    match err {
        Err(AppError::Config(msg)) => assert!(msg.contains("config.toml"), "{msg}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn bom_prefixed_file_parses() {
    let text = format!("\u{feff}{FILE}");
    assert_eq!(
        load(&["athena"], &[], Some(&text), None).unwrap().max_turns,
        5
    );
}

#[test]
fn providers_are_kept_by_name() {
    let text = "[providers.ollama]\nbase_url = \"http://localhost:11434/v1\"";
    let c = load(&["athena"], &[], Some(text), None).unwrap();
    assert_eq!(c.providers.keys().collect::<Vec<_>>(), ["ollama"]);
}

#[test]
fn base_url_rules() {
    for ok in [
        "https://api.example.com/v1",
        "http://localhost:11434/v1",
        "http://127.0.0.1:8080/v1",
        "http://[::1]:8080/v1",
    ] {
        assert!(parse_base_url(ok).is_ok(), "{ok}");
    }
    for bad in [
        "http://api.example.com/v1",
        "https://user:pass@api.example.com/v1",
        "ftp://x",
        "https://",
        "https://a.b/ v1",
        "https://a.b/\u{7}",
        "http://localhost@evil.com/",
        "http://localhost.evil.com/",
        "http://localhost\\@evil.com/",
    ] {
        assert!(parse_base_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn base_url_authority_parsing() {
    for bad in [
        "https://example.com:/v1",
        "https://example.com:abc/v1",
        "https://example.com:99999/v1",
        "https://[invalid/v1",
        "https://[]/v1",
        "https://[::1]x/v1",
        "https://[::1]:/v1",
        "http://[::2]:8080/v1",
        "http://localhost:/v1",
    ] {
        assert!(parse_base_url(bad).is_err(), "{bad}");
    }
    for ok in [
        "http://[::1]/v1",
        "http://[::1]:8080/v1",
        "https://[::2]:443/v1",
    ] {
        assert!(parse_base_url(ok).is_ok(), "{ok}");
    }
}

#[test]
fn athena_mode_is_case_sensitive() {
    for ok in ["manual", "auto", "plan"] {
        assert!(
            load(&["athena"], &[("ATHENA_MODE", ok)], None, None).is_ok(),
            "{ok}"
        );
    }
    for bad in ["MANUAL", "AUTO"] {
        let err = load(&["athena"], &[("ATHENA_MODE", bad)], None, None).unwrap_err();
        assert!(matches!(err, AppError::Config(_)), "{bad}");
    }
}

#[test]
fn missing_file_yields_defaults() {
    let file = parse_file(Path::new("/x/config.toml"), not_found()).unwrap();
    assert!(file.is_none());
}

#[test]
fn paths_prefer_se_home_then_userprofile_then_home() {
    let cwd = Path::new("/work");
    let p = |vars: &[(&str, &str)]| AppPaths::from_lookup(&env(vars), cwd);
    let all = [("ATHENA_HOME", "/s"), ("USERPROFILE", "/u"), ("HOME", "/h")];
    assert_eq!(p(&all).unwrap().athena_home, Path::new("/s"));
    assert_eq!(p(&all[1..]).unwrap().athena_home, Path::new("/u/.athena"));
    assert_eq!(p(&all[2..]).unwrap().athena_home, Path::new("/h/.athena"));
    let empty = [("ATHENA_HOME", ""), ("HOME", "/h")];
    let paths = p(&empty).unwrap();
    assert_eq!(paths.config_file, Path::new("/h/.athena/config.toml"));
    assert_eq!(paths.sessions_dir, Path::new("/h/.athena/sessions"));
    assert!(matches!(p(&[]), Err(AppError::Config(_))));
}

#[test]
fn base_url_errors_are_fixed_wording_and_ok_returns_the_url() {
    assert_eq!(parse_base_url("https://a.b/v1").unwrap(), "https://a.b/v1");
    let msg = parse_base_url("http://TOPSECRET.example/").unwrap_err();
    assert!(!msg.contains("TOPSECRET"), "{msg}");
}

#[test]
fn missing_home_is_a_fixed_config_error() {
    let cwd = Path::new("/work");
    let cases: [&[(&str, &str)]; 2] = [
        &[],
        &[("ATHENA_HOME", ""), ("USERPROFILE", ""), ("HOME", "")],
    ];
    for vars in cases {
        match AppPaths::from_lookup(&env(vars), cwd) {
            Err(AppError::Config(msg)) => {
                assert_eq!(msg, "cannot locate a home directory: set ATHENA_HOME")
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn invalid_utf8_read_error_names_the_file_not_the_content() {
    let read = Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "TOPSECRET bytes",
    ));
    let cli = Cli::try_parse_from(["athena"]).unwrap();
    match Config::load_with(&cli, None, &env(&[]), Path::new("/x/config.toml"), read) {
        Err(AppError::Config(msg)) => {
            assert!(
                msg.contains("config.toml") && msg.contains("InvalidData"),
                "{msg}"
            );
            assert!(!msg.contains("TOPSECRET"), "{msg}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn load_with_reports_status_labels() {
    let cli = Cli::try_parse_from(["athena"]).unwrap();
    let path = Path::new("/x/config.toml");
    let label = |read| {
        Config::load_with(&cli, None, &env(&[]), path, read)
            .unwrap()
            .0
    };
    assert_eq!(label(not_found()), "default (file not found)");
    assert_eq!(label(Ok(FILE.to_owned())), "loaded");
}

#[test]
fn parse_timeout_accepts_only_positive_whole_numbers() {
    assert_eq!(parse_timeout("1"), Ok(1));
    for bad in ["0", "-1", "x", ""] {
        assert!(parse_timeout(bad).is_err(), "{bad}");
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("athena-config-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn file(&self) -> PathBuf {
        self.0.join("config.toml")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn load_disk(path: &Path) -> Config {
    let cli = Cli::try_parse_from(["athena"]).unwrap();
    let read = fs::read_to_string(path);
    Config::load_with(&cli, None, &env(&[]), path, read)
        .unwrap()
        .1
}

fn entry(base_url: &str) -> ProviderEntry {
    ProviderEntry {
        base_url: base_url.into(),
        device_url: None,
        token_url: None,
    }
}

fn model_ref(raw: &str) -> ModelRef {
    parse_model(raw).unwrap()
}

#[test]
fn save_default_model_creates_a_missing_file() {
    let dir = TempDir::new("model-create");
    save_default_model(&dir.file(), &model_ref("openai/gpt-4o")).unwrap();
    let c = load_disk(&dir.file());
    let m = c.model.unwrap();
    assert_eq!(
        (m.provider.as_str(), m.model.as_str()),
        ("openai", "gpt-4o")
    );
}

#[test]
fn save_default_model_preserves_other_settings() {
    let dir = TempDir::new("model-keep");
    fs::create_dir_all(&dir.0).unwrap();
    let text = "model = \"a/b\"\nmode = \"plan\"\nmax_turns = 3\ntimeout_secs = 9\n\
                [providers.openai]\nbase_url = \"https://proxy.example/v1\"\n";
    fs::write(dir.file(), text).unwrap();
    save_default_model(&dir.file(), &model_ref("groq/llama")).unwrap();
    let c = load_disk(&dir.file());
    assert_eq!(provider(&c), "groq");
    assert_eq!(
        (c.mode, c.max_turns, c.timeout_secs),
        (WorkMode::Plan, 3, 9)
    );
    assert_eq!(c.providers["openai"].base_url, "https://proxy.example/v1");
}

#[test]
fn save_default_model_refuses_a_corrupt_file_without_echoing_it() {
    let dir = TempDir::new("model-corrupt");
    fs::create_dir_all(&dir.0).unwrap();
    fs::write(dir.file(), "TOPSECRET = = =").unwrap();
    let err = save_default_model(&dir.file(), &model_ref("a/b")).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("config.toml") && !msg.contains("TOPSECRET"),
        "{msg}"
    );
    assert_eq!(fs::read_to_string(dir.file()).unwrap(), "TOPSECRET = = =");
}

#[test]
fn save_provider_writes_and_keeps_other_tables() {
    let dir = TempDir::new("prov-write");
    fs::create_dir_all(&dir.0).unwrap();
    let text = "mode = \"auto\"\n[providers.other]\nbase_url = \"https://o.example/v1\"\n";
    fs::write(dir.file(), text).unwrap();
    save_provider(
        &dir.file(),
        "my-prov_1",
        &entry("https://api.example.com/v1"),
    )
    .unwrap();
    let c = load_disk(&dir.file());
    assert_eq!(c.mode, WorkMode::Auto);
    assert_eq!(
        c.providers["my-prov_1"].base_url,
        "https://api.example.com/v1"
    );
    assert_eq!(c.providers["other"].base_url, "https://o.example/v1");
}

#[test]
fn save_provider_rejects_bad_input_without_touching_disk() {
    let dir = TempDir::new("prov-reject");
    let good = "https://api.example.com/v1";
    let with_device = |url: &str| ProviderEntry {
        device_url: Some(url.into()),
        ..entry(good)
    };
    let cases = [
        ("p", entry("http://api.example.com/v1")),
        ("p", entry("https://user:pass@api.example.com/v1")),
        ("", entry(good)),
        ("../x", entry(good)),
        ("a b", entry(good)),
        ("p", with_device("http://evil.example/device")),
    ];
    for (id, bad) in cases {
        let err = save_provider(&dir.file(), id, &bad).unwrap_err();
        assert!(matches!(err, AppError::Config(_)), "{id}");
        assert!(!dir.0.exists(), "{id}: directory or file was created");
    }
}

#[test]
fn save_leaves_no_temp_file_behind() {
    let dir = TempDir::new("no-temp");
    save_provider(&dir.file(), "p", &entry("https://api.example.com/v1")).unwrap();
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["config.toml"]);
}

#[test]
fn provider_device_fields_round_trip() {
    let dir = TempDir::new("prov-roundtrip");
    let full = ProviderEntry {
        base_url: "https://api.example.com/v1".into(),
        device_url: Some("https://auth.example.com/device".into()),
        token_url: Some("https://auth.example.com/token".into()),
    };
    save_provider(&dir.file(), "p", &full).unwrap();
    let c = load_disk(&dir.file());
    let back = &c.providers["p"];
    assert_eq!(back.device_url.as_deref(), full.device_url.as_deref());
    assert_eq!(back.token_url.as_deref(), full.token_url.as_deref());
}

#[test]
fn bad_device_or_token_url_in_a_file_is_rejected_without_echo() {
    for field in ["device_url", "token_url"] {
        let text = format!(
            "[providers.x]\nbase_url = \"https://a.b\"\n{field} = \"http://TOPSECRET.example\""
        );
        let msg = config_err(&text);
        assert!(!msg.contains("TOPSECRET"), "{msg}");
    }
}

#[test]
fn base_url_only_provider_table_still_parses() {
    let c = load(
        &["athena"],
        &[],
        Some("[providers.x]\nbase_url = \"https://a.b/v1\""),
        None,
    )
    .unwrap();
    assert!(c.providers["x"].device_url.is_none() && c.providers["x"].token_url.is_none());
}

#[test]
fn a_loopback_or_plain_http_endpoint_is_refused_for_non_local_providers() {
    for text in [
        "[providers.nvidia]\nbase_url = \"http://127.0.0.1:9/v1\"",
        "[providers.custom]\nbase_url = \"https://169.254.169.254/v1\"",
        "[providers.custom]\nbase_url = \"http://api.example.com/v1\"",
    ] {
        match load(&["athena"], &[], Some(text), None) {
            Err(AppError::Config(msg)) => assert!(!msg.contains("169.254"), "{msg}"),
            other => panic!("{text}: {other:?}"),
        }
    }
    let ok = "[providers.lmstudio]\nbase_url = \"http://127.0.0.1:1234/v1\"";
    assert!(load(&["athena"], &[], Some(ok), None).is_ok());
}

#[test]
fn custom_providers_may_use_loopback_but_not_lan_or_metadata_addresses() {
    for url in [
        "http://127.0.0.1:8080/v1",
        "http://[::1]:8080/v1",
        "https://127.0.0.1:8443/v1",
        "http://localhost:8080/v1",
    ] {
        let text = format!(
            "[providers.mylocal]
base_url = \"{url}\""
        );
        assert!(load(&["athena"], &[], Some(&text), None).is_ok(), "{url}");
    }
    for url in [
        "http://10.0.0.5/v1",
        "https://10.0.0.5/v1",
        "https://192.168.1.2/v1",
        "https://172.16.0.1/v1",
        "https://100.64.0.1/v1",
        "https://[fd00::1]/v1",
        "https://[fe80::1]/v1",
        "http://169.254.169.254/v1",
        "https://169.254.169.254/v1",
        "http://example.com/v1",
    ] {
        let text = format!(
            "[providers.mylocal]
base_url = \"{url}\""
        );
        assert!(load(&["athena"], &[], Some(&text), None).is_err(), "{url}");
    }
}

#[test]
fn rejected_base_urls_say_why_without_echoing_them() {
    let scheme = "must use https, or http only for a local provider on localhost";
    let address = "private or loopback addresses are not allowed for this provider";
    let creds = "credentials in the URL are not allowed; put the key in `athena auth login`";
    for (url, reason) in [
        ("http://api.example.com/v1", scheme),
        ("http://user:pw@api.example.com/v1", creds),
        ("https://user:pw@api.example.com/v1", creds),
        ("http://10.0.0.5/v1", scheme),
        ("https://10.0.0.5/v1", address),
    ] {
        let msg = config_err(&format!("[providers.x]\nbase_url = \"{url}\""));
        assert!(msg.contains(reason), "{url}: {msg}");
        assert!(!msg.contains("10.0.0.5") && !msg.contains("pw@"), "{msg}");
    }
}

#[test]
fn credentials_in_a_base_url_get_their_own_reason_and_are_never_echoed() {
    let msg = parse_base_url("https://user:TOPSECRET@api.example.com/v1").unwrap_err();
    assert_eq!(
        msg,
        "credentials in the URL are not allowed; put the key in `athena auth login`"
    );
    assert!(!msg.contains("TOPSECRET") && !msg.contains("api.example"));
    // Other rejections keep the general rule.
    assert!(parse_base_url("ftp://a.b").unwrap_err().contains("https"));
}
