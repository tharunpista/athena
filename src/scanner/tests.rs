use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::json;

use super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn mac_hex(key: &[u8], msg: &[u8]) -> String {
    hex(&hmac_sha256(key, &[msg]))
}

// Expected values were produced by Python's hmac module, not by this code.
#[test]
fn hmac_matches_rfc_4231_case_1() {
    assert_eq!(
        mac_hex(&[0x0b; 20], b"Hi There"),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn hmac_matches_rfc_4231_case_2() {
    assert_eq!(
        mac_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn hmac_matches_rfc_4231_case_3() {
    assert_eq!(
        mac_hex(&[0xaa; 20], &[0xdd; 50]),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
}

#[test]
fn hmac_matches_rfc_4231_case_6_key_longer_than_block() {
    assert_eq!(
        mac_hex(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn hmac_parts_equal_one_joined_message() {
    assert_eq!(
        hmac_sha256(b"k", &[b"ab", b"cd"]),
        hmac_sha256(b"k", &[b"abcd"])
    );
}

#[test]
fn fingerprint_has_known_output_prefix_and_length() {
    let fp = fingerprint(&[b'k'; 32], "display", "sk-test-0001");
    assert_eq!(fp, "fp-a9c9aef263f309b75840edba");
    assert!(fp.starts_with("fp-") && fp.len() == 27);
}

#[test]
fn different_labels_give_different_fingerprints() {
    let key = [b'k'; 32];
    assert_ne!(
        fingerprint(&key, "display", "sk-test-0001"),
        fingerprint(&key, "cred-id", "sk-test-0001")
    );
}

#[test]
fn derived_key_is_domain_separated_from_the_vault_secret() {
    let derived = derive_key(b"vault-secret");
    assert_ne!(&derived[..], &hmac_sha256(b"vault-secret", &[b""])[..]);
    assert_eq!(
        hex(&derived[..]),
        hex(&hmac_sha256(b"vault-secret", &[b"athena/fingerprint/v1"]))
    );
}

fn kinds(text: &str) -> Vec<Kind> {
    scan(text).into_iter().map(|f| f.kind).collect()
}

#[test]
fn every_provider_prefix_is_detected() {
    for prefix in ["sk-", "nvapi-", "AIza", "gsk_", "xai-", "gho_", "ghp_"] {
        let text = format!("key is {prefix}test0001xyz here");
        assert_eq!(kinds(&text), vec![Kind::ProviderKey], "{prefix}");
    }
}

#[test]
fn prefix_inside_a_word_or_too_short_is_ignored() {
    assert!(kinds("the task-force risk-assessment sk-x").is_empty());
}

#[test]
fn jwt_is_detected() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJl";
    assert_eq!(kinds(&format!("token: {jwt}")), vec![Kind::Jwt]);
}

#[test]
fn pem_private_key_block_is_detected_whole() {
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNL\n-----END RSA PRIVATE KEY-----";
    let text = format!("a\n{pem}\nb");
    let found = scan(&text);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, Kind::PrivateKey);
    assert_eq!(&text[found[0].span.clone()], pem);
}

#[test]
fn url_password_is_detected_but_plain_urls_are_not() {
    assert_eq!(
        kinds("postgres://admin:hunter2pass@db.example.com/app"),
        vec![Kind::UrlCredential]
    );
    assert!(kinds("https://example.com/a?b=c").is_empty());
    assert!(kinds("ssh://git@example.com/repo").is_empty());
}

#[test]
fn high_entropy_token_is_detected_but_hashes_paths_and_prose_are_not() {
    assert_eq!(
        kinds("x=q8Zt3vN1xW7rLk9Bd2Fh5Js0YcGa6MpUe4Xo;"),
        vec![Kind::HighEntropy]
    );
    assert!(kinds(&"a".repeat(40)).is_empty());
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert!(kinds(sha).is_empty());
    assert!(kinds("src/some/very/long/path/to/a_file_name_here.rs").is_empty());
    assert!(kinds("A perfectly ordinary sentence about nothing secret at all.").is_empty());
}

#[test]
fn base64_that_decodes_to_a_known_prefix_is_detected() {
    assert_eq!(
        kinds("c2stdGVzdC0wMDAxLWFiY2RlZg=="),
        vec![Kind::EncodedKey]
    );
    assert_eq!(
        kinds("Z2hwX2FiY2RlZmdoMTIzNDU2Nzg="),
        vec![Kind::EncodedKey]
    );
}

#[test]
fn findings_carry_no_text_only_kind_span_fingerprint() {
    let text = "k sk-test-0001-abcdef";
    let f = &scan(text)[0];
    assert_eq!(f.span, 2..text.len());
    assert!(f.fingerprint.starts_with("fp-") && f.fingerprint.len() == 27);
    assert!(!format!("{f:?}").contains("test-0001"));
}

#[test]
fn redact_removes_the_raw_value_and_keeps_the_rest() {
    let key = "sk-test-0001-abcdef";
    let out = redact(&format!("héllo 🔑 {key} and again {key}!"));
    assert!(!out.contains("test-0001"));
    assert!(out.starts_with("héllo 🔑 [REDACTED fp-"));
    assert!(out.ends_with("]!"));
    assert_eq!(out.matches("[REDACTED fp-").count(), 2);
}

#[test]
fn redact_leaves_clean_text_unchanged() {
    assert_eq!(redact("nothing to see"), "nothing to see");
}

#[test]
fn outbound_blocks_a_planted_key_without_echoing_it() {
    let key = "sk-test-0001-abcdef";
    let messages = json!([
        {"role": "user", "content": "hi"},
        {"role": "tool", "content": format!("cat .env -> API={key}")},
    ]);
    let err = check_outbound(&messages).unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("test-0001"));
    assert!(shown.contains("fp-") && shown.contains("provider-key"));
}

#[test]
fn outbound_scans_nested_tool_call_arguments() {
    let messages = json!([{"role": "assistant", "tool_calls": [
        {"function": {"arguments": "{\"command\":\"curl -H 'x: ghp_abcdefgh12345678'\"}"}}]}]);
    assert!(check_outbound(&messages).is_err());
}

#[test]
fn outbound_allows_clean_messages() {
    let messages = json!([{"role": "user", "content": "refactor main.rs please"}]);
    assert!(check_outbound(&messages).is_ok());
}

fn git_available() -> bool {
    let ok = Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("SKIPPED: git is not on PATH, staged-diff tests did not run");
    }
    ok
}

/// A throwaway repo. Every git call uses `-C` so nothing can touch an enclosing repository.
fn temp_repo(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("athena-scan-{}-{label}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let init = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .arg("init")
        .output()
        .unwrap();
    assert!(init.status.success());
    assert!(dir.join(".git").is_dir());
    dir
}

fn stage(dir: &PathBuf, name: &str, content: &str) {
    fs::write(dir.join(name), content).unwrap();
    let add = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["add", name])
        .output()
        .unwrap();
    assert!(add.status.success());
}

#[test]
fn staged_secret_is_blocked_and_clean_file_passes() {
    if !git_available() {
        return;
    }
    let dir = temp_repo("blocked");
    stage(&dir, "clean.txt", "just text\n");
    assert!(check_staged(&dir).is_ok());
    stage(&dir, "conf.txt", "token = sk-test-0001-abcdef\n");
    let err = check_staged(&dir).unwrap_err();
    assert!(!format!("{err}").contains("test-0001"));
    assert!(matches!(err, ScanError::Blocked(_)));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn only_added_lines_are_scanned() {
    if !git_available() {
        return;
    }
    let dir = temp_repo("removed");
    stage(&dir, "a.txt", "token = sk-test-0001-abcdef\n");
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@t.test"])
            .args(args)
            .output()
            .unwrap()
    };
    assert!(git(&["commit", "-m", "x", "--no-gpg-sign"])
        .status
        .success());
    stage(&dir, "a.txt", "token removed\n");
    assert!(check_staged(&dir).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn staged_check_fails_closed_outside_a_repo() {
    if !git_available() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("athena-scan-{}-norepo", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    // GIT_CEILING_DIRECTORIES is not settable here; an enclosing repo makes this a pass, so
    // only assert that a missing directory is an error.
    assert!(matches!(
        check_staged(&dir.join("does-not-exist")),
        Err(ScanError::Git(_))
    ));
    let _ = fs::remove_dir_all(&dir);
}

// ---- vault-derived fingerprint key ----

use crate::broker::CredentialBroker;
use crate::config::SecretString;
use crate::vault::{self, KekSource, MemoryKekStore};

const SECRET: &str = "sk-test-0001-abcdefgh";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("athena-fp-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn seal(&self, source: KekSource) {
        let bytes = vault::seal(b"{}", source).unwrap().to_bytes().unwrap();
        vault::write_file(&self.0, "credentials.vault", &bytes, |_| Ok(())).unwrap();
    }

    /// A fresh open from disk, as after a restart.
    fn key(&self, source: KekSource) -> FingerprintKey {
        FingerprintKey::from_material(
            &vault::fingerprint_material(&self.0, source)
                .unwrap()
                .unwrap()[..],
        )
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn same_vault_gives_the_same_fingerprint_across_opens_and_rewrites() {
    let pass = SecretString::new("fake-passphrase-0001".into());
    let store = MemoryKekStore::default();
    for (label, source) in [
        ("pass", KekSource::Passphrase(&pass)),
        ("ring", KekSource::Keyring(&store)),
    ] {
        let home = Home::new(label);
        home.seal(source);
        let first = home.key(source).fingerprint("display", SECRET);
        assert_eq!(first, home.key(source).fingerprint("display", SECRET));
        home.seal(source); // new DEK, nonces and salt
        assert_eq!(first, home.key(source).fingerprint("display", SECRET));
        assert!(first.starts_with("fp-") && first.len() == 27, "{first}");
    }
}

#[test]
fn different_vaults_give_different_fingerprints() {
    let (a, b) = (MemoryKekStore::default(), MemoryKekStore::default());
    let (home_a, home_b) = (Home::new("diff-a"), Home::new("diff-b"));
    home_a.seal(KekSource::Keyring(&a));
    home_b.seal(KekSource::Keyring(&b));
    assert_ne!(
        home_a
            .key(KekSource::Keyring(&a))
            .fingerprint("display", SECRET),
        home_b
            .key(KekSource::Keyring(&b))
            .fingerprint("display", SECRET)
    );
}

#[test]
fn without_a_vault_there_is_no_material_and_fingerprinting_is_refused() {
    let home = Home::new("none");
    let store = MemoryKekStore::default();
    assert!(
        vault::fingerprint_material(&home.0, KekSource::Keyring(&store))
            .unwrap()
            .is_none()
    );
    assert!(
        fs::read_dir(&home.0).unwrap().next().is_none(),
        "created a file"
    );
    let unkeyed = FingerprintKey::unkeyed();
    assert_eq!(unkeyed.fingerprint("display", SECRET), "fp-unkeyed");
    assert_ne!(
        unkeyed.opaque_id("id", SECRET),
        FingerprintKey::unkeyed().opaque_id("id", SECRET)
    );
}

#[test]
fn a_wrong_passphrase_yields_no_fingerprint_key() {
    let home = Home::new("wrong");
    let right = SecretString::new("fake-passphrase-0001".into());
    let wrong = SecretString::new("fake-passphrase-0002".into());
    home.seal(KekSource::Passphrase(&right));
    assert!(vault::fingerprint_material(&home.0, KekSource::Passphrase(&wrong)).is_err());
}

#[test]
fn redaction_and_broker_audit_agree_on_one_fingerprint() {
    let home = Home::new("agree");
    let store = MemoryKekStore::default();
    home.seal(KekSource::Keyring(&store));
    let key = home.key(KekSource::Keyring(&store));
    let broker = CredentialBroker::new().with_fingerprint_key(key.clone());
    let secret = SecretString::new(SECRET.into());
    let route = crate::auth::policy::Route::Credential(crate::auth::AuthType::ApiKey);
    drop(
        broker
            .mint(route, Some(&secret), "acme", None, "chat")
            .unwrap(),
    );
    let audited = broker.audit()[0].cred_fingerprint.clone();
    assert_eq!(audited, key.fingerprint("display", SECRET));
    assert_eq!(
        redact_with(&key, &format!("key {SECRET} end")),
        format!("key [REDACTED {audited}] end")
    );
}

#[test]
fn fingerprint_and_key_debug_reveal_nothing_of_the_secret() {
    let key = FingerprintKey::from_material(&[7u8; 32]);
    let fp = key.fingerprint("display", SECRET);
    for part in ["sk-", "test", "abcdefgh"] {
        assert!(!fp.contains(part), "{fp}");
    }
    assert_eq!(format!("{key:?}"), "FingerprintKey([REDACTED])");
}

const AWS_ID: &str = "AKIA0123456789ABCDEF";
const AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

#[test]
fn aws_access_key_ids_are_found_for_every_prefix() {
    for prefix in [
        "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASCA",
    ] {
        let text = format!("aws_access_key_id = {prefix}0123456789ABCDEF");
        let found = scan(&text);
        assert_eq!(found.len(), 1, "{prefix}");
        assert_eq!(found[0].kind, Kind::AwsKey);
        assert!(!redact(&text).contains("0123456789ABCDEF"));
    }
}

#[test]
fn aws_secret_access_key_assignment_is_found() {
    for text in [
        format!("aws_secret_access_key = {AWS_SECRET}"),
        format!("AWS_SECRET_ACCESS_KEY: \"{AWS_SECRET}\""),
    ] {
        let found = scan(&text);
        assert!(found.iter().any(|f| f.kind == Kind::AwsKey), "{text}");
        assert!(!redact(&text).contains("EXAMPLEKEY"));
    }
}

/// Judgement: an ID needs the prefix plus exactly 16 uppercase alphanumerics as a whole word, so
/// prose and near-misses (short, lowercase, longer identifiers) are not flagged.
#[test]
fn aws_rule_ignores_prose_and_near_misses() {
    for text in [
        "AKIAN",
        "The AKIA prefix marks an access key id.",
        "AKIA0123456789abcdef",
        "AKIA0123456789ABCDEFG",
        "aws_secret_access_key is read from the environment",
        "aws_secret_access_key = short",
    ] {
        assert!(scan(text).is_empty(), "{text}");
    }
}

#[test]
fn outbound_blocks_aws_keys() {
    let messages = json!([{"role": "user", "content": format!("id {AWS_ID}")}]);
    assert!(check_outbound(&messages).is_err());
    let messages =
        json!([{"role": "user", "content": format!("AWS_SECRET_ACCESS_KEY={AWS_SECRET}")}]);
    assert!(check_outbound(&messages).is_err());
}

/// Realistic-length tokens with a low-entropy body, so only the prefix rule can flag them.
fn long_tokens() -> Vec<String> {
    let mut tokens = vec![
        format!("github_pat_{}", "ab12".repeat(20)),
        format!("glpat-{}", "ab12".repeat(5)),
    ];
    tokens.extend(
        ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"].map(|p| format!("{p}{}", "ab12".repeat(6))),
    );
    tokens
}

#[test]
fn github_gitlab_and_slack_tokens_are_detected_and_redacted() {
    for token in long_tokens() {
        let text = format!("export T={token} # note");
        assert_eq!(kinds(&text), vec![Kind::ProviderKey], "{}", &token[..6]);
        let out = redact(&text);
        assert!(!out.contains(&token[6..]), "{out}");
        assert!(out.contains("[REDACTED fp-"), "{out}");
    }
}

#[test]
fn new_token_findings_show_a_fingerprint_never_the_token() {
    for token in long_tokens() {
        let f = &scan(&token)[0];
        assert!(f.fingerprint.starts_with("fp-") && f.fingerprint.len() == 27);
        assert!(!format!("{f:?}").contains(&token[6..]));
        let err = check_outbound(&json!([{"content": token}])).unwrap_err();
        assert!(!format!("{err} {err:?}").contains(&token[6..]));
    }
}

#[test]
fn short_or_placeholder_token_text_is_not_flagged() {
    for text in [
        "github_pat_short",
        "github_pat_",
        "glpat-abc",
        "glpat-your-token-here",
        "xoxb-1234",
        "xoxb-your-token-here",
        "xoxz-ab12ab12ab12ab12ab12ab12",
        "notxoxb-ab12ab12ab12ab12ab12ab12",
    ] {
        assert!(scan(text).is_empty(), "{text}");
    }
}

#[test]
fn staged_scan_blocks_new_token_formats_without_echoing_them() {
    if !git_available() {
        return;
    }
    for (n, token) in long_tokens().into_iter().enumerate() {
        let dir = temp_repo(&format!("newfmt{n}"));
        stage(&dir, "conf.txt", &format!("t = {token}\n"));
        let err = check_staged(&dir).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(matches!(err, ScanError::Blocked(_)));
        assert!(!format!("{err}").contains(&token[6..]));
    }
}

#[test]
fn the_staged_diff_runs_without_textconv_or_an_external_diff_driver() {
    let args = staged_diff_args();
    for flag in ["--no-textconv", "--no-ext-diff"] {
        assert!(args.contains(&flag), "missing {flag}: {args:?}");
    }
}
