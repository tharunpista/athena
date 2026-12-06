//! `athena models`: list what each provider offers, live.

use std::io::Write;

use crate::auth::policy::{self, Refusal, Request, Route};
use crate::auth::subscription::{listed_models, ADAPTERS};
use crate::auth::{AuthError, AuthProviderId};
use crate::broker::{now_unix, CredentialBroker, Lease, LeaseKind};
use crate::cancel::CancelFlag;
use crate::catalog::scan;
use crate::catalog::{ProbeConfig, Target};
use crate::cli::Cli;
use crate::config::{process_env, AppPaths, Config, Env, SecretString};
use crate::credentials;
use crate::error::AppError;
use crate::provider;

/// Whether the policy would route `name` to a credential. A refused credential counts, so the
/// refusal is reported when the provider is queried; "nothing allowed" does not.
fn has_credential(name: &str, env: Env, paths: &AppPaths) -> Result<bool, AppError> {
    let id = AuthProviderId::new(name)?;
    let request = Request {
        provider: &id,
        model: None,
        requested: None,
        generic_key: false,
        session_key: None,
    };
    match policy::decide(paths, env, &request) {
        Ok(decision) => Ok(matches!(decision.route, Route::Credential(_))),
        Err(Refusal::Auth {
            error: AuthError::NoAllowedCredential { .. },
            ..
        }) => Ok(false),
        Err(Refusal::Auth { .. }) => Ok(true),
        Err(Refusal::Other(err)) => Err(err),
    }
}

/// Providers that are configured or have a credential.
fn default_targets(config: &Config, env: Env, paths: &AppPaths) -> Result<Vec<String>, AppError> {
    let mut targets = Vec::new();
    for name in provider::known_providers(&config.providers) {
        let wanted = config.providers.contains_key(&name) || has_credential(&name, env, paths)?;
        if wanted {
            targets.push(name);
        }
    }
    Ok(targets)
}

/// An explicit name is queried as given; otherwise only configured or credentialed providers.
fn select_targets(
    requested: Option<&str>,
    config: &Config,
    env: Env,
    paths: &AppPaths,
) -> Result<Vec<String>, AppError> {
    let targets = match requested {
        Some(name) => vec![name.to_owned()],
        None => default_targets(config, env, paths)?,
    };
    if targets.is_empty() {
        return Err(AppError::Config(
            "no providers to query: run `athena auth login <provider>` or configure one".into(),
        ));
    }
    Ok(targets)
}

/// The key the auth policy allows for `name`: a connected local endpoint's token (none for an
/// endpoint without authentication), the provider's env or stored key, or an OAuth session,
/// whichever the policy chose; a subscription has no key. Refused before any is read.
fn request_key(
    agent: &provider::Agents,
    name: &str,
    paths: &AppPaths,
) -> Result<policy::Resolved, AppError> {
    let id = AuthProviderId::new(name)?;
    let request = Request {
        provider: &id,
        model: None,
        requested: None,
        generic_key: false,
        session_key: None,
    };
    policy::resolve(paths, &process_env, agent, &request)
}

/// What the subscription entitles, for a provider whose lease is a CLI delegation. It is listed from
/// the stored entitlement: no key exists, and no HTTP request is made.
fn entitled_models(name: &str, paths: &AppPaths) -> Result<Vec<String>, AppError> {
    let id = AuthProviderId::new(name)?;
    let selected = credentials::subscription::selected(paths, &id)?;
    Ok(selected.map_or_else(Vec::new, |(_, ent)| listed_models(&ADAPTERS, &id, &ent)))
}

/// Mints the lease for a model listing or probe through the broker, after the policy decision.
fn probe_lease(
    broker: &CredentialBroker,
    agent: &provider::Agents,
    (name, base_url, paths): (&str, &str, &AppPaths),
    purpose: &str,
) -> Result<Lease, AppError> {
    broker.acquire(name, base_url, purpose, || request_key(agent, name, paths))
}

fn list_one(
    broker: &CredentialBroker,
    agent: &provider::Agents,
    config: &Config,
    paths: &AppPaths,
    name: &str,
) -> Result<Vec<String>, AppError> {
    let base_url = provider::resolve_base_url(name, &config.providers)?;
    let lease = probe_lease(broker, agent, (name, &base_url, paths), "list")?;
    if lease.kind() == LeaseKind::CliDelegation {
        lease.delegate()?;
        return entitled_models(name, paths);
    }
    lease.ensure_live(now_unix())?;
    let key = lease.http_key()?;
    // No key means no request: https providers fail here, local http ones go unauthenticated.
    super::exec::check_credential(name, &base_url, key.is_some())?;
    provider::list_models_with(&agent.route(name, &base_url)?, key)
}

/// `--refresh`: live semantic verification, then an atomic cache update. Counts only.
fn refresh_one(
    broker: &CredentialBroker,
    agent: &provider::Agents,
    config: &Config,
    paths: &AppPaths,
    name: &str,
) -> Result<String, AppError> {
    let base_url = provider::resolve_base_url(name, &config.providers)?;
    let lease = probe_lease(broker, agent, (name, &base_url, paths), "refresh")?;
    if lease.kind() == LeaseKind::CliDelegation {
        lease.delegate()?;
        let models = entitled_models(name, paths)?;
        return Ok(format!(
            "{name}: subscription, {} entitled, nothing probed",
            models.len()
        ));
    }
    lease.ensure_live(now_unix())?;
    let key = lease
        .http_key()?
        .map(|k| SecretString::new(k.expose().to_owned()));
    super::exec::check_credential(name, &base_url, key.is_some())?;
    let target = Target {
        provider: name.to_owned(),
        base_url,
        key,
    };
    let cancel = CancelFlag::new();
    let (good, bad, probe_timed_out) = scan::refresh_target(
        agent,
        &paths.athena_home,
        &target,
        &ProbeConfig::default(),
        &cancel,
    )?;
    let note = if probe_timed_out {
        format!(
            "
{name}: {}",
            scan::PROBE_TIMEOUT_NOTE
        )
    } else {
        String::new()
    };
    Ok(format!("{name}: {good} verified, {bad} not verified{note}"))
}

/// One line per result: model ids for a listing, a count summary for `--refresh`.
fn query_one(
    refresh: bool,
    several: bool,
    broker: &CredentialBroker,
    (agent, config, paths): (&provider::Agents, &Config, &AppPaths),
    name: &str,
) -> Result<Vec<String>, AppError> {
    if refresh {
        return refresh_one(broker, agent, config, paths, name).map(|line| vec![line]);
    }
    let ids = list_one(broker, agent, config, paths, name)?;
    Ok(ids
        .into_iter()
        .map(|id| if several { format!("{name}/{id}") } else { id })
        .collect())
}

pub fn run(cli: &Cli, requested: Option<&str>, refresh: bool) -> Result<(), AppError> {
    let cwd = std::env::current_dir()?;
    let mut config = Config::load(cli, None, &cwd)?;
    let paths = AppPaths::from_lookup(&process_env, &cwd)?;
    credentials::local::merge_into(&paths, &mut config.providers)?;
    let targets = select_targets(requested, &config, &process_env, &paths)?;
    credentials::note_generic_key_ignored(&process_env, &mut std::io::stderr());
    let several = targets.len() > 1;
    let mut failed = 0;
    let agent = provider::Agents::new(config.timeout_secs);
    let broker = CredentialBroker::new();
    let mut out = std::io::stdout();
    for name in &targets {
        match query_one(refresh, several, &broker, (&agent, &config, &paths), name) {
            Ok(lines) => {
                for line in lines {
                    writeln!(out, "{line}")?;
                }
            }
            Err(err) if several => {
                failed += 1;
                let _ = writeln!(std::io::stderr(), "athena: {name}: {err}");
            }
            Err(err) => return Err(err),
        }
    }
    if failed == targets.len() {
        return Err(AppError::Runtime("every provider failed".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use clap::Parser;

    use super::*;
    use crate::cmd::interactive::mock::{Beh, Mock};
    use crate::provider::resolve_base_url;

    fn setup(home: &Path, config_toml: &str) -> (Config, AppPaths) {
        let home = home.to_string_lossy().into_owned();
        let env = move |key: &str| (key == "ATHENA_HOME").then(|| home.clone());
        let cli = Cli::try_parse_from(["athena"]).unwrap();
        let paths = AppPaths::from_lookup(&env, Path::new(".")).unwrap();
        let (_, config) =
            Config::load_with(&cli, None, &env, &paths.config_file, Ok(config_toml.into()))
                .unwrap();
        (config, paths)
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn unique_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("athena-models-{}-{label}", std::process::id()))
    }

    #[test]
    fn nothing_configured_means_no_targets_and_a_config_error() {
        let (config, paths) = setup(&unique_dir("none"), "");
        assert!(default_targets(&config, &no_env, &paths)
            .unwrap()
            .is_empty());
        let err = select_targets(None, &config, &no_env, &paths).unwrap_err();
        assert!(matches!(&err, AppError::Config(m) if m.starts_with("no providers to query")));
    }

    #[test]
    fn explicit_ollama_is_a_target_without_config_or_key() {
        let (config, paths) = setup(&unique_dir("explicit"), "");
        assert_eq!(
            select_targets(Some("ollama"), &config, &no_env, &paths).unwrap(),
            ["ollama"]
        );
        assert_eq!(
            resolve_base_url("ollama", &config.providers).unwrap(),
            "http://localhost:11434/v1"
        );
    }

    #[test]
    fn https_provider_without_a_credential_fails_before_any_request() {
        let toml = "[providers.acme-nokey]
base_url = \"https://api.acme.test/v1\"
";
        let (config, paths) = setup(&unique_dir("nokey"), toml);
        let agent = provider::Agents::new(1);
        let broker = CredentialBroker::new();
        let err = list_one(&broker, &agent, &config, &paths, "acme-nokey").unwrap_err();
        // An unregistered id never gets an unauthenticated route: the policy refuses it.
        assert!(
            err.to_string()
                .contains("no credential allowed by auth policy `any_configured` for `acme-nokey`"),
            "{err}"
        );
    }

    #[test]
    fn stored_credential_without_config_entry_is_included() {
        let dir = unique_dir("stored");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("credentials.json"), r#"{"groq":"k"}"#).unwrap();
        let (config, paths) = setup(&dir, "");
        let targets = default_targets(&config, &no_env, &paths).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(targets, ["groq"]);
    }

    static MIX: [(&str, Beh); 3] = [
        ("good-model", Beh::Good),
        ("retired-model", Beh::Status(410, "BODYTEXT-gone")),
        ("text-embed-3", Beh::Good),
    ];
    static REJECTED: [(&str, Beh); 2] = [
        ("a-model", Beh::Status(401, "BODYTEXT-secret")),
        ("b-model", Beh::Status(401, "BODYTEXT-secret")),
    ];

    fn refresh_with(models: &'static [(&'static str, Beh)], label: &str) -> Result<String, String> {
        let mock = Mock::start(models);
        let dir = unique_dir(label);
        let toml = format!(
            "[providers.ollama]
base_url = \"{}\"
",
            mock.base
        );
        let (config, paths) = setup(&dir, &toml);
        let agent = provider::Agents::new(5);
        let broker = CredentialBroker::new();
        let line =
            refresh_one(&broker, &agent, &config, &paths, "ollama").map_err(|e| e.to_string());
        let _ = std::fs::remove_dir_all(&dir);
        line
    }

    #[test]
    fn refresh_prints_only_counts_and_never_a_body_or_a_model_id() {
        let line = refresh_with(&MIX, "refresh-ok").unwrap();
        assert_eq!(line, "ollama: 1 verified, 2 not verified");
    }

    #[test]
    fn a_refresh_the_provider_rejects_fails_with_a_fixed_code_not_the_body() {
        let err = refresh_with(&REJECTED, "refresh-401").unwrap_err();
        assert!(err.contains("AuthRejected"), "{err}");
        assert!(!err.contains("BODYTEXT"), "{err}");
    }

    #[test]
    fn a_local_endpoints_token_is_the_request_key_and_none_means_no_key() {
        use crate::auth::local::LocalAuthMode;
        use crate::auth::tests_local::{endpoint, paths, record, TOKEN};
        use crate::auth::tests_subscription::Tmp;
        use crate::credentials::local;
        let home = Tmp::new("models");
        let paths = paths(&home.0);
        let url = "http://127.0.0.1:9/v1";
        let bearer = endpoint("vllm", record(url, LocalAuthMode::BearerToken, false), true);
        local::save(&paths, &bearer).unwrap();
        let agent = provider::Agents::new(5);
        let key = request_key(&agent, "vllm", &paths).unwrap().key.unwrap();
        assert_eq!(key.expose(), TOKEN);
        let open = endpoint("vllm", record(url, LocalAuthMode::None, false), false);
        local::save(&paths, &open).unwrap();
        assert!(request_key(&agent, "vllm", &paths).unwrap().key.is_none());
    }

    #[test]
    fn a_subscription_lists_its_entitled_models_with_no_key_and_no_request() {
        use crate::auth::tests_subscription::{entitlement, Behavior};
        use crate::auth::{AccountId, AuthProviderId};
        use crate::cmd::tests_auth_subscription::Rig;
        use crate::credentials::subscription as stored;
        // `athena models` uses the shipped adapters, so this runs against the real `anthropic` CLI.
        let rig = Rig::new(&Behavior::Reply("ok", 0));
        let ids = (
            AuthProviderId::new("anthropic").unwrap(),
            AccountId::new("work").unwrap(),
        );
        let mut ent = entitlement();
        ent.models = vec!["claude-*".to_owned()];
        stored::save_entitlement(&rig.paths(), (&ids.0, &ids.1), &ent).unwrap();
        let (config, _) = setup(&rig.home.0, "");
        let agent = provider::Agents::new(1);
        let broker = CredentialBroker::new();
        let listed = list_one(&broker, &agent, &config, &rig.paths(), "anthropic").unwrap();
        assert_eq!(
            listed,
            [
                "claude-fable-5-2",
                "claude-opus-5-5",
                "claude-sonnet-5-5",
                "claude-haiku-5-5"
            ]
        );
        let broker = CredentialBroker::new();
        let line = refresh_one(&broker, &agent, &config, &rig.paths(), "anthropic").unwrap();
        assert!(line.starts_with("anthropic: subscription"), "{line}");
    }
}
