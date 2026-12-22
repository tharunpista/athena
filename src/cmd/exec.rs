//! `athena exec`: one request through the agent loop, headless.

use std::cell::{Cell, OnceCell};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::auth_subscription::{self, Seams};
use crate::agent;
use crate::auth::policy::{self, Request, Resolved, Route};
use crate::auth::{AuthProviderId, AuthType};
use crate::broker::{now_unix, CredentialBroker, LeaseKind};
use crate::cancel::{self, CancelFlag};
use crate::catalog::scan;
use crate::cli::{Cli, ModelRef, TerminalCaps};
use crate::config::{process_env, AppPaths, Config, Env};
use crate::context;
use crate::credentials;
use crate::error::AppError;
use crate::prompt;
use crate::provider;
use crate::scanner::{self, ScanError};
use crate::sessions;
use crate::tools::{self, ToolCtx};

const MAX_STDIN_PROMPT: u64 = 1024 * 1024;

/// Said when a turn fails after tools ran and none of it can be kept.
pub(super) const NOTHING_SAVED: &str = "athena: the turn failed and nothing from it was saved; \
    tools had already run, so any changes already made to files remain";

fn read_prompt(prompt: Option<&str>, caps: TerminalCaps) -> Result<String, AppError> {
    let text = match prompt {
        Some(text) => text.to_owned(),
        None if caps.stdin_tty => {
            return Err(AppError::Usage(
                "no prompt: pass one (`athena exec \"...\"`) or pipe it in on stdin".into(),
            ))
        }
        None => {
            let mut buf = String::new();
            std::io::stdin()
                .lock()
                .take(MAX_STDIN_PROMPT)
                .read_to_string(&mut buf)
                .map_err(|_| AppError::Usage("stdin is not valid UTF-8 text".into()))?;
            buf
        }
    };
    match text.trim() {
        "" => Err(AppError::Usage("the prompt is empty".into())),
        trimmed => Ok(trimmed.to_owned()),
    }
}

/// https endpoints need a credential; loopback http (the only plain http config accepts) does not.
pub(super) fn check_credential(
    provider: &str,
    base_url: &str,
    has_key: bool,
) -> Result<(), AppError> {
    // A connected local endpoint decides its own auth: none is a valid mode, even over https.
    let requires_key =
        base_url.starts_with("https://") && provider::local_endpoint_flag(base_url).is_none();
    if !has_key && requires_key {
        return Err(credentials::missing_credential(provider));
    }
    Ok(())
}

/// Directories the file tools may never touch: ATHENA_HOME and the default `~/.athena`.
pub(super) fn protected_dirs(paths: &AppPaths) -> Vec<PathBuf> {
    let mut dirs = vec![paths.athena_home.clone()];
    if let Some(home) = process_env("USERPROFILE").or_else(|| process_env("HOME")) {
        dirs.push(PathBuf::from(home).join(".athena"));
    }
    dirs
}

/// The session to continue (`--resume`) or a fresh id, with its prior messages. The bool is
/// true for a fresh id.
pub(super) fn open_session(
    resume: Option<&str>,
    dir: &Path,
) -> Result<(String, Vec<Value>, bool), AppError> {
    match resume {
        None => Ok((sessions::new_session_id(dir), Vec::new(), true)),
        Some("latest") => {
            let id = sessions::latest_session_id(dir)?
                .ok_or_else(|| AppError::Config("no session to resume".into()))?;
            let prior = sessions::load_session(dir, &id)?;
            Ok((id, prior, false))
        }
        Some(id) => Ok((id.to_owned(), sessions::load_session(dir, id)?, false)),
    }
}

/// Stdout carries model output in text mode, so the id goes to stderr there.
fn announce_session(id: &str, json: bool, stdout: &mut dyn Write) -> Result<(), AppError> {
    if json {
        writeln!(
            stdout,
            "{}",
            serde_json::json!({"type": "session", "id": id})
        )?;
    } else {
        writeln!(std::io::stderr(), "session: {id}")?;
    }
    Ok(())
}

/// Everything a model request needs, resolved once; shared by `exec` and interactive mode.
pub(super) struct Target {
    pub config: Config,
    pub model: ModelRef,
    pub base_url: String,
    pub paths: AppPaths,
    pub cwd: PathBuf,
}

/// The route and key for one request, after the auth policy allowed it. The OAuth session is
/// refreshed only when it is the chosen method, so a long run outlives the access token it
/// started with. `exec -m provider/model` is the one path that may use `ATHENA_API_KEY`.
pub(super) fn credential_for(
    (provider, model): (&str, &str),
    (paths, env): (&AppPaths, Env),
    agents: &provider::Agents,
) -> Result<Resolved, AppError> {
    let id = AuthProviderId::new(provider)?;
    let request = Request {
        provider: &id,
        model: Some(model),
        requested: None,
        generic_key: true,
        session_key: None,
    };
    policy::resolve(paths, env, agents, &request)
}

pub(super) fn resolve_target(cli: &Cli, max_turns: Option<u32>) -> Result<Target, AppError> {
    let cwd = std::env::current_dir()?;
    let mut config = Config::load(cli, max_turns, &cwd)?;
    let paths = AppPaths::from_lookup(&process_env, &cwd)?;
    credentials::local::merge_into(&paths, &mut config.providers)?;
    let model = config.model.clone().ok_or_else(|| {
        AppError::Config("no model: pass --model provider/model or set ATHENA_MODEL".into())
    })?;
    let base_url = provider::resolve_base_url(&model.provider, &config.providers)?;
    let agents = provider::Agents::new(config.timeout_secs);
    // The policy decides before any credential is read; a subscription has no key at all.
    let ids = (&*model.provider, &*model.model);
    let resolved = credential_for(ids, (&paths, &process_env), &agents)?;
    resolved.check_destination(&model.provider, &base_url)?;
    let Resolved { route, key, .. } = resolved;
    let subscribed = route == Route::Credential(AuthType::CliSubscription);
    check_credential(&model.provider, &base_url, key.is_some() || subscribed)?;
    Ok(Target {
        config,
        model,
        base_url,
        paths,
        cwd,
    })
}

pub fn run(
    cli: &Cli,
    prompt: Option<&str>,
    json: bool,
    max_turns: Option<u32>,
    caps: TerminalCaps,
) -> Result<(), AppError> {
    let target = resolve_target(cli, max_turns)?;
    scanner::use_vault_home(&target.paths.athena_home);
    let prompt = read_prompt(prompt, caps)?;
    let session = open_session(cli.resume.as_deref(), &target.paths.sessions_dir)?;
    let cancel = CancelFlag::new();
    cancel::install_with(&cancel, || std::process::exit(130));
    let search_path = std::env::var_os("PATH").unwrap_or_default();
    let seams = Seams::official((&target.cwd, &search_path), &cancel);
    let mut stdout = std::io::stdout().lock();
    run_prepared(&target, &prompt, json, session, (&mut stdout, &seams))
}

/// Everything `run` does once the target, prompt and session are known: the agent loop, then the
/// transcript save, which also keeps the completed steps of a failed run. Output goes to
/// `stdout`; a subscription turn runs through `seams`.
pub(super) fn run_prepared(
    target: &Target,
    prompt: &str,
    json: bool,
    session: (String, Vec<Value>, bool),
    (stdout, seams): (&mut dyn Write, &Seams),
) -> Result<(), AppError> {
    let (session_id, outcome) = run_agent(target, prompt, json, session, (stdout, seams))?;
    // Progress is saved first, so a run that hit the turn limit keeps its completed turns.
    let saved = sessions::save_session(&target.paths.sessions_dir, &session_id, &outcome.messages);
    if let Some(error) = outcome.failure {
        // The run's own error decides the exit code; a failed save is reported beside it.
        let _ = match saved {
            Ok(()) => writeln!(
                std::io::stderr(),
                "athena: the turn failed; completed steps were saved to session {session_id}, \
                 except any step containing a blocked secret"
            ),
            Err(e) => writeln!(std::io::stderr(), "athena: progress not saved: {e}"),
        };
        return Err(error);
    }
    saved?;
    if outcome.exhausted {
        return Err(AppError::ExhaustedTurns);
    }
    Ok(())
}

/// Puts the system message in front of a request; `false` is the route that sends no tools.
type WithSystem<'a> = &'a dyn Fn(&Value, bool) -> Result<Value, ScanError>;

/// One chat request for the run. The broker mints the lease after the policy decision and checks it
/// is still live before anything is sent; a CLI route runs only with a delegation lease.
fn model_request(
    broker: &CredentialBroker,
    http: &provider::Agents,
    target: &Target,
    (seams, tool_schemas, system, trim_noticed): (&Seams, &Value, WithSystem, &Cell<bool>),
    messages: &Value,
    on_delta: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<provider::ChatTurn, AppError> {
    let (model, cancel) = (&target.model, seams.cancel);
    let ids = (&*model.provider, &*model.model);
    let lease = broker.acquire(&model.provider, &target.base_url, "chat", || {
        let resolved = credential_for(ids, (&target.paths, &process_env), http)?;
        for line in resolved.fallback_notices() {
            let _ = writeln!(std::io::stderr(), "{line}");
        }
        Ok(resolved)
    })?;
    lease.ensure_live(now_unix())?;
    let delegated = lease.kind() == LeaseKind::CliDelegation;
    let outbound = system(messages, !delegated)?;
    let (outbound, trimmed) = context::fit(outbound, context::BUDGET);
    if trimmed && !trim_noticed.replace(true) {
        let _ = writeln!(std::io::stderr(), "{}", context::NOTICE);
    }
    let messages = &outbound;
    if delegated {
        lease.delegate()?;
        let turn = auth_subscription::chat_turn(&target.paths, seams, ids, messages, on_delta)?;
        return turn.ok_or_else(|| {
            AppError::Config(format!(
                "no subscription is connected for `{}`: run `athena auth subscription connect {} <account>`",
                model.provider, model.provider
            ))
        });
    }
    let key = lease.http_key()?;
    let send = |relay: &mut dyn FnMut(&str) -> Result<(), AppError>| {
        provider::stream_chat_with(
            &http
                .route(&model.provider, &target.base_url)?
                .with_cancel(cancel),
            key,
            &model.model,
            messages,
            Some(tool_schemas),
            relay,
        )
    };
    // The verdict is recorded under the credential this request actually sends, not the startup one.
    let id = (&*model.provider, &*target.base_url, key);
    scan::chat_recorded(&target.paths.athena_home, id, &model.model, on_delta, send)
}

/// Runs the agent loop for one prompt and returns the session id with the full transcript.
fn run_agent(
    target: &Target,
    prompt: &str,
    json: bool,
    (session_id, prior, is_new): (String, Vec<Value>, bool),
    (stdout, seams): (&mut dyn Write, &Seams),
) -> Result<(String, agent::Outcome), AppError> {
    let root = target.cwd.canonicalize()?;
    let tool_schemas = tools::schemas();
    let cancel = seams.cancel;
    let stdin = std::io::stdin();
    let (mut reader, mut stderr) = (std::io::BufReader::new(stdin), std::io::stderr());
    let protected = protected_dirs(&target.paths);
    // Questions go to stderr: redirected, the user could not see what `y` approves.
    let stdin_tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    // Built on first use, when the route is known: once for the API route, which reads AGENTS.md.
    let api_prompt = OnceCell::new();
    let system = |messages: &Value, tools: bool| {
        let build = || {
            let from = (target.config.mode, stdin_tty, tools);
            let notices = (&mut None, &mut std::io::stderr() as &mut dyn Write);
            prompt::system_prompt(&root, &protected, from, notices)
        };
        if tools {
            api_prompt.get_or_init(build).prepend(messages)
        } else {
            build().prepend(messages)
        }
    };
    let mut ctx = ToolCtx {
        root: &root,
        mode: target.config.mode,
        stdin_tty,
        reader: &mut reader,
        prompt: &mut stderr,
        shell_timeout: tools::SHELL_TIMEOUT,
        cancel,
        protected: &protected,
    };
    if is_new {
        announce_session(&session_id, json, stdout)?;
    }
    let http = provider::Agents::new(target.config.timeout_secs);
    // One broker for the whole run; every model request in the agent loop goes through it.
    let broker = CredentialBroker::new();
    let mut tools_ran = false;
    let trim_noticed = Cell::new(false);
    let outcome = agent::run(
        prior,
        prompt,
        (target.config.max_turns, json),
        cancel,
        stdout,
        |messages, on_delta| {
            let seams = (seams, &tool_schemas, &system as WithSystem, &trim_noticed);
            model_request(&broker, &http, target, seams, messages, on_delta)
        },
        |call| tools::execute(&mut ctx, call).inspect(|_| tools_ran = true),
    )
    .inspect_err(|e| {
        let interrupted = cancel.is_cancelled() || matches!(e, AppError::BrokenPipe);
        if tools_ran && !interrupted {
            let _ = writeln!(std::io::stderr(), "{NOTHING_SAVED}");
        }
    })?;
    Ok((session_id, outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_without_a_key_is_a_config_error_naming_the_provider() {
        let err = check_credential("acme", "https://api.acme.test/v1", false).unwrap_err();
        assert!(
            matches!(&err, AppError::Config(m) if m.contains("`acme`")),
            "{err}"
        );
    }

    #[test]
    fn loopback_http_runs_without_a_key_and_https_with_a_key_passes() {
        assert!(check_credential("ollama", "http://127.0.0.1:11434/v1", false).is_ok());
        assert!(check_credential("acme", "https://api.acme.test/v1", true).is_ok());
    }

    #[test]
    fn a_connected_https_local_endpoint_needs_no_key() {
        let url = "https://10.9.8.7:8000/v1";
        assert!(check_credential("vllm", url, false).is_err());
        provider::register_local_endpoint(url, true);
        assert!(check_credential("vllm", url, false).is_ok());
    }
}
