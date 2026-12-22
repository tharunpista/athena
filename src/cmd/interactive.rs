//! Interactive mode: a line-at-a-time chat loop over injected reader and writers.

use crate::tools::typeahead::AnswerInput;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde_json::Value;

use super::auth_subscription::{self, Seams};
use super::exec::{open_session, NOTHING_SAVED};
use crate::agent;
use crate::auth::policy::{Resolved, Route};
use crate::auth::{AccountId, AuthType};
use crate::broker::{now_unix, CredentialBroker};
use crate::cancel::{self, CancelFlag};
use crate::catalog::scan;
use crate::cli::{Cli, ModelRef, WorkMode};
use crate::config::{self, process_env, AppPaths, Config, Env, ProviderEntry, SecretString};
use crate::context;
use crate::credentials;
use crate::error::AppError;
use crate::prompt;
use crate::provider::{self, ChatTurn, ToolCall};
use crate::scanner;
use crate::sessions;
use crate::tools::{self, ToolCtx};

mod connect;
#[cfg(test)]
pub(crate) mod mock;
mod models;
#[cfg(test)]
mod oauth_runtime_tests;
#[cfg(test)]
mod policy_tests;
mod reader;
#[cfg(test)]
mod round_trip_tests;
#[cfg(test)]
pub(in crate::cmd) mod subscription_tests;
mod verify;
pub(super) use connect::Connect;

/// The provider, model and endpoint the next chat turn is sent to.
pub(super) struct ActiveModel {
    pub provider: String,
    pub model: String,
    pub base_url: String,
}

/// What one chat turn is sent to: the active model and the key resolved for this turn.
pub(super) struct ChatTarget<'a> {
    pub active: &'a ActiveModel,
    pub key: Option<&'a SecretString>,
    /// What the auth policy chose for this turn, before any credential was used.
    pub route: Route,
    /// The account that route was selected for, carried into the audit record of the turn's lease.
    pub account: Option<&'a AccountId>,
}

pub(super) struct Settings<'a> {
    /// The session's one broker: every turn, probe and connect check leases from it.
    pub broker: &'a CredentialBroker,
    pub root: &'a Path,
    pub mode: WorkMode,
    pub max_turns: u32,
    pub dir: &'a Path,
    pub id: &'a str,
    pub prior: Vec<Value>,
    pub cancel: &'a CancelFlag,
    /// `None` disables `/connect`.
    pub connect: Option<Connect<'a>>,
    /// `None` until a model is chosen with `/models`.
    pub model: Option<ActiveModel>,
}
/// What stays fixed (or changes only by command) while chat turns run.
struct TurnEnv<'a> {
    root: &'a Path,
    mode: WorkMode,
    max_turns: u32,
    dir: &'a Path,
    id: &'a str,
    cancel: &'a CancelFlag,
    protected: Vec<PathBuf>,
    /// Why AGENTS.md was last left out, so the notice is not repeated every turn.
    noticed: RefCell<Option<String>>,
    /// Whether this session has already said that old tool output is being cut.
    trim_noticed: Cell<bool>,
}

type Io<'a> = (
    &'a mut dyn AnswerInput,
    &'a mut dyn Write,
    &'a mut dyn Write,
);

/// The chat seam: one model request for a turn.
pub(super) trait ChatFn:
    FnMut(
    &ChatTarget,
    &Value,
    &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<ChatTurn, AppError>
{
}
impl<F> ChatFn for F where
    F: FnMut(
        &ChatTarget,
        &Value,
        &mut dyn FnMut(&str) -> Result<(), AppError>,
    ) -> Result<ChatTurn, AppError>
{
}

/// The tool seam: executes one tool call.
pub(super) trait ToolFn: FnMut(&mut ToolCtx, &ToolCall) -> Result<String, AppError> {}
impl<F> ToolFn for F where F: FnMut(&mut ToolCtx, &ToolCall) -> Result<String, AppError> {}

/// The mutable state of one interactive session.
struct Loop<'a> {
    broker: &'a CredentialBroker,
    env: TurnEnv<'a>,
    transcript: Vec<Value>,
    connect: Option<Connect<'a>>,
    active: Option<ActiveModel>,
}

impl<'a> Loop<'a> {
    fn new(settings: Settings<'a>) -> Self {
        let protected = (settings.connect.as_ref())
            .map(|c| super::exec::protected_dirs(c.paths))
            .unwrap_or_default();
        Self {
            broker: settings.broker,
            env: TurnEnv {
                root: settings.root,
                mode: settings.mode,
                max_turns: settings.max_turns,
                dir: settings.dir,
                id: settings.id,
                cancel: settings.cancel,
                protected,
                noticed: RefCell::default(),
                trim_noticed: Cell::new(false),
            },
            transcript: settings.prior,
            connect: settings.connect,
            active: settings.model,
        }
    }

    /// Handles one trimmed input line; `false` means the session is over.
    fn handle(
        &mut self,
        text: &str,
        io: Io,
        seams: (&mut impl ChatFn, &mut impl ToolFn),
    ) -> Result<bool, AppError> {
        let (input, out, err) = io;
        match text.split_once(char::is_whitespace).unwrap_or((text, "")) {
            ("", _) => {}
            ("/exit" | "/quit", _) => return Ok(false),
            ("/session", _) => writeln!(out, "{}", self.env.id)?,
            ("/mode", value) => match WorkMode::from_str(value.trim(), false) {
                Ok(mode) => self.env.mode = mode,
                Err(_) => {
                    let mode = self.env.mode;
                    writeln!(err, "usage: /mode <manual|auto|plan> (now {mode:?})")?
                }
            },
            ("/connect", _) if self.connect.is_some() => {
                let c = self.connect.as_mut().expect("checked above");
                connect_command(
                    (self.broker, c),
                    &mut self.active,
                    (input, out, err),
                    self.env.cancel,
                )?;
            }
            ("/refresh-models", arg) if self.connect.is_some() => {
                let c = self.connect.as_ref().expect("checked above");
                let probe = (self.env.cancel, self.active.as_ref());
                models::refresh(self.broker, c, arg.trim(), probe, (out, err))?;
            }
            ("/verify-model", arg) if self.connect.is_some() => {
                let c = self.connect.as_ref().expect("checked above");
                models::verify(self.broker, c, arg.trim(), self.env.cancel, (out, err))?;
            }
            ("/models" | "/model", arg) if self.connect.is_some() => {
                let c = self.connect.as_ref().expect("checked above");
                models::run(
                    self.broker,
                    c,
                    arg.trim(),
                    &mut self.active,
                    (input, out, err),
                )?;
            }
            (cmd, _) if cmd.starts_with('/') => writeln!(err, "unknown command: {cmd}")?,
            _ => self.chat_line(text, (input, out, err), seams)?,
        }
        Ok(true)
    }

    fn chat_line(
        &mut self,
        text: &str,
        io: Io,
        seams: (&mut impl ChatFn, &mut impl ToolFn),
    ) -> Result<(), AppError> {
        let (connect, active) = (self.connect.as_ref(), self.active.as_ref());
        let Some((model, resolved)) = turn_target(self.broker, connect, active, &mut *io.2)? else {
            return Ok(());
        };
        let target = ChatTarget {
            active: model,
            key: resolved.key.as_ref(),
            route: resolved.route,
            account: resolved.account.as_ref(),
        };
        chat_turn(&self.env, &target, text, &mut self.transcript, io, seams)
    }
}

/// One user line sent to the model. A failed turn is reported on `err`; its completed tool steps
/// are saved, and without any the transcript stays untouched. Cancel and a closed pipe end the
/// loop.
fn chat_turn(
    env: &TurnEnv,
    target: &ChatTarget,
    text: &str,
    transcript: &mut Vec<Value>,
    (input, out, err): Io,
    (chat, tool): (&mut impl ChatFn, &mut impl ToolFn),
) -> Result<(), AppError> {
    // A subscription turn goes to the vendor CLI, which is sent no tools.
    let with_tools = target.route != Route::Credential(AuthType::CliSubscription);
    let system = prompt::system_prompt(
        env.root,
        &env.protected,
        (env.mode, true, with_tools),
        (&mut env.noticed.borrow_mut(), &mut *err),
    );
    let mut ctx = ToolCtx {
        root: env.root,
        mode: env.mode,
        stdin_tty: true,
        reader: &mut *input,
        prompt: &mut *err,
        shell_timeout: tools::SHELL_TIMEOUT,
        cancel: env.cancel,
        protected: &env.protected,
    };
    let mut tools_ran = false;
    let mut trimmed = false;
    let result = agent::run(
        transcript.clone(),
        text,
        (env.max_turns, false),
        env.cancel,
        out,
        |messages, on_delta| {
            let outbound = system.prepend(messages)?;
            let (outbound, cut) = context::fit(outbound, context::BUDGET);
            trimmed |= cut;
            chat(target, &outbound, on_delta)
        },
        |call| tool(&mut ctx, call).inspect(|_| tools_ran = true),
    );
    if trimmed && !env.trim_noticed.replace(true) {
        let _ = writeln!(err, "{}", context::NOTICE);
    }
    match result {
        Ok(outcome) => {
            let saved = sessions::save_session(env.dir, env.id, &outcome.messages);
            if let Some(e) = outcome.failure {
                writeln!(err, "athena: {e}")?;
                match saved {
                    Ok(()) => writeln!(
                        err,
                        "athena: the turn failed; completed steps were saved, \
                         except any step containing a blocked secret"
                    )?,
                    Err(e) => writeln!(err, "athena: progress not saved: {e}")?,
                }
            } else if let Err(e) = saved {
                writeln!(err, "athena: this turn was not saved: {e}")?;
            }
            *transcript = outcome.messages;
            // The session stays open: the completed turns are saved and the user can carry on.
            if outcome.exhausted {
                writeln!(err, "athena: {}", AppError::ExhaustedTurns)?;
            }
        }
        Err(e @ (AppError::BrokenPipe | AppError::Cancelled)) => return Err(e),
        Err(e) => {
            writeln!(err, "athena: {e}")?;
            if tools_ran && !env.cancel.is_cancelled() {
                writeln!(err, "{NOTHING_SAVED}")?;
            }
        }
    }
    Ok(())
}

/// Runs `/connect`. A deleted credential clears the active model when it belonged to that
/// provider; a changed endpoint refreshes the active model's base_url.
fn connect_command(
    (broker, c): (&CredentialBroker, &mut Connect),
    active: &mut Option<ActiveModel>,
    io: Io,
    cancel: &CancelFlag,
) -> Result<(), AppError> {
    let resolved =
        |a: &ActiveModel, c: &Connect| provider::resolve_base_url(&a.provider, &c.providers).ok();
    let before = active.as_ref().and_then(|a| resolved(a, c));
    let (input, out, err) = io;
    let outcome = connect::run(
        broker,
        c,
        (input, out, &mut *err),
        (cancel, active.as_ref()),
    )?;
    if let Some(gone) = outcome
        .deleted
        .filter(|g| active.as_ref().is_some_and(|a| &a.provider == g))
    {
        *active = None;
        config::clear_default_model_of(&c.paths.config_file, &gone)?;
        writeln!(
            err,
            "active model cleared: provider {gone} was disconnected"
        )?;
    }
    if let Some(a) = active.as_mut() {
        if let Some(url) = resolved(a, c).filter(|u| Some(u) != before.as_ref()) {
            a.base_url = url;
        }
    }
    if let Some(provider) = outcome.connected {
        connect::activate_first(broker, c, &provider, active, &mut *err)?;
    }
    Ok(())
}

/// Reads lines from `input` until `/exit`, `/quit` or EOF. The same `input` serves approval
/// prompts, so an answer is never mistaken for the next user line. A failed turn is reported on
/// `err`, keeps only its completed tool steps, and the loop goes on. Cancel is seen as soon as
/// `input` reports it, even while a read is blocked (see `reader::ChannelReader`).
pub(super) fn run_loop(
    input: &mut impl AnswerInput,
    out: &mut dyn Write,
    err: &mut dyn Write,
    settings: Settings,
    mut chat: impl ChatFn,
    mut tool: impl ToolFn,
) -> Result<(), AppError> {
    let cancel = settings.cancel;
    let mut session = Loop::new(settings);
    let dirty = Cell::new(false);
    let mut out = LineTracker {
        inner: out,
        dirty: &dirty,
    };
    let mut err = FreshLine {
        inner: err,
        dirty: &dirty,
    };
    let result = drive_loop(
        input,
        &mut out,
        &mut err,
        &mut session,
        cancel,
        (&mut chat, &mut tool),
    );
    if result.is_err() {
        // The caller prints the error next; keep it off the streamed text's line.
        let _ = err.fresh_line();
    }
    result
}

/// Stdout whose last byte was not a newline: errors must start on a new line.
struct LineTracker<'a> {
    inner: &'a mut dyn Write,
    dirty: &'a Cell<bool>,
}

impl Write for LineTracker<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if let Some(last) = buf[..n].last() {
            self.dirty.set(*last != b'\n');
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Stderr that first ends an unterminated stdout line.
struct FreshLine<'a> {
    inner: &'a mut dyn Write,
    dirty: &'a Cell<bool>,
}

impl FreshLine<'_> {
    fn fresh_line(&mut self) -> std::io::Result<()> {
        if self.dirty.replace(false) {
            self.inner.write_all(b"\n")?;
        }
        Ok(())
    }
}

impl Write for FreshLine<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.fresh_line()?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn drive_loop(
    input: &mut impl AnswerInput,
    out: &mut dyn Write,
    err: &mut dyn Write,
    session: &mut Loop,
    cancel: &CancelFlag,
    (chat, tool): (&mut impl ChatFn, &mut impl ToolFn),
) -> Result<(), AppError> {
    while let Some(line) = next_line(input, cancel)? {
        let io: Io = (&mut *input, &mut *out, &mut *err);
        if !session.handle(line.trim(), io, (&mut *chat, &mut *tool))? {
            break;
        }
    }
    if !session.transcript.is_empty() {
        sessions::save_session(session.env.dir, session.env.id, &session.transcript)?;
    }
    Ok(())
}

/// The next input line, `None` at EOF. A read that fails because of Ctrl+C is `Cancelled`.
fn next_line(input: &mut impl BufRead, cancel: &CancelFlag) -> Result<Option<String>, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    let mut line = String::new();
    let read = match input.read_line(&mut line) {
        Err(_) if cancel.is_cancelled() => return Err(AppError::Cancelled),
        read => read?,
    };
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    Ok((read > 0).then_some(line))
}

/// The model and credential for this turn; with none to use, says why on `err` and returns `None`.
fn turn_target<'a>(
    broker: &CredentialBroker,
    connect: Option<&Connect>,
    active: Option<&'a ActiveModel>,
    err: &mut dyn Write,
) -> Result<Option<(&'a ActiveModel, Resolved)>, AppError> {
    let Some(model) = active else {
        writeln!(err, "no model selected — run /models first")?;
        return Ok(None);
    };
    let decided = broker.decide(&model.provider, &model.base_url, "turn", || {
        turn_key(connect, model)
    });
    match decided {
        Ok(resolved) => {
            for line in resolved.fallback_notices() {
                writeln!(err, "{line}")?;
            }
            Ok(Some((model, resolved)))
        }
        Err(e) => {
            writeln!(err, "athena: {e}")?;
            Ok(None)
        }
    }
}

/// The credential for this turn, after the auth policy allowed it and read fresh so a removed key
/// stops working at once. Without a `Connect` there is no policy to consult, so the turn is refused
/// rather than sent unauthenticated; an https endpoint needs a key.
fn turn_key(connect: Option<&Connect>, model: &ActiveModel) -> Result<Resolved, AppError> {
    let Some(c) = connect else {
        return Err(AppError::Config(format!(
            "no credential store is open, so the turn for `{}` is refused",
            model.provider
        )));
    };
    let resolved = connect::resolve(c, &model.provider, Some(&model.model))?;
    // A subscription is reached through the vendor CLI: there is no key to demand.
    let subscribed = resolved.route == Route::Credential(AuthType::CliSubscription);
    if resolved.key.is_none() && !subscribed && model.base_url.starts_with("https://") {
        return Err(AppError::Config(format!(
            "no credential for provider `{}`: run /connect",
            model.provider
        )));
    }
    Ok(resolved)
}

/// Startup notices on stderr: the session id when new, and one hint while no model is chosen.
fn announce_start(
    is_new: bool,
    id: &str,
    has_model: bool,
    err: &mut dyn Write,
) -> std::io::Result<()> {
    if is_new {
        writeln!(err, "session: {id}")?;
    }
    if !has_model {
        writeln!(
            err,
            "no model selected — run /connect and /models to get started"
        )?;
    }
    Ok(())
}

/// Config and paths for interactive start: a missing model or key is fine, a corrupt file is not.
fn load_startup(cli: &Cli, env: Env, cwd: &Path) -> Result<(Config, AppPaths), AppError> {
    let paths = AppPaths::from_lookup(env, cwd)?;
    let read = std::fs::read_to_string(&paths.config_file);
    let (_, config) = Config::load_with(cli, None, env, &paths.config_file, read)?;
    Ok((config, paths))
}

/// The model saved in config (or given by flag/env), with its endpoint resolved.
fn initial_model(
    model: Option<ModelRef>,
    providers: &BTreeMap<String, ProviderEntry>,
) -> Result<Option<ActiveModel>, AppError> {
    model
        .map(|m| {
            Ok(ActiveModel {
                base_url: provider::resolve_base_url(&m.provider, providers)?,
                provider: m.provider,
                model: m.model,
            })
        })
        .transpose()
}

/// Stdin served by a reader thread that reads a line only when one is wanted, so Ctrl+C is seen
/// during a blocked read and the no-echo key prompt has the terminal to itself.
fn stdin_reader(cancel: &CancelFlag) -> reader::ChannelReader<'_> {
    let (want_tx, want_rx) = std::sync::mpsc::channel();
    let (lines_tx, lines_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        reader::pump_lines(std::io::BufReader::new(std::io::stdin()), want_rx, lines_tx)
    });
    reader::ChannelReader::new(want_tx, lines_rx, cancel)
}

/// What one chat request needs besides the turn itself.
pub(super) struct ChatEnv<'a> {
    pub paths: &'a AppPaths,
    pub subscription: &'a Seams<'a>,
    pub http: &'a provider::Agents,
    pub cancel: &'a CancelFlag,
    pub tool_schemas: &'a Value,
}

/// One chat request, sent only the way the auth policy chose for this turn: through the vendor
/// CLI for a subscription (never started otherwise), else over HTTP through the session broker.
pub(super) fn chat_once(
    env: &ChatEnv,
    broker: &CredentialBroker,
    target: &ChatTarget,
    messages: &Value,
    on_delta: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<ChatTurn, AppError> {
    let active = target.active;
    if target.route == Route::Credential(AuthType::CliSubscription) {
        let lease = broker.mint(
            target.route,
            target.key,
            &active.provider,
            target.account,
            "chat",
        )?;
        lease.ensure_live(now_unix())?;
        lease.delegate()?;
        let model = (&*active.provider, &*active.model);
        let turn =
            auth_subscription::chat_turn(env.paths, env.subscription, model, messages, on_delta)?;
        return turn.ok_or_else(|| {
            AppError::Config(format!(
                "no subscription is connected for `{}`: run `athena auth subscription connect {} <account>`",
                active.provider, active.provider
            ))
        });
    }
    let id = (&*active.provider, &*active.base_url, target.key);
    let seams = (env.cancel, env.tool_schemas);
    let send = |relay: &mut dyn FnMut(&str) -> _| {
        broker_chat(broker, env.http, seams, target, messages, relay)
    };
    scan::chat_recorded(&env.paths.athena_home, id, &active.model, on_delta, send)
}

/// One HTTP chat request. The broker mints the turn's lease from the decided route and key, and
/// the lease is checked live right before the request goes out.
fn broker_chat(
    broker: &CredentialBroker,
    route_for: &provider::Agents,
    (cancel, tool_schemas): (&CancelFlag, &Value),
    target: &ChatTarget,
    messages: &Value,
    on_delta: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<ChatTurn, AppError> {
    let active = &target.active;
    let lease = broker.mint(
        target.route,
        target.key,
        &active.provider,
        target.account,
        "chat",
    )?;
    lease.ensure_live(now_unix())?;
    provider::stream_chat_with(
        &route_for
            .route(&active.provider, &active.base_url)?
            .with_cancel(cancel),
        lease.http_key()?,
        &active.model,
        messages,
        Some(tool_schemas),
        on_delta,
    )
}

/// A second Ctrl+C exits at once, a last resort if the loop is stuck somewhere uninterruptible
/// (such as a no-echo key prompt). Only this command wrapper may exit the process; saved
/// transcripts are intact.
fn install_cancel() -> CancelFlag {
    let cancel = CancelFlag::new();
    cancel::install_with(&cancel, || std::process::exit(130));
    cancel
}

/// The real-terminal entry point the dispatcher calls.
pub fn run(cli: &Cli) -> Result<(), AppError> {
    let cwd = std::env::current_dir()?;
    let (mut config, paths) = load_startup(cli, &process_env, &cwd)?;
    credentials::local::merge_into(&paths, &mut config.providers)?;
    let active = initial_model(config.model, &config.providers)?;
    let (id, prior, is_new) = open_session(cli.resume.as_deref(), &paths.sessions_dir)?;
    let root = cwd.canonicalize()?;
    let tool_schemas = tools::schemas();
    let cancel = install_cancel();
    let http = provider::Agents::new(config.timeout_secs);
    // One broker for the whole session, so revocation and the concurrency limit outlive a turn.
    // The fingerprint key is derived from the vault on first use, not here (zero-I/O startup).
    scanner::use_vault_home(&paths.athena_home);
    let broker = CredentialBroker::new();
    let (mut stdout, mut stderr) = (std::io::stdout().lock(), std::io::stderr());
    announce_start(is_new, &id, active.is_some(), &mut stderr)?;
    let search_path = std::env::var_os("PATH").unwrap_or_default();
    let subscription_seams = Seams::official((&root, &search_path), &cancel);
    let connect = Connect {
        providers: config.providers,
        paths: &paths,
        http: &http,
        env: &process_env,
        session_keys: Default::default(),
        subscription: Some(&subscription_seams),
    };
    let mut input = stdin_reader(&cancel);
    let settings = Settings {
        broker: &broker,
        root: &root,
        mode: config.mode,
        max_turns: config.max_turns,
        dir: &paths.sessions_dir,
        id: &id,
        prior,
        cancel: &cancel,
        model: active,
        connect: Some(connect),
    };
    let chat_env = ChatEnv {
        paths: &paths,
        subscription: &subscription_seams,
        http: &http,
        cancel: &cancel,
        tool_schemas: &tool_schemas,
    };
    let chat = |target: &ChatTarget, messages: &Value, on_delta: &mut dyn FnMut(&str) -> _| {
        chat_once(&chat_env, &broker, target, messages, on_delta)
    };
    run_loop(
        &mut input,
        &mut stdout,
        &mut stderr,
        settings,
        chat,
        tools::execute,
    )
}

#[cfg(test)]
mod tests;
