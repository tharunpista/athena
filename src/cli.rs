//! Command line: the clap definition. Parsing only: no I/O, no globals.

mod values;

use clap::{Parser, Subcommand};

pub use values::parse_session_id;
pub use values::{
    no_color_requested, resolve_color, ColorChoice, ModelRef, TerminalCaps, WorkMode,
};
pub use values::{parse_max_turns, parse_model, parse_positive};

/// Parses `argv`; kept here so `main.rs` needs no clap import.
pub fn parse_args() -> Cli {
    Cli::parse()
}

#[derive(Debug, Parser)]
#[command(
    name = "athena",
    version,
    propagate_version = true,
    about = "Athena: a standalone engineering agent"
)]
pub struct Cli {
    /// Provider and model as `provider/model`, e.g. `openai/gpt-4o`.
    #[arg(short, long, global = true, value_name = "PROVIDER/MODEL", value_parser = parse_model)]
    pub model: Option<ModelRef>,
    /// Tool-call approval: `manual` asks for every write and shell call, `auto` asks only for shell
    /// calls (every shell call needs explicit approval in any mode), `plan` only reads.
    #[arg(long, global = true, value_enum)]
    pub mode: Option<WorkMode>,
    /// Continue a conversation: bare `--resume` means the latest, `--resume=<id>` a given one.
    #[arg(
        long,
        global = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "latest",
        value_name = "ID",
        value_parser = parse_session_id
    )]
    pub resume: Option<String>,
    /// When to colour output.
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run one request without the interface.
    Exec {
        /// Request text; read from piped stdin when omitted.
        prompt: Option<String>,
        /// Print one JSON object per event.
        #[arg(long)]
        json: bool,
        /// Stop after N model turns (at least 1).
        #[arg(long, value_name = "N", value_parser = parse_max_turns)]
        max_turns: Option<u32>,
    },
    /// Manage provider credentials.
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// List the models a provider offers.
    Models {
        /// Provider to list; all when omitted.
        provider: Option<String>,
        /// Ignore the cached list.
        #[arg(long)]
        refresh: bool,
    },
    /// Manage saved conversations.
    Sessions {
        #[command(subcommand)]
        action: SessionCommand,
    },
    /// Report what this build can and cannot do.
    Doctor,
    /// Scan the staged git changes for secrets; exits 1 when one is found.
    ScanStaged,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Store a credential for a provider.
    Login {
        provider: String,
        /// Read the key from this environment variable.
        #[arg(long, value_name = "VAR")]
        from_env: Option<String>,
    },
    /// Remove a provider's stored credential.
    Logout { provider: String },
    /// Show which providers have credentials.
    Status,
    /// Add a named account with its own key for a provider.
    Register {
        provider: String,
        account: String,
        /// Read the key from this environment variable.
        #[arg(long, value_name = "VAR")]
        from_env: Option<String>,
        /// Unix time (seconds) after which the key is refused.
        #[arg(long, value_name = "UNIX_SECS")]
        expires_at: Option<u64>,
    },
    /// List a provider's accounts.
    Accounts { provider: String },
    /// Use this account for the provider.
    Select { provider: String, account: String },
    /// Replace an account's key, clearing any revocation.
    Rotate {
        provider: String,
        account: String,
        /// Read the new key from this environment variable.
        #[arg(long, value_name = "VAR")]
        from_env: Option<String>,
        /// Unix time (seconds) after which the new key is refused.
        #[arg(long, value_name = "UNIX_SECS")]
        expires_at: Option<u64>,
    },
    /// Refuse an account's key until it is rotated or the account is removed.
    Revoke { provider: String, account: String },
    /// Set (or, without --at, clear) an account's expiry.
    Expire {
        provider: String,
        account: String,
        #[arg(long, value_name = "UNIX_SECS")]
        at: Option<u64>,
    },
    /// Delete one account and its key.
    Remove { provider: String, account: String },
    /// OAuth 2.0 accounts (Authorization Code with PKCE).
    Oauth {
        #[command(subcommand)]
        action: OauthCommand,
    },
    /// Subscriptions used through the vendor's own signed-in CLI (never a raw key).
    Subscription {
        #[command(subcommand)]
        action: SubscriptionCommand,
    },
    /// Local model servers (Ollama, LM Studio, vLLM, llama.cpp), with or without a token.
    Local {
        #[command(subcommand)]
        action: LocalCommand,
    },
    /// Which credential types may serve a provider (never falls back outside the policy).
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Show the policy of one provider (or `*`, the global default), or every stored policy.
    Show { provider: Option<String> },
    /// Set the policy: any_configured, api_key_only, oauth_only, subscription_cli_only,
    /// local_only or preferred (with --allow). Use `*` as the provider for the global default.
    Set {
        provider: String,
        /// Taken as text so a bad value is reported by fixed text, never echoed. (Not named
        /// `mode`: that id belongs to the global `--mode` flag.)
        #[arg(value_name = "MODE")]
        policy_mode: String,
        /// Methods the preferred mode may use, in order: api_key, oauth, subscription, local.
        #[arg(long, value_name = "METHODS")]
        allow: Option<String>,
    },
    /// Remove the stored policy, restoring the default.
    Reset { provider: String },
}

#[derive(Debug, Subcommand)]
pub enum LocalCommand {
    /// Probe the endpoint's model list and, only if that works, store the endpoint and select it.
    Connect {
        /// ollama, lmstudio, vllm, llamacpp or a custom id; never a cloud provider.
        provider: String,
        #[arg(long, default_value = "default")]
        account: String,
        /// Base URL such as http://127.0.0.1:8000/v1 (required for vllm, llamacpp and custom ids).
        #[arg(long)]
        endpoint: Option<String>,
        /// Read the bearer token from this environment variable.
        #[arg(long, value_name = "VAR", conflicts_with = "token_stdin")]
        token_from_env: Option<String>,
        /// Read the bearer token from one line of piped stdin.
        #[arg(long)]
        token_stdin: bool,
        /// Allow a private LAN address (10/8, 172.16/12, 192.168/16) over https.
        #[arg(long)]
        allow_lan: bool,
    },
    /// List local endpoints with auth mode and URL (never a token).
    Status,
    /// Delete the endpoint and its token, and purge its cached models.
    Remove {
        provider: String,
        #[arg(long, default_value = "default")]
        account: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SubscriptionCommand {
    /// Check the vendor CLI is signed in, then record the subscription and select it.
    Connect {
        provider: String,
        account: String,
        /// Plan or tier label shown by `status`.
        #[arg(long)]
        plan: Option<String>,
        /// Unix time (seconds) after which the subscription is refused.
        #[arg(long, value_name = "UNIX_SECS")]
        expires_at: Option<u64>,
    },
    /// List subscriptions with plan, status and expiry.
    Status,
    /// Refuse the subscription until it is connected again.
    Revoke { provider: String, account: String },
    /// Delete the subscription record and purge its cached models.
    Remove { provider: String, account: String },
}

#[derive(Debug, Subcommand)]
pub enum OauthCommand {
    /// Log in through the browser, or with --device by device code (RFC 8628); with
    /// --reauthorize, replace an existing account's tokens.
    Login {
        provider: String,
        account: String,
        #[arg(long, required_unless_present = "device", conflicts_with = "device")]
        authorization_endpoint: Option<String>,
        #[arg(long)]
        token_endpoint: String,
        #[arg(long)]
        client_id: String,
        /// RFC 7009 revocation endpoint, used by `oauth revoke`.
        #[arg(long)]
        revocation_endpoint: Option<String>,
        /// Expected RFC 9207 issuer; the authorization endpoint's origin when unset.
        #[arg(long)]
        issuer: Option<String>,
        /// Reject an authorization callback that carries no RFC 9207 `iss` parameter.
        #[arg(long)]
        require_iss: bool,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long)]
        reauthorize: bool,
        /// Use the device-code flow instead of the browser.
        #[arg(long, requires = "device_endpoint")]
        device: bool,
        /// RFC 8628 device authorization endpoint.
        #[arg(long, requires = "device")]
        device_endpoint: Option<String>,
    },
    /// Refresh the account's access token when it is expired or about to be.
    Refresh { provider: String, account: String },
    /// Revoke the account's session at the provider (when it has an endpoint) and locally.
    Revoke { provider: String, account: String },
    /// List stored OAuth sessions (never their tokens).
    List,
    /// Delete an OAuth session and purge its cached models; revokes at the provider when it has
    /// an endpoint.
    Remove { provider: String, account: String },
}

#[derive(Debug, Subcommand)]
pub enum SessionCommand {
    /// List saved conversations.
    List,
    /// Print one conversation as JSON.
    Export {
        #[arg(value_parser = parse_session_id)]
        id: String,
    },
    /// Delete one conversation.
    Delete {
        #[arg(value_parser = parse_session_id)]
        id: String,
    },
}

#[cfg(test)]
mod tests;
