//! Token exchange, storage, single-flight refresh, revocation and reauthorization.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use serde::de::IgnoredAny;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::flow::{begin_authorization, expected_issuer, validate_callback, Loopback, PendingAuth};
use super::{OAuthClient, OAuthError, TokenSet, SKEW_SECS};
use crate::auth::{AccountId, AuthError, AuthProviderId, AuthType, CredentialRef, TokenMetadata};
use crate::cancel::CancelFlag;
use crate::catalog::scan;
use crate::config::AppPaths;
use crate::config::SecretString;
use crate::credentials::oauth::{
    load_session, remove_session, revoke_session, revoke_unless_rotated, save_refreshed,
    save_session, selected_session, OAuthRecord, SaveMode, StoredSession,
};
use crate::credentials::unix_now;
use crate::error::AppError;
use crate::provider::{device_grant, post_oauth_form, Agents, DeviceTokens, Route};
use crate::scanner::FingerprintKey;

/// What every operation needs: the guarded agents, the vault location, the fingerprint key
/// (display only) and the cancel flag.
pub struct Ctx<'a> {
    pub agents: &'a Agents,
    pub paths: &'a AppPaths,
    pub fp: &'a FingerprintKey,
    pub cancel: &'a CancelFlag,
}

/// The device endpoint, where the user prompt goes and the injected sleep.
pub type DeviceIo<'a> = (
    &'a str,
    &'a mut dyn std::io::Write,
    &'a mut dyn FnMut(Duration),
);

/// What became of the provider-side half of a revocation. The local session is revoked either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteRevocation {
    Done,
    Skipped,
    Failed,
}

/// A token endpoint reply. No `Debug`: the tokens are secrets.
#[derive(Deserialize)]
struct TokenReply {
    access_token: Option<Zeroizing<String>>,
    refresh_token: Option<Zeroizing<String>>,
    expires_in: Option<u64>,
    scope: Option<String>,
    token_type: Option<String>,
    error: Option<String>,
}

enum Failure {
    /// `invalid_grant`, 401 or 403: the grant is dead.
    Refused,
    Other(AppError),
}

impl From<AppError> for Failure {
    fn from(err: AppError) -> Self {
        Self::Other(err)
    }
}

impl From<OAuthError> for Failure {
    fn from(err: OAuthError) -> Self {
        Self::Other(err.into())
    }
}

impl From<Failure> for AppError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Refused => OAuthError::ReauthRequired.into(),
            Failure::Other(err) => err,
        }
    }
}

/// The route to `url` for `provider`: the URL policy runs here, before any request exists.
fn route<'a>(
    ctx: &'a Ctx,
    provider: &'a AuthProviderId,
    url: &'a str,
) -> Result<Route<'a>, AppError> {
    let id = provider.as_str();
    Ok(Route::new(ctx.agents.for_provider(id), id, url)?.with_cancel(ctx.cancel))
}

fn token_set(reply: TokenReply, hint: &[String], now: u64) -> Result<TokenSet, OAuthError> {
    let bearer = reply
        .token_type
        .as_deref()
        .is_none_or(|t| t.eq_ignore_ascii_case("bearer"));
    let access_token = reply
        .access_token
        .filter(|t| !t.is_empty() && bearer)
        .ok_or(OAuthError::BadTokenReply)?;
    let scopes = reply.scope.as_deref().map_or_else(
        || hint.to_vec(),
        |s| s.split_whitespace().map(str::to_owned).collect(),
    );
    Ok(TokenSet {
        access_token,
        refresh_token: reply.refresh_token.filter(|t| !t.is_empty()),
        expires_at: reply.expires_in.map(|s| now.saturating_add(s)),
        scopes,
    })
}

/// One grant request. Statuses that mean the grant is dead are `Refused`; everything else that
/// is not a clean reply is a retryable `Other`.
fn token_request(
    ctx: &Ctx,
    client: &OAuthClient,
    endpoint: &str,
    (form, now): (&[(&str, &str)], u64),
) -> Result<TokenSet, Failure> {
    let route = route(ctx, &client.provider, endpoint)?;
    let (status, body) = post_oauth_form::<TokenReply>(&route, form)?;
    match (status, body) {
        (200..=299, Some(reply)) => Ok(token_set(reply, &client.scopes, now)?),
        (200..=299, None) => Err(OAuthError::BadTokenReply.into()),
        (401 | 403, _) => Err(Failure::Refused),
        (400, Some(reply)) if reply.error.as_deref() == Some("invalid_grant") => {
            Err(Failure::Refused)
        }
        _ => Err(OAuthError::TokenEndpoint.into()),
    }
}

fn record_for(
    client: &OAuthClient,
    tokens: &TokenSet,
    fp: &FingerprintKey,
    (now, prior): (u64, Option<&TokenMetadata>),
) -> OAuthRecord {
    OAuthRecord {
        metadata: TokenMetadata {
            fingerprint: fp.display(&tokens.access_token),
            created_at: prior.map_or(now, |m| m.created_at),
            rotated_at: prior.map(|_| now),
            expires_at: tokens.expires_at,
            revoked: false,
        },
        scopes: tokens.scopes.clone(),
        client_id: client.client_id.clone(),
        token_endpoint: client.token_endpoint.clone(),
        revocation_endpoint: client.revocation_endpoint.clone(),
    }
}

fn exchange_code(
    ctx: &Ctx,
    client: &OAuthClient,
    pending: &PendingAuth,
    (code, verifier): (&str, &str),
) -> Result<TokenSet, AppError> {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", pending.redirect_uri()),
        ("client_id", client.client_id.as_str()),
        ("code_verifier", verifier),
    ];
    Ok(token_request(
        ctx,
        client,
        &client.token_endpoint,
        (&form, unix_now()?),
    )?)
}

/// The full Authorization Code + PKCE flow, then one atomic vault write.
fn authorize(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    (timeout, mode): (Duration, SaveMode),
    announce: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<CredentialRef, AppError> {
    let previous = check_mode(ctx, client, account, mode)?;
    let listener = Loopback::bind()?;
    let (mut pending, url) = begin_authorization(client, listener.redirect_uri(), unix_now()?)?;
    announce(&url)?;
    let callback = listener.wait(&pending, timeout, ctx.cancel)?;
    let (code, verifier) = validate_callback(
        &mut pending,
        callback,
        (&expected_issuer(client), client.require_iss),
        unix_now()?,
    )?;
    let tokens = exchange_code(ctx, client, &pending, (&code, &verifier))?;
    commit(ctx, client, account, (&tokens, mode), previous.as_ref())
}

/// Whether `mode` fits the account's current state, before anything is sent. Returns the session
/// that is there now.
fn check_mode(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    mode: SaveMode,
) -> Result<Option<StoredSession>, AppError> {
    let stored = load_session(ctx.paths, &client.provider, account)?;
    match (mode, stored.is_some()) {
        (SaveMode::New, true) => Err(AuthError::AccountExists.into()),
        (_, false) if mode != SaveMode::New => Err(AuthError::AccountNotFound.into()),
        _ => Ok(stored),
    }
}

/// The models cached for a session and for the token it held, which no longer apply.
fn purge_cache(
    ctx: &Ctx,
    (provider, account): (&AuthProviderId, &AccountId),
    held: &StoredSession,
) -> Result<(), AppError> {
    let token = held.access_token.as_ref().map(|t| t.as_str());
    scan::purge_session(&ctx.paths.athena_home, (provider, account), token)
        .map_err(|_| AppError::Runtime("could not update the model cache".into()))
}

/// Stores a finished grant, then drops the cached models of the session it replaced.
fn commit(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    grant: (&TokenSet, SaveMode),
    previous: Option<&StoredSession>,
) -> Result<CredentialRef, AppError> {
    let cred = store_grant(ctx, client, account, grant)?;
    if let Some(held) = previous {
        purge_cache(ctx, (&client.provider, account), held)?;
    }
    Ok(cred)
}

/// The one atomic vault write of a finished grant.
fn store_grant(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    (tokens, mode): (&TokenSet, SaveMode),
) -> Result<CredentialRef, AppError> {
    let record = record_for(client, tokens, ctx.fp, (unix_now()?, None));
    save_session(
        ctx.paths,
        (&client.provider, account),
        tokens,
        &record,
        mode,
    )?;
    Ok(CredentialRef::new(
        client.provider.clone(),
        account.clone(),
        AuthType::OAuth2,
        &record.metadata.fingerprint,
    ))
}

/// First login for `account`; refuses to overwrite an existing session.
pub fn login_oauth_session(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    timeout: Duration,
    announce: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<CredentialRef, AppError> {
    authorize(ctx, client, account, (timeout, SaveMode::New), announce)
}

/// A full new grant that replaces an existing account's tokens (revoked or not).
pub fn reauthorize_oauth_session(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    timeout: Duration,
    announce: &mut dyn FnMut(&str) -> Result<(), AppError>,
) -> Result<CredentialRef, AppError> {
    authorize(
        ctx,
        client,
        account,
        (timeout, SaveMode::Reauthorize),
        announce,
    )
}

/// The device-code flow (RFC 8628) for `account`, then one atomic vault write. The user code goes
/// to `prompt`; the device code and every token stay inside.
fn authorize_device(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    (device_url, prompt, sleep): DeviceIo,
    mode: SaveMode,
) -> Result<CredentialRef, AppError> {
    // RFC 8628 has no authorization response, so no `iss` (RFC 9207) can ever arrive: a client
    // that requires one is refused before any request is sent.
    if client.require_iss {
        return Err(OAuthError::IssuerMissing.into());
    }
    let previous = check_mode(ctx, client, account, mode)?;
    let granted = device_grant(
        ctx.agents.for_provider(client.provider.as_str()),
        client.provider.as_str(),
        (device_url, &client.token_endpoint),
        Some(&client.client_id),
        ctx.cancel,
        (prompt, sleep),
    )?;
    let tokens = device_token_set(client, &granted)?;
    commit(ctx, client, account, (&tokens, mode), previous.as_ref())
}

fn device_token_set(client: &OAuthClient, granted: &DeviceTokens) -> Result<TokenSet, AppError> {
    let reply = TokenReply {
        access_token: Some(granted.access_token.clone()),
        refresh_token: granted.refresh_token.clone(),
        expires_in: granted.expires_in,
        scope: granted.scope.clone(),
        token_type: None,
        error: None,
    };
    Ok(token_set(reply, &client.scopes, unix_now()?)?)
}

/// Stores a device grant obtained elsewhere (`/connect`) as the account's OAuth session: a new
/// one, or the replacement of an existing one, revoked or not.
pub fn save_device_grant(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    granted: &DeviceTokens,
) -> Result<CredentialRef, AppError> {
    let previous = load_session(ctx.paths, &client.provider, account)?;
    let mode = if previous.is_some() {
        SaveMode::Reauthorize
    } else {
        SaveMode::New
    };
    let tokens = device_token_set(client, granted)?;
    commit(ctx, client, account, (&tokens, mode), previous.as_ref())
}

/// First login by device code; refuses to overwrite an existing session.
pub fn login_oauth_device(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    io: DeviceIo,
) -> Result<CredentialRef, AppError> {
    authorize_device(ctx, client, account, io, SaveMode::New)
}

/// A new device-code grant that replaces an existing account's tokens (revoked or not).
pub fn reauthorize_oauth_device(
    ctx: &Ctx,
    client: &OAuthClient,
    account: &AccountId,
    io: DeviceIo,
) -> Result<CredentialRef, AppError> {
    authorize_device(ctx, client, account, io, SaveMode::Reauthorize)
}

type Gate = Arc<Mutex<()>>;

/// One gate per (vault, provider, account): callers of the same account take turns.
fn gate(paths: &AppPaths, provider: &AuthProviderId, account: &AccountId) -> Gate {
    static GATES: LazyLock<Mutex<HashMap<String, Gate>>> = LazyLock::new(Mutex::default);
    let key = format!("{}|{provider}/{account}", paths.athena_home.display());
    let mut gates = GATES.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(gates.entry(key).or_default())
}

fn needs_refresh(expires_at: Option<u64>, now: u64) -> bool {
    expires_at.is_some_and(|t| t <= now.saturating_add(SKEW_SECS))
}

/// A usable access token for the account, refreshing it first when it is expired or within the
/// skew margin. Single-flight: concurrent callers for one account take turns, and each one after
/// the first re-reads the vault and finds the token the first already stored, so the provider
/// sees one refresh. The gate is per process; across processes the write is a compare-and-set on
/// the refresh token under the vault lock (not held during the network call): a refresh that lost
/// the race stores nothing and returns the newer stored token. A refused grant (`invalid_grant`, 401, 403) revokes the session and wipes its tokens, unless
/// another process rotated the refresh token first: that process's tokens are kept.
pub fn fresh_access_token(
    ctx: &Ctx,
    provider: &AuthProviderId,
    account: &AccountId,
    now: u64,
) -> Result<Zeroizing<String>, AppError> {
    let gate = gate(ctx.paths, provider, account);
    let _turn = gate.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = load_session(ctx.paths, provider, account)?.ok_or(AuthError::AccountNotFound)?;
    if stored.record.metadata.revoked {
        return Err(AuthError::Revoked.into());
    }
    let access = stored.access_token.as_ref().ok_or(AuthError::Revoked)?;
    if !needs_refresh(stored.record.metadata.expires_at, now) {
        return Ok(access.clone());
    }
    refresh(ctx, (provider, account), &stored, now)
}

fn refresh(
    ctx: &Ctx,
    (provider, account): (&AuthProviderId, &AccountId),
    stored: &StoredSession,
    now: u64,
) -> Result<Zeroizing<String>, AppError> {
    let old = stored
        .refresh_token
        .as_ref()
        .ok_or(OAuthError::NoRefreshToken)?;
    let record = &stored.record;
    let client = OAuthClient {
        provider: provider.clone(),
        authorization_endpoint: String::new(),
        token_endpoint: record.token_endpoint.clone(),
        revocation_endpoint: record.revocation_endpoint.clone(),
        client_id: record.client_id.clone(),
        scopes: record.scopes.clone(),
        issuer: None,
        require_iss: false,
    };
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", old.as_str()),
        ("client_id", record.client_id.as_str()),
    ];
    match token_request(ctx, &client, &record.token_endpoint, (&form, now)) {
        Ok(tokens) => {
            let fresh = record_for(&client, &tokens, ctx.fp, (now, Some(&record.metadata)));
            let ids = (provider, account);
            if let Some(current) = save_refreshed(ctx.paths, ids, old, (&tokens, &fresh))? {
                return rotated_elsewhere(&current, now);
            }
            // Best effort: the new token is stored, and entries of a token that is gone are
            // unreachable anyway; failing here would hide a token that works.
            let _ = purge_cache(ctx, (provider, account), stored);
            Ok(tokens.access_token.clone())
        }
        Err(Failure::Refused) => {
            match revoke_unless_rotated(ctx.paths, (provider, account), old.as_str())? {
                None => {
                    purge_cache(ctx, (provider, account), stored)?;
                    Err(OAuthError::ReauthRequired.into())
                }
                Some(current) => rotated_elsewhere(&current, now),
            }
        }
        Err(other) => Err(other.into()),
    }
}

/// Another process rotated the refresh token while ours was refused: its tokens are the live
/// ones. Their access token when it is still good, otherwise a retry error that holds no token.
fn rotated_elsewhere(current: &StoredSession, now: u64) -> Result<Zeroizing<String>, AppError> {
    if current.record.metadata.revoked {
        return Err(AuthError::Revoked.into());
    }
    match &current.access_token {
        Some(token) if !needs_refresh(current.record.metadata.expires_at, now) => Ok(token.clone()),
        _ => Err(OAuthError::Rotated.into()),
    }
}

/// RFC 7009: asks the provider to revoke the refresh token (else the access token). Best effort.
fn revoke_remote(ctx: &Ctx, provider: &AuthProviderId, stored: &StoredSession) -> RemoteRevocation {
    let Some(endpoint) = stored.record.revocation_endpoint.as_deref() else {
        return RemoteRevocation::Skipped;
    };
    let Some((token, hint)) = stored
        .refresh_token
        .as_ref()
        .map(|t| (t, "refresh_token"))
        .or_else(|| stored.access_token.as_ref().map(|t| (t, "access_token")))
    else {
        return RemoteRevocation::Skipped;
    };
    let form = [
        ("token", token.as_str()),
        ("token_type_hint", hint),
        ("client_id", stored.record.client_id.as_str()),
    ];
    let sent =
        route(ctx, provider, endpoint).and_then(|r| post_oauth_form::<IgnoredAny>(&r, &form));
    match sent {
        Ok((200..=299, _)) => RemoteRevocation::Done,
        _ => RemoteRevocation::Failed,
    }
}

/// Revokes at the provider when an endpoint is configured, then persists `Revoked` and wipes the
/// stored tokens, whatever the provider answered.
pub fn revoke_oauth_session(
    ctx: &Ctx,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<RemoteRevocation, AppError> {
    let gate = gate(ctx.paths, provider, account);
    let _turn = gate.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = load_session(ctx.paths, provider, account)?.ok_or(AuthError::AccountNotFound)?;
    purge_cache(ctx, (provider, account), &stored)?;
    let remote = revoke_remote(ctx, provider, &stored);
    revoke_session(ctx.paths, provider, account)?;
    Ok(remote)
}

/// Revokes at the provider when an endpoint is configured, then deletes the session's tokens and
/// metadata from the vault, whatever the provider answered.
pub fn remove_oauth_session(
    ctx: &Ctx,
    provider: &AuthProviderId,
    account: &AccountId,
) -> Result<RemoteRevocation, AppError> {
    let gate = gate(ctx.paths, provider, account);
    let _turn = gate.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = load_session(ctx.paths, provider, account)?.ok_or(AuthError::AccountNotFound)?;
    // Purge first: its keys derive from the session and token that are deleted next, so a failed
    // purge must leave both in place for a retry; a purge that outlives a failed delete is harmless.
    purge_cache(ctx, (provider, account), &stored)?;
    let remote = revoke_remote(ctx, provider, &stored);
    remove_session(ctx.paths, provider, account)?;
    Ok(remote)
}

/// The access token of the provider's selected-account session, refreshed first when it is
/// expired or inside the skew margin; `None` when the provider has no session. A revoked or
/// refused session is an error, never `None`.
pub fn session_bearer(
    ctx: &Ctx,
    provider: &AuthProviderId,
) -> Result<Option<SecretString>, AppError> {
    let Some(account) = selected_session(ctx.paths, provider)? else {
        return Ok(None);
    };
    let token = fresh_access_token(ctx, provider, &account, unix_now()?)?;
    Ok(Some(SecretString::new(String::clone(&token))))
}
