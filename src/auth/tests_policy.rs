//! Auth policy: the pure evaluation table. No I/O, no vault, no network.

use super::policy::{evaluate, AuthMode, Candidates, Route};
use super::{AuthError, AuthProviderId, AuthType};

const ALL: [AuthType; 4] = [
    AuthType::CliSubscription,
    AuthType::LocalEndpoint,
    AuthType::ApiKey,
    AuthType::OAuth2,
];

fn id() -> AuthProviderId {
    AuthProviderId::new("acme").unwrap()
}

/// Every type in `usable` is present and fine; the rest are absent.
fn with(usable: &[AuthType]) -> Candidates {
    let mut c = Candidates::default();
    for m in usable {
        set(&mut c, *m, Some(Ok(())));
    }
    c
}

fn set(c: &mut Candidates, method: AuthType, slot: Option<Result<(), AuthError>>) {
    match method {
        AuthType::ApiKey => c.api_key = slot,
        AuthType::OAuth2 => c.oauth = slot,
        AuthType::CliSubscription => c.subscription = slot,
        AuthType::LocalEndpoint => c.local = slot,
    }
}

fn run(cloud: bool, mode: &AuthMode, c: &Candidates) -> Result<Route, AuthError> {
    evaluate((&id(), cloud), mode, None, c)
}

/// Like `run` for a registered local runtime (`ollama`), the only kind that may go unauthenticated.
fn run_local(mode: &AuthMode, c: &Candidates) -> Result<Route, AuthError> {
    let runtime = AuthProviderId::new("ollama").unwrap();
    evaluate((&runtime, false), mode, None, c)
}

#[test]
fn any_configured_keeps_the_baseline_precedence() {
    let any = AuthMode::AnyConfigured;
    let table = [
        (&ALL[..], AuthType::CliSubscription),
        (&ALL[1..], AuthType::LocalEndpoint),
        (&ALL[2..], AuthType::ApiKey),
        (&ALL[3..], AuthType::OAuth2),
    ];
    for (usable, expected) in table {
        // The local method is only open to a non-cloud provider.
        assert_eq!(
            run(false, &any, &with(usable)),
            Ok(Route::Credential(expected)),
            "{usable:?}"
        );
    }
}

#[test]
fn a_single_method_mode_uses_only_its_method_and_refuses_the_others() {
    let modes = [
        (AuthMode::ApiKeyOnly, AuthType::ApiKey),
        (AuthMode::OAuthOnly, AuthType::OAuth2),
        (AuthMode::SubscriptionCliOnly, AuthType::CliSubscription),
        (AuthMode::LocalOnly, AuthType::LocalEndpoint),
    ];
    for (mode, own) in modes {
        let others: Vec<AuthType> = ALL.iter().copied().filter(|m| *m != own).collect();
        let name = mode.name();
        // Every other type is valid and stored: the allowed one is still the only one used.
        let mut both: Vec<AuthType> = others
            .iter()
            .copied()
            .filter(|m| own == AuthType::LocalEndpoint || *m != AuthType::LocalEndpoint)
            .collect();
        both.push(own);
        assert_eq!(
            run(false, &mode, &with(&both)),
            Ok(Route::Credential(own)),
            "{name}"
        );
        // Without it, none of the valid others is used: a typed refusal naming a blocked type.
        let refused = run(false, &mode, &with(&others)).unwrap_err();
        assert!(
            matches!(&refused, AuthError::PolicyDenied { mode: m, .. } if *m == name),
            "{name}: {refused:?}"
        );
        // With nothing stored at all (a cloud id has no local route either) it is not allowed.
        let none = run(true, &mode, &with(&[])).unwrap_err();
        assert!(
            matches!(&none, AuthError::NoAllowedCredential { mode: m, .. } if *m == name),
            "{name}: {none:?}"
        );
    }
}

#[test]
fn no_silent_fallback_from_a_refused_credential() {
    let mut c = with(&[AuthType::ApiKey, AuthType::CliSubscription]);
    set(&mut c, AuthType::OAuth2, Some(Err(AuthError::Revoked)));
    // Any: a revoked session is refused although an env key and a CLI would work.
    assert_eq!(
        run(true, &AuthMode::AnyConfigured, &c),
        Err(AuthError::Revoked)
    );
    // Preferred with only oauth allowed: the key and the CLI are never reached.
    let only = |allow: &str| AuthMode::parse("preferred", Some(allow)).unwrap();
    assert_eq!(run(true, &only("oauth"), &c), Err(AuthError::Revoked));
    // An explicit allowed set is the one place a fallback happens, in its order.
    assert_eq!(
        run(true, &only("oauth,api_key"), &c),
        Ok(Route::Credential(AuthType::ApiKey))
    );
    assert_eq!(
        run(true, &only("subscription,oauth"), &c),
        Ok(Route::Credential(AuthType::CliSubscription))
    );
}

#[test]
fn expired_and_unentitled_credentials_are_refused_under_every_mode() {
    let modes = [
        (AuthMode::AnyConfigured, AuthType::ApiKey),
        (AuthMode::ApiKeyOnly, AuthType::ApiKey),
        (AuthMode::OAuthOnly, AuthType::OAuth2),
        (AuthMode::SubscriptionCliOnly, AuthType::CliSubscription),
        (AuthMode::LocalOnly, AuthType::LocalEndpoint),
        (
            AuthMode::parse("preferred", Some("api_key,oauth")).unwrap(),
            AuthType::ApiKey,
        ),
    ];
    for (mode, method) in modes {
        let local = method == AuthType::LocalEndpoint;
        for error in [AuthError::Expired, AuthError::UnsupportedEntitlement] {
            let mut c = Candidates::default();
            set(&mut c, method, Some(Err(error.clone())));
            assert_eq!(
                run(!local, &mode, &c),
                Err(error.clone()),
                "{} {method:?}",
                mode.name()
            );
        }
    }
}

#[test]
fn a_cloud_provider_never_gets_an_unauthenticated_route() {
    let modes = [
        AuthMode::AnyConfigured,
        AuthMode::ApiKeyOnly,
        AuthMode::OAuthOnly,
        AuthMode::SubscriptionCliOnly,
        AuthMode::LocalOnly,
        AuthMode::parse("preferred", Some("api_key,local")).unwrap(),
    ];
    for mode in modes {
        let refused = run(true, &mode, &Candidates::default()).unwrap_err();
        assert!(
            matches!(refused, AuthError::NoAllowedCredential { .. }),
            "{}: {refused:?}",
            mode.name()
        );
    }
    // A local runtime with nothing stored does, when the policy names the local method.
    assert_eq!(
        run_local(&AuthMode::LocalOnly, &Candidates::default()),
        Ok(Route::Unauthenticated)
    );
    assert_eq!(
        run_local(&AuthMode::AnyConfigured, &Candidates::default()),
        Ok(Route::Unauthenticated)
    );
    // An unregistered id fails closed even when it is not flagged cloud.
    assert!(matches!(
        run(false, &AuthMode::AnyConfigured, &Candidates::default()),
        Err(AuthError::NoAllowedCredential { .. })
    ));
    // ... but not beside a stored key the policy would have to ignore.
    let keyed = with(&[AuthType::ApiKey]);
    assert!(matches!(
        run(false, &AuthMode::LocalOnly, &keyed),
        Err(AuthError::PolicyDenied {
            method: AuthType::ApiKey,
            ..
        })
    ));
    assert!(matches!(
        run(false, &AuthMode::ApiKeyOnly, &Candidates::default()),
        Err(AuthError::NoAllowedCredential { .. })
    ));
}

#[test]
fn a_selected_local_endpoint_never_receives_another_credential() {
    // The endpoint replaces the provider's URL, so a key chosen under a policy that excludes the
    // local method would be sent to it.
    let c = with(&[AuthType::ApiKey, AuthType::LocalEndpoint]);
    let refused = run(false, &AuthMode::ApiKeyOnly, &c).unwrap_err();
    assert!(matches!(
        refused,
        AuthError::PolicyDenied {
            method: AuthType::LocalEndpoint,
            ..
        }
    ));
}

#[test]
fn a_selected_local_endpoint_wins_over_a_key_even_when_the_set_allows_both() {
    let c = with(&[AuthType::ApiKey, AuthType::OAuth2, AuthType::LocalEndpoint]);
    for allow in ["api_key,local", "oauth,local", "api_key,oauth,local"] {
        let mode = AuthMode::parse("preferred", Some(allow)).unwrap();
        assert_eq!(
            run(false, &mode, &c),
            Ok(Route::Credential(AuthType::LocalEndpoint)),
            "{allow}"
        );
        // A refused endpoint refuses: the key is not sent to its URL instead.
        let mut broken = c.clone();
        broken.local = Some(Err(AuthError::CorruptMetadata));
        assert_eq!(run(false, &mode, &broken), Err(AuthError::CorruptMetadata));
    }
    // Without the local method in the set nothing else may use the endpoint's URL either.
    let only = AuthMode::parse("preferred", Some("api_key,oauth")).unwrap();
    assert!(matches!(
        run(false, &only, &c),
        Err(AuthError::PolicyDenied {
            method: AuthType::LocalEndpoint,
            ..
        })
    ));
}

#[test]
fn a_requested_route_narrows_the_allowed_set() {
    let c = with(&[AuthType::ApiKey, AuthType::CliSubscription]);
    assert_eq!(
        evaluate(
            (&id(), true),
            &AuthMode::AnyConfigured,
            Some(AuthType::ApiKey),
            &c
        ),
        Ok(Route::Credential(AuthType::ApiKey))
    );
    let narrowed = evaluate(
        (&id(), true),
        &AuthMode::ApiKeyOnly,
        Some(AuthType::CliSubscription),
        &c,
    );
    assert!(matches!(
        narrowed,
        Err(AuthError::NoAllowedCredential { .. } | AuthError::PolicyDenied { .. })
    ));
}

#[test]
fn errors_name_a_fixed_command_and_never_secret_text() {
    let denied = AuthError::PolicyDenied {
        provider: id(),
        mode: "api_key_only",
        method: AuthType::OAuth2,
    };
    assert!(denied.to_string().contains("athena auth policy set acme"));
    for (mode, command) in [
        ("oauth_only", "athena auth oauth login acme"),
        (
            "subscription_cli_only",
            "athena auth subscription connect acme",
        ),
        ("local_only", "athena auth local connect acme"),
        ("api_key_only", "athena auth login acme"),
    ] {
        let err = AuthError::NoAllowedCredential {
            provider: id(),
            mode,
        };
        assert!(err.to_string().contains(command), "{err}");
    }
}

#[test]
fn modes_parse_from_fixed_names_and_never_echo_bad_input() {
    for name in [
        "any_configured",
        "api_key_only",
        "oauth_only",
        "subscription_cli_only",
        "local_only",
    ] {
        assert_eq!(AuthMode::parse(name, None).unwrap().name(), name);
    }
    for (mode, allow) in [
        ("CHUNK11-SECRET-0001", None),
        ("preferred", None),
        ("preferred", Some("CHUNK11-SECRET-0001")),
        ("preferred", Some("")),
        ("api_key_only", Some("api_key")),
    ] {
        let shown = format!("{:?}", AuthMode::parse(mode, allow).unwrap_err());
        assert!(!shown.contains("CHUNK11"), "{shown}");
    }
    assert!(AuthMode::LocalOnly.validate_for("openai").is_err());
    assert!(AuthMode::LocalOnly.validate_for("*").is_err());
    assert!(AuthMode::LocalOnly.validate_for("ollama").is_ok());
    assert!(AuthMode::ApiKeyOnly.validate_for("openai").is_ok());
}

/// Fixtures that use a local runtime id as a generic provider with a key or session opt it out of
/// the `LocalOnly` default here, the same way a user would with `athena auth policy set`.
pub(crate) fn any_for_local_ids(paths: &crate::config::AppPaths) {
    for provider in ["ollama", "lmstudio"] {
        crate::credentials::policy::set(paths, provider, &AuthMode::AnyConfigured).unwrap();
    }
}
