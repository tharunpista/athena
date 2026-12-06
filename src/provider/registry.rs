//! Versioned provider registry. Each entry cites the vendor doc it was checked against
//! (`doc_url`) and says in `source_note` what that doc confirmed. `verified` stays false until a
//! live request has succeeded; no live check has been run.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Region {
    UsGlobal,
    China,
    India,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    Bearer,
    ApiKeyHeader(&'static str),
    /// Cloudflare: API token plus an account id that is part of the URL.
    ApiKeyPlusAccount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderDef {
    pub id: &'static str,
    pub display_name: &'static str,
    pub region: Region,
    pub auth: AuthScheme,
    /// May contain `{account_id}` when `account_field` is set.
    pub base_url: &'static str,
    pub api_version_header: Option<(&'static str, &'static str)>,
    /// Name of the extra user-supplied field (account or project), if any.
    pub account_field: Option<&'static str>,
    /// Requests per minute to stay under; None means unknown (do not throttle).
    pub rate_limit_rpm: Option<u32>,
    /// Chat path under the base URL.
    pub chat_path: &'static str,
    /// Model-list path under the base URL (also used by health probes).
    pub models_path: &'static str,
    /// Whether the provider's chat endpoint accepts tool definitions. Decided per provider; no
    /// per-model verdict is recorded, so a tool-incapable model of a tool-capable provider is
    /// not caught.
    pub tools: bool,
    /// True only after a live request succeeded; reading the docs alone never sets it.
    pub verified: bool,
    /// The vendor page the entry was checked against.
    pub doc_url: &'static str,
    pub source_note: &'static str,
}

impl ProviderDef {
    /// Loopback is allowed only for providers marked local.
    pub fn is_local(&self) -> bool {
        self.region == Region::Local
    }

    pub fn needs_account(&self) -> bool {
        self.account_field.is_some()
    }

    /// The base URL with the account id filled in; None when an account is needed but missing
    /// or is not exactly 32 ASCII letters or digits (a Cloudflare account id).
    pub fn base_url_for(&self, account: Option<&str>) -> Option<String> {
        match (self.account_field, account) {
            (None, _) => Some(self.base_url.to_owned()),
            (Some(_), Some(a)) if a.len() == 32 && a.bytes().all(|b| b.is_ascii_alphanumeric()) => {
                Some(self.base_url.replace("{account_id}", a))
            }
            _ => None,
        }
    }
}

/// `doc_url` is the vendor page the entry was checked against; `note` says what it confirmed and
/// what it did not. Nothing here is `verified` until a live request has been made.
const fn def(
    id: &'static str,
    display_name: &'static str,
    region: Region,
    (base_url, doc_url): (&'static str, &'static str),
    note: &'static str,
) -> ProviderDef {
    ProviderDef {
        id,
        display_name,
        region,
        auth: AuthScheme::Bearer,
        base_url,
        api_version_header: None,
        account_field: None,
        rate_limit_rpm: None,
        chat_path: "chat/completions",
        models_path: "models",
        tools: true,
        verified: false,
        doc_url,
        source_note: note,
    }
}

use Region::{China, India, Local, UsGlobal};

pub const REGISTRY: [ProviderDef; 22] = [
    def(
        "openai",
        "OpenAI",
        UsGlobal,
        (
            "https://api.openai.com/v1",
            "https://github.com/openai/openai-openapi (openapi.yaml)",
        ),
        "doc-checked 2026-12-04: server url, /chat/completions, /models, bearer; no live request",
    ),
    ProviderDef {
        auth: AuthScheme::ApiKeyHeader("x-api-key"),
        api_version_header: Some(("anthropic-version", "2023-06-01")),
        chat_path: "messages",
        ..def(
            "anthropic",
            "Anthropic",
            UsGlobal,
            (
                "https://api.anthropic.com/v1",
                "https://docs.claude.com/en/api/openai-sdk",
            ),
            // Native Messages (POST /v1/messages) is implemented; x-api-key and anthropic-version
            // 2023-06-01 are the documented headers, written from memory, not re-fetched.
            "doc-checked 2026-12-04: base and /models; native /v1/messages implemented, its headers are from memory",
        )
    },
    def(
        "gemini",
        "Google Gemini",
        UsGlobal,
        (
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "https://ai.google.dev/gemini-api/docs/openai",
        ),
        "doc-checked 2026-12-04: base /v1beta/openai/ and /models; no live request",
    ),
    def(
        "nvidia",
        "NVIDIA NIM",
        UsGlobal,
        (
            "https://integrate.api.nvidia.com/v1",
            "https://docs.api.nvidia.com/nim/reference/llm-apis",
        ),
        "doc-checked 2026-12-04: host and POST /v1/chat/completions; /models path not confirmed",
    ),
    def(
        "openrouter",
        "OpenRouter",
        UsGlobal,
        (
            "https://openrouter.ai/api/v1",
            "https://openrouter.ai/docs/api-reference/overview",
        ),
        "doc-checked 2026-12-04: /api/v1/chat/completions and bearer; /models path not confirmed",
    ),
    ProviderDef {
        auth: AuthScheme::ApiKeyPlusAccount,
        account_field: Some("account_id"),
        ..def(
            "cloudflare",
            "Cloudflare Workers AI",
            UsGlobal,
            (
                "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1",
                "https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/",
            ),
            "doc-checked 2026-12-04: account-scoped /ai/v1/chat/completions; /models under /ai/v1 not confirmed (native list is /ai/models/search)",
        )
    },
    def(
        "groq",
        "Groq",
        UsGlobal,
        (
            "https://api.groq.com/openai/v1",
            "https://console.groq.com/docs/openai",
        ),
        "doc-checked 2026-12-04: base and /models; no live request",
    ),
    def(
        "xai",
        "xAI",
        UsGlobal,
        ("https://api.x.ai/v1", "https://docs.x.ai/docs/api-reference"),
        "doc-checked 2026-12-04: base and bearer; the doc leads with /v1/responses, /chat/completions not seen",
    ),
    def(
        "mistral",
        "Mistral",
        UsGlobal,
        ("https://api.mistral.ai/v1", "https://docs.mistral.ai/openapi.yaml"),
        "doc-checked 2026-12-04: server https://api.mistral.ai, /v1/chat/completions, /v1/models, bearer; no live request",
    ),
    def(
        "together",
        "Together AI",
        UsGlobal,
        (
            "https://api.together.ai/v1",
            "https://docs.together.ai/docs/openai-api-compatibility",
        ),
        "doc-checked 2026-12-04: host changed from api.together.xyz to the documented api.together.ai; /models not confirmed",
    ),
    def(
        "fireworks",
        "Fireworks AI",
        UsGlobal,
        (
            "https://api.fireworks.ai/inference/v1",
            "https://docs.fireworks.ai/tools-sdks/openai-compatibility",
        ),
        "doc-checked 2026-12-04: base; chat and /models paths not confirmed",
    ),
    def(
        "cohere",
        "Cohere",
        UsGlobal,
        (
            "https://api.cohere.ai/compatibility/v1",
            "https://docs.cohere.com/docs/compatibility-api",
        ),
        "doc-checked 2026-12-04: base and /chat/completions, bearer; /models not confirmed",
    ),
    def(
        "deepseek",
        "DeepSeek",
        China,
        ("https://api.deepseek.com/v1", "https://api-docs.deepseek.com/"),
        "doc-checked 2026-12-04: doc shows base https://api.deepseek.com without /v1; /v1 kept, NOT confirmed",
    ),
    def(
        "qwen",
        "Alibaba Qwen",
        China,
        (
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
            "https://www.alibabacloud.com/help/en/model-studio/compatibility-of-openai-with-dashscope",
        ),
        "NOT confirmed: the doc page did not load; intl host chosen, mainland host differs",
    ),
    def(
        "kimi",
        "Moonshot Kimi",
        China,
        (
            "https://api.moonshot.ai/v1",
            "https://platform.moonshot.ai/docs/guide/start-using-kimi-api",
        ),
        "doc-checked 2026-12-04: host changed from api.moonshot.cn to the documented api.moonshot.ai (international); /v1/chat/completions; /models not confirmed",
    ),
    def(
        "zhipu",
        "Zhipu GLM",
        China,
        (
            "https://open.bigmodel.cn/api/paas/v4",
            "https://docs.bigmodel.cn/cn/guide/develop/openai/introduction",
        ),
        "doc-checked 2026-12-04: base /api/paas/v4; chat and /models paths not confirmed",
    ),
    def(
        "minimax",
        "MiniMax",
        China,
        (
            "https://api.minimax.io/v1",
            "https://platform.minimax.io/docs/api-reference/text-chat",
        ),
        "doc-checked 2026-12-04: https://api.minimax.io/v1/chat/completions; /models not confirmed",
    ),
    def(
        "yi",
        "01.AI Yi",
        China,
        (
            "https://api.lingyiwanwu.com/v1",
            "https://platform.lingyiwanwu.com/docs",
        ),
        "doc-checked 2026-12-04: base and /chat/completions; /models not confirmed",
    ),
    def(
        "stepfun",
        "StepFun",
        China,
        (
            "https://api.stepfun.com/v1",
            "https://platform.stepfun.com/docs/overview/quickstart",
        ),
        "NOT confirmed: the doc page did not load (404)",
    ),
    ProviderDef {
        auth: AuthScheme::ApiKeyHeader("api-subscription-key"),
        tools: false,
        ..def(
            "sarvam",
            "Sarvam AI",
            India,
            (
                "https://api.sarvam.ai/v1",
                "https://docs.sarvam.ai/api-reference-docs/chat/chat-completions",
            ),
            "doc-checked 2026-12-04: https://api.sarvam.ai/v1/chat/completions and api-subscription-key (bearer also appears); /models not confirmed",
        )
    },
    def(
        "ollama",
        "Ollama",
        Local,
        (
            "http://localhost:11434/v1",
            "https://docs.ollama.com/api/openai-compatibility",
        ),
        "doc-checked 2026-12-04: localhost:11434/v1 and /chat/completions; /models not confirmed",
    ),
    def(
        "lmstudio",
        "LM Studio",
        Local,
        (
            "http://localhost:1234/v1",
            "https://lmstudio.ai/docs/developer/openai-compat",
        ),
        "doc-checked 2026-12-04: localhost:1234/v1 and /chat/completions; /models not confirmed",
    ),
];

pub fn find(id: &str) -> Option<&'static ProviderDef> {
    REGISTRY.iter().find(|d| d.id == id)
}

/// `(chat, models)` paths under the base URL; the OpenAI-compatible defaults for custom providers.
pub fn paths(id: &str) -> (&'static str, &'static str) {
    find(id).map_or(("chat/completions", "models"), |d| {
        (d.chat_path, d.models_path)
    })
}

/// Unregistered (custom) providers are OpenAI-compatible and get tools; the user chose them.
pub fn supports_tools(id: &str) -> bool {
    find(id).is_none_or(|d| d.tools)
}

/// Loopback is allowed for local registry providers and for custom (unregistered) ids; LAN and
/// metadata ranges stay blocked for both. Built-in remote providers never reach loopback.
pub fn allows_loopback(id: &str) -> bool {
    find(id).is_none_or(ProviderDef::is_local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ssrf::{base_url_looks_like_web_page, validate_provider_url};

    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn registry_has_the_required_providers_once() {
        let required = [
            "openai",
            "anthropic",
            "gemini",
            "nvidia",
            "openrouter",
            "cloudflare",
            "groq",
            "xai",
            "mistral",
            "together",
            "fireworks",
            "cohere",
            "deepseek",
            "qwen",
            "kimi",
            "zhipu",
            "minimax",
            "yi",
            "stepfun",
            "sarvam",
            "ollama",
            "lmstudio",
        ];
        for id in required {
            assert_eq!(REGISTRY.iter().filter(|d| d.id == id).count(), 1, "{id}");
        }
        assert_eq!(REGISTRY.len(), required.len());
    }

    #[test]
    fn nothing_is_claimed_verified_and_every_entry_cites_a_doc() {
        for d in REGISTRY {
            assert!(!d.verified, "{} needs a live check to be verified", d.id);
            assert!(d.doc_url.starts_with("http"), "{} has no doc url", d.id);
            assert!(!d.source_note.is_empty(), "{}", d.id);
            assert!(
                d.source_note.starts_with("doc-checked")
                    || d.source_note.starts_with("NOT confirmed"),
                "{}: {}",
                d.id,
                d.source_note
            );
        }
    }

    #[test]
    fn documented_hosts_and_paths_for_the_checked_providers() {
        let base = |id: &str| find(id).unwrap().base_url;
        assert_eq!(base("together"), "https://api.together.ai/v1");
        assert_eq!(base("kimi"), "https://api.moonshot.ai/v1");
        assert_eq!(base("minimax"), "https://api.minimax.io/v1");
        assert_eq!(paths("openai"), ("chat/completions", "models"));
        assert_eq!(paths("custom-x"), ("chat/completions", "models"));
        let a = find("anthropic").unwrap();
        assert_eq!(
            a.api_version_header,
            Some(("anthropic-version", "2023-06-01"))
        );
    }

    #[test]
    fn every_entry_passes_the_same_validation_as_custom_urls() {
        for d in REGISTRY {
            let url = d.base_url_for(Some(ACCOUNT)).unwrap();
            validate_provider_url(&url, d.is_local()).unwrap_or_else(|e| panic!("{}: {e}", d.id));
            assert!(!base_url_looks_like_web_page(&url), "{}", d.id);
        }
    }

    #[test]
    fn only_local_providers_use_loopback_or_plain_http() {
        for d in REGISTRY {
            let plain = d.base_url.starts_with("http://");
            assert_eq!(plain, d.is_local(), "{}", d.id);
        }
    }

    #[test]
    fn auth_schemes_match_the_brief() {
        assert_eq!(find("openai").unwrap().auth, AuthScheme::Bearer);
        let a = find("anthropic").unwrap();
        assert_eq!(a.auth, AuthScheme::ApiKeyHeader("x-api-key"));
        assert_eq!(a.api_version_header.unwrap().0, "anthropic-version");
        assert_eq!(
            find("cloudflare").unwrap().auth,
            AuthScheme::ApiKeyPlusAccount
        );
    }

    #[test]
    fn account_ids_are_validated_before_use_in_the_url() {
        let cf = find("cloudflare").unwrap();
        assert_eq!(
            cf.base_url_for(Some(ACCOUNT)).unwrap(),
            format!("https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/ai/v1")
        );
        for bad in [
            None,
            Some(""),
            Some("abc123"),
            Some("0123456789abcdef0123456789abcde-"),
            Some("0123456789abcdef0123456789abcdef0"),
            Some("a/b"),
            Some("a@evil.test"),
            Some("../x"),
            Some("a b"),
        ] {
            assert_eq!(cf.base_url_for(bad), None, "{bad:?}");
        }
        assert!(find("openai").unwrap().base_url_for(None).is_some());
    }

    #[test]
    fn unknown_id_is_not_found() {
        assert!(find("custom").is_none());
    }
}
