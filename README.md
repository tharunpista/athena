# Athena

Athena is a standalone engineering agent for your terminal. It reads and edits files in your
project, runs shell commands when you approve them, and talks to the model provider you choose.
You run it on your own machine with your own API key or your own provider login. Athena does not
send your requests through any service of its own.

- Written in Rust. It builds one binary, `athena`.
- Works with 20+ hosted providers, and with local models through Ollama or LM Studio.
- Keys are stored in an encrypted vault on your machine and are never printed.
- License: Apache-2.0, as declared in `Cargo.toml`.

## Requirements

- Rust 1.89 or newer. Install or update with `rustup update stable`.
- Git, if you want the pre-commit secret scan.
- An API key for a hosted provider, or a local model server such as Ollama.

## Install

```sh
git clone https://github.com/tharunpista/athena.git
cd athena
cargo build --release
```

The binary is `target/release/athena` (or `target\release\athena.exe` on Windows). Either put it
on your `PATH`, or install it from the checkout:

```sh
cargo install --path .
```

Check the install:

```sh
athena --version
athena doctor
```

`athena doctor` reports what this build can and cannot do in your terminal.

## Give Athena your key

Pick one of these options. They all store the key in the same encrypted vault.

### Option 1: pipe the key in (stored in the vault)

`athena auth login` reads the key from standard input. It refuses to read from a terminal, so the
key never shows on screen or in your shell history as a command argument.

macOS, Linux, or Git Bash:

```sh
printf '%s\n' "sk-your-key-here" | athena auth login openai
```

PowerShell:

```powershell
"sk-your-key-here" | athena auth login openai
```

Replace `sk-your-key-here` with your real key. Your shell may still record the command, so prefer
option 2 if that matters to you.

### Option 2: read it from an environment variable

Set the variable in your own shell, then point Athena at it:

```sh
export OPENAI_API_KEY=sk-your-key-here
athena auth login openai --from-env OPENAI_API_KEY
```

Athena also reads the variable directly every time it runs, so you can skip the `login` step if
you keep it exported. Each provider has a variable named after it:

- `<PROVIDER>_API_KEY`, for example `OPENAI_API_KEY`
- `ATHENA_<PROVIDER>_API_KEY`, for example `ATHENA_OPENAI_API_KEY`

The generic variable `ATHENA_API_KEY` is used only by `athena exec -m <provider>/<model>`, because
it names no provider.

### Option 3: several accounts for one provider

Use named accounts when you have more than one key for a provider, such as a work and a personal
account:

```sh
athena auth register openai work --from-env OPENAI_WORK_KEY
athena auth register openai personal --from-env OPENAI_PERSONAL_KEY
athena auth select openai work            # the account used by default
athena auth accounts openai               # lists accounts; * marks the selected one
```

Keys can also be rotated, revoked, given an expiry, or removed:

```sh
athena auth rotate openai work --from-env OPENAI_WORK_KEY
athena auth revoke openai personal
athena auth expire openai work --at 1767225600   # Unix seconds; omit --at to clear
athena auth remove openai personal
```

Check what Athena can see. It never prints a key:

```sh
athena auth status
```

Each provider shows `stored`, `env: <VARIABLE>`, or `none`.

## Choose a provider and model

Name the model as `provider/model`. Find the model ids your key can use:

```sh
athena models openai
athena models openai --refresh      # ignore the cache and check again
```

Then run Athena with one of them:

```sh
athena -m openai/gpt-4o
athena -m anthropic/<model-id-from-athena-models>
athena -m ollama/<model-you-pulled>
```

You can save a default model in `config.toml` (see below), so you do not need `-m` each time.

### Supported providers

| Provider id | Key variable | Notes |
|---|---|---|
| `openai` | `OPENAI_API_KEY` | |
| `anthropic` | `ANTHROPIC_API_KEY` | Native Messages API, with tool calling |
| `gemini` | `GEMINI_API_KEY` | |
| `nvidia` | `NVIDIA_API_KEY` | |
| `openrouter` | `OPENROUTER_API_KEY` | |
| `cloudflare` | `CLOUDFLARE_API_KEY` | Needs your account endpoint in `base_url` |
| `groq` | `GROQ_API_KEY` | |
| `xai` | `XAI_API_KEY` | |
| `mistral` | `MISTRAL_API_KEY` | |
| `together` | `TOGETHER_API_KEY` | |
| `fireworks` | `FIREWORKS_API_KEY` | |
| `cohere` | `COHERE_API_KEY` | |
| `deepseek` | `DEEPSEEK_API_KEY` | |
| `qwen` | `QWEN_API_KEY` | |
| `kimi` | `KIMI_API_KEY` | |
| `zhipu` | `ZHIPU_API_KEY` | |
| `minimax` | `MINIMAX_API_KEY` | |
| `yi` | `YI_API_KEY` | |
| `stepfun` | `STEPFUN_API_KEY` | |
| `sarvam` | `SARVAM_API_KEY` | |
| `ollama` | none | Local server at `http://localhost:11434` |
| `lmstudio` | none | Local server at `http://localhost:1234` |

Any other OpenAI-compatible endpoint works as well. Add it under `[providers.<name>]` in
`config.toml` with its `base_url`.

Provider model lists and URLs change over time. If a request fails, check the provider's own
documentation first.

## Use Athena

### Interactive session

Run `athena` with no arguments in a terminal:

```sh
athena -m openai/gpt-4o
```

Type a request and press Enter. Commands inside the session:

| Command | What it does |
|---|---|
| `/models` | List models from connected providers. Tags: `[verified 420ms]`, `[slow 12.1s]`, `[ready]` |
| `/models --failed` | List models that are retired, unentitled or unavailable |
| `/model <provider/model>` | Switch the active model |
| `/refresh-models` | Refresh the model lists. One probe checks the key |
| `/verify-model <provider/model>` | Send one live test request to a model and record the result |
| `/connect` | Add or replace a provider's key |
| `/mode manual`, `/mode auto`, `/mode plan` | Change how tool calls are approved |
| `/session` | Show the current conversation id |
| `/exit` or `/quit` | Leave |

### One-shot requests

`athena exec` runs one request without the interface. Use it in scripts:

```sh
athena exec -m openai/gpt-4o "explain what src/main.rs does"
git diff --cached | athena exec -m openai/gpt-4o "review this change"
athena exec --json --max-turns 10 "fix the failing test in tests/config.rs"
```

`--json` prints one JSON object per event. `--max-turns` limits the model turns in one run. The
exit code is `3` when the turn limit runs out before the task finishes.

### Saved conversations

Conversations are stored in `ATHENA_HOME/sessions`:

```sh
athena sessions list
athena --resume                   # continue the latest conversation
athena --resume=<id>              # continue a specific conversation
athena sessions export <id>       # print one conversation as JSON
athena sessions delete <id>
```

### Tool approval modes

Athena can read the files in your project. When you allow it, it can also change them and run
shell commands. Choose how much it may do with `--mode` or `/mode`:

- `manual` (the default): asks before every file write and every shell command.
- `auto`: asks only before shell commands. Shell commands always need your approval, in every mode.
- `plan`: read-only. Athena can look at your code but cannot change it or run commands.

Start with `manual`, and read each prompt before you approve it.

### Secret scan before you commit

Athena can check your staged changes for secrets and block a commit that contains one:

```sh
athena scan-staged        # exits 1 if it finds a secret
```

To run it on every commit, create `.git/hooks/pre-commit` with:

```sh
#!/bin/sh
exec athena scan-staged
```

and make it executable. The scan recognises common formats: AWS, GitHub (classic and fine-grained),
GitLab, Slack, and private key blocks. It prints fingerprints, never the secret text. It cannot
detect every format, so treat it as a safety net, not a guarantee.

## Sign in with a subscription (OAuth)

Some providers let you sign in with your account instead of a key. Athena supports OAuth 2.0 with
PKCE in the browser, and the device-code flow for terminals without a browser.

Athena does not ship client ids or endpoints for any provider. You get them from the provider's
OAuth documentation, and you need a client registered with that provider. The examples below use
placeholders.

Browser login:

```sh
athena auth oauth login example personal \
  --authorization-endpoint https://provider.example/oauth/authorize \
  --token-endpoint https://provider.example/oauth/token \
  --client-id YOUR_CLIENT_ID \
  --scope YOUR_SCOPE
```

Device login:

```sh
athena auth oauth login example personal --device \
  --device-endpoint https://provider.example/oauth/device/code \
  --token-endpoint https://provider.example/oauth/token \
  --client-id YOUR_CLIENT_ID
```

Other OAuth commands:

```sh
athena auth oauth refresh example personal
athena auth oauth revoke example personal     # revokes at the provider when it has a revocation endpoint
athena auth oauth remove example personal     # deletes the session and its cached models
athena auth oauth list                        # shows status and expiry; never prints tokens
```

Before you rely on OAuth, keep these in mind:

- A provider accepts OAuth tokens for its API only if it offers API access through OAuth. Many
  consumer subscriptions do not. Check the provider's terms before you use one with Athena.
- Chat and `exec` use an OAuth session when no API key is stored for that provider.
- `athena models` and `athena auth status` do not show OAuth sessions yet. Use `/models` in the
  interactive session to see them.
- `--require-iss` applies to the browser flow only. The device flow has no authorization response
  to check.

## Configuration

Athena reads `config.toml` from `ATHENA_HOME` (default `~/.athena`). Every key is optional:

```toml
model = "openai/gpt-4o"      # default model, same as -m
mode = "manual"              # manual | auto | plan
max_turns = 25               # model turns per request
timeout_secs = 60            # per request

[providers.cloudflare]
base_url = "YOUR_CLOUDFLARE_ACCOUNT_ENDPOINT"   # from Cloudflare's documentation

[providers.my-gateway]       # any OpenAI-compatible endpoint
base_url = "https://gateway.example.com/v1"
```

Settings take effect in this order, highest first: command-line flags, then `ATHENA_*` environment
variables (`ATHENA_MODEL`, `ATHENA_MODE`, `ATHENA_MAX_TURNS`, `ATHENA_TIMEOUT_SECS`), then
`config.toml`, then the built-in defaults.

To keep Athena's data somewhere else, set `ATHENA_HOME`:

```sh
export ATHENA_HOME=~/work/athena-data
```

## Where your data lives

- `ATHENA_HOME/credentials.vault`: your keys and OAuth tokens, encrypted.
- `ATHENA_HOME/catalog_cache.json`: cached model lists and verification results.
- `ATHENA_HOME/sessions/`: saved conversations.
- `ATHENA_HOME/config.toml`: your settings.

The vault key lives in your operating system's keyring. On a machine without a usable keyring, set
`ATHENA_VAULT_PASSPHRASE` before you run Athena. The passphrase then protects the vault instead.

Back up `ATHENA_HOME` if you want to keep your settings and conversations. The vault can only be
opened with its keyring entry or passphrase, so back those up as well.

## Security

- Keys and tokens are never printed, logged, or put in error messages. Athena prints fingerprints.
- Athena checks each provider URL before it sends a credential. It refuses plain `http`, private
  and metadata addresses, redirects, and dashboard pages. Only the local providers (Ollama and LM
  Studio) may use a loopback address.
- File tools stay inside your project, and they never read `ATHENA_HOME`.
- Shell commands run with credential-looking environment variables removed.
- Athena sends your data only to the provider you chose. For OAuth, that includes the provider's
  login server.

To report a security problem, use a private GitHub security advisory on this repository. Do not open
a public issue.

## Troubleshooting

- **`no credential for provider ...`**: run `athena auth login <provider>` with a key on stdin, or
  set the provider's environment variable. Then check `athena auth status`.
- **`unknown provider ...`**: add `[providers.<name>]` with a `base_url` to `config.toml`.
- **`needs an account id`**: set the provider's `base_url` in `config.toml`, as shown for
  Cloudflare above.
- **`credential is revoked` or `credential has expired`**: rotate the key with
  `athena auth rotate`, or change the expiry with `athena auth expire`.
- **`the OS keyring is unavailable`**: set `ATHENA_VAULT_PASSPHRASE` and try again.
- **`turn limit reached before the task finished`**: raise `--max-turns` or `max_turns`, or continue
  the conversation with `--resume`.
- Run `athena doctor` for a summary of your setup.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The same checks run in the CI workflow at `.github/workflows/ci.yml` on Windows and Linux. The tests
use loopback mock servers, so they need no network access and no real keys.

## Known limitations

- OAuth sessions work for chat and `exec`, but `athena models` and `athena auth status` do not show
  them yet.
- The test suite uses mock servers. It does not prove behaviour against a live provider. Try a new
  provider with a throwaway key first.
- On Unix, Athena does not yet refuse a world-readable `ATHENA_HOME`. Keep it in your own home
  directory.

## Contributing

Issues and pull requests are welcome. Run the three development checks above before you open a pull
request, and keep each change focused on one thing.
