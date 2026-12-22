# Athena

A standalone engineering agent for your terminal. It reads your project, edits files and runs
shell commands when you approve them, and talks to the model provider you choose, using your own
API key or your own provider login.

Written in Rust. Runs on Windows and Linux (macOS works through the Linux installer).

## 1. Install

One command. It installs anything missing (Git, a C compiler or Visual Studio C++ Build Tools, and
Rust), downloads the source, builds it and installs `athena` for your user.

**Linux and macOS**

```sh
curl -fsSL https://raw.githubusercontent.com/tharunpista/athena/main/install.sh | sh
```

**Windows** (PowerShell)

```powershell
irm https://raw.githubusercontent.com/tharunpista/athena/main/install.ps1 | iex
```

The first install takes a while: the build tools and the compile are large. Linux asks for your
password once, for the system packages. Windows may show a permission prompt for the build tools.

Open a new terminal and check it works:

```sh
athena --version
athena doctor
```

Install locations: `~/.local/bin/athena` on Linux and macOS, and `%LOCALAPPDATA%\Programs\athena\bin`
on Windows (added to your PATH). The source is kept in `~/.local/src/athena` and
`%LOCALAPPDATA%\athena-src`.

Options, set before you run the command:

| Variable | Purpose |
|---|---|
| `PREFIX` (Linux) | install to `$PREFIX/bin` instead of `~/.local/bin` |
| `ATHENA_INSTALL_DIR` (Windows) | install folder instead of `%LOCALAPPDATA%\Programs\athena` |
| `ATHENA_SRC` | where to keep the source |
| `ATHENA_NO_PATH=1` (Windows) | do not change your PATH |

### Update

Run the same install command again. It pulls the latest source, rebuilds and replaces the binary.
Your keys and settings are kept.

### Uninstall

- Linux and macOS: `rm ~/.local/bin/athena` and `rm -rf ~/.local/src/athena`
- Windows: delete `%LOCALAPPDATA%\Programs\athena` and `%LOCALAPPDATA%\athena-src`, then remove that
  bin folder from your PATH.
- Optional: delete your data folder `~/.athena` (keys, sessions, cache). This cannot be undone.

### Build from a clone (developers)

```sh
git clone https://github.com/tharunpista/athena.git
cd athena
sh install.sh                                  # Linux and macOS
powershell -ExecutionPolicy Bypass -File install.ps1   # Windows
```

The installer uses the checkout you are in instead of downloading the source.

### Troubleshooting the install (Windows)

If the installer stops with *"An Application Control policy has blocked this file (os error 4551)"*,
Windows is refusing to run the build scripts Cargo compiles. That is a security setting on your
computer. Ask your IT administrator to allow the source folder shown in the message, or on a personal
PC check Windows Security > App & browser control > Smart App Control. The build log is in your temp
folder as `athena-build.log`.

## 2. Give it your key

Pick one. Each stores the key encrypted on your machine.

**Option A: from an environment variable (simplest)**

Linux or macOS:

```sh
export OPENAI_API_KEY="your-key"
athena auth login openai --from-env OPENAI_API_KEY
```

PowerShell:

```powershell
$env:OPENAI_API_KEY = "your-key"
athena auth login openai --from-env OPENAI_API_KEY
```

**Option B: piped on stdin**

Linux or macOS: `printf '%s\n' "your-key" | athena auth login openai`

PowerShell: `"your-key" | athena auth login openai`

`athena auth login` refuses to read from a terminal, so the key is never shown on screen.

Check what Athena can see. It never prints a key:

```sh
athena auth status
```

Provider names and their variables: `openai` (`OPENAI_API_KEY`), `anthropic`
(`ANTHROPIC_API_KEY`), `gemini`, `nvidia`, `openrouter`, `groq`, `xai`, `mistral`, `together`,
`fireworks`, `cohere`, `deepseek`, `qwen`, `kimi`, `zhipu`, `minimax`, `yi`, `stepfun`, `sarvam`,
`cloudflare`. Local models need no key: `ollama` and `lmstudio`.

## 3. Run it

Find the model ids your key can use, then start a session with one of them:

```sh
athena models openai
athena -m openai/gpt-4o
```

Type a request and press Enter. Useful commands inside the session:

| Command | What it does |
|---|---|
| `/models` | Models from your connected providers |
| `/model <provider/model>` | Switch model |
| `/verify-model <provider/model>` | Send one live test request to a model |
| `/mode manual` `/mode auto` `/mode plan` | Tool approval mode |
| `/exit` | Leave |

One-off request, without the interface:

```sh
athena exec -m openai/gpt-4o "explain what src/main.rs does"
```

Continue the last conversation with `athena --resume`.
In a long session, old tool output is left out of requests to fit the model (the saved session keeps it).

An `AGENTS.md` in your project folder (up to 32 KiB) is sent to the model as project instructions.
It is not sent on a CLI subscription, where the vendor CLI reads its own project files.

### Approval modes

- `manual` (default): asks before every file change and shell command.
- `auto`: asks before shell commands only.
- `plan`: read-only.

Shell commands always need your approval. Start with `manual`.

## 4. Configure (optional)

Athena reads `config.toml` from `~/.athena` (set `ATHENA_HOME` to change it):

```toml
model = "openai/gpt-4o"
mode = "manual"
max_turns = 25
timeout_secs = 60
```

Settings priority: command-line flags, then `ATHENA_*` environment variables, then `config.toml`,
then defaults.

## Your data

Everything lives in `~/.athena` (or `ATHENA_HOME`):

- `credentials.vault`: your keys, encrypted. The key is kept in your OS keyring. Where no keyring
  exists, set `ATHENA_VAULT_PASSPHRASE` before you run Athena.
- `config.toml`, `sessions/`, `catalog_cache.json`.

Back up that folder, and the keyring entry or passphrase too. The vault cannot be opened without them.

## Subscriptions (optional)

Athena can use an official CLI you already installed and signed in to: `claude` (Claude Code) and
`codex` (Codex CLI). It runs that program and never reads its stored login.

```sh
athena auth subscription connect anthropic personal
athena auth subscription status
```

These commands and `/connect` also accept `claude`, `codex` and `google` for `anthropic`, `openai`
and `gemini`. `-m` and the policy commands take the provider id only.

The Gemini CLI adapter is not verified: its flags are not confirmed against an installed Gemini CLI.

Browser and device OAuth sign-in for providers that offer it: `athena auth oauth login --help`.

## Security

- Keys and tokens are never printed or logged.
- Athena refuses to send a key to plain `http`, a private address, a redirect, or a web dashboard
  page. `localhost` is allowed only for local providers (Ollama, LM Studio) and custom endpoints
  you configure yourself.
- File tools stay inside your project. Shell commands run with credential variables removed.

Report security problems privately, not in a public issue: [SECURITY.md](SECURITY.md) explains how, and
what Athena cannot protect you from.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs these on Windows, Linux and macOS.

## Status

Early software. Tested against mock servers and mock CLI programs, not live providers. Prebuilt
binaries are not published yet; the installer builds from source.

License: Apache-2.0, as declared in `Cargo.toml`.
