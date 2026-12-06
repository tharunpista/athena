# Athena

A standalone engineering agent for your terminal. It reads your project, edits files and runs
shell commands when you approve them, and talks to the model provider you choose, using your own
API key or your own provider login.

Written in Rust. Runs on Windows and Linux.

## 1. Install

You need Git and Rust. Install Rust from <https://rustup.rs>, then open a new terminal.

### Windows

PowerShell:

```powershell
git clone https://github.com/tharunpista/athena.git
cd athena
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer builds Athena, copies `athena.exe` to `%LOCALAPPDATA%\Programs\athena\bin`, and adds
that folder to your user PATH. Open a new terminal and run `athena --version`.

Use `-NoPath` to skip the PATH change, or set `ATHENA_INSTALL_DIR` to install somewhere else.

### Linux (and macOS)

```sh
git clone https://github.com/tharunpista/athena.git
cd athena
sh install.sh
```

The installer builds Athena and copies it to `~/.local/bin/athena`. If that folder is not on your
PATH, the script prints the line to add to `~/.bashrc` or `~/.zshrc`. Open a new terminal and run
`athena --version`.

Use `PREFIX=/some/path sh install.sh` to install somewhere else.

### Check the install

```sh
athena --version
athena doctor
```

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

## 5. Update

Athena does not update itself. To update, pull the latest code and run the installer again:

```sh
cd athena
git pull
sh install.sh          # Windows: powershell -ExecutionPolicy Bypass -File .\install.ps1
```

## 6. Uninstall

1. Delete the binary: `~/.local/bin/athena` on Linux or macOS, or
   `%LOCALAPPDATA%\Programs\athena` on Windows.
2. Optional: delete your data folder `~/.athena` (keys, sessions, cache). This cannot be undone.
3. Optional: remove the install folder from your PATH.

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

The Gemini CLI adapter is not verified: its flags are not confirmed against an installed Gemini CLI.

Browser and device OAuth sign-in for providers that offer it: `athena auth oauth login --help`.

## Security

- Keys and tokens are never printed or logged.
- Athena refuses to send a key to plain `http`, a private address, a redirect, or a web dashboard
  page. `localhost` is allowed only for local providers (Ollama, LM Studio) and custom endpoints
  you configure yourself.
- File tools stay inside your project. Shell commands run with credential variables removed.

Report security problems through a private GitHub security advisory, not a public issue.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs these on Windows and Linux.

## Status

Early software. Tested against mock servers and mock CLI programs, not live providers. Prebuilt
binaries are not published yet; build from source with the installer.

License: Apache-2.0, as declared in `Cargo.toml`.
