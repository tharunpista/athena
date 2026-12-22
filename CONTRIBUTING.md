# Contributing to Athena

Thanks for helping. Athena is early software, so small, focused pull requests are the easiest to review.

## Getting started

1. Fork the repo and clone your fork.
2. Install Rust 1.89 or newer.
3. Build and run the checks:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same three commands on Windows, Linux and macOS. A pull request needs all three systems green.

## Picking something to work on

Look for issues labelled `good first issue`. Comment on one to claim it so two people do not do the same work.
For anything larger, open an issue first so we can agree on the approach before you write code.

## Pull request rules

- One change per pull request, with a clear description of what and why.
- Add or update tests for behaviour you change.
- Never commit keys, tokens or vault files. Test fixtures must use obviously fake values.
- Report security problems privately, not in a public issue. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree your work is licensed under Apache-2.0, the same as the project.
