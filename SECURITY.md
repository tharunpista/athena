# Security policy

## Report a vulnerability privately

Do not open a public issue. Use
[Report a vulnerability](https://github.com/tharunpista/athena/security/advisories/new), which opens
a private GitHub security advisory that only you and the maintainer can see.

Please include:

- what an attacker can do, and what they need first
- the steps to reproduce it, on which operating system
- the output of `athena --version`

Never include a real key, token or vault file. Use a fake value, and replace any real key that was
exposed.

## Supported versions

Security fixes go into the `main` branch and the next release. Only the latest release is supported;
older ones do not get separate fixes. Until the first release exists, that means `main`.

## In scope

Anything that breaks a protection Athena claims to have, for example:

- a file change or shell command that runs without the approval its mode requires
- a file tool that reads or writes outside the project, or inside `~/.athena`
- a key or token that is printed, logged, saved in plain text, or sent to the wrong place
- a way to read the credential vault without its keyring entry or passphrase
- a request with a key that reaches plain `http`, a private address or a redirect it should refuse
- a problem in the installers, the release workflow or the published files

Also in scope: text in a file or model reply that gets Athena past one of these protections.

Out of scope: a model giving wrong or harmful advice, a command you approved doing what it says, an
attacker who already controls your user account, and bugs in a provider's own service. Report a
problem in a dependency to that project first, unless Athena's use of it is the problem.

## What Athena cannot protect you from

- **An approved shell command can do anything you can do.** It is not sandboxed. It can read, change
  or delete files outside the project and use the network. Read every command before you say yes.
- **The check that keeps shell commands away from `~/.athena` is a text check.** A command that builds
  the path while it runs can get past it.
- **`auto` mode changes files inside your project without asking.** Commit your work first.
- **Your model provider sees what Athena sends,** including the files it reads. Athena looks for known
  secret formats before sending, but it cannot recognise every secret.
- **Files can contain instructions aimed at the model.** Approval limits the damage. It does not stop a
  model from being misled.

No coding agent can promise to be unhackable, and Athena does not. For code you do not trust, use a
virtual machine or a container without your real keys.
