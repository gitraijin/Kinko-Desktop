# Kinko for the desktop

A Nostr signer for the computer, the sibling of [Kinko](https://github.com/gitraijin/Kinko) on the
phone. It keeps your secret keys in an encrypted vault and signs for your apps over relays (NIP-46),
so no app ever gets a key. Part of [RaijinHub](https://raijinhub.com).

**State: beta.** The command line runs on Linux and macOS. A window for GNOME is being made, Windows
comes after that. Keep a backup of your keys.

## Install

```sh
curl -fsSL https://raijinhub.com/kinko/install.sh | sh
```

It checks the signature of the release and puts `kinko` into `~/.local/bin`; the same line updates it.
With Homebrew: `brew install gitraijin/raijinhub/kinko`. By hand: take the archive for your computer from
the [releases](https://github.com/gitraijin/Kinko-Desktop/releases) and check it with `SHA256SUMS` and
`SHA256SUMS.asc` (key `774A 9E07 9165 2C79 EB27  EC20 CF80 DE65 3E9A 3C20`).

## How it is built

- `crates/core`: vault, rules, NIP-46 and the agent
- `crates/cli`: the program `kinko`

The agent runs in the background and holds the unlocked keys. The command line talks to
it over a socket only your user can open.

## First steps

```sh
kinko account new Main         # a new key with 24 recovery words
kinko account import Old       # or one you have: nsec, ncryptsec, recovery words
kinko connect                  # paste an app's nostrconnect:// link
kinko bunker "My app"          # or make a bunker:// link for the app
kinko watch                    # decide requests as they come
```

`kinko help` shows the rest: apps and rules, log, relays, emergency stop, signing and encrypting from
scripts (`--json`). `kinko agent install` starts the agent at every login.

Keys from the phone: write a backup with keys there and read it here with `kinko restore FILE`. Leave
the connected apps on one of the two, or both answer them; `--apps` brings them over.

## Security

- The vault: scrypt (N = 2^17) and XChaCha20-Poly1305. Nobody can recover the passphrase.
- An app starts with "ask every time". The profile, follow list, relay lists and deletions are never
  among the everyday things. Kinko Gate logins are remembered per service, for 7 days at most.
- What apps send is cleaned of control characters before it is shown.
- **What it does not protect from:** while the vault is unlocked, other programs of your own user can
  ask the agent to sign, as with ssh-agent. On a computer you do not trust, keep the key on the phone.
- It cannot pay invoices; Kinko on the phone can.

## Build and test

`cargo build --release -p kinko-cli` makes `target/release/kinko`. `cargo test` runs the agent against a
relay in memory with the client of rust-nostr, `scripts/smoke.sh target/release/kinko` uses the finished
program.

AGPL-3.0-only
