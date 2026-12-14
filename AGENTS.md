# signet-play

Rust crate `decented-signet`: My Signet integration for a game install, platform-neutral. It provides NIP-46 persona sign-in, a local runtime-key attestation (kind 30420, never published and sent only inside an encrypted channel), the contacts-v2 app grant, a played-with book kept locally, NIP-59 gift-wrapped invites only to people in that book, and explicit public result sharing behind its own signing permission. It names no game: the app id, display name and sign-in callback come from `SignetConfig`. The API is synchronous and never blocks; work runs on the crate's own tokio runtime and long operations return a handle with `poll()`. The persona key never reaches this crate.

**Needs:** Rust (it runs its own tokio runtime). Nostr relays and a My Signet persona for sign-in; a saved session resumes offline. No money.

## Build & Test

| Command | Purpose |
|---------|---------|
| `cargo test` | Run all tests (the only command the README documents; there is no CI workflow) |

Cargo fetches dependencies on first build, including several git dependencies pinned by revision. Tests run against an in-memory relay network and local loopback servers. No lint or format command is documented. Rust edition 2024 is required. `MANUAL-TEST.md` walks through a manual run against the real web app using the `signet_cli` example (usage line at the top of `examples/signet_cli.rs`); it needs a live persona and is not part of the automated tests.

## Structure

```
Cargo.toml        manifest; sibling crates pinned by git revision
src/
  lib.rs
  signet/         sign-in, permission, sharing, friend links
  attestation.rs  kind 30420 runtime-key attestation
  contacts.rs     contacts-v2 grant and projection cache
  invite.rs       gift-wrapped invites
  played_with.rs  local played-with book
  retract.rs, legacy.rs  taking back old public notes
  signet.rs, store.rs
examples/         signet_cli.rs
tests/            integration tests and loopback websocket relay (ws.rs)
PRIVACY.md        what relays can and cannot see
MANUAL-TEST.md    manual walk-through
NOTICE            origin and licences of copied code
```

## Conventions

- British English in prose and comments.
- Library code names no game or application; a name may appear only in test modules (`tests/no_game_names.rs`).
- Comments refer to "the kit rules": the privacy rules for the games this crate serves. `PRIVACY.md` states what they mean for relays.
- The persona key must never be handled here; signing goes through the remote signer.
- The attestation is never published. Invites go only to people in the played-with book.

## Key Files

| File | Purpose |
|------|---------|
| `Cargo.toml` | Pinned git revisions and `nostr` version (`=0.44.8`) |
| `PRIVACY.md` | Relay visibility rules |
| `MANUAL-TEST.md` | Manual test against the real web app |
| `examples/signet_cli.rs` | CLI used by the manual test |
| `tests/no_game_names.rs` | Fails if a game name appears in library code |
| `tests/ws.rs` | Loopback websocket relay for tests |

## Common Pitfalls

- Git dependencies are pinned by revision, and the relay client and NIP-46 client re-exports must resolve to one copy each. Do not bump a revision without checking the whole dependency graph builds.
- Do not add a game or application name to library code.
- Do not make the API block or add a second runtime; operations return pollable handles.
- Do not publish the attestation or add network calls that bypass the encrypted channel.
