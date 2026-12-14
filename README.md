# signet-play

The Rust crate `decented-signet`: My Signet integration for a game install,
platform-neutral. It names no game: the app id, display name and sign-in
callback come from `SignetConfig`.

**Needs:** Rust (it runs its own tokio runtime). Nostr relays and a My Signet persona for sign-in; a saved session resumes offline. No money.

What it does:

- **Sign-in** as a persona over NIP-46 (`nostrconnect://`, the My Signet App
  Link, and a persisted session that resumes offline), and the "Sign in with
  Signet" relay-mode flow.
- **Attestation**: the persona signs one kind 30420 event binding this
  install's runtime key. It is kept on the device, never published, and is
  sent only inside an encrypted channel.
- **Profile**: the persona's kind 0 name, cached, and other people's names one
  lookup at a time.
- **Contacts** from the contacts-v2 app grant, with the verification code the
  person types into My Signet, then the encrypted projection, cached.
- **The played-with book**: who you have shared a game with, kept locally, one
  file per persona. Each entry is someone you only **played** with or a
  **friend**. Playing never makes a friend; a friend link both sides accepted,
  or the player's own "Add friend" tap, does.
- **Invites** as NIP-59 gift wraps, sent to people in that book and admitted
  only from **friends** (never from a blocked contact), and friend links
  (using `decented-invite`).
- **Old public notes**: taking back what an earlier version published.
- Explicit public result sharing, behind its own signing permission.

The relay client now lives in the `fray-relay-client` crate and is re-exported here as `relay`.
The NIP-46 client now lives in the `signet-nip46-client` crate and is re-exported here as `nip46`.

The API is synchronous and never blocks. Work runs on the crate's own tokio
runtime and long operations return a handle with `poll()`. The persona key
never reaches this crate.

Comments in the code refer to "the kit rules". They are the privacy rules for
the games this crate serves; `PRIVACY.md` states what they mean for relays.

## Played with is not friend (0.9.0)

Until 0.8.x, everyone in the played-with book could send you invites, and
`PlayedWithBook::record` (called after every online match) put everyone you
played with there. From 0.9.0:

- `PlayedWithEntry` has `relation: Relation` (`Played` or `Friend`) and
  `friend_since: Option<u64>`.
- `record` adds a new person as `Played` and never changes a relation.
  `record_link` (a friend link both sides accepted) makes a `Friend`, promoting
  a `Played` entry and keeping its games.
- `befriend(persona, now)` is the one-tap "Add friend" on a played-with entry;
  `unfriend(persona, now)` puts a friend back to `Played` and keeps the
  history. `forget` still deletes. `befriend` is local: it decides whose invites this
  install admits. For the other person to admit yours, they must add you too,
  so the game still sends its friend link or hello as before.
- `friends()` and `played_only()` list the two groups, most recently played
  first, for a "Friends" list and a "Played with, tap to add" list.
- The invite inbox admits friends only. Someone only played with gets
  `InviteError::NotAFriend` and is dropped silently, like a stranger.
  `Signet::still_admits` is false after an `unfriend`.
- An `unfriend` holds until the player undoes it. A friend link of theirs
  that you used before it, and that they answer afterwards, adds nobody
  (`PlayedWithEntry::unfriended_at` and `PendingFriendLink::created_at` are
  compared). "Add friend", or using their link again, makes them a friend.
- The book keeps at most 500 entries. When full, the least recently played
  entry goes first among the `Played` ones and the friends carried over from
  a version 1 book (`PlayedWithEntry::carried_over`). A friend who was added
  (by link or by tap) goes only to make room for another friend, so a new
  co-player in a book full of those is not kept.
- The file format is version 2. A version 1 file is read with **every entry a
  friend** and rewritten as version 2 at once. An entry in a version 2 file
  that has no relation is read as `Played`.

That last choice is deliberately conservative: a v1 book cannot tell people
added through friend links from people only played with, and demoting them
would silently stop invites people rely on today. From the upgrade on, new
co-players are `Played`; a player can `unfriend` anyone carried over. Those
carried over who have played (`carried_over()`: nobody added them by hand)
still make room for new people when the book is full, as every entry did
before, so a book that was full at the upgrade goes on taking new co-players.
A stricter migration is possible (v1 entries with `games == 0`, which can only
have come from a friend link, become friends, the rest `Played`) if the owner
prefers it.

## Dependencies pinned by git revision

- `decented-relays` (package `fray-relays`), from
  [forgesworn/fray](https://github.com/forgesworn/fray) at revision
  `4943413bb86a329c3ad9cc3180c02fd9186ef2ce`.
- `decented-invite`, from
  [forgesworn/friend-link-kit](https://github.com/forgesworn/friend-link-kit)
  at revision `91e9e2a53713805a8d50e59b3746815dbb0045d6`.

## Tests

```
cargo test
```

The tests run against an in-memory relay network and local loopback servers.
`tests/no_game_names.rs` fails if a game name appears in library code outside
test modules.

To try the crate against the real My Signet web app, follow `MANUAL-TEST.md`.
It uses the `signet_cli` example; its usage line is at the top of
`examples/signet_cli.rs`.

## Further reading

- `PRIVACY.md`: what relays can and cannot see.
- `MANUAL-TEST.md`: a walk-through against My Signet.
- `NOTICE`: where parts of the code came from, and their licences.

## Licence

MIT. See `LICENSE`.
