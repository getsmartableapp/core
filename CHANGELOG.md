# Changelog

All notable changes to Smartable Wallet Core are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
as [docs/releasing.md](docs/releasing.md#version-numbers) applies it to this
code. Each version names the Smartable Wallet release its files were exported
from.

## [3.0.0] - 2026-12-07

Exported from Smartable Wallet 3.1.0 (build 26).

The recovery phrase, a split backup's share and a private key are no longer
handed to Dart as text when they are made, shown or typed. The key core makes
the phrase, draws its words as pictures, asks and marks the backup check, and
keeps what is typed on the app's own keyboard. Three paths still give Dart
the text: a paste and a scanned code, which the platform hands the app as a
string before the core takes it, and a screen reader, to which the core
spells one word at a time. A share written on paper and the shares typed
back are now handed over by number, so `kc_slip39_backup`, `kc_slip39_check`
and `kc_slip39_restore` changed meaning, and that is why this is a major
version ([docs/releasing.md](docs/releasing.md#version-numbers)). The ABI is
51; 42 is an addition this core does not carry.

### Changed

- `kc_slip39_backup` keeps a share meant for paper in the core and gives its
  number, read with the `kc_paper_*` calls, in place of its words.
- `kc_slip39_check` takes that number (`uint64_t paper`) in place of the
  words.
- `kc_slip39_restore` takes the typed shares as an entry (`uint64_t entry`,
  from the `kc_entry_*` calls) in place of words.
- `VaultKeeper`'s four saves (`saveSeed`, `saveSealedSeed`,
  `saveSeedWithoutPassword`, `saveSealedSeedWithoutPassword`) refuse, before
  anything is written, to save a wallet over one already stored, with
  `WalletAlreadyOnDevice` (new in `seed_vault.dart`). `saveSeed` and
  `saveSealedSeed` take `replacing: true` for the one save that replaces: the
  forgot-password restore.

### Added

- `kc_generate_phrase` (ABI 45): a new phrase made in the core, held by a
  session; Dart is given none of its words, but one at a time to a screen
  reader (`kc_phrase_word_text`, below).
- `kc_phrase_word_count`, `kc_phrase_draw_word` and `kc_phrase_word_text`, and
  `kc_quiz_new`, `kc_quiz_position`, `kc_quiz_draw_option`, `kc_quiz_check`
  and `kc_quiz_close` (ABI 46): the phrase's words drawn into the caller's
  pixel buffer, spelled one at a time for a screen reader, and the backup
  check asked and marked in the core.
- `kc_paper_word_count`, `kc_paper_draw_word`, `kc_paper_word_text`,
  `kc_paper_compare` and `kc_paper_close` (ABI 47): a split backup's paper
  share, kept and drawn the same way.
- `kc_entry_new`, `kc_entry_key`, `kc_entry_paste`,
  `kc_entry_take_suggestion`, `kc_entry_word_state`, `kc_entry_counts`,
  `kc_entry_draw`, `kc_entry_text`, `kc_entry_clear`, `kc_entry_open` and
  `kc_entry_close` (ABI 48): the app's own keyboard types the phrase letter by
  letter into the core. `kc_entry_share` and `kc_paper_compare_entry`
  (ABI 49): a share typed the same way. `kc_entry_length`,
  `kc_entry_open_key` and `kc_seal_key` (ABI 50): a private key typed, read
  and sealed in the core, with `bs58` 0.5.1, already in the tree through
  `bip32`.
- `kc_close_all_at_isolate_end` (ABI 51): the end of the app's main isolate
  closes every session. The binding's `dart/bin/isolate_end_check.dart` and
  `tool/check_isolate_end_aot.sh` check that a release (AOT) build keeps it.
- `kc_cardano_read_deposit` (ABI 44): a Cardano deposit to Maya read for the
  review, its memo taken from the CIP-20 metadata the body commits to.
- `kc_zcash_sign_transaction`'s second spelling (ABI 43): a request whose
  output is an `OP_RETURN` memo, read out — a sale of ZEC through THORChain
  or Maya.
- `kc_cosmos_read_sign_doc` reads THORChain's own `types.MsgSend` and
  `types.MsgDeposit` on `thorchain-1` (addresses `thor1…`, keys at coin type
  931), and Osmosis's exact-out swap (`MsgSwapExactAmountOut`) and an IBC
  transfer.
- `VaultKeeper.sealedPhrase` and `VaultKeeper.sealKeyWith`, so that the core
  opens and seals with the account key.
- `THIRD_PARTY_NOTICES.md` names the THORChain, Osmosis and Cardano
  transactions the new readings are tested on.

### Security

- The key core moves to `serde_json` 1.0.157 and `curve25519-dalek` 5.1.0,
  past three RustSec advisories that did not reach its build.
  RUSTSEC-2026-0649 and RUSTSEC-2026-0650 are in code `serde_json` compiles
  only with its `raw_value` feature, and the key core builds it with `std`
  alone. RUSTSEC-2026-0620 is in `curve25519-dalek`'s AVX-512 backend, and
  the key core builds only the `fiat` backend (`.cargo/config.toml`;
  `src/lib.rs` refuses any other). Smartable Wallet 3.1.0 (build 26) was
  built with 1.0.154 and 5.0.0. `curve25519-dalek` 5.1.0's licence is still
  BSD-3-Clause and names one more holder, The Beneficial AI Foundation.

## [2.0.1] - 2026-11-17

Exported from Smartable Wallet 3.0.1 (build 24).

### Security

- RUSTSEC-2026-0387 fixed: `crypto-bigint` before 0.7.6 could branch on secret
  values in subtraction, division and comparison, depending on the compiler
  and the CPU. The key core used 0.5.5 for Starknet — to grind a key, which
  divides a secret, and, inside `starknet-crypto`, to make the RFC 6979 nonce
  of every signature, compared as one. The grind now runs on 0.7.10, and the
  nonce is made in the key core (`keys::stark_nonce`) on 0.7.10 and
  `rfc6979` 0.4.0's HMAC-DRBG; `starknet-crypto` is taken from
  `native/key_core/vendor/starknet-crypto`, 0.8.1 less its RFC 6979 module, so
  no `crypto-bigint` before 0.7.6 is built. Every nonce is the same as before —
  held to cairo-lang's twenty vectors — so every Starknet key and signature
  is unchanged.

### Added

- `.github/CODEOWNERS`, naming the organization's maintainers team.

## [2.0.0] - 2026-11-17

Exported from Smartable Wallet 3.0.0 (build 23).

The recovery phrase's seed and every key derived from it now live in the key
core, a Rust library published here for the first time: once a wallet is
open, the Dart code holds a session with the core, not the phrase. This is
the same move from one implementation to another that a wallet core makes
when it rewrites its key handling in a lower-level language, and it is why
this is a major version. **1.0.0 and 1.0.1 are superseded by 2.0.0.** Every
record they wrote — a sealed phrase, a PIN, a device-key record, a split
backup's shares — is read and opened by this version; new work should build
on 2.0.0, and 1.0.x receives no further changes.

### Added

- The key core, `native/key_core/`: the Rust crate that holds the recovery
  phrase's seed and every key derived from it, opens the sealed phrase, and
  signs a transaction or a message only after reading it itself; its C
  interface (`include/key_core.h`), its Dart binding over `dart:ffi`
  (`dart/`), whose build hook compiles the crate offline at the pinned
  toolchain, and its tests against published vectors (THIRD_PARTY_NOTICES.md
  names each source).
- The split backup in the key core: SLIP-39 split, checked and recombined
  there, each share sealed with Argon2id (`argon2` 0.5.3) and AES-256-GCM in
  the same format the Dart code writes; a restore opens a wallet in the core
  from the shares, so the phrase is never text on the way.
- A phrase made or typed into the app is sealed in the core
  (`kc_seal_phrase`), and an imported private key is opened there from its
  record.
- Zcash's transparent keys, addresses and ZIP-244 signatures, held to six
  mainnet version 5 transactions and ZIP-320's reference addresses.
- CI runs the key core's `cargo test`, debug and release.

### Changed

- **BREAKING:** `VaultKeeper.loadSeed`, `unlockWithPin` and
  `unlockWithDeviceKey` open the wallet and return nothing; they used to
  return the recovery phrase. A caller that shows the words — for a backup —
  asks `revealPhrase(password)`, which reads them from the stored record
  behind the password.
- **BREAKING:** `VaultHost.opened` and `VaultHost.switched` receive the vault
  key, from which the host opens its key-core session, instead of the phrase.
- The `lib/core/`, `test/` and `native/` files are those of the app's
  current source. Among them: the password's PBKDF2 runs off the main
  isolate and writes over the typed secret's bytes when done
  (`crypto_utils.dart`); the vault keeper stores a phrase the key core
  sealed, for a first wallet and one added beside others, under a vault key
  it draws (`vault_keeper.dart`); the share-sealing parameters
  are read in one place, which the key core is handed
  (`sealed_share.dart`).
- The GitHub address in the README and the workflows is
  github.com/getsmartableapp/core; the repository's home stays
  gitlab.com/getsmartable-app/core.

### Security

- After an unlock the phrase is no longer kept in the app's memory as text:
  the seed is derived and every key used inside the key core, which signs a
  transaction or a message only after reading it itself. What remains of a
  typed secret is the text the platform's keyboard and text field held.
- The password's PBKDF2 runs off the main isolate and overwrites the bytes of
  the typed secret when it is done.

## [1.0.1] - 2026-10-20

Exported from Smartable Wallet 2.2.0 (build 22).

No code changed: every file under `lib/`, `native/` and `test/`, and
`pubspec.lock`, is the same as in 1.0.0. This version changes the
documentation only.

### Changed

- The repository's home is gitlab.com/getsmartable-app/core: the README's
  badges, links and clone address, the `repository` in `pubspec.yaml` and the
  address on the banner point there.
- While GitHub Actions is not running for this repository, a version is
  checked locally before it is published — `flutter analyze` and the full test
  suite on macOS — and its archive and `SHA256SUMS` are made with
  `git archive` from the tag. This version carries no provenance attestation.
- A vulnerability is reported by email only; GitHub's private vulnerability
  reporting is not available here. Bug reports and proposed changes also go by
  email.

### Fixed

- The README and the 1.0.0 entry below said every split-backup share is
  sealed under the wallet password. Shares kept on the phone and in cloud
  accounts are; a share written on paper is its own words and is not sealed.

## [1.0.0] - 2026-10-16

Exported from Smartable Wallet 2.2.0 (build 21).

### Added

- The code that keeps Smartable Wallet non-custodial on the device, published
  for the first time:
  - one form for every typed secret, Unicode NFC, then PBKDF2-HMAC-SHA256
    at 600,000 rounds — or, for a split-backup share, Argon2id with 64 MiB
    of memory per guess;
  - encrypted-only secret storage that reports a secret it cannot decrypt
    instead of deleting it;
  - each recovery phrase sealed under a random key of its own, which the
    password only wraps, and every way one is opened: the password, the PIN
    and biometric unlock;
  - the rule a password meets before anything is sealed under it: at least
    twelve characters, and not mostly a run, a repeat, a year or a common
    word;
  - the platform keys the wallet is sealed under: Android Keystore, StrongBox
    first, and the iOS Secure Enclave;
  - the app PIN: every guess a key-store operation on the phone, then sealed
    by a device key that on Android 15 and later works only while the phone is
    unlocked;
  - biometric unlock bound to a key released once per use;
  - one lockout for every password and PIN check, measured on the boot clock;
  - SLIP-39 split backup, 2-of-3 and 3-of-5, each share sealed under a key
    derived from the wallet password; a share written on paper leaves only a
    note on the phone, never its words.

[3.0.0]: https://gitlab.com/getsmartable-app/core/-/releases/v3.0.0
[2.0.1]: https://gitlab.com/getsmartable-app/core/-/releases/v2.0.1
[2.0.0]: https://gitlab.com/getsmartable-app/core/-/releases/v2.0.0
[1.0.1]: https://gitlab.com/getsmartable-app/core/-/releases/v1.0.1
[1.0.0]: https://gitlab.com/getsmartable-app/core/-/releases/v1.0.0
