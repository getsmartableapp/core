/// The Dart side of the Smartable key core, `native/key_core`.
///
/// **Not wired into the app.** Phase 1 of `docs/RUST_KEY_CORE_DESIGN.md`: the
/// binding, and its checks against the libraries the wallet signs with today.
///
/// A phrase goes in once — or the record it is sealed in, with its key
/// ([KeyCore.openSealed]) — and a [KeyCoreSession] comes back; keys are asked
/// of the session by path and are never held on this side. The exceptions are
/// [KeyCoreSession.exportSecp256k1PrivateKey],
/// [KeyCoreSession.exportEd25519PrivateKey],
/// [KeyCoreSession.exportCardanoPrivateKey] and
/// [KeyCoreSession.exportStarknetPrivateKey], for the export screens.
///
/// Since phase 6c the session also answers the two questions that read the
/// phrase's text in Dart: whether a phrase is this one
/// ([KeyCoreSession.matchesPhrase]) and Cardano's Icarus key
/// ([KeyCoreSession.cardanoIcarusPublicKey]).
///
/// The declarations below are the second copy of `include/key_core.h`; each
/// function's rules are documented once, in `src/lib.rs`.
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// The ABI this binding was written against: `KC_ABI_VERSION`.
const int keyCoreAbiVersion = 51;

/// Why the core refused: one value per `KC_ERR_*` code.
enum KeyCoreRefusal {
  /// A null pointer or a buffer of the wrong length — a defect in this file.
  /// (A key or a paste a [KeyCoreEntry] refuses is no defect: those come back
  /// as false.)
  argument(1),

  /// The session was closed, by [KeyCoreSession.close] or [KeyCore.closeAll].
  handle(2),

  /// Not a checksum-valid English phrase in the form the wallet stores.
  phrase(3),

  /// Not a path in the form the wallet writes, or, for ed25519, one with a
  /// level that is not hardened.
  path(4),

  /// A digest of zero, or one not below the curve's order; for Starknet, a
  /// hash at or above 2^251.
  digest(5),

  /// A BIP-32 or BIP32-Ed25519 child that does not exist.
  derivation(6),

  /// A panic in the core, caught, or a signature that failed its own check.
  internal(7),

  /// A call this session's kind does not answer: an imported key asked for a
  /// chain code, a Cardano or Starknet key, or a key on the other curve; or a
  /// share's [KeyCoreEntry] asked to open as a phrase.
  kind(8),

  /// For [KeyCore.openKey], 32 bytes that are not a key on the curve: a
  /// secp256k1 scalar of zero, or not below the order.
  key(9),

  /// For [KeyCore.openSealed], a record this key does not open: a wrong key,
  /// a changed byte, or fewer bytes than a nonce and a tag.
  seal(10),

  /// For [KeyCoreSession.signEvmTransaction],
  /// [KeyCoreSession.signBitcoinTransaction],
  /// [KeyCoreSession.signKaspaTransaction] and
  /// [KeyCoreSession.signZcashTransaction], bytes that are not a
  /// transaction in a form the app writes, or not the transaction it built.
  transaction(11),

  /// A bare digest asked of a key that signs only what the core reads: a key
  /// of the Bitcoin family — a phrase's key at a Bitcoin, Litecoin, Dogecoin
  /// or Bitcoin Cash path, or a key opened as [KeyCoreCurve.bitcoin] — signs
  /// only a transaction, and no EVM message either (O37); an EVM key — a
  /// phrase's key at `m/44'/60'`, or a key opened as [KeyCoreCurve.evm] —
  /// only a transaction, a personal message or typed data (O43).
  transactionOnly(12),

  /// For [KeyCoreSession.signEvmTypedData], a document that is not EIP-712
  /// typed data the app's validator takes: over 512 KiB, JSON that does not
  /// parse, a type or value refused, a limit passed, or a value in any but
  /// its one canonical spelling (O42, O44).
  typedData(13),

  /// An output buffer shorter than the reading — a defect in this file, which
  /// asks for the length first.
  buffer(14),

  /// For [KeyCoreSession.signEvmTransaction], a transaction no screen was
  /// shown: no reading [KeyCoreSession.readEvmTransaction] gave for this key
  /// and no signature has used has its kind, network, recipient, value and
  /// call data at a fee within its cap (the owner's decision O53). For
  /// [KeyCoreSession.signEvmTypedData], a document no unused reading of
  /// [KeyCoreSession.readEvmTypedData] for this key has the digest of (O54).
  /// For
  /// [KeyCoreSession.signBitcoinTransaction], a request no unused reading of
  /// [KeyCoreSession.readBitcoinTransaction] was of, byte for byte (2f-3).
  /// For [KeyCoreSession.signEd25519] by a Solana key, a message no unused
  /// reading of [KeyCore.readSolanaMessage] was of (O58). For
  /// [KeyCoreSession.signSecp256k1Digest] by a TRON key, a digest that is no
  /// unused reading's of [KeyCore.readTronTransaction] (O58). For
  /// [KeyCoreSession.signXrplTransaction], a payment no unused reading of
  /// [KeyCore.readXrplTransaction] was of, its expiry aside (O59). For
  /// [KeyCoreSession.signSecp256k1Digest] by a Cosmos zone's key, a digest
  /// that is no unused reading's of [KeyCore.readCosmosSignDoc] (O58); by a
  /// Filecoin key, one no unused reading of [KeyCore.readFilecoinMessage]
  /// was of; by an ICP key, one no unused reading of [KeyCore.readIcpCall]
  /// was of (O58). For [KeyCoreSession.signKaspaTransaction], a request no
  /// unused reading of [KeyCoreSession.readKaspaTransaction] was of, byte
  /// for byte (O58). For [KeyCoreSession.signZcashTransaction], a request no
  /// unused reading of [KeyCoreSession.readZcashTransaction] was of, byte
  /// for byte. For
  /// [KeyCoreSession.signEd25519] by a Stellar key, a message that is not the
  /// hash of a transaction an unused reading of
  /// [KeyCore.readStellarTransaction] was of (O58); by a NEAR key, one that
  /// is not the hash of a transaction an unused reading of
  /// [KeyCore.readNearTransaction] was of (O58); by an Aptos or Movement
  /// key, a message no unused reading of [KeyCore.readAptosTransaction] was
  /// of; by a Sui key, one that is not the BLAKE2b-256 of an intent message an
  /// unused reading of [KeyCore.readSuiTransaction] was of; by an Algorand
  /// key, a message no unused reading of [KeyCore.readAlgorandTransaction]
  /// was of; by a Tezos key, one that is not the watermarked BLAKE2b-256 of
  /// a group an unused reading of [KeyCore.readTezosOperation] was of; by a
  /// MultiversX key, a message no unused reading of
  /// [KeyCore.readMultiversxTransaction] was of; by a Polkadot key, a
  /// message no unused reading of [KeyCoreSession.readPolkadotTransaction]
  /// for this key was of; by a TON key, one that is not the hash of a signing
  /// message an unused reading of [KeyCoreSession.readTonTransfer] for this
  /// key was of; [KeyCoreSession.signCardano]
  /// by a key at `m/1852'/1815'`, one that is not the hash of a body an
  /// unused reading of [KeyCoreSession.readCardanoTransaction] was of with
  /// that key among its signers (O58).
  unshown(15),

  /// [KeyCore.slip39Restore]: too few shares, and the stores' copies did not
  /// open under the password.
  sharePassword(16),

  /// [KeyCore.slip39Restore]: too few shares, and a copy that opened says
  /// another backup than its labels — a file edited.
  shareAltered(17),

  /// [KeyCore.slip39Restore]: shares that give no wallet back — too few, or
  /// no set of them recombining to a phrase.
  share(18),

  /// [KeyCoreEntry.openKey]: text that is not a key in the form asked for —
  /// thrown as [KeyCoreKeyTextRefused], which says why (ABI 50).
  keyText(19);

  const KeyCoreRefusal(this.code);

  final int code;
}

/// The curve of a key [KeyCore.openKey] opens: `KC_CURVE_*`.
enum KeyCoreCurve {
  /// A 32-byte secp256k1 scalar.
  secp256k1(0),

  /// A 32-byte ed25519 seed, RFC 8032's private key.
  ed25519(1),

  /// A 32-byte secp256k1 scalar of the Bitcoin family — an imported Bitcoin,
  /// Litecoin, Dogecoin or Bitcoin Cash key — which signs only a transaction
  /// the core reads ([KeyCoreSession.signBitcoinTransaction]) and no bare
  /// digest (the owner's decision O37).
  bitcoin(2),

  /// A 32-byte secp256k1 scalar of an imported EVM key, which signs only a
  /// transaction ([KeyCoreSession.signEvmTransaction]), a personal message
  /// or typed data the core reads — no bare digest, and no Bitcoin
  /// transaction (O43).
  evm(3),

  /// A 32-byte ed25519 seed of an imported Solana key, which signs only a
  /// message [KeyCore.readSolanaMessage] read for a screen, once (O58).
  solana(4),

  /// A 32-byte secp256k1 scalar of an imported TRON key, which signs only the
  /// SHA-256 of a transaction [KeyCore.readTronTransaction] read for a screen,
  /// once ([KeyCoreSession.signSecp256k1Digest]), and no Bitcoin or EVM
  /// transaction (O58).
  tron(5),

  /// A 32-byte secp256k1 scalar of an imported XRP Ledger key, which signs
  /// only a payment [KeyCore.readXrplTransaction] read for a screen, once
  /// ([KeyCoreSession.signXrplTransaction]) — no digest, and no Bitcoin or
  /// EVM transaction (O59).
  xrp(6),

  /// A 32-byte secp256k1 scalar of an imported Cosmos zone's key, which signs
  /// only the SHA-256 of a `SignDoc` [KeyCore.readCosmosSignDoc] read for a
  /// screen, once ([KeyCoreSession.signSecp256k1Digest]), and no Bitcoin or
  /// EVM transaction (O58).
  cosmos(7),

  /// A 32-byte ed25519 seed of an imported Stellar key, which signs only the
  /// hash of a transaction [KeyCore.readStellarTransaction] read for a
  /// screen, once (O58).
  stellar(8),

  /// A 32-byte ed25519 seed of an imported Sui key, which signs only the
  /// BLAKE2b-256 of an intent message [KeyCore.readSuiTransaction] read for a
  /// screen, once (O58).
  sui(9),

  /// A 32-byte ed25519 seed of an imported Algorand key, which signs only a
  /// transaction [KeyCore.readAlgorandTransaction] read for a screen, once
  /// (O58).
  algorand(10),

  /// A 32-byte ed25519 seed of an imported Tezos key, which signs only the
  /// watermarked BLAKE2b-256 of a group [KeyCore.readTezosOperation] read for
  /// a screen, once (O58).
  tezos(11),

  /// A 32-byte secp256k1 scalar of an imported Filecoin key, which signs only
  /// the digest of a message [KeyCore.readFilecoinMessage] read for a screen,
  /// once ([KeyCoreSession.signSecp256k1Digest]), and no Bitcoin or EVM
  /// transaction (O58).
  filecoin(12),

  /// A 32-byte secp256k1 scalar of an imported ICP key, which signs only the
  /// digest of a call [KeyCore.readIcpCall] read for a screen, once
  /// ([KeyCoreSession.signSecp256k1Digest]), and no Bitcoin or EVM
  /// transaction (O58).
  icp(13),

  /// A 32-byte secp256k1 scalar of an imported Kaspa key, which signs only a
  /// send [KeyCoreSession.readKaspaTransaction] read for a screen, once
  /// ([KeyCoreSession.signKaspaTransaction]), and no bare digest, message,
  /// Bitcoin or EVM transaction (O58).
  kaspa(14),

  /// A 32-byte secp256k1 scalar of an imported Zcash transparent key, which
  /// signs only a send [KeyCoreSession.readZcashTransaction] read for a
  /// screen, once ([KeyCoreSession.signZcashTransaction]), and no bare
  /// digest, message, Bitcoin or EVM transaction.
  zcash(15);

  const KeyCoreCurve(this.code);

  final int code;
}

class KeyCoreException implements Exception {
  const KeyCoreException(this.refusal);

  /// A code this binding does not know is [KeyCoreRefusal.internal]: a newer
  /// library is refused at [KeyCore]'s construction, so this is a defect.
  factory KeyCoreException.fromCode(int code) => KeyCoreException(
        KeyCoreRefusal.values.firstWhere((r) => r.code == code,
            orElse: () => KeyCoreRefusal.internal),
      );

  final KeyCoreRefusal refusal;

  @override
  String toString() => 'KeyCoreException(${refusal.name})';
}

/// A recoverable secp256k1 signature: [r] and [s] as 32 big-endian bytes,
/// [recoveryId] from 0 to 3.
final class Secp256k1Signature {
  const Secp256k1Signature._(this.r, this.s, this.recoveryId);

  final Uint8List r;
  final Uint8List s;
  final int recoveryId;
}

typedef _AbiVersionC = Uint32 Function();
typedef _AbiVersion = int Function();
typedef _OpenC = Int32 Function(Pointer<Uint8>, Size, Pointer<Uint64>);
typedef _Open = int Function(Pointer<Uint8>, int, Pointer<Uint64>);
typedef _GeneratePhraseC = Int32 Function(Uint32, Pointer<Uint64>);
typedef _GeneratePhrase = int Function(int, Pointer<Uint64>);
typedef _WordCountC = Int32 Function(Uint64, Pointer<Uint8>);
typedef _WordCount = int Function(int, Pointer<Uint8>);
typedef _DrawWordC = Int32 Function(Uint64, Uint8, Pointer<Uint8>, Size, Uint16,
    Uint16, Uint32, Pointer<Uint8>, Size);
typedef _DrawWord = int Function(
    int, int, Pointer<Uint8>, int, int, int, int, Pointer<Uint8>, int);
typedef _WordTextC = Int32 Function(
    Uint64, Uint8, Pointer<Uint8>, Size, Pointer<Size>);
typedef _WordText = int Function(int, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _QuizNewC = Int32 Function(Uint64, Pointer<Uint64>);
typedef _QuizNew = int Function(int, Pointer<Uint64>);
typedef _QuizPositionC = Int32 Function(Uint64, Uint8, Pointer<Uint8>);
typedef _QuizPosition = int Function(int, int, Pointer<Uint8>);
typedef _QuizDrawOptionC = Int32 Function(Uint64, Uint8, Uint8, Pointer<Uint8>,
    Size, Uint16, Uint16, Uint32, Pointer<Uint8>, Size);
typedef _QuizDrawOption = int Function(
    int, int, int, Pointer<Uint8>, int, int, int, int, Pointer<Uint8>, int);
typedef _QuizCheckC = Int32 Function(Uint64, Pointer<Uint8>, Size, Pointer<Uint8>);
typedef _QuizCheck = int Function(int, Pointer<Uint8>, int, Pointer<Uint8>);
typedef _QuizCloseC = Int32 Function(Uint64);
typedef _QuizClose = int Function(int);
typedef _PaperCompareC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Uint8, Pointer<Uint8>);
typedef _PaperCompare = int Function(int, Pointer<Uint8>, int, int, Pointer<Uint8>);
typedef _EntryNewC = Int32 Function(Uint8, Pointer<Uint64>);
typedef _EntryNew = int Function(int, Pointer<Uint64>);
typedef _EntryKeyC = Int32 Function(Uint64, Uint8);
typedef _EntryKey = int Function(int, int);
typedef _EntryPasteC = Int32 Function(Uint64, Pointer<Uint8>, Size);
typedef _EntryPaste = int Function(int, Pointer<Uint8>, int);
typedef _EntryCountsC = Int32 Function(Uint64, Pointer<Uint8>, Pointer<Uint8>);
typedef _EntryLengthC = Int32 Function(Uint64, Pointer<Uint16>);
typedef _EntryLength = int Function(int, Pointer<Uint16>);
typedef _EntryOpenKeyC = Int32 Function(
    Uint64, Uint8, Int32, Pointer<Uint64>, Pointer<Uint8>, Size);
typedef _EntryOpenKey = int Function(
    int, int, int, Pointer<Uint64>, Pointer<Uint8>, int);
typedef _EntryCounts = int Function(int, Pointer<Uint8>, Pointer<Uint8>);
typedef _EntryTextC = Int32 Function(
    Uint64, Uint8, Uint8, Pointer<Uint8>, Size, Pointer<Size>);
typedef _EntryText = int Function(
    int, int, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _OpenKeyC = Int32 Function(
    Int32, Pointer<Uint8>, Size, Pointer<Uint64>);
typedef _OpenKey = int Function(int, Pointer<Uint8>, int, Pointer<Uint64>);
typedef _OpenSealedC = Int32 Function(
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint64>);
typedef _OpenSealed = int Function(
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint64>);
typedef _MatchesPhraseC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>);
typedef _MatchesPhrase = int Function(int, Pointer<Uint8>, int, Pointer<Uint8>);
typedef _Slip39BackupC = Int32 Function(Uint64, Uint8, Uint8, Uint8,
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef _Slip39Backup = int Function(int, int, int, int, Pointer<Uint8>, int,
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _Slip39RestoreC = Int32 Function(Pointer<Uint8>, Size, Uint64, Uint8,
    Pointer<Uint8>, Size, Pointer<Uint64>, Pointer<Uint8>, Pointer<Uint8>);
typedef _Slip39Restore = int Function(Pointer<Uint8>, int, int, int,
    Pointer<Uint8>, int, Pointer<Uint64>, Pointer<Uint8>, Pointer<Uint8>);
typedef _MatchesSessionC = Int32 Function(Uint64, Uint64, Pointer<Uint8>);
typedef _MatchesSession = int Function(int, int, Pointer<Uint8>);
typedef _OpenSealedKeyC = Int32 Function(
    Int32, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint64>);
typedef _OpenSealedKey = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint64>);
typedef _SealPhraseC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef _SealPhrase = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _Slip39CheckC = Int32 Function(Uint64, Pointer<Uint8>, Size, Uint64,
    Uint8, Pointer<Uint8>, Size, Pointer<Uint8>);
typedef _Slip39Check = int Function(
    int, Pointer<Uint8>, int, int, int, Pointer<Uint8>, int, Pointer<Uint8>);
typedef _CloseC = Int32 Function(Uint64);
typedef _Close = int Function(int);
typedef _CloseAllC = Uint64 Function();
typedef _ReadEvmTransactionC = Int32 Function(
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef _ReadEvmTransaction = int Function(
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _CloseAll = int Function();
typedef _CloseAllAtEndC = Void Function(Pointer<Void>);
typedef _PublicKeyC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Int32, Pointer<Uint8>, Size);
typedef _PublicKey = int Function(
    int, Pointer<Uint8>, int, int, Pointer<Uint8>, int);
typedef _SignC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _Sign = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _ExportC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _Export = int Function(int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _ExtendedC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _Extended = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _LowRC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _LowR = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _SchnorrC = Int32 Function(Uint64, Pointer<Uint8>, Size, Pointer<Uint8>,
    Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _Schnorr = int Function(int, Pointer<Uint8>, int, Pointer<Uint8>, int,
    Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _SignEvmTransactionC = Int32 Function(Uint64, Pointer<Uint8>, Size,
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _SignEvmTransaction = int Function(int, Pointer<Uint8>, int,
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _SignEvmMessageC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _SignEvmMessage = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _ReadCardanoTransactionC = Int32 Function(Uint64, Pointer<Uint8>, Size,
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef _ReadCardanoTransaction = int Function(int, Pointer<Uint8>, int,
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _ReadCardanoDepositC = Int32 Function(Uint64, Pointer<Uint8>, Size,
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size,
    Pointer<Size>);
typedef _ReadCardanoDeposit = int Function(int, Pointer<Uint8>, int,
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
    Pointer<Size>);
typedef _SignBitcoinTransactionC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _SignBitcoinTransaction = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _ReadBitcoinTransactionC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef _ReadBitcoinTransaction = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _Ed25519PublicKeyC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _Ed25519PublicKey = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _Ed25519SignC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _Ed25519Sign = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _Ed25519ExportC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _Ed25519Export = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _CardanoPublicKeyC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _CardanoPublicKey = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _CardanoSignC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _CardanoSign = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _CardanoExportC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _CardanoExport = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _StarknetPublicKeyC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _StarknetPublicKey = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _StarknetSignC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _StarknetSign = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _StarknetExportC = Int32 Function(
    Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size);
typedef _StarknetExport = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int);

/// The code asset `hook/build.dart` builds and the Dart or Flutter build
/// bundles.
const String keyCoreAssetId = 'package:key_core/key_core.dart';

@Native<_AbiVersionC>(symbol: 'kc_abi_version', assetId: keyCoreAssetId)
external int _bundledAbiVersion();
@Native<_OpenC>(symbol: 'kc_open', assetId: keyCoreAssetId)
external int _bundledOpen(Pointer<Uint8> phrase, int length, Pointer<Uint64> out);

@Native<_GeneratePhraseC>(symbol: 'kc_generate_phrase', assetId: keyCoreAssetId)
external int _bundledGeneratePhrase(int words, Pointer<Uint64> out);

@Native<_WordCountC>(symbol: 'kc_phrase_word_count', assetId: keyCoreAssetId)
external int _bundledWordCount(int handle, Pointer<Uint8> out);
@Native<_DrawWordC>(symbol: 'kc_phrase_draw_word', assetId: keyCoreAssetId)
external int _bundledDrawWord(int handle, int index, Pointer<Uint8> sheet,
    int sheetLength, int cellW, int cellH, int rgba, Pointer<Uint8> out, int outLength);
@Native<_WordTextC>(symbol: 'kc_phrase_word_text', assetId: keyCoreAssetId)
external int _bundledWordText(
    int handle, int index, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_QuizNewC>(symbol: 'kc_quiz_new', assetId: keyCoreAssetId)
external int _bundledQuizNew(int handle, Pointer<Uint64> out);
@Native<_QuizPositionC>(symbol: 'kc_quiz_position', assetId: keyCoreAssetId)
external int _bundledQuizPosition(int quiz, int question, Pointer<Uint8> out);
@Native<_QuizDrawOptionC>(symbol: 'kc_quiz_draw_option', assetId: keyCoreAssetId)
external int _bundledQuizDrawOption(int quiz, int question, int option,
    Pointer<Uint8> sheet, int sheetLength, int cellW, int cellH, int rgba,
    Pointer<Uint8> out, int outLength);
@Native<_QuizCheckC>(symbol: 'kc_quiz_check', assetId: keyCoreAssetId)
external int _bundledQuizCheck(
    int quiz, Pointer<Uint8> picks, int picksLength, Pointer<Uint8> out);
@Native<_QuizCloseC>(symbol: 'kc_quiz_close', assetId: keyCoreAssetId)
external int _bundledQuizClose(int quiz);
@Native<_WordCountC>(symbol: 'kc_paper_word_count', assetId: keyCoreAssetId)
external int _bundledPaperWordCount(int paper, Pointer<Uint8> out);
@Native<_DrawWordC>(symbol: 'kc_paper_draw_word', assetId: keyCoreAssetId)
external int _bundledPaperDrawWord(int paper, int index, Pointer<Uint8> sheet,
    int sheetLength, int cellW, int cellH, int rgba, Pointer<Uint8> out, int outLength);
@Native<_WordTextC>(symbol: 'kc_paper_word_text', assetId: keyCoreAssetId)
external int _bundledPaperWordText(
    int paper, int index, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_PaperCompareC>(symbol: 'kc_paper_compare', assetId: keyCoreAssetId)
external int _bundledPaperCompare(
    int paper, Pointer<Uint8> text, int textLength, int within, Pointer<Uint8> out);
@Native<_MatchesSessionC>(
    symbol: 'kc_paper_compare_entry', assetId: keyCoreAssetId)
external int _bundledPaperCompareEntry(int paper, int entry, Pointer<Uint8> out);
@Native<_QuizCloseC>(symbol: 'kc_paper_close', assetId: keyCoreAssetId)
external int _bundledPaperClose(int paper);
@Native<_EntryNewC>(symbol: 'kc_entry_new', assetId: keyCoreAssetId)
external int _bundledEntryNew(int list, Pointer<Uint64> out);
@Native<_EntryKeyC>(symbol: 'kc_entry_key', assetId: keyCoreAssetId)
external int _bundledEntryKey(int entry, int key);
@Native<_EntryPasteC>(symbol: 'kc_entry_paste', assetId: keyCoreAssetId)
external int _bundledEntryPaste(int entry, Pointer<Uint8> text, int textLength);
@Native<_QuizCloseC>(symbol: 'kc_entry_clear', assetId: keyCoreAssetId)
external int _bundledEntryClear(int entry);
@Native<_EntryCountsC>(symbol: 'kc_entry_counts', assetId: keyCoreAssetId)
external int _bundledEntryCounts(
    int entry, Pointer<Uint8> count, Pointer<Uint8> suggestions);
@Native<_QuizPositionC>(symbol: 'kc_entry_word_state', assetId: keyCoreAssetId)
external int _bundledEntryWordState(int entry, int index, Pointer<Uint8> out);
@Native<_QuizDrawOptionC>(symbol: 'kc_entry_draw', assetId: keyCoreAssetId)
external int _bundledEntryDraw(int entry, int which, int index,
    Pointer<Uint8> sheet, int sheetLength, int cellW, int cellH, int rgba,
    Pointer<Uint8> out, int outLength);
@Native<_EntryTextC>(symbol: 'kc_entry_text', assetId: keyCoreAssetId)
external int _bundledEntryText(int entry, int which, int index,
    Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_EntryKeyC>(symbol: 'kc_entry_take_suggestion', assetId: keyCoreAssetId)
external int _bundledEntryTakeSuggestion(int entry, int index);
@Native<_QuizNewC>(symbol: 'kc_entry_open', assetId: keyCoreAssetId)
external int _bundledEntryOpen(int entry, Pointer<Uint64> out);
@Native<_QuizCloseC>(symbol: 'kc_entry_close', assetId: keyCoreAssetId)
external int _bundledEntryClose(int entry);
@Native<_EntryPasteC>(symbol: 'kc_entry_share', assetId: keyCoreAssetId)
external int _bundledEntryShare(int entry, Pointer<Uint8> out, int outLength);
@Native<_EntryLengthC>(symbol: 'kc_entry_length', assetId: keyCoreAssetId)
external int _bundledEntryLength(int entry, Pointer<Uint16> out);
@Native<_EntryOpenKeyC>(symbol: 'kc_entry_open_key', assetId: keyCoreAssetId)
external int _bundledEntryOpenKey(int entry, int form, int curve,
    Pointer<Uint64> handle, Pointer<Uint8> detail, int detailLength);

@Native<_OpenSealedC>(symbol: 'kc_open_sealed', assetId: keyCoreAssetId)
external int _bundledOpenSealed(Pointer<Uint8> sealed, int sealedLength,
    Pointer<Uint8> key, int keyLength, Pointer<Uint64> out);

@Native<_OpenKeyC>(symbol: 'kc_open_key', assetId: keyCoreAssetId)
external int _bundledOpenKey(
    int curve, Pointer<Uint8> secret, int length, Pointer<Uint64> out);
@Native<_MatchesPhraseC>(symbol: 'kc_matches_phrase', assetId: keyCoreAssetId)
external int _bundledMatchesPhrase(
    int handle, Pointer<Uint8> candidate, int length, Pointer<Uint8> out);
@Native<_Slip39BackupC>(symbol: 'kc_slip39_backup', assetId: keyCoreAssetId)
external int _bundledSlip39Backup(
    int handle,
    int threshold,
    int count,
    int paperIndex,
    Pointer<Uint8> password,
    int passwordLength,
    Pointer<Uint8> labels,
    int labelsLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_Slip39RestoreC>(symbol: 'kc_slip39_restore', assetId: keyCoreAssetId)
external int _bundledSlip39Restore(
    Pointer<Uint8> shares,
    int sharesLength,
    int entry,
    int minThreshold,
    Pointer<Uint8> password,
    int passwordLength,
    Pointer<Uint64> handle,
    Pointer<Uint8> needed,
    Pointer<Uint8> read);
@Native<_MatchesSessionC>(symbol: 'kc_matches_session', assetId: keyCoreAssetId)
external int _bundledMatchesSession(int handle, int other, Pointer<Uint8> out);
@Native<_OpenSealedKeyC>(symbol: 'kc_open_sealed_key', assetId: keyCoreAssetId)
external int _bundledOpenSealedKey(int curve, Pointer<Uint8> sealed,
    int sealedLength, Pointer<Uint8> key, int keyLength, Pointer<Uint64> handle);
@Native<_SealPhraseC>(symbol: 'kc_seal_phrase', assetId: keyCoreAssetId)
external int _bundledSealPhrase(int handle, Pointer<Uint8> key, int keyLength,
    Pointer<Uint8> out, int outCapacity, Pointer<Size> outLength);
@Native<_SealPhraseC>(symbol: 'kc_seal_key', assetId: keyCoreAssetId)
external int _bundledSealKey(int handle, Pointer<Uint8> key, int keyLength,
    Pointer<Uint8> out, int outCapacity, Pointer<Size> outLength);
@Native<_Slip39CheckC>(symbol: 'kc_slip39_check', assetId: keyCoreAssetId)
external int _bundledSlip39Check(
    int handle,
    Pointer<Uint8> shares,
    int sharesLength,
    int paper,
    int threshold,
    Pointer<Uint8> password,
    int passwordLength,
    Pointer<Uint8> out);
@Native<_CloseC>(symbol: 'kc_close', assetId: keyCoreAssetId)
external int _bundledClose(int handle);
@Native<_ReadCardanoTransactionC>(
    symbol: 'kc_evm_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadEvmTransaction(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> expected,
    int expectedLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_ReadCardanoTransactionC>(
    symbol: 'kc_evm_read_typed_data', assetId: keyCoreAssetId)
external int _bundledReadEvmTypedData(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> json,
    int jsonLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_solana_read_message', assetId: keyCoreAssetId)
external int _bundledReadSolanaMessage(Pointer<Uint8> message,
    int messageLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_tron_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadTronTransaction(Pointer<Uint8> raw, int rawLength,
    Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_xrpl_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadXrplTransaction(Pointer<Uint8> blob, int blobLength,
    Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_Ed25519SignC>(
    symbol: 'kc_xrpl_sign_transaction', assetId: keyCoreAssetId)
external int _bundledXrplSign(int handle, Pointer<Uint8> path, int pathLength,
    Pointer<Uint8> blob, int blobLength, Pointer<Uint8> out, int outLength);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_cosmos_read_sign_doc', assetId: keyCoreAssetId)
external int _bundledReadCosmosSignDoc(Pointer<Uint8> signDoc,
    int signDocLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_stellar_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadStellarTransaction(Pointer<Uint8> payload,
    int payloadLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_multiversx_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadMultiversxTransaction(Pointer<Uint8> payload,
    int payloadLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_icp_read_call', assetId: keyCoreAssetId)
external int _bundledReadIcpCall(Pointer<Uint8> content, int contentLength,
    Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_filecoin_read_message', assetId: keyCoreAssetId)
external int _bundledReadFilecoinMessage(Pointer<Uint8> message,
    int messageLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadCardanoTransactionC>(
    symbol: 'kc_cardano_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadCardanoTransaction(
    int handle,
    Pointer<Uint8> body,
    int bodyLength,
    Pointer<Uint8> signers,
    int signersLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_ReadCardanoDepositC>(
    symbol: 'kc_cardano_read_deposit', assetId: keyCoreAssetId)
external int _bundledReadCardanoDeposit(
    int handle,
    Pointer<Uint8> body,
    int bodyLength,
    Pointer<Uint8> aux,
    int auxLength,
    Pointer<Uint8> signers,
    int signersLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_ReadCardanoTransactionC>(
    symbol: 'kc_ton_read_transfer', assetId: keyCoreAssetId)
external int _bundledReadTonTransfer(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> boc,
    int bocLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_ReadCardanoTransactionC>(
    symbol: 'kc_polkadot_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadPolkadotTransaction(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> payload,
    int payloadLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_tezos_read_operation', assetId: keyCoreAssetId)
external int _bundledReadTezosOperation(Pointer<Uint8> forged,
    int forgedLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_algorand_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadAlgorandTransaction(Pointer<Uint8> message,
    int messageLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_sui_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadSuiTransaction(Pointer<Uint8> message,
    int messageLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_aptos_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadAptosTransaction(Pointer<Uint8> message,
    int messageLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_ReadEvmTransactionC>(
    symbol: 'kc_near_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadNearTransaction(Pointer<Uint8> transaction,
    int transactionLength, Pointer<Uint8> out, int capacity,
    Pointer<Size> length);
@Native<_CloseAllC>(symbol: 'kc_close_all', assetId: keyCoreAssetId)
external int _bundledCloseAll();
@Native<_CloseAllAtEndC>(
    symbol: 'kc_close_all_at_isolate_end', assetId: keyCoreAssetId)
external void _bundledCloseAllAtEnd(Pointer<Void> token);
@Native<_PublicKeyC>(symbol: 'kc_secp256k1_public_key', assetId: keyCoreAssetId)
external int _bundledPublicKey(int handle, Pointer<Uint8> path, int pathLength,
    int format, Pointer<Uint8> out, int outLength);
@Native<_SignC>(symbol: 'kc_secp256k1_sign_digest', assetId: keyCoreAssetId)
external int _bundledSign(int handle, Pointer<Uint8> path, int pathLength,
    Pointer<Uint8> digest, int digestLength, Pointer<Uint8> out, int outLength);
@Native<_ExportC>(
    symbol: 'kc_secp256k1_export_private_key', assetId: keyCoreAssetId)
external int _bundledExport(int handle, Pointer<Uint8> path, int pathLength,
    Pointer<Uint8> out, int outLength);
@Native<_ExtendedC>(
    symbol: 'kc_secp256k1_extended_public_key', assetId: keyCoreAssetId)
external int _bundledExtended(int handle, Pointer<Uint8> path, int pathLength,
    Pointer<Uint8> out, int outLength);
@Native<_LowRC>(
    symbol: 'kc_secp256k1_sign_digest_low_r', assetId: keyCoreAssetId)
external int _bundledLowR(int handle, Pointer<Uint8> path, int pathLength,
    Pointer<Uint8> digest, int digestLength, Pointer<Uint8> out, int outLength);
@Native<_SchnorrC>(symbol: 'kc_secp256k1_schnorr_sign', assetId: keyCoreAssetId)
external int _bundledSchnorr(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> digest,
    int digestLength,
    Pointer<Uint8> tweak,
    int tweakLength,
    Pointer<Uint8> out,
    int outLength);
@Native<_SignEvmTransactionC>(
    symbol: 'kc_secp256k1_sign_evm_transaction', assetId: keyCoreAssetId)
external int _bundledSignEvmTransaction(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> unsigned,
    int unsignedLength,
    Pointer<Uint8> expected,
    int expectedLength,
    Pointer<Uint8> out,
    int outLength);
@Native<_SignEvmMessageC>(
    symbol: 'kc_evm_sign_personal_message', assetId: keyCoreAssetId)
external int _bundledSignPersonalMessage(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> message, int messageLength,
    Pointer<Uint8> out, int outLength);
@Native<_SignEvmMessageC>(
    symbol: 'kc_evm_sign_typed_data', assetId: keyCoreAssetId)
external int _bundledSignTypedData(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> json, int jsonLength, Pointer<Uint8> out,
    int outLength);
@Native<_SignBitcoinTransactionC>(
    symbol: 'kc_bitcoin_sign_transaction', assetId: keyCoreAssetId)
external int _bundledSignBitcoinTransaction(int handle, Pointer<Uint8> request,
    int requestLength, Pointer<Uint8> out, int outLength);
@Native<_ReadBitcoinTransactionC>(
    symbol: 'kc_bitcoin_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadBitcoinTransaction(int handle, Pointer<Uint8> request,
    int requestLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_SignBitcoinTransactionC>(
    symbol: 'kc_kaspa_sign_transaction', assetId: keyCoreAssetId)
external int _bundledSignKaspaTransaction(int handle, Pointer<Uint8> request,
    int requestLength, Pointer<Uint8> out, int outLength);
@Native<_ReadBitcoinTransactionC>(
    symbol: 'kc_kaspa_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadKaspaTransaction(int handle, Pointer<Uint8> request,
    int requestLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_SignBitcoinTransactionC>(
    symbol: 'kc_zcash_sign_transaction', assetId: keyCoreAssetId)
external int _bundledSignZcashTransaction(int handle, Pointer<Uint8> request,
    int requestLength, Pointer<Uint8> out, int outLength);
@Native<_ReadBitcoinTransactionC>(
    symbol: 'kc_zcash_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadZcashTransaction(int handle, Pointer<Uint8> request,
    int requestLength, Pointer<Uint8> out, int capacity, Pointer<Size> length);
@Native<_Ed25519PublicKeyC>(
    symbol: 'kc_ed25519_public_key', assetId: keyCoreAssetId)
external int _bundledEd25519PublicKey(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> out, int outLength);
@Native<_Ed25519SignC>(symbol: 'kc_ed25519_sign', assetId: keyCoreAssetId)
external int _bundledEd25519Sign(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> message,
    int messageLength,
    Pointer<Uint8> out,
    int outLength);
@Native<_Ed25519ExportC>(
    symbol: 'kc_ed25519_export_private_key', assetId: keyCoreAssetId)
external int _bundledEd25519Export(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> out, int outLength);
@Native<_CardanoPublicKeyC>(
    symbol: 'kc_cardano_public_key', assetId: keyCoreAssetId)
external int _bundledCardanoPublicKey(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> out, int outLength);
@Native<_CardanoPublicKeyC>(
    symbol: 'kc_cardano_icarus_public_key', assetId: keyCoreAssetId)
external int _bundledCardanoIcarusPublicKey(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> out, int outLength);
@Native<_CardanoSignC>(symbol: 'kc_cardano_sign', assetId: keyCoreAssetId)
external int _bundledCardanoSign(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> message,
    int messageLength,
    Pointer<Uint8> out,
    int outLength);
@Native<_CardanoExportC>(
    symbol: 'kc_cardano_export_private_key', assetId: keyCoreAssetId)
external int _bundledCardanoExport(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> out, int outLength);
@Native<_StarknetPublicKeyC>(
    symbol: 'kc_starknet_public_key', assetId: keyCoreAssetId)
external int _bundledStarknetPublicKey(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> out, int outLength);
@Native<_ReadCardanoTransactionC>(
    symbol: 'kc_starknet_read_transaction', assetId: keyCoreAssetId)
external int _bundledReadStarknetTransaction(
    int handle,
    Pointer<Uint8> path,
    int pathLength,
    Pointer<Uint8> transaction,
    int transactionLength,
    Pointer<Uint8> out,
    int capacity,
    Pointer<Size> length);
@Native<_StarknetSignC>(symbol: 'kc_starknet_sign', assetId: keyCoreAssetId)
external int _bundledStarknetSign(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> hash, int hashLength, Pointer<Uint8> out,
    int outLength);
@Native<_StarknetExportC>(
    symbol: 'kc_starknet_export_private_key', assetId: keyCoreAssetId)
external int _bundledStarknetExport(int handle, Pointer<Uint8> path,
    int pathLength, Pointer<Uint8> out, int outLength);

/// What [KeyCore.closeAllWhenThisIsolateEnds] attaches its finalizer to:
/// nothing but an object that lives as long as the isolate holding it.
final class _IsolateEndWatch implements Finalizable {}

/// The loaded core.
final class KeyCore {
  /// Binds [library], refusing one whose ABI is not [keyCoreAbiVersion]:
  /// a code or an argument that changed meaning would be read wrongly here.
  ///
  /// For a library at a path of the caller's choosing — a check of one
  /// particular file. The app uses [KeyCore.bundled].
  KeyCore(DynamicLibrary library)
      : this._(
          abiVersion: library
              .lookupFunction<_AbiVersionC, _AbiVersion>('kc_abi_version'),
          open: library.lookupFunction<_OpenC, _Open>('kc_open'),
          generatePhrase: library.lookupFunction<_GeneratePhraseC,
              _GeneratePhrase>('kc_generate_phrase'),
          wordCount: library
              .lookupFunction<_WordCountC, _WordCount>('kc_phrase_word_count'),
          drawWord: library
              .lookupFunction<_DrawWordC, _DrawWord>('kc_phrase_draw_word'),
          wordText: library
              .lookupFunction<_WordTextC, _WordText>('kc_phrase_word_text'),
          quizNew: library.lookupFunction<_QuizNewC, _QuizNew>('kc_quiz_new'),
          quizPosition: library.lookupFunction<_QuizPositionC, _QuizPosition>(
              'kc_quiz_position'),
          quizDrawOption: library.lookupFunction<_QuizDrawOptionC,
              _QuizDrawOption>('kc_quiz_draw_option'),
          quizCheck:
              library.lookupFunction<_QuizCheckC, _QuizCheck>('kc_quiz_check'),
          quizClose:
              library.lookupFunction<_QuizCloseC, _QuizClose>('kc_quiz_close'),
          paperWordCount: library
              .lookupFunction<_WordCountC, _WordCount>('kc_paper_word_count'),
          paperDrawWord: library
              .lookupFunction<_DrawWordC, _DrawWord>('kc_paper_draw_word'),
          paperWordText: library
              .lookupFunction<_WordTextC, _WordText>('kc_paper_word_text'),
          paperCompare: library
              .lookupFunction<_PaperCompareC, _PaperCompare>('kc_paper_compare'),
          paperCompareEntry: library.lookupFunction<_MatchesSessionC,
              _MatchesSession>('kc_paper_compare_entry'),
          paperClose:
              library.lookupFunction<_QuizCloseC, _QuizClose>('kc_paper_close'),
          entryNew:
              library.lookupFunction<_EntryNewC, _EntryNew>('kc_entry_new'),
          entryKey:
              library.lookupFunction<_EntryKeyC, _EntryKey>('kc_entry_key'),
          entryPaste:
              library.lookupFunction<_EntryPasteC, _EntryPaste>('kc_entry_paste'),
          entryClear:
              library.lookupFunction<_QuizCloseC, _QuizClose>('kc_entry_clear'),
          entryCounts: library
              .lookupFunction<_EntryCountsC, _EntryCounts>('kc_entry_counts'),
          entryWordState: library.lookupFunction<_QuizPositionC, _QuizPosition>(
              'kc_entry_word_state'),
          entryDraw: library.lookupFunction<_QuizDrawOptionC, _QuizDrawOption>(
              'kc_entry_draw'),
          entryText:
              library.lookupFunction<_EntryTextC, _EntryText>('kc_entry_text'),
          entryTakeSuggestion: library.lookupFunction<_EntryKeyC, _EntryKey>(
              'kc_entry_take_suggestion'),
          entryOpen:
              library.lookupFunction<_QuizNewC, _QuizNew>('kc_entry_open'),
          entryClose:
              library.lookupFunction<_QuizCloseC, _QuizClose>('kc_entry_close'),
          entryShare:
              library.lookupFunction<_EntryPasteC, _EntryPaste>('kc_entry_share'),
          entryLength: library
              .lookupFunction<_EntryLengthC, _EntryLength>('kc_entry_length'),
          entryOpenKey: library.lookupFunction<_EntryOpenKeyC, _EntryOpenKey>(
              'kc_entry_open_key'),
          openSealed: library
              .lookupFunction<_OpenSealedC, _OpenSealed>('kc_open_sealed'),
          openKey: library.lookupFunction<_OpenKeyC, _OpenKey>('kc_open_key'),
          matchesPhrase: library.lookupFunction<_MatchesPhraseC,
              _MatchesPhrase>('kc_matches_phrase'),
          slip39Backup: library
              .lookupFunction<_Slip39BackupC, _Slip39Backup>('kc_slip39_backup'),
          slip39Check: library
              .lookupFunction<_Slip39CheckC, _Slip39Check>('kc_slip39_check'),
          slip39Restore: library.lookupFunction<_Slip39RestoreC, _Slip39Restore>(
              'kc_slip39_restore'),
          matchesSession: library.lookupFunction<_MatchesSessionC,
              _MatchesSession>('kc_matches_session'),
          sealPhrase: library
              .lookupFunction<_SealPhraseC, _SealPhrase>('kc_seal_phrase'),
          sealKey:
              library.lookupFunction<_SealPhraseC, _SealPhrase>('kc_seal_key'),
          openSealedKey: library.lookupFunction<_OpenSealedKeyC, _OpenSealedKey>(
              'kc_open_sealed_key'),
          close: library.lookupFunction<_CloseC, _Close>('kc_close'),
          closeAll:
              library.lookupFunction<_CloseAllC, _CloseAll>('kc_close_all'),
          closeAllAtEnd: library.lookup<NativeFunction<_CloseAllAtEndC>>(
              'kc_close_all_at_isolate_end'),
          readEvmTransaction: library.lookupFunction<_ReadCardanoTransactionC,
              _ReadCardanoTransaction>('kc_evm_read_transaction'),
          readEvmTypedData: library.lookupFunction<_ReadCardanoTransactionC,
              _ReadCardanoTransaction>('kc_evm_read_typed_data'),
          readSolanaMessage: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_solana_read_message'),
          readTronTransaction: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_tron_read_transaction'),
          readXrplTransaction: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_xrpl_read_transaction'),
          readCosmosSignDoc: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_cosmos_read_sign_doc'),
          readStellarTransaction: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_stellar_read_transaction'),
          readNearTransaction: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_near_read_transaction'),
          readAptosTransaction: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_aptos_read_transaction'),
          readSuiTransaction: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_sui_read_transaction'),
          readAlgorandTransaction: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_algorand_read_transaction'),
          readTezosOperation: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_tezos_read_operation'),
          readMultiversxTransaction: library.lookupFunction<
              _ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_multiversx_read_transaction'),
          readPolkadotTransaction: library.lookupFunction<
              _ReadCardanoTransactionC,
              _ReadCardanoTransaction>('kc_polkadot_read_transaction'),
          readTonTransfer: library.lookupFunction<_ReadCardanoTransactionC,
              _ReadCardanoTransaction>('kc_ton_read_transfer'),
          readCardanoTransaction: library.lookupFunction<
              _ReadCardanoTransactionC,
              _ReadCardanoTransaction>('kc_cardano_read_transaction'),
          readCardanoDeposit: library.lookupFunction<_ReadCardanoDepositC,
              _ReadCardanoDeposit>('kc_cardano_read_deposit'),
          readFilecoinMessage: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_filecoin_read_message'),
          readIcpCall: library.lookupFunction<_ReadEvmTransactionC,
              _ReadEvmTransaction>('kc_icp_read_call'),
          xrplSign: library.lookupFunction<_Ed25519SignC, _Ed25519Sign>(
              'kc_xrpl_sign_transaction'),
          publicKey: library.lookupFunction<_PublicKeyC, _PublicKey>(
              'kc_secp256k1_public_key'),
          sign: library
              .lookupFunction<_SignC, _Sign>('kc_secp256k1_sign_digest'),
          export: library.lookupFunction<_ExportC, _Export>(
              'kc_secp256k1_export_private_key'),
          extended: library.lookupFunction<_ExtendedC, _Extended>(
              'kc_secp256k1_extended_public_key'),
          lowR: library.lookupFunction<_LowRC, _LowR>(
              'kc_secp256k1_sign_digest_low_r'),
          schnorr: library.lookupFunction<_SchnorrC, _Schnorr>(
              'kc_secp256k1_schnorr_sign'),
          signEvmTransaction:
              library.lookupFunction<_SignEvmTransactionC, _SignEvmTransaction>(
                  'kc_secp256k1_sign_evm_transaction'),
          signPersonalMessage:
              library.lookupFunction<_SignEvmMessageC, _SignEvmMessage>(
                  'kc_evm_sign_personal_message'),
          signTypedData:
              library.lookupFunction<_SignEvmMessageC, _SignEvmMessage>(
                  'kc_evm_sign_typed_data'),
          signBitcoinTransaction: library.lookupFunction<
              _SignBitcoinTransactionC,
              _SignBitcoinTransaction>('kc_bitcoin_sign_transaction'),
          readBitcoinTransaction: library.lookupFunction<
              _ReadBitcoinTransactionC,
              _ReadBitcoinTransaction>('kc_bitcoin_read_transaction'),
          signKaspaTransaction: library.lookupFunction<
              _SignBitcoinTransactionC,
              _SignBitcoinTransaction>('kc_kaspa_sign_transaction'),
          readKaspaTransaction: library.lookupFunction<
              _ReadBitcoinTransactionC,
              _ReadBitcoinTransaction>('kc_kaspa_read_transaction'),
          signZcashTransaction: library.lookupFunction<
              _SignBitcoinTransactionC,
              _SignBitcoinTransaction>('kc_zcash_sign_transaction'),
          readZcashTransaction: library.lookupFunction<
              _ReadBitcoinTransactionC,
              _ReadBitcoinTransaction>('kc_zcash_read_transaction'),
          ed25519PublicKey:
              library.lookupFunction<_Ed25519PublicKeyC, _Ed25519PublicKey>(
                  'kc_ed25519_public_key'),
          ed25519Sign: library
              .lookupFunction<_Ed25519SignC, _Ed25519Sign>('kc_ed25519_sign'),
          ed25519Export:
              library.lookupFunction<_Ed25519ExportC, _Ed25519Export>(
                  'kc_ed25519_export_private_key'),
          cardanoPublicKey:
              library.lookupFunction<_CardanoPublicKeyC, _CardanoPublicKey>(
                  'kc_cardano_public_key'),
          cardanoIcarusPublicKey:
              library.lookupFunction<_CardanoPublicKeyC, _CardanoPublicKey>(
                  'kc_cardano_icarus_public_key'),
          cardanoSign: library
              .lookupFunction<_CardanoSignC, _CardanoSign>('kc_cardano_sign'),
          cardanoExport:
              library.lookupFunction<_CardanoExportC, _CardanoExport>(
                  'kc_cardano_export_private_key'),
          starknetPublicKey:
              library.lookupFunction<_StarknetPublicKeyC, _StarknetPublicKey>(
                  'kc_starknet_public_key'),
          starknetSign: library
              .lookupFunction<_StarknetSignC, _StarknetSign>('kc_starknet_sign'),
          readStarknetTransaction: library.lookupFunction<
              _ReadCardanoTransactionC,
              _ReadCardanoTransaction>('kc_starknet_read_transaction'),
          starknetExport:
              library.lookupFunction<_StarknetExportC, _StarknetExport>(
                  'kc_starknet_export_private_key'),
        );

  /// The library at [path].
  factory KeyCore.at(String path) => KeyCore(DynamicLibrary.open(path));

  /// The library `hook/build.dart` built for this target and the build
  /// bundled, as [keyCoreAssetId].
  KeyCore.bundled()
      : this._(
          abiVersion: _bundledAbiVersion,
          open: _bundledOpen,
          generatePhrase: _bundledGeneratePhrase,
          wordCount: _bundledWordCount,
          drawWord: _bundledDrawWord,
          wordText: _bundledWordText,
          quizNew: _bundledQuizNew,
          quizPosition: _bundledQuizPosition,
          quizDrawOption: _bundledQuizDrawOption,
          quizCheck: _bundledQuizCheck,
          quizClose: _bundledQuizClose,
          paperWordCount: _bundledPaperWordCount,
          paperDrawWord: _bundledPaperDrawWord,
          paperWordText: _bundledPaperWordText,
          paperCompare: _bundledPaperCompare,
          paperCompareEntry: _bundledPaperCompareEntry,
          paperClose: _bundledPaperClose,
          entryNew: _bundledEntryNew,
          entryKey: _bundledEntryKey,
          entryPaste: _bundledEntryPaste,
          entryClear: _bundledEntryClear,
          entryCounts: _bundledEntryCounts,
          entryWordState: _bundledEntryWordState,
          entryDraw: _bundledEntryDraw,
          entryText: _bundledEntryText,
          entryTakeSuggestion: _bundledEntryTakeSuggestion,
          entryOpen: _bundledEntryOpen,
          entryClose: _bundledEntryClose,
          entryShare: _bundledEntryShare,
          entryLength: _bundledEntryLength,
          entryOpenKey: _bundledEntryOpenKey,
          openSealed: _bundledOpenSealed,
          openKey: _bundledOpenKey,
          matchesPhrase: _bundledMatchesPhrase,
          slip39Backup: _bundledSlip39Backup,
          slip39Check: _bundledSlip39Check,
          slip39Restore: _bundledSlip39Restore,
          matchesSession: _bundledMatchesSession,
          sealPhrase: _bundledSealPhrase,
          sealKey: _bundledSealKey,
          openSealedKey: _bundledOpenSealedKey,
          close: _bundledClose,
          closeAll: _bundledCloseAll,
          closeAllAtEnd: Native.addressOf<NativeFunction<_CloseAllAtEndC>>(
              _bundledCloseAllAtEnd),
          readEvmTransaction: _bundledReadEvmTransaction,
          readEvmTypedData: _bundledReadEvmTypedData,
          readSolanaMessage: _bundledReadSolanaMessage,
          readTronTransaction: _bundledReadTronTransaction,
          readXrplTransaction: _bundledReadXrplTransaction,
          readCosmosSignDoc: _bundledReadCosmosSignDoc,
          readStellarTransaction: _bundledReadStellarTransaction,
          readNearTransaction: _bundledReadNearTransaction,
          readAptosTransaction: _bundledReadAptosTransaction,
          readSuiTransaction: _bundledReadSuiTransaction,
          readAlgorandTransaction: _bundledReadAlgorandTransaction,
          readTezosOperation: _bundledReadTezosOperation,
          readMultiversxTransaction: _bundledReadMultiversxTransaction,
          readPolkadotTransaction: _bundledReadPolkadotTransaction,
          readTonTransfer: _bundledReadTonTransfer,
          readCardanoTransaction: _bundledReadCardanoTransaction,
          readCardanoDeposit: _bundledReadCardanoDeposit,
          readFilecoinMessage: _bundledReadFilecoinMessage,
          readIcpCall: _bundledReadIcpCall,
          xrplSign: _bundledXrplSign,
          publicKey: _bundledPublicKey,
          sign: _bundledSign,
          export: _bundledExport,
          extended: _bundledExtended,
          lowR: _bundledLowR,
          schnorr: _bundledSchnorr,
          signEvmTransaction: _bundledSignEvmTransaction,
          signPersonalMessage: _bundledSignPersonalMessage,
          signTypedData: _bundledSignTypedData,
          signBitcoinTransaction: _bundledSignBitcoinTransaction,
          readBitcoinTransaction: _bundledReadBitcoinTransaction,
          signKaspaTransaction: _bundledSignKaspaTransaction,
          readKaspaTransaction: _bundledReadKaspaTransaction,
          signZcashTransaction: _bundledSignZcashTransaction,
          readZcashTransaction: _bundledReadZcashTransaction,
          ed25519PublicKey: _bundledEd25519PublicKey,
          ed25519Sign: _bundledEd25519Sign,
          ed25519Export: _bundledEd25519Export,
          cardanoPublicKey: _bundledCardanoPublicKey,
          cardanoIcarusPublicKey: _bundledCardanoIcarusPublicKey,
          cardanoSign: _bundledCardanoSign,
          cardanoExport: _bundledCardanoExport,
          starknetPublicKey: _bundledStarknetPublicKey,
          starknetSign: _bundledStarknetSign,
          readStarknetTransaction: _bundledReadStarknetTransaction,
          starknetExport: _bundledStarknetExport,
        );

  KeyCore._({
    required _AbiVersion abiVersion,
    required _Open open,
    required _GeneratePhrase generatePhrase,
    required _WordCount wordCount,
    required _DrawWord drawWord,
    required _WordText wordText,
    required _QuizNew quizNew,
    required _QuizPosition quizPosition,
    required _QuizDrawOption quizDrawOption,
    required _QuizCheck quizCheck,
    required _QuizClose quizClose,
    required _WordCount paperWordCount,
    required _DrawWord paperDrawWord,
    required _WordText paperWordText,
    required _PaperCompare paperCompare,
    required _MatchesSession paperCompareEntry,
    required _QuizClose paperClose,
    required _EntryNew entryNew,
    required _EntryKey entryKey,
    required _EntryPaste entryPaste,
    required _QuizClose entryClear,
    required _EntryCounts entryCounts,
    required _QuizPosition entryWordState,
    required _QuizDrawOption entryDraw,
    required _EntryText entryText,
    required _EntryKey entryTakeSuggestion,
    required _QuizNew entryOpen,
    required _QuizClose entryClose,
    required _EntryPaste entryShare,
    required _EntryLength entryLength,
    required _EntryOpenKey entryOpenKey,
    required _OpenSealed openSealed,
    required _OpenKey openKey,
    required _MatchesPhrase matchesPhrase,
    required _Slip39Backup slip39Backup,
    required _Slip39Check slip39Check,
    required _Slip39Restore slip39Restore,
    required _MatchesSession matchesSession,
    required _SealPhrase sealPhrase,
    required _SealPhrase sealKey,
    required _OpenSealedKey openSealedKey,
    required _Close close,
    required _CloseAll closeAll,
    required Pointer<NativeFunction<_CloseAllAtEndC>> closeAllAtEnd,
    required _ReadCardanoTransaction readEvmTransaction,
    required _ReadCardanoTransaction readEvmTypedData,
    required _ReadEvmTransaction readSolanaMessage,
    required _ReadEvmTransaction readTronTransaction,
    required _ReadEvmTransaction readXrplTransaction,
    required _ReadEvmTransaction readCosmosSignDoc,
    required _ReadEvmTransaction readStellarTransaction,
    required _ReadEvmTransaction readNearTransaction,
    required _ReadEvmTransaction readAptosTransaction,
    required _ReadEvmTransaction readSuiTransaction,
    required _ReadEvmTransaction readAlgorandTransaction,
    required _ReadEvmTransaction readTezosOperation,
    required _ReadEvmTransaction readMultiversxTransaction,
    required _ReadCardanoTransaction readPolkadotTransaction,
    required _ReadCardanoTransaction readTonTransfer,
    required _ReadCardanoTransaction readCardanoTransaction,
    required _ReadCardanoDeposit readCardanoDeposit,
    required _ReadEvmTransaction readFilecoinMessage,
    required _ReadEvmTransaction readIcpCall,
    required _Ed25519Sign xrplSign,
    required _PublicKey publicKey,
    required _Sign sign,
    required _Export export,
    required _Extended extended,
    required _LowR lowR,
    required _Schnorr schnorr,
    required _SignEvmTransaction signEvmTransaction,
    required _SignEvmMessage signPersonalMessage,
    required _SignEvmMessage signTypedData,
    required _SignBitcoinTransaction signBitcoinTransaction,
    required _ReadBitcoinTransaction readBitcoinTransaction,
    required _SignBitcoinTransaction signKaspaTransaction,
    required _ReadBitcoinTransaction readKaspaTransaction,
    required _SignBitcoinTransaction signZcashTransaction,
    required _ReadBitcoinTransaction readZcashTransaction,
    required _Ed25519PublicKey ed25519PublicKey,
    required _Ed25519Sign ed25519Sign,
    required _Ed25519Export ed25519Export,
    required _CardanoPublicKey cardanoPublicKey,
    required _CardanoPublicKey cardanoIcarusPublicKey,
    required _CardanoSign cardanoSign,
    required _CardanoExport cardanoExport,
    required _StarknetPublicKey starknetPublicKey,
    required _StarknetSign starknetSign,
    required _ReadCardanoTransaction readStarknetTransaction,
    required _StarknetExport starknetExport,
  })  : _open = open,
        _generatePhrase = generatePhrase,
        _wordCount = wordCount,
        _drawWord = drawWord,
        _wordText = wordText,
        _quizNew = quizNew,
        _quizPosition = quizPosition,
        _quizDrawOption = quizDrawOption,
        _quizCheck = quizCheck,
        _quizClose = quizClose,
        _paperWordCount = paperWordCount,
        _paperDrawWord = paperDrawWord,
        _paperWordText = paperWordText,
        _paperCompare = paperCompare,
        _paperCompareEntry = paperCompareEntry,
        _paperClose = paperClose,
        _entryNew = entryNew,
        _entryKey = entryKey,
        _entryPaste = entryPaste,
        _entryClear = entryClear,
        _entryCounts = entryCounts,
        _entryWordState = entryWordState,
        _entryDraw = entryDraw,
        _entryText = entryText,
        _entryTakeSuggestion = entryTakeSuggestion,
        _entryOpen = entryOpen,
        _entryClose = entryClose,
        _entryShare = entryShare,
        _entryLength = entryLength,
        _entryOpenKey = entryOpenKey,
        _openSealed = openSealed,
        _openKey = openKey,
        _matchesPhrase = matchesPhrase,
        _slip39Backup = slip39Backup,
        _slip39Check = slip39Check,
        _slip39Restore = slip39Restore,
        _matchesSession = matchesSession,
        _sealPhrase = sealPhrase,
        _sealKey = sealKey,
        _openSealedKey = openSealedKey,
        _close = close,
        _closeAll = closeAll,
        _closeAllAtEnd = closeAllAtEnd,
        _readEvmTransaction = readEvmTransaction,
        _readEvmTypedData = readEvmTypedData,
        _readSolanaMessage = readSolanaMessage,
        _readTronTransaction = readTronTransaction,
        _readXrplTransaction = readXrplTransaction,
        _readCosmosSignDoc = readCosmosSignDoc,
        _readStellarTransaction = readStellarTransaction,
        _readNearTransaction = readNearTransaction,
        _readAptosTransaction = readAptosTransaction,
        _readSuiTransaction = readSuiTransaction,
        _readAlgorandTransaction = readAlgorandTransaction,
        _readTezosOperation = readTezosOperation,
        _readMultiversxTransaction = readMultiversxTransaction,
        _readPolkadotTransaction = readPolkadotTransaction,
        _readTonTransfer = readTonTransfer,
        _readCardanoTransaction = readCardanoTransaction,
        _readCardanoDeposit = readCardanoDeposit,
        _readFilecoinMessage = readFilecoinMessage,
        _readIcpCall = readIcpCall,
        _xrplSign = xrplSign,
        _publicKey = publicKey,
        _sign = sign,
        _export = export,
        _extended = extended,
        _lowR = lowR,
        _schnorr = schnorr,
        _signEvmTransaction = signEvmTransaction,
        _signPersonalMessage = signPersonalMessage,
        _signTypedData = signTypedData,
        _signBitcoinTransaction = signBitcoinTransaction,
        _readBitcoinTransaction = readBitcoinTransaction,
        _signKaspaTransaction = signKaspaTransaction,
        _readKaspaTransaction = readKaspaTransaction,
        _signZcashTransaction = signZcashTransaction,
        _readZcashTransaction = readZcashTransaction,
        _ed25519PublicKey = ed25519PublicKey,
        _ed25519Sign = ed25519Sign,
        _ed25519Export = ed25519Export,
        _cardanoPublicKey = cardanoPublicKey,
        _cardanoIcarusPublicKey = cardanoIcarusPublicKey,
        _cardanoSign = cardanoSign,
        _cardanoExport = cardanoExport,
        _starknetPublicKey = starknetPublicKey,
        _starknetSign = starknetSign,
        _readStarknetTransaction = readStarknetTransaction,
        _starknetExport = starknetExport {
    final version = abiVersion();
    if (version != keyCoreAbiVersion) {
      throw StateError('key core ABI $version, this binding is for '
          '$keyCoreAbiVersion');
    }
  }

  final _Open _open;
  final _GeneratePhrase _generatePhrase;
  final _WordCount _wordCount;
  final _DrawWord _drawWord;
  final _WordText _wordText;
  final _QuizNew _quizNew;
  final _QuizPosition _quizPosition;
  final _QuizDrawOption _quizDrawOption;
  final _QuizCheck _quizCheck;
  final _QuizClose _quizClose;
  final _WordCount _paperWordCount;
  final _DrawWord _paperDrawWord;
  final _WordText _paperWordText;
  final _PaperCompare _paperCompare;
  final _MatchesSession _paperCompareEntry;
  final _QuizClose _paperClose;
  final _EntryNew _entryNew;
  final _EntryKey _entryKey;
  final _EntryPaste _entryPaste;
  final _QuizClose _entryClear;
  final _EntryCounts _entryCounts;
  final _QuizPosition _entryWordState;
  final _QuizDrawOption _entryDraw;
  final _EntryText _entryText;
  final _EntryKey _entryTakeSuggestion;
  final _QuizNew _entryOpen;
  final _QuizClose _entryClose;
  final _EntryPaste _entryShare;
  final _EntryLength _entryLength;
  final _EntryOpenKey _entryOpenKey;
  final _OpenSealed _openSealed;
  final _OpenKey _openKey;
  final _MatchesPhrase _matchesPhrase;
  final _Slip39Backup _slip39Backup;
  final _Slip39Check _slip39Check;
  final _Slip39Restore _slip39Restore;
  final _MatchesSession _matchesSession;
  final _SealPhrase _sealPhrase;
  final _SealPhrase _sealKey;
  final _OpenSealedKey _openSealedKey;
  final _Close _close;
  final _CloseAll _closeAll;
  final Pointer<NativeFunction<_CloseAllAtEndC>> _closeAllAtEnd;
  final _ReadCardanoTransaction _readEvmTransaction;
  final _ReadCardanoTransaction _readEvmTypedData;
  final _ReadEvmTransaction _readSolanaMessage;
  final _ReadEvmTransaction _readTronTransaction;
  final _ReadEvmTransaction _readXrplTransaction;
  final _ReadEvmTransaction _readCosmosSignDoc;
  final _ReadEvmTransaction _readStellarTransaction;
  final _ReadEvmTransaction _readNearTransaction;
  final _ReadEvmTransaction _readAptosTransaction;
  final _ReadEvmTransaction _readSuiTransaction;
  final _ReadEvmTransaction _readAlgorandTransaction;
  final _ReadEvmTransaction _readTezosOperation;
  final _ReadEvmTransaction _readMultiversxTransaction;
  final _ReadCardanoTransaction _readPolkadotTransaction;
  final _ReadCardanoTransaction _readTonTransfer;
  final _ReadCardanoTransaction _readCardanoTransaction;
  final _ReadCardanoDeposit _readCardanoDeposit;
  final _ReadEvmTransaction _readFilecoinMessage;
  final _ReadEvmTransaction _readIcpCall;
  final _Ed25519Sign _xrplSign;
  final _PublicKey _publicKey;
  final _Sign _sign;
  final _Export _export;
  final _Extended _extended;
  final _LowR _lowR;
  final _Schnorr _schnorr;
  final _SignEvmTransaction _signEvmTransaction;
  final _SignEvmMessage _signPersonalMessage;
  final _SignEvmMessage _signTypedData;
  final _SignBitcoinTransaction _signBitcoinTransaction;
  final _ReadBitcoinTransaction _readBitcoinTransaction;
  final _SignBitcoinTransaction _signKaspaTransaction;
  final _ReadBitcoinTransaction _readKaspaTransaction;
  final _SignBitcoinTransaction _signZcashTransaction;
  final _ReadBitcoinTransaction _readZcashTransaction;
  final _Ed25519PublicKey _ed25519PublicKey;
  final _Ed25519Sign _ed25519Sign;
  final _Ed25519Export _ed25519Export;
  final _CardanoPublicKey _cardanoPublicKey;
  final _CardanoPublicKey _cardanoIcarusPublicKey;
  final _CardanoSign _cardanoSign;
  final _CardanoExport _cardanoExport;
  final _StarknetPublicKey _starknetPublicKey;
  final _StarknetSign _starknetSign;
  final _ReadCardanoTransaction _readStarknetTransaction;
  final _StarknetExport _starknetExport;

  /// Opens [phrase] and returns its session.
  ///
  /// **This copy of the phrase is the last one this side makes.** Its UTF-8
  /// bytes are overwritten here, on the Dart heap and in native memory, once
  /// the core has read them; the [String] itself is immutable and outlives
  /// this call, which is what Tier 2 is for.
  KeyCoreSession open(String phrase) {
    final bytes = utf8.encode(phrase);
    final native = _copyIn(bytes);
    final handle = calloc<Uint64>();
    try {
      _check(_open(native, bytes.length, handle));
      return KeyCoreSession._(this, handle.value);
    } finally {
      bytes.fillRange(0, bytes.length, 0);
      _release(native, bytes.length);
      calloc.free(handle);
    }
  }

  /// A new phrase of [words] words — 12 or 24 — made in the core, and a
  /// session on it (ABI 45; the owner, 30 November 2026: "Rust where it is
  /// needed").
  ///
  /// **No copy of the phrase is made on this side, at any point.** Its
  /// entropy comes from the operating system inside the core, and the words
  /// are spelled only inside the record [KeyCoreSession.sealPhrase] makes. Any
  /// other count is [KeyCoreRefusal.argument]; a system that gives no random
  /// bytes, [KeyCoreRefusal.internal].
  KeyCoreSession generate({int words = 12}) {
    final handle = calloc<Uint64>();
    try {
      _check(_generatePhrase(words, handle));
      return KeyCoreSession._(this, handle.value);
    } finally {
      calloc.free(handle);
    }
  }

  /// A split backup restored in the core — phase 7b
  /// (`docs/RUST_KEY_CORE_DESIGN.md#phase-7`): the sealed bodies in [shares]
  /// (a JSON list) and the share typed into the SLIP-39 [KeyCoreEntry]
  /// numbered [entry] (0: none), opened under [password] (its NFC UTF-8
  /// bytes, overwritten here once read), and a session on the phrase they
  /// give back. **Neither the phrase nor the typed share comes to this
  /// side** (since ABI 49, 8c-2: the typed words stay in their entry, which
  /// is left as it is). A number, not the entry, so that a restore run off
  /// the main isolate can be handed it.
  ///
  /// A refusal the backup's own fault — [KeyCoreRefusal.sharePassword],
  /// [KeyCoreRefusal.shareAltered] or [KeyCoreRefusal.share] — comes back in
  /// the record with how many shares were [needed] and how many distinct ones
  /// were [read], for the sentence it is said with; any other is thrown.
  ({KeyCoreSession? session, KeyCoreRefusal? refusal, int needed, int read})
      slip39Restore({
    required String shares,
    int entry = 0,
    int minThreshold = 0,
    required List<int> password,
  }) {
    final shareBytes = utf8.encode(shares);
    final nativeShares = _copyIn(shareBytes);
    final nativePassword = _copyIn(password);
    final handle = calloc<Uint64>();
    final needed = calloc<Uint8>();
    final read = calloc<Uint8>();
    try {
      final code = _slip39Restore(nativeShares, shareBytes.length, entry,
          minThreshold, nativePassword, password.length, handle, needed, read);
      final refusal = KeyCoreRefusal.values.where((r) => r.code == code).firstOrNull;
      if (refusal == KeyCoreRefusal.sharePassword ||
          refusal == KeyCoreRefusal.shareAltered ||
          refusal == KeyCoreRefusal.share) {
        return (session: null, refusal: refusal, needed: needed.value, read: read.value);
      }
      _check(code);
      return (
        session: KeyCoreSession._(this, handle.value),
        refusal: null,
        needed: needed.value,
        read: read.value
      );
    } finally {
      password.fillRange(0, password.length, 0);
      _release(nativePassword, password.length);
      _release(nativeShares, shareBytes.length);
      calloc.free(handle);
      calloc.free(needed);
      calloc.free(read);
    }
  }

  /// Opens the phrase sealed in [sealed] under [key] and returns its session
  /// — phase 6a (`docs/RUST_KEY_CORE_DESIGN.md#phase-6`).
  ///
  /// [sealed] is the record as the wallet stores it (`CryptoUtils.encryptBytes`:
  /// the 12-byte nonce, the ciphertext, the 16-byte tag), [key] the 32 bytes it
  /// is sealed under. **The phrase is opened in the core and never comes to
  /// this side**: no [String] of it, no bytes. A wrong key, a changed byte or
  /// a record too short is [KeyCoreRefusal.seal]; a record that opens to
  /// something other than a phrase in the stored form is
  /// [KeyCoreRefusal.phrase], as [open] refuses it.
  ///
  /// [key] is the caller's to erase; the native copy this call makes of it is
  /// overwritten here once the core has read it. The record is ciphertext and
  /// is copied as it is.
  KeyCoreSession openSealed(List<int> sealed, List<int> key) {
    final nativeSealed = _copyIn(sealed);
    final nativeKey = _copyIn(key);
    final handle = calloc<Uint64>();
    try {
      _check(_openSealed(
          nativeSealed, sealed.length, nativeKey, key.length, handle));
      return KeyCoreSession._(this, handle.value);
    } finally {
      _release(nativeKey, key.length);
      _release(nativeSealed, sealed.length);
      calloc.free(handle);
    }
  }

  /// Opens one imported key — [secret], 32 bytes on [curve] — and returns its
  /// session (the owner's decision O22).
  ///
  /// Every call for its curve answers at the path `m` alone, as the key
  /// itself: another path is [KeyCoreRefusal.path], and a call for the other
  /// curve, a chain code, Cardano or Starknet is [KeyCoreRefusal.kind]. A
  /// secp256k1 scalar of zero or not below the order is [KeyCoreRefusal.key].
  ///
  /// [secret] is the caller's to erase; the native copy this call makes is
  /// overwritten here once the core has read it.
  /// [openKey] for a key this wallet already holds: its record [sealed]
  /// under [key], the account key, opened in the core — **the key's bytes
  /// never come to this side** (14 November 2026). A record [key] does not
  /// open is [KeyCoreRefusal.seal]; bytes not a key of [curve] refuse as
  /// [openKey] does. The caller's [key] is not written over: it is the
  /// account key, held while the wallet is open.
  KeyCoreSession openSealedKey(
      KeyCoreCurve curve, List<int> sealed, Uint8List key) {
    final nativeSealed = _copyIn(sealed);
    final nativeKey = _copyIn(key);
    final handle = calloc<Uint64>();
    try {
      _check(_openSealedKey(
          curve.code, nativeSealed, sealed.length, nativeKey, key.length, handle));
      return KeyCoreSession._(this, handle.value);
    } finally {
      _release(nativeKey, key.length);
      _release(nativeSealed, sealed.length);
      calloc.free(handle);
    }
  }

  KeyCoreSession openKey(KeyCoreCurve curve, List<int> secret) {
    final native = _copyIn(secret);
    final handle = calloc<Uint64>();
    try {
      _check(_openKey(curve.code, native, secret.length, handle));
      return KeyCoreSession._(this, handle.value);
    } finally {
      _release(native, secret.length);
      calloc.free(handle);
    }
  }

  /// Closes every session the core holds, this binding's or not, and returns
  /// how many there were. For the lock.
  int closeAll() => _closeAll();

  /// Closes every session the core holds when this isolate ends: the lock's
  /// [closeAll], run by the Dart VM as it shuts the isolate down
  /// (`kc_close_all_at_isolate_end`, a native finalizer: the VM runs those
  /// still attached when the isolate that made them shuts down). For the
  /// app's main isolate that is the end of the Flutter engine.
  ///
  /// **For the app's main isolate, called once from `main`** (5 December
  /// 2026). On Android, Back on Home finishes the activity and the Flutter
  /// engine with it, while the process lives on: with the wallet open, no
  /// lock ran, and the seed and every imported key stayed in the core — its
  /// sessions are the process's, not an isolate's — under the unlock screen
  /// the next activity showed (`docs/MEMORY_RESIDUE.md#tenth`).
  ///
  /// **Never from a helper isolate** (`Isolate.run`, `compute`): the watch
  /// would be that isolate's, and its end would close the open wallet's
  /// sessions under it. A second call in the same isolate does nothing.
  void closeAllWhenThisIsolateEnds() {
    if (_isolateEndWatch != null) return;
    final finalizer = NativeFinalizer(_closeAllAtEnd);
    final watch = _IsolateEndWatch();
    finalizer.attach(watch, nullptr);
    _isolateEndFinalizer = finalizer;
    _isolateEndWatch = watch;
  }

  /// Whether [closeAllWhenThisIsolateEnds] was called in this isolate.
  static bool get closesAllWhenThisIsolateEnds =>
      _isolateEndFinalizer != null && _isolateEndWatch != null;

  // An isolate's statics are its own and live as long as it does: the watch
  // stays reachable until the isolate ends, so the finalizer runs then and
  // not at some collection before; the finalizer is held too, because the VM
  // holds a finalizer only weakly, and one collected runs nothing.
  //
  // **`vm:entry-point` keeps both in a compiled-ahead build** (5 December
  // 2026). Nothing in the app reads the finalizer's static — only the getter
  // above, which is for tests — and the AOT compiler drops a static nobody
  // reads, keeping only the value's creation. The first release build with
  // this lost the finalizer that way: collected while the app ran, it closed
  // nothing when Back on Home ended the engine on the emulator, while every
  // JIT test passed. Were the watch's static dropped instead, the watch would
  // be collected while the wallet is open and close the wallet's sessions
  // under it. `tool/check_isolate_end_aot.sh` builds a check ahead of time
  // and holds both.
  @pragma('vm:entry-point')
  static NativeFinalizer? _isolateEndFinalizer;
  @pragma('vm:entry-point')
  static _IsolateEndWatch? _isolateEndWatch;

  /// [message] — a Solana message, the bytes after a transaction's signature
  /// table, which an ed25519 signature on Solana is over — as the core reads
  /// it for the review screen (O52, O58): its header, accounts, fee payer,
  /// blockhash, every instruction and what it does where the program is one
  /// a send of this wallet's uses, and its lookup tables, as the JSON
  /// `kc_solana_read_message` writes. Kept by the core, so that one signature
  /// of exactly this message by a Solana key may be made. A message the
  /// app's reader refuses is [KeyCoreRefusal.transaction]. Asks no session.
  String readSolanaMessage(List<int> message) =>
      _reading(_readSolanaMessage, message);

  /// [raw] — a TRON transaction's `raw_data`, whose SHA-256 is its id and what
  /// its signature is over — as the core reads it for the review screen
  /// (O58): the id, reference block, expiry, timestamp, fee limit and memo,
  /// and its one contract, decoded where it is a TRX transfer or a contract
  /// call, a TRC-20 `transfer` named — the JSON `kc_tron_read_transaction`
  /// writes. Kept by the core, so that one signature of exactly its SHA-256
  /// by a TRON key may be made. Bytes the app's reader refuses, or a field no
  /// transaction of this wallet carries, are [KeyCoreRefusal.transaction].
  /// Asks no session.
  String readTronTransaction(List<int> raw) =>
      _reading(_readTronTransaction, raw);

  /// [blob] — an XRP Ledger payment's signing serialisation, the bytes after
  /// `STX\0` its signature is over — as the core reads it for the review
  /// screen (O58, O59): the account, destination and tag, amount and fee in
  /// drops, sequence, expiry, flags, signing key and memos, as the JSON
  /// `kc_xrpl_read_transaction` writes. Kept by the core, its
  /// `LastLedgerSequence` aside, so that one signature of this payment by an
  /// XRP key may be made ([KeyCoreSession.signXrplTransaction]). Bytes that
  /// are not a payment of XRP in the fields the module writes are
  /// [KeyCoreRefusal.transaction]. Asks no session.
  String readXrplTransaction(List<int> blob) =>
      _reading(_readXrplTransaction, blob);

  /// [signDoc] — a Cosmos SDK `SignDoc`, whose SHA-256 a `SIGN_MODE_DIRECT`
  /// signature is over — as the core reads it for the review screen (O58):
  /// the chain, account number, every message (a bank `MsgSend` decoded),
  /// memo, timeout height, each signer's key, mode and sequence, and the fee,
  /// as the JSON `kc_cosmos_read_sign_doc` writes. Kept by the core, so that
  /// one signature of exactly its SHA-256 by a Cosmos zone's key may be made.
  /// Bytes the app's reader refuses, or a field no transaction of this wallet
  /// carries, are [KeyCoreRefusal.transaction]. Asks no session.
  String readCosmosSignDoc(List<int> signDoc) =>
      _reading(_readCosmosSignDoc, signDoc);

  /// [payload] — a Stellar `TransactionSignaturePayload`: the network's id,
  /// the envelope type and the transaction in XDR, whose SHA-256 is its id
  /// and what its signature is over — as the core reads it for the review
  /// screen (O58): the network, source, fee, sequence, time window, memo and
  /// every operation, as the JSON `kc_stellar_read_transaction` writes. Kept
  /// by the core, so that one signature of exactly its hash by a Stellar key
  /// may be made. A payload no transaction of this wallet is, is
  /// [KeyCoreRefusal.transaction]. Asks no session.
  String readStellarTransaction(List<int> payload) =>
      _reading(_readStellarTransaction, payload);

  /// [transaction] — a NEAR `Transaction`'s Borsh bytes, whose SHA-256 is its
  /// id and what its signature is over — as the core reads it for the review
  /// screen (O58): the signer, its key, the nonce, the receiver, the block,
  /// every transfer's deposit and the hash, as the JSON
  /// `kc_near_read_transaction` writes. Kept by the core, so that one
  /// signature of exactly its hash by a NEAR key may be made. Bytes no
  /// transaction of this wallet is are [KeyCoreRefusal.transaction]. Asks no
  /// session.
  String readNearTransaction(List<int> transaction) =>
      _reading(_readNearTransaction, transaction);

  /// [message] — an Aptos `RawTransaction`'s signing message, SHA3-256 of
  /// `APTOS::RawTransaction` and then its BCS, which an Aptos or Movement
  /// signature is over — as the core reads it for the review screen (O58):
  /// the sender, sequence number, function, recipient, amount, gas ceiling
  /// and price, expiry and chain id, as the JSON `kc_aptos_read_transaction`
  /// writes. Kept by the core, so that one signature of exactly [message] by
  /// an Aptos or Movement key may be made. A message no transaction of this
  /// wallet is, is [KeyCoreRefusal.transaction]. Asks no session.
  String readAptosTransaction(List<int> message) =>
      _reading(_readAptosTransaction, message);

  /// [message] — a Sui intent message, the intent's three bytes and then the
  /// `TransactionData`'s BCS, whose BLAKE2b-256 a Sui signature is over — as
  /// the core reads it for the review screen (O58, O60): the sender,
  /// recipient, amount, gas coins, owner, price and budget, and the
  /// transaction's digest, as the JSON `kc_sui_read_transaction` writes. Kept
  /// by the core, so that one signature of exactly its BLAKE2b-256 by a Sui
  /// key may be made. A message no transaction of this wallet is, is
  /// [KeyCoreRefusal.transaction]. Asks no session.
  String readSuiTransaction(List<int> message) =>
      _reading(_readSuiTransaction, message);

  /// [message] — `TX` and an Algorand transaction's canonical msgpack, which
  /// its signature is over — as the core reads it for the review screen
  /// (O58): the id, whether the genesis is mainnet's, and every field tagged
  /// with its kind, as the JSON `kc_algorand_read_transaction` writes. Kept
  /// by the core, so that one signature of exactly [message] by an Algorand
  /// key may be made. A message that is not canonical msgpack as the module
  /// writes it, or that rekeys or closes, is [KeyCoreRefusal.transaction].
  /// Asks no session.
  String readAlgorandTransaction(List<int> message) =>
      _reading(_readAlgorandTransaction, message);

  /// [forged] — a Tezos operation group as this wallet's forger writes it,
  /// whose BLAKE2b-256 after the watermark `0x03` its signature is over — as
  /// the core reads it for the review screen (O58, O60): the branch and every
  /// reveal and transaction, as the JSON `kc_tezos_read_operation` writes.
  /// Kept by the core, so that one signature of exactly its watermarked
  /// digest by a Tezos key may be made. A group the forger never writes is
  /// [KeyCoreRefusal.transaction]. Asks no session.
  String readTezosOperation(List<int> forged) =>
      _reading(_readTezosOperation, forged);

  /// [payload] — a MultiversX transaction's signing JSON, which its
  /// signature is over — as the core reads it for the review screen (O58):
  /// the nonce, value, receiver, sender, gas, data and chain, as the JSON
  /// `kc_multiversx_read_transaction` writes. Kept by the core, so that one
  /// signature of exactly [payload] by a MultiversX key may be made. JSON in
  /// any spelling but the module's is [KeyCoreRefusal.transaction]. Asks no
  /// session.
  String readMultiversxTransaction(List<int> payload) =>
      _reading(_readMultiversxTransaction, payload);

  /// [message] — a Filecoin message's CBOR, whose CID's BLAKE2b-256 its
  /// signature is over — as the core reads it for the review screen (O58):
  /// both addresses as `f1`, the nonce, the value, the gas and the premium,
  /// the CID and the digest, as the JSON `kc_filecoin_read_message` writes.
  /// Kept by the core, so that one signature of exactly that digest by a
  /// Filecoin key may be made. A message the module never writes is
  /// [KeyCoreRefusal.transaction]. Asks no session.
  String readFilecoinMessage(List<int> message) =>
      _reading(_readFilecoinMessage, message);

  /// [content] — an ICP call's content map as CBOR, whose request id's
  /// domain-separated SHA-256 its signature is over — as the core reads it
  /// for the review screen (O58): the ledger's transfer, the sender, the
  /// expiry, the request id and the digest, as the JSON `kc_icp_read_call`
  /// writes. Kept by the core, so that one signature of exactly that digest
  /// by an ICP key may be made. A call the module never makes is
  /// [KeyCoreRefusal.transaction]. Asks no session.
  String readIcpCall(List<int> content) => _reading(_readIcpCall, content);

  /// [input] read by [entry], through the protocol both readings share: the
  /// length first, then the reading into a buffer that holds it.
  String _reading(_ReadEvmTransaction entry, List<int> input) {
    final nativeInput = _copyIn(input);
    final length = calloc<Size>();
    try {
      final code = entry(nativeInput, input.length, nullptr, 0, length);
      if (code != KeyCoreRefusal.buffer.code) _check(code);
      final needed = length.value;
      final out = calloc<Uint8>(needed == 0 ? 1 : needed);
      try {
        _check(entry(nativeInput, input.length, out, needed, length));
        return utf8.decode(out.asTypedList(length.value));
      } finally {
        calloc.free(out);
      }
    } finally {
      calloc.free(length);
      _release(nativeInput, input.length);
    }
  }

  /// The session another isolate opened, by its [KeyCoreSession.handle] — the
  /// core's table is the process's, so a background isolate asks the same
  /// session the main one holds. **Borrowed:** its [KeyCoreSession.close]
  /// closes nothing; the isolate that opened it closes it, and after that
  /// every call here is [KeyCoreRefusal.handle].
  ///
  /// Safe from several isolates at once: each call takes the core's one lock
  /// for the whole of its derivation and signature (`src/lib.rs`).
  KeyCoreSession borrow(int handle) =>
      KeyCoreSession._(this, handle, borrowed: true);

  /// Takes the session [handle] for this isolate — **one a background isolate
  /// opened and handed over by its number** ([slip39Restore] run off the main
  /// isolate, phase 7b): unlike [borrow], [KeyCoreSession.close] closes it.
  /// The isolate that opened it must not close it too.
  KeyCoreSession adopt(int handle) => KeyCoreSession._(this, handle);

  /// The split backup paper share the core keeps under [number] — the number
  /// [KeyCoreSession.slip39Backup]'s JSON gives it under `paper` (ABI 47),
  /// from any isolate: the core's tables are the process's.
  KeyCorePaper paperShare(int number) => KeyCorePaper._(this, number);

  /// Opens an entry for what a person types from [list] (ABI 48): the app's
  /// own keyboard sends it keys, and what is typed stays in the core.
  KeyCoreEntry newEntry(KeyCoreWordList list) {
    final out = calloc<Uint64>();
    try {
      _check(_entryNew(list.code, out));
      return KeyCoreEntry._(this, out.value);
    } finally {
      calloc.free(out);
    }
  }
}

/// The forms [KeyCoreEntry.openKey] reads a private key's text in (ABI 50,
/// 8c-3): each the Dart parser it replaced, rule for rule.
enum KeyCoreKeyForm {
  /// 64 hex digits, `0x` or `0X` before them or not: an EVM or a TRON key.
  hex(1),

  /// A Solana keypair — Base58 of its 64 bytes, a keypair file's JSON list
  /// of them, or 128 hex digits — whose public half must be its secret's.
  solanaKeypair(2),

  /// A compressed WIF with the version byte `0x80`: a Zcash transparent key.
  wif(3),

  /// A Bitcoin key in `ImportedBitcoinKey.parse`'s forms: a WIF, compressed
  /// or not, with Electrum's `type:` prefix or 3.0 version byte or neither.
  bitcoin(4);

  const KeyCoreKeyForm(this.code);

  final int code;
}

/// Why [KeyCoreEntry.openKey] found no key in the text: the app's
/// `ImportedKeyProblem` and `BitcoinKeyProblem`, one code each.
enum KeyCoreKeyProblem {
  notThisFormat(1),
  keypairMismatch(2),
  notAKey(10),
  testNetwork(11),
  notBitcoin(12),
  unknownForm(13),
  script(14),
  segwitNeedsCompressed(15),
  encrypted(16),
  miniKey(17),
  bareHex(18),
  extendedKey(19),
  address(20);

  const KeyCoreKeyProblem(this.code);

  final int code;
}

/// The address type a Bitcoin key's text states.
enum KeyCoreStatedType { legacy, nestedSegwit, nativeSegwit }

/// How a Bitcoin key's text states its type: not at all, by Electrum's
/// `type:` prefix, or by Electrum 3.0's version byte.
enum KeyCoreKeyEncoding { plain, electrumPrefix, electrumVersionByte }

/// [KeyCoreEntry.openKey]'s refusal of text that is not a key in the form
/// asked for, and why.
final class KeyCoreKeyTextRefused extends KeyCoreException {
  const KeyCoreKeyTextRefused(this.problem) : super(KeyCoreRefusal.keyText);

  final KeyCoreKeyProblem problem;

  @override
  String toString() => 'KeyCoreKeyTextRefused(${problem.name})';
}

/// A private key [KeyCoreEntry.openKey] read: the one-key [session] that
/// holds it, and what its text said of its form — for a Bitcoin key, whether
/// it is [compressed], the type it [stated] and how ([encoding]); for the
/// other forms false, null and [KeyCoreKeyEncoding.plain].
final class KeyCoreTypedKey {
  const KeyCoreTypedKey._({
    required this.session,
    required this.compressed,
    required this.stated,
    required this.encoding,
  });

  final KeyCoreSession session;
  final bool compressed;
  final KeyCoreStatedType? stated;
  final KeyCoreKeyEncoding encoding;
}

/// What a share typed into a SLIP-39 [KeyCoreEntry] says of itself (ABI 49,
/// [KeyCoreEntry.share]): every field SLIP-39 writes into a share but its
/// value — what a stored share's labels already say in plain text, and what
/// a restore matches a typed share against them by.
final class KeyCoreShareFields {
  const KeyCoreShareFields._({
    required this.identifier,
    required this.extendable,
    required this.iterationExponent,
    required this.groupIndex,
    required this.groupThreshold,
    required this.groupCount,
    required this.memberIndex,
    required this.memberThreshold,
  });

  /// The set the share was made in: shares with different identifiers never
  /// combine.
  final int identifier;
  final bool extendable;
  final int iterationExponent;
  final int groupIndex;
  final int groupThreshold;
  final int groupCount;
  final int memberIndex;
  final int memberThreshold;

  /// [identifier] as the four hex digits every store and label uses.
  String get setIdHex => identifier.toRadixString(16).padLeft(4, '0');
}

/// The list an entry's words come from (ABI 48).
enum KeyCoreWordList {
  /// BIP-39's English list: a recovery phrase, at most 24 words.
  bip39(1),

  /// SLIP-39's list: a split backup's share, at most 33 words.
  slip39(2),

  /// No list: a private key's text (ABI 50, 8c-3) — any printable ASCII
  /// character but the space, at most 320, read by [KeyCoreEntry.openKey].
  /// Its "words" are the text eight characters at a time, drawn from a
  /// [GlyphAlphabet.printable] sheet, with no suggestions.
  key(3);

  const KeyCoreWordList(this.code);

  final int code;
}

/// What a word of a [KeyCoreEntry] is — all the core says of it.
enum KeyCoreWordState {
  /// Being typed, and some word on the list begins so.
  typing,

  /// On the list.
  onList,

  /// Not on the list: finished, or being typed and no word begins so.
  notOnList,
}

/// Words the core draws and never hands to this side as text: a phrase's
/// ([KeyCoreSession], ABI 46), a split backup's paper share
/// ([KeyCorePaper], ABI 47), or what a person types ([KeyCoreEntry],
/// ABI 48).
abstract interface class DrawnWords {
  /// How many words there are.
  int get wordCount;

  /// Word [index] (from 0), drawn by the core from [sheet] in [rgba]
  /// (`0xRRGGBBAA`): an RGBA picture [GlyphSheet.pictureWidth] by
  /// [GlyphSheet.cellHeight] pixels, eight cells wide whatever the word. The
  /// picture is the caller's to show and then to overwrite.
  Uint8List drawWord(int index, GlyphSheet sheet, int rgba);

  /// Word [index] as text — **only for a screen reader**, which cannot read
  /// [drawWord]'s picture (the owner's decision of 30 November 2026).
  String wordTextForScreenReader(int index);
}

/// One opened phrase, or one imported key ([KeyCore.openKey]), by its handle.
final class KeyCoreSession implements DrawnWords {
  KeyCoreSession._(this._core, this._handle, {bool borrowed = false})
      : _borrowed = borrowed;

  final KeyCore _core;
  final int _handle;
  final bool _borrowed;

  /// The core's number for this session, for [KeyCore.borrow] on another
  /// isolate. A number, not a key: it means something only inside this
  /// process, and only until the session closes.
  int get handle => _handle;

  /// The public key at [path]: 33 bytes, or 65 when not [compressed].
  Uint8List secp256k1PublicKey(String path, {bool compressed = true}) {
    final length = compressed ? 33 : 65;
    return _withPath(path, length, secret: false, (p, pathLength, out) {
      return _core._publicKey(
          _handle, p, pathLength, compressed ? 0 : 1, out, length);
    });
  }

  /// A recoverable signature over the 32-byte [digest] with the key at [path].
  /// A TRON key — a phrase's at `m/44'/195'`, or one opened as
  /// [KeyCoreCurve.tron] — signs only the SHA-256 of a transaction
  /// [readTronTransaction] read for a screen, once, and a Cosmos zone's — at
  /// `m/44'/118'` or `m/44'/459'`, or opened as [KeyCoreCurve.cosmos] — only
  /// the SHA-256 of a `SignDoc` [readCosmosSignDoc] read, once; or
  /// [KeyCoreRefusal.unshown] (O58).
  Secp256k1Signature signSecp256k1Digest(String path, List<int> digest) {
    final nativeDigest = _copyIn(digest);
    try {
      final out = _withPath(path, 65, secret: false, (p, pathLength, out) {
        return _core._sign(
            _handle, p, pathLength, nativeDigest, digest.length, out, 65);
      });
      return Secp256k1Signature._(
          out.sublist(0, 32), out.sublist(32, 64), out[64]);
    } finally {
      _release(nativeDigest, digest.length);
    }
  }

  /// The chain code (32 bytes) and the compressed public key (33) at [path]:
  /// what an account's xpub is made of.
  ({Uint8List chainCode, Uint8List publicKey}) secp256k1ExtendedPublicKey(
      String path) {
    final out = _withPath(path, 65, secret: false, (p, pathLength, out) {
      return _core._extended(_handle, p, pathLength, out, 65);
    });
    return (chainCode: out.sublist(0, 32), publicKey: out.sublist(32));
  }

  /// An ECDSA signature for a Bitcoin input over the 32-byte [digest] with the
  /// key at [path]: `r` then `s`, 32 bytes each, low `s`, and `r` ground below
  /// 2^255 the way `blockchain_utils`' `signECDSADerConst` grinds it, so the
  /// DER form is that method's byte for byte. See `src/keys.rs`.
  Uint8List signSecp256k1DigestLowR(String path, List<int> digest) {
    final nativeDigest = _copyIn(digest);
    try {
      return _withPath(path, 64, secret: false, (p, pathLength, out) {
        return _core._lowR(
            _handle, p, pathLength, nativeDigest, digest.length, out, 64);
      });
    } finally {
      _release(nativeDigest, digest.length);
    }
  }

  /// A BIP-340 Schnorr signature (64 bytes) over the 32-byte [digest] with the
  /// key at [path], tweaked first by the 32-byte [tweak] when one is given —
  /// BIP-341's key-path spend, as `PsbtDefaultSigner` passes a taproot input's
  /// tap tweak hash. Byte for byte what `blockchain_utils`'
  /// `signBip340Const` makes with no `aux` given; see `src/keys.rs`.
  Uint8List signSchnorr(String path, List<int> digest, {List<int>? tweak}) {
    final nativeDigest = _copyIn(digest);
    final tweakLength = tweak?.length ?? 0;
    final nativeTweak = tweak == null ? nullptr : _copyIn(tweak);
    try {
      return _withPath(path, 64, secret: false, (p, pathLength, out) {
        return _core._schnorr(_handle, p, pathLength, nativeDigest,
            digest.length, nativeTweak, tweakLength, out, 64);
      });
    } finally {
      _release(nativeDigest, digest.length);
      if (tweak != null) _release(nativeTweak, tweakLength);
    }
  }

  /// A recoverable signature over an EVM transaction with the key at [path] —
  /// "sign what you see", step 2c — made only once the core has read
  /// [unsigned] and found it to be [expected].
  ///
  /// [unsigned] is what web3dart encoded for the signature: a legacy
  /// transaction under EIP-155 or an EIP-1559 one. [expected] is the same
  /// transaction as the app built it, in the layout `src/lib.rs` documents
  /// for `kc_secp256k1_sign_evm_transaction`. A difference in the network,
  /// recipient, value, gas limit, a fee or the call data, or bytes in any
  /// other form, is [KeyCoreRefusal.transaction]; the core takes the
  /// Keccak-256 itself, so nothing hashed on this side is signed. And only a
  /// transaction [readEvmTransaction] read for a screen for this key, once:
  /// the same facts at a fee within the cap it showed, or
  /// [KeyCoreRefusal.unshown] (2f-1b, O53).
  Secp256k1Signature signEvmTransaction(
      String path, List<int> unsigned, List<int> expected) {
    final nativeUnsigned = _copyIn(unsigned);
    final nativeExpected = _copyIn(expected);
    try {
      final out = _withPath(path, 65, secret: false, (p, pathLength, out) {
        return _core._signEvmTransaction(_handle, p, pathLength,
            nativeUnsigned, unsigned.length, nativeExpected, expected.length,
            out, 65);
      });
      return Secp256k1Signature._(
          out.sublist(0, 32), out.sublist(32, 64), out[64]);
    } finally {
      _release(nativeExpected, expected.length);
      _release(nativeUnsigned, unsigned.length);
    }
  }

  /// [expected] — an EVM transaction in the layout `src/lib.rs` documents for
  /// `kc_secp256k1_sign_evm_transaction` — as the core reads it for the
  /// review screen ("the screen shows what the core read", 2f-1) **for the
  /// key at [path]**: that key's address as `from`, the facts, the fee cap and
  /// the call data's reading, as the JSON `kc_evm_read_transaction` writes —
  /// and kept by the core with that address, so that one signature of a
  /// transaction it covers by that key may be made ([signEvmTransaction]),
  /// and by no other key. A key that signs no EVM transaction is
  /// [KeyCoreRefusal.kind].
  String readEvmTransaction(String path, List<int> expected) =>
      _readFor(_core._readEvmTransaction, path, expected);

  /// [json] — EIP-712 typed data, as [signEvmTypedData] takes it — as the
  /// core reads it for the review screen ("the screen shows what the core
  /// read", 2f-2) **for the key at [path]**: that key's address as `signer`;
  /// what is signed, the declared fields of the domain and the message as
  /// hashed; the places of the values the page sent that are not signed; the
  /// digest; and the permit, when the document is one of the six standard
  /// permits exactly (O55) — as the JSON `kc_evm_read_typed_data` writes.
  /// Kept by the core with that address, so that one signature of a document
  /// with its digest by that key may be made (O54), and by no other key. A
  /// document the signature would refuse is [KeyCoreRefusal.typedData], and
  /// a key it would refuse is refused as it would be.
  String readEvmTypedData(String path, String json) =>
      _readFor(_core._readEvmTypedData, path, utf8.encode(json));

  /// [KeyCore.readSolanaMessage], through this session's core: the reading a
  /// review screen shows, kept so a Solana key may then sign the message.
  String readSolanaMessage(List<int> message) =>
      _core.readSolanaMessage(message);

  /// [KeyCore.readTronTransaction], through this session's core: the reading
  /// a review screen shows, kept so a TRON key may then sign the transaction.
  String readTronTransaction(List<int> raw) => _core.readTronTransaction(raw);

  /// [KeyCore.readXrplTransaction], through this session's core: the reading
  /// a review screen shows, kept so an XRP key may then sign the payment.
  String readXrplTransaction(List<int> blob) => _core.readXrplTransaction(blob);

  /// [KeyCore.readCosmosSignDoc], through this session's core: the reading a
  /// review screen shows, kept so a Cosmos zone's key may then sign it.
  String readCosmosSignDoc(List<int> signDoc) =>
      _core.readCosmosSignDoc(signDoc);

  /// [KeyCore.readStellarTransaction], through this session's core: the
  /// reading a review screen shows, kept so a Stellar key may then sign the
  /// transaction's hash.
  String readStellarTransaction(List<int> payload) =>
      _core.readStellarTransaction(payload);

  /// [KeyCore.readNearTransaction], through this session's core: the reading
  /// a review screen shows, kept so a NEAR key may then sign the
  /// transaction's hash.
  String readNearTransaction(List<int> transaction) =>
      _core.readNearTransaction(transaction);

  /// [KeyCore.readAptosTransaction], through this session's core: the
  /// reading a review screen shows, kept so an Aptos or Movement key may then
  /// sign the message.
  String readAptosTransaction(List<int> message) =>
      _core.readAptosTransaction(message);

  /// [KeyCore.readSuiTransaction], through this session's core: the reading a
  /// review screen shows, kept so a Sui key may then sign its digest.
  String readSuiTransaction(List<int> message) =>
      _core.readSuiTransaction(message);

  /// [KeyCore.readAlgorandTransaction], through this session's core: the
  /// reading a review screen shows, kept so an Algorand key may then sign it.
  String readAlgorandTransaction(List<int> message) =>
      _core.readAlgorandTransaction(message);

  /// [KeyCore.readTezosOperation], through this session's core: the reading
  /// a review screen shows, kept so a Tezos key may then sign its digest.
  String readTezosOperation(List<int> forged) =>
      _core.readTezosOperation(forged);

  /// [KeyCore.readMultiversxTransaction], through this session's core: the
  /// reading a review screen shows, kept so a MultiversX key may then sign
  /// it.
  String readMultiversxTransaction(List<int> payload) =>
      _core.readMultiversxTransaction(payload);

  /// [payload] — a Polkadot Asset Hub extrinsic's signing payload, which its
  /// signature is over — as the core reads it for the review screen (O58)
  /// **for the Polkadot key at [path]** (`m/44'/354'/…`): that key's public
  /// half as `signer`, the destination, the amount, the era, the nonce, the
  /// tip, the runtime's versions, the genesis and the era's block, as the
  /// JSON `kc_polkadot_read_transaction` writes. Kept by the core with that
  /// key, so that one signature of exactly [payload] by it may be made, and
  /// by no other key. A payload the module never writes — another call, an
  /// immortal era, an asset paying the fee, a metadata hash, a compact not in
  /// its shortest form — is [KeyCoreRefusal.transaction]; a path not
  /// Polkadot's [KeyCoreRefusal.path]; an imported key's session
  /// [KeyCoreRefusal.kind].
  String readPolkadotTransaction(String path, List<int> payload) =>
      _readFor(_core._readPolkadotTransaction, path, payload);

  /// [boc] — a TON wallet v4R2 signing message as a bag of cells, whose
  /// root's representation hash a TON signature is over — as the core reads
  /// it for the review screen (O58) **for the TON key at [path]**
  /// (`m/44'/607'/…`): that key's public half as `publicKey`, the subwallet,
  /// the expiry, the seqno, every message and its body, and the hash the core
  /// takes, as the JSON `kc_ton_read_transfer` writes. Kept by the core with
  /// that key, so that one signature of exactly that hash by it may be made,
  /// and by no other key. A bag the module never writes is
  /// [KeyCoreRefusal.transaction]; a path not TON's [KeyCoreRefusal.path]; an
  /// imported key's session [KeyCoreRefusal.kind].
  String readTonTransfer(String path, List<int> boc) =>
      _readFor(_core._readTonTransfer, path, boc);

  /// [input] read by [entry] for the key at [path], through the protocol
  /// every reading shares: the length first, then the reading into a buffer
  /// that holds it.
  String _readFor(_ReadCardanoTransaction entry, String path, List<int> input) {
    final pathBytes = utf8.encode(path);
    final nativePath = _copyIn(pathBytes);
    final nativeInput = _copyIn(input);
    final length = calloc<Size>();
    try {
      final code = entry(_handle, nativePath, pathBytes.length, nativeInput,
          input.length, nullptr, 0, length);
      if (code != KeyCoreRefusal.buffer.code) _check(code);
      final needed = length.value;
      final out = calloc<Uint8>(needed == 0 ? 1 : needed);
      try {
        _check(entry(_handle, nativePath, pathBytes.length, nativeInput,
            input.length, out, needed, length));
        return utf8.decode(out.asTypedList(length.value));
      } finally {
        calloc.free(out);
      }
    } finally {
      calloc.free(length);
      _release(nativeInput, input.length);
      _release(nativePath, pathBytes.length);
    }
  }

  /// [body] — a Cardano transaction body's CBOR, whose BLAKE2b-256 every
  /// witness signs — as the core reads it for the review screen (O58), with
  /// the keys at [signers] that will sign it: the inputs, the outputs, the
  /// fee, the time to live, the hash and the signers' payment key hashes, as
  /// the JSON `kc_cardano_read_transaction` writes. **One witness per payment
  /// key**: two signers of one key hash are [KeyCoreRefusal.transaction] and
  /// nothing is kept (the owner's decision of 5 November 2026). Otherwise
  /// **kept for each signer**: each may then sign that hash once
  /// ([signCardano]), and no other key may. A body the module never writes
  /// is [KeyCoreRefusal.transaction].
  String readCardanoTransaction(List<int> body, List<String> signers) {
    final layout = BytesBuilder()
      ..add(_le16(signers.length));
    for (final path in signers) {
      final bytes = utf8.encode(path);
      layout
        ..add(_le16(bytes.length))
        ..add(bytes);
    }
    final signerBytes = layout.takeBytes();
    final nativeBody = _copyIn(body);
    final nativeSigners = _copyIn(signerBytes);
    final length = calloc<Size>();
    try {
      final code = _core._readCardanoTransaction(_handle, nativeBody,
          body.length, nativeSigners, signerBytes.length, nullptr, 0, length);
      if (code != KeyCoreRefusal.buffer.code) _check(code);
      final needed = length.value;
      final out = calloc<Uint8>(needed == 0 ? 1 : needed);
      try {
        _check(_core._readCardanoTransaction(_handle, nativeBody, body.length,
            nativeSigners, signerBytes.length, out, needed, length));
        return utf8.decode(out.asTypedList(length.value));
      } finally {
        calloc.free(out);
      }
    } finally {
      calloc.free(length);
      _release(nativeSigners, signerBytes.length);
      _release(nativeBody, body.length);
    }
  }

  /// A Maya deposit out of Cardano (19 November 2026), read and kept as
  /// [readCardanoTransaction] reads and keeps a send: [body] carries the
  /// auxiliary data's hash (its key 7), and [aux] — the auxiliary data — must
  /// hash to it and be exactly a CIP-20 message, `{674: {"msg": [text, …]}}`;
  /// the JSON `kc_cardano_read_deposit` writes carries `memo`, their join. Any
  /// other shape, or a hash that does not match, is
  /// [KeyCoreRefusal.transaction].
  String readCardanoDeposit(
      List<int> body, List<int> aux, List<String> signers) {
    final layout = BytesBuilder()
      ..add(_le16(signers.length));
    for (final path in signers) {
      final bytes = utf8.encode(path);
      layout
        ..add(_le16(bytes.length))
        ..add(bytes);
    }
    final signerBytes = layout.takeBytes();
    final nativeBody = _copyIn(body);
    final nativeAux = _copyIn(aux);
    final nativeSigners = _copyIn(signerBytes);
    final length = calloc<Size>();
    try {
      final code = _core._readCardanoDeposit(_handle, nativeBody, body.length,
          nativeAux, aux.length, nativeSigners, signerBytes.length, nullptr, 0,
          length);
      if (code != KeyCoreRefusal.buffer.code) _check(code);
      final needed = length.value;
      final out = calloc<Uint8>(needed == 0 ? 1 : needed);
      try {
        _check(_core._readCardanoDeposit(_handle, nativeBody, body.length,
            nativeAux, aux.length, nativeSigners, signerBytes.length, out,
            needed, length));
        return utf8.decode(out.asTypedList(length.value));
      } finally {
        calloc.free(out);
      }
    } finally {
      calloc.free(length);
      _release(nativeSigners, signerBytes.length);
      _release(nativeAux, aux.length);
      _release(nativeBody, body.length);
    }
  }

  static List<int> _le16(int value) => [value & 0xff, value >> 8 & 0xff];

  /// [KeyCore.readFilecoinMessage], through this session's core: the reading
  /// a review screen shows, kept so a Filecoin key may then sign its digest.
  String readFilecoinMessage(List<int> message) =>
      _core.readFilecoinMessage(message);

  /// [KeyCore.readIcpCall], through this session's core: the reading a
  /// review screen shows, kept so an ICP key may then sign its digest.
  String readIcpCall(List<int> content) => _core.readIcpCall(content);

  /// `r ‖ s`, 64 bytes, low `s`: the XRP key at [path]'s signature of [blob]
  /// — a payment's signing serialisation — over the SHA-512 half of `STX\0`
  /// and [blob], which the core takes itself. Only of a payment an unused
  /// reading of [readXrplTransaction] was of in every field but its
  /// `LastLedgerSequence`, which it must carry, once — or
  /// [KeyCoreRefusal.unshown] — and only by an XRP key: a phrase's at
  /// `m/44'/144'`, or one opened as [KeyCoreCurve.xrp] (O59).
  Uint8List signXrplTransaction(String path, List<int> blob) {
    final nativeBlob = _copyIn(blob);
    try {
      return _withPath(path, 64, secret: false, (p, pathLength, out) {
        return _core._xrplSign(
            _handle, p, pathLength, nativeBlob, blob.length, out, 64);
      });
    } finally {
      _release(nativeBlob, blob.length);
    }
  }

  /// A recoverable signature over [message] as an EVM personal message
  /// (EIP-191, version `E`) with the key at [path] — "sign what you see",
  /// step 2e. [message] is the bytes the review showed; the core puts the
  /// prefix and the length before them and takes the Keccak-256 itself.
  Secp256k1Signature signEvmPersonalMessage(String path, List<int> message) =>
      _signEvmMessage(_core._signPersonalMessage, path, message);

  /// A recoverable signature over EIP-712 typed data with the key at [path]
  /// — "sign what you see", step 2e. [json] is the document the review read,
  /// as JSON; the core reads it and computes `keccak256(0x19 0x01 ‖
  /// domainSeparator ‖ hashStruct(message))` itself. A document the app's
  /// validator would refuse, or one past its limits, is
  /// [KeyCoreRefusal.typedData]; one no screen was shown — no unused reading
  /// of [readEvmTypedData] for this key has its digest — is
  /// [KeyCoreRefusal.unshown] (2f-2, O54).
  Secp256k1Signature signEvmTypedData(String path, String json) =>
      _signEvmMessage(_core._signTypedData, path, utf8.encode(json));

  Secp256k1Signature _signEvmMessage(
      _SignEvmMessage entry, String path, List<int> data) {
    final nativeData = _copyIn(data);
    try {
      final out = _withPath(path, 65, secret: false, (p, pathLength, out) {
        return entry(_handle, p, pathLength, nativeData, data.length, out, 65);
      });
      return Secp256k1Signature._(
          out.sublist(0, 32), out.sublist(32, 64), out[64]);
    } finally {
      _release(nativeData, data.length);
    }
  }

  /// Every input of a Bitcoin, Litecoin, Dogecoin or Bitcoin Cash
  /// transaction signed — "sign what you see", step 2d — once the core has
  /// read [request] and found its transaction to be the one the app built.
  ///
  /// [request] is in the layout `src/lib.rs` documents for
  /// `kc_bitcoin_sign_transaction`, and names [inputs] inputs. Each answer is
  /// the sighash the core computed and the signature over it: `r ‖ s` (64
  /// bytes, low `s`, `r` ground low) for ECDSA, or a BIP-340 signature with
  /// BIP-86's tweak for a taproot key path. A transaction other than the one
  /// described is [KeyCoreRefusal.transaction]; one no screen was shown — no
  /// unused reading of [readBitcoinTransaction] was of this request — is
  /// [KeyCoreRefusal.unshown] (2f-3).
  List<({Uint8List sighash, Uint8List signature})> signBitcoinTransaction(
          List<int> request, int inputs) =>
      _signTransaction(_core._signBitcoinTransaction, request, inputs);

  /// [request] — in [signBitcoinTransaction]'s layout — held as the
  /// signature would hold it and read for the review screen ("the screen
  /// shows what the core read", 2f-3), as the JSON
  /// `kc_bitcoin_read_transaction` writes: the flavour, the txid, the inputs,
  /// the outputs with whether each is the wallet's change — the core's
  /// finding, by this session's keys — the sum spent and the fee. Kept by the
  /// core, so that one signature of exactly this request may be made. A
  /// transaction other than the one described is
  /// [KeyCoreRefusal.transaction].
  String readBitcoinTransaction(List<int> request) =>
      _readTransaction(_core._readBitcoinTransaction, request);

  /// Every input of a Kaspa send signed by BIP-340 (O58) once the core has
  /// read [request] — in the layout `src/lib.rs` documents for
  /// `kc_kaspa_sign_transaction`, naming [inputs] inputs — and found every
  /// input this session's key's own coin. Each answer is the sighash the core
  /// computed, BLAKE2b-256 keyed by `TransactionSigningHash`, and the
  /// signature over it. A send the module does not write is
  /// [KeyCoreRefusal.transaction]; one no screen was shown — no unused
  /// reading of [readKaspaTransaction] was of this request — is
  /// [KeyCoreRefusal.unshown].
  List<({Uint8List sighash, Uint8List signature})> signKaspaTransaction(
          List<int> request, int inputs) =>
      _signTransaction(_core._signKaspaTransaction, request, inputs);

  /// [request] — in [signKaspaTransaction]'s layout — held as the signature
  /// would hold it and read for the review screen, as the JSON
  /// `kc_kaspa_read_transaction` writes: the inputs, the outputs with the
  /// addresses the core spells and whether each is change — the core's
  /// finding, by this session's key — the sum sent, the sum spent, the fee
  /// and the sighashes. Kept by the core, so that one signature of exactly
  /// this request may be made. A send the module does not write is
  /// [KeyCoreRefusal.transaction].
  String readKaspaTransaction(List<int> request) =>
      _readTransaction(_core._readKaspaTransaction, request);

  /// Every input of a transparent Zcash send signed by ECDSA once the core
  /// has read [request] — in the layout `src/lib.rs` documents for
  /// `kc_zcash_sign_transaction`, naming [inputs] inputs — and found every
  /// input this session's key's own coin. Each answer is the ZIP-244
  /// signature digest the core computed under `SIGHASH_ALL` and the
  /// signature over it, `r` then `s`, low R and low s. A send the module does
  /// not write is [KeyCoreRefusal.transaction]; one no screen was shown — no
  /// unused reading of [readZcashTransaction] was of this request — is
  /// [KeyCoreRefusal.unshown].
  List<({Uint8List sighash, Uint8List signature})> signZcashTransaction(
          List<int> request, int inputs) =>
      _signTransaction(_core._signZcashTransaction, request, inputs);

  /// [request] — in [signZcashTransaction]'s layout — held as the signature
  /// would hold it and read for the review screen, as the JSON
  /// `kc_zcash_read_transaction` writes: the inputs, the outputs with the
  /// `t1`, `t3` or `tex1` addresses the core spells and whether each is
  /// change — the core's finding, by this session's key — the sum sent, the
  /// sum spent, the fee, the expiry height, the transaction id and the
  /// signature digests. Kept by the core, so that one signature of exactly
  /// this request may be made. A send the module does not write is
  /// [KeyCoreRefusal.transaction].
  String readZcashTransaction(List<int> request) =>
      _readTransaction(_core._readZcashTransaction, request);

  List<({Uint8List sighash, Uint8List signature})> _signTransaction(
      _SignBitcoinTransaction entry, List<int> request, int inputs) {
    final nativeRequest = _copyIn(request);
    final length = inputs * 96;
    final out = calloc<Uint8>(length == 0 ? 1 : length);
    try {
      _check(entry(_handle, nativeRequest, request.length, out, length));
      final bytes = Uint8List.fromList(out.asTypedList(length));
      return [
        for (var i = 0; i < inputs; i++)
          (
            sighash: bytes.sublist(i * 96, i * 96 + 32),
            signature: bytes.sublist(i * 96 + 32, i * 96 + 96),
          ),
      ];
    } finally {
      calloc.free(out);
      _release(nativeRequest, request.length);
    }
  }

  String _readTransaction(_ReadBitcoinTransaction entry, List<int> request) {
    final nativeRequest = _copyIn(request);
    final length = calloc<Size>();
    try {
      final code =
          entry(_handle, nativeRequest, request.length, nullptr, 0, length);
      if (code != KeyCoreRefusal.buffer.code) _check(code);
      final needed = length.value;
      final out = calloc<Uint8>(needed == 0 ? 1 : needed);
      try {
        _check(entry(_handle, nativeRequest, request.length, out, needed, length));
        return utf8.decode(out.asTypedList(length.value));
      } finally {
        calloc.free(out);
      }
    } finally {
      calloc.free(length);
      _release(nativeRequest, request.length);
    }
  }

  /// The 32-byte private key at [path], **for the export screens only**.
  ///
  /// The returned list is the caller's to overwrite when the screen closes;
  /// the native buffer it came through is overwritten here.
  Uint8List exportSecp256k1PrivateKey(String path) =>
      _withPath(path, 32, secret: true, (p, pathLength, out) {
        return _core._export(_handle, p, pathLength, out, 32);
      });

  /// The 32-byte ed25519 public key at [path], by SLIP-10 — the bare key,
  /// without the `00` `blockchain_utils` puts before its compressed form.
  /// Every level of [path] must be hardened.
  Uint8List ed25519PublicKey(String path) =>
      _withPath(path, 32, secret: false, (p, pathLength, out) {
        return _core._ed25519PublicKey(_handle, p, pathLength, out, 32);
      });

  /// An Ed25519 signature (64 bytes, RFC 8032) over [message] — the message
  /// itself, of any length, not a digest of it — with the key at [path].
  /// Ed25519 is deterministic: byte for byte what `blockchain_utils`'
  /// `Ed25519Signer` makes with the same key. **A Solana key** — the phrase's
  /// at `m/44'/501'`, or one opened as [KeyCoreCurve.solana] — signs only a
  /// message [KeyCore.readSolanaMessage] read for a screen, once, or
  /// [KeyCoreRefusal.unshown] (O58).
  Uint8List signEd25519(String path, List<int> message) {
    final nativeMessage = _copyIn(message);
    try {
      return _withPath(path, 64, secret: false, (p, pathLength, out) {
        return _core._ed25519Sign(
            _handle, p, pathLength, nativeMessage, message.length, out, 64);
      });
    } finally {
      _release(nativeMessage, message.length);
    }
  }

  /// The 32-byte ed25519 private key at [path] — SLIP-10's key, what every
  /// export format is made from — **for the export screens only**, as
  /// [exportSecp256k1PrivateKey] is.
  Uint8List exportEd25519PrivateKey(String path) =>
      _withPath(path, 32, secret: true, (p, pathLength, out) {
        return _core._ed25519Export(_handle, p, pathLength, out, 32);
      });

  /// The 32-byte Cardano public key at [path]: BIP32-Ed25519 from the Ledger
  /// scheme's master key, as `Cip1852.fromSeed(seed,
  /// Cip1852Coins.cardanoLedger)` derives it. Normal levels are allowed.
  Uint8List cardanoPublicKey(String path) =>
      _withPath(path, 32, secret: false, (p, pathLength, out) {
        return _core._cardanoPublicKey(_handle, p, pathLength, out, 32);
      });

  /// The 32-byte Cardano public key at [path] by **the Icarus scheme** — the
  /// master key Yoroi, Eternl and Daedalus build from the phrase's entropy
  /// (CIP-0003), as `Cip1852.fromSeed(entropy, Cip1852Coins.cardanoIcarus)`
  /// derives it — phase 6c. Normal levels are allowed. A public key and
  /// nothing else: no call signs or exports under Icarus. An imported key's
  /// session is [KeyCoreRefusal.kind].
  Uint8List cardanoIcarusPublicKey(String path) =>
      _withPath(path, 32, secret: false, (p, pathLength, out) {
        return _core._cardanoIcarusPublicKey(_handle, p, pathLength, out, 32);
      });

  /// A Cardano signature (64 bytes) over [message] — the message itself —
  /// with the extended key at [path]: byte for byte `CardanoSigner`'s, which
  /// signs every Cardano witness the app makes today. **A key at
  /// `m/1852'/1815'` signs only the 32-byte hash of a body
  /// [readCardanoTransaction] read with it among the signers**, once
  /// ([KeyCoreRefusal.unshown], O58).
  Uint8List signCardano(String path, List<int> message) {
    final nativeMessage = _copyIn(message);
    try {
      return _withPath(path, 64, secret: false, (p, pathLength, out) {
        return _core._cardanoSign(
            _handle, p, pathLength, nativeMessage, message.length, out, 64);
      });
    } finally {
      _release(nativeMessage, message.length);
    }
  }

  /// The 96 bytes of the Cardano node at [path] — the extended key `kL ‖ kR`
  /// and the chain code, what the export screen shows — **for the export
  /// screens only**.
  Uint8List exportCardanoPrivateKey(String path) =>
      _withPath(path, 96, secret: true, (p, pathLength, out) {
        return _core._cardanoExport(_handle, p, pathLength, out, 96);
      });

  /// The 32-byte Stark public key (`x`, big-endian) of the Starknet key at
  /// [path] — Argent's derivation: [path] is in the second tree
  /// (`m/44'/9004'/0'/0/{i}`), which the key at `m/44'/60'/0'/0/0` seeds, as
  /// the Starknet module's `ArgentAccount` derives it.
  Uint8List starknetPublicKey(String path) =>
      _withPath(path, 32, secret: false, (p, pathLength, out) {
        return _core._starknetPublicKey(_handle, p, pathLength, out, 32);
      });

  /// A Stark signature over the 32-byte big-endian [hash] (a felt below
  /// 2^251) with the key at [path]: `r` then `s`, 32 bytes each, big-endian
  /// — the `starknet` package's `starknetSign`, RFC 6979 nonce. **A key at
  /// `m/44'/9004'` signs only the hash of a transaction
  /// [readStarknetTransaction] read for it**, once ([KeyCoreRefusal.unshown],
  /// O58).
  Uint8List signStarknet(String path, List<int> hash) {
    final nativeHash = _copyIn(hash);
    try {
      return _withPath(path, 64, secret: false, (p, pathLength, out) {
        return _core._starknetSign(
            _handle, p, pathLength, nativeHash, hash.length, out, 64);
      });
    } finally {
      _release(nativeHash, hash.length);
    }
  }

  /// [transaction] — a v3 Starknet transaction's JSON body as the module
  /// sends it, unsigned — as the core reads it for the review screen (O58),
  /// held to the Stark key at [path]: the kind, the query flag, the network,
  /// the bounds and the most they cost, the transfer or the deployment, and
  /// the hash, which the core takes. **Kept with the key**, so that one
  /// signature of that hash by it may be made ([signStarknet]). A
  /// transaction the module never sends, or one not this key's, is
  /// [KeyCoreRefusal.transaction].
  String readStarknetTransaction(String path, List<int> transaction) {
    final pathBytes = utf8.encode(path);
    final nativePath = _copyIn(pathBytes);
    final nativeTransaction = _copyIn(transaction);
    final length = calloc<Size>();
    try {
      final code = _core._readStarknetTransaction(_handle, nativePath,
          pathBytes.length, nativeTransaction, transaction.length, nullptr, 0,
          length);
      if (code != KeyCoreRefusal.buffer.code) _check(code);
      final needed = length.value;
      final out = calloc<Uint8>(needed == 0 ? 1 : needed);
      try {
        _check(_core._readStarknetTransaction(_handle, nativePath,
            pathBytes.length, nativeTransaction, transaction.length, out,
            needed, length));
        return utf8.decode(out.asTypedList(length.value));
      } finally {
        calloc.free(out);
      }
    } finally {
      calloc.free(length);
      _release(nativeTransaction, transaction.length);
      _release(nativePath, pathBytes.length);
    }
  }

  /// The 32-byte ground Stark private key at [path], big-endian — **for the
  /// export screens only**.
  Uint8List exportStarknetPrivateKey(String path) =>
      _withPath(path, 32, secret: true, (p, pathLength, out) {
        return _core._starknetExport(_handle, p, pathLength, out, 32);
      });

  /// Whether [candidate] is the phrase this session was opened on — phase 6c,
  /// the question a split backup's restore asks of the open wallet.
  ///
  /// **The core compares the seeds, in constant time**, and keeps nothing of
  /// [candidate]; one bit comes back. [candidate] must be in the form the
  /// wallet stores a phrase — lower case, one space between words — or it is
  /// [KeyCoreRefusal.phrase]; normalising it is the caller's. An imported
  /// key's session is [KeyCoreRefusal.kind].
  ///
  /// Its UTF-8 bytes are overwritten here, on the Dart heap and in native
  /// memory, once the core has read them, as [KeyCore.open] overwrites its
  /// phrase's; the [String] itself is the caller's.
  bool matchesPhrase(String candidate) {
    final bytes = utf8.encode(candidate);
    final native = _copyIn(bytes);
    final out = calloc<Uint8>();
    try {
      _check(_core._matchesPhrase(_handle, native, bytes.length, out));
      return out.value == 1;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
      _release(native, bytes.length);
      calloc.free(out);
    }
  }

  /// Whether [other] holds the same phrase as this session — by their seeds,
  /// in constant time, in the core (phase 7b): "is this backup this wallet's",
  /// with no phrase on either side. A one-key session is
  /// [KeyCoreRefusal.kind].
  bool matchesSession(KeyCoreSession other) {
    final out = calloc<Uint8>();
    try {
      _check(_core._matchesSession(_handle, other._handle, out));
      return out.value == 1;
    } finally {
      calloc.free(out);
    }
  }

  /// How many words this session's phrase has: 12 or 24 (ABI 46). A one-key
  /// session is [KeyCoreRefusal.kind].
  @override
  int get wordCount {
    final out = calloc<Uint8>();
    try {
      _check(_core._wordCount(_handle, out));
      return out.value;
    } finally {
      calloc.free(out);
    }
  }

  /// Word [index] (from 0) of this session's phrase, drawn by the core from
  /// [sheet] in [rgba] (`0xRRGGBBAA`): an RGBA picture [GlyphSheet.pictureWidth]
  /// by [GlyphSheet.cellHeight] pixels, eight cells wide whatever the word —
  /// **the word never comes to this side as text** (ABI 46). The picture is the
  /// caller's to show and then to overwrite.
  @override
  Uint8List drawWord(int index, GlyphSheet sheet, int rgba) =>
      sheet._draw((glyphs, glyphsLength, out, outLength) => _core._drawWord(
          _handle, index, glyphs, glyphsLength, sheet.cellWidth,
          sheet.cellHeight, rgba, out, outLength));

  /// Word [index] as text — **only for a screen reader**, which cannot read
  /// [drawWord]'s picture (the owner's decision of 30 November 2026). Every
  /// other screen draws the word.
  @override
  String wordTextForScreenReader(int index) {
    const capacity = 16;
    final out = calloc<Uint8>(capacity);
    final length = calloc<Size>();
    try {
      _check(_core._wordText(_handle, index, out, capacity, length));
      return String.fromCharCodes(out.asTypedList(length.value));
    } finally {
      out.asTypedList(capacity).fillRange(0, capacity, 0);
      calloc.free(out);
      calloc.free(length);
    }
  }

  /// A quiz on this session's phrase, asked and checked in the core (ABI 46):
  /// three positions, four options each, and this side never learns which
  /// option is right. It outlives the session until [KeyCoreQuiz.close] or
  /// [KeyCore.closeAll].
  KeyCoreQuiz newQuiz() {
    final out = calloc<Uint64>();
    try {
      _check(_core._quizNew(_handle, out));
      return KeyCoreQuiz._(_core, out.value);
    } finally {
      calloc.free(out);
    }
  }

  /// This session's phrase sealed under [key] (the vault's 32-byte key) as
  /// the wallet stores a phrase — the record [KeyCore.openSealed] opens —
  /// phase 7b: the vault's record of a wallet a split backup gave back in the
  /// core, made there, so the phrase is never a string on this side. The
  /// record is ciphertext and the caller's; the native buffer is cleared.
  /// A one-key session is [KeyCoreRefusal.kind].
  Uint8List sealPhrase(Uint8List key) {
    const capacity = 256;
    final nativeKey = _copyIn(key);
    final out = calloc<Uint8>(capacity);
    final length = calloc<Size>();
    try {
      _check(_core._sealPhrase(_handle, nativeKey, key.length, out, capacity, length));
      return Uint8List.fromList(out.asTypedList(length.value));
    } finally {
      _release(nativeKey, key.length);
      out.asTypedList(capacity).fillRange(0, capacity, 0);
      calloc.free(out);
      calloc.free(length);
    }
  }

  /// The key this one-key session holds, sealed under [key] (the account's
  /// 32-byte key) as the wallet stores an imported key — the record
  /// [KeyCore.openSealedKey] opens at the next unlock (ABI 50, 8c-3): made
  /// in the core, so a key read from a [KeyCoreEntry] reaches the vault
  /// without ever being bytes on this side. The record is ciphertext and the
  /// caller's; the native buffer is cleared. A phrase's session is
  /// [KeyCoreRefusal.kind].
  Uint8List sealKey(Uint8List key) {
    const capacity = 60;
    final nativeKey = _copyIn(key);
    final out = calloc<Uint8>(capacity);
    final length = calloc<Size>();
    try {
      _check(_core._sealKey(_handle, nativeKey, key.length, out, capacity, length));
      return Uint8List.fromList(out.asTypedList(length.value));
    } finally {
      _release(nativeKey, key.length);
      out.asTypedList(capacity).fillRange(0, capacity, 0);
      calloc.free(out);
      calloc.free(length);
    }
  }

  /// A split backup of this session's phrase, made and sealed in the core —
  /// phase 7a (`docs/RUST_KEY_CORE_DESIGN.md#phase-7`).
  ///
  /// [count] SLIP-39 shares of the phrase's entropy, [threshold] of which
  /// restore it, each sealed under [password] — its NFC UTF-8 bytes, which
  /// are overwritten here once the core has read them — as `SealedShare`
  /// version 4 seals one, with [labels] (`bid`, `at`, and Argon2id's `m`,
  /// `t`, `p`) as JSON. The answer is the core's JSON: per share `set`,
  /// `g`, `m`, `t`, `salt`, `ct`, and — for the share at [paperIndex] alone —
  /// under `paper`, the number the core keeps its words under (ABI 47): a
  /// person writes them down from [KeyCore.paperShare]'s drawing, and no
  /// share's words are in the JSON. The native buffer it came through is
  /// overwritten here; the returned [String] is the caller's.
  ///
  /// Argon2id at the app's numbers takes a while for each share: call it off
  /// the main isolate ([KeyCore.borrow] there).
  String slip39Backup({
    required int threshold,
    required int count,
    int? paperIndex,
    required List<int> password,
    required String labels,
  }) {
    const capacity = 64 * 1024;
    final labelBytes = utf8.encode(labels);
    final nativePassword = _copyIn(password);
    final nativeLabels = _copyIn(labelBytes);
    final out = calloc<Uint8>(capacity);
    final length = calloc<Size>();
    try {
      _check(_core._slip39Backup(_handle, threshold, count, paperIndex ?? 255,
          nativePassword, password.length, nativeLabels, labelBytes.length,
          out, capacity, length));
      return utf8.decode(out.asTypedList(length.value));
    } finally {
      password.fillRange(0, password.length, 0);
      _release(nativePassword, password.length);
      _release(nativeLabels, labelBytes.length);
      out.asTypedList(capacity).fillRange(0, capacity, 0);
      calloc.free(out);
      calloc.free(length);
    }
  }

  /// Whether the sealed bodies in [shares] (a JSON list, as the stores hold
  /// them) and the paper share the core keeps under [paper] (its number,
  /// [KeyCorePaper.number]; ABI 47) give back this session's phrase from
  /// every set of [threshold], opened under [password] in the core — the
  /// check a backup owes a person before it tells them they are safe
  /// (phase 7a). One bit comes back; nothing opened leaves the core.
  /// [password]'s bytes are overwritten here. A closed paper share is
  /// [KeyCoreRefusal.handle].
  bool slip39Check({
    required String shares,
    int? paper,
    required int threshold,
    required List<int> password,
  }) {
    final shareBytes = utf8.encode(shares);
    final nativeShares = _copyIn(shareBytes);
    final nativePassword = _copyIn(password);
    final out = calloc<Uint8>();
    try {
      _check(_core._slip39Check(_handle, nativeShares, shareBytes.length,
          paper ?? 0, threshold, nativePassword, password.length, out));
      return out.value == 1;
    } finally {
      password.fillRange(0, password.length, 0);
      _release(nativePassword, password.length);
      _release(nativeShares, shareBytes.length);
      calloc.free(out);
    }
  }

  /// Closes the session: the core overwrites its seed with zeros and frees it.
  ///
  /// A session [KeyCore.closeAll] already closed is closed; that is not an
  /// error here. Anything asked of a closed session is
  /// [KeyCoreRefusal.handle]. A [KeyCore.borrow]ed session closes nothing.
  void close() {
    if (_borrowed) return;
    final code = _core._close(_handle);
    if (code != 0 && code != KeyCoreRefusal.handle.code) _check(code);
  }

  Uint8List _withPath(
    String path,
    int outLength,
    int Function(Pointer<Uint8> path, int pathLength, Pointer<Uint8> out) call, {
    required bool secret,
  }) {
    final pathBytes = utf8.encode(path);
    final nativePath = _copyIn(pathBytes);
    final out = calloc<Uint8>(outLength);
    try {
      _check(call(nativePath, pathBytes.length, out));
      return Uint8List.fromList(out.asTypedList(outLength));
    } finally {
      _release(nativePath, pathBytes.length);
      if (secret) {
        _release(out, outLength);
      } else {
        calloc.free(out);
      }
    }
  }
}

void _check(int code) {
  if (code != 0) throw KeyCoreException.fromCode(code);
}

/// [bytes] in native memory, for [_release].
Pointer<Uint8> _copyIn(List<int> bytes) {
  final native = calloc<Uint8>(bytes.isEmpty ? 1 : bytes.length);
  native.asTypedList(bytes.length).setAll(0, bytes);
  return native;
}

/// Writes zeros over [length] bytes at [native], then frees it.
void _release(Pointer<Uint8> native, int length) {
  native.asTypedList(length).fillRange(0, length, 0);
  calloc.free(native);
}

/// The characters a [GlyphSheet] holds glyphs for, in order.
enum GlyphAlphabet {
  /// The twenty-six lowercase letters `a` to `z`: a word of either list.
  lowercase(0x61, 26),

  /// ASCII's ninety-four printable characters but the space, `!` to `~`: a
  /// private key's text, typed into a [KeyCoreWordList.key] entry (ABI 50).
  printable(0x21, 94);

  const GlyphAlphabet(this.first, this.length);

  /// The first character's code.
  final int first;

  /// How many glyphs, the codes from [first] on.
  final int length;
}

/// The characters of [alphabet] — by default the twenty-six lowercase
/// letters `a` to `z` — each a [cellWidth] by [cellHeight] cell of coverage
/// bytes (0–255, row by row), in order: drawn by the app in its own font, and
/// public. What [DrawnWords.drawWord] and [KeyCoreQuiz.drawOption] lay a
/// word's letters out of (ABI 46), and since ABI 50 what a key entry's text
/// is drawn from ([GlyphAlphabet.printable]); the core refuses a sheet of
/// the other alphabet.
final class GlyphSheet {
  GlyphSheet(this.glyphs,
      {required this.cellWidth,
      required this.cellHeight,
      this.alphabet = GlyphAlphabet.lowercase})
      : assert(glyphs.length == alphabet.length * cellWidth * cellHeight);

  final Uint8List glyphs;
  final int cellWidth;
  final int cellHeight;
  final GlyphAlphabet alphabet;

  /// A picture's width: eight cells, the longest word on the list.
  int get pictureWidth => 8 * cellWidth;

  /// A picture's length in bytes, RGBA.
  int get pictureLength => pictureWidth * cellHeight * 4;

  Uint8List _draw(
      int Function(Pointer<Uint8>, int, Pointer<Uint8>, int) call) {
    final nativeGlyphs = calloc<Uint8>(glyphs.length);
    nativeGlyphs.asTypedList(glyphs.length).setAll(0, glyphs);
    final out = calloc<Uint8>(pictureLength);
    try {
      _check(call(nativeGlyphs, glyphs.length, out, pictureLength));
      return Uint8List.fromList(out.asTypedList(pictureLength));
    } finally {
      // The picture is a word in pixels: the native copy goes now, the
      // returned one when the caller has shown it.
      out.asTypedList(pictureLength).fillRange(0, pictureLength, 0);
      calloc.free(out);
      calloc.free(nativeGlyphs);
    }
  }
}

/// A quiz on a phrase, asked and checked in the core (ABI 46): three
/// questions, four options each, drawn as [KeyCoreSession.drawWord] draws.
final class KeyCoreQuiz {
  KeyCoreQuiz._(this._core, this._id);

  final KeyCore _core;
  final int _id;

  /// Questions in a quiz, and options in each.
  static const int questions = 3;
  static const int options = 4;

  /// The position (from 0) question [question] asks about. Public: the screen
  /// says "word 5".
  int position(int question) {
    final out = calloc<Uint8>();
    try {
      _check(_core._quizPosition(_id, question, out));
      return out.value;
    } finally {
      calloc.free(out);
    }
  }

  /// Option [option] of question [question], drawn from [sheet] in [rgba].
  Uint8List drawOption(int question, int option, GlyphSheet sheet, int rgba) =>
      sheet._draw((glyphs, glyphsLength, out, outLength) => _core._quizDrawOption(
          _id, question, option, glyphs, glyphsLength, sheet.cellWidth,
          sheet.cellHeight, rgba, out, outLength));

  /// Whether [picks] — one option number per question — are all right.
  /// Nothing says which one was not.
  bool check(List<int> picks) {
    final native = calloc<Uint8>(picks.length);
    final out = calloc<Uint8>();
    try {
      native.asTypedList(picks.length).setAll(0, picks);
      _check(_core._quizCheck(_id, native, picks.length, out));
      return out.value == 1;
    } finally {
      calloc.free(native);
      calloc.free(out);
    }
  }

  /// Closes the quiz, erasing it in the core.
  void close() => _check(_core._quizClose(_id));
}

/// A split backup's paper share, kept in the core under [number] from the
/// moment [KeyCoreSession.slip39Backup] made it (ABI 47): drawn word by word,
/// spelled only for a screen reader, and compared there with what a person
/// types back or a clipboard holds — **its words never come to this side as
/// text** otherwise. It outlives the session that made it until [close] or
/// [KeyCore.closeAll].
final class KeyCorePaper implements DrawnWords {
  KeyCorePaper._(this._core, this.number);

  final KeyCore _core;

  /// The number the core keeps it under — what crosses to another isolate
  /// ([KeyCoreSession.slip39Check]).
  final int number;

  /// How many words: 20 for a 12-word phrase's share, 33 for a 24-word one.
  @override
  int get wordCount {
    final out = calloc<Uint8>();
    try {
      _check(_core._paperWordCount(number, out));
      return out.value;
    } finally {
      calloc.free(out);
    }
  }

  @override
  Uint8List drawWord(int index, GlyphSheet sheet, int rgba) =>
      sheet._draw((glyphs, glyphsLength, out, outLength) => _core._paperDrawWord(
          number, index, glyphs, glyphsLength, sheet.cellWidth,
          sheet.cellHeight, rgba, out, outLength));

  @override
  String wordTextForScreenReader(int index) {
    const capacity = 16;
    final out = calloc<Uint8>(capacity);
    final length = calloc<Size>();
    try {
      _check(_core._paperWordText(number, index, out, capacity, length));
      return String.fromCharCodes(out.asTypedList(length.value));
    } finally {
      out.asTypedList(capacity).fillRange(0, capacity, 0);
      calloc.free(out);
      calloc.free(length);
    }
  }

  /// Whether [typed] is this share — case and spacing folded, order and
  /// spelling kept, the whole share compared in the core, and nothing said of
  /// which word differs. The native copy of [typed] is overwritten here.
  bool matches(String typed) => _compare(typed, 0);

  /// Whether [text] holds this share anywhere, folded as [matches] folds —
  /// whether a clipboard is holding it, before it is cleared.
  bool heldIn(String text) => _compare(text, 1);

  /// Whether what the SLIP-39 [entry] holds is this share — [matches], with
  /// the words typed back on the app's own keyboard (ABI 49, 8c-2): **neither
  /// side comes to this side as text**. The entry is left as it is; a
  /// phrase's entry is [KeyCoreRefusal.kind].
  bool matchesEntry(KeyCoreEntry entry) {
    final out = calloc<Uint8>();
    try {
      _check(_core._paperCompareEntry(number, entry.number, out));
      return out.value == 1;
    } finally {
      calloc.free(out);
    }
  }

  bool _compare(String text, int within) {
    final bytes = utf8.encode(text);
    final native = _copyIn(bytes);
    final out = calloc<Uint8>();
    try {
      _check(_core._paperCompare(number, native, bytes.length, within, out));
      return out.value == 1;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
      _release(native, bytes.length);
      calloc.free(out);
    }
  }

  /// Closes the share, erasing its words in the core. One [KeyCore.closeAll]
  /// already closed is closed; that is not an error here.
  void close() {
    final code = _core._paperClose(number);
    if (code != 0 && code != KeyCoreRefusal.handle.code) _check(code);
  }
}

/// What a person types for a phrase or a share, kept in the core (ABI 48,
/// step 3 of the owner's plan of 30 November 2026). The app's own keyboard
/// sends it one key at a time ([key]) or a paste whole ([paste]); what comes
/// back is what is already on the glass — how many words, which are not on
/// the list, pictures of each word and of the list's words that begin as the
/// one being typed does — and the words as text only for a screen reader.
///
/// A phrase's entry opens its session in the core ([open]): the phrase never
/// crosses to this side as text.
///
/// **A private key's entry** ([KeyCoreWordList.key], ABI 50, 8c-3) takes any
/// printable ASCII character but the space, up to 320; a paste drops white
/// space wherever it is. Its [length] is shown as dots, its "words" are the
/// text eight characters at a time, and [openKey] reads it as a key in the
/// core: neither the text nor the key's bytes cross to this side.
final class KeyCoreEntry implements DrawnWords {
  KeyCoreEntry._(this._core, this.number);

  final KeyCore _core;

  /// The number the core keeps it under.
  final int number;

  /// The key that finishes the word being typed.
  static const int space = 0x20;

  /// The key that takes back a letter, or the space after the last word.
  static const int backspace = 0x08;

  /// Adds one key: a letter `a`–`z` as its code, [space] or [backspace]; in a
  /// key's entry, any code from `!` to `~` or [backspace], and [space]
  /// changes nothing. False when the core refuses it — a ninth letter in a
  /// word, a word past the list's most, a key's 321st character, any other
  /// code — and nothing changed.
  bool key(int code) => _accepted(_core._entryKey(number, code));

  /// Replaces what is typed with [text], pasted: case and white space folded
  /// in the core. False when [text] is not words — a digit, a mark, a letter
  /// outside ASCII, a word or a count past the limits — and nothing changed.
  /// The copies made here are overwritten; [text] itself, a [String], is the
  /// caller's, as the platform's clipboard handed it over.
  bool paste(String text) {
    final bytes = utf8.encode(text);
    final native = _copyIn(bytes);
    try {
      return _accepted(_core._entryPaste(number, native, bytes.length));
    } finally {
      bytes.fillRange(0, bytes.length, 0);
      _release(native, bytes.length);
    }
  }

  /// Erases everything typed; the entry stays open, empty.
  void clear() => _check(_core._entryClear(number));

  /// How many bytes the entry holds: a key's characters, shown as dots and
  /// counted for a screen reader (ABI 50).
  int get length {
    final out = calloc<Uint16>();
    try {
      _check(_core._entryLength(number, out));
      return out.value;
    } finally {
      calloc.free(out);
    }
  }

  /// How many words, the one being typed among them.
  @override
  int get wordCount => _counts().$1;

  /// How many of the list's words begin as the one being typed does, at most
  /// four; none until a letter is typed, or when the last word is finished.
  int get suggestionCount => _counts().$2;

  (int, int) _counts() {
    final count = calloc<Uint8>();
    final suggestions = calloc<Uint8>();
    try {
      _check(_core._entryCounts(number, count, suggestions));
      return (count.value, suggestions.value);
    } finally {
      calloc.free(count);
      calloc.free(suggestions);
    }
  }

  /// What word [index] (from 0) is.
  KeyCoreWordState wordState(int index) {
    final out = calloc<Uint8>();
    try {
      _check(_core._entryWordState(number, index, out));
      return switch (out.value) {
        0 => KeyCoreWordState.typing,
        1 => KeyCoreWordState.onList,
        2 => KeyCoreWordState.notOnList,
        _ => throw const KeyCoreException(KeyCoreRefusal.internal),
      };
    } finally {
      calloc.free(out);
    }
  }

  /// Word [index] as typed — on the list or not, whole or begun — drawn as
  /// [DrawnWords.drawWord] draws.
  @override
  Uint8List drawWord(int index, GlyphSheet sheet, int rgba) =>
      _draw(0, index, sheet, rgba);

  /// Suggestion [index] (below [suggestionCount]), drawn the same way.
  Uint8List drawSuggestion(int index, GlyphSheet sheet, int rgba) =>
      _draw(1, index, sheet, rgba);

  Uint8List _draw(int which, int index, GlyphSheet sheet, int rgba) =>
      sheet._draw((glyphs, glyphsLength, out, outLength) => _core._entryDraw(
          number, which, index, glyphs, glyphsLength, sheet.cellWidth,
          sheet.cellHeight, rgba, out, outLength));

  @override
  String wordTextForScreenReader(int index) => _text(0, index);

  /// Suggestion [index] as text — **only for a screen reader**, as
  /// [wordTextForScreenReader] is.
  String suggestionTextForScreenReader(int index) => _text(1, index);

  String _text(int which, int index) {
    const capacity = 16;
    final out = calloc<Uint8>(capacity);
    final length = calloc<Size>();
    try {
      _check(_core._entryText(number, which, index, out, capacity, length));
      return String.fromCharCodes(out.asTypedList(length.value));
    } finally {
      out.asTypedList(capacity).fillRange(0, capacity, 0);
      calloc.free(out);
      calloc.free(length);
    }
  }

  /// Puts suggestion [index] in place of the word being typed, and finishes
  /// it. False when there is no such suggestion, and nothing changed.
  bool takeSuggestion(int index) =>
      _accepted(_core._entryTakeSuggestion(number, index));

  /// Opens a session on the recovery phrase typed, in the core. Words that
  /// are not a phrase are [KeyCoreRefusal.phrase] — which, the caller reads
  /// from [wordCount] and [wordState]; a share's entry is
  /// [KeyCoreRefusal.kind]. The entry stays open for the caller to [close].
  KeyCoreSession open() {
    final out = calloc<Uint64>();
    try {
      _check(_core._entryOpen(number, out));
      return KeyCoreSession._(_core, out.value);
    } finally {
      calloc.free(out);
    }
  }

  /// The share a SLIP-39 entry holds, read in the core (checksum and padding
  /// first): its fields, never its value (ABI 49, 8c-2). Null when the words
  /// are not a share — which words are off the list, and how many there are,
  /// the caller reads from [wordState] and [wordCount]; a phrase's entry is
  /// [KeyCoreRefusal.kind]. The entry is left as it is.
  KeyCoreShareFields? share() {
    const length = 9;
    final out = calloc<Uint8>(length);
    try {
      final code = _core._entryShare(number, out, length);
      if (code == KeyCoreRefusal.share.code) return null;
      _check(code);
      final f = out.asTypedList(length);
      return KeyCoreShareFields._(
        identifier: f[0] << 8 | f[1],
        extendable: f[2] == 1,
        iterationExponent: f[3],
        groupIndex: f[4],
        groupThreshold: f[5],
        groupCount: f[6],
        memberIndex: f[7],
        memberThreshold: f[8],
      );
    } finally {
      calloc.free(out);
    }
  }

  /// Reads the private key a key's entry holds as [form] and opens a one-key
  /// session on it for [curve], in the core (ABI 50, 8c-3): neither the text
  /// nor the key's bytes cross to this side. The session and, for a Bitcoin
  /// key, the facts of its form come back.
  ///
  /// Text that is not a key in [form] is [KeyCoreKeyTextRefused], with why;
  /// a key out of the curve's range, [KeyCoreRefusal.key]; a word entry,
  /// [KeyCoreRefusal.kind]; a form [curve] does not take — hex on EVM and
  /// TRON, a keypair on Solana, a WIF on Zcash, Bitcoin's forms on Bitcoin —
  /// [KeyCoreRefusal.argument]. The entry stays open for the caller to
  /// [close].
  KeyCoreTypedKey openKey(KeyCoreKeyForm form, KeyCoreCurve curve) {
    const detailLength = 4;
    final handle = calloc<Uint64>();
    final detail = calloc<Uint8>(detailLength);
    try {
      final code = _core._entryOpenKey(
          number, form.code, curve.code, handle, detail, detailLength);
      final d = detail.asTypedList(detailLength);
      if (code == KeyCoreRefusal.keyText.code) {
        throw KeyCoreKeyTextRefused(KeyCoreKeyProblem.values.firstWhere(
            (p) => p.code == d[0],
            orElse: () => throw const KeyCoreException(KeyCoreRefusal.internal)));
      }
      _check(code);
      final session = KeyCoreSession._(_core, handle.value);
      if (d[1] > 1 || d[2] > 3 || d[3] > 2) {
        session.close();
        throw const KeyCoreException(KeyCoreRefusal.internal);
      }
      return KeyCoreTypedKey._(
        session: session,
        compressed: d[1] == 1,
        stated: d[2] == 0 ? null : KeyCoreStatedType.values[d[2] - 1],
        encoding: KeyCoreKeyEncoding.values[d[3]],
      );
    } finally {
      calloc.free(handle);
      calloc.free(detail);
    }
  }

  /// Closes the entry, erasing what it held. One [KeyCore.closeAll] already
  /// closed is closed; that is not an error here.
  void close() {
    final code = _core._entryClose(number);
    if (code != 0 && code != KeyCoreRefusal.handle.code) _check(code);
  }

  /// True for [code] 0, false for [KeyCoreRefusal.argument] — a key or a
  /// paste the core refused, changing nothing; anything else throws.
  static bool _accepted(int code) {
    if (code == KeyCoreRefusal.argument.code) return false;
    _check(code);
    return true;
  }
}
