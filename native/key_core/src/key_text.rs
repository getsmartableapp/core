//! A private key as a person types or pastes it, read here (8c-3) — step 3 of
//! the owner's plan of 30 November 2026, for imported keys.
//!
//! **The text never leaves the core.** It is typed on the app's own keyboard
//! into a key entry (`crate::entry`, [`crate::entry::List::Key`]), and read
//! here in the form the network's wallets export it in; the 32 bytes it
//! holds become a one-key session, and the app learns the session's number,
//! the form's facts a screen shows anyway (a Bitcoin key's compression and
//! stated type), or why the text is not a key. Until 8c-3 these forms were
//! read in Dart, and the text and the bytes were Dart's.
//!
//! **Each form is the Dart parser it replaces, rule for rule**, refusals in
//! the same order — `lib/core/bitcoin_imported_key.dart`'s
//! `ImportedBitcoinKey.parse`, the TRON, Solana and Zcash modules'
//! `parseImportedKey` and the provider's EVM check — and a differential test
//! in the app holds the two to the same verdicts over a corpus. The one
//! difference is the entry's: white space never reaches it (a paste drops
//! it), where Dart trimmed it from the ends and refused it inside.
//!
//! **What is constant-time and what is not.** Hex digits are read without a
//! branch on them, and a keypair's stated public key is compared in constant
//! time. Base58 is decoded by `bs58`, and the forms are told apart by their
//! shape, neither written to be constant-time: the text is read once, on this
//! phone, when the person imports it. Every buffer that held the key is
//! erased when dropped, and the stack the call used is written over by
//! `guarded`, as for every call.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::keys;

/// Sixty-four hex digits, `0x` or `0X` before them or not: an EVM or a TRON
/// key, as MetaMask and TronLink export it.
pub(crate) const FORM_HEX: u8 = 1;
/// A Solana keypair — the secret's 32 bytes and the public key's 32 — as
/// Phantom, Solflare and Backpack export it in Base58, as a keypair file's
/// JSON list of 64 numbers, or as 128 hex digits.
pub(crate) const FORM_SOLANA: u8 = 2;
/// A compressed WIF with the version byte `0x80`: a Zcash transparent key,
/// as `zcashd` and the wallets after it export one.
pub(crate) const FORM_WIF: u8 = 3;
/// A Bitcoin key in the forms the wallets this one knows export it in: a WIF,
/// compressed or not, Electrum's `type:WIF` and its 3.0 version bytes.
pub(crate) const FORM_BITCOIN: u8 = 4;

/// Why a text is not a key in the form asked for — the app's
/// `ImportedKeyProblem` and `BitcoinKeyProblem`, one code each. A key whose
/// scalar is out of the curve's range is none of these: the session refuses
/// it, as `Refusal::Key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Problem {
    /// Not a key in any form this network's wallets export.
    NotThisFormat = 1,
    /// A Solana keypair whose public half is not its secret's.
    KeypairMismatch = 2,
    /// Bitcoin: nothing a wallet exports a key as.
    NotAKey = 10,
    /// Bitcoin: a key of the test network.
    TestNetwork = 11,
    /// Bitcoin: a WIF of another coin.
    NotBitcoin = 12,
    /// Bitcoin: a descriptor, an unknown prefix or compression flag.
    UnknownForm = 13,
    /// Bitcoin: a key stated for a script — P2SH, P2WSH.
    Script = 14,
    /// Bitcoin: an uncompressed key stated for SegWit, which has none.
    SegwitNeedsCompressed = 15,
    /// Bitcoin: a BIP-38 encrypted key.
    Encrypted = 16,
    /// Bitcoin: a Casascius mini key.
    MiniKey = 17,
    /// Bitcoin: bare hex, which states nothing of its compression.
    BareHex = 18,
    /// Bitcoin: an extended key, private or public.
    ExtendedKey = 19,
    /// Bitcoin: an address, not a key.
    Address = 20,
}

/// A Bitcoin key's address type, as the text states it: 0 none, 1 Legacy, 2
/// wrapped SegWit, 3 native SegWit — the app's `BitcoinScriptType` or null.
pub(crate) const STATED_NONE: u8 = 0;
pub(crate) const STATED_LEGACY: u8 = 1;
pub(crate) const STATED_NESTED: u8 = 2;
pub(crate) const STATED_NATIVE: u8 = 3;

/// How a Bitcoin key's text states its type: 0 not at all, 1 Electrum's
/// prefix, 2 Electrum 3.0's version byte — the app's `BitcoinKeyEncoding`.
pub(crate) const ENCODING_PLAIN: u8 = 0;
pub(crate) const ENCODING_PREFIX: u8 = 1;
pub(crate) const ENCODING_VERSION_BYTE: u8 = 2;

/// What a text read as a key holds: the 32 bytes of the key, erased when
/// dropped, and for a Bitcoin key the facts of its form.
pub(crate) struct Read {
    pub(crate) secret: Zeroizing<[u8; 32]>,
    /// 1 when the key's public key is the 33-byte form; a Bitcoin key's.
    pub(crate) compressed: u8,
    /// One of the `STATED_` codes; a Bitcoin key's.
    pub(crate) stated: u8,
    /// One of the `ENCODING_` codes; a Bitcoin key's.
    pub(crate) encoding: u8,
}

impl Read {
    fn key(secret: Zeroizing<[u8; 32]>) -> Self {
        Read { secret, compressed: 0, stated: STATED_NONE, encoding: ENCODING_PLAIN }
    }
}

/// The most bytes Base58 of a key entry decodes to: an entry holds at most
/// [`crate::entry::MAX_KEY_TEXT`] characters, each worth under six bits.
const DECODED: usize = 256;

/// Reads [text] — a key entry's, printable ASCII without white space — as a
/// key in [form]. An unknown form is not a problem of the text's: the caller
/// refuses it before asking.
pub(crate) fn read(form: u8, text: &[u8]) -> Result<Read, Problem> {
    match form {
        FORM_HEX => hex_scalar(text).map(Read::key),
        FORM_SOLANA => solana_keypair(text).map(Read::key),
        FORM_WIF => zcash_wif(text).map(Read::key),
        FORM_BITCOIN => bitcoin(text),
        _ => Err(Problem::NotThisFormat),
    }
}

// --- Hex ---------------------------------------------------------------------

/// The value of hex digit [c] and 1, or 0 and 0 for anything else — computed
/// without a branch on [c], as the digits are the key's.
pub(crate) fn nibble(c: u8) -> (u8, u8) {
    let c = u16::from(c);
    // 1 when lo <= c <= hi: both differences wrap past the top bit exactly
    // then.
    let within = |lo: u16, hi: u16| ((lo.wrapping_sub(1).wrapping_sub(c)) & c.wrapping_sub(hi + 1)) >> 15;
    let digit = within(b'0' as u16, b'9' as u16);
    let lower = within(b'a' as u16, b'f' as u16);
    let upper = within(b'A' as u16, b'F' as u16);
    let value = (0u16.wrapping_sub(digit) & c.wrapping_sub(b'0' as u16))
        | (0u16.wrapping_sub(lower) & c.wrapping_sub(b'a' as u16 - 10))
        | (0u16.wrapping_sub(upper) & c.wrapping_sub(b'A' as u16 - 10));
    ((value & 0x0f) as u8, (digit | lower | upper) as u8)
}

/// [digits] (twice [out]'s length) as bytes into [out]; false when any is not
/// a hex digit, which is told only once every digit is read.
fn hex_into(digits: &[u8], out: &mut [u8]) -> bool {
    if digits.len() != out.len() * 2 {
        return false;
    }
    let mut valid = 1u8;
    for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        let (high, high_ok) = nibble(pair[0]);
        let (low, low_ok) = nibble(pair[1]);
        *byte = (high << 4) | low;
        valid &= high_ok & low_ok;
    }
    valid == 1
}

/// The provider's EVM check and the TRON module's: `0x` or `0X` and 64 hex
/// digits, or the 64 digits alone.
fn hex_scalar(text: &[u8]) -> Result<Zeroizing<[u8; 32]>, Problem> {
    let digits = text
        .strip_prefix(b"0x")
        .or_else(|| text.strip_prefix(b"0X"))
        .unwrap_or(text);
    let mut secret = Zeroizing::new([0u8; 32]);
    if !hex_into(digits, &mut secret[..]) {
        return Err(Problem::NotThisFormat);
    }
    Ok(secret)
}

// --- Solana ------------------------------------------------------------------

/// The Solana module's: a JSON list of 64 numbers 0–255 when the text begins
/// with `[`, else 128 hex digits, else Base58 of 64 bytes. The first half is
/// the secret, the second the public key it states — which must be the
/// secret's ([`Problem::KeypairMismatch`]), compared in constant time.
fn solana_keypair(text: &[u8]) -> Result<Zeroizing<[u8; 32]>, Problem> {
    let mut pair = Zeroizing::new([0u8; 64]);
    if text.first() == Some(&b'[') {
        json_bytes(text, &mut pair).ok_or(Problem::NotThisFormat)?;
    } else if text.len() == 128 && text.iter().all(u8::is_ascii_hexdigit) {
        // The shape is the text's length and alphabet, as the Dart regex's;
        // the digits are read without a branch on them.
        if !hex_into(text, &mut pair[..]) {
            return Err(Problem::NotThisFormat);
        }
    } else {
        let mut decoded = Zeroizing::new([0u8; DECODED]);
        let len = bs58::decode(text).onto(&mut decoded[..]).map_err(|_| Problem::NotThisFormat)?;
        if len != 64 {
            return Err(Problem::NotThisFormat);
        }
        pair.copy_from_slice(&decoded[..64]);
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&pair[..32]);
    let derived = keys::ed25519_public_key(&keys::ed25519_key(&secret));
    if !bool::from(derived.ct_eq(&pair[32..])) {
        return Err(Problem::KeypairMismatch);
    }
    Ok(secret)
}

/// `[` n (`,` n)* `]` into [out]: exactly 64 numbers, each a JSON integer
/// from 0 to 255 — no fraction, no exponent, no leading zero, and no sign
/// but the one `-0` (`jsonDecode` reads it as the integer 0, and the range
/// check passes it) — as `jsonDecode` and the module's `cast<int>` and range
/// check take them.
fn json_bytes(text: &[u8], out: &mut [u8; 64]) -> Option<()> {
    let inner = text.strip_prefix(b"[")?.strip_suffix(b"]")?;
    let mut count = 0usize;
    for part in inner.split(|&b| b == b',') {
        let slot = out.get_mut(count)?;
        *slot = json_byte(part)?;
        count += 1;
    }
    (count == 64).then_some(())
}

fn json_byte(part: &[u8]) -> Option<u8> {
    match part {
        [b'0'] | [b'-', b'0'] => Some(0),
        [] | [b'0', ..] => None,
        _ if part.len() <= 3 && part.iter().all(u8::is_ascii_digit) => {
            let value = part.iter().fold(0u16, |v, &d| v * 10 + u16::from(d - b'0'));
            u8::try_from(value).ok()
        }
        _ => None,
    }
}

// --- WIF ---------------------------------------------------------------------

/// Base58Check of [text] onto [out], its payload's length returned — the
/// checksum checked and left out — or None for text that is not Base58Check.
fn base58check(text: &[u8], out: &mut [u8; DECODED]) -> Option<usize> {
    bs58::decode(text).with_check(None).onto(&mut out[..]).ok()
}

/// The Zcash module's: Base58Check of 34 bytes, `0x80`, the secret, `0x01`.
fn zcash_wif(text: &[u8]) -> Result<Zeroizing<[u8; 32]>, Problem> {
    let mut payload = Zeroizing::new([0u8; DECODED]);
    let len = base58check(text, &mut payload).ok_or(Problem::NotThisFormat)?;
    if len != 34 || payload[0] != 0x80 || payload[33] != 0x01 {
        return Err(Problem::NotThisFormat);
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&payload[1..33]);
    Ok(secret)
}

// --- Bitcoin -----------------------------------------------------------------

/// `ImportedBitcoinKey.parse`, rule for rule and refusal for refusal, in its
/// order. The secret's range is the session's to refuse.
fn bitcoin(text: &[u8]) -> Result<Read, Problem> {
    if text.is_empty() {
        return Err(Problem::NotAKey);
    }
    if text.contains(&b'(') {
        // A descriptor: `wpkh(…)`, `pkh(…)`.
        return Err(Problem::UnknownForm);
    }

    // Electrum's `type:WIF`, the form every Electrum since 3.1 exports.
    let mut stated = STATED_NONE;
    let mut encoding = ENCODING_PLAIN;
    let mut body = text;
    if let Some(colon) = text.iter().position(|&b| b == b':') {
        body = &text[colon + 1..];
        encoding = ENCODING_PREFIX;
        stated = match &text[..colon] {
            b"p2pkh" => STATED_LEGACY,
            b"p2wpkh-p2sh" => STATED_NESTED,
            b"p2wpkh" => STATED_NATIVE,
            b"p2sh" | b"p2wsh" | b"p2wsh-p2sh" => return Err(Problem::Script),
            _ => return Err(Problem::UnknownForm),
        };
    }

    let hex = body.strip_prefix(b"0x").unwrap_or(body);
    if hex.len() == 64 && hex.iter().all(u8::is_ascii_hexdigit) {
        return Err(Problem::BareHex);
    }
    let starts = |prefix: &[u8]| {
        body.len() >= prefix.len() && body[..prefix.len()].eq_ignore_ascii_case(prefix)
    };
    if starts(b"bc1") || starts(b"tb1") || starts(b"bcrt1") {
        return Err(Problem::Address);
    }
    if is_mini_key(body) {
        return Err(Problem::MiniKey);
    }

    let mut payload = Zeroizing::new([0u8; DECODED]);
    let len = base58check(body, &mut payload).ok_or(Problem::NotAKey)?;
    match len {
        // A version byte and a 20-byte hash: a `1…` or `3…` address.
        21 => return Err(Problem::Address),
        39 if payload[0] == 0x01 && (payload[1] == 0x42 || payload[1] == 0x43) => {
            return Err(Problem::Encrypted);
        }
        // BIP-32's serialisation, private or public.
        78 => return Err(Problem::ExtendedKey),
        33 | 34 => {}
        _ => return Err(Problem::NotAKey),
    }

    let version = payload[0];
    if stated != STATED_NONE {
        // Electrum's rule: with a prefix, the version byte is the plain one.
        if version == 0xEF {
            return Err(Problem::TestNetwork);
        }
        if version != 0x80 {
            return Err(Problem::NotBitcoin);
        }
    } else {
        match version {
            0x80 => {}
            0x81 => {
                stated = STATED_NATIVE;
                encoding = ENCODING_VERSION_BYTE;
            }
            0x82 => {
                stated = STATED_NESTED;
                encoding = ENCODING_VERSION_BYTE;
            }
            0x85..=0x87 => return Err(Problem::Script),
            0xEF => return Err(Problem::TestNetwork),
            _ => return Err(Problem::NotBitcoin),
        }
    }

    let compressed = match len {
        33 => 0,
        // BIP-178's 0x10, 0x11 and 0x12 are refused here, and anything else
        // in the place of the compression flag.
        _ if payload[33] == 0x01 => 1,
        _ => return Err(Problem::UnknownForm),
    };
    if compressed == 0 && (stated == STATED_NATIVE || stated == STATED_NESTED) {
        return Err(Problem::SegwitNeedsCompressed);
    }

    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&payload[1..33]);
    Ok(Read { secret, compressed, stated, encoding })
}

/// Electrum's test for a Casascius mini key: twenty or more Base58
/// characters starting with `S`, whose SHA-256 with a `?` appended begins
/// with a zero byte.
fn is_mini_key(text: &[u8]) -> bool {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if text.len() < 20 || text[0] != b'S' || !text.iter().all(|c| ALPHABET.contains(c)) {
        return false;
    }
    let mut hash = Sha256::new();
    hash.update(text);
    hash.update(b"?");
    hash.finalize()[0] == 0
}
