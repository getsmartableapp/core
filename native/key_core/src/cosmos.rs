//! A Cosmos SDK transaction read in the core for its review screen — "the
//! screen shows what the core read" for the seven Cosmos zones, after step 2f
//! of `docs/RUST_KEY_CORE_DESIGN.md` (the owner's decisions O52 and O58).
//!
//! A `SIGN_MODE_DIRECT` signature is over the SHA-256 of a `SignDoc`: the
//! transaction's body and auth info as bytes, the chain id and the account
//! number. The core reads the `SignDoc` whole, in the wire format the app's
//! `CosmosTx` writes and `src/tron.rs` reads — varint and length-delimited
//! fields only, every varint in its shortest form — and refuses what no
//! transaction of this wallet carries: an extension option, a tip, an
//! unordered or timed-out body by time, a signer of several keys, a field any of
//! these messages does not name, or one of their singular fields twice. It
//! returns the chain, the account number, every message — a bank `MsgSend`
//! decoded — the memo, the timeout height, each signer's key, mode and
//! sequence, and the fee.
//!
//! **THORChain's own two messages, since 18 November 2026** (the owner: RUNE
//! in the wallet). Its bank send is switched off (`default_send_enabled:
//! false`, read from its node that day), so a transfer is `types.MsgSend` —
//! the addresses as their 20 bytes — and a swap is `types.MsgDeposit`, coins of
//! THORChain's own `Asset` with the memo the protocol acts on. Both are decoded
//! on `thorchain-1`, where the addresses are written `thor1…`. A reading
//! names an address under the prefix of the chain the document is for, and
//! no other.
//!
//! **Osmosis's cross-chain sale, since 20 November 2026** (the owner: Osmosis
//! "like THORChain", our fee in the same transaction). One Osmosis transaction
//! of three messages: our fee, a bank `MsgSend`; the swap, the pool manager's
//! `MsgSwapExactAmountOut` — decoded on `osmosis-1` alone — its route hop by
//! hop from the input side, the most it may take in and the exact coin it gives
//! out; and that coin's way home, an ICS-20 `MsgTransfer` — decoded on any
//! chain, as a bank send is — its port, channel, coin, sender, receiver,
//! timeout and memo. Both held to real transactions read off Osmosis that day.
//!
//! **Nothing secret passes through this file**: it reads before any key is
//! asked, and what it returns is a reading or a digest.

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::Refusal;
use crate::tron::{Field, bytes_at, fields, hex, varint_at};

fn refused<T>() -> Result<T, Refusal> {
    Err(Refusal::Transaction)
}

const MSG_SEND: &str = "/cosmos.bank.v1beta1.MsgSend";
const THOR_MSG_SEND: &str = "/types.MsgSend";
const THOR_MSG_DEPOSIT: &str = "/types.MsgDeposit";
const OSMOSIS_SWAP_OUT: &str = "/osmosis.poolmanager.v1beta1.MsgSwapExactAmountOut";
const IBC_TRANSFER: &str = "/ibc.applications.transfer.v1.MsgTransfer";

/// The chain whose pool manager's swap is decoded (20 November 2026).
const OSMOSIS: &str = "osmosis-1";

/// The chain whose `types.*` messages are decoded, and its prefix:
/// THORChain's send and deposit.
const THORCHAIN: (&str, &str) = ("thorchain-1", "thor");

/// BIP-173 bech32 of [data] under [hrp].
fn bech32(hrp: &str, data: &[u8]) -> String {
    use crate::zcash::{BECH32, bech32_polymod};
    let mut words = Vec::new();
    let (mut accumulator, mut bits) = (0u32, 0u32);
    for byte in data {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            words.push(((accumulator >> bits) & 31) as u8);
        }
        accumulator &= (1 << bits) - 1;
    }
    if bits > 0 {
        words.push(((accumulator << (5 - bits)) & 31) as u8);
    }
    let mut values: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|c| c & 31));
    values.extend_from_slice(&words);
    values.extend_from_slice(&[0; 6]);
    let checksum = bech32_polymod(&values) ^ 1;
    let mut out = format!("{hrp}1");
    for word in words.iter().copied().chain((0..6).map(|i| ((checksum >> (5 * (5 - i))) & 31) as u8)) {
        out.push(char::from(BECH32[usize::from(word)]));
    }
    out
}

/// An account address of 20 bytes, written under [hrp]; anything else None.
fn account(hrp: &str, bytes: &[u8]) -> Option<String> {
    (bytes.len() == 20).then(|| bech32(hrp, bytes))
}

/// `types.MsgSend`: 20-byte addresses and bank coins.
fn thor_send(hrp: &str, value: &[u8]) -> Option<Value> {
    let (one, many) = split(value, &[1, 2], &[3]).ok()??;
    let from = account(hrp, bytes_at(&one, 1).ok()??)?;
    let to = account(hrp, bytes_at(&one, 2).ok()??)?;
    let amount: Vec<Value> =
        elements(&many, 3).ok()?.into_iter().map(coin).collect::<Result<_, _>>().ok()?;
    let mut out = Map::new();
    out.insert("kind".into(), Value::from("thorchainSend"));
    out.insert("from".into(), Value::from(from));
    out.insert("to".into(), Value::from(to));
    out.insert("amount".into(), Value::Array(amount));
    Some(Value::Object(out))
}

/// `common.Coin`: its `Asset` written `CHAIN.SYMBOL` with what kind it is, the
/// amount and the decimals where set.
fn thor_coin(bytes: &[u8]) -> Option<Value> {
    let (coin, _) = split(bytes, &[1, 2, 3], &[]).ok()??;
    let (asset, _) = split(bytes_at(&coin, 1).ok()??, &[1, 2, 3, 4, 5, 6], &[]).ok()??;
    let chain = text(bytes_at(&asset, 1).ok()?.unwrap_or(&[])).ok()?;
    let symbol = text(bytes_at(&asset, 2).ok()?.unwrap_or(&[])).ok()?;
    let ticker = text(bytes_at(&asset, 3).ok()?.unwrap_or(&[])).ok()?;
    let flag = |n| varint_at(&asset, n).ok().map(|v| v.unwrap_or(0) != 0);
    let mut out = Map::new();
    out.insert("asset".into(), Value::from(format!("{chain}.{symbol}")));
    out.insert("ticker".into(), Value::from(ticker));
    out.insert("synth".into(), Value::from(flag(4)?));
    out.insert("trade".into(), Value::from(flag(5)?));
    out.insert("secured".into(), Value::from(flag(6)?));
    out.insert("amount".into(), Value::from(text(bytes_at(&coin, 2).ok()?.unwrap_or(&[])).ok()?));
    out.insert(
        "decimals".into(),
        varint_at(&coin, 3).ok()?.map_or(Value::Null, |d| Value::from(d.to_string())),
    );
    Some(Value::Object(out))
}

/// `types.MsgDeposit`: its coins, the memo and the signer. A `salt` — which no
/// deposit of this wallet writes — leaves it undecoded.
fn thor_deposit(hrp: &str, value: &[u8]) -> Option<Value> {
    let (one, many) = split(value, &[2, 3], &[1]).ok()??;
    let coins: Vec<Value> =
        elements(&many, 1).ok()?.into_iter().map(thor_coin).collect::<Option<_>>()?;
    let memo = text(bytes_at(&one, 2).ok()?.unwrap_or(&[])).ok()?;
    let signer = account(hrp, bytes_at(&one, 3).ok()??)?;
    let mut out = Map::new();
    out.insert("kind".into(), Value::from("thorchainDeposit"));
    out.insert("coins".into(), Value::Array(coins));
    out.insert("memo".into(), Value::from(memo));
    out.insert("signer".into(), Value::from(signer));
    Some(Value::Object(out))
}
/// `osmosis.poolmanager.v1beta1.MsgSwapExactAmountOut`: its sender, its route
/// hop by hop from the input side — each pool and the denomination it takes
/// in — the most it may take in and the exact coin it gives out. A route of no
/// hops, or a field the message does not name, leaves it undecoded.
fn osmosis_swap_out(value: &[u8]) -> Option<Value> {
    let (one, many) = split(value, &[1, 3, 4], &[2]).ok()??;
    let sender = text(bytes_at(&one, 1).ok()??).ok()?;
    let routes: Vec<Value> = elements(&many, 2)
        .ok()?
        .into_iter()
        .map(|hop| {
            let (hop, _) = split(hop, &[1, 2], &[]).ok()??;
            let pool = varint_at(&hop, 1).ok()??;
            let denom = text(bytes_at(&hop, 2).ok()??).ok()?;
            Some(serde_json::json!({"poolId": pool.to_string(), "tokenInDenom": denom}))
        })
        .collect::<Option<_>>()?;
    if routes.is_empty() {
        return None;
    }
    let most_in = text(bytes_at(&one, 3).ok()??).ok()?;
    let out = coin(bytes_at(&one, 4).ok()??).ok()?;
    let mut read = Map::new();
    read.insert("kind".into(), Value::from("osmosisSwapExactAmountOut"));
    read.insert("sender".into(), Value::from(sender));
    read.insert("routes".into(), Value::Array(routes));
    read.insert("tokenInMaxAmount".into(), Value::from(most_in));
    read.insert("tokenOut".into(), out);
    Some(Value::Object(read))
}

/// `ibc.applications.transfer.v1.MsgTransfer`: its port, channel and coin, the
/// sender and the receiver, the timeout by height (where set) and by time, and
/// the memo. A field the message does not name leaves it undecoded.
fn ibc_transfer(value: &[u8]) -> Option<Value> {
    let (one, _) = split(value, &[1, 2, 3, 4, 5, 6, 7, 8], &[]).ok()??;
    let string = |n| -> Option<&str> { text(bytes_at(&one, n).ok()?.unwrap_or(&[])).ok() };
    let token = coin(bytes_at(&one, 3).ok()??).ok()?;
    let height = match bytes_at(&one, 6).ok()? {
        None => Value::Null,
        Some(h) => {
            let (h, _) = split(h, &[1, 2], &[]).ok()??;
            serde_json::json!({
                "revisionNumber": varint_at(&h, 1).ok()?.unwrap_or(0).to_string(),
                "revisionHeight": varint_at(&h, 2).ok()?.unwrap_or(0).to_string(),
            })
        }
    };
    let mut read = Map::new();
    read.insert("kind".into(), Value::from("ibcTransfer"));
    read.insert("sourcePort".into(), Value::from(string(1)?));
    read.insert("sourceChannel".into(), Value::from(string(2)?));
    read.insert("token".into(), token);
    read.insert("sender".into(), Value::from(string(4)?));
    read.insert("receiver".into(), Value::from(string(5)?));
    read.insert("timeoutHeight".into(), height);
    read.insert(
        "timeoutTimestamp".into(),
        Value::from(varint_at(&one, 7).ok()?.unwrap_or(0).to_string()),
    );
    read.insert("memo".into(), Value::from(string(8)?));
    Some(Value::Object(read))
}

const SECP256K1_KEY: &str = "/cosmos.crypto.secp256k1.PubKey";

/// [message]'s fields by number: [singular] each once, [repeated] in order.
/// A number in neither, or a singular one twice, is None.
#[allow(clippy::type_complexity)]
fn split<'a>(
    message: &'a [u8],
    singular: &[u64],
    repeated: &[u64],
) -> Result<Option<(BTreeMap<u64, Field<'a>>, BTreeMap<u64, Vec<Field<'a>>>)>, Refusal> {
    let mut one = BTreeMap::new();
    let mut many: BTreeMap<u64, Vec<Field<'a>>> = BTreeMap::new();
    for (number, field) in fields(message)? {
        if repeated.contains(&number) {
            many.entry(number).or_default().push(field);
        } else if !singular.contains(&number) || one.insert(number, field).is_some() {
            return Ok(None);
        }
    }
    Ok(Some((one, many)))
}

/// [split], where a field outside the message is a refusal.
#[allow(clippy::type_complexity)]
fn strict<'a>(
    message: &'a [u8],
    singular: &[u64],
    repeated: &[u64],
) -> Result<(BTreeMap<u64, Field<'a>>, BTreeMap<u64, Vec<Field<'a>>>), Refusal> {
    split(message, singular, repeated)?.ok_or(Refusal::Transaction)
}

/// A protobuf `string`: UTF-8, or a refusal.
fn text(bytes: &[u8]) -> Result<&str, Refusal> {
    std::str::from_utf8(bytes).map_err(|_| Refusal::Transaction)
}

/// The elements of repeated field [number], each a message's bytes.
fn elements<'a>(many: &BTreeMap<u64, Vec<Field<'a>>>, number: u64) -> Result<Vec<&'a [u8]>, Refusal> {
    many.get(&number)
        .map(|list| {
            list.iter()
                .map(|f| match f {
                    Field::Bytes(b) => Ok(*b),
                    Field::Varint(_) => refused(),
                })
                .collect()
        })
        .unwrap_or_else(|| Ok(Vec::new()))
}

/// `cosmos.base.v1beta1.Coin`: its denomination and amount.
fn coin(bytes: &[u8]) -> Result<Value, Refusal> {
    let (one, _) = strict(bytes, &[1, 2], &[])?;
    let mut out = Map::new();
    out.insert("denom".into(), Value::from(text(bytes_at(&one, 1)?.unwrap_or(&[]))?));
    out.insert("amount".into(), Value::from(text(bytes_at(&one, 2)?.unwrap_or(&[]))?));
    Ok(Value::Object(out))
}

/// A message's `Any`, and what it does where it is a bank `MsgSend` whose
/// every field is one a send names.
fn message(bytes: &[u8], chain: Option<&str>) -> Result<Value, Refusal> {
    let (any, _) = strict(bytes, &[1, 2], &[])?;
    let url = text(bytes_at(&any, 1)?.unwrap_or(&[]))?;
    let value = bytes_at(&any, 2)?.unwrap_or(&[]);
    let mut out = Map::new();
    out.insert("typeUrl".into(), Value::from(url));
    out.insert("value".into(), Value::from(hex(value)));
    let thor = (chain == Some(THORCHAIN.0)).then_some(THORCHAIN.1);
    let decoded = match (url, thor) {
        (MSG_SEND, _) => send(value),
        (IBC_TRANSFER, _) => ibc_transfer(value),
        (OSMOSIS_SWAP_OUT, _) if chain == Some(OSMOSIS) => osmosis_swap_out(value),
        (THOR_MSG_SEND, Some(hrp)) => thor_send(hrp, value),
        (THOR_MSG_DEPOSIT, Some(hrp)) => thor_deposit(hrp, value),
        _ => None,
    };
    out.insert("decoded".into(), decoded.unwrap_or(Value::Null));
    Ok(Value::Object(out))
}

fn send(value: &[u8]) -> Option<Value> {
    let (one, many) = split(value, &[1, 2], &[3]).ok()??;
    let from = text(bytes_at(&one, 1).ok()?.unwrap_or(&[])).ok()?;
    let to = text(bytes_at(&one, 2).ok()?.unwrap_or(&[])).ok()?;
    let amount: Vec<Value> = elements(&many, 3)
        .ok()?
        .into_iter()
        .map(coin)
        .collect::<Result<_, _>>()
        .ok()?;
    let mut out = Map::new();
    out.insert("kind".into(), Value::from("send"));
    out.insert("from".into(), Value::from(from));
    out.insert("to".into(), Value::from(to));
    out.insert("amount".into(), Value::Array(amount));
    Some(Value::Object(out))
}

/// `cosmos.tx.v1beta1.SignerInfo`: its key, its single sign mode and its
/// sequence. The mode of a signer of several keys is refused.
fn signer(bytes: &[u8]) -> Result<Value, Refusal> {
    let (one, _) = strict(bytes, &[1, 2, 3], &[])?;
    let mut out = Map::new();
    match bytes_at(&one, 1)? {
        None => {
            out.insert("publicKeyType".into(), Value::Null);
            out.insert("publicKey".into(), Value::Null);
        }
        Some(any) => {
            let (any, _) = strict(any, &[1, 2], &[])?;
            let url = text(bytes_at(&any, 1)?.unwrap_or(&[]))?;
            let value = bytes_at(&any, 2)?.unwrap_or(&[]);
            out.insert("publicKeyType".into(), Value::from(url));
            let key = if url == SECP256K1_KEY {
                let (key, _) = strict(value, &[1], &[])?;
                hex(bytes_at(&key, 1)?.unwrap_or(&[]))
            } else {
                hex(value)
            };
            out.insert("publicKey".into(), Value::from(key));
        }
    }
    let mode = match bytes_at(&one, 2)? {
        None => 0,
        Some(info) => {
            let (info, _) = strict(info, &[1], &[])?;
            match bytes_at(&info, 1)? {
                None => 0,
                Some(single) => {
                    let (single, _) = strict(single, &[1], &[])?;
                    varint_at(&single, 1)?.unwrap_or(0)
                }
            }
        }
    };
    out.insert("signMode".into(), Value::from(mode.to_string()));
    out.insert("sequence".into(), Value::from(varint_at(&one, 3)?.unwrap_or(0).to_string()));
    Ok(Value::Object(out))
}

/// `cosmos.tx.v1beta1.Fee`: its coins, gas limit, payer and granter.
fn fee(bytes: &[u8]) -> Result<Value, Refusal> {
    let (one, many) = strict(bytes, &[2, 3, 4], &[1])?;
    let mut out = Map::new();
    let amount: Vec<Value> = elements(&many, 1)?.into_iter().map(coin).collect::<Result<_, _>>()?;
    out.insert("amount".into(), Value::Array(amount));
    out.insert("gasLimit".into(), Value::from(varint_at(&one, 2)?.unwrap_or(0).to_string()));
    for (name, number) in [("payer", 3), ("granter", 4)] {
        let value = match bytes_at(&one, number)? {
            None => Value::Null,
            Some(b) => Value::from(text(b)?),
        };
        out.insert(name.into(), value);
    }
    Ok(Value::Object(out))
}

/// [sign_doc] — a `SignDoc`, the bytes whose SHA-256 a `SIGN_MODE_DIRECT`
/// signature is over — read for a review screen. Bytes the app's reader
/// refuses, or a field no transaction of this wallet carries, is
/// [`Refusal::Transaction`].
pub(crate) fn reading(sign_doc: &[u8]) -> Result<Value, Refusal> {
    let (doc, _) = strict(sign_doc, &[1, 2, 3, 4], &[])?;
    let body = bytes_at(&doc, 1)?.unwrap_or(&[]);
    let auth = bytes_at(&doc, 2)?.unwrap_or(&[]);
    let chain_id = match bytes_at(&doc, 3)? {
        None => None,
        Some(b) => Some(text(b)?),
    };
    let chain = chain_id.map_or(Value::Null, Value::from);

    // TxBody: the messages, the memo, a timeout height — and none of the
    // extension options, `unordered` or `timeout_timestamp`.
    let (body_one, body_many) = strict(body, &[2, 3], &[1])?;
    let messages: Vec<Value> =
        elements(&body_many, 1)?.into_iter().map(|m| message(m, chain_id)).collect::<Result<_, _>>()?;
    let memo = text(bytes_at(&body_one, 2)?.unwrap_or(&[]))?;
    let timeout = varint_at(&body_one, 3)?;

    // AuthInfo: the signers and the fee — and no tip.
    let (auth_one, auth_many) = strict(auth, &[2], &[1])?;
    let signers: Vec<Value> =
        elements(&auth_many, 1)?.into_iter().map(signer).collect::<Result<_, _>>()?;
    let fee = match bytes_at(&auth_one, 2)? {
        None => Value::Null,
        Some(b) => fee(b)?,
    };

    let mut read = Map::new();
    read.insert("chainId".into(), chain);
    read.insert(
        "accountNumber".into(),
        Value::from(varint_at(&doc, 4)?.unwrap_or(0).to_string()),
    );
    read.insert("messages".into(), Value::Array(messages));
    read.insert("memo".into(), Value::from(memo));
    read.insert(
        "timeoutHeight".into(),
        timeout.map_or(Value::Null, |t| Value::from(t.to_string())),
    );
    read.insert("signers".into(), Value::Array(signers));
    read.insert("fee".into(), fee);
    Ok(Value::Object(read))
}

/// The SHA-256 of [sign_doc]: the digest a Cosmos zone's key signs — kept for
/// a screen given its reading.
pub(crate) fn sign_doc_id(sign_doc: &[u8]) -> [u8; 32] {
    Sha256::digest(sign_doc).into()
}
