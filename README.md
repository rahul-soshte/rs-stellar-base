# Stellar Base Library

![Crates.io](https://img.shields.io/crates/v/stellar-baselib)
![Crates.io](https://img.shields.io/crates/l/stellar-baselib)
![Crates.io](https://img.shields.io/crates/d/stellar-baselib)

A library that offers a comprehensive set of functions for reading, writing, hashing, and signing primitive XDR constructs utilized in the Stellar network. it provides a nice abstraction for building and signing transactions

**This project is currently production and is compatible with Protocol 30 and you can use it for buidling and signing transactions that involve interacting with Soroban and also supports all stellar classic operations.**

## Quickstart

Add this to your Cargo.toml:

```toml
[dependencies]
stellar-baselib = "0.8.0"
```

And this to your code:

```rust
use stellar_baselib::*;
```

## Envelope parsing migration (0.8.0)

This is an intentional breaking change for **0.8.0**, not a `0.7.x` patch.
See [MIGRATION.md](MIGRATION.md) for before/after examples, field-type changes,
builder defaults and release considerations.

`Transaction::from_xdr_envelope` now returns
`Result<ParsedTransaction, TransactionError>` instead of `Transaction`. It accepts
V0, V1 and fee-bump envelopes, and returns an error for invalid base64/XDR rather
than panicking.

```rust
use stellar_baselib::transaction::{ParsedTransaction, Transaction, TransactionBehavior};

# fn read(xdr: &str, network: &str) -> Result<(), Box<dyn std::error::Error>> {
match Transaction::from_xdr_envelope(xdr, network)? {
    ParsedTransaction::Transaction(tx) => println!("Fee: {}", tx.fee),
    ParsedTransaction::FeeBump(tx) => {
        println!("Outer fee: {}", tx.envelope().tx.fee);
        let inner = tx.inner_transaction();
        println!("Inner fee: {}", inner.fee);
    }
}
# Ok(())
# }
```

Callers that only accept ordinary transactions can use
`Transaction::from_xdr_envelope(xdr, network)?.into_transaction()?`; fee bumps
then produce `TransactionError::UnexpectedFeeBump`, rather than being silently
unwrapped. Fee-bump parsing preserves the complete signed XDR envelope.

Parsed V2 preconditions now retain sequence age as `Option<u64>` and extra signers
as `Option<Vec<xdr::SignerKey>>`, matching their protocol types. Minimum sequence
numbers are decimal strings, consistent with the transaction sequence field.

`ParsedTransaction::to_envelope()` handles every parsed variant without discarding
the outer fee bump. V0 serialization is constructed directly, and V1 serialization
preserves V2 preconditions (including an all-zero V2 discriminant), muxed accounts,
Soroban data, memos and signatures.

For mutable ordinary transactions, `try_to_envelope()`, `try_signature_base()` and
`try_hash()` return typed `TransactionError`s for invalid fields or exceeded XDR
bounds. Existing `to_envelope()` calls keep their boxed-error signature and now
return errors instead of panicking. Legacy infallible `signature_base()`/`hash()`
still panic on invalid mutable fields; use the `try_` alternatives for fallible
conversion. V0 conversion refuses unsupported muxed sources, V2 preconditions or
Soroban data rather than silently dropping them.

Builders now leave unused V2-only fields as `None`, instead of placeholder
`Some(0)`/empty values. Setting one of those fields explicitly selects V2;
newly built transactions otherwise retain their existing None/Time encoding.

## Fee-bump construction and signing (0.8.0)

`FeeBumpTransaction::new(fee_source, base_fee, inner_envelope, network, network_base_fee)`
wraps a signed V0 or V1 envelope without changing its signatures. V0 is normalized
to V1. The fee source may be a G-address or M-address and can differ from the
inner transaction source. Nested fee bumps are refused.

Both `base_fee` and `network_base_fee` are `i64` values in **stroops per operation**.
`base_fee` is the caller's maximum inclusion-fee bid.
`network_base_fee` is the current ledger minimum,
supplied by the caller because this crate does not perform network I/O.
The constructor validates the bid, then calculates the **total** stored in XDR:

```text
n = inner operation count
r = declared Soroban resource fee (zero for classic transactions)
minimum base_fee = max(network_base_fee, ceil(max(inner.fee - r, 0) / n))
total fee = base_fee * (n + 1) + r
```

An insufficient bid returns `FeeBumpError::InsufficientFee { fee, minimum }`,
where both fields are **per-operation** values. For one classic inner operation,
a bid of 100 produces a total of 200; a bid of 99 fails when the network minimum
is 100. Soroban resource fees are added once, not multiplied by the operation
count. If two inner operations offer 201 stroops, the minimum integer bid is 101
and the resulting total is 303.
Arithmetic overflow and invalid fee sources/inner structures also return typed
errors. Soroban rules target the current Protocol 23+ behavior: the outer
transaction can pay resource fees exceeding the inner transaction's `u32` fee.
Resource estimates and other network-state-dependent validity checks remain the
caller's responsibility. Meeting this minimum does not guarantee surge inclusion
or meet the separate 10x fee-rate requirement to replace a queued transaction.

```rust
use stellar_baselib::{
    account::{Account, AccountBehavior},
    asset::{Asset, AssetBehavior},
    fee_bump_transaction::FeeBumpTransaction,
    keypair::{Keypair, KeypairBehavior},
    network::{NetworkPassphrase, Networks},
    operation::Operation,
    transaction::TransactionBehavior,
    transaction_builder::{TransactionBuilder, TransactionBuilderBehavior},
};

# fn example() -> Result<(), Box<dyn std::error::Error>> {
// Test-only keys; real accounts must already exist and have sufficient balance.
let source_key = Keypair::from_raw_ed25519_seed(&[1; 32])?;
let payer = Keypair::from_raw_ed25519_seed(&[2; 32])?;
let mut source = Account::new(&source_key.public_key(), "0")?;
let mut inner = TransactionBuilder::new(&mut source, Networks::testnet(), None)
    .fee(100_u32)
    .add_operation(Operation::new().payment(&payer.public_key(), &Asset::native(), 1)?)
    .set_timeout(300)?
    .build();
inner.sign(&[source_key]);
let mut bump = FeeBumpTransaction::new(
    &payer.public_key(), 100, inner.to_envelope()?, Networks::testnet(), 100,
)?;
bump.sign(&[payer])?;
let signed_envelope = bump.to_envelope();
let outer_hash = bump.hash()?;
let inner_hash = bump.inner_hash()?;
# Ok(())
# }
```

`sign` adds only outer signatures and is atomic on failure (including a public-only
key or more than twenty signatures). Hashes are computed from their respective
network-specific signature payloads, not from the signed envelope bytes.
Both `inner_envelope()` and `inner_transaction().try_to_envelope()` preserve the
signed inner transaction. Submission is provided by `soroban-client` 0.8.0;
this base crate does not perform network I/O.

## Protocol Compatibility

| `stellar-baselib` version | Stellar Protocol Number | `stellar-xdr` | `stellar-strkey` |
| ------------------------- | ----------------------- | ------------- | ---------------- |
| `0.8.x`                   | Protocol 30             | `30.0.0`      | `1.0.0`          |
| `0.7.x`                   | Protocol 30             | `30.0.0`      | `1.0.0`          |
| `0.6.x`                   | Protocol 28             | `28.0.0`      | `0.0.15`         |

## Protocol 30

Uses `stellar-xdr 30` and `stellar-strkey 1`. `Address` supports muxed contract
addresses (`W...`) for muxed address parameters. Ledger close-time fields and
transaction time bounds remain in seconds.

## Liquidity pool and claimable balance Strkeys (SEP-23)

Parse a canonical ID with `str::parse`, use `to_strkey()` to format it, or
convert it directly to the corresponding XDR type.

```rust
use stellar_baselib::{
    claimable_balance_id::ClaimableBalanceId, liquidity_pool_id::LiquidityPoolId,
    operation::Operation, xdr,
};

let pool: LiquidityPoolId =
    "LA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUPJN".parse().unwrap();
let balance: ClaimableBalanceId =
    "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TU".parse().unwrap();

let pool_xdr: xdr::PoolId = pool.into();
let claim = Operation::new().claim_claimable_balance(&balance.to_strkey()).unwrap();
```

Pool deposits and withdrawals, and balance claims and clawbacks, also accept
their existing 32-byte hexadecimal IDs. Claimable-balance sponsorship
revocation accepts the `B…` Strkey.

## Signing and verifying messages (SEP-53)

`Keypair` signs and verifies arbitrary off-chain messages as defined in
[SEP-53](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0053.md),
matching `Keypair.signMessage` / `Keypair.verifyMessage` in the JS and Java SDKs.
The SDK adds the `"Stellar Signed Message:\n"` prefix, hashes the result with
SHA-256, and signs the hash with Ed25519. Strings are UTF-8; byte slices are
used as-is. Pass the original message to both methods. `sign_message` returns
64 raw signature bytes; encode them as Base64 if the signature is sent as text.

This example uses the `base64` crate and a fixed demo challenge. In an
application, the service sends a fresh challenge and the signer confirms the
exact content before signing.

```rust
use base64::{engine::general_purpose::STANDARD, Engine};
use stellar_baselib::keypair::{Keypair, KeypairBehavior};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let challenge = "Sign in to example.org\nNonce: 65e9a1f210f342b1842dae412dd9d381\n\
                     Expires: 2026-12-07T12:05:00Z";

    // Signer: display the exact text and ask for approval.
    println!("{challenge}\n\nSign this message? [y/N]");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        return Ok(());
    }

    // Public test seed from SEP-53. A real signer uses its own key.
    let signer = Keypair::from_secret("SAKICEVQLYWGSOJS4WW7HZJWAHZVEEBS527LHK5V4MLJALYKICQCJXMW")?;
    let signature_base64 = STANDARD.encode(signer.sign_message(challenge)?);

    // Service: verify the received signature against the original challenge and expected key.
    let verifier = Keypair::from_public_key("GBXFXNDLV4LSWA4VB7YIL5GBD7BVNR22SGBTDKMO2SBZZHDXSKZYCP7L")?;
    let signature = STANDARD.decode(signature_base64)?;
    if !verifier.verify_message(challenge, &signature) {
        return Err("Invalid signature".into());
    }
    Ok(())
}
```

For authentication, the service should bind the challenge to the expected
public key, application and purpose, and include an unpredictable nonce and
short expiry. Verify against the original challenge kept by the service, reject
expired challenges, and atomically mark a successfully verified challenge as
used before granting access. The SEP-53 prefix separates message signing from
transaction signing; it does not prevent an application-level replay.

A valid signature proves control of the key, not of the account: an account
with multiple signers, or whose master key weight is 0, is not controlled by
this key alone.

## How to run tests

```bash
cargo test
```

To run the same SEP-53 tests on WebAssembly, install `wasm32-unknown-unknown`
and use Node.js with a `wasm-bindgen-test-runner` matching the `wasm-bindgen`
version resolved by Cargo:

```bash
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
  cargo test --lib --target wasm32-unknown-unknown sep53
```

## Coding Best Practices Used

1. All Rust code is linted with Clippy with the command `cargo clippy`. If preferred to ignore its advice, do so explicitly:
   `#[allow(clippy::too_many_arguments)]`

2. All rust code is formatted with `cargo fmt`. rustfmt.toml defines the expected format.

3. Function and local variable names follow snake_case. Structs or Enums follow CamelCase and Constants have all capital letters.
