use stellar_baselib::{
    address::{Address, AddressTrait},
    claimable_balance_id::ClaimableBalanceId,
    contract::{ContractBehavior, Contracts},
    liquidity_pool_id::{LiquidityPoolId, LiquidityPoolIdBehavior},
    operation::{Error, Operation},
    strkey::{HashX, PreAuthTx, PublicKey, SignedPayload, StrkeyRepr},
    xdr::{self, WriteXdr},
};

const ACCOUNT: &str = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
const MUXED_ACCOUNT: &str = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK";
const CONTRACT: &str = "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA";
const MUXED_CONTRACT: &str =
    "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAACWJY";
const SIGNED_PAYLOAD: &str = concat!(
    "PA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAOQ",
    "CAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUAAAAFGBU",
);
// SEP-23 specifies the T and X encodings but has no test vectors for them.
const PRE_AUTH_TX: &str = "TA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUPUI";
const HASH_X: &str = "XA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVLRR";
const POOL: &str = "LA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUPJN";
const BALANCE: &str = "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TU";
const HASH_HEX: &str = "3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a";
const HASH: [u8; 32] =
    hex_literal::hex!("3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a");

const POOL_BAD_CHECKSUM: &str = "LA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUPJM";
const BALANCE_BAD_CHECKSUM: &str = "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TQ";
const BALANCE_TRAILING_BITS: &str = "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TV";
const BALANCE_UNSUPPORTED_TYPE: &str = "BAAT6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGXACA";

fn round_trip<T: StrkeyRepr>(text: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    let value = text.parse::<T>().unwrap();
    assert_eq!(value.to_strkey(), text);
    value
}

#[test]
fn address_and_contract_parse_by_intended_use() {
    for text in [ACCOUNT, MUXED_ACCOUNT, CONTRACT, MUXED_CONTRACT] {
        let address = round_trip::<Address>(text);
        assert_eq!(Address::new(text).unwrap(), address);
        assert_eq!(address.to_string(), text);
    }

    let contract = round_trip::<Contracts>(CONTRACT);
    assert_eq!(contract.contract_id(), CONTRACT);
    assert_eq!(contract.address(), CONTRACT.parse::<Address>().unwrap());

    let muxed = MUXED_CONTRACT.parse::<Address>().unwrap();
    assert!(matches!(
        muxed.to_sc_address().unwrap(),
        xdr::ScAddress::MuxedContract(xdr::MuxedContract { id, .. }) if id == 1 << 63
    ));
    assert!(MUXED_CONTRACT.parse::<Contracts>().is_err());
    assert!(ACCOUNT.parse::<Contracts>().is_err());
    assert!(SIGNED_PAYLOAD.parse::<Address>().is_err());
    assert!(
        "WA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAAAWWD"
            .parse::<Address>()
            .is_err()
    );
}

#[test]
fn signer_codecs_round_trip_as_typed_values() {
    assert_eq!(round_trip::<PublicKey>(ACCOUNT).0, HASH);
    assert_eq!(round_trip::<PreAuthTx>(PRE_AUTH_TX).0, HASH);
    assert_eq!(round_trip::<HashX>(HASH_X).0, HASH);
    let signer = round_trip::<SignedPayload>(SIGNED_PAYLOAD);
    assert_eq!(signer.ed25519(), &HASH);
    assert_eq!(signer.payload(), (1..=29).collect::<Vec<u8>>());
    assert!(HASH_X.parse::<PreAuthTx>().is_err());
}

#[test]
fn official_vectors_round_trip_through_xdr() {
    let pool = round_trip::<LiquidityPoolId>(POOL);
    let pool_xdr = xdr::PoolId(xdr::Hash(HASH));
    assert_eq!(xdr::PoolId::from(&pool), pool_xdr);
    assert_eq!(LiquidityPoolId::from(pool_xdr).to_strkey(), POOL);
    assert_eq!(pool.to_strkey(), POOL);
    assert_eq!(pool.get_liquidity_pool_id(), HASH_HEX);
    assert_eq!(pool.to_string(), format!("liquidity_pool:{HASH_HEX}"));

    let balance = round_trip::<ClaimableBalanceId>(BALANCE);
    let balance_xdr = xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(xdr::Hash(HASH));
    assert_eq!(balance, ClaimableBalanceId::from(HASH));
    assert_eq!(xdr::ClaimableBalanceId::from(balance), balance_xdr);
    assert_eq!(ClaimableBalanceId::from(balance_xdr).to_strkey(), BALANCE);
    assert_eq!(balance.to_strkey(), BALANCE);
}

fn revoke_pool_share_sponsorship(pool_id: &str) -> xdr::Operation {
    let pool_share = LiquidityPoolId::new(pool_id).unwrap();
    let trustline = xdr::TrustLineAsset::PoolShare(xdr::PoolId(xdr::Hash(HASH)));
    assert_eq!(pool_share.to_xdr_object(), trustline);
    assert_eq!(
        LiquidityPoolId::from_operation(trustline)
            .unwrap()
            .to_strkey(),
        POOL
    );

    Operation::new()
        .revoke_trustline_sponsorship(ACCOUNT, &pool_share)
        .unwrap()
}

#[test]
fn pool_strkey_and_legacy_hex_produce_identical_trustline_sponsorship_xdr() {
    let canonical = revoke_pool_share_sponsorship(POOL);
    for hex in [HASH_HEX, &HASH_HEX.to_ascii_uppercase()] {
        let legacy = LiquidityPoolId::new(hex).unwrap();
        assert_eq!(legacy.get_liquidity_pool_id(), hex);
        assert_eq!(legacy.to_string(), format!("liquidity_pool:{hex}"));
        assert_eq!(legacy.to_strkey(), POOL);
        assert_same_xdr(&canonical, &revoke_pool_share_sponsorship(hex));
    }
}

#[test]
fn balance_sponsorship_uses_the_canonical_strkey() {
    let operation = Operation::new();
    let expected = xdr::Operation {
        source_account: None,
        body: xdr::OperationBody::RevokeSponsorship(xdr::RevokeSponsorshipOp::LedgerEntry(
            xdr::LedgerKey::ClaimableBalance(xdr::LedgerKeyClaimableBalance {
                balance_id: xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(xdr::Hash(HASH)),
            }),
        )),
    };
    let revoke = operation
        .revoke_claimable_balance_sponsorship(BALANCE)
        .unwrap();
    assert_same_xdr(&revoke, &expected);
    assert_eq!(
        operation.revoke_claimable_balance_sponsorship(HASH_HEX),
        Err(Error::InvalidField("balance_id".into()))
    );
}

#[test]
fn malformed_strkeys_fail_typed_parsing_and_sponsorship_validation() {
    let operation = Operation::new();
    assert!(LiquidityPoolId::new(POOL_BAD_CHECKSUM).is_err());
    for invalid in [POOL_BAD_CHECKSUM, ACCOUNT] {
        assert!(invalid.parse::<LiquidityPoolId>().is_err());
    }

    for invalid in [
        BALANCE_BAD_CHECKSUM,
        BALANCE_TRAILING_BITS,
        BALANCE_UNSUPPORTED_TYPE,
        ACCOUNT,
    ] {
        assert!(invalid.parse::<ClaimableBalanceId>().is_err());
        assert_eq!(
            operation.revoke_claimable_balance_sponsorship(invalid),
            Err(Error::InvalidField("balance_id".into()))
        );
    }
}

fn assert_same_xdr(left: &xdr::Operation, right: &xdr::Operation) {
    assert_eq!(
        left.to_xdr(xdr::Limits::none()).unwrap(),
        right.to_xdr(xdr::Limits::none()).unwrap()
    );
}
