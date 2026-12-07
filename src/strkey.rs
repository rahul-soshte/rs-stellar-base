//! Canonical SEP-23 string representations for Stellar identifiers and signer keys.
//!
//! Use [`str::parse`] with the type expected by the caller. For `S…` seed
//! import and export, use the explicit methods on [`Keypair`](crate::keypair::Keypair).
//!
//! [`Address`](crate::address::Address) accepts `G…`, `M…`, `C…`, and `W…`.
//! [`Contracts`](crate::contract::Contracts) accepts only `C…`.
//! [`LiquidityPoolId`](crate::liquidity_pool_id::LiquidityPoolId) and
//! [`ClaimableBalanceId`](crate::claimable_balance_id::ClaimableBalanceId)
//! accept `L…` and `B…`, respectively. For signer keys, use [`PublicKey`]
//! (`G…`), [`PreAuthTx`] (`T…`), [`HashX`] (`X…`), or [`SignedPayload`] (`P…`).

use std::str::FromStr;

pub use stellar_strkey::{
    ed25519::{PublicKey, SignedPayload},
    HashX, PreAuthTx,
};

/// A value that can be parsed from and formatted as a canonical SEP-23 Strkey.
///
/// The destination type determines which prefixes are accepted.
///
/// ```
/// use stellar_baselib::{address::Address, contract::Contracts, strkey::StrkeyRepr};
///
/// fn canonical<T: StrkeyRepr>(text: &str) -> Result<String, T::Err> {
///     Ok(text.parse::<T>()?.to_strkey())
/// }
///
/// let contract = "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA";
/// assert_eq!(canonical::<Address>(contract).unwrap(), contract);
/// assert_eq!(canonical::<Contracts>(contract).unwrap(), contract);
/// ```
pub trait StrkeyRepr: FromStr {
    /// Returns the canonical SEP-23 Strkey.
    fn to_strkey(&self) -> String;
}

impl StrkeyRepr for PublicKey {
    fn to_strkey(&self) -> String {
        self.to_string().as_str().to_owned()
    }
}

impl StrkeyRepr for PreAuthTx {
    fn to_strkey(&self) -> String {
        self.to_string().as_str().to_owned()
    }
}

impl StrkeyRepr for HashX {
    fn to_strkey(&self) -> String {
        self.to_string().as_str().to_owned()
    }
}

impl StrkeyRepr for SignedPayload {
    fn to_strkey(&self) -> String {
        self.to_string().as_str().to_owned()
    }
}
