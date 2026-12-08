//! List of operations
pub mod account_merge;
pub mod allow_trust;
pub mod begin_sponsoring_future_reserves;
pub mod bump_sequence;
pub mod change_trust;
pub mod claim_claimable_balance;
pub mod clawback;
pub mod clawback_claimable_balance;
pub mod create_account;
pub mod create_claimable_balance;
pub mod create_passive_sell_offer;
pub mod end_sponsoring_future_reserves;
pub mod extend_footprint_ttl;
pub mod invoke_host;
pub mod liquidity_pool_deposit;
pub mod liquidity_pool_withdraw;
pub mod manage_buy_offer;
pub mod manage_data;
pub mod manage_sell_offer;
pub mod path_payment_strict_receive;
pub mod path_payment_strict_send;
pub mod payment;
pub mod restore_footprint;
pub mod revoke_sponsorship;
pub mod set_options;
pub mod set_trustline_flags;

#[cfg(test)]
mod sep_23_vectors {
    pub(super) const HASH_HEX: &str =
        "3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a";
    pub(super) const POOL: &str = "LA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUPJN";
    pub(super) const BALANCE: &str = "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TU";

    const ACCOUNT: &str = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ";
    pub(super) const INVALID_POOL_IDS: [&str; 2] = [
        "LA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUPJM", // Bad checksum
        ACCOUNT,
    ];
    pub(super) const INVALID_BALANCE_IDS: [&str; 4] = [
        "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TQ", // Bad checksum
        "BAAD6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGR4TV", // Unused trailing bits
        "BAAT6DBUX6J22DMZOHIEZTEQ64CVCHEDRKWZONFEUL5Q26QD7R76RGXACA", // Unsupported type
        ACCOUNT,
    ];
}
