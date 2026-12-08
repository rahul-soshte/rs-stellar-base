use std::str::FromStr;

use crate::{strkey::StrkeyRepr, xdr};

/// A claimable balance identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimableBalanceId {
    hash: [u8; 32],
}

impl ClaimableBalanceId {
    /// Returns the canonical SEP-23 `B…` Strkey.
    pub fn to_strkey(&self) -> String {
        xdr::ClaimableBalanceId::from(*self).to_string()
    }

    pub(crate) fn from_strkey_or_hex(value: &str) -> Result<Self, xdr::Error> {
        // A raw hex hash may itself start with 'B'; use its length to distinguish it.
        if value.len() == 64 {
            let mut hash = [0; 32];
            hex::decode_to_slice(value, &mut hash).map_err(|_| xdr::Error::Invalid)?;
            return Ok(Self::from(hash));
        }

        value.parse()
    }
}

impl StrkeyRepr for ClaimableBalanceId {
    fn to_strkey(&self) -> String {
        ClaimableBalanceId::to_strkey(self)
    }
}

impl FromStr for ClaimableBalanceId {
    type Err = xdr::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse::<xdr::ClaimableBalanceId>().map(Self::from)
    }
}

impl From<[u8; 32]> for ClaimableBalanceId {
    fn from(hash: [u8; 32]) -> Self {
        Self { hash }
    }
}

impl From<xdr::ClaimableBalanceId> for ClaimableBalanceId {
    fn from(value: xdr::ClaimableBalanceId) -> Self {
        match value {
            xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(xdr::Hash(hash)) => Self::from(hash),
        }
    }
}

impl From<ClaimableBalanceId> for xdr::ClaimableBalanceId {
    fn from(value: ClaimableBalanceId) -> Self {
        Self::ClaimableBalanceIdTypeV0(xdr::Hash(value.hash))
    }
}
