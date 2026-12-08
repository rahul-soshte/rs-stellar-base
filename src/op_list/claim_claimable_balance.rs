use crate::{
    claimable_balance_id::ClaimableBalanceId,
    operation::{self, Operation},
    xdr,
};

impl Operation {
    /// Claims a ClaimableBalanceEntry that corresponds to the `balance_id` and adds the amount
    /// of an asset on the entry to the source account
    ///
    /// `balance_id` is a `B…` Strkey or a 32-byte hexadecimal V0 hash.
    ///
    /// Threshold: Medium
    pub fn claim_claimable_balance(
        &self,
        balance_id: &str,
    ) -> Result<xdr::Operation, operation::Error> {
        let balance_id = ClaimableBalanceId::from_strkey_or_hex(balance_id)
            .map_err(|_| operation::Error::InvalidField("balance_id".into()))?;
        let body = xdr::OperationBody::ClaimClaimableBalance(xdr::ClaimClaimableBalanceOp {
            balance_id: balance_id.into(),
        });
        Ok(xdr::Operation {
            source_account: self.source.clone(),
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        op_list::sep_23_vectors::{BALANCE, HASH_HEX, INVALID_BALANCE_IDS},
        operation::{self, Operation},
        xdr::{self, WriteXdr},
    };

    #[test]
    fn balance_strkey_matches_legacy_hex_xdr() {
        let operation = Operation::new();
        let claim = |id: &str| operation.claim_claimable_balance(id);
        let canonical = claim(BALANCE).unwrap().to_xdr(xdr::Limits::none()).unwrap();

        for hex in [HASH_HEX, &HASH_HEX.to_ascii_uppercase()] {
            let legacy = claim(hex).unwrap().to_xdr(xdr::Limits::none()).unwrap();
            assert_eq!(canonical, legacy);
        }
    }

    #[test]
    fn rejects_invalid_balance_strkeys() {
        for id in INVALID_BALANCE_IDS {
            assert_eq!(
                Operation::new().claim_claimable_balance(id),
                Err(operation::Error::InvalidField("balance_id".into()))
            );
        }
    }

    #[test]
    fn test_claim_cb() {
        let balance_id = hex::encode([2; 32]);
        let op = Operation::new()
            .claim_claimable_balance(&balance_id)
            .unwrap();

        if let xdr::OperationBody::ClaimClaimableBalance(xdr::ClaimClaimableBalanceOp {
            balance_id: xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(xdr::Hash(h)),
        }) = op.body
        {
            assert_eq!(h, [2; 32]);

            //
        } else {
            panic!("Fail")
        }
    }
    #[test]
    fn test_claim_cb_id_too_big() {
        let balance_id = hex::encode([3; 33]);
        let op = Operation::new().claim_claimable_balance(&balance_id);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidField("balance_id".into()))
        );
    }
    #[test]
    fn test_claim_cb_id_too_small() {
        let balance_id = hex::encode([4; 31]);
        let op = Operation::new().claim_claimable_balance(&balance_id);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidField("balance_id".into()))
        );
    }
}
