use crate::{
    claimable_balance_id::ClaimableBalanceId,
    operation::{self, Operation},
    xdr,
};

impl Operation {
    /// Claws back the balance identified by a `B…` Strkey or a 32-byte hexadecimal V0 hash.
    pub fn clawback_claimable_balance(
        &self,
        balance_id: &str,
    ) -> Result<xdr::Operation, operation::Error> {
        let balance_id = ClaimableBalanceId::from_strkey_or_hex(balance_id)
            .map_err(|_| operation::Error::InvalidField("balance_id".into()))?;
        let body = xdr::OperationBody::ClawbackClaimableBalance(xdr::ClawbackClaimableBalanceOp {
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
        let clawback = |id: &str| operation.clawback_claimable_balance(id);
        let canonical = clawback(BALANCE)
            .unwrap()
            .to_xdr(xdr::Limits::none())
            .unwrap();

        for hex in [HASH_HEX, &HASH_HEX.to_ascii_uppercase()] {
            let legacy = clawback(hex).unwrap().to_xdr(xdr::Limits::none()).unwrap();
            assert_eq!(canonical, legacy);
        }
    }

    #[test]
    fn rejects_invalid_balance_strkeys() {
        for id in INVALID_BALANCE_IDS {
            assert_eq!(
                Operation::new().clawback_claimable_balance(id),
                Err(operation::Error::InvalidField("balance_id".into()))
            );
        }
    }

    #[test]
    fn test_clawback_cb() {
        let balance_id = hex::encode([2; 32]);
        let op = Operation::new()
            .clawback_claimable_balance(&balance_id)
            .unwrap();

        if let xdr::OperationBody::ClawbackClaimableBalance(xdr::ClawbackClaimableBalanceOp {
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
    fn test_clawback_cb_id_too_big() {
        let balance_id = hex::encode([3; 33]);
        let op = Operation::new().clawback_claimable_balance(&balance_id);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidField("balance_id".into()))
        );
    }
    #[test]
    fn test_clawback_cb_id_too_small() {
        let balance_id = hex::encode([4; 31]);
        let op = Operation::new().clawback_claimable_balance(&balance_id);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidField("balance_id".into()))
        );
    }
}
