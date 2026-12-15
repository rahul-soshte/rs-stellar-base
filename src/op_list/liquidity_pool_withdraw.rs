use crate::{
    liquidity_pool_id::{LiquidityPoolId, LiquidityPoolIdBehavior},
    operation::{self, Operation},
    xdr,
};

impl Operation {
    /// Withdraw assets from a liquidity pool, reducing the number of pool shares in exchange
    /// for reserves of a liquidity pool
    ///
    /// The `min_amount_a` and `min_amount_b` parameters can be used to control a percentage of slippage
    /// from the "spot price" on the pool.
    ///
    /// `pool_id` is an `L…` Strkey or a 32-byte hexadecimal hash.
    ///
    /// Threshold: Medium
    pub fn liquidity_pool_withdraw(
        &self,
        pool_id: &str,
        amount: i64,
        min_amount_a: i64,
        min_amount_b: i64,
    ) -> Result<xdr::Operation, operation::Error> {
        let liquidity_pool_id = LiquidityPoolId::new(pool_id)
            .map_err(|_| operation::Error::InvalidField("pool_id".into()))?
            .into();

        if amount < 0 {
            return Err(operation::Error::InvalidAmount(amount));
        }
        if min_amount_a < 0 {
            return Err(operation::Error::InvalidAmount(min_amount_a));
        }
        if min_amount_b < 0 {
            return Err(operation::Error::InvalidAmount(min_amount_b));
        }

        let body = xdr::OperationBody::LiquidityPoolWithdraw(xdr::LiquidityPoolWithdrawOp {
            liquidity_pool_id,
            amount,
            min_amount_a,
            min_amount_b,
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
        op_list::sep_23_vectors::{HASH_HEX, INVALID_POOL_IDS, POOL},
        operation::{self, Operation},
        xdr::{self, WriteXdr},
    };

    #[test]
    fn pool_strkey_matches_legacy_hex_xdr() {
        let operation = Operation::new();
        let withdraw = |id: &str| operation.liquidity_pool_withdraw(id, 10, 1, 2);
        let canonical = withdraw(POOL).unwrap().to_xdr(xdr::Limits::none()).unwrap();

        for hex in [HASH_HEX, &HASH_HEX.to_ascii_uppercase()] {
            let legacy = withdraw(hex).unwrap().to_xdr(xdr::Limits::none()).unwrap();
            assert_eq!(canonical, legacy);
        }
    }

    #[test]
    fn rejects_invalid_pool_strkeys() {
        for id in INVALID_POOL_IDS {
            assert_eq!(
                Operation::new().liquidity_pool_withdraw(id, 10, 1, 2),
                Err(operation::Error::InvalidField("pool_id".into()))
            );
        }
    }

    #[test]
    fn test_lp_withdraw() {
        let pool_id = hex::encode([8; 32]);
        let amount = 50;
        let min_amount_a = 12 * operation::ONE;
        let min_amount_b = 40 * operation::ONE;

        let op = Operation::new()
            .liquidity_pool_withdraw(&pool_id, amount, min_amount_a, min_amount_b)
            .unwrap();

        if let xdr::OperationBody::LiquidityPoolWithdraw(xdr::LiquidityPoolWithdrawOp {
            liquidity_pool_id: xdr::PoolId(xdr::Hash(h)),
            amount,
            min_amount_a: min_a,
            min_amount_b: min_b,
        }) = op.body
        {
            assert_eq!(h, [8; 32]);
            assert_eq!(min_a, min_amount_a);
            assert_eq!(min_b, min_amount_b);
            //
        } else {
            panic!("Fail")
        }
    }
    #[test]
    fn test_lp_withdraw_bad_id() {
        let pool_id = hex::encode([8; 33]);
        let amount = 50;
        let min_amount_a = 12 * operation::ONE;
        let min_amount_b = 40 * operation::ONE;

        let op =
            Operation::new().liquidity_pool_withdraw(&pool_id, amount, min_amount_a, min_amount_b);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidField("pool_id".into()))
        );
    }
    #[test]
    fn test_lp_withdraw_bad_id2() {
        let pool_id = hex::encode([8; 31]);
        let amount = 50;
        let min_amount_a = 12 * operation::ONE;
        let min_amount_b = 40 * operation::ONE;

        let op =
            Operation::new().liquidity_pool_withdraw(&pool_id, amount, min_amount_a, min_amount_b);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidField("pool_id".into()))
        );
    }
    #[test]
    fn test_lp_withdraw_bad_amount() {
        let pool_id = hex::encode([8; 32]);
        let amount = -50;
        let min_amount_a = 12 * operation::ONE;
        let min_amount_b = 40 * operation::ONE;

        let op =
            Operation::new().liquidity_pool_withdraw(&pool_id, amount, min_amount_a, min_amount_b);

        assert_eq!(op.err(), Some(operation::Error::InvalidAmount(amount)));
    }
    #[test]
    fn test_lp_withdraw_bad_amount2() {
        let pool_id = hex::encode([8; 32]);
        let amount = 50;
        let min_amount_a = -12 * operation::ONE;
        let min_amount_b = 40 * operation::ONE;

        let op =
            Operation::new().liquidity_pool_withdraw(&pool_id, amount, min_amount_a, min_amount_b);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidAmount(min_amount_a))
        );
    }
    #[test]
    fn test_lp_withdraw_bad_amount3() {
        let pool_id = hex::encode([8; 32]);
        let amount = 50;
        let min_amount_a = 12 * operation::ONE;
        let min_amount_b = -40 * operation::ONE;

        let op =
            Operation::new().liquidity_pool_withdraw(&pool_id, amount, min_amount_a, min_amount_b);

        assert_eq!(
            op.err(),
            Some(operation::Error::InvalidAmount(min_amount_b))
        );
    }
}
