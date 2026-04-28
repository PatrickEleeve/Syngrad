use alloc::vec;
use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode};
use frame_support::{
    dispatch::DispatchInfo, pallet_prelude::TransactionSource, weights::Weight, RuntimeDebugNoBound,
};
use sp_runtime::{
    traits::{
        AsSystemOriginSigner, CheckedAdd, DispatchInfoOf, Dispatchable, One, PostDispatchInfoOf,
        Saturating, TransactionExtension, ValidateResult, Zero,
    },
    transaction_validity::{
        InvalidTransaction, TransactionLongevity, TransactionValidityError, ValidTransaction,
    },
    DispatchResult,
};

pub struct ValidNonceInfo {
    pub provides: Vec<Vec<u8>>,
    pub requires: Vec<Vec<u8>>,
}

#[derive(Encode, Decode, DecodeWithMemTracking, Clone, Eq, PartialEq, scale_info::TypeInfo)]
#[scale_info(skip_type_params(T))]
pub struct LenientCheckNonce<T: frame_system::Config>(#[codec(compact)] pub T::Nonce);

impl<T: frame_system::Config> LenientCheckNonce<T> {
    pub fn validate_nonce_for_account(
        who: &T::AccountId,
        nonce: T::Nonce,
    ) -> Result<ValidNonceInfo, TransactionValidityError> {
        let account = frame_system::Account::<T>::get(who);
        if nonce < account.nonce {
            return Err(InvalidTransaction::Stale.into());
        }

        let provides = vec![Encode::encode(&(who.clone(), nonce))];
        let requires = if account.nonce < nonce {
            vec![Encode::encode(&(
                who.clone(),
                nonce.saturating_sub(One::one()),
            ))]
        } else {
            vec![]
        };

        Ok(ValidNonceInfo { provides, requires })
    }

    pub fn prepare_nonce_for_account(
        who: &T::AccountId,
        mut nonce: T::Nonce,
    ) -> Result<(), TransactionValidityError> {
        let account = frame_system::Account::<T>::get(who);
        if nonce > account.nonce {
            return Err(InvalidTransaction::Future.into());
        }
        nonce = nonce
            .checked_add(&T::Nonce::one())
            .unwrap_or(T::Nonce::zero());
        frame_system::Account::<T>::mutate(who, |account| account.nonce = nonce);
        Ok(())
    }
}

impl<T: frame_system::Config> core::fmt::Debug for LenientCheckNonce<T> {
    #[cfg(feature = "std")]
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "LenientCheckNonce({})", self.0)
    }

    #[cfg(not(feature = "std"))]
    fn fmt(&self, _: &mut core::fmt::Formatter) -> core::fmt::Result {
        Ok(())
    }
}

#[derive(RuntimeDebugNoBound)]
pub enum Val<T: frame_system::Config> {
    CheckNonce(T::AccountId),
    Refund(Weight),
}

#[derive(RuntimeDebugNoBound)]
pub enum Pre {
    NonceChecked,
    Refund(Weight),
}

impl<T: frame_system::Config> TransactionExtension<T::RuntimeCall> for LenientCheckNonce<T>
where
    T::RuntimeCall: Dispatchable<Info = DispatchInfo>,
    <T::RuntimeCall as Dispatchable>::RuntimeOrigin: AsSystemOriginSigner<T::AccountId> + Clone,
{
    const IDENTIFIER: &'static str = "CheckNonce";
    type Implicit = ();
    type Val = Val<T>;
    type Pre = Pre;

    fn weight(&self, _: &T::RuntimeCall) -> Weight {
        Weight::zero()
    }

    fn validate(
        &self,
        origin: T::RuntimeOrigin,
        call: &T::RuntimeCall,
        _info: &DispatchInfoOf<T::RuntimeCall>,
        _len: usize,
        _self_implicit: Self::Implicit,
        _inherited_implication: &impl Encode,
        _source: TransactionSource,
    ) -> ValidateResult<Self::Val, T::RuntimeCall> {
        let Some(who) = origin.as_system_origin_signer() else {
            return Ok((Default::default(), Val::Refund(self.weight(call)), origin));
        };

        let ValidNonceInfo { provides, requires } = Self::validate_nonce_for_account(who, self.0)?;

        let validity = ValidTransaction {
            priority: 0,
            requires,
            provides,
            longevity: TransactionLongevity::max_value(),
            propagate: true,
        };

        Ok((validity, Val::CheckNonce(who.clone()), origin))
    }

    fn prepare(
        self,
        val: Self::Val,
        _origin: &T::RuntimeOrigin,
        _call: &T::RuntimeCall,
        _info: &DispatchInfoOf<T::RuntimeCall>,
        _len: usize,
    ) -> Result<Self::Pre, TransactionValidityError> {
        let (who, nonce) = match val {
            Val::CheckNonce(who) => (who, self.0),
            Val::Refund(weight) => return Ok(Pre::Refund(weight)),
        };
        Self::prepare_nonce_for_account(&who, nonce).map(|_| Pre::NonceChecked)
    }

    fn post_dispatch_details(
        pre: Self::Pre,
        _info: &DispatchInfo,
        _post_info: &PostDispatchInfoOf<T::RuntimeCall>,
        _len: usize,
        _result: &DispatchResult,
    ) -> Result<Weight, TransactionValidityError> {
        match pre {
            Pre::NonceChecked => Ok(Weight::zero()),
            Pre::Refund(weight) => Ok(weight),
        }
    }
}
