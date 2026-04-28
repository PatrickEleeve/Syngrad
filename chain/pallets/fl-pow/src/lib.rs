#![cfg_attr(not(feature = "std"), no_std)]

mod difficulty;

#[cfg(test)]
mod tests;

mod types;
mod verification;
mod vrf;

use frame_support::BoundedVec;

pub use difficulty::adjust_difficulty;
pub use pallet::*;
pub use types::{
    AuxiliaryCommitmentPayloadData, GradientCommitment, GradientCommitmentData,
    IntegerCommitmentPayload, IntegerCommitmentPayloadData, ModProofPayload, ModProofPayloadData,
    PublicParamsPayload, PublicParamsPayloadData, RangeProofPayload, RangeProofPayloadData,
    SquareProofPayloadData, VerificationContext, VerificationOutcome, VrfOutput, VrfOutputData,
    WorkerRecord,
};
pub use verification::{VerificationError, verify_commitment};
pub use vrf::{construct_vrf_input, derive_vrf_output, encode_vrf_proof, evaluate, verify_vrf_proof};

pub type BlobOf<T> = BoundedVec<u8, <T as pallet::Config>::MaxProofBytes>;
pub type GradientCommitmentOf<T> =
    GradientCommitmentData<<T as frame_system::Config>::AccountId, BlobOf<T>>;
pub type PublicParamsOf<T> = PublicParamsPayloadData<BlobOf<T>>;

#[frame_support::pallet]
pub mod pallet {
    use frame_support::{BoundedVec, pallet_prelude::*, weights::Weight};
    use frame_system::pallet_prelude::*;
    use sp_runtime::Perbill;

    use super::{
        GradientCommitmentOf, PublicParamsOf, VerificationContext, VerificationError, WorkerRecord,
        verify_commitment,
    };

    #[pallet::config]
    pub trait Config:
        frame_system::Config<RuntimeEvent: From<Event<Self>>> + flchain_task_registry::Config
    {
        #[pallet::constant]
        type MaxProofBytes: Get<u32>;

        #[pallet::constant]
        type MaxVerifiedCommitmentsPerTask: Get<u32>;

        #[pallet::constant]
        type MinTrainSteps: Get<u32>;

        #[pallet::constant]
        type MaxTrainSteps: Get<u32>;

        #[pallet::constant]
        type BlockTimeMs: Get<u64>;

        #[pallet::constant]
        type TargetRoundTimeMs: Get<u64>;

        #[pallet::constant]
        type AuditProbability: Get<Perbill>;

        #[pallet::constant]
        type MaxNormDeviationMultiplier: Get<u128>;
    }

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::storage]
    #[pallet::getter(fn task_public_params)]
    pub type TaskPublicParams<T: Config> =
        StorageMap<_, Blake2_128Concat, flchain_task_registry::TaskId, PublicParamsOf<T>>;

    #[pallet::storage]
    #[pallet::getter(fn worker_records)]
    pub type WorkerRecords<T: Config> =
        StorageMap<_, Blake2_128Concat, T::AccountId, WorkerRecord, OptionQuery>;

    #[pallet::storage]
    #[pallet::getter(fn verified_commitments)]
    pub type VerifiedCommitments<T: Config> = StorageMap<
        _,
        Blake2_128Concat,
        flchain_task_registry::TaskId,
        BoundedVec<GradientCommitmentOf<T>, T::MaxVerifiedCommitmentsPerTask>,
        ValueQuery,
    >;

    #[pallet::type_value]
    pub fn DefaultDifficultyK<T: Config>() -> u32 {
        T::MinTrainSteps::get()
    }

    #[pallet::storage]
    #[pallet::getter(fn current_difficulty_k)]
    pub type CurrentDifficultyK<T: Config> =
        StorageValue<_, u32, ValueQuery, DefaultDifficultyK<T>>;

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        PublicParamsStored {
            task_id: flchain_task_registry::TaskId,
        },
        WorkerRecordUpdated {
            worker: T::AccountId,
        },
        CommitmentVerified {
            task_id: flchain_task_registry::TaskId,
            worker: T::AccountId,
            should_audit: bool,
            audit_score_parts: u32,
        },
        DifficultyAdjusted {
            epoch: u32,
            previous_k: u32,
            new_k: u32,
            observed_round_time_ms: u64,
        },
    }

    #[pallet::error]
    pub enum Error<T> {
        TaskNotFound,
        PublicParamsMissing,
        WorkerMismatch,
        TooManyVerifiedCommitments,
        InvalidPublicParams,
        InvalidBigUintEncoding,
        ModelMismatch,
        InsufficientSteps,
        UnknownShard,
        RangeProofMismatch,
        RangeProofInvalid,
        ModProofMismatch,
        ModProofInvalid,
        PublicValueOutOfRange,
        WorkerRecordMissing,
        StatisticalAnomaly,
        VrfKeyMissing,
        VrfProofInvalid,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn set_public_params(
            origin: OriginFor<T>,
            task_id: flchain_task_registry::TaskId,
            params: PublicParamsOf<T>,
        ) -> DispatchResult {
            ensure_root(origin)?;
            ensure!(
                flchain_task_registry::Pallet::<T>::tasks(task_id).is_some(),
                Error::<T>::TaskNotFound
            );
            TaskPublicParams::<T>::insert(task_id, params);
            Self::deposit_event(Event::PublicParamsStored { task_id });
            Ok(())
        }

        #[pallet::call_index(1)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn update_worker_record(
            origin: OriginFor<T>,
            worker: T::AccountId,
            avg_norm_quantized: u128,
            std_norm_quantized: u128,
        ) -> DispatchResult {
            ensure_root(origin)?;
            let existing_vrf_key = WorkerRecords::<T>::get(&worker)
                .and_then(|r| r.vrf_public_key);
            WorkerRecords::<T>::insert(
                &worker,
                WorkerRecord {
                    avg_norm_quantized,
                    std_norm_quantized,
                    vrf_public_key: existing_vrf_key,
                },
            );
            Self::deposit_event(Event::WorkerRecordUpdated { worker });
            Ok(())
        }

        #[pallet::call_index(2)]
        #[pallet::weight(Weight::from_parts(40_000, 0))]
        pub fn submit_commitment(
            origin: OriginFor<T>,
            commitment: GradientCommitmentOf<T>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(commitment.worker == who, Error::<T>::WorkerMismatch);

            let task = flchain_task_registry::Pallet::<T>::tasks(commitment.task_id)
                .ok_or(Error::<T>::TaskNotFound)?;
            let params = TaskPublicParams::<T>::get(commitment.task_id)
                .ok_or(Error::<T>::PublicParamsMissing)?;
            let worker_record = WorkerRecords::<T>::get(&who);

            let mut block_hash = [0u8; 32];
            let parent_hash = frame_system::Pallet::<T>::parent_hash();
            let hash_bytes = parent_hash.as_ref();
            block_hash.copy_from_slice(&hash_bytes[..32]);

            let context = VerificationContext {
                min_train_steps: CurrentDifficultyK::<T>::get().max(T::MinTrainSteps::get()),
                audit_probability: T::AuditProbability::get(),
                max_norm_deviation_multiplier: T::MaxNormDeviationMultiplier::get(),
                block_hash,
                worker_record,
                task_id: commitment.task_id,
            };
            let outcome = verify_commitment(&commitment, &task, &params, &context)
                .map_err(Self::map_verification_error)?;

            VerifiedCommitments::<T>::try_mutate(commitment.task_id, |entries| {
                entries
                    .try_push(commitment.clone())
                    .map_err(|_| Error::<T>::TooManyVerifiedCommitments)
            })?;

            Self::deposit_event(Event::CommitmentVerified {
                task_id: commitment.task_id,
                worker: who,
                should_audit: outcome.should_audit,
                audit_score_parts: outcome.audit_score.deconstruct(),
            });
            Ok(())
        }

        /// Register (or update) the caller's VRF public key.
        ///
        /// The worker must have an existing `WorkerRecord` (created via
        /// `update_worker_record`). The VRF public key is stored in the
        /// record and used to verify VRF proofs in `submit_commitment`.
        #[pallet::call_index(3)]
        #[pallet::weight(Weight::from_parts(10_000, 0))]
        pub fn register_vrf_key(
            origin: OriginFor<T>,
            vrf_public_key: [u8; 32],
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;
            WorkerRecords::<T>::try_mutate(&who, |maybe_record| -> DispatchResult {
                let record = maybe_record
                    .as_mut()
                    .ok_or(Error::<T>::WorkerRecordMissing)?;
                record.vrf_public_key = Some(vrf_public_key);
                Ok(())
            })?;
            Self::deposit_event(Event::WorkerRecordUpdated { worker: who });
            Ok(())
        }
    }

    impl<T: Config> Pallet<T> {
        fn map_verification_error(error: VerificationError) -> Error<T> {
            match error {
                VerificationError::InvalidPublicParams => Error::<T>::InvalidPublicParams,
                VerificationError::InvalidBigUintEncoding => Error::<T>::InvalidBigUintEncoding,
                VerificationError::ModelMismatch => Error::<T>::ModelMismatch,
                VerificationError::InsufficientSteps => Error::<T>::InsufficientSteps,
                VerificationError::UnknownShard => Error::<T>::UnknownShard,
                VerificationError::RangeProofMismatch => Error::<T>::RangeProofMismatch,
                VerificationError::RangeProofInvalid => Error::<T>::RangeProofInvalid,
                VerificationError::ModProofMismatch => Error::<T>::ModProofMismatch,
                VerificationError::ModProofInvalid => Error::<T>::ModProofInvalid,
                VerificationError::PublicValueOutOfRange => Error::<T>::PublicValueOutOfRange,
                VerificationError::WorkerNotRegistered => Error::<T>::WorkerRecordMissing,
                VerificationError::StatisticalAnomaly => Error::<T>::StatisticalAnomaly,
                VerificationError::VrfKeyMissing => Error::<T>::VrfKeyMissing,
                VerificationError::VrfProofInvalid => Error::<T>::VrfProofInvalid,
            }
        }

        fn epoch_round_time_ms(epoch: u32) -> Option<u64> {
            let mut min_block: Option<u64> = None;
            let mut max_block: Option<u64> = None;

            for (_, commitments) in VerifiedCommitments::<T>::iter() {
                for commitment in commitments.into_iter().filter(|entry| entry.epoch == epoch) {
                    min_block = Some(min_block.map_or(commitment.submitted_at, |value| {
                        value.min(commitment.submitted_at)
                    }));
                    max_block = Some(max_block.map_or(commitment.submitted_at, |value| {
                        value.max(commitment.submitted_at)
                    }));
                }
            }

            let (Some(min_block), Some(max_block)) = (min_block, max_block) else {
                return None;
            };

            let span_blocks = max_block.saturating_sub(min_block).saturating_add(1);
            Some(span_blocks.saturating_mul(T::BlockTimeMs::get()))
        }

        pub(crate) fn adjust_epoch_difficulty(epoch: u32) {
            let Some(observed_round_time_ms) = Self::epoch_round_time_ms(epoch) else {
                return;
            };

            let previous_k = CurrentDifficultyK::<T>::get().max(T::MinTrainSteps::get());
            let new_k = super::adjust_difficulty(
                previous_k,
                observed_round_time_ms,
                T::TargetRoundTimeMs::get(),
                T::MinTrainSteps::get(),
                T::MaxTrainSteps::get(),
            );

            if new_k == previous_k {
                return;
            }

            CurrentDifficultyK::<T>::put(new_k);
            Self::deposit_event(Event::DifficultyAdjusted {
                epoch,
                previous_k,
                new_k,
                observed_round_time_ms,
            });
        }
    }
}

impl<T: pallet::Config> flchain_dpos::EpochObserver for pallet::Pallet<T> {
    fn on_new_epoch(epoch: u32) {
        let prev_epoch = epoch.saturating_sub(1);
        if prev_epoch == 0 {
            return;
        }
        pallet::Pallet::<T>::adjust_epoch_difficulty(prev_epoch);
    }
}
