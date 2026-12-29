//! Storage migrations for the FL-PoW pallet.

/// Storage version 0 -> 1 (spec 55): move delayed audit selections from the
/// capped per-block buckets ([`crate::PendingAuditSelections`]) into the
/// append-only [`crate::AuditSelectionQueue`].
pub mod v1 {
    use crate::pallet::{
        AuditSelectionCursor, AuditSelectionQueue, AuditSelectionQueueLen, Config, Pallet,
        PendingAuditSelections, STORAGE_VERSION,
    };
    use frame_support::{
        traits::{Get, GetStorageVersion, StorageVersion},
        weights::Weight,
    };
    use sp_runtime::SaturatedConversion;

    /// Run the migration once. Live legacy buckets only exist for the next
    /// `AuditEntropyDelayBlocks` heights (each bucket was taken by its own
    /// block's hook), so the work is bounded by
    /// `AuditEntropyDelayBlocks * MaxVerifiedCommitmentsPerTask` entries.
    pub fn migrate<T: Config>() -> Weight {
        let db = <T as frame_system::Config>::DbWeight::get();
        if Pallet::<T>::on_chain_storage_version() >= STORAGE_VERSION {
            return db.reads(1);
        }
        let now = frame_system::Pallet::<T>::block_number().saturated_into::<u64>();
        let mut reads: u64 = 1;
        let mut writes: u64 = 2;
        let mut buckets: sp_std::vec::Vec<_> = PendingAuditSelections::<T>::drain().collect();
        // Preserve the old resolution order: by height, then queue position.
        buckets.sort_by_key(|(height, _)| *height);
        for (height, entries) in buckets {
            reads = reads.saturating_add(1);
            writes = writes.saturating_add(1);
            // A bucket behind `now` cannot exist (the hook took each one at
            // its own height); if one did, resolve it as soon as possible.
            // `on_initialize(now)` runs after this migration and pins the
            // entropy for every non-empty height up to and including `now`.
            let target = height.max(now);
            for entry in entries {
                let index = AuditSelectionQueueLen::<T>::get(target);
                AuditSelectionQueue::<T>::insert(target, index, entry);
                AuditSelectionQueueLen::<T>::insert(target, index.saturating_add(1));
                reads = reads.saturating_add(1);
                writes = writes.saturating_add(2);
            }
        }
        AuditSelectionCursor::<T>::put((now, 0u32));
        StorageVersion::new(1).put::<Pallet<T>>();
        db.reads_writes(reads, writes)
    }
}
