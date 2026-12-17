//! Global capacity follows retained assignment rows, not worker registrations,
//! epoch transitions, or the number of distinct tasks. See ADR 0096.

use crate::{
    AssignmentMigrateCursor, AssignmentMigrationBlocked, Config, Error, Event, Pallet,
    RuntimeFingerprints, ShardAssignmentOf, TaskAssignments, TaskId, TaskRuntimeFingerprint,
    TaskRuntimeRequirement, TaskStatus, Tasks, TrainingTaskOf, WeightInfo, WorkerAssignedShards,
    WorkerCapabilities, WorkerCapabilityOf, WorkerRuntimeFingerprints, pallet::STORAGE_VERSION,
};
use codec::DecodeAll;
use frame_support::{
    BoundedVec,
    dispatch::DispatchResult,
    ensure,
    storage::{StoragePrefixedMap, unhashed},
    traits::Get,
    weights::Weight,
};
use sp_runtime::DispatchError;
use sp_std::{
    collections::{btree_map::BTreeMap, btree_set::BTreeSet},
    vec::Vec,
};

/// Bounded independently of the number of tasks, epochs and former workers.
pub(crate) const MIGRATION_TASKS_PER_PAGE: u32 = 2;

type Rows<T> = BoundedVec<ShardAssignmentOf<T>, <T as Config>::MaxAssignmentsPerTask>;

fn checked_read<D: DecodeAll, T: Config>(key: &[u8]) -> Result<Option<D>, DispatchError> {
    unhashed::get_raw(key)
        .map(|bytes| {
            D::decode_all(&mut &bytes[..])
                .map_err(|_| Error::<T>::AssignmentCapacityInvariant.into())
        })
        .transpose()
}

// A ValueQuery decode failure must never turn an occupied slot into free capacity.
fn occupied<T: Config>(id: &T::AccountId) -> Result<u32, DispatchError> {
    match checked_read::<u32, T>(&WorkerAssignedShards::<T>::hashed_key_for(id))? {
        None => Ok(0),
        Some(0) => Err(Error::<T>::AssignmentCapacityInvariant.into()),
        Some(used) => Ok(used),
    }
}

/// An account can hold multiple shards, never two positions in one shard.
/// Legacy cohorts can be smaller than today's minimum. Count actual rows.
fn multiplicities<T: Config>(
    task_id: TaskId,
    shards: u16,
    rows: &[ShardAssignmentOf<T>],
) -> Result<BTreeMap<T::AccountId, u32>, DispatchError> {
    ensure!(!rows.is_empty(), Error::<T>::AssignmentCapacityInvariant);
    let mut counts = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for row in rows {
        ensure!(
            row.task_id == task_id
                && row.shard_index < shards
                && seen.insert((row.shard_index, &row.worker_id)),
            Error::<T>::AssignmentCapacityInvariant
        );
        let count = counts.entry(row.worker_id.clone()).or_insert(0u32);
        *count = count
            .checked_add(1)
            .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
    }
    Ok(counts)
}

struct Slot<T: Config> {
    capability: WorkerCapabilityOf<T>,
    declared: RuntimeFingerprints,
    used: u32,
}

/// Preserve ActiveWorkers order for the stable score tie-break. The page
/// caches at most MaxActiveWorkers entries and never scans the task history.
pub(crate) struct AssignmentPool<T: Config> {
    order: Vec<T::AccountId>,
    slots: BTreeMap<T::AccountId, Slot<T>>,
}

impl<T: Config> AssignmentPool<T> {
    pub(crate) fn load() -> Result<Self, DispatchError> {
        let mut order = Vec::new();
        let mut slots = BTreeMap::new();
        for id in crate::ActiveWorkers::<T>::get() {
            if slots.contains_key(&id) {
                continue;
            }
            let Some(capability) = WorkerCapabilities::<T>::get(&id) else {
                continue;
            };
            if !capability.active || capability.worker_id != id {
                continue;
            }
            let slot = Slot {
                capability,
                declared: WorkerRuntimeFingerprints::<T>::get(&id),
                used: occupied::<T>(&id)?,
            };
            slots.insert(id.clone(), slot);
            order.push(id);
        }
        Ok(Self { order, slots })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub(crate) fn eligible(
        &self,
        task_id: TaskId,
    ) -> Result<Vec<WorkerCapabilityOf<T>>, DispatchError> {
        let requirement = T::TaskRuntimeFingerprint::pin_task_runtime_fingerprint(task_id);
        let fingerprint = match requirement {
            TaskRuntimeRequirement::Unrestricted => None,
            TaskRuntimeRequirement::Fingerprint(value) => Some(value),
            TaskRuntimeRequirement::Unresolvable => return Err(Error::<T>::NotEnoughWorkers.into()),
        };
        Ok(self
            .order
            .iter()
            .filter_map(|id| {
                let slot = self.slots.get(id)?;
                if fingerprint.is_some_and(|fp| !slot.declared.contains(&fp)) {
                    return None;
                }
                let mut worker = slot.capability.clone();
                // Old overcommit and a subsequent declaration reduction are both
                // possible. Never truncate the occupied count to the u16 limit.
                worker.max_concurrent_shards =
                    u32::from(worker.max_concurrent_shards).saturating_sub(slot.used) as u16;
                (worker.max_concurrent_shards > 0).then_some(worker)
            })
            .collect())
    }

    pub(crate) fn reserve(
        &mut self,
        task_id: TaskId,
        shards: u16,
        rows: &Rows<T>,
    ) -> DispatchResult {
        let mut next = multiplicities::<T>(task_id, shards, rows)?;
        for (id, count) in &mut next {
            let slot = self
                .slots
                .get(id)
                .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
            *count = slot
                .used
                .checked_add(*count)
                .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
            ensure!(
                *count <= u32::from(slot.capability.max_concurrent_shards),
                Error::<T>::AssignmentCapacityInvariant
            );
        }
        // Validate the entire delta before touching either the in-memory
        // page or storage. Later tasks in this page see every reservation.
        for (id, slot) in &mut self.slots {
            if let Some(&used) = next.get(id) {
                slot.used = used;
                WorkerAssignedShards::<T>::insert(id, used);
            }
        }
        Ok(())
    }
}

/// Called inside complete_task's transaction, after the drain guard. Later
/// failures (including an escrow mismatch) roll back both maps together.
#[frame_support::require_transactional]
pub(crate) fn release_assignments<T: Config>(task_id: TaskId, shards: u16) -> DispatchResult {
    let rows = checked_read::<Rows<T>, T>(&TaskAssignments::<T>::hashed_key_for(task_id))?
        .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
    for (id, delta) in multiplicities::<T>(task_id, shards, &rows)? {
        let left = occupied::<T>(&id)?
            .checked_sub(delta)
            .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
        if left == 0 {
            WorkerAssignedShards::<T>::remove(id);
        } else {
            WorkerAssignedShards::<T>::insert(id, left);
        }
    }
    TaskAssignments::<T>::remove(task_id);
    Ok(())
}

pub(crate) fn migrate_occupancy<T: Config>() -> Weight {
    let read = crate::weights::migration_probe::<T>();
    if AssignmentMigrationBlocked::<T>::exists() {
        return read;
    }
    if migrate_page::<T>().is_err() {
        AssignmentMigrationBlocked::<T>::put(true);
        Pallet::<T>::deposit_event(Event::AssignmentMigrationBlocked);
    }
    read.saturating_add(T::WeightInfo::migrate_assignments(
        MIGRATION_TASKS_PER_PAGE,
        T::MaxAssignmentsPerTask::get(),
    ))
}

/// Walk raw keys so undecodable values and keys cannot be skipped by a typed
/// iterator. The cursor, all count changes, and the version flip commit together.
#[frame_support::transactional]
fn migrate_page<T: Config>() -> DispatchResult {
    let prefix = TaskAssignments::<T>::final_prefix();
    let cursor = checked_read::<TaskId, T>(&AssignmentMigrateCursor::<T>::hashed_key())?;
    // next_key is strictly greater than the supplied key. Never skip a
    // malformed entry equal to a bare map prefix. A committed nonempty
    // page always leaves both a cursor and a nonempty destination.
    let destination = WorkerAssignedShards::<T>::final_prefix();
    let has_counters =
        sp_io::storage::next_key(&destination).is_some_and(|key| key.starts_with(&destination));
    ensure!(
        !sp_io::storage::exists(&prefix)
            && !sp_io::storage::exists(&destination)
            && has_counters == cursor.is_some(),
        Error::<T>::AssignmentCapacityInvariant
    );
    let mut previous = match cursor {
        Some(id) => {
            ensure!(
                TaskAssignments::<T>::contains_key(id),
                Error::<T>::AssignmentCapacityInvariant
            );
            TaskAssignments::<T>::hashed_key_for(id)
        }
        None => prefix.to_vec(),
    };
    for _ in 0..MIGRATION_TASKS_PER_PAGE {
        let Some(key) = sp_io::storage::next_key(&previous).filter(|k| k.starts_with(&prefix))
        else {
            AssignmentMigrateCursor::<T>::kill();
            STORAGE_VERSION.put::<Pallet<T>>();
            return Ok(());
        };
        // Blake2_128Concat appends the SCALE task ID after its 16-byte hash.
        let mut suffix = key
            .get(prefix.len() + 16..)
            .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
        let id =
            TaskId::decode_all(&mut suffix).map_err(|_| Error::<T>::AssignmentCapacityInvariant)?;
        ensure!(
            key == TaskAssignments::<T>::hashed_key_for(id),
            Error::<T>::AssignmentCapacityInvariant
        );
        let task = checked_read::<TrainingTaskOf<T>, T>(&Tasks::<T>::hashed_key_for(id))?
            .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
        ensure!(
            task.id == id && task.status == TaskStatus::Assigned,
            Error::<T>::AssignmentCapacityInvariant
        );
        let rows =
            checked_read::<Rows<T>, T>(&key)?.ok_or(Error::<T>::AssignmentCapacityInvariant)?;
        for (worker, delta) in multiplicities::<T>(id, task.model.num_shards, &rows)? {
            let used = occupied::<T>(&worker)?
                .checked_add(delta)
                .ok_or(Error::<T>::AssignmentCapacityInvariant)?;
            WorkerAssignedShards::<T>::insert(worker, used);
        }
        AssignmentMigrateCursor::<T>::put(id);
        previous = key;
    }
    Ok(())
}
