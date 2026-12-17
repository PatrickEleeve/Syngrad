//! Cross-task conservation and bounded backfill (ADR 0096).

use super::*;
use crate::{
    AssignmentMigrateCursor, AssignmentMigrationBlocked, Error, TaskAssignments,
    WorkerAssignedShards,
};
use frame_support::{
    storage::StoragePrefixedMap,
    traits::{Hooks, StorageVersion},
};
use std::collections::BTreeMap;

fn create(epoch: u32) {
    assert_ok!(TaskRegistry::create_task(
        RuntimeOrigin::signed(CREATOR),
        default_task_params(epoch),
        BUDGET
    ));
}

fn register(who: u64, cap: u16) {
    assert_ok!(TaskRegistry::register_worker(
        RuntimeOrigin::signed(who),
        8,
        100,
        9_000,
        cap
    ));
}

fn assign(id: u64) {
    assert_ok!(TaskRegistry::assign_task(
        RuntimeOrigin::signed(CREATOR),
        id
    ));
}

fn no_room(id: u64) {
    assert_noop!(
        TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), id),
        Error::<Test>::NotEnoughWorkers
    );
    assert!(!TaskAssignments::<Test>::contains_key(id));
    assert!(!crate::TaskEpochStartedAt::<Test>::contains_key(id));
}

fn check_index() {
    let mut actual = BTreeMap::new();
    for (id, rows) in TaskAssignments::<Test>::iter() {
        assert_eq!(
            TaskRegistry::tasks(id).unwrap().status,
            TaskStatus::Assigned
        );
        for row in rows {
            assert_eq!(row.task_id, id);
            *actual.entry(row.worker_id).or_insert(0u32) += 1;
        }
    }
    assert_eq!(
        WorkerAssignedShards::<Test>::iter().collect::<BTreeMap<_, _>>(),
        actual
    );
}

#[test]
fn shares_one_pool_across_entries_pages_hooks_epochs_and_drain() {
    new_test_ext().execute_with(|| {
        register(1, 1);
        for epoch in [1, 1, 1, 2] {
            create(epoch);
        }
        assert_ok!(TaskRegistry::auto_assign_epoch_tasks(
            RuntimeOrigin::signed(7),
            1,
            u32::MAX
        ));
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(1).as_slice(), &[2, 1]);
        assert_eq!(TaskRegistry::worker_assigned_shards(1), 1);
        no_room(1);
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(1, 1), 0);
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(1).as_slice(), &[1, 2]);
        assert_ok!(TaskRegistry::advance_task_epoch_unchecked(0));
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(2);
        no_room(3);
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            0
        ));
        no_room(3);
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            Error::<Test>::TaskCompletionDelayActive
        );
        System::set_block_number(
            TaskRegistry::task_completion_request(0)
                .unwrap()
                .complete_after,
        );
        COMPLETION_DRAINED.with(|flag| *flag.borrow_mut() = false);
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            Error::<Test>::TaskCompletionInFlight
        );
        no_room(3);
        check_index();
        COMPLETION_DRAINED.with(|flag| *flag.borrow_mut() = true);
        assert_ok!(TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0));
        assert!(!WorkerAssignedShards::<Test>::contains_key(1));
        assign(3);
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            Error::<Test>::TaskAlreadyCompleted
        );
        no_room(1);
        check_index();
    });
}

#[test]
fn repeated_placements_survive_inactivity_exit_lowering_and_reregistration() {
    new_test_ext().execute_with(|| {
        register(1, 3);
        create_two_shard_task();
        create(5);
        create(6);
        assign(0);
        assign(1);
        assert_eq!(TaskRegistry::worker_assigned_shards(1), 3);
        assert_ok!(TaskRegistry::set_worker_active(
            RuntimeOrigin::signed(1),
            false
        ));
        check_index();
        assert_ok!(TaskRegistry::set_worker_active(
            RuntimeOrigin::signed(1),
            true
        ));
        no_room(2);
        register(1, 1);
        no_room(2);
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        assert!(TaskRegistry::worker_capabilities(1).is_none());
        check_index();
        request_and_complete_task(RuntimeOrigin::signed(CREATOR), 0);
        assert_eq!(TaskRegistry::worker_assigned_shards(1), 1);
        register(1, 1);
        no_room(2);
        register(1, 2);
        assign(2);
        check_index();
        request_and_complete_task(RuntimeOrigin::signed(CREATOR), 1);
        assert_eq!(TaskRegistry::worker_assigned_shards(1), 1);
        request_and_complete_task(RuntimeOrigin::signed(CREATOR), 2);
        check_index();
    });
}

#[test]
fn infeasible_flow_and_exhausted_fingerprint_group_do_not_consume_slots() {
    new_test_ext().execute_with(|| {
        register(1, 1);
        register(2, 2);
        for (worker, fp) in [(1, FINGERPRINT_A), (2, FINGERPRINT_B)] {
            assert_ok!(TaskRegistry::set_worker_runtime_fingerprints(
                RuntimeOrigin::signed(worker),
                fingerprints(&[fp])
            ));
        }
        create_two_shard_task();
        create(5);
        create(5);
        set_runtime_requirement(crate::TaskRuntimeRequirement::Fingerprint(FINGERPRINT_A));
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(5, 2), 1);
        assert_eq!(TaskRegistry::task_assignments(1)[0].worker_id, 1);
        no_room(2);
        check_index();
        set_runtime_requirement(crate::TaskRuntimeRequirement::Fingerprint(FINGERPRINT_B));
        assign(0);
        no_room(2);
        check_index();
    });
}

#[test]
fn release_rolls_back_earlier_workers_and_refunds_on_any_error() {
    new_test_ext().execute_with(|| {
        register(1, 1);
        register(2, 1);
        create_two_shard_task();
        assign(0);
        assert_ok!(TaskRegistry::request_task_completion(
            RuntimeOrigin::signed(CREATOR),
            0
        ));
        System::set_block_number(6);
        WorkerAssignedShards::<Test>::remove(2);
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            Error::<Test>::AssignmentCapacityInvariant
        );
        assert_eq!(TaskRegistry::worker_assigned_shards(1), 1);
        WorkerAssignedShards::<Test>::insert(2, 1);
        crate::TaskRewardEscrow::<Test>::remove(0);
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            Error::<Test>::EscrowInvariantViolated
        );
        assert_eq!(TaskRegistry::task_assignments(0).len(), 2);
        check_index();
        crate::TaskRewardEscrow::<Test>::insert(0, BUDGET);
        assert_ok!(TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0));
        check_index();
    });
}

#[test]
fn damaged_counters_and_orphan_rows_cannot_be_reused() {
    new_test_ext().execute_with(|| {
        register(1, 2);
        create(1);
        create(1);
        assign(0);
        let key = WorkerAssignedShards::<Test>::hashed_key_for(1);
        sp_io::storage::set(&key, &[0, 0, 0, 0, 0]);
        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), 1),
            Error::<Test>::AssignmentCapacityInvariant
        );
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(1, 2), 0);
        WorkerAssignedShards::<Test>::insert(1, 0);
        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), 1),
            Error::<Test>::AssignmentCapacityInvariant
        );
        WorkerAssignedShards::<Test>::insert(1, 1);
        TaskAssignments::<Test>::insert(1, TaskRegistry::task_assignments(0));
        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), 1),
            Error::<Test>::AssignmentCapacityInvariant
        );
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(1, 2), 0);
        TaskAssignments::<Test>::remove(1);
        check_index();
    });
}

fn legacy() {
    register(1, 5);
    create_two_shard_task();
    create(1);
    create(2);
    create(3);
    create(4);
    for id in 0..4 {
        assign(id);
    }
    assert_eq!(TaskRegistry::worker_assigned_shards(1), 5);
    register(1, 1);
    WorkerAssignedShards::<Test>::remove(1);
    StorageVersion::new(1).put::<TaskRegistry>();
}

#[test]
fn raw_backfill_resumes_without_double_count_and_preserves_legacy_debt() {
    new_test_ext().execute_with(|| {
        legacy();
        assert_ok!(TaskRegistry::deregister_worker(RuntimeOrigin::signed(1)));
        let before = TaskAssignments::<Test>::iter().collect::<Vec<_>>();
        let weight = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
        assert!(weight.ref_time() > 0);
        assert_eq!(AssignmentMigrateCursor::<Test>::get(), Some(before[1].0));
        assert_eq!(
            TaskRegistry::worker_assigned_shards(1),
            (before[0].1.len() + before[1].1.len()) as u32
        );
        register(1, 1);
        assert_noop!(
            TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), 4),
            Error::<Test>::StorageMigrationInProgress
        );
        for origin in [RuntimeOrigin::root(), RuntimeOrigin::signed(7)] {
            assert_noop!(
                TaskRegistry::auto_assign_epoch_tasks(origin, 4, 2),
                Error::<Test>::StorageMigrationInProgress
            );
        }
        <TaskRegistry as flchain_dpos::EpochObserver>::on_new_epoch(4);
        assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(4, 2), 0);
        assert_eq!(TaskRegistry::pending_tasks_by_epoch(4).as_slice(), &[4]);
        assert_noop!(
            TaskRegistry::request_task_completion(RuntimeOrigin::signed(CREATOR), 0),
            Error::<Test>::StorageMigrationInProgress
        );
        assert_noop!(
            TaskRegistry::complete_task(RuntimeOrigin::signed(7), 0),
            Error::<Test>::StorageMigrationInProgress
        );
        // Task epoch updates do not affect retained rows during the walk.
        assert_ok!(TaskRegistry::advance_task_epoch_unchecked(0));
        let _ = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(1)
        );
        assert_eq!(TaskRegistry::worker_assigned_shards(1), 5);
        let _ = <TaskRegistry as Hooks<u64>>::on_initialize(2);
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(2)
        );
        assert!(!AssignmentMigrateCursor::<Test>::exists());
        let _ = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
        assert_eq!(TaskAssignments::<Test>::iter().collect::<Vec<_>>(), before);
        check_index();
        for id in 0..4 {
            no_room(4);
            request_and_complete_task(RuntimeOrigin::signed(CREATOR), id);
            check_index();
        }
        assign(4);
        check_index();
    });
}

#[test]
fn malformed_legacy_page_is_atomic_and_blocks_retries_until_repaired() {
    new_test_ext().execute_with(|| {
        legacy();
        let before = TaskAssignments::<Test>::iter().collect::<Vec<_>>();
        let _ = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
        let used = TaskRegistry::worker_assigned_shards(1);
        let cursor = AssignmentMigrateCursor::<Test>::get();
        let key = TaskAssignments::<Test>::hashed_key_for(before[3].0);
        sp_io::storage::set(&key, &[0xff]);
        let _ = <TaskRegistry as Hooks<u64>>::on_initialize(1);
        assert!(AssignmentMigrationBlocked::<Test>::get());
        assert_eq!(AssignmentMigrateCursor::<Test>::get(), cursor);
        assert_eq!(TaskRegistry::worker_assigned_shards(1), used);
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(1)
        );
        TaskAssignments::<Test>::insert(before[3].0, &before[3].1);
        let _ = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
        assert_eq!(TaskRegistry::worker_assigned_shards(1), used);
        // Simulate an explicit state repair by a later reviewed upgrade.
        AssignmentMigrationBlocked::<Test>::kill();
        for block in 2..=3 {
            let _ = <TaskRegistry as Hooks<u64>>::on_initialize(block);
        }
        assert_eq!(
            StorageVersion::get::<TaskRegistry>(),
            StorageVersion::new(2)
        );
        check_index();
    });
}

#[test]
fn migration_rejects_bad_keys_duplicate_rows_invalid_cursor_and_dirty_destination() {
    for case in 0..10 {
        new_test_ext().execute_with(|| {
            legacy();
            match case {
                0 => {
                    let mut key = TaskAssignments::<Test>::final_prefix().to_vec();
                    key.push(0);
                    sp_io::storage::set(&key, &[0]);
                }
                1 => TaskAssignments::<Test>::mutate(0, |rows| {
                    let duplicate = rows[0].clone();
                    rows.try_push(duplicate).unwrap()
                }),
                2 => sp_io::storage::set(&AssignmentMigrateCursor::<Test>::hashed_key(), &[1]),
                3 => WorkerAssignedShards::<Test>::insert(1, 1),
                4 => crate::Tasks::<Test>::remove(0),
                5 => sp_io::storage::set(&TaskAssignments::<Test>::final_prefix(), &[0]),
                6 => sp_io::storage::set(&WorkerAssignedShards::<Test>::final_prefix(), &[0]),
                7 => AssignmentMigrateCursor::<Test>::put(0), // No counters.
                8 => {
                    AssignmentMigrateCursor::<Test>::put(99); // Missing source.
                    WorkerAssignedShards::<Test>::insert(1, 2);
                }
                _ => {
                    let _ = <TaskRegistry as Hooks<u64>>::on_runtime_upgrade();
                    WorkerAssignedShards::<Test>::insert(1, u32::MAX);
                }
            }
            for block in 1..=4 {
                let _ = <TaskRegistry as Hooks<u64>>::on_initialize(block);
            }
            assert_eq!(
                StorageVersion::get::<TaskRegistry>(),
                StorageVersion::new(1)
            );
            assert!(AssignmentMigrationBlocked::<Test>::get());
            assert_eq!(TaskRegistry::auto_assign_pending_tasks_bounded(4, 1), 0);
        });
    }
}

#[test]
fn conservation_matches_full_scan_for_mixed_page_sizes_and_epoch_orderings() {
    for seed in 0..16u64 {
        new_test_ext().execute_with(|| {
            for who in 1..=5 {
                register(who, ((seed + who) % 3 + 1) as u16);
            }
            for i in 0..8 {
                if (i + seed) % 2 == 0 {
                    create_two_shard_task();
                } else {
                    create(4);
                }
            }
            for turn in 0..24 {
                let epoch = 4 + ((turn + seed) % 2) as u32;
                TaskRegistry::auto_assign_pending_tasks_bounded(epoch, (turn % 4) as u32);
                let id = (turn * 5 + seed) % 8;
                match TaskRegistry::tasks(id).unwrap().status {
                    TaskStatus::Assigned if turn % 3 == 0 => {
                        request_and_complete_task(RuntimeOrigin::signed(CREATOR), id)
                    }
                    TaskStatus::Assigned => {
                        assert_ok!(TaskRegistry::advance_task_epoch_unchecked(id));
                    }
                    TaskStatus::Pending => {
                        let result = TaskRegistry::assign_task(RuntimeOrigin::signed(CREATOR), id);
                        assert!(
                            result.is_ok() || result == Err(Error::<Test>::NotEnoughWorkers.into())
                        );
                    }
                    _ => {}
                }
                check_index();
                for (who, used) in WorkerAssignedShards::<Test>::iter() {
                    let limit = TaskRegistry::worker_capabilities(who)
                        .unwrap()
                        .max_concurrent_shards;
                    assert!(used > 0 && used <= u32::from(limit));
                }
            }
        });
    }
}
