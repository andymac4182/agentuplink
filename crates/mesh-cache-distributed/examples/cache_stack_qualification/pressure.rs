//! Exercise two disk stores contending for the last shared admission slot.

use super::VALUE_TTL;
use mesh_cache::{
    admission::TierBudget,
    disk::{DiskError, DiskStore, DiskStoreConfig},
};
use meshmallow_cache_distributed::Store;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{sync::Barrier, time::timeout};

const LIMIT: Duration = Duration::from_secs(3);
const VALUE: &[u8] = b"bounded";

async fn verify_hit(store: &DiskStore, key: &[u8]) -> bool {
    matches!(timeout(LIMIT, store.get(key)).await, Ok(Ok(Some(hit))) if hit.value == VALUE)
}

pub(super) struct DiskPressureOutcome {
    pub(super) passed: bool,
    pub(super) first_admissions: usize,
    pub(super) rejections: usize,
    pub(super) winning_store: String,
    pub(super) admitted_value_hit: bool,
    pub(super) recovered_admission: bool,
    pub(super) recovered_value_hit: bool,
    pub(super) budget_released: bool,
}

pub(super) async fn run_disk_pressure(root: &Path) -> Result<DiskPressureOutcome, String> {
    let disk_budget = Arc::new(TierBudget::new(64 * 1024, 1));
    let left = DiskStore::open(DiskStoreConfig::new(
        root.join("left"),
        Arc::clone(&disk_budget),
        Arc::new(TierBudget::new(64 * 1024, 4)),
    ))
    .await
    .map_err(|error| error.to_string())?;
    let right = match DiskStore::open(DiskStoreConfig::new(
        root.join("right"),
        Arc::clone(&disk_budget),
        Arc::new(TierBudget::new(64 * 1024, 4)),
    ))
    .await
    {
        Ok(right) => right,
        Err(error) => {
            left.close()
                .await
                .map_err(|close_error| close_error.to_string())?;
            return Err(error.to_string());
        }
    };
    let start = Barrier::new(2);
    let attempt = async |store: &DiskStore, key: &[u8]| {
        start.wait().await;
        timeout(LIMIT, store.put(key, VALUE, VALUE_TTL)).await
    };
    let left_key = b"pressure-left".as_slice();
    let right_key = b"pressure-right".as_slice();
    let (left_result, right_result) =
        tokio::join!(attempt(&left, left_key), attempt(&right, right_key),);
    let results = [&left_result, &right_result];
    let first_admissions = results
        .iter()
        .filter(|result| matches!(result, Ok(Ok(()))))
        .count();
    let rejections = results
        .iter()
        .filter(|result| matches!(result, Ok(Err(DiskError::Capacity))))
        .count();

    let order = match (left_result, right_result) {
        (Ok(Ok(())), Ok(Err(DiskError::Capacity))) => {
            Some(("left", &left, left_key, &right, right_key))
        }
        (Ok(Err(DiskError::Capacity)), Ok(Ok(()))) => {
            Some(("right", &right, right_key, &left, left_key))
        }
        _ => None,
    };
    let (winning_store, admitted_value_hit, recovered_admission, recovered_value_hit) =
        if let Some((name, winner, key, other, retry_key)) = order {
            let hit = verify_hit(winner, key).await;
            let released = matches!(timeout(LIMIT, winner.invalidate(key)).await, Ok(Ok(())));
            let admitted = released
                && matches!(
                    timeout(LIMIT, other.put(retry_key, VALUE, VALUE_TTL)).await,
                    Ok(Ok(()))
                );
            let recovered = admitted && verify_hit(other, retry_key).await;
            (name, hit, admitted, recovered)
        } else {
            ("none", false, false, false)
        };
    let one_entry_still_charged = recovered_admission && disk_budget.available_entries() == 0;
    let left_close = left.close().await;
    let right_close = right.close().await;
    left_close.map_err(|error| error.to_string())?;
    right_close.map_err(|error| error.to_string())?;
    let budget_released = disk_budget.available_bytes() == disk_budget.byte_limit()
        && disk_budget.available_entries() == disk_budget.entry_limit();
    Ok(DiskPressureOutcome {
        passed: first_admissions == 1
            && rejections == 1
            && admitted_value_hit
            && recovered_admission
            && recovered_value_hit
            && one_entry_still_charged
            && budget_released,
        first_admissions,
        rejections,
        winning_store: winning_store.to_owned(),
        admitted_value_hit,
        recovered_admission,
        recovered_value_hit,
        budget_released,
    })
}
