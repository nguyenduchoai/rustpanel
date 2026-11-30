//! Backup transfers run one at a time, independently of the privileged site mutation lock.
use mpn_protocol::RootResponse;
use std::{path::Path, sync::Mutex};
use uuid::Uuid;

static ACTIVE: Mutex<Option<Uuid>> = Mutex::new(None);

pub(super) struct Slot;

impl Slot {
    pub(super) fn acquire(id: Uuid) -> Option<Self> {
        let mut active = ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
        if active.is_some() {
            return None;
        }
        *active = Some(id);
        Some(Self)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        *ACTIVE.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

pub(super) fn query(dir: &Path, id: Uuid) -> RootResponse {
    let active = ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
    let mut receipt = crate::operation_journal::query(dir, id, *active == Some(id));
    if active.is_some()
        && receipt
            .data
            .as_ref()
            .is_some_and(|d| d["status"] == "absent")
    {
        receipt.data = Some(serde_json::json!({ "status": "waiting", "result": null }));
    }
    receipt
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_active_transfer_is_running_and_past_receipts_survive() {
        let t = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let other = Uuid::new_v4();
        let phase = |id| {
            query(t.path(), id).data.unwrap()["status"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let slot = Slot::acquire(id).unwrap();
        assert_eq!(phase(id), "in_progress");
        assert_eq!(phase(other), "waiting");
        assert!(Slot::acquire(other).is_none());
        std::fs::write(
            t.path().join(other.to_string()),
            br#"{"digest":"old","result":null}"#,
        )
        .unwrap();
        assert_eq!(phase(other), "interrupted");
        drop(slot);
        assert_eq!(phase(id), "absent");
    }
}
