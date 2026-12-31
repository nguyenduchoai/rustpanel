//! Persist operation identity before touching the host. The helper holds its execution lock
//! throughout each mutation. An unfinished entry surviving a helper restart stays indeterminate.
use mpn_protocol::{RootRequest, RootResponse};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct Receipt {
    digest: String,
    result: Option<RootResponse>,
    #[serde(default)]
    closed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    resumable_recovery: bool,
}

pub(crate) fn uncertain(message: impl Into<String>) -> RootResponse {
    RootResponse {
        data: Some(json!({"operation_uncertain":true})),
        ..RootResponse::err(message)
    }
}

fn read(path: &Path) -> Result<Option<Receipt>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn query(dir: &Path, id: Uuid, helper_busy: bool) -> RootResponse {
    let data = match read(&dir.join(id.to_string())) {
        Ok(None) => json!({"status":if helper_busy {"in_progress"}else{"absent"},"result":null}),
        Ok(Some(Receipt { closed: true, .. })) => json!({"status":"closed","result":null}),
        Ok(Some(Receipt {
            result: Some(r), ..
        })) => {
            json!({"status":"completed","result":{"success":r.ok,"message":r.message,"data":r.data}})
        }
        Ok(Some(Receipt {
            resumable_recovery: true,
            ..
        })) if !helper_busy => json!({"status":"absent","result":null}),
        Ok(Some(_)) => {
            json!({"status":if helper_busy { "in_progress" } else { "interrupted" }, "result":null})
        }
        Err(e) => return uncertain(e),
    };
    RootResponse {
        data: Some(data),
        ..RootResponse::ok("Operation receipt")
    }
}

pub(crate) fn query_logs(dir: &Path, id: Uuid) -> RootResponse {
    const MAX_LINES: usize = 200;
    const MAX_BYTES: usize = 16 * 1024;
    let data = match read(&dir.join(id.to_string())) {
        Ok(None) => json!({"found": false, "logs": []}),
        Ok(Some(Receipt {
            result: Some(r), ..
        })) => {
            let msg = crate::security_triage::redact_sensitive(&r.message);
            let mut lines: Vec<String> = r
                .logs
                .iter()
                .rev()
                .take(MAX_LINES)
                .map(|l| crate::security_triage::redact_sensitive(l))
                .collect();
            lines.reverse();
            let mut total = 0usize;
            let mut kept = Vec::new();
            for line in lines.into_iter().rev() {
                if total + line.len() + 1 > MAX_BYTES && !kept.is_empty() {
                    break;
                }
                total += line.len() + 1;
                kept.push(line);
            }
            kept.reverse();
            json!({
                "found": true,
                "ok": r.ok,
                "message": msg,
                "logs": kept,
            })
        }
        Ok(Some(Receipt { closed: true, .. })) => {
            json!({"found": false, "status": "closed", "logs": []})
        }
        Ok(Some(_)) => {
            json!({"found": false, "status": "in_progress", "logs": []})
        }
        Err(e) => return RootResponse::err(e),
    };
    RootResponse {
        data: Some(data),
        ..RootResponse::ok("Operation logs")
    }
}

pub(crate) fn close(dir: &Path, id: Uuid) -> RootResponse {
    let current = query(dir, id, false);
    if !current.ok
        || matches!(
            current.data.as_ref().and_then(|v| v["status"].as_str()),
            Some("completed" | "closed")
        )
    {
        return current;
    }
    let result = (|| -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec(&Receipt {
            closed: true,
            resumable_recovery: false,
            result: None,
            digest: String::new(),
        })
        .map_err(|e| e.to_string())?;
        crate::atomic_file::replace(&dir.join(id.to_string()), &bytes, 0o600)
            .map_err(|e| e.to_string())
    })();
    match result {
        Ok(()) => query(dir, id, false),
        Err(e) => uncertain(e),
    }
}

pub(crate) fn apply(
    dir: &Path,
    id: Uuid,
    cmd: &RootRequest,
    run: impl FnOnce() -> RootResponse,
) -> RootResponse {
    let digest = match serde_json::to_vec(cmd) {
        Ok(payload) => hex::encode(Sha256::digest(payload)),
        Err(e) => return RootResponse::err(e.to_string()),
    };
    let path = dir.join(id.to_string());
    // Only fresh-site restores have their own durable ownership/ready markers and can
    // re-enter after process death without replaying a published database import.
    let resumable = matches!(cmd, RootRequest::LocalSiteCommand {create:true,command,..}
        if matches!(command.as_ref(),RootRequest::RecoverLocalSite{..}));
    match read(&path) {
        Ok(Some(receipt)) if receipt.closed => return uncertain("Operation explicitly closed"),
        Ok(Some(receipt)) if receipt.digest != digest => {
            return RootResponse::err("Operation ID reused with different content")
        }
        Ok(Some(Receipt {
            resumable_recovery: true,
            result: None,
            ..
        })) if resumable => (),
        Ok(Some(receipt)) => {
            return receipt
                .result
                .unwrap_or_else(|| uncertain("Prior execution has no terminal receipt"))
        }
        Ok(None) => (),
        Err(e) => return uncertain(e),
    }
    let save = |result| -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec(&Receipt {
            digest: digest.clone(),
            result,
            closed: false,
            resumable_recovery: resumable,
        })
        .map_err(|e| e.to_string())?;
        crate::atomic_file::replace(&path, &bytes, 0o600).map_err(|e| e.to_string())
    };
    if let Err(e) = save(None) {
        return RootResponse::err(format!("Cannot record operation: {e}"));
    }
    let result = run();
    if let Err(e) = save(Some(result.clone())) {
        return uncertain(format!("Cannot persist terminal receipt: {e}"));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn results_survive_reopen_and_closed_ids_never_start_work() {
        let dir = std::env::temp_dir().join(format!("mpn-receipts-{}", Uuid::new_v4()));
        let id = Uuid::new_v4();
        let calls = Cell::new(0);
        let run = || {
            calls.set(calls.get() + 1);
            RootResponse::ok("applied")
        };
        assert!(apply(&dir, id, &RootRequest::Ping, run).ok);
        assert!(apply(&dir, id, &RootRequest::Ping, run).ok);
        assert_eq!(calls.get(), 1);
        assert_eq!(
            query(&dir, id, false).data.unwrap()["result"]["message"],
            "applied"
        );
        assert_eq!(close(&dir, id).data.unwrap()["status"], "completed");
        let other = Uuid::new_v4();
        assert_eq!(close(&dir, other).data.unwrap()["status"], "closed");
        assert_eq!(query(&dir, other, false).data.unwrap()["status"], "closed");
        assert!(!apply(&dir, other, &RootRequest::Ping, run).ok);
        assert_eq!(calls.get(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nonterminal_receipt_requires_reconciliation() {
        let dir = std::env::temp_dir().join(format!("mpn-receipts-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let id = Uuid::new_v4();
        fs::write(
            dir.join(id.to_string()),
            br#"{"digest":"orphan","result":null}"#,
        )
        .unwrap();
        assert_eq!(query(&dir, id, true).data.unwrap()["status"], "in_progress");
        assert_eq!(
            query(&dir, id, false).data.unwrap()["status"],
            "interrupted"
        );
        assert_eq!(close(&dir, id).data.unwrap()["status"], "closed");
        fs::remove_dir_all(dir).unwrap();
    }
}
