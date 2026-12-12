//! Read-only projection of the original Ruoshui Feishu Docx Comment Owner.
//!
//! This is not a competing ledger or approval authority. The private Runner
//! transport may use it only after checking the exact Project/Native provider.
//! The existing Python Owner remains the only writer to its SQLite state.

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use webcodex_core::plugin::{
    validate_ruoshui_comment_private_preview, RuoshuiCommentPrivatePreview,
};

const ORIGINAL_OWNER_LEDGER: &str =
    "/home/ghrunner/.ruoshui-ai-os/state/feishu-doc-comments/owner.sqlite";

/// Runner-private lookup; no caller-controlled file location or SQL.
pub fn read_ruoshui_existing_comment_preview(
    preview_id: &str,
) -> Result<RuoshuiCommentPrivatePreview, &'static str> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    read_prepared_preview_at(preview_id, Path::new(ORIGINAL_OWNER_LEDGER), now)
}

fn read_prepared_preview_at(
    preview_id: &str,
    ledger: &Path,
    now: u64,
) -> Result<RuoshuiCommentPrivatePreview, &'static str> {
    if preview_id.len() != 32
        || !preview_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("ruoshui_comment_preview_id_invalid");
    }

    for component in ledger.ancestors() {
        let metadata = std::fs::symlink_metadata(component)
            .map_err(|_| "ruoshui_comment_ledger_unavailable")?;
        if metadata.file_type().is_symlink() {
            return Err("ruoshui_comment_ledger_unavailable");
        }
    }
    if !ledger.is_file() {
        return Err("ruoshui_comment_ledger_unavailable");
    }
    let db = Connection::open_with_flags(
        ledger,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "ruoshui_comment_ledger_unavailable")?;
    let mut query = db
        .prepare(
            "SELECT document,content,body_sha,state,expires FROM comment_previews WHERE pid=?1",
        )
        .map_err(|_| "ruoshui_comment_ledger_unavailable")?;
    let row: Option<(String, String, String, String, i64)> = query
        .query_row([preview_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .optional()
        .map_err(|_| "ruoshui_comment_ledger_unavailable")?;
    let Some((document, content, recorded_sha, state, expires)) = row else {
        return Err("ruoshui_comment_preview_unknown");
    };
    if state != "PREPARED"
        || expires <= 0
        || now >= expires as u64
        || (expires as u64).saturating_sub(now) > 900
    {
        return Err("ruoshui_comment_preview_expired_or_consumed");
    }

    let checksum = format!(
        "{:x}",
        Sha256::digest(format!("{document}\0{content}").as_bytes())
    );
    if checksum != recorded_sha {
        return Err("ruoshui_comment_preview_tampered");
    }
    let content_sha = format!("{:x}", Sha256::digest(content.as_bytes()));
    let mut target = Sha256::new();
    target.update(b"ruoshui:feishu:docx-comment\0");
    target.update(document.as_bytes());
    target.update(b"\0");
    target.update(content_sha.as_bytes());
    target.update(b"\0");
    target.update(preview_id.as_bytes());
    let preview = RuoshuiCommentPrivatePreview {
        state: "PREPARED_PREVIEW_HOST_READBACK_ONLY".into(),
        preview_id: preview_id.into(),
        document_token: document,
        comment_text: content,
        comment_sha256: content_sha,
        target_scope_sha256: format!("{:x}", target.finalize()),
        expires_at_unix: expires as u64,
        identity_authority_verified: false,
        runtime_tool_admitted: false,
        approval_granted: false,
        external_write_performed: false,
    };
    validate_ruoshui_comment_private_preview(&preview)
        .map_err(|_| "ruoshui_comment_preview_tampered")?;
    Ok(preview)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_owner_state_is_read_without_authority_or_approval_code() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("owner.sqlite");
        let pid = "a".repeat(32);
        let doc = "doxcnExistingDocument12345";
        let content = "第一行\n第二行完整正文";
        let checksum = format!(
            "{:x}",
            Sha256::digest(format!("{doc}\0{content}").as_bytes())
        );
        {
            let db = Connection::open(&ledger).unwrap();
            db.execute_batch(
                "CREATE TABLE comment_previews (pid TEXT PRIMARY KEY, document TEXT, content TEXT, body_sha TEXT, state TEXT, expires INTEGER)"
            ).unwrap();
            db.execute(
                "INSERT INTO comment_previews VALUES (?1,?2,?3,?4,'PREPARED',1500)",
                (&pid, doc, content, &checksum),
            )
            .unwrap();
        }
        let p = read_prepared_preview_at(&pid, &ledger, 1000).unwrap();
        assert_eq!(p.document_token, doc);
        assert_eq!(p.comment_text, content);
        assert!(!p.runtime_tool_admitted);
        assert!(!p.identity_authority_verified);
        assert!(!p.approval_granted);
        assert!(!p.external_write_performed);
        let value = serde_json::to_value(p).unwrap();
        for name in [
            "approval_code",
            "salt",
            "approval_hash",
            "host_action_receipt",
        ] {
            assert!(value.get(name).is_none());
        }
        assert!(read_prepared_preview_at(&pid, &ledger, 1500).is_err());
        {
            let db = Connection::open(&ledger).unwrap();
            db.execute(
                "UPDATE comment_previews SET content='tampered' WHERE pid=?1",
                [&pid],
            )
            .unwrap();
        }
        assert_eq!(
            read_prepared_preview_at(&pid, &ledger, 1000).err(),
            Some("ruoshui_comment_preview_tampered"),
        );
    }

    #[test]
    fn missing_ledger_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("missing.sqlite");
        assert!(read_prepared_preview_at(&"a".repeat(32), &file, 1000).is_err());
        assert!(!file.exists());
        assert!(read_prepared_preview_at("../other", &file, 1000).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_ledger_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let actual = dir.path().join("owner.sqlite");
        Connection::open(&actual).unwrap();
        let link = dir.path().join("link.sqlite");
        std::os::unix::fs::symlink(&actual, &link).unwrap();
        assert_eq!(
            read_prepared_preview_at(&"a".repeat(32), &link, 1000).err(),
            Some("ruoshui_comment_ledger_unavailable"),
        );
    }
}
