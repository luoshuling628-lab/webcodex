//! Narrow revocable WeChat local-archive pregrant in existing WebCodex SQLite.
//! No model-facing enrollment. Consent provenance is a separate Host gate.
use super::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use uuid::Uuid;

pub const MAX_WECHAT_GRANT_SECONDS: i64 = 30 * 86400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatGrantScope {
    pub user: String,
    pub oauth_client: String,
    pub project: String,
    pub root_sha256: String,
    pub runner: String,
    pub runner_instance: String,
    pub provider_instance: String,
    pub consent_receipt: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatGrant {
    pub id: String,
    pub scope: WechatGrantScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatTaskReservation {
    pub new: bool,
    pub task_id: String,
    /// The state of this exact reservation at the time of the transaction.
    /// Existing UNKNOWN/COMPLETE/FAILED must never create a second worker.
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatTaskReadback {
    pub task_id: String,
    pub state: String,
}

fn clean_id(value: &str) -> bool {
    (1..=190).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
}
fn hex(value: &str, count: usize) -> bool {
    value.len() == count
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl WechatGrantScope {
    fn validate(&self) -> anyhow::Result<()> {
        for value in [
            &self.user,
            &self.oauth_client,
            &self.project,
            &self.runner,
            &self.runner_instance,
            &self.provider_instance,
            &self.consent_receipt,
        ] {
            anyhow::ensure!(clean_id(value), "WECHAT_GRANT_SCOPE_INVALID");
        }
        anyhow::ensure!(hex(&self.root_sha256, 64), "WECHAT_GRANT_ROOT_INVALID");
        anyhow::ensure!(
            self.issued_at > 0
                && self.expires_at > self.issued_at
                && self.expires_at - self.issued_at <= MAX_WECHAT_GRANT_SECONDS,
            "WECHAT_GRANT_TIME_INVALID"
        );
        Ok(())
    }
}

impl Database {
    // Only an independently authenticated Host-owned consent handler may call
    // this. Model args and OAuth identity alone are not user enrollment.
    pub fn enroll_ruoshui_wechat_grant(
        &self,
        scope: &WechatGrantScope,
        now: i64,
    ) -> anyhow::Result<String> {
        scope.validate()?;
        anyhow::ensure!(
            now >= scope.issued_at && now < scope.expires_at,
            "WECHAT_GRANT_EXPIRED"
        );
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wc_ruoshui_wechat_grants
             WHERE user_id=?1 AND oauth_client=?2 AND runner=?3
             AND revoked_at IS NULL AND expires_at>?4",
            params![scope.user, scope.oauth_client, scope.runner, now],
            |r| r.get(0),
        )?;
        anyhow::ensure!(n == 0, "WECHAT_GRANT_AMBIGUOUS_ENROLLMENT");
        let id = format!("wc_rswg_{}", Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO wc_ruoshui_wechat_grants
             (id,user_id,oauth_client,project,root_sha256,runner,runner_instance,
              provider_instance,consent_receipt,issued_at,expires_at,revoked_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,NULL)",
            params![
                id,
                scope.user,
                scope.oauth_client,
                scope.project,
                scope.root_sha256,
                scope.runner,
                scope.runner_instance,
                scope.provider_instance,
                scope.consent_receipt,
                scope.issued_at,
                scope.expires_at
            ],
        )?;
        tx.commit()?;
        Ok(id)
    }

    // Returns exactly one live enrolled Project for the authenticated user,
    // OAuth client and exact Runner/provider instance. Never guess a Project.
    pub fn lookup_ruoshui_wechat_grant(
        &self,
        user: &str,
        oauth: &str,
        runner: &str,
        runner_instance: &str,
        provider_instance: &str,
        now: i64,
    ) -> anyhow::Result<Option<WechatGrant>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let mut stmt = conn.prepare(
            "SELECT id,user_id,oauth_client,project,root_sha256,runner,runner_instance,
             provider_instance,consent_receipt,issued_at,expires_at
             FROM wc_ruoshui_wechat_grants WHERE user_id=?1 AND oauth_client=?2
             AND runner=?3 AND runner_instance=?4 AND provider_instance=?5
             AND revoked_at IS NULL AND issued_at<=?6 AND expires_at>?6 LIMIT 2",
        )?;
        let found = stmt
            .query_map(
                params![user, oauth, runner, runner_instance, provider_instance, now],
                |r| {
                    Ok(WechatGrant {
                        id: r.get(0)?,
                        scope: WechatGrantScope {
                            user: r.get(1)?,
                            oauth_client: r.get(2)?,
                            project: r.get(3)?,
                            root_sha256: r.get(4)?,
                            runner: r.get(5)?,
                            runner_instance: r.get(6)?,
                            provider_instance: r.get(7)?,
                            consent_receipt: r.get(8)?,
                            issued_at: r.get(9)?,
                            expires_at: r.get(10)?,
                        },
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        anyhow::ensure!(found.len() <= 1, "WECHAT_GRANT_AMBIGUOUS");
        Ok(found.into_iter().next())
    }

    pub fn revoke_ruoshui_wechat_grant(
        &self,
        id: &str,
        user: &str,
        oauth: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(now > 0, "WECHAT_GRANT_TIME_INVALID");
        let conn = self.lock_connection(StoreDomain::Core);
        Ok(conn.execute(
            "UPDATE wc_ruoshui_wechat_grants SET revoked_at=?1 WHERE id=?2
             AND user_id=?3 AND oauth_client=?4 AND revoked_at IS NULL",
            params![now, id, user, oauth],
        )? == 1)
    }

    // Key must be Host-owned, verified stable across retries (NOT a freshly
    // generated enqueue UUID and NOT a model-provided argument).
    pub fn reserve_ruoshui_wechat_task(
        &self,
        grant: &str,
        stable_key: &str,
        request_fingerprint: &str,
        now: i64,
    ) -> anyhow::Result<WechatTaskReservation> {
        anyhow::ensure!(
            hex(stable_key, 64) && hex(request_fingerprint, 64),
            "WECHAT_TASK_STABLE_KEY_MISSING"
        );
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wc_ruoshui_wechat_grants WHERE id=?1
             AND revoked_at IS NULL AND issued_at<=?2 AND expires_at>?2",
            params![grant, now],
            |r| r.get(0),
        )?;
        anyhow::ensure!(active == 1, "WECHAT_TASK_GRANT_NOT_ACTIVE");
        let prev: Option<(String, String, String)> = tx
            .query_row(
                "SELECT fingerprint,task_id,state FROM wc_ruoshui_wechat_tasks
             WHERE stable_key=?1 AND grant_id=?2",
                params![stable_key, grant],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((fingerprint, task_id, state)) = prev {
            anyhow::ensure!(
                fingerprint == request_fingerprint,
                "WECHAT_TASK_REPLAY_COLLISION"
            );
            tx.commit()?;
            return Ok(WechatTaskReservation {
                new: false,
                task_id,
                state,
            });
        }
        // All fixed archives on one logical Runner share the same Windows UI.
        // A grant-local lock is insufficient: two independently authorized
        // accounts/projects could otherwise manipulate the same browser at
        // the same time. Include revoked/expired historical grants because
        // an UNKNOWN worker does not disappear when a grant is revoked.
        // Hold the SQLite IMMEDIATE transaction across this check + INSERT.
        let pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wc_ruoshui_wechat_tasks t
             JOIN wc_ruoshui_wechat_grants active_owner ON active_owner.id=?1
             JOIN wc_ruoshui_wechat_grants existing_owner ON existing_owner.id=t.grant_id
             WHERE existing_owner.runner=active_owner.runner
               AND t.state IN ('RESERVED','DISPATCHED','UNKNOWN')",
            [grant],
            |r| r.get(0),
        )?;
        anyhow::ensure!(pending == 0, "WECHAT_RUNNER_ARCHIVE_UNRECONCILED");
        let task_id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO wc_ruoshui_wechat_tasks
             (stable_key,grant_id,fingerprint,task_id,state,created_at,updated_at)
             VALUES (?1,?2,?3,?4,'RESERVED',?5,?5)",
            params![stable_key, grant, request_fingerprint, task_id, now],
        )?;
        tx.commit()?;
        Ok(WechatTaskReservation {
            new: true,
            task_id,
            state: "RESERVED".to_string(),
        })
    }

    /// Read-only reconciliation after a transport failure or Server restart.
    /// Scope is taken from the independently authenticated Server OAuth user
    /// and client. A revoked/expired grant can still read its historical tasks,
    /// but cannot reserve or dispatch any new work. Never return a stable key.
    pub fn read_ruoshui_wechat_task(
        &self,
        user: &str,
        oauth: &str,
        grant: &str,
        task_id: &str,
    ) -> anyhow::Result<Option<WechatTaskReadback>> {
        anyhow::ensure!(
            clean_id(user) && clean_id(oauth) && clean_id(grant) && clean_id(task_id),
            "WECHAT_TASK_READBACK_SCOPE_INVALID"
        );
        let conn = self.lock_connection(StoreDomain::Core);
        conn.query_row(
            "SELECT t.task_id,t.state FROM wc_ruoshui_wechat_tasks t
             JOIN wc_ruoshui_wechat_grants g ON g.id=t.grant_id
             WHERE t.grant_id=?1 AND t.task_id=?2
             AND g.user_id=?3 AND g.oauth_client=?4",
            params![grant, task_id, user, oauth],
            |r| {
                Ok(WechatTaskReadback {
                    task_id: r.get(0)?,
                    state: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    /// GET-only recovery for an RPC response lost before the caller learned
    /// the task ID. This is the *latest observed task*, NOT a cryptographic
    /// attribution to a particular chat message; no key or payload is returned.
    /// Owner-scoped read survives expiration/revocation. Never reserves work.
    pub fn read_ruoshui_wechat_latest_task(
        &self,
        user: &str,
        oauth: &str,
        grant: &str,
    ) -> anyhow::Result<Option<WechatTaskReadback>> {
        anyhow::ensure!(
            clean_id(user) && clean_id(oauth) && clean_id(grant),
            "WECHAT_TASK_READBACK_SCOPE_INVALID"
        );
        let conn = self.lock_connection(StoreDomain::Core);
        conn.query_row(
            "SELECT t.task_id,t.state FROM wc_ruoshui_wechat_tasks t
             JOIN wc_ruoshui_wechat_grants g ON g.id=t.grant_id
             WHERE t.grant_id=?1 AND g.user_id=?2 AND g.oauth_client=?3
             ORDER BY t.created_at DESC,t.updated_at DESC,t.task_id DESC LIMIT 1",
            params![grant, user, oauth],
            |r| Ok(WechatTaskReadback {
                task_id: r.get(0)?,
                state: r.get(1)?,
            }),
        )
        .optional()
        .map_err(Into::into)
    }

    // UNKNOWN is never silently replayed. Only a separate Owner receipt can
    // justify the terminal COMPLETE/FAILED transition.
    pub fn reconcile_ruoshui_wechat_task(
        &self,
        grant: &str,
        task_id: &str,
        prior: &str,
        next: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(
            matches!(
                (prior, next),
                ("RESERVED", "DISPATCHED")
                    | ("RESERVED", "UNKNOWN")
                    | ("DISPATCHED", "UNKNOWN")
                    | ("DISPATCHED", "COMPLETE")
                    | ("DISPATCHED", "FAILED")
                    | ("UNKNOWN", "COMPLETE")
                    | ("UNKNOWN", "FAILED")
                    | ("RESERVED", "FAILED")
            ),
            "WECHAT_TASK_TRANSITION_DENIED"
        );
        let conn = self.lock_connection(StoreDomain::Core);
        Ok(conn.execute(
            "UPDATE wc_ruoshui_wechat_tasks SET state=?1,updated_at=?2
             WHERE grant_id=?3 AND task_id=?4 AND state=?5 AND updated_at<=?2",
            params![next, now, grant, task_id, prior],
        )? == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    const NOW: i64 = 1797250000;
    fn spec() -> WechatGrantScope {
        WechatGrantScope {
            user: "ruoshui-user".into(),
            oauth_client: "chatgpt-client".into(),
            project: "agent:ruoshui-project".into(),
            root_sha256: "a".repeat(64),
            runner: "ruoshui-runner".into(),
            runner_instance: "runner-v1".into(),
            provider_instance: "provider-v1".into(),
            consent_receipt: "real-host-consent".into(),
            issued_at: NOW - 60,
            expires_at: NOW + 3600,
        }
    }
    fn open(t: &tempfile::TempDir) -> Database {
        Database::open(&t.path().join("webcodex.db")).unwrap()
    }
    #[test]
    fn enrollment_revocation_and_restart_are_persistent() {
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let id = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        assert!(db.enroll_ruoshui_wechat_grant(&spec(), NOW).is_err());
        drop(db);
        let db = open(&temp);
        assert_eq!(
            db.lookup_ruoshui_wechat_grant(
                "ruoshui-user",
                "chatgpt-client",
                "ruoshui-runner",
                "runner-v1",
                "provider-v1",
                NOW
            )
            .unwrap()
            .unwrap()
            .id,
            id
        );
        assert!(!db
            .revoke_ruoshui_wechat_grant(&id, "other", "chatgpt-client", NOW + 1)
            .unwrap());
        assert!(db
            .revoke_ruoshui_wechat_grant(&id, "ruoshui-user", "chatgpt-client", NOW + 1)
            .unwrap());
        assert!(db
            .lookup_ruoshui_wechat_grant(
                "ruoshui-user",
                "chatgpt-client",
                "ruoshui-runner",
                "runner-v1",
                "provider-v1",
                NOW + 2
            )
            .unwrap()
            .is_none());
        assert!(db
            .reserve_ruoshui_wechat_task(&id, &"a".repeat(64), &"b".repeat(64), NOW + 2)
            .is_err());
    }
    #[test]
    fn unknown_reservation_survives_restart_and_never_replays() {
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let id = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        let first = db
            .reserve_ruoshui_wechat_task(&id, &"a".repeat(64), &"b".repeat(64), NOW)
            .unwrap();
        assert!(first.new);
        assert_eq!(first.state, "RESERVED");
        assert!(db
            .reconcile_ruoshui_wechat_task(&id, &first.task_id, "RESERVED", "DISPATCHED", NOW + 1)
            .unwrap());
        assert!(db
            .reconcile_ruoshui_wechat_task(&id, &first.task_id, "DISPATCHED", "UNKNOWN", NOW + 2)
            .unwrap());
        drop(db);
        let db = open(&temp);
        let replay = db
            .reserve_ruoshui_wechat_task(&id, &"a".repeat(64), &"b".repeat(64), NOW + 3)
            .unwrap();
        assert!(!replay.new);
        assert_eq!(replay.state, "UNKNOWN");
        assert_eq!(replay.task_id, first.task_id);
        let status = db
            .read_ruoshui_wechat_task("ruoshui-user", "chatgpt-client", &id, &first.task_id)
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "UNKNOWN");
        assert!(db.read_ruoshui_wechat_task("other-user", "chatgpt-client", &id, &first.task_id).unwrap().is_none());
        assert!(db.read_ruoshui_wechat_task("ruoshui-user", "other-client", &id, &first.task_id).unwrap().is_none());
        assert!(db
            .reserve_ruoshui_wechat_task(&id, &"c".repeat(64), &"d".repeat(64), NOW + 3)
            .is_err());
        assert!(db
            .reconcile_ruoshui_wechat_task(&id, &first.task_id, "UNKNOWN", "COMPLETE", NOW + 4)
            .unwrap());
        let terminal = db
            .reserve_ruoshui_wechat_task(&id, &"a".repeat(64), &"b".repeat(64), NOW + 5)
            .unwrap();
        assert!(!terminal.new);
        assert_eq!(terminal.task_id, first.task_id);
        assert_eq!(terminal.state, "COMPLETE");
        assert!(
            db.reserve_ruoshui_wechat_task(&id, &"c".repeat(64), &"d".repeat(64), NOW + 5)
                .unwrap()
                .new
        );
    }
    #[test]
    fn revoked_grant_does_not_erase_task_readback_or_allow_new_dispatch() {
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let grant = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        let reserved = db
            .reserve_ruoshui_wechat_task(&grant, &"a".repeat(64), &"b".repeat(64), NOW)
            .unwrap();
        assert!(db.revoke_ruoshui_wechat_grant(&grant, "ruoshui-user", "chatgpt-client", NOW + 1).unwrap());
        assert!(db.reserve_ruoshui_wechat_task(&grant, &"a".repeat(64), &"b".repeat(64), NOW + 2).is_err());
        drop(db);
        let db = open(&temp);
        let existing = db
            .read_ruoshui_wechat_task("ruoshui-user", "chatgpt-client", &grant, &reserved.task_id)
            .unwrap()
            .unwrap();
        assert_eq!(existing.state, "RESERVED");
    }

    #[test]
    fn latest_owner_scoped_readback_recovers_a_lost_task_id_without_dispatch() {
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let grant = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        assert!(db.read_ruoshui_wechat_latest_task("ruoshui-user", "chatgpt-client", &grant).unwrap().is_none());
        let first = db.reserve_ruoshui_wechat_task(
            &grant, &"a".repeat(64), &"b".repeat(64), NOW
        ).unwrap();
        assert!(db.read_ruoshui_wechat_latest_task(
            "other-user", "chatgpt-client", &grant
        ).unwrap().is_none());
        assert!(db.read_ruoshui_wechat_latest_task(
            "ruoshui-user", "other-client", &grant
        ).unwrap().is_none());
        assert!(db.reconcile_ruoshui_wechat_task(
            &grant, &first.task_id, "RESERVED", "UNKNOWN", NOW + 1
        ).unwrap());
        drop(db);
        let db = open(&temp);
        let read = db.read_ruoshui_wechat_latest_task(
            "ruoshui-user", "chatgpt-client", &grant
        ).unwrap().unwrap();
        assert_eq!(read.task_id, first.task_id);
        assert_eq!(read.state, "UNKNOWN");
        assert!(db.revoke_ruoshui_wechat_grant(
            &grant, "ruoshui-user", "chatgpt-client", NOW + 2
        ).unwrap());
        let after_revoke = db.read_ruoshui_wechat_latest_task(
            "ruoshui-user", "chatgpt-client", &grant
        ).unwrap().unwrap();
        assert_eq!(after_revoke.task_id, first.task_id);
        assert!(db.reserve_ruoshui_wechat_task(
            &grant, &"c".repeat(64), &"d".repeat(64), NOW + 3
        ).is_err());
    }

    #[test]
    fn replay_collision_and_cross_scope_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let id = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        assert!(db
            .lookup_ruoshui_wechat_grant(
                "ruoshui-user",
                "other-client",
                "ruoshui-runner",
                "runner-v1",
                "provider-v1",
                NOW
            )
            .unwrap()
            .is_none());
        assert!(db
            .reserve_ruoshui_wechat_task(&id, "nothex", &"b".repeat(64), NOW)
            .is_err());
        db.reserve_ruoshui_wechat_task(&id, &"a".repeat(64), &"b".repeat(64), NOW)
            .unwrap();
        assert!(db
            .reserve_ruoshui_wechat_task(&id, &"a".repeat(64), &"c".repeat(64), NOW)
            .is_err());
    }
    #[test]
    fn same_runner_other_oauth_grant_cannot_overlap_or_bypass_unknown() {
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let first_grant = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        let mut second = spec();
        second.user = "other-oauth-user".into();
        second.project = "agent:other-ruoshui-project".into();
        let second_grant = db.enroll_ruoshui_wechat_grant(&second, NOW).unwrap();
        let first = db
            .reserve_ruoshui_wechat_task(
                &first_grant, &"a".repeat(64), &"b".repeat(64), NOW
            ).unwrap();
        let blocked = db.reserve_ruoshui_wechat_task(
            &second_grant, &"c".repeat(64), &"d".repeat(64), NOW + 1
        ).unwrap_err();
        assert!(format!("{blocked:#}").contains("WECHAT_RUNNER_ARCHIVE_UNRECONCILED"));
        assert!(db.reconcile_ruoshui_wechat_task(
            &first_grant, &first.task_id, "RESERVED", "UNKNOWN", NOW + 2
        ).unwrap());
        // Revoking another user's consent must not erase an UNKNOWN effect.
        assert!(db.revoke_ruoshui_wechat_grant(
            &first_grant, "ruoshui-user", "chatgpt-client", NOW + 3
        ).unwrap());
        let blocked = db.reserve_ruoshui_wechat_task(
            &second_grant, &"c".repeat(64), &"d".repeat(64), NOW + 4
        ).unwrap_err();
        assert!(format!("{blocked:#}").contains("WECHAT_RUNNER_ARCHIVE_UNRECONCILED"));
        assert!(db.reconcile_ruoshui_wechat_task(
            &first_grant, &first.task_id, "UNKNOWN", "COMPLETE", NOW + 5
        ).unwrap());
        assert!(db.reserve_ruoshui_wechat_task(
            &second_grant, &"c".repeat(64), &"d".repeat(64), NOW + 6
        ).unwrap().new);
    }

    #[test]
    fn independent_runner_is_not_blocked_by_another_runners_task() {
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let first_grant = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        let mut independent = spec();
        independent.user = "different-user".into();
        independent.project = "agent:independent".into();
        independent.runner = "independent-runner".into();
        let independent_grant = db.enroll_ruoshui_wechat_grant(&independent, NOW).unwrap();
        assert!(db.reserve_ruoshui_wechat_task(
            &first_grant, &"a".repeat(64), &"b".repeat(64), NOW
        ).unwrap().new);
        assert!(db.reserve_ruoshui_wechat_task(
            &independent_grant, &"c".repeat(64), &"d".repeat(64), NOW + 1
        ).unwrap().new);
    }

    #[test]
    fn competing_independent_sqlite_connections_claim_one_runner_lease() {
        use std::sync::{Arc, Barrier};
        let temp = tempfile::tempdir().unwrap();
        let db = open(&temp);
        let first_grant = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        let mut other = spec();
        other.user = "independent-other-user".into();
        other.project = "agent:other-project".into();
        let other_grant = db.enroll_ruoshui_wechat_grant(&other, NOW).unwrap();
        drop(db);

        let barrier = Arc::new(Barrier::new(2));
        let handles = [first_grant, other_grant]
            .into_iter()
            .enumerate()
            .map(|(i, grant)| {
                let barrier = barrier.clone();
                let path = temp.path().join("webcodex.db");
                std::thread::spawn(move || {
                    let database = Database::open(&path).unwrap();
                    barrier.wait();
                    database.reserve_ruoshui_wechat_task(
                        &grant, &format!("{:064x}", i + 1),
                        &format!("{:064x}", i + 11), NOW,
                    )
                })
            })
            .collect::<Vec<_>>();
        let results = handles.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);
        let rejected = results.into_iter().find_map(Result::err).unwrap();
        assert!(format!("{rejected:#}").contains("WECHAT_RUNNER_ARCHIVE_UNRECONCILED"));
    }

    #[test]
    fn competing_threads_claim_only_one_worker() {
        let temp = tempfile::tempdir().unwrap();
        let db = Arc::new(open(&temp));
        let id = db.enroll_ruoshui_wechat_grant(&spec(), NOW).unwrap();
        let threads = (0..8)
            .map(|_| {
                let db = db.clone();
                let id = id.clone();
                std::thread::spawn(move || {
                    db.reserve_ruoshui_wechat_task(&id, &"a".repeat(64), &"b".repeat(64), NOW)
                        .unwrap()
                })
            })
            .collect::<Vec<_>>();
        let all = threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(all.iter().filter(|x| x.new).count(), 1);
        assert!(all.iter().all(|x| x.task_id == all[0].task_id));
    }
}
