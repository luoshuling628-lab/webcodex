//! Server-side immutable execution receipt primitive for an independently
//! observed model terminal. No model-facing or Runner-facing issuance endpoint.
//!
//! This is a *candidate* internal building block. It is not attached to a
//! production model-event producer, a readback HTTP route or runtime authority.
//! A CodingAgentRun terminal or ActionAudit entry alone is NOT sufficient to
//! construct ServerObservedModelTerminal: exact model input and output digests
//! and the actual stage/Skill delivery must be verified by the Host owner.
//! Never populate this from a prompt, arbitrary tool result, or YAML flag.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_RECEIPT_BYTES: usize = 32768;
const CONTRACT: &str = "ruoshui.host.provider-execution.v1";
const ISSUER: &str = "WEBCODEX_TRUSTED_HOST_CONTROL_PLANE";
const RUOSHUI_PROJECT_PREFIX: &str = "agent:ruoshui-independent-canary-20261015:";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostModelEventKind {
    WechatVisualCompletion,
    S03TopicExecution,
    S03OpportunityExecution,
}

impl HostModelEventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::WechatVisualCompletion => "wechat_visual_completion",
            Self::S03TopicExecution => "s03_topic_execution",
            Self::S03OpportunityExecution => "s03_opportunity_execution",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ServerObservedModelTerminal {
    pub(crate) kind: HostModelEventKind,
    pub(crate) phase: String,
    pub(crate) project: String,
    pub(crate) request_id: String,
    pub(crate) binding_sha: String,
    /// Host Owner's independent pre-dispatch Canonical Topic binding.
    /// Signed in Opportunity claims for restart-safe pair verification.
    pub(crate) expected_topic_binding_sha: Option<String>,
    pub(crate) source_sha256: String,
    pub(crate) model_run_id: String,
    pub(crate) host_action_ref: String,
    pub(crate) model_input_sha256: String,
    pub(crate) model_output_sha256: String,
    pub(crate) package_revision: Option<String>,
    pub(crate) package_activated: bool,
    pub(crate) parent_receipt_ref: Option<String>,
    pub(crate) runtime_id: Option<String>,
    pub(crate) trigger_origin: Option<String>,
    pub(crate) new_chat_trigger_id: Option<String>,
    pub(crate) s04_human_gate: Option<String>,
}

fn hex_digest(input: &[u8]) -> String {
    input.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_sha256(input: &str) -> bool {
    input.len() == 64
        && input
            .bytes()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
}

fn git_sha(input: &str) -> bool {
    input.len() == 40
        && input
            .bytes()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
}

fn valid_package_revision(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("wc_skillpkg_") else {
        return false;
    };
    suffix.len() == 43
        && suffix
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn receipt_ref_safe(input: &str) -> bool {
    (16..=128).contains(&input.len())
        && input
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn mac_sha256(key: &[u8; 32], message: &[u8]) -> String {
    // HMAC-SHA256 as required by the existing independently owned Python
    // verifier. Do not substitute a plain SHA256 or expose this key to tools.
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for i in 0..32 {
        inner_pad[i] ^= key[i];
        outer_pad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let intermediate = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(intermediate);
    hex_digest(&outer.finalize())
}

fn canonical_claim(claim: &Value) -> Result<Vec<u8>, String> {
    // Explicit key ordering, independent of serde_json's preserve_order feature.
    // The verifier uses Python json.dumps(sort_keys=True, separators=(",", ":"),
    // ensure_ascii=False); proofs contain only flat scalar metadata.
    let fields = claim.as_object().ok_or("HOST_PROOF_CLAIM_NOT_OBJECT")?;
    let mut keys = fields.keys().collect::<Vec<_>>();
    keys.sort_unstable();
    let mut bytes = vec![b'{'];
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            bytes.push(b',');
        }
        let value = &fields[*key];
        if value.is_array() || value.is_object() || value.is_f64() {
            return Err("HOST_PROOF_NONCANONICAL_FIELD".into());
        }
        bytes.extend_from_slice(
            &serde_json::to_vec(key).map_err(|_| "HOST_PROOF_SERIALIZATION_FAILED")?,
        );
        bytes.push(b':');
        bytes.extend_from_slice(
            &serde_json::to_vec(value).map_err(|_| "HOST_PROOF_SERIALIZATION_FAILED")?,
        );
    }
    bytes.push(b'}');
    Ok(bytes)
}

fn validate_observed(event: &ServerObservedModelTerminal) -> Result<(), String> {
    if !event.project.starts_with(RUOSHUI_PROJECT_PREFIX) {
        return Err("HOST_PROOF_PROJECT_IDENTITY_MISMATCH".into());
    }
    if !event.request_id.starts_with("RPC-")
        || !git_sha(&event.binding_sha)
        || !hex_sha256(&event.source_sha256)
        || !hex_sha256(&event.model_input_sha256)
        || !hex_sha256(&event.model_output_sha256)
        || event.model_run_id.len() < 16
        || event.host_action_ref.len() < 16
    {
        return Err("HOST_PROOF_OBSERVATION_INCOMPLETE".into());
    }
    if event.phase != "candidate" && event.phase != "runtime" {
        return Err("HOST_PROOF_PHASE_INVALID".into());
    }
    if event.phase == "runtime" {
        if !event.runtime_id.as_deref().is_some_and(|s| {
            let Some((date, seq)) = s.strip_prefix("RUNTIME-").and_then(|v| v.split_once('-'))
            else {
                return false;
            };
            date.len() == 8
                && date.bytes().all(|c| c.is_ascii_digit())
                && seq.len() == 3
                && seq.bytes().all(|c| c.is_ascii_digit())
        }) || event.trigger_origin.as_deref() != Some("CHATGPT_USER_TURN")
            || !event
                .new_chat_trigger_id
                .as_deref()
                .is_some_and(|s| s.len() >= 16)
        {
            return Err("HOST_PROOF_RUNTIME_DISPATCH_NOT_OBSERVED".into());
        }
    } else if event.runtime_id.is_some()
        || event.trigger_origin.as_deref() == Some("CHATGPT_USER_TURN")
        || event.new_chat_trigger_id.is_some()
    {
        return Err("HOST_PROOF_PREACTIVATION_DISPATCH_CLAIM".into());
    }
    match event.kind {
        HostModelEventKind::WechatVisualCompletion => {
            if event.parent_receipt_ref.is_some() {
                return Err("HOST_PROOF_VISUAL_PARENT_FORBIDDEN".into());
            }
        }
        HostModelEventKind::S03TopicExecution => {
            if event.parent_receipt_ref.is_some()
                || event.expected_topic_binding_sha.is_some()
                || !event
                    .package_revision
                    .as_deref()
                    .is_some_and(valid_package_revision)
            {
                return Err("HOST_PROOF_TOPIC_PACKAGE_OR_PARENT_INVALID".into());
            }
        }
        HostModelEventKind::S03OpportunityExecution => {
            if !event
                .expected_topic_binding_sha
                .as_deref()
                .is_some_and(|sha| git_sha(sha) && sha != event.binding_sha)
            {
                return Err("HOST_PROOF_CANONICAL_TOPIC_BINDING_INVALID".into());
            }
            if !event
                .parent_receipt_ref
                .as_deref()
                .is_some_and(receipt_ref_safe)
                || !event
                    .package_revision
                    .as_deref()
                    .is_some_and(valid_package_revision)
                || event.s04_human_gate.as_deref() != Some("PENDING_USER_CONFIRMATION")
            {
                return Err("HOST_PROOF_OPPORTUNITY_PARENT_OR_S04_INVALID".into());
            }
        }
    }
    Ok(())
}

/// Exact bytes remain private to the Server owner. The Runner/model never
/// receive signing authority, storage paths, keys, or a "sign claim" tool.
pub(crate) struct HostProofLedger {
    private_dir: PathBuf,
    key: [u8; 32],
}

impl HostProofLedger {
    pub(crate) fn new(private_dir: PathBuf, key: [u8; 32]) -> Self {
        Self { private_dir, key }
    }

    /// The receipt ledger belongs only to the trusted Server process.
    /// Reject a symlinked directory, and on Unix make it owner-private
    /// before signing or returning claims. Windows ACL remains a separate
    /// deployment prerequisite, not a claim inferred from this guard.
    fn ensure_private_dir(&self, create: bool) -> Result<bool, String> {
        if create {
            fs::create_dir_all(&self.private_dir).map_err(|_| "HOST_PROOF_DIR_NOT_AVAILABLE")?;
        }
        let metadata = match fs::symlink_metadata(&self.private_dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !create => return Ok(false),
            Err(_) => return Err("HOST_PROOF_PRIVATE_DIR_UNAVAILABLE".into()),
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err("HOST_PROOF_PRIVATE_DIR_NOT_TRUSTED".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(&self.private_dir, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "HOST_PROOF_PRIVATE_DIR_UNPROTECTED")?;
            }
            let actual = fs::symlink_metadata(&self.private_dir)
                .map_err(|_| "HOST_PROOF_PRIVATE_DIR_UNPROTECTED")?;
            if actual.file_type().is_symlink()
                || !actual.is_dir()
                || actual.permissions().mode() & 0o077 != 0
            {
                return Err("HOST_PROOF_PRIVATE_DIR_UNPROTECTED".into());
            }
        }
        Ok(true)
    }

    fn path_for(&self, reference: &str) -> Result<PathBuf, String> {
        if !receipt_ref_safe(reference) {
            return Err("HOST_PROOF_RECEIPT_REF_INVALID".into());
        }
        Ok(self.private_dir.join(format!("{reference}.json")))
    }

    pub(crate) fn read(&self, reference: &str) -> Result<Option<Value>, String> {
        let path = self.path_for(reference)?;
        if !self.ensure_private_dir(false)? {
            return Ok(None);
        }
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("HOST_PROOF_READ_FAILED".into()),
        };
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err("HOST_PROOF_OVERSIZE".into());
        }
        let envelope: Value =
            serde_json::from_slice(&bytes).map_err(|_| "HOST_PROOF_ENVELOPE_INVALID")?;
        let claim = envelope.get("claim").ok_or("HOST_PROOF_CLAIM_MISSING")?;
        if claim.get("receipt_ref").and_then(Value::as_str) != Some(reference) {
            return Err("HOST_PROOF_RECEIPT_REF_MISMATCH".into());
        }
        let mac = envelope
            .get("mac")
            .and_then(Value::as_str)
            .ok_or("HOST_PROOF_MAC_MISSING")?;
        let expected = mac_sha256(&self.key, &canonical_claim(claim)?);
        if !crate::config::constant_time_eq(mac.as_bytes(), expected.as_bytes()) {
            return Err("HOST_PROOF_MAC_INVALID".into());
        }
        Ok(Some(envelope))
    }

    pub(crate) fn issue_from_host_observation(
        &self,
        event: &ServerObservedModelTerminal,
    ) -> Result<String, String> {
        validate_observed(event)?;
        let mut parent_output: Option<String> = None;
        if event.kind == HostModelEventKind::S03OpportunityExecution {
            let parent_ref = event
                .parent_receipt_ref
                .as_deref()
                .ok_or("HOST_PROOF_PARENT_MISSING")?;
            let parent = self
                .read(parent_ref)?
                .ok_or("HOST_PROOF_PARENT_NOT_FOUND")?;
            let claim = parent.get("claim").ok_or("HOST_PROOF_PARENT_MALFORMED")?;
            if claim["event_kind"] != "s03_topic_execution"
                || claim["project"] != event.project
                || claim["request_id"] != event.request_id
                || claim["source_sha256"] != event.source_sha256
                || claim["phase"] != event.phase
                || claim["model_run_id"] == event.model_run_id
                || (event.phase == "runtime"
                    && (claim["runtime_id"] != event.runtime_id.as_deref().unwrap_or("")
                        || claim["new_chat_trigger_id"]
                            != event.new_chat_trigger_id.as_deref().unwrap_or("")))
            {
                return Err("HOST_PROOF_PARENT_SOURCE_OR_RUN_MISMATCH".into());
            }
            parent_output = claim["model_output_sha256"].as_str().map(str::to_owned);
            if !parent_output.as_deref().is_some_and(hex_sha256) {
                return Err("HOST_PROOF_PARENT_OUTPUT_MISSING".into());
            }
        }
        // Stable, key-bound identity is an immutable per-run idempotency fence.
        // A second attempt for the same signed model run hits create_new=false.
        let seed = format!(
            "ruoshui.host.receipt.ref.v1\0{}\0{}\0{}",
            event.kind.as_str(),
            event.request_id,
            event.model_run_id
        );
        let reference = mac_sha256(&self.key, seed.as_bytes());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "HOST_PROOF_CLOCK_INVALID")?
            .as_secs() as i64;
        let mut claim = json!({
            "contract": CONTRACT,
            "issuer": ISSUER,
            "identity_namespace": "ruoshui",
            "asset_namespace": "ruoshui-ai-os",
            "receipt_ref": reference,
            "event_kind": event.kind.as_str(),
            "phase": event.phase,
            "binding_sha": event.binding_sha,
            "request_id": event.request_id,
            "project": event.project,
            "source_sha256": event.source_sha256,
            "model_input_sha256": event.model_input_sha256,
            "model_output_sha256": event.model_output_sha256,
            "model_run_id": event.model_run_id,
            "host_action_ref": event.host_action_ref,
            "model_terminal": "completed",
            "nonce": Uuid::new_v4().simple().to_string(),
            "issued_at": now,
            "automatic_chatgpt_dispatch_observed": event.phase == "runtime"
        });
        let values = claim.as_object_mut().ok_or("HOST_PROOF_CLAIM_NOT_OBJECT")?;
        if let Some(package) = &event.package_revision {
            values.insert("package_revision".into(), json!(package));
            values.insert("package_activated".into(), json!(event.package_activated));
        }
        if let Some(runtime_id) = &event.runtime_id {
            values.insert("runtime_id".into(), json!(runtime_id));
        }
        if let Some(trigger) = &event.trigger_origin {
            values.insert("trigger_origin".into(), json!(trigger));
        }
        if let Some(trigger_id) = &event.new_chat_trigger_id {
            values.insert("new_chat_trigger_id".into(), json!(trigger_id));
        }
        if let Some(parent_ref) = &event.parent_receipt_ref {
            values.insert("parent_receipt_ref".into(), json!(parent_ref));
        }
        if let Some(expected_topic_sha) = &event.expected_topic_binding_sha {
            values.insert(
                "expected_topic_binding_sha".into(),
                json!(expected_topic_sha),
            );
        }
        if let Some(parent_sha) = parent_output {
            values.insert("prior_output_sha256".into(), json!(parent_sha));
        }
        if let Some(gate) = &event.s04_human_gate {
            values.insert("s04_human_gate".into(), json!(gate));
        }
        let signature = mac_sha256(&self.key, &canonical_claim(&claim)?);
        let envelope = json!({"claim": claim, "mac": signature});
        let bytes = serde_json::to_vec(&envelope).map_err(|_| "HOST_PROOF_SERIALIZATION_FAILED")?;
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err("HOST_PROOF_OVERSIZE".into());
        }
        // This directory MUST be provisioned with Host-only ACLs by the
        // deployment owner. No Runner-writable or Project root is acceptable.
        self.ensure_private_dir(true)?;
        let path = self.path_for(&reference)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&path)
            .map_err(|_| "HOST_PROOF_CREATE_NEW_FAILED")?;
        file.write_all(&bytes)
            .map_err(|_| "HOST_PROOF_WRITE_FAILED")?;
        file.sync_all().map_err(|_| "HOST_PROOF_SYNC_FAILED")?;
        Ok(reference)
    }
}

/// Read-only Server-local expectation. Every field comes from a trusted
/// Owner/Canonical binding; a model-supplied expectation is NOT an authority.
#[derive(Debug, Clone)]
pub(crate) struct HostS03PairExpectation<'a> {
    pub(crate) project: &'a str,
    pub(crate) request_id: &'a str,
    pub(crate) source_sha256: &'a str,
    pub(crate) topic_binding_sha: &'a str,
    pub(crate) opportunity_binding_sha: &'a str,
    pub(crate) phase: &'a str,
    pub(crate) runtime_id: Option<&'a str>,
    pub(crate) new_chat_trigger_id: Option<&'a str>,
}

impl HostProofLedger {
    /// Verify two *existing* HMAC-signed S03 semantic receipts as one chain.
    ///
    /// Reads never sign, issue, dispatch, or modify a receipt. This is a
    /// necessary Host-local primitive for a future permission-scoped readback
    /// endpoint; it does NOT authenticate independent S02/source ownership,
    /// install/activate Skills, or authorize a Runtime promotion.
    pub(crate) fn read_verified_s03_pair(
        &self,
        topic_ref: &str,
        opportunity_ref: &str,
        expected: &HostS03PairExpectation<'_>,
    ) -> Result<Value, String> {
        if topic_ref == opportunity_ref
            || !receipt_ref_safe(topic_ref)
            || !receipt_ref_safe(opportunity_ref)
            || !expected.project.starts_with(RUOSHUI_PROJECT_PREFIX)
            || !expected.request_id.starts_with("RPC-")
            || !hex_sha256(expected.source_sha256)
            || !git_sha(expected.topic_binding_sha)
            || !git_sha(expected.opportunity_binding_sha)
            || expected.topic_binding_sha == expected.opportunity_binding_sha
            || !matches!(expected.phase, "candidate" | "runtime")
        {
            return Err("HOST_S03_PAIR_EXPECTATION_INVALID".into());
        }
        if (expected.phase == "candidate"
            && (expected.runtime_id.is_some() || expected.new_chat_trigger_id.is_some()))
            || (expected.phase == "runtime"
                && (expected.runtime_id.is_none() || expected.new_chat_trigger_id.is_none()))
        {
            return Err("HOST_S03_PAIR_PHASE_EXPECTATION_INVALID".into());
        }
        let topic = self
            .read(topic_ref)?
            .ok_or("HOST_S03_TOPIC_RECEIPT_NOT_FOUND")?;
        let opportunity = self
            .read(opportunity_ref)?
            .ok_or("HOST_S03_OPPORTUNITY_RECEIPT_NOT_FOUND")?;
        let tc = topic.get("claim").ok_or("HOST_S03_TOPIC_CLAIM_MISSING")?;
        let oc = opportunity
            .get("claim")
            .ok_or("HOST_S03_OPPORTUNITY_CLAIM_MISSING")?;
        for (claim, kind, binding) in [
            (tc, "s03_topic_execution", expected.topic_binding_sha),
            (
                oc,
                "s03_opportunity_execution",
                expected.opportunity_binding_sha,
            ),
        ] {
            if claim["contract"] != CONTRACT
                || claim["issuer"] != ISSUER
                || claim["identity_namespace"] != "ruoshui"
                || claim["asset_namespace"] != "ruoshui-ai-os"
                || claim["event_kind"] != kind
                || claim["project"] != expected.project
                || claim["request_id"] != expected.request_id
                || claim["source_sha256"] != expected.source_sha256
                || claim["binding_sha"] != binding
                || claim["phase"] != expected.phase
                || claim["model_terminal"] != "completed"
                || !claim["model_input_sha256"].as_str().is_some_and(hex_sha256)
                || !claim["model_output_sha256"]
                    .as_str()
                    .is_some_and(hex_sha256)
                || !claim["package_revision"]
                    .as_str()
                    .is_some_and(valid_package_revision)
                || !claim["model_run_id"]
                    .as_str()
                    .is_some_and(|id| id.len() >= 16)
            {
                return Err("HOST_S03_PAIR_SIGNED_CLAIM_SCOPE_MISMATCH".into());
            }
            if expected.phase == "runtime" {
                if claim["runtime_id"].as_str() != expected.runtime_id
                    || claim["new_chat_trigger_id"].as_str() != expected.new_chat_trigger_id
                    || claim["trigger_origin"] != "CHATGPT_USER_TURN"
                    || claim["automatic_chatgpt_dispatch_observed"] != true
                    || claim["package_activated"] != true
                {
                    return Err("HOST_S03_PAIR_RUNTIME_PROVENANCE_MISMATCH".into());
                }
            } else if claim.get("runtime_id").is_some()
                || claim.get("new_chat_trigger_id").is_some()
                || claim.get("trigger_origin").is_some()
                || claim["automatic_chatgpt_dispatch_observed"] != false
            {
                return Err("HOST_S03_PAIR_CANDIDATE_DISPATCH_CLAIM".into());
            }
        }
        if tc.get("parent_receipt_ref").is_some()
            || tc.get("expected_topic_binding_sha").is_some()
            || oc["expected_topic_binding_sha"] != expected.topic_binding_sha
            || oc["parent_receipt_ref"] != topic_ref
            || oc["prior_output_sha256"] != tc["model_output_sha256"]
            || oc["model_run_id"] == tc["model_run_id"]
            || oc["s04_human_gate"] != "PENDING_USER_CONFIRMATION"
        {
            return Err("HOST_S03_PAIR_PARENT_OR_HUMAN_HOLD_MISMATCH".into());
        }
        // A valid old receipt is still old. Admission readback may not treat
        // a replay from another day as a fresh same-transaction observation.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "HOST_PROOF_CLOCK_INVALID")?
            .as_secs() as i64;
        let before = tc["issued_at"]
            .as_i64()
            .ok_or("HOST_S03_PAIR_TIMESTAMP_MISSING")?;
        let after = oc["issued_at"]
            .as_i64()
            .ok_or("HOST_S03_PAIR_TIMESTAMP_MISSING")?;
        if before > after
            || after > now.saturating_add(60)
            || before > now.saturating_add(60)
            || now.saturating_sub(before) > 24 * 60 * 60
            || now.saturating_sub(after) > 24 * 60 * 60
        {
            return Err("HOST_S03_PAIR_NOT_FRESH_OR_NOT_ORDERED".into());
        }
        // Sanitized facts only. No ledger key, MAC, private path, source body,
        // model text, caller-asserted S02 proof, or false Runtime admission.
        Ok(json!({
            "evidence_class": "HOST_LOCAL_HMAC_VERIFIED_S03_STAGE_PAIR_ONLY",
            "identity_namespace": "ruoshui",
            "asset_namespace": "ruoshui-ai-os",
            "project": expected.project,
            "request_id": expected.request_id,
            "source_sha256": expected.source_sha256,
            "phase": expected.phase,
            "topic_receipt_ref": topic_ref,
            "opportunity_receipt_ref": opportunity_ref,
            "topic_model_run_id": tc["model_run_id"],
            "opportunity_model_run_id": oc["model_run_id"],
            "topic_model_output_sha256": tc["model_output_sha256"],
            "opportunity_model_output_sha256": oc["model_output_sha256"],
            "topic_binding_sha": expected.topic_binding_sha,
            "opportunity_binding_sha": expected.opportunity_binding_sha,
            "s04_human_gate": "PENDING_USER_CONFIRMATION",
            "independent_s02_provenance_verified": false,
            "authenticated_external_readback_proven": false,
            "runtime_admission_authority": false
        }))
    }

    /// Lookup is derived from the *authenticated observed Run* and this
    /// Server's private key, never from a caller-selected receipt reference.
    /// The caller must already have passed coding_agent_observe's principal
    /// and Project-scoped Run authority checks. This only verifies a Host
    /// S03 stage pair, not source/S02 ownership, global auto routing, or
    /// production admission.
    pub(crate) fn read_verified_s03_opportunity_by_run(
        &self,
        model_run_id: &str,
        authorized_project: &str,
    ) -> Result<Option<Value>, String> {
        webcodex_core::coding_agent::validate_run_id(model_run_id)
            .map_err(|_| "HOST_S03_RUN_ID_INVALID")?;
        if !authorized_project.starts_with(RUOSHUI_PROJECT_PREFIX) {
            return Err("HOST_S03_PROJECT_NOT_ADMITTED".into());
        }
        const REQUEST: &str = "RPC-20261129-RUOSHUI-VIRAL-S03-SKILL-AUTO-001";
        let reference = mac_sha256(
            &self.key,
            format!(
                "ruoshui.host.receipt.ref.v1\0{}\0{}\0{}",
                HostModelEventKind::S03OpportunityExecution.as_str(),
                REQUEST,
                model_run_id
            )
            .as_bytes(),
        );
        let Some(child) = self.read(&reference)? else {
            return Ok(None);
        };
        let claim = &child["claim"];
        if claim["event_kind"] != "s03_opportunity_execution"
            || claim["model_run_id"] != model_run_id
            || claim["project"] != authorized_project
            || claim["request_id"] != REQUEST
        {
            return Err("HOST_S03_READBACK_RUN_OR_PROJECT_MISMATCH".into());
        }
        let parent_ref = claim["parent_receipt_ref"]
            .as_str()
            .ok_or("HOST_S03_READBACK_PARENT_REF_MISSING")?;
        let topic_binding = claim["expected_topic_binding_sha"]
            .as_str()
            .ok_or("HOST_S03_READBACK_CANONICAL_TOPIC_SHA_MISSING")?;
        let opportunity_binding = claim["binding_sha"]
            .as_str()
            .ok_or("HOST_S03_READBACK_OPPORTUNITY_SHA_MISSING")?;
        let source_sha = claim["source_sha256"]
            .as_str()
            .ok_or("HOST_S03_READBACK_SOURCE_SHA_MISSING")?;
        let phase = claim["phase"]
            .as_str()
            .ok_or("HOST_S03_READBACK_PHASE_MISSING")?;
        let expected = HostS03PairExpectation {
            project: authorized_project,
            request_id: REQUEST,
            source_sha256: source_sha,
            topic_binding_sha: topic_binding,
            opportunity_binding_sha: opportunity_binding,
            phase,
            runtime_id: claim["runtime_id"].as_str(),
            new_chat_trigger_id: claim["new_chat_trigger_id"].as_str(),
        };
        let mut summary = self.read_verified_s03_pair(parent_ref, &reference, &expected)?;
        summary["readback_surface"] = json!("EXISTING_AUTHENTICATED_CODING_AGENT_OBSERVE");
        summary["authenticated_external_readback_proven"] = json!(false);
        summary["runtime_admission_authority"] = json!(false);
        Ok(Some(summary))
    }
}

/// The WebCodex Server has verified this witness against its own exact
/// authorized prompt and the authenticated, instance-pinned Runner response.
/// It is *not* proof of a model reading or obeying a Skill.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedAcpTransport {
    pub(crate) run_id: String,
    pub(crate) project: String,
    pub(crate) provider_id: String,
    pub(crate) runner_instance_id: String,
    pub(crate) prompt_sha256: String,
    pub(crate) model_text_sha256: String,
    pub(crate) chunk_count: u64,
    pub(crate) text_bytes: u64,
    /// Full ACP stdout only when Runner, Server and SHA/byte checks prove
    /// completeness. Stored inside the existing private immutable HMAC ledger
    /// for cross-window recovery after the volatile Run expires.
    pub(crate) complete_model_text: Option<String>,
}

impl HostProofLedger {
    /// Shared Server-only configuration for issuer and independent readback.
    /// Never select a Project-relative or Runner-supplied key directory.
    pub(crate) fn from_server_environment() -> Result<Self, String> {
        use base64::Engine as _;
        let directory = std::env::var_os("WEBCODEX_HOST_PROOF_PRIVATE_DIR")
            .ok_or("HOST_PROOF_PRIVATE_DIR_NOT_CONFIGURED")?;
        let directory = PathBuf::from(directory);
        if !directory.is_absolute() {
            return Err("HOST_PROOF_PRIVATE_DIR_INVALID".into());
        }
        let secret = std::env::var("WEBCODEX_HOST_PROOF_HMAC_B64")
            .map_err(|_| "HOST_PROOF_SIGNER_NOT_CONFIGURED")?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(secret)
            .map_err(|_| "HOST_PROOF_SIGNER_INVALID")?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| "HOST_PROOF_SIGNER_INVALID")?;
        Ok(Self::new(directory, key))
    }

    /// A factual ACP transport receipt, intentionally disjoint from the
    /// `ruoshui.host.provider-execution.v1` admission proof contract. It must
    /// never be accepted as a skill-consumption or ChatGPT auto-routing receipt.
    /// Read-only stable lookup of an existing *transport-only* receipt.
    /// HMAC key remains inside the private Server; no alternative issuance
    /// path, no signed claim accepted from Runner/model/user.
    pub(crate) fn read_acp_by_run_and_prompt(
        &self,
        run_id: &str,
        authorized_prompt_sha256: &str,
    ) -> Result<Option<Value>, String> {
        webcodex_core::coding_agent::validate_run_id(run_id)
            .map_err(|_| "HOST_ACP_RUN_ID_INVALID")?;
        if !hex_sha256(authorized_prompt_sha256) {
            return Err("HOST_ACP_PROMPT_DIGEST_INVALID".into());
        }
        let reference = mac_sha256(
            &self.key,
            format!(
                "ruoshui.host.acp-transport.ref.v1\0{}\0{}",
                run_id, authorized_prompt_sha256
            )
            .as_bytes(),
        );
        let receipt = self.read(&reference)?;
        if let Some(envelope) = receipt.as_ref() {
            let claim = &envelope["claim"];
            if claim["contract"] != "ruoshui.host.acp-transport.v1"
                || claim["event_kind"] != "acp_model_transport_completed"
                || claim["evidence_class"] != "ACP_TRANSPORT_ONLY"
                || claim["run_id"] != run_id
                || claim["prompt_sha256"] != authorized_prompt_sha256
                || claim["runtime_admission_authority"] != false
                || claim["skill_semantic_consumption_verified"] != false
                || claim["new_chat_auto_dispatch_verified"] != false
            {
                return Err("HOST_ACP_LOOKUP_CLAIM_MISMATCH".into());
            }
            // A MAC alone authenticates the claim, but we still require
            // content-addressed complete text. A half-written or mismatched
            // model output must not be revived as a complete S03 result.
            if let Some(full_text) = claim.get("complete_model_text") {
                let raw = full_text
                    .as_str()
                    .ok_or("HOST_ACP_COMPLETE_MODEL_TEXT_INVALID")?
                    .as_bytes();
                if raw.is_empty()
                    || raw.len()
                        > webcodex_core::coding_agent::CODING_AGENT_MAX_COMPLETE_MODEL_TEXT_BYTES
                    || claim["text_bytes"].as_u64() != Some(raw.len() as u64)
                    || claim["model_text_sha256"].as_str()
                        != Some(hex_digest(&Sha256::digest(raw)).as_str())
                {
                    return Err("HOST_ACP_COMPLETE_MODEL_TEXT_INVALID".into());
                }
            }
        }
        Ok(receipt)
    }

    pub(crate) fn issue_verified_acp_transport(
        &self,
        observed: &VerifiedAcpTransport,
    ) -> Result<String, String> {
        if !observed.project.starts_with(RUOSHUI_PROJECT_PREFIX)
            || !hex_sha256(&observed.prompt_sha256)
            || !hex_sha256(&observed.model_text_sha256)
            || observed.run_id.len() < 16
            || observed.provider_id.is_empty()
            || observed.runner_instance_id.len() < 8
            || observed.chunk_count == 0
            || observed.text_bytes == 0
        {
            return Err("HOST_ACP_TRANSPORT_BOUNDARY_INVALID".into());
        }
        if let Some(full_text) = observed.complete_model_text.as_deref() {
            let raw = full_text.as_bytes();
            if raw.is_empty()
                || raw.len()
                    > webcodex_core::coding_agent::CODING_AGENT_MAX_COMPLETE_MODEL_TEXT_BYTES
                || raw.len() as u64 != observed.text_bytes
                || hex_digest(&Sha256::digest(raw)) != observed.model_text_sha256
            {
                return Err("HOST_ACP_COMPLETE_MODEL_TEXT_MISMATCH".into());
            }
        }
        let reference = mac_sha256(
            &self.key,
            format!(
                "ruoshui.host.acp-transport.ref.v1\0{}\0{}",
                observed.run_id, observed.prompt_sha256
            )
            .as_bytes(),
        );
        if let Some(existing) = self.read(&reference)? {
            let claim = &existing["claim"];
            let match_existing = claim["contract"] == "ruoshui.host.acp-transport.v1"
                && claim["project"] == observed.project
                && claim["provider_id"] == observed.provider_id
                && claim["runner_instance_id"] == observed.runner_instance_id
                && claim["prompt_sha256"] == observed.prompt_sha256
                && claim["model_text_sha256"] == observed.model_text_sha256
                && claim["chunk_count"] == observed.chunk_count
                && claim["text_bytes"] == observed.text_bytes
                && claim.get("complete_model_text").and_then(Value::as_str)
                    == observed.complete_model_text.as_deref();
            return if match_existing {
                Ok(reference)
            } else {
                Err("HOST_ACP_TRANSPORT_REPLAY_CONFLICT".into())
            };
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "HOST_ACP_CLOCK_INVALID")?
            .as_secs() as i64;
        let mut claim = json!({
            "contract":"ruoshui.host.acp-transport.v1",
            "issuer":ISSUER,
            "identity_namespace":"ruoshui",
            "asset_namespace":"ruoshui-ai-os",
            "receipt_ref":reference,
            "event_kind":"acp_model_transport_completed",
            "evidence_class":"ACP_TRANSPORT_ONLY",
            "runtime_admission_authority":false,
            "skill_semantic_consumption_verified":false,
            "new_chat_auto_dispatch_verified":false,
            "run_id":observed.run_id,
            "project":observed.project,
            "provider_id":observed.provider_id,
            "runner_instance_id":observed.runner_instance_id,
            "prompt_sha256":observed.prompt_sha256,
            "model_text_sha256":observed.model_text_sha256,
            "chunk_count":observed.chunk_count,
            "text_bytes":observed.text_bytes,
            "issued_at":now
        });
        if let Some(full_text) = observed.complete_model_text.as_deref() {
            claim["complete_model_text"] = json!(full_text);
        }
        let mac = mac_sha256(&self.key, &canonical_claim(&claim)?);
        let bytes = serde_json::to_vec(&json!({"claim":claim,"mac":mac}))
            .map_err(|_| "HOST_ACP_SERIALIZATION_FAILED")?;
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err("HOST_ACP_RECEIPT_OVERSIZE".into());
        }
        self.ensure_private_dir(true)?;
        let path = self.path_for(&reference)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // Racing issue for the same model run is not permission to
                // overwrite. Require exact authenticated reread.
                return match self.read(&reference)? {
                    Some(_) => Err("HOST_ACP_REPLAY_RACE_REOBSERVE".into()),
                    None => Err("HOST_ACP_REPLAY_RACE_UNVERIFIED".into()),
                };
            }
            Err(_) => return Err("HOST_ACP_PRIVATE_WRITE_FAILED".into()),
        };
        file.write_all(&bytes)
            .map_err(|_| "HOST_ACP_PRIVATE_WRITE_FAILED")?;
        file.sync_all()
            .map_err(|_| "HOST_ACP_PRIVATE_SYNC_FAILED")?;
        Ok(reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(kind: HostModelEventKind) -> ServerObservedModelTerminal {
        ServerObservedModelTerminal {
            kind,
            phase: "candidate".into(),
            project: "agent:ruoshui-independent-canary-20261015:exact".into(),
            request_id: "RPC-20261129-RUOSHUI-VIRAL-S03-SKILL-AUTO-001".into(),
            binding_sha: if kind == HostModelEventKind::S03OpportunityExecution {
                "e".repeat(40)
            } else {
                "a".repeat(40)
            },
            expected_topic_binding_sha: (kind == HostModelEventKind::S03OpportunityExecution)
                .then(|| "a".repeat(40)),
            source_sha256: "b".repeat(64),
            model_run_id: Uuid::new_v4().to_string(),
            host_action_ref: Uuid::new_v4().to_string(),
            model_input_sha256: "c".repeat(64),
            model_output_sha256: "d".repeat(64),
            package_revision: Some(format!("wc_skillpkg_{}", "A".repeat(43))),
            package_activated: false,
            parent_receipt_ref: None,
            runtime_id: None,
            trigger_origin: None,
            new_chat_trigger_id: None,
            s04_human_gate: None,
        }
    }
    #[test]
    fn authenticated_acp_wire_receipt_cannot_be_relabelled_as_skill_consumption() {
        let dir = std::env::temp_dir().join(format!("webcodex-acp-wire-{}", Uuid::new_v4()));
        let ledger = HostProofLedger::new(dir.clone(), [14_u8; 32]);
        let fact = VerifiedAcpTransport {
            run_id: "wc_agent_run_realwire1234".into(),
            project: "agent:ruoshui-independent-canary-20261015:exact".into(),
            provider_id: "codex".into(),
            runner_instance_id: "runner-instance-verified-123".into(),
            prompt_sha256: "1".repeat(64),
            model_text_sha256: "2".repeat(64),
            chunk_count: 2,
            text_bytes: 42,
            complete_model_text: None,
        };
        let receipt = ledger.issue_verified_acp_transport(&fact).unwrap();
        assert_eq!(ledger.issue_verified_acp_transport(&fact).unwrap(), receipt);
        let value = ledger.read(&receipt).unwrap().unwrap();
        let derived = ledger
            .read_acp_by_run_and_prompt(&fact.run_id, &fact.prompt_sha256)
            .unwrap()
            .unwrap();
        assert_eq!(derived, value);
        assert!(ledger
            .read_acp_by_run_and_prompt(&fact.run_id, &"0".repeat(64))
            .unwrap()
            .is_none());
        assert!(ledger
            .read_acp_by_run_and_prompt("../other-identity", &fact.prompt_sha256)
            .is_err());
        assert!(ledger
            .read_acp_by_run_and_prompt(&fact.run_id, "fake-hash")
            .is_err());
        assert_eq!(
            value["claim"]["event_kind"],
            "acp_model_transport_completed"
        );
        assert_eq!(value["claim"]["runtime_admission_authority"], false);
        assert_eq!(value["claim"]["skill_semantic_consumption_verified"], false);
        assert_eq!(value["claim"]["new_chat_auto_dispatch_verified"], false);
        assert_eq!(value["claim"]["model_text_sha256"], "2".repeat(64));
        let mut changed = fact.clone();
        changed.model_text_sha256 = "3".repeat(64);
        assert_eq!(
            ledger.issue_verified_acp_transport(&changed).unwrap_err(),
            "HOST_ACP_TRANSPORT_REPLAY_CONFLICT"
        );
        let mut tampered: Value =
            serde_json::from_slice(&fs::read(ledger.path_for(&receipt).unwrap()).unwrap()).unwrap();
        tampered["claim"]["skill_semantic_consumption_verified"] = json!(true);
        fs::write(
            ledger.path_for(&receipt).unwrap(),
            serde_json::to_vec(&tampered).unwrap(),
        )
        .unwrap();
        assert!(ledger.read(&receipt).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signed_full_acp_text_survives_server_restart_without_expired_run() {
        let dir = std::env::temp_dir().join(format!("webcodex-acp-durable-{}", Uuid::new_v4()));
        let exact_text = r#"{"s04":"HUMAN_SELECTION_PENDING","saved":false}"#;
        let observed = VerifiedAcpTransport {
            run_id: "wc_agent_run_durable_0123456789".into(),
            project: "agent:ruoshui-independent-canary-20261015:exact".into(),
            provider_id: "codex".into(),
            runner_instance_id: "runner-instance-verified-123".into(),
            prompt_sha256: "c".repeat(64),
            model_text_sha256: hex_digest(&Sha256::digest(exact_text.as_bytes())),
            chunk_count: 77,
            text_bytes: exact_text.len() as u64,
            complete_model_text: Some(exact_text.into()),
        };
        let key = [14_u8; 32];
        let ref_id = HostProofLedger::new(dir.clone(), key)
            .issue_verified_acp_transport(&observed)
            .unwrap();
        // Recreate ledger as if the Server restarted and its 15-min volatile
        // CodingAgentRun map was unavailable. Only the stable private key
        // and immutable on-disk signed record are used.
        let recovered = HostProofLedger::new(dir.clone(), key)
            .read_acp_by_run_and_prompt(&observed.run_id, &observed.prompt_sha256)
            .unwrap()
            .unwrap();
        assert_eq!(recovered["claim"]["receipt_ref"], ref_id);
        assert_eq!(recovered["claim"]["complete_model_text"], exact_text);
        assert_eq!(
            recovered["claim"]["skill_semantic_consumption_verified"],
            false
        );
        let mut wrong = observed.clone();
        wrong.complete_model_text = Some("changed".into());
        assert_eq!(
            HostProofLedger::new(dir.clone(), key)
                .issue_verified_acp_transport(&wrong)
                .unwrap_err(),
            "HOST_ACP_COMPLETE_MODEL_TEXT_MISMATCH"
        );
        let same_hash_no_output = VerifiedAcpTransport {
            complete_model_text: None,
            ..observed.clone()
        };
        assert_eq!(
            HostProofLedger::new(dir.clone(), key)
                .issue_verified_acp_transport(&same_hash_no_output)
                .unwrap_err(),
            "HOST_ACP_TRANSPORT_REPLAY_CONFLICT"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn private_ledger_restricts_directory_and_rejects_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let base =
            std::env::temp_dir().join(format!("webcodex-unsafe-proof-dir-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let shared = base.join("private");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let ledger = HostProofLedger::new(shared.clone(), [9_u8; 32]);
        assert!(ledger.ensure_private_dir(true).unwrap());
        let mode = fs::metadata(&shared).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        let alias = base.join("alias");
        symlink(&shared, &alias).unwrap();
        let untrusted = HostProofLedger::new(alias, [9_u8; 32]);
        assert_eq!(
            untrusted.ensure_private_dir(false).unwrap_err(),
            "HOST_PROOF_PRIVATE_DIR_NOT_TRUSTED"
        );
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn hmac_contract_matches_python_canonical_unicode_json() {
        let claim = json!({"z": 11, "b": "XYZ", "alpha": "中文", "active": false});
        let canonical = canonical_claim(&claim).unwrap();
        assert_eq!(
            std::str::from_utf8(&canonical).unwrap(),
            r#"{"active":false,"alpha":"中文","b":"XYZ","z":11}"#
        );
        assert_eq!(
            mac_sha256(&[3_u8; 32], &canonical),
            "e85a0b676546db4278233ddd2f9d04400e917027a41c6eeb3d114415f7791742"
        );
    }

    #[test]
    fn signed_topic_and_dependent_opportunity_are_immutable_and_replayable() {
        let dir = std::env::temp_dir().join(format!("webcodex-host-proof-{}", Uuid::new_v4()));
        let ledger = HostProofLedger::new(dir.clone(), [3_u8; 32]);
        let topic_event = fixture(HostModelEventKind::S03TopicExecution);
        let topic = ledger.issue_from_host_observation(&topic_event).unwrap();
        assert!(ledger.issue_from_host_observation(&topic_event).is_err());
        let mut opportunity = fixture(HostModelEventKind::S03OpportunityExecution);
        opportunity.parent_receipt_ref = Some(topic.clone());
        opportunity.s04_human_gate = Some("PENDING_USER_CONFIRMATION".into());
        let next = ledger.issue_from_host_observation(&opportunity).unwrap();
        let parent = ledger.read(&topic).unwrap().unwrap();
        let child = ledger.read(&next).unwrap().unwrap();
        assert_eq!(child["claim"]["parent_receipt_ref"], topic);
        assert_eq!(
            child["claim"]["prior_output_sha256"],
            parent["claim"]["model_output_sha256"]
        );
        assert_eq!(
            child["claim"]["s04_human_gate"],
            "PENDING_USER_CONFIRMATION"
        );
        assert_eq!(child["claim"]["model_terminal"], "completed");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn read_only_s03_pair_verifies_real_ledger_chain_and_rejects_wrong_scope() {
        let dir = std::env::temp_dir().join(format!("webcodex-host-s03-pair-{}", Uuid::new_v4()));
        let ledger = HostProofLedger::new(dir.clone(), [21_u8; 32]);
        let topic_event = fixture(HostModelEventKind::S03TopicExecution);
        let topic_ref = ledger.issue_from_host_observation(&topic_event).unwrap();
        let mut opportunity = fixture(HostModelEventKind::S03OpportunityExecution);
        opportunity.binding_sha = "e".repeat(40);
        opportunity.model_run_id = "wc_agent_run_s03pair_0123456789".into();
        opportunity.parent_receipt_ref = Some(topic_ref.clone());
        opportunity.s04_human_gate = Some("PENDING_USER_CONFIRMATION".into());
        let opportunity_ref = ledger.issue_from_host_observation(&opportunity).unwrap();
        let expected = HostS03PairExpectation {
            project: &topic_event.project,
            request_id: &topic_event.request_id,
            source_sha256: &topic_event.source_sha256,
            topic_binding_sha: &topic_event.binding_sha,
            opportunity_binding_sha: &opportunity.binding_sha,
            phase: "candidate",
            runtime_id: None,
            new_chat_trigger_id: None,
        };
        let pair = ledger
            .read_verified_s03_pair(&topic_ref, &opportunity_ref, &expected)
            .unwrap();
        assert_eq!(pair["topic_model_run_id"], topic_event.model_run_id);
        assert_eq!(pair["opportunity_model_run_id"], opportunity.model_run_id);
        assert_eq!(pair["runtime_admission_authority"], false);
        let recovered = HostProofLedger::new(dir.clone(), [21_u8; 32])
            .read_verified_s03_opportunity_by_run(&opportunity.model_run_id, &topic_event.project)
            .unwrap()
            .unwrap();
        assert_eq!(recovered["topic_model_run_id"], topic_event.model_run_id);
        assert_eq!(
            recovered["opportunity_model_run_id"],
            opportunity.model_run_id
        );
        assert_eq!(recovered["runtime_admission_authority"], false);
        assert_eq!(recovered["independent_s02_provenance_verified"], false);
        assert_eq!(
            ledger
                .read_verified_s03_opportunity_by_run(
                    &opportunity.model_run_id,
                    "agent:ruoshui-independent-canary-20261015:foreign",
                )
                .unwrap_err(),
            "HOST_S03_READBACK_RUN_OR_PROJECT_MISMATCH"
        );
        assert!(ledger
            .read_verified_s03_opportunity_by_run(
                "wc_agent_run_notissued_0123456789",
                &topic_event.project,
            )
            .unwrap()
            .is_none());
        assert_eq!(pair["independent_s02_provenance_verified"], false);
        assert_eq!(pair["authenticated_external_readback_proven"], false);
        assert!(ledger
            .read_verified_s03_pair(&opportunity_ref, &topic_ref, &expected)
            .is_err());
        let bad_project = HostS03PairExpectation {
            project: "agent:ruoshui-independent-canary-20261015:foreign",
            ..expected.clone()
        };
        assert_eq!(
            ledger
                .read_verified_s03_pair(&topic_ref, &opportunity_ref, &bad_project)
                .unwrap_err(),
            "HOST_S03_PAIR_SIGNED_CLAIM_SCOPE_MISMATCH"
        );
        let bad_topic_binding = HostS03PairExpectation {
            topic_binding_sha: &"f".repeat(40),
            ..expected.clone()
        };
        assert!(ledger
            .read_verified_s03_pair(&topic_ref, &opportunity_ref, &bad_topic_binding)
            .is_err());
        let forged_runtime = HostS03PairExpectation {
            phase: "runtime",
            runtime_id: Some("RUNTIME-20261212-001"),
            new_chat_trigger_id: Some("a-claimed-chat-turn-id-1234"),
            ..expected.clone()
        };
        assert_eq!(
            ledger
                .read_verified_s03_pair(&topic_ref, &opportunity_ref, &forged_runtime)
                .unwrap_err(),
            // Phase is checked before any runtime-specific metadata: a
            // candidate receipt can never be relabelled as Runtime proof.
            "HOST_S03_PAIR_SIGNED_CLAIM_SCOPE_MISMATCH"
        );
        let mut tampered: Value =
            serde_json::from_slice(&fs::read(ledger.path_for(&opportunity_ref).unwrap()).unwrap())
                .unwrap();
        tampered["claim"]["s04_human_gate"] = json!("CONFIRMED");
        fs::write(
            ledger.path_for(&opportunity_ref).unwrap(),
            serde_json::to_vec(&tampered).unwrap(),
        )
        .unwrap();
        assert!(ledger
            .read_verified_s03_pair(&topic_ref, &opportunity_ref, &expected)
            .is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn unsigned_or_unpinned_s03_parent_binding_is_not_signable() {
        let dir =
            std::env::temp_dir().join(format!("webcodex-s03-missing-parent-{}", Uuid::new_v4()));
        let ledger = HostProofLedger::new(dir.clone(), [29_u8; 32]);
        let mut opportunity = fixture(HostModelEventKind::S03OpportunityExecution);
        opportunity.expected_topic_binding_sha = None;
        assert_eq!(
            ledger
                .issue_from_host_observation(&opportunity)
                .unwrap_err(),
            "HOST_PROOF_CANONICAL_TOPIC_BINDING_INVALID"
        );
        opportunity.expected_topic_binding_sha = Some(opportunity.binding_sha.clone());
        assert_eq!(
            ledger
                .issue_from_host_observation(&opportunity)
                .unwrap_err(),
            "HOST_PROOF_CANONICAL_TOPIC_BINDING_INVALID"
        );
        let mut topic = fixture(HostModelEventKind::S03TopicExecution);
        topic.expected_topic_binding_sha = Some("a".repeat(40));
        assert!(ledger.issue_from_host_observation(&topic).is_err());
        assert!(!dir.exists());
    }

    #[test]
    fn fake_identity_and_runtime_dispatch_are_rejected() {
        let dir = std::env::temp_dir().join(format!("webcodex-host-proof-{}", Uuid::new_v4()));
        let ledger = HostProofLedger::new(dir, [5_u8; 32]);
        let mut event = fixture(HostModelEventKind::S03TopicExecution);
        event.project = "agent:another-identity:fake".into();
        assert!(ledger.issue_from_host_observation(&event).is_err());
        event.project = "agent:ruoshui-independent-canary-20261015:exact".into();
        event.phase = "runtime".into();
        assert!(ledger.issue_from_host_observation(&event).is_err());
    }
    #[test]
    fn tampering_with_server_receipt_is_not_readable() {
        let dir = std::env::temp_dir().join(format!("webcodex-host-proof-{}", Uuid::new_v4()));
        let ledger = HostProofLedger::new(dir.clone(), [7_u8; 32]);
        let reference = ledger
            .issue_from_host_observation(&fixture(HostModelEventKind::WechatVisualCompletion))
            .unwrap();
        let path = ledger.path_for(&reference).unwrap();
        let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["claim"]["source_sha256"] = json!("e".repeat(64));
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(ledger.read(&reference).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
