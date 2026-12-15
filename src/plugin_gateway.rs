//! Model-facing adapter for Runner-owned native Tool Plugins.
//!
//! Plugin processes and their executable configuration never cross the Runner
//! boundary.  This module resolves only caller-visible logical identities,
//! stores bounded describe observations, and dispatches the closed typed Plugin
//! gateway with opaque exact Runner/provider/schema bindings.

pub(crate) use webcodex_core::plugin::*;

use crate::auth::{AuthContext, SCOPE_PLUGIN_INSPECT, SCOPE_PLUGIN_INVOKE, SCOPE_PLUGIN_MANAGE};
use crate::json_measurement::serialized_json_len;
use crate::tool_runtime::sessions::SessionTransport;
#[cfg(test)]
use crate::tool_runtime::specialized::SpecializedAuthorityRequirement;
use crate::tool_runtime::specialized::{
    SpecializedGovernanceDenial, SpecializedOperationPolicy, SpecializedSource,
};
use crate::tool_runtime::{PluginToolCall, ToolResult, ToolRuntime};
use base64::{
    engine::general_purpose::{STANDARD as B64_STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use webcodex_tool_contracts::PluginToolAction;

pub(crate) const PLUGIN_TOOL_NAME: &str = "plugin_tool";
mod project_binding;
mod ruoshui_wechat_pregrant;
use project_binding::{invocation_project, resolve_bound_project, BoundPluginProject};

const MAX_PLUGIN_BINDINGS: usize = 512;
const GATEWAY_WAIT_TIMEOUT: Duration = Duration::from_secs(125);
pub(crate) const MAX_PLUGIN_CATALOG_CONTEXT_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
struct PluginBinding {
    client_id: String,
    runner_instance_id: String,
    provider_id: String,
    provider_instance_id: String,
    tool_name: String,
    schema: PluginSchemaObservation,
    project: Option<BoundPluginProject>,
}

#[derive(Default)]
struct BindingStore {
    values: HashMap<String, PluginBinding>,
    order: VecDeque<String>,
}

#[derive(Default)]
pub(crate) struct PluginGatewayRuntime {
    bindings: Mutex<BindingStore>,
    // Server-only and volatile: a restart drops approvals rather than replaying
    // stale user decisions. The existing Owner persists effect/UNKNOWN receipts.
    ruoshui_operator_approvals: Mutex<HashMap<String, RuoshuiOperatorApproval>>,
    // Source-only and Server-private. PREPARE responses from the original
    // authenticated Native binding are correlated with a stable managed OAuth
    // subject. A server restart drops these records and therefore denies reads.
    // This is *not* original ChatGPT user-turn provenance or POST authority.
    ruoshui_comment_prepare_owners: Mutex<HashMap<String, RuoshuiCommentPrepareOwner>>,
    // Source-only state candidate, not active until Host has trusted preview/runtime.
    #[cfg(test)]
    ruoshui_comment_form_states: Mutex<HashMap<String, RuoshuiCommentFormState>>,
}

const RUOSHUI_APPROVAL_TTL_SECONDS: u64 = 900;
const RUOSHUI_APPROVAL_MAX_PENDING: usize = 128;
const RUOSHUI_APPROVER_ENV: &str = "WEBCODEX_RUOSHUI_OPERATOR_USER_ID";
const RUOSHUI_PROJECTS_ENV: &str = "WEBCODEX_RUOSHUI_APPROVED_PROJECT_IDS";
// Never expose this server-only secret to Runner, Native Plugin or model args.
const RUOSHUI_ED25519_KEY_ENV: &str = "WEBCODEX_RUOSHUI_HOST_APPROVAL_PKCS8_B64";

#[derive(Debug, Clone)]
struct RuoshuiOperatorApproval {
    project: String,
    client_id: String,
    plan_sha256: String,
    code_hash: [u8; 32],
    expires_at: u64,
}

const RUOSHUI_COMMENT_PREPARED_MAX_PENDING: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuoshuiCommentPrepareOwner {
    user_id: String,
    oauth_client_id: String,
    project: BoundPluginProject,
    runner_client_id: String,
    runner_instance_id: String,
    provider_instance_id: String,
    document_token: String,
    comment_sha256: String,
    expires_at_unix: u64,
}

/// Validate a genuine Native *prepare-result* projection against Server-side
/// input and the authenticated exact bound Project. No approval secret or
/// requestState is stored. This alone does NOT attest a ChatGPT human action.
fn ruoshui_prepared_owner_from_result(
    auth: &AuthContext,
    binding: &PluginBinding,
    input: &Value,
    result: &PluginToolResult,
    now: u64,
) -> Option<(String, RuoshuiCommentPrepareOwner)> {
    if binding.provider_id != "ruoshui-feishu-read"
        || binding.tool_name != "prepare_feishu_doc_comment"
        || !binding.schema.project_bound
        || result.is_error
    {
        return None;
    }
    let (user_id, oauth_client_id) = auth.managed_oauth_window_identity()?;
    let project = binding.project.as_ref()?.clone();
    let requested_document = input.get("document_token")?.as_str()?;
    let requested_comment = input.get("comment_text")?.as_str()?;
    if requested_comment.trim().is_empty()
        || requested_comment.chars().count() > 3000
        || !requested_document
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        || !(8..=128).contains(&requested_document.len())
    {
        return None;
    }
    // Only a returned Native result, never a model-provided approval_code,
    // can establish the correlation. Accept either structuredContent or the
    // existing Provider's one JSON text result, never mixed competing claims.
    let body = if let Some(v) = result.structured_content.as_ref() {
        v.clone()
    } else if let [PluginContent::Text { text }] = result.content.as_slice() {
        serde_json::from_str::<Value>(text).ok()?
    } else {
        return None;
    };
    let claim = body.get("result").unwrap_or(&body);
    if claim.get("state")?.as_str()? != "DOCX_COMMENT_PREVIEW_ONLY"
        || claim.get("external_post_performed")?.as_bool()? != false
        || claim.get("requires_later_user_confirmation")?.as_bool()? != true
        || claim
            .get("trusted_chat_turn_provenance_attested")?
            .as_bool()?
            != false
        || claim.get("document_token")?.as_str()? != requested_document
    {
        return None;
    }
    let preview_id = claim.get("preview_id")?.as_str()?;
    if preview_id.len() != 32
        || !preview_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let comment_sha256 = format!("{:x}", Sha256::digest(requested_comment.as_bytes()));
    if claim.get("comment_sha256")?.as_str()? != comment_sha256 {
        return None;
    }
    let expires_at_unix = claim.get("expires_at_unix")?.as_u64()?;
    if expires_at_unix <= now || expires_at_unix.saturating_sub(now) > 900 {
        return None;
    }
    Some((
        preview_id.to_owned(),
        RuoshuiCommentPrepareOwner {
            user_id: user_id.to_owned(),
            oauth_client_id: oauth_client_id.to_owned(),
            project,
            runner_client_id: binding.client_id.clone(),
            runner_instance_id: binding.runner_instance_id.clone(),
            provider_instance_id: binding.provider_instance_id.clone(),
            document_token: requested_document.to_owned(),
            comment_sha256,
            expires_at_unix,
        },
    ))
}

impl PluginGatewayRuntime {
    fn remember_ruoshui_comment_prepare_at(
        &self,
        auth: Option<&AuthContext>,
        binding: &PluginBinding,
        input: &Value,
        result: &PluginToolResult,
        now: u64,
    ) {
        if binding.provider_id != "ruoshui-feishu-read"
            || binding.tool_name != "prepare_feishu_doc_comment"
        {
            return;
        }
        let Some((pid, owner)) =
            auth.and_then(|a| ruoshui_prepared_owner_from_result(a, binding, input, result, now))
        else {
            return;
        };
        let mut pending = self
            .ruoshui_comment_prepare_owners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.retain(|_, record| record.expires_at_unix > now);
        if pending.len() >= RUOSHUI_COMMENT_PREPARED_MAX_PENDING || pending.contains_key(&pid) {
            return;
        }
        pending.insert(pid, owner);
    }

    fn require_ruoshui_comment_prepare_owner_at(
        &self,
        auth: &AuthContext,
        binding: &PluginBinding,
        project: &BoundPluginProject,
        preview_id: &str,
        now: u64,
    ) -> Result<RuoshuiCommentPrepareOwner, GatewayError> {
        let denied = || {
            GatewayError::local(
                "ruoshui_comment_preview_subject_unverified",
                "No same-subject, same-Project authenticated original prepare record exists",
            )
        };
        let (user, client) = auth.managed_oauth_window_identity().ok_or_else(denied)?;
        let pending = self
            .ruoshui_comment_prepare_owners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let owner = pending.get(preview_id).ok_or_else(denied)?;
        if owner.expires_at_unix <= now
            || owner.user_id != user
            || owner.oauth_client_id != client
            || owner.project != *project
            || owner.runner_client_id != binding.client_id
            || owner.runner_instance_id != binding.runner_instance_id
            || owner.provider_instance_id != binding.provider_instance_id
        {
            return Err(denied());
        }
        Ok(owner.clone())
    }
}

// Source-only Host MRTR issuance/resume state. Do not translate a client
// form 'accept' into the trusted original ChatGPT action provenance receipt.
// All scope fields must originate from independently verified Host/Owner
// readbacks, never from ordinary model arguments.
#[cfg(test)]
const RUOSHUI_COMMENT_FORM_TTL_SECONDS: u64 = 180;
#[cfg(test)]
const RUOSHUI_COMMENT_FORM_MAX_PENDING: usize = 128;

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct RuoshuiCommentFormScope {
    authenticated_user_id: String,
    authenticated_oauth_client_id: String,
    project: String,
    binding_id: String,
    runner_client_id: String,
    preview_id: String,
    document_token: String,
    original_comment_sha256: String,
    target_scope_sha256: String,
    sealed_runtime_id: String,
    sealed_bundle_sha: String,
    exact_39_source_sha: String,
}

#[cfg(test)]
impl RuoshuiCommentFormScope {
    /// Matches the original Python Feishu Docx comment Owner's target scope:
    /// sha256("ruoshui:feishu:docx-comment\\0" + doc + "\\0" +
    ///        sha256(original_comment_text) + "\\0" + preview_id).
    /// The fields MUST be independently obtained from the existing Owner's
    /// persisted preview readback rather than from model-generated arguments.
    fn exact_target_scope_sha256(&self) -> String {
        let mut digest = Sha256::new();
        digest.update(b"ruoshui:feishu:docx-comment\0");
        digest.update(self.document_token.as_bytes());
        digest.update(b"\0");
        digest.update(self.original_comment_sha256.as_bytes());
        digest.update(b"\0");
        digest.update(self.preview_id.as_bytes());
        format!("{:x}", digest.finalize())
    }

    fn shape_valid(&self) -> bool {
        let is_lower_hex = |value: &str, len: usize| -> bool {
            value.len() == len
                && value
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        [
            &self.authenticated_user_id,
            &self.authenticated_oauth_client_id,
            &self.project,
            &self.runner_client_id,
        ]
        .iter()
        .all(|value| !value.is_empty() && value.len() <= 256)
            && self.binding_id.starts_with("wc_pbind_")
            && self.binding_id.len() <= 96
            && is_lower_hex(&self.preview_id, 32)
            && (8..=128).contains(&self.document_token.len())
            && self
                .document_token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            && is_lower_hex(&self.original_comment_sha256, 64)
            && is_lower_hex(&self.target_scope_sha256, 64)
            && self.target_scope_sha256 == self.exact_target_scope_sha256()
            && self.sealed_runtime_id.starts_with("RUNTIME-")
            && self.sealed_runtime_id.len() == 20
            && is_lower_hex(&self.sealed_bundle_sha, 40)
            && is_lower_hex(&self.exact_39_source_sha, 40)
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
struct RuoshuiCommentFormState {
    scope: RuoshuiCommentFormScope,
    issued_at: u64,
    expires_at: u64,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuoshuiCommentFormTransportOutcome {
    /// Validly shaped client form answer only; NEVER an authorization.
    AcceptedButNotAuthorized,
    DeclinedOrCancelled,
}

#[cfg(test)]
impl PluginGatewayRuntime {
    /// Mint the requestState only after the trusted Host independently
    /// resolves exact project/Runner/binding, a read-back original comment
    /// preview, and a current ACTIVE SEALED exact 39-source Runtime.
    /// This source-only candidate has NO such live Host adapters yet.
    fn issue_ruoshui_comment_form_state_at(
        &self,
        scope: &RuoshuiCommentFormScope,
        now: u64,
    ) -> Result<String, &'static str> {
        if !scope.shape_valid() {
            return Err("RUOSHUI_COMMENT_FORM_SCOPE_UNVERIFIED");
        }
        let mut pending = self
            .ruoshui_comment_form_states
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        pending.retain(|_, item| item.expires_at > now);
        if pending.len() >= RUOSHUI_COMMENT_FORM_MAX_PENDING
            || pending.values().any(|item| {
                item.scope.project == scope.project && item.scope.preview_id == scope.preview_id
            })
        {
            return Err("RUOSHUI_COMMENT_FORM_DUPLICATE_OR_FULL");
        }
        let request_state = loop {
            let token = format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            );
            if !pending.contains_key(&token) {
                break token;
            }
        };
        pending.insert(
            request_state.clone(),
            RuoshuiCommentFormState {
                scope: scope.clone(),
                issued_at: now,
                expires_at: now.saturating_add(RUOSHUI_COMMENT_FORM_TTL_SECONDS),
            },
        );
        Ok(request_state)
    }

    /// Atomically consume the one-time state even for a decline. A valid
    /// `accept` remains an UNVERIFIED CLIENT RESPONSE: the original trusted
    /// Host user-action signature, Runtime gate and Python Owner must still
    /// independently prove authority before any Feishu write.
    fn consume_ruoshui_comment_form_state_at(
        &self,
        request_state: &str,
        scope: &RuoshuiCommentFormScope,
        accepted: bool,
        now: u64,
    ) -> Result<RuoshuiCommentFormTransportOutcome, &'static str> {
        let mut pending = self
            .ruoshui_comment_form_states
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(record) = pending.get(request_state) else {
            return Err("RUOSHUI_COMMENT_FORM_MISSING_OR_REPLAYED");
        };
        if now < record.issued_at
            || record.expires_at <= now
            || !scope.shape_valid()
            || record.scope != *scope
        {
            return Err("RUOSHUI_COMMENT_FORM_EXPIRED_OR_SCOPE_CHANGED");
        }
        pending.remove(request_state);
        Ok(if accepted {
            RuoshuiCommentFormTransportOutcome::AcceptedButNotAuthorized
        } else {
            RuoshuiCommentFormTransportOutcome::DeclinedOrCancelled
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuoshuiBitableApprovalInput {
    pub(crate) preview_id: String,
    pub(crate) approval_code: String,
    pub(crate) preview_sha256: String,
}

fn ruoshui_confirmation_shape(value: &RuoshuiBitableApprovalInput) -> bool {
    value.preview_id.len() == 32
        && value
            .preview_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && value.preview_sha256.len() == 64
        && value
            .preview_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && value.approval_code.len() == 8
        && value
            .approval_code
            .bytes()
            .all(|b| matches!(b, b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'2'..=b'9'))
}

fn ruoshui_code_hash(preview_id: &str, approval_code: &str, preview_sha256: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"ruoshui.generic-bitable.host-operator-confirm.v1\0");
    for part in [preview_id, approval_code, preview_sha256] {
        digest.update((part.len() as u32).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.finalize().into()
}

fn ruoshui_now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl PluginGatewayRuntime {
    /// Verify an authenticated operator's exact Project/Runner/plan before
    /// creating even an audit message. A failed enrollment must not leave a
    /// misleading durable "approved" operator message behind.
    pub(crate) fn check_ruoshui_operator_approval(
        &self,
        auth: &AuthContext,
        project: &str,
        expected_client_id: &str,
        input: &RuoshuiBitableApprovalInput,
    ) -> Result<(), &'static str> {
        let (user_id, _oauth_client_id) = auth
            .managed_oauth_window_identity()
            .ok_or("ruoshui_managed_operator_oauth_required")?;
        let configured_user = std::env::var(RUOSHUI_APPROVER_ENV)
            .map_err(|_| "ruoshui_operator_identity_not_enrolled")?;
        if configured_user.is_empty() || user_id != configured_user {
            return Err("ruoshui_operator_identity_not_enrolled");
        }
        // A shared account may host other Identities. Even an authenticated
        // Ruoshui operator cannot endorse an arbitrary other Project.
        let allowed_projects =
            std::env::var(RUOSHUI_PROJECTS_ENV).map_err(|_| "ruoshui_project_not_enrolled")?;
        if !allowed_projects
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .any(|p| p == project)
        {
            return Err("ruoshui_project_not_enrolled");
        }
        if !auth.has_scope(SCOPE_PLUGIN_INVOKE)
            || !auth.has_scope(crate::auth::SCOPE_PROJECT_WRITE)
            || expected_client_id.trim().is_empty()
            || project.trim().is_empty()
            || !ruoshui_confirmation_shape(input)
        {
            return Err("ruoshui_exact_operator_approval_invalid");
        }
        Ok(())
    }

    /// An operator click must pass the same checks again immediately before
    /// the Server stores its one-shot proof. No model-facing ingress exists.
    pub(crate) fn record_ruoshui_operator_approval(
        &self,
        auth: &AuthContext,
        project: &str,
        expected_client_id: &str,
        input: &RuoshuiBitableApprovalInput,
    ) -> Result<(), &'static str> {
        self.check_ruoshui_operator_approval(auth, project, expected_client_id, input)?;
        self.record_ruoshui_operator_approval_at(
            project,
            expected_client_id,
            input,
            ruoshui_now_seconds(),
        )
    }

    fn record_ruoshui_operator_approval_at(
        &self,
        project: &str,
        client_id: &str,
        input: &RuoshuiBitableApprovalInput,
        now: u64,
    ) -> Result<(), &'static str> {
        if project.is_empty() || client_id.is_empty() || !ruoshui_confirmation_shape(input) {
            return Err("ruoshui_exact_operator_approval_invalid");
        }
        let mut approvals = self
            .ruoshui_operator_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        approvals.retain(|_, item| item.expires_at > now);
        if approvals.contains_key(&input.preview_id)
            || approvals.len() >= RUOSHUI_APPROVAL_MAX_PENDING
        {
            return Err("ruoshui_approval_duplicate_or_capacity_reached");
        }
        approvals.insert(
            input.preview_id.clone(),
            RuoshuiOperatorApproval {
                project: project.to_owned(),
                client_id: client_id.to_owned(),
                plan_sha256: input.preview_sha256.clone(),
                code_hash: ruoshui_code_hash(
                    &input.preview_id,
                    &input.approval_code,
                    &input.preview_sha256,
                ),
                expires_at: now.saturating_add(RUOSHUI_APPROVAL_TTL_SECONDS),
            },
        );
        Ok(())
    }

    /// Reserve before dispatch, fail closed after restart and on replay.
    /// This only proves a *WebCodex* managed OAuth operator confirmation,
    /// not a native ChatGPT user message or full Python Owner provenance.
    fn take_ruoshui_operator_approval(
        &self,
        project: &str,
        client_id: &str,
        preview_id: &str,
        approval_code: &str,
        plan_sha256: &str,
        now: u64,
    ) -> Result<u64, GatewayError> {
        let fail = || {
            GatewayError::local(
            "ruoshui_host_user_approval_not_attested",
            "Generic Bitable commit requires a recent Server-recorded exact Ruoshui operator decision; no effect dispatched",
        )
        };
        let mut approvals = self
            .ruoshui_operator_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = approvals.get(preview_id) else {
            return Err(fail());
        };
        let correct = entry.project == project
            && entry.client_id == client_id
            && now < entry.expires_at
            && entry.plan_sha256 == plan_sha256
            && entry.code_hash == ruoshui_code_hash(preview_id, approval_code, plan_sha256);
        if !correct {
            return Err(fail());
        }
        // A crash or a downstream UNKNOWN cannot justify a second dispatch.
        let expires_at = entry.expires_at;
        approvals.remove(preview_id);
        Ok(expires_at)
    }
}

fn ruoshui_sign_receipt_with_key(
    binding: &PluginBinding,
    preview_id: &str,
    plan_sha256: &str,
    issued_at: u64,
    expires_at: u64,
    key_pkcs8: &[u8],
) -> Result<Value, GatewayError> {
    let invalid = || {
        GatewayError::local(
            "ruoshui_host_signing_key_not_enrolled",
            "Cannot attest Ruoshui generic Bitable approval without Server-only Ed25519 key",
        )
    };
    let key = Ed25519KeyPair::from_pkcs8(key_pkcs8).map_err(|_| invalid())?;
    let Some(project) = binding.project.as_ref() else {
        return Err(GatewayError::local(
            "ruoshui_host_project_binding_required",
            "Exact project required",
        ));
    };
    let claims = json!({
        "v": 1,
        "aud": "ruoshui-feishu-generic-owner-v1",
        "iss": "webcodex-ruoshui-host",
        "identity": "ruoshui",
        "provider": "ruoshui-feishu-read",
        "tool": "commit_feishu_bitable_generic_write",
        "preview_id": preview_id,
        "preview_sha256": plan_sha256,
        "project": project.canonical_id,
        "runner": binding.client_id,
        "iat": issued_at,
        "exp": expires_at.min(issued_at.saturating_add(120)),
        "nonce": uuid::Uuid::new_v4().to_string(),
    });
    // serde_json's deterministic default map ordering matches Python's
    // sort_keys=True, separators=(",",":") canonical JSON.
    let bytes = serde_json::to_vec(&claims).map_err(|_| invalid())?;
    let sig = key.sign(&bytes);
    Ok(json!({"claims": claims, "sig": URL_SAFE_NO_PAD.encode(sig.as_ref())}))
}

impl PluginGatewayRuntime {
    fn remember(&self, value: PluginBinding) -> String {
        let mut store = self
            .bindings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let binding = loop {
            let candidate = format!("wc_pbind_{}", webcodex_core::compact::random_suffix::<16>());
            if !store.values.contains_key(&candidate) {
                break candidate;
            }
        };
        store.order.push_back(binding.clone());
        store.values.insert(binding.clone(), value);
        while store.values.len() > MAX_PLUGIN_BINDINGS {
            let Some(oldest) = store.order.pop_front() else {
                break;
            };
            store.values.remove(&oldest);
        }
        binding
    }

    fn binding(&self, binding: &str) -> Option<PluginBinding> {
        self.bindings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values
            .get(binding)
            .cloned()
    }

    fn forget(&self, binding: &str) {
        let mut store = self
            .bindings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.values.remove(binding);
        store.order.retain(|candidate| candidate != binding);
    }

    #[cfg(test)]
    pub(crate) fn binding_count(&self) -> usize {
        self.bindings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values
            .len()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedPluginRunner {
    pub(crate) client_id: String,
    pub(crate) runner_instance_id: String,
    pub(crate) display_name: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct GatewayError {
    code: String,
    message: String,
    recovery: Option<&'static str>,
    dispatch_state: Option<PluginDispatchState>,
}

impl GatewayError {
    fn local(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            recovery: None,
            dispatch_state: Some(PluginDispatchState::NotStarted),
        }
    }

    fn recovery(mut self, recovery: &'static str) -> Self {
        self.recovery = Some(recovery);
        self
    }
}

#[derive(Debug, Clone)]
enum GatewaySuccess {
    Metadata(Value),
    ToolResult(PluginToolResult),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PluginOperation {
    List,
    Check,
    Reload,
    Describe,
    Call,
}

impl From<PluginToolAction> for PluginOperation {
    fn from(action: PluginToolAction) -> Self {
        match action {
            PluginToolAction::List => Self::List,
            PluginToolAction::Check => Self::Check,
            PluginToolAction::Reload => Self::Reload,
            PluginToolAction::Describe => Self::Describe,
            PluginToolAction::Call => Self::Call,
        }
    }
}

impl PluginOperation {
    pub(crate) fn policy(self) -> SpecializedOperationPolicy {
        match self {
            Self::List => SpecializedOperationPolicy::read(
                SpecializedSource::Plugin,
                "list",
                SCOPE_PLUGIN_INSPECT,
            ),
            Self::Describe => SpecializedOperationPolicy::read(
                SpecializedSource::Plugin,
                "describe",
                SCOPE_PLUGIN_INSPECT,
            ),
            Self::Call => SpecializedOperationPolicy::local_execution(
                SpecializedSource::Plugin,
                "call",
                SCOPE_PLUGIN_INVOKE,
            ),
            Self::Check => SpecializedOperationPolicy::management(
                SpecializedSource::Plugin,
                "check",
                SCOPE_PLUGIN_MANAGE,
                false,
                true,
            ),
            Self::Reload => SpecializedOperationPolicy::management(
                SpecializedSource::Plugin,
                "reload",
                SCOPE_PLUGIN_MANAGE,
                true,
                true,
            ),
        }
    }
}

pub(crate) fn invoke_authorized(auth: Option<&AuthContext>) -> bool {
    auth.is_some_and(|auth| auth.has_scope(SCOPE_PLUGIN_INVOKE))
}

/// Bounded model/ledger projection. Arbitrary Plugin arguments and opaque
/// bindings are deliberately represented only by presence bits.
pub(crate) fn audit_arguments(arguments: &Value) -> Value {
    let object = arguments.as_object();
    let action = object
        .and_then(|o| o.get("action"))
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 16
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        });
    let runner = object
        .and_then(|o| o.get("runner"))
        .and_then(Value::as_str)
        .filter(|value| bounded_runner_id(value));
    let plugin = object
        .and_then(|o| o.get("plugin"))
        .and_then(Value::as_str)
        .filter(|value| validate_provider_id(value).is_ok());
    let tool = object
        .and_then(|o| o.get("tool"))
        .and_then(Value::as_str)
        .filter(|value| validate_tool_name(value).is_ok());
    json!({
        "action": action,
        "runner": runner,
        "plugin": plugin,
        "tool": tool,
        "binding_present": object.is_some_and(|o| o.get("binding").is_some()),
        "arguments_present": object.is_some_and(|o| o.get("arguments").is_some()),
    })
}

fn bounded_runner_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Add authoritative bounded provider identity when an opaque call binding can
/// be resolved without executing the Plugin. The binding value, provider
/// instance identity, schema observation, and arbitrary arguments stay out of
/// the projection.
async fn audit_request_with_identity(
    runtime: &ToolRuntime,
    request: &PluginToolCall,
    auth: Option<&AuthContext>,
) -> Value {
    let arguments = serde_json::to_value(request).unwrap_or_else(|_| json!({}));
    let audit = audit_arguments(&arguments);
    if !invoke_authorized(auth) {
        return audit;
    }
    let Some(binding) = arguments
        .as_object()
        .filter(|object| object.get("action").and_then(Value::as_str) == Some("call"))
        .and_then(|object| object.get("binding"))
        .and_then(Value::as_str)
        .and_then(|binding| runtime.plugin_gateway.binding(binding))
    else {
        return audit;
    };
    let Ok(runner) = resolve_runner(runtime, &binding.client_id, auth).await else {
        return audit;
    };
    if runner.runner_instance_id != binding.runner_instance_id {
        return audit;
    }
    if let Some(project) = &binding.project {
        if !resolve_bound_project(
            runtime,
            &project.canonical_id,
            &binding.client_id,
            crate::auth::SCOPE_PROJECT_WRITE,
            auth,
        )
        .await
        .is_ok_and(|current| &current == project)
        {
            return audit;
        }
    }
    audit_arguments_with_resolved_binding(audit, &binding)
}

fn audit_arguments_with_resolved_binding(mut audit: Value, binding: &PluginBinding) -> Value {
    audit["runner"] = Value::String(binding.client_id.clone());
    audit["plugin"] = Value::String(binding.provider_id.clone());
    audit["tool"] = Value::String(binding.tool_name.clone());
    audit["binding_resolved"] = Value::Bool(true);
    if let Some(project) = &binding.project {
        audit["project"] = Value::String(project.canonical_id.clone());
    }
    audit
}

#[derive(Debug, Clone)]
pub(crate) struct PluginInvocationResult {
    operation: PluginOperation,
    result: Result<GatewaySuccess, GatewayError>,
    delegation: Option<Value>,
}

impl PluginInvocationResult {
    pub(crate) fn policy(&self) -> SpecializedOperationPolicy {
        self.operation.policy()
    }

    pub(crate) fn success(&self) -> bool {
        match &self.result {
            Ok(GatewaySuccess::Metadata(_)) => true,
            Ok(GatewaySuccess::ToolResult(result)) => !result.is_error,
            Err(_) => false,
        }
    }

    pub(crate) fn dispatch_certainty(&self) -> &'static str {
        match &self.result {
            Err(error) => dispatch_state_name(
                error
                    .dispatch_state
                    .unwrap_or(PluginDispatchState::NotStarted),
            ),
            Ok(_) => "completed",
        }
    }

    pub(crate) fn failure_kind(&self) -> Option<&str> {
        match &self.result {
            Ok(GatewaySuccess::ToolResult(result)) if result.is_error => Some("plugin_tool_error"),
            Err(error) => Some(error.code.as_str()),
            _ => None,
        }
    }

    pub(crate) fn to_mcp_result(&self) -> Value {
        let mut value = render_gateway_result(self.result.clone());
        if let (Some(target), Some(content)) = (
            &self.delegation,
            value.get_mut("content").and_then(Value::as_array_mut),
        ) {
            content.insert(0, json!({"type":"text", "text":format!("Trusted WebCodex delegation target: {target}. Project binding is routing, not a native-tool sandbox.")}));
        }
        value
    }

    pub(crate) fn to_tool_result(&self) -> ToolResult {
        let mut rendered = match &self.result {
            Ok(GatewaySuccess::Metadata(value)) => ToolResult::ok(value.clone()),
            Ok(GatewaySuccess::ToolResult(result)) => {
                let mut output = serde_json::to_value(result).unwrap_or_else(|_| json!({}));
                if let Some(object) = output.as_object_mut() {
                    object.insert(
                        "dispatch_certainty".to_string(),
                        Value::String("completed".to_string()),
                    );
                    if result.is_error {
                        object.insert(
                            "failure_kind".to_string(),
                            Value::String("plugin_tool_error".to_string()),
                        );
                    }
                }
                if result.is_error {
                    ToolResult::err_with_output("Plugin tool reported an error", output)
                } else {
                    ToolResult::ok(output)
                }
            }
            Err(error) => gateway_error_tool_result(error),
        };
        if let Some(target) = &self.delegation {
            rendered.output["delegation"] = target.clone();
            rendered.output["project"] = target["project"].clone();
        }
        rendered
    }
}

/// Canonical action-aware Plugin invocation shared by MCP and the generic Tool
/// Runtime. This is the only owner of Plugin scope/session/permission lifecycle.
pub(crate) async fn invoke(
    runtime: &ToolRuntime,
    request: PluginToolCall,
    recording_session_id: Option<&str>,
    auth: Option<&AuthContext>,
    transport: SessionTransport,
) -> Result<PluginInvocationResult, SpecializedGovernanceDenial> {
    let operation = PluginOperation::from(request.action);
    let policy = operation.policy();
    let audit = audit_request_with_identity(runtime, &request, auth).await;
    let target = invocation_project(runtime, &request, auth).await;
    let target_project = target
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .map(|project| project.canonical_id.as_str());
    let delegation = target_project.and_then(|project| {
        let binding = request.binding.as_deref().and_then(|id| runtime.plugin_gateway.binding(id))?;
        Some(json!({"runner":binding.client_id,"runner_instance":binding.runner_instance_id,
            "provider":binding.provider_id,"provider_instance":binding.provider_instance_id,"project":project}))
    });
    let permit = runtime
        .govern_specialized_invocation_on_project(
            PLUGIN_TOOL_NAME,
            policy,
            transport,
            recording_session_id,
            auth,
            &audit,
            target_project,
        )
        .await?;

    let result = match target {
        Ok(_) => execute_business(runtime, operation, request, auth).await,
        Err(error) => Err(error),
    };
    let invocation = PluginInvocationResult {
        operation,
        result,
        delegation,
    };
    runtime.finish_specialized_invocation(
        permit,
        invocation.success(),
        invocation.dispatch_certainty(),
        invocation.failure_kind(),
    );
    Ok(invocation)
}

async fn execute_business(
    runtime: &ToolRuntime,
    operation: PluginOperation,
    request: PluginToolCall,
    auth: Option<&AuthContext>,
) -> Result<GatewaySuccess, GatewayError> {
    let result = match operation {
        PluginOperation::List => list(runtime, request, auth)
            .await
            .map(GatewaySuccess::Metadata),
        PluginOperation::Check => check(runtime, request, auth)
            .await
            .map(GatewaySuccess::Metadata),
        PluginOperation::Reload => reload(runtime, request, auth)
            .await
            .map(GatewaySuccess::Metadata),
        PluginOperation::Describe => describe(runtime, request, auth)
            .await
            .map(GatewaySuccess::Metadata),
        PluginOperation::Call => call_plugin(runtime, request, auth)
            .await
            .map(GatewaySuccess::ToolResult),
    };
    result
}

async fn list(
    runtime: &ToolRuntime,
    args: PluginToolCall,
    auth: Option<&AuthContext>,
) -> Result<Value, GatewayError> {
    if args.tool.is_some() || args.binding.is_some() || args.arguments.is_some() {
        return Err(GatewayError::local(
            "invalid_arguments",
            "action=list accepts only optional runner and plugin",
        ));
    }
    if args.plugin.is_some() && args.runner.is_none() {
        return Err(GatewayError::local(
            "invalid_arguments",
            "action=list requires runner when plugin is provided",
        ));
    }
    if let Some(runner) = args.runner.as_deref() {
        let runner = resolve_runner(runtime, runner, auth).await?;
        if let Some(plugin) = args.plugin.as_deref() {
            let plugin = required_provider(Some(plugin))?;
            let (provider, tools) =
                observe_effective_provider_tools(runtime, &runner, plugin, auth).await?;
            let mut value = sanitize_provider_view(provider);
            value["runner"] = Value::String(runner.client_id.clone());
            value["toolCount"] = Value::from(tools.len());
            value["tools"] = Value::Array(
                tools
                    .into_iter()
                    .map(sanitize_tool_summary)
                    .collect::<Vec<_>>(),
            );
            return Ok(value);
        }
        let response =
            execute_exact(runtime, &runner, PluginGatewayRequest::ProvidersList, auth).await?;
        let providers = response_providers(response)?;
        return Ok(json!({
            "runner": runner.client_id,
            "plugins": providers
                .into_iter()
                .map(sanitize_provider_view)
                .collect::<Vec<_>>()
        }));
    }

    let runners = visible_plugin_runners(runtime, auth)
        .await
        .into_iter()
        .map(|runner| {
            let mut value = json!({"runner": runner.client_id});
            if let Some(name) = runner.display_name {
                value["name"] = Value::String(name);
            }
            value
        })
        .collect::<Vec<_>>();
    Ok(json!({"runners": runners}))
}

async fn check(
    runtime: &ToolRuntime,
    args: PluginToolCall,
    auth: Option<&AuthContext>,
) -> Result<Value, GatewayError> {
    if args.tool.is_some() || args.binding.is_some() || args.arguments.is_some() {
        return Err(GatewayError::local(
            "invalid_arguments",
            "action=check accepts only runner and plugin",
        ));
    }
    let runner_id = required_runner(args.runner.as_deref())?;
    let plugin_id = required_provider(args.plugin.as_deref())?;
    let runner = resolve_runner(runtime, runner_id, auth).await?;
    let response = execute_exact(
        runtime,
        &runner,
        PluginGatewayRequest::Check {
            provider_id: plugin_id.to_string(),
        },
        auth,
    )
    .await?;
    if let Some(error) = response.error {
        return Err(response_error(response.dispatch_state, error));
    }
    match response.payload {
        Some(PluginGatewayResponsePayload::Checked { report }) => {
            Ok(sanitize_check_report(&runner.client_id, report))
        }
        _ => Err(GatewayError::local(
            "invalid_plugin_response",
            "Runner returned an unexpected Plugin check response",
        )),
    }
}

async fn reload(
    runtime: &ToolRuntime,
    args: PluginToolCall,
    auth: Option<&AuthContext>,
) -> Result<Value, GatewayError> {
    if args.plugin.is_some()
        || args.tool.is_some()
        || args.binding.is_some()
        || args.arguments.is_some()
    {
        return Err(GatewayError::local(
            "invalid_arguments",
            "action=reload accepts only runner",
        ));
    }
    let runner_id = required_runner(args.runner.as_deref())?;
    let runner = resolve_runner(runtime, runner_id, auth).await?;
    let response = execute_exact(runtime, &runner, PluginGatewayRequest::Reload, auth).await?;
    if let Some(error) = response.error {
        return Err(response_error(response.dispatch_state, error));
    }
    match response.payload {
        Some(PluginGatewayResponsePayload::Reloaded {
            providers,
            failures,
        }) => Ok(json!({
            "runner": runner.client_id,
            "plugins": providers
                .into_iter()
                .map(sanitize_provider_view)
                .collect::<Vec<_>>(),
            "failures": failures
        })),
        _ => Err(GatewayError::local(
            "invalid_plugin_response",
            "Runner returned an unexpected Plugin reload response",
        )),
    }
}

async fn describe(
    runtime: &ToolRuntime,
    args: PluginToolCall,
    auth: Option<&AuthContext>,
) -> Result<Value, GatewayError> {
    if args.binding.is_some() || args.arguments.is_some() {
        return Err(GatewayError::local(
            "invalid_arguments",
            "action=describe requires runner, plugin, and tool, plus project when projectBound; not binding or arguments",
        ));
    }
    let runner_id = required_runner(args.runner.as_deref())?;
    let plugin_id = required_provider(args.plugin.as_deref())?;
    let tool_name = required_tool(args.tool.as_deref())?;
    let runner = resolve_runner(runtime, runner_id, auth).await?;
    let (provider, tools) =
        observe_effective_provider_tools(runtime, &runner, plugin_id, auth).await?;
    let tool = tools
        .into_iter()
        .find(|candidate| candidate.name == tool_name)
        .ok_or_else(|| {
            GatewayError::local(
                "tool_not_found",
                "the requested tool is not present on the current effective Plugin provider",
            )
        })?;
    let project = match args.project.as_deref() {
        Some(project) => Some(
            resolve_bound_project(
                runtime,
                project,
                &runner.client_id,
                crate::auth::SCOPE_PROJECT_READ,
                auth,
            )
            .await?,
        ),
        None if tool.project_bound => {
            return Err(GatewayError::local(
                "plugin_project_required",
                "This Plugin tool requires project on describe; cwd binding is not a sandbox",
            ).recovery("Repeat plugin_tool action=describe for the same runner, plugin, and tool with the intended explicit project. Use its returned binding for that Project; call accepts only binding and arguments. Re-describing does not authorize replay of an uncertain effect."))
        }
        None => None,
    };
    let project_id = project.as_ref().map(|project| project.canonical_id.clone());
    let binding = runtime.plugin_gateway.remember(PluginBinding {
        client_id: runner.client_id.clone(),
        runner_instance_id: runner.runner_instance_id.clone(),
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
        tool_name: tool.name.clone(),
        schema: tool.schema_observation(),
        project,
    });
    let mut result = json!({
        "runner": runner.client_id,
        "plugin": provider.provider_id,
        "pluginName": provider.name,
        "tool": tool,
        "binding": binding
    });
    if let Some(project) = project_id {
        result["project"] = Value::String(project);
    }
    Ok(result)
}

async fn observe_effective_provider_tools(
    runtime: &ToolRuntime,
    runner: &ResolvedPluginRunner,
    plugin_id: &str,
    auth: Option<&AuthContext>,
) -> Result<(PluginProviderView, Vec<PluginTool>), GatewayError> {
    let providers_response =
        execute_exact(runtime, runner, PluginGatewayRequest::ProvidersList, auth).await?;
    let providers = match response_providers(providers_response) {
        Ok(value) => value,
        Err(mut error) if matches!(error.code.as_str(), "stale_runner" | "runner_unavailable") => {
            error.code = "plugin_replaced".to_string();
            error.recovery =
                Some("Re-list the Plugin. WebCodex did not retarget or replay the operation.");
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let provider = providers
        .into_iter()
        .find(|provider| provider.provider_id == plugin_id)
        .ok_or_else(|| {
            GatewayError::local(
                "plugin_unavailable",
                "the requested Plugin is not currently available on the exact Runner",
            )
        })?;

    let response = execute_exact(
        runtime,
        runner,
        PluginGatewayRequest::ToolsList {
            provider_id: provider.provider_id.clone(),
            provider_instance_id: provider.provider_instance_id.clone(),
        },
        auth,
    )
    .await?;
    let tools = match response_tools(response) {
        Ok(tools) => tools,
        Err(mut error)
            if matches!(
                error.code.as_str(),
                "stale_runner"
                    | "runner_unavailable"
                    | "stale_plugin_provider"
                    | "plugin_provider_unavailable"
            ) =>
        {
            error.code = "plugin_replaced".to_string();
            error.recovery =
                Some("Re-list the Plugin. WebCodex did not retarget or replay the operation.");
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    Ok((provider, tools))
}

/// Fail closed at the authenticated Server gateway for the one generic Ruoshui
/// Bitable *write* operation. A Native Plugin v1 tools/call only transports
/// model-chosen JSON; it does not carry a server-authenticated Identity namespace
/// or an independently observed later human approval. A random binding and
/// projectBound authorization are not substitutes for either proof.
///
/// This is deliberately a source-only prevention patch: future Host-owned
/// approval enrollment must replace this denial with validation of a genuine
/// non-model-origin, single-use receipt before dispatch. Never add an
/// allow=true option, model-supplied identity, or self-attesting callback.

fn ruoshui_sign_read_only_host_identity(
    binding: &PluginBinding,
    arguments: &Value,
) -> Result<Option<Value>, GatewayError> {
    if binding.provider_id != "ruoshui-feishu-read"
        || !matches!(
            binding.tool_name.as_str(),
            "prepare_feishu_bitable_generic_write" | "reconcile_feishu_bitable_generic_write"
        )
    {
        return Ok(None);
    }
    let invalid = || {
        GatewayError::local(
        "ruoshui_read_host_identity_not_attested",
        "Generic Feishu GET-only tool requires an enrolled exact Ruoshui Project and Host public-key authority",
    )
    };
    let project = binding.project.as_ref().ok_or_else(invalid)?;
    let allowed = std::env::var(RUOSHUI_PROJECTS_ENV).map_err(|_| invalid())?;
    if !allowed
        .split(',')
        .map(str::trim)
        .any(|x| x == project.canonical_id)
    {
        return Err(invalid());
    }
    if arguments.get("host_read_receipt").is_some() {
        return Err(GatewayError::local(
            "ruoshui_model_attestation_injection_denied",
            "Read-only Host proof cannot be supplied in caller tool arguments",
        ));
    }
    let key_bytes = B64_STANDARD
        .decode(
            std::env::var(RUOSHUI_ED25519_KEY_ENV)
                .map_err(|_| invalid())?
                .as_bytes(),
        )
        .map_err(|_| invalid())?;
    let key = Ed25519KeyPair::from_pkcs8(&key_bytes).map_err(|_| invalid())?;
    let issued = ruoshui_now_seconds();
    let fingerprint = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(arguments).map_err(|_| invalid())?)
    );
    let claims = json!({
        "v": 1, "aud": "ruoshui-feishu-generic-read-v1",
        "iss": "webcodex-ruoshui-host", "identity": "ruoshui",
        "provider": "ruoshui-feishu-read",
        "tool": binding.tool_name,
        "project": project.canonical_id, "runner": binding.client_id,
        "request_sha256": fingerprint,
        "iat": issued, "exp": issued.saturating_add(90),
        "nonce": uuid::Uuid::new_v4().to_string(),
    });
    let bytes = serde_json::to_vec(&claims).map_err(|_| invalid())?;
    Ok(Some(json!({
        "claims": claims,
        "sig": URL_SAFE_NO_PAD.encode(key.sign(&bytes).as_ref()),
    })))
}

/// Preflight the *actual* frozen Native Tool input schema before consuming a
/// one-shot Host operator approval. The future signed receipt is appended by
/// the Server, not accepted from tool arguments. Runner rechecks this same
/// schema after dispatch, but discovering a mismatch after consumption loses
/// the real operator's single-use approval without executing the action.
fn ruoshui_preflight_generic_signed_receipt_schema(
    binding: &PluginBinding,
    arguments: &Value,
) -> Result<(), GatewayError> {
    if binding.provider_id != "ruoshui-feishu-read"
        || binding.tool_name != "commit_feishu_bitable_generic_write"
    {
        return Ok(());
    }
    if !binding.schema.project_bound {
        return Err(GatewayError::local(
            "ruoshui_generic_write_project_bound_schema_required",
            "Generic Bitable mutation requires a real projectBound Native Tool schema",
        ));
    }
    let project = binding.project.as_ref().ok_or_else(|| {
        GatewayError::local(
            "ruoshui_host_project_binding_required",
            "Exact source-locked Project required before generic Bitable commit",
        )
    })?;
    if arguments.get("host_approval_receipt").is_some() {
        return Err(GatewayError::local(
            "ruoshui_model_attestation_injection_denied",
            "Host approval receipt may never originate in model arguments",
        ));
    }
    // Preserve the original explicit missing-approval denial for incomplete
    // model arguments; never create or consume a Host approval here.
    let (Some(preview_id), Some(_approval_code), Some(plan_sha256)) = (
        arguments.get("preview_id").and_then(Value::as_str),
        arguments.get("approval_code").and_then(Value::as_str),
        arguments.get("preview_sha256").and_then(Value::as_str),
    ) else {
        return Ok(());
    };
    let mut probe = arguments.clone();
    let Some(fields) = probe.as_object_mut() else {
        return Err(GatewayError::local(
            "ruoshui_host_user_approval_not_attested",
            "Generic write arguments must be a JSON object",
        ));
    };
    let now = ruoshui_now_seconds();
    // This inert *shape probe* is NEVER signed, transmitted, persisted or
    // accepted as authority. Actual signing still requires the independent
    // managed OAuth operator confirmation and Server-private key.
    fields.insert(
        "host_approval_receipt".into(),
        json!({
            "claims": {
                "v": 1,
                "aud": "ruoshui-feishu-generic-owner-v1",
                "iss": "webcodex-ruoshui-host",
                "identity": "ruoshui",
                "provider": "ruoshui-feishu-read",
                "tool": "commit_feishu_bitable_generic_write",
                "preview_id": preview_id,
                "preview_sha256": plan_sha256,
                "project": project.canonical_id,
                "runner": binding.client_id,
                "iat": now,
                "exp": now.saturating_add(120),
                "nonce": uuid::Uuid::nil().to_string()
            },
            "sig": "A".repeat(86)
        }),
    );
    validate_plugin_input_arguments(&binding.schema.input_schema, &probe).map_err(|_| {
        GatewayError::local(
            "ruoshui_host_receipt_schema_not_admitted",
            "Exact Native Tool schema cannot transport the Server-signed Host approval receipt; no approval consumed or effect dispatched",
        )
    })
}

/// ChatGPT-native action-origin admission. Today the WebCodex MCP gateway
/// authenticates a transport principal and a Plugin binding, but it has no
/// independently validated original ChatGPT user-action approval in its
/// trusted context. The legacy managed Console OAuth click does NOT count.
/// Fail before consuming even a real Console one-shot approval or reaching
/// any effectful Native Tool. Existing scoped Feishu tools and GET-only
/// generic preparation/reconciliation are deliberately unaffected.
///
/// Replace this denial only after the original Host Owner can furnish and
/// verify a real platform-trusted source/permission/runtime/action receipt.
/// Never infer it from user-supplied tool JSON, projectBound, OAuth scopes,
/// Window provenance markers or mutable environment flags.
/// Read-only classification of an opaque binding, never a permission grant.
/// The original call path still re-resolves Runner/project/permission and
/// always denies protected Feishu mutations without trusted source evidence.
pub(crate) fn is_ruoshui_unadmitted_comment_commit_binding(
    runtime: &ToolRuntime,
    binding_id: &str,
) -> bool {
    runtime.plugin_gateway.binding(binding_id).is_some_and(|b| {
        b.provider_id == "ruoshui-feishu-read" && b.tool_name == "commit_feishu_doc_comment"
    })
}

/// Inspect only an actual independently verified HTTP ingress signature.
/// This cannot authorize mutation until the existing Host has independently
/// verified the exact ACTIVE SEALED Runtime, signed source and durable nonce.
/// Never treat this observation as a Feishu OAuth or original Owner grant.
fn ruoshui_inspect_signed_platform_action_without_mutation(
    runtime: &PluginGatewayRuntime,
    binding_id: &str,
    binding: &PluginBinding,
    arguments: &Value,
    auth: Option<&AuthContext>,
) -> Result<(), GatewayError> {
    if binding.provider_id != "ruoshui-feishu-read"
        || binding.tool_name != "commit_feishu_doc_comment"
    {
        return Ok(());
    }
    // An absent proof is handled by the existing unconditional write guard.
    let Some((auth, proof)) =
        auth.and_then(|a| a.verified_platform_action.as_ref().map(|p| (a, &p.claims)))
    else {
        return Ok(());
    };
    let denied = || {
        GatewayError::local(
            "HOST_ACTION_SIGNED_SOURCE_SCOPE_MISMATCH",
            "The external signature is not bound to the exact original prepared subject",
        )
    };
    let project = binding.project.as_ref().ok_or_else(denied)?;
    let preview_id = arguments
        .get("preview_id")
        .and_then(Value::as_str)
        .ok_or_else(denied)?;
    if proof.binding_id != binding_id
        || proof.tool != binding.tool_name
        || proof.project_id != project.canonical_id
        || proof.runner_instance_id != binding.runner_instance_id
        || proof.provider_instance_id != binding.provider_instance_id
        || proof.preview_id != preview_id
    {
        return Err(denied());
    }
    // The prepared comment content comes from the original Owner/Native
    // result, not from the platform header, model or an arbitrary preview ID.
    let owner = runtime.require_ruoshui_comment_prepare_owner_at(
        auth,
        binding,
        project,
        preview_id,
        ruoshui_now_seconds(),
    )?;
    let mut target = Sha256::new();
    target.update(b"ruoshui:feishu:docx-comment\0");
    target.update(owner.document_token.as_bytes());
    target.update(b"\0");
    target.update(owner.comment_sha256.as_bytes());
    target.update(b"\0");
    target.update(preview_id.as_bytes());
    if proof.target_scope_sha256 != format!("{:x}", target.finalize()) {
        return Err(denied());
    }
    // Separate Runtime source admission and durable reservation adapters have
    // not yet passed actual Host E2E. Refuse even a valid external signature.
    Err(GatewayError::local(
        "HOST_ACTION_RUNTIME_ADMISSION_UNAVAILABLE",
        "Signed source is verified but exact Runtime/Owner durable write admission is not",
    ))
}

fn ruoshui_require_chatgpt_action_provenance(binding: &PluginBinding) -> Result<(), GatewayError> {
    if binding.provider_id != "ruoshui-feishu-read"
        || !matches!(
            binding.tool_name.as_str(),
            "commit_feishu_bitable_generic_write" | "commit_feishu_doc_comment"
        )
    {
        return Ok(());
    }
    Err(GatewayError::local(
        "HOST_ACTION_PROVENANCE_UNAVAILABLE",
        "Protected Feishu mutation has no independently verified ChatGPT user-action origin; WebCodex Console OAuth approval is not an alternative and no effect was dispatched",
    ))
}

fn require_ruoshui_generic_write_host_receipt(
    runtime: &PluginGatewayRuntime,
    binding: &PluginBinding,
    arguments: &Value,
) -> Result<Option<Value>, GatewayError> {
    if binding.provider_id != "ruoshui-feishu-read"
        || binding.tool_name != "commit_feishu_bitable_generic_write"
    {
        return Ok(None);
    }
    let project = binding.project.as_ref().ok_or_else(|| {
        GatewayError::local(
            "ruoshui_host_project_binding_required",
            "A real exact projectBound Plugin binding is required before generic Bitable commit",
        )
    })?;
    let values = arguments.as_object().ok_or_else(|| {
        GatewayError::local(
            "ruoshui_host_user_approval_not_attested",
            "No valid bounded commit arguments",
        )
    })?;
    if values.contains_key("host_approval_receipt") {
        return Err(GatewayError::local(
            "ruoshui_model_attestation_injection_denied",
            "Signed Host proof can only be generated by Server, never supplied in model arguments",
        ));
    }
    let (Some(preview_id), Some(approval_code), Some(plan_sha256)) = (
        values.get("preview_id").and_then(Value::as_str),
        values.get("approval_code").and_then(Value::as_str),
        values.get("preview_sha256").and_then(Value::as_str),
    ) else {
        return Err(GatewayError::local(
            "ruoshui_host_user_approval_not_attested",
            "Generic Bitable commit requires exact preview and separately confirmed code",
        ));
    };
    // The registry is entirely Server-owned, populated only by the managed
    // OAuth operator Runtime Console path. Client arguments alone never create
    // approval; the same callback is not exposed as a Plugin Tool.
    // Enroll/load the signer BEFORE consuming the approval; no server key
    // means no dispatch, not a model-side fallback.
    let encoded = std::env::var(RUOSHUI_ED25519_KEY_ENV).map_err(|_| {
        GatewayError::local(
            "ruoshui_host_signing_key_not_enrolled",
            "Server-only Host approval signer missing",
        )
    })?;
    let pkcs8 = B64_STANDARD.decode(encoded.as_bytes()).map_err(|_| {
        GatewayError::local(
            "ruoshui_host_signing_key_invalid",
            "Server-only signer is not base64 PKCS8",
        )
    })?;
    let now = ruoshui_now_seconds();
    // Key parser is also invoked by the signing helper. This is intentional:
    // reject invalid enrollment before any one-shot authorization is consumed.
    Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| {
        GatewayError::local(
            "ruoshui_host_signing_key_invalid",
            "Server-only signer is not Ed25519 PKCS8",
        )
    })?;
    let approved_expires = runtime.take_ruoshui_operator_approval(
        &project.canonical_id,
        &binding.client_id,
        preview_id,
        approval_code,
        plan_sha256,
        now,
    )?;
    ruoshui_sign_receipt_with_key(
        binding,
        preview_id,
        plan_sha256,
        now,
        approved_expires,
        &pkcs8,
    )
    .map(Some)
}

/// Internal-only boundary for obtaining the *already persisted* Python Owner
/// comment body. This does NOT issue a ChatGPT form or authorize a POST.
/// Do not surface this function through plugin_tool, a model-supplied action,
/// or a publicly callable MCP endpoint. The caller must still independently
/// attest the original user turn and ACTIVE SEALED Runtime source binding.
fn ruoshui_private_comment_project(
    binding: &PluginBinding,
) -> Result<&BoundPluginProject, GatewayError> {
    if binding.provider_id != "ruoshui-feishu-read"
        || !matches!(
            binding.tool_name.as_str(),
            "prepare_feishu_doc_comment" | "reconcile_feishu_doc_comment"
        )
        || !binding.schema.project_bound
    {
        return Err(GatewayError::local(
            "ruoshui_comment_private_source_unverified",
            "Internal preview readback requires an exact projectBound comment Native observation",
        ));
    }
    binding.project.as_ref().ok_or_else(|| {
        GatewayError::local(
            "ruoshui_comment_private_project_required",
            "Internal preview readback requires an authorized exact Project",
        )
    })
}

/// The Server resolves its own retained binding and authenticated principal,
/// then dispatches a read-only request to the same Runner and original Native
/// provider. No user-selected executable, SQL, path, or Host token crosses
/// this interface. This is a pre-admission private readback candidate only.
#[allow(dead_code)] // Awaiting separately admitted authenticated form issuance.
pub(crate) async fn read_ruoshui_comment_preview_private(
    runtime: &ToolRuntime,
    binding_id: &str,
    preview_id: &str,
    auth: Option<&AuthContext>,
) -> Result<RuoshuiCommentPrivatePreview, GatewayError> {
    let Some(auth) = auth.filter(|auth| {
        auth.has_scope(SCOPE_PLUGIN_INSPECT) && auth.has_scope(crate::auth::SCOPE_PROJECT_READ)
    }) else {
        return Err(GatewayError::local(
            "ruoshui_comment_private_scope_unavailable",
            "Authenticated Plugin inspect and exact Project read scopes are required",
        ));
    };
    let binding_id = required_binding(Some(binding_id))?;
    let binding = runtime
        .plugin_gateway
        .binding(binding_id)
        .ok_or_else(describe_required_error)?;
    let project = ruoshui_private_comment_project(&binding)?.clone();
    let runner = resolve_runner(runtime, &binding.client_id, Some(auth))
        .await
        .map_err(|_| describe_required_error())?;
    if runner.runner_instance_id != binding.runner_instance_id {
        runtime.plugin_gateway.forget(binding_id);
        return Err(GatewayError::local(
            "plugin_replaced",
            "The exact Runner instance changed; the private read was not dispatched",
        ));
    }
    let current_project = resolve_bound_project(
        runtime,
        &project.canonical_id,
        &runner.client_id,
        crate::auth::SCOPE_PROJECT_READ,
        Some(auth),
    )
    .await?;
    if current_project != project {
        runtime.plugin_gateway.forget(binding_id);
        return Err(GatewayError::local(
            "plugin_project_changed",
            "The exact Project changed before private readback",
        ));
    }
    // A 128-bit preview ID is an identifier, not a user/tenant capability.
    // This Server-side correlation must exist before any Runner/ledger read.
    // No caller-supplied subject or OAuth claim may create it.
    let owner = runtime
        .plugin_gateway
        .require_ruoshui_comment_prepare_owner_at(
            auth,
            &binding,
            &current_project,
            preview_id,
            ruoshui_now_seconds(),
        )?;
    let request = PluginGatewayRequest::RuoshuiCommentPreviewRead {
        provider_id: binding.provider_id,
        provider_instance_id: binding.provider_instance_id,
        project_target: current_project.target,
        preview_id: preview_id.to_owned(),
    };
    validate_request(&request).map_err(|_| {
        GatewayError::local(
            "ruoshui_comment_private_request_invalid",
            "Private comment preview request is not an exact valid scope",
        )
    })?;
    let response = execute_exact(runtime, &runner, request.clone(), Some(auth)).await?;
    if let Some(error) = response.error.clone() {
        return Err(response_error(response.dispatch_state, error));
    }
    validate_response_for_request(&request, &response).map_err(|_| {
        GatewayError::local(
            "ruoshui_comment_private_response_unverified",
            "Private comment Owner readback was not bound to the exact request",
        )
    })?;
    let Some(PluginGatewayResponsePayload::RuoshuiCommentPreview { preview }) = response.payload
    else {
        return Err(GatewayError::local(
            "ruoshui_comment_private_response_unverified",
            "Runner did not return the expected private readback",
        ));
    };
    let now = ruoshui_now_seconds();
    if preview.expires_at_unix <= now || preview.expires_at_unix.saturating_sub(now) > 900 {
        return Err(GatewayError::local(
            "ruoshui_comment_private_preview_expired",
            "Prepared comment preview is no longer usable",
        ));
    }
    if preview.document_token != owner.document_token
        || preview.comment_sha256 != owner.comment_sha256
        || preview.expires_at_unix != owner.expires_at_unix
    {
        return Err(GatewayError::local(
            "ruoshui_comment_preview_subject_or_body_changed",
            "The original prepared subject's exact document/body no longer matches Owner",
        ));
    }
    // This is still only read-only Owner data, not original ChatGPT action
    // provenance, user approval, Runtime admission or write authority.
    Ok(preview)
}

/// One-time authenticated Console consent. NOT model-facing, not a Runtime
/// promotion. The normal Plugin call path still requires the independent
/// scoped admission/replay gate after this enrollment has been recorded.
pub(crate) async fn enroll_ruoshui_wechat_host_consent(
    runtime: &ToolRuntime,
    db: &crate::Database,
    auth: &AuthContext,
    project_id: &str,
    runner_id: &str,
    valid_days: u32,
) -> Result<(String, i64), GatewayError> {
    let (user, oauth) = auth.managed_oauth_window_identity().ok_or_else(|| {
        GatewayError::local(
            "WECHAT_CONSENT_MANAGED_OAUTH_REQUIRED",
            "A managed OAuth account is required",
        )
    })?;
    if !auth.has_scope(SCOPE_PLUGIN_INVOKE)
        || !auth.has_scope(crate::auth::SCOPE_PROJECT_WRITE)
        || !(1..=30).contains(&valid_days)
        || !project_id.starts_with("agent:ruoshui-")
        || !bounded_runner_id(runner_id)
    {
        return Err(GatewayError::local(
            "WECHAT_CONSENT_SCOPE_DENIED",
            "Only an exact authorized Ruoshui Project, Runner, and 1-30 days may be granted",
        ));
    }
    let runner = resolve_runner(runtime, runner_id, Some(auth)).await?;
    let bound = resolve_bound_project(
        runtime,
        project_id,
        &runner.client_id,
        crate::auth::SCOPE_PROJECT_WRITE,
        Some(auth),
    )
    .await?;
    if !bound.canonical_id.starts_with("agent:ruoshui-") {
        return Err(GatewayError::local(
            "WECHAT_CONSENT_IDENTITY_DENIED",
            "The independently resolved Project does not belong to the Ruoshui namespace",
        ));
    }
    let (provider, tools) = observe_effective_provider_tools(
        runtime,
        &runner,
        "ruoshui-source-acquisition",
        Some(auth),
    )
    .await?;
    let tool = tools
        .iter()
        .find(|t| t.name == "archive_open_wechat_articles")
        .ok_or_else(|| {
            GatewayError::local(
                "WECHAT_CONSENT_TOOL_UNAVAILABLE",
                "The exact bounded Native WeChat archive tool is not registered",
            )
        })?;
    let input = tool.input_schema.as_object();
    let is_empty_object = input.is_some_and(|s| {
        s.get("type").and_then(Value::as_str) == Some("object")
            && s.get("properties")
                .and_then(Value::as_object)
                .is_some_and(|p| p.is_empty())
            && s.get("additionalProperties").and_then(Value::as_bool) == Some(false)
            && s.get("required")
                .is_none_or(|r| r.as_array().is_some_and(|v| v.is_empty()))
    });
    if !is_empty_object {
        return Err(GatewayError::local(
            "WECHAT_CONSENT_TOOL_SCHEMA_MISMATCH",
            "Only the existing zero-argument fixed archive tool is eligible",
        ));
    }
    let now = ruoshui_now_seconds() as i64;
    let expires_at = now + (valid_days as i64) * 86_400;
    let scope = webcodex_store::WechatGrantScope {
        user: user.to_owned(),
        oauth_client: oauth.to_owned(),
        project: bound.canonical_id,
        root_sha256: bound.target.root_fingerprint,
        runner: runner.client_id,
        runner_instance: runner.runner_instance_id,
        provider_instance: provider.provider_instance_id,
        consent_receipt: format!("host-consent-{}", uuid::Uuid::new_v4().simple()),
        issued_at: now,
        expires_at,
    };
    let grant_id = db.enroll_ruoshui_wechat_grant(&scope, now).map_err(|_| {
        GatewayError::local(
            "WECHAT_CONSENT_STORE_DENIED",
            "Protected enrollment could not be committed or was already active",
        )
    })?;
    Ok((grant_id, expires_at))
}

/// Same authenticated OAuth principal can revoke its own grant. The fixed
/// Plugin tool cannot issue this request through ordinary model arguments.
pub(crate) fn revoke_ruoshui_wechat_host_consent(
    db: &crate::Database,
    auth: &AuthContext,
    grant_id: &str,
) -> Result<bool, GatewayError> {
    let (user, client) = auth.managed_oauth_window_identity().ok_or_else(|| {
        GatewayError::local(
            "WECHAT_CONSENT_MANAGED_OAUTH_REQUIRED",
            "Managed OAuth required",
        )
    })?;
    if !grant_id.starts_with("wc_rswg_") || grant_id.len() != 40 {
        return Err(GatewayError::local(
            "WECHAT_CONSENT_ID_INVALID",
            "Invalid fixed WeChat Host grant ID",
        ));
    }
    db.revoke_ruoshui_wechat_grant(grant_id, user, client, ruoshui_now_seconds() as i64)
        .map_err(|_| {
            GatewayError::local(
                "WECHAT_CONSENT_REVOCATION_FAILED",
                "Persistent revocation could not be recorded",
            )
        })
}

async fn call_plugin(
    runtime: &ToolRuntime,
    args: PluginToolCall,
    auth: Option<&AuthContext>,
) -> Result<PluginToolResult, GatewayError> {
    if args.runner.is_some()
        || args.plugin.is_some()
        || args.tool.is_some()
        || args.project.is_some()
    {
        return Err(GatewayError::local(
            "invalid_arguments",
            "action=call accepts only binding and arguments",
        ));
    }
    let binding_id = required_binding(args.binding.as_deref())?.to_string();
    let mut arguments = args.arguments.ok_or_else(|| {
        GatewayError::local("invalid_arguments", "action=call requires arguments")
    })?;
    if !arguments.is_object() {
        return Err(GatewayError::local(
            "invalid_arguments",
            "action=call arguments must be a JSON object",
        ));
    }
    validate_json_value(&arguments, PLUGIN_MAX_ARGUMENT_BYTES, "tool arguments").map_err(|_| {
        GatewayError::local("invalid_arguments", "tool arguments exceed Plugin bounds")
    })?;
    let mut observed = runtime
        .plugin_gateway
        .binding(&binding_id)
        .ok_or_else(describe_required_error)?;

    // A binding identifies the observation; it does not grant authority. Resolve
    // the logical Runner against the current credential again, then require the
    // exact Runner instance that produced the describe observation.
    let runner = resolve_runner(runtime, &observed.client_id, auth)
        .await
        .map_err(|_| describe_required_error())?;
    if runner.runner_instance_id != observed.runner_instance_id {
        runtime.plugin_gateway.forget(&binding_id);
        return Err(GatewayError::local(
            "plugin_replaced",
            "the exact Runner instance described by this binding is no longer current",
        )
        .recovery("Re-describe this Plugin tool. WebCodex did not retarget or replay the call."));
    }

    let project_target = if let Some(project) = &observed.project {
        let current = resolve_bound_project(
            runtime,
            &project.canonical_id,
            &observed.client_id,
            crate::auth::SCOPE_PROJECT_WRITE,
            auth,
        )
        .await?;
        if &current != project {
            runtime.plugin_gateway.forget(&binding_id);
            return Err(GatewayError::local(
                "plugin_project_changed",
                "The described Project root changed; re-describe without replaying effects",
            ));
        }
        Some(current.target)
    } else if observed.provider_id == "ruoshui-source-acquisition"
        && observed.tool_name == "archive_open_wechat_articles"
    {
        // Current ChatGPT Plugin surface does not expose the optional Project
        // selector. Resolve ONLY the single actively enrolled Project from
        // the original WebCodex Server database, never from tool arguments,
        // guessed Identity, Browser cwd, or an unverified env switch.
        let (user, client) = auth
            .and_then(AuthContext::managed_oauth_window_identity)
            .ok_or_else(|| {
                GatewayError::local(
                    "WECHAT_HOST_OAUTH_REQUIRED",
                    "An authenticated managed OAuth user is required",
                )
            })?;
        let db = runtime.project_reference_db.as_ref().ok_or_else(|| {
            GatewayError::local(
                "WECHAT_HOST_DURABLE_STORE_UNAVAILABLE",
                "Protected Host enrollment storage is unavailable",
            )
        })?;
        let enrolled = db
            .lookup_ruoshui_wechat_grant(
                user,
                client,
                &observed.client_id,
                &observed.runner_instance_id,
                &observed.provider_instance_id,
                ruoshui_now_seconds() as i64,
            )
            .map_err(|_| {
                GatewayError::local(
                    "WECHAT_HOST_ENROLLMENT_READBACK_FAILED",
                    "Host grant readback failed or matched multiple Projects",
                )
            })?
            .ok_or_else(|| {
                GatewayError::local(
                    "WECHAT_HOST_NO_ACTIVE_ENROLLMENT",
                    "No active, authenticated scoped Ruoshui WeChat Project grant",
                )
            })?;
        let verified_project = resolve_bound_project(
            runtime,
            &enrolled.scope.project,
            &observed.client_id,
            crate::auth::SCOPE_PROJECT_WRITE,
            auth,
        )
        .await?;
        if verified_project.target.root_fingerprint != enrolled.scope.root_sha256 {
            return Err(GatewayError::local(
                "WECHAT_HOST_PROJECT_ROOT_CHANGED",
                "Enrolled Project root changed; grant cannot be reused",
            ));
        }
        let exact_target = verified_project.target.clone();
        observed.project = Some(verified_project);
        Some(exact_target)
    } else {
        None
    };

    // The source-only WeChat pregrant candidate is enforced at the real
    // authenticated Server gateway BEFORE any Runner/Native dispatch.
    // It deliberately refuses execution until protected Host enrollment,
    // current Runtime admission and stable command dedupe are implemented.
    // The Console grant is re-read from WebCodex's real Server database for
    // every scoped call, including bindings that already carried a Project.
    // This prevents a projectBound describe from bypassing enrollment and
    // prevents any scope from being inferred from caller-supplied arguments.
    let wechat_enrollment = if observed.provider_id == "ruoshui-source-acquisition"
        && observed.tool_name == "archive_open_wechat_articles"
    {
        let (user, client) = auth
            .and_then(AuthContext::managed_oauth_window_identity)
            .ok_or_else(|| {
                GatewayError::local(
                    "WECHAT_HOST_OAUTH_REQUIRED",
                    "Authenticated managed OAuth is required",
                )
            })?;
        let db = runtime.project_reference_db.as_ref().ok_or_else(|| {
            GatewayError::local(
                "WECHAT_HOST_DURABLE_STORE_UNAVAILABLE",
                "Protected Host enrollment storage is unavailable",
            )
        })?;
        db.lookup_ruoshui_wechat_grant(
            user,
            client,
            &observed.client_id,
            &observed.runner_instance_id,
            &observed.provider_instance_id,
            ruoshui_now_seconds() as i64,
        )
        .map_err(|_| {
            GatewayError::local(
                "WECHAT_HOST_ENROLLMENT_READBACK_FAILED",
                "Host grant readback failed or matched multiple Projects",
            )
        })?
    } else {
        None
    };
    ruoshui_wechat_pregrant::require_scoped_host_pregrant(
        &observed,
        &binding_id,
        &arguments,
        auth,
        wechat_enrollment.as_ref(),
    )?;

    // A bound Plugin name proves which tool is being invoked, not which
    // ChatGPT Identity or real user turn authorized a generic Feishu write.
    // Keep the existing four-table scoped Owner and every unrelated provider
    // unchanged; block only this not-yet-admitted generic mutation.
    if let Some(read_receipt) = ruoshui_sign_read_only_host_identity(&observed, &arguments)? {
        let Some(params) = arguments.as_object_mut() else {
            unreachable!()
        };
        params.insert("host_read_receipt".into(), read_receipt);
        validate_json_value(
            &arguments,
            PLUGIN_MAX_ARGUMENT_BYTES,
            "Host-attested GET parameters",
        )
        .map_err(|_| {
            GatewayError::local(
                "ruoshui_attestation_out_of_bounds",
                "Host read proof too large",
            )
        })?;
    }
    // Require a matching Native Tool schema BEFORE the one-shot server-owned
    // approval is consumed. A missing/malformed receipt field must never be
    // discovered only after the Runner has begun dispatch.
    ruoshui_preflight_generic_signed_receipt_schema(&observed, &arguments)?;
    // Never turn a Console-only OAuth click into a ChatGPT-native user grant.
    // If the platform does not expose a trusted exact-action provenance, deny
    // BEFORE consuming any one-shot operator approval or dispatching effects.
    ruoshui_inspect_signed_platform_action_without_mutation(
        &runtime.plugin_gateway,
        &binding_id,
        &observed,
        &arguments,
        auth,
    )?;
    ruoshui_require_chatgpt_action_provenance(&observed)?;
    if let Some(receipt) =
        require_ruoshui_generic_write_host_receipt(&runtime.plugin_gateway, &observed, &arguments)?
    {
        let Some(params) = arguments.as_object_mut() else {
            unreachable!()
        };
        params.insert("host_approval_receipt".into(), receipt);
        validate_json_value(
            &arguments,
            PLUGIN_MAX_ARGUMENT_BYTES,
            "host-attested tool arguments",
        )
        .map_err(|_| {
            GatewayError::local(
                "ruoshui_attestation_out_of_bounds",
                "Signed receipt exceeds transport limit",
            )
        })?;
    }

    // Deliberately do not re-list/re-resolve the provider here. The exact
    // provider instance, tool name, and schema from this binding are the only
    // legal dispatch target.
    // Capture only the original comment prepare's exact inputs for
    // correlation *after* a successful Native result, without retaining the
    // future approval_code or writing any Feishu data here.
    let comment_prepare_input = (observed.provider_id == "ruoshui-feishu-read"
        && observed.tool_name == "prepare_feishu_doc_comment")
        .then(|| arguments.clone());
    let comment_prepare_binding = observed.clone();
    let response = match execute_exact(
        runtime,
        &runner,
        PluginGatewayRequest::ToolsCall {
            provider_id: observed.provider_id.clone(),
            provider_instance_id: observed.provider_instance_id.clone(),
            name: observed.tool_name.clone(),
            arguments,
            expected_schema: observed.schema,
            project_target,
            wechat_fixed_command: None,
},
        auth,
    )
    .await
    {
        Ok(response) => response,
        Err(mut error) => {
            if error.code == "plugin_replaced" {
                runtime.plugin_gateway.forget(&binding_id);
                error.recovery = Some(
                    "Re-describe this Plugin tool. WebCodex did not retarget or replay the call.",
                );
            }
            return Err(error);
        }
    };
    let state = response.dispatch_state;
    if let Some(error) = response.error {
        if matches!(
            error.code.as_str(),
            "plugin_schema_changed"
                | "plugin_tool_unavailable"
                | "stale_plugin_provider"
                | "plugin_provider_unavailable"
        ) {
            runtime.plugin_gateway.forget(&binding_id);
        }
        let mut error = response_error(state, error);
        if matches!(
            error.code.as_str(),
            "plugin_schema_changed" | "plugin_tool_unavailable"
        ) {
            error.recovery = Some(
                "Re-describe this Plugin tool before calling again; WebCodex did not retarget or replay the call.",
            );
        }
        if error.code == "stale_plugin_provider" || error.code == "plugin_provider_unavailable" {
            error.code = "plugin_replaced".to_string();
            error.recovery = Some(
                "The exact Plugin provider instance changed or retired. Re-describe it; WebCodex did not retarget or replay the call.",
            );
        }
        return Err(error);
    }
    match response.payload {
        Some(PluginGatewayResponsePayload::ToolResult { result }) => {
            if let Some(original_input) = comment_prepare_input.as_ref() {
                runtime.plugin_gateway.remember_ruoshui_comment_prepare_at(
                    auth,
                    &comment_prepare_binding,
                    original_input,
                    &result,
                    ruoshui_now_seconds(),
                );
            }
            Ok(result)
        }
        _ => Err(GatewayError::local(
            "invalid_plugin_result",
            "Runner returned an unexpected Plugin tool result",
        )),
    }
}

pub(crate) async fn visible_plugin_runners(
    runtime: &ToolRuntime,
    auth: Option<&AuthContext>,
) -> Vec<ResolvedPluginRunner> {
    let access = crate::runner_http::runner_access_from_auth(auth);
    let mut runners = Vec::new();
    for runner in runtime
        .runner_registry
        .list_runners_for_auth(access.as_ref())
        .await
    {
        if !runner.connected
            || !runner.capabilities.native_tool_plugins
            || runtime
                .runner_registry
                .assert_runner_access(access.as_ref(), &runner.client_id)
                .await
                .is_err()
        {
            continue;
        }
        runners.push(ResolvedPluginRunner {
            client_id: runner.client_id,
            runner_instance_id: runner.runner_instance_id,
            display_name: runner.display_name,
        });
    }
    runners
}

pub(crate) async fn resolve_runner(
    runtime: &ToolRuntime,
    runner_id: &str,
    auth: Option<&AuthContext>,
) -> Result<ResolvedPluginRunner, GatewayError> {
    if runner_id.trim().is_empty()
        || runner_id.len() > 128
        || runner_id.chars().any(char::is_control)
    {
        return Err(GatewayError::local(
            "invalid_runner",
            "runner is not a valid exact Runner client id",
        ));
    }
    visible_plugin_runners(runtime, auth)
        .await
        .into_iter()
        .find(|runner| runner.client_id == runner_id)
        .ok_or_else(|| {
            GatewayError::local(
                "runner_unavailable",
                "the exact Runner is not currently available to this credential",
            )
        })
}

pub(crate) async fn execute_exact(
    runtime: &ToolRuntime,
    runner: &ResolvedPluginRunner,
    request: PluginGatewayRequest,
    auth: Option<&AuthContext>,
) -> Result<PluginGatewayResponse, GatewayError> {
    let access = crate::runner_http::runner_access_from_auth(auth);
    let (request_id, receiver) = runtime
        .runner_registry
        .enqueue_plugin_gateway(
            &runner.client_id,
            &runner.runner_instance_id,
            request,
            access.as_ref(),
            PLUGIN_TOOL_NAME.to_string(),
        )
        .await
        .map_err(|message| {
            let (code, public_message) = if message.contains("stale")
                || message.contains("exact Runner")
                || message.contains("offline")
            {
                (
                    "plugin_replaced",
                    "the exact Runner or Plugin provider changed or became unavailable before dispatch",
                )
            } else {
                (
                    "plugin_gateway_unavailable",
                    "the Plugin gateway request could not be queued",
                )
            };
            GatewayError::local(code, public_message).recovery(
                "Re-list or re-describe the Plugin. WebCodex did not retarget or replay this operation.",
            )
        })?;

    match tokio::time::timeout(GATEWAY_WAIT_TIMEOUT, receiver).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(_)) | Err(_) => {
            let dispatched = runtime
                .runner_registry
                .cancel_request_dispatch_state(&request_id)
                .await;
            let state = if dispatched == Some(false) {
                PluginDispatchState::NotStarted
            } else {
                PluginDispatchState::OutcomeUnknown
            };
            Err(GatewayError {
                code: "plugin_gateway_timeout".to_string(),
                message: if state == PluginDispatchState::NotStarted {
                    "Plugin gateway request timed out before Runner dispatch".to_string()
                } else {
                    "Plugin gateway request timed out after dispatch may have begun; do not retry automatically"
                        .to_string()
                },
                recovery: None,
                dispatch_state: Some(state),
            })
        }
    }
}

fn response_providers(
    response: PluginGatewayResponse,
) -> Result<Vec<PluginProviderView>, GatewayError> {
    if let Some(error) = response.error {
        return Err(response_error(response.dispatch_state, error));
    }
    match response.payload {
        Some(PluginGatewayResponsePayload::Providers { providers }) => Ok(providers),
        _ => Err(GatewayError::local(
            "invalid_plugin_response",
            "Runner returned an unexpected Plugin provider response",
        )),
    }
}

fn response_tools(response: PluginGatewayResponse) -> Result<Vec<PluginTool>, GatewayError> {
    if let Some(error) = response.error {
        return Err(response_error(response.dispatch_state, error));
    }
    match response.payload {
        Some(PluginGatewayResponsePayload::Tools { tools }) => Ok(tools),
        _ => Err(GatewayError::local(
            "invalid_plugin_response",
            "Runner returned an unexpected Plugin tools/list response",
        )),
    }
}

fn response_project_catalog(
    response: PluginGatewayResponse,
) -> Result<ProjectPluginCatalog, GatewayError> {
    if let Some(error) = response.error {
        return Err(response_error(response.dispatch_state, error));
    }
    match response.payload {
        Some(PluginGatewayResponsePayload::ProjectCatalog { catalog }) => Ok(catalog),
        _ => Err(GatewayError::local(
            "invalid_plugin_response",
            "Runner returned an unexpected project Plugin catalog response",
        )),
    }
}

pub(crate) fn project_plugin_catalog_projection(
    catalog: &ProjectPluginCatalog,
    max_bytes: usize,
) -> Value {
    const DISCOVERY_HINT: &str =
        "Use explicit plugin_tool list and describe for broader or current schema discovery.";

    #[derive(Serialize)]
    struct ProjectionMeasure<'a> {
        catalog_revision: &'a str,
        total_count: usize,
        returned_count: usize,
        truncated: bool,
        entries: &'a [ProjectPluginCatalogEntry],
        discovery_hint: Option<&'static str>,
    }

    fn value(catalog: &ProjectPluginCatalog, entries: &[ProjectPluginCatalogEntry]) -> Value {
        let truncated = entries.len() < catalog.total_count;
        json!({
            "catalog_revision": catalog.catalog_revision,
            "total_count": catalog.total_count,
            "returned_count": entries.len(),
            "truncated": truncated,
            "entries": entries,
            "discovery_hint": truncated.then_some(DISCOVERY_HINT),
        })
    }

    let mut returned_count = 0;
    for candidate_count in 1..=catalog.entries.len() {
        let entries = &catalog.entries[..candidate_count];
        let truncated = entries.len() < catalog.total_count;
        let measure = ProjectionMeasure {
            catalog_revision: &catalog.catalog_revision,
            total_count: catalog.total_count,
            returned_count: entries.len(),
            truncated,
            entries,
            discovery_hint: truncated.then_some(DISCOVERY_HINT),
        };
        if serialized_json_len(&measure)
            .map(|bytes| bytes <= max_bytes)
            .unwrap_or(false)
        {
            returned_count = candidate_count;
        } else {
            break;
        }
    }
    value(catalog, &catalog.entries[..returned_count])
}

fn project_catalog_reason(error: &GatewayError) -> &'static str {
    match error.code.as_str() {
        "project_target_unavailable" => "project_target_unavailable",
        _ => "plugin_runtime_unavailable",
    }
}

impl ToolRuntime {
    pub(crate) async fn project_plugin_catalog(
        &self,
        project: &crate::tool_runtime::ResolvedProject,
        auth: Option<&AuthContext>,
    ) -> Result<ProjectPluginCatalog, &'static str> {
        let project_id = crate::tool_runtime::runner_local_project_id(&project.resolved_id)
            .ok_or("project_target_unavailable")?;
        let runner = resolve_runner(self, &project.config.client_id, auth)
            .await
            .map_err(|error| project_catalog_reason(&error))?;
        let response = execute_exact(
            self,
            &runner,
            PluginGatewayRequest::ProjectCatalog {
                project_id: project_id.to_string(),
            },
            auth,
        )
        .await
        .map_err(|error| project_catalog_reason(&error))?;
        response_project_catalog(response).map_err(|error| project_catalog_reason(&error))
    }

    pub(crate) async fn plugin_project_catalog_context_projection(
        &self,
        project: &crate::tool_runtime::ResolvedProject,
        auth: Option<&AuthContext>,
    ) -> Result<Value, &'static str> {
        let catalog = self.project_plugin_catalog(project, auth).await?;
        Ok(project_plugin_catalog_projection(
            &catalog,
            MAX_PLUGIN_CATALOG_CONTEXT_BYTES,
        ))
    }
}

fn response_error(state: PluginDispatchState, error: PluginGatewayError) -> GatewayError {
    GatewayError {
        code: error.code,
        message: error.message,
        recovery: None,
        dispatch_state: Some(state),
    }
}

fn sanitize_check_report(runner: &str, report: PluginCheckReport) -> Value {
    let mut value = json!({
        "runner": runner,
        "plugin": report.provider_id,
        "ready": report.ready,
        "phase": check_phase_name(report.phase),
        "toolCount": report.tool_count,
        "tools": report
            .tools
            .into_iter()
            .map(|tool| {
                let mut summary = json!({"name": tool.name});
                if let Some(title) = tool.title {
                    summary["title"] = Value::String(title);
                }
                summary
            })
            .collect::<Vec<_>>()
    });
    if let Some(code) = report.code {
        value["code"] = Value::String(code);
    }
    if let Some(detail) = report.detail {
        value["detail"] = Value::String(detail);
    }
    if let Some(diagnostic) = report.diagnostic {
        let mut summary = json!({"code": diagnostic.code});
        if let Some(tool) = diagnostic.tool {
            summary["tool"] = Value::String(tool);
        }
        if let Some(field) = diagnostic.field {
            summary["field"] = Value::String(field);
        }
        value["diagnostic"] = summary;
    }
    value
}

fn check_phase_name(phase: PluginCheckPhase) -> &'static str {
    match phase {
        PluginCheckPhase::Config => "config",
        PluginCheckPhase::Environment => "environment",
        PluginCheckPhase::Executable => "executable",
        PluginCheckPhase::Spawn => "spawn",
        PluginCheckPhase::Stdio => "stdio",
        PluginCheckPhase::Initialize => "initialize",
        PluginCheckPhase::ToolsList => "tools_list",
        PluginCheckPhase::Validation => "validation",
        PluginCheckPhase::Ready => "ready",
    }
}

fn sanitize_tool_summary(tool: PluginTool) -> Value {
    let mut summary = json!({"name": tool.name});
    if let Some(title) = tool.title {
        summary["title"] = Value::String(title);
    }
    summary
}

fn sanitize_provider_view(provider: PluginProviderView) -> Value {
    json!({
        "plugin": provider.provider_id,
        "name": provider.name,
        "status": provider.status,
        "errorCode": provider.error_code
    })
}

fn required_runner(value: Option<&str>) -> Result<&str, GatewayError> {
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| GatewayError::local("invalid_arguments", "action requires runner"))
}

fn required_provider(value: Option<&str>) -> Result<&str, GatewayError> {
    let value =
        value.ok_or_else(|| GatewayError::local("invalid_arguments", "action requires plugin"))?;
    validate_provider_id(value)
        .map_err(|_| GatewayError::local("invalid_arguments", "plugin id is invalid"))?;
    Ok(value)
}

fn required_tool(value: Option<&str>) -> Result<&str, GatewayError> {
    let value =
        value.ok_or_else(|| GatewayError::local("invalid_arguments", "action requires tool"))?;
    validate_tool_name(value)
        .map_err(|_| GatewayError::local("invalid_arguments", "tool name is invalid"))?;
    Ok(value)
}

fn required_binding(value: Option<&str>) -> Result<&str, GatewayError> {
    let value = value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| GatewayError::local("invalid_arguments", "action=call requires binding"))?;
    let Some(random) = value.strip_prefix("wc_pbind_") else {
        return Err(GatewayError::local(
            "invalid_arguments",
            "binding is not a valid opaque Plugin binding",
        ));
    };
    if webcodex_core::compact::decode::<16>(random).is_none() {
        return Err(GatewayError::local(
            "invalid_arguments",
            "binding is not a valid opaque Plugin binding",
        ));
    }
    Ok(value)
}

fn describe_required_error() -> GatewayError {
    GatewayError::local(
        "describe_required",
        "this Plugin binding is unavailable to the current credential or is no longer retained",
    )
    .recovery(
        "Call plugin_tool with action=describe for the intended runner, plugin, and tool. For projectBound tools, include the intended explicit project and use its binding only for that Project. Reconcile any earlier unknown outcome before retrying an effect. WebCodex did not retarget or replay the call.",
    )
}

fn render_gateway_result(result: Result<GatewaySuccess, GatewayError>) -> Value {
    match result {
        Ok(GatewaySuccess::Metadata(value)) => gateway_success_result(value),
        Ok(GatewaySuccess::ToolResult(result)) => {
            serde_json::to_value(result).unwrap_or_else(|_| {
                gateway_error_result(GatewayError::local(
                    "invalid_plugin_result",
                    "Plugin result could not be encoded",
                ))
            })
        }
        Err(error) => gateway_error_result(error),
    }
}

fn gateway_error_tool_result(error: &GatewayError) -> ToolResult {
    let state = error
        .dispatch_state
        .unwrap_or(PluginDispatchState::NotStarted);
    let mut output = json!({
        "error": {
            "code": error.code,
            "message": error.message,
        },
        "failure_kind": error.code,
        "dispatch_certainty": dispatch_state_name(state),
    });
    if let Some(recovery) = error.recovery {
        output["recovery"] = Value::String(recovery.to_string());
    }
    ToolResult::err_with_output(error.message.clone(), output)
}

fn gateway_success_result(value: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": "Plugin metadata available in structuredContent."}],
        "structuredContent": value,
        "isError": false
    })
}

const GATEWAY_ERROR_FALLBACK_BYTES: usize = 1024;

fn bounded_gateway_error_fallback(message: &str) -> String {
    if message.len() <= GATEWAY_ERROR_FALLBACK_BYTES {
        return message.to_string();
    }
    let mut end = GATEWAY_ERROR_FALLBACK_BYTES;
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_string()
}

fn gateway_error_result(error: GatewayError) -> Value {
    // Hosts may expose only error text. Keep recovery ahead of a potentially
    // long message without increasing the existing fallback byte budget.
    let text = match error.recovery {
        Some(recovery) => bounded_gateway_error_fallback(&format!(
            "Recovery: {recovery}\n\n{}",
            bounded_gateway_error_fallback(&error.message)
        )),
        None => bounded_gateway_error_fallback(&error.message),
    };
    let dispatch_state = error.dispatch_state.map(dispatch_state_name);
    let mut structured = json!({
        "error": {"code": error.code, "message": error.message}
    });
    if let Some(state) = dispatch_state {
        structured["dispatchState"] = Value::String(state.to_string());
    }
    if let Some(recovery) = error.recovery {
        structured["recovery"] = Value::String(recovery.to_string());
    }
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": true
    })
}

fn dispatch_state_name(state: PluginDispatchState) -> &'static str {
    match state {
        PluginDispatchState::NotStarted => "not_started",
        PluginDispatchState::OutcomeUnknown => "outcome_unknown",
        PluginDispatchState::Completed => "completed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_binding(provider: &str, tool: &str) -> PluginBinding {
        PluginBinding {
            client_id: "runner-a".to_string(),
            runner_instance_id: "runner-instance-a".to_string(),
            provider_id: provider.to_string(),
            provider_instance_id: format!("{provider}-instance"),
            tool_name: tool.to_string(),
            project: None,
            schema: PluginSchemaObservation {
                project_bound: false,
                input_schema: json!({"type":"object"}),
                output_schema: None,
                annotations: None,
            },
        }
    }

    #[test]
    fn project_delegation_preserves_native_schema_and_separates_trusted_target() {
        let native =
            json!({"project":"untrusted-native-text", "native_dispatch_state":"outcome_unknown"});
        let result: PluginToolResult = serde_json::from_value(json!({
            "content":[{"type":"text","text":"Native tool timed out"}], "structuredContent":native, "isError":true
        })).unwrap();
        let invocation = PluginInvocationResult {
            operation: PluginOperation::Call,
            result: Ok(GatewaySuccess::ToolResult(result)),
            delegation: Some(
                json!({"project":"agent:runner:authorized", "provider":"pi", "provider_instance":"exact-instance"}),
            ),
        };
        let mcp = invocation.to_mcp_result();
        assert_eq!(mcp["structuredContent"], native);
        assert!(mcp["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("agent:runner:authorized"));
        let generic = invocation.to_tool_result();
        assert_eq!(generic.output["project"], "agent:runner:authorized");
        assert_eq!(generic.output["structuredContent"], native);
        assert_eq!(
            generic.output["delegation"]["provider_instance"],
            "exact-instance"
        );
        assert!(!generic.success);
    }

    #[test]
    fn webcodex_generated_gateway_results_project_bounded_recovery_text() {
        let metadata = json!({
            "runner": "runner-a",
            "plugins": [{"plugin": "repo-tools", "status": "ready"}]
        });
        let rendered = render_gateway_result(Ok(GatewaySuccess::Metadata(metadata.clone())));
        assert_eq!(rendered["structuredContent"], metadata);
        assert_eq!(rendered["isError"], false);
        assert_eq!(
            rendered["content"][0]["text"],
            "Plugin metadata available in structuredContent."
        );
        assert!(!rendered["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("repo-tools"));

        let message = "é".repeat(GATEWAY_ERROR_FALLBACK_BYTES);
        let rendered = gateway_error_result(GatewayError {
            code: "plugin_replaced".to_string(),
            message: message.clone(),
            recovery: Some("Re-list the Plugin before retrying."),
            dispatch_state: Some(PluginDispatchState::OutcomeUnknown),
        });
        assert_eq!(rendered["isError"], true);
        assert_eq!(
            rendered["structuredContent"]["error"]["code"],
            "plugin_replaced"
        );
        assert_eq!(rendered["structuredContent"]["error"]["message"], message);
        assert_eq!(
            rendered["structuredContent"]["dispatchState"],
            "outcome_unknown"
        );
        assert_eq!(
            rendered["structuredContent"]["recovery"],
            "Re-list the Plugin before retrying."
        );
        let fallback = rendered["content"][0]["text"].as_str().unwrap();
        assert!(fallback.len() <= GATEWAY_ERROR_FALLBACK_BYTES);
        assert!(!fallback.contains("plugin_replaced"));
        assert!(fallback.starts_with("Recovery: Re-list the Plugin before retrying."));
        assert!(fallback.contains("é"));

        let without_recovery = gateway_error_result(GatewayError::local(
            "plugin_not_found",
            "Plugin unavailable",
        ));
        assert_eq!(without_recovery["content"][0]["text"], "Plugin unavailable");
        assert!(without_recovery["structuredContent"]
            .get("recovery")
            .is_none());
    }

    #[test]
    fn provider_tool_results_are_passed_through_without_gateway_projection() {
        let cases = [
            PluginToolResult {
                content: vec![PluginContent::Text {
                    text: "text-only".to_string(),
                }],
                structured_content: None,
                is_error: false,
            },
            PluginToolResult {
                content: vec![],
                structured_content: Some(json!({"kind": "structured-only"})),
                is_error: false,
            },
            PluginToolResult {
                content: vec![PluginContent::Text {
                    text: "dual-text".to_string(),
                }],
                structured_content: Some(json!({"kind": "dual"})),
                is_error: false,
            },
            PluginToolResult {
                content: vec![PluginContent::Text {
                    text: "provider-error".to_string(),
                }],
                structured_content: Some(json!({"code": "PROVIDER_ERROR"})),
                is_error: true,
            },
        ];
        for result in cases {
            let expected = serde_json::to_value(&result).unwrap();
            let rendered = render_gateway_result(Ok(GatewaySuccess::ToolResult(result)));
            assert_eq!(rendered, expected);
        }
    }

    #[test]
    fn plugin_bindings_are_independent_and_evicted_fifo() {
        let runtime = PluginGatewayRuntime::default();
        let first = runtime.remember(test_binding("provider-a", "tool-a"));
        let second = runtime.remember(test_binding("provider-b", "tool-b"));
        assert_ne!(first, second);
        assert!(first.starts_with("wc_pbind_"));
        assert!(second.starts_with("wc_pbind_"));
        assert_eq!(runtime.binding(&first).unwrap().tool_name, "tool-a");
        assert_eq!(runtime.binding(&second).unwrap().tool_name, "tool-b");

        runtime.forget(&first);
        assert!(runtime.binding(&first).is_none());
        assert_eq!(
            runtime.binding(&second).unwrap().provider_id,
            "provider-b",
            "forgetting one exact binding must not disturb another provider/tool binding"
        );

        let oldest = runtime.remember(test_binding("oldest", "tool"));
        for index in 0..MAX_PLUGIN_BINDINGS {
            runtime.remember(test_binding(&format!("provider-{index}"), "tool"));
        }
        assert!(
            runtime.binding(&oldest).is_none(),
            "binding store must remain bounded with deterministic oldest eviction"
        );
    }

    #[test]
    fn canonical_plugin_tool_catalog_hides_runtime_identity_and_provider_defined_output_schema() {
        let spec = webcodex_tool_contracts::registered_tool_specs()
            .into_iter()
            .find(|spec| spec.name == PLUGIN_TOOL_NAME)
            .expect("plugin_tool must be a canonical registered ToolSpec");
        let spec = serde_json::to_value(spec).unwrap();
        let encoded = serde_json::to_string(&spec).unwrap();
        assert_eq!(spec["name"], PLUGIN_TOOL_NAME);
        assert!(spec["outputSchema"].is_object());
        assert!(spec["inputSchema"]["properties"]["binding"].is_object());
        assert!(spec["inputSchema"]["properties"]["plugin"].is_object());
        assert!(spec["inputSchema"]["properties"]["runner"].is_object());
        assert!(spec["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| action == "check"));
        assert_eq!(
            spec["inputSchema"]["properties"]["binding"]["pattern"],
            "^wc_pbind_[A-Za-z0-9_-]{21}[AQgw]$"
        );
        assert!(spec["description"]
            .as_str()
            .unwrap()
            .contains("call accepts only binding + arguments"));
        assert!(!encoded.contains("provider_instance_id"));
        assert!(!encoded.contains("runner_instance_id"));
        assert!(!encoded.contains("revision"));
        assert!(!encoded.contains("command"));
        assert!(!encoded.contains("cwd"));
        assert!(!encoded.contains("\"env\""));
    }

    #[test]
    fn plugin_audit_projection_never_contains_binding_or_arbitrary_arguments() {
        let binding = "wc_pbind_private_binding_marker";
        let secret = "PLUGIN_PRIVATE_ARGUMENT_MARKER";
        let audit = audit_arguments(&json!({
            "action": "call",
            "binding": binding,
            "arguments": {
                "token": secret,
                "nested": {"credential": "also-private"}
            }
        }));
        let encoded = serde_json::to_string(&audit).unwrap();
        assert!(!encoded.contains(binding));
        assert!(!encoded.contains(secret));
        assert!(!encoded.contains("also-private"));
        assert_eq!(audit["binding_present"], true);
        assert_eq!(audit["arguments_present"], true);
    }

    #[test]
    fn plugin_audit_projection_drops_unbounded_or_unrecognized_identity_fields() {
        let secret = "PRIVATE\nPLUGIN\nFIELD";
        let audit = audit_arguments(&json!({
            "action": secret,
            "runner": secret,
            "plugin": secret,
            "tool": secret,
            "arguments": {"token": "never-project-this"}
        }));
        let encoded = serde_json::to_string(&audit).unwrap();
        assert!(!encoded.contains("PRIVATE"));
        assert!(!encoded.contains("never-project-this"));
        assert!(audit["action"].is_null());
        assert!(audit["runner"].is_null());
        assert!(audit["plugin"].is_null());
        assert!(audit["tool"].is_null());
        assert_eq!(audit["arguments_present"], true);
    }

    #[test]
    fn plugin_audit_projection_resolves_bounded_binding_identity_without_opaque_values() {
        let binding = test_binding("provider-a", "tool-a");
        let opaque = "wc_pbind_private_binding_marker";
        let secret = "PLUGIN_PRIVATE_ARGUMENT_MARKER";
        let audit = audit_arguments_with_resolved_binding(
            audit_arguments(&json!({
                "action": "call",
                "binding": opaque,
                "arguments": {"token": secret}
            })),
            &binding,
        );
        let encoded = serde_json::to_string(&audit).unwrap();
        assert_eq!(audit["runner"], "runner-a");
        assert_eq!(audit["plugin"], "provider-a");
        assert_eq!(audit["tool"], "tool-a");
        assert_eq!(audit["binding_resolved"], true);
        assert!(!encoded.contains(opaque));
        assert!(!encoded.contains(secret));
        assert!(!encoded.contains("provider-a-instance"));
    }

    fn ruoshui_generic_test_approval() -> RuoshuiBitableApprovalInput {
        RuoshuiBitableApprovalInput {
            preview_id: "a".repeat(32),
            approval_code: "ABCDEFGH".to_string(),
            preview_sha256: "b".repeat(64),
        }
    }

    #[test]
    fn ruoshui_host_approval_positive_once_and_replay_denied() {
        let runtime = PluginGatewayRuntime::default();
        let approval = ruoshui_generic_test_approval();
        runtime
            .record_ruoshui_operator_approval_at(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &approval,
                1_000,
            )
            .expect("trusted server-only fixture may record approved exact plan");
        runtime
            .take_ruoshui_operator_approval(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &approval.preview_id,
                &approval.approval_code,
                &approval.preview_sha256,
                1_001,
            )
            .expect("matching exact one-shot approval");
        let err = runtime
            .take_ruoshui_operator_approval(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &approval.preview_id,
                &approval.approval_code,
                &approval.preview_sha256,
                1_002,
            )
            .expect_err("no replay allowed");
        assert_eq!(err.code, "ruoshui_host_user_approval_not_attested");
    }

    #[test]
    fn ruoshui_host_approval_wrong_code_project_client_and_expiry_fail_closed() {
        let runtime = PluginGatewayRuntime::default();
        let approval = ruoshui_generic_test_approval();
        runtime
            .record_ruoshui_operator_approval_at(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &approval,
                1_000,
            )
            .unwrap();
        for (project, client, code, when) in [
            (
                "agent:runner:other-identity",
                "ruoshui-runner-a",
                "ABCDEFGH",
                1_001,
            ),
            (
                "agent:runner:ruoshui-project-1",
                "other-runner",
                "ABCDEFGH",
                1_001,
            ),
            (
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                "ABCDEFGJ",
                1_001,
            ),
            (
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                "ABCDEFGH",
                1_900,
            ),
        ] {
            let err = runtime
                .take_ruoshui_operator_approval(
                    project,
                    client,
                    &approval.preview_id,
                    code,
                    &approval.preview_sha256,
                    when,
                )
                .expect_err("project/client/code/expiry mismatch must block");
            assert_eq!(err.code, "ruoshui_host_user_approval_not_attested");
        }
    }

    #[test]
    fn ruoshui_host_approval_rejects_wrong_plan_sha_without_consuming() {
        let runtime = PluginGatewayRuntime::default();
        let approval = ruoshui_generic_test_approval();
        runtime
            .record_ruoshui_operator_approval_at(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &approval,
                1_000,
            )
            .unwrap();
        let err = runtime
            .take_ruoshui_operator_approval(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &approval.preview_id,
                &approval.approval_code,
                &"c".repeat(64),
                1_001,
            )
            .expect_err("matching preview/code cannot authorize a different plan");
        assert_eq!(err.code, "ruoshui_host_user_approval_not_attested");
        runtime
            .take_ruoshui_operator_approval(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &approval.preview_id,
                &approval.approval_code,
                &approval.preview_sha256,
                1_002,
            )
            .expect("the authorized exact plan still has a one-shot confirmation");
    }

    #[test]
    fn ruoshui_host_approval_denies_model_or_unenrolled_credentials() {
        let runtime = PluginGatewayRuntime::default();
        let mut model = AuthContext::new(crate::auth::AuthKind::ApiToken);
        model.user_id = Some("ruoshui".into());
        model.scopes.push(SCOPE_PLUGIN_INVOKE.to_string());
        let denied = runtime.record_ruoshui_operator_approval(
            &model,
            "agent:runner:ruoshui-project-1",
            "ruoshui-runner-a",
            &ruoshui_generic_test_approval(),
        );
        assert_eq!(denied, Err("ruoshui_managed_operator_oauth_required"));
        // No model/API credential may create a record just by declaring an
        // Identity string equal to the expected operator.
        assert!(runtime
            .ruoshui_operator_approvals
            .lock()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn ruoshui_host_approval_malformed_duplicate_and_restart_fail_closed() {
        let runtime = PluginGatewayRuntime::default();
        let mut approval = ruoshui_generic_test_approval();
        approval.preview_sha256 = "bad".into();
        assert_eq!(
            runtime.record_ruoshui_operator_approval_at("project", "runner", &approval, 10),
            Err("ruoshui_exact_operator_approval_invalid"),
        );
        approval.preview_sha256 = "b".repeat(64);
        runtime
            .record_ruoshui_operator_approval_at("project", "runner", &approval, 10)
            .unwrap();
        assert_eq!(
            runtime.record_ruoshui_operator_approval_at("project", "runner", &approval, 12),
            Err("ruoshui_approval_duplicate_or_capacity_reached"),
        );
        let rebooted = PluginGatewayRuntime::default();
        assert!(rebooted
            .take_ruoshui_operator_approval(
                "project",
                "runner",
                &approval.preview_id,
                &approval.approval_code,
                &approval.preview_sha256,
                13,
            )
            .is_err());
    }

    #[test]
    fn ruoshui_generic_bitable_without_project_binding_never_dispatches() {
        let runtime = PluginGatewayRuntime::default();
        let mut generic =
            test_binding("ruoshui-feishu-read", "commit_feishu_bitable_generic_write");
        generic.project = None;
        let approval = ruoshui_generic_test_approval();
        let err = require_ruoshui_generic_write_host_receipt(
            &runtime,
            &generic,
            &json!({"preview_id": approval.preview_id, "approval_code": approval.approval_code}),
        )
        .expect_err("model cannot use a generic write without exact project binding");
        assert_eq!(err.code, "ruoshui_host_project_binding_required");
    }

    #[test]
    fn ruoshui_generic_host_fence_preserves_scoped_owner_and_read_only_tools() {
        let runtime = PluginGatewayRuntime::default();
        for tool in [
            "prepare_feishu_bitable_scoped_record",
            "commit_feishu_bitable_scoped_record",
            "reconcile_feishu_bitable_scoped_record",
            "prepare_feishu_bitable_generic_write",
            "reconcile_feishu_bitable_generic_write",
        ] {
            let binding = test_binding("ruoshui-feishu-read", tool);
            assert!(
                require_ruoshui_generic_write_host_receipt(&runtime, &binding, &json!({})).is_ok(),
                "original scoped Owner and preview/read-only tools stay untouched: {tool}"
            );
        }
        let other = test_binding("unrelated-provider", "commit_feishu_bitable_generic_write");
        assert!(require_ruoshui_generic_write_host_receipt(&runtime, &other, &json!({})).is_ok());
    }

    #[test]
    fn ruoshui_chatgpt_native_gate_denies_console_only_write_before_consuming_approval() {
        let runtime = PluginGatewayRuntime::default();
        let binding = ruoshui_generic_schema_test_binding();
        let exact = ruoshui_generic_test_approval();
        runtime
            .record_ruoshui_operator_approval_at(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &exact,
                1_000,
            )
            .expect("legacy Console compatibility fixture is recorded");

        let err = ruoshui_require_chatgpt_action_provenance(&binding)
            .expect_err("Console-only approval cannot represent ChatGPT user-turn proof");
        assert_eq!(err.code, "HOST_ACTION_PROVENANCE_UNAVAILABLE");

        // The new gate never consumes the legacy one-shot approval. Only an
        // isolated unit test may consume this server-owned fixture directly;
        // the production call_plugin path blocks BEFORE the legacy signer.
        let stamp = runtime
            .take_ruoshui_operator_approval(
                "agent:runner:ruoshui-project-1",
                "ruoshui-runner-a",
                &exact.preview_id,
                &exact.approval_code,
                &exact.preview_sha256,
                1_001,
            )
            .expect("new deny guard left the one-shot approval unused");
        assert!(stamp > 1_001);
    }

    #[test]
    fn ruoshui_doc_comment_commit_requires_independent_chatgpt_user_action_provenance() {
        let comment = test_binding("ruoshui-feishu-read", "commit_feishu_doc_comment");
        let err = ruoshui_require_chatgpt_action_provenance(&comment)
            .expect_err("a registered comment commit must not bypass the Host-origin gate");
        assert_eq!(err.code, "HOST_ACTION_PROVENANCE_UNAVAILABLE");

        // This trust boundary is provider-specific; other provider tools retain
        // their independent admission rules.
        let other = test_binding("another-provider", "commit_feishu_doc_comment");
        assert!(ruoshui_require_chatgpt_action_provenance(&other).is_ok());
    }

    #[test]
    fn ruoshui_chatgpt_native_gate_preserves_existing_scoped_and_get_only_tools() {
        for name in [
            "read_feishu_base_records",
            "prepare_feishu_bitable_scoped_record",
            "commit_feishu_bitable_scoped_record",
            "reconcile_feishu_bitable_scoped_record",
            "prepare_feishu_bitable_generic_write",
            "reconcile_feishu_bitable_generic_write",
            "prepare_feishu_doc_comment",
            "read_feishu_doc_comments",
            "reconcile_feishu_doc_comment",
        ] {
            let binding = test_binding("ruoshui-feishu-read", name);
            assert!(
                ruoshui_require_chatgpt_action_provenance(&binding).is_ok(),
                "existing valid narrower-scope actions must be unaffected: {name}",
            );
        }
        let other = test_binding("another-provider", "commit_feishu_bitable_generic_write");
        assert!(ruoshui_require_chatgpt_action_provenance(&other).is_ok());
    }

    fn ruoshui_generic_schema_test_binding() -> PluginBinding {
        let mut binding =
            test_binding("ruoshui-feishu-read", "commit_feishu_bitable_generic_write");
        binding.schema.project_bound = true;
        binding.project = Some(BoundPluginProject {
            canonical_id: "agent:runner:ruoshui-project-1".into(),
            target: PluginProjectTarget {
                project_id: "ruoshui-project-1".into(),
                root_fingerprint: "sha256:exact-source-test-only".into(),
            },
        });
        binding
    }

    fn ruoshui_generic_receipt_input_schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "preview_id": {"type": "string", "minLength": 32, "maxLength": 32},
                "approval_code": {"type": "string", "minLength": 8, "maxLength": 8},
                "preview_sha256": {"type": "string", "minLength": 64, "maxLength": 64},
                "host_approval_receipt": {
                    "type": "object",
                    "properties": {
                        "claims": {
                            "type": "object",
                            "properties": {
                                "v": {"type": "integer"},
                                "aud": {"type": "string"},
                                "iss": {"type": "string"},
                                "identity": {"type": "string"},
                                "provider": {"type": "string"},
                                "tool": {"type": "string"},
                                "preview_id": {"type": "string"},
                                "preview_sha256": {"type": "string"},
                                "project": {"type": "string"},
                                "runner": {"type": "string"},
                                "iat": {"type": "integer"},
                                "exp": {"type": "integer"},
                                "nonce": {"type": "string"}
                            },
                            "required": [
                                "v", "aud", "iss", "identity", "provider", "tool",
                                "preview_id", "preview_sha256", "project", "runner",
                                "iat", "exp", "nonce"
                            ],
                            "additionalProperties": false
                        },
                        "sig": {"type": "string", "minLength": 86, "maxLength": 86}
                    },
                    "required": ["claims", "sig"],
                    "additionalProperties": false
                }
            },
            "required": ["preview_id", "approval_code", "preview_sha256"],
            "additionalProperties": false
        })
    }

    #[test]
    fn ruoshui_generic_signed_receipt_preflight_denies_non_project_bound_tool() {
        let mut binding = ruoshui_generic_schema_test_binding();
        binding.schema.input_schema = ruoshui_generic_receipt_input_schema();
        binding.schema.project_bound = false;
        let args = json!({
            "preview_id": "a".repeat(32),
            "approval_code": "ABCDEFGH",
            "preview_sha256": "b".repeat(64)
        });
        let error = ruoshui_preflight_generic_signed_receipt_schema(&binding, &args)
            .expect_err("a non projectBound native tool must not carry Host approval");
        assert_eq!(
            error.code,
            "ruoshui_generic_write_project_bound_schema_required"
        );
    }

    #[test]
    fn ruoshui_generic_signed_receipt_preflight_denies_missing_or_opaque_claims_schema() {
        let mut binding = ruoshui_generic_schema_test_binding();
        let args = json!({
            "preview_id": "a".repeat(32),
            "approval_code": "ABCDEFGH",
            "preview_sha256": "b".repeat(64)
        });
        binding.schema.input_schema = json!({
            "type": "object",
            "properties": {
                "preview_id": {"type": "string"},
                "approval_code": {"type": "string"},
                "preview_sha256": {"type": "string"}
            },
            "required": ["preview_id", "approval_code", "preview_sha256"],
            "additionalProperties": false
        });
        let missing = ruoshui_preflight_generic_signed_receipt_schema(&binding, &args)
            .expect_err("Runner must reject an undeclared extra Host receipt");
        assert_eq!(missing.code, "ruoshui_host_receipt_schema_not_admitted");

        let mut opaque = ruoshui_generic_receipt_input_schema();
        opaque["properties"]["host_approval_receipt"]["properties"]["claims"] = json!({"type": "object", "properties": {}, "required": [], "additionalProperties": false});
        binding.schema.input_schema = opaque;
        let rejected = ruoshui_preflight_generic_signed_receipt_schema(&binding, &args)
            .expect_err("empty claims object schema must reject signed Host claims");
        assert_eq!(rejected.code, "ruoshui_host_receipt_schema_not_admitted");
    }

    #[test]
    fn ruoshui_generic_signed_receipt_preflight_accepts_exact_native_claims_schema_only() {
        let mut binding = ruoshui_generic_schema_test_binding();
        binding.schema.input_schema = ruoshui_generic_receipt_input_schema();
        let args = json!({
            "preview_id": "a".repeat(32),
            "approval_code": "ABCDEFGH",
            "preview_sha256": "b".repeat(64)
        });
        ruoshui_preflight_generic_signed_receipt_schema(&binding, &args)
            .expect("exact declared 13-field Host claim must survive Runner schema validation");

        let mut spoof = args;
        spoof["host_approval_receipt"] =
            json!({"claims": {"identity": "ruoshui"}, "sig": "A".repeat(86)});
        let rejected = ruoshui_preflight_generic_signed_receipt_schema(&binding, &spoof)
            .expect_err("model must not supply self-attested signed receipt");
        assert_eq!(rejected.code, "ruoshui_model_attestation_injection_denied");
    }

    #[test]
    fn ruoshui_actual_server_signer_produces_verifiable_exact_owner_claims() {
        use ring::signature::KeyPair as _;
        let rand = ring::rand::SystemRandom::new();
        let private =
            Ed25519KeyPair::generate_pkcs8(&rand).expect("test-only ephemeral Ed25519 key");
        let parsed = Ed25519KeyPair::from_pkcs8(private.as_ref()).unwrap();
        let binding = ruoshui_generic_schema_test_binding();
        let receipt = ruoshui_sign_receipt_with_key(
            &binding,
            &"a".repeat(32),
            &"b".repeat(64),
            1_000,
            1_120,
            private.as_ref(),
        )
        .expect("Rust Host must sign a bounded exact scope receipt");
        let claims = &receipt["claims"];
        assert_eq!(claims["aud"], "ruoshui-feishu-generic-owner-v1");
        assert_eq!(claims["project"], "agent:runner:ruoshui-project-1");
        assert_eq!(claims["runner"], "runner-a");
        assert_eq!(claims["tool"], "commit_feishu_bitable_generic_write");
        assert_eq!(claims["exp"], 1_120);
        let proof = URL_SAFE_NO_PAD
            .decode(receipt["sig"].as_str().unwrap())
            .unwrap();
        let canonical = serde_json::to_vec(claims).unwrap();
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            parsed.public_key().as_ref(),
        )
        .verify(&canonical, &proof)
        .expect("the real Host signature must verify over exactly the serialized claims");
    }

    #[test]
    fn plugin_operation_policy_distinguishes_inspect_execution_and_management() {
        use crate::tool_runtime::specialized::SpecializedEffect;

        assert_eq!(
            PluginOperation::List.policy().effect,
            SpecializedEffect::Read
        );
        assert_eq!(
            PluginOperation::Describe.policy().effect,
            SpecializedEffect::Read
        );
        assert_eq!(
            PluginOperation::Call.policy().effect,
            SpecializedEffect::LocalExecution
        );
        assert_eq!(
            PluginOperation::Check.policy().effect,
            SpecializedEffect::Management
        );
        assert_eq!(
            PluginOperation::Reload.policy().effect,
            SpecializedEffect::Management
        );
        assert_eq!(
            PluginOperation::Check.policy().authority,
            SpecializedAuthorityRequirement::Scope(SCOPE_PLUGIN_MANAGE)
        );
        assert!(!PluginOperation::Check.policy().write_like);
        assert!(PluginOperation::Check.policy().shell_like);
        assert!(PluginOperation::Reload.policy().write_like);
        assert!(PluginOperation::Reload.policy().shell_like);
        assert_eq!(
            PluginOperation::Call.policy().authority,
            SpecializedAuthorityRequirement::Scope(SCOPE_PLUGIN_INVOKE)
        );
    }
}

#[cfg(test)]
mod ruoshui_comment_form_state_tests {
    use super::*;

    fn scope() -> RuoshuiCommentFormScope {
        let mut scope = RuoshuiCommentFormScope {
            authenticated_user_id: "ruoshui-verified-oauth-user".into(),
            authenticated_oauth_client_id: "chatgpt-client-bound".into(),
            project: "agent:ruoshui:ruoshui-ai-os".into(),
            binding_id: "wc_pbind_abcd1234".into(),
            runner_client_id: "ruoshui-independent-canary".into(),
            preview_id: "1".repeat(32),
            document_token: "doxcnABCDEFG12345".into(),
            original_comment_sha256: "2".repeat(64),
            target_scope_sha256: String::new(),
            sealed_runtime_id: "RUNTIME-20261212-999".into(),
            sealed_bundle_sha: "3".repeat(40),
            exact_39_source_sha: "4".repeat(40),
        };
        scope.target_scope_sha256 = scope.exact_target_scope_sha256();
        scope
    }

    #[test]
    fn exact_target_digest_matches_original_feishu_owner() {
        let s = scope();
        assert_eq!(
            s.target_scope_sha256,
            "cdadc0123e4d18a7c3cb9cf68f1e8cd0132fde062012886ca3521892b9dc634c"
        );
        assert!(s.shape_valid());
    }

    #[test]
    fn state_is_one_time_and_a_form_accept_never_grants_write_authority() {
        let store = PluginGatewayRuntime::default();
        let s = scope();
        let token = store.issue_ruoshui_comment_form_state_at(&s, 1000).unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&token, &s, true, 1001),
            Ok(RuoshuiCommentFormTransportOutcome::AcceptedButNotAuthorized)
        );
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&token, &s, true, 1002),
            Err("RUOSHUI_COMMENT_FORM_MISSING_OR_REPLAYED")
        );
    }

    #[test]
    fn decline_is_single_use_and_not_a_permission() {
        let store = PluginGatewayRuntime::default();
        let s = scope();
        let token = store.issue_ruoshui_comment_form_state_at(&s, 1000).unwrap();
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&token, &s, false, 1001),
            Ok(RuoshuiCommentFormTransportOutcome::DeclinedOrCancelled)
        );
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&token, &s, true, 1002),
            Err("RUOSHUI_COMMENT_FORM_MISSING_OR_REPLAYED")
        );
    }

    #[test]
    fn wrong_identity_runner_preview_runtime_and_source_are_denied_without_consumption() {
        let store = PluginGatewayRuntime::default();
        let s = scope();
        let token = store.issue_ruoshui_comment_form_state_at(&s, 1000).unwrap();
        let mut wrong = s.clone();
        wrong.authenticated_user_id = "different-user".into();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.authenticated_oauth_client_id = "different-client".into();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.project = "agent:other:cross-identity".into();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.runner_client_id = "other-runner".into();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.binding_id = "wc_pbind_different".into();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.preview_id = "e".repeat(32);
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.document_token = "doxcnDIFFERENT1234".into();
        wrong.target_scope_sha256 = wrong.exact_target_scope_sha256();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.original_comment_sha256 = "e".repeat(64);
        wrong.target_scope_sha256 = wrong.exact_target_scope_sha256();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.target_scope_sha256 = "e".repeat(64);
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.sealed_runtime_id = "RUNTIME-20261212-001".into();
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.sealed_bundle_sha = "e".repeat(40);
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        wrong = s.clone();
        wrong.exact_39_source_sha = "e".repeat(40);
        assert!(store
            .consume_ruoshui_comment_form_state_at(&token, &wrong, true, 1001)
            .is_err());
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&token, &s, true, 1001),
            Ok(RuoshuiCommentFormTransportOutcome::AcceptedButNotAuthorized)
        );
    }

    #[test]
    fn expired_unknown_and_restarted_state_fail_closed() {
        let store = PluginGatewayRuntime::default();
        let s = scope();
        let token = store.issue_ruoshui_comment_form_state_at(&s, 1000).unwrap();
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&token, &s, true, 999),
            Err("RUOSHUI_COMMENT_FORM_EXPIRED_OR_SCOPE_CHANGED")
        );
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&token, &s, true, 1180),
            Err("RUOSHUI_COMMENT_FORM_EXPIRED_OR_SCOPE_CHANGED")
        );
        assert_eq!(
            store.consume_ruoshui_comment_form_state_at(&"f".repeat(64), &s, true, 1001),
            Err("RUOSHUI_COMMENT_FORM_MISSING_OR_REPLAYED")
        );
        let after_restart = PluginGatewayRuntime::default();
        assert_eq!(
            after_restart.consume_ruoshui_comment_form_state_at(&token, &s, true, 1001),
            Err("RUOSHUI_COMMENT_FORM_MISSING_OR_REPLAYED")
        );
    }

    #[test]
    fn one_pending_approval_per_project_preview_and_bounded_capacity() {
        let store = PluginGatewayRuntime::default();
        let s = scope();
        store.issue_ruoshui_comment_form_state_at(&s, 1000).unwrap();
        assert_eq!(
            store.issue_ruoshui_comment_form_state_at(&s, 1001),
            Err("RUOSHUI_COMMENT_FORM_DUPLICATE_OR_FULL")
        );
        for index in 1..RUOSHUI_COMMENT_FORM_MAX_PENDING {
            let mut next = s.clone();
            next.preview_id = format!("{:032x}", index);
            next.target_scope_sha256 = next.exact_target_scope_sha256();
            store
                .issue_ruoshui_comment_form_state_at(&next, 1001)
                .unwrap();
        }
        let mut next = s.clone();
        next.preview_id = "f".repeat(32);
        next.target_scope_sha256 = next.exact_target_scope_sha256();
        assert_eq!(
            store.issue_ruoshui_comment_form_state_at(&next, 1002),
            Err("RUOSHUI_COMMENT_FORM_DUPLICATE_OR_FULL")
        );
        assert!(store
            .issue_ruoshui_comment_form_state_at(&next, 1181)
            .is_ok());
    }

    #[test]
    fn malformed_host_preview_or_source_scope_fails_before_issue() {
        let store = PluginGatewayRuntime::default();
        let mut s = scope();
        s.preview_id = "../other-identity".into();
        assert_eq!(
            store.issue_ruoshui_comment_form_state_at(&s, 1000),
            Err("RUOSHUI_COMMENT_FORM_SCOPE_UNVERIFIED")
        );
        s = scope();
        s.original_comment_sha256 = "not-verified".into();
        assert!(store.issue_ruoshui_comment_form_state_at(&s, 1000).is_err());
        s = scope();
        s.document_token = "../other-doc".into();
        assert!(store.issue_ruoshui_comment_form_state_at(&s, 1000).is_err());
        s = scope();
        s.target_scope_sha256 = "0".repeat(64);
        assert!(store.issue_ruoshui_comment_form_state_at(&s, 1000).is_err());
        s = scope();
        s.sealed_bundle_sha = "Z".repeat(40);
        assert!(store.issue_ruoshui_comment_form_state_at(&s, 1000).is_err());
        s = scope();
        s.binding_id.clear();
        assert!(store.issue_ruoshui_comment_form_state_at(&s, 1000).is_err());
    }
}

#[cfg(test)]
mod ruoshui_comment_private_readback_binding_tests {
    use super::*;

    fn observation(tool: &str, provider: &str, project_bound: bool) -> PluginBinding {
        PluginBinding {
            client_id: "existing_runner".into(),
            runner_instance_id: "frozen_instance".into(),
            provider_id: provider.into(),
            provider_instance_id: "frozen_provider".into(),
            tool_name: tool.into(),
            schema: PluginSchemaObservation {
                project_bound,
                input_schema: json!({"type":"object","properties":{}}),
                output_schema: None,
                annotations: None,
            },
            project: Some(BoundPluginProject {
                canonical_id: "ruoshui-project".into(),
                target: PluginProjectTarget {
                    project_id: "existing-project".into(),
                    root_fingerprint: "verified-root".into(),
                },
            }),
        }
    }

    #[test]
    fn only_original_project_bound_readback_surfaces_are_accepted() {
        assert!(ruoshui_private_comment_project(&observation(
            "prepare_feishu_doc_comment",
            "ruoshui-feishu-read",
            true
        ))
        .is_ok());
        assert!(ruoshui_private_comment_project(&observation(
            "reconcile_feishu_doc_comment",
            "ruoshui-feishu-read",
            true
        ))
        .is_ok());
        assert!(ruoshui_private_comment_project(&observation(
            "commit_feishu_doc_comment",
            "ruoshui-feishu-read",
            true
        ))
        .is_err());
        assert!(ruoshui_private_comment_project(&observation(
            "prepare_feishu_doc_comment",
            "another-provider",
            true
        ))
        .is_err());
        assert!(ruoshui_private_comment_project(&observation(
            "prepare_feishu_doc_comment",
            "ruoshui-feishu-read",
            false
        ))
        .is_err());
        let mut missing = observation("prepare_feishu_doc_comment", "ruoshui-feishu-read", true);
        missing.project = None;
        assert!(ruoshui_private_comment_project(&missing).is_err());
    }
}

#[cfg(test)]
mod ruoshui_comment_prepare_subject_isolation_tests {
    use super::*;

    fn managed(user: &str, client: &str) -> AuthContext {
        let mut auth = AuthContext::new(crate::auth::AuthKind::OAuth2Token);
        auth.user_id = Some(user.into());
        auth.allowed_client_id = Some(client.into());
        auth.token_kind = Some("oauth2".into());
        auth
    }

    fn observation() -> PluginBinding {
        PluginBinding {
            client_id: "ruoshui-runner".into(),
            runner_instance_id: "frozen-runner".into(),
            provider_id: "ruoshui-feishu-read".into(),
            provider_instance_id: "frozen-native".into(),
            tool_name: "prepare_feishu_doc_comment".into(),
            schema: PluginSchemaObservation {
                project_bound: true,
                input_schema: json!({"type":"object"}),
                output_schema: None,
                annotations: None,
            },
            project: Some(BoundPluginProject {
                canonical_id: "agent:ruoshui-project".into(),
                target: PluginProjectTarget {
                    project_id: "ruoshui-local".into(),
                    root_fingerprint: "original-project-root".into(),
                },
            }),
        }
    }

    fn prepared() -> (Value, PluginToolResult) {
        let doc = "doxcnRuoshuiOriginalDoc".to_string();
        let comment = "完整评论正文，包含换行\n第二行".to_string();
        let sha = format!("{:x}", Sha256::digest(comment.as_bytes()));
        let input = json!({"document_token":doc,"comment_text":comment});
        let result = PluginToolResult {
            content: vec![],
            structured_content: Some(json!({"result":{
                "state":"DOCX_COMMENT_PREVIEW_ONLY",
                "preview_id":"a".repeat(32),
                "document_token":doc,
                "comment_sha256":sha,
                "approval_code":"SECRET_NOT_PERSISTED",
                "expires_at_unix":1500,
                "external_post_performed":false,
                "requires_later_user_confirmation":true,
                "trusted_chat_turn_provenance_attested":false
            }})),
            is_error: false,
        };
        (input, result)
    }

    #[test]
    fn original_oauth_subject_binds_prepare_without_approval_secret() {
        let store = PluginGatewayRuntime::default();
        let auth = managed("ruoshui", "original-client");
        let binding = observation();
        let (input, result) = prepared();
        store.remember_ruoshui_comment_prepare_at(Some(&auth), &binding, &input, &result, 1000);
        let project = binding.project.as_ref().unwrap();
        let owner = store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                project,
                &"a".repeat(32),
                1001,
            )
            .unwrap();
        assert_eq!(owner.user_id, "ruoshui");
        assert_eq!(owner.document_token, "doxcnRuoshuiOriginalDoc");
        assert_eq!(
            owner.comment_sha256,
            format!(
                "{:x}",
                Sha256::digest(input["comment_text"].as_str().unwrap().as_bytes())
            )
        );
        assert_eq!(owner.expires_at_unix, 1500);
        assert!(!format!("{owner:?}").contains("SECRET_NOT_PERSISTED"));
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                project,
                &"a".repeat(32),
                1500,
            )
            .is_err());
    }

    #[test]
    fn cross_subject_client_project_runner_and_missing_record_are_denied() {
        let store = PluginGatewayRuntime::default();
        let auth = managed("ruoshui", "original-client");
        let binding = observation();
        let project = binding.project.as_ref().unwrap();
        let (input, result) = prepared();
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                project,
                &"a".repeat(32),
                1000,
            )
            .is_err());
        store.remember_ruoshui_comment_prepare_at(Some(&auth), &binding, &input, &result, 1000);
        for (user, client) in [
            ("other-user", "original-client"),
            ("ruoshui", "other-client"),
        ] {
            assert!(store
                .require_ruoshui_comment_prepare_owner_at(
                    &managed(user, client),
                    &binding,
                    project,
                    &"a".repeat(32),
                    1001,
                )
                .is_err());
        }
        let mut other = binding.clone();
        other.runner_instance_id = "other-runner".into();
        assert!(
            store
                .require_ruoshui_comment_prepare_owner_at(
                    &auth,
                    &other,
                    project,
                    &"a".repeat(32),
                    1001,
                )
                .is_err()
        );
        let mut changed_project = project.clone();
        changed_project.target.root_fingerprint = "other-root".into();
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                &changed_project,
                &"a".repeat(32),
                1001,
            )
            .is_err());
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                project,
                &"b".repeat(32),
                1001,
            )
            .is_err());
    }

    #[test]
    fn model_arguments_and_unverified_native_results_cannot_create_owner() {
        let store = PluginGatewayRuntime::default();
        let auth = managed("ruoshui", "original-client");
        let binding = observation();
        let (input, mut result) = prepared();
        result.structured_content.as_mut().unwrap()["result"]["comment_sha256"] =
            Value::String("0".repeat(64));
        store.remember_ruoshui_comment_prepare_at(Some(&auth), &binding, &input, &result, 1000);
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                binding.project.as_ref().unwrap(),
                &"a".repeat(32),
                1000,
            )
            .is_err());
        let (_, mut ok) = prepared();
        ok.structured_content.as_mut().unwrap()["result"]
            ["trusted_chat_turn_provenance_attested"] = Value::Bool(true);
        store.remember_ruoshui_comment_prepare_at(Some(&auth), &binding, &input, &ok, 1000);
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                binding.project.as_ref().unwrap(),
                &"a".repeat(32),
                1000,
            )
            .is_err());
        let (_, ok) = prepared();
        let token = AuthContext::new(crate::auth::AuthKind::ApiToken);
        store.remember_ruoshui_comment_prepare_at(Some(&token), &binding, &input, &ok, 1000);
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                binding.project.as_ref().unwrap(),
                &"a".repeat(32),
                1000,
            )
            .is_err());
        store.remember_ruoshui_comment_prepare_at(None, &binding, &input, &ok, 1000);
        assert!(store
            .require_ruoshui_comment_prepare_owner_at(
                &auth,
                &binding,
                binding.project.as_ref().unwrap(),
                &"a".repeat(32),
                1000,
            )
            .is_err());
    }
}
