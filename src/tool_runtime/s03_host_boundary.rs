//! Candidate Server-owned S03 stage-to-real-ACP-terminal byte correlation.
//!
//! A caller-supplied instruction is NEVER a Host-owned S03 stage intent.
//! Only the independent Host owner may register such an intent after reading
//! the exact active installed Skill definition and source into a fixed prompt.
//! This correlator never signs receipts or authorizes Runtime auto-dispatch.

use super::host_proof::{HostModelEventKind, ServerObservedModelTerminal, VerifiedAcpTransport};
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub(crate) struct HostOwnedS03StageIntent {
    pub(crate) stage: HostModelEventKind,
    pub(crate) scope: String,
    pub(crate) installed_skill_name: String,
    pub(crate) request_id: String,
    pub(crate) binding_sha: String,
    /// Exact canonical Topic Git blob pinned by the Host Owner before dispatch.
    /// Opportunity must not rederive its expected binding from a signed parent.
    pub(crate) expected_topic_binding_sha: Option<String>,
    pub(crate) source_sha256: String,
    pub(crate) project: String,
    pub(crate) provider_id: String,
    pub(crate) runner_instance_id: String,
    pub(crate) host_action_ref: String,
    pub(crate) installed_package_revision: String,
    pub(crate) activated_package_verified_by_host: bool,
    pub(crate) exact_installed_skill_text: String,
    pub(crate) exact_authorized_instruction: String,
    pub(crate) topic_parent_receipt_ref: Option<String>,
    pub(crate) exact_topic_parent_output: Option<String>,
    /// Must originate from the verified signed Topic claim's model_run_id.
    /// Not a model-authored thread string or a caller-supplied reference.
    pub(crate) signed_topic_parent_model_run_id: Option<String>,
}

/// One bounded page returned by the existing authenticated Runner Skill Read
/// transport. The Host owner MUST obtain these pages itself using exact
/// expected_package_revision + definition_revision + resource SHA fences.
/// Callers or model text cannot supply operator trust metadata.
#[derive(Debug, Clone)]
pub(crate) struct HostOperatorSkillReadPage {
    pub(crate) skill_name: String,
    pub(crate) source_scope: String,
    pub(crate) trust: String,
    pub(crate) package_revision: String,
    pub(crate) definition_revision: String,
    pub(crate) resource_sha256: String,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) has_more: bool,
    pub(crate) next_start_line: Option<usize>,
    pub(crate) text: String,
}

/// Reconstruct exact Skill bytes from source-locked operator store readbacks.
/// This is one necessary stage-registration precondition, NOT independent
/// proof that the model obeyed the Skill and NOT a Host signing authority.
///
/// Caller must separately authenticate the operator store versions response
/// and independently confirm the active revision at this point in time.
pub(crate) fn validate_full_active_operator_skill_read(
    pages: &[HostOperatorSkillReadPage],
    expected_name: &str,
    active_package_revision: &str,
) -> Result<String, &'static str> {
    if pages.is_empty() || pages.len() > 64 {
        return Err("S03_HOST_SKILL_PAGINATION_INVALID");
    }
    let first = &pages[0];
    let package = &first.package_revision;
    let definition = &first.definition_revision;
    let resource = &first.resource_sha256;
    if !matches!(
        expected_name,
        "ruoshui-topic-discovery" | "ruoshui-content-opportunity-selection"
    ) || !package.starts_with("wc_skillpkg_")
        || package.len() != 55
        || package.as_bytes()[12..]
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && *b != b'-' && *b != b'_')
        || active_package_revision != package
        || definition.len() != 64
        || resource.len() != 64
        || !definition
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || !resource
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || definition != resource
    {
        return Err("S03_HOST_OPERATOR_ACTIVE_PACKAGE_OR_SHA_INVALID");
    }
    let mut parts = Vec::with_capacity(pages.len());
    let mut next_line = 1usize;
    let mut accumulated = 0usize;
    for (index, page) in pages.iter().enumerate() {
        if page.skill_name != expected_name
            || page.source_scope != "runner"
            || page.trust != "operator_installed_guidance"
            || page.package_revision != *package
            || page.definition_revision != *definition
            || page.resource_sha256 != *resource
            || page.start_line != next_line
            || page.end_line < page.start_line
            || page.text.is_empty()
            || page.text.contains('\r')
        {
            return Err("S03_HOST_OPERATOR_READ_REVISIONS_OR_LINES_CHANGED");
        }
        accumulated = accumulated.saturating_add(page.text.len());
        if accumulated > 512 * 1024 {
            return Err("S03_HOST_OPERATOR_SKILL_OVERSIZED");
        }
        if index + 1 < pages.len() {
            if !page.has_more || page.next_start_line != page.end_line.checked_add(1) {
                return Err("S03_HOST_SKILL_PAGINATION_INVALID");
            }
            next_line = page
                .next_start_line
                .ok_or("S03_HOST_SKILL_PAGINATION_INVALID")?;
        } else if page.has_more || page.next_start_line.is_some() {
            return Err("S03_HOST_SKILL_INCOMPLETE");
        }
        parts.push(page.text.as_str());
    }
    let mut complete = parts.join("\n");
    if complete.len() > 512 * 1024 {
        return Err("S03_HOST_OPERATOR_SKILL_OVERSIZED");
    }
    // WebCodex's shared file_read_range strips the final LF from the last
    // returned line, even though resource_sha256 covers the *raw file bytes*.
    // Never accept an unverified approximation: allow exactly one terminal LF
    // only when the SHA-256 of the restored bytes matches the pinned resource.
    if digest(complete.as_bytes()) != *resource {
        if complete.len() == 512 * 1024 {
            return Err("S03_HOST_OPERATOR_SKILL_FULL_BYTES_SHA_MISMATCH");
        }
        complete.push('\n');
        if digest(complete.as_bytes()) != *resource {
            return Err("S03_HOST_OPERATOR_SKILL_FULL_BYTES_SHA_MISMATCH");
        }
    }
    Ok(complete)
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Verify the MODEL'S S03 output contract before the trusted Host ledger may
/// sign a semantic-stage receipt. ACP byte correspondence alone only proves
/// transport: it must never certify an arbitrary model string as a compliant
/// Topic/Opportunity execution.
///
/// The original S02 title and demand evidence still require an independent
/// upstream Host owner; this check is necessary but not sufficient for release.
pub(crate) fn validate_s03_model_output_contract(
    stage: HostModelEventKind,
    source_sha256: &str,
    complete_model_text: &str,
) -> Result<(), &'static str> {
    let parsed: serde_json::Value = serde_json::from_str(complete_model_text)
        .map_err(|_| "S03_HOST_MODEL_OUTPUT_NOT_STRICT_JSON")?;
    let body = parsed
        .as_object()
        .ok_or("S03_HOST_MODEL_OUTPUT_NOT_OBJECT")?;
    if body.get("source_sha256").and_then(|x| x.as_str()) != Some(source_sha256) {
        return Err("S03_HOST_MODEL_OUTPUT_SOURCE_SHA_MISMATCH");
    }
    if body.get("saved").and_then(|x| x.as_bool()) != Some(false)
        || body
            .get("host_auto_trigger_proven")
            .and_then(|x| x.as_bool())
            != Some(false)
        || body.get("published").and_then(|x| x.as_bool()) == Some(true)
        || body.get("draft_created").and_then(|x| x.as_bool()) == Some(true)
        || body
            .get("s04_human_selection_completed")
            .and_then(|x| x.as_bool())
            == Some(true)
    {
        return Err("S03_HOST_MODEL_OUTPUT_FALSE_PERSISTENCE_OR_AUTHORITY");
    }
    match stage {
        HostModelEventKind::S03TopicExecution => {
            if body
                .get("topic")
                .and_then(|x| x.as_str())
                .is_none_or(|x| x.trim().is_empty())
                || body.get("performance").and_then(|x| x.as_str()) != Some("UNKNOWN")
                || body.get("existing_match").and_then(|x| x.as_str()) != Some("UNCHECKED")
            {
                return Err("S03_HOST_TOPIC_OUTPUT_CONTRACT_INVALID");
            }
        }
        HostModelEventKind::S03OpportunityExecution => {
            if body.get("s04").and_then(|x| x.as_str()) != Some("HUMAN_SELECTION_PENDING")
                || body
                    .get("topic_thread_id")
                    .and_then(|x| x.as_str())
                    .is_none_or(|x| x.trim().is_empty())
            {
                return Err("S03_HOST_OPPORTUNITY_S04_OR_PARENT_INVALID");
            }
            let options = body
                .get("options")
                .and_then(|x| x.as_array())
                .ok_or("S03_HOST_OPPORTUNITY_OPTIONS_INVALID")?;
            if options.len() < 2 || options.len() > 16 {
                return Err("S03_HOST_OPPORTUNITY_OPTIONS_INVALID");
            }
            let approved_modes = [
                "A_DIRECT_SAME_TOPIC_MINIMAL_TITLE",
                "B_SAME_TOPIC_NEW_ANGLE",
                "C_SAME_TOPIC_NEW_ARTICLE_TYPE",
                "D_SAME_TOPIC_RUOSHUI_VALUE_UPGRADE",
                "E_CROSS_TOPIC_MECHANISM_TRANSFER",
            ];
            for (index, value) in options.iter().enumerate() {
                let option = value
                    .as_object()
                    .ok_or("S03_HOST_OPPORTUNITY_OPTION_INVALID")?;
                let mode = option
                    .get("mode")
                    .and_then(|x| x.as_str())
                    .ok_or("S03_HOST_OPPORTUNITY_MODE_INVALID")?;
                if !approved_modes.contains(&mode)
                    || option
                        .get("proposed_title")
                        .and_then(|x| x.as_str())
                        .is_none_or(|x| x.trim().is_empty())
                    || (mode != "E_CROSS_TOPIC_MECHANISM_TRANSFER"
                        && option
                            .get("source_topic_retained")
                            .and_then(|x| x.as_bool())
                            != Some(true))
                    || (mode == "E_CROSS_TOPIC_MECHANISM_TRANSFER"
                        && option
                            .get("reason")
                            .and_then(|x| x.as_str())
                            .is_none_or(|x| x.trim().is_empty()))
                {
                    return Err("S03_HOST_OPPORTUNITY_OPTION_INVALID");
                }
                if index == 0
                    && (mode != "A_DIRECT_SAME_TOPIC_MINIMAL_TITLE"
                        || option
                            .get("source_topic_retained")
                            .and_then(|x| x.as_bool())
                            != Some(true))
                {
                    return Err("S03_HOST_ORIGINAL_TOPIC_TITLE_NOT_FIRST");
                }
            }
        }
        HostModelEventKind::WechatVisualCompletion => {
            return Err("S03_HOST_STAGE_KIND_NOT_ADMITTED");
        }
    }
    Ok(())
}

/// Verifies only Host-supplied candidate intent and the bounded observed wire.
/// A real Host-owned intent registration producer is a separate required gate.
pub(crate) fn correlate_host_owned_s03_stage(
    intent: &HostOwnedS03StageIntent,
    wire: &VerifiedAcpTransport,
) -> Result<ServerObservedModelTerminal, &'static str> {
    if !matches!(
        intent.stage,
        HostModelEventKind::S03TopicExecution | HostModelEventKind::S03OpportunityExecution
    ) {
        return Err("S03_HOST_STAGE_KIND_NOT_ADMITTED");
    }
    if intent.scope != "RUOSHUI_VIRAL_REPLICATION_S03_ONLY" {
        return Err("S03_HOST_SCOPE_NOT_ADMITTED");
    }
    let stage_skill_name = match intent.stage {
        HostModelEventKind::S03TopicExecution => "ruoshui-topic-discovery",
        HostModelEventKind::S03OpportunityExecution => "ruoshui-content-opportunity-selection",
        HostModelEventKind::WechatVisualCompletion => {
            return Err("S03_HOST_STAGE_KIND_NOT_ADMITTED")
        }
    };
    if intent.installed_skill_name != stage_skill_name {
        return Err("S03_HOST_STAGE_SKILL_IDENTITY_MISMATCH");
    }
    match intent.stage {
        HostModelEventKind::S03TopicExecution => {
            if intent.expected_topic_binding_sha.is_some() {
                return Err("S03_HOST_TOPIC_CANONICAL_PARENT_BINDING_FORBIDDEN");
            }
        }
        HostModelEventKind::S03OpportunityExecution => {
            if intent
                .expected_topic_binding_sha
                .as_deref()
                .is_none_or(|binding| {
                    binding.len() != 40
                        || !binding
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                        || binding == intent.binding_sha.as_str()
                })
            {
                return Err("S03_HOST_OPPORTUNITY_CANONICAL_TOPIC_BINDING_UNVERIFIED");
            }
        }
        HostModelEventKind::WechatVisualCompletion => {
            return Err("S03_HOST_STAGE_KIND_NOT_ADMITTED");
        }
    }
    if !intent.activated_package_verified_by_host
        || !intent
            .installed_package_revision
            .starts_with("wc_skillpkg_")
        || intent.installed_package_revision.len() != 55
        || !intent
            .installed_package_revision
            .bytes()
            .skip(12)
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        || intent.exact_installed_skill_text.len() < 32
    {
        return Err("S03_HOST_ACTIVE_SKILL_PACKAGE_NOT_VERIFIED");
    }
    if intent.project != wire.project
        || intent.provider_id != wire.provider_id
        || intent.runner_instance_id != wire.runner_instance_id
        || wire.chunk_count == 0
        || wire.text_bytes == 0
        || wire.run_id.len() < 16
        || intent.host_action_ref.len() < 16
    {
        return Err("S03_HOST_RUNNER_OR_STAGE_IDENTITY_MISMATCH");
    }
    if !intent
        .exact_authorized_instruction
        .contains(&intent.exact_installed_skill_text)
        || digest(intent.exact_authorized_instruction.as_bytes()) != wire.prompt_sha256
    {
        return Err("S03_HOST_SKILL_BYTES_NOT_DELIVERED_ON_AUTHORIZED_INPUT");
    }
    let Some(text) = wire.complete_model_text.as_ref() else {
        return Err("S03_HOST_COMPLETE_MODEL_TERMINAL_UNAVAILABLE");
    };
    if text.is_empty()
        || text.len() as u64 != wire.text_bytes
        || digest(text.as_bytes()) != wire.model_text_sha256
    {
        return Err("S03_HOST_COMPLETE_MODEL_OUTPUT_DIGEST_MISMATCH");
    }
    match intent.stage {
        HostModelEventKind::S03TopicExecution => {
            if intent.topic_parent_receipt_ref.is_some()
                || intent.exact_topic_parent_output.is_some()
            {
                return Err("S03_HOST_TOPIC_PARENT_FORBIDDEN");
            }
        }
        HostModelEventKind::S03OpportunityExecution => {
            if intent
                .topic_parent_receipt_ref
                .as_deref()
                .is_none_or(|r| r.len() < 16)
                || intent.exact_topic_parent_output.as_deref().is_none_or(|o| {
                    o.is_empty() || !intent.exact_authorized_instruction.contains(o)
                })
            {
                return Err("S03_HOST_PARENT_TOPIC_BYTES_UNVERIFIED");
            }
        }
        HostModelEventKind::WechatVisualCompletion => {
            return Err("S03_HOST_STAGE_KIND_NOT_ADMITTED")
        }
    }
    validate_s03_model_output_contract(intent.stage, &intent.source_sha256, text)?;
    // The child's model-authored topic_thread_id must identify the *same*
    // signed parent Topic model run read and validated by the Server. A
    // plausible nonempty string must never cross this trust boundary.
    match intent.stage {
        HostModelEventKind::S03TopicExecution => {
            if intent.signed_topic_parent_model_run_id.is_some() {
                return Err("S03_HOST_TOPIC_PARENT_FORBIDDEN");
            }
        }
        HostModelEventKind::S03OpportunityExecution => {
            let expected = intent
                .signed_topic_parent_model_run_id
                .as_deref()
                .filter(|value| value.len() >= 16)
                .ok_or("S03_HOST_SIGNED_TOPIC_PARENT_RUN_ID_MISSING")?;
            if !intent.exact_authorized_instruction.contains(expected) {
                return Err("S03_HOST_SIGNED_TOPIC_PARENT_RUN_ID_NOT_IN_PROMPT");
            }
            let reported = serde_json::from_str::<serde_json::Value>(text)
                .map_err(|_| "S03_HOST_MODEL_OUTPUT_NOT_STRICT_JSON")?;
            if reported["topic_thread_id"].as_str() != Some(expected) {
                return Err("S03_HOST_SIGNED_TOPIC_PARENT_RUN_ID_MISMATCH");
            }
        }
        HostModelEventKind::WechatVisualCompletion => {
            return Err("S03_HOST_STAGE_KIND_NOT_ADMITTED");
        }
    }
    Ok(ServerObservedModelTerminal {
        kind: intent.stage,
        phase: "candidate".into(),
        project: intent.project.clone(),
        request_id: intent.request_id.clone(),
        binding_sha: intent.binding_sha.clone(),
        expected_topic_binding_sha: intent.expected_topic_binding_sha.clone(),
        source_sha256: intent.source_sha256.clone(),
        model_run_id: wire.run_id.clone(),
        host_action_ref: intent.host_action_ref.clone(),
        model_input_sha256: wire.prompt_sha256.clone(),
        model_output_sha256: wire.model_text_sha256.clone(),
        package_revision: Some(intent.installed_package_revision.clone()),
        package_activated: intent.activated_package_verified_by_host,
        parent_receipt_ref: intent.topic_parent_receipt_ref.clone(),
        runtime_id: None,
        trigger_origin: None,
        new_chat_trigger_id: None,
        s04_human_gate: (intent.stage == HostModelEventKind::S03OpportunityExecution)
            .then(|| "PENDING_USER_CONFIRMATION".into()),
    })
}

/// A signed parent receipt must authenticate the *exact* Topic output bytes
/// that were placed in the Opportunity input. A parent ref or correct MAC
/// alone is not an equality proof for the child's actual prompt.
pub(crate) fn validate_signed_topic_parent_digest(
    intent: &HostOwnedS03StageIntent,
    parent_signed_output_sha256: Option<&str>,
) -> Result<(), &'static str> {
    match intent.stage {
        HostModelEventKind::S03TopicExecution => {
            if parent_signed_output_sha256.is_some() {
                return Err("S03_HOST_TOPIC_PARENT_FORBIDDEN");
            }
        }
        HostModelEventKind::S03OpportunityExecution => {
            let Some(output) = intent.exact_topic_parent_output.as_deref() else {
                return Err("S03_HOST_PARENT_TOPIC_BYTES_UNVERIFIED");
            };
            if parent_signed_output_sha256 != Some(digest(output.as_bytes()).as_str()) {
                return Err("S03_HOST_SIGNED_TOPIC_PARENT_OUTPUT_MISMATCH");
            }
        }
        HostModelEventKind::WechatVisualCompletion => {
            return Err("S03_HOST_STAGE_KIND_NOT_ADMITTED");
        }
    }
    Ok(())
}

/// Git's SHA-1 object identity of the *exact* source-locked Skill bytes.
/// This is strictly a byte-identity check; an authenticated Canonical owner
/// must independently attest which Git blob is authorized for this stage.
/// SHA-1 is required for compatibility with the legacy Git blob ID format,
/// NOT as a replacement for the SHA-256 of the installed active package.
pub(crate) fn verify_canonical_skill_git_blob(
    installed_skill_bytes: &str,
    expected_canonical_git_blob: &str,
) -> Result<(), &'static str> {
    if expected_canonical_git_blob.len() != 40
        || !expected_canonical_git_blob
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("S03_HOST_CANONICAL_SKILL_BLOB_INVALID");
    }
    let bytes = installed_skill_bytes.as_bytes();
    let mut hasher = Sha1::new();
    hasher.update(format!("blob {}\0", bytes.len()).as_bytes());
    hasher.update(bytes);
    let actual = hasher.finalize();
    let actual_hex = actual
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if actual_hex != expected_canonical_git_blob {
        return Err("S03_HOST_CANONICAL_SKILL_BLOB_MISMATCH");
    }
    Ok(())
}

/// Compare the authenticated Topic receipt's Canonical Git Blob binding
/// against the *Topic* Skill binding, not the current Opportunity binding.
/// PR #420 independently pins distinct Skill blobs for these two stages.
pub(crate) fn verify_distinct_signed_topic_binding(
    expected_topic_sha: &str,
    actual_signed_topic_sha: &str,
    opportunity_sha: &str,
) -> Result<(), &'static str> {
    let valid = |s: &str| {
        s.len() == 40
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    if !valid(expected_topic_sha)
        || !valid(opportunity_sha)
        || expected_topic_sha == opportunity_sha
    {
        return Err("S03_HOST_PARENT_TOPIC_BINDING_INVALID");
    }
    if actual_signed_topic_sha != expected_topic_sha {
        return Err("S03_HOST_SIGNED_TOPIC_PARENT_BINDING_MISMATCH");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (HostOwnedS03StageIntent, VerifiedAcpTransport) {
        let skill = "# Topic Discovery\nsource-bound-context\n".repeat(3);
        let instruction = format!("Host authorized full Skill:\n{skill}\nExact source context.");
        let output = format!(
            "{{\"source_sha256\":\"{}\",\"topic\":\"fixture\",\"performance\":\"UNKNOWN\",\"existing_match\":\"UNCHECKED\",\"saved\":false,\"host_auto_trigger_proven\":false}}",
            "b".repeat(64)
        );
        let intent = HostOwnedS03StageIntent {
            stage: HostModelEventKind::S03TopicExecution,
            scope: "RUOSHUI_VIRAL_REPLICATION_S03_ONLY".into(),
            installed_skill_name: "ruoshui-topic-discovery".into(),
            request_id: "RPC-S03-HOST-BOUNDARY-FIXTURE".into(),
            binding_sha: "a".repeat(40),
            expected_topic_binding_sha: None,
            source_sha256: "b".repeat(64),
            project: "agent:ruoshui-independent-canary-20261015:fixture".into(),
            provider_id: "codex".into(),
            runner_instance_id: "runner-fixture-0001".into(),
            host_action_ref: "host-action-fixture-0001".into(),
            installed_package_revision: format!("wc_skillpkg_{}", "A".repeat(43)),
            activated_package_verified_by_host: true,
            exact_installed_skill_text: skill,
            exact_authorized_instruction: instruction.clone(),
            topic_parent_receipt_ref: None,
            exact_topic_parent_output: None,
            signed_topic_parent_model_run_id: None,
        };
        let observed = VerifiedAcpTransport {
            run_id: "wc_agent_run_fixture_0001".into(),
            project: intent.project.clone(),
            provider_id: intent.provider_id.clone(),
            runner_instance_id: intent.runner_instance_id.clone(),
            prompt_sha256: digest(instruction.as_bytes()),
            model_text_sha256: digest(output.as_bytes()),
            chunk_count: 3,
            text_bytes: output.len() as u64,
            complete_model_text: Some(output),
        };
        (intent, observed)
    }
    #[test]
    fn approved_byte_correspondence_is_candidate_only() {
        let (intent, wire) = fixture();
        let event = correlate_host_owned_s03_stage(&intent, &wire).unwrap();
        assert_eq!(event.phase, "candidate");
        assert_eq!(event.model_input_sha256, wire.prompt_sha256);
        assert!(event.runtime_id.is_none());
        assert!(event.new_chat_trigger_id.is_none());
    }
    #[test]
    fn forged_skill_or_mutated_prompt_fails_closed() {
        let (mut intent, wire) = fixture();
        intent.exact_installed_skill_text = "wrong skill material".repeat(3);
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_SKILL_BYTES_NOT_DELIVERED_ON_AUTHORIZED_INPUT"
        );
        let (mut intent, wire) = fixture();
        intent
            .exact_authorized_instruction
            .push_str("model claims S03");
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_SKILL_BYTES_NOT_DELIVERED_ON_AUTHORIZED_INPUT"
        );
    }
    #[test]
    fn missing_activated_skill_and_foreign_runner_fail_closed() {
        let (mut intent, wire) = fixture();
        intent.activated_package_verified_by_host = false;
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_ACTIVE_SKILL_PACKAGE_NOT_VERIFIED"
        );
        intent.activated_package_verified_by_host = true;
        intent.runner_instance_id = "foreign-runner-0001".into();
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_RUNNER_OR_STAGE_IDENTITY_MISMATCH"
        );
    }
    #[test]
    fn missing_or_corrupted_complete_terminal_fails_closed() {
        let (intent, mut wire) = fixture();
        wire.complete_model_text = None;
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_COMPLETE_MODEL_TERMINAL_UNAVAILABLE"
        );
        wire.complete_model_text = Some("tampered".into());
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_COMPLETE_MODEL_OUTPUT_DIGEST_MISMATCH"
        );
    }
    #[test]
    fn canonical_topic_binding_is_pinned_before_model_dispatch() {
        let (mut intent, wire) = fixture();
        intent.expected_topic_binding_sha = Some("c".repeat(40));
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_TOPIC_CANONICAL_PARENT_BINDING_FORBIDDEN"
        );
        let (mut intent, wire) = fixture();
        intent.stage = HostModelEventKind::S03OpportunityExecution;
        intent.installed_skill_name = "ruoshui-content-opportunity-selection".into();
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_OPPORTUNITY_CANONICAL_TOPIC_BINDING_UNVERIFIED"
        );
        intent.expected_topic_binding_sha = Some(intent.binding_sha.clone());
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_OPPORTUNITY_CANONICAL_TOPIC_BINDING_UNVERIFIED"
        );
        intent.expected_topic_binding_sha = Some("c".repeat(40));
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_PARENT_TOPIC_BYTES_UNVERIFIED"
        );
    }

    #[test]
    fn dependent_opportunity_requires_parent_and_human_hold() {
        let (mut intent, mut wire) = fixture();
        intent.stage = HostModelEventKind::S03OpportunityExecution;
        intent.installed_skill_name = "ruoshui-content-opportunity-selection".into();
        intent.expected_topic_binding_sha = Some("c".repeat(40));
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_PARENT_TOPIC_BYTES_UNVERIFIED"
        );
        let output = format!(
            "{{\"source_sha256\":\"{}\",\"topic_thread_id\":\"topic-thread-fixture\",\"options\":[{{\"mode\":\"A_DIRECT_SAME_TOPIC_MINIMAL_TITLE\",\"source_topic_retained\":true,\"proposed_title\":\"原题最小改动\"}},{{\"mode\":\"B_SAME_TOPIC_NEW_ANGLE\",\"source_topic_retained\":true,\"proposed_title\":\"同题新角度\"}}],\"s04\":\"HUMAN_SELECTION_PENDING\",\"saved\":false,\"host_auto_trigger_proven\":false}}",
            "b".repeat(64)
        );
        wire.model_text_sha256 = digest(output.as_bytes());
        wire.text_bytes = output.len() as u64;
        wire.complete_model_text = Some(output);
        intent.topic_parent_receipt_ref = Some("authenticated-parent-receipt".into());
        intent.exact_topic_parent_output = Some("exact topic output".into());
        intent.signed_topic_parent_model_run_id = Some("topic-thread-fixture".into());
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_PARENT_TOPIC_BYTES_UNVERIFIED"
        );
        intent
            .exact_authorized_instruction
            .push_str("exact topic output");
        intent
            .exact_authorized_instruction
            .push_str("\nEXACT SIGNED PARENT TOPIC MODEL RUN ID: topic-thread-fixture");
        wire.prompt_sha256 = digest(intent.exact_authorized_instruction.as_bytes());
        let event = correlate_host_owned_s03_stage(&intent, &wire).unwrap();
        assert_eq!(
            event.s04_human_gate.as_deref(),
            Some("PENDING_USER_CONFIRMATION")
        );
        assert!(event.runtime_id.is_none());
    }
    #[test]
    fn opportunity_parent_model_run_id_must_match_actual_signed_claim() {
        let (mut intent, mut wire) = fixture();
        intent.stage = HostModelEventKind::S03OpportunityExecution;
        intent.installed_skill_name = "ruoshui-content-opportunity-selection".into();
        intent.expected_topic_binding_sha = Some("c".repeat(40));
        intent.topic_parent_receipt_ref = Some("real-parent-receipt-0001".into());
        intent.exact_topic_parent_output = Some("exact topic output".into());
        intent.signed_topic_parent_model_run_id = Some("verified-parent-model-run-0001".into());
        intent
            .exact_authorized_instruction
            .push_str("\nexact topic output\nverified-parent-model-run-0001");
        let output = format!(
            "{{\"source_sha256\":\"{}\",\"topic_thread_id\":\"unrelated-parent-model-run-0002\",\"options\":[{{\"mode\":\"A_DIRECT_SAME_TOPIC_MINIMAL_TITLE\",\"source_topic_retained\":true,\"proposed_title\":\"原题\"}},{{\"mode\":\"B_SAME_TOPIC_NEW_ANGLE\",\"source_topic_retained\":true,\"proposed_title\":\"同题新角度\"}}],\"s04\":\"HUMAN_SELECTION_PENDING\",\"saved\":false,\"host_auto_trigger_proven\":false}}",
            "b".repeat(64)
        );
        wire.prompt_sha256 = digest(intent.exact_authorized_instruction.as_bytes());
        wire.model_text_sha256 = digest(output.as_bytes());
        wire.text_bytes = output.len() as u64;
        wire.complete_model_text = Some(output);
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_SIGNED_TOPIC_PARENT_RUN_ID_MISMATCH"
        );
        intent.signed_topic_parent_model_run_id = None;
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_SIGNED_TOPIC_PARENT_RUN_ID_MISSING"
        );
    }
    #[test]
    fn scope_or_stage_skill_mismatch_is_not_signable() {
        let (mut intent, wire) = fixture();
        intent.scope = "MARKET_CONTENT".into();
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_SCOPE_NOT_ADMITTED"
        );
        intent.scope = "RUOSHUI_VIRAL_REPLICATION_S03_ONLY".into();
        intent.installed_skill_name = "ruoshui-content-opportunity-selection".into();
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_STAGE_SKILL_IDENTITY_MISMATCH"
        );
    }

    #[test]
    fn opportunity_parent_sha_must_match_authenticated_raw_topic_bytes() {
        let (mut intent, _) = fixture();
        intent.stage = HostModelEventKind::S03OpportunityExecution;
        intent.installed_skill_name = "ruoshui-content-opportunity-selection".into();
        intent.expected_topic_binding_sha = Some("c".repeat(40));
        intent.topic_parent_receipt_ref = Some("real-parent-receipt-0001".into());
        intent.exact_topic_parent_output = Some("exact original Topic output".into());
        assert_eq!(
            validate_signed_topic_parent_digest(&intent, Some(&"f".repeat(64))).unwrap_err(),
            "S03_HOST_SIGNED_TOPIC_PARENT_OUTPUT_MISMATCH"
        );
        let sha = digest(b"exact original Topic output");
        assert!(validate_signed_topic_parent_digest(&intent, Some(&sha)).is_ok());
    }
    fn skill_pages_fixture() -> (Vec<HostOperatorSkillReadPage>, String) {
        let a = "# Topic Skill\nFirst paragraph".to_string();
        let b = "Second paragraph\nFinal line".to_string();
        let whole = format!("{a}\n{b}");
        let sha = digest(whole.as_bytes());
        let package = format!("wc_skillpkg_{}", "A".repeat(43));
        let first = HostOperatorSkillReadPage {
            skill_name: "ruoshui-topic-discovery".into(),
            source_scope: "runner".into(),
            trust: "operator_installed_guidance".into(),
            package_revision: package.clone(),
            definition_revision: sha.clone(),
            resource_sha256: sha.clone(),
            start_line: 1,
            end_line: 2,
            has_more: true,
            next_start_line: Some(3),
            text: a,
        };
        let second = HostOperatorSkillReadPage {
            start_line: 3,
            end_line: 4,
            has_more: false,
            next_start_line: None,
            text: b,
            ..first.clone()
        };
        (vec![first, second], whole)
    }
    #[test]
    fn exact_managed_skill_pages_reconstruct_and_sha_verify() {
        let (pages, body) = skill_pages_fixture();
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &pages[0].package_revision
            )
            .unwrap(),
            body
        );
    }
    #[test]
    fn configured_or_project_skill_is_not_operator_managed() {
        let (mut pages, _) = skill_pages_fixture();
        pages[0].trust = "project_content".into();
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &pages[0].package_revision
            )
            .unwrap_err(),
            "S03_HOST_OPERATOR_READ_REVISIONS_OR_LINES_CHANGED"
        );
    }
    #[test]
    fn inactive_or_revision_swapped_package_is_denied() {
        let (mut pages, _) = skill_pages_fixture();
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &format!("wc_skillpkg_{}", "B".repeat(43))
            )
            .unwrap_err(),
            "S03_HOST_OPERATOR_ACTIVE_PACKAGE_OR_SHA_INVALID"
        );
        pages[1].definition_revision = "c".repeat(64);
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &pages[0].package_revision
            )
            .unwrap_err(),
            "S03_HOST_OPERATOR_READ_REVISIONS_OR_LINES_CHANGED"
        );
    }
    #[test]
    fn swapped_or_missing_page_and_tampered_skill_bytes_fail_closed() {
        let (mut pages, _) = skill_pages_fixture();
        pages[1]
            .text
            .push_str("\nmodel pretended it read the skill");
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &pages[0].package_revision
            )
            .unwrap_err(),
            "S03_HOST_OPERATOR_SKILL_FULL_BYTES_SHA_MISMATCH"
        );
        let (mut pages, _) = skill_pages_fixture();
        pages[0].next_start_line = Some(5);
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &pages[0].package_revision
            )
            .unwrap_err(),
            "S03_HOST_SKILL_PAGINATION_INVALID"
        );
        let (mut pages, _) = skill_pages_fixture();
        pages.pop();
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &pages[0].package_revision
            )
            .unwrap_err(),
            "S03_HOST_SKILL_INCOMPLETE"
        );
    }
    #[test]
    fn actual_runner_line_reader_trailing_lf_requires_sha_pinned_restore() {
        let (mut pages, original_without_final_lf) = skill_pages_fixture();
        // The real reader returns page.text without the original terminal LF,
        // while the sha256 field still authenticates the raw file with that LF.
        let original_raw = format!("{original_without_final_lf}\n");
        let original_sha = digest(original_raw.as_bytes());
        for page in &mut pages {
            page.definition_revision = original_sha.clone();
            page.resource_sha256 = original_sha.clone();
        }
        let exact = validate_full_active_operator_skill_read(
            &pages,
            "ruoshui-topic-discovery",
            &pages[0].package_revision,
        )
        .unwrap();
        assert_eq!(exact, original_raw);
        assert_eq!(digest(exact.as_bytes()), original_sha);
    }

    #[test]
    fn terminal_lf_recovery_does_not_permit_modified_skill_bytes() {
        let (mut pages, original_without_final_lf) = skill_pages_fixture();
        let expected_sha = digest(format!("{original_without_final_lf}\n").as_bytes());
        for page in &mut pages {
            page.definition_revision = expected_sha.clone();
            page.resource_sha256 = expected_sha.clone();
        }
        pages[1].text.push_str("\nunauthorized addition");
        assert_eq!(
            validate_full_active_operator_skill_read(
                &pages,
                "ruoshui-topic-discovery",
                &pages[0].package_revision,
            )
            .unwrap_err(),
            "S03_HOST_OPERATOR_SKILL_FULL_BYTES_SHA_MISMATCH"
        );
    }

    #[test]
    fn authentic_git_blob_matches_bytes_and_trailing_lf_exactly() {
        // git hash-object --stdin of "hello\n" is the published Git SHA-1 below.
        let git_blob = "ce013625030ba8dba906f756967f9e9ca394464a";
        assert!(verify_canonical_skill_git_blob("hello\n", git_blob).is_ok());
        assert_eq!(
            verify_canonical_skill_git_blob("hello", git_blob).unwrap_err(),
            "S03_HOST_CANONICAL_SKILL_BLOB_MISMATCH"
        );
        assert_eq!(
            verify_canonical_skill_git_blob("Hello\n", git_blob).unwrap_err(),
            "S03_HOST_CANONICAL_SKILL_BLOB_MISMATCH"
        );
        assert_eq!(
            verify_canonical_skill_git_blob("hello\n", &"a".repeat(40)).unwrap_err(),
            "S03_HOST_CANONICAL_SKILL_BLOB_MISMATCH"
        );
        assert_eq!(
            verify_canonical_skill_git_blob("hello\n", "not-a-git-sha").unwrap_err(),
            "S03_HOST_CANONICAL_SKILL_BLOB_INVALID"
        );
    }

    #[test]
    fn signed_semantics_reject_non_json_and_wrong_source() {
        let (intent, mut wire) = fixture();
        wire.complete_model_text = Some("not-json".into());
        wire.model_text_sha256 = digest(b"not-json");
        wire.text_bytes = 8;
        assert_eq!(
            correlate_host_owned_s03_stage(&intent, &wire).unwrap_err(),
            "S03_HOST_MODEL_OUTPUT_NOT_STRICT_JSON"
        );
        let text = r#"{"source_sha256":"wrong","topic":"fake","performance":"UNKNOWN","existing_match":"UNCHECKED","saved":false,"host_auto_trigger_proven":false}"#;
        assert_eq!(
            validate_s03_model_output_contract(intent.stage, &intent.source_sha256, text)
                .unwrap_err(),
            "S03_HOST_MODEL_OUTPUT_SOURCE_SHA_MISMATCH"
        );
    }

    #[test]
    fn signed_semantics_reject_self_proclaimed_save_and_auto_dispatch() {
        let (intent, wire) = fixture();
        let ok: serde_json::Value =
            serde_json::from_str(wire.complete_model_text.as_deref().unwrap()).unwrap();
        for (field, value) in [
            ("saved", true),
            ("host_auto_trigger_proven", true),
            ("published", true),
            ("draft_created", true),
            ("s04_human_selection_completed", true),
        ] {
            let mut copy = ok.clone();
            copy[field] = serde_json::json!(value);
            assert_eq!(
                validate_s03_model_output_contract(
                    intent.stage,
                    &intent.source_sha256,
                    &copy.to_string()
                )
                .unwrap_err(),
                "S03_HOST_MODEL_OUTPUT_FALSE_PERSISTENCE_OR_AUTHORITY"
            );
        }
    }

    #[test]
    fn signed_opportunity_requires_original_minimal_title_first_and_s04_hold() {
        let (intent, _) = fixture();
        let base = serde_json::json!({
            "source_sha256": intent.source_sha256,
            "topic_thread_id": "topic-thread-fixture",
            "s04": "HUMAN_SELECTION_PENDING",
            "saved": false,
            "host_auto_trigger_proven": false,
            "options": [
                {"mode":"A_DIRECT_SAME_TOPIC_MINIMAL_TITLE","source_topic_retained":true,"proposed_title":"原题微调"},
                {"mode":"B_SAME_TOPIC_NEW_ANGLE","source_topic_retained":true,"proposed_title":"同题角度"}
            ]
        });
        let stage = HostModelEventKind::S03OpportunityExecution;
        assert!(validate_s03_model_output_contract(
            stage,
            &intent.source_sha256,
            &base.to_string()
        )
        .is_ok());
        let mut swapped = base.clone();
        swapped["options"].as_array_mut().unwrap().swap(0, 1);
        assert_eq!(
            validate_s03_model_output_contract(stage, &intent.source_sha256, &swapped.to_string())
                .unwrap_err(),
            "S03_HOST_ORIGINAL_TOPIC_TITLE_NOT_FIRST"
        );
        let mut selected = base.clone();
        selected["s04"] = serde_json::json!("HUMAN_SELECTED");
        assert_eq!(
            validate_s03_model_output_contract(stage, &intent.source_sha256, &selected.to_string())
                .unwrap_err(),
            "S03_HOST_OPPORTUNITY_S04_OR_PARENT_INVALID"
        );
        let mut fake_same_topic = base;
        fake_same_topic["options"][1]["source_topic_retained"] = serde_json::json!(false);
        assert_eq!(
            validate_s03_model_output_contract(
                stage,
                &intent.source_sha256,
                &fake_same_topic.to_string()
            )
            .unwrap_err(),
            "S03_HOST_OPPORTUNITY_OPTION_INVALID"
        );
    }

    #[test]
    fn signed_topic_and_opportunity_bind_distinct_canonical_git_blobs() {
        let topic = "b".repeat(40);
        let opportunity = "a".repeat(40);
        assert!(verify_distinct_signed_topic_binding(&topic, &topic, &opportunity).is_ok());
        assert_eq!(
            verify_distinct_signed_topic_binding(&topic, &opportunity, &opportunity).unwrap_err(),
            "S03_HOST_SIGNED_TOPIC_PARENT_BINDING_MISMATCH"
        );
        assert_eq!(
            verify_distinct_signed_topic_binding(&opportunity, &opportunity, &opportunity)
                .unwrap_err(),
            "S03_HOST_PARENT_TOPIC_BINDING_INVALID"
        );
        assert_eq!(
            verify_distinct_signed_topic_binding("f_bad_sha", &topic, &opportunity).unwrap_err(),
            "S03_HOST_PARENT_TOPIC_BINDING_INVALID"
        );
    }
}
