use serde::Deserialize;
use serde_json::{json, Value};

pub(super) const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
pub(super) const MCP_CHATGPT_PROTOCOL_VERSION: &str = "2025-11-25";
pub(super) const MCP_STATELESS_PROTOCOL_VERSION: &str = "2026-07-28";
pub(super) const MCP_SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    MCP_STATELESS_PROTOCOL_VERSION,
    MCP_CHATGPT_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION,
];
/// Single source of truth for the JSON-RPC methods advertised by `GET /mcp`.
/// Must match the facade router; pinned by `mcp_info_advertised_methods_match_dispatch`.
pub(super) const MCP_INFO_METHODS: &[&str] = &[
    "server/discover",
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "notifications/initialized",
];

#[derive(Debug, Deserialize)]
pub(super) struct JsonRpcRequest {
    #[serde(default)]
    pub(super) jsonrpc: Option<String>,
    pub(super) method: String,
    #[serde(default)]
    pub(super) params: Value,
    #[serde(default)]
    pub(super) id: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum McpProtocolEra {
    Legacy,
    Stateless2026,
}

pub(super) fn request_protocol_version(params: &Value) -> Option<&str> {
    params
        .get("_meta")
        .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str)
}

pub(super) fn request_client_capabilities(params: &Value) -> Option<&Value> {
    params
        .get("_meta")
        .and_then(|meta| meta.get("io.modelcontextprotocol/clientCapabilities"))
}

/// A client *advertisement* for OpenAI form MRTR, not a user-action receipt.
///
/// ChatGPT may send a 2026-07-28 stateless request without form support;
/// older 2025-11-25 connections require a different explicit legacy flow.
/// An OAuth principal, MCP transport or `inputResponses` alone MUST NOT be
/// relabeled as independently verified user intent.
pub(super) fn ruoshui_openai_form_mrtr_advertised(params: &Value) -> bool {
    if request_protocol_version(params) != Some(MCP_STATELESS_PROTOCOL_VERSION) {
        return false;
    }
    let Some(caps) = request_client_capabilities(params) else {
        return false;
    };
    caps.pointer("/elicitation/form")
        .is_some_and(Value::is_object)
        && caps
            .pointer("/extensions/openai~1elicitation/form")
            .is_some_and(Value::is_object)
}

/// Structural decoding only: client-supplied inputResponses are NOT trusted.
///
/// This helper never grants permission or releases any Host action. A real
/// Host implementation must bind a cryptographically unguessable requestState
/// to the authenticated caller, same resolved binding/preview/Runtime/target,
/// exact one-time nonce, TTL, and currently granted user permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RuoshuiFormResponseShape {
    Missing,
    DeclinedOrCancelled,
    AcceptedUnverified,
    Invalid,
}

pub(super) fn ruoshui_form_response_shape(
    params: &Value,
    response_key: &str,
) -> RuoshuiFormResponseShape {
    let Some(responses) = params.get("inputResponses") else {
        return RuoshuiFormResponseShape::Missing;
    };
    let Some(responses) = responses.as_object() else {
        return RuoshuiFormResponseShape::Invalid;
    };
    if responses.len() != 1 || response_key.is_empty() {
        return RuoshuiFormResponseShape::Invalid;
    }
    let Some(answer) = responses.get(response_key).and_then(Value::as_object) else {
        return RuoshuiFormResponseShape::Invalid;
    };
    let state = params.get("requestState").and_then(Value::as_str);
    if !state.is_some_and(|s| !s.is_empty() && s.len() <= 2048) {
        return RuoshuiFormResponseShape::Invalid;
    }
    match answer.get("action").and_then(Value::as_str) {
        Some("decline" | "cancel") if answer.len() == 1 => {
            RuoshuiFormResponseShape::DeclinedOrCancelled
        }
        Some("accept")
            if answer.len() == 2
                && answer
                    .get("content")
                    .and_then(Value::as_object)
                    .is_some_and(|content| {
                        content.len() == 1 && content.get("confirm") == Some(&Value::Bool(true))
                    }) =>
        {
            // This is only schema-valid client input. Nothing is authorized.
            RuoshuiFormResponseShape::AcceptedUnverified
        }
        _ => RuoshuiFormResponseShape::Invalid,
    }
}

/// Construct the *shape* of a compliant OpenAI MCP 2026 MRTR form request.
///
/// The opaque requestState MUST already have been minted by the trusted Host
/// against an independently verified exact comment preview, current SEALED
/// Runtime and authenticated principal. Never call this with model-created
/// data or count it as independently verified user approval.
/// Exact schema of the **private** existing Python Owner preview readback.
/// Deserialization validates shape but DOES NOT attest its transport origin.
/// Do not promote this fixture to a model-callable API or production authority.
#[cfg(test)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuoshuiCommentOwnerPreviewReadback {
    state: String,
    preview_id: String,
    document_token: String,
    comment_text: String,
    comment_sha256: String,
    target_scope_sha256: String,
    expires_at_unix: u64,
    identity_authority_verified: bool,
    runtime_tool_admitted: bool,
    approval_granted: bool,
    external_write_performed: bool,
}

/// Source-only form fixture. A future **private, authenticated** Host→Owner
/// readback must supply this value; model arguments are never that readback.
/// This only produces display content and NEVER authorizes a Feishu POST.
#[cfg(test)]
pub(super) fn ruoshui_comment_form_input_required(
    state: &str,
    owner_readback: &Value,
    now_unix: u64,
) -> Option<Value> {
    use sha2::{Digest, Sha256};
    let lower_hex = |value: &str, len: usize| {
        value.len() == len
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    };
    let p: RuoshuiCommentOwnerPreviewReadback =
        serde_json::from_value(owner_readback.clone()).ok()?;
    if !lower_hex(state, 64)
        || p.state != "PREPARED_PREVIEW_HOST_READBACK_ONLY"
        || !lower_hex(&p.preview_id, 32)
        || !(8..=128).contains(&p.document_token.len())
        || !p
            .document_token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        || p.comment_text.trim().is_empty()
        || p.comment_text.chars().count() > 3000
        || p.comment_text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        || !lower_hex(&p.comment_sha256, 64)
        || !lower_hex(&p.target_scope_sha256, 64)
        || p.expires_at_unix <= now_unix
        || p.expires_at_unix - now_unix > 900
        || p.identity_authority_verified
        || p.runtime_tool_admitted
        || p.approval_granted
        || p.external_write_performed
    {
        return None;
    }
    let body_digest = format!("{:x}", Sha256::digest(p.comment_text.as_bytes()));
    if p.comment_sha256 != body_digest {
        return None;
    }
    let mut target = Sha256::new();
    target.update(b"ruoshui:feishu:docx-comment\0");
    target.update(p.document_token.as_bytes());
    target.update(b"\0");
    target.update(p.comment_sha256.as_bytes());
    target.update(b"\0");
    target.update(p.preview_id.as_bytes());
    if p.target_scope_sha256 != format!("{:x}", target.finalize()) {
        return None;
    }
    // Never show Owner approval_code. Confirm what the Owner actually stored,
    // not an excerpt or a body re-entered in untrusted model arguments.
    let message = format!(
        "请核对飞书文档及将要发送的完整评论：\n文档 Token：{}\n评论正文：\n{}\n预览编号：{}\n目标指纹：{}\n是否确认这条原始评论？",
        p.document_token, p.comment_text, p.preview_id, p.target_scope_sha256
    );
    Some(json!({
        "resultType": "input_required",
        "requestState": state,
        "inputRequests": {
            "confirm_comment": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": message,
                    "requestedSchema": {"type": "object", "properties": {}},
                    "_meta": {
                        "openai/elicitation": {
                            "requestedSchema": {
                                "type": "object",
                                "properties": {
                                    "confirm": {
                                        "type": "boolean",
                                        "title": "我已核对并同意提交这条评论"
                                    }
                                },
                                "required": ["confirm"]
                            }
                        }
                    }
                }
            }
        }
    }))
}

pub(super) fn request_client_info_is_valid(params: &Value) -> bool {
    let Some(meta) = params.get("_meta").and_then(Value::as_object) else {
        return true;
    };
    let Some(client_info) = meta.get("io.modelcontextprotocol/clientInfo") else {
        return true;
    };
    let Some(client_info) = client_info.as_object() else {
        return false;
    };
    client_info.get("name").is_some_and(Value::is_string)
        && client_info.get("version").is_some_and(Value::is_string)
}

#[cfg(test)]
pub(super) fn inferred_protocol_era(request: &JsonRpcRequest) -> McpProtocolEra {
    if request_protocol_version(&request.params) == Some(MCP_STATELESS_PROTOCOL_VERSION) {
        McpProtocolEra::Stateless2026
    } else {
        McpProtocolEra::Legacy
    }
}

pub(super) fn legacy_initialize_protocol_version(params: &Value) -> &'static str {
    match params.get("protocolVersion").and_then(Value::as_str) {
        Some(MCP_CHATGPT_PROTOCOL_VERSION) => MCP_CHATGPT_PROTOCOL_VERSION,
        Some(MCP_PROTOCOL_VERSION) => MCP_PROTOCOL_VERSION,
        _ => MCP_PROTOCOL_VERSION,
    }
}

pub(super) fn server_discover_payload(capabilities: Value) -> Value {
    json!({
        "resultType": "complete",
        "ttlMs": 0,
        "cacheScope": "private",
        "supportedVersions": [
            MCP_STATELESS_PROTOCOL_VERSION,
            MCP_CHATGPT_PROTOCOL_VERSION,
            MCP_PROTOCOL_VERSION
        ],
        "capabilities": capabilities,
        "_meta": {
            "io.modelcontextprotocol/serverInfo": {
                "name": "webcodex",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

pub(super) fn legacy_initialize_payload(params: &Value) -> Value {
    json!({
        "protocolVersion": legacy_initialize_protocol_version(params),
        "capabilities": {
            "tools": {
                "listChanged": false
            },
            "resources": {"subscribe": false,"listChanged": false}
        },
        "serverInfo": {
            "name": "webcodex",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

pub(super) fn era_label(protocol_era: McpProtocolEra) -> &'static str {
    match protocol_era {
        McpProtocolEra::Legacy => "legacy",
        McpProtocolEra::Stateless2026 => "stateless_2026",
    }
}
