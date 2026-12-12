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
#[cfg(test)]
pub(super) fn ruoshui_comment_form_input_required(state: &str, preview_id: &str) -> Option<Value> {
    let lower_hex = |value: &str, len: usize| {
        value.len() == len
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    };
    if !lower_hex(state, 64) || !lower_hex(preview_id, 32) {
        return None;
    }
    Some(json!({
        "resultType": "input_required",
        "requestState": state,
        "inputRequests": {
            "confirm_comment": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": format!(
                        "核对聊天中已经预览的飞书文档和评论内容，预览编号：{}。是否确认提交这条评论？",
                        preview_id
                    ),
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
