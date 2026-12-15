//! Strict Runner-side fail-closed admission for the fixed Ruoshui WeChat
//! multi-tab archiver. This is intentionally a separate independently tested
//! gate, not an alias for the Server's pregrant checks.
//!
//! The typed relay is non-executable metadata. The actual authority would
//! require a Runner-verified current SEALED Runtime and a protected Host
//! receipt, then independent Windows Owner validation. Neither is admitted.
//!
//! No model argument, MCP JSON-RPC id, Native provider callback, or OAuth
//! identity can disable this gate.

use webcodex_core::plugin::WechatFixedCommandRelay;

pub(super) const BLOCKED_CODE: &str = "wechat_fixed_archive_host_attestation_not_admitted";
pub(super) const BLOCKED_MESSAGE: &str =
    "Fixed WeChat archive requires a Runner-verified Host receipt; nothing was dispatched";

pub(super) fn reject_before_native(
    provider_id: &str,
    tool_name: &str,
    relay: Option<&WechatFixedCommandRelay>,
) -> bool {
    // No other Plugin tool may smuggle protected metadata.
    relay.is_some()
        || (provider_id == "ruoshui-source-acquisition"
            && tool_name == "archive_open_wechat_articles")
}

#[cfg(test)]
mod tests {
    use super::*;
    use webcodex_core::plugin::{validate_request, PluginGatewayRequest, PluginProjectTarget,
        PluginSchemaObservation};
    use serde_json::{json, Value};

    fn relay() -> WechatFixedCommandRelay {
        WechatFixedCommandRelay {
            grant_id: format!("wc_rswg_{}", "a".repeat(32)),
            stable_key: "b".repeat(64),
            request_fingerprint: "c".repeat(64),
            project_id: "exact-project".into(),
            root_fingerprint: "d".repeat(64),
            provider_instance_id: "provider-v1".into(),
        }
    }

    fn request(provider: &str, tool: &str, internal: Option<WechatFixedCommandRelay>)
        -> PluginGatewayRequest
    {
        PluginGatewayRequest::ToolsCall {
            provider_id: provider.into(),
            provider_instance_id: "provider-v1".into(),
            name: tool.into(),
            arguments: json!({}),
            expected_schema: PluginSchemaObservation {
                project_bound: false,
                input_schema: json!({"type":"object","properties":{},"additionalProperties":false}),
                output_schema: None,
                annotations: None,
            },
            project_target: Some(PluginProjectTarget {
                project_id: "exact-project".into(),
                root_fingerprint: "d".repeat(64),
            }),
            wechat_fixed_command: internal,
        }
    }

    fn check(request: PluginGatewayRequest) -> (bool, bool) {
        let validated = validate_request(&request).is_ok();
        let PluginGatewayRequest::ToolsCall {
            provider_id, name, wechat_fixed_command, ..
        } = request else {
            unreachable!("fixed test request")
        };
        (validated, reject_before_native(
            &provider_id, &name, wechat_fixed_command.as_ref()))
    }

    #[test]
    fn fixed_tool_is_denied_before_any_provider_dispatch_even_without_relay() {
        assert_eq!(check(request(
            "ruoshui-source-acquisition", "archive_open_wechat_articles", None
        )), (true, true));
    }

    #[test]
    fn valid_typed_relay_does_not_grant_native_execution() {
        assert_eq!(check(request(
            "ruoshui-source-acquisition", "archive_open_wechat_articles", Some(relay())
        )), (true, true));
    }

    #[test]
    fn relay_on_unrelated_tool_also_denied() {
        assert_eq!(check(request(
            "ruoshui-source-acquisition", "provider_status", Some(relay())
        )), (false, true));
        assert_eq!(check(request(
            "another-provider", "other-tool", Some(relay())
        )), (false, true));
    }

    #[test]
    fn other_native_tools_remain_available_to_their_own_gates() {
        for (provider,tool) in [
            ("ruoshui-source-acquisition", "check_archive_job"),
            ("ruoshui-source-acquisition", "provider_status"),
            ("ruoshui-feishu-read", "prepare_feishu_doc_comment"),
            ("other-provider", "archive_open_wechat_articles"),
        ] {
            assert_eq!(check(request(provider, tool, None)), (true, false));
        }
    }

    #[test]
    fn invalid_relay_never_escapes_the_runner_gate() {
        let mut malformed = relay();
        malformed.stable_key = "model-chosen-uuid".into();
        assert_eq!(check(request(
            "ruoshui-source-acquisition", "archive_open_wechat_articles",
            Some(malformed)
        )), (false, true));
    }

    #[test]
    fn server_cannot_change_internal_provider_identity_to_escape() {
        let mut malicious = relay();
        malicious.provider_instance_id = "other-provider-instance".into();
        assert_eq!(check(request(
            "ruoshui-source-acquisition", "archive_open_wechat_articles",
            Some(malicious)
        )), (false, true));
    }

    #[test]
    fn relay_is_not_business_arguments() {
        let request = request(
            "ruoshui-source-acquisition", "archive_open_wechat_articles", Some(relay())
        );
        let PluginGatewayRequest::ToolsCall { arguments, .. } = request else {
            unreachable!()
        };
        assert_eq!(arguments, Value::Object(serde_json::Map::new()));
    }
}
