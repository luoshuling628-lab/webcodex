//! WebCodex Server pre-dispatch fence for exactly one Ruoshui tool.
//! Source-only candidate; this does NOT grant any remote archive capability.
//! Protected enrollment is checked against the existing WebCodex SQLite,
//! but Runtime admission, retry-stable command identity and durable cross-Host
//! reservation are NOT connected. No allow path is admitted.
use super::{GatewayError, PluginBinding};
use crate::auth::{AuthContext, SCOPE_PLUGIN_INVOKE};
use serde_json::Value;

const PROVIDER: &str = "ruoshui-source-acquisition";
const TOOL: &str = "archive_open_wechat_articles";

pub(super) fn require_scoped_host_pregrant(
    binding: &PluginBinding,
    binding_id: &str,
    arguments: &Value,
    auth: Option<&AuthContext>,
    enrollment: Option<&webcodex_store::WechatGrant>,
) -> Result<(), GatewayError> {
    if binding.provider_id != PROVIDER || binding.tool_name != TOOL {
        return Ok(());
    }
    if arguments.as_object().is_none_or(|value| !value.is_empty()) {
        return Err(GatewayError::local(
            "WECHAT_FIXED_TOOL_ARGUMENTS_DENIED",
            "The fixed WeChat archive accepts only the empty argument object",
        ));
    }
    if binding.project.is_none() {
        // Current ChatGPT connector does not expose the optional Project
        // selector and the Native tool is not projectBound. A future protected
        // Host pregrant must uniquely select and verify its enrolled Project
        // and Runner root. Do not infer a Project from model text or cwd.
        let (code, message) = if binding.schema.project_bound {
            (
                "WECHAT_FIXED_PROJECT_BINDING_REQUIRED",
                "The projectBound tool was not described against a verified Project",
            )
        } else {
            (
                "HOST_WECHAT_PROJECT_ENROLLMENT_UNAVAILABLE",
                "An independently verified Host-enrolled Project cannot be resolved",
            )
        };
        return Err(GatewayError::local(code, message));
    }
    if !auth.is_some_and(|a| {
        a.managed_oauth_window_identity().is_some() && a.has_scope(SCOPE_PLUGIN_INVOKE)
    }) {
        return Err(GatewayError::local(
            "WECHAT_FIXED_HOST_AUTH_MISSING",
            "Managed OAuth user and exact Plugin invocation scope are required",
        ));
    }
    // A real Console enrollment may now be loaded from the Server-owned
    // database, but is only a narrow permission scope. Never treat a bound
    // Plugin, OAuth token, or a model argument as proof of enrollment.
    let (user, oauth) = auth
        .and_then(AuthContext::managed_oauth_window_identity)
        .expect("checked managed OAuth above");
    let grant = enrollment.ok_or_else(|| {
        GatewayError::local(
            "HOST_WECHAT_PREGRANT_NOT_ENROLLED",
            "No active, Server-owned fixed WeChat archive enrollment",
        )
    })?;
    let project = binding.project.as_ref().expect("checked Project above");
    if grant.scope.user != user
        || grant.scope.oauth_client != oauth
        || grant.scope.project != project.canonical_id
        || grant.scope.root_sha256 != project.target.root_fingerprint
        || grant.scope.runner != binding.client_id
        || grant.scope.runner_instance != binding.runner_instance_id
        || grant.scope.provider_instance != binding.provider_instance_id
    {
        return Err(GatewayError::local(
            "HOST_WECHAT_ENROLLMENT_SCOPE_MISMATCH",
            "Enrollment does not match the independently resolved exact Host binding",
        ));
    }
    // An external issuer must sign one logical command ID, independent of
    // physical MCP/Runner retries. Task-local proof is set ONLY after HTTP
    // signature verification; model tool arguments cannot populate it.
    let command = crate::mcp::ruoshui_wechat_command::current_command().ok_or_else(|| {
        GatewayError::local(
            "HOST_WECHAT_STABLE_COMMAND_ID_UNAVAILABLE",
            "No independently signed retry-stable command identity; no archive dispatched",
        )
    })?;
    if command.user_id != user
        || command.oauth_client_id != oauth
        || command.project_id != project.canonical_id
        || command.project_root_sha256 != project.target.root_fingerprint
        || command.runner_id != binding.client_id
        || command.runner_instance_id != binding.runner_instance_id
        || command.provider_instance_id != binding.provider_instance_id
        || command.binding_id != binding_id
    {
        return Err(GatewayError::local(
            "HOST_WECHAT_COMMAND_SCOPE_MISMATCH",
            "Signed command is not bound to this exact authenticated Plugin call",
        ));
    }
    // The stable key is present, but no trusted Server reservation-to-Runner
    // metadata relay exists. Prevent ALL effects even with a valid signature.
    // No new task is reserved before this fence, avoiding orphan reservations.
    Err(GatewayError::local(
        "HOST_WECHAT_RUNNER_RELAY_NOT_ADMITTED",
        "Signed command identity verified; Runtime, reservation and Runner relay remain unadmitted",
    ))
}

#[cfg(test)]
mod tests {
    use super::super::{BoundPluginProject, PluginProjectTarget, PluginSchemaObservation};
    use super::*;
    use crate::auth::AuthKind;
    use serde_json::json;

    fn binding(provider: &str, tool: &str, is_bound: bool) -> PluginBinding {
        PluginBinding {
            client_id: "ruoshui-runner".into(),
            runner_instance_id: "ruoshui-runner-instance".into(),
            provider_id: provider.into(),
            provider_instance_id: "provider-instance".into(),
            tool_name: tool.into(),
            schema: PluginSchemaObservation {
                project_bound: is_bound,
                input_schema: json!({"type":"object","properties":{},"additionalProperties":false}),
                output_schema: None,
                annotations: None,
            },
            project: is_bound.then(|| BoundPluginProject {
                canonical_id: "agent:ruoshui-review-project".into(),
                target: PluginProjectTarget {
                    project_id: "ruoshui-review-project".into(),
                    root_fingerprint: "a".repeat(64),
                },
            }),
        }
    }

    fn managed_auth() -> AuthContext {
        let mut auth = AuthContext::new(AuthKind::OAuth2Token);
        auth.user_id = Some("ruoshui-authenticated-user".into());
        auth.allowed_client_id = Some("chatgpt-managed-client".into());
        auth.token_kind = Some("oauth2".into());
        auth.scopes.push(SCOPE_PLUGIN_INVOKE.into());
        auth
    }

    #[test]
    fn fixed_archive_requires_real_project_binding() {
        let e = require_scoped_host_pregrant(
            &binding(PROVIDER, TOOL, false),
            "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
            &json!({}),
            Some(&managed_auth()),
            None,
        )
        .expect_err("unbound project must be refused");
        assert_eq!(e.code, "HOST_WECHAT_PROJECT_ENROLLMENT_UNAVAILABLE");
    }

    #[test]
    fn declared_project_bound_tool_with_no_project_also_fails_closed() {
        let mut target = binding(PROVIDER, TOOL, true);
        target.project = None;
        let e = require_scoped_host_pregrant(&target, "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ", &json!({}), Some(&managed_auth()), None)
            .expect_err("a required Project was not resolved");
        assert_eq!(e.code, "WECHAT_FIXED_PROJECT_BINDING_REQUIRED");
    }

    #[test]
    fn fixed_archive_refuses_model_supplied_grant_or_redirection() {
        let target = binding(PROVIDER, TOOL, true);
        for argument in [
            json!({"approved":true}),
            json!({"host_pregrant":"signed"}),
            json!({"directory":"C:/wrong-destination"}),
            json!({"url":"https://example.invalid"}),
            json!({"request_id":"model-chosen"}),
            json!({"runtime_admitted":true}),
            json!({"project":"other-identity"}),
        ] {
            let e = require_scoped_host_pregrant(&target, "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ", &argument, Some(&managed_auth()), None)
                .expect_err("nonempty arguments must be refused");
            assert_eq!(e.code, "WECHAT_FIXED_TOOL_ARGUMENTS_DENIED");
        }
    }

    #[test]
    fn fixed_archive_requires_authenticated_managed_oauth() {
        let target = binding(PROVIDER, TOOL, true);
        let e = require_scoped_host_pregrant(&target, "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ", &json!({}), None, None)
            .expect_err("missing auth");
        assert_eq!(e.code, "WECHAT_FIXED_HOST_AUTH_MISSING");
        let mut api = AuthContext::new(AuthKind::ApiToken);
        api.user_id = Some("ruoshui-authenticated-user".into());
        api.allowed_client_id = Some("chatgpt-managed-client".into());
        api.scopes.push(SCOPE_PLUGIN_INVOKE.into());
        let e = require_scoped_host_pregrant(&target, "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ", &json!({}), Some(&api), None)
            .expect_err("API credential alone is not managed OAuth");
        assert_eq!(e.code, "WECHAT_FIXED_HOST_AUTH_MISSING");
    }

    #[test]
    fn fixed_archive_oauth_does_not_silently_enroll() {
        let target = binding(PROVIDER, TOOL, true);
        let e = require_scoped_host_pregrant(&target, "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ", &json!({}), Some(&managed_auth()), None)
            .expect_err("no Host-owned grant or stable request id exists");
        assert_eq!(e.code, "HOST_WECHAT_PREGRANT_NOT_ENROLLED");
    }

    fn enrolled() -> webcodex_store::WechatGrant {
        webcodex_store::WechatGrant {
            id: "wc_rswg_test".into(),
            scope: webcodex_store::WechatGrantScope {
                user: "ruoshui-authenticated-user".into(),
                oauth_client: "chatgpt-managed-client".into(),
                project: "agent:ruoshui-review-project".into(),
                root_sha256: "a".repeat(64),
                runner: "ruoshui-runner".into(),
                runner_instance: "ruoshui-runner-instance".into(),
                provider_instance: "provider-instance".into(),
                consent_receipt: "host-consent-test".into(),
                issued_at: 1,
                expires_at: 100,
            },
        }
    }

    #[test]
    fn enrolled_fixed_archive_still_requires_trusted_stable_command_identity() {
        let grant = enrolled();
        let err = require_scoped_host_pregrant(
            &binding(PROVIDER, TOOL, true),
            "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
            &json!({}),
            Some(&managed_auth()),
            Some(&grant),
        )
        .expect_err("grant alone cannot authorize dispatch");
        assert_eq!(err.code, "HOST_WECHAT_STABLE_COMMAND_ID_UNAVAILABLE");
    }

    #[test]
    fn swapped_project_or_runner_grant_cannot_pass_exact_binding_check() {
        let mut grant = enrolled();
        grant.scope.project = "agent:other-project".into();
        let err = require_scoped_host_pregrant(
            &binding(PROVIDER, TOOL, true),
            "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
            &json!({}),
            Some(&managed_auth()),
            Some(&grant),
        )
        .expect_err("cross-Project grant must be rejected");
        assert_eq!(err.code, "HOST_WECHAT_ENROLLMENT_SCOPE_MISMATCH");
        let mut grant = enrolled();
        grant.scope.runner_instance = "different-runner-instance".into();
        let err = require_scoped_host_pregrant(
            &binding(PROVIDER, TOOL, true),
            "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
            &json!({}),
            Some(&managed_auth()),
            Some(&grant),
        )
        .expect_err("cross-Runner grant must be rejected");
        assert_eq!(err.code, "HOST_WECHAT_ENROLLMENT_SCOPE_MISMATCH");
        let mut grant = enrolled();
        grant.scope.oauth_client = "other-client".into();
        let err = require_scoped_host_pregrant(
            &binding(PROVIDER, TOOL, true),
            "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
            &json!({}),
            Some(&managed_auth()),
            Some(&grant),
        )
        .expect_err("cross-OAuth-client grant must be rejected");
        assert_eq!(err.code, "HOST_WECHAT_ENROLLMENT_SCOPE_MISMATCH");
        let mut grant = enrolled();
        grant.scope.provider_instance = "different-provider-instance".into();
        let err = require_scoped_host_pregrant(
            &binding(PROVIDER, TOOL, true),
            "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
            &json!({}),
            Some(&managed_auth()),
            Some(&grant),
        )
        .expect_err("cross-Provider-instance grant must be rejected");
        assert_eq!(err.code, "HOST_WECHAT_ENROLLMENT_SCOPE_MISMATCH");
    }

    #[tokio::test]
    async fn signed_command_identity_is_checked_but_never_opens_runner_relay() {
        let grant = enrolled();
        let good = crate::mcp::ruoshui_wechat_command::VerifiedWechatCommand {
            user_id: "ruoshui-authenticated-user".into(),
            oauth_client_id: "chatgpt-managed-client".into(),
            binding_id: "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ".into(),
            project_id: "agent:ruoshui-review-project".into(),
            project_root_sha256: "a".repeat(64),
            runner_id: "ruoshui-runner".into(),
            runner_instance_id: "ruoshui-runner-instance".into(),
            provider_instance_id: "provider-instance".into(),
            stable_key: "b".repeat(64),
        };
        let allowed_only_to_relay_fence =
            crate::mcp::ruoshui_wechat_command::VERIFIED_WECHAT_COMMAND
                .scope(Some(good.clone()), async {
                    require_scoped_host_pregrant(
                        &binding(PROVIDER, TOOL, true),
                        "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
                        &json!({}),
                        Some(&managed_auth()),
                        Some(&grant),
                    )
                    .expect_err("even genuine matching command cannot dispatch")
                })
                .await;
        assert_eq!(
            allowed_only_to_relay_fence.code,
            "HOST_WECHAT_RUNNER_RELAY_NOT_ADMITTED"
        );

        let mut other = good.clone();
        other.project_root_sha256 = "c".repeat(64);
        let wrong_project =
            crate::mcp::ruoshui_wechat_command::VERIFIED_WECHAT_COMMAND
                .scope(Some(other), async {
                    require_scoped_host_pregrant(
                        &binding(PROVIDER, TOOL, true),
                        "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
                        &json!({}),
                        Some(&managed_auth()),
                        Some(&grant),
                    )
                    .expect_err("scope mismatch must deny before relay")
                })
                .await;
        assert_eq!(wrong_project.code, "HOST_WECHAT_COMMAND_SCOPE_MISMATCH");

        let mut other_binding = good;
        other_binding.binding_id = "wc_pbind_BBBBBBBBBBBBBBBBBBBBQ".into();
        let wrong_binding =
            crate::mcp::ruoshui_wechat_command::VERIFIED_WECHAT_COMMAND
                .scope(Some(other_binding), async {
                    require_scoped_host_pregrant(
                        &binding(PROVIDER, TOOL, true),
                        "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ",
                        &json!({}),
                        Some(&managed_auth()),
                        Some(&grant),
                    )
                    .expect_err("binding change must deny")
                })
                .await;
        assert_eq!(wrong_binding.code, "HOST_WECHAT_COMMAND_SCOPE_MISMATCH");
    }

    #[test]
    fn fixed_archive_does_not_change_other_tools() {
        for (provider, tool) in [
            (PROVIDER, "check_archive_job"),
            (PROVIDER, "provider_status"),
            ("ruoshui-feishu-read", "commit_feishu_bitable_generic_write"),
            ("unrelated-provider", TOOL),
        ] {
            require_scoped_host_pregrant(&binding(provider, tool, false), "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ", &json!({}), None, None)
                .expect("unrelated tools use their existing gate");
        }
    }
}
