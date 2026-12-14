//! Protected Console-only one-time consent/revocation for the single Ruoshui
//! fixed local WeChat archive. Never a model-facing Plugin action.
use crate::auth::AuthContext;
use crate::tool_runtime::ToolRuntime;
use crate::Database;
use salvo::prelude::*;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollInput {
    project_id: String,
    runner_id: String,
    valid_days: u32,
    confirmation: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeInput {
    grant_id: String,
}

const CONSENT: &str = "AUTHORIZE_RUOSHUI_FIXED_LOCAL_WECHAT_ARCHIVE_PREGRANT";
const MAX_BODY: usize = 2048;

fn refuse(res: &mut Response, status: StatusCode, code: &str) {
    res.status_code(status);
    res.render(Json(json!({"error":{"code":code}})));
}
fn require_console_user(depot: &Depot) -> Option<AuthContext> {
    depot
        .obtain::<AuthContext>()
        .ok()
        .cloned()
        .filter(|auth| auth.managed_oauth_window_identity().is_some())
}
async fn read_input<T: serde::de::DeserializeOwned>(req: &mut Request) -> Result<T, &'static str> {
    let raw = req
        .payload_with_max_size(MAX_BODY)
        .await
        .map_err(|_| "INVALID_OR_OVERSIZED_REQUEST")?;
    serde_json::from_slice(raw).map_err(|_| "INVALID_REQUEST_SCHEMA")
}
fn same_origin(req: &Request) -> bool {
    crate::auth::require_json_same_origin(req).is_ok()
}

#[handler]
pub(super) async fn enroll(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if !same_origin(req) {
        return refuse(res, StatusCode::FORBIDDEN, "SAME_ORIGIN_REQUIRED");
    }
    let Some(auth) = require_console_user(depot) else {
        return refuse(res, StatusCode::UNAUTHORIZED, "MANAGED_OAUTH_REQUIRED");
    };
    let input = match read_input::<EnrollInput>(req).await {
        Ok(v) => v,
        Err(code) => return refuse(res, StatusCode::BAD_REQUEST, code),
    };
    if input.confirmation != CONSENT {
        return refuse(res, StatusCode::FORBIDDEN, "EXPLICIT_CONSENT_NOT_ACCEPTED");
    }
    let (Ok(runtime), Ok(db)) = (
        depot.obtain::<Arc<ToolRuntime>>().cloned(),
        depot.obtain::<Arc<Database>>().cloned(),
    ) else {
        return refuse(
            res,
            StatusCode::SERVICE_UNAVAILABLE,
            "HOST_STORE_UNAVAILABLE",
        );
    };
    match crate::plugin_gateway::enroll_ruoshui_wechat_host_consent(
        &runtime,
        &db,
        &auth,
        &input.project_id,
        &input.runner_id,
        input.valid_days,
    )
    .await
    {
        Ok((grant_id, expires_at)) => {
            res.render(Json(json!({
                "state":"SCOPED_CONSENT_RECORDED_NOT_RUNTIME_ADMITTED",
                "grant_id":grant_id,
                "expires_at":expires_at,
                "scope":"RUOSHUI_FIXED_LOCAL_WECHAT_ARCHIVE_ONLY",
                "chatgpt_user_turn_proven":false,
                "archive_started":false
            })));
        }
        Err(_) => refuse(
            res,
            StatusCode::FORBIDDEN,
            "CONSENT_SCOPE_OR_HOST_BINDING_DENIED",
        ),
    }
}
#[handler]
pub(super) async fn revoke(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if !same_origin(req) {
        return refuse(res, StatusCode::FORBIDDEN, "SAME_ORIGIN_REQUIRED");
    }
    let Some(auth) = require_console_user(depot) else {
        return refuse(res, StatusCode::UNAUTHORIZED, "MANAGED_OAUTH_REQUIRED");
    };
    let input = match read_input::<RevokeInput>(req).await {
        Ok(v) => v,
        Err(code) => return refuse(res, StatusCode::BAD_REQUEST, code),
    };
    let Ok(db) = depot.obtain::<Arc<Database>>().cloned() else {
        return refuse(
            res,
            StatusCode::SERVICE_UNAVAILABLE,
            "HOST_STORE_UNAVAILABLE",
        );
    };
    match crate::plugin_gateway::revoke_ruoshui_wechat_host_consent(&db, &auth, &input.grant_id) {
        Ok(changed) => {
            res.render(Json(json!({
                "state":if changed {"SCOPED_GRANT_REVOKED"}else{"NO_MATCHING_ACTIVE_GRANT"},
                "revoked":changed,
                "archive_started":false
            })));
        }
        Err(_) => refuse(res, StatusCode::FORBIDDEN, "REVOCATION_DENIED"),
    }
}
