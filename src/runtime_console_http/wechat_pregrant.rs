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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadbackInput {
    grant_id: String,
    // Omit only when recovering an RPC receipt that never returned a task ID.
    // The response labels this as latest observation, never original-command proof.
    task_id: Option<String>,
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

/// OAuth-scoped GET-only reconciliation using POST JSON so task IDs do not
/// appear in URL/query logs. A revoked or expired grant may be inspected by its
/// original authenticated owner, but this path cannot dispatch or rearm work.
#[handler]
pub(super) async fn task_readback(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if !same_origin(req) {
        return refuse(res, StatusCode::FORBIDDEN, "SAME_ORIGIN_REQUIRED");
    }
    let Some(auth) = require_console_user(depot) else {
        return refuse(res, StatusCode::UNAUTHORIZED, "MANAGED_OAUTH_REQUIRED");
    };
    let input = match read_input::<ReadbackInput>(req).await {
        Ok(v) => v,
        Err(code) => return refuse(res, StatusCode::BAD_REQUEST, code),
    };
    let Some((user, client)) = auth.managed_oauth_window_identity() else {
        return refuse(res, StatusCode::UNAUTHORIZED, "MANAGED_OAUTH_REQUIRED");
    };
    let Ok(db) = depot.obtain::<Arc<Database>>().cloned() else {
        return refuse(res, StatusCode::SERVICE_UNAVAILABLE, "HOST_STORE_UNAVAILABLE");
    };
    let mode = if input.task_id.is_some() {
        "EXACT_TASK_ID"
    } else {
        "LATEST_OBSERVATION_NOT_ORIGINAL_COMMAND_PROOF"
    };
    let record = match input.task_id.as_deref() {
        Some(task_id) => db.read_ruoshui_wechat_task(
            user, client, &input.grant_id, task_id,
        ),
        None => db.read_ruoshui_wechat_latest_task(
            user, client, &input.grant_id,
        ),
    };
    match record {
        Ok(Some(record)) => res.render(Json(json!({
            "scope":"RUOSHUI_FIXED_LOCAL_WECHAT_ARCHIVE_ONLY",
            "task_id":record.task_id,
            "store_state":record.state,
            "observation_mode":mode,
            "read_only":true,
            "new_dispatch_started":false,
            "archive_completion_independently_verified":false
        }))),
        Ok(None) => refuse(res, StatusCode::NOT_FOUND, "TASK_NOT_FOUND_OR_NOT_OWNED"),
        Err(_) => refuse(res, StatusCode::FORBIDDEN, "TASK_READBACK_DENIED"),
    }
}
