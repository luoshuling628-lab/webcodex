//! Optional exact ChatGPT action-origin ingress, not a business write grant.
//! No platform signature/key is enrolled in current production. A plain OAuth
//! user, MCP Window label, model argument or form accept is NEVER an origin.
//! Only an external platform issuer can sign the domain-separated payload.

use super::AuthContext;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CONTRACT: &str = "ruoshui-chatgpt-action-origin-v1";
const KEY_ENV: &str = "WEBCODEX_CHATGPT_ACTION_ORIGIN_ED25519_PUBKEY_B64URL";
const ISSUER_ENV: &str = "WEBCODEX_CHATGPT_ACTION_ORIGIN_EXPECTED_ISSUER";
const AUDIENCE_ENV: &str = "WEBCODEX_CHATGPT_ACTION_ORIGIN_EXPECTED_AUDIENCE";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedPlatformAction {
    pub contract: String,
    pub issuer: String,
    pub audience: String,
    pub user_id: String,
    pub oauth_client_id: String,
    pub tool: String,
    pub binding_id: String,
    pub project_id: String,
    pub runner_instance_id: String,
    pub provider_instance_id: String,
    pub preview_id: String,
    pub target_scope_sha256: String,
    pub arguments_sha256: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub nonce: String,
}
#[derive(Debug, Clone)]
pub(crate) struct VerifiedPlatformAction {
    pub(crate) claims: SignedPlatformAction,
}
fn hex_lower(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn bounded(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.bytes().any(|b| b.is_ascii_control())
}

/// The externally verified signature establishes source only; separate
/// current Runtime admission, source SHA, Owner nonce and Feishu OAuth checks
/// remain mandatory. No self-reported client/issuer key is ever accepted.
fn verify_at(
    header: &str,
    key: &[u8],
    expected_issuer: &str,
    expected_audience: &str,
    auth: &AuthContext,
    method: &str,
    params: &Value,
    now: u64,
) -> Option<VerifiedPlatformAction> {
    if key.len() != 32
        || header.len() > 4096
        || !bounded(expected_issuer)
        || !bounded(expected_audience)
    {
        return None;
    }
    let (body_b64, signature_b64) = header.split_once('.')?;
    if signature_b64.contains('.') {
        return None;
    }
    let body = URL_SAFE_NO_PAD.decode(body_b64).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(signature_b64).ok()?;
    if body.len() > 3072 || signature.len() != 64 {
        return None;
    }
    let mut msg = b"ruoshui:chatgpt:platform-user-action:v1\0".to_vec();
    msg.extend_from_slice(&body);
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&msg, &signature)
        .ok()?;
    let c: SignedPlatformAction = serde_json::from_slice(&body).ok()?;
    if c.contract != CONTRACT
        || c.issuer != expected_issuer
        || c.audience != expected_audience
        || c.tool != "commit_feishu_doc_comment"
        || !c.binding_id.starts_with("wc_pbind_")
        || c.binding_id.len() > 96
        || !bounded(&c.user_id)
        || !bounded(&c.oauth_client_id)
        || !bounded(&c.project_id)
        || !bounded(&c.runner_instance_id)
        || !bounded(&c.provider_instance_id)
        || !hex_lower(&c.preview_id, 32)
        || !hex_lower(&c.target_scope_sha256, 64)
        || !hex_lower(&c.arguments_sha256, 64)
        || !hex_lower(&c.nonce, 32)
        || c.issued_at_unix > now.saturating_add(5)
        || now.saturating_sub(c.issued_at_unix) > 120
        || c.expires_at_unix <= now
        || c.expires_at_unix.saturating_sub(c.issued_at_unix) > 120
    {
        return None;
    }
    let (user, client) = auth.managed_oauth_window_identity()?;
    if user != c.user_id || client != c.oauth_client_id {
        return None;
    }
    if method != "tools/call" || params.get("name")?.as_str()? != "plugin_tool" {
        return None;
    }
    let outer = params.get("arguments")?;
    if outer.get("action")?.as_str()? != "call" || outer.get("binding")?.as_str()? != c.binding_id {
        return None;
    }
    let args = outer.get("arguments")?;
    if args.get("preview_id")?.as_str()? != c.preview_id {
        return None;
    }
    let exact_sha = format!("{:x}", Sha256::digest(serde_json::to_vec(args).ok()?));
    if exact_sha != c.arguments_sha256 {
        return None;
    }
    Some(VerifiedPlatformAction { claims: c })
}

/// Bound solely to the HTTP request, not MCP tool JSON or a persisted Window.
/// Host may enroll a real external issuer's verified public key. Without it,
/// any purported platform proof fails closed. No positive issuer is assumed.
pub(crate) fn verify_signed_request_header(
    header: &str,
    auth: Option<&AuthContext>,
    method: &str,
    params: &Value,
    now: u64,
) -> Option<VerifiedPlatformAction> {
    let key = URL_SAFE_NO_PAD
        .decode(std::env::var(KEY_ENV).ok()?.as_bytes())
        .ok()?;
    let issuer = std::env::var(ISSUER_ENV).ok()?;
    let audience = std::env::var(AUDIENCE_ENV).ok()?;
    verify_at(header, &key, &issuer, &audience, auth?, method, params, now)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthKind;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    fn auth() -> AuthContext {
        let mut a = AuthContext::new(AuthKind::OAuth2Token);
        a.user_id = Some("ruoshui-user".into());
        a.allowed_client_id = Some("chatgpt-client".into());
        a.token_kind = Some("oauth2".into());
        a
    }
    fn fixture() -> (SignedPlatformAction, Value) {
        let args = json!({"preview_id":"a".repeat(32),"approval_code":"77788899"});
        let c = SignedPlatformAction {
            contract: CONTRACT.into(),
            issuer: "independent-platform-issuer".into(),
            audience: "https://host.example/mcp".into(),
            user_id: "ruoshui-user".into(),
            oauth_client_id: "chatgpt-client".into(),
            tool: "commit_feishu_doc_comment".into(),
            binding_id: "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ".into(),
            project_id: "agent:ruoshui-project".into(),
            runner_instance_id: "ruoshui-runner".into(),
            provider_instance_id: "ruoshui-feishu-read-instance".into(),
            preview_id: "a".repeat(32),
            target_scope_sha256: "b".repeat(64),
            arguments_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(&args).unwrap())),
            issued_at_unix: 1000,
            expires_at_unix: 1050,
            nonce: "c".repeat(32),
        };
        let p = json!({"name":"plugin_tool","arguments":{
            "action":"call","binding":c.binding_id,"arguments":args}});
        (c, p)
    }
    fn signed(c: &SignedPlatformAction, k: &Ed25519KeyPair) -> String {
        let bytes = serde_json::to_vec(c).unwrap();
        let mut msg = b"ruoshui:chatgpt:platform-user-action:v1\0".to_vec();
        msg.extend_from_slice(&bytes);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(bytes),
            URL_SAFE_NO_PAD.encode(k.sign(&msg).as_ref())
        )
    }
    #[test]
    fn only_exact_signature_user_binding_and_arguments_are_accepted_as_source() {
        let k = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let attacker = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let (c, p) = fixture();
        let h = signed(&c, &k);
        let check = |h: &str, a: &AuthContext, p: &Value, now| {
            verify_at(
                h,
                k.public_key().as_ref(),
                &c.issuer,
                &c.audience,
                a,
                "tools/call",
                p,
                now,
            )
        };
        assert!(check(&h, &auth(), &p, 1001).is_some());
        assert!(check(&signed(&c, &attacker), &auth(), &p, 1001).is_none());
        assert!(check(&h, &auth(), &p, 1050).is_none());
        let mut other = auth();
        other.user_id = Some("other".into());
        assert!(check(&h, &other, &p, 1001).is_none());
        let mut different = p.clone();
        different["arguments"]["arguments"]["approval_code"] = json!("00000000");
        assert!(check(&h, &auth(), &different, 1001).is_none());
        different = p.clone();
        different["arguments"]["binding"] = json!("wc_pbind_CHANGED");
        assert!(check(&h, &auth(), &different, 1001).is_none());
        let api = AuthContext::new(AuthKind::ApiToken);
        assert!(check(&h, &api, &p, 1001).is_none());
    }
    #[test]
    fn malformed_future_unknown_fields_and_wrong_target_fail_closed() {
        let k = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let (c, p) = fixture();
        let h = signed(&c, &k);
        assert!(verify_at(
            &h,
            &[],
            &c.issuer,
            &c.audience,
            &auth(),
            "tools/call",
            &p,
            1001
        )
        .is_none());
        assert!(verify_at(
            &h,
            k.public_key().as_ref(),
            &c.issuer,
            &c.audience,
            &auth(),
            "tools/list",
            &p,
            1001
        )
        .is_none());
        assert!(verify_at(
            &h,
            k.public_key().as_ref(),
            "other",
            &c.audience,
            &auth(),
            "tools/call",
            &p,
            1001
        )
        .is_none());
        let mut wrong = c.clone();
        wrong.issued_at_unix = 2000;
        assert!(verify_at(
            &signed(&wrong, &k),
            k.public_key().as_ref(),
            &c.issuer,
            &c.audience,
            &auth(),
            "tools/call",
            &p,
            1001
        )
        .is_none());
        let mut wrong = c.clone();
        wrong.preview_id = "d".repeat(32);
        assert!(verify_at(
            &signed(&wrong, &k),
            k.public_key().as_ref(),
            &c.issuer,
            &c.audience,
            &auth(),
            "tools/call",
            &p,
            1001
        )
        .is_none());
        let mut unknown = serde_json::to_value(&c).unwrap();
        unknown["unknown_field"] = json!(true);
        let data = serde_json::to_vec(&unknown).unwrap();
        let mut msg = b"ruoshui:chatgpt:platform-user-action:v1\0".to_vec();
        msg.extend_from_slice(&data);
        let tampered = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(data),
            URL_SAFE_NO_PAD.encode(k.sign(&msg).as_ref())
        );
        assert!(verify_at(
            &tampered,
            k.public_key().as_ref(),
            &c.issuer,
            &c.audience,
            &auth(),
            "tools/call",
            &p,
            1001
        )
        .is_none());
    }
}
