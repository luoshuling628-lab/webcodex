//! Narrow, request-scoped external issuer identity for one fixed WeChat archive.
//!
//! A real platform issuer (NOT WebCodex or the model) must sign the same
//! command_id on every retry of one logical ChatGPT action. Current production
//! supplies no such issuer/public key. Never infer one from JSON-RPC id,
//! OAuth, a Window, a Runner queue UUID, or model-owned tool arguments.
//! This source only establishes future transport verification; it does not
//! grant archive capability or dispatch a Plugin.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CONTRACT: &str = "ruoshui.webcodex.wechat-fixed-command-origin.v1";
const SIGN_DOMAIN: &[u8] = b"ruoshui:webcodex:wechat-fixed-command:v1\0";
const KEY_ENV: &str = "WEBCODEX_RUOSHUI_WECHAT_COMMAND_ED25519_PUBKEY_B64URL";
const ISSUER_ENV: &str = "WEBCODEX_RUOSHUI_WECHAT_COMMAND_EXPECTED_ISSUER";
const AUDIENCE_ENV: &str = "WEBCODEX_RUOSHUI_WECHAT_COMMAND_EXPECTED_AUDIENCE";
pub(crate) const HEADER: &str = "x-webcodex-ruoshui-wechat-command";
const PROVIDER: &str = "ruoshui-source-acquisition";
const TOOL: &str = "archive_open_wechat_articles";
const MAX_AGE: u64 = 900;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SignedWechatCommand {
    contract: String,
    issuer: String,
    audience: String,
    user_id: String,
    oauth_client_id: String,
    binding_id: String,
    project_id: String,
    project_root_sha256: String,
    runner_id: String,
    runner_instance_id: String,
    provider_id: String,
    provider_instance_id: String,
    tool: String,
    issued_at_unix: u64,
    expires_at_unix: u64,
    command_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedWechatCommand {
    pub(crate) user_id: String,
    pub(crate) oauth_client_id: String,
    pub(crate) binding_id: String,
    pub(crate) project_id: String,
    pub(crate) project_root_sha256: String,
    pub(crate) runner_id: String,
    pub(crate) runner_instance_id: String,
    pub(crate) provider_instance_id: String,
    // 64 lower-hex, domain-separated by scope and signer. Never model-chosen.
    pub(crate) stable_key: String,
}

tokio::task_local! {
    pub(crate) static VERIFIED_WECHAT_COMMAND: Option<VerifiedWechatCommand>;
}

pub(crate) fn current_command() -> Option<VerifiedWechatCommand> {
    VERIFIED_WECHAT_COMMAND.try_with(Clone::clone).ok().flatten()
}

fn hex_lower(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn bounded(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.bytes().any(|b| b.is_ascii_control())
}

/// Pure verifier used by HTTP ingress after managed OAuth and by negative
/// tests. No issuer key may be supplied through a user/model request.
fn verify_at(
    header: &str,
    public_key: &[u8],
    expected_issuer: &str,
    expected_audience: &str,
    user: &str,
    oauth: &str,
    method: &str,
    params: &Value,
    now: u64,
) -> Option<VerifiedWechatCommand> {
    if public_key.len() != 32
        || header.len() > 4096
        || !bounded(expected_issuer)
        || !bounded(expected_audience)
    {
        return None;
    }
    let (body_b64, signature_b64) = header.split_once('.')?;
    if signature_b64.contains('.') { return None; }
    let body = URL_SAFE_NO_PAD.decode(body_b64).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(signature_b64).ok()?;
    if body.len() > 3072 || signature.len() != 64 { return None; }
    let mut signed = SIGN_DOMAIN.to_vec();
    signed.extend_from_slice(&body);
    UnparsedPublicKey::new(&ED25519, public_key).verify(&signed, &signature).ok()?;
    let c: SignedWechatCommand = serde_json::from_slice(&body).ok()?;
    if c.contract != CONTRACT
        || c.issuer != expected_issuer
        || c.audience != expected_audience
        || c.user_id != user
        || c.oauth_client_id != oauth
        || !bounded(&c.user_id)
        || !bounded(&c.oauth_client_id)
        || !c.binding_id.starts_with("wc_pbind_")
        || c.binding_id.len() > 96
        || !bounded(&c.project_id)
        || !bounded(&c.runner_id)
        || !bounded(&c.runner_instance_id)
        || !bounded(&c.provider_instance_id)
        || !hex_lower(&c.project_root_sha256, 64)
        || !hex_lower(&c.command_id, 64)
        || c.provider_id != PROVIDER
        || c.tool != TOOL
        || c.issued_at_unix > now.saturating_add(5)
        || now.saturating_sub(c.issued_at_unix) > MAX_AGE
        || c.expires_at_unix <= now
        || c.expires_at_unix <= c.issued_at_unix
        || c.expires_at_unix - c.issued_at_unix > MAX_AGE
        || method != "tools/call"
        || params.get("name").and_then(Value::as_str) != Some("plugin_tool")
    {
        return None;
    }
    let outer = params.get("arguments")?.as_object()?;
    if outer.get("action").and_then(Value::as_str) != Some("call")
        || outer.get("binding").and_then(Value::as_str) != Some(c.binding_id.as_str())
        || outer.get("arguments").and_then(Value::as_object).map_or(true, |a| !a.is_empty())
    {
        return None;
    }

    // Stable across authenticated retries, yet separated by logical command
    // and exact principal/Project/Runner/Provider scope. Binding ID is not
    // hashed: a new describe binding of the SAME signed command can reconcile.
    let mut fingerprint = Sha256::new();
    for field in [
        "ruoshui.webcodex.wechat-fixed-stable-key.v1",
        &c.issuer,
        &c.user_id,
        &c.oauth_client_id,
        &c.project_id,
        &c.project_root_sha256,
        &c.runner_id,
        &c.runner_instance_id,
        &c.provider_instance_id,
        &c.command_id,
    ] {
        fingerprint.update(field.as_bytes());
        fingerprint.update(b"\0");
    }
    Some(VerifiedWechatCommand {
        user_id: c.user_id,
        oauth_client_id: c.oauth_client_id,
        binding_id: c.binding_id,
        project_id: c.project_id,
        project_root_sha256: c.project_root_sha256,
        runner_id: c.runner_id,
        runner_instance_id: c.runner_instance_id,
        provider_instance_id: c.provider_instance_id,
        stable_key: format!("{:x}", fingerprint.finalize()),
    })
}

/// Invoked ONLY by the authenticated MCP HTTP request handler. An absent
/// configured issuer/public key denies; do not silently substitute a Server
/// generated UUID or bearer token for an externally stable command identity.
pub(crate) fn verify_signed_header(
    header: &str,
    user: &str,
    oauth: &str,
    method: &str,
    params: &Value,
    now: u64,
) -> Option<VerifiedWechatCommand> {
    let key = URL_SAFE_NO_PAD
        .decode(std::env::var(KEY_ENV).ok()?.as_bytes())
        .ok()?;
    let issuer = std::env::var(ISSUER_ENV).ok()?;
    let audience = std::env::var(AUDIENCE_ENV).ok()?;
    verify_at(header, &key, &issuer, &audience, user, oauth, method, params, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    fn fixture() -> (SignedWechatCommand, Value) {
        let c = SignedWechatCommand {
            contract: CONTRACT.into(),
            issuer: "trusted-chat-platform".into(),
            audience: "https://host.example/mcp".into(),
            user_id: "ruoshui-user".into(),
            oauth_client_id: "chatgpt-managed-client".into(),
            binding_id: "wc_pbind_AAAAAAAAAAAAAAAAAAAAAQ".into(),
            project_id: "agent:ruoshui-project".into(),
            project_root_sha256: "a".repeat(64),
            runner_id: "ruoshui-runner".into(),
            runner_instance_id: "runner-v1".into(),
            provider_id: PROVIDER.into(),
            provider_instance_id: "provider-v1".into(),
            tool: TOOL.into(),
            issued_at_unix: 1_000,
            expires_at_unix: 1_120,
            command_id: "b".repeat(64),
        };
        let p = json!({"name":"plugin_tool","arguments":{
            "action":"call","binding":c.binding_id,"arguments":{}
        }});
        (c,p)
    }

    fn signed(c: &SignedWechatCommand, key: &Ed25519KeyPair) -> String {
        let b = serde_json::to_vec(c).unwrap();
        let mut message = SIGN_DOMAIN.to_vec();
        message.extend_from_slice(&b);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&b),
            URL_SAFE_NO_PAD.encode(key.sign(&message).as_ref())
        )
    }

    #[test]
    fn same_signed_logical_command_keeps_its_key_without_reusing_a_new_command() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7;32]).unwrap();
        let (c,p) = fixture();
        let verify = |c:&SignedWechatCommand,p:&Value| {
            verify_at(&signed(c,&key),key.public_key().as_ref(),&c.issuer,&c.audience,
                &c.user_id,&c.oauth_client_id,"tools/call",p,1_001)
        };
        let first=verify(&c,&p).unwrap();
        assert_eq!(first,verify(&c,&p).unwrap());
        assert!(hex_lower(&first.stable_key,64));
        let mut different = c.clone();
        different.command_id="c".repeat(64);
        assert_ne!(first.stable_key,verify(&different,&p).unwrap().stable_key);
        let mut re_described = c.clone();
        re_described.binding_id="wc_pbind_BBBBBBBBBBBBBBBBBBBBQ".into();
        let mut p2 = p.clone();
        p2["arguments"]["binding"]=json!(re_described.binding_id);
        assert_eq!(first.stable_key,verify(&re_described,&p2).unwrap().stable_key);
    }

    #[test]
    fn tampered_scope_signature_model_arguments_and_expiry_are_denied() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7;32]).unwrap();
        let rogue = Ed25519KeyPair::from_seed_unchecked(&[8;32]).unwrap();
        let (c,p)=fixture();
        let verify = |h:&str,p:&Value,user:&str,now| {
            verify_at(h,key.public_key().as_ref(),&c.issuer,&c.audience,user,
                &c.oauth_client_id,"tools/call",p,now)
        };
        let h=signed(&c,&key);
        assert!(verify(&h,&p,&c.user_id,1_001).is_some());
        assert!(verify(&signed(&c,&rogue),&p,&c.user_id,1_001).is_none());
        assert!(verify(&h,&p,"wrong-user",1_001).is_none());
        assert!(verify(&h,&p,&c.user_id,1_120).is_none());
        let mut m=p.clone();
        m["arguments"]["arguments"]=json!({"approved":true});
        assert!(verify(&h,&m,&c.user_id,1_001).is_none());
        m=p.clone();
        m["arguments"]["binding"]=json!("wc_pbind_other");
        assert!(verify(&h,&m,&c.user_id,1_001).is_none());
        let mut wrong=c.clone();
        wrong.provider_id="other-provider".into();
        assert!(verify(&signed(&wrong,&key),&p,&c.user_id,1_001).is_none());
        wrong=c.clone();
        wrong.project_root_sha256="non-hex".into();
        assert!(verify(&signed(&wrong,&key),&p,&c.user_id,1_001).is_none());
        wrong=c.clone();
        wrong.issued_at_unix=2_000;
        assert!(verify(&signed(&wrong,&key),&p,&c.user_id,1_001).is_none());
    }

    #[test]
    fn unknown_fields_and_retargeting_cannot_be_signed_into_acceptance() {
        let key=Ed25519KeyPair::from_seed_unchecked(&[7;32]).unwrap();
        let (c,p)=fixture();
        let mut unknown=serde_json::to_value(&c).unwrap();
        unknown["archive_path"]=json!("C:/other");
        let b=serde_json::to_vec(&unknown).unwrap();
        let mut msg=SIGN_DOMAIN.to_vec();
        msg.extend_from_slice(&b);
        let h=format!("{}.{}",URL_SAFE_NO_PAD.encode(&b),URL_SAFE_NO_PAD.encode(key.sign(&msg).as_ref()));
        assert!(verify_at(&h,key.public_key().as_ref(),&c.issuer,&c.audience,
            &c.user_id,&c.oauth_client_id,"tools/call",&p,1_001).is_none());
    }
}
