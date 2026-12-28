//! Connect Edge to Resolver in one step: use a Resolver admin key once to create Edge's own
//! limited key, store it, and write the `[resolver]` section. The admin key is never stored,
//! logged or audited.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use crate::config::{ConfigStore, ResolverConfig, check_resolver_url, valid_ref_segment};
use crate::manage::ApiError;
use crate::resolver::{ResolverClient, ResolverError};
use crate::util;

const KEY_FILE: &str = "resolver.key";

pub struct Request {
    pub url: String,
    pub admin_key: String,
    /// Empty = the default environments.
    pub environments: Vec<String>,
}

/// The key file always sits beside the config file: the caller can't choose where to write.
fn key_path(store: &ConfigStore) -> PathBuf {
    let dir = store.path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = dir.unwrap_or(Path::new("."));
    std::path::absolute(dir)
        .unwrap_or_else(|_| dir.to_path_buf())
        .join(KEY_FILE)
}

fn already_connected() -> ApiError {
    ApiError::new(
        409,
        "Edge is already connected to a Resolver",
        "To connect again, have the host operator remove the [resolver] section and run `edge reload`.",
    )
}

fn refused(step: &str, e: ResolverError) -> ApiError {
    let hint = match e.code.as_str() {
        "UNAUTHORIZED" => "Resolver did not accept that key.".to_string(),
        "FORBIDDEN" => "That key is not an admin key. Use a Resolver admin key.".to_string(),
        _ => e.hint(),
    };
    ApiError::new(502, format!("cannot {step}: {e}"), hint)
}

pub async fn connect(store: &ConfigStore, req: Request) -> Result<Value, ApiError> {
    let admin = req.admin_key.trim();
    if admin.is_empty() || admin.contains(char::is_whitespace) {
        return Err(ApiError::bad(
            "a Resolver admin key is required",
            "It is used once to create Edge's own key and is not kept.",
        ));
    }
    if store.load()?.resolver.is_some() {
        return Err(already_connected());
    }
    let url = req.url.trim().trim_end_matches('/').to_string();
    check_resolver_url(&url).map_err(|e| ApiError::bad(e, "Nothing was changed."))?;

    let key_file = key_path(store);
    let mut section = json!({"url": url, "api_key_file": key_file.display().to_string()});
    if !req.environments.is_empty() {
        section["environments"] = json!(req.environments);
    }
    let cfg: ResolverConfig = serde_json::from_value(section)
        .map_err(|e| ApiError::bad(e.to_string(), "Nothing was changed."))?;
    if let Some(bad) = cfg.environments.iter().find(|e| !valid_ref_segment(e)) {
        return Err(ApiError::bad(
            format!("invalid environment name {bad:?}"),
            "Use lowercase letters, digits, '.', '_' or '-'.",
        ));
    }

    let client = ResolverClient::new(&cfg);
    let created = client
        .call_with_key("resolver.keys.create", json!({"name": "edge"}), Some(admin))
        .await
        .map_err(|e| refused("create Edge's key in Resolver", e))?;
    let (Some(id), Some(secret)) = (created["principal"].as_str(), created["secret"].as_str())
    else {
        return Err(ApiError::new(
            502,
            "Resolver did not return a new key",
            "Is [resolver] url a supported Resolver version?",
        ));
    };

    let done = finish(store, &client, &cfg, admin, id, secret, &key_file).await;
    if let Err(mut e) = done {
        // Don't leave an unused credential behind.
        let revoked = client
            .call_with_key("resolver.keys.revoke", json!({"id": id}), Some(admin))
            .await;
        if revoked.is_err() {
            e.hint = format!("{} Also revoke the unused key {id} in Resolver.", e.hint);
        }
        return Err(e);
    }
    Ok(json!({
        "connected": true,
        "url": cfg.url,
        "environments": cfg.environments,
        "key_id": id,
        "api_key_file": cfg.api_key_file,
    }))
}

/// Grant, verify, store. Never grants `reveal` or `admin` (an admin could grant itself reveal).
async fn finish(
    store: &ConfigStore,
    client: &ResolverClient,
    cfg: &ResolverConfig,
    admin: &str,
    id: &str,
    secret: &str,
    key_file: &Path,
) -> Result<(), ApiError> {
    for env in &cfg.environments {
        let grant = json!({
            "subject": id,
            "actions": ["read", "write"],
            "pattern": format!("ref://{env}/*"),
        });
        client
            .call_with_key("resolver.grant", grant, Some(admin))
            .await
            .map_err(|e| refused("grant Edge access", e))?;
    }
    client
        .call_with_key("resolver.list", json!({}), Some(secret))
        .await
        .map_err(|e| refused("use Edge's new key", e))?;
    util::atomic_write(key_file, format!("{secret}\n").as_bytes(), 0o600)
        .map_err(|e| format!("cannot write {}: {e}", key_file.display()))?;
    store
        .update(|c| {
            if c.resolver.is_some() {
                return Err("Edge was connected to a Resolver meanwhile".into());
            }
            c.resolver = Some(cfg.clone());
            Ok(())
        })
        .inspect_err(|_| {
            let _ = std::fs::remove_file(key_file);
        })?;
    Ok(())
}
