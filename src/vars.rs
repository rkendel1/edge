//! Centralized variables on top of @appport/resolver (ADR-0003).
//!
//! An application's variables for one environment are a Resolver `value` reference
//! `ref://<env>/<vars_prefix>/<app>` whose value maps NAME -> "ref://...", protected by a
//! JSON Schema that only admits references. Resolver owns values, secrets, revisions and
//! authorization; this module only reads and writes mappings and reports metadata.
//!
//! Invariant: no function here returns a reference's value or secret material. Resolve
//! results are reduced to metadata by `meta()`; the only values returned are the mapping
//! documents' own contents, which the schema restricts to `ref://` strings.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

use crate::config::{ResolverConfig, valid_ref, valid_ref_segment};
use crate::resolver::{ResolverClient, ResolverError};

/// Schema fixed on every mapping reference Edge creates: names are environment-variable
/// identifiers, values must be references. Resolver enforces it on every write.
pub fn mapping_schema() -> Value {
    json!({
        "type": "object",
        "propertyNames": {"pattern": "^[A-Za-z_][A-Za-z0-9_]*$"},
        "additionalProperties": {"type": "string", "pattern": "^ref://"}
    })
}

/// Names that make a program load or run code chosen by whoever controls the value (dynamic
/// loader, interpreters, shells, search paths). A mapping may never set them: otherwise anyone
/// who can write a reference could run code inside the application (security review H3).
pub fn dangerous_env_name(n: &str) -> bool {
    // Prefixes: dynamic loaders, interpreters and runtimes that read code, options or trust
    // settings from the environment.
    const PREFIXES: [&str; 22] = [
        "LD_",
        "DYLD_",
        "PYTHON",
        "PERL",
        "RUBY",
        "GIT_",
        "LUA_",
        "NPM_CONFIG_",
        "YARN_",
        "SSL_",
        "OPENSSL_",
        "DOTNET_",
        "CORECLR_",
        "COMPLUS_",
        "JAVA",
        "_JAVA",
        "JDK_",
        "PHP",
        "TCL",
        "BASH_",
        "GLIBC_",
        "MALLOC_",
    ];
    const EXACT: [&str; 30] = [
        "ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "PROMPT_COMMAND",
        "IFS",
        "PATH",
        "HOME",
        "SHELL",
        "TMPDIR",
        "CLASSPATH",
        "GCONV_PATH",
        "LOCPATH",
        "GOFLAGS",
        "GOROOT",
        "GOPATH",
        "GOTOOLCHAIN",
        "GOENV",
        "GOPROXY",
        "R_PROFILE",
        "R_PROFILE_USER",
        "R_ENVIRON",
        "R_ENVIRON_USER",
        "PAGER",
        "EDITOR",
        "VISUAL",
        "LESSOPEN",
        "LESSCLOSE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ];
    let u = n.to_ascii_uppercase();
    // Node reads options, module paths, CA bundles and TLS switches from NODE_*; NODE_ENV is the
    // ordinary exception. *_PROXY redirects outbound traffic. XDG_* relocates config.
    let node = u.starts_with("NODE_") && u != "NODE_ENV";
    EXACT.contains(&u.as_str())
        || PREFIXES.iter().any(|p| u.starts_with(p))
        || node
        || u.ends_with("_PROXY")
        || u.starts_with("XDG_")
}

pub fn valid_var_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

pub fn mapping_ref(cfg: &ResolverConfig, env: &str, app: &str) -> String {
    format!("ref://{env}/{}/{app}", cfg.vars_prefix)
}

/// A failure explained for people (maps onto the management API's error shape).
#[derive(Debug, Clone)]
pub struct VarsError {
    pub status: u16,
    pub error: String,
    pub hint: String,
}

impl From<ResolverError> for VarsError {
    fn from(e: ResolverError) -> VarsError {
        let status = match e.code.as_str() {
            "FORBIDDEN" | "UNAUTHORIZED" => 403,
            "NOT_FOUND" => 404,
            "CONFLICT" => 409,
            "INVALID_INPUT" | "INVALID_REQUEST" => 400,
            _ => 503,
        };
        let mut error = format!("Resolver: {}", e.message);
        if let Some(r) = e.current_revision {
            error.push_str(&format!(" (current revision {r})"));
        }
        if let Some(d) = &e.decision_id {
            error.push_str(&format!(" (decision {d})"));
        }
        VarsError {
            status,
            hint: e.hint(),
            error,
        }
    }
}

fn bad(error: impl Into<String>, hint: impl Into<String>) -> VarsError {
    VarsError {
        status: 400,
        error: error.into(),
        hint: hint.into(),
    }
}

fn check_env(cfg: &ResolverConfig, env: &str) -> Result<(), VarsError> {
    if cfg.environments.iter().any(|e| e == env) {
        Ok(())
    } else {
        Err(bad(
            format!("unknown environment {env:?}"),
            format!("Configured environments: {}.", cfg.environments.join(", ")),
        ))
    }
}

fn check_app(app: &str) -> Result<(), VarsError> {
    if valid_ref_segment(app) {
        Ok(())
    } else {
        Err(bad(
            format!("invalid application name {app:?}"),
            "Use lowercase letters, digits, '.', '_' or '-'.",
        ))
    }
}

/// Reduce a `resolver.resolve` output to metadata. Values and custody details are dropped.
pub fn meta(out: &Value) -> Value {
    json!({
        "ref": out["ref"], "kind": out["kind"], "revision": out["revision"],
        "current_revision": out["currentRevision"], "strategy": out["strategy"],
        "targets": out["targets"].as_array().map(|t| t.len()).unwrap_or(0),
        "ttl_seconds": out["ttlSeconds"], "updated_at": out["updatedAt"],
    })
}

fn status_of(e: &ResolverError) -> &'static str {
    match (e.code.as_str(), e.reason.as_deref().unwrap_or("")) {
        (_, r) if r.contains("revoked") => "revoked",
        ("NOT_FOUND", _) => "missing",
        ("FORBIDDEN", _) => "forbidden",
        ("UNAUTHORIZED", _) => "unauthenticated",
        _ => "unavailable",
    }
}

/// Resolve one reference without reveal and report only its status and metadata.
async fn ref_status(c: &ResolverClient, r: &str, key: Option<&str>) -> Value {
    match c
        .call_with_key("resolver.resolve", json!({ "ref": r }), key)
        .await
    {
        Ok(out) => {
            let mut m = meta(&out);
            m["status"] = json!("ok");
            m
        }
        Err(e) => {
            json!({"ref": r, "status": status_of(&e), "error": e.message, "decision_id": e.decision_id})
        }
    }
}

/// Read a mapping document: (revision, entries) or None if it does not exist.
/// Entries whose value is not a reference are reported without their value.
async fn read_mapping(
    c: &ResolverClient,
    mref: &str,
) -> Result<Option<(u64, BTreeMap<String, Value>)>, ResolverError> {
    read_mapping_as(c, mref, None).await
}

/// Read a mapping with a specific key (None = Edge's own key).
async fn read_mapping_as(
    c: &ResolverClient,
    mref: &str,
    key: Option<&str>,
) -> Result<Option<(u64, BTreeMap<String, Value>)>, ResolverError> {
    match c
        .call_with_key("resolver.resolve", json!({ "ref": mref }), key)
        .await
    {
        Ok(out) => {
            if out["kind"] != "value" {
                return Err(ResolverError {
                    code: "INVALID_INPUT".into(),
                    message: format!(
                        "{mref} exists but is a {} reference, not a variables mapping",
                        out["kind"]
                    ),
                    reason: None,
                    decision_id: None,
                    current_revision: None,
                });
            }
            let rev = out["revision"].as_u64().unwrap_or(0);
            let mut entries = BTreeMap::new();
            if let Some(obj) = out["selected"]["value"].as_object() {
                for (k, v) in obj {
                    match v.as_str() {
                        Some(r) if valid_ref(r) => entries.insert(k.clone(), json!(r)),
                        _ => entries.insert(k.clone(), Value::Null), // not a reference: never echo it
                    };
                }
            }
            Ok(Some((rev, entries)))
        }
        Err(e) if e.code == "NOT_FOUND" => Ok(None),
        Err(e) => Err(e),
    }
}

pub async fn status(c: Option<&ResolverClient>) -> Value {
    let Some(c) = c else {
        return json!({
            "configured": false,
            "message": "Resolver integration is not configured. Edge works fully without it.",
            "hint": "To manage variables centrally, add a [resolver] section (url, api_key_file) to the Edge configuration. See docs/variables.md.",
        });
    };
    let cfg = c.config();
    let mut v = json!({
        "configured": true, "url": cfg.url, "environments": cfg.environments, "vars_prefix": cfg.vars_prefix,
        "reachable": false, "authenticated": false,
    });
    match c.health().await {
        Ok(h) => {
            v["reachable"] = json!(true);
            v["instance"] = h["instance"].clone();
        }
        Err(e) => {
            v["error"] = json!(e.message);
            v["hint"] = json!(e.hint());
            v["unavailable_operations"] = json!(
                "all Variables operations (proxy, TLS and other management features are unaffected)"
            );
            return v;
        }
    }
    let probe = format!("ref://{}/", cfg.environments[0]);
    match c.call("resolver.list", json!({ "prefix": probe })).await {
        Ok(_) => v["authenticated"] = json!(true),
        Err(e) => {
            v["error"] = json!(e.message);
            v["hint"] = json!(e.hint());
        }
    }
    v
}

/// One environment's mapping of one application: (mapping ref, revision, NAME -> ref or Null).
type Mapping = (String, u64, BTreeMap<String, Value>);

/// The unified view: every application's variables across all environments.
pub async fn overview(c: &ResolverClient) -> Result<Value, VarsError> {
    let cfg = c.config().clone();
    let mut env_state = Map::new();
    // app -> env -> (mapping ref, revision, entries)
    let mut apps: BTreeMap<String, BTreeMap<String, Mapping>> = BTreeMap::new();
    for env in &cfg.environments {
        let prefix = format!("ref://{env}/{}/", cfg.vars_prefix);
        match c.call("resolver.list", json!({ "prefix": prefix })).await {
            Ok(out) => {
                env_state.insert(env.clone(), json!({"status": "ok"}));
                for r in out["refs"].as_array().into_iter().flatten() {
                    let Some(mref) = r["ref"].as_str() else {
                        continue;
                    };
                    let Some(app) = mref.strip_prefix(&prefix) else {
                        continue;
                    };
                    if app.contains('/') || r["state"] == "revoked" {
                        continue;
                    }
                    match read_mapping(c, mref).await {
                        Ok(Some((rev, entries))) => {
                            apps.entry(app.to_string())
                                .or_default()
                                .insert(env.clone(), (mref.to_string(), rev, entries));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            env_state.insert(
                                env.clone(),
                                json!({"status": "error", "error": e.message}),
                            );
                        }
                    }
                }
            }
            // Invalid credentials are never shown as an empty or partial result.
            Err(e) if e.code == "UNAUTHORIZED" => return Err(e.into()),
            Err(e) if e.authoritative() => {
                env_state.insert(
                    env.clone(),
                    json!({"status": status_of(&e), "error": e.message, "hint": e.hint()}),
                );
            }
            Err(e) => return Err(e.into()),
        }
    }
    // Status of every referenced reference, resolved once each (metadata only).
    let mut statuses: BTreeMap<String, Value> = BTreeMap::new();
    for envs in apps.values() {
        for (_, _, entries) in envs.values() {
            for r in entries.values().filter_map(|v| v.as_str()) {
                if !statuses.contains_key(r) {
                    statuses.insert(r.to_string(), ref_status(c, r, None).await);
                }
            }
        }
    }
    let applications: Vec<Value> = apps
        .iter()
        .map(|(app, envs)| {
            let mut names: Vec<String> = envs.values().flat_map(|(_, _, e)| e.keys().cloned()).collect();
            names.sort();
            names.dedup();
            let variables: Vec<Value> = names
                .iter()
                .map(|n| {
                    let per_env: Map<String, Value> = cfg
                        .environments
                        .iter()
                        .map(|env| {
                            let cell = match envs.get(env).and_then(|(_, _, e)| e.get(n)) {
                                None => json!({"status": "unset"}),
                                Some(Value::Null) => json!({"status": "invalid", "error": "mapped to something that is not a ref:// reference (value hidden)"}),
                                Some(r) => statuses.get(r.as_str().unwrap_or("")).cloned().unwrap_or(json!({"ref": r, "status": "unavailable"})),
                            };
                            (env.clone(), cell)
                        })
                        .collect();
                    json!({"name": n, "environments": per_env})
                })
                .collect();
            let mappings: Map<String, Value> = envs
                .iter()
                .map(|(env, (mref, rev, e))| (env.clone(), json!({"ref": mref, "revision": rev, "variables": e.len()})))
                .collect();
            json!({"name": app, "mappings": mappings, "variables": variables})
        })
        .collect();
    Ok(
        json!({"environments": cfg.environments, "environment_state": env_state, "applications": applications}),
    )
}

/// One variable across environments (for `edge vars inspect`).
pub async fn inspect(c: &ResolverClient, app: &str, name: &str) -> Result<Value, VarsError> {
    check_app(app)?;
    let cfg = c.config().clone();
    let mut out = Map::new();
    for env in &cfg.environments {
        let mref = mapping_ref(&cfg, env, app);
        let cell = match read_mapping(c, &mref).await {
            Ok(Some((_, e))) => match e.get(name) {
                None => json!({"status": "unset", "mapping": mref}),
                Some(Value::Null) => {
                    json!({"status": "invalid", "mapping": mref, "error": "not a ref:// reference (value hidden)"})
                }
                Some(r) => {
                    let mut s = ref_status(c, r.as_str().unwrap_or(""), None).await;
                    s["mapping"] = json!(mref);
                    s
                }
            },
            Ok(None) => json!({"status": "no-mapping", "mapping": mref}),
            Err(e) => json!({"status": status_of(&e), "mapping": mref, "error": e.message}),
        };
        out.insert(env.clone(), cell);
    }
    Ok(json!({"application": app, "name": name, "order": cfg.environments, "environments": out}))
}

/// Set (or with `target = None`, remove) one variable in one environment's mapping.
pub async fn set_var(
    c: &ResolverClient,
    env: &str,
    app: &str,
    name: &str,
    target: Option<&str>,
    actor: &str,
) -> Result<Value, VarsError> {
    let cfg = c.config().clone();
    check_env(&cfg, env)?;
    check_app(app)?;
    if dangerous_env_name(name) {
        return Err(bad(
            format!("{name} cannot be set through a mapping"),
            "It controls how programs load code (loader, interpreter or search path); set it in the application's own service definition instead.",
        ));
    }
    if !valid_var_name(name) {
        return Err(bad(
            format!("invalid variable name {name:?}"),
            "Use letters, digits and '_' (not starting with a digit), e.g. DATABASE_URL.",
        ));
    }
    if let Some(t) = target {
        if !valid_ref(t) {
            return Err(bad(
                "the target is not a ref:// reference (not echoed: it may be a value)",
                "Map variables to Resolver references like ref://prod/database/url. Values and secrets are stored in Resolver, never in a mapping.",
            ));
        }
        if !t.starts_with(&format!("ref://{env}/")) {
            // Allowed (a shared reference), but worth flagging.
            crate::ev!(
                Info,
                "config",
                None,
                "{actor}: {app}/{env} {name} maps to {t}, outside the {env} namespace"
            );
        }
    }
    let mref = mapping_ref(&cfg, env, app);
    let existing = read_mapping(c, &mref).await?;
    let (expected, mut entries) = existing.unwrap_or((0, BTreeMap::new()));
    if entries.values().any(|v| v.is_null()) {
        return Err(bad(
            format!("{mref} contains entries that are not references"),
            "Fix the mapping with Resolver's tools first; Edge does not rewrite values it cannot show.",
        ));
    }
    let action = match target {
        Some(t) => {
            entries.insert(name.to_string(), json!(t));
            format!("set {name}")
        }
        None => {
            if entries.remove(name).is_none() {
                return Err(VarsError {
                    status: 404,
                    error: format!("{name} is not set for {app} in {env}"),
                    hint: String::new(),
                });
            }
            format!("unset {name}")
        }
    };
    let value: Map<String, Value> = entries.into_iter().collect();
    let mut input = json!({
        "ref": mref, "binding": {"value": value}, "expectedRevision": expected,
        "reason": format!("edge {actor}: {action}"),
    });
    if expected == 0 {
        input["kind"] = json!("value");
        input["schema"] = mapping_schema();
    }
    let out = c.call("resolver.put", input).await?;
    Ok(json!({"mapping": mref, "revision": out["revision"], "action": action}))
}

/// Revision history of a mapping (its contents are references only, so they are shown).
pub async fn mapping_history(c: &ResolverClient, env: &str, app: &str) -> Result<Value, VarsError> {
    let cfg = c.config().clone();
    check_env(&cfg, env)?;
    check_app(app)?;
    let mref = mapping_ref(&cfg, env, app);
    let out = c.call("resolver.history", json!({ "ref": mref })).await?;
    let entries: Vec<Value> = out["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let vars: Map<String, Value> = e["targets"][0]["value"]
                .as_object()
                .map(|o| o.iter().map(|(k, v)| (k.clone(), if v.as_str().is_some_and(valid_ref) { v.clone() } else { Value::Null })).collect())
                .unwrap_or_default();
            json!({"revision": e["revision"], "action": e["action"], "actor": e["actor"], "reason": e["reason"], "at": e["at"], "variables": vars})
        })
        .collect();
    Ok(json!({"mapping": mref, "entries": entries}))
}

/// Revision history of any reference: metadata only (targets are counted, never shown).
pub async fn ref_history(c: &ResolverClient, r: &str) -> Result<Value, VarsError> {
    if !valid_ref(r) {
        return Err(bad(
            "not a ref:// reference (input not echoed)",
            "References look like ref://prod/database/url.",
        ));
    }
    let out = c.call("resolver.history", json!({ "ref": r })).await?;
    let entries: Vec<Value> = out["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            json!({"revision": e["revision"], "action": e["action"], "strategy": e["strategy"],
                   "targets": e["targets"].as_array().map(|t| t.len()).unwrap_or(0),
                   "actor": e["actor"], "reason": e["reason"], "at": e["at"]})
        })
        .collect();
    Ok(json!({"ref": r, "entries": entries}))
}

/// Roll a reference (a mapping or any other) back to a revision, using Resolver's rollback.
pub async fn rollback(
    c: &ResolverClient,
    r: &str,
    to_revision: u64,
    actor: &str,
) -> Result<Value, VarsError> {
    if !valid_ref(r) {
        return Err(bad(
            "not a ref:// reference (input not echoed)",
            "References look like ref://prod/database/url.",
        ));
    }
    let cur = c.call("resolver.resolve", json!({ "ref": r })).await?;
    let expected = cur["revision"].as_u64().unwrap_or(0);
    let out = c
        .call(
            "resolver.rollback",
            json!({"ref": r, "toRevision": to_revision, "expectedRevision": expected, "reason": format!("edge {actor}: rollback to revision {to_revision}")}),
        )
        .await?;
    Ok(json!({"ref": r, "revision": out["revision"], "rolled_back_to": to_revision}))
}

/// Browse references (metadata as returned by `resolver.list`).
pub async fn list_refs(c: &ResolverClient, prefix: Option<&str>) -> Result<Value, VarsError> {
    let input = match prefix {
        Some(p) => json!({ "prefix": p }),
        None => json!({}),
    };
    let out = c.call("resolver.list", input).await?;
    let refs: Vec<Value> = out["refs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| json!({"ref": r["ref"], "kind": r["kind"], "revision": r["revision"], "state": r["state"], "updated_at": r["updatedAt"]}))
        .collect();
    Ok(json!({ "refs": refs }))
}

pub async fn ref_meta(c: &ResolverClient, r: &str) -> Result<Value, VarsError> {
    if !valid_ref(r) {
        return Err(bad(
            "not a ref:// reference (input not echoed)",
            "References look like ref://prod/database/url.",
        ));
    }
    Ok(ref_status(c, r, None).await)
}

/// Create or change a non-secret reference's target. The value is sent to Resolver and not kept.
pub async fn set_target(
    c: &ResolverClient,
    r: &str,
    kind: &str,
    value: Value,
    actor: &str,
) -> Result<Value, VarsError> {
    if !valid_ref(r) {
        return Err(bad(
            "not a ref:// reference (input not echoed)",
            "References look like ref://prod/database/url.",
        ));
    }
    if !matches!(kind, "value" | "endpoint") {
        return Err(bad(
            format!("kind {kind:?} cannot be set here"),
            "Edge sets value and endpoint targets; secrets use rotate; models and agents use Resolver's tools.",
        ));
    }
    let expected = match c.call("resolver.resolve", json!({ "ref": r })).await {
        Ok(cur) => {
            if cur["kind"] != kind {
                return Err(bad(
                    format!("{r} is a {} reference; its kind never changes", cur["kind"]),
                    "",
                ));
            }
            cur["revision"].as_u64().unwrap_or(0)
        }
        Err(e) if e.code == "NOT_FOUND" => 0,
        Err(e) => return Err(e.into()),
    };
    let mut input = json!({"ref": r, "binding": {"value": value}, "expectedRevision": expected, "reason": format!("edge {actor}: set target")});
    if expected == 0 {
        input["kind"] = json!(kind);
    }
    let out = c.call("resolver.put", input).await?;
    Ok(json!({"ref": r, "revision": out["revision"]}))
}

/// Create or rotate a secret. The material goes straight to Resolver's vault; it is not
/// logged, stored or returned by Edge.
pub async fn rotate_secret(
    c: &ResolverClient,
    r: &str,
    material: &str,
    actor: &str,
) -> Result<Value, VarsError> {
    if !valid_ref(r) {
        return Err(bad(
            "not a ref:// reference (input not echoed)",
            "References look like ref://prod/database/url.",
        ));
    }
    if material.is_empty() {
        return Err(bad("the new secret is empty", ""));
    }
    let expected = match c.call("resolver.resolve", json!({ "ref": r })).await {
        Ok(cur) => {
            if cur["kind"] != "secret" {
                return Err(bad(
                    format!("{r} is a {} reference, not a secret", cur["kind"]),
                    "",
                ));
            }
            cur["revision"].as_u64().unwrap_or(0)
        }
        Err(e) if e.code == "NOT_FOUND" => 0,
        Err(e) => return Err(e.into()),
    };
    let mut input = json!({"ref": r, "secret": material, "expectedRevision": expected, "reason": format!("edge {actor}: rotate secret")});
    if expected == 0 {
        input["kind"] = json!("secret");
    }
    let out = c.call("resolver.put", input).await?;
    Ok(json!({"ref": r, "revision": out["revision"]}))
}

pub async fn grants(c: &ResolverClient) -> Result<Value, VarsError> {
    let out = c.call("resolver.grants", json!({})).await?;
    let list: Vec<Value> = out["grants"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|g| json!({"id": g["id"], "subject": g["subject"], "actions": g["actions"], "pattern": g["pattern"], "created_by": g["createdBy"], "created_at": g["createdAt"]}))
        .collect();
    Ok(json!({ "grants": list }))
}

/// Check which of an application's mapped references a given key may read (without reveal).
/// Resolver offers no way to test `reveal` without revealing (ADR-0003 RQ-1), so only `read` is tested.
pub async fn test_access(
    c: &ResolverClient,
    env: &str,
    app: &str,
    key: &str,
) -> Result<Value, VarsError> {
    let cfg = c.config().clone();
    check_env(&cfg, env)?;
    check_app(app)?;
    let mref = mapping_ref(&cfg, env, app);
    let Some((_, entries)) = read_mapping(c, &mref).await? else {
        return Err(VarsError {
            status: 404,
            error: format!("{app} has no variables in {env}"),
            hint: String::new(),
        });
    };
    let mut results = Vec::new();
    for (name, r) in &entries {
        let Some(r) = r.as_str() else { continue };
        let s = ref_status(c, r, Some(key)).await;
        if s["status"] == "unauthenticated" {
            return Err(VarsError {
                status: 401,
                error: "Resolver rejected the supplied application key (UNAUTHORIZED)".into(),
                hint: "Check the key: it may be mistyped, expired or revoked. Nothing was tested."
                    .into(),
            });
        }
        results.push(json!({"name": name, "ref": r, "read": s["status"], "kind": s["kind"], "error": s["error"]}));
    }
    Ok(
        json!({"application": app, "environment": env, "results": results,
              "note": "Tests read access only; Resolver cannot test reveal without revealing."}),
    )
}

/// The integration contract for other runtimes: NAME -> ref (never values).
pub async fn export(
    c: &ResolverClient,
    env: &str,
    app: &str,
) -> Result<BTreeMap<String, String>, VarsError> {
    let cfg = c.config().clone();
    check_env(&cfg, env)?;
    check_app(app)?;
    let mref = mapping_ref(&cfg, env, app);
    let Some((_, entries)) = read_mapping(c, &mref).await? else {
        return Err(VarsError {
            status: 404,
            error: format!("{app} has no variables in {env} ({mref} does not exist)"),
            hint: String::new(),
        });
    };
    Ok(entries
        .into_iter()
        .filter_map(|(k, v)| v.as_str().map(|r| (k, r.to_string())))
        .collect())
}

/// Resolve a mapping with an application's own key, for a process about to start.
/// Returns NAME -> value. Used only by `edge vars exec`, which hands the values to the child
/// process environment and nothing else.
pub async fn resolve_for_exec(
    c: &ResolverClient,
    env: &str,
    app: &str,
    app_key: &str,
) -> Result<Vec<(String, String)>, VarsError> {
    // Everything is read with the APPLICATION's key (security review H4): exec never needs
    // Edge's own credential, and the application can only use what Resolver grants it.
    let cfg = c.config().clone();
    check_env(&cfg, env)?;
    check_app(app)?;
    let mref = mapping_ref(&cfg, env, app);
    let Some((_, entries)) = read_mapping_as(c, &mref, Some(app_key)).await? else {
        return Err(VarsError {
            status: 404,
            error: format!(
                "{app} has no variables in {env} ({mref} does not exist or this key may not read it)"
            ),
            hint: format!("Grant the application key read on {mref}."),
        });
    };
    let mut refs = BTreeMap::new();
    for (name, r) in entries {
        if dangerous_env_name(&name) || !valid_var_name(&name) {
            return Err(VarsError {
                status: 400,
                error: format!(
                    "mapping {mref} sets {name}, which edge vars exec refuses to pass to a program"
                ),
                hint: "Remove it from the mapping; nothing was started.".into(),
            });
        }
        let r = r
            .as_str()
            .ok_or_else(|| VarsError {
                status: 400,
                error: format!("mapping {mref} maps {name} to something that is not a reference"),
                hint: "Nothing was started.".into(),
            })?
            .to_string();
        refs.insert(name, r);
    }
    let mut out = Vec::new();
    for (name, r) in refs {
        let first = c
            .call_with_key("resolver.resolve", json!({ "ref": r }), Some(app_key))
            .await?;
        let value = if first["kind"] == "secret" {
            let revealed = c
                .call_with_key(
                    "resolver.resolve",
                    json!({ "ref": r, "reveal": true }),
                    Some(app_key),
                )
                .await?;
            // ResolveResult.secret (resolver-core protocol.ts): the material of a revealed secret.
            revealed["secret"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| VarsError {
                    status: 502,
                    error: format!("Resolver revealed {r} without material in a recognized field"),
                    hint:
                        "Check the Resolver version; Edge was tested with @appport/resolver 0.4.3."
                            .into(),
                })?
        } else {
            match &first["selected"]["value"] {
                Value::String(s) => s.clone(),
                Value::Null => {
                    return Err(VarsError {
                        status: 502,
                        error: format!("{r} has no selected value"),
                        hint: String::new(),
                    });
                }
                other => other.to_string(),
            }
        };
        out.push((name, value));
    }
    Ok(out)
}

#[cfg(test)]
mod env_name_tests {
    use super::*;

    #[test]
    fn code_loading_variables_can_never_be_mapped() {
        for n in [
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "PERL5OPT",
            "RUBYOPT",
            "BASH_ENV",
            "ENV",
            "JAVA_TOOL_OPTIONS",
            "PATH",
            "HOME",
            "SHELL",
            "IFS",
            "GCONV_PATH",
            "BASH_FUNC_x%%",
        ] {
            assert!(dangerous_env_name(n), "{n} must be refused");
        }
        for n in [
            "DATABASE_URL",
            "API_TOKEN",
            "NODE_ENV",
            "PORT",
            "LOG_LEVEL",
            "PATHNAME_PREFIX",
        ] {
            assert!(!dangerous_env_name(n), "{n} is an ordinary variable");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_refs() {
        assert!(valid_var_name("DATABASE_URL") && valid_var_name("_X1"));
        assert!(!valid_var_name("1X") && !valid_var_name("A-B") && !valid_var_name(""));
        assert!(valid_ref("ref://prod/database/url"));
        assert!(
            !valid_ref("ref://prod")
                && !valid_ref("postgres://x")
                && !valid_ref("ref://Prod/x")
                && !valid_ref("ref://prod/-x")
        );
    }

    #[test]
    fn meta_drops_values_and_custody() {
        let out = json!({"ref": "ref://prod/ai/api-key", "kind": "secret", "revision": 1, "currentRevision": 1, "strategy": "single",
            "targets": [{"value": {"credentialRef": "credential-ref:abc", "version": 1, "seal": "zzz"}}],
            "selected": {"value": {"credentialRef": "credential-ref:abc"}}, "ttlSeconds": 30, "updatedAt": "t", "secret": "MATERIAL"});
        let m = meta(&out).to_string();
        for leaked in ["credential-ref", "seal", "MATERIAL", "zzz"] {
            assert!(!m.contains(leaked), "{leaked} leaked: {m}");
        }
        assert!(m.contains("\"targets\":1"));
    }
}
