//! Minimal client for @appport/resolver over the AppPort HTTP transport (ADR-0003,
//! docs/integrations/resolver-protocol.md). One POST per call, JSON envelopes.
//!
//! Security rules enforced here:
//! - Request bodies are never logged (a secret rotation carries material).
//! - The API key is read from a file at call time and never logged or returned.
//! - No caching: every call reflects Resolver's current answer; failures are errors,
//!   never stale substitutes.

use http::{Request, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::config::ResolverConfig;

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

/// A Resolver failure, classified so callers can explain it.
#[derive(Debug, Clone)]
pub struct ResolverError {
    /// AppPort error code (`FORBIDDEN`, `NOT_FOUND`, `CONFLICT`, `UNAUTHORIZED`, `INVALID_INPUT`, ...),
    /// or `UNAVAILABLE` / `MISCONFIGURED` for problems on our side of the connection.
    pub code: String,
    pub message: String,
    pub reason: Option<String>,
    pub decision_id: Option<String>,
    pub current_revision: Option<u64>,
}

impl ResolverError {
    fn local(code: &str, message: impl Into<String>) -> ResolverError {
        ResolverError {
            code: code.into(),
            message: message.into(),
            reason: None,
            decision_id: None,
            current_revision: None,
        }
    }
    /// True when Resolver itself answered (an authoritative decision), false for transport/config problems.
    pub fn authoritative(&self) -> bool {
        !matches!(
            self.code.as_str(),
            "UNAVAILABLE" | "MISCONFIGURED" | "INTERNAL_ERROR"
        )
    }
    /// Plain-language guidance for the operator.
    pub fn hint(&self) -> String {
        match self.code.as_str() {
            "UNAUTHORIZED" => "Resolver rejected Edge's API key. Check [resolver] api_key_file, and that the key is not revoked.".into(),
            "FORBIDDEN" => "Resolver denied this for the API key used (Edge's own key, or the application key you supplied). Grant the needed action (read, write, reveal or admin) on a matching pattern in Resolver; Edge never bypasses Resolver authorization.".into(),
            "NOT_FOUND" => "The reference does not exist, or Edge's key may not read it (Resolver does not distinguish the two).".into(),
            "CONFLICT" => "The reference changed since it was read. Reload and try again.".into(),
            "INVALID_INPUT" => "Resolver refused the change as invalid; see the message.".into(),
            "MISCONFIGURED" => "Fix the [resolver] section of the Edge configuration.".into(),
            _ => "Resolver could not be reached. Check that it is running and that [resolver] url is correct; nothing was changed.".into(),
        }
    }
}

impl std::fmt::Display for ResolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

pub struct ResolverClient {
    cfg: ResolverConfig,
    http: crate::proxy::HttpClient,
}

impl ResolverClient {
    pub fn new(cfg: &ResolverConfig) -> ResolverClient {
        let connect = Duration::from_secs(cfg.timeout_secs.min(10));
        let http = match Self::private_roots(cfg) {
            Some(Ok(roots)) => crate::proxy::build_client_with_roots(connect, roots),
            // An unreadable ca_file must not silently fall back to other trust: trust nothing,
            // so every call fails with a TLS error (and `doctor` names the file).
            Some(Err(_)) => {
                crate::proxy::build_client_with_roots(connect, rustls::RootCertStore::empty())
            }
            None => crate::proxy::build_client(connect),
        };
        ResolverClient {
            cfg: cfg.clone(),
            http,
        }
    }

    /// Roots from `ca_file`, if configured.
    pub fn private_roots(cfg: &ResolverConfig) -> Option<Result<rustls::RootCertStore, String>> {
        if cfg.ca_file.is_empty() {
            return None;
        }
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let load = || -> Result<rustls::RootCertStore, String> {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(&cfg.ca_file)
                .map_err(|e| format!("ca_file {}: {e}", cfg.ca_file))?
            {
                roots
                    .add(c.map_err(|e| format!("ca_file {}: {e}", cfg.ca_file))?)
                    .map_err(|e| format!("ca_file {}: {e}", cfg.ca_file))?;
            }
            if roots.is_empty() {
                return Err(format!("ca_file {} contains no certificates", cfg.ca_file));
            }
            Ok(roots)
        };
        Some(load())
    }

    pub fn config(&self) -> &ResolverConfig {
        &self.cfg
    }

    fn api_key(&self) -> Result<String, ResolverError> {
        let raw = std::fs::read_to_string(&self.cfg.api_key_file).map_err(|e| {
            ResolverError::local(
                "MISCONFIGURED",
                format!("cannot read api_key_file {}: {e}", self.cfg.api_key_file),
            )
        })?;
        let key = raw.trim();
        if key.is_empty() || key.contains(char::is_whitespace) {
            return Err(ResolverError::local(
                "MISCONFIGURED",
                format!(
                    "api_key_file {} does not contain a single API key",
                    self.cfg.api_key_file
                ),
            ));
        }
        Ok(key.to_string())
    }

    fn endpoint(&self) -> String {
        format!("{}/appport", self.cfg.url.trim_end_matches('/'))
    }

    /// Invoke one capability; returns its `output`.
    pub async fn call(&self, capability: &str, input: Value) -> Result<Value, ResolverError> {
        self.call_with_key(capability, input, None).await
    }

    /// Invoke with an explicit key (e.g. to test what an application's own key may do).
    pub async fn call_with_key(
        &self,
        capability: &str,
        input: Value,
        key: Option<&str>,
    ) -> Result<Value, ResolverError> {
        let key = match key {
            Some(k) => k.to_string(),
            None => self.api_key()?,
        };
        let request_id = format!(
            "edge-{}-{}",
            std::process::id(),
            REQUEST_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let envelope = json!({
            "protocol": "appport/1", "type": "request", "requestId": request_id,
            "capability": {"name": capability, "version": 1}, "input": input,
        });
        let req = Request::post(self.endpoint())
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::USER_AGENT,
                format!("edge/{}", env!("CARGO_PKG_VERSION")),
            )
            .body(crate::http_util::full(envelope.to_string()))
            .map_err(|e| {
                ResolverError::local("MISCONFIGURED", format!("invalid resolver url: {e}"))
            })?;
        let timeout = Duration::from_secs(self.cfg.timeout_secs);
        let resp = tokio::time::timeout(timeout, self.http.request(req))
            .await
            .map_err(|_| {
                ResolverError::local(
                    "UNAVAILABLE",
                    format!("no answer from Resolver within {}s", self.cfg.timeout_secs),
                )
            })?
            .map_err(|e| {
                ResolverError::local(
                    "UNAVAILABLE",
                    format!(
                        "cannot reach Resolver at {}: {}",
                        self.cfg.url,
                        crate::proxy::error_chain(&e)
                    ),
                )
            })?;
        let status = resp.status();
        let body = tokio::time::timeout(
            timeout,
            http_body_util::Limited::new(resp.into_body(), 8 << 20).collect(),
        )
        .await
        .map_err(|_| ResolverError::local("UNAVAILABLE", "Resolver response timed out"))?
        .map_err(|e| {
            ResolverError::local("UNAVAILABLE", format!("cannot read Resolver response: {e}"))
        })?
        .to_bytes();
        let v: Value = serde_json::from_slice(&body).map_err(|_| {
            ResolverError::local("UNAVAILABLE", format!("{} did not answer with an AppPort envelope (HTTP {status}); is [resolver] url a Resolver?", self.cfg.url))
        })?;
        if v["ok"] == true {
            return Ok(v["output"].clone());
        }
        let e = &v["error"];
        if e.is_null() {
            return Err(ResolverError::local(
                "UNAVAILABLE",
                format!("unexpected answer from Resolver (HTTP {status})"),
            ));
        }
        Err(ResolverError {
            code: e["code"].as_str().unwrap_or("INTERNAL_ERROR").to_string(),
            message: e["message"]
                .as_str()
                .unwrap_or("Resolver refused the request")
                .to_string(),
            reason: e["details"]["reason"].as_str().map(str::to_string),
            decision_id: e["details"]["decisionId"].as_str().map(str::to_string),
            current_revision: e["details"]["currentRevision"].as_u64(),
        })
    }

    /// Liveness (unauthenticated): `GET /_resolver/health`.
    pub async fn health(&self) -> Result<Value, ResolverError> {
        let req = Request::get(format!(
            "{}/_resolver/health",
            self.cfg.url.trim_end_matches('/')
        ))
        .body(crate::http_util::empty())
        .map_err(|e| ResolverError::local("MISCONFIGURED", format!("invalid resolver url: {e}")))?;
        let resp = tokio::time::timeout(
            Duration::from_secs(self.cfg.timeout_secs),
            self.http.request(req),
        )
        .await
        .map_err(|_| ResolverError::local("UNAVAILABLE", "Resolver health check timed out"))?
        .map_err(|e| {
            ResolverError::local(
                "UNAVAILABLE",
                format!(
                    "cannot reach Resolver at {}: {}",
                    self.cfg.url,
                    crate::proxy::error_chain(&e)
                ),
            )
        })?;
        let ok = resp.status().is_success();
        let body = resp
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default();
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if ok {
            Ok(v)
        } else {
            Err(ResolverError::local(
                "UNAVAILABLE",
                format!("Resolver health: {v}"),
            ))
        }
    }
}
