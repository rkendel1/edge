//! DNS-01 challenge records through the Cloudflare API (needed for wildcard certificates).

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::Duration;

use crate::http_util::full;
use crate::proxy::{HttpClient, build_client};

const API: &str = "https://api.cloudflare.com/client/v4";

pub struct Cloudflare {
    client: HttpClient,
    api: String,
    token: String,
}

/// A TXT record we created and must delete again.
pub struct Record {
    zone: String,
    id: String,
}

impl Cloudflare {
    pub fn new(token_file: &str) -> Result<Cloudflare, String> {
        let token = std::fs::read_to_string(token_file)
            .map_err(|e| format!("dns_api_token_file {token_file}: {e}"))?
            .trim()
            .to_string();
        if token.is_empty() {
            return Err(format!("dns_api_token_file {token_file} is empty"));
        }
        // Overridable only through the service environment (tests), never from the config
        // file, so that editing the config cannot send the token somewhere else.
        let api = std::env::var("EDGE_CLOUDFLARE_API_URL").unwrap_or_else(|_| API.into());
        Ok(Cloudflare {
            client: build_client(Duration::from_secs(15)),
            api,
            token,
        })
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, String> {
        let req = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.api))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, "edge")
            .body(full(Bytes::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            )))
            .map_err(|e| format!("Cloudflare API request: {e}"))?;
        let exchange = async {
            let resp = self
                .client
                .request(req)
                .await
                .map_err(|e| crate::proxy::error_chain(&e))?;
            let status = resp.status();
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            Ok::<_, String>((status, bytes))
        };
        let (status, bytes) = tokio::time::timeout(Duration::from_secs(30), exchange)
            .await
            .map_err(|_| "Cloudflare API timed out".to_string())?
            .map_err(|e| format!("Cloudflare API: {e}"))?;
        let v: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        if !status.is_success() || v["success"] != Value::Bool(true) {
            return Err(format!(
                "Cloudflare API returned {status}: {}",
                v["errors"][0]["message"].as_str().unwrap_or("no detail")
            ));
        }
        Ok(v["result"].clone())
    }

    /// The zone holding `domain`: the longest suffix the token can see.
    async fn zone_id(&self, domain: &str) -> Result<String, String> {
        let mut name = domain;
        while name.contains('.') {
            let found = self
                .call(Method::GET, &format!("/zones?name={name}"), None)
                .await?;
            if let Some(id) = found[0]["id"].as_str() {
                return Ok(id.to_string());
            }
            name = name.split_once('.').map(|(_, rest)| rest).unwrap_or("");
        }
        Err(format!(
            "no Cloudflare zone for {domain} is visible to the API token (it needs Zone:Read and DNS:Edit)"
        ))
    }

    /// Create `_acme-challenge.<domain>` with `value`.
    pub async fn set_txt(&self, domain: &str, value: &str) -> Result<Record, String> {
        let zone = self.zone_id(domain).await?;
        let made = self
            .call(
                Method::POST,
                &format!("/zones/{zone}/dns_records"),
                Some(json!({
                    "type": "TXT",
                    "name": format!("_acme-challenge.{domain}"),
                    "content": value,
                    "ttl": 60,
                })),
            )
            .await?;
        let id = made["id"]
            .as_str()
            .ok_or("Cloudflare API returned no record id")?
            .to_string();
        Ok(Record { zone, id })
    }

    pub async fn delete(&self, r: &Record) -> Result<(), String> {
        self.call(
            Method::DELETE,
            &format!("/zones/{}/dns_records/{}", r.zone, r.id),
            None,
        )
        .await
        .map(|_| ())
    }
}
