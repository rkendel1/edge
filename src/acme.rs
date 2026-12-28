//! Automatic certificate issuance and renewal (RFC 8555) via instant-acme.
//!
//! Durability rules:
//! - The ACME account is stored in `<state>/acme/account.json` (0600) and reused.
//! - Each domain has a status file `<state>/certs/<domain>.json` recording failures
//!   and the next allowed attempt, so backoff survives restarts and we never hammer
//!   the CA (rate-limit awareness).
//! - A new certificate is only stored after validation (certs::store_bundle); the
//!   currently served certificate keeps serving until a replacement is stored.

use bytes::Bytes;
use http::Request;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::certs::{self, CertSource};
use crate::config::Config;
use crate::server::App;
use crate::util;

const BACKOFF_SECS: [u64; 7] = [60, 300, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600];
const RATE_LIMIT_MIN_BACKOFF: u64 = 3600;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct DomainStatus {
    /// "valid", "pending", "failed"
    pub state: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub next_attempt: u64,
    #[serde(default)]
    pub last_attempt: u64,
    #[serde(default)]
    pub last_success: u64,
    #[serde(default)]
    pub last_challenge: String,
    /// The ACME directory that issued the current certificate (empty: unknown, pre-0.2).
    #[serde(default)]
    pub directory: String,
}

fn status_path(state_dir: &Path, domain: &str) -> PathBuf {
    certs::certs_dir(state_dir).join(format!("{domain}.json"))
}

pub fn load_status(state_dir: &Path, domain: &str) -> DomainStatus {
    std::fs::read(status_path(state_dir, domain))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save_status_pub(state_dir: &Path, domain: &str, st: &DomainStatus) {
    save_status(state_dir, domain, st)
}

fn save_status(state_dir: &Path, domain: &str, st: &DomainStatus) {
    let dir = certs::certs_dir(state_dir);
    let _ = util::ensure_dir(&dir, 0o700);
    if let Err(e) = util::atomic_write(
        &status_path(state_dir, domain),
        &serde_json::to_vec_pretty(st).unwrap_or_default(),
        0o600,
    ) {
        crate::ev!(
            Error,
            "cert",
            None,
            "cannot persist certificate status for {domain}: {e}"
        );
    }
}

/// Backoff after `failures` consecutive failures (>= 1).
pub fn backoff_secs(failures: u32, rate_limited: bool) -> u64 {
    let idx = (failures.max(1) as usize - 1).min(BACKOFF_SECS.len() - 1);
    let b = BACKOFF_SECS[idx];
    if rate_limited {
        b.max(RATE_LIMIT_MIN_BACKOFF)
    } else {
        b
    }
}

/// Whether a certificate expiring at `not_after` should be renewed now.
pub fn needs_renewal(not_after: u64, now: u64, renew_before_days: u32) -> bool {
    not_after <= now + renew_before_days as u64 * 86_400
}

// ---- HTTP client for the ACME API (embedded Mozilla roots + optional test root) ----

struct AcmeHttp(Client<hyper_rustls::HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>);

impl AcmeHttp {
    fn new(extra_root: &str) -> Result<AcmeHttp, String> {
        let mut roots = crate::http_util::webpki_root_store();
        if !extra_root.is_empty() {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            for c in CertificateDer::pem_file_iter(extra_root)
                .map_err(|e| format!("acme_ca_root: {e}"))?
            {
                roots
                    .add(c.map_err(|e| format!("acme_ca_root: {e}"))?)
                    .map_err(|e| format!("acme_ca_root: {e}"))?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(15)));
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);
        Ok(AcmeHttp(Client::builder(TokioExecutor::new()).build(https)))
    }
}

impl HttpClient for AcmeHttp {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let fut = self.0.request(req);
        Box::pin(async move {
            match tokio::time::timeout(Duration::from_secs(60), fut).await {
                Ok(Ok(rsp)) => Ok(BytesResponse::from(rsp)),
                Ok(Err(e)) => Err(instant_acme::Error::Other(Box::new(e))),
                Err(_) => Err(instant_acme::Error::Other("ACME request timed out".into())),
            }
        })
    }
}

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory: String,
    credentials: AccountCredentials,
}

async fn account(cfg: &Config) -> Result<Account, String> {
    let s = &cfg.server;
    let path = cfg.state_dir().join("acme").join("account.json");
    let http = || AcmeHttp::new(&s.acme_ca_root).map(|h| Box::new(h) as Box<dyn HttpClient>);
    if let Ok(bytes) = std::fs::read(&path) {
        match serde_json::from_slice::<StoredAccount>(&bytes) {
            Ok(stored) if stored.directory == s.acme_directory => {
                return Account::builder_with_http(http()?)
                    .from_credentials(stored.credentials)
                    .await
                    .map_err(|e| format!("cannot load ACME account: {e}"));
            }
            Ok(_) => crate::ev!(
                Info,
                "cert",
                None,
                "ACME directory changed; creating a new account"
            ),
            Err(e) => crate::ev!(
                Warn,
                "cert",
                None,
                "ACME account file {} unreadable ({e}); creating a new account",
                path.display()
            ),
        }
    }
    let contact = if s.acme_email.is_empty() {
        None
    } else {
        Some(format!("mailto:{}", s.acme_email))
    };
    let contacts: Vec<&str> = contact.iter().map(|c| c.as_str()).collect();
    let (acct, creds) = Account::builder_with_http(http()?)
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            s.acme_directory.clone(),
            None,
        )
        .await
        .map_err(|e| format!("cannot create ACME account at {}: {e}", s.acme_directory))?;
    let stored = StoredAccount {
        directory: s.acme_directory.clone(),
        credentials: creds,
    };
    util::ensure_dir(path.parent().unwrap(), 0o700).map_err(|e| e.to_string())?;
    util::atomic_write(
        &path,
        &serde_json::to_vec_pretty(&stored).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| format!("cannot save ACME account: {e}"))?;
    crate::ev!(
        Info,
        "cert",
        None,
        "created ACME account at {}",
        s.acme_directory
    );
    Ok(acct)
}

/// Removes challenge responses when the issuance attempt ends, however it ends.
struct ChallengeCleanup<'a> {
    app: &'a App,
    /// DNS records, removed explicitly by `remove_records` (deletion is asynchronous).
    records: Vec<crate::dns::Record>,
    tokens: Vec<String>,
    alpn_domains: Vec<String>,
}

impl Drop for ChallengeCleanup<'_> {
    fn drop(&mut self) {
        let mut m = self.app.http01.lock().unwrap();
        for t in &self.tokens {
            m.remove(t);
        }
        for d in &self.alpn_domains {
            self.app.certs.clear_challenge(d);
        }
    }
}

fn alpn_challenge_cert(
    domain: &str,
    digest: &[u8],
) -> Result<Arc<rustls::sign::CertifiedKey>, String> {
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_string()]).map_err(|e| e.to_string())?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let (ck, _, _) = certs::parse_pem_bundle(cert.pem().as_bytes(), key.serialize_pem().as_bytes())
        .or_else(|_| {
            // Validity parsing is irrelevant for challenge certs; build directly.
            let der = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der())
                .map_err(|e| e.to_string())?;
            let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&der)
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((
                Arc::new(rustls::sign::CertifiedKey::new(
                    vec![cert.der().clone()],
                    signer,
                )),
                0,
                0,
            ))
        })?;
    Ok(ck)
}

async fn remove_records(dns: Option<&crate::dns::Cloudflare>, cleanup: &mut ChallengeCleanup<'_>) {
    let Some(dns) = dns else { return };
    for r in cleanup.records.drain(..) {
        if let Err(e) = dns.delete(&r).await {
            crate::ev!(
                Warn,
                "cert",
                None,
                "could not delete a DNS challenge record: {e}"
            );
        }
    }
}

async fn issue(
    app: &App,
    acct: &Account,
    domain: &str,
    challenge: ChallengeType,
    dns: Option<&crate::dns::Cloudflare>,
    propagation: Duration,
) -> Result<(String, String), instant_acme::Error> {
    let mut cleanup = ChallengeCleanup {
        app,
        records: Vec::new(),
        tokens: Vec::new(),
        alpn_domains: Vec::new(),
    };
    let result = order_certificate(acct, domain, challenge, dns, propagation, &mut cleanup).await;
    remove_records(dns, &mut cleanup).await;
    result
}

async fn order_certificate(
    acct: &Account,
    domain: &str,
    challenge: ChallengeType,
    dns: Option<&crate::dns::Cloudflare>,
    propagation: Duration,
    cleanup: &mut ChallengeCleanup<'_>,
) -> Result<(String, String), instant_acme::Error> {
    let app = cleanup.app;
    let ids = [Identifier::Dns(domain.to_string())];
    let mut order = acct.new_order(&NewOrder::new(&ids)).await?;
    {
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a?;
            match a.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => {
                    return Err(instant_acme::Error::Other(
                        format!("authorization is {other:?}").into(),
                    ));
                }
            }
            let mut ch = a.challenge(challenge.clone()).ok_or_else(|| {
                instant_acme::Error::Other(
                    format!("CA did not offer a {challenge:?} challenge").into(),
                )
            })?;
            let ka = ch.key_authorization();
            match challenge {
                ChallengeType::Http01 => {
                    app.http01
                        .lock()
                        .unwrap()
                        .insert(ch.token.clone(), ka.as_str().to_string());
                    cleanup.tokens.push(ch.token.clone());
                }
                ChallengeType::TlsAlpn01 => {
                    let ck = alpn_challenge_cert(domain, ka.digest().as_ref())
                        .map_err(|e| instant_acme::Error::Other(e.into()))?;
                    app.certs.set_challenge(domain, ck);
                    cleanup.alpn_domains.push(domain.to_string());
                }
                ChallengeType::Dns01 => {
                    let dns = dns.ok_or_else(|| {
                        instant_acme::Error::Other("dns-01 needs [server] dns_provider".into())
                    })?;
                    let base = domain.strip_prefix("*.").unwrap_or(domain);
                    let record = dns
                        .set_txt(base, &ka.dns_value())
                        .await
                        .map_err(|e| instant_acme::Error::Other(e.into()))?;
                    cleanup.records.push(record);
                    tokio::time::sleep(propagation).await;
                }
                _ => unreachable!("only http-01, tls-alpn-01 and dns-01 are used"),
            }
            ch.set_ready().await?;
        }
    }
    let policy = RetryPolicy::new()
        .initial_delay(Duration::from_millis(500))
        .timeout(Duration::from_secs(120));
    let status = order.poll_ready(&policy).await?;
    if status != OrderStatus::Ready {
        // Collect per-authorization errors for a useful message.
        let mut detail = Vec::new();
        let mut auths = order.authorizations();
        while let Some(Ok(a)) = auths.next().await {
            for c in &a.challenges {
                if let Some(e) = &c.error {
                    detail.push(e.to_string());
                }
            }
        }
        return Err(instant_acme::Error::Other(
            format!("order is {status:?}: {}", detail.join("; ")).into(),
        ));
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| instant_acme::Error::Other(e.into()))?;
    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| instant_acme::Error::Other(e.into()))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params
        .serialize_request(&key)
        .map_err(|e| instant_acme::Error::Other(e.into()))?;
    order.finalize_csr(csr.der()).await?;
    let chain = order.poll_certificate(&policy).await?;
    Ok((key.serialize_pem(), chain))
}

fn is_rate_limited(e: &instant_acme::Error) -> bool {
    match e {
        instant_acme::Error::Api(p) => p
            .r#type
            .as_deref()
            .is_some_and(|t| t.ends_with(":rateLimited")),
        _ => e.to_string().contains("rateLimited"),
    }
}

/// One pass over all auto-TLS domains. Returns the soonest time anything needs attention.
async fn run_once(app: &App) -> u64 {
    let rt = app.runtime.load_full();
    let cfg = &rt.config;
    let s = &cfg.server;
    let state_dir = cfg.state_dir();
    let now = util::unix_now();
    let mut next_wake = now + s.cert_check_interval_secs;
    let mut acct: Option<Account> = None;

    for domain in cfg.acme_domains() {
        let mut st = load_status(&state_dir, &domain);
        let current = app
            .certs
            .get(&domain)
            .filter(|c| c.source == CertSource::Acme);
        // A certificate from another CA than the configured one (e.g. after switching from
        // Let's Encrypt staging to production) is replaced now, not at its normal renewal.
        let other_ca = !st.directory.is_empty() && st.directory != s.acme_directory;
        if other_ca && current.is_some() && st.state == "valid" {
            crate::ev!(
                Info,
                "cert",
                None,
                "{domain}: certificate was issued by {}; requesting one from {}",
                st.directory,
                s.acme_directory
            );
            st.next_attempt = 0;
        }
        if let Some(c) = &current
            && !other_ca
            && !needs_renewal(c.not_after, now, s.renew_before_days)
        {
            if st.state != "valid" {
                st.state = "valid".into();
                st.failures = 0;
                st.next_attempt = 0;
                save_status(&state_dir, &domain, &st);
            }
            app.cert_status.lock().unwrap().insert(domain.clone(), st);
            continue;
        }
        if st.next_attempt > now {
            next_wake = next_wake.min(st.next_attempt);
            app.cert_status.lock().unwrap().insert(domain.clone(), st);
            continue;
        }
        if acct.is_none() {
            match account(cfg).await {
                Ok(a) => acct = Some(a),
                Err(e) => {
                    crate::ev!(Error, "cert", None, "{e}");
                    st.failures += 1;
                    st.state = if current.is_some() {
                        "valid".into()
                    } else {
                        "failed".into()
                    };
                    st.last_error = e;
                    st.last_attempt = now;
                    st.next_attempt = now + backoff_secs(st.failures, false);
                    next_wake = next_wake.min(st.next_attempt);
                    save_status(&state_dir, &domain, &st);
                    app.cert_status.lock().unwrap().insert(domain.clone(), st);
                    continue;
                }
            }
        }
        let challenge = match s.acme_challenge.as_str() {
            _ if domain.starts_with("*.") => ChallengeType::Dns01,
            "dns-01" => ChallengeType::Dns01,
            "http-01" => ChallengeType::Http01,
            "tls-alpn-01" => ChallengeType::TlsAlpn01,
            _ if st.failures % 2 == 1 => ChallengeType::TlsAlpn01,
            _ => ChallengeType::Http01,
        };
        let ch_name = match challenge {
            ChallengeType::TlsAlpn01 => "tls-alpn-01",
            ChallengeType::Dns01 => "dns-01",
            _ => "http-01",
        };
        crate::ev!(
            Info,
            "cert",
            None,
            "{} certificate for {domain} via {ch_name}",
            if current.is_some() {
                "renewing"
            } else {
                "obtaining"
            }
        );
        st.last_attempt = now;
        st.last_challenge = ch_name.into();
        let dns = match challenge {
            ChallengeType::Dns01 => Some(crate::dns::Cloudflare::new(&s.dns_api_token_file)),
            _ => None,
        };
        let propagation = Duration::from_secs(s.dns_propagation_secs.unwrap_or(30));
        let result = match dns.transpose() {
            Ok(dns) => {
                let acct = acct.as_ref().unwrap();
                issue(app, acct, &domain, challenge, dns.as_ref(), propagation).await
            }
            Err(e) => Err(instant_acme::Error::Other(e.into())),
        };
        match result
            .map_err(|e| (is_rate_limited(&e), e.to_string()))
            .and_then(|(key, chain)| {
                certs::store_bundle(&state_dir, &domain, &key, &chain).map_err(|e| (false, e))
            }) {
            Ok(cert) => {
                crate::ev!(
                    Info,
                    "cert",
                    None,
                    "certificate for {domain} stored; valid until {}",
                    util::fmt_rfc3339(cert.not_after)
                );
                app.certs.insert(&domain, cert);
                st = DomainStatus {
                    state: "valid".into(),
                    last_success: util::unix_now(),
                    last_challenge: ch_name.into(),
                    directory: s.acme_directory.clone(),
                    ..Default::default()
                };
            }
            Err((rate_limited, e)) => {
                st.failures += 1;
                let wait = backoff_secs(st.failures, rate_limited);
                st.next_attempt = util::unix_now() + wait;
                st.state = if current.is_some() {
                    "valid".into()
                } else {
                    "failed".into()
                };
                st.last_error = e.clone();
                next_wake = next_wake.min(st.next_attempt);
                crate::ev!(
                    Error,
                    "cert",
                    None,
                    "certificate for {domain} failed (attempt {}{}): {e}; next attempt in {wait}s{}",
                    st.failures,
                    if rate_limited { ", rate limited" } else { "" },
                    if current.is_some() {
                        "; the current certificate keeps serving"
                    } else {
                        ""
                    }
                );
            }
        }
        save_status(&state_dir, &domain, &st);
        app.cert_status.lock().unwrap().insert(domain.clone(), st);
    }
    next_wake
}

pub async fn manager(app: Arc<App>) {
    // Small delay so listeners are fully up before the CA tries to validate.
    tokio::time::sleep(Duration::from_millis(200)).await;
    loop {
        let next = run_once(&app).await;
        let wait = next.saturating_sub(util::unix_now()).max(1);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = app.cert_wake.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_schedule() {
        assert_eq!(backoff_secs(1, false), 60);
        assert_eq!(backoff_secs(2, false), 300);
        assert_eq!(backoff_secs(1, true), 3600);
        assert_eq!(backoff_secs(100, false), 12 * 3600);
    }

    #[test]
    fn renewal_window() {
        let now = 1_000_000_000;
        assert!(needs_renewal(now + 29 * 86_400, now, 30));
        assert!(!needs_renewal(now + 31 * 86_400, now, 30));
    }

    #[test]
    fn status_persists() {
        let dir = std::env::temp_dir().join(format!(
            "edge-acme-{}-{}",
            std::process::id(),
            util::unix_now_millis()
        ));
        let st = DomainStatus {
            state: "failed".into(),
            failures: 3,
            next_attempt: 42,
            ..Default::default()
        };
        save_status(&dir, "a.example.com", &st);
        assert_eq!(load_status(&dir, "a.example.com"), st);
        assert_eq!(
            load_status(&dir, "missing.example.com"),
            DomainStatus::default()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn alpn_cert_builds() {
        alpn_challenge_cert("a.example.com", &[7u8; 32]).unwrap();
    }
}
