//! Certificate loading, persistence, and SNI-based selection.
//!
//! On-disk layout (under `<state_dir>/certs/`):
//!   `<domain>.pem`       private key + full chain in ONE file, written atomically,
//!                        so the key and certificate can never be out of step.
//!   `<domain>.pem.prev`  the previous good bundle, kept on every replacement.
//!   `<domain>.json`      issuance status (last error, next retry), see acme.rs.
//!
//! A bundle is only written after it parses, the key matches the certificate,
//! and the certificate is currently valid; an invalid result can never replace
//! a valid certificate.

use arc_swap::ArcSwap;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::util;

pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertSource {
    Acme,
    Manual,
}

impl fmt::Display for CertSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CertSource::Acme => "acme",
            CertSource::Manual => "manual",
        })
    }
}

#[derive(Clone)]
pub struct LoadedCert {
    pub key: Arc<CertifiedKey>,
    pub not_before: u64,
    pub not_after: u64,
    pub source: CertSource,
    /// Issuer common name (display only).
    pub issuer: String,
}

fn issuer_of(ck: &CertifiedKey) -> String {
    ck.cert
        .first()
        .and_then(|c| parse_issuer(c))
        .unwrap_or_default()
}

/// Parse a PEM private key and certificate chain from text; verify they belong together.
pub fn parse_pem_bundle(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<CertifiedKey>, u64, u64), String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("invalid certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("no certificate found in PEM".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| format!("invalid private key PEM: {e}"))?;
    let signing = any_supported_type(&key).map_err(|e| format!("unsupported private key: {e}"))?;
    let (not_before, not_after) =
        parse_validity(&certs[0]).ok_or("cannot read certificate validity")?;
    let ck = CertifiedKey::new(certs, signing);
    ck.keys_match()
        .map_err(|e| format!("private key does not match certificate: {e}"))?;
    Ok((Arc::new(ck), not_before, not_after))
}

pub fn load_pem_pair(cert: &Path, key: &Path) -> Result<LoadedCert, String> {
    let c = std::fs::read(cert).map_err(|e| format!("cannot read {}: {e}", cert.display()))?;
    let k = std::fs::read(key).map_err(|e| format!("cannot read {}: {e}", key.display()))?;
    let (key, not_before, not_after) = parse_pem_bundle(&c, &k)?;
    Ok(LoadedCert {
        issuer: issuer_of(&key),
        key,
        not_before,
        not_after,
        source: CertSource::Manual,
    })
}

// ---- Minimal DER walk to the Validity field of an X.509 certificate. ----

fn der_read(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&l0, mut rest) = rest.split_first()?;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..n] {
            len = (len << 8) | b as usize;
        }
        rest = &rest[n..];
        len
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn parse_time(tag: u8, v: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(v).ok()?;
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |r: std::ops::Range<usize>| rest.get(r).and_then(|x| x.parse::<u32>().ok());
    let (mo, d, h, mi, se) = (n(0..2)?, n(2..4)?, n(4..6)?, n(6..8)?, n(8..10)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let days = util::days_from_civil(year, mo, d);
    let secs = days * 86_400 + (h * 3600 + mi * 60 + se) as i64;
    u64::try_from(secs).ok()
}

/// Returns (notBefore, notAfter) as unix seconds.
pub fn parse_validity(der: &[u8]) -> Option<(u64, u64)> {
    let (t, cert, _) = der_read(der)?;
    if t != 0x30 {
        return None;
    }
    let (t, tbs, _) = der_read(cert)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = tbs;
    let (t, _, r) = der_read(rest)?;
    if t == 0xa0 {
        rest = r; // explicit version
        let (_, _, r) = der_read(rest)?; // serial
        rest = r;
    } else {
        rest = r; // that was the serial
    }
    let (_, _, r) = der_read(rest)?; // signature algorithm
    let (_, _, r) = der_read(r)?; // issuer
    let (t, validity, _) = der_read(r)?;
    if t != 0x30 {
        return None;
    }
    let (t1, nb, r) = der_read(validity)?;
    let (t2, na, _) = der_read(r)?;
    Some((parse_time(t1, nb)?, parse_time(t2, na)?))
}

/// Issuer common name (or organization) of a DER certificate, for display.
pub fn parse_issuer(der: &[u8]) -> Option<String> {
    let (_, cert, _) = der_read(der)?;
    let (_, tbs, _) = der_read(cert)?;
    let (t, _, mut rest) = der_read(tbs)?;
    if t == 0xa0 {
        rest = der_read(rest)?.2; // skip serial after explicit version
    }
    let (_, _, r) = der_read(rest)?; // signature algorithm
    let (t, issuer, _) = der_read(r)?;
    if t != 0x30 {
        return None;
    }
    let (mut cn, mut org) = (None, None);
    let mut rdns = issuer;
    while !rdns.is_empty() {
        let (_, set, next) = der_read(rdns)?;
        rdns = next;
        let mut atvs = set;
        while !atvs.is_empty() {
            let (_, atv, n2) = der_read(atvs)?;
            atvs = n2;
            let (_, oid, after) = der_read(atv)?;
            let (_, val, _) = der_read(after)?;
            let v = String::from_utf8_lossy(val).to_string();
            match oid {
                [0x55, 0x04, 0x03] => cn = Some(v),
                [0x55, 0x04, 0x0a] => org = Some(v),
                _ => {}
            }
        }
    }
    cn.or(org)
}

// ---- Persistence ----

pub fn certs_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("certs")
}

fn bundle_path(state_dir: &Path, domain: &str) -> PathBuf {
    certs_dir(state_dir).join(format!("{domain}.pem"))
}

/// Load a stored ACME bundle for `domain`, if present and parseable.
pub fn load_stored(state_dir: &Path, domain: &str) -> Result<Option<LoadedCert>, String> {
    let p = bundle_path(state_dir, domain);
    let data = match std::fs::read(&p) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
    };
    let (key, nb, na) =
        parse_pem_bundle(&data, &data).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Some(LoadedCert {
        issuer: issuer_of(&key),
        key,
        not_before: nb,
        not_after: na,
        source: CertSource::Acme,
    }))
}

/// Validate then atomically store a newly issued bundle, keeping the previous one.
pub fn store_bundle(
    state_dir: &Path,
    domain: &str,
    key_pem: &str,
    chain_pem: &str,
) -> Result<LoadedCert, String> {
    let (key, nb, na) = parse_pem_bundle(chain_pem.as_bytes(), key_pem.as_bytes())?;
    let now = util::unix_now();
    if na <= now || nb > now + 3600 {
        return Err(format!(
            "refusing to store certificate for {domain}: not currently valid"
        ));
    }
    let dir = certs_dir(state_dir);
    util::ensure_dir(&dir, 0o700).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = bundle_path(state_dir, domain);
    if path.exists() {
        let prev = util::path_with_suffix(&path, ".prev");
        std::fs::copy(&path, &prev)
            .map_err(|e| format!("cannot back up previous certificate: {e}"))?;
    }
    let mut bundle = String::with_capacity(key_pem.len() + chain_pem.len() + 1);
    bundle.push_str(key_pem.trim_end());
    bundle.push('\n');
    bundle.push_str(chain_pem.trim_end());
    bundle.push('\n');
    util::atomic_write(&path, bundle.as_bytes(), 0o600)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(LoadedCert {
        issuer: issuer_of(&key),
        key,
        not_before: nb,
        not_after: na,
        source: CertSource::Acme,
    })
}

// ---- Runtime store + rustls resolver ----

#[derive(Default)]
pub struct CertStore {
    certs: ArcSwap<HashMap<String, LoadedCert>>,
    challenges: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertStore")
    }
}

impl CertStore {
    pub fn get(&self, host: &str) -> Option<LoadedCert> {
        let map = self.certs.load();
        if let Some(c) = map.get(host) {
            return Some(c.clone());
        }
        let (_, parent) = host.split_once('.')?;
        map.get(&format!("*.{parent}")).cloned()
    }

    pub fn insert(&self, domain: &str, cert: LoadedCert) {
        self.certs.rcu(|m| {
            let mut m = HashMap::clone(m);
            m.insert(domain.to_string(), cert.clone());
            m
        });
    }

    /// Replace the full set of manual certificates, keeping ACME ones for `keep_acme` domains.
    pub fn retain_and_set_manual(&self, keep_acme: &[String], manual: Vec<(String, LoadedCert)>) {
        self.certs.rcu(|m| {
            let mut next: HashMap<String, LoadedCert> = m
                .iter()
                .filter(|(d, c)| c.source == CertSource::Acme && keep_acme.contains(d))
                .map(|(d, c)| (d.clone(), c.clone()))
                .collect();
            for (d, c) in &manual {
                next.insert(d.clone(), c.clone());
            }
            next
        });
    }

    pub fn all(&self) -> Vec<(String, LoadedCert)> {
        let mut v: Vec<_> = self
            .certs
            .load()
            .iter()
            .map(|(d, c)| (d.clone(), c.clone()))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    pub fn set_challenge(&self, domain: &str, key: Arc<CertifiedKey>) {
        self.challenges
            .lock()
            .unwrap()
            .insert(domain.to_string(), key);
    }

    pub fn clear_challenge(&self, domain: &str) {
        self.challenges.lock().unwrap().remove(domain);
    }
}

#[derive(Debug)]
pub struct Resolver(pub Arc<CertStore>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name()?.to_ascii_lowercase();
        let is_acme = hello
            .alpn()
            .map(|mut a| a.any(|p| p == ACME_TLS_ALPN))
            .unwrap_or(false);
        if is_acme {
            return self.0.challenges.lock().unwrap().get(&sni).cloned();
        }
        self.0.get(&sni).map(|c| c.key)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Self-signed test certificate valid now; returns (cert_pem, key_pem).
    pub fn self_signed(names: &[&str]) -> (String, String) {
        let ck = rcgen::generate_simple_self_signed(
            names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        (ck.cert.pem(), ck.signing_key.serialize_pem())
    }

    #[test]
    fn validity_parsing_matches_rcgen() {
        let mut params = rcgen::CertificateParams::new(vec!["a.example.com".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2025, 1, 2);
        params.not_after = rcgen::date_time_ymd(2051, 3, 4);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let (nb, na) = parse_validity(cert.der()).unwrap();
        assert_eq!(util::fmt_rfc3339(nb), "2025-01-02T00:00:00Z");
        assert_eq!(util::fmt_rfc3339(na), "2051-03-04T00:00:00Z"); // GeneralizedTime (>= 2050)
        assert_eq!(
            parse_issuer(cert.der()).as_deref(),
            Some("rcgen self signed cert")
        );
    }

    #[test]
    fn garbage_der_is_rejected() {
        assert!(parse_validity(b"").is_none());
        assert!(parse_validity(&[0x30, 0x82, 0xff]).is_none());
        assert!(parse_validity(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
    }

    #[test]
    fn mismatched_key_is_rejected() {
        let (c1, _) = self_signed(&["a.example.com"]);
        let (_, k2) = self_signed(&["a.example.com"]);
        let err = parse_pem_bundle(c1.as_bytes(), k2.as_bytes())
            .err()
            .unwrap();
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn store_keeps_previous_and_rejects_invalid() {
        let dir = std::env::temp_dir().join(format!(
            "edge-certs-{}-{}",
            std::process::id(),
            util::unix_now_millis()
        ));
        let (c1, k1) = self_signed(&["a.example.com"]);
        store_bundle(&dir, "a.example.com", &k1, &c1).unwrap();
        let first = std::fs::read(bundle_path(&dir, "a.example.com")).unwrap();
        // Invalid replacement leaves the stored bundle untouched.
        let (_, k_other) = self_signed(&["a.example.com"]);
        assert!(store_bundle(&dir, "a.example.com", &k_other, &c1).is_err());
        assert_eq!(
            std::fs::read(bundle_path(&dir, "a.example.com")).unwrap(),
            first
        );
        // Valid replacement keeps the previous bundle as .prev.
        let (c2, k2) = self_signed(&["a.example.com"]);
        store_bundle(&dir, "a.example.com", &k2, &c2).unwrap();
        assert_eq!(
            std::fs::read(certs_dir(&dir).join("a.example.com.pem.prev")).unwrap(),
            first
        );
        assert!(load_stored(&dir, "a.example.com").unwrap().is_some());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(bundle_path(&dir, "a.example.com"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "private keys must not be world-readable"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wildcard_lookup() {
        let store = CertStore::default();
        let (c, k) = self_signed(&["*.example.com"]);
        let (key, nb, na) = parse_pem_bundle(c.as_bytes(), k.as_bytes()).unwrap();
        store.insert(
            "*.example.com",
            LoadedCert {
                issuer: issuer_of(&key),
                key,
                not_before: nb,
                not_after: na,
                source: CertSource::Manual,
            },
        );
        assert!(store.get("api.example.com").is_some());
        assert!(store.get("example.com").is_none());
        assert!(store.get("a.b.example.com").is_none());
    }
}
