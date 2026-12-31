//! Static file serving.
//!
//! Security: request paths are percent-decoded and split into segments; `..`,
//! NUL and backslashes are rejected, dot-files are hidden (except `.well-known`),
//! and the final path is canonicalized and must stay inside the canonical root,
//! which blocks symlink escapes.

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncRead, AsyncSeekExt, ReadBuf};

use crate::http_util::{Body, BoxError, empty, full, text_response};

const CHUNK: usize = 64 * 1024;
const MIN_COMPRESS: u64 = 1024;
/// zlib level 5: same default as Caddy's `encode gzip`.
const GZIP_LEVEL: u32 = 5;

pub struct StaticSite {
    pub root: PathBuf,
    pub spa: bool,
    pub browse: bool,
    pub cache_control: Option<HeaderValue>,
    /// Edge's own secrets and state: never served, even if the root is later swapped for a
    /// link that leads there (checked on every request after canonicalization).
    pub forbidden: std::sync::Arc<Vec<PathBuf>>,
}

impl StaticSite {
    pub fn new(root: &str, spa: bool, browse: bool, cache_control: &str) -> StaticSite {
        // Canonicalize at load; if the root does not exist yet, keep it as given and
        // canonicalize per request (serve() will 404 until it exists).
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| PathBuf::from(root));
        StaticSite {
            root,
            spa,
            browse,
            cache_control: HeaderValue::from_str(cache_control)
                .ok()
                .filter(|_| !cache_control.is_empty()),
            forbidden: Default::default(),
        }
    }
}

fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Turn a URL path into safe relative segments, or None if it must be rejected.
pub fn safe_segments(url_path: &str) -> Option<Vec<String>> {
    let decoded = String::from_utf8(percent_decode(url_path)?).ok()?;
    if decoded.contains('\0') || decoded.contains('\\') {
        return None;
    }
    let mut segs = Vec::new();
    for (i, seg) in decoded.split('/').enumerate() {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s if s.starts_with('.') && !(i == 1 && s == ".well-known") => return None,
            s => segs.push(s.to_string()),
        }
    }
    Some(segs)
}

fn mime_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" | "md" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    }
}

pub(crate) fn compressible(mime: &str) -> bool {
    mime.starts_with("text/")
        || [
            "application/json",
            "application/manifest+json",
            "application/xml",
            "image/svg+xml",
            "application/wasm",
        ]
        .contains(&mime)
}

pub(crate) fn accepts(headers: &HeaderMap, coding: &str) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| {
            let mut it = t.trim().split(';');
            let name = it.next().unwrap_or("").trim();
            let q_zero = it.any(|p| matches!(p.trim(), "q=0" | "q=0.0" | "q=0.00" | "q=0.000"));
            name.eq_ignore_ascii_case(coding) && !q_zero
        })
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

enum Found {
    File(Picked),
    /// A directory asked for without its trailing slash: redirect to the same URL plus `/`.
    AddSlash,
    Listing(PathBuf),
    Missing,
}

/// Everything decided about a file response in one blocking-pool hop.
struct Picked {
    mime: &'static str,
    mtime: u64,
    base_len: u64,
    encoding: Option<&'static str>,
    file: std::fs::File,
    len: u64,
    /// Whole (possibly compressed) content, for small files.
    inline: Option<Bytes>,
    /// Compress while streaming (large compressible files).
    gzip_stream: bool,
}

/// Files up to this size are read (and, if needed, compressed) in the blocking hop.
const INLINE_MAX: u64 = 256 * 1024;

struct Want {
    br: bool,
    gzip: bool,
    range: bool,
}

/// Canonicalize and require the result to be inside the canonical root.
fn within_root(root: &Path, p: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(p).ok()?;
    canon.starts_with(root).then_some(canon)
}

fn mtime_secs(m: &std::fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn gzip_bytes(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = GzEncoder::new(
        Vec::with_capacity(data.len() / 3 + 64),
        Compression::new(GZIP_LEVEL),
    );
    enc.write_all(data)?;
    enc.finish()
}

/// Bounded cache of gzip output for small files, keyed by (path, mtime, size), so an
/// unchanged file is compressed once rather than on every request. A changed file gets
/// a new key; when the byte budget is exceeded the cache is simply cleared.
const GZ_CACHE_MAX_BYTES: usize = 16 << 20;
type GzKey = (PathBuf, u64, u64);
static GZ_CACHE: std::sync::Mutex<Option<(usize, std::collections::HashMap<GzKey, Bytes>)>> =
    std::sync::Mutex::new(None);

fn gz_cache_get(k: &GzKey) -> Option<Bytes> {
    GZ_CACHE.lock().ok()?.as_ref()?.1.get(k).cloned()
}

fn gz_cache_put(k: GzKey, v: Bytes) {
    let Ok(mut g) = GZ_CACHE.lock() else { return };
    let (size, map) = g.get_or_insert_with(Default::default);
    if *size + v.len() > GZ_CACHE_MAX_BYTES {
        map.clear();
        *size = 0;
    }
    *size += v.len();
    if let Some(old) = map.insert(k, v) {
        *size -= old.len();
    }
}

/// Synchronous resolution: runs on the blocking pool.
fn resolve_blocking(
    root: &Path,
    spa: bool,
    browse: bool,
    rel_path: &str,
    has_slash: bool,
    want: Want,
    forbidden: &[PathBuf],
) -> Found {
    let Ok(root) = std::fs::canonicalize(root) else {
        return Found::Missing;
    };
    let Some(segs) = safe_segments(rel_path) else {
        return Found::Missing;
    };
    let mut path = root.clone();
    for s in &segs {
        path.push(s);
    }
    let mut found = match std::fs::metadata(&path) {
        Ok(m) if m.is_dir() => {
            if !has_slash {
                return Found::AddSlash;
            }
            let index = path.join("index.html");
            match std::fs::metadata(&index) {
                Ok(m) if m.is_file() => Some((index, m)),
                _ if browse => {
                    if forbidden
                        .iter()
                        .any(|f| path.starts_with(f) || root.starts_with(f) || f.starts_with(&path))
                    {
                        return Found::Missing;
                    }
                    return within_root(&root, &path)
                        .map(Found::Listing)
                        .unwrap_or(Found::Missing);
                }
                _ => None,
            }
        }
        Ok(m) if m.is_file() => Some((path, m)),
        _ => None,
    };
    if found.is_none() && spa {
        let index = root.join("index.html");
        found = std::fs::metadata(&index)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| (index, m));
    }
    let Some((path, meta)) = found else {
        return Found::Missing;
    };
    let Some(path) = within_root(&root, &path) else {
        return Found::Missing;
    };
    if forbidden
        .iter()
        .any(|f| path.starts_with(f) || root.starts_with(f))
    {
        return Found::Missing;
    }
    let mime = mime_for(&path);
    let mut chosen: Option<(&'static str, PathBuf, u64)> = None;
    if compressible(mime) {
        for (coding, ext, ok) in [("br", "br", want.br), ("gzip", "gz", want.gzip)] {
            if !ok {
                continue;
            }
            let side = crate::util::path_with_suffix(&path, &format!(".{ext}"));
            if let Ok(m) = std::fs::metadata(&side)
                && m.is_file()
                && within_root(&root, &side).is_some()
            {
                chosen = Some((coding, side, m.len()));
                break;
            }
        }
    }
    let gzip_live = chosen.is_none()
        && compressible(mime)
        && meta.len() >= MIN_COMPRESS
        && want.gzip
        && !want.range;
    let (file_path, len, encoding) = match &chosen {
        Some((c, p, l)) => (p.clone(), *l, Some(*c)),
        None if gzip_live => (path.clone(), meta.len(), Some("gzip")),
        None => (path.clone(), meta.len(), None),
    };
    let Ok(mut file) = std::fs::File::open(&file_path) else {
        return Found::Missing;
    };
    let mut inline = None;
    if len <= INLINE_MAX && !want.range {
        let key = (file_path.clone(), mtime_secs(&meta), meta.len());
        if gzip_live {
            // Cache hit: no read, no allocation proportional to the file.
            inline = gz_cache_get(&key);
        }
        if inline.is_none() {
            let mut buf = Vec::with_capacity(len as usize);
            if std::io::Read::read_to_end(&mut file, &mut buf).is_err() {
                return Found::Missing;
            }
            if gzip_live {
                match gzip_bytes(&buf) {
                    Ok(z) => {
                        let z = Bytes::from(z);
                        gz_cache_put(key, z.clone());
                        inline = Some(z);
                    }
                    Err(_) => return Found::Missing,
                }
            } else {
                inline = Some(Bytes::from(buf));
            }
        }
    }
    Found::File(Picked {
        mime,
        mtime: mtime_secs(&meta),
        base_len: meta.len(),
        encoding,
        file,
        len: inline.as_ref().map(|b| b.len() as u64).unwrap_or(len),
        gzip_stream: gzip_live && inline.is_none(),
        inline,
    })
}

fn etag_matches(header_val: Option<&HeaderValue>, etag: &str) -> bool {
    let Some(v) = header_val.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    v.split(',')
        .map(|t| t.trim().trim_start_matches("W/"))
        .any(|t| t == "*" || t == etag)
}

/// Parse a single `bytes=` range against `len`. Ok(None) = no/ignored range; Err = unsatisfiable.
fn parse_range(v: &str, len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = v.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None); // multi-range: serve the full entity
    }
    let (a, b) = spec.split_once('-').ok_or(())?;
    let (a, b) = (a.trim(), b.trim());
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        (len.saturating_sub(n), len.checked_sub(1).ok_or(())?)
    } else {
        let s: u64 = a.parse().map_err(|_| ())?;
        let e: u64 = if b.is_empty() {
            len.saturating_sub(1)
        } else {
            b.parse::<u64>().map_err(|_| ())?.min(len.saturating_sub(1))
        };
        (s, e)
    };
    if len == 0 || start >= len || start > end {
        return Err(());
    }
    Ok(Some((start, end)))
}

/// Serve `rel_path` (the request path after `strip_path`) from `site`. `public_path` is the
/// normalized path the client requested: whether it ends in `/` decides directory redirects,
/// and the redirect is built from it, so that it keeps a stripped route prefix.
pub async fn serve(
    site: &StaticSite,
    method: &Method,
    headers: &HeaderMap,
    rel_path: &str,
    public_path: &str,
    query: Option<&str>,
) -> Response<Body> {
    if method != Method::GET && method != Method::HEAD {
        let mut r = text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    let range_hdr = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let want = Want {
        br: accepts(headers, "br"),
        gzip: accepts(headers, "gzip"),
        range: range_hdr.is_some(),
    };
    let (root, spa, browse) = (site.root.clone(), site.spa, site.browse);
    let forbidden = site.forbidden.clone();
    let rp = rel_path.to_string();
    let has_slash = public_path.ends_with('/');
    let found = tokio::task::spawn_blocking(move || {
        resolve_blocking(&root, spa, browse, &rp, has_slash, want, &forbidden)
    })
    .await
    .unwrap_or(Found::Missing);
    let p = match found {
        Found::File(p) => p,
        Found::AddSlash => {
            let loc = match query {
                Some(q) => format!("{public_path}/?{q}"),
                None => format!("{public_path}/"),
            };
            return Response::builder()
                .status(StatusCode::PERMANENT_REDIRECT)
                .header(header::LOCATION, loc)
                .body(empty())
                .expect("valid response");
        }
        Found::Listing(dir) => return listing(&dir, rel_path, method).await,
        Found::Missing => return text_response(StatusCode::NOT_FOUND, "not found"),
    };
    let base_etag = format!("\"{:x}-{:x}\"", p.mtime, p.base_len);
    let etag = match p.encoding {
        Some(c) => format!("{}-{c}\"", base_etag.trim_end_matches('"')),
        None => base_etag,
    };
    let last_modified =
        httpdate::fmt_http_date(UNIX_EPOCH + std::time::Duration::from_secs(p.mtime));
    let mut b = Response::builder()
        .header(header::CONTENT_TYPE, p.mime)
        .header(header::ETAG, &etag)
        .header(header::LAST_MODIFIED, &last_modified)
        .header(
            header::ACCEPT_RANGES,
            if p.encoding.is_none() {
                "bytes"
            } else {
                "none"
            },
        );
    if compressible(p.mime) {
        b = b.header(header::VARY, "Accept-Encoding");
    }
    if let Some(cc) = &site.cache_control {
        b = b.header(header::CACHE_CONTROL, cc.clone());
    }
    if let Some(c) = p.encoding {
        b = b.header(header::CONTENT_ENCODING, c);
    }

    // Conditional requests (If-None-Match takes precedence over If-Modified-Since).
    let not_modified = if headers.contains_key(header::IF_NONE_MATCH) {
        etag_matches(headers.get(header::IF_NONE_MATCH), &etag)
    } else if let Some(ims) = headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| httpdate::parse_http_date(v).ok())
    {
        p.mtime
            <= ims
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
    } else {
        false
    };
    if not_modified {
        return b
            .status(StatusCode::NOT_MODIFIED)
            .body(empty())
            .expect("valid response");
    }

    let mut start = 0u64;
    let mut len = p.len;
    let mut status = StatusCode::OK;
    if p.encoding.is_none()
        && let Some(rv) = &range_hdr
    {
        let if_range_ok = match headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) {
            None => true,
            Some(v) if v.starts_with('"') || v.starts_with("W/") => v == etag,
            Some(v) => {
                httpdate::parse_http_date(v).ok()
                    == Some(UNIX_EPOCH + std::time::Duration::from_secs(p.mtime))
            }
        };
        if if_range_ok {
            match parse_range(rv, p.len) {
                Ok(Some((s, e))) => {
                    start = s;
                    len = e - s + 1;
                    status = StatusCode::PARTIAL_CONTENT;
                    b = b.header(header::CONTENT_RANGE, format!("bytes {s}-{e}/{}", p.len));
                }
                Ok(None) => {}
                Err(()) => {
                    return b
                        .status(StatusCode::RANGE_NOT_SATISFIABLE)
                        .header(header::CONTENT_RANGE, format!("bytes */{}", p.len))
                        .body(empty())
                        .expect("valid response");
                }
            }
        }
    }
    if !p.gzip_stream {
        b = b.header(header::CONTENT_LENGTH, len);
    }
    let b = b.status(status);
    if method == Method::HEAD {
        return b.body(empty()).expect("valid response");
    }
    if let Some(data) = p.inline {
        return b.body(full(data)).expect("valid response");
    }
    let mut file = tokio::fs::File::from_std(p.file);
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR, "read error");
    }
    let gzip = p.gzip_stream.then(|| {
        Some(GzEncoder::new(
            Vec::with_capacity(CHUNK),
            Compression::new(GZIP_LEVEL),
        ))
    });
    b.body(
        FileBody {
            file,
            remaining: len,
            buf: vec![0; CHUNK],
            gzip,
        }
        .boxed(),
    )
    .expect("valid response")
}

/// Streams a file region in 64 KiB chunks, optionally gzip-compressing on the fly.
/// Memory per response is bounded by the chunk size regardless of file size.
struct FileBody {
    file: tokio::fs::File,
    remaining: u64,
    buf: Vec<u8>,
    /// Some(Some(enc)) = gzip active; Some(None) = gzip trailer already emitted.
    gzip: Option<Option<GzEncoder<Vec<u8>>>>,
}

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            if this.remaining == 0 {
                return match &mut this.gzip {
                    Some(enc @ Some(_)) => {
                        let out = enc
                            .take()
                            .unwrap()
                            .finish()
                            .map_err(|e| Box::new(e) as BoxError)?;
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))))
                    }
                    _ => Poll::Ready(None),
                };
            }
            let want = (this.buf.len() as u64).min(this.remaining) as usize;
            let mut rb = ReadBuf::new(&mut this.buf[..want]);
            ready!(Pin::new(&mut this.file).poll_read(cx, &mut rb))
                .map_err(|e| Box::new(e) as BoxError)?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Some(Err("file truncated while reading".into())));
            }
            this.remaining -= n as u64;
            match &mut this.gzip {
                Some(Some(enc)) => {
                    enc.write_all(&this.buf[..n])
                        .map_err(|e| Box::new(e) as BoxError)?;
                    let out = std::mem::take(enc.get_mut());
                    if out.is_empty() {
                        continue; // compressor buffered everything; read more
                    }
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                }
                _ => {
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(
                        &this.buf[..n],
                    )))));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0 && !matches!(self.gzip, Some(Some(_)))
    }

    fn size_hint(&self) -> SizeHint {
        if self.gzip.is_some() {
            SizeHint::default()
        } else {
            SizeHint::with_exact(self.remaining)
        }
    }
}

async fn listing(dir: &Path, rel_path: &str, method: &Method) -> Response<Body> {
    let mut entries = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let is_dir = e.file_type().await.map(|t| t.is_dir()).unwrap_or(false);
            entries.push((name, is_dir));
        }
    }
    entries.sort();
    let title = html_escape(rel_path);
    let mut html = format!(
        "<!doctype html><meta charset=utf-8><title>Index of {title}</title><h1>Index of {title}</h1><ul>"
    );
    if rel_path != "/" {
        html.push_str("<li><a href=\"../\">../</a></li>");
    }
    for (name, is_dir) in entries {
        let slash = if is_dir { "/" } else { "" };
        let href: String = name
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        html.push_str(&format!(
            "<li><a href=\"{href}{slash}\">{}{slash}</a></li>",
            html_escape(&name)
        ));
    }
    html.push_str("</ul>");
    let len = html.len();
    let body = if method == Method::HEAD {
        empty()
    } else {
        full(html)
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_LENGTH, len)
        .body(body)
        .expect("valid response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_rejected() {
        for p in [
            "/../etc/passwd",
            "/a/../../b",
            "/%2e%2e/x",
            "/a/%2E%2E/b",
            "/a%2f..%2fb",
            "/x%00",
            "/a\\b",
            "/.git/config",
            "/.env",
            "/a/.hidden",
            "/%zz",
        ] {
            assert!(safe_segments(p).is_none(), "{p} must be rejected");
        }
        assert_eq!(safe_segments("/a/./b//c").unwrap(), vec!["a", "b", "c"]);
        assert_eq!(
            safe_segments("/.well-known/acme").unwrap(),
            vec![".well-known", "acme"]
        );
        assert_eq!(
            safe_segments("/hello%20world.txt").unwrap(),
            vec!["hello world.txt"]
        );
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Ok(Some((0, 9))));
        assert_eq!(parse_range("bytes=90-", 100), Ok(Some((90, 99))));
        assert_eq!(parse_range("bytes=-10", 100), Ok(Some((90, 99))));
        assert_eq!(parse_range("bytes=50-1000", 100), Ok(Some((50, 99))));
        assert_eq!(parse_range("bytes=100-", 100), Err(()));
        assert_eq!(parse_range("bytes=5-1", 100), Err(()));
        assert_eq!(parse_range("bytes=0-1,5-6", 100), Ok(None));
        assert_eq!(parse_range("items=0-1", 100), Ok(None));
    }

    #[test]
    fn accept_encoding() {
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br;q=0, gzip"),
        );
        assert!(accepts(&h, "gzip"));
        assert!(!accepts(&h, "br"));
    }
}
