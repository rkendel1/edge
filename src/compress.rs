//! gzip for proxied responses (routes with `compress = true`). Each upstream chunk is
//! flushed as it arrives, so streamed responses are not held back.

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use std::io::Write;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use crate::http_util::{Body, BoxError};

const MIN_COMPRESS: u64 = 1024;
const GZIP_LEVEL: u32 = 5;

fn eligible(method: &Method, request: &HeaderMap, resp: &Response<Body>) -> bool {
    let h = resp.headers();
    let text = |n| h.get(n).and_then(|v: &HeaderValue| v.to_str().ok());
    let mime = text(header::CONTENT_TYPE)
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    method != Method::HEAD
        && resp.status() == StatusCode::OK
        && crate::files::accepts(request, "gzip")
        && !h.contains_key(header::CONTENT_ENCODING)
        && !h.contains_key(header::CONTENT_RANGE)
        && (crate::files::compressible(&mime) || mime == "application/javascript")
        && mime != "text/event-stream"
        && !text(header::CACHE_CONTROL).is_some_and(|v| v.contains("no-transform"))
        && text(header::CONTENT_LENGTH)
            .and_then(|v| v.parse::<u64>().ok())
            .is_none_or(|n| n >= MIN_COMPRESS)
}

pub fn response(method: &Method, request: &HeaderMap, resp: Response<Body>) -> Response<Body> {
    if !eligible(method, request, &resp) {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let h = &mut parts.headers;
    h.remove(header::CONTENT_LENGTH);
    h.remove(header::ACCEPT_RANGES);
    h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    h.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    // The bytes differ from the upstream's, so a strong validator no longer holds.
    if let Some(weak) = h
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.starts_with("W/"))
        .and_then(|v| HeaderValue::from_str(&format!("W/{v}")).ok())
    {
        h.insert(header::ETAG, weak);
    }
    let body = GzipBody {
        inner: body,
        enc: Some(GzEncoder::new(Vec::new(), Compression::new(GZIP_LEVEL))),
        trailers: None,
    };
    Response::from_parts(parts, body.boxed())
}

struct GzipBody {
    inner: Body,
    /// None once the gzip trailer has been emitted.
    enc: Option<GzEncoder<Vec<u8>>>,
    trailers: Option<Frame<Bytes>>,
}

impl HttpBody for GzipBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            if this.enc.is_none() {
                return Poll::Ready(this.trailers.take().map(Ok));
            }
            let finish = match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        let enc = this.enc.as_mut().expect("checked above");
                        enc.write_all(&data)?;
                        enc.flush()?;
                        let out = std::mem::take(enc.get_mut());
                        if out.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                    }
                    Err(trailers) => {
                        this.trailers = Some(trailers);
                        true
                    }
                },
                None => true,
            };
            if finish {
                let out = this.enc.take().expect("checked above").finish()?;
                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
            }
        }
    }
}
