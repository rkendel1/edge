mod common;
use common::*;

use std::io::Read;

fn site(tag: &str, extra_route: &str) -> (Edge, std::path::PathBuf) {
    let dir = temp_dir(tag);
    let www = dir.join("www");
    write_file(&www.join("index.html"), b"<h1>home</h1>");
    write_file(
        &www.join("app.js"),
        "console.log('x');\n".repeat(200).as_bytes(),
    );
    write_file(&www.join("docs/index.html"), b"docs index");
    write_file(&www.join("files/a.txt"), b"a");
    write_file(&www.join("files/b c.txt"), b"bc");
    write_file(&www.join(".env"), b"SECRET=1");
    write_file(&www.join(".well-known/security.txt"), b"contact: x");
    write_file(
        &www.join("data.bin"),
        &(0..=255u8).cycle().take(10_000).collect::<Vec<_>>(),
    );
    write_file(&dir.join("secret.txt"), b"outside root");
    std::os::unix::fs::symlink(dir.join("secret.txt"), www.join("escape.txt")).unwrap();
    let routes = format!(
        "[[route]]\nname = \"site\"\ntls = \"off\"\nroot = \"{}\"\n{extra_route}\n",
        www.display()
    );
    let e = Edge::configure(dir, "", &routes).spawn();
    (e, www)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_files_index_and_redirects_directories() {
    let (edge, _) = site("basic", "cache_control = \"public, max-age=60\"");
    let r = get(edge.http_port, "x", "/").await;
    assert_eq!(
        (r.status.as_u16(), r.text().as_str()),
        (200, "<h1>home</h1>")
    );
    assert_eq!(r.header("content-type"), "text/html; charset=utf-8");
    assert_eq!(r.header("cache-control"), "public, max-age=60");
    let r = get(edge.http_port, "x", "/docs?x=1").await;
    assert_eq!(r.status, 308);
    assert_eq!(r.header("location"), "/docs/?x=1");
    assert_eq!(
        get(edge.http_port, "x", "/docs/").await.text(),
        "docs index"
    );
    assert_eq!(
        get(edge.http_port, "x", "/files/b%20c.txt").await.text(),
        "bc"
    );
    assert_eq!(
        get(edge.http_port, "x", "/files/").await.status,
        404,
        "no listing unless browse = true"
    );
    assert_eq!(get(edge.http_port, "x", "/missing").await.status, 404);
    let head = raw(
        edge.http_port,
        "HEAD /files/a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        head.starts_with("HTTP/1.1 200")
            && head.contains("content-length: 1")
            && head.ends_with("\r\n\r\n"),
        "{head}"
    );
    let post = raw(
        edge.http_port,
        "POST /files/a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        post.starts_with("HTTP/1.1 405") && post.contains("allow: GET, HEAD"),
        "{post}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_traversal_dotfiles_and_symlink_escape() {
    let (edge, _) = site("security", "");
    for path in [
        "/../secret.txt",
        "/files/../../secret.txt",
        "/%2e%2e/secret.txt",
        "/files/%2E%2E/%2E%2E/secret.txt",
        "/..%2fsecret.txt",
        "/files%2f..%2f..%2fsecret.txt",
        "/%00",
        "/.env",
        "/files/..\\..\\secret.txt",
        "/escape.txt",
    ] {
        let resp = raw(
            edge.http_port,
            &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            !resp.contains("outside root") && !resp.contains("SECRET"),
            "{path} leaked: {resp}"
        );
        assert!(
            resp.starts_with("HTTP/1.1 404") || resp.starts_with("HTTP/1.1 400"),
            "{path}: {resp}"
        );
    }
    assert_eq!(
        get(edge.http_port, "x", "/.well-known/security.txt")
            .await
            .text(),
        "contact: x"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conditional_and_range_requests() {
    let (edge, _) = site("cond", "");
    let r = get(edge.http_port, "x", "/data.bin").await;
    let etag = r.header("etag");
    let lm = r.header("last-modified");
    assert_eq!(r.body.len(), 10_000);
    assert_eq!(r.header("accept-ranges"), "bytes");
    assert_eq!(
        get_with(
            edge.http_port,
            "x",
            "/data.bin",
            &[("if-none-match", &etag)]
        )
        .await
        .status,
        304
    );
    assert_eq!(
        get_with(
            edge.http_port,
            "x",
            "/data.bin",
            &[("if-none-match", "\"other\"")]
        )
        .await
        .status,
        200
    );
    assert_eq!(
        get_with(
            edge.http_port,
            "x",
            "/data.bin",
            &[("if-modified-since", &lm)]
        )
        .await
        .status,
        304
    );
    let r = get_with(
        edge.http_port,
        "x",
        "/data.bin",
        &[("range", "bytes=10-19")],
    )
    .await;
    assert_eq!(r.status, 206);
    assert_eq!(r.header("content-range"), "bytes 10-19/10000");
    assert_eq!(&r.body[..], &(10u8..20).collect::<Vec<_>>()[..]);
    let r = get_with(edge.http_port, "x", "/data.bin", &[("range", "bytes=-4")]).await;
    assert_eq!(r.body.len(), 4);
    assert_eq!(
        get_with(
            edge.http_port,
            "x",
            "/data.bin",
            &[("range", "bytes=20000-")]
        )
        .await
        .status,
        416
    );
    let r = get_with(
        edge.http_port,
        "x",
        "/data.bin",
        &[("range", "bytes=0-1"), ("if-range", "\"stale\"")],
    )
    .await;
    assert_eq!(r.status, 200, "mismatched If-Range serves the full entity");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gzip_on_the_fly_and_precompressed() {
    let (edge, www) = site("gzip", "");
    let original = std::fs::read(www.join("app.js")).unwrap();
    let r = get_with(
        edge.http_port,
        "x",
        "/app.js",
        &[("accept-encoding", "gzip, br;q=0")],
    )
    .await;
    assert_eq!(r.header("content-encoding"), "gzip");
    assert_eq!(r.header("vary"), "Accept-Encoding");
    assert!(
        r.body.len() < original.len() / 4,
        "compressed {} vs {}",
        r.body.len(),
        original.len()
    );
    let mut d = Vec::new();
    flate2::read::GzDecoder::new(&r.body[..])
        .read_to_end(&mut d)
        .unwrap();
    assert_eq!(d, original);
    let plain = get(edge.http_port, "x", "/app.js").await;
    assert_eq!(plain.header("content-encoding"), "");
    assert_ne!(
        plain.header("etag"),
        r.header("etag"),
        "representations need distinct etags"
    );
    // Cached compressed output is invalidated when the file changes.
    std::thread::sleep(std::time::Duration::from_millis(1100)); // ensure a new mtime second
    let changed = "let changed = true;\n".repeat(200);
    write_file(&www.join("app.js"), changed.as_bytes());
    let r = get_with(
        edge.http_port,
        "x",
        "/app.js",
        &[("accept-encoding", "gzip")],
    )
    .await;
    let mut d = Vec::new();
    flate2::read::GzDecoder::new(&r.body[..])
        .read_to_end(&mut d)
        .unwrap();
    assert_eq!(
        d,
        changed.as_bytes(),
        "stale compressed content served after file change"
    );
    // Precompressed sidecar wins and is served as-is.
    write_file(&www.join("app.js.br"), b"pretend-brotli");
    let r = get_with(
        edge.http_port,
        "x",
        "/app.js",
        &[("accept-encoding", "br, gzip")],
    )
    .await;
    assert_eq!(r.header("content-encoding"), "br");
    assert_eq!(r.text(), "pretend-brotli");
    // Small files are not compressed.
    assert_eq!(
        get_with(
            edge.http_port,
            "x",
            "/files/a.txt",
            &[("accept-encoding", "gzip")]
        )
        .await
        .header("content-encoding"),
        ""
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spa_fallback_and_directory_listing() {
    let (edge, _) = site("spa", "spa = true\nbrowse = true");
    let r = get(edge.http_port, "x", "/some/client/route").await;
    assert_eq!(
        (r.status.as_u16(), r.text().as_str()),
        (200, "<h1>home</h1>")
    );
    let r = get(edge.http_port, "x", "/files/").await;
    assert_eq!(r.status, 200);
    assert!(
        r.text().contains("<a href=\"a.txt\">a.txt</a>") && r.text().contains("b%20c.txt"),
        "{}",
        r.text()
    );
    assert!(!r.text().contains(".env"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_static_file_is_streamed() {
    let dir = temp_dir("bigfile");
    let www = dir.join("www");
    std::fs::create_dir_all(&www).unwrap();
    let f = std::fs::File::create(www.join("big.bin")).unwrap();
    f.set_len(300 << 20).unwrap(); // sparse 300 MiB
    let routes = format!(
        "[[route]]\nname = \"site\"\ntls = \"off\"\nroot = \"{}\"\n",
        www.display()
    );
    let edge = Edge::configure(dir, "", &routes).spawn();
    let r = get(edge.http_port, "x", "/big.bin").await;
    assert_eq!(r.body.len(), 300 << 20);
    let rss = edge.rss_kb();
    assert!(rss < 64 * 1024, "RSS after serving 300 MiB: {rss} kB");
}

/// Directory redirects must name the URL the client asked for. With `strip_path`, the file
/// lookup uses the stripped path, but the redirect must keep the route prefix: `/static/docs`
/// goes to `/static/docs/`, not `/docs/` (which another route, or nothing, would answer).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_redirects_keep_the_external_path() {
    let dir = temp_dir("dir-redirect");
    let www = dir.join("www");
    write_file(&www.join("index.html"), b"home");
    write_file(&www.join("docs/index.html"), b"docs index");
    write_file(&www.join("a/b/index.html"), b"nested index");
    // Without strip_path, files under `/plain` live in www2/plain.
    let www2 = dir.join("www2");
    write_file(&www2.join("plain/docs/index.html"), b"plain docs");
    let catch_all = upstream("catch-all").await;
    let routes = format!(
        "[[route]]\nname = \"stripped\"\ntls = \"off\"\npath = \"/static\"\nstrip_path = true\nroot = \"{}\"\n\n\
         [[route]]\nname = \"slashed\"\ntls = \"off\"\npath = \"/assets/\"\nstrip_path = true\nroot = \"{}\"\n\n\
         [[route]]\nname = \"plain\"\ntls = \"off\"\npath = \"/plain\"\nroot = \"{}\"\n\n\
         [[route]]\nname = \"rest\"\ntls = \"off\"\nupstreams = [\"http://127.0.0.1:{catch_all}\"]\n",
        www.display(),
        www.display(),
        www2.display()
    );
    let edge = Edge::configure(dir, "", &routes).spawn();
    let p = edge.http_port;
    let location = |path: &'static str| async move {
        let r = get(p, "x", path).await;
        assert_eq!(r.status, 308, "{path}: {}", r.text());
        r.header("location")
    };

    // strip_path: nested directories keep the prefix.
    assert_eq!(location("/static/docs").await, "/static/docs/");
    assert_eq!(location("/static/a/b").await, "/static/a/b/");
    assert_eq!(location("/static/a").await, "/static/a/");
    // strip_path: the query string survives.
    assert_eq!(
        location("/static/docs?x=1&y=two").await,
        "/static/docs/?x=1&y=two"
    );
    // strip_path: the mount point itself is a directory, so it gets its slash too.
    assert_eq!(location("/static").await, "/static/");
    assert_eq!(location("/static?x=1").await, "/static/?x=1");
    // A route path that already ends in `/`.
    assert_eq!(location("/assets/docs").await, "/assets/docs/");
    // Without strip_path, the existing (correct) redirects are unchanged.
    assert_eq!(location("/plain/docs?x=1").await, "/plain/docs/?x=1");

    // Following each Location reaches the directory's index on the same route.
    assert_eq!(get(p, "x", "/static/").await.text(), "home");
    assert_eq!(get(p, "x", "/static/docs/").await.text(), "docs index");
    assert_eq!(get(p, "x", "/static/a/b/").await.text(), "nested index");
    assert_eq!(get(p, "x", "/assets/docs/").await.text(), "docs index");
    assert_eq!(get(p, "x", "/plain/docs/").await.text(), "plain docs");
    // Files are still served without a redirect.
    let r = get(p, "x", "/static/docs/index.html").await;
    assert_eq!((r.status.as_u16(), r.text().as_str()), (200, "docs index"));
}
