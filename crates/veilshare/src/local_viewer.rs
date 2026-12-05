use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{Path, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use veilshare_core::{
    schema::{FeedManifest, SessionSnapshot, valid_share_id},
    wire::MAX_PLAINTEXT_BYTES,
};

use crate::{
    assets::WEB,
    config::{check_dir, random_hex, read_private},
    sync::viewer_manifest,
};

struct Viewer {
    archive: PathBuf,
    host: String,
}

impl Viewer {
    fn manifest(&self) -> Result<FeedManifest> {
        Ok(viewer_manifest(&self.archive)?.1)
    }

    fn session(&self, id: &str) -> Result<SessionSnapshot> {
        ensure!(valid_share_id(id), "invalid share ID");
        let (_lock, manifest) = viewer_manifest(&self.archive)?;
        let dir = self.archive.join("json");
        check_dir(&dir)?;
        let bytes = read_private(&dir.join(format!("{id}.json")), MAX_PLAINTEXT_BYTES)?;
        let session = serde_json::from_slice(&bytes)?;
        let entry = manifest
            .sessions
            .iter()
            .find(|row| row.share_id == id)
            .context("share is absent from the current archive")?;
        entry.verify_snapshot(&session, entry.blob_size_bytes)?;
        Ok(session)
    }
}

async fn restrict(State(viewer): State<Arc<Viewer>>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|host| host.to_str().ok());
    if host != Some(&viewer.host) || req.uri().query().is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

async fn manifest(State(viewer): State<Arc<Viewer>>) -> Response {
    let value = tokio::task::spawn_blocking(move || viewer.manifest()).await;
    match value {
        Ok(Ok(value)) => axum::Json(value).into_response(),
        _ => StatusCode::CONFLICT.into_response(),
    }
}

async fn session(State(viewer): State<Arc<Viewer>>, Path(name): Path<String>) -> Response {
    let Some(id) = name.strip_suffix(".json").filter(|id| valid_share_id(id)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let id = id.to_owned();
    let value = tokio::task::spawn_blocking(move || viewer.session(&id)).await;
    match value {
        Ok(Ok(value)) => axum::Json(value).into_response(),
        _ => StatusCode::CONFLICT.into_response(),
    }
}

async fn asset(Path(path): Path<String>) -> Response {
    let path = format!("assets/{path}");
    let Some((_, bytes)) = WEB.iter().find(|(key, _)| *key == path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mime = match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        _ => "application/octet-stream",
    };
    ([(header::CONTENT_TYPE, mime)], *bytes).into_response()
}

pub async fn run(archive: PathBuf, port: u16) -> Result<()> {
    check_dir(&archive)?;
    let index = WEB
        .iter()
        .find_map(|(name, bytes)| (*name == "index.html").then_some(*bytes))
        .context("this executable does not contain the viewer build")?;
    let index = std::str::from_utf8(index)?;
    ensure!(
        index.contains("<head>"),
        "viewer entrypoint does not have a head element"
    );
    let index = index.replacen(
        "<head>",
        "<head><meta name=\"veilshare-local\" content=\"true\">",
        1,
    );
    let listener =
        tokio::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).await?;
    let host = listener.local_addr()?.to_string();
    let viewer = Arc::new(Viewer {
        archive,
        host: host.clone(),
    });
    viewer
        .manifest()
        .map_err(|_| anyhow::anyhow!("invalid local archive; complete a native sync first"))?;
    let capability = random_hex::<16>()?;
    let page = format!("/{capability}/");
    let router = Router::new()
        .route(&page, get(move || async { axum::response::Html(index) }))
        .route(&format!("{page}assets/{{*path}}"), get(asset))
        .route(&format!("{page}archive/manifest.json"), get(manifest))
        .route(&format!("{page}archive/json/{{name}}"), get(session))
        .layer(middleware::from_fn_with_state(viewer.clone(), restrict))
        .with_state(viewer);
    println!("http://{host}{page}");
    axum::serve(listener, router).await?;
    Ok(())
}
