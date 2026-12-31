//! HTTP + WebSocket API for Network Load Monitor V2.

use crate::state::{ConfigUpdateReq, MonitorController, PreFilterInput, StartCaptureReq};
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use tower_http::set_header::SetResponseHeaderLayer;

const INDEX_HTML: &str = include_str!("index.html");
static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct AppState {
    pub ctrl: Arc<Mutex<MonitorController>>,
    pub tx: watch::Sender<Arc<str>>,
    pub rx: watch::Receiver<Arc<str>>,
    pub auth_token: Option<Arc<str>>,
    pub max_upload_bytes: usize,
}

impl AppState {
    pub fn new(auth_token: Option<String>, max_upload_mb: usize) -> Self {
        let mut ctrl = MonitorController::new();
        let initial: Arc<str> = serde_json::to_string(&ctrl.state_dto())
            .unwrap_or_else(|_| "{}".into())
            .into();
        let (tx, rx) = watch::channel(initial);
        AppState {
            ctrl: Arc::new(Mutex::new(ctrl)),
            tx,
            rx,
            auth_token: auth_token.filter(|t| !t.is_empty()).map(Arc::from),
            max_upload_bytes: max_upload_mb.clamp(1, 2048) * 1024 * 1024,
        }
    }

    pub fn publish(&self) -> Arc<str> {
        let mut c = self.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        let json: Arc<str> = serde_json::to_string(&c.state_dto())
            .unwrap_or_else(|_| "{}".into())
            .into();
        let _ = self.tx.send(json.clone());
        json
    }
}

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

pub fn router(state: AppState) -> Router {
    let max_bytes = state.max_upload_bytes;

    let api = Router::new()
        .route("/api/state", get(get_state))
        .route("/api/ws", get(ws_handler))
        .route("/api/interfaces/refresh", post(refresh_interfaces))
        .route("/api/capture/start", post(start_capture))
        .route("/api/capture/stop", post(stop_capture))
        .route("/api/config", post(update_config))
        .route("/api/error/clear", post(clear_error))
        .route("/api/pcap", post(upload_pcap).layer(DefaultBodyLimit::max(max_bytes)))
        .route("/api/pcap/cancel", post(cancel_pcap))
        .route("/api/export.csv", get(export_csv))
        .layer(middleware::from_fn_with_state(state.clone(), check_auth));

    Router::new()
        .route("/", get(index))
        .route("/api/health", get(|| async { "ok" }))
        .merge(api)
        .with_state(state)
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-cache"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            header::HeaderValue::from_static("DENY"),
        ))
}

async fn check_auth(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let Some(expected) = &st.auth_token else {
        return next.run(req).await;
    };
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    let query_tok = req.uri().query().and_then(|q| {
        q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == "token").then_some(v)
        })
    });
    if bearer == Some(expected.as_ref()) || query_tok == Some(expected.as_ref()) {
        next.run(req).await
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "Invalid or missing auth token".into()).into_response()
    }
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

fn json_str(s: Arc<str>) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], s.to_string()).into_response()
}

async fn get_state(State(st): State<AppState>) -> Response {
    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        if !c.is_capturing() {
            c.refresh_interfaces();
        }
    }
    json_str(st.publish())
}

async fn ws_handler(State(st): State<AppState>, up: WebSocketUpgrade) -> Response {
    let rx = st.rx.clone();
    up.on_upgrade(move |sock| ws_feed(sock, rx))
}

async fn ws_feed(mut sock: WebSocket, mut rx: watch::Receiver<Arc<str>>) {
    loop {
        let s = rx.borrow_and_update().clone();
        if sock.send(Message::Text(s.to_string().into())).await.is_err() {
            return;
        }
        tokio::select! {
            r = rx.changed() => if r.is_err() { return },
            m = sock.recv() => match m {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                _ => {}
            },
        }
    }
}

async fn refresh_interfaces(State(st): State<AppState>) -> Response {
    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.refresh_interfaces();
    }
    json_str(st.publish())
}

async fn start_capture(
    State(st): State<AppState>,
    Json(req): Json<StartCaptureReq>,
) -> Result<Response, ApiError> {
    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.start_capture(req).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    }
    Ok(json_str(st.publish()))
}

async fn stop_capture(State(st): State<AppState>) -> Response {
    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.request_stop();
    }
    json_str(st.publish())
}

async fn update_config(
    State(st): State<AppState>,
    Json(req): Json<ConfigUpdateReq>,
) -> Result<Response, ApiError> {
    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.update_config(req).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    }
    Ok(json_str(st.publish()))
}

async fn clear_error(State(st): State<AppState>) -> Response {
    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.clear_error();
    }
    json_str(st.publish())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PcapQuery {
    name: Option<String>,
    vlan: String,
    redundancy: String,
    appid: String,
    goid: String,
    svid: String,
}

async fn upload_pcap(
    State(st): State<AppState>,
    Query(q): Query<PcapQuery>,
    body: Bytes,
) -> Result<Response, ApiError> {
    if body.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "Empty file upload".into()));
    }
    if !nlm_core::pcap::is_capture_magic(&body) {
        return Err(ApiError(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not a pcap/pcapng file (its header does not carry a capture-file magic number)".into(),
        ));
    }

    let raw_name = q.name.unwrap_or_else(|| "upload.pcapng".into());
    let name: String = raw_name
        .chars()
        .map(|c| if c.is_control() || matches!(c, '/' | '\\') { '_' } else { c })
        .take(128)
        .collect();

    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = std::env::temp_dir().join(format!("nlm-web-{}-{seq}.pcap", std::process::id()));
    let write_path = temp_path.clone();
    tokio::task::spawn_blocking(move || std::fs::write(&write_path, &body))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to stage upload: {e}")))?;

    let pre = PreFilterInput {
        vlan: q.vlan,
        redundancy: q.redundancy,
        appid: q.appid,
        goid: q.goid,
        svid: q.svid,
    };

    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.start_pcap_load(name, temp_path, Some(pre))
            .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    }
    Ok(json_str(st.publish()))
}

async fn cancel_pcap(State(st): State<AppState>) -> Response {
    {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.cancel_pcap_load();
    }
    json_str(st.publish())
}

async fn export_csv(State(st): State<AppState>) -> Response {
    let csv = {
        let mut c = st.ctrl.lock().unwrap_or_else(|e| e.into_inner());
        c.export_csv()
    };
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"network_monitor.csv\""),
        ],
        csv,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Method;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_and_index_respond_ok_with_security_headers() {
        let app = router(AppState::new(None, 64));
        let res = app
            .clone()
            .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");

        let res = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rejects_non_pcap_upload() {
        let app = router(AppState::new(None, 64));
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/pcap?name=fake.pcap")
                    .body(Body::from("not a pcap file at all"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn auth_token_protects_api_routes() {
        let app = router(AppState::new(Some("secret-123".into()), 64));
        let unauth = app
            .clone()
            .oneshot(Request::builder().uri("/api/state").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let authed = app
            .oneshot(
                Request::builder()
                    .uri("/api/state")
                    .header(header::AUTHORIZATION, "Bearer secret-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);
    }
}
