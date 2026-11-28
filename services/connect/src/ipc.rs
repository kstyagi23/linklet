use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State, rejection::JsonRejection},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Serialize;
use subtle::ConstantTimeEq;

use crate::{
    ConnectError, Result,
    config::{IPC_ADDRESS, IPC_BODY_LIMIT},
    model::{EmptyRequest, EnrollRequest, LoginRequest, SecretString, SelectRequest},
    service::Service,
};

#[derive(Clone)]
struct IpcState {
    service: Arc<Service>,
    token: SecretString,
}

#[derive(Serialize)]
struct ErrorEnvelope {
    error: crate::model::SafeError,
}

impl IntoResponse for ConnectError {
    fn into_response(self) -> Response {
        let status = match self.0 {
            "unauthorized" => StatusCode::UNAUTHORIZED,
            "browser_forbidden" => StatusCode::FORBIDDEN,
            "body_too_large" => StatusCode::PAYLOAD_TOO_LARGE,
            "rate_limited" => StatusCode::TOO_MANY_REQUESTS,
            "invalid_request" => StatusCode::UNPROCESSABLE_ENTITY,
            "not_found" => StatusCode::NOT_FOUND,
            "busy" | "local_conflict" => StatusCode::CONFLICT,
            "authentication_required"
            | "session_expired"
            | "mfa_required"
            | "mfa_setup_required"
            | "membership_pending"
            | "device_not_approved"
            | "backend_denied" => StatusCode::FORBIDDEN,
            "backend_unavailable" | "worker_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        };
        (status, Json(ErrorEnvelope { error: self.safe() })).into_response()
    }
}

pub fn router(service: Arc<Service>, token: SecretString) -> Result<Router> {
    if token.expose().len() != 64 || !token.expose().bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConnectError::new("configuration_invalid"));
    }
    let state = IpcState { service, token };
    Ok(Router::new()
        .route("/ipc/v1/status", get(status))
        .route("/ipc/v1/login", post(login))
        .route("/ipc/v1/logout", post(logout))
        .route("/ipc/v1/enroll", post(enroll))
        .route("/ipc/v1/catalog", get(catalog))
        .route("/ipc/v1/select", post(select))
        .route("/ipc/v1/disconnect", post(disconnect))
        .route("/ipc/v1/diagnostics", post(diagnostics))
        .fallback(|| async { ConnectError::new("not_found") })
        .method_not_allowed_fallback(|| async { ConnectError::new("not_found") })
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        .with_state(state))
}

async fn authorize(State(state): State<IpcState>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let auths: Vec<_> = headers.get_all("authorization").iter().collect();
    let auth = if auths.len() == 1 {
        auths[0].as_bytes()
    } else {
        &[]
    };
    let supplied = auth.strip_prefix(b"Bearer ").unwrap_or_default();
    let mut padded = [0u8; 64];
    if supplied.len() == 64 {
        padded.copy_from_slice(supplied);
    }
    let equal = padded
        .as_slice()
        .ct_eq(state.token.expose().as_bytes())
        .unwrap_u8()
        == 1;
    if !equal || supplied.len() != 64 {
        return ConnectError::new("unauthorized").into_response();
    }
    if headers.contains_key("origin") || headers.contains_key("sec-fetch-site") {
        return ConnectError::new("browser_forbidden").into_response();
    }
    if headers.get("host").and_then(|v| v.to_str().ok()) != Some(IPC_ADDRESS) {
        return ConnectError::new("invalid_request").into_response();
    }
    if request.uri().query().is_some() {
        return ConnectError::new("invalid_request").into_response();
    }
    if headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|v| v > IPC_BODY_LIMIT)
    {
        return ConnectError::new("body_too_large").into_response();
    }
    let (parts, body) = request.into_parts();
    let bytes =
        match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, IPC_BODY_LIMIT)).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return ConnectError::new("body_too_large").into_response(),
            Err(_) => return ConnectError::new("invalid_request").into_response(),
        };
    if parts.method == Method::GET && !bytes.is_empty() {
        return ConnectError::new("invalid_request").into_response();
    }
    let request = Request::from_parts(parts, Body::from(bytes));
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    response
}

fn parse<T>(request: std::result::Result<Json<T>, JsonRejection>) -> Result<T> {
    request
        .map(|Json(value)| value)
        .map_err(|_| ConnectError::new("invalid_request"))
}

async fn status(State(state): State<IpcState>) -> impl IntoResponse {
    Json(state.service.status().await)
}
async fn login(
    State(state): State<IpcState>,
    request: std::result::Result<Json<LoginRequest>, JsonRejection>,
) -> Result<impl IntoResponse> {
    Ok(Json(state.service.login(parse(request)?).await?))
}
async fn enroll(
    State(state): State<IpcState>,
    request: std::result::Result<Json<EnrollRequest>, JsonRejection>,
) -> Result<impl IntoResponse> {
    Ok(Json(state.service.enroll(parse(request)?).await?))
}
async fn select(
    State(state): State<IpcState>,
    request: std::result::Result<Json<SelectRequest>, JsonRejection>,
) -> Result<impl IntoResponse> {
    Ok(Json(state.service.select(parse(request)?).await?))
}
async fn catalog(State(state): State<IpcState>) -> Result<impl IntoResponse> {
    Ok(Json(state.service.catalog().await?))
}
async fn disconnect(
    State(state): State<IpcState>,
    request: std::result::Result<Json<EmptyRequest>, JsonRejection>,
) -> Result<impl IntoResponse> {
    parse(request)?;
    Ok(Json(state.service.disconnect(false).await?))
}
async fn logout(
    State(state): State<IpcState>,
    request: std::result::Result<Json<EmptyRequest>, JsonRejection>,
) -> Result<impl IntoResponse> {
    parse(request)?;
    Ok(Json(state.service.disconnect(true).await?))
}
async fn diagnostics(
    State(state): State<IpcState>,
    request: std::result::Result<Json<EmptyRequest>, JsonRejection>,
) -> Result<impl IntoResponse> {
    parse(request)?;
    Ok(Json(state.service.diagnostics().await?))
}
