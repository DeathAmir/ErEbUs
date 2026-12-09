mod handshake;
mod protocol;
mod wire;

use argon2::{password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString}, Argon2};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, sync::Arc, time::{Duration, Instant}};
use tokio::sync::Mutex;

const ADDRESS: &str = "127.0.0.1:8787";
const COOKIE: &str = "erebus_session";
const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);

#[derive(Clone)]
struct AppState {
    config_path: PathBuf,
    sessions: Arc<Mutex<HashMap<String, Instant>>>,
}

#[derive(Serialize, Deserialize)]
struct AdminConfig { username: String, password_hash: String }

#[derive(Deserialize)]
struct SetupRequest { username: String, password: String }

#[derive(Deserialize)]
struct LoginRequest { username: String, password: String }

#[derive(Serialize)]
struct ApiMessage { ok: bool, message: String }

#[tokio::main]
async fn main() {
    let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let data_dir = root.join("data");
    if let Err(error) = tokio::fs::create_dir_all(&data_dir).await {
        eprintln!("Cannot create data directory: {error}");
        std::process::exit(1);
    }
    let state = AppState { config_path: data_dir.join("admin.json"), sessions: Arc::new(Mutex::new(HashMap::new())) };
    let app = Router::new()
        .route("/", get(index))
        .route("/assets/app.css", get(app_css))
        .route("/assets/app.js", get(app_js))
        .route("/assets/locales.json", get(locales))
        .route("/assets/protocols.json", get(protocols))
        .route("/assets/fonts/Vazirmatn-Regular.woff2.base64", get(vazir_regular))
        .route("/assets/fonts/Vazirmatn-Bold.woff2.base64", get(vazir_bold))
        .route("/api/setup", get(setup_status).post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/status", get(status))
        .with_state(state);
    let address: SocketAddr = ADDRESS.parse().expect("valid listen address");
    let listener = tokio::net::TcpListener::bind(address).await.expect("bind local control panel");
    println!("EREBUS control plane listening at http://{ADDRESS}");
    if let Err(error) = axum::serve(listener, app).await { eprintln!("Server error: {error}"); }
}

async fn index() -> Html<&'static str> { Html(include_str!("../web/index.html")) }

fn static_asset(content: &'static str, content_type: &'static str) -> Response {
    let mut response = Response::new(Body::from(content));
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

async fn app_css() -> Response { static_asset(include_str!("../web/assets/app.css"), "text/css; charset=utf-8") }
async fn app_js() -> Response { static_asset(include_str!("../web/assets/app.js"), "text/javascript; charset=utf-8") }
async fn locales() -> Response { static_asset(include_str!("../web/assets/locales.json"), "application/json; charset=utf-8") }
async fn protocols() -> Response { static_asset(include_str!("../../config/protocols.json"), "application/json; charset=utf-8") }
async fn vazir_regular() -> Response { static_asset(include_str!("../web/assets/fonts/Vazirmatn-Regular.woff2.base64"), "text/plain; charset=utf-8") }
async fn vazir_bold() -> Response { static_asset(include_str!("../web/assets/fonts/Vazirmatn-Bold.woff2.base64"), "text/plain; charset=utf-8") }

async fn setup_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "configured": state.config_path.exists() }))
}

async fn setup(State(state): State<AppState>, Json(input): Json<SetupRequest>) -> Result<impl IntoResponse, (StatusCode, String)> {
    if state.config_path.exists() { return Err((StatusCode::CONFLICT, "Initial setup has already been completed".into())); }
    let username = input.username.trim();
    if !(3..=32).contains(&username.len()) { return Err((StatusCode::BAD_REQUEST, "Username must contain 3 to 32 characters".into())); }
    if input.password.len() < 12 || input.password.len() > 256 { return Err((StatusCode::BAD_REQUEST, "Password must contain 12 to 256 characters".into())); }
    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default().hash_password(input.password.as_bytes(), &salt)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not secure the password".into()))?.to_string();
    let config = AdminConfig { username: username.to_string(), password_hash };
    let bytes = serde_json::to_vec_pretty(&config).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not save setup".into()))?;
    tokio::fs::write(&state.config_path, bytes).await.map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not save setup".into()))?;
    create_session(&state).await
}

async fn login(State(state): State<AppState>, Json(input): Json<LoginRequest>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let config = read_config(&state).await?;
    let parsed = PasswordHash::new(&config.password_hash).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Stored password hash is invalid".into()))?;
    if input.username != config.username || Argon2::default().verify_password(input.password.as_bytes(), &parsed).is_err() {
        return Err((StatusCode::UNAUTHORIZED, "Invalid username or password".into()));
    }
    create_session(&state).await
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(token) = cookie_value(&headers, COOKIE) { state.sessions.lock().await.remove(&token); }
    let mut response = Json(ApiMessage { ok: true, message: "Signed out".into() }).into_response();
    response.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("erebus_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"));
    response
}

async fn status(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authenticated(&state, &headers).await { return Err(StatusCode::UNAUTHORIZED); }
    Ok(Json(serde_json::json!({
        "service": "online",
        "control_plane": "ready",
        "data_plane": "not_implemented",
        "protocol": protocol::PROTOCOL_NAME,
        "protocol_version": protocol::PROTOCOL_VERSION,
        "noise_pattern": protocol::NOISE_PATTERN,
        "listen": ADDRESS
    })))
}

async fn read_config(state: &AppState) -> Result<AdminConfig, (StatusCode, String)> {
    let bytes = tokio::fs::read(&state.config_path).await.map_err(|_| (StatusCode::NOT_FOUND, "Initial setup is required".into()))?;
    serde_json::from_slice(&bytes).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Admin configuration is invalid".into()))
}

async fn create_session(state: &AppState) -> Result<impl IntoResponse, (StatusCode, String)> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token = bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    state.sessions.lock().await.insert(token.clone(), Instant::now() + SESSION_LIFETIME);
    let mut response = Json(ApiMessage { ok: true, message: "Authenticated".into() }).into_response();
    let cookie = format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}", SESSION_LIFETIME.as_secs());
    let value = HeaderValue::from_str(&cookie).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not create session".into()))?;
    response.headers_mut().insert(header::SET_COOKIE, value);
    Ok(response)
}

async fn is_authenticated(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(token) = cookie_value(headers, COOKIE) else { return false };
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, expiry| *expiry > Instant::now());
    sessions.get(&token).is_some_and(|expiry| *expiry > Instant::now())
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(header::COOKIE)?.to_str().ok()?.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key == name).then(|| value.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_catalog_is_versioned() {
        assert_eq!(protocol::PROTOCOL_VERSION, 1);
        assert_eq!(protocol::NOISE_PATTERN, "Noise_XX_25519_ChaChaPoly_BLAKE2s");
    }
}
