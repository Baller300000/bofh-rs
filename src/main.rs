use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env,
    fs::File,
    io::{BufRead, BufReader},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;
use tower_http::cors::{AllowOrigin, CorsLayer};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Deserialize)]
struct RawExcuse {
    id: u32,
    quote: String,
}

#[derive(Clone, Debug, Serialize)]
struct Excuse {
    id: u32,
    excuse: String,
}

#[derive(Clone)]
struct AppState {
    excuses: Arc<Vec<Excuse>>,
    attacks_api_key: Arc<String>,
    traefik_log_path: Arc<String>,
    started_at: Instant,
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({
        "data": null,
        "meta": null,
        "error": {"code": code, "message": message}
    });
    (status, Json(body)).into_response()
}

fn wants_text(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("text/plain") && !value.contains("application/json"))
}

async fn health(State(state): State<AppState>) -> Response {
    let uptime = state.started_at.elapsed().as_secs();
    Json(json!({
        "data": {"status": "ok", "version": VERSION, "uptime": uptime},
        "meta": null,
        "error": null
    }))
    .into_response()
}

async fn random_excuses(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let count = match params.get("count") {
        None => None,
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if (1..=50).contains(&value) => Some(value),
            _ => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "VALIDATION_ERROR",
                    "count must be an integer from 1 to 50",
                )
            }
        },
    };

    let mut indices: Vec<usize> = (0..state.excuses.len()).collect();
    indices.shuffle(&mut rand::rng());
    let limit = count.unwrap_or(1);

    if wants_text(&headers) {
        let text = indices
            .iter()
            .take(limit)
            .map(|&index| state.excuses[index].excuse.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        return (
            [
                (header::CONTENT_TYPE, "text/plain"),
                (header::CACHE_CONTROL, "no-store"),
                (header::VARY, "Accept"),
            ],
            text,
        )
            .into_response();
    }

    if let Some(count) = count {
        let data: Vec<_> = indices
            .iter()
            .take(count)
            .map(|&index| state.excuses[index].clone())
            .collect();
        (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::VARY, "Accept"),
            ],
            Json(json!({
                "data": data,
                "meta": {"count": data.len(), "total": state.excuses.len()},
                "error": null
            })),
        )
            .into_response()
    } else {
        let data = &state.excuses[indices[0]];
        (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::VARY, "Accept"),
            ],
            Json(json!({
                "data": data,
                "meta": {"total": state.excuses.len()},
                "error": null
            })),
        )
            .into_response()
    }
}

async fn excuse_by_id(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let id = match id.parse::<usize>() {
        Ok(value) if value >= 1 => value,
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "VALIDATION_ERROR",
                "id must be a positive integer",
            )
        }
    };
    let Some(excuse) = state.excuses.iter().find(|excuse| excuse.id as usize == id) else {
        return error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            &format!("excuse #{id} not found"),
        );
    };

    if wants_text(&headers) {
        (
            [
                (header::CONTENT_TYPE, "text/plain"),
                (header::CACHE_CONTROL, "public, max-age=86400"),
                (header::VARY, "Accept"),
            ],
            excuse.excuse.clone(),
        )
            .into_response()
    } else {
        (
            [
                (header::CACHE_CONTROL, "public, max-age=86400"),
                (header::VARY, "Accept"),
            ],
            Json(json!({
                "data": excuse,
                "meta": {"total": state.excuses.len()},
                "error": null
            })),
        )
            .into_response()
    }
}

async fn all_excuses(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if wants_text(&headers) {
        let text = state
            .excuses
            .iter()
            .map(|excuse| excuse.excuse.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        (
            [
                (header::CONTENT_TYPE, "text/plain"),
                (header::CACHE_CONTROL, "public, max-age=86400"),
                (header::VARY, "Accept"),
            ],
            text,
        )
            .into_response()
    } else {
        (
            [
                (header::CACHE_CONTROL, "public, max-age=86400"),
                (header::VARY, "Accept"),
            ],
            Json(json!({
                "data": state.excuses.as_ref(),
                "meta": {"count": state.excuses.len(), "total": state.excuses.len()},
                "error": null
            })),
        )
            .into_response()
    }
}

fn classify(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    let rules: &[(&str, &[&str])] = &[
        (
            "WordPress Exploit",
            &[
                "/wp-admin",
                "/wp-login",
                "/xmlrpc.php",
                "/wp-content/uploads",
                "/wp-includes",
            ],
        ),
        (
            "Credential Theft",
            &[
                "/.env",
                "/.git",
                "/config.php",
                "/config.yml",
                "/config.json",
                "/passwd",
                "/credentials",
                "/.aws",
                "/.ssh",
            ],
        ),
        (
            "Database Probe",
            &[
                "/phpmyadmin",
                "/adminer",
                "/mysql",
                "/pma/",
                "/dbadmin",
                "/solr",
            ],
        ),
        (
            "Framework Exploit",
            &[
                "/actuator",
                "/_ignition",
                "/telescope",
                "/vendor/",
                "/laravel",
                "xdebug_session",
            ],
        ),
        (
            "IoT Exploit",
            &[
                "/sdk/",
                "/hnap1",
                "/gponform",
                "/boaform",
                "/cgi-bin",
                "/goform",
            ],
        ),
        (
            "RCE Attempt",
            &["/shell", "/eval", "/exec", "/cmd", "/command", "/setup.php"],
        ),
        (
            "Exchange Exploit",
            &[
                "/owa/",
                "/exchange/",
                "/autodiscover",
                "/ecp/",
                "/aspnet_client",
            ],
        ),
        (
            "VPN Probe",
            &[
                "/dana-na",
                "/vpn/",
                "/remote/",
                "/sslvpn",
                "/portal/redirection",
            ],
        ),
        (
            "Admin Panel Scan",
            &[
                "/admin/",
                "/manager/",
                "/console/",
                "/webui/",
                "/debug",
                "/dashboard",
            ],
        ),
        ("Path Traversal", &["../", "..%2f", "..%5c"]),
        (
            "Auth Brute-Force",
            &["/login", "/signin", "/auth", "/api/auth", "/user/login"],
        ),
        (
            "Cloud Recon",
            &[
                "/api/v1/pods",
                "/metadata/v1",
                "/latest/meta-data",
                "/.kube",
            ],
        ),
    ];
    rules.iter().find_map(|(action, patterns)| {
        patterns
            .iter()
            .any(|pattern| lower.contains(pattern))
            .then_some(*action)
    })
}

async fn attacks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let supplied = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if supplied.is_empty() {
        return error_response(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "missing api key");
    }
    if supplied != state.attacks_api_key.as_str() {
        return error_response(StatusCode::FORBIDDEN, "FORBIDDEN", "invalid api key");
    }

    let since = match params
        .get("since")
        .map(String::as_str)
        .unwrap_or("60")
        .parse::<i64>()
    {
        Ok(value) if (1..=1440).contains(&value) => value,
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "VALIDATION_ERROR",
                "since must be an integer from 1 to 1440",
            )
        }
    };

    let cutoff = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as i64
        - since * 60 * 1000;
    let mut attacks: Vec<Value> = Vec::new();

    if let Ok(file) = File::open(state.traefik_log_path.as_ref()) {
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if attacks.len() >= 1000 {
                break;
            }
            let Ok(entry) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let ts = entry
                .pointer("/StartUTC")
                .or_else(|| entry.pointer("/time"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let entry_time = chrono::DateTime::parse_from_rfc3339(ts)
                .ok()
                .map(|value| value.timestamp_millis())
                .or_else(|| {
                    chrono::DateTime::parse_from_rfc3339(&format!("{ts}Z"))
                        .ok()
                        .map(|value| value.timestamp_millis())
                })
                .unwrap_or(0);
            if entry_time < cutoff {
                continue;
            }
            let ip = &[
                "/request_Cf-Connecting-Ip",
                "/request_CF-Connecting-IP",
                "/ClientHost",
            ]
            .iter()
            .find_map(|pointer| entry.pointer(pointer).and_then(Value::as_str))
            .unwrap_or("");
            if ip.is_empty() {
                continue;
            }
            let path = entry
                .pointer("/RequestPath")
                .and_then(Value::as_str)
                .unwrap_or("");
            let status = entry
                .pointer("/DownstreamStatus")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let action =
                classify(path).or_else(|| (status == 404 || status == 403).then_some("Port Scan"));
            if let Some(action) = action {
                attacks.push(json!({
                    "ts": ts,
                    "ip": ip,
                    "host": entry.pointer("/RequestHost").and_then(Value::as_str).unwrap_or(""),
                    "method": entry.pointer("/RequestMethod").and_then(Value::as_str).unwrap_or(""),
                    "path": path,
                    "status": status,
                    "action": action,
                    "ua": entry.pointer("/request_User-Agent").and_then(Value::as_str).unwrap_or("")
                }));
            }
        }
    }

    let total = attacks.len();
    Json(json!({"attacks": attacks, "total": total})).into_response()
}

async fn openapi(State(state): State<AppState>) -> Response {
    let total = state.excuses.len();
    Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "BOFH Excuses API",
            "version": VERSION,
            "description": "Classic Bastard Operator From Hell excuses served as a JSON API.",
            "license": {"name": "MIT"}
        },
        "servers": [{"url": "http://localhost:3000", "description": "Local"}],
        "paths": {
            "/v1/excuses/random": {"get": {"summary": "Random excuse(s)", "parameters": [{"name": "count", "in": "query", "required": false, "schema": {"type": "integer", "minimum": 1, "maximum": 50}}]}},
            "/v1/excuses/{id}": {"get": {"summary": "Excuse by ID", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1, "maximum": total}}]}},
            "/v1/excuses": {"get": {"summary": "All excuses"}},
            "/health": {"get": {"summary": "Health check"}},
            "/internal/attacks": {"get": {"summary": "Traefik attack summary"}}
        }
    }))
    .into_response()
}

async fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "not found")
}

#[tokio::main]
async fn main() {
    let api_key = env::var("ATTACKS_API_KEY").expect("ATTACKS_API_KEY is required");
    let log_path =
        env::var("TRAEFIK_LOG_PATH").unwrap_or_else(|_| "/var/log/traefik/access.log".to_string());
    let port = env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3000);
    let cors_origins = env::var("CORS_ORIGINS").unwrap_or_else(|_| "*".to_string());

    let raw: Vec<RawExcuse> = serde_json::from_reader(
        File::open("excuses.json").expect("excuses.json must exist in the working directory"),
    )
    .expect("excuses.json must contain valid excuse data");
    let excuses = raw
        .into_iter()
        .map(|raw| Excuse {
            id: raw.id,
            excuse: raw.quote,
        })
        .collect();
    let state = AppState {
        excuses: Arc::new(excuses),
        attacks_api_key: Arc::new(api_key),
        traefik_log_path: Arc::new(log_path),
        started_at: Instant::now(),
    };

    let cors = if cors_origins == "*" {
        CorsLayer::new()
            .allow_origin(AllowOrigin::any())
            .allow_methods([Method::GET, Method::HEAD])
    } else {
        let origins = cors_origins
            .split(',')
            .filter_map(|origin| origin.trim().parse().ok())
            .collect::<Vec<_>>();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::HEAD])
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/excuses/random", get(random_excuses))
        .route("/v1/excuses/{id}", get(excuse_by_id))
        .route("/v1/excuses", get(all_excuses))
        .route("/internal/attacks", get(attacks))
        .route("/openapi.json", get(openapi))
        .fallback(get(not_found))
        .layer(cors)
        .with_state(state);

    let address = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = TcpListener::bind(address)
        .await
        .expect("failed to bind port");
    println!("bofh-api listening on http://0.0.0.0:{port}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server error");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
