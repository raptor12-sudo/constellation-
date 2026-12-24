//! HTTP integration tests, driven by the demo scanner (SPEC §13).

use std::{collections::HashMap, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use constellation::{
    api::{self, AppState},
    auth::{self, Auth},
    build_state,
    config::Config,
    events::BusEvent,
    store::Store,
};
use serde_json::{Value, json};
use tower::ServiceExt;

fn config(extra: &[(&str, &str)]) -> Config {
    let mut m: HashMap<String, String> = [("DEMO", "true"), ("DATA_DIR", "/nonexistent")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    m.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    Config::from_lookup(|k| m.get(k).cloned()).unwrap()
}

fn state_with(extra: &[(&str, &str)], store: &Store, pacing: Duration) -> AppState {
    let cfg = config(extra);
    let auth = Auth::from_config(&cfg, store).unwrap();
    build_state(cfg, store.clone(), auth, pacing).unwrap()
}

fn app_with(pacing: Duration) -> Router {
    let store = Store::open_in_memory().unwrap();
    api::router(state_with(&[], &store, pacing))
}

fn app() -> Router {
    app_with(Duration::ZERO)
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header(header::COOKIE, format!("constellation_session={t}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 4 << 20).await.unwrap();
    let v = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, v)
}

async fn wait_idle(app: &Router, token: Option<&str>) {
    wait_scans(app, token, 0).await;
}

/// A full scan is three rows, each added when the previous one is over: between two, none runs.
async fn wait_scans(app: &Router, token: Option<&str>, rows: usize) {
    for _ in 0..200 {
        let (_, s) = call(app, "GET", "/api/scans?limit=10", None, token).await;
        if s.as_array()
            .is_some_and(|a| a.len() >= rows && a.iter().all(|r| r["status"] != "running"))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("scans did not finish");
}

#[tokio::test]
async fn health_is_public() {
    let (st, v) = call(&app(), "GET", "/api/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["status"], "ok");
    assert_eq!(v["demo"], true);
}

#[tokio::test]
async fn every_answer_has_the_security_headers() {
    for uri in ["/", "/api/health", "/api/nothing"] {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let res = app().oneshot(req).await.unwrap();
        let h = res.headers();
        let csp = h["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"));
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert_eq!(h["referrer-policy"], "same-origin");
    }
}

#[tokio::test]
async fn demo_full_scan_populates_state() {
    let app = app();
    let (st, v) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "all" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(v["scan_id"].as_i64().is_some());
    wait_scans(&app, None, 3).await;

    let (st, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let devices = s["devices"].as_array().unwrap();
    let hosts: Vec<&Value> = devices.iter().filter(|d| d["kind"] == "host").collect();
    let ctrs: Vec<&Value> = devices
        .iter()
        .filter(|d| d["kind"] == "container")
        .collect();
    assert_eq!(hosts.len(), 14, "13 demo devices + self");
    assert_eq!(ctrs.len(), 12, "9 on this machine + 3 on the NAS daemon");
    assert_eq!(s["stats"]["hosts"], 14);
    assert_eq!(s["stats"]["containers"], 12);
    assert!(s["stats"]["open_ports"].as_u64().unwrap() > 30);

    // Ports: this machine's listeners survive the Docker scan; containers carry their declared
    // ports and configured bindings, even when stopped.
    let me = devices.iter().find(|d| d["id"] == "self").unwrap();
    let listeners = me["meta"]["listeners"].as_array().unwrap();
    assert!(
        listeners
            .iter()
            .any(|l| l["port"] == 8080 && l["process"] == "constellation")
    );
    assert!(
        listeners
            .iter()
            .any(|l| l["port"] == 5432 && l["local_only"] == true)
    );
    let kuma = ctrs.iter().find(|d| d["name"] == "uptime-kuma").unwrap();
    assert_eq!(kuma["status"], "exited");
    assert_eq!(kuma["meta"]["published"], json!([]));
    assert_eq!(
        kuma["meta"]["port_bindings"],
        json!(["0.0.0.0:8080->3001/tcp"])
    );
    assert_eq!(kuma["meta"]["exposed"], json!(["3001/tcp"]));

    // Networks: the LAN and the Docker networks.
    let nets: Vec<&str> = s["networks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap())
        .collect();
    for n in [
        "subnet:10.10.20.0/24",
        "docker:bridge",
        "docker:proxy",
        "docker:monitoring",
        "docker:host",
        "docker:h1/media",
        "docker:h1/bridge",
    ] {
        assert!(nets.contains(&n), "{n} missing");
    }

    // The second daemon: prefixed ids, attached to the NAS found in the inventory.
    let jellyfin = ctrs.iter().find(|d| d["id"] == "ctr:h1/jellyfin").unwrap();
    let nas_id = hosts.iter().find(|d| d["name"] == "nas").unwrap()["id"].clone();
    assert_eq!(jellyfin["meta"]["docker_host"]["name"], "nas");
    assert_eq!(jellyfin["meta"]["docker_host"]["address"], "10.10.20.10");
    assert_eq!(jellyfin["meta"]["docker_host"]["anchor"], nas_id);
    let media = s["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "docker:h1/media")
        .unwrap();
    assert_eq!(media["meta"]["anchor"], nas_id);
    let grafana = ctrs.iter().find(|d| d["id"] == "ctr:grafana").unwrap();
    assert_eq!(grafana["meta"]["docker_host"]["anchor"], "self");

    // A container on 3 networks has 3 interfaces with distinct IPs and MACs.
    let omada = ctrs
        .iter()
        .find(|d| d["id"] == "ctr:omada-controller")
        .unwrap();
    let ifs = omada["interfaces"].as_array().unwrap();
    assert_eq!(ifs.len(), 3);
    let macs: std::collections::HashSet<&str> =
        ifs.iter().filter_map(|i| i["mac"].as_str()).collect();
    assert_eq!(macs.len(), 3);

    // Roles, categories, OS and ports from the deep scan.
    let gw = hosts.iter().find(|d| d["role"] == "gateway").unwrap();
    assert_eq!(gw["category"], "router");
    let me = hosts.iter().find(|d| d["id"] == "self").unwrap();
    assert_eq!(me["meta"]["docker"]["server_version"], "29.1.2");
    let nas = hosts.iter().find(|d| d["name"] == "nas").unwrap();
    assert_eq!(nas["category"], "nas");
    assert_eq!(nas["ports"].as_array().unwrap().len(), 6);
    assert!(nas["os"].as_str().unwrap().contains("Linux"));

    // Last scans are reported.
    for t in ["fast", "deep", "docker"] {
        assert_eq!(s["scans"]["last"][t]["status"], "done", "{t}");
    }
    assert!(s["version"].as_u64().unwrap() > 1);

    // Device detail and journal.
    let (st, d) = call(&app, "GET", "/api/devices/ctr:grafana", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(d["interfaces"].as_array().unwrap().len(), 2);
    let (_, logs) = call(&app, "GET", "/api/logs?limit=500", None, None).await;
    assert!(
        logs.as_array()
            .unwrap()
            .iter()
            .any(|l| l["message"].as_str().unwrap().contains("Nouvel appareil"))
    );
}

#[tokio::test]
async fn concurrent_scan_of_same_type_conflicts() {
    let app = app_with(Duration::from_millis(300));
    let (st, _) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "fast" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let (st, v) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "fast" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(v["error"].as_str().unwrap().contains("déjà en cours"));
    // `all` includes fast, so it conflicts too; docker alone does not.
    let (st, _) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "all" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "docker" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    wait_idle(&app, None).await;
    let (st, _) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "fast" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn scan_request_validation() {
    let app = app();
    let bad = [
        json!({ "type": "deep", "targets": ["10.0.0.1; rm -rf /"] }),
        json!({ "type": "deep", "targets": ["10.0.0.0/24"] }),
        json!({ "type": "deep", "targets": [] }),
        json!({ "type": "fast", "targets": ["10.0.0.1"] }),
    ];
    for b in bad {
        let (st, _) = call(&app, "POST", "/api/scans", Some(b.clone()), None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
    }
    let (st, _) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "nope" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, _) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "deep", "targets": ["10.10.20.10"] })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    // Targets outside the scanned subnets are refused (no out-of-scope scanning).
    let (st, _) = call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "deep", "targets": ["8.8.8.8"] })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn settings_validation_persistence_and_reset() {
    let app = app();
    let (_, s) = call(&app, "GET", "/api/settings", None, None).await;
    assert_eq!(s["intervals"]["fast"], 300);
    assert_eq!(s["detected_subnets"][0], "10.10.20.0/24");

    let mut body = json!({
        "subnets": ["10.10.20.7/24", "10.10.40.0/24"],
        "intervals": { "fast": 120, "deep": 0, "docker": 60 },
        "enabled": { "fast": true, "deep": false, "docker": true },
        "deep_top_ports": 100,
        "deep_containers": false
    });
    let (st, v) = call(&app, "PUT", "/api/settings", Some(body.clone()), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["subnets"], json!(["10.10.20.0/24", "10.10.40.0/24"]));
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(s["settings"]["intervals"]["fast"], 120);
    // Settings saved without features keep the environment's (on in demo).
    assert_eq!(s["features"]["docker_actions"], true);

    // Features can be turned off from the settings.
    let mut off = body.clone();
    off["features"] =
        json!({ "lan_discovery": true, "image_update_check": false, "docker_actions": false });
    let (st, _) = call(&app, "PUT", "/api/settings", Some(off), None).await;
    assert_eq!(st, StatusCode::OK);
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(s["features"]["docker_actions"], false);
    assert_eq!(s["features"]["image_update_check"], false);
    let (st, _) = call(&app, "POST", "/api/images/check", None, None).await;
    assert_eq!(st, StatusCode::CONFLICT);

    for (field, value) in [
        ("subnets", json!(["10.0.0.0/8"])),
        ("subnets", json!(["pas-un-cidr"])),
        (
            "subnets",
            json!(
                (0..17)
                    .map(|i| format!("10.0.{i}.0/24"))
                    .collect::<Vec<_>>()
            ),
        ),
        ("deep_top_ports", json!(0)),
    ] {
        let mut b = body.clone();
        b[field] = value;
        let (st, v) = call(&app, "PUT", "/api/settings", Some(b), None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    }
    body["intervals"]["fast"] = json!(5);
    let (st, _) = call(&app, "PUT", "/api/settings", Some(body), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, v) = call(&app, "POST", "/api/settings/reset", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["subnets"], json!([]));
    assert_eq!(v["intervals"]["fast"], 300);
}

#[tokio::test]
async fn export_delete_and_logs() {
    let app = app();
    call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "all" })),
        None,
    )
    .await;
    wait_scans(&app, None, 3).await;

    let (st, rows) = call(&app, "GET", "/api/export?format=json", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(
        rows.as_array().unwrap().len() as u64,
        s["stats"]["interfaces"].as_u64().unwrap()
    );
    let (st, csv) = call(&app, "GET", "/api/export?format=csv", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let csv = csv.as_str().unwrap();
    assert!(csv.starts_with("device_id,kind,name"));
    assert_eq!(csv.lines().count() - 1, rows.as_array().unwrap().len());
    let (st, _) = call(&app, "GET", "/api/export?format=xml", None, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = call(&app, "DELETE", "/api/devices/ctr:portainer", None, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "GET", "/api/devices/ctr:portainer", None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&app, "DELETE", "/api/devices/self", None, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Alert evaluation logs right after a scan is marked done: wait for the journal to settle.
    let mut all = Value::Null;
    for _ in 0..50 {
        let (_, a) = call(&app, "GET", "/api/logs?limit=1000", None, None).await;
        if a == all {
            break;
        }
        all = a;
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let all = all.as_array().unwrap();
    assert!(
        all.iter()
            .any(|l| l["message"] == "Appareil oublié : portainer")
    );
    let last_id = all.last().unwrap()["id"].as_i64().unwrap();
    let (_, after) = call(
        &app,
        "GET",
        &format!("/api/logs?after_id={last_id}"),
        None,
        None,
    )
    .await;
    assert!(after.as_array().unwrap().is_empty());
    let (st, _) = call(&app, "GET", "/api/logs?level=debug", None, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (_, warns) = call(&app, "GET", "/api/logs?level=warn", None, None).await;
    assert!(
        warns
            .as_array()
            .unwrap()
            .iter()
            .all(|l| l["level"] != "info")
    );

    let (st, _) = call(&app, "GET", "/api/nope", None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

const PASSWORD: &str = "hunter42-hunter42";
const PROTECTED: &[&str] = &[
    "/api/state",
    "/api/auth/me",
    "/api/auth/sessions",
    "/api/logs",
    "/api/settings",
    "/api/export",
    "/api/events",
];

fn secured(store: &Store) -> Router {
    api::router(state_with(
        &[("AUTH_PASSWORD", PASSWORD)],
        store,
        Duration::ZERO,
    ))
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    app.clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

fn credentials(password: &str) -> Value {
    json!({ "username": "admin", "password": password })
}

/// Value of the session cookie after a sign-in that must succeed.
async fn sign_in(app: &Router, password: &str) -> String {
    let res = send(app, "POST", "/api/auth/login", &[], credentials(password)).await;
    assert_eq!(res.status(), StatusCode::OK);
    let c = res.headers()[header::SET_COOKIE].to_str().unwrap();
    let (name, rest) = c.split_once('=').unwrap();
    assert_eq!(name, "constellation_session");
    rest.split(';').next().unwrap().to_string()
}

async fn get_status(app: &Router, uri: &str, token: Option<&str>) -> StatusCode {
    let mut req = Request::get(uri);
    if let Some(t) = token {
        req = req.header(header::COOKIE, format!("constellation_session={t}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    res.status()
}

#[tokio::test]
async fn authentication_flow() {
    let store = Store::open_in_memory().unwrap();
    let app = secured(&store);
    let (st, v) = call(&app, "GET", "/api/auth/config", None, None).await;
    assert_eq!(
        (st, v),
        (StatusCode::OK, json!({ "enabled": true, "setup": false }))
    );
    assert_eq!(get_status(&app, "/api/health", None).await, StatusCode::OK);
    for uri in PROTECTED {
        for token in [None, Some("forged")] {
            assert_eq!(
                get_status(&app, uri, token).await,
                StatusCode::UNAUTHORIZED,
                "{uri}"
            );
        }
    }
    let bad = credentials("nope");
    let (st, _) = call(&app, "POST", "/api/auth/login", Some(bad), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let token = sign_in(&app, PASSWORD).await;
    let (st, me) = call(&app, "GET", "/api/auth/me", None, Some(&token)).await;
    assert_eq!(
        (st, me["username"].as_str()),
        (StatusCode::OK, Some("admin"))
    );
    for uri in PROTECTED {
        assert_eq!(
            get_status(&app, uri, Some(&token)).await,
            StatusCode::OK,
            "{uri}"
        );
    }

    // Only the cookie counts: neither the URL nor the Authorization header.
    let uri = format!("/api/events?token={token}");
    assert_eq!(get_status(&app, &uri, None).await, StatusCode::UNAUTHORIZED);
    let bearer = format!("Bearer {token}");
    let res = send(
        &app,
        "GET",
        "/api/state",
        &[("authorization", &bearer)],
        json!(null),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // No secret comes out, nor is the cookie value stored.
    let hash = store
        .with(|c| constellation::store::auth::password(c))
        .unwrap()
        .unwrap()
        .hash;
    let session_hash = auth::token_hash(&token);
    for uri in [
        "/api/auth/sessions",
        "/api/logs",
        "/api/settings",
        "/api/state",
    ] {
        let (_, v) = call(&app, "GET", uri, None, Some(&token)).await;
        let text = v.to_string();
        for secret in [PASSWORD, &token, &hash, &session_hash] {
            assert!(!text.contains(secret), "{uri}");
        }
    }
    let stored: String = store
        .with(|c| Ok(c.query_row("SELECT group_concat(value) FROM settings", [], |r| r.get(0))?))
        .unwrap();
    assert!(!stored.contains(&token) && !stored.contains(PASSWORD));

    let (st, _) = call(&app, "POST", "/api/auth/logout", None, Some(&token)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        get_status(&app, "/api/state", Some(&token)).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn session_cookie_attributes_and_lifetime() {
    let app = secured(&Store::open_in_memory().unwrap());
    for (origin, host, remember, name, max_age, secure) in [
        (
            "http://pi:8080",
            "pi:8080",
            false,
            "constellation_session",
            86_400,
            false,
        ),
        (
            "https://pi.lan",
            "pi.lan",
            true,
            "__Host-constellation_session",
            30 * 86_400,
            true,
        ),
    ] {
        let mut body = credentials(PASSWORD);
        body["remember"] = json!(remember);
        let h = [("origin", origin), ("host", host)];
        let res = send(&app, "POST", "/api/auth/login", &h, body).await;
        assert_eq!(res.status(), StatusCode::OK);
        let c = res.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_string();
        assert!(c.starts_with(&format!("{name}=")), "{c}");
        for part in ["; HttpOnly", "; SameSite=Strict", "; Path=/"] {
            assert!(c.contains(part), "{c}");
        }
        assert!(c.contains(&format!("; Max-Age={max_age}")), "{c}");
        assert_eq!(c.contains("; Secure"), secure, "{c}");
        let pair = c.split(';').next().unwrap();
        let res = send(&app, "GET", "/api/state", &[("cookie", pair)], json!(null)).await;
        assert_eq!(res.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn closing_a_session_cuts_its_stream() {
    use futures_util::StreamExt;
    let app = secured(&Store::open_in_memory().unwrap());
    let (mine, other) = (sign_in(&app, PASSWORD).await, sign_in(&app, PASSWORD).await);
    let cookie = format!("constellation_session={other}");
    let res = send(
        &app,
        "GET",
        "/api/events",
        &[("cookie", &cookie)],
        json!(null),
    )
    .await;
    let mut body = res.into_body().into_data_stream();
    assert!(body.next().await.is_some());

    let (_, list) = call(&app, "GET", "/api/auth/sessions", None, Some(&mine)).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    let id = list.iter().find(|s| s["current"] == false).unwrap()["id"]
        .as_str()
        .unwrap();
    let uri = format!("/api/auth/sessions/{id}");
    let (st, _) = call(&app, "DELETE", &uri, None, Some(&mine)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&app, "DELETE", &uri, None, Some(&mine)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let end = async { while body.next().await.is_some() {} };
    tokio::time::timeout(Duration::from_secs(3), end)
        .await
        .expect("the stream stays open");
    assert_eq!(
        get_status(&app, "/api/state", Some(&other)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_status(&app, "/api/state", Some(&mine)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn changing_the_password_closes_every_session() {
    let app = secured(&Store::open_in_memory().unwrap());
    let (a, b) = (sign_in(&app, PASSWORD).await, sign_in(&app, PASSWORD).await);
    let change = |current: &str, new: &str| json!({ "current": current, "new": new });
    let uri = "/api/auth/password";
    let new = "a-brand-new-password";
    let (st, _) = call(&app, "POST", uri, Some(change(PASSWORD, "short")), Some(&a)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(&app, "POST", uri, Some(change("wrong", new)), Some(&a)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "POST", uri, Some(change(PASSWORD, new)), Some(&a)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    for t in [&a, &b] {
        assert_eq!(
            get_status(&app, "/api/state", Some(t)).await,
            StatusCode::UNAUTHORIZED
        );
    }
    let old = Some(credentials(PASSWORD));
    let (st, _) = call(&app, "POST", "/api/auth/login", old, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let c = sign_in(&app, new).await;
    // Wrong current passwords count towards the lockout.
    for i in 0..5 {
        let (st, _) = call(&app, "POST", uri, Some(change("wrong", new)), Some(&c)).await;
        assert_eq!(st == StatusCode::TOO_MANY_REQUESTS, i == 4);
    }
}

#[tokio::test]
async fn requests_from_other_sites_are_refused() {
    let app = secured(&Store::open_in_memory().unwrap());
    let cookie = format!("constellation_session={}", sign_in(&app, PASSWORD).await);
    for (method, uri) in [
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/setup"),
        ("POST", "/api/auth/logout"),
        ("POST", "/api/auth/password"),
        ("DELETE", "/api/auth/sessions/x"),
        ("POST", "/api/scans"),
        ("PUT", "/api/settings"),
        ("DELETE", "/api/devices/x"),
        ("POST", "/api/system/update/apply"),
        ("POST", "/api/images/check"),
    ] {
        for from in [
            ("origin", "http://evil.example"),
            ("sec-fetch-site", "cross-site"),
        ] {
            let h = [("host", "pi:8080"), ("cookie", cookie.as_str()), from];
            let res = send(&app, method, uri, &h, credentials(PASSWORD)).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{method} {uri}");
        }
    }
    let h = [("host", "pi:8080"), ("cookie", cookie.as_str())];
    let res = send(&app, "GET", "/api/state", &h, json!(null)).await;
    assert_eq!(res.status(), StatusCode::OK, "still signed in");
}

#[tokio::test]
async fn unknown_host_names_give_nothing_before_a_sign_in() {
    let app = secured(&Store::open_in_memory().unwrap());
    let cookie = format!("constellation_session={}", sign_in(&app, PASSWORD).await);
    let h = [("host", "net.example.org"), ("cookie", cookie.as_str())];
    let res = send(&app, "GET", "/api/state", &h, json!(null)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send(&app, "POST", "/api/auth/login", &h, credentials(PASSWORD)).await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = send(&app, "GET", "/api/state", &h, json!(null)).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn first_start_asks_for_the_code_and_a_password() {
    let store = Store::open_in_memory().unwrap();
    let state = state_with(&[("DEMO", "false")], &store, Duration::ZERO);
    let code = state.auth.setup_code().unwrap().to_string();
    let app = api::router(state);

    let (_, v) = call(&app, "GET", "/api/auth/config", None, None).await;
    assert_eq!(v["setup"], true);
    for uri in PROTECTED {
        assert_eq!(
            get_status(&app, uri, None).await,
            StatusCode::UNAUTHORIZED,
            "{uri}"
        );
    }
    let (st, _) = call(&app, "POST", "/api/auth/login", Some(credentials("")), None).await;
    assert_eq!(st, StatusCode::CONFLICT);

    let good = json!({ "code": code, "password": PASSWORD });
    let h = [("host", "rebound.example.org")];
    let res = send(&app, "GET", "/api/auth/config", &h, json!(null)).await;
    let bytes = to_bytes(res.into_body(), 1 << 10).await.unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("\"setup\":false"));
    let res = send(&app, "POST", "/api/auth/setup", &h, good.clone()).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let setup = |b: Value| call(&app, "POST", "/api/auth/setup", Some(b), None);
    let bad = json!({ "code": "XXXX", "password": PASSWORD });
    assert_eq!(setup(bad).await.0, StatusCode::FORBIDDEN);
    let short = json!({ "code": code, "password": "short" });
    assert_eq!(setup(short).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(setup(good.clone()).await.0, StatusCode::OK);
    assert_eq!(setup(good).await.0, StatusCode::CONFLICT);
    let token = sign_in(&app, PASSWORD).await;
    assert_eq!(
        get_status(&app, "/api/auth/me", Some(&token)).await,
        StatusCode::OK
    );
}

/// `constellation reset-password` opens the database of the running service from another process.
#[tokio::test]
async fn password_reset_while_the_service_runs() {
    let dir = std::env::temp_dir().join(format!("constellation-reset-{}", std::process::id()));
    let db = dir.join("constellation.db");
    let app = secured(&Store::open(&db).unwrap());
    let token = sign_in(&app, PASSWORD).await;
    let other = Store::open(&db).unwrap();
    assert!(auth::reset_password(&other, "short").is_err());
    auth::reset_password(&other, "reset-from-terminal").unwrap();
    assert_eq!(
        get_status(&app, "/api/state", Some(&token)).await,
        StatusCode::UNAUTHORIZED
    );
    let old = Some(credentials(PASSWORD));
    let (st, _) = call(&app, "POST", "/api/auth/login", old, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    sign_in(&app, "reset-from-terminal").await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn brute_force_is_rate_limited() {
    let app = secured(&Store::open_in_memory().unwrap());
    // Sent together: the limit also holds for parallel guesses.
    let guesses = (0..8).map(|_| {
        let bad = Some(credentials("x"));
        call(&app, "POST", "/api/auth/login", bad, None)
    });
    let statuses: Vec<StatusCode> = futures_util::future::join_all(guesses)
        .await
        .into_iter()
        .map(|r| r.0)
        .collect();
    let refused = |s: StatusCode| statuses.iter().filter(|x| **x == s).count();
    assert_eq!(refused(StatusCode::UNAUTHORIZED), 4);
    assert_eq!(refused(StatusCode::TOO_MANY_REQUESTS), 4);
    // Even the right password is refused while locked out.
    let good = Some(credentials(PASSWORD));
    let (st, _) = call(&app, "POST", "/api/auth/login", good, None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn oversized_credentials_are_refused() {
    let app = secured(&Store::open_in_memory().unwrap());
    let token = sign_in(&app, PASSWORD).await;
    let long = "x".repeat(9 * 1024);
    for (uri, body) in [
        ("/api/auth/login", credentials(&long)),
        (
            "/api/auth/setup",
            json!({ "code": long, "password": PASSWORD }),
        ),
        (
            "/api/auth/password",
            json!({ "current": long, "new": PASSWORD }),
        ),
    ] {
        let (st, _) = call(&app, "POST", uri, Some(body), Some(&token)).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
    }
}

/// A client that hangs up early must neither escape the count nor free the gate.
#[tokio::test]
async fn cut_connections_still_count_as_failures() {
    let app = secured(&Store::open_in_memory().unwrap());
    for _ in 0..5 {
        let bad = Some(credentials("x"));
        let login = call(&app, "POST", "/api/auth/login", bad, None);
        let cut = tokio::time::timeout(Duration::from_millis(5), login).await;
        assert!(cut.is_err(), "answered before the cut");
    }
    let good = Some(credentials(PASSWORD));
    let (st, _) = call(&app, "POST", "/api/auth/login", good, None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn sse_sends_current_state_version_first() {
    use futures_util::StreamExt;
    let app = app();
    let res = app
        .clone()
        .oneshot(Request::get("/api/events").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let mut body = res.into_body().into_data_stream();
    let first = tokio::time::timeout(Duration::from_secs(2), body.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&first);
    assert!(
        text.starts_with("event: state\ndata: {\"version\":"),
        "{text}"
    );

    // A scan produces scan + log events on the stream.
    call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "docker" })),
        None,
    )
    .await;
    let mut seen = String::new();
    while !(seen.contains("event: scan") && seen.contains("event: log")) {
        let chunk = tokio::time::timeout(Duration::from_secs(2), body.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        seen.push_str(&String::from_utf8_lossy(&chunk));
    }
}

#[tokio::test]
async fn container_logs_stream_and_labels() {
    let app = app();
    call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "docker" })),
        None,
    )
    .await;
    wait_idle(&app, None).await;
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    let devices = s["devices"].as_array().unwrap();
    let grafana = devices.iter().find(|d| d["name"] == "grafana").unwrap();
    assert_eq!(
        grafana["meta"]["links"]["traefik"],
        json!(["https://grafana.home.lan"])
    );
    let id = grafana["id"].as_str().unwrap();
    let (st, body) = call(
        &app,
        "GET",
        &format!("/api/devices/{id}/logs?tail=5&follow=false"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let text = body.as_str().unwrap();
    assert_eq!(text.matches("event: line").count(), 5);
    assert!(text.contains("event: end"));

    // Hosts have no logs.
    let host = devices.iter().find(|d| d["kind"] == "host").unwrap();
    let hid = host["id"].as_str().unwrap();
    let (st, _) = call(&app, "GET", &format!("/api/devices/{hid}/logs"), None, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn image_checks_and_container_actions_in_demo() {
    let app = app();
    call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "docker" })),
        None,
    )
    .await;
    wait_idle(&app, None).await;
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(s["features"]["image_update_check"], true);
    assert_eq!(s["features"]["docker_actions"], true);
    let find = |s: &serde_json::Value, name: &str| {
        s["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == name)
            .cloned()
            .unwrap()
    };
    // The Docker scan ran the check: simulated registries have newer jellyfin builds.
    let jellyfin = find(&s, "jellyfin");
    assert_eq!(jellyfin["update"]["status"], "available");
    let id = jellyfin["id"].as_str().unwrap().replace('/', "%2F");

    let (st, b) = call(&app, "POST", "/api/images/check", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(b["checked"].as_u64().unwrap() >= 10);

    // Invalid action.
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/devices/{id}/action"),
        Some(json!({ "action": "explode" })),
        None,
    )
    .await;
    assert!(st.is_client_error());

    // Update: the container ends up on the registry's digest.
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/devices/{id}/action"),
        Some(json!({ "action": "update" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mut status = String::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        wait_idle(&app, None).await;
        let (_, s) = call(&app, "GET", "/api/state", None, None).await;
        status = find(&s, "jellyfin")["update"]["status"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if status == "up_to_date" {
            break;
        }
    }
    assert_eq!(status, "up_to_date");

    // Stop, then the next scan shows it exited.
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/devices/{id}/action"),
        Some(json!({ "action": "stop" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mut state = String::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        wait_idle(&app, None).await;
        let (_, s) = call(&app, "GET", "/api/state", None, None).await;
        state = find(&s, "jellyfin")["status"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if state != "running" {
            break;
        }
    }
    assert_ne!(state, "running");
    let (_, logs) = call(&app, "GET", "/api/logs", None, None).await;
    let text = logs.to_string();
    assert!(text.contains("Conteneur jellyfin mis à jour"), "{text}");
    assert!(text.contains("Conteneur jellyfin arrêté"));

    // A host is not a container.
    let host = s_host(&app).await;
    let (st, _) = call(
        &app,
        "POST",
        &format!("/api/devices/{host}/action"),
        Some(json!({ "action": "start" })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

async fn s_host(app: &Router) -> String {
    let (_, s) = call(app, "GET", "/api/state", None, None).await;
    s["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["kind"] == "host")
        .and_then(|d| d["id"].as_str())
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn monitoring_and_traffic_in_demo() {
    let app = app();
    call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "fast" })),
        None,
    )
    .await;
    wait_idle(&app, None).await;

    // Every discovered host has an availability figure and a latency sample (nmap srtt).
    let (st, m) = call(&app, "GET", "/api/monitoring?hours=24", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let hosts = m["hosts"].as_array().unwrap();
    assert!(hosts.len() >= 10, "{m}");
    assert_eq!(m["scans"], 1);
    let online = hosts.iter().find(|h| h["status"] == "online").unwrap();
    assert!(online["latency"]["last"].as_u64().unwrap() > 0);
    assert_eq!(online["series"].as_array().unwrap().len(), 1);
    // Seen for zero seconds yet: no availability figure rather than a made-up 100 %.
    assert!(online["uptime"].as_f64().is_none_or(|u| u > 0.99));
    let (st, _) = call(&app, "GET", "/api/monitoring?hours=99999", None, None).await;
    assert_eq!(st, StatusCode::OK);

    // The capture starts when the feature is saved on (simulated in demo) and stops when off.
    let (_, t) = call(&app, "GET", "/api/traffic", None, None).await;
    assert_eq!(t["enabled"], true);
    assert_eq!(t["running"], false);
    let mut body = json!({
        "subnets": [],
        "intervals": { "fast": 300, "deep": 3600, "docker": 60 },
        "enabled": { "fast": true, "deep": true, "docker": true },
        "deep_top_ports": 200,
        "deep_containers": true,
        "features": { "lan_discovery": true, "image_update_check": true, "docker_actions": true, "traffic_capture": true }
    });
    let (st, _) = call(&app, "PUT", "/api/settings", Some(body.clone()), None).await;
    assert_eq!(st, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let (_, t) = call(&app, "GET", "/api/traffic", None, None).await;
    assert_eq!(t["running"], true);
    assert_eq!(t["demo"], true);
    assert!(t["total"]["packets"].as_u64().unwrap() > 0, "{t}");
    assert!(!t["flows"].as_array().unwrap().is_empty());
    assert!(!t["recent"].as_array().unwrap().is_empty());

    let (st, _) = call(&app, "POST", "/api/traffic/reset", None, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    body["features"]["traffic_capture"] = json!(false);
    call(&app, "PUT", "/api/settings", Some(body), None).await;
    let (_, t) = call(&app, "GET", "/api/traffic", None, None).await;
    assert_eq!(t["running"], false);
    assert_eq!(t["enabled"], false);
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(s["features"]["traffic_capture"], false);
}

#[tokio::test]
async fn update_from_the_interface_is_refused_in_demo() {
    let app = app();
    let (st, u) = call(&app, "GET", "/api/system/update", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(u["current"], env!("CARGO_PKG_VERSION"));
    assert_eq!(u["can_update"], false);
    assert!(u["reason"].as_str().unwrap().contains("démo"));
    // The installed version's notes come from the embedded changelog.
    assert_eq!(u["current_notes"]["version"], env!("CARGO_PKG_VERSION"));
    // No outbound call in demo.
    let (_, u) = call(&app, "POST", "/api/system/update/check", None, None).await;
    assert!(u["latest"].is_null());
    assert!(u["check_error"].as_str().is_some());
    let (st, _) = call(
        &app,
        "POST",
        "/api/system/update/apply",
        Some(json!({})),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = call(
        &app,
        "PUT",
        "/api/system/update/auto",
        Some(json!({ "enabled": false })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn notification_settings_hide_tokens_and_demo_sends_nothing() {
    let app = app();
    let (st, n) = call(&app, "GET", "/api/notifications", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(n["min_severity"], "warning");
    assert_eq!(n["ntfy"]["enabled"], false);

    // Invalid topic: refused with a French message.
    let mut cfg = n.clone();
    cfg["ntfy"]["enabled"] = json!(true);
    cfg["ntfy"]["topic"] = json!("pas valide");
    let (st, e) = call(&app, "PUT", "/api/notifications", Some(cfg.clone()), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(e["error"].as_str().unwrap().contains("sujet"), "{e}");

    // Saved; the token never comes back.
    cfg["ntfy"]["topic"] = json!("maison");
    cfg["ntfy"]["token"] = json!("tk_secret");
    let (st, saved) = call(&app, "PUT", "/api/notifications", Some(cfg), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(saved["ntfy"]["token"].is_null());
    assert_eq!(saved["ntfy"]["token_set"], true);
    let (_, again) = call(&app, "GET", "/api/notifications", None, None).await;
    assert_eq!(again["ntfy"]["token_set"], true);
    assert!(!again.to_string().contains("tk_secret"));

    // Saving the form as shown keeps the stored token.
    let (_, kept) = call(&app, "PUT", "/api/notifications", Some(again.clone()), None).await;
    assert_eq!(kept["ntfy"]["token_set"], true);

    let (st, e) = call(
        &app,
        "POST",
        "/api/notifications/test",
        Some(json!({ "channel": "ntfy", "config": again })),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(e["error"].as_str().unwrap().contains("démo"), "{e}");
}

/// Journal messages, newest or oldest first: only their presence matters here.
async fn journal(app: &Router) -> String {
    call(app, "GET", "/api/logs?limit=500", None, None)
        .await
        .1
        .to_string()
}

#[tokio::test]
async fn ignore_and_maintenance_from_the_api() {
    let state = state_with(&[], &Store::open_in_memory().unwrap(), Duration::ZERO);
    let mut bus = state.bus.subscribe();
    let (store, runner) = (state.store.clone(), state.runner.clone());
    let app = api::router(state);
    call(
        &app,
        "POST",
        "/api/scans",
        Some(json!({ "type": "all" })),
        None,
    )
    .await;
    wait_scans(&app, None, 3).await;
    // A scan is marked as done just before its alerts are evaluated.
    runner.evaluate_alerts().await;
    let (_, alerts) = call(&app, "GET", "/api/alerts", None, None).await;
    let a = alerts
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["kind"] == "cert_expiry" && a["severity"] == "warning")
        .unwrap();
    let (id, dev) = (a["id"].as_i64().unwrap(), a["device_id"].as_str().unwrap());

    // The user saw something less severe than what it is now: refused, still open.
    let uri = format!("/api/alerts/{id}/ack");
    let stale = format!("{uri}?severity=info");
    assert_eq!(
        call(&app, "POST", &stale, None, None).await.0,
        StatusCode::CONFLICT
    );

    // Ignore, then restore.
    let status = async || {
        let (_, l) = call(&app, "GET", "/api/alerts", None, None).await;
        let l = l.as_array().unwrap().clone();
        l.iter().find(|x| x["id"] == id).unwrap()["status"].clone()
    };
    for (action, want) in [("ack", "acked"), ("restore", "open")] {
        let uri = format!("/api/alerts/{id}/{action}");
        assert_eq!(call(&app, "POST", &uri, None, None).await.0, StatusCode::OK);
        assert_eq!(status().await, want);
        assert_eq!(
            call(&app, "POST", &uri, None, None).await.0,
            StatusCode::NOT_FOUND
        );
    }

    // Maintenance: 1, 4 or 24 hours, on a known device.
    let uri = format!("/api/devices/{dev}/maintenance");
    for bad in [json!({ "hours": 48 }), json!({ "hours": 0 })] {
        assert_eq!(
            call(&app, "PUT", &uri, Some(bad), None).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let hour = || Some(json!({ "hours": 1 }));
    assert_eq!(
        call(&app, "PUT", "/api/devices/nope/maintenance", hour(), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (st, r) = call(&app, "PUT", &uri, hour(), None).await;
    assert_eq!(st, StatusCode::OK);
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(s["maintenance"][dev], r["until"]);
    assert!(journal(&app).await.contains("commencée pour 1 h"));

    // Meanwhile, an alert of this device is recorded, not published. Without
    // their rows, all the alerts are new again.
    while bus.try_recv().is_ok() {}
    store
        .with(|c| {
            c.execute("DELETE FROM alerts", [])?;
            Ok(())
        })
        .unwrap();
    runner.evaluate_alerts().await;
    let mut published = Vec::new();
    while let Ok(ev) = bus.try_recv() {
        if let BusEvent::Alert(a) = ev {
            published.push((a.device_id.unwrap(), a.kind));
        }
    }
    assert!(!published.is_empty(), "the other devices are not muted");
    assert!(!published.contains(&(dev.to_string(), "cert_expiry".to_string())));

    while bus.try_recv().is_ok() {}
    assert_eq!(
        call(&app, "DELETE", &uri, None, None).await.0,
        StatusCode::OK
    );
    // The alert still active is sent at the end.
    let mut sent = Vec::new();
    while let Ok(ev) = bus.try_recv() {
        if let BusEvent::Alert(a) = ev {
            sent.push((a.device_id.unwrap(), a.kind));
        }
    }
    assert!(sent.contains(&(dev.to_string(), "cert_expiry".to_string())));
    assert!(sent.iter().all(|(d, _)| d == dev), "{sent:?}");
    let (_, s) = call(&app, "GET", "/api/state", None, None).await;
    assert_eq!(s["maintenance"], json!({}));
    assert!(journal(&app).await.contains("arrêtée à la main"));
    assert_eq!(
        call(&app, "DELETE", &uri, None, None).await.0,
        StatusCode::NOT_FOUND
    );
}
