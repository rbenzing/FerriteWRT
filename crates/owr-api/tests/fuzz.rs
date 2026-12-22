#![cfg(test)]
//! Property tests of the HTTP surface: what an attacker on the LAN can send without knowing
//! a password, what a logged-in viewer can send, and what a page in the administrator's
//! browser can send without the CSRF token. Every request is generated: method, path (the
//! real routes with arbitrary parameters, and paths that are no route), headers and body.
//!
//! The number of requests per test follows `PROPTEST_CASES` (256 by default).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode, header};
use owr_api::dto::{Role, UserInfo};
use owr_api::mock::MockBackend;
use owr_api::password::hash_password;
use owr_api::{ServerConfig, SystemBackend, router};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use serde_json::Value;
use tower::ServiceExt;

const PW: &str = "correct horse battery";
const API: &str = "/api/v1";
/// The routes, read from the source so that a new route is fuzzed without being listed here.
const ROUTES_SRC: &str = include_str!("../src/routes.rs");
/// The only API paths that answer a request without a session with success.
const OPEN_TO_ALL: &[&str] = &["/api/v1/health", "/api/v1/setup/status"];
/// Ends the session the test needs for its next request.
const LOGOUT: &str = "/api/v1/auth/logout";

/// Every `.route("<path>", ...)` of the API router.
fn routes() -> Vec<String> {
    let found: Vec<String> = ROUTES_SRC
        .split(".route(\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect();
    assert!(
        found.len() > 20 && found.iter().any(|r| r == "/auth/login"),
        "{found:?}"
    );
    found
}

#[derive(Debug, Clone)]
struct Probe {
    method: Method,
    path: String,
    cookie: Option<String>,
    csrf: Option<String>,
    origin: Option<&'static str>,
    fetch_site: Option<&'static str>,
    content_type: Option<&'static str>,
    body: Vec<u8>,
}

impl Probe {
    /// The path without its query.
    fn route(&self) -> &str {
        self.path.split('?').next().unwrap_or_default()
    }

    fn mutating(&self) -> bool {
        !matches!(self.method, Method::GET | Method::HEAD | Method::OPTIONS)
    }

    /// `None` when the generated parts do not make a request an HTTP client could send.
    fn request(&self, session: Option<&Session>, with_csrf: bool) -> Option<Request<Body>> {
        let mut b = Request::builder()
            .method(self.method.clone())
            .uri(&self.path);
        let mut put = |name: HeaderName, value: &str| {
            HeaderValue::from_str(value).ok().map(|v| {
                b.headers_mut().map(|h| h.insert(name, v));
            })
        };
        match session {
            Some(s) => put(header::COOKIE, &format!("owr_session={}", s.cookie))?,
            None => {
                if let Some(c) = &self.cookie {
                    put(header::COOKIE, c)?;
                }
            }
        }
        match (session, with_csrf) {
            (Some(s), true) => put(HeaderName::from_static("x-csrf-token"), &s.csrf)?,
            _ => {
                if let Some(c) = &self.csrf {
                    put(HeaderName::from_static("x-csrf-token"), c)?;
                }
            }
        }
        if let Some(o) = self.origin {
            put(header::ORIGIN, o)?;
        }
        if let Some(s) = self.fetch_site {
            put(HeaderName::from_static("sec-fetch-site"), s)?;
        }
        if let Some(c) = self.content_type {
            put(header::CONTENT_TYPE, c)?;
        }
        b.body(Body::from(self.body.clone())).ok()
    }
}

fn method() -> impl Strategy<Value = Method> {
    prop::sample::select(vec![
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::HEAD,
        Method::OPTIONS,
    ])
}

/// A value for a `{name}` in a route: names that exist, names that try to leave the
/// directory or the route, and anything else that fits in a path segment.
fn segment() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "admin",
            "viewer",
            "dnsmasq",
            "owr-api",
            "restart",
            "reload",
            "SHA256SUMS",
            "SHA256SUMS.sig",
            "ferritewrt-glinet_gl-mt6000-v9.9.9-sysupgrade.bin",
            "..",
            "%2e%2e",
            "..%2f..%2fetc%2fpasswd",
            "%00",
            "a%20b",
            "%ff%fe",
            "*",
            ".",
        ])
        .prop_map(str::to_owned),
        "[A-Za-z0-9._~-]{1,80}",
        "(%[0-9a-f]{2}){1,12}",
    ]
}

fn path() -> impl Strategy<Value = String> {
    let known = (
        prop::sample::select(routes()),
        segment(),
        segment(),
        prop::option::of("[a-z_]{1,8}=[A-Za-z0-9%._-]{0,24}"),
    )
        .prop_map(|(route, a, b, query)| {
            let mut params = [a, b].into_iter();
            let filled: Vec<String> = route
                .split('/')
                .map(|part| {
                    if part.starts_with('{') {
                        params.next().unwrap_or_default()
                    } else {
                        part.to_owned()
                    }
                })
                .collect();
            let query = query.map_or_else(String::new, |q| format!("?{q}"));
            format!("{API}{}{query}", filled.join("/"))
        });
    prop_oneof![
        6 => known,
        1 => "[A-Za-z0-9/._%~-]{0,60}".prop_map(|rest| format!("{API}/{rest}")),
        1 => "/[A-Za-z0-9/._%~-]{0,60}",
    ]
}

fn body() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(Vec::new()),
        prop::collection::vec(any::<u8>(), 0..600),
        prop::sample::select(vec![
            "{}",
            "[]",
            "null",
            "0",
            "\"x\"",
            "{\"username\":\"admin\"}",
            "{\"username\":7,\"password\":[]}",
            "{\"username\":\"admin\",\"password\":\"\"}",
            "{\"name\":\"evil\",\"role\":\"admin\",\"enabled\":true,\"password\":\"long enough password\"}",
            "{\"role\":\"admin\"}",
            "{\"system\":{\"hostname\":\"x\"}}",
            "{\"current\":\"\",\"new\":\"another long password\"}",
            "{\"allow_downgrade\":true,\"wipe_settings\":true}",
            "[system]\nhostname = \"x\"\n",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        "\\{(\"[a-z_]{1,10}\":(\"[a-z0-9 ]{0,12}\"|[0-9]{1,6}|true|null|\\[\\]|\\{\\}),?){0,6}\\}"
            .prop_map(String::into_bytes),
    ]
}

fn probe() -> impl Strategy<Value = Probe> {
    let cookie = prop::option::of(prop_oneof![
        "owr_session=[a-f0-9]{0,90}",
        "owr_session=[ -~]{0,60}",
        "[a-z_]{1,12}=[ -~]{0,40}",
    ]);
    let csrf = prop::option::of("[ -~]{0,70}");
    let origin = prop::option::of(prop::sample::select(vec![
        "https://192.168.1.1",
        "https://evil.example",
        "null",
        "",
    ]));
    let fetch_site = prop::option::of(prop::sample::select(vec![
        "same-origin",
        "cross-site",
        "same-site",
        "none",
    ]));
    let content_type = prop::option::of(prop::sample::select(vec![
        "application/json",
        "application/json; charset=utf-8",
        "text/plain",
        "application/octet-stream",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
    ]));
    (
        method(),
        path(),
        cookie,
        csrf,
        origin,
        fetch_site,
        content_type,
        body(),
    )
        .prop_map(
            |(method, path, cookie, csrf, origin, fetch_site, content_type, body)| Probe {
                method,
                path,
                cookie,
                csrf,
                origin,
                fetch_site,
                content_type,
                body,
            },
        )
}

struct Session {
    cookie: String,
    csrf: String,
}

struct Harness {
    rt: tokio::runtime::Runtime,
    app: Router,
    backend: Arc<MockBackend>,
    dir: tempfile::TempDir,
}

/// What no request of these tests may change.
#[derive(Debug, PartialEq)]
struct State {
    config: Value,
    users: Vec<UserInfo>,
    upgrades: usize,
    uploads: usize,
}

struct Answer {
    status: StatusCode,
    body: Vec<u8>,
}

impl Harness {
    /// The mock backend with an administrator and a viewer, behind the real router.
    fn new() -> Self {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(MockBackend::new());
        let hash = hash_password(PW).unwrap();
        for (name, role) in [("admin", Role::Admin), ("viewer", Role::Viewer)] {
            let user = UserInfo {
                name: name.to_owned(),
                role,
                enabled: true,
            };
            rt.block_on(backend.set_user(user, Some(hash.clone())))
                .unwrap();
        }
        let cfg = ServerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            tls: None,
            session_ttl: Duration::from_mins(30),
            backend: backend.clone(),
            ui_enabled: true,
            ui_dir: None,
            audit_log_path: dir.path().join("audit.log"),
            upload_dir: dir.path().join("upload"),
        };
        Self {
            app: router(&cfg),
            rt,
            backend,
            dir,
        }
    }

    fn send(&self, req: Request<Body>) -> Answer {
        self.rt.block_on(async {
            let resp = self.app.clone().oneshot(req).await.unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec();
            Answer { status, body }
        })
    }

    fn login(&self, user: &str) -> Session {
        let resp = self.rt.block_on(async {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("{API}/auth/login"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"username": user, "password": PW}).to_string(),
                ))
                .unwrap();
            self.app.clone().oneshot(req).await.unwrap()
        });
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .and_then(|v| v.strip_prefix("owr_session="))
            .unwrap()
            .to_owned();
        let body = self
            .rt
            .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        Session {
            cookie,
            csrf: json["data"]["csrf"].as_str().unwrap().to_owned(),
        }
    }

    fn state(&self) -> State {
        let files_in = |dir: &Path| std::fs::read_dir(dir).map_or(0, Iterator::count);
        State {
            config: self.rt.block_on(self.backend.config()).unwrap(),
            users: self.rt.block_on(self.backend.users()).unwrap(),
            upgrades: self.backend.upgrades().len(),
            uploads: files_in(&self.dir.path().join("upload")),
        }
    }

    /// The administrator's password still is the one set at the start.
    fn admin_password_is_unchanged(&self) -> bool {
        self.rt
            .block_on(self.backend.verify_password("admin", PW))
            .unwrap()
            .is_some()
    }
}

/// Run `check` for every generated request; a failure is reported with the smallest request
/// that still fails.
fn for_every_probe(check: impl Fn(&Probe) -> Result<(), TestCaseError>) {
    let mut runner = TestRunner::new(Config::default());
    let result = runner.run(&probe(), |p| check(&p));
    assert!(result.is_ok(), "{result:?}");
}

/// Checks that hold for every answer to a request that must not get anything done.
fn refused_cleanly(
    p: &Probe,
    a: &Answer,
    h: &Harness,
    before: &State,
) -> Result<(), TestCaseError> {
    prop_assert!(
        !a.status.is_server_error(),
        "{} for {p:?}: {}",
        a.status,
        String::from_utf8_lossy(&a.body)
    );
    prop_assert!(
        !String::from_utf8_lossy(&a.body).contains("$argon2"),
        "a password hash in the answer to {p:?}"
    );
    prop_assert_eq!(&h.state(), before, "{:?} changed the system", p);
    Ok(())
}

/// Without a session nothing below `/api/` answers with success but the two status calls,
/// nothing is a server error, no answer carries a password hash and nothing changes.
#[test]
fn a_request_without_a_session_gets_nothing_done() {
    let h = Harness::new();
    let before = h.state();
    for_every_probe(|p| {
        let Some(req) = p.request(None, false) else {
            return Ok(());
        };
        let a = h.send(req);
        refused_cleanly(p, &a, &h, &before)?;
        if p.route().starts_with("/api/") && a.status.is_success() {
            prop_assert!(
                !p.mutating() && OPEN_TO_ALL.contains(&p.route()),
                "{} for {p:?}",
                a.status
            );
        }
        Ok(())
    });
    assert!(h.admin_password_is_unchanged());
}

/// A viewer reads. Whatever a viewer sends, with the session and its CSRF token, changes
/// nothing, is no server error and reveals no password hash.
#[test]
fn a_viewer_changes_nothing() {
    let h = Harness::new();
    let viewer = h.login("viewer");
    let before = h.state();
    for_every_probe(|p| {
        if p.route() == LOGOUT {
            return Ok(());
        }
        let Some(req) = p.request(Some(&viewer), true) else {
            return Ok(());
        };
        let a = h.send(req);
        refused_cleanly(p, &a, &h, &before)
    });
    assert!(h.admin_password_is_unchanged());
}

/// The administrator's session without its CSRF token (what a foreign page in the
/// administrator's browser can send) gets no changing request through.
#[test]
fn an_administrator_session_without_the_csrf_token_changes_nothing() {
    let h = Harness::new();
    let admin = h.login("admin");
    let before = h.state();
    for_every_probe(|p| {
        if !p.mutating() || p.csrf.as_deref() == Some(admin.csrf.as_str()) {
            return Ok(());
        }
        let Some(req) = p.request(Some(&admin), false) else {
            return Ok(());
        };
        let a = h.send(req);
        refused_cleanly(p, &a, &h, &before)?;
        if p.route().starts_with("/api/") {
            prop_assert!(!a.status.is_success(), "{} for {p:?}", a.status);
        }
        Ok(())
    });
    assert!(h.admin_password_is_unchanged());
}

/// With the session and the token the administrator may change things, so only this is
/// checked: no input makes the server fail.
#[test]
fn no_input_of_an_administrator_is_a_server_error() {
    let h = Harness::new();
    let admin = h.login("admin");
    for_every_probe(|p| {
        // These end the session or the (mock) system the next request needs.
        if p.route() == LOGOUT || p.route().ends_with("/auth/password") {
            return Ok(());
        }
        let Some(req) = p.request(Some(&admin), true) else {
            return Ok(());
        };
        let a = h.send(req);
        prop_assert!(
            !a.status.is_server_error(),
            "{} for {p:?}: {}",
            a.status,
            String::from_utf8_lossy(&a.body)
        );
        Ok(())
    });
}
