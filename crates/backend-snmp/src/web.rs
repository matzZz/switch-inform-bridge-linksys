//! PoE power per port, load and temperature from the switch's web API.
//!
//! The LGS328MPC has no watts in SNMP; its own web page reads them from
//! `GET /api/ports/poe`, and the state of the switch itself from
//! `GET /api/system/utilization` and `GET /api/system/status`.
//! Only these requests and the login are ever sent.
//! Everything here is a bonus: a failure never affects the SNMP read.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde_json::Value;
use switch_inform_core::backend::{MemoryState, SystemState};
use switch_inform_core::SecretString;
use tracing::{info, warn};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Login + read, at most. Well inside the deadline of a whole switch read.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(12);
/// Load and temperature together, at most.
const SYSTEM_TIMEOUT: Duration = Duration::from_secs(6);
/// Pause after a failure.
const RETRY_AFTER: Duration = Duration::from_secs(300);
/// Log in again this long before a session ends.
const RENEW_BEFORE: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 256 * 1024;
/// A PoE+ port gives 30 W; anything far above is not a power reading.
const MAX_PORT_WATTS: f64 = 100.0;
/// 64 GiB: anything above is not the memory of a switch.
const MAX_MEMORY_KIB: u64 = 64 * 1024 * 1024;

#[derive(Debug, PartialEq)]
enum WebError {
    /// The switch refused the login or the user: do not try again.
    Refused(String),
    /// The session is no longer valid: log in again.
    Session,
    Other(String),
}

#[derive(Default)]
struct Session {
    token: Option<SecretString>,
    /// End of the session: the switch cuts the connection after it.
    renew_at: Option<Instant>,
    not_before: Option<Instant>,
    /// Refused once: no login until the bridge is restarted.
    disabled: bool,
    /// Last read worked (log changes only).
    ok: bool,
    system_ok: bool,
    system_not_before: Option<Instant>,
}

pub(crate) struct WebPoe {
    base: String,
    user: String,
    password: SecretString,
    client: reqwest::Client,
    session: tokio::sync::Mutex<Session>,
}

impl WebPoe {
    pub(crate) fn new(host: &str, user: String, password: SecretString) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            // One read a minute, and the switch closes idle connections.
            .pool_max_idle_per_host(0)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| e.without_url().to_string())?;
        Ok(Self {
            base: format!("http://{}", host.trim()),
            user,
            password,
            client,
            session: tokio::sync::Mutex::new(Session::default()),
        })
    }

    /// Milliwatts by port number; empty when not available right now.
    pub(crate) async fn read(&self) -> HashMap<u16, u32> {
        let mut s = self.session.lock().await;
        if s.disabled || s.not_before.is_some_and(|t| Instant::now() < t) {
            return HashMap::new();
        }
        let result = tokio::time::timeout(TOTAL_TIMEOUT, self.read_ports(&mut s))
            .await
            .unwrap_or_else(|_| Err(WebError::Other("timeout".into())));
        match result {
            Ok(ports) => {
                if !s.ok {
                    info!(ports = ports.len(), "PoE watts read from the web API");
                }
                s.ok = true;
                s.not_before = None;
                ports
            }
            Err(e) => {
                s.ok = false;
                s.token = None;
                match e {
                    WebError::Refused(why) => {
                        s.disabled = true;
                        warn!(reason = %why, "PoE watts: web login refused, not tried again until restart");
                    }
                    WebError::Session => {
                        s.not_before = Some(Instant::now() + RETRY_AFTER);
                        warn!("PoE watts: new web session not accepted, next try in 5 minutes");
                    }
                    WebError::Other(why) => {
                        s.not_before = Some(Instant::now() + RETRY_AFTER);
                        warn!(reason = %why, "PoE watts not readable, next try in 5 minutes");
                    }
                }
                HashMap::new()
            }
        }
    }

    /// Load and temperature. Call it after [`Self::read`]: it uses that
    /// session and never logs in, so it cannot disturb the watts.
    pub(crate) async fn read_system(&self) -> SystemState {
        let mut s = self.session.lock().await;
        if s.system_not_before.is_some_and(|t| Instant::now() < t) {
            return SystemState::default();
        }
        let Some(token) = &s.token else {
            return SystemState::default();
        };
        let mut state = SystemState::default();
        let mut failed = None;
        let both = async {
            match self.get("/api/system/utilization", token).await {
                Ok(v) => {
                    (state.cpu_permille, state.memory) = utilization(&v);
                    if state.cpu_permille.is_none() || state.memory.is_none() {
                        let v = v.to_string().chars().take(400).collect::<String>();
                        failed = Some(WebError::Other(format!("unexpected load answer: {v}")));
                    }
                }
                Err(e) => failed = Some(e),
            }
            match self.get("/api/system/status", token).await {
                Ok(v) => state.temperature_c = temperature(&v),
                Err(e) => failed = Some(e),
            }
        };
        if tokio::time::timeout(SYSTEM_TIMEOUT, both).await.is_err() {
            failed = Some(WebError::Other("timeout".into()));
        }
        let missing = state.cpu_permille.is_none()
            || state.memory.is_none()
            || state.temperature_c.is_none();
        if failed.is_some() || missing {
            s.system_ok = false;
            s.system_not_before = Some(Instant::now() + RETRY_AFTER);
            warn!(reason = ?failed, ?state, "switch load or temperature not readable, next try in 5 minutes");
        } else {
            if !s.system_ok {
                info!(?state, "switch load and temperature read from the web API");
            }
            s.system_ok = true;
            s.system_not_before = None;
        }
        state
    }

    async fn read_ports(&self, s: &mut Session) -> Result<HashMap<u16, u32>, WebError> {
        let live = s.renew_at.is_some_and(|t| Instant::now() < t);
        if let Some(token) = s.token.take().filter(|_| live) {
            // Any failure may be an ended session (the LGS328MPC cuts the
            // connection instead of answering 401): one new login decides.
            if let Ok(ports) = self.ports(&token).await {
                s.token = Some(token);
                return Ok(ports);
            }
        }
        let (token, lifetime) = self.login().await?;
        let ports = self.ports(&token).await?;
        s.renew_at = Some(Instant::now() + lifetime.saturating_sub(RENEW_BEFORE));
        s.token = Some(token);
        Ok(ports)
    }

    async fn login(&self) -> Result<(SecretString, Duration), WebError> {
        let body = serde_json::json!({"user": self.user, "password": self.password.expose()});
        let req = self
            .client
            .patch(format!("{}/api/system/login", self.base))
            .header("Content-Type", "text/plain;charset=UTF-8")
            .body(body.to_string());
        let (status, v) = send(req).await?;
        if matches!(status, 401 | 403) {
            return Err(WebError::Refused(format!("HTTP {status}")));
        }
        let lifetime = v["timeout"].as_u64().unwrap_or(0).min(3600);
        Ok((login_token(status, &v)?, Duration::from_secs(lifetime)))
    }

    async fn ports(&self, token: &SecretString) -> Result<HashMap<u16, u32>, WebError> {
        port_power(&self.get("/api/ports/poe", token).await?)
    }

    async fn get(&self, path: &str, token: &SecretString) -> Result<Value, WebError> {
        let req = self
            .client
            .get(format!("{}{path}", self.base))
            .bearer_auth(token.expose());
        let (status, v) = send(req).await?;
        match status {
            200 => Ok(v),
            401 | 403 => Err(WebError::Session),
            _ => Err(WebError::Other(format!("HTTP {status}"))),
        }
    }
}

/// Status and the content of the `restful_res` envelope (Null if there is none).
async fn send(req: reqwest::RequestBuilder) -> Result<(u16, Value), WebError> {
    let other = |e: reqwest::Error| WebError::Other(describe(e));
    let mut resp = req.send().await.map_err(other)?;
    let status = resp.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(other)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(WebError::Other("answer too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    let v = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|mut v| v.get_mut("restful_res").map(Value::take))
        .unwrap_or(Value::Null);
    Ok((status, v))
}

/// The error with its causes, without the URL.
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        text = format!("{text}: {c}");
        cause = c.source();
    }
    text
}

fn login_token(status: u16, v: &Value) -> Result<SecretString, WebError> {
    let Some(code) = v["errCode"].as_i64() else {
        return Err(WebError::Other(format!(
            "unexpected login answer (HTTP {status})"
        )));
    };
    if code != 0 {
        return Err(WebError::Refused(format!("errCode {code}")));
    }
    if v["forceChangePassword"].as_i64() == Some(1) {
        return Err(WebError::Refused(
            "the switch wants a new password for this user".into(),
        ));
    }
    match v["token"].as_str() {
        Some(t) if !t.is_empty() => Ok(SecretString::new(t.to_string())),
        _ => Err(WebError::Other("login answer without token".into())),
    }
}

fn port_power(v: &Value) -> Result<HashMap<u16, u32>, WebError> {
    let Some(rows) = v["portPoeConfs"].as_array() else {
        // HTTP 200 with an error code: treat it like an expired session.
        return Err(match v["errCode"].as_i64() {
            Some(c) if c != 0 => WebError::Session,
            _ => WebError::Other("unexpected PoE answer".into()),
        });
    };
    Ok(rows
        .iter()
        .filter_map(|r| {
            let port = u16::try_from(r["portNo"].as_u64()?).ok()?;
            Some((port, milliwatts(&r["powerDraw"])?))
        })
        .collect())
}

/// `"6.6"` (watts, text) to 6600. `None` for anything that is not a power.
fn milliwatts(v: &Value) -> Option<u32> {
    let w = decimal(v)?;
    (0.0..=MAX_PORT_WATTS)
        .contains(&w)
        .then(|| (w * 1000.0).round() as u32)
}

/// A number, or a number as text; the switch uses both.
fn decimal(v: &Value) -> Option<f64> {
    match v {
        Value::String(s) => s.trim().trim_end_matches('%').trim_end().parse().ok(),
        other => other.as_f64(),
    }
}

/// CPU load (100 % minus idle, as the switch's own page shows it) and memory.
fn utilization(v: &Value) -> (Option<u16>, Option<MemoryState>) {
    let v = &v["systemUtilization"];
    let cpu = decimal(&v["cpuUtil"]["idle"])
        .filter(|idle| (0.0..=100.0).contains(idle))
        .map(|idle| ((100.0 - idle) * 10.0).round() as u16);
    let mem = &v["memUtil"];
    let memory = match (mem["total"].as_u64(), mem["used"].as_u64()) {
        (Some(total_kib), Some(used_kib))
            if (1..=MAX_MEMORY_KIB).contains(&total_kib) && used_kib <= total_kib =>
        {
            // The LGS328MPC answers in MiB (493), its page's example in KiB
            // (491036). No switch has less than 16 MiB.
            let unit = if total_kib < 16 * 1024 { 1024 } else { 1 };
            Some(MemoryState {
                total_kib: total_kib * unit,
                used_kib: used_kib * unit,
            })
        }
        _ => None,
    };
    (cpu, memory)
}

/// Degrees Celsius. 0 is what the switch's page uses for "unknown".
fn temperature(v: &Value) -> Option<i16> {
    v["systemInfo"]["temperature"]
        .as_f64()
        .filter(|t| (1.0..=150.0).contains(t))
        .map(|t| t.round() as i16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// Serves `answers` in order and records "<method> <path> <token>".
    fn switch(answers: Vec<(u16, Value)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = l.local_addr().unwrap().to_string();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        std::thread::spawn(move || {
            for (status, v) in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let text = loop {
                    let n = s.read(&mut buf).unwrap();
                    raw.extend_from_slice(&buf[..n]);
                    let t = String::from_utf8_lossy(&raw).to_string();
                    if let Some((head, body)) = t.split_once("\r\n\r\n") {
                        let want = head
                            .lines()
                            .find_map(|l| l.to_lowercase().strip_prefix("content-length: ")?.parse().ok())
                            .unwrap_or(0usize);
                        if body.len() >= want || n == 0 {
                            break t;
                        }
                    }
                };
                let first = text.lines().next().unwrap().replace(" HTTP/1.1", "");
                let token = text
                    .lines()
                    .find_map(|l| l.split_once("Bearer ").map(|(_, t)| t.to_string()))
                    .unwrap_or_default();
                log2.lock().unwrap().push(format!("{first} {token}").trim().to_string());
                if status == 0 {
                    continue; // cut the connection, as the switch does
                }
                let body = v.to_string();
                write!(
                    s,
                    "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        (host, log)
    }

    fn web(host: &str) -> WebPoe {
        WebPoe::new(host, "reader".into(), SecretString::new("pw".into())).unwrap()
    }
    fn login(token: &str) -> (u16, Value) {
        (200, json!({"restful_res": {"token": token, "timeout": 300, "errCode": 0}}))
    }
    fn ports(watts: &str) -> (u16, Value) {
        (200, json!({"restful_res": {"errCode": 0, "portPoeConfs": [
            {"portNo": 7, "enable": true, "powerDraw": watts, "status": "Delivering"},
            {"portNo": 9, "enable": true, "powerDraw": "0.0", "status": "Searching"}]}}))
    }
    const LOGIN: &str = "PATCH /api/system/login";

    #[tokio::test]
    async fn one_login_serves_several_reads() {
        let (host, log) = switch(vec![login("a"), ports("6.0"), ports("6.6")]);
        let w = web(&host);
        assert_eq!(w.read().await, HashMap::from([(7, 6000), (9, 0)]));
        assert_eq!(w.read().await[&7], 6600);
        assert_eq!(
            *log.lock().unwrap(),
            [LOGIN, "GET /api/ports/poe a", "GET /api/ports/poe a"]
        );
    }

    #[tokio::test]
    async fn an_ended_session_logs_in_again() {
        for ended in [(0, json!(null)), (401, json!({}))] {
            let (host, log) =
                switch(vec![login("a"), ports("6.0"), ended, login("b"), ports("5.0")]);
            let w = web(&host);
            w.read().await;
            assert_eq!(w.read().await[&7], 5000);
            assert_eq!(log.lock().unwrap()[3..], [LOGIN, "GET /api/ports/poe b"]);
        }
    }

    #[tokio::test]
    async fn the_session_is_renewed_before_it_ends() {
        let (host, log) = switch(vec![login("a"), ports("6.0"), login("b"), ports("5.0")]);
        let w = web(&host);
        w.read().await;
        let left = w.session.lock().await.renew_at.unwrap() - Instant::now();
        assert!((265..=270).contains(&left.as_secs()), "{left:?}");
        w.session.lock().await.renew_at = Some(Instant::now());
        assert_eq!(w.read().await[&7], 5000);
        assert_eq!(log.lock().unwrap()[2..], [LOGIN, "GET /api/ports/poe b"]);
    }

    #[tokio::test]
    async fn a_refused_login_is_never_repeated() {
        let (host, log) = switch(vec![(200, json!({"restful_res": {"errCode": 5}})), login("a")]);
        let w = web(&host);
        for _ in 0..3 {
            assert!(w.read().await.is_empty());
        }
        assert_eq!(*log.lock().unwrap(), [LOGIN]);
        assert!(w.session.lock().await.disabled);
    }

    #[tokio::test]
    async fn failures_pause_instead_of_hammering() {
        for bad in [(0, json!(null)), (500, json!({})), (200, json!("x")), (401, json!({}))] {
            let (host, log) = switch(vec![login("a"), bad, login("b")]);
            let w = web(&host);
            for _ in 0..3 {
                assert!(w.read().await.is_empty());
            }
            assert_eq!(log.lock().unwrap().len(), 2);
            let s = w.session.lock().await;
            assert!(!s.disabled && s.not_before.is_some());
        }
    }

    fn load() -> (u16, Value) {
        (200, json!({"restful_res": {"systemUtilization": {
            "cpuUtil": {"usr": 2.79, "sys": 1.49, "idle": 95.72},
            "memUtil": {"total": 491036, "used": 231864}}}}))
    }
    fn status(t: i64) -> (u16, Value) {
        (200, json!({"restful_res": {"systemInfo": {"temperature": t}}}))
    }

    #[tokio::test]
    async fn load_and_temperature_use_the_session_of_the_watts() {
        let (host, log) = switch(vec![login("a"), ports("6.0"), load(), status(35)]);
        let w = web(&host);
        assert_eq!(w.read_system().await, SystemState::default());
        assert!(log.lock().unwrap().is_empty(), "never logs in by itself");
        w.read().await;
        let got = w.read_system().await;
        assert_eq!(got.cpu_permille, Some(43));
        assert_eq!(got.memory.unwrap().used_kib, 231864);
        assert_eq!(got.temperature_c, Some(35));
        assert_eq!(
            log.lock().unwrap()[2..],
            ["GET /api/system/utilization a", "GET /api/system/status a"]
        );
    }

    #[tokio::test]
    async fn a_refused_system_read_leaves_the_watts_alone() {
        let no = || (403, json!({}));
        let (host, log) = switch(vec![login("a"), ports("6.0"), no(), status(35), ports("6.6")]);
        let w = web(&host);
        w.read().await;
        assert_eq!(w.read_system().await.temperature_c, Some(35));
        assert_eq!(w.read().await[&7], 6600);
        assert_eq!(w.read_system().await, SystemState::default(), "pauses");
        assert_eq!(log.lock().unwrap().len(), 5);
    }

    #[test]
    fn implausible_system_values_are_dropped() {
        let bad = json!({"systemUtilization": {"cpuUtil": {"idle": 101}, "memUtil": {"total": 5, "used": 6}}});
        assert_eq!(utilization(&bad), (None, None));
        assert_eq!(utilization(&Value::Null), (None, None));
        let text = json!({"systemUtilization": {"cpuUtil": {"idle": "95.72"}, "memUtil": {"total": 493, "used": 222}}});
        let (cpu, mem) = utilization(&text);
        assert_eq!(cpu, Some(43));
        assert_eq!(mem.unwrap().total_kib, 493 * 1024);
        for t in [json!(0), json!(999), json!("x"), json!(null)] {
            assert_eq!(temperature(&json!({"systemInfo": {"temperature": t}})), None);
        }
    }

    #[test]
    fn power_values() {
        for (v, want) in [
            (json!("6.6"), Some(6600)),
            (json!("0.0"), Some(0)),
            (json!(9.3), Some(9300)),
            (json!("-1"), None),
            (json!("NaN"), None),
            (json!("410.0"), None),
            (json!(""), None),
            (json!(null), None),
        ] {
            assert_eq!(milliwatts(&v), want, "{v}");
        }
    }

    #[test]
    fn login_answers() {
        let t = |v| login_token(200, &v);
        assert_eq!(t(json!({"errCode": 0, "token": "x"})).unwrap().expose(), "x");
        assert!(matches!(t(json!({"errCode": 0, "token": "x", "forceChangePassword": 1})), Err(WebError::Refused(_))));
        assert!(matches!(t(json!({"errCode": 0})), Err(WebError::Other(_))));
        assert!(matches!(t(Value::Null), Err(WebError::Other(_))));
    }
}
