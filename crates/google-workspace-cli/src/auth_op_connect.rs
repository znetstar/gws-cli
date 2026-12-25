// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! 1Password Connect client for the 1Password auth backend.
//!
//! Used instead of the `op` CLI when both `OP_CONNECT_HOST` and
//! `OP_CONNECT_TOKEN` are set. Against a Connect server `op` can only read
//! items (`op item create`, `op item edit` and `op vault list` refuse to run),
//! so this talks to the REST API directly. That also means the `op` binary does
//! not need to be installed.
//!
//! API reference: <https://developer.1password.com/docs/connect/api-reference/>

use std::time::Duration;

use reqwest::{Method, StatusCode, Url};
use serde_json::{json, Value};

use crate::auth_op::{
    canonical_field_name, populated_fields, FieldKind, OpEntry, OpItemFields, OpRef,
};

pub const HOST_ENV: &str = "OP_CONNECT_HOST";
pub const TOKEN_ENV: &str = "OP_CONNECT_TOKEN";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest server-supplied error text we repeat back to the user.
const MAX_ERROR_CHARS: usize = 300;

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("Invalid 1Password Connect configuration: {0}")]
    Config(String),
    #[error("Could not reach 1Password Connect at {host}: {detail}. Check OP_CONNECT_HOST.")]
    Unreachable { host: String, detail: String },
    #[error("1Password Connect rejected OP_CONNECT_TOKEN (401): {0}")]
    Unauthorized(String),
    #[error("1Password Connect denied access (403): {0}")]
    Forbidden(String),
    #[error("1Password Connect: not found (404): {0}")]
    NotFound(String),
    /// The server does not accept writes at all, as opposed to denying this one.
    #[error("1Password Connect server does not accept writes (405): {0}")]
    WritesNotSupported(String),
    #[error("1Password Connect request failed ({status}): {message}")]
    Status { status: u16, message: String },
    #[error("{0}")]
    Lookup(String),
    #[error("Unexpected response from 1Password Connect: {0}")]
    Response(String),
}

/// Connection settings taken from `OP_CONNECT_HOST` / `OP_CONNECT_TOKEN`.
#[derive(Clone)]
pub struct ConnectConfig {
    base: Url,
    token: String,
}

// Hand-written so the token can never end up in logs or panic messages.
impl std::fmt::Debug for ConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectConfig")
            .field("host", &self.display_host())
            .field("token", &"<redacted>")
            .finish()
    }
}

impl ConnectConfig {
    /// Returns `None` unless both variables are set and non-blank, matching how
    /// `op` decides whether to use Connect.
    pub fn from_env() -> Result<Option<Self>, ConnectError> {
        Self::from_values(
            std::env::var(HOST_ENV).ok().as_deref(),
            std::env::var(TOKEN_ENV).ok().as_deref(),
        )
    }

    fn from_values(host: Option<&str>, token: Option<&str>) -> Result<Option<Self>, ConnectError> {
        let non_blank = |v: Option<&str>| {
            v.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let (Some(host), Some(token)) = (non_blank(host), non_blank(token)) else {
            return Ok(None);
        };

        // The value itself is left out of these messages: a host can carry
        // embedded credentials.
        let base = Url::parse(host.trim_end_matches('/'))
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
            .ok_or_else(|| {
                ConnectError::Config(format!(
                    "{HOST_ENV} must be a full URL starting with http:// or https:// \
                     (for example http://localhost:8080)"
                ))
            })?;
        Ok(Some(Self { base, token }))
    }

    /// Scheme, host and port only, so it is safe to print.
    pub fn display_host(&self) -> String {
        self.base.origin().ascii_serialization()
    }

    fn is_loopback(&self) -> bool {
        let host = self.base.host_str().unwrap_or_default();
        host.eq_ignore_ascii_case("localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    /// Build `<base>/v1/<segments…>`, percent-encoding each segment.
    fn endpoint(&self, segments: &[&str]) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("http(s) URLs always have path segments")
            .pop_if_empty()
            .push("v1")
            .extend(segments);
        url
    }
}

pub struct ConnectClient {
    config: ConnectConfig,
    http: reqwest::Client,
}

impl ConnectClient {
    pub fn new(config: ConnectConfig) -> Result<Self, ConnectError> {
        // Deliberately no overall timeout: an approval-gated proxy in front of
        // Connect may hold a request open while a human approves it, and `op`
        // waits indefinitely too. Redirects are off so the token only ever goes
        // to the configured host.
        let mut builder = reqwest::Client::builder()
            .user_agent(concat!("gws/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if config.is_loopback() {
            // Never hand a token meant for this machine to an HTTP proxy.
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| ConnectError::Config(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { config, http })
    }

    /// List the vaults this token can see.
    pub async fn list_vaults(&self) -> Result<Vec<OpEntry>, ConnectError> {
        self.get(self.config.endpoint(&["vaults"])).await
    }

    /// Fetch a full item as raw JSON. The shape matches `op item get --format json`.
    pub async fn get_item(&self, op_ref: &OpRef) -> Result<Value, ConnectError> {
        let vault_id = self.resolve_vault(op_ref).await?;
        self.find_item(&vault_id, &op_ref.item)
            .await?
            .ok_or_else(|| {
                ConnectError::Lookup(format!(
                    "1Password item '{}' not found through Connect. Check OP_ITEM/OP_VAULT.",
                    op_ref.item
                ))
            })
    }

    /// Create the item, or update it when it exists and `overwrite` is set.
    /// Returns the item's title for display.
    pub async fn put_item(
        &self,
        op_ref: &OpRef,
        fields: &OpItemFields,
        overwrite: bool,
    ) -> Result<String, ConnectError> {
        if populated_fields(fields).is_empty() {
            return Err(ConnectError::Lookup(
                "No fields to write — refusing to create an empty 1Password item.".to_string(),
            ));
        }

        let vault_id = self.resolve_vault(op_ref).await?;
        let existing = self.find_item(&vault_id, &op_ref.item).await?;

        // Writes are never retried: repeating a create could leave duplicates.
        let saved = match existing {
            Some(_) if !overwrite => {
                return Err(ConnectError::Lookup(format!(
                    "1Password item '{}' already exists. Pass --force to overwrite.",
                    op_ref.item
                )));
            }
            Some(item) => {
                let id = item.get("id").and_then(Value::as_str).ok_or_else(|| {
                    ConnectError::Response("the existing item has no id".to_string())
                })?;
                let url = self.config.endpoint(&["vaults", &vault_id, "items", id]);
                let patch = update_patch(&item, fields);
                self.write(Method::PATCH, url, &patch).await?
            }
            None => {
                let url = self.config.endpoint(&["vaults", &vault_id, "items"]);
                let body = new_item_body(&vault_id, &op_ref.item, fields);
                self.write(Method::POST, url, &body).await?
            }
        };
        Ok(saved
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(&op_ref.item)
            .to_string())
    }

    async fn resolve_vault(&self, op_ref: &OpRef) -> Result<String, ConnectError> {
        let wanted = op_ref.vault.as_deref().ok_or_else(|| {
            ConnectError::Lookup("1Password Connect needs a vault. Set OP_VAULT.".to_string())
        })?;
        let vaults = self.list_vaults().await?;
        pick_entry(&vaults, wanted, "vault")?
            .map(|v| v.id.clone())
            .ok_or_else(|| {
                ConnectError::Lookup(format!(
                    "1Password vault '{wanted}' not found through Connect. Check \
                     GOOGLE_WORKSPACE_CLI_OP_VAULT or the vault embedded in the op:// reference, \
                     and that OP_CONNECT_TOKEN has access to it."
                ))
            })
    }

    /// Find an item by id or title, returning the full item.
    async fn find_item(&self, vault_id: &str, item: &str) -> Result<Option<Value>, ConnectError> {
        if looks_like_id(item) {
            match self.item_by_id(vault_id, item).await {
                Ok(found) => return Ok(Some(found)),
                // Not an id after all; it may still be a title.
                Err(ConnectError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }

        let mut url = self.config.endpoint(&["vaults", vault_id, "items"]);
        // The filter only narrows the list; `pick_entry` decides the match. A
        // title that would need escaping inside the filter is matched locally.
        if !item.contains(['"', '\\']) {
            url.query_pairs_mut()
                .append_pair("filter", &format!("title eq \"{item}\""));
        }
        let mut entries: Vec<OpEntry> = self.get(url).await?;
        entries.retain(OpEntry::is_active);

        match pick_entry(&entries, item, "item")? {
            Some(entry) => Ok(Some(self.item_by_id(vault_id, &entry.id).await?)),
            None => Ok(None),
        }
    }

    async fn item_by_id(&self, vault_id: &str, item_id: &str) -> Result<Value, ConnectError> {
        self.get(
            self.config
                .endpoint(&["vaults", vault_id, "items", item_id]),
        )
        .await
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, url: Url) -> Result<T, ConnectError> {
        let body = self.send(self.http.get(url)).await?;
        // serde's message can quote the offending value, so keep it out of the error.
        serde_json::from_value(body)
            .map_err(|_| ConnectError::Response("the JSON had an unexpected shape".to_string()))
    }

    async fn write(&self, method: Method, url: Url, body: &Value) -> Result<Value, ConnectError> {
        self.send(self.http.request(method, url).json(body))
            .await
            .map_err(|e| match e {
                ConnectError::Status {
                    status: 405,
                    message,
                } => ConnectError::WritesNotSupported(message),
                other => other,
            })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value, ConnectError> {
        let response = request
            .bearer_auth(&self.config.token)
            .send()
            .await
            .map_err(|e| self.unreachable(e))?;
        let status = response.status();
        let body = response.text().await.map_err(|e| self.unreachable(e))?;

        if status.is_success() {
            return serde_json::from_str(&body)
                .map_err(|_| ConnectError::Response("the body was not valid JSON".to_string()));
        }
        let message = self.error_message(status, &body);
        Err(match status {
            StatusCode::UNAUTHORIZED => ConnectError::Unauthorized(message),
            StatusCode::FORBIDDEN => ConnectError::Forbidden(message),
            StatusCode::NOT_FOUND => ConnectError::NotFound(message),
            _ => ConnectError::Status {
                status: status.as_u16(),
                message,
            },
        })
    }

    fn unreachable(&self, e: reqwest::Error) -> ConnectError {
        use std::error::Error;
        // reqwest's own message is generic; the cause ("connection refused") is
        // the useful part.
        let e = e.without_url();
        let mut detail = e.to_string();
        let mut source = e.source();
        while let Some(cause) = source {
            detail = cause.to_string();
            source = cause.source();
        }
        ConnectError::Unreachable {
            host: self.config.display_host(),
            detail,
        }
    }

    /// Pull the server's explanation out of an error body, made safe to print.
    fn error_message(&self, status: StatusCode, body: &str) -> String {
        let text = serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|v| v.get("message")?.as_str().map(str::to_string))
            .unwrap_or_else(|| body.to_string())
            .replace(&self.config.token, "<redacted>");
        let text = crate::output::sanitize_for_terminal(text.trim());
        if text.is_empty() {
            return status
                .canonical_reason()
                .unwrap_or("no details given")
                .to_string();
        }
        text.chars().take(MAX_ERROR_CHARS).collect()
    }
}

/// 1Password ids are 26 lowercase letters and digits.
fn looks_like_id(s: &str) -> bool {
    s.len() == 26
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Match `wanted` against ids, then exact names, then names ignoring case.
/// Two entries sharing a name is an error rather than a guess.
fn pick_entry<'a>(
    entries: &'a [OpEntry],
    wanted: &str,
    kind: &str,
) -> Result<Option<&'a OpEntry>, ConnectError> {
    if let Some(entry) = entries.iter().find(|e| e.id == wanted) {
        return Ok(Some(entry));
    }
    let mut matches: Vec<&OpEntry> = entries
        .iter()
        .filter(|e| e.display_name() == wanted)
        .collect();
    if matches.is_empty() {
        let lc = wanted.to_lowercase();
        matches = entries
            .iter()
            .filter(|e| e.display_name().to_lowercase() == lc)
            .collect();
    }
    match matches.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => Err(ConnectError::Lookup(format!(
            "{} 1Password {kind}s are named '{wanted}'. Use the {kind} id instead: {}",
            many.len(),
            many.iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn field_type(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::Text => "STRING",
        FieldKind::Concealed => "CONCEALED",
    }
}

fn new_item_body(vault_id: &str, title: &str, fields: &OpItemFields) -> Value {
    let fields: Vec<Value> = populated_fields(fields)
        .into_iter()
        .map(|(name, kind, value)| {
            json!({"id": name, "label": name, "type": field_type(kind), "value": value})
        })
        .collect();
    json!({
        "title": title,
        "vault": {"id": vault_id},
        "category": "API_CREDENTIAL",
        "fields": fields,
    })
}

/// Build a JSON Patch that touches only the populated fields. Everything else on
/// the item (including a stored `project_id` we have no new value for) is kept.
fn update_patch(item: &Value, fields: &OpItemFields) -> Value {
    let existing = item
        .get("fields")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let ops: Vec<Value> = populated_fields(fields)
        .into_iter()
        .map(
            |(name, kind, value)| match existing_field_id(existing, name) {
                // `add` on a member replaces it if present, so this also covers a
                // field that exists without a value.
                Some(id) => json!({
                    "op": "add",
                    "path": format!("/fields/{}/value", escape_pointer(id)),
                    "value": value,
                }),
                None => json!({
                    "op": "add",
                    "path": "/fields",
                    "value": {"label": name, "type": field_type(kind), "value": value},
                }),
            },
        )
        .collect();
    Value::Array(ops)
}

/// Id of the field that a later read would use for `name`: reads take the last
/// matching field with a value, so that is the one to update.
fn existing_field_id<'a>(existing: &'a [Value], name: &str) -> Option<&'a str> {
    let text = |f: &'a Value, key: &str| f.get(key).and_then(Value::as_str);
    let candidates: Vec<&Value> = existing
        .iter()
        .filter(|f| canonical_field_name(text(f, "label"), text(f, "id")) == Some(name))
        .collect();
    candidates
        .iter()
        .rev()
        .find(|f| text(f, "value").is_some_and(|v| !v.is_empty()))
        .or(candidates.last())
        .and_then(|f| text(f, "id"))
}

/// Escape a JSON Pointer (RFC 6901) reference token.
fn escape_pointer(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

// ── Test support ──────────────────────────────────────────────────────

/// A tiny in-process Connect server for tests.
#[cfg(test)]
pub(crate) mod mock {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Debug, Clone)]
    pub struct Request {
        pub method: String,
        /// Path and query, still percent-encoded.
        pub target: String,
        pub authorization: String,
        pub body: Value,
    }

    pub struct MockConnect {
        pub host: String,
        requests: Arc<Mutex<Vec<Request>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockConnect {
        pub async fn start<F>(respond: F) -> Self
        where
            F: Fn(&Request) -> (u16, String) + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&requests);
            let task = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let request = read_request(&mut stream).await;
                    let (status, body) = respond(&request);
                    recorded.lock().unwrap().push(request);
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
            Self {
                host,
                requests,
                task,
            }
        }

        pub fn requests(&self) -> Vec<Request> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for MockConnect {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn read_request(stream: &mut tokio::net::TcpStream) -> Request {
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            raw.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&raw).into_owned();
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                assert!(n > 0, "connection closed before the headers ended");
                continue;
            };
            let header = |name: &str| {
                head.lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default()
            };
            let expected: usize = header("content-length").parse().unwrap_or(0);
            if body.len() < expected {
                assert!(n > 0, "connection closed before the body ended");
                continue;
            }
            let mut request_line = head.lines().next().unwrap_or("").split_whitespace();
            return Request {
                method: request_line.next().unwrap_or("").to_string(),
                target: request_line.next().unwrap_or("").to_string(),
                authorization: header("authorization"),
                body: serde_json::from_str(body).unwrap_or(Value::Null),
            };
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::mock::{MockConnect, Request};
    use super::*;

    const TOKEN: &str = "connect-token-value";
    const VAULT_ID: &str = "ytrfte14kw1uex5txaore1emkz";
    const ITEM_ID: &str = "2fcbqwe9ndg175zg2dzwftvkpa";

    fn vaults() -> String {
        json!([
            {"id": VAULT_ID, "name": "LLC"},
            {"id": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "Personal"},
            {"id": "bbbbbbbbbbbbbbbbbbbbbbbbbb", "name": "Personal"},
        ])
        .to_string()
    }

    fn full_item() -> Value {
        json!({
            "id": ITEM_ID,
            "title": "GWS CLI",
            "vault": {"id": VAULT_ID},
            "category": "API_CREDENTIAL",
            "fields": [
                {"id": "f-cid", "type": "STRING", "label": "client_id", "value": "cid"},
                {"id": "f-sec", "type": "CONCEALED", "label": "client_secret", "value": "sec"},
                {"id": "f/rt", "type": "CONCEALED", "label": "refresh_token", "value": "old-rt"},
                {"id": "f-pid", "type": "STRING", "label": "project_id", "value": "stored-project"},
            ],
        })
    }

    /// A server with one item, which accepts writes and echoes the item back.
    fn standard(req: &Request) -> (u16, String) {
        let items = format!("/v1/vaults/{VAULT_ID}/items");
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/v1/vaults") => (200, vaults()),
            ("GET" | "PATCH", t) if t == format!("{items}/{ITEM_ID}") => {
                (200, full_item().to_string())
            }
            ("GET", t) if t.starts_with(&format!("{items}?filter=")) && t.contains("GWS") => (
                200,
                json!([{"id": ITEM_ID, "title": "GWS CLI"}]).to_string(),
            ),
            ("GET", t) if t.starts_with(&format!("{items}?filter=")) => (200, "[]".to_string()),
            ("POST", t) if t == items => (200, req.body.to_string()),
            _ => (404, json!({"status": 404, "message": "nope"}).to_string()),
        }
    }

    fn client(server: &MockConnect) -> ConnectClient {
        let config = ConnectConfig::from_values(Some(&server.host), Some(TOKEN))
            .unwrap()
            .unwrap();
        ConnectClient::new(config).unwrap()
    }

    fn op_ref(item: &str) -> OpRef {
        OpRef::parse(item, Some("LLC")).unwrap()
    }

    fn login_fields() -> OpItemFields {
        OpItemFields {
            client_id: Some("cid".into()),
            client_secret: Some("sec".into()),
            refresh_token: Some("new-rt".into()),
            project_id: Some(String::new()),
            ..Default::default()
        }
    }

    #[test]
    fn config_requires_both_values() {
        let host = Some("http://localhost:8080");
        for (h, t) in [
            (None, None),
            (host, None),
            (None, Some(TOKEN)),
            (host, Some("  ")),
            (Some(""), Some(TOKEN)),
        ] {
            assert!(ConnectConfig::from_values(h, t).unwrap().is_none());
        }
        assert!(ConnectConfig::from_values(host, Some(TOKEN))
            .unwrap()
            .is_some());
    }

    #[test]
    fn config_rejects_host_without_http_scheme() {
        for host in ["localhost:8080", "127.0.0.1:8080", "ftp://x", "connect"] {
            let err = ConnectConfig::from_values(Some(host), Some(TOKEN)).unwrap_err();
            assert!(err.to_string().contains("http://"), "{err}");
        }
    }

    #[test]
    fn config_builds_endpoints_with_or_without_trailing_slash() {
        for host in ["http://h:8080", "http://h:8080/", "http://h:8080//"] {
            let c = ConnectConfig::from_values(Some(host), Some(TOKEN))
                .unwrap()
                .unwrap();
            assert_eq!(c.endpoint(&["vaults"]).as_str(), "http://h:8080/v1/vaults");
        }
        let nested = ConnectConfig::from_values(Some("https://h/connect/"), Some(TOKEN))
            .unwrap()
            .unwrap();
        assert_eq!(
            nested.endpoint(&["vaults", "a/../b?c"]).as_str(),
            "https://h/connect/v1/vaults/a%2F..%2Fb%3Fc"
        );
    }

    #[test]
    fn config_debug_and_display_hide_secrets() {
        let c = ConnectConfig::from_values(Some("http://user:pw@h:8080/x"), Some(TOKEN))
            .unwrap()
            .unwrap();
        assert_eq!(c.display_host(), "http://h:8080");
        let debug = format!("{c:?}");
        assert!(
            !debug.contains(TOKEN) && !debug.contains("user:pw"),
            "{debug}"
        );
    }

    #[test]
    fn config_detects_loopback() {
        let loopback = |h: &str| {
            ConnectConfig::from_values(Some(h), Some(TOKEN))
                .unwrap()
                .unwrap()
                .is_loopback()
        };
        assert!(loopback("http://localhost:1"));
        assert!(loopback("http://127.0.0.1:1"));
        assert!(loopback("http://[::1]:1"));
        assert!(!loopback("https://connect.example.com"));
        assert!(!loopback("http://10.0.0.5:8080"));
    }

    #[tokio::test]
    async fn get_item_by_id_sends_token() {
        let server = MockConnect::start(standard).await;
        let item = client(&server).get_item(&op_ref(ITEM_ID)).await.unwrap();
        assert_eq!(item["title"], "GWS CLI");

        let requests = server.requests();
        assert_eq!(requests.len(), 2, "vault list, then the item: {requests:?}");
        assert!(requests
            .iter()
            .all(|r| r.authorization == format!("Bearer {TOKEN}")));
    }

    #[tokio::test]
    async fn get_item_by_title_uses_filter() {
        let server = MockConnect::start(standard).await;
        let item = client(&server).get_item(&op_ref("GWS CLI")).await.unwrap();
        assert_eq!(item["id"], ITEM_ID);
        assert!(server.requests()[1].target.contains("filter=title+eq+"));
    }

    #[tokio::test]
    async fn get_item_falls_back_to_title_when_id_is_unknown() {
        let title = "abcdefghijklmnopqrstuvwxyz";
        let server = MockConnect::start(move |req| match req.target.as_str() {
            "/v1/vaults" => (200, vaults()),
            t if t.contains("filter=") => {
                (200, json!([{"id": ITEM_ID, "title": title}]).to_string())
            }
            t if t.ends_with(ITEM_ID) => (200, full_item().to_string()),
            _ => (404, json!({"message": "item not found"}).to_string()),
        })
        .await;
        let item = client(&server).get_item(&op_ref(title)).await.unwrap();
        assert_eq!(item["id"], ITEM_ID);
    }

    #[tokio::test]
    async fn get_item_with_quotes_in_title_is_matched_locally() {
        let server = MockConnect::start(|req| match req.target.as_str() {
            "/v1/vaults" => (200, vaults()),
            t if t.ends_with("/items") => (
                200,
                json!([{"id": "other", "title": "x"}, {"id": ITEM_ID, "title": "a \"b\""}])
                    .to_string(),
            ),
            t if t.ends_with(ITEM_ID) => (200, full_item().to_string()),
            _ => (500, String::new()),
        })
        .await;
        let item = client(&server).get_item(&op_ref("a \"b\"")).await.unwrap();
        assert_eq!(item["id"], ITEM_ID);
    }

    #[tokio::test]
    async fn get_item_rejects_duplicate_titles_but_ignores_archived() {
        let respond = |second_state: Option<&'static str>| {
            move |req: &Request| match req.target.as_str() {
                "/v1/vaults" => (200, vaults()),
                t if t.contains("filter=") => (
                    200,
                    json!([
                        {"id": ITEM_ID, "title": "dup"},
                        {"id": "second", "title": "dup", "state": second_state},
                    ])
                    .to_string(),
                ),
                _ => (200, full_item().to_string()),
            }
        };
        let server = MockConnect::start(respond(None)).await;
        let err = client(&server).get_item(&op_ref("dup")).await.unwrap_err();
        assert!(err.to_string().contains("item id instead"), "{err}");

        let server = MockConnect::start(respond(Some("ARCHIVED"))).await;
        assert!(client(&server).get_item(&op_ref("dup")).await.is_ok());
    }

    #[tokio::test]
    async fn missing_or_ambiguous_vault_and_missing_item_are_explained() {
        let server = MockConnect::start(standard).await;
        let c = client(&server);
        for (reference, expected) in [
            ("op://Nope/x", "vault 'Nope' not found"),
            ("op://Personal/x", "vault id instead"),
            ("op://LLC/missing", "item 'missing' not found"),
        ] {
            let r = OpRef::parse(reference, None).unwrap();
            let err = c.get_item(&r).await.unwrap_err().to_string();
            assert!(err.contains(expected), "{err}");
        }
        let no_vault = OpRef {
            vault: None,
            item: "x".into(),
        };
        assert!(c.get_item(&no_vault).await.is_err());
    }

    #[tokio::test]
    async fn vault_matches_by_id_or_case_insensitive_name() {
        let server = MockConnect::start(standard).await;
        let c = client(&server);
        for vault in [VAULT_ID, "llc"] {
            let r = OpRef::parse(ITEM_ID, Some(vault)).unwrap();
            assert!(c.get_item(&r).await.is_ok(), "vault {vault}");
        }
    }

    #[tokio::test]
    async fn put_item_creates_when_missing() {
        let server = MockConnect::start(standard).await;
        let title = client(&server)
            .put_item(&op_ref("brand-new"), &login_fields(), false)
            .await
            .unwrap();
        assert_eq!(title, "brand-new");

        let post = server.requests().pop().unwrap();
        assert_eq!(post.method, "POST");
        assert_eq!(post.body["category"], "API_CREDENTIAL");
        assert_eq!(post.body["vault"]["id"], VAULT_ID);
        let fields = post.body["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 3, "blank project_id is left out: {fields:?}");
        assert!(fields.contains(&json!({
            "id": "refresh_token", "label": "refresh_token",
            "type": "CONCEALED", "value": "new-rt",
        })));
    }

    #[tokio::test]
    async fn put_item_refuses_to_overwrite_without_force() {
        let server = MockConnect::start(standard).await;
        let err = client(&server)
            .put_item(&op_ref("GWS CLI"), &login_fields(), false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--force"), "{err}");
        assert!(server.requests().iter().all(|r| r.method == "GET"));
    }

    #[tokio::test]
    async fn put_item_update_patches_only_populated_fields() {
        let server = MockConnect::start(standard).await;
        let mut fields = login_fields();
        fields.account = Some("a@example.com".into());
        client(&server)
            .put_item(&op_ref("GWS CLI"), &fields, true)
            .await
            .unwrap();

        let patch = server.requests().pop().unwrap();
        assert_eq!(patch.method, "PATCH");
        assert_eq!(
            patch.body,
            json!([
                {"op": "add", "path": "/fields/f-cid/value", "value": "cid"},
                {"op": "add", "path": "/fields/f-sec/value", "value": "sec"},
                {"op": "add", "path": "/fields/f~1rt/value", "value": "new-rt"},
                {"op": "add", "path": "/fields",
                 "value": {"label": "account", "type": "STRING", "value": "a@example.com"}},
            ]),
            "the stored project_id must not be touched"
        );
    }

    #[tokio::test]
    async fn put_item_rejects_empty_fields() {
        let server = MockConnect::start(standard).await;
        let result = client(&server)
            .put_item(&op_ref("x"), &OpItemFields::default(), true)
            .await;
        assert!(result.is_err());
        assert!(server.requests().is_empty());
    }

    #[test]
    fn existing_field_id_matches_the_field_a_read_would_use() {
        let fields = [
            json!({"id": "a", "label": "client_id", "value": "one"}),
            json!({"id": "b", "label": "ClientID", "value": "two"}),
            json!({"id": "c", "label": "client_id"}),
            json!({"id": "d", "label": "account"}),
        ];
        assert_eq!(existing_field_id(&fields, "client_id"), Some("b"));
        assert_eq!(existing_field_id(&fields, "account"), Some("d"));
        assert_eq!(existing_field_id(&fields, "project_id"), None);
    }

    #[tokio::test]
    async fn http_errors_are_classified_without_leaking_the_token() {
        for (status, expected) in [
            (401, "rejected OP_CONNECT_TOKEN"),
            (403, "denied access"),
            (404, "not found"),
            (405, "failed (405)"),
            (500, "failed (500)"),
        ] {
            let server = MockConnect::start(move |_| {
                let message = format!("server says no to {TOKEN}\u{1b}[31m");
                (status, json!({ "message": message }).to_string())
            })
            .await;
            let err = client(&server).list_vaults().await.unwrap_err();
            let text = format!("{err} {err:?}");
            assert!(text.contains(expected), "{text}");
            assert!(text.contains("server says no"), "{text}");
            assert!(!text.contains(TOKEN), "{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
        }
    }

    #[tokio::test]
    async fn unusable_bodies_are_reported() {
        let server = MockConnect::start(|_| (502, String::new())).await;
        let err = client(&server).list_vaults().await.unwrap_err();
        assert!(err.to_string().contains("Bad Gateway"), "{err}");

        for body in ["<html>", r#"{"not":"a list"}"#] {
            let server = MockConnect::start(move |_| (200, body.to_string())).await;
            let err = client(&server).list_vaults().await.unwrap_err();
            assert!(matches!(err, ConnectError::Response(_)), "{err}");
        }
    }

    #[tokio::test]
    async fn unreachable_server_names_the_host() {
        // Bind and drop a listener so the port is known to be closed.
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let config = ConnectConfig::from_values(Some(&format!("http://{addr}")), Some(TOKEN))
            .unwrap()
            .unwrap();
        let err = ConnectClient::new(config)
            .unwrap()
            .list_vaults()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains(&addr.to_string()), "{err}");
        assert!(err.contains("OP_CONNECT_HOST"), "{err}");
    }
}
