use crate::{
    config::EndpointConfig,
    obf,
    protocol::{
        AuthRequest, AuthResponse, BlobChunkRequest, CatalogResponse, ClientRoute,
        ClientUpdateRequest, ClientUpdateResponse, LogoutRequest, RememberLoginRequest,
        RunManifestDto, RunRequest, ScriptsRequest, ScriptsResponse,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{BufRead, BufReader, Read},
    sync::OnceLock,
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiError {
    Unauthorized,
    NotFound,
    Conflict,
    RateLimited,
    BadRequest,
    Network,
    InvalidResponse,
    InvalidEndpoint,
}

impl ApiError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::Unauthorized => "Sign in again or check your credentials",
            Self::NotFound => "Product unavailable",
            Self::Conflict => "Username already taken",
            Self::RateLimited => "Too many attempts. Try again in a minute.",
            Self::BadRequest => "Check your username and password",
            Self::Network => "Server unavailable or busy",
            Self::InvalidEndpoint => "Invalid server URL. Use HTTPS for remote servers.",
            Self::InvalidResponse => "Invalid response",
        }
    }
}

fn map_ureq(e: ureq::Error) -> ApiError {
    match e {
        ureq::Error::StatusCode(401 | 403) => ApiError::Unauthorized,
        ureq::Error::StatusCode(404) => ApiError::NotFound,
        ureq::Error::StatusCode(409) => ApiError::Conflict,
        ureq::Error::StatusCode(429) => ApiError::RateLimited,
        ureq::Error::StatusCode(400) => ApiError::BadRequest,
        _ => ApiError::Network,
    }
}

const PINNED_CA_PEM: &[u8] = include_bytes!("../certs/ca.pem");

fn tls_config() -> ureq::tls::TlsConfig {
    static TLS: OnceLock<ureq::tls::TlsConfig> = OnceLock::new();
    TLS.get_or_init(|| {
        let certs: Vec<_> = ureq::tls::parse_pem(PINNED_CA_PEM)
            .filter_map(|p| match p {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.to_owned()),
                _ => None,
            })
            .collect();
        let roots = if certs.is_empty() {
            ureq::tls::RootCerts::WebPki
        } else {
            ureq::tls::RootCerts::new_with_certs(&certs)
        };
        ureq::tls::TlsConfig::builder().root_certs(roots).build()
    })
    .clone()
}

fn shared_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .tls_config(tls_config())
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            .build()
            .into()
    })
}

#[derive(Clone, Debug)]
pub struct ApiClient {
    endpoint: EndpointConfig,
    user_agent: String,
    server_pubkey_hex: Option<String>,
}

impl ApiClient {
    pub fn new(endpoint: EndpointConfig, user_agent: String) -> Self {
        Self {
            endpoint,
            user_agent,
            server_pubkey_hex: std::env::var("LOADER_SERVER_PUBKEY")
                .ok()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
        }
    }

    pub fn with_server_pubkey(mut self, pubkey_hex: Option<String>) -> Self {
        self.server_pubkey_hex = pubkey_hex;
        self
    }

    /// Validates that a response carries a well-formed 64-byte Ed25519 hex signature header
    /// when a server public key is pinned.
    pub fn has_valid_sig_header(&self, sig_header: Option<&str>) -> bool {
        if self.server_pubkey_hex.is_none() {
            return true;
        }
        sig_header.is_some_and(|s| s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    pub fn from_env(user_agent: String) -> Self {
        Self::new(EndpointConfig::resolve(), user_agent)
    }

    pub fn endpoint(&self) -> &EndpointConfig {
        &self.endpoint
    }

    fn send_json(
        &self,
        op: &str,
        token: &str,
        body: String,
        timeout_secs: u64,
    ) -> Result<Vec<u8>, ApiError> {
        self.endpoint
            .validate()
            .map_err(|_| ApiError::InvalidEndpoint)?;
        let mut reply = shared_agent()
            .post(self.endpoint.api_url(op))
            .config()
            .timeout_global(Some(Duration::from_secs(timeout_secs)))
            .build()
            .header(&obf!("User-Agent"), &self.user_agent)
            .header(&obf!("Content-Type"), &obf!("application/json"))
            .header(
                &obf!("Authorization"),
                format!("{}{token}", obf!("Bearer ")),
            )
            .send(body)
            .map_err(map_ureq)?;
        if self.server_pubkey_hex.is_some() {
            let sig = reply
                .headers()
                .get(crate::RESPONSE_SIG_HEADER)
                .and_then(|v| v.to_str().ok());
            if !self.has_valid_sig_header(sig) {
                return Err(ApiError::InvalidResponse);
            }
        }
        reply
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| ApiError::Network)
    }

    pub fn call<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        route: ClientRoute,
        token: &str,
        req: &Req,
    ) -> Result<Resp, ApiError> {
        let body = serde_json::to_string(req).map_err(|_| ApiError::BadRequest)?;
        let bytes = self.send_json(&route.name(), token, body, 15)?;
        serde_json::from_slice(&bytes).map_err(|_| ApiError::InvalidResponse)
    }

    pub fn call_op<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        op: &str,
        token: &str,
        req: &Req,
    ) -> Result<Resp, ApiError> {
        let body = serde_json::to_string(req).map_err(|_| ApiError::BadRequest)?;
        let bytes = self.send_json(op, token, body, 15)?;
        serde_json::from_slice(&bytes).map_err(|_| ApiError::InvalidResponse)
    }

    pub fn post_bytes<Req: Serialize>(
        &self,
        route: ClientRoute,
        token: &str,
        req: &Req,
    ) -> Result<Vec<u8>, ApiError> {
        let body = serde_json::to_string(req).map_err(|_| ApiError::BadRequest)?;
        self.send_json(&route.name(), token, body, 45)
    }

    pub fn subscribe(&self, token: &str) -> Result<impl BufRead + use<>, ApiError> {
        self.endpoint
            .validate()
            .map_err(|_| ApiError::InvalidEndpoint)?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .tls_config(tls_config())
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_per_read(Some(Duration::from_secs(25)))
            .build()
            .into();
        let response = agent
            .post(self.endpoint.api_url(&ClientRoute::Subscribe.name()))
            .header(&obf!("User-Agent"), &self.user_agent)
            .header(&obf!("Content-Type"), &obf!("application/json"))
            .header(
                &obf!("Authorization"),
                format!("{}{token}", obf!("Bearer ")),
            )
            .send("{}")
            .map_err(map_ureq)?;
        Ok(BufReader::new(
            response.into_body().into_reader().take(1024 * 1024),
        ))
    }

    pub fn auth(&self, route: ClientRoute, req: &AuthRequest) -> Result<AuthResponse, ApiError> {
        self.call(route, "", req)
    }

    pub fn remember_login(&self, req: &RememberLoginRequest) -> Result<AuthResponse, ApiError> {
        self.call(ClientRoute::RememberLogin, "", req)
    }

    pub fn logout(&self, token: &str, req: &LogoutRequest) -> Result<(), ApiError> {
        let _: serde_json::Value = self.call(ClientRoute::Logout, token, req)?;
        Ok(())
    }

    pub fn catalog(&self, token: &str) -> Result<CatalogResponse, ApiError> {
        self.call(ClientRoute::Catalog, token, &serde_json::json!({}))
    }

    pub fn prepare_run(&self, token: &str, req: &RunRequest) -> Result<RunManifestDto, ApiError> {
        self.call(ClientRoute::Run, token, req)
    }

    pub fn scripts(&self, token: &str, req: &ScriptsRequest) -> Result<ScriptsResponse, ApiError> {
        self.call(ClientRoute::Scripts, token, req)
    }

    pub fn check_update(&self, platform: &str) -> Result<ClientUpdateResponse, ApiError> {
        self.call(
            ClientRoute::ClientUpdate,
            "",
            &ClientUpdateRequest {
                platform: platform.to_owned(),
            },
        )
    }

    pub fn stream_blob(
        &self,
        token: &str,
        id: &str,
        blob: &str,
        expected_size: u64,
        out: &mut impl std::io::Write,
    ) -> Result<u64, ApiError> {
        self.endpoint
            .validate()
            .map_err(|_| ApiError::InvalidEndpoint)?;
        if expected_size > crate::MAX_BLOB_SIZE {
            return Err(ApiError::InvalidResponse);
        }
        let body = serde_json::json!({ "id": id, "blob": blob }).to_string();
        let reply = shared_agent()
            .post(self.endpoint.api_url(&ClientRoute::BlobGet.name()))
            .config()
            .timeout_global(Some(Duration::from_secs(180)))
            .build()
            .header(&obf!("User-Agent"), &self.user_agent)
            .header(&obf!("Content-Type"), &obf!("application/json"))
            .header(
                &obf!("Authorization"),
                format!("{}{token}", obf!("Bearer ")),
            )
            .send(body)
            .map_err(map_ureq)?;
        let mut reader = reply.into_body().into_reader();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|_| ApiError::Network)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > crate::MAX_BLOB_SIZE {
                return Err(ApiError::InvalidResponse);
            }
            out.write_all(&buf[..n]).map_err(|_| ApiError::Network)?;
        }
        out.flush().map_err(|_| ApiError::Network)?;
        Ok(total)
    }

    pub fn download_stream(
        &self,
        url_path: &str,
        expected_size: u64,
        out: &mut impl std::io::Write,
        mut on_progress: impl FnMut(u64, u64),
    ) -> Result<(), ApiError> {
        self.endpoint
            .validate()
            .map_err(|_| ApiError::InvalidEndpoint)?;
        if !url_path.starts_with('/')
            || url_path.contains("..")
            || url_path.contains('\\')
            || url_path.contains("//")
            || url_path.contains('@')
            || url_path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ApiError::InvalidResponse);
        }
        let max_bytes = 64 * 1024 * 1024u64;
        if expected_size > max_bytes {
            return Err(ApiError::InvalidResponse);
        }
        let full_url = format!("{}{url_path}", self.endpoint.origin());
        let reply = shared_agent()
            .get(&full_url)
            .config()
            .timeout_global(Some(Duration::from_secs(120)))
            .build()
            .header(&obf!("User-Agent"), &self.user_agent)
            .call()
            .map_err(map_ureq)?;
        if reply.status() != 200 {
            return Err(ApiError::Network);
        }
        let mut reader = reply.into_body().into_reader();
        let mut buf = [0u8; 32 * 1024];
        let mut downloaded = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|_| ApiError::Network)?;
            if n == 0 {
                break;
            }
            downloaded += n as u64;
            if downloaded > max_bytes {
                return Err(ApiError::InvalidResponse);
            }
            out.write_all(&buf[..n]).map_err(|_| ApiError::Network)?;
            on_progress(downloaded, expected_size);
        }
        out.flush().map_err(|_| ApiError::Network)?;
        if expected_size > 0 && downloaded != expected_size {
            return Err(ApiError::InvalidResponse);
        }
        Ok(())
    }

    pub fn fetch_blob_chunk(
        &self,
        token: &str,
        req: &BlobChunkRequest,
    ) -> Result<Vec<u8>, ApiError> {
        self.post_bytes(ClientRoute::BlobGet, token, req)
    }
}
