include!(concat!(env!("OUT_DIR"), "/build_config.rs"));

pub const DEFAULT_PORT: u16 = 8787;
pub const TEST_PORT: u16 = 18787;
pub const MAX_BLOB_SIZE: u64 = 100 * 1024 * 1024;
pub const CHUNK_SIZE: usize = 1024 * 1024;
pub const MAX_CHUNK_BODY: usize = 2 * 1024 * 1024;
pub const MAX_TEXT_INLINE: u64 = 1024 * 1024;
pub const SESSION_TTL_SECS: u64 = 1800;
pub const REMEMBER_FORMAT_VERSION: u8 = 2;
pub const UPLOAD_RETENTION_SECS: u64 = 2 * 60 * 60;
pub const REMEMBER_TTL_SECS: u64 = 14 * 86400;

pub const SSE_SYNC_LINE: &str = "data: sync";
pub const SSE_SYNC_FRAME: &str = "data: sync\n\n";
pub const SSE_HEARTBEAT_FRAME: &str = ": heartbeat\n\n";
pub const RESPONSE_SIG_HEADER: &str = "x-loader-sig";

#[cfg(feature = "server")]
pub const MIME_JSON: &str = "application/json";
#[cfg(feature = "server")]
pub const MIME_BIN: &str = "application/octet-stream";
#[cfg(feature = "server")]
pub const MIME_SSE: &str = "text/event-stream";
#[cfg(feature = "server")]
pub const MIME_TEXT: &str = "text/plain";

#[derive(Clone, Debug)]
pub struct EndpointConfig {
    origin: String,
    port: u16,
}

impl EndpointConfig {
    /// Default base URL for the client/server. Override at runtime with `LOADER_URL`
    /// (for pointing at a remote VPS) or `LOADER_TEST_PORT=18787` in debug builds.
    pub fn resolve() -> Self {
        if let Ok(url) = std::env::var(crate::obf!("LOADER_URL")) {
            return Self::from_origin(url.trim());
        }
        if cfg!(debug_assertions)
            && std::env::var(crate::obf!("LOADER_TEST_PORT")).as_deref()
                == Ok(&crate::obf!("18787"))
        {
            let scheme_host = crate::obf!("http://127.0.0.1:");
            return Self {
                origin: format!("{scheme_host}{TEST_PORT}"),
                port: TEST_PORT,
            };
        }
        #[cfg(feature = "client")]
        {
            Self::from_origin(crate::obf::unseal_string(
                BUILD_SERVER_URL_ENC,
                BUILD_SERVER_URL_SEED,
            ))
        }
        #[cfg(not(feature = "client"))]
        {
            let port = std::env::var("LOADER_PORT")
                .ok()
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(DEFAULT_PORT);
            let scheme_host = crate::obf!("http://127.0.0.1:");
            Self {
                origin: format!("{scheme_host}{port}"),
                port,
            }
        }
    }

    pub fn from_origin(origin: impl Into<String>) -> Self {
        let origin = origin.into().trim_end_matches('/').to_owned();
        let port = parsed_port(&origin);
        Self { origin, port }
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn api_url(&self, op: &str) -> String {
        format!("{}{}{op}", self.origin, crate::obf!("/api/"))
    }

    #[cfg(feature = "server")]
    pub fn bind_host(&self, in_container: bool) -> &'static str {
        if in_container { "0.0.0.0" } else { "127.0.0.1" }
    }

    #[cfg(feature = "server")]
    pub fn host_allowed(&self, host: &str) -> bool {
        if host == format!("127.0.0.1:{}", self.port) || host == format!("localhost:{}", self.port)
        {
            return true;
        }
        if let Ok(extra) = std::env::var("LOADER_ALLOWED_HOSTS") {
            return extra
                .split(',')
                .map(str::trim)
                .any(|h| !h.is_empty() && h == host);
        }
        false
    }
}

fn parsed_port(origin: &str) -> u16 {
    url::Url::parse(origin)
        .ok()
        .and_then(|u| u.port_or_known_default())
        .unwrap_or(DEFAULT_PORT)
}
impl EndpointConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        let u = url::Url::parse(&self.origin).map_err(|_| "Invalid server URL")?;
        if !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || u.path() != "/"
        {
            return Err("Use a server origin without credentials, path, query or fragment");
        }
        let local = match u.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain("localhost")) => true,
            _ => false,
        };
        if u.scheme() != "https" && !(u.scheme() == "http" && local) {
            return Err("HTTPS is required for remote servers");
        }
        Ok(())
    }
}
