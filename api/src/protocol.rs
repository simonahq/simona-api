use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientRoute {
    Login,
    Register,
    RememberLogin,
    Logout,
    Catalog,
    Run,
    Scripts,
    BlobGet,
    Subscribe,
    ClientUpdate,
}

impl ClientRoute {
    pub fn name(self) -> String {
        match self {
            Self::Login => crate::obf!("login"),
            Self::Register => crate::obf!("register"),
            Self::RememberLogin => crate::obf!("remember_login"),
            Self::Logout => crate::obf!("logout"),
            Self::Catalog => crate::obf!("catalog"),
            Self::Run => crate::obf!("run"),
            Self::Scripts => crate::obf!("scripts"),
            Self::BlobGet => crate::obf!("blob_get"),
            Self::Subscribe => crate::obf!("subscribe"),
            Self::ClientUpdate => crate::obf!("client_update"),
        }
    }

    #[cfg(feature = "server")]
    pub fn from_op(op: &str) -> Option<Self> {
        match op {
            "login" => Some(Self::Login),
            "register" => Some(Self::Register),
            "remember_login" => Some(Self::RememberLogin),
            "logout" => Some(Self::Logout),
            "catalog" => Some(Self::Catalog),
            "run" => Some(Self::Run),
            "scripts" => Some(Self::Scripts),
            "blob_get" => Some(Self::BlobGet),
            "subscribe" => Some(Self::Subscribe),
            "client_update" => Some(Self::ClientUpdate),
            _ => None,
        }
    }
}

#[cfg(feature = "server")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminRoute {
    Panel,
    Save,
    Workspace,
    Discard,
    Release,
    UploadInit,
    UploadChunk,
    UploadFinish,
    BlobText,
    Logs,
    Users,
    Unit,
    Grant,
    Ban,
    ResetPassword,
    ResetHwid,
    DeleteUser,
    Invites,
    InviteCreate,
    InviteRevoke,
    Publish,
    Remove,
    ClientReleases,
    ClientRelease,
}

#[cfg(feature = "server")]
impl AdminRoute {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Save => "save",
            Self::Workspace => "workspace",
            Self::Discard => "discard",
            Self::Release => "release",
            Self::UploadInit => "upload_init",
            Self::UploadChunk => "upload_chunk",
            Self::UploadFinish => "upload_finish",
            Self::BlobText => "blob_text",
            Self::Logs => "logs",
            Self::Users => "users",
            Self::Unit => "unit",
            Self::Grant => "grant",
            Self::Ban => "ban",
            Self::ResetPassword => "reset_password",
            Self::ResetHwid => "reset_hwid",
            Self::DeleteUser => "delete_user",
            Self::Invites => "invites",
            Self::InviteCreate => "invite_create",
            Self::InviteRevoke => "invite_revoke",
            Self::Publish => "publish",
            Self::Remove => "remove",
            Self::ClientReleases => "client_releases",
            Self::ClientRelease => "client_release",
        }
    }

    pub fn from_op(op: &str) -> Option<Self> {
        match op {
            "panel" => Some(Self::Panel),
            "save" => Some(Self::Save),
            "workspace" => Some(Self::Workspace),
            "discard" => Some(Self::Discard),
            "release" => Some(Self::Release),
            "upload_init" => Some(Self::UploadInit),
            "upload_chunk" => Some(Self::UploadChunk),
            "upload_finish" => Some(Self::UploadFinish),
            "blob_text" => Some(Self::BlobText),
            "logs" => Some(Self::Logs),
            "users" => Some(Self::Users),
            "unit" => Some(Self::Unit),
            "grant" => Some(Self::Grant),
            "ban" => Some(Self::Ban),
            "reset_password" => Some(Self::ResetPassword),
            "reset_hwid" => Some(Self::ResetHwid),
            "delete_user" => Some(Self::DeleteUser),
            "invites" => Some(Self::Invites),
            "invite_create" => Some(Self::InviteCreate),
            "invite_revoke" => Some(Self::InviteRevoke),
            "publish" => Some(Self::Publish),
            "remove" => Some(Self::Remove),
            "client_releases" => Some(Self::ClientReleases),
            "client_release" => Some(Self::ClientRelease),
            _ => None,
        }
    }
}

#[cfg(feature = "server")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Client(ClientRoute),
    Admin(AdminRoute),
}

#[cfg(feature = "server")]
impl Route {
    pub fn from_op(op: &str) -> Option<Self> {
        if let Some(c) = ClientRoute::from_op(op) {
            return Some(Self::Client(c));
        }
        AdminRoute::from_op(op).map(Self::Admin)
    }
}

fn default_kind() -> String {
    "exec".to_owned()
}

fn default_cleanup() -> String {
    "after_exit".to_owned()
}

fn default_memexec() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unit {
    #[serde(default = "default_kind")]
    pub kind: String,
    pub entry: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default = "default_cleanup")]
    pub cleanup: String,
    #[serde(default = "default_memexec", skip_serializing_if = "is_memexec")]
    pub memexec: bool,
}

fn is_memexec(value: &bool) -> bool {
    *value
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRequest {
    #[serde(default)]
    pub remember_format: u8,
    pub nick: String,
    pub password: String,
    #[serde(default)]
    pub remember: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    pub platform: String,
    pub device: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberLoginRequest {
    pub remember_token: String,
    pub platform: String,
    pub device: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthResponse {
    pub token: String,
    #[serde(default)]
    pub remember_token: Option<String>,
    #[serde(default)]
    pub nick: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_token: Option<String>,
}

impl Drop for AuthRequest {
    fn drop(&mut self) {
        crate::obf::zeroize_string(&mut self.password);
        if let Some(inv) = &mut self.invite {
            crate::obf::zeroize_string(inv);
        }
    }
}

impl Drop for RememberLoginRequest {
    fn drop(&mut self) {
        crate::obf::zeroize_string(&mut self.remember_token);
    }
}

impl Drop for LogoutRequest {
    fn drop(&mut self) {
        if let Some(rt) = &mut self.remember_token {
            crate::obf::zeroize_string(rt);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRequest {
    pub id: String,
    pub device: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobChunkRequest {
    pub id: String,
    pub blob: String,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogItemDto {
    pub id: String,
    pub title: String,
    pub available: bool,
    #[serde(default)]
    pub has_scripts: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogResponse {
    pub role: String,
    pub items: Vec<CatalogItemDto>,
    #[serde(default)]
    pub portal_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunFileDto {
    pub path: String,
    pub blob: String,
    pub size: u64,
    pub sha256: String,
    pub chunks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunManifestDto {
    pub id: String,
    pub hash: String,
    pub unit: Unit,
    pub files: Vec<RunFileDto>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptsRequest {
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptLinkDto {
    pub path: String,
    pub url: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptsResponse {
    pub id: String,
    pub scripts: Vec<ScriptLinkDto>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientUpdateRequest {
    pub platform: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientUpdateInfo {
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientUpdateResponse {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<ClientUpdateInfo>,
}

pub fn valid_semver(version: &str) -> bool {
    let core = version.split('-').next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn semver_gt(candidate: &str, current: &str) -> bool {
    let parse = |v: &str| -> Option<(u64, u64, u64)> {
        let core = v.split('-').next()?;
        let mut it = core.split('.');
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        let patch = it.next()?.parse().ok()?;
        if it.next().is_some() {
            return None;
        }
        Some((major, minor, patch))
    };
    match (parse(candidate), parse(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

pub fn identifier(s: &str) -> bool {
    (3..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

pub fn valid_rel_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 160
        && path.split('/').all(|p| {
            !p.is_empty()
                && p.trim() == p
                && !p.starts_with('.')
                && p.len() <= 96
                && p.chars()
                    .all(|c| c.is_alphanumeric() || " ._-+".contains(c))
        })
}

pub fn validate_unit(raw: &str) -> Result<Unit, u16> {
    let mut spec: Unit = serde_json::from_str(raw).map_err(|_| 400u16)?;
    if !matches!(spec.kind.as_str(), "exec" | "shell" | "open") {
        return Err(400);
    }
    if !matches!(spec.cleanup.as_str(), "after_exit" | "keep") {
        return Err(400);
    }
    if !valid_rel_path(&spec.entry) || spec.args.len() > 32 {
        return Err(400);
    }
    if spec.args.iter().any(|a| a.len() > 256 || a.contains('\0')) {
        return Err(400);
    }
    if let Some(cmd) = &spec.command {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            spec.command = None;
        } else if spec.kind != "shell" || trimmed.len() > 512 || trimmed.contains('\0') {
            return Err(400);
        }
    }
    Ok(spec)
}

pub fn normalize_platform(raw: Option<&str>) -> &'static str {
    match raw {
        Some(s) if s.eq_ignore_ascii_case("linux") => "linux",
        Some(s) if s.eq_ignore_ascii_case("windows") => "windows",
        _ => "unknown",
    }
}

pub fn device_fingerprint_fields(device: &Value) -> (String, String, String, String) {
    let get = |k: &str| {
        device[k]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    (get("os"), get("arch"), get("host"), get("os_user"))
}

#[cfg(feature = "server")]
pub fn role(v: &Value) -> Result<&str, u16> {
    v.as_str()
        .and_then(|s| s.parse::<crate::Role>().ok())
        .map(crate::Role::as_str)
        .ok_or(400)
}

#[cfg(feature = "server")]
pub fn target(path: &str) -> Option<&'static str> {
    match path.rsplit('/').next()? {
        "unit.windows.json" => Some("windows"),
        "unit.linux.json" => Some("linux"),
        "unit.json" => Some("all"),
        _ => None,
    }
}

pub fn valid_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(feature = "server")]
pub fn valid_blob_id(id: &str) -> bool {
    valid_hex_len(id, 32)
}
