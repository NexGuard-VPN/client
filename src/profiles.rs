use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The mobile hosts keep their files in a sandbox the app owns and hands us, so
/// they name the directory instead of letting us look for a home.
static HOSTED_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn set_config_dir(dir: PathBuf) {
    let _ = HOSTED_DIR.set(dir);
}

pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = HOSTED_DIR.get() {
        return Some(dir.clone());
    }
    dirs_next()
}

#[cfg(unix)]
const APP_DIR_UNIX: &str = ".nexguard";
#[cfg(windows)]
const APP_DIR_WINDOWS: &str = "NexGuard";
pub const OPERATOR_UID_ENV: &str = "NEXGUARD_OPERATOR_UID";
pub const INVOKER_UID_ENVS: [&str; 2] = ["PKEXEC_UID", "SUDO_UID"];
#[cfg(unix)]
const INVOKER_GID_ENV: &str = "SUDO_GID";
#[cfg(unix)]
const ROOT_UID: u32 = 0;
#[cfg(unix)]
const PASSWD_BUF_LEN: usize = 16 * 1024;
#[cfg(unix)]
const PRIVATE_MODE: u32 = 0o600;
const OWNERSHIP_COMMAND: &str = "sudo chown -R $(id -u):$(id -g) {}";
const OWNERSHIP_FIX: &str = "Fix it with: {} and try again.";
const ERR_NOT_SAVED: &str = "Could not save {path} ({error}). {fix}";

/// Looks the account up in the passwd database directly: a launchd daemon has
/// no HOME, and macOS has no `getent`.
#[cfg(unix)]
fn passwd_entry(key: &str) -> Option<(String, u32)> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0 as libc::c_char; PASSWD_BUF_LEN];
    let rc = match key.parse::<u32>() {
        Ok(uid) => unsafe { libc::getpwuid_r(uid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found) },
        Err(_) => {
            let name = std::ffi::CString::new(key).ok()?;
            unsafe { libc::getpwnam_r(name.as_ptr(), &mut entry, buf.as_mut_ptr(), buf.len(), &mut found) }
        }
    };
    if rc != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    let home = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }.to_string_lossy().trim().to_string();
    (!home.is_empty()).then_some((home, entry.pw_gid))
}

#[cfg(unix)]
pub(crate) fn passwd_home(key: &str) -> Option<String> {
    passwd_entry(key).map(|(home, _)| home)
}

/// The per-user state directory of another account, for the daemon to adopt
/// what the app used to keep there when it still ran as that user.
#[cfg(unix)]
pub(crate) fn user_config_dir(uid: u32) -> Option<PathBuf> {
    passwd_home(&uid.to_string()).map(|home| PathBuf::from(home).join(APP_DIR_UNIX))
}

#[cfg(unix)]
fn sudo_home() -> Option<String> {
    let user = std::env::var("SUDO_USER").ok().filter(|u| {
        u.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    })?;
    passwd_home(&user)
}

fn dirs_next() -> Option<PathBuf> {
    #[cfg(unix)]
    let base = sudo_home()
        .or_else(|| std::env::var("HOME").ok().filter(|h| !h.is_empty()))
        .or_else(|| passwd_home(&unsafe { libc::getuid() }.to_string()))?;
    #[cfg(unix)]
    let dir = PathBuf::from(base).join(APP_DIR_UNIX);

    #[cfg(windows)]
    let dir = PathBuf::from(std::env::var("APPDATA").ok()?).join(APP_DIR_WINDOWS);

    std::fs::create_dir_all(&dir).ok()?;
    #[cfg(unix)]
    hand_over_dir(&dir);
    Some(dir)
}

#[cfg(unix)]
pub fn delegated_owner(
    euid: u32,
    env: impl Fn(&str) -> Option<String>,
    dir: &Path,
    account: impl Fn(u32) -> Option<(PathBuf, u32)>,
) -> Option<(u32, u32)> {
    if euid != ROOT_UID {
        return None;
    }
    let uid = INVOKER_UID_ENVS
        .iter()
        .chain(std::iter::once(&OPERATOR_UID_ENV))
        .find_map(|key| env(key).and_then(|v| v.trim().parse::<u32>().ok()))
        .filter(|uid| *uid != ROOT_UID)?;
    let (home, primary_gid) = account(uid)?;
    if dir != home.join(APP_DIR_UNIX) {
        return None;
    }
    let gid = env(INVOKER_GID_ENV).and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(primary_gid);
    Some((uid, gid))
}

#[cfg(unix)]
fn owner_of_config(dir: &Path) -> Option<(u32, u32)> {
    delegated_owner(unsafe { libc::geteuid() }, |key| std::env::var(key).ok(), dir, |uid| {
        passwd_entry(&uid.to_string()).map(|(home, gid)| (PathBuf::from(home), gid))
    })
}

#[cfg(unix)]
fn chown(path: &Path, (uid, gid): (u32, u32)) {
    let _ = std::os::unix::fs::lchown(path, Some(uid), Some(gid));
}

#[cfg(unix)]
fn hand_over_dir(dir: &Path) {
    let Some(owner) = owner_of_config(dir) else { return };
    chown(dir, owner);
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        use std::os::unix::fs::MetadataExt;
        if entry.metadata().is_ok_and(|m| m.uid() == ROOT_UID) {
            chown(&entry.path(), owner);
        }
    }
}

pub fn write_private(path: &Path, data: impl AsRef<[u8]>) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(PRIVATE_MODE);
    }
    std::io::Write::write_all(&mut options.open(path)?, data.as_ref())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(PRIVATE_MODE))?;
        if let Some(owner) = path.parent().and_then(owner_of_config) {
            chown(path, owner);
        }
    }
    Ok(())
}

pub fn save_private(path: &Path, data: impl AsRef<[u8]>) -> Result<(), String> {
    write_private(path, data).map_err(|e| {
        let dir = path.parent().unwrap_or(path);
        ERR_NOT_SAVED
            .replacen("{path}", &path.display().to_string(), 1)
            .replacen("{error}", &e.to_string(), 1)
            .replacen("{fix}", &ownership_fix(dir), 1)
    })
}

pub fn ownership_command(dir: &Path) -> String {
    OWNERSHIP_COMMAND.replacen("{}", &dir.display().to_string(), 1)
}

pub fn ownership_fix(dir: &Path) -> String {
    OWNERSHIP_FIX.replacen("{}", &ownership_command(dir), 1)
}

pub fn unwritable_config() -> Option<PathBuf> {
    let dir = config_dir()?;
    let mut candidates = vec![dir.clone()];
    if let Ok(entries) = std::fs::read_dir(&dir) {
        candidates.extend(entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.path()));
    }
    candidates.into_iter().find(|path| !writable(path))
}

#[cfg(unix)]
fn writable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(not(unix))]
fn writable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| !m.permissions().readonly())
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub advertise_routes: String,
    #[serde(default)]
    pub auto_reconnect: bool,
    #[serde(default)]
    pub mesh_exit_node: String,
    #[serde(default)]
    pub mesh_exit_enabled: Option<bool>,
    #[serde(default)]
    pub mesh_advertise_exit_node: bool,
    #[serde(default)]
    pub mesh_network_id: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub api_host: String,
    #[serde(default)]
    pub mesh_magic_dns: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            advertise_routes: String::new(),
            auto_reconnect: true,
            mesh_exit_node: String::new(),
            mesh_exit_enabled: None,
            mesh_advertise_exit_node: false,
            mesh_network_id: String::new(),
            project_id: String::new(),
            api_host: String::new(),
            mesh_magic_dns: false,
        }
    }
}

fn settings_path() -> PathBuf {
    dirs_next().unwrap_or_else(|| PathBuf::from(".")).join("settings.json")
}

pub fn load_settings() -> AppSettings {
    match std::fs::read_to_string(settings_path()) {
        Ok(data) => serde_json::from_str(&data).unwrap_or_default(),
        Err(_) => AppSettings::default(),
    }
}

pub fn save_settings(settings: &AppSettings) {
    let path = settings_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(settings) {
        let _ = write_private(&path, json);
    }
}
