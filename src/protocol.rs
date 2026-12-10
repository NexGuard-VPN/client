use std::time::Duration;

use crate::meshtypes::{MeshConfig, MeshIdentity, MeshPeerView, PeerPath};

const QUICK_TIMEOUT: Duration = Duration::from_secs(5);
const LONG_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EngineState {
    Idle,
    Connecting,
    Connected,
    Dropped,
    Failed { message: String },
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SessionView {
    pub device_id: String,
    pub name: String,
    pub address: String,
    pub network: String,
    pub dns_suffix: String,
    pub tun_name: String,
    pub exit_node: Option<String>,
    pub serving_exit: bool,
    pub advertising_exit: bool,
    pub relay_connected: bool,
    pub peers: Vec<MeshPeerView>,
    pub tx: u64,
    pub rx: u64,
    pub uptime_secs: u64,
}

impl SessionView {
    /// The network as a terminal shows it: this device first, then every peer
    /// with how it is reached.
    pub fn device_lines(&self) -> Vec<String> {
        let mut rows = vec![[self.name.clone(), self.address.clone(), "this device".to_string()]];
        let mut peers: Vec<&MeshPeerView> = self.peers.iter().collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        rows.extend(peers.into_iter().map(|peer| {
            let path = match (peer.path, peer.rtt_ms) {
                (PeerPath::Offline, _) => "offline".to_string(),
                (PeerPath::Relay, _) => "relay".to_string(),
                (PeerPath::Direct, Some(rtt)) => format!("direct {}ms", rtt),
                (PeerPath::Direct, None) => "direct".to_string(),
            };
            let exit = if peer.exit_node { ", exit node" } else { "" };
            [peer.name.clone(), peer.ip.clone(), format!("{}{}", path, exit)]
        }));
        let name_width = rows.iter().map(|r| r[0].len()).max().unwrap_or(0);
        let ip_width = rows.iter().map(|r| r[1].len()).max().unwrap_or(0);
        rows.iter()
            .map(|[name, ip, state]| {
                format!("{:<nw$}  {:<iw$}  {}", name, ip, state, nw = name_width, iw = ip_width)
            })
            .collect()
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    pub version: String,
    pub state: EngineState,
    pub session: Option<SessionView>,
    pub identity: Option<MeshIdentity>,
}

impl Snapshot {
    pub fn connected(&self) -> bool {
        self.state == EngineState::Connected
    }
}

#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Connect { config: MeshConfig },
    Disconnect,
    Leave,
    ClearIdentity,
    AdvertiseExit { enabled: bool },
    ApplyUpdate { binary: String, signature: String },
    Restart,
    SendDiagnostics { note: String },
    JoinWithToken { token: String, name: String },
}

impl Request {
    pub fn timeout(&self) -> Duration {
        match self {
            Request::Connect { .. }
            | Request::ApplyUpdate { .. }
            | Request::Leave
            | Request::SendDiagnostics { .. }
            | Request::JoinWithToken { .. } => {
                LONG_TIMEOUT
            },
            _ => QUICK_TIMEOUT,
        }
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub snapshot: Option<Snapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
}

impl Response {
    pub fn from(result: Result<Snapshot, String>) -> Self {
        match result {
            Ok(snapshot) => Self { ok: true, error: String::new(), snapshot: Some(snapshot), report: None },
            Err(error) => Self { ok: false, error, snapshot: None, report: None },
        }
    }

    pub fn report(result: Result<String, String>) -> Self {
        match result {
            Ok(id) => Self { ok: true, error: String::new(), snapshot: None, report: Some(id) },
            Err(error) => Self::from(Err(error)),
        }
    }

    pub fn into_report(self) -> Result<String, String> {
        match (self.ok, self.report) {
            (true, Some(id)) => Ok(id),
            (true, None) => Err("empty reply".into()),
            (false, _) => Err(self.error),
        }
    }

    pub fn into_result(self) -> Result<Snapshot, String> {
        match (self.ok, self.snapshot) {
            (true, Some(snapshot)) => Ok(snapshot),
            (true, None) => Err("empty reply".into()),
            (false, _) => Err(self.error),
        }
    }
}

pub fn encode<T: serde::Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| format!("encode: {}", e))
}

pub fn decode<T: serde::de::DeserializeOwned>(line: &str) -> Result<T, String> {
    serde_json::from_str(line.trim()).map_err(|e| format!("decode: {}", e))
}

