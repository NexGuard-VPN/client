pub const DEFAULT_MTU: usize = 1280;
pub const DEFAULT_MESH_PORT: u16 = 51821;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MeshNetwork {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub cidr: String,
    #[serde(default)]
    pub dns_suffix: String,
    #[serde(default)]
    pub disco_secret: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MeshIdentity {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub mesh_ip: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub network: MeshNetwork,
    #[serde(default)]
    pub relays: Vec<String>,
}

impl MeshIdentity {
    /// A saved identity stands in for enrolling again, unless the caller is
    /// joining with a token: that is an explicit "put this machine in that
    /// project", and a stale identity from another account must not swallow it.
    pub fn covers(&self, public_key: &str, network_id: Option<&str>, joining: bool) -> bool {
        !joining
            && !self.token.is_empty()
            && self.public_key == public_key
            && network_id.map_or(true, |id| id == self.network.id)
    }
}

#[derive(Clone, serde::Deserialize)]
pub struct MeshSelf {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mesh_ip: String,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub exit_node: bool,
    #[serde(default)]
    pub approved_routes: Option<Vec<String>>,
    #[serde(default)]
    pub exit_node_approved: Option<bool>,
}

#[derive(Clone, serde::Deserialize)]
pub struct MeshPeer {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub mesh_ip: String,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub exit_node: bool,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub preshared_key_next: Option<String>,
    #[serde(default)]
    pub psk_rotates_at: Option<i64>,
}

impl MeshPeer {
    pub fn psk_schedule(&self) -> crate::wgpsk::PskSchedule {
        crate::wgpsk::PskSchedule::parse(
            self.preshared_key.as_deref(),
            self.preshared_key_next.as_deref(),
            self.psk_rotates_at,
        )
    }
}

#[derive(Clone, serde::Deserialize)]
pub struct NetMap {
    #[serde(default)]
    pub version: u64,
    #[serde(rename = "self", default)]
    pub device: MeshSelf,
    #[serde(default)]
    pub network: MeshNetwork,
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default)]
    pub peers: Vec<MeshPeer>,
}

#[derive(Clone, serde::Deserialize)]
pub struct Project {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub device_count: u32,
    #[serde(default)]
    pub member_count: u32,
    #[serde(default)]
    pub network: Option<MeshNetwork>,
}

#[derive(Clone, serde::Deserialize)]
pub struct JoinToken {
    #[serde(default)]
    pub token: String,
}

#[derive(Clone, serde::Deserialize)]
pub struct MeshNetworkSummary {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub cidr: String,
    #[serde(default)]
    pub dns_suffix: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub device_count: u32,
}

#[derive(Clone, serde::Deserialize)]
pub struct AcceptedInvite {
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub network: MeshNetwork,
    #[serde(default)]
    pub role: String,
}

#[derive(serde::Serialize)]
pub struct EnrollRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_token: Option<String>,
    pub name: String,
    pub public_key: String,
    pub os: String,
    pub os_version: String,
    pub client_version: String,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<String>,
}

#[derive(Clone, serde::Deserialize)]
pub struct MeshDeviceView {
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub network_id: String,
    #[serde(default)]
    pub member_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mesh_ip: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub client_version: String,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub exit_node: bool,
    #[serde(default)]
    pub exit_node_approved: bool,
    #[serde(default)]
    pub advertised_routes: Vec<String>,
    #[serde(default)]
    pub approved_routes: Vec<String>,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub provisioned: bool,
    #[serde(default)]
    pub last_seen: i64,
}

impl MeshDeviceView {
    pub fn belongs_to(&self, network_id: &str) -> bool {
        !network_id.is_empty() && self.network_id == network_id
    }
}

#[derive(Clone, serde::Deserialize)]
pub struct MeshMember {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub device_count: u32,
}

#[derive(Clone, serde::Deserialize)]
pub struct MeshInvite {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub invite_url: String,
    #[serde(default)]
    pub expires_at: String,
}

#[derive(serde::Serialize)]
pub struct InviteRequest {
    pub email: String,
    pub role: String,
    pub max_devices: u32,
}

#[derive(serde::Serialize, Default)]
pub struct DevicePatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_node_approved: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_routes: Option<Vec<String>>,
}

impl Default for MeshSelf {
    fn default() -> Self {
        Self {
            device_id: String::new(),
            name: String::new(),
            mesh_ip: String::new(),
            routes: Vec::new(),
            exit_node: false,
            approved_routes: None,
            exit_node_approved: None,
        }
    }
}

impl Default for MeshNetwork {
    fn default() -> Self {
        Self {
            id: String::new(),
            project_id: String::new(),
            cidr: String::new(),
            dns_suffix: String::new(),
            disco_secret: String::new(),
        }
    }
}

#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MeshConfig {
    pub user_token: String,
    pub join_token: Option<String>,
    pub network_id: Option<String>,
    pub project_id: Option<String>,
    pub device_name: String,
    pub mtu: usize,
    pub mesh_port: u16,
    pub exit_node: Option<String>,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<String>,
    pub dns_upstream: String,
    pub manage_dns: bool,
    pub ssh: bool,
    /// The descriptor iOS and Android hand over: on those platforms the host
    /// creates the tunnel, addresses it and routes it, and this process only
    /// moves packets.
    pub hosted_tun: Option<i32>,
}

impl MeshConfig {
    pub fn serves_same_session(&self, requested: &MeshConfig) -> bool {
        let strip = |config: &MeshConfig| MeshConfig { user_token: String::new(), ..config.clone() };
        strip(self) == strip(requested)
    }
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            user_token: String::new(),
            join_token: None,
            network_id: None,
            project_id: None,
            device_name: String::new(),
            mtu: DEFAULT_MTU,
            mesh_port: DEFAULT_MESH_PORT,
            exit_node: None,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
            dns_upstream: String::new(),
            manage_dns: false,
            ssh: false,
            hosted_tun: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerPath {
    Offline,
    Relay,
    Direct,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MeshPeerView {
    pub device_id: String,
    pub name: String,
    pub ip: String,
    pub path: PeerPath,
    pub rtt_ms: Option<u32>,
    pub exit_node: bool,
    pub online: bool,
    pub tx: u64,
    pub rx: u64,
}

