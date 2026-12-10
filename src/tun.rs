use std::net::Ipv4Addr;

pub struct TunDevice {
    #[cfg(unix)]
    fd: i32,
    name: String,
}

impl TunDevice {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn readiness_fd(&self) -> Option<i32> {
        #[cfg(unix)]
        return Some(self.fd);
        #[cfg(not(unix))]
        return None;
    }

    pub fn try_create(mtu: usize) -> Result<Self, String> {
        std::panic::catch_unwind(|| Self::create(mtu))
            .map_err(|e| {
                if let Some(s) = e.downcast_ref::<&str>() { s.to_string() }
                else if let Some(s) = e.downcast_ref::<String>() { s.clone() }
                else { "TUN device creation failed".to_string() }
            })
    }
}

#[cfg(any(target_os = "ios", target_os = "android"))]
const HOSTED_TUN_NAME: &str = "hosted";

impl TunDevice {

    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    pub fn from_fd(_fd: i32) -> Result<Self, String> {
        Err("this platform creates its own tunnel".to_owned())
    }

    #[cfg(any(target_os = "ios", target_os = "android"))]
    pub fn from_fd(fd: i32) -> Result<Self, String> {
        if fd < 0 {
            return Err("the host passed no tunnel descriptor".to_owned());
        }
        set_nonblocking(fd);
        Ok(Self { fd, name: HOSTED_TUN_NAME.to_owned() })
    }
}

#[cfg(any(target_os = "ios", target_os = "android"))]
mod platform {
    use super::*;

    const AF_INET: [u8; 4] = [0, 0, 0, 2];
    const AF_INET6: [u8; 4] = [0, 0, 0, 30];
    /// iOS hands a Network Extension a utun socket, which carries the address
    /// family in four bytes before every packet. Android's VpnService
    /// descriptor carries the IP packet on its own.
    const PROTOCOL_HEADER: bool = cfg!(target_os = "ios");
    const PROTOCOL_HEADER_LEN: usize = 4;
    const FRAME_MAX: usize = 65539;

    // Reading a packet through the header would otherwise zero a 64 KiB buffer
    // every time, which on a phone is the difference between idle and warm.
    thread_local! {
        static FRAME: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; FRAME_MAX]);
    }

    impl TunDevice {
        pub fn create(_mtu: usize) -> Self {
            panic!("the host owns the tunnel on this platform")
        }

        pub fn set_address(&self, _ip: Ipv4Addr, _prefix: u8) {}

        pub fn set_up(&self) {}

        pub fn read_packet(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !PROTOCOL_HEADER {
                let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut _, buf.len()) };
                if n < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                return Ok(n as usize);
            }
            FRAME.with(|frame| {
                let mut framed = frame.borrow_mut();
                let len = (buf.len() + PROTOCOL_HEADER_LEN).min(framed.len());
                let n = unsafe { libc::read(self.fd, framed.as_mut_ptr() as *mut _, len) };
                if n < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let n = n as usize;
                if n <= PROTOCOL_HEADER_LEN {
                    return Ok(0);
                }
                let payload = (n - PROTOCOL_HEADER_LEN).min(buf.len());
                buf[..payload].copy_from_slice(&framed[PROTOCOL_HEADER_LEN..PROTOCOL_HEADER_LEN + payload]);
                Ok(payload)
            })
        }

        pub fn write_packet(&self, buf: &[u8]) -> std::io::Result<usize> {
            if !PROTOCOL_HEADER {
                let n = unsafe { libc::write(self.fd, buf.as_ptr() as *const _, buf.len()) };
                if n < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                return Ok(n as usize);
            }
            let af = if !buf.is_empty() && (buf[0] >> 4) == 6 { AF_INET6 } else { AF_INET };
            FRAME.with(|frame| {
                let mut framed = frame.borrow_mut();
                let len = PROTOCOL_HEADER_LEN + buf.len();
                if framed.len() < len {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "packet too large"));
                }
                framed[..PROTOCOL_HEADER_LEN].copy_from_slice(&af);
                framed[PROTOCOL_HEADER_LEN..len].copy_from_slice(buf);
                let n = unsafe { libc::write(self.fd, framed.as_ptr() as *const _, len) };
                if n < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok((n as usize).saturating_sub(PROTOCOL_HEADER_LEN))
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    const TUNSETIFF: libc::Ioctl = 0x400454CA as libc::Ioctl;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; 16],
        ifr_flags: i16,
        _pad: [u8; 22],
    }

    #[repr(C)]
    struct MtuReq {
        name: [u8; 16],
        mtu: i32,
        _pad: [u8; 20],
    }

    impl TunDevice {
        pub fn create(mtu: usize) -> Self {
            let fd = unsafe { libc::open(b"/dev/net/tun\0".as_ptr() as *const _, libc::O_RDWR) };
            if fd < 0 {
                panic!("failed to open /dev/net/tun: {}", std::io::Error::last_os_error());
            }

            let mut ifr = IfReq {
                ifr_name: [0u8; 16],
                ifr_flags: (libc::IFF_TUN | libc::IFF_NO_PI) as i16,
                _pad: [0u8; 22],
            };

            if unsafe { libc::ioctl(fd, TUNSETIFF, &mut ifr as *mut _) } < 0 {
                unsafe { libc::close(fd); }
                panic!("TUNSETIFF failed: {}", std::io::Error::last_os_error());
            }

            let name_end = ifr.ifr_name.iter().position(|&b| b == 0).unwrap_or(16);
            let name = String::from_utf8_lossy(&ifr.ifr_name[..name_end]).into_owned();

            set_mtu(&name, mtu);
            set_nonblocking(fd);

            Self { fd, name }
        }

        pub fn set_address(&self, ip: Ipv4Addr, prefix: u8) {
            let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            if sock < 0 {
                return;
            }

            let mut ifr = [0u8; 40];
            copy_ifname(&mut ifr, &self.name);

            let o = ip.octets();
            ifr[16] = libc::AF_INET as u8;
            ifr[20] = o[0]; ifr[21] = o[1]; ifr[22] = o[2]; ifr[23] = o[3];
            unsafe { libc::ioctl(sock, libc::SIOCSIFADDR as _, &ifr as *const _); }

            let mask = prefix_to_mask(prefix);
            let m = mask.to_be_bytes();
            ifr[20] = m[0]; ifr[21] = m[1]; ifr[22] = m[2]; ifr[23] = m[3];
            unsafe {
                libc::ioctl(sock, libc::SIOCSIFNETMASK as _, &ifr as *const _);
                libc::close(sock);
            }
        }

        pub fn set_up(&self) {
            let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            if sock < 0 {
                return;
            }

            let mut ifr = [0u8; 40];
            copy_ifname(&mut ifr, &self.name);

            unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr as *mut _); }
            let flags = i16::from_ne_bytes([ifr[16], ifr[17]]);
            let new_flags = flags | libc::IFF_UP as i16 | libc::IFF_RUNNING as i16;
            ifr[16..18].copy_from_slice(&new_flags.to_ne_bytes());
            unsafe {
                libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr as *const _);
                libc::close(sock);
            }
        }

        pub fn read_packet(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(n as usize)
        }

        pub fn write_packet(&self, buf: &[u8]) -> std::io::Result<usize> {
            let n = unsafe { libc::write(self.fd, buf.as_ptr() as *const _, buf.len()) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }

    fn set_mtu(name: &str, mtu: usize) {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return;
        }
        let mut r = MtuReq { name: [0; 16], mtu: mtu as i32, _pad: [0; 20] };
        copy_ifname(&mut r.name, name);
        unsafe {
            libc::ioctl(sock, libc::SIOCSIFMTU as _, &r as *const _);
            libc::close(sock);
        }
    }

    fn copy_ifname(dst: &mut [u8], name: &str) {
        let nb = name.as_bytes();
        let len = nb.len().min(15);
        dst[..len].copy_from_slice(&nb[..len]);
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;

    const SYSPROTO_CONTROL: i32 = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const CTLIOCGINFO: u64 = 0xc0644e03;
    const AF_INET: [u8; 4] = [0, 0, 0, 2];
    const AF_INET6: [u8; 4] = [0, 0, 0, 30];

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    impl TunDevice {
        pub fn create(mtu: usize) -> Self {
            let fd = unsafe {
                libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL)
            };
            if fd < 0 {
                panic!("failed to create utun socket: {}", std::io::Error::last_os_error());
            }

            let mut info = CtlInfo { ctl_id: 0, ctl_name: [0u8; 96] };
            info.ctl_name[..UTUN_CONTROL_NAME.len()]
                .copy_from_slice(UTUN_CONTROL_NAME);

            if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut _) } < 0 {
                unsafe { libc::close(fd); }
                panic!("CTLIOCGINFO failed: {}", std::io::Error::last_os_error());
            }

            let mut name = String::new();
            for unit in 0..256u32 {
                let addr = SockaddrCtl {
                    sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                    sc_family: libc::AF_SYSTEM as u8,
                    ss_sysaddr: AF_SYS_CONTROL,
                    sc_id: info.ctl_id,
                    sc_unit: unit + 1,
                    sc_reserved: [0; 5],
                };
                let ret = unsafe {
                    libc::connect(
                        fd,
                        &addr as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<SockaddrCtl>() as u32,
                    )
                };
                if ret == 0 {
                    name = format!("utun{}", unit);
                    break;
                }
            }

            if name.is_empty() {
                unsafe { libc::close(fd); }
                panic!("failed to create utun device");
            }

            set_nonblocking(fd);
            set_mtu_cmd(&name, mtu);

            Self { fd, name }
        }

        pub fn set_address(&self, ip: Ipv4Addr, prefix: u8) {
            let mask = prefix_to_mask(prefix);
            let mask_ip = Ipv4Addr::from(mask);
            let octets = ip.octets();
            let gateway = Ipv4Addr::new(octets[0], octets[1], octets[2], 1);
            let _ = std::process::Command::new("ifconfig")
                .args([
                    &self.name,
                    &ip.to_string(),
                    &gateway.to_string(),
                    "netmask",
                    &mask_ip.to_string(),
                    "up",
                ])
                .status();
        }

        pub fn set_up(&self) {
            let _ = std::process::Command::new("ifconfig")
                .args([&self.name, "up"])
                .status();
        }

        pub fn read_packet(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut hdr_buf = [0u8; 65539];
            let read_len = (buf.len() + 4).min(hdr_buf.len());
            let n = unsafe { libc::read(self.fd, hdr_buf.as_mut_ptr() as *mut _, read_len) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let n = n as usize;
            if n <= 4 {
                return Ok(0);
            }
            let payload = (n - 4).min(buf.len());
            buf[..payload].copy_from_slice(&hdr_buf[4..4 + payload]);
            Ok(payload)
        }

        pub fn write_packet(&self, buf: &[u8]) -> std::io::Result<usize> {
            let af = if !buf.is_empty() && (buf[0] >> 4) == 6 {
                AF_INET6
            } else {
                AF_INET
            };
            let mut pkt = Vec::with_capacity(4 + buf.len());
            pkt.extend_from_slice(&af);
            pkt.extend_from_slice(buf);
            let n = unsafe { libc::write(self.fd, pkt.as_ptr() as *const _, pkt.len()) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(if (n as usize) > 4 { n as usize - 4 } else { 0 })
        }
    }

    fn set_mtu_cmd(name: &str, mtu: usize) {
        let _ = std::process::Command::new("ifconfig")
            .args([name, "mtu", &mtu.to_string()])
            .status();
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use std::sync::Arc;

    static WINTUN_ADAPTER: std::sync::OnceLock<Arc<wintun::Adapter>> = std::sync::OnceLock::new();
    static WINTUN_SESSION: std::sync::OnceLock<Arc<wintun::Session>> = std::sync::OnceLock::new();

    impl TunDevice {
        pub fn create(mtu: usize) -> Self {
            let wintun = unsafe { wintun::load() }.unwrap_or_else(|e| {
                panic!("wintun.dll not found: {}. Download from https://www.wintun.net/", e);
            });

            let adapter = match wintun::Adapter::open(&wintun, "NexGuard") {
                Ok(a) => a,
                Err(_) => wintun::Adapter::create(&wintun, "NexGuard", "NexGuard", None)
                    .unwrap_or_else(|e| panic!("failed to create adapter: {}", e)),
            };

            let session = adapter.start_session(wintun::MAX_RING_CAPACITY)
                .unwrap_or_else(|e| panic!("failed to start session: {}", e));

            let name = adapter.get_name().unwrap_or_else(|_| "NexGuard".to_string());

            let adapter = Arc::new(adapter);
            let session = Arc::new(session);
            let _ = WINTUN_ADAPTER.set(Arc::clone(&adapter));
            let _ = WINTUN_SESSION.set(Arc::clone(&session));

            let _ = std::process::Command::new("netsh")
                .args(["interface", "ipv4", "set", "interface", &name,
                       &format!("mtu={}", mtu)])
                .status();

            Self { name }
        }

        pub fn set_address(&self, ip: Ipv4Addr, prefix: u8) {
            let mask = prefix_to_mask(prefix);
            let mask_ip = Ipv4Addr::from(mask);
            let _ = std::process::Command::new("netsh")
                .args(["interface", "ipv4", "set", "address",
                       &format!("name={}", self.name), "static",
                       &ip.to_string(), &mask_ip.to_string()])
                .status();
        }

        pub fn set_up(&self) {}

        pub fn read_packet(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let session = WINTUN_SESSION.get()
                .ok_or_else(|| std::io::Error::other("no session"))?;
            match session.try_receive() {
                Ok(Some(packet)) => {
                    let data = packet.bytes();
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    Ok(len)
                }
                Ok(None) => Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "")),
                Err(e) => Err(std::io::Error::other(format!("recv: {}", e))),
            }
        }

        pub fn write_packet(&self, buf: &[u8]) -> std::io::Result<usize> {
            let session = WINTUN_SESSION.get()
                .ok_or_else(|| std::io::Error::other("no session"))?;
            let mut packet = session.allocate_send_packet(buf.len() as u16)
                .map_err(|e| std::io::Error::other(format!("alloc: {}", e)))?;
            packet.bytes_mut().copy_from_slice(buf);
            session.send_packet(packet);
            Ok(buf.len())
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for TunDevice {
    fn drop(&mut self) {
        // Session and adapter dropped via OnceLock statics
    }
}

#[cfg(unix)]
impl Drop for TunDevice {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd); }
    }
}

#[cfg(unix)]
fn set_nonblocking(fd: i32) {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK); }
    }
}

fn prefix_to_mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { !0u32 << (32 - prefix) }
}
