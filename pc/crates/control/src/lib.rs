//! MobilePad Control Channel (Milestone M3):
//! - QR pairing URI & compact Unicode QR code generation (`qrcode`)
//! - Async TCP pairing & reconnect server (`tokio`, port 47800, strictly off hot path)
//! - mDNS service advertisement `_mobilepad._tcp.local.` (`mdns-sd`)
//! - Persistent paired-devices store with instant revocation via lock-free `receiver::KeyRing`

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mdns_sd::{ServiceDaemon, ServiceInfo};
use protocol::kdf::{
    base64url_decode, base64url_encode, derive_session_key, verify_hello_proof_hex,
};
use protocol::{SessionKey, DEFAULT_TCP_PORT, DEFAULT_UDP_PORT, PROTOCOL_VERSION};
use qrcode::render::unicode;
use qrcode::QrCode;
use receiver::{AtomicInjectionSettings, InjectionSettings, KeyRing};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const MDNS_SERVICE_TYPE: &str = "_mobilepad._tcp.local.";

/// Public metadata for a paired phone shown in the PC companion's paired-devices list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedDeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub paired_at_unix: u64,
}

#[derive(Debug, Clone)]
struct StoredDevice {
    info: PairedDeviceInfo,
    secret: [u8; 16],
    session_key: SessionKey,
    key_ring_slot: u64,
}

/// Generated QR pairing invite.
#[derive(Debug, Clone)]
pub struct PairingInvite {
    pub secret: [u8; 16],
    pub secret_b64url: String,
    pub uri: String,
    pub qr_terminal: String,
}

/// Cryptographically secure 128-bit random secret using Windows CNG (`BCryptGenRandom`).
#[cfg(windows)]
pub fn generate_random_secret() -> io::Result<[u8; 16]> {
    use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut buf = [0u8; 16];
    let status = unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.is_ok() {
        Ok(buf)
    } else {
        Err(io::Error::new(
            io::ErrorKind::Other,
            format!("BCryptGenRandom failed: {:?}", status),
        ))
    }
}

#[cfg(not(windows))]
pub fn generate_random_secret() -> io::Result<[u8; 16]> {
    use std::io::Read;
    let mut buf = [0u8; 16];
    let mut f = fs::File::open("/dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Detect the PC's primary outbound LAN/tether IPv4 address via the OS routing table
/// (sends zero packets; skips VirtualBox host-only & loopback automatically).
pub fn detect_best_lan_ipv4() -> Ipv4Addr {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("1.1.1.1:80").is_ok() {
            if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                if !v4.ip().is_loopback() && !v4.ip().is_unspecified() {
                    return *v4.ip();
                }
            }
        }
    }
    Ipv4Addr::LOCALHOST
}

/// Detect a friendly PC hostname.
pub fn detect_pc_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "MobilePad-PC".to_string())
}

/// Default persistence directory (`%APPDATA%\MobilePad` on Windows).
pub fn default_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        PathBuf::from(appdata).join("MobilePad")
    } else {
        PathBuf::from(".mobilepad")
    }
}

/// Percent-encode a query parameter value (RFC 3986 unreserved characters pass through).
pub fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Format the QR code URI from SPEC section 6:
/// `mobilepad://<pc_ip>:<tcp_port>?s=<base64url secret>&n=<pc name>`
pub fn build_pairing_uri(ip: IpAddr, tcp_port: u16, secret: &[u8; 16], pc_name: &str) -> String {
    let s = base64url_encode(secret);
    let n = percent_encode(pc_name);
    format!("mobilepad://{ip}:{tcp_port}?s={s}&n={n}")
}

/// Render a QR code into compact Unicode half-blocks suitable for Windows Terminal / PowerShell.
pub fn render_qr_terminal(uri: &str) -> Result<String, String> {
    let code = QrCode::new(uri.as_bytes()).map_err(|e| format!("QR encode error: {e}"))?;
    let rendered = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Ok(rendered)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_field(s: &str, max_len: usize) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n' | '\0'))
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "Unknown".to_string()
    } else {
        cleaned
    }
}

struct StoreInner {
    devices: Vec<StoredDevice>,
    active_pairing_secret: Option<[u8; 16]>,
}

/// Thread-safe paired-device store backed by disk persistence and synchronized
/// with the lock-free `receiver::KeyRing`.
pub struct PairedDeviceStore {
    path: PathBuf,
    key_ring: Arc<KeyRing>,
    inner: Mutex<StoreInner>,
}

impl PairedDeviceStore {
    /// Load persisted paired devices from `<data_dir>/paired_devices.tsv` and
    /// install all authorized session keys into `key_ring`.
    pub fn load(data_dir: &Path, key_ring: Arc<KeyRing>) -> io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join("paired_devices.tsv");
        let mut devices = Vec::new();

        if path.exists() {
            let contents = fs::read_to_string(&path)?;
            for line in contents.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let mut parts = trimmed.splitn(4, '\t');
                let (Some(id), Some(sec_b64), Some(ts_str), Some(name)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let Ok(sec_vec) = base64url_decode(sec_b64) else {
                    continue;
                };
                if sec_vec.len() != 16 {
                    continue;
                }
                let mut secret = [0u8; 16];
                secret.copy_from_slice(&sec_vec);
                let session_key = derive_session_key(&secret);
                let paired_at_unix = ts_str.parse::<u64>().unwrap_or(0);
                if let Some(slot) = key_ring.add_key(session_key) {
                    devices.push(StoredDevice {
                        info: PairedDeviceInfo {
                            device_id: id.to_string(),
                            device_name: name.to_string(),
                            paired_at_unix,
                        },
                        secret,
                        session_key,
                        key_ring_slot: slot,
                    });
                }
            }
        }

        Ok(Self {
            path,
            key_ring,
            inner: Mutex::new(StoreInner {
                devices,
                active_pairing_secret: None,
            }),
        })
    }

    pub fn list(&self) -> Vec<PairedDeviceInfo> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.devices.iter().map(|d| d.info.clone()).collect()
    }

    pub fn count(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.devices.len()
    }

    /// Generate a fresh one-time 128-bit pairing secret and QR invite.
    pub fn start_pairing(
        &self,
        advertise_ip: IpAddr,
        tcp_port: u16,
        pc_name: &str,
    ) -> Result<PairingInvite, String> {
        let secret = generate_random_secret().map_err(|e| format!("CSPRNG error: {e}"))?;
        let uri = build_pairing_uri(advertise_ip, tcp_port, &secret, pc_name);
        let qr_terminal = render_qr_terminal(&uri)?;
        let secret_b64url = base64url_encode(&secret);

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_pairing_secret = Some(secret);

        Ok(PairingInvite {
            secret,
            secret_b64url,
            uri,
            qr_terminal,
        })
    }

    /// Authenticate a TCP `HELLO` request either as a previously paired device (reconnect)
    /// or via the active QR pairing secret (fresh pair).
    pub fn authenticate_hello(
        &self,
        device_id: &str,
        device_name: &str,
        proof_hex: &str,
    ) -> Result<AuthOutcome, &'static str> {
        let clean_id = sanitize_field(device_id, 64);
        let clean_name = sanitize_field(device_name, 64);

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // 1. Check already-paired devices (reconnect without QR)
        if let Some(pos) = guard.devices.iter().position(|d| d.info.device_id == clean_id) {
            if verify_hello_proof_hex(&guard.devices[pos].session_key, &clean_id, proof_hex) {
                let mut name_changed = false;
                if guard.devices[pos].info.device_name != clean_name {
                    guard.devices[pos].info.device_name = clean_name.clone();
                    name_changed = true;
                }
                let slot = guard.devices[pos].key_ring_slot;
                let info = guard.devices[pos].info.clone();
                if name_changed {
                    let _ = Self::persist_locked(&self.path, &guard.devices);
                }
                // Bump session epoch so UDP receiver resets SessionState if the phone app restarted at seq=1
                self.key_ring.bump_session_epoch(slot);
                return Ok(AuthOutcome::Reconnected(info));
            }
            // Device ID exists with wrong key unless it is re-pairing via active QR below
        }

        // 2. Check active one-time QR pairing secret
        if let Some(pairing_secret) = guard.active_pairing_secret {
            let derived_key = derive_session_key(&pairing_secret);
            if verify_hello_proof_hex(&derived_key, &clean_id, proof_hex) {
                // Consume the one-time QR secret
                guard.active_pairing_secret = None;

                // If same device_id is re-pairing, replace its old slot cleanly
                if let Some(pos) = guard.devices.iter().position(|d| d.info.device_id == clean_id) {
                    let old = guard.devices.remove(pos);
                    self.key_ring.remove_key(old.key_ring_slot);
                }

                let slot = self
                    .key_ring
                    .add_key(derived_key)
                    .ok_or("paired device table full (max 16)")?;

                let info = PairedDeviceInfo {
                    device_id: clean_id,
                    device_name: clean_name,
                    paired_at_unix: unix_now(),
                };
                guard.devices.push(StoredDevice {
                    info: info.clone(),
                    secret: pairing_secret,
                    session_key: derived_key,
                    key_ring_slot: slot,
                });

                let _ = Self::persist_locked(&self.path, &guard.devices);
                return Ok(AuthOutcome::NewlyPaired(info));
            }
        }

        Err("Device not paired or revoked")
    }

    /// Authenticate an already-paired device for control requests (e.g. live `SETTINGS` updates).
    /// Does not consume active QR invites and does not reset UDP session epochs.
    pub fn verify_paired_device(
        &self,
        device_id: &str,
        proof_hex: &str,
    ) -> Result<PairedDeviceInfo, &'static str> {
        let clean_id = sanitize_field(device_id, 64);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dev) = guard.devices.iter().find(|d| d.info.device_id == clean_id) {
            if verify_hello_proof_hex(&dev.session_key, &clean_id, proof_hex) {
                return Ok(dev.info.clone());
            }
        }
        Err("Device not paired or revoked")
    }

    /// Instantly revoke a paired device by 1-based list index or `device_id` (exact/prefix).
    pub fn revoke(&self, selector: &str) -> Result<PairedDeviceInfo, String> {
        let sel = selector.trim();
        if sel.is_empty() {
            return Err("Specify a device index (e.g. `revoke 1`) or device ID".to_string());
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let idx = if let Ok(one_based) = sel.parse::<usize>() {
            if one_based >= 1 && one_based <= guard.devices.len() {
                Some(one_based - 1)
            } else {
                None
            }
        } else {
            guard
                .devices
                .iter()
                .position(|d| d.info.device_id == sel || d.info.device_id.starts_with(sel))
        };

        let Some(pos) = idx else {
            return Err(format!("No paired device matching '{sel}'"));
        };

        let removed = guard.devices.remove(pos);
        // Immediately revoke in the lock-free UDP receiver KeyRing
        self.key_ring.remove_key(removed.key_ring_slot);
        let _ = Self::persist_locked(&self.path, &guard.devices);
        Ok(removed.info)
    }

    fn persist_locked(path: &Path, devices: &[StoredDevice]) -> io::Result<()> {
        let mut out = String::from("# MobilePad paired devices (v1)\n");
        for dev in devices {
            out.push_str(&dev.info.device_id);
            out.push('\t');
            out.push_str(&base64url_encode(&dev.secret));
            out.push('\t');
            out.push_str(&dev.info.paired_at_unix.to_string());
            out.push('\t');
            out.push_str(&dev.info.device_name);
            out.push('\n');
        }
        fs::write(path, out)
    }
}

#[derive(Debug, Clone)]
pub enum AuthOutcome {
    NewlyPaired(PairedDeviceInfo),
    Reconnected(PairedDeviceInfo),
}

/// Load persisted PC tuning settings from `<data_dir>/settings.tsv` (falling back to defaults).
pub fn load_settings_file(data_dir: &Path) -> InjectionSettings {
    let mut s = InjectionSettings::default();
    let path = data_dir.join("settings.tsv");
    let Ok(text) = fs::read_to_string(path) else {
        return s;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let Ok(val) = v.trim().parse::<f32>() else {
            continue;
        };
        match k.trim() {
            "mouse_sensitivity" => s.mouse_sensitivity = val,
            "gyro_sensitivity_x" => s.gyro_sensitivity_x = val,
            "gyro_sensitivity_y" => s.gyro_sensitivity_y = val,
            "gyro_deadzone_dps" => s.gyro_deadzone_dps = val,
            "gyro_smoothing" => s.gyro_smoothing = val,
            "stick_deadzone" => s.stick_deadzone = val,
            _ => {}
        }
    }
    s.sanitized()
}

/// Persist sanitized PC tuning settings to `<data_dir>/settings.tsv`.
pub fn save_settings_file(data_dir: &Path, settings: InjectionSettings) -> io::Result<()> {
    fs::create_dir_all(data_dir)?;
    let s = settings.sanitized();
    let content = format!(
        "# MobilePad PC tuning settings (v1)\n\
         mouse_sensitivity={:.4}\n\
         gyro_sensitivity_x={:.4}\n\
         gyro_sensitivity_y={:.4}\n\
         gyro_deadzone_dps={:.4}\n\
         gyro_smoothing={:.4}\n\
         stick_deadzone={:.4}\n",
        s.mouse_sensitivity,
        s.gyro_sensitivity_x,
        s.gyro_sensitivity_y,
        s.gyro_deadzone_dps,
        s.gyro_smoothing,
        s.stick_deadzone,
    );
    fs::write(data_dir.join("settings.tsv"), content)
}

/// Configuration for [`ControlServer`].
#[derive(Clone)]
pub struct ControlConfig {
    pub tcp_bind_addr: SocketAddr,
    pub udp_port: u16,
    pub pc_name: String,
    pub advertise_ip: IpAddr,
    pub enable_mdns: bool,
    pub settings: Arc<AtomicInjectionSettings>,
    pub settings_dir: Option<PathBuf>,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            tcp_bind_addr: SocketAddr::from(([0, 0, 0, 0], DEFAULT_TCP_PORT)),
            udp_port: DEFAULT_UDP_PORT,
            pc_name: detect_pc_name(),
            advertise_ip: IpAddr::V4(detect_best_lan_ipv4()),
            enable_mdns: true,
            settings: Arc::new(AtomicInjectionSettings::default()),
            settings_dir: None,
        }
    }
}

/// Async TCP pairing/reconnect server + mDNS advertiser running on a background Tokio runtime
/// (strictly off the UDP receiver hot path).
pub struct ControlServer {
    local_tcp_addr: SocketAddr,
    mdns_active: bool,
    shutdown_tx: Option<watch::Sender<bool>>,
    mdns_daemon: Option<(ServiceDaemon, String)>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl ControlServer {
    pub fn start(
        config: ControlConfig,
        store: Arc<PairedDeviceStore>,
        on_event: Arc<dyn Fn(ControlEvent) + Send + Sync>,
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("mobilepad-ctrl")
            .enable_all()
            .build()?;

        let listener = runtime.block_on(TcpListener::bind(config.tcp_bind_addr))?;
        let local_tcp_addr = listener.local_addr()?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        // Advertise `_mobilepad._tcp.local.` via mdns-sd
        let mut mdns_daemon = None;
        let mut mdns_active = false;
        if config.enable_mdns {
            if let Ok(daemon) = ServiceDaemon::new() {
                let host_label: String = config
                    .pc_name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                let host_name = if host_label.is_empty() {
                    "mobilepad.local.".to_string()
                } else {
                    format!("{host_label}.local.")
                };
                let udp_str = config.udp_port.to_string();
                let props = [
                    ("v", "1"),
                    ("udp", udp_str.as_str()),
                    ("name", config.pc_name.as_str()),
                ];
                if let Ok(info) = ServiceInfo::new(
                    MDNS_SERVICE_TYPE,
                    &config.pc_name,
                    &host_name,
                    config.advertise_ip,
                    local_tcp_addr.port(),
                    &props[..],
                ) {
                    let info = info.enable_addr_auto();
                    let fullname = info.get_fullname().to_string();
                    if daemon.register(info).is_ok() {
                        mdns_daemon = Some((daemon, fullname));
                        mdns_active = true;
                    }
                }
            }
        }

        let udp_port = config.udp_port;
        let pc_name = config.pc_name.clone();
        let shared_settings = Arc::clone(&config.settings);
        let settings_dir = config.settings_dir.clone();

        runtime.spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let st = Arc::clone(&store);
                                let cb = Arc::clone(&on_event);
                                let name = pc_name.clone();
                                let settings = Arc::clone(&shared_settings);
                                let sdir = settings_dir.clone();
                                tokio::spawn(async move {
                                    handle_tcp_client(stream, peer, udp_port, &name, st, settings, sdir, cb).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_tcp_addr,
            mdns_active,
            shutdown_tx: Some(shutdown_tx),
            mdns_daemon,
            runtime: Some(runtime),
        })
    }

    pub fn local_tcp_addr(&self) -> SocketAddr {
        self.local_tcp_addr
    }

    pub fn mdns_active(&self) -> bool {
        self.mdns_active
    }

    pub fn shutdown(mut self) {
        self.shutdown_internal();
    }

    fn shutdown_internal(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some((daemon, fullname)) = self.mdns_daemon.take() {
            let _ = daemon.unregister(&fullname);
            let _ = daemon.shutdown();
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_millis(500));
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

#[derive(Debug, Clone)]
pub enum ControlEvent {
    NewlyPaired {
        device: PairedDeviceInfo,
        peer: SocketAddr,
    },
    Reconnected {
        device: PairedDeviceInfo,
        peer: SocketAddr,
    },
    SettingsUpdated {
        device: PairedDeviceInfo,
        settings: InjectionSettings,
        peer: SocketAddr,
    },
    Rejected {
        peer: SocketAddr,
        reason: String,
    },
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Extract a flat JSON string field `"key":"value"` (handles basic escapes).
fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;

    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

/// Extract a flat JSON integer field `"key":123`.
fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// Extract a flat JSON floating-point field `"key":1.25`.
fn extract_json_f32(json: &str, key: &str) -> Option<f32> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E'))
        .collect();
    if token.is_empty() {
        return None;
    }
    token.parse::<f32>().ok().filter(|v| v.is_finite())
}

fn format_settings_json_fields(s: InjectionSettings) -> String {
    let s = s.sanitized();
    format!(
        "\"mouse_sens\":{:.3},\"gyro_sens_x\":{:.2},\"gyro_sens_y\":{:.2},\"gyro_deadzone\":{:.2},\"gyro_smoothing\":{:.3},\"stick_deadzone\":{:.3}",
        s.mouse_sensitivity,
        s.gyro_sensitivity_x,
        s.gyro_sensitivity_y,
        s.gyro_deadzone_dps,
        s.gyro_smoothing,
        s.stick_deadzone,
    )
}

async fn handle_tcp_client(
    stream: TcpStream,
    peer: SocketAddr,
    udp_port: u16,
    pc_name: &str,
    store: Arc<PairedDeviceStore>,
    settings: Arc<AtomicInjectionSettings>,
    settings_dir: Option<PathBuf>,
    on_event: Arc<dyn Fn(ControlEvent) + Send + Sync>,
) {
    let _ = stream.set_nodelay(true);
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    let read_res = tokio::time::timeout(Duration::from_secs(5), buf_reader.read_line(&mut line)).await;
    let Ok(Ok(n)) = read_res else {
        return;
    };
    if n == 0 || line.len() > 2048 {
        return;
    }

    let trimmed = line.trim();

    if let Some(json_part) = trimmed.strip_prefix("SETTINGS").map(str::trim) {
        let Some(device_id) = extract_json_string(json_part, "device_id") else {
            let _ = writer
                .write_all(b"ERR {\"code\":\"bad_request\",\"message\":\"Missing device_id\"}\n")
                .await;
            return;
        };
        let Some(proof) = extract_json_string(json_part, "proof") else {
            let _ = writer
                .write_all(b"ERR {\"code\":\"bad_request\",\"message\":\"Missing proof\"}\n")
                .await;
            return;
        };

        match store.verify_paired_device(&device_id, &proof) {
            Ok(device) => {
                let updated = settings.update(|s| {
                    if let Some(v) = extract_json_f32(json_part, "mouse_sens") {
                        s.mouse_sensitivity = v;
                    }
                    if let Some(v) = extract_json_f32(json_part, "gyro_sens_x") {
                        s.gyro_sensitivity_x = v;
                    }
                    if let Some(v) = extract_json_f32(json_part, "gyro_sens_y") {
                        s.gyro_sensitivity_y = v;
                    }
                    if let Some(v) = extract_json_f32(json_part, "gyro_deadzone") {
                        s.gyro_deadzone_dps = v;
                    }
                    if let Some(v) = extract_json_f32(json_part, "gyro_smoothing") {
                        s.gyro_smoothing = v;
                    }
                    if let Some(v) = extract_json_f32(json_part, "stick_deadzone") {
                        s.stick_deadzone = v;
                    }
                });
                if let Some(ref dir) = settings_dir {
                    let _ = save_settings_file(dir, updated);
                }
                let reply = format!("OK {{{}}}\n", format_settings_json_fields(updated));
                let _ = writer.write_all(reply.as_bytes()).await;
                on_event(ControlEvent::SettingsUpdated {
                    device,
                    settings: updated,
                    peer,
                });
            }
            Err(reason) => {
                let reply = format!(
                    "ERR {{\"code\":\"unauthorized\",\"message\":\"{}\"}}\n",
                    json_escape(reason)
                );
                let _ = writer.write_all(reply.as_bytes()).await;
                on_event(ControlEvent::Rejected {
                    peer,
                    reason: reason.to_string(),
                });
            }
        }
        return;
    }

    let Some(json_part) = trimmed.strip_prefix("HELLO").map(str::trim) else {
        let _ = writer
            .write_all(b"ERR {\"code\":\"bad_request\",\"message\":\"Expected HELLO or SETTINGS\"}\n")
            .await;
        return;
    };

    let version = extract_json_u64(json_part, "protocol_version").unwrap_or(0);
    if version != PROTOCOL_VERSION as u64 {
        let _ = writer
            .write_all(
                b"ERR {\"code\":\"unsupported_version\",\"message\":\"Expected protocol_version 1\"}\n",
            )
            .await;
        on_event(ControlEvent::Rejected {
            peer,
            reason: format!("unsupported protocol_version {version}"),
        });
        return;
    }

    let Some(device_id) = extract_json_string(json_part, "device_id") else {
        let _ = writer
            .write_all(b"ERR {\"code\":\"bad_request\",\"message\":\"Missing device_id\"}\n")
            .await;
        return;
    };
    let device_name =
        extract_json_string(json_part, "device_name").unwrap_or_else(|| "Android".to_string());
    let Some(proof) = extract_json_string(json_part, "proof") else {
        let _ = writer
            .write_all(b"ERR {\"code\":\"bad_request\",\"message\":\"Missing proof\"}\n")
            .await;
        return;
    };

    match store.authenticate_hello(&device_id, &device_name, &proof) {
        Ok(AuthOutcome::NewlyPaired(device)) => {
            let s_json = format_settings_json_fields(settings.load());
            let reply = format!(
                "OK {{\"udp_port\":{udp_port},\"pc_name\":\"{}\",{s_json}}}\n",
                json_escape(pc_name)
            );
            let _ = writer.write_all(reply.as_bytes()).await;
            on_event(ControlEvent::NewlyPaired { device, peer });
        }
        Ok(AuthOutcome::Reconnected(device)) => {
            let s_json = format_settings_json_fields(settings.load());
            let reply = format!(
                "OK {{\"udp_port\":{udp_port},\"pc_name\":\"{}\",{s_json}}}\n",
                json_escape(pc_name)
            );
            let _ = writer.write_all(reply.as_bytes()).await;
            on_event(ControlEvent::Reconnected { device, peer });
        }
        Err(reason) => {
            let reply = format!(
                "ERR {{\"code\":\"unauthorized\",\"message\":\"{}\"}}\n",
                json_escape(reason)
            );
            let _ = writer.write_all(reply.as_bytes()).await;
            on_event(ControlEvent::Rejected {
                peer,
                reason: reason.to_string(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::kdf::{compute_hello_proof, proof_to_hex};
    use protocol::{encode, Packet};
    use receiver::{InputInjector, ReceiverConfig, UdpReceiver};
    use std::io::{BufRead, Write};
    use std::net::TcpStream as StdTcpStream;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct CountMouseInjector {
        dx: Arc<AtomicI64>,
    }

    impl InputInjector for CountMouseInjector {
        fn inject_delta(&mut self, delta: &protocol::InputDelta) -> u32 {
            self.dx.fetch_add(delta.mouse_dx as i64, Ordering::Relaxed);
            u32::from(delta.mouse_dx != 0)
        }
        fn release_buttons(&mut self, _held: u64) -> u32 {
            0
        }
    }

    fn send_tcp_hello(addr: SocketAddr, device_id: &str, device_name: &str, key: &SessionKey) -> String {
        let proof = proof_to_hex(&compute_hello_proof(key, device_id));
        let mut stream = StdTcpStream::connect(addr).expect("tcp connect");
        let line = format!(
            "HELLO {{\"device_id\":\"{device_id}\",\"device_name\":\"{device_name}\",\"protocol_version\":1,\"proof\":\"{proof}\"}}\n"
        );
        stream.write_all(line.as_bytes()).unwrap();
        let mut reader = std::io::BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        resp
    }

    #[test]
    fn full_m3_pair_reconnect_udp_and_revoke_flow() {
        let tmp_dir = std::env::temp_dir().join(format!("mobilepad_m3_test_{}", unix_now()));
        let _ = fs::remove_dir_all(&tmp_dir);

        let key_ring = Arc::new(KeyRing::new());
        let store = Arc::new(PairedDeviceStore::load(&tmp_dir, Arc::clone(&key_ring)).unwrap());

        let dx_counter = Arc::new(AtomicI64::new(0));
        let rx = UdpReceiver::start_with_injector(
            ReceiverConfig::with_key_ring(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                Arc::clone(&key_ring),
            ),
            CountMouseInjector {
                dx: Arc::clone(&dx_counter),
            },
        )
        .unwrap();
        let udp_addr = rx.local_addr();

        let ctrl = ControlServer::start(
            ControlConfig {
                tcp_bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                udp_port: udp_addr.port(),
                pc_name: "TestPC".to_string(),
                advertise_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                enable_mdns: false,
                settings: Arc::new(AtomicInjectionSettings::default()),
                settings_dir: Some(tmp_dir.clone()),
            },
            Arc::clone(&store),
            Arc::new(|_| {}),
        )
        .unwrap();
        let tcp_addr = ctrl.local_tcp_addr();

        // 1. Unpaired device rejected over TCP
        let rogue_key = derive_session_key(&[0x99; 16]);
        let bad_resp = send_tcp_hello(tcp_addr, "rogue-1", "Rogue", &rogue_key);
        assert!(bad_resp.starts_with("ERR "), "got: {bad_resp}");

        // 2. Generate QR invite and pair phone
        let invite = store
            .start_pairing(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_addr.port(), "TestPC")
            .unwrap();
        assert!(invite.uri.starts_with("mobilepad://127.0.0.1:"));
        assert!(!invite.qr_terminal.is_empty());

        let derived_key = derive_session_key(&invite.secret);
        let pair_resp = send_tcp_hello(tcp_addr, "phone-01", "POCO F5", &derived_key);
        assert!(
            pair_resp.starts_with("OK ") && pair_resp.contains(&udp_addr.port().to_string()),
            "got: {pair_resp}"
        );
        assert_eq!(store.count(), 1);

        // 3. Paired phone establishes baseline then moves mouse over UDP using derived HKDF session key
        let udp_client = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut ebuf = [0u8; 64];
        udp_client
            .send_to(
                &encode(&Packet { seq: 1, mouse_x: 10, ..Packet::default() }, &derived_key),
                udp_addr,
            )
            .unwrap();
        // Sync barrier so baseline packet (seq 1) is applied before relative delta packet (seq 2)
        udp_client
            .send_to(&encode(&Packet::echo_request(1, 122), &derived_key), udp_addr)
            .unwrap();
        udp_client.recv_from(&mut ebuf).expect("baseline sync echo");

        udp_client
            .send_to(
                &encode(&Packet { seq: 2, mouse_x: 60, ..Packet::default() }, &derived_key),
                udp_addr,
            )
            .unwrap();
        udp_client
            .send_to(&encode(&Packet::echo_request(2, 123), &derived_key), udp_addr)
            .unwrap();
        udp_client.recv_from(&mut ebuf).expect("paired echo reply");
        assert_eq!(dx_counter.load(Ordering::Relaxed), 50);

        // 4. Reconnect later after simulated phone force-close (phone restarts at seq=1 while PC had seq=2+)
        let reconn_resp = send_tcp_hello(tcp_addr, "phone-01", "POCO F5", &derived_key);
        assert!(reconn_resp.starts_with("OK "), "got: {reconn_resp}");

        // Phone restarted: sends seq=1 (baseline) then seq=2 (+75 px) -> MUST work immediately!
        udp_client
            .send_to(
                &encode(&Packet { seq: 1, mouse_x: 0, ..Packet::default() }, &derived_key),
                udp_addr,
            )
            .unwrap();
        udp_client
            .send_to(&encode(&Packet::echo_request(3, 124), &derived_key), udp_addr)
            .unwrap();
        udp_client.recv_from(&mut ebuf).expect("post-restart baseline echo");

        udp_client
            .send_to(
                &encode(&Packet { seq: 2, mouse_x: 75, ..Packet::default() }, &derived_key),
                udp_addr,
            )
            .unwrap();
        udp_client
            .send_to(&encode(&Packet::echo_request(4, 125), &derived_key), udp_addr)
            .unwrap();
        udp_client.recv_from(&mut ebuf).expect("post-restart move echo");
        assert_eq!(dx_counter.load(Ordering::Relaxed), 125); // 50 + 75

        // 5. Persistence across store reload preserves paired device
        let reload_ring = Arc::new(KeyRing::new());
        let reloaded = PairedDeviceStore::load(&tmp_dir, reload_ring).unwrap();
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.list()[0].device_name, "POCO F5");

        // 6. Revoke device: TCP reconnect rejected AND UDP mouse movement stops immediately
        let revoked = store.revoke("1").unwrap();
        assert_eq!(revoked.device_id, "phone-01");
        assert_eq!(store.count(), 0);

        let revoked_tcp = send_tcp_hello(tcp_addr, "phone-01", "POCO F5", &derived_key);
        assert!(revoked_tcp.starts_with("ERR "), "got: {revoked_tcp}");

        udp_client
            .send_to(
                &encode(&Packet { seq: 3, mouse_x: 500, ..Packet::default() }, &derived_key),
                udp_addr,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(dx_counter.load(Ordering::Relaxed), 125);
        assert!(rx.stats().snapshot().invalid_packets >= 1);

        ctrl.shutdown();
        rx.stop_and_join();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn live_tcp_settings_sync_persists_and_rejects_revoked_device() {
        let tmp_dir = std::env::temp_dir().join(format!("mobilepad_settings_test_{}", unix_now()));
        let _ = fs::remove_dir_all(&tmp_dir);

        let key_ring = Arc::new(KeyRing::new());
        let store = Arc::new(PairedDeviceStore::load(&tmp_dir, Arc::clone(&key_ring)).unwrap());
        let shared_settings = Arc::new(AtomicInjectionSettings::default());

        let ctrl = ControlServer::start(
            ControlConfig {
                tcp_bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                udp_port: 47801,
                pc_name: "SettingsPC".to_string(),
                advertise_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                enable_mdns: false,
                settings: Arc::clone(&shared_settings),
                settings_dir: Some(tmp_dir.clone()),
            },
            Arc::clone(&store),
            Arc::new(|_| {}),
        )
        .unwrap();
        let tcp_addr = ctrl.local_tcp_addr();

        // Pair a device
        let invite = store
            .start_pairing(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_addr.port(), "SettingsPC")
            .unwrap();
        let key = derive_session_key(&invite.secret);
        let hello_resp = send_tcp_hello(tcp_addr, "phone-s1", "POCO F5", &key);
        assert!(hello_resp.starts_with("OK "));
        assert!(hello_resp.contains("\"mouse_sens\":1.000"));

        // Send authenticated SETTINGS update
        let send_settings = |dev_id: &str, k: &SessionKey, body: &str| -> String {
            let proof = proof_to_hex(&compute_hello_proof(k, dev_id));
            let mut stream = StdTcpStream::connect(tcp_addr).unwrap();
            let line = format!(
                "SETTINGS {{\"device_id\":\"{dev_id}\",\"proof\":\"{proof}\",{body}}}\n"
            );
            stream.write_all(line.as_bytes()).unwrap();
            let mut reader = std::io::BufReader::new(stream);
            let mut resp = String::new();
            reader.read_line(&mut resp).unwrap();
            resp
        };

        let ok_resp = send_settings(
            "phone-s1",
            &key,
            "\"mouse_sens\":2.25,\"gyro_sens_x\":18.5,\"gyro_sens_y\":14.0,\"gyro_deadzone\":0.8,\"gyro_smoothing\":0.2,\"stick_deadzone\":0.08",
        );
        assert!(ok_resp.starts_with("OK "), "got: {ok_resp}");

        let live = shared_settings.load();
        assert!((live.mouse_sensitivity - 2.25).abs() < 1e-4);
        assert!((live.gyro_sensitivity_x - 18.5).abs() < 1e-4);
        assert!((live.gyro_sensitivity_y - 14.0).abs() < 1e-4);
        assert!((live.gyro_deadzone_dps - 0.8).abs() < 1e-4);
        assert!((live.gyro_smoothing - 0.2).abs() < 1e-4);
        assert!((live.stick_deadzone - 0.08).abs() < 1e-4);

        // Persisted to settings.tsv and reloads identically
        let reloaded = load_settings_file(&tmp_dir);
        assert!((reloaded.mouse_sensitivity - 2.25).abs() < 1e-3);
        assert!((reloaded.gyro_sensitivity_x - 18.5).abs() < 1e-3);
        assert!((reloaded.stick_deadzone - 0.08).abs() < 1e-3);

        // Revoked device MUST be rejected from changing PC settings
        store.revoke("1").unwrap();
        let denied = send_settings("phone-s1", &key, "\"mouse_sens\":9.9");
        assert!(denied.starts_with("ERR "), "got: {denied}");
        assert!((shared_settings.load().mouse_sensitivity - 2.25).abs() < 1e-4);

        ctrl.shutdown();
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
