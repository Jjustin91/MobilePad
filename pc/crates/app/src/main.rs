//! MobilePad PC Companion CLI (Milestone M5)
//!
//! - UDP receiver on dedicated `TIME_CRITICAL` thread (port 47801) backed by lock-free `KeyRing`
//! - Mouse/Keyboard (`SendInput`) + Virtual Xbox 360 Gamepad (`ViGEmBus`) with lock-free mode switching
//! - Async TCP pairing & reconnect server (port 47800) + mDNS `_mobilepad._tcp.local.`
//! - Terminal QR code pairing + visible paired-devices list with instant `revoke`

use std::io::{self, BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use control::{
    default_data_dir, detect_best_lan_ipv4, detect_pc_name, ControlConfig, ControlEvent,
    ControlServer, PairedDeviceStore, MDNS_SERVICE_TYPE,
};
use protocol::{SessionKey, DEFAULT_TCP_PORT, DEFAULT_UDP_PORT};
#[cfg(debug_assertions)]
use receiver::FaultInjectionConfig;
#[cfg(windows)]
use receiver::{GamepadHandoff, HybridInjector, ViGEmGamepad, WindowsSendInputInjector};
use receiver::{
    install_ctrl_c_handler, InjectionMode, InjectionSettings, KeyRing, NoopInjector,
    ReceiverConfig, UdpReceiver,
};

struct CliOptions {
    bind_ip: IpAddr,
    udp_port: u16,
    tcp_port: u16,
    advertise_ip: IpAddr,
    pc_name: String,
    data_dir: PathBuf,
    inject: bool,
    mode: InjectionMode,
    settings: InjectionSettings,
    enable_mdns: bool,
    dev_test_key: bool,
    show_qr_on_start: bool,
    quiet_echo: bool,
    #[cfg(debug_assertions)]
    fault: FaultInjectionConfig,
}

fn parse_pct(flag: &str, val: &str) -> Result<u8, String> {
    let n = val
        .parse::<u8>()
        .map_err(|_| format!("Invalid percentage for {flag}: {val}"))?;
    if n > 100 {
        return Err(format!("{flag} must be in 0..=100, got {n}"));
    }
    Ok(n)
}

fn parse_args() -> Result<CliOptions, String> {
    let mut bind_ip: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut udp_port: u16 = DEFAULT_UDP_PORT;
    let mut tcp_port: u16 = DEFAULT_TCP_PORT;
    let mut advertise_ip: Option<IpAddr> = None;
    let mut pc_name = detect_pc_name();
    let mut data_dir = default_data_dir();
    let mut inject = true;
    let mut mode = InjectionMode::MouseKeyboard;
    let mut settings = InjectionSettings::default();
    let mut enable_mdns = true;
    let mut dev_test_key = false;
    let mut show_qr_on_start = false;
    let mut quiet_echo = false;
    #[cfg(debug_assertions)]
    let mut fault = FaultInjectionConfig::default();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" | "-p" => {
                let val = args.next().ok_or("Missing value for --port")?;
                udp_port = val
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid UDP port: {val}"))?;
            }
            "--tcp-port" => {
                let val = args.next().ok_or("Missing value for --tcp-port")?;
                tcp_port = val
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid TCP port: {val}"))?;
            }
            "--bind" | "-b" => {
                let val = args.next().ok_or("Missing value for --bind")?;
                let parsed: SocketAddr = val
                    .parse()
                    .map_err(|_| format!("Invalid bind address (expected ip:port): {val}"))?;
                bind_ip = parsed.ip();
                udp_port = parsed.port();
            }
            "--advertise-ip" => {
                let val = args.next().ok_or("Missing value for --advertise-ip")?;
                advertise_ip = Some(
                    val.parse::<IpAddr>()
                        .map_err(|_| format!("Invalid IP address: {val}"))?,
                );
            }
            "--name" => {
                pc_name = args.next().ok_or("Missing value for --name")?;
            }
            "--data-dir" => {
                data_dir = PathBuf::from(args.next().ok_or("Missing value for --data-dir")?);
            }
            "--sensitivity" | "-s" => {
                let val = args.next().ok_or("Missing value for --sensitivity")?;
                let v = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid sensitivity: {val}"))?;
                if !v.is_finite() || v <= 0.0 {
                    return Err(format!("--sensitivity must be > 0, got {v}"));
                }
                settings.mouse_sensitivity = v;
            }
            "--gyro-sens" => {
                let val = args.next().ok_or("Missing value for --gyro-sens")?;
                let v = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid --gyro-sens: {val}"))?;
                if !v.is_finite() || v <= 0.0 {
                    return Err(format!("--gyro-sens must be > 0, got {v}"));
                }
                settings.gyro_sensitivity_x = v;
                settings.gyro_sensitivity_y = v;
            }
            "--gyro-sens-x" => {
                let val = args.next().ok_or("Missing value for --gyro-sens-x")?;
                let v = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid --gyro-sens-x: {val}"))?;
                if !v.is_finite() || v <= 0.0 {
                    return Err(format!("--gyro-sens-x must be > 0, got {v}"));
                }
                settings.gyro_sensitivity_x = v;
            }
            "--gyro-sens-y" => {
                let val = args.next().ok_or("Missing value for --gyro-sens-y")?;
                let v = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid --gyro-sens-y: {val}"))?;
                if !v.is_finite() || v <= 0.0 {
                    return Err(format!("--gyro-sens-y must be > 0, got {v}"));
                }
                settings.gyro_sensitivity_y = v;
            }
            "--gyro-deadzone" => {
                let val = args.next().ok_or("Missing value for --gyro-deadzone")?;
                let v = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid --gyro-deadzone: {val}"))?;
                if !v.is_finite() || v < 0.0 {
                    return Err(format!("--gyro-deadzone must be >= 0, got {v}"));
                }
                settings.gyro_deadzone_dps = v;
            }
            "--gyro-smoothing" => {
                let val = args.next().ok_or("Missing value for --gyro-smoothing")?;
                let v = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid --gyro-smoothing: {val}"))?;
                if !v.is_finite() || !(0.0..=0.95).contains(&v) {
                    return Err(format!("--gyro-smoothing must be in 0.0..=0.95, got {v}"));
                }
                settings.gyro_smoothing = v;
            }
            "--mode" | "-m" => {
                let val = args.next().ok_or("Missing value for --mode")?;
                mode = InjectionMode::parse_str(&val).ok_or_else(|| {
                    format!("Invalid --mode '{val}' (expected `mouse_keyboard`/`mk` or `gamepad`)")
                })?;
            }
            "--stick-deadzone" => {
                let val = args.next().ok_or("Missing value for --stick-deadzone")?;
                let v = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid --stick-deadzone: {val}"))?;
                if !v.is_finite() || !(0.0..=0.5).contains(&v) {
                    return Err(format!("--stick-deadzone must be in 0.0..=0.5, got {v}"));
                }
                settings.stick_deadzone = v;
            }
            "--no-inject" => inject = false,
            "--no-mdns" => enable_mdns = false,
            "--pair" => show_qr_on_start = true,
            "--dev-test-key" => dev_test_key = true,
            "--quiet-echo" => quiet_echo = true,
            #[cfg(debug_assertions)]
            "--drop-pct" => {
                let val = args.next().ok_or("Missing value for --drop-pct")?;
                fault.drop_pct = parse_pct("--drop-pct", &val)?;
            }
            #[cfg(debug_assertions)]
            "--dup-pct" => {
                let val = args.next().ok_or("Missing value for --dup-pct")?;
                fault.dup_pct = parse_pct("--dup-pct", &val)?;
            }
            #[cfg(debug_assertions)]
            "--reorder-pct" => {
                let val = args.next().ok_or("Missing value for --reorder-pct")?;
                fault.reorder_pct = parse_pct("--reorder-pct", &val)?;
            }
            "--help" | "-h" => {
                println!("MobilePad PC Companion (M5)");
                println!("Usage: mobilepad-pc [OPTIONS]");
                println!("  -m, --mode <MODE>          Injection mode: `mk`/`mouse_keyboard` (default) or `gamepad`");
                println!("  -p, --port <PORT>          UDP input port (default: {DEFAULT_UDP_PORT})");
                println!("      --tcp-port <PORT>      TCP pairing port (default: {DEFAULT_TCP_PORT})");
                println!("  -b, --bind <IP:PORT>       Explicit UDP bind address");
                println!("      --advertise-ip <IP>    IP embedded in QR code (auto-detected if omitted)");
                println!("      --name <NAME>          PC display name in QR/mDNS");
                println!("      --data-dir <DIR>       Directory for paired_devices.tsv");
                println!("  -s, --sensitivity <FLOAT>  Touchpad mouse sensitivity (default: 1.0)");
                println!("      --gyro-sens <FLOAT>    Gyro X & Y sensitivity in counts/deg (default: 12.0)");
                println!("      --gyro-sens-x <FLOAT>  Gyro X sensitivity in counts/deg");
                println!("      --gyro-sens-y <FLOAT>  Gyro Y sensitivity in counts/deg");
                println!("      --gyro-deadzone <DPS>  Gyro stillness deadzone in deg/s (default: 1.2)");
                println!("      --gyro-smoothing <0..0.95> Gyro low-pass smoothing (default: 0.0 = off)");
                println!("      --stick-deadzone <0..0.5>  PC radial stick deadzone in gamepad mode (default: 0.0)");
                println!("      --pair                 Always display a fresh pairing QR on startup");
                println!("      --no-mdns              Disable mDNS advertisement");
                println!("      --no-inject            Receive & verify without injecting input");
                println!("      --dev-test-key         Also accept M0/M1 fixed test key (dev only)");
                println!("      --quiet-echo           Suppress echo packet logs in debug builds");
                #[cfg(debug_assertions)]
                {
                    println!("      --drop-pct <0..100>    [DEBUG] Randomly drop N% of input packets");
                    println!("      --dup-pct <0..100>     [DEBUG] Randomly duplicate N% of input packets");
                    println!("      --reorder-pct <0..100> [DEBUG] Randomly reorder N% of input packets");
                }
                println!("  -h, --help                 Show this help message");
                std::process::exit(0);
            }
            other => {
                return Err(format!("Unknown argument: {other} (use --help)"));
            }
        }
    }

    #[cfg(not(debug_assertions))]
    let _ = parse_pct;

    Ok(CliOptions {
        bind_ip,
        udp_port,
        tcp_port,
        advertise_ip: advertise_ip.unwrap_or_else(|| IpAddr::V4(detect_best_lan_ipv4())),
        pc_name,
        data_dir,
        inject,
        mode,
        settings,
        enable_mdns,
        dev_test_key,
        show_qr_on_start,
        quiet_echo,
        #[cfg(debug_assertions)]
        fault,
    })
}

fn print_paired_devices(store: &PairedDeviceStore) {
    let devices = store.list();
    println!("=== Paired Devices ({}) ===", devices.len());
    if devices.is_empty() {
        println!("  (none paired yet — scan the QR code or type `pair`)");
    } else {
        for (i, d) in devices.iter().enumerate() {
            println!("  [{}] {}  (id: {})", i + 1, d.device_name, d.device_id);
        }
    }
    println!();
}

fn print_pairing_qr(store: &PairedDeviceStore, advertise_ip: IpAddr, tcp_port: u16, pc_name: &str) {
    match store.start_pairing(advertise_ip, tcp_port, pc_name) {
        Ok(invite) => {
            println!("=== Scan QR Code in MobilePad to Pair ===");
            println!("{}", invite.qr_terminal);
            println!("URI: {}", invite.uri);
            println!("(For USB tethering, run with `--advertise-ip <USB_IP>` or enter IP manually in app)\n");
        }
        Err(e) => eprintln!("Failed to generate pairing QR: {e}"),
    }
}

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let key_ring = Arc::new(KeyRing::new());
    if opts.dev_test_key {
        key_ring.add_key(SessionKey::m0_test_key());
    }

    let store = match PairedDeviceStore::load(&opts.data_dir, Arc::clone(&key_ring)) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("Failed to load paired devices from {:?}: {e}", opts.data_dir);
            std::process::exit(1);
        }
    };

    let active_mode = Arc::new(AtomicU8::new(opts.mode as u8));
    #[cfg(windows)]
    let gamepad_handoff = Arc::new(GamepadHandoff::<ViGEmGamepad>::new());

    #[cfg(windows)]
    let mut xbox_user_index: Option<u32> = None;

    let udp_bind = SocketAddr::new(opts.bind_ip, opts.udp_port);
    let mut rx_cfg = ReceiverConfig::with_key_ring(udp_bind, Arc::clone(&key_ring));
    rx_cfg.inject = opts.inject;
    rx_cfg.settings = opts.settings;
    #[cfg(debug_assertions)]
    {
        rx_cfg.fault = opts.fault;
    }

    let rx_result = if !opts.inject {
        UdpReceiver::start_with_injector(rx_cfg, NoopInjector)
    } else {
        #[cfg(windows)]
        {
            let initial_pad = if opts.mode == InjectionMode::Gamepad {
                match ViGEmGamepad::connect(opts.settings.stick_deadzone) {
                    Ok(mut pad) => {
                        xbox_user_index = pad.user_index();
                        Some(pad)
                    }
                    Err(e) => {
                        eprintln!("\n[ERROR] {e}");
                        eprintln!(
                            "Tip: Run without `--mode gamepad` (or with `--mode mk`) to use Mouse/Keyboard mode without ViGEmBus.\n"
                        );
                        std::process::exit(1);
                    }
                }
            } else {
                None
            };

            let injector = HybridInjector::new(
                WindowsSendInputInjector::new(opts.settings),
                Arc::clone(&active_mode),
                Arc::clone(&gamepad_handoff),
                initial_pad,
            );
            UdpReceiver::start_with_injector(rx_cfg, injector)
        }
        #[cfg(not(windows))]
        {
            if opts.mode == InjectionMode::Gamepad {
                eprintln!("\n[ERROR] {}", receiver::ViGEmError::UnsupportedPlatform);
                std::process::exit(1);
            }
            UdpReceiver::start_with_injector(rx_cfg, NoopInjector)
        }
    };

    #[cfg(debug_assertions)]
    let mut rx = match rx_result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to bind UDP {udp_bind}: {e}");
            std::process::exit(1);
        }
    };

    #[cfg(not(debug_assertions))]
    let rx = match rx_result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to bind UDP {udp_bind}: {e}");
            std::process::exit(1);
        }
    };

    let store_for_cb = Arc::clone(&store);
    let ctrl = match ControlServer::start(
        ControlConfig {
            tcp_bind_addr: SocketAddr::new(opts.bind_ip, opts.tcp_port),
            udp_port: rx.local_addr().port(),
            pc_name: opts.pc_name.clone(),
            advertise_ip: opts.advertise_ip,
            enable_mdns: opts.enable_mdns,
        },
        Arc::clone(&store),
        Arc::new(move |ev| match ev {
            ControlEvent::NewlyPaired { device, peer } => {
                println!(
                    "\n[PAIR] Paired '{}' (id: {}) from {} — ready for UDP input!",
                    device.device_name, device.device_id, peer
                );
                print_paired_devices(&store_for_cb);
            }
            ControlEvent::Reconnected { device, peer } => {
                println!(
                    "\n[CONN] Reconnected '{}' (id: {}) from {}",
                    device.device_name, device.device_id, peer
                );
            }
            ControlEvent::Rejected { peer, reason } => {
                println!("\n[AUTH] Rejected TCP HELLO from {peer}: {reason}");
            }
        }),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to start TCP control server on port {}: {e}", opts.tcp_port);
            rx.stop_and_join();
            std::process::exit(1);
        }
    };

    let stop = rx.stop_flag();
    install_ctrl_c_handler(stop.clone());

    thread::sleep(Duration::from_millis(20));
    let init_stats = rx.stats().snapshot();

    println!("MobilePad PC Companion (M5)");
    println!("  PC Name          : {}", opts.pc_name);
    println!("  UDP Input        : {}", rx.local_addr());
    println!("  TCP Pairing      : {}", ctrl.local_tcp_addr());
    println!("  Advertise IP     : {}", opts.advertise_ip);
    println!(
        "  mDNS             : {}",
        if ctrl.mdns_active() {
            format!("ACTIVE ({MDNS_SERVICE_TYPE})")
        } else {
            "disabled".to_string()
        }
    );
    println!(
        "  Active mode      : {}",
        match opts.mode {
            InjectionMode::MouseKeyboard => "Mouse/Keyboard (SendInput)".to_string(),
            InjectionMode::Gamepad => {
                #[cfg(windows)]
                {
                    if let Some(idx) = xbox_user_index {
                        format!(
                            "Gamepad (ViGEmBus Xbox 360, XInput slot #{}, stick_dz={:.2})",
                            idx + 1,
                            opts.settings.stick_deadzone
                        )
                    } else {
                        format!(
                            "Gamepad (ViGEmBus Xbox 360 connected, stick_dz={:.2})",
                            opts.settings.stick_deadzone
                        )
                    }
                }
                #[cfg(not(windows))]
                {
                    "Gamepad (unsupported platform)".to_string()
                }
            }
        }
    );
    println!(
        "  Input injection  : {}",
        if opts.inject {
            format!(
                "ENABLED (mouse={:.2}, gyro=({:.1},{:.1}) dz={:.1}°/s smooth={:.2}, stick_dz={:.2})",
                opts.settings.mouse_sensitivity,
                opts.settings.gyro_sensitivity_x,
                opts.settings.gyro_sensitivity_y,
                opts.settings.gyro_deadzone_dps,
                opts.settings.gyro_smoothing,
                opts.settings.stick_deadzone
            )
        } else {
            "DISABLED (--no-inject)".to_string()
        }
    );
    println!(
        "  Receiver priority: {} | Timer: {}",
        if init_stats.priority_elevated {
            "THREAD_PRIORITY_TIME_CRITICAL"
        } else {
            "default"
        },
        if init_stats.timer_period_set { "1 ms" } else { "default" }
    );
    if opts.dev_test_key {
        println!("  Auth mode        : Paired keys + DEV TEST KEY (--dev-test-key)");
    } else {
        println!("  Auth mode        : Strict paired HKDF-SHA256 keys only");
    }
    #[cfg(debug_assertions)]
    {
        println!("  Build profile    : DEBUG");
        if opts.fault.is_enabled() {
            println!(
                "  Fault injection  : drop={}% dup={}% reorder={}%",
                opts.fault.drop_pct, opts.fault.dup_pct, opts.fault.reorder_pct
            );
        }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = opts.quiet_echo;
        println!("  Build profile    : RELEASE");
    }
    println!();

    print_paired_devices(&store);
    if store.count() == 0 || opts.show_qr_on_start {
        print_pairing_qr(&store, opts.advertise_ip, ctrl.local_tcp_addr().port(), &opts.pc_name);
    }
    println!("Commands: `mode <mk|gamepad>` | `pair` | `list` | `revoke <num|id>` | `stats` | `quit` (or Ctrl+C)\n");

    // Off-hot-path interactive CLI command reader thread
    let cmd_stop = Arc::clone(&stop);
    let cmd_store = Arc::clone(&store);
    let cmd_stats = Arc::clone(rx.stats());
    let cmd_mode = Arc::clone(&active_mode);
    #[cfg(windows)]
    let cmd_handoff = Arc::clone(&gamepad_handoff);
    let cmd_inject = opts.inject;
    let cmd_stick_dz = opts.settings.stick_deadzone;
    let cmd_adv_ip = opts.advertise_ip;
    let cmd_tcp_port = ctrl.local_tcp_addr().port();
    let cmd_pc_name = opts.pc_name.clone();
    thread::Builder::new()
        .name("mobilepad-cli".to_string())
        .spawn(move || {
            let stdin = io::stdin();
            let mut line = String::new();
            let mut locked = stdin.lock();
            while !cmd_stop.load(Ordering::Acquire) {
                print!("mobilepad> ");
                let _ = io::stdout().flush();
                line.clear();
                match locked.read_line(&mut line) {
                    Ok(0) => break, // EOF
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let mut parts = trimmed.splitn(2, ' ');
                        let cmd = parts.next().unwrap_or("");
                        let arg = parts.next().unwrap_or("").trim();
                        match cmd {
                            "mode" => {
                                if arg.is_empty() {
                                    let cur = InjectionMode::from_u8(cmd_mode.load(Ordering::Acquire));
                                    #[cfg(windows)]
                                    let pad_attached = cmd_handoff.is_installed();
                                    #[cfg(not(windows))]
                                    let pad_attached = false;
                                    println!(
                                        "[MODE] Active mode: {} (ViGEm Xbox 360 attached: {})",
                                        cur.as_str(),
                                        if pad_attached { "yes" } else { "no" }
                                    );
                                } else {
                                    match InjectionMode::parse_str(arg) {
                                        Some(InjectionMode::MouseKeyboard) => {
                                            cmd_mode.store(
                                                InjectionMode::MouseKeyboard as u8,
                                                Ordering::Release,
                                            );
                                            println!("[MODE] Switched to Mouse/Keyboard mode (SendInput).");
                                        }
                                        Some(InjectionMode::Gamepad) => {
                                            if !cmd_inject {
                                                println!("[MODE] Input injection is disabled (--no-inject).");
                                                continue;
                                            }
                                            #[cfg(windows)]
                                            {
                                                if !cmd_handoff.is_installed() {
                                                    match ViGEmGamepad::connect(cmd_stick_dz) {
                                                        Ok(pad) => {
                                                            if cmd_handoff.install(pad).is_ok() {
                                                                cmd_mode.store(
                                                                    InjectionMode::Gamepad as u8,
                                                                    Ordering::Release,
                                                                );
                                                                println!(
                                                                    "[MODE] Virtual Xbox 360 controller connected via ViGEmBus. Switched to Gamepad mode."
                                                                );
                                                            }
                                                        }
                                                        Err(e) => {
                                                            println!("[ERROR] {e}");
                                                        }
                                                    }
                                                } else {
                                                    cmd_mode.store(
                                                        InjectionMode::Gamepad as u8,
                                                        Ordering::Release,
                                                    );
                                                    println!(
                                                        "[MODE] Switched to Gamepad mode (ViGEmBus Xbox 360)."
                                                    );
                                                }
                                            }
                                            #[cfg(not(windows))]
                                            {
                                                let _ = cmd_stick_dz;
                                                println!("[ERROR] {}", receiver::ViGEmError::UnsupportedPlatform);
                                            }
                                        }
                                        None => {
                                            println!(
                                                "[MODE] Unknown mode '{arg}'. Use `mode mk` or `mode gamepad`."
                                            );
                                        }
                                    }
                                }
                            }
                            "list" | "ls" => print_paired_devices(&cmd_store),
                            "pair" | "qr" => {
                                let ip = if !arg.is_empty() {
                                    arg.parse::<IpAddr>().unwrap_or(cmd_adv_ip)
                                } else {
                                    cmd_adv_ip
                                };
                                print_pairing_qr(&cmd_store, ip, cmd_tcp_port, &cmd_pc_name);
                            }
                            "revoke" => match cmd_store.revoke(arg) {
                                Ok(removed) => {
                                    println!(
                                        "[REVOKE] Revoked '{}' (id: {}). Key removed immediately from receiver.",
                                        removed.device_name, removed.device_id
                                    );
                                    print_paired_devices(&cmd_store);
                                }
                                Err(e) => println!("[REVOKE] {e}"),
                            },
                            "stats" => {
                                let s = cmd_stats.snapshot();
                                let cur_mode =
                                    InjectionMode::from_u8(cmd_mode.load(Ordering::Acquire));
                                println!(
                                    "[STATS] mode={} input={} injected={} echo={} stale={} invalid={} failsafe={} buttons=0x{:016x}",
                                    cur_mode.as_str(),
                                    s.input_packets,
                                    s.injected_events,
                                    s.echo_replies,
                                    s.stale_packets,
                                    s.invalid_packets,
                                    s.failsafe_resets,
                                    s.last_buttons,
                                );
                            }
                            "help" | "?" => {
                                println!("Commands:");
                                println!("  mode [mk|gamepad]   Show or switch active injection mode");
                                println!("  pair [ip]           Show a fresh pairing QR code (optional IP override)");
                                println!("  list                Show all paired devices");
                                println!("  revoke <num|id>     Revoke a paired device immediately");
                                println!("  stats               Show live receiver packet counters");
                                println!("  quit                Exit cleanly");
                            }
                            "quit" | "exit" => {
                                cmd_stop.store(true, Ordering::Release);
                                break;
                            }
                            other => {
                                println!("Unknown command '{other}' (type `help`)");
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .ok();

    #[cfg(debug_assertions)]
    let debug_consumer = rx.take_debug_consumer();

    while !stop.load(Ordering::Acquire) {
        #[cfg(debug_assertions)]
        {
            if let Some(ref consumer) = debug_consumer {
                let mut printed = 0;
                while let Some(ev) = consumer.try_pop() {
                    if opts.quiet_echo && ev.packet.packet_type == protocol::PacketType::EchoRequest
                    {
                        continue;
                    }
                    let p = ev.packet;
                    if p.lx != 0 || p.ly != 0 || p.rx != 0 || p.ry != 0 || p.lt != 0 || p.rt != 0 {
                        println!(
                            "[RX {:>21}] type={:?} seq={:<5} buttons=0x{:016x} ls=({},{}) rs=({},{}) tr=({},{})",
                            ev.src,
                            p.packet_type,
                            p.seq,
                            p.buttons,
                            p.lx,
                            p.ly,
                            p.rx,
                            p.ry,
                            p.lt,
                            p.rt,
                        );
                    } else {
                        println!(
                            "[RX {:>21}] type={:?} seq={:<5} buttons=0x{:016x} m=({},{}) wh={}",
                            ev.src,
                            p.packet_type,
                            p.seq,
                            p.buttons,
                            p.mouse_x,
                            p.mouse_y,
                            p.wheel,
                        );
                    }
                    printed += 1;
                    if printed >= 64 {
                        break;
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }

    println!("\nShutting down...");
    ctrl.shutdown();
    rx.stop_and_join();
    println!("Stopped cleanly.");
}
