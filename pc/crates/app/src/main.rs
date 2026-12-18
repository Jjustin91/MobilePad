//! MobilePad PC Companion CLI (Milestone M1)
//!
//! Binds UDP 47801 (configurable), verifies packets with the fixed test key,
//! replies to echo requests (`0x2` -> `0x3`), and injects keyboard/mouse input
//! via batched Windows `SendInput` on a dedicated `TIME_CRITICAL` receiver thread.
//! Debug builds also print decoded packets off the hot path and support fault injection.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use protocol::{SessionKey, DEFAULT_UDP_PORT};
#[cfg(debug_assertions)]
use receiver::FaultInjectionConfig;
use receiver::{install_ctrl_c_handler, InjectionSettings, ReceiverConfig, UdpReceiver};

struct CliOptions {
    bind_addr: SocketAddr,
    inject: bool,
    sensitivity: f32,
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
    let mut port: u16 = DEFAULT_UDP_PORT;
    let mut ip: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut inject = true;
    let mut sensitivity: f32 = 1.0;
    let mut quiet_echo = false;
    #[cfg(debug_assertions)]
    let mut fault = FaultInjectionConfig::default();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" | "-p" => {
                let val = args.next().ok_or("Missing value for --port")?;
                port = val
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port: {val}"))?;
            }
            "--bind" | "-b" => {
                let val = args.next().ok_or("Missing value for --bind")?;
                let parsed: SocketAddr = val
                    .parse()
                    .map_err(|_| format!("Invalid bind address (expected ip:port): {val}"))?;
                ip = parsed.ip();
                port = parsed.port();
            }
            "--sensitivity" | "-s" => {
                let val = args.next().ok_or("Missing value for --sensitivity")?;
                sensitivity = val
                    .parse::<f32>()
                    .map_err(|_| format!("Invalid sensitivity: {val}"))?;
                if !sensitivity.is_finite() || sensitivity <= 0.0 {
                    return Err(format!("--sensitivity must be > 0, got {sensitivity}"));
                }
            }
            "--no-inject" => {
                inject = false;
            }
            "--quiet-echo" => {
                quiet_echo = true;
            }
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
                println!("MobilePad PC Companion (M1)");
                println!("Usage: mobilepad-pc [OPTIONS]");
                println!("  -p, --port <PORT>          UDP port to bind (default: {DEFAULT_UDP_PORT})");
                println!("  -b, --bind <IP:PORT>       Explicit bind address (default: 0.0.0.0:{DEFAULT_UDP_PORT})");
                println!("  -s, --sensitivity <FLOAT>  Mouse sensitivity multiplier (default: 1.0)");
                println!("      --no-inject            Receive & verify packets without calling SendInput");
                println!("      --quiet-echo           Suppress printing echo packets in debug builds");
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
        bind_addr: SocketAddr::new(ip, port),
        inject,
        sensitivity,
        quiet_echo,
        #[cfg(debug_assertions)]
        fault,
    })
}

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let key = SessionKey::m0_test_key();
    let mut cfg = ReceiverConfig::new(opts.bind_addr, key);
    cfg.inject = opts.inject;
    cfg.settings = InjectionSettings {
        mouse_sensitivity: opts.sensitivity,
    };
    #[cfg(debug_assertions)]
    {
        cfg.fault = opts.fault;
    }

    #[cfg(debug_assertions)]
    let mut rx = match UdpReceiver::start(cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to bind UDP {}: {e}", opts.bind_addr);
            std::process::exit(1);
        }
    };

    #[cfg(not(debug_assertions))]
    let rx = match UdpReceiver::start(cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to bind UDP {}: {e}", opts.bind_addr);
            std::process::exit(1);
        }
    };

    let stop = rx.stop_flag();
    install_ctrl_c_handler(stop.clone());

    thread::sleep(Duration::from_millis(20));
    let init_stats = rx.stats().snapshot();

    println!("MobilePad PC Companion (M1)");
    println!("  UDP listening on : {}", rx.local_addr());
    println!(
        "  Input injection  : {}",
        if opts.inject {
            format!("SendInput ENABLED (sensitivity={:.2})", opts.sensitivity)
        } else {
            "DISABLED (--no-inject)".to_string()
        }
    );
    println!(
        "  Receiver priority: {}",
        if init_stats.priority_elevated {
            "THREAD_PRIORITY_TIME_CRITICAL"
        } else {
            "default (elevation unavailable)"
        }
    );
    println!(
        "  Timer resolution : {}",
        if init_stats.timer_period_set {
            "1 ms (timeBeginPeriod)"
        } else {
            "default"
        }
    );
    println!("  Key mode         : M0/M1 fixed test key (AAECAwQFBgcICQoLDA0ODw==)");
    #[cfg(debug_assertions)]
    {
        println!("  Build profile    : DEBUG (printing decoded packets off hot path)");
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
        println!("  Build profile    : RELEASE (packet printing & fault injection compiled out)");
    }
    println!("Press Ctrl+C to exit (held keys/mouse buttons auto-release).\n");

    #[cfg(debug_assertions)]
    let debug_consumer = rx.take_debug_consumer();

    let mut last_summary = Instant::now();
    let stats = rx.stats().clone();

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
                    println!(
                        "[RX {:>21}] type={:?} seq={:<5} ts_us={:<10} buttons=0x{:016x} m=({},{}) wh={} g=({},{},{})",
                        ev.src,
                        ev.packet.packet_type,
                        ev.packet.seq,
                        ev.packet.ts_us,
                        ev.packet.buttons,
                        ev.packet.mouse_x,
                        ev.packet.mouse_y,
                        ev.packet.wheel,
                        ev.packet.gyro_x,
                        ev.packet.gyro_y,
                        ev.packet.gyro_z,
                    );
                    printed += 1;
                    if printed >= 64 {
                        break;
                    }
                }
            }
        }

        if last_summary.elapsed() >= Duration::from_secs(5) {
            let s = stats.snapshot();
            #[cfg(debug_assertions)]
            println!(
                "[STATS] input={} injected={} echo={} stale={} invalid={} failsafe={} fault(drop={} dup={} reord={}) buttons=0x{:016x}",
                s.input_packets,
                s.injected_events,
                s.echo_replies,
                s.stale_packets,
                s.invalid_packets,
                s.failsafe_resets,
                s.fault_dropped,
                s.fault_duplicated,
                s.fault_reordered,
                s.last_buttons,
            );
            #[cfg(not(debug_assertions))]
            println!(
                "[STATS] input={} injected={} echo={} stale={} invalid={} failsafe={} buttons=0x{:016x}",
                s.input_packets,
                s.injected_events,
                s.echo_replies,
                s.stale_packets,
                s.invalid_packets,
                s.failsafe_resets,
                s.last_buttons,
            );
            last_summary = Instant::now();
        }

        thread::sleep(Duration::from_millis(5));
    }

    println!("\nShutting down...");
    rx.stop_and_join();
    println!("Stopped cleanly.");
}
