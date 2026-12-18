//! MobilePad PC Companion CLI (Milestone M0)
//!
//! Binds UDP 47801 (configurable), verifies packets with the fixed M0 test key,
//! replies to echo requests (`0x2` -> `0x3`) on a dedicated `TIME_CRITICAL` receiver
//! thread, and prints decoded packets in debug builds only.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use protocol::{SessionKey, DEFAULT_UDP_PORT};
use receiver::{install_ctrl_c_handler, ReceiverConfig, UdpReceiver};

struct CliOptions {
    bind_addr: SocketAddr,
    quiet_echo: bool,
}

fn parse_args() -> Result<CliOptions, String> {
    let mut port: u16 = DEFAULT_UDP_PORT;
    let mut ip: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut quiet_echo = false;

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
            "--quiet-echo" => {
                quiet_echo = true;
            }
            "--help" | "-h" => {
                println!("MobilePad PC Companion (M0)");
                println!("Usage: mobilepad-pc [OPTIONS]");
                println!("  -p, --port <PORT>      UDP port to bind (default: {DEFAULT_UDP_PORT})");
                println!("  -b, --bind <IP:PORT>   Explicit bind address (default: 0.0.0.0:{DEFAULT_UDP_PORT})");
                println!("      --quiet-echo       Suppress printing echo packets in debug builds");
                println!("  -h, --help             Show this help message");
                std::process::exit(0);
            }
            other => {
                return Err(format!("Unknown argument: {other} (use --help)"));
            }
        }
    }

    Ok(CliOptions {
        bind_addr: SocketAddr::new(ip, port),
        quiet_echo,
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

    #[cfg(debug_assertions)]
    let mut rx = match UdpReceiver::start(ReceiverConfig {
        bind_addr: opts.bind_addr,
        key,
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to bind UDP {}: {e}", opts.bind_addr);
            std::process::exit(1);
        }
    };

    #[cfg(not(debug_assertions))]
    let rx = match UdpReceiver::start(ReceiverConfig {
        bind_addr: opts.bind_addr,
        key,
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to bind UDP {}: {e}", opts.bind_addr);
            std::process::exit(1);
        }
    };

    let stop = rx.stop_flag();
    install_ctrl_c_handler(stop.clone());

    // Give the receiver thread a moment to apply TIME_CRITICAL priority before status banner.
    thread::sleep(Duration::from_millis(20));
    let init_stats = rx.stats().snapshot();

    println!("MobilePad PC Companion (M0)");
    println!("  UDP listening on : {}", rx.local_addr());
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
    println!("  Key mode         : M0 fixed test key (AAECAwQFBgcICQoLDA0ODw==)");
    #[cfg(debug_assertions)]
    println!("  Build profile    : DEBUG (printing decoded packets off hot path)");
    #[cfg(not(debug_assertions))]
    {
        let _ = opts.quiet_echo;
        println!("  Build profile    : RELEASE (packet printing disabled)");
    }
    println!("Press Ctrl+C to exit.\n");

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
                        "[RX {:>21}] type={:?} seq={:<5} ts_us={:<10} buttons=0x{:016x} lx={} ly={} rx={} ry={} lt={} rt={} m=({},{}) wh={} g=({},{},{})",
                        ev.src,
                        ev.packet.packet_type,
                        ev.packet.seq,
                        ev.packet.ts_us,
                        ev.packet.buttons,
                        ev.packet.lx,
                        ev.packet.ly,
                        ev.packet.rx,
                        ev.packet.ry,
                        ev.packet.lt,
                        ev.packet.rt,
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
            println!(
                "[STATS] input={} echo_replies={} stale={} invalid={} failsafe_resets={} last_buttons=0x{:016x}",
                s.input_packets,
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
