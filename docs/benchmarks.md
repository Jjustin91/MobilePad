# MobilePad Latency Benchmarks

This log records honest, measured UDP echo latency baselines across milestones (starting with M0 and re-run in M7).

- **Measurement method:** 49-byte authenticated echo packets (`0x12` request → `0x13` reply) at **1000 Hz for 30 seconds** (30,000 echo probes), echoing monotonic `ts_us` unchanged on the PC `TIME_CRITICAL` receiver thread.
- **One-way estimate:** `RTT / 2` (network + socket + scheduling portion; excludes touch digitizer scan and game/OS frame presentation).
- **Jitter definition:** mean absolute difference between consecutive RTT samples (`mean(|rtt[i] - rtt[i-1]|)`).

---

## Results Table

| Milestone | Date | Transport | Phone Model & Android Ver | PC OS & NIC / Router | RTT Median (ms) | 1-Way Est (ms) | RTT p95 (ms) | RTT p99 (ms) | RTT Max (ms) | Jitter (ms) | Packet Loss (%) | Notes |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| M0 | 2026-12-19 | USB Tethering | POCO F5 (`23049PCD8G`), Android 15 | Windows 11 (26300), USB RNDIS (`10.244.95.19`) | 2.31 | 1.16 | 2.49 | 2.85 | 6.95 | 0.20 | 0.00 | 30 s @ 1000 Hz (29,990 sent); live 100 Hz 1k-sample overlay: median 2.90 ms, p99 4.87 ms, jitter 0.29 ms, 0.00% loss |
| M0 | 2026-12-19 | 5 GHz Wi-Fi | POCO F5 (`23049PCD8G`), Android 15 | Windows 11 (26300), Realtek 8822CE 802.11ac (`192.168.18.5`) | 4.11 | 2.06 | 6.62 | 9.96 | 27.82 | 1.01 | 0.00 | 30 s @ 1000 Hz (29,993 sent); live 100 Hz 1k-sample overlay: median 4.50 ms, p99 10.05 ms, jitter 0.87 ms, 0.00% loss |
| M7 | _TBD_ | USB Tethering | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | Post-tuning target: 1-way ≤ 3 ms |
| M7 | _TBD_ | 5 GHz Wi-Fi | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | _TBD_ | Post-tuning |

---

## How to Run the 30-Second Echo Benchmark

### 1. Start the PC companion in Release mode

Use `--release` when measuring latency so debug console printing is compiled out:

```powershell
cd pc
cargo run --release --bin mobilepad-pc -- --port 47801
```

Confirm the startup banner shows:
- `UDP listening on : 0.0.0.0:47801`
- `Receiver priority: THREAD_PRIORITY_TIME_CRITICAL`
- `Timer resolution : 1 ms (timeBeginPeriod)`

> **Windows Firewall:** If the phone shows 100% packet loss, allow UDP inbound port `47801` on Private networks:
> ```powershell
> New-NetFirewallRule -DisplayName "MobilePad UDP 47801" -Direction Inbound -Protocol UDP -LocalPort 47801 -Action Allow -Profile Private
> ```

### 2. Find the PC's IP address for the transport under test

- **USB Tethering:**
  1. Connect the Android phone to the PC via USB and enable **USB tethering** in Android Settings (`Network & internet` → `Hotspot & tethering` → `USB tethering`).
  2. On Windows, run `ipconfig` and copy the IPv4 address of the **Remote NDIS / USB Ethernet** adapter (commonly `192.168.42.x` or `192.168.x.x`).
- **5 GHz Wi-Fi:**
  1. Ensure both phone and PC are on the same 5 GHz Wi-Fi network (or PC wired Ethernet to the same router).
  2. On Windows, run `ipconfig` and copy the PC's LAN IPv4 address.

### 3. Connect from the MobilePad dev build and run the benchmark

1. Open the **MobilePad** development build on the Android phone.
2. Enter the PC's IP address and port `47801`, then tap **Connect**.
3. Wait ~10 seconds and confirm the live overlay populates RTT median, p99, jitter, and loss over the rolling 1,000-sample window (100 Hz continuous probe).
4. Tap **Hold to Send** on the native `ControllerView` to verify input packets increment `TX IN` (and appear in PC debug builds).
5. Tap **30s Bench** in the top bar and keep the phone undisturbed for 30 seconds while it runs **30,000 echo probes at 1000 Hz**.
6. When the green **LAST BENCHMARK (30s @ 1000 Hz)** box appears in the overlay, copy `Median`, `1-way`, `P95`, `P99`, `Max`, `Jitter`, and `Loss` into the results table above.
7. Repeat for both **USB Tethering** and **5 GHz Wi-Fi**.
