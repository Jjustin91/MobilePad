# MobilePad Latency Benchmarks

This log records honest, measured UDP echo latency baselines across milestones (starting with M0 and re-run in M7).

- **Measurement method:** 49-byte authenticated echo packets (`0x12` request → `0x13` reply) at **1000 Hz for 30 seconds** (30,000 echo probes), echoing monotonic `ts_us` unchanged on the PC `TIME_CRITICAL` receiver thread.
- **One-way estimate:** `RTT / 2` (network + socket + scheduling portion; excludes touch digitizer scan and game/OS frame presentation).
- **Jitter definition:** consecutive RTT differences `|rtt[i] - rtt[i-1]|` across the window — reported as both **Mean Jitter** and **P99 Jitter** (added in M7).

---

## Results Table

| Milestone | Date | Transport | Phone Model & Android Ver | PC OS & NIC / Router | RTT Median (ms) | 1-Way Est (ms) | RTT p95 (ms) | RTT p99 (ms) | RTT Max (ms) | Mean Jitter (ms) | Jitter p99 (ms) | Packet Loss (%) | Notes |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| M0 | 2026-12-19 | USB Tethering | POCO F5 (`23049PCD8G`), Android 15 | Windows 11 (26300), USB RNDIS (`10.244.95.19`) | 2.31 | 1.16 | 2.49 | 2.85 | 6.95 | 0.20 | _N/A (pre-M7)_ | 0.00 | 30 s @ 1000 Hz (29,990 sent); live 100 Hz 1k-sample overlay: median 2.90 ms, p99 4.87 ms, jitter 0.29 ms, 0.00% loss |
| M0 | 2026-12-19 | 5 GHz Wi-Fi | POCO F5 (`23049PCD8G`), Android 15 | Windows 11 (26300), Realtek 8822CE 802.11ac (`192.168.18.5`) | 4.11 | 2.06 | 6.62 | 9.96 | 27.82 | 1.01 | _N/A (pre-M7)_ | 0.00 | 30 s @ 1000 Hz (29,993 sent); live 100 Hz 1k-sample overlay: median 4.50 ms, p99 10.05 ms, jitter 0.87 ms, 0.00% loss |
| M7 | 2026-12-20 | USB Tethering | POCO F5 (`23049PCD8G`), Android 15 | Windows 11 (26300), USB RNDIS (`10.244.95.211`) | 2.41 | 1.21 | 3.14 | 6.06 | 24.19 | 0.46 | 1.66 | 0.00 | 30 s @ 1000 Hz (`29848/29848`) with `GYRO: ON (405 Hz)` streaming concurrently + `DSCP EF` + `WifiLock`/`WakeLock` + `--pin-core 2`; live 100 Hz: median 2.72 ms (1-way 1.36 ms), p99 6.62 ms, jitter 0.57 ms, 0.00% loss. **PASS (1.21 ms ≤ 3 ms target)** |
| M7 | 2026-12-20 | 5 GHz Wi-Fi | POCO F5 (`23049PCD8G`), Android 15 | Windows 11 (26300), Realtek 8822CE 802.11ac (`192.168.18.5`) | 3.98 | 1.99 | 6.70 | 10.77 | 19.03 | 1.08 | 4.00 | 0.02 | 30 s @ 1000 Hz (`29972/29978`), `DSCP EF` + `WifiLock`/`WakeLock` + `--pin-core 2`; median improved (4.11→3.98 ms) & max spike cut by 32% (27.82→19.03 ms); live 100 Hz: median 4.17 ms (1-way 2.09 ms), p99 9.89 ms, jitter 1.00 ms, 0.00% loss |

---

## How to Run the 30-Second Echo Benchmark

### 1. Start the PC companion in Release mode

Use `--release` when measuring latency so debug console printing is compiled out (optionally add `--pin-core 2` to pin the `TIME_CRITICAL` receiver thread to a dedicated logical CPU core):

```powershell
cd pc
.\target\release\mobilepad-pc.exe --pin-core 2
```

Confirm the startup banner shows:
- `UDP Input        : 0.0.0.0:47801`
- `Receiver tuning  : TIME_CRITICAL | Timer: 1 ms | Affinity: Core #2 | SO_RCVBUF: 16384 B`

> **Windows Firewall:** If the phone shows 100% packet loss, type `firewall` in the PC companion or run in Administrator PowerShell:
> ```powershell
> New-NetFirewallRule -DisplayName "MobilePad UDP 47801" -Direction Inbound -Protocol UDP -LocalPort 47801 -Action Allow -Profile Private
> New-NetFirewallRule -DisplayName "MobilePad TCP 47800" -Direction Inbound -Protocol TCP -LocalPort 47800 -Action Allow -Profile Private
> ```

### 2. Find the PC's IP address for the transport under test

- **USB Tethering:**
  1. Connect the Android phone to the PC via USB and enable **USB tethering** in Android Settings (`Network & internet` → `Hotspot & tethering` → `USB tethering`).
  2. On Windows, run `ipconfig` and copy the IPv4 address of the **Remote NDIS / USB Ethernet** adapter (commonly `192.168.42.x` or `10.x.x.x`).
- **5 GHz Wi-Fi:**
  1. Ensure both phone and PC are on the same 5 GHz Wi-Fi network (or PC wired Ethernet to the same router).
  2. On Windows, run `ipconfig` and copy the PC's LAN IPv4 address (or tap the auto-discovered mDNS PC chip in the app).

### 3. Connect from the MobilePad dev build and run the benchmark

1. Open **MobilePad** on the Android phone and connect to your PC (mDNS chip or manual IP).
2. Open **Settings** and confirm:
   - `WifiLock (LOW_LATENCY)`: **HELD**
   - `Partial WakeLock`: **HELD**
   - `DSCP / IP_TOS Marking`: **0xB8 (DSCP EF 46 • Verified)**
   - `Battery Optimization`: **Unrestricted (OK)**
3. Tap **30s** in the top bar (or **Start 30s @ 1000 Hz Benchmark** in Settings) and keep the phone undisturbed for 30 seconds while it runs **30,000 echo probes at 1000 Hz**.
4. When the green **LAST BENCHMARK (30s @ 1000 Hz)** box appears, copy `Median`, `1-way`, `P95`, `P99`, `Max`, `Jitter`, `p99 jitter`, and `Loss` into the results table above.
5. Repeat for both **USB Tethering** and **5 GHz Wi-Fi**.
