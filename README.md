# SynoGuard 2.0 (Rust)

A lightweight desktop application for monitoring Synology NAS devices.

## Current features

- Native desktop interface built with Rust and egui/eframe.
- Total Black-inspired dashboard.
- Add, edit and remove servers in the application.
- Accepts IPv4, IPv6 and local hostnames (for example, `nas.local`).
- Configurable check interval and timeout.
- Online/offline state and response latency.
- Event log for availability changes and monitoring errors.
- Configuration is saved to `synoguard.json`; events are appended to `synoguard-events.log`.

## Run from source

Install the stable Rust toolchain, then run:

```bash
cargo run
```

On first launch the server list is empty. Open **Servers** to add a device.

The application uses the system `ping` command to check reachability. ICMP traffic must be allowed by the device and network.

## Configuration

The application creates `synoguard.json` when you save your first settings. Example:

```json
{
  "interval_seconds": 5,
  "timeout_seconds": 2,
  "nodes": [
    { "name": "Primary NAS", "address": "192.168.1.100" }
  ]
}
```

## Build

```bash
cargo build --release
```

This is the first desktop UI milestone. Telegram notifications, richer history charts, and installer packaging are planned separately.
