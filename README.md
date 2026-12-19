<p align="center">
  <img src="src-tauri/icons/128x128@2x.png" width="96" alt="umiray">
</p>

<h1 align="center">Umiray</h1>

<p align="center">
  A proxy client for Windows, Linux and macOS powered by <a href="https://github.com/MetaCubeX/mihomo">Mihomo</a>.<br>
  Tauri&nbsp;2 · Rust · React · <a href="https://github.com/rityak/rootik">Rootik 2.2</a>
</p>

<p align="center"><b>1.14.0</b> · <a href="README.ru.md">Русская версия</a></p>

> **Umiray is a proxy client for Windows, Linux and macOS powered by Mihomo.** It runs solely on the user’s computer, at their request, and provides local proxy, system proxy or TUN modes. It includes no servers, does not encrypt or tunnel traffic by itself, and grants no access to any service. The code and builds are provided as is. You are responsible for using them in accordance with the laws of your country and the terms of your network provider. The authors do not encourage any violation of these rules and accept no liability for any use.


![Connection](screenshots/connection.png)

## Features

- One-click connection with separate Proxy, System and TUN modes.
- A setup wizard on first launch: core settings, subscription, capture mode and route.
- Choose DIRECT, AUTO, a group or one node. Routing rules stay in effect when the selected exit changes.
- Search nodes by country, name or protocol, filter by subscription, sort by latency and save favorites.
- Inspect process destinations in Traffic and draft a process rule. Save it in Routing to apply the change.
- Subscriptions, individual links, WireGuard and AmneziaWG files, and custom nodes.
  Node edits survive subscription refreshes.
- Groups and routing rules editable as forms or YAML, with presets and rollback.
- DNS, MTU, clock, leak and speed diagnostics.
- Optional QuickDive (QD) on Windows x64 and Linux x86-64. Add a `qd://` link in Sources. On Linux, umiray keeps an active `qd-client.service` paused while umiray is running and restores it on full exit (or after a crash). The native window can stay open. Kill Switch covers mihomo TUN and Linux QD; continuous QD Kill Switch on Windows awaits WFP. When built-in QD is active with node access enabled, it allows direct TCP to verified QD node IPs except on port 53 (including other services sharing those IPs).
- Permanent Kill Switch (stays active across VPN disconnect, core switch, app exit, and Linux reboot via `umiray-killswitch.service`, with optional LAN access and `umiray --killswitch-off` recovery), autostart, and scheduled administrator launch.
- Privacy mode hides server addresses and subscription names for screenshots and streams.
- Signed client updates from GitHub Releases, with confirmation and download progress.

## Installation and first launch

Download from [Releases](https://github.com/rityak/umiray/releases/latest):

- **Windows x64** — `umiray_<version>_x64-setup.exe`.
- **Debian, Ubuntu, Mint** (Debian 12+, Ubuntu 22.04+) — `umiray_<version>_amd64.deb`:
  `sudo apt install ./umiray_<version>_amd64.deb`.
- **Fedora** and other rpm systems — `umiray-<version>-1.x86_64.rpm`:
  `sudo dnf install ./umiray-<version>-1.x86_64.rpm`.
- **Arch** and derivatives — `umiray-bin-<version>-1-x86_64.pkg.tar.zst`:
  `sudo pacman -U ./umiray-bin-<version>-1-x86_64.pkg.tar.zst` (supports signed in-app
  updates; `PKGBUILD` and `umiray.install` are also attached to releases for `makepkg -si`).
- **macOS Apple Silicon** — open the DMG and drag `umiray.app` to Applications. A locally
  built app without a Developer ID signature may require approval in System Settings →
  Privacy & Security.

The client downloads mihomo from its official release page on first launch.
Add your subscription, proxy link or configuration file, choose a node and press Connect.
Proxy mode provides a local proxy for applications; System enables the system proxy;
TUN captures traffic through a virtual interface. Servers are not included.

TUN needs extra rights. On Windows, the client can create a scheduled task to launch with
administrator rights without asking for UAC confirmation each time. On Linux, the client
runs as your user. By default polkit asks for administrator approval the first time a tunnel
or Kill Switch needs the helper. Approval lasts until you quit the app. Reading QD settings
does not require approval. On macOS, the system asks for an administrator password or
Touch ID when starting the core in TUN mode.

Data is stored in `%LOCALAPPDATA%\umiray` on Windows, `~/.local/share/umiray` on Linux,
and `~/Library/Application Support/umiray` on macOS.

The interface selects Russian when a Russian keyboard layout is installed; otherwise,
it selects English. Override this in Settings → Umiray Settings → Interface language.

## Dependencies and build

Requires Node.js 22+, Rust stable and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/):
Microsoft C++ Build Tools and WebView2 on Windows; WebKitGTK 4.1 and the listed development
packages on Linux. JavaScript and Rust dependencies are installed by npm and Cargo.

```sh
npm ci
npm run tauri dev
```

Build an executable without an installer:

```sh
npm run tauri build -- --no-bundle
```

Build the app and DMG for macOS Apple Silicon:

```sh
npm run build:macos
```

The result is `src-tauri/target/aarch64-apple-darwin/release/bundle/macos/umiray.app`
and a DMG in the adjacent `dmg` directory. The executable without an installer is
`src-tauri/target/release/umiray.exe` (`umiray` on Linux). Linux packages:
`npx tauri build --bundles deb,rpm`; build them on Ubuntu 22.04 so they run on older systems too.

Checks: `npm run lint`, `npm test`, `npx tsc --noEmit`, and `cargo test` in `src-tauri`.

`npm run dev` opens the interface in a browser with demo data.

Report bugs in [Issues](https://github.com/rityak/umiray/issues).
Code and builds are provided as is; users are responsible for complying with applicable
laws and provider terms. The authors accept no liability for use.
